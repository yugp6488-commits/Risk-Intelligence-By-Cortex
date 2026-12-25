# ML Model Artifacts — Drop-In Plug-In Contract

The Cortex backend treats ML scoring as a **plug-in**. Real XGBoost/LightGBM + SHAP models are trained externally by the ML team and dropped into this directory (`backend/app/ml/artifacts/`).

Until a valid artifact + manifest is present and `ML_ENABLED=true`, the backend **never fakes an ML prediction**: it uses the transparent weighted baseline score and records `ml_status="placeholder_no_artifact"` along with the `ml_placeholder_no_artifact` warning flag.

---

## 1. Expected Files

Place both files inside `backend/app/ml/artifacts/` (or the directory configured by `ML_ARTIFACTS_DIR`):

- **Manifest:** `manifest.json` (or `<version>.manifest.json` when keeping multiple versions)
- **Model artifact:** file referenced by `manifest.json["artifact_file"]` (e.g., `model.joblib` for XGBoost/LightGBM/scikit-learn, or `model.json` for `linear_json`)

> Do **not** commit large binary artifacts or files containing tenant PII to Git.

---

## 2. Required `manifest.json` Schema

```json
{
  "version": "xgb-risk-v1.0.0",
  "algorithm": "xgboost",
  "feature_schema_version": "v1.0",
  "feature_names": [
    "cvss_score",
    "in_cisa_kev",
    "epss_score",
    "epss_percentile",
    "internet_facing",
    "asset_criticality_score",
    "environment_score",
    "data_sensitivity_score",
    "finding_age_days",
    "patch_available",
    "compensating_controls_count",
    "occurrence_count",
    "missing_signal_count"
  ],
  "artifact_file": "model.joblib",
  "artifact_sha256": "<64-char-lowercase-sha256-of-model-file>",
  "dataset_ref": "internal://audited-remediation-history-2026Q4",
  "label_key": "remediated_within_sla",
  "split_sizes": { "train": 7000, "validation": 1500, "test": 1500 },
  "metrics": {
    "pr_auc": 0.0,
    "brier_score": 0.0,
    "precision_at_k": { "10": 0.0, "25": 0.0, "50": 0.0 },
    "recall_at_k": { "10": 0.0, "25": 0.0, "50": 0.0 },
    "cvss_only_baseline": {},
    "subgroup_metrics": {}
  },
  "known_limitations": [
    "Predicts remediation priority estimate, not confirmed exploitation."
  ],
  "trained_at": "2026-12-25T00:00:00+00:00"
}
```

### Supported `algorithm` Values
| Value | Artifact Format | Runtime Requirement |
|---|---|---|
| `xgboost` | `joblib` classifier exposing `predict_proba(X) -> [[p0, p1]]` | `xgboost`, `joblib`, optional `shap` |
| `lightgbm` | `joblib` classifier exposing `predict_proba(X) -> [[p0, p1]]` | `lightgbm`, `joblib`, optional `shap` |
| `sklearn` | `joblib` classifier exposing `predict_proba(X) -> [[p0, p1]]` | `scikit-learn`, `joblib` |
| `linear_json` | JSON object with `bias`, `weights` (len 13), optional `means`/`stds` | Pure stdlib (no extra deps; also used for contract tests) |

### Validation Rules Checked by `load_model_artifact()`
1. All required fields present: `version`, `algorithm`, `feature_schema_version`, `artifact_file`.
2. `algorithm` must be one of `xgboost`, `lightgbm`, `sklearn`, `linear_json`.
3. `feature_schema_version` must equal `"v1.0"`.
4. If `feature_names` is provided, its exact order must match `app/ml/features.py:FEATURE_NAMES`.
5. `artifact_file` must resolve strictly inside `ML_ARTIFACTS_DIR` (path traversal blocked) and exist on disk.
6. Whenever `artifact_sha256` is present, its SHA-256 must match the artifact file; when `ML_REQUIRE_CHECKSUM=true`, `artifact_sha256` is mandatory.
7. Model probability output must be finite and strictly within `[0.0, 1.0]`.
8. Any mismatch, checksum failure, out-of-range output, or load error safely returns `PlaceholderPredictor` (`ml_status="placeholder_no_artifact"`).

---

## 3. Output & Explanation Contract

- **Model output range:** Probability `p` in **`0.0 – 1.0`**. The backend maps this to `model_score = round(p * 100.0, 2)` (`0.0 – 100.0`) and applies the organization's active `Policy` priority thresholds.
- **Optional SHAP / feature contributions schema** (returned in `RiskScore.feature_contributions` and consumed by Agent 03 `prioritization_explainer.py`):
  ```json
  [
    {
      "feature": "in_cisa_kev",
      "value": 1.0,
      "contribution": 0.4123,
      "method": "shap_tree_explainer"
    }
  ]
  ```
  - Required keys per item: `feature` (`str`), `value` (`float`), `contribution` (`float`), `method` (`str`).

---

## 4. Enabling the External Model (Staging Release Checklist)

1. Confirm optional ML runtime dependencies (`backend/requirements-ml.txt`) are installed in the target image.
2. Compute checksum of the delivered model file: `sha256sum model.joblib` (or `Get-FileHash model.joblib -Algorithm SHA256` on PowerShell) and record it in `manifest.json["artifact_sha256"]`.
3. Run the pre-enable release gate (no API restart needed):
   ```bash
   python -c "from app.ml.predict import verify_ml_artifact_release; import json; print(json.dumps(verify_ml_artifact_release(require_checksum=True), indent=2))"
   ```
   Confirm `"ready": true`, `"ml_status": "loaded"`, and valid `"probe_probability"` in `0.0–1.0`.
4. Enable flags and restart:
   ```env
   ML_ENABLED=true
   ML_REQUIRE_CHECKSUM=true
   ML_ARTIFACTS_DIR=app/ml/artifacts
   ML_ACTIVE_MODEL_VERSION=xgb-risk-v1.0.0   # optional; defaults to manifest.json
   ```
5. Smoke-test `POST /api/v1/findings/{id}/prioritize`, compare `model_score` vs `baseline_score`, confirm `GET /api/v1/audit-logs/verify` returns `"valid": true`, and monitor `GET /api/v1/diagnostics`.
6. **Rollback:** Set `ML_ENABLED=false` (or remove the artifact) and restart — scoring immediately reverts to the transparent weighted baseline with zero route or schema changes.

No API route changes are required.
