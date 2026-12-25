# SESSION_LOG.md — Prompt & Edit Audit Trail

Append a concise, verifiable entry for every development session.

---

## Session 001 — `2026-12-25T16:54–17:15+05:30`

### User / Orchestrator Prompt
1. Activate the existing `.venv` (clarified that `run_command` executes in isolated sessions; provided PowerShell/CMD/Git Bash commands and noted sandbox cannot access the Microsoft Store Python alias).
2. Build the backend for **Cortex AI Vulnerability Prioritizer** as a clean, auditable modular monolith in **Python + FastAPI**, following `Cortex_AI_Vulnerability_Prioritizer_Architecture.pdf` and `Cortex_AI_Vulnerability_Prioritizer_Workflow_FIXED.pdf`, resolving blueprint contradictions, enforcing multi-tenant isolation & HITL approval gates, covering Phases 1–7, and initializing/updating `IMPLEMENTATION.md` and `SESSION_LOG.md`.

### Edited Files & Diff Summary
- **Created `backend/` modular monolith (88 files, including `__init__.py` package markers):**
  - Core & config: `backend/app/main.py`, `backend/app/config.py`, `backend/alembic.ini`, `backend/pyproject.toml`, `backend/requirements.txt`, `backend/requirements-ml.txt`, `backend/Dockerfile`, `backend/docker-compose.yml`, `backend/.env.example`.
  - Database & migrations: `backend/app/database/session.py`, `models.py` (18 ORM tables), `schemas.py`, `migrations/env.py`, `migrations/script.py.mako`, `migrations/versions/0001_initial_schema.py`.
  - Security & tenancy: `backend/app/security/auth.py`, `authorization.py`, `tenant_scope.py`, `audit.py` (hash-chained audit trail).
  - Integrations: `scanner_adapters/{base,csv_adapter,json_adapter}.py`, `cloud_inventory/base.py`, `cmdb/base.py`, `ticketing/base.py`.
  - Services: `asset_service.py`, `normalization_service.py`, `ingestion_service.py`, `enrichment_service.py`, `scoring_service.py`, `remediation_service.py`.
  - ML pipeline: `ml/features.py`, `evaluate.py`, `train.py`, `predict.py`, `explain.py`, `artifacts/.gitkeep`, `artifacts/README.md`.
  - Bounded agent layer: `agents/contracts.py`, `ingestion_assistant.py`, `enrichment_assistant.py`, `prioritization_explainer.py`, `remediation_assistant.py`, `reporting_assistant.py`, `orchestrator.py`.
  - Workers: `workers/queue.py`, `ingestion_worker.py`, `enrichment_worker.py`.
  - API routers: `api/deps.py`, `auth.py`, `assets.py`, `ingestion.py`, `findings.py`, `prioritization.py`, `remediation.py`, `policies.py`, `analytics.py`, `reports.py`.
  - Tests: `backend/tests/conftest.py`, `test_auth_and_tenancy.py`, `test_ingestion_and_normalization.py`, `test_enrichment_and_scoring.py`, `test_ml_pipeline.py`, `test_agents_and_guardrails.py`, `test_remediation_policies_reports.py`.
- **Created / updated tracking & docs at repo root:** `IMPLEMENTATION.md`, `SESSION_LOG.md`, `README.md`.
- **Bugs caught & fixed during verification:**
  - `backend/app/database/models.py`, `main.py`, `ml/*`, `security/auth.py`, `services/enrichment_service.py`: `ruff --fix` resolved 21 style/import issues (`datetime.UTC`, import sorting); added `UP047` ignore to `pyproject.toml` to keep Python 3.11 compatibility.
  - `backend/tests/*`: replaced RFC 2606 `.test` emails with `@*-cortex.io` because `email-validator` rejects `.test`.
  - `backend/app/services/enrichment_service.py`: normalized naive timestamps returned by SQLite to UTC before freshness comparison (`TypeError: can't compare offset-naive and offset-aware datetimes`).
  - `backend/app/security/audit.py`: normalized `entry.created_at` to UTC before ISO-formatting during `verify_audit_chain` so SHA-256 chain hashes match across SQLite round-trips.

### Key Outputs / Command Results
- `ruff check app tests` → `All checks passed!`
- `pytest backend/tests -c backend/pyproject.toml --cov=backend/app --cov-report=term-missing` → **`13 passed, 0 failed, 1 warning in 3.56s`**, **`TOTAL 2927 stmts, 528 miss, 82% cover`**.
- Note: `.venv\Scripts\python.exe` / `pytest.exe` reference the Microsoft Store Python 3.13 alias under `WindowsApps`, which required running outside the sandbox to execute tests.

### Open Follow-Ups / Rollback Notes
- Pre-existing empty directories (`services/`, `apps/`, `docs/`, `infra/`, `tests/`) were left untouched.
- To roll back Session 001 cleanly: remove `backend/`, `IMPLEMENTATION.md`, `SESSION_LOG.md`, and restore `README.md` via `git checkout -- README.md`.
- Next session should start with Step 1–2 of `IMPLEMENTATION.md` §5: Docker PostgreSQL/Redis + Alembic smoke test, and tests for mocked HTTP enrichment, `decisions`, multipart upload, and workers.

---

## Session 002 — `2026-12-25T17:23–17:27+05:30`

### User / Orchestrator Prompt
Refactor the backend ML pipeline into a strict **plug-in placeholder** contract because another team member is training the real XGBoost/LightGBM + SHAP model separately: default `ML_ENABLED=false`, fall back gracefully with `ml_status="placeholder_no_artifact"` and warning flag when enabled with no artifact, keep `ml/features.py` as frozen `v1.0` contract, expose `BaseRiskPredictor` / `PlaceholderPredictor` / `load_model_artifact()`, move `train.py` and `evaluate.py` under `ml/reference/`, document the drop-in artifact contract in `ml/artifacts/README.md`, update tests, run `ruff` + `pytest`, and update tracking docs.

### Edited Files & Diff Summary
- `backend/app/config.py`, `backend/.env.example`: replaced `ml_enable_if_available` with `ml_enabled: bool = False` (`ML_ENABLED=false` default) and documented `ML_ARTIFACTS_DIR`.
- `backend/app/database/models.py`, `backend/app/database/schemas.py`, `backend/app/api/prioritization.py`, `backend/app/main.py`: added explicit `ml_status` field on `RiskScore` / `RiskScoreResponse` / priority-queue response, and `ml_enabled` on `/health`.
- `backend/app/services/scoring_service.py`: defaults to transparent baseline (`ml_status="disabled"`); when `ML_ENABLED=true` with no valid artifact, falls back to baseline with `ml_status="placeholder_no_artifact"` and appends `"ml_placeholder_no_artifact"` to `missing_data_flags`.
- `backend/app/agents/prioritization_explainer.py`: surfaces explicit `placeholder_no_artifact` warning in Agent 03 rationale output.
- `backend/app/ml/features.py`: marked frozen `v1.0` contract, extracted `FEATURE_DEFAULTS`, and added `get_feature_contract()`.
- `backend/app/ml/predict.py`: refactored to `PredictionResult`, `BaseRiskPredictor`, `PlaceholderPredictor`, `ArtifactRiskPredictor` (supporting `xgboost`/`lightgbm`/`sklearn` `joblib` + `linear_json`), manifest validation, and `load_model_artifact()`.
- `backend/app/ml/explain.py`: refactored to `BaseExplainer`, `PlaceholderExplainer`, `ShapTreeExplainerAdapter`, and `explain_prediction()`.
- `backend/app/ml/__init__.py`: re-exported clean plug-in interface symbols.
- Moved `backend/app/ml/train.py` & `evaluate.py` → `backend/app/ml/reference/{train,evaluate}.py` (fixed internal import), added `reference/__init__.py` & `reference/README.md`.
- `backend/app/ml/artifacts/README.md`: documented exact drop-in artifact contract (`manifest.json` schema, feature order, `0.0–1.0` output range, SHAP contribution keys, validation rules, enablement env vars).
- `backend/tests/test_ml_pipeline.py`: replaced trainer-centric tests with placeholder contract tests, API end-to-end `disabled` → `placeholder_no_artifact` → drop-in mock artifact `loaded` test (zero route changes), incompatible manifest fallback test, and reference stub smoke test.
- `IMPLEMENTATION.md`, `SESSION_LOG.md`: marked Phase 6 **Placeholder Ready — Awaiting External ML Team Model**, updated file inventory, contracts, coverage snapshot, and next steps.

### Key Outputs / Command Results
- `ruff check app tests` → `All checks passed!`
- `pytest backend/tests -c backend/pyproject.toml --cov=backend/app --cov-report=term-missing` → **`13 passed, 0 failed, 1 warning in 3.90s`**, **`TOTAL 3036 stmts, 602 miss, 80% cover`** (`scoring_service.py` 97%, `prioritization_explainer.py` 100%).

### Open Follow-Ups / Rollback Notes
- Note: if a persistent PostgreSQL database was already initialized from Session 001's `0001_initial_schema.py`, add a follow-up Alembic revision adding `risk_scores.ml_status` (`VARCHAR(40) NOT NULL DEFAULT 'disabled'`) before upgrading in place (fresh DBs get it automatically via `0001_initial_schema.py`).
- External ML team can now train against frozen `backend/app/ml/features.py` (`v1.0`) and drop `manifest.json` + model artifact into `backend/app/ml/artifacts/`.
