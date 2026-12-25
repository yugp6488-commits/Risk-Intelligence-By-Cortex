# Reference-Only ML Scripts

> **Note:** Model training is **NOT** executed by the Cortex backend. Another team member owns training, evaluation, and calibration of the production XGBoost/LightGBM + SHAP model.

These files are kept here strictly as reference implementations matching the frozen `v1.0` feature contract in `../features.py`:
- `train.py` — chronological train/val/test split reference enforcing `label_source_verified=True`.
- `evaluate.py` — pure-Python `precision@K`, `recall@K`, `pr_auc`, `brier_score`, CVSS-only baseline comparison, and subgroup metrics.

To deliver a trained model to the backend, follow [../artifacts/README.md](../artifacts/README.md).
