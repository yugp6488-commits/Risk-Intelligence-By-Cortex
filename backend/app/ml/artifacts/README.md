# ML Model Artifacts Directory

Store versioned model artifacts and their corresponding `*.manifest.json` files here.
Do **not** commit large binary artifacts or datasets containing tenant PII to Git.

Each artifact manifest records:
- `version`, `algorithm`, `dataset_ref`, `label_key`
- `feature_schema_version`, `feature_names`
- `split_sizes` (chronological train / validation / test)
- `metrics` (`pr_auc`, `brier_score`, `precision_at_k`, `recall_at_k`, CVSS-only baseline, subgroup metrics)
- `known_limitations`, `trained_at`
