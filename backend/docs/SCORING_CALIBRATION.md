# Baseline Scoring Calibration

The Cortex backend uses a **deterministic, transparent weighted baseline** (`backend/app/services/scoring_service.py`) whenever `ML_ENABLED=false` or no valid external ML artifact is loaded.

## Formula (0–100 scale)

$$\text{score} = \text{clamp}_{[0, 100]}\!\left(\sum_{k} w_k \cdot s_k \cdot 100 - \min(10, 3 \cdot n_{\text{controls}})\right)$$

### Default Weights (`DEFAULT_WEIGHTS`)
| Signal | Weight | Normalization `s_k` | When Missing |
|---|---:|---|---|
| `cvss` | `0.30` | `cvss_score / 10.0` | `0.50` (flagged `missing_cvss`) |
| `kev` (CISA KEV) | `0.25` | `1.0` if listed, else `0.0` | `0.0` (flagged `missing_kev_status`) |
| `epss` | `0.15` | `epss_score` in `[0, 1]` | `0.0` (flagged `missing_epss`) |
| `exposure` | `0.15` | `(1.0 if internet_facing else 0.35) * env_multiplier` | `env_multiplier = 0.70` |
| `asset_criticality` | `0.15` | `critical=1.0`, `high=0.78`, `medium=0.50`, `low=0.25` | `0.50` |

Environment multipliers (`ENV_EXPOSURE_MULTIPLIER`): `production=1.0`, `corporate=0.70`, `staging=0.65`, `testing=0.40`, `development=0.30`.

### Default Priority Bands (`DEFAULT_THRESHOLDS`)
| Band | Threshold | Default SLA |
|---|---:|---:|
| `P1` | `>= 80.0` | 7 days |
| `P2` | `>= 60.0` | 30 days |
| `P3` | `>= 35.0` | 90 days |
| `P4` | `< 35.0` | 180 days |

Thresholds are validated with `validate_priority_thresholds()` (`100 >= P1 > P2 > P3 >= P4 >= 0`).

## Why a CVSS 9.8 Internet-Facing High-Criticality Finding Scored `50.85` (`P3`)

In offline / unenriched mode (`ENRICHMENT_LIVE_HTTP_ENABLED=false`, no `override_intel` bundle), **40% of total weight (`kev=0.25 + epss=0.15`) is conservatively scored `0.0`** instead of inventing exploit evidence:

| Component | Calculation | Points |
|---|---|---:|
| `cvss` | `(9.8 / 10.0) * 0.30 * 100` | `29.40` |
| `kev` | missing → `0.0` | `0.00` |
| `epss` | missing → `0.0` | `0.00` |
| `exposure` | `1.0 * 0.65 (staging) * 0.15 * 100` | `9.75` |
| `asset_criticality` | `0.78 (high) * 0.15 * 100` | `11.70` |
| **Total** | | **`50.85` (`P3`)** |

*(In `production`, the same unenriched finding scores `29.40 + 15.00 + 11.70 = 56.10`, still `P3`. The maximum achievable unenriched score even for CVSS 10.0 on an internet-facing critical production asset is `60.0` / `P2`.)*

When KEV + EPSS are enriched (e.g., `in_cisa_kev=true`, `epss=0.90`), that same finding jumps to `50.85 + 25.0 + 13.5 = 89.35` (`P1`).

## How to Calibrate Per Organization
1. Create a new versioned `Policy` via `POST /api/v1/policies` with custom `scoring_weights`, `priority_thresholds`, and `sla_days`.
2. Every `RiskScore.explanation` automatically records `missing_threat_intel_weight_pct`, `max_score_without_missing_signals`, and `calibration_note` so analysts always see when missing intelligence caps a score.
