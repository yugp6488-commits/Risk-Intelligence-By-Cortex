# IMPLEMENTATION.md — Cortex AI Vulnerability Prioritizer

> **Cross-AI Handoff & Progress Ledger**
> Designed so any AI assistant (Claude, ChatGPT, Gemini Enterprise) or engineer can understand the backend architecture, contracts, verification status, and next steps **without reading the full codebase**.

---

## 1. Current Status & Last Update

- **Last Updated:** `2026-12-25T19:05+05:30`
- **Active Branch / Repo Root:** `e:\cortex-risk-intelligence` (new modular monolith created under `backend/`)
- **Roadmap Status (8-Phase Architecture Blueprint):**
  - Phase 1 (Discovery & Contracts): **Completed** — blueprint contradictions resolved, typed Pydantic/ORM/agent contracts defined.
  - Phase 2 (Foundation): **Completed & Hardened (Phase 1 Auth/Config + Phase 2 Runtime/Container Hygiene)** — FastAPI skeleton, fail-fast non-dev config validation (`SECRET_KEY`, `DEBUG=False`, explicit `CORS_ORIGINS`), `ALLOW_PUBLIC_REGISTRATION=false` default, Redis/in-memory login rate limiter (`429`), security headers + HSTS + `413` body size guard, SQLAlchemy 2.0 ORM, Alembic `0001_initial_schema`, bcrypt/JWT auth, audited RBAC & tenant scoping across every mutation route, hash-chained audit logger, production-safe non-root `Dockerfile` (no `--reload`, `exec uvicorn`, worker count & graceful shutdown), `.dockerignore`, hardened `docker-compose.yml` (PG 16 + Redis 7 + API/worker healthchecks & `stop_grace_period`), `SIGTERM`/`SIGINT` graceful worker shutdown, and split `requirements.txt` (runtime) / `requirements-dev.txt` (test/lint).
  - Phase 3 (Ingestion & Normalization): **Completed** — CSV/JSON adapters, idempotency keys, SHA-256 deduplication, separate `raw_finding_payloads` provenance, `quarantined_records`, auto-created asset missing-context flags.
  - Phase 4 (Enrichment): **Completed (offline-safe default)** — NVD/CISA KEV/EPSS live HTTP adapters behind `ENRICHMENT_LIVE_HTTP_ENABLED=false`, offline `override_intel` bundle support, freshness timestamps, explicit missing-data flags & source errors.
  - Phase 5 (Baseline Scoring): **Completed & Calibrated (Phase 4)** — Transparent weighted baseline scorer (`services/scoring_service.py`), `validate_priority_thresholds()`, missing-threat-intel weight metadata in `RiskScore.explanation`, and `backend/docs/SCORING_CALIBRATION.md` (explaining the `50.85` / `P3` worked example for unenriched CVSS 9.8 staging findings).
  - Phase 6 (ML Pipeline): **Placeholder Ready & Release-Gate Hardened (Phase 5)** — Frozen `v1.0` feature contract (`ml/features.py`), plug-in `BaseRiskPredictor` / `PlaceholderPredictor` / `ArtifactRiskPredictor` + `load_model_artifact()` + `verify_ml_artifact_release()` (`ml/predict.py`) with SHA-256 checksum, path-traversal, and finite `[0.0, 1.0]` probability gates, `ML_ENABLED=false` default, `ML_REQUIRE_CHECKSUM=false` dev default, graceful fallback (`ml_status="placeholder_no_artifact"`), and staging checklist in `ml/artifacts/README.md`.
  - Phase 7 (Bounded Agent Layer & Workflows): **Completed & Release-Gate Hardened (Phase 5)** — Central `orchestrator.py` + Agents 01–03 strictly deterministic (`llm_used=False`). Agents 04–05 enforce `invoke_llm_bounded()` (`extra="forbid"` Pydantic schemas, timeout, token/char budget, grounded-citation subset check, unsafe-directive regex guardrail) with deterministic fallback and HITL approval gates.
  - Phase 8 (Validation & Deploy): **All 5 Hardening Phases Complete Locally** — GitHub Actions CI `.github/workflows/backend-ci.yml`, bounded retry/backoff + DLQ workers, secret-redacting log filter, `GET /api/v1/diagnostics`, `BACKUP_AND_RECOVERY.md`, `SCORING_CALIBRATION.md`, and **33 passing tests (0 warnings, 87% coverage)**. Live Docker Compose host rehearsal and staging deploy remain.

### Active Assumptions & Environment Notes
- The pre-existing root `.venv` contains core runtime and dev deps (`fastapi`, `sqlalchemy`, `psycopg`, `alembic`, `bcrypt`, `python-jose`, `httpx`, `pytest`, `pytest-cov`, `ruff`). It does **not** yet include optional ML/queue packages (`redis`, `numpy`, `pandas`, `scikit-learn`, `xgboost`, `lightgbm`, `shap`, `joblib`, `langgraph`), which are documented in `backend/requirements-ml.txt` (and `redis` in `backend/requirements.txt`).
- **Repo Hygiene / Cleanup Candidates (NOT deleted — awaiting user confirmation):**
  - `services/api/.venv` (~**127.2 MB**, created `2026-12-12 11:15` before the root `.venv`) exists but is **unreferenced** anywhere in `backend/`, `README.md`, `IMPLEMENTATION.md`, or `SESSION_LOG.md`.
  - Pre-existing empty scaffolding under `services/`, `apps/`, `docs/`, `infra/`, `tests/` remains untouched; active implementation lives in `backend/`.
- External threat-intel HTTP calls (`ENRICHMENT_LIVE_HTTP_ENABLED`), ML (`ML_ENABLED`), and LLM calls (`LLM_ENABLED`) all default to `false` for deterministic, air-gapped, safe execution.

---

## 2. File Inventory

| Path | Responsibility |
|---|---|
| `backend/app/main.py` | FastAPI entrypoint, CORS, v1 router mounting, `/health`, `/workflows/*`, `/audit-logs*` |
| `backend/app/config.py` | Pydantic Settings config (DB, Redis, JWT, enrichment, ingestion, ML, LLM flags) |
| `backend/app/database/session.py` | SQLAlchemy 2.0 engine/session factory (PG prod + SQLite FK-enforced tests) |
| `backend/app/database/models.py` | All 18 ORM tables & enums (portable UUID strings + JSON) |
| `backend/app/database/schemas.py` | Pydantic v2 request/response schemas across all domains |
| `backend/app/database/migrations/env.py` | Alembic environment bound to `settings.database_url` and `Base.metadata` |
| `backend/app/database/migrations/script.py.mako` | Alembic revision template |
| `backend/app/database/migrations/versions/0001_initial_schema.py` | Initial schema migration creating all ORM tables |
| `backend/app/security/auth.py` | Direct `bcrypt` password hashing + HS256 JWT creation/decoding with tenant/role claims |
| `backend/app/security/authorization.py` | RBAC `Permission` enum & role matrix (`admin`, `security_manager`, `analyst`, `asset_owner`, `viewer`) |
| `backend/app/security/tenant_scope.py` | `TenantContext`, query scoping predicate, `get_scoped_or_404`, cross-tenant guard |
| `backend/app/security/audit.py` | Append-only SHA-256 hash-chained `AuditLog` writer + integrity verifier |
| `backend/app/security/rate_limit.py` | Redis-backed (with in-memory sliding-window fallback) login rate-limit / brute-force guard |
| `backend/app/api/deps.py` | FastAPI Bearer auth dependency + `require_perm` RBAC dependency factory |
| `backend/app/api/auth.py` | `/auth/register`, `/auth/login`, `/auth/me`, `/auth/users` |
| `backend/app/api/assets.py` | CRUD & search for `/assets` |
| `backend/app/api/ingestion.py` | `/scanner-sources`, `/ingestions`, `/ingestions/upload`, `/brief`, `/quarantine` |
| `backend/app/api/findings.py` | `/findings`, `/{id}`, `/{id}/enrich`, `/{id}/decisions` (HITL overrides/exceptions) |
| `backend/app/api/prioritization.py` | `/findings/{id}/prioritize`, `/priority-queue` |
| `backend/app/api/remediation.py` | `/remediations`, `/{id}/approve`, `PATCH /{id}`, `/{id}/create-ticket` |
| `backend/app/api/policies.py` | Versioned `/policies` listing, creation, updates |
| `backend/app/api/analytics.py` | Tenant-scoped `/analytics` dashboard snapshot builder & endpoint |
| `backend/app/api/reports.py` | `/reports` generation (Agent 05), listing, JSON/Markdown/CSV export |
| `backend/app/services/asset_service.py` | Tenant-scoped asset creation, filtering, update, audit logging |
| `backend/app/services/normalization_service.py` | Deterministic field-alias mapping, CVE/CWE/CVSS/port validation, dedup SHA-256 fingerprint |
| `backend/app/services/ingestion_service.py` | Idempotent ingestion, raw payload persistence, deduplication, quarantine, reopen logic |
| `backend/app/services/enrichment_service.py` | NVD/KEV/EPSS live HTTP or offline bundle enrichment with freshness & error tracking |
| `backend/app/services/scoring_service.py` | Single source of truth for transparent weighted baseline + optional ML score |
| `backend/app/services/remediation_service.py` | Remediation lifecycle, SLA status, HITL approval gates, evidence-checked closure |
| `backend/app/ml/features.py` | **Frozen `v1.0`** input feature contract (`FEATURE_NAMES`, `FEATURE_DEFAULTS`, `get_feature_contract()`, `build_feature_vector()`) shared with external ML team |
| `backend/app/ml/predict.py` | Plug-in predictor interface (`BaseRiskPredictor`, `PlaceholderPredictor`, `ArtifactRiskPredictor`, `load_model_artifact()`) |
| `backend/app/ml/explain.py` | Explanation plug-in interface (`BaseExplainer`, `PlaceholderExplainer`, `ShapTreeExplainerAdapter`) |
| `backend/app/ml/reference/{train,evaluate}.py` & `README.md` | Reference-only training/evaluation stubs (training owned externally by ML team) |
| `backend/app/ml/artifacts/.gitkeep` & `README.md` | Drop-in artifact directory & exact `manifest.json` / feature / output / SHAP contract |
| `backend/app/agents/contracts.py` | Guardrail constants, `LLMProvider` protocol, Pydantic handoff schemas |
| `backend/app/agents/ingestion_assistant.py` | Agent 01 (deterministic, no LLM) import/data-quality brief |
| `backend/app/agents/enrichment_assistant.py` | Agent 02 (deterministic, no LLM) threat-intel provenance/freshness brief |
| `backend/app/agents/prioritization_explainer.py` | Agent 03 (deterministic, no LLM, no scoring/training) rationale explainer |
| `backend/app/agents/remediation_assistant.py` | Agent 04 (LLM-eligible with grounded template fallback) draft remediation plan |
| `backend/app/agents/reporting_assistant.py` | Agent 05 (LLM-eligible with grounded template fallback) executive report drafter |
| `backend/app/agents/orchestrator.py` | Central permission-checked orchestrator pausing at HITL approval gate |
| `backend/app/integrations/scanner_adapters/{base,csv_adapter,json_adapter}.py` | Read-only CSV/JSON scanner export parsers |
| `backend/app/integrations/cloud_inventory/base.py` | Read-only cloud inventory connector contract & safe stub |
| `backend/app/integrations/cmdb/base.py` | Read-only CMDB lookup contract & safe stub |
| `backend/app/integrations/ticketing/base.py` | Approval-gated ticketing interface & deterministic `jira_stub` |
| `backend/app/security/logging.py` | Secret/credential redaction helpers & `RedactingFilter` (Bearer, JWT, API keys, passwords, DB URL creds) |
| `backend/app/workers/{queue,ingestion_worker,enrichment_worker}.py` | Redis/in-memory queue with bounded retries, exponential backoff, redacted DLQ, queue stats, and graceful `SIGTERM`/`SIGINT` workers |
| `backend/docs/SCORING_CALIBRATION.md` | Formula, weights, thresholds, worked `50.85` / `P3` example, and per-org calibration guide |
| `backend/docs/BACKUP_AND_RECOVERY.md` | PostgreSQL 16 backup/restore drill, WAL/PITR assumptions, Redis AOF note, and audit-chain post-restore check |
| `backend/tests/conftest.py` & 12 test modules | Pytest suite covering auth/tenancy, Phase 1 hardening, decisions/RBAC, mocked live HTTP enrichment, uploads/assets/workers, Phase 4 retry/DLQ/calibration/redaction/diagnostics, Phase 5 ML/LLM release gates, ingestion, scoring, ML plug-in, agents, remediation/reports |
| `.github/workflows/backend-ci.yml` | GitHub Actions CI running Ruff, PostgreSQL 16 Alembic `upgrade/downgrade/upgrade`, and `pytest --cov` using `backend/requirements-dev.txt` |
| `backend/alembic.ini` | Alembic CLI configuration |
| `backend/requirements.txt`, `requirements-dev.txt`, `requirements-ml.txt` | Runtime-only deps (reproducible bounds), dev/test/lint deps, and optional ML/LangGraph deps |
| `backend/pyproject.toml` | Ruff & Pytest configuration (including upstream Starlette/httpx deprecation warning filter) |
| `backend/Dockerfile`, `.dockerignore`, `docker-compose.yml`, `.env.example` | Non-root runtime image (no `--reload`, `exec uvicorn`, graceful shutdown), build exclusions, PG 16 + Redis 7 + API + worker compose stack with healthchecks, and fail-closed env template |
| `IMPLEMENTATION.md`, `SESSION_LOG.md`, `README.md` | Cross-AI handoff ledger, session audit trail, repo overview |

---

## 3. Contracts & Schemas Summary

### Database Tables (18 tables, all tenant-scoped via `organization_id` except global `vulnerabilities` & `model_versions`)
- **Identity:** `organizations`, `users` (unique per `(org, email)`, role enum, `mfa_enabled` flag)
- **Inventory & Sources:** `assets` (unique `(org, external_asset_id)`), `scanner_sources` (`config_ref` secret pointer only — no plaintext credentials)
- **Ingestion & Provenance:** `ingestion_jobs` (unique `(org, idempotency_key)`), `raw_finding_payloads` (separate immutable raw JSON + SHA-256 hash), `quarantined_records`
- **Vulnerabilities & Context:** `vulnerabilities` (canonical CVE/CWE/CPE), `findings` (unique `(org, dedup_fingerprint)`, `occurrence_count`, reopen support), `enrichment_records` (versioned via `is_current`, timestamps, `freshness_status`, `source_errors`)
- **Scoring & Policy:** `model_versions`, `risk_scores` (baseline + optional ML + effective score, confidence, missing flags, contributions, `is_current`), `policies` (versioned thresholds, SLA days, scoring weights)
- **Remediation & Governance:** `remediation_tasks` (`approval_status`, `ticket_reference`, `verification_evidence`), `analyst_decisions`, `audit_logs` (`prev_hash` / `entry_hash` SHA-256 chain per org), `workflow_runs`, `reports`

- `risk_scores` includes explicit `ml_status` (`disabled` | `placeholder_no_artifact` | `loaded`), `fallback_used`, `model_version`, `baseline_score`, `model_score`, `effective_score`.
- `ML_ENABLED` defaults to `false` in `app/config.py`. When `ML_ENABLED=true` and no valid artifact matching `v1.0` is found, `scoring_service.py` never fakes an ML prediction: it uses the transparent baseline score, sets `ml_status="placeholder_no_artifact"`, and adds `"ml_placeholder_no_artifact"` to `missing_data_flags`.
- External ML team drop-in contract is documented in `backend/app/ml/artifacts/README.md`.

### Contradiction Resolutions (Blueprint Alignment)
1. **Single Scoring Source:** Risk scoring lives strictly in `services/scoring_service.py` + `ml/predict.py`. `agents/prioritization_explainer.py` is strictly an explainer/rationale layer (no second trainer or independent scorer).
2. **LLM Boundary:** Agents 01–03 (`ingestion_assistant`, `enrichment_assistant`, `prioritization_explainer`) are **100% deterministic/service-backed** (`llm_used=False`). Only Agents 04–05 accept an optional `LLMProvider` with strict JSON schema checks and grounded template fallback.
3. **Human-in-the-Loop Gates:**
   - External ticket creation (`POST /remediations/{id}/create-ticket`) returns **403** until `approval_status == "approved"`.
   - Remediation transitions into `approved`, `in_progress`, `verified`, or `closed` return **403** until approved.
   - `verified`/`closed` transitions return **400** unless `verification_evidence` is attached.
   - `override_priority` and `sla_exception` enforce RBAC + mandatory reason + `analyst_decisions` & `audit_logs` entries.
4. **No Autonomous Action:** Explicit `FORBIDDEN_AUTONOMOUS_ACTIONS` in `agents/contracts.py`; read-only scanner export/CMDB/cloud contracts only.

### Auth & Tenancy Rules
- Bearer JWT (`HS256`) embeds `sub` (user ID), `org_id`, `role`, `typ` (`access`/`refresh`).
- Every scoped lookup uses `get_scoped_or_404` so cross-tenant IDs return `404` without leaking existence.
- `audit_logs` chains SHA-256 hashes per organization with UTC-normalized ISO timestamps.

### Core API Routes (`/api/v1`)
- `GET /health`, `GET /api/v1/health`
- `POST /auth/register`, `POST /auth/login`, `GET /auth/me`, `POST /auth/users`
- `POST/GET /assets`, `GET/PATCH /assets/{asset_id}`
- `POST/GET /scanner-sources`, `POST/GET /ingestions`, `POST /ingestions/upload`, `GET /ingestions/{job_id}`, `GET /ingestions/{job_id}/brief`, `GET /ingestions/{job_id}/quarantine`
- `GET /findings`, `GET /findings/{finding_id}`, `POST /findings/{finding_id}/enrich`, `POST /findings/{finding_id}/decisions`
- `POST /findings/{finding_id}/prioritize`, `GET /priority-queue`
- `GET/POST /policies`, `PATCH /policies/{policy_id}`
- `POST/GET /remediations`, `GET/PATCH /remediations/{task_id}`, `POST /remediations/{task_id}/approve`, `POST /remediations/{task_id}/create-ticket`
- `GET /analytics`, `POST/GET /reports`, `GET /reports/{report_id}`, `GET /reports/{report_id}/export`
- `POST /workflows/run`, `GET /workflows/{run_id}`, `GET /audit-logs`, `GET /audit-logs/verify`, `GET /diagnostics` (`VIEW_AUDIT`, tenant-scoped)

---

## 4. Test & Verification Snapshot

- **Ruff (`ruff check backend\app backend\tests`):** `All checks passed!` (0 warnings/errors).
- **Pytest (`python -m pytest backend\tests -c backend\pyproject.toml --cov=backend/app`):** **33 passed, 0 failed, 0 warnings** (**87% total coverage**; `agents/contracts.py` 99%, `agents/remediation_assistant.py` 94%, `agents/reporting_assistant.py` 100%, `ml/predict.py` 80%, `scoring_service.py` 97%, `enrichment_service.py` 95%, `api/findings.py` 94%, `config.py` 100%).
- **CI Workflow YAML (`yaml.safe_load`):** `.github/workflows/backend-ci.yml` valid (`jobs: ['lint-migrate-test']`, 6 steps).
- **Bug Caught & Fixed in Phase 3:** `POST /api/v1/ingestions/upload` previously passed `records=None` for `.json` uploads; now parses uploaded JSON via `JSONScannerAdapter().parse(text)` (returns `400` on invalid JSON). Also switched its `413` status constant to `HTTP_413_CONTENT_TOO_LARGE`.
- **Docker Compose YAML (`yaml.safe_load`):** Validated services `['postgres', 'redis', 'api', 'worker']`.
- **Docker / PostgreSQL / Alembic Smoke Status:** **Pending host execution** (CI workflow covers ephemeral PG 16 Alembic `upgrade/downgrade/upgrade` on push/PR). `docker compose` CLI remains blocked inside the agent sandbox (`Access is denied` on `C:\Users\yugpa\.docker\config.json`). Note: fresh DBs create `risk_scores.ml_status` via `0001_initial_schema.py`; any pre-existing PostgreSQL DB created before Session 002 needs a follow-up migration adding `risk_scores.ml_status VARCHAR(40) NOT NULL DEFAULT 'disabled'`.
  - Known remaining gaps:
    - Redis-connected branches in `workers/queue.py` and `security/rate_limit.py` (tested via in-memory fallback).
    - `integrations/cloud_inventory`, `integrations/cmdb` stubs.
    - `xgboost`/`lightgbm`/`shap` artifact execution paths (awaiting external ML team artifact + optional ML runtime).
    - `ml/reference/train.py` training execution is intentionally unexercised in backend tests (reference-only stub).
    - Live `docker compose up --build` against PostgreSQL 16 + Redis 7 on host.

---

## 5. Next Steps (Prioritized)

1. **Docker + PostgreSQL/Redis Smoke Test**
   - *Acceptance criteria:* `docker compose -f backend/docker-compose.yml up -d --build` starts healthy PG 16, Redis 7, API (with `alembic upgrade head`), and worker; `/health` returns 200 and full CRUD/ingestion/audit-verify works against PostgreSQL.
2. **Increase Test Coverage on Unexercised Paths (>90%)**
   - *Acceptance criteria:* Add tests for `POST /findings/{id}/decisions` (override + SLA exception + RBAC), mocked NVD/KEV/EPSS HTTP success/failure/timeout, `POST /ingestions/upload` multipart, `workers/` in-memory enqueue/dequeue, and `asset_service.update_asset`.
3. **Integrate External ML Team Artifact (When Delivered)**
   - *Acceptance criteria:* Place delivered `manifest.json` + model artifact (`model.joblib`) matching `backend/app/ml/artifacts/README.md` and frozen `v1.0` feature contract in `backend/app/ml/artifacts/`; install `backend/requirements-ml.txt`; set `ML_ENABLED=true`; verify `ml_status="loaded"`, SHAP `TreeExplainer` contributions, and scoring comparisons against baseline without changing any API routes.
4. **Implement Concrete LLM Provider Adapters (Agents 04 & 05 Only)**
   - *Acceptance criteria:* Add OpenAI/Anthropic/Gemini `LLMProvider` adapter gated by `LLM_ENABLED=true` with strict Pydantic output validation, citation verification, and fallback tests.
5. **Production Hardening & Real Connectors**
   - *Acceptance criteria:* Add MFA/TOTP flow, token refresh endpoint, rate limiting, secret-manager integration for `config_ref`, real Jira/ServiceNow ticketing adapter, and CI workflow (GitHub Actions running `ruff` + `pytest`).
6. **Frontend Integration (Next.js Dashboard)**
   - *Acceptance criteria:* Connect Next.js/TypeScript UI against `/api/v1/*` OpenAPI schema (`/openapi.json`).

---

## 6. Staging Rehearsal & Release-Gate Checklist

1. **Environment & Secrets:** Set `ENVIRONMENT=staging`, strong random `SECRET_KEY` (≥ 32 chars), `DEBUG=false`, explicit `CORS_ORIGINS` (no `*`), `ALLOW_PUBLIC_REGISTRATION=false`, and keep `ENRICHMENT_LIVE_HTTP_ENABLED=false`, `ML_ENABLED=false`, `LLM_ENABLED=false` for initial smoke.
2. **Start Stack & Migrate:** `docker compose -f backend/docker-compose.yml up -d --build` → confirm `postgres`, `redis`, `api`, and `worker` are healthy and `alembic upgrade head` completed.
3. **Core Smoke Checks:**
   - `GET /health` & `GET /api/v1/health` return `200` with security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Strict-Transport-Security`).
   - Run auth → asset → CSV/JSON ingestion → offline enrichment → baseline prioritize → remediation draft → HITL approve → ticket stub → verify closure.
   - Confirm **`GET /api/v1/audit-logs/verify`** returns `{"valid": true}` and **`GET /api/v1/diagnostics`** shows expected quarantine count, `0` dead-letter jobs, and all feature flags `false`.
4. **Optional ML Enablement Gate:** Only after ML team delivers `manifest.json` (with `artifact_sha256`) + `model.joblib`, run `verify_ml_artifact_release(require_checksum=True)` and verify `"ready": true` before setting `ML_ENABLED=true` & `ML_REQUIRE_CHECKSUM=true`.
5. **Rollback Steps:**
   - ML/LLM rollback: flip `ML_ENABLED=false` and/or `LLM_ENABLED=false` and restart `api` — reverts immediately to transparent baseline / deterministic templates.
   - Container/DB rollback: roll back image tag and restore latest verified `pg_dump -Fc` snapshot per `backend/docs/BACKUP_AND_RECOVERY.md`, then re-run `GET /api/v1/audit-logs/verify`.
