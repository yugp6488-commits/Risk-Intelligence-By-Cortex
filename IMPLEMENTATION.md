# IMPLEMENTATION.md — Cortex AI Vulnerability Prioritizer

> **Cross-AI Handoff & Progress Ledger**
> Designed so any AI assistant (Claude, ChatGPT, Gemini Enterprise) or engineer can understand the backend architecture, contracts, verification status, and next steps **without reading the full codebase**.

---

## 1. Current Status & Last Update

- **Last Updated:** `2026-12-25T17:15+05:30`
- **Active Branch / Repo Root:** `e:\cortex-risk-intelligence` (new modular monolith created under `backend/`)
- **Roadmap Status (8-Phase Architecture Blueprint):**
  - Phase 1 (Discovery & Contracts): **Completed** — blueprint contradictions resolved, typed Pydantic/ORM/agent contracts defined.
  - Phase 2 (Foundation): **Completed** — FastAPI skeleton, SQLAlchemy 2.0 ORM, Alembic `0001_initial_schema`, bcrypt/JWT auth, RBAC, tenant scoping, hash-chained audit logger, `Dockerfile` & `docker-compose.yml` (PostgreSQL 16 + Redis 7).
  - Phase 3 (Ingestion & Normalization): **Completed** — CSV/JSON adapters, idempotency keys, SHA-256 deduplication, separate `raw_finding_payloads` provenance, `quarantined_records`, auto-created asset missing-context flags.
  - Phase 4 (Enrichment): **Completed (offline-safe default)** — NVD/CISA KEV/EPSS live HTTP adapters behind `ENRICHMENT_LIVE_HTTP_ENABLED=false`, offline `override_intel` bundle support, freshness timestamps, explicit missing-data flags & source errors.
  - Phase 5 (Baseline Scoring): **Completed** — Transparent weighted baseline scorer (`services/scoring_service.py`), versioned policy weights/thresholds, confidence indicators, priority queue endpoint.
  - Phase 6 (ML Pipeline): **Completed (runtime fallback verified)** — Feature engineering (`ml/features.py`), chronological split trainer (`ml/train.py`) requiring `label_source_verified=True`, pure-Python evaluation metrics (`ml/evaluate.py`), versioned inference (`ml/predict.py`), SHAP + exact additive explanation (`ml/explain.py`).
  - Phase 7 (Bounded Agent Layer & Workflows): **Completed** — Central `orchestrator.py` + Agents 01–05 with strict LLM boundaries and HITL approval gates before ticket creation, priority overrides, SLA exceptions, and remediation transitions.
  - Phase 8 (Validation & Deploy): **In Progress** — Unit/integration tests & Ruff pass locally on SQLite; live PostgreSQL/Redis Docker integration, XGBoost/LightGBM/SHAP runtime training, load testing, and staging deployment remain.

### Active Assumptions & Environment Notes
- The pre-existing `.venv` contains core backend deps (`fastapi`, `sqlalchemy`, `psycopg`, `alembic`, `bcrypt`, `python-jose`, `httpx`, `pytest`, `pytest-cov`, `ruff`). It does **not** yet include optional ML/queue packages (`redis`, `numpy`, `pandas`, `scikit-learn`, `xgboost`, `lightgbm`, `shap`, `joblib`, `langgraph`), which are documented in `backend/requirements-ml.txt` (and `redis` in `backend/requirements.txt`).
- Pre-existing empty scaffolding under `services/`, `apps/`, `docs/`, `infra/`, `tests/` was left untouched for safety; active implementation lives in `backend/`.
- External threat-intel HTTP calls (`ENRICHMENT_LIVE_HTTP_ENABLED`) and LLM calls (`LLM_ENABLED`) default to `false` for deterministic, air-gapped, safe execution.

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
| `backend/app/ml/features.py` | Versioned `v1.0` numeric feature vector builder + explicit missing-data flags |
| `backend/app/ml/evaluate.py` | Pure-Python `precision@K`, `recall@K`, `pr_auc`, `brier_score`, CVSS baseline & subgroup metrics |
| `backend/app/ml/train.py` | Chronological split trainer (`xgboost`/`lightgbm`/pure-Python logistic fallback) with label guard |
| `backend/app/ml/predict.py` | Versioned model artifact loader & inference adapter |
| `backend/app/ml/explain.py` | SHAP `TreeExplainer` adapter + exact linear/additive fallback contributions |
| `backend/app/ml/artifacts/.gitkeep` & `README.md` | Model artifact directory & manifest schema documentation |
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
| `backend/app/workers/{queue,ingestion_worker,enrichment_worker}.py` | Redis queue with in-memory fallback & worker loops |
| `backend/tests/conftest.py` & 6 test modules | Pytest suite covering auth/tenancy, ingestion, enrichment/scoring, ML, agents/guardrails, remediation/reports |
| `backend/alembic.ini` | Alembic CLI configuration |
| `backend/requirements.txt` & `requirements-ml.txt` | Core backend & optional ML/LangGraph dependencies |
| `backend/pyproject.toml` | Ruff & Pytest configuration |
| `backend/Dockerfile`, `docker-compose.yml`, `.env.example` | Non-root container image + PG 16 + Redis 7 + API + worker compose stack |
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
- `POST /workflows/run`, `GET /workflows/{run_id}`, `GET /audit-logs`, `GET /audit-logs/verify`

---

## 4. Test & Verification Snapshot

- **Ruff (`ruff check app tests`):** `All checks passed!` (0 warnings/errors).
- **Pytest (`pytest backend/tests --cov=backend/app`):** **13 passed, 0 failed** in 3.56s (**82% total coverage**).
  - 100% coverage on `config.py`, `models.py`, `schemas.py`, `authorization.py`, `api/prioritization.py`, `agents/contracts.py`, `agents/enrichment_assistant.py`, `agents/ingestion_assistant.py`.
  - Lower coverage / untested areas (known gaps):
    - Live HTTP enrichment branches in `enrichment_service.py` (52% — tested offline + override bundle; live NVD/KEV/EPSS need mocked HTTP unit tests).
    - `workers/queue.py`, `workers/ingestion_worker.py`, `workers/enrichment_worker.py` (0% — unit tests pending).
    - `api/findings.py` `decisions` endpoint (override_priority / sla_exception routes not yet directly hit by API test).
    - `integrations/cloud_inventory`, `integrations/cmdb` stubs (0%).
    - `xgboost`/`lightgbm`/`shap` branches in `ml/train.py`, `ml/predict.py`, `ml/explain.py` (only pure-Python fallback exercised because optional ML packages aren't installed in `.venv`).
    - Alembic `upgrade head` / `downgrade base` not yet run against live PostgreSQL 16 (Docker daemon not probed).
    - Minor deprecation warning: Starlette `TestClient` emits `StarletteDeprecationWarning` regarding `httpx` vs `httpx2`.

---

## 5. Next Steps (Prioritized)

1. **Docker + PostgreSQL/Redis Smoke Test**
   - *Acceptance criteria:* `docker compose -f backend/docker-compose.yml up -d --build` starts healthy PG 16, Redis 7, API (with `alembic upgrade head`), and worker; `/health` returns 200 and full CRUD/ingestion/audit-verify works against PostgreSQL.
2. **Increase Test Coverage on Unexercised Paths (>90%)**
   - *Acceptance criteria:* Add tests for `POST /findings/{id}/decisions` (override + SLA exception + RBAC), mocked NVD/KEV/EPSS HTTP success/failure/timeout, `POST /ingestions/upload` multipart, `workers/` in-memory enqueue/dequeue, and `asset_service.update_asset`.
3. **Install Optional ML Stack & Validate Real XGBoost/LightGBM/SHAP**
   - *Acceptance criteria:* Install `backend/requirements-ml.txt` in a dedicated env/container; train on an audited historical dataset (or documented benchmark), verify `TreeExplainer` SHAP contributions and ML vs CVSS/weighted-baseline metrics in `ModelVersion`.
4. **Implement Concrete LLM Provider Adapters (Agents 04 & 05 Only)**
   - *Acceptance criteria:* Add OpenAI/Anthropic/Gemini `LLMProvider` adapter gated by `LLM_ENABLED=true` with strict Pydantic output validation, citation verification, and fallback tests.
5. **Production Hardening & Real Connectors**
   - *Acceptance criteria:* Add MFA/TOTP flow, token refresh endpoint, rate limiting, secret-manager integration for `config_ref`, real Jira/ServiceNow ticketing adapter, and CI workflow (GitHub Actions running `ruff` + `pytest`).
6. **Frontend Integration (Next.js Dashboard)**
   - *Acceptance criteria:* Connect Next.js/TypeScript UI against `/api/v1/*` OpenAPI schema (`/openapi.json`).
