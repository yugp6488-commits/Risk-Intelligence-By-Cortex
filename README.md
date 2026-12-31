<div align="center">

# Cortex AI Vulnerability Prioritizer (PRIORIS)

**AI-assisted vulnerability intelligence, risk prioritization, and human-approved remediation planning.**

*Detect → Understand → Enrich → Prioritize → Remediate → Report*

![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-Modular%20Monolith-009688?logo=fastapi&logoColor=white)
![Next.js](https://img.shields.io/badge/Next.js-15-000000?logo=nextdotjs&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Redis](https://img.shields.io/badge/Redis-7-DC382D?logo=redis&logoColor=white)
![Safety](https://img.shields.io/badge/Safety-HITL%20Gated-22a06b)

---

### 🌐 Live Links

| Destination | Link |
|---|---|
| **Product Website** *(public overview & showcase)* | [**Visit Cortex Website →**](https://YOUR-WEBSITE-URL-HERE) |
| **PRIORIS Dashboard** *(web app)* | [**Launch Dashboard →**](https://YOUR-DASHBOARD-URL-HERE) · Local: `http://localhost:3000` |
| **Interactive API Docs** *(Swagger UI)* | Local: `http://127.0.0.1:8000/docs` |
| **API Health Check** | Local: `http://127.0.0.1:8000/api/v1/health` |

> *Replace `YOUR-WEBSITE-URL-HERE` and `YOUR-DASHBOARD-URL-HERE` with your deployed marketing/site and dashboard URLs.*

</div>

---

## Overview

Organizations routinely face more scanner findings than security teams can patch immediately. Raw CVSS severity alone ignores **internet exposure, asset criticality, known exploitation evidence (CISA KEV), EPSS probability, business impact, and compensating controls**.

**Cortex AI Vulnerability Prioritizer** brings these signals together in one auditable platform:
1. **Authorized Ingestion & Quarantine** — Imports CSV/JSON scanner exports and parses PyPI/npm/Maven dependency manifests (`parsers.py`), preserves immutable raw payloads separately from normalized findings, deduplicates with SHA-256 fingerprints, and quarantines invalid rows for review.
2. **Threat-Intelligence Enrichment** — Attaches CVSS/NVD, CISA KEV, EPSS, and asset context with explicit source timestamps, `freshness_status`, `source_errors`, and missing-data flags.
3. **Explainable Risk Prioritization** — Ships with a deterministic, transparent weighted baseline (`baseline-weighted-v1.0`) and a clean **plug-in ML contract** (`ml/features.py` frozen `v1.0` + `manifest.json` + SHA-256 release gate) ready for external XGBoost/LightGBM + SHAP models.
4. **Bounded Multi-Agent Workflow** — Agents 01–03 (ingestion, enrichment, prioritization explanation) are strictly deterministic (`llm_used=False`). Agents 04–05 (remediation drafting, executive reporting) use strict Pydantic schema validation, citation checks, timeout/token bounds, and deterministic fallbacks.
5. **Human-in-the-Loop Remediation & Audit Trail** — Requires explicit human approval before external ticket creation, priority overrides, SLA exceptions, and remediation closures (with verification evidence). Every action is recorded in a per-organization **SHA-256 hash-chained audit log** (`/api/v1/audit-logs/verify`).

> **Safety Scope:** Decision-support and remediation-planning platform only. No autonomous exploitation, credential use, destructive testing, or unapproved production patching.

---

## Architecture & Repository Structure

```text
cortex-risk-intelligence/
├── backend/              # FastAPI modular monolith, ORM, Alembic, ML plug-in, agents, workers, tests
│   ├── app/
│   │   ├── api/          # REST routers (/api/v1/*)
│   │   ├── agents/       # Central orchestrator + bounded Agents 01–05
│   │   ├── database/     # SQLAlchemy 2.0 models (18 tables), schemas, Alembic migrations
│   │   ├── integrations/ # Read-only scanner adapters (CSV/JSON/manifest/providers) & stubs
│   │   ├── ml/           # Frozen v1.0 feature contract & plug-in predictor/explainer
│   │   ├── security/     # bcrypt/JWT auth, RBAC, tenant scoping, audit chain, rate limit, redaction
│   │   ├── services/     # Asset, normalization, ingestion, enrichment, scoring, remediation
│   │   └── workers/      # Redis/in-memory queue with retries, backoff, DLQ & graceful shutdown
│   ├── docs/             # BACKUP_AND_RECOVERY.md, SCORING_CALIBRATION.md
│   ├── tests/            # Pytest suite (33 passing tests)
│   ├── Dockerfile
│   ├── docker-compose.yml
│   ├── .env.example
│   ├── requirements.txt
│   ├── requirements-dev.txt
│   └── requirements-ml.txt
├── frontend/             # Next.js 15 + React + TypeScript + Tailwind + Recharts dashboard
│   ├── app/              # App Router pages (/, /[section])
│   ├── components/       # AuthGate, Dashboard, SectionPage, Charts, Sidebar
│   ├── lib/api.ts        # Typed API client connected to /api/v1/*
│   ├── types/            # Backend contract & UI types
│   └── .env.example
├── .github/workflows/    # backend-ci.yml (Ruff + PG16 Alembic + pytest) & update-readme.yml
├── DONE.md               # Completed backend summary & team handoff
├── IMPLEMENTATION.md     # Cross-AI handoff ledger & staging checklist
├── SESSION_LOG.md        # Chronological prompt & verification audit trail
├── missmatch.md          # Frontend ↔ Backend alignment & mismatch log
└── LICENSE
```

---

## Security & Production Hardening

- **Fail-closed defaults:** `ALLOW_PUBLIC_REGISTRATION=false`, `ENRICHMENT_LIVE_HTTP_ENABLED=false`, `ML_ENABLED=false`, and `LLM_ENABLED=false`.
- **Fail-fast config validation:** Non-dev startup rejects weak/placeholder `SECRET_KEY`, `DEBUG=true`, or empty/wildcard `CORS_ORIGINS`.
- **Auth, RBAC & tenant isolation:** `bcrypt` + HS256 JWT, login rate limiting (`429` + `Retry-After`), role-checked mutations across all routes, and strict `organization_id` scoping (`404` on cross-tenant lookups).
- **HTTP & log hygiene:** Security headers + HSTS, `413` body-size guards, and global secret/token/credential log redaction.
- **Durability & CI:** Non-root Docker images (no `--reload`, graceful shutdown), PostgreSQL 16 + Redis 7 Compose stack, backup/PITR runbook, and GitHub Actions CI.

---

## Quickstart

### 1. Backend (Docker Compose — recommended)
```powershell
cd backend
Copy-Item .env.example .env
# Set strong SECRET_KEY / database credentials for non-dev environments
docker compose up -d --build
```
- API Health: `http://127.0.0.1:8000/api/v1/health`
- Swagger Docs: `http://127.0.0.1:8000/docs`

### 2. Backend (Local Development with `.venv`)
```powershell
.\.venv\Scripts\Activate.ps1
cd backend
# Fresh venv install: pip install -r requirements-dev.txt
ruff check app tests
pytest tests -c pyproject.toml
uvicorn app.main:app --reload
```

### 3. Frontend (Next.js Dashboard)
```powershell
cd frontend
Copy-Item .env.example .env.local
# Default: NEXT_PUBLIC_API_URL=http://127.0.0.1:8000/api/v1
npm install
npm run dev
```
- Dashboard: `http://localhost:3000`

### 4. Optional ML Stack
Install `backend/requirements-ml.txt` only when delivering or running a real `xgboost`/`lightgbm` + `shap` model artifact. See [backend/app/ml/artifacts/README.md](backend/app/ml/artifacts/README.md) for the drop-in contract.

---

## Documentation & Team Handoff

- [DONE.md](DONE.md) — Executive completion summary for Frontend, DB/Ops, and ML teams
- [IMPLEMENTATION.md](IMPLEMENTATION.md) — Full architecture ledger, file inventory, contracts, and staging checklist
- [SESSION_LOG.md](SESSION_LOG.md) — Prompt, diff, and verification audit trail
- [missmatch.md](missmatch.md) — Frontend ↔ Backend endpoint/schema mismatch log
- [backend/docs/SCORING_CALIBRATION.md](backend/docs/SCORING_CALIBRATION.md) — Baseline formula, weights, and `50.85` / `P3` worked example
- [backend/docs/BACKUP_AND_RECOVERY.md](backend/docs/BACKUP_AND_RECOVERY.md) — PostgreSQL 16 backup, restore drill, and PITR runbook
- [backend/app/ml/artifacts/README.md](backend/app/ml/artifacts/README.md) — Frozen `v1.0` ML artifact drop-in contract

---

## Repository Status (Auto-Updated)

<!-- AUTO-STATUS:START -->
- **Branch:** `main`
- **Latest Commit:** `278a17d`
- **Workflow Run:** `#52930680528`

### Recent Changes
- `278a17d` Bud fix (Yug)
- `737c8e7` Bud fix (Yug)
- `9b97f76` Frontend files (Yug)
- `7778972` Try to test the action (Yug)
- `3baffbe` Fill the gaps for the production grade softwere (Yug)
<!-- AUTO-STATUS:END -->
