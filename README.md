# Cortex AI Vulnerability Prioritizer

Decision-support and remediation-planning platform for authorized vulnerability management. Built as a clean monorepo with a **Python + FastAPI** modular monolith (`backend/`) and a **Next.js + TypeScript** dashboard (`frontend/`).

> **Safety Scope:** Decision-support only. No autonomous exploitation, credential use, destructive testing, or unapproved production patching. Human-in-the-loop approval gates are enforced before external ticket creation, priority overrides, SLA exceptions, and remediation state transitions.

## Repository Structure

```text
cortex-risk-intelligence/
├── backend/              # FastAPI API, SQLAlchemy ORM, Alembic, ML plug-in, agents, workers, tests
│   ├── app/
│   │   ├── api/          # REST routers (/api/v1/*)
│   │   ├── agents/       # Central orchestrator + bounded Agents 01–05
│   │   ├── database/     # Models, schemas, session, Alembic migrations
│   │   ├── integrations/ # Read-only scanner adapters (CSV/JSON/manifest) & stubs
│   │   ├── ml/           # Frozen v1.0 feature contract & placeholder plug-in interface
│   │   ├── security/     # Auth (bcrypt/JWT), RBAC, tenant scoping, audit chain, rate limit, redaction
│   │   ├── services/     # Asset, normalization, ingestion, enrichment, scoring, remediation
│   │   └── workers/      # Redis/in-memory queue with retries, backoff, DLQ & graceful shutdown
│   ├── docs/             # BACKUP_AND_RECOVERY.md, SCORING_CALIBRATION.md
│   ├── tests/            # Pytest suite (33 tests)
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
├── .github/workflows/    # backend-ci.yml (Ruff + PG16 Alembic + pytest)
├── DONE.md               # Completed backend summary & team handoff
├── IMPLEMENTATION.md     # Cross-AI handoff ledger & staging checklist
├── SESSION_LOG.md        # Chronological prompt & verification audit trail
├── missmatch.md          # Frontend ↔ Backend alignment & mismatch log
└── LICENSE
```

## Quickstart

### 1. Backend (Docker Compose — recommended)
```powershell
cd backend
Copy-Item .env.example .env
# Edit .env with strong SECRET_KEY / credentials for non-dev environments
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
Install `backend/requirements-ml.txt` only when delivering or running a real `xgboost`/`lightgbm` + `shap` artifact. See `backend/app/ml/artifacts/README.md` for the drop-in contract.
