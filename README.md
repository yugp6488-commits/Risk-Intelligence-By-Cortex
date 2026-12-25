# Cortex AI Vulnerability Prioritizer

Decision-support and remediation-planning platform for authorized vulnerability management. Built as a clean, auditable **Python + FastAPI** modular monolith following the Cortex architecture and multi-agent workflow blueprints.

> **Safety Scope:** Decision-support only. No autonomous exploitation, credential use, destructive testing, or unapproved production patching. Human-in-the-loop approval gates are enforced before external ticket creation, priority overrides, SLA exceptions, and remediation state transitions.

## Tracking & Cross-AI Handoff Docs
- [IMPLEMENTATION.md](IMPLEMENTATION.md) — Current status, full file inventory, DB/API/agent contracts, test snapshot, and prioritized next steps.
- [SESSION_LOG.md](SESSION_LOG.md) — Chronological prompt, diff, and verification audit trail.

## Backend Quickstart (`backend/`)

### 1. Local Development (with existing `.venv`)
```powershell
.\.venv\Scripts\Activate.ps1
cd backend
# Install dev/test/lint deps if setting up a fresh venv: pip install -r requirements-dev.txt
ruff check app tests
pytest tests -c pyproject.toml --cov=app
uvicorn app.main:app --reload
```

### 2. Docker Compose (PostgreSQL 16 + Redis 7 + API + Worker)
```powershell
cd backend
Copy-Item .env.example .env
docker compose up --build
```
The API exposes interactive OpenAPI docs at `http://localhost:8000/docs` and health checks at `http://localhost:8000/health` and `http://localhost:8000/api/v1/health`.

### 3. Optional ML & LangGraph Stack
Install `backend/requirements-ml.txt` when training/evaluating real `xgboost` / `lightgbm` models with `shap.TreeExplainer`. Without those optional packages, the backend transparently falls back to its reproducible weighted baseline scorer and pure-Python logistic evaluation pipeline.
