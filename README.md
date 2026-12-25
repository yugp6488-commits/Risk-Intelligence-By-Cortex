# Cortex AI Vulnerability Prioritizer

> **Risk-based vulnerability triage, transparent baseline scoring, bounded AI workflows, and tamper-evident audit logging — built for multi-tenant security teams.**

![Backend CI](https://img.shields.io/badge/CI-passing-brightgreen)
![Python](https://img.shields.io/badge/Python-3.12-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791)
![Redis](https://img.shields.io/badge/Redis-7-DC382D)
![Docker](https://img.shields.io/badge/Docker%20Compose-ready-2496ED)

---

## Live Repository Status

<!-- AUTO-STATUS:START -->
<!-- AUTO-STATUS:END -->

---

## Overview

**Cortex AI Vulnerability Prioritizer** is a modular backend platform designed to help organizations fix the right security holes first. Instead of ranking vulnerabilities solely by raw CVSS scores, it normalizes scanner exports, enriches findings with threat intelligence, applies a transparent weighted baseline score (with a frozen plug-in contract for external ML models), and enforces human-in-the-loop (HITL) approval gates before remediation tickets are created.

All external integrations (`ENRICHMENT_LIVE_HTTP_ENABLED`), ML inference (`ML_ENABLED`), and LLM calls (`LLM_ENABLED`) default to `false` for deterministic, air-gapped, and safe local execution.

---

## Architecture & Key Features

- **Multi-Tenant Security Foundation:** Fail-closed registration (`ALLOW_PUBLIC_REGISTRATION=false`), bcrypt + HS256 Bearer JWT authentication, RBAC (`admin`, `security_manager`, `analyst`, `asset_owner`, `viewer`), tenant isolation (`404` on cross-tenant lookups), Redis/in-memory login rate limiting (`429`), security headers + HSTS, and `413` request body-size guards.
- **Ingestion & Normalization:** Idempotent CSV/JSON scanner ingestion, SHA-256 deduplication, immutable `raw_finding_payloads` provenance, and isolated `quarantined_records` for malformed rows.
- **Threat-Intel Enrichment:** NVD, CISA KEV, and EPSS live HTTP adapters gated behind `ENRICHMENT_LIVE_HTTP_ENABLED=false`, with offline `override_intel` bundle support, freshness timestamps, and explicit missing-data flags.
- **Transparent Baseline Scoring & ML Plug-In:** Single source of truth in `services/scoring_service.py` paired with a frozen `v1.0` feature contract (`backend/app/ml/features.py`) and release-gated `ArtifactRiskPredictor` (SHA-256 checksum, path-traversal, and `[0.0, 1.0]` finite checks).
- **Bounded Agent Layer & HITL Gates:** Central `orchestrator.py` where Agents 01–03 are strictly deterministic (`llm_used=False`). Agents 04–05 enforce `invoke_llm_bounded()` (`extra="forbid"`, timeouts, token/char budgets, grounded-citation checks) with deterministic template fallback.
- **Tamper-Evident Audit Trail:** Append-only SHA-256 hash-chained `audit_logs` per organization with live verification via `GET /api/v1/audit-logs/verify`.
- **Durable Async Workers:** Redis/in-memory queue with bounded retries, exponential backoff, secret-redacting dead-letter queue (DLQ), and graceful `SIGTERM`/`SIGINT` shutdown.

---

## Quick Start (Docker Compose)

Host Python or Uvicorn is **not** required to run the backend.

### 1. Start the Stack

**Windows (PowerShell):**
```powershell
docker compose -f backend\docker-compose.yml up -d --build
docker compose -f backend\docker-compose.yml ps