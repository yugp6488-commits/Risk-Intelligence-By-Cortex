# missmatch.md — Frontend ↔ Backend Connection & Mismatch Log

> **Rule Enforced:** **Zero backend logic and zero backend routes were modified.** All fixes were applied cleanly in `Frontend_connect/` so the Next.js UI connects directly to the existing FastAPI `/api/v1/*` contract.

---

## 1. Summary of All Mismatches Found & Solved

| # | Category | Mismatch Found | Backend Reality (Unchanged) | How Solved (Frontend Side) |
|---|---|---|---|---|
| 1 | **API Client / Env** | `Frontend_connect/` had **no API client**, no `fetch()` calls, and no `NEXT_PUBLIC_API_URL` config. | FastAPI serves under `/api/v1` (default `http://127.0.0.1:8000/api/v1`) with CORS allowing `http://localhost:3000` and `http://127.0.0.1:3000`. | Created `Frontend_connect/lib/api.ts` (typed client covering existing `/api/v1/*` routes) and `Frontend_connect/.env.example`. |
| 2 | **Authentication** | No login form, token storage, `/auth/me` check, or sign-out flow existed. | All domain endpoints require `Authorization: Bearer <access_token>` from `POST /api/v1/auth/login` (`401` otherwise). Public registration is disabled (`ALLOW_PUBLIC_REGISTRATION=false`). | Added `Frontend_connect/components/auth-gate.tsx` wrapping `app/page.tsx` and `app/[section]/page.tsx`, storing JWT in `localStorage` (`cortex_access_token`), hydrating user profile via `GET /api/v1/auth/me`, and handling `401` auto-sign-out. |
| 3 | **Data Source** | All dashboard KPIs, charts, tables, and section views read hardcoded fictional arrays from `data/demo.ts` and `components/section-page.tsx`. | Live PostgreSQL-backed REST API endpoints exist across all core domains. | Wired `dashboard.tsx`, `charts.tsx`, `sidebar.tsx`, and all 11 views in `section-page.tsx` to live API calls (`data/demo.ts` left untouched as unused reference). |
| 4 | **Finding Field Names** | Frontend expected `{ cve, asset, owner, severity, score, status, age }`. | `FindingResponse` returns `{ cve_id, asset_id, scanner_severity, scanner_cvss_score, status, first_seen_at, last_seen_at, current_enrichment, current_score }` (hostname & owner live on `Asset` or `/priority-queue`). | Added backend contract types in `types/index.ts` and pure mappers in `lib/api.ts` (`mapFindingToUI`, `mapSeverity`, `mapFindingStatus`, `formatRelativeAge`) joining `GET /findings` with `GET /assets`. |
| 5 | **Severity & Status Enums** | Frontend used Title Case severities (`Critical`, `High`, `Medium`, `Low`) and 3 statuses (`Open`, `In progress`, `Resolved`). | Backend uses lowercase severities (`critical`, `high`, `medium`, `low`, `info`, `unknown`) and 7 statuses (`open`, `triaged`, `in_remediation`, `deferred`, `risk_accepted`, `verified_closed`, `reopened`). | Mapped cleanly in `lib/api.ts`; UI table displays real `rawStatus` and badge colors for all backend enum values. |
| 6 | **Status Mutation / HITL** | Frontend had a fake single-click `"Mark resolved" / "Reopen"` toggle. | **No `PATCH /api/v1/findings/{id}` route exists.** Status changes require HITL-gated `POST /api/v1/findings/{id}/decisions` (with `reason` ≥ 5 chars) or `PATCH /api/v1/remediations/{id}` (requiring approval + `verification_evidence` for `verified`/`closed`). | Replaced fake toggle with real modal actions: `Enrich` (`POST /findings/{id}/enrich`), `Prioritize` (`POST /findings/{id}/prioritize`), and `Defer` (`POST /findings/{id}/decisions` with required reason input). Remediation actions enforce `Approve` (`POST /remediations/{id}/approve`) and `Create ticket` (`POST /remediations/{id}/create-ticket`). |
| 7 | **Analytics Chart Shapes** | Charts expected hardcoded `severityData` (sum=1000), `remediationData`, `departmentData` (`critical`/`other`), and `trendData` (monthly opened vs resolved). | `GET /api/v1/analytics` returns `severity_breakdown` (lowercase keys), `open_findings`, `resolved_findings`, `priority_band_breakdown` (`P1`–`P4`), `sla_summary`, `enrichment_freshness`, `kev_listed_open_findings`, and `department_risk` (`{ department, open_findings, p1_findings }`). **No historical monthly trend endpoint exists.** | Updated `components/charts.tsx` to accept live props with honest empty states, and replaced the fake monthly `TrendChart` with a live **`PriorityBandChart`** (`P1`–`P4`) clearly noting historical monthly series isn't exposed yet. |
| 8 | **Risk Intelligence Page** | Frontend had a dedicated `Risk Intelligence` page expecting a standalone signals endpoint. | No standalone `/api/v1/risk-intelligence` route exists; signals live in `Finding.current_enrichment` + `GET /api/v1/analytics`. | Derived live `Risk Intelligence` table from `GET /api/v1/findings` (`current_enrichment`: CVSS/KEV/EPSS/`freshness_status`/`source_errors`) + `GET /api/v1/analytics`. |
| 9 | **Integrations Page** | Frontend showed mock AWS/GitHub/Jira/Okta catalog cards. | Backend exposes authorized `GET/POST /api/v1/scanner-sources`, `GET/POST /api/v1/ingestions`, and `POST /api/v1/ingestions/upload`. | Wired `Integrations` to live scanner sources & ingestion jobs, plus a real **CSV/JSON Upload** file picker calling `POST /api/v1/ingestions/upload`. |
| 10 | **Users Page (List Gap)** | Frontend expected a list of all workspace members. | Backend exposes `GET /api/v1/auth/me` and `POST /api/v1/auth/users` (**no `GET /api/v1/auth/users` list endpoint**). | Wired `Users` to `GET /api/v1/auth/me` and clearly documented the missing list endpoint (without modifying backend routes). |
| 11 | **Settings / Activity Feed** | Frontend showed fake workspace settings & mock team activity names. | Backend exposes `GET /api/v1/health`, `GET /api/v1/diagnostics` (`VIEW_AUDIT`), and `GET /api/v1/audit-logs` (`VIEW_AUDIT`). No generic settings PATCH endpoint exists. | Wired `Settings` to live health/feature-flag/queue/quarantine/audit-chain diagnostics and `Recent activity` to `GET /api/v1/audit-logs` (gracefully handling `403` for roles without `VIEW_AUDIT`). |
| 12 | **Sidebar Identity** | Hardcoded `"Acme Corporation"` and `"Cortex / Security admin"`. | Authenticated user profile provides `{ full_name, email, role, organization_id }`. | Updated `components/sidebar.tsx` and header profile menu to render live authenticated user details and sign-out action. |

---

## 2. Exact Frontend Route → Backend Endpoint Map

| Frontend Route | Backend Endpoint(s) Used |
|---|---|
| Auth Gate (all routes) | `POST /api/v1/auth/login`, `GET /api/v1/auth/me` |
| `/` (Overview) | `GET /api/v1/analytics`, `GET /api/v1/findings`, `GET /api/v1/assets`, `GET /api/v1/priority-queue`, `GET /api/v1/audit-logs`, `POST /api/v1/reports` |
| `/asset-inventory` | `GET /api/v1/assets` |
| `/vulnerability-findings` | `GET /api/v1/findings`, `GET /api/v1/assets`, `POST /api/v1/findings/{id}/enrich`, `POST /api/v1/findings/{id}/prioritize`, `POST /api/v1/findings/{id}/decisions` |
| `/priority-queue` | `GET /api/v1/priority-queue` |
| `/risk-intelligence` | `GET /api/v1/findings` (`current_enrichment`), `GET /api/v1/analytics` |
| `/remediation-center` | `GET /api/v1/remediations`, `POST /api/v1/remediations/{id}/approve`, `POST /api/v1/remediations/{id}/create-ticket` |
| `/policies-sla` | `GET /api/v1/policies` |
| `/integrations` | `GET /api/v1/scanner-sources`, `GET /api/v1/ingestions`, `POST /api/v1/ingestions/upload` |
| `/analytics` | `GET /api/v1/analytics` |
| `/reports` | `GET /api/v1/reports`, `POST /api/v1/reports`, `GET /api/v1/reports/{id}/export` |
| `/users` | `GET /api/v1/auth/me` *(note: `POST /api/v1/auth/users` available in `lib/api.ts`; no `GET /auth/users` route)* |
| `/settings` | `GET /api/v1/health`, `GET /api/v1/diagnostics` *(graceful `403` handling without `VIEW_AUDIT`)* |

---

## 3. Files Created / Modified

### Added
- `missmatch.md` (this report)
- `Frontend_connect/.env.example`
- `Frontend_connect/lib/api.ts`
- `Frontend_connect/components/auth-gate.tsx`

### Modified
- `Frontend_connect/types/index.ts`
- `Frontend_connect/components/charts.tsx`
- `Frontend_connect/components/sidebar.tsx`
- `Frontend_connect/components/dashboard.tsx`
- `Frontend_connect/components/section-page.tsx`
- `Frontend_connect/app/page.tsx`
- `Frontend_connect/app/[section]/page.tsx`

### Backend Files Modified
- **None (0 files changed — backend logic and routes preserved 100%).**

---

## 4. Backend Gaps Intentionally Left Untouched (Per Constraint)

These endpoints do not exist in the backend and were **not** added because backend routes/logic were frozen:
1. `GET /api/v1/auth/users` (list organization members)
2. Historical monthly opened-vs-resolved trend endpoint (used instead: live `priority_band_breakdown`)
3. Standalone `GET /api/v1/risk-intelligence` endpoint (derived cleanly from `/findings` + `/analytics`)
4. Generic workspace `PATCH /api/v1/settings` endpoint (`Settings` displays live `/health` + `/diagnostics`)
5. Direct `PATCH /api/v1/findings/{id}` shortcut (intentionally replaced by audited HITL `/decisions` and `/remediations`)

---

## 5. Repo Hygiene Notes (Observed, Not Deleted)

- Old `Frontend/` folder was replaced by `Frontend_connect/` (shows `D Frontend/...` and `?? Frontend_connect/` in `git status`).
- `Frontend_connect/.git` exists as a nested Git directory inside the root repo `.git` — remove only after confirming it has no unique commits you need.
- Root `.gitignore` is currently empty — populate it before committing so `node_modules/`, `.next/`, `.venv/`, and `.env.local` stay untracked.

---

## 6. Verification

- **Backend untouched:** `git diff --stat backend/` returned **0 modified files**.
- **Frontend TypeScript:** `Frontend_connect\node_modules\.bin\tsc.cmd --noEmit` → **Exit code 0 (0 errors)**. *(Made the 7 new backend-metadata fields optional on `Finding` in `types/index.ts` so unused `data/demo.ts` remains type-clean without modifying it.)*
