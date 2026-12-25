# Backup, Restore & PITR Runbook (PostgreSQL 16 + Redis 7)

This runbook defines minimum durability controls for **Cortex AI Vulnerability Prioritizer** deployments using `backend/docker-compose.yml` or managed PostgreSQL 16 / Redis 7.

## 1. Recovery Objectives (Baseline Assumptions)
- **Logical backup cadence:** Daily full compressed dump (`pg_dump -Fc`), retained 30 days encrypted at rest in off-host object storage.
- **WAL archiving / PITR (Production target):** Continuous WAL archiving (`archive_mode = on`) yielding **RPO ≤ 5 min** and **RTO ≤ 30 min**.
- **Redis 7:** Append-only file (`--appendonly yes`) enabled in Compose. Queued jobs are **not** the system of record—source findings remain in `raw_finding_payloads` and `ingestion_jobs` with idempotency keys.

## 2. Logical Backup (PostgreSQL 16)
```bash
# Example against docker-compose postgres container
docker exec -t cortex-postgres \
  pg_dump -U "${POSTGRES_USER:-cortex}" -d "${POSTGRES_DB:-cortex_db}" \
  -Fc --no-owner --no-acl > "cortex_backup_$(date -u +%Y%m%dT%H%M%SZ).dump"

# Record checksum for integrity verification
sha256sum cortex_backup_*.dump > cortex_backup.sha256
```

## 3. Restore Drill (Run Quarterly into an Isolated Database)
```bash
# 1. Verify dump checksum
sha256sum -c cortex_backup.sha256

# 2. Create isolated verification database
docker exec -t cortex-postgres \
  createdb -U "${POSTGRES_USER:-cortex}" cortex_restore_test

# 3. Restore backup
docker exec -i cortex-postgres \
  pg_restore -U "${POSTGRES_USER:-cortex}" -d cortex_restore_test --exit-on-error \
  < cortex_backup_YYYYMMDDTHHMMSSZ.dump

# 4. Run Alembic revision check
DATABASE_URL="postgresql+psycopg://cortex:<pw>@localhost:5432/cortex_restore_test" \
  alembic current
```

## 4. Point-in-Time Recovery (PITR) Configuration Assumptions
For production PostgreSQL 16 (managed or self-hosted with `pgBackRest` / `WAL-G`):
1. Set `wal_level = replica`, `archive_mode = on`, and an authenticated encrypted `archive_command`.
2. Ship base backups weekly + WAL segments continuously to immutable/versioned object storage (WORM lock recommended for audit compliance).
3. To recover to timestamp `T`, restore the latest base backup prior to `T`, configure `recovery_target_time = 'YYYY-MM-DD HH:MM:SS+00'` and `recovery_target_action = 'promote'`, then verify schema and data integrity before switching traffic.

## 5. Post-Restore Integrity & Audit-Log Verification
Always verify the **append-only SHA-256 hash chain** and provenance tables immediately after restore:
1. Call `GET /api/v1/audit-logs/verify` (or `GET /api/v1/diagnostics`) for every active organization — confirm `"valid": true`.
2. Confirm `raw_finding_payloads` row counts match `findings` provenance references (`latest_raw_payload_id IS NOT NULL`).
3. Confirm dead-letter queues are empty or triaged before resuming workers (`GET /api/v1/diagnostics`).
4. Export and archive a signed copy of `GET /api/v1/audit-logs` alongside major releases/drills.
5. **Security:** Never commit `.dump` files, WAL segments, or raw exported audit logs containing tenant data into Git.
