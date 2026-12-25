"""Append-only, hash-chained audit logger for Cortex actions and agent runs."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC
from typing import Any

from sqlalchemy.orm import Session

from app.database.models import AuditLog, utcnow

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    prev_hash: str,
    organization_id: str,
    actor_id: str | None,
    actor_type: str,
    action: str,
    resource_type: str,
    resource_id: str | None,
    outcome: str,
    details: dict[str, Any],
    timestamp_iso: str,
) -> str:
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "organization_id": organization_id,
            "actor_id": actor_id,
            "actor_type": actor_type,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "outcome": outcome,
            "details": details,
            "timestamp": timestamp_iso,
        },
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    *,
    organization_id: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    actor_id: str | None = None,
    actor_type: str = "user",
    outcome: str = "success",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append a tamper-evident audit entry chained to the org's previous entry."""
    last = (
        db.query(AuditLog)
        .filter(AuditLog.organization_id == organization_id)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .first()
    )
    prev_hash = last.entry_hash if last is not None else GENESIS_HASH
    payload_details = details or {}
    ts = utcnow()
    entry_hash = _compute_entry_hash(
        prev_hash=prev_hash,
        organization_id=organization_id,
        actor_id=actor_id,
        actor_type=actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        details=payload_details,
        timestamp_iso=ts.isoformat(),
    )
    entry = AuditLog(
        organization_id=organization_id,
        actor_id=actor_id,
        actor_type=actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        details=payload_details,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=ts,
    )
    db.add(entry)
    db.flush()
    return entry


def verify_audit_chain(db: Session, organization_id: str) -> dict[str, Any]:
    """Verify hash-chain integrity for an organization's audit log."""
    entries = (
        db.query(AuditLog)
        .filter(AuditLog.organization_id == organization_id)
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        .all()
    )
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries):
        if entry.prev_hash != expected_prev:
            return {"valid": False, "broken_at_index": idx, "entry_id": entry.id}
        ts = (
            (entry.created_at if entry.created_at.tzinfo else entry.created_at.replace(tzinfo=UTC)).isoformat()
            if entry.created_at
            else ""
        )
        recomputed = _compute_entry_hash(
            prev_hash=entry.prev_hash,
            organization_id=entry.organization_id,
            actor_id=entry.actor_id,
            actor_type=entry.actor_type,
            action=entry.action,
            resource_type=entry.resource_type,
            resource_id=entry.resource_id,
            outcome=entry.outcome,
            details=entry.details or {},
            timestamp_iso=ts,
        )
        if recomputed != entry.entry_hash:
            return {"valid": False, "broken_at_index": idx, "entry_id": entry.id}
        expected_prev = entry.entry_hash
    return {"valid": True, "checked_entries": len(entries)}
