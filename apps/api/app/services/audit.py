from __future__ import annotations
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional
import threading
from sqlalchemy import asc, case, desc, text

_AUDIT_LOCK = threading.Lock()
_AUDIT_PG_ADVISORY_KEY = 7461829301
from sqlalchemy.orm import Session
from app.models.models import AuditEvent, new_uuid
from packages.tool_adapters.base import redact_sensitive


def compute_audit_event_hash(
    prev_hash: str,
    event_id: str,
    timestamp_iso: str,
    actor: str,
    action: str,
    owner_id: Optional[str],
    project_id: Optional[str],
    target_ref: str,
    result: str,
    meta: Dict[str, Any],
) -> str:
    payload = {
        "prev_hash": prev_hash,
        "id": event_id,
        "timestamp": timestamp_iso,
        "actor": actor,
        "action": action,
        "owner_id": owner_id or "",
        "project_id": project_id or "",
        "target_ref": target_ref,
        "result": result,
        "meta": meta,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _redact_recursive(value: Any) -> Any:
    if isinstance(value, str):
        return redact_sensitive(value)
    if isinstance(value, dict):
        return {k: _redact_recursive(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_recursive(v) for v in value]
    if isinstance(value, tuple):
        return [_redact_recursive(v) for v in value]
    return value


def _seq_null_bucket():
    return case((AuditEvent.seq_no.is_(None), 0), else_=1)


def record_audit(
    db: Session,
    actor: str,
    action: str,
    owner_id: Optional[str] = None,
    project_id: Optional[str] = None,
    target_ref: str = "",
    result: str = "success",
    meta: Optional[Dict[str, Any]] = None,
) -> AuditEvent:
    safe_meta: Dict[str, Any] = _redact_recursive(meta or {})
    safe_target = redact_sensitive(target_ref)
    with _AUDIT_LOCK:
        bind = db.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _AUDIT_PG_ADVISORY_KEY})

        last_ev = (
            db.query(AuditEvent)
            .order_by(_seq_null_bucket().desc(), desc(AuditEvent.seq_no), desc(AuditEvent.timestamp), desc(AuditEvent.id))
            .first()
        )
        prev_hash = last_ev.event_hash if (last_ev and last_ev.event_hash) else "GENESIS"
        if last_ev is None:
            next_seq = 1
        elif last_ev.seq_no is not None:
            next_seq = int(last_ev.seq_no) + 1
        else:
            next_seq = db.query(AuditEvent).count() + 1

        event_id = new_uuid()
        now_dt = datetime.now(timezone.utc)
        ts_iso = now_dt.isoformat()
        ev_hash = compute_audit_event_hash(
            prev_hash=prev_hash,
            event_id=event_id,
            timestamp_iso=ts_iso,
            actor=actor,
            action=action,
            owner_id=owner_id,
            project_id=project_id,
            target_ref=safe_target,
            result=result,
            meta=safe_meta,
        )

        ev = AuditEvent(
            id=event_id,
            seq_no=next_seq,
            owner_id=owner_id,
            project_id=project_id,
            actor=actor,
            action=action,
            target_ref=safe_target,
            result=result,
            meta=safe_meta,
            prev_hash=prev_hash,
            event_hash=ev_hash,
            timestamp=now_dt,
        )
        db.add(ev)
        db.commit()
        return ev


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    """Cryptographically verify the SHA-256 hash chain across all AuditEvent rows."""
    events = (
        db.query(AuditEvent)
        .order_by(_seq_null_bucket(), asc(AuditEvent.seq_no), asc(AuditEvent.timestamp), asc(AuditEvent.id))
        .all()
    )
    if not events:
        return {"valid": True, "checked_events": 0, "broken_event_id": None, "reason": "No audit events recorded yet."}

    expected_prev = "GENESIS"
    for idx, ev in enumerate(events):
        if not ev.event_hash:
            return {
                "valid": False,
                "checked_events": idx,
                "broken_event_id": ev.id,
                "reason": "Legacy or unhashed audit event detected.",
            }
        if ev.prev_hash != expected_prev:
            return {
                "valid": False,
                "checked_events": idx,
                "broken_event_id": ev.id,
                "reason": "Hash chain link mismatch (possible deletion or reordering).",
            }
        ts = ev.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        recomputed = compute_audit_event_hash(
            prev_hash=ev.prev_hash,
            event_id=ev.id,
            timestamp_iso=ts.isoformat(),
            actor=ev.actor,
            action=ev.action,
            owner_id=ev.owner_id,
            project_id=ev.project_id,
            target_ref=ev.target_ref,
            result=ev.result,
            meta=ev.meta or {},
        )
        if recomputed != ev.event_hash:
            return {
                "valid": False,
                "checked_events": idx,
                "broken_event_id": ev.id,
                "reason": "Audit event hash mismatch (possible row tampering).",
            }
        expected_prev = ev.event_hash

    return {
        "valid": True,
        "checked_events": len(events),
        "broken_event_id": None,
        "latest_hash": expected_prev,
        "reason": "All audit events verified intact.",
    }
