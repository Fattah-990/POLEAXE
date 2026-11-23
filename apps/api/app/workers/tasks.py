"""
POLEAXE Execution Plane Task Runner (Blueprint Section 8.6 & Lampiran A)
- Worker-side SECOND scope validation (fail-closed) before spawning any subprocess
- Streams redacted logs into job_events table for live SSE delivery
- Stores raw output artifact with SHA-256 hash
- Parses and deduplicates discovered Assets & Findings into PostgreSQL
"""
from __future__ import annotations
import hashlib
import os
import shutil
import threading
from datetime import datetime, timezone
from typing import List

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.models.models import (
    Asset,
    AssetSource,
    Evidence,
    Finding,
    FindingSource,
    Job,
    JobEvent,
    Project,
    ScopeEntry,
)
from app.services.audit import record_audit
from app.services.storage import storage_service
from app.workers.celery_app import celery_app
from packages.scope_engine.engine import ScopeBlockedError, ScopeEngine, ScopeRule
from packages.tool_adapters.base import ExecutionContext, redact_sensitive
from packages.tool_adapters.registry import get_tool_registry


class BrokerUnavailableError(RuntimeError):
    """Raised when the Celery/Redis execution broker is unreachable (fail-closed)."""


def build_scope_engine_for_project(project: Project, scopes: List[ScopeEntry], resolve_dns: bool) -> ScopeEngine:
    rules = [
        ScopeRule(
            rule_type=s.entry_type,
            value=s.value,
            is_inclusion=s.is_inclusion,
            ports=s.ports,
            protocols=s.protocols,
            expires_at=s.expires_at,
        )
        for s in scopes
    ]
    return ScopeEngine(
        rules=rules,
        authorization_valid_until=project.valid_until,
        allow_private_lab=settings.ALLOW_PRIVATE_LAB,
        resolve_dns=resolve_dns,
        allowed_lab_cidrs=settings.parsed_lab_cidrs(),
    )


def _append_event(db: Session, job_id: str, seq: int, event_type: str, payload: str) -> None:
    ev = JobEvent(
        job_id=job_id,
        seq=seq,
        event_type=event_type,
        payload=redact_sensitive(payload)[:4000],
    )
    db.add(ev)
    db.commit()


def run_job_sync(job_id: str) -> None:
    db = SessionLocal()
    seq = 1
    work_dir = os.path.join(settings.WORK_DIR_BASE, job_id)
    try:
        job = db.query(Job).filter(Job.id == job_id).first()
        if not job:
            return
        if job.status in ("Cancelled", "Blocked"):
            return

        project = db.query(Project).filter(Project.id == job.project_id).first()
        if not project or project.is_archived or project.status not in ("Draft", "Ready", "Active"):
            job.status = "Blocked"
            job.error_message = f"Project unavailable, archived, or non-executable status ({project.status if project else 'missing'})."
            job.ended_at = datetime.now(timezone.utc)
            db.commit()
            return

        scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == project.id).all()
        # WORKER-SIDE SECOND SCOPE VALIDATION (Blueprint Section 10.1 & Lampiran A)
        scope_engine = build_scope_engine_for_project(project, scopes, resolve_dns=settings.SCOPE_RESOLVE_DNS)
        registry = get_tool_registry()
        adapter = registry.get(job.tool_key)

        _append_event(db, job.id, seq, "system", "Worker acquired job. Performing worker-side scope & policy revalidation...")
        seq += 1

        try:
            validated_cfg = adapter.validate_config(
                config=job.config_json or {},
                targets=job.targets_json or [],
                scope_engine=scope_engine,
                explicit_approval=job.explicit_approval,
            )
            argv = adapter.build_argv(validated_cfg, job.targets_json or [], work_dir)
        except (ScopeBlockedError, ValueError) as exc:
            job.status = "Blocked"
            job.error_message = str(exc)
            job.ended_at = datetime.now(timezone.utc)
            db.commit()
            _append_event(db, job.id, seq, "stderr", f"BLOCKED by Worker Scope Engine: {exc}")
            record_audit(
                db,
                actor="worker",
                action="job.blocked",
                project_id=project.id,
                target_ref=job.id,
                result="blocked",
                meta={"reason": str(exc)},
            )
            return

        job.status = "Running"
        job.started_at = datetime.now(timezone.utc)
        job.progress = 10
        job.command_preview = adapter.format_command_preview(argv)
        db.commit()
        _append_event(db, job.id, seq, "status", f"Running: {job.command_preview}")
        seq += 1

        def on_log(stream: str, line: str):
            nonlocal seq
            _append_event(db, job.id, seq, stream, line)
            seq += 1

        def is_cancelled() -> bool:
            db.expire(job)
            fresh = db.query(Job.status).filter(Job.id == job.id).first()
            return bool(fresh and fresh[0] == "Cancelled")

        ctx = ExecutionContext(
            job_id=job.id,
            work_dir=work_dir,
            timeout_seconds=int(validated_cfg.get("timeout_seconds", 300)),
            on_log=on_log,
            is_cancelled=is_cancelled,
            repositories_dir=settings.REPOSITORIES_DIR,
        )

        result = adapter.execute(argv, ctx)

        # Store raw output artifact with SHA-256
        raw_blob = f"=== COMMAND ===\n{job.command_preview}\n\n=== STDOUT ===\n{result.stdout}\n\n=== STDERR ===\n{result.stderr}\n".encode("utf-8")
        raw_key = f"projects/{project.id}/jobs/{job.id}/raw_output.log"
        sha256, size_bytes = storage_service.put_bytes(raw_key, raw_blob, "text/plain")
        job.raw_output_key = raw_key

        raw_ev = Evidence(
            project_id=project.id,
            job_id=job.id,
            title=f"{adapter.name} Raw Output ({job.id[:8]})",
            evidence_type="raw_output",
            filename=f"{job.tool_key}_{job.id[:8]}.log",
            storage_key=raw_key,
            sha256=sha256,
            mime_type="text/plain",
            size_bytes=size_bytes,
            redaction_state="sanitized",
            source_tool=job.tool_key,
            notes=f"Auto-captured job output. Exit code: {result.exit_code}",
        )
        db.add(raw_ev)

        # Parse & normalize assets and findings
        parsed = adapter.parse_and_normalize(result, work_dir)
        assets_added = 0
        findings_added = 0

        # Non-DNS scope engine for fast classification of newly discovered assets
        classify_engine = build_scope_engine_for_project(project, scopes, resolve_dns=False)

        for na in parsed.get("assets", []):
            existing = (
                db.query(Asset)
                .filter(Asset.project_id == project.id, Asset.canonical_value == na.canonical_value)
                .first()
            )
            sc = classify_engine.validate(na.canonical_value)
            sc_status = "in_scope" if sc.allowed else ("excluded" if sc.matched_rule and sc.matched_rule.startswith("EXCLUDE:") else "unverified")

            if existing:
                existing.last_seen = datetime.now(timezone.utc)
                existing.scope_status = sc_status
                asset_obj = existing
            else:
                asset_obj = Asset(
                    project_id=project.id,
                    asset_type=na.asset_type,
                    canonical_value=na.canonical_value,
                    scope_status=sc_status,
                    confidence=na.confidence,
                    meta=na.metadata,
                )
                db.add(asset_obj)
                db.flush()
                assets_added += 1

            db.add(AssetSource(asset_id=asset_obj.id, job_id=job.id, source_type=job.tool_key, confidence=na.confidence))

        for nf in parsed.get("findings", []):
            dedup_raw = f"{project.id}|{nf.title.lower()}|{nf.affected_asset.lower()}|{nf.endpoint.lower()}"
            dedup_hash = hashlib.sha256(dedup_raw.encode("utf-8")).hexdigest()
            existing_f = db.query(Finding).filter(Finding.project_id == project.id, Finding.dedup_hash == dedup_hash).first()

            if existing_f:
                finding_obj = existing_f
            else:
                finding_obj = Finding(
                    project_id=project.id,
                    title=nf.title,
                    severity=nf.severity,
                    confidence=nf.confidence,
                    status="Needs Review",
                    affected_asset=nf.affected_asset or (job.targets_json[0] if job.targets_json else ""),
                    endpoint=nf.endpoint,
                    cve=nf.cve,
                    cwe=nf.cwe,
                    dedup_hash=dedup_hash,
                    description=nf.description,
                    impact=nf.impact,
                    remediation=nf.remediation,
                    references_json=nf.references,
                )
                db.add(finding_obj)
                db.flush()
                findings_added += 1

            db.add(FindingSource(finding_id=finding_obj.id, job_id=job.id, source_ref=job.tool_key))
            if nf.raw_evidence:
                ev_bytes = redact_sensitive(nf.raw_evidence).encode("utf-8")
                ev_key = f"projects/{project.id}/findings/{finding_obj.id}/evidence_{job.id[:8]}.txt"
                ev_sha, ev_size = storage_service.put_bytes(ev_key, ev_bytes, "text/plain")
                db.add(Evidence(
                    project_id=project.id,
                    finding_id=finding_obj.id,
                    job_id=job.id,
                    title=f"{adapter.name} Finding Artifact: {nf.title[:80]}",
                    evidence_type="raw_output",
                    filename=f"finding_{finding_obj.id[:8]}.txt",
                    storage_key=ev_key,
                    sha256=ev_sha,
                    mime_type="text/plain",
                    size_bytes=ev_size,
                    redaction_state="sanitized",
                    source_tool=job.tool_key,
                ))

        job.assets_found_count = assets_added
        job.findings_found_count = findings_added
        job.progress = 100
        job.ended_at = datetime.now(timezone.utc)

        if result.cancelled:
            job.status = "Cancelled"
            job.error_message = "Cancelled by operator."
        elif result.timed_out:
            job.status = "Timed Out"
            job.error_message = f"Exceeded timeout of {ctx.timeout_seconds}s."
        elif result.binary_missing or result.exit_code != 0:
            job.status = "Failed"
            job.error_message = result.stderr[:500] or f"Process exited with code {result.exit_code}"
        else:
            job.status = "Completed"

        db.commit()
        _append_event(
            db,
            job.id,
            seq,
            "status",
            f"Finished with status={job.status} (exit={result.exit_code}, duration={result.duration_seconds}s, assets=+{assets_added}, findings=+{findings_added})",
        )
        record_audit(
            db,
            actor="worker",
            action=f"job.{job.status.lower().replace(' ', '_')}",
            project_id=project.id,
            target_ref=job.id,
            result="success" if job.status == "Completed" else "failed",
            meta={"tool": job.tool_key, "assets_added": assets_added, "findings_added": findings_added},
        )
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
        db.close()


@celery_app.task(name="poleaxe.execute_job", bind=True)
def execute_job_task(self, job_id: str) -> None:
    run_job_sync(job_id)


def dispatch_job(job_id: str) -> str:
    """
    Dispatch job to isolated Celery execution worker (F-08).
    Fail-closed when broker is unreachable: NEVER silently fall back to running tools inside API container.
    """
    mode = settings.EXECUTION_MODE.lower().strip()
    if mode == "celery":
        try:
            async_res = execute_job_task.delay(job_id)
            return str(async_res.id)
        except Exception as exc:
            raise BrokerUnavailableError(
                f"Execution broker (Redis/Celery) is unavailable (fail-closed): {exc}"
            ) from exc

    if mode == "local_thread" and settings.ENVIRONMENT.lower() in ("development", "testing"):
        t = threading.Thread(target=run_job_sync, args=(job_id,), daemon=True)
        t.start()
        return f"local-thread-{job_id[:8]}"

    raise BrokerUnavailableError(
        f"Execution mode '{mode}' is not permitted in environment '{settings.ENVIRONMENT}'."
    )
