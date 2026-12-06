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
import time
from datetime import datetime, timezone
from typing import List

import contextlib
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import SessionLocal
from app.models.models import (
    Asset,
    AssetSource,
    AuthProfile,
    Evidence,
    Finding,
    FindingSource,
    Job,
    JobEvent,
    Project,
    ScopeEntry,
)
from app.services.audit import record_audit
from app.services.egress_client import register_egress_session, revoke_egress_session
from app.services.notifier import send_job_alert
from app.services.storage import storage_service
from app.vault.auth_vault import decrypt_auth_profile_record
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


class _EventBatcher:
    """Buffers JobEvent rows and flushes in batches to prevent DB commit storms on large scans."""

    def __init__(self, db: Session, job_id: str, batch_size: int = 40, flush_interval_sec: float = 0.5) -> None:
        self.db = db
        self.job_id = job_id
        self.batch_size = batch_size
        self.flush_interval_sec = flush_interval_sec
        self.extra_secrets: list[str] = []
        self._pending: list[JobEvent] = []
        self._last_flush = time.monotonic()

    def add(self, seq: int, event_type: str, payload: str, force_flush: bool = False) -> None:
        self._pending.append(
            JobEvent(
                job_id=self.job_id,
                seq=seq,
                event_type=event_type,
                payload=redact_sensitive(payload, self.extra_secrets)[:4000],
            )
        )
        now = time.monotonic()
        if force_flush or len(self._pending) >= self.batch_size or (now - self._last_flush) >= self.flush_interval_sec:
            self.flush()

    def flush(self) -> None:
        if not self._pending:
            return
        for ev in self._pending:
            self.db.add(ev)
        self._pending.clear()
        self._last_flush = time.monotonic()
        self.db.commit()


def _append_event(db: Session, job_id: str, seq: int, event_type: str, payload: str) -> None:
    batcher = _EventBatcher(db, job_id, batch_size=1)
    batcher.add(seq, event_type, payload, force_flush=True)


CHUNKABLE_TOOL_SIZES: dict[str, int] = {
    "httpx": 50,
    "httpx_probe": 50,
    "naabu": 30,
    "nuclei": 10,
    "katana": 20,
}


def _chunk_targets(tool_key: str, targets: list[str]) -> list[list[str]]:
    if not targets:
        return []
    tkey = (tool_key or "").strip().lower()
    default_size = CHUNKABLE_TOOL_SIZES.get(tkey)
    if not default_size:
        return [list(targets)]
    raw_override = os.environ.get("TARGET_CHUNK_SIZE", "").strip()
    chunk_size = default_size
    if raw_override.isdigit() and int(raw_override) > 0:
        chunk_size = int(raw_override)
    if len(targets) <= chunk_size:
        return [list(targets)]
    return [list(targets[i : i + chunk_size]) for i in range(0, len(targets), chunk_size)]


def _ingest_parsed_results(
    db,
    project,
    job,
    adapter,
    classify_engine,
    parsed: dict,
) -> tuple[int, int, list[dict]]:
    assets_added = 0
    findings_added = 0
    new_finding_summaries: list[dict] = []

    for na in parsed.get("assets", []):
        existing = (
            db.query(Asset)
            .filter(Asset.project_id == project.id, Asset.canonical_value == na.canonical_value)
            .first()
        )
        sc = classify_engine.validate(na.canonical_value)
        sc_status = (
            "in_scope"
            if sc.allowed
            else ("excluded" if sc.matched_rule and sc.matched_rule.startswith("EXCLUDE:") else "out_of_scope")
        )

        if existing:
            existing.last_seen = datetime.now(timezone.utc)
            existing.scope_status = sc_status
            merged_meta = dict(existing.meta or {})
            if isinstance(na.metadata, dict):
                merged_meta.update({k: v for k, v in na.metadata.items() if v not in (None, "", [])})
            existing.meta = merged_meta
            if existing.asset_type == "subdomain" and na.asset_type in ("url", "endpoint"):
                existing.asset_type = na.asset_type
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
            new_finding_summaries.append(
                {
                    "id": finding_obj.id,
                    "title": finding_obj.title,
                    "severity": finding_obj.severity,
                    "affected_asset": finding_obj.affected_asset,
                    "endpoint": finding_obj.endpoint,
                }
            )

        db.add(FindingSource(finding_id=finding_obj.id, job_id=job.id, source_ref=job.tool_key))
        if nf.raw_evidence:
            ev_bytes = redact_sensitive(nf.raw_evidence).encode("utf-8")
            ev_key = f"projects/{project.id}/findings/{finding_obj.id}/evidence_{job.id[:8]}.txt"
            ev_sha, ev_size = storage_service.put_bytes(ev_key, ev_bytes, "text/plain")
            db.add(
                Evidence(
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
                )
            )

    return assets_added, findings_added, new_finding_summaries


def run_job_sync(job_id: str) -> None:
    db = SessionLocal()
    seq = 1
    work_dir = os.path.join(settings.WORK_DIR_BASE, job_id)
    job = None
    project = None
    batcher: _EventBatcher | None = None
    try:
        job = db.query(Job).filter(Job.id == job_id).first()
        if not job:
            return
        if job.status in ("Cancelled", "Blocked"):
            return

        batcher = _EventBatcher(db, job.id)
        project = db.query(Project).filter(Project.id == job.project_id).first()
        if not project or project.is_archived or project.status not in ("Draft", "Ready", "Active"):
            job.status = "Blocked"
            job.error_message = f"Project unavailable, archived, or non-executable status ({project.status if project else 'missing'})."
            job.ended_at = datetime.now(timezone.utc)
            db.commit()
            return

        scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == project.id).all()
        # WORKER-SIDE SECOND SCOPE VALIDATION (Blueprint Section 10.1 & Lampiran A)
        is_passive_osint = (
            job.tool_key in ("subfinder", "gau")
            or (job.tool_key == "amass" and (job.config_json or {}).get("passive", True) is True)
        )
        scope_engine = build_scope_engine_for_project(
            project,
            scopes,
            resolve_dns=False if is_passive_osint else settings.SCOPE_RESOLVE_DNS,
        )
        registry = get_tool_registry()
        adapter = registry.get(job.tool_key)

        batcher.add(seq, "system", "Worker acquired job. Performing worker-side scope & policy revalidation...", force_flush=True)
        seq += 1

        vault_secret_values: list[str] = []
        try:
            runtime_cfg = dict(job.config_json or {})
            auth_profile_id = str(runtime_cfg.pop("auth_profile_id", "") or "").strip()
            if auth_profile_id:
                prof = (
                    db.query(AuthProfile)
                    .filter(AuthProfile.id == auth_profile_id, AuthProfile.project_id == project.id)
                    .first()
                )
                if not prof:
                    raise ValueError("Referenced AuthVault profile was not found in this project.")
                vault_hdrs = decrypt_auth_profile_record(prof, settings.POLEAXE_VAULT_KEY or settings.SECRET_KEY)
                merged_headers: list[str] = []
                existing_hdrs = runtime_cfg.get("custom_headers")
                if isinstance(existing_hdrs, list):
                    merged_headers.extend(str(h) for h in existing_hdrs)
                elif isinstance(existing_hdrs, str) and existing_hdrs.strip():
                    merged_headers.append(existing_hdrs)
                for hk, hv in vault_hdrs.items():
                    merged_headers.append(f"{hk}: {hv}")
                    if isinstance(hv, str) and len(hv) >= 4:
                        vault_secret_values.append(hv)
                runtime_cfg["custom_headers"] = merged_headers
                batcher.extra_secrets = list(vault_secret_values)
                batcher.add(
                    seq,
                    "system",
                    f"AuthVault profile '{prof.name}' injected into scanner runtime memory (headers redacted from logs).",
                    force_flush=True,
                )
                seq += 1

            validated_cfg = adapter.validate_config(
                config=runtime_cfg,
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
            batcher.add(seq, "stderr", f"BLOCKED by Worker Scope Engine: {exc}", force_flush=True)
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
        job.command_preview = redact_sensitive(adapter.format_command_preview(argv), vault_secret_values)
        db.commit()
        batcher.add(seq, "status", f"Running: {job.command_preview}", force_flush=True)
        seq += 1

        def on_log(stream: str, line: str):
            nonlocal seq
            assert batcher is not None
            batcher.add(seq, stream, line)
            seq += 1

        last_cancel_check = 0.0
        cached_cancelled = False

        def is_cancelled() -> bool:
            nonlocal last_cancel_check, cached_cancelled
            now = time.monotonic()
            if (now - last_cancel_check) < 1.5:
                return cached_cancelled
            last_cancel_check = now
            db.expire(job)
            fresh = db.query(Job.status).filter(Job.id == job.id).first()
            cached_cancelled = bool(fresh and fresh[0] == "Cancelled")
            return cached_cancelled

        egress_env = register_egress_session(
            job_id=job.id,
            project_id=project.id,
            tool_key=job.tool_key,
            scopes=scopes,
            targets=job.targets_json or [],
            validated_cfg=validated_cfg,
            allow_private_lab=bool(getattr(settings, "ALLOW_PRIVATE_LAB", False)),
            allowed_lab_cidrs=str(getattr(settings, "ALLOWED_LAB_CIDRS", "") or ""),
        )
        if egress_env:
            batcher.add(
                seq,
                "system",
                "Egress Gateway session registered (fail-closed DNS pinning & SSRF guard active).",
                force_flush=True,
            )
            seq += 1

        timeout_sec = int(validated_cfg.get("timeout_seconds", 300))
        chunks = _chunk_targets(job.tool_key, list(job.targets_json or []))
        if not chunks:
            chunks = [list(job.targets_json or [])]
        total_chunks = len(chunks)
        if total_chunks > 1:
            batcher.add(
                seq,
                "system",
                f"Target chunking active: splitting {len(job.targets_json or [])} targets into {total_chunks} batches for resilient incremental ingestion.",
                force_flush=True,
            )
            seq += 1

        classify_engine = build_scope_engine_for_project(project, scopes, resolve_dns=False)
        assets_added = 0
        findings_added = 0
        new_finding_summaries: list[dict] = []
        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        total_duration = 0.0
        timed_out_chunks = 0
        failed_chunks = 0
        cancelled = False
        binary_missing = False
        last_exit_code = 0
        last_stderr = ""

        try:
            for idx, chunk_targets in enumerate(chunks, 1):
                if is_cancelled():
                    cancelled = True
                    break

                if total_chunks == 1:
                    chunk_dir = work_dir
                    chunk_argv = argv
                else:
                    chunk_dir = os.path.join(work_dir, f"chunk_{idx:03d}")
                    chunk_argv = adapter.build_argv(validated_cfg, chunk_targets, chunk_dir)
                    batcher.add(
                        seq,
                        "status",
                        f"Executing batch {idx}/{total_chunks} ({len(chunk_targets)} targets)...",
                        force_flush=True,
                    )
                    seq += 1

                if job.tool_key == "sqlmap_limited" and egress_env.get("HTTP_PROXY"):
                    chunk_argv = list(chunk_argv) + ["--proxy", egress_env["HTTP_PROXY"]]

                ctx = ExecutionContext(
                    job_id=job.id,
                    work_dir=chunk_dir,
                    timeout_seconds=timeout_sec,
                    env_overrides=egress_env,
                    on_log=on_log,
                    is_cancelled=is_cancelled,
                    repositories_dir=settings.REPOSITORIES_DIR,
                    extra_redact_values=vault_secret_values,
                )
                chunk_res = adapter.execute(chunk_argv, ctx)
                batcher.flush()
                total_duration += float(chunk_res.duration_seconds or 0.0)
                last_exit_code = chunk_res.exit_code
                if chunk_res.stderr:
                    last_stderr = chunk_res.stderr
                if chunk_res.stdout:
                    header = f"--- BATCH {idx}/{total_chunks} ---\n" if total_chunks > 1 else ""
                    stdout_parts.append(header + chunk_res.stdout)
                if chunk_res.stderr:
                    header = f"--- BATCH {idx}/{total_chunks} ---\n" if total_chunks > 1 else ""
                    stderr_parts.append(header + chunk_res.stderr)

                parsed = adapter.parse_and_normalize(chunk_res, chunk_dir)
                c_assets, c_findings, c_summaries = _ingest_parsed_results(
                    db, project, job, adapter, classify_engine, parsed
                )
                assets_added += c_assets
                findings_added += c_findings
                new_finding_summaries.extend(c_summaries)

                job.assets_found_count = assets_added
                job.findings_found_count = findings_added
                job.progress = min(95, 10 + int(85 * idx / total_chunks))
                db.commit()

                if chunk_res.cancelled:
                    cancelled = True
                    break
                if chunk_res.binary_missing:
                    binary_missing = True
                    failed_chunks += 1
                    break
                if chunk_res.timed_out:
                    timed_out_chunks += 1
                    batcher.add(
                        seq,
                        "stderr",
                        f"Batch {idx}/{total_chunks} exceeded {timeout_sec}s timeout; partial results preserved (+{c_assets} assets, +{c_findings} findings).",
                        force_flush=True,
                    )
                    seq += 1
                    continue
                if chunk_res.exit_code != 0:
                    failed_chunks += 1
                if total_chunks > 1:
                    batcher.add(
                        seq,
                        "status",
                        f"Batch {idx}/{total_chunks} completed (exit={chunk_res.exit_code}, +{c_assets} assets, +{c_findings} findings).",
                        force_flush=True,
                    )
                    seq += 1
        finally:
            if egress_env:
                revoke_egress_session(job.id)

        batcher.flush()
        combined_stdout = redact_sensitive("\n".join(stdout_parts), vault_secret_values)
        combined_stderr = redact_sensitive("\n".join(stderr_parts), vault_secret_values)
        raw_blob = f"=== COMMAND ===\n{job.command_preview}\n\n=== STDOUT ===\n{combined_stdout}\n\n=== STDERR ===\n{combined_stderr}\n".encode("utf-8")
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
            notes=f"Auto-captured job output across {total_chunks} batch(es). Exit code: {last_exit_code}",
        )
        db.add(raw_ev)

        job.assets_found_count = assets_added
        job.findings_found_count = findings_added
        job.progress = 100
        job.ended_at = datetime.now(timezone.utc)

        if cancelled:
            job.status = "Cancelled"
            job.error_message = (
                f"Cancelled by operator (partial results preserved: +{assets_added} assets, +{findings_added} findings)."
                if (assets_added or findings_added)
                else "Cancelled by operator."
            )
        elif timed_out_chunks > 0:
            job.status = "Timed Out"
            batch_info = f" on {timed_out_chunks}/{total_chunks} batches" if total_chunks > 1 else ""
            job.error_message = (
                f"Exceeded timeout of {timeout_sec}s{batch_info} "
                f"(partial results preserved: +{assets_added} assets, +{findings_added} findings)."
            )
        elif binary_missing or failed_chunks > 0 or last_exit_code != 0:
            job.status = "Failed"
            fail_note = f" ({failed_chunks}/{total_chunks} batches failed)" if total_chunks > 1 and failed_chunks > 0 else ""
            job.error_message = (last_stderr[:420] or f"Process exited with code {last_exit_code}") + fail_note
        else:
            job.status = "Completed"

        db.commit()
        duration_rounded = round(total_duration, 2)
        batcher.add(
            seq,
            "status",
            f"Finished with status={job.status} (exit={last_exit_code}, duration={duration_rounded}s, batches={total_chunks}, assets=+{assets_added}, findings=+{findings_added})",
            force_flush=True,
        )
        record_audit(
            db,
            actor="worker",
            action=f"job.{job.status.lower().replace(' ', '_')}",
            project_id=project.id,
            target_ref=job.id,
            result=(
                "success"
                if job.status == "Completed"
                else ("cancelled" if job.status == "Cancelled" else ("blocked" if job.status == "Blocked" else "failed"))
            ),
            meta={
                "tool": job.tool_key,
                "batches": total_chunks,
                "failed_batches": failed_chunks,
                "timed_out_batches": timed_out_chunks,
                "assets_added": assets_added,
                "findings_added": findings_added,
            },
        )
        send_job_alert(
            project_name=project.name,
            tool_key=job.tool_key,
            job_id=job.id,
            status=job.status,
            assets_added=assets_added,
            findings_added=findings_added,
            new_findings=new_finding_summaries,
        )
    except Exception as exc:
        with contextlib.suppress(Exception):
            db.rollback()
        if job is not None:
            with contextlib.suppress(Exception):
                job.status = "Failed"
                job.error_message = redact_sensitive(str(exc))[:500]
                job.ended_at = datetime.now(timezone.utc)
                if batcher is not None:
                    batcher.add(seq, "stderr", f"Worker error: {redact_sensitive(str(exc))}", force_flush=True)
                db.commit()
                record_audit(
                    db,
                    actor="worker",
                    action="job.failed",
                    project_id=project.id if project else job.project_id,
                    target_ref=job.id,
                    result="failed",
                    meta={"error": redact_sensitive(str(exc))[:300]},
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
