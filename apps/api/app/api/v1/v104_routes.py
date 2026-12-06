from __future__ import annotations

import ipaddress
import tempfile
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Literal, Optional, Set, Tuple

from fastapi import APIRouter, Body, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.v1.routes import EXECUTABLE_PROJECT_STATUSES, _require_project, _targets_digest
from app.core.database import get_db
from app.core.security import get_current_user
from app.hunt.engine import HuntModeEngine
from app.intelligence.correlator import IntelligenceCorrelator
from app.models.models import Job, JobApproval, ScopeEntry, User
from app.policy.engine import PolicyEngine
from app.services.audit import record_audit
from app.services.v104_bridge import (
    build_project_databus,
    build_project_security_policy,
    build_v104_plugin_registry,
)
from app.workers.tasks import BrokerUnavailableError, build_scope_engine_for_project, dispatch_job
from packages.tool_adapters.registry import get_tool_registry
from packages.scope_engine.engine import ScopeBlockedError


router = APIRouter(tags=["v104-hunt-intelligence"])

REJECT_TOOL_KEY = "reject:candidate"
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_APPROVAL_RANK = {"pending": 0, "approved": 1, "rejected": 2, "blocked": 3}


def _get_rejected_candidate_hashes(db: Session, project_id: str) -> Set[str]:
    rows = (
        db.query(JobApproval.targets_hash)
        .filter(
            JobApproval.project_id == project_id,
            JobApproval.tool_key == REJECT_TOOL_KEY,
        )
        .all()
    )
    return {r[0] for r in rows if r and r[0]}


def _candidate_sort_key(item: Dict[str, Any]) -> Tuple[int, int, int, str]:
    scope_s = (item.get("scope_status") or "").lower()
    in_scope_rank = (
        0 if scope_s in {"allowed", "in_scope", "in-scope", "pass"}
        else (1 if scope_s in {"unscoped", "unknown"} else 2)
    )
    appr_rank = _APPROVAL_RANK.get((item.get("approval_status") or "").lower(), 2)
    sev_rank = _SEVERITY_RANK.get((item.get("severity") or "").lower(), 5)
    return (in_scope_rank, appr_rank, sev_rank, str(item.get("target") or ""))


def _resolve_execution_adapter(tool_key: str):
    reg = get_tool_registry()
    alias_map = {
        "httpx": ["httpx_probe", "httpx"],
        "httpx_probe": ["httpx_probe", "httpx"],
        "naabu": ["naabu"],
        "gau": ["gau"],
        "dalfox": ["dalfox"],
        "katana": ["katana"],
        "subfinder": ["subfinder"],
        "amass": ["amass"],
        "ffuf": ["ffuf"],
        "nuclei": ["nuclei"],
        "sqlmap": ["sqlmap_limited"],
        "sqlmap_limited": ["sqlmap_limited"],
    }
    for key in alias_map.get(tool_key, [tool_key]):
        try:
            return key, reg.get(key)
        except KeyError:
            continue
    return None, None


class HuntCapabilityApprovalRequest(BaseModel):
    capability: str = Field(..., min_length=2, max_length=56)
    targets: List[str] = Field(..., min_length=1)
    justification: str = Field(..., min_length=5, max_length=500)


class HuntRunRequest(BaseModel):
    include_low_to_critical: bool = True
    include_blocked: bool = True


class CorrelateIntelligenceRequest(BaseModel):
    force: bool = False


class HuntCandidateApprovalDecisionRequest(BaseModel):
    decision: Literal["approve", "reject"]
    notes: str = Field(default="Reviewed via POLEAXE Hunt Workbench", max_length=500)
    auto_execute: bool = False


class HuntBulkDecisionRequest(BaseModel):
    candidate_ids: List[str] = Field(..., min_length=1, max_length=200)
    decision: Literal["approve", "reject"]
    notes: str = Field(default="Bulk reviewed via POLEAXE Hunt Workbench", max_length=500)
    auto_execute: bool = False



def _is_non_public_ip(host: str) -> bool:
    h = (host or "").strip().strip("[]")
    if h.count(":") == 1:
        h = h.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def _match_scope_filter(scope_verdict: str, scope_filter: str) -> bool:
    v = (scope_verdict or "").strip().lower()
    f = scope_filter.strip().lower()
    if f in ("", "all"):
        return True
    groups = [
        {"allowed", "in_scope", "in-scope", "pass"},
        {"blocked", "out_of_scope", "out-of-scope", "denied"},
        {"unscoped", "unknown"},
    ]
    for grp in groups:
        if f in grp:
            return v in grp
    return v == f


def _serialize_candidate(
    project_id: str,
    cand: Any,
    approved_caps: Set[str],
    rejected_hashes: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    verdict = (getattr(cand, "policy_verdict", "") or "").lower()
    scope_status = (getattr(cand, "scope_verdict", "") or "unscoped").strip().lower()
    scope_blocked = scope_status in {"blocked", "out_of_scope", "out-of-scope", "denied"}
    requires_approval = (not scope_blocked) and ("approval" in verdict)
    cand_hash = _targets_digest([cand.candidate_id])
    if scope_blocked:
        approval_status = "blocked"
    elif rejected_hashes and cand_hash in rejected_hashes:
        approval_status = "rejected"
    elif cand.capability in approved_caps:
        approval_status = "approved"
    elif "deny" in verdict or "block" in verdict:
        approval_status = "rejected"
    elif requires_approval:
        approval_status = "pending"
    else:
        approval_status = "approved"

    tool_hint = f" [{cand.suggested_tool}]" if getattr(cand, "suggested_tool", None) else ""
    summary_parts = [p for p in [cand.reason, cand.policy_reason, cand.scope_reason] if p]
    priority = int(getattr(cand, "priority", 75) or 75)
    confidence_level = "high" if priority >= 90 else ("medium" if priority >= 75 else "low")

    return {
        "id": cand.candidate_id,
        "project_id": project_id,
        "title": f"{cand.capability} on {cand.host}{tool_hint}",
        "capability": cand.capability,
        "suggested_tool": getattr(cand, "suggested_tool", None),
        "severity": (cand.severity_tier or "medium").lower(),
        "risk_class": (cand.risk_class or "recon").lower(),
        "perspective": getattr(cand, "perspective", "surface_discovery"),
        "scope_status": (cand.scope_verdict or "unscoped").lower(),
        "approval_status": approval_status,
        "requires_approval": requires_approval,
        "target": cand.target_url or cand.host,
        "confidence": confidence_level,
        "summary": " | ".join(summary_parts),
    }


def _serialize_cluster(project_id: str, cluster: Any) -> Dict[str, Any]:
    perspectives = list(getattr(cluster, "surface_perspectives", []) or [])
    signals = list(getattr(cluster, "signals", []) or [])
    title = f"{cluster.host} ({', '.join(perspectives[:2])})" if perspectives else cluster.host
    summary = (
        "; ".join(signals)
        if signals
        else f"{cluster.endpoint_count} endpoints, {cluster.parameter_count} params, {len(cluster.finding_keys)} findings"
    )
    return {
        "id": cluster.cluster_id,
        "project_id": project_id,
        "title": title,
        "risk_score": int(getattr(cluster, "risk_score", 0) or 0),
        "severity": (getattr(cluster, "highest_severity", "none") or "none").lower(),
        "verified": int(getattr(cluster, "verified_finding_count", 0) or 0) > 0,
        "sources": list(getattr(cluster, "tools_involved", []) or []),
        "summary": summary,
    }


def _serialize_coverage_matrix(
    project_id: str,
    raw_matrix: Dict[str, Dict[str, Any]],
    scope_engine: Any = None,
) -> Dict[str, Any]:
    cells: List[Dict[str, Any]] = []
    for host, info in sorted(raw_matrix.items()):
        if not isinstance(info, dict) or _is_non_public_ip(host):
            continue
        if scope_engine is not None:
            try:
                scope_engine.assert_allowed(host)
            except ScopeBlockedError:
                continue

        cap_map = info.get("capabilities") or info.get("capability_coverage") or {}
        if isinstance(cap_map, dict):
            missing_caps = [k for k, v in cap_map.items() if not v]
            cap_tested = sum(1 for v in cap_map.values() if v)
            cap_total = len(cap_map)
        else:
            missing_caps = []
            cap_tested = 0
            cap_total = 0

        rc_data = info.get("risk_classes") or info.get("risk_class_coverage")
        endpoints = info.get("endpoints")
        endpoint_label = (
            f"{len(endpoints)} endpoints"
            if isinstance(endpoints, (list, dict, set)) and len(endpoints) > 0
            else None
        )

        if isinstance(rc_data, dict) and rc_data:
            for rc_name, covered in rc_data.items():
                is_cov = bool(covered)
                cells.append(
                    {
                        "host": host,
                        "endpoint": endpoint_label,
                        "risk_class": str(rc_name),
                        "coverage_pct": 100 if is_cov else 0,
                        "tested_count": 1 if is_cov else 0,
                        "total_count": 1,
                        "gaps": [] if is_cov else missing_caps,
                    }
                )
        else:
            ratio = info.get("coverage_ratio")
            if ratio is not None:
                pct = round(float(ratio) * 100) if float(ratio) <= 1.0 else round(float(ratio))
            elif cap_total > 0:
                pct = round((cap_tested / cap_total) * 100)
            else:
                pct = 0
            cells.append(
                {
                    "host": host,
                    "endpoint": endpoint_label,
                    "risk_class": "overall",
                    "coverage_pct": pct,
                    "tested_count": cap_tested,
                    "total_count": cap_total,
                    "gaps": missing_caps,
                }
            )

    cells.sort(key=lambda c: (-c["coverage_pct"], c["host"], c["risk_class"]))
    overall_pct = (
        round(sum(c["coverage_pct"] for c in cells) / len(cells)) if cells else 0
    )
    return {
        "project_id": project_id,
        "overall_coverage_pct": overall_pct,
        "cells": cells,
    }


def _generate_project_candidates(
    db: Session,
    proj: Any,
    include_blocked: bool = False,
    user: Optional[User] = None,
):
    bus, unprobed_assets = build_project_databus(db, proj)
    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    scope_engine = build_scope_engine_for_project(proj, scopes, resolve_dns=False)
    security_policy = build_project_security_policy(
        db,
        proj,
        mfa_verified=bool(user and getattr(user, "mfa_enabled", False)),
    )

    registry = build_v104_plugin_registry()
    hunt = HuntModeEngine(registry=registry, policy_engine=PolicyEngine())
    candidates = hunt.generate_candidates(
        bus,
        security_policy,
        new_assets=unprobed_assets,
        scope_engine=scope_engine,
        include_blocked=include_blocked,
    )
    return candidates, security_policy, scope_engine, registry, bus


@router.get("/projects/{project_id}/v104/coverage")
def get_v104_coverage_matrix(
    project_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    bus, _ = build_project_databus(db, proj)
    return {
        "project_id": proj.id,
        "coverage_matrix": bus.extended_coverage_matrix(),
    }


@router.get("/projects/{project_id}/v104/intelligence/clusters")
def get_v104_intelligence_clusters(
    project_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    bus, _ = build_project_databus(db, proj)
    clusters = IntelligenceCorrelator().correlate(bus)
    return {
        "project_id": proj.id,
        "total": len(clusters),
        "clusters": [asdict(c) for c in clusters],
    }


@router.get("/projects/{project_id}/v104/hunt/candidates")
def get_v104_hunt_candidates(
    project_id: str,
    severity_tier: Optional[str] = Query(default=None),
    risk_class: Optional[str] = Query(default=None),
    include_blocked: bool = Query(default=False),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    candidates, security_policy, _, _, _ = _generate_project_candidates(
        db, proj, include_blocked=include_blocked, user=user
    )

    if severity_tier:
        sev_filter = severity_tier.strip().lower()
        candidates = [c for c in candidates if c.severity_tier == sev_filter]
    if risk_class:
        rc_filter = risk_class.strip().lower()
        candidates = [c for c in candidates if c.risk_class == rc_filter]

    return {
        "project_id": proj.id,
        "approved_capabilities": list(security_policy.approved_run_capabilities),
        "total": len(candidates),
        "candidates": [asdict(c) for c in candidates],
    }


@router.post("/projects/{project_id}/v104/hunt/approvals")
def create_v104_hunt_approval(
    project_id: str,
    req: HuntCapabilityApprovalRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    if proj.is_archived or proj.status not in EXECUTABLE_PROJECT_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot approve hunt capabilities on project with status '{proj.status}'.",
        )
    if not proj.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Project authorization must be confirmed first.")

    registry = build_v104_plugin_registry()
    resolved = registry.resolve_capability(req.capability)
    if not resolved:
        raise HTTPException(
            status_code=400,
            detail=f"No APPROVED plugin available for capability '{req.capability}'.",
        )
    plugin, _ = resolved[0]

    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    scope_engine = build_scope_engine_for_project(proj, scopes, resolve_dns=False)
    for target in req.targets:
        try:
            scope_engine.assert_allowed(target)
        except ScopeBlockedError as exc:
            raise HTTPException(status_code=403, detail=f"Scope Engine Blocked: {exc}")

    now = datetime.now(timezone.utc)
    approval = JobApproval(
        project_id=proj.id,
        user_id=user.id,
        tool_key=f"cap:{req.capability}",
        targets_hash=_targets_digest(req.targets),
        justification=req.justification.strip(),
        approved_at=now,
        expires_at=now + timedelta(minutes=15),
    )
    db.add(approval)
    db.commit()
    db.refresh(approval)

    record_audit(
        db,
        actor=user.email,
        action="v104.hunt.approval.grant",
        owner_id=user.id,
        project_id=proj.id,
        target_ref=approval.id,
        meta={
            "capability": req.capability,
            "suggested_tool": plugin.tool_key,
            "targets": req.targets,
            "justification": approval.justification,
        },
    )

    return {
        "approval_id": approval.id,
        "project_id": proj.id,
        "capability": req.capability,
        "suggested_tool": plugin.tool_key,
        "expires_at": approval.expires_at.isoformat(),
    }


@router.post("/projects/{project_id}/hunt/run")
def run_workbench_hunt(
    project_id: str,
    req: Optional[HuntRunRequest] = Body(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    include_blocked = req.include_blocked if req else True
    candidates, security_policy, scope_engine, _, bus = _generate_project_candidates(
        db, proj, include_blocked=include_blocked, user=user
    )
    clusters = IntelligenceCorrelator().correlate(bus)
    cov = _serialize_coverage_matrix(proj.id, bus.extended_coverage_matrix(), scope_engine=scope_engine)

    record_audit(
        db,
        actor=user.email,
        action="v104.hunt.run",
        owner_id=user.id,
        project_id=proj.id,
        target_ref=proj.id,
        meta={
            "candidates_generated": len(candidates),
            "clusters_correlated": len(clusters),
            "overall_coverage_pct": cov["overall_coverage_pct"],
        },
    )

    approved_caps = set(security_policy.approved_run_capabilities)
    rejected_hashes = _get_rejected_candidate_hashes(db, proj.id)
    serialized = [_serialize_candidate(proj.id, c, approved_caps, rejected_hashes) for c in candidates]
    serialized.sort(key=_candidate_sort_key)
    return {
        "project_id": proj.id,
        "status": "completed",
        "total_candidates": len(serialized),
        "total_clusters": len(clusters),
        "overall_coverage_pct": cov["overall_coverage_pct"],
        "candidates": serialized,
    }


@router.get("/projects/{project_id}/hunt/candidates")
def list_workbench_hunt_candidates(
    project_id: str,
    severity: Optional[str] = Query(default=None),
    risk_class: Optional[str] = Query(default=None),
    scope_status: Optional[str] = Query(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    candidates, security_policy, _, _, _ = _generate_project_candidates(
        db, proj, include_blocked=True, user=user
    )

    if severity and severity.strip().lower() != "all":
        sev_filter = severity.strip().lower()
        candidates = [c for c in candidates if (c.severity_tier or "").lower() == sev_filter]
    if risk_class and risk_class.strip().lower() != "all":
        rc_filter = risk_class.strip().lower()
        candidates = [c for c in candidates if (c.risk_class or "").lower() == rc_filter]
    if scope_status and scope_status.strip().lower() != "all":
        candidates = [c for c in candidates if _match_scope_filter(c.scope_verdict, scope_status)]

    approved_caps = set(security_policy.approved_run_capabilities)
    rejected_hashes = _get_rejected_candidate_hashes(db, proj.id)
    serialized = [_serialize_candidate(proj.id, c, approved_caps, rejected_hashes) for c in candidates]
    serialized.sort(key=_candidate_sort_key)
    return {
        "project_id": proj.id,
        "total": len(serialized),
        "candidates": serialized,
    }


@router.post("/projects/{project_id}/hunt/candidates/{candidate_id}/approval")
def decide_workbench_hunt_approval(
    project_id: str,
    candidate_id: str,
    req: HuntCandidateApprovalDecisionRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    candidates, _, scope_engine, registry, _ = _generate_project_candidates(
        db, proj, include_blocked=True, user=user
    )
    cand = next((c for c in candidates if c.candidate_id == candidate_id), None)
    if not cand:
        raise HTTPException(status_code=404, detail=f"Hunt candidate '{candidate_id}' not found.")

    cand_hash = _targets_digest([candidate_id])
    if req.decision == "reject":
        now = datetime.now(timezone.utc)
        existing_reject = (
            db.query(JobApproval)
            .filter(
                JobApproval.project_id == proj.id,
                JobApproval.tool_key == REJECT_TOOL_KEY,
                JobApproval.targets_hash == cand_hash,
            )
            .first()
        )
        if not existing_reject:
            db.add(
                JobApproval(
                    project_id=proj.id,
                    user_id=user.id,
                    tool_key=REJECT_TOOL_KEY,
                    targets_hash=cand_hash,
                    justification=f"Rejected {candidate_id}: {(req.notes or '').strip()}"[:500],
                    approved_at=now,
                    expires_at=now + timedelta(days=365),
                )
            )
        target_hash = _targets_digest([cand.target_url or cand.host])
        db.query(JobApproval).filter(
            JobApproval.project_id == proj.id,
            JobApproval.tool_key == f"cap:{cand.capability}",
            JobApproval.targets_hash == target_hash,
        ).delete(synchronize_session=False)
        db.commit()

        record_audit(
            db,
            actor=user.email,
            action="v104.hunt.approval.reject",
            owner_id=user.id,
            project_id=proj.id,
            target_ref=candidate_id,
            meta={"capability": cand.capability, "notes": req.notes},
        )
        return {
            "project_id": proj.id,
            "candidate_id": candidate_id,
            "decision": "reject",
            "approval_status": "rejected",
        }

    if proj.is_archived or proj.status not in EXECUTABLE_PROJECT_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot approve hunt capabilities on project with status '{proj.status}'.",
        )
    if not proj.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Project authorization must be confirmed first.")

    resolved = registry.resolve_capability(cand.capability)
    if not resolved:
        raise HTTPException(
            status_code=400,
            detail=f"No APPROVED plugin available for capability '{cand.capability}'.",
        )
    plugin, _ = resolved[0]

    target = cand.target_url or cand.host
    try:
        scope_engine.assert_allowed(target)
    except ScopeBlockedError as exc:
        raise HTTPException(status_code=403, detail=f"Scope Engine Blocked: {exc}")

    db.query(JobApproval).filter(
        JobApproval.project_id == proj.id,
        JobApproval.tool_key == REJECT_TOOL_KEY,
        JobApproval.targets_hash == cand_hash,
    ).delete(synchronize_session=False)
    now = datetime.now(timezone.utc)
    approval = JobApproval(
        project_id=proj.id,
        user_id=user.id,
        tool_key=f"cap:{cand.capability}",
        targets_hash=_targets_digest([target]),
        justification=(req.notes or "Reviewed via POLEAXE Hunt Workbench").strip(),
        approved_at=now,
        expires_at=now + timedelta(minutes=15),
    )
    db.add(approval)
    db.commit()
    db.refresh(approval)

    record_audit(
        db,
        actor=user.email,
        action="v104.hunt.approval.grant",
        owner_id=user.id,
        project_id=proj.id,
        target_ref=approval.id,
        meta={
            "candidate_id": candidate_id,
            "capability": cand.capability,
            "suggested_tool": plugin.tool_key,
            "targets": [target],
            "justification": approval.justification,
        },
    )

    dispatched_job_id: Optional[str] = None
    dispatched_tool: Optional[str] = None
    execution_status: Optional[str] = None
    execution_note: Optional[str] = None

    if req.auto_execute:
        exec_tool_key, adapter = _resolve_execution_adapter(plugin.tool_key)
        if adapter is None or exec_tool_key is None:
            execution_status = "skipped"
            execution_note = f"No execution adapter registered for '{plugin.tool_key}'."
        else:
            job = None
            try:
                default_preset = getattr(adapter, "default_preset", "safe") or "safe"
                try:
                    validated = adapter.validate_config(
                        {"preset": default_preset}, [target], scope_engine, explicit_approval=True
                    )
                except ValueError:
                    validated = adapter.validate_config(
                        {}, [target], scope_engine, explicit_approval=True
                    )
                with tempfile.TemporaryDirectory(prefix="poleaxe_preview_") as preview_dir:
                    argv = adapter.build_argv(validated, [target], preview_dir)
                preview_cmd = adapter.format_command_preview(argv)

                job = Job(
                    project_id=proj.id,
                    tool_key=exec_tool_key,
                    tool_version=adapter.adapter_version,
                    preset=str(validated.get("preset") or default_preset),
                    status="Queued",
                    targets_json=[target],
                    config_json=validated,
                    command_preview=preview_cmd,
                    explicit_approval=True,
                )
                db.add(job)
                if proj.status in ("Draft", "Ready"):
                    proj.status = "Active"
                db.commit()
                db.refresh(job)

                approval.consumed_job_id = job.id
                task_id = dispatch_job(job.id)
                job.celery_task_id = task_id
                db.commit()

                dispatched_job_id = job.id
                dispatched_tool = exec_tool_key
                execution_status = job.status
                record_audit(
                    db,
                    actor=user.email,
                    action="v104.hunt.approval.execute",
                    owner_id=user.id,
                    project_id=proj.id,
                    target_ref=job.id,
                    meta={"candidate_id": candidate_id, "tool": exec_tool_key, "target": target},
                )
            except ScopeBlockedError:
                execution_status = "deferred"
                execution_note = "Target blocked by scope policy."
            except BrokerUnavailableError as exc:
                if job is not None:
                    job.status = "Failed"
                    job.error_message = str(exc)
                    job.ended_at = datetime.now(timezone.utc)
                    db.commit()
                execution_status = "deferred"
                execution_note = "Execution broker unavailable."
            except ValueError:
                execution_status = "deferred"
                execution_note = "Invalid execution parameters."

    return {
        "approval_id": approval.id,
        "project_id": proj.id,
        "candidate_id": candidate_id,
        "decision": "approve",
        "approval_status": "approved",
        "capability": cand.capability,
        "suggested_tool": plugin.tool_key,
        "expires_at": approval.expires_at.isoformat(),
        "job_id": dispatched_job_id,
        "dispatched_tool": dispatched_tool,
        "execution_status": execution_status,
        "execution_note": execution_note,
    }


SINGLE_TARGET_TOOLS = {"ffuf", "gau", "dalfox", "sqlmap_limited"}


@router.post("/projects/{project_id}/hunt/candidates/bulk")
def bulk_decide_workbench_hunt_approvals(
    project_id: str,
    req: HuntBulkDecisionRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    candidates, _, scope_engine, registry, _ = _generate_project_candidates(
        db, proj, include_blocked=True, user=user
    )
    cand_map = {c.candidate_id: c for c in candidates}
    selected = [cand_map[cid] for cid in dict.fromkeys(req.candidate_ids) if cid in cand_map]
    if not selected:
        raise HTTPException(status_code=404, detail="No matching hunt candidates found.")

    now = datetime.now(timezone.utc)
    if req.decision == "reject":
        rejected_ids: List[str] = []
        for cand in selected:
            cand_hash = _targets_digest([cand.candidate_id])
            existing_reject = (
                db.query(JobApproval)
                .filter(
                    JobApproval.project_id == proj.id,
                    JobApproval.tool_key == REJECT_TOOL_KEY,
                    JobApproval.targets_hash == cand_hash,
                )
                .first()
            )
            if not existing_reject:
                db.add(
                    JobApproval(
                        project_id=proj.id,
                        user_id=user.id,
                        tool_key=REJECT_TOOL_KEY,
                        targets_hash=cand_hash,
                        justification=f"Bulk rejected {cand.candidate_id}: {(req.notes or '').strip()}"[:500],
                        approved_at=now,
                        expires_at=now + timedelta(days=365),
                    )
                )
            target_hash = _targets_digest([cand.target_url or cand.host])
            db.query(JobApproval).filter(
                JobApproval.project_id == proj.id,
                JobApproval.tool_key == f"cap:{cand.capability}",
                JobApproval.targets_hash == target_hash,
            ).delete(synchronize_session=False)
            rejected_ids.append(cand.candidate_id)

        db.commit()
        record_audit(
            db,
            actor=user.email,
            action="v104.hunt.approval.bulk_reject",
            owner_id=user.id,
            project_id=proj.id,
            target_ref=proj.id,
            meta={"count": len(rejected_ids)},
        )
        return {"project_id": proj.id, "decision": "reject", "processed": len(rejected_ids), "job_ids": []}

    if proj.is_archived or proj.status not in EXECUTABLE_PROJECT_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot approve hunt capabilities on project with status '{proj.status}'.",
        )
    if not proj.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Project authorization must be confirmed first.")

    grouped_targets: Dict[str, List[str]] = {}
    approvals_by_tool_target: Dict[Tuple[str, str], JobApproval] = {}
    approved_ids: List[str] = []
    skipped: List[Dict[str, str]] = []

    for cand in selected:
        target = cand.target_url or cand.host
        try:
            scope_engine.assert_allowed(target)
        except ScopeBlockedError:
            skipped.append({"candidate_id": cand.candidate_id, "reason": "Target blocked by scope policy."})
            continue

        resolved = registry.resolve_capability(cand.capability)
        if not resolved:
            skipped.append({"candidate_id": cand.candidate_id, "reason": f"No approved plugin for {cand.capability}"})
            continue
        plugin, _ = resolved[0]

        cand_hash = _targets_digest([cand.candidate_id])
        db.query(JobApproval).filter(
            JobApproval.project_id == proj.id,
            JobApproval.tool_key == REJECT_TOOL_KEY,
            JobApproval.targets_hash == cand_hash,
        ).delete(synchronize_session=False)

        appr_obj = JobApproval(
            project_id=proj.id,
            user_id=user.id,
            tool_key=f"cap:{cand.capability}",
            targets_hash=_targets_digest([target]),
            justification=(req.notes or "Bulk reviewed via POLEAXE Hunt Workbench").strip(),
            approved_at=now,
            expires_at=now + timedelta(minutes=15),
        )
        db.add(appr_obj)
        approved_ids.append(cand.candidate_id)

        if req.auto_execute:
            exec_tool_key, adapter = _resolve_execution_adapter(plugin.tool_key)
            if adapter and exec_tool_key:
                grouped_targets.setdefault(exec_tool_key, [])
                if target not in grouped_targets[exec_tool_key]:
                    grouped_targets[exec_tool_key].append(target)
                approvals_by_tool_target[(exec_tool_key, target)] = appr_obj

    db.commit()

    dispatched_jobs: List[Dict[str, Any]] = []
    if req.auto_execute and grouped_targets:
        for exec_tool_key, raw_targets in grouped_targets.items():
            _, adapter = _resolve_execution_adapter(exec_tool_key)
            if not adapter:
                continue
            if exec_tool_key in SINGLE_TARGET_TOOLS and len(raw_targets) > 10:
                for overflow_t in raw_targets[10:]:
                    skipped.append({"candidate_id": f"{exec_tool_key}:{overflow_t}", "reason": "Exceeded per-batch cap (max 10 single-target jobs per bulk execute)."})
            target_groups = (
                [[t] for t in raw_targets[:10]]
                if exec_tool_key in SINGLE_TARGET_TOOLS
                else [raw_targets]
            )
            default_preset = getattr(adapter, "default_preset", "safe") or "safe"
            for t_group in target_groups:
                job = None
                try:
                    try:
                        validated = adapter.validate_config(
                            {"preset": default_preset}, t_group, scope_engine, explicit_approval=True
                        )
                    except ValueError:
                        validated = adapter.validate_config(
                            {}, t_group, scope_engine, explicit_approval=True
                        )
                    with tempfile.TemporaryDirectory(prefix="poleaxe_preview_") as preview_dir:
                        argv = adapter.build_argv(validated, t_group, preview_dir)
                    preview_cmd = adapter.format_command_preview(argv)
                    job = Job(
                        project_id=proj.id,
                        tool_key=exec_tool_key,
                        tool_version=adapter.adapter_version,
                        preset=str(validated.get("preset") or default_preset),
                        status="Queued",
                        targets_json=t_group,
                        config_json=validated,
                        command_preview=preview_cmd,
                        explicit_approval=True,
                    )
                    db.add(job)
                    if proj.status in ("Draft", "Ready"):
                        proj.status = "Active"
                    db.commit()
                    db.refresh(job)
                    for tgt in t_group:
                        appr_ref = approvals_by_tool_target.get((exec_tool_key, tgt))
                        if appr_ref is not None:
                            appr_ref.consumed_job_id = job.id
                    task_id = dispatch_job(job.id)
                    job.celery_task_id = task_id
                    db.commit()
                    dispatched_jobs.append({"job_id": job.id, "tool_key": exec_tool_key, "target_count": len(t_group)})
                except ScopeBlockedError:
                    skipped.append({"candidate_id": exec_tool_key, "reason": "Target blocked by scope policy."})
                except BrokerUnavailableError as exc:
                    if job is not None:
                        job.status = "Failed"
                        job.error_message = str(exc)
                        job.ended_at = datetime.now(timezone.utc)
                        db.commit()
                    skipped.append({"candidate_id": exec_tool_key, "reason": "Execution broker unavailable."})
                except ValueError:
                    skipped.append({"candidate_id": exec_tool_key, "reason": "Invalid execution parameters."})

    record_audit(
        db,
        actor=user.email,
        action="v104.hunt.approval.bulk_approve",
        owner_id=user.id,
        project_id=proj.id,
        target_ref=proj.id,
        meta={"approved": len(approved_ids), "jobs_dispatched": len(dispatched_jobs)},
    )
    return {
        "project_id": proj.id,
        "decision": "approve",
        "processed": len(approved_ids),
        "skipped": skipped,
        "jobs": dispatched_jobs,
        "job_ids": [j["job_id"] for j in dispatched_jobs],
    }


@router.post("/projects/{project_id}/intelligence/correlate")
def correlate_workbench_intelligence(
    project_id: str,
    req: Optional[CorrelateIntelligenceRequest] = Body(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    bus, _ = build_project_databus(db, proj)
    clusters = IntelligenceCorrelator().correlate(bus)

    record_audit(
        db,
        actor=user.email,
        action="v104.intelligence.correlate",
        owner_id=user.id,
        project_id=proj.id,
        target_ref=proj.id,
        meta={"total_clusters": len(clusters)},
    )

    return {
        "project_id": proj.id,
        "total": len(clusters),
        "clusters": [_serialize_cluster(proj.id, c) for c in clusters],
    }


@router.get("/projects/{project_id}/intelligence/clusters")
def list_workbench_intelligence_clusters(
    project_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    bus, _ = build_project_databus(db, proj)
    clusters = IntelligenceCorrelator().correlate(bus)
    return {
        "project_id": proj.id,
        "total": len(clusters),
        "clusters": [_serialize_cluster(proj.id, c) for c in clusters],
    }


@router.get("/projects/{project_id}/coverage/matrix")
def get_workbench_coverage_matrix(
    project_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    bus, _ = build_project_databus(db, proj)
    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    scope_engine = build_scope_engine_for_project(proj, scopes, resolve_dns=False)
    return _serialize_coverage_matrix(proj.id, bus.extended_coverage_matrix(), scope_engine=scope_engine)
