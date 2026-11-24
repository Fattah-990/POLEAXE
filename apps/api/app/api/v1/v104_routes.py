from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.v1.routes import EXECUTABLE_PROJECT_STATUSES, _require_project, _targets_digest
from app.core.database import get_db
from app.core.security import get_current_user
from app.hunt.engine import HuntModeEngine
from app.intelligence.correlator import IntelligenceCorrelator
from app.models.models import JobApproval, ScopeEntry, User
from app.policy.engine import PolicyEngine
from app.services.audit import record_audit
from app.services.v104_bridge import (
    build_project_databus,
    build_project_security_policy,
    build_v104_plugin_registry,
)
from app.workers.tasks import build_scope_engine_for_project
from packages.scope_engine.engine import ScopeBlockedError


router = APIRouter(tags=["v104-hunt-intelligence"])


class HuntCapabilityApprovalRequest(BaseModel):
    capability: str = Field(..., min_length=2, max_length=56)
    targets: List[str] = Field(..., min_length=1)
    justification: str = Field(..., min_length=5, max_length=500)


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
    bus, unprobed_assets = build_project_databus(db, proj)
    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    scope_engine = build_scope_engine_for_project(proj, scopes, resolve_dns=False)
    security_policy = build_project_security_policy(db, proj)

    registry = build_v104_plugin_registry()
    hunt = HuntModeEngine(registry=registry, policy_engine=PolicyEngine())
    candidates = hunt.generate_candidates(
        bus,
        security_policy,
        new_assets=unprobed_assets,
        scope_engine=scope_engine,
        include_blocked=include_blocked,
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
