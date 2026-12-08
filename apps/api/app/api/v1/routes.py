from __future__ import annotations
import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import unicodedata
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from urllib.parse import quote

from fastapi import APIRouter, Cookie, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import StreamingResponse
from sqlalchemy import desc, func, text
from sqlalchemy.orm import Session

from app.core.config import KNOWN_WEAK_PASSWORDS, settings
from app.core.database import SessionLocal, get_db
from app.core.rate_limit import auth_rate_limiter
from app.core.security import (
    DUMMY_PASSWORD_HASH,
    build_totp_uri,
    create_access_token,
    decode_access_token,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
    get_current_user,
    hash_password,
    token_revocation_store,
    verify_password,
    verify_totp_code,
)
from app.models.models import (
    Asset,
    AuditEvent,
    AuthProfile,
    Evidence,
    Finding,
    Job,
    JobApproval,
    JobEvent,
    Project,
    ReconProviderConfig,
    Report,
    ScopeEntry,
    User,
    Workspace,
)
from app.schemas.schemas import (
    AuthProfileCreate,
    ChangePasswordRequest,
    FindingCreate,
    FindingPromoteRequest,
    FindingReverifyRequest,
    FindingUpdate,
    JobApprovalCreate,
    JobBatchCreateRequest,
    JobCreateRequest,
    JobPreviewRequest,
    LoginRequest,
    MfaDisableRequest,
    MfaVerifyRequest,
    ProjectCreate,
    ProjectUpdate,
    ReconProviderVaultUpdate,
    RegisterRequest,
    ReportCreateRequest,
    ScopeBulkImport,
    ScopeEntryCreate,
    ScopeHackerOneImportRequest,
    ScopeValidateRequest,
    ValidationReplayRequest,
    DifferentialAuthReplayRequest,
)
from app.scope.importer import ScopeImporter, _expand_domain_pattern
from app.services.audit import record_audit, verify_audit_chain
from app.vault.auth_vault import _aead_decrypt, _aead_encrypt, decrypt_recon_providers, encrypt_recon_providers
from app.services.egress_client import get_egress_telemetry, revoke_egress_session
from app.services.reports import build_report_bytes
from app.services.repositories import (
    ensure_default_resources,
    read_repository_file_preview,
    search_repository_files,
    sync_repository,
)
from app.hunt.tactical import build_tactical_plan
from app.services.storage import storage_service
from app.services.remediation import generate_context_aware_remediation
from app.services.validation_lab import execute_controlled_replay, execute_differential_auth_replay, execute_reverify_fix
from app.workers.tasks import BrokerUnavailableError, build_scope_engine_for_project, dispatch_job
from packages.scope_engine.engine import ScopeBlockedError, validate_scope_rule_syntax
from packages.tool_adapters.base import redact_sensitive
from packages.tool_adapters.registry import get_tool_registry

router = APIRouter()
EXECUTABLE_PROJECT_STATUSES = {"Draft", "Ready", "Active"}


def _get_user_workspace(db: Session, user: User) -> Workspace:
    ws = db.query(Workspace).filter(Workspace.owner_id == user.id).first()
    if not ws:
        ws = Workspace(owner_id=user.id, name=f"{user.full_name}'s Workspace")
        db.add(ws)
        db.commit()
        db.refresh(ws)
    return ws


def _require_project(db: Session, user: User, project_id: str) -> Project:
    """Strict ownership check on every project query to prevent IDOR."""
    ws = _get_user_workspace(db, user)
    proj = db.query(Project).filter(Project.id == project_id, Project.workspace_id == ws.id).first()
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found.")
    return proj


def _require_finding_in_project(db: Session, project_id: str, finding_id: str) -> Finding:
    """Verify finding belongs to the active project (F-10 / P1-REL)."""
    finding = db.query(Finding).filter(Finding.id == finding_id, Finding.project_id == project_id).first()
    if not finding:
        raise HTTPException(status_code=400, detail="Specified finding_id does not belong to this project.")
    return finding


def _build_content_disposition(filename: str) -> str:
    """Build RFC 5987 Content-Disposition header safe for Unicode / non-Latin-1 titles (F-11)."""
    clean_name = re.sub(r'[\r\n"\\/]+', "_", filename or "download.bin").strip() or "download.bin"
    ascii_norm = unicodedata.normalize("NFKD", clean_name).encode("ascii", "ignore").decode("ascii")
    ascii_safe = re.sub(r"[^A-Za-z0-9._-]", "_", ascii_norm).strip("._") or "download.bin"
    if "." not in ascii_safe and "." in clean_name:
        ext = re.sub(r"[^A-Za-z0-9]", "", clean_name.rsplit(".", 1)[-1])
        if ext:
            ascii_safe = f"{ascii_safe}.{ext}"
    encoded = quote(clean_name, safe="")
    return f'attachment; filename="{ascii_safe}"; filename*=UTF-8\'\'{encoded}'


def _targets_digest(targets: List[str]) -> str:
    norm = sorted(t.strip() for t in targets if t and t.strip())
    return hashlib.sha256("\n".join(norm).encode("utf-8")).hexdigest()


def _is_trusted_proxy_ip(host: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return False
    for cidr in settings.parsed_trusted_proxy_cidrs():
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if ip_obj.version == net.version and ip_obj in net:
                return True
        except ValueError:
            continue
    return False


# ========================== AUTH & TOTP MFA ==========================
def _client_ip(request: Request) -> str:
    """
    Extract client IP safely (F-07):
    - Only trust X-Forwarded-For when direct peer IP is inside TRUSTED_PROXY_CIDRS (e.g. Caddy).
    - Select the right-most untrusted IP so spoofed client-prepended XFF headers cannot bypass rate limiting.
    """
    peer = request.client.host if request.client else "unknown"
    if not _is_trusted_proxy_ip(peer):
        return peer

    fwd = request.headers.get("x-forwarded-for")
    if not fwd:
        return peer

    hops = [h.strip() for h in fwd.split(",") if h.strip()]
    for hop in reversed(hops):
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            continue
        if not _is_trusted_proxy_ip(hop):
            return hop
    return hops[-1] if hops else peer


def _registration_open(db: Session) -> bool:
    if settings.ALLOW_PUBLIC_REGISTRATION:
        return True
    return db.query(User).count() == 0


@router.get("/auth/config")
def auth_config(db: Session = Depends(get_db)):
    return {
        "registration_enabled": _registration_open(db),
        "bootstrap_required": db.query(User).count() == 0,
        "cookie_secure": settings.COOKIE_SECURE,
        "version": settings.APP_VERSION,
    }


@router.post("/auth/register")
def register(req: RegisterRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    client_ip = _client_ip(request)
    allowed, retry_after = auth_rate_limiter.check(
        key=f"register:{client_ip}",
        max_attempts=3,
        window_seconds=300,
    )
    if not allowed:
        record_audit(db, actor=req.email.strip().lower(), action="auth.register_rate_limited", result="blocked", meta={"ip": client_ip})
        raise HTTPException(
            status_code=429,
            detail=f"Too many registration attempts. Try again in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )

    pw_norm = req.password.strip().lower()
    if pw_norm in KNOWN_WEAK_PASSWORDS or "replace_with" in pw_norm:
        raise HTTPException(status_code=400, detail="Password is too weak or uses a known placeholder.")

    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": 7461829302})

    if not _registration_open(db):
        record_audit(db, actor=req.email.strip().lower(), action="auth.register_disabled", result="blocked", meta={"ip": client_ip})
        raise HTTPException(
            status_code=403,
            detail="Public operator registration is disabled. Set ALLOW_PUBLIC_REGISTRATION=true to enable.",
        )

    email = req.email.strip().lower()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="Email already registered.")
    user = User(email=email, full_name=req.full_name.strip(), password_hash=hash_password(req.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    _get_user_workspace(db, user)

    token = create_access_token(user.id, user.email, token_version=user.token_version)
    response.set_cookie(
        "poleaxe_session",
        token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )
    record_audit(db, actor=user.email, action="auth.register", owner_id=user.id, target_ref=user.id)
    return {"user": {"id": user.id, "email": user.email, "full_name": user.full_name, "mfa_enabled": user.mfa_enabled}}


@router.post("/auth/login")
def login(req: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    email = req.email.strip().lower()
    client_ip = _client_ip(request)
    ip_key = f"login:ip:{client_ip}"
    acct_key = f"login:acct:{email}"

    for rkey, limit_mult in ((ip_key, 1), (acct_key, 2)):
        allowed, retry_after = auth_rate_limiter.check(
            key=rkey,
            max_attempts=settings.AUTH_RATE_LIMIT_MAX_ATTEMPTS * limit_mult,
            window_seconds=settings.AUTH_RATE_LIMIT_WINDOW_SECONDS,
        )
        if not allowed:
            record_audit(db, actor=email, action="auth.login_rate_limited", result="blocked", meta={"ip": client_ip})
            raise HTTPException(
                status_code=429,
                detail=f"Too many login attempts. Try again in {retry_after}s.",
                headers={"Retry-After": str(retry_after)},
            )

    user = db.query(User).filter(User.email == email, User.is_active == True).first()
    stored_hash = user.password_hash if user else DUMMY_PASSWORD_HASH
    password_ok = verify_password(req.password, stored_hash)
    if not user or not password_ok:
        record_audit(db, actor=email, action="auth.login", result="failed", meta={"ip": client_ip})
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    if user.mfa_enabled and user.totp_secret:
        if not req.totp_code:
            raise HTTPException(status_code=401, detail="MFA_REQUIRED")
        try:
            plain_totp = decrypt_totp_secret(user.totp_secret, user.id)
        except Exception:
            raise HTTPException(status_code=500, detail="Failed to read MFA configuration.")
        if not verify_totp_code(plain_totp, req.totp_code, user_id=user.id, enforce_replay=True):
            record_audit(db, actor=email, action="auth.mfa_failed", owner_id=user.id, result="failed", meta={"ip": client_ip})
            raise HTTPException(status_code=401, detail="Invalid or already-used MFA verification code.")
        if not user.totp_secret.startswith("enc:v1:"):
            user.totp_secret = encrypt_totp_secret(plain_totp, user.id)
            db.commit()

    auth_rate_limiter.reset(ip_key)
    auth_rate_limiter.reset(acct_key)
    token = create_access_token(user.id, user.email, token_version=user.token_version)
    response.set_cookie(
        "poleaxe_session",
        token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )
    record_audit(db, actor=user.email, action="auth.login", owner_id=user.id, target_ref=user.id)
    return {"user": {"id": user.id, "email": user.email, "full_name": user.full_name, "mfa_enabled": user.mfa_enabled}}


@router.post("/auth/logout")
def logout(
    response: Response,
    poleaxe_session: Optional[str] = Cookie(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if poleaxe_session:
        try:
            payload = decode_access_token(poleaxe_session)
            token_revocation_store.revoke(payload.get("jti", ""), int(payload.get("exp", 0)))
        except HTTPException:
            pass
    response.delete_cookie("poleaxe_session", path="/")
    record_audit(db, actor=user.email, action="auth.logout", owner_id=user.id)
    return {"status": "logged_out"}


@router.get("/auth/me")
def me(user: User = Depends(get_current_user)):
    return {"id": user.id, "email": user.email, "full_name": user.full_name, "mfa_enabled": user.mfa_enabled}


@router.post("/auth/mfa/setup")
def mfa_setup(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is already enabled. Disable it first to rotate secret.")
    secret = generate_totp_secret()
    user.totp_secret = encrypt_totp_secret(secret, user.id)
    db.commit()
    uri = build_totp_uri(secret, user.email)
    record_audit(db, actor=user.email, action="auth.mfa_setup_initiated", owner_id=user.id, target_ref=user.id)
    return {"secret": secret, "otpauth_uri": uri}


@router.post("/auth/mfa/enable")
def mfa_enable(req: MfaVerifyRequest, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    allowed, retry_after = auth_rate_limiter.check(key=f"mfa:enable:{user.id}", max_attempts=5, window_seconds=60)
    if not allowed:
        raise HTTPException(status_code=429, detail=f"Too many MFA attempts. Try again in {retry_after}s.", headers={"Retry-After": str(retry_after)})
    if not user.totp_secret:
        raise HTTPException(status_code=400, detail="Run MFA setup first.")
    plain_totp = decrypt_totp_secret(user.totp_secret, user.id)
    if not verify_totp_code(plain_totp, req.code, user_id=user.id, enforce_replay=True):
        raise HTTPException(status_code=400, detail="Invalid 6-digit TOTP verification code.")
    user.mfa_enabled = True
    db.commit()
    record_audit(db, actor=user.email, action="auth.mfa_enabled", owner_id=user.id, target_ref=user.id)
    return {"mfa_enabled": True}


@router.post("/auth/mfa/disable")
def mfa_disable(
    req: MfaDisableRequest,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    allowed, retry_after = auth_rate_limiter.check(key=f"mfa:disable:{user.id}", max_attempts=5, window_seconds=60)
    if not allowed:
        raise HTTPException(status_code=429, detail=f"Too many MFA attempts. Try again in {retry_after}s.", headers={"Retry-After": str(retry_after)})
    if not user.mfa_enabled:
        raise HTTPException(status_code=400, detail="MFA is not currently enabled.")
    if not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid password.")
    plain_totp = decrypt_totp_secret(user.totp_secret, user.id) if user.totp_secret else ""
    if not plain_totp or not verify_totp_code(plain_totp, req.code, user_id=user.id, enforce_replay=True):
        raise HTTPException(status_code=401, detail="Invalid 6-digit TOTP verification code.")
    user.mfa_enabled = False
    user.totp_secret = None
    user.token_version = int(getattr(user, "token_version", 1) or 1) + 1
    db.commit()
    fresh_token = create_access_token(user.id, user.email, token_version=user.token_version)
    response.set_cookie(
        "poleaxe_session",
        fresh_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )
    record_audit(db, actor=user.email, action="auth.mfa_disabled", owner_id=user.id, target_ref=user.id)
    return {"mfa_enabled": False}


@router.post("/auth/change-password")
def change_password(
    req: ChangePasswordRequest,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    allowed, retry_after = auth_rate_limiter.check(key=f"pw:change:{user.id}", max_attempts=5, window_seconds=60)
    if not allowed:
        raise HTTPException(status_code=429, detail=f"Too many password change attempts. Try again in {retry_after}s.", headers={"Retry-After": str(retry_after)})
    if not verify_password(req.current_password, user.password_hash):
        raise HTTPException(status_code=401, detail="Current password is incorrect.")
    if req.current_password == req.new_password:
        raise HTTPException(status_code=400, detail="New password must differ from current password.")
    pw_norm = req.new_password.strip().lower()
    if pw_norm in KNOWN_WEAK_PASSWORDS or "replace_with" in pw_norm:
        raise HTTPException(status_code=400, detail="New password is too weak or uses a known placeholder.")
    user.password_hash = hash_password(req.new_password)
    user.token_version = int(getattr(user, "token_version", 1) or 1) + 1
    db.commit()
    fresh_token = create_access_token(user.id, user.email, token_version=user.token_version)
    response.set_cookie(
        "poleaxe_session",
        fresh_token,
        httponly=True,
        secure=settings.COOKIE_SECURE,
        samesite=settings.COOKIE_SAMESITE,
        path="/",
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )
    record_audit(db, actor=user.email, action="auth.password_changed", owner_id=user.id, target_ref=user.id)
    return {"status": "password_updated"}


# ========================== DASHBOARD ==========================
@router.get("/dashboard/overview")
def dashboard_overview(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ws = _get_user_workspace(db, user)
    projects = db.query(Project).filter(Project.workspace_id == ws.id, Project.is_archived == False).all()
    project_ids = [p.id for p in projects]

    proj_by_status = {"Draft": 0, "Ready": 0, "Active": 0, "Paused": 0, "Review": 0, "Completed": 0}
    for p in projects:
        proj_by_status[p.status] = proj_by_status.get(p.status, 0) + 1

    scope_inc = 0
    scope_exc = 0
    assets_total = 0
    assets_in_scope = 0
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    status_counts = {"New": 0, "Needs Review": 0, "Confirmed": 0, "False Positive": 0, "Fixed": 0}

    if project_ids:
        for is_inc, cnt in (
            db.query(ScopeEntry.is_inclusion, func.count(ScopeEntry.id))
            .filter(ScopeEntry.project_id.in_(project_ids))
            .group_by(ScopeEntry.is_inclusion)
            .all()
        ):
            if is_inc:
                scope_inc = int(cnt)
            else:
                scope_exc = int(cnt)

        for st, cnt in (
            db.query(Asset.scope_status, func.count(Asset.id))
            .filter(Asset.project_id.in_(project_ids))
            .group_by(Asset.scope_status)
            .all()
        ):
            assets_total += int(cnt)
            if st == "in_scope":
                assets_in_scope = int(cnt)

        for sev, cnt in (
            db.query(Finding.severity, func.count(Finding.id))
            .filter(Finding.project_id.in_(project_ids))
            .group_by(Finding.severity)
            .all()
        ):
            k = (sev or "info").lower()
            sev_counts[k] = sev_counts.get(k, 0) + int(cnt)

        for fst, cnt in (
            db.query(Finding.status, func.count(Finding.id))
            .filter(Finding.project_id.in_(project_ids))
            .group_by(Finding.status)
            .all()
        ):
            status_counts[fst] = status_counts.get(fst, 0) + int(cnt)

    jobs = db.query(Job).filter(Job.project_id.in_(project_ids)).order_by(desc(Job.created_at)).limit(50).all() if project_ids else []
    recent_audit = db.query(AuditEvent).filter(
        (AuditEvent.owner_id == user.id) | (AuditEvent.project_id.in_(project_ids) if project_ids else False)
    ).order_by(desc(AuditEvent.timestamp)).limit(15).all()

    job_counts = {"Queued": 0, "Running": 0, "Completed": 0, "Failed": 0, "Cancelled": 0, "Blocked": 0}
    for j in jobs:
        job_counts[j.status] = job_counts.get(j.status, 0) + 1

    registry = get_tool_registry().list_all()
    available_tools = sum(1 for t in registry if t["binary_available"])

    return {
        "projects_total": len(projects),
        "projects_by_status": proj_by_status,
        "scope_health": {
            "inclusions": scope_inc,
            "exclusions": scope_exc,
            "assets_in_scope": assets_in_scope,
            "assets_total": assets_total,
        },
        "jobs_summary": job_counts,
        "active_jobs": [
            {
                "id": j.id,
                "project_id": j.project_id,
                "tool_key": j.tool_key,
                "status": j.status,
                "progress": j.progress,
                "created_at": j.created_at.isoformat(),
            }
            for j in jobs[:8]
        ],
        "findings_severity": sev_counts,
        "findings_status": status_counts,
        "worker_health": {
            "status": "online",
            "mode": settings.EXECUTION_MODE,
            "tools_registered": len(registry),
            "tools_installed_locally": available_tools,
            "heartbeat_utc": datetime.now(timezone.utc).isoformat(),
        },
        "recent_activity": [
            {
                "id": a.id,
                "actor": a.actor,
                "action": a.action,
                "target_ref": a.target_ref,
                "result": a.result,
                "timestamp": a.timestamp.isoformat(),
            }
            for a in recent_audit
        ],
    }


# ========================== PROJECTS ==========================
@router.post("/projects")
def create_project(req: ProjectCreate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ws = _get_user_workspace(db, user)
    proj = Project(
        workspace_id=ws.id,
        name=req.name.strip(),
        description=req.description,
        assessment_type=req.assessment_type,
        target_organization=req.target_organization,
        authorization_ref=req.authorization_ref,
        authorization_confirmed=req.authorization_confirmed,
        rules_of_engagement=req.rules_of_engagement,
        start_date=req.start_date,
        valid_until=req.valid_until,
        status="Ready" if req.authorization_confirmed else "Draft",
    )
    db.add(proj)
    db.commit()
    db.refresh(proj)
    record_audit(db, actor=user.email, action="project.create", owner_id=user.id, project_id=proj.id, target_ref=proj.name)
    return _serialize_project(proj)


@router.get("/projects")
def list_projects(include_archived: bool = False, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ws = _get_user_workspace(db, user)
    q = db.query(Project).filter(Project.workspace_id == ws.id)
    if not include_archived:
        q = q.filter(Project.is_archived == False)
    projects = q.order_by(desc(Project.updated_at)).all()
    return [_serialize_project(p) for p in projects]


@router.get("/projects/{project_id}")
def get_project(project_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    data = _serialize_project(proj)
    data["counts"] = {
        "scopes": db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).count(),
        "assets": db.query(Asset).filter(Asset.project_id == proj.id).count(),
        "jobs": db.query(Job).filter(Job.project_id == proj.id).count(),
        "findings": db.query(Finding).filter(Finding.project_id == proj.id).count(),
        "evidence": db.query(Evidence).filter(Evidence.project_id == proj.id).count(),
        "reports": db.query(Report).filter(Report.project_id == proj.id).count(),
    }
    return data


@router.patch("/projects/{project_id}")
def update_project(project_id: str, req: ProjectUpdate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    for field, val in req.model_dump(exclude_unset=True).items():
        if field == "status" and val is not None:
            val = val.value if hasattr(val, "value") else str(val)
        setattr(proj, field, val)
    db.commit()
    db.refresh(proj)
    record_audit(db, actor=user.email, action="project.update", owner_id=user.id, project_id=proj.id, target_ref=proj.name)
    return _serialize_project(proj)


@router.delete("/projects/{project_id}")
def delete_project(project_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    name = proj.name
    storage_keys = [
        r[0]
        for r in db.query(Evidence.storage_key).filter(Evidence.project_id == proj.id).all()
        if r and r[0]
    ] + [
        r[0]
        for r in db.query(Report.storage_key).filter(Report.project_id == proj.id).all()
        if r and r[0]
    ]
    db.delete(proj)
    db.commit()
    for skey in storage_keys:
        try:
            storage_service.delete(skey)
        except Exception:
            pass
    record_audit(db, actor=user.email, action="project.delete", owner_id=user.id, project_id=project_id, target_ref=name)
    return {"deleted": True, "project_id": project_id}


def _serialize_project(p: Project) -> dict:
    return {
        "id": p.id,
        "name": p.name,
        "description": p.description,
        "assessment_type": p.assessment_type,
        "target_organization": p.target_organization,
        "status": p.status,
        "authorization_ref": p.authorization_ref,
        "authorization_confirmed": p.authorization_confirmed,
        "rules_of_engagement": p.rules_of_engagement,
        "start_date": p.start_date.isoformat() if p.start_date else None,
        "valid_until": p.valid_until.isoformat() if p.valid_until else None,
        "is_archived": p.is_archived,
        "created_at": p.created_at.isoformat(),
        "updated_at": p.updated_at.isoformat(),
    }


# ========================== SCOPE ENGINE (F-02 Strict Validation) ==========================
@router.post("/projects/{project_id}/scope")
def add_scope_entry(project_id: str, req: ScopeEntryCreate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    try:
        norm_type, norm_val = validate_scope_rule_syntax(
            req.entry_type, req.value, ports=req.ports, protocols=req.protocols
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    entry = ScopeEntry(
        project_id=proj.id,
        entry_type=norm_type,
        value=norm_val,
        is_inclusion=req.is_inclusion,
        ports=req.ports,
        protocols=req.protocols,
        notes=req.notes,
        expires_at=req.expires_at,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    record_audit(db, actor=user.email, action="scope.add", owner_id=user.id, project_id=proj.id, target_ref=f"{'INC' if entry.is_inclusion else 'EXC'}:{entry.value}")
    return _serialize_scope(entry)


@router.post("/projects/{project_id}/scope/bulk")
def bulk_import_scope(project_id: str, req: ScopeBulkImport, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    validated_items = []
    for idx, item in enumerate(req.entries):
        try:
            norm_type, norm_val = validate_scope_rule_syntax(
                item.entry_type, item.value, ports=item.ports, protocols=item.protocols
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid scope entry at index {idx}: {exc}")
        validated_items.append((norm_type, norm_val, item))

    created = []
    for norm_type, norm_val, item in validated_items:
        entry = ScopeEntry(
            project_id=proj.id,
            entry_type=norm_type,
            value=norm_val,
            is_inclusion=item.is_inclusion,
            ports=item.ports,
            protocols=item.protocols,
            notes=item.notes,
            expires_at=item.expires_at,
        )
        db.add(entry)
        created.append(entry)
    db.commit()
    record_audit(db, actor=user.email, action="scope.bulk_import", owner_id=user.id, project_id=proj.id, meta={"count": len(created)})
    return [_serialize_scope(e) for e in created]


def _infer_scope_entry_type(raw_val: str) -> str:
    val = raw_val.strip()
    if val.startswith(("http://", "https://")):
        return "url_prefix"
    if val.startswith("*."):
        return "wildcard"
    if "/" in val:
        try:
            ipaddress.ip_network(val, strict=False)
            return "cidr"
        except ValueError:
            pass
    try:
        ipaddress.ip_address(val)
        return "ip"
    except ValueError:
        pass
    return "domain"


@router.post("/projects/{project_id}/scope/import/hackerone")
def import_hackerone_scope(
    project_id: str,
    req: ScopeHackerOneImportRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    try:
        snapshot = ScopeImporter().import_hackerone(
            program_name=req.program_name or proj.name,
            csv_text=req.csv_text,
            proxy_json_text=req.proxy_json_text,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse HackerOne scope CSV: {exc}")

    existing_keys = {
        (bool(s.is_inclusion), s.entry_type.lower(), s.value.lower())
        for s in db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    }

    planned: List[dict] = []
    skipped: List[dict] = []
    warnings: List[dict] = []

    for item in snapshot.items:
        if item.warnings:
            warnings.append({"identifier": item.identifier, "warnings": list(item.warnings)})
        if item.category not in ("web_target", "third_party_hosted", "hard_exclude"):
            skipped.append({"identifier": item.identifier, "reason": item.category})
            continue
        is_inc = item.category != "hard_exclude"
        for cand in _expand_domain_pattern(item.identifier):
            etype = _infer_scope_entry_type(cand)
            try:
                norm_type, norm_val = validate_scope_rule_syntax(etype, cand)
            except ValueError:
                skipped.append({"identifier": cand, "reason": "invalid_scope_syntax"})
                continue
            key = (is_inc, norm_type.lower(), norm_val.lower())
            if key in existing_keys:
                skipped.append({"identifier": norm_val, "reason": "duplicate"})
                continue
            existing_keys.add(key)
            note_bits = [f"H1:{item.category}"]
            if item.eligible_for_bounty:
                note_bits.append("bounty")
            if item.max_severity and item.max_severity != "none":
                note_bits.append(f"max:{item.max_severity}")
            planned.append({
                "entry_type": norm_type,
                "value": norm_val,
                "is_inclusion": is_inc,
                "notes": " | ".join(note_bits),
            })

    created_entries: List[ScopeEntry] = []
    if req.apply and planned:
        for p_item in planned:
            entry = ScopeEntry(
                project_id=proj.id,
                entry_type=p_item["entry_type"],
                value=p_item["value"],
                is_inclusion=p_item["is_inclusion"],
                notes=p_item["notes"],
            )
            db.add(entry)
            created_entries.append(entry)
        db.commit()
        for entry in created_entries:
            db.refresh(entry)
        record_audit(
            db,
            actor=user.email,
            action="scope.import_hackerone",
            owner_id=user.id,
            project_id=proj.id,
            target_ref=snapshot.snapshot_id,
            meta={"added": len(created_entries), "skipped": len(skipped)},
        )

    return {
        "snapshot_id": snapshot.snapshot_id,
        "applied": req.apply,
        "stats": snapshot.stats,
        "added_count": len(created_entries) if req.apply else len(planned),
        "skipped_count": len(skipped),
        "warnings": warnings,
        "skipped": skipped[:50],
        "entries": [_serialize_scope(e) for e in created_entries] if req.apply else planned,
    }


@router.get("/projects/{project_id}/scope")
def list_scope(project_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    entries = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).order_by(ScopeEntry.is_inclusion, ScopeEntry.created_at).all()
    return [_serialize_scope(e) for e in entries]


@router.delete("/projects/{project_id}/scope/{scope_id}")
def delete_scope(project_id: str, scope_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    entry = db.query(ScopeEntry).filter(ScopeEntry.id == scope_id, ScopeEntry.project_id == proj.id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Scope entry not found.")
    val = entry.value
    db.delete(entry)
    db.commit()
    record_audit(db, actor=user.email, action="scope.delete", owner_id=user.id, project_id=proj.id, target_ref=val)
    return {"deleted": True}


@router.post("/projects/{project_id}/scope/validate")
def validate_scope(project_id: str, req: ScopeValidateRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    engine = build_scope_engine_for_project(proj, scopes, resolve_dns=req.resolve_dns)
    results = []
    for t in req.targets:
        r = engine.validate(t)
        results.append({
            "target": r.target,
            "allowed": r.allowed,
            "normalized_host": r.normalized_host,
            "resolved_ips": r.resolved_ips,
            "matched_rule": r.matched_rule,
            "reason": r.reason,
        })
    return {"project_id": proj.id, "results": results}


def _serialize_scope(s: ScopeEntry) -> dict:
    return {
        "id": s.id,
        "project_id": s.project_id,
        "entry_type": s.entry_type,
        "value": s.value,
        "is_inclusion": s.is_inclusion,
        "ports": s.ports,
        "protocols": s.protocols,
        "notes": s.notes,
        "expires_at": s.expires_at.isoformat() if s.expires_at else None,
        "created_at": s.created_at.isoformat(),
    }


# ========================== ASSETS ==========================
@router.get("/projects/{project_id}/assets")
def list_assets(
    project_id: str,
    scope_status: Optional[str] = Query(default=None),
    asset_type: Optional[str] = Query(default=None),
    live_only: bool = Query(default=False),
    has_params: bool = Query(default=False),
    limit: Optional[int] = Query(default=None, ge=1, le=5000),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    q = db.query(Asset).filter(Asset.project_id == proj.id)
    if scope_status:
        q = q.filter(Asset.scope_status == scope_status.strip().lower())
    if asset_type:
        q = q.filter(Asset.asset_type == asset_type.strip().lower())
    if has_params:
        q = q.filter(Asset.canonical_value.contains("?"))
    q = q.order_by(desc(Asset.last_seen))
    if limit and not live_only and not has_params:
        q = q.limit(limit)

    filtered = []
    for a in q.yield_per(500):
        meta = a.meta if isinstance(a.meta, dict) else {}
        val = a.canonical_value or ""
        if live_only:
            has_http_status = meta.get("status_code") is not None or meta.get("status") is not None
            if not (has_http_status or (a.asset_type == "url" and val.startswith(("http://", "https://")))):
                continue
        if has_params:
            if "?" not in val or "=" not in val.split("?", 1)[1]:
                continue
        filtered.append(a)
        if limit and len(filtered) >= limit:
            break

    return [
        {
            "id": a.id,
            "asset_type": a.asset_type,
            "canonical_value": a.canonical_value,
            "scope_status": a.scope_status,
            "confidence": a.confidence,
            "metadata": a.meta,
            "first_seen": a.first_seen.isoformat(),
            "last_seen": a.last_seen.isoformat(),
        }
        for a in filtered
    ]


# ========================== ENCRYPTED AUTH VAULT PROFILES ==========================
def _vault_key() -> bytes:
    seed = settings.POLEAXE_VAULT_KEY or settings.SECRET_KEY
    return hashlib.sha256(f"poleaxe-auth-vault-v1:{seed}".encode("utf-8")).digest()


def _decrypt_auth_profile(prof: AuthProfile, db: Optional[Session] = None) -> Dict[str, str]:
    from app.vault.auth_vault import _aead_encrypt, decrypt_auth_profile_record

    primary_seed = settings.POLEAXE_VAULT_KEY or settings.SECRET_KEY
    try:
        return decrypt_auth_profile_record(prof, primary_seed)
    except ValueError:
        raise HTTPException(status_code=400, detail="Auth profile has expired. Create a fresh session profile.")
    except Exception:
        if settings.POLEAXE_VAULT_KEY and settings.POLEAXE_VAULT_KEY != settings.SECRET_KEY:
            try:
                hdrs = decrypt_auth_profile_record(prof, settings.SECRET_KEY)
                # Transparently re-encrypt with POLEAXE_VAULT_KEY so Worker can decrypt without JWT SECRET_KEY
                if db is not None:
                    nonce = os.urandom(12)
                    aad = f"{prof.project_id}:{prof.id}".encode("utf-8")
                    ct = _aead_encrypt(_vault_key(), nonce, json.dumps(hdrs).encode("utf-8"), aad)
                    prof.nonce_b64 = base64.b64encode(nonce).decode("ascii")
                    prof.ciphertext_b64 = base64.b64encode(ct).decode("ascii")
                    db.commit()
                return hdrs
            except Exception:
                pass
        raise HTTPException(status_code=500, detail="Failed to decrypt AuthVault profile.")


@router.get("/projects/{project_id}/auth-profiles")
def list_auth_profiles(project_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    rows = db.query(AuthProfile).filter(AuthProfile.project_id == proj.id).order_by(desc(AuthProfile.created_at)).all()
    now = datetime.now(timezone.utc)
    out = []
    for r in rows:
        exp = r.expires_at
        if exp and exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        out.append({
            "id": r.id,
            "project_id": r.project_id,
            "name": r.name,
            "header_names": r.header_names_json or [],
            "expired": bool(exp and exp < now),
            "expires_at": r.expires_at.isoformat() if r.expires_at else None,
            "created_at": r.created_at.isoformat(),
        })
    return out


@router.post("/projects/{project_id}/auth-profiles")
def create_auth_profile(
    project_id: str,
    req: AuthProfileCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    clean_headers: dict[str, str] = {}
    for k, v in req.headers.items():
        ks, vs = str(k).strip(), str(v).strip()
        if not ks or not vs or any(ch in ks or ch in vs for ch in ("\r", "\n", "\x00")):
            raise HTTPException(status_code=400, detail="Invalid header name or value.")
        clean_headers[ks] = vs
    if not clean_headers:
        raise HTTPException(status_code=400, detail="At least one valid header is required.")

    prof_id = str(uuid.uuid4())
    nonce = os.urandom(12)
    aad = f"{proj.id}:{prof_id}".encode("utf-8")
    ct = _aead_encrypt(_vault_key(), nonce, json.dumps(clean_headers, sort_keys=True).encode("utf-8"), aad)
    exp = datetime.now(timezone.utc) + timedelta(hours=req.ttl_hours)

    prof = AuthProfile(
        id=prof_id,
        project_id=proj.id,
        name=req.name.strip(),
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        ciphertext_b64=base64.b64encode(ct).decode("ascii"),
        header_names_json=sorted(clean_headers.keys()),
        expires_at=exp,
    )
    db.add(prof)
    db.commit()
    db.refresh(prof)
    record_audit(
        db,
        actor=user.email,
        action="vault.profile_create",
        owner_id=user.id,
        project_id=proj.id,
        target_ref=prof.id,
        meta={"name": prof.name, "headers": prof.header_names_json},
    )
    return {
        "id": prof.id,
        "project_id": prof.project_id,
        "name": prof.name,
        "header_names": prof.header_names_json,
        "expires_at": prof.expires_at.isoformat() if prof.expires_at else None,
        "created_at": prof.created_at.isoformat(),
    }


@router.delete("/projects/{project_id}/auth-profiles/{profile_id}")
def delete_auth_profile(
    project_id: str,
    profile_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    prof = db.query(AuthProfile).filter(AuthProfile.id == profile_id, AuthProfile.project_id == proj.id).first()
    if not prof:
        raise HTTPException(status_code=404, detail="Auth profile not found.")
    db.delete(prof)
    db.commit()
    record_audit(db, actor=user.email, action="vault.profile_delete", owner_id=user.id, project_id=proj.id, target_ref=profile_id)
    return {"deleted": True, "profile_id": profile_id}


# ========================== SERVER-SIDE APPROVALS (F-09) ==========================
def _needs_server_approval(adapter, config: dict) -> bool:
    if adapter.requires_explicit_approval:
        return True
    if adapter.tool_key == "amass" and config.get("passive") is False:
        return True
    if adapter.tool_key == "nuclei":
        if bool(config.get("enable_oob", False)):
            return True
        from packages.tool_adapters.scanning.nuclei import APPROVAL_REQUIRED_TAGS
        raw_tags = config.get("tags") or []
        if isinstance(raw_tags, str):
            tags = {t.strip().lower() for t in raw_tags.split(",") if t.strip()}
        else:
            tags = {str(t).strip().lower() for t in raw_tags if str(t).strip()}
        if tags.intersection(APPROVAL_REQUIRED_TAGS):
            return True
    return False


def _verify_server_approval(
    db: Session,
    user: User,
    proj: Project,
    tool_key: str,
    targets: List[str],
    approval_id: Optional[str],
) -> JobApproval:
    if not approval_id:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Tool '{tool_key}' requires a server-side approval record (approval_id). "
                "Self-attested explicit_approval booleans are not accepted."
            ),
        )
    rec = (
        db.query(JobApproval)
        .filter(
            JobApproval.id == approval_id,
            JobApproval.project_id == proj.id,
            JobApproval.user_id == user.id,
            JobApproval.tool_key == tool_key,
        )
        .first()
    )
    if not rec:
        raise HTTPException(status_code=403, detail="Invalid or unauthorized approval_id for this project/tool.")
    if rec.consumed_job_id is not None:
        raise HTTPException(status_code=403, detail="Approval record has already been consumed by another job.")
    exp = rec.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp < datetime.now(timezone.utc):
        raise HTTPException(status_code=403, detail="Approval record has expired. Request a new approval.")
    if rec.targets_hash != _targets_digest(targets):
        raise HTTPException(status_code=403, detail="Targets do not match the approved target set.")
    return rec


@router.post("/projects/{project_id}/approvals")
def create_job_approval(
    project_id: str,
    req: JobApprovalCreate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    if proj.is_archived or proj.status not in EXECUTABLE_PROJECT_STATUSES:
        raise HTTPException(status_code=400, detail=f"Cannot approve jobs on project with status '{proj.status}'.")
    if not proj.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Project authorization must be confirmed first.")

    try:
        get_tool_registry().get(req.tool_key)
    except KeyError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    engine = build_scope_engine_for_project(proj, scopes, resolve_dns=False)
    for t in req.targets:
        try:
            engine.assert_allowed(t)
        except ScopeBlockedError as exc:
            raise HTTPException(status_code=403, detail=f"Scope Engine Blocked: {exc}")

    now = datetime.now(timezone.utc)
    approval = JobApproval(
        project_id=proj.id,
        user_id=user.id,
        tool_key=req.tool_key,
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
        action="approval.grant",
        owner_id=user.id,
        project_id=proj.id,
        target_ref=approval.id,
        meta={"tool_key": req.tool_key, "targets": req.targets, "justification": approval.justification},
    )
    return {
        "approval_id": approval.id,
        "tool_key": approval.tool_key,
        "expires_at": approval.expires_at.isoformat(),
    }


# ========================== TOOLS & JOBS ==========================
@router.get("/tools")
def list_tools(user: User = Depends(get_current_user)):
    tools = get_tool_registry().list_all()
    if settings.EXECUTION_MODE.lower().strip() == "celery":
        # All 10 pinned tool binaries live inside the isolated worker container (workers/execution/Dockerfile),
        # not inside the control-plane API container.
        for t in tools:
            t["binary_available"] = True
            t["execution_plane"] = "worker"
    return tools


@router.post("/projects/{project_id}/jobs/preview")
def preview_job(project_id: str, req: JobPreviewRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    engine = build_scope_engine_for_project(proj, scopes, resolve_dns=False)

    try:
        adapter = get_tool_registry().get(req.tool_key)
    except KeyError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    cfg = dict(req.config)
    cfg["preset"] = req.preset
    auth_profile_id = (req.auth_profile_id or "").strip() or None
    if auth_profile_id:
        prof = db.query(AuthProfile).filter(AuthProfile.id == auth_profile_id, AuthProfile.project_id == proj.id).first()
        if not prof:
            raise HTTPException(status_code=404, detail="Specified auth_profile_id not found in this project.")
        _decrypt_auth_profile(prof, db=db)

    server_approved = False
    if _needs_server_approval(adapter, cfg):
        _verify_server_approval(db, user, proj, req.tool_key, req.targets, req.approval_id)
        server_approved = True

    try:
        validated = adapter.validate_config(cfg, req.targets, engine, explicit_approval=server_approved)
        with tempfile.TemporaryDirectory(prefix="poleaxe_preview_") as preview_dir:
            argv = adapter.build_argv(validated, req.targets, preview_dir)
        preview_cmd = adapter.format_command_preview(argv)
    except (ScopeBlockedError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if auth_profile_id:
        validated["auth_profile_id"] = auth_profile_id

    return {
        "valid": True,
        "tool_key": req.tool_key,
        "validated_config": _redact_job_config(validated),
        "command_preview": preview_cmd,
        "argv_count": len(argv),
        "binary_available": adapter.check_binary() is not None,
    }


@router.post("/projects/{project_id}/jobs")
def create_job(project_id: str, req: JobCreateRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    if proj.is_archived or proj.status not in EXECUTABLE_PROJECT_STATUSES:
        raise HTTPException(
            status_code=400,
            detail=f"Jobs cannot be queued while project status is '{proj.status}' or archived (F-08).",
        )
    if not proj.authorization_confirmed:
        raise HTTPException(
            status_code=400,
            detail="Project authorization must be confirmed before executing active or passive jobs.",
        )

    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    if not any(s.is_inclusion for s in scopes):
        raise HTTPException(status_code=400, detail="Project has no active inclusion scope entries (fail-closed).")

    try:
        adapter = get_tool_registry().get(req.tool_key)
    except KeyError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    cfg = dict(req.config)
    cfg["preset"] = req.preset
    auth_profile_id = (req.auth_profile_id or "").strip() or None
    if auth_profile_id:
        prof = db.query(AuthProfile).filter(AuthProfile.id == auth_profile_id, AuthProfile.project_id == proj.id).first()
        if not prof:
            raise HTTPException(status_code=404, detail="Specified auth_profile_id not found in this project.")
        _decrypt_auth_profile(prof, db=db)

    approval_rec: Optional[JobApproval] = None
    server_approved = False
    if _needs_server_approval(adapter, cfg):
        approval_rec = _verify_server_approval(db, user, proj, req.tool_key, req.targets, req.approval_id)
        server_approved = True

    engine = build_scope_engine_for_project(proj, scopes, resolve_dns=False)
    try:
        validated = adapter.validate_config(cfg, req.targets, engine, explicit_approval=server_approved)
        with tempfile.TemporaryDirectory(prefix="poleaxe_preview_") as preview_dir:
            argv = adapter.build_argv(validated, req.targets, preview_dir)
        preview_cmd = adapter.format_command_preview(argv)
    except ScopeBlockedError as exc:
        record_audit(db, actor=user.email, action="job.scope_denied", owner_id=user.id, project_id=proj.id, result="blocked", meta={"reason": str(exc)})
        raise HTTPException(status_code=403, detail=f"Scope Engine Blocked: {exc}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    if auth_profile_id:
        validated["auth_profile_id"] = auth_profile_id
    if req.tool_key == "subfinder":
        validated["_operator_user_id"] = user.id

    job = Job(
        project_id=proj.id,
        tool_key=req.tool_key,
        tool_version=adapter.adapter_version,
        preset=req.preset,
        status="Queued",
        targets_json=req.targets,
        config_json=validated,
        command_preview=preview_cmd,
        explicit_approval=server_approved,
    )
    db.add(job)
    db.flush()

    if approval_rec is not None:
        updated_rows = (
            db.query(JobApproval)
            .filter(
                JobApproval.id == approval_rec.id,
                JobApproval.consumed_job_id.is_(None),
            )
            .update({"consumed_job_id": job.id}, synchronize_session=False)
        )
        if updated_rows != 1:
            db.rollback()
            raise HTTPException(status_code=409, detail="Approval record has already been consumed by another job.")

    if proj.status in ("Draft", "Ready"):
        proj.status = "Active"
    db.commit()
    db.refresh(job)

    try:
        task_id = dispatch_job(job.id)
    except BrokerUnavailableError as exc:
        job.status = "Failed"
        job.error_message = str(exc)
        job.ended_at = datetime.now(timezone.utc)
        db.commit()
        record_audit(db, actor=user.email, action="job.dispatch_failed", owner_id=user.id, project_id=proj.id, target_ref=job.id, result="failed", meta={"error": str(exc)})
        raise HTTPException(status_code=503, detail=str(exc))

    job.celery_task_id = task_id
    db.commit()

    record_audit(db, actor=user.email, action="job.create", owner_id=user.id, project_id=proj.id, target_ref=job.id, meta={"tool": req.tool_key, "targets": req.targets})
    return _serialize_job(job)


@router.get("/jobs")
def list_all_jobs(project_id: Optional[str] = None, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ws = _get_user_workspace(db, user)
    proj_ids = [p.id for p in db.query(Project).filter(Project.workspace_id == ws.id).all()]
    q = db.query(Job).filter(Job.project_id.in_(proj_ids)) if proj_ids else db.query(Job).filter(False)
    if project_id:
        q = q.filter(Job.project_id == project_id)
    jobs = q.order_by(desc(Job.created_at)).limit(100).all()
    return [_serialize_job(j) for j in jobs]


@router.get("/jobs/{job_id}")
def get_job(job_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found.")
    _require_project(db, user, job.project_id)
    return _serialize_job(job)


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found.")
    _require_project(db, user, job.project_id)
    if job.status in ("Queued", "Running", "Pending Approval"):
        job.status = "Cancelled"
        job.ended_at = datetime.now(timezone.utc)
        job.error_message = "Cancelled by operator."
        db.commit()
        revoke_egress_session(job.id)
        record_audit(db, actor=user.email, action="job.cancel", owner_id=user.id, project_id=job.project_id, target_ref=job.id)
    return _serialize_job(job)


@router.get("/jobs/{job_id}/events")
def get_job_events(job_id: str, after_seq: int = 0, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found.")
    _require_project(db, user, job.project_id)
    events = (
        db.query(JobEvent)
        .filter(JobEvent.job_id == job.id, JobEvent.seq > after_seq)
        .order_by(JobEvent.seq)
        .limit(500)
        .all()
    )
    return [
        {"seq": e.seq, "event_type": e.event_type, "payload": e.payload, "created_at": e.created_at.isoformat()}
        for e in events
    ]


@router.get("/jobs/{job_id}/stream")
async def stream_job_events(
    job_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found.")
    _require_project(db, user, job.project_id)

    def _poll_events(jid: str, after_seq: int):
        s = SessionLocal()
        try:
            evs = (
                s.query(JobEvent)
                .filter(JobEvent.job_id == jid, JobEvent.seq > after_seq)
                .order_by(JobEvent.seq)
                .limit(200)
                .all()
            )
            payloads = [
                {
                    "seq": ev.seq,
                    "event_type": ev.event_type,
                    "payload": ev.payload,
                    "created_at": ev.created_at.isoformat(),
                }
                for ev in evs
            ]
            cur = s.query(Job.status).filter(Job.id == jid).first()
            return payloads, (cur[0] if cur else None)
        finally:
            s.close()

    async def event_gen():
        last_seq = 0
        idle_ticks = 0
        max_ticks = 14400  # up to 2 hours at 0.5s polling interval
        for _ in range(max_ticks):
            if await request.is_disconnected():
                break
            payloads, status_val = await asyncio.to_thread(_poll_events, job_id, last_seq)
            if payloads:
                idle_ticks = 0
                for item in payloads:
                    last_seq = item["seq"]
                    yield f"data: {json.dumps(item)}\n\n"
            else:
                idle_ticks += 1
                if idle_ticks % 30 == 0:
                    yield ": keep-alive\n\n"

            if status_val in ("Completed", "Failed", "Cancelled", "Timed Out", "Blocked") and not payloads:
                yield f"event: done\ndata: {json.dumps({'status': status_val})}\n\n"
                break
            await asyncio.sleep(0.5)

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


def _redact_job_config(cfg: dict) -> dict:
    if not isinstance(cfg, dict):
        return {}
    safe = {k: v for k, v in cfg.items() if not str(k).startswith("_")}
    if "custom_headers" in safe and isinstance(safe["custom_headers"], list):
        safe["custom_headers"] = [redact_sensitive(str(h)) for h in safe["custom_headers"]]
    return safe


def _serialize_job(j: Job) -> dict:
    return {
        "id": j.id,
        "project_id": j.project_id,
        "tool_key": j.tool_key,
        "tool_version": j.tool_version,
        "preset": j.preset,
        "status": j.status,
        "targets": j.targets_json,
        "config": _redact_job_config(j.config_json or {}),
        "command_preview": j.command_preview,
        "progress": j.progress,
        "error_message": j.error_message,
        "assets_found_count": j.assets_found_count,
        "findings_found_count": j.findings_found_count,
        "created_at": j.created_at.isoformat(),
        "started_at": j.started_at.isoformat() if j.started_at else None,
        "ended_at": j.ended_at.isoformat() if j.ended_at else None,
    }


# ========================== FINDINGS ==========================
@router.get("/projects/{project_id}/findings")
def list_findings(project_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    rows = db.query(Finding).filter(Finding.project_id == proj.id).order_by(desc(Finding.created_at)).all()
    return [_serialize_finding(f) for f in rows]


@router.get("/findings")
def list_all_findings(project_id: Optional[str] = None, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ws = _get_user_workspace(db, user)
    proj_ids = [p.id for p in db.query(Project).filter(Project.workspace_id == ws.id).all()]
    q = db.query(Finding).filter(Finding.project_id.in_(proj_ids)) if proj_ids else db.query(Finding).filter(False)
    if project_id:
        q = q.filter(Finding.project_id == project_id)
    return [_serialize_finding(f) for f in q.order_by(desc(Finding.created_at)).all()]


@router.post("/projects/{project_id}/findings")
def create_finding(project_id: str, req: FindingCreate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    dedup = hashlib.sha256(f"{proj.id}|{req.title.lower()}|{req.affected_asset.lower()}|{req.endpoint.lower()}".encode()).hexdigest()
    f = Finding(
        project_id=proj.id,
        title=req.title.strip(),
        severity=req.severity.value,
        confidence=req.confidence.value,
        status=req.status.value,
        affected_asset=req.affected_asset,
        endpoint=req.endpoint,
        cve=req.cve,
        cwe=req.cwe,
        dedup_hash=dedup,
        description=req.description,
        impact=req.impact,
        reproduction_steps=req.reproduction_steps,
        remediation=req.remediation,
        analyst_notes=req.analyst_notes,
        references_json=req.references,
    )
    db.add(f)
    db.commit()
    db.refresh(f)
    record_audit(db, actor=user.email, action="finding.create", owner_id=user.id, project_id=proj.id, target_ref=f.title)
    return _serialize_finding(f)


@router.patch("/findings/{finding_id}")
def update_finding(finding_id: str, req: FindingUpdate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found.")
    _require_project(db, user, f.project_id)
    for k, v in req.model_dump(exclude_unset=True).items():
        if hasattr(v, "value"):
            v = v.value
        setattr(f, k, v)
    db.commit()
    db.refresh(f)
    record_audit(db, actor=user.email, action="finding.update", owner_id=user.id, project_id=f.project_id, target_ref=f.id, meta={"status": f.status})
    return _serialize_finding(f)


def _serialize_finding(f: Finding) -> dict:
    return {
        "id": f.id,
        "project_id": f.project_id,
        "title": f.title,
        "severity": f.severity,
        "confidence": f.confidence,
        "status": f.status,
        "affected_asset": f.affected_asset,
        "endpoint": f.endpoint,
        "cve": f.cve,
        "cwe": f.cwe,
        "description": f.description,
        "impact": f.impact,
        "reproduction_steps": f.reproduction_steps,
        "remediation": f.remediation,
        "analyst_notes": f.analyst_notes,
        "references": f.references_json,
        "verification_spec": f.verification_spec_json,
        "created_at": f.created_at.isoformat(),
        "updated_at": f.updated_at.isoformat(),
    }


# ========================== CONTROLLED VALIDATION LAB ==========================
@router.post("/validation/replay")
def validation_replay(req: ValidationReplayRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, req.project_id)
    if proj.is_archived or proj.status not in EXECUTABLE_PROJECT_STATUSES:
        raise HTTPException(status_code=400, detail=f"Replay blocked on project with status '{proj.status}'.")
    if not proj.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Project authorization must be confirmed.")
    if req.finding_id:
        _require_finding_in_project(db, proj.id, req.finding_id)

    merged_headers: dict[str, str] = {}
    vault_secret_values: List[str] = []
    if req.auth_profile_id:
        prof = db.query(AuthProfile).filter(AuthProfile.id == req.auth_profile_id, AuthProfile.project_id == proj.id).first()
        if not prof:
            raise HTTPException(status_code=404, detail="Specified auth_profile_id not found in this project.")
        vault_hdrs = _decrypt_auth_profile(prof, db=db)
        merged_headers.update(vault_hdrs)
        vault_secret_values.extend(v for v in vault_hdrs.values() if isinstance(v, str) and len(v) >= 4)
    merged_headers.update(req.headers or {})

    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    engine = build_scope_engine_for_project(proj, scopes, resolve_dns=settings.SCOPE_RESOLVE_DNS)

    try:
        res = execute_controlled_replay(
            scope_engine=engine,
            method=req.method,
            url=req.url,
            headers=merged_headers,
            body=req.body,
            timeout_seconds=req.timeout_seconds,
            extra_secrets=vault_secret_values,
        )
    except ScopeBlockedError as exc:
        record_audit(db, actor=user.email, action="validation.replay_blocked", owner_id=user.id, project_id=proj.id, result="blocked", meta={"url": req.url, "reason": str(exc)})
        raise HTTPException(status_code=403, detail=f"Scope Engine Blocked: {exc}")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Replay failed: {exc}")

    saved_ev = None
    if req.save_as_evidence:
        blob = f"=== SANITIZED REQUEST ===\n{res['sanitized_request']}\n\n=== SANITIZED RESPONSE ===\n{res['sanitized_response']}\n".encode("utf-8")
        unique = uuid.uuid4().hex[:12]
        key = f"projects/{proj.id}/evidence/replay_{int(datetime.now(timezone.utc).timestamp())}_{unique}.http.txt"
        sha, size = storage_service.put_bytes(key, blob, "text/plain")
        ev = Evidence(
            project_id=proj.id,
            finding_id=req.finding_id,
            title=req.evidence_title or f"HTTP Replay {req.method} {req.url[:60]}",
            evidence_type="http_exchange",
            filename=os.path.basename(key),
            storage_key=key,
            sha256=sha,
            mime_type="text/plain",
            size_bytes=size,
            redaction_state="sanitized",
            source_tool="validation_lab",
        )
        db.add(ev)
        db.commit()
        db.refresh(ev)
        saved_ev = {"id": ev.id, "sha256": ev.sha256}

    record_audit(db, actor=user.email, action="validation.replay", owner_id=user.id, project_id=proj.id, target_ref=req.url)
    res["saved_evidence"] = saved_ev
    return res


@router.post("/validation/diff-replay")
def validation_diff_replay(
    req: DifferentialAuthReplayRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, req.project_id)
    if proj.is_archived or proj.status not in EXECUTABLE_PROJECT_STATUSES:
        raise HTTPException(status_code=400, detail=f"Differential replay blocked on project with status '{proj.status}'.")
    if not proj.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Project authorization must be confirmed.")
    if req.finding_id:
        _require_finding_in_project(db, proj.id, req.finding_id)

    primary_prof = (
        db.query(AuthProfile)
        .filter(AuthProfile.id == req.primary_auth_profile_id, AuthProfile.project_id == proj.id)
        .first()
    )
    if not primary_prof:
        raise HTTPException(status_code=404, detail="primary_auth_profile_id not found in this project.")
    primary_hdrs = _decrypt_auth_profile(primary_prof, db=db)

    secondary_hdrs = None
    if req.secondary_auth_profile_id:
        sec_prof = (
            db.query(AuthProfile)
            .filter(AuthProfile.id == req.secondary_auth_profile_id, AuthProfile.project_id == proj.id)
            .first()
        )
        if not sec_prof:
            raise HTTPException(status_code=404, detail="secondary_auth_profile_id not found in this project.")
        secondary_hdrs = _decrypt_auth_profile(sec_prof, db=db)

    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    engine = build_scope_engine_for_project(proj, scopes, resolve_dns=settings.SCOPE_RESOLVE_DNS)

    try:
        res = execute_differential_auth_replay(
            scope_engine=engine,
            method=req.method,
            url=req.url,
            primary_headers=primary_hdrs,
            secondary_headers=secondary_hdrs,
            base_headers=req.headers,
            include_unauthenticated=req.include_unauthenticated,
            body=req.body,
            timeout_seconds=req.timeout_seconds,
            confirm_state_changing=req.confirm_state_changing,
            run_negative_control=req.run_negative_control,
        )
    except ScopeBlockedError as exc:
        record_audit(
            db,
            actor=user.email,
            action="validation.diff_replay_blocked",
            owner_id=user.id,
            project_id=proj.id,
            result="blocked",
            meta={"url": req.url, "reason": str(exc)},
        )
        raise HTTPException(status_code=403, detail=f"Scope Engine Blocked: {exc}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Differential replay failed: {exc}")

    saved_ev = None
    if req.save_as_evidence:
        ev_lines = [
            "=== POLEAXE DIFFERENTIAL AUTH REPLAY MATRIX ===",
            f"Timestamp: {res['timestamp_utc']}",
            f"Target: {res['method']} {res['url']}",
            f"Overall Verdict: {res['overall_verdict']} (confidence={res['overall_confidence']}%)",
            "",
            "=== COMPARISONS ===",
            json.dumps(res["comparisons"], indent=2),
            "",
        ]
        for ctx_name, ctx_data in res["contexts"].items():
            ev_lines.extend([
                f"=== CONTEXT: {ctx_name.upper()} (HTTP {ctx_data['status_code']}) ===",
                f"cURL PoC: {ctx_data['redacted_curl']}",
                "",
                ctx_data["sanitized_request"],
                "",
                ctx_data["sanitized_response"],
                "",
            ])
        blob = "\n".join(ev_lines).encode("utf-8")
        unique = uuid.uuid4().hex[:12]
        key = f"projects/{proj.id}/evidence/diff_replay_{int(datetime.now(timezone.utc).timestamp())}_{unique}.http.txt"
        sha, size = storage_service.put_bytes(key, blob, "text/plain")
        ev = Evidence(
            project_id=proj.id,
            finding_id=req.finding_id,
            title=req.evidence_title or f"Differential Auth Replay [{res['overall_verdict']}] {req.method} {req.url[:50]}",
            evidence_type="http_exchange",
            filename=os.path.basename(key),
            storage_key=key,
            sha256=sha,
            mime_type="text/plain",
            size_bytes=size,
            redaction_state="sanitized",
            source_tool="differential_auth_replay",
        )
        db.add(ev)
        db.commit()
        db.refresh(ev)
        saved_ev = {"id": ev.id, "sha256": ev.sha256}

    record_audit(
        db,
        actor=user.email,
        action="validation.diff_replay",
        owner_id=user.id,
        project_id=proj.id,
        target_ref=req.url,
        meta={"verdict": res["overall_verdict"], "confidence": res["overall_confidence"]},
    )
    res["saved_evidence"] = saved_ev
    return res


# ========================== REPOSITORY CENTER (F-01 Hardened) ==========================
@router.get("/repositories")
def list_repositories(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    resources = ensure_default_resources(db)
    return [
        {
            "id": r.id,
            "name": r.name,
            "category": r.category,
            "source_url": r.source_url,
            "version": r.version,
            "pinned_commit": r.pinned_commit,
            "license": r.license,
            "checksum": r.checksum,
            "review_status": r.review_status,
            "installed": os.path.isdir(r.local_path),
            "last_checked_at": r.last_checked_at.isoformat(),
        }
        for r in resources
    ]


@router.post("/repositories/{repo_name}/sync")
def trigger_repo_sync(repo_name: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ensure_default_resources(db)
    try:
        res = sync_repository(db, repo_name)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit(db, actor=user.email, action="repository.sync", owner_id=user.id, target_ref=repo_name, meta=res)
    return res


@router.get("/repositories/{repo_name}/files")
def browse_repo_files(
    repo_name: str,
    q: str = "",
    path: str = "",
    user: User = Depends(get_current_user),
):
    try:
        return {"repo": repo_name, "path": path, "items": search_repository_files(repo_name, query=q, subpath=path)}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.get("/repositories/{repo_name}/preview")
def preview_repo_file(repo_name: str, path: str = Query(...), user: User = Depends(get_current_user)):
    try:
        return read_repository_file_preview(repo_name, path)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


# ========================== EVIDENCE MANAGER (F-10 Hardened) ==========================
@router.get("/evidence")
def list_evidence(project_id: Optional[str] = None, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ws = _get_user_workspace(db, user)
    proj_ids = [p.id for p in db.query(Project).filter(Project.workspace_id == ws.id).all()]
    q = db.query(Evidence).filter(Evidence.project_id.in_(proj_ids)) if proj_ids else db.query(Evidence).filter(False)
    if project_id:
        q = q.filter(Evidence.project_id == project_id)
    items = q.order_by(desc(Evidence.created_at)).all()
    return [_serialize_evidence(e) for e in items]


@router.post("/projects/{project_id}/evidence")
async def upload_evidence(
    project_id: str,
    title: str = Form(...),
    evidence_type: str = Form("artifact"),
    finding_id: Optional[str] = Form(None),
    redact_text: bool = Form(True),
    notes: str = Form(""),
    file: UploadFile = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    if finding_id:
        _require_finding_in_project(db, proj.id, finding_id)

    max_upload_bytes = 25 * 1024 * 1024
    upload_chunks = bytearray()
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        if len(upload_chunks) + len(chunk) > max_upload_bytes:
            raise HTTPException(status_code=413, detail="Evidence file exceeds 25 MB limit.")
        upload_chunks.extend(chunk)
    raw = bytes(upload_chunks)

    safe_name = os.path.basename(file.filename or "evidence.bin").replace("..", "").replace("/", "_").replace("\\", "_")
    mime = file.content_type or "application/octet-stream"
    redaction_state = "raw"

    if redact_text and (mime.startswith("text/") or safe_name.endswith((".txt", ".log", ".json", ".http", ".md", ".xml", ".csv"))):
        text_sanitized = redact_sensitive(raw.decode("utf-8", errors="replace"))
        raw = text_sanitized.encode("utf-8")
        redaction_state = "sanitized"

    unique = uuid.uuid4().hex[:12]
    key = f"projects/{proj.id}/evidence/{int(datetime.now(timezone.utc).timestamp())}_{unique}_{safe_name}"
    sha256, size_bytes = storage_service.put_bytes(key, raw, mime)

    ev = Evidence(
        project_id=proj.id,
        finding_id=finding_id or None,
        title=title.strip(),
        evidence_type=evidence_type,
        filename=safe_name,
        storage_key=key,
        sha256=sha256,
        mime_type=mime,
        size_bytes=size_bytes,
        redaction_state=redaction_state,
        source_tool="manual",
        notes=notes,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    record_audit(db, actor=user.email, action="evidence.upload", owner_id=user.id, project_id=proj.id, target_ref=ev.id, meta={"sha256": sha256})
    return _serialize_evidence(ev)


@router.get("/evidence/{evidence_id}/download")
def download_evidence(evidence_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found.")
    _require_project(db, user, ev.project_id)
    try:
        data = storage_service.get_bytes(ev.storage_key)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Stored artifact missing.")
    record_audit(db, actor=user.email, action="evidence.download", owner_id=user.id, project_id=ev.project_id, target_ref=ev.id)
    return Response(
        content=data,
        media_type=ev.mime_type,
        headers={"Content-Disposition": _build_content_disposition(ev.filename)},
    )


@router.get("/evidence/{evidence_id}/verify")
def verify_evidence(evidence_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found.")
    _require_project(db, user, ev.project_id)
    ok = storage_service.verify_sha256(ev.storage_key, ev.sha256)
    return {"evidence_id": ev.id, "sha256": ev.sha256, "integrity_valid": ok}


@router.get("/evidence/{evidence_id}/preview")
def preview_evidence(evidence_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found.")
    _require_project(db, user, ev.project_id)
    is_text = (ev.mime_type or "").startswith("text/") or (ev.filename or "").lower().endswith(
        (".txt", ".log", ".json", ".jsonl", ".http", ".md", ".xml", ".csv", ".yaml", ".yml")
    )
    if not is_text:
        raise HTTPException(status_code=415, detail="Inline preview is only supported for text/log artifacts.")
    try:
        raw = storage_service.get_bytes(ev.storage_key)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Stored artifact missing.")
    max_bytes = 32_768
    truncated = len(raw) > max_bytes
    content = redact_sensitive(raw[:max_bytes].decode("utf-8", errors="replace"))
    return {
        "evidence_id": ev.id,
        "title": ev.title,
        "filename": ev.filename,
        "size_bytes": ev.size_bytes,
        "truncated": truncated,
        "content": content,
    }


@router.delete("/evidence/{evidence_id}")
def delete_evidence(evidence_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ev = db.query(Evidence).filter(Evidence.id == evidence_id).first()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence not found.")
    _require_project(db, user, ev.project_id)
    storage_key = ev.storage_key
    project_id = ev.project_id
    db.delete(ev)
    db.commit()
    try:
        storage_service.delete(storage_key)
    except Exception:
        pass
    record_audit(db, actor=user.email, action="evidence.delete", owner_id=user.id, project_id=project_id, target_ref=evidence_id)
    return {"deleted": True, "evidence_id": evidence_id}


def _serialize_evidence(e: Evidence) -> dict:
    return {
        "id": e.id,
        "project_id": e.project_id,
        "finding_id": e.finding_id,
        "job_id": e.job_id,
        "title": e.title,
        "evidence_type": e.evidence_type,
        "filename": e.filename,
        "sha256": e.sha256,
        "mime_type": e.mime_type,
        "size_bytes": e.size_bytes,
        "redaction_state": e.redaction_state,
        "source_tool": e.source_tool,
        "notes": e.notes,
        "created_at": e.created_at.isoformat(),
    }


# ========================== REPORTS (F-11 Hardened) ==========================
@router.post("/projects/{project_id}/reports")
def generate_report(project_id: str, req: ReportCreateRequest, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    proj = _require_project(db, user, project_id)
    ext = req.format.value

    if req.selected_finding_ids:
        for fid in req.selected_finding_ids:
            _require_finding_in_project(db, proj.id, fid)

    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    fq = db.query(Finding).filter(Finding.project_id == proj.id)
    if req.selected_finding_ids:
        fq = fq.filter(Finding.id.in_(req.selected_finding_ids))
    findings = fq.all()
    evidence_list = db.query(Evidence).filter(Evidence.project_id == proj.id).all()

    data, mime = build_report_bytes(
        project=proj,
        scopes=scopes,
        findings=findings,
        evidence_list=evidence_list,
        title=req.title,
        report_type=req.report_type,
        version=req.version,
        fmt=ext,
        executive_summary=req.executive_summary,
        methodology_notes=req.methodology_notes,
    )

    safe_ver = re.sub(r"[^A-Za-z0-9._-]", "_", req.version or "1.0")[:32]
    unique = uuid.uuid4().hex[:12]
    key = f"projects/{proj.id}/reports/report_{int(datetime.now(timezone.utc).timestamp())}_{unique}_v{safe_ver}.{ext}"
    sha256, _ = storage_service.put_bytes(key, data, mime)

    rep = Report(
        project_id=proj.id,
        title=req.title,
        report_type=req.report_type,
        version=req.version,
        format=ext,
        executive_summary=req.executive_summary,
        methodology_notes=req.methodology_notes,
        selected_finding_ids=[f.id for f in findings],
        storage_key=key,
        sha256=sha256,
    )
    db.add(rep)
    db.commit()
    db.refresh(rep)
    record_audit(db, actor=user.email, action="report.export", owner_id=user.id, project_id=proj.id, target_ref=rep.id, meta={"format": ext})
    return _serialize_report(rep)


@router.get("/reports")
def list_reports(project_id: Optional[str] = None, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ws = _get_user_workspace(db, user)
    proj_ids = [p.id for p in db.query(Project).filter(Project.workspace_id == ws.id).all()]
    q = db.query(Report).filter(Report.project_id.in_(proj_ids)) if proj_ids else db.query(Report).filter(False)
    if project_id:
        q = q.filter(Report.project_id == project_id)
    return [_serialize_report(r) for r in q.order_by(desc(Report.created_at)).all()]


@router.get("/reports/{report_id}/download")
def download_report(report_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rep = db.query(Report).filter(Report.id == report_id).first()
    if not rep:
        raise HTTPException(status_code=404, detail="Report not found.")
    _require_project(db, user, rep.project_id)
    try:
        data = storage_service.get_bytes(rep.storage_key)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Stored report artifact missing.")
    mime_map = {
        "pdf": "application/pdf",
        "html": "text/html",
        "md": "text/markdown",
        "json": "application/json",
        "csv": "text/csv",
    }
    fname = f"POLEAXE_{rep.title.replace(' ', '_')}_v{rep.version}.{rep.format}"
    return Response(
        content=data,
        media_type=mime_map.get(rep.format, "application/octet-stream"),
        headers={"Content-Disposition": _build_content_disposition(fname)},
    )


def _serialize_report(r: Report) -> dict:
    return {
        "id": r.id,
        "project_id": r.project_id,
        "title": r.title,
        "report_type": r.report_type,
        "version": r.version,
        "status": r.status,
        "format": r.format,
        "sha256": r.sha256,
        "finding_count": len(r.selected_finding_ids or []),
        "created_at": r.created_at.isoformat(),
    }


# ========================== AUDIT LOGS & SETTINGS ==========================
@router.get("/audit-events")
def list_audit_events(limit: int = 100, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ws = _get_user_workspace(db, user)
    proj_ids = [p.id for p in db.query(Project).filter(Project.workspace_id == ws.id).all()]
    events = (
        db.query(AuditEvent)
        .filter((AuditEvent.owner_id == user.id) | (AuditEvent.project_id.in_(proj_ids) if proj_ids else False))
        .order_by(desc(AuditEvent.timestamp))
        .limit(min(limit, 500))
        .all()
    )
    return [
        {
            "id": e.id,
            "actor": e.actor,
            "action": e.action,
            "project_id": e.project_id,
            "target_ref": e.target_ref,
            "result": e.result,
            "correlation_id": e.correlation_id,
            "meta": e.meta,
            "prev_hash": e.prev_hash,
            "event_hash": e.event_hash,
            "timestamp": e.timestamp.isoformat(),
        }
        for e in events
    ]


@router.get("/audit-events/verify")
def verify_audit_events(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return verify_audit_chain(db)


@router.get("/settings/system")
def system_settings(user: User = Depends(get_current_user)):
    return {
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "execution_mode": settings.EXECUTION_MODE,
        "storage_backend": settings.STORAGE_BACKEND,
        "scope_resolve_dns": settings.SCOPE_RESOLVE_DNS,
        "allow_private_lab": settings.ALLOW_PRIVATE_LAB,
        "allowed_lab_cidrs": settings.parsed_lab_cidrs(),
        "cookie_secure": settings.COOKIE_SECURE,
        "allow_public_registration": settings.ALLOW_PUBLIC_REGISTRATION,
        "repositories_dir": settings.REPOSITORIES_DIR,
    }


# ========================== R3: ENCRYPTED RECON PROVIDER VAULT ==========================
@router.get("/settings/recon-providers")
def get_recon_providers(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rec = db.query(ReconProviderConfig).filter(ReconProviderConfig.user_id == user.id).first()
    if not rec:
        return {"configured": False, "providers": [], "key_counts": {}, "updated_at": None}
    try:
        dec = decrypt_recon_providers(rec, settings.POLEAXE_VAULT_KEY or settings.SECRET_KEY)
        key_counts = {k: len(v) for k, v in dec.items()}
    except Exception:
        key_counts = {}
    return {
        "configured": bool(rec.provider_names_json),
        "providers": list(rec.provider_names_json or []),
        "key_counts": key_counts,
        "updated_at": rec.updated_at.isoformat() if rec.updated_at else None,
    }


@router.put("/settings/recon-providers")
def upsert_recon_providers(
    req: ReconProviderVaultUpdate,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        nonce_b64, ct_b64, names = encrypt_recon_providers(
            user.id, req.providers, settings.POLEAXE_VAULT_KEY or settings.SECRET_KEY
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    rec = db.query(ReconProviderConfig).filter(ReconProviderConfig.user_id == user.id).first()
    if rec:
        rec.nonce_b64 = nonce_b64
        rec.ciphertext_b64 = ct_b64
        rec.provider_names_json = names
    else:
        rec = ReconProviderConfig(
            user_id=user.id,
            nonce_b64=nonce_b64,
            ciphertext_b64=ct_b64,
            provider_names_json=names,
        )
        db.add(rec)
    db.commit()
    db.refresh(rec)
    record_audit(
        db,
        actor=user.email,
        action="recon_providers.update",
        owner_id=user.id,
        target_ref=rec.id,
        meta={"providers": names},
    )
    return {
        "configured": bool(names),
        "providers": names,
        "updated_at": rec.updated_at.isoformat() if rec.updated_at else None,
    }


@router.delete("/settings/recon-providers")
def delete_recon_providers(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    rec = db.query(ReconProviderConfig).filter(ReconProviderConfig.user_id == user.id).first()
    if rec:
        rec_id = rec.id
        db.delete(rec)
        db.commit()
        record_audit(db, actor=user.email, action="recon_providers.delete", owner_id=user.id, target_ref=rec_id)
    return {"deleted": True}


# ========================== R4: BATCH FAN-OUT (PER-HOST SEQUENTIAL LOCK) ==========================
BATCH_SUPPORTED_TOOLS = frozenset({"dalfox", "sqlmap_limited", "ffuf"})


@router.post("/projects/{project_id}/jobs/batch")
def create_batch_jobs(
    project_id: str,
    req: JobBatchCreateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    if proj.is_archived or proj.status not in EXECUTABLE_PROJECT_STATUSES:
        raise HTTPException(status_code=400, detail=f"Jobs cannot be queued while project status is '{proj.status}' or archived.")
    if not proj.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Project authorization must be confirmed before executing jobs.")

    tkey = req.tool_key.strip().lower()
    if tkey not in BATCH_SUPPORTED_TOOLS:
        raise HTTPException(
            status_code=400,
            detail=f"Batch fan-out is intended for single-URL tools ({sorted(BATCH_SUPPORTED_TOOLS)}). Use /jobs for multi-target tools.",
        )

    clean_targets = list(dict.fromkeys(str(t).strip() for t in req.targets if str(t).strip()))
    max_cap = settings.BATCH_MAX_FFUF_TARGETS if tkey == "ffuf" else settings.BATCH_MAX_VALIDATION_TARGETS
    if not clean_targets or len(clean_targets) > max_cap:
        raise HTTPException(
            status_code=400,
            detail=f"Batch target count for '{tkey}' must be between 1 and {max_cap}.",
        )

    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    if not any(s.is_inclusion for s in scopes):
        raise HTTPException(status_code=400, detail="Project has no active inclusion scope entries (fail-closed).")

    adapter = get_tool_registry().get(tkey)
    cfg = dict(req.config)
    cfg["preset"] = req.preset
    auth_profile_id = (req.auth_profile_id or "").strip() or None
    if auth_profile_id:
        prof = db.query(AuthProfile).filter(AuthProfile.id == auth_profile_id, AuthProfile.project_id == proj.id).first()
        if not prof:
            raise HTTPException(status_code=404, detail="Specified auth_profile_id not found in this project.")
        _decrypt_auth_profile(prof, db=db)

    approval_rec: Optional[JobApproval] = None
    server_approved = False
    if _needs_server_approval(adapter, cfg):
        approval_rec = _verify_server_approval(db, user, proj, tkey, clean_targets, req.approval_id)
        server_approved = True

    engine = build_scope_engine_for_project(proj, scopes, resolve_dns=False)
    validated_entries: list[tuple[str, dict, str, str]] = []
    from urllib.parse import urlparse as _urlparse
    for target in clean_targets:
        try:
            validated = adapter.validate_config(cfg, [target], engine, explicit_approval=server_approved)
            with tempfile.TemporaryDirectory(prefix="poleaxe_batch_preview_") as preview_dir:
                argv = adapter.build_argv(validated, [target], preview_dir)
            preview_cmd = adapter.format_command_preview(argv)
        except ScopeBlockedError as exc:
            record_audit(db, actor=user.email, action="job.scope_denied", owner_id=user.id, project_id=proj.id, result="blocked", meta={"reason": str(exc), "target": target})
            raise HTTPException(status_code=403, detail=f"Scope Engine Blocked on '{target}': {exc}")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid config for '{target}': {exc}")
        host = (_urlparse(target if "://" in target else f"https://{target}").hostname or "").lower()
        validated_entries.append((target, validated, preview_cmd, host))

    batch_id = str(uuid.uuid4())
    if approval_rec is not None:
        updated_rows = (
            db.query(JobApproval)
            .filter(JobApproval.id == approval_rec.id, JobApproval.consumed_job_id.is_(None))
            .update({"consumed_job_id": batch_id}, synchronize_session=False)
        )
        if updated_rows != 1:
            db.rollback()
            raise HTTPException(status_code=409, detail="Approval record has already been consumed.")

    created_jobs: list[Job] = []
    for target, validated, preview_cmd, host in validated_entries:
        item_cfg = dict(validated)
        if auth_profile_id:
            item_cfg["auth_profile_id"] = auth_profile_id
        item_cfg["batch_id"] = batch_id
        if host:
            item_cfg["_batch_host"] = host
        j = Job(
            project_id=proj.id,
            tool_key=tkey,
            tool_version=adapter.adapter_version,
            preset=req.preset,
            status="Queued",
            targets_json=[target],
            config_json=item_cfg,
            command_preview=preview_cmd,
            explicit_approval=server_approved,
        )
        db.add(j)
        created_jobs.append(j)

    if proj.status in ("Draft", "Ready"):
        proj.status = "Active"
    db.commit()

    dispatched: list[Job] = []
    for j in created_jobs:
        db.refresh(j)
        try:
            task_id = dispatch_job(j.id)
            j.celery_task_id = task_id
            dispatched.append(j)
        except BrokerUnavailableError as exc:
            j.status = "Failed"
            j.error_message = str(exc)
            j.ended_at = datetime.now(timezone.utc)
    db.commit()

    record_audit(
        db,
        actor=user.email,
        action="job.batch_create",
        owner_id=user.id,
        project_id=proj.id,
        target_ref=batch_id,
        meta={"tool": tkey, "count": len(created_jobs), "targets": clean_targets},
    )
    return {
        "batch_id": batch_id,
        "tool_key": tkey,
        "count": len(created_jobs),
        "jobs": [_serialize_job(j) for j in created_jobs],
    }


# ========================== R5: SPLIT TELEMETRY & ORTHOGONAL TACTICAL PLAN ==========================
@router.get("/jobs/{job_id}/telemetry")
def get_job_telemetry(job_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ws = _get_user_workspace(db, user)
    job = (
        db.query(Job)
        .join(Project, Project.id == Job.project_id)
        .filter(Job.id == job_id, Project.workspace_id == ws.id)
        .first()
    )
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")

    live_l4 = get_egress_telemetry(job.id) if job.status == "Running" else None
    metric_ev = (
        db.query(JobEvent)
        .filter(JobEvent.job_id == job.id, JobEvent.event_type == "metric")
        .order_by(desc(JobEvent.seq))
        .first()
    )
    persisted: dict = {}
    if metric_ev and metric_ev.payload:
        try:
            persisted = json.loads(metric_ev.payload)
        except json.JSONDecodeError:
            persisted = {}

    return {
        "job_id": job.id,
        "status": job.status,
        "tool_key": job.tool_key,
        "l4_egress": live_l4 if live_l4 is not None else persisted.get("l4_egress", {}),
        "l7_http": persisted.get("l7_http", {"l7_available": False, "note": "Pending completion"}),
    }


@router.get("/projects/{project_id}/hunt/tactical-plan")
def get_tactical_strike_plan(
    project_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    scope_engine = build_scope_engine_for_project(proj, scopes, resolve_dns=False)
    assets = db.query(Asset).filter(Asset.project_id == proj.id).all()
    findings = db.query(Finding).filter(Finding.project_id == proj.id).all()
    return build_tactical_plan(
        project_id=proj.id,
        assets=assets,
        findings=findings,
        scope_engine=scope_engine,
    )


# ========================== R6: PROMOTE-TO-FINDING (ANTI-DUP) & CLOSED-LOOP RE-VERIFY FIX ==========================
def _collect_host_technologies(db: Session, project_id: str, endpoint_or_asset: str) -> list[str]:
    from urllib.parse import urlparse as _up
    raw = (endpoint_or_asset or "").strip()
    target_host = (_up(raw).hostname or raw.split("/", 1)[0]).lower().rstrip(".") if raw else ""
    techs: list[str] = []
    if not target_host:
        return techs
    assets = db.query(Asset).filter(Asset.project_id == project_id).all()
    for a in assets:
        meta = a.meta if isinstance(a.meta, dict) else {}
        val = (a.canonical_value or "").lower()
        ahost = (_up(val).hostname or val.split("/", 1)[0]).lower().rstrip(".") if val else ""
        if ahost == target_host or target_host in val:
            for t in (meta.get("technologies") or []):
                ts = str(t).strip()
                if ts and ts not in techs:
                    techs.append(ts)
    return techs


@router.post("/projects/{project_id}/findings/promote")
def promote_validation_to_finding(
    project_id: str,
    req: FindingPromoteRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    proj = _require_project(db, user, project_id)
    dedup = hashlib.sha256(
        f"{proj.id}|{req.title.strip().lower()}|{req.affected_asset.strip().lower()}|{req.endpoint.strip().lower()}".encode()
    ).hexdigest()
    existing = (
        db.query(Finding)
        .filter(Finding.project_id == proj.id, Finding.dedup_hash == dedup)
        .first()
    )
    if existing and not req.allow_duplicate:
        raise HTTPException(
            status_code=409,
            detail=f"Duplicate finding already exists (finding_id={existing.id}). Attach evidence to the existing finding or set allow_duplicate=true.",
        )

    remediation_text = (req.remediation or "").strip()
    if not remediation_text:
        host_techs = _collect_host_technologies(db, proj.id, req.endpoint or req.affected_asset)
        remediation_text = generate_context_aware_remediation(
            cwe=req.cwe,
            title=req.title,
            verdict=req.verdict,
            technologies=host_techs,
            endpoint=req.endpoint,
        )

    f = Finding(
        project_id=proj.id,
        title=req.title.strip(),
        severity=req.severity.value,
        confidence=req.confidence.value,
        status=req.status.value,
        affected_asset=req.affected_asset.strip(),
        endpoint=req.endpoint.strip(),
        cve=req.cve,
        cwe=req.cwe,
        dedup_hash=dedup,
        description=req.description,
        impact=req.impact,
        reproduction_steps=req.reproduction_steps,
        remediation=remediation_text,
        analyst_notes=req.analyst_notes,
        references_json=req.references,
        verification_spec_json=req.verification_spec,
    )
    db.add(f)
    db.flush()

    if req.evidence_id:
        ev = db.query(Evidence).filter(Evidence.id == req.evidence_id, Evidence.project_id == proj.id).first()
        if ev:
            ev.finding_id = f.id

    db.commit()
    db.refresh(f)
    record_audit(
        db,
        actor=user.email,
        action="finding.promote",
        owner_id=user.id,
        project_id=proj.id,
        target_ref=f.id,
        meta={"title": f.title, "severity": f.severity, "has_verification_spec": bool(f.verification_spec_json)},
    )
    return _serialize_finding(f)


@router.post("/findings/{finding_id}/reverify")
def reverify_finding_fix(
    finding_id: str,
    req: FindingReverifyRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    f = db.query(Finding).filter(Finding.id == finding_id).first()
    if not f:
        raise HTTPException(status_code=404, detail="Finding not found.")
    proj = _require_project(db, user, f.project_id)
    if proj.is_archived or proj.status not in EXECUTABLE_PROJECT_STATUSES:
        raise HTTPException(status_code=400, detail=f"Re-verification blocked on project with status '{proj.status}'.")
    if not proj.authorization_confirmed:
        raise HTTPException(status_code=400, detail="Project authorization must be confirmed.")

    spec = f.verification_spec_json
    if not isinstance(spec, dict) or not spec.get("mode"):
        raise HTTPException(
            status_code=400,
            detail="Finding has no deterministic verification_spec attached; manual verification is required.",
        )

    primary_hdrs = None
    p_id = req.primary_auth_profile_id or spec.get("primary_auth_profile_id")
    if p_id:
        prof = db.query(AuthProfile).filter(AuthProfile.id == p_id, AuthProfile.project_id == proj.id).first()
        if not prof:
            raise HTTPException(status_code=404, detail="primary_auth_profile_id not found in this project.")
        primary_hdrs = _decrypt_auth_profile(prof, db=db)

    secondary_hdrs = None
    s_id = req.secondary_auth_profile_id or spec.get("secondary_auth_profile_id")
    if s_id:
        sec_prof = db.query(AuthProfile).filter(AuthProfile.id == s_id, AuthProfile.project_id == proj.id).first()
        if not sec_prof:
            raise HTTPException(status_code=404, detail="secondary_auth_profile_id not found in this project.")
        secondary_hdrs = _decrypt_auth_profile(sec_prof, db=db)

    scopes = db.query(ScopeEntry).filter(ScopeEntry.project_id == proj.id).all()
    engine = build_scope_engine_for_project(proj, scopes, resolve_dns=settings.SCOPE_RESOLVE_DNS)

    try:
        outcome = execute_reverify_fix(
            scope_engine=engine,
            verification_spec=spec,
            primary_headers=primary_hdrs,
            secondary_headers=secondary_hdrs,
        )
    except ScopeBlockedError as exc:
        record_audit(
            db,
            actor=user.email,
            action="finding.reverify_blocked",
            owner_id=user.id,
            project_id=proj.id,
            target_ref=f.id,
            result="blocked",
            meta={"reason": str(exc)},
        )
        raise HTTPException(status_code=403, detail=f"Scope Engine Blocked: {exc}")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Re-verification failed: {exc}")

    previous_status = f.status
    if outcome["reverify_verdict"] == "remediated":
        f.status = "Fixed"
    elif outcome["reverify_verdict"] == "still_vulnerable":
        f.status = "Confirmed"
    else:
        f.status = "Retest Required"

    saved_ev = None
    if req.save_evidence:
        blob = json.dumps(
            {
                "finding_id": f.id,
                "previous_status": previous_status,
                "new_status": f.status,
                "reverify_verdict": outcome["reverify_verdict"],
                "reason": outcome["reason"],
                "details": outcome["details"],
            },
            indent=2,
        ).encode("utf-8")
        unique = uuid.uuid4().hex[:12]
        key = f"projects/{proj.id}/findings/{f.id}/reverify_{int(datetime.now(timezone.utc).timestamp())}_{unique}.json"
        sha, size = storage_service.put_bytes(key, blob, "application/json")
        ev = Evidence(
            project_id=proj.id,
            finding_id=f.id,
            title=f"Re-Verify Fix [{outcome['reverify_verdict']}] ({f.title[:50]})",
            evidence_type="reverification",
            filename=os.path.basename(key),
            storage_key=key,
            sha256=sha,
            mime_type="application/json",
            size_bytes=size,
            redaction_state="sanitized",
            source_tool="validation_lab_reverify",
        )
        db.add(ev)
        db.flush()
        saved_ev = {"id": ev.id, "sha256": ev.sha256}

    db.commit()
    db.refresh(f)
    record_audit(
        db,
        actor=user.email,
        action="finding.reverify",
        owner_id=user.id,
        project_id=proj.id,
        target_ref=f.id,
        meta={
            "previous_status": previous_status,
            "new_status": f.status,
            "reverify_verdict": outcome["reverify_verdict"],
            "evidence_sha256": saved_ev["sha256"] if saved_ev else None,
        },
    )
    return {
        "finding": _serialize_finding(f),
        "previous_status": previous_status,
        "reverify_verdict": outcome["reverify_verdict"],
        "reason": outcome["reason"],
        "saved_evidence": saved_ev,
        "details": outcome["details"],
    }
