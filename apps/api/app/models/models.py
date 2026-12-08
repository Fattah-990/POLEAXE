from __future__ import annotations
import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from app.core.database import Base


def utcnow():
    return datetime.now(timezone.utc)


def new_uuid():
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"
    id = Column(String(36), primary_key=True, default=new_uuid)
    email = Column(String(255), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False, default="Operator")
    password_hash = Column(Text, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    mfa_enabled = Column(Boolean, default=False, nullable=False)
    totp_secret = Column(Text, nullable=True)
    token_version = Column(Integer, default=1, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    workspaces = relationship("Workspace", back_populates="owner", cascade="all, delete-orphan")


class Workspace(Base):
    __tablename__ = "workspaces"
    id = Column(String(36), primary_key=True, default=new_uuid)
    owner_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(160), nullable=False)
    settings = Column(JSON, default=dict, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    owner = relationship("User", back_populates="workspaces")
    projects = relationship("Project", back_populates="workspace", cascade="all, delete-orphan")


class Project(Base):
    __tablename__ = "projects"
    id = Column(String(36), primary_key=True, default=new_uuid)
    workspace_id = Column(String(36), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(200), nullable=False)
    description = Column(Text, default="", nullable=False)
    assessment_type = Column(String(64), default="Web Application Pentest", nullable=False)
    target_organization = Column(String(200), default="", nullable=False)
    status = Column(String(32), default="Draft", nullable=False, index=True)
    authorization_ref = Column(String(255), default="", nullable=False)
    authorization_confirmed = Column(Boolean, default=False, nullable=False)
    rules_of_engagement = Column(Text, default="", nullable=False)
    start_date = Column(DateTime(timezone=True), nullable=True)
    valid_until = Column(DateTime(timezone=True), nullable=True)
    is_archived = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    workspace = relationship("Workspace", back_populates="projects")
    scope_entries = relationship("ScopeEntry", back_populates="project", cascade="all, delete-orphan")
    assets = relationship("Asset", back_populates="project", cascade="all, delete-orphan")
    jobs = relationship("Job", back_populates="project", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="project", cascade="all, delete-orphan")
    evidence_items = relationship("Evidence", back_populates="project", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="project", cascade="all, delete-orphan")


class ScopeEntry(Base):
    __tablename__ = "scope_entries"
    id = Column(String(36), primary_key=True, default=new_uuid)
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    entry_type = Column(String(32), nullable=False)  # domain, wildcard, hostname, ip, cidr, url_prefix
    value = Column(String(512), nullable=False)
    is_inclusion = Column(Boolean, default=True, nullable=False)
    ports = Column(JSON, nullable=True)
    protocols = Column(JSON, nullable=True)
    notes = Column(Text, default="", nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    project = relationship("Project", back_populates="scope_entries")


class Asset(Base):
    __tablename__ = "assets"
    id = Column(String(36), primary_key=True, default=new_uuid)
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_type = Column(String(32), nullable=False)  # domain, subdomain, url, ip, endpoint
    canonical_value = Column(String(1024), nullable=False, index=True)
    parent_domain = Column(String(255), nullable=True)
    scope_status = Column(String(32), default="unverified", nullable=False)  # in_scope, excluded, out_of_scope, unverified
    confidence = Column(String(32), default="medium", nullable=False)
    meta = Column(JSON, default=dict, nullable=False)
    first_seen = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    last_seen = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    project = relationship("Project", back_populates="assets")
    sources = relationship("AssetSource", back_populates="asset", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_assets_project_canonical", "project_id", "canonical_value"),
    )


class AssetSource(Base):
    __tablename__ = "asset_sources"
    id = Column(String(36), primary_key=True, default=new_uuid)
    asset_id = Column(String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    job_id = Column(String(36), ForeignKey("jobs.id", ondelete="SET NULL"), nullable=True)
    source_type = Column(String(64), nullable=False)
    confidence = Column(String(32), default="medium", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    asset = relationship("Asset", back_populates="sources")


class Tool(Base):
    __tablename__ = "tools"
    id = Column(String(36), primary_key=True, default=new_uuid)
    tool_key = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(120), nullable=False)
    category = Column(String(64), nullable=False)
    version = Column(String(64), default="pinned", nullable=False)
    adapter_version = Column(String(32), default="1.0.0", nullable=False)
    risk_class = Column(String(32), default="low", nullable=False)
    license = Column(String(64), default="", nullable=False)
    official_source = Column(String(512), default="", nullable=False)
    checksum = Column(String(128), default="", nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ToolResource(Base):
    __tablename__ = "tool_resources"
    id = Column(String(36), primary_key=True, default=new_uuid)
    name = Column(String(128), unique=True, nullable=False, index=True)
    category = Column(String(64), nullable=False)  # wordlist, payload_reference, detection_templates
    source_url = Column(String(512), nullable=False)
    local_path = Column(String(512), nullable=False)
    version = Column(String(64), default="uninstalled", nullable=False)
    pinned_commit = Column(String(64), default="", nullable=False)
    license = Column(String(64), default="", nullable=False)
    checksum = Column(String(128), default="", nullable=False)
    review_status = Column(String(32), default="curated", nullable=False)
    last_checked_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class Job(Base):
    __tablename__ = "jobs"
    id = Column(String(36), primary_key=True, default=new_uuid)
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    tool_key = Column(String(64), nullable=False, index=True)
    tool_version = Column(String(64), default="1.0.0", nullable=False)
    preset = Column(String(64), default="safe", nullable=False)
    status = Column(String(32), default="Queued", nullable=False, index=True)
    # Draft, Pending Approval, Queued, Running, Completed, Failed, Cancelled, Timed Out, Blocked
    targets_json = Column(JSON, default=list, nullable=False)
    config_json = Column(JSON, default=dict, nullable=False)
    command_preview = Column(Text, default="", nullable=False)
    explicit_approval = Column(Boolean, default=False, nullable=False)
    progress = Column(Integer, default=0, nullable=False)
    error_message = Column(Text, default="", nullable=False)
    raw_output_key = Column(String(512), nullable=True)
    assets_found_count = Column(Integer, default=0, nullable=False)
    findings_found_count = Column(Integer, default=0, nullable=False)
    celery_task_id = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    ended_at = Column(DateTime(timezone=True), nullable=True)

    project = relationship("Project", back_populates="jobs")
    events = relationship("JobEvent", back_populates="job", cascade="all, delete-orphan")


class JobEvent(Base):
    __tablename__ = "job_events"
    id = Column(String(36), primary_key=True, default=new_uuid)
    job_id = Column(String(36), ForeignKey("jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    seq = Column(Integer, nullable=False)
    event_type = Column(String(32), nullable=False)  # status, stdout, stderr, system, metric
    payload = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    job = relationship("Job", back_populates="events")


class Finding(Base):
    __tablename__ = "findings"
    id = Column(String(36), primary_key=True, default=new_uuid)
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(String(36), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(300), nullable=False)
    severity = Column(String(32), default="medium", nullable=False, index=True)  # critical, high, medium, low, info
    confidence = Column(String(32), default="medium", nullable=False)  # high, medium, low
    status = Column(String(32), default="Needs Review", nullable=False, index=True)
    # New, Needs Review, Confirmed, False Positive, Fixed, Accepted Risk, Retest Required
    affected_asset = Column(String(512), default="", nullable=False)
    endpoint = Column(String(1024), default="", nullable=False)
    cve = Column(String(64), nullable=True)
    cwe = Column(String(64), nullable=True)
    dedup_hash = Column(String(64), nullable=False, index=True)
    description = Column(Text, default="", nullable=False)
    impact = Column(Text, default="", nullable=False)
    reproduction_steps = Column(Text, default="", nullable=False)
    remediation = Column(Text, default="", nullable=False)
    analyst_notes = Column(Text, default="", nullable=False)
    references_json = Column(JSON, default=list, nullable=False)
    verification_spec_json = Column(JSON, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    project = relationship("Project", back_populates="findings")
    sources = relationship("FindingSource", back_populates="finding", cascade="all, delete-orphan")
    evidence_items = relationship("Evidence", back_populates="finding")


class FindingSource(Base):
    __tablename__ = "finding_sources"
    id = Column(String(36), primary_key=True, default=new_uuid)
    finding_id = Column(String(36), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    job_id = Column(String(36), ForeignKey("jobs.id", ondelete="SET NULL"), nullable=True)
    source_ref = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    finding = relationship("Finding", back_populates="sources")


class Evidence(Base):
    __tablename__ = "evidence"
    id = Column(String(36), primary_key=True, default=new_uuid)
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String(36), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True, index=True)
    job_id = Column(String(36), ForeignKey("jobs.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(255), nullable=False)
    evidence_type = Column(String(64), default="artifact", nullable=False)
    # http_exchange, screenshot, raw_output, terminal_log, reproduction_note, artifact
    filename = Column(String(255), nullable=False)
    storage_key = Column(String(512), nullable=False)
    sha256 = Column(String(64), nullable=False)
    mime_type = Column(String(128), default="text/plain", nullable=False)
    size_bytes = Column(Integer, default=0, nullable=False)
    redaction_state = Column(String(32), default="sanitized", nullable=False)  # sanitized, raw
    source_tool = Column(String(64), default="manual", nullable=False)
    notes = Column(Text, default="", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    project = relationship("Project", back_populates="evidence_items")
    finding = relationship("Finding", back_populates="evidence_items")


class Report(Base):
    __tablename__ = "reports"
    id = Column(String(36), primary_key=True, default=new_uuid)
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(255), nullable=False)
    report_type = Column(String(64), default="Technical Report", nullable=False)
    version = Column(String(32), default="1.0", nullable=False)
    status = Column(String(32), default="Generated", nullable=False)
    format = Column(String(16), default="pdf", nullable=False)  # pdf, html, md, json, csv
    executive_summary = Column(Text, default="", nullable=False)
    methodology_notes = Column(Text, default="", nullable=False)
    selected_finding_ids = Column(JSON, default=list, nullable=False)
    storage_key = Column(String(512), nullable=False)
    sha256 = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    project = relationship("Project", back_populates="reports")


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id = Column(String(36), primary_key=True, default=new_uuid)
    owner_id = Column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    project_id = Column(String(36), nullable=True, index=True)
    actor = Column(String(255), nullable=False)
    action = Column(String(128), nullable=False, index=True)
    target_ref = Column(String(255), default="", nullable=False)
    result = Column(String(32), default="success", nullable=False)
    correlation_id = Column(String(64), default=new_uuid, nullable=False)
    meta = Column(JSON, default=dict, nullable=False)
    seq_no = Column(Integer, nullable=True, index=True)
    prev_hash = Column(String(64), default="GENESIS", nullable=False)
    event_hash = Column(String(64), default="", nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class JobApproval(Base):
    """Server-side approval record required before previewing/queuing high-risk tools (F-09)."""
    __tablename__ = "job_approvals"
    id = Column(String(36), primary_key=True, default=new_uuid)
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    tool_key = Column(String(64), nullable=False, index=True)
    targets_hash = Column(String(64), nullable=False)
    justification = Column(Text, default="", nullable=False)
    approved_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    consumed_job_id = Column(String(36), nullable=True)


class AuthProfile(Base):
    """Encrypted per-project target authentication headers (Cookies/Bearer tokens) backed by AEAD."""
    __tablename__ = "auth_profiles"
    id = Column(String(36), primary_key=True, default=new_uuid)
    project_id = Column(String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(120), nullable=False)
    nonce_b64 = Column(String(64), nullable=False)
    ciphertext_b64 = Column(Text, nullable=False)
    header_names_json = Column(JSON, default=list, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ReconProviderConfig(Base):
    """Encrypted per-operator passive OSINT provider keys (Subfinder -pc) backed by AEAD."""
    __tablename__ = "recon_provider_configs"
    id = Column(String(36), primary_key=True, default=new_uuid)
    user_id = Column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True, index=True)
    nonce_b64 = Column(String(64), nullable=False)
    ciphertext_b64 = Column(Text, nullable=False)
    provider_names_json = Column(JSON, default=list, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
