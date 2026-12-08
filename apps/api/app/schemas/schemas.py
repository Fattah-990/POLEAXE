from __future__ import annotations
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, ConfigDict, Field


class ProjectStatus(str, Enum):
    DRAFT = "Draft"
    READY = "Ready"
    ACTIVE = "Active"
    PAUSED = "Paused"
    REVIEW = "Review"
    COMPLETED = "Completed"


class FindingSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingConfidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingStatus(str, Enum):
    NEW = "New"
    NEEDS_REVIEW = "Needs Review"
    CONFIRMED = "Confirmed"
    FALSE_POSITIVE = "False Positive"
    FIXED = "Fixed"
    ACCEPTED_RISK = "Accepted Risk"
    RETEST_REQUIRED = "Retest Required"


class ReportFormat(str, Enum):
    PDF = "pdf"
    HTML = "html"
    MD = "md"
    JSON = "json"
    CSV = "csv"


class LoginRequest(BaseModel):
    email: str
    password: str
    totp_code: Optional[str] = None


class RegisterRequest(BaseModel):
    email: str
    full_name: str = "Security Operator"
    password: str = Field(min_length=12, max_length=128)


class MfaVerifyRequest(BaseModel):
    code: str = Field(min_length=6, max_length=12)


class MfaDisableRequest(BaseModel):
    password: str = Field(min_length=1)
    code: str = Field(min_length=6, max_length=12)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1)
    new_password: str = Field(min_length=12, max_length=128)


class ScopeHackerOneImportRequest(BaseModel):
    program_name: str = Field(default="Bug Bounty Program", max_length=160)
    csv_text: str = Field(min_length=5)
    proxy_json_text: Optional[str] = None
    apply: bool = True


class AuthProfileCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    headers: Dict[str, str] = Field(..., min_length=1)
    ttl_hours: int = Field(default=24, ge=1, le=720)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    full_name: str
    mfa_enabled: bool
    created_at: datetime


class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    description: str = ""
    assessment_type: str = "Web Application Pentest"
    target_organization: str = ""
    authorization_ref: str = ""
    authorization_confirmed: bool = False
    rules_of_engagement: str = ""
    start_date: Optional[datetime] = None
    valid_until: Optional[datetime] = None


class ProjectUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    assessment_type: Optional[str] = None
    target_organization: Optional[str] = None
    status: Optional[ProjectStatus] = None
    authorization_ref: Optional[str] = None
    authorization_confirmed: Optional[bool] = None
    rules_of_engagement: Optional[str] = None
    valid_until: Optional[datetime] = None
    is_archived: Optional[bool] = None


class ScopeEntryCreate(BaseModel):
    entry_type: str
    value: str = Field(min_length=1, max_length=512)
    is_inclusion: bool = True
    ports: Optional[List[int]] = None
    protocols: Optional[List[str]] = None
    notes: str = ""
    expires_at: Optional[datetime] = None


class ScopeBulkImport(BaseModel):
    entries: List[ScopeEntryCreate]


class ScopeValidateRequest(BaseModel):
    targets: List[str]
    resolve_dns: bool = False


class JobApprovalCreate(BaseModel):
    tool_key: str
    targets: List[str] = Field(min_length=1)
    justification: str = Field(min_length=5, max_length=1000)


class JobPreviewRequest(BaseModel):
    tool_key: str
    targets: List[str]
    preset: str = "safe"
    config: Dict[str, Any] = Field(default_factory=dict)
    explicit_approval: bool = False
    approval_id: Optional[str] = None
    auth_profile_id: Optional[str] = None


class JobCreateRequest(BaseModel):
    tool_key: str
    targets: List[str]
    preset: str = "safe"
    config: Dict[str, Any] = Field(default_factory=dict)
    explicit_approval: bool = False
    approval_id: Optional[str] = None
    auth_profile_id: Optional[str] = None


class FindingCreate(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    severity: FindingSeverity = FindingSeverity.MEDIUM
    confidence: FindingConfidence = FindingConfidence.MEDIUM
    status: FindingStatus = FindingStatus.NEEDS_REVIEW
    affected_asset: str = ""
    endpoint: str = ""
    cve: Optional[str] = None
    cwe: Optional[str] = None
    description: str = ""
    impact: str = ""
    reproduction_steps: str = ""
    remediation: str = ""
    analyst_notes: str = ""
    references: List[str] = Field(default_factory=list)


class FindingUpdate(BaseModel):
    title: Optional[str] = None
    severity: Optional[FindingSeverity] = None
    confidence: Optional[FindingConfidence] = None
    status: Optional[FindingStatus] = None
    affected_asset: Optional[str] = None
    endpoint: Optional[str] = None
    cve: Optional[str] = None
    cwe: Optional[str] = None
    description: Optional[str] = None
    impact: Optional[str] = None
    reproduction_steps: Optional[str] = None
    remediation: Optional[str] = None
    analyst_notes: Optional[str] = None


class ValidationReplayRequest(BaseModel):
    project_id: str
    method: str = "GET"
    url: str
    headers: Dict[str, str] = Field(default_factory=dict)
    body: str = ""
    timeout_seconds: int = Field(default=10, ge=1, le=20)
    save_as_evidence: bool = False
    finding_id: Optional[str] = None
    evidence_title: str = ""
    auth_profile_id: Optional[str] = None


class DifferentialAuthReplayRequest(BaseModel):
    project_id: str
    method: str = "GET"
    url: str
    primary_auth_profile_id: str
    secondary_auth_profile_id: Optional[str] = None
    include_unauthenticated: bool = True
    headers: Dict[str, str] = Field(default_factory=dict)
    body: str = ""
    timeout_seconds: int = Field(default=10, ge=1, le=20)
    confirm_state_changing: bool = False
    run_negative_control: bool = False
    save_as_evidence: bool = False
    finding_id: Optional[str] = None
    evidence_title: str = ""


class ReportCreateRequest(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    report_type: str = "Technical Report"
    version: str = "1.0"
    format: ReportFormat = ReportFormat.PDF
    executive_summary: str = ""
    methodology_notes: str = ""
    selected_finding_ids: List[str] = Field(default_factory=list)


class JobBatchCreateRequest(BaseModel):
    tool_key: str
    targets: List[str] = Field(min_length=1)
    preset: str = "safe"
    config: Dict[str, Any] = Field(default_factory=dict)
    explicit_approval: bool = False
    approval_id: Optional[str] = None
    auth_profile_id: Optional[str] = None


class ReconProviderVaultUpdate(BaseModel):
    providers: Dict[str, List[str]] = Field(default_factory=dict)

class FindingPromoteRequest(BaseModel):
    title: str = Field(min_length=3, max_length=300)
    severity: FindingSeverity = FindingSeverity.MEDIUM
    confidence: FindingConfidence = FindingConfidence.HIGH
    status: FindingStatus = FindingStatus.CONFIRMED
    affected_asset: str = ""
    endpoint: str = ""
    cve: Optional[str] = None
    cwe: Optional[str] = None
    verdict: str = ""
    description: str = ""
    impact: str = ""
    reproduction_steps: str = ""
    remediation: str = ""
    analyst_notes: str = ""
    references: List[str] = Field(default_factory=list)
    verification_spec: Optional[Dict[str, Any]] = None
    evidence_id: Optional[str] = None
    allow_duplicate: bool = False


class FindingReverifyRequest(BaseModel):
    primary_auth_profile_id: Optional[str] = None
    secondary_auth_profile_id: Optional[str] = None
    save_evidence: bool = True
