from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base, get_db
from app.core.security import get_current_user, hash_password
from app.main import app
from app.models.models import Asset, AuditEvent, Evidence, Finding, Job, Project, ScopeEntry, User, Workspace


def _setup_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    return engine, TestingSessionLocal


def test_v104_api_end_to_end_auth_idor_scope_csrf_and_approval():
    _, SessionTest = _setup_test_db()
    db = SessionTest()

    owner = User(email="owner@poleaxe.test", full_name="Owner", password_hash=hash_password("StrongPass123!"))
    outsider = User(email="outsider@poleaxe.test", full_name="Outsider", password_hash=hash_password("StrongPass123!"))
    db.add_all([owner, outsider])
    db.commit()
    db.refresh(owner)
    db.refresh(outsider)

    ws_owner = Workspace(owner_id=owner.id, name="Owner WS")
    ws_outsider = Workspace(owner_id=outsider.id, name="Outsider WS")
    db.add_all([ws_owner, ws_outsider])
    db.commit()
    db.refresh(ws_owner)

    proj = Project(
        workspace_id=ws_owner.id,
        name="Bounty Target v104",
        assessment_type="Web Application Pentest",
        status="Active",
        authorization_confirmed=True,
    )
    db.add(proj)
    db.commit()
    db.refresh(proj)

    db.add_all(
        [
            ScopeEntry(project_id=proj.id, entry_type="wildcard", value="*.example.test", is_inclusion=True),
            ScopeEntry(project_id=proj.id, entry_type="hostname", value="admin.example.test", is_inclusion=False),
            Asset(
                project_id=proj.id,
                asset_type="url",
                canonical_value="https://app.example.test/api/v1/profile?user_id=7&tab=security",
                scope_status="in_scope",
                meta={"source_tool": "gau"},
            ),
            Asset(
                project_id=proj.id,
                asset_type="url",
                canonical_value="https://app.example.test/debug/metrics?redirect=https://partner.test",
                scope_status="in_scope",
                meta={"source_tool": "gau"},
            ),
            Asset(
                project_id=proj.id,
                asset_type="url",
                canonical_value="https://admin.example.test/admin/panel?token=abc",
                scope_status="excluded",
                meta={"source_tool": "gau"},
            ),
            Job(
                project_id=proj.id,
                tool_key="httpx",
                status="Completed",
                targets_json=["https://app.example.test/api/v1/profile"],
            ),
            Finding(
                project_id=proj.id,
                title="Reflected XSS candidate",
                severity="high",
                status="Needs Review",
                affected_asset="app.example.test",
                endpoint="https://app.example.test/api/v1/profile",
                cwe="CWE-79",
                dedup_hash="hash-v104-1",
            ),
        ]
    )
    verified_finding = Finding(
        project_id=proj.id,
        title="Verified debug exposure",
        severity="medium",
        status="Verified",
        affected_asset="app.example.test",
        endpoint="https://app.example.test/debug/metrics",
        cwe="CWE-200",
        dedup_hash="hash-v104-2",
    )
    db.add(verified_finding)
    db.commit()
    db.refresh(verified_finding)

    db.add(
        Evidence(
            project_id=proj.id,
            finding_id=verified_finding.id,
            title="HTTP response capture of /debug/metrics",
            evidence_type="http_capture",
            filename="debug_metrics_capture.txt",
            storage_key=f"evidence/{proj.id}/debug_metrics_capture.txt",
            sha256="a" * 64,
            source_tool="manual",
        )
    )
    db.commit()

    def override_get_db():
        s = SessionTest()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    client = TestClient(app)

    try:
        # 1. Unauthenticated request harus ditolak (401)
        app.dependency_overrides.pop(get_current_user, None)
        res_unauth = client.get(f"/api/v1/projects/{proj.id}/v104/coverage")
        assert res_unauth.status_code == 401

        # 2. Outsider tidak boleh mengakses project milik owner (IDOR -> 404)
        app.dependency_overrides[get_current_user] = lambda: outsider
        res_idor = client.get(f"/api/v1/projects/{proj.id}/v104/hunt/candidates")
        assert res_idor.status_code == 404

        # 3. Owner mengakses Coverage Matrix granular
        app.dependency_overrides[get_current_user] = lambda: owner
        res_cov = client.get(f"/api/v1/projects/{proj.id}/v104/coverage")
        assert res_cov.status_code == 200
        cov_host = res_cov.json()["coverage_matrix"]["app.example.test"]
        assert cov_host["risk_classes"]["recon"] is True
        assert cov_host["risk_classes"]["injection"] is False
        assert len(cov_host["endpoints"]) == 2

        # 4. Owner mengakses Intelligence Clusters (verifikasi no auto-VERIFIED)
        res_corr = client.get(f"/api/v1/projects/{proj.id}/v104/intelligence/clusters")
        assert res_corr.status_code == 200
        app_cluster = next(c for c in res_corr.json()["clusters"] if c["host"] == "app.example.test")
        assert app_cluster["verified_finding_count"] == 1
        assert app_cluster["unverified_finding_count"] == 1
        assert app_cluster["highest_severity"] == "high"
        assert {"misconfiguration", "redirect_ssrf", "access_control", "injection"}.issubset(
            set(app_cluster["surface_perspectives"])
        )

        # 5. Hunt Candidates: admin.example.test diblokir oleh ScopeEngine, XSS butuh approval
        res_hunt = client.get(f"/api/v1/projects/{proj.id}/v104/hunt/candidates")
        assert res_hunt.status_code == 200
        cands = res_hunt.json()["candidates"]
        assert cands
        assert {c["host"] for c in cands} == {"app.example.test"}
        xss_before = [c for c in cands if c["capability"] == "xss_targeted_validation"]
        assert xss_before
        assert all(c["policy_verdict"] == "requires_approval" for c in xss_before)

        res_hunt_audit = client.get(f"/api/v1/projects/{proj.id}/v104/hunt/candidates?include_blocked=true")
        assert res_hunt_audit.status_code == 200
        blocked = [c for c in res_hunt_audit.json()["candidates"] if c["scope_verdict"] == "out_of_scope"]
        assert any(c["host"] == "admin.example.test" and c["policy_verdict"] == "denied" for c in blocked)

        # 6. CSRF Guard: POST dengan cookie poleaxe_session tanpa Origin/Referer -> 403
        res_csrf = client.post(
            f"/api/v1/projects/{proj.id}/v104/hunt/approvals",
            cookies={"poleaxe_session": "session-cookie-placeholder"},
            json={
                "capability": "xss_targeted_validation",
                "targets": ["https://app.example.test/api/v1/profile"],
                "justification": "Testing targeted XSS validation on authorized scope",
            },
        )
        assert res_csrf.status_code == 403
        assert "CSRF" in res_csrf.json()["detail"]

        # 7. Scope Engine Guard: POST approval untuk target excluded -> 403
        res_oob = client.post(
            f"/api/v1/projects/{proj.id}/v104/hunt/approvals",
            cookies={"poleaxe_session": "session-cookie-placeholder"},
            headers={"Origin": "http://testserver"},
            json={
                "capability": "xss_targeted_validation",
                "targets": ["https://admin.example.test/admin/panel"],
                "justification": "Should fail scope validation",
            },
        )
        assert res_oob.status_code == 403
        assert "Scope Engine Blocked" in res_oob.json()["detail"]

        # 8. Approval valid -> 200, tercatat di AuditEvent, dan kandidat XSS berubah menjadi allowed
        res_appr = client.post(
            f"/api/v1/projects/{proj.id}/v104/hunt/approvals",
            cookies={"poleaxe_session": "session-cookie-placeholder"},
            headers={"Origin": "http://testserver"},
            json={
                "capability": "xss_targeted_validation",
                "targets": ["https://app.example.test/api/v1/profile"],
                "justification": "Authorized validation of profile query parameters",
            },
        )
        assert res_appr.status_code == 200
        assert res_appr.json()["capability"] == "xss_targeted_validation"
        assert res_appr.json()["suggested_tool"] == "dalfox"

        audit_row = (
            db.query(AuditEvent)
            .filter(AuditEvent.project_id == proj.id, AuditEvent.action == "v104.hunt.approval.grant")
            .first()
        )
        assert audit_row is not None
        assert audit_row.actor == owner.email

        res_hunt_after = client.get(f"/api/v1/projects/{proj.id}/v104/hunt/candidates?risk_class=injection")
        assert res_hunt_after.status_code == 200
        assert "xss_targeted_validation" in res_hunt_after.json()["approved_capabilities"]
        xss_after = res_hunt_after.json()["candidates"]
        assert xss_after
        assert all(c["policy_verdict"] == "allowed" for c in xss_after)
    finally:
        app.dependency_overrides.clear()
        db.close()
