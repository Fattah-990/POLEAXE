from __future__ import annotations

import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base, ensure_v107_schema_upgrades, get_db
from app.core.security import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
    totp_code_at,
    verify_totp_code,
)
from app.databus.bus import Provenance, SCHEMA_VERSION, UniversalDataBus
from app.hunt.engine import HuntModeEngine
from app.main import app
from app.models.models import Project, ScopeEntry
from app.policy.engine import EngagementMode, PolicyEngine, ProjectSecurityPolicy
from app.services.audit import record_audit, verify_audit_chain
from app.services.egress_client import EgressGatewayError, register_egress_session
from app.services.notifier import _is_safe_webhook_url, build_webhook_payload
from app.services.reports import build_report_bytes
from app.services.v104_bridge import build_project_security_policy, build_v104_plugin_registry
from app.services.validation_lab import execute_differential_auth_replay
from apps.egress.pinned_transport import IsolatedReplayClient
from apps.egress.policy import EgressPolicyEngine, EgressPolicyError, EgressSessionRegistry, ProjectEgressPolicy
from apps.egress.proxy_server import EgressForwardProxy, create_egress_control_app
from packages.scope_engine.engine import ScopeBlockedError, ScopeEngine, ScopeRule
from packages.tool_adapters.base import ExecutionContext, redact_sensitive
from packages.tool_adapters.registry import get_tool_registry


def test_v107_scope_blocks_newline_injection_and_non_lab_ranges():
    engine = ScopeEngine(
        rules=[
            ScopeRule(rule_type="domain", value="example.test", is_inclusion=True),
            ScopeRule(rule_type="url_prefix", value="https://app.example.test/admin", is_inclusion=False),
        ],
        resolve_dns=False,
    )
    assert engine.validate("https://app.example.test/?q=1\nhttps://evil.com").allowed is False
    assert engine.validate("https://app.example.test/\r\nX-Test: 1").allowed is False
    assert engine.validate("https://app.example.test/path\tmore").allowed is False
    assert engine.validate("https://app.example.test/search%0d%0aSet-Cookie:a=1").allowed is False
    assert engine.validate(
        "https://app.example.test/search%0d%0aSet-Cookie:a=1",
        allow_encoded_control_chars=True,
    ).allowed is True
    assert engine.validate(
        "https://app.example.test/admin%00/panel",
        allow_encoded_control_chars=True,
    ).allowed is False

    lab_engine = ScopeEngine(
        rules=[ScopeRule(rule_type="cidr", value="0.0.0.0/0", is_inclusion=True)],
        allow_private_lab=True,
        allowed_lab_cidrs=["192.168.56.0/24"],
        resolve_dns=False,
    )
    assert lab_engine.validate("http://100.64.0.10/").allowed is False
    assert lab_engine.validate("http://[64:ff9b::1]/").allowed is False
    assert lab_engine.validate("http://[2002::1]/").allowed is False
    assert lab_engine.validate("http://192.168.56.10/").allowed is True


def test_v107_ffuf_wildcard_subdomain_fuzzing_and_missing_wordlist(tmp_path):
    ffuf = get_tool_registry().get("ffuf")
    wildcard_engine = ScopeEngine(
        rules=[ScopeRule(rule_type="wildcard", value="*.example.test", is_inclusion=True)],
        resolve_dns=False,
    )
    host_only_engine = ScopeEngine(
        rules=[ScopeRule(rule_type="hostname", value="app.example.test", is_inclusion=True)],
        resolve_dns=False,
    )

    cfg = ffuf.validate_config({}, ["https://FUZZ.example.test"], wildcard_engine)
    assert cfg["rate_limit"] == 15

    with pytest.raises(ScopeBlockedError):
        ffuf.validate_config({}, ["https://FUZZ.example.test"], host_only_engine)
    with pytest.raises(ScopeBlockedError):
        ffuf.validate_config({}, ["https://example.FUZZ"], wildcard_engine)
    with pytest.raises(ScopeBlockedError):
        ffuf.validate_config({}, ["https://app.example.test:FUZZ/"], wildcard_engine)

    res = ffuf.execute(
        ["ffuf", "-u", "https://app.example.test/FUZZ", "-w", str(tmp_path / "missing.txt")],
        ExecutionContext(job_id="j-wl", work_dir=str(tmp_path)),
    )
    assert res.exit_code == 2
    assert "Repository Center" in res.stderr


def test_v107_nuclei_tiered_approval_and_oob_guardrails(tmp_path):
    nuclei = get_tool_registry().get("nuclei")
    engine = ScopeEngine(
        rules=[ScopeRule(rule_type="domain", value="example.test", is_inclusion=True)],
        resolve_dns=False,
    )

    # Permanently destructive tags stay blocked even with explicit approval
    for tag in ("dos", "bruteforce", "fuzz"):
        with pytest.raises(ValueError):
            nuclei.validate_config({"tags": [tag]}, ["https://example.test"], engine, explicit_approval=True)

    # High-value tags & OOB require explicit approval
    with pytest.raises(ValueError):
        nuclei.validate_config({"tags": ["takeover"]}, ["https://example.test"], engine, explicit_approval=False)
    with pytest.raises(ValueError):
        nuclei.validate_config({"tags": ["misconfig"], "enable_oob": True}, ["https://example.test"], engine, explicit_approval=False)

    cfg = nuclei.validate_config(
        {"tags": ["takeover", "rce"], "enable_oob": True},
        ["https://example.test"],
        engine,
        explicit_approval=True,
    )
    argv = nuclei.build_argv(cfg, ["https://example.test"], str(tmp_path / "nuc"))
    assert "-ni" not in argv
    assert "takeover" not in argv[argv.index("-etags") + 1]
    assert "dos" in argv[argv.index("-etags") + 1]


def test_v107_redaction_covers_proxy_creds_api_keys_github_pat_and_vault():
    raw = (
        "sqlmap --proxy http://job123:poleaxe@egress-gateway:8080 "
        "X-API-Key: super_api_key_xyz "
        "token=github_pat_1234567890abcdefghij1234 "
        "custom=VaultSecretValue999"
    )
    cleaned = redact_sensitive(raw, extra_secrets=["VaultSecretValue999"])
    assert "poleaxe@" not in cleaned
    assert "super_api_key_xyz" not in cleaned
    assert "github_pat_1234567890" not in cleaned
    assert "VaultSecretValue999" not in cleaned
    assert "[REDACTED_VAULT]" in cleaned


def test_v107_egress_exclude_cidrs_fail_closed_and_cross_origin_redirect_strip(monkeypatch):
    registry = EgressSessionRegistry()
    registry.register(
        "job-exc",
        ProjectEgressPolicy(
            project_id="p1",
            scope_snapshot_id="s1",
            include_host_patterns=(r"^.*\.example\.test$",),
            exclude_cidrs=("93.184.216.0/24",),
        ),
    )
    engine = EgressPolicyEngine(registry=registry, resolver=lambda h, p: ["93.184.216.34"])
    with pytest.raises(EgressPolicyError, match="hard-exclude CIDR"):
        engine.validate_url("job-exc", "https://app.example.test/")

    # Control API fail-closed when require_secret=True and secret missing
    proxy = EgressForwardProxy(policy_engine=engine)
    ctrl_app = create_egress_control_app(registry=registry, proxy=proxy, control_secret=None, require_secret=True)
    c = TestClient(ctrl_app)
    r = c.post(
        "/internal/egress/sessions",
        json={"job_id": "j1", "project_id": "p1", "scope_snapshot_id": "s1"},
    )
    assert r.status_code == 503

    # register_egress_session fail-closed when EGRESS_REQUIRED=true and URLs unset
    monkeypatch.setenv("EGRESS_REQUIRED", "true")
    monkeypatch.delenv("EGRESS_CONTROL_URL", raising=False)
    monkeypatch.delenv("EGRESS_PROXY_URL", raising=False)
    with pytest.raises(EgressGatewayError):
        register_egress_session("j1", "p1", "httpx", [], ["https://app.example.test"], {})

    # Cross-origin redirect strips Authorization and Cookie
    reg2 = EgressSessionRegistry()
    reg2.register(
        "job-redir",
        ProjectEgressPolicy(
            project_id="p1",
            scope_snapshot_id="s1",
            include_host_patterns=(r"^.*\.example\.test$",),
        ),
    )
    eng2 = EgressPolicyEngine(registry=reg2, resolver=lambda h, p: ["198.51.100.10"])
    seen_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append({k.lower(): v for k, v in request.headers.items()})
        if request.url.host == "a.example.test":
            return httpx.Response(302, headers={"Location": "https://b.example.test/target"})
        return httpx.Response(200, text="ok")

    client = IsolatedReplayClient(job_id="job-redir", policy_engine=eng2, transport=httpx.MockTransport(handler))
    resp = client.send(
        "GET",
        "https://a.example.test/start",
        headers={"Authorization": "Bearer topsecret", "Cookie": "sid=abc", "X-Trace": "keep"},
    )
    client.close()
    assert resp.status_code == 200
    assert "authorization" in seen_headers[0]
    assert "authorization" not in seen_headers[1]
    assert "cookie" not in seen_headers[1]
    assert seen_headers[1].get("x-trace") == "keep"


def test_v107_totp_encryption_and_anti_replay():
    uid = f"user-{uuid.uuid4().hex}"
    plain = generate_totp_secret()
    enc = encrypt_totp_secret(plain, uid)
    assert enc.startswith("enc:v1:")
    assert plain not in enc
    assert decrypt_totp_secret(enc, uid) == plain
    assert decrypt_totp_secret(plain, uid) == plain

    now_ts = 1765000000.0
    code = totp_code_at(plain, int(now_ts // 30))
    assert verify_totp_code(plain, code, now_ts=now_ts, user_id=uid, enforce_replay=True) is True
    assert verify_totp_code(plain, code, now_ts=now_ts, user_id=uid, enforce_replay=True) is False


def test_v107_auth_token_version_atomic_approval_and_audit_chain_e2e(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        s = TestingSession()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr("app.api.v1.routes.dispatch_job", lambda jid: f"task-{jid[:8]}")
    client = TestClient(app)

    try:
        # 1. Weak password rejected, strong 12+ password succeeds on first-run bootstrap
        r_weak = client.post(
            "/api/v1/auth/register",
            json={"email": "op@poleaxe.test", "full_name": "Op", "password": "ChangeMeNow_StrongPass!2026"},
        )
        assert r_weak.status_code == 400

        r_reg = client.post(
            "/api/v1/auth/register",
            json={"email": "op@poleaxe.test", "full_name": "Op", "password": "UltraStrongUniquePassword!2026"},
        )
        assert r_reg.status_code == 200
        old_cookie = r_reg.cookies.get("poleaxe_session")
        assert old_cookie

        # 2. Change password invalidates old session cookie via token_version
        r_chg = client.post(
            "/api/v1/auth/change-password",
            headers={"Origin": "http://testserver"},
            json={
                "current_password": "UltraStrongUniquePassword!2026",
                "new_password": "EvenStrongerNewPassword!2026",
            },
        )
        assert r_chg.status_code == 200
        new_cookie = r_chg.cookies.get("poleaxe_session")
        assert new_cookie and new_cookie != old_cookie

        client_old = TestClient(app)
        client_old.cookies.set("poleaxe_session", old_cookie)
        assert client_old.get("/api/v1/auth/me").status_code == 401
        assert client.get("/api/v1/auth/me").status_code == 200

        # 3. Create project + scope + approval, verify single-use consumption on high-risk tool
        r_proj = client.post(
            "/api/v1/projects",
            headers={"Origin": "http://testserver"},
            json={"name": "v107 E2E", "authorization_confirmed": True},
        )
        assert r_proj.status_code == 200
        pid = r_proj.json()["id"]

        r_sc = client.post(
            f"/api/v1/projects/{pid}/scope",
            headers={"Origin": "http://testserver"},
            json={"entry_type": "domain", "value": "example.test", "is_inclusion": True},
        )
        assert r_sc.status_code == 200

        r_ap = client.post(
            f"/api/v1/projects/{pid}/approvals",
            headers={"Origin": "http://testserver"},
            json={
                "tool_key": "dalfox",
                "targets": ["https://app.example.test/search?q=1"],
                "justification": "Authorized reflected XSS validation",
            },
        )
        assert r_ap.status_code == 200
        approval_id = r_ap.json()["approval_id"]

        r_j1 = client.post(
            f"/api/v1/projects/{pid}/jobs",
            headers={"Origin": "http://testserver"},
            json={
                "tool_key": "dalfox",
                "targets": ["https://app.example.test/search?q=1"],
                "approval_id": approval_id,
            },
        )
        assert r_j1.status_code == 200

        r_j2 = client.post(
            f"/api/v1/projects/{pid}/jobs",
            headers={"Origin": "http://testserver"},
            json={
                "tool_key": "dalfox",
                "targets": ["https://app.example.test/search?q=1"],
                "approval_id": approval_id,
            },
        )
        assert r_j2.status_code in (403, 409)

        # 4. Audit chain verification & recursive redaction
        s = TestingSession()
        try:
            ev = record_audit(
                s,
                actor="op@poleaxe.test",
                action="test.nested_redact",
                meta={"nested": {"hdr": "Authorization: Bearer secret_abc_999"}, "arr": ["Cookie: sid=xyz"]},
            )
            assert "secret_abc_999" not in str(ev.meta)
            assert "sid=xyz" not in str(ev.meta)
            ver = verify_audit_chain(s)
            assert ver["valid"] is True
            assert ver["checked_events"] >= 4
        finally:
            s.close()
    finally:
        app.dependency_overrides.clear()


def test_v107_notifier_blocks_ssrf_and_redacts_secrets():
    assert _is_safe_webhook_url("file:///etc/passwd") is False
    assert _is_safe_webhook_url("http://127.0.0.1:8080/hook") is False
    assert _is_safe_webhook_url("http://169.254.169.254/latest/meta-data/") is False
    assert _is_safe_webhook_url("https://discord.com/api/webhooks/123/abc") is True

    payload = build_webhook_payload(
        "https://discord.com/api/webhooks/123/abc",
        "Demo",
        "nuclei",
        "12345678-aaaa",
        "Completed",
        0,
        1,
        [{"severity": "high", "title": "Token Leak", "endpoint": "https://app.example.test/me?api_key=leak999"}],
    )
    assert "leak999" not in payload["content"]


def test_v107_differential_auth_replay_detects_idor_broken_auth_and_protects_state():
    scope = ScopeEngine(
        rules=[ScopeRule(rule_type="domain", value="example.test", is_inclusion=True)],
        resolve_dns=False,
    )

    def idor_handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if auth == "Bearer owner_tok_1111":
            return httpx.Response(
                200,
                json={"id": 42, "email": "victim@example.test", "balance": 5000, "timestamp": "2026-12-06T01:00:00Z"},
            )
        if auth == "Bearer lowpriv_tok_2222":
            return httpx.Response(
                200,
                json={"id": 42, "email": "victim@example.test", "balance": 5000, "timestamp": "2026-12-06T01:00:01Z"},
            )
        return httpx.Response(401, json={"error": "unauthorized"})

    res_idor = execute_differential_auth_replay(
        scope_engine=scope,
        method="GET",
        url="https://api.example.test/v1/users/42",
        primary_headers={"Authorization": "Bearer owner_tok_1111"},
        secondary_headers={"Authorization": "Bearer lowpriv_tok_2222"},
        include_unauthenticated=True,
        transport_factory=lambda: httpx.MockTransport(idor_handler),
    )
    assert res_idor["overall_verdict"] == "likely_idor_bola"
    assert res_idor["overall_confidence"] >= 85
    assert "owner_tok_1111" not in res_idor["contexts"]["primary"]["redacted_curl"]
    assert "lowpriv_tok_2222" not in res_idor["contexts"]["secondary"]["redacted_curl"]

    # State-changing POST requires explicit confirmation
    with pytest.raises(ValueError, match="confirm_state_changing"):
        execute_differential_auth_replay(
            scope_engine=scope,
            method="POST",
            url="https://api.example.test/v1/transfer",
            primary_headers={"Authorization": "Bearer owner_tok_1111"},
            body="{\"amount\":1}",
            confirm_state_changing=False,
            transport_factory=lambda: httpx.MockTransport(idor_handler),
        )

    # Broken Auth Unauthenticated detection
    def open_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"id": 42, "email": "victim@example.test", "role": "admin"})

    res_unauth = execute_differential_auth_replay(
        scope_engine=scope,
        method="GET",
        url="https://api.example.test/v1/admin/profile",
        primary_headers={"Authorization": "Bearer owner_tok_1111"},
        include_unauthenticated=True,
        transport_factory=lambda: httpx.MockTransport(open_handler),
    )
    assert res_unauth["overall_verdict"] == "broken_auth_unauthenticated"


def test_v107_reports_no_mojibake_and_includes_sanitized_curl_poc():
    proj = SimpleNamespace(
        id="p1",
        name="Bounty",
        target_organization="Corp",
        assessment_type="Bug Bounty",
        authorization_ref="REF-1",
        rules_of_engagement="Safe",
    )
    scopes = [SimpleNamespace(is_inclusion=True, entry_type="url_prefix", value="https://app.example.test/" + "a" * 80, notes="Long note")]
    finding = SimpleNamespace(
        id="f1",
        title="IDOR on User Profile",
        severity="high",
        confidence="high",
        status="Confirmed",
        affected_asset="api.example.test",
        endpoint="https://api.example.test/v1/users/42?access_token=secret12345",
        cve="",
        cwe="CWE-639",
        description="Broken object level authorization.",
        impact="Full PII exposure.",
        reproduction_steps="1. Replay with User B cookie.",
        remediation="Enforce owner check.",
        created_at=datetime.now(timezone.utc),
    )
    ev = SimpleNamespace(
        finding_id="f1",
        title="Diff Replay",
        filename="diff.txt",
        evidence_type="http_exchange",
        redaction_state="sanitized",
        sha256="b" * 64,
    )

    for fmt in ("md", "html", "pdf"):
        raw, _ = build_report_bytes(
            project=proj,
            scopes=scopes,
            findings=[finding],
            evidence_list=[ev],
            title="H1 Report",
            report_type="Bug Bounty Submission",
            version="1.0",
            fmt=fmt,
            executive_summary="Summary",
            methodology_notes="Notes",
        )
        if fmt in ("md", "html"):
            txt = raw.decode("utf-8")
            assert "â€”" not in txt
            assert "curl -i -sS -X GET" in txt
            assert "secret12345" not in txt
        else:
            assert raw.startswith(b"%PDF-")


def test_v107_hunt_ipv6_safe_and_full_lab_redteam_mfa():
    bus = UniversalDataBus(project_id="proj-ipv6")
    prov = Provenance(job_id="j1", project_id="proj-ipv6", scope_snapshot_id="s1", tool_key="httpx", plugin_version="1.0.0")
    bus.ingest_canonical_record(
        {"schema_version": SCHEMA_VERSION, "entity_type": "endpoint", "url": "https://[2001:db8::1]/api/v1/users?user_id=9", "method": "GET"},
        prov,
    )
    hunt = HuntModeEngine(registry=build_v104_plugin_registry(), policy_engine=PolicyEngine())
    pol = ProjectSecurityPolicy(project_id="proj-ipv6", mode=EngagementMode.BUG_BOUNTY_PENTEST)
    cands = hunt.generate_candidates(bus, pol)
    assert any("[2001:db8::1]" in c.target_url for c in cands)

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    s = TestingSession()
    try:
        proj = Project(
            id="p-lab",
            workspace_id="ws-1",
            name="Private RedTeam Lab",
            assessment_type="Private Lab RedTeam",
            authorization_confirmed=True,
        )
        pol_ok = build_project_security_policy(s, proj, mfa_verified=True)
        assert pol_ok.mode == EngagementMode.FULL_LAB_REDTEAM
        assert pol_ok.explicit_lab_authorization is True
        assert pol_ok.mfa_verified is True
    finally:
        s.close()


def test_v107_schema_upgrade_idempotent_on_legacy_sqlite():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE users (id VARCHAR(36) PRIMARY KEY, email VARCHAR(255), totp_secret VARCHAR(64))"))
        conn.execute(text("CREATE TABLE audit_events (id VARCHAR(36) PRIMARY KEY, timestamp DATETIME)"))
        conn.execute(text("INSERT INTO users (id, email, totp_secret) VALUES ('u1', 'a@b.test', 'LEGACYSECRET')"))
        conn.execute(text("INSERT INTO audit_events (id, timestamp) VALUES ('e1', '2026-12-01 00:00:00')"))
        conn.execute(text("INSERT INTO audit_events (id, timestamp) VALUES ('e2', '2026-12-01 00:00:01')"))

    ensure_v107_schema_upgrades(engine)
    ensure_v107_schema_upgrades(engine)  # must be idempotent

    with engine.begin() as conn:
        tv = conn.execute(text("SELECT token_version FROM users WHERE id = 'u1'")).scalar()
        seqs = [r[0] for r in conn.execute(text("SELECT seq_no FROM audit_events ORDER BY seq_no ASC")).fetchall()]
        assert tv == 1
        assert seqs == [1, 2]
