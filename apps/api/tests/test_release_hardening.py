from __future__ import annotations

import base64
from datetime import datetime, timezone
from types import SimpleNamespace

from apps.egress.proxy_server import EgressForwardProxy
from app.services.egress_client import build_egress_session_payload
from app.services.notifier import build_webhook_payload, should_notify
from app.services.reports import build_report_bytes
from app.workers.tasks import _chunk_targets


def test_egress_basic_auth_job_id_extraction():
    raw = base64.b64encode(b"job-uuid-999:poleaxe").decode("ascii")
    extracted = EgressForwardProxy._extract_job_id({"proxy-authorization": f"Basic {raw}"})
    assert extracted == "job-uuid-999"


def test_egress_session_payload_converts_wildcards_and_excludes():
    scopes = [
        SimpleNamespace(value="*.example.com", is_inclusion=True),
        SimpleNamespace(value="admin.example.com", is_inclusion=False),
        SimpleNamespace(value="https://app.example.com:8443/login", is_inclusion=True),
    ]
    payload = build_egress_session_payload(
        job_id="job-1",
        project_id="proj-1",
        scopes=scopes,
        targets=["https://api.example.com"],
        validated_cfg={"rate_limit": 20},
    )
    assert r".+\.example\.com" in payload["include_host_patterns"]
    assert r"admin\.example\.com" in payload["exclude_host_patterns"]
    assert 8443 in payload["allowed_ports"]
    assert payload["per_host_rate_limit_req_per_sec"] == 40.0


def test_target_chunking_splits_large_batches_for_multi_target_tools(monkeypatch):
    monkeypatch.delenv("TARGET_CHUNK_SIZE", raising=False)
    targets = [f"https://sub{i}.example.com" for i in range(65)]
    nuclei_chunks = _chunk_targets("nuclei", targets)
    assert [len(c) for c in nuclei_chunks] == [10, 10, 10, 10, 10, 10, 5]

    subfinder_chunks = _chunk_targets("subfinder", targets)
    assert [len(c) for c in subfinder_chunks] == [65]

    monkeypatch.setenv("TARGET_CHUNK_SIZE", "10")
    override_chunks = _chunk_targets("httpx_probe", targets[:23])
    assert [len(c) for c in override_chunks] == [10, 10, 3]


def test_bug_bounty_markdown_report_template():
    proj = SimpleNamespace(
        id="p1",
        name="Example Bounty",
        target_organization="Example Corp",
        assessment_type="Bug Bounty",
        authorization_ref="H1-PROG-2026",
        rules_of_engagement="No DoS",
    )
    scopes = [SimpleNamespace(is_inclusion=True, entry_type="domain", value="*.example.com", notes="")]
    finding = SimpleNamespace(
        id="f1",
        title="Reflected XSS on Search",
        severity="high",
        confidence="Confirmed",
        status="verified",
        affected_asset="app.example.com",
        endpoint="/search?q=test",
        cve="",
        cwe="CWE-79",
        description="Unescaped q parameter reflected into DOM.",
        impact="Session hijacking.",
        reproduction_steps="1. Open /search?q=<svg/onload=alert(1)>",
        remediation="HTML-encode output.",
        created_at=datetime.now(timezone.utc),
    )
    ev = SimpleNamespace(
        finding_id="f1",
        filename="xss_poc.txt",
        evidence_type="raw_output",
        redaction_state="sanitized",
        sha256="a" * 64,
    )
    raw, mime = build_report_bytes(
        project=proj,
        scopes=scopes,
        findings=[finding],
        evidence_list=[ev],
        title="H1 Submission",
        report_type="Bug Bounty Submission (HackerOne)",
        version="1.0",
        fmt="md",
        executive_summary="High severity XSS found.",
        methodology_notes="",
    )
    text = raw.decode("utf-8")
    assert mime == "text/markdown"
    assert "### Steps To Reproduce" in text
    assert "### Supporting Material / Proof of Concept" in text
    assert "xss_poc.txt" in text
    assert "## Authorized Scope Reference" in text


def test_webhook_notifier_filtering_and_platform_payloads():
    findings = [
        {"severity": "low", "title": "Info header", "endpoint": "/"},
        {"severity": "critical", "title": "SQL Injection", "endpoint": "/api/v1/user"},
    ]
    fire, matched = should_notify(findings, assets_added=0, min_severity="high", notify_on_new_assets=False)
    assert fire is True
    assert len(matched) == 1

    discord_payload = build_webhook_payload(
        "https://discord.com/api/webhooks/123/abc",
        "Proj",
        "nuclei",
        "12345678-abcd",
        "Completed",
        2,
        1,
        matched,
    )
    assert "content" in discord_payload and "SQL Injection" in discord_payload["content"]

    slack_payload = build_webhook_payload(
        "https://hooks.slack.com/services/T00/B00/XXX",
        "Proj",
        "nuclei",
        "12345678-abcd",
        "Completed",
        2,
        1,
        matched,
    )
    assert "text" in slack_payload and "*[CRITICAL]*" in slack_payload["text"]


def test_sprint2_passive_wildcard_amass_v4_and_domain_egress():
    from types import SimpleNamespace
    from app.services.egress_client import build_egress_session_payload
    from packages.scope_engine.engine import ScopeEngine, ScopeRule
    from packages.tool_adapters.reconnaissance.subfinder import SubfinderAdapter
    from packages.tool_adapters.reconnaissance.amass import AmassAdapter
    from packages.tool_adapters.scanning.ffuf import FfufAdapter

    # 1. entry_type='domain' harus mengizinkan apex & subdomain + custom ports di egress gateway
    payload = build_egress_session_payload(
        job_id="job-dom",
        project_id="proj-1",
        scopes=[SimpleNamespace(entry_type="domain", value="example.com", is_inclusion=True, ports=[8080])],
        targets=["https://sub.example.com"],
        validated_cfg={"rate_limit": 10},
    )
    assert r"example\.com" in payload["include_host_patterns"]
    assert r".+\.example\.com" in payload["include_host_patterns"]
    assert 8080 in payload["allowed_ports"]

    # 2. Tool pasif menerima '*.example.com' dan apex yang tercakup aturan wildcard
    se = ScopeEngine(rules=[ScopeRule(rule_type="wildcard", value="*.example.com", is_inclusion=True)])
    SubfinderAdapter().validate_config({}, ["*.example.com", "example.com"], se)

    # 3. OWASP Amass v4 tidak lagi mengirim flag lawas -passive
    am = AmassAdapter()
    cfg = am.validate_config({"passive": True}, ["*.example.com"], se)
    argv = am.build_argv(cfg, ["*.example.com"], "/tmp/poleaxe_test_amass")
    assert "-passive" not in argv
    assert "-active" not in argv

    # 4. FFUF mengaktifkan auto-calibration (-ac) secara bawaan
    se_host = ScopeEngine(rules=[ScopeRule(rule_type="domain", value="example.com", is_inclusion=True)])
    fcfg = FfufAdapter().validate_config({}, ["https://app.example.com"], se_host)
    assert fcfg["auto_calibrate"] is True


def test_sprint3_deterministic_hunt_ids_and_benign_well_known_filtered():
    from app.databus.bus import Provenance, SCHEMA_VERSION, UniversalDataBus
    from app.hunt.engine import HuntModeEngine
    from app.policy.engine import EngagementMode, PolicyEngine, ProjectSecurityPolicy
    from app.services.v104_bridge import build_v104_plugin_registry

    bus = UniversalDataBus(project_id="proj-s3")
    prov = Provenance(job_id="j1", project_id="proj-s3", scope_snapshot_id="s1", tool_key="katana", plugin_version="1.0.0")
    bus.ingest_canonical_record({"schema_version": SCHEMA_VERSION, "entity_type": "endpoint", "url": "https://app.example.com/.well-known/acme-challenge/token123", "method": "GET"}, prov)
    bus.ingest_canonical_record({"schema_version": SCHEMA_VERSION, "entity_type": "endpoint", "url": "https://app.example.com/debug/vars?user_id=42", "method": "GET"}, prov)

    eng = HuntModeEngine(registry=build_v104_plugin_registry(), policy_engine=PolicyEngine())
    pol = ProjectSecurityPolicy(project_id="proj-s3", mode=EngagementMode.BUG_BOUNTY_PENTEST)

    cands1 = eng.generate_candidates(bus, pol)
    cands2 = eng.generate_candidates(bus, pol)
    assert [c.candidate_id for c in cands1] == [c.candidate_id for c in cands2]
    assert not any("acme-challenge" in c.target_url for c in cands1)
    assert any("/debug/vars" in c.target_url for c in cands1)
    assert all("Diizinkan" not in c.policy_reason for c in cands1)
