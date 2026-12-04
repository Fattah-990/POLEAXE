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
    assert [len(c) for c in nuclei_chunks] == [25, 25, 15]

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
