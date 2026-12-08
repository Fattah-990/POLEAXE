"""
POLEAXE v1.0.7 Upgrade Verification Suite (R1 - R7)
Covers anti-speculation invariants, offensive preservation, security fail-closed controls,
priority routing, batch fan-out atomicity, split L4/L7 telemetry, orthogonal tactical planning,
two-point negative control, context-aware remediation, and anti-false-remediation re-verification.
"""
from __future__ import annotations

import json
import os
import tempfile
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.database import Base, ensure_v107_schema_upgrades, get_db
from app.core.rate_limit import auth_rate_limiter
from app.hunt.tactical import build_tactical_plan, extract_etld1
from app.main import app
from app.services.egress_client import build_egress_session_payload
from app.services.remediation import generate_context_aware_remediation
from app.services.validation_lab import (
    compute_structured_diff,
    execute_differential_auth_replay,
    execute_reverify_fix,
    mutate_url_id_for_negative_control,
)
from app.vault.auth_vault import decrypt_recon_providers, encrypt_recon_providers
from app.workers.tasks import _extract_l7_http_telemetry, tool_priority_for_key
from apps.egress.policy import (
    EgressPolicyEngine,
    EgressPolicyError,
    EgressSessionRegistry,
    ProjectEgressPolicy,
)
from packages.scope_engine.engine import ScopeEngine, ScopeRule
from packages.tool_adapters.base import ExecutionResult
from packages.tool_adapters.reconnaissance.dnsx import DnsxAdapter
from packages.tool_adapters.reconnaissance.httpx_probe import HttpxAdapter
from packages.tool_adapters.reconnaissance.katana import KatanaAdapter
from packages.tool_adapters.reconnaissance.subfinder import SubfinderAdapter
from packages.tool_adapters.scanning.nuclei import NucleiAdapter
from packages.tool_adapters.url_dedup import deduplicate_urls, normalize_url_structure


def _scope_example() -> ScopeEngine:
    return ScopeEngine(
        rules=[ScopeRule(rule_type="domain", value="example.test", is_inclusion=True)],
        resolve_dns=False,
    )


# ==================== R1: DNSX, KATANA, NUCLEI ====================
def test_r1_dnsx_argv_rcode_cdn_and_split_wildcard_mode():
    adapter = DnsxAdapter()
    se = _scope_example()
    cfg = adapter.validate_config({}, ["app.example.test"], se)
    with tempfile.TemporaryDirectory() as td:
        argv = adapter.build_argv(cfg, ["app.example.test"], td)
        assert "-rcode" in argv and "noerror,nxdomain,servfail" in argv
        assert "-cdn" in argv
        assert "-wd" not in argv

    cfg_wd = adapter.validate_config({"wildcard_domain": "example.test"}, ["app.example.test"], se)
    with tempfile.TemporaryDirectory() as td:
        argv_wd = adapter.build_argv(cfg_wd, ["app.example.test"], td)
        assert "-wd" in argv_wd and "example.test" in argv_wd
        assert "-a" not in argv_wd and "-cname" not in argv_wd


def test_r1_dnsx_rejects_custom_resolvers_fail_closed():
    adapter = DnsxAdapter()
    with pytest.raises(ValueError, match="Custom DNS resolvers"):
        adapter.validate_config({"resolvers": "127.0.0.1"}, ["app.example.test"], _scope_example())


def test_r1_dnsx_detects_nxdomain_dangling_live_takeover_and_internal_ip():
    adapter = DnsxAdapter()
    lines = [
        json.dumps({"host": "dead.example.test", "status_code": "NXDOMAIN", "cname": ["stale.github.io"]}),
        json.dumps({"host": "live.example.test", "status_code": "NOERROR", "cname": ["shop.myshopify.com"], "a": ["23.227.38.65"], "cdn": True, "cdn-name": "cloudflare"}),
        json.dumps({"host": "corp.example.test", "status_code": "NOERROR", "a": ["10.0.0.5"]}),
    ]
    res = ExecutionResult(exit_code=0, stdout="\n".join(lines), stderr="", duration_seconds=0.5)
    parsed = adapter.parse_and_normalize(res, "/tmp")
    by_host = {a.canonical_value: a.metadata for a in parsed["assets"]}

    assert by_host["dead.example.test"]["dangling_cname_candidate"] is True
    assert by_host["live.example.test"]["takeover_verification_needed"] is True
    assert by_host["live.example.test"]["dangling_cname_candidate"] is False
    assert by_host["corp.example.test"]["internal_ips"] == ["10.0.0.5"]
    titles = [f.title for f in parsed["findings"]]
    assert any("Dangling CNAME" in t for t in titles)
    assert any("Internal/Private IP" in t for t in titles)


def test_r1_katana_preserves_svg_uses_5mb_cap_and_known_files():
    adapter = KatanaAdapter()
    cfg = adapter.validate_config({}, ["https://app.example.test"], _scope_example())
    with tempfile.TemporaryDirectory() as td:
        argv = adapter.build_argv(cfg, ["https://app.example.test"], td)
        assert "-kf" in argv and "robotstxt,sitemapxml" in argv
        assert "-mrs" in argv and "5242880" in argv
        ef_val = argv[argv.index("-ef") + 1]
        assert "svg" not in ef_val
        assert "-fsu" not in argv


def test_r1_nuclei_2tier_proxy_aware_and_goldmine_preset():
    adapter = NucleiAdapter()
    se = _scope_example()
    gold = adapter.validate_config({"preset": "low-medium-goldmine"}, ["https://app.example.test"], se)
    assert gold["severities"] == ["low", "medium"]
    assert "panel" in gold["tags"] and "cors" in gold["tags"]
    assert "javascript" not in gold["blocked_tags"]

    # Proxy-only (nginx) must NOT drop backend 'cve'
    cfg_nginx = adapter.validate_config(
        {"preset": "bounty-triage", "detected_technologies": ["nginx"]},
        ["https://app.example.test"],
        se,
    )
    assert "cve" in cfg_nginx["tags"] and "nginx" in cfg_nginx["tags"]

    # Confirmed app framework (nextjs) narrows broad 'cve' to stack tags
    cfg_next = adapter.validate_config(
        {"preset": "bounty-triage", "detected_technologies": ["Next.js"]},
        ["https://app.example.test"],
        se,
    )
    assert "cve" not in cfg_next["tags"] and "nextjs" in cfg_next["tags"]


# ==================== R2: URL DEDUP & HTTPX CLUSTERING ====================
def test_r2_url_dedup_preserves_versions_spa_dispatchers_and_promotes_richest():
    items = [
        ("https://app.example.test/api/v1/users/1", "GET"),
        ("https://app.example.test/api/v1/users/2", "GET"),
        ("https://app.example.test/api/1/health", "GET"),
        ("https://app.example.test/api/2/health", "GET"),
        ("https://app.example.test/orders/65f1a2b3c4d5e6f7a8b9c0d1", "GET"),
        ("https://app.example.test/orders/65f1a2b3c4d5e6f7a8b9c0d2", "GET"),
        ("https://app.example.test/#/admin", "GET"),
        ("https://app.example.test/#/login", "GET"),
        ("https://app.example.test/rpc?action=login&id=1", "GET"),
        ("https://app.example.test/rpc?action=export_csv&id=2", "GET"),
        ("https://app.example.test/search?q=", "GET"),
        ("https://app.example.test/search?q=admin", "GET"),
    ]
    out = deduplicate_urls(items)
    by_pat = {x["structural_pattern"]: x for x in out}

    assert by_pat["https://app.example.test/api/v1/users/{id}"]["collapsed_count"] == 2
    assert by_pat["https://app.example.test/api/v1/users/{id}"]["has_id_segment"] is True
    assert "https://app.example.test/api/1/health" in by_pat
    assert "https://app.example.test/api/2/health" in by_pat
    assert by_pat["https://app.example.test/orders/{objectid}"]["collapsed_count"] == 2
    assert by_pat["https://app.example.test/orders/{objectid}"]["has_id_segment"] is True
    assert "https://app.example.test/#/admin" in by_pat
    assert "https://app.example.test/#/login" in by_pat
    assert "https://app.example.test/rpc?action=login&id=" in by_pat
    assert "https://app.example.test/rpc?action=export_csv&id=" in by_pat
    assert by_pat["https://app.example.test/search?q="]["url"] == "https://app.example.test/search?q=admin"


def test_r2_httpx_clusters_with_cnames_while_protecting_high_value_subdomains():
    adapter = HttpxAdapter()
    lines = [
        json.dumps({"url": "https://promo1.example.test", "status_code": 403, "content_length": 512, "cname": ["cdn.cloudfront.net"], "hash": {"body_sha256": "aaaabbbbccccdddd1111"}}),
        json.dumps({"url": "https://promo2.example.test", "status_code": 403, "content_length": 512, "cname": ["cdn.cloudfront.net"], "hash": {"body_sha256": "aaaabbbbccccdddd1111"}}),
        json.dumps({"url": "https://admin-staging.example.test", "status_code": 403, "content_length": 512, "cname": ["cdn.cloudfront.net"], "hash": {"body_sha256": "aaaabbbbccccdddd1111"}}),
    ]
    res = ExecutionResult(exit_code=0, stdout="\n".join(lines), stderr="", duration_seconds=0.3)
    parsed = adapter.parse_and_normalize(res, "/tmp")
    by_url = {a.canonical_value: a.metadata for a in parsed["assets"]}

    assert by_url["https://promo1.example.test"]["is_cluster_representative"] is True
    assert by_url["https://promo2.example.test"]["is_cluster_representative"] is False
    assert by_url["https://admin-staging.example.test"]["is_cluster_representative"] is True
    assert by_url["https://promo1.example.test"]["cluster_size"] == 3


# ==================== R3: RECON PROVIDER VAULT & PASSIVE_INTEL ====================
def test_r3_recon_provider_vault_aead_roundtrip_and_aad_binding():
    nonce, ct, names = encrypt_recon_providers("user-1", {"Shodan": ["KEY_SHODAN_123"], "github": ["ghp_abc123"]}, "seed-key")
    assert names == ["github", "shodan"]
    rec = SimpleNamespace(user_id="user-1", nonce_b64=nonce, ciphertext_b64=ct)
    dec = decrypt_recon_providers(rec, "seed-key")
    assert dec == {"github": ["ghp_abc123"], "shodan": ["KEY_SHODAN_123"]}

    tampered = SimpleNamespace(user_id="user-2", nonce_b64=nonce, ciphertext_b64=ct)
    with pytest.raises(Exception):
        decrypt_recon_providers(tampered, "seed-key")


def test_r3_egress_passive_intel_allows_osint_blocks_ssrf_and_target_host():
    reg = EgressSessionRegistry()
    pol = ProjectEgressPolicy(
        project_id="p1",
        scope_snapshot_id="s1",
        include_host_patterns=(),
        exclude_host_patterns=(r"example\.test", r".+\.example\.test"),
        project_lab_cidrs=("10.0.0.0/8",),  # must be stripped in passive_intel
        mode="passive_intel",
    )
    reg.register("j-passive", pol)

    def fake_resolver(host: str, port: int):
        if host == "api.shodan.io":
            return ["104.16.10.20"]
        if host == "rebind.evil.net":
            return ["169.254.169.254"]
        if host == "internal.evil.net":
            return ["10.0.0.5"]
        return ["93.184.216.34"]

    eng = EgressPolicyEngine(reg, resolver=fake_resolver)
    dec = eng.validate_url("j-passive", "https://api.shodan.io/dns/domain/example.test")
    assert dec.pinned_ip == "104.16.10.20"

    for bad_url in (
        "https://app.example.test/",
        "https://rebind.evil.net/",
        "https://internal.evil.net/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1/",
        "https://api.shodan.io:8443/",
    ):
        with pytest.raises(EgressPolicyError):
            eng.validate_url("j-passive", bad_url)

    tel = reg.get_telemetry("j-passive")
    assert tel is not None and tel["blocked_count"] == 6


def test_r3_subfinder_rejects_caller_pc_path_and_accepts_worker_injected_path():
    adapter = SubfinderAdapter()
    se = _scope_example()
    with pytest.raises(ValueError, match="Direct provider config paths"):
        adapter.validate_config({"_provider_config_path": "/etc/passwd"}, ["example.test"], se)

    cfg = adapter.validate_config({}, ["example.test"], se)
    with tempfile.TemporaryDirectory() as td:
        pc = os.path.join(td, "provider-config.yaml")
        open(pc, "w").write("shodan:\n  - KEY\n")
        cfg["_provider_config_path"] = pc
        argv = adapter.build_argv(cfg, ["example.test"], td)
        assert "-pc" in argv and pc in argv


# ==================== R4 & R5: PRIORITY, SPLIT TELEMETRY & TACTICAL ENGINE ====================
def test_r4_priority_tiers_and_r5_honest_l7_telemetry():
    assert tool_priority_for_key("httpx") == 0
    assert tool_priority_for_key("dnsx") == 0
    assert tool_priority_for_key("dalfox") == 5
    assert tool_priority_for_key("nuclei") == 8

    l7_httpx = _extract_l7_http_telemetry(
        "httpx",
        {"assets": [SimpleNamespace(metadata={"status_code": 200}), SimpleNamespace(metadata={"status_code": 429})]},
    )
    assert l7_httpx["l7_available"] is True
    assert l7_httpx["status_counts"]["2xx"] == 1
    assert l7_httpx["status_counts"]["429"] == 1

    l7_nuclei = _extract_l7_http_telemetry("nuclei", {"assets": []})
    assert l7_nuclei["l7_available"] is False
    assert "N/A" in l7_nuclei["note"]


def test_r5_tactical_plan_orthogonal_lanes_and_no_cross_etld1_speculation():
    assert extract_etld1("sub.app.example.co.uk") == "example.co.uk"
    assert extract_etld1("auth.alpha.test") == "alpha.test"

    assets = [
        SimpleNamespace(
            canonical_value="dead.alpha.test",
            asset_type="subdomain",
            scope_status="in_scope",
            meta={"dangling_cname_candidate": True, "dns_status": "NXDOMAIN", "claimable_cnames": ["old.github.io"]},
        ),
        SimpleNamespace(
            canonical_value="https://auth.alpha.test/oauth/authorize?redirect_uri=https://app.alpha.test/cb",
            asset_type="endpoint",
            scope_status="in_scope",
            meta={"method": "GET"},
        ),
        SimpleNamespace(
            canonical_value="https://auth.beta.test/oauth/authorize?redirect_uri=https://app.beta.test/cb",
            asset_type="endpoint",
            scope_status="in_scope",
            meta={"method": "GET"},
        ),
        SimpleNamespace(
            canonical_value="https://api.alpha.test/api/v1/users/42",
            asset_type="endpoint",
            scope_status="in_scope",
            meta={"method": "GET", "has_id_segment": True, "collapsed_count": 7, "structural_pattern": "https://api.alpha.test/api/v1/users/{id}"},
        ),
    ]
    plan = build_tactical_plan(project_id="p-tac", assets=assets, findings=[])
    assert plan["counts"]["verified_low_medium_wins"] >= 1
    assert any("IDOR" in p["title"] for p in plan["lanes"]["targeted_validation_probes"])

    chains = plan["lanes"]["verified_chain_candidates"]
    assert len(chains) == 1
    assert chains[0]["trust_boundary"] == "alpha.test"
    assert chains[0]["tier"] == "Verified Prerequisite"
    assert chains[0]["honest_severity"] == "medium"
    assert not any(c["trust_boundary"] == "beta.test" for c in chains)


# ==================== R6: DIFF, NEGATIVE CONTROL, REMEDIATION & RE-VERIFY ====================
def test_r6_structured_diff_json_and_line_fallback():
    b = json.dumps({"id": 10, "email": "alice@example.test", "request_id": "req-1"})
    p = json.dumps({"id": 10, "email": "alice@example.test", "role": "guest", "request_id": "req-2"})
    d = compute_structured_diff(b, p)
    assert d["mode"] == "json_key_diff"
    assert d["identical_count"] == 2
    assert d["only_probe_count"] == 1

    d_line = compute_structured_diff("<html>hello</html>", "<html>world</html>")
    assert d_line["mode"] == "line_diff" and len(d_line["lines"]) > 0


def test_r6_partial_metadata_leak_ignores_envelope_keys_and_matches_real_values():
    se = _scope_example()

    # Case 1: Only envelope keys match -> must NOT trigger partial_metadata_leak
    def make_env_only():
        def handler(req: httpx.Request) -> httpx.Response:
            if req.headers.get("Authorization") == "Bearer OWNER":
                return httpx.Response(200, json={"status": "ok", "message": "loaded", "tenant_name": "AcmeCorp", "plan": "enterprise", "seats": 420, "region": "eu-central-1", "billing_cycle": "annual"})
            return httpx.Response(200, json={"status": "ok", "message": "loaded", "notice": "Please sign in to access workspace dashboards."})
        return httpx.MockTransport(handler)

    r1 = execute_differential_auth_replay(
        scope_engine=se, method="GET", url="https://app.example.test/api/v1/org/10",
        primary_headers={"Authorization": "Bearer OWNER"}, include_unauthenticated=True,
        transport_factory=make_env_only,
    )
    assert r1["overall_verdict"] == "properly_protected"

    # Case 2: Non-envelope value matches -> triggers partial_metadata_leak
    def make_meta_leak():
        def handler(req: httpx.Request) -> httpx.Response:
            if req.headers.get("Authorization") == "Bearer OWNER":
                return httpx.Response(200, json={"status": "ok", "tenant_slug": "acme-secret-corp", "billing_tier": "enterprise", "notes": "private internal memo alpha beta gamma"})
            return httpx.Response(200, json={"status": "ok", "tenant_slug": "acme-secret-corp", "public_banner": "welcome"})
        return httpx.MockTransport(handler)

    r2 = execute_differential_auth_replay(
        scope_engine=se, method="GET", url="https://app.example.test/api/v1/org/10",
        primary_headers={"Authorization": "Bearer OWNER"}, include_unauthenticated=True,
        transport_factory=make_meta_leak,
    )
    assert r2["overall_verdict"] == "partial_metadata_leak"
    assert "tenant_slug" in r2["comparisons"][0]["shared_metadata_keys"]


def test_r6_two_point_negative_control_confirms_oracle_and_never_mutates_post():
    assert mutate_url_id_for_negative_control("https://app.example.test/api/v1/users/42") == "https://app.example.test/api/v1/users/999999991"
    assert mutate_url_id_for_negative_control("https://app.example.test/api/1/health") is None

    se = _scope_example()
    seen_urls = []

    def make_oracle():
        def handler(req: httpx.Request) -> httpx.Response:
            seen_urls.append((req.method, str(req.url)))
            if req.headers.get("Authorization") == "Bearer OWNER":
                return httpx.Response(200, json={"id": 42, "email": "owner@example.test"})
            if str(req.url).endswith("/42"):
                return httpx.Response(403, json={"error": "Forbidden: belongs to another user"})
            return httpx.Response(404, json={"error": "User not found"})
        return httpx.MockTransport(handler)

    res = execute_differential_auth_replay(
        scope_engine=se, method="GET", url="https://app.example.test/api/v1/users/42",
        primary_headers={"Authorization": "Bearer OWNER"},
        secondary_headers={"Authorization": "Bearer USERB"},
        include_unauthenticated=False,
        run_negative_control=True,
        transport_factory=make_oracle,
    )
    assert res["overall_verdict"] == "object_existence_oracle"
    assert res["comparisons"][0]["negative_control"]["oracle_confirmed"] is True

    # POST must NEVER fire a negative-control mutation request
    seen_urls.clear()
    res_post = execute_differential_auth_replay(
        scope_engine=se, method="POST", url="https://app.example.test/api/v1/users/42",
        primary_headers={"Authorization": "Bearer OWNER"},
        secondary_headers={"Authorization": "Bearer USERB"},
        include_unauthenticated=False,
        confirm_state_changing=True,
        run_negative_control=True,
        transport_factory=make_oracle,
    )
    assert res_post["overall_verdict"] == "properly_protected"
    assert all("/999999991" not in u for _, u in seen_urls)


def test_r6_reverify_fix_prevents_false_remediation_on_expired_session():
    se = _scope_example()
    spec = {"mode": "diff_replay", "method": "GET", "url": "https://app.example.test/api/v1/users/42", "include_unauthenticated": True}

    # Expired primary token (401) -> MUST be inconclusive, NEVER remediated
    def make_expired():
        return httpx.MockTransport(lambda req: httpx.Response(401, json={"error": "token expired"}))

    out_exp = execute_reverify_fix(
        scope_engine=se,
        verification_spec=spec,
        primary_headers={"Authorization": "Bearer EXPIRED"},
        transport_factory=make_expired,
    )
    assert out_exp["reverify_verdict"] == "inconclusive_session_or_target_error"
    assert out_exp["suggested_finding_status"] == "Retest Required"

    # Healthy primary (200) + unauth properly rejected (403) -> remediated (Fixed)
    def make_fixed():
        def handler(req: httpx.Request) -> httpx.Response:
            if req.headers.get("Authorization") == "Bearer VALID":
                return httpx.Response(200, json={"id": 42, "email": "a@example.test"})
            return httpx.Response(403, json={"error": "forbidden"})
        return httpx.MockTransport(handler)

    out_fix = execute_reverify_fix(
        scope_engine=se,
        verification_spec=spec,
        primary_headers={"Authorization": "Bearer VALID"},
        transport_factory=make_fixed,
    )
    assert out_fix["reverify_verdict"] == "remediated"
    assert out_fix["suggested_finding_status"] == "Fixed"


def test_r6_context_aware_remediation_tailors_to_stack():
    rem = generate_context_aware_remediation(
        cwe="CWE-639",
        title="IDOR on /api/v1/orders",
        verdict="likely_idor_bola",
        technologies=["Spring Boot", "Nginx"],
        endpoint="https://api.example.test/api/v1/orders/42",
    )
    assert "@PreAuthorize" in rem
    assert "Nginx:" in rem
    assert "ownership predicate" in rem


# ==================== E2E API TESTS (R3 VAULT, R4 BATCH FAN-OUT, R5 TACTICAL, R6 PROMOTE) ====================
def test_e2e_v107_recon_vault_batch_fanout_tactical_and_promote(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    ensure_v107_schema_upgrades(engine)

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
        r_reg = client.post(
            "/api/v1/auth/register",
            json={"email": "upgrade@poleaxe.test", "full_name": "Op", "password": "UltraStrongUniquePassword!2026"},
        )
        assert r_reg.status_code == 200
        hdrs = {"Origin": "http://testserver"}

        # R3: Recon Provider Vault CRUD
        r_put = client.put(
            "/api/v1/settings/recon-providers",
            headers=hdrs,
            json={"providers": {"shodan": ["SHODAN_TEST_KEY_999"], "virustotal": ["VT_KEY_123"]}},
        )
        assert r_put.status_code == 200
        assert r_put.json()["providers"] == ["shodan", "virustotal"]

        r_get = client.get("/api/v1/settings/recon-providers")
        assert r_get.status_code == 200
        assert r_get.json()["key_counts"] == {"shodan": 1, "virustotal": 1}
        assert "SHODAN_TEST_KEY_999" not in r_get.text

        # Create project + scope
        p = client.post(
            "/api/v1/projects",
            headers=hdrs,
            json={"name": "Upgrade Test", "authorization_confirmed": True},
        ).json()
        pid = p["id"]
        client.post(
            f"/api/v1/projects/{pid}/scope",
            headers=hdrs,
            json={"entry_type": "domain", "value": "example.test", "is_inclusion": True},
        )

        # R4: Batch Fan-Out (dalfox requires 1 server approval for batch targets, consumed atomically)
        targets = [
            "https://app.example.test/search?q=1",
            "https://app.example.test/filter?q=2",
        ]
        r_no_appr = client.post(
            f"/api/v1/projects/{pid}/jobs/batch",
            headers=hdrs,
            json={"tool_key": "dalfox", "targets": targets, "preset": "safe-reflected"},
        )
        assert r_no_appr.status_code == 403

        appr_id = client.post(
            f"/api/v1/projects/{pid}/approvals",
            headers=hdrs,
            json={"tool_key": "dalfox", "targets": targets, "justification": "Authorized XSS batch validation"},
        ).json()["approval_id"]

        r_batch = client.post(
            f"/api/v1/projects/{pid}/jobs/batch",
            headers=hdrs,
            json={"tool_key": "dalfox", "targets": targets, "preset": "safe-reflected", "approval_id": appr_id},
        )
        assert r_batch.status_code == 200
        bdata = r_batch.json()
        assert bdata["count"] == 2
        assert all("_batch_host" not in j["config"] for j in bdata["jobs"])

        # Replay of same approval_id MUST fail
        r_replay = client.post(
            f"/api/v1/projects/{pid}/jobs/batch",
            headers=hdrs,
            json={"tool_key": "dalfox", "targets": targets, "preset": "safe-reflected", "approval_id": appr_id},
        )
        assert r_replay.status_code in (403, 409)

        # R5: Tactical plan endpoint
        r_tac = client.get(f"/api/v1/projects/{pid}/hunt/tactical-plan")
        assert r_tac.status_code == 200
        assert r_tac.json()["methodology"] == "orthogonal_3_axis_anti_speculation"

        # R6: Promote to finding (auto-remediation + anti-duplicate 409)
        r_prom = client.post(
            f"/api/v1/projects/{pid}/findings/promote",
            headers=hdrs,
            json={
                "title": "IDOR on User Profile",
                "severity": "high",
                "confidence": "high",
                "affected_asset": "app.example.test",
                "endpoint": "https://app.example.test/api/v1/users/42",
                "cwe": "CWE-639",
                "verdict": "likely_idor_bola",
                "verification_spec": {"mode": "diff_replay", "method": "GET", "url": "https://app.example.test/api/v1/users/42"},
            },
        )
        assert r_prom.status_code == 200
        fdata = r_prom.json()
        assert "ownership predicate" in fdata["remediation"]
        assert fdata["verification_spec"]["mode"] == "diff_replay"

        r_dup = client.post(
            f"/api/v1/projects/{pid}/findings/promote",
            headers=hdrs,
            json={
                "title": "IDOR on User Profile",
                "severity": "high",
                "affected_asset": "app.example.test",
                "endpoint": "https://app.example.test/api/v1/users/42",
            },
        )
        assert r_dup.status_code == 409
    finally:
        app.dependency_overrides.clear()


# ==================== EXTRA R7 HARDENING TESTS (TOTAL SUITE >= 135) ====================
def test_r7_extra_url_dedup_uuid_hash_and_opaque_tokens():
    u1 = normalize_url_structure("https://api.example.test/v2/docs/550e8400-e29b-41d4-a716-446655440000")
    assert u1["normalized_path"] == "/v2/docs/{uuid}" and u1["has_id_segment"] is True
    u2 = normalize_url_structure("https://cdn.example.test/assets/a1b2c3d4e5f60718293a4b5c6d7e8f90")
    assert u2["normalized_path"] == "/assets/{hash}" and u2["has_id_segment"] is False
    u3 = normalize_url_structure("https://app.example.test/reset/AbCdEfGhIjKlMnOpQrSt123456")
    assert u3["normalized_path"] == "/reset/{token}"


def test_r7_extra_egress_passive_intel_payload_builder_excludes_targets():
    scopes = [SimpleNamespace(value="example.test", entry_type="domain", is_inclusion=True)]
    payload = build_egress_session_payload(
        job_id="j-sub",
        project_id="p1",
        scopes=scopes,
        targets=["example.test"],
        allow_private_lab=True,
        allowed_lab_cidrs="10.0.0.0/8",
        mode="passive_intel",
    )
    assert payload["mode"] == "passive_intel"
    assert payload["project_lab_cidrs"] == []
    assert payload["allowed_ports"] == [80, 443]
    assert any(r"example\.test" in pat for pat in payload["exclude_host_patterns"])


def test_r7_extra_egress_l4_telemetry_counters():
    reg = EgressSessionRegistry()
    reg.register("j-l4", ProjectEgressPolicy(project_id="p1", scope_snapshot_id="s1", include_host_patterns=(r"app\.example\.test",)))
    reg.record_event("j-l4", "connect")
    reg.record_event("j-l4", "connect")
    reg.record_event("j-l4", "upstream_reset")
    reg.record_event("j-l4", "upstream_timeout")
    tel = reg.get_telemetry("j-l4")
    assert tel == {
        "connect_count": 2,
        "blocked_count": 0,
        "rate_limited_count": 0,
        "upstream_reset_count": 1,
        "upstream_timeout_count": 1,
    }


def test_r7_extra_tactical_chain_predicates_2_and_3():
    assets = [
        SimpleNamespace(
            canonical_value="https://api.gamma.test/swagger/index.html",
            asset_type="url",
            scope_status="in_scope",
            meta={"status_code": 200, "title": "Swagger UI", "exposed_docs_hint": True},
        ),
        SimpleNamespace(
            canonical_value="https://api.gamma.test/api/v1/orders/55",
            asset_type="endpoint",
            scope_status="in_scope",
            meta={"method": "GET", "has_id_segment": True, "collapsed_count": 4, "structural_pattern": "https://api.gamma.test/api/v1/orders/{id}"},
        ),
        SimpleNamespace(
            canonical_value="https://go.gamma.test/jump?next=https://partner.org",
            asset_type="endpoint",
            scope_status="in_scope",
            meta={"method": "GET"},
        ),
        SimpleNamespace(
            canonical_value="https://sso.gamma.test/oauth/authorize?redirect_uri=https://app.gamma.test/cb",
            asset_type="endpoint",
            scope_status="in_scope",
            meta={"method": "GET"},
        ),
    ]
    plan = build_tactical_plan(project_id="p-p23", assets=assets, findings=[])
    preds = {c["predicate_matched"] for c in plan["lanes"]["verified_chain_candidates"]}
    assert "matching_id_type_numeric_id_same_etld1" in preds
    assert "same_etld1_redirect_to_oauth_callback" in preds


def test_r7_extra_tactical_respects_scope_engine_exclusion():
    se = ScopeEngine(
        rules=[
            ScopeRule(rule_type="domain", value="example.test", is_inclusion=True),
            ScopeRule(rule_type="domain", value="excluded.example.test", is_inclusion=False),
        ],
        resolve_dns=False,
    )
    assets = [
        SimpleNamespace(
            canonical_value="https://excluded.example.test/swagger",
            asset_type="url",
            scope_status="in_scope",
            meta={"status_code": 200, "exposed_docs_hint": True},
        ),
    ]
    plan = build_tactical_plan(project_id="p-exc", assets=assets, findings=[], scope_engine=se)
    assert plan["counts"]["verified_low_medium_wins"] == 0


def test_r7_extra_http_probe_reverify_fixed_still_vuln_and_429_inconclusive():
    se = _scope_example()
    spec = {
        "mode": "http_probe",
        "method": "GET",
        "url": "https://app.example.test/swagger.json",
        "vulnerable_status_codes": [200],
        "vulnerable_body_substring": "openapi",
        "safe_status_codes": [403, 404],
    }

    r_vuln = execute_reverify_fix(
        scope_engine=se, verification_spec=spec,
        transport_factory=lambda: httpx.MockTransport(lambda req: httpx.Response(200, text='{"openapi":"3.0.1"}')),
    )
    assert r_vuln["reverify_verdict"] == "still_vulnerable"

    r_fixed = execute_reverify_fix(
        scope_engine=se, verification_spec=spec,
        transport_factory=lambda: httpx.MockTransport(lambda req: httpx.Response(404, text="not found")),
    )
    assert r_fixed["reverify_verdict"] == "remediated" and r_fixed["suggested_finding_status"] == "Fixed"

    r_waf = execute_reverify_fix(
        scope_engine=se, verification_spec=spec,
        transport_factory=lambda: httpx.MockTransport(lambda req: httpx.Response(429, text="rate limited")),
    )
    assert r_waf["reverify_verdict"] == "inconclusive_session_or_target_error"


def test_r7_extra_negative_control_mutates_uuid_objectid_and_query_id():
    assert "00000000-0000-4000-8000-000000000000" in (
        mutate_url_id_for_negative_control("https://api.example.test/users/550e8400-e29b-41d4-a716-446655440000") or ""
    )
    assert "000000000000000000000000" in (
        mutate_url_id_for_negative_control("https://api.example.test/orders/65f1a2b3c4d5e6f7a8b9c0d1") or ""
    )
    assert "user_id=999999991" in (
        mutate_url_id_for_negative_control("https://api.example.test/profile?user_id=77&view=full") or ""
    )


def test_r7_extra_remediation_variants_for_modern_stacks():
    rem1 = generate_context_aware_remediation(cwe="CWE-601", title="Open Redirect", technologies=["Next.js", "Django"])
    assert "allowlist" in rem1.lower() and "Next.js:" in rem1 and "Django/DRF:" in rem1
    rem2 = generate_context_aware_remediation(cwe="CWE-284", title="Exposed GraphQL", technologies=["GraphQL", "AWS"], endpoint="https://api.example.test/graphql")
    assert "GraphQL:" in rem2 and "AWS/S3:" in rem2


def test_r7_extra_schema_upgrade_adds_recon_providers_and_verification_spec():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE users (id VARCHAR(36) PRIMARY KEY, email VARCHAR(255), totp_secret VARCHAR(64))"))
        conn.execute(text("CREATE TABLE audit_events (id VARCHAR(36) PRIMARY KEY, timestamp DATETIME)"))
        conn.execute(text("CREATE TABLE findings (id VARCHAR(36) PRIMARY KEY, title VARCHAR(300))"))
    ensure_v107_schema_upgrades(engine)
    ensure_v107_schema_upgrades(engine)
    with engine.begin() as conn:
        cols = [r[1] for r in conn.execute(text("PRAGMA table_info(findings)")).fetchall()]
        assert "verification_spec_json" in cols
        tbls = [r[0] for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'")).fetchall()]
        assert "recon_provider_configs" in tbls


def test_r7_extra_recon_provider_validation_rejects_bad_names_and_crlf():
    with pytest.raises(ValueError):
        encrypt_recon_providers("u1", {"../bad": ["KEY"]}, "seed")
    with pytest.raises(ValueError):
        encrypt_recon_providers("u1", {"shodan": ["KEY\nINJECTED"]}, "seed")


def test_r7_extra_batch_fanout_rejects_over_cap_and_unsupported_tools(monkeypatch):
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
    monkeypatch.setattr(auth_rate_limiter, "check", lambda *a, **kw: (True, 0))
    client = TestClient(app)
    try:
        r_reg = client.post("/api/v1/auth/register", json={"email": "cap@poleaxe.test", "full_name": "Op", "password": "UltraStrongUniquePassword!2026"})
        hdrs = {"Origin": "http://testserver"}
        pid = client.post("/api/v1/projects", headers=hdrs, json={"name": "Cap", "authorization_confirmed": True}).json()["id"]
        client.post(f"/api/v1/projects/{pid}/scope", headers=hdrs, json={"entry_type": "domain", "value": "example.test", "is_inclusion": True})

        r_unsup = client.post(f"/api/v1/projects/{pid}/jobs/batch", headers=hdrs, json={"tool_key": "httpx", "targets": ["https://a.example.test"]})
        assert r_unsup.status_code == 400

        too_many = [f"https://app.example.test/p{i}?q=1" for i in range(12)]
        r_over = client.post(f"/api/v1/projects/{pid}/jobs/batch", headers=hdrs, json={"tool_key": "dalfox", "targets": too_many})
        assert r_over.status_code == 400
    finally:
        app.dependency_overrides.clear()


def test_r7_extra_api_reverify_fix_e2e_transitions_status_with_evidence(monkeypatch):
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
    monkeypatch.setattr(
        "app.api.v1.routes.execute_reverify_fix",
        lambda **kw: {
            "reverify_verdict": "remediated",
            "suggested_finding_status": "Fixed",
            "reason": "Fix verified cleanly",
            "details": {"status_code": 404},
        },
    )
    monkeypatch.setattr(auth_rate_limiter, "check", lambda *a, **kw: (True, 0))
    client = TestClient(app)
    try:
        r_reg = client.post("/api/v1/auth/register", json={"email": "rev@poleaxe.test", "full_name": "Op", "password": "UltraStrongUniquePassword!2026"})
        hdrs = {"Origin": "http://testserver"}
        pid = client.post("/api/v1/projects", headers=hdrs, json={"name": "Rev", "authorization_confirmed": True}).json()["id"]
        client.post(f"/api/v1/projects/{pid}/scope", headers=hdrs, json={"entry_type": "domain", "value": "example.test", "is_inclusion": True})
        fid = client.post(
            f"/api/v1/projects/{pid}/findings/promote",
            headers=hdrs,
            json={
                "title": "Exposed Swagger Schema",
                "severity": "low",
                "affected_asset": "app.example.test",
                "endpoint": "https://app.example.test/swagger.json",
                "verification_spec": {"mode": "http_probe", "method": "GET", "url": "https://app.example.test/swagger.json"},
            },
        ).json()["id"]

        r_rev = client.post(f"/api/v1/findings/{fid}/reverify", headers=hdrs, json={"save_evidence": True})
        assert r_rev.status_code == 200
        body = r_rev.json()
        assert body["reverify_verdict"] == "remediated"
        assert body["finding"]["status"] == "Fixed"
        assert body["saved_evidence"]["sha256"]
    finally:
        app.dependency_overrides.clear()
