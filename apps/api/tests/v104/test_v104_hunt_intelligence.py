from __future__ import annotations

import importlib.util
from pathlib import Path

from apps.api.app.databus.bus import Provenance, UniversalDataBus
from apps.api.app.hunt.engine import HuntModeEngine
from apps.api.app.intelligence.correlator import IntelligenceCorrelator
from apps.api.app.plugins.registry import PluginRegistry
from apps.api.app.policy.engine import EngagementMode, PolicyEngine, ProjectSecurityPolicy


def _load_module(path: Path, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_hunt_mode_correlation_and_extended_coverage_matrix():
    reg = PluginRegistry(adapters_root=Path("packages/tool_adapters"))
    reg.discover_all()
    for key in ("httpx", "naabu", "gau", "dalfox"):
        reg.verify_plugin(key)
        reg.approve_plugin(key)

    bus = UniversalDataBus(project_id="proj-v104")
    before = bus.snapshot_keys()

    parsers = {
        "httpx": _load_module(Path("packages/tool_adapters/recon/httpx/parser.py"), "httpx_p_104"),
        "naabu": _load_module(Path("packages/tool_adapters/recon/naabu/parser.py"), "naabu_p_104"),
        "gau": _load_module(Path("packages/tool_adapters/discovery/gau/parser.py"), "gau_p_104"),
        "dalfox": _load_module(Path("packages/tool_adapters/vuln/dalfox/parser.py"), "dalfox_p_104"),
    }
    fixtures = {
        "httpx": Path("packages/tool_adapters/recon/httpx/tests/fixtures/httpx_sample.jsonl"),
        "naabu": Path("packages/tool_adapters/recon/naabu/tests/fixtures/naabu_sample.jsonl"),
        "gau": Path("packages/tool_adapters/discovery/gau/tests/fixtures/gau_sample.jsonl"),
        "dalfox": Path("packages/tool_adapters/vuln/dalfox/tests/fixtures/dalfox_sample.jsonl"),
    }

    for idx, tool_key in enumerate(("httpx", "naabu", "gau", "dalfox"), start=1):
        prov = Provenance(
            job_id=f"job-104-{idx}",
            project_id="proj-v104",
            scope_snapshot_id="snap-104",
            tool_key=tool_key,
            plugin_version="1.0.0",
        )
        for line in fixtures[tool_key].read_text().splitlines():
            rec = parsers[tool_key].parse_line(line)
            if rec:
                bus.ingest_canonical_record(rec, prov)

    bus.record_capability_run("app.example.test", "http_probe")
    bus.record_capability_run("app.example.test", "port_scan_connect")
    bus.record_capability_run("app.example.test", "historical_url_mining")

    after = bus.snapshot_keys()
    delta = bus.compute_delta_diff(before, after)

    hunt = HuntModeEngine(registry=reg, policy_engine=PolicyEngine())
    pol_default = ProjectSecurityPolicy(project_id="proj-v104", mode=EngagementMode.BUG_BOUNTY_PENTEST)
    candidates = hunt.generate_candidates(bus, pol_default, new_assets=delta["assets"]["new"])

    xss_cands = [c for c in candidates if c.capability == "xss_targeted_validation"]
    assert len(xss_cands) == 2
    assert {c.parameter for c in xss_cands} == {"tab", "user_id"}
    assert all(c.policy_verdict == "requires_approval" for c in xss_cands)

    pol_approved = ProjectSecurityPolicy(
        project_id="proj-v104",
        mode=EngagementMode.BUG_BOUNTY_PENTEST,
        approved_run_capabilities=("xss_targeted_validation",),
    )
    candidates_approved = hunt.generate_candidates(bus, pol_approved, new_assets=delta["assets"]["new"])
    xss_approved = [c for c in candidates_approved if c.capability == "xss_targeted_validation"]
    assert len(xss_approved) == 2
    assert all(c.policy_verdict == "allowed" for c in xss_approved)

    corr = IntelligenceCorrelator()
    clusters_before = corr.correlate(bus)
    assert len(clusters_before) == 1
    assert clusters_before[0].risk_score == 80
    assert "multi_tool_corroboration" in clusters_before[0].signals

    f_key = next(iter(bus.findings.keys()))
    bus.promote_finding_verified(f_key, reviewer_id="fattah")
    clusters_after = corr.correlate(bus)
    assert clusters_after[0].risk_score == 100
    assert "human_verified_finding" in clusters_after[0].signals

    ext_cov = bus.extended_coverage_matrix()
    assert ext_cov["app.example.test"]["capability_coverage_ratio"] == 0.75


import re
from apps.api.app.scope.importer import ScopeSnapshot
from packages.scope_engine.engine import ScopeValidationResult


def _ingest_gau_urls(bus: UniversalDataBus, urls: list[str], job_id: str) -> None:
    gau_parser = _load_module(Path("packages/tool_adapters/discovery/gau/parser.py"), "gau_p_104_ext")
    gau_fixture = Path("packages/tool_adapters/discovery/gau/tests/fixtures/gau_sample.jsonl")
    template_line = next(line for line in gau_fixture.read_text().splitlines() if line.strip())
    prov = Provenance(
        job_id=job_id,
        project_id=bus.project_id,
        scope_snapshot_id="snap-104-ext",
        tool_key="gau",
        plugin_version="1.0.0",
    )
    for target_url in urls:
        line = re.sub(r"https?://[^\"\s]+", lambda _: target_url, template_line, count=1)
        rec = gau_parser.parse_line(line)
        assert rec is not None
        bus.ingest_canonical_record(rec, prov)


class _StubPathBlockingScopeEngine:
    """Menguji integrasi kontrak ScopeEngine.validate() secara deterministik tanpa DNS eksternal."""

    def validate(self, target: str) -> ScopeValidationResult:
        if "/blocked-path" in target:
            return ScopeValidationResult(
                allowed=False,
                target=target,
                normalized_host="app.example.test",
                reason="path_excluded_by_policy",
            )
        return ScopeValidationResult(
            allowed=True,
            target=target,
            normalized_host="app.example.test",
            reason="ok",
        )


def test_hunt_mode_enforces_strict_scope_snapshot_and_scope_engine_gate():
    reg = PluginRegistry(adapters_root=Path("packages/tool_adapters"))
    reg.discover_all()
    for key in ("httpx", "naabu", "gau", "dalfox"):
        reg.verify_plugin(key)
        reg.approve_plugin(key)

    bus = UniversalDataBus(project_id="proj-scope-gate")
    _ingest_gau_urls(
        bus,
        [
            "https://app.example.test/api/v1/profile?user_id=10",
            "https://app.example.test/blocked-path/debug?tab=1",
            "https://admin.example.test/admin/panel?token=abc",
            "https://evil.outside.net/api/v1/profile?user_id=99",
        ],
        job_id="job-scope-1",
    )

    snap = ScopeSnapshot(
        snapshot_id="snap-strict-1",
        program_name="Strict Program",
        items=(),
        include_host_regexes=(r"^([a-z0-9-]+\.)*example\.test$",),
        exclude_host_regexes=(r"^admin\.example\.test$",),
        stats={"in_scope": 1, "out_of_scope": 1},
    )

    hunt = HuntModeEngine(registry=reg, policy_engine=PolicyEngine())
    pol = ProjectSecurityPolicy(project_id="proj-scope-gate", mode=EngagementMode.BUG_BOUNTY_PENTEST)

    allowed_only = hunt.generate_candidates(
        bus,
        pol,
        new_assets=["asset:app.example.test", "asset:admin.example.test", "asset:evil.outside.net"],
        scope_snapshot=snap,
        scope_engine=_StubPathBlockingScopeEngine(),
    )
    assert allowed_only
    assert {c.host for c in allowed_only} == {"app.example.test"}
    assert all(c.scope_verdict == "in_scope" for c in allowed_only)
    assert all("/blocked-path" not in c.target_url for c in allowed_only)

    with_blocked = hunt.generate_candidates(
        bus,
        pol,
        new_assets=["asset:app.example.test", "asset:admin.example.test", "asset:evil.outside.net"],
        scope_snapshot=snap,
        scope_engine=_StubPathBlockingScopeEngine(),
        include_blocked=True,
    )
    blocked = [c for c in with_blocked if c.scope_verdict == "out_of_scope"]
    assert {c.host for c in blocked} == {"admin.example.test", "evil.outside.net", "app.example.test"}
    assert all(c.policy_verdict == "denied" for c in blocked)


def test_hunt_mode_and_correlator_cover_low_medium_high_critical_perspectives():
    reg = PluginRegistry(adapters_root=Path("packages/tool_adapters"))
    reg.discover_all()
    for key in ("httpx", "naabu", "gau", "dalfox"):
        reg.verify_plugin(key)
        reg.approve_plugin(key)

    bus = UniversalDataBus(project_id="proj-multi-sev")
    _ingest_gau_urls(
        bus,
        [
            "https://app.example.test/debug/metrics?redirect=https://partner.test",
            "https://app.example.test/api/v1/profile?user_id=42&tab=security",
            "https://app.example.test/admin/oauth?token=sample",
        ],
        job_id="job-sev-1",
    )

    hunt = HuntModeEngine(registry=reg, policy_engine=PolicyEngine())
    pol = ProjectSecurityPolicy(project_id="proj-multi-sev", mode=EngagementMode.BUG_BOUNTY_PENTEST)
    candidates = hunt.generate_candidates(bus, pol, new_assets=["asset:app.example.test"])

    tiers = {c.severity_tier for c in candidates}
    perspectives = {c.perspective for c in candidates}
    assert tiers == {"low", "medium", "high", "critical"}
    assert {"surface_discovery", "misconfiguration", "redirect_ssrf", "access_control", "injection", "privilege_boundary"}.issubset(
        perspectives
    )

    clusters = IntelligenceCorrelator().correlate(bus)
    assert len(clusters) == 1
    assert clusters[0].verified_finding_count == 0
    assert {"surface_discovery", "misconfiguration", "redirect_ssrf", "access_control", "injection", "privilege_boundary"}.issubset(
        set(clusters[0].surface_perspectives)
    )


def test_granular_endpoint_and_risk_class_coverage_matrix():
    bus = UniversalDataBus(project_id="proj-cov-granular")
    _ingest_gau_urls(
        bus,
        [
            "https://app.example.test/api/v1/profile?user_id=7",
            "https://app.example.test/debug/metrics",
        ],
        job_id="job-cov-1",
    )

    profile_ep_key = next(k for k in bus.endpoints if "/api/v1/profile" in k)
    debug_ep_key = next(k for k in bus.endpoints if "/debug/metrics" in k)

    bus.record_endpoint_coverage(profile_ep_key, capability="http_probe")
    bus.record_endpoint_coverage(profile_ep_key, capability="auth_access_audit")

    cov = bus.extended_coverage_matrix()["app.example.test"]
    assert cov["risk_classes"]["recon"] is True
    assert cov["risk_classes"]["auth_access"] is True
    assert cov["risk_classes"]["misconfig_low_med"] is False
    assert cov["risk_classes"]["injection"] is False
    assert cov["risk_class_coverage_ratio"] == 0.5
    assert cov["uncovered_risk_classes"] == ["misconfig_low_med", "injection"]

    assert cov["endpoints"][profile_ep_key]["coverage_ratio"] == 0.5
    assert cov["endpoints"][profile_ep_key]["parameters"] == ["user_id"]
    assert cov["endpoints"][debug_ep_key]["coverage_ratio"] == 0.0
    assert len(cov["endpoints"][debug_ep_key]["uncovered_risk_classes"]) == 4
