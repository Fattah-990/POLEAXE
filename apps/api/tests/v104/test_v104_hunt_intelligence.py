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
