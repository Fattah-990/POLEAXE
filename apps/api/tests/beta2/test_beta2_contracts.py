from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from apps.api.app.dag.engine import DAGEngine, PlaybookSecurityError, parse_playbook_dict
from apps.api.app.databus.bus import ConfidenceState, Provenance, UniversalDataBus
from apps.api.app.plugins.registry import PluginRegistry, PluginStageStatus
from apps.api.app.policy.engine import EngagementMode, PolicyEngine, ProjectSecurityPolicy


def _load_module(path: Path, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_four_new_adapters_pass_plugin_v2_and_naabu_uses_connect_mode():
    reg = PluginRegistry(adapters_root=Path("packages/tool_adapters"))
    reg.discover_all()

    for key in ("httpx", "naabu", "gau", "dalfox"):
        rec = reg.verify_plugin(key)
        assert rec.status == PluginStageStatus.VERIFIED, f"{key} gagal verifikasi: {rec.rejection_reason}"
        approved = reg.approve_plugin(key)
        assert approved.status == PluginStageStatus.APPROVED

    # Pastikan naabu membangun perintah dengan -s c (TCP Connect tanpa CAP_NET_RAW)
    naabu_adapter = _load_module(Path("packages/tool_adapters/recon/naabu/adapter.py"), "naabu_adapter")
    cmd = naabu_adapter.build_command("/tmp/hosts.txt")
    assert "-s" in cmd and cmd[cmd.index("-s") + 1] == "c"


def test_universal_data_bus_graph_delta_diff_coverage_and_no_auto_verified():
    bus = UniversalDataBus(project_id="proj-b2")
    before_snap = bus.snapshot_keys()

    parsers = {
        "httpx": _load_module(Path("packages/tool_adapters/recon/httpx/parser.py"), "httpx_parser"),
        "naabu": _load_module(Path("packages/tool_adapters/recon/naabu/parser.py"), "naabu_parser"),
        "gau": _load_module(Path("packages/tool_adapters/discovery/gau/parser.py"), "gau_parser"),
        "dalfox": _load_module(Path("packages/tool_adapters/vuln/dalfox/parser.py"), "dalfox_parser"),
    }
    fixtures = {
        "httpx": Path("packages/tool_adapters/recon/httpx/tests/fixtures/httpx_sample.jsonl"),
        "naabu": Path("packages/tool_adapters/recon/naabu/tests/fixtures/naabu_sample.jsonl"),
        "gau": Path("packages/tool_adapters/discovery/gau/tests/fixtures/gau_sample.jsonl"),
        "dalfox": Path("packages/tool_adapters/vuln/dalfox/tests/fixtures/dalfox_sample.jsonl"),
    }

    for idx, tool_key in enumerate(("httpx", "naabu", "gau", "dalfox"), start=1):
        prov = Provenance(
            job_id=f"job-{idx}",
            project_id="proj-b2",
            scope_snapshot_id="snap-1",
            tool_key=tool_key,
            plugin_version="1.0.0",
        )
        for line in fixtures[tool_key].read_text().splitlines():
            rec = parsers[tool_key].parse_line(line)
            if rec:
                bus.ingest_canonical_record(rec, prov)

    # 1. Asset ter-deduplikasi jadi 1, tapi seluruh 4 Observation mentah tetap tersimpan
    assert len(bus.assets) == 1
    assert len(bus.observations) == 4
    assert len(bus.evidence) == 4
    assert "param:endpoint:app.example.test:443:GET:/api/v1/profile:query:tab" in bus.parameters

    # 2. Finding dari dalfox TIDAK BOLEH otomatis berstatus VERIFIED (ADR-007)
    assert len(bus.findings) == 1
    f_key, finding = next(iter(bus.findings.items()))
    assert finding.confidence_state == ConfidenceState.OBSERVED

    # Promosi ke VERIFIED hanya setelah human review
    bus.promote_finding_verified(f_key, reviewer_id="operator-1")
    assert bus.findings[f_key].confidence_state == ConfidenceState.VERIFIED

    # 3. Attack Surface Graph, Delta Diff, & Coverage Matrix
    graph = bus.build_attack_surface_graph()
    assert len(graph["nodes"]) >= 5
    assert len(graph["edges"]) >= 4

    after_snap = bus.snapshot_keys()
    delta = bus.compute_delta_diff(before_snap, after_snap)
    assert delta["assets"]["new"] == ["asset:app.example.test"]
    assert len(delta["findings"]["new"]) == 1

    cov = bus.coverage_matrix()
    assert cov["app.example.test"] == {"httpx": True, "naabu": True, "gau": True, "dalfox": True}


def test_dag_playbook_rejects_shell_isolates_failures_and_resumes_after_approval():
    # 1. Tolak arbitrary shell script di playbook
    with pytest.raises(PlaybookSecurityError, match="arbitrary shell"):
        parse_playbook_dict(
            {"steps": [{"id": "bad", "capability": "http_probe", "shell": "curl http://evil"}]}
        )

    reg = PluginRegistry(adapters_root=Path("packages/tool_adapters"))
    reg.discover_all()
    for key in ("httpx", "naabu", "gau", "dalfox"):
        reg.verify_plugin(key)
        reg.approve_plugin(key)

    dag = DAGEngine(registry=reg, policy_engine=PolicyEngine())
    steps = parse_playbook_dict(
        {
            "steps": [
                {"id": "s_probe", "capability": "http_probe"},
                {"id": "s_ports", "capability": "port_scan_connect"},
                {"id": "s_gau", "capability": "historical_url_mining", "depends_on": ["s_probe"]},
                {"id": "s_xss", "capability": "xss_targeted_validation", "depends_on": ["s_gau"]},
            ]
        }
    )

    executed: list[str] = []

    def mock_runner(step, tool_key: str):
        executed.append(step.step_id)
        if step.step_id == "s_ports":
            raise RuntimeError("Simulated timeout pada cabang port scan")
        return {"tool": tool_key, "ok": True}

    # Run 1: s_ports gagal (terisolasi), s_probe & s_gau jalan, s_xss berhenti di awaiting_approval
    policy_initial = ProjectSecurityPolicy(project_id="p-dag", mode=EngagementMode.BUG_BOUNTY_PENTEST)
    state1 = dag.run(steps, policy_initial, mock_runner)

    assert state1["s_probe"].status == "completed"
    assert state1["s_ports"].status == "failed"
    assert state1["s_gau"].status == "completed"
    assert state1["s_xss"].status == "awaiting_approval"

    # Run 2 (Resume setelah human approval diberikan untuk xss_targeted_validation):
    # s_probe & s_gau tidak diulang; s_xss langsung dieksekusi
    executed.clear()
    policy_approved = ProjectSecurityPolicy(
        project_id="p-dag",
        mode=EngagementMode.BUG_BOUNTY_PENTEST,
        approved_run_capabilities=("xss_targeted_validation",),
    )
    state2 = dag.run(steps, policy_approved, mock_runner, checkpoint=state1)
    assert executed == ["s_xss"]
    assert state2["s_xss"].status == "completed"
