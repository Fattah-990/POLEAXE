from __future__ import annotations

import os
import re
import stat
from pathlib import Path

import pytest

from apps.api.app.plugins.registry import (
    PluginRegistry,
    PluginStageStatus,
)
from apps.api.app.policy.engine import (
    EngagementMode,
    PlatformGuardrails,
    PolicyEngine,
    ProjectSecurityPolicy,
)
from apps.api.app.scope.importer import ScopeImporter
from apps.api.app.vault.auth_vault import AuthVault, LocalMasterKeyProvider


def test_plugin_v2_discovery_verification_approval_and_tamper_detection(tmp_path: Path):
    reg = PluginRegistry(adapters_root=Path("packages/tool_adapters"), allowed_tool_keys={"dummy_probe"})
    found = reg.discover_all()
    assert any(p.tool_key == "dummy_probe" for p in found)

    verified = reg.verify_plugin("dummy_probe")
    assert verified.status == PluginStageStatus.VERIFIED, verified.rejection_reason
    assert verified.fixture_count >= 1

    approved = reg.approve_plugin("dummy_probe")
    assert approved.status == PluginStageStatus.APPROVED

    routed = reg.resolve_capability("http_probe")
    assert len(routed) == 1 and routed[0][0].tool_key == "dummy_probe"

    tamper_root = tmp_path / "adapters" / "recon" / "dummy_probe"
    tamper_root.mkdir(parents=True)
    for item in Path("packages/tool_adapters/recon/dummy_probe").rglob("*"):
        rel = item.relative_to("packages/tool_adapters/recon/dummy_probe")
        dest = tamper_root / rel
        if item.is_dir():
            dest.mkdir(parents=True, exist_ok=True)
        else:
            dest.write_bytes(item.read_bytes())

    (tamper_root / "parser.py").write_text("# tampered!\n")
    reg_tamper = PluginRegistry(adapters_root=tmp_path / "adapters")
    reg_tamper.discover_all()
    bad = reg_tamper.verify_plugin("dummy_probe")
    assert bad.status == PluginStageStatus.REJECTED
    assert "SHA-256 mismatch" in (bad.rejection_reason or "")


def test_policy_engine_guardrails_invariants_and_tiered_approval():
    reg = PluginRegistry(adapters_root=Path("packages/tool_adapters"))
    reg.discover_all()
    reg.verify_plugin("dummy_probe")
    plugin = reg.approve_plugin("dummy_probe")

    cap_probe = next(c for c in plugin.capabilities if c.name == "http_probe")
    cap_fuzz = next(c for c in plugin.capabilities if c.name == "active_fuzz")
    cap_exploit = next(c for c in plugin.capabilities if c.name == "controlled_exploit_check")

    engine = PolicyEngine()

    illegal_policy = ProjectSecurityPolicy(
        project_id="p-lab",
        mode=EngagementMode.FULL_LAB_REDTEAM,
        explicit_lab_authorization=True,
        mfa_verified=True,
        guardrails=PlatformGuardrails(enforce_egress_gateway=False),
    )
    d_illegal = engine.evaluate_capability(illegal_policy, plugin, cap_probe)
    assert d_illegal.verdict == "denied"
    assert "guardrails" in d_illegal.reason

    safe_policy = ProjectSecurityPolicy(project_id="p-safe", mode=EngagementMode.COMPLIANCE_SAFE)
    assert engine.evaluate_capability(safe_policy, plugin, cap_probe).verdict == "allowed"
    assert engine.evaluate_capability(safe_policy, plugin, cap_fuzz).verdict == "denied"
    assert engine.evaluate_capability(safe_policy, plugin, cap_exploit).verdict == "denied"

    bb_policy = ProjectSecurityPolicy(
        project_id="p-bb",
        mode=EngagementMode.BUG_BOUNTY_PENTEST,
        approved_active_capabilities=("active_fuzz",),
    )
    preview = engine.preview_plan(bb_policy, [(plugin, cap_probe), (plugin, cap_fuzz), (plugin, cap_exploit)])
    assert [p.verdict for p in preview] == ["allowed", "allowed", "requires_approval"]


def test_auth_vault_envelope_encryption_rotation_0600_tmpfs_and_redaction(tmp_path: Path):
    kek = LocalMasterKeyProvider(master_key_bytes=os.urandom(32), kek_id="kek-test-1")
    vault = AuthVault(kek_provider=kek)

    rec = vault.store_secret_bundle(
        project_id="proj-sec",
        name="Staging Bearer",
        secret_headers={"Authorization": "Bearer super_secret_token_9911", "X-Api-Key": "key_abc123xyz"},
        ttl_seconds=600,
    )

    with pytest.raises(PermissionError, match="lintas-proyek"):
        vault.decrypt_for_job("proj-other", rec.profile_id)

    old_wrapped = rec.wrapped_dek_b64
    assert vault.rotate_project_dek("proj-sec") == 1
    assert rec.wrapped_dek_b64 != old_wrapped
    decrypted = vault.decrypt_for_job("proj-sec", rec.profile_id)
    assert decrypted["Authorization"] == "Bearer super_secret_token_9911"

    hfile = vault.materialize_tmpfs_header_file("proj-sec", rec.profile_id, tmp_path / "tmpfs_job")
    mode = stat.S_IMODE(hfile.stat().st_mode)
    assert mode == 0o600
    assert "super_secret_token_9911" in hfile.read_text()
    hfile.unlink()

    preview = vault.masked_preview("proj-sec", rec.profile_id)
    assert "super_secret_token_9911" not in preview["Authorization"]
    assert "[REDACTED]" in preview["Authorization"]

    raw_log = "GET /api/me HTTP/1.1 | Authorization: Bearer super_secret_token_9911 | Key=key_abc123xyz"
    clean_log = vault.redact_text(raw_log)
    assert "super_secret_token_9911" not in clean_log
    assert "key_abc123xyz" not in clean_log
    assert clean_log.count("[REDACTED]") == 2


def test_scope_importer_handles_all_6_real_program_edge_cases_and_diff():
    importer = ScopeImporter()

    csv_fixture = (
        "identifier,asset_type,eligible_for_bounty,eligible_for_submission,instruction,max_severity\n"
        "\"*.\",WILDCARD,false,true,\"All Autodesk Assets\",critical\n"
        "github.com,URL,false,true,\"Specifically looking for credentials to Equifax systems within Github\",critical\n"
        "*equifax.com,OTHER,false,true,\"\",critical\n"
        "\"*.paynet.us,*.paynet.ca,*.paynet.com\",OTHER,false,true,\"\",critical\n"
        "\"*.got2b.{com,jp}\",WILDCARD,false,true,\"\",critical\n"
        "\"*.ceresit.*\",WILDCARD,false,true,\"\",critical\n"
        "henkelprod.service-now.com,URL,false,true,\"\",critical\n"
        "hg.weblate.org,URL,false,false,\"Out of scope\",critical\n"
        "community.arc.io,URL,false,false,\"\",none\n"
        "*.arc.io,WILDCARD,true,true,\"Eligible for Tier B bounty payouts. Only for Circle-owned assets.\",critical\n"
        "com.schlage.overtur,APPLE_STORE_APP_ID,false,true,\"Overtur Mobile - IOS\",critical\n"
    )
    json_fixture = """
    {
      "target": {
        "scope": {
          "include": [
            {"host": "^.*\\\\.$"},
            {"host": "^github\\\\.com$"},
            {"host": "^.*\\\\.nymbrands\\\\.com,uk,co\\\\.uk$"}
          ],
          "exclude": [
            {"host": "^hg\\\\.weblate\\\\.org$"}
          ]
        }
      }
    }
    """

    snap1 = importer.import_hackerone("unified-6-programs", csv_fixture, json_fixture)
    by_id = {i.identifier: i for i in snap1.items}

    assert by_id["*."].category == "manual_seed_required"
    assert "^.*\\.$" not in snap1.include_host_regexes

    assert by_id["github.com"].category == "third_party_restricted"
    assert "^github\\.com$" not in snap1.include_host_regexes

    assert any(re.fullmatch(rx, "api.equifax.com") for rx in snap1.include_host_regexes)
    assert any(re.fullmatch(rx, "portal.paynet.ca") for rx in snap1.include_host_regexes)

    assert any(re.fullmatch(rx, "www.got2b.jp") for rx in snap1.include_host_regexes)
    assert any(re.fullmatch(rx, "www.ceresit.de") for rx in snap1.include_host_regexes)
    assert any(re.fullmatch(rx, "www.nymbrands.co.uk") for rx in snap1.include_host_regexes)
    assert by_id["henkelprod.service-now.com"].category == "third_party_hosted"

    assert by_id["hg.weblate.org"].category == "hard_exclude"
    assert by_id["community.arc.io"].category == "hard_exclude"
    assert by_id["com.schlage.overtur"].category == "non_web_asset"
    assert by_id["*.arc.io"].eligible_for_bounty is True
    assert "partial_scope_instruction_review_required" in by_id["*.arc.io"].warnings

    csv_v2 = csv_fixture + "new-api.arc.io,URL,true,true,\"New scope\",critical\n"
    snap2 = importer.import_hackerone("unified-6-programs", csv_v2, json_fixture)
    diff = importer.diff_snapshots(snap1, snap2)
    assert diff.added == ("new-api.arc.io",)
    assert diff.removed == ()
