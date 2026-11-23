from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from apps.api.app.rc.assurance import (
    TamperEvidentAuditChain,
    create_and_verify_backup_restore,
    generate_sbom,
)


def test_sbom_contains_core_modules_and_verified_plugin_hashes():
    sbom = generate_sbom(Path("."), release_version="1.0.3-rc1")
    assert sbom["bomFormat"] == "CycloneDX"
    names = {c["name"] for c in sbom["components"]}

    for expected in (
        "poleaxe-egress-policy",
        "poleaxe-job-identity",
        "poleaxe-policy-engine",
        "poleaxe-auth-vault",
        "poleaxe-scope-importer",
        "poleaxe-universal-databus",
        "poleaxe-dag-engine",
        "poleaxe-worker-pull-loop",
        "poleaxe-plugin-httpx",
        "poleaxe-plugin-naabu",
        "poleaxe-plugin-gau",
        "poleaxe-plugin-dalfox",
    ):
        assert expected in names

    for comp in sbom["components"]:
        assert len(comp["hashes"]) == 1
        assert len(comp["hashes"][0]["content"]) == 64


def test_backup_and_restore_preserves_all_files_and_hashes(tmp_path: Path):
    src = tmp_path / "state_src"
    (src / "sub").mkdir(parents=True)
    (src / "scope.json").write_text('{"snapshot_id":"snap-rc1","targets":["app.example.test"]}\n')
    (src / "sub" / "evidence.txt").write_text("sha256-verified-evidence-payload\n")

    archive = tmp_path / "backups" / "poleaxe_rc1.tar.gz"
    restored = tmp_path / "restore_out"
    report = create_and_verify_backup_restore(src, archive, restored)

    assert report.integrity_verified is True
    assert report.restored_files_count == 2
    assert len(report.archive_sha256) == 64


def test_audit_chain_verifies_valid_and_detects_tampering():
    chain = TamperEvidentAuditChain()
    chain.append("operator-1", "scope.import", "proj-1", {"rows": 12})
    chain.append("operator-1", "policy.approve", "dalfox", {"capability": "xss_targeted_validation"})
    chain.append("system", "job.complete", "job-101", {"status": "succeeded"})

    ok, msg = chain.verify_chain()
    assert ok is True, msg

    # Simulasi manipulasi isi entri ke-2 setelah tercatat
    chain.entries[1] = replace(chain.entries[1], details={"capability": "tampered"})
    ok_after, reason = chain.verify_chain()
    assert ok_after is False
    assert "Tampered" in reason
