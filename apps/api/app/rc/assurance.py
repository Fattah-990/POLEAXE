from __future__ import annotations

import hashlib
import json
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class AuditEntry:
    index: int
    timestamp: float
    actor: str
    action: str
    resource: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


class TamperEvidentAuditChain:
    """Rantai log audit ber-hash kriptografis (prev_hash -> entry_hash) untuk verifikasi RC."""

    GENESIS_HASH = "0" * 64

    def __init__(self) -> None:
        self.entries: list[AuditEntry] = []

    @staticmethod
    def _compute_hash(
        index: int,
        timestamp: float,
        actor: str,
        action: str,
        resource: str,
        details: dict[str, Any],
        prev_hash: str,
    ) -> str:
        canonical = json.dumps(
            {
                "index": index,
                "timestamp": timestamp,
                "actor": actor,
                "action": action,
                "resource": resource,
                "details": details,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def append(self, actor: str, action: str, resource: str, details: dict[str, Any] | None = None) -> AuditEntry:
        idx = len(self.entries) + 1
        prev_hash = self.entries[-1].entry_hash if self.entries else self.GENESIS_HASH
        ts = time.time()
        det = details or {}
        ehash = self._compute_hash(idx, ts, actor, action, resource, det, prev_hash)
        entry = AuditEntry(
            index=idx,
            timestamp=ts,
            actor=actor,
            action=action,
            resource=resource,
            details=det,
            prev_hash=prev_hash,
            entry_hash=ehash,
        )
        self.entries.append(entry)
        return entry

    def verify_chain(self) -> tuple[bool, str]:
        expected_prev = self.GENESIS_HASH
        for expected_idx, entry in enumerate(self.entries, start=1):
            if entry.index != expected_idx:
                return False, f"Index audit tidak berurutan pada entry #{entry.index}"
            if entry.prev_hash != expected_prev:
                return False, f"Broken prev_hash chain pada entry #{entry.index}"
            recomputed = self._compute_hash(
                entry.index,
                entry.timestamp,
                entry.actor,
                entry.action,
                entry.resource,
                entry.details,
                entry.prev_hash,
            )
            if recomputed != entry.entry_hash:
                return False, f"Tampered payload/hash terdeteksi pada entry #{entry.index}"
            expected_prev = entry.entry_hash
        return True, f"Audit chain valid ({len(self.entries)} entries)"


def generate_sbom(repo_root: Path, release_version: str = "1.0.3-rc1") -> dict[str, Any]:
    """Menghasilkan dokumen SBOM (CycloneDX-like JSON) atas adapter plugin & modul inti."""
    components: list[dict[str, Any]] = []

    adapters_root = repo_root / "packages" / "tool_adapters"
    if adapters_root.exists():
        for manifest_path in sorted(adapters_root.rglob("manifest.yaml")):
            meta: dict[str, str] = {}
            for line in manifest_path.read_text().splitlines():
                if ":" in line:
                    k, _, v = line.partition(":")
                    meta[k.strip()] = v.strip().strip('"').strip("'")
            components.append(
                {
                    "type": "application",
                    "name": f"poleaxe-plugin-{meta.get('tool_key', manifest_path.parent.name)}",
                    "version": meta.get("version", "0.0.0"),
                    "purl": f"pkg:poleaxe/{meta.get('tool_key', manifest_path.parent.name)}@{meta.get('version', '0.0.0')}",
                    "hashes": [{"alg": "SHA-256", "content": meta.get("hash_sha256", "")}],
                    "properties": [
                        {"name": "schema_version", "value": meta.get("schema_version", "")},
                        {"name": "trust_tier", "value": meta.get("trust_tier", "")},
                        {"name": "worker_pool", "value": meta.get("worker_pool", "")},
                    ],
                }
            )

    core_modules = [
        ("apps/egress/policy.py", "poleaxe-egress-policy"),
        ("apps/egress/proxy_server.py", "poleaxe-egress-proxy"),
        ("apps/api/app/internal_callback/identity.py", "poleaxe-job-identity"),
        ("apps/api/app/internal_callback/app.py", "poleaxe-callback-api"),
        ("apps/api/app/policy/engine.py", "poleaxe-policy-engine"),
        ("apps/api/app/vault/auth_vault.py", "poleaxe-auth-vault"),
        ("apps/api/app/scope/importer.py", "poleaxe-scope-importer"),
        ("apps/api/app/databus/bus.py", "poleaxe-universal-databus"),
        ("apps/api/app/dag/engine.py", "poleaxe-dag-engine"),
        ("apps/worker/pull_loop.py", "poleaxe-worker-pull-loop"),
    ]
    for rel_path, comp_name in core_modules:
        fpath = repo_root / rel_path
        if fpath.is_file():
            digest = hashlib.sha256(fpath.read_bytes()).hexdigest()
            components.append(
                {
                    "type": "library",
                    "name": comp_name,
                    "version": release_version,
                    "hashes": [{"alg": "SHA-256", "content": digest}],
                    "properties": [{"name": "source_path", "value": rel_path}],
                }
            )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "name": "poleaxe",
                "version": release_version,
                "type": "application",
            }
        },
        "components": components,
    }


@dataclass
class BackupRestoreReport:
    archive_path: str
    archive_sha256: str
    restored_files_count: int
    integrity_verified: bool


def create_and_verify_backup_restore(source_dir: Path, archive_path: Path, restore_dir: Path) -> BackupRestoreReport:
    """Membuat arsip .tar.gz ber-SHA-256 dan memverifikasi hasil restore penuh."""
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "w:gz") as tar:
        tar.add(source_dir, arcname="snapshot")

    archive_sha = hashlib.sha256(archive_path.read_bytes()).hexdigest()

    restore_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive_path, "r:gz") as tar:
        try:
            tar.extractall(path=restore_dir, filter="data")
        except TypeError:
            tar.extractall(path=restore_dir)

    restored_root = restore_dir / "snapshot"
    source_files = {
        p.relative_to(source_dir): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in source_dir.rglob("*")
        if p.is_file()
    }
    restored_files = {
        p.relative_to(restored_root): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in restored_root.rglob("*")
        if p.is_file()
    }

    verified = source_files == restored_files and len(source_files) > 0
    return BackupRestoreReport(
        archive_path=str(archive_path),
        archive_sha256=archive_sha,
        restored_files_count=len(restored_files),
        integrity_verified=verified,
    )
