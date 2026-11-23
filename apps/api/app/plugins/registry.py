from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

CORE_VERSION = "1.0.3"
SUPPORTED_SCHEMA_VERSIONS = {"2.0"}
REQUIRED_PLUGIN_FILES = (
    "manifest.yaml",
    "capabilities.yaml",
    "schema.json",
    "adapter.py",
    "parser.py",
    "README.md",
)
HASHED_PLUGIN_FILES = (
    "capabilities.yaml",
    "schema.json",
    "adapter.py",
    "parser.py",
)


class RiskClass(str, Enum):
    PASSIVE = "passive"
    LOW_IMPACT_ACTIVE = "low_impact_active"
    ACTIVE = "active"
    CONTROLLED_VALIDATION = "controlled_validation"


class TrustTier(str, Enum):
    OFFICIAL = "official"
    TRUSTED_COMMUNITY = "trusted_community"
    EXPERIMENTAL = "experimental"


class PluginStageStatus(str, Enum):
    DISCOVERED = "discovered"
    VERIFIED = "verified"
    APPROVED = "approved"
    REJECTED = "rejected"


@dataclass(frozen=True)
class CapabilitySpec:
    name: str
    risk_class: RiskClass
    description: str = ""


@dataclass
class PluginRecord:
    tool_key: str
    stage: str
    version: str
    schema_version: str
    min_core_version: str
    worker_pool: str
    trust_tier: TrustTier
    manifest_sha256: str
    computed_sha256: str
    capabilities: list[CapabilitySpec]
    plugin_dir: Path
    status: PluginStageStatus = PluginStageStatus.DISCOVERED
    rejection_reason: str | None = None
    fixture_count: int = 0


def _parse_simple_yaml(raw_text: str) -> dict[str, Any]:
    try:
        import yaml  # type: ignore
        data = yaml.safe_load(raw_text)
        return data if isinstance(data, dict) else {}
    except ImportError:
        pass

    result: dict[str, Any] = {}
    current_list_key: str | None = None
    current_item: dict[str, Any] | None = None

    for raw_line in raw_text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        stripped = line.strip()

        if indent == 0 and ":" in stripped:
            current_item = None
            k, _, v = stripped.partition(":")
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if v == "":
                result[k] = []
                current_list_key = k
            else:
                result[k] = v
                current_list_key = None
        elif stripped.startswith("- ") and current_list_key is not None:
            entry = stripped[2:].strip()
            if ":" in entry:
                ek, _, ev = entry.partition(":")
                current_item = {ek.strip(): ev.strip().strip('"').strip("'")}
                result[current_list_key].append(current_item)
            else:
                current_item = None
                result[current_list_key].append(entry.strip('"').strip("'"))
        elif indent >= 4 and ":" in stripped and current_item is not None:
            ek, _, ev = stripped.partition(":")
            current_item[ek.strip()] = ev.strip().strip('"').strip("'")

    return result


def compute_plugin_bundle_sha256(plugin_dir: Path) -> str:
    h = hashlib.sha256()
    for rel_name in HASHED_PLUGIN_FILES:
        fpath = plugin_dir / rel_name
        h.update(rel_name.encode("utf-8"))
        h.update(b"\x00")
        h.update(fpath.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()


def _version_tuple(ver: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", ver)]
    return tuple(nums or [0])


class PluginRegistry:
    def __init__(
        self,
        adapters_root: Path,
        allowed_tool_keys: set[str] | None = None,
        core_version: str = CORE_VERSION,
    ) -> None:
        self.adapters_root = adapters_root
        self.allowed_tool_keys = allowed_tool_keys
        self.core_version = core_version
        self.plugins: dict[str, PluginRecord] = {}

    def discover_all(self) -> list[PluginRecord]:
        discovered: list[PluginRecord] = []
        if not self.adapters_root.exists():
            return discovered

        for stage_dir in sorted(self.adapters_root.iterdir()):
            if not stage_dir.is_dir() or stage_dir.name.startswith("."):
                continue
            for tool_dir in sorted(stage_dir.iterdir()):
                if not tool_dir.is_dir() or tool_dir.name.startswith("."):
                    continue
                rec = self._load_candidate(stage=stage_dir.name, tool_dir=tool_dir)
                self.plugins[rec.tool_key] = rec
                discovered.append(rec)
        return discovered

    def _load_candidate(self, stage: str, tool_dir: Path) -> PluginRecord:
        manifest_path = tool_dir / "manifest.yaml"
        manifest = _parse_simple_yaml(manifest_path.read_text()) if manifest_path.exists() else {}
        caps_path = tool_dir / "capabilities.yaml"
        caps_raw = _parse_simple_yaml(caps_path.read_text()) if caps_path.exists() else {}

        tool_key = str(manifest.get("tool_key") or tool_dir.name)
        caps: list[CapabilitySpec] = []
        for item in caps_raw.get("capabilities", []):
            if isinstance(item, dict) and "name" in item:
                rc_str = str(item.get("risk_class", RiskClass.PASSIVE.value))
                try:
                    rc = RiskClass(rc_str)
                except ValueError:
                    rc = RiskClass.CONTROLLED_VALIDATION
                caps.append(
                    CapabilitySpec(
                        name=str(item["name"]),
                        risk_class=rc,
                        description=str(item.get("description", "")),
                    )
                )

        try:
            tier = TrustTier(str(manifest.get("trust_tier", TrustTier.EXPERIMENTAL.value)))
        except ValueError:
            tier = TrustTier.EXPERIMENTAL

        fixtures_dir = tool_dir / "tests" / "fixtures"
        fixtures = [p for p in fixtures_dir.iterdir() if p.is_file()] if fixtures_dir.exists() else []

        computed_hash = ""
        if all((tool_dir / f).is_file() for f in HASHED_PLUGIN_FILES):
            computed_hash = compute_plugin_bundle_sha256(tool_dir)

        return PluginRecord(
            tool_key=tool_key,
            stage=stage,
            version=str(manifest.get("version", "0.0.0")),
            schema_version=str(manifest.get("schema_version", "")),
            min_core_version=str(manifest.get("min_core_version", "99.0.0")),
            worker_pool=str(manifest.get("worker_pool", "go-core")),
            trust_tier=tier,
            manifest_sha256=str(manifest.get("hash_sha256", "")),
            computed_sha256=computed_hash,
            capabilities=caps,
            plugin_dir=tool_dir,
            status=PluginStageStatus.DISCOVERED,
            fixture_count=len(fixtures),
        )

    def verify_plugin(self, tool_key: str) -> PluginRecord:
        rec = self.plugins[tool_key]

        missing = [f for f in REQUIRED_PLUGIN_FILES if not (rec.plugin_dir / f).is_file()]
        if missing:
            rec.status = PluginStageStatus.REJECTED
            rec.rejection_reason = f"File kontrak wajib tidak lengkap: {', '.join(missing)}"
            return rec

        if rec.fixture_count < 1:
            rec.status = PluginStageStatus.REJECTED
            rec.rejection_reason = "Plugin wajib memiliki direktori tests/fixtures/ dengan minimal 1 fixture"
            return rec

        try:
            schema_obj = json.loads((rec.plugin_dir / "schema.json").read_text())
            if not isinstance(schema_obj, dict):
                raise ValueError("schema.json bukan objek JSON")
        except Exception as exc:
            rec.status = PluginStageStatus.REJECTED
            rec.rejection_reason = f"schema.json tidak valid: {exc}"
            return rec

        if rec.schema_version not in SUPPORTED_SCHEMA_VERSIONS:
            rec.status = PluginStageStatus.REJECTED
            rec.rejection_reason = f"schema_version '{rec.schema_version}' tidak didukung"
            return rec

        if _version_tuple(self.core_version) < _version_tuple(rec.min_core_version):
            rec.status = PluginStageStatus.REJECTED
            rec.rejection_reason = (
                f"Core version {self.core_version} < min_core_version {rec.min_core_version}"
            )
            return rec

        if self.allowed_tool_keys is not None and rec.tool_key not in self.allowed_tool_keys:
            rec.status = PluginStageStatus.REJECTED
            rec.rejection_reason = f"Plugin '{rec.tool_key}' tidak berada dalam allowlist"
            return rec

        if not rec.manifest_sha256 or rec.manifest_sha256.lower() != rec.computed_sha256.lower():
            rec.status = PluginStageStatus.REJECTED
            rec.rejection_reason = (
                f"SHA-256 mismatch: manifest={rec.manifest_sha256} actual={rec.computed_sha256}"
            )
            return rec

        if not rec.capabilities:
            rec.status = PluginStageStatus.REJECTED
            rec.rejection_reason = "Plugin tidak mendeklarasikan capability apa pun"
            return rec

        rec.status = PluginStageStatus.VERIFIED
        rec.rejection_reason = None
        return rec

    def approve_plugin(self, tool_key: str) -> PluginRecord:
        rec = self.plugins[tool_key]
        if rec.status != PluginStageStatus.VERIFIED:
            raise ValueError(f"Plugin '{tool_key}' tidak dapat di-approve dari status {rec.status.value}")
        rec.status = PluginStageStatus.APPROVED
        return rec

    def resolve_capability(self, capability_name: str) -> list[tuple[PluginRecord, CapabilitySpec]]:
        matches: list[tuple[PluginRecord, CapabilitySpec]] = []
        for rec in self.plugins.values():
            if rec.status != PluginStageStatus.APPROVED:
                continue
            for cap in rec.capabilities:
                if cap.name == capability_name:
                    matches.append((rec, cap))
        return matches
