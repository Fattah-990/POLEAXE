from __future__ import annotations
import json
import os
from typing import Any, Dict, List
from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import (
    ExecutionResult,
    NormalizedAsset,
    ToolAdapter,
)


class SubfinderAdapter(ToolAdapter):
    tool_key = "subfinder"
    name = "Subfinder"
    category = "reconnaissance"
    binary_name = "subfinder"
    adapter_version = "1.0.7"
    risk_class = "low"
    requires_explicit_approval = False
    description = (
        "Fast passive subdomain discovery (v2.17.0) with optional Encrypted Recon Provider Vault "
        "integration (-pc) and zero active traffic to target."
    )
    official_source = "https://github.com/projectdiscovery/subfinder"
    license = "MIT"
    default_preset = "passive-safe"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "passive-safe": {
                "label": "Passive Safe (Recommended)",
                "impact": "Zero active traffic to target; queries passive OSINT sources only.",
                "timeout_seconds": 180,
                "max_time_minutes": 3,
                "threads": 10,
                "recursive": False,
            },
            "passive-deep": {
                "label": "Passive Deep Recursive",
                "impact": "Passive queries with recursive subdomain enumeration.",
                "timeout_seconds": 300,
                "max_time_minutes": 5,
                "threads": 20,
                "recursive": True,
            },
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {"name": "threads", "label": "Concurrency Threads", "type": "number", "min": 1, "max": 30, "default": 10},
                {"name": "max_time_minutes", "label": "Max Runtime (minutes)", "type": "number", "min": 1, "max": 10, "default": 3},
                {"name": "recursive", "label": "Recursive Passive Sources", "type": "boolean", "default": False},
            ]
        }

    def validate_config(
        self,
        config: Dict[str, Any],
        targets: List[str],
        scope_engine: ScopeEngine,
        explicit_approval: bool = False,
    ) -> Dict[str, Any]:
        # Fail-closed: never allow operator/API caller to pass arbitrary filesystem path for provider-config
        for forbidden in ("provider_config", "provider_config_path", "pc", "_provider_config_path"):
            if forbidden in config and config.get(forbidden):
                raise ValueError(
                    "Direct provider config paths are forbidden. Store OSINT keys in Settings -> Recon Provider Vault."
                )

        self._validate_passive_domain_targets(targets, scope_engine)
        preset_name = config.get("preset", self.default_preset)
        preset = self.get_presets().get(preset_name, self.get_presets()[self.default_preset])

        threads = int(config.get("threads", preset["threads"]))
        max_time = int(config.get("max_time_minutes", preset["max_time_minutes"]))
        recursive = bool(config.get("recursive", preset["recursive"]))

        if not (1 <= threads <= 30):
            raise ValueError("threads must be between 1 and 30")
        if not (1 <= max_time <= 10):
            raise ValueError("max_time_minutes must be between 1 and 10")

        return {
            "preset": preset_name,
            "threads": threads,
            "max_time_minutes": max_time,
            "recursive": recursive,
            "timeout_seconds": min(max_time * 60 + 30, 630),
        }

    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        from urllib.parse import urlparse
        os.makedirs(work_dir, exist_ok=True)
        targets_file = os.path.join(work_dir, "targets.txt")
        with open(targets_file, "w", encoding="utf-8") as f:
            for t in targets:
                raw = t.strip()
                if not raw:
                    continue
                parsed = urlparse(raw if "://" in raw else f"https://{raw}")
                clean = (parsed.hostname or raw.split("/", 1)[0]).strip().lower().rstrip(".")
                while clean.startswith("*."):
                    clean = clean[2:]
                if clean:
                    f.write(clean + "\n")

        argv = [
            self.binary_name,
            "-dL", targets_file,
            "-oJ",
            "-silent",
            "-nc",
            "-disable-update-check",
            "-t", str(validated_config["threads"]),
            "-max-time", str(validated_config["max_time_minutes"]),
        ]
        if validated_config.get("recursive"):
            argv.append("-recursive")

        # Worker-injected ephemeral provider-config.yaml (0600 inside work_dir, deleted in finally)
        pc_path = str(validated_config.get("_provider_config_path") or "").strip()
        if pc_path:
            abs_work = os.path.realpath(work_dir)
            abs_pc = os.path.realpath(pc_path)
            if abs_pc.startswith(abs_work + os.sep) and os.path.isfile(abs_pc):
                argv.extend(["-pc", abs_pc])
        return argv

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str) -> Dict[str, Any]:
        assets: List[NormalizedAsset] = []
        seen = set()
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                host = (data.get("host") or "").strip().lower()
                source = data.get("source", "subfinder")
            except json.JSONDecodeError:
                host = line.lower()
                source = "subfinder"

            if host and host not in seen:
                seen.add(host)
                assets.append(
                    NormalizedAsset(
                        asset_type="subdomain",
                        canonical_value=host,
                        source_tool="subfinder",
                        confidence="medium",
                        metadata={"discovery_source": source},
                    )
                )
        return {"assets": assets, "findings": []}
