from __future__ import annotations
import os
import re
from typing import Any, Dict, List
from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import ExecutionResult, NormalizedAsset, ToolAdapter

DOMAIN_RE = re.compile(r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b")


class AmassAdapter(ToolAdapter):
    tool_key = "amass"
    name = "OWASP Amass"
    category = "reconnaissance"
    binary_name = "amass"
    adapter_version = "1.0.0"
    risk_class = "low"
    requires_explicit_approval = False
    description = "In-depth attack surface mapping and passive external asset discovery."
    official_source = "https://github.com/owasp-amass/amass"
    license = "Apache-2.0"
    default_preset = "passive-enum"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "passive-enum": {
                "label": "Passive Enumeration (Default)",
                "impact": "Passive OSINT collection only; no active brute-force.",
                "passive": True,
                "timeout_minutes": 4,
            }
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {"name": "passive", "label": "Passive Mode Only", "type": "boolean", "default": True},
                {"name": "timeout_minutes", "label": "Timeout (minutes)", "type": "number", "min": 1, "max": 10, "default": 4},
            ]
        }

    def validate_config(
        self,
        config: Dict[str, Any],
        targets: List[str],
        scope_engine: ScopeEngine,
        explicit_approval: bool = False,
    ) -> Dict[str, Any]:
        passive = bool(config.get("passive", True))
        if not passive and not explicit_approval:
            raise ValueError("Active Amass mode requires explicit approval.")
        if passive:
            self._validate_passive_domain_targets(targets, scope_engine)
        else:
            self._validate_all_targets(targets, scope_engine)
        timeout_min = int(config.get("timeout_minutes", 4))
        if not (1 <= timeout_min <= 10):
            raise ValueError("timeout_minutes must be between 1 and 10")
        return {
            "passive": passive,
            "timeout_minutes": timeout_min,
            "timeout_seconds": timeout_min * 60 + 30,
        }

    @staticmethod
    def _clean_domain_target(target: str) -> str:
        raw = target.strip()
        if not raw:
            return ""
        from urllib.parse import urlparse
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        host = (parsed.hostname or raw.split("/", 1)[0]).strip().lower().rstrip(".")
        while host.startswith("*."):
            host = host[2:]
        return host

    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        os.makedirs(work_dir, exist_ok=True)
        clean_domains = [d for t in targets if (d := self._clean_domain_target(t))]
        argv = [
            self.binary_name,
            "enum",
            "-d", ",".join(clean_domains),
            "-timeout", str(validated_config["timeout_minutes"]),
            "-nocolor",
        ]
        # OWASP Amass v4+ is passive by default and removed the legacy -passive flag.
        if not validated_config.get("passive", True):
            argv.append("-active")
        return argv

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str) -> Dict[str, Any]:
        assets: List[NormalizedAsset] = []
        seen = set()
        for line in result.stdout.splitlines():
            for match in DOMAIN_RE.findall(line.lower()):
                if match not in seen and "." in match:
                    seen.add(match)
                    assets.append(
                        NormalizedAsset(
                            asset_type="subdomain",
                            canonical_value=match,
                            source_tool="amass",
                            confidence="medium",
                            metadata={"mode": "enum"},
                        )
                    )
        return {"assets": assets, "findings": []}
