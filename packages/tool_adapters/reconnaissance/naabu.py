from __future__ import annotations
import json
import os
from typing import Any, Dict, List
from urllib.parse import urlparse
from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import ExecutionResult, NormalizedAsset, ToolAdapter

ALLOWED_TOP_PORTS = {"100", "1000"}


class NaabuAdapter(ToolAdapter):
    tool_key = "naabu"
    name = "Naabu"
    category = "reconnaissance"
    binary_name = "naabu"
    adapter_version = "1.0.5"
    risk_class = "medium"
    requires_explicit_approval = False
    description = "Fast TCP Connect (-s c) port discovery hardened for non-root containers without raw sockets."
    official_source = "https://github.com/projectdiscovery/naabu"
    license = "MIT"
    default_preset = "top-100-safe"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "top-100-safe": {
                "label": "Top 100 Ports (TCP Connect)",
                "impact": "Low-rate TCP connect scan of top 100 ports at 50 pkt/sec.",
                "top_ports": "100",
                "rate_limit": 50,
                "timeout_seconds": 180,
            },
            "top-1000-standard": {
                "label": "Top 1000 Ports (TCP Connect)",
                "impact": "Moderate TCP connect scan of top 1000 ports at 100 pkt/sec.",
                "top_ports": "1000",
                "rate_limit": 100,
                "timeout_seconds": 300,
            },
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {"name": "top_ports", "label": "Top Ports", "type": "select", "options": ["100", "1000"], "default": "100"},
                {"name": "rate_limit", "label": "Rate Limit (pkt/sec)", "type": "number", "min": 10, "max": 200, "default": 50},
            ]
        }

    def validate_config(
        self,
        config: Dict[str, Any],
        targets: List[str],
        scope_engine: ScopeEngine,
        explicit_approval: bool = False,
    ) -> Dict[str, Any]:
        self._validate_all_targets(targets, scope_engine)
        preset = self.get_presets().get(config.get("preset", self.default_preset), self.get_presets()[self.default_preset])
        top_ports = str(config.get("top_ports", preset["top_ports"])).strip()
        rate_limit = int(config.get("rate_limit", preset["rate_limit"]))
        if top_ports not in ALLOWED_TOP_PORTS:
            raise ValueError(f"top_ports must be one of {sorted(ALLOWED_TOP_PORTS)}")
        if not (10 <= rate_limit <= 200):
            raise ValueError("rate_limit must be between 10 and 200")
        return {
            "top_ports": top_ports,
            "rate_limit": rate_limit,
            "timeout_seconds": preset["timeout_seconds"],
        }

    @staticmethod
    def _extract_host(target: str) -> str:
        raw = target.strip()
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        return (parsed.hostname or raw).strip()

    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        os.makedirs(work_dir, exist_ok=True)
        hosts_file = os.path.join(work_dir, "naabu_hosts.txt")
        unique_hosts = sorted({self._extract_host(t) for t in targets if self._extract_host(t)})
        with open(hosts_file, "w", encoding="utf-8") as f:
            for h in unique_hosts:
                f.write(h + "\n")

        return [
            self.binary_name,
            "-list", hosts_file,
            "-s", "c",
            "-top-ports", validated_config["top_ports"],
            "-rate", str(validated_config["rate_limit"]),
            "-warm-up-time", "0",
            "-retries", "1",
            "-json",
            "-silent",
            "-nc",
            "-disable-update-check",
        ]

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str) -> Dict[str, Any]:
        assets: List[NormalizedAsset] = []
        seen = set()
        for line in result.stdout.splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                raw = json.loads(s)
            except json.JSONDecodeError:
                continue
            host = str(raw.get("host") or raw.get("ip") or "").strip()
            port = raw.get("port")
            if host and port is not None:
                val = f"{host}:{int(port)}"
                if val not in seen:
                    seen.add(val)
                    assets.append(
                        NormalizedAsset(
                            asset_type="endpoint",
                            canonical_value=val,
                            source_tool="naabu",
                            confidence="high",
                            metadata={"host": host, "port": int(port), "protocol": "tcp"},
                        )
                    )
        return {"assets": assets, "findings": []}
