from __future__ import annotations
import json
import os
from typing import Any, Dict, List
from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import (
    ExecutionResult,
    NormalizedAsset,
    ToolAdapter,
    parse_custom_headers,
)


class HttpxAdapter(ToolAdapter):
    tool_key = "httpx"
    name = "HTTPX"
    category = "reconnaissance"
    binary_name = "httpx"
    adapter_version = "1.0.5"
    risk_class = "low"
    requires_explicit_approval = False
    description = "Fast HTTP/HTTPS probing, status-code filtering, title extraction, and technology fingerprinting."
    official_source = "https://github.com/projectdiscovery/httpx"
    license = "MIT"
    default_preset = "safe-probe"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "safe-probe": {
                "label": "Safe HTTP Probe",
                "impact": "Non-intrusive HTTP probing with title and tech-detect (10 req/sec, no cross-host redirects).",
                "rate_limit": 10,
                "threads": 10,
                "timeout_seconds": 180,
            },
            "standard-probe": {
                "label": "Standard HTTP Probe",
                "impact": "Balanced probing with status, title, and tech fingerprinting (25 req/sec).",
                "rate_limit": 25,
                "threads": 20,
                "timeout_seconds": 240,
            },
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {"name": "rate_limit", "label": "Rate Limit (req/sec)", "type": "number", "min": 1, "max": 50, "default": 10},
                {"name": "threads", "label": "Threads", "type": "number", "min": 1, "max": 25, "default": 10},
                {"name": "custom_headers", "label": "Custom RoE Headers (Optional, e.g. X-Bug-Bounty: handle;; User-Agent: ...)", "type": "text", "default": ""},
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
        rate_limit = int(config.get("rate_limit", preset["rate_limit"]))
        threads = int(config.get("threads", preset["threads"]))
        if not (1 <= rate_limit <= 50):
            raise ValueError("rate_limit must be between 1 and 50 req/sec")
        if not (1 <= threads <= 25):
            raise ValueError("threads must be between 1 and 25")
        custom_headers = parse_custom_headers(config.get("custom_headers", ""))
        return {
            "rate_limit": rate_limit,
            "threads": threads,
            "custom_headers": custom_headers,
            "timeout_seconds": preset["timeout_seconds"],
        }

    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        os.makedirs(work_dir, exist_ok=True)
        targets_file = os.path.join(work_dir, "httpx_targets.txt")
        with open(targets_file, "w", encoding="utf-8") as f:
            for t in targets:
                f.write(t.strip() + "\n")

        argv = [
            self.binary_name,
            "-l", targets_file,
            "-json",
            "-silent",
            "-nc",
            "-title",
            "-tech-detect",
            "-status-code",
            "-rl", str(validated_config["rate_limit"]),
            "-threads", str(validated_config["threads"]),
            "-timeout", "10",
            "-disable-update-check",
        ]
        for hdr in validated_config.get("custom_headers", []):
            argv.extend(["-H", hdr])
        return argv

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
            url = str(raw.get("url") or "").strip()
            if url and url not in seen:
                seen.add(url)
                assets.append(
                    NormalizedAsset(
                        asset_type="url",
                        canonical_value=url,
                        source_tool="httpx",
                        confidence="high",
                        metadata={
                            "status_code": raw.get("status_code"),
                            "title": raw.get("title", ""),
                            "technologies": raw.get("tech", []),
                            "host": raw.get("host", ""),
                            "port": raw.get("port", ""),
                        },
                    )
                )
        return {"assets": assets, "findings": []}
