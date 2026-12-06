from __future__ import annotations
import json
import os
from typing import Any, Dict, List
from urllib.parse import urlparse
from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import (
    ExecutionResult,
    NormalizedFinding,
    ToolAdapter,
    parse_custom_headers,
)


class DalfoxAdapter(ToolAdapter):
    tool_key = "dalfox"
    name = "Dalfox (Targeted XSS)"
    category = "validation"
    binary_name = "dalfox"
    adapter_version = "1.0.7"
    risk_class = "high"
    requires_explicit_approval = True
    description = "Targeted reflected XSS parameter validation with rate throttling, RoE headers, and mandatory human approval."
    official_source = "https://github.com/hahwul/dalfox"
    license = "MIT"
    default_preset = "targeted-xss-safe"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "targeted-xss-safe": {
                "label": "Targeted XSS Validation (Throttled)",
                "impact": "Active reflected XSS testing on a single parameterized URL (250ms delay, no blind OOB).",
                "delay_ms": 250,
                "workers": 5,
                "only_discovery": False,
                "timeout_seconds": 180,
            },
            "reflection-only": {
                "label": "Reflection Analysis Only (Low Noise)",
                "impact": "Checks parameter reflection without full payload fuzzing.",
                "delay_ms": 200,
                "workers": 5,
                "only_discovery": True,
                "timeout_seconds": 120,
            },
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {"name": "delay_ms", "label": "Delay Between Requests (ms)", "type": "number", "min": 100, "max": 2000, "default": 250},
                {"name": "workers", "label": "Workers", "type": "number", "min": 1, "max": 10, "default": 5},
                {"name": "only_discovery", "label": "Reflection Discovery Only", "type": "boolean", "default": False},
                {"name": "skip_bav", "label": "Skip BAV Checks (Open Redirect / SSTI / CRLF / SQLi)", "type": "boolean", "default": False},
                {"name": "custom_headers", "label": "Custom RoE Headers (Optional, e.g. X-Bug-Bounty: handle;; Cookie: ...)", "type": "text", "default": ""},
            ]
        }

    def validate_config(
        self,
        config: Dict[str, Any],
        targets: List[str],
        scope_engine: ScopeEngine,
        explicit_approval: bool = False,
    ) -> Dict[str, Any]:
        if not explicit_approval:
            raise ValueError("Dalfox active XSS validation requires explicit human approval.")
        self._validate_all_targets(targets, scope_engine)
        if len(targets) != 1:
            raise ValueError("Dalfox runs against one target URL per job.")
        preset = self.get_presets().get(config.get("preset", self.default_preset), self.get_presets()[self.default_preset])
        delay_ms = int(config.get("delay_ms", preset["delay_ms"]))
        workers = int(config.get("workers", preset["workers"]))
        only_discovery = bool(config.get("only_discovery", preset["only_discovery"]))
        skip_bav = bool(config.get("skip_bav", False))
        if not (100 <= delay_ms <= 2000):
            raise ValueError("delay_ms must be between 100 and 2000")
        if not (1 <= workers <= 10):
            raise ValueError("workers must be between 1 and 10")
        custom_headers = parse_custom_headers(config.get("custom_headers", ""))
        return {
            "delay_ms": delay_ms,
            "workers": workers,
            "only_discovery": only_discovery,
            "skip_bav": skip_bav,
            "custom_headers": custom_headers,
            "timeout_seconds": preset["timeout_seconds"],
        }

    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        os.makedirs(work_dir, exist_ok=True)
        target_url = targets[0] if "://" in targets[0] else f"https://{targets[0]}"
        argv = [
            self.binary_name,
            "url", target_url,
            "--format", "json",
            "--silence",
            "--no-color",
            "--no-spinner",
            "--delay", str(validated_config["delay_ms"]),
            "--worker", str(validated_config["workers"]),
            "--timeout", "10",
        ]
        if validated_config.get("skip_bav"):
            argv.append("--skip-bav")
        if validated_config.get("only_discovery"):
            argv.append("--only-discovery")
        for hdr in validated_config.get("custom_headers", []):
            argv.extend(["-H", hdr])
        return argv

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str) -> Dict[str, Any]:
        findings: List[NormalizedFinding] = []
        raw_out = result.stdout.strip()
        if not raw_out:
            return {"assets": [], "findings": []}

        items: List[Dict[str, Any]] = []
        if raw_out.startswith("["):
            try:
                parsed = json.loads(raw_out)
                if isinstance(parsed, list):
                    items = [x for x in parsed if isinstance(x, dict)]
            except json.JSONDecodeError:
                pass
        else:
            for line in raw_out.splitlines():
                s = line.strip()
                if not s or not s.startswith("{"):
                    continue
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        items.append(obj)
                except json.JSONDecodeError:
                    continue

        for item in items:
            param = str(item.get("param") or "unknown")
            poc_url = str(item.get("data") or item.get("url") or "")
            host_only = (urlparse(poc_url).hostname or "").strip().lower() if poc_url else ""
            sev = str(item.get("severity") or "medium").lower()
            if sev not in {"info", "low", "medium", "high", "critical"}:
                sev = "medium"
            findings.append(
                NormalizedFinding(
                    title=f"Reflected XSS Candidate on parameter '{param}'",
                    severity=sev,
                    confidence="medium",
                    affected_asset=host_only or poc_url,
                    endpoint=poc_url,
                    description=f"Dalfox detected XSS reflection/payload execution candidate on parameter '{param}'.",
                    impact="Requires manual browser verification in Controlled Validation Lab before reporting.",
                    remediation="Apply context-aware output encoding and strict Content-Security-Policy (CSP).",
                    cwe="CWE-79",
                    raw_evidence=json.dumps(item, indent=2),
                    source_tool="dalfox",
                )
            )
        return {"assets": [], "findings": findings}
