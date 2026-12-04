"""
Controlled SQLmap Validation Adapter (Blueprint Section 5.6 & 9.3)
- Requires EXPLICIT APPROVAL before queuing/execution.
- Strictly non-destructive detection only (--banner / --current-db verification cap).
- Explicitly forbids --os-shell, --os-pwn, --sql-shell, --file-write, --dump-all, --udf-inject.
"""
from __future__ import annotations
import os
import re
from typing import Any, Dict, List
from urllib.parse import urlparse
from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import (
    ExecutionResult,
    NormalizedFinding,
    ToolAdapter,
    parse_custom_headers,
)

PARAM_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")


class SqlmapLimitedAdapter(ToolAdapter):
    tool_key = "sqlmap_limited"
    name = "SQLmap (Controlled Validation)"
    category = "validation"
    binary_name = "sqlmap"
    adapter_version = "1.0.0"
    risk_class = "high"
    requires_explicit_approval = True
    description = "Non-destructive SQL injection confirmation (Level 1, Risk 1 only). Destructive, shell, and data-dump flags are permanently disabled."
    official_source = "https://github.com/sqlmapproject/sqlmap"
    license = "GPL-2.0"
    default_preset = "poc-detect-only"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "poc-detect-only": {
                "label": "Non-Destructive Detection Only (Risk 1, Level 1)",
                "impact": "Sends minimal boolean/error probe payloads (B/E) to verify SQLi indicator without dumping tables or writing files.",
                "level": 1,
                "risk": 1,
                "technique": "BE",
                "timeout_seconds": 180,
            }
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {"name": "parameter", "label": "Target Query Parameter Name (Optional)", "type": "text", "default": ""},
                {"name": "technique", "label": "Allowed Techniques (B=Boolean, E=Error)", "type": "select", "options": ["B", "E", "BE"], "default": "BE"},
                {"name": "delay", "label": "Delay Between Requests (seconds)", "type": "number", "min": 1, "max": 5, "default": 1},
                {"name": "custom_headers", "label": "Custom RoE / Auth Headers (Optional, e.g. X-Bug-Bounty: handle;; Cookie: ...)", "type": "text", "default": ""},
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
            raise ValueError(
                "SQLmap Controlled Validation requires explicit operator approval confirming Rules of Engagement."
            )
        self._validate_all_targets(targets, scope_engine)
        if len(targets) != 1 or "://" not in targets[0]:
            raise ValueError("Provide exactly one full target URL (e.g., https://target.example/item?id=1).")

        param = str(config.get("parameter", "")).strip()
        if param and not PARAM_RE.match(param):
            raise ValueError("Invalid parameter name.")

        technique = str(config.get("technique", "BE")).upper()
        if technique not in {"B", "E", "BE"}:
            raise ValueError("Only non-intrusive techniques B, E, or BE are permitted in POLEAXE 1.0.")

        delay = int(config.get("delay", 1))
        if not (1 <= delay <= 5):
            raise ValueError("delay must be between 1 and 5 seconds.")

        custom_headers = parse_custom_headers(config.get("custom_headers", ""))
        return {
            "parameter": param,
            "technique": technique,
            "delay": delay,
            "custom_headers": custom_headers,
            "level": 1,
            "risk": 1,
            "timeout_seconds": 180,
        }

    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        os.makedirs(work_dir, exist_ok=True)
        with open(os.path.join(work_dir, "sqlmap_target.txt"), "w", encoding="utf-8") as tf:
            tf.write(targets[0].strip())
        argv = [
            self.binary_name,
            "-u", targets[0],
            "--batch",
            "--level=1",
            "--risk=1",
            f"--technique={validated_config['technique']}",
            f"--delay={validated_config['delay']}",
            "--timeout=10",
            "--retries=1",
            "--disable-coloring",
            "--output-dir", work_dir,
            "--banner",  # Safe PoC verification only; no --dump / --os-shell / --file-write
        ]
        if validated_config.get("parameter"):
            argv.extend(["-p", validated_config["parameter"]])
        for hdr in validated_config.get("custom_headers", []):
            argv.extend(["-H", hdr])
        return argv

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str) -> Dict[str, Any]:
        findings: List[NormalizedFinding] = []
        stdout = result.stdout
        if "is vulnerable" in stdout.lower() or ("parameter '" in stdout.lower() and "injectable" in stdout.lower()):
            target_url = ""
            tfile = os.path.join(work_dir, "sqlmap_target.txt")
            if os.path.exists(tfile):
                try:
                    target_url = open(tfile, "r", encoding="utf-8").read().strip()
                except OSError:
                    target_url = ""
            parsed_host = (urlparse(target_url).hostname or "") if target_url else ""
            findings.append(
                NormalizedFinding(
                    title="SQL Injection Indicator Confirmed (Controlled PoC)",
                    severity="high",
                    confidence="high",
                    affected_asset=parsed_host or target_url,
                    endpoint=target_url,
                    description="Controlled non-destructive SQLmap validation identified an injectable parameter.",
                    impact="An attacker could potentially read or manipulate backend database queries depending on database privileges.",
                    remediation="Use parameterized queries / prepared statements for all database interactions and enforce strict input validation.",
                    cwe="CWE-89",
                    references=["https://owasp.org/www-community/attacks/SQL_Injection"],
                    raw_evidence=stdout[-4000:],
                    source_tool="sqlmap_limited",
                )
            )
        return {"assets": [], "findings": findings}
