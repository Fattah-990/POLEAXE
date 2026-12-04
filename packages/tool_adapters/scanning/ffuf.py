from __future__ import annotations
import json
import os
import re

EXTENSIONS_RE = re.compile(r"^[A-Za-z0-9.,_-]{0,64}$")
from pathlib import Path
from typing import Any, Dict, List
from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import (
    ExecutionResult,
    NormalizedAsset,
    ToolAdapter,
    parse_custom_headers,
)


class FfufAdapter(ToolAdapter):
    tool_key = "ffuf"
    name = "FFUF"
    category = "scanning"
    binary_name = "ffuf"
    adapter_version = "1.0.5"
    risk_class = "medium"
    requires_explicit_approval = False
    description = "Fast web content and directory discovery paired with curated SecLists wordlists, RoE headers, and strict rate limits."
    official_source = "https://github.com/ffuf/ffuf"
    license = "MIT"
    default_preset = "common-safe"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "common-safe": {
                "label": "Common Web Paths (Safe Rate)",
                "impact": "Enumerates common web directories at max 15 req/sec.",
                "wordlist": "Discovery/Web-Content/common.txt",
                "rate_limit": 15,
                "threads": 5,
                "match_codes": "200,204,301,302,307,401,403",
                "auto_calibrate": True,
                "extensions": "",
                "timeout_seconds": 240,
            }
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {
                    "name": "wordlist",
                    "label": "SecLists Wordlist Path",
                    "type": "repo_file",
                    "repo": "SecLists",
                    "default": "Discovery/Web-Content/common.txt",
                },
                {"name": "rate_limit", "label": "Rate Limit (req/sec)", "type": "number", "min": 1, "max": 40, "default": 15},
                {"name": "threads", "label": "Threads", "type": "number", "min": 1, "max": 10, "default": 5},
                {"name": "match_codes", "label": "Match HTTP Status Codes", "type": "text", "default": "200,204,301,302,307,401,403"},
                {"name": "auto_calibrate", "label": "Auto-Calibrate False Positives (-ac)", "type": "boolean", "default": True},
                {"name": "extensions", "label": "File Extensions (Optional, e.g. .php,.json,.bak,.env)", "type": "text", "default": ""},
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
        self._validate_all_targets(targets, scope_engine)
        if len(targets) != 1:
            raise ValueError("FFUF runs against one base target URL per job.")

        preset = self.get_presets()[self.default_preset]
        wordlist = str(config.get("wordlist", preset["wordlist"])).strip()
        if not wordlist or ".." in wordlist or wordlist.startswith("/") or "\\" in wordlist or "\x00" in wordlist:
            raise ValueError("wordlist must be a safe relative path inside SecLists.")

        rate_limit = int(config.get("rate_limit", preset["rate_limit"]))
        threads = int(config.get("threads", preset["threads"]))
        if not (1 <= rate_limit <= 40):
            raise ValueError("rate_limit must be between 1 and 40 req/sec")
        if not (1 <= threads <= 10):
            raise ValueError("threads must be between 1 and 10")

        match_codes = str(config.get("match_codes", preset["match_codes"])).replace(" ", "")
        for code in match_codes.split(","):
            if not code.isdigit() or not (100 <= int(code) <= 599):
                raise ValueError(f"Invalid HTTP status code: {code}")

        auto_calibrate = bool(config.get("auto_calibrate", preset.get("auto_calibrate", True)))
        extensions = str(config.get("extensions", preset.get("extensions", ""))).replace(" ", "")
        if extensions and not EXTENSIONS_RE.match(extensions):
            raise ValueError("Invalid extensions format (use comma-separated values like .php,.json,.bak).")
        custom_headers = parse_custom_headers(config.get("custom_headers", ""))

        return {
            "wordlist": wordlist,
            "rate_limit": rate_limit,
            "threads": threads,
            "match_codes": match_codes,
            "auto_calibrate": auto_calibrate,
            "extensions": extensions,
            "custom_headers": custom_headers,
            "timeout_seconds": preset["timeout_seconds"],
        }

    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        os.makedirs(work_dir, exist_ok=True)
        base_url = targets[0] if "://" in targets[0] else f"https://{targets[0]}"
        fuzz_url = base_url if "FUZZ" in base_url else base_url.rstrip("/") + "/FUZZ"

        seclists_root = (Path(os.environ.get("REPOSITORIES_DIR", "/data/repositories")).resolve() / "SecLists").resolve()
        wl_resolved = (seclists_root / validated_config["wordlist"]).resolve()
        if not wl_resolved.is_relative_to(seclists_root):
            raise ValueError("wordlist path escapes SecLists boundary.")
        wl_path = str(wl_resolved)
        out_file = os.path.join(work_dir, "ffuf_out.json")

        argv = [
            self.binary_name,
            "-u", fuzz_url,
            "-w", wl_path,
            "-mc", validated_config["match_codes"],
            "-rate", str(validated_config["rate_limit"]),
            "-t", str(validated_config["threads"]),
            "-timeout", "10",
            "-maxtime", "200",
            "-o", out_file,
            "-of", "json",
            "-s",
        ]
        if validated_config.get("auto_calibrate", True):
            argv.append("-ac")
        if validated_config.get("extensions"):
            argv.extend(["-e", validated_config["extensions"]])
        for hdr in validated_config.get("custom_headers", []):
            argv.extend(["-H", hdr])
        return argv

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str) -> Dict[str, Any]:
        assets: List[NormalizedAsset] = []
        out_file = os.path.join(work_dir, "ffuf_out.json")
        if os.path.exists(out_file):
            try:
                with open(out_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                for r in data.get("results", []):
                    url = r.get("url", "")
                    if url:
                        assets.append(
                            NormalizedAsset(
                                asset_type="endpoint",
                                canonical_value=url,
                                source_tool="ffuf",
                                confidence="high",
                                metadata={
                                    "status": r.get("status"),
                                    "status_code": r.get("status"),
                                    "length": r.get("length"),
                                    "words": r.get("words"),
                                },
                            )
                        )
            except (json.JSONDecodeError, OSError):
                pass
        return {"assets": assets, "findings": []}
