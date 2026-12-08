from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List
from urllib.parse import urlparse

from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import ExecutionResult, NormalizedAsset, ToolAdapter
from packages.tool_adapters.url_dedup import deduplicate_urls

DOMAIN_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


class GauAdapter(ToolAdapter):
    tool_key = "gau"
    name = "GAU (GetAllURLs)"
    category = "reconnaissance"
    binary_name = "gau"
    adapter_version = "1.0.7"
    risk_class = "low"
    requires_explicit_approval = False
    description = (
        "Passive historical URL discovery from Wayback, Common Crawl, AlienVault OTX, "
        "and URLScan with structural URL deduplication."
    )
    official_source = "https://github.com/lc/gau"
    license = "MIT"
    default_preset = "passive-urls"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "passive-urls": {
                "label": "Passive Historical URLs",
                "impact": "100% passive archive mining (zero packets sent to target).",
                "include_subs": False,
                "threads": 4,
                "timeout_seconds": 180,
            },
            "passive-with-subs": {
                "label": "Passive URLs + Subdomains",
                "impact": "100% passive archive mining including subdomains (requires wildcard scope).",
                "include_subs": True,
                "threads": 5,
                "timeout_seconds": 240,
            },
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {"name": "include_subs", "label": "Include Subdomains (--subs)", "type": "boolean", "default": False},
                {"name": "threads", "label": "Archive Worker Threads", "type": "number", "min": 1, "max": 8, "default": 4},
            ]
        }

    @staticmethod
    def _extract_domain(target: str) -> str:
        raw = target.strip().lstrip("*.")
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        host = (parsed.hostname or "").strip().lower()
        if not host or not DOMAIN_RE.match(host):
            raise ValueError(f"Invalid domain target for GAU: {target}")
        return host

    def validate_config(
        self,
        config: Dict[str, Any],
        targets: List[str],
        scope_engine: ScopeEngine,
        explicit_approval: bool = False,
    ) -> Dict[str, Any]:
        self._validate_passive_domain_targets(targets, scope_engine)
        if len(targets) != 1:
            raise ValueError("GAU runs against one domain target per job.")
        domain = self._extract_domain(targets[0])
        preset = self.get_presets().get(config.get("preset", self.default_preset), self.get_presets()[self.default_preset])
        include_subs = bool(config.get("include_subs", preset["include_subs"]))
        threads = int(config.get("threads", preset["threads"]))
        if not (1 <= threads <= 8):
            raise ValueError("threads must be between 1 and 8")
        return {
            "domain": domain,
            "include_subs": include_subs,
            "threads": threads,
            "timeout_seconds": preset["timeout_seconds"],
        }

    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        os.makedirs(work_dir, exist_ok=True)
        argv = [
            self.binary_name,
            "--threads", str(validated_config["threads"]),
            "--timeout", "15",
            "--json",
        ]
        if validated_config.get("include_subs"):
            argv.append("--subs")
        argv.append(validated_config["domain"])
        return argv

    @staticmethod
    def _url_priority_score(url: str, collapsed_count: int = 1, has_id: bool = False) -> int:
        low = url.lower()
        score = 0
        if "?" in low and "=" in low.split("?", 1)[1]:
            score += 40
        if any(k in low for k in ("/api/", "/graphql", "/v1/", "/v2/", "/auth", "/admin", "/oauth")):
            score += 25
        if has_id and collapsed_count > 1:
            score += 15
        if low.endswith(".js") or ".js?" in low:
            score += 15
        if any(low.endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ico")):
            score -= 20
        return score

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str) -> Dict[str, Any]:
        raw_items: list[tuple[str, str]] = []
        raw_cap = 50_000
        max_urls = int(os.environ.get("MAX_DISCOVERED_URLS", "10000") or "10000")

        for line in result.stdout.splitlines():
            s = line.strip()
            if not s:
                continue
            url = s
            if s.startswith("{"):
                try:
                    url = str(json.loads(s).get("url") or "").strip()
                except json.JSONDecodeError:
                    continue
            if url and "://" in url:
                raw_items.append((url, "GET"))
                if len(raw_items) >= raw_cap:
                    break

        deduped = deduplicate_urls(raw_items)

        if len(deduped) > max_urls:
            deduped.sort(
                key=lambda item: (
                    -self._url_priority_score(
                        item["url"],
                        item["collapsed_count"],
                        item["has_id_segment"],
                    ),
                    len(item["url"]),
                )
            )
            deduped = deduped[:max_urls]

        assets = [
            NormalizedAsset(
                asset_type="endpoint",
                canonical_value=item["url"],
                source_tool="gau",
                confidence="medium",
                metadata={
                    "method": "GET",
                    "structural_pattern": item["structural_pattern"],
                    "query_keys": item["query_keys"],
                    "has_id_segment": item["has_id_segment"],
                    "collapsed_count": item["collapsed_count"],
                    "sample_urls": item["sample_urls"] if item["collapsed_count"] > 1 else [],
                },
            )
            for item in deduped
        ]
        return {"assets": assets, "findings": []}
