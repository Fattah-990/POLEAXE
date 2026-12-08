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
from packages.tool_adapters.url_dedup import deduplicate_urls

STATIC_EXT_FILTER = "png,jpg,jpeg,gif,css,woff,woff2,ico,ttf,eot"


class KatanaAdapter(ToolAdapter):
    tool_key = "katana"
    name = "Katana"
    category = "reconnaissance"
    binary_name = "katana"
    adapter_version = "1.0.7"
    risk_class = "medium"
    requires_explicit_approval = False
    description = (
        "Next-generation crawling and spidering framework with robots/sitemap mining, "
        "5 MB JS-bundle-safe response cap, static-noise filtering, and structural URL deduplication."
    )
    official_source = "https://github.com/projectdiscovery/katana"
    license = "MIT"
    default_preset = "light-crawl"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "light-crawl": {
                "label": "Light Crawl (Safe)",
                "impact": "Low-rate HTTP crawling limited to depth 2 and 10 req/sec.",
                "depth": 2,
                "rate_limit": 10,
                "concurrency": 5,
                "js_crawl": True,
                "known_files": True,
                "timeout_seconds": 180,
            },
            "standard-crawl": {
                "label": "Standard Endpoint Discovery",
                "impact": "Moderate crawling depth 3 with JS + robots/sitemap extraction, 20 req/sec.",
                "depth": 3,
                "rate_limit": 20,
                "concurrency": 10,
                "js_crawl": True,
                "known_files": True,
                "timeout_seconds": 300,
            },
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {"name": "depth", "label": "Max Crawl Depth", "type": "number", "min": 1, "max": 4, "default": 2},
                {"name": "rate_limit", "label": "Rate Limit (req/sec)", "type": "number", "min": 1, "max": 50, "default": 10},
                {"name": "concurrency", "label": "Concurrency", "type": "number", "min": 1, "max": 15, "default": 5},
                {"name": "js_crawl", "label": "Parse JavaScript Endpoints", "type": "boolean", "default": True},
                {"name": "known_files", "label": "Mine robots.txt & sitemap.xml (-kf)", "type": "boolean", "default": True},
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
        depth = int(config.get("depth", preset["depth"]))
        rate_limit = int(config.get("rate_limit", preset["rate_limit"]))
        concurrency = int(config.get("concurrency", preset["concurrency"]))
        js_crawl = bool(config.get("js_crawl", preset["js_crawl"]))
        known_files = bool(config.get("known_files", preset.get("known_files", True)))
        custom_headers = parse_custom_headers(config.get("custom_headers", ""))

        if not (1 <= depth <= 4):
            raise ValueError("depth must be between 1 and 4")
        if not (1 <= rate_limit <= 50):
            raise ValueError("rate_limit must be between 1 and 50 req/sec")
        if not (1 <= concurrency <= 15):
            raise ValueError("concurrency must be between 1 and 15")

        return {
            "depth": depth,
            "rate_limit": rate_limit,
            "concurrency": concurrency,
            "js_crawl": js_crawl,
            "known_files": known_files,
            "custom_headers": custom_headers,
            "timeout_seconds": preset["timeout_seconds"],
        }

    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        os.makedirs(work_dir, exist_ok=True)
        targets_file = os.path.join(work_dir, "urls.txt")
        with open(targets_file, "w", encoding="utf-8") as f:
            for t in targets:
                url = t if "://" in t else f"https://{t}"
                f.write(url + "\n")

        argv = [
            self.binary_name,
            "-list", targets_file,
            "-d", str(validated_config["depth"]),
            "-rl", str(validated_config["rate_limit"]),
            "-c", str(validated_config["concurrency"]),
            "-jsonl",
            "-silent",
            "-fs", "fqdn",
            "-ef", STATIC_EXT_FILTER,
            "-mrs", "5242880",
            "-disable-update-check",
        ]
        if validated_config.get("js_crawl"):
            argv.append("-jc")
        if validated_config.get("known_files", True):
            argv.extend(["-kf", "robotstxt,sitemapxml"])
        for hdr in validated_config.get("custom_headers", []):
            argv.extend(["-H", hdr])
        return argv

    @staticmethod
    def _endpoint_priority(url: str, method: str, collapsed_count: int = 1, has_id: bool = False) -> int:
        low = url.lower()
        score = 0
        if method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
            score += 30
        if "?" in low and "=" in low.split("?", 1)[1]:
            score += 40
        if any(k in low for k in ("/api/", "/graphql", "/v1/", "/v2/", "/auth", "/admin", "/oauth")):
            score += 25
        if has_id and collapsed_count > 1:
            score += 15
        if low.endswith(".js") or ".js?" in low or low.endswith(".svg"):
            score += 15
        if any(low.endswith(ext) for ext in (".png", ".jpg", ".jpeg", ".gif", ".css", ".woff", ".woff2", ".ico")):
            score -= 20
        return score

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str) -> Dict[str, Any]:
        raw_items: list[tuple[str, str]] = []
        raw_cap = 50_000
        max_endpoints = int(os.environ.get("MAX_DISCOVERED_URLS", "10000") or "10000")

        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                endpoint = str(data.get("request", {}).get("endpoint") or data.get("endpoint") or "").strip()
                method = str(data.get("request", {}).get("method", "GET")).strip()
            except json.JSONDecodeError:
                endpoint = line
                method = "GET"

            if endpoint:
                raw_items.append((endpoint, method))
                if len(raw_items) >= raw_cap:
                    break

        deduped = deduplicate_urls(raw_items)

        if len(deduped) > max_endpoints:
            deduped.sort(
                key=lambda item: (
                    -self._endpoint_priority(
                        item["url"],
                        item["method"],
                        item["collapsed_count"],
                        item["has_id_segment"],
                    ),
                    len(item["url"]),
                )
            )
            deduped = deduped[:max_endpoints]

        assets = [
            NormalizedAsset(
                asset_type="endpoint",
                canonical_value=item["url"],
                source_tool="katana",
                confidence="high",
                metadata={
                    "method": item["method"],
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
