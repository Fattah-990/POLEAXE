from __future__ import annotations

import json
import os
from typing import Any, Dict, List
from urllib.parse import urlparse

from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import (
    ExecutionResult,
    NormalizedAsset,
    ToolAdapter,
    parse_custom_headers,
)

CLAIMABLE_CNAME_HINTS = (
    ".s3.amazonaws.com",
    ".s3-website",
    ".github.io",
    ".herokuapp.com",
    ".azurewebsites.net",
    ".pantheonsite.io",
    ".myshopify.com",
    ".surge.sh",
    ".ghost.io",
    ".zendesk.com",
    ".readthedocs.io",
    ".netlify.app",
)

EXPOSED_DOC_MARKERS = (
    "/swagger",
    "/openapi",
    "/api-docs",
    "/graphql",
    "/graphiql",
    "/actuator",
    "/metrics",
)

HIGH_VALUE_HOST_KEYWORDS = (
    "admin", "api", "staging", "stage", "dev", "uat", "test", "internal",
    "auth", "oauth", "sso", "portal", "graphql", "beta", "vpn", "corp",
    "dashboard", "console", "manage", "billing", "pay", "partner", "sandbox",
)


class HttpxAdapter(ToolAdapter):
    tool_key = "httpx"
    name = "HTTPX"
    category = "reconnaissance"
    binary_name = "httpx"
    adapter_version = "1.0.7"
    risk_class = "low"
    requires_explicit_approval = False
    description = (
        "Fast HTTP/HTTPS probing with status-code, title, technology fingerprinting, "
        "CNAME/redirect signals, bounded 2 MB reads, and SHA-256 body-hash clustering."
    )
    official_source = "https://github.com/projectdiscovery/httpx"
    license = "MIT"
    default_preset = "safe-probe"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "safe-probe": {
                "label": "Safe HTTP Probe",
                "impact": "Non-intrusive HTTP probing with title, tech, CNAME, redirect & hash signals (10 req/sec).",
                "rate_limit": 10,
                "threads": 10,
                "tls_impersonate": False,
                "timeout_seconds": 180,
            },
            "standard-probe": {
                "label": "Standard HTTP Probe",
                "impact": "Balanced probing with full passive signal extraction (25 req/sec).",
                "rate_limit": 25,
                "threads": 20,
                "tls_impersonate": False,
                "timeout_seconds": 240,
            },
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {"name": "rate_limit", "label": "Rate Limit (req/sec)", "type": "number", "min": 1, "max": 50, "default": 10},
                {"name": "threads", "label": "Threads", "type": "number", "min": 1, "max": 25, "default": 10},
                {"name": "tls_impersonate", "label": "TLS Fingerprint Impersonation (-tlsi, Optional for strict WAFs)", "type": "boolean", "default": False},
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
        tls_impersonate = bool(config.get("tls_impersonate", preset.get("tls_impersonate", False)))
        if not (1 <= rate_limit <= 50):
            raise ValueError("rate_limit must be between 1 and 50 req/sec")
        if not (1 <= threads <= 25):
            raise ValueError("threads must be between 1 and 25")
        custom_headers = parse_custom_headers(config.get("custom_headers", ""))
        return {
            "rate_limit": rate_limit,
            "threads": threads,
            "tls_impersonate": tls_impersonate,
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
            "-cname",
            "-location",
            "-cl",
            "-hash", "sha256",
            "-response-size-to-read", "2097152",
            "-rl", str(validated_config["rate_limit"]),
            "-threads", str(validated_config["threads"]),
            "-timeout", "10",
            "-disable-update-check",
        ]
        if validated_config.get("tls_impersonate"):
            argv.append("-tlsi")
        for hdr in validated_config.get("custom_headers", []):
            argv.extend(["-H", hdr])
        return argv

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str) -> Dict[str, Any]:
        assets: List[NormalizedAsset] = []
        seen = set()
        cluster_counts: Dict[str, int] = {}

        for line in result.stdout.splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                raw = json.loads(s)
            except json.JSONDecodeError:
                continue
            url = str(raw.get("url") or "").strip()
            if not url or url in seen:
                continue
            seen.add(url)

            status_code = raw.get("status_code")
            title = str(raw.get("title") or "").strip()
            content_length = raw.get("content_length")

            raw_cname = raw.get("cname") or []
            if isinstance(raw_cname, str):
                raw_cname = [raw_cname]
            cnames = sorted({str(c).strip().lower().rstrip(".") for c in raw_cname if str(c).strip()})

            src_host = (urlparse(url).hostname or "").lower()
            host_labels = src_host.split(".")[:-2] if src_host.count(".") >= 2 else [src_host]
            high_value_subdomain = any(
                any(kw in lbl for kw in HIGH_VALUE_HOST_KEYWORDS) for lbl in host_labels
            )

            location = str(raw.get("location") or "").strip()
            external_redirect = False
            if location and "://" in location:
                dst_host = (urlparse(location).hostname or "").lower()
                if src_host and dst_host and src_host != dst_host:
                    external_redirect = True

            hash_obj = raw.get("hash") if isinstance(raw.get("hash"), dict) else {}
            body_sha256 = str(hash_obj.get("body_sha256") or raw.get("body_sha256") or "").strip().lower()
            cl_bucket = (int(content_length) // 256) if isinstance(content_length, int) else -1
            cname_key = ",".join(cnames[:2])

            dangling_cname_hint = bool(
                any(any(sfx in c for sfx in CLAIMABLE_CNAME_HINTS) for c in cnames)
                and status_code in (404, 410, 502, 503)
            )
            low_url = url.lower()
            low_title = title.lower()
            exposed_docs_hint = bool(
                status_code == 200
                and (
                    any(m in low_url for m in EXPOSED_DOC_MARKERS)
                    or any(k in low_title for k in ("swagger ui", "openapi", "graphiql", "graphql playground"))
                )
            )

            cluster_sig = f"{status_code}:{cl_bucket}:{body_sha256[:16] or title[:24].lower()}:{cname_key}"
            cluster_counts[cluster_sig] = cluster_counts.get(cluster_sig, 0) + 1
            is_rep = (
                (cluster_counts[cluster_sig] == 1)
                or high_value_subdomain
                or dangling_cname_hint
                or exposed_docs_hint
                or external_redirect
            )

            assets.append(
                NormalizedAsset(
                    asset_type="url",
                    canonical_value=url,
                    source_tool="httpx",
                    confidence="high",
                    metadata={
                        "status_code": status_code,
                        "title": title,
                        "technologies": raw.get("tech", []) or [],
                        "host": raw.get("host", ""),
                        "port": raw.get("port", ""),
                        "content_length": content_length,
                        "cnames": cnames,
                        "location": location,
                        "external_redirect": external_redirect,
                        "body_sha256": body_sha256,
                        "cluster_signature": cluster_sig,
                        "is_cluster_representative": is_rep,
                        "high_value_subdomain": high_value_subdomain,
                        "dangling_cname_hint": dangling_cname_hint,
                        "exposed_docs_hint": exposed_docs_hint,
                    },
                )
            )

        for asset in assets:
            sig = asset.metadata.get("cluster_signature")
            if sig:
                asset.metadata["cluster_size"] = cluster_counts.get(sig, 1)

        return {"assets": assets, "findings": []}
