from __future__ import annotations

import ipaddress
import json
import os
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import (
    ExecutionResult,
    NormalizedAsset,
    NormalizedFinding,
    ToolAdapter,
)

HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
LOCKED_PUBLIC_RESOLVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")

CLAIMABLE_CNAME_SUFFIXES = (
    ".s3.amazonaws.com",
    ".s3-website",
    ".github.io",
    ".herokuapp.com",
    ".azurewebsites.net",
    ".cloudapp.azure.com",
    ".cloudapp.net",
    ".trafficmanager.net",
    ".blob.core.windows.net",
    ".pantheonsite.io",
    ".myshopify.com",
    ".surge.sh",
    ".bitbucket.io",
    ".ghost.io",
    ".zendesk.com",
    ".unbouncepages.com",
    ".readthedocs.io",
    ".netlify.app",
    ".fly.dev",
    ".cargocollective.com",
    ".helpscoutdocs.com",
    ".statuspage.io",
)


def _classify_ips(raw_ips: Any) -> Tuple[List[str], List[str]]:
    if not raw_ips:
        return [], []
    vals = [raw_ips] if isinstance(raw_ips, str) else list(raw_ips)
    public_ips: List[str] = []
    internal_ips: List[str] = []
    for item in vals:
        s = str(item).strip()
        if not s:
            continue
        try:
            ip = ipaddress.ip_address(s)
        except ValueError:
            continue
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            if s not in internal_ips:
                internal_ips.append(s)
        else:
            if s not in public_ips:
                public_ips.append(s)
    return public_ips, internal_ips


def _matches_claimable_suffix(cnames: List[str]) -> List[str]:
    matched: List[str] = []
    for c in cnames:
        low = c.rstrip(".").lower()
        if any(low.endswith(sfx) or sfx in low for sfx in CLAIMABLE_CNAME_SUFFIXES):
            matched.append(low)
    return matched


class DnsxAdapter(ToolAdapter):
    tool_key = "dnsx"
    name = "DNSX"
    category = "reconnaissance"
    binary_name = "dnsx"
    adapter_version = "1.0.7"
    risk_class = "low"
    requires_explicit_approval = False
    description = (
        "Hardened DNS resolver (A/AAAA/CNAME/TXT/CDN) locked to public resolvers to catch "
        "dangling CNAMEs (both NXDOMAIN and live-IP cloud/SaaS takeover candidates) and internal IP leaks."
    )
    official_source = "https://github.com/projectdiscovery/dnsx"
    license = "MIT"
    default_preset = "safe-dns-enum"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "safe-dns-enum": {
                "label": "Safe DNS & Dangling CNAME Check",
                "impact": "Resolves A/AAAA/CNAME/TXT/CDN + NXDOMAIN via locked public resolvers (50 req/sec).",
                "rate_limit": 50,
                "threads": 15,
                "check_txt": True,
                "timeout_seconds": 180,
            },
            "fast-dns-resolve": {
                "label": "Fast DNS Resolution",
                "impact": "Higher-throughput resolution for large subdomain lists (120 req/sec).",
                "rate_limit": 120,
                "threads": 25,
                "check_txt": True,
                "timeout_seconds": 240,
            },
            "wildcard-filter": {
                "label": "Wildcard DNS Filtering Mode",
                "impact": "Filters wildcard DNS noise for a target root domain before active probing (80 req/sec).",
                "rate_limit": 80,
                "threads": 20,
                "check_txt": False,
                "timeout_seconds": 180,
            },
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {"name": "rate_limit", "label": "Rate Limit (req/sec)", "type": "number", "min": 1, "max": 200, "default": 50},
                {"name": "threads", "label": "Threads", "type": "number", "min": 1, "max": 30, "default": 15},
                {"name": "check_txt", "label": "Query TXT Records (SPF/Verification Hygiene)", "type": "boolean", "default": True},
                {"name": "wildcard_domain", "label": "Wildcard Filter Root Domain (Optional — runs dedicated -wd filter)", "type": "text", "default": ""},
            ]
        }

    @staticmethod
    def _extract_hostname(target: str) -> str:
        raw = target.strip()
        if "://" in raw:
            parsed = urlparse(raw)
            host = (parsed.hostname or "").strip().lower().rstrip(".")
        else:
            host = raw.lstrip("*.").split("/", 1)[0].split(":", 1)[0].strip().lower().rstrip(".")
        if not host or not HOSTNAME_RE.match(host):
            raise ValueError(f"Invalid hostname target for DNSX: {target}")
        return host

    def validate_config(
        self,
        config: Dict[str, Any],
        targets: List[str],
        scope_engine: ScopeEngine,
        explicit_approval: bool = False,
    ) -> Dict[str, Any]:
        if config.get("resolvers") or config.get("resolver"):
            raise ValueError("Custom DNS resolvers are forbidden; DNSX is locked to vetted public resolvers.")

        validated_raw = self._validate_passive_domain_targets(targets, scope_engine)
        hosts: List[str] = []
        seen = set()
        for t in validated_raw:
            h = self._extract_hostname(t)
            if h not in seen:
                seen.add(h)
                hosts.append(h)

        preset_key = config.get("preset", self.default_preset)
        preset = self.get_presets().get(preset_key, self.get_presets()[self.default_preset])
        rate_limit = int(config.get("rate_limit", preset["rate_limit"]))
        threads = int(config.get("threads", preset["threads"]))
        check_txt = bool(config.get("check_txt", preset["check_txt"]))
        wildcard_domain = str(config.get("wildcard_domain", "")).strip().lower().rstrip(".")

        if not (1 <= rate_limit <= 200):
            raise ValueError("rate_limit must be between 1 and 200 req/sec")
        if not (1 <= threads <= 30):
            raise ValueError("threads must be between 1 and 30")

        if wildcard_domain:
            if not HOSTNAME_RE.match(wildcard_domain):
                raise ValueError(f"Invalid wildcard_domain format: {wildcard_domain}")
            self._validate_passive_domain_targets([wildcard_domain], scope_engine)

        return {
            "hosts": hosts,
            "rate_limit": rate_limit,
            "threads": threads,
            "check_txt": check_txt,
            "wildcard_domain": wildcard_domain,
            "timeout_seconds": preset["timeout_seconds"],
        }

    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        os.makedirs(work_dir, exist_ok=True)
        hosts = validated_config.get("hosts") or [self._extract_hostname(t) for t in targets]

        targets_file = os.path.join(work_dir, "dnsx_targets.txt")
        with open(targets_file, "w", encoding="utf-8") as f:
            for h in hosts:
                f.write(h + "\n")

        resolvers_file = os.path.join(work_dir, "dnsx_resolvers.txt")
        with open(resolvers_file, "w", encoding="utf-8") as f:
            for r in LOCKED_PUBLIC_RESOLVERS:
                f.write(r + "\n")

        argv = [
            self.binary_name,
            "-l", targets_file,
            "-r", resolvers_file,
            "-resp",
            "-json",
            "-silent",
            "-nc",
            "-retry", "2",
            "-rl", str(validated_config["rate_limit"]),
            "-t", str(validated_config["threads"]),
            "-disable-update-check",
        ]

        wildcard_domain = validated_config.get("wildcard_domain")
        if wildcard_domain:
            argv.extend(["-wd", wildcard_domain])
        else:
            argv.extend([
                "-a",
                "-aaaa",
                "-cname",
                "-cdn",
                "-rcode", "noerror,nxdomain,servfail",
            ])
            if validated_config.get("check_txt", True):
                argv.append("-txt")
        return argv

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str) -> Dict[str, Any]:
        assets: List[NormalizedAsset] = []
        findings: List[NormalizedFinding] = []
        seen_hosts = set()

        for line in result.stdout.splitlines():
            s = line.strip()
            if not s or not s.startswith("{"):
                continue
            try:
                raw = json.loads(s)
            except json.JSONDecodeError:
                continue

            host = str(raw.get("host") or "").strip().lower().rstrip(".")
            if not host or host in seen_hosts:
                continue
            seen_hosts.add(host)

            status_code = str(raw.get("status_code") or "").strip().upper()
            raw_cnames = raw.get("cname") or []
            if isinstance(raw_cnames, str):
                raw_cnames = [raw_cnames]
            cnames = [str(c).strip().lower().rstrip(".") for c in raw_cnames if str(c).strip()]

            raw_txt = raw.get("txt") or []
            if isinstance(raw_txt, str):
                raw_txt = [raw_txt]
            txt_records = [str(x).strip() for x in raw_txt if str(x).strip()]

            pub_a, int_a = _classify_ips(raw.get("a"))
            pub_aaaa, int_aaaa = _classify_ips(raw.get("aaaa"))
            public_ips = pub_a + pub_aaaa
            internal_ips = int_a + int_aaaa

            is_cdn = bool(raw.get("cdn")) or bool(raw.get("cdn-name"))
            cdn_name = str(raw.get("cdn-name") or "").strip()

            claimable_cnames = _matches_claimable_suffix(cnames)
            is_dangling_nxdomain = bool(
                claimable_cnames
                and (status_code in ("NXDOMAIN", "SERVFAIL") or (not public_ips and not internal_ips))
            )
            takeover_verification_needed = bool(claimable_cnames and not is_dangling_nxdomain)
            weak_spf = any("v=spf1" in t.lower() and "+all" in t.lower() for t in txt_records)

            assets.append(
                NormalizedAsset(
                    asset_type="subdomain",
                    canonical_value=host,
                    source_tool="dnsx",
                    confidence="high",
                    metadata={
                        "dns_status": status_code,
                        "public_ips": public_ips,
                        "internal_ips": internal_ips,
                        "cnames": cnames,
                        "is_cdn": is_cdn,
                        "cdn_name": cdn_name,
                        "dangling_cname_candidate": is_dangling_nxdomain,
                        "takeover_verification_needed": takeover_verification_needed,
                        "claimable_cnames": claimable_cnames,
                        "weak_spf": weak_spf,
                        "txt_count": len(txt_records),
                    },
                )
            )

            if is_dangling_nxdomain:
                findings.append(
                    NormalizedFinding(
                        title=f"Dangling CNAME Candidate ({host})",
                        severity="medium",
                        confidence="medium",
                        affected_asset=host,
                        endpoint=host,
                        description=(
                            f"DNSX observed claimable CNAME target(s) {claimable_cnames} on '{host}' "
                            f"with DNS status '{status_code or 'UNRESOLVED'}' and no resolving A/AAAA records."
                        ),
                        impact=(
                            "Potential subdomain takeover if the target cloud/SaaS resource can be claimed. "
                            "Verify with Nuclei 'takeover' templates before escalating severity."
                        ),
                        remediation="Remove the stale DNS CNAME record or reclaim the referenced cloud/SaaS resource.",
                        cwe="CWE-284",
                        raw_evidence=json.dumps(
                            {"host": host, "dns_status": status_code, "cnames": cnames, "claimable_cnames": claimable_cnames},
                            indent=2,
                        ),
                        source_tool="dnsx",
                    )
                )

            if internal_ips:
                findings.append(
                    NormalizedFinding(
                        title=f"Internal/Private IP Exposed in Public DNS ({host})",
                        severity="low",
                        confidence="high",
                        affected_asset=host,
                        endpoint=host,
                        description=(
                            f"Public DNS resolution for '{host}' returns non-routable/internal IP address(es): {internal_ips}."
                        ),
                        impact="Discloses internal network addressing topology and may indicate split-horizon DNS misconfiguration.",
                        remediation="Restrict internal RFC1918/link-local DNS records to private internal DNS views only.",
                        cwe="CWE-200",
                        raw_evidence=json.dumps({"host": host, "internal_ips": internal_ips}, indent=2),
                        source_tool="dnsx",
                    )
                )

        return {"assets": assets, "findings": findings}
