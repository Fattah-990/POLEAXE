from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import (
    ExecutionContext,
    ExecutionResult,
    NormalizedFinding,
    ToolAdapter,
    parse_custom_headers,
)

ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}
ALLOWED_TAGS_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
PERMANENTLY_BLOCKED_TAGS = {
    "dos",
    "bruteforce",
    "fuzz",
    "intrusive",
    "code",
    "headless",
}
APPROVAL_REQUIRED_TAGS = {
    "takeover",
    "default-login",
    "rce",
    "sqli",
    "ssrf",
}
BLOCKED_TAGS = PERMANENTLY_BLOCKED_TAGS | APPROVAL_REQUIRED_TAGS

PROXY_ONLY_TECHS = frozenset({"nginx", "apache", "iis", "cloudflare", "aws", "amazon s3"})

TECH_TO_NUCLEI_TAGS: Dict[str, List[str]] = {
    "nginx": ["nginx"],
    "apache": ["apache"],
    "iis": ["iis"],
    "tomcat": ["tomcat"],
    "spring": ["spring", "springboot"],
    "spring-boot": ["spring", "springboot"],
    "nextjs": ["nextjs"],
    "next.js": ["nextjs"],
    "wordpress": ["wordpress", "wp-plugin"],
    "drupal": ["drupal"],
    "php": ["php"],
    "laravel": ["laravel"],
    "django": ["django"],
    "rails": ["rails"],
    "nodejs": ["nodejs"],
    "express": ["nodejs"],
    "graphql": ["graphql"],
    "jenkins": ["jenkins"],
    "gitlab": ["gitlab"],
    "jira": ["jira"],
    "grafana": ["grafana"],
    "kibana": ["kibana"],
    "kubernetes": ["k8s", "kubernetes"],
    "aws": ["aws", "s3"],
    "amazon s3": ["aws", "s3"],
}


def resolve_tech_tags(detected_technologies: Any) -> Tuple[List[str], bool]:
    if not detected_technologies:
        return [], False
    if isinstance(detected_technologies, str):
        items = [x.strip().lower() for x in detected_technologies.split(",") if x.strip()]
    else:
        items = [str(x).strip().lower() for x in detected_technologies if str(x).strip()]

    matched: List[str] = []
    has_app_framework = False
    for tech in items:
        for key, mapped_tags in TECH_TO_NUCLEI_TAGS.items():
            if key == tech or key in tech:
                if key not in PROXY_ONLY_TECHS:
                    has_app_framework = True
                for t in mapped_tags:
                    if t not in matched and t not in PERMANENTLY_BLOCKED_TAGS and t not in APPROVAL_REQUIRED_TAGS:
                        matched.append(t)
    return matched, has_app_framework


class NucleiAdapter(ToolAdapter):
    tool_key = "nuclei"
    name = "Nuclei"
    category = "scanning"
    binary_name = "nuclei"
    adapter_version = "1.0.7"
    risk_class = "medium"
    requires_explicit_approval = False
    description = (
        "Curated template-based vulnerability scanner with 2-tier universal+tech targeting "
        "(preserves backend CVE coverage behind reverse proxies), Low/Medium Goldmine preset, "
        "Interactsh disabled (-ni) by default, and strict tag exclusions."
    )
    official_source = "https://github.com/projectdiscovery/nuclei"
    license = "MIT"
    default_preset = "safe-web-check"

    def get_presets(self) -> Dict[str, Dict[str, Any]]:
        return {
            "safe-web-check": {
                "label": "Safe Web Hygiene & Misconfig",
                "impact": "Low-impact checks for headers, TLS, exposed panels, and misconfigurations (10 req/s).",
                "severities": ["info", "low", "medium"],
                "tags": ["misconfig", "exposure", "panel", "tech", "ssl"],
                "rate_limit": 10,
                "concurrency": 5,
                "timeout_seconds": 300,
            },
            "low-medium-goldmine": {
                "label": "Low/Medium Goldmine (Anti-Tunnel-Vision)",
                "impact": "Curated high-signal Low & Medium checks: exposures, misconfigs, panels, CORS, redirects, swagger, backups & tokens (15 req/s).",
                "severities": ["low", "medium"],
                "tags": ["exposure", "misconfig", "panel", "exposed-panels", "cors", "redirect", "swagger", "backup", "token"],
                "rate_limit": 15,
                "concurrency": 10,
                "follow_host_redirects": True,
                "timeout_seconds": 480,
            },
            "cve-focused": {
                "label": "Curated CVE Detection",
                "impact": "Medium-impact non-intrusive CVE fingerprinting (15 req/s).",
                "severities": ["medium", "high", "critical"],
                "tags": ["cve"],
                "rate_limit": 15,
                "concurrency": 10,
                "follow_host_redirects": False,
                "timeout_seconds": 480,
            },
            "bounty-triage": {
                "label": "Bug Bounty High-Signal Triage (Recommended)",
                "impact": "Targeted panels, exposures, misconfigs & CVEs with same-host redirects (25 req/s).",
                "severities": ["low", "medium", "high", "critical"],
                "tags": ["panel", "exposed-panels", "misconfig", "exposure", "cve"],
                "rate_limit": 25,
                "concurrency": 15,
                "follow_host_redirects": True,
                "timeout_seconds": 600,
            },
        }

    def get_schema(self) -> Dict[str, Any]:
        return {
            "fields": [
                {
                    "name": "severities",
                    "label": "Target Severities",
                    "type": "multiselect",
                    "options": ["info", "low", "medium", "high", "critical"],
                    "default": ["info", "low", "medium"],
                },
                {
                    "name": "tags",
                    "label": "Template Tags (comma-separated, e.g. cve,misconfig,exposure)",
                    "type": "tags",
                    "default": ["misconfig", "exposure"],
                },
                {
                    "name": "detected_technologies",
                    "label": "Detected Stack / Technologies (Optional 2-Tier Precision, e.g. spring,nextjs,wordpress)",
                    "type": "tags",
                    "default": [],
                },
                {
                    "name": "narrow_cve_to_tech",
                    "label": "Narrow Broad 'cve' Tag to Detected App Stack (Faster, skips unrelated CVEs)",
                    "type": "boolean",
                    "default": False,
                },
                {"name": "rate_limit", "label": "Rate Limit (req/sec)", "type": "number", "min": 1, "max": 50, "default": 10},
                {"name": "concurrency", "label": "Concurrency", "type": "number", "min": 1, "max": 20, "default": 5},
                {"name": "follow_host_redirects", "label": "Follow Same-Host Redirects (-fhr, Egress-Gated)", "type": "boolean", "default": False},
                {"name": "enable_oob", "label": "Enable OOB / Interactsh Callback (Requires Approval)", "type": "boolean", "default": False},
                {"name": "template_path", "label": "Custom Curated Template Path (Optional)", "type": "repo_file", "repo": "nuclei-templates", "default": ""},
                {"name": "custom_headers", "label": "Custom RoE Headers (Optional, e.g. X-Bug-Bounty: handle;; Cookie: ...)", "type": "text", "default": ""},
            ]
        }

    def _resolve_pinned_template_path(self, template_path: str) -> str:
        repo_base = Path(os.environ.get("REPOSITORIES_DIR", "/data/repositories")).resolve()
        tpl_root = (repo_base / "nuclei-templates").resolve()
        if not template_path:
            return str(tpl_root)
        if ".." in template_path or template_path.startswith("/") or "\\" in template_path or "\x00" in template_path:
            raise ValueError("template_path must be a safe relative path within curated nuclei-templates.")
        candidate = (tpl_root / template_path).resolve()
        if not candidate.is_relative_to(tpl_root):
            raise ValueError("template_path escapes curated nuclei-templates boundary.")
        return str(candidate)

    def validate_config(
        self,
        config: Dict[str, Any],
        targets: List[str],
        scope_engine: ScopeEngine,
        explicit_approval: bool = False,
    ) -> Dict[str, Any]:
        self._validate_all_targets(targets, scope_engine)
        preset = self.get_presets().get(config.get("preset", self.default_preset), self.get_presets()[self.default_preset])

        severities = [s.lower() for s in config.get("severities", preset["severities"])]
        if not severities or not set(severities).issubset(ALLOWED_SEVERITIES):
            raise ValueError(f"Invalid severities. Allowed: {sorted(ALLOWED_SEVERITIES)}")

        raw_tags = config.get("tags", preset["tags"])
        if isinstance(raw_tags, str):
            tags = [t.strip().lower() for t in raw_tags.split(",") if t.strip()]
        else:
            tags = [str(t).strip().lower() for t in raw_tags if str(t).strip()]

        for tag in tags:
            if not ALLOWED_TAGS_RE.match(tag):
                raise ValueError(f"Invalid tag format: {tag}")
            if tag in PERMANENTLY_BLOCKED_TAGS:
                raise ValueError(f"Tag '{tag}' is blocked by POLEAXE safety policy.")
            if tag in APPROVAL_REQUIRED_TAGS and not explicit_approval:
                raise ValueError(
                    f"Tag '{tag}' requires explicit operator approval before execution."
                )

        tech_tags, has_app_framework = resolve_tech_tags(config.get("detected_technologies"))
        narrow_cve_to_tech = bool(config.get("narrow_cve_to_tech", False))
        tier2_cve_narrowed = False
        merged_tags = list(tags)
        if tech_tags:
            if "cve" in merged_tags and (narrow_cve_to_tech or has_app_framework):
                merged_tags = [t for t in merged_tags if t != "cve"]
                tier2_cve_narrowed = True
            for tt in tech_tags:
                if tt not in merged_tags:
                    merged_tags.append(tt)

        enable_oob = bool(config.get("enable_oob", False))
        if enable_oob and not explicit_approval:
            raise ValueError("Enabling OOB / Interactsh requires explicit operator approval.")

        rate_limit = int(config.get("rate_limit", preset["rate_limit"]))
        concurrency = int(config.get("concurrency", preset["concurrency"]))
        if not (1 <= rate_limit <= 50):
            raise ValueError("rate_limit must be between 1 and 50")
        if not (1 <= concurrency <= 20):
            raise ValueError("concurrency must be between 1 and 20")

        template_path = str(config.get("template_path", "")).strip()
        if template_path:
            self._resolve_pinned_template_path(template_path)

        follow_host_redirects = bool(config.get("follow_host_redirects", preset.get("follow_host_redirects", False)))
        custom_headers = parse_custom_headers(config.get("custom_headers", ""))
        effective_blocked_tags = (
            set(PERMANENTLY_BLOCKED_TAGS)
            if explicit_approval
            else set(PERMANENTLY_BLOCKED_TAGS | APPROVAL_REQUIRED_TAGS)
        )

        return {
            "severities": severities,
            "tags": merged_tags,
            "tech_tags_added": tech_tags,
            "tier2_cve_narrowed": tier2_cve_narrowed,
            "rate_limit": rate_limit,
            "concurrency": concurrency,
            "follow_host_redirects": follow_host_redirects,
            "enable_oob": enable_oob,
            "template_path": template_path,
            "custom_headers": custom_headers,
            "blocked_tags": sorted(effective_blocked_tags),
            "timeout_seconds": preset["timeout_seconds"],
        }

    def build_argv(self, validated_config: Dict[str, Any], targets: List[str], work_dir: str) -> List[str]:
        os.makedirs(work_dir, exist_ok=True)
        targets_file = os.path.join(work_dir, "nuclei_targets.txt")
        with open(targets_file, "w", encoding="utf-8") as f:
            for t in targets:
                url = t if "://" in t else f"https://{t}"
                f.write(url + "\n")

        pinned_tpl = self._resolve_pinned_template_path(validated_config.get("template_path", ""))

        redirect_flag = "-fhr" if validated_config.get("follow_host_redirects") else "-dr"
        blocked_list = validated_config.get("blocked_tags") or sorted(BLOCKED_TAGS)
        argv = [
            self.binary_name,
            "-l", targets_file,
            "-t", pinned_tpl,
        ]
        if not validated_config.get("enable_oob"):
            argv.append("-ni")
        argv.extend([
            redirect_flag,
            "-jsonl",
            "-silent",
            "-nc",
            "-timeout", "8",
            "-retries", "1",
            "-mhe", "25",
            "-rl", str(validated_config["rate_limit"]),
            "-c", str(validated_config["concurrency"]),
            "-severity", ",".join(validated_config["severities"]),
            "-etags", ",".join(blocked_list),
            "-disable-update-check",
        ])
        if validated_config.get("tags"):
            argv.extend(["-tags", ",".join(validated_config["tags"])])
        for hdr in validated_config.get("custom_headers", []):
            argv.extend(["-H", hdr])
        return argv

    def execute(self, argv: List[str], ctx: ExecutionContext) -> ExecutionResult:
        if "-t" in argv:
            t_idx = argv.index("-t")
            if t_idx + 1 < len(argv):
                tpl_path = Path(argv[t_idx + 1])
                if not tpl_path.exists():
                    msg = (
                        f"Nuclei templates directory not found at '{tpl_path}'. "
                        "Open Repository Center and sync 'nuclei-templates' before running Nuclei."
                    )
                    if ctx.on_log:
                        ctx.on_log("stderr", msg)
                    return ExecutionResult(exit_code=2, stdout="", stderr=msg, duration_seconds=0.0)
        return super().execute(argv, ctx)

    def parse_and_normalize(self, result: ExecutionResult, work_dir: str) -> Dict[str, Any]:
        findings: List[NormalizedFinding] = []
        seen_keys = set()

        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue

            tpl_id = str(item.get("template-id") or "")
            matched_at = str(item.get("matched-at") or item.get("url") or "")
            matcher_name = str(item.get("matcher-name") or "")
            dedup_key = (tpl_id, matched_at, matcher_name)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            info = item.get("info", {}) or {}
            classification = info.get("classification", {}) or {}
            cves = classification.get("cve-id") or []
            cwes = classification.get("cwe-id") or []
            cve_str = cves[0] if isinstance(cves, list) and cves else (cves if isinstance(cves, str) else None)
            cwe_str = cwes[0] if isinstance(cwes, list) and cwes else (cwes if isinstance(cwes, str) else None)

            refs = info.get("reference") or []
            if isinstance(refs, str):
                refs = [refs]

            severity = (info.get("severity") or "info").lower()
            if severity not in ALLOWED_SEVERITIES:
                severity = "info"

            findings.append(
                NormalizedFinding(
                    title=info.get("name") or tpl_id or "Nuclei Detection",
                    severity=severity,
                    confidence="medium",
                    affected_asset=item.get("host") or matched_at,
                    endpoint=matched_at,
                    description=info.get("description") or f"Detected by Nuclei template {tpl_id}.",
                    impact="Requires analyst verification in Controlled Validation Lab to confirm exploitability.",
                    remediation=info.get("remediation") or "Review affected endpoint configuration and apply vendor security patch.",
                    cve=cve_str,
                    cwe=cwe_str,
                    references=refs[:10],
                    raw_evidence=json.dumps({
                        "template_id": tpl_id,
                        "matcher_name": matcher_name or None,
                        "matched_at": matched_at,
                        "extracted_results": item.get("extracted-results"),
                    }, indent=2),
                    source_tool="nuclei",
                )
            )
        return {"assets": [], "findings": findings}
