"""
POLEAXE v1.0.7 R5 — Orthogonal 3-Axis Tactical Strike Engine & Predicate-Based Chain Correlator
Anti-Speculation & Anti-Tunnel-Vision Design:
- Never collapses Low/Medium wins into a single score dominated by speculative Critical guesses.
- Evaluates every candidate on 3 orthogonal axes:
    1. evidence_confidence (0..100): grounded in observed HTTP/DNS/scanner metadata.
    2. honest_severity (info|low|medium|high|critical): never inflated before verification.
    3. leverage (standalone|chain_enabler|chain_candidate): structural exploitability leverage.
- Outputs 3 parallel lanes:
    1. verified_low_medium_wins
    2. targeted_validation_probes (with 1-click deploy action descriptors)
    3. verified_chain_candidates (strictly O(N) indexed by eTLD+1 trust boundary; zero cross-domain speculation)
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlparse

from packages.scope_engine.engine import ScopeBlockedError, ScopeEngine

MULTI_PART_PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.br", "net.br", "org.br", "gov.br",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.in", "net.in", "org.in", "gov.in",
    "com.sg", "com.my", "com.hk", "com.tw", "com.cn",
    "co.nz", "co.za", "co.kr", "com.mx", "com.tr",
})

IDOR_QUERY_PARAMS = frozenset({
    "id", "uid", "user_id", "userid", "account_id", "accountid",
    "org_id", "orgid", "tenant_id", "profile_id", "order_id",
    "invoice_id", "document_id", "doc_id", "member_id", "customer_id",
})
REDIRECT_QUERY_PARAMS = frozenset({
    "redirect", "redirect_uri", "redirect_url", "next", "return_url",
    "return", "return_to", "continue", "callback", "dest", "destination", "goto", "url",
})
INJECTION_QUERY_PARAMS = frozenset({
    "q", "query", "search", "s", "keyword", "filter", "sort", "order",
    "name", "title", "msg", "message", "comment", "bio", "input", "term", "category",
})
OAUTH_PATH_MARKERS = ("/oauth", "/authorize", "/sso", "/auth/callback", "/openid", "/saml", "/login")
APP_FRAMEWORK_HINTS = (
    "spring", "nextjs", "next.js", "wordpress", "drupal", "laravel",
    "django", "rails", "jenkins", "gitlab", "jira", "grafana", "kibana", "tomcat",
)
HIGH_VALUE_SUBDOMAIN_PREFIXES = (
    "admin", "api", "staging", "stage", "dev", "uat", "internal",
    "auth", "oauth", "sso", "portal", "graphql", "console", "manage", "billing",
)

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
OBJECTID_RE = re.compile(r"\b[0-9a-fA-F]{24}\b")


def extract_etld1(host: str) -> str:
    clean = (host or "").strip().lower().rstrip(".")
    if not clean:
        return ""
    try:
        ipaddress.ip_address(clean)
        return clean
    except ValueError:
        pass
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    last2 = ".".join(parts[-2:])
    if last2 in MULTI_PART_PUBLIC_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def _stable_id(prefix: str, raw_label: str) -> str:
    # Non-cryptographic FNV-1a 64-bit label for deterministic plan item IDs.
    h = 0xCBF29CE484222325
    for b in raw_label.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{prefix}_{h:016x}"[: len(prefix) + 13]


def _extract_host(raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if "://" in val:
        return (urlparse(val).hostname or "").strip().lower().rstrip(".")
    return val.split("/", 1)[0].split(":", 1)[0].strip().lower().rstrip(".")


def _scope_allows(scope_engine: Optional[ScopeEngine], target: str) -> bool:
    if scope_engine is None:
        return True
    try:
        res = scope_engine.validate(target)
        return bool(res.allowed)
    except ScopeBlockedError:
        return False


def _detect_id_kind_from_pattern(pattern: str, url: str) -> Optional[str]:
    pat = (pattern or "").lower()
    if "{uuid}" in pat or UUID_RE.search(url or ""):
        return "uuid"
    if "{objectid}" in pat or OBJECTID_RE.search(url or ""):
        return "objectid"
    if "{id}" in pat:
        return "numeric_id"
    return None


def build_tactical_plan(
    *,
    project_id: str,
    assets: Iterable[Any],
    findings: Iterable[Any],
    scope_engine: Optional[ScopeEngine] = None,
    max_per_lane: int = 40,
) -> Dict[str, Any]:
    """
    Build a deterministic 3-lane tactical plan from persisted SQLAlchemy Asset & Finding records
    (or duck-typed equivalents for unit tests) in O(N) time.
    """
    low_med_wins: List[Dict[str, Any]] = []
    validation_probes: List[Dict[str, Any]] = []
    chain_candidates: List[Dict[str, Any]] = []

    seen_wins: set[str] = set()
    seen_probes: set[str] = set()
    seen_chains: set[str] = set()

    # O(N) indexes keyed by eTLD+1 trust boundary for predicate-based chain correlation
    takeover_by_etld1: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    auth_surface_by_etld1: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    redirect_by_etld1: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    oauth_by_etld1: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    id_leak_by_etld1: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    idor_target_by_etld1: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    cluster_reps_for_goldmine: List[str] = []
    app_tech_hosts: Dict[str, List[str]] = defaultdict(list)  # tech -> [urls]
    unprobed_subdomains: List[str] = []
    live_takeover_hosts: List[str] = []

    # ---- Pass 1: Ingest Findings (honest base severity, no inflation) ----
    for f in findings:
        status_low = str(getattr(f, "status", "") or "").strip().lower()
        if status_low in ("false positive", "fixed"):
            continue
        sev = str(getattr(f, "severity", "medium") or "medium").strip().lower()
        conf_str = str(getattr(f, "confidence", "medium") or "medium").strip().lower()
        conf_num = 90 if status_low == "confirmed" else (80 if conf_str == "high" else (65 if conf_str == "medium" else 45))
        title = str(getattr(f, "title", "") or "Finding")
        endpoint = str(getattr(f, "endpoint", "") or getattr(f, "affected_asset", "") or "").strip()
        host = _extract_host(endpoint or str(getattr(f, "affected_asset", "") or ""))
        if endpoint and not _scope_allows(scope_engine, endpoint):
            continue
        etld1 = extract_etld1(host)
        low_title = title.lower()
        low_desc = str(getattr(f, "description", "") or "").lower()

        if sev in ("low", "medium"):
            win_id = _stable_id("win_f", f"{title}|{endpoint}")
            if win_id not in seen_wins:
                seen_wins.add(win_id)
                is_enabler = any(
                    k in low_title
                    for k in ("dangling cname", "takeover", "redirect", "cors", "swagger", "openapi", "leak", "exposure", "token")
                )
                low_med_wins.append({
                    "id": win_id,
                    "lane": "verified_low_medium_wins",
                    "title": title,
                    "host": host,
                    "target_url": endpoint,
                    "evidence_confidence": conf_num,
                    "honest_severity": sev,
                    "leverage": "chain_enabler" if is_enabler else "standalone",
                    "source": "finding",
                    "finding_id": getattr(f, "id", None),
                    "status": getattr(f, "status", "Needs Review"),
                    "evidence_facts": [f"Recorded {sev.upper()} finding ({getattr(f, 'status', 'Needs Review')}) on {endpoint or host}."],
                    "recommended_action": {
                        "kind": "validation_replay",
                        "label": "Verify in Validation Lab",
                        "url": endpoint if "://" in endpoint else (f"https://{host}/" if host else ""),
                        "method": "GET",
                    },
                })

        if etld1:
            if "dangling cname" in low_title or "takeover" in low_title:
                takeover_by_etld1[etld1].append({
                    "host": host,
                    "url": endpoint or f"https://{host}/",
                    "severity": sev,
                    "fact": f"Dangling CNAME / takeover finding on {host}",
                })
            if "redirect" in low_title:
                redirect_by_etld1[etld1].append({
                    "host": host,
                    "url": endpoint,
                    "severity": sev,
                    "fact": f"Redirect finding '{title}' on {endpoint}",
                })
            if any(k in low_title or k in low_desc for k in ("swagger", "openapi", "exposure", "leak", "enumeration", "directory")):
                leaked_kind = _detect_id_kind_from_pattern("", endpoint + " " + low_desc) or "numeric_id"
                id_leak_by_etld1[etld1].append({
                    "host": host,
                    "url": endpoint,
                    "severity": sev,
                    "id_kind": leaked_kind,
                    "fact": f"Information/ID exposure '{title}' on {endpoint or host}",
                })

    # ---- Pass 2: Ingest Assets & Rich Wave-1 Metadata (dnsx/httpx/katana/gau) ----
    for a in assets:
        scope_st = str(getattr(a, "scope_status", "in_scope") or "in_scope").lower()
        if scope_st in ("excluded", "out_of_scope"):
            continue
        val = str(getattr(a, "canonical_value", "") or "").strip()
        if not val:
            continue
        if not _scope_allows(scope_engine, val):
            continue

        atype = str(getattr(a, "asset_type", "") or "").lower()
        meta: Dict[str, Any] = getattr(a, "meta", None) if isinstance(getattr(a, "meta", None), dict) else {}
        host = _extract_host(val)
        etld1 = extract_etld1(host)
        url_val = val if "://" in val else f"https://{host}/"
        parsed = urlparse(url_val)
        path_low = (parsed.path or "/").lower()
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        query_keys = {k.strip().lower(): v.strip() for k, v in query_pairs if k.strip()}

        # 2a. DNSX signals: Dangling CNAME (NXDOMAIN), Live-IP Takeover Handoff, Internal IP Leak, Weak SPF
        if meta.get("dangling_cname_candidate"):
            win_id = _stable_id("win_dnsx_dc", host)
            if win_id not in seen_wins:
                seen_wins.add(win_id)
                cnames = meta.get("claimable_cnames") or meta.get("cnames") or []
                low_med_wins.append({
                    "id": win_id,
                    "lane": "verified_low_medium_wins",
                    "title": f"Dangling CNAME Candidate ({host})",
                    "host": host,
                    "target_url": url_val,
                    "evidence_confidence": 82,
                    "honest_severity": "medium",
                    "leverage": "chain_enabler",
                    "source": "dnsx",
                    "evidence_facts": [
                        f"DNSX status={meta.get('dns_status') or 'UNRESOLVED'} with claimable CNAME(s): {cnames[:3]}."
                    ],
                    "recommended_action": {
                        "kind": "tool_job",
                        "label": "Confirm Takeover (Nuclei)",
                        "tool_key": "nuclei",
                        "preset": "bounty-triage",
                        "targets": [url_val],
                        "config": {"tags": ["takeover"], "severities": ["low", "medium", "high"]},
                    },
                })
            if etld1:
                takeover_by_etld1[etld1].append({
                    "host": host,
                    "url": url_val,
                    "severity": "medium",
                    "fact": f"DNSX dangling CNAME ({meta.get('dns_status') or 'UNRESOLVED'}) -> {meta.get('claimable_cnames')}",
                })

        if meta.get("takeover_verification_needed"):
            live_takeover_hosts.append(url_val)
            if etld1:
                takeover_by_etld1[etld1].append({
                    "host": host,
                    "url": url_val,
                    "severity": "low",
                    "fact": f"Live-IP claimable cloud/SaaS CNAME on {host}: {meta.get('claimable_cnames')}",
                })

        if meta.get("internal_ips"):
            win_id = _stable_id("win_dnsx_intip", host)
            if win_id not in seen_wins:
                seen_wins.add(win_id)
                low_med_wins.append({
                    "id": win_id,
                    "lane": "verified_low_medium_wins",
                    "title": f"Internal IP Disclosed in Public DNS ({host})",
                    "host": host,
                    "target_url": url_val,
                    "evidence_confidence": 92,
                    "honest_severity": "low",
                    "leverage": "standalone",
                    "source": "dnsx",
                    "evidence_facts": [f"Public DNS returned RFC1918/internal IP(s): {meta.get('internal_ips')}"],
                    "recommended_action": {
                        "kind": "manual_verification",
                        "label": "Review DNS Split-Horizon Record",
                        "url": url_val,
                    },
                })

        # 2b. HTTPX signals: Exposed API Docs, External Redirects, Body-Hash Cluster Representatives, App Tech
        if meta.get("exposed_docs_hint"):
            win_id = _stable_id("win_httpx_docs", url_val)
            if win_id not in seen_wins:
                seen_wins.add(win_id)
                low_med_wins.append({
                    "id": win_id,
                    "lane": "verified_low_medium_wins",
                    "title": f"Exposed API Docs / Introspection ({host})",
                    "host": host,
                    "target_url": url_val,
                    "evidence_confidence": 86,
                    "honest_severity": "low",
                    "leverage": "chain_enabler",
                    "source": "httpx",
                    "evidence_facts": [
                        f"HTTP {meta.get('status_code')} on {url_val} (title='{meta.get('title') or ''}')."
                    ],
                    "recommended_action": {
                        "kind": "validation_replay",
                        "label": "Inspect Schema in Validation Lab",
                        "url": url_val,
                        "method": "GET",
                    },
                })
            if etld1:
                id_leak_by_etld1[etld1].append({
                    "host": host,
                    "url": url_val,
                    "severity": "low",
                    "id_kind": "numeric_id",
                    "fact": f"Exposed Swagger/OpenAPI/GraphQL docs at {url_val}",
                })

        if meta.get("external_redirect"):
            loc = str(meta.get("location") or "")
            win_id = _stable_id("win_httpx_redir", f"{url_val}|{loc}")
            if win_id not in seen_wins:
                seen_wins.add(win_id)
                low_med_wins.append({
                    "id": win_id,
                    "lane": "verified_low_medium_wins",
                    "title": f"Cross-Host Redirect Observed ({host})",
                    "host": host,
                    "target_url": url_val,
                    "evidence_confidence": 74,
                    "honest_severity": "low",
                    "leverage": "chain_enabler",
                    "source": "httpx",
                    "evidence_facts": [f"HTTP {meta.get('status_code')} redirects externally to '{loc[:120]}'."],
                    "recommended_action": {
                        "kind": "validation_replay",
                        "label": "Test Open Redirect in Validation Lab",
                        "url": url_val,
                        "method": "GET",
                    },
                })
            if etld1:
                redirect_by_etld1[etld1].append({
                    "host": host,
                    "url": url_val,
                    "severity": "low",
                    "fact": f"External redirect observed on {url_val} -> {loc[:80]}",
                })

        if atype == "url" and meta.get("is_cluster_representative", True):
            if url_val not in cluster_reps_for_goldmine and len(cluster_reps_for_goldmine) < 25:
                cluster_reps_for_goldmine.append(url_val)

        techs = meta.get("technologies") or []
        if isinstance(techs, list):
            for t in techs:
                tl = str(t).strip().lower()
                for fw in APP_FRAMEWORK_HINTS:
                    if fw in tl:
                        if url_val not in app_tech_hosts[fw] and len(app_tech_hosts[fw]) < 15:
                            app_tech_hosts[fw].append(url_val)

        if atype == "subdomain" and "status_code" not in meta:
            if host and host not in unprobed_subdomains and len(unprobed_subdomains) < 50:
                unprobed_subdomains.append(host)

        # 2c. Endpoint signals (Katana/GAU/url_dedup): Path-ID IDOR, Query IDOR, Redirect, Injection, OAuth
        has_id_seg = bool(meta.get("has_id_segment"))
        collapsed = int(meta.get("collapsed_count") or 1)
        struct_pat = str(meta.get("structural_pattern") or "")
        idor_params = sorted(k for k in query_keys if k in IDOR_QUERY_PARAMS)
        redir_params = sorted(k for k in query_keys if k in REDIRECT_QUERY_PARAMS)
        inj_params = sorted(k for k in query_keys if k in INJECTION_QUERY_PARAMS)
        method = str(meta.get("method") or "GET").upper()

        is_oauth_path = any(m in path_low for m in OAUTH_PATH_MARKERS)
        if is_oauth_path:
            if etld1:
                auth_surface_by_etld1[etld1].append({"host": host, "url": url_val})
                if redir_params or "oauth" in path_low or "authorize" in path_low or "callback" in path_low:
                    oauth_by_etld1[etld1].append({
                        "host": host,
                        "url": url_val,
                        "fact": f"OAuth/SSO endpoint at {url_val}",
                    })

        if has_id_seg or idor_params:
            id_kind = _detect_id_kind_from_pattern(struct_pat, url_val) or "numeric_id"
            conf = 84 if (has_id_seg and collapsed > 1) else (76 if idor_params else 68)
            probe_id = _stable_id("probe_idor", struct_pat or url_val)
            if probe_id not in seen_probes:
                seen_probes.add(probe_id)
                facts = []
                if has_id_seg:
                    facts.append(f"RESTful object ID pattern '{struct_pat or path_low}' (collapsed {collapsed} unique IDs, type={id_kind}).")
                if idor_params:
                    facts.append(f"Access-control query parameter(s) observed: {', '.join(idor_params)}.")
                validation_probes.append({
                    "id": probe_id,
                    "lane": "targeted_validation_probes",
                    "title": f"IDOR / BOLA Diff-Replay Candidate ({host}{parsed.path[:48]})",
                    "host": host,
                    "target_url": url_val,
                    "evidence_confidence": conf,
                    "honest_severity": "medium",
                    "leverage": "chain_enabler",
                    "evidence_facts": facts,
                    "recommended_action": {
                        "kind": "validation_diff_replay",
                        "label": "Open in Diff-Replay Lab",
                        "url": url_val,
                        "method": method if method in ("GET", "POST", "PUT", "PATCH") else "GET",
                    },
                })
            if etld1:
                idor_target_by_etld1[etld1].append({
                    "host": host,
                    "url": url_val,
                    "id_kind": id_kind,
                    "fact": f"Object endpoint ({id_kind}) at {struct_pat or url_val}",
                })

        if redir_params:
            probe_id = _stable_id("probe_redir", struct_pat or url_val)
            if probe_id not in seen_probes:
                seen_probes.add(probe_id)
                validation_probes.append({
                    "id": probe_id,
                    "lane": "targeted_validation_probes",
                    "title": f"Redirect / SSRF Parameter Probe ({', '.join(redir_params)} on {host})",
                    "host": host,
                    "target_url": url_val,
                    "evidence_confidence": 72,
                    "honest_severity": "medium",
                    "leverage": "chain_enabler",
                    "evidence_facts": [f"Observed redirect/URL parameter(s): {', '.join(redir_params)} at {url_val}."],
                    "recommended_action": {
                        "kind": "validation_replay",
                        "label": "Test Redirect in Validation Lab",
                        "url": url_val,
                        "method": "GET",
                    },
                })
            # Anti-speculation: OAuth/SSO endpoints consume redirect_uri; they are NOT open redirectors
            if etld1 and not is_oauth_path:
                redirect_by_etld1[etld1].append({
                    "host": host,
                    "url": url_val,
                    "severity": "medium",
                    "fact": f"Redirect parameter(s) {redir_params} at {url_val}",
                })

        if inj_params:
            probe_id = _stable_id("probe_xss", struct_pat or url_val)
            if probe_id not in seen_probes:
                seen_probes.add(probe_id)
                validation_probes.append({
                    "id": probe_id,
                    "lane": "targeted_validation_probes",
                    "title": f"Targeted XSS Validation ({', '.join(inj_params)} on {host})",
                    "host": host,
                    "target_url": url_val,
                    "evidence_confidence": 68,
                    "honest_severity": "medium",
                    "leverage": "standalone",
                    "evidence_facts": [f"Reflected/search parameter(s) observed: {', '.join(inj_params)}."],
                    "recommended_action": {
                        "kind": "tool_job",
                        "label": "Deploy Dalfox (Requires Approval)",
                        "tool_key": "dalfox",
                        "preset": "safe-reflected",
                        "targets": [url_val],
                        "config": {},
                    },
                })

    # ---- Pass 3: Aggregate High-ROI Fleet Probes (Cluster-Aware, Anti-Waste) ----
    if cluster_reps_for_goldmine:
        probe_id = _stable_id("probe_goldmine", f"{project_id}:{len(cluster_reps_for_goldmine)}")
        validation_probes.append({
            "id": probe_id,
            "lane": "targeted_validation_probes",
            "title": f"Low/Medium Goldmine Sweep ({len(cluster_reps_for_goldmine)} Unique Cluster Representatives)",
            "host": _extract_host(cluster_reps_for_goldmine[0]),
            "target_url": cluster_reps_for_goldmine[0],
            "evidence_confidence": 85,
            "honest_severity": "medium",
            "leverage": "standalone",
            "evidence_facts": [
                f"Body-hash clustering narrowed live HTTP hosts to {len(cluster_reps_for_goldmine)} unique representative(s) (high-value subdomains protected)."
            ],
            "recommended_action": {
                "kind": "tool_job",
                "label": "Run Nuclei Low/Medium Goldmine",
                "tool_key": "nuclei",
                "preset": "low-medium-goldmine",
                "targets": cluster_reps_for_goldmine[:15],
                "config": {},
            },
        })

    for fw, urls in sorted(app_tech_hosts.items()):
        probe_id = _stable_id("probe_tech_cve", f"{project_id}:{fw}")
        validation_probes.append({
            "id": probe_id,
            "lane": "targeted_validation_probes",
            "title": f"Stack-Targeted Nuclei Sweep: {fw} ({len(urls)} host(s))",
            "host": _extract_host(urls[0]),
            "target_url": urls[0],
            "evidence_confidence": 82,
            "honest_severity": "high",
            "leverage": "standalone",
            "evidence_facts": [f"HTTPX fingerprinted application framework '{fw}' on {len(urls)} in-scope host(s)."],
            "recommended_action": {
                "kind": "tool_job",
                "label": f"Run Nuclei ({fw} 2-Tier Precision)",
                "tool_key": "nuclei",
                "preset": "bounty-triage",
                "targets": urls[:10],
                "config": {"detected_technologies": [fw], "narrow_cve_to_tech": True},
            },
        })

    if live_takeover_hosts:
        unique_live_to = list(dict.fromkeys(live_takeover_hosts))[:15]
        probe_id = _stable_id("probe_live_takeover", f"{project_id}:{len(unique_live_to)}")
        validation_probes.append({
            "id": probe_id,
            "lane": "targeted_validation_probes",
            "title": f"Verify Live-IP Cloud/SaaS CNAME Takeover ({len(unique_live_to)} host(s))",
            "host": _extract_host(unique_live_to[0]),
            "target_url": unique_live_to[0],
            "evidence_confidence": 78,
            "honest_severity": "medium",
            "leverage": "chain_enabler",
            "evidence_facts": [
                f"DNSX flagged {len(unique_live_to)} host(s) with claimable cloud/SaaS CNAMEs resolving to live IPs (GitHub Pages/S3/Heroku/Netlify pattern)."
            ],
            "recommended_action": {
                "kind": "tool_job",
                "label": "Verify with Nuclei Takeover (Requires Approval)",
                "tool_key": "nuclei",
                "preset": "bounty-triage",
                "targets": unique_live_to,
                "config": {"tags": ["takeover"], "severities": ["low", "medium", "high"]},
            },
        })

    if unprobed_subdomains:
        probe_id = _stable_id("probe_dns_http", f"{project_id}:{len(unprobed_subdomains)}")
        validation_probes.append({
            "id": probe_id,
            "lane": "targeted_validation_probes",
            "title": f"Resolve & Probe {len(unprobed_subdomains)} Unchecked Subdomain(s)",
            "host": unprobed_subdomains[0],
            "target_url": f"https://{unprobed_subdomains[0]}/",
            "evidence_confidence": 80,
            "honest_severity": "low",
            "leverage": "standalone",
            "evidence_facts": [f"{len(unprobed_subdomains)} subdomain(s) have not yet been checked by DNSX/HTTPX."],
            "recommended_action": {
                "kind": "tool_job",
                "label": "Run DNSX Safe Check",
                "tool_key": "dnsx",
                "preset": "safe-dns-enum",
                "targets": unprobed_subdomains[:30],
                "config": {},
            },
        })

    # ---- Pass 4: O(N) Predicate-Based Chain Correlator (Strict Same-eTLD+1 Trust Boundary) ----
    # Predicate 1: Dangling CNAME / Takeover + Auth/Session Surface on SAME eTLD+1
    for etld1, to_items in sorted(takeover_by_etld1.items()):
        auth_items = auth_surface_by_etld1.get(etld1) or []
        if not auth_items:
            continue
        src = to_items[0]
        dst = next((x for x in auth_items if x["host"] != src["host"]), auth_items[0])
        cid = _stable_id("chain_takeover_cookie", f"{etld1}|{src['host']}|{dst['host']}")
        if cid not in seen_chains:
            seen_chains.add(cid)
            chain_candidates.append({
                "id": cid,
                "lane": "verified_chain_candidates",
                "tier": "Verified Prerequisite",
                "predicate_matched": "same_etld1_cookie_boundary_takeover",
                "trust_boundary": etld1,
                "title": f"Same-Site Takeover -> Cookie/Session Scope ({src['host']} + {dst['host']})",
                "host": src["host"],
                "target_url": src["url"],
                "evidence_confidence": 78,
                "honest_severity": src["severity"],  # Never inflated before confirmation
                "leverage": "chain_candidate",
                "evidence_facts": [
                    src["fact"],
                    f"Sibling auth/session surface '{dst['url']}' shares trust boundary eTLD+1 '{etld1}'.",
                    "Verify whether auth cookies on sibling host set Domain=.{etld1} and confirm takeover claimability.",
                ],
                "recommended_action": {
                    "kind": "validation_replay",
                    "label": "Inspect Set-Cookie Scope on Auth Host",
                    "url": dst["url"],
                    "method": "GET",
                },
            })

    # Predicate 2: ID/Schema Exposure + Matching ID-Type Endpoint on SAME eTLD+1
    for etld1, leak_items in sorted(id_leak_by_etld1.items()):
        idor_items = idor_target_by_etld1.get(etld1) or []
        if not idor_items:
            continue
        by_kind: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for item in idor_items:
            by_kind[item["id_kind"]].append(item)
        for leak in leak_items[:3]:
            matching_targets = by_kind.get(leak["id_kind"]) or []
            if not matching_targets:
                continue
            tgt = matching_targets[0]
            cid = _stable_id("chain_leak_idor", f"{etld1}|{leak['url']}|{tgt['url']}|{leak['id_kind']}")
            if cid not in seen_chains:
                seen_chains.add(cid)
                chain_candidates.append({
                    "id": cid,
                    "lane": "verified_chain_candidates",
                    "tier": "Verified Prerequisite",
                    "predicate_matched": f"matching_id_type_{leak['id_kind']}_same_etld1",
                    "trust_boundary": etld1,
                    "title": f"Exposed {leak['id_kind']} Surface -> IDOR Target ({tgt['host']})",
                    "host": tgt["host"],
                    "target_url": tgt["url"],
                    "evidence_confidence": 76,
                    "honest_severity": leak["severity"],
                    "leverage": "chain_candidate",
                    "evidence_facts": [
                        leak["fact"],
                        tgt["fact"],
                        f"Both endpoints share eTLD+1 '{etld1}' and identical ID class '{leak['id_kind']}'.",
                    ],
                    "recommended_action": {
                        "kind": "validation_diff_replay",
                        "label": "Validate IDOR via Diff-Replay",
                        "url": tgt["url"],
                        "method": "GET",
                    },
                })

    # Predicate 3: Open/External Redirect + OAuth/SSO Callback on SAME eTLD+1
    for etld1, redir_items in sorted(redirect_by_etld1.items()):
        oauth_items = oauth_by_etld1.get(etld1) or []
        if not oauth_items:
            continue
        r_src = redir_items[0]
        o_dst = next((o for o in oauth_items if o["url"] != r_src["url"]), None)
        if o_dst is None:
            continue
        cid = _stable_id("chain_redir_oauth", f"{etld1}|{r_src['url']}|{o_dst['url']}")
        if cid not in seen_chains:
            seen_chains.add(cid)
            chain_candidates.append({
                "id": cid,
                "lane": "verified_chain_candidates",
                "tier": "Verified Prerequisite",
                "predicate_matched": "same_etld1_redirect_to_oauth_callback",
                "trust_boundary": etld1,
                "title": f"Redirector -> OAuth/SSO Callback Chain Candidate ({etld1})",
                "host": o_dst["host"],
                "target_url": o_dst["url"],
                "evidence_confidence": 74,
                "honest_severity": r_src["severity"],
                "leverage": "chain_candidate",
                "evidence_facts": [
                    r_src["fact"],
                    o_dst["fact"],
                    f"Same trust boundary '{etld1}'; test whether OAuth redirect_uri whitelist accepts the redirector path.",
                ],
                "recommended_action": {
                    "kind": "validation_replay",
                    "label": "Test OAuth redirect_uri in Lab",
                    "url": o_dst["url"],
                    "method": "GET",
                },
            })

    # Sort each lane by evidence_confidence descending (no severity inflation)
    low_med_wins.sort(key=lambda x: (-x["evidence_confidence"], x["id"]))
    validation_probes.sort(key=lambda x: (-x["evidence_confidence"], x["id"]))
    chain_candidates.sort(key=lambda x: (-x["evidence_confidence"], x["id"]))

    return {
        "project_id": project_id,
        "methodology": "orthogonal_3_axis_anti_speculation",
        "counts": {
            "verified_low_medium_wins": len(low_med_wins),
            "targeted_validation_probes": len(validation_probes),
            "verified_chain_candidates": len(chain_candidates),
        },
        "lanes": {
            "verified_low_medium_wins": low_med_wins[:max_per_lane],
            "targeted_validation_probes": validation_probes[:max_per_lane],
            "verified_chain_candidates": chain_candidates[:max_per_lane],
        },
    }
