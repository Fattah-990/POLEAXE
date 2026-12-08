from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Iterable
from urllib.parse import urlparse


# Active HTTP/HTTPS tools that directly hit target scope hosts and honor HTTP_PROXY/HTTPS_PROXY.
EGRESS_ROUTED_TOOLS = frozenset(
    {
        "httpx",
        "httpx_probe",
        "nuclei",
        "ffuf",
        "katana",
        "dalfox",
        "sqlmap_limited",
    }
)

# Passive OSINT tools routed through egress-gateway in passive_intel mode
# (allows public OSINT APIs, blocks all RFC1918/loopback/metadata IPs & target scope hosts).
PASSIVE_INTEL_TOOLS = frozenset({"subfinder"})


class EgressGatewayError(RuntimeError):
    """Raised when fail-closed egress session registration fails while EGRESS_REQUIRED is active."""


def _egress_control_url() -> str:
    return os.environ.get("EGRESS_CONTROL_URL", "").strip().rstrip("/")


def _egress_proxy_url() -> str:
    return os.environ.get("EGRESS_PROXY_URL", "").strip().rstrip("/")


def _egress_required() -> bool:
    return os.environ.get("EGRESS_REQUIRED", "true").strip().lower() in ("1", "true", "yes", "on")


def _extract_host_and_port(raw: str) -> tuple[str, int | None]:
    val = (raw or "").strip().lower()
    if not val:
        return "", None
    if "://" in val:
        parsed = urlparse(val)
        return (parsed.hostname or "").strip().rstrip("."), parsed.port
    val = val.split("/", 1)[0].strip()
    if val.startswith("[") and "]" in val:
        host_part, rest = val[1:].split("]", 1)
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else None
        return host_part.rstrip("."), port
    if val.count(":") == 1:
        host_part, port_part = val.split(":", 1)
        if port_part.isdigit():
            return host_part.rstrip("."), int(port_part)
    return val.rstrip("."), None


def _scope_value_to_regex(raw: str) -> tuple[str | None, int | None]:
    val = (raw or "").strip().lower()
    if not val:
        return None, None
    if "/" in val and "://" not in val:
        try:
            net = ipaddress.ip_network(val, strict=False)
            if net.num_addresses == 1:
                return re.escape(str(net.network_address)), None
            return None, None
        except ValueError:
            pass

    host, port = _extract_host_and_port(val)
    if not host:
        return None, port
    if host.startswith("*."):
        base = host[2:].lstrip(".")
        if not base:
            return None, port
        return rf".+\.{re.escape(base)}", port
    return re.escape(host), port


def build_egress_session_payload(
    job_id: str,
    project_id: str,
    scopes: Iterable[Any],
    targets: Iterable[str],
    validated_cfg: dict[str, Any] | None = None,
    allow_private_lab: bool = False,
    allowed_lab_cidrs: str = "",
    mode: str = "target_scope",
) -> dict[str, Any]:
    include_patterns: list[str] = []
    exclude_patterns: list[str] = []
    exclude_cidrs: list[str] = []
    allowed_ports: set[int] = {80, 443}
    lab_cidrs: list[str] = []

    if mode == "passive_intel":
        # Guarantee passive OSINT tools NEVER directly touch in-scope target hosts or private/lab CIDRs
        for s in scopes:
            raw_val = str(getattr(s, "value", "") or "").strip()
            entry_type = str(getattr(s, "entry_type", "") or "").strip().lower()
            pat, _ = _scope_value_to_regex(raw_val)
            if pat and pat not in exclude_patterns:
                exclude_patterns.append(pat)
            if entry_type == "domain" and raw_val and not raw_val.startswith("*."):
                host_only, _ = _extract_host_and_port(raw_val)
                if host_only:
                    sub_pat = rf".+\.{re.escape(host_only)}"
                    if sub_pat not in exclude_patterns:
                        exclude_patterns.append(sub_pat)
        for t in targets:
            host, _ = _extract_host_and_port(str(t))
            if host:
                for p in (re.escape(host), rf".+\.{re.escape(host)}"):
                    if p not in exclude_patterns:
                        exclude_patterns.append(p)
        return {
            "job_id": job_id,
            "project_id": project_id,
            "scope_snapshot_id": f"project-{project_id}",
            "include_host_patterns": [],
            "exclude_host_patterns": exclude_patterns,
            "exclude_cidrs": exclude_cidrs,
            "allowed_ports": [80, 443],
            "project_lab_cidrs": [],
            "per_host_rate_limit_req_per_sec": 60.0,
            "mode": "passive_intel",
        }

    if allow_private_lab and allowed_lab_cidrs:
        for item in allowed_lab_cidrs.split(","):
            cidr = item.strip()
            if cidr:
                lab_cidrs.append(cidr)

    for s in scopes:
        raw_val = str(getattr(s, "value", "") or "").strip()
        entry_type = str(getattr(s, "entry_type", "") or "").strip().lower()
        is_inc = bool(getattr(s, "is_inclusion", True))
        if not raw_val:
            continue

        scope_ports = getattr(s, "ports", None)
        if is_inc and isinstance(scope_ports, (list, tuple, set)):
            for sp in scope_ports:
                if isinstance(sp, int) and 1 <= sp <= 65535:
                    allowed_ports.add(sp)

        if "/" in raw_val and "://" not in raw_val:
            try:
                net = ipaddress.ip_network(raw_val, strict=False)
                if not is_inc:
                    if str(net) not in exclude_cidrs:
                        exclude_cidrs.append(str(net))
                elif allow_private_lab and net.is_private and str(net) not in lab_cidrs:
                    lab_cidrs.append(str(net))
            except ValueError:
                pass

        pat, port = _scope_value_to_regex(raw_val)
        if port:
            allowed_ports.add(port)
        if pat:
            target_list = include_patterns if is_inc else exclude_patterns
            if pat not in target_list:
                target_list.append(pat)
            if entry_type == "domain" and not raw_val.startswith("*."):
                host_only, _ = _extract_host_and_port(raw_val)
                if host_only:
                    sub_pat = rf".+\.{re.escape(host_only)}"
                    if sub_pat not in target_list:
                        target_list.append(sub_pat)

    for t in targets:
        host, port = _extract_host_and_port(str(t))
        if port:
            allowed_ports.add(port)
        if host:
            pat = re.escape(host)
            if pat not in include_patterns:
                include_patterns.append(pat)

    cfg = validated_cfg or {}
    raw_rate = cfg.get("rate_limit") or cfg.get("rate") or 25
    try:
        req_rate = float(raw_rate)
    except (TypeError, ValueError):
        req_rate = 25.0
    egress_rate = min(200.0, max(25.0, req_rate * 2.0))

    return {
        "job_id": job_id,
        "project_id": project_id,
        "scope_snapshot_id": f"project-{project_id}",
        "include_host_patterns": include_patterns,
        "exclude_host_patterns": exclude_patterns,
        "exclude_cidrs": exclude_cidrs,
        "allowed_ports": sorted(allowed_ports),
        "project_lab_cidrs": lab_cidrs,
        "per_host_rate_limit_req_per_sec": egress_rate,
        "mode": "target_scope",
    }


def _build_authenticated_proxy_url(proxy_url: str, job_id: str) -> str:
    parsed = urlparse(proxy_url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or "egress-gateway"
    port = parsed.port or 8080
    return f"{scheme}://{job_id}:poleaxe@{host}:{port}"


def _egress_control_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    headers = dict(extra or {})
    secret = os.environ.get("EGRESS_CONTROL_SECRET", "").strip()
    if secret:
        headers["X-Egress-Control-Secret"] = secret
    return headers


def register_egress_session(
    job_id: str,
    project_id: str,
    tool_key: str,
    scopes: Iterable[Any],
    targets: Iterable[str],
    validated_cfg: dict[str, Any] | None = None,
    allow_private_lab: bool = False,
    allowed_lab_cidrs: str = "",
) -> dict[str, str]:
    tkey = (tool_key or "").strip().lower()
    if tkey in EGRESS_ROUTED_TOOLS:
        mode = "target_scope"
    elif tkey in PASSIVE_INTEL_TOOLS:
        mode = "passive_intel"
    else:
        return {}

    control_url = _egress_control_url()
    proxy_url = _egress_proxy_url()
    if not control_url or not proxy_url:
        if _egress_required():
            raise EgressGatewayError(
                "Fail-closed: EGRESS_REQUIRED=true but EGRESS_CONTROL_URL or EGRESS_PROXY_URL is not configured."
            )
        return {}

    payload = build_egress_session_payload(
        job_id=job_id,
        project_id=project_id,
        scopes=scopes,
        targets=targets,
        validated_cfg=validated_cfg,
        allow_private_lab=allow_private_lab,
        allowed_lab_cidrs=allowed_lab_cidrs,
        mode=mode,
    )
    req = urllib.request.Request(
        f"{control_url}/internal/egress/sessions",
        data=json.dumps(payload).encode("utf-8"),
        headers=_egress_control_headers({"Content-Type": "application/json"}),
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            if resp.status >= 400:
                raise EgressGatewayError(f"Egress Gateway rejected session registration (HTTP {resp.status})")
    except Exception as exc:
        if _egress_required():
            raise EgressGatewayError(f"Fail-closed: unable to register Egress Gateway session: {exc}") from exc
        return {}

    auth_proxy = _build_authenticated_proxy_url(proxy_url, job_id)
    no_proxy = "localhost,127.0.0.1,api,postgres,redis,egress-gateway"
    return {
        "HTTP_PROXY": auth_proxy,
        "HTTPS_PROXY": auth_proxy,
        "http_proxy": auth_proxy,
        "https_proxy": auth_proxy,
        "NO_PROXY": no_proxy,
        "no_proxy": no_proxy,
    }


def get_egress_telemetry(job_id: str) -> dict[str, int] | None:
    control_url = _egress_control_url()
    if not control_url or not job_id:
        return None
    req = urllib.request.Request(
        f"{control_url}/internal/egress/sessions/{job_id}/telemetry",
        headers=_egress_control_headers(),
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            if resp.status >= 400:
                return None
            data = json.loads(resp.read().decode("utf-8"))
            tel = data.get("l4_telemetry")
            return tel if isinstance(tel, dict) else None
    except Exception:
        return None


def revoke_egress_session_with_telemetry(job_id: str) -> tuple[bool, dict[str, int]]:
    control_url = _egress_control_url()
    if not control_url or not job_id:
        return False, {}
    req = urllib.request.Request(
        f"{control_url}/internal/egress/sessions/{job_id}",
        headers=_egress_control_headers(),
        method="DELETE",
    )
    try:
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            body = resp.read().decode("utf-8", errors="ignore")
            tel: dict[str, int] = {}
            if body:
                try:
                    parsed = json.loads(body)
                    if isinstance(parsed.get("l4_telemetry"), dict):
                        tel = parsed["l4_telemetry"]
                except json.JSONDecodeError:
                    pass
            return resp.status < 400, tel
    except Exception:
        return False, {}


def revoke_egress_session(job_id: str) -> bool:
    ok, _ = revoke_egress_session_with_telemetry(job_id)
    return ok
