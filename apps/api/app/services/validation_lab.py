"""
Controlled PoC / Validation Lab Service (v1.0.5 Hardened)
Executes single, non-destructive HTTP replay requests strictly gated by ScopeEngine.
- Pins socket connection directly to ScopeEngine-validated IP (prevents TOCTOU DNS rebinding SSRF).
- Validates destination + every redirect hop against ScopeEngine (blocks SSRF/out-of-scope redirects).
- Streams response body with a strict byte cap (256 KB) to prevent OOM on oversized responses.
- Automatically redacts tokens, cookies, API keys, and passwords before returning/saving evidence.
"""
from __future__ import annotations
import ipaddress
import socket
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpcore
import httpx
from packages.scope_engine.engine import ScopeBlockedError, ScopeEngine, is_ip_blocked
from packages.tool_adapters.base import redact_sensitive

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"}
MAX_RESPONSE_BYTES = 262_144  # 256 KB hard cap


class _ScopePinnedTransport(httpx.BaseTransport):
    """Connects directly to a ScopeEngine-validated IP while preserving Host header and TLS SNI."""

    def __init__(
        self,
        scope_engine: ScopeEngine,
        pinned_ips: List[str],
        host: str,
        timeout: float = 10.0,
        verify: bool = True,
    ) -> None:
        self._scope_engine = scope_engine
        self._pinned_ips = list(pinned_ips)
        self._host = host
        self._timeout = timeout
        self._pool = httpcore.ConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=verify),
            max_connections=4,
            keepalive_expiry=5.0,
        )

    def _resolve_and_verify_ip(self, host: str, port: int) -> str:
        if self._pinned_ips:
            return self._pinned_ips[0]

        try:
            ipaddress.ip_address(host)
            candidates = [host]
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
            except socket.gaierror as exc:
                raise ScopeBlockedError(f"DNS resolution failed (fail-closed): {exc}") from exc
            candidates = list(dict.fromkeys(info[4][0] for info in infos))

        if not candidates:
            raise ScopeBlockedError(f"No IP resolved for host '{host}' (fail-closed).")

        for ip_str in candidates:
            blocked, reason = is_ip_blocked(
                ip_str,
                allow_private=self._scope_engine.allow_private_lab,
                allowed_lab_cidrs=self._scope_engine.allowed_lab_cidrs,
            )
            if blocked:
                raise ScopeBlockedError(f"Resolved IP blocked: {reason}")

        self._pinned_ips = candidates
        return candidates[0]

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        scheme = request.url.scheme.lower()
        default_port = 443 if scheme == "https" else 80
        port = request.url.port or default_port
        host = (request.url.host or self._host).lower().rstrip(".")
        pinned_ip = self._resolve_and_verify_ip(host, port)

        host_display = f"[{host}]" if ":" in host else host
        host_header = host_display if port == default_port else f"{host_display}:{port}"
        headers = [(k, v) for k, v in request.headers.raw if k.lower() != b"host"]
        headers.insert(0, (b"host", host_header.encode("ascii")))

        core_url = httpcore.URL(
            scheme=scheme.encode("ascii"),
            host=pinned_ip.encode("ascii"),
            port=port,
            target=request.url.raw_path,
        )
        extensions = dict(request.extensions)
        extensions["sni_hostname"] = host
        extensions.setdefault(
            "timeout",
            {"connect": self._timeout, "read": self._timeout, "write": self._timeout, "pool": self._timeout},
        )
        core_req = httpcore.Request(
            method=request.method.encode("ascii"),
            url=core_url,
            headers=headers,
            content=request.stream,
            extensions=extensions,
        )
        core_resp = self._pool.handle_request(core_req)
        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=core_resp.stream,
            extensions=core_resp.extensions,
            request=request,
        )

    def close(self) -> None:
        self._pool.close()


def execute_controlled_replay(
    scope_engine: ScopeEngine,
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    body: str = "",
    timeout_seconds: int = 10,
) -> Dict[str, Any]:
    method = method.upper().strip()
    if method not in ALLOWED_METHODS:
        raise ValueError(f"HTTP method '{method}' is not allowed in Controlled Validation Lab.")

    check = scope_engine.assert_allowed(url)

    clean_headers = {str(k): str(v) for k, v in (headers or {}).items()}
    clean_headers.setdefault("User-Agent", "POLEAXE-ValidationLab/1.0.6 (Authorized-Assessment)")

    pinned_transport = _ScopePinnedTransport(
        scope_engine=scope_engine,
        pinned_ips=check.resolved_ips,
        host=check.normalized_host,
        timeout=float(timeout_seconds),
        verify=True,
    )

    chunks = bytearray()
    truncated = False
    with httpx.Client(
        transport=pinned_transport,
        follow_redirects=False,
        timeout=timeout_seconds,
        trust_env=False,
    ) as client:
        with client.stream(
            method=method,
            url=url,
            headers=clean_headers,
            content=body.encode("utf-8") if body else None,
        ) as resp:
            status_code = resp.status_code
            reason_phrase = resp.reason_phrase
            http_version = resp.http_version
            resp_headers = dict(resp.headers)
            resp_url = resp.url
            is_redirect = resp.is_redirect
            for chunk in resp.iter_bytes(chunk_size=8192):
                remaining = MAX_RESPONSE_BYTES - len(chunks)
                if remaining <= 0:
                    truncated = True
                    break
                if len(chunk) > remaining:
                    chunks.extend(chunk[:remaining])
                    truncated = True
                    break
                chunks.extend(chunk)
            elapsed_ms = round(resp.elapsed.total_seconds() * 1000, 2)

    redirect_target = resp_headers.get("location") or resp_headers.get("Location")
    redirect_scope_status = None
    if redirect_target and is_redirect:
        abs_redirect = str(resp_url.join(redirect_target))
        r_check = scope_engine.validate(abs_redirect)
        redirect_scope_status = {
            "location": abs_redirect,
            "in_scope": r_check.allowed,
            "reason": r_check.reason,
        }

    req_dump = f"{method} {url} HTTP/1.1\n" + "\n".join(f"{k}: {v}" for k, v in clean_headers.items())
    if body:
        req_dump += f"\n\n{body}"

    resp_body = bytes(chunks).decode("utf-8", errors="replace")[:16000]
    if truncated:
        resp_body += "\n[... response truncated at 256 KB safety limit ...]"

    resp_dump = f"HTTP/{http_version} {status_code} {reason_phrase}\n" + "\n".join(
        f"{k}: {v}" for k, v in resp_headers.items()
    ) + f"\n\n{resp_body}"

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "validated_rule": check.matched_rule,
        "resolved_ips": pinned_transport._pinned_ips or check.resolved_ips,
        "status_code": status_code,
        "elapsed_ms": elapsed_ms,
        "response_truncated": truncated,
        "redirect_check": redirect_scope_status,
        "sanitized_request": redact_sensitive(req_dump),
        "sanitized_response": redact_sensitive(resp_dump),
    }
