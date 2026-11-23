"""
Controlled PoC / Validation Lab Service (v1.0.2 Hardened)
Executes single, non-destructive HTTP replay requests strictly gated by ScopeEngine.
- Validates destination + every redirect hop against ScopeEngine (blocks SSRF/out-of-scope redirects).
- Streams response body with a strict byte cap (256 KB) to prevent OOM on oversized responses.
- Automatically redacts tokens, cookies, API keys, and passwords before returning/saving evidence.
"""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any, Dict, Optional

import httpx
from packages.scope_engine.engine import ScopeEngine
from packages.tool_adapters.base import redact_sensitive

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"}
MAX_RESPONSE_BYTES = 262_144  # 256 KB hard cap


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
    clean_headers.setdefault("User-Agent", "POLEAXE-ValidationLab/1.0.2 (Authorized-Assessment)")

    chunks = bytearray()
    truncated = False
    with httpx.Client(follow_redirects=False, timeout=timeout_seconds, verify=True) as client:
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
        "resolved_ips": check.resolved_ips,
        "status_code": status_code,
        "elapsed_ms": elapsed_ms,
        "response_truncated": truncated,
        "redirect_check": redirect_scope_status,
        "sanitized_request": redact_sensitive(req_dump),
        "sanitized_response": redact_sensitive(resp_dump),
    }
