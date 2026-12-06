"""
Controlled PoC / Validation Lab Service (v1.0.7 Hardened)
Executes single, non-destructive HTTP replay and Differential Auth Replay Matrix strictly gated by ScopeEngine.
- Pins socket connection directly to ScopeEngine-validated IP with IPv4-first fallback (prevents TOCTOU DNS rebinding SSRF).
- Allows percent-encoded CRLF/null-byte test payloads inside authorized scope while rejecting raw CR/LF/NUL injection.
- Streams response body with a strict byte cap (256 KB) to prevent OOM on oversized responses.
- Generates triage-ready Redacted cURL PoCs and automates IDOR/BOLA/Broken-Auth differential analysis.
"""
from __future__ import annotations

import difflib
import ipaddress
import json
import re
import shlex
import socket
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

import httpcore
import httpx
from packages.scope_engine.engine import ScopeBlockedError, ScopeEngine, is_ip_blocked
from packages.tool_adapters.base import redact_sensitive

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"}
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH"}
MAX_RESPONSE_BYTES = 262_144  # 256 KB hard cap
MAX_PREVIEW_CHARS = 16_000

AUTH_HEADER_NAMES = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
}

VOLATILE_JSON_KEYS = {
    "timestamp",
    "ts",
    "time",
    "date",
    "created_at",
    "updated_at",
    "expires_at",
    "request_id",
    "trace_id",
    "correlation_id",
    "nonce",
    "csrf_token",
    "xsrf_token",
    "etag",
    "server_time",
}

SENSITIVE_JSON_KEYS = {
    "email",
    "phone",
    "mobile",
    "address",
    "ssn",
    "national_id",
    "passport",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "secret",
    "password_hash",
    "balance",
    "credit_card",
    "iban",
    "account_number",
    "dob",
    "date_of_birth",
    "role",
    "permissions",
    "private_key",
    "mfa_secret",
}


def _validate_clean_headers(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    clean: Dict[str, str] = {}
    for k, v in (headers or {}).items():
        ks, vs = str(k).strip(), str(v).strip()
        if not ks or any(ch in ks or ch in vs for ch in ("\r", "\n", "\x00")):
            raise ValueError("HTTP headers must not contain CR, LF, or NUL characters.")
        clean[ks] = vs
    return clean


def _order_ipv4_first(ips: Iterable[str]) -> List[str]:
    unique = list(dict.fromkeys(str(ip).strip() for ip in ips if str(ip).strip()))
    v4 = [ip for ip in unique if ":" not in ip]
    v6 = [ip for ip in unique if ":" in ip]
    return v4 + v6


def build_redacted_curl(
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    body: str = "",
    extra_secrets: Optional[Iterable[str]] = None,
) -> str:
    """Build a sanitized, copy-pasteable cURL PoC command with secrets redacted."""
    parts = ["curl", "-i", "-sS", "-X", method.upper()]
    for k, v in (headers or {}).items():
        redacted_hdr = redact_sensitive(f"{k}: {v}", extra_secrets)
        parts.extend(["-H", shlex.quote(redacted_hdr)])
    if body:
        redacted_body = redact_sensitive(body[:4096], extra_secrets)
        parts.extend(["--data-raw", shlex.quote(redacted_body)])
    parts.append(shlex.quote(redact_sensitive(url, extra_secrets)))
    return " ".join(parts)


class _ScopePinnedTransport(httpx.BaseTransport):
    """Connects directly to ScopeEngine-validated IPs (IPv4-first fallback) while preserving Host & TLS SNI."""

    def __init__(
        self,
        scope_engine: ScopeEngine,
        pinned_ips: List[str],
        host: str,
        timeout: float = 10.0,
        verify: bool = True,
    ) -> None:
        self._scope_engine = scope_engine
        self._pinned_ips = _order_ipv4_first(pinned_ips)
        self._host = host
        self._timeout = timeout
        self._pool = httpcore.ConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=verify),
            max_connections=4,
            keepalive_expiry=5.0,
        )

    def _resolve_and_verify_ips(self, host: str, port: int) -> List[str]:
        if self._pinned_ips:
            return self._pinned_ips

        try:
            ipaddress.ip_address(host)
            candidates = [host]
        except ValueError:
            try:
                infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
            except socket.gaierror as exc:
                raise ScopeBlockedError(f"DNS resolution failed (fail-closed): {exc}") from exc
            candidates = _order_ipv4_first(info[4][0] for info in infos)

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
        return candidates

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        scheme = request.url.scheme.lower()
        default_port = 443 if scheme == "https" else 80
        port = request.url.port or default_port
        host = (request.url.host or self._host).lower().rstrip(".")
        candidates = self._resolve_and_verify_ips(host, port)

        host_display = f"[{host}]" if ":" in host else host
        host_header = host_display if port == default_port else f"{host_display}:{port}"
        headers = [(k, v) for k, v in request.headers.raw if k.lower() != b"host"]
        # Preserve caller-supplied Host header if explicitly passed (supports Host Header Injection testing)
        caller_hosts = [v for k, v in request.headers.raw if k.lower() == b"host"]
        effective_host = caller_hosts[0] if caller_hosts else host_header.encode("ascii")
        headers.insert(0, (b"host", effective_host))

        extensions = dict(request.extensions)
        extensions["sni_hostname"] = host
        extensions.setdefault(
            "timeout",
            {"connect": self._timeout, "read": self._timeout, "write": self._timeout, "pool": self._timeout},
        )

        last_exc: Optional[Exception] = None
        for pinned_ip in candidates:
            core_url = httpcore.URL(
                scheme=scheme.encode("ascii"),
                host=pinned_ip.encode("ascii"),
                port=port,
                target=request.url.raw_path,
            )
            core_req = httpcore.Request(
                method=request.method.encode("ascii"),
                url=core_url,
                headers=headers,
                content=request.stream,
                extensions=extensions,
            )
            try:
                core_resp = self._pool.handle_request(core_req)
                return httpx.Response(
                    status_code=core_resp.status,
                    headers=core_resp.headers,
                    stream=core_resp.stream,
                    extensions=core_resp.extensions,
                    request=request,
                )
            except (OSError, httpcore.ConnectError, httpcore.NetworkError) as exc:
                last_exc = exc
                continue

        if last_exc is not None:
            raise last_exc
        raise ScopeBlockedError(f"Unable to connect to any validated IP for host '{host}'.")

    def close(self) -> None:
        self._pool.close()


def _execute_single_raw(
    scope_engine: ScopeEngine,
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    body: str = "",
    timeout_seconds: int = 10,
    extra_secrets: Optional[Iterable[str]] = None,
    transport_override: Optional[httpx.BaseTransport] = None,
) -> Tuple[Dict[str, Any], str]:
    method = method.upper().strip()
    if method not in ALLOWED_METHODS:
        raise ValueError(f"HTTP method '{method}' is not allowed in Controlled Validation Lab.")

    check = scope_engine.assert_allowed(url, allow_encoded_control_chars=True)
    clean_headers = _validate_clean_headers(headers)
    clean_headers.setdefault("User-Agent", "POLEAXE-ValidationLab/1.0.7 (Authorized-Assessment)")

    pinned_transport = transport_override or _ScopePinnedTransport(
        scope_engine=scope_engine,
        pinned_ips=check.resolved_ips,
        host=check.normalized_host,
        timeout=float(timeout_seconds),
        verify=True,
    )

    chunks = bytearray()
    truncated = False
    t0 = time.monotonic()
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
    elapsed_ms = round((time.monotonic() - t0) * 1000, 2)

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

    full_decoded = bytes(chunks).decode("utf-8", errors="replace")
    if len(full_decoded) > MAX_PREVIEW_CHARS:
        truncated = True
    resp_body = full_decoded[:MAX_PREVIEW_CHARS]
    if truncated:
        resp_body += "\n[... response truncated at safety limit ...]"

    resp_dump = f"HTTP/{http_version} {status_code} {reason_phrase}\n" + "\n".join(
        f"{k}: {v}" for k, v in resp_headers.items()
    ) + f"\n\n{resp_body}"

    resolved_ips = (
        getattr(pinned_transport, "_pinned_ips", None) or check.resolved_ips
    )
    result = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "validated_rule": check.matched_rule,
        "resolved_ips": resolved_ips,
        "status_code": status_code,
        "elapsed_ms": elapsed_ms,
        "body_length": len(chunks),
        "response_truncated": truncated,
        "redirect_check": redirect_scope_status,
        "sanitized_request": redact_sensitive(req_dump, extra_secrets),
        "sanitized_response": redact_sensitive(resp_dump, extra_secrets),
        "redacted_curl": build_redacted_curl(method, url, clean_headers, body, extra_secrets),
    }
    return result, full_decoded


def execute_controlled_replay(
    scope_engine: ScopeEngine,
    method: str,
    url: str,
    headers: Optional[Dict[str, str]] = None,
    body: str = "",
    timeout_seconds: int = 10,
    extra_secrets: Optional[Iterable[str]] = None,
    transport_override: Optional[httpx.BaseTransport] = None,
) -> Dict[str, Any]:
    res, _ = _execute_single_raw(
        scope_engine=scope_engine,
        method=method,
        url=url,
        headers=headers,
        body=body,
        timeout_seconds=timeout_seconds,
        extra_secrets=extra_secrets,
        transport_override=transport_override,
    )
    return res


# ==================== DIFFERENTIAL AUTH REPLAY MATRIX (IDOR / BOLA / BROKEN AUTH) ====================
def _strip_volatile_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: _strip_volatile_json(v)
            for k, v in sorted(obj.items())
            if str(k).strip().lower() not in VOLATILE_JSON_KEYS
        }
    if isinstance(obj, list):
        return [_strip_volatile_json(x) for x in obj]
    return obj


def _extract_sensitive_kv(obj: Any, prefix: str = "") -> Dict[str, str]:
    found: Dict[str, str] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).strip().lower()
            full_key = f"{prefix}.{kl}" if prefix else kl
            if isinstance(v, (dict, list)):
                found.update(_extract_sensitive_kv(v, full_key))
            elif v not in (None, "", False):
                if kl in SENSITIVE_JSON_KEYS or any(sk in kl for sk in ("email", "phone", "token", "secret", "ssn", "address")):
                    found[full_key] = str(v).strip()
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:50]):
            found.update(_extract_sensitive_kv(item, f"{prefix}[{idx}]"))
    return found


def _normalize_body_for_diff(raw_body: str) -> Tuple[str, Optional[Dict[str, str]]]:
    stripped = (raw_body or "").strip()
    if not stripped:
        return "", None
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            cleaned = _strip_volatile_json(parsed)
            norm_str = json.dumps(cleaned, sort_keys=True, separators=(",", ":"))
            return norm_str, _extract_sensitive_kv(parsed)
        except json.JSONDecodeError:
            pass
    # Normalize timestamps/UUIDs/whitespace for HTML/plain-text comparison
    norm = re.sub(r"\s+", " ", stripped)
    norm = re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", "<UUID>", norm)
    return norm[:16000], None


def _compare_replay_pair(
    baseline_status: int,
    baseline_body: str,
    probe_status: int,
    probe_body: str,
    probe_label: str,
) -> Dict[str, Any]:
    b_norm, b_sens = _normalize_body_for_diff(baseline_body)
    p_norm, p_sens = _normalize_body_for_diff(probe_body)

    similarity = 1.0 if (b_norm == p_norm) else round(
        difflib.SequenceMatcher(None, b_norm[:8000], p_norm[:8000]).ratio(), 4
    )
    leaked_keys: List[str] = []
    if b_sens and p_sens:
        for k, val in b_sens.items():
            if k in p_sens and p_sens[k] == val:
                leaked_keys.append(k)
    leaked_keys.sort()

    baseline_ok = 200 <= baseline_status < 300
    probe_ok = 200 <= probe_status < 300
    probe_denied = probe_status in (401, 403, 404)

    signals: List[str] = []
    if not baseline_ok:
        verdict = "inconclusive"
        score = 0
        signals.append(f"Baseline (primary) returned non-2xx status {baseline_status}.")
    elif probe_denied:
        verdict = "properly_protected"
        score = 5
        signals.append(f"{probe_label} access properly rejected with HTTP {probe_status}.")
    elif probe_ok and (similarity >= 0.85 or leaked_keys):
        verdict = "broken_auth_unauthenticated" if probe_label == "unauthenticated" else "likely_idor_bola"
        score = min(98, int(65 + similarity * 25 + min(len(leaked_keys) * 5, 10)))
        signals.append(f"{probe_label} received HTTP {probe_status} matching primary 2xx response.")
        signals.append(f"Normalized body similarity is {round(similarity * 100, 1)}%.")
        if leaked_keys:
            signals.append(f"Identical sensitive JSON fields exposed: {', '.join(leaked_keys[:8])}.")
    elif probe_ok and similarity >= 0.50:
        verdict = "potential_idor_review"
        score = int(45 + similarity * 30)
        signals.append(f"{probe_label} received HTTP {probe_status} with partial overlap ({round(similarity * 100, 1)}%).")
    elif probe_ok:
        verdict = "properly_protected"
        score = 20
        signals.append(f"{probe_label} received HTTP {probe_status} but response content diverges significantly ({round(similarity * 100, 1)}%).")
    else:
        verdict = "inconclusive"
        score = 15
        signals.append(f"{probe_label} returned HTTP {probe_status}; manual inspection advised.")

    return {
        "context": probe_label,
        "baseline_status": baseline_status,
        "probe_status": probe_status,
        "similarity_ratio": similarity,
        "similarity_pct": round(similarity * 100, 1),
        "sensitive_keys_leaked": leaked_keys,
        "verdict": verdict,
        "confidence_score": score,
        "signals": signals,
    }


def execute_differential_auth_replay(
    scope_engine: ScopeEngine,
    method: str,
    url: str,
    primary_headers: Dict[str, str],
    secondary_headers: Optional[Dict[str, str]] = None,
    base_headers: Optional[Dict[str, str]] = None,
    include_unauthenticated: bool = True,
    body: str = "",
    timeout_seconds: int = 10,
    confirm_state_changing: bool = False,
    transport_factory: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Replay a single authorized endpoint across Primary (Owner), Secondary (Low-Priv),
    and Unauthenticated contexts to detect IDOR, BOLA, and Broken Authentication.
    """
    method_up = method.upper().strip()
    if method_up not in ALLOWED_METHODS:
        raise ValueError(f"HTTP method '{method_up}' is not allowed in Differential Auth Replay.")
    if method_up in STATE_CHANGING_METHODS and not confirm_state_changing:
        raise ValueError(
            f"State-changing method '{method_up}' requires confirm_state_changing=True "
            "to prevent unintended duplicate mutations on the target."
        )

    clean_base = _validate_clean_headers(base_headers)
    clean_primary = _validate_clean_headers(primary_headers)
    clean_secondary = _validate_clean_headers(secondary_headers) if secondary_headers is not None else None

    all_secrets: List[str] = []
    for src in (clean_primary, clean_secondary or {}):
        for v in src.values():
            if isinstance(v, str) and len(v) >= 4:
                all_secrets.append(v)

    def _make_transport():
        return transport_factory() if callable(transport_factory) else None

    # 1. Primary (Owner / Authorized baseline)
    p_hdrs = {**clean_base, **clean_primary}
    primary_res, primary_raw = _execute_single_raw(
        scope_engine=scope_engine,
        method=method_up,
        url=url,
        headers=p_hdrs,
        body=body,
        timeout_seconds=timeout_seconds,
        extra_secrets=all_secrets,
        transport_override=_make_transport(),
    )

    contexts: Dict[str, Any] = {"primary": primary_res}
    comparisons: List[Dict[str, Any]] = []

    # 2. Secondary (User B / Low-Privilege)
    if clean_secondary is not None:
        s_hdrs = {k: v for k, v in clean_base.items() if k.lower() not in AUTH_HEADER_NAMES}
        s_hdrs.update(clean_secondary)
        sec_res, sec_raw = _execute_single_raw(
            scope_engine=scope_engine,
            method=method_up,
            url=url,
            headers=s_hdrs,
            body=body,
            timeout_seconds=timeout_seconds,
            extra_secrets=all_secrets,
            transport_override=_make_transport(),
        )
        contexts["secondary"] = sec_res
        comparisons.append(
            _compare_replay_pair(
                primary_res["status_code"],
                primary_raw,
                sec_res["status_code"],
                sec_raw,
                probe_label="secondary",
            )
        )

    # 3. Unauthenticated (All auth headers stripped)
    if include_unauthenticated:
        u_hdrs = {k: v for k, v in clean_base.items() if k.lower() not in AUTH_HEADER_NAMES}
        unauth_res, unauth_raw = _execute_single_raw(
            scope_engine=scope_engine,
            method=method_up,
            url=url,
            headers=u_hdrs,
            body=body,
            timeout_seconds=timeout_seconds,
            extra_secrets=all_secrets,
            transport_override=_make_transport(),
        )
        contexts["unauthenticated"] = unauth_res
        comparisons.append(
            _compare_replay_pair(
                primary_res["status_code"],
                primary_raw,
                unauth_res["status_code"],
                unauth_raw,
                probe_label="unauthenticated",
            )
        )

    verdict_priority = {
        "broken_auth_unauthenticated": 4,
        "likely_idor_bola": 3,
        "potential_idor_review": 2,
        "inconclusive": 1,
        "properly_protected": 0,
    }
    if comparisons:
        top = max(comparisons, key=lambda c: (verdict_priority.get(c["verdict"], 0), c["confidence_score"]))
        overall_verdict = top["verdict"]
        overall_confidence = top["confidence_score"]
    else:
        overall_verdict = "inconclusive"
        overall_confidence = 0

    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "method": method_up,
        "url": redact_sensitive(url, all_secrets),
        "overall_verdict": overall_verdict,
        "overall_confidence": overall_confidence,
        "comparisons": comparisons,
        "contexts": contexts,
    }
