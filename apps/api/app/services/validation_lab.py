"""
Controlled PoC / Validation Lab Service (v1.0.7 R6 Hardened)
Executes single, non-destructive HTTP replay, Differential Auth Replay Matrix, and Closed-Loop Re-Verify Fix
strictly gated by ScopeEngine.
- Pins socket connection directly to ScopeEngine-validated IP with IPv4-first fallback (prevents TOCTOU DNS rebinding SSRF).
- Streams response body with a strict byte cap (256 KB) to prevent OOM on oversized responses.
- R6 Upgrades:
  * Side-by-Side JSON Key Diff (<=100 KB) with unified line-diff fallback.
  * Value-bearing partial_metadata_leak verdict (strips standard envelope keys; requires identical non-trivial values).
  * Two-Point Negative Control for object_existence_oracle (strictly locked to GET/HEAD; zero state mutation).
  * Anti-false-remediation execute_reverify_fix() requiring healthy baseline sanity (2xx) before marking Fixed.
"""
from __future__ import annotations

import difflib
import hashlib
import ipaddress
import json
import re
import shlex
import socket
import time
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpcore
import httpx
from packages.scope_engine.engine import ScopeBlockedError, ScopeEngine, is_ip_blocked
from packages.tool_adapters.base import redact_sensitive
from packages.tool_adapters.url_dedup import NUMERIC_ID_RE, OBJECTID_RE, UUID_RE, VERSION_SEG_RE

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"}
SAFE_READ_METHODS = {"GET", "HEAD"}
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH"}
MAX_RESPONSE_BYTES = 262_144  # 256 KB hard cap
MAX_PREVIEW_CHARS = 16_000
MAX_JSON_DIFF_BYTES = 102_400  # 100 KB structured JSON diff cap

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

# Standard API envelope / wrapper keys that must NEVER trigger partial_metadata_leak
ENVELOPE_JSON_KEYS = {
    "status",
    "code",
    "status_code",
    "message",
    "msg",
    "ok",
    "success",
    "error",
    "errors",
    "detail",
    "meta",
    "pagination",
    "page",
    "per_page",
    "limit",
    "offset",
    "total",
    "count",
    "version",
    "api_version",
    "type",
} | VOLATILE_JSON_KEYS

TRIVIAL_SCALAR_VALUES = frozenset({"", "ok", "true", "false", "null", "none", "0", "1", "yes", "no", "success", "error"})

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

ID_QUERY_PARAM_NAMES = frozenset({
    "id", "uid", "user_id", "userid", "account_id", "org_id", "tenant_id",
    "profile_id", "order_id", "invoice_id", "doc_id", "document_id", "member_id",
})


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


# ==================== R6: STRUCTURED JSON KEY DIFF & NEGATIVE CONTROL ====================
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


def _flatten_json_scalars(obj: Any, prefix: str = "", cap: int = 400) -> Dict[str, str]:
    out: Dict[str, str] = {}

    def _walk(node: Any, path: str) -> None:
        if len(out) >= cap:
            return
        if isinstance(node, dict):
            for k in sorted(node.keys(), key=lambda x: str(x)):
                kl = str(k).strip().lower()
                if kl in VOLATILE_JSON_KEYS:
                    continue
                nxt = f"{path}.{k}" if path else str(k)
                _walk(node[k], nxt)
        elif isinstance(node, list):
            for idx, item in enumerate(node[:30]):
                _walk(item, f"{path}[{idx}]")
        else:
            out[path] = "null" if node is None else str(node).strip()

    _walk(obj, prefix)
    return out


def compute_structured_diff(
    baseline_body: str,
    probe_body: str,
    max_json_bytes: int = MAX_JSON_DIFF_BYTES,
) -> Dict[str, Any]:
    """
    Side-by-side JSON key diff (<=100 KB) with deterministic unified line-diff fallback.
    """
    b_str = (baseline_body or "").strip()
    p_str = (probe_body or "").strip()
    if (
        b_str.startswith(("{", "["))
        and p_str.startswith(("{", "["))
        and (len(b_str.encode("utf-8", errors="ignore")) + len(p_str.encode("utf-8", errors="ignore"))) <= max_json_bytes
    ):
        try:
            b_obj = json.loads(b_str)
            p_obj = json.loads(p_str)
            b_flat = _flatten_json_scalars(b_obj)
            p_flat = _flatten_json_scalars(p_obj)
            all_keys = sorted(set(b_flat.keys()) | set(p_flat.keys()))
            identical: List[Dict[str, str]] = []
            changed: List[Dict[str, str]] = []
            only_baseline: List[Dict[str, str]] = []
            only_probe: List[Dict[str, str]] = []
            for k in all_keys[:200]:
                in_b = k in b_flat
                in_p = k in p_flat
                if in_b and in_p:
                    if b_flat[k] == p_flat[k]:
                        identical.append({"key": k, "value": b_flat[k][:120]})
                    else:
                        changed.append({"key": k, "baseline": b_flat[k][:120], "probe": p_flat[k][:120]})
                elif in_b:
                    only_baseline.append({"key": k, "baseline": b_flat[k][:120]})
                else:
                    only_probe.append({"key": k, "probe": p_flat[k][:120]})
            return {
                "mode": "json_key_diff",
                "identical_count": len(identical),
                "changed_count": len(changed),
                "only_baseline_count": len(only_baseline),
                "only_probe_count": len(only_probe),
                "identical": identical[:50],
                "changed": changed[:50],
                "only_baseline": only_baseline[:50],
                "only_probe": only_probe[:50],
            }
        except json.JSONDecodeError:
            pass

    diff_lines = list(
        difflib.unified_diff(
            (baseline_body or "")[:20_000].splitlines(),
            (probe_body or "")[:20_000].splitlines(),
            fromfile="primary",
            tofile="probe",
            lineterm="",
            n=2,
        )
    )
    return {
        "mode": "line_diff",
        "truncated": len(diff_lines) > 120,
        "lines": diff_lines[:120],
    }


def _extract_non_envelope_values(raw_body: str) -> Dict[str, str]:
    """Extract non-envelope scalar key/value pairs for value-bearing partial_metadata_leak detection."""
    stripped = (raw_body or "").strip()
    if not stripped.startswith(("{", "[")):
        return {}
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return {}
    flat = _flatten_json_scalars(parsed)
    out: Dict[str, str] = {}
    for full_k, val in flat.items():
        leaf = full_k.rsplit(".", 1)[-1].split("[", 1)[0].strip().lower()
        if leaf in ENVELOPE_JSON_KEYS:
            continue
        v_low = val.strip().lower()
        if v_low in TRIVIAL_SCALAR_VALUES or len(val.strip()) < 3:
            continue
        out[full_k] = val.strip()
    return out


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
    norm = re.sub(r"\s+", " ", stripped)
    norm = re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", "<UUID>", norm)
    return norm[:16000], None


def mutate_url_id_for_negative_control(url: str) -> Optional[str]:
    """
    Produce a deterministic nonexistent-object URL of the same ID class (UUID / ObjectID / numeric ID)
    for Two-Point Negative Control. Preserves API version segments (/v1/, /api/1/, /1/).
    """
    parsed = urlparse((url or "").strip())
    raw_path = parsed.path or "/"
    segs = raw_path.split("/")
    non_empty_idx = 0
    prev_non_empty = ""
    mutated_path = False

    new_segs: List[str] = []
    for seg in segs:
        if not seg:
            new_segs.append("")
            continue
        if not mutated_path and not VERSION_SEG_RE.match(seg):
            if UUID_RE.match(seg):
                alt = "00000000-0000-4000-8000-000000000000" if seg.lower() != "00000000-0000-4000-8000-000000000000" else "ffffffff-ffff-4fff-8fff-ffffffffffff"
                new_segs.append(alt)
                mutated_path = True
                prev_non_empty = seg
                non_empty_idx += 1
                continue
            if OBJECTID_RE.match(seg):
                alt = "000000000000000000000000" if seg.lower() != "000000000000000000000000" else "ffffffffffffffffffffffff"
                new_segs.append(alt)
                mutated_path = True
                prev_non_empty = seg
                non_empty_idx += 1
                continue
            if NUMERIC_ID_RE.match(seg) and not (len(seg) == 1 and (non_empty_idx == 0 or prev_non_empty.lower() == "api")):
                alt = "999999991" if seg != "999999991" else "999999992"
                new_segs.append(alt)
                mutated_path = True
                prev_non_empty = seg
                non_empty_idx += 1
                continue
        new_segs.append(seg)
        prev_non_empty = seg
        non_empty_idx += 1

    if mutated_path:
        return urlunparse(parsed._replace(path="/".join(new_segs)))

    # Fallback: mutate an object-ID query parameter if present
    if parsed.query:
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        new_pairs: List[Tuple[str, str]] = []
        mutated_q = False
        for k, v in pairs:
            if not mutated_q and k.strip().lower() in ID_QUERY_PARAM_NAMES and v.strip():
                if UUID_RE.match(v.strip()):
                    new_pairs.append((k, "00000000-0000-4000-8000-000000000000"))
                    mutated_q = True
                    continue
                if OBJECTID_RE.match(v.strip()):
                    new_pairs.append((k, "000000000000000000000000"))
                    mutated_q = True
                    continue
                if NUMERIC_ID_RE.match(v.strip()):
                    new_pairs.append((k, "999999991" if v.strip() != "999999991" else "999999992"))
                    mutated_q = True
                    continue
            new_pairs.append((k, v))
        if mutated_q:
            return urlunparse(parsed._replace(query=urlencode(new_pairs)))

    return None


def _response_fingerprint(status_code: int, raw_body: str) -> Tuple[int, str, int]:
    norm, _ = _normalize_body_for_diff(raw_body)
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
    return status_code, digest, len(norm) // 64


def _compare_replay_pair(
    baseline_status: int,
    baseline_body: str,
    probe_status: int,
    probe_body: str,
    probe_label: str,
    negative_control: Optional[Dict[str, Any]] = None,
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

    # R6: Value-bearing partial metadata leak (strips standard envelope keys, requires identical non-trivial values)
    b_non_env = _extract_non_envelope_values(baseline_body)
    p_non_env = _extract_non_envelope_values(probe_body)
    shared_metadata_keys = sorted(
        k for k, val in b_non_env.items() if k in p_non_env and p_non_env[k] == val
    )

    structured_diff = compute_structured_diff(baseline_body, probe_body)

    baseline_ok = 200 <= baseline_status < 300
    probe_ok = 200 <= probe_status < 300
    probe_denied = probe_status in (401, 403, 404)

    signals: List[str] = []
    if not baseline_ok:
        verdict = "inconclusive"
        score = 0
        signals.append(f"Baseline (primary) returned non-2xx status {baseline_status}.")
    elif probe_denied:
        if negative_control and negative_control.get("oracle_confirmed"):
            verdict = "object_existence_oracle"
            score = 72
            signals.append(
                f"Two-Point Negative Control confirmed an object-existence oracle for {probe_label}: "
                f"existing ID returned HTTP {probe_status}, nonexistent ID returned HTTP {negative_control.get('nonexistent_status')} "
                f"(body similarity {negative_control.get('control_similarity_pct')}%)."
            )
        else:
            verdict = "properly_protected"
            score = 5
            signals.append(f"{probe_label} access properly rejected with HTTP {probe_status}.")
            if negative_control and negative_control.get("executed"):
                signals.append("Two-Point Negative Control returned an indistinguishable fingerprint (no existence oracle).")
    elif probe_ok and (similarity >= 0.85 or leaked_keys):
        verdict = "broken_auth_unauthenticated" if probe_label == "unauthenticated" else "likely_idor_bola"
        score = min(98, int(65 + similarity * 25 + min(len(leaked_keys) * 5, 10)))
        signals.append(f"{probe_label} received HTTP {probe_status} matching primary 2xx response.")
        signals.append(f"Normalized body similarity is {round(similarity * 100, 1)}%.")
        if leaked_keys:
            signals.append(f"Identical sensitive JSON fields exposed: {', '.join(leaked_keys[:8])}.")
    elif probe_ok and shared_metadata_keys:
        verdict = "partial_metadata_leak"
        score = min(80, 58 + min(len(shared_metadata_keys) * 6, 20))
        signals.append(
            f"{probe_label} received HTTP {probe_status} exposing {len(shared_metadata_keys)} identical "
            f"non-envelope metadata value(s): {', '.join(shared_metadata_keys[:8])}."
        )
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
        "shared_metadata_keys": shared_metadata_keys[:20],
        "structured_diff": structured_diff,
        "negative_control": negative_control,
        "verdict": verdict,
        "confidence_score": score,
        "signals": signals,
    }


def _run_negative_control_check(
    *,
    scope_engine: ScopeEngine,
    method_up: str,
    url: str,
    probe_headers: Dict[str, str],
    probe_status: int,
    probe_raw: str,
    timeout_seconds: int,
    extra_secrets: List[str],
    transport_factory: Optional[Any],
) -> Dict[str, Any]:
    if method_up not in SAFE_READ_METHODS:
        return {"executed": False, "reason": f"Skipped on non-read method {method_up} (anti-mutation guard)."}
    if probe_status not in (401, 403, 404):
        return {"executed": False, "reason": "Probe did not return a denial status requiring existence-oracle verification."}
    neg_url = mutate_url_id_for_negative_control(url)
    if not neg_url or neg_url == url:
        return {"executed": False, "reason": "No mutable object ID segment or parameter detected in URL."}

    try:
        neg_res, neg_raw = _execute_single_raw(
            scope_engine=scope_engine,
            method=method_up,
            url=neg_url,
            headers=probe_headers,
            body="",
            timeout_seconds=timeout_seconds,
            extra_secrets=extra_secrets,
            transport_override=transport_factory() if callable(transport_factory) else None,
        )
    except ScopeBlockedError:
        return {
            "executed": False,
            "negative_control_url": neg_url,
            "reason": "Negative control skipped: blocked by scope policy",
        }
    except Exception:
        return {
            "executed": False,
            "negative_control_url": neg_url,
            "reason": "Negative control skipped: probe request failed",
        }

    fp_exist = _response_fingerprint(probe_status, probe_raw)
    fp_nonexist = _response_fingerprint(neg_res["status_code"], neg_raw)
    n1, _ = _normalize_body_for_diff(probe_raw)
    n2, _ = _normalize_body_for_diff(neg_raw)
    ctrl_sim = 1.0 if n1 == n2 else round(difflib.SequenceMatcher(None, n1[:4000], n2[:4000]).ratio(), 4)

    # Oracle confirmed ONLY when fingerprints diverge meaningfully (different status OR body similarity < 0.85)
    oracle_confirmed = bool(
        fp_exist != fp_nonexist
        and (probe_status != neg_res["status_code"] or ctrl_sim < 0.85)
        and neg_res["status_code"] not in (429, 500, 502, 503, 504)
    )
    return {
        "executed": True,
        "negative_control_url": redact_sensitive(neg_url, extra_secrets),
        "existing_status": probe_status,
        "nonexistent_status": neg_res["status_code"],
        "control_similarity_pct": round(ctrl_sim * 100, 1),
        "oracle_confirmed": oracle_confirmed,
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
    run_negative_control: bool = False,
    transport_factory: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Replay a single authorized endpoint across Primary (Owner), Secondary (Low-Priv),
    and Unauthenticated contexts to detect IDOR, BOLA, Broken Auth, partial metadata leaks,
    and Two-Point Negative-Control-verified object-existence oracles.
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
    baseline_ok = 200 <= primary_res["status_code"] < 300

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
        neg_ctrl = None
        if run_negative_control and baseline_ok and sec_res["status_code"] in (401, 403, 404):
            neg_ctrl = _run_negative_control_check(
                scope_engine=scope_engine,
                method_up=method_up,
                url=url,
                probe_headers=s_hdrs,
                probe_status=sec_res["status_code"],
                probe_raw=sec_raw,
                timeout_seconds=timeout_seconds,
                extra_secrets=all_secrets,
                transport_factory=transport_factory,
            )
        comparisons.append(
            _compare_replay_pair(
                primary_res["status_code"],
                primary_raw,
                sec_res["status_code"],
                sec_raw,
                probe_label="secondary",
                negative_control=neg_ctrl,
            )
        )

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
        neg_ctrl = None
        if run_negative_control and baseline_ok and unauth_res["status_code"] in (401, 403, 404):
            neg_ctrl = _run_negative_control_check(
                scope_engine=scope_engine,
                method_up=method_up,
                url=url,
                probe_headers=u_hdrs,
                probe_status=unauth_res["status_code"],
                probe_raw=unauth_raw,
                timeout_seconds=timeout_seconds,
                extra_secrets=all_secrets,
                transport_factory=transport_factory,
            )
        comparisons.append(
            _compare_replay_pair(
                primary_res["status_code"],
                primary_raw,
                unauth_res["status_code"],
                unauth_raw,
                probe_label="unauthenticated",
                negative_control=neg_ctrl,
            )
        )

    verdict_priority = {
        "broken_auth_unauthenticated": 6,
        "likely_idor_bola": 5,
        "partial_metadata_leak": 4,
        "object_existence_oracle": 3,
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


# ==================== R6: CLOSED-LOOP RE-VERIFY FIX (ANTI-FALSE-REMEDIATION) ====================
def execute_reverify_fix(
    *,
    scope_engine: ScopeEngine,
    verification_spec: Dict[str, Any],
    primary_headers: Optional[Dict[str, str]] = None,
    secondary_headers: Optional[Dict[str, str]] = None,
    transport_factory: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Deterministic closed-loop fix re-verification.
    Anti-False-Remediation Guarantee:
    - Never marks a finding 'remediated' if the baseline/owner sanity check fails (e.g. 401 expired token, 429 WAF, 5xx).
    - Requires BOTH healthy baseline/target reachability AND absence of the vulnerable predicate.
    """
    if not isinstance(verification_spec, dict) or not verification_spec.get("mode"):
        raise ValueError("Finding has no deterministic verification_spec attached; manual verification is required.")

    mode = str(verification_spec.get("mode")).strip().lower()
    method = str(verification_spec.get("method") or "GET").upper().strip()
    url = str(verification_spec.get("url") or "").strip()
    if not url:
        raise ValueError("verification_spec is missing target 'url'.")
    base_headers = verification_spec.get("headers") if isinstance(verification_spec.get("headers"), dict) else {}
    body = str(verification_spec.get("body") or "")
    timeout_seconds = int(verification_spec.get("timeout_seconds") or 10)

    if mode == "diff_replay":
        if primary_headers is None:
            raise ValueError("diff_replay re-verification requires an active primary AuthVault profile.")
        res = execute_differential_auth_replay(
            scope_engine=scope_engine,
            method=method,
            url=url,
            primary_headers=primary_headers,
            secondary_headers=secondary_headers,
            base_headers=base_headers,
            include_unauthenticated=bool(verification_spec.get("include_unauthenticated", True)),
            body=body,
            timeout_seconds=timeout_seconds,
            confirm_state_changing=bool(verification_spec.get("confirm_state_changing", False)),
            run_negative_control=bool(verification_spec.get("run_negative_control", False)),
            transport_factory=transport_factory,
        )
        p_status = int(res["contexts"]["primary"]["status_code"])
        if not (200 <= p_status < 300):
            return {
                "reverify_verdict": "inconclusive_session_or_target_error",
                "suggested_finding_status": "Retest Required",
                "reason": (
                    f"Anti-false-remediation guard: primary baseline returned HTTP {p_status} "
                    "(AuthVault session may be expired or target rate-limited). Refresh auth profile and retry."
                ),
                "details": res,
            }
        ov = res["overall_verdict"]
        if ov == "properly_protected":
            return {
                "reverify_verdict": "remediated",
                "suggested_finding_status": "Fixed",
                "reason": f"Baseline healthy (HTTP {p_status}) and unauthorized contexts now properly protected.",
                "details": res,
            }
        if ov in ("broken_auth_unauthenticated", "likely_idor_bola", "partial_metadata_leak", "object_existence_oracle"):
            return {
                "reverify_verdict": "still_vulnerable",
                "suggested_finding_status": "Confirmed",
                "reason": f"Vulnerability still reproduces with verdict '{ov}' (confidence={res['overall_confidence']}%).",
                "details": res,
            }
        return {
            "reverify_verdict": "inconclusive_session_or_target_error",
            "suggested_finding_status": "Retest Required",
            "reason": f"Differential replay returned '{ov}'; manual confirmation required.",
            "details": res,
        }

    if mode == "http_probe":
        merged_hdrs = dict(base_headers)
        extra_secrets: List[str] = []
        if primary_headers:
            merged_hdrs.update(primary_headers)
            extra_secrets.extend(v for v in primary_headers.values() if isinstance(v, str) and len(v) >= 4)

        res, raw_body = _execute_single_raw(
            scope_engine=scope_engine,
            method=method,
            url=url,
            headers=merged_hdrs,
            body=body,
            timeout_seconds=timeout_seconds,
            extra_secrets=extra_secrets,
            transport_override=transport_factory() if callable(transport_factory) else None,
        )
        st = int(res["status_code"])
        if st in (429, 500, 502, 503, 504) or (bool(verification_spec.get("require_auth_sanity")) and st == 401):
            return {
                "reverify_verdict": "inconclusive_session_or_target_error",
                "suggested_finding_status": "Retest Required",
                "reason": f"Anti-false-remediation guard: target/session returned HTTP {st}; cannot confirm fix.",
                "details": res,
            }

        vuln_substr = str(verification_spec.get("vulnerable_body_substring") or "")
        safe_codes = set(int(c) for c in (verification_spec.get("safe_status_codes") or [403, 404]))
        vuln_codes = set(int(c) for c in (verification_spec.get("vulnerable_status_codes") or [200]))

        still_vuln = (st in vuln_codes and (not vuln_substr or vuln_substr in raw_body))
        if still_vuln:
            return {
                "reverify_verdict": "still_vulnerable",
                "suggested_finding_status": "Confirmed",
                "reason": f"Vulnerable predicate still matched (HTTP {st}).",
                "details": res,
            }
        if st in safe_codes or (vuln_substr and vuln_substr not in raw_body and 200 <= st < 400):
            return {
                "reverify_verdict": "remediated",
                "suggested_finding_status": "Fixed",
                "reason": f"Fix verified: target now responds with HTTP {st} and vulnerable predicate is absent.",
                "details": res,
            }
        return {
            "reverify_verdict": "inconclusive_session_or_target_error",
            "suggested_finding_status": "Retest Required",
            "reason": f"Unexpected HTTP {st}; manual inspection advised.",
            "details": res,
        }

    raise ValueError(f"Unsupported verification_spec mode: '{mode}'")
