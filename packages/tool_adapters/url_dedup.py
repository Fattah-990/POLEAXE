"""
Deterministic Structural URL Deduplication (POLEAXE v1.0.7 R2 — Offensive-Preserving)
- Preserves API version segments (/v1/, /v2/, /api/1/, /1/) and SPA hash routes (/#/admin).
- Preserves RPC/action dispatcher query values (?action=login vs ?action=export_csv).
- Collapses numeric IDs (including 1-digit in object positions like /users/1),
  UUIDs, MongoDB ObjectIDs (24-hex), hex hashes (>=16), and opaque tokens (>=24).
- Promotes the richest (most non-empty query values) sample as representative canonical URL
  so downstream validators (dalfox/sqlmap) receive realistic populated parameters.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Tuple
from urllib.parse import parse_qsl, urlparse

VERSION_SEG_RE = re.compile(r"^(?:v\d+(?:\.\d+)?|api\d*)$", re.IGNORECASE)
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
OBJECTID_RE = re.compile(r"^[0-9a-fA-F]{24}$")
NUMERIC_ID_RE = re.compile(r"^\d+$")
HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
OPAQUE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,}$")
SAFE_DISPATCH_VAL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,31}$")

DISPATCHER_PARAM_KEYS = frozenset({
    "action", "op", "operation", "cmd", "method", "mode", "route",
    "view", "module", "handler", "function", "fn", "do", "task", "step",
})


def _normalize_segment(seg: str, non_empty_idx: int, prev_non_empty: str) -> Tuple[str, bool]:
    if not seg or VERSION_SEG_RE.match(seg):
        return seg, False
    if UUID_RE.match(seg):
        return "{uuid}", True
    if OBJECTID_RE.match(seg):
        return "{objectid}", True
    if NUMERIC_ID_RE.match(seg):
        if len(seg) == 1 and (non_empty_idx == 0 or prev_non_empty.lower() == "api"):
            return seg, False
        return "{id}", True
    if HEX_HASH_RE.match(seg):
        return "{hash}", False
    if "." not in seg and OPAQUE_TOKEN_RE.match(seg):
        has_alpha = any(c.isalpha() for c in seg)
        has_digit = any(c.isdigit() for c in seg)
        if (has_alpha and has_digit) or len(seg) >= 32:
            return "{token}", False
    return seg, False


def _normalize_path_segments(raw_path: str) -> Tuple[str, bool]:
    has_id_segment = False
    norm_parts: List[str] = []
    non_empty_idx = 0
    prev_non_empty = ""
    for seg in (raw_path or "/").split("/"):
        if not seg:
            norm_parts.append("")
            continue
        norm_seg, is_id = _normalize_segment(seg, non_empty_idx, prev_non_empty)
        if is_id:
            has_id_segment = True
        norm_parts.append(norm_seg)
        prev_non_empty = seg
        non_empty_idx += 1
    return ("/".join(norm_parts) or "/"), has_id_segment


def _build_query_signature(query: str) -> Tuple[Tuple[Tuple[str, str], ...], int]:
    if not query:
        return (), 0
    entries: Dict[str, str] = {}
    populated_values = 0
    for raw_k, raw_v in parse_qsl(query, keep_blank_values=True):
        k = raw_k.strip()
        if not k:
            continue
        kl = k.lower()
        v = raw_v.strip()
        if v:
            populated_values += 1
        if (
            kl in DISPATCHER_PARAM_KEYS
            and SAFE_DISPATCH_VAL_RE.match(v)
            and not UUID_RE.match(v)
            and not OBJECTID_RE.match(v)
        ):
            entries[k] = v.lower()
        elif k not in entries:
            entries[k] = ""
    return tuple(sorted(entries.items())), populated_values


def normalize_url_structure(url: str, method: str = "GET") -> Dict[str, Any]:
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "https").lower()
    netloc = (parsed.netloc or "").lower()

    normalized_path, has_id_segment = _normalize_path_segments(parsed.path or "/")

    hash_route = ""
    frag = (parsed.fragment or "").strip()
    if frag.startswith("/"):
        frag_path = frag.split("?", 1)[0]
        norm_frag, frag_has_id = _normalize_path_segments(frag_path)
        hash_route = "#" + norm_frag
        has_id_segment = has_id_segment or frag_has_id

    query_sig, populated_values = _build_query_signature(parsed.query)
    query_keys = [k for k, _ in query_sig]
    norm_method = (method or "GET").upper()
    signature = (norm_method, scheme, netloc, normalized_path, hash_route, query_sig)

    pattern = f"{scheme}://{netloc}{normalized_path}{hash_route}"
    if query_sig:
        pattern += "?" + "&".join(f"{k}={v}" for k, v in query_sig)

    return {
        "signature": signature,
        "structural_pattern": pattern,
        "normalized_path": normalized_path,
        "query_keys": query_keys,
        "has_id_segment": has_id_segment,
        "populated_values": populated_values,
        "method": norm_method,
    }


def deduplicate_urls(items: Iterable[Tuple[str, str]]) -> List[Dict[str, Any]]:
    buckets: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    order: List[Tuple[Any, ...]] = []

    for raw_url, method in items:
        url = (raw_url or "").strip()
        if not url:
            continue
        info = normalize_url_structure(url, method)
        sig = info["signature"]
        if sig not in buckets:
            buckets[sig] = {
                "url": url,
                "method": info["method"],
                "structural_pattern": info["structural_pattern"],
                "query_keys": info["query_keys"],
                "has_id_segment": info["has_id_segment"],
                "collapsed_count": 1,
                "sample_urls": [url],
                "_richness": info["populated_values"],
            }
            order.append(sig)
        else:
            entry = buckets[sig]
            entry["collapsed_count"] += 1
            if info["populated_values"] > entry["_richness"]:
                entry["url"] = url
                entry["_richness"] = info["populated_values"]
            if url not in entry["sample_urls"] and len(entry["sample_urls"]) < 3:
                entry["sample_urls"].append(url)

    out: List[Dict[str, Any]] = []
    for sig in order:
        entry = buckets[sig]
        entry.pop("_richness", None)
        out.append(entry)
    return out
