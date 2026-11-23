from __future__ import annotations
import json
from typing import Any

def parse_line(line: str) -> dict[str, Any] | None:
    s = line.strip()
    if not s:
        return None
    raw = json.loads(s)
    return {
        "schema_version": "1.0",
        "entity_type": "finding",
        "title": f"Reflected XSS candidate on parameter '{raw.get('param', 'unknown')}'",
        "category": "xss",
        "severity": str(raw.get("severity", "medium")).lower(),
        "url": raw.get("data") or raw.get("url", ""),
        "parameter": raw.get("param", ""),
        "confidence_state": "observed",
        "raw_evidence": s,
    }
