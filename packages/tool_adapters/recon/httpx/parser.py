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
        "entity_type": "service",
        "url": raw["url"],
        "status_code": raw.get("status_code"),
        "title": raw.get("title", ""),
        "technologies": raw.get("tech", []),
        "raw_evidence": s,
    }
