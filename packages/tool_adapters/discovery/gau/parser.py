from __future__ import annotations
import json
from typing import Any

def parse_line(line: str) -> dict[str, Any] | None:
    s = line.strip()
    if not s:
        return None
    if s.startswith("{"):
        raw = json.loads(s)
        url = raw["url"]
    else:
        url = s
    return {
        "schema_version": "1.0",
        "entity_type": "endpoint",
        "url": url,
        "method": "GET",
        "raw_evidence": s,
    }
