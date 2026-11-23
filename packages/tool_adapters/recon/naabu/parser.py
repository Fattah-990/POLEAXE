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
        "entity_type": "port",
        "host": raw["host"],
        "port": int(raw["port"]),
        "protocol": raw.get("protocol", "tcp"),
        "raw_evidence": s,
    }
