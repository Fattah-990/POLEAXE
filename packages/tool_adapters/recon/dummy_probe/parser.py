from __future__ import annotations
import json

def parse_line(line: str) -> dict:
    return json.loads(line)
