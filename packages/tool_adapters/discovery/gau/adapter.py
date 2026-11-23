from __future__ import annotations

def build_command(domain: str) -> list[str]:
    return ["gau", "--subs", "--json", domain]
