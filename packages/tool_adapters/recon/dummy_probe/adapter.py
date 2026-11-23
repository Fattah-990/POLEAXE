from __future__ import annotations

def build_command(target: str) -> list[str]:
    return ["echo", f"{{\"host\":\"{target}\",\"status_code\":200}}"]
