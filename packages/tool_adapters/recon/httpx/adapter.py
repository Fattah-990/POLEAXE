from __future__ import annotations

def build_command(input_list_path: str, rate_limit: int = 10) -> list[str]:
    return [
        "httpx",
        "-l", input_list_path,
        "-json",
        "-silent",
        "-title",
        "-tech-detect",
        "-status-code",
        "-rl", str(int(rate_limit)),
    ]
