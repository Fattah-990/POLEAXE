from __future__ import annotations

def build_command(target_url: str, header_file: str | None = None) -> list[str]:
    cmd = ["dalfox", "url", target_url, "--format", "json", "--silence"]
    if header_file:
        cmd.extend(["--header-file", header_file])
    return cmd
