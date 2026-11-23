from __future__ import annotations

def build_command(input_list_path: str, top_ports: str = "100", rate_limit: int = 50) -> list[str]:
    # Selalu menggunakan -s c (TCP Connect) sehingga berjalan tanpa CAP_NET_RAW (Bagian 6)
    return [
        "naabu",
        "-list", input_list_path,
        "-s", "c",
        "-top-ports", str(top_ports),
        "-rate", str(int(rate_limit)),
        "-json",
        "-silent",
    ]
