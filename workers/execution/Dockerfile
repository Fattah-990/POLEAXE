# Stage 1: Download & SHA-256 verify pinned official linux_amd64 security binaries (v1.0.7)
FROM python:3.12-slim-bookworm AS toolbuilder

RUN --mount=type=cache,target=/dl_cache python3 - <<'PY'
import hashlib, io, os, re, tarfile, time, urllib.request, zipfile
from pathlib import Path

OUT_DIR = Path("/go/bin")
CACHE_DIR = Path("/dl_cache")
OUT_DIR.mkdir(parents=True, exist_ok=True)
CACHE_DIR.mkdir(parents=True, exist_ok=True)

RELEASES = [
    ("subfinder", "projectdiscovery/subfinder", "v2.17.0", "subfinder_2.17.0_linux_amd64.zip", "subfinder_2.17.0_checksums.txt"),
    ("nuclei",    "projectdiscovery/nuclei",    "v3.11.1", "nuclei_3.11.1_linux_amd64.zip",    "nuclei_3.11.1_checksums.txt"),
    ("katana",    "projectdiscovery/katana",    "v1.9.0",  "katana_1.9.0_linux_amd64.zip",     "katana-1.9.0-checksums.txt"),
    ("ffuf",      "ffuf/ffuf",                  "v2.3.0",  "ffuf_2.3.0_linux_amd64.tar.gz",    "ffuf_2.3.0_checksums.txt"),
    ("amass",     "owasp-amass/amass",          "v4.2.0",  "amass_Linux_amd64.zip",            "amass_checksums.txt"),
    ("httpx",     "projectdiscovery/httpx",     "v1.13.0", "httpx_1.13.0_linux_amd64.zip",     "httpx_1.13.0_checksums.txt"),
    ("naabu",     "projectdiscovery/naabu",     "v2.8.0",  "naabu_2.8.0_linux_amd64.zip",      "naabu-checksums.txt"),
    ("dnsx",      "projectdiscovery/dnsx",      "v1.3.1",  "dnsx_1.3.1_linux_amd64.zip",       "dnsx_1.3.1_checksums.txt"),
    ("gau",       "lc/gau",                     "v2.2.4",  "gau_2.2.4_linux_amd64.tar.gz",     "gau_2.2.4_checksums.txt"),
    ("dalfox",    "hahwul/dalfox",              "v2.13.1", "dalfox-linux-amd64.tar.gz",        ""),
]

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()

def fetch_text(url: str) -> str:
    for attempt in range(1, 11):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "poleaxe-builder/1.0.7"})
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read().decode("utf-8", errors="replace")
        except Exception as exc:
            if attempt == 10:
                raise
            print(f"  retry {attempt}/10 for {url}: {exc}", flush=True)
            time.sleep(min(10, attempt * 2))
    raise RuntimeError("unreachable")

def download_resumable(url: str, dest: Path) -> None:
    part = dest.with_suffix(dest.suffix + ".part")
    for attempt in range(1, 16):
        try:
            existing = part.stat().st_size if part.exists() else 0
            headers = {"User-Agent": "poleaxe-builder/1.0.7"}
            if existing > 0:
                headers["Range"] = f"bytes={existing}-"
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=90) as r:
                status = getattr(r, "status", 200)
                mode = "ab" if (existing > 0 and status == 206) else "wb"
                with part.open(mode) as out:
                    while True:
                        buf = r.read(65536)
                        if not buf:
                            break
                        out.write(buf)
            part.replace(dest)
            return
        except Exception as exc:
            if attempt == 15:
                raise
            print(f"  retry {attempt}/15 for {dest.name}: {exc}", flush=True)
            time.sleep(min(12, attempt * 2))

def parse_expected_sha(cs_text: str, asset_name: str) -> str:
    for line in cs_text.splitlines():
        if asset_name not in line:
            continue
        m = re.search(r"\b([0-9a-fA-F]{64})\b", line)
        if m:
            return m.group(1).lower()
    raise RuntimeError(f"Checksum entry not found for {asset_name}")

def extract_elf(archive: Path, tool_name: str) -> bytes:
    candidates = []
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                base = Path(info.filename).name
                data = zf.read(info)
                if data[:4] == b"\x7fELF":
                    candidates.append((base, data))
    else:
        with tarfile.open(archive, "r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                f = tf.extractfile(m)
                if not f:
                    continue
                data = f.read()
                if data[:4] == b"\x7fELF":
                    candidates.append((Path(m.name).name, data))
    if not candidates:
        raise RuntimeError(f"No ELF binary found inside {archive.name}")
    for base, data in candidates:
        if base == tool_name:
            return data
    return candidates[0][1]

for name, repo, tag, asset, cs_file in RELEASES:
    base_url = f"https://github.com/{repo}/releases/download/{tag}"
    cached = CACHE_DIR / f"{name}-{tag}-{asset}"
    expected_sha = ""
    if cs_file:
        expected_sha = parse_expected_sha(fetch_text(f"{base_url}/{cs_file}"), asset)

    if cached.exists():
        if expected_sha and sha256_file(cached) != expected_sha:
            print(f"[{name}] cached archive checksum mismatch; re-downloading", flush=True)
            cached.unlink()
        else:
            print(f"[{name}] using cached {asset}", flush=True)

    if not cached.exists():
        print(f"[{name}] downloading {asset} ({tag})...", flush=True)
        download_resumable(f"{base_url}/{asset}", cached)
        if expected_sha:
            actual_sha = sha256_file(cached)
            if actual_sha != expected_sha:
                cached.unlink(missing_ok=True)
                raise RuntimeError(f"SHA-256 mismatch for {asset}: expected {expected_sha}, got {actual_sha}")

    elf_bytes = extract_elf(cached, name)
    target_bin = OUT_DIR / name
    target_bin.write_bytes(elf_bytes)
    os.chmod(target_bin, 0o755)
    verif = f"sha256={expected_sha[:12]}.. OK" if expected_sha else f"elf_size={len(elf_bytes)} OK"
    print(f"[{name:10s}] installed -> {target_bin} ({verif})", flush=True)
PY

# Stage 2: Hardened non-root Linux execution worker
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/apps/api \
    HOME=/tmp/poleaxe_home \
    XDG_CONFIG_HOME=/tmp/poleaxe_home/.config \
    XDG_CACHE_HOME=/tmp/poleaxe_home/.cache

RUN apt-get update && apt-get install -y --no-install-recommends \
    git ca-certificates dnsutils libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

# Install SQLmap pinned to release tag 1.10.12 (reproducible build)
RUN git clone --depth 1 --branch 1.10.12 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap && \
    ln -s /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap && \
    chmod +x /opt/sqlmap/sqlmap.py

RUN useradd -m -u 10001 -s /usr/sbin/nologin poleaxe

WORKDIR /app
COPY apps/api/requirements.txt /app/requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip pip install --default-timeout=180 --retries 15 -r /app/requirements.txt

# Copy Go binaries AFTER pip install so Python httpx CLI stub cannot overwrite ProjectDiscovery httpx
COPY --from=toolbuilder /go/bin/subfinder /usr/local/bin/subfinder
COPY --from=toolbuilder /go/bin/nuclei /usr/local/bin/nuclei
COPY --from=toolbuilder /go/bin/katana /usr/local/bin/katana
COPY --from=toolbuilder /go/bin/ffuf /usr/local/bin/ffuf
COPY --from=toolbuilder /go/bin/amass /usr/local/bin/amass
COPY --from=toolbuilder /go/bin/httpx /usr/local/bin/httpx
COPY --from=toolbuilder /go/bin/naabu /usr/local/bin/naabu
COPY --from=toolbuilder /go/bin/dnsx /usr/local/bin/dnsx
COPY --from=toolbuilder /go/bin/gau /usr/local/bin/gau
COPY --from=toolbuilder /go/bin/dalfox /usr/local/bin/dalfox

COPY packages /app/packages
COPY apps/api /app/apps/api
COPY apps/egress /app/apps/egress
COPY apps/worker /app/apps/worker

RUN mkdir -p /data/storage /data/repositories /tmp/poleaxe_jobs \
    /tmp/poleaxe_home/.config /tmp/poleaxe_home/.cache \
    && chown -R poleaxe:poleaxe /app /data /tmp/poleaxe_jobs /tmp/poleaxe_home

USER poleaxe

CMD ["sh", "-c", "exec celery -A app.workers.celery_app:celery_app worker --loglevel=info --concurrency=${WORKER_CONCURRENCY:-3}"]
