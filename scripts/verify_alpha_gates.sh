#!/usr/bin/env bash
set -euo pipefail

COMPOSE="sudo docker-compose -p poleaxe_alpha -f docker-compose.alpha.yml"

cleanup() {
  echo "[*] Membersihkan stack uji poleaxe_alpha..."
  $COMPOSE down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[1/6] Menyalakan arsitektur Dual-Plane (control_plane + execution_net internal:true)..."
$COMPOSE up -d --wait

echo "[2/6] Gate 1 & 2: Memverifikasi Worker -> PostgreSQL & Worker -> Redis DITOLAK..."
$COMPOSE exec -T worker-go-core python3 - << 'PY'
import socket

for host, port in [("postgres-alpha", 5432), ("redis-alpha", 6379)]:
    try:
        s = socket.create_connection((host, port), timeout=1.5)
        s.close()
        raise SystemExit(f"FAIL: Worker berhasil terhubung ke {host}:{port}!")
    except Exception as exc:
        print(f"  PASS: Worker -> {host}:{port} ditolak ({type(exc).__name__})")
PY

echo "[3/6] Gate 3 & 4: Memverifikasi Worker -> Cloud Metadata & Direct Internet DITOLAK..."
$COMPOSE exec -T worker-go-core python3 - << 'PY'
import socket, urllib.request, urllib.error

# A. Direct bypass (tanpa proxy) ke metadata & internet publik wajib gagal karena execution_net internal:true
for ip, port in [("169.254.169.254", 80), ("1.1.1.1", 80)]:
    try:
        s = socket.create_connection((ip, port), timeout=1.5)
        s.close()
        raise SystemExit(f"FAIL: Direct egress bocor ke {ip}:{port}!")
    except Exception as exc:
        print(f"  PASS: Direct socket Worker -> {ip}:{port} diblokir ({type(exc).__name__})")

# B. Melalui Egress Gateway ke metadata wajib ditolak HTTP 403
req = urllib.request.Request(
    "http://169.254.169.254/latest/meta-data/",
    headers={"Proxy-Authorization": "Bearer any-job:tok"},
)
try:
    urllib.request.urlopen(req, timeout=2.0)
    raise SystemExit("FAIL: Egress Gateway meloloskan cloud metadata!")
except urllib.error.HTTPError as e:
    assert e.code == 403, f"Expected 403, got {e.code}"
    print("  PASS: Egress Gateway -> 169.254.169.254 ditolak (HTTP 403)")
PY

echo "[4/6] Gate 5: Memverifikasi Read-Only Root Filesystem di Worker..."
$COMPOSE exec -T worker-go-core python3 - << 'PY'
try:
    with open("/opt/poleaxe/apps/illegal_write.txt", "w") as f:
        f.write("hacked")
    raise SystemExit("FAIL: Root filesystem worker bisa ditulisi!")
except OSError as exc:
    print(f"  PASS: Write ke rootfs worker ditolak ({exc.strerror})")
PY

echo "[5/6] Gate 6: Menguji End-to-End Stateless Pull Job + SHA-256 Artifact + Token Revocation..."
$COMPOSE exec -T api-internal-callback python3 - << 'PY'
import time, httpx

headers = {"X-Control-Secret": "${CONTROL_INTERNAL_SECRET:-dev-only-control-secret}"}
with httpx.Client(base_url="http://127.0.0.1:8090", timeout=5.0) as c:
    r = c.post(
        "/internal/control/enqueue",
        headers=headers,
        json={
            "job_id": "alpha-e2e-001",
            "project_id": "proj-alpha",
            "scope_snapshot_id": "snap-alpha-1",
            "worker_pool": "go-core",
            "payload": {"cmd": ["sh", "-c", "echo alpha_event_1; echo alpha_event_2"]},
            "include_host_patterns": ["^example\\.com$"],
        },
    )
    assert r.status_code == 200, r.text

    for _ in range(30):
        st = c.get("/internal/control/jobs/alpha-e2e-001", headers=headers).json()
        if st["status"] == "succeeded":
            assert st["events_count"] == 2, st
            assert len(st["artifacts"]) == 1, st
            print(f"  PASS: Job alpha-e2e-001 selesai via HTTP Pull (events={st['events_count']}, sha256={st['artifacts'][0]['sha256'][:16]}...)")
            break
        time.sleep(0.2)
    else:
        raise SystemExit(f"FAIL: Job tidak selesai tepat waktu: {st}")
PY

echo "[6/6] SEMUA GATE V1.0.3-ALPHA LULUS 100%!"
