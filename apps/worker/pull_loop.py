from __future__ import annotations

import contextlib
import hashlib
import json
import os
import signal
import subprocess
import threading
import time
import uuid
from typing import Any, Callable

import httpx

from apps.api.app.internal_callback.identity import WorkerHMACVerifier

ExecutorFn = Callable[[dict[str, Any], Callable[[str], None], threading.Event], tuple[str, bytes | None]]


def run_subprocess_isolated(
    cmd: list[str],
    env_extra: dict[str, str],
    on_line: Callable[[str], None],
    cancel_event: threading.Event,
    cwd: str = "/tmp",
) -> tuple[str, bytes]:
    """Menjalankan binary tool dalam POSIX session/process group terpisah agar bisa dibunuh instan."""
    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": "/tmp",
        "LANG": "C.UTF-8",
    }
    clean_env.update(env_extra)

    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=clean_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
    )
    pgid = proc.pid
    output_lines: list[str] = []

    def _watchdog() -> None:
        while proc.poll() is None:
            if cancel_event.wait(timeout=0.05):
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(pgid, signal.SIGKILL)
                break

    wd = threading.Thread(target=_watchdog, daemon=True)
    wd.start()

    assert proc.stdout is not None
    for line in proc.stdout:
        clean = line.rstrip("\r\n")
        output_lines.append(clean)
        on_line(clean)
        if cancel_event.is_set():
            break

    proc.wait(timeout=5.0)
    if cancel_event.is_set():
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pgid, signal.SIGKILL)
    status = "cancelled" if cancel_event.is_set() else ("succeeded" if proc.returncode == 0 else "failed")
    return status, ("\n".join(output_lines) + "\n").encode("utf-8")


class WorkerPullRunner:
    """Stateless worker client (Opsi A): HTTP Pull + Lease + Heartbeat + Buffered Events + SHA-256 Artifacts."""

    def __init__(
        self,
        worker_id: str,
        worker_pool: str,
        worker_secret: str,
        callback_base_url: str,
        egress_proxy_url: str,
        http_client: httpx.Client | None = None,
        heartbeat_interval_sec: float = 0.2,
    ) -> None:
        self.worker_id = worker_id
        self.worker_pool = worker_pool
        self.worker_secret = worker_secret
        self.callback_base_url = callback_base_url.rstrip("/")
        self.egress_proxy_url = egress_proxy_url
        self.heartbeat_interval_sec = heartbeat_interval_sec
        self._client = http_client or httpx.Client(base_url=self.callback_base_url, timeout=15.0, trust_env=False)

    def poll_once(self, executor: ExecutorFn) -> str | None:
        path = "/api/v1/internal/worker/poll"
        body = json.dumps({"worker_pool": self.worker_pool}).encode("utf-8")
        ts = str(int(time.time()))
        sig = WorkerHMACVerifier.sign(self.worker_secret, self.worker_id, ts, "POST", path, body)

        resp = self._client.post(
            path,
            content=body,
            headers={
                "Content-Type": "application/json",
                "X-POLEAXE-Worker-Id": self.worker_id,
                "X-POLEAXE-Timestamp": ts,
                "X-POLEAXE-Signature": sig,
            },
        )
        if resp.status_code == 204:
            return None
        resp.raise_for_status()

        lease = resp.json()
        job_id: str = lease["job_id"]
        job_token: str = lease["job_token"]
        payload: dict[str, Any] = lease["payload"]

        lock = threading.RLock()
        current_token = job_token
        cancel_event = threading.Event()
        stop_bg = threading.Event()
        event_buffer: list[dict[str, Any]] = []
        seq_counter = 0

        def auth_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
            with lock:
                h = {"Authorization": f"Bearer {current_token}"}
            if extra:
                h.update(extra)
            return h

        def on_line(line: str) -> None:
            nonlocal seq_counter
            with lock:
                seq_counter += 1
                event_buffer.append(
                    {
                        "sequence_number": seq_counter,
                        "level": "info",
                        "message": line[:8192],
                        "timestamp": time.time(),
                    }
                )

        def flush_events() -> None:
            with lock:
                if not event_buffer:
                    return
                batch = event_buffer[:100]
                del event_buffer[:100]

            idem_key = str(uuid.uuid4())
            for attempt in range(3):
                r = self._client.post(
                    f"/api/v1/internal/worker/jobs/{job_id}/events/batch",
                    json={"events": batch},
                    headers=auth_headers({"X-Idempotency-Key": idem_key}),
                )
                if r.status_code == 200:
                    return
                if r.status_code in (401, 403, 422):
                    cancel_event.set()
                    return
                time.sleep(0.05 * (2**attempt))

        def heartbeat_loop() -> None:
            nonlocal current_token
            while not stop_bg.wait(timeout=self.heartbeat_interval_sec):
                flush_events()
                with contextlib.suppress(Exception):
                    r = self._client.post(
                        f"/api/v1/internal/worker/jobs/{job_id}/heartbeat",
                        json={"cpu_percent": 5.0, "rss_mb": 48.0},
                        headers=auth_headers(),
                    )
                    if r.status_code in (401, 403):
                        cancel_event.set()
                        break
                    if r.status_code == 200:
                        hb = r.json()
                        if "refreshed_job_token" in hb:
                            with lock:
                                current_token = hb["refreshed_job_token"]
                        if hb.get("command") in ("cancel", "emergency_stop"):
                            cancel_event.set()
                            break

        hb_thread = threading.Thread(target=heartbeat_loop, daemon=True)
        hb_thread.start()

        try:
            terminal_status, artifact_bytes = executor(payload, on_line, cancel_event)
        except Exception as exc:
            on_line(f"Worker execution error: {exc}")
            terminal_status, artifact_bytes = "failed", None
        finally:
            stop_bg.set()
            hb_thread.join(timeout=2.0)

        while True:
            with lock:
                empty = len(event_buffer) == 0
            if empty:
                break
            flush_events()

        if artifact_bytes is not None and terminal_status == "succeeded":
            sha_hex = hashlib.sha256(artifact_bytes).hexdigest()
            self._client.post(
                f"/api/v1/internal/worker/jobs/{job_id}/artifacts",
                files={"file": ("output.txt", artifact_bytes, "text/plain")},
                headers=auth_headers(
                    {
                        "X-Idempotency-Key": str(uuid.uuid4()),
                        "X-Content-SHA256": sha_hex,
                    }
                ),
            )

        self._client.post(
            f"/api/v1/internal/worker/jobs/{job_id}/complete",
            json={"status": terminal_status, "summary": {"events": seq_counter}},
            headers=auth_headers(),
        )
        return job_id
