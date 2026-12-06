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
from urllib.parse import urlsplit, urlunsplit

import httpx

from apps.api.app.internal_callback.identity import WorkerHMACVerifier

try:
    from packages.tool_adapters.base import redact_sensitive
except ImportError:
    def redact_sensitive(text: str, *_args, **_kwargs) -> str:
        return text


def _build_job_proxy_url(proxy_url: str, job_id: str) -> str:
    if not proxy_url:
        return ""
    parts = urlsplit(proxy_url)
    if not parts.hostname or parts.username:
        return proxy_url
    host_disp = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    port_part = f":{parts.port}" if parts.port else ""
    netloc = f"{job_id}:poleaxe@{host_disp}{port_part}"
    return urlunsplit((parts.scheme or "http", netloc, parts.path, parts.query, parts.fragment))

ExecutorFn = Callable[[dict[str, Any], Callable[[str], None], threading.Event], tuple[str, bytes | None]]


def run_subprocess_isolated(
    cmd: list[str],
    env_extra: dict[str, str],
    on_line: Callable[[str], None],
    cancel_event: threading.Event,
    cwd: str = "/tmp",
    timeout_seconds: float = 300.0,
    max_output_bytes: int = 10 * 1024 * 1024,
) -> tuple[str, bytes]:
    """Menjalankan binary tool dalam POSIX session/process group terpisah dengan timeout, output cap, & redaksi."""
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
        errors="replace",
        bufsize=1,
        start_new_session=True,
    )
    pgid = proc.pid
    output_lines: list[str] = []
    output_bytes = 0
    truncated = False
    timed_out = threading.Event()
    deadline = time.monotonic() + max(1.0, float(timeout_seconds))

    def _watchdog() -> None:
        while proc.poll() is None:
            if cancel_event.wait(timeout=0.05):
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(pgid, signal.SIGKILL)
                break
            if time.monotonic() >= deadline:
                timed_out.set()
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(pgid, signal.SIGKILL)
                break

    wd = threading.Thread(target=_watchdog, daemon=True)
    wd.start()

    assert proc.stdout is not None
    for line in proc.stdout:
        clean = redact_sensitive(line.rstrip("\r\n"))
        if not truncated:
            line_size = len(clean.encode("utf-8", errors="replace")) + 1
            if output_bytes + line_size <= max_output_bytes:
                output_lines.append(clean)
                output_bytes += line_size
            else:
                truncated = True
                output_lines.append("[... worker output truncated at safety limit ...]")
        on_line(clean)
        if cancel_event.is_set() or timed_out.is_set():
            break

    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=5.0)
    if cancel_event.is_set() or timed_out.is_set():
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(pgid, signal.SIGKILL)
    if timed_out.is_set():
        on_line(f"Process exceeded timeout of {int(timeout_seconds)}s and was terminated.")
        status = "failed"
    elif cancel_event.is_set():
        status = "cancelled"
    else:
        status = "succeeded" if proc.returncode == 0 else "failed"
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

        exec_payload = dict(payload)
        exec_payload.setdefault("_job_id", job_id)
        exec_payload.setdefault("_egress_proxy_url", _build_job_proxy_url(self.egress_proxy_url, job_id))

        try:
            terminal_status, artifact_bytes = executor(exec_payload, on_line, cancel_event)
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
