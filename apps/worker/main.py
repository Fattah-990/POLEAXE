from __future__ import annotations

import os
import signal
import threading
import time

from apps.worker.pull_loop import WorkerPullRunner, run_subprocess_isolated


def main() -> None:
    worker_id = os.environ["WORKER_ID"]
    worker_pool = os.environ["WORKER_POOL"]
    worker_secret = os.environ["WORKER_HMAC_SECRET"]
    callback_url = os.environ.get("CALLBACK_BASE_URL", "http://api-internal-callback:8090")
    proxy_url = os.environ.get("HTTP_PROXY", "http://egress-gateway:8080")
    poll_interval = float(os.environ.get("POLL_INTERVAL_SEC", "1.0"))

    shutdown = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: shutdown.set())
    signal.signal(signal.SIGINT, lambda *_: shutdown.set())

    runner = WorkerPullRunner(
        worker_id=worker_id,
        worker_pool=worker_pool,
        worker_secret=worker_secret,
        callback_base_url=callback_url,
        egress_proxy_url=proxy_url,
        heartbeat_interval_sec=2.0,
    )
    print(f"[{worker_id}] Started stateless pull worker (pool={worker_pool})", flush=True)

    while not shutdown.is_set():
        try:
            def _exec(payload, on_line, cancel_ev):
                job_proxy = str(payload.get("_egress_proxy_url") or proxy_url)
                timeout_sec = float(payload.get("timeout_seconds", 300.0))
                return run_subprocess_isolated(
                    cmd=payload["cmd"],
                    env_extra={"HTTP_PROXY": job_proxy, "HTTPS_PROXY": job_proxy},
                    on_line=on_line,
                    cancel_event=cancel_ev,
                    timeout_seconds=timeout_sec,
                )

            job_id = runner.poll_once(_exec)
            if job_id is None:
                shutdown.wait(timeout=poll_interval)
        except Exception as exc:
            print(f"[{worker_id}] Poll error: {exc}", flush=True)
            shutdown.wait(timeout=2.0)


if __name__ == "__main__":
    main()
