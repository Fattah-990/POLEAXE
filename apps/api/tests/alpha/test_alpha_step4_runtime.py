from __future__ import annotations

import asyncio
import os
import signal
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn

from apps.api.app.internal_callback.app import create_internal_callback_app
from apps.api.app.internal_callback.identity import (
    InMemoryRevocationStore,
    JobTokenManager,
    WorkerHMACVerifier,
)
from apps.api.app.internal_callback.store import InMemoryCallbackStore, LeasedJob
from apps.api.app.internal_callback.streams import InMemoryEventStreamBus
from apps.egress.policy import EgressPolicyEngine, EgressSessionRegistry, ProjectEgressPolicy
from apps.egress.proxy_server import EgressForwardProxy
from apps.worker.pull_loop import WorkerPullRunner, run_subprocess_isolated


def test_egress_forward_proxy_allows_in_scope_blocks_oob_and_kills_active_socket():
    async def _run():
        # Upstream HTTP server lokal (simulasi target sah di 127.0.0.1 lewat lab CIDR per-project)
        async def upstream_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            req = await reader.read(4096)
            if b"GET /slow" in req:
                await asyncio.sleep(5.0)
            body = b"OK_FROM_TARGET"
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            await writer.drain()
            writer.close()

        upstream = await asyncio.start_server(upstream_handler, host="127.0.0.1", port=0)
        up_port = upstream.sockets[0].getsockname()[1]

        registry = EgressSessionRegistry()
        registry.register(
            "job-proxy-1",
            ProjectEgressPolicy(
                project_id="proj-1",
                scope_snapshot_id="snap-1",
                include_host_patterns=(r"^target\.lab\.test$",),
                allowed_ports=(up_port,),
                project_lab_cidrs=("127.0.0.1/32",),
            ),
        )
        engine = EgressPolicyEngine(registry=registry, resolver=lambda h, p: ["127.0.0.1"])
        proxy = EgressForwardProxy(policy_engine=engine)
        proxy_port = await proxy.start(host="127.0.0.1", port=0)
        proxy_url = f"http://127.0.0.1:{proxy_port}"

        try:
            # 1. Request ke target in-scope berhasil
            async with httpx.AsyncClient(
                proxy=proxy_url,
                headers={"Proxy-Authorization": "Bearer job-proxy-1:tok"},
            ) as client:
                r_ok = await client.get(f"http://target.lab.test:{up_port}/hello")
                assert r_ok.status_code == 200
                assert r_ok.text == "OK_FROM_TARGET"

                # 2. Request ke host out-of-scope ditolak 403
                r_deny = await client.get(f"http://evil.outside.test:{up_port}/")
                assert r_deny.status_code == 403

            # 3. Emergency stop memutus koneksi aktif yang sedang berjalan
            async def open_slow():
                async with httpx.AsyncClient(
                    proxy=proxy_url,
                    headers={"Proxy-Authorization": "Bearer job-proxy-1:tok"},
                    timeout=5.0,
                ) as c:
                    return await c.get(f"http://target.lab.test:{up_port}/slow")

            task = asyncio.create_task(open_slow())
            await asyncio.sleep(0.15)
            closed = proxy.kill_job_connections("job-proxy-1")
            assert closed >= 1
            with pytest.raises(Exception):
                await task
        finally:
            await proxy.stop()
            upstream.close()
            await upstream.wait_closed()

    asyncio.run(_run())


def test_event_stream_bus_consumer_recovery_via_xautoclaim():
    bus = InMemoryEventStreamBus()
    stream = "poleaxe:job:events"
    group = "ui-sse-group"
    bus.ensure_group(stream, group)

    bus.xadd(stream, "job-1", {"seq": 1, "msg": "started"})
    bus.xadd(stream, "job-1", {"seq": 2, "msg": "found endpoint"})

    # Consumer-1 membaca pesan lalu crash sebelum ACK
    batch1 = bus.xreadgroup(stream, group, "consumer-1")
    assert len(batch1) == 2

    # Simulasi pesan idle melewati batas waktu
    for m in batch1:
        m.delivered_at -= 10.0

    # Consumer-2 mengambil alih pesan tertunda via XAUTOCLAIM dan meng-ACK
    recovered = bus.xautoclaim(stream, group, "consumer-2", min_idle_seconds=5.0)
    assert len(recovered) == 2
    assert [m.payload["seq"] for m in recovered] == [1, 2]
    assert bus.xack(stream, group, [m.message_id for m in recovered]) == 2


def test_worker_pull_loop_executes_and_cancels_child_process_under_2_seconds(tmp_path: Path):
    store = InMemoryCallbackStore(artifact_root=tmp_path / "artifacts")
    secret = "worker-hmac-secret-test"
    hmac_ver = WorkerHMACVerifier(worker_secrets={"go-core-01": secret})
    tok_mgr = JobTokenManager(
        signing_secret="internal-jwt-signing-secret-32b!",
        revocation_store=InMemoryRevocationStore(),
    )
    app = create_internal_callback_app(store=store, hmac_verifier=hmac_ver, token_manager=tok_mgr)

    # Jalankan Callback API pada port ephemeral lokal untuk uji end-to-end HTTP Pull
    config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error")
    server = uvicorn.Server(config)

    import socket

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    t_srv = threading.Thread(target=server.run, daemon=True)
    t_srv.start()
    while not server.started:
        time.sleep(0.02)

    try:
        runner = WorkerPullRunner(
            worker_id="go-core-01",
            worker_pool="go-core",
            worker_secret=secret,
            callback_base_url=f"http://127.0.0.1:{port}",
            egress_proxy_url="http://127.0.0.1:8080",
            heartbeat_interval_sec=0.1,
        )

        # Skenario A: Job normal + upload artefak SHA-256
        store.enqueue(
            LeasedJob(
                job_id="job-normal",
                project_id="p1",
                scope_snapshot_id="s1",
                worker_pool="go-core",
                payload={"cmd": ["sh", "-c", "echo line_one; echo line_two"]},
            )
        )
        finished = runner.poll_once(
            lambda p, on_line, cancel_ev: run_subprocess_isolated(p["cmd"], {}, on_line, cancel_ev)
        )
        assert finished == "job-normal"
        assert store.jobs["job-normal"].status == "succeeded"
        assert len(store.events["job-normal"]) == 2
        assert len(store.artifacts) == 1

        # Skenario B: Job panjang (sleep 30) dibunuh instan via Emergency Stop (< 2.0 detik)
        pid_file = tmp_path / "child.pid"
        store.enqueue(
            LeasedJob(
                job_id="job-cancel",
                project_id="p1",
                scope_snapshot_id="s1",
                worker_pool="go-core",
                payload={"cmd": ["sh", "-c", f"sleep 30 & echo $! > {pid_file}; wait"]},
            )
        )

        t_worker = threading.Thread(
            target=lambda: runner.poll_once(
                lambda p, on_line, cancel_ev: run_subprocess_isolated(p["cmd"], {}, on_line, cancel_ev)
            ),
            daemon=True,
        )
        t_worker.start()

        # Tunggu sampai child process berjalan
        deadline = time.time() + 3.0
        while not pid_file.exists() and time.time() < deadline:
            time.sleep(0.02)
        assert pid_file.exists()
        grandchild_pid = int(pid_file.read_text().strip())

        # Picu Emergency Stop dan ukur waktu penghentian
        t0 = time.monotonic()
        store.request_emergency_stop("job-cancel")
        t_worker.join(timeout=2.0)
        elapsed = time.monotonic() - t0

        assert not t_worker.is_alive()
        assert elapsed < 2.0
        assert store.jobs["job-cancel"].status == "cancelled"

        # Pastikan grandchild process (sleep 30) sudah mati (reaped atau zombie Z di bawah PID 1)
        def _is_dead_or_zombie(pid: int) -> bool:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            stat_path = Path(f"/proc/{pid}/stat")
            if not stat_path.exists():
                return True
            state = stat_path.read_text().rsplit(")", 1)[1].split()[0]
            return state == "Z"

        assert _is_dead_or_zombie(grandchild_pid)
    finally:
        server.should_exit = True
        t_srv.join(timeout=2.0)
