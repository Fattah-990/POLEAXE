from __future__ import annotations

import asyncio
import base64
import contextlib
import hmac
import threading
from typing import Callable
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from apps.egress.policy import (
    EgressPolicyEngine,
    EgressPolicyError,
    EgressSessionRegistry,
    ProjectEgressPolicy,
    VALID_POLICY_MODES,
)


class RegisterSessionRequest(BaseModel):
    job_id: str
    project_id: str
    scope_snapshot_id: str
    include_host_patterns: list[str]
    exclude_host_patterns: list[str] = []
    allowed_ports: list[int] = [80, 443]
    project_lab_cidrs: list[str] = []
    exclude_cidrs: list[str] = []
    per_host_rate_limit_req_per_sec: float = 10.0
    mode: str = "target_scope"


class EgressForwardProxy:
    """Proxy HTTP/HTTPS (CONNECT) untuk execution_net dengan DNS pinning, L4 telemetry & emergency teardown."""

    def __init__(self, policy_engine: EgressPolicyEngine) -> None:
        self.policy_engine = policy_engine
        self._lock = threading.RLock()
        self._active_writers: dict[str, set[asyncio.StreamWriter]] = {}
        self._server: asyncio.AbstractServer | None = None

    def _track_writer(self, job_id: str, writer: asyncio.StreamWriter) -> None:
        with self._lock:
            self._active_writers.setdefault(job_id, set()).add(writer)

    def _untrack_writer(self, job_id: str, writer: asyncio.StreamWriter) -> None:
        with self._lock:
            writers = self._active_writers.get(job_id)
            if writers:
                writers.discard(writer)

    def kill_job_connections(self, job_id: str) -> int:
        """Memutus paksa semua soket TCP aktif milik job_id saat Emergency Stop."""
        self.policy_engine.registry.revoke_session(job_id)
        with self._lock:
            writers = list(self._active_writers.pop(job_id, set()))
        for w in writers:
            with contextlib.suppress(Exception):
                w.close()
        return len(writers)

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        self._server = await asyncio.start_server(self._handle_client, host=host, port=port)
        sock = self._server.sockets[0]
        return int(sock.getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    @staticmethod
    async def _pipe(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        on_reset: Callable[[], None] | None = None,
    ) -> None:
        try:
            while True:
                data = await reader.read(16384)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError):
            if on_reset is not None:
                on_reset()
        except Exception:
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    @staticmethod
    def _extract_job_id(headers: dict[str, str]) -> str | None:
        if "x-poleaxe-job-id" in headers:
            return headers["x-poleaxe-job-id"].strip()
        auth = headers.get("proxy-authorization", "")
        if auth.lower().startswith("bearer "):
            token = auth.split(" ", 1)[1].strip()
            return token.split(":", 1)[0]
        if auth.lower().startswith("basic "):
            encoded = auth.split(" ", 1)[1].strip()
            try:
                decoded = base64.b64decode(encoded).decode("utf-8", errors="ignore")
                user = decoded.split(":", 1)[0].strip()
                if user:
                    return user
            except Exception:
                return None
        return None

    async def _send_error(self, writer: asyncio.StreamWriter, status: int, reason: str, msg: str) -> None:
        body = msg.encode("utf-8", errors="replace")
        resp = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        with contextlib.suppress(Exception):
            writer.write(resp)
            await writer.drain()
            writer.close()

    async def _handle_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        job_id: str | None = None
        remote_writer: asyncio.StreamWriter | None = None
        try:
            raw_head = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), timeout=10.0)
        except Exception:
            with contextlib.suppress(Exception):
                client_writer.close()
            return

        lines = raw_head.decode("latin-1").split("\r\n")
        request_line = lines[0].strip()
        parts = request_line.split(" ")
        if len(parts) < 3:
            await self._send_error(client_writer, 400, "Bad Request", "Malformed proxy request")
            return

        method, target, version = parts[0].upper(), parts[1], parts[2]
        headers: dict[str, str] = {}
        raw_header_lines: list[str] = []
        host_header_count = 0
        for line in lines[1:]:
            if not line or ":" not in line:
                continue
            k, v = line.split(":", 1)
            kl = k.strip().lower()
            if kl == "host":
                host_header_count += 1
            headers[kl] = v.strip()
            if kl not in (
                "proxy-authorization",
                "proxy-connection",
                "x-poleaxe-job-id",
                "connection",
                "keep-alive",
            ):
                raw_header_lines.append(line)

        if method != "CONNECT" and host_header_count > 1:
            await self._send_error(client_writer, 400, "Bad Request", "Duplicate Host headers rejected")
            return

        job_id = self._extract_job_id(headers)
        if not job_id:
            await self._send_error(client_writer, 407, "Proxy Authentication Required", "Missing job identity")
            return

        try:
            if method == "CONNECT":
                if target.startswith("["):
                    host_part, sep, rest = target[1:].partition("]")
                    if not sep:
                        await self._send_error(client_writer, 400, "Bad Request", "Malformed IPv6 CONNECT target")
                        return
                    port_part = rest[1:] if rest.startswith(":") else ""
                elif ":" in target:
                    host_part, _, port_part = target.rpartition(":")
                else:
                    host_part, port_part = target, ""

                if not host_part or (port_part and not port_part.isdigit()):
                    await self._send_error(client_writer, 400, "Bad Request", "Malformed CONNECT target")
                    return
                port = int(port_part) if port_part else 443
                scheme = "https" if port == 443 else "http"
                url_host = f"[{host_part}]" if ":" in host_part else host_part
                decision = await asyncio.to_thread(
                    self.policy_engine.validate_url,
                    job_id,
                    f"{scheme}://{url_host}:{port}/",
                )
            else:
                decision = await asyncio.to_thread(self.policy_engine.validate_url, job_id, target)
        except EgressPolicyError as exc:
            await self._send_error(client_writer, 403, "Forbidden", f"Egress policy blocked: {exc}")
            return

        try:
            remote_reader, remote_writer = await asyncio.wait_for(
                asyncio.open_connection(decision.pinned_ip, decision.port),
                timeout=10.0,
            )
            self.policy_engine.registry.record_event(job_id, "connect")
        except asyncio.TimeoutError as exc:
            self.policy_engine.registry.record_event(job_id, "upstream_timeout")
            await self._send_error(client_writer, 504, "Gateway Timeout", f"Upstream connect timed out: {exc}")
            return
        except (ConnectionResetError, ConnectionRefusedError) as exc:
            self.policy_engine.registry.record_event(job_id, "upstream_reset")
            await self._send_error(client_writer, 502, "Bad Gateway", f"Upstream connect reset/refused: {exc}")
            return
        except Exception as exc:
            await self._send_error(client_writer, 502, "Bad Gateway", f"Upstream connect failed: {exc}")
            return

        self._track_writer(job_id, client_writer)
        self._track_writer(job_id, remote_writer)

        def _on_upstream_reset() -> None:
            if job_id:
                self.policy_engine.registry.record_event(job_id, "upstream_reset")

        try:
            if method == "CONNECT":
                client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_writer.drain()
            else:
                parsed = urlparse(target)
                path = parsed.path or "/"
                if parsed.query:
                    path = f"{path}?{parsed.query}"
                raw_header_lines.append("Connection: close")
                outbound_head = f"{method} {path} {version}\r\n" + "\r\n".join(raw_header_lines) + "\r\n\r\n"
                remote_writer.write(outbound_head.encode("latin-1"))
                await remote_writer.drain()

            await asyncio.gather(
                self._pipe(client_reader, remote_writer),
                self._pipe(remote_reader, client_writer, on_reset=_on_upstream_reset),
            )
        finally:
            self._untrack_writer(job_id, client_writer)
            self._untrack_writer(job_id, remote_writer)
            with contextlib.suppress(Exception):
                remote_writer.close()
            with contextlib.suppress(Exception):
                client_writer.close()


def create_egress_control_app(
    registry: EgressSessionRegistry,
    proxy: EgressForwardProxy,
    control_secret: str | None = None,
    require_secret: bool = False,
) -> FastAPI:
    app = FastAPI(title="POLEAXE Egress Gateway Control", docs_url=None, redoc_url=None)

    def _require_control_secret(x_egress_control_secret: str | None = Header(default=None)) -> None:
        if not control_secret:
            if require_secret:
                raise HTTPException(status_code=503, detail="Fail-closed: EGRESS_CONTROL_SECRET is not configured.")
            return
        if not x_egress_control_secret or not hmac.compare_digest(x_egress_control_secret, control_secret):
            raise HTTPException(status_code=403, detail="Invalid or missing egress control secret.")

    @app.post("/internal/egress/sessions", dependencies=[Depends(_require_control_secret)])
    def register_session(req: RegisterSessionRequest):
        if req.mode not in VALID_POLICY_MODES:
            raise HTTPException(status_code=400, detail=f"Invalid egress mode: {req.mode}")
        registry.register(
            req.job_id,
            ProjectEgressPolicy(
                project_id=req.project_id,
                scope_snapshot_id=req.scope_snapshot_id,
                include_host_patterns=tuple(req.include_host_patterns),
                exclude_host_patterns=tuple(req.exclude_host_patterns),
                allowed_ports=tuple(req.allowed_ports),
                project_lab_cidrs=() if req.mode == "passive_intel" else tuple(req.project_lab_cidrs),
                exclude_cidrs=tuple(req.exclude_cidrs),
                per_host_rate_limit_req_per_sec=req.per_host_rate_limit_req_per_sec,
                mode=req.mode,
            ),
        )
        return {"registered": True, "job_id": req.job_id, "mode": req.mode}

    @app.get("/internal/egress/sessions/{job_id}/telemetry", dependencies=[Depends(_require_control_secret)])
    def session_telemetry(job_id: str):
        tel = registry.get_telemetry(job_id)
        if tel is None:
            raise HTTPException(status_code=404, detail="Session tidak ditemukan")
        return {"job_id": job_id, "l4_telemetry": tel}

    @app.delete("/internal/egress/sessions/{job_id}", dependencies=[Depends(_require_control_secret)])
    def kill_session(job_id: str):
        tel = registry.get_telemetry(job_id)
        closed_sockets = proxy.kill_job_connections(job_id)
        if closed_sockets == 0 and tel is None:
            raise HTTPException(status_code=404, detail="Session tidak ditemukan")
        return {
            "revoked": True,
            "job_id": job_id,
            "closed_sockets": closed_sockets,
            "l4_telemetry": tel or {},
        }

    return app
