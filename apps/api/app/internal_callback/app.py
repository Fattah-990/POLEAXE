from __future__ import annotations

import time
from typing import Any, Literal

from fastapi import Depends, FastAPI, File, Header, HTTPException, Request, Response, UploadFile
from pydantic import BaseModel, Field

from apps.api.app.internal_callback.identity import AuthError, JobTokenClaims, JobTokenManager, WorkerHMACVerifier
from apps.api.app.internal_callback.store import InMemoryCallbackStore
from apps.egress.policy import EgressSessionRegistry

MAX_POLL_BYTES = 16 * 1024
MAX_HEARTBEAT_BYTES = 8 * 1024
MAX_EVENTS_BATCH_BYTES = 512 * 1024
MAX_ARTIFACT_BYTES = 50 * 1024 * 1024
MAX_COMPLETE_BYTES = 256 * 1024


class PollRequest(BaseModel):
    worker_pool: Literal["go-core", "py-validate"]


class HeartbeatRequest(BaseModel):
    cpu_percent: float = 0.0
    rss_mb: float = 0.0


class JobEventItem(BaseModel):
    sequence_number: int = Field(..., ge=1)
    level: Literal["debug", "info", "warn", "error"] = "info"
    message: str = Field(..., max_length=8192)
    timestamp: float = Field(default_factory=time.time)


class EventsBatchRequest(BaseModel):
    events: list[JobEventItem] = Field(..., min_length=1, max_length=100)


class CompleteJobRequest(BaseModel):
    status: Literal["succeeded", "failed", "cancelled", "egress_blocked"]
    summary: dict[str, Any] = Field(default_factory=dict)


def _enforce_body_limit(raw_body: bytes, max_bytes: int) -> None:
    if len(raw_body) > max_bytes:
        raise HTTPException(status_code=413, detail=f"Request body melebihi batas {max_bytes} bytes")


def create_internal_callback_app(
    store: InMemoryCallbackStore,
    hmac_verifier: WorkerHMACVerifier,
    token_manager: JobTokenManager,
    egress_registry: EgressSessionRegistry | None = None,
) -> FastAPI:
    app = FastAPI(title="POLEAXE Internal Callback API v2", docs_url=None, redoc_url=None)

    def require_job_token(required_scope: str):
        async def _dep(
            job_id: str,
            authorization: str | None = Header(default=None),
        ) -> JobTokenClaims:
            if not authorization or not authorization.startswith("Bearer "):
                raise HTTPException(status_code=401, detail="Bearer job token wajib disertakan")
            raw_token = authorization.removeprefix("Bearer ").strip()
            try:
                return token_manager.verify_token(raw_token, expected_job_id=job_id, required_scope=required_scope)
            except AuthError as exc:
                raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

        return _dep

    @app.post("/api/v1/internal/worker/poll")
    async def poll_job(
        request: Request,
        x_poleaxe_worker_id: str | None = Header(default=None),
        x_poleaxe_timestamp: str | None = Header(default=None),
        x_poleaxe_signature: str | None = Header(default=None),
    ):
        raw = await request.body()
        _enforce_body_limit(raw, MAX_POLL_BYTES)
        try:
            worker_id = hmac_verifier.verify(
                worker_id=x_poleaxe_worker_id,
                timestamp=x_poleaxe_timestamp,
                signature=x_poleaxe_signature,
                method=request.method,
                path=request.url.path,
                body=raw,
            )
        except AuthError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

        body = PollRequest.model_validate_json(raw)
        leased = store.poll_next(worker_id=worker_id, worker_pool=body.worker_pool, lease_ttl_sec=30)
        if not leased:
            return Response(status_code=204)

        job_token, jti = token_manager.issue_token(
            worker_id=worker_id,
            job_id=leased.job_id,
            project_id=leased.project_id,
            scope_snapshot_id=leased.scope_snapshot_id,
            lease_id=leased.lease_id or "",
            worker_pool=leased.worker_pool,
        )
        leased.active_jti = jti
        return {
            "job_id": leased.job_id,
            "project_id": leased.project_id,
            "scope_snapshot_id": leased.scope_snapshot_id,
            "lease_id": leased.lease_id,
            "lease_ttl_sec": 30,
            "job_token": job_token,
            "payload": leased.payload,
        }

    @app.post("/api/v1/internal/worker/jobs/{job_id}/heartbeat")
    async def job_heartbeat(
        job_id: str,
        request: Request,
        claims: JobTokenClaims = Depends(require_job_token("job:heartbeat")),
    ):
        raw = await request.body()
        _enforce_body_limit(raw, MAX_HEARTBEAT_BYTES)
        _ = HeartbeatRequest.model_validate_json(raw)

        command = store.heartbeat(job_id=job_id, lease_id=claims.lease_id, lease_ttl_sec=30)
        resp: dict[str, Any] = {"command": command, "lease_ttl_sec": 30}

        if command == "continue" and (claims.exp - int(time.time())) < 90:
            new_token, new_jti = token_manager.issue_token(
                worker_id=claims.sub.removeprefix("worker:"),
                job_id=claims.job_id,
                project_id=claims.project_id,
                scope_snapshot_id=claims.scope_snapshot_id,
                lease_id=claims.lease_id,
                worker_pool=claims.worker_pool,
            )
            store.jobs[job_id].active_jti = new_jti
            resp["refreshed_job_token"] = new_token

        return resp

    @app.post("/api/v1/internal/worker/jobs/{job_id}/events/batch")
    async def ingest_events_batch(
        job_id: str,
        request: Request,
        x_idempotency_key: str | None = Header(default=None),
        claims: JobTokenClaims = Depends(require_job_token("job:events:write")),
    ):
        if not x_idempotency_key:
            raise HTTPException(status_code=400, detail="X-Idempotency-Key wajib disertakan")
        raw = await request.body()
        _enforce_body_limit(raw, MAX_EVENTS_BATCH_BYTES)
        payload = EventsBatchRequest.model_validate_json(raw)

        accepted, duplicate = store.record_events_batch(
            job_id=job_id,
            idempotency_key=x_idempotency_key,
            events=[e.model_dump() for e in payload.events],
        )
        return {"accepted": accepted, "duplicate": duplicate}

    @app.post("/api/v1/internal/worker/jobs/{job_id}/artifacts")
    async def upload_artifact(
        job_id: str,
        file: UploadFile = File(...),
        x_idempotency_key: str | None = Header(default=None),
        x_content_sha256: str | None = Header(default=None),
        claims: JobTokenClaims = Depends(require_job_token("job:artifacts:write")),
    ):
        if not x_idempotency_key or not x_content_sha256:
            raise HTTPException(status_code=400, detail="X-Idempotency-Key dan X-Content-SHA256 wajib disertakan")

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_ARTIFACT_BYTES:
                raise HTTPException(status_code=413, detail="Ukuran artefak melebihi batas maksimum")
            chunks.append(chunk)

        raw_bytes = b"".join(chunks)
        try:
            record, duplicate = store.save_artifact_verified(
                job_id=job_id,
                idempotency_key=x_idempotency_key,
                filename=file.filename or "artifact.bin",
                expected_sha256=x_content_sha256,
                raw_bytes=raw_bytes,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return {
            "artifact_id": record.artifact_id,
            "sha256": record.sha256,
            "size_bytes": record.size_bytes,
            "duplicate": duplicate,
        }

    @app.post("/api/v1/internal/worker/jobs/{job_id}/complete")
    async def complete_job(
        job_id: str,
        request: Request,
        claims: JobTokenClaims = Depends(require_job_token("job:complete")),
    ):
        raw = await request.body()
        _enforce_body_limit(raw, MAX_COMPLETE_BYTES)
        payload = CompleteJobRequest.model_validate_json(raw)

        store.complete_job(job_id=job_id, terminal_status=payload.status)
        token_manager.revoke(claims.jti)
        if egress_registry is not None:
            egress_registry.revoke_session(job_id)

        return {"job_id": job_id, "status": payload.status, "token_revoked": True}

    return app
