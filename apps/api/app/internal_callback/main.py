from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import Header, HTTPException
from pydantic import BaseModel, Field

from apps.api.app.internal_callback.app import create_internal_callback_app
from apps.api.app.internal_callback.identity import (
    InMemoryRevocationStore,
    JobTokenManager,
    WorkerHMACVerifier,
)
from apps.api.app.internal_callback.store import InMemoryCallbackStore, LeasedJob


class EnqueueControlRequest(BaseModel):
    job_id: str
    project_id: str
    scope_snapshot_id: str
    worker_pool: str = "go-core"
    payload: dict[str, Any]
    include_host_patterns: list[str] = Field(default_factory=list)
    exclude_host_patterns: list[str] = Field(default_factory=list)
    allowed_ports: list[int] = Field(default_factory=lambda: [80, 443])
    project_lab_cidrs: list[str] = Field(default_factory=list)


def build_app():
    secrets_raw = os.environ.get(
        "WORKER_HMAC_SECRETS",
        '{}',
    )
    worker_secrets = json.loads(secrets_raw)
    env_mode = os.environ.get("ENVIRONMENT", "production").strip().lower()
    jwt_secret = os.environ.get("INTERNAL_JWT_SECRET", "dev-only-internal-jwt-secret-change-me").strip()
    control_secret = os.environ.get("CONTROL_INTERNAL_SECRET", "dev-only-control-secret-change-me").strip()
    egress_control_secret = os.environ.get("EGRESS_CONTROL_SECRET", "").strip()
    egress_control_url = os.environ.get("EGRESS_CONTROL_URL", "http://egress-gateway:8081")
    artifact_root = Path(os.environ.get("ARTIFACT_ROOT", "/tmp/poleaxe_artifacts"))

    if env_mode == "production":
        for name, val in (("INTERNAL_JWT_SECRET", jwt_secret), ("CONTROL_INTERNAL_SECRET", control_secret)):
            if not val or val.startswith("dev-only-") or "REPLACE_WITH" in val or len(val) < 16:
                raise RuntimeError(f"Fail-closed: {name} must be configured with a strong secret in production.")

    store = InMemoryCallbackStore(artifact_root=artifact_root)
    verifier = WorkerHMACVerifier(worker_secrets=worker_secrets)
    token_mgr = JobTokenManager(signing_secret=jwt_secret, revocation_store=InMemoryRevocationStore())
    app = create_internal_callback_app(store=store, hmac_verifier=verifier, token_manager=token_mgr)

    @app.get("/internal/health")
    def health():
        return {"status": "ok", "service": "api-internal-callback"}

    @app.post("/internal/control/enqueue")
    def control_enqueue(
        req: EnqueueControlRequest,
        x_control_secret: str | None = Header(default=None),
    ):
        if not x_control_secret or not hmac.compare_digest(x_control_secret, control_secret):
            raise HTTPException(status_code=403, detail="Control secret tidak valid")

        # Sinkronkan policy job ke Egress Gateway via control_plane sebelum antrean dibuka
        egress_headers = {"X-Egress-Control-Secret": egress_control_secret} if egress_control_secret else {}
        with httpx.Client(timeout=5.0, trust_env=False) as client:
            r = client.post(
                f"{egress_control_url}/internal/egress/sessions",
                headers=egress_headers,
                json={
                    "job_id": req.job_id,
                    "project_id": req.project_id,
                    "scope_snapshot_id": req.scope_snapshot_id,
                    "include_host_patterns": req.include_host_patterns,
                    "exclude_host_patterns": req.exclude_host_patterns,
                    "allowed_ports": req.allowed_ports,
                    "project_lab_cidrs": req.project_lab_cidrs,
                },
            )
            r.raise_for_status()

        store.enqueue(
            LeasedJob(
                job_id=req.job_id,
                project_id=req.project_id,
                scope_snapshot_id=req.scope_snapshot_id,
                worker_pool=req.worker_pool,
                payload=req.payload,
            )
        )
        return {"enqueued": True, "job_id": req.job_id}

    @app.get("/internal/control/jobs/{job_id}")
    def control_get_job(
        job_id: str,
        x_control_secret: str | None = Header(default=None),
    ):
        if not x_control_secret or not hmac.compare_digest(x_control_secret, control_secret):
            raise HTTPException(status_code=403, detail="Control secret tidak valid")
        job = store.jobs.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job tidak ditemukan")
        job_artifacts = [
            {"artifact_id": a.artifact_id, "sha256": a.sha256, "size_bytes": a.size_bytes}
            for a in store.artifacts.values()
            if a.job_id == job_id
        ]
        return {
            "job_id": job.job_id,
            "status": job.status,
            "events_count": len(store.events.get(job_id, [])),
            "events": store.events.get(job_id, []),
            "artifacts": job_artifacts,
        }

    return app


app = build_app()

if __name__ == "__main__":
    port = int(os.environ.get("INTERNAL_CALLBACK_PORT", "8090"))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")
