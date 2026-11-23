from __future__ import annotations

import hashlib
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class LeasedJob:
    job_id: str
    project_id: str
    scope_snapshot_id: str
    worker_pool: str
    payload: dict[str, Any]
    status: str = "queued"
    lease_id: str | None = None
    leased_by: str | None = None
    lease_expires_at: float = 0.0
    active_jti: str | None = None
    last_sequence: int = 0


@dataclass
class StoredArtifact:
    artifact_id: str
    job_id: str
    filename: str
    sha256: str
    size_bytes: int
    path: str


class InMemoryCallbackStore:
    def __init__(self, artifact_root: Path) -> None:
        self._lock = threading.RLock()
        self.artifact_root = artifact_root
        self.artifact_root.mkdir(parents=True, exist_ok=True)
        self.jobs: dict[str, LeasedJob] = {}
        self.events: dict[str, list[dict[str, Any]]] = {}
        self.event_idempotency: set[tuple[str, str]] = set()
        self.artifact_idempotency: dict[tuple[str, str], StoredArtifact] = {}
        self.artifacts: dict[str, StoredArtifact] = {}
        self.dlq: list[dict[str, Any]] = []

    def enqueue(self, job: LeasedJob) -> None:
        with self._lock:
            self.jobs[job.job_id] = job
            self.events.setdefault(job.job_id, [])

    def poll_next(self, worker_id: str, worker_pool: str, lease_ttl_sec: int = 30) -> LeasedJob | None:
        now = time.time()
        with self._lock:
            for job in self.jobs.values():
                lease_expired = job.status == "running" and job.lease_expires_at < now
                if job.worker_pool == worker_pool and (job.status == "queued" or lease_expired):
                    job.status = "running"
                    job.lease_id = f"lease_{uuid.uuid4().hex[:12]}"
                    job.leased_by = worker_id
                    job.lease_expires_at = now + lease_ttl_sec
                    return job
        return None

    def heartbeat(self, job_id: str, lease_id: str, lease_ttl_sec: int = 30) -> str:
        with self._lock:
            job = self.jobs.get(job_id)
            if not job or job.lease_id != lease_id:
                return "emergency_stop"
            if job.status == "emergency_stop":
                return "emergency_stop"
            if job.status == "cancel_requested":
                return "cancel"
            job.lease_expires_at = time.time() + lease_ttl_sec
            return "continue"

    def request_emergency_stop(self, job_id: str) -> None:
        with self._lock:
            if job_id in self.jobs:
                self.jobs[job_id].status = "emergency_stop"

    def record_events_batch(
        self,
        job_id: str,
        idempotency_key: str,
        events: list[dict[str, Any]],
    ) -> tuple[int, bool]:
        with self._lock:
            key = (job_id, idempotency_key)
            if key in self.event_idempotency:
                return 0, True

            job = self.jobs[job_id]
            accepted = 0
            for ev in events:
                seq = int(ev["sequence_number"])
                if seq <= job.last_sequence:
                    continue
                job.last_sequence = seq
                self.events[job_id].append(ev)
                accepted += 1

            self.event_idempotency.add(key)
            return accepted, False

    def save_artifact_verified(
        self,
        job_id: str,
        idempotency_key: str,
        filename: str,
        expected_sha256: str,
        raw_bytes: bytes,
    ) -> tuple[StoredArtifact, bool]:
        with self._lock:
            key = (job_id, idempotency_key)
            if key in self.artifact_idempotency:
                return self.artifact_idempotency[key], True

        actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        if actual_sha256.lower() != expected_sha256.lower():
            raise ValueError(f"SHA-256 mismatch: expected={expected_sha256} actual={actual_sha256}")

        safe_name = Path(filename).name
        artifact_id = f"art_{uuid.uuid4().hex[:12]}"
        job_dir = self.artifact_root / job_id
        job_dir.mkdir(parents=True, exist_ok=True)
        dest = job_dir / f"{artifact_id}_{safe_name}"
        dest.write_bytes(raw_bytes)

        record = StoredArtifact(
            artifact_id=artifact_id,
            job_id=job_id,
            filename=safe_name,
            sha256=actual_sha256,
            size_bytes=len(raw_bytes),
            path=str(dest),
        )
        with self._lock:
            self.artifact_idempotency[key] = record
            self.artifacts[artifact_id] = record
        return record, False

    def complete_job(self, job_id: str, terminal_status: str) -> LeasedJob:
        with self._lock:
            job = self.jobs[job_id]
            job.status = terminal_status
            return job
