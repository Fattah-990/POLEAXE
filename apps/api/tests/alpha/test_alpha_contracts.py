from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from apps.api.app.internal_callback.app import create_internal_callback_app
from apps.api.app.internal_callback.identity import (
    InMemoryRevocationStore,
    JobTokenManager,
    WorkerHMACVerifier,
)
from apps.api.app.internal_callback.store import InMemoryCallbackStore, LeasedJob
from apps.egress.pinned_transport import IsolatedReplayClient
from apps.egress.policy import (
    EgressPolicyEngine,
    EgressPolicyError,
    EgressSessionRegistry,
    ProjectEgressPolicy,
)


def _make_egress_setup(resolver, lab_cidrs: tuple[str, ...] = ()):
    registry = EgressSessionRegistry()
    policy = ProjectEgressPolicy(
        project_id="proj-1",
        scope_snapshot_id="snap-1",
        include_host_patterns=(r"^.*\.example\.test$", r"^app\.example\.test$"),
        exclude_host_patterns=(r"^hg\.example\.test$",),
        project_lab_cidrs=lab_cidrs,
        per_host_rate_limit_req_per_sec=10.0,
    )
    registry.register("job-a", policy)
    engine = EgressPolicyEngine(registry=registry, resolver=resolver)
    return registry, engine


def test_egress_blocks_cloud_metadata_and_ipv4_mapped_ipv6():
    _, engine = _make_egress_setup(resolver=lambda h, p: ["169.254.169.254"])
    with pytest.raises(EgressPolicyError, match="metadata"):
        engine.validate_url("job-a", "https://app.example.test/")

    _, engine_v6 = _make_egress_setup(resolver=lambda h, p: ["::ffff:169.254.169.254"])
    with pytest.raises(EgressPolicyError, match="metadata"):
        engine_v6.validate_url("job-a", "https://app.example.test/")


def test_egress_blocks_dual_stack_partial_private_ipv6():
    _, engine = _make_egress_setup(resolver=lambda h, p: ["93.184.216.34", "::1"])
    with pytest.raises(EgressPolicyError, match="internal/terlarang"):
        engine.validate_url("job-a", "https://app.example.test/")


def test_egress_private_lab_cidr_is_strictly_per_project():
    registry = EgressSessionRegistry()
    registry.register(
        "job-lab",
        ProjectEgressPolicy(
            project_id="proj-lab",
            scope_snapshot_id="snap-lab",
            include_host_patterns=(r"^target\.lab\.local$",),
            project_lab_cidrs=("10.10.0.0/24",),
        ),
    )
    registry.register(
        "job-prod",
        ProjectEgressPolicy(
            project_id="proj-prod",
            scope_snapshot_id="snap-prod",
            include_host_patterns=(r"^target\.lab\.local$",),
            project_lab_cidrs=(),
        ),
    )
    engine = EgressPolicyEngine(registry=registry, resolver=lambda h, p: ["10.10.0.5"])

    decision = engine.validate_url("job-lab", "https://target.lab.local/")
    assert decision.pinned_ip == "10.10.0.5"

    with pytest.raises(EgressPolicyError, match="internal/terlarang"):
        engine.validate_url("job-prod", "https://target.lab.local/")


def test_egress_hard_exclude_and_emergency_stop_fail_closed():
    registry, engine = _make_egress_setup(resolver=lambda h, p: ["93.184.216.34"])

    with pytest.raises(EgressPolicyError, match="hard-exclude"):
        engine.validate_url("job-a", "https://hg.example.test/")

    assert engine.validate_url("job-a", "https://app.example.test/").pinned_ip == "93.184.216.34"

    assert registry.revoke_session("job-a") is True
    with pytest.raises(EgressPolicyError, match="emergency stop"):
        engine.validate_url("job-a", "https://app.example.test/")


def test_isolated_replay_blocks_redirect_to_internal_or_out_of_scope():
    def resolver(host: str, port: int) -> list[str]:
        if host == "app.example.test":
            return ["93.184.216.34"]
        if host == "rebind.example.test":
            return ["127.0.0.1"]
        return ["93.184.216.34"]

    _, engine = _make_egress_setup(resolver=resolver)

    def mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "app.example.test":
            return httpx.Response(302, headers={"Location": "http://rebind.example.test/admin"})
        return httpx.Response(200, text="should never reach")

    client = IsolatedReplayClient(
        job_id="job-a",
        policy_engine=engine,
        transport=httpx.MockTransport(mock_handler),
    )
    with pytest.raises(EgressPolicyError, match="internal/terlarang"):
        client.send("GET", "https://app.example.test/start")
    client.close()


def _make_callback_test_client(tmp_path: Path):
    store = InMemoryCallbackStore(artifact_root=tmp_path / "artifacts")
    store.enqueue(LeasedJob(job_id="job-A", project_id="p1", scope_snapshot_id="s1", worker_pool="go-core", payload={"tool": "httpx"}))
    store.enqueue(LeasedJob(job_id="job-B", project_id="p2", scope_snapshot_id="s2", worker_pool="go-core", payload={"tool": "nuclei"}))

    worker_secret = "super-secret-worker-key-01"
    hmac_verifier = WorkerHMACVerifier(worker_secrets={"go-core-01": worker_secret})
    token_manager = JobTokenManager(
        signing_secret="jwt-internal-signing-secret-32bytes!",
        revocation_store=InMemoryRevocationStore(),
    )
    egress_registry = EgressSessionRegistry()
    egress_registry.register(
        "job-A",
        ProjectEgressPolicy(project_id="p1", scope_snapshot_id="s1", include_host_patterns=(r"^app\.example\.test$",)),
    )

    app = create_internal_callback_app(
        store=store,
        hmac_verifier=hmac_verifier,
        token_manager=token_manager,
        egress_registry=egress_registry,
    )
    return TestClient(app), store, worker_secret, egress_registry


def _signed_poll(client: TestClient, worker_secret: str, pool: str = "go-core"):
    body = json.dumps({"worker_pool": pool}).encode("utf-8")
    ts = str(int(time.time()))
    sig = WorkerHMACVerifier.sign(worker_secret, "go-core-01", ts, "POST", "/api/v1/internal/worker/poll", body)
    return client.post(
        "/api/v1/internal/worker/poll",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-POLEAXE-Worker-Id": "go-core-01",
            "X-POLEAXE-Timestamp": ts,
            "X-POLEAXE-Signature": sig,
        },
    )


def test_callback_cross_job_token_rejected_and_idempotent_delivery(tmp_path: Path):
    client, store, worker_secret, egress_registry = _make_callback_test_client(tmp_path)

    r_poll = _signed_poll(client, worker_secret)
    assert r_poll.status_code == 200
    data = r_poll.json()
    assert data["job_id"] == "job-A"
    token_a = data["job_token"]

    r_cross = client.post(
        "/api/v1/internal/worker/jobs/job-B/events/batch",
        json={"events": [{"sequence_number": 1, "level": "info", "message": "spoof"}]},
        headers={"Authorization": f"Bearer {token_a}", "X-Idempotency-Key": "idem-cross-1"},
    )
    assert r_cross.status_code == 403

    ev_payload = {"events": [{"sequence_number": 1, "level": "info", "message": "line 1"}]}
    r_ev1 = client.post(
        "/api/v1/internal/worker/jobs/job-A/events/batch",
        json=ev_payload,
        headers={"Authorization": f"Bearer {token_a}", "X-Idempotency-Key": "idem-ev-1"},
    )
    r_ev2 = client.post(
        "/api/v1/internal/worker/jobs/job-A/events/batch",
        json=ev_payload,
        headers={"Authorization": f"Bearer {token_a}", "X-Idempotency-Key": "idem-ev-1"},
    )
    assert r_ev1.status_code == 200 and r_ev1.json()["accepted"] == 1
    assert r_ev2.status_code == 200 and r_ev2.json()["duplicate"] is True
    assert len(store.events["job-A"]) == 1

    raw_artifact = b'{"host":"app.example.test","status":200}\n'
    good_sha = hashlib.sha256(raw_artifact).hexdigest()

    r_bad_art = client.post(
        "/api/v1/internal/worker/jobs/job-A/artifacts",
        files={"file": ("httpx.jsonl", raw_artifact, "application/json")},
        headers={
            "Authorization": f"Bearer {token_a}",
            "X-Idempotency-Key": "idem-art-bad",
            "X-Content-SHA256": "0" * 64,
        },
    )
    assert r_bad_art.status_code == 422
    assert len(store.artifacts) == 0

    r_art1 = client.post(
        "/api/v1/internal/worker/jobs/job-A/artifacts",
        files={"file": ("httpx.jsonl", raw_artifact, "application/json")},
        headers={
            "Authorization": f"Bearer {token_a}",
            "X-Idempotency-Key": "idem-art-1",
            "X-Content-SHA256": good_sha,
        },
    )
    r_art2 = client.post(
        "/api/v1/internal/worker/jobs/job-A/artifacts",
        files={"file": ("httpx.jsonl", raw_artifact, "application/json")},
        headers={
            "Authorization": f"Bearer {token_a}",
            "X-Idempotency-Key": "idem-art-1",
            "X-Content-SHA256": good_sha,
        },
    )
    assert r_art1.status_code == 200 and r_art1.json()["duplicate"] is False
    assert r_art2.status_code == 200 and r_art2.json()["duplicate"] is True
    assert r_art1.json()["artifact_id"] == r_art2.json()["artifact_id"]
    assert len(store.artifacts) == 1

    r_comp = client.post(
        "/api/v1/internal/worker/jobs/job-A/complete",
        json={"status": "succeeded", "summary": {"count": 1}},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert r_comp.status_code == 200

    r_after = client.post(
        "/api/v1/internal/worker/jobs/job-A/heartbeat",
        json={"cpu_percent": 1.0, "rss_mb": 32.0},
        headers={"Authorization": f"Bearer {token_a}"},
    )
    assert r_after.status_code == 401

    with pytest.raises(EgressPolicyError, match="emergency stop"):
        egress_registry.get_active("job-A")
