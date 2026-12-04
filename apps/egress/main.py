from __future__ import annotations

import asyncio
import os

import uvicorn

from apps.egress.policy import EgressPolicyEngine, EgressSessionRegistry
from apps.egress.proxy_server import EgressForwardProxy, create_egress_control_app


async def _serve() -> None:
    proxy_port = int(os.environ.get("EGRESS_PROXY_PORT", "8080"))
    control_port = int(os.environ.get("EGRESS_CONTROL_PORT", "8081"))

    registry = EgressSessionRegistry()
    engine = EgressPolicyEngine(registry=registry)
    proxy = EgressForwardProxy(policy_engine=engine)
    control_secret = os.environ.get("EGRESS_CONTROL_SECRET", "").strip() or None
    control_app = create_egress_control_app(
        registry=registry,
        proxy=proxy,
        control_secret=control_secret,
    )

    @control_app.get("/internal/health")
    def health():
        return {"status": "ok", "service": "egress-gateway"}

    bound_port = await proxy.start(host="0.0.0.0", port=proxy_port)
    print(f"[egress-gateway] Forward proxy listening on 0.0.0.0:{bound_port}", flush=True)

    config = uvicorn.Config(control_app, host="0.0.0.0", port=control_port, log_level="info")
    server = uvicorn.Server(config)
    try:
        await server.serve()
    finally:
        await proxy.stop()


if __name__ == "__main__":
    asyncio.run(_serve())
