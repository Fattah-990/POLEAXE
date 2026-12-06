from __future__ import annotations

from urllib.parse import urljoin, urlparse

import httpcore
import httpx

from apps.egress.policy import EgressPolicyEngine, EgressPolicyError

REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
SENSITIVE_REDIRECT_HEADERS = {"authorization", "cookie", "proxy-authorization"}


def _origin_tuple(url: str) -> tuple[str, str, int]:
    p = urlparse(url)
    scheme = (p.scheme or "http").lower()
    host = (p.hostname or "").lower().rstrip(".")
    port = p.port or (443 if scheme == "https" else 80)
    return scheme, host, port


class PinnedHTTPTransport(httpx.BaseTransport):
    """Transport HTTP yang mem-pin koneksi soket ke IP tervalidasi sambil menjaga Host & TLS SNI."""

    def __init__(
        self,
        job_id: str,
        policy_engine: EgressPolicyEngine,
        timeout: float = 15.0,
        verify: bool = True,
    ) -> None:
        self.job_id = job_id
        self.policy_engine = policy_engine
        self._pool = httpcore.ConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=verify),
            max_connections=20,
            keepalive_expiry=5.0,
        )
        self.timeout = timeout

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        decision = self.policy_engine.validate_url(self.job_id, str(request.url))

        default_port = 443 if decision.scheme == "https" else 80
        host_header = decision.host if decision.port == default_port else f"{decision.host}:{decision.port}"

        headers = [(k, v) for k, v in request.headers.raw if k.lower() != b"host"]
        headers.insert(0, (b"host", host_header.encode("ascii")))

        core_url = httpcore.URL(
            scheme=decision.scheme.encode("ascii"),
            host=decision.pinned_ip.encode("ascii"),
            port=decision.port,
            target=request.url.raw_path,
        )
        extensions = dict(request.extensions)
        extensions["sni_hostname"] = decision.host
        extensions.setdefault(
            "timeout",
            {"connect": self.timeout, "read": self.timeout, "write": self.timeout, "pool": self.timeout},
        )

        core_req = httpcore.Request(
            method=request.method.encode("ascii"),
            url=core_url,
            headers=headers,
            content=request.stream,
            extensions=extensions,
        )
        core_resp = self._pool.handle_request(core_req)
        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=core_resp.stream,
            extensions=core_resp.extensions,
            request=request,
        )

    def close(self) -> None:
        self._pool.close()


class IsolatedReplayClient:
    """Client replay terisolasi yang memeriksa ulang setiap redirect hop terhadap EgressPolicyEngine."""

    def __init__(
        self,
        job_id: str,
        policy_engine: EgressPolicyEngine,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 15.0,
    ) -> None:
        self.job_id = job_id
        self.policy_engine = policy_engine
        self._transport = transport or PinnedHTTPTransport(
            job_id=job_id,
            policy_engine=policy_engine,
            timeout=timeout,
        )
        self._client = httpx.Client(transport=self._transport, follow_redirects=False, timeout=timeout)

    def send(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
    ) -> httpx.Response:
        session = self.policy_engine.registry.get_active(self.job_id)
        max_redirects = session.policy.max_redirects

        current_url = url
        current_method = method.upper()
        current_content = content
        current_headers = dict(headers) if headers else None

        for hop in range(max_redirects + 1):
            if not isinstance(self._transport, PinnedHTTPTransport):
                self.policy_engine.validate_url(self.job_id, current_url)
            resp = self._client.request(
                current_method,
                current_url,
                headers=current_headers,
                content=current_content,
            )
            if resp.status_code not in REDIRECT_STATUS_CODES:
                return resp

            location = resp.headers.get("location")
            if not location:
                return resp

            if hop >= max_redirects:
                raise EgressPolicyError(f"Jumlah redirect melebihi batas maksimum ({max_redirects})")

            next_url = urljoin(current_url, location)
            if current_headers and _origin_tuple(next_url) != _origin_tuple(current_url):
                current_headers = {
                    k: v for k, v in current_headers.items() if k.lower() not in SENSITIVE_REDIRECT_HEADERS
                }
            current_url = next_url
            if resp.status_code == 303:
                current_method = "GET"
                current_content = None

        raise EgressPolicyError("Redirect tidak terselesaikan")

    def close(self) -> None:
        self._client.close()
