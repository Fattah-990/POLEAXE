from __future__ import annotations

import hashlib
import hmac
import time
import uuid
from dataclasses import dataclass
from typing import Protocol

try:
    import jwt as _jwt_lib
    _JWT_EXC = _jwt_lib.PyJWTError
except ImportError:
    from jose import JWTError as _JWT_EXC
    from jose import jwt as _jwt_lib

CALLBACK_AUDIENCE = "poleaxe-internal-callback"
CALLBACK_ISSUER = "poleaxe-control-plane"


class AuthError(Exception):
    def __init__(self, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.status_code = status_code


class RevocationStore(Protocol):
    def revoke(self, jti: str, ttl_seconds: int) -> None: ...
    def is_revoked(self, jti: str) -> bool: ...


class InMemoryRevocationStore:
    def __init__(self) -> None:
        self._revoked: dict[str, float] = {}

    def revoke(self, jti: str, ttl_seconds: int) -> None:
        self._revoked[jti] = time.time() + ttl_seconds

    def is_revoked(self, jti: str) -> bool:
        exp = self._revoked.get(jti)
        if exp is None:
            return False
        if exp < time.time():
            self._revoked.pop(jti, None)
            return False
        return True


@dataclass(frozen=True)
class JobTokenClaims:
    jti: str
    sub: str
    job_id: str
    project_id: str
    scope_snapshot_id: str
    lease_id: str
    worker_pool: str
    scopes: tuple[str, ...]
    exp: int


class WorkerHMACVerifier:
    def __init__(self, worker_secrets: dict[str, str], max_skew_seconds: int = 60) -> None:
        self._secrets = worker_secrets
        self._max_skew = max_skew_seconds

    @staticmethod
    def sign(secret: str, worker_id: str, timestamp: str, method: str, path: str, body: bytes) -> str:
        body_hash = hashlib.sha256(body).hexdigest()
        canonical = f"{worker_id}\n{timestamp}\n{method.upper()}\n{path}\n{body_hash}".encode("utf-8")
        return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()

    def verify(
        self,
        worker_id: str | None,
        timestamp: str | None,
        signature: str | None,
        method: str,
        path: str,
        body: bytes,
    ) -> str:
        if not worker_id or not timestamp or not signature:
            raise AuthError("Header autentikasi worker tidak lengkap", status_code=401)

        secret = self._secrets.get(worker_id)
        if not secret:
            raise AuthError("Identitas worker tidak terdaftar", status_code=403)

        try:
            ts = int(timestamp)
        except ValueError as exc:
            raise AuthError("Timestamp signature tidak valid", status_code=401) from exc

        if abs(int(time.time()) - ts) > self._max_skew:
            raise AuthError("Timestamp signature kedaluwarsa (replay window)", status_code=401)

        expected = self.sign(secret, worker_id, timestamp, method, path, body)
        if not hmac.compare_digest(expected, signature):
            raise AuthError("Signature worker tidak valid", status_code=403)

        return worker_id


class JobTokenManager:
    def __init__(
        self,
        signing_secret: str,
        revocation_store: RevocationStore,
        default_ttl_seconds: int = 300,
    ) -> None:
        self._secret = signing_secret
        self._revocation = revocation_store
        self._default_ttl = default_ttl_seconds

    def issue_token(
        self,
        worker_id: str,
        job_id: str,
        project_id: str,
        scope_snapshot_id: str,
        lease_id: str,
        worker_pool: str,
        scopes: tuple[str, ...] = (
            "job:heartbeat",
            "job:events:write",
            "job:artifacts:write",
            "job:complete",
        ),
        ttl_seconds: int | None = None,
    ) -> tuple[str, str]:
        now = int(time.time())
        jti = str(uuid.uuid4())
        exp = now + (ttl_seconds or self._default_ttl)
        payload = {
            "iss": CALLBACK_ISSUER,
            "sub": f"worker:{worker_id}",
            "aud": CALLBACK_AUDIENCE,
            "jti": jti,
            "job_id": job_id,
            "project_id": project_id,
            "scope_snapshot_id": scope_snapshot_id,
            "lease_id": lease_id,
            "worker_pool": worker_pool,
            "scopes": list(scopes),
            "iat": now,
            "exp": exp,
        }
        token = _jwt_lib.encode(payload, self._secret, algorithm="HS256")
        if isinstance(token, bytes):
            token = token.decode("utf-8")
        return token, jti

    def verify_token(self, token: str, expected_job_id: str, required_scope: str) -> JobTokenClaims:
        try:
            decoded = _jwt_lib.decode(
                token,
                self._secret,
                algorithms=["HS256"],
                audience=CALLBACK_AUDIENCE,
                issuer=CALLBACK_ISSUER,
            )
        except _JWT_EXC as exc:
            raise AuthError(f"Job token tidak valid atau kedaluwarsa: {exc}", status_code=401) from exc

        jti = decoded["jti"]
        if self._revocation.is_revoked(jti):
            raise AuthError("Job token telah dicabut", status_code=401)

        if decoded.get("job_id") != expected_job_id:
            raise AuthError("Cross-job token ditolak", status_code=403)

        scopes = tuple(decoded.get("scopes", ()))
        if required_scope not in scopes:
            raise AuthError(f"Scope token tidak mencukupi: butuh {required_scope}", status_code=403)

        return JobTokenClaims(
            jti=jti,
            sub=decoded["sub"],
            job_id=decoded["job_id"],
            project_id=decoded["project_id"],
            scope_snapshot_id=decoded["scope_snapshot_id"],
            lease_id=decoded["lease_id"],
            worker_pool=decoded["worker_pool"],
            scopes=scopes,
            exp=int(decoded["exp"]),
        )

    def revoke(self, jti: str, ttl_seconds: int | None = None) -> None:
        self._revocation.revoke(jti, ttl_seconds or self._default_ttl)
