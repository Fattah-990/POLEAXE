from __future__ import annotations
import base64
import hashlib
import hmac
import os
import struct
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional
from urllib.parse import quote

import jwt
from fastapi import Cookie, Depends, HTTPException, status
from sqlalchemy.orm import Session

from .config import settings
from .database import get_db

PBKDF2_ITERATIONS = 310_000


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, iters_s, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        salt = base64.b64decode(salt_b64.encode())
        expected = base64.b64decode(dk_b64.encode())
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return hmac.compare_digest(candidate, expected)
    except Exception:
        return False


# Precomputed dummy PBKDF2 hash (310,000 iterations) to prevent login timing enumeration (F-07)
DUMMY_PASSWORD_HASH = hash_password("poleaxe-constant-time-dummy-secret-v102")


# ========================== RFC 6238 TOTP MFA ==========================
def generate_totp_secret(num_bytes: int = 20) -> str:
    """Generate a Base32-encoded 160-bit secret compatible with standard authenticator apps."""
    return base64.b32encode(os.urandom(num_bytes)).decode("ascii").rstrip("=")


def build_totp_uri(secret: str, email: str, issuer: str = "POLEAXE") -> str:
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def totp_code_at(secret: str, counter: int, digits: int = 6) -> str:
    padded = secret.strip().upper().replace(" ", "")
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def _totp_enc_key() -> bytes:
    seed = settings.POLEAXE_VAULT_KEY or settings.SECRET_KEY
    return hashlib.sha256(f"poleaxe-totp-secret-v1:{seed}".encode("utf-8")).digest()


def encrypt_totp_secret(secret: str, user_id: str) -> str:
    """Encrypt TOTP secret using AEAD with versioned prefix (enc:v1:nonce:ct)."""
    from app.vault.auth_vault import _aead_encrypt

    nonce = os.urandom(12)
    aad = f"totp:{user_id}".encode("utf-8")
    ct = _aead_encrypt(_totp_enc_key(), nonce, secret.encode("utf-8"), aad)
    return f"enc:v1:{base64.b64encode(nonce).decode('ascii')}:{base64.b64encode(ct).decode('ascii')}"


def decrypt_totp_secret(stored: str, user_id: str) -> str:
    """Decrypt enc:v1: TOTP secret (with seamless fallback to SECRET_KEY after VAULT_KEY rotation)."""
    if not stored or not stored.startswith("enc:v1:"):
        return stored
    from app.vault.auth_vault import _aead_decrypt

    parts = stored.split(":", 3)
    if len(parts) != 4:
        raise ValueError("Malformed encrypted TOTP secret.")
    nonce = base64.b64decode(parts[2])
    ct = base64.b64decode(parts[3])
    aad = f"totp:{user_id}".encode("utf-8")
    try:
        return _aead_decrypt(_totp_enc_key(), nonce, ct, aad).decode("utf-8")
    except Exception:
        if settings.POLEAXE_VAULT_KEY and settings.POLEAXE_VAULT_KEY != settings.SECRET_KEY:
            legacy_key = hashlib.sha256(f"poleaxe-totp-secret-v1:{settings.SECRET_KEY}".encode("utf-8")).digest()
            return _aead_decrypt(legacy_key, nonce, ct, aad).decode("utf-8")
        raise


class TotpReplayStore:
    """Prevents replay of an already-used 6-digit TOTP code within the 90s drift window."""

    def __init__(self, redis_url: Optional[str] = None) -> None:
        self._redis_url = redis_url
        self._redis = None
        self._next_retry_at: float = 0.0
        self._retry_cooldown: float = 30.0
        self._lock = threading.Lock()
        self._local: Dict[str, float] = {}

    def _get_redis(self):
        if not self._redis_url:
            return None
        if self._redis is not None:
            return self._redis
        now = time.monotonic()
        if now < self._next_retry_at:
            return None
        try:
            import redis  # type: ignore
            c = redis.Redis.from_url(self._redis_url, decode_responses=True, socket_connect_timeout=1.0, socket_timeout=1.0)
            c.ping()
            self._redis = c
        except Exception:
            self._redis = None
            self._next_retry_at = now + self._retry_cooldown
        return self._redis

    def consume_once(self, user_id: str, counter: int, ttl_seconds: int = 90) -> bool:
        key = f"poleaxe:totp_used:{user_id}:{counter}"
        client = self._get_redis()
        if client is not None:
            try:
                return bool(client.set(key, "1", nx=True, ex=ttl_seconds))
            except Exception:
                self._redis = None
                self._next_retry_at = time.monotonic() + self._retry_cooldown
        with self._lock:
            now = time.time()
            self._local = {k: v for k, v in self._local.items() if v > now}
            if key in self._local:
                return False
            self._local[key] = now + ttl_seconds
            return True


totp_replay_store = TotpReplayStore(redis_url=settings.REDIS_URL)


def verify_totp_code(
    secret: str,
    code: str,
    window: int = 1,
    period: int = 30,
    now_ts: Optional[float] = None,
    user_id: Optional[str] = None,
    enforce_replay: bool = False,
) -> bool:
    """Verify a 6-digit RFC 6238 TOTP code with +/- window step drift and optional anti-replay."""
    if not secret or not code:
        return False
    cleaned = code.strip().replace(" ", "").replace("-", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    ts = time.time() if now_ts is None else now_ts
    current_counter = int(ts // period)
    try:
        for delta in range(-window, window + 1):
            step = current_counter + delta
            expected = totp_code_at(secret, step)
            if hmac.compare_digest(cleaned, expected):
                if enforce_replay and user_id:
                    return totp_replay_store.consume_once(user_id, step, ttl_seconds=period * (window * 2 + 1))
                return True
    except Exception:
        return False
    return False


# ========================== JWT SESSION & REVOCATION (F-07) ==========================
class TokenRevocationStore:
    """Tracks revoked JWT JTIs in Redis (with thread-safe in-memory fallback for SQLite/unit tests)."""

    def __init__(self, redis_url: Optional[str] = None) -> None:
        self._redis_url = redis_url
        self._redis = None
        self._next_retry_at: float = 0.0
        self._retry_cooldown: float = 30.0
        self._lock = threading.Lock()
        self._local: Dict[str, float] = {}

    def _get_redis(self):
        if not self._redis_url:
            return None
        if self._redis is not None:
            return self._redis
        now = time.monotonic()
        if now < self._next_retry_at:
            return None
        try:
            import redis  # type: ignore
            c = redis.Redis.from_url(self._redis_url, decode_responses=True, socket_connect_timeout=1.0, socket_timeout=1.0)
            c.ping()
            self._redis = c
        except Exception:
            self._redis = None
            self._next_retry_at = now + self._retry_cooldown
        return self._redis

    def revoke(self, jti: str, exp_ts: int) -> None:
        if not jti:
            return
        ttl = max(60, int(exp_ts - time.time()) + 30)
        client = self._get_redis()
        if client is not None:
            try:
                client.setex(f"poleaxe:revoked_jti:{jti}", ttl, "1")
                return
            except Exception:
                self._redis = None
                self._next_retry_at = time.monotonic() + self._retry_cooldown
        with self._lock:
            now = time.time()
            self._local = {k: v for k, v in self._local.items() if v > now}
            self._local[jti] = float(exp_ts) + 30.0

    def is_revoked(self, jti: str) -> bool:
        if not jti:
            return False
        client = self._get_redis()
        if client is not None:
            try:
                if client.exists(f"poleaxe:revoked_jti:{jti}"):
                    return True
            except Exception:
                self._redis = None
                self._next_retry_at = time.monotonic() + self._retry_cooldown
        with self._lock:
            exp = self._local.get(jti)
            if exp is None:
                return False
            if exp <= time.time():
                self._local.pop(jti, None)
                return False
            return True


token_revocation_store = TokenRevocationStore(redis_url=settings.REDIS_URL)


def create_access_token(user_id: str, email: str, token_version: int = 1) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user_id,
        "email": email,
        "tv": int(token_version or 1),
        "jti": str(uuid.uuid4()),
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)).timestamp()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm="HS256")


def decode_access_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session token.",
        ) from exc

    jti = payload.get("jti")
    if jti and token_revocation_store.is_revoked(jti):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked.",
        )
    return payload


def get_current_user(
    db: Session = Depends(get_db),
    poleaxe_session: Optional[str] = Cookie(default=None),
):
    """Authenticate operator strictly via HttpOnly session cookie (never localStorage JWT)."""
    from app.models.models import User

    if not poleaxe_session:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")

    payload = decode_access_token(poleaxe_session)
    user = db.query(User).filter(User.id == payload["sub"], User.is_active == True).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive.")
    token_tv = int(payload.get("tv", 1) or 1)
    user_tv = int(getattr(user, "token_version", 1) or 1)
    if token_tv != user_tv:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session invalidated. Please sign in again.")
    return user
