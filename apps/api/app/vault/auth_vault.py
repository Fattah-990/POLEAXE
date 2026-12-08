from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
except ImportError:
    _AESGCM = None


def _require_aesgcm_in_prod() -> None:
    if _AESGCM is None and os.environ.get("ENVIRONMENT", "production").strip().lower() == "production":
        raise RuntimeError("Fail-closed: cryptography AESGCM is required in production.")


def _aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    if _AESGCM is not None:
        return _AESGCM(key).encrypt(nonce, plaintext, aad)
    _require_aesgcm_in_prod()
    # Fallback AEAD terautentikasi (hanya untuk unit test non-produksi)
    enc_key = hmac.new(key, b"enc", hashlib.sha256).digest()
    mac_key = hmac.new(key, b"mac", hashlib.sha256).digest()
    stream = bytearray()
    counter = 0
    while len(stream) < len(plaintext):
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
        stream.extend(block)
        counter += 1
    ct = bytes(a ^ b for a, b in zip(plaintext, stream[: len(plaintext)]))
    tag = hmac.new(mac_key, aad + nonce + ct, hashlib.sha256).digest()
    return ct + tag


def _aead_decrypt(key: bytes, nonce: bytes, ciphertext_with_tag: bytes, aad: bytes) -> bytes:
    if _AESGCM is not None:
        return _AESGCM(key).decrypt(nonce, ciphertext_with_tag, aad)
    _require_aesgcm_in_prod()
    if len(ciphertext_with_tag) < 32:
        raise ValueError("Ciphertext tidak valid")
    ct, tag = ciphertext_with_tag[:-32], ciphertext_with_tag[-32:]
    enc_key = hmac.new(key, b"enc", hashlib.sha256).digest()
    mac_key = hmac.new(key, b"mac", hashlib.sha256).digest()
    expected_tag = hmac.new(mac_key, aad + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("AEAD authentication tag mismatch")
    stream = bytearray()
    counter = 0
    while len(stream) < len(ct):
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(4, "big")).digest()
        stream.extend(block)
        counter += 1
    return bytes(a ^ b for a, b in zip(ct, stream[: len(ct)]))


class KeyEncryptionProvider(Protocol):
    @property
    def kek_id(self) -> str: ...
    def wrap_dek(self, raw_dek: bytes) -> bytes: ...
    def unwrap_dek(self, wrapped_dek: bytes) -> bytes: ...


class LocalMasterKeyProvider:
    def __init__(self, master_key_bytes: bytes, kek_id: str = "local-kek-v1") -> None:
        if len(master_key_bytes) != 32:
            raise ValueError("Master key harus tepat 32 bytes (256-bit)")
        self._key = master_key_bytes
        self._kek_id = kek_id

    @property
    def kek_id(self) -> str:
        return self._kek_id

    def wrap_dek(self, raw_dek: bytes) -> bytes:
        nonce = os.urandom(12)
        ct = _aead_encrypt(self._key, nonce, raw_dek, self._kek_id.encode("utf-8"))
        return nonce + ct

    def unwrap_dek(self, wrapped_dek: bytes) -> bytes:
        nonce, ct = wrapped_dek[:12], wrapped_dek[12:]
        return _aead_decrypt(self._key, nonce, ct, self._kek_id.encode("utf-8"))


@dataclass
class VaultCredentialRecord:
    profile_id: str
    project_id: str
    name: str
    kek_id: str
    wrapped_dek_b64: str
    nonce_b64: str
    ciphertext_b64: str
    expires_at: float
    revoked: bool = False
    last_health_ok: bool = True


class AuthVault:
    def __init__(self, kek_provider: KeyEncryptionProvider) -> None:
        self.kek = kek_provider
        self._project_deks: dict[str, tuple[str, bytes]] = {}
        self._records: dict[str, VaultCredentialRecord] = {}
        self._known_secrets: set[str] = set()

    def _get_or_create_project_dek(self, project_id: str) -> tuple[str, bytes]:
        if project_id not in self._project_deks:
            raw_dek = os.urandom(32)
            wrapped = self.kek.wrap_dek(raw_dek)
            self._project_deks[project_id] = (base64.b64encode(wrapped).decode("ascii"), raw_dek)
        return self._project_deks[project_id]

    def store_secret_bundle(
        self,
        project_id: str,
        name: str,
        secret_headers: dict[str, str],
        ttl_seconds: int = 3600,
    ) -> VaultCredentialRecord:
        wrapped_dek_b64, raw_dek = self._get_or_create_project_dek(project_id)
        for v in secret_headers.values():
            if v and len(v) >= 4:
                self._known_secrets.add(v)

        profile_id = f"auth_{uuid.uuid4().hex[:12]}"
        nonce = os.urandom(12)
        plaintext = json.dumps(secret_headers, sort_keys=True).encode("utf-8")
        aad = f"{project_id}:{profile_id}".encode("utf-8")
        ct = _aead_encrypt(raw_dek, nonce, plaintext, aad)

        rec = VaultCredentialRecord(
            profile_id=profile_id,
            project_id=project_id,
            name=name,
            kek_id=self.kek.kek_id,
            wrapped_dek_b64=wrapped_dek_b64,
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            ciphertext_b64=base64.b64encode(ct).decode("ascii"),
            expires_at=time.time() + ttl_seconds,
        )
        self._records[profile_id] = rec
        return rec

    def decrypt_for_job(self, project_id: str, profile_id: str) -> dict[str, str]:
        rec = self._records.get(profile_id)
        if not rec or rec.project_id != project_id:
            raise PermissionError("Credential access policy: akses kredensial lintas-proyek ditolak")
        if rec.revoked:
            raise PermissionError("Kredensial telah dicabut (revoked)")
        if time.time() >= rec.expires_at:
            raise PermissionError("Kredensial telah kedaluwarsa (TTL expired)")
        if not rec.last_health_ok:
            raise RuntimeError("Session health check gagal: sesi tidak valid")

        raw_dek = self.kek.unwrap_dek(base64.b64decode(rec.wrapped_dek_b64))
        nonce = base64.b64decode(rec.nonce_b64)
        ct = base64.b64decode(rec.ciphertext_b64)
        aad = f"{project_id}:{profile_id}".encode("utf-8")
        plaintext = _aead_decrypt(raw_dek, nonce, ct, aad)
        return json.loads(plaintext.decode("utf-8"))

    def rotate_project_dek(self, project_id: str) -> int:
        new_raw_dek = os.urandom(32)
        new_wrapped_b64 = base64.b64encode(self.kek.wrap_dek(new_raw_dek)).decode("ascii")
        rotated = 0

        for rec in self._records.values():
            if rec.project_id != project_id or rec.revoked:
                continue
            old_raw_dek = self.kek.unwrap_dek(base64.b64decode(rec.wrapped_dek_b64))
            aad = f"{project_id}:{rec.profile_id}".encode("utf-8")
            pt = _aead_decrypt(
                old_raw_dek,
                base64.b64decode(rec.nonce_b64),
                base64.b64decode(rec.ciphertext_b64),
                aad,
            )
            new_nonce = os.urandom(12)
            new_ct = _aead_encrypt(new_raw_dek, new_nonce, pt, aad)
            rec.kek_id = self.kek.kek_id
            rec.wrapped_dek_b64 = new_wrapped_b64
            rec.nonce_b64 = base64.b64encode(new_nonce).decode("ascii")
            rec.ciphertext_b64 = base64.b64encode(new_ct).decode("ascii")
            rotated += 1

        self._project_deks[project_id] = (new_wrapped_b64, new_raw_dek)
        return rotated

    def revoke_profile(self, profile_id: str) -> None:
        if profile_id in self._records:
            self._records[profile_id].revoked = True

    def masked_preview(self, project_id: str, profile_id: str) -> dict[str, str]:
        secrets = self.decrypt_for_job(project_id, profile_id)
        out: dict[str, str] = {}
        for k, v in secrets.items():
            if len(v) <= 6:
                out[k] = "[REDACTED]"
            else:
                out[k] = f"{v[:3]}...[REDACTED]...{v[-2:]}"
        return out

    def redact_text(self, text: str) -> str:
        redacted = text
        for sec in sorted(self._known_secrets, key=len, reverse=True):
            redacted = redacted.replace(sec, "[REDACTED]")
        return redacted

    def materialize_tmpfs_header_file(self, project_id: str, profile_id: str, tmpfs_dir: Path) -> Path:
        secrets = self.decrypt_for_job(project_id, profile_id)
        tmpfs_dir.mkdir(parents=True, exist_ok=True)
        fpath = tmpfs_dir / f"auth_{uuid.uuid4().hex}.headers"
        fd = os.open(str(fpath), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            lines = "".join(f"{k}: {v}\n" for k, v in secrets.items()).encode("utf-8")
            os.write(fd, lines)
        finally:
            os.close(fd)
        os.chmod(fpath, 0o600)
        return fpath


def derive_vault_key(secret_seed: str) -> bytes:
    return hashlib.sha256(f"poleaxe-auth-vault-v1:{secret_seed}".encode("utf-8")).digest()


def decrypt_auth_profile_record(profile, secret_seed: str) -> dict[str, str]:
    """Decrypt a persisted SQLAlchemy AuthProfile record with TTL enforcement."""
    from datetime import datetime, timezone

    if profile.expires_at is not None:
        exp = profile.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if exp < datetime.now(timezone.utc):
            raise ValueError("Auth profile has expired. Create a fresh session profile.")
    nonce = base64.b64decode(profile.nonce_b64)
    ct = base64.b64decode(profile.ciphertext_b64)
    aad = f"{profile.project_id}:{profile.id}".encode("utf-8")
    raw = _aead_decrypt(derive_vault_key(secret_seed), nonce, ct, aad)
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Decrypted AuthVault payload is malformed.")
    return {str(k): str(v) for k, v in parsed.items()}


import re as _re

RECON_PROVIDER_NAME_RE = _re.compile(r"^[a-z0-9_-]{2,40}$")


def sanitize_recon_providers(raw: dict[str, list[str] | str]) -> dict[str, list[str]]:
    """Validate and normalize provider keys into Subfinder YAML list format (e.g. shodan: ['KEY'])."""
    if not isinstance(raw, dict):
        raise ValueError("providers must be a JSON object mapping provider names to key lists.")
    clean: dict[str, list[str]] = {}
    for raw_name, raw_vals in raw.items():
        name = str(raw_name).strip().lower()
        if not RECON_PROVIDER_NAME_RE.match(name):
            raise ValueError(f"Invalid recon provider name: '{raw_name}'")
        vals = [raw_vals] if isinstance(raw_vals, str) else list(raw_vals or [])
        keys: list[str] = []
        for item in vals:
            k = str(item).strip()
            if not k:
                continue
            if any(ch in k for ch in ("\r", "\n", "\x00")):
                raise ValueError(f"Provider key for '{name}' contains forbidden control characters.")
            if len(k) > 512:
                raise ValueError(f"Provider key for '{name}' exceeds maximum length (512).")
            if k not in keys:
                keys.append(k)
        if keys:
            clean[name] = keys
    return clean


def encrypt_recon_providers(user_id: str, providers: dict[str, list[str] | str], secret_seed: str) -> tuple[str, str, list[str]]:
    clean = sanitize_recon_providers(providers)
    nonce = os.urandom(12)
    plaintext = json.dumps(clean, sort_keys=True).encode("utf-8")
    aad = f"recon_providers:{user_id}".encode("utf-8")
    ct = _aead_encrypt(derive_vault_key(secret_seed), nonce, plaintext, aad)
    return (
        base64.b64encode(nonce).decode("ascii"),
        base64.b64encode(ct).decode("ascii"),
        sorted(clean.keys()),
    )


def decrypt_recon_providers(record, secret_seed: str) -> dict[str, list[str]]:
    nonce = base64.b64decode(record.nonce_b64)
    ct = base64.b64decode(record.ciphertext_b64)
    aad = f"recon_providers:{record.user_id}".encode("utf-8")
    raw = _aead_decrypt(derive_vault_key(secret_seed), nonce, ct, aad)
    parsed = json.loads(raw.decode("utf-8"))
    return sanitize_recon_providers(parsed)
