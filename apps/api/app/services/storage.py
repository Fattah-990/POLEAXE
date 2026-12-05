"""
Evidence & Artifact Object Storage Service (v1.0.2 Hardened)
Supports private S3-compatible buckets (MinIO / AWS S3) and persistent local volume.
Computes SHA-256 integrity hashes on every stored artifact and enforces strict path containment.
"""
from __future__ import annotations
import hashlib
import os
from pathlib import Path
from typing import Tuple

from app.core.config import settings


class StorageService:
    def __init__(self) -> None:
        self.backend = settings.STORAGE_BACKEND.lower()
        self.base_dir = Path(settings.LOCAL_STORAGE_DIR).resolve()
        if self.backend == "local":
            self.base_dir.mkdir(parents=True, exist_ok=True)
        self._s3 = None

    def _safe_key(self, storage_key: str) -> str:
        if "\x00" in storage_key or "\\" in storage_key:
            raise ValueError("Invalid storage key.")
        cleaned = storage_key.lstrip("/")
        if not cleaned or any(part == ".." for part in Path(cleaned).parts):
            raise ValueError("Storage key traversal is forbidden.")
        return cleaned

    def _local_dest(self, storage_key: str) -> Path:
        safe_key = self._safe_key(storage_key)
        base_str = os.path.realpath(str(self.base_dir))
        dest_str = os.path.realpath(os.path.join(base_str, safe_key))
        if not dest_str.startswith(base_str + os.sep):
            raise ValueError("Storage path escapes base storage directory.")
        return Path(dest_str)

    def _get_s3(self):
        if self._s3 is None:
            import boto3
            self._s3 = boto3.client(
                "s3",
                endpoint_url=settings.S3_ENDPOINT_URL or None,
                aws_access_key_id=settings.S3_ACCESS_KEY,
                aws_secret_access_key=settings.S3_SECRET_KEY,
                region_name=settings.S3_REGION,
            )
            try:
                self._s3.head_bucket(Bucket=settings.S3_BUCKET)
            except Exception:
                self._s3.create_bucket(Bucket=settings.S3_BUCKET)
        return self._s3

    def put_bytes(self, storage_key: str, data: bytes, content_type: str = "application/octet-stream") -> Tuple[str, int]:
        safe_key = self._safe_key(storage_key)
        sha256 = hashlib.sha256(data).hexdigest()

        if self.backend == "s3":
            s3 = self._get_s3()
            s3.put_object(
                Bucket=settings.S3_BUCKET,
                Key=safe_key,
                Body=data,
                ContentType=content_type,
                Metadata={"sha256": sha256},
            )
        else:
            dest = self._local_dest(safe_key)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)

        return sha256, len(data)

    def get_bytes(self, storage_key: str) -> bytes:
        safe_key = self._safe_key(storage_key)
        if self.backend == "s3":
            s3 = self._get_s3()
            obj = s3.get_object(Bucket=settings.S3_BUCKET, Key=safe_key)
            return obj["Body"].read()
        dest = self._local_dest(safe_key)
        if not dest.exists():
            raise FileNotFoundError(f"Artifact not found: {safe_key}")
        return dest.read_bytes()

    def verify_sha256(self, storage_key: str, expected_sha256: str) -> bool:
        try:
            data = self.get_bytes(storage_key)
            return hashlib.sha256(data).hexdigest() == expected_sha256
        except (FileNotFoundError, ValueError):
            return False

    def delete(self, storage_key: str) -> None:
        safe_key = self._safe_key(storage_key)
        if self.backend == "s3":
            self._get_s3().delete_object(Bucket=settings.S3_BUCKET, Key=safe_key)
        else:
            dest = self._local_dest(safe_key)
            if dest.exists():
                dest.unlink()


storage_service = StorageService()
