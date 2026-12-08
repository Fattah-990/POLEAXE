from __future__ import annotations
import secrets
from typing import Any, List
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


KNOWN_WEAK_PASSWORDS = {
    "changemenow_strongpass!2026",
    "password",
    "admin",
    "admin123",
    "poleaxe",
    "replace_with_strong_password",
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    APP_NAME: str = "POLEAXE Unified Offensive Security Workbench"
    APP_VERSION: str = "1.0.7"
    API_V1_PREFIX: str = "/api/v1"
    ENVIRONMENT: str = "production"  # development, staging, production, testing
    SECRET_KEY: str = Field(
        default="",
        validation_alias=AliasChoices("SECRET_KEY", "POLEAXE_SECRET_KEY"),
    )
    POLEAXE_VAULT_KEY: str = ""
    EGRESS_CONTROL_SECRET: str = ""
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    # Fail-secure session cookie defaults (use COOKIE_SECURE=false only for local HTTP dev)
    COOKIE_SECURE: bool = True
    COOKIE_SAMESITE: str = "lax"
    ALLOW_PUBLIC_REGISTRATION: bool = False
    AUTH_RATE_LIMIT_MAX_ATTEMPTS: int = 5
    AUTH_RATE_LIMIT_WINDOW_SECONDS: int = 60

    # Trusted reverse proxy CIDRs for X-Forwarded-For extraction (F-07)
    TRUSTED_PROXY_CIDRS: str = "127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

    CORS_ORIGINS: str = "http://localhost,http://localhost:3000,http://127.0.0.1:3000"

    DATABASE_URL: str = "postgresql+psycopg2://poleaxe:poleaxe_pass@postgres:5432/poleaxe"
    REDIS_URL: str = "redis://redis:6379/0"
    EXECUTION_MODE: str = "celery"  # celery (production) | local_thread (development only)

    STORAGE_BACKEND: str = "local"  # local | s3
    LOCAL_STORAGE_DIR: str = "/data/storage"
    WORK_DIR_BASE: str = "/tmp/poleaxe_jobs"
    REPOSITORIES_DIR: str = "/data/repositories"

    S3_ENDPOINT_URL: str = ""
    S3_BUCKET: str = "poleaxe-evidence"
    S3_ACCESS_KEY: str = ""
    S3_SECRET_KEY: str = ""
    S3_REGION: str = "us-east-1"

    DEFAULT_ADMIN_EMAIL: str = "operator@poleaxe.local"
    DEFAULT_ADMIN_PASSWORD: str = ""

    SCOPE_RESOLVE_DNS: bool = True
    ALLOW_PRIVATE_LAB: bool = False
    ALLOWED_LAB_CIDRS: str = ""

    # R4 Execution Plane Concurrency, Slot Reservation & Batch Fan-Out Limits
    WORKER_CONCURRENCY: int = 3
    WORKER_MAX_DEEP_SLOTS: int = 2
    WORKER_MAX_NUCLEI_SLOTS: int = 1
    BATCH_MAX_VALIDATION_TARGETS: int = 10
    BATCH_MAX_FFUF_TARGETS: int = 15

    def model_post_init(self, __context: Any) -> None:
        if not self.SECRET_KEY and self.ENVIRONMENT.lower() != "production":
            object.__setattr__(self, "SECRET_KEY", secrets.token_urlsafe(48))

    def parsed_lab_cidrs(self) -> List[str]:
        return [c.strip() for c in self.ALLOWED_LAB_CIDRS.split(",") if c.strip()]

    def parsed_trusted_proxy_cidrs(self) -> List[str]:
        return [c.strip() for c in self.TRUSTED_PROXY_CIDRS.split(",") if c.strip()]

    def validate_startup_security(self) -> None:
        """Fail fast in production when placeholder or insecure secrets are detected (P2-ENV)."""
        if self.ENVIRONMENT.lower() != "production":
            return
        if not self.SECRET_KEY or "REPLACE_WITH" in self.SECRET_KEY or len(self.SECRET_KEY) < 32:
            raise RuntimeError(
                "Insecure POLEAXE_SECRET_KEY detected in production. "
                "Generate a 64-char random hex secret (openssl rand -hex 32)."
            )
        if not self.EGRESS_CONTROL_SECRET or "REPLACE_WITH" in self.EGRESS_CONTROL_SECRET or len(self.EGRESS_CONTROL_SECRET) < 16:
            raise RuntimeError(
                "Insecure or missing EGRESS_CONTROL_SECRET detected in production. "
                "Generate a 64-char random hex secret (openssl rand -hex 32)."
            )
        if self.DEFAULT_ADMIN_PASSWORD:
            pw_norm = self.DEFAULT_ADMIN_PASSWORD.strip().lower()
            if pw_norm in KNOWN_WEAK_PASSWORDS or "replace_with" in pw_norm or len(self.DEFAULT_ADMIN_PASSWORD) < 12:
                raise RuntimeError(
                    "Insecure or example DEFAULT_ADMIN_PASSWORD detected in production. "
                    "Leave DEFAULT_ADMIN_PASSWORD empty for first-run bootstrap registration or set a unique >=12-char secret."
                )


settings = Settings()
