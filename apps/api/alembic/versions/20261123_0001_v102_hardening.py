"""POLEAXE v1.0.2 baseline & hardening schema (TOTP MFA, Audit Hash Chain, Server-Side Approvals)

Revision ID: 20261123_0001
Revises:
Create Date: 2026-11-23 11:00:00
"""
from __future__ import annotations
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision: str = "20261123_0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "users" in existing_tables:
        user_cols = {c["name"] for c in inspector.get_columns("users")}
        if "totp_secret" not in user_cols:
            op.add_column("users", sa.Column("totp_secret", sa.String(length=64), nullable=True))

    if "audit_events" in existing_tables:
        audit_cols = {c["name"] for c in inspector.get_columns("audit_events")}
        if "prev_hash" not in audit_cols:
            op.add_column(
                "audit_events",
                sa.Column("prev_hash", sa.String(length=64), nullable=False, server_default="GENESIS"),
            )
        if "event_hash" not in audit_cols:
            op.add_column(
                "audit_events",
                sa.Column("event_hash", sa.String(length=64), nullable=False, server_default=""),
            )
            op.create_index("ix_audit_events_event_hash", "audit_events", ["event_hash"], unique=False)

    if "job_approvals" not in existing_tables and "projects" in existing_tables:
        op.create_table(
            "job_approvals",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("project_id", sa.String(length=36), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("tool_key", sa.String(length=64), nullable=False),
            sa.Column("targets_hash", sa.String(length=64), nullable=False),
            sa.Column("justification", sa.Text(), nullable=False, server_default=""),
            sa.Column("approved_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("consumed_job_id", sa.String(length=36), nullable=True),
        )
        op.create_index("ix_job_approvals_project_id", "job_approvals", ["project_id"])
        op.create_index("ix_job_approvals_user_id", "job_approvals", ["user_id"])
        op.create_index("ix_job_approvals_tool_key", "job_approvals", ["tool_key"])

    if "users" not in existing_tables:
        from app.core.database import Base
        import app.models.models  # noqa: F401
        Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    existing_tables = set(inspector.get_table_names())

    if "job_approvals" in existing_tables:
        op.drop_table("job_approvals")
    if "audit_events" in existing_tables:
        audit_cols = {c["name"] for c in inspector.get_columns("audit_events")}
        if "event_hash" in audit_cols:
            op.drop_column("audit_events", "event_hash")
        if "prev_hash" in audit_cols:
            op.drop_column("audit_events", "prev_hash")
    if "users" in existing_tables:
        user_cols = {c["name"] for c in inspector.get_columns("users")}
        if "totp_secret" in user_cols:
            op.drop_column("users", "totp_secret")
