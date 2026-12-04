"""Add encrypted auth_profiles table for persistent AuthVault

Revision ID: 20261204_0002
Revises: 20261123_0001
Create Date: 2026-12-04 19:40:00
"""
from __future__ import annotations
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision: str = "20261204_0002"
down_revision: Union[str, None] = "20261123_0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    if "auth_profiles" not in set(inspector.get_table_names()):
        op.create_table(
            "auth_profiles",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column("project_id", sa.String(length=36), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
            sa.Column("name", sa.String(length=120), nullable=False),
            sa.Column("nonce_b64", sa.String(length=64), nullable=False),
            sa.Column("ciphertext_b64", sa.Text(), nullable=False),
            sa.Column("header_names_json", sa.JSON(), nullable=False),
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_auth_profiles_project_id", "auth_profiles", ["project_id"])


def downgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    if "auth_profiles" in set(inspector.get_table_names()):
        op.drop_table("auth_profiles")
