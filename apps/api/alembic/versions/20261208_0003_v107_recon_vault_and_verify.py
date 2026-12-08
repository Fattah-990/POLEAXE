"""Add recon_provider_configs table and findings.verification_spec_json for v1.0.7

Revision ID: 20261208_0003
Revises: 20261204_0002
Create Date: 2026-12-08 12:30:00
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision: str = "20261208_0003"
down_revision: Union[str, None] = "20261204_0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = set(inspector.get_table_names())

    if "findings" in tables:
        finding_cols = {c["name"] for c in inspector.get_columns("findings")}
        if "verification_spec_json" not in finding_cols:
            op.add_column("findings", sa.Column("verification_spec_json", sa.JSON(), nullable=True))

    if "recon_provider_configs" not in tables:
        op.create_table(
            "recon_provider_configs",
            sa.Column("id", sa.String(length=36), primary_key=True),
            sa.Column(
                "user_id",
                sa.String(length=36),
                sa.ForeignKey("users.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("nonce_b64", sa.String(length=64), nullable=False),
            sa.Column("ciphertext_b64", sa.Text(), nullable=False),
            sa.Column("provider_names_json", sa.JSON(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index(
            "ix_recon_provider_configs_user_id",
            "recon_provider_configs",
            ["user_id"],
            unique=True,
        )


def downgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    tables = set(inspector.get_table_names())

    if "recon_provider_configs" in tables:
        existing_indexes = {idx["name"] for idx in inspector.get_indexes("recon_provider_configs")}
        if "ix_recon_provider_configs_user_id" in existing_indexes:
            op.drop_index("ix_recon_provider_configs_user_id", table_name="recon_provider_configs")
        op.drop_table("recon_provider_configs")

    if "findings" in tables:
        finding_cols = {c["name"] for c in inspector.get_columns("findings")}
        if "verification_spec_json" in finding_cols:
            op.drop_column("findings", "verification_spec_json")
