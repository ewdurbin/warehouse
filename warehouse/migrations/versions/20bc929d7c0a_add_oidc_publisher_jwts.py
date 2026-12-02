# SPDX-License-Identifier: Apache-2.0
"""
Track issued Trusted Publisher upload JWTs

Revision ID: 20bc929d7c0a
Revises: 4d1c7a6bde9f
"""

import sqlalchemy as sa

from alembic import op
from sqlalchemy.dialects import postgresql

revision = "20bc929d7c0a"
down_revision = "4d1c7a6bde9f"


def upgrade():
    op.create_table(
        "oidc_publisher_jwts",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("publisher_id", sa.UUID(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("oidc_claims", postgresql.JSONB(), nullable=False),
    )
    op.create_index(
        "ix_oidc_publisher_jwts_expires_at", "oidc_publisher_jwts", ["expires_at"]
    )


def downgrade():
    op.drop_table("oidc_publisher_jwts")
