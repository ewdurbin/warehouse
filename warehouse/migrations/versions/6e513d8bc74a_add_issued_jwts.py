# SPDX-License-Identifier: Apache-2.0
"""
Add the publisher upload JWT registry

Revision ID: 6e513d8bc74a
Revises: 4d1c7a6bde9f
"""

import sqlalchemy as sa

from alembic import op
from sqlalchemy.dialects import postgresql

revision = "6e513d8bc74a"
down_revision = "4d1c7a6bde9f"


def upgrade():
    op.create_table(
        "issued_jwts",
        sa.Column(
            "id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("publisher_id", sa.UUID(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "additional",
            postgresql.JSONB(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_issued_jwts_expires_at", "issued_jwts", ["expires_at"])


def downgrade():
    op.drop_table("issued_jwts")
