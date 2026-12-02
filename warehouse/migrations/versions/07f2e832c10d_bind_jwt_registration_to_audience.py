# SPDX-License-Identifier: Apache-2.0
"""
Bind new JWT registrations to their audience purpose

Revision ID: 07f2e832c10d
Revises: b9d2a7e4c610
Create Date: 2026-12-02 00:00:00.000000
"""

import sqlalchemy as sa

from alembic import op

revision = "07f2e832c10d"
down_revision = "b9d2a7e4c610"


def upgrade():
    op.add_column("issued_jwts", sa.Column("audience", sa.String(), nullable=True))


def downgrade():
    op.drop_column("issued_jwts", "audience")
