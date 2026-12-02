# SPDX-License-Identifier: Apache-2.0

from uuid import uuid4

import pytest

from alembic import command
from pytest_postgresql.janitor import DatabaseJanitor
from sqlalchemy import text
from sqlalchemy.engine import make_url

from tests.conftest import get_app_config


def test_downgrade_preserves_audience_binding(database):
    url = make_url(database).set(database=f"jwt_migration_{uuid4().hex}")
    with DatabaseJanitor(
        user=url.username, host=url.host, port=url.port, dbname=url.database
    ):
        cfg = get_app_config(str(url))
        engine = cfg.registry["sqlalchemy.engine"]
        migration = cfg.alembic_config()
        try:
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO issued_jwts "
                        "(id, subject_kind, subject_id, expires_at, audience) "
                        "SELECT gen_random_uuid(), 'user', gen_random_uuid(), "
                        "now() + interval '5 minutes', purpose "
                        "FROM (VALUES ('api'), (NULL)) AS grants(purpose)"
                    )
                )

            with pytest.raises(RuntimeError, match="Drain audience-bound JWT"):
                command.downgrade(migration, "b9d2a7e4c610")

            with engine.begin() as conn:
                assert conn.scalar(text("SELECT version_num FROM alembic_version")) == (
                    "07f2e832c10d"
                )
                removed = conn.scalar(
                    text(
                        "DELETE FROM issued_jwts WHERE audience = 'api' "
                        "RETURNING audience"
                    )
                )
                assert removed == "api"

            command.downgrade(migration, "b9d2a7e4c610")
            command.upgrade(migration, "head")
            with engine.connect() as conn:
                assert (
                    conn.scalar(
                        text("SELECT count(*) FROM issued_jwts WHERE audience IS NULL")
                    )
                    == 1
                )
        finally:
            engine.dispose()
