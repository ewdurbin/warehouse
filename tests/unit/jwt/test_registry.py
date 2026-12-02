# SPDX-License-Identifier: Apache-2.0

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import uuid4

import pytest

from sqlalchemy import delete
from sqlalchemy.orm import Session

from warehouse.jwt.models import IssuedJWT
from warehouse.jwt.registry import DatabaseJWTRegistry
from warehouse.jwt.tasks import delete_expired_jwts


def test_registry_binds_provenance_to_subject(db_session):
    registry = DatabaseJWTRegistry(db_session)
    publisher_id = uuid4()
    expires = datetime.now(UTC) + timedelta(minutes=5)
    metadata = {"oidc": {"ref": "refs/tags/v1"}}
    jti = registry.register(expires, publisher_id=publisher_id, additional=metadata)
    metadata["oidc"]["ref"] = "changed"
    db_session.flush()
    db_session.expire_all()

    assert registry.get_active(jti, uuid4()) is None
    assert not registry.revoke(jti, uuid4())
    entry = registry.get_active(jti, publisher_id)
    assert entry is not None
    assert entry.expires_at == expires
    assert entry.additional == {"oidc": {"ref": "refs/tags/v1"}}
    assert "refs/tags/v1" not in repr(entry)


def test_rolled_back_issue(db_session):
    registry = DatabaseJWTRegistry(db_session)
    publisher_id = uuid4()
    with db_session.begin_nested() as transaction:
        jti = registry.register(
            datetime.now(UTC) + timedelta(minutes=5), publisher_id=publisher_id
        )
        assert registry.get_active(jti, publisher_id) is not None
        transaction.rollback()
    assert registry.get_active(jti, publisher_id) is None


def test_expiry_and_cleanup(db_session, db_request, metrics):
    registry = DatabaseJWTRegistry(db_session)
    publisher_id = uuid4()
    expires = datetime.now(UTC) + timedelta(minutes=5)
    alive = registry.register(expires, publisher_id=publisher_id)
    expired = registry.register(expires, publisher_id=publisher_id)
    recent = registry.register(expires, publisher_id=publisher_id)
    registry.get_active(recent, publisher_id).expires_at = datetime.now(
        UTC
    ) - timedelta(seconds=1)
    row = registry.get_active(expired, publisher_id)
    row.expires_at = datetime.now(UTC) - timedelta(minutes=6)
    db_session.flush()

    assert registry.get_active(expired, publisher_id) is None
    assert not registry.revoke(expired, publisher_id)
    delete_expired_jwts(db_request)
    db_session.expire_all()
    assert registry.get_active(recent, publisher_id) is None
    assert db_session.get(IssuedJWT, recent) is not None
    assert db_session.get(IssuedJWT, expired) is None
    assert registry.get_active(alive, publisher_id) is not None
    metrics.gauge.assert_called_once_with("warehouse.jwt.expired_tokens_deleted", 1)


@pytest.mark.parametrize("naive", [True, False])
def test_invalid_expiration(db_session, naive):
    expires = datetime.now(UTC) - timedelta(seconds=1)
    if naive:
        expires = expires.replace(tzinfo=None)
    with pytest.raises(ValueError, match="expiry"):
        DatabaseJWTRegistry(db_session).register(expires, publisher_id=uuid4())


def test_concurrent_burn_and_cached_reader(app_config):
    engine = app_config.registry["sqlalchemy.engine"]
    publisher_id = uuid4()
    expires = datetime.now(UTC) + timedelta(minutes=5)
    with Session(engine) as writer:
        registry = DatabaseJWTRegistry(writer)
        target = registry.register(expires, publisher_id=publisher_id)
        sibling = registry.register(expires, publisher_id=publisher_id)
        writer.commit()

    gate = Barrier(2, timeout=10)

    def burn():
        with Session(engine) as session, session.begin():
            session.connection()  # Check out independent connections before racing.
            gate.wait()
            return DatabaseJWTRegistry(session).revoke(target, publisher_id)

    try:
        with Session(engine) as reader:
            registry = DatabaseJWTRegistry(reader)
            cached = registry.get_active(target, publisher_id)
            assert cached is not None

            with ThreadPoolExecutor(max_workers=2) as executor:
                first, second = executor.submit(burn), executor.submit(burn)
                assert sorted([first.result(), second.result()]) == [False, True]

            assert reader.get(IssuedJWT, target) is cached
            assert registry.get_active(target, publisher_id) is None
            assert registry.get_active(sibling, publisher_id) is not None
    finally:
        with Session(engine) as session, session.begin():
            session.execute(
                delete(IssuedJWT).where(IssuedJWT.publisher_id == publisher_id)
            )
