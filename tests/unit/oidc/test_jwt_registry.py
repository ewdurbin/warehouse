# SPDX-License-Identifier: Apache-2.0

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import uuid4, uuid7

from sqlalchemy.orm import Session

from warehouse.oidc.jwt_registry import PublisherJWT, active_claims, register, revoke
from warehouse.oidc.tasks import delete_expired_publisher_jwts


def test_registry_subject_expiry_and_retention(db_request, metrics):
    db = db_request.db
    publisher = uuid4()
    now = datetime.now(UTC)
    active = {"token_id": uuid7(), "publisher_id": publisher}
    expired = {"token_id": uuid7(), "publisher_id": publisher}
    recent = {"token_id": uuid7(), "publisher_id": publisher}
    register(db, **recent, expires_at=now - timedelta(seconds=1), oidc_claims={})
    register(db, **active, expires_at=now + timedelta(minutes=5), oidc_claims={})
    register(db, **expired, expires_at=now - timedelta(minutes=6), oidc_claims={})

    assert active_claims(db, **active) == {}
    assert active_claims(db, **expired) is None
    assert not revoke(db, **expired)
    wrong_subject = {**active, "publisher_id": uuid4()}
    assert active_claims(db, **wrong_subject) is None
    assert not revoke(db, **wrong_subject)

    delete_expired_publisher_jwts(db_request)
    metrics.gauge.assert_called_once_with(
        "warehouse.oidc.expired_publisher_jwts_deleted", 1
    )
    assert active_claims(db, **recent) is None
    assert db.get(PublisherJWT, recent["token_id"]) is not None
    assert db.get(PublisherJWT, expired["token_id"]) is None
    assert active_claims(db, **active) == {}


def test_concurrent_burn_rechecks_committed_state(app_config):
    # Use independent READ COMMITTED sessions: the ordinary test fixture rolls
    # everything back through a shared connection and cannot model two requests.
    engine = app_config.registry["sqlalchemy.engine"]
    token = {"token_id": uuid7(), "publisher_id": uuid4()}
    expiry = datetime.now(UTC) + timedelta(minutes=5)
    claims = {"ref": "refs/tags/example"}
    with Session(engine) as writer, writer.begin():
        register(writer, **token, expires_at=expiry, oidc_claims=claims)

    ready = Barrier(2)

    def burn():
        with Session(engine) as worker, worker.begin():
            ready.wait(timeout=10)
            return revoke(worker, **token)

    try:
        with Session(engine) as reader:
            assert active_claims(reader, **token) == claims
            with ThreadPoolExecutor(max_workers=2) as pool:
                contenders = [pool.submit(burn) for _ in range(2)]
                assert sorted(f.result(timeout=15) for f in contenders) == [False, True]
            assert active_claims(reader, **token) is None
    finally:
        with Session(engine) as cleaner, cleaner.begin():
            revoke(cleaner, **token)


def test_registry_rolls_back_with_request(app_config):
    engine = app_config.registry["sqlalchemy.engine"]
    token = {"token_id": uuid7(), "publisher_id": uuid4()}
    expiry = datetime.now(UTC) + timedelta(minutes=5)
    with Session(engine) as writer, Session(engine) as reader:
        register(writer, **token, expires_at=expiry, oidc_claims={})
        assert active_claims(writer, **token) == {}
        assert active_claims(reader, **token) is None
        writer.rollback()
        assert active_claims(reader, **token) is None
