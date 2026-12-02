# SPDX-License-Identifier: Apache-2.0

from copy import deepcopy
from datetime import UTC, datetime
from uuid import UUID, uuid7

from sqlalchemy import delete, select
from zope.interface import implementer

from warehouse.jwt.interfaces import IJWTRegistry
from warehouse.jwt.models import IssuedJWT


@implementer(IJWTRegistry)
class DatabaseJWTRegistry:
    def __init__(self, db_session):
        self.db = db_session

    @classmethod
    def create_service(cls, context, request):
        return cls(request.db)

    def register(
        self,
        expires_at: datetime,
        *,
        publisher_id: UUID,
        additional: dict | None = None,
    ) -> UUID:
        if expires_at.utcoffset() is None or expires_at <= datetime.now(UTC):
            raise ValueError("Token expiry must be a future timezone-aware datetime")
        row = IssuedJWT(
            id=uuid7(),
            publisher_id=publisher_id,
            expires_at=expires_at,
            additional=deepcopy(additional) if additional is not None else {},
        )
        self.db.add(row)
        return row.id

    def get_active(self, jti: UUID, publisher_id: UUID) -> IssuedJWT | None:
        # Always query PostgreSQL, even when the session already holds the row.
        return self.db.scalar(
            select(IssuedJWT)
            .where(*_active(jti, publisher_id))
            .execution_options(populate_existing=True)
        )

    def revoke(self, jti: UUID, publisher_id: UUID) -> bool:
        deleted = self.db.scalar(
            delete(IssuedJWT)
            .where(*_active(jti, publisher_id))
            .returning(IssuedJWT.id)
            .execution_options(synchronize_session=False)
        )
        return deleted is not None


def _active(jti, publisher_id):
    return (
        IssuedJWT.id == jti,
        IssuedJWT.publisher_id == publisher_id,
        IssuedJWT.expires_at > datetime.now(UTC),
    )
