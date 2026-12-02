# SPDX-License-Identifier: Apache-2.0

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import DateTime, delete, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, Session, mapped_column

from warehouse import db


class PublisherJWT(db.Model):
    __tablename__ = "oidc_publisher_jwts"
    __table_args__ = {"info": {"redact_insert_parameters": True}}

    id: Mapped[UUID] = mapped_column(primary_key=True)
    # Keep the signed subject after publisher deletion so burn can still match it.
    publisher_id: Mapped[UUID]
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    oidc_claims: Mapped[dict] = mapped_column(JSONB)


def register(
    db: Session,
    *,
    token_id: UUID,
    publisher_id: UUID,
    expires_at: datetime,
    oidc_claims: dict,
) -> None:
    """Record a signed token and its publisher.stored_claims in the mint transaction."""
    db.add(
        PublisherJWT(
            id=token_id,
            publisher_id=publisher_id,
            expires_at=expires_at,
            oidc_claims=oidc_claims,
        )
    )


def _active(token_id: UUID, publisher_id: UUID):
    return (
        PublisherJWT.id == token_id,
        PublisherJWT.publisher_id == publisher_id,
        PublisherJWT.expires_at > datetime.now(UTC),
    )


def active_claims(db: Session, *, token_id: UUID, publisher_id: UUID) -> dict | None:
    """Read from PostgreSQL on every authorization, including within one request."""
    return db.scalar(
        select(PublisherJWT.oidc_claims).where(*_active(token_id, publisher_id))
    )


def revoke(db: Session, *, token_id: UUID, publisher_id: UUID) -> bool:
    """Only the transaction deleting a matching live token records a burn."""
    deleted = db.scalar(
        delete(PublisherJWT)
        .where(*_active(token_id, publisher_id))
        .returning(PublisherJWT.id)
        .execution_options(synchronize_session=False)
    )
    return deleted is not None
