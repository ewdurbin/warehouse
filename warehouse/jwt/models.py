# SPDX-License-Identifier: Apache-2.0

from datetime import datetime
from uuid import UUID

from sqlalchemy import DateTime, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from warehouse import db


class IssuedJWT(db.Model):
    __tablename__ = "issued_jwts"
    __table_args__ = {"info": {"redact_insert_parameters": True}}

    # A burn must still work after the publisher has been deleted.
    publisher_id: Mapped[UUID]
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    additional: Mapped[dict] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))

    def __repr__(self):
        return f"IssuedJWT(id={self.id!r})"
