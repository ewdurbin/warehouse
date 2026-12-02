# SPDX-License-Identifier: Apache-2.0

import re

from collections.abc import Mapping
from copy import deepcopy
from datetime import UTC, datetime
from uuid import UUID, uuid7

from cryptography.exceptions import UnsupportedAlgorithm
from pyramid.exceptions import ConfigurationError
from sqlalchemy import delete, select
from zope.interface import implementer

from warehouse.jwt.claims import AuthorizationDetail, SignedJWT, SubjectRef, VerifiedJWT
from warehouse.jwt.interfaces import IJWTIssuer, IJWTRegistry, IJWTVerifier
from warehouse.jwt.issuer import WarehouseJWTIssuerFactory
from warehouse.jwt.models import IssuedJWT
from warehouse.jwt.profile import MAX_LIFETIME_SECONDS
from warehouse.jwt.public_keys import load_verification_key
from warehouse.jwt.verifier import WarehouseJWTVerifier


def jwt_issuer_factory(settings):
    """Build the issuer factory with the configured issuer and audiences."""
    try:
        return WarehouseJWTIssuerFactory(
            issuer=settings.get("warehouse.jwt.issuer"),
            audiences={
                name: settings.get(f"warehouse.jwt.{name}_audience")
                for name in ("upload", "api")
            },
        )
    except ValueError as exc:
        raise ConfigurationError("Invalid JWT issuance configuration") from exc


@implementer(IJWTIssuer)
class DisabledJWTIssuer:
    enabled = False

    def issue(
        self,
        *,
        subject: SubjectRef,
        audience: str,
        authorization_details: tuple[AuthorizationDetail, ...],
        lifetime: int = MAX_LIFETIME_SECONDS,
        additional: dict | None = None,
    ) -> SignedJWT:
        raise RuntimeError("JWT issuance is disabled")


@implementer(IJWTVerifier)
class DisabledJWTVerifier:
    """Reject every JWT."""

    def verify(self, token: str) -> VerifiedJWT | None:
        return None


class WarehouseJWTVerifierFactory:
    """Load verification keys at startup and select an audience by route."""

    def __init__(self, settings):
        issuer = settings.get("warehouse.jwt.issuer")
        audiences = {
            name: settings.get(f"warehouse.jwt.{name}_audience")
            for name in ("upload", "api")
        }
        if audiences["upload"] == audiences["api"]:
            raise ConfigurationError("JWT upload and API audiences must be distinct")

        upstream = settings.get("warehouse.oidc.audience")
        if upstream is not None and upstream in audiences.values():
            raise ConfigurationError(
                "Warehouse JWT audiences must differ from the upstream OIDC audience"
            )

        configured_keys = settings.get("warehouse.jwt.verification_keys")
        if not isinstance(configured_keys, Mapping) or not configured_keys:
            raise ConfigurationError(
                "warehouse.jwt.verification_keys must map key IDs to PEM public keys"
            )
        # JSON serializes a UTF-16 surrogate pair exactly like the scalar it
        # represents. Keep independently configured trust labels distinct on the wire.
        labels = (*configured_keys, issuer, *audiences.values())
        if any(
            isinstance(label, str) and re.search(r"[\ud800-\udfff]", label)
            for label in labels
        ):
            raise ConfigurationError(
                "JWT issuer, audiences and key IDs must be Unicode scalar text"
            )

        keys = {}
        for kid, pem in configured_keys.items():
            if not isinstance(pem, str) or not pem.isascii():
                raise ConfigurationError("JWT verification keys must be PEM strings")
            # The PEM decoder can silently use only the first key in a bundle.
            if pem.count("-----BEGIN ") > 1:
                raise ConfigurationError("Expected one PEM public key per JWT key ID")
            try:
                keys[kid] = load_verification_key(pem.encode("utf-8"))
            except (ValueError, UnsupportedAlgorithm) as exc:
                raise ConfigurationError("Invalid JWT PEM public key") from exc

        try:
            self._verifiers = {
                name: WarehouseJWTVerifier(issuer=issuer, audience=audience, keys=keys)
                for name, audience in audiences.items()
            }
        except ValueError as exc:
            raise ConfigurationError(str(exc)) from exc

    def for_audience(self, name: str) -> WarehouseJWTVerifier:
        """Return the verifier for a server-selected audience."""
        return self._verifiers[name]

    def __call__(self, context, request):
        # Defer route dependencies until policy composition is complete.
        from warehouse.predicates import (  # noqa: PLC0415
            auth_methods_for_route,
            jwt_audience_for_route,
        )
        from warehouse.utils.security_policy import AuthenticationMethod  # noqa: PLC0415

        route = request.matched_route
        if route is not None:
            methods = auth_methods_for_route(route)
            audience = jwt_audience_for_route(route)
            if audience is not None and AuthenticationMethod.JWT in (methods or ()):
                return self._verifiers[audience]
        return DisabledJWTVerifier()


def _active_jwt_conditions(token_id: UUID, subject: SubjectRef, audience: str | None):
    conditions = [
        IssuedJWT.id == token_id,
        IssuedJWT.subject_kind == subject.kind.value,
        IssuedJWT.subject_id == subject.id,
        IssuedJWT.expires_at > datetime.now(UTC),
    ]
    if audience is not None:
        # Rows from the earlier trial expire within five minutes. The rollout
        # keeps audience assignments stable until those issuers drain.
        conditions.append(
            IssuedJWT.audience.is_(None) | (IssuedJWT.audience == audience)
        )
    return conditions


@implementer(IJWTRegistry)
class DatabaseJWTRegistry:
    """Query PostgreSQL for liveness even when the session has cached the row."""

    def __init__(self, db_session):
        self.db = db_session

    @classmethod
    def create_service(cls, context, request):
        return cls(request.db)

    def register(
        self,
        expires_at: datetime,
        *,
        subject: SubjectRef,
        audience: str | None = None,
        additional: dict | None = None,
    ) -> UUID:
        if expires_at.utcoffset() is None:
            raise ValueError("JWT expiration must be timezone-aware")
        expires_at = expires_at.astimezone(UTC)
        if expires_at <= datetime.now(UTC):
            raise ValueError("JWT expiration must be in the future")
        if additional is not None and not isinstance(additional, dict):
            raise ValueError("JWT metadata must be a dictionary")

        # Give the issuer a token ID before SQLAlchemy flushes the new row.
        token = IssuedJWT(
            id=uuid7(),
            subject_kind=subject.kind.value,
            audience=audience,
            subject_id=subject.id,
            expires_at=expires_at,
            additional=deepcopy(additional or {}),
        )
        self.db.add(token)
        return token.id

    def get_active(
        self, token_id: UUID, subject: SubjectRef, *, audience: str | None = None
    ) -> IssuedJWT | None:
        return self.db.scalar(
            select(IssuedJWT).where(
                *_active_jwt_conditions(token_id, subject, audience)
            )
        )

    def is_active(
        self, token_id: UUID, subject: SubjectRef, *, audience: str | None = None
    ) -> bool:
        deadline = self.db.scalar(
            select(IssuedJWT.expires_at).where(
                *_active_jwt_conditions(token_id, subject, audience)
            )
        )
        return deadline is not None and datetime.now(UTC) < deadline

    def revoke(
        self, token_id: UUID, subject: SubjectRef, *, audience: str | None = None
    ) -> bool:
        revoked_id = self.db.scalar(
            delete(IssuedJWT)
            .where(*_active_jwt_conditions(token_id, subject, audience))
            .returning(IssuedJWT.id)
            .execution_options(synchronize_session=False)
        )
        return revoked_id is not None
