# SPDX-License-Identifier: Apache-2.0

from datetime import UTC, datetime, timedelta

from zope.interface import implementer

from warehouse.authnz import Permissions
from warehouse.jwt.interfaces import IUploadJWTService
from warehouse.jwt.profile import MAX_LIFETIME_SECONDS, MAX_TOKEN_LENGTH


@implementer(IUploadJWTService)
class UploadJWTService:
    def __init__(self, *, registry, issuer, audience, verifier, signer):
        self.registry = registry
        self.issuer = issuer
        self.audience = audience
        self.verifier = verifier
        self.signer = signer

    @property
    def enabled(self):
        return self.signer is not None

    def issue(self, publisher, claims):
        if self.signer is None:
            raise RuntimeError("Upload JWT issuance is disabled")
        now = datetime.now(UTC).replace(microsecond=0)
        expires_at = now + timedelta(seconds=MAX_LIFETIME_SECONDS)
        expires = int(expires_at.timestamp())
        jti = self.registry.register(
            expires_at,
            publisher_id=publisher.id,
            additional={"oidc": publisher.stored_claims(claims)},
        )
        token = self.signer.sign(
            {
                "iss": self.issuer,
                "aud": self.audience,
                "sub": str(publisher.id),
                "subject_kind": "publisher",
                "jti": str(jti),
                "iat": int(now.timestamp()),
                "exp": expires,
                "authorization_details": [
                    {"type": "warehouse", "actions": [Permissions.ProjectsUpload]}
                ],
            }
        )
        if not now <= datetime.now(UTC) < expires_at:
            raise RuntimeError("Upload JWT outside its validity window after signing")
        if len(token) > MAX_TOKEN_LENGTH:
            raise RuntimeError("Upload JWT exceeds the profile size limit")
        return token, expires

    def verify(self, token):
        return self.verifier.verify(token) if self.verifier is not None else None
