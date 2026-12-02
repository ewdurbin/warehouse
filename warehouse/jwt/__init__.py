# SPDX-License-Identifier: Apache-2.0

import re

from celery.schedules import crontab
from cryptography.exceptions import UnsupportedAlgorithm
from pyramid.exceptions import ConfigurationError

from warehouse.jwt.interfaces import IJWTRegistry, IUploadJWTService
from warehouse.jwt.profile import WarehouseJWTVerifier
from warehouse.jwt.public_keys import load_verification_key
from warehouse.jwt.registry import DatabaseJWTRegistry
from warehouse.jwt.services import UploadJWTService
from warehouse.jwt.signing import KMSJWTSignerService
from warehouse.jwt.tasks import delete_expired_jwts


def includeme(config):
    settings = config.registry.settings
    issuer = settings.get("warehouse.jwt.issuer")
    audience = settings.get("warehouse.jwt.upload_audience")
    verifier = signer = None
    if "warehouse.jwt.verification_keys" not in settings and (
        "warehouse.jwt.issuer" in settings
        or "warehouse.jwt.upload_audience" in settings
    ):
        raise ConfigurationError("JWT verification requires configured public keys")
    if "warehouse.jwt.verification_keys" in settings:
        if audience and audience == settings.get("warehouse.oidc.audience"):
            raise ConfigurationError(
                "JWT upload and upstream OIDC audiences must differ"
            )
        pems = settings["warehouse.jwt.verification_keys"]
        if not isinstance(pems, dict) or not all(
            isinstance(pem, str) and pem.isascii() for pem in pems.values()
        ):
            raise ConfigurationError(
                "JWT verification keys must map IDs to PEM strings"
            )
        # JSON serializes a UTF-16 surrogate pair exactly like the scalar it
        # represents. Keep independently configured trust labels distinct on the wire.
        labels = (*pems, issuer, audience)
        if any(
            isinstance(label, str) and re.search(r"[\ud800-\udfff]", label)
            for label in labels
        ):
            raise ConfigurationError(
                "JWT issuer, audiences and key IDs must be Unicode scalar text"
            )

        # The PEM decoder accepts a stream and may return only the first key.
        # Refuse ambiguous key rotation material before starting a worker.
        if any(pem.count("-----BEGIN ") != 1 for pem in pems.values()):
            raise ConfigurationError("Expected one PEM public key per JWT key ID")
        try:
            keys = {
                kid: load_verification_key(pem.encode()) for kid, pem in pems.items()
            }
            verifier = WarehouseJWTVerifier(issuer=issuer, audience=audience, keys=keys)
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise ConfigurationError(
                "Invalid upload JWT verification settings"
            ) from exc

    if (
        "warehouse.jwt.signing_key_id" in settings
        or "warehouse.jwt.kms_key_id" in settings
    ):
        if verifier is None:
            raise ConfigurationError(
                "JWT signing requires configured verification keys"
            )
        signer = KMSJWTSignerService.from_settings(settings, keys)

    def upload_jwt_factory(context, request):
        return UploadJWTService(
            issuer=issuer,
            audience=audience,
            verifier=verifier,
            signer=signer,
            registry=request.find_service(IJWTRegistry, context=None),
        )

    config.register_service_factory(DatabaseJWTRegistry.create_service, IJWTRegistry)
    config.register_service_factory(upload_jwt_factory, IUploadJWTService)
    config.add_periodic_task(crontab(minute=0), delete_expired_jwts)
