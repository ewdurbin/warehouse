# SPDX-License-Identifier: Apache-2.0

from celery.schedules import crontab
from pyramid.exceptions import ConfigurationError

from warehouse.jwt.interfaces import IJWTIssuer, IJWTRegistry, IJWTSigner, IJWTVerifier
from warehouse.jwt.services import (
    DatabaseJWTRegistry,
    DisabledJWTIssuer,
    DisabledJWTVerifier,
    WarehouseJWTVerifierFactory,
    jwt_issuer_factory,
)
from warehouse.jwt.signing import KMSJWTSignerService
from warehouse.jwt.tasks import delete_expired_jwts


def includeme(config):
    settings = config.registry.settings
    signing = (
        "warehouse.jwt.kms_key_id" in settings
        or "warehouse.jwt.signing_key_id" in settings
    )
    if "warehouse.jwt.verification_keys" in settings:
        verifier_factory = WarehouseJWTVerifierFactory(settings)
        config.register_service_factory(verifier_factory, IJWTVerifier)
        upload_verifier = verifier_factory.for_audience("upload")
    else:
        if not signing and any(
            f"warehouse.jwt.{name}" in settings
            for name in ("issuer", "upload_audience", "api_audience")
        ):
            raise ConfigurationError("JWT verification requires configured public keys")
        upload_verifier = DisabledJWTVerifier()
        config.register_service(upload_verifier, IJWTVerifier)
    config.register_service(upload_verifier, IJWTVerifier, name="upload")
    config.register_service_factory(DatabaseJWTRegistry.create_service, IJWTRegistry)

    if signing:
        issuer_factory = jwt_issuer_factory(settings)
        config.register_service(KMSJWTSignerService.from_settings(settings), IJWTSigner)
        config.register_service_factory(issuer_factory, IJWTIssuer)
    else:
        config.register_service(DisabledJWTIssuer(), IJWTIssuer)

    config.add_periodic_task(crontab(minute=0), delete_expired_jwts)
