# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import typing

from celery.schedules import crontab
from pyramid.request import Request
from webob.request import DisconnectionError

from warehouse.oidc.interfaces import IOIDCPublisherService
from warehouse.oidc.services import OIDCPublisherServiceFactory
from warehouse.oidc.tasks import (
    compute_oidc_metrics,
    delete_expired_oidc_macaroons,
    delete_expired_pending_publishers,
    delete_expired_publisher_jwts,
    send_pending_publisher_expiration_reminders,
)
from warehouse.oidc.utils import (
    ACTIVESTATE_OIDC_ISSUER_URL,
    GITHUB_OIDC_ISSUER_URL,
    GITLAB_OIDC_ISSUER_URL,
    GOOGLE_OIDC_ISSUER_URL,
)

if typing.TYPE_CHECKING:
    from warehouse.config import Configurator


MINT_PATH = "/_/oidc/mint-token"
GITHUB_MINT_PATH = "/_/oidc/github/mint-token"
BURN_PATH = "/_/oidc/burn-token"
_CREDENTIAL_PATHS = frozenset({MINT_PATH, GITHUB_MINT_PATH, BURN_PATH})


def _buffer_credential_input(request):
    error: Exception
    try:
        original = request.body_file_raw if request.is_body_seekable else None
        request.copy_body()
        if original is not None:
            # WebOb's body accessor rewinds the original stream after a read.
            original.seek(0)
        return
    except DisconnectionError:
        error = DisconnectionError("Credential input disconnected")
    except OSError as exc:
        error = OSError(exc.errno, "Cannot read credential input")
    except ValueError:
        error = ValueError("Credential input is closed or unreadable")
    # The original exception may contain credentials in its message or filename.
    raise error


def buffer_credential_requests(app):
    def wrapped(environ, start_response):
        if (
            environ["REQUEST_METHOD"] == "POST"
            and environ.get("PATH_INFO") in _CREDENTIAL_PATHS
        ):
            # pyramid_retry buffers input before route dispatch and error reporting.
            _buffer_credential_input(Request(environ))
        return app(environ, start_response)

    return wrapped


def includeme(config: Configurator) -> None:
    from warehouse.oidc import upload_jwt  # noqa: PLC0415

    upload_jwt.configure(config)
    oidc_publisher_service_class = config.maybe_dotted(
        config.registry.settings["oidc.backend"]
    )

    config.register_service_factory(
        OIDCPublisherServiceFactory(
            publisher="github",
            issuer_url=GITHUB_OIDC_ISSUER_URL,
            service_class=oidc_publisher_service_class,
        ),
        IOIDCPublisherService,
        name="github",
    )
    config.register_service_factory(
        OIDCPublisherServiceFactory(
            publisher="gitlab",
            issuer_url=GITLAB_OIDC_ISSUER_URL,
            service_class=oidc_publisher_service_class,
        ),
        IOIDCPublisherService,
        name="gitlab",
    )
    config.register_service_factory(
        OIDCPublisherServiceFactory(
            publisher="google",
            issuer_url=GOOGLE_OIDC_ISSUER_URL,
            service_class=oidc_publisher_service_class,
        ),
        IOIDCPublisherService,
        name="google",
    )

    config.register_service_factory(
        OIDCPublisherServiceFactory(
            publisher="activestate",
            issuer_url=ACTIVESTATE_OIDC_ISSUER_URL,
            service_class=oidc_publisher_service_class,
        ),
        IOIDCPublisherService,
        name="activestate",
    )

    # During deployments, we separate auth routes into their own subdomain
    # to simplify caching exclusion.
    config.add_wsgi_middleware(buffer_credential_requests)
    auth = config.get_settings().get("auth.domain")

    config.add_route("oidc.audience", "/_/oidc/audience", domain=auth)
    config.add_route("oidc.mint_token", MINT_PATH, domain=auth)
    # NOTE: This is a legacy route for the above. Pyramid requires route
    # names to be unique, so we can't deduplicate it.
    config.add_route("oidc.github.mint_token", GITHUB_MINT_PATH, domain=auth)
    config.add_route("oidc.burn_token", BURN_PATH, domain=auth)

    # Compute OIDC metrics periodically
    config.add_periodic_task(crontab(minute=0, hour="*"), compute_oidc_metrics)

    # Daily purge expired OIDC-minted API tokens. These tokens are temporary in nature
    # and expire after 15 minutes of creation.
    config.add_periodic_task(crontab(minute=0, hour=6), delete_expired_oidc_macaroons)

    # Daily purge expired pending OIDC publishers. Pending publishers that have
    # not been used within their TTL are deleted and their owners are notified.
    config.add_periodic_task(
        crontab(minute=0, hour=2), delete_expired_pending_publishers
    )
    # Daily reminder for pending OIDC publishers approaching their TTL.
    config.add_periodic_task(
        crontab(minute=0, hour=3), send_pending_publisher_expiration_reminders
    )

    config.add_periodic_task(crontab(minute=15), delete_expired_publisher_jwts)
