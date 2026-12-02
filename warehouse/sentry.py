# SPDX-License-Identifier: Apache-2.0

import sentry_sdk

from sentry_sdk.integrations.celery import CeleryIntegration
from sentry_sdk.integrations.logging import LoggingIntegration
from sentry_sdk.integrations.pyramid import PyramidIntegration
from sentry_sdk.integrations.sqlalchemy import SqlalchemyIntegration
from sentry_sdk.utils import iter_event_frames
from webob.request import DisconnectionError


def _sentry(request):
    return request.registry["sentry"]


ignore_exceptions = (
    # For some reason we get periodic SystemExit exceptions, I think it is
    # because of OpenSSL generating a SIGABRT when OpenSSL_Die() is called, and
    # then Gunicorn treating that as being told to exit the process. Either way,
    # there isn't anything we can do about them, so they just cause noise.
    SystemExit,
    # Gunicorn raises these errors during request parsing and handles them
    # itself, but they surface in Sentry via PyramidIntegration when views
    # read the request body. Ignore them so they don't add noise. Listed as
    # strings to avoid importing Gunicorn into the application.
    "gunicorn.http.errors.ParseException",
    "gunicorn.http.errors.NoMoreData",
    "gunicorn.http.errors.InvalidRequestLine",
    "gunicorn.http.errors.InvalidRequestMethod",
    "gunicorn.http.errors.InvalidHTTPVersion",
    "gunicorn.http.errors.InvalidHeader",
    "gunicorn.http.errors.InvalidHeaderName",
    "gunicorn.http.errors.InvalidChunkSize",
    "gunicorn.http.errors.ChunkMissingTerminator",
    "gunicorn.http.errors.LimitRequestLine",
    "gunicorn.http.errors.LimitRequestHeaders",
    "gunicorn.http.errors.InvalidProxyLine",
    "gunicorn.http.errors.ForbiddenProxyRequest",
    "gunicorn.http.errors.InvalidSchemeHeaders",
    # Webob raises this when the client disconnects, which we can't do anything about
    DisconnectionError,
)

ignore_strings = [
    "was sent code 131!",
    "was sent SIGINT!",
]


def before_send(event, hint):
    if (
        event.get("logger") == "warehouse.utils.wsgi"
        and event.get("message") == "Invalid Proxy Token"
    ):
        # This warning runs before routing. The SDK can add request data and
        # stack locals even when the caller supplies only a constant message.
        return {
            key: event[key]
            for key in (
                "event_id",
                "timestamp",
                "platform",
                "release",
                "environment",
                "logger",
                "level",
                "message",
            )
            if key in event
        }

    if "message" in event and any(s in event["message"] for s in ignore_strings):
        return None

    if "exc_info" in hint:
        exc_type, exc_value, _tb = hint["exc_info"]
        if (
            exc_type in ignore_exceptions
            or type(exc_value).__name__ in ignore_exceptions
        ):
            return None

    if event.get("transaction") in {
        "oidc.burn_token",
        "oidc.mint_token",
        "oidc.github.mint_token",
        "forklift.legacy.file_upload",
        "api.echo",
        "api.projects.observations",
    }:
        # Sampled transactions carry SDK span attributes, including replay
        # commands. Error events below still provide a redacted traceback.
        if event.get("type") == "transaction":
            return None
        # The submitted credential can appear in the body and in frame locals.
        request = event.get("request", {})
        request.pop("data", None)
        request.pop("query_string", None)
        headers = request.get("headers", {})
        for name in list(headers):
            if name.lower() in {"authorization", "referer"}:
                del headers[name]
        # Redis records the replay key, including the signed assertion identifier.
        for crumb in event.get("breadcrumbs", {}).get("values", []):
            if crumb.get("category") == "redis":
                crumb["message"] = crumb.pop("data", {}).get("redis.command", "Redis")
        for frame in iter_event_frames(event):
            frame.pop("vars", None)
    return event


def includeme(config):
    # Initialize sentry and stash it in the registry
    sentry_sdk.init(
        dsn=config.registry.settings.get("sentry.dsn"),
        release=config.registry.settings.get("warehouse.commit"),
        transport=config.registry.settings.get("sentry.transport"),
        before_send=before_send,
        before_send_transaction=before_send,
        attach_stacktrace=True,
        integrations=[
            # This allows us to not create a tween
            # and a tween handler as it automatically
            # integrates with pyramid
            PyramidIntegration(),
            CeleryIntegration(),
            SqlalchemyIntegration(),
            LoggingIntegration(),
        ],
    )
    config.registry["sentry"] = sentry_sdk

    # Create a request method that'll get us the Sentry SDK in each request.
    config.add_request_method(_sentry, name="sentry", reify=True)
