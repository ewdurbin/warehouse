# SPDX-License-Identifier: Apache-2.0

from types import SimpleNamespace
from uuid import uuid4

import jwt
import pytest
import sentry_sdk

from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from pyramid.config import Configurator
from sentry_sdk.integrations.pyramid import PyramidIntegration
from sentry_sdk.transport import Transport
from webtest import TestApp

from warehouse.oidc.utils import GITHUB_OIDC_ISSUER_URL
from warehouse.oidc.views import burn_oidc_issued_token, mint_token_from_oidc
from warehouse.sentry import before_send


@pytest.mark.parametrize(
    ("route", "view"),
    [
        ("oidc.mint_token", mint_token_from_oidc),
        ("oidc.github.mint_token", mint_token_from_oidc),
        ("oidc.burn_token", burn_oidc_issued_token),
    ],
)
def test_service_failure_keeps_traceback_private(route, view, monkeypatch):
    envelopes = []

    class Recorder(Transport):
        def capture_envelope(self, envelope):
            envelopes.append(envelope)

    def unavailable(request, *args, **kwargs):
        raise RuntimeError("service unavailable")

    with Configurator() as config:
        config.add_route(route, "/")
        config.add_view(view, route_name=route)
        config.add_request_method(unavailable, "find_service")
        config.add_request_method(
            lambda request: SimpleNamespace(isDoomed=lambda: False), "tm", reify=True
        )
        config.add_request_method(
            lambda request: SimpleNamespace(
                enabled=lambda flag: False, disallow_oidc=lambda flag: False
            ),
            "flags",
            reify=True,
        )
        # Mint reaches provider lookup. Burn uses the upload verifier directly.
        config.registry["oidc.upload_jwt_keys"] = SimpleNamespace(active_kid="local")
        monkeypatch.setattr("warehouse.oidc.upload_jwt._verify", unavailable)
        app = TestApp(config.make_wsgi_app())

    credential = jwt.encode(
        {"iss": GITHUB_OIDC_ISSUER_URL, "jti": str(uuid4())},
        generate_private_key(public_exponent=65537, key_size=2048),
        algorithm="RS256",
    )
    with (
        sentry_sdk.Client(
            transport=Recorder(),
            integrations=[PyramidIntegration()],
            before_send=before_send,
        ) as client,
        sentry_sdk.isolation_scope() as scope,
    ):
        scope.set_client(client)
        with pytest.raises(RuntimeError, match="service unavailable"):
            app.post_json(
                f"/?token={credential}",
                {"token": credential, "token_format": "jwt"},
                headers={
                    "Authorization": f"Bearer {credential}",
                    "X-Forwarded-Authorization": f"Bearer {credential}",
                    "Referer": f"https://runner.invalid/?token={credential}",
                },
            )

    (event,) = [e.get_event() for e in envelopes if e.get_event()]
    assert event["transaction"] == route
    frames = event["exception"]["values"][-1]["stacktrace"]["frames"]
    assert any(frame["function"] == view.__name__ for frame in frames)
    assert all(credential.encode() not in e.serialize() for e in envelopes)
