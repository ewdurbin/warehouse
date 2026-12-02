# SPDX-License-Identifier: Apache-2.0

from types import SimpleNamespace

import jwt
import pytest
import sentry_sdk

from pyramid.config import Configurator
from sentry_sdk.integrations.pyramid import PyramidIntegration
from sentry_sdk.transport import Transport
from sentry_sdk.utils import iter_event_frames
from webtest import TestApp

from warehouse import sentry
from warehouse.forklift.legacy import file_upload
from warehouse.oidc.views import burn_oidc_issued_token, mint_token_from_oidc


def test_sentry_request_method(pyramid_request, mocker):
    sentry_obj = mocker.sentinel.sentry_sdk
    pyramid_request.registry["sentry"] = sentry_obj

    assert sentry._sentry(pyramid_request) is sentry_obj


class TestSentryBeforeSend:
    @pytest.mark.parametrize(
        ("event", "hint"),
        [
            (
                {"message": "This is fine."},
                {"exc_info": (SystemExit, SystemExit(), "tracebk")},
            ),
            (
                {"message": "Worker (pid:35) was sent SIGINT!"},
                {},
            ),
            (
                {"message": "Worker (pid:1706) was sent code 131!"},
                {},
            ),
        ],
    )
    def test_ignore_exception(self, event, hint):
        assert sentry.before_send(event, hint) is None

    @pytest.mark.parametrize(
        ("event", "hint"),
        [
            (
                {"message": "This is fine."},
                {"exc_info": (ConnectionError, ConnectionError(), "tracebk")},
            ),
            ({"message": "This is fine."}, {"event_info": "This is a random event."}),
        ],
    )
    def test_report_event(self, event, hint):
        assert sentry.before_send(event, hint) is event


@pytest.mark.parametrize(
    ("route", "path", "view"),
    [
        ("oidc.mint_token", "/_/oidc/mint-token", mint_token_from_oidc),
        ("oidc.github.mint_token", "/_/oidc/github/mint-token", mint_token_from_oidc),
        ("oidc.burn_token", "/_/oidc/burn-token", burn_oidc_issued_token),
        ("forklift.legacy.file_upload", "/legacy/", file_upload),
    ],
)
def test_credential_route_exception_is_reported_safely(route, path, view):
    # Force a backend failure before verification. A compact token with a
    # recognized issuer is sufficient to reach service lookup on the mint view.
    token = jwt.encode(
        {"iss": "https://token.actions.githubusercontent.com"}, None, algorithm="none"
    )
    envelopes = []

    class MemoryTransport(Transport):
        def capture_envelope(self, envelope):
            envelopes.append(envelope)

    def unavailable(request, *args, **kwargs):
        raise RuntimeError("local service unavailable")

    with Configurator() as config:
        config.add_route(route, path)
        config.add_view(view, route_name=route)
        config.add_request_method(unavailable, "find_service")
        config.add_request_method(unavailable, "metrics", reify=True)
        config.add_request_method(
            lambda r: SimpleNamespace(disallow_oidc=lambda flag: False),
            "flags",
            reify=True,
        )
        app = TestApp(config.make_wsgi_app())

    with (
        sentry_sdk.Client(
            transport=MemoryTransport(),
            integrations=[PyramidIntegration()],
            before_send=sentry.before_send,
            attach_stacktrace=True,
        ) as client,
        sentry_sdk.isolation_scope() as scope,
    ):
        scope.set_client(client)
        with pytest.raises(RuntimeError, match="local service unavailable"):
            app.post_json(
                f"{path}?token={token}",
                {"token": token},
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-Forwarded-Authorization": f"Bearer {token}",
                    "Referer": f"https://runner.invalid/?token={token}",
                },
            )

    events = [e.get_event() for e in envelopes if e.get_event()]
    (event,) = [e for e in events if e.get("exception")]
    assert event["transaction"] == route
    assert any(f["function"] == view.__name__ for f in iter_event_frames(event))
    assert all("vars" not in f for f in iter_event_frames(event))
    assert all(token.encode() not in e.serialize() for e in envelopes)


def test_sampled_credential_transaction_is_suppressed():
    event = {"type": "transaction", "transaction": "oidc.mint_token"}
    assert sentry.before_send(event, {}) is None
    event["transaction"] = "index"
    assert sentry.before_send(event, {}) is event


def test_includeme(pyramid_config, mocker):
    init_obj = mocker.patch.object(sentry_sdk, "init", return_value="1")
    pyramid_obj = mocker.patch("warehouse.sentry.PyramidIntegration", return_value="2")
    celery_obj = mocker.patch("warehouse.sentry.CeleryIntegration", return_value="3")
    sql_obj = mocker.patch("warehouse.sentry.SqlalchemyIntegration", return_value="4")
    log_obj = mocker.patch("warehouse.sentry.LoggingIntegration", return_value="5")
    add_request_method = mocker.patch.object(
        pyramid_config, "add_request_method", autospec=True
    )

    pyramid_config.registry.settings.update(
        {
            "warehouse.commit": "rand3rfgkn3424",
            "sentry.dsn": "test_dsn",
            "sentry.transport": "proxy_transport",
        }
    )

    sentry.includeme(pyramid_config)

    init_obj.assert_called_once_with(
        dsn="test_dsn",
        release="rand3rfgkn3424",
        transport="proxy_transport",
        before_send=sentry.before_send,
        before_send_transaction=sentry.before_send,
        attach_stacktrace=True,
        integrations=["2", "3", "4", "5"],
    )
    pyramid_obj.assert_called_once_with()
    celery_obj.assert_called_once_with()
    sql_obj.assert_called_once_with()
    log_obj.assert_called_once_with()
    assert pyramid_config.registry["sentry"] is sentry_sdk
    add_request_method.assert_called_once_with(
        sentry._sentry, name="sentry", reify=True
    )


def test_mint_breadcrumb_preserves_operation_without_replay_key():
    redis = {
        "category": "redis",
        "message": "EXISTS private-key",
        "data": {"redis.command": "EXISTS", "redis.key": "private-key"},
    }
    view = {"category": "pyramid", "message": "oidc.mint_token"}
    event = {
        "transaction": "oidc.mint_token",
        "breadcrumbs": {"values": [view, redis]},
    }

    reported = sentry.before_send(event, {})
    assert reported["breadcrumbs"]["values"] == [
        view,
        {"category": "redis", "message": "EXISTS"},
    ]


def test_invalid_proxy_warning_retains_only_diagnostic_fields():
    warning = {
        "logger": "warehouse.utils.wsgi",
        "message": "Invalid Proxy Token",
        "level": "warning",
        "event_id": "01" * 16,
    }
    event = dict(
        warning,
        request={"headers": {"Warehouse-Token": "test-value"}},
        threads={"values": []},
        contexts={"ProxyFixer": {"token": "test-value"}},
    )
    assert sentry.before_send(event, {}) == warning
