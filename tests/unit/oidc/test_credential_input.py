# SPDX-License-Identifier: Apache-2.0

import io

import pytest

from pyramid.request import Request
from webob.request import DisconnectionError

from warehouse.oidc import (
    BURN_PATH,
    GITHUB_MINT_PATH,
    MINT_PATH,
    buffer_credential_requests,
)


@pytest.mark.parametrize("path", [MINT_PATH, GITHUB_MINT_PATH, BURN_PATH])
@pytest.mark.parametrize("seekable", [True, False])
def test_buffer_owned_body(path, seekable):
    request = Request.blank(path, method="POST", body=b"local trial")
    stream = request.environ["wsgi.input"]
    request.is_body_seekable = seekable

    def read_body(environ, start_response):
        assert environ["wsgi.input"] is not stream
        return Request(environ).body

    assert (
        buffer_credential_requests(read_body)(request.environ, None) == b"local trial"
    )


@pytest.mark.parametrize(("method", "path"), [("GET", BURN_PATH), ("POST", "/legacy/")])
def test_unrelated_input(method, path):
    request = Request.blank(path, method=method)
    stream = request.environ["wsgi.input"]

    def get_input(environ, start_response):
        return environ["wsgi.input"]

    assert buffer_credential_requests(get_input)(request.environ, None) is stream


@pytest.mark.parametrize(
    "failure",
    [
        OSError(5, "private-body"),
        DisconnectionError("private-body"),
        ValueError("private-body"),
    ],
)
def test_input_error(failure):
    class BrokenInput(io.BytesIO):
        def read(self, *args):
            raise failure

    request = Request.blank(BURN_PATH, method="POST", body=b"local trial")
    request.environ["wsgi.input"] = BrokenInput(b"local trial")
    with pytest.raises(type(failure)) as caught:
        buffer_credential_requests(None)(request.environ, None)

    assert "private-body" not in str(caught.value)
    assert caught.value.__context__ is None


def test_script_root_without_path_info():
    request = Request.blank("/", method="POST")
    del request.environ["PATH_INFO"]
    assert (
        buffer_credential_requests(lambda environ, start: 204)(request.environ, None)
        == 204
    )


def test_seekable_large_body_uses_webob_spool():
    data = b"x" * (Request.request_body_tempfile_limit + 1)
    request = Request.blank(BURN_PATH, method="POST", body=data)
    original = request.body_file_raw
    request.is_body_seekable = True

    def read_spool(environ, start_response):
        with environ["wsgi.input"] as spool:
            assert spool.fileno() >= 0
            return spool.read()

    assert buffer_credential_requests(read_spool)(request.environ, None) == data
    assert original.tell() == 0
