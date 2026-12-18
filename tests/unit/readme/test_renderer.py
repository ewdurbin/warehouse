# SPDX-License-Identifier: Apache-2.0

import json

import pytest

from warehouse import readme
from warehouse.readme import _renderer, _sandbox


@pytest.mark.parametrize("media_type", ["text/markdown", "text/plain", "text/x-rst"])
def test_untrusted_guest(mocker, media_type):
    mocker.patch.object(
        _renderer,
        "_execute",
        return_value=b'<script>bad</script><em onclick="x">ok</em>',
    )
    assert readme.render("input", media_type) == (
        "<pre>ok</pre>" if media_type == "text/plain" else "<em>ok</em>"
    )


def test_failure_never_retries_natively(mocker):
    execute = mocker.patch.object(_renderer, "_execute", side_effect=OSError)
    with pytest.raises(readme.RenderError):
        readme.render("x", "text/markdown")
    execute.assert_called_once()


def _run_python(data):
    with _sandbox.session(timeout=_renderer._TIMEOUT) as session:
        return _renderer._execute(session, "python", data)


def test_python_guest_exception():
    # Exercise an ordinary exception unrelated to markup in the real snapshot.
    with pytest.raises(readme.GuestRenderError[ValueError]) as excinfo:
        _run_python(b"?")
    assert excinfo.value.stage == "render"
    assert excinfo.value.exception_type == "ValueError"
    assert excinfo.value.guest_message == "Unknown renderer"
    assert "Unknown renderer" not in str(excinfo.value)
    assert readme.render("ok") == "<p>ok</p>\n"


def test_guest_exception_hierarchy(monkeypatch):
    # Invalid input bytes make the real Python guest raise UnicodeDecodeError.
    # Start with an empty cache so the handler is first used during dispatch.
    wrappers = {Exception: readme.GuestRenderError}
    monkeypatch.setattr(_renderer, "_WRAPPERS", wrappers)
    try:
        _run_python(b"D\xff")
    except readme.GuestRenderError[ValueError] as exc:
        error = exc
    else:
        pytest.fail("Expected the guest to reject invalid UTF-8")
    assert set(wrappers) == {Exception, ValueError, UnicodeError, UnicodeDecodeError}
    assert type(error) is readme.GuestRenderError[UnicodeDecodeError]
    assert isinstance(error, readme.GuestRenderError[UnicodeError])
    assert not isinstance(error, readme.GuestRenderError[UnicodeEncodeError])
    assert not isinstance(error, ValueError)
    assert error.exception_type == "UnicodeDecodeError"


def test_guest_exception_handler_ignores_host_errors():
    assert readme.GuestRenderError[Exception] is readme.GuestRenderError
    assert not issubclass(ValueError, readme.GuestRenderError[ValueError])
    assert not issubclass(readme.RenderLimitError, readme.GuestRenderError[Exception])


@pytest.mark.parametrize("error_type", [SystemExit, readme.RenderError, "ValueError"])
def test_invalid_guest_exception_selector(error_type):
    with pytest.raises(TypeError, match="built-in Exception"):
        readme.GuestRenderError[error_type]


def test_caller_rejects_unencodable_output():
    source = ".. |x| unicode:: U+D800\n\n|x|"
    with pytest.raises(readme.GuestRenderError[UnicodeEncodeError]) as excinfo:
        _renderer.render_rst(source)
    assert excinfo.value.stage == "encode"
    assert readme.render(source, use_fallback=False) is None
    assert readme.render(source) == ".. |x| unicode:: U+D800<br><br>|x|"


def test_unencodable_plaintext_fallback_is_rejected(mocker):
    error = readme.GuestRenderError[UnicodeEncodeError](
        "UnicodeEncodeError", "untrusted", stage="encode"
    )
    execute = mocker.patch.object(_renderer, "_execute", side_effect=[None, error])
    assert readme.render("input") is None
    assert execute.call_count == 2


@pytest.mark.parametrize(
    ("media_type", "error_type", "stage"),
    [
        ("text/x-rst", RuntimeError, "render"),
        ("text/x-rst", UnicodeEncodeError, "render"),
        ("text/markdown", UnicodeEncodeError, "render"),
        ("text/plain", UnicodeEncodeError, "render"),
        ("text/x-rst", UnicodeDecodeError, "encode"),
        ("text/x-rst", RuntimeError, "encode"),
    ],
)
def test_unexpected_guest_error_propagates(mocker, media_type, error_type, stage):
    error = readme.GuestRenderError[error_type](
        error_type.__name__, "untrusted", stage=stage
    )
    execute = mocker.patch.object(_renderer, "_execute", side_effect=error)
    with pytest.raises(readme.GuestRenderError) as excinfo:
        readme.render("input", media_type)
    assert excinfo.value is error
    execute.assert_called_once()


@pytest.mark.parametrize(
    "payload",
    [
        b"\xff",
        b"{",
        b"[" * 2000,
        b"[]",
        b'{"type":"ValueError","message":"bad"}',
        b'{"stage":"render","type":"ValueError"}',
        b'{"stage":"render","type":"ValueError","message":"bad","extra":true}',
        b'{"stage":"unknown","type":"ValueError","message":"bad"}',
        b'{"stage":[],"type":"ValueError","message":"bad"}',
        b'{"stage":"render","type":false,"message":"bad"}',
        b'{"stage":"render","type":"os.system","message":"bad"}',
        b'{"stage":"render","type":"ValueError","message":[]}',
        b'{"stage":"render","type":"' + b"x" * 129 + b'","message":"bad"}',
        b'{"stage":"render","type":"ValueError","message":"' + b"x" * 2049 + b'"}',
    ],
)
def test_invalid_guest_error(payload):
    with pytest.raises(
        readme.RenderError, match="Invalid README error response"
    ) as excinfo:
        _renderer._guest_error(bytearray(payload))
    assert excinfo.value.reason == "invalid-response"


def test_invalid_guest_html_encoding(mocker):
    mocker.patch.object(_renderer, "_execute", return_value=b"\xff")
    with pytest.raises(readme.RenderError, match="README renderer failed") as excinfo:
        readme.render("input")
    assert isinstance(excinfo.value.__cause__, UnicodeDecodeError)
    assert excinfo.value.reason == "invalid-response"


@pytest.mark.parametrize("name", ["RenderLimitError", "SystemExit", "CustomError"])
def test_guest_cannot_raise_host_exception(name):
    payload = {"stage": "render", "type": name, "message": "publisher unsafe"}
    error = _renderer._guest_error(bytearray(json.dumps(payload), "utf-8"))
    assert type(error) is readme.GuestRenderError
    assert error.exception_type == name
    assert "publisher unsafe" not in str(error)


def test_guest_error_limit(monkeypatch):
    monkeypatch.setattr(_renderer, "_ERROR_LIMIT", 8)
    with pytest.raises(readme.RenderError, match="Invalid README error response"):
        _run_python(b"?")
    assert readme.render("ok") == "<p>ok</p>\n"


@pytest.mark.parametrize("media_type", ["text/x-rst", "text/markdown"])
def test_sanitizer_rejection(mocker, media_type):
    # readme_renderer.clean translates nh3's ValueError into a rejection.
    clean = mocker.patch("readme_renderer.clean.nh3.clean", side_effect=ValueError)
    assert readme.render("**input**", media_type, use_fallback=False) is None
    clean.side_effect = [ValueError, "**input**"]
    assert readme.render("**input**", media_type) == "**input**"
    assert clean.call_args.kwargs["tags"] == {"br"}


def test_plaintext_rejection_is_not_wrapped_or_retried(mocker):
    clean = mocker.patch.object(_renderer, "clean", return_value=None)
    assert readme.render("input", "text/plain") is None
    clean.assert_called_once()


def test_unexpected_sanitizer_failure_does_not_fall_back(mocker):
    clean = mocker.patch.object(_renderer, "clean", side_effect=RuntimeError)
    with pytest.raises(readme.RenderError) as excinfo:
        readme.render("input")
    assert isinstance(excinfo.value.__cause__, RuntimeError)
    clean.assert_called_once()


def test_sanitizer_output_limit(monkeypatch):
    monkeypatch.setattr(_renderer, "_OUTPUT_LIMIT", 32)
    # The sanitizer closes the elements, expanding the guest's fragment.
    with pytest.raises(readme.RenderLimitError, match="size limit"):
        readme.render("<div><div><div><div>", "text/markdown")


def test_input_limit(monkeypatch):
    monkeypatch.setattr(_renderer, "_INPUT_LIMIT", 3)
    with pytest.raises(readme.RenderLimitError):
        readme.render("éé", "text/markdown")
