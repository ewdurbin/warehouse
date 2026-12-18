# SPDX-License-Identifier: Apache-2.0

import pytest

from warehouse import readme
from warehouse.readme import _renderer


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


def test_invalid_guest_html_encoding(mocker):
    mocker.patch.object(_renderer, "_execute", return_value=b"\xff")
    with pytest.raises(readme.RenderError, match="README renderer failed") as excinfo:
        readme.render("input")
    assert isinstance(excinfo.value.__cause__, UnicodeDecodeError)
    assert excinfo.value.reason == "invalid-response"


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
