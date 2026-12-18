# SPDX-License-Identifier: Apache-2.0

import pytest

from warehouse import readme


def test_render_with_none():
    result = readme.render(None)
    assert result is None


@pytest.mark.parametrize(
    "content_type", [None, "", "text/x-rst", "text/x-rst; charset=UTF-8", "TEXT/X-RST"]
)
@pytest.mark.parametrize("use_fallback", [True, False])
def test_rst_rendering(content_type, use_fallback):
    assert readme.render("**bold**", content_type, use_fallback=use_fallback) == (
        "<p><strong>bold</strong></p>\n"
    )


def test_can_render_plaintext():
    result = readme.render("raw thing", "text/plain")
    assert result == "<pre>raw thing</pre>"


def test_can_render_markdown():
    result = readme.render("raw thing", "text/markdown")
    assert result == "<p>raw thing</p>\n"


@pytest.mark.parametrize("use_fallback", [True, False])
def test_failed_render_fallback(use_fallback):
    result = readme.render(".. invalid-directive:: <b>", use_fallback=use_fallback)
    assert result == (".. invalid-directive:: &lt;b&gt;" if use_fallback else None)


@pytest.mark.parametrize(
    "source",
    [
        ".. raw:: html\n\n   <b>bad</b>",
        ".. include:: /proc/self/environ",
        ".. raw:: html\n   :encoding: cp1252\n\n   <b>bad</b>",
        ".. include:: example\n   :encoding: missing-codec",
        ".. csv-table::\n   :file: example.csv\n   :encoding: zip",
    ],
)
def test_disabled_directives(source):
    assert readme.render(source, use_fallback=False) is None
    assert readme.render(source) == readme.render(source, "unknown/type")


def test_markdown():
    html = readme.render(
        "# Heading\n\n[link](#heading)\n\n"
        "```python\npass\n```\n\n:snake:\n\n<script>bad</script>",
        "text/markdown; charset=UTF-8; variant=GFM",
    )
    assert 'href="#user-content-heading"' in html
    assert '<span class="k">pass</span>' in html
    assert "🐍" in html
    assert "<script>" not in html
    assert readme.render("", "text/markdown", use_fallback=False) is None
    assert readme.render("", "text/markdown") == ""


def test_no_native_renderer_even_on_fallback(mocker):
    for module in ("rst", "txt", "markdown"):
        mocker.patch(f"readme_renderer.{module}.render", side_effect=AssertionError)
    assert "<strong>" in readme.render("**ok**")
    assert "<strong>" in readme.render("**ok**", "text/markdown")
    assert readme.render("x\n<b>", "text/plain") == "<pre>x<br>&lt;b&gt;</pre>"
    assert readme.render("<b>", "other/type") == "&lt;b&gt;"
    assert readme.render(".. unknown:: <b>") == ".. unknown:: &lt;b&gt;"
