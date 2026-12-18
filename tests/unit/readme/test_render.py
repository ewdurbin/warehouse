# SPDX-License-Identifier: Apache-2.0

from importlib import metadata
from itertools import batched

import pytest

from pygments.lexers import get_all_lexers
from readme_renderer import markdown, rst, txt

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


def test_renderer_version():
    assert readme.renderer_version() == metadata.version("readme-renderer")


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


@pytest.mark.parametrize(
    "encoding",
    ["latin-1", "Windows-1252", "utf-8-sig", "Shift_JIS", "bz2", "zlib", "zip"],
)
def test_csv_table_encoding_matches_native(encoding):
    # The option is validated even though the inline table is already Unicode.
    source = f".. csv-table::\n   :encoding: {encoding}\n\n   café,東京"
    expected = rst.render(source)
    assert expected is not None
    assert readme.render(source, use_fallback=False) == expected


@pytest.mark.parametrize("encoding", ["", "missing-codec", "mbcs"])
def test_invalid_csv_table_encoding(encoding):
    source = f".. csv-table::\n   :encoding: {encoding}\n\n   a,<b>"
    assert readme.render(source, use_fallback=False) is None
    assert readme.render(source) == txt.render(source)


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


@pytest.mark.parametrize(
    "source",
    [
        pytest.param("> [!NOTE]\n> Check this.", id="alert"),
        pytest.param("Visit https://example.com/docs", id="autolink"),
        pytest.param("Note[^1]\n\n[^1]: Details", id="footnote"),
        pytest.param("# Heading\n\n[link](#heading)", id="heading-link"),
        pytest.param(":snake:", id="shortcode"),
        pytest.param("~~removed~~", id="strikethrough"),
        pytest.param("| a | b |\n|---|---|\n| 1 | 2 |", id="table"),
        pytest.param("<script>filtered</script>", id="tag-filter"),
        pytest.param("- [x] done\n- [ ] pending", id="task-list"),
        pytest.param("Text with <em>emphasis</em>", id="inline-html"),
        pytest.param("```python\npass\n```", id="highlighting"),
    ],
)
def test_markdown_matches_native_renderer(source):
    expected = markdown.render(source)
    assert expected is not None
    assert readme.render(source, "text/markdown", use_fallback=False) == expected


@pytest.mark.parametrize(
    ("content_type", "render_native", "block"),
    [
        ("text/markdown", markdown.render, "```{alias}\n{code}\n```\n"),
        ("text/x-rst", rst.render, ".. code-block:: {alias}\n\n   {code}\n"),
    ],
    ids=["markdown", "rst"],
)
def test_builtin_lexers_match_native_renderer(content_type, render_native, block):
    # A missing lazy import in the snapshot can leave a code block unhighlighted.
    aliases = sorted(
        {alias for _, names, _, _ in get_all_lexers(plugins=False) for alias in names}
    )
    for batch in batched(aliases, 25, strict=False):
        source = "\n".join(
            block.format(alias=alias, code='print("café", 42)') for alias in batch
        )
        expected = render_native(source)
        assert expected is not None, batch
        assert expected.count("</pre>") == len(batch), batch

        html = readme.render(source, content_type, use_fallback=False)
        assert html == expected, batch


def test_no_native_renderer_even_on_fallback(mocker):
    for module in ("rst", "txt", "markdown"):
        mocker.patch(f"readme_renderer.{module}.render", side_effect=AssertionError)
    assert "<strong>" in readme.render("**ok**")
    assert "<strong>" in readme.render("**ok**", "text/markdown")
    assert readme.render("x\n<b>", "text/plain") == "<pre>x<br>&lt;b&gt;</pre>"
    assert readme.render("<b>", "other/type") == "&lt;b&gt;"
    assert readme.render(".. unknown:: <b>") == ".. unknown:: &lt;b&gt;"
