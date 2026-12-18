# SPDX-License-Identifier: Apache-2.0

"""Translate README requests and guest responses, then sanitize HTML on the host."""

from readme_renderer.clean import clean

from warehouse.readme import _sandbox
from warehouse.readme._sandbox import RenderError, RenderLimitError

# Python requests start with a format byte. Comrak takes raw Markdown.
_RST = b"D"
_MARKDOWN = b"M"
_PLAINTEXT = b"T"

_INPUT_LIMIT = 1024 * 1024
_OUTPUT_LIMIT = 8 * 1024 * 1024
_TIMEOUT = 4


def _execute(session, module, data):
    output = session.run(module, data, output_limit=_OUTPUT_LIMIT)
    if output == _sandbox.REJECTED:
        return None
    if not output.startswith(_sandbox.HTML):
        raise RenderError("Invalid README response", reason="invalid-response")
    return output[1:]


def render_plaintext(value):
    return _render(value, _PLAINTEXT, allowed_tags={"br"})


def render_markdown(value):
    return _render(value, _MARKDOWN)


def render_rst(value):
    return _render(value, _RST)


def _render(value, tag, *, allowed_tags=None):
    """Return sanitized HTML, or None if the renderer or sanitizer rejects it."""
    if len(value) > _INPUT_LIMIT or len(data := value.encode()) > _INPUT_LIMIT:
        raise RenderLimitError.input_limit()

    try:
        with _sandbox.session(timeout=_TIMEOUT) as session:
            if tag == _MARKDOWN:
                # Comrak's raw HTML remains untrusted throughout postprocessing.
                data = _execute(session, "comrak", data)
                if data is None:
                    return None
            output = _execute(session, "python", tag + data)
        if output is None:
            return None

        try:
            decoded = output.decode()
        except UnicodeDecodeError as exc:
            raise RenderError(
                "README renderer failed", reason="invalid-response"
            ) from exc

        # Never trust the guest to choose or enforce the sanitization policy.
        html = clean(decoded, tags=allowed_tags)
        if html is not None and len(html.encode()) > _OUTPUT_LIMIT:
            raise RenderLimitError.output_limit()
        return html
    except RenderError:
        raise
    except Exception as exc:
        raise RenderError("README renderer failed") from exc
