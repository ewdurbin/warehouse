# SPDX-License-Identifier: Apache-2.0

"""Render package descriptions and sponsor Markdown as sanitized HTML."""

from email.message import EmailMessage

from warehouse.readme import _renderer
from warehouse.readme._sandbox import RenderError, RenderLimitError

__all__ = [
    "RenderError",
    "RenderLimitError",
    "render",
]

_RENDERERS = {
    "text/plain": _renderer.render_plaintext,
    "text/markdown": _renderer.render_markdown,
    "text/x-rst": _renderer.render_rst,
}


def render(
    value: str | None,
    content_type: str | None = None,
    use_fallback: bool = True,
) -> str | None:
    """Return sanitized HTML, or None if the description is rejected.

    Rejected markup falls back to escaped plaintext unless use_fallback is
    false. Resource limits raise RenderLimitError. Other renderer failures
    raise RenderError. Neither triggers a fallback.
    """
    if value is None:
        return None

    # Missing content types default to RST. EmailMessage would select text/plain.
    if content_type:
        msg = EmailMessage()
        msg["content-type"] = content_type
        content_type = msg.get_content_type()
    else:
        content_type = "text/x-rst"

    plaintext = _RENDERERS["text/plain"]
    renderer = _RENDERERS.get(content_type, plaintext)
    rendered = renderer(value)
    if rendered is None:
        if use_fallback and renderer is not plaintext:
            return plaintext(value)
        return None

    # Only explicit plaintext gets the preformatted wrapper.
    if content_type == "text/plain":
        return f"<pre>{rendered}</pre>"
    return rendered
