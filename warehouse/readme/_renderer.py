# SPDX-License-Identifier: Apache-2.0

"""Translate README requests and guest responses, then sanitize HTML on the host."""

import builtins
import json

from readme_renderer.clean import clean

from warehouse.readme import _sandbox
from warehouse.readme._sandbox import RenderError, RenderLimitError

# Python requests start with a format byte. Comrak takes raw Markdown.
_RST = b"D"
_MARKDOWN = b"M"
_PLAINTEXT = b"T"

_INPUT_LIMIT = 1024 * 1024
_OUTPUT_LIMIT = 8 * 1024 * 1024
_ERROR_LIMIT = 16 * 1024
_TIMEOUT = 4


class _GuestErrorMeta(type):
    def __getitem__(cls, error_type: type[Exception]) -> type[GuestRenderError]:
        """Build only the guest wrappers needed to match this exception."""
        if error_type not in _BUILTIN_ERRORS.values():
            raise TypeError("Expected a built-in Exception class")
        if error_type not in _WRAPPERS:
            bases = tuple(
                cls[base]
                for base in error_type.__bases__
                if issubclass(base, Exception)
            )
            wrapper = type(f"GuestRenderError[{error_type.__name__}]", bases, {})
            # Concurrent first lookups must return the same class.
            _WRAPPERS.setdefault(error_type, wrapper)
        return _WRAPPERS[error_type]


class GuestRenderError(RenderError, metaclass=_GuestErrorMeta):
    """A guest exception, optionally matched by its reported built-in type.

    The reported stage, exception_type and guest_message are untrusted.
    """

    def __init__(self, exception_type: str, guest_message: str, *, stage: str):
        super().__init__("README guest raised an exception", reason="guest")
        self.stage = stage
        self.exception_type = exception_type
        self.guest_message = guest_message


_BUILTIN_ERRORS = {
    exc.__name__: exc
    for exc in vars(builtins).values()
    if isinstance(exc, type)
    and issubclass(exc, Exception)
    and exc.__module__ == "builtins"
}
_WRAPPERS: dict[type[Exception], type[GuestRenderError]] = {Exception: GuestRenderError}


def _guest_error(payload: bytearray) -> GuestRenderError:
    # Never import or construct a class named by the guest.
    try:
        error = json.loads(payload.decode("utf-8"))
    except ValueError, RecursionError:
        raise RenderError(
            "Invalid README error response", reason="invalid-response"
        ) from None

    if (
        not isinstance(error, dict)
        or error.keys() != {"stage", "type", "message"}
        or error["stage"] not in ("render", "encode")
        or not isinstance(error["type"], str)
        or len(error["type"]) > 128
        or not error["type"].isidentifier()
        or not isinstance(error["message"], str)
        or len(error["message"]) > 2048
    ):
        raise RenderError("Invalid README error response", reason="invalid-response")
    error_type = _BUILTIN_ERRORS.get(error["type"], Exception)
    return GuestRenderError[error_type](
        error["type"], error["message"], stage=error["stage"]
    )


def _execute(session, module, data):
    output = session.run(
        module, data, output_limit=_OUTPUT_LIMIT, error_limit=_ERROR_LIMIT
    )
    if output == _sandbox.REJECTED:
        return None
    if module == "python" and output.startswith(_sandbox.ERROR):
        raise _guest_error(output[1:])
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
