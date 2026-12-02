# SPDX-License-Identifier: Apache-2.0

import json
import re

# JSONDecodeError retains the complete document. Check the grammar with
# anonymous literals before giving credential-bearing text to the decoder.
# Keep the same scalar grammar (including the constants accepted by json).
_LEXEME = re.compile(
    r'(?P<string>"(?:[^"\\\x00-\x1f]++|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*+")'
    r"|(?P<number>-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)"
    r"|(?P<constant>true|false|null|NaN|-?Infinity)"
    r"|(?P<syntax>[\[\]{},: \t\r\n]++)|.",
    re.DOTALL,
)


def check_json_syntax(value: bytes | str, *, allow_nonfinite: bool = False) -> str:
    if isinstance(value, bytes):
        # A strict UnicodeDecodeError would retain the submitted bytes.
        value = value.decode("utf-8", errors="surrogateescape")
        if re.search(r"[\udc80-\udcff]", value):
            raise ValueError("Invalid credential encoding")

    def anonymize(token):
        match token.lastgroup:
            case "string":
                return '""'
            case "constant" if not allow_nonfinite and token[0] in {
                "NaN",
                "Infinity",
                "-Infinity",
            }:
                raise ValueError("Invalid credential JSON")
            case "number" | "constant":
                return "0"
            case "syntax":
                return token[0]
            case _:
                raise ValueError("Invalid credential JSON")

    json.loads(_LEXEME.sub(anonymize, value))
    return value


def load_unique_json(value: bytes | str):
    """Decode UTF-8 JSON with one interpretation for each object member."""

    def unique_members(pairs):
        members = dict(pairs)
        if len(members) != len(pairs):
            raise ValueError("Duplicate JSON member")
        return members

    try:
        check_json_syntax(value)
        if isinstance(value, bytes):
            value = value.decode("utf-8")
        return json.loads(value, object_pairs_hook=unique_members)
    except ValueError, RecursionError:
        pass
    raise ValueError("Invalid or ambiguous JSON")
