# SPDX-License-Identifier: Apache-2.0
"""Run once in a fresh instance. Source bytes are data, never Python code."""

import io
import json
import os
import random
import sys

from readme_renderer import markdown, rst, txt


def render():
    # Each instance resumes from the same Python PRNG state.
    random.seed(int.from_bytes(os.urandom(32), "big"))
    # The host supplies this one-byte dispatch tag, independently of the body.
    tag = sys.stdin.buffer.read(1)
    body = sys.stdin.buffer.read().decode("utf-8")
    if tag == b"D":
        return rst.render(body, stream=io.StringIO())
    if tag == b"M":
        return markdown.render(body)
    if tag == b"T":
        return txt.render(body)
    raise ValueError("Unknown renderer")


try:
    stage = "render"
    result = render()
    stage = "encode"
    response = b"R" if result is None else b"H" + result.encode("utf-8")
except Exception as exc:  # noqa: BLE001 - the host decides how to handle errors
    # Bound diagnostics even after JSON escaping. Never send a traceback.
    error = {
        "stage": stage,
        "type": type(exc).__name__[:128],
        "message": str(exc)[:2048],
    }
    response = b"E" + json.dumps(error, ensure_ascii=False).encode("utf-8", "replace")

# A failed write must trap, never append an error to a partial HTML response.
sys.stdout.buffer.write(response)
sys.stdout.buffer.flush()
