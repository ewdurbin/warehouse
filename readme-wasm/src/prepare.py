# SPDX-License-Identifier: Apache-2.0
"""Build a disposable guest library tree for snapshotting."""

import compileall
import py_compile
import shutil

from pathlib import Path
from zipfile import ZipFile

with ZipFile("python.zip") as archive:
    archive.extractall("py")
site = Path("py/lib/python3.15/site-packages")
notices = Path("out/licenses")
shutil.copy("py/LICENSE", notices / "CPython")

# nh3 is native. The host always sanitizes the guest's untrusted fragment.
(site / "readme_renderer" / "clean.py").write_text(
    "def clean(html, **kwargs):\n    return html\n"
)
if not compileall.compile_dir(
    "py/lib",
    ddir="/lib",
    force=True,
    quiet=1,
    invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH,
):
    raise RuntimeError("Failed to prepare Python bytecode")
