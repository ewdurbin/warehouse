# SPDX-License-Identifier: Apache-2.0
"""Run only at build time. Never warm a snapshot with a publisher's input."""

import codecs
import encodings
import gc
import mimetypes
import os
import pkgutil
import warnings

from contextlib import suppress
from importlib import import_module

from docutils.parsers.rst import directives
from docutils.parsers.rst.directives.tables import CSVTable
from pygments import lexers, plugin
from readme_renderer import rst


class FragmentWriter(rst.Writer):
    # PyPI consumes docinfo and fragment. Avoid opening HTML templates at runtime.
    def apply_template(self):
        return ""


def csv_encoding(argument):
    try:
        return directives.encoding(argument)
    except ValueError:
        # Linux also accepts these binary codecs, which WASI lacks. Inline CSV
        # is already Unicode and Docutils cannot read external files or URLs.
        name = encodings.normalize_encoding(argument).lower()
        if name in {"bz2", "bz2_codec", "zip", "zlib", "zlib_codec"}:
            return argument
        raise


def preload_codecs():
    # Resolve codecs while Wizer still mounts the standard library.
    for codec in pkgutil.iter_modules(encodings.__path__):
        with suppress(LookupError):  # Some codecs are platform-specific.
            codecs.lookup(codec.name)

    # Unknown encodings must raise LookupError without probing the filesystem.
    encodings.__path__.clear()


def preload_directives():
    # Docutils normally imports a directive the first time it appears in RST.
    modules = {module for module, _ in directives._directive_registry.values()}
    for module in sorted(modules):
        import_module(f"docutils.parsers.rst.directives.{module}")


def configure_docutils():
    CSVTable.option_spec["encoding"] = csv_encoding
    mimetypes.knownfiles = []
    # Disable configuration files, external content and raw markup before rendering.
    rst.SETTINGS.update(
        _disable_config=True, file_insertion_enabled=False, raw_enabled=False
    )

    # Exercise the stock writer while its templates and stylesheets are available.
    if not rst.render(
        "Hello\n=====\n\nSome **words**.\n\n.. code-block:: python\n\n   pass\n"
    ):
        raise RuntimeError("Failed to initialize Docutils")
    preload_directives()

    # Runtime renders only need the fragment and docinfo.
    rst.SETTINGS.update(stylesheet=None, stylesheet_path=None, embed_stylesheet=False)
    rst.Writer = FragmentWriter


def warm_common_lexers():
    # Optional speedup. Other lexers compile their regexes on first use.
    for alias in ("bash", "console", "pycon", "toml", "yaml"):
        if not rst.render(f".. code-block:: {alias}\n\n   example\n"):
            raise RuntimeError(f"Failed to initialize the {alias} lexer")


def preload_lexers():
    # Resolve every built-in alias without compiling every lexer's regexes.
    for _, aliases, _, _ in lexers.get_all_lexers(plugins=False):
        for alias in aliases:
            lexers.find_lexer_class_by_name(alias)

    # Some lexers import their builtin tables only on first use.
    for item in sorted(os.listdir(os.path.dirname(lexers.__file__))):
        if item.startswith("_") and item.endswith("_builtins.py"):
            import_module("pygments.lexers." + item[:-3])

    warm_common_lexers()

    # Pygments caches this lookup. Unknown languages must not scan for plugins
    # after the library is unmounted.
    if list(plugin.iter_entry_points(plugin.LEXER_ENTRY_POINT)):
        raise RuntimeError("Unexpected Pygments lexer plugins in the snapshot")


def configure_markdown():
    # Comrak already produced HTML. Keep readme_renderer's link rewriting and
    # highlighting, and skip the native Markdown parser.
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore", message="Markdown renderers are not available.*"
        )
        markdown = import_module("readme_renderer.markdown")
    markdown.variants["GFM"] = lambda html: html
    if not markdown.render('<pre><code class="language-python">pass</code></pre>'):
        raise RuntimeError("Failed to initialize Markdown postprocessing")


preload_codecs()
configure_docutils()
preload_lexers()

# Load the remaining imports used by entry.py before Wizer takes the snapshot.
import_module("json")
import_module("random")
configure_markdown()
import_module("readme_renderer.txt")
gc.collect()
