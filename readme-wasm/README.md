# Embedded README rendering prototype

Build the standard Warehouse image with BuildKit. All calls to
`warehouse.readme.render` use Wasmtime, including sponsor Markdown,
plaintext and fallback. Uploads with no explicit type use reStructuredText.
Deploying this change would restore strict RST validation immediately.

Run `make build-readme` to build just the renderer. `make tests` rebuilds
the development image when files under `readme-wasm/src/` change.

## Building the Python snapshot

The WASI SDK links `src/embed.c` against prebuilt CPython. C23's `#embed` includes
the two Python scripts in the module. Wizer calls `wizer-initialize` during
the image build to start Python and run `src/initialize.py` with the library
directory mounted. Warehouse calls `_start` on a fresh copy of that snapshot
to run `src/entry.py`, which reads one description from stdin.

## Isolation and failure handling

Each invocation gets a fresh WASI store and instance with no directories,
environment or sockets. Linux memfd and procfs supply stdin. Output goes to
a bounded callback. Only deserialize the image's trusted AOT artifacts.

- RST runs Docutils in a Wizer snapshot of CPython. The build resolves all
  built-in Pygments aliases. It also primes a few popular lexers to reduce
  first-use regex compilation. The registry determines language coverage.
- The snapshot preloads the available Python codecs and clears the
  `encodings` package search path so unknown names fail without filesystem
  access. Docutils validates `:encoding:` even on inline CSV tables. For
  compatibility with native Python, inline CSV also accepts the names of
  the unavailable `bz2` and `zlib` codecs. No decompression is performed.
  File and URL insertion remain disabled.
- Markdown runs a WASI build of Comrak followed by the same Python snapshot
  for link rewriting and highlighting. Text and escaped fallback use the
  snapshot's plaintext renderer.
- The guest's copy of `clean` is an identity function. **All guest HTML is
  untrusted.** Warehouse enforces readme-renderer's nh3 policy on the host,
  allowing only `br` tags for text. A trap never retries in a native parser.

## Guest protocol

`warehouse.readme._sandbox` runs each stage in a fresh WASI instance.
`warehouse.readme._renderer` supplies UTF-8 input on stdin. Comrak reads
raw Markdown. The Python guest reads a one-byte prefix followed by RST
(`D`), HTML from Comrak (`M`), or plain text (`T`).

The first stdout byte identifies the result. `H` precedes HTML and a lone
`R` rejects the markup. The Python guest can also send `E` followed by a
UTF-8 JSON object containing the `stage` (`render` or `encode`), exception
`type` (up to 128 characters) and `message` (up to 2,048 characters). The
host caps that payload at 16 KiB and validates all three fields before
raising `GuestRenderError`. Treat its `stage`, `exception_type` and
`guest_message` as untrusted data. Never display the message to publishers.

Use `except GuestRenderError[ValueError]` to catch a guest that reports
`ValueError` or a built-in subclass such as `UnicodeDecodeError`. A native
`except ValueError` still catches only host errors. The host caches
wrappers for built-in exceptions and their parents on first use. Only
names in a fixed list of built-in `Exception` subclasses can select a
wrapper. Unknown names use `GuestRenderError` directly. The host never
imports or instantiates the exception class named by the guest.

An RST Unicode substitution can produce a surrogate that fails UTF-8
encoding. The guest reports this error like any other exception.
`warehouse.readme` catches `GuestRenderError[UnicodeEncodeError]`
and treats it as a rejection only when the guest was encoding the final
HTML. This preserves the rejection that previously occurred inside the
native sanitizer. Strict uploads return 400 and backfills can save escaped
plaintext. The same exception during parsing still propagates, as do
malformed responses and traps.

## Resource limits and backfills

Each worker process runs one guest at a time. Concurrent callers wait for
the shared engine before starting the four-second deadline, which covers
both Markdown stages. The limits are 1 MiB of UTF-8 input, 8 MiB of output
per stage and 256 MiB of linear memory per instance. Uploads that exceed a
size limit or the deadline return 400. Unexpected renderer failures follow
Warehouse's normal error handling. The limits do not cap native RSS or
sanitizer time. Wasmtime and nh3 run with application privileges.

`warehouse.readme.renderer_version()` returns the installed `readme-renderer`
version. Switching to WASI leaves existing renders current. Every five minutes
`update_description_html` processes up to 500 descriptions with a different
version. On a renderer error it keeps the previous HTML and version for retry.

### One-time recovery after the RST suspension

The suspension kept the same renderer version (46.0) but wrapped escaped RST
in `<pre>` like explicit plaintext. After **all upload and background workers**
have switched to WASI, review the candidate count and sample rows using this
predicate. The wrapper identifies likely candidates. Release creation dates can miss
older releases re-rendered during the suspension.

```sql
UPDATE release_descriptions
SET rendered_by = ''
WHERE rendered_by = '46.0'
  AND (content_type IS NULL OR content_type = ''
       OR content_type ~* '^\s*text/x-rst\s*(;|$)')
  AND html ~ '^<pre>([^<]|<br>)*</pre>$';
```

Run this once, in ID ranges if needed. The empty version marks rows for the
existing job without changing the displayed HTML. Monitor
`warehouse.readme.backfill.failed` and the remaining empty versions. If the
installed renderer has already moved past 46.0, the normal job covers these
rows automatically.

## Updating dependencies

Update Docutils, readme-renderer and Pygments through Warehouse's usual
dependency workflow. The snapshot builder strips extras from a temporary
copy of `requirements/main.txt` so pip can use it as a constraints file.
It installs only portable wheels for those three packages and verifies
their hashes. The application installs the original requirements with
extras intact.

Warehouse's Python base image supplies the headers and bytecode compiler.
The matching [CPython WASI release](https://github.com/brettcannon/cpython-wasi-build/releases)
provides the standard library in `python-*.zip` and the static libraries and
target-specific `pyconfig.h` in `_build-python-*.zip`. On upgrades, verify both
archive digests, match the WASI SDK image to the release and check the link
flags against the supplied Makefile. Update the header, library and archive
paths when changing Python minor versions.

The Markdown tests compare the final HTML from Warehouse's WASI pipeline
with native readme-renderer output for representative GitHub Flavored
Markdown examples. If they diverge after an upgrade, review the Comrak
crate version and the options in `src/comrak/src/main.rs`.

### Wasmtime

Wasmtime checks the [full engine version](https://docs.wasmtime.dev/api/wasmtime/enum.ModuleVersionStrategy.html)
when loading a precompiled module. BuildKit downloads and verifies the CLI
for the target architecture. The build checks its version against the
unmodified Python wheel before running Wizer and precompiling the modules.

To upgrade, update the version and both Linux wheel hashes in
`src/bindings.txt`. Update the URLs and `ADD --checksum` digests in the
Dockerfile's `wasmtime-amd64` and `wasmtime-arm64` stages for the same
release. To list the CLI digests for a release, run

```sh
gh api repos/bytecodealliance/wasmtime/releases/tags/v51.0.0 \
    --jq '.assets[] | select(.name | test("-(aarch64|x86_64)-linux[.]tar[.]xz$")) | "\(.digest)  \(.name)"'
```

Rebuild both AOT modules on each target platform. Run
`make tests T=tests/unit/readme` to exercise policy, limits and built-in
lexer aliases.

## Before rollout

The pinned 51.0.0 wheel predates security fixes in
[51.0.1](https://github.com/bytecodealliance/wasmtime/releases/tag/v51.0.1)
and [51.0.2](https://github.com/bytecodealliance/wasmtime/releases/tag/v51.0.2).
Upgrade the wheel and CLI together to a patched release before deployment.

Review the embedding entry points and audit shared snapshot state, including
CPython's hash secret.
Validate amd64, worker concurrency, worst-case resource use, failure metrics
and backfill throughput before deploying.
