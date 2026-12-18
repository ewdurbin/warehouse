# Embedded README rendering prototype

Run `make build-readme` to build just the renderer.

## Building the Python snapshot

The WASI SDK links `src/embed.c` against prebuilt CPython. C23's `#embed` includes
the two Python scripts in the module. Wizer calls `wizer-initialize` during
the image build to start Python and run `src/initialize.py` with the library
directory mounted. Warehouse calls `_start` on a fresh copy of that snapshot
to run `src/entry.py`, which reads one description from stdin.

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

Rebuild both AOT modules on each target platform.

## Before rollout

The pinned 51.0.0 wheel predates security fixes in
[51.0.1](https://github.com/bytecodealliance/wasmtime/releases/tag/v51.0.1)
and [51.0.2](https://github.com/bytecodealliance/wasmtime/releases/tag/v51.0.2).
Upgrade the wheel and CLI together to a patched release before deployment.
