# Embedded README rendering prototype

## Updating dependencies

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

## Before rollout

The pinned 51.0.0 wheel predates security fixes in
[51.0.1](https://github.com/bytecodealliance/wasmtime/releases/tag/v51.0.1)
and [51.0.2](https://github.com/bytecodealliance/wasmtime/releases/tag/v51.0.2).
Upgrade the wheel and CLI together to a patched release before deployment.
