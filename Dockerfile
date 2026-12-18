# syntax=docker/dockerfile:1

# First things first, we build an image which is where we're going to compile
# our static assets with. We use this stage in development.
FROM node:26.13.1-trixie AS static-deps

# Set our working directory to our src directory
WORKDIR /opt/warehouse/src/

# However, we do want to trigger a reinstall of our node.js dependencies anytime
# our package.json changes, so we'll ensure that we're copying that into our
# static container prior to actually installing the npm dependencies.
COPY package.json package-lock.json babel.config.js /opt/warehouse/src/

# Installing npm dependencies is done as a distinct step and *prior* to copying
# over our static files so that, you guessed it, we don't invalidate the cache
# of installed dependencies just because files have been modified.
RUN --mount=type=cache,target=/root/.npm,sharing=locked \
    npm ci




# This is our actual build stage, where we'll compile our static assets.
FROM static-deps AS static

# Actually copy over our static files, we only copy over the static files to
# save a small amount of space in our image and because we don't need them. We
# copy `webpack.config.js` last even though it's least likely to change, because
# it's very small so copying it needlessly isn't a big deal but it will save a
# small amount of copying when only `webpack.config.js` is modified.
COPY warehouse/static/ /opt/warehouse/src/warehouse/static/
COPY warehouse/admin/static/ /opt/warehouse/src/warehouse/admin/static/
COPY warehouse/locale/ /opt/warehouse/src/warehouse/locale/
COPY webpack.config.js /opt/warehouse/src/
COPY webpack.plugin.localize.js /opt/warehouse/src/

RUN NODE_ENV=production npm run build




# Create a base image that contains some helpers and settings for our python
# stages to inherit from.
FROM python:3.15.2-slim-trixie AS base

# Copy our helpers over into the base image
COPY bin/docker/* /usr/local/bin/

# By default, Docker has special steps to avoid keeping APT caches in the layers, which
# is good, but in our case, we're going to mount a special cache volume (kept between
# builds), so we WANT the cache to persist.
RUN set -eux; \
    rm -f /etc/apt/apt.conf.d/docker-clean \
    && echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache

# Pre-compile the stdlib bytecode to save time collectively on container boot!
RUN python -m compileall /usr/local/lib -j 0

# Set our working directory to our src directory
WORKDIR /opt/warehouse/src/

# Setup our $PATH so that it contains what will be our normal bin directory.
ENV PATH="/opt/warehouse/bin:${PATH}"




# We'll build a light-weight layer along the way with just docs stuff
FROM base AS docs

# Install System level build requirements, this is done before everything else
# because these are rarely ever going to change.
# Usages:
#  - build-essential: make
#  - git: zensical rss plugin uses this for created/updated
RUN --mount=type=cache,id=apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=apt-lib,target=/var/lib/apt,sharing=locked \
        apt-install \
            build-essential \
            git

# We create an /opt directory with a virtual environment in it to store our
# application in, we'll use --upgrade-deps to make sure we have the latest
# version of pip.
RUN --mount=type=cache,id=pkg,target=/root/.cache \
        create-venv /opt/warehouse

# Install the Python level Warehouse requirements, this is done after copying
# the requirements but prior to copying Warehouse itself into the container so
# that code changes don't require triggering an entire install of all of
# Warehouse's dependencies.
RUN --mount=type=cache,id=pkg,target=/root/.cache \
    --mount=type=bind,src=requirements/,dst=/opt/warehouse/src/requirements/ \
    pip-install \
        -r requirements/docs-dev.txt \
        -r requirements/docs-user.txt \
        -r requirements/docs-blog.txt

# We'll make the docs container run as a non-root user, ensure that the built
# documentation belongs to the same user on the host machine.
ARG USER_ID
ARG GROUP_ID
RUN groupadd -o -g $GROUP_ID -r docs
RUN useradd -o -m -u $USER_ID -g $GROUP_ID docs
RUN chown docs /opt/warehouse/src
USER docs




# Compile the Markdown parser for WASI, without the Python extension or CLI.
FROM rust:1.98.1-slim-trixie AS comrak-wasi
WORKDIR /build
RUN rustup target add wasm32-wasip1
COPY readme-wasm/src/comrak/Cargo.toml readme-wasm/src/comrak/Cargo.lock ./
COPY readme-wasm/src/comrak/src/ src/
RUN cargo fetch --locked --target wasm32-wasip1
RUN --network=none cargo build --frozen --release --target wasm32-wasip1 && \
    cp target/wasm32-wasip1/release/warehouse-comrak.wasm /comrak.wasm
RUN --network=none <<'EOF'
set -eu
for crate in "$CARGO_HOME"/registry/src/*/*; do
    dest="/notices/$(basename "$crate")"
    mkdir -p "$dest"
    for file in "$crate"/LICENSE* "$crate"/COPYING* "$crate"/NOTICE*; do
        if [ -f "$file" ]; then
            cp "$file" "$dest/"
        fi
    done
done
EOF

# Use the base image's CPython headers with the WASI build's configuration.
FROM base AS python-wasi-libs
WORKDIR /build
ADD --checksum=sha256:ad47177fb168b2acd527464c2cff7fd2b215a539fabbf4aca0f158f6e2dde629 \
    https://github.com/brettcannon/cpython-wasi-build/releases/download/v${PYTHON_VERSION}/_build-python-${PYTHON_VERSION}-wasi_sdk-33.zip /build/python-build.zip
RUN --network=none python -m zipfile -e python-build.zip cpython && \
    cp -r /usr/local/include/python3.15 cpython/include && \
    cp cpython/pyconfig.h cpython/include/

# Link the two entry points against prebuilt WASI CPython. Match the stack,
# memory and emulation libraries in the archive's Makefile.
FROM ghcr.io/webassembly/wasi-sdk:wasi-sdk-33@sha256:f4d3519a6d4b36e8fd541019e13cb8d232980d9586e2b185f872ab97ea15bcfd AS python-wasi
WORKDIR /build
COPY --from=python-wasi-libs /build/cpython/ ./
COPY readme-wasm/src/embed.c readme-wasm/src/initialize.py readme-wasm/src/entry.py ./
RUN --network=none "$CC" -std=c23 -O2 -mexec-model=reactor -Iinclude \
    -Wl,--stack-first,-z,stack-size=16777216,--initial-memory=41943040 \
    embed.c libpython3.15.a Modules/_hacl/*.a Modules/expat/libexpat.a \
    -ldl -lwasi-emulated-signal -lwasi-emulated-getpid \
    -lwasi-emulated-process-clocks -lpthread -lm -o renderer.wasm

# BuildKit only downloads the Wasmtime CLI for the target architecture.
FROM scratch AS wasmtime-amd64
ADD --unpack=true --checksum=sha256:a18020674fac4107f329bc9ed720ea9c88e4b30a61e8a527787bcce051123d32 \
    https://github.com/bytecodealliance/wasmtime/releases/download/v51.0.0/wasmtime-v51.0.0-x86_64-linux.tar.xz /

FROM scratch AS wasmtime-arm64
ADD --unpack=true --checksum=sha256:a263f34aefad1b24ba4d9ca635ddfea415f4acfe3f3f1bb6d4525c34fc6a7397 \
    https://github.com/bytecodealliance/wasmtime/releases/download/v51.0.0/wasmtime-v51.0.0-aarch64-linux.tar.xz /

FROM wasmtime-${TARGETARCH} AS wasmtime-cli

# Use Wizer to snapshot CPython after loading readme_renderer, Docutils
# and Pygments with trusted inputs. Precompile the snapshot and the separate
# Comrak WASI module for the target architecture.
FROM base AS readme-build
WORKDIR /build
COPY readme-wasm/src/bindings.txt ./
RUN --mount=type=cache,id=readme-pip,target=/root/.cache \
    python -m pip install --target out/python --no-compile --require-hashes \
        --only-binary=:all: --no-deps -r bindings.txt
COPY --from=wasmtime-cli /wasmtime-*/wasmtime ./wasmtime
COPY --from=wasmtime-cli /wasmtime-*/LICENSE out/licenses/wasmtime
# Precompiled modules require an exact version match, including the patch.
RUN --network=none <<'EOF'
set -eu
version="$(./wasmtime --version | cut -d ' ' -f 2)"
python -m pip freeze --path out/python | grep -Fx "wasmtime==$version"
echo "v$version" > out/wasmtime-version
EOF
ADD --checksum=sha256:b8a63559c56760bbdc310dedb74fd69d10bcbafae26b705bea0ad353ad256888 \
    https://github.com/brettcannon/cpython-wasi-build/releases/download/v${PYTHON_VERSION}/python-${PYTHON_VERSION}-wasi_sdk-33.zip /build/python.zip
# pip rejects extras in constraints. Strip them only from the guest's copy
# of the pinned requirements, preserving Warehouse's versions and hashes.
RUN --mount=type=cache,id=readme-pip,target=/root/.cache \
    --mount=type=bind,source=requirements/main.txt,target=/build/main.txt \
    sed -E 's/^([[:alnum:]_.-]+)\[[^]]+\]==/\1==/' main.txt > constraints.txt && \
    python -m pip install --target py/lib/python3.15/site-packages \
        --no-compile --require-hashes --only-binary=:all: --no-deps \
        --platform any --abi none -c constraints.txt \
        docutils readme-renderer pygments && \
    python -m pip freeze --path py/lib/python3.15/site-packages > out/guest.txt
COPY readme-wasm/src/prepare.py ./
RUN --network=none python -I prepare.py
COPY --from=python-wasi /build/renderer.wasm .
RUN --network=none env -i ./wasmtime wizer -C cache=n \
        -S cli=y,tcp=n,udp=n,allow-ip-name-lookup=n,inherit-network=n,inherit-env=n \
        --dir py/lib::/lib --env PYTHONHOME=/ --env PYTHONUTF8=1 \
        --env PYTHONDONTWRITEBYTECODE=1 --env PYTHONNOUSERSITE=1 \
        -o initialized.wasm renderer.wasm </dev/null && \
    test -s initialized.wasm
COPY --from=comrak-wasi /comrak.wasm .
RUN --network=none <<'EOF'
set -eu
target="$(uname -m)-unknown-linux-gnu"
for module in initialized comrak; do
    ./wasmtime compile --target "$target" \
        -C cache=n,collector=drc -W epoch-interruption=y,max-wasm-stack=2097152 \
        -o "out/$module.cwasm" "$module.wasm"
done
chmod 0444 out/*.cwasm
EOF
COPY --from=comrak-wasi /notices/ /build/out/licenses/comrak/


# Now we're going to build our actual application image
FROM base

# Setup some basic environment variables that are ~never going to change.
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/opt/warehouse/src/:/opt/warehouse/readme/python

# We create an /opt directory with a virtual environment in it to store our
# application in
RUN --mount=type=cache,id=pkg,target=/root/.cache \
        create-venv /opt/warehouse

# Define whether we're building a production or a development image. This will
# generally be used to control whether or not we install our development and
# test dependencies.
ARG DEVEL=no

# Install System level Warehouse requirements, this is done before everything
# else because these are rarely ever going to change.
# Usages:
#  - build-essential: make
#  - postgresql-client: make initdb and friends
#  - oathtool: make totp
RUN --mount=type=cache,id=apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=apt-lib,target=/var/lib/apt,sharing=locked \
    set -x \
    && if [ "$DEVEL" = "yes" ]; then \
        apt-install \
           build-essential \
           postgresql-client \
           oathtool \
           fd-find \
        # Debian renames the `fd` binary to `fdfind`, so we'll rename it back to `fd`.
        && ln -s $(which fdfind) /usr/local/bin/fd; \
    fi

# Define whether we're building a CI image. This will include all the docs stuff
# as well for the matrix!
ARG CI=no

# Install the Python level Warehouse requirements, this is done after copying
# the requirements but prior to copying Warehouse itself into the container so
# that code changes don't require triggering an entire install of all of
# Warehouse's dependencies.
RUN --mount=type=cache,id=pkg,target=/root/.cache \
    --mount=type=bind,src=requirements/,dst=/opt/warehouse/src/requirements/ \
    pip-install \
        -r requirements/deploy.txt \
        -r requirements/main.txt \
        $(if [ "$DEVEL" = "yes" ]; then echo '-r requirements/dev.txt -r requirements/tests.txt -r requirements/lint.txt'; fi) \
        $(if [ "$CI" = "yes" ]; then echo '-r requirements/docs-dev.txt -r requirements/docs-user.txt -r requirements/docs-blog.txt'; fi )

# To enable Ipython in the development environment set to yes (for using ipython
# as the warehouse shell interpreter,
# i.e. 'docker compose run --rm web python -m warehouse shell --type=ipython')
ARG IPYTHON=no

# Install the IPython dependencies, which has to be done as it's own step because
# we don't have pinned hashes for IPython.
RUN --mount=type=cache,id=pkg,target=/root/.cache \
    --mount=type=bind,src=requirements/,dst=/opt/warehouse/src/requirements/ \
    if [ "$DEVEL" = "yes" ] && [ "$IPYTHON" = "yes" ]; then \
      pip-install -r requirements/ipython.txt; \
    fi

# Pre-compile our dependencies bytecode to save time collectively on container boot!
RUN python -m compileall /opt/warehouse/lib/ -j 0

# Install the in-repo pyramid_components package (a src/ layout sibling of warehouse).
# Copied and installed on its own, ahead of the warehouse source copy below, so that
# editing warehouse doesn't re-run a setuptools build on every image build.
# Editable + --no-deps so its deps come from warehouse's pinned requirements and dev
# bind-mounts still live-reload; --no-build-isolation uses the venv's setuptools.
COPY pyramid_components/ /opt/warehouse/src/pyramid_components/
RUN --mount=type=cache,id=pkg,target=/root/.cache \
        pip --disable-pip-version-check install \
            --no-deps --no-build-isolation -e ./pyramid_components

COPY --from=readme-build --chown=0:0 /build/out/ /opt/warehouse/readme/

# Copy our compiled static files. These should overlay cleanly on top of the
# virtual environment and even when that gets invalidated, copything these is
# super fast.
COPY --from=static /opt/warehouse/src/warehouse/static/dist/ /opt/warehouse/src/warehouse/static/dist/
COPY --from=static /opt/warehouse/src/warehouse/admin/static/dist/ /opt/warehouse/src/warehouse/admin/static/dist/

# Copy warehouse into the container, this is done last so that changes to
# Warehouse itself require the least amount of layers being invalidated from
# the cache. This is most important in development, but it also useful for
# deploying new code changes.
#
# NOTE: We copy bin/release on it's own so that we can still exclude the rest
#       of the bin/ directory when we copy over everything else.
COPY bin/release /opt/warehouse/src/bin/release
COPY --exclude=readme-wasm \
     --exclude=requirements \
     --exclude=bin \
     --exclude=docs \
     --exclude=babel.config.js \
     --exclude=eslint.config.mjs \
     --exclude=package-lock.json \
     --exclude=package.json \
     --exclude=webpack.config.js \
     --exclude=webpack.plugin.localize.js \
     --exclude=pyramid_components \
        . /opt/warehouse/src/


# Pre-compile our module's bytecode to save time collectively on container boot!
# NOTE: We only do this when we're not building a dev build, because a dev build
#       will likely have a checkout mounted over warehouse anyways, so these
#       *.pyc files won't be used in that case.
RUN if [ "$DEVEL" != "yes" ]; then \
        python -m compileall warehouse/ pyramid_components/src/ -j 0; \
    fi

# Pre-cache TLD list
# NOTE: We only do this when we're not building a dev build, because a dev build
#       doesn't need to keep an updated tldextract database an can fall back to
#       snapshot included in tldextract.
RUN if [ "$DEVEL" != "yes" ]; then tldextract --update; fi
