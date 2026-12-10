# Copyright (c) 2026 Intel Corporation
# SPDX-License-Identifier: Apache-2.0

# Builds a static pck-cert-tool release tarball:
#   docker build --target release --output type=local,dest=dist -f build/pck-cert-tool/Dockerfile .

FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder

ARG TARGET=x86_64-unknown-linux-musl

RUN rustup target add ${TARGET}

RUN apt-get update && apt-get install -y --no-install-recommends \
    musl-tools \
    && rm -rf /var/lib/apt/lists/*

# Installed early so this layer is cached independent of source code changes.
RUN cargo install cargo-about --locked --features cli

WORKDIR /build

COPY Cargo.toml Cargo.lock about.toml about.hbs LICENSE ./

# Copy member Cargo.tomls and sources for workspace resolution
COPY bin/operator/Cargo.toml bin/operator/Cargo.toml
COPY bin/operator/src bin/operator/src
COPY bin/pck-cert-tool/Cargo.toml bin/pck-cert-tool/Cargo.toml
COPY bin/pck-cert-tool/src bin/pck-cert-tool/src

RUN cargo build --release --locked --target ${TARGET} -p pck-cert-tool

# The tarball name is derived from the binary's own --version, so it always matches the build.
RUN version=$(target/${TARGET}/release/pck-cert-tool --version | cut -d' ' -f2) \
    && name="pck-cert-tool-${version}-${TARGET%%-*}-linux" \
    && mkdir -p "/stage/${name}" /out \
    && cp target/${TARGET}/release/pck-cert-tool LICENSE "/stage/${name}/" \
    && cp /usr/share/doc/musl/copyright "/stage/${name}/MUSL-COPYRIGHT" \
    && cargo about generate about.hbs \
         --target ${TARGET} \
         -o "/stage/${name}/THIRD-PARTY-LICENSES.html" \
         --manifest-path bin/pck-cert-tool/Cargo.toml \
    && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 \
         --use-compress-program='gzip -n' -C /stage -cf "/out/${name}.tar.gz" "${name}"

FROM scratch AS release
COPY --from=builder /out/ /
# Export-only stage, never run; a non-root USER satisfies the Dockerfile scanners.
USER 65534:65534
