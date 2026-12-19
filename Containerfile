# One build, three runtime targets. Build with:
#   podman build -f Containerfile --target mimid -t localhost/mimid:dev .
#
# The base images are digest-pinned indexes so an amd64 and an arm64 build
# resolve the same base bits. Cargo.lock is copied before the build and
# --locked is used; together with the fixed Rust version this makes a
# checkout rebuildable without silently changing dependencies.

ARG RUST_IMAGE=docker.io/library/rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

FROM ${RUST_IMAGE} AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock LICENSE NOTICE ./
COPY crates ./crates

# The full Rust image has the C toolchain aws-lc-rs needs. The cache
# mounts keep Cargo's downloaded sources between builds, so after one
# networked build the same command works with --network=none. Nothing
# from either cache is copied into a runtime image.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo build --release --locked \
        --package mimid-server --package mimid-agent --package mimid-irc --bins && \
    install -d /out && \
    cp target/release/mimid target/release/mimid-agent target/release/mimid-irc /out/ && \
    strip --strip-unneeded /out/mimid /out/mimid-agent /out/mimid-irc

# WORKAROUND: Buildah 1.33.7 (used by Podman) caches a LABEL layer by
# its instruction text without the ARG values it expands, so changing
# IMAGE_REVISION alone reuses the previous release's label. A separate
# metadata stage keeps that change from recompiling the binaries; the
# copied build-info changes the LABEL's parent, forcing a new label.
# Remove this indirection once a LABEL-only rebuild with a new
# --build-arg produces the new label.
FROM builder AS metadata
ARG IMAGE_VERSION=dev
ARG IMAGE_REVISION=unknown
RUN printf 'version=%s\nrevision=%s\n' "$IMAGE_VERSION" "$IMAGE_REVISION" > /mimid-build-info

FROM ${RUNTIME_IMAGE} AS runtime-base

COPY --from=metadata /mimid-build-info /usr/share/doc/mimid/build-info
ARG IMAGE_VERSION=dev
ARG IMAGE_REVISION=unknown
LABEL org.opencontainers.image.source="https://github.com/MarkAtwood/mimid" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.revision="${IMAGE_REVISION}"

# The nonroot distroless image already has UID/GID 65532, CA
# certificates, /home/nonroot and no shell or package manager. State and
# configuration are mounted at run time; none is baked into the image.
USER 65532:65532
WORKDIR /home/nonroot
STOPSIGNAL SIGTERM

FROM runtime-base AS mimid
LABEL org.opencontainers.image.title="mimid" \
      org.opencontainers.image.description="MIMI provider server and admin client"
COPY --from=builder --chown=0:0 --chmod=0755 /out/mimid /usr/local/bin/mimid
COPY --from=builder --chown=0:0 /src/LICENSE /src/NOTICE /usr/share/doc/mimid/
ENTRYPOINT ["/usr/local/bin/mimid"]

FROM runtime-base AS mimid-agent
LABEL org.opencontainers.image.title="mimid-agent" \
      org.opencontainers.image.description="MIMI user agent with JMAP Chat and IRC front ends"
COPY --from=builder --chown=0:0 --chmod=0755 /out/mimid-agent /usr/local/bin/mimid-agent
COPY --from=builder --chown=0:0 /src/LICENSE /src/NOTICE /usr/share/doc/mimid/
ENTRYPOINT ["/usr/local/bin/mimid-agent"]

FROM runtime-base AS mimid-irc
LABEL org.opencontainers.image.title="mimid-irc" \
      org.opencontainers.image.description="IRC front end for a mimid agent"
COPY --from=builder --chown=0:0 --chmod=0755 /out/mimid-irc /usr/local/bin/mimid-irc
COPY --from=builder --chown=0:0 /src/LICENSE /src/NOTICE /usr/share/doc/mimid/
ENTRYPOINT ["/usr/local/bin/mimid-irc"]
