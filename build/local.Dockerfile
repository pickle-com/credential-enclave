# check=skip=SecretsUsedInArgOrEnv
#
# The check above is skipped for the build argument CREDENTIAL_ENCLAVE_RELEASE: it is the
# release name, and its name alone makes the build check take it for a secret.
#
# The image of the env `local`: the host program and the node program of the work tree, for the
# architecture of the build. The host program is the entrypoint. With `CREDENTIAL_ENCLAVE_ENV`
# `local` it starts the node program as a child process (a development node), relays TCP 8080
# to it and answers the probes of the pod on TCP 9091. There is no enclave and no attestation
# in this image: a development node proves nothing, and nothing is verified in the env `local`.
#
#   docker build -f build/local.Dockerfile -t credential-enclave-local:dev .
#   docker build -f build/local.Dockerfile --platform linux/amd64 -t credential-enclave-local:dev .
#
# The build takes the files of the work tree, not a commit, so what is built here is no node
# release. The builder is the toolchain image of the enclave build, fixed by digest. It holds
# the C compiler and the C library headers the C parts of the `ring` crate and of the
# `aws-lc-sys` crate need. The build runs natively on linux/amd64 and linux/arm64: the Rust
# host target of this Alpine image is {arch}-unknown-linux-musl, which links both programs
# statically. With `--platform` it builds for the other architecture under the emulation of
# the Docker daemon.
FROM docker.io/library/rust@sha256:7cc1c22d77d9432f7fe012a70e6d3e555af54c2a6832700ed7d553f1769ae89f AS build

# The release name is compiled into the node program: it is `release` of its `health` call.
ARG CREDENTIAL_ENCLAVE_RELEASE=dev

ENV CARGO_INCREMENTAL=0 \
    TZ=UTC \
    LC_ALL=C \
    CREDENTIAL_ENCLAVE_RELEASE=${CREDENTIAL_ENCLAVE_RELEASE}

WORKDIR /build
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY protocol protocol
COPY enclave enclave
COPY host host
COPY verify verify

# The build caches are kept per architecture: both architectures build into target/release.
ARG TARGETARCH
RUN --mount=type=cache,id=credential-enclave-registry,sharing=locked,target=/usr/local/cargo/registry \
    --mount=type=cache,id=credential-enclave-target-${TARGETARCH},sharing=locked,target=/build/target \
    cargo build --release --locked -p credential-enclave -p credential-enclave-host \
    && mkdir -p /image/usr/local/bin /image/opt/credential-enclave /image/tmp \
    && cp target/release/credential-enclave-host /image/usr/local/bin/credential-enclave-host \
    && cp target/release/credential-enclave /image/opt/credential-enclave/credential-enclave

FROM scratch
# Names the repository of this image for the registry.
LABEL org.opencontainers.image.source="https://github.com/pickle-com/credential-enclave"
COPY --from=build /image /
# 8080: the relay to the node, which itself listens on TCP 127.0.0.1:8081 and is not reached
# from outside the container. 9091: the probes of the pod and the metrics.
EXPOSE 8080 9091
ENTRYPOINT ["/usr/local/bin/credential-enclave-host"]
