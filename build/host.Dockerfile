# The host image: what the pod of a node runs.
#
#   /usr/local/bin/credential-enclave-host          the host program (the entrypoint, no arguments)
#   /usr/bin/nitro-cli                              starts and ends the enclave
#   /opt/credential-enclave/enclave.eif             the enclave image file of the node release
#   /opt/credential-enclave/credential-enclave      the node program of that enclave image file: in
#                                                   the env `local` it runs as the development node
#
# `build/build.sh --host-image {image}` builds this file. The build context is the files of the
# commit and `artifacts`: the enclave image file and the node program that
# `build/build.sh --release {name}` wrote to `out/`. The two images and the version of the
# nitro-cli package are those `build/inputs.json` of the commit names, and the script passes
# them as build arguments.
#
# This image is not measured: the identity of a node release is PCR0, PCR1 and PCR2 of the
# enclave image file inside it. The host program is built with the toolchain image of the
# enclave build and linked statically, so it does not depend on the libraries of the base image.
ARG TOOLCHAIN_IMAGE
ARG ASSEMBLY_IMAGE

FROM ${TOOLCHAIN_IMAGE} AS build

ENV CARGO_INCREMENTAL=0 \
    TZ=UTC \
    LC_ALL=C

WORKDIR /build
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY protocol protocol
COPY enclave enclave
COPY host host
COPY verify verify

RUN cargo build --release --locked --target x86_64-unknown-linux-musl -p credential-enclave-host

FROM ${ASSEMBLY_IMAGE}

ARG NITRO_CLI
RUN dnf install -y --setopt=install_weak_deps=False \
        "aws-nitro-enclaves-cli-${NITRO_CLI}" \
    && dnf clean all \
    && nitro-cli --version \
    && mkdir -p /run/nitro_enclaves /var/log/nitro_enclaves /opt/credential-enclave

COPY --from=build /build/target/x86_64-unknown-linux-musl/release/credential-enclave-host /usr/local/bin/credential-enclave-host
# The modes are set here: a file that was carried between two jobs of a workflow has lost its
# mode.
COPY --from=artifacts --chmod=0644 enclave.eif /opt/credential-enclave/enclave.eif
COPY --from=artifacts --chmod=0755 credential-enclave /opt/credential-enclave/credential-enclave

# Names the repository of this image for the registry.
LABEL org.opencontainers.image.source="https://github.com/pickle-com/credential-enclave"

# nitro-cli needs root for the enclave device.
USER 0
# 8080: the relay to the node. 9091: the probes of the pod and the metrics.
EXPOSE 8080 9091
ENTRYPOINT ["/usr/local/bin/credential-enclave-host"]
