# The tools that assemble the enclave image file: `nitro-cli` and the files it puts into every
# enclave image file (kernel, kernel command line, init, the NSM driver, linuxkit).
#
# `build/build.sh` runs this image with the socket of the Docker daemon and calls
#
#   nitro-cli build-enclave --docker-uri {enclave image} --output-file enclave.eif
#   nitro-cli describe-eif --eif-path enclave.eif
#
# The base image is the image `assembly` of `build/inputs.json`, by digest, and the version of
# the two packages is `nitro_cli` of that file. An Amazon Linux 2023 image reads packages from
# the repository version it was released with, so the two packages, fixed by name, version and
# release, and everything they depend on are the same in every build. `build.sh` writes the
# SHA-256 of the kernel, the command line, init, the NSM driver and linuxkit into
# `statement.json`.
ARG ASSEMBLY_IMAGE
FROM ${ASSEMBLY_IMAGE}

ARG NITRO_CLI
RUN dnf install -y --setopt=install_weak_deps=False \
        "aws-nitro-enclaves-cli-${NITRO_CLI}" \
        "aws-nitro-enclaves-cli-devel-${NITRO_CLI}" \
    && dnf clean all \
    && nitro-cli --version
