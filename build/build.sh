#!/usr/bin/env bash
#
# The reproducible build of a node release, and the host image of that build.
#
#   build/build.sh --release NAME [--no-cache]
#   build/build.sh --host-image IMAGE [--no-cache]
#
#   --release     the name of the release: the tag of the build. It is compiled into the node
#                 program as a constant, so the measurement is decided by the commit and this
#                 name.
#   --host-image  builds the host image (build/host.Dockerfile) from the commit HEAD and the
#                 files of out/, and loads it into the Docker daemon under the name IMAGE. The
#                 host image is not measured.
#
# The script builds the commit HEAD of this work tree, not the files of the tree, and stops
# when the tree has uncommitted changes. With `--release` it writes three files:
#
#   out/enclave.eif          the enclave image file
#   out/credential-enclave   the node program of that enclave image file
#   out/statement.json       the release statement: the release, the commit, PCR0, PCR1 and
#                            PCR2 of the enclave image file, and the SHA-256 of every input
#                            the measurement was made of
#
# and prints the content of out/statement.json to the standard output. Everything else goes to
# the standard error.
#
# Two builds of one commit under one release name give the same PCR0, PCR1 and PCR2 on two
# machines, and so the same out/statement.json. They do not give the same enclave image file:
# its metadata section holds the build time and is not measured.
#
# Every input of the build is decided by the commit: its sources, `Cargo.lock` (with the
# checksum of every package), and the container images and the version of the `nitro-cli`
# package that `build/inputs.json` names. What the commit does not name by a digest or a
# checksum is not used. The steps are:
#
#   1. checks of the commit: every image of build/inputs.json is named by digest, every package
#      of Cargo.lock is from crates.io, no path of the commit is a cargo configuration
#      directory;
#   2. the packages of Cargo.lock, from crates.io, with `cargo vendor --locked`
#      (build/vendor.Dockerfile). This step has a network. It compiles nothing and runs no
#      build script of a package;
#   3. the image `toolchain` of build/inputs.json, from its registry, by digest, to a directory;
#   4. the compilation (build/enclave.Dockerfile), by a BuildKit daemon whose container has no
#      network interface. So the code of the commit reaches no network while it is built. The
#      build context is the files of the commit, the packages of step 2 and the image of step 3;
#   5. the enclave image file, assembled and measured by `nitro-cli` (build/eif.Dockerfile);
#   6. out/statement.json.
#
# Needs git, jq and Docker with buildx. The reference machine is Linux x86_64. On another
# machine Docker runs the same linux/amd64 programs under emulation: slower, and with the same
# output when the emulator runs every step. The tool that assembles the enclave image file has
# been observed to fail under the QEMU emulation of Docker Desktop.

set -euo pipefail

# The one architecture of an enclave.
PLATFORM="linux/amd64"
# The socket of the Docker daemon, as the daemon sees it. nitro-cli reads the enclave image
# through it.
DOCKER_SOCKET="${DOCKER_SOCKET:-/var/run/docker.sock}"

say() {
    printf 'build: %s\n' "$*" >&2
}

fail() {
    printf 'build: %s\n' "$*" >&2
    exit 1
}

usage() {
    sed -n '3,13p' "$0" | sed 's/^# \{0,1\}//'
}

# The SHA-256 of the standard input, in hex.
sha256_stdin() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum | cut -d ' ' -f 1
    else
        shasum -a 256 | cut -d ' ' -f 1
    fi
}

is_hex() {
    printf '%s' "$1" | grep -Eq "^[0-9a-f]{$2}\$"
}

# The modification time of a file, in seconds since 1970.
file_time() {
    stat -c %Y "$1" 2>/dev/null || stat -f %m "$1"
}

RELEASE=""
HOST_IMAGE=""
NO_CACHE=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --release)
            RELEASE="${2:-}"
            shift 2
            ;;
        --host-image)
            HOST_IMAGE="${2:-}"
            shift 2
            ;;
        --no-cache)
            NO_CACHE="--no-cache"
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
done
# Exactly one of the two builds.
case "${RELEASE:+release}${HOST_IMAGE:+image}" in
    release | image) ;;
    *)
        usage >&2
        exit 2
        ;;
esac
case "$RELEASE" in
    *[!A-Za-z0-9._-]*) fail "the release name $RELEASE holds a character outside A-Z a-z 0-9 . _ -" ;;
esac

command -v git >/dev/null 2>&1 || fail "git is not installed"
command -v jq >/dev/null 2>&1 || fail "jq is not installed"
command -v docker >/dev/null 2>&1 || fail "docker is not installed"
docker buildx version >/dev/null 2>&1 || fail "docker buildx is not available"

SOURCE=$(cd "$(dirname "$0")/.." && pwd)
OUT="$SOURCE/out"
mkdir -p "$OUT"

# The build takes the files of the commit. A work tree that differs from the commit would give
# the measurement of something the tree does not show, so the script stops.
git -C "$SOURCE" diff --quiet HEAD -- ||
    fail "the work tree has uncommitted changes: commit them first (the build takes the commit HEAD)"

GIT_COMMIT=$(git -C "$SOURCE" rev-parse --verify HEAD)
SHORT_COMMIT=$(printf '%s' "$GIT_COMMIT" | cut -c 1-12)
SOURCE_DATE_EPOCH=$(git -C "$SOURCE" log -1 --format=%ct HEAD)

# A file of the commit, to the standard output.
committed() {
    git -C "$SOURCE" cat-file blob "$GIT_COMMIT:$1"
}

# The work directory is under the output directory: a Docker daemon in a virtual machine sees
# the directories the user shares with it, and the directory of temporary files is not always
# one of them.
WORK="$OUT/.build"
CONTAINER=""
cleanup() {
    [ -z "$CONTAINER" ] || docker rm --force "$CONTAINER" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT
rm -rf "$WORK"
mkdir -p "$WORK"

# The inputs the commit names: three images, each by digest, and the version of nitro-cli.
committed build/inputs.json >"$WORK/inputs.json"
jq -e '
    type == "object"
    and (.images | type == "object" and (keys == ["assembly", "buildkit", "toolchain"]))
    and ([.images[]
          | type == "string"
            and test("^[a-z0-9][a-z0-9.-]*(:[0-9]+)?(/[a-z0-9][a-z0-9._-]*)+@sha256:[0-9a-f]{64}$")]
         | all)
    and (.nitro_cli | type == "string" and test("^[0-9][0-9a-z._-]{0,63}$"))' "$WORK/inputs.json" >/dev/null ||
    fail "build/inputs.json of the commit does not name the images toolchain, buildkit and assembly by digest and the version of nitro-cli"
TOOLCHAIN_IMAGE=$(jq -er .images.toolchain "$WORK/inputs.json")
BUILDKIT_IMAGE=$(jq -er .images.buildkit "$WORK/inputs.json")
ASSEMBLY_IMAGE=$(jq -er .images.assembly "$WORK/inputs.json")
NITRO_CLI=$(jq -er .nitro_cli "$WORK/inputs.json")

# ---- The host image.

if [ -n "$HOST_IMAGE" ]; then
    for file in enclave.eif credential-enclave statement.json; do
        [ -f "$OUT/$file" ] || fail "out/$file does not exist: run build/build.sh --release NAME first"
    done
    [ "$(jq -er .git_commit "$OUT/statement.json")" = "$GIT_COMMIT" ] ||
        fail "out/statement.json is not of the commit $GIT_COMMIT: run build/build.sh --release NAME first"
    # The build context `artifacts` holds the two files the image takes from out/, and nothing
    # else of that directory.
    mkdir -p "$WORK/artifacts"
    cp "$OUT/enclave.eif" "$OUT/credential-enclave" "$WORK/artifacts/"
    say "building the host image $HOST_IMAGE of the release $(jq -er .release "$OUT/statement.json")"
    git -C "$SOURCE" archive --format=tar "$GIT_COMMIT" | docker buildx build \
        --platform "$PLATFORM" \
        --provenance=false \
        --sbom=false \
        ${NO_CACHE:+--no-cache} \
        --build-arg "TOOLCHAIN_IMAGE=$TOOLCHAIN_IMAGE" \
        --build-arg "ASSEMBLY_IMAGE=$ASSEMBLY_IMAGE" \
        --build-arg "NITRO_CLI=$NITRO_CLI" \
        --build-context "artifacts=$WORK/artifacts" \
        --file build/host.Dockerfile \
        --output "type=docker,name=$HOST_IMAGE" \
        - >&2
    say "loaded the host image $HOST_IMAGE into the Docker daemon"
    printf '%s\n' "$HOST_IMAGE"
    exit 0
fi

# ---- 1. The checks of the commit.

say "release $RELEASE, commit $GIT_COMMIT, commit time $SOURCE_DATE_EPOCH"

BUILD_FILES="build/build.sh build/inputs.json build/vendor.Dockerfile build/enclave.Dockerfile build/eif.Dockerfile"
for file in rust-toolchain.toml Cargo.toml Cargo.lock $BUILD_FILES; do
    mode=$(git -C "$SOURCE" ls-tree "$GIT_COMMIT" -- "$file" | cut -d ' ' -f 1)
    case "$mode" in
        100644 | 100755) ;;
        *) fail "$file is not a regular file of the commit" ;;
    esac
done

# Every package of Cargo.lock comes from crates.io: step 2 downloads what Cargo.lock names.
committed Cargo.lock | awk '
    /^source = / && $0 != "source = \"registry+https://github.com/rust-lang/crates.io-index\"" { other = 1; print > "/dev/stderr" }
    END { exit other }' ||
    fail "Cargo.lock of the commit names a package from another place than crates.io"

# No cargo configuration in the commit: a configuration file can send the download of step 2
# to another place or name a program for cargo to run.
if git -C "$SOURCE" ls-tree -r --name-only "$GIT_COMMIT" | grep -Eq '(^|/)\.cargo(/|$)'; then
    fail "the commit holds a .cargo path: the build takes no cargo configuration from a commit"
fi

# The files of the commit: what the three Dockerfiles are read from and what step 2 and step 4
# take as their build context.
mkdir -p "$WORK/commit" "$WORK/vendor" "$WORK/toolchain" "$WORK/empty"
git -C "$SOURCE" archive --format=tar "$GIT_COMMIT" | tar -x -C "$WORK/commit"

NODE_IMAGE="credential-enclave-node:$SHORT_COMMIT"
TOOLS_IMAGE="credential-enclave-eif-tools:$(cat "$WORK/commit/build/eif.Dockerfile" "$WORK/inputs.json" | sha256_stdin | cut -c 1-12)"
BUILDKIT_ID=$(printf '%s' "${BUILDKIT_IMAGE##*@sha256:}" | cut -c 1-12)
FETCHER="credential-enclave-fetch-$BUILDKIT_ID"
SEALED="credential-enclave-sealed-$BUILDKIT_ID"

# ---- The two BuildKit daemons.

# One BuildKit daemon of the image of build/inputs.json, in a container of its own.
#   ensure_builder {name} [driver options]
ensure_builder() {
    local name="$1"
    shift
    if ! docker buildx inspect "$name" >/dev/null 2>&1; then
        say "creating the BuildKit builder $name"
        docker buildx create --name "$name" --driver docker-container \
            --driver-opt "image=$BUILDKIT_IMAGE" "$@" >/dev/null
    fi
    docker buildx inspect --bootstrap "$name" >/dev/null
}

ensure_builder "$FETCHER"
# The container of this daemon has no network interface but loopback. Nothing a Dockerfile
# says (a RUN step, an ADD of an address, an image of a FROM or of a COPY --from, another
# frontend) reaches anything outside the build context.
ensure_builder "$SEALED" --driver-opt network=none

# ---- 2. The packages of Cargo.lock.

say "vendoring the packages of Cargo.lock"
docker buildx build \
    --builder "$FETCHER" \
    --platform "$PLATFORM" \
    --provenance=false \
    --sbom=false \
    --build-arg "TOOLCHAIN_IMAGE=$TOOLCHAIN_IMAGE" \
    --file "$WORK/commit/build/vendor.Dockerfile" \
    --output "type=local,dest=$WORK/vendor" \
    "$WORK/commit" >&2
[ -f "$WORK/vendor/.vendored" ] || fail "the packages of Cargo.lock were not vendored"
rm -f "$WORK/vendor/.vendored"

# ---- 3. The image of the toolchain.

say "fetching the image toolchain ($TOOLCHAIN_IMAGE)"
printf 'FROM %s\n' "$TOOLCHAIN_IMAGE" | docker buildx build \
    --builder "$FETCHER" \
    --platform "$PLATFORM" \
    --provenance=false \
    --sbom=false \
    --file - \
    --output "type=oci,dest=$WORK/toolchain,tar=false" \
    "$WORK/empty" >&2
layout_digest=$(jq -er '.manifests[0].digest' "$WORK/toolchain/index.json")

# ---- 4. The compilation, without a network.

# The stage `image` is not taken from the layer cache: BuildKit finds the copy of that stage by
# the bytes of the file, so a commit whose node program has the bytes of an earlier build would
# get the layer of that build, with the time of that build (`rewrite-timestamp` lowers a time
# that is later than the commit time and leaves an earlier one). With `--no-cache` no stage is
# taken from the cache, and buildx takes one of the two options only.
CACHE_OPTIONS=(--no-cache-filter image)
[ -z "$NO_CACHE" ] || CACHE_OPTIONS=(--no-cache)

say "building the enclave image $NODE_IMAGE"
git -C "$SOURCE" archive --format=tar "$GIT_COMMIT" | docker buildx build \
    --builder "$SEALED" \
    --platform "$PLATFORM" \
    --provenance=false \
    --sbom=false \
    "${CACHE_OPTIONS[@]}" \
    --build-arg "CREDENTIAL_ENCLAVE_RELEASE=$RELEASE" \
    --build-arg "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" \
    --build-context "vendor=$WORK/vendor" \
    --build-context "toolchain=oci-layout://$WORK/toolchain@$layout_digest" \
    --file build/enclave.Dockerfile \
    --output "type=docker,name=$NODE_IMAGE,rewrite-timestamp=true" \
    - >&2

CONTAINER=$(docker create --platform "$PLATFORM" "$NODE_IMAGE")
docker cp "$CONTAINER:/credential-enclave" "$WORK/credential-enclave" >&2
docker rm "$CONTAINER" >/dev/null
CONTAINER=""
binary=$(sha256_stdin <"$WORK/credential-enclave")
say "node program: sha256 $binary"
# An image whose file has another time than the commit time would give a measurement that
# another machine does not reproduce: the build stops instead.
stamped=$(file_time "$WORK/credential-enclave")
[ "$stamped" = "$SOURCE_DATE_EPOCH" ] ||
    fail "the node program of the enclave image has the time $stamped, not the commit time $SOURCE_DATE_EPOCH"

# ---- 5. The enclave image file and its measurement.

say "building the assembly tools $TOOLS_IMAGE"
docker buildx build \
    --builder "$FETCHER" \
    --platform "$PLATFORM" \
    --provenance=false \
    --sbom=false \
    --build-arg "ASSEMBLY_IMAGE=$ASSEMBLY_IMAGE" \
    --build-arg "NITRO_CLI=$NITRO_CLI" \
    --file "$WORK/commit/build/eif.Dockerfile" \
    --output "type=docker,name=$TOOLS_IMAGE" \
    "$WORK/empty" >&2

say "assembling the enclave image file"
CONTAINER=$(docker create --platform "$PLATFORM" \
    --volume "$DOCKER_SOCKET:/var/run/docker.sock" \
    --env "NODE_IMAGE=$NODE_IMAGE" \
    "$TOOLS_IMAGE" sh -euc '
        mkdir /work
        cd /work
        nitro-cli build-enclave --docker-uri "$NODE_IMAGE" --output-file enclave.eif >&2
        nitro-cli describe-eif --eif-path enclave.eif >describe-eif.json
        jq -e ".IsSigned == false" describe-eif.json >/dev/null
        for index in 0 1 2; do
            jq -er ".Measurements.PCR$index" describe-eif.json >"pcr$index"
        done
        cd /usr/share/nitro_enclaves/blobs
        sha256sum bzImage cmdline init linuxkit nsm.ko >/work/blobs.sha256
    ')
docker start --attach "$CONTAINER" >&2
docker cp "$CONTAINER:/work" "$WORK/assembly" >&2
docker rm "$CONTAINER" >/dev/null
CONTAINER=""

pcr0=$(cat "$WORK/assembly/pcr0")
pcr1=$(cat "$WORK/assembly/pcr1")
pcr2=$(cat "$WORK/assembly/pcr2")
for value in "$pcr0" "$pcr1" "$pcr2"; do
    is_hex "$value" 96 || fail "nitro-cli gave a measurement that is not 96 hex digits"
done

# ---- 6. The outputs. `inputs` names what the measurement was made of.

cp "$WORK/assembly/enclave.eif" "$OUT/enclave.eif"
cp "$WORK/credential-enclave" "$OUT/credential-enclave"
{
    printf '{\n'
    printf '  "kind": "node",\n'
    printf '  "release": "%s",\n' "$RELEASE"
    printf '  "git_commit": "%s",\n' "$GIT_COMMIT"
    printf '  "pcr0": "%s",\n' "$pcr0"
    printf '  "pcr1": "%s",\n' "$pcr1"
    printf '  "pcr2": "%s",\n' "$pcr2"
    printf '  "inputs": {\n'
    for image in toolchain buildkit assembly; do
        printf '    "image/%s": "%s",\n' "$image" "$(jq -er ".images.\"$image\"" "$WORK/inputs.json" | sed 's/.*@sha256://')"
    done
    for file in rust-toolchain.toml Cargo.toml Cargo.lock $BUILD_FILES; do
        printf '    "file/%s": "%s",\n' "$file" "$(committed "$file" | sha256_stdin)"
    done
    for blob in bzImage cmdline init linuxkit nsm.ko; do
        hash=$(awk -v name="$blob" '$2 == name { print $1 }' "$WORK/assembly/blobs.sha256")
        is_hex "$hash" 64 || fail "the blob $blob has no SHA-256"
        printf '    "blob/%s": "%s",\n' "$blob" "$hash"
    done
    printf '    "binary/credential-enclave": "%s"\n' "$binary"
    printf '  }\n'
    printf '}\n'
} >"$OUT/statement.json"
jq -e . "$OUT/statement.json" >/dev/null || fail "statement.json is not JSON"

say "wrote $OUT/enclave.eif (sha256 $(sha256_stdin <"$OUT/enclave.eif"))"
say "wrote $OUT/credential-enclave"
say "wrote $OUT/statement.json"
cat "$OUT/statement.json"
