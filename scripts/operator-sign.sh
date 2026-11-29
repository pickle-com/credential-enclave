#!/bin/bash
# One operator signature for one release in one env, made on this Mac.
#
#   scripts/operator-sign.sh <tag> <env>
#
# <tag> is the tag of a node release (v...), of a program release (secure-program-v{N}) or of a definition release
# (definitions-v{N}); <env> is prod, dev or alpha. The script downloads the files of the release from its GitHub
# release, verifies proof.json with the credential-enclave-verify of the commit of the tag, asks the Secure Enclave key
# of this Mac for one signature (a fingerprint), verifies that signature with the same command and writes it to the
# standard output.
#
# Nothing is signed for a release whose proof does not verify, and what is signed is the release statement the
# verification returned. The script holds no secret and writes nothing outside a temporary directory.
set -euo pipefail

REPOSITORY=pickle-com/credential-enclave
USAGE="usage: operator-sign.sh <tag> <env>"
TAG=${1:?$USAGE}
ENV_NAME=${2:?$USAGE}
ROOT=$(cd "$(dirname "$0")/.." && pwd)

case "$ENV_NAME" in prod | dev | alpha) ;; *) echo "operator-sign: the env is prod, dev or alpha" >&2; exit 2 ;; esac
if [[ "$TAG" =~ ^secure-program-v[0-9]+$ ]]; then
  KIND=program; FILE=secure-program.js
elif [[ "$TAG" =~ ^definitions-v[0-9]+$ ]]; then
  KIND=definitions; FILE=definitions.json
elif [[ "$TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]]; then
  KIND=node; FILE=
else
  echo "operator-sign: $TAG is not the tag of a node release, a program release or a definition release" >&2; exit 2
fi

# The checkout is the commit of the tag, so the verification below is the one of the tool and of the trust of that
# commit.
if [ "$(git -C "$ROOT" rev-parse HEAD)" != "$(git -C "$ROOT" rev-parse "refs/tags/$TAG^{commit}")" ]; then
  echo "operator-sign: the checkout is not at $TAG (git fetch --tags, then git checkout $TAG)" >&2; exit 2
fi

# cargo takes the toolchain of rust-toolchain.toml from the directory it runs in.
(cd "$ROOT" && cargo build --quiet --release --locked -p credential-enclave-verify)
swift build --quiet -c release --package-path "$ROOT/operator-sign"
VERIFY=$ROOT/target/release/credential-enclave-verify
SIGN=$ROOT/operator-sign/.build/release/credential-enclave-operator-sign

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
gh release download "$TAG" --repo "$REPOSITORY" --dir "$WORK" \
  --pattern statement.json --pattern proof.json ${FILE:+--pattern "$FILE"}

# The verification of the proof of the release. With the file of a program release or of a definition release, the
# SHA-256 of that file is compared with the one of the release statement.
verified() {
  "$VERIFY" proof "$WORK/proof.json" --kind "$KIND" ${FILE:+--file "$WORK/$FILE"} "$@"
}

# The proof first: the command writes the release statement it verified, and that statement is what is signed.
verified > "$WORK/verified-statement.json"
# The statement.json of the release states the same release as its proof.
"$VERIFY" statement "$WORK/statement.json" "$WORK/proof.json" > /dev/null

# The tool shows what it signs and waits for the fingerprint.
"$SIGN" sign --statement "$WORK/verified-statement.json" --env "$ENV_NAME" > "$WORK/operator-signature.json"

verified --operator-signature "$WORK/operator-signature.json" --env "$ENV_NAME" > /dev/null
echo "operator-sign: the operator signature of $TAG for $ENV_NAME:" >&2
cat "$WORK/operator-signature.json"
