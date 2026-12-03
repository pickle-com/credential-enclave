# The build of a release

A device hands a user key only to a node whose measurement is the measurement of a release of
this repository. That check is worth what the tie between a tag and a measurement is worth: a
person who reads the source of a tag has to be able to build it and get the measurement the
nodes run with. This document describes the build of a node release, how to repeat it, and the
workflows that make the three kinds of release.

## Releases

A release is a tag of this repository and what the commit of that tag gives.

| Release | Tag | What it is | Its release statement states |
| --- | --- | --- | --- |
| node release | `v{digits}.{digits}.{digits}`, or that followed by `-rc.{digits}` | the enclave image file of the node program | `pcr0`, `pcr1`, `pcr2`: the measurement of the enclave image file |
| program release | `secure-program-v{version}` | the source of the secure program, `secure-program/secure-program.js` | `version` and `sha256` of that file |
| definition release | `definitions-v{digits}` | the provider definitions, `definitions/definitions.json` | `sha256` of that file |

Every release has two files beside what it is:

- `statement.json`, the **release statement**: a JSON object with `kind` (`node`, `program` or
  `definitions`), `release` (the tag), `git_commit` (the commit of the tag) and the values of
  the table. The statement of a node release also holds `inputs`, which no verification reads.
- `proof.json`, the **proof**: the Sigstore bundle of the attestation GitHub made of the
  statement in the workflow run of the tag. It holds the certificate Sigstore's certificate
  authority issued to that run, the statement with the signature of the key of that
  certificate, and the entry of the transparency log that records both.

A release is accepted by a device and by a node only with two things: its proof, and an
**operator signature** for the environment. The workflows make the proof. They make no operator
signature: the operator signing keys are not at GitHub. A person makes one for each release and
environment with `scripts/operator-sign.sh`. The script signs only the release statement that
`credential-enclave-verify` returned for the proof, and only when that statement names the
commit that is checked out on the machine of the signer: what is approved is a commit a person
read there. [protocol.md](protocol.md) defines the statement, the verification of a proof and
the operator signature.

## The build of a node release

```sh
build/build.sh --release NAME
```

`NAME` is the tag of the build. It is compiled into the node program as a constant (it is
`release` in the answer of the node's `health` call), so the measurement is decided by the
commit and this name. The script builds the commit `HEAD` of the work tree, not the files of the
tree, and stops when the tree has uncommitted changes. It writes:

| File | What it is |
| --- | --- |
| `out/enclave.eif` | the enclave image file |
| `out/credential-enclave` | the node program of that enclave image file |
| `out/statement.json` | the release statement |

Two builds of one commit under one name give the same PCR0, PCR1 and PCR2 on two machines, and
so the same `out/statement.json`, byte for byte. They do not give the same enclave image file:
its metadata section holds the build time and is not measured.

### The inputs

Every input of the build is named by the commit. What the commit does not name by a digest or
a checksum is not used.

| Input | Where the commit names it |
| --- | --- |
| The sources | the files of the commit |
| The packages | `Cargo.lock`, with the checksum of every package. Every package comes from crates.io: the script refuses a commit whose `Cargo.lock` names another source |
| The Rust toolchain, the C compiler and the C library headers | the image `toolchain` of `build/inputs.json`, by digest |
| BuildKit | the image `buildkit` of `build/inputs.json`, by digest |
| The base of the tools that assemble the enclave image file | the image `assembly` of `build/inputs.json`, by digest |
| `nitro-cli`, and the kernel, the init program and the NSM driver it puts into an enclave image file | `nitro_cli` of `build/inputs.json`: the version of the package in the repository of the image `assembly` |
| How the node program is compiled | `build/enclave.Dockerfile` and the release profile of `Cargo.toml` (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "unwind"`, `strip = true`) |

The C compiler compiles the parts in C and in assembly of two packages: `ring`, which the
protocol crate verifies signatures with, and `aws-lc-sys`, the cryptographic library under the
TLS of the node program. Both are compiled from the sources their packages carry, so
`Cargo.lock` names them by checksum as it names every package. The build of `aws-lc-sys` takes
the C compiler and the headers of the C library, and no CMake, Go, Perl, NASM or bindgen: the
package carries its assembly and its Rust bindings ready made.

### The steps

1. **Checks of the commit.** Every image of `build/inputs.json` is named by digest, every
   package of `Cargo.lock` is from crates.io, and no path of the commit is a cargo
   configuration directory (a configuration file could send the download elsewhere or name a
   program for cargo to run).
2. **The packages.** `cargo vendor --locked` downloads the packages `Cargo.lock` names and
   checks each against its checksum (`build/vendor.Dockerfile`). This step has a network. It
   compiles nothing and runs no build script of a package, so no program of the commit runs
   here.
3. **The toolchain image**, from its registry, by digest.
4. **The compilation** (`build/enclave.Dockerfile`), by a BuildKit daemon whose container has no
   network interface. The build scripts and the procedural macros of the commit and of its
   packages run here, so the code of the commit reaches no network while it is built. The
   command is `cargo build --release --locked --offline --target x86_64-unknown-linux-musl -p
   credential-enclave`. The commit time is `SOURCE_DATE_EPOCH`, and the paths of the sources
   are fixed. The result is an image built `FROM scratch` with the one file
   `/credential-enclave` and the command `["/credential-enclave","--platform","nitro"]`.
5. **The enclave image file.** `nitro-cli build-enclave` makes `enclave.eif` of that image, and
   `nitro-cli describe-eif` reads PCR0, PCR1 and PCR2 (`build/eif.Dockerfile`). The enclave
   image file is not signed.
6. **The release statement**, written by the script: the release, the commit, the three
   measurements, and `inputs`.

`inputs` of `statement.json` holds the SHA-256 of every input the measurement was made of:
the digests of the three images, the files that decide the build (`rust-toolchain.toml`,
`Cargo.toml`, `Cargo.lock` and the files of `build/`), the files `nitro-cli` put into the
enclave image file, and the node program. When two builds differ, `inputs` shows at which input
they parted.

### Repeating the build

The reference machine is Linux x86_64 with git, jq and Docker with buildx.

```sh
git checkout v3.0.2
build/build.sh --release v3.0.2
cargo build --release --locked -p credential-enclave-verify
target/release/credential-enclave-verify statement out/statement.json proof.json
```

`proof.json` is the file of the GitHub release of the tag. The last command verifies the proof
and says whether the release statement of the proof is the one of this build. On a machine of
another architecture Docker runs the same linux/amd64 programs under emulation: slower, and
with the same output when the emulator runs every step.

## The host image

`build/build.sh --host-image IMAGE` builds `build/host.Dockerfile`: the image the pod of a node
runs. It holds the host program, `nitro-cli`, `/opt/credential-enclave/enclave.eif` and
`/opt/credential-enclave/credential-enclave`. The host program starts the enclave of the
enclave image file and relays bytes between the enclave and the outside. It is in the operator
domain: a TLS connection of a node ends inside the node, and the host program sees ciphertext.
The host image is not measured, and nothing a device or a node verifies depends on it. The
identity of a node release is the measurement of the enclave image file inside it.

`build/local.Dockerfile` builds the host program and the node program from the files of a work
tree, for the architecture of the build. Its node is a **development node**: the node program
run as an ordinary process, without an enclave and without an attestation. A development node
proves nothing. A device and a node of the environments `prod`, `dev` and `alpha` never accept
one.

## The workflows

Every workflow runs on runners GitHub hosts, and every action is fixed by its commit.

**`.github/workflows/release.yml`** starts with the push of a `v*` tag.

| Job | What it does |
| --- | --- |
| `check` | `cargo fmt --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, the check that `protocol/vectors.json` is the output of its generator, `scripts/secret-access.sh --check` |
| `build` | checks out the commit of the tag, runs `build/build.sh --release {tag}`, and in the same job signs `out/statement.json` into the public ledger (`actions/attest`, predicate type `https://pickle.com/credential-enclave/statement/v4`, subject `out/enclave.eif`). The bundle is `proof.json` |
| `rebuild` | the same build on another machine, without a signature |
| `publish` | runs after the three jobs above. It fails, and makes no release, unless the `statement.json` of `build` and of `rebuild` are the same byte for byte. It verifies `proof.json` with the `credential-enclave-verify` of the commit, pushes the host image to `ghcr.io/pickle-com/credential-enclave/host:{tag}`, and makes the GitHub release with `enclave.eif`, `statement.json` and `proof.json` |

**`.github/workflows/definitions-release.yml`** starts with the push of a `definitions-v*` tag.
It checks `definitions/definitions.json` with `credential-enclave-verify definitions`, writes
`statement.json`, signs it into the public ledger with `definitions/definitions.json` as the
subject, verifies the proof, and makes the GitHub release with `definitions.json`,
`statement.json` and `proof.json`. A definition release takes no node release, no program
release and no release of an app.

**`.github/workflows/secure-program-release.yml`** starts with the push of a
`secure-program-v*` tag and makes the program release.

**`.github/workflows/check.yml`** runs on every push to a branch and on every pull request: the
checks of the job `check`, the check of `definitions/definitions.json`, the checks of the
secure program, and `cargo audit`.

A verifier does not ask which workflow file signed a proof. It checks that the run belongs to
this repository, was started by the push of the tag the statement names, and ran at the commit
the statement names. So a change of a workflow file or of `build/` does not change a value a
verifier holds.
