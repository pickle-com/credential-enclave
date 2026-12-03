# The secure program

The secure program is the code the secure executor of the Pickle apps runs on the device of a user:
JavaScriptCore on iOS, QuickJS on Android. It holds the master key of the user, verifies the nodes
of the credential enclave before it gives them the user key, encrypts the values the user enters,
reads the credential log, and moves the master key between the devices of one account. An app
receives the program as one source file, `secure-program.js`, and runs only a source whose release
is recorded in the public ledger and approved by an operator signature.

## The folder

| Path | What it is |
| --- | --- |
| `secure-program.js` | The source of the program: the result of the assembly. It is committed in the commit a release tag names, and the source of a program release is the bytes of this file at that commit |
| `VERSION` | The version of the program: one decimal number of 100 or more and one line feed |
| `SCREENS_SHA256` | The SHA-256 of the definition of the protected screens this source names: 64 hexadecimal digits and one line feed. Without this file the source names no definition |
| `src/*.js` | The modules of the source, in the order `build.mjs` lists them. They are script fragments without `import` and `export`: the assembly joins them into the scope of one function |
| `screens/contract.json` | For every protected screen, the values the program hands it and the actions it takes |
| `build.mjs` | The assembly |
| `check.mjs` | The checks |
| `tests/` | The tests, the models they run the program in (`harness.mjs`, `earlier.mjs`, `parties.mjs`, `crypto.mjs`), the comparison with `protocol/vectors.json` (`vectors.mjs`), the test vectors of the specifications the program computes by itself (`fixtures/`) and the runner against a backend (`run-backend.mjs`) |

The modules whose names begin with `compat_` take what belongs to the structure before the
rebuild: the app builds without protected screens, the master key items and the ledgers of the
programs before version 100, and the records the earlier nodes wrote.

## The protected screens

A protected screen is a screen the operator cannot set: the screens where a user enters a secret
value, reads the access log, turns delegation on and off, and creates or hands over the master
key. The program opens them: `src/screens.js` holds the frame (opening, the actions, closing),
`src/screen_flows.js` and the end of `src/vault.js` hold what each screen is handed and what its
actions do.

What a protected screen looks like and says is its definition: layout, colors, motion and texts,
in the same format as the other screens of the app. The definition is no part of the source and
no file of this repository. The source names it by the SHA-256 of its bytes, and an app draws the
definition whose bytes have that SHA-256, and no other. So a release fixes its screens as firmly
as it fixes its code: a different text on a protected screen is a different SHA-256, a different
source, and a new release in the public ledger.

The definition a release names is public. It is attached to the GitHub release of its tag as
`protected-screens.json`, and anyone can check it against the source of that tag:

```
shasum -a 256 protected-screens.json     # the line of secure-program/SCREENS_SHA256 at the tag
```

Some images inside a definition are the marks of other services, so that a row of the access log
can name the service a credential was used at by its mark. Those marks belong to their owners,
and the license of this repository does not cover them.

`screens/contract.json` names, for every protected screen, the values the program hands it
(`values`: the keys of `screenOpen`, read by the definition as `params.{key}`) and the actions it
takes (`actions`: the names a screen sends with `secure_run`, and `back`, which the back gesture
of Android sends). The names of a release stay in every later release: the definition an app
carries runs with a program of a higher version.

An app build without protected screens has none. There the screens of these procedures are the
ones the backend serves, and a value entered on one is stored as a value that came through the
operator domain ([What is in effect today](../README.md#what-is-in-effect-today)).

## The hybrid seal

The bridge of an app seals with X25519 alone. The hybrid seal of
[the formats](../docs/protocol.md) has no primitive in the bridge, so the program computes it from
what the bridge has (its random bytes, X25519, HMAC-SHA256, HKDF-SHA256 and ChaCha20-Poly1305):

| Module | What it computes | Specification |
| --- | --- | --- |
| `src/sha3.js` | SHA3-256, SHA3-512, SHAKE128 and SHAKE256 | FIPS 202 |
| `src/mlkem.js` | ML-KEM-768: the key pair of its seeds, the check of an encapsulation key, the encapsulation, and the decapsulation with the implicit rejection | FIPS 203 |
| `src/hybrid.js` | The KEM `MLKEM768-X25519` (X-Wing), and the key schedule, the seal and the export of HPKE in base mode with that KEM | draft-connolly-cfrg-xwing-kem, RFC 9180 |

The program seals a command with it for a node whose binding states a hybrid sealing key
(`src/delegation.js`, after `src/verify.js` judged the key beside the attestation document), and
opens with it the contents of the credential log that such a node sealed to the hybrid log key of
the account (`src/log.js`). The transfer of the master key between two devices of an account
(`src/transfer.js`) uses ML-KEM-768 without the seal: the requesting device offers a one-time
encapsulation key, an approving device that reads one answers with an encapsulation to it, and the
session key is then made from the X25519 shared secret of their agreement and the ML-KEM-768
shared secret together. When one of the two devices runs a program of a release before version
107, the session key is the one of the agreement alone, as in those releases.

`tests/kem.test.mjs` compares the three modules with the test vectors of their specifications.
The files of `tests/fixtures/` hold those vectors, each a subset of what its origin publishes. The
member `origin` of a file names the source, the files it was made from with their SHA-256, and
what was changed. `mlkem768-acvp.json` carries the notice of its source as well (`notice`): NIST
lets a copy of that work be handed on with the notice kept whole.

| File | Origin |
| --- | --- |
| `mlkem768-acvp.json` | The ACVP test vectors of NIST for ML-KEM (`usnistgov/ACVP-Server`: `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203`), the parameter set ML-KEM-768 |
| `sha3-cavp.json` | The byte-oriented test vectors of SHA-3 and SHAKE of the Cryptographic Algorithm Validation Program of NIST |
| `xwing-draft.json` | The test vectors of Appendix C of draft-connolly-cfrg-xwing-kem-11 |

The seal as a whole, and what the program makes or reads with it (the hybrid log key of an
account, the envelope of a command, the content of a record, the verification of a node), is
compared with the section `hybrid` of `protocol/vectors.json`.

An interpreter of JavaScript does not promise that the time of a computation is independent of the
values it computes with. `src/mlkem.js` branches on no secret value and reads no table at one.
What the interpreter of a device does with those steps is not in the hands of a source.

## The assembly

```
node secure-program/build.mjs                  # writes secure-program/secure-program.js
node secure-program/build.mjs --out FILE       # writes FILE
node secure-program/build.mjs --stdout
```

The assembly reads the modules of `src/` in their order, puts the trust values of
`protocol/trust/` of the same commit into the line `/* @trust */` of `trust.js` and the value of
`SCREENS_SHA256` into the line `/* @screens_digest */` of `screens.js`, and writes one function
that holds them all. The same inputs give the same bytes. Anyone can run it and compare the result
with the file of a release.

## The checks

```
node secure-program/check.mjs                  # every check but assembly
node secure-program/check.mjs evaluate tests   # the checks named
node secure-program/check.mjs --release 100    # every check, for the release of that version
```

| Check | What holds |
| --- | --- |
| `assembly` | The committed `secure-program.js` is, byte for byte, what `build.mjs` writes |
| `evaluate` | The source evaluates where every read of `native` throws, and registers `secureProgram` with the version of `VERSION`, the procedures, `onEvent` and the SHA-256 of the definition it names |
| `contract` | `screens/contract.json` names values and actions for every protected screen, and no screen, value or action of the program release before is gone |
| `vectors` | The cases of `protocol/vectors.json` give, in the implementation of the program, the results that file states |
| `tests` | The tests of `tests/` pass |

One test file runs in a few seconds: `node --test secure-program/tests/delegation.test.mjs`. The
clock of the models is a value the tests move, and no test waits for real time.

The tests that run this source beside the program of version 106 (the last release that makes no
hybrid seal) read that program from its tag, `secure-program-v106`. A checkout without the tag
skips them and says so.

## A run against a backend

`tests/run-backend.mjs` loads a source into one of the two models of the bridge and sends the
requests of the program to a real backend, so the procedures can be run end to end without a
device:

```
node secure-program/tests/run-backend.mjs --backend http://localhost:8000 \
  --header 'Authorization: Bearer TOKEN' --state /tmp/device.json --bridge earlier \
  create_key '{}'
```

The file of `--state` keeps what the device of the model holds (the master key items, the kept
values, what was published) between runs. `--help` lists the options.

`--bridge earlier` is the bridge of the app builds without protected screens, whose procedures take
their values as arguments. `--bridge screens` is the bridge of an app build with protected screens:
a procedure opens its screen in the model, and every `--action NAME[:JSON]` is sent to that screen
in the order given.

```
node secure-program/tests/run-backend.mjs --backend http://localhost:8000 \
  --header 'Authorization: Bearer TOKEN' --state /tmp/device.json --bridge screens \
  --action 'set_days:{"days":7}' open_access_log '{}'
```

## A release

A program release is a tag `secure-program-v{N}` on a commit whose `VERSION` is `N` and whose
`secure-program.js` is the assembly of that commit:

```
node secure-program/build.mjs
node secure-program/check.mjs --release N
git add secure-program/secure-program.js && git commit && git tag secure-program-vN && git push origin secure-program-vN
```

The workflow `.github/workflows/secure-program-release.yml` then runs the checks, writes the
release statement `{"kind":"program","release","git_commit","version","sha256"}`, has GitHub sign
it into the public ledger (`proof.json`), checks that the program of the tag and the program of
the version before accept that proof, and makes the GitHub release with `secure-program.js`,
`statement.json`, `proof.json` and `provenance.json`. The definition of the protected screens the
source names is attached to that release as `protected-screens.json`. No workflow makes the
operator signature of a release: a person makes it on a Mac with `scripts/operator-sign.sh`, for
one env at a time.
