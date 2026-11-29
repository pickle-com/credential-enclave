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
| `src/*.js` | The modules of the source, in the order `build.mjs` lists them. They are script fragments without `import` and `export`: the assembly joins them into the scope of one function |
| `screens/` | The definition of the protected screens: `components/*.json`, `shared.json` (tokens, styles, motion), `strings.json` (the texts by language), `contract.json` (the values and the actions of every screen), `images/` |
| `build.mjs` | The assembly |
| `check.mjs` | The checks |
| `tests/` | The tests, the models they run the program in (`harness.mjs`, `earlier.mjs`, `parties.mjs`, `crypto.mjs`), the comparison with `protocol/vectors.json` (`vectors.mjs`) and the runner against a backend (`run-backend.mjs`) |

The modules whose names begin with `compat_` take what belongs to the structure before the
rebuild: the app builds without protected screens, the master key items and the ledgers of the
programs before version 100, and the records the earlier nodes wrote.

## The assembly

```
node secure-program/build.mjs                  # writes secure-program/secure-program.js
node secure-program/build.mjs --out FILE       # writes FILE
node secure-program/build.mjs --stdout
```

The assembly reads the modules of `src/` in their order, puts the trust values of
`protocol/trust/` of the same commit into the line `/* @trust */` of `trust.js` and the definition
of the protected screens into the line `/* @screens */` of `screens.js`, and writes one function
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
| `evaluate` | The source evaluates where every read of `native` throws, and registers `secureProgram` with the version of `VERSION`, the procedures, `onEvent` and the protected screens |
| `vectors` | The cases of `protocol/vectors.json` give, in the implementation of the program, the results that file states |
| `tests` | The tests of `tests/` pass |

One test file runs in a few seconds: `node --test secure-program/tests/delegation.test.mjs`. The
clock of the models is a value the tests move, and no test waits for real time.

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
`statement.json`, `proof.json` and `provenance.json`. The operator signature of a release is made
outside this repository, for one env at a time.
