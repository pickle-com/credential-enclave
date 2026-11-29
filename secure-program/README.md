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
| `tests/` | The tests, the models they run the program in (`harness.mjs`, `earlier.mjs`, `parties.mjs`, `crypto.mjs`), the comparison with `protocol/vectors.json` (`vectors.mjs`), the files the checks of the screen definition read (`fixtures/`) and the runner against a backend (`run-backend.mjs`) |

The modules whose names begin with `compat_` take what belongs to the structure before the
rebuild: the app builds without protected screens, the master key items and the ledgers of the
programs before version 100, and the records the earlier nodes wrote.

## The protected screens

An app build with protected screens draws them from the definition the source carries, and the
program opens them: `src/screens.js` holds the frame (opening, the actions, closing),
`src/screen_flows.js` and the end of `src/vault.js` hold what each screen is handed and what its
actions do.

An app build without protected screens has none. There the screens of these procedures are the
ones the backend serves, and a value entered on one is stored as a value that came through the
operator domain ([What is in effect today](../README.md#what-is-in-effect-today)).

`screens/contract.json` names, for every protected screen, the values the program hands it
(`values`: the keys of `screenOpen`, read by the definition as `params.{key}`) and the actions it
takes (`actions`: the names a component sends with `secure_run`, and `back`, which the back
gesture of Android sends). The names of a release stay in every later release: the definition an
app carries runs with a program of a higher version.

While `screens/components/` holds no file the assembly writes the definition without a screen
(`protected_screens` is empty), and such a program opens no protected screen. Once components are
there, the assembly writes every screen of `contract.json`, replaces each text reference
`{"$m": id}` with the texts of `strings.json` in every language (`{"$t": {language: text}}`), and
puts in the images of `screens/images/` (`{name}@{scale}x.png` or `.jpg`).

Some images of `screens/images/` are the marks of other services (`connection-icon-*` and
`product-*`). They are in this repository so that a row of the access log can name the service a
credential was used at by its mark, drawn from this public definition and not from an image a
server hands out. Those marks belong to their owners, and the license of this repository does not
cover them.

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
| `vocabulary` | Every atom, event, action, binding source and style property the components use is one of `tests/fixtures/protected_vocabulary.json` |
| `marker` | Every protected screen draws the component `device_marker` exactly once, the atom `device_mark` stands inside that component only and carries no action, and the looks of the marker are those of `tests/fixtures/marker_picks.json` |
| `contract` | The values a screen reads (`params.{key}` in its components and in the texts they name) and the actions it sends are the ones `contract.json` names for it, and no key or name of the program release before is gone |
| `strings` | Every text the components name is in `strings.json` in every language, `strings.json` holds no other text, and every image the components and the rows of the access log name is in `screens/images/` |
| `vectors` | The cases of `protocol/vectors.json` give, in the implementation of the program, the results that file states |
| `tests` | The tests of `tests/` pass |

One test file runs in a few seconds: `node --test secure-program/tests/delegation.test.mjs`. The
clock of the models is a value the tests move, and no test waits for real time.

The four checks of the screen definition read two files of `tests/fixtures/`:

- `protected_vocabulary.json` holds what the first app build with protected screens draws and
  runs on both platforms: `atoms` (for each atom whether it takes children, its events, and its
  props with their kinds), `actions` (for each action its parameters with their kinds), `sources`
  (for each binding source its fields) and `style` (the style properties). It is the vocabulary
  document of the apps reduced by the ledger of the names a protected screen may use, with the two
  atoms `device_mark` and `copy_button` added. An atom one platform lacks is left out.
- `marker_picks.json` holds, for each group of the device marker, its looks in their order. A look
  is written as what tells it from the others of its group: the weights of its spacers and its
  colors, in the order of its tree. An app picks a look by the name of the group and the number
  of looks, so a release that changes a group, the number of its looks or their order changes the
  marker a user knows; such a release changes the component and this file in one commit. The size,
  the shape and the motion of a look are no part of the file.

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
`statement.json`, `proof.json` and `provenance.json`. No workflow makes the operator signature of a
release: a person makes it on a Mac with `scripts/operator-sign.sh`, for one env at a time.
