# credential-enclave

Pickle is a character agent that acts for its user: it reads the user's mail, fills in the user's
calendar, signs in to sites, calls APIs. To do that it holds the user's credentials. This
repository is the public source of the part of Pickle that keeps and uses those credentials, the
credential enclave.

We built it so that nobody has to take our word for how we treat them. For a user it means
three things. To change a program that handles the user's key, we first have to publish the new
program in this repository. Before a node uses a credential of the user, it writes that use to
a record we cannot delete or change for a year. And the user reads that record on their own
device.

The company that runs Pickle, and every person in it, is the party this design defends against.
Two sentences are to hold even if all of us acted in bad faith together:

- **Principle 1.** It is structurally proven that the operator cannot obtain the plaintext of a
  credential without the user knowing.
- **Principle 2.** It is structurally impossible for the operator to use a credential at will
  and not be noticed by the user.

"Structurally proven" means that a person who wants to check can check without believing us. That
person reads public source, values that a party other than us signed or answered directly, what
a third party does publicly with its own service, and the properties of cryptographic algorithms.
Our word, a value we keep, a signature made with a key we manage, and a check we ran ourselves
are not evidence. This repository holds what such a person needs: the programs, the procedure
that builds them, and a tool that makes the same verification a user's device makes.

## What is protected, and from whom

A **credential** is what Pickle uses on a user's behalf at a third party:

- the credential of a **connection**: the OAuth tokens (access token and refresh token) or the
  mail app password a user gave Pickle for one **provider** (Google, Microsoft, Slack, Notion, a
  mail service and others);
- a value of the **vault**: a site password, a TOTP seed, a card number and its CVC, an API key.

What Pickle fetches with a credential (the text of a mail, the content of a document) is data
the agent has to read. It reaches our servers and is not what this design protects.

The **operator** is the company that runs Pickle and all its members. The **operator domain** is
everything the operator runs, configures or can change, except the inside of a node's enclave:
all backend processes and stores, the browsers the service opens, the machine a node's enclave
runs on and the host program on it, the AWS account, the GitHub organization and the right to
push to this repository, the OAuth clients registered at providers, everything the backend
serves to a device, and the network between a device and the backend. The user's device and the
app installed on it are not in the operator domain.

## How it works

The agent uses credentials while the user is not looking at the app, so the place where a
credential becomes plaintext and goes to a provider has to be on the server side, and it has to
be a place the operator cannot look into. That place is a **node**: the node program of this
repository, running inside an AWS Nitro Enclave.

```text
device (not in the operator domain)
  the app runs the secure program and draws the protected screens
  master key (platform secret storage)
    -> user key, account signing key, log decryption key
         |  1. the secure program verifies the node
         |  2. delegation: the user key, sealed so that only that node opens it, with a deadline
         v
operator domain                               node (AWS Nitro Enclave, state in memory only)
  backend       carries commands and calls      the delegated user key
  PostgreSQL    credential records (ciphertext) 3. a call that uses a credential: the node first
  host program  starts the enclave and             stores the record of that use
                relays bytes                    4. after the store confirmed it, the node uses
                                                   the credential
                                                     |  TLS that ends inside the node
                                                     v
                                 log store (S3 Object Lock)        provider
```

- **Outside a node there is only ciphertext.** A credential is stored as a credential record,
  encrypted under a **user key** that comes from a master key the device made. The master key
  does not leave the device and the platform's account storage.
- **A node gets the user key only after the device verified it.** The device checks that the
  program running in the enclave is a build of a tagged commit of this repository: the
  attestation document AWS signed states the measurement of the running enclave, the public
  ledger (Sigstore's Rekor) holds the statement of that measurement, signed by a workflow run
  that the push of that tag started, and an operator signature approves that release for that
  environment. Anyone can build the tag and compare the measurement. Only after that
  verification does the device hand over the user key, sealed to that node, for a period the
  user chose (1 to 30 days, counted from the last time the user opened the app). That is a
  **delegation**. A node hands a delegation on only to a node that passes the same verification.
- **A node sends a token to fixed places only.** OAuth tokens are issued by the provider to the
  node directly and go only to the addresses the provider definitions of a published definition
  release name for that provider. The caller of a node cannot choose where a token goes. A
  definition release can hold a provider definition by a hash instead of its text (a **hidden
  definition**). Such a definition names one host and paths of that host, everything else of it
  is fixed by the node source, and a node writes that host into the record of everything it
  does under that definition, so the access log shows it on every row.
- **A vault value stays out of the agent's conversation.** The agent's tools and commands take
  the name of a vault item. The code that fills a form, presses the keypad of a call or starts
  a command puts the value in, and takes the value out of what a tool returns to the model.
  That code is part of Pickle's backend, which is not in this repository: this line describes
  it, and this source does not show it.
- **A node records a use before the use.** Before it uses a credential, the node writes a record
  of that use to the log store, with a retention the operator cannot shorten or remove (S3
  Object Lock in compliance mode, 365 days), over a TLS connection that ends inside the node. It
  uses the credential only after the store itself confirmed the write. The device reads the
  list of records through a node that signs it, and shows it on a screen the operator cannot
  define (a protected screen: see [What is in effect today](#what-is-in-effect-today)).
- **The user decides how long the user key stays at a node.** A delegation is turned on only by
  the user on a protected screen (see [What is in effect today](#what-is-in-effect-today)), is
  extended only when the user opens the app, and ends when the user turns it off. The setting
  of a delegation is a record of the credential log, and a node reads the log store before
  every use of a user key. The device takes a turning off as recorded only by the signed reply
  of a node that wrote it where every node, of whichever release, reads it before its next use
  of that key ([docs/protocol.md](docs/protocol.md)).

## What the source guarantees

The table states for each kind of credential whether Principle 1 is proven. It is the scope of
the guarantee: where a row does not say "proven", this design does not claim it.

| Credential | Principle 1 | Why |
| --- | --- | --- |
| OAuth tokens | Proven. For `slack`, `notion` and `github` only after two follow-up changes: see [What is in effect today](#what-is-in-effect-today) | The provider issues the token to the node directly: only the node that began an authorization holds the secret that turns its result into a token (PKCE). The token is never in plaintext outside the node, and the node sends it only to the addresses the provider definitions of a published definition release name |
| A value of the vault, and a login such a value opens: a site password, a card number and its CVC, an API key, a login made with TOTP codes. And a mail app password | Not proven | At the moment of use the value, or the login it opens, is in a process the operator runs: the browser it is typed into, the phone call it is pressed on, the command it is given to. A mail app password is in this row because the web login of the mail account, a value of this kind, opens the same mailbox and issues new app passwords. A TOTP seed itself never leaves a node |
| A value the operator domain handed to a node for storage (a value the agent obtained while working, or one backend code made) | Does not hold | The operator domain knew the value before it was stored |

**Principle 2 holds for every row**, for every use that passes a node. The values of the last
two rows are stored and used by the same path as the others: they are encrypted under the user
key and opened only inside a node, a value is handed out only sealed to the process that uses
it, and each use is recorded before it happens.

The proof rests on the following, and on nothing else:

| It rests on | What that gives |
| --- | --- |
| Public source and a reproducible build | The node program, the secure program and the provider definitions are in this repository. A hidden definition is here by its name only, and what a hidden definition can state is fixed by the source of the node program. Anyone can read what they do with a user key and a plaintext. Building one commit gives the same measurement on any machine, and every input of the build is public |
| AWS Nitro Enclaves | The memory of an enclave is not visible to whoever owns the instance it runs on. An attestation document proves the measurement of the running enclave with a certificate chain of AWS. The owner of the instance cannot set the enclave's clock |
| The public ledger | An entry of Sigstore's Rekor is not removed or changed, and anyone can read it. Sigstore's certificate authority writes the identity of a GitHub Actions run (repository, tag, commit) into the certificate as GitHub states it |
| Amazon S3 Object Lock | An object version with a retention in compliance mode cannot be deleted, overwritten or have its retention shortened by anyone before that date, including the root user of the AWS account |
| The public certificate authorities of the web | The peer of a TLS connection a node opens to the log store or to a provider is the owner of that address |
| What a provider does | What a provider publicly does with its own service: to whom it issues a token for an authorization. Anyone can check it with a client of their own |
| Cryptographic algorithms | The properties of the signature, key agreement, key derivation, authenticated encryption, message authentication and hash algorithms in use |
| The device's operating system and the platform's account storage | The operating system does not hand a value an app put into the platform secret storage to another app or to the operator, and the platform (Apple, Google) gives that value only to that user's devices |
| An assumption about the app | The app on the device is a build of published source: it runs the secure program unchanged and keeps the master key to itself. See [What is in effect today](#what-is-in-effect-today) |

### What is in effect today

- **Protected screens.** The screens the operator cannot define, where a value is entered, the
  access log is shown and a delegation is turned on, take effect with the app release that
  draws them. On an app build before that release the backend serves those screens, and a
  value entered there is stored as a value that came through the operator domain: its record
  says so.
- **`slack`, `notion` and `github`.** Principle 1 covers their tokens only after two follow-up
  changes. Today the authorization of `slack` and `notion` does not use PKCE, and the
  connection method of all three gives the registered client itself access to the user's
  resources, so the operator, who owns that client, can get that access without the node.
- **The source of the app.** It is not public yet. Until it is, "the app is a build of
  published source" is an assumption this design makes, not something a reader can check.

## What it does not guarantee

A guarantee can be checked only when its end is stated. This is where this one ends.

- **Calls while a delegation is valid.** The structure does not stop the operator from sending
  calls to a node while a delegation is valid: a node cannot tell such a call from one the user
  asked for. Every such use is in the user's credential log, and the user decides how long a
  delegation lasts and can turn it off.
- **A turning off that was not confirmed.** A device reaches a node only through the operator
  domain, and the operator chooses which node a command reaches and which node release an
  environment runs. So the operator can keep an off command from the nodes that record it where
  every node reads it. The device then does not show the turning off as confirmed: the
  protected screen shows that the delegation is off on this device and that the recording of
  that off is not confirmed, the device hands no user key to a node, and it sends the off
  command again while the app is in front. Until a node confirms it, a node that holds the
  delegation can go on using the key for as long as it holds it: to the deadline of the
  delegation, which is at most 30 days after the last command that carried the user key to
  that node. Every such use is in the credential log. The same holds for a shorter period the
  user set: the device reports a change no such node confirmed as not confirmed, and until one
  confirms it a node can go on by the period it read before. A device does not send that
  command again by itself. A node also confirms no off command for a key whose setting is
  `off` already and that holds 3,000 setting records: it records no further `off` for that
  key, and the device goes on showing that turning off as not confirmed
  ([docs/protocol.md](docs/protocol.md)).
- **A device that runs a secure program before version 111.** Such a program takes the reply
  of any node it verified as the confirmation of a turning off and of a shorter period. The
  backend serves the secure program, and a device keeps the highest version it received, so
  the operator can leave a device at an earlier version by not serving it a later one. For that
  device the operator can have a node of a release up to `v3.3.0` answer the off command: the
  device shows the turning off as confirmed, and a node that did not read that record can go on
  using the key until it lists the setting records of both buckets again. That is, at the
  latest, the deadline its delegation had when it last listed them: 30 days at the most. Every
  such use is in the credential log.
- **A shorter period, after the record of a turning on that arrives late.** Two kinds of commands
  can make the first setting record of a key: a turning on that names no setting (its device
  knew of none), and an off command. Each carries a number its device made at random.
  A turning on of that kind gets that number as its generation, and so does the first `off` of a
  key that a node of a release without the marking rule records. The connection of a node to the
  log store passes through the operator domain, so the operator can hold the write of a record
  back and let it reach the log store later. When two such commands of one key carry different
  numbers and the record of a turning on arrives after the record of the other command, the
  record that arrived becomes the setting if its number is above the generation of the setting at
  that time. A shorter period the user set in between, or a shorter period the other command had
  set, then gives way to the period of that record, without an act of the user at that time. A
  device that runs the secure program of version 111 or later keeps the number it made for a key
  and carries it in the commands of the two kinds it makes for the key while its clock is within
  30 days of the time it made the number. So this does not happen between those commands, however
  long a write is held: the records that get that number are of one generation, in which `off`
  comes before `on` and the shorter period before the longer, and a setting recorded on top of
  one of them is of a later generation. Once a first turning on the user pressed is confirmed,
  its device sends a second command for the same `on` with the generation after that number, and
  where a node recorded it, a record of that number that arrives later is of a generation below
  the setting ([docs/protocol.md](docs/protocol.md)). It can happen between the commands of two
  devices of an account, with a command of a program before version 111, on a device on which the
  program no longer finds the number it kept or whose clock moved 30 days or more away from the
  time it made the number, between a command a device made before the 30 days of a number ended
  and one it made after, and with an off command of a device whose store did not take a new
  number: that command carries a number of its own. Where the other command is an off command and
  a node of a release without the marking rule recorded the first `off` of the key with its
  number, the settings that give way are the ones recorded on top of that `off`, among them a
  period a node of the marking rule confirmed. The record that arrived is a row of the access
  log, the protected screen shows the setting, and the user can shorten the period again. A
  turning off that a node of the marking rule confirmed is not undone this way: such a node gives
  every `off` a generation above every such number ([docs/protocol.md](docs/protocol.md)).
- **A setting of the structure before the rebuild, moved without an act of the user.** The
  node pools and the secure programs before version 100 wrote no setting record. A program of
  that structure kept, in a ledger on the device, when the user turned the delegation on and
  off and which period was set, and shared the ledger with the devices of the account through
  the backend, sealed under a key derived from the master key. A device that never kept a
  setting of a key moves what its own ledger and the shared one say onto the key by itself,
  while its app is in front and until 2027-11-01T00:00:00Z by the clock of the nodes. For a key
  without a setting record that can be a turning on. The operator can keep the shared ledger
  from a device, or give it an earlier one, so a device whose own ledger says on turns the
  delegation on although the user had turned it off on another device in that structure. For a
  key whose setting records are all the `on` of one generation, the device moves an off or a
  shorter period of the ledgers, and never an `on` or a longer period. That rule is meant for
  an `on` another device moved, and the program compares the ledger of a device with no key. A
  first turning on a user presses with the secure program of version 111 or later leaves the
  `on` of two generations and is not taken for a moved one. A key the user turned on holds the
  `on` of one generation all the same where a program before version 111 turned it on and its
  setting did not change since, where the second of the two records was not stored (no reply
  confirmed the first command, or no node recorded the second, and a device sends neither again
  by itself), and for a device that reads the records between the two. There a delegation the
  user turned on in this structure is turned off, or its period shortened, without an act of
  the user at that time. Every such record is a row of the access log, the protected screen shows
  the setting, and there the user turns the delegation on again or sets the period again. For a
  key whose setting records are of more than one generation, or hold an `off`, the device moves
  nothing. So an off or a shorter period the user sets with a program before version 100, after a
  turning on or a change in this structure left such records, stays in the ledgers: the
  delegation stays as the setting records state it, the protected screen shows that setting, and
  the user changes it there ([docs/protocol.md](docs/protocol.md)).
- **Being visible is not being seen.** What the operator does shows in the tags of this
  repository and the public ledger, in the user's credential log, or, when the operator starts
  an authorization of its own at a provider, in the user's browser: the structure guarantees
  that it cannot be hidden there, not that someone reads a release or that the user opens the
  access log. The operator can also leave a request of a device unanswered, since a device
  reaches a node only through the operator domain: the device then shows that the records
  could not be read, never a wrong list.
- **What a provider does.** What a provider does with its own service is outside this
  structure: a node cannot prevent an API that returns a credential in another form, issues a
  new one, or opens access that lasts outside the node (sharing a resource, a mail forwarding
  rule). A request to such an API is in the credential log with its address.
- **The server of a hidden definition.** Which server a hidden definition names is shown only
  to a person who made a connection with it: the access log shows the host on every row of
  that connection, and the path with every request. So only a person who knows that host can
  check that it is the server of that provider, and that the server does what this proof rests
  on: to whom it issues a token for an authorization. The name a row shows beside the host is
  one the operator gave that definition, and it does not prove whose server that host is.

## Verify it yourself

The tool `credential-enclave-verify` calls the same functions of the `protocol` crate, with the
same values of `protocol/trust/`, that a node calls when it verifies another node. Its verdict
is the verdict of a node built from the same commit. It sends no request: it reads files.

```sh
git checkout v3.0.2   # the tag of a node release
cargo build --release --locked -p credential-enclave-verify
```

**The node your account uses.** Any logged-in account can ask the Pickle backend for the
verification material of the nodes that serve it, with the request the device itself makes:
`POST /api/secure/v4/nodes` with the body `{}`. Each element of `nodes` in the answer holds a
`material`: the attestation document of that node, the proof of its release and the operator
signature. Save one `material` to a file and run:

```sh
target/release/credential-enclave-verify node material.json \
    --env prod --log-name character-credential-log-prod --log-region us-west-2 \
    --log-account 553424001018 --log-buckets 1024
```

The tool prints the result of each condition, the node's identifier, its measurement, and the
tag and the commit of its release, and ends with status 0 when the node passes, 1 when it does
not, and 2 when it could not judge (the arguments or a file). The values of the log store are
the ones a device compares:

| env | `--log-name` | `--log-region` | `--log-account` | `--log-buckets` |
| --- | --- | --- | --- | --- |
| `prod` | `character-credential-log-prod` | `us-west-2` | `553424001018` | 1024 |
| `dev` | `character-credential-log-dev` | `us-west-2` | `553424001018` | 32 |
| `alpha` | `character-credential-log-alpha` | `us-west-2` | `553424001018` | 32 |

**A release.** The GitHub release of a tag carries `statement.json` (the release statement) and
`proof.json` (the record of that statement in the public ledger).

```sh
# a node release: the tag v{digits}.{digits}.{digits}
target/release/credential-enclave-verify proof proof.json --kind node
# a program release: the tag secure-program-v{version}
target/release/credential-enclave-verify proof proof.json --kind program --file secure-program.js
# a definition release: the tag definitions-v{digits}
target/release/credential-enclave-verify proof proof.json --kind definitions --file definitions.json
```

Each prints the verified release statement. With `--operator-signature FILE --env ENV` the tool
also verifies the approval of that release for that environment.

**The measurement, from source.** On Linux x86_64 with Docker:

```sh
git checkout v3.0.2
build/build.sh --release v3.0.2
target/release/credential-enclave-verify statement out/statement.json proof.json
```

`build/build.sh` builds the commit of the tag and writes `out/statement.json` with PCR0, PCR1
and PCR2 of the enclave image file. The last command says whether they are the measurement the
proof records. [docs/build.md](docs/build.md) describes the build and its inputs.

## What is in this repository

| Path | What it is |
| --- | --- |
| `protocol/` | The formats and verifications that more than one component computes: keys, credential records, the binding of a node, commands, the credential log, releases and their proofs. `protocol/trust/` holds the values a verification starts from, and `protocol/vectors.json` the test vectors every implementation is compared with |
| `enclave/` | The node program |
| `host/` | The host program: starts the enclave and relays bytes. It is in the operator domain and sees no plaintext |
| `verify/` | The verification tool `credential-enclave-verify` |
| `secure-program/` | The secure program that runs on the device |
| `definitions/` | The provider definitions: for each provider, its authorization and the addresses a token may go to, or the name of a hidden definition |
| `build/` | The reproducible build of a node release |
| `operator-sign/` | The tool that makes an operator signature with a key held in the Secure Enclave of a Mac |
| `egress/secret-access.tsv` | Every function of the node program that reads the bytes of a secret, with where what it read goes. `scripts/secret-access.sh --check` compares the list with the source |
| `docs/` | [The formats](docs/protocol.md), [the calls a node takes](docs/node.md), [the build](docs/build.md) |

## License and security

Apache-2.0. See [LICENSE](LICENSE).

The enclave image file of a node release (`enclave.eif`) holds the node program of this
repository and the files `nitro-cli build-enclave` puts into every enclave image file. Those
files come unchanged from the AWS packages that `build/inputs.json` names, and `statement.json`
of the release records the SHA-256 of each. Two of them are under the GNU General Public
License, version 2: the Linux kernel (`bzImage`) and the kernel driver of the Nitro Secure
Module (`nsm.ko`). AWS publishes both, with the configuration of the kernel, in
[aws-nitro-enclaves-cli](https://github.com/aws/aws-nitro-enclaves-cli/tree/main/blobs), and
builds them from
[aws-nitro-enclaves-sdk-bootstrap](https://github.com/aws/aws-nitro-enclaves-sdk-bootstrap). To
get the source code of the two from us, write to `contact@pickle.com`.

To report a security problem, write to `contact@pickle.com`.
