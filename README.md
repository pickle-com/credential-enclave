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
  node directly and go only to the addresses the provider definition of that provider names.
  A node uses the provider definitions of a definition release that is in the public ledger
  and no other, so the caller of a node cannot choose where a token goes. A definition release
  states a definition in full, or as a hidden definition: see
  [Hidden definitions](#hidden-definitions).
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
  extended only when the user opens the app, and ends when the user turns it off.

## What the source guarantees

The table states for each kind of credential whether Principle 1 is proven. It is the scope of
the guarantee: where a row does not say "proven", this design does not claim it.

| Credential | Principle 1 | Why |
| --- | --- | --- |
| OAuth tokens | Proven. For `slack`, `notion` and `github` only after two follow-up changes: see [What is in effect today](#what-is-in-effect-today) | The provider issues the token to the node directly: only the node that began an authorization holds the secret that turns its result into a token (PKCE). The token is never in plaintext outside the node, and the node sends it only to the addresses its provider definition names. For a provider of a hidden definition, who can check this is stated under [Hidden definitions](#hidden-definitions) |
| A value of the vault, and a login such a value opens: a site password, a card number and its CVC, an API key, a login made with TOTP codes. And a mail app password | Not proven | At the moment of use the value, or the login it opens, is in a process the operator runs: the browser it is typed into, the phone call it is pressed on, the command it is given to. A mail app password is in this row because the web login of the mail account, a value of this kind, opens the same mailbox and issues new app passwords. A TOTP seed itself never leaves a node |
| A value the operator domain handed to a node for storage (a value the agent obtained while working, or one backend code made) | Does not hold | The operator domain knew the value before it was stored |

**Principle 2 holds for every row**, for every use that passes a node. The values of the last
two rows are stored and used by the same path as the others: they are encrypted under the user
key and opened only inside a node, a value is handed out only sealed to the process that uses
it, and each use is recorded before it happens.

The proof rests on the following, and on nothing else:

| It rests on | What that gives |
| --- | --- |
| Public source and a reproducible build | The node program, the secure program and the file of every definition release are in this repository. Anyone can read what they do with a user key and a plaintext. Building one commit gives the same measurement on any machine, and every input of the build is public |
| AWS Nitro Enclaves | The memory of an enclave is not visible to whoever owns the instance it runs on. An attestation document proves the measurement of the running enclave with a certificate chain of AWS. The owner of the instance cannot set the enclave's clock |
| The public ledger | An entry of Sigstore's Rekor is not removed or changed, and anyone can read it. Sigstore's certificate authority writes the identity of a GitHub Actions run (repository, tag, commit) into the certificate as GitHub states it |
| Amazon S3 Object Lock | An object version with a retention in compliance mode cannot be deleted, overwritten or have its retention shortened by anyone before that date, including the root user of the AWS account |
| The public certificate authorities of the web | The peer of a TLS connection a node opens to the log store or to a provider is the owner of that address |
| What a provider does | What a provider publicly does with its own service: to whom it issues a token for an authorization. Anyone can check it with a client of their own |
| Cryptographic algorithms | The properties of the signature, key agreement, key derivation, authenticated encryption, message authentication and hash algorithms in use |
| The device's operating system and the platform's account storage | The operating system does not hand a value an app put into the platform secret storage to another app or to the operator, and the platform (Apple, Google) gives that value only to that user's devices |
| An assumption about the app | The app on the device is a build of published source: it runs the secure program unchanged and keeps the master key to itself. See [What is in effect today](#what-is-in-effect-today) |

### Hidden definitions

A definition release states a provider definition in one of two forms. A definition **stated
in full** is in `definitions/definitions.json` as it is, and anyone reads where a token of that
provider can go. A **hidden definition** is in the file as a name alone,
`"hidden_<64 hexadecimal characters>": {}`: the file shows neither the name of the provider nor
the host of its server. The operator states a provider this way when the provider does not
accept that the address of its server is published here, the development server of a company
that prepares a connection for instance.

The name is the hash of an **opening**: a salt, one host, the paths of the authorization, token
and revocation addresses on that host, the paths of that host a request with a token can go to,
whether the client the operator registered there has a secret and how it states itself, and
the resource an authorization names.

```text
name = "hidden_" + hex(SHA-256(UTF-8("pickle.secure.v4.definition-commitment\n") || the bytes of the opening))
```

The operator domain carries the opening to a node, and a node uses a hidden definition only
with the opening whose hash is the name the definition release states. The release is in the
public ledger, so the operator cannot change a hidden definition without a release everyone
sees.

Nobody outside the operator reads a hidden definition. So what a reader checks in a definition
stated in full is what the node program leaves a hidden one no choice in, and the source shows
it (`protocol/src/definitions.rs`, [the formats](docs/protocol.md)):

- **One host.** Every address of a hidden definition lies on the one host of its opening. A
  token that was issued under a hidden definition goes to the host that issued it and to no
  other host. A definition that takes the token of one provider to the server of another cannot
  be written as a hidden definition.
- **What an opening chooses, and nothing else.** The host, the paths on it, whether the client
  has a secret and how it states itself at the token address and the revocation address, and
  the resource. The authorization uses PKCE. The other parameters of the authorization and
  token requests, the header a token travels in and the values of a token response that leave
  the node are fixed by the node program and not by the opening.
- **The name is the whole opening.** A credential record is bound to the name of its provider,
  and the name of a hidden definition is the hash of every byte of its opening. So a token
  that was issued under an opening is used under that opening and under no other: an opening
  that differs in one path is another definition under another name, and the user makes the
  connection to it anew. No later definition release can move where a token of an existing
  connection goes.
- **A record kind of its own.** The record of a token of a hidden definition names the kind
  `oauth_hidden`, and a record names that kind exactly when its provider is the name of a
  hidden definition. A node release from before hidden definitions does not know that kind and
  opens no such record, whatever a definition file it takes states under that name.

The host of a hidden definition is hidden from the readers of this repository and not from the
user who connects that provider:

- Every event of that provider in the user's credential log names the host, and the access log
  shows it as the name of the provider. A request with the token is there with its host and
  its path, and so is the address a token exchange, a refresh and a revocation went to.
- The record of the connection (the token exchange) holds the opening itself. Its hash is the
  name this repository states, so the user of a connection can show anyone what the hidden
  definition of that name is, with nothing but the opening and the public definition file.

What a hidden definition does not show to anyone but that user is stated under
[What it does not guarantee](#what-it-does-not-guarantee).

The operator can publish the opening of a hidden definition (`definitions/openings/`). From
then on anyone reads that definition as one that is stated in full: see
[Verify it yourself](#verify-it-yourself).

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
- **Whose server a hidden definition names.** Whoever sees the host of a hidden definition can
  check whose server it is: the user who connects that provider reads the host in the
  credential log, where every event of that provider names it and the record of the connection
  holds the opening, and nobody else outside the operator sees it before the opening is
  published or a user who holds it shows it. So when the operator states a server of its own as
  the host of a hidden definition, or a host a definition stated in full also names with other
  paths, that shows in the credential log of the user who connected it and not in this
  repository, where a definition stated in full shows the same thing to everyone. The node
  program does not judge whose host it is. Such a server knows the tokens it issued to the
  node, and can hold tokens the provider issued to it outside the node. Hiding a host and
  letting everyone check who owns it cannot both be done, so this difference stays. The same
  holds for what the provider of a hidden definition does, such as whether it turns the result
  of an authorization into a token only for the node that began it: whoever sees the host can
  check it.
- **What the authentication window shows.** The app opens the authorization address a node
  signed in the authentication window of the system. That window shows the page the address
  leads to, which may be another page than the one of the host of the definition. Where a node
  sent a token is read in the credential log and not in that window.
- **What else a hidden definition shows and does not tell apart.** How many hidden definitions
  a definition release states, and when one was added or removed, is read in this repository:
  every definition release has its record in the public ledger. And where one host serves
  services of different owners under different paths, a hidden definition does not tell those
  owners apart: the operator chooses the paths of an opening, and they stay as they are for a
  connection once it is made. The path of every request is in the credential log.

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

**A hidden definition.** With an opening, of a provider whose opening the operator published
(`definitions/openings/{name}.json`) or one you hold, the tool judges the opening as a node
does: the hash of the opening is a name the definition file states, and the definition a node
makes of it keeps the rules. It prints that definition, with the host and the paths a token can
go to.

```sh
target/release/credential-enclave-verify definitions definitions.json --opening opening.json
# the name of an opening, without a definition file
target/release/credential-enclave-verify hidden opening.json
```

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
| `definitions/` | The provider definitions: for each provider, its authorization and the addresses a token may go to, stated in full or as a hidden definition. `definitions/openings/` holds the openings of hidden definitions the operator published |
| `build/` | The reproducible build of a node release |
| `operator-sign/` | The tool that makes an operator signature with a key held in the Secure Enclave of a Mac |
| `egress/secret-access.tsv` | Every function of the node program that reads the bytes of a secret, with where what it read goes. `scripts/secret-access.sh --check` compares the list with the source |
| `docs/` | [The formats](docs/protocol.md), [the calls a node takes](docs/node.md), [the build](docs/build.md) |

## License and security

Apache-2.0. See [LICENSE](LICENSE).

To report a security problem, write to `contact@pickle.com`.
