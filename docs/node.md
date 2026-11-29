# The calls a node takes

A node is the node program (`enclave/`) running inside an AWS Nitro Enclave. It keeps its state
in memory only and writes nothing to a disk. This document lists what a node can be asked to do,
by whom, and what it does before it uses a credential. The source of each call is the module of
`enclave/src/` named in the tables, and the formats the calls carry are in
[protocol.md](protocol.md).

## Who reaches a node

A node has no network interface. The host program (`host/`) starts the enclave and relays bytes:
connections that come in on TCP port 8080 of the pod go to the node, and the connections the
node opens go out through the host program. A TLS connection a node opens to the log store, to
a provider or to a mail service ends inside the node, so the host program relays ciphertext.

Every call comes from the operator domain: the backend, or the host program itself. A device
never connects to a node. What a device sends to a node (a command, a request for a list of
record names) is sealed or signed on the device and carried by the backend, and what the node
answers is signed by the node. So a node does not trust its caller, and a device does not trust
the carrier.

A node cannot tell a call that comes from something the user asked for from a call the operator
made up. It applies the same rules to every call, and it records every use of a credential
before the use.

## Roles

Every node runs the same node program. A node receives its role at boot and states it in its
binding, where a verifier reads it.

| Role | What a node of that role holds and does |
| --- | --- |
| `call` | holds delegations and takes the calls that use a credential |
| `reserve` | holds delegations, hands them to a node of the role `call` that booted, and takes no call that uses a connection |
| `send` | holds no user key. It takes a vault value another node sealed to it, with the one request the value is for, and sends that request |

The delegation of an account is at three nodes: one of each of the pools `call-a`, `call-b` and
`reserve`, which are in different availability zones. A node that boots takes the delegations
of its accounts over from the nodes of the other pools before it takes calls, so a delegation
outlasts the replacement of a node. A node hands a delegation only to a node that passes the
verification a device makes.

## The calls

The host program makes these calls, and every role takes them:

| Call | Module | What the node does |
| --- | --- | --- |
| `GET /v4/health` | `api/health.rs` | states its identifier, its release, its env and role, whether it booted, is ready and is closing, and its counts. Nothing of an account is in the answer |
| `POST /v4/boot` | `api/boot.rs` | takes its boot values once: the env, the role, the log store and the number of calls it handles at once. It writes its binding (the two public keys of the key pairs it made when its process started, and those values) and has its Nitro Secure Module make the attestation document with that binding |
| `GET /v4/attestation` | `api/attestation.rs` | returns that attestation document |
| `POST /v4/close` | `api/close.rs` | begins its planned end: it takes no new call that uses a credential and no new authorization, and finishes the ones in progress |

The backend makes these calls about delegations and records, and the roles `call` and
`reserve` take them:

| Call | Module | What the node does |
| --- | --- | --- |
| `POST /v4/log-store/credentials` | `api/credentials.rs` | takes the credentials its requests to the log store are signed with (the host program sends them). They are values of the operator and give access to the buckets only |
| `POST /v4/challenge` | `api/challenge.rs` | gives out a fresh challenge for one command |
| `POST /v4/commands` | `api/commands.rs` | takes the commands of a device (`renew`, `set`, `off`, `deposit`) and answers each with a reply it signs. Only a command sealed to this node, signed with the account signing key and carrying a challenge of this node is taken, once |
| `POST /v4/delegations/query` | `api/delegations.rs` | says for each key of an account whether its delegation is in the memory of this node |
| `POST /v4/log/list` | `api/log_list.rs` | reads the names of the records of a key from the log store and signs the list, for a request the device signed |
| `POST /v4/transfer/give`, `POST /v4/transfer/take` | `api/transfer.rs` | hands delegations to a node it verified, sealed to that node, and takes delegations from a node it verified |
| `POST /v4/fill/complete` | `api/transfer.rs` | is told that it took over the delegations of its accounts, and from then on is ready |
| `POST /v4/vault/discard` | `vault/discard.rs` | drops a one-time value from its memory |

The backend makes these calls for connections and the vault. Each of them uses a credential, or
makes one:

| Call | Role | Module | What the node does |
| --- | --- | --- | --- |
| `POST /v4/definitions` | `call` | `api/definitions.rs` | takes the provider definitions of a definition release, after it verified the proof and the operator signature of that release |
| `POST /v4/oauth/begin` | `call` | `api/oauth.rs` | begins an authorization at a provider: it makes the PKCE secret, keeps it in its memory, and signs the address the user's browser is to open |
| `POST /v4/oauth/complete` | `call` | `api/oauth.rs` | exchanges the authorization code for tokens at the token address of the provider, with the secret only this node holds, and makes the credential record |
| `POST /v4/oauth/merge` | `call` | `api/oauth.rs` | makes a record that carries the refresh token of an earlier record of the same key and provider, for a provider that issued none at a repeated authorization |
| `POST /v4/refresh` | `call` | `api/refresh.rs` | refreshes the tokens of a record at the provider and makes the record again |
| `POST /v4/revoke` | `call` | `api/revoke.rs` | asks the provider to revoke the tokens of a record |
| `POST /v4/forward`, `POST /v4/forward/batch` | `call` | `api/forward.rs`, `api/forward_batch.rs` | sends the request of the caller, with the token of a record, to an address the provider definitions name for that provider, and returns the response after it searched the response for the token |
| `POST /v4/mail/verify`, `POST /v4/mail/read`, `POST /v4/mail/submit` | `call` | `api/mail.rs` | signs in to the mail service with the mail app password of a record, at the addresses of that service in the node source, and verifies the sign-in, reads mail or submits a mail |
| `POST /v4/store` | `call` | `vault/store.rs` | encrypts a value the operator domain handed it under the user key and makes a credential record of it |
| `POST /v4/vault/release` | `call` | `vault/release.rs` | hands out one value that is typed into a web page, or one code computed from a TOTP seed, sealed to a key the caller named for that call |
| `POST /v4/vault/handoff` | `call` | `vault/handoff.rs` | seals one vault value, with the one request it is for, to a verified node of the role `send` |
| `POST /v4/vault/send` | `send` | `vault/send.rs` | opens such a seal, writes the value into its place of that request, and sends the request to the host the value is bound to |

A node answers a call its role does not take with `not_allowed`, before it reads the body.

## What holds for every call that uses a credential

- **The delegation.** The node opens and makes a credential record only while it holds the
  delegation of the key the record names: a user key a device handed it, whose deadline has
  not passed, and whose setting in the credential log is on. It reads the setting of the
  delegation from the log store before it uses the key. A call for a key without a delegation
  at this node is answered with `delegation_absent`.
- **The record first.** Before the node sends a request with a token, refreshes or revokes a
  token, connects to a mail service, hands out a vault value or a TOTP code, makes a credential
  record or takes a one-time value, it writes the record of that event to the log store and
  waits for the store to confirm the write. A write that is not confirmed ends the call
  without the use. So a record can exist for a use that then failed, and a use cannot exist
  without a record.
- **What the record states.** What the node verified itself: the time, the kind of the event,
  the provider, and the address the credential went to. A text the caller supplies about what
  the call is for is recorded as a statement of the operator, apart from those values.
- **The address.** The caller does not choose where a credential goes. A token goes to the
  addresses the provider definitions name, a mail app password to the addresses in the node
  source, and a vault value to the host it is bound to.
- **The response.** Before the node returns a response of a provider, of a host or of a mail
  service, it searches the response for the credential the call used, in the forms a server
  commonly writes it in, and withholds a response that holds it (`response_withheld`).
- **The plaintext.** No answer of a call holds an OAuth token, a mail app password or a TOTP
  seed. The types of every answer are in `enclave/src/api/responses.rs`, and the type that
  holds a secret cannot be serialized.
- **Removal does not wait.** When the user turns a delegation off, the node drops the user key
  before the record of that event is confirmed. A value is never kept longer in order to
  record that it was dropped.

## What the source is written to show

A reader should be able to check that a secret leaves a node only by the cases the design
names. The source keeps to these rules for that:

- A secret (a user key, a log name key, a private key of the node, the plaintext of a
  credential, a PKCE secret) lives in the type `Secret` or `NodeKeys` of `protocol/src/secret.rs`.
  The types cannot be serialized or formatted, print a fixed text in debug output, and are
  overwritten with zeros when dropped. `NodeKeys` offers the operations that use the two
  private keys of a node and no function that returns them.
- The bytes of a secret are read through the method `expose_secret` only. Every function that
  calls it is listed in `egress/secret-access.tsv` with what it does with what it read: one of
  the cases a secret leaves a node by, or a computation inside the node. `scripts/secret-access.sh
  --check` compares the list with the source and runs in the checks of every change and of
  every release.
- Every crate declares `#![forbid(unsafe_code)]`. The node program, the host program and the
  `protocol` crate use no `unwrap`, `expect`, `panic!` or indexing that can fail outside tests,
  and a panic while one call is handled ends the connection of that call and not the node.
- The node program writes nothing that came from a call to its standard output or standard
  error.
