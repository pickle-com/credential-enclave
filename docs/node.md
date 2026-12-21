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

The delegation of an account is at three nodes: one of each of the pools `call-a`, `call-b` and
`reserve`, which are in different availability zones. A node that boots takes the delegations
of its accounts over from the nodes of the other pools before it takes calls, so a delegation
outlasts the replacement of a node. A node hands a delegation only to a node that passes the
verification a device makes.

## The calls

The host program makes these calls, and every role takes them:

| Call | Module | What the node does |
| --- | --- | --- |
| `GET /v4/health` | `api/health.rs` | states its identifier, its release, its env and role, whether it booted, is ready and is closing, its counts, and the memory and the CPU time of the kernel it runs in. Nothing of an account is in the answer |
| `POST /v4/boot` | `api/boot.rs` | takes its boot values once: the env, the role, the log store and the number of calls it handles at once. It writes its binding (the two public keys of the key pairs it made when its process started, and those values) and has its Nitro Secure Module make the attestation document with that binding |
| `GET /v4/attestation` | `api/attestation.rs` | returns that attestation document |
| `POST /v4/close` | `api/close.rs` | begins its planned end: it takes no new call that uses a credential and no new authorization, and finishes the ones in progress |

The backend makes these calls about delegations and records, and every role takes them:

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
| `POST /v4/definitions` | `call` | `api/definitions.rs` | takes the provider definitions of a definition release, after it verified the proof and the operator signature of that release, and the openings of the hidden definitions of that release |
| `POST /v4/oauth/begin` | `call` | `api/oauth.rs` | begins an authorization at a provider: it makes the PKCE secret, keeps it in its memory, and signs the address the user's browser is to open |
| `POST /v4/oauth/complete` | `call` | `api/oauth.rs` | exchanges the authorization code for tokens at the token address of the provider, with the secret only this node holds, and makes the credential record |
| `POST /v4/oauth/merge` | `call` | `api/oauth.rs` | makes a record that carries the refresh token of an earlier record of the same key and provider, for a provider that issued none at a repeated authorization |
| `POST /v4/refresh` | `call` | `api/refresh.rs` | refreshes the tokens of a record at the provider and makes the record again |
| `POST /v4/revoke` | `call` | `api/revoke.rs` | asks the provider to revoke the tokens of a record |
| `POST /v4/forward`, `POST /v4/forward/batch` | `call` | `api/forward.rs`, `api/forward_batch.rs` | sends the request of the caller, with the token of a record, to an address the provider definitions name for that provider, and returns the response after it searched the response for the token |
| `POST /v4/mail/verify`, `POST /v4/mail/read`, `POST /v4/mail/submit` | `call` | `api/mail.rs` | signs in to the mail service with the mail app password of a record, at the addresses of that service in the node source, and verifies the sign-in, reads mail or submits a mail |
| `POST /v4/store` | `call` | `vault/store.rs` | encrypts a value the operator domain handed it under the user key and makes a credential record of it |
| `POST /v4/vault/release` | `call` | `vault/release.rs` | hands out one vault value for the origin the caller states (a web page, a phone call or a command), or one code computed from a TOTP seed, sealed to a key the caller named for that call |

A node answers a call its role does not take with `not_allowed`, before it reads the body.

## The request and the answer of each call

The body of a request and of an answer is one JSON object, unless a frame is named. `{...}`
stands for a credential record ([protocol.md](protocol.md)), and `context` is the text the
caller states about what the call is for. `log_item` in an answer is the name of the record of
the credential log the node stored for that call.

A call is HTTP/1.1 with a path that begins with `/v4/`. Success is the status 200. A call that
fails answers with one of the statuses below and the body
`{"code":"<code>","message":"...","used":false}`. `message` is a fixed text of the source and
holds no value of the call. `used` is false when the node let no byte that carries the
credential out of the node in that call, and true when it began to send a request that carries
it: a caller sends a call on to another node only when `used` is false.

| Status | Codes |
| --- | --- |
| 400 | `invalid_request`, `unsupported_version`, `bad_challenge`, `bad_signature`, `user_mismatch`, `wrong_node`, `open_failed`, `bad_period` |
| 403 | `not_allowed`, `peer_unverified` |
| 404 | `provider_unknown`, `state_unknown`, `definitions_unknown` |
| 409 | `delegation_absent`, `key_mismatch`, `setting_changed`, `one_time_absent` |
| 413 | `too_large` |
| 422 | `record_invalid` |
| 429 | `account_limit` |
| 500 | `internal` |
| 502 | `exchange_failed`, `refresh_failed`, `provider_unreachable`, `response_withheld`, `outcome_unknown` |
| 503 | `not_booted`, `closing`, `log_store_unavailable`, `capacity_unavailable` |
| 504 | `timeout` |

`delegation_absent` says that this node holds no valid delegation of that key. It does not say
that no node holds one.

```text
GET  /v4/health
     -> {"node":"<node>","release":"v3.0.0","platform":"nitro","booted":true,"env":"prod","role":"call",
         "capabilities":["hidden_definitions"],"closing":false,"credentials_expires_ms":0,
         "filled":true,"ready":true,"started_ms":0,"time_ms":0,"slots":256,"slots_in_use":0,
         "delegations":0,"pending_authorizations":0,"lingering_connections":0,"counts":{...},
         "memory":{...},"cpu":{"user_ms":0,"system_ms":0,"idle_ms":0}}

POST /v4/boot
     {"env":"prod","role":"call","log":{"name":"...","region":"us-west-2","account":"...","buckets":1024},
      "slots":256}
     -> {"node":"<node>","binding":"<b64u of the binding>"}

GET  /v4/attestation
     -> {"v":4,"platform":"nitro","node":"<node>","release":"v3.0.0","document":"<b64u of the document>"}

POST /v4/log-store/credentials
     {"access_key_id":"...","secret_access_key":"...","session_token":"...","expires_ms":0}
     -> {"credentials_expires_ms":0}

POST /v4/close
     {} -> {"closing":true,"slots_in_use":0,"pending_authorizations":0}

POST /v4/challenge
     {} -> {"challenge":"<b64u of 16 random bytes of the node>"}

POST /v4/commands
     {"user_id":"<the account the backend found for the login>","envelope":<envelope of a command>}
     -> {"reply":{"body":"...","sig":"..."}}

POST /v4/delegations/query
     {"user_id":"...","key_ids":["..."]}
     -> {"delegations":[{"key_id":"...","present":true,"deadline_ms":0}],"time_ms":0}

POST /v4/log/list
     {"request":{"body":"...","sig":"..."}} -> {"statement":{"body":"...","sig":"..."}}

POST /v4/transfer/give
     {"to":<verification material of the receiving node>,
      "select":{"pool":"reserve","ordinal":3,"count":17,"after":"<key_id, or the empty string>"}}
     {"to":<verification material of the receiving node>,"select":{"key_id":"..."}}
     -> {"envelope":<envelope of a transfer, or null>,"delegations":n,"next":"<key_id>" or null}

POST /v4/transfer/take
     {"from":<verification material of the giving node>,"envelope":<envelope of a transfer>}
     -> {"taken":n,"kept":n}

POST /v4/fill/complete
     {} -> {"filled":true}

POST /v4/definitions
     {"definitions":"<b64u of the definition bytes>","proof":<proof of that definition release>,
      "operator_signature":<its operator signature>,
      "openings":["<b64u of the bytes of an opening>"]}
     -> {"definitions_sha256":"<64 hex characters>","release":"definitions-v7","providers":["..."]}

POST /v4/oauth/begin
     {"user_id":"...","key_id":"...","definitions_sha256":"...","provider":"google_workspace",
      "client":{"client_id":"...","redirect_uri":"https://...","publishable_key":""},
      "params":{"scope":"..."},"operator_state":"..."}
     -> {"authorization_url":"https://...","state":"...","statement":{"body":"...","sig":"..."},"expires_ms":n}

POST /v4/oauth/complete
     {"user_id":"...","state":"...","code":"...",
      "client":{"client_id":"...","client_secret":"...","redirect_uri":"...","publishable_key":""},
      "context":"..."}
     -> {"record":{...},"public":{...},"log_item":"..."}

POST /v4/oauth/merge
     {"user_id":"...","record":{...},"previous":{...},"definitions_sha256":"...","context":"..."}
     -> {"record":{...},"public":{...},"log_item":"..."}

POST /v4/refresh
     {"user_id":"...","record":{...},"definitions_sha256":"...",
      "client":{"client_id":"...","client_secret":"...","publishable_key":""},"context":"..."}
     -> {"record":{...},"public":{...},"log_item":"..."}

POST /v4/revoke
     {"user_id":"...","record":{...},"definitions_sha256":"...",
      "client":{"client_id":"...","client_secret":"...","publishable_key":""},"context":"..."}
     -> {"revoked":true,"log_item":"..."}

POST /v4/store
     {"user_id":"...","key_id":"...","kind":"vault_password","value":"...","context":"..."}
     {"user_id":"...","key_id":"...","kind":"vault_secret","name":"OPENAI_API_KEY",
      "sites":"any","value":"...","context":"..."}
     {"user_id":"...","key_id":"...","kind":"app_password","username":"...","password":"...","context":"..."}
     -> {"record":{...},"log_item":"..."}

POST /v4/vault/release
     {"user_id":"...","record":{...},"field":"password","origin":"https://host",
      "seal_to":"<b64u of 32 bytes>","context":"..."}
     {"user_id":"...","record":{...},"field":"value","origin":"shell",
      "seal_to":"<b64u of 32 bytes>","context":"..."}
     {"user_id":"...","one_time":{"key_id":"...","id":"..."},"field":"value","origin":"tel:+8215881234",
      "seal_to":"<b64u of 32 bytes>","context":"..."}
     -> {"sealed":{"enc":"<b64u of 32 bytes>","ct":"<b64u>"},"log_item":"..."}

POST /v4/vault/discard
     {"user_id":"...","key_id":"...","ids":["..."],"context":"..."}
     -> {"discarded":1,"log_item":"..."}
```

`public` in an answer of the OAuth calls holds the parts of the token response the provider
definitions name as public (the granted scope, the lifetime of the access token and the like).
The tokens themselves are in `record`, encrypted.

`capabilities` in the answer of `health` names what the node release of that node added to
these calls. A caller chooses what it does by a name of this list, not by the name of a
release. A node that states `hidden_definitions` reads definition bytes with an entry whose
value is `null`, takes openings, and handles the calls of hidden definitions
([protocol.md](protocol.md)).

`cpu` in the answer of `health` is the CPU time of the kernel the node runs in, from the first
line of `/proc/stat`: the time in user mode, in kernel mode and idle, in milliseconds since that
kernel booted, of all its processors together. In an enclave that kernel runs the node and
nothing else, so the first two are the CPU time the vCPUs of the enclave spent: the operator
sizes a pool of nodes from their rate against the rate of calls. They are sums over everything
the kernel ran. No call, account or key has a value of its own in them, and they move in steps
of one clock tick of the kernel. `cpu` is `null` where the kernel exposes no CPU time. The host
program writes the three times as the counters `credential_enclave_cpu_user_seconds_total`,
`credential_enclave_cpu_system_seconds_total` and `credential_enclave_cpu_idle_seconds_total`.

`openings` of `definitions` is optional: the openings of hidden definitions of that release. A
node takes an opening only when its name is an entry of those definition bytes and it keeps
the rules of an opening, and one opening that fails refuses every opening of the request
(`not_allowed`). The openings of a request add to the ones the node already holds for that
release. `providers` in the answer names the definitions the node handles a call by: the ones
whose text is in the bytes, and the hidden ones it holds the opening of. A call that names a
hidden definition of a release the node holds without that opening is answered with
`definitions_unknown`, and the caller gives the release again with its openings. A call under a
hidden definition has the body and the answer of the same call under any other definition.

**Calls with a frame.** `forward`, `forward/batch` and the mail calls carry a body of bytes
beside their JSON, in a frame:

```text
frame  = meta_len (unsigned 32-bit, big-endian) || meta (a UTF-8 JSON object of meta_len bytes) || payload (the rest)
         Content-Type: application/vnd.pickle.frame

stream = meta_len || meta || part ... || end
part   = part_len (unsigned 32-bit, big-endian, 1 to 1,048,576) || part_len bytes
end    = 0 (unsigned 32-bit) || the end record (a UTF-8 JSON object, the rest)
         Content-Type: application/vnd.pickle.stream
```

```text
POST /v4/forward
     meta of the request: {"user_id":"...","record":{...},"definitions_sha256":"...","method":"GET",
                           "url":"https://host/path?query","headers":[["name","value"]],"context":"...",
                           "timeout_ms":30000,"stream":false}
     payload of the request: the body of the request to the provider
     meta of the answer:  {"status":200,"headers":[["name","value"]],"log_item":"..."}
     end record of a stream: {"complete":true}, or {"complete":false,"code":"response_withheld","message":"..."}

POST /v4/forward/batch
     meta of the request: {"user_id":"...","record":{...},"definitions_sha256":"...","context":"...",
                           "timeout_ms":30000,
                           "requests":[{"method":"GET","url":"https://host/path?query",
                                        "headers":[["name","value"]],"body_bytes":0}]}
     meta of the answer:  {"results":[{"status":200,"headers":[["name","value"]],"body_bytes":0},
                                      {"error":"timeout","used":true}],"log_item":"..."}

POST /v4/mail/verify, POST /v4/mail/read, POST /v4/mail/submit
     meta of the request: {"user_id":"...","record":{...},"context":"...","request":{...}}
     meta of the answer:  {"result":"ok","log_item":"..."}
```

The mail calls take a record of kind `app_password`. `request` and the payload of the answer
are:

| Call | `request` | What the node does | Payload of the answer |
| --- | --- | --- | --- |
| `mail/verify` | `{}` | signs in to IMAP and to SMTP with the mail app password, one after the other | `{"identity":"<the address of the account>"}` |
| `mail/read` | `{"action":"folders"}` | reads the names of the mailboxes | `{"folders":[{"name":"INBOX"}]}` |
| `mail/read` | `{"action":"search","mailbox":"INBOX","uid_validity":n,"before_uid":n,"from":"...","subject":"...","since":"YYYY-MM-DD","limit":20}` | finds the messages that match, from the highest UID down, and reads the UID, the size and the headers of each | `{"uid_validity":n,"messages":[{"uid":n,"size":n,"headers":"<b64u>"}],"next_uid":n}` |
| `mail/read` | `{"action":"read","mailbox":"INBOX","uid_validity":n,"uid":n}` | reads one message | the bytes of the message (`message/rfc822`) |
| `mail/submit` | `{"recipients":["a@b.example"]}`, with the bytes of the message as the payload | submits the message | none |

## What holds for every call that uses a credential

- **The delegation.** The node opens and makes a credential record only while it holds the
  delegation of the key the record names: a user key a device handed it, whose deadline has
  not passed, and whose setting in the credential log is on. It reads the setting of the
  delegation from the log store before every use of the key: the names of the setting records
  of the key, or, for a delegation whose device stated that every node of its account marks a
  change of a setting, the id of the latest version of the change marker of the key, by which
  the node learns whether to list those names again ([protocol.md](protocol.md)). A call for a
  key without a delegation at this node is answered with `delegation_absent`.
- **The record first.** Before the node sends a request with a token, refreshes or revokes a
  token, connects to a mail service, hands out a vault value or a TOTP code, makes a credential
  record or takes a one-time value, it writes the record of that event to the log store and
  waits for the store to confirm the write. A write that is not confirmed ends the call
  without the use. So a record can exist for a use that then failed, and a use cannot exist
  without a record. A call that stored its record and then ends without the credential, because
  the setting of the key is not on or could not be read, writes one more record that says so:
  an event `no_<kind>` for every event of the first one. A device shows neither of the two.
- **What the record states.** What the node verified itself: the time, the kind of the event,
  the provider, and the address the credential went to. A text the caller supplies about what
  the call is for is recorded as a statement of the operator, apart from those values.
- **The address.** The caller does not choose where a token or a mail app password goes. A
  token goes to the addresses the provider definitions name, and a mail app password to the
  addresses in the node source.
- **The origin.** A vault value is handed out to the caller, for the origin the caller states:
  the web page it is typed into, the phone call it is pressed on, or a command. The node
  writes that origin into the record of the use, and hands out a value its user bound to
  listed places only for an origin among them ([protocol.md](protocol.md)).
- **The response.** Before the node returns a response of a provider or of a mail service, it
  searches the response for the credential the call used, in the forms a server commonly
  writes it in, and withholds a response that holds it (`response_withheld`).
- **The plaintext.** No answer of a call holds an OAuth token, a mail app password or a TOTP
  seed. The types of every answer are in `enclave/src/api/responses.rs`, and the type that
  holds a secret cannot be serialized.
- **Removal does not wait.** When the user turns a delegation off, the node drops the user key
  before the record of that event is confirmed. A value is never kept longer in order to
  record that it was dropped.
- **A turning off reaches every node.** A node whose binding states a marking rule answers an
  off command with `ok` only after the `off` stands in both buckets of the key and the node
  wrote a new version of the change marker of the key behind its reading. So a node the command
  did not reach reads that `off` before its next use of the key, whichever of the two it reads:
  the names of the setting records or the change marker. A device takes a turning off as
  confirmed by the reply of such a node alone ([protocol.md](protocol.md)).
- **A turning off is not undone by an earlier command.** Such a node answers an off command
  with `ok` only for an `off` it recorded for that command, with a generation above the setting
  that comes first among the records it read, whether that setting is `on` or `off`, and of the
  upper half of the generations, above every first `on` of a key. A set command turns a
  delegation on only from the setting its screen showed. So a set command that was made before
  the off command, and its record, do not turn the delegation on after that reply, however
  long the operator domain held them back. A key whose setting is `off` already and that holds
  3,000 setting records gets no further `off`: the node answers such an off command with
  `account_limit`, which confirms nothing ([protocol.md](protocol.md)).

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
