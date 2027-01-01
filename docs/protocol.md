# The formats

This document states the formats and computations that more than one component has to compute
alike: the node program, the secure program on the device, the backend and the verification
tool. The Rust crate `protocol/` is their reference implementation. The node program and
`credential-enclave-verify` call its functions, the secure program (JavaScript) and the backend
(Python) implement the same computations, and all of them are compared with the inputs and
expected outputs of `protocol/vectors.json`, which `cargo run -p credential-enclave-protocol
--bin vectors` writes.

Each section names the module of `protocol/src/` that implements it. The module is the complete
statement of a format, with every bound and every refusal. No function of the crate performs
input or output or reads a clock: random bytes and times are arguments.

Notation: `b64u` is base64url without padding, `hex` is lower-case hexadecimal, `||` joins
bytes, and a JSON text is written without whitespace, in the key order shown. The format number
of everything below is 4 (`"v":4`), except the credential record, whose form is 1.

## Keys (`keys.rs`)

```text
master key MK            = 32 random bytes (the secure program makes them on the device)

account signing seed     = HKDF(ikm = MK, salt = none, info = "pickle.secure.v1.sign", 32)
                           -> Ed25519 key pair, public key sign_pk
log decryption private   = HKDF(ikm = MK, salt = none, info = "pickle.secure.v1.log", 32)
                           -> X25519 private key, public key log_pk
user key UK              = HKDF(ikm = MK, salt = none, info = "pickle.secure.v1.user-key", 32)
key_id                   = hex(the first 8 bytes of SHA-256(sign_pk))                (16 characters)

record key               = HKDF(ikm = UK, salt = the 16 bytes of the record id,
                                info = "pickle.secure.v1.record", 32)
log name key NK          = HKDF(ikm = UK, salt = none, info = "pickle.secure.v4.log-name", 32)

app key root             = HKDF(ikm = MK, salt = none, info = "pickle.secure.v1.app-key-root", 32)
account identity key     = the Ed25519 public key of the seed
                           HKDF(ikm = app key root, salt = none,
                                info = "pickle.app-key.v1.account-identity", 32)

node identifier          = b64u(node signing public key)                             (43 characters)
```

HKDF is HKDF-SHA256 (RFC 5869), and "salt = none" is the salt of length zero. A node never
receives the master key. It receives the user key and the two public keys (`sign_pk`, `log_pk`)
from the device.

The app key root is the one value derived from the master key that the secure program hands to
the native code of the app (the bridge operation `appKeyRoot`, `secure-program/src/app_key_root.js`).
The keys an app keeps on the devices of an account alone come from it: every device that holds the
master key computes the same root. The root goes to no request, to no node, to no stored value of
the program and to no value an ordinary screen reads, and an HKDF output under another info gives
neither the master key nor the other values above. With the root the program hands the account
identity key and a proof that the account uses it: the Ed25519 signature of the account signing
key over `"pickle.app-key.v1.account-identity-key\n" || user_id || "\n" || b64u(account identity key)`.
The backend lists that key for an account only when the proof verifies under the `sign_pk`
registered on the account. A node receives neither the root nor a key derived from it.

A node makes two key pairs when its process starts, inside the enclave: an Ed25519 signing key
and an X25519 sealing key. Both live as long as the node process.

Encryption that only its recipient opens is HPKE (RFC 9180) in base mode, one message per seal,
with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305 (`seal.rs`). A seal is `enc`
(32 bytes) and `ct` (the ciphertext with its 16-byte tag). Every use has an `info` and an `aad`
of its own.

## The credential record (`record.rs`)

One credential, encrypted under a key derived from the user key. Records are stored in the
operator domain.

```text
record = JSON {"v":1,"id":<id>,"user_id":"...","key_id":"...","custody":"enclave","kind":"...",
               "provider":"...","nonce":b64u(12 bytes),"ct":b64u}
id     = b64u(16 random bytes)                                                  (22 characters)
aad    = UTF-8("pickle.secure.v1.record\n1\n" + id + "\n" + user_id + "\n" + key_id + "\n"
               + custody + "\n" + kind + "\n" + provider)
ct     = ChaCha20-Poly1305(record key, nonce, aad, plaintext)   (ciphertext, then the 16-byte tag)
```

The AAD binds the `id`, the account, the `key_id`, the kind and the provider to the ciphertext,
so the operator domain cannot have a record used as the record of another account or provider.
A plaintext is at most 65,536 bytes.

| kind | provider | plaintext (UTF-8 JSON) | made by |
| --- | --- | --- | --- |
| `oauth` | the name of a provider definition that is not a hidden definition | `{"token":{token object},"obtained_ms":n}`, with `"client_id"` for a provider whose definition has the client `dynamic` | a node, from a token response it received itself |
| `oauth_imported` | the name of a provider definition that is not a hidden definition | as `oauth` | no component makes a new record of this kind. A refresh writes one again under the same kind |
| `oauth_hidden` | the name of a hidden definition (see "Hidden definitions" below) | as `oauth` | a node, from a token response it received itself under that hidden definition |
| `app_password` | `naver_mail` | `{"username":"...","password":"..."}` | the secure program, or a node from a value the operator domain gave it |
| `vault_password` | `vault` | `{"value":"..."}`, with `"source":"operator"` when a node made it | the secure program, or a node from a value the operator domain gave it |
| `vault_totp` | `vault` | `{"value":"<the seed in base32>"}` | the secure program |
| `vault_card` | `vault` | `{"number":"...","cvc":"..."}` | the secure program |
| `vault_secret` | `vault` | the plaintext of a named secret (below) | the secure program, or a node from a value the operator domain gave it |

## The binding and the log store of an env (`binding.rs`)

The binding is the value a node puts into its attestation document.

```text
binding = UTF-8(JSON {"v":4,"sign":b64u(node signing public key),"seal":b64u(node sealing public key),
                      "env":"prod","role":"call",
                      "log":{"name":"...","region":"...","account":"...","buckets":n},"format":4,
                      "mark":1})
```

`env` (`prod`, `dev` or `alpha`), `role` (`call` or `reserve`) and `log` are the values
a node received at boot, and `format` is the format number of the credential log in the source
of the node program. `mark` is the number of the rule by which the node marks a change of a
setting in the log store (the marking rule 1 of "The credential log" below). A binding without
`mark` states no such rule: it is the binding of a node of a release up to `v3.3.0`. A node does
not change its binding after boot, and a reader of a binding passes over the keys it does not
know.

| Key of `log` | Form |
| --- | --- |
| `name` | 3 to 58 characters: lower-case letters, digits and `-`, neither first nor last a `-` |
| `region` | the form of an AWS region name |
| `account` | 12 decimal digits: the AWS account that owns the buckets |
| `buckets` | an integer from 1 to 10,000 |

A log store has two buckets of every number `i` below `buckets`:

```text
numbered bucket i = name + "-" + (i in four decimal digits)
h8                = the first 8 characters of hex(SHA-256(UTF-8("pickle.secure.v4.log-bucket-name\n" + numbered bucket i)))
hashed bucket i   = h8 + "-" + numbered bucket i
```

The records of a key are in the two buckets whose number is the first 4 bytes of
`SHA-256(UTF-8("pickle.secure.v4.log-bucket\n" + key_id))` as a big-endian unsigned integer,
modulo `buckets`. The id of the account is not part of it. The name of a record is the same in
both.

Amazon S3 limits the requests of buckets whose names lie next to each other in the order of
names together. The numbered buckets of one log store differ in their last characters only and
share one such limit. The hash stands in front of the name of a hashed bucket, so the hashed
buckets of one log store lie apart in that order and each takes its requests by itself. A node
takes no log store whose name is longer than 49 characters: the name of a hashed bucket is 14
characters longer, and Amazon S3 allows 63.

A node writes the record of the events of a call to the hashed bucket of the key. It writes a
setting record to both buckets, as one object of one name and one content: to the hashed bucket
first, and to the numbered bucket once the hashed bucket confirmed it, so no setting record a
node from `v3.1.0` on makes stands in the numbered bucket alone. A node whose binding states the
marking rule 1 writes two objects without content to the hashed bucket before the record, each
once the store confirmed the one before: the notice of the record, and a new version of the
change marker of the key ("The credential log" below). A setting record one of the two buckets
did not confirm is no record its command wrote. A node that handles a command and finds the
setting of the key stated in one of the two buckets only writes one more record of that setting
to the other.

A node of the releases up to `v3.0.3` writes and reads the numbered bucket alone. So a node
reads the names of the records of a key from both buckets and takes them together: the list a
device asks for, and the setting a command or a transfer reads, hold every record, wherever a
node wrote it.

A call reads the setting of its key from both buckets too, until the node found, for the
delegation it holds, that the hashed bucket states the setting by itself: it read both buckets
and the setting that comes first among the records of both is the one that comes first among the
records of the hashed bucket. From then on the calls of that delegation read the hashed bucket
alone. Every node from `v3.1.0` on writes a setting record to the hashed bucket before it writes
it to the numbered one, so no record that such a node makes later stands in the numbered bucket
alone.

A call and a renew command read the setting in one more way: by the change marker of the key
("The credential log" below). A node reads that way only for a delegation whose device stated,
in its last renew or set command to that node, that every node the backend named for the
command passed its verification with a binding that states a marking rule (`peers_mark`,
"Commands and replies" below).

A node of a release without the marking rule records a setting where a call of another node may
not read it before the deadline of its delegation: a node up to `v3.0.3` writes the numbered
bucket alone, and no node up to `v3.3.0` adds a version to the change marker. Which release a
node of an env runs is a choice of the operator, so a device does not rely on it: the secure
program takes a change the user made to the setting (a turning on, a change of the period, a
turning off) as confirmed only by the reply of a node whose binding states a marking rule. Such
a node answers `ok` only after the setting stands in both buckets of the key and it wrote a new
version of the change marker behind its reading, so every node reads that setting before its
next use of the key.

## The attestation document and the verification of a node (`attestation.rs`, `verification.rs`)

The attestation document of a node is the document its Nitro Secure Module made once, when the
node finished booting, with the binding as its `user_data`. It shows that the private keys of
the two public keys of the binding were made inside the enclave of the measurement the document
states. The verification checks the COSE signature, the certificate chain up to a Nitro root of
`protocol/trust/` at the time the document states, that the enclave does not run in debug mode
(no PCR of the measurement is all zero), and the form of the binding.

The **verification material** of a node is what the operator domain carries to a verifier:

```json
{"document": "<b64u of the attestation document>", "proof": {the proof of its node release},
 "operator_signature": {the operator signature of that node release}}
```

A node passes only when every condition holds:

| Condition | What is checked |
| --- | --- |
| attestation | the document passes the verification above |
| proof | the proof verifies for the kind `node`, and `pcr0`, `pcr1` and `pcr2` of its release statement are the measurement of the document |
| operator signature | the operator signature verifies for that release statement and the env of the verifier |
| placement | `env`, `log` and `format` of the binding are those of the verifier |

A device hands a user key to a node, and a node hands a delegation to another node, only after
this verification. The conditions are the same on both ways. What is carried proves itself, so
a verifier does not trust who carried it.

## Releases (`release.rs`)

**The release statement** is a JSON object. A reader passes over other keys.

| release | `kind` | further keys | form of the tag |
| --- | --- | --- | --- |
| node release | `node` | `release`, `git_commit` (40 hex characters), `pcr0`, `pcr1`, `pcr2` (96 hex characters each, none all zero), `inputs` (not read by a verification) | `v{digits}.{digits}.{digits}`, or that followed by `-rc.{digits}` |
| program release | `program` | `release`, `git_commit`, `version` (an integer), `sha256` (64 hex characters) | `secure-program-v{version}` |
| definition release | `definitions` | `release`, `git_commit`, `sha256` | `definitions-v{digits}` |

**The proof** is the Sigstore bundle GitHub writes for an attestation of the statement:

```text
proof = {"verificationMaterial": {
           "certificate": {"rawBytes": "<standard base64 of the DER of the certificate>"},
           "tlogEntries": [{
             "logIndex": <number>, "logId": {"keyId": "<standard base64 of the 32-byte log identifier>"},
             "integratedTime": <number>,
             "inclusionPromise": {"signedEntryTimestamp": "<standard base64>"},
             "inclusionProof": {"logIndex": <number>, "treeSize": <number>, "rootHash": "<standard base64>",
                                "hashes": ["<standard base64>", ...],
                                "checkpoint": {"envelope": "<the text of the checkpoint>"}},
             "canonicalizedBody": "<standard base64 of the body of the entry>"}]},
         "dsseEnvelope": {"payload": "<standard base64 of the in-toto statement>",
                          "payloadType": "application/vnd.in-toto+json",
                          "signatures": [{"sig": "<standard base64>"}]}}
```

`verify_proof` takes a proof, the kind it expects and the values of `protocol/trust/`, and
returns the verified release statement. It sends no request and reads no clock: the time a
certificate is valid at is the time the transparency log took the entry. It makes the checks in
this order and ends at the first that fails.

| Check | Rule |
| --- | --- |
| 1. the form of the bundle | A JSON object of at most 65,536 bytes written without whitespace and at most 32 arrays and objects inside one another, with the members shown above. `tlogEntries` and `signatures` have one element each |
| 2. the release statement | `payloadType` is `application/vnd.in-toto+json`. The payload is an in-toto statement whose `predicateType` is `https://pickle.com/credential-enclave/statement/v4` and whose `predicate` is a release statement of the expected kind, with `release` in the form of the tag of that kind. The `subject` of the in-toto statement is not read |
| 3. the time of the entry | `integratedTime` is a number: the time the log took the entry, in seconds |
| 4. the certificate chain | The certificate was issued by the intermediate certificate of a certificate authority of the trust (ECDSA with SHA-256 or SHA-384), and the certificate, the intermediate and the root are valid at the time of check 3. The certificate is not a certificate of a certificate authority |
| 5. where the run began | The certificate states every value of the table below |
| 6. the signature of the statement | `sig` is the ECDSA P-256 SHA-256 signature (ASN.1 DER) of the key of the certificate over the DSSE pre-authentication encoding of the payload |
| 7. the entry of the log | The entry is an entry of the form Rekor v1 of a transparency log of the trust: its body is a `dsse` entry of version `0.0.1` that states the SHA-256 of the payload, the signature of check 6 and the certificate of check 4. The signed entry timestamp is the signature of the log over the body, the time, the log identifier and the index. The inclusion proof leads from the entry to the root hash (RFC 6962), and the checkpoint states that tree size and root hash with a signature of the log |

The certificate states where the run began in its extensions `1.3.6.1.4.1.57264.1.{number}`:

| Number | What it states | Required value |
| --- | --- | --- |
| 8 | the issuer of the token the certificate was obtained with | `https://token.actions.githubusercontent.com` |
| 12 | the repository of the run | `repository.address` of the trust |
| 13 | the commit that started the run | `git_commit` of the statement |
| 14 | the ref that started the run | `refs/tags/` and `release` of the statement |
| 15 | the identifier of the repository | `repository.id` of the trust |
| 17 | the identifier of the owner of the repository | `repository.owner_id` of the trust |
| 20 | what started the run | `push` |

So a statement that verifies was signed, and left in the public ledger, by a run that the push
of that tag of this repository started, at that commit. A verifier does not ask which workflow
file or job it was: the operator can push a tag with any workflow, so such a check would
guarantee nothing against the operator. What the check does is make every accepted statement
public together with the tag it belongs to.

A value is read in one form only. Standard base64 is the alphabet and padding of RFC 4648
section 4. A "number" of the bundle is an integer from 0 to 2^53 - 1 written as a string of 1
to 16 decimal digits without a leading zero. A JSON object that names a key twice is refused.

The verification does not judge whether a statement is true. Whether the measurement is the
build of the commit is what a person who builds that commit checks ([build.md](build.md)).

**The operator signature** approves one release for one env:

```text
operator_signature = JSON {"v":4,"env":"prod","key":"<key id>","sig":b64u(signature)}

signed bytes = UTF-8("pickle.secure.v4.operator-approval\n" + env + "\n" + kind + "\n" + release + "\n"
                     + git_commit + "\n" + subject + "\n")
subject      = node release: pcr0 + "." + pcr1 + "." + pcr2
               program release: version in decimal + "." + sha256
               definition release: sha256
signature    = ECDSA P-256 SHA-256 (ASN.1 DER)
key id       = hex(the first 8 bytes of SHA-256(the 65 bytes of the uncompressed public point))
```

A verifier builds the signed bytes from the release statement the proof verified, not from what
the signature states, and from its own env. So a signature for one env does not verify in
another. `key` is the identifier of one of the operator keys of the trust. An operator key is a
P-256 key made inside the security chip of a Mac, and each signature needs a person's approval
on that Mac (`operator-sign/`).

**The values a verification starts from** are the files `protocol/trust/trust.json` names. They
are compiled into the node program and the verification tool, so they are tied to the
measurement of a node. The secure program holds the same values in its source.

```json
{"nitro_roots": ["aws-nitro-enclaves-root-g1.der"],
 "certificate_authorities": [{"root": "fulcio-root.pem", "intermediate": "fulcio-intermediate.pem"}],
 "transparency_logs": ["rekor-key.pem"],
 "repository": {"address": "https://github.com/pickle-com/credential-enclave", "id": "1400118248",
                "owner_id": "151645824"},
 "operator_keys": [{"key": "<key id>", "public": "<b64u of the uncompressed public point>"}]}
```

Each list can hold several values, and a verification passes with one of them. When a value is
about to change, a node release and a program release that hold the value in use and the new
value come first.

## Commands and replies (`command.rs`)

A command is what the secure program sends to one node about the delegation of a key.

```text
payload  = UTF-8(JSON command)
signed   = UTF-8(JSON {"payload": b64u(payload),
                       "sig": b64u(Ed25519(account signing key, "pickle.secure.v4.command\n" || payload))})
envelope = JSON {"v":4,"node":"<node>","enc":b64u,"ct":b64u}
           HPKE seal: recipient = the sealing public key of that node,
                      info = UTF-8("pickle.secure.v4.command"), aad = UTF-8(<node>), plaintext = signed
```

The operator domain carries the envelope. It can neither make a command nor read the key inside
one. A command is one of:

```json
{"v":4,"type":"renew","user_id":"...","node":"<node>","challenge":"...","nonce":"...",
 "sign_pk":"...","log_pk":"...","user_key":"..."}
{"v":4,"type":"set","user_id":"...","node":"<node>","challenge":"...","nonce":"...",
 "sign_pk":"...","log_pk":"...","user_key":"...","seen":null,"days":30,"first_gen":1234567890123}
{"v":4,"type":"off","user_id":"...","node":"<node>","challenge":"...","nonce":"...",
 "sign_pk":"...","log_pk":"...","name_key":"...","first_gen":1234567890123}
{"v":4,"type":"deposit","user_id":"...","node":"<node>","challenge":"...","nonce":"...",
 "sign_pk":"...","one_time":{"id":"...","name":"...","sites":["..."],"value":"..."}}
```

`renew` moves the deadline of the delegation, `set` turns the delegation on and sets its period
(1 to 30 days), `off` turns it off, and `deposit` leaves a one-time value with the node. `renew`
and `set` carry the user key. `off` carries the log name key in its place. `challenge` is a
value the node gave out just before: a node takes a command once, and only with a challenge of
its own, so a kept command cannot be delivered later.

A `set` command names the setting the screen of the device showed when the user acted (`seen`,
`null` for a key without a setting record) and sets the generation after that one, or
`first_gen` for a key without a record. A node records it only when the setting it read is the
one named. An `off` command names no setting: a node records `off` whatever the device knew. A
node whose binding states the marking rule 1 records that `off` also where `off` comes first
already, and gives it a generation of the upper half, 2^52 or above: the generation after the
setting that comes first among the records it read when that generation is of the upper half,
and otherwise 2^52 plus half the `first_gen` of the command, rounded down. One off command
gets no record: the one for a key whose setting is `off` already and that holds 3,000 setting
records. A device whose turning off is not confirmed repeats the off command, and a node reads
at most four pages of 1,000 names for the setting of a key: without a bound the repeated
commands of one device would leave the key without use for the 365 days the records stay. The
node writes a new version of the change marker for such a command and answers it with
`account_limit`, which no device takes as a confirmation. So no `set` command
that was made before an off command turns the delegation on once a node of the rule answered
that off command with `ok`. Delivered later, it names a setting that no longer comes first.
And the record of one a node handled before, which reaches the log store later because its
write was held back, is of a generation that is not above that `off`: a `set` command sets the
generation after the setting it names, or a `first_gen` below 2^52, and within one generation
`off` comes before `on`. A node of a release without the marking rule records no `off` where
`off` comes first already, gives an `off` the generation after the setting that comes first,
and the first `off` of a key the `first_gen` of its command.

The `first_gen` of a command is a number its device made at random. Two kinds of commands can
make the first setting record of a key: a `set` command that names no setting, and an `off`
command. A node gives the first `on` of a key the `first_gen` of its `set` command. A node of a
release without the marking rule gives the first `off` of a key the `first_gen` of its off
command, and a node of the marking rule gives that `off` a generation of the upper half, which
is above every first `on` (above). A device makes several such commands for one key: its user
presses turning on once more after a change no node confirmed, a device that moves what its
user set in the structure before the rebuild sends the command of the move again at each read
that finds no setting record, and a device sends an off command again until a node of the
marking rule confirmed it. The connection of a node to the log store passes through the operator
domain, which can hold the write of a record back and let it reach the log store later (a node
takes a command within 300 seconds of its challenge and dates no request that carries a record
more than 60 seconds after it named the record, and Amazon S3 takes a request while its clock is
within 15 minutes of that date). So a device that runs the secure program of version 111 or
later keeps the `first_gen` it made for a key, and carries it in the `set` commands of that key
that name no setting and in the `off` commands of that key while its clock is within 30 days of
the time it made the number. After that it makes another.

Where every first `on` of a key, and every first `off` a node without the marking rule recorded
for it, is of a command that carries one number G, every setting record of the key is an `on`
of the generation G, the `off` of the generation G, or of a generation above G: every other
record a node writes is of the generation after a setting it read, an `off` of the upper half,
or a setting it read, written once more. The record of a first `on` that arrives late is an
`on` of the generation G. It comes before no setting of a generation above G and not before the
`off` of the generation G, and of two records of `on` of one generation the shorter period
comes first. So it lengthens no period and turns on no delegation that is off, however long its
write was held. The record of a first `off` of the generation G that arrives late comes before
every `on` of the generation G, and before no setting of a later generation. A number is not
carried for longer, so that a first record does not get a generation the key had before its
records were deleted at the end of their retention. A device counts the 30 days by its own
clock: a device whose clock shows a time within 30 days of the time it made the number once
more carries that number once more.

A turning off waits for no write of that number. Where a device has to make a number and its
store does not take it, an off command leaves with a number made for that sending alone, and a
`set` command that names no setting does not leave: a turning on the user pressed ends as
failed on the device.

A first turning on a user presses sends two `set` commands, one after the other, on a device
that runs the secure program of version 111 or later. It is a turning on from a screen that
showed no setting: the making of the encryption key, and the turning on of a key without a
setting record. The first command names no setting and carries the number G the device keeps.
Once a node of the marking rule confirmed its `on`, the second command names that `on` and sets
the same period. A node records it only when the setting it read is that `on` of the generation
G, and the record is the same `on` of the generation G + 1. So the second command turns no
delegation on and sets no period the user did not just set. Where the write of that record was
held back and it reaches the log store later, it comes before no `off` and no shorter period
recorded in between: such an `off` is of that generation or of the upper half, a shorter period
set on a screen that showed the first `on` is of that generation, and within one generation
`off` comes before `on` and the shorter period before the longer. It comes before a longer
period set on such a screen in between, and the period is then again the one of the turning on.
The outcome of the turning on is that of the first command: the act of the user ends once that
command is confirmed and does not wait for the reply to the second. One device waits for the
second command all the same. A running program receives a program of a higher version the
backend serves, verifies it and hands it to the app, and the app replaces the running program
with it once no procedure is in progress and no protected screen is open. A request the
replaced program had sent can end there before it reached the backend, and a command it had not
sent yet does not leave. On a device whose running program has handed such a program over, the
act ends once the second command is over, at the time limit of the change at the latest. A
device does not send the second command again by itself: where no node recorded it (it
did not reach a node, or it did not leave the device: the app ended or its user signed out
first, or the program handed a program of a higher version over after the act had ended and
was replaced while the second command was on its way), the key holds the `on` of one
generation until its user changes the setting again. A turning off the user presses while the
second command is on its way does not wait for that command either: the device drops the reply
to the second command, and a second command that had not left the device does not leave. The
two records tell a turning on of the user from an `on` a device moved from the structure before
the rebuild, which is one `set` command that names no setting and leaves the `on` of one
generation (below).

Once the second record is stored, a record of the number G that was held back and arrives later
is of a generation below the setting: the first `off` a node without the marking rule recorded
with that number, and a first `on` of that number with a shorter period. Each is of a command
its device made before that turning on, and the setting stays the one the user turned on. Where
such a record arrives between the two records, the node does not record the second command and
its reply states the setting it read. The turning on has ended as confirmed by then, and the
device shows that setting once that reply came.

Two such commands of one key carry different numbers when two devices made them, when a program
before version 111 made one of them, when the program no longer finds the number it kept on the
device, when the clock of the device moved 30 days or more away from the time it made the
number, when the 30 days of a number ended between them, and when one of them is an off command
of a device whose store did not take the number. Then the record of a first `on` that was held
back, when its number is above the generation of the setting at the time it arrives, comes
before that setting: before a shorter period the user set on the screen of the other command,
before a shorter period the other command had set, and before the settings recorded on top of a
first `off` that a node without the marking rule recorded with the number of the other command,
among them a period a node of the marking rule confirmed. The period is then the one the command
of that record set ([README](../README.md#what-it-does-not-guarantee)). A node of the marking
rule gives every `off` a generation of the upper half whatever number its command carries, so
no first `on` that arrives late comes before an `off` such a node recorded.

A device that never kept a setting of a key moves what its user had set in the structure before
the rebuild, without an act of the user at that time (`secure-program/src/compat_migrate.js`).
That structure is the one of the node pools and the secure programs before version 100, which
wrote no setting record: a program of it kept, in a ledger on the device, when its user turned
the delegation on and off and which period was set, and shared that ledger with the devices of
the account through the backend, sealed under a key derived from the master key. The device
moves what its own ledger and the shared one say while its app is in front, right after a list a
node signed, and not once the time of that list is after 2027-11-01T00:00:00Z. For a key without
a setting record it sends an off command when the ledgers say off, and otherwise a `set` command
that names no setting and sets the period of the ledgers. It moves nothing where the ledgers
hold neither a grant nor an act of the user. For a key whose setting records are all the `on` of
one generation it sends an off command when the ledgers say off, and a `set` command that names
that `on` and sets the shorter period when the ledgers name one. That is meant for an `on`
another device of the account moved without having learned of the off or the shorter period, and
it turns no delegation on and lengthens no period. The program compares the ledger of a device
with no key, so the `on` of one generation is all that tells such an `on` from one the user
turned on in this structure. A first turning on of the user leaves the `on` of two generations
(above) and is passed over, by every version of the program that makes this move (103 and
later). A key the user turned on holds the `on` of one generation all the same in these cases: a
program before version 111 turned it on and its setting did not change since; the second record
of the turning on was not stored, because no reply confirmed the first command or no node
recorded the second; and a device reads the records between the two, also while the write of the
second is held back. There the off or the shorter period of an old ledger is moved onto a
delegation the user turned on in this structure. For a key whose setting records are of more
than one generation, or hold an `off`, the device moves nothing: an off or a shorter period a
user sets with a program before version 100 after such records were written stays in the
ledgers, and the delegation stays as the setting records state it
([README](../README.md#what-it-does-not-guarantee)).

An off command meets a key without a setting record in the log store in these cases. A device
that never kept a setting of the key, and whose ledger of the structure before the rebuild says
that its user had turned the delegation off, sends one by itself after a read that found no
setting record (`secure-program/src/compat_migrate.js`). On an app build without protected
screens the screen that offers turning off is one the backend serves. The access log screen of
the protected screens offers turning off only while it shows the delegation on, and it shows
that only after a node read or stored a record of `on`, which stays in the log store for its
retention. A device on which a turning off still waits for its confirmation after that
retention sends an off command that meets a key without a setting record as well.

A `renew` and a `set` command can carry one more key, as their last: `"peers_mark":true`. With
it the device states that every node the backend named for that command passed its
verification, and that the binding of each states a marking rule. A node reads the setting of a
key by its change marker only for a delegation whose last `renew` or `set` command carried that
statement ("The credential log" below). A command without the key states nothing, and a node of
a release that does not know the key passes over it.

The node answers a command whose signature verified with a reply it signs:

```text
body  = UTF-8(JSON {"v":4,"type":"reply","command":"renew","ok":true,"code":"","node":"<node>","nonce":"...",
                    "key_id":"...","setting_read":true,"setting":null,"deadline_ms":0,"time_ms":n})
reply = {"body": b64u(body), "sig": b64u(Ed25519(node signing key, "pickle.secure.v4.reply\n" || body))}
```

A reply states the setting its node read or recorded, and the device shows the setting the
replies of the nodes it verified state. The secure program takes a change the user made (a
turning on, a change of the period, a turning off) as confirmed only when a node whose binding
states a marking rule answered that command with `ok` and the setting the command sets: whether
a node marks is read from its binding, which its attestation document proves, and not from its
reply. The reply of a node without the rule changes what the device shows as the setting and
confirms nothing. That holds for every change and not for a turning off and a shorter period
alone: the setting a screen showed may be one a node without the rule recorded and no node that
reads the change marker has read, and a device cannot tell which change shortens what those
nodes go by. A device whose turning off is not confirmed shows that on the protected screen,
sends no command that carries the user key of that key, and sends the off command again. A
device does not send a `set` command again by itself: a change of the period that was not
confirmed is reported to the user as not confirmed. One reply is taken up within the same act
of the user. When the replies to a `set` command that names a setting state the `on` the screen
showed with the generation after it and the same period, the program makes the command once
more with that setting as the one named. A node records such a setting for a `set` command that
sets that period and names a setting of the generation of that `on`: the second command of a
first turning on, a change that sets the period the key has, and, where an `off` or a shorter
period was recorded in that generation as well, a turning on or a change made on a screen that
showed that one. In each case what the screen showed, that the delegation is on and for how
long, is the setting of the key. Every other setting the replies state ends the change, and the
screen shows that setting.

## The delegation transfer (`transfer.rs`)

A node hands delegations to another node it verified.

```text
payload  = UTF-8(JSON {"v":4,"type":"transfer","from":"<giving node>","to":"<receiving node>","time_ms":n,
                       "delegations":[{"user_id":"...","sign_pk":"...","log_pk":"...","user_key":"...",
                                       "deadline_ms":n,"period_days":n,"one_time":[...]}]})
signed   = UTF-8(JSON {"payload": b64u(payload),
                       "sig": b64u(Ed25519(signing key of the giving node, "pickle.secure.v4.transfer\n" || payload))})
envelope = JSON {"v":4,"from":"<giving node>","to":"<receiving node>","enc":b64u,"ct":b64u}
           HPKE seal: recipient = the sealing public key of the receiving node,
                      info = UTF-8("pickle.secure.v4.transfer"), aad = UTF-8(from + "\n" + to), plaintext = signed
```

Both nodes verified each other first. The giving node writes the deadline and the period of a
delegation as they are, so a transfer does not move a deadline. A transfer carries at most
1,000 delegations. It carries no statement about the other nodes of an account: a node that
took a delegation lists the names of the setting records of its key before every use, until a
`renew` or `set` command of the device states `peers_mark` to that node. A node that hands a
delegation to a node whose binding states no marking rule lists the names of that key again
from then on ("The credential log" below).

## Which node holds the delegation of an account (`assignment.rs`)

The assignment of an account is one node of each of the pools `call-a`, `call-b` and `reserve`.
It is not stored: the node program and the backend compute it from the id of the account.

```text
seed(pool, user_id)          = the first 8 bytes of SHA-256(UTF-8("pickle.secure.v4.assign\n" + pool + "\n" + user_id))
                               as a big-endian unsigned 64-bit integer
assign(pool, user_id, count) = jump(seed(pool, user_id), count)

jump(key, count):                                  (count is an integer of 1 or more)
    b = -1
    j = 0
    while j < count:
        b = j
        key = (key * 2862933555777941757 + 1) mod 2^64
        j = floor((b + 1) * (2147483648.0 / ((key >> 33) + 1)))
    return b
```

`jump` is the jump consistent hash of Lamping and Veach, computed in IEEE 754 double precision.

## The credential log (`log.rs`)

A record is one object of the log store. A record of the family `s` states the setting of the
delegation of a key. A record of the family `e` states what a node did: one call and its events.
A node writes a record with a retention of 365 days in compliance mode, and uses a credential
only after the store confirmed the write.

```text
P              = the first 32 characters of hex(SHA-256(UTF-8("pickle.secure.v4.log-prefix\n" + key_id)))

setting record = P + "/s/" + rtime + "." + gen + "." + state + "." + days + "." + body_hash + "." + tag
event record   = P + "/e/" + rtime + "." + kinds + "." + body_hash + "." + tag

rtime     = 9999999999999 - time_ms, in 13 decimal digits with leading zeros
gen       = the generation in decimal, without a leading zero, from 1 to 2^53 - 1
state     = "on" or "off"
days      = the delegation period in decimal (1 to 30, no leading zero) when state is "on", and "0" when it is "off"
kinds     = (kind + "-" + count) joined by "~", in the byte order of the kinds, each kind once
kind      = the name of the kind of an event: 1 to 32 characters of a-z, 0-9 and "_"
count     = how many events of that kind the record states, in decimal (1 to 128, no leading zero)
body_hash = b64u(SHA-256(the bytes of the content of the record))                     (43 characters)
front     = the name without its last "." and the tag
tag       = b64u(HMAC-SHA256(NK, UTF-8("pickle.secure.v4.log-name\n" + front)))       (43 characters)
```

`NK` is the log name key, which is computed from the user key. The user key is held by the
devices of the user and by verified nodes only, so an object whose name has the right tag was
written by a verified node. A node and a device take no object for a record whose name does not
have this form or whose tag does not match. The name alone tells when a node did what kind of
thing how often, so a device shows a record whose content it was not given.

`rtime` stands at the front of a name, so the names of one family of one key, in byte order,
begin with the record made last. A record has no signature of the node that wrote it and no
value that points at an earlier record, so a device reads a record after that node is gone.

**The content** of a record is its events, encrypted for the log decryption key of the key:

```text
plaintext = UTF-8(JSON {"v":4,"events":[event, ...]})
content   = enc (32 bytes) || ct
            HPKE seal: recipient = the log decryption public key log_pk,
                       info = UTF-8("pickle.secure.v4.log-body"), aad = no bytes
```

An event is a JSON object with `t` (the name of its kind) and `time_ms` (the node time at which
the node made the event). The event of a call that opens or makes a credential record holds
`record_id`. A record states 1 to 128 events, and a content is at most 1,048,576 bytes. A reader
passes over the keys of an event it does not know, and shows an event of a kind it does not
know by its kind and its time. So a node release can add kinds and keys without a change of the
format number.

A caller can state what a call is for in a text of at most 256 characters. The node cannot
check that text, so it writes it into the one key `context` of the event. Every other value of
an event is one the node verified itself, so a reader of the log can show the two apart.

| `t` | Made by | Keys besides `t`, `time_ms`, `record_id` and `context` |
| --- | --- | --- |
| `setting` | the commands `set`, `off` and `renew` (a record of the family `s`) | `gen`, `state`, `days` (the values of the name), `cause` (`set`, `off` or `renew`) |
| `provider_request` | `forward`, `forward/batch` | `provider`, `definitions` (the tag of the definition release the call used), `definitions_sha256`, `method`, `host`, `path`, `query`, `body_bytes`, `body_sha256` |
| `token_exchange` | `oauth/complete` | `provider`, `definitions`, `definitions_sha256`, `host`, `path` (the token address). `record_id` is the id of the record the node is about to make |
| `token_merge` | `oauth/merge` | `provider`, `definitions`, `definitions_sha256`, `previous_record_id` |
| `token_refresh` | `refresh` | `provider`, `definitions`, `definitions_sha256`, `host`, `path` (the token address) |
| `token_revoke` | `revoke` | `provider`, `definitions`, `definitions_sha256`, `host`, `path` (the revocation address), `sent` (whether the node sends a request to it) |
| `mail_request` | the mail calls | `provider`, `action` (`verify`, `folders`, `search`, `read` or `submit`), `host`, `port`, `recipients` (the number of addresses a `submit` goes to) |

An event of a call under a hidden definition (see "Hidden definitions" below) holds the host of
that definition as its `provider`, and one more key, `label`: the label of that definition. The
name of a hidden definition tells a reader nothing and its text is in no public file, so the
event states the one host the token of that definition is issued by and sent to, also when the
call sends no request. The host stands in `provider`, the key a reader shows as the name of a
row: a secure program that does not know hidden definitions shows the host too, so the operator
domain cannot keep the host from a device by not serving it a later secure program. `label` is
a name the operator gave that definition. A reader that knows the key shows it beside the host,
and it does not prove whose server that host is. The secure program shows a label by a name and
an image of its own only when the label is in a list of its source (`LABELS` of
`secure-program/src/rows.js`), and every other label as it is. So a row of a hidden definition
never shows the name or the image of a provider whose definition is public.

The calls of the vault make events of their own kinds, by the same rules: among them
`secret_release` and `totp_code` (a value or a code handed out, with the origin the caller
stated).

**The setting of a delegation** at a time is computed from every setting record of the key:
without a record the key has no setting and its delegation is off. Otherwise the setting of the
highest generation counts, and of several of that generation the one that leaves the user key
at a node for less: `off` before `on`, and of two that are `on` the one with the shorter
period. A record of `on` no longer counts as `on` 364 days after the latest record of that
setting: one day before its retention ends. A node uses the time of its enclave, and a device
the time the node wrote into the list it signed.

**The change marker and the notices.** Beside its records, the hashed bucket of a key holds two
kinds of objects without content:

```text
notice        = P + "/a/" + the part of the name of a setting record behind P + "/s/"
change marker = P + "/m"
```

A node whose binding states the marking rule 1 (`"mark":1`) keeps this rule:

- Before it writes a setting record to the hashed bucket, it writes the notice of that record
  and then a new version of the change marker, each once the store confirmed the write before
  it. It dates no request that carries the record to the hashed bucket more than 60 seconds
  after the time in the name of the record.
- It answers a `set` and an `off` command with `ok` only after the setting stands in both
  buckets of the key and it wrote a new version of the change marker behind its reading of the
  setting: with the record it wrote, or alone when it found the setting of a `set` command
  recorded in both.
- It answers an `off` command with `ok` only for an `off` it recorded for that command, with a
  generation above the setting that comes first among the records it read and of the upper half
  of the generations ("Commands and replies" above).

A notice and a version of the change marker are written like a record, with a retention of 365
days in compliance mode. Neither is a record: no device lists them, and a node of a release
without the rule reads neither.

**How a node reads the setting before a use.** A node reads the log store before every use of a
user key and for every renew command, and takes no setting from its memory without asking the
store. For a delegation without the statement `peers_mark` it lists the names of the setting
records, from the buckets "The binding and the log store of an env" names. For a delegation with
that statement:

1. It asks the store which version of the change marker is the latest one (HeadObject). It
   reads no content.
2. The store names the version the node kept for that delegation: the setting is the one of the
   record the node kept with that version, computed at the time of this reading.
3. The store names another version, or the node kept none: after that answer the node lists the
   names of the setting records in both buckets, and the names of the notices of the last 45
   minutes in the hashed bucket. It keeps the version of step 1, with the record that states
   the setting, when it read all three lists to their end, each bucket holds a record of the
   setting that comes first, and the hashed bucket holds the record of every such notice whose
   name carries the tag of the key. Otherwise it keeps no version and lists the names before
   every use for the next five minutes.
4. The store names no version (the object does not exist, a delete marker covers it, or the
   node may not read it): the node lists the names, and asks for the version again after five
   minutes. A node the store did not answer in time lists the names as well.

A node uses a kept version until the deadline the delegation had when the node kept it, which is
30 days later at the most, and lists the names again then.

A node that handles a renew command writes one more record of a setting that is `on` when the
latest record of that setting is older than seven days, or eight on a node of the role `call`:
that is how a setting stays `on` past the 364 days while the user opens the app. It writes that
record only behind a listing of both buckets in the same command, never on the word of a kept
version. A record of `on` made on the word of a version that hides an `off` of a node without
the marking rule could count as `on` after that `off` is gone from the store.

Step 2 misses no setting a node of the marking rule answered `ok` for. A version of the change
marker is kept like a record, and a bucket with Object Lock cannot stop keeping versions.
Whoever can write to the bucket can add versions, delete the versions it added and cover the
object with a delete marker, and cannot delete a version a node wrote. So once a node stored a
version, the store names that version, one stored after it, or none: never one from before it.
A node that kept such a version listed the names after the store named it, so after the notice
of the record was stored, and kept the version only when the hashed bucket held the record too
or the notice was older than 45 minutes. Amazon S3 takes a request only while its own clock is
within 15 minutes of the date of the request. A record whose node had the confirmation of the
store within the ten seconds of its write was therefore stored within 16 minutes and 10 seconds
of the time in its name, and a list a node sent more than 45 minutes after that time was
answered after it. Neither clock of a node has to be right for this: both are held against the
clock of the store. An object under the front of the notices whose name carries no tag of the
key is the notice of no record.

A node of a release without the marking rule adds no version to the change marker. A node that
reads by the change marker does not read a setting such a node recorded until it lists the
names again. That is why a node reads this way only for a delegation whose device stated
`peers_mark`, why a node that hands a delegation to a node whose binding states no marking rule
lists the names of that key again from then on, and why a device confirms a change of the
setting by the reply of a node of the rule alone ("Commands and replies" above).

**The list of names.** The secure program asks a node for the names of the records of a key,
and the node signs what it read from the log store itself:

```text
request body = UTF-8(JSON {"v":4,"type":"list_request","nonce":"<b64u of 16 to 64 random bytes>",
                           "sign_pk":"...","family":"s"|"e","after":"...","until_ms":n,"max_names":n})
request sig  = Ed25519(account signing key, "pickle.secure.v4.list-request\n" || request body)

list body    = UTF-8(JSON {"v":4,"type":"list","node":"<node>","nonce":"<the nonce of the device>",
                           "key_id":"...","family":"s"|"e","after":"...","until_ms":n,
                           "names":["<tail of a name>", ...],"complete":true|false,"time_ms":n})
list         = {"body": b64u(list body),
                "sig": b64u(Ed25519(node signing key, "pickle.secure.v4.statement\n" || list body))}
```

The request is one for a key, not for an account: the node computes the two buckets and the
front of the names from `sign_pk`, reads the range from both buckets, and lists the names of
both in byte order, each once. `max_names` is 1 to 5,000. The node reads every version of every
object of the range, so a delete marker or an overwrite does not remove a record from the list,
and `complete` says whether it read the range to its end. The nonce keeps the operator domain
from returning a list made before the request. The device verifies the signature with the
signing key of a node it verified, compares the nonce and the range with what it asked for, and
checks the form and the tag of every name itself.

## What a node signs for an authorization (`statement.rs`)

```text
body = UTF-8(JSON {"v":4,"type":"oauth_begin","node":"<node>","user_id":"...","sign_pk":"...","provider":"...",
                   "authorization_url":"...","expires_ms":n,"time_ms":n})
sig  = Ed25519(node signing key, "pickle.secure.v4.statement\n" || body)
```

`sign_pk` is the account signing public key of the delegation the authorization began under.
The secure program has the app open `authorization_url` only when the signature is the one of a
node it verified and `sign_pk` is the public key of its own key. Without this check the
operator domain could have an authorization begun under a key it knows, and receive the issued
token as a record encrypted under that key.

## Provider definitions (`definitions.rs`)

`definitions/definitions.json` is one JSON object. Each key is the name of a provider and each
value its definition: how a node begins and completes an authorization with that provider, how
it refreshes and revokes a token, how it puts a token into a request, and the addresses a
request with a token may go to. A value can also be `null`: the entry of a hidden definition
(see "Hidden definitions" below). This is the definition of `google_workspace`, with `public`,
`id_token_claims` and `api` cut short:

```json
{"google_workspace": {
   "client": "static",
   "authorize": {"url": "https://accounts.google.com/o/oauth2/v2/auth", "fixed": [],
                 "allowed": ["scope", "access_type", "prompt", "include_granted_scopes", "login_hint"],
                 "key_param": ""},
   "scope_param": "scope",
   "scope_delimiter": " ",
   "pkce": "S256",
   "token": {"url": "https://oauth2.googleapis.com/token", "client_auth": "body", "body": "form",
             "headers": [], "bearer": "", "fixed": [], "ok_field": ""},
   "token_container": "",
   "revoke": {"url": "https://oauth2.googleapis.com/revoke", "client_auth": "none", "bearer": ""},
   "inject": {"header": "Authorization", "prefix": "Bearer ", "paths": ["access_token"]},
   "public": [{"path": "scope", "type": "string", "max": 8192}, {"path": "expires_in", "type": "integer"}],
   "id_token_claims": [{"path": "email", "type": "string", "max": 320}],
   "api": [{"host": "gmail.googleapis.com", "prefixes": ["/gmail/v1/", "/upload/gmail/v1/"], "exact": []},
           {"host": "sheets.googleapis.com", "prefixes": ["/v4/spreadsheets"], "exact": [],
            "encoded_slash": true}]}}
```

| Key | Meaning |
| --- | --- |
| `client` | `static` or `dynamic`. `static` is a client the operator registered at the provider, and a call carries its id and its secret. `dynamic` is a client without a secret, and a call carries its `client_id` |
| `authorize.url` | the authorization address |
| `authorize.fixed` | `[name, value]` pairs the node always puts into the authorization address |
| `authorize.allowed` | the names of the parameters whose value the caller may set |
| `authorize.key_param` | the name of the parameter that carries the `publishable_key` of a call, or the empty string |
| `scope_param`, `scope_delimiter` | the name of the parameter that carries the scope, and the text between its values |
| `scopes` | optional: the scope values a caller may ask for. Without it the node does not judge scope values |
| `pkce` | `S256` or `none`: whether the authorization of the provider uses PKCE |
| `token.url` | the token address |
| `token.client_auth` | how the client is stated at the token address: `body` (`client_id` and `client_secret` in the body), `basic` (HTTP Basic) or `none` (`client_id` in the body only) |
| `token.body` | the form of the body sent to the token address: `form` or `json` |
| `token.headers` | `[name, value]` pairs of headers of the request to the token address |
| `token.bearer` | `publishable_key` or the empty string. With `publishable_key` the request to the token address carries `Authorization: Bearer` and the `publishable_key` of the call |
| `token.fixed` | `[name, value]` pairs the node always puts into the body sent to the token address |
| `token.ok_field` | when not empty: a response of status 200 whose value of that name is `false` is a failure |
| `token_container` | when not empty: the tokens of a token response are inside the object of that name |
| `revoke` | the revocation address, `{"url", "client_auth", "bearer"}`, or null for a provider without one |
| `inject` | how `forward` puts the credential into a request: one rule or a list of rules `{"host", "header", "prefix", "basic_user", "paths"}`, where `host` and `basic_user` are optional |
| `public`, `id_token_claims` | the values a node takes out of a token response and gives out as public fields: `{"path", "type", "max"}` |
| `api` | the addresses a request with a token of this provider may go to: rules `{"host", "prefixes", "exact"}` with the optional keys `encoded_slash`, `denied` and `suffixes` |

`forward` uses the first rule of `inject` whose `host` is absent, empty or the host of the
request. The name of the credential header is `header` of that rule. Its value is `prefix`
followed by the value of the first of `paths` that is a text that is not empty in the token
object, or, for a rule with a `basic_user`, `Basic ` followed by the standard base64 of
`basic_user + ":" + that text`.

A node takes definition bytes only when they keep every rule below. It refuses bytes that break
one as a whole (`not_allowed`). The rules are in the source of the node program, so they are
tied to the measurement of a node.

- The bytes are one UTF-8 JSON object with at most 32 arrays and objects inside one another,
  no object names a key twice, and the file is at most 262,144 bytes. The name of a provider
  keeps the rule of names and is not `naver_mail`, the name the node source uses for the mail
  service.
- A value is a definition or `null`. The name of an entry whose value is `null` is `hidden_`
  followed by 64 lower-case hexadecimal characters, and no other entry has a name of that form.
- A definition holds no key the table does not name, in any of its objects.
- The authorization address, the token address and the revocation address have the form
  `https://host/path`: a lower-case DNS name without user information, port, query or fragment.
- The `token.client_auth` of a definition whose `client` is `dynamic` is `none`.
- The token address and the revocation address cannot be reached by the `api` rules of the
  same definition. Otherwise `forward` could send a request there and return a response with a
  new token to its caller.
- No name of `authorize.allowed` is a name the node sets itself: `response_type`, `client_id`,
  `redirect_uri`, `state`, `code_challenge`, `code_challenge_method`, the names of
  `authorize.fixed` and `authorize.key_param`.
- `header` of an `inject` rule is a name of HTTP token characters, and `paths` holds one path
  or more. Exactly one of `prefix` and `basic_user` is not empty, and `basic_user` holds no
  `:`. The `host` of a rule is one of the hosts of `api`, a rule without a `host` is the last
  of the list, and every host of `api` has a rule that applies to it.
- `type` of an element of `public` and of `id_token_claims` is `string`, `integer` or
  `boolean`. A `string` has a `max` from 1 to 8,192, and the other types have none. The last
  key of a path of `public` is not `access_token`, `refresh_token` or `id_token`, and no path
  of `public` is a path of `inject`. No list names a path twice, and no path is the front of
  another.
- `host` of an `api` rule is a lower-case DNS name and occurs once in a definition. The paths
  of `prefixes`, `exact`, `suffixes` and `denied` begin with `/`. A path of `denied` lies under
  one of the `prefixes` of its rule, is written in lower case, and holds neither `;` nor a
  percent escape. A rule whose `encoded_slash` is true has neither `suffixes` nor `denied`.

A provider whose authorization or whose requests work in a way these keys cannot state cannot
be written as a definition: adding it takes a node release that implements that way first.

A node takes definition bytes with the proof of a definition release whose `sha256` is the
SHA-256 of those bytes and with an operator signature for its env. A call that uses a token
names the definitions it is to be handled by with `definitions_sha256`.

### Hidden definitions

A **hidden definition** is a provider definition whose text is not in the definition file. The
file holds its name only, and the name is the SHA-256 of its **opening**: bytes the operator
domain keeps and gives to a node with the definition release (`openings` of `POST
/v4/definitions`). A node builds the definition from an opening whose hash is that name.

```text
name of a hidden definition = "hidden_" + hex(SHA-256(the bytes of the opening))          (71 characters)
```

An opening is one UTF-8 JSON object of at most 4,096 bytes, read by the rules of the definition
bytes (at most 32 arrays and objects inside one another, no key twice in an object). It holds
every key of this table and no other:

| Key | Value |
| --- | --- |
| `salt` | 32 random bytes in base64url (43 characters). It keeps the text from being found by trying candidates against the name |
| `label` | the name the operator gave the definition. The events of the calls under the definition state it beside the host |
| `host` | the host of the definition. Every address of the definition is an address of this host |
| `authorize`, `token` | the path of the authorization address and of the token address |
| `revoke` | the path of the revocation address, or null |
| `client` | `static` or `dynamic`, as in the table above |
| `client_auth` | how the client is stated at the token address and at the revocation address: `basic`, `body` or `none`, as `token.client_auth` above |
| `resource` | a path, or null. With a path, the authorization address and the requests to the token address carry the parameter `resource` with the value `https://{host}{that path}` |
| `api` | `{"exact": [path], "prefixes": [path]}`: the paths of that host a request with a token may go to |

- `host` is at most 80 bytes and has two labels or more, separated by `.`. A label is 1 to 63
  characters of lower-case letters, digits and `-`, does not begin or end with `-`, and the
  last label begins with a letter. The access log shows this value whole on every row of a
  connection made under the definition, and it is what tells a reader which server the
  definition is of. So the rule is narrower than the one of the host of an address above.
- `label` is 1 to 64 characters of lower-case letters, digits and `_`, and begins with a
  letter. It holds no `.`, so a reader cannot take it for a host.
- A path begins with `/`, every byte of it is printable ASCII (0x21 to 0x7e), and it holds none
  of `//`, `?`, `#`, `%` and `\`. So `https://{host}{path}` is an address of that host however
  an address is read.
- Everything an opening does not state is fixed by the node source. The definition a node
  builds is the one of this table, and it keeps every rule of a definition above.

  | Key of the definition | Value |
  | --- | --- |
  | `client` | `client` of the opening |
  | `authorize` | `url` is `https://{host}{authorize}`. `fixed` is `[["resource", "https://{host}{resource}"]]` when `resource` is a path, and empty otherwise. `allowed` is `["scope"]` and `key_param` is the empty string |
  | `scope_param`, `scope_delimiter`, `pkce` | `scope`, one space, `S256` |
  | `token` | `url` is `https://{host}{token}` and `client_auth` is the one of the opening. `body` is `form`, `headers` is empty, `bearer` and `ok_field` are the empty string, and `fixed` is the one of `authorize` |
  | `token_container`, `id_token_claims` | the empty string, an empty list |
  | `revoke` | `{"url": "https://{host}{revoke}", "client_auth": the one of the opening, "bearer": ""}` when `revoke` is a path, and null otherwise |
  | `inject` | `{"header": "Authorization", "prefix": "Bearer ", "paths": ["access_token"]}` |
  | `public` | `scope` (`string`, `max` 8,192), `expires_in` (`integer`), `token_type` (`string`, `max` 32) |
  | `api` | `[{"host": host, "prefixes": the ones of the opening, "exact": the ones of the opening}]` |

In a definition whose text is in the file, a reader checks these values. Nobody outside the
operator reads the text of a hidden definition, so the node source fixes them: a token issued
under a hidden definition goes only to the host that issued it, and a hidden definition that
sends a token to another host, does without PKCE or hands a value of a token response out of
the node cannot be written. A provider whose addresses span two hosts or more cannot be written
as a hidden definition.

A record of a token issued under a hidden definition has the kind `oauth_hidden`. A call under
a hidden definition opens and makes records of that kind only, and a call under any other
definition opens none. A node release that does not know hidden definitions opens no record of
that kind either, so a definition published under the name of a hidden definition does not use
its tokens.

An authorization under a hidden definition begins and completes by the calls of every
authorization, with the same statement. What tells a user which server such a connection is of
is the host in the events of its calls (see "The credential log" above).

## Vault values (`vault.rs`)

A **named secret** is one secret value under a name. Its value is bound to the places it may be
used at (`sites`). The places are part of the plaintext of its record, so whoever cannot
encrypt under the user key cannot change them. The plaintext of a record of kind `vault_secret`
is:

```text
{"value":"...","name":"SHOP_PIN","sites":["shop.example"],"source":"device","pad":"..."}
```

`source` is `device` for a record the secure program made of a value the user entered, and
`operator` for a record a node made of a value the operator domain handed it. `pad` is a text
the secure program adds so that the length of the plaintext is one of a few steps. A node does
not read it, and it passes over every key this section does not name.

`sites` is the string `"any"` for every place, or a list of 1 to 8 places. A place is a host, or
a phone number written as `tel:+` and the 7 to 15 digits of its international form.

A node hands a value to the process that asked for it (`vault/release`), and that process uses
it at the **origin** the call states. The node compares that origin with the places of the
value:

| Origin of the call | What the caller does with the value | A value of `"any"` | A value of listed places |
| --- | --- | --- | --- |
| `https://<host>` | types it into a web page of that host | handed out | handed out when a host of the list is that host or a host above it |
| `tel:+<digits>` | presses it on the keypad of a phone call to that number | handed out | handed out when a number of the list is that number |
| `shell` | puts it into the environment of a command the agent runs | handed out | not handed out |

A command can send what it reads from its environment anywhere, so a node has no place to
compare for it: a value whose user narrowed it to listed places is not handed out to a command.
A password, a card and a TOTP code carry no places in their record, and a node hands them out
for every origin.

A value that is stored in a record and a one-time value have the same grammar.

The grammar of names and places is implemented in three places that give the same verdict on
the same input: the `protocol` crate, the secure program and the backend. The verdict of a node
decides the use of a value. The other two tell a user and the agent of a wrong form before a
node is reached.

- **A value that is handed out**, and a code computed from a TOTP seed, leave a node sealed to
  a key the caller named for that one call: HPKE with the info `pickle.secure.v4.vault-release`
  and the AAD `UTF-8(user_id + "\n" + id + "\n" + field + "\n" + origin)`. The seal changes
  where the value is in the clear on its way. It does not change who can read it: the caller is
  the operator domain, and the origin is what the caller stated. The node writes that origin
  into the record of the use.
- **A one-time value** is a value the user enters for one use. It is not stored as a record: a
  `deposit` command leaves it in the memory of the node, and a delegation transfer carries it.
