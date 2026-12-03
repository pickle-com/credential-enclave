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
hybrid log seed          = HKDF(ikm = MK, salt = none, info = "pickle.secure.v1.log-hybrid", 32)
                           -> X-Wing key pair, public key log_hybrid_pk              (1,216 bytes)
user key UK              = HKDF(ikm = MK, salt = none, info = "pickle.secure.v1.user-key", 32)
key_id                   = hex(the first 8 bytes of SHA-256(sign_pk))                (16 characters)

record key               = HKDF(ikm = UK, salt = the 16 bytes of the record id,
                                info = "pickle.secure.v1.record", 32)
log name key NK          = HKDF(ikm = UK, salt = none, info = "pickle.secure.v4.log-name", 32)

node identifier          = b64u(node signing public key)                             (43 characters)
```

HKDF is HKDF-SHA256 (RFC 5869), and "salt = none" is the salt of length zero. The hybrid log
seed is the private key of an X-Wing key pair, as it is (below). A node never receives the
master key. It receives the user key and the public keys of the account from the device:
`sign_pk`, `log_pk` and, in the commands of a secure program that makes hybrid seals,
`log_hybrid_pk`.

A node makes three key pairs when its process starts, inside the enclave: an Ed25519 signing
key, an X25519 sealing key and an X-Wing hybrid sealing key. They live as long as the node
process.

Encryption that only its recipient opens is HPKE (RFC 9180) in base mode, one message per seal,
with HKDF-SHA256 (KDF id `0x0001`), ChaCha20-Poly1305 (AEAD id `0x0003`) and one of two KEMs
(`seal.rs`):

| Seal | KEM | Recipient key | `enc` |
| --- | --- | --- | --- |
| classical | DHKEM(X25519, HKDF-SHA256), KEM id `0x0020` | an X25519 public key, 32 bytes | 32 bytes |
| hybrid | `MLKEM768-X25519` (X-Wing), KEM id `0x647a` | an X-Wing public key, 1,216 bytes | 1,120 bytes |

A seal is `enc` and `ct` (the ciphertext with its 16-byte tag). Every use has an `info` and an
`aad` of its own, and the hybrid seal of a use has the `info` and the `aad` of its classical
seal: the KEM id is part of every value the key schedule of HPKE derives, so the two never give
the same key. Where a seal is written as JSON, `"kem":"mlkem768-x25519"` beside `enc` and `ct`
names the hybrid seal, a seal without `kem` is the classical one, and a reader takes no seal of
another `kem`.

The KEM of the hybrid seal joins ML-KEM-768 (FIPS 203) and X25519: its shared secret stays
secret as long as one of the two does. The private key of an X-Wing key pair is its 32-byte
seed, used as it is: it does not pass through the key derivation of HPKE. The public key is the
ML-KEM-768 encapsulation key (1,184 bytes) with the X25519 public key behind it, and `enc` is
the ML-KEM-768 ciphertext (1,088 bytes) with the X25519 public key of the sender behind it. One
hybrid seal takes 64 random bytes: 32 for the encapsulation of ML-KEM-768 and, behind them, the
32 of the X25519 private key of the sender. A hybrid seal can be made for a public key whose
first 1,184 bytes pass the check of an ML-KEM-768 encapsulation key (FIPS 203 section 7.2), and
for no other: the 32 bytes behind them are an X25519 public key whatever they are.

**What the hybrid seal is for, and where it ends.** A classical seal that is recorded today
opens later for whoever can then compute an X25519 private key from its public key. A hybrid
seal stays closed to that party as long as ML-KEM-768 holds, and to a party that breaks
ML-KEM-768 as long as X25519 holds. Four seals have a hybrid form: the envelope of a command,
which carries the user key, the envelope of a delegation transfer, the content of a record of
the credential log, and a vault value that is handed out. The sections below state when each of
them is hybrid. This is where it ends:

- **Both ends have to know the hybrid seal.** A seal is hybrid when the party that makes it and
  the party it is for are both of a release that knows the hybrid seal. A node that states a
  hybrid sealing key still opens the classical envelope of a command and of a delegation
  transfer, because a secure program and a node of an earlier release make no other, and it
  seals a vault value classically for a caller that names no hybrid key. So the seal is
  classical wherever a node or a secure program of an earlier release is one of the two ends.
  What a carrier cannot do is take the hybrid seal of a command, of a delegation transfer or of
  a content of the credential log away on the way: a party that makes hybrid seals makes no
  classical one for a node whose binding states a hybrid sealing key, the binding is inside the
  attestation document, and the key a log sealer is made for is inside the signed and sealed
  payload of a command.
- **A vault value that is handed out is sealed to the keys its call names.** That call is not
  signed. A carrier that takes `seal_to_hybrid` out of it gets the classical seal, as a carrier
  that puts a key of its own into `seal_to` gets the value: the caller and every carrier of that
  call are the operator domain. The hybrid seal of that value is closed to a party that records
  the call and its answer and changes neither.
- **What was sealed classically stays so.** A content of the credential log that a node sealed
  classically stays in the log store under that seal for its retention of 365 days, and an
  envelope that was recorded on its way stays a classical envelope.
- **Signatures are as they were.** The signatures of the account signing key and of the node
  signing key, the attestation document, the proof of a release and the operator signature are
  classical. A signature has to be forged at the time it is verified, so a recording made
  today is of no use against one.
- **The credential record is as it was.** It has no key exchange: its key comes from the user
  key through HKDF, and its cipher is ChaCha20-Poly1305.
- **A log sealer serves many contents.** A node keeps the value that opens the hybrid contents
  it sealed for a key in its memory, which it does not do for classical contents (the
  credential log, below).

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
| `oauth` | the name of a provider definition | `{"token":{token object},"obtained_ms":n}`, with `"client_id"` for a provider whose definition has the client `dynamic` | a node, from a token response it received itself |
| `oauth_imported` | the name of a provider definition | as `oauth` | no component makes a new record of this kind. A refresh writes one again under the same kind |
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
                      "seal_hybrid_hash":b64u(SHA-256(node hybrid sealing public key))})
```

`env` (`prod`, `dev` or `alpha`), `role` (`call` or `reserve`) and `log` are the values
a node received at boot, and `format` is the format number of the credential log in the source
of the node program. A node does not change its binding after boot.

`seal_hybrid_hash` is the last key. The hybrid sealing public key of a node is 1,216 bytes and
a binding is at most 512 bytes, so the binding states the SHA-256 of the key, and the key
itself travels beside the attestation document (below). The binding of a node of a release
before the hybrid sealing key does not hold `seal_hybrid_hash` and ends with `"format":4}`: a
seal to such a node is a classical seal. A binding whose `seal_hybrid_hash` is not the
base64url of 32 bytes is no binding.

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
node from `v3.1.0` on makes stands in the numbered bucket alone. A setting record one of the two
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
it to the numbered one, so no record that is made later stands in the numbered bucket alone. A
node of this release therefore runs only where every node is of `v3.1.0` or later: a node up to
`v3.0.3` would record a setting where the calls of this node no longer read it.

## The attestation document and the verification of a node (`attestation.rs`, `verification.rs`)

The attestation document of a node is the document its Nitro Secure Module made once, when the
node finished booting, with the binding as its `user_data`. It shows that the private keys of
the public keys the binding states (the signing key, the sealing key and, by its SHA-256, the
hybrid sealing key) were made inside the enclave of the measurement the document states. The
verification checks the COSE signature, the certificate chain up to a Nitro root of
`protocol/trust/` at the time the document states, that the enclave does not run in debug mode
(no PCR of the measurement is all zero), and the form of the binding.

The **verification material** of a node is what the operator domain carries to a verifier:

```json
{"document": "<b64u of the attestation document>", "proof": {the proof of its node release},
 "operator_signature": {the operator signature of that node release},
 "seal_hybrid": "<b64u of the hybrid sealing public key of the node, 1,216 bytes>"}
```

`seal_hybrid` is the value a node returns beside its attestation document. The material of a
node whose binding states no `seal_hybrid_hash` needs none.

A node passes only when every condition holds:

| Condition | What is checked |
| --- | --- |
| attestation | the document passes the verification above, and the material keeps the rule of the hybrid sealing key (below) |
| proof | the proof verifies for the kind `node`, and `pcr0`, `pcr1` and `pcr2` of its release statement are the measurement of the document |
| operator signature | the operator signature verifies for that release statement and the env of the verifier |
| placement | `env`, `log` and `format` of the binding are those of the verifier |

**The rule of the hybrid sealing key.** When the binding of the document states
`seal_hybrid_hash`, `seal_hybrid` of the material is the base64url of 1,216 bytes whose SHA-256
is that value. A material without `seal_hybrid`, with a value of another form or another
length, or with bytes of another SHA-256 verifies no node. When the binding states no
`seal_hybrid_hash`, `seal_hybrid` of the material is not read, whatever it holds: the node has
no hybrid sealing key, and a seal to it is classical. A verifier that makes hybrid seals seals
to a node that passed with a hybrid sealing key with the hybrid seal only. So whoever carries
the material cannot make a verifier seal classically to a node that states a hybrid sealing
key: the hash is inside the document AWS signed, and a material without the key of that hash
fails.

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
envelope = JSON {"v":4,"node":"<node>","enc":b64u,"ct":b64u,"kem":"mlkem768-x25519"}
           hybrid HPKE seal: recipient = the hybrid sealing public key of that node,
                      the same info, aad and plaintext
```

The operator domain carries the envelope. It can neither make a command nor read the key inside
one. The envelope without `kem` is the classical seal, and the envelope with `kem` the hybrid
seal. A secure program that makes hybrid seals seals the commands for a node whose binding
states a hybrid sealing key with the hybrid seal only. A node opens both, so a secure program
of an earlier release goes on sending the classical envelope. A node takes no envelope whose
`kem` is another value (`invalid_request`). A command is one of:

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

`renew`, `set` and `off` can carry the hybrid log public key of the account directly behind
`log_pk`: `"log_hybrid_pk":b64u(1,216 bytes)`. A secure program that makes hybrid seals writes
it into a command for a node whose binding states a hybrid sealing key, and into no other
command. A node that receives it seals the contents of the records of the key to it (the
credential log, below). A command whose `log_hybrid_pk` is not the base64url of 1,216 bytes a
hybrid seal can be made for is `invalid_request`.

The node answers a command whose signature verified with a reply it signs:

```text
body  = UTF-8(JSON {"v":4,"type":"reply","command":"renew","ok":true,"code":"","node":"<node>","nonce":"...",
                    "key_id":"...","setting_read":true,"setting":null,"deadline_ms":0,"time_ms":n})
reply = {"body": b64u(body), "sig": b64u(Ed25519(node signing key, "pickle.secure.v4.reply\n" || body))}
```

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
envelope = JSON {"v":4,"from":"<giving node>","to":"<receiving node>","enc":b64u,"ct":b64u,
                 "kem":"mlkem768-x25519"}
           hybrid HPKE seal: recipient = the hybrid sealing public key of the receiving node,
                      the same info, aad and plaintext
```

Both nodes verified each other first. The giving node writes the deadline and the period of a
delegation as they are, so a transfer does not move a deadline. A transfer carries at most
1,000 delegations.

The giving node makes the hybrid envelope for a receiving node whose binding states a hybrid
sealing key, and the classical envelope for every other one: a node of an earlier release opens
no other. A node opens both, and takes no envelope whose `kem` is another value
(`invalid_request`).

Inside a hybrid envelope, and inside no other, a delegation whose giving node holds a log
sealer (the credential log, below) carries it behind `one_time`:

```text
"log_sender":{"enc":b64u(1,120 bytes),"secret":b64u(the 32 bytes of body_secret)}
```

The delegation a transfer creates on the receiving node gets that log sealer, and the node goes
on sealing the contents of the records of the key with it. A delegation the receiving node
holds already keeps the log sealer it has, and stays without one when it has none. A classical
envelope carries no log sealer: a value that opens contents sealed with the hybrid seal does
not travel under the classical one. A node that holds a delegation without a log sealer writes
the classical content until a command of the device gives it the hybrid log public key.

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

**The content** of a record is its events, encrypted for a log decryption key of the key. It
has one of two forms:

```text
plaintext = UTF-8(JSON {"v":4,"events":[event, ...]})

the classical form
content   = enc (32 bytes) || ct
            HPKE seal: recipient = the log decryption public key log_pk,
                       info = UTF-8("pickle.secure.v4.log-body"), aad = no bytes

the hybrid form
enc, context = HPKE SetupBaseS(recipient = the hybrid log public key log_hybrid_pk,
                               info = UTF-8("pickle.secure.v4.log-body")),
               with the KEM of the hybrid seal
body_secret  = context.Export(UTF-8("pickle.secure.v4.log-body-secret"), 32)
record key   = HKDF(ikm = body_secret, salt = salt, info = "pickle.secure.v4.log-body-key", 32)
content      = 32 zero bytes || enc (1,120 bytes) || salt (16 random bytes) || ct
               ct = ChaCha20-Poly1305(record key, nonce = 12 zero bytes, aad = no bytes, plaintext)
```

A content that begins with 32 zero bytes has the hybrid form, and every other content the
classical form: the classical content begins with the X25519 public key of its sender, and no
sender makes one that is all zero. The format number of the credential log is 4 for both. A
secure program of a release before the hybrid form does not open a hybrid content, and shows
its record by the values of its name, as it shows a record whose content it was not given.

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

The calls of the vault make events of their own kinds, by the same rules: among them
`secret_release` and `totp_code` (a value or a code handed out, with the origin the caller
stated).

**The log sealer** is what a node makes from `log_hybrid_pk` of a command: `enc` and
`body_secret` of one HPKE sender. The node keeps the log sealer with the delegation of the key,
and it does not keep the public key. A node seals every content of a key whose delegation has a
log sealer in the hybrid form, with a fresh `salt` each: setting records and event records
alike. It seals every content of a key whose delegation has none in the classical form. A
device opens the HPKE receiver of an `enc` once with the hybrid log decryption key, exports
`body_secret`, and opens every content that carries that `enc` with it. No two contents share a
record key, also when several nodes hold one log sealer.

The log sealer of a `renew`, `set` or `off` command is:

- for a command that states `log_hybrid_pk`: the log sealer of the delegation of that key the
  node holds, when `log_pk` of that delegation is `log_pk` of the command and the node sealed
  fewer than 128 contents with it. Otherwise it is a log sealer the node makes from
  `log_hybrid_pk` of the command;
- for a command that does not state `log_hybrid_pk`: the log sealer of the delegation of that
  key the node holds, when it holds one. So the command of a secure program of an earlier
  release leaves a log sealer in place.

A node seals the content of the record a command writes with the log sealer of that command,
and in the classical form, to `log_pk` of the command, when the command has none. A `renew` and
a `set` leave the log sealer of the command with the delegation they put in place. An `off`
erases the delegation and its log sealer: the node seals the record of the `off` with the log
sealer of the command, which is the one of the erased delegation or one it made from
`log_hybrid_pk` of the command, and holds it no longer than the command lasts. So the record of
an `off` has the hybrid form whenever the node held a log sealer or the command states
`log_hybrid_pk`.

A `renew` or a `set` that states `log_hybrid_pk` replaces a log sealer, and nothing else does:
a node does not keep the public key, so it makes no log sealer by itself. A log sealer that
sealed 128 contents therefore stays in use until the next such command, and 128 is not the most
contents of one log sealer: it is the count from which the next such command replaces it. Every
node counts the contents it sealed itself, and a log sealer a delegation transfer brought
begins at zero on the node that received it.

One encapsulation serves many contents, so `body_secret` is in the memory of every node that
holds the log sealer, for as long as it holds it. Whoever reads the memory of a node reads the
contents that were sealed with the log sealers the node holds then, on that node and on every
other node that held them. The classical form has no such value: its key is made for one
content and dropped, so the memory of a node opens no classical content the node sealed before.
The memory that holds a log sealer holds the user key of the same delegation as well, which
opens the credential records themselves.

**The setting of a delegation** at a time is computed from every setting record of the key:
without a record the key has no setting and its delegation is off. Otherwise the setting of the
highest generation counts, and of several of that generation the one that leaves the user key
at a node for less: `off` before `on`, and of two that are `on` the one with the shorter
period. A record of `on` no longer counts as `on` 364 days after the latest record of that
setting: one day before its retention ends. A node uses the time of its enclave, and a device
the time the node wrote into the list it signed.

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
request with a token may go to. This is the definition of `google_workspace`, with `public`,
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
  and the AAD `UTF-8(user_id + "\n" + id + "\n" + field + "\n" + origin)`. The caller names an
  X25519 public key (`seal_to`) and, when it makes hybrid seals, an X-Wing public key as well
  (`seal_to_hybrid`). A node seals to the X-Wing key when the call names one, and its answer
  states the KEM: `{"enc": b64u(1,120 bytes), "ct": b64u, "kem": "mlkem768-x25519"}`. Every
  other call gets the classical seal to `seal_to`: `{"enc": b64u(32 bytes), "ct": b64u}`. A node
  of a release before the hybrid seal does not read `seal_to_hybrid` and answers with the
  classical seal, so a caller opens an answer by the `kem` it states. The seal changes
  where the value is in the clear on its way. It does not change who can read it: the caller is
  the operator domain, and the origin is what the caller stated. The node writes that origin
  into the record of the use.
- **A one-time value** is a value the user enters for one use. It is not stored as a record: a
  `deposit` command leaves it in the memory of the node, and a delegation transfer carries it.
