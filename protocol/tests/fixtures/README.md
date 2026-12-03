# Fixtures of the tests of the protocol crate and of the node program

Test inputs of the tests in `protocol/src/attestation.rs`, `protocol/src/certificate.rs`,
`protocol/src/testing.rs` and `enclave/src/platform/nitro.rs`, and the input the generator of
the test vectors (`protocol/src/bin/vectors.rs`) takes its verification cases from. No node
program and no host program contains them.

The certificate of a Nitro attestation document is valid for about three hours. The tests
pass at any time because the verification validates the certificate chain at the time the
document states, not at the time of the machine.

## `nitro-attestation-document-operational.cbor`

- What it is: a Nitro attestation document (a COSE_Sign1 structure in CBOR, 4639 bytes) of a
  production-mode enclave, the answer to an attestation call of a node of an earlier format.
  Its user data is the binding that node wrote (release `v0.0.0-diag.local`, a diagnostic
  build) and its nonce is
  `ccaba542c08b40eece75fa9c337500d56d5670def7168bd932b358fe9552df4b`. Its payload is an
  indefinite-length map, the form the Nitro Secure Module writes. `module_id`
  `i-00e27c4213a488340-enc01a0f59ef3fce7ac`, time 2026-10-01T04:00:55Z. The tests verify its
  signature and its certificate chain up to the AWS Nitro Enclaves Root-G1 at the time it
  states, and read its measurement. Its user data is no binding of this format, so the
  verification of a node refuses it at the binding.
- Origin: recorded by the maintainers of this repository from an enclave of the alpha
  environment of the service.
- License: the license of this repository (Apache License 2.0).
- SHA-256: `fb19375b2929d39281b5894cc88b8f584741479b1d1dc39cf9b3859314da57fd`

## `nitro-attestation-document-boot.cbor`

- What it is: a Nitro attestation document (4461 bytes) as a node receives it from its own
  Nitro Secure Module at boot, issued to a debug-mode enclave. PCR0, PCR1 and PCR2 are all
  zero, user data and nonce are null. Its payload is an indefinite-length map. `module_id`
  `i-00e27c4213a488340-enc01a0f58c05ad8fe0`, time 2026-10-01T03:39:51Z.
- Origin: recorded by the maintainers of this repository from an enclave of the alpha
  environment of the service.
- License: the license of this repository (Apache License 2.0).
- SHA-256: `105d27b5da899ed8e9f4815f240e72262ae18181b2582101cfc20a07de09d309`

## `unrelated-root.der`

- What it is: a self-signed X.509 certificate of a certificate authority (DER, 503 bytes)
  with the subject `CN=unrelated-root, O=Pickle Test` and an ECDSA P-384 key, valid from
  2026-09-30 to 2126-09-06. No document of this directory chains to it. The tests pass it as
  the trust root in the place of the AWS Nitro Enclaves Root-G1 and expect the verification
  to refuse the document: the copy of the AWS root that a document carries is not a ground
  for trust. Its private key is not in this repository.
- Origin: made by the maintainers of this repository for these tests.
- License: the license of this repository (Apache License 2.0).
- SHA-256: `24d6b5c9f929a8063e17c5e94187d3fdc123ac4a847e24cc0ef54b6a7cd92639`

## `fulcio-certificate-v2.4.0-rc.1.der`

- What it is: the certificate of the attestation of the release statement of the tag
  `v2.4.0-rc.1` of this repository (X.509, DER, 1930 bytes): the certificate that the
  certificate authority of the public instance of Sigstore issued to the workflow run that
  built that tag, for an ECDSA P-256 key, valid from 2026-11-24T17:48:31Z to
  2026-11-24T17:58:31Z, under the intermediate certificate
  `protocol/trust/fulcio-intermediate.pem`. Its extensions `1.3.6.1.4.1.57264.1.{number}`
  state the run: the workflow file `.github/workflows/enclave-build.yml` at the commit
  `3f84e8368fcdf1f89e42ca629670bfe0989b6f13` (9 and 10), a runner GitHub hosts (11), the
  repository `https://github.com/pickle-com/credential-enclave` with the identifiers
  `1400118248` and `151645824` (12, 15 and 17), the commit
  `4c21e0083064aec5300f6f8472a796607e83d9f3` and the ref `refs/tags/v2.4.0-rc.1` (13 and 14),
  the push that started the run (20) and the visibility `public` (22). The tests read the
  certificate and its extensions with the reader of the protocol crate, verify that the
  intermediate certificate issued it, and validate its path at the two ends of its validity.
- Origin: `verificationMaterial.certificate.rawBytes` of the Sigstore bundle of that
  attestation, decoded from standard base64 without a change.
- License: a certificate of a public attestation is a public value. The file is under the
  license of this repository (Apache License 2.0).
- SHA-256: `409a56076de2836d460b02ccf40fb00a73dc77a4c3472d2c4c2118f5af2ec443`

## `verification-cases.json`

- What it is: the cases of the verification of a proof, of an operator signature and of a
  node that `protocol/vectors.json` carries in its section `verification`: the values the
  cases are verified with (`trust`), and for each case its input and the verdict it is made
  for. The certificate authorities, the transparency log, the operator keys and the Nitro
  root of these cases are made for the tests: their private keys signed the cases and are in
  no file. An ECDSA signature is not the same at every run, so the cases are kept in this file
  and not made anew by the generator of the test vectors. The generator reads the file,
  computes the verdict of every case with the functions of the protocol crate, and stops when
  a verdict is not the one the case is made for. A test of `protocol/src/testing.rs` does the
  same comparison.
- Origin: written by the test `write_the_cases_of_the_test_vectors` of
  `protocol/src/testing.rs`, which runs only when it is named
  (`cargo test -p credential-enclave-protocol --lib -- --ignored write_the_cases_of_the_test_vectors`).
  After that run `protocol/vectors.json` is written anew as well.
- License: the license of this repository (Apache License 2.0).

## `verification-cases-hybrid.json`

- What it is: the cases of the verification of a node whose binding states the hash of a
  hybrid sealing key, on the path of a Nitro attestation document, that
  `protocol/vectors.json` carries in `hybrid.verification`: the values the cases are verified
  with (`trust`), and for each case its material, the verdict it is made for and the hybrid
  sealing key a verifier holds after it. The cases of `verification-cases.json` are of nodes
  whose bindings state no such hash and stay as they are. The certificate authorities, the
  transparency log, the operator keys and the Nitro root of these cases are made for the
  tests as those of `verification-cases.json` are, and their signatures are not the same at
  every run for the same reason. The generator reads the file, computes the verdict of every
  case, and stops when a verdict or the key a verifier holds is not the one the case is made
  for. A test of `protocol/src/testing.rs` does the same comparison.
- Origin: written by the test `write_the_hybrid_cases_of_the_test_vectors` of
  `protocol/src/testing.rs`, which runs only when it is named
  (`cargo test -p credential-enclave-protocol --lib -- --ignored write_the_hybrid_cases_of_the_test_vectors`).
  After that run `protocol/vectors.json` is written anew as well.
- License: the license of this repository (Apache License 2.0).
