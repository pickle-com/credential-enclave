//! What the tests of this crate build their inputs with: attestation documents under a
//! certificate authority of the tests, and the proofs and operator signatures of releases
//! under a trust of the tests. Only tests compile this module.

use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::binding::Env;
use crate::encoding::{b64u, base64, hex, to_json};
use crate::release::{operator_key_id, ReleaseStatement, Repository, Trust};

/// The time of the attestation documents the tests build: 2026-09-21, inside the validity of
/// the leaf certificates of [`NitroAuthority`] (2026-09-01 to 2026-10-01).
pub const DOCUMENT_TIME_MS: u64 = 1_790_000_000_000;

/// The measurement of the attestation documents the tests build.
pub const PCRS: [[u8; 48]; 3] = [[0xa0; 48], [0xa1; 48], [0xa2; 48]];

// CBOR writers.

const CBOR_UNSIGNED: u8 = 0;
const CBOR_BYTES: u8 = 2;
const CBOR_TEXT: u8 = 3;
const CBOR_ARRAY: u8 = 4;
const CBOR_MAP: u8 = 5;

fn head(major: u8, argument: u64) -> Vec<u8> {
    let major = major << 5;
    if argument < 24 {
        vec![major | argument as u8]
    } else if argument <= 0xff {
        vec![major | 24, argument as u8]
    } else if argument <= 0xffff {
        let mut out = vec![major | 25];
        out.extend_from_slice(&(argument as u16).to_be_bytes());
        out
    } else if argument <= 0xffff_ffff {
        let mut out = vec![major | 26];
        out.extend_from_slice(&(argument as u32).to_be_bytes());
        out
    } else {
        let mut out = vec![major | 27];
        out.extend_from_slice(&argument.to_be_bytes());
        out
    }
}

fn cbor_text(text: &str) -> Vec<u8> {
    let mut out = head(CBOR_TEXT, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
    out
}

fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = head(CBOR_BYTES, bytes.len() as u64);
    out.extend_from_slice(bytes);
    out
}

/// A certificate authority shaped like the one of Nitro attestation: a P-384 root, one
/// intermediate and a leaf whose key signs documents.
pub struct NitroAuthority {
    pub root: Vec<u8>,
    pub intermediate: Vec<u8>,
    pub leaf: Vec<u8>,
    pub leaf_key: EcdsaKeyPair,
}

fn certificate_params(name: &str, ca: bool) -> rcgen::CertificateParams {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    if ca {
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2036, 1, 1);
    } else {
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.not_before = rcgen::date_time_ymd(2026, 9, 1);
        params.not_after = rcgen::date_time_ymd(2026, 10, 1);
    }
    params
}

impl NitroAuthority {
    pub fn new() -> NitroAuthority {
        let key = || rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let root_key = key();
        let root = certificate_params("test attestation root", true)
            .self_signed(&root_key)
            .unwrap();
        let intermediate_key = key();
        let intermediate = certificate_params("test attestation zone", true)
            .signed_by(&intermediate_key, &root, &root_key)
            .unwrap();
        let leaf_key = key();
        let leaf = certificate_params("test enclave", false)
            .signed_by(&leaf_key, &intermediate, &intermediate_key)
            .unwrap();
        NitroAuthority {
            root: root.der().to_vec(),
            intermediate: intermediate.der().to_vec(),
            leaf: leaf.der().to_vec(),
            leaf_key: EcdsaKeyPair::from_pkcs8(
                &ECDSA_P384_SHA384_FIXED_SIGNING,
                &leaf_key.serialize_der(),
                &SystemRandom::new(),
            )
            .unwrap(),
        }
    }
}

/// The parts of an attestation document the tests build. `payload_pairs` are the encoded key
/// and value pairs of the payload map, in the key order of a real document. `indefinite`
/// writes the payload map with an indefinite length, as the NSM does.
#[derive(Clone)]
pub struct NitroParts {
    payload_pairs: Vec<(&'static str, Vec<u8>)>,
    pub indefinite: bool,
    pub tagged: bool,
}

impl NitroParts {
    /// The parts of a document of an enclave with the measurement `pcrs` and the user data
    /// `user_data`, made at [`DOCUMENT_TIME_MS`].
    pub fn new(authority: &NitroAuthority, user_data: &[u8], pcrs: &[[u8; 48]; 3]) -> NitroParts {
        let mut pcrs_value = head(CBOR_MAP, 16);
        for index in 0..16u64 {
            pcrs_value.extend(head(CBOR_UNSIGNED, index));
            let value = pcrs.get(index as usize).copied().unwrap_or([0u8; 48]);
            pcrs_value.extend(cbor_bytes(&value));
        }
        let mut cabundle = head(CBOR_ARRAY, 2);
        cabundle.extend(cbor_bytes(&authority.root));
        cabundle.extend(cbor_bytes(&authority.intermediate));
        NitroParts {
            payload_pairs: vec![
                (
                    "module_id",
                    cbor_text("i-0123456789abcdef0-enc0123456789abcdef"),
                ),
                ("digest", cbor_text("SHA384")),
                ("timestamp", head(CBOR_UNSIGNED, DOCUMENT_TIME_MS)),
                ("pcrs", pcrs_value),
                ("certificate", cbor_bytes(&authority.leaf)),
                ("cabundle", cabundle),
                ("public_key", vec![0xf6]),
                ("user_data", cbor_bytes(user_data)),
                ("nonce", vec![0xf6]),
            ],
            indefinite: true,
            tagged: false,
        }
    }

    fn set(mut self, key: &'static str, value: Vec<u8>) -> NitroParts {
        let pair = self
            .payload_pairs
            .iter_mut()
            .find(|(name, _)| *name == key)
            .unwrap();
        pair.1 = value;
        self
    }

    pub fn with_timestamp(self, timestamp_ms: u64) -> NitroParts {
        self.set("timestamp", head(CBOR_UNSIGNED, timestamp_ms))
    }

    pub fn with_null_user_data(self) -> NitroParts {
        self.set("user_data", vec![0xf6])
    }

    fn payload(&self) -> Vec<u8> {
        let mut out = if self.indefinite {
            vec![0xbf]
        } else {
            head(CBOR_MAP, self.payload_pairs.len() as u64)
        };
        for (key, value) in &self.payload_pairs {
            out.extend(cbor_text(key));
            out.extend_from_slice(value);
        }
        if self.indefinite {
            out.push(0xff);
        }
        out
    }

    /// The document, signed by `key` over the Sig_structure of its parts.
    pub fn signed_by(&self, key: &EcdsaKeyPair) -> Vec<u8> {
        let protected = [0xa1, 0x01, 0x38, 0x22];
        let payload = self.payload();
        let mut message = vec![0x84, 0x6a];
        message.extend_from_slice(b"Signature1");
        message.extend(cbor_bytes(&protected));
        message.extend(cbor_bytes(&[]));
        message.extend(cbor_bytes(&payload));
        let signature = key.sign(&SystemRandom::new(), &message).unwrap();
        let mut out = if self.tagged { vec![0xd2] } else { Vec::new() };
        out.extend(head(CBOR_ARRAY, 4));
        out.extend(cbor_bytes(&protected));
        out.extend(head(CBOR_MAP, 0));
        out.extend(cbor_bytes(&payload));
        out.extend(cbor_bytes(signature.as_ref()));
        out
    }
}

/// An attestation document of an enclave with the measurement `pcrs` whose user data is
/// `user_data`, under `authority`.
pub fn nitro_document(
    authority: &NitroAuthority,
    user_data: &[u8],
    pcrs: &[[u8; 48]; 3],
) -> Vec<u8> {
    NitroParts::new(authority, user_data, pcrs).signed_by(&authority.leaf_key)
}

/// The time the transparency log of the tests took its entries at, in Unix epoch seconds:
/// 2026-09-21, inside the validity of the certificates of [`Releases`].
pub const INTEGRATED_TIME: u64 = 1_790_000_000;

/// The repository of the releases the tests build.
pub fn repository() -> Repository {
    Repository {
        address: "https://github.com/pickle-com/credential-enclave".to_string(),
        id: "1400118248".to_string(),
        owner_id: "151645824".to_string(),
    }
}

/// What makes the releases of the tests: a certificate authority shaped like the one of
/// Sigstore (a root, an intermediate that issues the certificates of workflow runs), a
/// transparency log and an operator signing key, and the trust that takes them.
pub struct Releases {
    pub root_der: Vec<u8>,
    pub intermediate_der: Vec<u8>,
    intermediate: rcgen::Certificate,
    intermediate_key: rcgen::KeyPair,
    pub log_key: EcdsaKeyPair,
    pub log_spki: Vec<u8>,
    pub operator_key: EcdsaKeyPair,
    pub nitro: NitroAuthority,
}

/// The DER of the SubjectPublicKeyInfo of an ECDSA P-256 public key given as its uncompressed
/// point.
pub fn p256_spki(point: &[u8]) -> Vec<u8> {
    let mut spki = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    spki.extend_from_slice(point);
    spki
}

fn p256_key() -> EcdsaKeyPair {
    let random = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random).unwrap()
}

/// What the certificate of a workflow run states in its extensions
/// `1.3.6.1.4.1.57264.1.{number}`.
#[derive(Clone)]
pub struct RunIdentity {
    pub extensions: Vec<(u8, String)>,
}

impl RunIdentity {
    /// The identity of the run the push of the tag `release` started at `git_commit` in the
    /// repository of the tests.
    pub fn of(release: &str, git_commit: &str) -> RunIdentity {
        let repository = repository();
        RunIdentity {
            extensions: vec![
                (8, "https://token.actions.githubusercontent.com".to_string()),
                (12, repository.address),
                (13, git_commit.to_string()),
                (14, format!("refs/tags/{release}")),
                (15, repository.id),
                (17, repository.owner_id),
                (20, "push".to_string()),
            ],
        }
    }

    pub fn with(mut self, number: u8, value: &str) -> RunIdentity {
        self.extensions.retain(|(known, _)| *known != number);
        self.extensions.push((number, value.to_string()));
        self
    }

    pub fn without(mut self, number: u8) -> RunIdentity {
        self.extensions.retain(|(known, _)| *known != number);
        self
    }
}

impl Releases {
    pub fn new() -> Releases {
        let key = || rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let root_key = key();
        let root = certificate_params("test release root", true)
            .self_signed(&root_key)
            .unwrap();
        let intermediate_key = key();
        let intermediate = certificate_params("test release intermediate", true)
            .signed_by(&intermediate_key, &root, &root_key)
            .unwrap();
        let log_key = p256_key();
        let log_spki = p256_spki(log_key.public_key().as_ref());
        Releases {
            root_der: root.der().to_vec(),
            intermediate_der: intermediate.der().to_vec(),
            intermediate,
            intermediate_key,
            log_key,
            log_spki,
            operator_key: p256_key(),
            nitro: NitroAuthority::new(),
        }
    }

    /// The trust that takes the releases of this value.
    pub fn trust(&self) -> Trust {
        Trust::new(
            vec![self.nitro.root.clone()],
            vec![(self.root_der.clone(), self.intermediate_der.clone())],
            vec![self.log_spki.clone()],
            repository(),
            vec![self.operator_key.public_key().as_ref().to_vec()],
        )
        .unwrap()
    }

    /// The identifier of the operator key.
    pub fn operator_key_id(&self) -> String {
        operator_key_id(self.operator_key.public_key().as_ref())
    }

    /// The certificate of a workflow run with the identity `identity`, and its key. The
    /// certificate is valid for the ten minutes around [`INTEGRATED_TIME`].
    pub fn run_certificate(&self, identity: &RunIdentity) -> (Vec<u8>, EcdsaKeyPair) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.not_before = rcgen::date_time_ymd(2026, 9, 1);
        params.not_after = rcgen::date_time_ymd(2026, 10, 1);
        for (number, value) in &identity.extensions {
            // The value of an extension: the DER of one UTF8String.
            let mut der = vec![0x0c, value.len() as u8];
            assert!(value.len() < 128);
            der.extend_from_slice(value.as_bytes());
            params
                .custom_extensions
                .push(rcgen::CustomExtension::from_oid_content(
                    &[1, 3, 6, 1, 4, 1, 57264, 1, u64::from(*number)],
                    der,
                ));
        }
        let certificate = params
            .signed_by(&key, &self.intermediate, &self.intermediate_key)
            .unwrap();
        let signer = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &key.serialize_der(),
            &SystemRandom::new(),
        )
        .unwrap();
        (certificate.der().to_vec(), signer)
    }

    /// The proof of the release statement `statement`: a Sigstore bundle of the form GitHub
    /// writes for an attestation, signed by a workflow run with the identity of that release
    /// and recorded by the transparency log of the tests.
    pub fn proof(&self, statement: &Value) -> Value {
        let release = statement["release"].as_str().unwrap_or_default();
        let git_commit = statement["git_commit"].as_str().unwrap_or_default();
        self.proof_with(statement, &RunIdentity::of(release, git_commit))
    }

    /// Like [`Releases::proof`], with the identity of the workflow run given.
    pub fn proof_with(&self, statement: &Value, identity: &RunIdentity) -> Value {
        ProofParts::new(self, statement, identity).bundle(self)
    }

    /// The operator signature of `statement` for `env`, by the operator key of the tests.
    pub fn operator_signature(&self, statement: &ReleaseStatement, env: Env) -> Value {
        let signed = crate::release::operator_approval_bytes(env.as_str(), statement);
        let signature = self
            .operator_key
            .sign(&SystemRandom::new(), &signed)
            .unwrap();
        json!({
            "v": 4,
            "env": env.as_str(),
            "key": self.operator_key_id(),
            "sig": b64u(signature.as_ref()),
        })
    }
}

/// The parts of a proof, before they are assembled: a test changes one and assembles.
pub struct ProofParts {
    pub certificate: Vec<u8>,
    pub key: EcdsaKeyPair,
    pub payload_type: String,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
    pub integrated_time: u64,
    pub log_index: u64,
    /// The hashes of the other leaves of the tree of the log: the entry is the last leaf.
    pub earlier_leaves: Vec<[u8; 32]>,
}

fn leaf_hash(body: &[u8]) -> [u8; 32] {
    let mut hashed = Sha256::new();
    hashed.update([0x00]);
    hashed.update(body);
    hashed.finalize().into()
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hashed = Sha256::new();
    hashed.update([0x01]);
    hashed.update(left);
    hashed.update(right);
    hashed.finalize().into()
}

/// The root of the Merkle tree of `leaves` (RFC 6962 section 2.1).
fn tree_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves {
        [] => Sha256::digest([]).into(),
        [leaf] => *leaf,
        _ => {
            let split = leaves.len().next_power_of_two() / 2;
            node_hash(&tree_root(&leaves[..split]), &tree_root(&leaves[split..]))
        }
    }
}

/// The audit path of the leaf `index` of `leaves` (RFC 6962 section 2.1.1).
fn audit_path(index: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let split = leaves.len().next_power_of_two() / 2;
    if index < split {
        let mut path = audit_path(index, &leaves[..split]);
        path.push(tree_root(&leaves[split..]));
        path
    } else {
        let mut path = audit_path(index - split, &leaves[split..]);
        path.push(tree_root(&leaves[..split]));
        path
    }
}

impl ProofParts {
    pub fn new(releases: &Releases, statement: &Value, identity: &RunIdentity) -> ProofParts {
        let (certificate, key) = releases.run_certificate(identity);
        let payload = to_json(&json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "subject", "digest": {"sha256": hex(&[0x5a; 32])}}],
            "predicateType": "https://pickle.com/credential-enclave/statement/v4",
            "predicate": statement,
        }));
        let mut parts = ProofParts {
            certificate,
            key,
            payload_type: "application/vnd.in-toto+json".to_string(),
            payload,
            signature: Vec::new(),
            integrated_time: INTEGRATED_TIME,
            log_index: 150_000_004,
            earlier_leaves: (0u8..4).map(|index| [index; 32]).collect(),
        };
        parts.sign();
        parts
    }

    /// Signs the payload again with the key of the certificate.
    pub fn sign(&mut self) {
        let mut encoded = format!(
            "DSSEv1 {} {} {} ",
            self.payload_type.len(),
            self.payload_type,
            self.payload.len()
        )
        .into_bytes();
        encoded.extend_from_slice(&self.payload);
        self.signature = self
            .key
            .sign(&SystemRandom::new(), &encoded)
            .unwrap()
            .as_ref()
            .to_vec();
    }

    /// The body of the entry of the log: the `dsse` record of the payload, the signature and
    /// the certificate.
    pub fn entry_body(&self) -> Vec<u8> {
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64(&self.certificate)
        );
        to_json(&json!({
            "apiVersion": "0.0.1",
            "kind": "dsse",
            "spec": {
                "envelopeHash": {"algorithm": "sha256", "value": hex(&[0x77; 32])},
                "payloadHash": {"algorithm": "sha256", "value": hex(&Sha256::digest(&self.payload))},
                "signatures": [{
                    "signature": base64(&self.signature),
                    "verifier": base64(pem.as_bytes()),
                }],
            },
        }))
    }

    /// The bundle: the certificate, the envelope and the entry of the log, with the signed
    /// entry timestamp and the inclusion proof the log of `releases` gives for it.
    pub fn bundle(&self, releases: &Releases) -> Value {
        self.bundle_of(releases, &self.entry_body())
    }

    /// Like [`ProofParts::bundle`], with the body of the entry given.
    pub fn bundle_of(&self, releases: &Releases, body: &[u8]) -> Value {
        let random = SystemRandom::new();
        let log_id: [u8; 32] = Sha256::digest(&releases.log_spki).into();
        let body_text = base64(body);
        let promised = format!(
            "{{\"body\":\"{body_text}\",\"integratedTime\":{},\"logID\":\"{}\",\"logIndex\":{}}}",
            self.integrated_time,
            hex(&log_id),
            self.log_index
        );
        let timestamp = releases.log_key.sign(&random, promised.as_bytes()).unwrap();
        let mut leaves = self.earlier_leaves.clone();
        leaves.push(leaf_hash(body));
        let index = leaves.len() - 1;
        let root = tree_root(&leaves);
        let note = format!(
            "rekor.sigstore.dev - 1193050959916656506\n{}\n{}\n",
            leaves.len(),
            base64(&root)
        );
        let mut line = log_id[..4].to_vec();
        line.extend_from_slice(
            releases
                .log_key
                .sign(&random, note.as_bytes())
                .unwrap()
                .as_ref(),
        );
        let checkpoint = format!("{note}\n\u{2014} rekor.sigstore.dev {}\n", base64(&line));
        json!({
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": {"rawBytes": base64(&self.certificate)},
                "tlogEntries": [{
                    "logIndex": self.log_index.to_string(),
                    "logId": {"keyId": base64(&log_id)},
                    "kindVersion": {"kind": "dsse", "version": "0.0.1"},
                    "integratedTime": self.integrated_time.to_string(),
                    "inclusionPromise": {"signedEntryTimestamp": base64(timestamp.as_ref())},
                    "inclusionProof": {
                        "logIndex": index.to_string(),
                        "rootHash": base64(&root),
                        "treeSize": leaves.len().to_string(),
                        "hashes": audit_path(index, &leaves).iter().map(|hash| base64(hash)).collect::<Vec<String>>(),
                        "checkpoint": {"envelope": checkpoint},
                    },
                    "canonicalizedBody": body_text,
                }],
            },
            "dsseEnvelope": {
                "payload": base64(&self.payload),
                "payloadType": self.payload_type,
                "signatures": [{"sig": base64(&self.signature)}],
            },
        })
    }
}

/// The release statement of a node release of the tests with the measurement `pcrs`.
pub fn node_statement(release: &str, pcrs: &[[u8; 48]; 3]) -> Value {
    json!({
        "kind": "node",
        "release": release,
        "git_commit": "0123456789abcdef0123456789abcdef01234567",
        "pcr0": hex(&pcrs[0]),
        "pcr1": hex(&pcrs[1]),
        "pcr2": hex(&pcrs[2]),
        "inputs": {"Cargo.lock": hex(&[0x01; 32])},
    })
}

/// The release statement of a definition release of the tests for the definition bytes
/// `definitions`.
pub fn definitions_statement(release: &str, definitions: &[u8]) -> Value {
    json!({
        "kind": "definitions",
        "release": release,
        "git_commit": "0123456789abcdef0123456789abcdef01234567",
        "sha256": hex(&Sha256::digest(definitions)),
    })
}

/// The release statement of a program release of the tests for the source `source`.
pub fn program_statement(version: u64, source: &[u8]) -> Value {
    json!({
        "kind": "program",
        "release": format!("secure-program-v{version}"),
        "git_commit": "0123456789abcdef0123456789abcdef01234567",
        "version": version,
        "sha256": hex(&Sha256::digest(source)),
    })
}

// The cases of the test vectors that hold a signature this crate does not make the same way
// twice.

/// The order of the group of P-256, big-endian.
const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// The two integers of an ECDSA signature in ASN.1 DER, each as 32 big-endian bytes.
fn der_integers(signature: &[u8]) -> ([u8; 32], [u8; 32]) {
    assert_eq!(signature[0], 0x30);
    let mut at = 2;
    let mut integers = [[0u8; 32]; 2];
    for integer in &mut integers {
        assert_eq!(signature[at], 0x02);
        let length = usize::from(signature[at + 1]);
        let bytes = &signature[at + 2..at + 2 + length];
        let bytes = bytes.strip_prefix(&[0u8]).unwrap_or(bytes);
        integer[32 - bytes.len()..].copy_from_slice(bytes);
        at += 2 + length;
    }
    (integers[0], integers[1])
}

/// The ASN.1 DER of an ECDSA signature with the integers `r` and `s`.
fn der_signature(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let integer = |value: &[u8; 32]| {
        let first = value.iter().position(|byte| *byte != 0).unwrap_or(31);
        let mut bytes = value[first..].to_vec();
        if bytes[0] & 0x80 != 0 {
            bytes.insert(0, 0);
        }
        let mut out = vec![0x02, bytes.len() as u8];
        out.extend(bytes);
        out
    };
    let body = [integer(r), integer(s)].concat();
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

/// The signature that states the same as `signature` with the other of the two values of `s`:
/// `s` and the order of the group minus `s` verify alike, and a signer may write either.
fn with_the_other_s(signature: &[u8]) -> Vec<u8> {
    let (r, s) = der_integers(signature);
    let mut other = [0u8; 32];
    let mut borrow = 0i16;
    for index in (0..32).rev() {
        let difference = i16::from(P256_ORDER[index]) - i16::from(s[index]) - borrow;
        borrow = i16::from(difference < 0);
        other[index] = (difference + 256 * borrow) as u8;
    }
    der_signature(&r, &other)
}

/// True when the `s` of `signature` is above half the order of the group.
fn has_high_s(signature: &[u8]) -> bool {
    const HALF_ORDER: [u8; 32] = [
        0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31,
        0x92, 0xa8,
    ];
    der_integers(signature).1 > HALF_ORDER
}

/// The file the cases are kept in: the generator of the test vectors reads it.
const CASES_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/verification-cases.json"
);

/// The cases of the verification of a proof, of an operator signature and of a node, as the
/// file of the cases holds them: the trust they are verified with, and for each case its
/// input and the verdict it is made for.
///
/// - `proofs`: `check` is 0 for a proof that verifies, and the number of the check that fails
///   otherwise.
/// - `operator_signatures`: `error` is the empty string for a signature that verifies, and
///   `form`, `env`, `key` or `signature` otherwise.
/// - `nodes`: `condition` is the empty string for a node that passes, and the name of the
///   condition that fails otherwise.
pub fn verification_cases() -> Value {
    use crate::binding::{Binding, LogStore, Role};
    use crate::release::{read_statement, ReleaseKind};

    let releases = Releases::new();
    let other = Releases::new();
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let node = node_statement("v3.0.0", &PCRS);
    let identity = RunIdentity::of("v3.0.0", commit);

    let mut proofs: Vec<Value> = Vec::new();
    let mut proof = |name: &str, kind: &str, proof: Value, check: u8| {
        proofs.push(json!({"name": name, "kind": kind, "proof": proof, "check": check}));
    };
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut proof = releases.proof(&node);
        change(&mut proof);
        proof
    };
    let changed_entry = |change: &dyn Fn(&mut Value)| {
        changed(&|proof: &mut Value| change(&mut proof["verificationMaterial"]["tlogEntries"][0]))
    };
    let with_payload = |change: &dyn Fn(String) -> String| {
        let mut parts = ProofParts::new(&releases, &node, &identity);
        parts.payload = change(String::from_utf8(parts.payload.clone()).unwrap()).into_bytes();
        parts.sign();
        parts.bundle(&releases)
    };

    proof("a node release", "node", releases.proof(&node), 0);
    proof(
        "a node release whose tag is a release candidate",
        "node",
        releases.proof(&node_statement("v3.0.0-rc.1", &PCRS)),
        0,
    );
    proof(
        "a program release",
        "program",
        releases.proof(&program_statement(44, b"the source of a secure program")),
        0,
    );
    let definitions = definitions_statement("definitions-v1", b"{}");
    proof(
        "a definition release",
        "definitions",
        releases.proof(&definitions),
        0,
    );

    // 1
    proof(
        "check 1: no entry of the log",
        "node",
        changed(&|proof| proof["verificationMaterial"]["tlogEntries"] = json!([])),
        1,
    );
    proof(
        "check 1: two signatures of the envelope",
        "node",
        changed(&|proof| {
            let signature = proof["dsseEnvelope"]["signatures"][0].clone();
            proof["dsseEnvelope"]["signatures"] = json!([signature.clone(), signature]);
        }),
        1,
    );
    proof(
        "check 1: a chain of certificates in the place of the certificate",
        "node",
        changed(&|proof| {
            let certificate = proof["verificationMaterial"]["certificate"].clone();
            let material = proof["verificationMaterial"].as_object_mut().unwrap();
            material.remove("certificate");
            material.insert(
                "x509CertificateChain".to_string(),
                json!({"certificates": [certificate]}),
            );
        }),
        1,
    );

    // 2
    proof(
        "check 2: another payload type",
        "node",
        changed(&|proof| proof["dsseEnvelope"]["payloadType"] = json!("application/json")),
        2,
    );
    proof(
        "check 2: another predicate type",
        "node",
        with_payload(&|payload| payload.replace("statement/v4", "statement/v3")),
        2,
    );
    proof(
        "check 2: a payload that names a key twice",
        "node",
        with_payload(&|payload| {
            payload.replacen(
                "\"kind\":\"node\"",
                "\"kind\":\"program\",\"kind\":\"node\"",
                1,
            )
        }),
        2,
    );
    proof(
        "check 2: the statement of a definition release asked for as a node release",
        "node",
        releases.proof(&definitions),
        2,
    );
    proof(
        "check 2: a tag of another form",
        "node",
        releases.proof(&node_statement("v3.0.0-alpha-check", &PCRS)),
        2,
    );
    proof(
        "check 2: the measurement of an enclave in debug mode",
        "node",
        releases.proof(&node_statement(
            "v3.0.0",
            &[[0xa0; 48], [0x00; 48], [0xa2; 48]],
        )),
        2,
    );

    // 3
    proof(
        "check 3: the time of the entry as a JSON number",
        "node",
        changed_entry(&|entry| entry["integratedTime"] = json!(INTEGRATED_TIME)),
        3,
    );

    // 4
    proof(
        "check 4: a certificate of a certificate authority that is not of the trust",
        "node",
        other.proof(&node),
        4,
    );
    let mut late = ProofParts::new(&releases, &node, &identity);
    late.integrated_time = INTEGRATED_TIME + 40 * 86_400;
    proof(
        "check 4: an entry the log took after the certificate ended",
        "node",
        late.bundle(&releases),
        4,
    );
    proof(
        "check 4: the intermediate certificate in the place of the certificate",
        "node",
        changed(&|proof| {
            proof["verificationMaterial"]["certificate"]["rawBytes"] =
                json!(base64(&releases.intermediate_der))
        }),
        4,
    );

    // 5
    for (number, value, what) in [
        (8u8, "https://accounts.google.com", "another token issuer"),
        (
            12,
            "https://github.com/pickle-com/other",
            "another repository",
        ),
        (
            13,
            "ffffffffffffffffffffffffffffffffffffffff",
            "another commit",
        ),
        (14, "refs/heads/main", "a branch in the place of the tag"),
        (15, "1", "another repository identifier"),
        (17, "2", "another owner identifier"),
        (20, "workflow_dispatch", "a run that no push started"),
    ] {
        proof(
            &format!("check 5: {what}"),
            "node",
            releases.proof_with(&node, &identity.clone().with(number, value)),
            5,
        );
    }
    proof(
        "check 5: a certificate that does not state the commit",
        "node",
        releases.proof_with(&node, &identity.clone().without(13)),
        5,
    );

    // 6
    let mut forged = ProofParts::new(&releases, &node, &identity);
    forged.signature = ProofParts::new(&releases, &node, &identity).signature;
    proof(
        "check 6: the signature of another key",
        "node",
        forged.bundle(&releases),
        6,
    );

    // 7
    let parts = ProofParts::new(&releases, &node, &identity);
    proof(
        "check 7: the entry of a log that is not of the trust",
        "node",
        parts.bundle(&other),
        7,
    );
    let mut body: Value = serde_json::from_slice(&parts.entry_body()).unwrap();
    body["spec"]["payloadHash"]["value"] = json!(hex(&[0u8; 32]));
    proof(
        "check 7: an entry that records another payload",
        "node",
        parts.bundle_of(&releases, &to_json(&body)),
        7,
    );
    proof(
        "check 7: another index than the one the log signed for",
        "node",
        changed_entry(&|entry| entry["logIndex"] = json!("150000005")),
        7,
    );
    proof(
        "check 7: an audit path that does not lead to the root hash",
        "node",
        changed_entry(&|entry| entry["inclusionProof"]["hashes"][0] = json!(base64(&[9u8; 32]))),
        7,
    );
    proof(
        "check 7: a checkpoint of another tree size",
        "node",
        changed_entry(&|entry| {
            let note = entry["inclusionProof"]["checkpoint"]["envelope"]
                .as_str()
                .unwrap()
                .replacen("\n5\n", "\n6\n", 1);
            entry["inclusionProof"]["checkpoint"]["envelope"] = json!(note);
        }),
        7,
    );

    // The operator signature.
    let stated = read_statement(&node, ReleaseKind::Node).unwrap();
    let mut signatures: Vec<Value> = Vec::new();
    let mut signature = |name: &str, env: Env, statement: &Value, signature: Value, error: &str| {
        signatures.push(json!({
            "name": name,
            "env": env.as_str(),
            "statement": statement,
            "operator_signature": signature,
            "error": error,
        }));
    };
    let for_prod = releases.operator_signature(&stated, Env::Prod);
    let raw = crate::encoding::b64u_decode(for_prod["sig"].as_str().unwrap()).unwrap();
    let (low, high) = match has_high_s(&raw) {
        true => (with_the_other_s(&raw), raw),
        false => (raw.clone(), with_the_other_s(&raw)),
    };
    let with_sig = |sig: &[u8]| {
        let mut signature = for_prod.clone();
        signature["sig"] = json!(b64u(sig));
        signature
    };
    signature("a signature for prod", Env::Prod, &node, with_sig(&low), "");
    signature(
        "the same signature with the other value of s",
        Env::Prod,
        &node,
        with_sig(&high),
        "",
    );
    signature(
        "a signature of a definition release for dev",
        Env::Dev,
        &definitions,
        releases.operator_signature(
            &read_statement(&definitions, ReleaseKind::Definitions).unwrap(),
            Env::Dev,
        ),
        "",
    );
    signature(
        "a signature for prod at a verifier of dev",
        Env::Dev,
        &node,
        for_prod.clone(),
        "env",
    );
    let mut renamed = releases.operator_signature(&stated, Env::Dev);
    renamed["env"] = json!("prod");
    signature(
        "a signature for dev that names prod",
        Env::Prod,
        &node,
        renamed,
        "signature",
    );
    signature(
        "a signature for another release",
        Env::Prod,
        &node_statement("v3.0.1", &PCRS),
        for_prod.clone(),
        "signature",
    );
    signature(
        "a signature of a key that is not of the trust",
        Env::Prod,
        &node,
        other.operator_signature(&stated, Env::Prod),
        "key",
    );
    let mut earlier = for_prod.clone();
    earlier["v"] = json!(3);
    signature(
        "a signature of another version",
        Env::Prod,
        &node,
        earlier,
        "form",
    );

    // The node. The nodes of these cases state no hybrid sealing key: the cases of a node that
    // states one are those of `hybrid_verification_cases`.
    let log = LogStore::new("pickle-credential-log", "us-west-2", "000000000000", 32).unwrap();
    let keys = crate::keys::NodeKeys::from_random(&[0x11; 32], &[0x22; 32], &[0x23; 32]);
    let bound = |env: Env, role: Role, log: &LogStore| {
        let binding = Binding {
            seal_hybrid_hash: None,
            ..Binding::of(&keys, env, role, log)
        };
        binding.to_bytes()
    };
    let material = |binding: &[u8], pcrs: &[[u8; 48]; 3]| {
        json!({
            "document": b64u(&nitro_document(&releases.nitro, binding, pcrs)),
            "proof": releases.proof(&node),
            "operator_signature": releases.operator_signature(&stated, Env::Prod),
        })
    };
    let call = bound(Env::Prod, Role::Call, &log);
    let mut nodes: Vec<Value> = Vec::new();
    let mut verified = |name: &str, material: Value, condition: &str| {
        nodes.push(json!({
            "name": name,
            "verifier": {"env": "prod", "log": log.to_value(), "format": 4, "local": false},
            "material": material,
            "condition": condition,
        }));
    };
    verified("a node of the call role", material(&call, &PCRS), "");
    verified(
        "a node of the reserve role",
        material(&bound(Env::Prod, Role::Reserve, &log), &PCRS),
        "",
    );
    let mut under_another_root = material(&call, &PCRS);
    under_another_root["document"] = json!(b64u(&nitro_document(&other.nitro, &call, &PCRS)));
    verified(
        "attestation: a document under a root that is not of the trust",
        under_another_root,
        "attestation",
    );
    verified(
        "attestation: the document of an enclave in debug mode",
        material(&call, &[[0u8; 48], [0u8; 48], [0u8; 48]]),
        "attestation",
    );
    let mut unbound = material(&call, &PCRS);
    unbound["document"] = json!(b64u(
        &NitroParts::new(&releases.nitro, &call, &PCRS)
            .with_null_user_data()
            .signed_by(&releases.nitro.leaf_key)
    ));
    verified(
        "attestation: a document without a binding",
        unbound,
        "attestation",
    );
    let mut local = material(&call, &PCRS);
    local["document"] = json!(b64u(&crate::attestation::local_document(&call)));
    verified(
        "attestation: the document of a development node",
        local,
        "attestation",
    );
    verified(
        "proof: a release statement of another measurement",
        material(&call, &[[0xb0; 48], [0xb1; 48], [0xb2; 48]]),
        "proof",
    );
    let mut for_dev = material(&call, &PCRS);
    for_dev["operator_signature"] = releases.operator_signature(&stated, Env::Dev);
    verified(
        "operator_signature: a signature for another env",
        for_dev,
        "operator_signature",
    );
    let mut unsigned = material(&call, &PCRS);
    unsigned
        .as_object_mut()
        .unwrap()
        .remove("operator_signature");
    verified(
        "operator_signature: no signature",
        unsigned,
        "operator_signature",
    );
    verified(
        "placement: a node of another env",
        material(&bound(Env::Dev, Role::Call, &log), &PCRS),
        "placement",
    );
    let elsewhere =
        LogStore::new("pickle-credential-log", "us-west-2", "000000000000", 64).unwrap();
    verified(
        "placement: a node of another log store",
        material(&bound(Env::Prod, Role::Call, &elsewhere), &PCRS),
        "placement",
    );

    json!({
        "trust": trust_value(&releases),
        "proofs": proofs,
        "operator_signatures": signatures,
        "nodes": nodes,
    })
}

/// The trust of `releases` as a file of cases names it.
fn trust_value(releases: &Releases) -> Value {
    json!({
        "nitro_roots": [b64u(&releases.nitro.root)],
        "certificate_authorities": [{
            "root": b64u(&releases.root_der),
            "intermediate": b64u(&releases.intermediate_der),
        }],
        "transparency_logs": [b64u(&releases.log_spki)],
        "repository": {
            "address": repository().address,
            "id": repository().id,
            "owner_id": repository().owner_id,
        },
        "operator_keys": [{
            "key": releases.operator_key_id(),
            "public": b64u(releases.operator_key.public_key().as_ref()),
        }],
    })
}

/// The file the cases of the rule of the hybrid sealing key are kept in: the generator of the
/// test vectors reads it.
const HYBRID_CASES_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/verification-cases-hybrid.json"
);

/// The cases of the verification of a node whose binding states a hybrid sealing key, as the
/// file of these cases holds them: the trust they are verified with, and for each case its
/// material, the verdict it is made for (`condition`, as in [`verification_cases`]) and
/// `seal_hybrid`, the hybrid sealing key the verification returns for a node that passes, null
/// when it returns none.
pub fn hybrid_verification_cases() -> Value {
    use crate::binding::{Binding, LogStore, Role};
    use crate::release::{read_statement, ReleaseKind};

    let releases = Releases::new();
    let node = node_statement("v3.0.0", &PCRS);
    let stated = read_statement(&node, ReleaseKind::Node).unwrap();
    let log = LogStore::new("pickle-credential-log", "us-west-2", "000000000000", 32).unwrap();
    let keys = crate::keys::NodeKeys::from_random(&[0x11; 32], &[0x22; 32], &[0x23; 32]);
    let seal_hybrid = keys.seal_hybrid_public();
    let other = crate::seal::HybridPrivate::from_seed(&[0x24; 32]).public();
    let with_hash = Binding::of(&keys, Env::Prod, Role::Call, &log);
    let without_hash = Binding {
        seal_hybrid_hash: None,
        ..with_hash.clone()
    };
    let material = |binding: &Binding, seal_hybrid: Option<Value>| {
        let mut material = json!({
            "document": b64u(&nitro_document(&releases.nitro, &binding.to_bytes(), &PCRS)),
            "proof": releases.proof(&node),
            "operator_signature": releases.operator_signature(&stated, Env::Prod),
        });
        if let Some(seal_hybrid) = seal_hybrid {
            material["seal_hybrid"] = seal_hybrid;
        }
        material
    };
    let mut nodes: Vec<Value> = Vec::new();
    let mut verified = |name: &str, material: Value, condition: &str, returned: Option<&[u8]>| {
        nodes.push(json!({
            "name": name,
            "verifier": {"env": "prod", "log": log.to_value(), "format": 4, "local": false},
            "material": material,
            "condition": condition,
            "seal_hybrid": returned.map(b64u),
        }));
    };
    verified(
        "a node with the hybrid sealing key its binding states",
        material(&with_hash, Some(json!(b64u(&seal_hybrid)))),
        "",
        Some(&seal_hybrid),
    );
    verified(
        "attestation: no hybrid sealing key for a binding that states one",
        material(&with_hash, None),
        "attestation",
        None,
    );
    verified(
        "attestation: the hybrid sealing key of another node",
        material(&with_hash, Some(json!(b64u(&other)))),
        "attestation",
        None,
    );
    verified(
        "a node whose binding states no hybrid sealing key, with a key in its material",
        material(&without_hash, Some(json!(b64u(&seal_hybrid)))),
        "",
        None,
    );
    json!({
        "trust": trust_value(&releases),
        "nodes": nodes,
    })
}

/// The trust a file of cases names.
fn trust_of_cases(cases: &Value) -> Trust {
    let trust = &cases["trust"];
    let bytes = |value: &Value| crate::encoding::b64u_decode(value.as_str().unwrap()).unwrap();
    let list =
        |key: &str| -> Vec<Vec<u8>> { trust[key].as_array().unwrap().iter().map(bytes).collect() };
    let text = |key: &str| trust["repository"][key].as_str().unwrap().to_string();
    Trust::new(
        list("nitro_roots"),
        trust["certificate_authorities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|authority| (bytes(&authority["root"]), bytes(&authority["intermediate"])))
            .collect(),
        list("transparency_logs"),
        Repository {
            address: text("address"),
            id: text("id"),
            owner_id: text("owner_id"),
        },
        trust["operator_keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| bytes(&key["public"]))
            .collect(),
    )
    .unwrap()
}

/// Asserts that every case of `cases` gets the verdict it is made for.
fn assert_verdicts(cases: &Value) {
    use crate::release::{
        read_statement, verify_operator_signature, verify_proof, ApprovalError, ReleaseKind,
    };

    let trust = trust_of_cases(cases);
    for case in cases["proofs"].as_array().unwrap() {
        let kind = ReleaseKind::parse(case["kind"].as_str().unwrap()).unwrap();
        let check =
            verify_proof(&case["proof"], kind, &trust).map_or_else(|error| error.check(), |_| 0);
        assert_eq!(
            u64::from(check),
            case["check"].as_u64().unwrap(),
            "{}",
            case["name"]
        );
    }
    for case in cases["operator_signatures"].as_array().unwrap() {
        let statement = ReleaseKind::ALL
            .into_iter()
            .find_map(|kind| read_statement(&case["statement"], kind))
            .unwrap();
        let env = Env::parse(case["env"].as_str().unwrap()).unwrap();
        let verdict =
            verify_operator_signature(&case["operator_signature"], &statement, env, &trust);
        let error = match verdict {
            Ok(()) => "",
            Err(ApprovalError::Form) => "form",
            Err(ApprovalError::Env) => "env",
            Err(ApprovalError::Key) => "key",
            Err(ApprovalError::Signature) => "signature",
        };
        assert_eq!(error, case["error"].as_str().unwrap(), "{}", case["name"]);
    }
    assert_node_verdicts(cases, &trust);
}

/// Asserts that every node of `cases` gets the verdict it is made for and, for a case that
/// states `seal_hybrid`, that the verification returns that hybrid sealing key.
fn assert_node_verdicts(cases: &Value, trust: &Trust) {
    use crate::binding::LogStore;
    use crate::verification::{verify_node, Verifier};

    for case in cases["nodes"].as_array().unwrap() {
        let verifier = &case["verifier"];
        let log = LogStore::from_value(&verifier["log"]).unwrap();
        let verifier = Verifier {
            trust,
            env: Env::parse(verifier["env"].as_str().unwrap()).unwrap(),
            log: &log,
            format: verifier["format"].as_u64().unwrap(),
            local: verifier["local"].as_bool().unwrap(),
        };
        let verdict = verify_node(&case["material"], &verifier);
        let condition = verdict
            .as_ref()
            .map_or_else(|unverified| unverified.condition(), |_| "");
        assert_eq!(
            condition,
            case["condition"].as_str().unwrap(),
            "{}",
            case["name"]
        );
        if let Some(stated) = case.get("seal_hybrid") {
            let returned = verdict
                .ok()
                .and_then(|node| node.seal_hybrid().map(|key| b64u(key)));
            assert_eq!(json!(returned), *stated, "{}", case["name"]);
        }
    }
}

#[test]
fn the_cases_of_the_test_vectors_have_the_verdicts_they_are_made_for() {
    assert_verdicts(&verification_cases());
    let hybrid = hybrid_verification_cases();
    assert_node_verdicts(&hybrid, &trust_of_cases(&hybrid));
}

#[test]
fn the_committed_cases_of_the_test_vectors_have_the_verdicts_they_are_made_for() {
    let committed = std::fs::read(CASES_FILE).unwrap();
    assert_verdicts(&serde_json::from_slice(&committed).unwrap());
    let committed = std::fs::read(HYBRID_CASES_FILE).unwrap();
    let hybrid: Value = serde_json::from_slice(&committed).unwrap();
    assert_node_verdicts(&hybrid, &trust_of_cases(&hybrid));
}

/// Writes the file of the cases anew. The signatures inside it are made with fresh random
/// bytes, so every run writes other bytes: the file is committed, and the generator of the
/// test vectors reads the committed file.
#[test]
#[ignore = "writes protocol/tests/fixtures/verification-cases.json anew"]
fn write_the_cases_of_the_test_vectors() {
    let cases = verification_cases();
    assert_verdicts(&cases);
    let mut text = serde_json::to_string_pretty(&cases).unwrap();
    text.push('\n');
    std::fs::write(CASES_FILE, text).unwrap();
}

/// Writes the file of the cases of the rule of the hybrid sealing key anew. As for the file of
/// the other cases, every run writes other bytes, and the generator of the test vectors reads
/// the committed file.
#[test]
#[ignore = "writes protocol/tests/fixtures/verification-cases-hybrid.json anew"]
fn write_the_hybrid_cases_of_the_test_vectors() {
    let cases = hybrid_verification_cases();
    assert_node_verdicts(&cases, &trust_of_cases(&cases));
    let mut text = serde_json::to_string_pretty(&cases).unwrap();
    text.push('\n');
    std::fs::write(HYBRID_CASES_FILE, text).unwrap();
}
