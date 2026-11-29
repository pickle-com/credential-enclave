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
