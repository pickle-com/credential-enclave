//! Releases: the release statement, the proof that a statement was signed by a workflow run of
//! the public repository and recorded by a transparency log, the operator signature, and the
//! values a verification starts from.
//!
//! A release is a tag of the public repository and what the commit of that tag gives: the
//! enclave image file of the node program (a node release), the source of the secure program
//! (a program release) or the provider definitions (a definition release). The **release
//! statement** is a JSON object that states what a release is:
//!
//! | release | `kind` | further keys | form of the tag |
//! | --- | --- | --- | --- |
//! | node release | `node` | `release` (the name of the tag), `git_commit` (the commit of the tag, 40 lower-case hexadecimal characters), `pcr0`, `pcr1`, `pcr2` (the measurement of the enclave image file, 96 lower-case hexadecimal characters each and none all zero), `inputs` (not read by the verification) | `v{digits}.{digits}.{digits}`, or that followed by `-rc.{digits}` |
//! | program release | `program` | `release`, `git_commit`, `version` (an integer), `sha256` (the SHA-256 of the source of the secure program, 64 lower-case hexadecimal characters) | `secure-program-v{version}` |
//! | definition release | `definitions` | `release`, `git_commit`, `sha256` (the SHA-256 of the bytes of `definitions/definitions.json`) | `definitions-v{digits}` |
//!
//! The **proof** of a release is the Sigstore bundle GitHub writes for an attestation: the
//! certificate the certificate authority of Sigstore issued to the workflow run, the in-toto
//! statement whose predicate is the release statement with the signature of the key of that
//! certificate, and the entry of the transparency log that records both. [`verify_proof`]
//! verifies it. It sends no request and reads no clock: the time a certificate is valid at is
//! the time the log took the entry.
//!
//! The **operator signature** is the approval of one release for one env by an operator
//! signing key ([`verify_operator_signature`]). A device and a node take a release only with
//! both.
//!
//! The values a verification starts from are the files of `protocol/trust/`, which are
//! compiled into the node program and the public verification tool ([`Trust::embedded`]). They
//! do not change with a release.

use std::fmt;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::binding::Env;
use crate::certificate::{is_p256_point, is_p256_public_key, p256_verifies, Certificate};
use crate::encoding::{b64u_decode, base64_decode, hex, hex_decode, is_hex, read_strict_json};
use crate::{limits, purpose, VERSION};

/// The issuer of the tokens of GitHub Actions: the certificate of a workflow run names it.
pub const GITHUB_ACTIONS_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// The payload type of the envelope of a proof.
const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// The predicate type of the in-toto statement of a proof.
pub const PREDICATE_TYPE: &str = "https://pickle.com/credential-enclave/statement/v4";

/// The kind of a release.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReleaseKind {
    Node,
    Program,
    Definitions,
}

impl ReleaseKind {
    /// Every kind.
    pub const ALL: [ReleaseKind; 3] = [
        ReleaseKind::Node,
        ReleaseKind::Program,
        ReleaseKind::Definitions,
    ];

    /// The value of `kind` of a release statement: `node`, `program` or `definitions`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ReleaseKind::Node => "node",
            ReleaseKind::Program => "program",
            ReleaseKind::Definitions => "definitions",
        }
    }

    /// Reads a kind. Any other string is `None`.
    pub fn parse(text: &str) -> Option<ReleaseKind> {
        ReleaseKind::ALL
            .into_iter()
            .find(|kind| kind.as_str() == text)
    }
}

/// What a release statement states besides the tag and the commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    /// A node release: PCR0, PCR1 and PCR2 of its enclave image file.
    Node { pcrs: [[u8; 48]; 3] },
    /// A program release: its version and the SHA-256 of its source.
    Program { version: u64, sha256: [u8; 32] },
    /// A definition release: the SHA-256 of the definition bytes.
    Definitions { sha256: [u8; 32] },
}

/// What a release statement states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseStatement {
    /// The name of the release: its tag.
    pub release: String,
    /// The commit of that tag: 40 lower-case hexadecimal characters.
    pub git_commit: String,
    pub subject: Subject,
}

impl ReleaseStatement {
    /// The kind of the release.
    pub fn kind(&self) -> ReleaseKind {
        match self.subject {
            Subject::Node { .. } => ReleaseKind::Node,
            Subject::Program { .. } => ReleaseKind::Program,
            Subject::Definitions { .. } => ReleaseKind::Definitions,
        }
    }

    /// The measurement of a node release.
    pub fn pcrs(&self) -> Option<[[u8; 48]; 3]> {
        match self.subject {
            Subject::Node { pcrs } => Some(pcrs),
            _ => None,
        }
    }

    /// The SHA-256 a program release or a definition release states.
    pub fn sha256(&self) -> Option<[u8; 32]> {
        match self.subject {
            Subject::Program { sha256, .. } | Subject::Definitions { sha256 } => Some(sha256),
            Subject::Node { .. } => None,
        }
    }

    /// The version of a program release.
    pub fn version(&self) -> Option<u64> {
        match self.subject {
            Subject::Program { version, .. } => Some(version),
            _ => None,
        }
    }

    /// The statement as a JSON object with the keys of its kind, in the order of the table of
    /// the kinds. It holds what a verification read: a key the verification does not read
    /// (`inputs` of a node release) is not part of it.
    pub fn to_value(&self) -> Value {
        let mut statement = serde_json::Map::new();
        let mut state = |key: &str, value: Value| {
            statement.insert(key.to_string(), value);
        };
        state("kind", Value::from(self.kind().as_str()));
        state("release", Value::from(self.release.as_str()));
        state("git_commit", Value::from(self.git_commit.as_str()));
        match &self.subject {
            Subject::Node { pcrs } => {
                for (key, pcr) in ["pcr0", "pcr1", "pcr2"].into_iter().zip(pcrs) {
                    state(key, Value::from(hex(pcr)));
                }
            }
            Subject::Program { version, sha256 } => {
                state("version", Value::from(*version));
                state("sha256", Value::from(hex(sha256)));
            }
            Subject::Definitions { sha256 } => {
                state("sha256", Value::from(hex(sha256)));
            }
        }
        Value::Object(statement)
    }

    /// The subject as an operator signature signs it: `pcr0.pcr1.pcr2` for a node release,
    /// the version in decimal, `.` and the SHA-256 for a program release, and the SHA-256 for
    /// a definition release, each hash in lower-case hexadecimal.
    pub fn subject_text(&self) -> String {
        match &self.subject {
            Subject::Node { pcrs } => {
                let [pcr0, pcr1, pcr2] = pcrs.map(|pcr| hex(&pcr));
                format!("{pcr0}.{pcr1}.{pcr2}")
            }
            Subject::Program { version, sha256 } => format!("{version}.{}", hex(sha256)),
            Subject::Definitions { sha256 } => hex(sha256),
        }
    }
}

/// True for one decimal digit or more.
fn is_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// True when `release` has the form of the tag of a release of `kind`:
///
/// - a node release: `v{digits}.{digits}.{digits}`, or that followed by `-rc.{digits}`;
/// - a program release: `secure-program-v` and the decimal form of `version`;
/// - a definition release: `definitions-v{digits}`.
///
/// `{digits}` is one ASCII digit or more.
pub fn is_release_tag(kind: ReleaseKind, release: &str, version: Option<u64>) -> bool {
    match kind {
        ReleaseKind::Node => {
            let Some(rest) = release.strip_prefix('v') else {
                return false;
            };
            let (numbers, candidate) = match rest.split_once("-rc.") {
                Some((numbers, candidate)) => (numbers, Some(candidate)),
                None => (rest, None),
            };
            let parts: Vec<&str> = numbers.split('.').collect();
            parts.len() == 3
                && parts.iter().all(|part| is_digits(part))
                && candidate.is_none_or(is_digits)
        }
        ReleaseKind::Program => {
            version.is_some_and(|version| release == format!("secure-program-v{version}").as_str())
        }
        ReleaseKind::Definitions => release.strip_prefix("definitions-v").is_some_and(is_digits),
    }
}

/// The version of a program release: a JSON number whose value is an integer from 1 to
/// [`limits::INTEGER_MAX`]. The number is read by its value and not by the text that wrote it
/// (`100`, `100.0` and `1e2` are the same version), as the secure program reads it: a statement
/// a device takes is one the public verifier takes.
fn program_version(value: &Value) -> Option<u64> {
    let range = 1..=limits::INTEGER_MAX;
    if let Some(version) = value.as_u64() {
        return range.contains(&version).then_some(version);
    }
    let number = value.as_f64()?;
    let whole = number.fract() == 0.0 && number >= 1.0 && number <= limits::INTEGER_MAX as f64;
    whole.then_some(number as u64)
}

/// Reads a release statement of the kind `kind` from a JSON object: `kind` is that kind, the
/// keys of the kind have their form, and `release` has the form of the tag of the kind
/// ([`is_release_tag`]). Every other value is `None`. Other keys are not read.
pub fn read_statement(statement: &Value, kind: ReleaseKind) -> Option<ReleaseStatement> {
    let object = statement.as_object()?;
    let text = |key: &str| object.get(key).and_then(Value::as_str);
    if text("kind")? != kind.as_str() {
        return None;
    }
    let release = text("release")?;
    let git_commit = text("git_commit")?;
    if !is_hex(git_commit, 40) {
        return None;
    }
    let subject = match kind {
        ReleaseKind::Node => {
            let pcrs = [
                hex_decode::<48>(text("pcr0")?)?,
                hex_decode::<48>(text("pcr1")?)?,
                hex_decode::<48>(text("pcr2")?)?,
            ];
            // A PCR that is all zero is the value of a debug-mode enclave, whatever that
            // enclave runs, and the measurement of no release.
            if pcrs.iter().any(|pcr| pcr == &[0u8; 48]) {
                return None;
            }
            Subject::Node { pcrs }
        }
        ReleaseKind::Program => Subject::Program {
            version: program_version(object.get("version")?)?,
            sha256: hex_decode::<32>(text("sha256")?)?,
        },
        ReleaseKind::Definitions => Subject::Definitions {
            sha256: hex_decode::<32>(text("sha256")?)?,
        },
    };
    let version = match subject {
        Subject::Program { version, .. } => Some(version),
        _ => None,
    };
    is_release_tag(kind, release, version).then(|| ReleaseStatement {
        release: release.to_string(),
        git_commit: git_commit.to_string(),
        subject,
    })
}

/// The public repository whose tags are the releases, as the certificate of a workflow run
/// names it: by its address and by the identifiers GitHub gave it and its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repository {
    /// The address of the repository: `https://github.com/{owner}/{name}`.
    pub address: String,
    /// The identifier of the repository, in decimal.
    pub id: String,
    /// The identifier of the owner of the repository, in decimal.
    pub owner_id: String,
}

/// A certificate authority of the trust: its root certificate and the intermediate certificate
/// that issues the certificates of workflow runs.
#[derive(Clone, Debug)]
struct Authority {
    root: Certificate,
    intermediate: Certificate,
}

/// A transparency log of the form Rekor v1: its key is ECDSA P-256, and its identifier is the
/// SHA-256 of the DER of the SubjectPublicKeyInfo of that key.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TransparencyLog {
    id: [u8; 32],
    spki: Vec<u8>,
}

/// An operator signing key of the trust: its identifier and the 65 bytes of its uncompressed
/// point.
#[derive(Clone, Debug, PartialEq, Eq)]
struct OperatorKey {
    id: String,
    point: Vec<u8>,
}

/// The values a verification starts from: the root certificates of AWS Nitro Enclaves, the
/// certificate authorities of Sigstore, the keys of the transparency logs, the public
/// repository and the operator signing keys.
///
/// Every list may hold more than one value, and a verification passes with one of them. When
/// a value is to change, a node release and a program release that hold the value in use and
/// the value to come are made first: they are verified with the value in use.
#[derive(Clone, Debug)]
pub struct Trust {
    nitro_roots: Vec<Vec<u8>>,
    authorities: Vec<Authority>,
    logs: Vec<TransparencyLog>,
    repository: Repository,
    operator_keys: Vec<OperatorKey>,
}

/// `protocol/trust/trust.json` and the files it names, as they are compiled into a program.
const TRUST_JSON: &[u8] = include_bytes!("../trust/trust.json");
const TRUST_FILES: [(&str, &[u8]); 4] = [
    (
        "aws-nitro-enclaves-root-g1.der",
        include_bytes!("../trust/aws-nitro-enclaves-root-g1.der"),
    ),
    (
        "fulcio-root.pem",
        include_bytes!("../trust/fulcio-root.pem"),
    ),
    (
        "fulcio-intermediate.pem",
        include_bytes!("../trust/fulcio-intermediate.pem"),
    ),
    ("rekor-key.pem", include_bytes!("../trust/rekor-key.pem")),
];

/// Reads the DER bytes of a PEM text of the kind `label` (`PUBLIC KEY`, `CERTIFICATE`): the
/// standard base64 between the line `-----BEGIN {label}-----` and the line
/// `-----END {label}-----`, without its white space.
pub fn pem_der(pem: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let inner = pem
        .trim()
        .strip_prefix(begin.as_str())?
        .strip_suffix(end.as_str())?;
    let text: String = inner
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    base64_decode(&text)
}

/// The identifier of an operator signing key: the lower-case hexadecimal of the first 8 bytes
/// of the SHA-256 of the 65 bytes of its uncompressed point.
pub fn operator_key_id(point: &[u8]) -> String {
    let digest = Sha256::digest(point);
    hex(digest.get(..8).unwrap_or_default())
}

impl Trust {
    /// The trust of the given values: the root certificates of AWS Nitro Enclaves (DER), the
    /// certificate authorities (the DER of the root certificate and of the intermediate
    /// certificate of each), the keys of the transparency logs (the DER of the
    /// SubjectPublicKeyInfo of each), the repository and the operator signing keys (the 65
    /// bytes of the uncompressed point of each).
    ///
    /// The values are checked, and a value that fails its check is the error, as a fixed
    /// text:
    ///
    /// - there is a Nitro root, a certificate authority and a transparency log;
    /// - both certificates of a certificate authority have the form of the certificate of a
    ///   certificate authority, and the root certificate issued the intermediate certificate;
    /// - the key of a transparency log is an ECDSA P-256 key, and no two logs have one
    ///   identifier;
    /// - there are 1 to 16 operator signing keys, each the form of a P-256 point, and no two
    ///   of one identifier.
    pub fn new(
        nitro_roots: Vec<Vec<u8>>,
        authorities: Vec<(Vec<u8>, Vec<u8>)>,
        log_keys: Vec<Vec<u8>>,
        repository: Repository,
        operator_keys: Vec<Vec<u8>>,
    ) -> Result<Trust, &'static str> {
        if nitro_roots.is_empty() || nitro_roots.iter().any(Vec::is_empty) {
            return Err("the trust holds no root certificate of AWS Nitro Enclaves");
        }
        if authorities.is_empty() {
            return Err("the trust holds no certificate authority");
        }
        let mut read_authorities = Vec::with_capacity(authorities.len());
        for (root_der, intermediate_der) in &authorities {
            let (Some(root), Some(intermediate)) = (
                Certificate::read(root_der),
                Certificate::read(intermediate_der),
            ) else {
                return Err("a certificate of a certificate authority is not read");
            };
            if !root.is_authority() || !intermediate.is_authority() {
                return Err(
                    "a certificate of a certificate authority is not the certificate of one",
                );
            }
            if !intermediate.is_issued_by(&root) {
                return Err("a root certificate did not issue its intermediate certificate");
            }
            read_authorities.push(Authority { root, intermediate });
        }
        let mut logs: Vec<TransparencyLog> = Vec::with_capacity(log_keys.len());
        for spki in log_keys {
            if !is_p256_public_key(&spki) {
                return Err("the key of a transparency log is not an ECDSA P-256 public key");
            }
            let id: [u8; 32] = Sha256::digest(&spki).into();
            if logs.iter().any(|log| log.id == id) {
                return Err("the trust holds a transparency log twice");
            }
            logs.push(TransparencyLog { id, spki });
        }
        if logs.is_empty() {
            return Err("the trust holds no transparency log");
        }
        if !(1..=limits::OPERATOR_KEYS_MAX).contains(&operator_keys.len()) {
            return Err("the trust does not hold 1 to 16 operator signing keys");
        }
        let mut keys: Vec<OperatorKey> = Vec::with_capacity(operator_keys.len());
        for point in operator_keys {
            if !is_p256_point(&point) {
                return Err("an operator signing key is not a P-256 point");
            }
            let id = operator_key_id(&point);
            if keys.iter().any(|key| key.id == id) {
                return Err("the trust holds an operator signing key twice");
            }
            keys.push(OperatorKey { id, point });
        }
        Ok(Trust {
            nitro_roots,
            authorities: read_authorities,
            logs,
            repository,
            operator_keys: keys,
        })
    }

    /// Reads the trust from the bytes of a `trust.json` and the files it names: `file` returns
    /// the bytes of a file of `protocol/trust/` by its name.
    ///
    /// ```json
    /// {"nitro_roots": ["aws-nitro-enclaves-root-g1.der"],
    ///  "certificate_authorities": [{"root": "fulcio-root.pem", "intermediate": "fulcio-intermediate.pem"}],
    ///  "transparency_logs": ["rekor-key.pem"],
    ///  "repository": {"address": "https://github.com/pickle-com/credential-enclave", "id": "1400118248",
    ///                 "owner_id": "151645824"},
    ///  "operator_keys": [{"key": "<identifier>", "public": "<b64u of the 65 bytes of the uncompressed point>"}]}
    /// ```
    ///
    /// The rules are those of [`Trust::new`], and the `key` of an operator signing key is the
    /// identifier computed from its `public`.
    pub fn read<'a>(
        trust_json: &[u8],
        file: impl Fn(&str) -> Option<&'a [u8]>,
    ) -> Result<Trust, &'static str> {
        const FORM: &str = "trust.json does not have its form";
        const MISSING: &str = "trust.json names a file that is not there";
        let value = read_strict_json(trust_json).ok_or(FORM)?;
        let names = |key: &str| -> Result<Vec<&str>, &'static str> {
            value
                .get(key)
                .and_then(Value::as_array)
                .ok_or(FORM)?
                .iter()
                .map(|name| name.as_str().ok_or(FORM))
                .collect()
        };
        let pem = |name: &str, label: &str| -> Result<Vec<u8>, &'static str> {
            let text = std::str::from_utf8(file(name).ok_or(MISSING)?).map_err(|_| FORM)?;
            pem_der(text, label).ok_or("a file of the trust is not the PEM it is named as")
        };
        let nitro_roots = names("nitro_roots")?
            .into_iter()
            .map(|name| file(name).map(<[u8]>::to_vec).ok_or(MISSING))
            .collect::<Result<Vec<Vec<u8>>, &'static str>>()?;
        let mut authorities = Vec::new();
        for authority in value
            .get("certificate_authorities")
            .and_then(Value::as_array)
            .ok_or(FORM)?
        {
            let name = |key: &str| authority.get(key).and_then(Value::as_str).ok_or(FORM);
            authorities.push((
                pem(name("root")?, "CERTIFICATE")?,
                pem(name("intermediate")?, "CERTIFICATE")?,
            ));
        }
        let log_keys = names("transparency_logs")?
            .into_iter()
            .map(|name| pem(name, "PUBLIC KEY"))
            .collect::<Result<Vec<Vec<u8>>, &'static str>>()?;
        let stated = value.get("repository").ok_or(FORM)?;
        let part = |key: &str| {
            stated
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or(FORM)
        };
        let repository = Repository {
            address: part("address")?,
            id: part("id")?,
            owner_id: part("owner_id")?,
        };
        let mut operator_keys = Vec::new();
        for key in value
            .get("operator_keys")
            .and_then(Value::as_array)
            .ok_or(FORM)?
        {
            let text = |name: &str| key.get(name).and_then(Value::as_str).ok_or(FORM);
            let point = b64u_decode(text("public")?).map_err(|_| FORM)?;
            if operator_key_id(&point) != text("key")? {
                return Err(
                    "the identifier of an operator signing key is not the one of its public key",
                );
            }
            operator_keys.push(point);
        }
        Trust::new(
            nitro_roots,
            authorities,
            log_keys,
            repository,
            operator_keys,
        )
    }

    /// The trust that is compiled into this program: `protocol/trust/trust.json` and the files
    /// it names. A node reads it when it boots and does not boot when it does not read.
    pub fn embedded() -> Result<Trust, &'static str> {
        Trust::read(TRUST_JSON, |name| {
            TRUST_FILES
                .iter()
                .find(|(known, _)| *known == name)
                .map(|(_, bytes)| *bytes)
        })
    }

    /// The root certificates of AWS Nitro Enclaves (DER).
    pub fn nitro_roots(&self) -> &[Vec<u8>] {
        &self.nitro_roots
    }

    /// The repository whose tags are the releases.
    pub fn repository(&self) -> &Repository {
        &self.repository
    }

    /// The identifiers of the operator signing keys.
    pub fn operator_key_ids(&self) -> Vec<&str> {
        self.operator_keys
            .iter()
            .map(|key| key.id.as_str())
            .collect()
    }

    /// The identifiers of the transparency logs, in lower-case hexadecimal.
    pub fn log_ids(&self) -> Vec<String> {
        self.logs.iter().map(|log| hex(&log.id)).collect()
    }
}

/// Why a proof was not accepted. A node answers every one of them with `peer_unverified`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProofError {
    /// Check 1: the value is not a JSON object of at most 32 levels with one certificate, one
    /// envelope with one signature and one log entry.
    Form,
    /// Check 1: the value is longer than 65,536 bytes as JSON without white space.
    Size,
    /// Check 2: the envelope does not hold an in-toto statement of the predicate type of a
    /// release statement.
    Payload,
    /// Check 2: the predicate is not a release statement of the kind asked for.
    Statement,
    /// Check 3: the entry of the log states no time.
    LogEntryTime,
    /// Check 4: the certificate of the bundle is not read.
    Certificate,
    /// Check 4: no intermediate certificate of the trust issued the certificate.
    CertificateIssuer,
    /// Check 4: a certificate of the chain is not valid at the time of the entry of the log.
    CertificateValidity,
    /// Check 4: the certificate of the bundle is the certificate of a certificate authority.
    CertificateAuthority,
    /// Check 5: the certificate does not state the value asked for in its extension
    /// `1.3.6.1.4.1.57264.1.{number}`.
    Identity(u8),
    /// Check 6: the signature of the envelope is not the signature of the key of the
    /// certificate.
    Signature,
    /// Check 7: the entry is of no transparency log of the trust.
    Log,
    /// Check 7: the body of the entry is not the record of this envelope and this
    /// certificate.
    LogEntry,
    /// Check 7: the signed entry timestamp is not the signature of the log over this entry.
    SignedEntryTimestamp,
    /// Check 7: the audit path does not lead from this entry to the root hash of the proof.
    InclusionProof,
    /// Check 7: the checkpoint is not the note of that tree head that the log signed.
    Checkpoint,
}

impl ProofError {
    /// The number of the check that failed, 1 to 7.
    pub fn check(&self) -> u8 {
        match self {
            ProofError::Form | ProofError::Size => 1,
            ProofError::Payload | ProofError::Statement => 2,
            ProofError::LogEntryTime => 3,
            ProofError::Certificate
            | ProofError::CertificateIssuer
            | ProofError::CertificateValidity
            | ProofError::CertificateAuthority => 4,
            ProofError::Identity(_) => 5,
            ProofError::Signature => 6,
            ProofError::Log
            | ProofError::LogEntry
            | ProofError::SignedEntryTimestamp
            | ProofError::InclusionProof
            | ProofError::Checkpoint => 7,
        }
    }
}

impl fmt::Display for ProofError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            ProofError::Form => {
                "the proof does not hold one certificate, one envelope with one signature and one log entry"
            }
            ProofError::Size => "the proof is longer than 65,536 bytes",
            ProofError::Payload => {
                "the envelope does not hold an in-toto statement of a release statement"
            }
            ProofError::Statement => "the predicate is not a release statement of the kind asked for",
            ProofError::LogEntryTime => "the log entry states no time",
            ProofError::Certificate => "the certificate is not read",
            ProofError::CertificateIssuer => {
                "no intermediate certificate of the trust issued the certificate"
            }
            ProofError::CertificateValidity => {
                "a certificate of the chain is not valid at the time of the log entry"
            }
            ProofError::CertificateAuthority => {
                "the certificate is the certificate of a certificate authority"
            }
            ProofError::Identity(number) => {
                return write!(
                    formatter,
                    "the certificate does not state the value asked for in its extension 1.3.6.1.4.1.57264.1.{number}"
                );
            }
            ProofError::Signature => {
                "the signature of the envelope is not the signature of the key of the certificate"
            }
            ProofError::Log => "the log entry is of no transparency log of the trust",
            ProofError::LogEntry => {
                "the log entry is not the record of this envelope and this certificate"
            }
            ProofError::SignedEntryTimestamp => {
                "the signed entry timestamp is not the signature of the log over this entry"
            }
            ProofError::InclusionProof => {
                "the audit path does not lead from the entry to the root hash of its proof"
            }
            ProofError::Checkpoint => {
                "the checkpoint is not the note of that tree head that the log signed"
            }
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for ProofError {}

/// The member `key` of a JSON object. `None` when `value` is not an object or has no such
/// member.
fn member<'a>(value: Option<&'a Value>, key: &str) -> Option<&'a Value> {
    value?.as_object()?.get(key)
}

/// The text of the member `key` of a JSON object.
fn text<'a>(value: Option<&'a Value>, key: &str) -> Option<&'a str> {
    member(value, key)?.as_str()
}

/// The bytes of the member `key` of a JSON object, a text of standard base64 with its padding.
fn bytes(value: Option<&Value>, key: &str) -> Option<Vec<u8>> {
    base64_decode(text(value, key)?)
}

/// A count of a proof: a text of 1 to 16 decimal digits without a leading zero (a lone `0` is
/// one) that names an integer of at most 2^53 - 1. A Sigstore bundle writes its times and
/// indexes as such texts.
///
/// A JSON number is no count: the readers of a proof do not read every text of a number as the
/// same double, and a count decides what the log signed.
fn count(value: Option<&Value>) -> Option<u64> {
    let text = value?.as_str()?;
    let digits = text.as_bytes();
    let plain = (1..=16).contains(&digits.len())
        && digits.iter().all(u8::is_ascii_digit)
        && (digits.len() == 1 || digits.first() != Some(&b'0'));
    if !plain {
        return None;
    }
    let number = text.parse::<u64>().ok()?;
    (number <= limits::INTEGER_MAX).then_some(number)
}

/// True when a JSON value holds at most 32 arrays and objects inside one another.
fn is_shallow(value: &Value) -> bool {
    fn within(value: &Value, depth: usize) -> bool {
        match value {
            Value::Array(items) => {
                depth < limits::JSON_DEPTH && items.iter().all(|item| within(item, depth + 1))
            }
            Value::Object(members) => {
                depth < limits::JSON_DEPTH && members.values().all(|item| within(item, depth + 1))
            }
            _ => true,
        }
    }
    within(value, 0)
}

/// The length of the text ECMAScript writes for a number (Number::toString): the shortest
/// decimal digits that name the double, without an exponent from 1e-6 up to 1e21 and with one
/// outside.
fn number_text_bytes(number: &serde_json::Number) -> usize {
    // The double nearest to the number: what a reader that holds a JSON number as a double
    // makes of an integer beyond 2^53.
    let value = match (number.as_u64(), number.as_i64()) {
        (Some(unsigned), _) => unsigned as f64,
        (None, Some(signed)) => signed as f64,
        (None, None) => number.as_f64().unwrap_or(0.0),
    };
    if value == 0.0 {
        return 1;
    }
    let sign = usize::from(value < 0.0);
    // The digits and the exponent of the shortest form: `d.ddde-x`.
    let written = format!("{:e}", value.abs());
    let (mantissa, exponent) = written.split_once('e').unwrap_or((written.as_str(), "0"));
    let digits = mantissa.bytes().filter(u8::is_ascii_digit).count() as i64;
    let point = exponent.parse::<i64>().unwrap_or(0) + 1;
    let length = if digits <= point && point <= 21 {
        point
    } else if 0 < point && point <= 21 {
        digits + 1
    } else if -6 < point && point <= 0 {
        2 - point + digits
    } else {
        let exponent_digits = (point - 1).unsigned_abs().to_string().len() as i64;
        let mantissa = if digits == 1 { 1 } else { digits + 1 };
        mantissa + 2 + exponent_digits
    };
    sign + usize::try_from(length).unwrap_or(usize::MAX)
}

/// The length of a text as a string of JSON: the two quotation marks, two bytes for a
/// quotation mark, a backslash and the control characters with a short escape, six bytes for
/// every other control character, and the UTF-8 bytes of every other character.
fn string_text_bytes(text: &str) -> usize {
    2 + text
        .chars()
        .map(|character| match character {
            '"' | '\\' | '\u{08}' | '\u{0c}' | '\n' | '\r' | '\t' => 2,
            control if (control as u32) < 0x20 => 6,
            other => other.len_utf8(),
        })
        .sum::<usize>()
}

/// The length of a JSON value as JSON without white space, in bytes of UTF-8, a number written
/// as ECMAScript writes it: the length every reader of JSON agrees on.
fn compact_json_bytes(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        Value::Number(number) => number_text_bytes(number),
        Value::String(text) => string_text_bytes(text),
        Value::Array(items) => {
            2 + items.len().saturating_sub(1) + items.iter().map(compact_json_bytes).sum::<usize>()
        }
        Value::Object(members) => {
            2 + members.len().saturating_sub(1)
                + members
                    .iter()
                    .map(|(key, item)| string_text_bytes(key) + 1 + compact_json_bytes(item))
                    .sum::<usize>()
        }
    }
}

/// The bytes the signature of a DSSE envelope covers (its pre-authentication encoding):
/// `DSSEv1`, a space, the length of the payload type, a space, the payload type, a space, the
/// length of the payload, a space and the payload.
fn pre_authentication(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut encoded = format!(
        "DSSEv1 {} {payload_type} {} ",
        payload_type.len(),
        payload.len()
    )
    .into_bytes();
    encoded.extend_from_slice(payload);
    encoded
}

impl TransparencyLog {
    /// True when `signature` (ASN.1 DER) is the ECDSA P-256 SHA-256 signature of the key of
    /// the log over `message`.
    fn signed(&self, message: &[u8], signature: &[u8]) -> bool {
        // The key is the SubjectPublicKeyInfo of a P-256 key: its last 65 bytes are the point.
        self.spki
            .len()
            .checked_sub(65)
            .and_then(|start| self.spki.get(start..))
            .is_some_and(|point| p256_verifies(point, message, signature))
    }

    /// True when `timestamp` (ASN.1 DER) is the signed entry timestamp of the log for the
    /// entry with the body `body` (standard base64, exactly as the bundle carries it) that
    /// the log took at `integrated_time` (Unix epoch seconds) with the index `log_index`: the
    /// signature of the log key over the UTF-8 bytes of
    ///
    /// ```text
    /// {"body":"<canonicalizedBody>","integratedTime":<integratedTime>,"logID":"<identifier>","logIndex":<logIndex>}
    /// ```
    ///
    /// with the keys in this order and without white space. A body with a character outside
    /// the base64 alphabet has no signed entry timestamp: such a character could end the
    /// string of the body and state other values for the keys that follow it.
    fn promised(&self, body: &str, integrated_time: u64, log_index: u64, timestamp: &[u8]) -> bool {
        let base64 = body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='));
        let signed = format!(
            "{{\"body\":\"{body}\",\"integratedTime\":{integrated_time},\"logID\":\"{}\",\"logIndex\":{log_index}}}",
            hex(&self.id)
        );
        base64 && self.signed(signed.as_bytes(), timestamp)
    }

    /// True when `checkpoint` is the note of the head of the tree of `size` leaves with the
    /// root hash `root` that the log signed.
    ///
    /// The checkpoint holds an empty line. The part before the first empty line, with the
    /// line feed that ends it, is the signed text. It has three lines or more: the first is
    /// not empty, the second is `size` in decimal and the third the standard base64 of `root`.
    /// A line after the empty line is a line of the log when it is U+2014, a space, a name
    /// that is not empty, a space and the standard base64 of more than four bytes that begin
    /// with the first four bytes of the identifier of the log. There is at least one line of
    /// the log, and the bytes after the first four of every line of the log are an ECDSA
    /// signature of the log key over the signed text. Every other line is not read.
    fn signed_tree_head(&self, checkpoint: &str, size: u64, root: &[u8; 32]) -> bool {
        let Some((text, signatures)) = checkpoint.split_once("\n\n") else {
            return false;
        };
        let mut lines = text.split('\n');
        let (Some(origin), Some(stated_size), Some(stated_root)) =
            (lines.next(), lines.next(), lines.next())
        else {
            return false;
        };
        if origin.is_empty()
            || stated_size != size.to_string()
            || base64_decode(stated_root).as_deref() != Some(root.as_slice())
        {
            return false;
        }
        let note = format!("{text}\n");
        let mut signed = false;
        for line in signatures.split('\n') {
            let of_key = line
                .strip_prefix("\u{2014} ")
                .and_then(|line| line.split_once(' '))
                .filter(|(name, _)| !name.is_empty())
                .and_then(|(_, signature)| base64_decode(signature));
            let Some(of_key) = of_key else {
                continue;
            };
            let Some((key_id, signature)) = of_key.split_first_chunk::<4>() else {
                continue;
            };
            if signature.is_empty() || !self.id.starts_with(key_id) {
                continue;
            }
            if !self.signed(note.as_bytes(), signature) {
                return false;
            }
            signed = true;
        }
        signed
    }
}

/// The hash of the leaf of an entry in the Merkle tree of a log (RFC 6962 section 2.1): the
/// SHA-256 of the byte 0x00 and the decoded body of the entry.
fn leaf_hash(body: &[u8]) -> [u8; 32] {
    let mut hashed = Sha256::new();
    hashed.update([0x00]);
    hashed.update(body);
    hashed.finalize().into()
}

/// The hash of an inner node of a Merkle tree (RFC 6962 section 2.1): the SHA-256 of the byte
/// 0x01, the hash of the left child and the hash of the right child.
fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hashed = Sha256::new();
    hashed.update([0x01]);
    hashed.update(left);
    hashed.update(right);
    hashed.finalize().into()
}

/// The root of the tree of `size` leaves in which the leaf `index` has the hash `leaf`, by the
/// audit path `path` from that leaf upwards (RFC 6962 section 2.1.1, in the steps of RFC 9162
/// section 2.1.3.2). `None` when the index is not below the size, and when the path is shorter
/// or longer than the way from that leaf to the root.
fn audit_root(leaf: [u8; 32], index: u64, size: u64, path: &[[u8; 32]]) -> Option<[u8; 32]> {
    if index >= size {
        return None;
    }
    let mut root = leaf;
    // The index of the node on the way up, and the index of the last node of its level.
    let (mut node, mut last) = (index, size - 1);
    for sibling in path {
        if last == 0 {
            return None;
        }
        if !node.is_multiple_of(2) || node == last {
            root = node_hash(sibling, &root);
            // A node that is the last of its level and a left child has no sibling on the
            // levels below the one where it becomes a right child.
            while node.is_multiple_of(2) && node != 0 {
                node >>= 1;
                last >>= 1;
            }
        } else {
            root = node_hash(&root, sibling);
        }
        node >>= 1;
        last >>= 1;
    }
    (last == 0).then_some(root)
}

/// Check 5: the certificate `leaf` states where the run that signed began, by the values of
/// its extensions `1.3.6.1.4.1.57264.1.{number}`, each the DER of one UTF8String:
///
/// | Number | What it states | Value asked for |
/// | --- | --- | --- |
/// | 8 | the issuer of the token the certificate was issued for | `https://token.actions.githubusercontent.com` |
/// | 12 | the repository the run took place in | the address of the repository of the trust |
/// | 13 | the commit that started the run | `git_commit` of the release statement |
/// | 14 | the ref that started the run | `refs/tags/` and `release` of the release statement |
/// | 15 | the identifier of that repository | the identifier of the repository of the trust |
/// | 17 | the identifier of the owner of that repository | the identifier of its owner |
/// | 20 | what started the run | `push` |
///
/// So a statement that verifies was signed by a run the push of a tag of the public
/// repository started, and the tag and the commit are those of the statement. Which workflow
/// file and which job signed is not judged: the operator can push a tag with any workflow, so
/// that judgement would hold nothing against the operator. What this check does is that every
/// statement that is accepted stands in the transparency log together with a tag of that
/// repository.
fn identity(
    leaf: &Certificate,
    stated: &ReleaseStatement,
    repository: &Repository,
) -> Result<(), ProofError> {
    let states = |number: u8, value: &str| {
        (leaf.fulcio_text(number) == Some(value))
            .then_some(())
            .ok_or(ProofError::Identity(number))
    };
    states(8, GITHUB_ACTIONS_ISSUER)?;
    states(12, &repository.address)?;
    states(13, &stated.git_commit)?;
    states(14, &format!("refs/tags/{}", stated.release))?;
    states(15, &repository.id)?;
    states(17, &repository.owner_id)?;
    states(20, "push")
}

/// Verifies the proof of a release of the kind `kind` and returns its release statement. The
/// checks are made in this order, and the first that fails ends the verification:
///
/// | Check | Rule | Failure |
/// | --- | --- | --- |
/// | 1 | `proof` is a JSON object of at most 65,536 bytes as JSON without white space and of at most 32 arrays and objects inside one another. It has the text `verificationMaterial.certificate.rawBytes`, the array `verificationMaterial.tlogEntries` of one element that is an object, and the object `dsseEnvelope` with the texts `payload` and `payloadType` and the array `signatures` of one element whose `sig` is a text | `Form`, `Size` |
/// | 2 | `payloadType` is `application/vnd.in-toto+json`. `payload` is the standard base64 of a JSON object (read strictly, [`read_strict_json`]) whose `predicateType` is [`PREDICATE_TYPE`] and whose `predicate` is a release statement of `kind` ([`read_statement`]). The `subject` of the in-toto statement is not read | `Payload`, `Statement` |
/// | 3 | `integratedTime` of the entry is a count: the time the log took the entry, in Unix epoch seconds | `LogEntryTime` |
/// | 4 | `rawBytes` is the standard base64 of one certificate. Its issuer name is, byte for byte, the subject name of the intermediate certificate of a certificate authority of the trust, and its signature is the signature of the key of that intermediate certificate (ECDSA with SHA-256 or SHA-384). The certificate, that intermediate certificate and its root certificate are valid at the time of check 3. The certificate is not the certificate of a certificate authority. Extended key usages are not judged and no revocation list is read | `Certificate`, `CertificateIssuer`, `CertificateValidity`, `CertificateAuthority` |
/// | 5 | the certificate states where the run began ([`identity`]) | `Identity` |
/// | 6 | `sig` is the standard base64 of the ECDSA P-256 SHA-256 signature (ASN.1 DER) of the key of the certificate over the pre-authentication encoding of the payload | `Signature` |
/// | 7 | the entry of the log: `logId.keyId` is the identifier of a transparency log of the trust. `canonicalizedBody` is the standard base64 of a JSON object with `kind` `dsse`, `apiVersion` `0.0.1`, the SHA-256 of the payload as `spec.payloadHash`, and one element in `spec.signatures` that holds the signature of check 6 and, as a PEM `CERTIFICATE`, the certificate of check 4. The signed entry timestamp is the signature of the log over the entry, the audit path leads from the entry to the root hash of the proof, and the checkpoint is the note of that tree head that the log signed | `Log`, `LogEntry`, `SignedEntryTimestamp`, `InclusionProof`, `Checkpoint` |
///
/// The caller compares the statement this function returns with what it verifies: the
/// measurement of an attestation document, the SHA-256 of definition bytes, or the SHA-256 and
/// the version of the source of a secure program.
///
/// This verification does not judge whether a release statement is true. That the measurement
/// of a statement is the one of a build of its commit is checked by whoever builds that
/// commit.
pub fn verify_proof(
    proof: &Value,
    kind: ReleaseKind,
    trust: &Trust,
) -> Result<ReleaseStatement, ProofError> {
    // 1
    if !proof.is_object() || !is_shallow(proof) {
        return Err(ProofError::Form);
    }
    let of_proof = Some(proof);
    let material = member(of_proof, "verificationMaterial");
    let envelope = member(of_proof, "dsseEnvelope");
    let certificate_text = text(member(material, "certificate"), "rawBytes");
    let entries = member(material, "tlogEntries").and_then(Value::as_array);
    let signatures = member(envelope, "signatures").and_then(Value::as_array);
    let (
        Some(certificate_text),
        Some([entry]),
        Some(payload_text),
        Some(payload_type),
        Some([signature]),
    ) = (
        certificate_text,
        entries.map(Vec::as_slice),
        text(envelope, "payload"),
        text(envelope, "payloadType"),
        signatures.map(Vec::as_slice),
    )
    else {
        return Err(ProofError::Form);
    };
    let Some(signature_text) = text(Some(signature), "sig") else {
        return Err(ProofError::Form);
    };
    if !entry.is_object() {
        return Err(ProofError::Form);
    }
    if compact_json_bytes(proof) > limits::PROOF_BYTES {
        return Err(ProofError::Size);
    }
    let entry = Some(entry);

    // 2
    if payload_type != PAYLOAD_TYPE {
        return Err(ProofError::Payload);
    }
    let payload = base64_decode(payload_text).ok_or(ProofError::Payload)?;
    let in_toto = read_strict_json(&payload)
        .filter(Value::is_object)
        .ok_or(ProofError::Payload)?;
    if text(Some(&in_toto), "predicateType") != Some(PREDICATE_TYPE) {
        return Err(ProofError::Payload);
    }
    let stated = member(Some(&in_toto), "predicate")
        .and_then(|predicate| read_statement(predicate, kind))
        .ok_or(ProofError::Statement)?;

    // 3
    let integrated_time = count(member(entry, "integratedTime")).ok_or(ProofError::LogEntryTime)?;

    // 4
    let leaf_der = base64_decode(certificate_text).ok_or(ProofError::Certificate)?;
    let leaf = Certificate::read(&leaf_der).ok_or(ProofError::Certificate)?;
    let authority = trust
        .authorities
        .iter()
        .find(|authority| leaf.is_issued_by(&authority.intermediate))
        .ok_or(ProofError::CertificateIssuer)?;
    if [&leaf, &authority.intermediate, &authority.root]
        .iter()
        .any(|certificate| !certificate.is_valid_at(integrated_time))
    {
        return Err(ProofError::CertificateValidity);
    }
    if leaf.is_authority() {
        return Err(ProofError::CertificateAuthority);
    }

    // 5
    identity(&leaf, &stated, &trust.repository)?;

    // 6
    let signature = base64_decode(signature_text).ok_or(ProofError::Signature)?;
    if !leaf.signed_with_p256(&pre_authentication(payload_type, &payload), &signature) {
        return Err(ProofError::Signature);
    }

    // 7
    let log = bytes(member(entry, "logId"), "keyId")
        .and_then(|key_id| trust.logs.iter().find(|log| log.id == key_id.as_slice()))
        .ok_or(ProofError::Log)?;
    let body_text = text(entry, "canonicalizedBody").ok_or(ProofError::LogEntry)?;
    let body = base64_decode(body_text).ok_or(ProofError::LogEntry)?;
    let record = read_strict_json(&body)
        .filter(Value::is_object)
        .ok_or(ProofError::LogEntry)?;
    let record = Some(&record);
    if text(record, "kind") != Some("dsse") || text(record, "apiVersion") != Some("0.0.1") {
        return Err(ProofError::LogEntry);
    }
    let spec = member(record, "spec");
    let payload_hash = member(spec, "payloadHash");
    if text(payload_hash, "algorithm") != Some("sha256")
        || text(payload_hash, "value") != Some(hex(&Sha256::digest(&payload)).as_str())
    {
        return Err(ProofError::LogEntry);
    }
    let logged = match member(spec, "signatures").and_then(Value::as_array) {
        Some(logged) => match logged.as_slice() {
            [logged] => Some(logged),
            _ => None,
        },
        None => None,
    };
    if bytes(logged, "signature").as_deref() != Some(signature.as_slice()) {
        return Err(ProofError::LogEntry);
    }
    let logged_certificate = bytes(logged, "verifier")
        .and_then(|verifier| String::from_utf8(verifier).ok())
        .and_then(|verifier| pem_der(&verifier, "CERTIFICATE"));
    if logged_certificate.as_deref() != Some(leaf_der.as_slice()) {
        return Err(ProofError::LogEntry);
    }
    let promised = count(member(entry, "logIndex"))
        .zip(bytes(
            member(entry, "inclusionPromise"),
            "signedEntryTimestamp",
        ))
        .is_some_and(|(log_index, timestamp)| {
            log.promised(body_text, integrated_time, log_index, &timestamp)
        });
    if !promised {
        return Err(ProofError::SignedEntryTimestamp);
    }
    let inclusion = member(entry, "inclusionProof");
    let root_hash = bytes(inclusion, "rootHash").and_then(|root| <[u8; 32]>::try_from(root).ok());
    let path = member(inclusion, "hashes")
        .and_then(Value::as_array)
        .filter(|hashes| hashes.len() <= limits::PROOF_HASHES)
        .and_then(|hashes| {
            hashes
                .iter()
                .map(|hash| {
                    let hash = base64_decode(hash.as_str()?)?;
                    <[u8; 32]>::try_from(hash).ok()
                })
                .collect::<Option<Vec<[u8; 32]>>>()
        });
    let (Some(leaf_index), Some(tree_size), Some(root_hash), Some(path)) = (
        count(member(inclusion, "logIndex")),
        count(member(inclusion, "treeSize")),
        root_hash,
        path,
    ) else {
        return Err(ProofError::InclusionProof);
    };
    if audit_root(leaf_hash(&body), leaf_index, tree_size, &path) != Some(root_hash) {
        return Err(ProofError::InclusionProof);
    }
    let signed = text(member(inclusion, "checkpoint"), "envelope")
        .is_some_and(|checkpoint| log.signed_tree_head(checkpoint, tree_size, &root_hash));
    if !signed {
        return Err(ProofError::Checkpoint);
    }
    Ok(stated)
}

/// The bytes an operator signature signs for the release of `statement` and the env `env`:
///
/// ```text
/// UTF-8("pickle.secure.v4.operator-approval\n" + env + "\n" + kind + "\n" + release + "\n"
///       + git_commit + "\n" + subject + "\n")
/// ```
///
/// The env is part of the bytes, so the operator signature for one env does not verify in
/// another.
pub fn operator_approval_bytes(env: &str, statement: &ReleaseStatement) -> Vec<u8> {
    format!(
        "{}{env}\n{}\n{}\n{}\n{}\n",
        purpose::OPERATOR_APPROVAL,
        statement.kind().as_str(),
        statement.release,
        statement.git_commit,
        statement.subject_text()
    )
    .into_bytes()
}

/// Why an operator signature was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ApprovalError {
    /// The value is not `{"v":4,"env":"...","key":"...","sig":b64u}`.
    Form,
    /// The signature is for another env than the env of the verifier.
    Env,
    /// The key is no operator signing key of the trust.
    Key,
    /// The signature is not the signature of that key over the bytes of this release and this
    /// env.
    Signature,
}

impl fmt::Display for ApprovalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            ApprovalError::Form => "the operator signature does not have its form",
            ApprovalError::Env => "the operator signature is for another env",
            ApprovalError::Key => "the operator signature names no operator signing key of the trust",
            ApprovalError::Signature => {
                "the operator signature is not the signature of its key over this release and this env"
            }
        })
    }
}

impl std::error::Error for ApprovalError {}

/// Verifies the operator signature of a release for the env of the verifier.
///
/// ```text
/// operator_signature = JSON {"v":4,"env":"prod","key":"<identifier of the key>","sig":b64u(signature)}
/// signature          = ECDSA P-256 SHA-256 (ASN.1 DER) over the bytes of operator_approval_bytes
/// ```
///
/// The verifier checks that `env` is its own env, that `key` is the identifier of an operator
/// signing key of the trust, and that `sig` is the signature of that key over the bytes made
/// of its own env and of `statement`, the release statement [`verify_proof`] returned. The
/// bytes are made of the verified statement, not of values the operator signature states.
///
/// There is no operator signature for the env `local`.
pub fn verify_operator_signature(
    operator_signature: &Value,
    statement: &ReleaseStatement,
    env: Env,
    trust: &Trust,
) -> Result<(), ApprovalError> {
    let stated = Some(operator_signature);
    let (Some(stated_env), Some(key), Some(signature)) = (
        text(stated, "env"),
        text(stated, "key"),
        text(stated, "sig"),
    ) else {
        return Err(ApprovalError::Form);
    };
    if member(stated, "v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ApprovalError::Form);
    }
    let signature = b64u_decode(signature).map_err(|_| ApprovalError::Form)?;
    if env == Env::Local || stated_env != env.as_str() {
        return Err(ApprovalError::Env);
    }
    let key = trust
        .operator_keys
        .iter()
        .find(|known| known.id == key)
        .ok_or(ApprovalError::Key)?;
    let signed = operator_approval_bytes(env.as_str(), statement);
    p256_verifies(&key.point, &signed, &signature)
        .then_some(())
        .ok_or(ApprovalError::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{b64u, base64};
    use crate::testing::{
        definitions_statement, node_statement, program_statement, ProofParts, Releases,
        RunIdentity, INTEGRATED_TIME, PCRS,
    };
    use serde_json::json;

    #[test]
    fn the_embedded_trust_reads_and_holds_the_values_of_its_files() {
        let trust = Trust::embedded().unwrap();
        assert_eq!(trust.nitro_roots().len(), 1);
        assert_eq!(
            hex(&Sha256::digest(&trust.nitro_roots()[0])),
            "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b"
        );
        assert_eq!(
            trust.log_ids(),
            vec!["c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d"]
        );
        assert_eq!(
            trust.repository().address,
            "https://github.com/pickle-com/credential-enclave"
        );
        assert_eq!(
            trust.operator_key_ids(),
            vec![
                "d7f37c9078039593",
                "3da468360f48585d",
                "25966fcd07ef9a08",
                "9ec1d5c0f3b7db6b"
            ]
        );
        // Every file trust.json names is compiled in.
        let value: Value = serde_json::from_slice(TRUST_JSON).unwrap();
        for name in ["nitro_roots", "transparency_logs"] {
            for file in value[name].as_array().unwrap() {
                assert!(TRUST_FILES
                    .iter()
                    .any(|(known, _)| Some(*known) == file.as_str()));
            }
        }
    }

    #[test]
    fn a_trust_whose_values_fail_their_checks_does_not_read() {
        let releases = Releases::new();
        let trust = |change: fn(&mut TrustParts)| {
            let mut parts = TrustParts {
                nitro: vec![releases.nitro.root.clone()],
                authorities: vec![(releases.root_der.clone(), releases.intermediate_der.clone())],
                logs: vec![releases.log_spki.clone()],
                operators: vec![[4u8; 65].to_vec()],
            };
            change(&mut parts);
            Trust::new(
                parts.nitro,
                parts.authorities,
                parts.logs,
                crate::testing::repository(),
                parts.operators,
            )
            .map(|_| ())
        };
        struct TrustParts {
            nitro: Vec<Vec<u8>>,
            authorities: Vec<(Vec<u8>, Vec<u8>)>,
            logs: Vec<Vec<u8>>,
            operators: Vec<Vec<u8>>,
        }
        assert_eq!(trust(|_| {}), Ok(()));
        assert!(trust(|parts| parts.nitro.clear()).is_err());
        assert!(trust(|parts| parts.authorities.clear()).is_err());
        // The intermediate in the place of the root: the root did not issue it.
        assert!(trust(|parts| parts.authorities[0].0 = parts.authorities[0].1.clone()).is_err());
        assert!(trust(|parts| parts.authorities[0].1 = b"not a certificate".to_vec()).is_err());
        assert!(trust(|parts| parts.logs.clear()).is_err());
        assert!(trust(|parts| parts.logs.push(parts.logs[0].clone())).is_err());
        assert!(trust(|parts| parts.logs[0].truncate(90)).is_err());
        assert!(trust(|parts| parts.operators.clear()).is_err());
        assert!(trust(|parts| parts.operators[0][0] = 2).is_err());
        assert!(trust(|parts| parts.operators = vec![[4u8; 65].to_vec(); 2]).is_err());
        assert!(trust(|parts| {
            parts.operators = (0..17u8)
                .map(|index| {
                    let mut point = [4u8; 65];
                    point[1] = index;
                    point.to_vec()
                })
                .collect()
        })
        .is_err());

        // The identifier trust.json states for an operator key is the one of its public key.
        let wrong_id = String::from_utf8(TRUST_JSON.to_vec())
            .unwrap()
            .replace("d7f37c9078039593", "d7f37c9078039594");
        let files = |name: &str| {
            TRUST_FILES
                .iter()
                .find(|(known, _)| *known == name)
                .map(|(_, bytes)| *bytes)
        };
        assert!(Trust::read(wrong_id.as_bytes(), files).is_err());
        assert!(Trust::read(TRUST_JSON, |_| None).is_err());
    }

    #[test]
    fn the_tag_of_a_release_has_the_form_of_its_kind() {
        for (tag, taken) in [
            ("v3.0.0", true),
            ("v3.0.0-rc.1", true),
            ("v10.20.30-rc.12", true),
            ("v03.0.0", true),
            ("v3.0", false),
            ("v3.0.0.1", false),
            ("3.0.0", false),
            ("v3.0.0-alpha-check", false),
            ("v3.0.0-rc.", false),
            ("v3.0.0-rc.1.2", false),
            ("v3.0.x", false),
            ("v3..0", false),
            ("definitions-v1", false),
        ] {
            assert_eq!(is_release_tag(ReleaseKind::Node, tag, None), taken, "{tag}");
        }
        assert!(is_release_tag(
            ReleaseKind::Program,
            "secure-program-v100",
            Some(100)
        ));
        assert!(!is_release_tag(
            ReleaseKind::Program,
            "secure-program-v100",
            Some(101)
        ));
        assert!(!is_release_tag(
            ReleaseKind::Program,
            "secure-program-v0100",
            Some(100)
        ));
        assert!(!is_release_tag(
            ReleaseKind::Program,
            "secure-program-v100",
            None
        ));
        assert!(is_release_tag(
            ReleaseKind::Definitions,
            "definitions-v1",
            None
        ));
        assert!(!is_release_tag(
            ReleaseKind::Definitions,
            "definitions-v",
            None
        ));
        assert!(!is_release_tag(
            ReleaseKind::Definitions,
            "definitions-v1a",
            None
        ));
    }

    #[test]
    fn a_proof_of_each_kind_verifies_to_its_statement() {
        let releases = Releases::new();
        let trust = releases.trust();
        let node = node_statement("v3.0.0", &PCRS);
        let stated = verify_proof(&releases.proof(&node), ReleaseKind::Node, &trust).unwrap();
        assert_eq!(stated.release, "v3.0.0");
        assert_eq!(stated.pcrs(), Some(PCRS));
        assert_eq!(stated.kind(), ReleaseKind::Node);

        let source = b"const VERSION = 100;";
        let program = program_statement(100, source);
        let stated = verify_proof(&releases.proof(&program), ReleaseKind::Program, &trust).unwrap();
        assert_eq!(stated.version(), Some(100));
        assert_eq!(stated.sha256(), Some(Sha256::digest(source).into()));

        let definitions = definitions_statement("definitions-v1", b"{}");
        let proof = releases.proof(&definitions);
        let stated = verify_proof(&proof, ReleaseKind::Definitions, &trust).unwrap();
        assert_eq!(stated.sha256(), Some(Sha256::digest(b"{}").into()));
        // A proof of one kind is no proof of another kind.
        assert_eq!(
            verify_proof(&proof, ReleaseKind::Node, &trust),
            Err(ProofError::Statement)
        );
        // A proof under another trust.
        let other = Releases::new();
        assert_eq!(
            verify_proof(&proof, ReleaseKind::Definitions, &other.trust()),
            Err(ProofError::CertificateIssuer)
        );
    }

    #[test]
    fn the_version_of_a_program_release_is_read_by_its_value() {
        let statement = |version: Value, release: &str| {
            json!({
                "kind": "program", "release": release, "git_commit": "0".repeat(40),
                "version": version, "sha256": "0".repeat(64),
            })
        };
        let read = |version: Value, release: &str| {
            read_statement(&statement(version, release), ReleaseKind::Program)
                .and_then(|stated| stated.version())
        };
        assert_eq!(read(json!(100), "secure-program-v100"), Some(100));
        // The text that wrote the number is not read.
        assert_eq!(read(json!(100.0), "secure-program-v100"), Some(100));
        assert_eq!(
            read(serde_json::from_str("1e2").unwrap(), "secure-program-v100"),
            Some(100)
        );
        // No version is below 1, and none is a fraction or a text.
        assert_eq!(read(json!(0), "secure-program-v0"), None);
        assert_eq!(read(json!(-1), "secure-program-v-1"), None);
        assert_eq!(read(json!(100.5), "secure-program-v100"), None);
        assert_eq!(read(json!("100"), "secure-program-v100"), None);
    }

    #[test]
    fn checks_1_to_3_judge_the_form_the_statement_and_the_time() {
        let releases = Releases::new();
        let trust = releases.trust();
        let statement = node_statement("v3.0.0", &PCRS);
        let proof = releases.proof(&statement);
        let verify = |proof: &Value| verify_proof(proof, ReleaseKind::Node, &trust).map(|_| ());
        assert_eq!(verify(&proof), Ok(()));

        // 1
        assert_eq!(verify(&json!([proof.clone()])), Err(ProofError::Form));
        let changed = |change: fn(&mut Value)| {
            let mut proof = proof.clone();
            change(&mut proof);
            verify(&proof)
        };
        assert_eq!(
            changed(|proof| proof["verificationMaterial"]["tlogEntries"] = json!([])),
            Err(ProofError::Form)
        );
        assert_eq!(
            changed(|proof| {
                let entry = proof["verificationMaterial"]["tlogEntries"][0].clone();
                proof["verificationMaterial"]["tlogEntries"] = json!([entry.clone(), entry]);
            }),
            Err(ProofError::Form)
        );
        assert_eq!(
            changed(|proof| proof["dsseEnvelope"]["signatures"] = json!([])),
            Err(ProofError::Form)
        );
        assert_eq!(
            changed(|proof| proof["verificationMaterial"]["certificate"] = json!({})),
            Err(ProofError::Form)
        );
        assert_eq!(
            changed(|proof| proof["padding"] = json!("x".repeat(65_536))),
            Err(ProofError::Size)
        );
        assert_eq!(
            changed(|proof| {
                let mut nested = json!(1);
                for _ in 0..32 {
                    nested = json!([nested]);
                }
                proof["nested"] = nested;
            }),
            Err(ProofError::Form)
        );

        // 2
        assert_eq!(
            changed(|proof| proof["dsseEnvelope"]["payloadType"] = json!("text/plain")),
            Err(ProofError::Payload)
        );
        assert_eq!(
            changed(|proof| proof["dsseEnvelope"]["payload"] = json!("e30")),
            Err(ProofError::Payload)
        );
        let with_statement = |statement: Value| verify(&releases.proof(&statement));
        let mut other_tag = statement.clone();
        other_tag["release"] = json!("v3.0.0-alpha-check");
        assert_eq!(with_statement(other_tag), Err(ProofError::Statement));
        let mut debug = statement.clone();
        debug["pcr1"] = json!("0".repeat(96));
        assert_eq!(with_statement(debug), Err(ProofError::Statement));
        let mut upper = statement.clone();
        upper["pcr0"] = json!("A0".repeat(48));
        assert_eq!(with_statement(upper), Err(ProofError::Statement));
        let mut short_commit = statement.clone();
        short_commit["git_commit"] = json!("0123456");
        assert_eq!(with_statement(short_commit), Err(ProofError::Statement));
        // Another predicate type, and a payload that names a key twice.
        let mut parts = ProofParts::new(
            &releases,
            &statement,
            &RunIdentity::of("v3.0.0", "0123456789abcdef0123456789abcdef01234567"),
        );
        parts.payload = String::from_utf8(parts.payload.clone())
            .unwrap()
            .replace("statement/v4", "release/v1")
            .into_bytes();
        parts.sign();
        assert_eq!(verify(&parts.bundle(&releases)), Err(ProofError::Payload));
        let mut twice = ProofParts::new(
            &releases,
            &statement,
            &RunIdentity::of("v3.0.0", "0123456789abcdef0123456789abcdef01234567"),
        );
        twice.payload = String::from_utf8(twice.payload.clone())
            .unwrap()
            .replacen(
                "\"kind\":\"node\"",
                "\"kind\":\"program\",\"kind\":\"node\"",
                1,
            )
            .into_bytes();
        twice.sign();
        assert_eq!(verify(&twice.bundle(&releases)), Err(ProofError::Payload));

        // 3: a JSON number is no count.
        assert_eq!(
            changed(|proof| {
                proof["verificationMaterial"]["tlogEntries"][0]["integratedTime"] =
                    json!(INTEGRATED_TIME)
            }),
            Err(ProofError::LogEntryTime)
        );
        assert_eq!(
            changed(|proof| {
                proof["verificationMaterial"]["tlogEntries"][0]["integratedTime"] =
                    json!(format!("0{INTEGRATED_TIME}"))
            }),
            Err(ProofError::LogEntryTime)
        );
    }

    #[test]
    fn checks_4_to_6_judge_the_certificate_where_the_run_began_and_the_signature() {
        let releases = Releases::new();
        let trust = releases.trust();
        let statement = node_statement("v3.0.0-rc.1", &PCRS);
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let identity = RunIdentity::of("v3.0.0-rc.1", commit);
        let verify = |proof: &Value| verify_proof(proof, ReleaseKind::Node, &trust).map(|_| ());

        // 4: at a time outside the validity of the certificate.
        let mut late = ProofParts::new(&releases, &statement, &identity);
        late.integrated_time = INTEGRATED_TIME + 40 * 86_400;
        assert_eq!(
            verify(&late.bundle(&releases)),
            Err(ProofError::CertificateValidity)
        );
        let mut garbled = releases.proof(&statement);
        garbled["verificationMaterial"]["certificate"]["rawBytes"] = json!(base64(b"no DER"));
        assert_eq!(verify(&garbled), Err(ProofError::Certificate));
        // The intermediate certificate in the place of the certificate of the run: the root
        // issued it, no intermediate certificate did.
        let mut authority = releases.proof(&statement);
        authority["verificationMaterial"]["certificate"]["rawBytes"] =
            json!(base64(&releases.intermediate_der));
        assert_eq!(verify(&authority), Err(ProofError::CertificateIssuer));

        // 5: each value the certificate must state.
        for (number, value) in [
            (8u8, "https://accounts.google.com"),
            (12, "https://github.com/pickle-com/other"),
            (13, "ffffffffffffffffffffffffffffffffffffffff"),
            (14, "refs/tags/v3.0.0"),
            (14, "refs/heads/main"),
            (15, "1"),
            (17, "2"),
            (20, "workflow_dispatch"),
        ] {
            let other = identity.clone().with(number, value);
            assert_eq!(
                verify(&releases.proof_with(&statement, &other)),
                Err(ProofError::Identity(number)),
                "{number} {value}"
            );
        }
        for number in [8u8, 12, 13, 14, 15, 17, 20] {
            assert_eq!(
                verify(&releases.proof_with(&statement, &identity.clone().without(number))),
                Err(ProofError::Identity(number))
            );
        }
        // The workflow that signed is not judged: any other extension changes nothing.
        let more = identity.clone().with(9, "https://github.com/pickle-com/credential-enclave/.github/workflows/any.yml@refs/tags/v3.0.0-rc.1");
        assert_eq!(verify(&releases.proof_with(&statement, &more)), Ok(()));

        // 6: the signature of another key, and a payload changed after it was signed.
        let mut forged = ProofParts::new(&releases, &statement, &identity);
        let other = ProofParts::new(&releases, &statement, &identity);
        forged.signature = other.signature.clone();
        assert_eq!(
            verify(&forged.bundle(&releases)),
            Err(ProofError::Signature)
        );
    }

    #[test]
    fn check_7_judges_the_entry_of_the_log() {
        let releases = Releases::new();
        let trust = releases.trust();
        let statement = node_statement("v3.0.0", &PCRS);
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let identity = RunIdentity::of("v3.0.0", commit);
        let parts = ProofParts::new(&releases, &statement, &identity);
        let proof = parts.bundle(&releases);
        let verify = |proof: &Value| verify_proof(proof, ReleaseKind::Node, &trust).map(|_| ());
        assert_eq!(verify(&proof), Ok(()));
        let changed = |change: fn(&mut Value)| {
            let mut proof = proof.clone();
            change(&mut proof["verificationMaterial"]["tlogEntries"][0]);
            verify(&proof)
        };
        assert_eq!(
            changed(|entry| entry["logId"]["keyId"] = json!(base64(&[1u8; 32]))),
            Err(ProofError::Log)
        );
        // The entry of another log that is not of the trust.
        let other = Releases::new();
        assert_eq!(verify(&parts.bundle(&other)), Err(ProofError::Log));
        // A body that records another payload, another signature or another certificate.
        let body: Value = serde_json::from_slice(&parts.entry_body()).unwrap();
        let with_body = |change: fn(&mut Value)| {
            let mut body = body.clone();
            change(&mut body);
            verify(&parts.bundle_of(&releases, &crate::encoding::to_json(&body)))
        };
        assert_eq!(
            with_body(|body| body["spec"]["payloadHash"]["value"] = json!(hex(&[0u8; 32]))),
            Err(ProofError::LogEntry)
        );
        assert_eq!(
            with_body(|body| body["kind"] = json!("hashedrekord")),
            Err(ProofError::LogEntry)
        );
        assert_eq!(
            with_body(|body| body["spec"]["signatures"][0]["signature"] = json!(base64(b"x"))),
            Err(ProofError::LogEntry)
        );
        assert_eq!(
            with_body(|body| {
                body["spec"]["signatures"][0]["verifier"] = json!(base64(
                    b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
                ))
            }),
            Err(ProofError::LogEntry)
        );
        // The time, the index and the body the log signed for.
        assert_eq!(
            changed(|entry| entry["logIndex"] = json!("150000005")),
            Err(ProofError::SignedEntryTimestamp)
        );
        assert_eq!(
            changed(|entry| entry["integratedTime"] = json!((INTEGRATED_TIME + 1).to_string())),
            Err(ProofError::SignedEntryTimestamp)
        );
        // The audit path.
        assert_eq!(
            changed(|entry| entry["inclusionProof"]["hashes"][0] = json!(base64(&[9u8; 32]))),
            Err(ProofError::InclusionProof)
        );
        assert_eq!(
            changed(|entry| entry["inclusionProof"]["logIndex"] = json!("3")),
            Err(ProofError::InclusionProof)
        );
        assert_eq!(
            changed(|entry| entry["inclusionProof"]["treeSize"] = json!(5)),
            Err(ProofError::InclusionProof)
        );
        // The checkpoint: another tree size, a signature of another key under the name of the
        // log, and no line of the log.
        assert_eq!(
            changed(|entry| {
                let note = entry["inclusionProof"]["checkpoint"]["envelope"]
                    .as_str()
                    .unwrap()
                    .replacen("\n5\n", "\n6\n", 1);
                entry["inclusionProof"]["checkpoint"]["envelope"] = json!(note);
            }),
            Err(ProofError::Checkpoint)
        );
        assert_eq!(
            changed(|entry| {
                let note = entry["inclusionProof"]["checkpoint"]["envelope"]
                    .as_str()
                    .unwrap()
                    .split("\n\n")
                    .next()
                    .unwrap()
                    .to_string();
                entry["inclusionProof"]["checkpoint"]["envelope"] = json!(format!("{note}\n\n"));
            }),
            Err(ProofError::Checkpoint)
        );
    }

    #[test]
    fn an_operator_signature_approves_one_release_for_one_env() {
        let releases = Releases::new();
        let trust = releases.trust();
        let statement =
            read_statement(&node_statement("v3.0.0", &PCRS), ReleaseKind::Node).unwrap();
        assert_eq!(
            String::from_utf8(operator_approval_bytes("prod", &statement)).unwrap(),
            format!(
                "pickle.secure.v4.operator-approval\nprod\nnode\nv3.0.0\n0123456789abcdef0123456789abcdef01234567\n{}.{}.{}\n",
                "a0".repeat(48),
                "a1".repeat(48),
                "a2".repeat(48)
            )
        );
        let signature = releases.operator_signature(&statement, Env::Prod);
        assert_eq!(
            verify_operator_signature(&signature, &statement, Env::Prod, &trust),
            Ok(())
        );
        // For another env: the verifier takes the signature for its own env only.
        assert_eq!(
            verify_operator_signature(&signature, &statement, Env::Dev, &trust),
            Err(ApprovalError::Env)
        );
        // The signature for dev presented as one for prod.
        let mut renamed = releases.operator_signature(&statement, Env::Dev);
        renamed["env"] = json!("prod");
        assert_eq!(
            verify_operator_signature(&renamed, &statement, Env::Prod, &trust),
            Err(ApprovalError::Signature)
        );
        // For another release.
        let other = read_statement(&node_statement("v3.0.1", &PCRS), ReleaseKind::Node).unwrap();
        assert_eq!(
            verify_operator_signature(&signature, &other, Env::Prod, &trust),
            Err(ApprovalError::Signature)
        );
        // By a key that is no key of the trust.
        let stranger = Releases::new();
        assert_eq!(
            verify_operator_signature(
                &stranger.operator_signature(&statement, Env::Prod),
                &statement,
                Env::Prod,
                &trust
            ),
            Err(ApprovalError::Key)
        );
        let mut other_version = signature.clone();
        other_version["v"] = json!(3);
        assert_eq!(
            verify_operator_signature(&other_version, &statement, Env::Prod, &trust),
            Err(ApprovalError::Form)
        );
        // No operator signature holds for the env local.
        let mut local = signature.clone();
        local["env"] = json!("local");
        assert_eq!(
            verify_operator_signature(&local, &statement, Env::Local, &trust),
            Err(ApprovalError::Env)
        );
        assert_eq!(releases.operator_key_id().len(), 16);
        assert_eq!(b64u(&[0u8; 1]), "AA");
    }

    #[test]
    fn the_subject_an_operator_signs_names_what_the_release_is() {
        let program =
            read_statement(&program_statement(100, b"source"), ReleaseKind::Program).unwrap();
        assert_eq!(
            program.subject_text(),
            format!("100.{}", hex(&Sha256::digest(b"source")))
        );
        let definitions = read_statement(
            &definitions_statement("definitions-v7", b"{}"),
            ReleaseKind::Definitions,
        )
        .unwrap();
        assert_eq!(definitions.subject_text(), hex(&Sha256::digest(b"{}")));
        assert_eq!(
            String::from_utf8(operator_approval_bytes("dev", &definitions)).unwrap(),
            format!(
                "pickle.secure.v4.operator-approval\ndev\ndefinitions\ndefinitions-v7\n0123456789abcdef0123456789abcdef01234567\n{}\n",
                hex(&Sha256::digest(b"{}"))
            )
        );
    }
}
