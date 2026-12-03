//! The verification of a node and the verification of a definition release.
//!
//! A device hands a user key to a node, and a node hands a delegation to another node, only
//! after this verification of that node. The conditions are the same on both ways, so the
//! places a user key can be at are the nodes that pass it. The node program verifies another
//! node with [`verify_node`], the public verification tool verifies a node with the same
//! function, and the secure program implements the same verification.
//!
//! The **verification material** of a node is what the operator domain carries to a verifier:
//!
//! ```json
//! {"document": "<b64u of the attestation document of the node>", "proof": {the proof of its node release},
//!  "operator_signature": {the operator signature of that node release},
//!  "seal_hybrid": "<b64u of the hybrid sealing public key of the node, 1,216 bytes>"}
//! ```
//!
//! What is carried proves itself by the verification, so a verifier does not trust who
//! carried it.
//!
//! The hybrid sealing public key of a node is too long for its binding, so the binding states
//! the SHA-256 of the key (`seal_hybrid_hash`) and the material carries the key
//! (`seal_hybrid`). Every verifier keeps one rule, the rule of the hybrid sealing key: when the
//! binding states `seal_hybrid_hash`, the material carries `seal_hybrid`, the base64url of
//! 1,216 bytes whose SHA-256 is that value, and otherwise the node is not verified. When the
//! binding states no `seal_hybrid_hash`, `seal_hybrid` of the material is not read. So whoever
//! carries the material cannot make a verifier seal classically to a node that states a hybrid
//! sealing key: a material without the key, or with another key, verifies no node.

use std::fmt;

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::attestation::{read_local_document, verify_nitro_document};
use crate::binding::{Binding, Env, LogStore};
use crate::definitions::Definitions;
use crate::encoding::b64u_decode;
use crate::release::{
    verify_operator_signature, verify_proof, ReleaseKind, ReleaseStatement, Trust,
};
use crate::seal::HYBRID_PUBLIC_BYTES;
use crate::{limits, ProtocolError};

/// Who verifies: the values a verifier holds of itself. For a node they are the values of its
/// own binding.
#[derive(Clone, Copy, Debug)]
pub struct Verifier<'a> {
    /// The values the verification starts from.
    pub trust: &'a Trust,
    /// The env of the verifier.
    pub env: Env,
    /// The log store of the verifier.
    pub log: &'a LogStore,
    /// The format number of the credential log the verifier reads and writes.
    pub format: u64,
    /// True when the verifier is a development node (a node on the platform `local`). Such a
    /// verifier reads the document as the document of a development node and does not check
    /// the first three conditions.
    pub local: bool,
}

/// A condition of the verification of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Condition {
    /// The attestation document verifies ([`verify_nitro_document`]), which refuses the
    /// document of an enclave in debug mode, and the material carries the hybrid sealing key
    /// its binding states.
    Attestation,
    /// The proof of the node release verifies ([`verify_proof`]) and its release statement
    /// states the measurement of the document.
    Proof,
    /// The operator signature verifies for that release statement and the env of the
    /// verifier.
    OperatorSignature,
    /// The env, the log store and the format number of the binding are those of the verifier.
    Placement,
}

impl Condition {
    /// The four conditions, in the order they are judged in.
    pub const ALL: [Condition; 4] = [
        Condition::Attestation,
        Condition::Proof,
        Condition::OperatorSignature,
        Condition::Placement,
    ];

    /// The name of the condition. A node writes the name of the condition that failed into its
    /// failure response (`peer_unverified`). The name is no secret.
    pub const fn name(self) -> &'static str {
        match self {
            Condition::Attestation => "attestation",
            Condition::Proof => "proof",
            Condition::OperatorSignature => "operator_signature",
            Condition::Placement => "placement",
        }
    }
}

/// The result of one condition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Passed,
    /// The condition does not hold, with what does not hold.
    Failed(String),
    /// The verifier is a development node, which does not check this condition.
    NotChecked,
}

/// What the verification of a node found: the result of every condition, and what the
/// material states as far as it was read.
#[derive(Clone, Debug)]
pub struct Examined {
    /// The result of each condition, in the order of [`Condition::ALL`].
    pub outcomes: [(Condition, Outcome); 4],
    /// The binding of the node, when the document was read.
    pub binding: Option<Binding>,
    /// The hybrid sealing public key of the node, when its binding states one and the
    /// material carries it.
    pub seal_hybrid: Option<Box<[u8; HYBRID_PUBLIC_BYTES]>>,
    /// The measurement of the document, when it is an attestation document that verified.
    pub pcrs: Option<[[u8; 48]; 3]>,
    /// The release statement of the proof, when the proof verified.
    pub statement: Option<ReleaseStatement>,
}

impl Examined {
    /// The first condition that did not pass, with what does not hold.
    pub fn failure(&self) -> Option<Unverified> {
        self.outcomes
            .iter()
            .find_map(|(condition, outcome)| match outcome {
                Outcome::Failed(reason) => Some(Unverified {
                    condition: *condition,
                    reason: reason.clone(),
                }),
                Outcome::Passed | Outcome::NotChecked => None,
            })
    }
}

/// A node that did not pass the verification: the condition that failed first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unverified {
    condition: Condition,
    reason: String,
}

impl Unverified {
    /// The name of the condition that failed ([`Condition::name`]).
    pub fn condition(&self) -> &'static str {
        self.condition.name()
    }

    /// The condition that failed.
    pub fn failed(&self) -> Condition {
        self.condition
    }

    /// What does not hold.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for Unverified {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.condition.name(), self.reason)
    }
}

impl std::error::Error for Unverified {}

/// A node that passed the verification: its binding and, when the binding states one, its
/// hybrid sealing public key.
///
/// The hybrid sealing key of a value of this type is the key its binding states, and a binding
/// that states one has it here. The type does not know where its binding came from: a caller of
/// [`VerifiedNode::from_verified_binding`] passes the binding of a document it verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedNode {
    binding: Binding,
    seal_hybrid: Option<Box<[u8; HYBRID_PUBLIC_BYTES]>>,
}

impl VerifiedNode {
    /// The node of a binding the verifier read from a document it verified before, with a
    /// material that carries that document again. The hybrid sealing key travels beside the
    /// document, so its rule ([`examine_node`]) is judged on every material: a material that
    /// breaks it fails the condition `attestation`.
    pub fn from_verified_binding(
        binding: Binding,
        material: &Value,
    ) -> Result<VerifiedNode, Unverified> {
        let seal_hybrid = read_seal_hybrid(material, &binding)?;
        Ok(VerifiedNode {
            binding,
            seal_hybrid,
        })
    }

    /// The binding of the node.
    pub fn binding(&self) -> &Binding {
        &self.binding
    }

    /// The hybrid sealing public key of the node (X-Wing, 1,216 bytes): the key whose SHA-256
    /// the binding states. A seal to this node is a hybrid seal to this key when it is here,
    /// and a classical seal to `seal` of the binding when it is not.
    pub fn seal_hybrid(&self) -> Option<&[u8; HYBRID_PUBLIC_BYTES]> {
        self.seal_hybrid.as_deref()
    }
}

/// The rule of the hybrid sealing key: reads the hybrid sealing public key of the node of
/// `binding` from its verification material.
///
/// - `binding` states `seal_hybrid_hash`: `seal_hybrid` of the material is the base64url of
///   1,216 bytes whose SHA-256 is that value, and the result is those bytes. A material
///   without that key, with a value of another form or of another length, and with bytes of
///   another SHA-256 fails the condition `attestation`.
/// - `binding` states no `seal_hybrid_hash`: the result is `None`, and `seal_hybrid` of the
///   material is not read, whatever it holds.
fn read_seal_hybrid(
    material: &Value,
    binding: &Binding,
) -> Result<Option<Box<[u8; HYBRID_PUBLIC_BYTES]>>, Unverified> {
    let Some(stated) = binding.seal_hybrid_hash else {
        return Ok(None);
    };
    let failed = |reason: &str| Unverified {
        condition: Condition::Attestation,
        reason: reason.to_string(),
    };
    let key = material
        .get("seal_hybrid")
        .and_then(Value::as_str)
        .and_then(|key| b64u_decode(key).ok())
        .and_then(|key| Box::<[u8; HYBRID_PUBLIC_BYTES]>::try_from(key.into_boxed_slice()).ok())
        .ok_or_else(|| {
            failed("the material does not hold the hybrid sealing key the binding states")
        })?;
    if <[u8; 32]>::from(Sha256::digest(key.as_slice())) != stated {
        return Err(failed(
            "the hybrid sealing key of the material is not the one the binding states",
        ));
    }
    Ok(Some(key))
}

/// Judges every condition of the verification of a node and returns each result.
///
/// | Condition | What is checked |
/// | --- | --- |
/// | attestation | `document` passes [`verify_nitro_document`] with the Nitro roots of the trust. When the binding of the document states `seal_hybrid_hash`, `seal_hybrid` of the material is the base64url of 1,216 bytes whose SHA-256 is that value |
/// | proof | [`verify_proof`] passes for the kind `node`, and `pcr0`, `pcr1` and `pcr2` of the release statement are the measurement of the document |
/// | operator signature | `operator_signature` verifies for that release statement and the env of the verifier |
/// | placement | `env`, `log` and `format` of the binding are those of the verifier |
///
/// The role of a node (`call` or `reserve`) is no condition: a node of either role takes user
/// keys, and a binding that states another role is no binding ([`Binding::from_bytes`]).
///
/// When the binding states no `seal_hybrid_hash`, `seal_hybrid` of the material is not read,
/// whatever it holds: the node has no hybrid sealing key, and a seal to it is classical.
///
/// A verifier that is a development node does not check the first three conditions: it reads
/// `document` as the document of a development node, judges the rule of the hybrid sealing key
/// on its binding (a material that breaks it fails the condition `attestation`), and checks
/// the placement. A verifier that is no development node does not read the document of a
/// development node: such a document is no attestation document.
pub fn examine_node(material: &Value, verifier: &Verifier<'_>) -> Examined {
    let failed = |reason: &str| Outcome::Failed(reason.to_string());
    let document = material
        .get("document")
        .and_then(Value::as_str)
        .and_then(|document| b64u_decode(document).ok());
    let mut pcrs = None;
    let mut statement = None;
    let (attestation, proof, operator_signature, binding) = if verifier.local {
        let read = document
            .as_deref()
            .ok_or("the material holds no document".to_string())
            .and_then(|document| read_local_document(document).map_err(|error| error.to_string()));
        let (attestation, binding) = match read {
            Ok(binding) => (Outcome::NotChecked, Some(binding)),
            Err(reason) => (Outcome::Failed(reason), None),
        };
        (
            attestation,
            Outcome::NotChecked,
            Outcome::NotChecked,
            binding,
        )
    } else {
        let attested = document
            .as_deref()
            .ok_or("the material holds no document".to_string())
            .and_then(|document| {
                verify_nitro_document(document, verifier.trust.nitro_roots())
                    .map_err(|error| error.to_string())
            });
        let proved = material
            .get("proof")
            .ok_or("the material holds no proof".to_string())
            .and_then(|proof| {
                verify_proof(proof, ReleaseKind::Node, verifier.trust)
                    .map_err(|error| error.to_string())
            });
        let proof = match (&attested, &proved) {
            (_, Err(reason)) => Outcome::Failed(reason.clone()),
            (Err(_), Ok(_)) => failed("the measurement of the document is not known"),
            (Ok(attested), Ok(stated)) if stated.pcrs() != Some(attested.pcrs) => {
                failed("the release statement states another measurement than the document")
            }
            (Ok(_), Ok(_)) => Outcome::Passed,
        };
        let operator_signature = match (&proved, material.get("operator_signature")) {
            (Err(_), _) => failed("the release statement of the proof is not known"),
            (Ok(_), None) => failed("the material holds no operator signature"),
            (Ok(stated), Some(signature)) => {
                match verify_operator_signature(signature, stated, verifier.env, verifier.trust) {
                    Ok(()) => Outcome::Passed,
                    Err(error) => Outcome::Failed(error.to_string()),
                }
            }
        };
        statement = proved.ok();
        let (attestation, binding) = match attested {
            Ok(attested) => {
                pcrs = Some(attested.pcrs);
                (Outcome::Passed, Some(attested.binding))
            }
            Err(reason) => (Outcome::Failed(reason), None),
        };
        (attestation, proof, operator_signature, binding)
    };
    // The rule of the hybrid sealing key, for the binding of a document that was read.
    let (attestation, seal_hybrid) = match binding
        .as_ref()
        .map(|binding| read_seal_hybrid(material, binding))
    {
        Some(Err(unverified)) => (Outcome::Failed(unverified.reason), None),
        Some(Ok(seal_hybrid)) => (attestation, seal_hybrid),
        None => (attestation, None),
    };
    let placement = match &binding {
        None => failed("the binding of the node is not known"),
        Some(binding) if binding.env != verifier.env => failed("the node is of another env"),
        Some(binding) if binding.log != *verifier.log => {
            failed("the node writes its records to another log store")
        }
        Some(binding) if binding.format != verifier.format => {
            failed("the node writes records of another format number")
        }
        Some(_) => Outcome::Passed,
    };
    Examined {
        outcomes: [
            (Condition::Attestation, attestation),
            (Condition::Proof, proof),
            (Condition::OperatorSignature, operator_signature),
            (Condition::Placement, placement),
        ],
        binding,
        seal_hybrid,
        pcrs,
        statement,
    }
}

/// Verifies a node and returns its binding and its hybrid sealing public key. The verification
/// passes only when every condition of [`examine_node`] holds. Otherwise the result names the
/// condition that failed first.
pub fn verify_node(material: &Value, verifier: &Verifier<'_>) -> Result<VerifiedNode, Unverified> {
    let examined = examine_node(material, verifier);
    match (examined.failure(), examined.binding) {
        (Some(unverified), _) => Err(unverified),
        (None, Some(binding)) => Ok(VerifiedNode {
            binding,
            seal_hybrid: examined.seal_hybrid,
        }),
        (None, None) => Err(Unverified {
            condition: Condition::Attestation,
            reason: "the binding of the node is not known".to_string(),
        }),
    }
}

/// A definition release that passed its verification.
#[derive(Clone, Debug)]
pub struct VerifiedDefinitions {
    /// The tag of the release, as its verified release statement names it. The empty string
    /// when the verifier is a development node.
    pub release: String,
    /// The SHA-256 of the definition bytes.
    pub sha256: [u8; 32],
    /// The provider definitions.
    pub definitions: Definitions,
}

/// Why a definition release was not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DefinitionsRefusal {
    /// The definition bytes are longer than 262,144 bytes.
    TooLarge,
    /// The proof or the operator signature does not verify, or the release statement states
    /// another SHA-256 than the one of the definition bytes.
    Unverified(String),
    /// The definition bytes break a rule of the provider definitions.
    NotAllowed(String),
}

impl DefinitionsRefusal {
    /// The failure a node answers with: `too_large`, `peer_unverified` or `not_allowed`.
    pub fn error(&self) -> ProtocolError {
        match self {
            DefinitionsRefusal::TooLarge => ProtocolError::TooLarge,
            DefinitionsRefusal::Unverified(_) => ProtocolError::PeerUnverified,
            DefinitionsRefusal::NotAllowed(_) => ProtocolError::NotAllowed,
        }
    }
}

impl fmt::Display for DefinitionsRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DefinitionsRefusal::TooLarge => {
                formatter.write_str("the definitions are longer than 262,144 bytes")
            }
            DefinitionsRefusal::Unverified(reason) | DefinitionsRefusal::NotAllowed(reason) => {
                formatter.write_str(reason)
            }
        }
    }
}

impl std::error::Error for DefinitionsRefusal {}

/// Verifies a definition release: the definition bytes, the proof of the release and its
/// operator signature. Every one of these holds:
///
/// 1. the definition bytes are at most 262,144 bytes (`TooLarge`);
/// 2. [`verify_proof`] passes for the kind `definitions`, and `sha256` of the release
///    statement is the SHA-256 of the definition bytes (`Unverified`);
/// 3. the operator signature verifies for that release statement and the env of the verifier
///    (`Unverified`);
/// 4. the definition bytes keep every rule of the provider definitions
///    ([`Definitions::parse`]) (`NotAllowed`).
///
/// A verifier that is a development node does not check 2 and 3: it takes definition bytes
/// that keep the rules, and reads neither the proof nor the operator signature.
pub fn verify_definitions(
    definitions: &[u8],
    proof: Option<&Value>,
    operator_signature: Option<&Value>,
    verifier: &Verifier<'_>,
) -> Result<VerifiedDefinitions, DefinitionsRefusal> {
    if definitions.len() > limits::DEFINITIONS_BYTES {
        return Err(DefinitionsRefusal::TooLarge);
    }
    let sha256: [u8; 32] = Sha256::digest(definitions).into();
    let mut release = String::new();
    if !verifier.local {
        let unverified = |reason: String| DefinitionsRefusal::Unverified(reason);
        let proof = proof.ok_or_else(|| unverified("there is no proof".to_string()))?;
        let stated = verify_proof(proof, ReleaseKind::Definitions, verifier.trust)
            .map_err(|error| unverified(error.to_string()))?;
        if stated.sha256() != Some(sha256) {
            return Err(unverified(
                "the release statement states another SHA-256 than the one of the definitions"
                    .to_string(),
            ));
        }
        let signature = operator_signature
            .ok_or_else(|| unverified("there is no operator signature".to_string()))?;
        verify_operator_signature(signature, &stated, verifier.env, verifier.trust)
            .map_err(|error| unverified(error.to_string()))?;
        release = stated.release;
    }
    let definitions = Definitions::parse(definitions).map_err(DefinitionsRefusal::NotAllowed)?;
    Ok(VerifiedDefinitions {
        release,
        sha256,
        definitions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::local_document;
    use crate::binding::Role;
    use crate::encoding::b64u;
    use crate::keys::NodeKeys;
    use crate::release::read_statement;
    use crate::testing::{definitions_statement, nitro_document, node_statement, Releases, PCRS};
    use serde_json::json;

    fn log() -> LogStore {
        LogStore::new("log-store", "us-west-2", "000000000000", 4).unwrap()
    }

    fn keys() -> NodeKeys {
        NodeKeys::from_random(&[0x11; 32], &[0x22; 32], &[0x23; 32])
    }

    fn binding(env: Env, role: Role) -> Binding {
        Binding::of(&keys(), env, role, &log())
    }

    /// The verification material of a node of the release `v3.0.0` with the measurement
    /// [`PCRS`], the binding `bound`, an operator signature for `signed_for` and the hybrid
    /// sealing key of [`keys`].
    fn material(releases: &Releases, bound: &Binding, signed_for: Env) -> Value {
        let statement = node_statement("v3.0.0", &PCRS);
        let read = read_statement(&statement, ReleaseKind::Node).unwrap();
        json!({
            "document": b64u(&nitro_document(&releases.nitro, &bound.to_bytes(), &PCRS)),
            "proof": releases.proof(&statement),
            "operator_signature": releases.operator_signature(&read, signed_for),
            "seal_hybrid": b64u(&keys().seal_hybrid_public()),
        })
    }

    #[test]
    fn a_node_passes_when_every_condition_holds_and_fails_by_the_first_that_does_not() {
        let releases = Releases::new();
        let trust = releases.trust();
        let log = log();
        let verifier = Verifier {
            trust: &trust,
            env: Env::Prod,
            log: &log,
            format: 4,
            local: false,
        };
        let bound = binding(Env::Prod, Role::Call);
        let good = material(&releases, &bound, Env::Prod);
        let verified = verify_node(&good, &verifier).unwrap();
        assert_eq!(verified.binding(), &bound);
        assert_eq!(verified.seal_hybrid(), Some(&keys().seal_hybrid_public()));
        let examined = examine_node(&good, &verifier);
        assert!(examined
            .outcomes
            .iter()
            .all(|(_, outcome)| *outcome == Outcome::Passed));
        assert_eq!(examined.pcrs, Some(PCRS));
        assert_eq!(examined.statement.unwrap().release, "v3.0.0");

        let failed = |material: &Value, verifier: &Verifier<'_>| {
            verify_node(material, verifier).unwrap_err().condition()
        };
        // The attestation document: of an enclave in debug mode, and none.
        let mut debug = good.clone();
        let mut pcrs = PCRS;
        pcrs[0] = [0; 48];
        debug["document"] = json!(b64u(&nitro_document(
            &releases.nitro,
            &bound.to_bytes(),
            &pcrs
        )));
        assert_eq!(failed(&debug, &verifier), "attestation");
        let mut none = good.clone();
        none.as_object_mut().unwrap().remove("document");
        assert_eq!(failed(&none, &verifier), "attestation");
        // The document of a development node is no attestation document.
        let mut local = good.clone();
        local["document"] = json!(b64u(&local_document(&bound.to_bytes())));
        assert_eq!(failed(&local, &verifier), "attestation");

        // The proof: of another measurement than the one of the document.
        let mut other = good.clone();
        other["document"] = json!(b64u(&nitro_document(
            &releases.nitro,
            &bound.to_bytes(),
            &[[0xb0; 48], PCRS[1], PCRS[2]]
        )));
        assert_eq!(failed(&other, &verifier), "proof");
        let mut unproved = good.clone();
        unproved["proof"] = json!(null);
        assert_eq!(failed(&unproved, &verifier), "proof");

        // The operator signature: for another env, and none.
        let for_dev = material(&releases, &bound, Env::Dev);
        assert_eq!(failed(&for_dev, &verifier), "operator_signature");
        let mut unsigned = good.clone();
        unsigned["operator_signature"] = json!(null);
        assert_eq!(failed(&unsigned, &verifier), "operator_signature");

        // Placement: a node of another env, of another log store, of another format number.
        let dev = Verifier {
            env: Env::Dev,
            ..verifier
        };
        assert_eq!(failed(&for_dev, &dev), "placement");
        let elsewhere = LogStore::new("log-store", "us-west-2", "000000000000", 8).unwrap();
        let other_log = Verifier {
            log: &elsewhere,
            ..verifier
        };
        assert_eq!(failed(&good, &other_log), "placement");
        let other_format = Verifier {
            format: 5,
            ..verifier
        };
        assert_eq!(failed(&good, &other_format), "placement");

        // A node of the reserve role passes like a node of the call role.
        let reserve = binding(Env::Prod, Role::Reserve);
        assert_eq!(
            verify_node(&material(&releases, &reserve, Env::Prod), &verifier)
                .unwrap()
                .binding(),
            &reserve
        );
    }

    /// The materials that break the rule of the hybrid sealing key for a binding that states
    /// one, made from a material that keeps it.
    fn without_the_stated_key(good: &Value) -> Vec<Value> {
        let other = crate::seal::HybridPrivate::from_seed(&[0x24; 32]).public();
        let mut broken = Vec::new();
        let mut none = good.clone();
        none.as_object_mut().unwrap().remove("seal_hybrid");
        broken.push(none);
        for stated in [
            json!(b64u(&other)),
            json!(b64u(&keys().seal_hybrid_public()[..1_215])),
            json!(b64u(
                &[keys().seal_hybrid_public().as_slice(), &[0u8]].concat()
            )),
            json!(format!("{}=", b64u(&keys().seal_hybrid_public()))),
            json!(""),
            json!(null),
            json!(7),
        ] {
            let mut changed = good.clone();
            changed["seal_hybrid"] = stated;
            broken.push(changed);
        }
        broken
    }

    #[test]
    fn a_node_whose_binding_states_a_hybrid_sealing_key_passes_with_that_key_only() {
        let releases = Releases::new();
        let trust = releases.trust();
        let log = log();
        let verifier = Verifier {
            trust: &trust,
            env: Env::Prod,
            log: &log,
            format: 4,
            local: false,
        };
        let bound = binding(Env::Prod, Role::Call);
        let good = material(&releases, &bound, Env::Prod);
        for broken in without_the_stated_key(&good) {
            let unverified = verify_node(&broken, &verifier).unwrap_err();
            assert_eq!(unverified.condition(), "attestation", "{broken}");
            // The document itself verified: only the first condition fails.
            let examined = examine_node(&broken, &verifier);
            assert!(matches!(examined.outcomes[0].1, Outcome::Failed(_)));
            assert!(examined.outcomes[1..]
                .iter()
                .all(|(_, outcome)| *outcome == Outcome::Passed));
            assert_eq!(examined.seal_hybrid, None);
            // The same rule for a binding the verifier read before.
            assert_eq!(
                VerifiedNode::from_verified_binding(bound.clone(), &broken)
                    .unwrap_err()
                    .condition(),
                "attestation"
            );
        }
        assert_eq!(
            VerifiedNode::from_verified_binding(bound.clone(), &good),
            verify_node(&good, &verifier)
        );

        // A binding that states no hybrid sealing key: the node passes, it has no such key,
        // and `seal_hybrid` of the material is not read, whatever it holds.
        let classical = Binding {
            seal_hybrid_hash: None,
            ..bound.clone()
        };
        let plain = material(&releases, &classical, Env::Prod);
        let mut materials = without_the_stated_key(&plain);
        materials.push(plain);
        for material in materials {
            let verified = verify_node(&material, &verifier).unwrap();
            assert_eq!(verified.binding(), &classical);
            assert_eq!(verified.seal_hybrid(), None);
            assert_eq!(
                VerifiedNode::from_verified_binding(classical.clone(), &material),
                Ok(verified)
            );
        }
    }

    #[test]
    fn a_development_node_reads_the_document_and_checks_the_placement_only() {
        let releases = Releases::new();
        let trust = releases.trust();
        let log = log();
        let verifier = Verifier {
            trust: &trust,
            env: Env::Local,
            log: &log,
            format: 4,
            local: true,
        };
        let bound = binding(Env::Local, Role::Reserve);
        let material = json!({
            "document": b64u(&local_document(&bound.to_bytes())),
            "proof": null,
            "operator_signature": null,
            "seal_hybrid": b64u(&keys().seal_hybrid_public()),
        });
        let verified = verify_node(&material, &verifier).unwrap();
        assert_eq!(verified.binding(), &bound);
        assert_eq!(verified.seal_hybrid(), Some(&keys().seal_hybrid_public()));
        let examined = examine_node(&material, &verifier);
        assert_eq!(examined.outcomes[0].1, Outcome::NotChecked);
        assert_eq!(examined.outcomes[1].1, Outcome::NotChecked);
        assert_eq!(examined.outcomes[2].1, Outcome::NotChecked);
        // A development node keeps the rule of the hybrid sealing key.
        for broken in without_the_stated_key(&material) {
            assert_eq!(
                verify_node(&broken, &verifier).unwrap_err().condition(),
                "attestation",
                "{broken}"
            );
            let examined = examine_node(&broken, &verifier);
            assert!(matches!(examined.outcomes[0].1, Outcome::Failed(_)));
            assert_eq!(examined.outcomes[1].1, Outcome::NotChecked);
        }
        let classical = Binding {
            seal_hybrid_hash: None,
            ..bound.clone()
        };
        let plain = json!({"document": b64u(&local_document(&classical.to_bytes()))});
        let verified = verify_node(&plain, &verifier).unwrap();
        assert_eq!(
            (verified.binding(), verified.seal_hybrid()),
            (&classical, None)
        );
        // A node that is no development node does not take the document of one.
        let nitro = Verifier {
            env: Env::Dev,
            local: false,
            ..verifier
        };
        assert_eq!(
            verify_node(&material, &nitro).unwrap_err().condition(),
            "attestation"
        );
        // A development node does not take a node of another env.
        let prod = json!({
            "document": b64u(&local_document(&binding(Env::Prod, Role::Call).to_bytes())),
            "seal_hybrid": b64u(&keys().seal_hybrid_public()),
        });
        assert_eq!(
            verify_node(&prod, &verifier).unwrap_err().condition(),
            "placement"
        );
        assert_eq!(
            verify_node(&json!({"document": "e30"}), &verifier)
                .unwrap_err()
                .condition(),
            "attestation"
        );
    }

    const DEFINITIONS: &[u8] = include_bytes!("../../definitions/definitions.json");

    #[test]
    fn a_definition_release_is_taken_with_its_proof_and_its_operator_signature() {
        let releases = Releases::new();
        let trust = releases.trust();
        let log = log();
        let verifier = Verifier {
            trust: &trust,
            env: Env::Dev,
            log: &log,
            format: 4,
            local: false,
        };
        let statement = definitions_statement("definitions-v1", DEFINITIONS);
        let read = read_statement(&statement, ReleaseKind::Definitions).unwrap();
        let proof = releases.proof(&statement);
        let signature = releases.operator_signature(&read, Env::Dev);
        let verified =
            verify_definitions(DEFINITIONS, Some(&proof), Some(&signature), &verifier).unwrap();
        assert_eq!(verified.release, "definitions-v1");
        assert_eq!(verified.sha256, read.sha256().unwrap());
        assert!(verified.definitions.get("google_workspace").is_some());

        let refused = |definitions: &[u8], proof: Option<&Value>, signature: Option<&Value>| {
            verify_definitions(definitions, proof, signature, &verifier)
                .unwrap_err()
                .error()
        };
        // Other bytes than the release statement states.
        let mut other = DEFINITIONS.to_vec();
        other.push(b'\n');
        assert_eq!(
            refused(&other, Some(&proof), Some(&signature)),
            ProtocolError::PeerUnverified
        );
        assert_eq!(
            refused(DEFINITIONS, None, Some(&signature)),
            ProtocolError::PeerUnverified
        );
        assert_eq!(
            refused(DEFINITIONS, Some(&proof), None),
            ProtocolError::PeerUnverified
        );
        let for_prod = releases.operator_signature(&read, Env::Prod);
        assert_eq!(
            refused(DEFINITIONS, Some(&proof), Some(&for_prod)),
            ProtocolError::PeerUnverified
        );
        assert_eq!(
            refused(&vec![b' '; 262_145], Some(&proof), Some(&signature)),
            ProtocolError::TooLarge
        );
        // Definitions that verify and break a rule: a key no reader of this source knows.
        let unknown = br#"{"p":{"later":true}}"#;
        let statement = definitions_statement("definitions-v2", unknown);
        let read = read_statement(&statement, ReleaseKind::Definitions).unwrap();
        assert_eq!(
            refused(
                unknown,
                Some(&releases.proof(&statement)),
                Some(&releases.operator_signature(&read, Env::Dev))
            ),
            ProtocolError::NotAllowed
        );

        // A development node takes definitions that keep the rules, without the other two.
        let local = Verifier {
            env: Env::Local,
            local: true,
            ..verifier
        };
        let verified = verify_definitions(DEFINITIONS, None, None, &local).unwrap();
        assert_eq!(verified.release, "");
        assert_eq!(
            verify_definitions(unknown, None, None, &local)
                .unwrap_err()
                .error(),
            ProtocolError::NotAllowed
        );
    }
}
