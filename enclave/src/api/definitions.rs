//! `POST /v4/definitions`: a definition release for the node.
//!
//! A node sends an OAuth token to the addresses a provider definition names and to no other.
//! The definitions are no part of the node program: the operator domain carries a definition
//! release to the node, with the record of the public log and the operator signature of that
//! release, and the node uses the definitions only after it verified them by the conditions
//! the node program itself is verified by. So a provider is added without a node release, and
//! no definition file reaches a node that is not public.
//!
//! A definition file can name hidden definitions: entries whose text is not in the file. The
//! name of such an entry is the SHA-256 of its opening, and the operator domain carries the
//! openings with the release. The node uses an opening only when its SHA-256 is a name of the
//! file, so the record of the public log binds the whole text of a hidden definition, and an
//! opening can state one host, the paths of that host and how a client states itself and
//! nothing else (`Opening` of the protocol crate).
//!
//! A node keeps the releases that passed, by the SHA-256 of their bytes, and a call that reads
//! a provider definition names its release by that hash. Which of the verified releases a
//! call is processed with is the caller's choice, and the node writes the release into the
//! event of the call. A node keeps nothing on disk: a node that just started holds no release
//! and no opening and is given them by its caller.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::definitions::Definition;
use credential_enclave_protocol::encoding::{b64u_decode, hex, is_hex};
use credential_enclave_protocol::limits::DEFINITIONS_BYTES;
use credential_enclave_protocol::verification::{verify_definitions, Verifier};
use credential_enclave_protocol::{ProtocolError, FORMAT};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::responses::Defined;
use super::{event, json_ok, missing, respond, ApiError, JsonBody};
use crate::state::{DefinitionRelease, Node};

pub async fn definitions(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(defined(&node, request).await)
}

/// The openings of a request: the member `openings`, a list of base64url texts, each the
/// bytes of one opening. A request without the member gives none. The openings of one
/// request are at most 262,144 bytes together.
fn openings_of(body: &JsonBody) -> Result<Vec<Vec<u8>>, ApiError> {
    let Some(given) = body.get("openings") else {
        return Ok(Vec::new());
    };
    let invalid = || ApiError::invalid("openings is invalid");
    let mut openings = Vec::new();
    let mut total = 0usize;
    for opening in given.as_array().ok_or_else(invalid)? {
        let bytes = b64u_decode(opening.as_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
        total = total.saturating_add(bytes.len());
        if total > DEFINITIONS_BYTES {
            return Err(ProtocolError::TooLarge.into());
        }
        openings.push(bytes);
    }
    Ok(openings)
}

async fn defined(node: &Node, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(node, request).await?;
    let boot = node.boot().ok_or(ProtocolError::NotBooted)?;
    let bytes = b64u_decode(body.text("definitions")?).map_err(|_| missing("definitions"))?;
    if bytes.len() > DEFINITIONS_BYTES {
        return Err(ProtocolError::TooLarge.into());
    }
    let openings = openings_of(&body)?;
    // The bytes of a release the node holds were verified before: the same bytes are the
    // same release.
    let sha256 = hex(&Sha256::digest(&bytes));
    let verified = match node.definitions.get(&sha256) {
        Some(release) => release,
        None => {
            let verifier = Verifier {
                trust: &node.trust,
                env: boot.values.env,
                log: &boot.values.log,
                format: FORMAT,
                local: node.platform.name() == "local",
            };
            let verified = verify_definitions(
                &bytes,
                body.get("proof"),
                body.get("operator_signature"),
                &verifier,
            )
            .map_err(|refusal| ApiError::from(refusal.error()))?;
            Arc::new(DefinitionRelease {
                sha256,
                release: verified.release,
                definitions: verified.definitions,
            })
        }
    };
    // An opening is taken only for a hidden definition of this file, by the SHA-256 of its
    // bytes, and only when the definition it states keeps every rule. One opening that is
    // not taken refuses the request, as one rule a file breaks refuses the file.
    let release = node.definitions.keep(verified, &openings).map_err(|_| {
        ApiError::with_message(
            ProtocolError::NotAllowed,
            "an opening is none of a hidden definition of the release, or breaks a rule",
        )
    })?;
    Ok(json_ok(&Defined {
        definitions_sha256: &release.sha256,
        release: &release.release,
        providers: release.definitions.names(),
    }))
}

/// The definition release a call names with `definitions_sha256`. A node that does not hold
/// it answers `definitions_unknown`: the caller gives the release with
/// `POST /v4/definitions` and sends the same call again.
pub fn release_of(node: &Node, body: &JsonBody) -> Result<Arc<DefinitionRelease>, ApiError> {
    let sha256 = body.text("definitions_sha256")?;
    if !is_hex(sha256, 64) {
        return Err(missing("definitions_sha256"));
    }
    node.definitions
        .get(sha256)
        .ok_or_else(|| ProtocolError::DefinitionsUnknown.into())
}

/// The definition of `provider` in a release. A release without it is `provider_unknown`. A
/// hidden definition of the release the node holds no opening for is `definitions_unknown`,
/// as a release the node does not hold is: the caller gives the release with its openings
/// and sends the same call again.
pub fn definition_of<'a>(
    release: &'a DefinitionRelease,
    provider: &str,
) -> Result<&'a Definition, ApiError> {
    match release.definitions.get(provider) {
        Some(definition) => Ok(definition),
        None if release.definitions.is_hidden(provider) => {
            Err(ProtocolError::DefinitionsUnknown.into())
        }
        None => Err(ProtocolError::ProviderUnknown.into()),
    }
}

/// An event of a call that is processed with a provider definition: [`event`] with the keys
/// of its kind. For a hidden definition the `provider` of the event is the host of that
/// definition, and the event has the key `label` with the label of its opening.
///
/// The name of a hidden definition says nothing to a reader, and its text is in no public
/// file. So the event states the one host the token of that definition is issued by and sent
/// to, also when the call sends no request. The host stands in `provider`, the key every
/// reader of an event shows as the name of the row: a secure program that does not know
/// hidden definitions shows the host too, so the operator cannot keep the host from a device
/// by not serving it a later secure program. The label is the name the operator gave that
/// server, and a reader that knows the key shows it beside the host.
pub fn provider_event(
    kind: &str,
    time_ms: u64,
    record_id: Option<&str>,
    context: &str,
    definition: &Definition,
    rest: Value,
) -> Value {
    let mut stated = event(kind, time_ms, record_id, context, rest);
    if let (Some(hidden), Value::Object(keys)) = (definition.hidden(), &mut stated) {
        keys.insert("provider".to_string(), Value::from(hidden.host.as_str()));
        keys.insert("label".to_string(), Value::from(hidden.label.as_str()));
    }
    stated
}
