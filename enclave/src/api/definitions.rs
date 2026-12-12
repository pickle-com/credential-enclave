//! `POST /v4/definitions`: a definition release for the node, and the openings of its hidden
//! definitions.
//!
//! A node sends an OAuth token to the addresses a provider definition names and to no other.
//! The definitions are no part of the node program: the operator domain carries a definition
//! release to the node, with the record of the public log and the operator signature of that
//! release, and the node uses the definitions only after it verified them by the conditions
//! the node program itself is verified by. So a provider is added without a node release, and
//! every definition a node uses is one a definition release in the public log states.
//!
//! A definition release states a definition in full, or as a hidden definition: the
//! commitment of an opening. The operator domain carries the openings as well, and the node
//! uses a hidden definition only after an opening gave the name and the commitment the release
//! states. The node does not take the definition from the opening: it makes it, and every
//! address of it lies on the one host of the opening
//! ([`credential_enclave_protocol::definitions::Opening`]).
//!
//! A node keeps the releases that passed, by the SHA-256 of their bytes, and a call that reads
//! a provider definition names its release by that hash. Which of the verified releases a
//! call is processed with is the caller's choice, and the node writes the release into the
//! event of the call. A node keeps nothing on disk: a node that just started holds no release
//! and no opening, and is given them by its caller.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::definitions::Definition;
use credential_enclave_protocol::encoding::{b64u_decode, hex, is_hex};
use credential_enclave_protocol::limits::{DEFINITIONS_BYTES, OPENINGS};
use credential_enclave_protocol::verification::{verify_definitions, Verifier};
use credential_enclave_protocol::{ProtocolError, FORMAT};
use sha2::{Digest, Sha256};

use super::responses::Defined;
use super::{json_ok, missing, respond, ApiError, JsonBody};
use crate::state::{DefinitionRelease, Node};

pub async fn definitions(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(defined(&node, request).await)
}

/// The openings a request carries: the bytes of each, from the base64url texts of the list
/// `openings`. A request without the key carries none. A value that is no list of at most
/// [`OPENINGS`] such texts is `invalid_request`.
fn openings_of(body: &JsonBody) -> Result<Vec<Vec<u8>>, ApiError> {
    let Some(stated) = body.get("openings") else {
        return Ok(Vec::new());
    };
    let texts = stated
        .as_array()
        .filter(|texts| texts.len() <= OPENINGS)
        .ok_or_else(|| missing("openings"))?;
    texts
        .iter()
        .map(|text| {
            text.as_str()
                .and_then(|text| b64u_decode(text).ok())
                .ok_or_else(|| missing("openings"))
        })
        .collect()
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
    let release = match node.definitions.get(&sha256) {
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
            let release = Arc::new(DefinitionRelease {
                sha256,
                release: verified.release,
                definitions: Arc::new(verified.definitions),
                opened: BTreeMap::new(),
            });
            node.definitions.put(release.clone());
            release
        }
    };
    // Every opening of the request gives the name and the commitment the release states, or
    // the node keeps none of them. A development node judges an opening as every node does:
    // what it does not read is the proof and the operator signature of the release.
    let mut opened = Vec::with_capacity(openings.len());
    for opening in &openings {
        let opening = release.definitions.open(opening).map_err(|_| {
            ApiError::with_message(
                ProtocolError::NotAllowed,
                "an opening is not the opening of a hidden definition of the release",
            )
        })?;
        opened.push(opening.into_definition());
    }
    let release = if opened.is_empty() {
        release
    } else {
        node.definitions.open(&release, opened)
    };
    Ok(json_ok(&Defined {
        definitions_sha256: &release.sha256,
        release: &release.release,
        providers: release.definitions.names(),
        opened: release.opened.keys().map(String::as_str).collect(),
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

/// The definition of `provider` in a release: the definition the release states in full, or
/// the definition the node made of the opening of a hidden definition of the release.
///
/// A release without a definition of that name is `provider_unknown`. A hidden definition the
/// node did not open is `definitions_unknown`, as a release the node does not hold is: the
/// caller gives the release and its openings with `POST /v4/definitions` and sends the same
/// call again.
pub fn definition_of<'a>(
    release: &'a DefinitionRelease,
    provider: &str,
) -> Result<&'a Definition, ApiError> {
    if let Some(definition) = release.definitions.get(provider) {
        return Ok(definition);
    }
    if release.definitions.commitment(provider).is_none() {
        return Err(ProtocolError::ProviderUnknown.into());
    }
    release.opened.get(provider).ok_or_else(|| {
        ApiError::with_message(
            ProtocolError::DefinitionsUnknown,
            "the node holds no opening of the hidden definition of the provider",
        )
    })
}
