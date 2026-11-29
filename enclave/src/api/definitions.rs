//! `POST /v4/definitions`: a definition release for the node.
//!
//! A node sends an OAuth token to the addresses a provider definition names and to no other.
//! The definitions are no part of the node program: the operator domain carries a definition
//! release to the node, with the record of the public log and the operator signature of that
//! release, and the node uses the definitions only after it verified them by the conditions
//! the node program itself is verified by. So a provider is added without a node release, and
//! no definition reaches a node that is not public.
//!
//! A node keeps the releases that passed, by the SHA-256 of their bytes, and a call that reads
//! a provider definition names its release by that hash. Which of the verified releases a
//! call is processed with is the caller's choice, and the node writes the release into the
//! event of the call. A node keeps nothing on disk: a node that just started holds no release
//! and is given one by its caller.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::definitions::Definition;
use credential_enclave_protocol::encoding::{b64u_decode, hex, is_hex};
use credential_enclave_protocol::limits::DEFINITIONS_BYTES;
use credential_enclave_protocol::verification::{verify_definitions, Verifier};
use credential_enclave_protocol::{ProtocolError, FORMAT};
use sha2::{Digest, Sha256};

use super::responses::Defined;
use super::{json_ok, missing, respond, ApiError, JsonBody};
use crate::state::{DefinitionRelease, Node};

pub async fn definitions(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(defined(&node, request).await)
}

async fn defined(node: &Node, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(node, request).await?;
    let boot = node.boot().ok_or(ProtocolError::NotBooted)?;
    let bytes = b64u_decode(body.text("definitions")?).map_err(|_| missing("definitions"))?;
    if bytes.len() > DEFINITIONS_BYTES {
        return Err(ProtocolError::TooLarge.into());
    }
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
                definitions: verified.definitions,
            });
            node.definitions.put(release.clone());
            release
        }
    };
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

/// The definition of `provider` in a release. A release without it is `provider_unknown`.
pub fn definition_of<'a>(
    release: &'a DefinitionRelease,
    provider: &str,
) -> Result<&'a Definition, ApiError> {
    release
        .definitions
        .get(provider)
        .ok_or_else(|| ProtocolError::ProviderUnknown.into())
}
