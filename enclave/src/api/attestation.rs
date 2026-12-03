//! `GET /v4/attestation`: the attestation document of the node, and its hybrid sealing public
//! key.
//!
//! The node makes the document once, when it receives its boot values, and gives out that one
//! document while it runs. What the document proves does not change with time: the private
//! keys of the public keys its binding states were created inside the enclave of that
//! measurement. `node` and `release` travel beside the document for convenience: a verifier
//! believes only what it reads in the binding inside the document.
//!
//! The hybrid sealing public key (`seal_hybrid`) is too long for the binding, which states its
//! SHA-256. A verifier takes the key from here into the verification material of the node and
//! believes it because its SHA-256 is the value the binding states.

use std::sync::Arc;

use axum::extract::State;
use axum::response::Response;
use credential_enclave_protocol::encoding::b64u;
use credential_enclave_protocol::{ProtocolError, VERSION};

use super::responses::Attestation;
use super::{json_ok, respond, ApiError};
use crate::state::Node;

pub async fn attestation(State(node): State<Arc<Node>>) -> Response {
    respond(attested(&node))
}

fn attested(node: &Node) -> Result<Response, ApiError> {
    let boot = node.boot().ok_or(ProtocolError::NotBooted)?;
    Ok(json_ok(&Attestation {
        v: VERSION,
        platform: node.platform.name(),
        node: node.keys.node(),
        release: node.release,
        document: b64u(&boot.document),
        seal_hybrid: &boot.seal_hybrid,
    }))
}
