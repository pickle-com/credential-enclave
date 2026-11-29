//! `GET /v4/attestation`: the attestation document of the node.
//!
//! The node makes the document once, when it receives its boot values, and gives out that one
//! document while it runs. What the document proves does not change with time: the private
//! keys of the two public keys of its binding were created inside the enclave of that
//! measurement. `node` and `release` travel beside the document for convenience: a verifier
//! believes only what it reads in the binding inside the document.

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
    }))
}
