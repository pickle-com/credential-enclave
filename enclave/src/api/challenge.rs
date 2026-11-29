//! `POST /v4/challenge`: a random number of the node for one command.
//!
//! A node takes a command that carries a challenge it issued and remembers, once. So the
//! operator domain cannot keep a sealed command and deliver it later to move the deadline of a
//! delegation. The node remembers a challenge for 300 seconds.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::encoding::b64u;
use credential_enclave_protocol::ProtocolError;

use super::responses::Challenge;
use super::{json_ok, respond, ApiError, JsonBody};
use crate::state::Node;

pub async fn challenge(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(issued(&node, request).await)
}

async fn issued(node: &Node, request: Request) -> Result<Response, ApiError> {
    JsonBody::read(node, request).await?;
    let challenge: [u8; 16] = node.random()?;
    if !node.challenges.issue(challenge, node.now_ms()) {
        return Err(ProtocolError::CapacityUnavailable.into());
    }
    Ok(json_ok(&Challenge {
        challenge: b64u(&challenge),
    }))
}
