//! `POST /v4/close`: the node begins to end. The host program sends it at a planned end.
//!
//! A planned end does not fail what a user is doing. A node that began to end takes no new
//! call that uses a credential, no new authorization, no renew or set command and no
//! transfer (`closing`). It finishes the calls it is processing, completes the authorizations
//! it began (a user may be on the consent page of a provider), takes off commands and the
//! calls that discard one-time values, and ends the signed-in IMAP connections it keeps. It
//! does not move its delegations: they are on the other two nodes of the assignment of their
//! accounts. A node does not take this back.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;

use super::responses::Closed;
use super::{json_ok, respond, ApiError, JsonBody};
use crate::state::Node;

pub async fn close(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(closed(&node, request).await)
}

async fn closed(node: &Node, request: Request) -> Result<Response, ApiError> {
    JsonBody::read(node, request).await?;
    node.close();
    node.mail_sessions.end_all();
    Ok(json_ok(&Closed {
        closing: true,
        // The calls the node is processing, and the authorizations it began that no call
        // completed yet: once both are 0 nothing of a user waits on this node. An
        // authorization is gone 600 seconds after it began.
        slots_in_use: node.limits.slots_in_use(),
        pending_authorizations: node.authorizations.count(node.now_ms()),
    }))
}
