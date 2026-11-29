//! `POST /v4/log-store/credentials`: the temporary credentials that sign the requests of the
//! node to its log store. The host program sends them.
//!
//! The credentials do not decide which bucket the node writes to: that follows from the log
//! store of its binding and from the `key_id`. No response carries the secret access key or
//! the session token.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;

use super::responses::CredentialsStored;
use super::{json_ok, respond, ApiError, JsonBody};
use crate::state::Node;
use crate::store::Credentials;

pub async fn credentials(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(stored(&node, request).await)
}

async fn stored(node: &Node, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(node, request).await?;
    // Values of another form change nothing: the credentials the node held stay.
    let credentials = Credentials::new(
        body.text("access_key_id")?,
        body.text("secret_access_key")?,
        body.text("session_token")?,
        body.number("expires_ms")?,
    )
    .ok_or_else(|| ApiError::invalid("the credentials have not the form of their kind"))?;
    node.store.set_credentials(credentials);
    Ok(json_ok(&CredentialsStored {
        credentials_expires_ms: node.store.credentials_expires_ms(node.now_ms()),
    }))
}
