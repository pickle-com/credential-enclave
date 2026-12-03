//! `POST /v4/vault/discard`: the node erases one-time values it holds.
//!
//! The backend asks every node that holds a one-time value to discard it when the character
//! agent finished what it did with the value, an hour after its first use, and when the user
//! deleted its item. A node of the call role and a node of the reserve role take the call.
//!
//! The values are erased at once: the call reads no setting, takes no slot and no record
//! volume, and a node that began to end takes it too, because a later erasure only lengthens
//! the time a value stays on the node. The node then writes one record with one
//! `one_time_discard` event for each value it erased. A record that is not confirmed fails the
//! call, and the values stay erased.
//!
//! A discard destroys a value and asks for no signature of the device: what the operator
//! domain gains by sending it at will is that the user enters the value once more. A call
//! that names values the node does not hold erases nothing and writes nothing, so a caller
//! that received no answer sends the call again.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::encoding::b64u_decode_array;
use credential_enclave_protocol::keys::is_key_id;
use credential_enclave_protocol::limits::ONE_TIME_PER_ACCOUNT;
use credential_enclave_protocol::ProtocolError;
use serde_json::Value;

use super::one_time;
use crate::api::responses::Discarded;
use crate::api::{json_ok, missing, respond, ApiError, JsonBody};
use crate::state::Node;
use crate::store;

pub async fn discard(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(discarded(&node, request).await)
}

async fn discarded(node: &Node, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(node, request).await?;
    let boot = node.boot().ok_or(ProtocolError::NotBooted)?;
    let user_id = body.user_id()?.to_string();
    let context = body.context()?.to_string();
    // 1
    let key_id = body.text("key_id")?.to_string();
    if !is_key_id(&key_id) {
        return Err(missing("key_id"));
    }
    let invalid = || ApiError::invalid("ids is missing or invalid");
    let listed = body
        .get("ids")
        .and_then(Value::as_array)
        .filter(|ids| (1..=ONE_TIME_PER_ACCOUNT).contains(&ids.len()))
        .ok_or_else(invalid)?;
    let mut ids = Vec::with_capacity(listed.len());
    for id in listed {
        let id = id
            .as_str()
            .filter(|id| b64u_decode_array::<16>(id).is_ok())
            .ok_or_else(invalid)?;
        ids.push(id.to_string());
    }
    drop(body);
    // 2. The values are gone before anything is written.
    let nothing = Discarded {
        discarded: 0,
        log_item: String::new(),
    };
    let Some(view) = node.delegations.view(&key_id, node.now_ms()) else {
        return Ok(json_ok(&nothing));
    };
    let events = one_time::discard(node, &key_id, &user_id, &ids, &context);
    if events.is_empty() {
        return Ok(json_ok(&nothing));
    }
    // 3
    let written = store::write_events(
        node,
        boot,
        &key_id,
        &view.name_key,
        view.body_seal(),
        &events,
    )
    .await;
    match written {
        Some(log_item) => Ok(json_ok(&Discarded {
            discarded: events.len(),
            log_item,
        })),
        None => Err(ProtocolError::LogStoreUnavailable.into()),
    }
}
