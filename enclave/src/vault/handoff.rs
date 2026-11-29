//! `POST /v4/vault/handoff`: a request value, sealed for one request to a host it is bound to,
//! to a node of the send role.
//!
//! A value that is put into an HTTP request is sent by a node that holds no user key. The node
//! of the call role opens the record of the value, stores the record of the use, checks that
//! the host of the request and the place the value goes to are among those the value is bound
//! to, and seals the value together with that one request to the sealing key of a node of the
//! send role it verified. It connects to no host of a request itself.
//!
//! The check of the host and of the slot depends on the plaintext, so it is made after the
//! record of the call is stored: a call that tries to send a value to a host it is not bound
//! to gets no envelope, and the record with that host stays for the user to see.
//!
//! The envelope carries no signature of the node. A node of the send role holds no secret of
//! its own, and what an envelope makes it do is send the value inside it to the host inside
//! it: the operator domain can make such an envelope of a value it knows, which is the same
//! as sending that request from a server of its own. An envelope that holds a value a user
//! entered is made by the node that opened that value, for a verified node only.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::binding::Role;
use credential_enclave_protocol::record::{Kind, VAULT_PROVIDER};
use credential_enclave_protocol::secret::Secret;
use credential_enclave_protocol::vault::{seal_send, BoundRequest, NamedSecret, Reach};
use credential_enclave_protocol::ProtocolError;
use serde_json::{json, Value};

use super::one_time;
use super::release::one_time_of;
use crate::api::responses::HandedOff;
use crate::api::{
    event, json_ok, missing, record_of, respond_use, verified_peer, ApiError, JsonBody, Use,
};
use crate::state::Node;

pub async fn handoff(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = handed_off(&node, request).await;
    respond_use(&node, outcome)
}

/// The event `secret_request` of a use: the request the value is for, as its caller wrote it.
/// The path and the query hold the placeholder at the place of the value, and the SHA-256 is
/// the one of the body with the placeholder: no part of the value is in the event.
fn noted(
    node: &Node,
    record_id: Option<&str>,
    one_time_id: Option<&str>,
    name: &str,
    request: &BoundRequest,
    context: &str,
) -> Value {
    let mut keys = serde_json::Map::new();
    if let Some(id) = one_time_id {
        keys.insert("one_time_id".to_string(), Value::from(id));
    }
    let rest = json!({
        "name": name,
        "method": request.method(),
        "host": request.host(),
        "path": request.path(),
        "query": request.query(),
        "slot": request.slot_text(),
        "body_bytes": request.body_bytes(),
        "body_sha256": request.body_sha256(),
    });
    if let Value::Object(rest) = rest {
        keys.extend(rest);
    }
    event(
        "secret_request",
        node.now_ms(),
        record_id,
        context,
        Value::Object(keys),
    )
}

/// The value may be put into the slot of the request to the host of the request: the host is
/// one of its hosts as a whole, and the slot one of its slots.
fn bound(reach: &Reach, request: &BoundRequest) -> Result<(), ApiError> {
    match reach.admits_request(request.host(), request.slot()) {
        true => Ok(()),
        false => Err(ApiError::with_message(
            ProtocolError::NotAllowed,
            "the value is not bound to this host and slot",
        )),
    }
}

async fn handed_off(node: &Node, request: Request) -> Result<Response, ApiError> {
    let mut body = JsonBody::read(node, request).await?;
    let user_id = body.user_id()?.to_string();
    let context = body.context()?.to_string();
    // 1
    let call = Use::begin(node, &user_id, VAULT_PROVIDER)?;
    body.attribute(&user_id)?;
    // 2. The request the value is for, and the node that is to send it: verified by the
    // conditions a device verifies a node by, in the send role.
    let named = one_time_of(&body)?;
    if named.is_some() == body.get("record").is_some() {
        return Err(missing("record"));
    }
    let request = BoundRequest::from_value(body.object("request")?)?;
    let to = verified_peer(node, call.boot, body.object("to")?, &[Role::Send])?;

    let (view, value, one_time_id, log_item): (_, Secret<String>, Option<String>, String) =
        match named {
            None => {
                // 3 to 5
                let record = record_of(&body, "record")?;
                drop(body);
                let (view, plaintext) = call.open(&record, &[Kind::VaultSecret])?;
                // 6 to 9
                let name = NamedSecret::name_of(&plaintext);
                let used = noted(node, Some(&record.id), None, &name, &request, &context);
                let log_item = call.record(&view, vec![used]).await?;
                // 10
                let secret = NamedSecret::read(&plaintext)?;
                bound(&secret.reach, &request)?;
                (view, secret.value, None, log_item)
            }
            Some((key_id, id)) => {
                drop(body);
                // 4
                let view = call.delegation(&key_id)?;
                let name =
                    one_time::name_of(node, &view, &id).ok_or(ProtocolError::OneTimeAbsent)?;
                // 6 to 9
                let used = noted(node, None, Some(&id), &name, &request, &context);
                let log_item = call.record(&view, vec![used]).await?;
                let held =
                    one_time::value_of(node, &view, &id).ok_or(ProtocolError::OneTimeAbsent)?;
                // 10
                bound(&held.reach, &request)?;
                (view, held.value, Some(id), log_item)
            }
        };
    // 11. The envelope: the value and its one request, for the verified node only, usable for
    // 30 seconds. A value that cannot be put into the slot is `record_invalid`.
    let envelope = seal_send(
        &to,
        node.now_ms(),
        &node.random::<16>()?,
        &user_id,
        &value,
        &request,
        &node.random::<32>()?,
    )?;
    if let Some(id) = &one_time_id {
        one_time::note_use(node, &view, id);
    }
    Ok(json_ok(&HandedOff { envelope, log_item }))
}
