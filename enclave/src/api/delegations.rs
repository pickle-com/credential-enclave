//! `POST /v4/delegations/query`: for the keys of one account, whether this node holds a
//! delegation of each whose deadline has not passed.
//!
//! That a delegation is absent is said by a node and by nothing the operator domain keeps:
//! what it keeps can differ from what is in the memory of a node. This call reads that memory
//! and nothing else. It sends no request to the log store, creates no record and takes no
//! slot, so `present` does not say that the setting of the key is `on`: a call that uses the
//! delegation reads the setting first.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::keys::is_key_id;
use serde_json::Value;

use super::responses::{DelegationPresence, DelegationsQueried};
use super::{json_ok, missing, respond, ApiError, JsonBody};
use crate::state::Node;

/// Most `key_ids` of one query.
const KEY_IDS: usize = 16;

pub async fn query(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(queried(&node, request).await)
}

async fn queried(node: &Node, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(node, request).await?;
    let user_id = body.user_id()?;
    let key_ids: Vec<&str> = body
        .get("key_ids")
        .and_then(Value::as_array)
        .filter(|key_ids| (1..=KEY_IDS).contains(&key_ids.len()))
        .and_then(|key_ids| key_ids.iter().map(Value::as_str).collect())
        .ok_or_else(|| missing("key_ids"))?;
    if !key_ids.iter().all(|key_id| is_key_id(key_id)) {
        return Err(missing("key_ids"));
    }
    let now_ms = node.now_ms();
    let delegations = key_ids
        .into_iter()
        .map(|key_id| {
            let deadline_ms = node.delegations.present(key_id, user_id, now_ms);
            DelegationPresence {
                key_id: key_id.to_string(),
                present: deadline_ms.is_some(),
                deadline_ms: deadline_ms.unwrap_or(0),
            }
        })
        .collect();
    Ok(json_ok(&DelegationsQueried {
        delegations,
        time_ms: now_ms,
    }))
}
