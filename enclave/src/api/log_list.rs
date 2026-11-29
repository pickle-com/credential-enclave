//! `POST /v4/log/list`: the names of the records of one key, read from the log store and
//! signed by the node.
//!
//! The request is one for a `key_id`, not for an account, and the secure program signs it with
//! the account signing key of that key: the node gives the list of a key to a request that
//! key signed. The bucket and the front of the names follow from the `key_id` alone, so the
//! account id the operator domain tells a device does not change what the device reads.
//!
//! The list carries the nonce of the device, so the operator domain cannot return a list that
//! was made before the device asked. The node reads every object version and every delete
//! marker, and says whether it read the range to its end.
//!
//! This call needs no delegation: a node without the delegation of the key answers it, and it
//! is answered after the user turned the delegation off. Such a node has no log name key: it
//! writes every name it read, and the device tells the records from the other objects.
//!
//! A node that holds the delegation of the key leaves out the names that are no record of the
//! key when the request asks for it. Whoever can write to the buckets can put objects among
//! the records of a key. They are no records, and a device takes none of them for one. But
//! every such object in a list takes the place of a record, and a device would have to read
//! as many pages as there are such objects before it came to the records behind them. The
//! node reads on past them instead, within the pages of one request, and the list states the
//! name it came to, so that a device reads on from there whether or not the list holds a name.
//!
//! The contents of the records are not given out here.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::log::{
    family_prefix, is_past_until, list_statement, open_list_request, read_event_name,
    read_setting_name, Family, Listed as ListedNames,
};
use credential_enclave_protocol::ProtocolError;

use super::responses::Listed;
use super::{json_ok, respond, ApiError, JsonBody};
use crate::state::{count, Node};
use crate::store::{self, Bounds};

/// Pages of names the node reads for one request.
const PAGES: usize = 8;
/// Bytes of names above which the node reads no further name for one request.
const NAME_BYTES: usize = 600_000;

pub async fn list(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(listed(&node, request).await)
}

async fn listed(node: &Node, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(node, request).await?;
    let boot = node.boot().ok_or(ProtocolError::NotBooted)?;
    // 1. The signature of the key, then the form of the request.
    let request = open_list_request(body.object("request")?)?;
    drop(body);
    // 2. The bucket and the front of the names are computed from the `key_id`.
    let key_id = request.key_id();
    // 3. The range ends at the end of the names or, with `until_ms`, in front of the first
    // record that was made before that time. The reading ends before the end of the range at
    // the bounds of names, bytes and pages.
    let until_ms = request.until_ms;
    // 4. The names that are no record of the key are left out when the request asks for it
    // and the node holds the delegation of the key that signed the request.
    let name_key = match request.sift {
        true => node
            .delegations
            .view(&key_id, node.now_ms())
            .filter(|view| view.sign_pk == request.sign_pk)
            .map(|view| view.name_key),
        false => None,
    };
    let front = family_prefix(&key_id, request.family);
    let family = request.family;
    let is_record = |back: &str| match &name_key {
        None => true,
        Some(name_key) => {
            let name = format!("{front}{back}");
            match family {
                Family::Settings => read_setting_name(&key_id, name_key, &name).is_some(),
                Family::Events => read_event_name(&key_id, name_key, &name).is_some(),
            }
        }
    };
    let bounds = Bounds {
        pages: PAGES,
        names: usize::try_from(request.max_names).unwrap_or(usize::MAX),
        bytes: NAME_BYTES,
        outside: &move |back| is_past_until(back, until_ms),
        keep: &is_record,
    };
    let read = store::read_names(node, boot, &key_id, request.family, &request.after, &bounds)
        .await
        .ok_or(ProtocolError::LogStoreUnavailable)?;
    count(&node.counts.list_reads);
    // 5. The list, with the node time at which the node finished reading.
    let statement = list_statement(
        &node.keys,
        &request,
        &ListedNames {
            names: &read.names,
            complete: read.complete,
            scanned: &read.scanned,
            sifted: name_key.is_some(),
        },
        node.now_ms(),
    );
    Ok(json_ok(&Listed { statement }))
}
