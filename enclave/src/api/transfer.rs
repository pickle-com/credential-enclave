//! `POST /v4/transfer/give`, `POST /v4/transfer/take` and `POST /v4/fill/complete`: a node
//! hands delegations to another node it verified.
//!
//! A process of the operator domain asks the giving node for an envelope (`give`) and carries
//! it to the receiving node (`take`). The envelope is sealed to a sealing key of the receiving
//! node and signed by the giving node, and each of the two verifies the other by the
//! conditions a device verifies a node by. So a user key moves between nodes that passed
//! verification and nowhere else, whatever the caller names as the receiver.
//!
//! The seal is the hybrid seal, to the hybrid sealing key of the receiving node, when the
//! binding of that node states one, and the classical seal to the sealing key of its binding
//! otherwise. A node takes both. The log sealers of the delegations leave in a hybrid envelope
//! and in no other, and the delegation a transfer creates on the receiving node gets the log
//! sealer it came with.
//!
//! A transfer does not move a deadline: the giving node writes the deadline and the period of
//! a delegation as they are, and the receiving node keeps what it received. A transfer creates
//! no record: no credential is used when a user key moves between verified nodes. The
//! receiving node reads no setting when it takes a delegation: a call that uses the
//! delegation reads the setting first, so a delegation the user turned off is not used on the
//! node a transfer put it on.
//!
//! A node that is asked for the delegation of one key (`select` with `key_id`) reads the
//! setting of that key before it hands the delegation over. That transfer is made for a call
//! whose node holds no delegation of the key. A node that missed the off command of the key
//! would hand its delegation over at every such call, and the receiving node would store the
//! record of a use, read the setting, and erase the delegation again: a line in the access
//! log of a user for a use that did not take place, at every call. So the node that is asked
//! erases a delegation whose setting is not `on` and hands nothing over, and a delegation
//! whose period the setting shortened leaves with the deadline that period gives. A transfer
//! of the delegations of a pool reads no setting.
//!
//! The giving node keeps what it handed out. A node that ends does not move its delegations:
//! they are on the other two nodes of the assignment of their accounts.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::assignment::POOLS;
use credential_enclave_protocol::keys::{is_key_id, key_id, name_key};
use credential_enclave_protocol::limits::TRANSFER_DELEGATIONS;
use credential_enclave_protocol::seal::HYBRID_ESEED_BYTES;
use credential_enclave_protocol::secret::Secret;
use credential_enclave_protocol::transfer::{open_transfer, seal_transfer, TransferDelegation};
use credential_enclave_protocol::ProtocolError;
use serde_json::Value;

use super::responses::{Filled, Given, Taken};
use super::{json_ok, missing, respond, verified_peer, ApiError, JsonBody};
use crate::state::{count, Boot, HeldLogSealer, Incoming, Node, Outgoing};
use crate::store;
use crate::vault::one_time;

/// The bytes of delegations one envelope carries at the most, as [`Outgoing::weight`] counts
/// them. The envelope of that many bytes, sealed and written as text, stays below the longest
/// JSON body the receiving node reads beside the verification material of the giving node.
/// A delegation that leaves with its log sealer weighs about 1,900 bytes, so an envelope of
/// such delegations carries some 200 of them, and the caller goes on from `next`.
const ENVELOPE_WEIGHT: usize = 400_000;

pub async fn give(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(given(&node, request).await)
}

pub async fn take(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(taken(&node, request).await)
}

pub async fn fill_complete(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(filled(&node, request).await)
}

fn number(select: &Value, key: &str) -> Result<u64, ApiError> {
    select
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| missing("select"))
}

/// The delegation of `key_id` as it leaves for a call whose node holds none, after the node
/// read the setting of the key: nothing when this node holds no delegation of the key, and
/// nothing when the setting is not `on`, in which case the node erases its delegation. A
/// setting the node could not read is `log_store_unavailable`, and the delegation stays. It
/// leaves with its log sealer in a transfer that carries log sealers (`sealers`).
async fn asked_for(
    node: &Node,
    boot: &Boot,
    key_id: &str,
    sealers: bool,
) -> Result<Vec<Outgoing>, ApiError> {
    let Some(view) = node.delegations.view(key_id, node.now_ms()) else {
        return Ok(Vec::new());
    };
    let setting = store::read_setting(node, boot, key_id, &view.name_key, store::Buckets::BOTH)
        .await
        .ok_or(ProtocolError::LogStoreUnavailable)?;
    let now_ms = node.now_ms();
    let judged = node
        .delegations
        .judge(key_id, view.instance, setting.on_days(), now_ms);
    match judged {
        Ok(()) => Ok(node
            .delegations
            .outgoing(key_id, now_ms, sealers)
            .into_iter()
            .collect()),
        Err(erased) => {
            if erased {
                node.forget(key_id);
            }
            Ok(Vec::new())
        }
    }
}

async fn given(node: &Node, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(node, request).await?;
    let boot = node.boot().ok_or(ProtocolError::NotBooted)?;
    // 1. The receiving node passes verification, in a role that holds delegations.
    let to = verified_peer(node, boot, body.object("to")?)?;
    if to.binding().node() == node.keys.node() {
        return Err(ApiError::invalid("the receiving node is this node"));
    }
    // The log sealers of the delegations leave in a hybrid envelope only: the envelope for a
    // receiving node whose binding states a hybrid sealing key.
    let sealers = to.seal_hybrid().is_some();
    // 2. The delegations. `pool`, `ordinal` and `count` are values of the caller: the name of
    // the pool of the receiving node, its ordinal there and the number of nodes the pool
    // assigns to. Values that are wrong hand other delegations to a verified node.
    let select = body.object("select")?;
    let now_ms = node.now_ms();
    let (chosen, next) = match select.get("key_id") {
        Some(one) => {
            let one = one
                .as_str()
                .filter(|one| is_key_id(one))
                .ok_or_else(|| missing("select"))?;
            (asked_for(node, boot, one, sealers).await?, None)
        }
        None => {
            let pool = select
                .get("pool")
                .and_then(Value::as_str)
                .filter(|pool| POOLS.contains(pool))
                .ok_or_else(|| missing("select"))?;
            let (ordinal, count) = (number(select, "ordinal")?, number(select, "count")?);
            let after = select
                .get("after")
                .and_then(Value::as_str)
                .filter(|after| after.is_empty() || is_key_id(after))
                .ok_or_else(|| missing("select"))?;
            if ordinal >= count {
                return Err(missing("select"));
            }
            node.delegations.select(
                pool,
                ordinal,
                count,
                after,
                now_ms,
                TRANSFER_DELEGATIONS,
                ENVELOPE_WEIGHT,
                sealers,
            )
        }
    };
    // 3. The envelope, `null` when no delegation was chosen. `next` is `null` once the node
    // looked at all its delegations: it handed over everything it had to hand over.
    let delegations: Vec<TransferDelegation> = chosen
        .into_iter()
        .map(|outgoing| TransferDelegation {
            user_id: outgoing.user_id,
            sign_pk: outgoing.sign_pk,
            log_pk: outgoing.log_pk,
            user_key: outgoing.user_key,
            deadline_ms: outgoing.deadline_ms,
            period_days: u8::try_from(outgoing.period_days).unwrap_or(u8::MAX),
            one_time: outgoing.one_time,
            log_sealer: outgoing.log_sealer,
        })
        .collect();
    let envelope = match delegations.is_empty() {
        true => None,
        false => {
            let random = Secret::<[u8; HYBRID_ESEED_BYTES]>::try_from_fn(|bytes| {
                node.platform.fill_random(bytes)
            })?;
            Some(seal_transfer(
                &node.keys,
                &to,
                node.now_ms(),
                &delegations,
                random.expose_secret(),
            )?)
        }
    };
    count(&node.counts.transfers_given);
    Ok(json_ok(&Given {
        envelope,
        delegations: delegations.len(),
        next,
    }))
}

async fn taken(node: &Node, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(node, request).await?;
    let boot = node.boot().ok_or(ProtocolError::NotBooted)?;
    // 1. The giving node passes verification, in a role that holds delegations.
    let from = verified_peer(node, boot, body.object("from")?)?;
    // 2. The envelope names this node and the verified node, opens with a sealing key of this
    // node, and carries the signature of the verified node.
    let delegations = open_transfer(&node.keys, from.binding(), body.object("envelope")?)?;
    drop(body);
    // 3. A delegation whose deadline passed is not taken. A delegation the node does not hold
    // is created with the values it came with, its log sealer among them. Of one it holds,
    // the delegation of the later command of the device stays: both come from a command of
    // the device, so neither has a deadline later than a command gave.
    let now_ms = node.now_ms();
    let (mut taken, mut kept) = (0usize, 0usize);
    for delegation in delegations {
        let key_id = key_id(&delegation.sign_pk);
        let incoming = Incoming {
            user_id: delegation.user_id,
            sign_pk: delegation.sign_pk,
            log_pk: delegation.log_pk,
            log_sealer: delegation.log_sealer.map(HeldLogSealer::new),
            name_key: name_key(&delegation.user_key),
            user_key: delegation.user_key,
            deadline_ms: delegation.deadline_ms,
            period_days: u64::from(delegation.period_days),
        };
        match node.delegations.take(&key_id, incoming, now_ms) {
            crate::state::Taken::Created | crate::state::Taken::Changed => taken += 1,
            crate::state::Taken::Kept => kept += 1,
            crate::state::Taken::Refused => continue,
        }
        one_time::take(
            node,
            &key_id,
            &delegation.sign_pk,
            delegation.one_time,
            now_ms,
        );
    }
    count(&node.counts.transfers_taken);
    Ok(json_ok(&Taken { taken, kept }))
}

/// `POST /v4/fill/complete`: the node took over the delegations of its accounts.
///
/// The caller sends this once every ready node of the other two pools answered a `give` whose
/// `next` is `null`, and this node answered every `take` of their envelopes with the status
/// 200. Who sends the call and when is the operator domain's to decide: a call at the wrong
/// time does not widen where a user key can be. The node says `filled` from then on, for as
/// long as it runs.
///
/// The body names the node the caller filled: `{"node": "<node>"}`, the identifier the
/// envelopes of those `take` calls were sealed to. A node has a new identifier every time it
/// starts, so a node that started in the place of the one that took the delegations answers
/// `wrong_node` and stays unfilled: its memory holds none of them.
async fn filled(node: &Node, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(node, request).await?;
    if body.text("node")? != node.keys.node() {
        return Err(ProtocolError::WrongNode.into());
    }
    node.fill();
    Ok(json_ok(&Filled { filled: true }))
}
