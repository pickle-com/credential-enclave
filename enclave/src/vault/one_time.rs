//! The one-time values a node holds with a delegation.
//!
//! A one-time value is a value of a named secret that is stored nowhere. The secure program
//! seals it, inside a `deposit` command the account signing key signs, to the nodes of the
//! assignment of the account, and a node keeps it in memory with the delegation of the key
//! that signed the command. A node writes it into no record of the log store and into no
//! response in plaintext.
//!
//! A node erases a one-time value at the earliest of these moments and overwrites its memory
//! with zeros:
//!
//! | When | |
//! | --- | --- |
//! | 3,600,000 ms after its first use on this node | the first use is the first time this node handed the value out in `vault/release` |
//! | A `vault/discard` call names it | |
//! | 86,400,000 ms after its deposit | the deposit is the node time the node that received the command noted. A transfer does not change it |
//! | The delegation is gone from this node | its deadline passed, an off command, a setting read as not `on` |
//!
//! A value whose time passed is no value, also before the sweep of the node removes it. None
//! of these erasures waits for the log store. A node does not learn when another node first
//! used a value: the first use does not travel in a transfer, so a value can stay on a node
//! that was not asked to discard it until 24 hours after its deposit, and every use in that
//! time is recorded.

use std::sync::Arc;

use credential_enclave_protocol::command::OpenedCommand;
use credential_enclave_protocol::limits::{
    ONE_TIME_HELD_MS, ONE_TIME_PER_ACCOUNT, ONE_TIME_USE_MS,
};
use credential_enclave_protocol::vault::{HeldOneTime, OneTime};
use credential_enclave_protocol::ProtocolError;
use serde_json::{json, Value};

use crate::api::commands::Outcome;
use crate::api::event;
use crate::state::{Boot, Delegation, Node, View};
use crate::store;

/// No fewer bytes than one one-time value takes in the payload of a transfer: its value of at
/// most 1,024 bytes with every byte written as an escape of six bytes, its name, its places,
/// its id and its time.
pub const TRANSFER_WEIGHT: usize = 9_216;

/// One one-time value a node holds.
pub struct Held {
    one_time: OneTime,
    /// The node time of the deposit, as the node that received the command noted it.
    deposited_ms: u64,
    /// The node time at which this node first handed the value out.
    first_used_ms: Option<u64>,
}

impl Held {
    /// True while the node holds the value at `now_ms`.
    pub fn is_held(&self, now_ms: u64) -> bool {
        now_ms < self.deposited_ms.saturating_add(ONE_TIME_HELD_MS)
            && self
                .first_used_ms
                .is_none_or(|first| now_ms < first.saturating_add(ONE_TIME_USE_MS))
    }

    /// The value as a transfer carries it: with the time of its deposit, and without the time
    /// of its first use on this node.
    pub fn transferred(&self) -> HeldOneTime {
        HeldOneTime {
            one_time: self.one_time.clone(),
            deposited_ms: self.deposited_ms,
        }
    }
}

/// Which delegation of a `key_id` a value is left with.
enum Anchor<'a> {
    /// The delegation a command looked at.
    Instance(u64),
    /// The delegation of this account signing key.
    Key(&'a [u8; 32]),
}

impl Anchor<'_> {
    fn is(&self, delegation: &Delegation) -> bool {
        match self {
            Anchor::Instance(instance) => delegation.instance == *instance,
            Anchor::Key(sign_pk) => delegation.sign_pk == **sign_pk,
        }
    }
}

/// What became of a value a node was to keep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Left {
    /// The node keeps the value now.
    Kept,
    /// The delegation holds a value of the same `id`: the node keeps that one as it is.
    Present,
    /// The account left eight values with this node.
    Full,
    /// The node holds no such delegation.
    Absent,
}

/// Leaves `held` with the delegation of `key_id`, under the lock of the delegations.
fn leave(node: &Node, key_id: &str, anchor: Anchor<'_>, held: Held, now_ms: u64) -> Left {
    node.delegations
        .with(key_id, now_ms, |delegation, left| {
            if !anchor.is(delegation) {
                return Left::Absent;
            }
            delegation.one_time.retain(|other| other.is_held(now_ms));
            if delegation
                .one_time
                .iter()
                .any(|other| other.one_time.id == held.one_time.id)
            {
                return Left::Present;
            }
            if left >= ONE_TIME_PER_ACCOUNT {
                return Left::Full;
            }
            delegation.one_time.push(held);
            Left::Kept
        })
        .unwrap_or(Left::Absent)
}

/// The deposit command: the node takes the one-time value of the command, when it holds a
/// delegation of the key that signed the command whose setting is `on`. The command carries no
/// user key and neither creates a delegation nor moves a deadline.
pub async fn deposit(
    node: &Arc<Node>,
    boot: &Boot,
    opened: &OpenedCommand,
    key_id: &str,
    one_time: &Result<OneTime, ProtocolError>,
) -> Outcome {
    // 1. The delegation of the key of the command.
    let now_ms = node.now_ms();
    let Some(view) = node
        .delegations
        .view(key_id, now_ms)
        .filter(|view| view.sign_pk == opened.sign_pk)
    else {
        return Outcome::failed(ProtocolError::DelegationAbsent);
    };
    if view.user_id != opened.user_id {
        return Outcome::failed(ProtocolError::UserMismatch);
    }
    // 2. The form of the value. A value of the same `id` is there already when a device that
    // received no reply deposits the value once more: the node keeps it as it is.
    let one_time = match one_time {
        Ok(one_time) => one_time,
        Err(failure) => return Outcome::failed(*failure),
    };
    let known = node.delegations.with(key_id, now_ms, |delegation, left| {
        let held = delegation
            .one_time
            .iter()
            .any(|held| held.is_held(now_ms) && held.one_time.id == one_time.id);
        (held, left)
    });
    match known {
        None => return Outcome::failed(ProtocolError::DelegationAbsent),
        Some((true, _)) => return Outcome::done_unread(),
        Some((false, left)) if left >= ONE_TIME_PER_ACCOUNT => {
            return Outcome::failed(ProtocolError::AccountLimit)
        }
        Some((false, _)) => {}
    }
    // 3. The record volume of the account.
    let deposit = event(
        "one_time_deposit",
        now_ms,
        None,
        "",
        json!({
            "one_time_id": one_time.id,
            "name": one_time.name,
            "sites": one_time.reach.sites().to_value(),
        }),
    );
    let length = serde_json::to_vec(&deposit).map_or(0, |json| json.len());
    if node
        .limits
        .take_volume(&view.user_id, std::iter::once(length), now_ms)
        .is_err()
    {
        return Outcome::failed(ProtocolError::AccountLimit);
    }
    // 4. The record of the deposit, and the setting of the key at the same time.
    let events = [deposit];
    let (written, read) = tokio::join!(
        store::write_events(
            node,
            boot,
            key_id,
            &view.name_key,
            view.body_seal(),
            &events
        ),
        store::read_setting(node, boot, key_id, &view.name_key, store::Buckets::BOTH),
    );
    // 5. A node keeps a value only with a delegation whose setting is `on`.
    let Some(read) = read else {
        return Outcome::failed(ProtocolError::LogStoreUnavailable);
    };
    let setting = read.current().map(|current| current.setting);
    if written.is_none() {
        return Outcome::failed_after(ProtocolError::LogStoreUnavailable, setting);
    }
    let now_ms = node.now_ms();
    if let Err(erased) = node
        .delegations
        .judge(key_id, view.instance, read.on_days(), now_ms)
    {
        if erased {
            node.forget(key_id);
        }
        return Outcome::failed_after(ProtocolError::DelegationAbsent, setting);
    }
    // 6. The value, with the delegation the command looked at.
    let held = Held {
        one_time: one_time.clone(),
        deposited_ms: now_ms,
        first_used_ms: None,
    };
    match leave(node, key_id, Anchor::Instance(view.instance), held, now_ms) {
        Left::Kept | Left::Present => Outcome::done(setting),
        Left::Full => Outcome::failed_after(ProtocolError::AccountLimit, setting),
        Left::Absent => Outcome::failed_after(ProtocolError::DelegationAbsent, setting),
    }
}

/// Takes the one-time values a transfer carries with the delegation of the key `sign_pk`.
///
/// A value is not taken 86,400,000 ms after its deposit, when the delegation holds a value of
/// the same `id` (the node keeps its own), and when the account left eight values with this
/// node. Every other value is kept with the time of its deposit as it came: however often a
/// value is transferred, no node holds it 24 hours after its deposit. A node that holds the
/// delegation already, and so leaves the delegation as it is, takes the values it does not
/// hold. A transfer moves a value between verified nodes: it is no use, and no record is
/// written.
pub fn take(node: &Node, key_id: &str, sign_pk: &[u8; 32], carried: Vec<HeldOneTime>, now_ms: u64) {
    for element in carried {
        if now_ms >= element.deposited_ms.saturating_add(ONE_TIME_HELD_MS) {
            continue;
        }
        let held = Held {
            one_time: element.one_time,
            deposited_ms: element.deposited_ms,
            first_used_ms: None,
        };
        leave(node, key_id, Anchor::Key(sign_pk), held, now_ms);
    }
}

/// The name of the one-time value `id`, when the delegation a call looked at holds it. A call
/// that uses a one-time value writes the name into its event.
pub fn name_of(node: &Node, view: &View, id: &str) -> Option<String> {
    let now_ms = node.now_ms();
    node.delegations
        .with(&view.key_id, now_ms, |delegation, _| {
            (delegation.instance == view.instance)
                .then(|| find(delegation, id, now_ms).map(|held| held.one_time.name.clone()))
                .flatten()
        })
        .flatten()
}

/// A copy of the one-time value `id` for the call that uses it, when the delegation the call
/// looked at is in place and still holds the value. A call asks for it once the record of the
/// use is stored: a `vault/discard` that erased the value in between leaves nothing to use.
pub fn value_of(node: &Node, view: &View, id: &str) -> Option<OneTime> {
    let now_ms = node.now_ms();
    node.delegations
        .with(&view.key_id, now_ms, |delegation, _| {
            (delegation.instance == view.instance)
                .then(|| find(delegation, id, now_ms).map(|held| held.one_time.clone()))
                .flatten()
        })
        .flatten()
}

/// Notes that the node hands the one-time value `id` out now. The first time is the first use
/// of the value on this node: the node erases the value 3,600,000 ms after it.
pub fn note_use(node: &Node, view: &View, id: &str) {
    let now_ms = node.now_ms();
    node.delegations
        .with(&view.key_id, now_ms, |delegation, _| {
            if delegation.instance != view.instance {
                return;
            }
            if let Some(held) = delegation
                .one_time
                .iter_mut()
                .find(|held| held.is_held(now_ms) && held.one_time.id == id)
            {
                held.first_used_ms.get_or_insert(now_ms);
            }
        });
}

fn find<'a>(delegation: &'a Delegation, id: &str, now_ms: u64) -> Option<&'a Held> {
    delegation
        .one_time
        .iter()
        .find(|held| held.is_held(now_ms) && held.one_time.id == id)
}

/// Erases the one-time values `ids` of the delegation of `key_id` of the account `user_id` at
/// once, and returns one `one_time_discard` event for each value it erased. The values are
/// gone whatever becomes of the record of these events.
pub fn discard(
    node: &Node,
    key_id: &str,
    user_id: &str,
    ids: &[String],
    context: &str,
) -> Vec<Value> {
    let now_ms = node.now_ms();
    node.delegations
        .with(key_id, now_ms, |delegation, _| {
            if delegation.user_id != user_id {
                return Vec::new();
            }
            let mut events = Vec::new();
            delegation.one_time.retain(|held| {
                let named = held.is_held(now_ms) && ids.contains(&held.one_time.id);
                if named {
                    events.push(event(
                        "one_time_discard",
                        now_ms,
                        None,
                        context,
                        json!({"one_time_id": held.one_time.id, "name": held.one_time.name}),
                    ));
                }
                !named
            });
            events
        })
        .unwrap_or_default()
}
