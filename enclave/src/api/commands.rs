//! `POST /v4/commands`: one command of a device about the delegation of one of its keys.
//!
//! The secure program signs a command with the account signing key and seals it to the node
//! that is to take it. The operator domain carries the envelope: it can neither make a command
//! nor read the key inside one. A user key enters a node, and the deadline of a delegation
//! moves, by a command of the device and by nothing else.
//!
//! The node checks a command in this order:
//!
//! 1. The envelope is of version 4 and names this node.
//! 2. The envelope opens with the sealing key of this node.
//! 3. The command inside is of version 4 and of a type this node knows.
//! 4. Its signature verifies under its `sign_pk`.
//! 5. Its `user_id` is the account id the backend established by the login and sent beside
//!    the envelope. Without this check a device of one account could send commands that
//!    name another account and fill the bound of the delegations of that account.
//! 6. It names this node, and its fields have their form.
//! 7. Its challenge is one this node issued and remembers. The node forgets it: a challenge
//!    serves one command.
//! 8. A node that began to end takes an off command and no other: such a node still holds
//!    user keys, and an off command has to erase one at once.
//!
//! A failure of the checks 1 to 4 is a failure response. A command that passed them gets the
//! status 200 and a reply the node signs, which carries the outcome: the operator domain
//! cannot make up the answer of a node, and the device learns from it whether its change was
//! recorded.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::binding::Role;
use credential_enclave_protocol::command::{open_command, reply, Action, OpenedCommand, Reply};
use credential_enclave_protocol::encoding::b64u_decode_array;
use credential_enclave_protocol::keys::name_key;
use credential_enclave_protocol::log::{top_setting, Setting};
use credential_enclave_protocol::secret::Secret;
use credential_enclave_protocol::{limits, ProtocolError};

use super::responses::Commanded;
use super::{json_ok, respond, ApiError, JsonBody};
use crate::limits::{CALL_SETTING_RENEW_DAYS, KEY_SETTING_RECORDS};
use crate::state::{count, AccountFull, Boot, Incoming, Node, DAY_MS};
use crate::store::{self, Buckets};
use crate::vault;

pub async fn commands(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(commanded(node, request).await)
}

/// The outcome of a command that passed the check of its signature: what the node writes into
/// its signed reply beside the deadline and the node time.
pub struct Outcome {
    /// The failure, `None` for a command that was carried out.
    pub failure: Option<ProtocolError>,
    /// The setting of the delegation of the key when the node finished the command, when the
    /// node read the setting while it handled the command.
    pub setting: Option<Option<Setting>>,
}

impl Outcome {
    /// The command was carried out, and the node read the setting `setting`.
    pub fn done(setting: Option<Setting>) -> Outcome {
        Outcome {
            failure: None,
            setting: Some(setting),
        }
    }

    /// The command was carried out without a reading of the setting.
    pub fn done_unread() -> Outcome {
        Outcome {
            failure: None,
            setting: None,
        }
    }

    /// The command failed with `failure` before the node read the setting.
    pub fn failed(failure: ProtocolError) -> Outcome {
        Outcome {
            failure: Some(failure),
            setting: None,
        }
    }

    /// The command failed with `failure` after the node read the setting `setting`.
    pub fn failed_after(failure: ProtocolError, setting: Option<Setting>) -> Outcome {
        Outcome {
            failure: Some(failure),
            setting: Some(setting),
        }
    }
}

async fn commanded(node: Arc<Node>, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(&node, request).await?;
    let user_id = body.user_id()?.to_string();
    let boot = node.boot().ok_or(ProtocolError::NotBooted)?;
    // 1 to 4
    let opened = open_command(&node.keys, body.object("envelope")?)?;
    drop(body);
    count(&node.counts.commands);
    let key_id = opened.key_id();
    let outcome = handled(&node, boot, &user_id, &opened, &key_id).await;
    if outcome.failure.is_none() {
        count(&node.counts.commands_ok);
    }
    let now_ms = node.now_ms();
    let signed = reply(
        &node.keys,
        &Reply {
            command: opened.command.to_string(),
            ok: outcome.failure.is_none(),
            code: outcome
                .failure
                .map_or_else(String::new, |failure| failure.code().to_string()),
            nonce: opened.nonce.clone(),
            key_id: key_id.clone(),
            setting_read: outcome.setting.is_some(),
            setting: outcome.setting.flatten(),
            // The deadline of the delegation of the key this node holds now, 0 without one.
            deadline_ms: node
                .delegations
                .present(&key_id, &opened.user_id, now_ms)
                .unwrap_or(0),
            time_ms: now_ms,
        },
    );
    Ok(json_ok(&Commanded { reply: signed }))
}

/// The checks 5 to 8 and the handling of the command.
async fn handled(
    node: &Arc<Node>,
    boot: &Boot,
    user_id: &str,
    opened: &OpenedCommand,
    key_id: &str,
) -> Outcome {
    // 5
    if opened.user_id != user_id {
        return Outcome::failed(ProtocolError::UserMismatch);
    }
    // 6
    let command = match &opened.body {
        Ok(command) => command,
        Err(failure) => return Outcome::failed(*failure),
    };
    // 7
    let known = b64u_decode_array::<16>(&command.challenge)
        .is_ok_and(|challenge| node.challenges.take(&challenge, node.now_ms()));
    if !known {
        return Outcome::failed(ProtocolError::BadChallenge);
    }
    // 8
    if node.is_closing() && !matches!(command.action, Action::Off { .. }) {
        return Outcome::failed(ProtocolError::Closing);
    }
    match &command.action {
        Action::Renew { log_pk, user_key } => {
            renew(node, boot, opened, key_id, log_pk, user_key).await
        }
        Action::Set {
            log_pk,
            user_key,
            seen,
            days,
            first_gen,
        } => {
            let change = Change {
                seen: *seen,
                days: *days,
                first_gen: *first_gen,
            };
            set(node, boot, opened, key_id, log_pk, user_key, &change).await
        }
        Action::Off {
            log_pk,
            name_key,
            first_gen,
        } => off(node, boot, opened, key_id, log_pk, name_key, *first_gen).await,
        Action::Deposit { one_time } => {
            vault::one_time::deposit(node, boot, opened, key_id, one_time).await
        }
    }
}

/// The delegation a renew command or a set command puts in place: the values of the command,
/// the period of the setting, and the deadline that period gives from the node time.
fn delegation_of(
    opened: &OpenedCommand,
    log_pk: &[u8; 32],
    user_key: &Secret<[u8; 32]>,
    days: u8,
    now_ms: u64,
) -> Incoming {
    Incoming {
        user_id: opened.user_id.clone(),
        sign_pk: opened.sign_pk,
        log_pk: *log_pk,
        user_key: user_key.clone(),
        name_key: name_key(user_key),
        deadline_ms: now_ms.saturating_add(u64::from(days).saturating_mul(DAY_MS)),
        period_days: u64::from(days),
    }
}

/// Puts the delegation of a command in place. A delegation of another key that was held
/// under the same `key_id` is gone with what the node kept for it.
fn put(node: &Node, key_id: &str, incoming: Incoming) -> Result<(), AccountFull> {
    if node.delegations.put(key_id, incoming, node.now_ms())? {
        node.forget(key_id);
    }
    Ok(())
}

/// The renew command. A node keeps the user key of a command only while the setting of the
/// key is `on`, and sets the deadline to the node time plus the delegation period then. A
/// renew command does not change the setting.
async fn renew(
    node: &Arc<Node>,
    boot: &Boot,
    opened: &OpenedCommand,
    key_id: &str,
    log_pk: &[u8; 32],
    user_key: &Secret<[u8; 32]>,
) -> Outcome {
    // 1. The setting of the key. A node that could not read it keeps the delegation it holds.
    let name_key = name_key(user_key);
    let Some(read) = store::read_setting(node, boot, key_id, &name_key, Buckets::BOTH).await else {
        return Outcome::failed(ProtocolError::LogStoreUnavailable);
    };
    let current = read.current();
    let setting = current.map(|current| current.setting);
    // 2. A setting that is not `on`: the node erases the delegation it holds.
    let Some(current) = current.filter(|current| current.setting.on) else {
        node.erase(key_id, &opened.sign_pk);
        return Outcome::done(setting);
    };
    // 3. The delegation.
    let now_ms = node.now_ms();
    let incoming = delegation_of(opened, log_pk, user_key, current.setting.days, now_ms);
    if put(node, key_id, incoming).is_err() {
        return Outcome::failed_after(ProtocolError::AccountLimit, setting);
    }
    if read.hashed_suffices() {
        node.delegations.read_hashed_alone(key_id);
    }
    // 4. The records of a setting that is `on` are kept young while the user opens the app:
    // the node writes the setting again when its latest record is older than seven days, or
    // older than eight days on a node of the call role. The renew commands of one opening of
    // the app reach the three nodes of an account at the same time, and each node reads the
    // same records before any of them wrote. One record keeps the setting young: the node of
    // the reserve role writes it, and a node of the call role writes it only when the latest
    // record is a day older still, which is the case when no node of the reserve role wrote
    // one. A setting one of the two buckets of the key holds no record of is written there
    // once more, so that each bucket states the setting of the key by itself. Both are
    // records of a renew command: a setting stays `on` only while the user opens the app.
    // The reply does not wait for the write, and a write that fails changes nothing of it.
    let due = current.is_due_for_renewal(now_ms)
        && match boot.values.role {
            Role::Reserve => true,
            Role::Call => now_ms.saturating_sub(current.last_ms) > CALL_SETTING_RENEW_DAYS * DAY_MS,
        };
    let to = match due {
        true => Buckets::BOTH,
        false => read.lacking(&current.setting),
    };
    if !to.is_empty() {
        let (node, key_id, log_pk) = (node.clone(), key_id.to_string(), *log_pk);
        tokio::spawn(async move {
            if let Some(boot) = node.boot() {
                let setting = current.setting;
                store::write_setting(
                    &node, boot, &key_id, &name_key, &log_pk, &setting, "renew", to,
                )
                .await;
            }
        });
    }
    Outcome::done(setting)
}

/// What a set command asks for.
struct Change {
    /// The setting the protected screen showed when the user acted on it.
    seen: Option<Setting>,
    days: u8,
    first_gen: u64,
}

/// The set command. A change that turns a delegation on or lengthens its period is made only
/// by an act of the user on a screen that showed the setting of the key: the command carries
/// the setting the screen showed, with its generation, and the node records the setting the
/// command sets only when the setting it read is that one.
async fn set(
    node: &Arc<Node>,
    boot: &Boot,
    opened: &OpenedCommand,
    key_id: &str,
    log_pk: &[u8; 32],
    user_key: &Secret<[u8; 32]>,
    change: &Change,
) -> Outcome {
    // 1. The setting of the key.
    let name_key = name_key(user_key);
    let Some(read) = store::read_setting(node, boot, key_id, &name_key, Buckets::BOTH).await else {
        return Outcome::failed(ProtocolError::LogStoreUnavailable);
    };
    let recorded = read.records.len();
    let records = read;
    let read = records.current().map(|current| current.setting);
    // 2. The setting the command sets: the generation after the one the screen showed, or
    // the random first generation of the command for a key without a setting record. A first
    // generation that is random keeps a generation from being used twice once the records of
    // a key were all deleted at the end of their retention.
    let generation = match change.seen {
        None => change.first_gen,
        Some(seen) => seen.gen.saturating_add(1),
    };
    let target = Setting::on(generation, change.days);
    if generation > limits::INTEGER_MAX {
        return Outcome::failed_after(ProtocolError::InvalidRequest, read);
    }
    let now_ms = node.now_ms();
    let incoming = delegation_of(opened, log_pk, user_key, change.days, now_ms);
    // 3. Another node of the assignment recorded the setting of the same act before. A bucket
    // of the key that holds no record of it gets one first: a write of that record to one of
    // the two buckets failed.
    if read == Some(target) {
        let to = records.lacking(&target);
        if !to.is_empty()
            && !store::write_setting(node, boot, key_id, &name_key, log_pk, &target, "set", to)
                .await
        {
            return Outcome::failed_after(ProtocolError::LogStoreUnavailable, read);
        }
        return match put(node, key_id, incoming) {
            Ok(()) => Outcome::done(Some(target)),
            Err(AccountFull) => Outcome::failed_after(ProtocolError::AccountLimit, read),
        };
    }
    // 5. The setting is not the one the screen showed: nothing is recorded, and the reply
    // carries the setting the node read, which the protected screen then shows. A node that
    // holds a delegation of a key whose setting is not `on` erases it.
    if read != change.seen {
        if !read.is_some_and(|setting| setting.on) {
            node.erase(key_id, &opened.sign_pk);
        }
        return Outcome::failed_after(ProtocolError::SettingChanged, read);
    }
    // 4. The node records the setting and, once the log store confirmed the record, puts the
    // delegation in place. A key that has KEY_SETTING_RECORDS setting records gets no
    // further one that turns its delegation on: the records of a key that fill more than
    // the pages a node reads would leave the key without use for the 365 days they stay.
    if !node.delegations.has_room(key_id, &opened.user_id, now_ms)
        || recorded >= KEY_SETTING_RECORDS
    {
        return Outcome::failed_after(ProtocolError::AccountLimit, read);
    }
    if !store::write_setting(
        node,
        boot,
        key_id,
        &name_key,
        log_pk,
        &target,
        "set",
        Buckets::BOTH,
    )
    .await
    {
        return Outcome::failed_after(ProtocolError::LogStoreUnavailable, read);
    }
    match put(node, key_id, incoming) {
        Ok(()) => Outcome::done(Some(target)),
        Err(AccountFull) => Outcome::failed_after(ProtocolError::AccountLimit, Some(target)),
    }
}

/// The off command. The node erases the user key at once, without waiting for the log store,
/// and records `off` whatever setting the device that made the command knew: an off that had
/// a condition would leave a delegation on while the condition does not hold. A node that
/// holds no delegation of the key records `off` as well.
async fn off(
    node: &Arc<Node>,
    boot: &Boot,
    opened: &OpenedCommand,
    key_id: &str,
    log_pk: &[u8; 32],
    name_key: &Secret<[u8; 32]>,
    first_gen: u64,
) -> Outcome {
    // 1. The user key, and what the node keeps for the delegation.
    node.erase(key_id, &opened.sign_pk);
    // 2. The setting of the key, read with the log name key of the command.
    let Some(read) = store::read_setting(node, boot, key_id, name_key, Buckets::BOTH).await else {
        return Outcome::failed(ProtocolError::LogStoreUnavailable);
    };
    // 3. The node records `off` unless the setting that comes first among the records is
    // `off` already. Without a record it records `off` too: a set command that was made
    // before this off and is delivered after it then finds a setting other than the one its
    // screen showed.
    // An `off` one of the two buckets of the key holds no record of is written there: a write
    // of that record to one of the two buckets failed, and a node that reads that bucket
    // alone does not read the `off`.
    let (recorded, to) = match top_setting(&read.records) {
        None => (Setting::off(first_gen), Buckets::BOTH),
        Some(top) if top.on => (Setting::off(top.gen.saturating_add(1)), Buckets::BOTH),
        Some(top) => match read.lacking(&top) {
            to if to.is_empty() => return Outcome::done(Some(top)),
            to => (top, to),
        },
    };
    // 4. The user key stays erased whatever the log store answers.
    if !store::write_setting(node, boot, key_id, name_key, log_pk, &recorded, "off", to).await {
        let setting = read.current().map(|current| current.setting);
        return Outcome::failed_after(ProtocolError::LogStoreUnavailable, setting);
    }
    Outcome::done(Some(recorded))
}
