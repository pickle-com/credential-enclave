//! What a node keeps in memory. A node writes nothing to disk: everything here is gone when
//! the node ends.
//!
//! | Kept | Until |
//! | --- | --- |
//! | The keys of the node, its binding and its attestation document | the node ends |
//! | Delegations, one per `key_id`, with the one-time values left with them and the log sealer of each | the deadline passed, an off command, a setting read as not `on` |
//! | Challenges the node issued | used by a command, or 300 seconds after they were issued |
//! | Authorizations in progress | used by the call that completes them, 600 seconds after they began, or the delegation of their `key_id` is gone |
//! | Refresh responses, signed-in IMAP connections | the times of `crate::api::refresh` and `crate::mail_sessions` |
//! | Attestation documents that passed verification (1,024) and definition releases that passed verification (8) | least recently used first |
//! | The credentials for the log store | replaced, or their time passed |
//! | Counters | the node ends |
//!
//! Everything but the delegations has a lifetime or a bound of its count, so the memory of a
//! node follows the delegations it holds and does not grow with the calls it processed.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use credential_enclave_protocol::assignment::assign;
use credential_enclave_protocol::binding::{Binding, Env, LogStore, Role};
use credential_enclave_protocol::definitions::Definitions;
use credential_enclave_protocol::log::{LogSealer, BODY_SALT_BYTES};
use credential_enclave_protocol::release::Trust;
use credential_enclave_protocol::secret::{NodeKeys, Secret};
use credential_enclave_protocol::vault::HeldOneTime;
use credential_enclave_protocol::ProtocolError;
use hyper::body::Bytes;
use serde_json::Value;
use tokio::sync::watch;

use crate::clock::Clock;
use crate::egress::Egress;
use crate::limits::{Limits, Memory, ACCOUNT_DELEGATIONS, KEY_AUTHORIZATIONS};
use crate::mail_sessions::MailSessions;
use crate::oauth::{PkceVerifier, ProviderError};
use crate::platform::{PlatformError, SharedPlatform};
use crate::store::{BodySeal, Store};
use crate::vault::one_time::{Held, TRANSFER_WEIGHT};

/// How long a node remembers a challenge it issued: 300 seconds. The operator domain cannot
/// hold back a sealed command for longer than this.
pub const CHALLENGE_MS: u64 = 300_000;
/// Challenges a node remembers at one time.
pub const CHALLENGES: usize = 1_048_576;
/// How long an authorization can be completed after it began: 600 seconds, the time a user
/// takes to sign in and consent on the pages of a provider.
pub const AUTHORIZATION_MS: u64 = 600_000;
/// Attestation documents that passed verification a node remembers.
const VERIFIED_DOCUMENTS: usize = 1_024;
/// Definition releases that passed verification a node keeps.
const DEFINITION_RELEASES: usize = 8;
/// One day in milliseconds.
pub const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Delegations a node looks at under one hold of the lock of its delegations.
const SELECT_STEP: usize = 256;
/// The contents a node sealed with one log sealer from which a renew command or a set command
/// that states the hybrid log public key of the account replaces the sealer: 128. One sealer
/// serves many contents so that a device opens the records of a page with few decapsulations.
/// A node does not keep the hybrid log public key, so only such a command replaces a sealer:
/// a sealer that reached this count stays in use until the next one, and the count is no
/// bound of the contents one `body_secret` opens.
pub const LOG_SEALER_CONTENTS: u64 = 128;
/// No fewer bytes than the log sealer of a delegation takes in the payload of a transfer: the
/// base64url of its 1,120 bytes and of its 32 bytes, with the names of their keys.
const LOG_SENDER_WEIGHT: usize = 1_600;

/// A lock around state of the node. It is held around changes of the state it guards and
/// around nothing else: no call waits, and no byte of a provider is read, under one.
///
/// The changes under such a lock are insertions and removals that either complete or do not
/// begin, so the state a panic left behind is used as it is: a panic ends the call it happened
/// in, and the node goes on.
#[derive(Default)]
pub struct NodeLock<T>(Mutex<T>);

/// Waits for a lock of the node and returns the state it guards.
pub fn lock<T>(lock: &NodeLock<T>) -> MutexGuard<'_, T> {
    lock.0.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The log sealer of a delegation as a node holds it: the sealer, and the count of the contents
/// this node sealed with it. The count is this node's: a sealer that arrived in a transfer
/// begins at zero here.
pub struct HeldLogSealer {
    sealer: LogSealer,
    sealed: AtomicU64,
}

impl HeldLogSealer {
    /// Takes a sealer no content was sealed with on this node.
    pub fn new(sealer: LogSealer) -> Arc<HeldLogSealer> {
        Arc::new(HeldLogSealer {
            sealer,
            sealed: AtomicU64::new(0),
        })
    }

    /// The content of a record of `events` in its hybrid form, and one more content in the
    /// count of this sealer. `salt` is 16 fresh random bytes.
    pub fn seal_body(
        &self,
        events: &[Value],
        salt: &[u8; BODY_SALT_BYTES],
    ) -> Result<Vec<u8>, ProtocolError> {
        self.sealed.fetch_add(1, Ordering::Relaxed);
        self.sealer.seal_body(events, salt)
    }

    /// The contents this node sealed with the sealer.
    pub fn sealed(&self) -> u64 {
        self.sealed.load(Ordering::Relaxed)
    }
}

/// One delegation: the user key a device handed to this node for a time.
pub struct Delegation {
    pub user_id: String,
    pub sign_pk: [u8; 32],
    pub log_pk: [u8; 32],
    /// The log sealer of the delegation: with one, the node seals the contents of the records
    /// of the key in their hybrid form, and without one to `log_pk`.
    pub log_sealer: Option<Arc<HeldLogSealer>>,
    pub user_key: Secret<[u8; 32]>,
    pub name_key: Secret<[u8; 32]>,
    /// The node time at which the node erases the user key.
    pub deadline_ms: u64,
    /// The delegation period the deadline was computed with.
    pub period_days: u64,
    /// A number no other delegation of this node has. A call notes it when it looks at the
    /// delegation and finds out with it, later, whether that delegation is still in place.
    pub instance: u64,
    /// True once this node, while it held this delegation, read the setting of the key from
    /// both of its buckets and found the setting that comes first stated by the hashed
    /// bucket. A call reads the hashed bucket alone from then on: every node writes a setting
    /// record to the hashed bucket, so no later record is in the numbered bucket alone.
    pub hashed_alone: bool,
    /// The one-time values left with the delegation.
    pub one_time: Vec<Held>,
}

/// What a call takes of a delegation it looked at.
pub struct View {
    pub key_id: String,
    pub user_id: String,
    pub sign_pk: [u8; 32],
    pub log_pk: [u8; 32],
    /// The log sealer of the delegation ([`Delegation::log_sealer`]).
    pub log_sealer: Option<Arc<HeldLogSealer>>,
    pub user_key: Secret<[u8; 32]>,
    pub name_key: Secret<[u8; 32]>,
    pub instance: u64,
    /// Whether a call reads the setting of the key from its hashed bucket alone
    /// ([`Delegation::hashed_alone`]).
    pub hashed_alone: bool,
}

impl View {
    /// What the node seals the content of a record of the key with.
    pub fn body_seal(&self) -> BodySeal<'_> {
        BodySeal {
            log_pk: &self.log_pk,
            log_sealer: self.log_sealer.as_deref(),
        }
    }
}

/// The values of a delegation a command or a transfer brings.
pub struct Incoming {
    pub user_id: String,
    pub sign_pk: [u8; 32],
    pub log_pk: [u8; 32],
    /// The log sealer the delegation gets: the log sealer of a command, or the one a transfer
    /// carries. `None` leaves a delegation the node holds with the sealer it has.
    pub log_sealer: Option<Arc<HeldLogSealer>>,
    pub user_key: Secret<[u8; 32]>,
    pub name_key: Secret<[u8; 32]>,
    pub deadline_ms: u64,
    pub period_days: u64,
}

impl Incoming {
    /// What the node seals the content of a record of the command that brings the delegation
    /// with.
    pub fn body_seal(&self) -> BodySeal<'_> {
        BodySeal {
            log_pk: &self.log_pk,
            log_sealer: self.log_sealer.as_deref(),
        }
    }
}

/// A delegation as it leaves in a transfer.
pub struct Outgoing {
    pub user_id: String,
    pub sign_pk: [u8; 32],
    pub log_pk: [u8; 32],
    pub user_key: Secret<[u8; 32]>,
    pub deadline_ms: u64,
    pub period_days: u64,
    /// The one-time values left with the delegation, as a transfer carries them.
    pub one_time: Vec<HeldOneTime>,
    /// The log sealer of the delegation, in a transfer that carries log sealers.
    pub log_sealer: Option<LogSealer>,
}

impl Outgoing {
    /// No fewer bytes than this delegation takes in the payload of a transfer: its keys and
    /// numbers, its `user_id`, its one-time values and its log sealer.
    pub fn weight(&self) -> usize {
        let log_sender = match self.log_sealer {
            Some(_) => LOG_SENDER_WEIGHT,
            None => 0,
        };
        (320 + self.user_id.len())
            .saturating_add(self.one_time.len().saturating_mul(TRANSFER_WEIGHT))
            .saturating_add(log_sender)
    }
}

/// How a transfer changed the delegations of the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// The node created the delegation.
    Created,
    /// The node held the delegation and took the values of the later command of the device,
    /// which the transfer brought.
    Changed,
    /// The node kept its own delegation as it was.
    Kept,
    /// The delegation was not taken: its deadline passed, or it would be the ninth delegation
    /// of its account.
    Refused,
}

#[derive(Default)]
struct DelegationTable {
    by_key: BTreeMap<String, Delegation>,
    /// The `key_id`s of the delegations of each `user_id`: eight at the most.
    by_user: HashMap<String, Vec<String>>,
    instances: u64,
}

impl DelegationTable {
    fn count_user(&mut self, user_id: &str, key_id: &str) {
        match self.by_user.get_mut(user_id) {
            Some(keys) => keys.push(key_id.to_string()),
            None => {
                self.by_user
                    .insert(user_id.to_string(), vec![key_id.to_string()]);
            }
        }
    }

    fn uncount_user(&mut self, user_id: &str, key_id: &str) {
        if let Some(keys) = self.by_user.get_mut(user_id) {
            keys.retain(|held| held != key_id);
            if keys.is_empty() {
                self.by_user.remove(user_id);
            }
        }
    }

    /// Removes the delegation of `key_id`. Dropping it overwrites its two keys and its
    /// one-time values with zeros, and the secret of its log sealer when the last call that
    /// took the sealer ends.
    fn remove(&mut self, key_id: &str) -> bool {
        match self.by_key.remove(key_id) {
            Some(delegation) => {
                self.uncount_user(&delegation.user_id, key_id);
                true
            }
            None => false,
        }
    }

    /// The one-time values the delegations of `user_id` hold at `now_ms`.
    fn one_time_of(&self, user_id: &str, now_ms: u64) -> usize {
        self.by_user
            .get(user_id)
            .into_iter()
            .flatten()
            .filter_map(|key_id| self.by_key.get(key_id))
            .filter(|delegation| delegation.deadline_ms > now_ms)
            .map(|delegation| {
                delegation
                    .one_time
                    .iter()
                    .filter(|held| held.is_held(now_ms))
                    .count()
            })
            .sum()
    }

    /// Removes the delegation of `key_id` when its deadline passed at `now_ms`. A delegation
    /// whose deadline passed is no delegation, also before the sweep removes it.
    fn expire(&mut self, key_id: &str, now_ms: u64) {
        if self
            .by_key
            .get(key_id)
            .is_some_and(|delegation| delegation.deadline_ms <= now_ms)
        {
            self.remove(key_id);
        }
    }

    fn held_by(&self, user_id: &str) -> usize {
        self.by_user.get(user_id).map_or(0, Vec::len)
    }

    fn create(&mut self, key_id: &str, incoming: Incoming) {
        self.instances = self.instances.wrapping_add(1);
        self.count_user(&incoming.user_id, key_id);
        self.by_key.insert(
            key_id.to_string(),
            Delegation {
                user_id: incoming.user_id,
                sign_pk: incoming.sign_pk,
                log_pk: incoming.log_pk,
                log_sealer: incoming.log_sealer,
                user_key: incoming.user_key,
                name_key: incoming.name_key,
                deadline_ms: incoming.deadline_ms,
                period_days: incoming.period_days,
                instance: self.instances,
                hashed_alone: false,
                one_time: Vec::new(),
            },
        );
    }
}

/// The delegations of a node, one per `key_id`. Every change of a delegation, and every
/// decision that a call may begin to use one, is made under the one lock of this table. The
/// requests to the log store and to a provider are made outside of it.
#[derive(Default)]
pub struct Delegations(NodeLock<DelegationTable>);

/// The delegation would be the ninth of its `user_id`.
#[derive(Debug, PartialEq, Eq)]
pub struct AccountFull;

impl Delegations {
    /// The delegation of `key_id`, when the node holds one whose deadline has not passed.
    pub fn view(&self, key_id: &str, now_ms: u64) -> Option<View> {
        let mut table = lock(&self.0);
        table.expire(key_id, now_ms);
        let delegation = table.by_key.get(key_id)?;
        Some(View {
            key_id: key_id.to_string(),
            user_id: delegation.user_id.clone(),
            sign_pk: delegation.sign_pk,
            log_pk: delegation.log_pk,
            log_sealer: delegation.log_sealer.clone(),
            user_key: delegation.user_key.clone(),
            name_key: delegation.name_key.clone(),
            instance: delegation.instance,
            hashed_alone: delegation.hashed_alone,
        })
    }

    /// Notes that the hashed bucket of `key_id` states the setting of the key by itself: this
    /// node read both buckets of the key and found it so. A node that holds no delegation of
    /// the key notes nothing.
    pub fn read_hashed_alone(&self, key_id: &str) {
        if let Some(delegation) = lock(&self.0).by_key.get_mut(key_id) {
            delegation.hashed_alone = true;
        }
    }

    /// The log sealer of the delegation of `key_id` with the `log_pk` of that delegation, when
    /// the node holds a delegation of the key `sign_pk` there that has a log sealer.
    pub fn log_sealer(
        &self,
        key_id: &str,
        sign_pk: &[u8; 32],
        now_ms: u64,
    ) -> Option<(Arc<HeldLogSealer>, [u8; 32])> {
        let mut table = lock(&self.0);
        table.expire(key_id, now_ms);
        let delegation = table.by_key.get(key_id)?;
        if delegation.sign_pk != *sign_pk {
            return None;
        }
        Some((delegation.log_sealer.clone()?, delegation.log_pk))
    }

    /// Puts the delegation of a renew command or a set command in place. A delegation of the
    /// same key the node holds takes the values of the command and keeps its one-time values,
    /// and it keeps its log sealer when the command brings none. A delegation of another key
    /// under the same `key_id` is replaced whole. Returns whether a delegation of another key
    /// was replaced.
    ///
    /// A delegation that would be the ninth of its `user_id` is not made, and the delegations
    /// the node holds stay as they are: making room would let an account end its own
    /// delegations before their deadline by creating keys.
    pub fn put(&self, key_id: &str, incoming: Incoming, now_ms: u64) -> Result<bool, AccountFull> {
        let mut table = lock(&self.0);
        table.expire(key_id, now_ms);
        let held = table
            .by_key
            .get(key_id)
            .map(|held| (held.sign_pk == incoming.sign_pk, held.user_id.clone()));
        let counted = matches!(&held, Some((_, user_id)) if *user_id == incoming.user_id);
        if !counted && table.held_by(&incoming.user_id) >= ACCOUNT_DELEGATIONS {
            return Err(AccountFull);
        }
        match held {
            Some((true, user_id)) => {
                if !counted {
                    table.uncount_user(&user_id, key_id);
                    table.count_user(&incoming.user_id, key_id);
                }
                if let Some(delegation) = table.by_key.get_mut(key_id) {
                    delegation.user_id = incoming.user_id;
                    delegation.log_pk = incoming.log_pk;
                    if incoming.log_sealer.is_some() {
                        delegation.log_sealer = incoming.log_sealer;
                    }
                    delegation.user_key = incoming.user_key;
                    delegation.name_key = incoming.name_key;
                    delegation.deadline_ms = incoming.deadline_ms;
                    delegation.period_days = incoming.period_days;
                }
                Ok(false)
            }
            Some((false, _)) => {
                table.remove(key_id);
                table.create(key_id, incoming);
                Ok(true)
            }
            None => {
                table.create(key_id, incoming);
                Ok(false)
            }
        }
    }

    /// Judges the delegation a call looked at against the setting the call read for its key,
    /// and says whether the call may use the delegation.
    ///
    /// `on_days` is the delegation period of a setting read as `on`, `None` for every other
    /// reading. A delegation whose setting is not `on` is erased. A delegation whose period is
    /// longer than the period of the setting gets the deadline that period gives it: the
    /// deadline moves forward by the difference in days, and a delegation whose deadline has
    /// passed then is erased. This never moves a deadline back.
    ///
    /// The call may use the delegation when it is the one the call looked at (`instance`) and
    /// it is in place after this judgement. `Err` says whether this call erased it.
    pub fn judge(
        &self,
        key_id: &str,
        instance: u64,
        on_days: Option<u64>,
        now_ms: u64,
    ) -> Result<(), bool> {
        let mut table = lock(&self.0);
        table.expire(key_id, now_ms);
        let Some(delegation) = table.by_key.get_mut(key_id) else {
            return Err(false);
        };
        if delegation.instance != instance {
            return Err(false);
        }
        let Some(days) = on_days else {
            table.remove(key_id);
            return Err(true);
        };
        if days < delegation.period_days {
            let earlier = (delegation.period_days - days).saturating_mul(DAY_MS);
            delegation.deadline_ms = delegation.deadline_ms.saturating_sub(earlier);
            delegation.period_days = days;
            if delegation.deadline_ms <= now_ms {
                table.remove(key_id);
                return Err(true);
            }
        }
        Ok(())
    }

    /// Whether the delegation a call looked at is still in place.
    pub fn holds(&self, key_id: &str, instance: u64, now_ms: u64) -> bool {
        let mut table = lock(&self.0);
        table.expire(key_id, now_ms);
        table
            .by_key
            .get(key_id)
            .is_some_and(|delegation| delegation.instance == instance)
    }

    /// Whether the node holds a delegation of `key_id` of the account `user_id`, and its
    /// deadline.
    pub fn present(&self, key_id: &str, user_id: &str, now_ms: u64) -> Option<u64> {
        let mut table = lock(&self.0);
        table.expire(key_id, now_ms);
        table
            .by_key
            .get(key_id)
            .filter(|delegation| delegation.user_id == user_id)
            .map(|delegation| delegation.deadline_ms)
    }

    /// The delegation of `key_id` as it leaves in a transfer, when the node holds one whose
    /// deadline has not passed. It leaves with its log sealer in a transfer that carries log
    /// sealers (`sealers`).
    pub fn outgoing(&self, key_id: &str, now_ms: u64, sealers: bool) -> Option<Outgoing> {
        let mut table = lock(&self.0);
        table.expire(key_id, now_ms);
        table
            .by_key
            .get(key_id)
            .map(|delegation| outgoing(delegation, now_ms, sealers))
    }

    /// Chooses the delegations a transfer hands to the node of `ordinal` of `pool`: the node
    /// goes through its delegations in the order of their `key_id`, from behind `after`, and
    /// takes those whose deadline has not passed and whose account `assign` gives to that
    /// ordinal, `most` at the most and no more than `weight` bytes of them
    /// ([`Outgoing::weight`]). They leave with their log sealers in a transfer that carries
    /// log sealers (`sealers`). The second value is the last `key_id` it looked at when
    /// delegations are left to look at, and `None` when it looked at all of them.
    #[allow(clippy::too_many_arguments)]
    pub fn select(
        &self,
        pool: &str,
        ordinal: u64,
        count: u64,
        after: &str,
        now_ms: u64,
        most: usize,
        weight: usize,
        sealers: bool,
    ) -> (Vec<Outgoing>, Option<String>) {
        let mut chosen: Vec<Outgoing> = Vec::new();
        let mut weighed = 0usize;
        let mut cursor = after.to_string();
        loop {
            let table = lock(&self.0);
            let range = (Bound::Excluded(cursor.as_str()), Bound::Unbounded);
            let mut last = None;
            let mut full = false;
            for (key_id, delegation) in table.by_key.range::<str, _>(range).take(SELECT_STEP) {
                if delegation.deadline_ms > now_ms
                    && assign(pool, &delegation.user_id, count) == Some(ordinal)
                {
                    let outgoing = outgoing(delegation, now_ms, sealers);
                    // The first delegation is taken whatever it weighs: a transfer of
                    // nothing would not move on.
                    if !chosen.is_empty() && weighed.saturating_add(outgoing.weight()) > weight {
                        full = true;
                        break;
                    }
                    weighed = weighed.saturating_add(outgoing.weight());
                    chosen.push(outgoing);
                }
                last = Some(key_id.clone());
                if chosen.len() >= most {
                    full = true;
                    break;
                }
            }
            let Some(last) = last else {
                // Nothing was looked at in this step: either nothing is left, or the first
                // delegation of the step did not fit.
                return (chosen, full.then_some(cursor));
            };
            let range = (Bound::Excluded(last.as_str()), Bound::Unbounded);
            let more = table.by_key.range::<str, _>(range).next().is_some();
            drop(table);
            if !more {
                return (chosen, None);
            }
            if full {
                return (chosen, Some(last));
            }
            cursor = last;
        }
    }

    /// Whether a delegation of `key_id` for the account `user_id` has room on this node: the
    /// node holds that delegation, or the account holds fewer than eight.
    pub fn has_room(&self, key_id: &str, user_id: &str, now_ms: u64) -> bool {
        let mut table = lock(&self.0);
        table.expire(key_id, now_ms);
        table
            .by_key
            .get(key_id)
            .is_some_and(|held| held.user_id == user_id)
            || table.held_by(user_id) < ACCOUNT_DELEGATIONS
    }

    /// Erases the delegation of `key_id` at once when it is the delegation of the key
    /// `sign_pk`. Returns whether the node held it.
    pub fn remove_key(&self, key_id: &str, sign_pk: &[u8; 32]) -> bool {
        let mut table = lock(&self.0);
        match table.by_key.get(key_id) {
            Some(delegation) if delegation.sign_pk == *sign_pk => table.remove(key_id),
            _ => false,
        }
    }

    /// Takes one delegation of a transfer. A delegation the node does not hold is created
    /// with the values it came with, its log sealer among them: a transfer gives no delegation
    /// a deadline that no command of the device gave.
    ///
    /// Of a delegation the node holds already, the one of the later command of the device
    /// stays ([`commanded_ms`]), with its deadline and its period as they are. The later
    /// deadline is not the measure. A node that missed the command that shortened the period
    /// holds the later deadline of an earlier command: taken in the place of the delegation of
    /// the later command, it would keep the user key beyond the period the user set, until a
    /// call reads the setting, and that reading would then move the deadline forward to a time
    /// before the one the later command gave.
    ///
    /// A delegation the node holds already keeps the log sealer it has, and stays without one
    /// when it has none: the log sealer of a transfer goes to the delegation the transfer
    /// creates and to no other.
    pub fn take(&self, key_id: &str, incoming: Incoming, now_ms: u64) -> Taken {
        if incoming.deadline_ms <= now_ms {
            return Taken::Refused;
        }
        let mut table = lock(&self.0);
        table.expire(key_id, now_ms);
        let held = table.by_key.get(key_id).map(|held| {
            (
                held.sign_pk == incoming.sign_pk,
                held.user_id.clone(),
                commanded_ms(held.deadline_ms, held.period_days),
            )
        });
        match held {
            None => {
                if table.held_by(&incoming.user_id) >= ACCOUNT_DELEGATIONS {
                    return Taken::Refused;
                }
                table.create(key_id, incoming);
                Taken::Created
            }
            Some((same_key, user_id, commanded)) => {
                let brought = commanded_ms(incoming.deadline_ms, incoming.period_days);
                if !same_key || brought <= commanded {
                    return Taken::Kept;
                }
                if user_id != incoming.user_id {
                    if table.held_by(&incoming.user_id) >= ACCOUNT_DELEGATIONS {
                        return Taken::Kept;
                    }
                    table.uncount_user(&user_id, key_id);
                    table.count_user(&incoming.user_id, key_id);
                }
                if let Some(delegation) = table.by_key.get_mut(key_id) {
                    delegation.user_id = incoming.user_id;
                    delegation.deadline_ms = incoming.deadline_ms;
                    delegation.period_days = incoming.period_days;
                }
                Taken::Changed
            }
        }
    }

    /// Erases every delegation whose deadline passed at `now_ms` and returns their `key_id`s.
    pub fn sweep(&self, now_ms: u64) -> Vec<String> {
        let mut table = lock(&self.0);
        let passed: Vec<String> = table
            .by_key
            .iter()
            .filter(|(_, delegation)| delegation.deadline_ms <= now_ms)
            .map(|(key_id, _)| key_id.clone())
            .collect();
        for key_id in &passed {
            table.remove(key_id);
        }
        passed
    }

    /// The delegations the node holds.
    pub fn count(&self) -> usize {
        lock(&self.0).by_key.len()
    }

    /// Runs `change` on the delegation of `key_id` under the lock of the delegations, when the
    /// node holds one whose deadline has not passed. `change` is given the number of one-time
    /// values the account of that delegation left with this node.
    pub fn with<T>(
        &self,
        key_id: &str,
        now_ms: u64,
        change: impl FnOnce(&mut Delegation, usize) -> T,
    ) -> Option<T> {
        let mut table = lock(&self.0);
        table.expire(key_id, now_ms);
        let left = table
            .by_key
            .get(key_id)
            .map(|delegation| table.one_time_of(&delegation.user_id, now_ms))?;
        table
            .by_key
            .get_mut(key_id)
            .map(|delegation| change(delegation, left))
    }

    /// Erases the one-time values whose time passed at `now_ms`.
    pub fn sweep_one_time(&self, now_ms: u64) {
        for delegation in lock(&self.0).by_key.values_mut() {
            delegation.one_time.retain(|held| held.is_held(now_ms));
        }
    }
}

/// The node time of the command of the device a delegation has its deadline and its period
/// from: the deadline less the period. A renew command and a set command give a delegation
/// the deadline of their node time plus the period, and neither a transfer nor the setting a
/// call reads changes the difference of the two: a setting with a shorter period moves the
/// deadline forward by as many days as it takes from the period.
fn commanded_ms(deadline_ms: u64, period_days: u64) -> u64 {
    deadline_ms.saturating_sub(period_days.saturating_mul(DAY_MS))
}

fn outgoing(delegation: &Delegation, now_ms: u64, sealers: bool) -> Outgoing {
    Outgoing {
        user_id: delegation.user_id.clone(),
        sign_pk: delegation.sign_pk,
        log_pk: delegation.log_pk,
        user_key: delegation.user_key.clone(),
        deadline_ms: delegation.deadline_ms,
        period_days: delegation.period_days,
        one_time: delegation
            .one_time
            .iter()
            .filter(|held| held.is_held(now_ms))
            .map(Held::transferred)
            .collect(),
        log_sealer: delegation
            .log_sealer
            .as_ref()
            .filter(|_| sealers)
            .map(|held| held.sealer.clone()),
    }
}

/// The challenges a node issued and no command used yet, each with the node time up to which
/// the node takes it.
#[derive(Default)]
pub struct Challenges(NodeLock<HashMap<[u8; 16], u64>>);

impl Challenges {
    /// Remembers a challenge issued at `now_ms`. `false` when the node remembers
    /// [`CHALLENGES`] of them.
    pub fn issue(&self, challenge: [u8; 16], now_ms: u64) -> bool {
        let mut challenges = lock(&self.0);
        if challenges.len() >= CHALLENGES {
            challenges.retain(|_, until_ms| *until_ms > now_ms);
            if challenges.len() >= CHALLENGES {
                return false;
            }
        }
        challenges.insert(challenge, now_ms.saturating_add(CHALLENGE_MS));
        true
    }

    /// Takes a challenge out of the memory of the node: `true` when the node remembered it
    /// and its time has not passed. A challenge serves one command, once.
    pub fn take(&self, challenge: &[u8; 16], now_ms: u64) -> bool {
        lock(&self.0)
            .remove(challenge)
            .is_some_and(|until_ms| until_ms > now_ms)
    }

    /// Forgets the challenges whose time passed at `now_ms`.
    pub fn sweep(&self, now_ms: u64) {
        lock(&self.0).retain(|_, until_ms| *until_ms > now_ms);
    }
}

/// A definition release that passed verification.
pub struct DefinitionRelease {
    /// The SHA-256 of the definition bytes, in lower-case hexadecimal: what a call names the
    /// release by.
    pub sha256: String,
    /// The tag of the verified release statement, the empty string on a development node.
    pub release: String,
    pub definitions: Definitions,
}

/// The definition releases a node keeps, by the SHA-256 of their bytes. A release is told
/// apart by that hash and not by the name of its tag: a tag of the same name can be moved to
/// another commit.
#[derive(Default)]
pub struct DefinitionReleases(NodeLock<KeptReleases>);

/// The kept releases, each with the count of its last use, and the count of all uses.
type KeptReleases = (Vec<(Arc<DefinitionRelease>, u64)>, u64);

impl DefinitionReleases {
    /// The release of the definition bytes with this SHA-256, when the node keeps it.
    pub fn get(&self, sha256: &str) -> Option<Arc<DefinitionRelease>> {
        let mut state = lock(&self.0);
        state.1 = state.1.wrapping_add(1);
        let tick = state.1;
        let (release, used) = state
            .0
            .iter_mut()
            .find(|(release, _)| release.sha256 == sha256)?;
        *used = tick;
        Some(release.clone())
    }

    /// Keeps a release. The least recently used release leaves when the node keeps
    /// [`DEFINITION_RELEASES`] of them.
    pub fn put(&self, release: Arc<DefinitionRelease>) {
        let mut state = lock(&self.0);
        state.1 = state.1.wrapping_add(1);
        let tick = state.1;
        if state
            .0
            .iter()
            .any(|(kept, _)| kept.sha256 == release.sha256)
        {
            return;
        }
        if state.0.len() >= DEFINITION_RELEASES {
            let oldest = state
                .0
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(index, _)| index);
            if let Some(index) = oldest {
                state.0.swap_remove(index);
            }
        }
        state.0.push((release, tick));
    }
}

/// The attestation documents of other nodes that passed verification, by their SHA-256, each
/// with the binding read from it. A node gives out one document while it runs, so the same
/// bytes are the same node. The node does not remember by node identifier: the operator domain
/// could present a document with the same identifier and another sealing key.
#[derive(Default)]
pub struct VerifiedDocuments(NodeLock<RememberedDocuments>);

/// The remembered bindings, each with the count of its last use, and the count of all uses.
type RememberedDocuments = (HashMap<[u8; 32], (Binding, u64)>, u64);

impl VerifiedDocuments {
    /// The binding of the document with this SHA-256, when the node remembers it.
    pub fn get(&self, sha256: &[u8; 32]) -> Option<Binding> {
        let mut state = lock(&self.0);
        state.1 = state.1.wrapping_add(1);
        let tick = state.1;
        let (binding, used) = state.0.get_mut(sha256)?;
        *used = tick;
        Some(binding.clone())
    }

    /// Remembers a verified document. The least recently used one is forgotten when the node
    /// remembers [`VERIFIED_DOCUMENTS`] of them.
    pub fn put(&self, sha256: [u8; 32], binding: Binding) {
        let mut state = lock(&self.0);
        state.1 = state.1.wrapping_add(1);
        let tick = state.1;
        if state.0.len() >= VERIFIED_DOCUMENTS && !state.0.contains_key(&sha256) {
            let oldest = state
                .0
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(sha256, _)| *sha256);
            if let Some(oldest) = oldest {
                state.0.remove(&oldest);
            }
        }
        state.0.insert(sha256, (binding, tick));
    }
}

/// An authorization the node began and no call completed yet.
pub struct Authorization {
    /// The whole `state` the node gave out: `b64u(node_state)`, `.` and the `operator_state`
    /// of the caller.
    pub state: String,
    pub user_id: String,
    pub key_id: String,
    /// The account signing public key of the delegation the authorization began under. The
    /// token of the authorization is encrypted under the user key of that key and no other.
    pub sign_pk: [u8; 32],
    pub provider: String,
    /// The client id of a dynamically registered client: the caller registers a client for
    /// one authorization and gives its id when the authorization begins, and the call that
    /// completes the authorization does not carry it again. `None` for a client the operator
    /// registered once: every call carries the id of such a client.
    pub dynamic_client_id: Option<String>,
    /// The definition release the authorization began with.
    pub release: Arc<DefinitionRelease>,
    /// The PKCE verifier, for a provider whose authorization uses PKCE. It stays in the
    /// memory of this node: the authorization address carries its SHA-256.
    pub pkce: Option<PkceVerifier>,
    /// The node time up to which the authorization can be completed.
    pub until_ms: u64,
}

/// The authorizations in progress, by the first part of their `state`.
#[derive(Default)]
pub struct Authorizations(NodeLock<HashMap<String, Arc<Authorization>>>);

impl Authorizations {
    /// Keeps an authorization that began at `now_ms` under `node_state`, the first part of
    /// its `state`. A key has at most [`KEY_AUTHORIZATIONS`] in progress: when it has that
    /// many, the one that began first is forgotten. An authorization the user gave up (a
    /// closed authorization window, a refusal on the provider's page) stays in progress until
    /// its time passes, and nothing tells the node that it was given up, so the one the user
    /// began just now is the one to keep.
    pub fn begin(&self, node_state: String, authorization: Authorization, now_ms: u64) {
        let mut authorizations = lock(&self.0);
        authorizations
            .retain(|_, other| other.key_id != authorization.key_id || other.until_ms > now_ms);
        loop {
            let of_key = authorizations
                .values()
                .filter(|other| other.key_id == authorization.key_id)
                .count();
            if of_key < KEY_AUTHORIZATIONS {
                break;
            }
            let first = authorizations
                .iter()
                .filter(|(_, other)| other.key_id == authorization.key_id)
                .min_by(|(left_state, left), (right_state, right)| {
                    (left.until_ms, left_state.as_str())
                        .cmp(&(right.until_ms, right_state.as_str()))
                })
                .map(|(state, _)| state.clone());
            match first {
                Some(first) => authorizations.remove(&first),
                None => break,
            };
        }
        authorizations.insert(node_state, Arc::new(authorization));
    }

    /// The authorization of `node_state`, when the node keeps it and its time has not passed.
    /// It stays in progress.
    pub fn find(&self, node_state: &str, now_ms: u64) -> Option<Arc<Authorization>> {
        lock(&self.0)
            .get(node_state)
            .filter(|authorization| authorization.until_ms > now_ms)
            .cloned()
    }

    /// Takes the authorization of `node_state` out of the memory of the node. An
    /// authorization serves one request to a token address.
    pub fn take(&self, node_state: &str, now_ms: u64) -> Option<Arc<Authorization>> {
        lock(&self.0)
            .remove(node_state)
            .filter(|authorization| authorization.until_ms > now_ms)
    }

    /// Puts back an authorization a call took out, when no byte of the request to the token
    /// address left the node: the authorization was not used.
    pub fn restore(&self, node_state: String, authorization: Arc<Authorization>) {
        lock(&self.0).insert(node_state, authorization);
    }

    /// Forgets the authorizations of `key_id`: its delegation is gone.
    pub fn forget_key(&self, key_id: &str) {
        lock(&self.0).retain(|_, authorization| authorization.key_id != key_id);
    }

    /// Forgets the authorizations whose time passed at `now_ms`.
    pub fn sweep(&self, now_ms: u64) {
        lock(&self.0).retain(|_, authorization| authorization.until_ms > now_ms);
    }

    /// The authorizations in progress at `now_ms`.
    pub fn count(&self, now_ms: u64) -> usize {
        lock(&self.0)
            .values()
            .filter(|authorization| authorization.until_ms > now_ms)
            .count()
    }
}

/// How long the response of a refresh is kept: 3,600 seconds.
pub const REFRESH_KEPT_MS: u64 = 3_600_000;
/// Refresh responses kept for one `key_id`.
const REFRESHES_PER_KEY: usize = 16;

/// How a refresh ended: what every call of the same record answers with.
#[derive(Clone)]
pub enum Refreshed {
    /// The body of the response: the record under the user key, the public fields and the
    /// name of the record of the call that sent the request. None of it is a secret.
    Done(Bytes),
    /// The failure.
    Failed {
        error: ProtocolError,
        used: bool,
        provider: Option<(u16, ProviderError)>,
    },
}

enum KeptRefresh {
    /// A call waits for the token address. `id` names that run.
    Running {
        id: u64,
        outcome: watch::Receiver<Option<Refreshed>>,
    },
    /// The response of a refresh that succeeded, kept up to `until_ms`.
    Done { body: Bytes, until_ms: u64 },
}

/// The refreshes of a node, by `key_id` and by the SHA-256 of the `ct` of the record a
/// refresh was asked for.
///
/// Some providers replace the refresh token at every refresh and end the one before. When
/// the response of such a refresh does not reach the caller, the record with the new refresh
/// token is lost and the connection cannot be refreshed again. So a node keeps the response
/// of a refresh that succeeded and gives it again to a refresh of the same record, and a
/// refresh that arrives while another one of the same record waits for the token address
/// waits for that one and sends nothing itself.
#[derive(Default)]
pub struct Refreshes {
    kept: NodeLock<RefreshesByKey>,
    runs: AtomicU64,
}

/// The refreshes of each `key_id`, each under the SHA-256 of the `ct` of its record.
type RefreshesByKey = HashMap<String, Vec<([u8; 32], KeptRefresh)>>;

/// What a refresh call finds for its record.
pub enum Joined {
    /// The response an earlier refresh of the record left.
    Kept(Bytes),
    /// A refresh of the record is running: its outcome arrives here.
    Running(watch::Receiver<Option<Refreshed>>),
    /// No refresh of the record is known. This call runs it and says how it ended.
    Lead(Lead),
}

/// The run of a refresh: the call that holds it sends the request to the token address, and
/// every other call of the same record waits for [`Lead::finish`]. A run that is dropped
/// without it ended before a request left: the calls that wait learn that from the closed
/// channel.
pub struct Lead {
    refreshes: Arc<Refreshes>,
    key_id: String,
    ct: [u8; 32],
    id: u64,
    outcome: watch::Sender<Option<Refreshed>>,
    finished: bool,
}

impl Refreshes {
    /// Joins the refresh of the record with the `ct` hash `ct` of the key `key_id` at
    /// `now_ms`.
    pub fn join(self: &Arc<Self>, key_id: &str, ct: [u8; 32], now_ms: u64) -> Joined {
        let mut kept = lock(&self.kept);
        let of_key = kept.entry(key_id.to_string()).or_default();
        of_key.retain(|(_, refresh)| match refresh {
            KeptRefresh::Done { until_ms, .. } => *until_ms > now_ms,
            KeptRefresh::Running { .. } => true,
        });
        match of_key.iter().find(|(hash, _)| *hash == ct) {
            Some((_, KeptRefresh::Done { body, .. })) => Joined::Kept(body.clone()),
            Some((_, KeptRefresh::Running { outcome, .. })) => Joined::Running(outcome.clone()),
            None => {
                let id = self.runs.fetch_add(1, Ordering::Relaxed);
                let (sender, receiver) = watch::channel(None);
                of_key.push((
                    ct,
                    KeptRefresh::Running {
                        id,
                        outcome: receiver,
                    },
                ));
                Joined::Lead(Lead {
                    refreshes: self.clone(),
                    key_id: key_id.to_string(),
                    ct,
                    id,
                    outcome: sender,
                    finished: false,
                })
            }
        }
    }

    /// Ends the run `id`: its place takes the response of a refresh that succeeded, and is
    /// free after every other outcome. A run whose place is gone (the delegation of its key
    /// was erased) leaves nothing.
    fn end_run(&self, key_id: &str, ct: &[u8; 32], id: u64, kept_as: Option<(Bytes, u64)>) {
        let mut kept = lock(&self.kept);
        let Some(of_key) = kept.get_mut(key_id) else {
            return;
        };
        let place = of_key.iter().position(|(hash, refresh)| {
            hash == ct && matches!(refresh, KeptRefresh::Running { id: run, .. } if *run == id)
        });
        let Some(place) = place else {
            return;
        };
        of_key.remove(place);
        if let Some((body, until_ms)) = kept_as {
            let done =
                |refresh: &([u8; 32], KeptRefresh)| matches!(refresh.1, KeptRefresh::Done { .. });
            // The response that was kept first leaves for the seventeenth.
            if of_key.iter().filter(|refresh| done(refresh)).count() >= REFRESHES_PER_KEY {
                if let Some(first) = of_key.iter().position(done) {
                    of_key.remove(first);
                }
            }
            of_key.push((*ct, KeptRefresh::Done { body, until_ms }));
        }
        if of_key.is_empty() {
            kept.remove(key_id);
        }
    }

    /// Forgets what is kept for `key_id`: its delegation is gone.
    pub fn forget_key(&self, key_id: &str) {
        lock(&self.kept).remove(key_id);
    }

    /// Forgets the responses whose time passed at `now_ms`.
    pub fn sweep(&self, now_ms: u64) {
        lock(&self.kept).retain(|_, of_key| {
            of_key.retain(|(_, refresh)| match refresh {
                KeptRefresh::Done { until_ms, .. } => *until_ms > now_ms,
                KeptRefresh::Running { .. } => true,
            });
            !of_key.is_empty()
        });
    }
}

impl Lead {
    /// Ends the run with `outcome` at `now_ms`: the response of a refresh that succeeded is
    /// kept for 3,600 seconds, and every call that waits gets the outcome.
    pub fn finish(mut self, outcome: Refreshed, now_ms: u64) {
        self.finished = true;
        let kept_as = match &outcome {
            Refreshed::Done(body) => Some((body.clone(), now_ms.saturating_add(REFRESH_KEPT_MS))),
            Refreshed::Failed { .. } => None,
        };
        self.refreshes
            .end_run(&self.key_id, &self.ct, self.id, kept_as);
        let _ = self.outcome.send(Some(outcome));
    }
}

impl Drop for Lead {
    fn drop(&mut self) {
        if !self.finished {
            self.refreshes
                .end_run(&self.key_id, &self.ct, self.id, None);
        }
    }
}

/// The counters `health` gives out: counts since the node started.
#[derive(Default)]
pub struct Counts {
    /// Calls that use a credential whose request the node read.
    pub calls_received: AtomicU64,
    /// Those of them that passed the look at their delegation.
    pub calls_started: AtomicU64,
    /// Those of them that ended with the status 200.
    pub calls_succeeded: AtomicU64,
    pub calls_delegation_absent: AtomicU64,
    pub calls_refused_capacity: AtomicU64,
    pub calls_account_limit: AtomicU64,
    pub calls_definitions_unknown: AtomicU64,
    /// Commands whose signature verified: the node gave a signed reply.
    pub commands: AtomicU64,
    /// Those of them whose reply says `ok`.
    pub commands_ok: AtomicU64,
    pub list_reads: AtomicU64,
    pub transfers_given: AtomicU64,
    pub transfers_taken: AtomicU64,
}

/// Adds one to a counter.
pub fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// The values a node received at boot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootValues {
    pub env: Env,
    pub role: Role,
    pub log: LogStore,
    pub slots: usize,
    /// The address of the log store of a development node, as it was received.
    pub log_endpoint: Option<String>,
}

/// What a node has from the moment it received its boot values. None of it changes while the
/// node runs: what a verifier read in the binding holds for as long as the node lives.
pub struct Boot {
    pub values: BootValues,
    pub binding: Binding,
    /// The bytes of the binding, as the attestation document carries them.
    pub binding_bytes: Vec<u8>,
    /// The attestation document of the node.
    pub document: Vec<u8>,
    /// The hybrid sealing public key of the node, base64url: the key whose SHA-256 the binding
    /// states. It travels beside the document in the verification material of the node.
    pub seal_hybrid: String,
}

/// The connections from callers a node holds at once.
#[derive(Default)]
pub struct Inbound(Arc<AtomicUsize>);

/// The place of one connection from a caller. Dropping it frees the place.
pub struct InboundPlace(Arc<AtomicUsize>);

impl Inbound {
    /// A place for one more connection, while the node holds fewer than `most`.
    pub fn admit(&self, most: usize) -> Option<InboundPlace> {
        let mut held = self.0.load(Ordering::Relaxed);
        loop {
            if held >= most {
                return None;
            }
            match self
                .0
                .compare_exchange_weak(held, held + 1, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return Some(InboundPlace(self.0.clone())),
                Err(now) => held = now,
            }
        }
    }
}

impl Drop for InboundPlace {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A node.
pub struct Node {
    pub platform: SharedPlatform,
    pub clock: Arc<Clock>,
    pub keys: NodeKeys,
    /// The name of the tag this program was built for.
    pub release: &'static str,
    /// The values every verification of this node starts from.
    pub trust: Trust,
    pub egress: Egress,
    pub store: Store,
    pub limits: Arc<Limits>,
    boot: OnceLock<Boot>,
    /// Held by the one call that takes the boot values at a time.
    pub booting: tokio::sync::Mutex<()>,
    closing: AtomicBool,
    filled: AtomicBool,
    /// The node time at which the node started.
    pub started_ms: u64,
    pub delegations: Delegations,
    pub challenges: Challenges,
    pub authorizations: Authorizations,
    pub refreshes: Arc<Refreshes>,
    /// The signed-in IMAP connections the node keeps between the reads of a record.
    pub mail_sessions: Arc<MailSessions>,
    pub documents: VerifiedDocuments,
    pub definitions: DefinitionReleases,
    pub counts: Counts,
    pub inbound: Inbound,
    /// The connections from callers the node holds at once.
    pub inbound_connections: usize,
}

impl Node {
    /// Starts a node: creates its three key pairs from the random source of the platform. The
    /// keys are gone when the node ends.
    pub fn start(
        platform: SharedPlatform,
        clock: Arc<Clock>,
        egress: Egress,
        trust: Trust,
        release: &'static str,
        memory: Option<Memory>,
        inbound_connections: usize,
    ) -> Result<Node, PlatformError> {
        let sign_seed = Secret::<[u8; 32]>::try_from_fn(|bytes| platform.fill_random(bytes))?;
        let seal_private = Secret::<[u8; 32]>::try_from_fn(|bytes| platform.fill_random(bytes))?;
        let seal_hybrid_seed =
            Secret::<[u8; 32]>::try_from_fn(|bytes| platform.fill_random(bytes))?;
        let keys = NodeKeys::from_random(
            sign_seed.expose_secret(),
            seal_private.expose_secret(),
            seal_hybrid_seed.expose_secret(),
        );
        let started_ms = clock.now_ms();
        Ok(Node {
            platform,
            clock,
            keys,
            release,
            trust,
            egress,
            store: Store::default(),
            limits: Limits::new(memory),
            boot: OnceLock::new(),
            booting: tokio::sync::Mutex::new(()),
            closing: AtomicBool::new(false),
            filled: AtomicBool::new(false),
            started_ms,
            delegations: Delegations::default(),
            challenges: Challenges::default(),
            authorizations: Authorizations::default(),
            refreshes: Arc::new(Refreshes::default()),
            mail_sessions: Arc::new(MailSessions::default()),
            documents: VerifiedDocuments::default(),
            definitions: DefinitionReleases::default(),
            counts: Counts::default(),
            inbound: Inbound::default(),
            inbound_connections,
        })
    }

    /// Erases the delegation of `key_id` when it is the delegation of the key `sign_pk`, with
    /// what the node keeps for it. The user key is gone at once: nothing here waits for the
    /// log store.
    pub fn erase(&self, key_id: &str, sign_pk: &[u8; 32]) {
        if self.delegations.remove_key(key_id, sign_pk) {
            self.forget(key_id);
        }
    }

    /// Forgets what the node keeps for the delegation of `key_id` beside the delegation
    /// itself: the authorizations in progress of the key, the refresh responses kept for it
    /// and the signed-in IMAP connections of its records. A delegation that is gone leaves
    /// none of them behind.
    pub fn forget(&self, key_id: &str) {
        self.authorizations.forget_key(key_id);
        self.refreshes.forget_key(key_id);
        self.mail_sessions.end_key(key_id);
    }

    /// Erases what passed its time at the node time: delegations and their one-time values,
    /// challenges, authorizations, kept refresh responses, the record volumes that are full
    /// again, the numbers of used envelopes, and the idle connections. The node does this
    /// every 30 seconds. A delegation whose deadline passed is no delegation before that
    /// either: every reader of the delegations looks at the deadline.
    pub fn sweep(&self) {
        let now_ms = self.now_ms();
        for key_id in self.delegations.sweep(now_ms) {
            self.forget(&key_id);
        }
        self.delegations.sweep_one_time(now_ms);
        self.challenges.sweep(now_ms);
        self.authorizations.sweep(now_ms);
        self.refreshes.sweep(now_ms);
        self.mail_sessions.sweep(now_ms);
        self.limits.sweep(now_ms);
        self.store.end_idle(now_ms);
        self.egress.provider_idle.end_idle(now_ms);
    }

    /// The node time in Unix epoch milliseconds.
    pub fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    /// `N` random bytes of the platform.
    pub fn random<const N: usize>(&self) -> Result<[u8; N], PlatformError> {
        let mut bytes = [0u8; N];
        self.platform.fill_random(&mut bytes)?;
        Ok(bytes)
    }

    /// What the node has since it received its boot values, `None` before that.
    pub fn boot(&self) -> Option<&Boot> {
        self.boot.get()
    }

    /// Takes the boot values, once. Returns what the node has since then: the values of this
    /// call, or the values an earlier call gave.
    pub fn set_boot(&self, boot: Boot) -> &Boot {
        self.boot.get_or_init(|| boot)
    }

    /// Whether the node began to end. A node does not take this back.
    pub fn is_closing(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    /// Begins the end of the node.
    pub fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
    }

    /// Whether the node heard that it took over the delegations of its accounts.
    pub fn is_filled(&self) -> bool {
        self.filled.load(Ordering::SeqCst)
    }

    /// Notes that the node took over the delegations of its accounts. It stays so while the
    /// node runs.
    pub fn fill(&self) {
        self.filled.store(true, Ordering::SeqCst);
    }

    /// Whether the node is ready: it received its boot values, it did not begin to end, it
    /// holds credentials for the log store within their time, and it heard that it took over
    /// the delegations of its accounts.
    pub fn is_ready(&self) -> bool {
        self.boot().is_some()
            && !self.is_closing()
            && self.store.credentials_expires_ms(self.now_ms()) > 0
            && self.is_filled()
    }
}
