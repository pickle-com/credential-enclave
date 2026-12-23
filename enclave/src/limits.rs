//! What one account and one provider can take of a node at one time.
//!
//! A node shares four things between the accounts it serves: the calls it processes at the
//! same time (`slots`), the memory it gives to request and response bodies, the records it
//! writes to the log store, and the delegations and authorizations it keeps in memory. Each of
//! them has a bound per account, so one account cannot take what another account needs.
//!
//! No call waits here. A call that finds a bound reached ends at once with one of two
//! refusals:
//!
//! - [`Refusal::Account`] (`account_limit`): the account reached a bound of its own. The caller
//!   does not send the call to another node.
//! - [`Refusal::Capacity`] (`capacity_unavailable`): the node cannot take the call now. The
//!   caller sends it to the other node of the call role of the account.
//!
//! `slots` is a boot value of the node: a node that has not received it processes no call that
//! takes a slot. Every other number of this file is a constant of the source.

use std::collections::HashMap;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Calls of one `user_id` that hold a slot at the same time.
pub const ACCOUNT_SLOTS: usize = 64;
/// The full record volume of one `user_id`.
pub const RECORD_VOLUME_FULL: u64 = 48_000;
/// What the record volume of one `user_id` regains per second.
pub const RECORD_VOLUME_PER_SECOND: u64 = 100;
/// The bytes of the JSON of an event that cost one more unit of the record volume.
pub const EVENT_BYTES_PER_UNIT: usize = 2_048;
/// Delegations of one `user_id` on a node.
pub const ACCOUNT_DELEGATIONS: usize = 8;
/// Authorizations in progress of one `key_id`.
pub const KEY_AUTHORIZATIONS: usize = 8;
/// The setting records of one `key_id` at which a node records no further setting that turns
/// the delegation on: 1,000. A node reads the names of the setting records of a key before
/// every use of its delegation, up to four pages of 1,000 entries, and uses no credential of a
/// key whose names it cannot read to their end. A setting record cannot be deleted for 365
/// days. So a key with more than four pages of setting records would be of no use for a year,
/// and nothing could undo it. A user changes the setting a few times a year; a faulty screen
/// or a faulty program that repeats the change stops here. An off command that turns a
/// delegation off is not bound: it erases the user key first, and records `off` whatever the
/// key holds. An off command for a key that is `off` already has the bound
/// [`KEY_OFF_RECORDS`].
pub const KEY_SETTING_RECORDS: usize = 1_000;
/// The setting records of one `key_id` at which a node records no further `off` for a key
/// whose setting is `off` already: 3,000, three of the four pages of names a node reads.
///
/// An off command records an `off` of a higher generation also where `off` comes first
/// already, so that a set command made on the screen of that `off` before the off command
/// does not turn the delegation on after it (`crate::api::commands`). A device whose turning
/// off is not confirmed sends the off command again every time its app comes to the screen,
/// and each of those commands adds a record at every node it reaches. Without a bound, a
/// device whose replies do not arrive would fill the pages of names of its key, and the key
/// would be of no use for the 365 days the records stay. At this bound the node writes a new
/// version of the change marker and no record, and answers `account_limit`: no device takes
/// that reply as the confirmation of a turning off, so nothing is claimed for an `off` the
/// node did not record. The bound lies above [`KEY_SETTING_RECORDS`]: a node records no
/// setting that turns the delegation of a key on while the key holds this many records.
pub const KEY_OFF_RECORDS: usize = 3_000;
/// The age of the latest record of the setting `on` above which a node of the call role that
/// handles a renew command writes that setting again, in days: one day more than the age at
/// which a node of the reserve role writes it
/// (`credential_enclave_protocol::limits::SETTING_RENEW_DAYS`). The renew commands of one
/// opening of the app reach the node of each pool of an account at the same time, and each
/// node reads the same records before any of them wrote: with one age for every role the
/// three nodes write three records of the same setting, to two buckets each. One record
/// keeps the setting young. So the node of the reserve role writes it, and a node of the call
/// role writes it only when the user opened the app after eight days and no node wrote one in
/// between.
pub const CALL_SETTING_RENEW_DAYS: u64 = 8;
/// The latest date a request that writes a setting record to the hashed bucket of its key
/// carries, counted from the time in the name of the record: 60 seconds. The node builds no
/// such request at a later node time (`crate::store::Store::put_dated`). It wrote the notice of
/// the record and a new version of the change marker before, each within the ten seconds of
/// one write, so a node whose store answers is far within it.
pub const NOTICE_WRITE_MS: u64 = 60_000;
/// How long after the time in its name a notice still counts as one whose record may be on
/// its way to the log store: 45 minutes.
///
/// Amazon S3 takes a request only while its clock is within 15 minutes of the date of the
/// request. A setting record a node took as written to the hashed bucket was stored by a
/// request dated at most [`NOTICE_WRITE_MS`] after the time in its name, and the node had
/// the answer within the ten seconds of that write: the record was stored no later than 16
/// minutes and 10 seconds after the time in its name, by the clock of the store. The request
/// that lists the records is answered no earlier than 15 minutes before its date, by the same
/// clock. So a record a node took as written is in every list a node sent more than 31
/// minutes and 10 seconds after the time in the name of the record, by the clock of the
/// listing node. The rest of the 45 minutes is room for the two limits of the store.
///
/// A record whose write its node did not take as written (no answer came in time) is no
/// record a command answered `ok` for, and this limit says nothing about when it is stored.
pub const NOTICE_PENDING_MS: u64 = 45 * 60_000;
/// How long a node does not read the change marker of a key after a reading that left it
/// without a version to keep: five minutes. The object did not exist, the node could not read
/// it, a notice waited for its record, or the two buckets of the key did not state the same
/// setting. Until then the node lists the names before every use, as it does for a
/// delegation without the statement of the device.
pub const MARKER_RETRY_MS: u64 = 300_000;
/// Bytes of bodies the calls of one `user_id` hold at the same time: 192 MiB.
pub const ACCOUNT_BODY_BYTES: usize = 192 * 1024 * 1024;
/// The largest share of the body memory one parsed JSON request may take: 64 MiB. A request
/// whose parsed form could be larger is `too_large`.
pub const REQUEST_BOUND_LIMIT_BYTES: usize = 64 * 1024 * 1024;
/// The body memory of a node whose kernel exposes no memory size (a development machine that
/// is not Linux): 1 GiB.
const BODY_LIMIT_WITHOUT_MEMINFO: usize = 1024 * 1024 * 1024;

/// Why a call was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The account reached a bound of its own: `account_limit`.
    Account,
    /// The node cannot take the call now: `capacity_unavailable`.
    Capacity,
}

/// The memory of the kernel the node runs in, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Memory {
    /// `MemTotal` of `/proc/meminfo`.
    pub total: u64,
    /// `MemAvailable` of `/proc/meminfo`.
    pub available: u64,
}

/// The memory of the kernel from `/proc/meminfo`. `None` when the file cannot be read or
/// parsed.
pub fn read_memory() -> Option<Memory> {
    parse_meminfo(&fs::read_to_string("/proc/meminfo").ok()?)
}

/// `MemTotal` and `MemAvailable` of the text of `/proc/meminfo` (lines of the form
/// `MemTotal:  16384 kB`), in bytes.
pub fn parse_meminfo(text: &str) -> Option<Memory> {
    let mut total = None;
    let mut available = None;
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let slot = match name {
            "MemTotal" => &mut total,
            "MemAvailable" => &mut available,
            _ => continue,
        };
        let mut parts = rest.split_ascii_whitespace();
        let kilobytes: u64 = parts.next()?.parse().ok()?;
        if parts.next() != Some("kB") || parts.next().is_some() {
            return None;
        }
        *slot = Some(kilobytes.checked_mul(1024)?);
    }
    Some(Memory {
        total: total?,
        available: available?,
    })
}

/// No fewer bytes than the parsed form of the JSON text `text` takes in memory, together with
/// the text itself: the length of the text, 512 bytes for every array and object, and 448
/// bytes for every comma. A parsed value grows with these marks and not only with the length
/// of its text, so a call takes this much of the body memory before it parses a request.
pub fn parsed_bound(text: &[u8]) -> usize {
    const CONTAINER_BYTES: usize = 512;
    const COMMA_BYTES: usize = 448;
    let mut containers = 0usize;
    let mut commas = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in text {
        if in_string {
            match (escaped, byte) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => containers += 1,
            b',' => commas += 1,
            _ => {}
        }
    }
    text.len()
        .saturating_add(containers.saturating_mul(CONTAINER_BYTES))
        .saturating_add(commas.saturating_mul(COMMA_BYTES))
}

/// The record volume of one account: what is left of it, in thousandths of a unit, at the
/// node time `at_ms`.
struct Volume {
    left_milli: u64,
    at_ms: u64,
}

impl Volume {
    const FULL_MILLI: u64 = RECORD_VOLUME_FULL * 1000;

    /// What is left at `now_ms`: the volume regains [`RECORD_VOLUME_PER_SECOND`] units per
    /// second up to the full volume.
    fn left_at(&self, now_ms: u64) -> u64 {
        let regained = now_ms
            .saturating_sub(self.at_ms)
            .saturating_mul(RECORD_VOLUME_PER_SECOND);
        self.left_milli
            .saturating_add(regained)
            .min(Volume::FULL_MILLI)
    }
}

#[derive(Default)]
struct Counts {
    slots_in_use: usize,
    slots_by_user: HashMap<String, usize>,
    slots_by_provider: HashMap<String, usize>,
    volumes: HashMap<String, Volume>,
    body_in_use: usize,
    body_by_user: HashMap<String, usize>,
}

/// The bounds of a node and what is taken of each of them.
pub struct Limits {
    /// 0 until the node received its boot values.
    slots: AtomicUsize,
    body_limit: usize,
    counts: Mutex<Counts>,
}

/// Adds one to the count of `key`.
fn increment(counts: &mut HashMap<String, usize>, key: &str) {
    match counts.get_mut(key) {
        Some(count) => *count = count.saturating_add(1),
        None => {
            counts.insert(key.to_string(), 1);
        }
    }
}

/// Takes `amount` from the count of `key`, and forgets a count that reached zero: the tables
/// hold the accounts and providers with a call in progress, and no others.
fn decrement(counts: &mut HashMap<String, usize>, key: &str, amount: usize) {
    if let Some(count) = counts.get_mut(key) {
        *count = count.saturating_sub(amount);
        if *count == 0 {
            counts.remove(key);
        }
    }
}

impl Limits {
    /// The bounds of a node in a kernel with `memory`. The memory for bodies is half of
    /// `MemTotal`.
    pub fn new(memory: Option<Memory>) -> Arc<Limits> {
        let body_limit = match memory {
            Some(memory) => usize::try_from(memory.total / 2).unwrap_or(usize::MAX),
            None => BODY_LIMIT_WITHOUT_MEMINFO,
        };
        Arc::new(Limits {
            slots: AtomicUsize::new(0),
            body_limit,
            counts: Mutex::new(Counts::default()),
        })
    }

    /// The counts. They are changed by additions and subtractions that either complete or do
    /// not begin, so the counts a panic left behind are used as they are.
    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the boot value `slots`: the calls the node processes at the same time.
    pub fn set_slots(&self, slots: usize) {
        self.slots.store(slots, Ordering::SeqCst);
    }

    /// The calls a node processes at the same time, 0 before it received its boot values.
    pub fn slots(&self) -> usize {
        self.slots.load(Ordering::SeqCst)
    }

    /// The slots that are taken at this moment.
    pub fn slots_in_use(&self) -> usize {
        self.counts().slots_in_use
    }

    /// The bytes a node gives to bodies.
    pub fn body_limit(&self) -> usize {
        self.body_limit
    }

    /// The bytes of bodies that are held at this moment.
    pub fn body_in_use(&self) -> usize {
        self.counts().body_in_use
    }

    /// Takes one slot for a call of `user_id` that goes to `provider`. The slot is held until
    /// the returned value is dropped.
    ///
    /// An account that holds [`ACCOUNT_SLOTS`] slots is refused with [`Refusal::Account`]. A
    /// node whose slots are all taken, and a provider that holds three quarters of the slots,
    /// are refused with [`Refusal::Capacity`]. The bound of the account is looked at first: a
    /// call of an account at its bound is not one another node should take.
    pub fn take_slot(self: &Arc<Self>, user_id: &str, provider: &str) -> Result<Slot, Refusal> {
        let mut counts = self.counts();
        if counts.slots_by_user.get(user_id).copied().unwrap_or(0) >= ACCOUNT_SLOTS {
            return Err(Refusal::Account);
        }
        let slots = self.slots();
        if counts.slots_in_use >= slots {
            return Err(Refusal::Capacity);
        }
        // One provider holds three quarters of the slots at the most (rounded down, and at
        // least one), so a provider that answers slowly leaves a quarter to the others.
        let provider_slots = (slots.saturating_mul(3) / 4).max(1);
        if counts.slots_by_provider.get(provider).copied().unwrap_or(0) >= provider_slots {
            return Err(Refusal::Capacity);
        }
        counts.slots_in_use = counts.slots_in_use.saturating_add(1);
        increment(&mut counts.slots_by_user, user_id);
        increment(&mut counts.slots_by_provider, provider);
        Ok(Slot {
            limits: self.clone(),
            user_id: user_id.to_string(),
            provider: provider.to_string(),
        })
    }

    /// Takes the record volume of the events of one call of `user_id` at the node time
    /// `now_ms`. `event_bytes` are the lengths of the JSON of the events. An event costs one
    /// unit and one more for every [`EVENT_BYTES_PER_UNIT`] bytes of its JSON. When the volume
    /// that is left does not cover every event, nothing is taken and the call is refused.
    pub fn take_volume(
        &self,
        user_id: &str,
        event_bytes: impl Iterator<Item = usize>,
        now_ms: u64,
    ) -> Result<(), Refusal> {
        let cost_milli = event_bytes.fold(0u64, |cost, bytes| {
            let units = 1 + u64::try_from(bytes / EVENT_BYTES_PER_UNIT).unwrap_or(u64::MAX);
            cost.saturating_add(units.saturating_mul(1000))
        });
        let mut counts = self.counts();
        let left = counts
            .volumes
            .get(user_id)
            .map_or(Volume::FULL_MILLI, |volume| volume.left_at(now_ms));
        if cost_milli > left {
            return Err(Refusal::Account);
        }
        counts.volumes.insert(
            user_id.to_string(),
            Volume {
                left_milli: left - cost_milli,
                at_ms: now_ms,
            },
        );
        Ok(())
    }

    /// Forgets the record volumes that are full again at `now_ms`: the table holds the
    /// accounts that wrote records in the last minutes, and no others.
    pub fn sweep(&self, now_ms: u64) {
        self.counts()
            .volumes
            .retain(|_, volume| volume.left_at(now_ms) < Volume::FULL_MILLI);
    }

    /// Takes `bytes` of the body memory, for no account yet: the bytes of a request the node
    /// reads before it knows whose call it is.
    pub fn reserve(self: &Arc<Self>, bytes: usize) -> Result<Reservation, Refusal> {
        let mut reservation = Reservation {
            limits: self.clone(),
            user_id: None,
            bytes: 0,
        };
        reservation.resize(bytes)?;
        Ok(reservation)
    }

    /// Takes `bytes` of the body memory for a call of `user_id`.
    pub fn reserve_for(
        self: &Arc<Self>,
        user_id: &str,
        bytes: usize,
    ) -> Result<Reservation, Refusal> {
        let mut reservation = Reservation {
            limits: self.clone(),
            user_id: Some(user_id.to_string()),
            bytes: 0,
        };
        reservation.resize(bytes)?;
        Ok(reservation)
    }

    #[cfg(test)]
    fn volumes(&self) -> usize {
        self.counts().volumes.len()
    }
}

/// One slot of a node, held by a call from the moment it read its request to the moment it
/// sent its response. Dropping the value frees the slot.
pub struct Slot {
    limits: Arc<Limits>,
    /// The account and the provider the slot is counted for.
    user_id: String,
    provider: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut counts = self.limits.counts();
        counts.slots_in_use = counts.slots_in_use.saturating_sub(1);
        decrement(&mut counts.slots_by_user, &self.user_id, 1);
        decrement(&mut counts.slots_by_provider, &self.provider, 1);
    }
}

/// Bytes of the body memory a call holds. Dropping the value gives them back.
pub struct Reservation {
    limits: Arc<Limits>,
    user_id: Option<String>,
    bytes: usize,
}

impl Reservation {
    /// The bytes this reservation holds.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Makes this a reservation of `bytes`. Bytes above what it holds are taken at once or not
    /// at all: an account that would hold more than [`ACCOUNT_BODY_BYTES`] is refused with
    /// [`Refusal::Account`], a node that would hold more than its body memory with
    /// [`Refusal::Capacity`]. Bytes below what it holds are given back.
    pub fn resize(&mut self, bytes: usize) -> Result<(), Refusal> {
        let mut counts = self.limits.counts();
        if bytes <= self.bytes {
            let returned = self.bytes - bytes;
            counts.body_in_use = counts.body_in_use.saturating_sub(returned);
            if let Some(user_id) = &self.user_id {
                decrement(&mut counts.body_by_user, user_id, returned);
            }
            self.bytes = bytes;
            return Ok(());
        }
        let more = bytes - self.bytes;
        if let Some(user_id) = &self.user_id {
            let held = counts.body_by_user.get(user_id).copied().unwrap_or(0);
            if held.saturating_add(more) > ACCOUNT_BODY_BYTES {
                return Err(Refusal::Account);
            }
        }
        if counts.body_in_use.saturating_add(more) > self.limits.body_limit {
            return Err(Refusal::Capacity);
        }
        counts.body_in_use = counts.body_in_use.saturating_add(more);
        if let Some(user_id) = &self.user_id {
            match counts.body_by_user.get_mut(user_id) {
                Some(held) => *held = held.saturating_add(more),
                None => {
                    counts.body_by_user.insert(user_id.clone(), more);
                }
            }
        }
        self.bytes = bytes;
        Ok(())
    }

    /// Takes `more` bytes on top of what this reservation holds.
    pub fn grow(&mut self, more: usize) -> Result<(), Refusal> {
        self.resize(self.bytes.saturating_add(more))
    }

    /// Counts the bytes of this reservation among those of `user_id`, once the node knows
    /// whose call it is. An account that would hold more than [`ACCOUNT_BODY_BYTES`] is
    /// refused, and the reservation stays as it was.
    pub fn attribute(&mut self, user_id: &str) -> Result<(), Refusal> {
        if self.user_id.is_some() {
            return Ok(());
        }
        let mut counts = self.limits.counts();
        let held = counts.body_by_user.get(user_id).copied().unwrap_or(0);
        if held.saturating_add(self.bytes) > ACCOUNT_BODY_BYTES {
            return Err(Refusal::Account);
        }
        if self.bytes > 0 {
            counts
                .body_by_user
                .insert(user_id.to_string(), held.saturating_add(self.bytes));
        }
        self.user_id = Some(user_id.to_string());
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut counts = self.limits.counts();
        counts.body_in_use = counts.body_in_use.saturating_sub(self.bytes);
        if let Some(user_id) = &self.user_id {
            decrement(&mut counts.body_by_user, user_id, self.bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn limits(slots: usize) -> Arc<Limits> {
        let limits = Limits::new(Some(Memory {
            total: 4 * GIB,
            available: 3 * GIB,
        }));
        limits.set_slots(slots);
        limits
    }

    #[test]
    fn a_full_node_and_a_full_provider_refuse_with_capacity_and_a_full_account_with_account() {
        let limits = limits(8);
        // Three quarters of 8 slots for one provider.
        let held: Vec<Slot> = (0..6)
            .map(|index| limits.take_slot(&format!("u{index}"), "google").unwrap())
            .collect();
        assert_eq!(
            limits.take_slot("u9", "google").err(),
            Some(Refusal::Capacity)
        );
        let other = [
            limits.take_slot("u9", "slack").unwrap(),
            limits.take_slot("u9", "slack").unwrap(),
        ];
        assert_eq!(limits.slots_in_use(), 8);
        assert_eq!(
            limits.take_slot("u10", "notion").err(),
            Some(Refusal::Capacity)
        );
        drop(held);
        drop(other);
        assert_eq!(limits.slots_in_use(), 0);

        let limits = super::Limits::new(None);
        limits.set_slots(1024);
        let held: Vec<Slot> = (0..ACCOUNT_SLOTS)
            .map(|index| limits.take_slot("u", &format!("p{index}")).unwrap())
            .collect();
        assert_eq!(limits.take_slot("u", "p").err(), Some(Refusal::Account));
        assert!(limits.take_slot("v", "p0").is_ok());
        drop(held);
        assert!(limits.take_slot("u", "p").is_ok());
    }

    #[test]
    fn one_slot_gives_one_provider_one_slot() {
        let limits = limits(1);
        let held = limits.take_slot("u", "p").unwrap();
        assert_eq!(limits.take_slot("v", "q").err(), Some(Refusal::Capacity));
        drop(held);
        assert!(limits.take_slot("v", "q").is_ok());
    }

    #[test]
    fn the_record_volume_starts_full_regains_a_hundred_a_second_and_costs_more_for_long_events() {
        let limits = limits(8);
        let now = 1_800_000_000_000u64;
        // 48,000 events of a short JSON fit, and the next one does not.
        assert!(limits
            .take_volume("u", std::iter::repeat_n(100, 48_000), now)
            .is_ok());
        assert_eq!(
            limits.take_volume("u", std::iter::once(100), now).err(),
            Some(Refusal::Account)
        );
        // Another account has a volume of its own.
        assert!(limits.take_volume("v", std::iter::once(100), now).is_ok());
        // After one second the account has a hundred units again.
        assert!(limits
            .take_volume("u", std::iter::repeat_n(100, 100), now + 1000)
            .is_ok());
        assert!(limits
            .take_volume("u", std::iter::once(100), now + 1000)
            .is_err());
        // An event of 4,096 bytes costs three units. Three of them do not fit in eight units,
        // and a refused call takes nothing.
        assert!(limits
            .take_volume("u", std::iter::repeat_n(4_096, 3), now + 1080)
            .is_err());
        assert!(limits
            .take_volume("u", std::iter::repeat_n(4_096, 2), now + 1080)
            .is_ok());
        // The table forgets an account whose volume is full again.
        assert_eq!(limits.volumes(), 2);
        limits.sweep(now + 1080 + 480_000);
        assert_eq!(limits.volumes(), 0);
    }

    #[test]
    fn the_body_memory_is_half_of_the_memory_and_one_account_holds_192_mib_of_it() {
        let limits = limits(8);
        assert_eq!(limits.body_limit(), 2 * GIB as usize);
        let first = limits.reserve_for("u", ACCOUNT_BODY_BYTES).unwrap();
        assert_eq!(limits.reserve_for("u", 1).err(), Some(Refusal::Account));
        let mut second = limits.reserve_for("v", 1024).unwrap();
        second.grow(1024).unwrap();
        assert_eq!(second.bytes(), 2048);
        assert_eq!(limits.body_in_use(), ACCOUNT_BODY_BYTES + 2048);
        second.resize(10).unwrap();
        assert_eq!(limits.body_in_use(), ACCOUNT_BODY_BYTES + 10);
        drop(first);
        drop(second);
        assert_eq!(limits.body_in_use(), 0);

        // A node refuses what is above its body memory, whatever the account.
        let small = Limits::new(Some(Memory {
            total: 2048,
            available: 2048,
        }));
        let held = small.reserve(1000).unwrap();
        assert_eq!(small.reserve_for("u", 25).err(), Some(Refusal::Capacity));
        drop(held);
        assert!(small.reserve_for("u", 25).is_ok());
    }

    #[test]
    fn a_reservation_without_an_account_is_counted_for_its_account_once_that_is_known() {
        let limits = limits(8);
        let mut reading = limits.reserve(1000).unwrap();
        let _held = limits.reserve_for("u", ACCOUNT_BODY_BYTES - 999).unwrap();
        assert_eq!(reading.attribute("u").err(), Some(Refusal::Account));
        reading.resize(999).unwrap();
        reading.attribute("u").unwrap();
        assert_eq!(limits.reserve_for("u", 1).err(), Some(Refusal::Account));
        drop(reading);
        assert!(limits.reserve_for("u", 999).is_ok());
    }

    #[test]
    fn the_bound_of_a_parsed_request_counts_containers_and_commas_outside_strings() {
        assert_eq!(parsed_bound(b"{}"), 2 + 512);
        assert_eq!(
            parsed_bound(br#"{"a":[1,2],"b":"[,{"}"#),
            21 + 2 * 512 + 2 * 448
        );
        assert_eq!(parsed_bound(br#""a\",[""#), 7);
    }

    #[test]
    fn meminfo_gives_the_total_and_the_available_memory_in_bytes() {
        let text = "MemTotal:        4037912 kB\nMemFree:  100 kB\nMemAvailable:    3913112 kB\n";
        assert_eq!(
            parse_meminfo(text),
            Some(Memory {
                total: 4_037_912 * 1024,
                available: 3_913_112 * 1024
            })
        );
        assert_eq!(parse_meminfo("MemTotal: 1 kB\n"), None);
        assert_eq!(parse_meminfo("MemTotal: x kB\nMemAvailable: 1 kB\n"), None);
    }
}
