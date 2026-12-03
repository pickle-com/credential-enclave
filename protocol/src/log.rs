//! The credential log: the name and the content of a record, the setting of a delegation as
//! the records of a key state it, and the list of names a node signs for a device.
//!
//! A record is one object of the log store. A record of the family `s` states the setting of
//! the delegation of a key, and a record of the family `e` states what a node did: one call
//! and the events of that call.
//!
//! ```text
//! P              = the first 32 characters of hex(SHA-256(UTF-8("pickle.secure.v4.log-prefix\n" + key_id)))
//!
//! setting record = P + "/s/" + rtime + "." + gen + "." + state + "." + days + "." + body_hash + "." + tag
//! event record   = P + "/e/" + rtime + "." + kinds + "." + body_hash + "." + tag
//!
//! rtime     = 9999999999999 - time_ms, in 13 decimal digits with leading zeros
//! gen       = the generation in decimal, without a leading zero, from 1 to 2^53 - 1
//! state     = "on" or "off"
//! days      = the delegation period in decimal (1 to 30, no leading zero) when state is "on", and "0" when it is "off"
//! kinds     = (kind + "-" + count) joined by "~", in the byte order of the kinds, each kind once
//! kind      = the name of the kind of an event: 1 to 32 characters of a-z, 0-9 and "_"
//! count     = how many events of that kind the record states, in decimal (1 to 128, no leading zero)
//! body_hash = b64u(SHA-256(the bytes of the content of the record))                     (43 characters)
//! front     = the name without its last "." and the tag
//! tag       = b64u(HMAC-SHA256(NK, UTF-8("pickle.secure.v4.log-name\n" + front)))       (43 characters)
//! ```
//!
//! `NK` is the log name key of the key, which is computed from the user key. The user key is
//! held by the devices of the user and by verified nodes only, so an object whose name has the
//! right tag was written by a verified node. A node and a device take no object for a record
//! whose name does not have this form or whose tag does not match, and they do not treat such
//! an object as a problem either.
//!
//! `rtime` stands at the front of a name, so the names of one family of one key, in byte
//! order, begin with the record that was made last. The log store lists names in byte order.
//!
//! A record has no signature of the node that wrote it, no number of that node and no value
//! that points at an earlier record. So a device reads a record after the node that wrote it
//! is gone.

use std::fmt;

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::encoding::{
    b64u, b64u_decode, b64u_decode_array, hex, to_json, verify_detached, Signed,
};
use crate::keys::{hkdf_sha256, key_id, AccountKeys, NodeKeys};
use crate::seal::{
    hpke_open, hpke_receiver_export_hybrid, hpke_seal, hpke_sender_export_hybrid, HYBRID_ENC_BYTES,
    HYBRID_ESEED_BYTES, HYBRID_PUBLIC_BYTES,
};
use crate::secret::Secret;
use crate::{limits, purpose, ProtocolError, VERSION};

/// The family of a record: `s` for the records of the setting, `e` for the records of events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    Settings,
    Events,
}

impl Family {
    /// The letter of the family in a name and in a list: `s` or `e`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Family::Settings => "s",
            Family::Events => "e",
        }
    }

    /// Reads the letter of a family. Any other string is `None`.
    pub fn parse(text: &str) -> Option<Family> {
        match text {
            "s" => Some(Family::Settings),
            "e" => Some(Family::Events),
            _ => None,
        }
    }
}

/// The setting of the delegation of a key: its generation, whether the delegation is on, and
/// the delegation period in days. The period of a setting that is off is 0.
///
/// Two settings are the same when their three values are the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Setting {
    pub gen: u64,
    pub on: bool,
    pub days: u8,
}

impl Setting {
    /// The setting `on` of generation `gen` with a period of `days` days.
    pub const fn on(gen: u64, days: u8) -> Setting {
        Setting {
            gen,
            on: true,
            days,
        }
    }

    /// The setting `off` of generation `gen`.
    pub const fn off(gen: u64) -> Setting {
        Setting {
            gen,
            on: false,
            days: 0,
        }
    }

    /// The word of the state: `on` or `off`.
    pub const fn state(&self) -> &'static str {
        match self.on {
            true => "on",
            false => "off",
        }
    }

    /// True for a setting a record can state: the generation is from 1 to 2^53 - 1, and the
    /// period is from 1 to 30 days when the setting is on and 0 when it is off.
    pub fn is_valid(&self) -> bool {
        (1..=limits::INTEGER_MAX).contains(&self.gen)
            && match self.on {
                true => (1..=limits::PERIOD_DAYS_MAX).contains(&u64::from(self.days)),
                false => self.days == 0,
            }
    }

    /// The setting as a command and a reply carry it: `{"gen":n,"state":"on"|"off","days":n}`.
    pub fn to_value(&self) -> Value {
        serde_json::json!({"gen": self.gen, "state": self.state(), "days": self.days})
    }

    /// Reads a setting from `{"gen":n,"state":"on"|"off","days":n}`. `None` for every other
    /// value and for a setting that is not valid ([`Setting::is_valid`]).
    pub fn from_value(value: &Value) -> Option<Setting> {
        let setting = Setting {
            gen: value.get("gen")?.as_u64()?,
            on: match value.get("state")?.as_str()? {
                "on" => true,
                "off" => false,
                _ => return None,
            },
            days: u8::try_from(value.get("days")?.as_u64()?).ok()?,
        };
        setting.is_valid().then_some(setting)
    }

    /// True when `self` comes before `other` among the settings of a key: its generation is
    /// higher. Of two settings of one generation the one that leaves the user key at a node
    /// for less comes first: off before on, and of two that are on the one with the shorter
    /// period.
    fn comes_before(&self, other: &Setting) -> bool {
        if self.gen != other.gen {
            return self.gen > other.gen;
        }
        match (self.on, other.on) {
            (false, true) => true,
            (true, false) => false,
            (false, false) => false,
            (true, true) => self.days < other.days,
        }
    }
}

/// What the name of a record of the family `s` states: a setting, and the node time at which
/// the record was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SettingRecord {
    pub setting: Setting,
    pub time_ms: u64,
}

/// The setting of the delegation of a key at a time, as its records state it: the result of
/// [`current_setting`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Current {
    pub setting: Setting,
    /// The latest `time_ms` of the records that state the setting that comes first.
    pub last_ms: u64,
}

impl Current {
    /// True when a node that handles a renew command writes the setting again: the setting is
    /// on and its latest record is older than 7 days. The records of a setting that is on are
    /// kept young while the user opens the app, so the setting stays on.
    pub fn is_due_for_renewal(&self, now_ms: u64) -> bool {
        self.setting.on
            && now_ms.saturating_sub(self.last_ms) > limits::SETTING_RENEW_DAYS * limits::DAY_MS
    }
}

/// `P`: the front of the names of the records of a key. It is computed from the `key_id`
/// alone: the id of the account is not part of a name.
pub fn prefix(key_id: &str) -> String {
    let mut hashed = Sha256::new();
    hashed.update(purpose::LOG_PREFIX.as_bytes());
    hashed.update(key_id.as_bytes());
    let mut text = hex(&hashed.finalize());
    text.truncate(32);
    text
}

/// The front of the names of one family of a key: `P + "/" + family + "/"`. A node lists the
/// objects of the log store that begin with it.
pub fn family_prefix(key_id: &str, family: Family) -> String {
    format!("{}/{}/", prefix(key_id), family.as_str())
}

/// `rtime` of a time: `9999999999999 - time_ms` in 13 decimal digits. `None` for a time above
/// 9999999999999.
pub fn rtime(time_ms: u64) -> Option<String> {
    limits::RTIME_MAX
        .checked_sub(time_ms)
        .map(|reversed| format!("{reversed:013}"))
}

/// `body_hash` of the content of a record: `b64u(SHA-256(content))`.
pub fn body_hash(body: &[u8]) -> String {
    b64u(&Sha256::digest(body))
}

/// The HMAC of a name without its tag.
fn name_mac(name_key: &Secret<[u8; 32]>, front: &str) -> Option<Hmac<Sha256>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(name_key.expose_secret()).ok()?;
    mac.update(purpose::LOG_NAME_TAG.as_bytes());
    mac.update(front.as_bytes());
    Some(mac)
}

/// `tag` of a name: `b64u(HMAC-SHA256(NK, UTF-8("pickle.secure.v4.log-name\n" + front)))`,
/// where `front` is the whole name without its last `.` and the tag.
pub fn tag(name_key: &Secret<[u8; 32]>, front: &str) -> String {
    name_mac(name_key, front)
        .map(|mac| b64u(&mac.finalize().into_bytes()))
        .unwrap_or_default()
}

/// True when `tag_text` is the tag of `front` under `name_key`.
fn tag_matches(name_key: &Secret<[u8; 32]>, front: &str, tag_text: &str) -> bool {
    let Ok(stated) = b64u_decode_array::<32>(tag_text) else {
        return false;
    };
    name_mac(name_key, front).is_some_and(|mac| mac.verify_slice(&stated).is_ok())
}

/// True for the name of the kind of an event: 1 to 32 characters of `a` to `z`, `0` to `9`
/// and `_`.
pub fn is_event_kind(text: &str) -> bool {
    (1..=limits::EVENT_KIND_CHARS).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// The name of a record of the family `s` that states `setting`, made at `time_ms`, with the
/// content `body`. A setting that is not valid ([`Setting::is_valid`]) and a time above
/// 9999999999999 are `internal`: a node does not write such a record.
pub fn setting_name(
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    time_ms: u64,
    setting: &Setting,
    body: &[u8],
) -> Result<String, ProtocolError> {
    let rtime = rtime(time_ms).ok_or(ProtocolError::Internal)?;
    if !setting.is_valid() {
        return Err(ProtocolError::Internal);
    }
    let front = format!(
        "{}{rtime}.{}.{}.{}.{}",
        family_prefix(key_id, Family::Settings),
        setting.gen,
        setting.state(),
        setting.days,
        body_hash(body)
    );
    let tag = tag(name_key, &front);
    Ok(format!("{front}.{tag}"))
}

/// The name of a record of the family `e`, made at `time_ms`, with the content `body`.
/// `kinds` states, for each kind of event of the record, how many events of that kind the
/// record states. The function writes the kinds in their byte order.
///
/// `internal` for a kind that is no kind name ([`is_event_kind`]), a kind that occurs twice, a
/// count of 0, no event or more than 128 events in all, and a time above 9999999999999: a node
/// does not write such a record.
pub fn event_name(
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    time_ms: u64,
    kinds: &[(&str, usize)],
    body: &[u8],
) -> Result<String, ProtocolError> {
    let rtime = rtime(time_ms).ok_or(ProtocolError::Internal)?;
    let mut sorted: Vec<(&str, usize)> = kinds.to_vec();
    sorted.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
    let distinct = sorted.windows(2).all(|pair| match pair {
        [left, right] => left.0 != right.0,
        _ => true,
    });
    let events: usize = sorted.iter().map(|(_, count)| *count).sum();
    if !distinct
        || !(1..=limits::RECORD_EVENTS).contains(&events)
        || sorted
            .iter()
            .any(|(kind, count)| !is_event_kind(kind) || *count == 0)
    {
        return Err(ProtocolError::Internal);
    }
    let kinds: Vec<String> = sorted
        .iter()
        .map(|(kind, count)| format!("{kind}-{count}"))
        .collect();
    let front = format!(
        "{}{rtime}.{}.{}",
        family_prefix(key_id, Family::Events),
        kinds.join("~"),
        body_hash(body)
    );
    let tag = tag(name_key, &front);
    Ok(format!("{front}.{tag}"))
}

/// Reads a decimal number without a leading zero (a lone `0` is one).
fn decimal(text: &str) -> Option<u64> {
    let digits = text.as_bytes();
    let plain = (1..=16).contains(&digits.len())
        && digits.iter().all(u8::is_ascii_digit)
        && (digits.len() == 1 || digits.first() != Some(&b'0'));
    if !plain {
        return None;
    }
    text.parse::<u64>().ok()
}

/// Reads `rtime` (13 decimal digits) as the time it states.
fn time_of_rtime(text: &str) -> Option<u64> {
    if text.len() != 13 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    limits::RTIME_MAX.checked_sub(text.parse::<u64>().ok()?)
}

/// True for the text of a `body_hash`: the base64url of 32 bytes.
fn is_body_hash(text: &str) -> bool {
    b64u_decode_array::<32>(text).is_ok()
}

/// The part of a name behind `P + "/" + family + "/"`. `None` for a name that does not begin
/// with the front of that family of that key.
pub fn name_tail<'a>(key_id: &str, family: Family, name: &'a str) -> Option<&'a str> {
    name.strip_prefix(family_prefix(key_id, family).as_str())
}

/// Reads the name of a record of the family `s` of a key: the name has the form of such a
/// name and its tag matches. Every other name is `None`: it is the name of no record.
pub fn read_setting_name(
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    name: &str,
) -> Option<SettingRecord> {
    let tail = name_tail(key_id, Family::Settings, name)?;
    let (front, tag_text) = name.rsplit_once('.')?;
    let parts: Vec<&str> = tail.split('.').collect();
    let [rtime, gen, state, days, hash, _] = parts.as_slice() else {
        return None;
    };
    let time_ms = time_of_rtime(rtime)?;
    let setting = Setting {
        gen: decimal(gen)?,
        on: match *state {
            "on" => true,
            "off" => false,
            _ => return None,
        },
        days: u8::try_from(decimal(days)?).ok()?,
    };
    if !setting.is_valid() || !is_body_hash(hash) || !tag_matches(name_key, front, tag_text) {
        return None;
    }
    Some(SettingRecord { setting, time_ms })
}

/// The records of the family `s` of a key among `names`: for every name that is the name of
/// such a record ([`read_setting_name`]), what it states. A name that occurs twice counts
/// once.
pub fn setting_records<'a>(
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    names: impl IntoIterator<Item = &'a str>,
) -> Vec<SettingRecord> {
    let mut seen = std::collections::BTreeSet::new();
    names
        .into_iter()
        .filter(|name| seen.insert(*name))
        .filter_map(|name| read_setting_name(key_id, name_key, name))
        .collect()
}

/// The setting that comes first among `records`: the one of the highest generation, and of
/// several of that generation the one that leaves the user key at a node for less (off before
/// on, and of two that are on the one with the shorter period). `None` without a record.
pub fn top_setting(records: &[SettingRecord]) -> Option<Setting> {
    let mut top: Option<Setting> = None;
    for record in records {
        if top.is_none_or(|top| record.setting.comes_before(&top)) {
            top = Some(record.setting);
        }
    }
    top
}

/// The setting of the delegation of a key at the time `now_ms`, from the records of its family
/// `s`. `records` is every such record of the key: the names were read to their end.
///
/// 1. Without a record the result is `None`: the key has no setting, and its delegation is
///    treated as off.
/// 2. `top` is the setting that comes first ([`top_setting`]).
/// 3. `last_ms` is the latest `time_ms` of the records whose setting is `top`.
/// 4. When `top` is on and `now_ms - last_ms` is 364 days or more, the result is the setting
///    off of the generation of `top`: a record of `on` no longer counts as `on` from one day
///    before its retention ends. A record of `off` counts until its retention ends.
/// 5. Otherwise the result is `top`.
///
/// `now_ms` is the node time for a node. For a device it is the time the node that signed the
/// list wrote into it: the clock of a device is not used.
pub fn current_setting(records: &[SettingRecord], now_ms: u64) -> Option<Current> {
    let top = top_setting(records)?;
    let last_ms = records
        .iter()
        .filter(|record| record.setting == top)
        .map(|record| record.time_ms)
        .max()?;
    let lapsed =
        top.on && now_ms.saturating_sub(last_ms) >= limits::SETTING_ON_DAYS * limits::DAY_MS;
    Some(Current {
        setting: match lapsed {
            true => Setting::off(top.gen),
            false => top,
        },
        last_ms,
    })
}

/// What the name of a record of the family `e` states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventRecord {
    /// The node time at which the record was made.
    pub time_ms: u64,
    /// The kinds of the events of the record, in their byte order, with the number of events
    /// of each.
    pub kinds: Vec<(String, u32)>,
    /// `b64u(SHA-256(content))`.
    pub body_hash: String,
}

/// Reads the name of a record of the family `e` of a key: the name has the form of such a
/// name and its tag matches. Every other name is `None`: it is the name of no record.
///
/// A device reads the names with this function and knows from a name alone when how many
/// events of which kind took place, whether or not it receives the content.
pub fn read_event_name(
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    name: &str,
) -> Option<EventRecord> {
    let tail = name_tail(key_id, Family::Events, name)?;
    let (front, tag_text) = name.rsplit_once('.')?;
    let parts: Vec<&str> = tail.split('.').collect();
    let [rtime, kinds_text, hash, _] = parts.as_slice() else {
        return None;
    };
    let time_ms = time_of_rtime(rtime)?;
    let mut kinds: Vec<(String, u32)> = Vec::new();
    let mut events = 0u64;
    for item in kinds_text.split('~') {
        let (kind, count) = item.rsplit_once('-')?;
        let count = decimal(count).filter(|count| (1..=128).contains(count))?;
        let in_order = kinds
            .last()
            .is_none_or(|(last, _)| last.as_bytes() < kind.as_bytes());
        if !is_event_kind(kind) || !in_order {
            return None;
        }
        events += count;
        kinds.push((kind.to_string(), count as u32));
    }
    if events > limits::RECORD_EVENTS as u64
        || !is_body_hash(hash)
        || !tag_matches(name_key, front, tag_text)
    {
        return None;
    }
    Some(EventRecord {
        time_ms,
        kinds,
        body_hash: (*hash).to_string(),
    })
}

/// The time the tail of a name states with its `rtime`, when the tail begins with 13 decimal
/// digits and a `.`. A node that lists names for a device ends the range of a request with
/// `until_ms` at the first name whose time is earlier than `until_ms`. A tail whose `rtime`
/// cannot be read ends no range.
pub fn tail_time_ms(tail: &str) -> Option<u64> {
    let (rtime, _) = tail.split_once('.')?;
    time_of_rtime(rtime)
}

/// True when the tail of a name lies behind the end of the range of a list request with
/// `until_ms`: `until_ms` is not 0, and the tail states a time earlier than it.
pub fn is_past_until(tail: &str, until_ms: u64) -> bool {
    until_ms != 0 && tail_time_ms(tail).is_some_and(|time_ms| time_ms < until_ms)
}

/// The plaintext of the content of a record: `UTF-8(JSON {"v":4,"events":[event, ...]})`. No
/// event and more than 128 events are `internal`.
fn body_plaintext(events: &[Value]) -> Result<Vec<u8>, ProtocolError> {
    if !(1..=limits::RECORD_EVENTS).contains(&events.len()) {
        return Err(ProtocolError::Internal);
    }
    Ok(to_json(
        &serde_json::json!({"v": VERSION, "events": events}),
    ))
}

/// The content of a record in its classical form: the events, encrypted for the log decryption
/// key of the key.
///
/// ```text
/// plaintext = UTF-8(JSON {"v":4,"events":[event, ...]})
/// content   = enc (32 bytes) || ct
///             HPKE seal: recipient = the log decryption public key log_pk,
///                        info = UTF-8("pickle.secure.v4.log-body"), aad = no bytes
/// ```
///
/// An event is a JSON object with `t` (the name of its kind) and `time_ms`. `random` is 32
/// fresh random bytes. No event, more than 128 events and a `log_pk` HPKE cannot seal to are
/// `internal`, and a content of more than 1,048,576 bytes is `too_large`: a node does not
/// write such a record.
///
/// A node writes this form for a key whose delegation has no log sealer ([`LogSealer`]).
pub fn seal_body(
    log_pk: &[u8; 32],
    events: &[Value],
    random: &[u8; 32],
) -> Result<Vec<u8>, ProtocolError> {
    let plaintext = body_plaintext(events)?;
    let (enc, ct) = hpke_seal(
        log_pk,
        purpose::LOG_BODY.as_bytes(),
        &[],
        &plaintext,
        random,
    )
    .map_err(|_| ProtocolError::Internal)?;
    let mut body = Vec::with_capacity(enc.len() + ct.len());
    body.extend_from_slice(&enc);
    body.extend_from_slice(&ct);
    if body.len() > limits::RECORD_BODY_BYTES {
        return Err(ProtocolError::TooLarge);
    }
    Ok(body)
}

/// The bytes of the salt of the content of a record in its hybrid form.
pub const BODY_SALT_BYTES: usize = 16;

/// The bytes at the front of the content of a record in its hybrid form: 32 zero bytes. The
/// content of the classical form begins with the 32 bytes of an X25519 public key, and no
/// sender makes one that is all zero.
const HYBRID_BODY_MARK: [u8; 32] = [0u8; 32];

/// The cipher of the content of one record of a log sealer: ChaCha20-Poly1305 under the record
/// key `HKDF-SHA256(ikm = body_secret, salt = salt, info = "pickle.secure.v4.log-body-key", 32)`.
/// A record key seals one content, with the nonce of 12 zero bytes and no AAD.
fn body_cipher(body_secret: &[u8; 32], salt: &[u8]) -> ChaCha20Poly1305 {
    use chacha20poly1305::{Key, KeyInit};
    let key = hkdf_sha256(body_secret, salt, purpose::LOG_BODY_KEY);
    ChaCha20Poly1305::new(Key::from_slice(key.as_slice()))
}

/// A log sealer: what a node holds to seal the contents of the records of a key to the hybrid
/// log public key of its account.
///
/// ```text
/// enc, context = HPKE SetupBaseS(recipient = log_hybrid_pk, info = UTF-8("pickle.secure.v4.log-body"))
///                with the KEM of the hybrid seal
/// body_secret  = context.Export(UTF-8("pickle.secure.v4.log-body-secret"), 32)
/// ```
///
/// A node makes a sealer once from the `log_hybrid_pk` of a command and keeps `enc` (1,120
/// bytes) and `body_secret` (32 bytes). It does not keep the public key. Every content it
/// seals with the sealer has the hybrid form:
///
/// ```text
/// record key = HKDF-SHA256(ikm = body_secret, salt = salt, info = "pickle.secure.v4.log-body-key", 32)
/// content    = 32 zero bytes || enc (1,120 bytes) || salt (16 bytes) || ct
///              ct = ChaCha20-Poly1305(record key, nonce = 12 zero bytes, aad = no bytes, plaintext)
/// ```
///
/// `salt` is 16 fresh random bytes for every content, so no two contents share a record key,
/// also when two nodes hold the same sealer. A device opens the HPKE receiver of `enc` once
/// with the hybrid log decryption key, exports `body_secret`, and opens every content that
/// carries that `enc` with it.
///
/// One encapsulation serves many contents, so `body_secret` is in the memory of the node for
/// as long as the sealer is. Whoever reads the memory of a node reads the contents that were
/// sealed with the sealers it holds then. The classical form has no such value: its key is
/// made for one content and dropped.
#[derive(Clone)]
pub struct LogSealer {
    enc: Box<[u8; HYBRID_ENC_BYTES]>,
    body_secret: Secret<[u8; 32]>,
}

impl LogSealer {
    /// Makes a sealer for the hybrid log public key `log_hybrid_pk`. `eseed` is 64 fresh
    /// random bytes: the randomness of the one encapsulation. A key no hybrid seal can be made
    /// for is `invalid_request`.
    pub fn new(
        log_hybrid_pk: &[u8; HYBRID_PUBLIC_BYTES],
        eseed: &[u8; HYBRID_ESEED_BYTES],
    ) -> Result<LogSealer, ProtocolError> {
        let (enc, body_secret) = hpke_sender_export_hybrid(
            log_hybrid_pk,
            purpose::LOG_BODY.as_bytes(),
            purpose::LOG_BODY_SECRET.as_bytes(),
            eseed,
        )?;
        Ok(LogSealer {
            enc: Box::new(enc),
            body_secret: Secret::new(*body_secret),
        })
    }

    /// The sealer of the two values a delegation transfer carries for it (`log_sender`).
    pub fn from_parts(
        enc: Box<[u8; HYBRID_ENC_BYTES]>,
        body_secret: Secret<[u8; 32]>,
    ) -> LogSealer {
        LogSealer { enc, body_secret }
    }

    /// `enc` of the sealer: 1,120 bytes, no secret. Every content of the sealer carries it.
    pub fn enc(&self) -> &[u8; HYBRID_ENC_BYTES] {
        &self.enc
    }

    /// `body_secret` of the sealer. It leaves a node inside the seal of a delegation transfer
    /// only.
    pub fn body_secret(&self) -> &Secret<[u8; 32]> {
        &self.body_secret
    }

    /// The content of a record in its hybrid form, sealed with this sealer. `salt` is 16
    /// fresh random bytes. No event and more than 128 events are `internal`, and a content of
    /// more than 1,048,576 bytes is `too_large`: a node does not write such a record.
    pub fn seal_body(
        &self,
        events: &[Value],
        salt: &[u8; BODY_SALT_BYTES],
    ) -> Result<Vec<u8>, ProtocolError> {
        let plaintext = body_plaintext(events)?;
        let ct = body_cipher(self.body_secret.expose_secret(), salt)
            .encrypt(&Nonce::default(), plaintext.as_slice())
            .map_err(|_| ProtocolError::Internal)?;
        let mut body = Vec::with_capacity(
            HYBRID_BODY_MARK.len() + HYBRID_ENC_BYTES + BODY_SALT_BYTES + ct.len(),
        );
        body.extend_from_slice(&HYBRID_BODY_MARK);
        body.extend_from_slice(self.enc.as_slice());
        body.extend_from_slice(salt);
        body.extend_from_slice(&ct);
        if body.len() > limits::RECORD_BODY_BYTES {
            return Err(ProtocolError::TooLarge);
        }
        Ok(body)
    }
}

impl fmt::Debug for LogSealer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LogSealer(..)")
    }
}

/// The plaintext of a content in its hybrid form, behind its 32 zero bytes: `enc`, `salt` and
/// `ct`, opened with the hybrid log decryption key of `account`.
fn open_hybrid_body(
    account: &AccountKeys,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let (enc, rest) = sealed
        .split_at_checked(HYBRID_ENC_BYTES)
        .ok_or(ProtocolError::OpenFailed)?;
    let (salt, ct) = rest
        .split_at_checked(BODY_SALT_BYTES)
        .ok_or(ProtocolError::OpenFailed)?;
    let body_secret = hpke_receiver_export_hybrid(
        account.log_hybrid_private(),
        enc,
        purpose::LOG_BODY.as_bytes(),
        purpose::LOG_BODY_SECRET.as_bytes(),
    )?;
    body_cipher(&body_secret, salt)
        .decrypt(&Nonce::default(), ct)
        .map(Zeroizing::new)
        .map_err(|_| ProtocolError::OpenFailed)
}

/// Opens the content of a record with the log decryption keys of `account` and returns its
/// events. A content that begins with 32 zero bytes has the hybrid form ([`LogSealer`]) and
/// opens with the hybrid log decryption key, and every other content has the classical form
/// ([`seal_body`]) and opens with the X25519 log decryption key.
///
/// A device does this after it compared the SHA-256 of the content with the `body_hash` of the
/// name. A content that does not open is `open_failed`, a plaintext of another `v` is
/// `unsupported_version`, and a plaintext without an array `events` of objects is
/// `invalid_request`.
///
/// A reader passes over the keys of an event it does not know, and shows an event of a kind it
/// does not know by the name of its kind and its time.
pub fn open_body(account: &AccountKeys, body: &[u8]) -> Result<Vec<Value>, ProtocolError> {
    if body.len() > limits::RECORD_BODY_BYTES {
        return Err(ProtocolError::OpenFailed);
    }
    let (front, rest) = body.split_at_checked(32).ok_or(ProtocolError::OpenFailed)?;
    let plaintext = match front == HYBRID_BODY_MARK {
        true => open_hybrid_body(account, rest)?,
        false => hpke_open(
            account.log_private(),
            front,
            purpose::LOG_BODY.as_bytes(),
            &[],
            rest,
        )?,
    };
    let value: Value =
        serde_json::from_slice(&plaintext).map_err(|_| ProtocolError::InvalidRequest)?;
    if !value.is_object() {
        return Err(ProtocolError::InvalidRequest);
    }
    if value.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let events = value
        .get("events")
        .and_then(Value::as_array)
        .filter(|events| events.iter().all(Value::is_object))
        .ok_or(ProtocolError::InvalidRequest)?;
    Ok(events.clone())
}

/// The request of a device to list the names of the records of a key, as a node verified it.
///
/// ```text
/// body = UTF-8(JSON {"v":4,"type":"list_request","nonce":"<b64u of 16 to 64 random bytes>",
///                    "sign_pk":"...","family":"s"|"e","after":"...","until_ms":n,"max_names":n,
///                    "sift":true|false})
/// sig  = Ed25519(account signing key, "pickle.secure.v4.list-request\n" || body)
/// ```
///
/// The request is one for a `key_id`, not for an account: the node computes the bucket and the
/// front of the names from `sign_pk`. `sift` may be absent, which is `false`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListRequest {
    /// The nonce of the device, as the request carries it. The node writes it into the list.
    pub nonce: String,
    /// The account signing public key that signed the request.
    pub sign_pk: [u8; 32],
    pub family: Family,
    /// The tail of the name behind which the range begins, or the empty string.
    pub after: String,
    /// When not 0, the range ends in front of the first record that was made before this
    /// time.
    pub until_ms: u64,
    /// Most names the device asks for: 1 to 5,000.
    pub max_names: u64,
    /// Whether the device asks for the names of records only: a node that holds the
    /// delegation of the key then passes over every name whose tag does not match.
    pub sift: bool,
}

impl ListRequest {
    /// The `key_id` of the key that signed the request.
    pub fn key_id(&self) -> String {
        key_id(&self.sign_pk)
    }
}

#[derive(Serialize)]
struct ListRequestBody<'a> {
    v: u64,
    #[serde(rename = "type")]
    kind: &'static str,
    nonce: &'a str,
    sign_pk: String,
    family: &'static str,
    after: &'a str,
    until_ms: u64,
    max_names: u64,
    sift: bool,
}

/// Signs a list request with the account signing key, as the secure program does on the
/// device.
pub fn list_request(
    account: &AccountKeys,
    nonce: &[u8],
    family: Family,
    after: &str,
    until_ms: u64,
    max_names: u64,
    sift: bool,
) -> Signed {
    let body = to_json(&ListRequestBody {
        v: VERSION,
        kind: "list_request",
        nonce: &b64u(nonce),
        sign_pk: b64u(&account.sign_pk()),
        family: family.as_str(),
        after,
        until_ms,
        max_names,
        sift,
    });
    account.sign(purpose::LIST_REQUEST, &body)
}

/// Longest `after` of a list request, in bytes: the longest name of an object of Amazon S3.
/// `after` may be any text of that length. A device reads on behind the `scanned` of a list,
/// and that is the tail of a name whoever can write to the bucket chose.
const AFTER_BYTES: usize = 1_024;

/// Verifies a list request (`{"body": "...", "sig": "..."}`) and reads it.
///
/// | Check | Failure |
/// | --- | --- |
/// | the value is an object with the base64url texts `body` and `sig`, and `body` is a JSON object with a `sign_pk` of 32 bytes | `invalid_request` |
/// | `sig` is the signature of `sign_pk` over the body bytes as carried | `bad_signature` |
/// | `v` is 4 | `unsupported_version` |
/// | `type` is `list_request`, `nonce` is the base64url of 16 to 64 bytes, `family` is `s` or `e`, `after` is a text of at most 1,024 bytes, `until_ms` is an integer, `max_names` is an integer from 1 to 5,000, `sift` is absent or a boolean | `invalid_request` |
pub fn open_list_request(request: &Value) -> Result<ListRequest, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    let signed = Signed::from_value(request)?;
    let body_bytes = b64u_decode(&signed.body)?;
    let signature = b64u_decode(&signed.sig)?;
    let body: Value = serde_json::from_slice(&body_bytes).map_err(|_| INVALID)?;
    let text = |key: &str| body.get(key).and_then(Value::as_str).ok_or(INVALID);
    let number = |key: &str| {
        body.get(key)
            .and_then(Value::as_u64)
            .filter(|number| *number <= limits::INTEGER_MAX)
            .ok_or(INVALID)
    };
    if !body.is_object() {
        return Err(INVALID);
    }
    let sign_pk: [u8; 32] = b64u_decode_array(text("sign_pk")?)?;
    verify_detached(&sign_pk, purpose::LIST_REQUEST, &body_bytes, &signature)?;
    if body.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let nonce = text("nonce")?;
    let nonce_bytes = b64u_decode(nonce)?.len();
    let after = text("after")?;
    let max_names = number("max_names")?;
    let sift = match body.get("sift") {
        None => false,
        Some(sift) => sift.as_bool().ok_or(INVALID)?,
    };
    if text("type")? != "list_request"
        || !(limits::NONCE_BYTES_MIN..=limits::NONCE_BYTES_MAX).contains(&nonce_bytes)
        || after.len() > AFTER_BYTES
        || !(1..=limits::LIST_NAMES_MAX).contains(&max_names)
    {
        return Err(INVALID);
    }
    Ok(ListRequest {
        nonce: nonce.to_string(),
        sign_pk,
        family: Family::parse(text("family")?).ok_or(INVALID)?,
        after: after.to_string(),
        until_ms: number("until_ms")?,
        max_names,
        sift,
    })
}

/// The body of the list a node signs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListBody {
    pub v: u64,
    #[serde(rename = "type")]
    pub kind: String,
    /// The identifier of the node that read the names.
    pub node: String,
    /// The nonce of the request.
    pub nonce: String,
    pub key_id: String,
    pub family: String,
    pub after: String,
    pub until_ms: u64,
    /// The tails of the names the node read in the range, in byte order, each once. With
    /// `sifted`, those of them whose tag matches under the log name key of the key.
    pub names: Vec<String>,
    /// Whether the node read to the end of the range.
    pub complete: bool,
    /// The tail of the last name of the range the node came to, whether it is among `names`
    /// or not; the `after` of the request when the node came to none. Every name of the
    /// range up to it was read, and a device reads on behind it when `complete` is false. A
    /// list of a node that does not state it is read on behind the last of `names`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scanned: Option<String>,
    /// Whether the node left out the names that are no record of the key: the request asked
    /// for it, and the node holds the delegation of the key and with it the log name key.
    #[serde(default)]
    pub sifted: bool,
    /// The node time at which the node finished reading.
    pub time_ms: u64,
}

/// What a node read for a list: the tails of the names, whether the range was read to its
/// end, the tail the reading came to, and whether the names that are no record were left out.
pub struct Listed<'a> {
    pub names: &'a [String],
    pub complete: bool,
    pub scanned: &'a str,
    pub sifted: bool,
}

/// Signs the list of the names a node read from the log store for `request`.
///
/// ```text
/// body      = UTF-8(JSON {"v":4,"type":"list","node":"<node>","nonce":"<the nonce of the device>",
///                         "key_id":"...","family":"s"|"e","after":"...","until_ms":n,
///                         "names":["<tail of a name>", ...],"complete":true|false,
///                         "scanned":"<tail of a name>","sifted":true|false,"time_ms":n})
/// statement = {"body": b64u(body), "sig": b64u(Ed25519(node signing key, "pickle.secure.v4.statement\n" || body))}
/// ```
///
/// `names` are the tails of the names the node read in the range. The function writes them in
/// byte order and each once. A node without the delegation of the key signs this list as
/// well. Such a node has no log name key and writes every name it read, and the device tells
/// the records from the other objects. A node that holds the delegation leaves the names that
/// are no record of the key out when the request asks for it, and states so with `sifted`:
/// whoever can write to the bucket can put objects among the records of a key, and a list
/// that carries them shows the device fewer records with every such object.
pub fn list_statement(
    keys: &NodeKeys,
    request: &ListRequest,
    listed: &Listed<'_>,
    time_ms: u64,
) -> Signed {
    let mut names: Vec<String> = listed.names.to_vec();
    names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    names.dedup();
    let body = to_json(&ListBody {
        v: VERSION,
        kind: "list".to_string(),
        node: keys.node(),
        nonce: request.nonce.clone(),
        key_id: request.key_id(),
        family: request.family.as_str().to_string(),
        after: request.after.clone(),
        until_ms: request.until_ms,
        names,
        complete: listed.complete,
        scanned: Some(listed.scanned.to_string()),
        sifted: listed.sifted,
        time_ms,
    });
    keys.sign(purpose::STATEMENT, &body)
}

/// Verifies the list a node signed, as the secure program does on the device: the signature is
/// the one of the node signing key `node_sign_public` of a node the device verified, and the
/// body is a list. The device then compares `nonce` with the nonce it sent, and `key_id`,
/// `family`, `after` and `until_ms` with what it asked for. A signature that does not verify is
/// `bad_signature`, a body of another `v` is `unsupported_version`, and every other body is
/// `invalid_request`.
pub fn open_list_statement(
    node_sign_public: &[u8; 32],
    statement: &Signed,
) -> Result<ListBody, ProtocolError> {
    let body = crate::encoding::verify(node_sign_public, purpose::STATEMENT, statement)?;
    let value: Value = serde_json::from_slice(&body).map_err(|_| ProtocolError::InvalidRequest)?;
    if value.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let list: ListBody =
        serde_json::from_value(value).map_err(|_| ProtocolError::InvalidRequest)?;
    if list.kind != "list" || list.node != b64u(node_sign_public) {
        return Err(ProtocolError::InvalidRequest);
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::b64u_decode_array;

    const KEY_ID: &str = "7d611cd02ac17c7e";
    const DAY: u64 = limits::DAY_MS;

    fn name_key() -> Secret<[u8; 32]> {
        Secret::new(b64u_decode_array("KcCw6llWmt0jFEUf7HrySB2PTPUgj2sJhWkvG01bcM0").unwrap())
    }

    #[test]
    fn the_names_of_the_reference_computation() {
        // The values of the design, computed by its Python reference for this key.
        assert_eq!(prefix(KEY_ID), "28bdf776427b93df873984a6eaf647e6");
        assert_eq!(
            setting_name(
                KEY_ID,
                &name_key(),
                1_794_555_525_999,
                &Setting::on(4_503_599_627_370_001, 30),
                b"body"
            )
            .unwrap(),
            concat!(
                "28bdf776427b93df873984a6eaf647e6/s/8205444474000.4503599627370001.on.30.",
                "Iw2DWNyOiJC0xY3utikS7i8gNXrpKlzIYbmOaP4xrLU.",
                "E3DdDzxrziUpC3rKuVHk-eDIxrTJvLflcQzB8-_QVvQ"
            )
        );
        assert_eq!(
            event_name(
                KEY_ID,
                &name_key(),
                1_794_555_527_999,
                &[("token_refresh", 1), ("provider_request", 3)],
                b"body"
            )
            .unwrap(),
            concat!(
                "28bdf776427b93df873984a6eaf647e6/e/8205444472000.provider_request-3~token_refresh-1.",
                "Iw2DWNyOiJC0xY3utikS7i8gNXrpKlzIYbmOaP4xrLU.",
                "8kVyDFT_rU7LN-D3KCy08sYVYQdpn76WjInz-jQwYkU"
            )
        );
    }

    #[test]
    fn a_name_is_read_back_and_a_name_of_another_form_or_tag_is_no_record() {
        let key = name_key();
        let setting = Setting::on(7, 30);
        let name = setting_name(KEY_ID, &key, 1_800_000_000_000, &setting, b"x").unwrap();
        assert_eq!(
            read_setting_name(KEY_ID, &key, &name),
            Some(SettingRecord {
                setting,
                time_ms: 1_800_000_000_000
            })
        );
        let off = setting_name(KEY_ID, &key, 5, &Setting::off(8), b"x").unwrap();
        assert_eq!(
            read_setting_name(KEY_ID, &key, &off).map(|record| record.setting),
            Some(Setting::off(8))
        );
        // Another key, another tag, and a name of another family or key.
        assert_eq!(
            read_setting_name(KEY_ID, &Secret::new([1u8; 32]), &name),
            None
        );
        let mut other_tag = name.clone();
        other_tag.pop();
        other_tag.push('A');
        assert_eq!(read_setting_name(KEY_ID, &key, &other_tag), None);
        assert_eq!(read_setting_name("0000000000000000", &key, &name), None);
        assert_eq!(read_event_name(KEY_ID, &key, &name), None);
        // A name with a valid tag over a front of another form is no record either.
        let forged = |tail: &str| {
            let front = format!("{}{tail}", family_prefix(KEY_ID, Family::Settings));
            format!("{front}.{}", tag(&key, &front))
        };
        let hash = body_hash(b"x");
        for tail in [
            format!("8199999999999.7.on.31.{hash}"),
            format!("8199999999999.7.on.0.{hash}"),
            format!("8199999999999.7.off.1.{hash}"),
            format!("8199999999999.07.on.30.{hash}"),
            format!("8199999999999.0.on.30.{hash}"),
            format!("8199999999999.9007199254740992.on.30.{hash}"),
            format!("819999999999.7.on.30.{hash}"),
            format!("8199999999999.7.maybe.30.{hash}"),
            format!("8199999999999.7.on.30.{}", &hash[..42]),
            format!("8199999999999.7.on.30.{hash}.extra"),
        ] {
            assert_eq!(
                read_setting_name(KEY_ID, &key, &forged(&tail)),
                None,
                "{tail}"
            );
        }
        assert!(read_setting_name(
            KEY_ID,
            &key,
            &forged(&format!("8199999999999.9007199254740991.on.1.{hash}"))
        )
        .is_some());

        let events = event_name(KEY_ID, &key, 9, &[("b", 2), ("a_1", 126)], b"y").unwrap();
        assert_eq!(
            read_event_name(KEY_ID, &key, &events),
            Some(EventRecord {
                time_ms: 9,
                kinds: vec![("a_1".to_string(), 126), ("b".to_string(), 2)],
                body_hash: body_hash(b"y"),
            })
        );
        let refused: [&[(&str, usize)]; 7] = [
            &[("a", 129)],
            &[("a", 100), ("b", 29)],
            &[("a", 0)],
            &[("A", 1)],
            &[("a-b", 1)],
            &[("a", 1), ("a", 1)],
            &[],
        ];
        for kinds in refused {
            assert_eq!(
                event_name(KEY_ID, &key, 9, kinds, b"y"),
                Err(ProtocolError::Internal)
            );
        }
        let forged_event = |tail: &str| {
            let front = format!("{}{tail}", family_prefix(KEY_ID, Family::Events));
            format!("{front}.{}", tag(&key, &front))
        };
        for tail in [
            format!("9999999999990.b-1~a-1.{hash}"),
            format!("9999999999990.a-1~a-1.{hash}"),
            format!("9999999999990.a-01.{hash}"),
            format!("9999999999990.a-129.{hash}"),
            format!("9999999999990.a-100~b-29.{hash}"),
            format!("9999999999990.a.{hash}"),
        ] {
            assert_eq!(
                read_event_name(KEY_ID, &key, &forged_event(&tail)),
                None,
                "{tail}"
            );
        }
    }

    fn record(gen: u64, on: bool, days: u8, time_ms: u64) -> SettingRecord {
        SettingRecord {
            setting: Setting { gen, on, days },
            time_ms,
        }
    }

    #[test]
    fn the_setting_of_a_key_is_the_one_that_leaves_the_key_at_a_node_for_less() {
        let now = 1_000 * DAY;
        assert_eq!(current_setting(&[], now), None);
        // The highest generation comes first.
        let records = [
            record(3, true, 30, now - 5 * DAY),
            record(4, false, 0, now - DAY),
        ];
        assert_eq!(
            current_setting(&records, now),
            Some(Current {
                setting: Setting::off(4),
                last_ms: now - DAY
            })
        );
        // Of one generation: off before on.
        let records = [record(5, true, 30, now), record(5, false, 0, now - DAY)];
        assert_eq!(
            current_setting(&records, now).unwrap().setting,
            Setting::off(5)
        );
        // Of one generation, both on: the shorter period.
        let records = [record(5, true, 30, now), record(5, true, 7, now - DAY)];
        assert_eq!(
            current_setting(&records, now),
            Some(Current {
                setting: Setting::on(5, 7),
                last_ms: now - DAY
            })
        );
        // The latest record of the same setting gives last_ms.
        let records = [
            record(5, true, 7, now - 400 * DAY),
            record(5, true, 7, now - 3 * DAY),
            record(5, true, 30, now),
        ];
        assert_eq!(
            current_setting(&records, now),
            Some(Current {
                setting: Setting::on(5, 7),
                last_ms: now - 3 * DAY
            })
        );
        assert_eq!(top_setting(&records), Some(Setting::on(5, 7)));
    }

    #[test]
    fn a_record_of_on_counts_for_364_days_and_a_record_of_off_until_it_is_gone() {
        let made = 10 * DAY;
        let on = [record(9, true, 30, made)];
        assert_eq!(
            current_setting(&on, made + 364 * DAY - 1).unwrap().setting,
            Setting::on(9, 30)
        );
        assert_eq!(
            current_setting(&on, made + 364 * DAY),
            Some(Current {
                setting: Setting::off(9),
                last_ms: made
            })
        );
        let off = [record(9, false, 0, made)];
        assert_eq!(
            current_setting(&off, made + 365 * DAY).unwrap().setting,
            Setting::off(9)
        );
        // A clock of a reader behind the time of the record does not lapse a setting.
        assert_eq!(
            current_setting(&on, made - DAY).unwrap().setting,
            Setting::on(9, 30)
        );
        // Renewal: on, and the latest record older than 7 days.
        let current = current_setting(&on, made + 7 * DAY).unwrap();
        assert!(!current.is_due_for_renewal(made + 7 * DAY));
        assert!(current.is_due_for_renewal(made + 7 * DAY + 1));
        assert!(!current_setting(&off, made + 30 * DAY)
            .unwrap()
            .is_due_for_renewal(made + 30 * DAY));
    }

    #[test]
    fn the_setting_records_of_a_key_are_the_names_with_its_form_and_its_tag() {
        let key = name_key();
        let names = [
            setting_name(KEY_ID, &key, 100, &Setting::on(2, 30), b"a").unwrap(),
            setting_name(KEY_ID, &key, 200, &Setting::off(3), b"b").unwrap(),
            // Written by whoever can write to the bucket: no tag of this key.
            setting_name(
                KEY_ID,
                &Secret::new([7u8; 32]),
                300,
                &Setting::on(9, 30),
                b"c",
            )
            .unwrap(),
            format!("{}garbage", family_prefix(KEY_ID, Family::Settings)),
            event_name(KEY_ID, &key, 100, &[("a", 1)], b"a").unwrap(),
        ];
        let mut listed: Vec<&str> = names.iter().map(String::as_str).collect();
        listed.push(names[0].as_str());
        let records = setting_records(KEY_ID, &key, listed);
        assert_eq!(
            records,
            vec![record(2, true, 30, 100), record(3, false, 0, 200)]
        );
        assert_eq!(
            current_setting(&records, 300).unwrap().setting,
            Setting::off(3)
        );
    }

    #[test]
    fn the_content_of_a_record_opens_with_the_log_decryption_key_only() {
        let account = AccountKeys::derive(&[0x33; 32]);
        let events = vec![
            serde_json::json!({"t": "provider_request", "time_ms": 5, "host": "h"}),
            serde_json::json!({"t": "later_kind", "time_ms": 6}),
        ];
        let body = seal_body(&account.log_pk(), &events, &[9u8; 32]).unwrap();
        assert_eq!(open_body(&account, &body).unwrap(), events);
        let other = AccountKeys::derive(&[0x34; 32]);
        assert_eq!(open_body(&other, &body), Err(ProtocolError::OpenFailed));
        assert_eq!(
            seal_body(&account.log_pk(), &[], &[9u8; 32]),
            Err(ProtocolError::Internal)
        );
        let many = vec![serde_json::json!({"t": "a", "time_ms": 1}); 129];
        assert_eq!(
            seal_body(&account.log_pk(), &many, &[9u8; 32]),
            Err(ProtocolError::Internal)
        );
        let long = vec![serde_json::json!({"t": "a", "time_ms": 1, "x": "y".repeat(1_048_576)})];
        assert_eq!(
            seal_body(&account.log_pk(), &long, &[9u8; 32]),
            Err(ProtocolError::TooLarge)
        );
    }

    #[test]
    fn a_log_sealer_seals_many_contents_that_open_with_the_hybrid_log_decryption_key_only() {
        let account = AccountKeys::derive(&[0x33; 32]);
        let events = vec![
            serde_json::json!({"t": "provider_request", "time_ms": 5, "host": "h"}),
            serde_json::json!({"t": "later_kind", "time_ms": 6}),
        ];
        let sealer = LogSealer::new(&account.log_hybrid_pk(), &[9u8; 64]).unwrap();
        let body = sealer.seal_body(&events, &[1u8; 16]).unwrap();
        // 32 zero bytes, `enc`, the salt, and the ciphertext with its 16-byte tag.
        let plaintext = to_json(&serde_json::json!({"v": 4, "events": events}));
        assert_eq!(body.len(), 32 + 1_120 + 16 + plaintext.len() + 16);
        assert_eq!(body[..32], [0u8; 32]);
        assert_eq!(body[32..1_152], sealer.enc()[..]);
        assert_eq!(body[1_152..1_168], [1u8; 16]);
        assert_eq!(open_body(&account, &body).unwrap(), events);
        // The contents of one sealer share `enc` and no record key.
        let second = sealer.seal_body(&events[..1], &[2u8; 16]).unwrap();
        assert_eq!(second[..1_152], body[..1_152]);
        assert_eq!(open_body(&account, &second).unwrap(), events[..1]);
        let same_events = sealer.seal_body(&events, &[2u8; 16]).unwrap();
        assert_ne!(same_events[1_168..], body[1_168..]);
        // A sealer that came by a delegation transfer seals what the first one seals.
        let carried = LogSealer::from_parts(
            Box::new(*sealer.enc()),
            Secret::new(*sealer.body_secret().expose_secret()),
        );
        assert_eq!(carried.seal_body(&events, &[1u8; 16]).unwrap(), body);

        // Another account, a changed salt, a changed `enc` and a cut content do not open.
        let other = AccountKeys::derive(&[0x34; 32]);
        assert_eq!(open_body(&other, &body), Err(ProtocolError::OpenFailed));
        let mut other_salt = body.clone();
        other_salt[1_152] ^= 1;
        assert_eq!(
            open_body(&account, &other_salt),
            Err(ProtocolError::OpenFailed)
        );
        let mut other_enc = body.clone();
        other_enc[40] ^= 1;
        assert_eq!(
            open_body(&account, &other_enc),
            Err(ProtocolError::OpenFailed)
        );
        for length in [0, 31, 32, 1_151, 1_167, 1_168, body.len() - 1] {
            assert_eq!(
                open_body(&account, &body[..length]),
                Err(ProtocolError::OpenFailed),
                "{length}"
            );
        }
        // The classical content of the same events opens with the same account.
        let classical = seal_body(&account.log_pk(), &events, &[9u8; 32]).unwrap();
        assert_eq!(classical.len() + 1_136, body.len());
        assert_eq!(open_body(&account, &classical).unwrap(), events);

        assert_eq!(
            LogSealer::new(&[0xff; 1216], &[9u8; 64]).map(|_| ()),
            Err(ProtocolError::InvalidRequest)
        );
        assert_eq!(
            sealer.seal_body(&[], &[1u8; 16]),
            Err(ProtocolError::Internal)
        );
        let many = vec![serde_json::json!({"t": "a", "time_ms": 1}); 129];
        assert_eq!(
            sealer.seal_body(&many, &[1u8; 16]),
            Err(ProtocolError::Internal)
        );
        let long = vec![serde_json::json!({"t": "a", "time_ms": 1, "x": "y".repeat(1_048_576)})];
        assert_eq!(
            sealer.seal_body(&long, &[1u8; 16]),
            Err(ProtocolError::TooLarge)
        );
    }

    #[test]
    fn a_list_request_is_verified_with_the_key_it_names() {
        let account = AccountKeys::derive(&[0x33; 32]);
        let signed = list_request(&account, &[5u8; 16], Family::Events, "", 0, 200, true);
        let value = serde_json::to_value(&signed).unwrap();
        let request = open_list_request(&value).unwrap();
        assert_eq!(request.sign_pk, account.sign_pk());
        assert_eq!(request.key_id(), account.key_id());
        assert_eq!(request.family, Family::Events);
        assert_eq!(request.max_names, 200);
        assert!(request.sift);

        // Signed by another key than the one the body names.
        let other = AccountKeys::derive(&[0x34; 32]);
        let mut forged = signed.clone();
        forged.sig = other
            .sign(purpose::LIST_REQUEST, &b64u_decode(&signed.body).unwrap())
            .sig;
        assert_eq!(
            open_list_request(&serde_json::to_value(&forged).unwrap()),
            Err(ProtocolError::BadSignature)
        );
        // A body of another form, signed by its key.
        let resign = |change: fn(&mut Value)| {
            let mut body: Value =
                serde_json::from_slice(&b64u_decode(&signed.body).unwrap()).unwrap();
            change(&mut body);
            let signed = account.sign(purpose::LIST_REQUEST, &to_json(&body));
            open_list_request(&serde_json::to_value(&signed).unwrap())
        };
        assert_eq!(
            resign(|body| body["v"] = serde_json::json!(3)),
            Err(ProtocolError::UnsupportedVersion)
        );
        for change in [
            (|body: &mut Value| body["max_names"] = serde_json::json!(0)) as fn(&mut Value),
            |body| body["max_names"] = serde_json::json!(5_001),
            |body| body["family"] = serde_json::json!("x"),
            |body| body["type"] = serde_json::json!("list"),
            |body| body["nonce"] = serde_json::json!("AQID"),
            |body| body["after"] = serde_json::json!("a".repeat(1_025)),
            |body| body["until_ms"] = serde_json::json!(-1),
            |body| body["sift"] = serde_json::json!("true"),
        ] {
            assert_eq!(resign(change), Err(ProtocolError::InvalidRequest));
        }
        // A request without `sift` asks for every name. An `after` is any text: the tail of
        // a name whoever can write to the bucket chose.
        let plain = resign(|body| {
            body.as_object_mut().unwrap().remove("sift");
            body["after"] = serde_json::json!("a\nb");
        })
        .unwrap();
        assert!(!plain.sift);
        assert_eq!(plain.after, "a\nb");
        assert_eq!(
            open_list_request(&serde_json::json!({"body": "e30"})),
            Err(ProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn a_node_signs_the_names_it_read_in_byte_order_and_each_once() {
        let account = AccountKeys::derive(&[0x33; 32]);
        let node = NodeKeys::from_random(&[0x11; 32], &[0x22; 32], &[0x23; 32]);
        let signed = list_request(&account, &[5u8; 16], Family::Settings, "", 0, 100, false);
        let request = open_list_request(&serde_json::to_value(&signed).unwrap()).unwrap();
        let names = vec!["b".to_string(), "a".to_string(), "b".to_string()];
        let listed = Listed {
            names: &names,
            complete: true,
            scanned: "c",
            sifted: true,
        };
        let statement = list_statement(&node, &request, &listed, 77);
        let list = open_list_statement(&node.sign_public(), &statement).unwrap();
        assert_eq!(list.names, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(list.nonce, b64u(&[5u8; 16]));
        assert_eq!(list.key_id, account.key_id());
        assert_eq!(list.family, "s");
        assert!(list.complete);
        assert_eq!(list.scanned.as_deref(), Some("c"));
        assert!(list.sifted);
        assert_eq!(list.time_ms, 77);
        // The list of a node that states neither `scanned` nor `sifted`.
        let mut body: Value =
            serde_json::from_slice(&b64u_decode(&statement.body).unwrap()).unwrap();
        body.as_object_mut().unwrap().remove("scanned");
        body.as_object_mut().unwrap().remove("sifted");
        let earlier = node.sign(purpose::STATEMENT, &to_json(&body));
        let list = open_list_statement(&node.sign_public(), &earlier).unwrap();
        assert_eq!((list.scanned, list.sifted), (None, false));
        let other = NodeKeys::from_random(&[0x12; 32], &[0x22; 32], &[0x23; 32]);
        assert_eq!(
            open_list_statement(&other.sign_public(), &statement),
            Err(ProtocolError::BadSignature)
        );
    }

    #[test]
    fn the_range_of_a_list_ends_at_the_first_name_before_until_ms() {
        assert_eq!(tail_time_ms("8205444474000.rest"), Some(1_794_555_525_999));
        assert_eq!(tail_time_ms("garbage"), None);
        assert_eq!(tail_time_ms("820544447400.rest"), None);
        assert!(is_past_until("8205444474000.rest", 1_794_555_526_000));
        assert!(!is_past_until("8205444474000.rest", 1_794_555_525_999));
        assert!(!is_past_until("8205444474000.rest", 0));
        assert!(!is_past_until("garbage", 5));
        assert_eq!(rtime(1_794_555_525_999).as_deref(), Some("8205444474000"));
        assert_eq!(rtime(limits::RTIME_MAX + 1), None);
    }
}
