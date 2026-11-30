//! The vault: the plaintext of a named secret, the places its value may go to, the one-time
//! value, the value a node hands out for an input field of a web page, and the request a value
//! is put into by a node of the send role.
//!
//! A named secret is one secret value under a name. Its value is bound to where it may be
//! used: the hosts and the phone numbers it may go to (`sites`) and the places it is put into
//! (`slots`). Both are part of the plaintext of its record, so whoever cannot encrypt under
//! the user key cannot change them:
//!
//! ```text
//! {"value":"...","name":"OPENAI_API_KEY","sites":["api.openai.com"],"slots":["header:authorization"],"source":"device","pad":"..."}
//! ```
//!
//! A value is one of two kinds of use, and its slots say which. A value with the slot `field`,
//! the slot `keypad` or both is handed out: a node hands it, sealed, to the process that asked
//! for it, and that process types it into an input field of a web page (`field`) or presses it
//! on the keypad of a phone call (`keypad`). A value with slots of a request is put into an
//! HTTPS request by a node of the send role, which holds no user key: a node of the call role
//! checks the host and the slot, writes the record of the use, and seals the value with that
//! one request to a verified node of the send role. No value has `field` or `keypad` next to a
//! slot of a request, so which of the two a value is does not depend on the call that asks for
//! it.
//!
//! The grammar of this module (names, hosts, slots, the reach of a host) is implemented in
//! three places that give the same verdict on the same input: here, in the secure program and
//! in the backend. The three pass the same cases of `protocol/vectors.json`. The verdict of a
//! node decides the use of a value. The other two tell a user and the character agent of a
//! wrong form before a node is reached.

use std::fmt;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::de::{DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::binding::Binding;
use crate::definitions::is_token;
use crate::encoding::{b64u, b64u_decode, b64u_decode_array, hex, to_json, wipe_json};
use crate::keys::NodeKeys;
use crate::record::Kind;
use crate::seal::{hpke_open, hpke_seal, is_usable_seal_key};
use crate::secret::Secret;
use crate::{is_valid_name, limits, purpose, ProtocolError, VERSION};

/// The field `vault/release` is asked for to hand out the value of a named secret and of a
/// one-time value.
pub const FIELD: &str = "value";

/// The value of `sites` that names every place: every host for a value with the slot `field`,
/// every phone number for a value with the slot `keypad`. A stored value and a one-time value
/// may both have it.
const ANY: &str = "any";

/// What a phone number begins with in `sites` and in the origin of a call.
const PHONE_FRONT: &str = "tel:+";

/// The character the padding of a plaintext is made of.
const PAD: char = '.';

/// True for the name of a named secret: an ASCII capital letter followed by at most 63 ASCII
/// capital letters, digits and underscores (`[A-Z][A-Z0-9_]{0,63}`).
pub fn is_name(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_uppercase())
        && text.len() <= limits::VAULT_SECRET_NAME_CHARS
        && bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Where the value of a record of the vault came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Source {
    /// The secure program encrypted a value the user entered on a protected screen.
    Device,
    /// A node encrypted a value the operator domain handed it: the operator domain knew the
    /// value before it was stored.
    Operator,
}

impl Source {
    /// The word the plaintext writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Source::Device => "device",
            Source::Operator => "operator",
        }
    }

    /// Reads a source. Any other string is `None`.
    pub fn parse(text: &str) -> Option<Source> {
        [Source::Device, Source::Operator]
            .into_iter()
            .find(|source| source.as_str() == text)
    }
}

/// True for a host: a DNS name in lower case of at most 253 bytes with two labels or more,
/// each label 1 to 63 characters of `a` to `z`, `0` to `9` and `-` that neither begins nor
/// ends with `-`, whose last label begins with a letter. A text with a scheme, a port, a path,
/// a dot at its end, a capital letter or a character outside ASCII is no host, and a reader
/// does not mend such a text.
///
/// The rule on the last label keeps an IPv4 address in any of its spellings out. This is the
/// one reader of a host: the `sites` of a value and the `host` of a request are read with it.
pub fn is_host(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let label = |label: &&str| {
        (1..=limits::HOST_LABEL_BYTES).contains(&label.len())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    host.len() <= limits::HOST_BYTES
        && labels.len() >= 2
        && labels.iter().all(label)
        && labels
            .last()
            .and_then(|last| last.bytes().next())
            .is_some_and(|first| first.is_ascii_lowercase())
}

/// True when `host` is `site` or a host below it: `host` ends with a `.` followed by `site`,
/// and is a host itself. The names are compared as they stand.
pub fn is_at_or_below(host: &str, site: &str) -> bool {
    host == site
        || (is_host(host)
            && host
                .strip_suffix(site)
                .is_some_and(|front| front.ends_with('.')))
}

/// True for a phone number as `sites` and the origin of a call write it: `tel:+` followed by
/// 7 to 15 digits whose first is not `0` (the international form of a number, without spaces
/// and signs). A number in a national form is no phone number here: the same digits name
/// other lines in other countries. No host has this form, so a place is one or the other.
pub fn is_phone(text: &str) -> bool {
    text.strip_prefix(PHONE_FRONT).is_some_and(|digits| {
        (limits::PHONE_DIGITS_MIN..=limits::PHONE_DIGITS_MAX).contains(&digits.len())
            && digits.bytes().all(|byte| byte.is_ascii_digit())
            && !digits.starts_with('0')
    })
}

/// The request headers a node of the send role does not send for its caller: it writes the
/// host, the framing of the body and the state of the connection itself, it asks for the
/// coding `identity` and for the whole of a response, and it is no proxy.
pub const DROPPED_HEADERS: [&str; 15] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "accept-encoding",
    "proxy-authorization",
    "range",
    "if-range",
    "accept-charset",
];

/// The request headers a node of the send role refuses a call for: a header that asks a
/// server to treat a request as one of another method, or as one to another host or another
/// path, than the request the record of the use names.
pub const REFUSED_HEADERS: [&str; 14] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "forwarded",
    "x-forwarded-host",
    "x-forwarded-server",
    "x-forwarded-uri",
    "x-forwarded-prefix",
    "x-original-url",
    "x-original-uri",
    "x-original-host",
    "x-rewrite-url",
    "x-host",
    "x-http-host-override",
];

/// A header name as it is compared: in lower case, with `-` for every `_`. Some servers read
/// the two characters as one.
pub fn header_key(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// True for a header of [`DROPPED_HEADERS`] or of [`REFUSED_HEADERS`]: no slot names such a
/// header.
pub fn is_reserved_header(name: &str) -> bool {
    let key = header_key(name);
    DROPPED_HEADERS.contains(&key.as_str()) || REFUSED_HEADERS.contains(&key.as_str())
}

/// A half of the credentials of HTTP Basic (RFC 7617). The credentials are the text
/// `user-id:password`, and the first colon of that text parts the two halves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BasicPart {
    /// The user-id: the slot `basic:user`.
    UserId,
    /// The password: the slot `basic:password`.
    Password,
}

impl BasicPart {
    /// The name of the half in its slot: `user` or `password`.
    pub const fn name(self) -> &'static str {
        match self {
            BasicPart::UserId => "user",
            BasicPart::Password => "password",
        }
    }

    fn of_name(name: &str) -> Option<BasicPart> {
        [BasicPart::UserId, BasicPart::Password]
            .into_iter()
            .find(|part| part.name() == name)
    }

    /// True when `value` can stand for this half: it holds no control character, and a
    /// user-id holds no colon. The first colon of the credentials ends the user-id, so a
    /// server would read a user-id with a colon up to that colon.
    pub fn admits(self, value: &str) -> bool {
        !value.chars().any(char::is_control)
            && (self == BasicPart::Password || !value.contains(':'))
    }
}

/// A place the value of a named secret may be put into.
///
/// | Slot | Where the value goes |
/// | --- | --- |
/// | `field` | an input field of a web page. The process that received the value types it there |
/// | `keypad` | the keypad of a phone call. The process that received the value presses it there |
/// | `header:<name>` | inside the value of the request header `<name>`: 1 to 64 characters of `a` to `z`, `0` to `9` and `-`, and no header a node of the send role drops or refuses |
/// | `query:<name>` | the whole value of the query parameter `<name>`: 1 to 64 characters of ASCII letters, digits, `-`, `.`, `_` and `~` |
/// | `form:<name>` | the whole value of the field `<name>` of an `application/x-www-form-urlencoded` body. The name has the form of the name of `query` |
/// | `json:<name>` | a string member of a JSON body. The name is the object keys to that member joined by `.`: no key is empty or holds a control character or white space, and the name is at most 64 bytes |
/// | `path` | inside the path of the request |
/// | `basic:user`, `basic:password` | the whole user-id, or the whole password, of the HTTP Basic credentials of the `Authorization` header |
///
/// [`Slot::parse`] is the one reader of a slot, and a slot writes ([`fmt::Display`]) the text
/// it was read from.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Slot {
    Field,
    Keypad,
    Header(String),
    Query(String),
    Form(String),
    Json(Vec<String>),
    Path,
    Basic(BasicPart),
}

impl Slot {
    /// Reads a slot. `None` for a text that is not one of the forms of the table.
    pub fn parse(text: &str) -> Option<Slot> {
        match text {
            "field" => return Some(Slot::Field),
            "keypad" => return Some(Slot::Keypad),
            "path" => return Some(Slot::Path),
            _ => {}
        }
        let (kind, name) = text.split_once(':')?;
        let sized = (1..=limits::SLOT_NAME_BYTES).contains(&name.len());
        let plain = name
            .chars()
            .all(|character| !character.is_control() && !character.is_whitespace());
        let unreserved = name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte));
        match kind {
            "basic" => BasicPart::of_name(name).map(Slot::Basic),
            "header" => (sized
                && name.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                })
                && !is_reserved_header(name))
            .then(|| Slot::Header(name.to_string())),
            "query" => (sized && unreserved).then(|| Slot::Query(name.to_string())),
            "form" => (sized && unreserved).then(|| Slot::Form(name.to_string())),
            "json" => {
                let keys: Vec<String> = name.split('.').map(str::to_string).collect();
                (sized && plain && keys.iter().all(|key| !key.is_empty()))
                    .then_some(Slot::Json(keys))
            }
            _ => None,
        }
    }

    /// True for a slot of a value a node hands out to the process that asked for it: `field`
    /// and `keypad`. Every other slot is a slot of a request.
    pub fn is_handed_out(&self) -> bool {
        matches!(self, Slot::Field | Slot::Keypad)
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Slot::Field => formatter.write_str("field"),
            Slot::Keypad => formatter.write_str("keypad"),
            Slot::Path => formatter.write_str("path"),
            Slot::Basic(part) => write!(formatter, "basic:{}", part.name()),
            Slot::Header(name) => write!(formatter, "header:{name}"),
            Slot::Query(name) => write!(formatter, "query:{name}"),
            Slot::Form(name) => write!(formatter, "form:{name}"),
            Slot::Json(keys) => write!(formatter, "json:{}", keys.join(".")),
        }
    }
}

/// `sites`: the places a value may go to. A place is a host ([`is_host`]) or a phone number
/// ([`is_phone`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sites {
    /// The string `"any"`: every place of the slots the value has. Only a value that is handed
    /// out has it.
    Any,
    /// 1 to 8 places, no two of them equal, in the order they were read in.
    Places(Vec<String>),
}

impl Sites {
    /// Reads `sites`: the string `"any"`, or an array of 1 to 8 places in which no place stands
    /// twice.
    pub fn from_value(value: &Value) -> Option<Sites> {
        match value {
            Value::String(text) if text == ANY => Some(Sites::Any),
            Value::Array(items) if (1..=limits::VAULT_SECRET_SITES).contains(&items.len()) => {
                let mut places: Vec<String> = Vec::with_capacity(items.len());
                for item in items {
                    let place = item
                        .as_str()
                        .filter(|place| is_host(place) || is_phone(place))?;
                    if places.iter().any(|listed| listed == place) {
                        return None;
                    }
                    places.push(place.to_string());
                }
                Some(Sites::Places(places))
            }
            _ => None,
        }
    }

    /// `sites` as it is written.
    pub fn to_value(&self) -> Value {
        match self {
            Sites::Any => Value::from(ANY),
            Sites::Places(places) => Value::from(places.clone()),
        }
    }
}

/// Where a value may be used: its `sites` and its `slots`. Only [`Reach::from_values`] creates
/// one, so a value of this type has their form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reach {
    sites: Sites,
    slots: Vec<Slot>,
}

impl Reach {
    /// Reads `sites` and `slots`. `slots` is an array of 1 to 4 slots in which no slot stands
    /// twice. It holds slots of a value that is handed out (`field`, `keypad`), or slots of a
    /// request: a list that holds one of the first next to one of the second is no list of
    /// slots.
    ///
    /// The places and the slots belong together, so that a value names no place it cannot be
    /// used at:
    ///
    /// - A value with slots of a request names hosts and no phone number, and not `"any"`: a
    ///   request goes to one host.
    /// - A value that is handed out and names its places names a host exactly when it has the
    ///   slot `field`, and a phone number exactly when it has the slot `keypad`.
    /// - A value whose `sites` is `"any"` is handed out. It may be typed into a page of every
    ///   host when it has the slot `field`, and pressed on a call to every number when it has
    ///   the slot `keypad`.
    pub fn from_values(sites: &Value, slots: &Value) -> Option<Reach> {
        let sites = Sites::from_value(sites)?;
        let items = slots
            .as_array()
            .filter(|items| (1..=limits::VAULT_SECRET_SLOTS).contains(&items.len()))?;
        let mut slots = Vec::with_capacity(items.len());
        for item in items {
            let slot = Slot::parse(item.as_str()?)?;
            if slots.contains(&slot) {
                return None;
            }
            slots.push(slot);
        }
        let handed_out = slots.iter().all(Slot::is_handed_out);
        if !handed_out && slots.iter().any(Slot::is_handed_out) {
            return None;
        }
        let fitting = match &sites {
            Sites::Any => handed_out,
            Sites::Places(places) => {
                let phones = places.iter().any(|place| is_phone(place));
                let hosts = places.iter().any(|place| !is_phone(place));
                match handed_out {
                    true => {
                        hosts == slots.contains(&Slot::Field)
                            && phones == slots.contains(&Slot::Keypad)
                    }
                    false => !phones,
                }
            }
        };
        fitting.then_some(Reach { sites, slots })
    }

    /// `sites`.
    pub fn sites(&self) -> &Sites {
        &self.sites
    }

    /// `slots`, in the order they were read in.
    pub fn slots(&self) -> &[Slot] {
        &self.slots
    }

    /// `slots` as they are written.
    pub fn slot_texts(&self) -> Vec<String> {
        self.slots.iter().map(ToString::to_string).collect()
    }

    /// True when the value is handed out to the process that asked for it: its slots are
    /// `field`, `keypad` or both. The value of every other reach is put into requests, and no
    /// call hands it out.
    pub fn is_handed_out(&self) -> bool {
        self.slots.iter().all(Slot::is_handed_out)
    }

    /// True when the value may be typed into an input field of a document of `host`: the
    /// value has the slot `field`, and `sites` is `"any"` or holds `host` or a host `host`
    /// lies below. The input field of a site is often in a document of a host below it.
    ///
    /// `host` is the host of the origin a call states ([`Origin::host`]). A text that is no
    /// host ([`is_host`]) is in no list of places. `"any"` is every origin of a web page,
    /// whatever stands in the place of its host.
    pub fn admits_field(&self, host: &str) -> bool {
        self.slots.contains(&Slot::Field)
            && match &self.sites {
                Sites::Any => true,
                Sites::Places(places) => places
                    .iter()
                    .any(|site| !is_phone(site) && is_at_or_below(host, site)),
            }
    }

    /// True when the value may be pressed on the keypad of a call to `number`: the value has
    /// the slot `keypad`, and `sites` is `"any"` or holds the number as a whole.
    ///
    /// `number` is the phone number of the origin a call states ([`Origin::phone`]).
    pub fn admits_keypad(&self, number: &str) -> bool {
        self.slots.contains(&Slot::Keypad)
            && match &self.sites {
                Sites::Any => true,
                Sites::Places(places) => places.iter().any(|site| is_phone(site) && site == number),
            }
    }

    /// True when the value may be put into `slot` of a request to `host`: `sites` is a list
    /// that holds the host as a whole, and `slots` holds the slot. A host of a value names
    /// itself and no host below it: a request goes to one host, and a value for
    /// `api.example.com` is no value for `files.example.com`.
    pub fn admits_request(&self, host: &str, slot: &Slot) -> bool {
        match &self.sites {
            Sites::Any => false,
            Sites::Places(places) => {
                !slot.is_handed_out()
                    && places.iter().any(|listed| listed == host)
                    && self.slots.contains(slot)
            }
        }
    }
}

/// True for a value that is stored in a record of the vault: 1 to 12,000 bytes of UTF-8
/// without U+0000.
pub fn is_stored_value(value: &str) -> bool {
    (1..=limits::VAULT_VALUE_BYTES).contains(&value.len()) && !value.contains('\0')
}

/// True for a one-time value: 1 to 1,024 bytes of UTF-8 without a control character.
pub fn is_one_time_value(value: &str) -> bool {
    (1..=limits::ONE_TIME_VALUE_BYTES).contains(&value.len())
        && !value.chars().any(char::is_control)
}

/// The plaintext of a record of kind `vault_secret`, as a node opened it.
///
/// | Key | Form |
/// | --- | --- |
/// | `value` | a text: the value. A node uses the whole of it |
/// | `name` | the name of the named secret ([`is_name`]) |
/// | `sites` | a list of places (hosts and phone numbers): 1 to 8, none twice, or the string `"any"` for every place |
/// | `slots` | a list of slots: 1 to 4, no slot twice, slots of a value that is handed out (`field`, `keypad`) or slots of a request |
/// | `source` | `device` for a record the secure program made of a value the user entered, `operator` for a record a node made of a value the operator domain handed it |
/// | `pad` | only in a record the secure program made: a text of `.` that brings the plaintext to a step of length. A node does not read it |
///
/// Keys this table does not name are passed over.
#[derive(Debug)]
pub struct NamedSecret {
    pub name: String,
    pub reach: Reach,
    pub source: Source,
    pub value: Secret<String>,
}

impl NamedSecret {
    /// Reads the plaintext of a record of kind `vault_secret`. A plaintext that is not of the
    /// form of the table, and one of more than 12,272 bytes, is `record_invalid`: it is no
    /// plaintext of this kind.
    pub fn read(plaintext: &Secret<Vec<u8>>) -> Result<NamedSecret, ProtocolError> {
        const INVALID: ProtocolError = ProtocolError::RecordInvalid;
        if plaintext.expose_secret().len() > limits::VAULT_SECRET_PLAINTEXT_BYTES {
            return Err(INVALID);
        }
        let mut value: Value =
            serde_json::from_slice(plaintext.expose_secret()).map_err(|_| INVALID)?;
        let read = (|| {
            let text = |key: &str| value.get(key).and_then(Value::as_str);
            let name = text("name").filter(|name| is_name(name))?;
            let reach = Reach::from_values(value.get("sites")?, value.get("slots")?)?;
            Some(NamedSecret {
                name: name.to_string(),
                reach,
                source: Source::parse(text("source")?)?,
                value: Secret::new(text("value")?.to_string()),
            })
        })();
        wipe_json(&mut value);
        read.ok_or(INVALID)
    }

    /// The name inside a plaintext of kind `vault_secret`, when the plaintext has the form of
    /// one, and the empty string otherwise. A node writes it into the event of a use, which is
    /// made before the plaintext is judged.
    pub fn name_of(plaintext: &Secret<Vec<u8>>) -> String {
        NamedSecret::read(plaintext)
            .map(|secret| secret.name)
            .unwrap_or_default()
    }
}

/// The string member `member` of a plaintext that is a JSON object: the `value` of a record of
/// kind `vault_password` or `vault_totp`, the `number` or the `cvc` of a record of kind
/// `vault_card`. A plaintext that is no JSON object and a member that is absent or no text are
/// `record_invalid`.
pub fn read_member(
    plaintext: &Secret<Vec<u8>>,
    member: &str,
) -> Result<Secret<String>, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::RecordInvalid;
    let mut value: Value =
        serde_json::from_slice(plaintext.expose_secret()).map_err(|_| INVALID)?;
    let read = value
        .as_object()
        .and_then(|object| object.get(member))
        .and_then(Value::as_str)
        .map(|text| Secret::new(text.to_string()));
    wipe_json(&mut value);
    read.ok_or(INVALID)
}

/// The member of the plaintext of a record of `kind` that `vault/release` hands out for
/// `field`, and `None` for a kind and a field the call does not serve:
///
/// | kind | field | member |
/// | --- | --- | --- |
/// | `vault_password` | `password` | `value` |
/// | `vault_totp` | `totp` | `value` (the seed: the node hands out the code computed from it) |
/// | `vault_card` | `card_number`, `card_cvc` | `number`, `cvc` |
/// | `vault_secret` | `value` | `value` (of a value with the slot `field` only) |
pub fn released_member(kind: Kind, field: &str) -> Option<&'static str> {
    match (kind, field) {
        (Kind::VaultPassword, "password") => Some("value"),
        (Kind::VaultTotp, "totp") => Some("value"),
        (Kind::VaultCard, "card_number") => Some("number"),
        (Kind::VaultCard, "card_cvc") => Some("cvc"),
        (Kind::VaultSecret, FIELD) => Some("value"),
        _ => None,
    }
}

/// The 6-digit TOTP code of a seed at the node time `time_ms`. The seed stays in the node:
/// what leaves is the code. A seed that is not base32 is `record_invalid`.
pub fn totp_code(seed: &Secret<String>, time_ms: u64) -> Result<Secret<String>, ProtocolError> {
    crate::totp::totp(seed.expose_secret(), time_ms).map(Secret::new)
}

/// The length the secure program pads a plaintext of `length` bytes to: the shortest of the
/// steps 256, 512, 1,024, 2,048, 4,096, 8,192 and 12,272 that is not below it. `None` for a
/// plaintext above the longest step. The length of a record so tells the operator domain,
/// which stores it, one of seven steps and not the length of the value.
pub fn padded_length(length: usize) -> Option<usize> {
    limits::VAULT_SECRET_PADDED_BYTES
        .into_iter()
        .find(|padded| *padded >= length)
}

/// The plaintext of a record of kind `vault_secret` as the secure program writes it: `value`,
/// `name`, `sites`, `slots`, the source `device` and `pad`, in this order. `None` for a name
/// that is no name, a value that is not stored ([`is_stored_value`]) and a plaintext above the
/// longest step.
///
/// A node does not call this function: it writes no record that says a device made it. The
/// generator of the test vectors and the tests use it in the place of the secure program.
pub fn device_plaintext(value: &str, name: &str, reach: &Reach) -> Option<Vec<u8>> {
    if !is_name(name) || !is_stored_value(value) {
        return None;
    }
    let written = |pad: usize| {
        to_json(&serde_json::json!({
            "value": value,
            "name": name,
            "sites": reach.sites.to_value(),
            "slots": reach.slot_texts(),
            "source": Source::Device.as_str(),
            "pad": PAD.to_string().repeat(pad),
        }))
    };
    let unpadded = written(0).len();
    let padded = padded_length(unpadded)?;
    Some(written(padded.saturating_sub(unpadded)))
}

/// Writes a JSON object that holds a value, as the plaintext of a record, and overwrites the
/// strings of the object.
fn plaintext_of(mut object: Value) -> Secret<Vec<u8>> {
    let plaintext = Secret::new(to_json(&object));
    wipe_json(&mut object);
    plaintext
}

/// The plaintext of a record of kind `vault_secret` a node makes of a value the operator
/// domain handed it: `{"value","name","sites","slots","source":"operator"}`. `None` for a name
/// that is no name and a value that is not stored.
pub fn operator_secret_plaintext(
    value: &Secret<String>,
    name: &str,
    reach: &Reach,
) -> Option<Secret<Vec<u8>>> {
    if !is_name(name) || !is_stored_value(value.expose_secret()) {
        return None;
    }
    Some(plaintext_of(serde_json::json!({
        "value": value.expose_secret(),
        "name": name,
        "sites": reach.sites.to_value(),
        "slots": reach.slot_texts(),
        "source": Source::Operator.as_str(),
    })))
}

/// The plaintext of a record of kind `vault_password` a node makes of a password the operator
/// domain handed it: `{"value":"...","source":"operator"}`. `None` for a value that is not
/// stored.
pub fn operator_password_plaintext(value: &Secret<String>) -> Option<Secret<Vec<u8>>> {
    is_stored_value(value.expose_secret()).then(|| {
        plaintext_of(serde_json::json!({
            "value": value.expose_secret(),
            "source": Source::Operator.as_str(),
        }))
    })
}

/// The plaintext of a record of kind `app_password` a node makes of a mail application
/// password the operator domain handed it:
/// `{"username":"...","password":"...","source":"operator"}`.
pub fn operator_app_password_plaintext(
    username: &str,
    password: &Secret<String>,
) -> Secret<Vec<u8>> {
    plaintext_of(serde_json::json!({
        "username": username,
        "password": password.expose_secret(),
        "source": Source::Operator.as_str(),
    }))
}

/// A one-time value: a value of a named secret that is not stored as a record. The secure
/// program seals it, inside a `deposit` command, to the nodes of the assignment of the
/// account, and a node keeps it in memory only, with the delegation of the key.
///
/// | Key | Form |
/// | --- | --- |
/// | `id` | the base64url of the 16 random bytes the secure program made for the value |
/// | `name` | the name of the named secret |
/// | `sites` | a list of 1 to 8 places (hosts and phone numbers), or the string `"any"` for every place |
/// | `slots` | slots of a value that is handed out (`field`, `keypad`), or a list of 1 to 4 slots of a request. With `sites` `"any"` they are slots of a value that is handed out |
/// | `value` | the value: 1 to 1,024 bytes without a control character |
#[derive(Debug)]
pub struct OneTime {
    pub id: String,
    pub name: String,
    pub reach: Reach,
    pub value: Secret<String>,
}

impl OneTime {
    /// Reads the object of a one-time value. Every value of another form is
    /// `invalid_request`.
    pub fn from_value(value: &Value) -> Result<OneTime, ProtocolError> {
        let read = || {
            let text = |key: &str| value.get(key).and_then(Value::as_str);
            let id = text("id").filter(|id| b64u_decode_array::<16>(id).is_ok())?;
            let name = text("name").filter(|name| is_name(name))?;
            let reach = Reach::from_values(value.get("sites")?, value.get("slots")?)?;
            let stated = text("value").filter(|stated| is_one_time_value(stated))?;
            Some(OneTime {
                id: id.to_string(),
                name: name.to_string(),
                reach,
                value: Secret::new(stated.to_string()),
            })
        };
        read().ok_or(ProtocolError::InvalidRequest)
    }
}

/// A one-time value is copied where its delegation is: into a delegation transfer.
impl Clone for OneTime {
    fn clone(&self) -> Self {
        OneTime {
            id: self.id.clone(),
            name: self.name.clone(),
            reach: self.reach.clone(),
            value: Secret::new(self.value.expose_secret().clone()),
        }
    }
}

/// A one-time value as a node holds it and as a delegation transfer carries it: the value and
/// the node time at which the node that received it from the device took it. A transfer does
/// not change that time, so a value is at no node 24 hours after it.
///
/// ```json
/// {"id":"...","name":"...","sites":["..."],"slots":["field"],"value":"...","deposited_ms":0}
/// ```
#[derive(Clone, Debug)]
pub struct HeldOneTime {
    pub one_time: OneTime,
    pub deposited_ms: u64,
}

impl HeldOneTime {
    /// Reads the element of a transfer. Every value of another form is `invalid_request`.
    pub fn from_value(value: &Value) -> Result<HeldOneTime, ProtocolError> {
        Ok(HeldOneTime {
            one_time: OneTime::from_value(value)?,
            deposited_ms: value
                .get("deposited_ms")
                .and_then(Value::as_u64)
                .filter(|time| *time <= limits::INTEGER_MAX)
                .ok_or(ProtocolError::InvalidRequest)?,
        })
    }

    /// The element as a transfer writes it. It holds the value: the payload it becomes a part
    /// of leaves a node inside the seal of the transfer only, and the caller overwrites it.
    pub(crate) fn written(&self) -> Value {
        serde_json::json!({
            "id": self.one_time.id,
            "name": self.one_time.name,
            "sites": self.one_time.reach.sites.to_value(),
            "slots": self.one_time.reach.slot_texts(),
            "value": self.one_time.value.expose_secret(),
            "deposited_ms": self.deposited_ms,
        })
    }
}

/// The origin a call of `vault/release` states for the place a value is handed out for.
///
/// For the web page a value is typed into it is a text of at most 512 bytes that begins with
/// `https://` and goes on with one character or more, none of them a control character, white
/// space or one of `/`, `?`, `#`, `@` and `\`. For the phone call a value is pressed on the
/// keypad of it is the phone number of the call ([`is_phone`]).
///
/// The origin is what the operator domain states, and a node checks this form only: what a
/// browser gives as the origin of a document goes into a call as it stands. The grammar of a
/// host ([`is_host`]) is no part of the form, so a name a browser takes for a host and that
/// grammar does not (a name with an underscore, an IPv6 address in brackets) is no reason to
/// refuse a call. That grammar is applied where an origin is compared with the `sites` of a
/// value ([`Origin::host`], [`Reach::admits_field`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    text: String,
    host: String,
    phone: bool,
}

impl Origin {
    /// Reads an origin. `None` for every text of another form.
    pub fn parse(text: &str) -> Option<Origin> {
        if is_phone(text) {
            return Some(Origin {
                text: text.to_string(),
                host: String::new(),
                phone: true,
            });
        }
        let rest = text.strip_prefix("https://")?;
        let formed = !rest.is_empty()
            && text.len() <= limits::ORIGIN_BYTES
            && !rest.chars().any(|character| {
                character.is_control()
                    || character.is_whitespace()
                    || matches!(character, '/' | '?' | '#' | '@' | '\\')
            });
        if !formed {
            return None;
        }
        let (host, port) = match rest.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (rest, None),
        };
        let ported = port.is_none_or(|port| {
            (1..=5).contains(&port.len()) && port.bytes().all(|byte| byte.is_ascii_digit())
        });
        Some(Origin {
            text: text.to_string(),
            host: match ported {
                true => host.to_string(),
                false => String::new(),
            },
            phone: false,
        })
    }

    /// The origin as the call stated it. A node writes it into the event of the use as it is.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// What a node compares with the `sites` of a value: the text between `https://` and the
    /// port of the origin, as it stands. It is the empty string for an origin in which a `:`
    /// is followed by anything but a port of 1 to 5 digits, and for the origin of a phone
    /// call. The text is not mended and not judged here: one that is no host ([`is_host`]) is
    /// in no list of places.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The phone number of the origin of a phone call, as `sites` writes a phone number, and
    /// `None` for the origin of a web page. A node compares it with the `sites` of a value
    /// ([`Reach::admits_keypad`]).
    pub fn phone(&self) -> Option<&str> {
        self.phone.then_some(self.text.as_str())
    }
}

/// The public key a call of `vault/release` names with `seal_to`: an X25519 public key HPKE
/// can seal to. Only [`SealTo::parse`] creates one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealTo([u8; 32]);

impl SealTo {
    /// Reads `seal_to`: the base64url of 32 bytes that are a key HPKE can seal to. `None` for
    /// every other text.
    pub fn parse(text: &str) -> Option<SealTo> {
        b64u_decode_array::<32>(text)
            .ok()
            .filter(is_usable_seal_key)
            .map(SealTo)
    }

    /// The 32 bytes of the key.
    pub fn public_key(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A value under the seal of [`seal_released`]: `{"enc": b64u(32 bytes), "ct": b64u}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedValue {
    pub enc: String,
    pub ct: String,
}

/// The HPKE AAD of a value `vault/release` hands out:
/// `UTF-8(user_id + "\n" + id + "\n" + field + "\n" + origin)`, where `id` is the `id` of the
/// record or of the one-time value.
pub fn released_aad(user_id: &str, id: &str, field: &str, origin: &str) -> Vec<u8> {
    format!("{user_id}\n{id}\n{field}\n{origin}").into_bytes()
}

/// Seals a value to the key the caller of `vault/release` named: HPKE info
/// `pickle.secure.v4.vault-release`, AAD [`released_aad`], plaintext the UTF-8 bytes of the
/// value. `random` is 32 fresh random bytes.
///
/// A value that is typed into a web page leaves a node by this function, sealed so that only
/// the process that asked for it opens it. The seal changes where the value is in the clear
/// on its way. It does not change who can read it: the caller chose the key, and the caller is
/// the operator domain.
pub fn seal_released(
    to: &SealTo,
    user_id: &str,
    id: &str,
    field: &str,
    origin: &Origin,
    value: &Secret<String>,
    random: &[u8; 32],
) -> Result<SealedValue, ProtocolError> {
    let (enc, ct) = hpke_seal(
        to.public_key(),
        purpose::VAULT_RELEASE.as_bytes(),
        &released_aad(user_id, id, field, origin.as_str()),
        value.expose_secret().as_bytes(),
        random,
    )?;
    Ok(SealedValue {
        enc: b64u(&enc),
        ct: b64u(&ct),
    })
}

/// The receiver of a value `vault/release` hands out: the X25519 key pair the caller makes
/// for one call. It names the public key with `seal_to` and opens `sealed` of the response
/// with the private key.
///
/// A node does not use this type: it holds the private key of no caller. The generator of the
/// test vectors and the tests use it in the place of the caller.
pub struct Receiver(StaticSecret);

impl Receiver {
    /// The key pair whose private key is these 32 bytes.
    pub fn from_random(private: &[u8; 32]) -> Receiver {
        Receiver(StaticSecret::from(*private))
    }

    /// `seal_to` of the call: the base64url of the public key.
    pub fn seal_to(&self) -> String {
        b64u(&PublicKey::from(&self.0).to_bytes())
    }

    /// Opens `sealed` of the response to the call that asked for `field` of the record or the
    /// one-time value `id` of `user_id` at `origin`. Every failure is `open_failed`: a
    /// ciphertext that was sealed to another key, or for another account, id, field or
    /// origin, does not open.
    pub fn open(
        &self,
        user_id: &str,
        id: &str,
        field: &str,
        origin: &str,
        sealed: &SealedValue,
    ) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
        let enc = b64u_decode(&sealed.enc).map_err(|_| ProtocolError::OpenFailed)?;
        let ct = b64u_decode(&sealed.ct).map_err(|_| ProtocolError::OpenFailed)?;
        hpke_open(
            &self.0,
            &enc,
            purpose::VAULT_RELEASE.as_bytes(),
            &released_aad(user_id, id, field, origin),
            &ct,
        )
    }
}

/// The methods of a request a value is put into.
pub const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/// The authentication schemes whose credentials a value of a header slot does not stand in:
/// a server of such a scheme decodes what follows the name of the scheme, or reads a user
/// name from it, and may send what it read back in a form the search of a response does not
/// find.
pub const REFUSED_SCHEMES: [&str; 4] = ["basic", "digest", "negotiate", "ntlm"];

/// How often a text is read with its percent escapes decoded when a rule asks what a server
/// may make of it.
const ESCAPE_LAYERS: usize = 3;

/// True when `front`, the text in front of a placeholder, leaves the value behind it to
/// itself: it does not end with the beginning of a percent escape (`%`, or `%` and one
/// hexadecimal digit), neither as it stands nor with its percent escapes decoded, up to three
/// times.
pub fn leaves_the_value_alone(front: &[u8]) -> bool {
    let digit = |byte: Option<&u8>| byte.and_then(|byte| char::from(*byte).to_digit(16));
    let begins_escape = |text: &[u8]| match text {
        [.., b'%'] => true,
        [.., b'%', last] => last.is_ascii_hexdigit(),
        _ => false,
    };
    let mut text = front.to_vec();
    for _ in 0..=ESCAPE_LAYERS {
        if begins_escape(&text) {
            return false;
        }
        let mut decoded = Vec::with_capacity(text.len());
        let mut index = 0;
        while let Some(literal) = text.get(index).copied() {
            match (
                literal,
                digit(text.get(index + 1)),
                digit(text.get(index + 2)),
            ) {
                (b'%', Some(high), Some(low)) => {
                    decoded.push((high * 16 + low) as u8);
                    index += 3;
                }
                (byte, _, _) => {
                    decoded.push(byte);
                    index += 1;
                }
            }
        }
        if decoded.len() == text.len() {
            break;
        }
        text = decoded;
    }
    true
}

/// True for a placeholder: 16 to 128 characters of `A` to `Z`, `a` to `z`, `0` to `9`, `_`
/// and `-`. A placeholder stands where the value goes. It is not the value and tells nothing
/// of it, and no encoding of a request changes such a text.
pub fn is_placeholder(text: &str) -> bool {
    (limits::PLACEHOLDER_CHARS_MIN..=limits::PLACEHOLDER_CHARS_MAX).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// True for a character a server strips from the ends of a text it read: a white space
/// character, a control character (U+0000 to U+001F and U+007F to U+009F), and U+FEFF.
fn is_stripped(character: char) -> bool {
    character.is_whitespace() || character.is_control() || character == '\u{feff}'
}

/// A value as the search of a response looks for it: without the characters at its ends that
/// a server strips from a text.
pub fn searched_text(value: &str) -> &str {
    value.trim_matches(is_stripped)
}

/// True when `value` can be put into `slot` of a request:
///
/// - it is at most 12,000 bytes, and 8 bytes or more are left without the white space, the
///   control characters and U+FEFF at its ends. The search of a response looks for no shorter
///   form, so no node sends a shorter value;
/// - for the slots `header:<name>`, `basic:user` and `basic:password` it holds no control
///   character: inside a header a value is written as it is;
/// - for the slot `basic:user` it holds no `:`.
///
/// A node of the call role makes this check before it seals a value for a node of the send
/// role (`record_invalid`), and a node of the send role makes it on the value it opened
/// (`invalid_request`).
pub fn fits_request(value: &str, slot: &Slot) -> bool {
    let sized = value.len() <= limits::VAULT_VALUE_BYTES
        && searched_text(value).len() >= limits::REQUEST_VALUE_BYTES_MIN;
    sized
        && match slot {
            Slot::Field | Slot::Keypad => false,
            Slot::Header(_) => !value.chars().any(char::is_control),
            Slot::Basic(part) => part.admits(value),
            Slot::Query(_) | Slot::Form(_) | Slot::Json(_) | Slot::Path => true,
        }
}

/// True when `text`, the value of an `Accept` or of a `Content-Type` header, names no
/// character encoding but UTF-8: wherever the word `charset` stands in it, in any case of its
/// letters, it is the parameter `charset=utf-8` (also written `utf8`), with or without quotes
/// and blanks.
///
/// A node searches the bytes of a response for a value, and it writes a value into a body as
/// UTF-8. Under another character encoding the bytes of a value are not the bytes the node
/// searches for or wrote.
pub fn names_no_other_charset(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some((_, behind)) = rest.split_once("charset") {
        let behind = behind.trim_start_matches([' ', '\t']);
        let Some(stated) = behind.strip_prefix('=') else {
            return false;
        };
        let stated = stated.trim_start_matches([' ', '\t']);
        let stated = stated.strip_prefix('"').unwrap_or(stated);
        let end = stated
            .find(|character: char| {
                !(character.is_ascii_alphanumeric() || "-_".contains(character))
            })
            .unwrap_or(stated.len());
        let Some((named, behind)) = stated.split_at_checked(end) else {
            return false;
        };
        if !matches!(named, "utf-8" | "utf8") {
            return false;
        }
        rest = behind;
    }
    true
}

/// True for a header a server may read the credentials of an HTTP authentication scheme from:
/// `Authorization`, and every header whose name holds that word.
pub fn reads_credentials(name: &str) -> bool {
    header_key(name).contains("authorization")
}

/// True when `front`, the text of a header value in front of a placeholder, leaves the value
/// to itself: it is empty, or it ends with a blank, `=`, `:` or `"`.
pub fn stands_free(front: &str) -> bool {
    matches!(
        front.as_bytes().last(),
        None | Some(b' ' | b'=' | b':' | b'"')
    )
}

/// True when `front`, the text in front of a placeholder in the value of a header a server
/// reads credentials from, names none of [`REFUSED_SCHEMES`]: it is ASCII, and none of the
/// names stands in it, in any case of its letters and at any place.
pub fn states_no_scheme(front: &str) -> bool {
    let lower = front.to_ascii_lowercase();
    front.is_ascii() && !REFUSED_SCHEMES.iter().any(|scheme| lower.contains(scheme))
}

/// The scheme of HTTP Basic and the one blank behind it.
const BASIC_SCHEME: &str = "Basic ";

/// The credentials of HTTP Basic of a request in which a placeholder stands for one half:
/// which half that is, and the other half as the caller wrote it. Only
/// [`BasicCredentials::read`] creates one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicCredentials {
    part: BasicPart,
    other: String,
}

impl BasicCredentials {
    /// Reads the value of an `Authorization` header as credentials of HTTP Basic in which
    /// `placeholder` is the whole user-id or the whole password. `None` for every other
    /// value.
    ///
    /// The value is `Basic`, one blank, and the standard base64 of the credentials in the one
    /// form a writer of RFC 4648 section 4 gives, and nothing else. The bytes of that text are
    /// UTF-8 and hold a colon: the first colon parts the user-id from the password. The
    /// placeholder occurs once in the credentials, and it is the whole of one half.
    pub fn read(header: &str, placeholder: &str) -> Option<BasicCredentials> {
        let encoded = header.strip_prefix(BASIC_SCHEME)?;
        let decoded = STANDARD.decode(encoded).ok()?;
        if STANDARD.encode(&decoded) != encoded {
            return None;
        }
        let credentials = String::from_utf8(decoded).ok()?;
        let (user_id, password) = credentials.split_once(':')?;
        if occurrences(credentials.as_bytes(), placeholder.as_bytes()) != 1 {
            return None;
        }
        let (part, other) = match (user_id == placeholder, password == placeholder) {
            (true, false) => (BasicPart::UserId, password),
            (false, true) => (BasicPart::Password, user_id),
            _ => return None,
        };
        Some(BasicCredentials {
            part,
            other: other.to_string(),
        })
    }

    /// The half the placeholder stands for.
    pub fn part(&self) -> BasicPart {
        self.part
    }

    /// The value of the `Authorization` header with `value` in the place of the placeholder:
    /// `Basic`, one blank, and the standard base64 of `user-id:password`. The result holds the
    /// value, so it is a secret.
    fn written(&self, value: &Secret<String>) -> Secret<String> {
        let value = value.expose_secret().as_str();
        let (user_id, password) = match self.part {
            BasicPart::UserId => (value, self.other.as_str()),
            BasicPart::Password => (self.other.as_str(), value),
        };
        // Both buffers have their final size: no part of the value is left behind by a
        // growth.
        let mut credentials = String::with_capacity(user_id.len() + 1 + password.len());
        credentials.push_str(user_id);
        credentials.push(':');
        credentials.push_str(password);
        let credentials = Secret::new(credentials);
        let length = credentials.expose_secret().len();
        let mut written = String::with_capacity(BASIC_SCHEME.len() + length.div_ceil(3) * 4);
        written.push_str(BASIC_SCHEME);
        STANDARD.encode_string(credentials.expose_secret().as_bytes(), &mut written);
        Secret::new(written)
    }
}

/// How often `needle` occurs in `text`, counted from every position.
pub fn occurrences(text: &[u8], needle: &[u8]) -> usize {
    match needle.is_empty() || needle.len() > text.len() {
        true => 0,
        false => text
            .windows(needle.len())
            .filter(|window| *window == needle)
            .count(),
    }
}

/// True when `placeholder` is the whole value of exactly one pair `name=placeholder` of
/// `pairs`, a text of pairs joined by `&` (a query, or a form body), and occurs nowhere else
/// in it.
pub fn is_the_value_of(pairs: &[u8], name: &str, placeholder: &str) -> bool {
    let wanted = [name.as_bytes(), b"=", placeholder.as_bytes()].concat();
    occurrences(pairs, placeholder.as_bytes()) == 1
        && pairs
            .split(|byte| *byte == b'&')
            .filter(|pair| *pair == wanted.as_slice())
            .count()
            == 1
}

/// The request a value is put into, without the value: what the caller of `vault/handoff`
/// states, what the event of the use records and what the envelope carries. `placeholder`
/// stands where the value goes.
///
/// | Key | Form |
/// | --- | --- |
/// | `method` | one of `GET`, `POST`, `PUT`, `PATCH`, `DELETE` |
/// | `host` | a host ([`is_host`]). The request goes to port 443 of it |
/// | `path` | starts with `/`: at most 8,192 bytes of printable ASCII (0x21 to 0x7e) without `?` and `#` |
/// | `query` | at most 8,192 bytes of printable ASCII without `#`. The empty string for a request without a query |
/// | `slot` | a slot of a request: not `field` |
/// | `placeholder` | a placeholder ([`is_placeholder`]) |
/// | `body_bytes`, `body_sha256` | the length of the body (at most 64 MiB) and its SHA-256 in lower-case hexadecimal: 0 and the empty string for a request without a body. The body is the one the caller sends to the node of the send role, with the placeholder in it |
///
/// The placeholder and the address agree with the slot. For the slot `path` the placeholder
/// occurs once in the path and not in the query, and the path in front of it does not end with
/// the beginning of a percent escape ([`leaves_the_value_alone`]). For a slot `query:<name>`
/// exactly one piece of the query is the name, `=` and the placeholder, and the placeholder
/// occurs nowhere else in the address. For every other slot it occurs neither in the path nor
/// in the query.
///
/// Only [`BoundRequest::from_value`] creates one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundRequest {
    method: String,
    host: String,
    path: String,
    query: String,
    slot: Slot,
    slot_text: String,
    placeholder: String,
    body_bytes: u64,
    body_sha256: String,
}

impl BoundRequest {
    /// Reads a request object. Every value of another form is `invalid_request`.
    pub fn from_value(value: &Value) -> Result<BoundRequest, ProtocolError> {
        const INVALID: ProtocolError = ProtocolError::InvalidRequest;
        let text = |key: &str| value.get(key).and_then(Value::as_str);
        let method = text("method").ok_or(INVALID)?;
        let host = text("host").ok_or(INVALID)?;
        let path = text("path").ok_or(INVALID)?;
        let query = text("query").ok_or(INVALID)?;
        let slot_text = text("slot").ok_or(INVALID)?;
        let placeholder = text("placeholder").ok_or(INVALID)?;
        let body_sha256 = text("body_sha256").ok_or(INVALID)?;
        let body_bytes = value
            .get("body_bytes")
            .and_then(Value::as_u64)
            .ok_or(INVALID)?;
        let printable = |text: &str| text.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
        let addressed = path.starts_with('/')
            && path.len() <= limits::ADDRESS_BYTES
            && query.len() <= limits::ADDRESS_BYTES
            && printable(path)
            && printable(query)
            && !path.contains(['?', '#'])
            && !query.contains('#');
        let hashed = match body_bytes {
            0 => body_sha256.is_empty(),
            _ => crate::encoding::is_hex(body_sha256, 64),
        };
        if !METHODS.contains(&method)
            || !is_host(host)
            || !addressed
            || !is_placeholder(placeholder)
            || !hashed
            || body_bytes > limits::BODY_BYTES as u64
        {
            return Err(INVALID);
        }
        let slot = Slot::parse(slot_text).ok_or(INVALID)?;
        let in_path = occurrences(path.as_bytes(), placeholder.as_bytes());
        let in_query = occurrences(query.as_bytes(), placeholder.as_bytes());
        let placed = match &slot {
            // An input field of a web page and the keypad of a call are no places of a request.
            Slot::Field | Slot::Keypad => false,
            Slot::Path => {
                let front = path.split(placeholder).next().unwrap_or_default();
                in_path == 1 && in_query == 0 && leaves_the_value_alone(front.as_bytes())
            }
            Slot::Query(name) => {
                in_path == 0 && is_the_value_of(query.as_bytes(), name, placeholder)
            }
            Slot::Header(_) | Slot::Form(_) | Slot::Json(_) | Slot::Basic(_) => {
                in_path == 0 && in_query == 0
            }
        };
        if !placed {
            return Err(INVALID);
        }
        Ok(BoundRequest {
            method: method.to_string(),
            host: host.to_string(),
            path: path.to_string(),
            query: query.to_string(),
            slot,
            slot_text: slot_text.to_string(),
            placeholder: placeholder.to_string(),
            body_bytes,
            body_sha256: body_sha256.to_string(),
        })
    }

    /// The request object: the eight keys in the order of the table.
    pub fn to_value(&self) -> Value {
        serde_json::json!({
            "method": self.method,
            "host": self.host,
            "path": self.path,
            "query": self.query,
            "slot": self.slot_text,
            "placeholder": self.placeholder,
            "body_bytes": self.body_bytes,
            "body_sha256": self.body_sha256,
        })
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    /// The host: the request goes to port 443 of it, and to no other host.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The path, with the placeholder in it when the slot is `path`.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The query without its `?`, with the placeholder in it when the slot is a query
    /// parameter. Empty for a request without a query.
    pub fn query(&self) -> &str {
        &self.query
    }

    /// The place of the value.
    pub fn slot(&self) -> &Slot {
        &self.slot
    }

    /// The slot as the request names it.
    pub fn slot_text(&self) -> &str {
        &self.slot_text
    }

    /// The text that stands where the value goes.
    pub fn placeholder(&self) -> &str {
        &self.placeholder
    }

    /// The length of the body.
    pub fn body_bytes(&self) -> u64 {
        self.body_bytes
    }

    /// The SHA-256 of the body in lower-case hexadecimal, the empty string for a request
    /// without a body.
    pub fn body_sha256(&self) -> &str {
        &self.body_sha256
    }
}

/// Seals a value and the one request it is for to a node of the send role, as a node of the
/// call role does in `vault/handoff` after the record of the use was stored:
///
/// ```text
/// payload  = UTF-8(JSON {"v":4,"type":"vault_send","to":"<node of the send role>","time_ms":n,
///                        "not_after_ms":n,"nonce":b64u(16 random bytes),"user_id":"...","value":"...",
///                        "request":{...}})
/// envelope = JSON {"v":4,"to":"<node>","enc":b64u,"ct":b64u}
///            HPKE seal: recipient = the sealing public key of that node,
///                       info = UTF-8("pickle.secure.v4.vault-send"), aad = UTF-8(<node>), plaintext = payload
/// ```
///
/// `to` is the binding of a node of the send role the caller verified. `time_ms` is the node
/// time, and `not_after_ms` is 30,000 after it. `nonce` and `random` are fresh random bytes.
///
/// The envelope has no signature of the node. A node of the send role does not judge who made
/// an envelope: it holds no secret of its own, and what an envelope makes it do is send the
/// value inside it to the host inside it. A value that cannot be put into the slot of the
/// request ([`fits_request`]) is `record_invalid`, and no envelope is made.
pub fn seal_send(
    to: &Binding,
    time_ms: u64,
    nonce: &[u8; 16],
    user_id: &str,
    value: &Secret<String>,
    request: &BoundRequest,
    random: &[u8; 32],
) -> Result<Value, ProtocolError> {
    if !fits_request(value.expose_secret(), request.slot()) {
        return Err(ProtocolError::RecordInvalid);
    }
    let node = to.node();
    let mut body = serde_json::json!({
        "v": VERSION,
        "type": "vault_send",
        "to": node,
        "time_ms": time_ms,
        "not_after_ms": time_ms.saturating_add(limits::SEND_ENVELOPE_MS),
        "nonce": b64u(nonce),
        "user_id": user_id,
        "value": value.expose_secret(),
        "request": request.to_value(),
    });
    let payload = Secret::new(to_json(&body));
    wipe_json(&mut body);
    let (enc, ct) = hpke_seal(
        &to.seal,
        purpose::VAULT_SEND.as_bytes(),
        node.as_bytes(),
        payload.expose_secret(),
        random,
    )?;
    Ok(serde_json::json!({
        "v": VERSION,
        "to": node,
        "enc": b64u(&enc),
        "ct": b64u(&ct),
    }))
}

/// What a node of the send role opened from an envelope: the value and the one request it is
/// for. Only [`open_send`] creates one.
#[derive(Debug)]
pub struct VaultSend {
    time_ms: u64,
    not_after_ms: u64,
    nonce: [u8; 16],
    user_id: String,
    value: Secret<String>,
    request: BoundRequest,
}

impl VaultSend {
    /// The node time of the node that made the envelope.
    pub fn time_ms(&self) -> u64 {
        self.time_ms
    }

    /// The end of the envelope: a node of the send role begins no request for it from this
    /// time on, and takes no envelope whose end is more than 60,000 ahead of its own time.
    pub fn not_after_ms(&self) -> u64 {
        self.not_after_ms
    }

    /// The number of the envelope. A node of the send role sends the request of one number
    /// once.
    pub fn nonce(&self) -> &[u8; 16] {
        &self.nonce
    }

    /// The account the value belongs to.
    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    /// The length of the value in bytes: what the search of the response holds back grows
    /// with it.
    pub fn value_bytes(&self) -> usize {
        self.value.expose_secret().len()
    }

    /// The value.
    pub fn value(&self) -> &Secret<String> {
        &self.value
    }

    /// The request the value is for.
    pub fn request(&self) -> &BoundRequest {
        &self.request
    }
}

/// Opens the envelope of `vault/send` as the node of the send role it was sealed for.
///
/// | Check | Failure |
/// | --- | --- |
/// | the envelope is an object with the texts `to`, `enc` and `ct` | `invalid_request` |
/// | `envelope.v` is 4 | `unsupported_version` |
/// | `envelope.to` is the identifier of this node | `wrong_node` |
/// | `enc` and `ct` are base64url and the envelope opens with the sealing key of this node | `open_failed` |
/// | the payload is a JSON object | `invalid_request` |
/// | `payload.v` is 4 | `unsupported_version` |
/// | `payload.type` is `vault_send` | `invalid_request` |
/// | `payload.to` is the identifier of this node | `wrong_node` |
/// | the two times are integers, `nonce` is the base64url of 16 bytes, `user_id` keeps the rule of the names, `request` is a request object, and `value` can be put into the slot of that request ([`fits_request`]) | `invalid_request` |
///
/// The time of the node and the single use of `nonce` are the caller's to check.
pub fn open_send(keys: &NodeKeys, envelope: &Value) -> Result<VaultSend, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    let object = envelope.as_object().ok_or(INVALID)?;
    let text = |key: &str| object.get(key).and_then(Value::as_str).ok_or(INVALID);
    let (to, enc, ct) = (text("to")?, text("enc")?, text("ct")?);
    if object.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let node = keys.node();
    if to != node {
        return Err(ProtocolError::WrongNode);
    }
    let enc = b64u_decode(enc).map_err(|_| ProtocolError::OpenFailed)?;
    let ct = b64u_decode(ct).map_err(|_| ProtocolError::OpenFailed)?;
    let payload = keys
        .open(&enc, purpose::VAULT_SEND.as_bytes(), node.as_bytes(), &ct)
        .map_err(|_| ProtocolError::OpenFailed)?;
    // The opened envelope holds the value, so its parsed form is a secret as well.
    let mut body: Value = serde_json::from_slice(payload.expose_secret()).map_err(|_| INVALID)?;
    let result = read_send(&node, &body);
    wipe_json(&mut body);
    result
}

fn read_send(node: &str, body: &Value) -> Result<VaultSend, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    if !body.is_object() {
        return Err(INVALID);
    }
    if body.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let text = |key: &str| body.get(key).and_then(Value::as_str).ok_or(INVALID);
    let number = |key: &str| {
        body.get(key)
            .and_then(Value::as_u64)
            .filter(|number| *number <= limits::INTEGER_MAX)
            .ok_or(INVALID)
    };
    if text("type")? != "vault_send" {
        return Err(INVALID);
    }
    if text("to")? != node {
        return Err(ProtocolError::WrongNode);
    }
    let user_id = text("user_id")?;
    let value = text("value")?;
    let request = BoundRequest::from_value(body.get("request").ok_or(INVALID)?)?;
    if !is_valid_name(user_id) || !fits_request(value, request.slot()) {
        return Err(INVALID);
    }
    Ok(VaultSend {
        time_ms: number("time_ms")?,
        not_after_ms: number("not_after_ms")?,
        nonce: b64u_decode_array(text("nonce")?)?,
        user_id: user_id.to_string(),
        value: Secret::new(value.to_string()),
        request,
    })
}

/// The value of a header of an outgoing request: a text of the caller, or a text the value was
/// written into.
#[derive(Debug)]
pub enum HeaderText {
    Plain(String),
    Secret(Secret<String>),
}

impl HeaderText {
    fn len(&self) -> usize {
        match self {
            HeaderText::Plain(text) => text.len(),
            HeaderText::Secret(text) => text.expose_secret().len(),
        }
    }
}

/// The body of an outgoing request as the runs of bytes it is made of.
#[derive(Debug)]
pub struct Body<'a> {
    /// The body of the caller in front of the placeholder. It is the whole body when the value
    /// is not written into the body.
    pub before: &'a [u8],
    /// The value as it is written in the place of the placeholder, when the slot is a place of
    /// the body.
    pub written: Option<Secret<Vec<u8>>>,
    /// The body of the caller behind the placeholder.
    pub after: &'a [u8],
}

impl Body<'_> {
    /// The length of the body with the value written into it: the `content-length`.
    pub fn len(&self) -> usize {
        let written = self
            .written
            .as_ref()
            .map_or(0, |written| written.expose_secret().len());
        self.before.len() + written + self.after.len()
    }

    /// True for a request without a body.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The request a node of the send role sends: the request of an envelope with the headers and
/// the body of the caller, and the value at the slot of the envelope and nowhere else. Only
/// [`outgoing_request`] creates one.
#[derive(Debug)]
pub struct OutgoingRequest<'a> {
    method: String,
    host: String,
    target: Secret<String>,
    headers: Vec<(String, HeaderText)>,
    body: Body<'a>,
}

impl<'a> OutgoingRequest<'a> {
    /// The method.
    pub fn method(&self) -> &str {
        &self.method
    }

    /// The host: the request goes to port 443 of it. It is the TLS server name and the value
    /// of the `Host` header.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The request target in origin form: the path, and `?` with the query when the request
    /// has one. It holds the value when the slot is `path` or a query parameter.
    pub fn target(&self) -> &Secret<String> {
        &self.target
    }

    /// The headers in the order they are sent in, with their names in lower case: `host`,
    /// `content-length` (when the body is not empty or the method is `POST`, `PUT` or
    /// `PATCH`), `accept-encoding: identity`, the headers of the caller the node does not
    /// drop, and `connection: close`.
    pub fn headers(&self) -> &[(String, HeaderText)] {
        &self.headers
    }

    /// The body: the body of the caller with the value written in the place of the
    /// placeholder when the slot is a place of the body.
    pub fn body(&self) -> &Body<'a> {
        &self.body
    }

    /// The bytes of the request as HTTP/1.1 writes it: the request line, the headers, an empty
    /// line and the body. They hold the value, so they are a secret: they leave a node of the
    /// send role over the TLS connection to the host of the request and nowhere else.
    pub fn to_bytes(&self) -> Secret<Vec<u8>> {
        const REQUEST_LINE_END: &[u8] = b" HTTP/1.1\r\n";
        // The buffer has its final size: no part of the value is left behind by a growth.
        let headers: usize = self
            .headers
            .iter()
            .map(|(name, value)| name.len() + 2 + value.len() + 2)
            .sum();
        let length = self.method.len()
            + 1
            + self.target.expose_secret().len()
            + REQUEST_LINE_END.len()
            + headers
            + 2
            + self.body.len();
        let mut bytes = Vec::with_capacity(length);
        bytes.extend_from_slice(self.method.as_bytes());
        bytes.push(b' ');
        bytes.extend_from_slice(self.target.expose_secret().as_bytes());
        bytes.extend_from_slice(REQUEST_LINE_END);
        for (name, value) in &self.headers {
            bytes.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(b": ");
            match value {
                HeaderText::Plain(text) => bytes.extend_from_slice(text.as_bytes()),
                HeaderText::Secret(text) => {
                    bytes.extend_from_slice(text.expose_secret().as_bytes())
                }
            }
            bytes.extend_from_slice(b"\r\n");
        }
        bytes.extend_from_slice(b"\r\n");
        bytes.extend_from_slice(self.body.before);
        if let Some(written) = &self.body.written {
            bytes.extend_from_slice(written.expose_secret());
        }
        bytes.extend_from_slice(self.body.after);
        Secret::new(bytes)
    }
}

/// One header of the caller: its name as it was given, the key its name is compared by, and
/// its value.
struct CallerHeader {
    name: String,
    key: String,
    value: String,
}

/// Reads the headers of the caller: an array of `[name, value]` pairs, or nothing. A name that
/// is not made of the token characters of HTTP and a value with a control character are
/// `invalid_request`. A header of [`REFUSED_HEADERS`] is `not_allowed`, and so is an `Accept`
/// header that names another character encoding than UTF-8.
fn caller_headers(headers: Option<&Value>) -> Result<Vec<CallerHeader>, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    let Some(headers) = headers.filter(|headers| !headers.is_null()) else {
        return Ok(Vec::new());
    };
    let mut pairs = Vec::new();
    for pair in headers.as_array().ok_or(INVALID)? {
        let (name, value) = match pair.as_array().map(Vec::as_slice) {
            Some([name, value]) => (
                name.as_str().ok_or(INVALID)?,
                value.as_str().ok_or(INVALID)?,
            ),
            _ => return Err(INVALID),
        };
        if !is_token(name) || value.chars().any(char::is_control) {
            return Err(INVALID);
        }
        let key = header_key(name);
        if REFUSED_HEADERS.contains(&key.as_str())
            || (key == "accept" && !names_no_other_charset(value))
        {
            return Err(ProtocolError::NotAllowed);
        }
        pairs.push(CallerHeader {
            name: name.to_string(),
            key,
            value: value.to_string(),
        });
    }
    Ok(pairs)
}

/// The media type of the one `Content-Type` header of the caller, in lower case and without
/// its parameters. `None` when the headers of the caller do not say that a server reads the
/// bytes of the body as the node read them: no such header, more than one, one whose name is
/// written with `_`, one that states a `charset` other than UTF-8, or a `Content-Encoding`
/// next to it.
fn content_type(headers: &[CallerHeader]) -> Option<String> {
    let mut stated = headers.iter().filter(|header| header.key == "content-type");
    let (first, second) = (stated.next()?, stated.next());
    let coded = headers
        .iter()
        .any(|header| header.key == "content-encoding");
    let media_type = first.value.split(';').next().unwrap_or_default();
    let in_utf8 = names_no_other_charset(&first.value);
    (second.is_none() && !coded && in_utf8 && first.name.eq_ignore_ascii_case("content-type"))
        .then(|| media_type.trim().to_ascii_lowercase())
}

/// True when every byte of `body` is one a form body is written with: a letter, a digit, or
/// one of ``-._~*!'()%+=&,:@/$;[]``.
fn is_form_text(body: &[u8]) -> bool {
    body.iter()
        .all(|byte| byte.is_ascii_alphanumeric() || b"-._~*!'()%+=&,:@/$;[]".contains(byte))
}

/// The strings of the members a path of keys names in a JSON object, each borrowed from the
/// text of the document. A member that is no string, a string that is written with an escape
/// and an object that names a key of the path twice are errors: the placeholder stands in a
/// JSON body as it is, at a member a reader of the document finds in one way.
struct Members<'k>(&'k [String]);

impl<'de> DeserializeSeed<'de> for Members<'_> {
    type Value = Vec<&'de str>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Members<'_> {
    type Value = Vec<&'de str>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut found = Vec::new();
        let mut named = false;
        // The path names one key or more: a path without a key names no member.
        let Some((first, deeper)) = self.0.split_first() else {
            return Err(A::Error::custom("a path without a key"));
        };
        while let Some(key) = map.next_key::<String>()? {
            if key != *first {
                map.next_value::<IgnoredAny>()?;
                continue;
            }
            // Readers of JSON do not agree on which of two members of one name counts.
            if std::mem::replace(&mut named, true) {
                return Err(A::Error::custom("a key of the path occurs twice"));
            }
            match deeper {
                [] => found.push(map.next_value::<&'de str>()?),
                _ => found.extend(map.next_value_seed(Members(deeper))?),
            }
        }
        Ok(found)
    }
}

/// True when `body` is a JSON document whose member at `keys` (object keys from the outside
/// in) exists and is the string `placeholder`, written without an escape.
fn is_the_json_string_at(body: &[u8], keys: &[String], placeholder: &str) -> bool {
    if keys.is_empty() || std::str::from_utf8(body).is_err() {
        return false;
    }
    let mut document = serde_json::Deserializer::from_slice(body);
    let Ok(found) = Members(keys).deserialize(&mut document) else {
        return false;
    };
    document.end().is_ok() && found == [placeholder]
}

/// The hexadecimal digit of `half`, one half of a byte, in a table of sixteen digits.
fn digit_of(digits: &[u8; 16], half: u8) -> u8 {
    digits.get(usize::from(half & 15)).copied().unwrap_or(b'0')
}

/// The value as it is written in a path, in a query parameter and in a form field: every byte
/// outside the unreserved characters of RFC 3986 as a percent escape. No byte of the value can
/// end the segment, the parameter or the field it is written into.
fn percent_encoded(value: &Secret<String>) -> Secret<Vec<u8>> {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let bytes = value.expose_secret().as_bytes();
    // The longest form: no buffer that holds a part of the value is left behind by a growth.
    let mut encoded = Vec::with_capacity(bytes.len() * 3);
    for byte in bytes {
        match byte.is_ascii_alphanumeric() || b"-._~".contains(byte) {
            true => encoded.push(*byte),
            false => encoded.extend_from_slice(&[
                b'%',
                digit_of(DIGITS, byte >> 4),
                digit_of(DIGITS, byte & 15),
            ]),
        }
    }
    Secret::new(encoded)
}

/// The value as the content of a JSON string: `"`, `\` and the control characters escaped. No
/// byte of the value can end the string it is written into.
fn json_escaped(value: &Secret<String>) -> Secret<Vec<u8>> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let bytes = value.expose_secret().as_bytes();
    let mut escaped = Vec::with_capacity(bytes.len() * 6);
    for byte in bytes {
        match byte {
            b'"' => escaped.extend_from_slice(b"\\\""),
            b'\\' => escaped.extend_from_slice(b"\\\\"),
            0x00..=0x1f => escaped.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                digit_of(DIGITS, byte >> 4),
                digit_of(DIGITS, byte & 15),
            ]),
            _ => escaped.push(*byte),
        }
    }
    Secret::new(escaped)
}

/// The place of the first occurrence of `needle` in `text`.
fn find(text: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > text.len() {
        return None;
    }
    text.windows(needle.len())
        .position(|window| window == needle)
}

/// `text` with its one occurrence of `placeholder` replaced by `written`.
fn spliced(text: &str, placeholder: &str, written: &Secret<Vec<u8>>) -> Option<Secret<String>> {
    let (before, after) = text.split_once(placeholder)?;
    let written = std::str::from_utf8(written.expose_secret()).ok()?;
    let mut result = String::with_capacity(before.len() + written.len() + after.len());
    result.push_str(before);
    result.push_str(written);
    result.push_str(after);
    Some(Secret::new(result))
}

/// Builds the request of an opened envelope from the headers and the body of the caller of
/// `vault/send`, with the value at the slot of the envelope and nowhere else. `headers` is the
/// `headers` of the meta of the call (an array of `[name, value]` pairs, or nothing) and
/// `body` its payload.
///
/// A request that breaks one of these rules is not sent (`invalid_request`, and `not_allowed`
/// for a header the node refuses):
///
/// - the body is the body the envelope names, by its length and its SHA-256;
/// - the placeholder occurs once in the whole request (the names and the values of the
///   headers, the path, the query, the body), and that one occurrence is at the slot. For the
///   two slots of HTTP Basic it occurs nowhere as it stands: it is inside the base64 text of
///   the credentials;
/// - the value is written in the form of its place: as it is inside a header value,
///   percent-encoded in the path, in a query parameter and in a form field, and as the content
///   of a JSON string in a JSON body;
/// - `header:<name>`: the header is stated once, under its own name. The placeholder begins
///   its value or follows a blank, `=`, `:` or `"`. In `Authorization`, and in a header whose
///   name holds that word, the text in front of the placeholder is ASCII and holds none of
///   the words `basic`, `digest`, `negotiate` and `ntlm` in any case of its letters;
/// - `basic:user`, `basic:password`: the one `Authorization` header of the caller is `Basic`,
///   one blank and the standard base64 of `user-id:password`, and the placeholder is the whole
///   of the half the slot names. The node writes that header anew with the value as that
///   half. Credentials with the placeholder as the other half are not sent;
/// - `form:<name>`, `json:<name>`: the one `Content-Type` header of the caller is
///   `application/x-www-form-urlencoded` for a form slot, and `application/json` or a type
///   whose subtype ends with `+json` for a JSON slot. It names no `charset` but UTF-8, and the
///   caller states no `Content-Encoding`. For a form slot exactly one piece of the body is
///   the name, `=` and the placeholder. For a JSON slot the placeholder is the whole content
///   of the string member the name points at, written without an escape, and no object names
///   that member or an object on the way to it twice;
/// - the node drops the headers of [`DROPPED_HEADERS`] and refuses a call with a header of
///   [`REFUSED_HEADERS`] or with an `Accept` header that names another character encoding than
///   UTF-8. Header names are compared in lower case with `-` for `_`.
pub fn outgoing_request<'a>(
    send: &VaultSend,
    headers: Option<&Value>,
    body: &'a [u8],
) -> Result<OutgoingRequest<'a>, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    let request = send.request();
    let placeholder = request.placeholder();

    // The body is the body of the record of the use and of the envelope.
    let hash = match body.is_empty() {
        true => String::new(),
        false => hex(&Sha256::digest(body)),
    };
    if body.len() as u64 != request.body_bytes() || hash != request.body_sha256() {
        return Err(INVALID);
    }

    // The placeholder occurs once in the whole request. For a slot of HTTP Basic it is inside
    // the base64 text of the credentials, and occurs nowhere in the request as it stands.
    let pairs = caller_headers(headers)?;
    let in_headers: usize = pairs
        .iter()
        .map(|header| {
            occurrences(header.name.as_bytes(), placeholder.as_bytes())
                + occurrences(header.value.as_bytes(), placeholder.as_bytes())
        })
        .sum();
    let in_address = occurrences(request.path().as_bytes(), placeholder.as_bytes())
        + occurrences(request.query().as_bytes(), placeholder.as_bytes());
    let in_body = occurrences(body, placeholder.as_bytes());
    match (request.slot(), in_headers + in_address + in_body) {
        (Slot::Basic(_), 0) => {}
        (Slot::Basic(_), _) => return Err(INVALID),
        (_, 1) => {}
        _ => return Err(INVALID),
    }

    // That one occurrence is at the slot, and the value takes its place there in the form of
    // the place.
    let value = send.value();
    let address = match request.query().is_empty() {
        true => request.path().to_string(),
        false => format!("{}?{}", request.path(), request.query()),
    };
    let mut target = Secret::new(address.clone());
    let mut sent_body = Body {
        before: body,
        written: None,
        after: &[],
    };
    let mut secret_header: Option<(usize, Secret<String>)> = None;
    let split_body = |written: Secret<Vec<u8>>| -> Result<Body<'a>, ProtocolError> {
        let at = find(body, placeholder.as_bytes()).ok_or(INVALID)?;
        Ok(Body {
            before: body.get(..at).ok_or(INVALID)?,
            written: Some(written),
            after: body.get(at + placeholder.len()..).ok_or(INVALID)?,
        })
    };
    match request.slot() {
        Slot::Path | Slot::Query(_) if in_address == 1 => {
            target = spliced(&address, placeholder, &percent_encoded(value)).ok_or(INVALID)?;
        }
        Slot::Header(name) if in_headers == 1 => {
            // A server reads one header of a name: with two of them, which one it reads is its
            // own matter. And a name written with `_` is the header for a server that reads
            // `_` as `-`, and no header for another one.
            let mut stated = pairs
                .iter()
                .enumerate()
                .filter(|(_, header)| header.key == *name);
            let (at, header) = match (stated.next(), stated.next()) {
                (Some(one), None) => one,
                _ => return Err(INVALID),
            };
            let text = &header.value;
            let front = text.split(placeholder).next().unwrap_or_default();
            if !header.name.eq_ignore_ascii_case(name)
                || occurrences(text.as_bytes(), placeholder.as_bytes()) != 1
                || !stands_free(front)
                || (reads_credentials(name) && !states_no_scheme(front))
            {
                return Err(INVALID);
            }
            let as_it_is = Secret::new(value.expose_secret().as_bytes().to_vec());
            secret_header = Some((at, spliced(text, placeholder, &as_it_is).ok_or(INVALID)?));
        }
        Slot::Form(name) if in_body == 1 => {
            let stated = content_type(&pairs);
            let placed = stated.as_deref() == Some("application/x-www-form-urlencoded")
                && is_form_text(body)
                && is_the_value_of(body, name, placeholder);
            if !placed {
                return Err(INVALID);
            }
            sent_body = split_body(percent_encoded(value))?;
        }
        Slot::Json(keys) if in_body == 1 => {
            let stated = content_type(&pairs);
            let json = stated
                .as_deref()
                .is_some_and(|media| media == "application/json" || media.ends_with("+json"));
            if !json || !is_the_json_string_at(body, keys, placeholder) {
                return Err(INVALID);
            }
            sent_body = split_body(json_escaped(value))?;
        }
        Slot::Basic(part) => {
            // A server reads the credentials of one `Authorization` header.
            let mut stated = pairs
                .iter()
                .enumerate()
                .filter(|(_, header)| header.key == "authorization");
            let (at, header) = match (stated.next(), stated.next()) {
                (Some(one), None) => one,
                _ => return Err(INVALID),
            };
            let credentials = BasicCredentials::read(&header.value, placeholder).ok_or(INVALID)?;
            // The slot names the half, and the caller does not: a value that is bound as a
            // password does not leave as a user-id.
            if credentials.part() != *part {
                return Err(INVALID);
            }
            secret_header = Some((at, credentials.written(value)));
        }
        _ => return Err(INVALID),
    }

    let mut sent = vec![(
        "host".to_string(),
        HeaderText::Plain(request.host().to_string()),
    )];
    if !sent_body.is_empty() || matches!(request.method(), "POST" | "PUT" | "PATCH") {
        sent.push((
            "content-length".to_string(),
            HeaderText::Plain(sent_body.len().to_string()),
        ));
    }
    sent.push((
        "accept-encoding".to_string(),
        HeaderText::Plain("identity".to_string()),
    ));
    for (index, header) in pairs.iter().enumerate() {
        if DROPPED_HEADERS.contains(&header.key.as_str()) {
            continue;
        }
        let name = header.name.to_ascii_lowercase();
        match secret_header.take_if(|(at, _)| *at == index) {
            Some((_, written)) => sent.push((name, HeaderText::Secret(written))),
            None => sent.push((name, HeaderText::Plain(header.value.clone()))),
        }
    }
    sent.push((
        "connection".to_string(),
        HeaderText::Plain("close".to_string()),
    ));
    Ok(OutgoingRequest {
        method: request.method().to_string(),
        host: request.host().to_string(),
        target,
        headers: sent,
        body: sent_body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::{Env, LogStore, Role};
    use serde_json::json;

    fn reach(sites: Value, slots: Value) -> Option<Reach> {
        Reach::from_values(&sites, &slots)
    }

    #[test]
    fn names_hosts_and_slots_have_their_form() {
        for name in ["A", "OPENAI_API_KEY", "A1_", &"A".repeat(64) as &str] {
            assert!(is_name(name), "{name}");
        }
        for name in [
            "",
            "a",
            "1A",
            "_A",
            "A-B",
            "A b",
            &"A".repeat(65) as &str,
            "Á",
        ] {
            assert!(!is_name(name), "{name}");
        }
        for host in ["api.openai.com", "a.b", "x-1.example.co.kr", "a.b9c"] {
            assert!(is_host(host), "{host}");
        }
        for host in [
            "localhost",
            "API.openai.com",
            "api.openai.com.",
            "api.openai.com:443",
            "https://api.openai.com",
            "10.0.0.1",
            "host.0x7f",
            "-a.com",
            "a-.com",
            "a..com",
            "exämple.com",
            "",
        ] {
            assert!(!is_host(host), "{host}");
        }
        for slot in [
            "field",
            "path",
            "basic:user",
            "basic:password",
            "header:authorization",
            "header:x-api-key",
            "query:api_key",
            "form:token",
            "json:auth.token",
            "json:키",
        ] {
            assert_eq!(Slot::parse(slot).unwrap().to_string(), slot);
        }
        for slot in [
            "",
            "body",
            "basic",
            "basic:other",
            "header:",
            "header:Authorization",
            "header:host",
            "header:content_length",
            "header:x-forwarded-host",
            "query:a b",
            "query:a%20",
            "form:a=b",
            "json:",
            "json:a..b",
            "json:.a",
            "json:a b",
            &format!("query:{}", "a".repeat(65)) as &str,
        ] {
            assert_eq!(Slot::parse(slot), None, "{slot}");
        }
    }

    #[test]
    fn a_value_is_typed_into_pages_or_put_into_requests_and_never_both() {
        let typed = reach(json!(["shop.example"]), json!(["field"])).unwrap();
        assert!(typed.is_handed_out());
        assert!(typed.admits_field("shop.example"));
        assert!(typed.admits_field("pay.shop.example"));
        assert!(!typed.admits_field("notshop.example"));
        assert!(!typed.admits_field("example"));
        assert!(!typed.admits_request("shop.example", &Slot::Path));

        let sent = reach(
            json!(["api.openai.com"]),
            json!(["header:authorization", "query:key"]),
        )
        .unwrap();
        assert!(!sent.is_handed_out());
        assert!(sent.admits_request("api.openai.com", &Slot::Header("authorization".to_string())));
        // A request goes to one host: the host of a value names no host below it.
        assert!(!sent.admits_request(
            "files.api.openai.com",
            &Slot::Header("authorization".to_string())
        ));
        assert!(!sent.admits_request("api.openai.com", &Slot::Path));
        assert!(!sent.admits_field("api.openai.com"));

        let any = reach(json!("any"), json!(["field"])).unwrap();
        assert!(any.admits_field("whatever.example"));
        for (sites, slots) in [
            (json!(["a.example"]), json!(["field", "path"])),
            (json!("any"), json!(["path"])),
            (json!([]), json!(["field"])),
            (json!(["a.example", "a.example"]), json!(["field"])),
            (json!(["a.example"]), json!([])),
            (json!(["a.example"]), json!(["path", "path"])),
            (json!(["A.example"]), json!(["field"])),
            (json!("all"), json!(["field"])),
            (
                json!(["a.example"]),
                json!(["path", "query:a", "form:b", "json:c", "header:d"]),
            ),
            (
                json!(["a.b", "c.d", "e.f", "g.h", "i.j", "k.l", "m.n", "o.p", "q.r"]),
                json!(["field"]),
            ),
        ] {
            assert!(
                reach(sites.clone(), slots.clone()).is_none(),
                "{sites} {slots}"
            );
        }
    }

    #[test]
    fn the_plaintext_of_a_named_secret_is_read_and_a_value_of_every_host_is_no_record() {
        let bound = reach(json!(["api.openai.com"]), json!(["header:authorization"])).unwrap();
        let plaintext = device_plaintext("sk-secret-value", "OPENAI_API_KEY", &bound).unwrap();
        assert_eq!(plaintext.len(), 256);
        let read = NamedSecret::read(&Secret::new(plaintext.clone())).unwrap();
        assert_eq!(read.name, "OPENAI_API_KEY");
        assert_eq!(read.source, Source::Device);
        assert_eq!(read.reach, bound);
        assert_eq!(read.value.expose_secret(), "sk-secret-value");
        assert_eq!(
            NamedSecret::name_of(&Secret::new(plaintext)),
            "OPENAI_API_KEY"
        );

        let operator =
            operator_secret_plaintext(&Secret::new("value".to_string()), "NAME", &bound).unwrap();
        assert_eq!(
            String::from_utf8(operator.expose_secret().clone()).unwrap(),
            r#"{"value":"value","name":"NAME","sites":["api.openai.com"],"slots":["header:authorization"],"source":"operator"}"#
        );
        assert_eq!(
            NamedSecret::read(&operator).unwrap().source,
            Source::Operator
        );

        let invalid = |plaintext: Value| {
            NamedSecret::read(&Secret::new(to_json(&plaintext)))
                .map(|_| ())
                .unwrap_err()
        };
        let good = json!({"value": "v", "name": "NAME", "sites": ["a.example"], "slots": ["field"], "source": "device"});
        assert!(NamedSecret::read(&Secret::new(to_json(&good))).is_ok());
        for change in [
            (|plaintext: &mut Value| plaintext["sites"] = json!("all")) as fn(&mut Value),
            |plaintext| plaintext["sites"] = json!([]),
            |plaintext| plaintext["source"] = json!("backend"),
            |plaintext| {
                plaintext.as_object_mut().unwrap().remove("source");
            },
            |plaintext| plaintext["name"] = json!("name"),
            |plaintext| plaintext["slots"] = json!(["field", "path"]),
            |plaintext| plaintext["value"] = json!(5),
        ] {
            let mut changed = good.clone();
            change(&mut changed);
            assert_eq!(invalid(changed), ProtocolError::RecordInvalid);
        }
        assert_eq!(NamedSecret::name_of(&Secret::new(b"{}".to_vec())), "");
        // A value of every place is stored like a value of listed places: the record says
        // `"sites":"any"`, and a node reads it back.
        let any = reach(json!("any"), json!(["field", "keypad"])).unwrap();
        let device = device_plaintext("value", "NAME", &any).unwrap();
        let read = NamedSecret::read(&Secret::new(device)).unwrap();
        assert_eq!(read.reach.sites(), &Sites::Any);
        assert!(read.reach.is_handed_out());
        let operator =
            operator_secret_plaintext(&Secret::new("v".to_string()), "NAME", &any).unwrap();
        assert_eq!(
            NamedSecret::read(&operator).unwrap().reach.sites(),
            &Sites::Any
        );
    }

    #[test]
    fn the_padding_brings_a_plaintext_to_one_of_seven_lengths() {
        let bound = reach(json!(["a.example"]), json!(["field"])).unwrap();
        for (value_bytes, padded) in [
            (1usize, 256usize),
            (200, 512),
            (900, 1_024),
            (1_900, 2_048),
            (4_000, 4_096),
            (8_000, 8_192),
            (12_000, 12_272),
        ] {
            let plaintext = device_plaintext(&"v".repeat(value_bytes), "NAME", &bound).unwrap();
            assert_eq!(plaintext.len(), padded, "{value_bytes}");
        }
        assert!(device_plaintext(&"v".repeat(12_001), "NAME", &bound).is_none());
        assert!(device_plaintext("", "NAME", &bound).is_none());
        assert!(device_plaintext("a\0b", "NAME", &bound).is_none());
        assert_eq!(padded_length(256), Some(256));
        assert_eq!(padded_length(257), Some(512));
        assert_eq!(padded_length(12_273), None);
    }

    #[test]
    fn an_origin_has_its_form_and_the_grammar_of_a_host_decides_what_a_list_holds() {
        // The form: `https://`, then one character or more without a control character,
        // white space, `/`, `?`, `#`, `@` and `\`, 512 bytes at the most.
        for origin in [
            "http://shop.example",
            "https://",
            "shop.example",
            "",
            "https://shop.example/",
            "https://shop.example/login",
            "https://shop.example?next",
            "https://shop.example#top",
            "https://user@shop.example",
            "https://shop.example\\",
            "https://shop .example",
            "https://shop.example\n",
            "https://shop.example\u{a0}",
            "https://shop.example\u{7f}",
        ] {
            assert!(Origin::parse(origin).is_none(), "{origin:?}");
        }
        let longest = format!("https://{}", "a".repeat(504));
        assert_eq!(longest.len(), 512);
        assert!(Origin::parse(&longest).is_some());
        assert!(Origin::parse(&format!("{longest}a")).is_none());

        // What a browser gives as the origin of a document has the form, and the text in the
        // place of its host is compared as it stands.
        for (origin, host) in [
            ("https://shop.example", "shop.example"),
            ("https://pay.shop.example:8443", "pay.shop.example"),
            ("https://some_name.example.com", "some_name.example.com"),
            ("https://Shop.example", "Shop.example"),
            ("https://10.0.0.1", "10.0.0.1"),
            ("https://localhost:3000", "localhost"),
            ("https://[2001:db8::1]", ""),
            ("https://[2001:db8::1]:8443", ""),
            ("https://shop.example:", ""),
            ("https://shop.example:123456", ""),
            ("https://shop.example:80a", ""),
        ] {
            let read = Origin::parse(origin).unwrap_or_else(|| panic!("{origin}"));
            assert_eq!((read.as_str(), read.host()), (origin, host));
        }

        // A list of hosts holds a host of the grammar only, and `"any"` is every origin.
        let listed = reach(json!(["example.com", "shop.example"]), json!(["field"])).unwrap();
        let any = reach(json!("any"), json!(["field"])).unwrap();
        for origin in [
            "https://some_name.example.com",
            "https://Example.com",
            "https://Shop.example",
            "https://[2001:db8::1]:8443",
            "https://example.com:80a",
            "https://example.com.",
        ] {
            let origin = Origin::parse(origin).unwrap();
            assert!(!listed.admits_field(origin.host()), "{}", origin.as_str());
            assert!(any.admits_field(origin.host()), "{}", origin.as_str());
        }
        for origin in ["https://example.com", "https://pay.shop.example:8443"] {
            let origin = Origin::parse(origin).unwrap();
            assert!(listed.admits_field(origin.host()), "{}", origin.as_str());
        }
    }

    #[test]
    fn a_value_is_pressed_on_the_keypad_of_a_call_to_a_number_it_names() {
        for number in ["tel:+8215881234", "tel:+6831234", "tel:+123456789012345"] {
            assert!(is_phone(number), "{number}");
        }
        for text in [
            "tel:15881234",
            "tel:+0215881234",
            "tel:+82-1588-1234",
            "tel:+82 15881234",
            "tel:+1234567890123456",
            "tel:+123456",
            "+8215881234",
            "TEL:+8215881234",
            "tel:+82158812a4",
            "tel:+",
        ] {
            assert!(!is_phone(text), "{text}");
        }
        assert!(!is_host("tel:+8215881234"));

        let pressed = reach(json!(["tel:+8215881234"]), json!(["keypad"])).unwrap();
        assert!(pressed.is_handed_out());
        assert!(pressed.admits_keypad("tel:+8215881234"));
        assert!(!pressed.admits_keypad("tel:+8215881235"));
        assert!(!pressed.admits_field("shop.example"));
        assert!(!pressed.admits_request("shop.example", &Slot::Path));

        // A value of both slots names a place of each kind, and each place admits its own slot.
        let both = reach(
            json!(["shop.example", "tel:+8215881234"]),
            json!(["field", "keypad"]),
        )
        .unwrap();
        assert!(both.admits_field("pay.shop.example"));
        assert!(both.admits_keypad("tel:+8215881234"));
        assert!(!both.admits_field("tel:+8215881234"));
        assert!(!both.admits_keypad("shop.example"));

        // "any" is every place of the slots the value has.
        let anywhere = reach(json!("any"), json!(["field", "keypad"])).unwrap();
        assert!(anywhere.admits_field("whatever.example"));
        assert!(anywhere.admits_keypad("tel:+12025550123"));
        let typed_anywhere = reach(json!("any"), json!(["field"])).unwrap();
        assert!(!typed_anywhere.admits_keypad("tel:+12025550123"));
        let pressed_anywhere = reach(json!("any"), json!(["keypad"])).unwrap();
        assert!(!pressed_anywhere.admits_field("whatever.example"));

        // A value names no place it cannot be used at.
        for (sites, slots) in [
            (json!(["shop.example"]), json!(["keypad"])),
            (json!(["tel:+8215881234"]), json!(["field"])),
            (json!(["shop.example"]), json!(["field", "keypad"])),
            (json!(["tel:+8215881234"]), json!(["field", "keypad"])),
            (json!(["shop.example", "tel:+8215881234"]), json!(["field"])),
            (
                json!(["shop.example", "tel:+8215881234"]),
                json!(["keypad"]),
            ),
            (json!(["tel:+8215881234"]), json!(["path"])),
            (
                json!(["api.example.com", "tel:+8215881234"]),
                json!(["header:x-key"]),
            ),
            (json!(["tel:+8215881234"]), json!(["keypad", "path"])),
            (
                json!(["tel:+8215881234", "tel:+8215881234"]),
                json!(["keypad"]),
            ),
            (json!(["tel:15881234"]), json!(["keypad"])),
        ] {
            assert!(
                reach(sites.clone(), slots.clone()).is_none(),
                "{sites} {slots}"
            );
        }

        let origin = Origin::parse("tel:+8215881234").unwrap();
        assert_eq!(
            (origin.as_str(), origin.host(), origin.phone()),
            ("tel:+8215881234", "", Some("tel:+8215881234"))
        );
        assert_eq!(Origin::parse("https://shop.example").unwrap().phone(), None);
        assert!(Origin::parse("tel:15881234").is_none());
        assert!(Origin::parse("tel:+82 1588 1234").is_none());
        assert!(pressed.admits_keypad(origin.phone().unwrap()));
    }

    #[test]
    fn a_released_value_opens_for_the_call_it_answers_only() {
        let receiver = Receiver::from_random(&[0x21; 32]);
        let to = SealTo::parse(&receiver.seal_to()).unwrap();
        let origin = Origin::parse("https://pay.shop.example:8443").unwrap();
        assert_eq!(origin.host(), "pay.shop.example");
        let value = Secret::new("hunter2-password".to_string());
        let sealed = seal_released(
            &to,
            "user-1",
            "record-id",
            "password",
            &origin,
            &value,
            &[7u8; 32],
        )
        .unwrap();
        let opened = receiver
            .open("user-1", "record-id", "password", origin.as_str(), &sealed)
            .unwrap();
        assert_eq!(opened.as_slice(), b"hunter2-password");
        for (user_id, id, field, stated) in [
            ("user-2", "record-id", "password", origin.as_str()),
            ("user-1", "other-id", "password", origin.as_str()),
            ("user-1", "record-id", "totp", origin.as_str()),
            ("user-1", "record-id", "password", "https://shop.example"),
        ] {
            assert_eq!(
                receiver
                    .open(user_id, id, field, stated, &sealed)
                    .map(|_| ()),
                Err(ProtocolError::OpenFailed)
            );
        }
        assert!(SealTo::parse(&b64u(&[0u8; 32])).is_none());
        assert!(SealTo::parse("AQ").is_none());
        assert_eq!(
            released_member(Kind::VaultPassword, "password"),
            Some("value")
        );
        assert_eq!(released_member(Kind::VaultCard, "card_cvc"), Some("cvc"));
        assert_eq!(released_member(Kind::VaultCard, "password"), None);
        assert_eq!(released_member(Kind::Oauth, "value"), None);
        let card = Secret::new(br#"{"number":"4242424242424242","cvc":"123"}"#.to_vec());
        assert_eq!(read_member(&card, "cvc").unwrap().expose_secret(), "123");
        assert_eq!(
            read_member(&card, "value").map(|_| ()),
            Err(ProtocolError::RecordInvalid)
        );
        assert_eq!(
            totp_code(
                &Secret::new("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".to_string()),
                59_000
            )
            .unwrap()
            .expose_secret(),
            "287082"
        );
    }

    const PLACEHOLDER: &str = "pickle-placeholder-0001";

    fn request(slot: &str, path: &str, query: &str, body: &[u8]) -> Value {
        json!({
            "method": "POST",
            "host": "api.openai.com",
            "path": path,
            "query": query,
            "slot": slot,
            "placeholder": PLACEHOLDER,
            "body_bytes": body.len(),
            "body_sha256": if body.is_empty() { String::new() } else { hex(&Sha256::digest(body)) },
        })
    }

    #[test]
    fn the_placeholder_of_a_request_object_stands_where_its_slot_says() {
        let read = |value: &Value| BoundRequest::from_value(value).map(|_| ());
        assert_eq!(
            read(&request("header:authorization", "/v1/chat", "", b"")),
            Ok(())
        );
        assert_eq!(
            read(&request("path", &format!("/v1/{PLACEHOLDER}/x"), "", b"")),
            Ok(())
        );
        assert_eq!(
            read(&request(
                "query:key",
                "/v1",
                &format!("a=1&key={PLACEHOLDER}"),
                b""
            )),
            Ok(())
        );
        let invalid = Err(ProtocolError::InvalidRequest);
        // The placeholder outside the place of its slot.
        assert_eq!(
            read(&request(
                "header:authorization",
                &format!("/v1/{PLACEHOLDER}"),
                "",
                b""
            )),
            invalid
        );
        assert_eq!(read(&request("path", "/v1", "", b"")), invalid);
        assert_eq!(
            read(&request("path", &format!("/v1/%4{PLACEHOLDER}"), "", b"")),
            invalid
        );
        assert_eq!(
            read(&request("path", &format!("/v1/%25{PLACEHOLDER}"), "", b"")),
            invalid
        );
        assert_eq!(
            read(&request(
                "query:key",
                "/v1",
                &format!("key=x{PLACEHOLDER}"),
                b""
            )),
            invalid
        );
        assert_eq!(
            read(&request(
                "query:key",
                "/v1",
                &format!("key={PLACEHOLDER}&k2={PLACEHOLDER}"),
                b""
            )),
            invalid
        );
        assert_eq!(read(&request("field", "/v1", "", b"")), invalid);
        let change = |change: fn(&mut Value)| {
            let mut value = request("header:authorization", "/v1/chat", "", b"");
            change(&mut value);
            read(&value)
        };
        assert_eq!(change(|value| value["method"] = json!("TRACE")), invalid);
        assert_eq!(change(|value| value["host"] = json!("localhost")), invalid);
        assert_eq!(change(|value| value["path"] = json!("v1")), invalid);
        assert_eq!(change(|value| value["path"] = json!("/v1?x")), invalid);
        assert_eq!(change(|value| value["query"] = json!("a#b")), invalid);
        assert_eq!(
            change(|value| value["placeholder"] = json!("short")),
            invalid
        );
        assert_eq!(change(|value| value["body_bytes"] = json!(1)), invalid);
        assert_eq!(change(|value| value["body_sha256"] = json!("00")), invalid);
        assert_eq!(
            change(|value| value["body_bytes"] = json!(67_108_865u64)),
            invalid
        );
    }

    fn send_node() -> (NodeKeys, Binding) {
        let keys = NodeKeys::from_random(&[0x31; 32], &[0x32; 32]);
        let log = LogStore::new("log-store", "us-west-2", "000000000000", 4).unwrap();
        let binding = Binding::of(&keys, Env::Local, Role::Send, &log);
        (keys, binding)
    }

    fn opened(request: &Value, value: &str) -> Result<VaultSend, ProtocolError> {
        let (keys, binding) = send_node();
        let envelope = seal_send(
            &binding,
            1_000,
            &[9u8; 16],
            "user-1",
            &Secret::new(value.to_string()),
            &BoundRequest::from_value(request)?,
            &[5u8; 32],
        )?;
        open_send(&keys, &envelope)
    }

    #[test]
    fn an_envelope_opens_at_the_node_of_the_send_role_it_was_sealed_for() {
        let (keys, binding) = send_node();
        let value = Secret::new("sk-secret-value".to_string());
        let bound = BoundRequest::from_value(&request("header:authorization", "/v1/chat", "", b""))
            .unwrap();
        let envelope = seal_send(
            &binding, 1_000, &[9u8; 16], "user-1", &value, &bound, &[5u8; 32],
        )
        .unwrap();
        assert_eq!(envelope["v"], 4);
        assert_eq!(envelope["to"], keys.node());
        let send = open_send(&keys, &envelope).unwrap();
        assert_eq!(send.time_ms(), 1_000);
        assert_eq!(send.not_after_ms(), 31_000);
        assert_eq!(send.nonce(), &[9u8; 16]);
        assert_eq!(send.user_id(), "user-1");
        assert_eq!(send.value().expose_secret(), "sk-secret-value");
        assert_eq!(send.value_bytes(), 15);
        assert_eq!(send.request(), &bound);

        let other = NodeKeys::from_random(&[0x41; 32], &[0x42; 32]);
        assert_eq!(
            open_send(&other, &envelope).map(|_| ()),
            Err(ProtocolError::WrongNode)
        );
        let mut renamed = envelope.clone();
        renamed["to"] = json!(other.node());
        assert_eq!(
            open_send(&other, &renamed).map(|_| ()),
            Err(ProtocolError::OpenFailed)
        );
        let mut old = envelope.clone();
        old["v"] = json!(1);
        assert_eq!(
            open_send(&keys, &old).map(|_| ()),
            Err(ProtocolError::UnsupportedVersion)
        );
        // A value that cannot be put into the slot is sealed by no node.
        for (slot, value) in [
            ("header:authorization", "short"),
            ("header:authorization", "line\nbreak-value"),
            ("basic:user", "user:name-value"),
            ("header:authorization", "   pad   "),
        ] {
            let bound = BoundRequest::from_value(&request(slot, "/v1/chat", "", b"")).unwrap();
            assert_eq!(
                seal_send(
                    &binding,
                    1_000,
                    &[9u8; 16],
                    "user-1",
                    &Secret::new(value.to_string()),
                    &bound,
                    &[5u8; 32]
                )
                .map(|_| ()),
                Err(ProtocolError::RecordInvalid),
                "{slot} {value:?}"
            );
        }
        assert!(fits_request(
            "user-name-value",
            &Slot::Basic(BasicPart::UserId)
        ));
        assert!(fits_request(
            "pass:word-value",
            &Slot::Basic(BasicPart::Password)
        ));
        assert!(fits_request(
            "line\nbreak-value",
            &Slot::Json(vec!["a".to_string()])
        ));
        assert!(!fits_request(&"v".repeat(12_001), &Slot::Path));
    }

    fn sent(
        slot: &str,
        path: &str,
        query: &str,
        headers: Value,
        body: &[u8],
        value: &str,
    ) -> Result<String, ProtocolError> {
        let send = opened(&request(slot, path, query, body), value)?;
        let outgoing = outgoing_request(&send, Some(&headers), body)?;
        Ok(String::from_utf8(outgoing.to_bytes().expose_secret().clone()).unwrap())
    }

    #[test]
    fn the_value_is_written_at_its_slot_in_the_form_of_the_place() {
        let bearer = format!("Bearer {PLACEHOLDER}");
        assert_eq!(
            sent(
                "header:authorization",
                "/v1/chat",
                "a=1",
                json!([
                    ["Authorization", bearer],
                    ["Accept", "application/json"],
                    ["Host", "evil.example"]
                ]),
                b"",
                "sk-secret-value"
            )
            .unwrap(),
            concat!(
                "POST /v1/chat?a=1 HTTP/1.1\r\n",
                "host: api.openai.com\r\n",
                "content-length: 0\r\n",
                "accept-encoding: identity\r\n",
                "authorization: Bearer sk-secret-value\r\n",
                "accept: application/json\r\n",
                "connection: close\r\n",
                "\r\n"
            )
        );
        // The path and a query parameter: percent-encoded.
        assert!(sent(
            "path",
            &format!("/v1/{PLACEHOLDER}/x"),
            "",
            json!([]),
            b"",
            "a b/c?d#e%f"
        )
        .unwrap()
        .starts_with("POST /v1/a%20b%2Fc%3Fd%23e%25f/x HTTP/1.1\r\n"));
        assert!(sent(
            "query:key",
            "/v1",
            &format!("a=1&key={PLACEHOLDER}"),
            json!(null),
            b"",
            "va&lue=1+2 3"
        )
        .unwrap()
        .starts_with("POST /v1?a=1&key=va%26lue%3D1%2B2%203 HTTP/1.1\r\n"));
        // A form field.
        let form = format!("grant=x&token={PLACEHOLDER}&z=1");
        let written = sent(
            "form:token",
            "/v1",
            "",
            json!([[
                "Content-Type",
                "application/x-www-form-urlencoded; charset=UTF-8"
            ]]),
            form.as_bytes(),
            "va&lue=1 2",
        )
        .unwrap();
        assert!(
            written.ends_with("\r\n\r\ngrant=x&token=va%26lue%3D1%202&z=1"),
            "{written}"
        );
        assert!(written.contains("content-length: 34\r\n"), "{written}");
        // A string member of a JSON body.
        let body = format!(r#"{{"auth":{{"token":"{PLACEHOLDER}"}},"n":1}}"#);
        let written = sent(
            "json:auth.token",
            "/v1",
            "",
            json!([["content-type", "application/vnd.api+json"]]),
            body.as_bytes(),
            "quo\"te\\back\nline",
        )
        .unwrap();
        assert!(
            written.ends_with(r#"{"auth":{"token":"quo\"te\\back\u000aline"},"n":1}"#),
            "{written}"
        );
        // The halves of HTTP Basic: the node writes the header anew.
        let credentials = format!(
            "Basic {}",
            STANDARD.encode(format!("account:{PLACEHOLDER}"))
        );
        let written = sent(
            "basic:password",
            "/v1",
            "",
            json!([["Authorization", credentials]]),
            b"",
            "pass:word-value",
        )
        .unwrap();
        assert!(
            written.contains(&format!(
                "authorization: Basic {}\r\n",
                STANDARD.encode("account:pass:word-value")
            )),
            "{written}"
        );
    }

    #[test]
    fn a_request_that_is_not_the_request_of_its_envelope_is_not_sent() {
        let bearer = || format!("Bearer {PLACEHOLDER}");
        let header = |headers: Value| {
            sent(
                "header:authorization",
                "/v1/chat",
                "",
                headers,
                b"",
                "sk-secret-value",
            )
            .map(|_| ())
        };
        let invalid = Err(ProtocolError::InvalidRequest);
        assert_eq!(header(json!([["Authorization", bearer()]])), Ok(()));
        // The placeholder twice, in another header, and not at all.
        assert_eq!(
            header(json!([
                ["Authorization", bearer()],
                ["X-Copy", PLACEHOLDER]
            ])),
            invalid
        );
        assert_eq!(header(json!([["X-Api-Key", PLACEHOLDER]])), invalid);
        assert_eq!(header(json!([])), invalid);
        // The header stated twice, or under a name written with `_`.
        assert_eq!(
            header(json!([
                ["Authorization", bearer()],
                ["authorization", "Bearer other"]
            ])),
            invalid
        );
        // Behind the beginning of an escape, and behind the name of a scheme a server decodes.
        assert_eq!(
            header(json!([["Authorization", format!("Bearer%{PLACEHOLDER}")]])),
            invalid
        );
        assert_eq!(
            header(json!([["Authorization", format!("Basic {PLACEHOLDER}")]])),
            invalid
        );
        assert_eq!(
            header(json!([["Authorization", format!("NTLM {PLACEHOLDER}")]])),
            invalid
        );
        // Headers the node refuses.
        let refused = Err(ProtocolError::NotAllowed);
        assert_eq!(
            header(json!([
                ["Authorization", bearer()],
                ["X-HTTP-Method-Override", "DELETE"]
            ])),
            refused
        );
        assert_eq!(
            header(json!([
                ["Authorization", bearer()],
                ["x_forwarded_host", "evil.example"]
            ])),
            refused
        );
        assert_eq!(
            header(json!([
                ["Authorization", bearer()],
                ["Accept", "text/html; charset=utf-16"]
            ])),
            refused
        );
        assert_eq!(
            header(json!([["Authorization", bearer()], ["Bad Name", "x"]])),
            invalid
        );
        assert_eq!(
            header(json!([
                ["Authorization", bearer()],
                ["X-A", "line\r\nbreak"]
            ])),
            invalid
        );

        // Another body than the one the envelope names.
        let send = opened(
            &request("header:authorization", "/v1/chat", "", b"body"),
            "sk-secret-value",
        )
        .unwrap();
        let headers = json!([["Authorization", bearer()]]);
        assert_eq!(
            outgoing_request(&send, Some(&headers), b"ydob").map(|_| ()),
            invalid
        );
        assert!(outgoing_request(&send, Some(&headers), b"body").is_ok());

        // A form body that is not stated as one, and a JSON member that is named twice.
        let form = format!("token={PLACEHOLDER}");
        assert_eq!(
            sent(
                "form:token",
                "/v1",
                "",
                json!([["Content-Type", "text/plain"]]),
                form.as_bytes(),
                "value-of-8"
            )
            .map(|_| ()),
            invalid
        );
        assert_eq!(
            sent(
                "form:token",
                "/v1",
                "",
                json!([
                    ["Content-Type", "application/x-www-form-urlencoded"],
                    ["Content-Encoding", "gzip"]
                ]),
                form.as_bytes(),
                "value-of-8"
            )
            .map(|_| ()),
            invalid
        );
        let twice = format!(r#"{{"token":"x","token":"{PLACEHOLDER}"}}"#);
        assert_eq!(
            sent(
                "json:token",
                "/v1",
                "",
                json!([["Content-Type", "application/json"]]),
                twice.as_bytes(),
                "value-of-8"
            )
            .map(|_| ()),
            invalid
        );
        // A string that is the placeholder for a reader of JSON and is written with an escape,
        // and a string that holds an escape next to the placeholder.
        for content in [
            // The escape of the letter `p` and the rest of the placeholder.
            format!("{}{}{}", '\\', "u0070", &PLACEHOLDER[1..]),
            format!(r"\n{PLACEHOLDER}"),
            format!("x{PLACEHOLDER}"),
        ] {
            let body = format!(r#"{{"token":"{content}"}}"#);
            assert_eq!(
                sent(
                    "json:token",
                    "/v1",
                    "",
                    json!([["Content-Type", "application/json"]]),
                    body.as_bytes(),
                    "value-of-8"
                )
                .map(|_| ()),
                invalid,
                "{body}"
            );
        }
        // The placeholder as a member of another name, and as a member of an array.
        for body in [
            format!(r#"{{"other":"{PLACEHOLDER}"}}"#),
            format!(r#"{{"token":["{PLACEHOLDER}"]}}"#),
            format!(r#"["{PLACEHOLDER}"]"#),
        ] {
            assert_eq!(
                sent(
                    "json:token",
                    "/v1",
                    "",
                    json!([["Content-Type", "application/json"]]),
                    body.as_bytes(),
                    "value-of-8"
                )
                .map(|_| ()),
                invalid,
                "{body}"
            );
        }
        // The placeholder as the other half of the credentials than the slot names.
        let credentials = format!(
            "Basic {}",
            STANDARD.encode(format!("{PLACEHOLDER}:password"))
        );
        assert_eq!(
            sent(
                "basic:password",
                "/v1",
                "",
                json!([["Authorization", credentials]]),
                b"",
                "pass-word-value"
            )
            .map(|_| ()),
            invalid
        );
    }

    #[test]
    fn a_one_time_value_has_its_form_and_keeps_the_time_it_was_deposited_at() {
        let value = json!({
            "id": b64u(&[9u8; 16]), "name": "RESIDENT_NUMBER", "sites": "any",
            "slots": ["field"], "value": "900101-1234567", "deposited_ms": 1_800_000_000_000u64,
        });
        let held = HeldOneTime::from_value(&value).unwrap();
        assert_eq!(held.deposited_ms, 1_800_000_000_000);
        assert_eq!(held.one_time.reach.sites(), &Sites::Any);
        assert_eq!(held.written(), value);
        assert_eq!(
            held.clone().one_time.value.expose_secret(),
            "900101-1234567"
        );
        let invalid = |change: fn(&mut Value)| {
            let mut value = value.clone();
            change(&mut value);
            OneTime::from_value(&value).map(|_| ())
        };
        for change in [
            (|value: &mut Value| value["id"] = json!("AQ")) as fn(&mut Value),
            |value| value["name"] = json!("lower"),
            |value| value["slots"] = json!(["path"]),
            |value| value["value"] = json!(""),
            |value| value["value"] = json!("a\nb"),
            |value| value["value"] = json!("v".repeat(1_025)),
        ] {
            assert_eq!(invalid(change), Err(ProtocolError::InvalidRequest));
        }
        let mut without_time = value.clone();
        without_time.as_object_mut().unwrap().remove("deposited_ms");
        assert!(OneTime::from_value(&without_time).is_ok());
        assert!(HeldOneTime::from_value(&without_time).is_err());
        assert!(is_stored_value("a") && !is_stored_value("") && !is_stored_value("a\0"));
    }

    #[test]
    fn the_header_rules_of_a_request() {
        assert_eq!(header_key("Content_Length"), "content-length");
        assert!(is_reserved_header("X_Forwarded_Host"));
        assert!(!is_reserved_header("authorization"));
        for accept in [
            "application/json",
            "text/html; charset=UTF-8",
            "a; charset = \"utf8\"",
        ] {
            assert!(names_no_other_charset(accept), "{accept}");
        }
        for accept in [
            "text/html; charset=utf-16",
            "a; charset",
            "a; charset=latin1",
        ] {
            assert!(!names_no_other_charset(accept), "{accept}");
        }
        assert!(leaves_the_value_alone(b"/v1/"));
        assert!(!leaves_the_value_alone(b"/v1/%"));
        assert!(!leaves_the_value_alone(b"/v1/%4"));
        assert!(!leaves_the_value_alone(b"/v1/%25"));
        assert!(!leaves_the_value_alone(b"/v1/%252"));
        assert_eq!(searched_text("\u{feff} value \n"), "value");
        assert!(is_placeholder(PLACEHOLDER) && !is_placeholder("short"));
    }
}
