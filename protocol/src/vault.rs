//! The vault: the plaintext of a named secret, the places its value may go to, the one-time
//! value, and the value a node hands out to the process that asked for it.
//!
//! A named secret is one secret value under a name. Its value is bound to the places it may be
//! used at (`sites`). The places are part of the plaintext of its record, so whoever cannot
//! encrypt under the user key cannot change them:
//!
//! ```text
//! {"value":"...","name":"OPENAI_API_KEY","sites":"any","source":"device","pad":"..."}
//! ```
//!
//! A node hands the value out, sealed, to the process that asked for it, and that process uses
//! it at the origin it stated: it types it into an input field of a web page, presses it on
//! the keypad of a phone call, or sets it as an environment variable of a command of the
//! user's shell. A value whose `sites` is `"any"` is handed out for every origin. A value that
//! names its places is handed out for a web page of a host it names and for a call to a phone
//! number it names, and for no command: a node cannot tell where a command sends a value.
//!
//! The grammar of this module (names, hosts, phone numbers, the reach of a place) is
//! implemented in three places that give the same verdict on the same input: here, in the
//! secure program and in the backend. The three pass the same cases of
//! `protocol/vectors.json`. The verdict of a node decides the use of a value. The other two
//! tell a user and the character agent of a wrong form before a node is reached.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::encoding::{b64u, b64u_decode, b64u_decode_array, to_json, wipe_json};
use crate::record::Kind;
use crate::seal::{
    hpke_open, hpke_open_hybrid, hpke_seal, hpke_seal_hybrid, is_usable_hybrid_key,
    is_usable_seal_key, HybridPrivate, HYBRID_ESEED_BYTES, HYBRID_KEM, HYBRID_PUBLIC_BYTES,
};
use crate::secret::Secret;
use crate::{limits, purpose, ProtocolError};

/// The field `vault/release` is asked for to hand out the value of a named secret and of a
/// one-time value.
pub const FIELD: &str = "value";

/// The value of `sites` that names every place: every web page, every phone call and every
/// command of the user's shell. A stored value and a one-time value may both have it.
const ANY: &str = "any";

/// The origin of a command of the user's shell, as a call of `vault/release` states it.
const SHELL: &str = "shell";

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

/// `sites`: the places a value may go to. A place is a host ([`is_host`]) or a phone number
/// ([`is_phone`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sites {
    /// The string `"any"`: every place.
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

/// Where a value may be used: its `sites`. Only [`Reach::from_value`] creates one, so a value
/// of this type has their form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reach {
    sites: Sites,
}

impl Reach {
    /// Reads `sites`.
    pub fn from_value(sites: &Value) -> Option<Reach> {
        Sites::from_value(sites).map(|sites| Reach { sites })
    }

    /// `sites`.
    pub fn sites(&self) -> &Sites {
        &self.sites
    }

    /// True when the value is handed out for `origin`.
    ///
    /// | `sites` | A web page | A phone call | A command of the user's shell |
    /// | --- | --- | --- | --- |
    /// | `"any"` | every origin of a web page, whatever stands in the place of its host | every number | yes |
    /// | a list of places | the host of the origin is a host of the list or lies below one | the number is a number of the list, as a whole | no |
    ///
    /// The input field of a site is often in a document of a host below it, so a host of the
    /// list names the hosts below it too. The host of an origin is the text a call states
    /// ([`Origin::host`]): a text that is no host ([`is_host`]) is in no list of places. A
    /// value that names its places goes to no command, because a node cannot tell where a
    /// command sends a value: the places would bind nothing there.
    pub fn admits(&self, origin: &Origin) -> bool {
        let Sites::Places(places) = &self.sites else {
            return true;
        };
        if origin.is_shell() {
            return false;
        }
        match origin.phone() {
            Some(number) => places.iter().any(|site| site == number),
            None => places
                .iter()
                .any(|site| !is_phone(site) && is_at_or_below(origin.host(), site)),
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
/// | `source` | `device` for a record the secure program made of a value the user entered, `operator` for a record a node made of a value the operator domain handed it |
/// | `pad` | only in a record the secure program made: a text of `.` that brings the plaintext to a step of length. A node does not read it |
///
/// Keys this table does not name are passed over. A record made before this grammar carries a
/// key `slots`, and a node does not read it.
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
            let reach = Reach::from_value(value.get("sites")?)?;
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
/// | `vault_secret` | `value` | `value` |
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
/// `name`, `sites`, the source `device` and `pad`, in this order. `None` for a name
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
/// domain handed it: `{"value","name","sites","source":"operator"}`. `None` for a name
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
            let reach = Reach::from_value(value.get("sites")?)?;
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
/// {"id":"...","name":"...","sites":["..."],"value":"...","deposited_ms":0}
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
            "value": self.one_time.value.expose_secret(),
            "deposited_ms": self.deposited_ms,
        })
    }
}

/// The origin a call of `vault/release` states for the place a value is handed out for.
///
/// | Place | Form |
/// | --- | --- |
/// | the web page a value is typed into | a text of at most 512 bytes that begins with `https://` and goes on with one character or more, none of them a control character, white space or one of `/`, `?`, `#`, `@` and `\` |
/// | the phone call a value is pressed on the keypad of | the phone number of the call ([`is_phone`]) |
/// | the command of the user's shell a value is set in the environment of | the text `shell` |
///
/// The origin is what the operator domain states, and a node checks this form only: what a
/// browser gives as the origin of a document goes into a call as it stands. The grammar of a
/// host ([`is_host`]) is no part of the form, so a name a browser takes for a host and that
/// grammar does not (a name with an underscore, an IPv6 address in brackets) is no reason to
/// refuse a call. That grammar is applied where an origin is compared with the `sites` of a
/// value ([`Origin::host`], [`Reach::admits`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    text: String,
    host: String,
    phone: bool,
}

impl Origin {
    /// Reads an origin. `None` for every text of another form.
    pub fn parse(text: &str) -> Option<Origin> {
        if text == SHELL || is_phone(text) {
            return Some(Origin {
                text: text.to_string(),
                host: String::new(),
                phone: text != SHELL,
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
    /// call and of a command. The text is not mended and not judged here: one that is no host
    /// ([`is_host`]) is in no list of places.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The phone number of the origin of a phone call, as `sites` writes a phone number, and
    /// `None` for every other origin. A node compares it with the `sites` of a value
    /// ([`Reach::admits`]).
    pub fn phone(&self) -> Option<&str> {
        self.phone.then_some(self.text.as_str())
    }

    /// True for the origin of a command of the user's shell.
    pub fn is_shell(&self) -> bool {
        self.text == SHELL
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

/// The public key a call of `vault/release` names with `seal_to_hybrid`: an X-Wing public key
/// a hybrid seal can be made for. Only [`SealToHybrid::parse`] creates one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealToHybrid(Box<[u8; HYBRID_PUBLIC_BYTES]>);

impl SealToHybrid {
    /// Reads `seal_to_hybrid`: the base64url of 1,216 bytes that are a key a hybrid seal can
    /// be made for ([`is_usable_hybrid_key`]). `None` for every other text.
    pub fn parse(text: &str) -> Option<SealToHybrid> {
        let key = b64u_decode(text).ok()?;
        let key = Box::<[u8; HYBRID_PUBLIC_BYTES]>::try_from(key.into_boxed_slice()).ok()?;
        is_usable_hybrid_key(&key).then_some(SealToHybrid(key))
    }

    /// The 1,216 bytes of the key.
    pub fn public_key(&self) -> &[u8; HYBRID_PUBLIC_BYTES] {
        &self.0
    }
}

/// A value a call of `vault/release` hands out, under its seal.
///
/// ```text
/// {"enc": b64u(32 bytes), "ct": b64u}                               the classical seal ([`seal_released`])
/// {"enc": b64u(1,120 bytes), "ct": b64u, "kem": "mlkem768-x25519"}  the hybrid seal ([`seal_released_hybrid`])
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedValue {
    pub enc: String,
    pub ct: String,
    /// The KEM of a hybrid seal. A classical seal does not state it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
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
/// A value that is typed into a web page, pressed on a keypad or set in the environment of a
/// command leaves a node by this function, sealed so that only the process that asked for it
/// opens it. The seal changes where the value is in the clear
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
        kem: None,
    })
}

/// Seals a value to the hybrid key the caller of `vault/release` named with `seal_to_hybrid`:
/// the hybrid seal ([`crate::seal`]) with the info, the AAD and the plaintext of
/// [`seal_released`]. `eseed` is 64 fresh random bytes. The result states the KEM.
///
/// A node answers a call that names `seal_to_hybrid` with this seal, and every other call with
/// the classical one.
pub fn seal_released_hybrid(
    to: &SealToHybrid,
    user_id: &str,
    id: &str,
    field: &str,
    origin: &Origin,
    value: &Secret<String>,
    eseed: &[u8; HYBRID_ESEED_BYTES],
) -> Result<SealedValue, ProtocolError> {
    let (enc, ct) = hpke_seal_hybrid(
        to.public_key(),
        purpose::VAULT_RELEASE.as_bytes(),
        &released_aad(user_id, id, field, origin.as_str()),
        value.expose_secret().as_bytes(),
        eseed,
    )?;
    Ok(SealedValue {
        enc: b64u(&enc),
        ct: b64u(&ct),
        kem: Some(HYBRID_KEM.to_string()),
    })
}

/// The receiver of a value `vault/release` hands out: the key pairs the caller makes for one
/// call. It names the X25519 public key with `seal_to` and, when it made an X-Wing key pair as
/// well, the public key of that pair with `seal_to_hybrid`, and it opens `sealed` of the
/// response with the private key of the seal the response states.
///
/// A node does not use this type: it holds the private key of no caller. The generator of the
/// test vectors and the tests use it in the place of the caller.
pub struct Receiver {
    private: StaticSecret,
    hybrid: Option<HybridPrivate>,
}

impl Receiver {
    /// The receiver of a caller that names `seal_to` only: the X25519 key pair whose private
    /// key is these 32 bytes.
    pub fn from_random(private: &[u8; 32]) -> Receiver {
        Receiver {
            private: StaticSecret::from(*private),
            hybrid: None,
        }
    }

    /// The receiver of a caller that names `seal_to_hybrid` as well: the X25519 key pair of
    /// `private` and the X-Wing key pair of `hybrid_seed`.
    pub fn from_random_hybrid(private: &[u8; 32], hybrid_seed: &[u8; 32]) -> Receiver {
        Receiver {
            private: StaticSecret::from(*private),
            hybrid: Some(HybridPrivate::from_seed(hybrid_seed)),
        }
    }

    /// `seal_to` of the call: the base64url of the X25519 public key.
    pub fn seal_to(&self) -> String {
        b64u(&PublicKey::from(&self.private).to_bytes())
    }

    /// `seal_to_hybrid` of the call: the base64url of the X-Wing public key. `None` for a
    /// caller that names `seal_to` only.
    pub fn seal_to_hybrid(&self) -> Option<String> {
        self.hybrid.as_ref().map(|hybrid| b64u(&hybrid.public()))
    }

    /// Opens `sealed` of the response to the call that asked for `field` of the record or the
    /// one-time value `id` of `user_id` at `origin`: a response without `kem` with the X25519
    /// private key, and one whose `kem` is `mlkem768-x25519` with the X-Wing private key.
    /// Every failure is `open_failed`: a ciphertext that was sealed to another key, or for
    /// another account, id, field or origin, does not open, and neither does a response of a
    /// KEM the caller named no key for.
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
        let info = purpose::VAULT_RELEASE.as_bytes();
        let aad = released_aad(user_id, id, field, origin);
        match (sealed.kem.as_deref(), &self.hybrid) {
            (None, _) => hpke_open(&self.private, &enc, info, &aad, &ct),
            (Some(HYBRID_KEM), Some(hybrid)) => hpke_open_hybrid(hybrid, &enc, info, &aad, &ct),
            (Some(_), _) => Err(ProtocolError::OpenFailed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reach(sites: Value) -> Option<Reach> {
        Reach::from_value(&sites)
    }

    fn origin(text: &str) -> Origin {
        Origin::parse(text).unwrap_or_else(|| panic!("{text}"))
    }

    #[test]
    fn names_hosts_and_phone_numbers_have_their_form() {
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
    }

    #[test]
    fn a_value_goes_to_every_place_or_to_the_places_it_names() {
        let page = origin("https://pay.shop.example:8443");
        let call = origin("tel:+8215881234");
        let command = origin("shell");

        let anywhere = reach(json!("any")).unwrap();
        assert_eq!(anywhere.sites(), &Sites::Any);
        for stated in [&page, &call, &command, &origin("https://[2001:db8::1]")] {
            assert!(anywhere.admits(stated), "{}", stated.as_str());
        }

        // A host of the list names itself and the hosts below it, and no command.
        let typed = reach(json!(["shop.example"])).unwrap();
        assert!(typed.admits(&origin("https://shop.example")));
        assert!(typed.admits(&page));
        assert!(!typed.admits(&origin("https://notshop.example")));
        assert!(!typed.admits(&origin("https://example")));
        assert!(!typed.admits(&call));
        assert!(!typed.admits(&command));

        // A number of the list names itself as a whole.
        let pressed = reach(json!(["tel:+8215881234"])).unwrap();
        assert!(pressed.admits(&call));
        assert!(!pressed.admits(&origin("tel:+8215881235")));
        assert!(!pressed.admits(&page));
        assert!(!pressed.admits(&command));

        let both = reach(json!(["shop.example", "tel:+8215881234"])).unwrap();
        assert!(both.admits(&page) && both.admits(&call) && !both.admits(&command));

        for sites in [
            json!([]),
            json!(["a.example", "a.example"]),
            json!(["tel:+8215881234", "tel:+8215881234"]),
            json!(["A.example"]),
            json!(["tel:15881234"]),
            json!(["shell"]),
            json!("all"),
            json!("shell"),
            json!(5),
            json!(["a.b", "c.d", "e.f", "g.h", "i.j", "k.l", "m.n", "o.p", "q.r"]),
        ] {
            assert!(reach(sites.clone()).is_none(), "{sites}");
        }
    }

    #[test]
    fn the_plaintext_of_a_named_secret_is_read() {
        let anywhere = reach(json!("any")).unwrap();
        let plaintext = device_plaintext("sk-secret-value", "OPENAI_API_KEY", &anywhere).unwrap();
        assert_eq!(plaintext.len(), 256);
        let read = NamedSecret::read(&Secret::new(plaintext.clone())).unwrap();
        assert_eq!(read.name, "OPENAI_API_KEY");
        assert_eq!(read.source, Source::Device);
        assert_eq!(read.reach, anywhere);
        assert_eq!(read.value.expose_secret(), "sk-secret-value");
        assert_eq!(
            NamedSecret::name_of(&Secret::new(plaintext)),
            "OPENAI_API_KEY"
        );

        let bound = reach(json!(["shop.example"])).unwrap();
        let operator =
            operator_secret_plaintext(&Secret::new("value".to_string()), "NAME", &bound).unwrap();
        assert_eq!(
            String::from_utf8(operator.expose_secret().clone()).unwrap(),
            r#"{"value":"value","name":"NAME","sites":["shop.example"],"source":"operator"}"#
        );
        let read = NamedSecret::read(&operator).unwrap();
        assert_eq!((read.source, &read.reach), (Source::Operator, &bound));

        let invalid = |plaintext: Value| {
            NamedSecret::read(&Secret::new(to_json(&plaintext)))
                .map(|_| ())
                .unwrap_err()
        };
        let good =
            json!({"value": "v", "name": "NAME", "sites": ["a.example"], "source": "device"});
        assert!(NamedSecret::read(&Secret::new(to_json(&good))).is_ok());
        for change in [
            (|plaintext: &mut Value| plaintext["sites"] = json!("all")) as fn(&mut Value),
            |plaintext| plaintext["sites"] = json!([]),
            |plaintext| {
                plaintext.as_object_mut().unwrap().remove("sites");
            },
            |plaintext| plaintext["source"] = json!("backend"),
            |plaintext| {
                plaintext.as_object_mut().unwrap().remove("source");
            },
            |plaintext| plaintext["name"] = json!("name"),
            |plaintext| plaintext["value"] = json!(5),
        ] {
            let mut changed = good.clone();
            change(&mut changed);
            assert_eq!(invalid(changed), ProtocolError::RecordInvalid);
        }
        assert_eq!(NamedSecret::name_of(&Secret::new(b"{}".to_vec())), "");

        // A record made before this grammar carries `slots`. A node passes the key over: the
        // places of the value decide where it goes.
        let earlier = json!({
            "value": "v", "name": "NAME", "sites": ["api.example.com"],
            "slots": ["header:authorization"], "source": "device",
        });
        let read = NamedSecret::read(&Secret::new(to_json(&earlier))).unwrap();
        assert!(read.reach.admits(&origin("https://api.example.com")));
        assert!(!read.reach.admits(&origin("shell")));
    }

    #[test]
    fn the_padding_brings_a_plaintext_to_one_of_seven_lengths() {
        let bound = reach(json!(["a.example"])).unwrap();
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
        // The form of the origin of a web page: `https://`, then one character or more without
        // a control character, white space, `/`, `?`, `#`, `@` and `\`, 512 bytes at the most.
        for stated in [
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
            "tel:15881234",
            "tel:+82 1588 1234",
            "Shell",
            "shell ",
            "shell:run",
        ] {
            assert!(Origin::parse(stated).is_none(), "{stated:?}");
        }
        let longest = format!("https://{}", "a".repeat(504));
        assert_eq!(longest.len(), 512);
        assert!(Origin::parse(&longest).is_some());
        assert!(Origin::parse(&format!("{longest}a")).is_none());

        // What a browser gives as the origin of a document has the form, and the text in the
        // place of its host is compared as it stands.
        for (stated, host) in [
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
            let read = origin(stated);
            assert_eq!((read.as_str(), read.host()), (stated, host));
            assert!(read.phone().is_none() && !read.is_shell());
        }
        let call = origin("tel:+8215881234");
        assert_eq!(
            (call.as_str(), call.host(), call.phone(), call.is_shell()),
            ("tel:+8215881234", "", Some("tel:+8215881234"), false)
        );
        let command = origin("shell");
        assert_eq!(
            (
                command.as_str(),
                command.host(),
                command.phone(),
                command.is_shell()
            ),
            ("shell", "", None, true)
        );

        // A list of hosts holds a host of the grammar only, and `"any"` is every origin.
        let listed = reach(json!(["example.com", "shop.example"])).unwrap();
        let any = reach(json!("any")).unwrap();
        for stated in [
            "https://some_name.example.com",
            "https://Example.com",
            "https://Shop.example",
            "https://[2001:db8::1]:8443",
            "https://example.com:80a",
            "https://example.com.",
        ] {
            let stated = origin(stated);
            assert!(!listed.admits(&stated), "{}", stated.as_str());
            assert!(any.admits(&stated), "{}", stated.as_str());
        }
        for stated in ["https://example.com", "https://pay.shop.example:8443"] {
            assert!(listed.admits(&origin(stated)), "{stated}");
        }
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
            ("user-1", "record-id", "password", "shell"),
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
        // The classical answer has the two keys it always had.
        assert_eq!(
            serde_json::to_value(&sealed).unwrap(),
            json!({"enc": sealed.enc, "ct": sealed.ct})
        );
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

    #[test]
    fn a_value_released_to_a_hybrid_key_states_its_kem_and_opens_with_that_key_only() {
        let receiver = Receiver::from_random_hybrid(&[0x21; 32], &[0x22; 32]);
        let to = SealToHybrid::parse(&receiver.seal_to_hybrid().unwrap()).unwrap();
        let origin = Origin::parse("https://pay.shop.example:8443").unwrap();
        let value = Secret::new("hunter2-password".to_string());
        let sealed = seal_released_hybrid(
            &to,
            "user-1",
            "record-id",
            "password",
            &origin,
            &value,
            &[7u8; 64],
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&sealed).unwrap(),
            json!({"enc": sealed.enc, "ct": sealed.ct, "kem": "mlkem768-x25519"})
        );
        assert_eq!(b64u_decode(&sealed.enc).unwrap().len(), 1_120);
        let open = |receiver: &Receiver, origin: &str, sealed: &SealedValue| {
            receiver
                .open("user-1", "record-id", "password", origin, sealed)
                .map(|opened| opened.to_vec())
        };
        assert_eq!(
            open(&receiver, origin.as_str(), &sealed).unwrap(),
            b"hunter2-password"
        );
        // Another origin, and the receivers that hold no key for this seal: one that named
        // `seal_to` only, and one of another hybrid key.
        assert_eq!(
            open(&receiver, "shell", &sealed),
            Err(ProtocolError::OpenFailed)
        );
        assert_eq!(
            open(
                &Receiver::from_random(&[0x21; 32]),
                origin.as_str(),
                &sealed
            ),
            Err(ProtocolError::OpenFailed)
        );
        assert_eq!(
            open(
                &Receiver::from_random_hybrid(&[0x21; 32], &[0x23; 32]),
                origin.as_str(),
                &sealed
            ),
            Err(ProtocolError::OpenFailed)
        );
        // A hybrid seal under the name of no KEM, and under the name of another one.
        let unnamed = SealedValue {
            kem: None,
            ..sealed.clone()
        };
        assert_eq!(
            open(&receiver, origin.as_str(), &unnamed),
            Err(ProtocolError::OpenFailed)
        );
        let other = SealedValue {
            kem: Some("x25519".to_string()),
            ..sealed.clone()
        };
        assert_eq!(
            open(&receiver, origin.as_str(), &other),
            Err(ProtocolError::OpenFailed)
        );
        // The receiver of a caller that named both keys opens a classical answer as well: a
        // node that does not read `seal_to_hybrid` answers with one.
        let classical = seal_released(
            &SealTo::parse(&receiver.seal_to()).unwrap(),
            "user-1",
            "record-id",
            "password",
            &origin,
            &value,
            &[7u8; 32],
        )
        .unwrap();
        assert_eq!(
            open(&receiver, origin.as_str(), &classical).unwrap(),
            b"hunter2-password"
        );
        // `seal_to_hybrid` is the base64url of 1,216 bytes a hybrid seal can be made for.
        assert!(SealToHybrid::parse(&b64u(&[0xffu8; 1216])).is_none());
        assert!(SealToHybrid::parse(&receiver.seal_to()).is_none());
        assert!(SealToHybrid::parse("AQ").is_none());
    }

    #[test]
    fn a_one_time_value_has_its_form_and_keeps_the_time_it_was_deposited_at() {
        let value = json!({
            "id": b64u(&[9u8; 16]), "name": "RESIDENT_NUMBER", "sites": "any",
            "value": "900101-1234567", "deposited_ms": 1_800_000_000_000u64,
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
            |value| value["sites"] = json!([]),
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
}
