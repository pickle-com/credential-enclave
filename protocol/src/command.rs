//! The command a device sends to one node about the delegation of a key, and the reply the
//! node signs.
//!
//! ```text
//! payload  = UTF-8(JSON command)
//! signed   = UTF-8(JSON {"payload": b64u(payload),
//!                        "sig": b64u(Ed25519(account signing key, "pickle.secure.v4.command\n" || payload))})
//! envelope = JSON {"v":4,"node":"<node>","enc":b64u,"ct":b64u}
//!            HPKE seal: recipient = the sealing public key of that node,
//!                       info = UTF-8("pickle.secure.v4.command"), aad = UTF-8(<node>), plaintext = signed
//! envelope = JSON {"v":4,"node":"<node>","enc":b64u,"ct":b64u,"kem":"mlkem768-x25519"}
//!            hybrid HPKE seal: recipient = the hybrid sealing public key of that node,
//!                       the same info, aad and plaintext
//! ```
//!
//! The secure program signs a command with the account signing key and seals it to the node
//! that is to take it, so the operator domain, which carries the envelope, can neither make a
//! command nor read the key inside one. The envelope without `kem` is the classical seal, and
//! the envelope with `kem` the hybrid seal ([`crate::seal`]). A device seals the commands for a
//! node whose binding states a hybrid sealing key with the hybrid seal only, and a node opens
//! both: a device whose secure program makes no hybrid seal sends the classical envelope. A
//! command is one of:
//!
//! ```json
//! {"v":4,"type":"renew","user_id":"...","node":"<node>","challenge":"...","nonce":"...",
//!  "sign_pk":"...","log_pk":"...","user_key":"..."}
//! {"v":4,"type":"set","user_id":"...","node":"<node>","challenge":"...","nonce":"...",
//!  "sign_pk":"...","log_pk":"...","user_key":"...","seen":null,"days":30,"first_gen":1234567890123}
//! {"v":4,"type":"off","user_id":"...","node":"<node>","challenge":"...","nonce":"...",
//!  "sign_pk":"...","log_pk":"...","name_key":"...","first_gen":1234567890123}
//! {"v":4,"type":"deposit","user_id":"...","node":"<node>","challenge":"...","nonce":"...",
//!  "sign_pk":"...","one_time":{"id":"...","name":"...","sites":["..."],"slots":["field"],"value":"..."}}
//! ```
//!
//! `renew` moves the deadline of the delegation, `set` turns the delegation on and sets its
//! period, `off` turns it off, and `deposit` leaves a one-time value with the node. `renew` and
//! `set` carry the user key. `off` carries the log name key in its place.
//!
//! `renew`, `set` and `off` may carry the hybrid log public key of the account behind
//! `log_pk`: `"log_hybrid_pk": b64u(1,216 bytes)`. A device writes it into a command for a
//! node whose binding states a hybrid sealing key, and into no other command. A node that
//! receives it seals the contents of the records of the key to it ([`crate::log::LogSealer`]).
//!
//! The node answers a command whose signature verified with a reply it signs, so the operator
//! domain cannot make up the answer of a node:
//!
//! ```text
//! body  = UTF-8(JSON {"v":4,"type":"reply","command":"renew","ok":true,"code":"","node":"<node>","nonce":"...",
//!                     "key_id":"...","setting_read":true,"setting":null,"deadline_ms":0,"time_ms":n})
//! reply = {"body": b64u(body), "sig": b64u(Ed25519(node signing key, "pickle.secure.v4.reply\n" || body))}
//! ```

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::encoding::{
    b64u, b64u_decode, b64u_decode_array, to_json, verify_detached, wipe_json, Signed,
};
use crate::keys::{key_id, AccountKeys, NodeKeys};
use crate::log::Setting;
use crate::seal::{
    hpke_seal, hpke_seal_hybrid, is_usable_hybrid_key, is_usable_seal_key, HYBRID_ESEED_BYTES,
    HYBRID_KEM, HYBRID_PUBLIC_BYTES,
};
use crate::secret::Secret;
use crate::vault::OneTime;
use crate::{is_valid_name, limits, purpose, ProtocolError, VERSION};

/// The types of a command this source knows.
pub const COMMANDS: [&str; 4] = ["renew", "set", "off", "deposit"];

/// A command whose envelope opened and whose signature verified: the checks 1 to 4 of
/// [`open_command`] hold. What a node needs for its signed reply is here whatever the form of
/// the rest of the command is.
#[derive(Debug)]
pub struct OpenedCommand {
    /// The type of the command: one of [`COMMANDS`].
    pub command: &'static str,
    /// `user_id` of the command, as it carries it. The empty string when the command carries
    /// no such text. A node compares it with the account id of the request (check 5).
    pub user_id: String,
    /// `nonce` of the command, as it carries it. The empty string when the command carries no
    /// such text. A node writes it into its reply.
    pub nonce: String,
    /// The account signing public key that signed the command.
    pub sign_pk: [u8; 32],
    /// The command, when the form of its fields is right (check 6). Otherwise the failure a
    /// node writes into its reply: `wrong_node`, `invalid_request` or `bad_period`.
    pub body: Result<Command, ProtocolError>,
}

impl OpenedCommand {
    /// `key_id` of the key that signed the command.
    pub fn key_id(&self) -> String {
        key_id(&self.sign_pk)
    }
}

/// The fields of a command of the right form.
#[derive(Debug)]
pub struct Command {
    /// The challenge the command carries. A node takes a command with a challenge it handed
    /// out and remembers, once.
    pub challenge: String,
    pub action: Action,
}

/// What a command asks for.
///
/// `log_hybrid_pk` of `renew`, `set` and `off` is the hybrid log public key of the account,
/// when the command carries it.
#[derive(Debug)]
pub enum Action {
    /// The renew command: move the deadline of the delegation.
    Renew {
        log_pk: [u8; 32],
        log_hybrid_pk: Option<Box<[u8; HYBRID_PUBLIC_BYTES]>>,
        user_key: Secret<[u8; 32]>,
    },
    /// The set command: turn the delegation on with a period of `days` days.
    Set {
        log_pk: [u8; 32],
        log_hybrid_pk: Option<Box<[u8; HYBRID_PUBLIC_BYTES]>>,
        user_key: Secret<[u8; 32]>,
        /// The setting the protected screen showed when the user acted on it. `None` for the
        /// state without a setting.
        seen: Option<Setting>,
        /// The delegation period the command sets: 1 to 30.
        days: u8,
        /// The generation of the first record of the setting, when the key has none: a random
        /// number from 1 to below 2^52.
        first_gen: u64,
    },
    /// The off command: turn the delegation off.
    Off {
        log_pk: [u8; 32],
        log_hybrid_pk: Option<Box<[u8; HYBRID_PUBLIC_BYTES]>>,
        name_key: Secret<[u8; 32]>,
        first_gen: u64,
    },
    /// The deposit command: leave a one-time value with the node. The form of the value is
    /// judged after the node found the delegation of the key, so a value of another form is
    /// carried here as its failure (`invalid_request`).
    Deposit {
        one_time: Result<OneTime, ProtocolError>,
    },
}

/// Opens the envelope of a command and verifies the signature of the command inside it.
///
/// | Check | Rule | Failure |
/// | --- | --- | --- |
/// | 1 | `envelope.v` is 4 | `unsupported_version` |
/// | 1 | `envelope.node` is the identifier of this node | `wrong_node` |
/// | 1 | `envelope.kem`, when the envelope holds that key, is `mlkem768-x25519` | `invalid_request` |
/// | 2 | `enc` and `ct` are base64url and the envelope opens with the sealing key of this node: the hybrid sealing key for an envelope with `kem`, the X25519 sealing key for one without | `open_failed` |
/// | 3 | `signed` is a JSON object with the base64url texts `payload` and `sig`, the payload is a JSON object, its `type` is one of [`COMMANDS`] and its `sign_pk` the base64url of 32 bytes | `invalid_request` |
/// | 3 | `v` of the command is 4 | `unsupported_version` |
/// | 4 | `sig` is the signature of `sign_pk` over the payload bytes as carried | `bad_signature` |
///
/// A node answers a failure of these checks with a failure response. A command that passed
/// them gets a signed reply, also when the form of its other fields is wrong
/// ([`OpenedCommand::body`]):
///
/// | Check | Rule | Failure |
/// | --- | --- | --- |
/// | 6 | `node` of the command is the identifier of this node | `wrong_node` |
/// | 6 | `user_id` keeps the rule of the names, `challenge` is a text, `nonce` is the base64url of 16 to 64 bytes, and the keys of the type have their form: `log_pk` is the base64url of 32 bytes HPKE can seal to, `log_hybrid_pk`, when the command holds that key, is the base64url of 1,216 bytes a hybrid seal can be made for, `user_key` and `name_key` are the base64url of 32 bytes, `seen` is null or a setting, `days` is an integer, `first_gen` is an integer from 1 to below 2^52 | `invalid_request` |
/// | 6 | `days` is from 1 to 30 | `bad_period` |
///
/// The checks 5 (the `user_id` of the command is the account id of the request), 7 (the
/// challenge) and 8 (a node that began to close takes no `renew`, `set` or `deposit`) are the
/// node's.
pub fn open_command(keys: &NodeKeys, envelope: &Value) -> Result<OpenedCommand, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    // 1
    let object = envelope.as_object().ok_or(INVALID)?;
    if object.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let text = |key: &str| object.get(key).and_then(Value::as_str).ok_or(INVALID);
    let node = keys.node();
    if text("node")? != node {
        return Err(ProtocolError::WrongNode);
    }
    let hybrid = match object.get("kem") {
        None => false,
        Some(kem) if kem.as_str() == Some(HYBRID_KEM) => true,
        Some(_) => return Err(INVALID),
    };
    // 2
    let enc = b64u_decode(text("enc")?).map_err(|_| ProtocolError::OpenFailed)?;
    let ct = b64u_decode(text("ct")?).map_err(|_| ProtocolError::OpenFailed)?;
    let (info, aad) = (purpose::COMMAND_SEAL.as_bytes(), node.as_bytes());
    let signed = match hybrid {
        true => keys.open_hybrid(&enc, info, aad, &ct),
        false => keys.open(&enc, info, aad, &ct),
    }
    .map_err(|_| ProtocolError::OpenFailed)?;
    // 3: the opened envelope holds a user key, so its parsed form is a secret as well.
    let outer =
        Secret::new(serde_json::from_slice::<Value>(signed.expose_secret()).map_err(|_| INVALID)?);
    open_signed(&node, outer.expose_secret())
}

fn text_of<'a>(value: &'a Value, key: &str) -> Result<&'a str, ProtocolError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or(ProtocolError::InvalidRequest)
}

fn open_signed(node: &str, outer: &Value) -> Result<OpenedCommand, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    let payload = Zeroizing::new(b64u_decode(text_of(outer, "payload")?)?);
    let signature = b64u_decode(text_of(outer, "sig")?)?;
    let mut command: Value = serde_json::from_slice(&payload).map_err(|_| INVALID)?;
    let result = verify_signed(node, &payload, &signature, &command);
    wipe_json(&mut command);
    result
}

fn verify_signed(
    node: &str,
    payload: &[u8],
    signature: &[u8],
    command: &Value,
) -> Result<OpenedCommand, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    // 3
    if !command.is_object() {
        return Err(INVALID);
    }
    if command.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let stated = text_of(command, "type")?;
    let kind = COMMANDS
        .into_iter()
        .find(|known| *known == stated)
        .ok_or(INVALID)?;
    let sign_pk: [u8; 32] = b64u_decode_array(text_of(command, "sign_pk")?)?;
    // 4
    verify_detached(&sign_pk, purpose::COMMAND, payload, signature)?;
    let carried = |key: &str| {
        command
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    Ok(OpenedCommand {
        command: kind,
        user_id: carried("user_id"),
        nonce: carried("nonce"),
        sign_pk,
        // 6
        body: read_command(node, kind, command),
    })
}

/// Check 6: the form of the fields of a command of the type `kind`.
fn read_command(node: &str, kind: &str, command: &Value) -> Result<Command, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    if text_of(command, "node")? != node {
        return Err(ProtocolError::WrongNode);
    }
    if !is_valid_name(text_of(command, "user_id")?) {
        return Err(INVALID);
    }
    let challenge = text_of(command, "challenge")?.to_string();
    let nonce_bytes = b64u_decode(text_of(command, "nonce")?)?.len();
    if !(limits::NONCE_BYTES_MIN..=limits::NONCE_BYTES_MAX).contains(&nonce_bytes) {
        return Err(INVALID);
    }
    let key = |name: &str| -> Result<Secret<[u8; 32]>, ProtocolError> {
        Ok(Secret::new(b64u_decode_array::<32>(text_of(
            command, name,
        )?)?))
    };
    let log_pk = || -> Result<[u8; 32], ProtocolError> {
        let log_pk: [u8; 32] = b64u_decode_array(text_of(command, "log_pk")?)?;
        is_usable_seal_key(&log_pk).then_some(log_pk).ok_or(INVALID)
    };
    let log_hybrid_pk = || -> Result<Option<Box<[u8; HYBRID_PUBLIC_BYTES]>>, ProtocolError> {
        let Some(stated) = command.get("log_hybrid_pk") else {
            return Ok(None);
        };
        let key = b64u_decode(stated.as_str().ok_or(INVALID)?)?;
        Box::<[u8; HYBRID_PUBLIC_BYTES]>::try_from(key.into_boxed_slice())
            .ok()
            .filter(|key| is_usable_hybrid_key(key))
            .map(Some)
            .ok_or(INVALID)
    };
    let first_gen = || {
        command
            .get("first_gen")
            .and_then(Value::as_u64)
            .filter(|gen| (limits::FIRST_GEN_MIN..limits::FIRST_GEN_BOUND).contains(gen))
            .ok_or(INVALID)
    };
    let action = match kind {
        "renew" => Action::Renew {
            log_pk: log_pk()?,
            log_hybrid_pk: log_hybrid_pk()?,
            user_key: key("user_key")?,
        },
        "set" => {
            let log_pk = log_pk()?;
            let log_hybrid_pk = log_hybrid_pk()?;
            let user_key = key("user_key")?;
            let seen = match command.get("seen").ok_or(INVALID)? {
                Value::Null => None,
                seen => Some(Setting::from_value(seen).ok_or(INVALID)?),
            };
            let first_gen = first_gen()?;
            let days = command.get("days").and_then(Value::as_u64).ok_or(INVALID)?;
            if !(1..=limits::PERIOD_DAYS_MAX).contains(&days) {
                return Err(ProtocolError::BadPeriod);
            }
            Action::Set {
                log_pk,
                log_hybrid_pk,
                user_key,
                seen,
                days: days as u8,
                first_gen,
            }
        }
        "off" => Action::Off {
            log_pk: log_pk()?,
            log_hybrid_pk: log_hybrid_pk()?,
            name_key: key("name_key")?,
            first_gen: first_gen()?,
        },
        "deposit" => Action::Deposit {
            one_time: command
                .get("one_time")
                .ok_or(INVALID)
                .and_then(OneTime::from_value),
        },
        _ => return Err(INVALID),
    };
    Ok(Command { challenge, action })
}

/// What a node states in its reply to a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The type of the command the reply answers.
    pub command: String,
    pub ok: bool,
    /// The code of the failure when `ok` is false, and the empty string otherwise.
    pub code: String,
    /// The nonce of the command.
    pub nonce: String,
    /// `key_id` of the `sign_pk` of the command.
    pub key_id: String,
    /// Whether the node read the setting of the key while it handled the command.
    pub setting_read: bool,
    /// When `setting_read` is true: the setting of the delegation of the key when the node
    /// finished the command, `None` without a setting. It has no meaning otherwise.
    pub setting: Option<Setting>,
    /// The deadline of the delegation of the key at this node when it finished the command,
    /// and 0 when the node does not hold that delegation.
    pub deadline_ms: u64,
    /// The node time.
    pub time_ms: u64,
}

impl Reply {
    /// The reply to `opened` that states a failure: `ok` is false and `code` the code of
    /// `error`.
    pub fn failure(opened: &OpenedCommand, error: ProtocolError, time_ms: u64) -> Reply {
        Reply {
            command: opened.command.to_string(),
            ok: false,
            code: error.code().to_string(),
            nonce: opened.nonce.clone(),
            key_id: opened.key_id(),
            setting_read: false,
            setting: None,
            deadline_ms: 0,
            time_ms,
        }
    }
}

/// The body of a reply in the key order the format writes it.
#[derive(Serialize, Deserialize)]
struct ReplyBody {
    v: u64,
    #[serde(rename = "type")]
    kind: String,
    command: String,
    ok: bool,
    code: String,
    node: String,
    nonce: String,
    key_id: String,
    setting_read: bool,
    setting: Option<Value>,
    deadline_ms: u64,
    time_ms: u64,
}

/// Signs a reply with the node signing key under the purpose `pickle.secure.v4.reply\n`.
pub fn reply(keys: &NodeKeys, reply: &Reply) -> Signed {
    let body = to_json(&ReplyBody {
        v: VERSION,
        kind: "reply".to_string(),
        command: reply.command.clone(),
        ok: reply.ok,
        code: reply.code.clone(),
        node: keys.node(),
        nonce: reply.nonce.clone(),
        key_id: reply.key_id.clone(),
        setting_read: reply.setting_read,
        setting: reply.setting.as_ref().map(Setting::to_value),
        deadline_ms: reply.deadline_ms,
        time_ms: reply.time_ms,
    });
    keys.sign(purpose::REPLY, &body)
}

/// Verifies the reply of a node, as the secure program does on the device: the signature is
/// the one of the node signing key `node_sign_public` of a node the device verified. The
/// device then compares `nonce` with the nonce of its command, so an earlier reply is not
/// taken for the reply to this command. A signature that does not verify is `bad_signature`,
/// a body of another `v` is `unsupported_version`, and every other body is `invalid_request`.
pub fn open_reply(node_sign_public: &[u8; 32], reply: &Signed) -> Result<Reply, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    let body = crate::encoding::verify(node_sign_public, purpose::REPLY, reply)?;
    let value: Value = serde_json::from_slice(&body).map_err(|_| INVALID)?;
    if value.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let body: ReplyBody = serde_json::from_value(value).map_err(|_| INVALID)?;
    if body.kind != "reply" || body.node != b64u(node_sign_public) {
        return Err(INVALID);
    }
    let setting = match &body.setting {
        None => None,
        Some(setting) => Some(Setting::from_value(setting).ok_or(INVALID)?),
    };
    Ok(Reply {
        command: body.command,
        ok: body.ok,
        code: body.code,
        nonce: body.nonce,
        key_id: body.key_id,
        setting_read: body.setting_read,
        setting,
        deadline_ms: body.deadline_ms,
        time_ms: body.time_ms,
    })
}

/// What the commands of a device share: the account, the node the command is for, the
/// challenge that node handed out and the nonce of the device.
#[derive(Clone, Copy, Debug)]
pub struct Addressed<'a> {
    pub user_id: &'a str,
    /// The identifier of the node.
    pub node: &'a str,
    /// The challenge of that node, as `POST /v4/challenge` returned it.
    pub challenge: &'a str,
    /// The nonce of the device: 16 to 64 bytes.
    pub nonce: &'a [u8],
    /// Whether the binding of the node states a hybrid sealing key. A `renew`, `set` or `off`
    /// command for such a node carries the hybrid log public key of the account
    /// (`log_hybrid_pk`).
    pub hybrid: bool,
}

fn command_head(
    kind: &str,
    account: &AccountKeys,
    to: &Addressed<'_>,
) -> serde_json::Map<String, Value> {
    let mut command = serde_json::Map::new();
    command.insert("v".to_string(), Value::from(VERSION));
    command.insert("type".to_string(), Value::from(kind));
    command.insert("user_id".to_string(), Value::from(to.user_id));
    command.insert("node".to_string(), Value::from(to.node));
    command.insert("challenge".to_string(), Value::from(to.challenge));
    command.insert("nonce".to_string(), Value::from(b64u(to.nonce)));
    command.insert("sign_pk".to_string(), Value::from(b64u(&account.sign_pk())));
    command
}

/// Writes the log public keys of the account into a command: `log_pk` and, for a node whose
/// binding states a hybrid sealing key, `log_hybrid_pk` behind it.
fn insert_log_keys(
    command: &mut serde_json::Map<String, Value>,
    account: &AccountKeys,
    to: &Addressed<'_>,
) {
    command.insert("log_pk".to_string(), Value::from(b64u(&account.log_pk())));
    if to.hybrid {
        command.insert(
            "log_hybrid_pk".to_string(),
            Value::from(b64u(&account.log_hybrid_pk())),
        );
    }
}

/// The bytes of a JSON object, with every string of the object overwritten afterwards: the
/// object may hold a key.
fn written(mut command: Value) -> Zeroizing<Vec<u8>> {
    let payload = Zeroizing::new(to_json(&command));
    wipe_json(&mut command);
    payload
}

/// The payload of a renew command, as the secure program writes it on the device.
pub fn renew_payload(account: &AccountKeys, to: &Addressed<'_>) -> Zeroizing<Vec<u8>> {
    let mut command = command_head("renew", account, to);
    insert_log_keys(&mut command, account, to);
    command.insert(
        "user_key".to_string(),
        Value::from(b64u(account.user_key_bytes().as_slice())),
    );
    written(Value::Object(command))
}

/// The payload of a set command. `seen` is the setting the protected screen showed, `None`
/// for the state without a setting.
pub fn set_payload(
    account: &AccountKeys,
    to: &Addressed<'_>,
    seen: Option<&Setting>,
    days: u64,
    first_gen: u64,
) -> Zeroizing<Vec<u8>> {
    let mut command = command_head("set", account, to);
    insert_log_keys(&mut command, account, to);
    command.insert(
        "user_key".to_string(),
        Value::from(b64u(account.user_key_bytes().as_slice())),
    );
    command.insert(
        "seen".to_string(),
        seen.map_or(Value::Null, Setting::to_value),
    );
    command.insert("days".to_string(), Value::from(days));
    command.insert("first_gen".to_string(), Value::from(first_gen));
    written(Value::Object(command))
}

/// The payload of an off command. It carries the log name key and no user key.
pub fn off_payload(
    account: &AccountKeys,
    to: &Addressed<'_>,
    first_gen: u64,
) -> Zeroizing<Vec<u8>> {
    let mut command = command_head("off", account, to);
    insert_log_keys(&mut command, account, to);
    command.insert(
        "name_key".to_string(),
        Value::from(b64u(account.name_key_bytes().as_slice())),
    );
    command.insert("first_gen".to_string(), Value::from(first_gen));
    written(Value::Object(command))
}

/// The payload of a deposit command. `one_time` is the object of the one-time value:
/// `{"id","name","sites","slots","value"}`.
pub fn deposit_payload(
    account: &AccountKeys,
    to: &Addressed<'_>,
    one_time: &Value,
) -> Zeroizing<Vec<u8>> {
    let mut command = command_head("deposit", account, to);
    command.insert("one_time".to_string(), one_time.clone());
    written(Value::Object(command))
}

/// The payload of a command with the signature of the account signing key over it: the bytes
/// an envelope seals.
fn signed_command(account: &AccountKeys, payload: &[u8]) -> Zeroizing<Vec<u8>> {
    let signature = account.sign_detached(purpose::COMMAND, payload);
    let payload_text = Zeroizing::new(b64u(payload));
    Zeroizing::new(to_json(&serde_json::json!({
        "payload": payload_text.as_str(),
        "sig": b64u(&signature),
    })))
}

/// Signs the payload of a command with the account signing key and seals it to a node with the
/// classical seal, as the secure program does on the device after it verified a node whose
/// binding states no hybrid sealing key. `node_seal_public` is the sealing public key of the
/// binding of the node `node`, and `hpke_seed` is 32 fresh random bytes. A sealing key HPKE
/// cannot seal to is `invalid_request`.
pub fn seal_command(
    account: &AccountKeys,
    node: &str,
    node_seal_public: &[u8; 32],
    payload: &[u8],
    hpke_seed: &[u8; 32],
) -> Result<Value, ProtocolError> {
    let (enc, ct) = hpke_seal(
        node_seal_public,
        purpose::COMMAND_SEAL.as_bytes(),
        node.as_bytes(),
        &signed_command(account, payload),
        hpke_seed,
    )?;
    Ok(serde_json::json!({
        "v": VERSION,
        "node": node,
        "enc": b64u(&enc),
        "ct": b64u(&ct),
    }))
}

/// Signs the payload of a command with the account signing key and seals it to a node with the
/// hybrid seal, as the secure program does on the device after it verified a node whose
/// binding states a hybrid sealing key. `node_seal_hybrid` is the hybrid sealing public key of
/// the node `node`, as the verification returned it, and `eseed` is 64 fresh random bytes. A
/// key no hybrid seal can be made for is `invalid_request`.
pub fn seal_command_hybrid(
    account: &AccountKeys,
    node: &str,
    node_seal_hybrid: &[u8; HYBRID_PUBLIC_BYTES],
    payload: &[u8],
    eseed: &[u8; HYBRID_ESEED_BYTES],
) -> Result<Value, ProtocolError> {
    let (enc, ct) = hpke_seal_hybrid(
        node_seal_hybrid,
        purpose::COMMAND_SEAL.as_bytes(),
        node.as_bytes(),
        &signed_command(account, payload),
        eseed,
    )?;
    Ok(serde_json::json!({
        "v": VERSION,
        "node": node,
        "enc": b64u(&enc),
        "ct": b64u(&ct),
        "kem": HYBRID_KEM,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seal::seal_public;

    struct Fixture {
        node: NodeKeys,
        account: AccountKeys,
    }

    fn fixture() -> Fixture {
        Fixture {
            node: NodeKeys::from_random(&[0x11; 32], &[0x22; 32], &[0x23; 32]),
            account: AccountKeys::derive(&[0x33; 32]),
        }
    }

    const CHALLENGE: &str = "REREREREREREREREREREREQ";

    fn sealed(fixture: &Fixture, payload: &[u8]) -> Value {
        seal_command(
            &fixture.account,
            &fixture.node.node(),
            &fixture.node.seal_public(),
            payload,
            &[0x55; 32],
        )
        .unwrap()
    }

    fn addressed<'a>(node: &'a str) -> Addressed<'a> {
        Addressed {
            user_id: "user-1",
            node,
            challenge: CHALLENGE,
            nonce: &[0x66; 16],
            hybrid: false,
        }
    }

    fn sealed_hybrid(fixture: &Fixture, payload: &[u8]) -> Value {
        seal_command_hybrid(
            &fixture.account,
            &fixture.node.node(),
            &fixture.node.seal_hybrid_public(),
            payload,
            &[0x56; 64],
        )
        .unwrap()
    }

    /// Seals a command whose JSON was changed after the device wrote it, signed again.
    fn changed(fixture: &Fixture, payload: &[u8], change: fn(&mut Value)) -> Value {
        let mut command: Value = serde_json::from_slice(payload).unwrap();
        change(&mut command);
        sealed(fixture, &to_json(&command))
    }

    #[test]
    fn the_three_delegation_commands_open_to_their_fields() {
        let fixture = fixture();
        let node = fixture.node.node();
        let to = addressed(&node);

        let renew = open_command(
            &fixture.node,
            &sealed(&fixture, &renew_payload(&fixture.account, &to)),
        )
        .unwrap();
        assert_eq!(renew.command, "renew");
        assert_eq!(renew.user_id, "user-1");
        assert_eq!(renew.nonce, b64u(&[0x66; 16]));
        assert_eq!(renew.sign_pk, fixture.account.sign_pk());
        assert_eq!(renew.key_id(), fixture.account.key_id());
        let command = renew.body.unwrap();
        assert_eq!(command.challenge, CHALLENGE);
        let Action::Renew {
            log_pk,
            log_hybrid_pk,
            user_key,
        } = command.action
        else {
            panic!("not a renew command");
        };
        assert_eq!(log_pk, fixture.account.log_pk());
        assert_eq!(log_hybrid_pk, None);
        assert_eq!(
            user_key.expose_secret(),
            fixture.account.user_key().expose_secret()
        );

        let seen = Setting::on(41, 30);
        let set = open_command(
            &fixture.node,
            &sealed(
                &fixture,
                &set_payload(&fixture.account, &to, Some(&seen), 7, 99),
            ),
        )
        .unwrap();
        let Action::Set {
            seen: read,
            days,
            first_gen,
            ..
        } = set.body.unwrap().action
        else {
            panic!("not a set command");
        };
        assert_eq!((read, days, first_gen), (Some(seen), 7, 99));

        let first = open_command(
            &fixture.node,
            &sealed(&fixture, &set_payload(&fixture.account, &to, None, 30, 1)),
        )
        .unwrap();
        assert!(matches!(
            first.body.unwrap().action,
            Action::Set {
                seen: None,
                days: 30,
                first_gen: 1,
                ..
            }
        ));

        let off = open_command(
            &fixture.node,
            &sealed(&fixture, &off_payload(&fixture.account, &to, 5)),
        )
        .unwrap();
        let Action::Off {
            name_key,
            first_gen,
            ..
        } = off.body.unwrap().action
        else {
            panic!("not an off command");
        };
        assert_eq!(first_gen, 5);
        assert_eq!(
            name_key.expose_secret(),
            fixture.account.name_key().expose_secret()
        );
    }

    #[test]
    fn checks_1_to_4_fail_the_call() {
        let fixture = fixture();
        let node = fixture.node.node();
        let payload = renew_payload(&fixture.account, &addressed(&node));
        let envelope = sealed(&fixture, &payload);
        let error = |envelope: &Value| {
            open_command(&fixture.node, envelope)
                .map(|_| ())
                .unwrap_err()
        };

        let mut other_version = envelope.clone();
        other_version["v"] = serde_json::json!(1);
        assert_eq!(error(&other_version), ProtocolError::UnsupportedVersion);
        let mut other_node = envelope.clone();
        other_node["node"] = serde_json::json!(b64u(&[1u8; 32]));
        assert_eq!(error(&other_node), ProtocolError::WrongNode);
        let mut other_ct = envelope.clone();
        other_ct["ct"] = serde_json::json!(b64u(&[0u8; 64]));
        assert_eq!(error(&other_ct), ProtocolError::OpenFailed);
        // Sealed to another key under the name of this node.
        let elsewhere = seal_command(
            &fixture.account,
            &node,
            &seal_public(&[0x77; 32]),
            &payload,
            &[0x55; 32],
        )
        .unwrap();
        assert_eq!(error(&elsewhere), ProtocolError::OpenFailed);

        assert_eq!(
            error(&changed(&fixture, &payload, |command| command["v"] =
                serde_json::json!(1))),
            ProtocolError::UnsupportedVersion
        );
        assert_eq!(
            error(&changed(&fixture, &payload, |command| {
                command["type"] = serde_json::json!("grant")
            })),
            ProtocolError::InvalidRequest
        );
        assert_eq!(
            error(&changed(&fixture, &payload, |command| {
                command["sign_pk"] = serde_json::json!("AQ")
            })),
            ProtocolError::InvalidRequest
        );
        // Signed by the key of another account: the command names its own sign_pk.
        assert_eq!(
            error(&changed(&fixture, &payload, |command| {
                command["sign_pk"] =
                    serde_json::json!(b64u(&AccountKeys::derive(&[0x34; 32]).sign_pk()))
            })),
            ProtocolError::BadSignature
        );
    }

    #[test]
    fn a_node_opens_the_envelope_of_either_seal_and_of_no_other_kem() {
        let fixture = fixture();
        let node = fixture.node.node();
        let to = Addressed {
            hybrid: true,
            ..addressed(&node)
        };
        let payload = renew_payload(&fixture.account, &to);
        let envelope = sealed_hybrid(&fixture, &payload);
        assert_eq!(envelope["kem"], "mlkem768-x25519");
        assert_eq!(
            b64u_decode(envelope["enc"].as_str().unwrap())
                .unwrap()
                .len(),
            1_120
        );
        let opened = open_command(&fixture.node, &envelope).unwrap();
        assert_eq!(opened.sign_pk, fixture.account.sign_pk());
        // The same command under the classical seal, as a device whose secure program makes
        // no hybrid seal sends it.
        let classical = sealed(&fixture, &payload);
        assert!(classical.get("kem").is_none());
        assert!(open_command(&fixture.node, &classical).is_ok());

        let error = |envelope: &Value| {
            open_command(&fixture.node, envelope)
                .map(|_| ())
                .unwrap_err()
        };
        // The name of another KEM, and a `kem` that is no text.
        for kem in [
            serde_json::json!("x25519"),
            serde_json::json!("MLKEM768-X25519"),
            serde_json::json!(""),
            serde_json::json!(null),
        ] {
            let mut other = envelope.clone();
            other["kem"] = kem;
            assert_eq!(error(&other), ProtocolError::InvalidRequest);
        }
        // A seal under the name of the other one does not open.
        let mut unnamed = envelope.clone();
        unnamed.as_object_mut().unwrap().remove("kem");
        assert_eq!(error(&unnamed), ProtocolError::OpenFailed);
        let mut named = classical.clone();
        named["kem"] = serde_json::json!("mlkem768-x25519");
        assert_eq!(error(&named), ProtocolError::OpenFailed);
        // Sealed to another hybrid key under the name of this node.
        let elsewhere = seal_command_hybrid(
            &fixture.account,
            &node,
            &crate::seal::HybridPrivate::from_seed(&[0x77; 32]).public(),
            &payload,
            &[0x56; 64],
        )
        .unwrap();
        assert_eq!(error(&elsewhere), ProtocolError::OpenFailed);
        // A key no hybrid seal can be made for.
        assert_eq!(
            seal_command_hybrid(
                &fixture.account,
                &node,
                &[0xff; 1216],
                &payload,
                &[0x56; 64]
            ),
            Err(ProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn a_command_for_a_node_with_a_hybrid_sealing_key_carries_the_hybrid_log_public_key() {
        let fixture = fixture();
        let node = fixture.node.node();
        let to = Addressed {
            hybrid: true,
            ..addressed(&node)
        };
        let stated = Some(Box::new(fixture.account.log_hybrid_pk()));
        let renew = renew_payload(&fixture.account, &to);
        // `log_hybrid_pk` stands behind `log_pk`, and a command for a node without a hybrid
        // sealing key does not hold it.
        let text = String::from_utf8(renew.to_vec()).unwrap();
        assert!(text.contains(&format!(
            r#""log_pk":"{}","log_hybrid_pk":"{}","user_key":""#,
            b64u(&fixture.account.log_pk()),
            b64u(&fixture.account.log_hybrid_pk())
        )));
        let plain = renew_payload(&fixture.account, &addressed(&node));
        assert!(!String::from_utf8(plain.to_vec())
            .unwrap()
            .contains("log_hybrid_pk"));

        // Either envelope carries it.
        for envelope in [sealed_hybrid(&fixture, &renew), sealed(&fixture, &renew)] {
            let Action::Renew { log_hybrid_pk, .. } = open_command(&fixture.node, &envelope)
                .unwrap()
                .body
                .unwrap()
                .action
            else {
                panic!("not a renew command");
            };
            assert_eq!(log_hybrid_pk, stated);
        }
        let set = set_payload(&fixture.account, &to, None, 30, 7);
        let Action::Set { log_hybrid_pk, .. } =
            open_command(&fixture.node, &sealed_hybrid(&fixture, &set))
                .unwrap()
                .body
                .unwrap()
                .action
        else {
            panic!("not a set command");
        };
        assert_eq!(log_hybrid_pk, stated);
        let off = off_payload(&fixture.account, &to, 5);
        let Action::Off { log_hybrid_pk, .. } =
            open_command(&fixture.node, &sealed_hybrid(&fixture, &off))
                .unwrap()
                .body
                .unwrap()
                .action
        else {
            panic!("not an off command");
        };
        assert_eq!(log_hybrid_pk, stated);

        // Another form of the key fails check 6, in a command that is answered with a reply.
        for change in [
            (|command: &mut Value| command["log_hybrid_pk"] = serde_json::json!(b64u(&[1u8; 32])))
                as fn(&mut Value),
            |command| command["log_hybrid_pk"] = serde_json::json!(b64u(&[1u8; 1217])),
            |command| command["log_hybrid_pk"] = serde_json::json!(b64u(&[0xffu8; 1216])),
            |command| command["log_hybrid_pk"] = serde_json::json!(null),
            |command| command["log_hybrid_pk"] = serde_json::json!(7),
        ] {
            for payload in [&renew, &set, &off] {
                let opened =
                    open_command(&fixture.node, &changed(&fixture, payload, change)).unwrap();
                assert_eq!(
                    opened.body.map(|_| ()).unwrap_err(),
                    ProtocolError::InvalidRequest
                );
            }
        }
    }

    #[test]
    fn check_6_fails_inside_a_command_that_is_answered_with_a_signed_reply() {
        let fixture = fixture();
        let node = fixture.node.node();
        let to = addressed(&node);
        let set = set_payload(&fixture.account, &to, None, 30, 7);
        let body = |payload: &[u8], change: fn(&mut Value)| {
            let opened = open_command(&fixture.node, &changed(&fixture, payload, change)).unwrap();
            assert_eq!(opened.sign_pk, fixture.account.sign_pk());
            opened.body.map(|_| ()).unwrap_err()
        };
        assert_eq!(
            body(&set, |command| command["node"] = serde_json::json!("other")),
            ProtocolError::WrongNode
        );
        assert_eq!(
            body(&set, |command| command["days"] = serde_json::json!(31)),
            ProtocolError::BadPeriod
        );
        assert_eq!(
            body(&set, |command| command["days"] = serde_json::json!(0)),
            ProtocolError::BadPeriod
        );
        for change in [
            (|command: &mut Value| command["days"] = serde_json::json!("30")) as fn(&mut Value),
            |command| command["nonce"] = serde_json::json!("AQID"),
            |command| command["user_id"] = serde_json::json!(""),
            |command| command["user_key"] = serde_json::json!("AQ"),
            |command| command["log_pk"] = serde_json::json!(b64u(&[0u8; 32])),
            |command| command["first_gen"] = serde_json::json!(0),
            |command| command["first_gen"] = serde_json::json!(1u64 << 52),
            |command| command["seen"] = serde_json::json!({"gen": 1, "state": "on", "days": 31}),
            |command| {
                command.as_object_mut().unwrap().remove("seen");
            },
            |command| {
                command.as_object_mut().unwrap().remove("challenge");
            },
        ] {
            assert_eq!(body(&set, change), ProtocolError::InvalidRequest);
        }
        // A command without a text user_id or nonce still names what its reply needs.
        let opened = open_command(
            &fixture.node,
            &changed(&fixture, &set, |command| {
                command["nonce"] = serde_json::json!(5);
                command["user_id"] = serde_json::json!(null);
            }),
        )
        .unwrap();
        assert_eq!((opened.nonce.as_str(), opened.user_id.as_str()), ("", ""));
        assert_eq!(opened.command, "set");
        assert!(opened.body.is_err());
    }

    #[test]
    fn a_deposit_carries_its_one_time_value_or_the_failure_of_its_form() {
        let fixture = fixture();
        let node = fixture.node.node();
        let to = addressed(&node);
        let one_time = serde_json::json!({
            "id": b64u(&[9u8; 16]), "name": "RESIDENT_NUMBER", "sites": "any",
            "slots": ["field"], "value": "900101-1234567",
        });
        let payload = deposit_payload(&fixture.account, &to, &one_time);
        let opened = open_command(&fixture.node, &sealed(&fixture, &payload)).unwrap();
        assert_eq!(opened.command, "deposit");
        let Action::Deposit { one_time } = opened.body.unwrap().action else {
            panic!("not a deposit command");
        };
        let one_time = one_time.unwrap();
        assert_eq!(one_time.name, "RESIDENT_NUMBER");
        assert_eq!(one_time.value.expose_secret(), "900101-1234567");

        let malformed = open_command(
            &fixture.node,
            &changed(&fixture, &payload, |command| {
                command["one_time"]["value"] = serde_json::json!("")
            }),
        )
        .unwrap();
        let Action::Deposit { one_time } = malformed.body.unwrap().action else {
            panic!("not a deposit command");
        };
        assert_eq!(one_time.map(|_| ()), Err(ProtocolError::InvalidRequest));
    }

    #[test]
    fn a_reply_is_signed_by_the_node_and_reads_back() {
        let fixture = fixture();
        let stated = Reply {
            command: "set".to_string(),
            ok: false,
            code: "setting_changed".to_string(),
            nonce: b64u(&[0x66; 16]),
            key_id: fixture.account.key_id(),
            setting_read: true,
            setting: Some(Setting::off(8)),
            deadline_ms: 0,
            time_ms: 1_800_000_000_000,
        };
        let signed = reply(&fixture.node, &stated);
        assert_eq!(
            String::from_utf8(b64u_decode(&signed.body).unwrap()).unwrap(),
            format!(
                concat!(
                    r#"{{"v":4,"type":"reply","command":"set","ok":false,"code":"setting_changed","#,
                    r#""node":"{}","nonce":"{}","key_id":"{}","setting_read":true,"#,
                    r#""setting":{{"gen":8,"state":"off","days":0}},"deadline_ms":0,"#,
                    r#""time_ms":1800000000000}}"#
                ),
                fixture.node.node(),
                b64u(&[0x66; 16]),
                fixture.account.key_id()
            )
        );
        assert_eq!(
            open_reply(&fixture.node.sign_public(), &signed).unwrap(),
            stated
        );
        let other = NodeKeys::from_random(&[0x12; 32], &[0x22; 32], &[0x23; 32]);
        assert_eq!(
            open_reply(&other.sign_public(), &signed),
            Err(ProtocolError::BadSignature)
        );
        let none = Reply {
            setting: None,
            ok: true,
            code: String::new(),
            ..stated
        };
        assert_eq!(
            open_reply(&fixture.node.sign_public(), &reply(&fixture.node, &none)).unwrap(),
            none
        );
    }
}
