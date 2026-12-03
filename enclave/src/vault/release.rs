//! `POST /v4/vault/release`: one value of the vault, or one TOTP code, sealed to a key its
//! caller names.
//!
//! A value this call hands out reaches a process of the operator domain, which types it into a
//! web page, presses it on the keypad of a phone call or sets it in the environment of a
//! command of the user's shell: the node cannot prove that the operator domain does not read
//! it. What the node does is this. It hands the value out only after the record of the use is
//! stored, with the origin the caller states (the origin of the page, the phone number of the
//! call, or `shell` for a command) written into that record, and only for an origin the value
//! is bound to when it is a named secret. It seals the value to the key the caller named, so
//! the value is no plaintext on its way through the host program and the gateway. A TOTP seed
//! never leaves: what leaves is the code the node computes from it.
//!
//! A caller names an X25519 public key (`seal_to`) and, when it knows the hybrid seal, an
//! X-Wing public key as well (`seal_to_hybrid`). The node seals the value to the hybrid key
//! when the call names one, and its answer states the KEM then. Every other call gets the
//! classical seal to `seal_to`.
//!
//! | Source of the value | `field` | What is handed out | Event |
//! | --- | --- | --- | --- |
//! | a record of kind `vault_password` | `password` | `value` of the plaintext | `secret_release` |
//! | a record of kind `vault_totp` | `totp` | the 6-digit code of the seed at the node time | `totp_code` |
//! | a record of kind `vault_card` | `card_number`, `card_cvc` | `number`, or `cvc` | `secret_release` |
//! | a record of kind `vault_secret` | `value` | `value` | `secret_release` |
//! | a one-time value | `value` | the value | `secret_release` |
//!
//! Where a named secret may be used stands in its plaintext, so that check is made after the
//! record of the call is stored: a call that states an origin the value is not bound to gets
//! no value, and the record with that origin stays for the user to see.
//!
//! The origin is what the operator domain states. The node checks its form
//! (`credential_enclave_protocol::vault::Origin`: a text behind `https://` without a path, a
//! phone number, or the text `shell`) and writes it into the record as it is. A password, a
//! card and a TOTP code are bound to no origin in their record: the node compares the origin
//! of their call with nothing, and a name a browser takes for a host is no reason to refuse
//! it. A named secret and a one-time value of every place (`sites` is `"any"`) are handed out
//! for every origin. One that names its places is handed out for the origin of a web page
//! whose host is among them or below one of them, for the origin of a phone call whose number
//! is among them, and for no command: a node cannot tell where a command sends a value
//! (`credential_enclave_protocol::vault::Reach::admits`).

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::encoding::b64u_decode_array;
use credential_enclave_protocol::keys::is_key_id;
use credential_enclave_protocol::record::{Kind, VAULT_PROVIDER};
use credential_enclave_protocol::seal::HYBRID_ESEED_BYTES;
use credential_enclave_protocol::secret::Secret;
use credential_enclave_protocol::vault::{
    read_member, released_member, seal_released, seal_released_hybrid, totp_code, NamedSecret,
    Origin, SealTo, SealToHybrid, SealedValue, FIELD,
};
use credential_enclave_protocol::ProtocolError;
use serde_json::{json, Value};

use super::one_time;
use crate::api::responses::Released;
use crate::api::{event, json_ok, missing, record_of, respond_use, ApiError, JsonBody, Use};
use crate::state::Node;

/// The kinds of the records this call opens.
const KINDS: [Kind; 4] = [
    Kind::VaultPassword,
    Kind::VaultTotp,
    Kind::VaultCard,
    Kind::VaultSecret,
];

pub async fn release(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = released(&node, request).await;
    respond_use(&node, outcome)
}

/// The keys a call names for the seal of its value: `seal_to` and, in the call of a caller
/// that knows the hybrid seal, `seal_to_hybrid`.
struct Sealing {
    seal_to: SealTo,
    seal_to_hybrid: Option<SealToHybrid>,
}

impl Sealing {
    /// Reads the keys of a call. `seal_to` is required. `seal_to_hybrid`, when the call holds
    /// that key, is the base64url of 1,216 bytes a hybrid seal can be made for.
    fn of(body: &JsonBody) -> Result<Sealing, ApiError> {
        let seal_to = SealTo::parse(body.text("seal_to")?)
            .ok_or_else(|| ApiError::invalid("seal_to is missing or invalid"))?;
        let seal_to_hybrid = match body.get("seal_to_hybrid") {
            None => None,
            Some(stated) => Some(
                stated
                    .as_str()
                    .and_then(SealToHybrid::parse)
                    .ok_or_else(|| ApiError::invalid("seal_to_hybrid is invalid"))?,
            ),
        };
        Ok(Sealing {
            seal_to,
            seal_to_hybrid,
        })
    }

    /// Seals `value` for the caller: the hybrid seal to `seal_to_hybrid` when the call names
    /// that key, and the classical seal to `seal_to` otherwise. `id` is the `id` of the record
    /// or of the one-time value.
    fn seal(
        &self,
        node: &Node,
        user_id: &str,
        id: &str,
        field: &str,
        origin: &Origin,
        value: &Secret<String>,
    ) -> Result<SealedValue, ApiError> {
        let sealed = match &self.seal_to_hybrid {
            Some(seal_to_hybrid) => {
                let eseed = Secret::<[u8; HYBRID_ESEED_BYTES]>::try_from_fn(|bytes| {
                    node.platform.fill_random(bytes)
                })?;
                seal_released_hybrid(
                    seal_to_hybrid,
                    user_id,
                    id,
                    field,
                    origin,
                    value,
                    eseed.expose_secret(),
                )?
            }
            None => {
                let random =
                    Secret::<[u8; 32]>::try_from_fn(|bytes| node.platform.fill_random(bytes))?;
                seal_released(
                    &self.seal_to,
                    user_id,
                    id,
                    field,
                    origin,
                    value,
                    random.expose_secret(),
                )?
            }
        };
        Ok(sealed)
    }
}

/// The `key_id` and the `id` of the one-time value a call names with `one_time`.
pub fn one_time_of(body: &JsonBody) -> Result<Option<(String, String)>, ApiError> {
    let Some(named) = body.get("one_time") else {
        return Ok(None);
    };
    let text = |key: &str| named.get(key).and_then(Value::as_str);
    let key_id = text("key_id").filter(|key_id| is_key_id(key_id));
    let id = text("id").filter(|id| b64u_decode_array::<16>(id).is_ok());
    match (key_id, id) {
        (Some(key_id), Some(id)) => Ok(Some((key_id.to_string(), id.to_string()))),
        _ => Err(ApiError::invalid("one_time is missing or invalid")),
    }
}

async fn released(node: &Node, request: Request) -> Result<Response, ApiError> {
    let mut body = JsonBody::read(node, request).await?;
    let user_id = body.user_id()?.to_string();
    let context = body.context()?.to_string();
    // 1
    let call = Use::begin(node, &user_id, VAULT_PROVIDER)?;
    body.attribute(&user_id)?;
    // 2. The call carries a record or names a one-time value, and says where the value goes.
    let named = one_time_of(&body)?;
    if named.is_some() == body.get("record").is_some() {
        return Err(missing("record"));
    }
    let field = body.text("field")?.to_string();
    let origin = Origin::parse(body.text("origin")?)
        .ok_or_else(|| ApiError::invalid("origin is missing or invalid"))?;
    let sealing = Sealing::of(&body)?;

    let Some((key_id, id)) = named else {
        // 3 to 5. A record: its kind and the field the call asks for belong together.
        let record = record_of(&body, "record")?;
        drop(body);
        let (view, plaintext) = call.open(&record, &KINDS)?;
        let kind = record.kind().ok_or(ProtocolError::RecordInvalid)?;
        let member = released_member(kind, &field).ok_or(ProtocolError::NotAllowed)?;
        // 6 to 9. The name of a named secret is read from the plaintext for the record of the
        // use. A plaintext that is no named secret has no name.
        let now_ms = node.now_ms();
        let noted = match kind {
            Kind::VaultTotp => event(
                "totp_code",
                now_ms,
                Some(&record.id),
                &context,
                json!({"origin": origin.as_str()}),
            ),
            _ => event(
                "secret_release",
                now_ms,
                Some(&record.id),
                &context,
                json!({
                    "kind": kind.as_str(),
                    "field": field,
                    "origin": origin.as_str(),
                    "name": match kind {
                        Kind::VaultSecret => NamedSecret::name_of(&plaintext),
                        _ => String::new(),
                    },
                }),
            ),
        };
        let log_item = call.record(&view, vec![noted]).await?;
        // 10
        let value = match kind {
            Kind::VaultSecret => {
                let secret = NamedSecret::read(&plaintext)?;
                if !secret.reach.admits(&origin) {
                    return Err(ApiError::with_message(
                        ProtocolError::NotAllowed,
                        "the value is not bound to this origin",
                    ));
                }
                secret.value
            }
            Kind::VaultTotp => totp_code(&read_member(&plaintext, member)?, node.now_ms())?,
            _ => read_member(&plaintext, member)?,
        };
        drop(plaintext);
        // 11
        let sealed = sealing.seal(node, &user_id, &record.id, &field, &origin, &value)?;
        return Ok(json_ok(&Released { sealed, log_item }));
    };

    // A one-time value. 4: the delegation of its key holds it.
    drop(body);
    let view = call.delegation(&key_id)?;
    let name = one_time::name_of(node, &view, &id).ok_or(ProtocolError::OneTimeAbsent)?;
    // 5
    if field != FIELD {
        return Err(ProtocolError::NotAllowed.into());
    }
    // 6 to 9
    let noted = event(
        "secret_release",
        node.now_ms(),
        None,
        &context,
        json!({
            "one_time_id": id,
            "kind": "one_time",
            "field": field,
            "origin": origin.as_str(),
            "name": name,
        }),
    );
    let log_item = call.record(&view, vec![noted]).await?;
    // A discard in between erased the value: there is nothing to hand out.
    let value = one_time::value_of(node, &view, &id).ok_or(ProtocolError::OneTimeAbsent)?;
    // 10. The reach of a one-time value came with the value, in a command the device signed.
    if !value.reach.admits(&origin) {
        return Err(ApiError::with_message(
            ProtocolError::NotAllowed,
            "the value is not bound to this origin",
        ));
    }
    // 11. The first time the node hands the value out is its first use on this node.
    let sealed = sealing.seal(node, &user_id, &id, &field, &origin, &value.value)?;
    one_time::note_use(node, &view, &id);
    Ok(json_ok(&Released { sealed, log_item }))
}
