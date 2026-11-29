//! `POST /v4/vault/release`: one value that is typed into a web page or pressed on the keypad
//! of a phone call, or one TOTP code, sealed to a key its caller names.
//!
//! A value that is typed into a web page or pressed on a keypad reaches a process of the
//! operator domain: the node cannot prove that the operator domain does not read it. What the
//! node does is this. It hands the value out only after the record of the use is stored, with
//! the origin the caller states (the origin of the page, or the phone number of the call)
//! written into that record, and only for an origin the value is bound to when it is a named
//! secret. It seals the value to the key the caller named, so the value is no plaintext on its
//! way through the host program and the gateway. A TOTP seed never leaves: what leaves is the
//! code the node computes from it.
//!
//! | Source of the value | `field` | What is handed out | Event |
//! | --- | --- | --- | --- |
//! | a record of kind `vault_password` | `password` | `value` of the plaintext | `secret_release` |
//! | a record of kind `vault_totp` | `totp` | the 6-digit code of the seed at the node time | `totp_code` |
//! | a record of kind `vault_card` | `card_number`, `card_cvc` | `number`, or `cvc` | `secret_release` |
//! | a record of kind `vault_secret` | `value` | `value`, of a value that is handed out (slots `field`, `keypad`) | `secret_release` |
//! | a one-time value | `value` | the value, when it is handed out | `secret_release` |
//!
//! Where a named secret may be used stands in its plaintext, so that check is made after the
//! record of the call is stored: a call that states an origin the value is not bound to gets
//! no value, and the record with that origin stays for the user to see.
//!
//! The origin is what the operator domain states. The node checks its form
//! (`credential_enclave_protocol::vault::Origin`: a text behind `https://` without a path, or
//! a phone number) and writes it into the record as it is. A password, a card and a TOTP code
//! are bound to no origin in their record: the node compares the origin of their call with
//! nothing, and a name a browser takes for a host is no reason to refuse it. A named secret
//! and a one-time value are handed out for the origin of a web page when they have the slot
//! `field` and the host of the origin is among their sites, and for the origin of a phone call
//! when they have the slot `keypad` and the number is among their sites. A text in the place
//! of the host that is no host by the grammar of the sites is in no list of places, and a
//! one-time value of every place goes to every origin of the slots it has.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::encoding::b64u_decode_array;
use credential_enclave_protocol::keys::is_key_id;
use credential_enclave_protocol::record::{Kind, VAULT_PROVIDER};
use credential_enclave_protocol::vault::{
    read_member, released_member, seal_released, totp_code, NamedSecret, Origin, Reach, SealTo,
    FIELD,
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

/// True when a value of `reach` is handed out for `origin`: a web page of a host the value
/// may be typed into, or a phone call to a number the value may be pressed on the keypad of.
fn admits(reach: &Reach, origin: &Origin) -> bool {
    match origin.phone() {
        Some(number) => reach.admits_keypad(number),
        None => reach.admits_field(origin.host()),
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
    let seal_to = SealTo::parse(body.text("seal_to")?)
        .ok_or_else(|| ApiError::invalid("seal_to is missing or invalid"))?;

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
                if !admits(&secret.reach, &origin) {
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
        let sealed = seal_released(
            &seal_to,
            &user_id,
            &record.id,
            &field,
            &origin,
            &value,
            &node.random()?,
        )?;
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
    if !admits(&value.reach, &origin) {
        return Err(ApiError::with_message(
            ProtocolError::NotAllowed,
            "the value is not bound to this origin",
        ));
    }
    // 11. The first time the node hands the value out is its first use on this node.
    let sealed = seal_released(
        &seal_to,
        &user_id,
        &id,
        &field,
        &origin,
        &value.value,
        &node.random()?,
    )?;
    one_time::note_use(node, &view, &id);
    Ok(json_ok(&Released { sealed, log_item }))
}
