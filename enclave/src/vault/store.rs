//! `POST /v4/store`: a value the operator domain already knows becomes a credential record
//! under the user key of a key.
//!
//! The operator domain has no user key and so cannot make a record. A value it holds (a
//! password its code generated, a value the character agent obtained while it worked, a mail
//! application password issued on the pages of the mail service) is handed to a node, which
//! encrypts it under the user key of the key the call names, when it holds the delegation of
//! that key. The node writes into the plaintext that the value came from the operator domain
//! (`"source":"operator"`), and stores the record of the act before the record leaves.
//!
//! | `kind` | The call carries | The record |
//! | --- | --- | --- |
//! | `vault_password` | `value` | provider `vault`, `{"value","source":"operator"}` |
//! | `vault_secret` | `name`, `sites`, `slots`, `value` | provider `vault`, `{"value","name","sites","slots","source":"operator"}` |
//! | `app_password` | `username`, `password` | provider `naver_mail`, `{"username","password","source":"operator"}` |
//!
//! The operator domain already knew such a value: the node proves nothing about who read it
//! before. From its record on it is handled like a value its user entered. A value that may
//! go to every host is not stored by this call: `sites` has to be a list of hosts.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::encoding::b64u;
use credential_enclave_protocol::keys::is_key_id;
use credential_enclave_protocol::limits::{VAULT_SECRET_PLAINTEXT_BYTES, VAULT_VALUE_BYTES};
use credential_enclave_protocol::record::{Kind, Record, MAIL_PROVIDER, VAULT_PROVIDER};
use credential_enclave_protocol::secret::Secret;
use credential_enclave_protocol::vault::{
    is_name, is_stored_value, operator_app_password_plaintext, operator_password_plaintext,
    operator_secret_plaintext, Reach, Sites,
};
use credential_enclave_protocol::ProtocolError;
use serde_json::{json, Value};

use crate::api::responses::Stored;
use crate::api::{event, json_ok, missing, respond_use, ApiError, JsonBody, Use};
use crate::mail::is_credential;
use crate::state::Node;

pub async fn store(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = stored(&node, request).await;
    respond_use(&node, outcome)
}

/// The value of a call: 1 to 12,000 bytes without U+0000. A longer one is `too_large`.
fn value_of(body: &JsonBody, key: &'static str) -> Result<Secret<String>, ApiError> {
    let value = body.text(key)?;
    if value.len() > VAULT_VALUE_BYTES {
        return Err(ProtocolError::TooLarge.into());
    }
    if !is_stored_value(value) {
        return Err(ApiError::invalid("value is missing or invalid"));
    }
    Ok(Secret::new(value.to_string()))
}

async fn stored(node: &Node, request: Request) -> Result<Response, ApiError> {
    let mut body = JsonBody::read(node, request).await?;
    let user_id = body.user_id()?.to_string();
    let context = body.context()?.to_string();
    let kind = body.text("kind")?.to_string();
    let provider = match kind.as_str() {
        "app_password" => MAIL_PROVIDER,
        _ => VAULT_PROVIDER,
    };
    // 1
    let call = Use::begin(node, &user_id, provider)?;
    body.attribute(&user_id)?;
    // 2. The form of the request, and the plaintext of the record the node is to make.
    let key_id = body.text("key_id")?.to_string();
    if !is_key_id(&key_id) {
        return Err(missing("key_id"));
    }
    let invalid = || ApiError::invalid("the value to store is missing or invalid");
    let (kind, plaintext, named) = match kind.as_str() {
        "vault_password" => {
            let value = value_of(&body, "value")?;
            let plaintext = operator_password_plaintext(&value).ok_or_else(invalid)?;
            (Kind::VaultPassword, plaintext, json!({}))
        }
        "vault_secret" => {
            let value = value_of(&body, "value")?;
            let name = body.text("name")?;
            let reach = match (body.get("sites"), body.get("slots")) {
                (Some(sites), Some(slots)) => Reach::from_values(sites, slots),
                _ => None,
            }
            .ok_or_else(invalid)?;
            // A value that may go to every host is no record.
            if !is_name(name) || *reach.sites() == Sites::Any {
                return Err(invalid());
            }
            let plaintext = operator_secret_plaintext(&value, name, &reach).ok_or_else(invalid)?;
            if plaintext.expose_secret().len() > VAULT_SECRET_PLAINTEXT_BYTES {
                return Err(ProtocolError::TooLarge.into());
            }
            let named = json!({
                "name": name,
                "sites": reach.sites().to_value(),
                "slots": reach.slot_texts(),
            });
            (Kind::VaultSecret, plaintext, named)
        }
        "app_password" => {
            let username = body.text("username")?;
            let password = body.text("password")?;
            if !is_credential(username, password) {
                return Err(invalid());
            }
            let password = Secret::new(password.to_string());
            let plaintext = operator_app_password_plaintext(username, &password);
            (Kind::AppPassword, plaintext, json!({}))
        }
        _ => return Err(ApiError::invalid("kind is missing or invalid")),
    };
    drop(body);
    // 4. The record is one of the key the call names, when this node holds its delegation.
    let view = call.delegation(&key_id)?;
    // 6 to 9. The record of the act names the record the node is about to make.
    let id = node.random::<16>()?;
    let nonce = node.random::<12>()?;
    let record_id = b64u(&id);
    let mut noted = json!({"kind": kind.as_str(), "provider": provider});
    if let (Value::Object(noted), Value::Object(named)) = (&mut noted, named) {
        noted.extend(named);
    }
    let noted = event(
        "secret_store",
        node.now_ms(),
        Some(&record_id),
        &context,
        noted,
    );
    let log_item = call.record(&view, vec![noted]).await?;
    // 11. A call whose record was not confirmed ended above, and the value it carried is
    // gone with it.
    let record = Record::seal(
        &view.user_key,
        &id,
        &nonce,
        &view.user_id,
        &view.key_id,
        kind,
        provider,
        &plaintext,
    )?;
    Ok(json_ok(&Stored { record, log_item }))
}
