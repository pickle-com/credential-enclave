//! `POST /v4/mail/verify`, `POST /v4/mail/read` and `POST /v4/mail/submit`.
//!
//! A mail call signs in to the mail service of its record with the mail application password
//! of that record. The record of the call is stored, and the setting of its key is read,
//! before the node connects to the mail service, and the password of the record is read only
//! after that.
//!
//! When the mail service answered the commands of a call, the call ends with the status 200
//! and a word in `result` of its meta: `ok`, or what the service refused
//! (`crate::mail::Refused`). A service the node could not reach, a connection that ended
//! before an answer and bytes that are no answer are `provider_unreachable`. So a caller
//! tells a mailbox that does not exist from a service that could not be reached, and does not
//! send the same command again and again.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::encoding::to_json;
use credential_enclave_protocol::record::Kind;
use credential_enclave_protocol::ProtocolError;
use hyper::body::Bytes;
use serde_json::{json, Value};

use super::forward::payload_of;
use super::responses::{frame_response, Held, MailMeta};
use super::{event, provider_of, record_of, respond_use, ApiError, FrameRequest, Use};
use crate::mail::{
    self, is_submission, AppPassword, MailData, MailError, ReadMail, Refused, CALL_TIMEOUT,
    IMAP_ADDRESS, SMTP_ADDRESS,
};
use crate::mail_sessions::SessionKey;
use crate::state::{Node, View};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Verify,
    Read,
    Submit,
}

pub async fn verify(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = called(&node, request, Operation::Verify).await;
    respond_use(&node, outcome)
}

pub async fn read(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = called(&node, request, Operation::Read).await;
    respond_use(&node, outcome)
}

pub async fn submit(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = called(&node, request, Operation::Submit).await;
    respond_use(&node, outcome)
}

/// The failure of a mail call that ended without an answer of the mail service.
fn failure_of(error: MailError) -> Result<Refused, ApiError> {
    match error {
        MailError::Refused(refused) => Ok(refused),
        MailError::Unreachable { used: false } => Err(ProtocolError::ProviderUnreachable.into()),
        MailError::Unreachable { used: true } => {
            Err(ApiError::from(ProtocolError::ProviderUnreachable).used())
        }
        MailError::TooLarge => Err(ApiError::from(ProtocolError::TooLarge).used()),
        MailError::Memory(refusal) => Err(ApiError::from(refusal).used()),
        MailError::OutcomeUnknown => Err(ApiError::from(ProtocolError::OutcomeUnknown).used()),
    }
}

/// The response of a call the mail service refused: the word, and no payload.
fn refused(refused: Refused, log_item: String) -> Response {
    let meta = MailMeta {
        result: refused.word(),
        log_item,
        uid_validity: match refused {
            Refused::MailboxChanged(validity) => Some(validity),
            _ => None,
        },
        smtp_code: match refused {
            Refused::Rejected(code) => Some(code),
            _ => None,
        },
    };
    let nothing: Held = Arc::new(());
    frame_response(&meta, Vec::new(), nothing)
}

/// True while a kept connection may be taken, and a connection may be kept, for a read that
/// ran under the delegation `view` looked at: that delegation is on this node, and the node
/// did not begin to end.
fn in_force(node: &Node, view: &View) -> bool {
    !node.is_closing()
        && node
            .delegations
            .holds(&view.key_id, view.instance, node.now_ms())
}

fn mail_event(
    node: &Node,
    record_id: &str,
    context: &str,
    action: &str,
    address: (&str, u16),
    recipients: usize,
) -> Value {
    event(
        "mail_request",
        node.now_ms(),
        Some(record_id),
        context,
        json!({
            "provider": mail::PROVIDER,
            "action": action,
            "host": address.0,
            "port": address.1,
            "recipients": recipients,
        }),
    )
}

async fn called(
    node: &Arc<Node>,
    request: Request,
    operation: Operation,
) -> Result<Response, ApiError> {
    // 1
    let mut frame = FrameRequest::read(node, request).await?;
    let user_id = frame.meta.user_id()?.to_string();
    let context = frame.meta.context()?.to_string();
    let call = Use::begin(node, &user_id, provider_of(&frame.meta, "record"))?;
    frame.meta.attribute(&user_id)?;
    let (payload, _payload_share) = payload_of(node, &user_id, &mut frame).await?;
    let meta = frame.meta;
    // 2
    let invalid = || ApiError::invalid("request is missing or invalid");
    let empty = json!({});
    let request = meta.get("request").unwrap_or(&empty);
    let asked = request.as_object().ok_or_else(invalid)?;
    let mut read_request = None;
    let mut recipients: Vec<String> = Vec::new();
    match operation {
        Operation::Verify => {
            if !asked.is_empty() || !payload.is_empty() {
                return Err(invalid());
            }
        }
        Operation::Read => {
            if !payload.is_empty() {
                return Err(invalid());
            }
            read_request = Some(ReadMail::from_value(request).ok_or_else(invalid)?);
        }
        Operation::Submit => {
            let listed = asked
                .get("recipients")
                .and_then(Value::as_array)
                .filter(|_| asked.len() == 1)
                .ok_or_else(invalid)?;
            for address in listed {
                recipients.push(address.as_str().ok_or_else(invalid)?.to_string());
            }
            if !is_submission(&recipients, &payload) {
                return Err(invalid());
            }
        }
    }
    // 3 to 5
    let record = record_of(&meta, "record")?;
    drop(meta);
    let (view, plaintext) = call.open(&record, &[Kind::AppPassword])?;
    if record.provider != mail::PROVIDER {
        return Err(ApiError::with_message(
            ProtocolError::NotAllowed,
            "the record is of no mail service of this node",
        ));
    }
    // 6 to 9. A verification signs in at both addresses: its record holds one event for
    // each.
    let noted = |action: &str, address, recipients| {
        mail_event(node, &record.id, &context, action, address, recipients)
    };
    let events = match (operation, &read_request) {
        (Operation::Verify, _) => vec![
            noted("verify", IMAP_ADDRESS, 0),
            noted("verify", SMTP_ADDRESS, 0),
        ],
        (Operation::Submit, _) => vec![noted("submit", SMTP_ADDRESS, recipients.len())],
        (Operation::Read, Some(read)) => vec![noted(read.action.as_str(), IMAP_ADDRESS, 0)],
        (Operation::Read, None) => return Err(invalid()),
    };
    let log_item = call.record(&view, events).await?;
    // 10
    let password = AppPassword::of_plaintext(&plaintext)?;
    drop(plaintext);
    // 11. The time limit runs from here.
    let (data, held): (Vec<u8>, Held) = match operation {
        Operation::Verify => {
            match tokio::time::timeout(CALL_TIMEOUT, password.verify(node, &user_id)).await {
                Err(_) => return Err(ApiError::from(ProtocolError::Timeout).used()),
                Ok(Err(failure)) => return Ok(refused(failure_of(failure)?, log_item)),
                Ok(Ok(())) => {
                    let nothing: Held = Arc::new(());
                    (to_json(&json!({"identity": password.identity()})), nothing)
                }
            }
        }
        Operation::Submit => {
            let sending = AtomicBool::new(false);
            let sent = tokio::time::timeout(
                CALL_TIMEOUT,
                password.submit(node, &recipients, &payload, &sending),
            )
            .await;
            let code = match sent {
                // The node began to write the message and has no final reply: it does not
                // know whether the message was sent.
                Err(_) if sending.load(Ordering::SeqCst) => {
                    return Err(ApiError::from(ProtocolError::OutcomeUnknown).used())
                }
                Err(_) => return Err(ApiError::from(ProtocolError::Timeout).used()),
                Ok(Err(failure)) => return Ok(refused(failure_of(failure)?, log_item)),
                Ok(Ok(code)) => code,
            };
            let meta = MailMeta {
                result: "accepted",
                log_item,
                uid_validity: None,
                smtp_code: Some(code),
            };
            let nothing: Held = Arc::new(());
            return Ok(frame_response(&meta, Vec::new(), nothing));
        }
        Operation::Read => {
            let read = read_request.as_ref().ok_or_else(invalid)?;
            // The record of this call is stored and the setting of its key is read: the call
            // may send its commands, over the connection the node kept for this record or
            // over a new one.
            let key = SessionKey::of(&record);
            let sessions = &node.mail_sessions;
            let kept = match in_force(node, &view) {
                true => sessions.take(&key, view.instance, node.now_ms()),
                false => {
                    sessions.end(&key);
                    None
                }
            };
            let done =
                tokio::time::timeout(CALL_TIMEOUT, password.read(node, &user_id, read, kept)).await;
            let Ok((data, session, held)) = done else {
                return Err(ApiError::from(ProtocolError::Timeout).used());
            };
            // The connection of a read that ended in step is kept for the next read of the
            // record, while the delegation is in place.
            if let Some(session) = session {
                match in_force(node, &view) {
                    true => sessions.keep(key.clone(), view.instance, session, node.now_ms()),
                    false => session.end(),
                }
            }
            let data = match data {
                Ok(MailData::Json(bytes)) | Ok(MailData::Raw(bytes)) => bytes,
                Err(failure) => {
                    let refusal = failure_of(failure)?;
                    if refusal == Refused::Login {
                        // The service refuses the password of the record: no connection
                        // that was signed in with it carries a further read.
                        sessions.end(&key);
                    }
                    return Ok(refused(refusal, log_item));
                }
            };
            let held: Held = match held {
                Some(held) => Arc::new(held),
                None => Arc::new(()),
            };
            (data, held)
        }
    };
    drop(payload);
    // What leaves is searched for the password of the record: the search reads the whole
    // payload, so it runs off the threads that serve the calls.
    let searched = tokio::task::spawn_blocking(move || password.check(data))
        .await
        .map_err(|_| ApiError::from(ProtocolError::ProviderUnreachable).used())?;
    let payload =
        searched.map_err(|withheld| ApiError::from(ProtocolError::from(withheld)).used())?;
    let meta = MailMeta {
        result: "ok",
        log_item,
        uid_validity: None,
        smtp_code: None,
    };
    // The slot of the call is held until its response was written out.
    let held: Held = Arc::new((call.into_slot(), held));
    Ok(frame_response(&meta, vec![Bytes::from(payload)], held))
}
