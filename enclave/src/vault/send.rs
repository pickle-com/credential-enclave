//! `POST /v4/vault/send`: a node of the send role sends the one request of an envelope, with
//! the value at its place, to the host of that request.
//!
//! A node of the send role holds no user key and no delegation: it takes no command and no
//! transfer. It opens an envelope a node of the call role sealed to it, puts the value into
//! the slot of the request and nowhere else, sends the request to port 443 of the host over
//! a TLS connection that ends inside the node, and hands the response back after the search
//! for the value. It follows no redirection: a 3xx response goes back as it is.
//!
//! One envelope is one request. The envelope carries a number and an end, and the node marks
//! the number before it sends (`crate::vault::nonces`): an envelope whose number is marked
//! sends nothing, also when the request of the first use failed. The record of the request was
//! stored by the node of the call role before it made the envelope: this call creates no
//! record and does not connect to the log store.
//!
//! The node processes the call in this order, and a call that ends before step 8 sent
//! nothing:
//!
//! 1. The head and the meta, and a slot (`capacity_unavailable`).
//! 2. The envelope is of version 4, names this node and opens with its sealing key.
//! 3. The payload inside has its form.
//! 4. The bound of the account of the payload (`account_limit`), and the share of the host
//!    of the request among the slots (`capacity_unavailable`).
//! 5. The envelope is within its time (`bad_challenge`).
//! 6. The body of the call is the body the envelope names, and the headers and the body keep
//!    the rules of an outgoing request.
//! 7. The number of the envelope is not marked (`bad_challenge`). The node marks it.
//! 8. The request, and the response as a stream.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::limits::BODY_BYTES;
use credential_enclave_protocol::vault::{open_send, outgoing_request, HeaderText};
use credential_enclave_protocol::ProtocolError;
use tokio::time::Instant;

use super::nonces::NonceRefusal;
use crate::api::forward::{cut, failure_of, hand_on_body, timeout_of, STREAM_TIMEOUT_MAX_MS};
use crate::api::responses::{stream_response, SendMeta};
use crate::api::{respond, ApiError, FrameRequest};
use crate::egress::{BoundBody, BoundRequest, OutboundHeader};
use crate::frame;
use crate::response_check::StreamCheck;
use crate::state::{count, Node};

pub async fn send(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = sent(&node, request).await;
    match &outcome {
        Err(failure) if failure.error == ProtocolError::CapacityUnavailable => {
            count(&node.counts.calls_refused_capacity)
        }
        Err(failure) if failure.error == ProtocolError::AccountLimit => {
            count(&node.counts.calls_account_limit)
        }
        _ => {}
    }
    respond(outcome)
}

/// `bad_challenge` for an envelope that is not within its time or was used before.
fn spent() -> ApiError {
    ApiError::with_message(
        ProtocolError::BadChallenge,
        "the envelope is not within its time or was used before",
    )
}

/// Counts the calls of a node of the send role that handed a response on whole.
fn succeeded(node: Arc<Node>) -> impl FnOnce(bool) + Send + 'static {
    move |complete| {
        if complete {
            let counter: &AtomicU64 = &node.counts.calls_succeeded;
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn sent(node: &Arc<Node>, request: Request) -> Result<Response, ApiError> {
    // 1
    let mut frame = FrameRequest::read(node, request).await?;
    count(&node.counts.calls_received);
    let mut slot = node.limits.take_unnamed_slot()?;
    let timeout = timeout_of(&frame.meta, STREAM_TIMEOUT_MAX_MS)?;
    // 2 and 3
    let envelope = frame.meta.object("envelope")?;
    let opened = open_send(&node.keys, envelope)?;
    // 4
    slot.name(opened.user_id(), opened.request().host())?;
    frame.meta.attribute(opened.user_id())?;
    // 5. The time is judged once more when the number is marked.
    let now_ms = node.now_ms();
    let ahead_ms = opened.not_after_ms().saturating_sub(now_ms);
    if ahead_ms == 0 || ahead_ms > credential_enclave_protocol::limits::SEND_NONCE_KEPT_MS {
        return Err(spent());
    }
    // 6. The body of the call under the body memory of the node, and the request with the
    // value at its place.
    let declared = frame.body.declared_rest().unwrap_or(0);
    if declared > BODY_BYTES {
        return Err(ProtocolError::TooLarge.into());
    }
    let mut share = node.limits.reserve_for(opened.user_id(), declared)?;
    let payload = frame.body.rest(BODY_BYTES, &mut share).await?;
    // What the search of the response holds grows with the length of the value, and a stream
    // holds one part of its body at a time.
    share.grow(
        StreamCheck::memory_bound(opened.value_bytes())
            .saturating_add(frame::STREAM_PART_LIMIT_BYTES),
    )?;
    let outgoing = outgoing_request(&opened, frame.meta.get("headers"), &payload)?;
    let headers: Vec<OutboundHeader> = outgoing
        .headers()
        .iter()
        // The writer of the request sets these three itself, from the host of the envelope
        // and the length of the body.
        .filter(|(name, _)| !matches!(name.as_str(), "host" | "content-length" | "connection"))
        .map(|(name, value)| match value {
            HeaderText::Plain(text) => OutboundHeader::plain(name, text),
            HeaderText::Secret(text) => OutboundHeader::secret(
                name,
                credential_enclave_protocol::secret::Secret::new(text.expose_secret().clone()),
            ),
        })
        .collect();
    let written = outgoing.body();
    let body = match &written.written {
        None => BoundBody::Plain(payload.clone()),
        Some(value) => BoundBody::Spliced {
            before: payload.slice(..written.before.len()),
            written: credential_enclave_protocol::secret::Secret::new(
                value.expose_secret().clone(),
            ),
            after: payload.slice(payload.len() - written.after.len()..),
        },
    };
    let request = BoundRequest::build(
        outgoing.host(),
        outgoing.method(),
        outgoing.target(),
        &headers,
        &body,
    )
    .map_err(|_| ApiError::invalid("the request cannot be written as HTTP/1.1"))?;
    drop(outgoing);
    drop(body);
    drop(headers);
    // 7. One envelope sends one request: the number is marked before the request leaves, and
    // it stays marked when the request fails.
    let marked = node
        .send_nonces
        .mark(*opened.nonce(), opened.not_after_ms(), || node.now_ms());
    match marked {
        Ok(()) => {}
        Err(NonceRefusal::OutOfTime | NonceRefusal::Used) => return Err(spent()),
        Err(NonceRefusal::Full) => return Err(ProtocolError::CapacityUnavailable.into()),
    }
    count(&node.counts.calls_started);
    // 8. The time limit runs from here to the end of the response.
    let deadline = Instant::now() + timeout;
    let head = tokio::time::timeout_at(
        deadline,
        node.egress
            .send_to_bound_host(node.platform.as_ref(), request, timeout),
    )
    .await;
    let mut exchange = match head {
        Err(_) => return Err(ApiError::from(ProtocolError::Timeout).used()),
        Ok(outcome) => outcome.map_err(failure_of)?,
    };
    drop(payload);
    let status = exchange.status;
    let mut headers = std::mem::take(&mut exchange.headers);
    // The head: a response whose headers hold the value, or whose body is under a content
    // coding, is not handed on. Nothing of it has left.
    let check = StreamCheck::begin(opened.value(), &mut headers)
        .map_err(|withheld| ApiError::from(ProtocolError::from(withheld)).used())?;
    drop(opened);
    let body = hand_on_body(
        exchange,
        check,
        deadline,
        (slot, share),
        succeeded(node.clone()),
    );
    Ok(stream_response(
        &SendMeta { status, headers },
        body,
        cut(ProtocolError::Timeout),
    ))
}
