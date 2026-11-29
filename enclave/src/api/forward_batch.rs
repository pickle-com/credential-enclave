//! `POST /v4/forward/batch`: 1 to 100 requests to a provider with the credential of one
//! record, under one record of the log store.
//!
//! A caller that makes several requests at the same moment pays one write to the log store
//! for them: the record of the call holds one `provider_request` event for each request, and
//! no request leaves before the log store confirmed it. Every request passes the checks a
//! `forward` call passes. A request that fails one of them fails the whole call, with its
//! index, and nothing is recorded or sent.
//!
//! The node sends at most six of the requests at a time: that bounds how many requests of one
//! account reach a provider at once, because the limits a provider puts on Pickle are shared
//! by every account. The call answers with one frame: the results in the order of the
//! requests, and the bodies of the results that succeeded one after another.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::Poll;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::limits::BODY_BYTES;
use credential_enclave_protocol::record::Kind;
use credential_enclave_protocol::ProtocolError;
use hyper::body::Bytes;
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::time::Instant;

use super::definitions::{definition_of, release_of};
use super::forward::{exchange, payload_of, timeout_of, Checked, TIMEOUT_MAX_MS};
use super::responses::{frame_response, BatchMeta, BatchResult};
use super::{missing, provider_of, record_of, respond_use, ApiError, FrameRequest, Use};
use crate::limits::Reservation;
use crate::oauth::{OauthRecord, TOKEN_RECORD_SHARE_BYTES};
use crate::response_check::check_memory_bound;
use crate::state::Node;

/// Most requests of one call.
const REQUESTS: usize = 100;
/// Requests of one call the node sends at a time.
const IN_FLIGHT: usize = 6;

pub async fn forward_batch(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = forwarded(&node, request).await;
    respond_use(&node, outcome)
}

/// Runs every future to its end, all at the same time on the task of the caller, and returns
/// their outputs in the order of the futures.
async fn join_all<F: Future>(futures: impl IntoIterator<Item = F>) -> Vec<F::Output> {
    let mut running: Vec<Running<F>> = futures
        .into_iter()
        .map(|future| (Box::pin(future), None))
        .collect();
    std::future::poll_fn(|context| {
        let mut ended = true;
        for (future, output) in &mut running {
            if output.is_none() {
                match future.as_mut().poll(context) {
                    Poll::Ready(value) => *output = Some(value),
                    Poll::Pending => ended = false,
                }
            }
        }
        match ended {
            true => Poll::Ready(()),
            false => Poll::Pending,
        }
    })
    .await;
    running
        .into_iter()
        .filter_map(|(_, output)| output)
        .collect()
}

/// A future of [`join_all`] and its output once it ended.
type Running<F> = (Pin<Box<F>>, Option<<F as Future>::Output>);

/// Splits the payload of the call into the bodies of its requests, by the `body_bytes` of
/// each request. The lengths have to add up to the payload.
fn split_bodies(requests: &[Value], payload: &Bytes) -> Result<Vec<Bytes>, ApiError> {
    let invalid = || ApiError::invalid("body_bytes is missing or invalid");
    let mut bodies = Vec::with_capacity(requests.len());
    let mut at = 0usize;
    for (index, request) in requests.iter().enumerate() {
        let length = match request.get("body_bytes") {
            None => 0,
            Some(value) => value
                .as_u64()
                .and_then(|length| usize::try_from(length).ok())
                .ok_or_else(|| invalid().indexed(index))?,
        };
        let end = at
            .checked_add(length)
            .filter(|end| *end <= payload.len())
            .ok_or_else(invalid)?;
        bodies.push(payload.slice(at..end));
        at = end;
    }
    if at != payload.len() {
        return Err(invalid());
    }
    Ok(bodies)
}

async fn forwarded(node: &Node, request: Request) -> Result<Response, ApiError> {
    // 1
    let mut frame = FrameRequest::read(node, request).await?;
    let user_id = frame.meta.user_id()?.to_string();
    let context = frame.meta.context()?.to_string();
    let call = Use::begin(node, &user_id, provider_of(&frame.meta, "record"))?;
    frame.meta.attribute(&user_id)?;
    let (payload, payload_share) = payload_of(node, &user_id, &mut frame).await?;
    let meta = frame.meta;
    let mut share = node
        .limits
        .reserve_for(&user_id, TOKEN_RECORD_SHARE_BYTES)?;
    // 2. Every request passes the checks of a `forward` call.
    let release = release_of(node, &meta)?;
    let record = record_of(&meta, "record")?;
    let definition = definition_of(&release, &record.provider)?;
    let timeout = timeout_of(&meta, TIMEOUT_MAX_MS)?;
    let requests = meta
        .get("requests")
        .and_then(Value::as_array)
        .filter(|requests| (1..=REQUESTS).contains(&requests.len()))
        .ok_or_else(|| missing("requests"))?;
    let bodies = split_bodies(requests, &payload)?;
    drop(payload);
    let mut checked = Vec::with_capacity(requests.len());
    for (index, (request, body)) in requests.iter().zip(bodies).enumerate() {
        checked.push(
            Checked::read(request, body, definition).map_err(|failure| failure.indexed(index))?,
        );
    }
    // 3 to 5
    let (view, plaintext) = call.open(&record, &[Kind::Oauth, Kind::OauthImported])?;
    let kind = record.kind().ok_or(ProtocolError::RecordInvalid)?;
    let opened = OauthRecord::of(kind, plaintext).ok_or(ProtocolError::NotAllowed)?;
    // 6 to 9: one record holds the events of all requests.
    let now_ms = node.now_ms();
    let events = checked
        .iter()
        .map(|request| request.event(&record, &release, &context, now_ms))
        .collect();
    let log_item = call.record(&view, events).await?;
    // 10
    let plaintext = opened.parse().map_err(ProtocolError::from)?;
    let mut sendable = Vec::with_capacity(checked.len());
    let mut longest = 0usize;
    for request in checked {
        let credential = request.credential(&plaintext)?;
        longest = longest.max(credential.token_bytes());
        sendable.push(request.outbound(credential));
    }
    drop(plaintext);
    drop(meta);
    // The responses of a call are searched one at a time, under one share.
    share.grow(check_memory_bound(longest))?;

    // 11. The time limit runs from here to the end of every request.
    let deadline = Instant::now() + timeout;
    let gate = Semaphore::new(IN_FLIGHT);
    let turn = tokio::sync::Mutex::new(());
    let body_sum = AtomicUsize::new(0);
    let outcomes = join_all(sendable.into_iter().map(|(outbound, token)| {
        let (gate, turn, body_sum, user_id) = (&gate, &turn, &body_sum, user_id.as_str());
        async move {
            let Ok(_permit) = gate.acquire().await else {
                return Err(ApiError::from(ProtocolError::Internal));
            };
            if Instant::now() >= deadline {
                return Err(ProtocolError::Timeout.into());
            }
            let (response, body_share) =
                exchange(node, user_id, outbound, token, deadline, turn).await?;
            // The bodies of one call are at most 64 MiB together.
            let within = body_sum.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |sum| {
                sum.checked_add(response.body_len())
                    .filter(|sum| *sum <= BODY_BYTES)
            });
            if within.is_err() {
                return Err(ApiError::from(ProtocolError::TooLarge).used());
            }
            Ok((response, body_share))
        }
    }))
    .await;
    drop(payload_share);

    let mut results = Vec::with_capacity(outcomes.len());
    let mut bodies = Vec::with_capacity(outcomes.len());
    let mut held: Vec<Reservation> = vec![share];
    for outcome in outcomes {
        match outcome {
            Ok((response, body_share)) => {
                let (status, headers, body) = response.into_parts();
                results.push(BatchResult {
                    status: Some(status),
                    headers: Some(headers),
                    body_bytes: Some(body.len()),
                    error: None,
                    used: None,
                });
                bodies.push(Bytes::from(body));
                held.push(body_share);
            }
            Err(failure) => results.push(BatchResult {
                status: None,
                headers: None,
                body_bytes: None,
                error: Some(failure.error.code()),
                used: Some(failure.used),
            }),
        }
    }
    Ok(frame_response(
        &BatchMeta { results, log_item },
        bodies,
        // The slot of the call is held until its response was written out.
        Arc::new((call.into_slot(), held)),
    ))
}
