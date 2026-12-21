//! Every body a node writes to its caller.
//!
//! A response body is a value of a type that implements [`OperatorResponse`], and the
//! functions that turn a value into a response take nothing else. The trait is implemented in
//! this file only: its supertrait is private to it. So this file lists everything the operator
//! domain can receive from a node, and adding a response type means changing this file.
//!
//! A secret cannot be a field here: the secret types of the protocol crate do not implement
//! `Serialize`, so a response type that holds one does not compile. What a response carries is
//! one of:
//!
//! - a public value: a constant of the source, the node time, a count, a memory size or a CPU
//!   time of the kernel the node runs in, node randomness, a public key, a hash;
//! - a value the caller gave in this call;
//! - a credential record: ciphertext under a user key;
//! - an envelope only a verified node can open;
//! - a signature of the node over such values, or its attestation document;
//! - a vault value sealed to a key its caller named, handed out after its record was stored;
//! - what a provider sent, after the check of the response.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::header::{CONNECTION, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use credential_enclave_protocol::encoding::{to_json, Signed};
use credential_enclave_protocol::record::Record;
use credential_enclave_protocol::vault::SealedValue;
use hyper::body::{Body as HttpBody, Bytes, Frame, SizeHint};
use serde::Serialize;

use crate::frame;
use crate::oauth::PublicFields;

mod sealed {
    pub trait Sealed {}
}

/// A type whose values a node writes to its caller.
pub trait OperatorResponse: Serialize + sealed::Sealed {}

macro_rules! operator_response {
    ($($type:ty),+ $(,)?) => {
        $(
            impl sealed::Sealed for $type {}
            impl OperatorResponse for $type {}
        )+
    };
}

operator_response!(
    Health<'_>,
    Booted,
    Attestation<'_>,
    CredentialsStored,
    Challenge,
    Commanded,
    DelegationsQueried,
    Listed,
    Given,
    Taken,
    Filled,
    Defined<'_>,
    Begun,
    Tokens,
    Revoked,
    ForwardMeta,
    BatchMeta,
    MailMeta,
    Closed,
    Released,
    Stored,
    Discarded,
    StreamEnd,
    ErrorBody<'_>,
);

/// `counts` of `GET /v4/health`: counts since the node started.
#[derive(Serialize)]
pub struct HealthCounts {
    pub calls_received: u64,
    pub calls_started: u64,
    pub calls_succeeded: u64,
    pub calls_delegation_absent: u64,
    pub calls_refused_capacity: u64,
    pub calls_account_limit: u64,
    pub calls_definitions_unknown: u64,
    pub commands: u64,
    pub commands_ok: u64,
    pub list_reads: u64,
    pub transfers_given: u64,
    pub transfers_taken: u64,
    pub store_writes: u64,
    pub store_write_failures: u64,
    pub store_reads: u64,
    pub store_read_failures: u64,
    pub marker_reads: u64,
    pub marker_hits: u64,
    pub provider_requests: u64,
    pub provider_failures: u64,
    pub lingering_cut: u64,
}

/// `memory` of `GET /v4/health`.
#[derive(Serialize)]
pub struct HealthMemory {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub body_limit_bytes: u64,
    pub body_in_use_bytes: u64,
}

/// `cpu` of `GET /v4/health`: the CPU time of the kernel the node runs in since that kernel
/// booted, of all its processors together, in milliseconds. Sums over everything the kernel
/// ran: no value of one call.
#[derive(Serialize)]
pub struct HealthCpu {
    pub user_ms: u64,
    pub system_ms: u64,
    pub idle_ms: u64,
}

/// `GET /v4/health`. None of its values is a secret.
#[derive(Serialize)]
pub struct Health<'a> {
    pub node: String,
    pub release: &'a str,
    pub platform: &'a str,
    pub booted: bool,
    pub env: Option<&'a str>,
    pub role: Option<&'a str>,
    pub capabilities: [&'a str; 1],
    pub closing: bool,
    pub credentials_expires_ms: u64,
    pub filled: bool,
    pub ready: bool,
    pub started_ms: u64,
    pub time_ms: u64,
    pub slots: usize,
    pub slots_in_use: usize,
    pub delegations: usize,
    pub pending_authorizations: usize,
    pub lingering_connections: usize,
    pub counts: HealthCounts,
    pub memory: HealthMemory,
    /// Null when the kernel exposes no CPU time.
    pub cpu: Option<HealthCpu>,
}

/// `POST /v4/boot`.
#[derive(Serialize)]
pub struct Booted {
    pub node: String,
    /// The bytes of the binding, base64url.
    pub binding: String,
}

/// `GET /v4/attestation`.
#[derive(Serialize)]
pub struct Attestation<'a> {
    pub v: u64,
    pub platform: &'a str,
    pub node: String,
    pub release: &'a str,
    /// The attestation document, base64url.
    pub document: String,
}

/// `POST /v4/log-store/credentials`.
#[derive(Serialize)]
pub struct CredentialsStored {
    pub credentials_expires_ms: u64,
}

/// `POST /v4/challenge`.
#[derive(Serialize)]
pub struct Challenge {
    /// 16 random bytes of the node, base64url.
    pub challenge: String,
}

/// `POST /v4/commands`: the reply the node signed.
#[derive(Serialize)]
pub struct Commanded {
    pub reply: Signed,
}

/// One `key_id` of `POST /v4/delegations/query`.
#[derive(Serialize)]
pub struct DelegationPresence {
    pub key_id: String,
    pub present: bool,
    pub deadline_ms: u64,
}

/// `POST /v4/delegations/query`.
#[derive(Serialize)]
pub struct DelegationsQueried {
    pub delegations: Vec<DelegationPresence>,
    pub time_ms: u64,
}

/// `POST /v4/log/list`: the list the node signed.
#[derive(Serialize)]
pub struct Listed {
    pub statement: Signed,
}

/// `POST /v4/transfer/give`.
#[derive(Serialize)]
pub struct Given {
    /// The envelope only the receiving node can open, `null` when no delegation was chosen.
    pub envelope: Option<serde_json::Value>,
    pub delegations: usize,
    pub next: Option<String>,
}

/// `POST /v4/transfer/take`.
#[derive(Serialize)]
pub struct Taken {
    pub taken: usize,
    pub kept: usize,
}

/// `POST /v4/fill/complete`.
#[derive(Serialize)]
pub struct Filled {
    pub filled: bool,
}

/// `POST /v4/definitions`.
#[derive(Serialize)]
pub struct Defined<'a> {
    /// The SHA-256 of the definition bytes, in lower-case hexadecimal.
    pub definitions_sha256: &'a str,
    /// The tag of the verified release statement, the empty string on a development node.
    pub release: &'a str,
    /// The names of the providers the release defines.
    pub providers: Vec<&'a str>,
}

/// `POST /v4/oauth/begin`.
#[derive(Serialize)]
pub struct Begun {
    /// The authorization address the node assembled. It is public: it holds the SHA-256 of
    /// the PKCE verifier and not the verifier.
    pub authorization_url: String,
    pub state: String,
    /// The statement of the node that it began this authorization for this key.
    pub statement: Signed,
    /// The node time up to which the authorization can be completed.
    pub expires_ms: u64,
}

/// `POST /v4/oauth/complete`, `POST /v4/oauth/merge` and `POST /v4/refresh`: a record under
/// the user key, and the public fields of its token.
#[derive(Serialize)]
pub struct Tokens {
    pub record: Record,
    pub public: PublicFields,
    /// The name of the record of this use in the log store.
    pub log_item: String,
}

/// `POST /v4/revoke`.
#[derive(Serialize)]
pub struct Revoked {
    /// Whether the revocation address answered with a 2xx status.
    pub revoked: bool,
    pub log_item: String,
}

/// The meta of the response of `POST /v4/forward`, of a frame and of a stream. The payload
/// is the body of the provider, after the check of the response.
#[derive(Serialize)]
pub struct ForwardMeta {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub log_item: String,
}

/// One result of `POST /v4/forward/batch`: the head of the response of a request, or the
/// failure the request would have had as a call of its own.
#[derive(Serialize)]
pub struct BatchResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<(String, String)>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub used: Option<bool>,
}

/// The meta of the response of `POST /v4/forward/batch`. The payload is the bodies of the
/// results that succeeded, one after another.
#[derive(Serialize)]
pub struct BatchMeta {
    pub results: Vec<BatchResult>,
    pub log_item: String,
}

/// The meta of the response of a mail call.
#[derive(Serialize)]
pub struct MailMeta {
    /// A word of a closed list for what the mail service answered.
    pub result: &'static str,
    pub log_item: String,
    /// The `UIDVALIDITY` of the mailbox now, with the result `mailbox_changed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid_validity: Option<u32>,
    /// The code of the last reply of the mail service, with `accepted` and `rejected`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smtp_code: Option<u16>,
}

/// `POST /v4/close`.
#[derive(Serialize)]
pub struct Closed {
    pub closing: bool,
    pub slots_in_use: usize,
    pub pending_authorizations: usize,
}

/// `POST /v4/vault/release`: a value under the seal to the key its caller named. This type has
/// no field for a value that is not sealed.
#[derive(Serialize)]
pub struct Released {
    pub sealed: SealedValue,
    pub log_item: String,
}

/// `POST /v4/store`: the record the node made of a value the operator domain handed over.
#[derive(Serialize)]
pub struct Stored {
    pub record: Record,
    pub log_item: String,
}

/// `POST /v4/vault/discard`.
#[derive(Serialize)]
pub struct Discarded {
    /// The one-time values the node erased.
    pub discarded: usize,
    /// The name of the record of the erasures, the empty string when nothing was erased.
    pub log_item: String,
}

/// The end record of a stream.
#[derive(Serialize)]
pub struct StreamEnd {
    /// True when every byte of the body was handed on.
    pub complete: bool,
    /// The failure code, when the body was cut.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<&'static str>,
    /// A fixed text of this source, when the body was cut.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<&'static str>,
}

impl StreamEnd {
    /// The end of a body that was handed on whole.
    pub fn complete() -> StreamEnd {
        StreamEnd {
            complete: true,
            code: None,
            message: None,
        }
    }

    /// The end of a body that was cut: the code and the fixed message of the failure.
    pub fn cut(code: &'static str, message: &'static str) -> StreamEnd {
        StreamEnd {
            complete: false,
            code: Some(code),
            message: Some(message),
        }
    }
}

/// The body of a failure. `message` is a fixed text of this source: it carries no value of a
/// call.
#[derive(Serialize)]
pub struct ErrorBody<'a> {
    pub code: &'a str,
    pub message: &'a str,
    /// False when the node sent no byte that carries a credential out of itself in this call.
    pub used: bool,
    /// The HTTP status of the provider, 0 when the node received no response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_status: Option<u16>,
    /// A word of a closed list for what the provider answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_error: Option<&'a str>,
    /// The request of a `forward/batch` call the failure is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    /// The condition of the verification of a node that failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<&'a str>,
}

fn json(status: StatusCode, body: Vec<u8>) -> Response {
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

/// The response of a call that succeeded: status 200 and the JSON of `body`.
pub fn json_ok<T: OperatorResponse>(body: &T) -> Response {
    json(StatusCode::OK, to_json(body))
}

/// The response of a call that failed. With `close`, the node ends the connection after it.
pub fn json_error(status: StatusCode, body: &ErrorBody<'_>, close: bool) -> Response {
    let mut response = json(status, to_json(body));
    if close {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

/// What a call holds for the bytes of its response until they were written out: its shares
/// of the body memory of the node.
pub type Held = Arc<dyn Send + Sync>;

/// A part of a response frame together with what the call holds for the frame. The body of a
/// response is handed to the connection of the caller, which drops the body object as soon as
/// it took every part, before a byte is written, and keeps the parts until its stream took
/// their bytes. So what the call holds travels with the bytes, and a peer that takes a
/// response slowly holds memory the node counts.
struct HeldPart {
    bytes: Bytes,
    _held: Held,
}

impl AsRef<[u8]> for HeldPart {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

struct FrameBody {
    parts: VecDeque<Bytes>,
    remaining: u64,
}

impl HttpBody for FrameBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let next = self.parts.pop_front();
        if let Some(part) = &next {
            self.remaining = self.remaining.saturating_sub(part.len() as u64);
        }
        Poll::Ready(next.map(|part| Ok(Frame::data(part))))
    }

    fn is_end_stream(&self) -> bool {
        self.parts.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

/// The 200 response that is a frame: `meta`, then the payload in `payload`. `held` is what
/// the call holds until the frame was written out.
pub fn frame_response<T: OperatorResponse>(meta: &T, payload: Vec<Bytes>, held: Held) -> Response {
    let mut parts = VecDeque::with_capacity(1 + payload.len());
    parts.push_back(Bytes::from(frame::encode_head(meta)));
    parts.extend(payload);
    let remaining = parts.iter().map(|part| part.len() as u64).sum();
    let parts = parts
        .into_iter()
        .map(|bytes| {
            Bytes::from_owner(HeldPart {
                bytes,
                _held: held.clone(),
            })
        })
        .collect();
    let mut response = Response::new(Body::new(FrameBody { parts, remaining }));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(frame::CONTENT_TYPE));
    response
}

/// One element of the body of a stream, as the task that reads the body hands it to the
/// response.
pub enum StreamElement {
    /// Bytes of a part: its length prefix, or its bytes after the check of the response.
    Part(Bytes),
    /// The mark of the end and the end record: nothing follows.
    End(Bytes),
}

/// The response body of a stream: the head, then what the task that reads the body hands
/// over, until the end record. A task that ended without an end record passed the time limit
/// of the call while this body was not read: the body ends with the end record of that
/// failure.
struct StreamBody {
    head: Option<Bytes>,
    elements: tokio::sync::mpsc::Receiver<StreamElement>,
    /// The end record of a call whose task ended without one.
    late: Option<Bytes>,
}

impl HttpBody for StreamBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if let Some(head) = self.head.take() {
            return Poll::Ready(Some(Ok(Frame::data(head))));
        }
        let Some(late) = self.late.clone() else {
            return Poll::Ready(None);
        };
        match std::task::ready!(self.elements.poll_recv(context)) {
            Some(StreamElement::Part(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Some(StreamElement::End(bytes)) => {
                self.late = None;
                Poll::Ready(Some(Ok(Frame::data(bytes))))
            }
            None => {
                self.late = None;
                Poll::Ready(Some(Ok(Frame::data(late))))
            }
        }
    }
}

/// The 200 response that is a stream: `meta` as the head, then what `elements` hands over,
/// until the end record. `late` is the end record of a call whose task ended without one.
pub fn stream_response<T: OperatorResponse>(
    meta: &T,
    elements: tokio::sync::mpsc::Receiver<StreamElement>,
    late: StreamEnd,
) -> Response {
    let body = StreamBody {
        head: Some(Bytes::from(frame::encode_head(meta))),
        elements,
        late: Some(Bytes::from(frame::encode_stream_end(&late))),
    };
    let mut response = Response::new(Body::new(body));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static(frame::STREAM_CONTENT_TYPE),
    );
    response
}
