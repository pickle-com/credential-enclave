//! The calls of a node: the router, the role rule, the failure responses, and what the calls
//! that use a credential share.
//!
//! A call is HTTP/1.1 and its path begins with `/v4/`. The caller is the operator domain and
//! is not trusted: a node believes a delegation, a signature, the AEAD check of a credential
//! record and a definition release that passed verification, and nothing else of a request.
//!
//! A call succeeds with the status 200. A failure is a status with the body
//! `{"code": "...", "message": "...", "used": false}`. `used` tells the caller whether the
//! node sent a byte that carries a credential out of itself in this call: a call that ended
//! with `used` false can be sent to another node.

use std::future::Future;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::header::CONTENT_LENGTH;
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{on, MethodFilter, MethodRouter};
use axum::Router;
use credential_enclave_protocol::binding::{Binding, Role};
use credential_enclave_protocol::encoding::{b64u_decode, wipe_json};
use credential_enclave_protocol::log::{is_event_kind, name_tail, Family};
use credential_enclave_protocol::record::{Kind, Record};
use credential_enclave_protocol::secret::Secret;
use credential_enclave_protocol::verification::{verify_node, Verifier};
use credential_enclave_protocol::{is_valid_context, is_valid_name, ProtocolError, FORMAT};
use hyper::body::{Body as HttpBody, Bytes};
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use zeroize::Zeroizing;

use crate::limits::{parsed_bound, Refusal, Reservation, Slot, REQUEST_BOUND_LIMIT_BYTES};
use crate::oauth::ProviderError;
use crate::platform::Listener;
use crate::state::{count, Boot, Node, View};
use crate::store::{self, Buckets};

mod attestation;
mod boot;
mod challenge;
mod close;
pub mod commands;
mod credentials;
pub mod definitions;
mod delegations;
pub mod forward;
mod forward_batch;
mod health;
mod log_list;
mod mail;
pub mod oauth;
mod refresh;
pub mod responses;
mod revoke;
mod transfer;

pub use responses::json_ok;
use responses::{json_error, ErrorBody};

/// Longest JSON body of a call: 1 MiB.
pub const JSON_BODY_LIMIT_BYTES: usize = 1024 * 1024;
/// The time the body of a request has to arrive in, from the moment its head arrived: 30
/// seconds. A caller that sends slowly does not hold a slot for longer. The head of a request
/// has the same time from the moment the node began to wait for it on its connection, so a
/// connection that carries no request ends after it.
pub const REQUEST_LIMIT: Duration = Duration::from_secs(30);
/// The longest time a write of a response waits for the caller to take a byte.
const RESPONSE_STALL_LIMIT: Duration = Duration::from_secs(60);
/// Pause between two attempts of a write that the peer of a connection did not take.
const BLOCKED_WRITE_RETRY: Duration = Duration::from_secs(1);
/// The bytes the HTTP connection of a caller holds in its read buffer before it stops
/// reading. A request head the buffer cannot hold is answered with the status 431.
const READ_BUFFER_BYTES: usize = 32 * 1024;

/// The most connections from callers a node holds at once, whatever its memory.
const CONNECTIONS_MAX: usize = 16_384;
/// The fewest connections from callers a node holds at once, whatever its memory.
const CONNECTIONS_MIN: usize = 64;
/// What one connection from a caller can hold outside the bodies of its call: the receive
/// queue of the socket (262,144 bytes for a vsock connection), the read buffer of the HTTP
/// connection (twice [`READ_BUFFER_BYTES`]), and the socket, the task and the state of the
/// connection (16 KiB).
const CONNECTION_BYTES: u64 = 262_144 + 2 * READ_BUFFER_BYTES as u64 + 16 * 1024;

/// The connections from callers a node holds at once in a kernel with `memory_total` bytes of
/// memory: an eighth of the memory divided by what one connection can hold, at least
/// [`CONNECTIONS_MIN`] and at most [`CONNECTIONS_MAX`]. A kernel that exposes no memory size
/// gives [`CONNECTIONS_MAX`].
pub fn connections_for(memory_total: Option<u64>) -> usize {
    let Some(memory_total) = memory_total else {
        return CONNECTIONS_MAX;
    };
    usize::try_from(memory_total / 8 / CONNECTION_BYTES)
        .unwrap_or(CONNECTIONS_MAX)
        .clamp(CONNECTIONS_MIN, CONNECTIONS_MAX)
}

/// A failed call. The code is one of the closed list of the protocol, the message is a fixed
/// text of this source, and what a provider said is reduced to its HTTP status and a word of a
/// closed list. A failure never carries a credential, a key, a body or an address.
#[derive(Debug, PartialEq, Eq)]
pub struct ApiError {
    pub status: StatusCode,
    pub error: ProtocolError,
    pub message: &'static str,
    /// True when the node began to send a request that carries a credential.
    pub used: bool,
    /// `provider_status` and `provider_error` of a failed token request.
    pub provider: Option<(u16, ProviderError)>,
    /// `index` of a failure of `forward/batch`.
    pub index: Option<usize>,
    /// The failed condition of `peer_unverified`.
    pub condition: Option<&'static str>,
    /// The node ends the connection after this response.
    pub close: bool,
}

fn message_of(error: ProtocolError) -> &'static str {
    use ProtocolError::*;
    match error {
        InvalidRequest => "the request is malformed",
        UnsupportedVersion => "the version is not one this node reads",
        BadChallenge => "the challenge is unknown, expired or used",
        BadSignature => "the signature does not verify",
        UserMismatch => "the account is not the account of the call",
        WrongNode => "the message names another node",
        OpenFailed => "the envelope cannot be opened",
        BadPeriod => "the delegation period is not 1 to 30 days",
        NotAllowed => "the call is not allowed",
        PeerUnverified => "the verification failed",
        ProviderUnknown => "the definition release has no definition of the provider",
        StateUnknown => "no authorization in progress for this state",
        DefinitionsUnknown => "the node does not hold the definition release",
        DelegationAbsent => "the node holds no delegation of the key",
        KeyMismatch => "the key is not the key the authorization began with",
        SettingChanged => "the setting of the key is not the one the command saw",
        OneTimeAbsent => "the node holds no such one-time value",
        TooLarge => "a body is above the limit",
        RecordInvalid => "the record cannot be opened or used",
        AccountLimit => "the account reached a limit of its own",
        Internal => "the platform failed",
        ExchangeFailed => "the provider gave no token for the code",
        RefreshFailed => "the provider gave no token for the refresh",
        ProviderUnreachable => "the provider cannot be reached",
        ResponseWithheld => "the response was withheld",
        OutcomeUnknown => "the node does not know whether the message was sent",
        NotBooted => "the node has not received its boot values",
        Closing => "the node is closing",
        LogStoreUnavailable => "the log store did not confirm",
        CapacityUnavailable => "the node cannot take the call now",
        Timeout => "the time limit of the call passed",
    }
}

impl From<ProtocolError> for ApiError {
    fn from(error: ProtocolError) -> Self {
        ApiError {
            status: StatusCode::from_u16(error.status())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            error,
            message: message_of(error),
            used: false,
            provider: None,
            index: None,
            condition: None,
            close: false,
        }
    }
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Account => ProtocolError::AccountLimit.into(),
            Refusal::Capacity => ProtocolError::CapacityUnavailable.into(),
        }
    }
}

impl From<crate::platform::PlatformError> for ApiError {
    fn from(_: crate::platform::PlatformError) -> Self {
        ProtocolError::Internal.into()
    }
}

impl ApiError {
    /// A failure with a message that says which part of the request is wrong.
    pub fn with_message(error: ProtocolError, message: &'static str) -> ApiError {
        ApiError {
            message,
            ..ApiError::from(error)
        }
    }

    /// `invalid_request` for a named part of the request.
    pub fn invalid(message: &'static str) -> ApiError {
        ApiError::with_message(ProtocolError::InvalidRequest, message)
    }

    /// The same failure of a call that began to send a request that carries a credential.
    pub fn used(mut self) -> ApiError {
        self.used = true;
        self
    }

    /// A failed token request, with the status of the provider (0 without a response) and the
    /// error word of its response.
    pub fn provider(error: ProtocolError, status: u16, word: ProviderError) -> ApiError {
        ApiError {
            provider: Some((status, word)),
            ..ApiError::from(error)
        }
    }

    /// `peer_unverified` with the name of the condition that failed. The name is no secret.
    pub fn unverified(condition: &'static str) -> ApiError {
        ApiError {
            condition: Some(condition),
            ..ApiError::from(ProtocolError::PeerUnverified)
        }
    }

    /// The same failure, naming the request of a `forward/batch` call it is about.
    pub fn indexed(mut self, index: usize) -> ApiError {
        self.index = Some(index);
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        json_error(
            self.status,
            &ErrorBody {
                code: self.error.code(),
                message: self.message,
                used: self.used,
                provider_status: self.provider.map(|(status, _)| status),
                provider_error: self.provider.map(|(_, word)| word.as_str()),
                index: self.index,
                condition: self.condition,
            },
            self.close,
        )
    }
}

/// Turns the outcome of a call into its response.
pub fn respond(outcome: Result<Response, ApiError>) -> Response {
    outcome.unwrap_or_else(IntoResponse::into_response)
}

/// Turns the outcome of a call that uses a credential into its response, and counts how the
/// call ended.
pub fn respond_use(node: &Node, outcome: Result<Response, ApiError>) -> Response {
    let counts = &node.counts;
    match &outcome {
        Ok(_) => count(&counts.calls_succeeded),
        Err(failure) => match failure.error {
            ProtocolError::DelegationAbsent => count(&counts.calls_delegation_absent),
            ProtocolError::CapacityUnavailable => count(&counts.calls_refused_capacity),
            ProtocolError::AccountLimit => count(&counts.calls_account_limit),
            ProtocolError::DefinitionsUnknown => count(&counts.calls_definitions_unknown),
            _ => {}
        },
    }
    respond(outcome)
}

/// Which nodes answer a call. One node program runs in two roles, and a node answers the
/// calls of its role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Of {
    /// A call a node of every role answers, also before it received its boot values:
    /// `health` and `boot`.
    Unbooted,
    /// A call a node of every role answers once it received its boot values.
    EveryRole,
    /// A call that opens or creates a credential record or uses a one-time value. A node of
    /// the call role answers it, and no other node: the bytes a provider or a mail service
    /// sent do not reach a node of the reserve role.
    Use,
}

/// What a node that began to end does with a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Closing {
    /// The node answers the call as before.
    Answered,
    /// The node answers `closing`.
    Refused,
}

/// One call of a node: its path, the roles that answer it, what a node that began to end does
/// with it, and its handler.
pub struct Route {
    path: &'static str,
    of: Of,
    closing: Closing,
    handler: MethodRouter<Arc<Node>>,
}

#[expect(
    clippy::expect_used,
    reason = "runs once at the start of the node, for the rows of the table of `routes`: every \
              method of the table is GET or POST, and no input of a call reaches this place"
)]
pub fn route<H, T>(
    method: Method,
    path: &'static str,
    of: Of,
    closing: Closing,
    handler: H,
) -> Route
where
    H: axum::handler::Handler<T, Arc<Node>>,
    T: 'static,
{
    let filter = MethodFilter::try_from(method).expect("a route method is GET or POST");
    Route {
        path,
        of,
        closing,
        handler: on(filter, handler),
    }
}

/// Every call of a node: its method, its path, the roles that answer it, what a node that
/// began to end does with it, and its handler. `commands` and `oauth/complete` are answered
/// by a node that began to end and decide inside: such a node takes an off command and
/// completes an authorization it began.
fn routes() -> Vec<Route> {
    use Closing::{Answered, Refused};
    let (get, post) = (Method::GET, Method::POST);
    vec![
        route(
            get.clone(),
            "/v4/health",
            Of::Unbooted,
            Answered,
            health::health,
        ),
        route(post.clone(), "/v4/boot", Of::Unbooted, Refused, boot::boot),
        route(
            get,
            "/v4/attestation",
            Of::EveryRole,
            Answered,
            attestation::attestation,
        ),
        route(
            post.clone(),
            "/v4/log-store/credentials",
            Of::EveryRole,
            Refused,
            credentials::credentials,
        ),
        route(
            post.clone(),
            "/v4/challenge",
            Of::EveryRole,
            Answered,
            challenge::challenge,
        ),
        route(
            post.clone(),
            "/v4/commands",
            Of::EveryRole,
            Answered,
            commands::commands,
        ),
        route(
            post.clone(),
            "/v4/delegations/query",
            Of::EveryRole,
            Refused,
            delegations::query,
        ),
        route(
            post.clone(),
            "/v4/log/list",
            Of::EveryRole,
            Refused,
            log_list::list,
        ),
        route(
            post.clone(),
            "/v4/transfer/give",
            Of::EveryRole,
            Refused,
            transfer::give,
        ),
        route(
            post.clone(),
            "/v4/transfer/take",
            Of::EveryRole,
            Refused,
            transfer::take,
        ),
        route(
            post.clone(),
            "/v4/fill/complete",
            Of::EveryRole,
            Refused,
            transfer::fill_complete,
        ),
        route(
            post.clone(),
            "/v4/definitions",
            Of::Use,
            Refused,
            definitions::definitions,
        ),
        route(
            post.clone(),
            "/v4/oauth/begin",
            Of::Use,
            Refused,
            oauth::begin,
        ),
        route(
            post.clone(),
            "/v4/oauth/complete",
            Of::Use,
            Answered,
            oauth::complete,
        ),
        route(
            post.clone(),
            "/v4/oauth/merge",
            Of::Use,
            Refused,
            oauth::merge,
        ),
        route(
            post.clone(),
            "/v4/refresh",
            Of::Use,
            Refused,
            refresh::refresh,
        ),
        route(post.clone(), "/v4/revoke", Of::Use, Refused, revoke::revoke),
        route(
            post.clone(),
            "/v4/forward",
            Of::Use,
            Refused,
            forward::forward,
        ),
        route(
            post.clone(),
            "/v4/forward/batch",
            Of::Use,
            Refused,
            forward_batch::forward_batch,
        ),
        route(
            post.clone(),
            "/v4/mail/verify",
            Of::Use,
            Refused,
            mail::verify,
        ),
        route(post.clone(), "/v4/mail/read", Of::Use, Refused, mail::read),
        route(
            post.clone(),
            "/v4/mail/submit",
            Of::Use,
            Refused,
            mail::submit,
        ),
        route(post, "/v4/close", Of::EveryRole, Answered, close::close),
    ]
    .into_iter()
    .chain(crate::vault::routes())
    .collect()
}

/// The rule every call passes before its handler reads anything of the request body: the node
/// received its boot values, its role answers the call, and it did not begin to end.
fn admit(node: &Node, of: Of, closing: Closing) -> Result<(), ApiError> {
    if of != Of::Unbooted {
        let Some(boot) = node.boot() else {
            return Err(ProtocolError::NotBooted.into());
        };
        let answered = match (of, boot.values.role) {
            (Of::Unbooted | Of::EveryRole, _) => true,
            (Of::Use, role) => role == Role::Call,
        };
        if !answered {
            return Err(ApiError::with_message(
                ProtocolError::NotAllowed,
                "a node of this role does not answer the call",
            ));
        }
    }
    if closing == Closing::Refused && node.is_closing() {
        return Err(ProtocolError::Closing.into());
    }
    Ok(())
}

/// The router of every call. Each call passes [`admit`] before its handler runs. A path that
/// is not defined is answered with the status 404 and a method a path does not accept with
/// 405, both with the code `invalid_request`.
pub fn router(node: Arc<Node>) -> Router {
    let mut router = Router::new();
    for route in routes() {
        let (of, closing) = (route.of, route.closing);
        let rule = middleware::from_fn_with_state(
            node.clone(),
            move |State(node): State<Arc<Node>>, request: Request, next: Next| async move {
                match admit(&node, of, closing) {
                    Ok(()) => next.run(request).await,
                    Err(refusal) => refusal.into_response(),
                }
            },
        );
        router = router.route(route.path, route.handler.route_layer(rule));
    }
    router
        .fallback(unknown_route)
        .method_not_allowed_fallback(unknown_method)
        .with_state(node)
}

async fn unknown_route() -> Response {
    ApiError {
        status: StatusCode::NOT_FOUND,
        ..ApiError::with_message(ProtocolError::InvalidRequest, "no such call")
    }
    .into_response()
}

async fn unknown_method() -> Response {
    ApiError {
        status: StatusCode::METHOD_NOT_ALLOWED,
        ..ApiError::with_message(
            ProtocolError::InvalidRequest,
            "the call does not accept this method",
        )
    }
    .into_response()
}

/// The stream of a connection from a caller, with the time limit of its writes.
///
/// A write the peer does not take waits, and the node does not rely on the kernel to end that
/// wait: the write is asked of the stream again every [`BLOCKED_WRITE_RETRY`], and it fails
/// when the peer took no byte for `limit`. The kernel of an enclave gives a writer that waits
/// no event when the peer of its vsock connection closes, so an attempt after the close is
/// what tells the node (`crate::platform::Attempted`).
struct TimedStream<S> {
    stream: S,
    limit: Duration,
    /// When the write that waits now began to wait. `None` while no write waits.
    waiting_since: Option<Instant>,
    timer: Pin<Box<Sleep>>,
}

impl<S> TimedStream<S> {
    fn new(stream: S, limit: Duration) -> TimedStream<S> {
        TimedStream {
            stream,
            limit,
            waiting_since: None,
            timer: Box::pin(tokio::time::sleep(limit)),
        }
    }

    fn waited<T>(
        &mut self,
        cx: &mut Context<'_>,
        outcome: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if outcome.is_ready() {
            self.waiting_since = None;
            return outcome;
        }
        let now = Instant::now();
        let deadline = *self.waiting_since.get_or_insert(now) + self.limit;
        if now >= deadline {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the peer took no byte of a response within the time limit",
            )));
        }
        self.timer
            .as_mut()
            .reset(deadline.min(now + BLOCKED_WRITE_RETRY));
        // The timer lies ahead: polling it registers the task of the connection with it.
        let _ = self.timer.as_mut().poll(cx);
        Poll::Pending
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TimedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TimedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let outcome = Pin::new(&mut self.stream).poll_write(cx, bytes);
        self.waited(cx, outcome)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        slices: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let outcome = Pin::new(&mut self.stream).poll_write_vectored(cx, slices);
        self.waited(cx, outcome)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Serves HTTP/1.1 on every connection of the listener. A connection accepted while the node
/// holds as many as it has places for is closed without a byte.
pub async fn serve(listener: Listener, router: Router, node: Arc<Node>) {
    loop {
        let stream = match listener.accept().await {
            Ok(stream) => stream,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Some(place) = node.inbound.admit(node.inbound_connections) else {
            drop(stream);
            continue;
        };
        let router = router.clone();
        tokio::spawn(async move {
            // The place of the connection is held until the connection ends.
            let _place = place;
            serve_connection(stream, router).await;
        });
    }
}

/// Serves HTTP/1.1 on one connection until it ends. A panic of a call ends the task of its
/// connection, and so the connection, without a response: the node goes on.
///
/// The head of a request has [`REQUEST_LIMIT`] from the moment the node began to wait for it:
/// a connection whose next head has not arrived by then ends without a response, and so does
/// a connection that carries no request. A head of more than 32 KiB is answered with the
/// status 431. The handler of a call reads the body within [`REQUEST_LIMIT`] of the arrival of
/// the head ([`Reading`]): the time a connection waited for a request is no part of it.
pub async fn serve_connection<S>(stream: S, router: Router)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // No `Date` header: it would be the only value a node takes from the system clock instead
    // of its own clock.
    let _ = hyper::server::conn::http1::Builder::new()
        .auto_date_header(false)
        .max_buf_size(READ_BUFFER_BYTES)
        .timer(TokioTimer::new())
        .header_read_timeout(REQUEST_LIMIT)
        .serve_connection(
            TokioIo::new(TimedStream::new(stream, RESPONSE_STALL_LIMIT)),
            TowerToHyperService::new(router),
        )
        .await;
}

/// The length the head of a request declares for its body, when it declares one.
fn declared_length(request: &Request) -> Option<u64> {
    request
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
}

/// The failure of a request that did not arrive whole within its time: the node answers and
/// ends the connection.
fn late() -> ApiError {
    ApiError {
        close: true,
        ..ApiError::invalid("the request did not arrive within the time limit")
    }
}

/// The body of a request while it is read.
pub struct Reading {
    body: axum::body::Body,
    /// The moment up to which the body has to arrive: [`REQUEST_LIMIT`] from the arrival of
    /// the head of the request.
    deadline: Instant,
    /// Bytes that arrived and were not handed out yet.
    held: Bytes,
    ended: bool,
    /// The bytes of the body that were not handed out yet, when the head of the request
    /// declared the length of the body.
    declared_rest: Option<usize>,
}

impl Reading {
    /// The body of a request whose head has just arrived: the handler of a call asks for it
    /// before it waits for anything.
    fn of(request: Request) -> Reading {
        let deadline = Instant::now() + REQUEST_LIMIT;
        let declared_rest =
            declared_length(&request).and_then(|length| usize::try_from(length).ok());
        Reading {
            body: request.into_body(),
            deadline,
            held: Bytes::new(),
            ended: false,
            declared_rest,
        }
    }

    /// The next bytes of the body, `None` at its end.
    async fn next(&mut self) -> Result<Option<Bytes>, ApiError> {
        if !self.held.is_empty() {
            return Ok(Some(std::mem::take(&mut self.held)));
        }
        loop {
            if self.ended {
                return Ok(None);
            }
            let frame =
                std::future::poll_fn(|context| Pin::new(&mut self.body).poll_frame(context));
            match tokio::time::timeout_at(self.deadline, frame).await {
                Err(_) => return Err(late()),
                Ok(None) => self.ended = true,
                Ok(Some(Err(_))) => {
                    return Err(ApiError::invalid("the request body could not be read"))
                }
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() {
                            return Ok(Some(data));
                        }
                    }
                }
            }
        }
    }

    /// Exactly `length` bytes of the body. A body that ends before them is `invalid_request`.
    async fn exactly(&mut self, length: usize) -> Result<Vec<u8>, ApiError> {
        let mut collected = Vec::with_capacity(length);
        while collected.len() < length {
            let Some(mut data) = self.next().await? else {
                return Err(ApiError::invalid("the body ends before its frame does"));
            };
            let wanted = length - collected.len();
            if data.len() > wanted {
                self.held = data.split_off(wanted);
            }
            collected.extend_from_slice(&data);
        }
        self.declared_rest = self.declared_rest.map(|rest| rest.saturating_sub(length));
        Ok(collected)
    }

    /// The rest of the body, up to `limit` bytes, under `reservation`, which holds what the
    /// call took of the body memory for these bytes: bytes above it are taken before they are
    /// kept, 1 MiB at a time. A longer rest is `too_large`.
    pub async fn rest(
        &mut self,
        limit: usize,
        reservation: &mut Reservation,
    ) -> Result<Bytes, ApiError> {
        const STEP: usize = 1024 * 1024;
        let mut collected: Vec<u8> = Vec::new();
        while let Some(data) = self.next().await? {
            if collected.len() + data.len() > limit {
                return Err(ProtocolError::TooLarge.into());
            }
            while collected.len() + data.len() > reservation.bytes() {
                reservation.grow(STEP)?;
            }
            collected.extend_from_slice(&data);
        }
        Ok(Bytes::from(collected))
    }

    /// The length of the rest of the body, when the head of the request declared the length
    /// of the body: what a call takes of the body memory before it reads the rest.
    pub fn declared_rest(&self) -> Option<usize> {
        self.declared_rest
    }
}

/// A parsed JSON request: the JSON body of a call, or the meta of a frame. Its strings are
/// overwritten with zeros when it is dropped: a body can carry an authorization code or a
/// client secret. It holds the share of the body memory the call took for it.
pub struct JsonBody {
    value: Value,
    reservation: Reservation,
}

impl Drop for JsonBody {
    fn drop(&mut self) {
        wipe_json(&mut self.value);
    }
}

impl JsonBody {
    /// Reads and parses the JSON body of a call: a JSON object of at most 1 MiB.
    ///
    /// The body enters memory under the body memory of the node. The call takes the length
    /// its request declares (the limit when it declares none) before it reads a byte, and
    /// then what the parsed body can take ([`parsed_bound`]) before it parses. A node without
    /// that room answers `capacity_unavailable`.
    pub async fn read(node: &Node, request: Request) -> Result<JsonBody, ApiError> {
        let declared = declared_length(&request);
        if declared.is_some_and(|length| length > JSON_BODY_LIMIT_BYTES as u64) {
            return Err(ProtocolError::TooLarge.into());
        }
        let reading = declared.map_or(JSON_BODY_LIMIT_BYTES, |length| length as usize);
        let mut reservation = node.limits.reserve(reading)?;
        let mut body = Reading::of(request);
        let mut bytes = Zeroizing::new(Vec::with_capacity(reading.min(64 * 1024)));
        while let Some(data) = body.next().await? {
            if bytes.len() + data.len() > JSON_BODY_LIMIT_BYTES {
                return Err(ProtocolError::TooLarge.into());
            }
            bytes.extend_from_slice(&data);
        }
        JsonBody::bound(&bytes, &mut reservation)?;
        JsonBody::parsed(&bytes, reservation)
    }

    /// Makes `reservation` the share of the parsed form of `bytes`.
    fn bound(bytes: &[u8], reservation: &mut Reservation) -> Result<(), ApiError> {
        let bound = parsed_bound(bytes);
        if bound > REQUEST_BOUND_LIMIT_BYTES {
            return Err(ApiError::with_message(
                ProtocolError::TooLarge,
                "the request takes more room than a node gives one request",
            ));
        }
        Ok(reservation.resize(bound)?)
    }

    fn parsed(bytes: &[u8], reservation: Reservation) -> Result<JsonBody, ApiError> {
        let value: Value =
            serde_json::from_slice(bytes).map_err(|_| ApiError::invalid("the body is not JSON"))?;
        let body = JsonBody { value, reservation };
        if !body.value.is_object() {
            return Err(ApiError::invalid("the body is not a JSON object"));
        }
        Ok(body)
    }

    /// Counts the share of this request among the bytes of the account `user_id`.
    pub fn attribute(&mut self, user_id: &str) -> Result<(), ApiError> {
        Ok(self.reservation.attribute(user_id)?)
    }

    /// The parsed object.
    pub fn value(&self) -> &Value {
        &self.value
    }

    /// The value of a key, when present and not `null`.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.value.get(key).filter(|value| !value.is_null())
    }

    /// A required string.
    pub fn text(&self, key: &'static str) -> Result<&str, ApiError> {
        self.get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| missing(key))
    }

    /// An optional string: an absent key is the empty string.
    pub fn text_or_empty(&self, key: &'static str) -> Result<&str, ApiError> {
        match self.get(key) {
            None => Ok(""),
            Some(value) => value.as_str().ok_or_else(|| missing(key)),
        }
    }

    /// A required unsigned integer.
    pub fn number(&self, key: &'static str) -> Result<u64, ApiError> {
        self.get(key)
            .and_then(Value::as_u64)
            .ok_or_else(|| missing(key))
    }

    /// A required JSON object.
    pub fn object(&self, key: &'static str) -> Result<&Value, ApiError> {
        self.get(key)
            .filter(|value| value.is_object())
            .ok_or_else(|| missing(key))
    }

    /// The `user_id` of a call: 1 to 128 characters without control characters.
    pub fn user_id(&self) -> Result<&str, ApiError> {
        let user_id = self.text("user_id")?;
        if !is_valid_name(user_id) {
            return Err(missing("user_id"));
        }
        Ok(user_id)
    }

    /// The `context` of a call: a text of at most 256 characters without control characters
    /// that says what the call came from. The node cannot check it and writes it into the
    /// one key `context` of an event. An absent key is the empty string.
    pub fn context(&self) -> Result<&str, ApiError> {
        let context = self.text_or_empty("context")?;
        if !is_valid_context(context) {
            return Err(missing("context"));
        }
        Ok(context)
    }
}

/// `invalid_request` for a field of a request.
pub fn missing(key: &'static str) -> ApiError {
    ApiError::invalid(match key {
        "user_id" => "user_id is missing or invalid",
        "context" => "context is missing or invalid",
        "envelope" => "envelope is missing or invalid",
        "request" => "request is missing or invalid",
        "record" => "record is missing or invalid",
        "key_id" => "key_id is missing or invalid",
        "key_ids" => "key_ids is missing or invalid",
        "to" => "to is missing or invalid",
        "node" => "node is missing or invalid",
        "from" => "from is missing or invalid",
        "select" => "select is missing or invalid",
        "env" => "env is missing or invalid",
        "role" => "role is missing or invalid",
        "log" => "log is missing or invalid",
        "slots" => "slots is missing or invalid",
        "log_endpoint" => "log_endpoint is missing or invalid",
        "access_key_id" => "access_key_id is missing or invalid",
        "secret_access_key" => "secret_access_key is missing or invalid",
        "session_token" => "session_token is missing or invalid",
        "expires_ms" => "expires_ms is missing or invalid",
        _ => "a field is missing or invalid",
    })
}

/// A request whose body is a frame, after its meta was read: the parsed meta and the body
/// whose rest is the payload.
pub struct FrameRequest {
    pub meta: JsonBody,
    pub body: Reading,
}

impl FrameRequest {
    /// Reads the length prefix and the meta of a frame and parses the meta, under the body
    /// memory of the node as [`JsonBody::read`] does. The payload is read later, by the call,
    /// once it holds its slot.
    pub async fn read(node: &Node, request: Request) -> Result<FrameRequest, ApiError> {
        let mut body = Reading::of(request);
        let prefix = body.exactly(4).await?;
        let prefix: [u8; 4] = prefix
            .as_slice()
            .try_into()
            .map_err(|_| ApiError::invalid("the frame has no length prefix"))?;
        let length = u32::from_be_bytes(prefix) as usize;
        if length > crate::frame::META_LIMIT_BYTES {
            return Err(ApiError::invalid("the meta of the frame is above 1 MiB"));
        }
        let mut reservation = node.limits.reserve(length)?;
        let meta = Zeroizing::new(body.exactly(length).await?);
        JsonBody::bound(&meta, &mut reservation)?;
        Ok(FrameRequest {
            meta: JsonBody::parsed(&meta, reservation)?,
            body,
        })
    }
}

/// Verifies another node by its verification material and returns its binding: the
/// conditions a device verifies a node by, with the env, the log store and the format number
/// of this node. A development node reads the document of a development node and checks the
/// placement. A failure is `peer_unverified` with the name of the condition that failed.
///
/// The node remembers a document that passed, by the SHA-256 of its bytes, and does not
/// verify the same bytes again: a node gives out one document while it runs.
pub fn verified_peer(node: &Node, boot: &Boot, material: &Value) -> Result<Binding, ApiError> {
    let sha256: Option<[u8; 32]> = material
        .get("document")
        .and_then(Value::as_str)
        .and_then(|document| b64u_decode(document).ok())
        .map(|document| Sha256::digest(&document).into());
    if let Some(binding) = sha256.and_then(|sha256| node.documents.get(&sha256)) {
        return Ok(binding);
    }
    let verifier = Verifier {
        trust: &node.trust,
        env: boot.values.env,
        log: &boot.values.log,
        format: FORMAT,
        local: node.platform.name() == "local",
    };
    let binding = verify_node(material, &verifier)
        .map_err(|unverified| ApiError::unverified(unverified.condition()))?;
    if let Some(sha256) = sha256 {
        node.documents.put(sha256, binding.clone());
    }
    Ok(binding)
}

/// The record of a call: the checks of its outside that need no key.
pub fn record_of(body: &JsonBody, key: &'static str) -> Result<Record, ApiError> {
    Ok(Record::from_value(body.object(key)?)?)
}

/// The provider a call is counted under before its record is read: the `provider` of the
/// object `key`, or the empty string for a request that has none there.
pub fn provider_of<'a>(body: &'a JsonBody, key: &str) -> &'a str {
    body.get(key)
        .and_then(|record| record.get("provider"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// A call that uses a credential, from the moment it holds its slot.
///
/// Such a call is processed in this order, and each of its handlers fills in the steps:
///
/// 1. The node reads the head and the JSON (the meta of a frame) and takes a slot
///    ([`Use::begin`]).
/// 2. The form of the request.
/// 3. The outside of the record ([`record_of`]), and `user_id` of the record is the account of
///    the call ([`Use::open`]).
/// 4. The delegation of the `key_id` is on this node and its deadline has not passed
///    ([`Use::delegation`]).
/// 5. The AEAD check of the record with the user key, and the kind of the record
///    ([`Use::open`]).
/// 6. The record volume of the account ([`Use::record`]).
/// 7. The node writes the record of the events of the call to the log store and, at the same
///    time, reads the setting of the key: the names of its setting records, or, for a
///    delegation whose device stated that every node of its account marks a change of a
///    setting, the latest version of the change marker of the key
///    (`store::read_behind_marker`). It waits for both.
/// 8. A write that was not confirmed, or a setting that could not be read, is
///    `log_store_unavailable`. A setting that is not `on` erases the delegation:
///    `delegation_absent`. A setting with a shorter period moves the deadline forward.
/// 9. The delegation the call looked at in step 4 is still in place.
/// 10. The plaintext of the record.
/// 11. The act.
/// 12. The response carries the name of the record of step 7 as `log_item`.
///
/// A call that ends in steps 1 to 10 sent no byte that carries a credential: `used` is false.
/// A call that ends before step 7 creates no record, and what the node answers before step 7
/// does not depend on the plaintext of a record: a caller cannot learn the plaintext from the
/// answers to calls that leave no record. The record of a call that ends after step 7 stays in
/// the log store, so the log holds no fewer uses than took place.
pub struct Use<'a> {
    pub node: &'a Node,
    pub boot: &'a Boot,
    pub user_id: String,
    _slot: Slot,
}

impl<'a> Use<'a> {
    /// Step 1: counts the call and takes its slot, for the account `user_id` and the provider
    /// the call goes to.
    pub fn begin(node: &'a Node, user_id: &str, provider: &str) -> Result<Use<'a>, ApiError> {
        count(&node.counts.calls_received);
        let boot = node.boot().ok_or(ProtocolError::NotBooted)?;
        let slot = node.limits.take_slot(user_id, provider)?;
        Ok(Use {
            node,
            boot,
            user_id: user_id.to_string(),
            _slot: slot,
        })
    }

    /// The slot of the call, for a call whose response goes on after its handler returned:
    /// the body of a stream holds the slot until it has ended.
    pub fn into_slot(self) -> Slot {
        self._slot
    }

    /// Step 4: the delegation of `key_id`. A node without one whose deadline has not passed
    /// answers `delegation_absent`: this node holds none, which says nothing about the other
    /// nodes of the account. A delegation of another account is `user_mismatch`.
    pub fn delegation(&self, key_id: &str) -> Result<View, ApiError> {
        let view = self
            .node
            .delegations
            .view(key_id, self.node.now_ms())
            .ok_or(ProtocolError::DelegationAbsent)?;
        if view.user_id != self.user_id {
            return Err(ProtocolError::UserMismatch.into());
        }
        count(&self.node.counts.calls_started);
        Ok(view)
    }

    /// Steps 3 and 5 for a record of the key of `view`: the record is one of the account of
    /// the call, it opens with the user key of the delegation, and its kind is one of `kinds`.
    pub fn open_with(
        &self,
        view: &View,
        record: &Record,
        kinds: &[Kind],
    ) -> Result<Secret<Vec<u8>>, ApiError> {
        if record.user_id != self.user_id {
            return Err(ProtocolError::UserMismatch.into());
        }
        if record.key_id != view.key_id {
            return Err(ProtocolError::NotAllowed.into());
        }
        let plaintext = record.open(&view.user_key)?;
        if !record.kind().is_some_and(|kind| kinds.contains(&kind)) {
            return Err(ApiError::with_message(
                ProtocolError::NotAllowed,
                "the call does not open a record of this kind",
            ));
        }
        Ok(plaintext)
    }

    /// Steps 3, 4 and 5 for the record of a call.
    pub fn open(
        &self,
        record: &Record,
        kinds: &[Kind],
    ) -> Result<(View, Secret<Vec<u8>>), ApiError> {
        if record.user_id != self.user_id {
            return Err(ProtocolError::UserMismatch.into());
        }
        let view = self.delegation(&record.key_id)?;
        let plaintext = self.open_with(&view, record, kinds)?;
        Ok((view, plaintext))
    }

    /// Steps 6 to 9: takes the record volume of `events`, writes their record and reads the
    /// setting of the key at the same time, and judges the delegation by the setting. Returns
    /// the name of the record: the call may use the delegation it looked at.
    ///
    /// The record is stored before the setting is known, so a call whose delegation the
    /// setting ends leaves a record of a use that does not take place, and so does a call
    /// whose record the store confirmed and whose setting the node could not read. The user
    /// would read that record as a use: one after the turning off, or one at a time the
    /// character agent had none. So such a call writes one more record: an event `no_<kind>`
    /// for every event of the first one, each naming that record with `of`. A device shows
    /// neither and counts neither. The node writes it only here, where the call ends without
    /// the credential, so no record of a use that took place has one. When the store does not
    /// confirm it, the first record stands alone: a record states a use too many, never one
    /// too few.
    pub async fn record(&self, view: &View, events: Vec<Value>) -> Result<String, ApiError> {
        let node = self.node;
        let lengths: Vec<usize> = events
            .iter()
            .map(|event| serde_json::to_vec(event).map_or(0, |json| json.len()))
            .collect();
        node.limits
            .take_volume(&self.user_id, lengths.into_iter(), node.now_ms())?;
        // The setting is read from both buckets of the key until this node found, for this
        // delegation, that the hashed bucket states it by itself.
        let from = match view.hashed_alone {
            true => Buckets::HASHED,
            false => Buckets::BOTH,
        };
        let read = async {
            match view.peers_mark {
                true => {
                    store::read_behind_marker(
                        node,
                        self.boot,
                        &view.key_id,
                        &view.name_key,
                        &view.marker,
                        from,
                    )
                    .await
                }
                false => {
                    store::read_names_alone(node, self.boot, &view.key_id, &view.name_key, from)
                        .await
                }
            }
        };
        let (written, read) = tokio::join!(
            store::write_events(
                node,
                self.boot,
                &view.key_id,
                &view.name_key,
                &view.log_pk,
                &events
            ),
            read,
        );
        let (name, setting) = match (written, read) {
            (Some(name), Some(setting)) => (name, setting),
            (Some(name), None) => {
                // The record is stored and the call ends without the credential: the setting
                // of the key could not be read. The record would stand in the access log of
                // the user as a use that did not take place, so the call writes the record
                // that says so, as a call does whose delegation the setting ends.
                let unused = unused_events(&view.key_id, &name, &events, node.now_ms());
                if !unused.is_empty() {
                    store::write_events(
                        node,
                        self.boot,
                        &view.key_id,
                        &view.name_key,
                        &view.log_pk,
                        &unused,
                    )
                    .await;
                }
                return Err(ProtocolError::LogStoreUnavailable.into());
            }
            (None, _) => return Err(ProtocolError::LogStoreUnavailable.into()),
        };
        if setting.hashed_suffices {
            node.delegations.read_hashed_alone(&view.key_id);
        }
        node.delegations
            .note_marker(&view.key_id, &view.sign_pk, setting.marker);
        if let Err(erased) = node.delegations.judge(
            &view.key_id,
            view.instance,
            setting.on_days(),
            node.now_ms(),
        ) {
            if erased {
                node.forget(&view.key_id);
            }
            let unused = unused_events(&view.key_id, &name, &events, node.now_ms());
            if !unused.is_empty() {
                store::write_events(
                    node,
                    self.boot,
                    &view.key_id,
                    &view.name_key,
                    &view.log_pk,
                    &unused,
                )
                .await;
            }
            return Err(ProtocolError::DelegationAbsent.into());
        }
        Ok(name)
    }
}

/// The events that state that the events of the record `name` did not take place: for every
/// event one of the kind `no_<kind>`, with the tail of the name of that record as `of` and
/// the `record_id` of the event when it has one. An event whose kind does not leave room for
/// the three characters has none.
fn unused_events(key_id: &str, name: &str, events: &[Value], time_ms: u64) -> Vec<Value> {
    let Some(tail) = name_tail(key_id, Family::Events, name) else {
        return Vec::new();
    };
    events
        .iter()
        .filter_map(|stored| {
            let kind = format!("no_{}", stored.get("t").and_then(Value::as_str)?);
            is_event_kind(&kind).then(|| {
                event(
                    &kind,
                    time_ms,
                    stored.get("record_id").and_then(Value::as_str),
                    "",
                    serde_json::json!({"of": tail}),
                )
            })
        })
        .collect()
}

/// An event: `t`, `time_ms`, then `record_id` when the call opens or creates a record, then
/// `context` when the caller gave one, then the keys of its kind. Every value but `context` is
/// one the node established itself.
pub fn event(
    kind: &str,
    time_ms: u64,
    record_id: Option<&str>,
    context: &str,
    rest: Value,
) -> Value {
    let mut event = serde_json::Map::new();
    event.insert("t".to_string(), Value::from(kind));
    event.insert("time_ms".to_string(), Value::from(time_ms));
    if let Some(record_id) = record_id {
        event.insert("record_id".to_string(), Value::from(record_id));
    }
    if !context.is_empty() {
        event.insert("context".to_string(), Value::from(context));
    }
    if let Value::Object(rest) = rest {
        event.extend(rest);
    }
    Value::Object(event)
}
