//! The connections a node opens: TLS that ends inside the node (rustls) and HTTP/1.1.
//!
//! The byte pipe comes from the platform (a direct TCP connection on local, the relay of the
//! host program on nitro). Whoever carries the bytes sees TLS records only. Certificates are
//! verified against the public certificate authorities compiled into the binary, at the node
//! time. A response that tells the node to go to another address is not followed, and a
//! response is returned without decompression.
//!
//! The key exchange groups a node offers begin with the hybrid group X25519MLKEM768 (ML-KEM-768
//! together with X25519), and the first hello a node sends to a host carries a key share for
//! that group and one for X25519. A server that knows the hybrid group agrees on it, and the
//! keys of that session then rest on both. A server that does not know it agrees on a
//! classical group in the same round trip, and that session is as it was before the hybrid
//! group was offered.
//!
//! Two kinds of requests leave through this module:
//!
//! - [`Egress::send_to_provider`]: a request with an OAuth token, a token request or a
//!   revocation request. [`build_request`] is the one place where such a request is written.
//!   It is addressed to a [`Destination`], which only a verified provider definition creates:
//!   the host is one the address check of that definition passed, or the host of its token
//!   address or of its revocation address.
//! - [`Egress::open_log_store`] and [`Egress::open_mail`]: the connection to the log store
//!   (`crate::store`) and the connection to a mail service (`crate::mail`).
//!
//! A connection that is being opened holds a place ([`Places`]). The connections to the log
//! store have places of their own, and of the places of all other connections one destination
//! holds three quarters at the most. So a destination whose connections are not established
//! keeps a call neither from the log store nor from another destination.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use credential_enclave_protocol::definitions::Destination;
use credential_enclave_protocol::secret::Secret;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{
    HeaderName, HeaderValue, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, HOST, TRANSFER_ENCODING,
};
use hyper::{Method, Request, Uri};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::sync::Notify;
use tokio_rustls::TlsConnector;

use crate::clock::{Clock, TlsTime};
use crate::platform::{ConnectError, DynPlatform};
use crate::state::{lock, NodeLock};

/// The port of every provider address and of the log store.
pub const PROVIDER_PORT: u16 = 443;

/// Idle connections a node keeps between one `user_id` and one provider host.
pub const PROVIDER_IDLE_CONNECTIONS: usize = 8;
/// How long an idle connection to a provider is kept: 30 seconds.
pub const PROVIDER_IDLE_MS: u64 = 30_000;
/// Open connections to providers in total that carry no request, over every account.
const IDLE_PROVIDER_CONNECTIONS_TOTAL: usize = 1024;

/// The longest head of a request (its request line and its headers) after which a connection
/// is kept for a further request of its account and host: 32 KiB. The HTTP client writes the
/// head of a request from a buffer that belongs to the connection and keeps the room of the
/// longest head it held. So a connection that carried a longer head carries no further
/// request: what an idle connection holds of the requests it carried is bounded by this
/// constant.
pub const KEPT_HEAD_BYTES: usize = 32 * 1024;

/// Connections to providers, to mail services and to the hosts of bound requests a node opens
/// at the same time. A burst of opens waits in the node and not in the queue of the relay of
/// the host program (1,024 connections that wait to be accepted), which the kernel resets
/// when it is full: this bound and [`LOG_STORE_OPEN_CONCURRENCY`] together are half of that
/// queue.
const OPEN_CONCURRENCY: usize = 256;
/// Connections to the log store a node opens at the same time.
const LOG_STORE_OPEN_CONCURRENCY: usize = 256;
/// Attempts to open one outbound connection ([`Egress::open`]).
const OPEN_ATTEMPTS: u32 = 3;
/// The base of the full jitter backoff between two attempts to open a connection.
const OPEN_BACKOFF_BASE: Duration = Duration::from_millis(50);
/// The cap of that backoff.
const OPEN_BACKOFF_CAP: Duration = Duration::from_millis(400);

/// Response headers that are not passed on: the headers that describe one connection, and the
/// cookie headers. A node drops the `Cookie` header of every request, so no cookie is in use,
/// and a cookie handed to the caller would be an access to the provider that no record shows.
const DROPPED_RESPONSE_HEADERS: [&str; 10] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "set-cookie",
    "set-cookie2",
];

/// True when `text` is an HTTP token (RFC 9110 5.6.2): the characters of a header name.
pub fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Why an outbound call failed. No variant carries bytes of the exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EgressError {
    /// The request could not be expressed as an HTTP/1.1 request (target or header). No byte
    /// left the node.
    Invalid,
    /// The connection could not be opened. No byte of the request left the node.
    Unconnected,
    /// The exchange failed after the node began to write the request.
    Unreachable,
    /// The response body is above the limit.
    TooLarge,
    /// The response body is under a coding the node does not remove, so it cannot search it:
    /// a transfer coding other than the one coding `chunked`, a content coding other than
    /// `identity`, or an instance manipulation.
    Coded,
}

/// Why an attempt to open an outbound connection failed. Every variant is a failure before
/// any request byte left the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The platform could not open the byte pipe.
    Transport,
    /// The relay of the host program refused the host and the port (nitro).
    RelayRefused,
    /// The TLS handshake failed. A host that is not a server name fails here as well.
    Tls,
    /// The HTTP/1.1 handshake failed.
    Http,
}

impl From<ConnectError> for OpenError {
    fn from(error: ConnectError) -> OpenError {
        match error {
            ConnectError::Transport(_) => OpenError::Transport,
            ConnectError::RelayRefused(_) => OpenError::RelayRefused,
        }
    }
}

impl From<OpenError> for EgressError {
    fn from(_: OpenError) -> EgressError {
        EgressError::Unconnected
    }
}

/// A full jitter backoff: a random time between zero and the smaller of `cap` and `base`
/// doubled for every attempt after the first. When the random source of the platform fails,
/// the backoff is the upper bound.
fn full_jitter(
    platform: &dyn DynPlatform,
    attempt: u32,
    base: Duration,
    cap: Duration,
) -> Duration {
    let doublings = attempt.saturating_sub(1).min(16);
    let upper = base.saturating_mul(1u32 << doublings).min(cap);
    let mut bytes = [0u8; 8];
    if platform.fill_random(&mut bytes).is_err() {
        return upper;
    }
    let upper_ms = u64::try_from(upper.as_millis()).unwrap_or(u64::MAX);
    Duration::from_millis(u64::from_le_bytes(bytes) % upper_ms.saturating_add(1))
}

/// What is taken of the places of [`Places`].
#[derive(Default)]
struct TakenPlaces {
    all: usize,
    /// The places each destination holds. A destination that holds none is not in the table,
    /// so the table has no more entries than there are places.
    by_destination: HashMap<String, usize>,
}

/// The places of the connections a node is opening at the same time. A connection holds a
/// place from its first attempt until it is open or its last attempt failed, and it waits for
/// a place while there is none.
///
/// One destination holds `of_one` places at the most. For the connections to providers, mail
/// services and the hosts of bound requests that is three quarters of the places (rounded
/// down), as one provider holds three quarters of the slots of a node (`crate::limits`): a
/// destination whose connections are not established leaves a quarter of the places to the
/// others, and its further connections wait for the places it holds.
struct Places {
    limit: usize,
    of_one: usize,
    taken: NodeLock<TakenPlaces>,
    /// Signals every waiter when a place is given back.
    freed: Notify,
}

impl Places {
    /// `limit` places, of which one destination holds `of_one` at the most.
    fn new(limit: usize, of_one: usize) -> Arc<Places> {
        Arc::new(Places {
            limit,
            of_one,
            taken: NodeLock::default(),
            freed: Notify::new(),
        })
    }

    /// Waits for a place for a connection to `destination`.
    async fn take(self: &Arc<Self>, destination: &str) -> Place {
        loop {
            let mut freed = std::pin::pin!(self.freed.notified());
            // The waiter is registered before the places are looked at: a place that is given
            // back in between wakes it.
            freed.as_mut().enable();
            {
                let mut taken = lock(&self.taken);
                let held = taken.by_destination.get(destination).copied().unwrap_or(0);
                if taken.all < self.limit && held < self.of_one {
                    taken.all = taken.all.saturating_add(1);
                    taken
                        .by_destination
                        .insert(destination.to_string(), held.saturating_add(1));
                    return Place {
                        places: self.clone(),
                        destination: destination.to_string(),
                    };
                }
            }
            freed.await;
        }
    }
}

/// One place of [`Places`]. Dropping it gives the place back.
struct Place {
    places: Arc<Places>,
    destination: String,
}

impl Drop for Place {
    fn drop(&mut self) {
        {
            let mut taken = lock(&self.places.taken);
            taken.all = taken.all.saturating_sub(1);
            let left = taken
                .by_destination
                .get(&self.destination)
                .map_or(0, |held| held.saturating_sub(1));
            match left {
                0 => {
                    taken.by_destination.remove(&self.destination);
                }
                left => {
                    taken.by_destination.insert(self.destination.clone(), left);
                }
            }
        }
        // Every waiter looks at the places again: the place may be one of a destination some
        // of them do not wait for.
        self.places.freed.notify_waiters();
    }
}

/// One outbound request to a provider. Its host and its request target are those of its
/// [`Destination`].
pub struct OutboundRequest {
    destination: Destination,
    method: String,
    /// Headers after `Host` and `Content-Length`.
    headers: Vec<OutboundHeader>,
    body: OutboundBody,
}

impl OutboundRequest {
    /// A request to a destination of a provider definition.
    pub fn new(
        destination: Destination,
        method: &str,
        headers: Vec<OutboundHeader>,
        body: OutboundBody,
    ) -> OutboundRequest {
        OutboundRequest {
            destination,
            method: method.to_string(),
            headers,
            body,
        }
    }

    /// The provider host: the TLS server name and the `Host` header.
    pub fn host(&self) -> &str {
        self.destination.host()
    }

    /// The method of the request.
    #[cfg(test)]
    pub fn method(&self) -> &str {
        &self.method
    }

    /// The request target: the path and the query of the destination.
    #[cfg(test)]
    pub fn target(&self) -> &str {
        self.destination.request_target()
    }

    /// The headers after `Host` and `Content-Length`.
    #[cfg(test)]
    pub fn headers(&self) -> &[OutboundHeader] {
        &self.headers
    }

    /// The body of the request.
    #[cfg(test)]
    pub fn body(&self) -> &OutboundBody {
        &self.body
    }

    /// No fewer bytes than the head of this request has when it is written.
    fn head_bytes(&self) -> usize {
        // The method, the version and the two line ends of the request line, the names and
        // the values of the three headers of the node, and the empty line: 128 bytes hold
        // them beside the host.
        let fixed = 128usize
            .saturating_add(self.method.len())
            .saturating_add(self.destination.request_target().len())
            .saturating_add(self.destination.host().len());
        self.headers.iter().fold(fixed, |bytes, header| {
            bytes
                .saturating_add(header.name.len())
                .saturating_add(header.value.len())
                .saturating_add(4)
        })
    }
}

/// The body of an outbound request.
pub enum OutboundBody {
    /// A body the caller gave.
    Plain(Bytes),
    /// A body the node assembled around a secret: a token request or a revocation request.
    Secret(Secret<Vec<u8>>),
}

impl OutboundBody {
    /// The length of the body in bytes.
    pub fn len(&self) -> usize {
        match self {
            OutboundBody::Plain(bytes) => bytes.len(),
            OutboundBody::Secret(bytes) => bytes.expose_secret().len(),
        }
    }
}

/// The value of an outbound header.
pub enum HeaderText {
    /// A value of the caller or of the definition.
    Plain(String),
    /// A value that carries a credential or a client secret.
    Secret(Secret<String>),
}

impl HeaderText {
    /// The length of the value in bytes.
    fn len(&self) -> usize {
        match self {
            HeaderText::Plain(text) => text.len(),
            HeaderText::Secret(text) => text.expose_secret().len(),
        }
    }
}

/// One header of an outbound request.
pub struct OutboundHeader {
    pub name: String,
    pub value: HeaderText,
}

impl OutboundHeader {
    pub fn plain(name: &str, value: &str) -> OutboundHeader {
        OutboundHeader {
            name: name.to_string(),
            value: HeaderText::Plain(value.to_string()),
        }
    }

    pub fn secret(name: &str, value: Secret<String>) -> OutboundHeader {
        OutboundHeader {
            name: name.to_string(),
            value: HeaderText::Secret(value),
        }
    }
}

fn header_name(header: &OutboundHeader) -> Result<HeaderName, EgressError> {
    HeaderName::from_bytes(header.name.as_bytes()).map_err(|_| EgressError::Invalid)
}

/// The value of a header. A value may hold bytes above ASCII (sent as UTF-8). Control
/// characters are not accepted: a value cannot end its line.
fn header_value(header: &OutboundHeader) -> Result<HeaderValue, EgressError> {
    match &header.value {
        HeaderText::Plain(text) => {
            HeaderValue::from_bytes(text.as_bytes()).map_err(|_| EgressError::Invalid)
        }
        HeaderText::Secret(text) => {
            let mut value = HeaderValue::from_bytes(text.expose_secret().as_bytes())
                .map_err(|_| EgressError::Invalid)?;
            value.set_sensitive(true);
            Ok(value)
        }
    }
}

/// A request body the node holds whole: a body of the caller or a body the node assembled.
pub(crate) struct OnceBody(Option<Bytes>);

impl OnceBody {
    /// A body of these bytes. No bytes are no body.
    pub(crate) fn new(bytes: Bytes) -> OnceBody {
        OnceBody((!bytes.is_empty()).then_some(bytes))
    }
}

impl Body for OnceBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.take().map(|bytes| Ok(Frame::data(bytes))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.as_ref().map_or(0, Bytes::len) as u64)
    }
}

/// Where the connection of an exchange goes back to when its response has ended: the idle
/// connections of one account and host.
struct Keep {
    pool: Arc<ProviderConnections>,
    user_id: String,
    host: String,
    now_ms: u64,
}

/// The head of a response. The body is read with [`Exchange::read_body`] or
/// [`Exchange::poll_part`].
pub struct Exchange {
    pub status: u16,
    /// Response headers in the order received, with lower-case names, without the headers of
    /// [`DROPPED_RESPONSE_HEADERS`] and without the headers the `Connection` header of the
    /// response names.
    pub headers: Vec<(String, String)>,
    /// The declared body length, when the response declares one.
    pub content_length: Option<u64>,
    body: Incoming,
    /// The connection stays open while the body is read. When the body has ended and the
    /// provider did not close the connection, it goes back to the idle connections of its
    /// account and host.
    sender: Option<SendRequest<OnceBody>>,
    keep: Option<Keep>,
}

impl Exchange {
    /// Reads the response body. `Transfer-Encoding: chunked` is already decoded. A body above
    /// `limit` bytes is [`EgressError::TooLarge`].
    pub async fn read_body(mut self, limit: usize) -> Result<Vec<u8>, EgressError> {
        if self
            .content_length
            .is_some_and(|length| length > limit as u64)
        {
            return Err(EgressError::TooLarge);
        }
        let room = self
            .content_length
            .map_or(0, |length| length.min(limit as u64) as usize);
        let mut collected = Vec::with_capacity(room);
        loop {
            match std::future::poll_fn(|context| self.poll_part(context)).await {
                None => return Ok(collected),
                Some(Err(error)) => return Err(error),
                Some(Ok(data)) => {
                    if collected.len() + data.len() > limit {
                        return Err(EgressError::TooLarge);
                    }
                    collected.extend_from_slice(&data);
                }
            }
        }
    }

    /// The next part of the response body. `Transfer-Encoding: chunked` is already decoded.
    /// `None` is the end of the body: the connection goes back to the idle connections of its
    /// account and host when the provider did not close it.
    pub fn poll_part(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, EgressError>>> {
        loop {
            match std::task::ready!(Pin::new(&mut self.body).poll_frame(context)) {
                None => {
                    self.keep_connection();
                    return Poll::Ready(None);
                }
                Some(Err(_)) => return Poll::Ready(Some(Err(EgressError::Unreachable))),
                Some(Ok(frame)) => {
                    // A frame that is no data (the trailers of a chunked body) is passed over.
                    if let Ok(data) = frame.into_data() {
                        if !data.is_empty() {
                            return Poll::Ready(Some(Ok(data)));
                        }
                    }
                }
            }
        }
    }

    /// Puts the connection among the idle connections of its account and host, when the
    /// response has ended on an open connection.
    fn keep_connection(&mut self) {
        if let (Some(keep), Some(sender)) = (self.keep.take(), self.sender.take()) {
            if !sender.is_closed() {
                keep.pool
                    .put(&keep.user_id, &keep.host, sender, keep.now_ms);
            }
        }
    }

    /// The exchange of a response whose head arrived. `keep` says where the connection goes
    /// when the response has ended. It goes nowhere when the response says
    /// `Connection: close`. `handed_on` says that the response goes to the caller of the node
    /// after the check of the response: such a response is one whose body the node can search,
    /// under no coding it does not remove.
    fn of(
        response: hyper::Response<Incoming>,
        sender: SendRequest<OnceBody>,
        keep: Option<Keep>,
        handed_on: bool,
    ) -> Result<Exchange, EgressError> {
        let (parts, body) = response.into_parts();

        // A node sends no `TE` header, so the one transfer coding a provider may apply is
        // `chunked`, once, which the HTTP client removes. A body under another transfer
        // coding, or under `chunked` more than once, would reach the caller still coded and
        // without the header that says so, and the node could not search it.
        let mut codings = 0usize;
        let mut chunked_alone = true;
        for value in parts.headers.get_all(TRANSFER_ENCODING) {
            match value.to_str() {
                Ok(listed) => {
                    for coding in listed.split(',') {
                        codings += 1;
                        chunked_alone &= coding.trim().eq_ignore_ascii_case("chunked");
                    }
                }
                Err(_) => chunked_alone = false,
            }
        }
        let coded = !chunked_alone || codings > 1;
        // The same holds, for a response that is handed on, for a body under a content coding
        // (the node asks for `identity`) and for a body under an instance manipulation (the
        // status 226, the header `IM`). Both are read here, from the headers as they arrived:
        // a response that lists `Content-Encoding` in its `Connection` header loses that
        // header below.
        let encoded = parts.headers.get_all(CONTENT_ENCODING).iter().any(|value| {
            value.to_str().map_or(true, |coding| {
                !coding.trim().eq_ignore_ascii_case("identity")
            })
        });
        let manipulated = parts.status.as_u16() == 226 || parts.headers.contains_key("im");
        if coded || (handed_on && (encoded || manipulated)) {
            return Err(EgressError::Coded);
        }

        let mut dropped: Vec<String> = DROPPED_RESPONSE_HEADERS
            .iter()
            .map(|name| name.to_string())
            .collect();
        let mut provider_closes = false;
        for value in parts.headers.get_all(CONNECTION) {
            if let Ok(listed) = value.to_str() {
                let names: Vec<String> = listed
                    .split(',')
                    .map(|name| name.trim().to_ascii_lowercase())
                    .collect();
                provider_closes |= names.iter().any(|name| name == "close");
                dropped.extend(names);
            }
        }
        let keep = keep.filter(|_| !provider_closes);
        let mut content_length = None;
        let mut headers = Vec::with_capacity(parts.headers.len());
        for (name, value) in &parts.headers {
            if dropped.iter().any(|hop| hop == name.as_str()) {
                continue;
            }
            let text = match std::str::from_utf8(value.as_bytes()) {
                Ok(text) => text.to_string(),
                // Bytes outside UTF-8 are read as ISO 8859-1, one character per byte.
                Err(_) => value
                    .as_bytes()
                    .iter()
                    .map(|byte| char::from(*byte))
                    .collect(),
            };
            if name == CONTENT_LENGTH {
                content_length = text.trim().parse::<u64>().ok();
            }
            headers.push((name.as_str().to_string(), text));
        }
        Ok(Exchange {
            status: parts.status.as_u16(),
            headers,
            content_length,
            body,
            sender: Some(sender),
            keep,
        })
    }
}

/// The open connections to providers that carry no request, by account and host: at most
/// [`PROVIDER_IDLE_CONNECTIONS`] per account and host, each kept for at most
/// [`PROVIDER_IDLE_MS`], and at most [`IDLE_PROVIDER_CONNECTIONS_TOTAL`] in all. No connection
/// carries the requests of two accounts: when the boundaries of the responses on a connection
/// slip, the request that follows receives the response of the request before it, and that
/// must not cross from one account to another.
#[derive(Default)]
pub struct ProviderConnections(NodeLock<HashMap<(String, String), IdleSenders>>);

/// The idle connections of one (account, host) pair, each with the node time it became idle,
/// the most recently used last.
type IdleSenders = Vec<(SendRequest<OnceBody>, u64)>;

impl ProviderConnections {
    /// The most recently used open connection of `user_id` to `host`, once it is ready for a
    /// request. Connections idle for longer than the idle time are dropped.
    async fn take(&self, user_id: &str, host: &str, now_ms: u64) -> Option<SendRequest<OnceBody>> {
        loop {
            let candidate = {
                let mut pools = lock(&self.0);
                let key = (user_id.to_string(), host.to_string());
                let idle = pools.get_mut(&key)?;
                idle.retain(|(sender, since_ms)| {
                    !sender.is_closed() && now_ms < since_ms.saturating_add(PROVIDER_IDLE_MS)
                });
                let candidate = idle.pop();
                if idle.is_empty() {
                    pools.remove(&key);
                }
                candidate
            };
            let (mut sender, _) = candidate?;
            if sender.ready().await.is_ok() {
                return Some(sender);
            }
        }
    }

    /// Keeps a connection of `user_id` to `host` whose response has ended. The oldest idle
    /// connection of the pair leaves when the pair has its limit, and the oldest of all when
    /// the node has its total.
    fn put(&self, user_id: &str, host: &str, sender: SendRequest<OnceBody>, now_ms: u64) {
        let mut pools = lock(&self.0);
        pools.retain(|_, idle| {
            idle.retain(|(sender, since_ms)| {
                !sender.is_closed() && now_ms < since_ms.saturating_add(PROVIDER_IDLE_MS)
            });
            !idle.is_empty()
        });
        let total: usize = pools.values().map(Vec::len).sum();
        if total >= IDLE_PROVIDER_CONNECTIONS_TOTAL {
            let oldest = pools
                .iter()
                .filter_map(|(key, idle)| idle.first().map(|(_, since)| (*since, key.clone())))
                .min()
                .map(|(_, key)| key);
            if let Some(key) = oldest {
                if let Some(idle) = pools.get_mut(&key) {
                    if !idle.is_empty() {
                        idle.remove(0);
                    }
                    if idle.is_empty() {
                        pools.remove(&key);
                    }
                }
            }
        }
        let idle = pools
            .entry((user_id.to_string(), host.to_string()))
            .or_default();
        if idle.len() >= PROVIDER_IDLE_CONNECTIONS {
            idle.remove(0);
        }
        idle.push((sender, now_ms));
    }

    /// Ends every idle connection whose idle time passed at `now_ms`, and drops every
    /// connection its provider closed. The connections leave the table inside its lock and
    /// end after the lock is free.
    pub fn end_idle(&self, now_ms: u64) {
        let mut ended: IdleSenders = Vec::new();
        let mut pools = lock(&self.0);
        pools.retain(|_, idle| {
            let (kept, gone): (IdleSenders, IdleSenders) = std::mem::take(idle)
                .into_iter()
                .partition(|(sender, since_ms)| {
                    !sender.is_closed() && now_ms < since_ms.saturating_add(PROVIDER_IDLE_MS)
                });
            ended.extend(gone);
            *idle = kept;
            !idle.is_empty()
        });
        drop(pools);
        drop(ended);
    }
}

/// The TLS client of a node.
pub struct Egress {
    connector: TlsConnector,
    mail_connector: TlsConnector,
    /// The idle connections to providers.
    pub provider_idle: Arc<ProviderConnections>,
    /// The places of the connections to providers, mail services and the hosts of bound
    /// requests that are being opened.
    opens: Arc<Places>,
    /// The places of the connections to the log store that are being opened.
    log_store_opens: Arc<Places>,
    /// Requests the node began to send to a provider, a mail service or the host of a vault
    /// value, since it started.
    pub provider_requests: AtomicU64,
    /// Those of them that ended without a response.
    pub provider_failures: AtomicU64,
}

impl Egress {
    /// The TLS client of a running node: it trusts the public certificate authorities of
    /// `webpki-roots` compiled into the binary.
    pub fn new(clock: Arc<Clock>) -> Egress {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Egress::build(clock, roots)
    }

    /// A TLS client that trusts the given roots only. Tests use it to trust the certificate
    /// authority of their provider stand-in. The node binary does not contain this function.
    #[cfg(test)]
    pub fn with_test_roots(clock: Arc<Clock>, roots: RootCertStore) -> Egress {
        Egress::build(clock, roots)
    }

    #[expect(
        clippy::expect_used,
        reason = "runs once at the start of the node, with the provider and the protocol \
                  versions the program is built with: no input of a call reaches this place"
    )]
    fn build(clock: Arc<Clock>, roots: RootCertStore) -> Egress {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_details(provider, Arc::new(TlsTime(clock)))
            .with_safe_default_protocol_versions()
            .expect("the aws-lc-rs provider supports the default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mail_connector = TlsConnector::from(Arc::new(config.clone()));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Egress {
            connector: TlsConnector::from(Arc::new(config)),
            mail_connector,
            provider_idle: Arc::new(ProviderConnections::default()),
            opens: Places::new(OPEN_CONCURRENCY, OPEN_CONCURRENCY * 3 / 4),
            log_store_opens: Places::new(LOG_STORE_OPEN_CONCURRENCY, LOG_STORE_OPEN_CONCURRENCY),
            provider_requests: AtomicU64::new(0),
            provider_failures: AtomicU64::new(0),
        }
    }

    /// Opens a connection to port 443 of the host of a provider or of a bound request and
    /// returns its HTTP/1.1 sender: the byte pipe of the platform, then TLS that ends inside
    /// the node with a certificate verified against the trust roots of this client at the
    /// node time, then HTTP/1.1.
    ///
    /// An attempt that fails before any request byte left the node is repeated: at most
    /// [`OPEN_ATTEMPTS`] attempts, with a full jitter backoff between them, as long as the
    /// attempts and the backoff stay within half of `budget`, the time limit of the request
    /// the connection is for.
    async fn open(
        &self,
        platform: &dyn DynPlatform,
        host: &str,
        budget: Duration,
    ) -> Result<SendRequest<OnceBody>, OpenError> {
        let server_name = ServerName::try_from(host.to_string()).map_err(|_| OpenError::Tls)?;
        self.with_attempts(&self.opens, host, platform, budget, move || {
            self.open_once(platform, host, PROVIDER_PORT, Some(server_name.clone()))
        })
        .await
    }

    /// Opens a connection to the log store at `host:port` and returns its HTTP/1.1 sender, as
    /// [`Egress::open`] does, under the places of the log store. With `tls` false the
    /// connection goes over the plain byte pipe: the log store address of a development node
    /// is the one address reached that way.
    pub(crate) async fn open_log_store(
        &self,
        platform: &dyn DynPlatform,
        host: &str,
        port: u16,
        tls: bool,
        budget: Duration,
    ) -> Result<SendRequest<OnceBody>, OpenError> {
        let server_name = match tls {
            true => Some(ServerName::try_from(host.to_string()).map_err(|_| OpenError::Tls)?),
            false => None,
        };
        self.with_attempts(&self.log_store_opens, host, platform, budget, move || {
            self.open_once(platform, host, port, server_name.clone())
        })
        .await
    }

    /// One attempt of [`Egress::open`].
    async fn open_once(
        &self,
        platform: &dyn DynPlatform,
        host: &str,
        port: u16,
        server_name: Option<ServerName<'static>>,
    ) -> Result<SendRequest<OnceBody>, OpenError> {
        let stream = platform.connect(host, port).await?;
        match server_name {
            None => Egress::handshake(stream).await,
            Some(name) => {
                let tls = self
                    .connector
                    .connect(name, stream)
                    .await
                    .map_err(|_| OpenError::Tls)?;
                Egress::handshake(tls).await
            }
        }
    }

    /// Runs `attempt` until it succeeds, at most [`OPEN_ATTEMPTS`] times, within one place of
    /// `places` for a connection to `destination`. An attempt is repeated only when it and the
    /// backoff before it stay within half of `budget`, counted from the moment the place was
    /// asked for.
    async fn with_attempts<T, F, Fut>(
        &self,
        places: &Arc<Places>,
        destination: &str,
        platform: &dyn DynPlatform,
        budget: Duration,
        mut attempt: F,
    ) -> Result<T, OpenError>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, OpenError>>,
    {
        let started = Instant::now();
        let _place = places.take(destination).await;
        let mut attempts = 0;
        loop {
            match attempt().await {
                Ok(opened) => return Ok(opened),
                Err(error) => {
                    attempts += 1;
                    let backoff =
                        full_jitter(platform, attempts, OPEN_BACKOFF_BASE, OPEN_BACKOFF_CAP);
                    if attempts >= OPEN_ATTEMPTS || started.elapsed() + backoff > budget / 2 {
                        return Err(error);
                    }
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }

    /// The HTTP/1.1 handshake over an open byte stream: returns the sender of requests and
    /// drives the connection on a task of its own until the sender is dropped or the other
    /// side closes it.
    async fn handshake<IO>(io: IO) -> Result<SendRequest<OnceBody>, OpenError>
    where
        IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (sender, connection) =
            hyper::client::conn::http1::handshake::<_, OnceBody>(TokioIo::new(io))
                .await
                .map_err(|_| OpenError::Http)?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(sender)
    }

    /// Opens the TLS connection to a mail service. The two addresses are fixed in this source:
    /// an application password goes to no other host. A failed attempt to open the connection
    /// is repeated by the rule of [`Egress::open`].
    pub(crate) async fn open_mail(
        &self,
        platform: &dyn DynPlatform,
        host: &str,
        port: u16,
        budget: Duration,
    ) -> Result<crate::platform::Stream, EgressError> {
        if !matches!(
            (host, port),
            ("imap.naver.com", 993) | ("smtp.naver.com", 465)
        ) {
            return Err(EgressError::Invalid);
        }
        let name = ServerName::try_from(host.to_string()).map_err(|_| EgressError::Invalid)?;
        let tls = self
            .with_attempts(&self.opens, host, platform, budget, move || {
                let name = name.clone();
                async move {
                    let stream = platform.connect(host, port).await?;
                    self.mail_connector
                        .connect(name, stream)
                        .await
                        .map_err(|_| OpenError::Tls)
                }
            })
            .await?;
        Ok(Box::new(tls))
    }

    /// Counts one request the node began to send, and its failure when `outcome` is one.
    fn counted<T>(&self, outcome: Result<T, EgressError>) -> Result<T, EgressError> {
        self.provider_requests.fetch_add(1, Ordering::Relaxed);
        if outcome.is_err() {
            self.provider_failures.fetch_add(1, Ordering::Relaxed);
        }
        outcome
    }

    /// Sends the request to the provider and returns the response head.
    ///
    /// The request carries `Host`, then `Content-Length` when it has a body or its method is
    /// `POST`, `PUT` or `PATCH`, then the given headers, then `Connection: keep-alive`.
    ///
    /// With `account`, the request goes over an idle connection of that account to the host
    /// when there is one, and its connection goes back to those idle connections when the
    /// response has ended. A request over an idle connection that ends before the first byte
    /// of a response goes once more over a new connection when its method is `GET`: a server
    /// may close an idle connection first. A request of another method is not sent again.
    /// Without `account` (the token address and the revocation address) every request opens
    /// its own connection.
    ///
    /// `budget` is the time limit of the call: the opening of a new connection repeats a
    /// failed attempt within half of it. A call whose connection could not be opened ends with
    /// [`EgressError::Unconnected`]: no byte of the request left the node.
    ///
    /// The response of a request with `account` is handed on to the caller: a response under
    /// a content coding or an instance manipulation is [`EgressError::Coded`], like one under
    /// a transfer coding the node does not remove.
    pub async fn send_to_provider(
        &self,
        platform: &dyn DynPlatform,
        account: Option<&str>,
        outbound: OutboundRequest,
        now_ms: u64,
        budget: Duration,
    ) -> Result<Exchange, EgressError> {
        let outcome = self
            .exchange_with_provider(platform, account, outbound, now_ms, budget)
            .await;
        self.counted(outcome)
    }

    async fn exchange_with_provider(
        &self,
        platform: &dyn DynPlatform,
        account: Option<&str>,
        outbound: OutboundRequest,
        now_ms: u64,
        budget: Duration,
    ) -> Result<Exchange, EgressError> {
        let host = outbound.host().to_string();
        let idle = match account {
            Some(user_id) => self.provider_idle.take(user_id, &host, now_ms).await,
            None => None,
        };
        let (sender, response) = match idle {
            Some(mut sender) => match sender.send_request(build_request(&outbound)?).await {
                Ok(response) => (sender, response),
                Err(_) if outbound.method == "GET" => {
                    // Bytes of the request may have left on the idle connection: a failure
                    // from here on is one after the node began to write.
                    let mut fresh = self
                        .open(platform, &host, budget)
                        .await
                        .map_err(|_| EgressError::Unreachable)?;
                    let response = fresh
                        .send_request(build_request(&outbound)?)
                        .await
                        .map_err(|_| EgressError::Unreachable)?;
                    (fresh, response)
                }
                Err(_) => return Err(EgressError::Unreachable),
            },
            None => {
                let request = build_request(&outbound)?;
                let mut fresh = self.open(platform, &host, budget).await?;
                let response = fresh
                    .send_request(request)
                    .await
                    .map_err(|_| EgressError::Unreachable)?;
                (fresh, response)
            }
        };
        // A connection of an account goes back to the idle connections of that account and
        // host when the response has ended, unless the provider closes it, or the head of
        // this request was longer than the head a kept connection may have carried.
        let kept = outbound.head_bytes() <= KEPT_HEAD_BYTES;
        let keep = account.filter(|_| kept).map(|user_id| Keep {
            pool: self.provider_idle.clone(),
            user_id: user_id.to_string(),
            host: host.clone(),
            now_ms,
        });
        Exchange::of(response, sender, keep, account.is_some())
    }
}

/// Writes a request to a provider: the one place where an OAuth token, a token request or a
/// revocation request is written into a request.
fn build_request(outbound: &OutboundRequest) -> Result<Request<OnceBody>, EgressError> {
    let method =
        Method::from_bytes(outbound.method.as_bytes()).map_err(|_| EgressError::Invalid)?;
    let target: Uri = outbound
        .destination
        .request_target()
        .parse()
        .map_err(|_| EgressError::Invalid)?;
    if target.scheme().is_some() || target.authority().is_some() || target.path().is_empty() {
        return Err(EgressError::Invalid);
    }
    let body_length = outbound.body.len();
    let sends_length =
        body_length > 0 || matches!(method, Method::POST | Method::PUT | Method::PATCH);
    let mut builder = Request::builder().method(method).uri(target).header(
        HOST,
        HeaderValue::from_str(outbound.host()).map_err(|_| EgressError::Invalid)?,
    );
    if sends_length {
        builder = builder.header(CONTENT_LENGTH, body_length);
    }
    for header in &outbound.headers {
        builder = builder.header(header_name(header)?, header_value(header)?);
    }
    builder = builder.header(CONNECTION, HeaderValue::from_static("keep-alive"));
    let body = match &outbound.body {
        OutboundBody::Plain(bytes) => OnceBody::new(bytes.clone()),
        OutboundBody::Secret(bytes) => OnceBody::new(Bytes::copy_from_slice(bytes.expose_secret())),
    };
    builder.body(body).map_err(|_| EgressError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestPlatform;

    /// The key exchange group X25519MLKEM768 of TLS 1.3.
    const X25519MLKEM768: u16 = 0x11ec;
    /// The key exchange groups X25519, secp256r1 and secp384r1.
    const X25519: u16 = 0x001d;
    const SECP256R1: u16 = 0x0017;
    const SECP384R1: u16 = 0x0018;

    /// Reads a big-endian number of `width` bytes from the front of `bytes` and moves past it.
    fn number(bytes: &mut &[u8], width: usize) -> usize {
        let (head, rest) = bytes.split_at(width);
        *bytes = rest;
        head.iter()
            .fold(0, |value, byte| value << 8 | usize::from(*byte))
    }

    /// Takes the vector at the front of `bytes` whose length is written in `width` bytes.
    fn vector<'a>(bytes: &mut &'a [u8], width: usize) -> &'a [u8] {
        let length = number(bytes, width);
        let (head, rest) = bytes.split_at(length);
        *bytes = rest;
        head
    }

    /// The groups of the extension `supported_groups` of the client hello in `record` and the
    /// groups of its key shares with the length of each share, in the order of the hello.
    fn offered(record: &[u8]) -> (Vec<u16>, Vec<(u16, usize)>) {
        let mut record = record;
        assert_eq!(number(&mut record, 1), 22, "a handshake record");
        number(&mut record, 2);
        let mut message = vector(&mut record, 2);
        assert!(record.is_empty(), "the hello is one record");
        assert_eq!(number(&mut message, 1), 1, "a client hello");
        let mut hello = vector(&mut message, 3);
        // The version and the random, then the session id, the cipher suites and the
        // compression methods.
        number(&mut hello, 2);
        hello = &hello[32..];
        vector(&mut hello, 1);
        vector(&mut hello, 2);
        vector(&mut hello, 1);
        let mut extensions = vector(&mut hello, 2);
        let mut groups = Vec::new();
        let mut shares = Vec::new();
        while !extensions.is_empty() {
            let kind = number(&mut extensions, 2);
            let mut content = vector(&mut extensions, 2);
            match kind {
                // supported_groups
                10 => {
                    let mut list = vector(&mut content, 2);
                    while !list.is_empty() {
                        groups.push(number(&mut list, 2) as u16);
                    }
                }
                // key_share
                51 => {
                    let mut list = vector(&mut content, 2);
                    while !list.is_empty() {
                        let group = number(&mut list, 2) as u16;
                        shares.push((group, vector(&mut list, 2).len()));
                    }
                }
                _ => {}
            }
        }
        (groups, shares)
    }

    #[test]
    fn the_first_hello_of_a_node_offers_the_hybrid_key_exchange_first() {
        let platform = TestPlatform::default();
        let egress = Egress::new(Arc::new(Clock::start(&platform).unwrap()));
        // The connections to providers and to the log store, and the connections to mail
        // services.
        for connector in [&egress.connector, &egress.mail_connector] {
            let mut connection = rustls::ClientConnection::new(
                connector.config().clone(),
                ServerName::try_from("provider.example").unwrap(),
            )
            .unwrap();
            let mut hello = Vec::new();
            connection.write_tls(&mut hello).unwrap();
            let (groups, shares) = offered(&hello);
            // The hybrid group is the first of the groups, and the classical groups follow.
            assert_eq!(groups, [X25519MLKEM768, X25519, SECP256R1, SECP384R1]);
            // The hello carries the share of the hybrid group (the ML-KEM-768 encapsulation
            // key and the X25519 public key) and, for a server that does not know that group,
            // the X25519 share.
            assert_eq!(shares, [(X25519MLKEM768, 1184 + 32), (X25519, 32)]);
        }
    }

    /// Completes in memory the handshake of a connection of a node with a server that knows
    /// the key exchange groups `known`. Returns the group the two agreed on and the kind of
    /// the handshake, which tells whether the server asked for a second hello.
    fn agreed(
        known: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> (rustls::NamedGroup, rustls::HandshakeKind) {
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = rcgen::CertificateParams::new(vec!["provider.example".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: known,
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(server)).unwrap();

        let platform = TestPlatform::default();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.der().clone()).unwrap();
        let egress = Egress::with_test_roots(Arc::new(Clock::start(&platform).unwrap()), roots);
        let mut client = rustls::ClientConnection::new(
            egress.connector.config().clone(),
            ServerName::try_from("provider.example").unwrap(),
        )
        .unwrap();

        while client.is_handshaking() || server.is_handshaking() {
            let mut flight = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut flight).unwrap();
            }
            let mut flight = flight.as_slice();
            while !flight.is_empty() {
                server.read_tls(&mut flight).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut flight = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut flight).unwrap();
            }
            let mut flight = flight.as_slice();
            while !flight.is_empty() {
                client.read_tls(&mut flight).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        (
            client.negotiated_key_exchange_group().unwrap().name(),
            client.handshake_kind().unwrap(),
        )
    }

    #[test]
    fn a_node_agrees_on_the_hybrid_key_exchange_where_the_server_knows_it() {
        use rustls::crypto::aws_lc_rs::kx_group;
        // A server that knows the hybrid group and the classical groups.
        assert_eq!(
            agreed(rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS.to_vec()),
            (
                rustls::NamedGroup::X25519MLKEM768,
                rustls::HandshakeKind::Full
            ),
        );
        // A server that knows classical groups only: the two agree on X25519 with the share
        // of the first hello, so the server asks for no second hello.
        assert_eq!(
            agreed(vec![kx_group::X25519, kx_group::SECP256R1]),
            (rustls::NamedGroup::X25519, rustls::HandshakeKind::Full),
        );
    }

    /// True when `waiting` does not get its place within a moment.
    async fn waits(waiting: &mut (impl Future<Output = Place> + Unpin)) -> bool {
        tokio::time::timeout(Duration::from_millis(20), waiting)
            .await
            .is_err()
    }

    #[tokio::test]
    async fn a_destination_holds_three_quarters_of_the_places_and_the_rest_is_for_the_others() {
        let places = Places::new(4, 3);
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(places.take("a.example").await);
        }
        // The fourth connection to the same destination waits, and another destination takes
        // the place that is left.
        let mut fourth = Box::pin(places.take("a.example"));
        assert!(waits(&mut fourth).await);
        let other = places.take("b.example").await;
        // Every place is taken now: a third destination waits as well.
        let mut third = Box::pin(places.take("c.example"));
        assert!(waits(&mut third).await);
        // A place the first destination gives back is a place for another destination, and
        // a place another destination gives back is one for the first.
        held.pop();
        let third = third.await;
        assert!(waits(&mut fourth).await);
        drop(other);
        let fourth = fourth.await;
        drop((third, fourth, held));
        // A table without a connection holds no destination.
        assert_eq!(lock(&places.taken).all, 0);
        assert!(lock(&places.taken).by_destination.is_empty());
    }
}
