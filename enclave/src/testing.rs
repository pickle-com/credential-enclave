//! What the tests of the node share. Compiled for tests only.
//!
//! The tests run a whole node against stand-ins inside the test process: a TLS server on the
//! loopback interface plays the log store and the providers. Two seams make that possible
//! without changing what the node program does:
//!
//! - the platform: [`TestPlatform`] opens the byte pipe to the stand-in for every host, so
//!   the node still connects to `host:443` by name and still checks an address by its rules;
//! - the trust roots: the TLS client of the node trusts the certificate authority of the
//!   stand-in instead of the public roots.
//!
//! A node of these tests is a development node: the platform `local` and the env `local`. Its
//! log store is the stand-in under the host of Amazon S3 in the region of its binding, so the
//! node writes and reads its records as it does on the platform `nitro`. The tests send their
//! calls over a connection the node serves, as a caller does, and play the secure program of
//! a device with the device side of the protocol crate ([`Device`]).

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::Router;
use credential_enclave_protocol::attestation::local_document;
use credential_enclave_protocol::binding::Role;
use credential_enclave_protocol::command::{
    deposit_payload, off_payload, open_reply, renew_payload, seal_command, set_payload, Addressed,
    Reply as CommandReply,
};
use credential_enclave_protocol::definitions::Definitions;
use credential_enclave_protocol::encoding::Signed;
use credential_enclave_protocol::keys::AccountKeys;
use credential_enclave_protocol::log::{
    list_request, open_body, open_list_statement, read_event_name, setting_records, EventRecord,
    Family, ListBody, Setting, SettingRecord,
};
use credential_enclave_protocol::release::Trust;
use hyper::body::{Body as _, Bytes};
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::api;
use crate::clock::Clock;
use crate::egress::{Egress, OnceBody};
use crate::platform::local::{kernel_random, system_time_ms};
use crate::platform::{ConnectError, Listener, Measurement, Platform, PlatformError, Stream};
use crate::state::Node;

/// The region of the log store of a node of these tests.
pub const LOG_REGION: &str = "us-west-2";
/// The host of that log store.
pub const LOG_HOST: &str = "s3.us-west-2.amazonaws.com";
/// The name the buckets of that log store are made of.
pub const LOG_NAME: &str = "credential-log-test";
/// The AWS account that owns the buckets.
pub const LOG_ACCOUNT: &str = "000000000000";
/// The number of buckets of that log store.
pub const LOG_BUCKETS: u64 = 4;

/// Waits for a lock of the tests. A test that panicked while it held one fails by its panic.
fn held<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The definitions of the first definition release: the file `definitions/definitions.json`
/// of the repository.
pub fn definitions() -> Definitions {
    Definitions::parse(definitions_bytes()).unwrap()
}

/// The bytes of that file.
pub fn definitions_bytes() -> &'static [u8] {
    include_bytes!("../../definitions/definitions.json")
}

/// The platform of a node of these tests: the unsigned document of a development node, and
/// connections that end at the stand-in registered for their host.
#[derive(Default)]
pub struct TestPlatform {
    routes: Mutex<HashMap<String, SocketAddr>>,
    /// The host and the port of every connection the node asked for.
    connections: Mutex<Vec<(String, u16)>>,
    /// Connections the platform still refuses.
    refusals: Mutex<usize>,
    /// A pause before every connection is opened or refused.
    connect_pause: Mutex<Duration>,
}

impl TestPlatform {
    /// Sends the connections to `host` to the stand-in at `address`.
    pub fn route(&self, host: &str, address: SocketAddr) {
        held(&self.routes).insert(host.to_string(), address);
    }

    /// The host and the port of every connection the node asked for so far, in order,
    /// whether the connection was opened or not. Whoever carries the bytes of a node sees
    /// these destinations.
    pub fn connections(&self) -> Vec<(String, u16)> {
        held(&self.connections).clone()
    }

    /// Makes the next `count` calls of `connect` fail, as when the relay of the host program
    /// or the network refuses the connection.
    pub fn refuse_connections(&self, count: usize) {
        *held(&self.refusals) = count;
    }

    /// Makes every connection take `pause` to open, or to be refused.
    pub fn pause_connections(&self, pause: Duration) {
        *held(&self.connect_pause) = pause;
    }
}

impl Platform for TestPlatform {
    fn name(&self) -> &'static str {
        "local"
    }

    fn measurement(&self) -> Option<Measurement> {
        None
    }

    fn attestation(&self, binding: &[u8]) -> Result<Vec<u8>, PlatformError> {
        Ok(local_document(binding))
    }

    fn fill_random(&self, out: &mut [u8]) -> Result<(), PlatformError> {
        kernel_random(out)
    }

    fn trusted_time_ms(&self) -> Result<u64, PlatformError> {
        system_time_ms()
    }

    async fn listen(&self, _connections: usize) -> Result<Listener, PlatformError> {
        TcpListener::bind("127.0.0.1:0")
            .await
            .map(Listener::Tcp)
            .map_err(|_| PlatformError("cannot listen"))
    }

    async fn connect(&self, host: &str, port: u16) -> Result<Stream, ConnectError> {
        held(&self.connections).push((host.to_string(), port));
        let pause = *held(&self.connect_pause);
        if !pause.is_zero() {
            tokio::time::sleep(pause).await;
        }
        {
            let mut refusals = held(&self.refusals);
            if *refusals > 0 {
                *refusals -= 1;
                return Err(ConnectError::Transport(
                    "the test platform refused the connection",
                ));
            }
        }
        let address = held(&self.routes)
            .get(host)
            .copied()
            .ok_or(ConnectError::Transport("no stand-in for this host"))?;
        let stream = TcpStream::connect(address)
            .await
            .map_err(|_| ConnectError::Transport("the stand-in refused the connection"))?;
        Ok(Box::new(stream))
    }
}

/// A request a stand-in received.
#[derive(Clone, Debug)]
pub struct Seen {
    /// The TLS server name the node asked for.
    pub server_name: String,
    pub method: String,
    pub target: String,
    /// Header names in lowercase, in the order received.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Seen {
    /// The value of a header, by lowercase name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    }

    /// The header names in the order received.
    pub fn header_names(&self) -> Vec<&str> {
        self.headers.iter().map(|(name, _)| name.as_str()).collect()
    }

    /// The path of the request target.
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }

    /// The value of a parameter of the query of the request target, decoded.
    pub fn query_value(&self, key: &str) -> Option<String> {
        let query = self.target.split_once('?')?.1;
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.into_owned())
    }

    /// The body as form fields.
    pub fn form(&self) -> Vec<(String, String)> {
        url::form_urlencoded::parse(&self.body)
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect()
    }

    /// The value of a form field.
    pub fn form_value(&self, key: &str) -> Option<String> {
        self.form()
            .into_iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }
}

/// What a stand-in answers.
pub enum Reply {
    /// The raw bytes of an HTTP/1.1 response.
    Raw(Vec<u8>),
    /// The raw bytes of an HTTP/1.1 response, sent after a pause, on a connection that stays
    /// open for the next request.
    KeepAlive(Duration, Vec<u8>),
    /// The raw bytes of an HTTP/1.1 response, sent after a pause.
    Late(Duration, Vec<u8>),
    /// The raw bytes of an HTTP/1.1 response in pieces, each written and flushed after its
    /// pause. With `close`, the connection ends after the last piece; without it, the
    /// connection stays open and silent.
    Pieces(Vec<(Duration, Vec<u8>)>, bool),
    /// The raw bytes of an HTTP/1.1 response, after which the connection ends without the
    /// closing alert of TLS: what whoever carries the bytes of a connection can do to it.
    Abrupt(Vec<u8>),
    /// No answer: the connection stays open and silent.
    Hang,
}

impl Reply {
    /// A response with a JSON body and a `Content-Length`.
    pub fn json(status: u16, body: &Value) -> Reply {
        Reply::with_body(
            status,
            &[("content-type", "application/json")],
            body.to_string().as_bytes(),
        )
    }

    /// The same response, sent after `pause`.
    pub fn after(self, pause: Duration) -> Reply {
        match self {
            Reply::Raw(bytes) | Reply::Late(_, bytes) => Reply::Late(pause, bytes),
            Reply::KeepAlive(_, bytes) => Reply::KeepAlive(pause, bytes),
            Reply::Pieces(pieces, close) => Reply::Pieces(pieces, close),
            Reply::Abrupt(bytes) => Reply::Abrupt(bytes),
            Reply::Hang => Reply::Hang,
        }
    }

    /// A response under `Transfer-Encoding: chunked` with the given headers, whose body
    /// arrives in `chunks`: the head and the first chunk at once, every further chunk
    /// `pause` after the one before, and then the end of the body.
    pub fn chunked(
        status: u16,
        headers: &[(&str, &str)],
        chunks: &[&[u8]],
        pause: Duration,
    ) -> Reply {
        let mut head = format!("HTTP/1.1 {status} Status\r\n").into_bytes();
        for (name, value) in headers {
            head.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        head.extend_from_slice(b"transfer-encoding: chunked\r\n\r\n");
        let mut pieces = Vec::new();
        for (index, chunk) in chunks.iter().enumerate() {
            let mut piece = match index {
                0 => std::mem::take(&mut head),
                _ => Vec::new(),
            };
            piece.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            piece.extend_from_slice(chunk);
            piece.extend_from_slice(b"\r\n");
            let wait = match index {
                0 => Duration::ZERO,
                _ => pause,
            };
            pieces.push((wait, piece));
        }
        let mut last = head;
        last.extend_from_slice(b"0\r\n\r\n");
        pieces.push((pause, last));
        Reply::Pieces(pieces, true)
    }

    /// The same response, on a connection that stays open for the next request.
    pub fn keep_alive(self) -> Reply {
        match self {
            Reply::Raw(bytes) => Reply::KeepAlive(Duration::ZERO, bytes),
            Reply::Late(pause, bytes) | Reply::KeepAlive(pause, bytes) => {
                Reply::KeepAlive(pause, bytes)
            }
            Reply::Pieces(pieces, _) => Reply::Pieces(pieces, false),
            Reply::Abrupt(bytes) => Reply::Abrupt(bytes),
            Reply::Hang => Reply::Hang,
        }
    }

    /// A response with the given headers, a body and its `Content-Length`.
    pub fn with_body(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        let mut response = format!("HTTP/1.1 {status} Status\r\n").into_bytes();
        for (name, value) in headers {
            response.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        response.extend_from_slice(format!("content-length: {}\r\n\r\n", body.len()).as_bytes());
        response.extend_from_slice(body);
        Reply::Raw(response)
    }
}

type Handler = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

/// The requests a stand-in is answering at one moment, and the most it answered at once.
#[derive(Default)]
struct InFlight {
    now: AtomicUsize,
    most: AtomicUsize,
}

/// The connections a stand-in holds open, and the signal that ends those that wait for a
/// request.
#[derive(Default)]
struct Connections {
    open: AtomicUsize,
    closing: tokio::sync::Notify,
}

/// A stand-in: a TLS server on the loopback interface with a certificate for the given host
/// names, signed by its own certificate authority.
pub struct StandIn {
    pub address: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    in_flight: Arc<InFlight>,
    connections: Arc<Connections>,
    authority: CertificateDer<'static>,
    hosts: Vec<String>,
}

impl StandIn {
    /// Starts a stand-in for `hosts`. `handler` answers each request.
    pub async fn start(
        hosts: &[&str],
        handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    ) -> StandIn {
        let authority_key = rcgen::KeyPair::generate().unwrap();
        let mut authority_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        authority_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        authority_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "stand-in authority");
        authority_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let authority = authority_params.self_signed(&authority_key).unwrap();

        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = hosts.iter().map(|host| host.to_string()).collect();
        let mut leaf_params = rcgen::CertificateParams::new(names.clone()).unwrap();
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let leaf = leaf_params
            .signed_by(&leaf_key, &authority, &authority_key)
            .unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let in_flight = Arc::new(InFlight::default());
        let connections = Arc::new(Connections::default());
        let handler: Handler = Arc::new(handler);
        let recorded = seen.clone();
        let counted = in_flight.clone();
        let open = connections.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let handler = handler.clone();
                let recorded = recorded.clone();
                let counted = counted.clone();
                let open = open.clone();
                tokio::spawn(async move {
                    open.open.fetch_add(1, Ordering::SeqCst);
                    let _ = serve_one(acceptor, stream, handler, recorded, counted, &open).await;
                    open.open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        StandIn {
            address,
            seen,
            in_flight,
            connections,
            authority: authority.der().clone(),
            hosts: names,
        }
    }

    /// The connections the stand-in holds open at this moment.
    pub fn open_connections(&self) -> usize {
        self.connections.open.load(Ordering::SeqCst)
    }

    /// Ends every connection of the stand-in that waits for a request, from the side of the
    /// stand-in: what a server does with a connection it kept open for long enough.
    pub fn close_idle_connections(&self) {
        self.connections.closing.notify_waiters();
    }

    /// The trust roots that accept this stand-in only.
    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.authority.clone()).unwrap();
        roots
    }

    /// The requests received so far, those of the providers and those of the log store, in
    /// the order they arrived.
    pub fn seen(&self) -> Vec<Seen> {
        held(&self.seen).clone()
    }

    /// The requests received so far that did not go to the log store.
    pub fn requests(&self) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|seen| seen.server_name != LOG_HOST)
            .collect()
    }

    /// The most requests the stand-in was answering at one moment.
    pub fn most_in_flight(&self) -> usize {
        self.in_flight.most.load(Ordering::SeqCst)
    }

    /// Sends the connections of `platform` to the hosts of this stand-in here.
    pub fn route(&self, platform: &TestPlatform) {
        for host in &self.hosts {
            platform.route(host, self.address);
        }
    }
}

async fn serve_one(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    handler: Handler,
    recorded: Arc<Mutex<Vec<Seen>>>,
    in_flight: Arc<InFlight>,
    connections: &Connections,
) -> std::io::Result<()> {
    let mut tls = acceptor.accept(stream).await?;
    let server_name = tls
        .get_ref()
        .1
        .server_name()
        .unwrap_or_default()
        .to_string();
    /// Counts one request from its reading to its reply, also when the connection ends.
    struct Counted(Arc<InFlight>);
    impl Counted {
        fn start(in_flight: &Arc<InFlight>) -> Counted {
            let now = in_flight.now.fetch_add(1, Ordering::SeqCst) + 1;
            in_flight.most.fetch_max(now, Ordering::SeqCst);
            Counted(in_flight.clone())
        }
    }
    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.now.fetch_sub(1, Ordering::SeqCst);
        }
    }
    loop {
        let mut buffer = Vec::new();
        let head_end = loop {
            if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                break position + 4;
            }
            let mut chunk = [0u8; 4096];
            let read = tokio::select! {
                read = tls.read(&mut chunk) => read?,
                // No byte of a request has arrived: the connection is idle.
                _ = connections.closing.notified(), if buffer.is_empty() => {
                    tls.shutdown().await?;
                    return Ok(());
                }
            };
            if read == 0 {
                return Ok(());
            }
            buffer.extend_from_slice(&chunk[..read]);
        };
        let head = String::from_utf8_lossy(&buffer[..head_end]).to_string();
        let mut lines = head.split("\r\n");
        let mut request_line = lines.next().unwrap_or_default().split(' ');
        let method = request_line.next().unwrap_or_default().to_string();
        let target = request_line.next().unwrap_or_default().to_string();
        let headers: Vec<(String, String)> = lines
            .filter(|line| !line.is_empty())
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_string()))
            .collect();
        let length = headers
            .iter()
            .find(|(name, _)| name == "content-length")
            .and_then(|(_, value)| value.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = buffer[head_end..].to_vec();
        while body.len() < length {
            let mut chunk = vec![0u8; 65536];
            let read = tls.read(&mut chunk).await?;
            if read == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..read]);
        }
        let seen = Seen {
            server_name: server_name.clone(),
            method,
            target,
            headers,
            body,
        };
        let counted = Counted::start(&in_flight);
        held(&recorded).push(seen.clone());
        match handler(&seen) {
            Reply::Raw(bytes) => {
                tls.write_all(&bytes).await?;
                tls.shutdown().await?;
                return Ok(());
            }
            Reply::Late(pause, bytes) => {
                tokio::time::sleep(pause).await;
                tls.write_all(&bytes).await?;
                tls.shutdown().await?;
                return Ok(());
            }
            Reply::KeepAlive(pause, bytes) => {
                tokio::time::sleep(pause).await;
                tls.write_all(&bytes).await?;
                tls.flush().await?;
            }
            Reply::Pieces(pieces, close) => {
                for (pause, bytes) in pieces {
                    tokio::time::sleep(pause).await;
                    tls.write_all(&bytes).await?;
                    tls.flush().await?;
                }
                if close {
                    tls.shutdown().await?;
                } else {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                }
                return Ok(());
            }
            Reply::Abrupt(bytes) => {
                tls.write_all(&bytes).await?;
                tls.flush().await?;
                // The stream is dropped without its shutdown: no closing alert is written.
                return Ok(());
            }
            Reply::Hang => {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                return Ok(());
            }
        }
        drop(counted);
    }
}

/// How the log store stand-in answers a kind of request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// The status 200, at once.
    Confirm,
    /// The status 200, after a pause.
    Late(Duration),
    /// This status, and nothing is stored.
    Status(u16),
    /// No answer.
    Hang,
}

/// One record a node wrote to the log store stand-in.
#[derive(Clone, Debug)]
pub struct Written {
    pub bucket: String,
    /// The name of the record: the key of the object.
    pub name: String,
    /// The content of the record.
    pub body: Vec<u8>,
    /// The request that wrote it.
    pub request: Seen,
}

#[derive(Default)]
struct LogState {
    /// Every version of every object, by bucket and name.
    objects: BTreeMap<(String, String), Vec<Vec<u8>>>,
    written: Vec<Written>,
}

/// The log store stand-in: what Amazon S3 does with the two requests of a node. A `PUT` of an
/// object adds a version of it, and a `GET` of a bucket with `versions` lists the versions of
/// the objects under a prefix, in the order of their names, a page at a time.
pub struct LogStore {
    state: Mutex<LogState>,
    writes: Mutex<Mode>,
    reads: Mutex<Mode>,
    /// The entries of one page of a list.
    page: AtomicUsize,
}

impl Default for LogStore {
    fn default() -> Self {
        LogStore {
            state: Mutex::new(LogState::default()),
            writes: Mutex::new(Mode::Confirm),
            reads: Mutex::new(Mode::Confirm),
            page: AtomicUsize::new(1000),
        }
    }
}

/// Percent-encodes a name as Amazon S3 does in a list asked for with `encoding-type=url`.
fn listed(name: &str) -> String {
    let mut encoded = String::new();
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

impl LogStore {
    /// How the stand-in answers the writes from now on.
    pub fn answer_writes(&self, mode: Mode) {
        *held(&self.writes) = mode;
    }

    /// How the stand-in answers the readings of names from now on.
    pub fn answer_reads(&self, mode: Mode) {
        *held(&self.reads) = mode;
    }

    /// The most entries the stand-in puts on one page of a list.
    pub fn page_entries(&self, entries: usize) {
        self.page.store(entries, Ordering::SeqCst);
    }

    /// Every record written so far, in the order the writes arrived.
    pub fn written(&self) -> Vec<Written> {
        held(&self.state).written.clone()
    }

    /// The records written so far whose names begin with the front of `key_id`.
    pub fn written_of(&self, key_id: &str) -> Vec<Written> {
        let front = credential_enclave_protocol::log::prefix(key_id);
        self.written()
            .into_iter()
            .filter(|written| written.name.starts_with(&front))
            .collect()
    }

    /// Puts an object into the store without a request of a node: what the operator domain,
    /// which can write to the same buckets, can do.
    pub fn plant(&self, bucket: &str, name: &str, body: &[u8]) {
        held(&self.state)
            .objects
            .entry((bucket.to_string(), name.to_string()))
            .or_default()
            .push(body.to_vec());
    }

    fn paused(mode: Mode, reply: Reply) -> Reply {
        match mode {
            Mode::Late(pause) => reply.after(pause),
            _ => reply,
        }
    }

    /// Answers one request to the host of the log store.
    pub fn answer(&self, seen: &Seen) -> Reply {
        let path = seen.path().trim_start_matches('/');
        match seen.method.as_str() {
            "PUT" => {
                let mode = *held(&self.writes);
                match mode {
                    Mode::Hang => return Reply::Hang,
                    Mode::Status(status) => return Reply::with_body(status, &[], b""),
                    Mode::Confirm | Mode::Late(_) => {}
                }
                let Some((bucket, encoded)) = path.split_once('/') else {
                    return Reply::with_body(400, &[], b"");
                };
                let name: String = url::form_urlencoded::parse(
                    format!("k={}", encoded.replace('+', "%2B")).as_bytes(),
                )
                .next()
                .map(|(_, value)| value.into_owned())
                .unwrap_or_default();
                let mut state = held(&self.state);
                state
                    .objects
                    .entry((bucket.to_string(), name.clone()))
                    .or_default()
                    .push(seen.body.clone());
                state.written.push(Written {
                    bucket: bucket.to_string(),
                    name,
                    body: seen.body.clone(),
                    request: seen.clone(),
                });
                LogStore::paused(mode, Reply::with_body(200, &[], b""))
            }
            "GET" => {
                let mode = *held(&self.reads);
                match mode {
                    Mode::Hang => return Reply::Hang,
                    Mode::Status(status) => return Reply::with_body(status, &[], b""),
                    Mode::Confirm | Mode::Late(_) => {}
                }
                let prefix = seen.query_value("prefix").unwrap_or_default();
                let key_marker = seen.query_value("key-marker");
                let version_marker = seen
                    .query_value("version-id-marker")
                    .and_then(|version| version.parse::<usize>().ok());
                let most = seen
                    .query_value("max-keys")
                    .and_then(|most| most.parse::<usize>().ok())
                    .unwrap_or(1000)
                    .min(self.page.load(Ordering::SeqCst));
                let state = held(&self.state);
                // Every version of every object of the bucket under the prefix, in order.
                let entries: Vec<(&str, usize)> = state
                    .objects
                    .iter()
                    .filter(|((bucket, name), _)| bucket == path && name.starts_with(&prefix))
                    .flat_map(|((_, name), versions)| {
                        (0..versions.len()).map(move |version| (name.as_str(), version))
                    })
                    .filter(|(name, version)| match (&key_marker, version_marker) {
                        (None, _) => true,
                        (Some(marker), None) => *name > marker.as_str(),
                        (Some(marker), Some(behind)) => {
                            *name > marker.as_str()
                                || (*name == marker.as_str() && *version > behind)
                        }
                    })
                    .collect();
                let page: Vec<(&str, usize)> = entries.iter().take(most).copied().collect();
                let truncated = entries.len() > page.len();
                let mut xml = String::from(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListVersionsResult>",
                );
                xml.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
                if let (true, Some((name, version))) = (truncated, page.last()) {
                    xml.push_str(&format!(
                        "<NextKeyMarker>{}</NextKeyMarker><NextVersionIdMarker>{version}</NextVersionIdMarker>",
                        listed(name)
                    ));
                }
                for (name, version) in &page {
                    xml.push_str(&format!(
                        "<Version><Key>{}</Key><VersionId>{version}</VersionId></Version>",
                        listed(name)
                    ));
                }
                xml.push_str("</ListVersionsResult>");
                LogStore::paused(
                    mode,
                    Reply::with_body(200, &[("content-type", "application/xml")], xml.as_bytes()),
                )
            }
            _ => Reply::with_body(405, &[], b""),
        }
    }
}

/// The response of a node to a call.
#[derive(Clone, Debug)]
pub struct Answer {
    pub status: u16,
    /// Header names in lowercase.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Answer {
    /// The body as JSON.
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    /// The value of a header, by lowercase name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    }

    /// The code of a failure response.
    pub fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_string()
    }
}

/// What a test asks of the node it runs.
pub struct Setup {
    pub role: Role,
    pub slots: u64,
    /// The hosts of the providers the stand-in plays.
    pub hosts: Vec<&'static str>,
}

impl Default for Setup {
    fn default() -> Self {
        Setup {
            role: Role::Call,
            slots: 64,
            hosts: Vec::new(),
        }
    }
}

/// A node of the tests with its stand-in.
pub struct Harness {
    pub platform: Arc<TestPlatform>,
    pub node: Arc<Node>,
    pub stand_in: StandIn,
    pub log: Arc<LogStore>,
    router: Router,
}

impl Harness {
    /// A node of the call role that received its boot values and credentials for the log
    /// store, with a stand-in that plays the log store only.
    pub async fn start() -> Harness {
        Harness::start_with(Setup::default(), |_| Reply::with_body(404, &[], b"")).await
    }

    /// A node as `setup` describes it, booted and with credentials for the log store when its
    /// role takes them. `handler` answers the requests to the hosts of `setup`.
    pub async fn start_with(
        setup: Setup,
        handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    ) -> Harness {
        let harness = Harness::unbooted(&setup.hosts, handler).await;
        let booted = harness
            .post("/v4/boot", harness.boot_values(setup.role, setup.slots))
            .await;
        assert_eq!(booted.status, 200, "{}", booted.json());
        if setup.role.holds_delegations() {
            let stored = harness
                .post("/v4/log-store/credentials", harness.log_credentials())
                .await;
            assert_eq!(stored.status, 200, "{}", stored.json());
        }
        harness
    }

    /// A node that did not receive its boot values yet.
    pub async fn unbooted(
        hosts: &[&'static str],
        handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    ) -> Harness {
        let log = Arc::new(LogStore::default());
        let mut names = vec![LOG_HOST];
        names.extend_from_slice(hosts);
        let store = log.clone();
        let stand_in = StandIn::start(&names, move |seen| match seen.server_name.as_str() {
            LOG_HOST => store.answer(seen),
            _ => handler(seen),
        })
        .await;
        let platform = Arc::new(TestPlatform::default());
        stand_in.route(&platform);
        let clock = Arc::new(Clock::start(platform.as_ref()).unwrap());
        let node = Arc::new(
            Node::start(
                platform.clone(),
                clock.clone(),
                Egress::with_test_roots(clock, stand_in.roots()),
                Trust::embedded().unwrap(),
                "test",
                None,
                1024,
            )
            .unwrap(),
        );
        Harness {
            platform,
            router: api::router(node.clone()),
            node,
            stand_in,
            log,
        }
    }

    /// The boot values of a node of these tests.
    pub fn boot_values(&self, role: Role, slots: u64) -> Value {
        json!({
            "env": "local",
            "role": role.as_str(),
            "log": {"name": LOG_NAME, "region": LOG_REGION, "account": LOG_ACCOUNT, "buckets": LOG_BUCKETS},
            "slots": slots,
        })
    }

    /// Credentials for the log store that are within their time for an hour.
    pub fn log_credentials(&self) -> Value {
        json!({
            "access_key_id": "ASIATESTACCESSKEYID0",
            "secret_access_key": "test/secret+access/key/of+the/log/store",
            "session_token": "test/session+token/of+the/log/store==",
            "expires_ms": self.node.now_ms() + 3_600_000,
        })
    }

    /// Sends one request over a connection the node serves and reads the whole response.
    pub async fn send(&self, method: &str, path: &str, body: Vec<u8>) -> Answer {
        let (near, far) = tokio::io::duplex(256 * 1024);
        let router = self.router.clone();
        tokio::spawn(api::serve_connection(far, router));
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake::<_, OnceBody>(TokioIo::new(near))
                .await
                .unwrap();
        tokio::spawn(connection);
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "node")
            .header("content-length", body.len())
            .body(OnceBody::new(Bytes::from(body)))
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect();
        let mut incoming = response.into_body();
        let mut collected = Vec::new();
        while let Some(frame) =
            std::future::poll_fn(|context| std::pin::Pin::new(&mut incoming).poll_frame(context))
                .await
        {
            let Ok(frame) = frame else {
                break;
            };
            if let Ok(data) = frame.into_data() {
                collected.extend_from_slice(&data);
            }
        }
        Answer {
            status,
            headers,
            body: collected,
        }
    }

    /// A call with a JSON body.
    pub async fn post(&self, path: &str, body: Value) -> Answer {
        self.send("POST", path, body.to_string().into_bytes()).await
    }

    /// A call without a body.
    pub async fn get(&self, path: &str) -> Answer {
        self.send("GET", path, Vec::new()).await
    }

    /// `GET /v4/health`.
    pub async fn health(&self) -> Value {
        self.get("/v4/health").await.json()
    }

    /// The identifier of the node.
    pub fn node_id(&self) -> String {
        self.node.keys.node()
    }

    /// The verification material of this node, as a caller gives it to another node.
    pub async fn material(&self) -> Value {
        let attested = self.get("/v4/attestation").await.json();
        json!({"document": attested["document"]})
    }

    /// Moves the node time forward.
    pub fn advance(&self, milliseconds: u64) {
        self.node.clock.advance(milliseconds);
    }

    /// Moves the node time forward and gives the node credentials for the log store that are
    /// within their time then, as the host program does while a node runs.
    pub async fn advance_with_credentials(&self, milliseconds: u64) {
        self.advance(milliseconds);
        let stored = self
            .post("/v4/log-store/credentials", self.log_credentials())
            .await;
        assert_eq!(stored.status, 200, "{}", stored.json());
    }
}

/// The secure program of a device in these tests: the keys of an account, and the commands
/// and requests it signs with them.
pub struct Device {
    pub user_id: String,
    pub keys: AccountKeys,
}

impl Device {
    /// The device of the account `user_id` whose master key is `seed` 32 times.
    pub fn new(user_id: &str, seed: u8) -> Device {
        Device {
            user_id: user_id.to_string(),
            keys: AccountKeys::derive(&[seed; 32]),
        }
    }

    pub fn key_id(&self) -> String {
        self.keys.key_id()
    }

    /// Asks the node for a challenge, seals the command `payload` writes to it and reads the
    /// reply the node signed. `Err` is the failure response of a command the node did not
    /// reply to.
    pub async fn command(
        &self,
        harness: &Harness,
        payload: impl FnOnce(&Addressed<'_>) -> Zeroizing<Vec<u8>>,
    ) -> Result<CommandReply, Answer> {
        let envelope = self.sealed(harness, payload).await;
        self.deliver(harness, envelope).await
    }

    /// The sealed envelope of a command for the node of `harness`, with a challenge of that
    /// node.
    pub async fn sealed(
        &self,
        harness: &Harness,
        payload: impl FnOnce(&Addressed<'_>) -> Zeroizing<Vec<u8>>,
    ) -> Value {
        let challenge = harness.post("/v4/challenge", json!({})).await.json();
        let node = harness.node_id();
        let mut nonce = [0u8; 16];
        kernel_random(&mut nonce).unwrap();
        let mut seed = [0u8; 32];
        kernel_random(&mut seed).unwrap();
        let to = Addressed {
            user_id: &self.user_id,
            node: &node,
            challenge: challenge["challenge"].as_str().unwrap(),
            nonce: &nonce,
        };
        seal_command(
            &self.keys,
            &node,
            &harness.node.keys.seal_public(),
            &payload(&to),
            &seed,
        )
        .unwrap()
    }

    /// Carries a sealed command to the node, as the backend does, and opens the reply.
    pub async fn deliver(
        &self,
        harness: &Harness,
        envelope: Value,
    ) -> Result<CommandReply, Answer> {
        let answer = harness
            .post(
                "/v4/commands",
                json!({"user_id": self.user_id, "envelope": envelope}),
            )
            .await;
        if answer.status != 200 {
            return Err(answer);
        }
        let signed = Signed::from_value(&answer.json()["reply"]).unwrap();
        Ok(open_reply(&harness.node.keys.sign_public(), &signed).unwrap())
    }

    /// The set command that turns the delegation on for `days` days from the setting `seen`.
    pub async fn set(&self, harness: &Harness, seen: Option<Setting>, days: u64) -> CommandReply {
        self.command(harness, |to| {
            set_payload(&self.keys, to, seen.as_ref(), days, 7)
        })
        .await
        .unwrap()
    }

    pub async fn renew(&self, harness: &Harness) -> CommandReply {
        self.command(harness, |to| renew_payload(&self.keys, to))
            .await
            .unwrap()
    }

    pub async fn off(&self, harness: &Harness) -> CommandReply {
        self.command(harness, |to| off_payload(&self.keys, to, 7))
            .await
            .unwrap()
    }

    pub async fn deposit(&self, harness: &Harness, one_time: &Value) -> CommandReply {
        self.command(harness, |to| deposit_payload(&self.keys, to, one_time))
            .await
            .unwrap()
    }

    /// Turns the delegation of this key on at the node of `harness`: the first setting of the
    /// key, with a period of 30 days.
    pub async fn delegate(&self, harness: &Harness) -> Setting {
        let reply = self.set(harness, None, 30).await;
        assert!(reply.ok, "{}", reply.code);
        reply.setting.unwrap()
    }

    /// The list of the names of a family the node signed, as the device reads it.
    pub async fn list(&self, harness: &Harness, family: Family, after: &str) -> ListBody {
        let mut nonce = [0u8; 16];
        kernel_random(&mut nonce).unwrap();
        let request = list_request(&self.keys, &nonce, family, after, 0, 5000);
        let answer = harness
            .post(
                "/v4/log/list",
                json!({"user_id": self.user_id, "request": request}),
            )
            .await;
        assert_eq!(answer.status, 200, "{}", answer.json());
        let signed = Signed::from_value(&answer.json()["statement"]).unwrap();
        open_list_statement(&harness.node.keys.sign_public(), &signed).unwrap()
    }

    /// The setting records among the records the node wrote for this key, as the device reads
    /// them from their names.
    pub fn settings(&self, harness: &Harness) -> Vec<SettingRecord> {
        let key_id = self.key_id();
        let names: Vec<String> = harness
            .log
            .written_of(&key_id)
            .into_iter()
            .map(|written| written.name)
            .collect();
        setting_records(
            &key_id,
            &self.keys.name_key(),
            names.iter().map(String::as_str),
        )
    }

    /// The records of events the node wrote for this key: what the name of each states, and
    /// its events as the device opens them.
    pub fn events(&self, harness: &Harness) -> Vec<(EventRecord, Vec<Value>)> {
        let key_id = self.key_id();
        harness
            .log
            .written_of(&key_id)
            .into_iter()
            .filter_map(|written| {
                let record = read_event_name(&key_id, &self.keys.name_key(), &written.name)?;
                let events = open_body(self.keys.log_private(), &written.body).unwrap();
                Some((record, events))
            })
            .collect()
    }
}
