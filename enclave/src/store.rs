//! The log store: the Amazon S3 buckets a node writes its records to and reads their names
//! from.
//!
//! A node writes a record before the act it describes and acts only after the store confirmed
//! the write. The TLS connection to the store ends inside the node, so whoever carries the
//! bytes cannot answer in the place of the store. The one confirmation of a write is the
//! status 200 of the store. The node does not ask the store whether an object of that name
//! exists: the operator domain can write to the same buckets, and "this name exists" says
//! nothing about who wrote the object and how long it is kept.
//!
//! Every write names its own retention (compliance mode, [`RETENTION_DAYS`] from the node
//! time), its own encryption (`AES256`, a key Amazon S3 manages, so no key someone can delete
//! stands between a reader and the record) and the AWS account that has to own the bucket. The
//! three are values of this source and of the binding of the node: no value the node receives
//! while it runs changes them.
//!
//! The node reads the names of the records of a key with ListObjectVersions: every object
//! version and every delete marker, so a record that was overwritten or covered by a delete
//! marker stays in the list.
//!
//! The node reads one more thing of a key: the id of the latest version of its change marker,
//! with HeadObject ([`Store::marker`]). It does not learn a setting from that object. It
//! learns whether the id is the one it read before it last listed the names of the setting
//! records of the key ([`read_behind_marker`]).
//!
//! The requests are signed with AWS Signature Version 4 by temporary credentials the host
//! program gives ([`Credentials`]). They are values of the operator domain. Which bucket the
//! node writes to follows from its binding and from the `key_id`, not from the credentials.
//!
//! A key has two buckets of one number: its numbered bucket and its hashed bucket
//! ([`credential_enclave_protocol::binding::LogStore`]). The names of its records are the same
//! in both. The record of the events of a call is written to the hashed bucket. A setting
//! record is written to both buckets, as one object of one name and one content: a node of a
//! release that reads the numbered bucket alone reads it there. The names of the records of
//! a key are read from both buckets and taken together, so a record is read wherever a node
//! wrote it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use credential_enclave_protocol::log::{
    current_setting, event_name, family_prefix, is_past_until, marker_name, name_tail, notice_name,
    notice_prefix, read_notice_tail, seal_body, setting_name, setting_records, tail_time_ms,
    top_setting, Current, Family, Setting, SettingRecord,
};
use credential_enclave_protocol::secret::Secret;
use hmac::{Hmac, Mac};
use hyper::body::{Body, Bytes};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{HeaderValue, AUTHORIZATION, CONTENT_LENGTH};
use hyper::{Method, Request};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::egress::{Egress, OnceBody, PROVIDER_PORT};
use crate::limits::{MARKER_RETRY_MS, NOTICE_PENDING_MS, NOTICE_WRITE_MS};
use crate::platform::DynPlatform;
use crate::state::{lock, Boot, ChangeMarker, Node, NodeLock};

/// How long the log store keeps a record from the moment a node writes it: 365 days. Until
/// then nobody can delete the object version or shorten its retention.
pub const RETENTION_DAYS: u64 = 365;
/// The time limit of one request to the log store.
const REQUEST_LIMIT: Duration = Duration::from_secs(5);
/// The time limit of one write and of one page of names, with the request that repeats it.
const TOTAL_LIMIT: Duration = Duration::from_secs(10);
/// How long an idle connection to the log store is kept: 30 seconds.
const IDLE_MS: u64 = 30_000;
/// The entries of one page of names.
const PAGE_ENTRIES: usize = 1_000;
/// The pages of names a node reads for the setting of one key. The setting records of a key
/// are some hundreds a year and fill no page: four pages leave room for delete markers and
/// overwritten versions.
const SETTING_PAGES: usize = 4;
/// The longest body of one page of names the node reads: 8 MiB. A page of 1,000 entries of
/// names of 1,024 bytes, percent-encoded, with their versions, stays below it.
const PAGE_BYTES: usize = 8 * 1024 * 1024;
/// The longest body of the response to a write the node reads: 64 KiB. The store answers a
/// write it took with no body.
const WRITE_RESPONSE_BYTES: usize = 64 * 1024;
/// The name of the header of a response that carries the id of an object version.
const VERSION_ID: &str = "x-amz-version-id";
/// The longest id of an object version: 1,024 bytes, the longest Amazon S3 gives.
const VERSION_ID_BYTES: usize = 1_024;
/// One day in milliseconds.
const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// Longest access key identifier, in characters.
const ACCESS_KEY_ID_CHARS: usize = 128;
/// Longest secret access key, in bytes.
const SECRET_ACCESS_KEY_BYTES: usize = 256;
/// Longest session token, in bytes.
const SESSION_TOKEN_BYTES: usize = 8192;
/// The name of the header that carries the session token.
const SECURITY_TOKEN: &str = "x-amz-security-token";

/// The temporary credentials of the operator for the log store.
///
/// They are values the operator domain gave, so they are no secrets from it. The secret access
/// key and the session token are held as secrets all the same: they reach the log store and
/// appear in no response.
pub struct Credentials {
    access_key_id: String,
    secret_access_key: Secret<String>,
    session_token: Secret<String>,
    expires_ms: u64,
}

impl Credentials {
    /// Reads credentials. `None` when a value has not the form of its kind: the access key
    /// identifier is 1 to 128 letters and digits, the secret access key is 1 to 256 printable
    /// ASCII characters, and the session token is at most 8,192 printable ASCII characters
    /// (the empty string for credentials without a session).
    pub fn new(
        access_key_id: &str,
        secret_access_key: &str,
        session_token: &str,
        expires_ms: u64,
    ) -> Option<Credentials> {
        let printable = |text: &str| text.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
        let valid = (1..=ACCESS_KEY_ID_CHARS).contains(&access_key_id.len())
            && access_key_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric())
            && (1..=SECRET_ACCESS_KEY_BYTES).contains(&secret_access_key.len())
            && printable(secret_access_key)
            && session_token.len() <= SESSION_TOKEN_BYTES
            && printable(session_token);
        valid.then(|| Credentials {
            access_key_id: access_key_id.to_string(),
            secret_access_key: Secret::new(secret_access_key.to_string()),
            session_token: Secret::new(session_token.to_string()),
            expires_ms,
        })
    }

    /// The value of the `Authorization` header of AWS Signature Version 4 for a request to S3
    /// in `region`: the method, the path as it is sent, the query in its canonical form, the
    /// given headers and the session token as signed headers, and the SHA-256 of the body.
    ///
    /// `headers` are lower-case names with their values. `amz_date` is the value of the
    /// header `x-amz-date`.
    #[allow(clippy::too_many_arguments)]
    fn authorization(
        &self,
        region: &str,
        method: &str,
        path: &str,
        query: &str,
        headers: &[(&str, String)],
        payload_sha256: &str,
        amz_date: &str,
    ) -> String {
        // The signed headers, in the order of their names.
        let token = self.session_token.expose_secret();
        let mut signed: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        if !token.is_empty() {
            signed.push((SECURITY_TOKEN, token));
        }
        signed.sort_by(|left, right| left.0.cmp(right.0));
        let names = signed
            .iter()
            .map(|(name, _)| *name)
            .collect::<Vec<_>>()
            .join(";");

        // The canonical request holds the session token: it is written into one buffer of its
        // final size, which is overwritten with zeros when it is dropped.
        let size = method.len()
            + path.len()
            + query.len()
            + names.len()
            + payload_sha256.len()
            + signed
                .iter()
                .map(|(name, value)| name.len() + value.len() + 2)
                .sum::<usize>()
            + 8;
        let mut canonical = Zeroizing::new(String::with_capacity(size));
        canonical.push_str(method);
        canonical.push('\n');
        canonical.push_str(path);
        canonical.push('\n');
        canonical.push_str(query);
        canonical.push('\n');
        for (name, value) in &signed {
            canonical.push_str(name);
            canonical.push(':');
            canonical.push_str(value.trim());
            canonical.push('\n');
        }
        canonical.push('\n');
        canonical.push_str(&names);
        canonical.push('\n');
        canonical.push_str(payload_sha256);

        // The date of the scope: the first eight characters of `amz_date`, `YYYYMMDD`.
        let date = amz_date.get(..8).unwrap_or(amz_date);
        let scope = format!("{date}/{region}/s3/aws4_request");
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex(&Sha256::digest(canonical.as_bytes()))
        );

        // The signing key: a chain of HMAC-SHA256 from the secret access key.
        let secret = self.secret_access_key.expose_secret();
        let mut first = Zeroizing::new(Vec::with_capacity(4 + secret.len()));
        first.extend_from_slice(b"AWS4");
        first.extend_from_slice(secret.as_bytes());
        let mut key = hmac_sha256(&first, date.as_bytes());
        for part in [region, "s3", "aws4_request"] {
            key = hmac_sha256(key.as_slice(), part.as_bytes());
        }
        let signature = hmac_sha256(key.as_slice(), to_sign.as_bytes());
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope},SignedHeaders={names},Signature={}",
            self.access_key_id,
            hex(signature.as_slice())
        )
    }
}

#[expect(
    clippy::expect_used,
    reason = "HMAC-SHA256 takes a key of any length (a key longer than a block is hashed \
              first): no key is refused"
)]
fn hmac_sha256(key: &[u8], message: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).expect("HMAC-SHA256 takes a key of any length");
    mac.update(message);
    Zeroizing::new(mac.finalize().into_bytes().into())
}

/// Lower-case hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        for half in [byte >> 4, byte & 0x0f] {
            text.extend(char::from_digit(u32::from(half), 16));
        }
    }
    text
}

/// The parts of a time in UTC: year, month, day, hour, minute, second.
fn utc(time_ms: u64) -> [u64; 6] {
    let seconds = time_ms / 1000;
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // The date of a count of days since 1970-01-01 in the Gregorian calendar. The count is
    // moved to start at 0000-03-01, the first day after a leap day in a cycle of 400 years.
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    [year, month, day, rest / 3600, rest % 3600 / 60, rest % 60]
}

/// The value of `x-amz-date`: `YYYYMMDDTHHMMSSZ`.
fn amz_date(time_ms: u64) -> String {
    let [year, month, day, hour, minute, second] = utc(time_ms);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// The value of `x-amz-object-lock-retain-until-date`: `YYYY-MM-DDTHH:MM:SSZ`.
fn retain_until(time_ms: u64) -> String {
    let [year, month, day, hour, minute, second] = utc(time_ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// `text` with every byte percent-encoded except the unreserved characters of RFC 3986 and,
/// with `keep_slash`, `/`: the encoding of Signature Version 4 for a path and for a query.
fn uri_encoded(text: &str, keep_slash: bool) -> String {
    let mut encoded = String::with_capacity(text.len());
    for byte in text.bytes() {
        let kept = byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
            || (keep_slash && byte == b'/');
        if kept {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            for nibble in [byte >> 4, byte & 0x0f] {
                let digit = char::from_digit(u32::from(nibble), 16);
                encoded.extend(digit.map(|digit| digit.to_ascii_uppercase()));
            }
        }
    }
    encoded
}

/// The address of the log store of a development node: a store that takes the requests of
/// Amazon S3, written to in path-style with the `Host` header of the address and, when its
/// scheme is `http`, without TLS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    /// Reads an `http://host:port` or `https://host:port` origin: a scheme, a host of letters,
    /// digits, `.` and `-`, and an optional port. A path, a query, a fragment and user
    /// information are `None`.
    pub fn parse(text: &str) -> Option<Endpoint> {
        let (tls, rest) = match (text.strip_prefix("http://"), text.strip_prefix("https://")) {
            (Some(rest), _) => (false, rest),
            (_, Some(rest)) => (true, rest),
            _ => return None,
        };
        let (host, port) = match rest.split_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().ok().filter(|port| *port != 0)?),
            None => (rest, if tls { 443 } else { 80 }),
        };
        let valid_host = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'));
        valid_host.then(|| Endpoint {
            tls,
            host: host.to_string(),
            port,
        })
    }

    /// The value of the `Host` header: the host, with the port when it is not the default of
    /// the scheme.
    fn authority(&self) -> String {
        match (self.tls, self.port) {
            (true, 443) | (false, 80) => self.host.clone(),
            _ => format!("{}:{}", self.host, self.port),
        }
    }
}

/// Where the requests of a node go: the values of its binding that every request carries.
struct Target {
    /// The AWS region of the log store.
    region: String,
    /// The AWS account that has to own a bucket the node writes to and reads from.
    account: String,
    /// The address of a development node, `None` for Amazon S3 in `region`.
    endpoint: Option<Endpoint>,
    /// The idle connections the node keeps: twice its slots, because a call that uses a
    /// credential sends one write and one read at the same time.
    idle_most: usize,
}

impl Target {
    /// The host of the connection and the value of the `Host` header.
    fn host(&self) -> String {
        match &self.endpoint {
            None => format!("s3.{}.amazonaws.com", self.region),
            Some(endpoint) => endpoint.authority(),
        }
    }
}

/// What a request to the log store runs on: the platform that opens the byte pipe, the TLS
/// client and the node clock.
pub struct Link<'a> {
    pub platform: &'a dyn DynPlatform,
    pub egress: &'a Egress,
    pub clock: &'a Clock,
}

/// An idle connection to the log store, and the node time it became idle.
type IdleConnection = (SendRequest<OnceBody>, u64);

/// The log store of a node, the credentials for it and the open connections to it that carry
/// no request. One connection carries one request at a time.
#[derive(Default)]
pub struct Store {
    target: OnceLock<Target>,
    credentials: RwLock<Option<Arc<Credentials>>>,
    idle: NodeLock<Vec<IdleConnection>>,
    /// Records the node asked the store to write since it started.
    pub writes: AtomicU64,
    /// Those of them the store did not confirm.
    pub write_failures: AtomicU64,
    /// Readings of names since the node started.
    pub reads: AtomicU64,
    /// Those of them that failed.
    pub read_failures: AtomicU64,
    /// Readings of the latest version of a change marker since the node started.
    pub marker_reads: AtomicU64,
    /// Readings of a setting the node answered from the names it listed before, because the
    /// latest version of the change marker was the one it read then.
    pub marker_hits: AtomicU64,
}

/// How the names of the records of one key are read: where the reading ends before the end of
/// the names.
pub struct Bounds<'a> {
    /// Pages the node reads.
    pub pages: usize,
    /// Names the node reads.
    pub names: usize,
    /// Bytes of names the node reads.
    pub bytes: usize,
    /// True for the back part of a name that lies behind the end of the range: the reading
    /// ends in front of it.
    pub outside: &'a (dyn Fn(&str) -> bool + Sync),
    /// False for the back part of a name the reading passes over: such a name is not among
    /// the names read and takes nothing of the bounds of names and bytes.
    pub keep: &'a (dyn Fn(&str) -> bool + Sync),
}

/// The back parts of the names of a range, in byte order, each once.
#[derive(Debug, PartialEq, Eq)]
pub struct Names {
    pub names: Vec<String>,
    /// True when the node read the range to its end.
    pub complete: bool,
    /// The back part of the last name of the range the reading came to, whether it is among
    /// `names` or was passed over; the `after` of the reading when it came to none. Every
    /// name of the range up to it was read, and a reading that did not end goes on behind it.
    pub scanned: String,
}

/// One page of ListObjectVersions.
#[derive(Debug, PartialEq, Eq)]
struct Page {
    /// The `Key` of every `Version` and `DeleteMarker`, in the order of the page.
    keys: Vec<String>,
    truncated: bool,
}

/// Where a page begins.
enum Marker {
    /// At the first name of the prefix.
    Start,
    /// Behind every version of this name.
    Behind(String),
}

/// What the store answered with the status 200: the body, and the id of an object version
/// when the response names one.
struct Answered {
    body: Vec<u8>,
    version: Option<String>,
}

/// What a node read of the change marker of a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkerRead {
    /// The store answered 200 and named the latest version of the object: the SHA-256 of the
    /// id of that version.
    Version([u8; 32]),
    /// The store answered with another status, or named no version: the object does not
    /// exist, a delete marker covers it, or the credentials of the node may not read it.
    Absent,
    /// No answer of the store within the time limit of a request and its repetition.
    Unread,
}

/// How one request to the store ended without what it was sent for.
enum Failed {
    /// The connection failed, the response did not come within the time limit, or the store
    /// answered 5xx or 429: the request is sent once more over a new connection.
    Repeat,
    /// Another status, or a request that cannot be built: it is not sent again.
    End,
}

impl Store {
    /// Names the log store of this node: the region and the account of its binding, the
    /// address of a development node, and the slots of the node. Set once, at boot.
    pub fn open(&self, region: &str, account: &str, endpoint: Option<Endpoint>, slots: usize) {
        let _ = self.target.set(Target {
            region: region.to_string(),
            account: account.to_string(),
            endpoint,
            idle_most: slots.saturating_mul(2),
        });
    }

    /// Takes the credentials in the place of those the node held.
    pub fn set_credentials(&self, credentials: Credentials) {
        *self
            .credentials
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(credentials));
    }

    /// The credentials, when the node holds some whose time has not passed at `now_ms`.
    fn credentials(&self, now_ms: u64) -> Option<Arc<Credentials>> {
        self.credentials
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|credentials| now_ms < credentials.expires_ms)
    }

    /// When the credentials of the node expire, 0 when it holds none within their time.
    pub fn credentials_expires_ms(&self, now_ms: u64) -> u64 {
        self.credentials(now_ms)
            .map_or(0, |credentials| credentials.expires_ms)
    }

    /// The most recently used idle connection that is open and within its idle time, once it
    /// is ready for a request.
    async fn take_idle(&self, now_ms: u64) -> Option<SendRequest<OnceBody>> {
        loop {
            let (mut sender, since_ms) = lock(&self.idle).pop()?;
            let carries = !sender.is_closed() && now_ms < since_ms.saturating_add(IDLE_MS);
            if carries && sender.ready().await.is_ok() {
                return Some(sender);
            }
        }
    }

    /// Keeps a connection whose response has ended at `now_ms`, while the node keeps fewer
    /// than twice its slots.
    fn keep_idle(&self, sender: SendRequest<OnceBody>, now_ms: u64) {
        let most = self.target.get().map_or(0, |target| target.idle_most);
        let mut connections = lock(&self.idle);
        connections.retain(|(sender, since_ms)| !sender.is_closed() && now_ms < since_ms + IDLE_MS);
        if connections.len() < most {
            connections.push((sender, now_ms));
        }
    }

    /// Ends every idle connection whose idle time passed at `now_ms`. The connections leave
    /// the list inside its lock and end after the lock is free.
    pub fn end_idle(&self, now_ms: u64) {
        let mut connections = lock(&self.idle);
        let (kept, ended): (Vec<IdleConnection>, Vec<IdleConnection>) =
            std::mem::take(&mut *connections)
                .into_iter()
                .partition(|(sender, since_ms)| {
                    !sender.is_closed() && now_ms < since_ms.saturating_add(IDLE_MS)
                });
        *connections = kept;
        drop(connections);
        drop(ended);
    }

    /// Sends one request to the store and returns the body of its response when the store
    /// answered with the status 200: the one function of the node that sends a request to the
    /// log store. The first attempt goes over an idle connection when there is one. `build`
    /// writes the request anew for every attempt: the date and the signature are those of the
    /// attempt.
    async fn send_to_log_store(
        &self,
        link: &Link<'_>,
        target: &Target,
        first: bool,
        build: &(dyn Fn(u64) -> Option<Request<OnceBody>> + Sync),
        body_limit: usize,
    ) -> Result<Answered, Failed> {
        let attempt = async {
            let idle = match first {
                true => self.take_idle(link.clock.now_ms()).await,
                false => None,
            };
            let mut sender = match idle {
                Some(sender) => sender,
                None => {
                    let opened = match &target.endpoint {
                        None => {
                            link.egress
                                .open_log_store(
                                    link.platform,
                                    &target.host(),
                                    PROVIDER_PORT,
                                    true,
                                    REQUEST_LIMIT,
                                )
                                .await
                        }
                        Some(endpoint) => {
                            link.egress
                                .open_log_store(
                                    link.platform,
                                    &endpoint.host,
                                    endpoint.port,
                                    endpoint.tls,
                                    REQUEST_LIMIT,
                                )
                                .await
                        }
                    };
                    opened.map_err(|_| Failed::Repeat)?
                }
            };
            let request = build(link.clock.now_ms()).ok_or(Failed::End)?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| Failed::Repeat)?;
            let status = response.status();
            let version = response
                .headers()
                .get(VERSION_ID)
                .and_then(|id| id.to_str().ok())
                .filter(|id| !id.is_empty() && id.len() <= VERSION_ID_BYTES)
                .map(str::to_string);
            let mut body = response.into_body();
            let mut collected = Vec::new();
            loop {
                let frame = std::future::poll_fn(|context| {
                    std::pin::Pin::new(&mut body).poll_frame(context)
                })
                .await;
                match frame {
                    None => break,
                    Some(Err(_)) => return Err(Failed::Repeat),
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            if collected.len() + data.len() > body_limit {
                                return Err(Failed::End);
                            }
                            collected.extend_from_slice(&data);
                        }
                    }
                }
            }
            self.keep_idle(sender, link.clock.now_ms());
            match status.as_u16() {
                200 => Ok(Answered {
                    body: collected,
                    version,
                }),
                429 | 500..=599 => Err(Failed::Repeat),
                _ => Err(Failed::End),
            }
        };
        match tokio::time::timeout(REQUEST_LIMIT, attempt).await {
            Ok(outcome) => outcome,
            Err(_) => Err(Failed::Repeat),
        }
    }

    /// One request with the request that repeats it: a request whose connection failed, whose
    /// response did not come within five seconds, or that the store answered with 5xx or 429
    /// is sent once more over a new connection. Both end within ten seconds.
    async fn answered(
        &self,
        link: &Link<'_>,
        target: &Target,
        build: &(dyn Fn(u64) -> Option<Request<OnceBody>> + Sync),
        body_limit: usize,
    ) -> Result<Answered, Failed> {
        let attempts = async {
            match self
                .send_to_log_store(link, target, true, build, body_limit)
                .await
            {
                Err(Failed::Repeat) => {
                    self.send_to_log_store(link, target, false, build, body_limit)
                        .await
                }
                ended => ended,
            }
        };
        match tokio::time::timeout(TOTAL_LIMIT, attempts).await {
            Ok(ended) => ended,
            Err(_) => Err(Failed::Repeat),
        }
    }

    /// The body of the response to one request with the request that repeats it, when the
    /// store answered 200.
    async fn confirmed(
        &self,
        link: &Link<'_>,
        target: &Target,
        build: &(dyn Fn(u64) -> Option<Request<OnceBody>> + Sync),
        body_limit: usize,
    ) -> Option<Vec<u8>> {
        self.answered(link, target, build, body_limit)
            .await
            .ok()
            .map(|answered| answered.body)
    }

    /// Writes one record to the store and returns whether the store confirmed the write.
    /// Every write of the node to the log store is this function or [`Store::put_dated`],
    /// which it calls.
    ///
    /// What leaves is the content of a record, sealed to the log public key of its key, under
    /// its name in `bucket`, or no content under the name of a notice or of a change marker.
    /// The request names the retention of the object in compliance mode, its encryption and
    /// the account that has to own the bucket. It carries no condition on an object that
    /// exists: a second write of the same record adds a version of the same object with the
    /// same content.
    ///
    /// A node without credentials within their time writes nothing. A record whose write was
    /// not confirmed is not kept to be written afterwards.
    pub async fn put(&self, link: &Link<'_>, bucket: &str, name: &str, body: Bytes) -> bool {
        self.put_dated(link, bucket, name, body, u64::MAX).await
    }

    /// Writes one record as [`Store::put`] does, and builds no request of that write at a
    /// node time after `latest_ms`: the date of every request that carries the record is
    /// `latest_ms` at the latest. A write the node could not send by then is not confirmed.
    pub async fn put_dated(
        &self,
        link: &Link<'_>,
        bucket: &str,
        name: &str,
        body: Bytes,
        latest_ms: u64,
    ) -> bool {
        self.writes.fetch_add(1, Ordering::Relaxed);
        let confirmed = match (self.target.get(), self.credentials(link.clock.now_ms())) {
            (Some(target), Some(credentials)) => {
                let build = |now_ms: u64| match now_ms > latest_ms {
                    true => None,
                    false => put_request(target, &credentials, bucket, name, &body, now_ms),
                };
                self.confirmed(link, target, &build, WRITE_RESPONSE_BYTES)
                    .await
                    .is_some()
            }
            _ => false,
        };
        if !confirmed {
            self.write_failures.fetch_add(1, Ordering::Relaxed);
        }
        confirmed
    }

    /// Reads which version of the object `name` in `bucket` is the latest one, with
    /// HeadObject: the one request of the node that reads an object and not a list of names.
    /// The node reads no content with it.
    ///
    /// The answer says which version the store held as the latest one when it answered, and
    /// nothing else: whoever can write to the bucket can add a version and can cover the
    /// object with a delete marker. A node therefore learns no setting from it. It compares
    /// the id with the one it read before ([`read_behind_marker`]).
    pub async fn marker(&self, link: &Link<'_>, bucket: &str, name: &str) -> MarkerRead {
        self.marker_reads.fetch_add(1, Ordering::Relaxed);
        let (Some(target), Some(credentials)) =
            (self.target.get(), self.credentials(link.clock.now_ms()))
        else {
            return MarkerRead::Unread;
        };
        let build = |now_ms: u64| head_request(target, &credentials, bucket, name, now_ms);
        match self
            .answered(link, target, &build, WRITE_RESPONSE_BYTES)
            .await
        {
            Ok(Answered {
                version: Some(version),
                ..
            }) => MarkerRead::Version(Sha256::digest(version.as_bytes()).into()),
            Ok(_) | Err(Failed::End) => MarkerRead::Absent,
            Err(Failed::Repeat) => MarkerRead::Unread,
        }
    }

    /// Reads the names in `bucket` that begin with `front`, from behind the name `front` and
    /// `after` (from the first name when `after` is empty), and returns their back parts: the
    /// names without `front`. `None` when a page could not be read.
    ///
    /// The reading ends at the end of the names, in front of the first name `bounds.outside`
    /// says lies behind the range, and, as an incomplete reading, at the bounds of pages,
    /// names and bytes.
    ///
    /// A page that does not end the names is followed by the page behind its last name, and
    /// not by the page behind its last version: the versions of one name fill no second page.
    /// Whoever can write to the bucket can put any number of versions under one name.
    pub async fn names(
        &self,
        link: &Link<'_>,
        bucket: &str,
        front: &str,
        after: &str,
        bounds: &Bounds<'_>,
    ) -> Option<Names> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let names = self.read_names(link, bucket, front, after, bounds).await;
        if names.is_none() {
            self.read_failures.fetch_add(1, Ordering::Relaxed);
        }
        names
    }

    async fn read_names(
        &self,
        link: &Link<'_>,
        bucket: &str,
        front: &str,
        after: &str,
        bounds: &Bounds<'_>,
    ) -> Option<Names> {
        let target = self.target.get()?;
        let mut names: Vec<String> = Vec::new();
        let mut bytes = 0usize;
        let mut scanned = after.to_string();
        let mut marker = match after.is_empty() {
            true => Marker::Start,
            false => Marker::Behind(format!("{front}{after}")),
        };
        for _ in 0..bounds.pages {
            let credentials = self.credentials(link.clock.now_ms())?;
            let build =
                |now_ms: u64| list_request(target, &credentials, bucket, front, &marker, now_ms);
            let body = self.confirmed(link, target, &build, PAGE_BYTES).await?;
            let page = parse_page(&body)?;
            for key in &page.keys {
                let Some(back) = key.strip_prefix(front) else {
                    continue;
                };
                // The versions of one name follow each other: a name is looked at once.
                if back <= scanned.as_str() {
                    continue;
                }
                if (bounds.outside)(back) {
                    return Some(Names {
                        names,
                        complete: true,
                        scanned,
                    });
                }
                if !(bounds.keep)(back) {
                    scanned = back.to_string();
                    continue;
                }
                if names.len() >= bounds.names || bytes > bounds.bytes {
                    return Some(Names {
                        names,
                        complete: false,
                        scanned,
                    });
                }
                bytes = bytes.saturating_add(back.len());
                names.push(back.to_string());
                scanned = back.to_string();
            }
            if !page.truncated {
                return Some(Names {
                    names,
                    complete: true,
                    scanned,
                });
            }
            // The next page begins behind every version of the last name of this page.
            marker = Marker::Behind(page.keys.last()?.clone());
        }
        Some(Names {
            names,
            complete: false,
            scanned,
        })
    }
}

/// The request that writes one record: `PUT` of its content under its name in its bucket.
fn put_request(
    target: &Target,
    credentials: &Credentials,
    bucket: &str,
    name: &str,
    body: &Bytes,
    now_ms: u64,
) -> Option<Request<OnceBody>> {
    let path = format!("/{bucket}/{}", uri_encoded(name, true));
    let digest = Sha256::digest(body);
    let payload_sha256 = hex(&digest);
    let amz_date = amz_date(now_ms);
    // The headers of the request, in the order of their names. All of them are signed.
    let headers = [
        ("content-type", "application/octet-stream".to_string()),
        ("host", target.host()),
        ("x-amz-checksum-sha256", STANDARD.encode(digest)),
        ("x-amz-content-sha256", payload_sha256.clone()),
        ("x-amz-date", amz_date.clone()),
        ("x-amz-expected-bucket-owner", target.account.clone()),
        ("x-amz-object-lock-mode", "COMPLIANCE".to_string()),
        (
            "x-amz-object-lock-retain-until-date",
            retain_until(now_ms.saturating_add(RETENTION_DAYS * DAY_MS)),
        ),
        ("x-amz-server-side-encryption", "AES256".to_string()),
    ];
    let authorization = credentials.authorization(
        &target.region,
        "PUT",
        &path,
        "",
        &headers,
        &payload_sha256,
        &amz_date,
    );
    let builder = Request::builder()
        .method(Method::PUT)
        .uri(path)
        .header(CONTENT_LENGTH, body.len());
    signed_request(builder, credentials, &headers, &authorization, body.clone())
}

/// The request that reads which version of the object `name` in `bucket` is the latest one.
fn head_request(
    target: &Target,
    credentials: &Credentials,
    bucket: &str,
    name: &str,
    now_ms: u64,
) -> Option<Request<OnceBody>> {
    let path = format!("/{bucket}/{}", uri_encoded(name, true));
    let payload_sha256 = hex(&Sha256::digest(b""));
    let amz_date = amz_date(now_ms);
    let headers = [
        ("host", target.host()),
        ("x-amz-content-sha256", payload_sha256.clone()),
        ("x-amz-date", amz_date.clone()),
        ("x-amz-expected-bucket-owner", target.account.clone()),
    ];
    let authorization = credentials.authorization(
        &target.region,
        "HEAD",
        &path,
        "",
        &headers,
        &payload_sha256,
        &amz_date,
    );
    let builder = Request::builder().method(Method::HEAD).uri(path);
    signed_request(builder, credentials, &headers, &authorization, Bytes::new())
}

/// The request that reads one page of the names in `bucket` that begin with `front`.
fn list_request(
    target: &Target,
    credentials: &Credentials,
    bucket: &str,
    front: &str,
    marker: &Marker,
    now_ms: u64,
) -> Option<Request<OnceBody>> {
    let path = format!("/{bucket}");
    // The query in its canonical form: the parameters in the order of their names.
    let mut query = String::from("encoding-type=url");
    match marker {
        Marker::Start => {}
        Marker::Behind(key) => {
            query.push_str("&key-marker=");
            query.push_str(&uri_encoded(key, false));
        }
    }
    query.push_str(&format!(
        "&max-keys={PAGE_ENTRIES}&prefix={}",
        uri_encoded(front, false)
    ));
    query.push_str("&versions=");
    let payload_sha256 = hex(&Sha256::digest(b""));
    let amz_date = amz_date(now_ms);
    let headers = [
        ("host", target.host()),
        ("x-amz-content-sha256", payload_sha256.clone()),
        ("x-amz-date", amz_date.clone()),
        ("x-amz-expected-bucket-owner", target.account.clone()),
    ];
    let authorization = credentials.authorization(
        &target.region,
        "GET",
        &path,
        &query,
        &headers,
        &payload_sha256,
        &amz_date,
    );
    let builder = Request::builder()
        .method(Method::GET)
        .uri(format!("{path}?{query}"));
    signed_request(builder, credentials, &headers, &authorization, Bytes::new())
}

/// The request with its signed headers, the session token and the signature.
fn signed_request(
    mut builder: hyper::http::request::Builder,
    credentials: &Credentials,
    headers: &[(&str, String)],
    authorization: &str,
    body: Bytes,
) -> Option<Request<OnceBody>> {
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    let token = credentials.session_token.expose_secret();
    if !token.is_empty() {
        let mut value = HeaderValue::from_str(token).ok()?;
        value.set_sensitive(true);
        builder = builder.header(SECURITY_TOKEN, value);
    }
    builder
        .header(AUTHORIZATION, authorization)
        .body(OnceBody::new(body))
        .ok()
}

/// The text between `<name>` and `</name>` at the start of `xml`, and what follows it.
fn element<'a>(xml: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
    let rest = xml
        .strip_prefix('<')?
        .strip_prefix(name)?
        .strip_prefix('>')?;
    let close = format!("</{name}>");
    let end = rest.find(&close)?;
    let (text, behind) = rest.split_at_checked(end)?;
    Some((text, behind.strip_prefix(close.as_str())?))
}

/// The first element `name` of `xml`: its text.
fn first_element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let start = xml.find(&open)?;
    element(xml.split_at_checked(start)?.1, name).map(|(text, _)| text)
}

/// The text of an XML element with its character references read: the five named references
/// and the numbered ones.
fn unescaped(text: &str) -> Option<String> {
    let mut read = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        let (plain, reference) = rest.split_at_checked(start)?;
        read.push_str(plain);
        let end = reference.find(';')?;
        let (name, behind) = reference.split_at_checked(end)?;
        let character = match name.strip_prefix('&')? {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            numbered => {
                let code = match numbered.strip_prefix("#x") {
                    Some(digits) => u32::from_str_radix(digits, 16).ok()?,
                    None => numbered.strip_prefix('#')?.parse::<u32>().ok()?,
                };
                char::from_u32(code)?
            }
        };
        read.push(character);
        rest = behind.strip_prefix(';')?;
    }
    read.push_str(rest);
    Some(read)
}

/// `text` with its percent-encoding read once. The store encodes the names of a page that
/// was asked for with `encoding-type=url`.
fn percent_decoded(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while let Some((byte, behind)) = rest.split_first() {
        match byte {
            b'%' => {
                let (digits, behind) = behind.split_at_checked(2)?;
                let digits = std::str::from_utf8(digits).ok()?;
                decoded.push(u8::from_str_radix(digits, 16).ok()?);
                rest = behind;
            }
            b'+' => {
                decoded.push(b' ');
                rest = behind;
            }
            _ => {
                decoded.push(*byte);
                rest = behind;
            }
        }
    }
    String::from_utf8(decoded).ok()
}

/// Reads one page of ListObjectVersions: the `Key` of every `Version` and `DeleteMarker` in
/// the order of the page, and whether the page is the last one. `None` for a body that is not
/// such a page.
fn parse_page(body: &[u8]) -> Option<Page> {
    let xml = std::str::from_utf8(body).ok()?;
    let truncated = match first_element(xml, "IsTruncated")?.trim() {
        "true" => true,
        "false" => false,
        _ => return None,
    };
    let mut keys = Vec::new();
    let mut rest = xml;
    loop {
        let version = rest.find("<Version>").map(|at| (at, "Version"));
        let marker = rest.find("<DeleteMarker>").map(|at| (at, "DeleteMarker"));
        let (at, name) = match (version, marker) {
            (Some(version), Some(marker)) => {
                if version.0 < marker.0 {
                    version
                } else {
                    marker
                }
            }
            (Some(found), None) | (None, Some(found)) => found,
            (None, None) => break,
        };
        let (entry, behind) = element(rest.split_at_checked(at)?.1, name)?;
        let key = first_element(entry, "Key")?;
        keys.push(percent_decoded(&unescaped(key)?)?);
        rest = behind;
    }
    Some(Page { keys, truncated })
}

/// What a node read of the setting of a key: every setting record of the key, of its two
/// buckets taken together, and the node time of the reading.
pub struct SettingRead {
    pub records: Vec<SettingRecord>,
    /// Those of the records the hashed bucket of the key holds.
    pub hashed: Vec<SettingRecord>,
    /// Those of the records the numbered bucket of the key holds.
    pub numbered: Vec<SettingRecord>,
    /// Whether the node read both buckets of the key. A reading of the hashed bucket alone
    /// holds the records of that bucket.
    pub both: bool,
    pub now_ms: u64,
}

/// Buckets of a key: those a setting record is written to, or those that hold no record of a
/// setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Buckets {
    pub hashed: bool,
    pub numbered: bool,
}

impl Buckets {
    /// The two buckets of a key.
    pub const BOTH: Buckets = Buckets {
        hashed: true,
        numbered: true,
    };

    /// The hashed bucket of a key alone.
    pub const HASHED: Buckets = Buckets {
        hashed: true,
        numbered: false,
    };

    /// Neither bucket of a key.
    pub const NEITHER: Buckets = Buckets {
        hashed: false,
        numbered: false,
    };

    /// True for neither of the two.
    pub fn is_empty(&self) -> bool {
        !self.hashed && !self.numbered
    }
}

impl SettingRead {
    /// The setting of the delegation of the key at the time of the reading, `None` for a key
    /// without a setting record: its delegation is treated as off.
    pub fn current(&self) -> Option<Current> {
        current_setting(&self.records, self.now_ms)
    }

    /// The delegation period of a setting read as `on`, `None` for every other reading.
    pub fn on_days(&self) -> Option<u64> {
        self.current()
            .filter(|current| current.setting.on)
            .map(|current| u64::from(current.setting.days))
    }

    /// True when the node read both buckets of the key and the setting that comes first among
    /// the records of both is the one that comes first among the records of the hashed bucket.
    /// The hashed bucket states the setting of the key by itself then, and it goes on doing
    /// so: every node writes a setting record to the hashed bucket.
    pub fn hashed_suffices(&self) -> bool {
        self.both && top_setting(&self.records) == top_setting(&self.hashed)
    }

    /// The buckets of the key that hold no record that states `setting`.
    ///
    /// A setting record is written to both buckets, and one of the two writes can fail: the
    /// command that wrote it fails then, and the record stands in one bucket. A node that
    /// reads the other bucket alone does not read it. So a command that finds the setting of
    /// a key stated in one bucket only writes it to the other.
    pub fn lacking(&self, setting: &Setting) -> Buckets {
        let states =
            |records: &[SettingRecord]| records.iter().any(|record| record.setting == *setting);
        Buckets {
            hashed: !states(&self.hashed),
            numbered: !states(&self.numbered),
        }
    }
}

/// The names of one range of one key, read from its two buckets, as the names of one reading:
/// in byte order, each once.
///
/// A reading that did not come to the end of the range read every name up to its `scanned`.
/// So the names of both readings up to the earlier such name are every name of the range up
/// to it, and the reading taken together goes on behind it. The bounds of names and bytes
/// hold for the names taken together.
fn merged(first: Names, second: Names, bounds: &Bounds<'_>) -> Names {
    let limit: Option<String> = match (first.complete, second.complete) {
        (true, true) => None,
        (false, true) => Some(first.scanned.clone()),
        (true, false) => Some(second.scanned.clone()),
        (false, false) => Some(first.scanned.clone().min(second.scanned.clone())),
    };
    let mut all: Vec<&String> = first
        .names
        .iter()
        .chain(second.names.iter())
        .filter(|name| limit.as_ref().is_none_or(|limit| *name <= limit))
        .collect();
    all.sort();
    all.dedup();
    let mut names: Vec<String> = Vec::new();
    let mut bytes = 0usize;
    for name in all {
        if names.len() >= bounds.names || bytes > bounds.bytes {
            if let Some(scanned) = names.last().cloned() {
                return Names {
                    names,
                    complete: false,
                    scanned,
                };
            }
        }
        bytes = bytes.saturating_add(name.len());
        names.push(name.clone());
    }
    let scanned = match &limit {
        Some(limit) => limit.clone(),
        None => first.scanned.max(second.scanned),
    };
    Names {
        names,
        complete: limit.is_none(),
        scanned,
    }
}

fn link(node: &Node) -> Link<'_> {
    Link {
        platform: node.platform.as_ref(),
        egress: &node.egress,
        clock: &node.clock,
    }
}

/// Reads the setting of the delegation of `key_id` from the log store: the names of its
/// setting records in the buckets `from`, up to four pages of each, of which the node takes
/// those of the form of such a name whose tag matches under `name_key`. `None` when the names
/// of one of the buckets could not be read to their end: a node that could not read the
/// setting uses no credential.
///
/// The node reads the setting before every use of a delegation and keeps no reading between
/// two calls: a node that did not receive the command that turned a delegation off would use
/// that delegation for as long as it kept an earlier reading.
///
/// `from` is both buckets of the key, or the hashed bucket alone for a call whose delegation
/// says that the hashed bucket states the setting of its key by itself
/// ([`SettingRead::hashed_suffices`]). A command and a transfer read both.
pub async fn read_setting(
    node: &Node,
    boot: &Boot,
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    from: Buckets,
) -> Option<SettingRead> {
    list_settings(node, boot, key_id, name_key, from)
        .await
        .map(|(read, _)| read)
}

/// The reading of [`read_setting`], and beside it the names the hashed bucket of the key
/// holds under the front of its setting records, as the store listed them.
async fn list_settings(
    node: &Node,
    boot: &Boot,
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    from: Buckets,
) -> Option<(SettingRead, Vec<String>)> {
    let hashed_bucket = boot.binding.log.hashed_bucket_of(key_id);
    let numbered_bucket = boot.binding.log.numbered_bucket_of(key_id);
    let front = family_prefix(key_id, Family::Settings);
    let bounds = Bounds {
        pages: SETTING_PAGES,
        names: usize::MAX,
        bytes: usize::MAX,
        outside: &|_| false,
        keep: &|_| true,
    };
    let link = link(node);
    let numbered = async {
        match from.numbered {
            true => {
                node.store
                    .names(&link, &numbered_bucket, &front, "", &bounds)
                    .await
            }
            false => Some(Names {
                names: Vec::new(),
                complete: true,
                scanned: String::new(),
            }),
        }
    };
    let (hashed, numbered) = tokio::join!(
        node.store.names(&link, &hashed_bucket, &front, "", &bounds),
        numbered,
    );
    let (hashed, numbered) = (hashed?, numbered?);
    if !hashed.complete || !numbered.complete {
        return None;
    }
    let whole = |read: &Names| -> Vec<String> {
        read.names
            .iter()
            .map(|back| format!("{front}{back}"))
            .collect()
    };
    let hashed = whole(&hashed);
    let numbered = whole(&numbered);
    let both = hashed.iter().chain(numbered.iter()).map(String::as_str);
    let read = SettingRead {
        records: setting_records(key_id, name_key, both),
        hashed: setting_records(key_id, name_key, hashed.iter().map(String::as_str)),
        numbered: setting_records(key_id, name_key, numbered.iter().map(String::as_str)),
        both: from.numbered,
        now_ms: node.now_ms(),
    };
    Some((read, hashed))
}

/// What a node read of the setting of a key before a use of its delegation or for a renew
/// command: the setting, and what the delegation keeps of the change marker from then on.
pub struct Observed {
    /// The setting of the delegation of the key at the time of the reading, `None` for a key
    /// without a setting record.
    pub current: Option<Current>,
    /// Whether the hashed bucket of the key states that setting by itself
    /// ([`SettingRead::hashed_suffices`]).
    pub hashed_suffices: bool,
    /// The buckets of the key that hold no record of the setting that comes first
    /// ([`SettingRead::lacking`]), when the node read both: neither for a key without a
    /// setting record, and neither for a reading that did not list both buckets.
    pub lacking: Buckets,
    /// What the delegation of the key keeps of the change marker.
    pub marker: Noted,
    /// Whether the node listed the names of the setting records of the key for this reading.
    /// False for a reading it answered from the record it kept with a version of the change
    /// marker: that record says nothing of a setting a node without the marking rule recorded
    /// since.
    pub listed: bool,
}

impl Observed {
    /// The delegation period of a setting read as `on`, `None` for every other reading.
    pub fn on_days(&self) -> Option<u64> {
        self.current
            .filter(|current| current.setting.on)
            .map(|current| u64::from(current.setting.days))
    }

    /// The reading of the names `read`, which keeps what the delegation holds of the change
    /// marker as `marker` says.
    fn of(read: &SettingRead, marker: Noted) -> Observed {
        let current = read.current();
        Observed {
            current,
            hashed_suffices: read.hashed_suffices(),
            lacking: match top_setting(&read.records) {
                Some(top) if read.both => read.lacking(&top),
                _ => Buckets::NEITHER,
            },
            marker,
            listed: true,
        }
    }
}

/// What a reading changes of the change marker a delegation keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Noted {
    /// Nothing: the delegation keeps what it kept.
    Same,
    /// The node does not read the change marker of the key before this node time: the object
    /// does not exist or cannot be read, or the names the node listed behind its latest
    /// version do not let the node keep that version.
    Absent { until_ms: u64 },
    /// The node listed the names of the setting records of the key behind this version of the
    /// change marker and keeps it: `top` is the record that states the setting that comes
    /// first, with the latest time of the records of that setting, and `None` for a key
    /// without a setting record.
    Version {
        version: [u8; 32],
        top: Option<SettingRecord>,
    },
}

/// Reads the setting of the delegation of `key_id` for a delegation whose device stated that
/// every node of its account marks a change of a setting ([`crate::state::Delegation`]): the
/// node reads the latest version of the change marker of the key and, when it is the version
/// the delegation keeps, answers from the names it listed behind that version. `None` when the
/// node had to list the names and could not read them to their end.
///
/// `kept` is what the delegation keeps of the change marker, and `from` the buckets a reading
/// that does not go by the change marker lists ([`read_setting`]).
///
/// The reading by the change marker:
///
/// 1. `HEAD` of the change marker in the hashed bucket. The node reads it before every use of
///    the delegation, as it lists the names before every use of a delegation without this
///    statement: it keeps no answer of the store between two uses.
/// 2. The store names a version, the delegation keeps that version, and the node time is
///    before the time the delegation keeps it until: the setting is the one of the kept
///    record, judged at the node time of this reading, so a setting `on` whose record passed
///    364 days is `off` here as well.
/// 3. The store names another version, or the delegation keeps none: once the store answered,
///    the node lists the names of the setting records in both buckets and the names of the
///    notices in the hashed bucket. It keeps the version of step 1 when it read all three to
///    their end, the hashed bucket states the setting by itself, each bucket holds a record of
///    the setting that comes first, and no notice waits for its record ([`notices_wait`]).
///    Otherwise it keeps none and does not read the change marker again for
///    [`MARKER_RETRY_MS`].
/// 4. The store names no version (the object does not exist, a delete marker covers it, or
///    the node may not read it): the node lists the names as a delegation without the
///    statement does, and does not read the change marker again for [`MARKER_RETRY_MS`].
///
/// Why step 2 misses no setting a node of the marking rule 1 answered `ok` for. Such a node
/// writes, in this order and each only after the store confirmed the one before, the notice of
/// the record, a version of the change marker, and the record. A version of the change marker
/// is kept in compliance mode for 365 days like a record, and the bucket cannot stop keeping
/// versions, so once that version is stored every later `HEAD` names it or a version stored
/// after it: whoever can write to the bucket can add versions and delete those it added, and
/// cannot make a version stored before it the latest again. A delete marker on the object
/// leaves no version for `HEAD` to name. So a `HEAD` that begins after the record was stored
/// names either a version the delegation does not keep, or a version it kept in step 3 behind
/// the version of that record. In the second case the lists of step 3 began after the notice
/// was stored and held it: the node kept the version only because the list of the hashed
/// bucket held the record as well, or because the notice was older than
/// [`NOTICE_PENDING_MS`], and a record its node took as written is in a list sent that long
/// after the time in its name ([`notices_wait`]). A set command or an off command that finds
/// its setting recorded writes a version of the change marker behind its reading and no
/// record: a version kept behind that one was kept by lists that began after that reading,
/// and they hold the records that reading found.
///
/// A kept version is used until the deadline the delegation had when the node kept it, which
/// is 30 days later at the most. Until then the node does not read a record a node of a
/// release without the marking rule wrote: such a node adds no version to the change marker.
/// That is as long as a node that lists the hashed bucket alone goes without reading a
/// record such a release wrote to the numbered bucket alone when no renew command reaches
/// it, and a device that confirms a change by the answer of a node of the marking rule
/// alone does not depend on it.
pub async fn read_behind_marker(
    node: &Node,
    boot: &Boot,
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    kept: &ChangeMarker,
    from: Buckets,
) -> Option<Observed> {
    let now_ms = node.now_ms();
    if let ChangeMarker::Absent { until_ms } = kept {
        if now_ms < *until_ms {
            return read_listed(node, boot, key_id, name_key, from, Noted::Same).await;
        }
    }
    let later = Noted::Absent {
        until_ms: now_ms.saturating_add(MARKER_RETRY_MS),
    };
    let link = link(node);
    let hashed_bucket = boot.binding.log.hashed_bucket_of(key_id);
    // 1
    let version = match node
        .store
        .marker(&link, &hashed_bucket, &marker_name(key_id))
        .await
    {
        MarkerRead::Version(version) => version,
        // 4
        MarkerRead::Absent => {
            return read_listed(node, boot, key_id, name_key, from, later).await;
        }
        MarkerRead::Unread => {
            return read_listed(node, boot, key_id, name_key, from, Noted::Same).await;
        }
    };
    // 2
    if let ChangeMarker::Version {
        version: held,
        top,
        until_ms,
    } = *kept
    {
        let now_ms = node.now_ms();
        if held == version && now_ms < until_ms {
            node.store.marker_hits.fetch_add(1, Ordering::Relaxed);
            return Some(Observed {
                current: top.and_then(|top| current_setting(&[top], now_ms)),
                hashed_suffices: true,
                lacking: Buckets::NEITHER,
                marker: Noted::Same,
                listed: false,
            });
        }
    }
    // 3: both lists begin after the store named the version.
    let began_ms = node.now_ms();
    let (settings, waiting) = tokio::join!(
        list_settings(node, boot, key_id, name_key, Buckets::BOTH),
        notices_wait(node, boot, key_id, name_key, began_ms),
    );
    let (read, hashed_names) = settings?;
    let top = top_setting(&read.records);
    let stated = match top {
        Some(top) => read.hashed_suffices() && read.lacking(&top).is_empty(),
        None => true,
    };
    let announced = waiting.is_some_and(|notices| {
        notices
            .iter()
            .all(|notice| hashed_names.iter().any(|name| name == notice))
    });
    let marker = match stated && announced {
        true => Noted::Version {
            version,
            top: top.and_then(|top| {
                read.records
                    .iter()
                    .filter(|record| record.setting == top)
                    .max_by_key(|record| record.time_ms)
                    .copied()
            }),
        },
        false => later,
    };
    Some(Observed::of(&read, marker))
}

/// The reading of [`read_setting`] as what a use of a delegation reads, with what the
/// delegation keeps of the change marker from then on.
async fn read_listed(
    node: &Node,
    boot: &Boot,
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    from: Buckets,
    marker: Noted,
) -> Option<Observed> {
    read_setting(node, boot, key_id, name_key, from)
        .await
        .map(|read| Observed::of(&read, marker))
}

/// The reading of a delegation whose device made no statement about the other nodes of its
/// account: the names of the setting records in the buckets `from`, as [`read_setting`] reads
/// them. The delegation keeps nothing of the change marker.
pub async fn read_names_alone(
    node: &Node,
    boot: &Boot,
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    from: Buckets,
) -> Option<Observed> {
    read_listed(node, boot, key_id, name_key, from, Noted::Same).await
}

/// The names of the setting records of the key whose notices the hashed bucket holds and that
/// may still be on their way to the store: every notice whose name carries the tag of the key
/// and whose record was named less than [`NOTICE_PENDING_MS`] before `began_ms`, the node time
/// before this reading was sent. `None` when the names of the notices could not be read to
/// the end of that range.
///
/// Why an older notice waits for no record a node took as written. The node that wrote the
/// notice dates no request that carries its record to the hashed bucket more than
/// [`NOTICE_WRITE_MS`] after the time in the name of the record, and it takes the record as
/// written only when the store answered within the ten seconds of that write. Amazon S3 takes
/// a request only while its own clock is within 15 minutes of the date of the request. So a
/// record its node took as written was stored no later than 16 minutes and 10 seconds after
/// the time in its name, by the clock of the store. The same rule holds for the requests of
/// the lists of this reading, which this node dates `began_ms` or later: the store answered
/// them no earlier than 15 minutes before `began_ms`, by its clock. A record whose name is
/// older than [`NOTICE_PENDING_MS`] by the clock of this node, and that its node took as
/// written, was therefore stored before the store answered the list of the setting records,
/// and that list holds it. Neither clock of a node has to be right for this: both are held
/// against the clock of the store.
///
/// A record its node did not take as written may be stored later than that, when whoever
/// carries the bytes of the node holds them back. No command answered `ok` for such a record:
/// the node that sent it failed the command, and a device does not take the setting as
/// confirmed ([`write_setting`]).
///
/// The tag in the name of a notice is the tag of the setting record it announces: an object
/// whose name carries no tag of the key is the notice of no record, whoever wrote it.
async fn notices_wait(
    node: &Node,
    boot: &Boot,
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    began_ms: u64,
) -> Option<Vec<String>> {
    let since_ms = began_ms.saturating_sub(NOTICE_PENDING_MS);
    let bounds = Bounds {
        pages: SETTING_PAGES,
        names: usize::MAX,
        bytes: usize::MAX,
        // The names begin with the notice that was named last: the range ends at the first
        // name older than `since_ms`.
        outside: &|tail| is_past_until(tail, since_ms),
        keep: &|_| true,
    };
    let bucket = boot.binding.log.hashed_bucket_of(key_id);
    let read = node
        .store
        .names(&link(node), &bucket, &notice_prefix(key_id), "", &bounds)
        .await?;
    if !read.complete {
        return None;
    }
    let front = family_prefix(key_id, Family::Settings);
    Some(
        read.names
            .iter()
            .filter(|tail| read_notice_tail(key_id, name_key, tail).is_some())
            .map(|tail| format!("{front}{tail}"))
            .collect(),
    )
}

/// Reads the names of one family of the key `key_id` for a device, from behind the name with
/// the back part `after`, within `bounds`: the names of its two buckets, taken together.
/// `None` when a page of one of the buckets could not be read.
pub async fn read_names(
    node: &Node,
    boot: &Boot,
    key_id: &str,
    family: Family,
    after: &str,
    bounds: &Bounds<'_>,
) -> Option<Names> {
    let hashed_bucket = boot.binding.log.hashed_bucket_of(key_id);
    let numbered_bucket = boot.binding.log.numbered_bucket_of(key_id);
    let front = family_prefix(key_id, family);
    let link = link(node);
    let (hashed, numbered) = tokio::join!(
        node.store
            .names(&link, &hashed_bucket, &front, after, bounds),
        node.store
            .names(&link, &numbered_bucket, &front, after, bounds),
    );
    Some(merged(hashed?, numbered?, bounds))
}

/// Writes the record of `events` of one call to the hashed bucket of the key and returns its
/// name once the store confirmed it. The content is sealed to the log decryption public key of
/// the key, and the name carries the tag only a holder of the log name key computes. `None`
/// when the store did not confirm the write: the call does not act.
pub async fn write_events(
    node: &Node,
    boot: &Boot,
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    log_pk: &[u8; 32],
    events: &[Value],
) -> Option<String> {
    let mut kinds: Vec<(&str, usize)> = Vec::new();
    for event in events {
        let kind = event.get("t").and_then(Value::as_str)?;
        match kinds.iter_mut().find(|(known, _)| *known == kind) {
            Some((_, count)) => *count += 1,
            None => kinds.push((kind, 1)),
        }
    }
    let body = seal_body(log_pk, events, &node.random().ok()?).ok()?;
    let name = event_name(key_id, name_key, node.now_ms(), &kinds, &body).ok()?;
    let bucket = boot.binding.log.hashed_bucket_of(key_id);
    node.store
        .put(&link(node), &bucket, &name, Bytes::from(body))
        .await
        .then_some(name)
}

/// The record that states `setting` for the key at the node time: its name and its content.
/// `cause` is `set`, `off` or `renew`.
fn setting_record(
    node: &Node,
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    log_pk: &[u8; 32],
    setting: &Setting,
    cause: &str,
) -> Option<(String, Bytes)> {
    let time_ms = node.now_ms();
    let event = serde_json::json!({
        "t": "setting",
        "time_ms": time_ms,
        "gen": setting.gen,
        "state": setting.state(),
        "days": setting.days,
        "cause": cause,
    });
    let body = seal_body(log_pk, &[event], &node.random().ok()?).ok()?;
    let name = setting_name(key_id, name_key, time_ms, setting, &body).ok()?;
    Some((name, Bytes::from(body)))
}

/// Writes a new version of the change marker of the key to its hashed bucket and returns
/// whether the store confirmed it. The object has no content: what a reader takes of it is
/// the id of its latest version ([`read_behind_marker`]).
pub async fn mark(node: &Node, boot: &Boot, key_id: &str) -> bool {
    let bucket = boot.binding.log.hashed_bucket_of(key_id);
    node.store
        .put(&link(node), &bucket, &marker_name(key_id), Bytes::new())
        .await
}

/// Writes the record that states `setting` for the key to the buckets `to`, as one object of
/// one name and one content, behind a new version of the change marker of the key, and returns
/// whether the store confirmed every write. `cause` is `set`, `off` or `renew`.
///
/// A record a command makes is written to both buckets of the key: a node of a release that
/// reads the numbered bucket alone reads it there, and a reader of the hashed bucket alone
/// reads it there. The hashed bucket comes first, and the numbered bucket gets the record
/// only once the hashed bucket confirmed it. So no record this function makes stands in the
/// numbered bucket alone: whoever reads the hashed bucket alone misses none of them. A record
/// one of the two buckets did not confirm is no record the command wrote: the command fails,
/// and the device sends it again. A command that finds the setting of a key stated in one
/// bucket only writes one more record of it to the other ([`SettingRead::lacking`]).
///
/// The marking rule 1 (`credential_enclave_protocol::MARK`). Before the record goes to the
/// hashed bucket, the node writes the notice of the record and then a new version of the
/// change marker to that bucket, each only after the store confirmed the one before, and no
/// request that carries the record to the hashed bucket is dated more than
/// [`NOTICE_WRITE_MS`] after the time in the name of the record ([`Store::put_dated`]). A
/// node that reads the change marker instead of the names ([`read_behind_marker`]) relies on
/// this order and on this limit. A call with `to` that names no hashed bucket (the numbered
/// bucket alone, or neither) writes the new version of the change marker and no notice: the
/// command that calls it answers `ok` for a setting that was recorded before, and a node that
/// reads the change marker lists the names again behind this version.
#[allow(clippy::too_many_arguments)]
pub async fn write_setting(
    node: &Node,
    boot: &Boot,
    key_id: &str,
    name_key: &Secret<[u8; 32]>,
    log_pk: &[u8; 32],
    setting: &Setting,
    cause: &str,
    to: Buckets,
) -> bool {
    if !to.hashed {
        if !mark(node, boot, key_id).await {
            return false;
        }
        if !to.numbered {
            return true;
        }
    }
    let Some((name, body)) = setting_record(node, key_id, name_key, log_pk, setting, cause) else {
        return false;
    };
    let link = link(node);
    if to.hashed {
        let bucket = boot.binding.log.hashed_bucket_of(key_id);
        let (Some(notice), Some(named_ms)) = (
            notice_name(key_id, &name),
            name_tail(key_id, Family::Settings, &name).and_then(tail_time_ms),
        ) else {
            return false;
        };
        let latest_ms = named_ms.saturating_add(NOTICE_WRITE_MS);
        if !node.store.put(&link, &bucket, &notice, Bytes::new()).await
            || !mark(node, boot, key_id).await
            || !node
                .store
                .put_dated(&link, &bucket, &name, body.clone(), latest_ms)
                .await
        {
            return false;
        }
    }
    if to.numbered {
        let bucket = boot.binding.log.numbered_bucket_of(key_id);
        if !node.store.put(&link, &bucket, &name, body).await {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(names: &[&str], complete: bool, scanned: &str) -> Names {
        Names {
            names: names.iter().map(|name| name.to_string()).collect(),
            complete,
            scanned: scanned.to_string(),
        }
    }

    fn within(names: usize) -> Bounds<'static> {
        Bounds {
            pages: 8,
            names,
            bytes: usize::MAX,
            outside: &|_| false,
            keep: &|_| true,
        }
    }

    #[test]
    fn the_names_of_the_two_buckets_of_a_key_are_one_list() {
        let all = within(usize::MAX);
        // Both readings came to the end of the range: every name, in byte order, each once.
        assert_eq!(
            merged(
                read(&["b", "d"], true, "d"),
                read(&["a", "b", "c"], true, "c"),
                &all
            ),
            read(&["a", "b", "c", "d"], true, "d")
        );
        // A bucket without a name of the range: the reading of the other.
        assert_eq!(
            merged(read(&[], true, ""), read(&["a"], true, "a"), &all),
            read(&["a"], true, "a")
        );
        assert_eq!(
            merged(read(&[], true, "k"), read(&[], true, "k"), &all),
            read(&[], true, "k")
        );
        // One reading did not come to the end: it read every name up to the one it came to,
        // so the list holds the names of both up to that name and goes on behind it.
        assert_eq!(
            merged(
                read(&["b", "d"], false, "d"),
                read(&["a", "c", "e", "f"], true, "f"),
                &all
            ),
            read(&["a", "b", "c", "d"], false, "d")
        );
        // Neither came to the end: up to the earlier of the two names.
        assert_eq!(
            merged(
                read(&["b", "d"], false, "d"),
                read(&["a", "c"], false, "c"),
                &all
            ),
            read(&["a", "b", "c"], false, "c")
        );
        // A reading that passed over every name it came to holds no name and still says how
        // far it read.
        assert_eq!(
            merged(read(&[], false, "m"), read(&["a", "z"], true, "z"), &all),
            read(&["a"], false, "m")
        );
        // The bound of names holds for the names taken together: the list ends at the last
        // name it holds.
        assert_eq!(
            merged(
                read(&["a", "c"], true, "c"),
                read(&["b", "d"], true, "d"),
                &within(3)
            ),
            read(&["a", "b", "c"], false, "c")
        );
    }

    #[test]
    fn dates_have_the_forms_of_the_two_headers() {
        // 2026-11-28T21:04:05Z.
        let time_ms = 1_795_899_845_000;
        assert_eq!(amz_date(time_ms), "20261128T210405Z");
        assert_eq!(retain_until(time_ms), "2026-11-28T21:04:05Z");
        // A leap day and the first day of a year.
        assert_eq!(amz_date(1_709_164_800_000), "20240229T000000Z");
        assert_eq!(amz_date(1_735_689_600_000), "20250101T000000Z");
        assert_eq!(
            retain_until(time_ms + RETENTION_DAYS * DAY_MS),
            "2027-11-28T21:04:05Z"
        );
    }

    #[test]
    fn the_signature_matches_the_example_of_the_aws_documentation() {
        // "Signature Calculations for the Authorization Header: Transferring Payload in a
        // Single Chunk", the example `GET /?lifecycle` of the Amazon S3 API reference.
        let credentials = Credentials::new(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "",
            u64::MAX,
        )
        .unwrap();
        let empty = hex(&Sha256::digest(b""));
        let authorization = credentials.authorization(
            "us-east-1",
            "GET",
            "/",
            "lifecycle=",
            &[
                ("host", "examplebucket.s3.amazonaws.com".to_string()),
                ("x-amz-content-sha256", empty.clone()),
                ("x-amz-date", "20130524T000000Z".to_string()),
            ],
            &empty,
            "20130524T000000Z",
        );
        assert_eq!(
            authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,\
             SignedHeaders=host;x-amz-content-sha256;x-amz-date,\
             Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
        );
    }

    #[test]
    fn credentials_have_the_form_of_their_kind() {
        assert!(Credentials::new("AKIA1", "secret/+=", "", 1).is_some());
        assert!(Credentials::new("", "secret", "", 1).is_none());
        assert!(Credentials::new("AKIA-1", "secret", "", 1).is_none());
        assert!(Credentials::new("AKIA1", "", "", 1).is_none());
        assert!(Credentials::new("AKIA1", "sec ret", "", 1).is_none());
        assert!(Credentials::new("AKIA1", "secret", "to\nken", 1).is_none());
        assert!(Credentials::new("AKIA1", "secret", &"t".repeat(8193), 1).is_none());
    }

    #[test]
    fn an_endpoint_is_an_origin_without_a_path() {
        assert_eq!(
            Endpoint::parse("http://log-store.character.svc:7070"),
            Some(Endpoint {
                tls: false,
                host: "log-store.character.svc".to_string(),
                port: 7070
            })
        );
        assert_eq!(Endpoint::parse("https://store.test").unwrap().port, 443);
        assert_eq!(
            Endpoint::parse("http://127.0.0.1:9000")
                .unwrap()
                .authority(),
            "127.0.0.1:9000"
        );
        for text in [
            "store.test",
            "http://",
            "http://a/b",
            "http://a:0",
            "ftp://a",
            "http://u@a",
        ] {
            assert_eq!(Endpoint::parse(text), None, "{text}");
        }
    }

    #[test]
    fn a_page_gives_the_keys_of_versions_and_delete_markers_in_its_order() {
        let body = br#"<?xml version="1.0" encoding="UTF-8"?>
<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>log-0001</Name><Prefix>28bd/e/</Prefix><KeyMarker></KeyMarker><VersionIdMarker></VersionIdMarker><NextKeyMarker>28bd/e/8205.b%7Ec</NextKeyMarker><NextVersionIdMarker>v.3&amp;x</NextVersionIdMarker><MaxKeys>1000</MaxKeys><EncodingType>url</EncodingType><IsTruncated>true</IsTruncated><Version><Key>28bd/e/8204.a</Key><VersionId>v1</VersionId><IsLatest>false</IsLatest><Owner><ID>1</ID></Owner></Version><DeleteMarker><Key>28bd/e/8204.a</Key><VersionId>v2</VersionId><IsLatest>true</IsLatest></DeleteMarker><Version><Key>28bd/e/8205.b%7Ec</Key><VersionId>v3</VersionId></Version></ListVersionsResult>"#;
        assert_eq!(
            parse_page(body),
            Some(Page {
                keys: vec![
                    "28bd/e/8204.a".to_string(),
                    "28bd/e/8204.a".to_string(),
                    "28bd/e/8205.b~c".to_string()
                ],
                truncated: true,
            })
        );
        let last = b"<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>";
        assert_eq!(
            parse_page(last),
            Some(Page {
                keys: Vec::new(),
                truncated: false,
            })
        );
        // A body that is no page of names is not read as an empty one.
        assert_eq!(
            parse_page(b"<Error><Code>AccessDenied</Code></Error>"),
            None
        );
        assert_eq!(
            parse_page(b"<IsTruncated>false</IsTruncated><Version><Key>a"),
            None
        );
        assert_eq!(parse_page(&[0xff, 0xfe]), None);
    }

    #[test]
    fn the_request_of_a_write_names_its_retention_its_encryption_and_the_owner_of_the_bucket() {
        let target = Target {
            region: "us-west-2".to_string(),
            account: "553424001018".to_string(),
            endpoint: None,
            idle_most: 2,
        };
        let credentials = Credentials::new("AKIA1", "secret", "session", u64::MAX).unwrap();
        let name = "28bd/e/8205444472000.provider_request-3~token_refresh-1.Iw2D.8kVy";
        let request = put_request(
            &target,
            &credentials,
            "log-0001",
            name,
            &Bytes::from_static(b"body"),
            1_795_899_845_000,
        )
        .unwrap();
        assert_eq!(request.method(), Method::PUT);
        assert_eq!(request.uri().to_string(), format!("/log-0001/{name}"));
        let header = |name: &str| request.headers()[name].to_str().unwrap().to_string();
        assert_eq!(header("host"), "s3.us-west-2.amazonaws.com");
        assert_eq!(header("content-type"), "application/octet-stream");
        assert_eq!(header("x-amz-object-lock-mode"), "COMPLIANCE");
        assert_eq!(
            header("x-amz-object-lock-retain-until-date"),
            "2027-11-28T21:04:05Z"
        );
        assert_eq!(header("x-amz-server-side-encryption"), "AES256");
        assert_eq!(header("x-amz-expected-bucket-owner"), "553424001018");
        assert_eq!(header("x-amz-date"), "20261128T210405Z");
        assert_eq!(
            header("x-amz-checksum-sha256"),
            STANDARD.encode(Sha256::digest(b"body"))
        );
        assert_eq!(
            header("x-amz-content-sha256"),
            hex(&Sha256::digest(b"body"))
        );
        assert!(request.headers()[SECURITY_TOKEN].is_sensitive());
        assert!(!request.headers().contains_key("if-none-match"));
        let authorization = header("authorization");
        assert!(authorization.contains(
            "SignedHeaders=content-type;host;x-amz-checksum-sha256;x-amz-content-sha256;\
             x-amz-date;x-amz-expected-bucket-owner;x-amz-object-lock-mode;\
             x-amz-object-lock-retain-until-date;x-amz-security-token;\
             x-amz-server-side-encryption,"
        ));
    }

    #[test]
    fn the_request_of_a_page_asks_for_every_version_behind_a_marker() {
        let target = Target {
            region: "us-west-2".to_string(),
            account: "553424001018".to_string(),
            endpoint: Endpoint::parse("http://store.test:7070"),
            idle_most: 2,
        };
        let credentials = Credentials::new("AKIA1", "secret", "", u64::MAX).unwrap();
        let uri = |marker: &Marker| {
            let request =
                list_request(&target, &credentials, "log-0001", "28bd/s/", marker, 0).unwrap();
            assert_eq!(request.headers()["host"], "store.test:7070");
            assert_eq!(
                request.headers()["x-amz-expected-bucket-owner"],
                "553424001018"
            );
            assert!(!request.headers().contains_key(SECURITY_TOKEN));
            request.uri().to_string()
        };
        assert_eq!(
            uri(&Marker::Start),
            "/log-0001?encoding-type=url&max-keys=1000&prefix=28bd%2Fs%2F&versions="
        );
        assert_eq!(
            uri(&Marker::Behind("28bd/s/82.a".to_string())),
            "/log-0001?encoding-type=url&key-marker=28bd%2Fs%2F82.a&max-keys=1000\
             &prefix=28bd%2Fs%2F&versions="
        );
    }
}
