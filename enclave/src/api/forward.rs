//! `POST /v4/forward`: one request to a provider with the credential of a record.
//!
//! The request goes to an address the definition of the provider of the record allows and to
//! no other, and its record is stored, and the setting of the key is read, before it leaves.
//! The node does not judge the life of a token and refreshes nothing: the response of the
//! provider, a 401 included, goes back as it is, after the check of the response
//! (`crate::response_check`). A response that holds the credential of its request, and one
//! the node cannot search, does not leave the node.
//!
//! The response has one of two forms, and the caller chooses. Without `stream` it is a frame:
//! the node reads the whole body of the provider into memory, checks the response as a whole
//! and answers with the meta and the body. With `"stream": true` it is a stream: the head of
//! the provider response first, and its body in parts while it arrives, each part after the
//! search.
//!
//! The functions that check a request and send it are shared with `POST /v4/forward/batch`.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Request, State};
use axum::http::HeaderValue;
use axum::response::Response;
use credential_enclave_protocol::definitions::{Definition, Inject, Target};
use credential_enclave_protocol::encoding::hex;
use credential_enclave_protocol::limits::BODY_BYTES;
use credential_enclave_protocol::record::Record;
use credential_enclave_protocol::secret::Secret;
use credential_enclave_protocol::ProtocolError;
use hyper::body::Bytes;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use super::definitions::{definition_of, provider_event, release_of};
use super::responses::{frame_response, stream_response, ForwardMeta, StreamElement, StreamEnd};
use super::{provider_of, record_of, respond_use, ApiError, FrameRequest, JsonBody, Use};
use crate::egress::{self, EgressError, Exchange, OutboundBody, OutboundHeader, OutboundRequest};
use crate::frame;
use crate::limits::Reservation;
use crate::oauth::{
    record_kinds, Credential, OauthPlaintext, OauthRecord, TOKEN_RECORD_SHARE_BYTES,
};
use crate::response_check::{self, check_memory_bound, CheckedResponse, StreamCheck};
use crate::state::{DefinitionRelease, Node};

/// The methods `forward` sends.
const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/// Caller headers the node drops: the credential header is the node's, `Accept-Encoding` is
/// set by the node, and most of the rest describe the connection or the framing of the body.
///
/// `Range` and `If-Range` are dropped because the node asks for the whole of a response: the
/// search for the credential reads what one response holds. Of a response that held the
/// credential, two parts that are asked for one by one would each pass the search. A provider
/// that honours a range answers the request without one with the whole representation, and a
/// body of any length is handed on as a stream.
///
/// `Accept-Charset` is dropped because the search reads the bytes of a response: under
/// another character encoding the bytes of a credential are not the bytes the search looks
/// for. An `Accept` header that names another character encoding than UTF-8 asks for the
/// same, and its call is refused.
const DROPPED_HEADERS: [&str; 16] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "accept-encoding",
    "range",
    "if-range",
    "accept-charset",
];

/// Caller headers that ask a provider to treat a request as one of another method than the
/// method it is sent with. A call that carries one is refused: the record of the request names
/// its method, and the request that leaves is of that method.
const REFUSED_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

const TIMEOUT_DEFAULT_MS: u64 = 30_000;
const TIMEOUT_MIN_MS: u64 = 1_000;
/// The longest time limit of a call that answers with a frame.
pub const TIMEOUT_MAX_MS: u64 = 120_000;
/// The longest time limit of a call that answers with a stream: a stream takes as long as
/// its caller takes to read it.
pub const STREAM_TIMEOUT_MAX_MS: u64 = 600_000;
/// The elements of a stream the task that reads the provider keeps ready for the response
/// body: two parts, each a length prefix and its bytes.
const STREAM_ELEMENTS: usize = 4;
/// What a call takes of the body memory at a time while it reads a response body: 1 MiB.
const BODY_STEP_BYTES: usize = 1024 * 1024;

pub async fn forward(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = forwarded(&node, request).await;
    respond_use(&node, outcome)
}

/// The `timeout_ms` of a call: 1,000 to `longest`, 30,000 when absent.
pub fn timeout_of(meta: &JsonBody, longest: u64) -> Result<Duration, ApiError> {
    let timeout_ms = match meta.get("timeout_ms") {
        None => TIMEOUT_DEFAULT_MS,
        Some(value) => value
            .as_u64()
            .filter(|timeout| (TIMEOUT_MIN_MS..=longest).contains(timeout))
            .ok_or_else(|| ApiError::invalid("timeout_ms is missing or invalid"))?,
    };
    Ok(Duration::from_millis(timeout_ms))
}

/// The failure of a request to a provider that did not bring a response the node hands on.
/// A request that could not be written, and one whose connection was not opened, left no byte
/// outside the node.
pub fn failure_of(error: EgressError) -> ApiError {
    match error {
        EgressError::Invalid => ProtocolError::NotAllowed.into(),
        EgressError::Unconnected => ProtocolError::ProviderUnreachable.into(),
        EgressError::Unreachable => ApiError::from(ProtocolError::ProviderUnreachable).used(),
        EgressError::TooLarge => ApiError::from(ProtocolError::TooLarge).used(),
        // A body under a coding the node does not remove is not searched and not handed on.
        EgressError::Coded => ApiError::from(ProtocolError::ResponseWithheld).used(),
    }
}

/// A header name as it is compared: in lower case, with `-` for every `_`. Some servers read
/// the two characters as one.
fn header_key(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// True when `text`, the value of an `Accept` header, names no character encoding but UTF-8:
/// wherever the word `charset` stands in it, in any case of its letters, it is the parameter
/// `charset=utf-8` (also written `utf8`), with or without quotes and blanks.
///
/// A node searches the bytes of a response for a credential. Under another character encoding
/// the bytes of a credential are not the bytes the node searches for.
fn names_no_other_charset(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let mut rest = lower.as_str();
    while let Some((_, behind)) = rest.split_once("charset") {
        let behind = behind.trim_start_matches([' ', '\t']);
        let Some(stated) = behind.strip_prefix('=') else {
            return false;
        };
        let stated = stated.trim_start_matches([' ', '\t']);
        let stated = stated.strip_prefix('"').unwrap_or(stated);
        let end = stated
            .find(|character: char| {
                !(character.is_ascii_alphanumeric() || "-_".contains(character))
            })
            .unwrap_or(stated.len());
        let Some((named, behind)) = stated.split_at_checked(end) else {
            return false;
        };
        if !matches!(named, "utf-8" | "utf8") {
            return false;
        }
        rest = behind;
    }
    true
}

/// Reads the headers of a request object: an array of `[name, value]` pairs under `headers`.
/// A name that is not a token and a value with a control character are `invalid_request`. A
/// header of [`REFUSED_HEADERS`] is `not_allowed`, and so is an `Accept` header that names
/// another character encoding than UTF-8. The headers of [`DROPPED_HEADERS`] and the header
/// the node writes the credential into are dropped. A name is compared in lower case with
/// `-` for every `_`: some servers read the two characters as one.
fn caller_headers(request: &Value, rule: &Inject) -> Result<Vec<OutboundHeader>, ApiError> {
    let invalid = || ApiError::invalid("headers is missing or invalid");
    let Some(value) = request.get("headers").filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let pairs = value.as_array().ok_or_else(invalid)?;
    let mut headers = Vec::with_capacity(pairs.len());
    for pair in pairs {
        let (name, value) = match pair.as_array().map(Vec::as_slice) {
            Some([name, value]) => (
                name.as_str().ok_or_else(invalid)?,
                value.as_str().ok_or_else(invalid)?,
            ),
            _ => return Err(invalid()),
        };
        if !egress::is_token(name)
            || value.chars().any(char::is_control)
            || HeaderValue::from_bytes(value.as_bytes()).is_err()
        {
            return Err(invalid());
        }
        let key = header_key(name);
        if REFUSED_HEADERS.contains(&key.as_str())
            || (key == "accept" && !names_no_other_charset(value))
        {
            return Err(ProtocolError::NotAllowed.into());
        }
        if DROPPED_HEADERS.contains(&key.as_str()) || key == header_key(&rule.header) {
            continue;
        }
        headers.push(OutboundHeader::plain(name, value));
    }
    Ok(headers)
}

/// A request object (`method`, `url`, `headers`) with its body, after the checks of its form:
/// the method, the address check of the definition, and the headers of the caller.
pub struct Checked<'a> {
    definition: &'a Definition,
    method: String,
    target: Target,
    rule: &'a Inject,
    headers: Vec<OutboundHeader>,
    body: Bytes,
}

impl<'a> Checked<'a> {
    /// Checks one request against the definition of the provider of its record. A method the
    /// node does not send and an address the definition does not allow are `not_allowed`.
    pub fn read(
        request: &Value,
        body: Bytes,
        definition: &'a Definition,
    ) -> Result<Checked<'a>, ApiError> {
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::invalid("method is missing or invalid"))?;
        let address = request
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::invalid("url is missing or invalid"))?;
        if !METHODS.contains(&method) {
            return Err(ProtocolError::NotAllowed.into());
        }
        let target = definition.check_address(address)?;
        let rule = definition
            .inject_rule(target.host())
            .ok_or(ProtocolError::NotAllowed)?;
        let headers = caller_headers(request, rule)?;
        Ok(Checked {
            definition,
            method: method.to_string(),
            target,
            rule,
            headers,
            body,
        })
    }

    /// The event `provider_request` of this request: where it goes, and the size and the
    /// SHA-256 of its body.
    pub fn event(
        &self,
        record: &Record,
        release: &DefinitionRelease,
        context: &str,
        now_ms: u64,
    ) -> Value {
        provider_event(
            "provider_request",
            now_ms,
            Some(&record.id),
            context,
            self.definition,
            json!({
                "provider": record.provider,
                "definitions": release.release,
                "definitions_sha256": release.sha256,
                "method": self.method,
                "host": self.target.host(),
                "path": self.target.path(),
                "query": self.target.query(),
                "body_bytes": self.body.len(),
                "body_sha256": hex(&Sha256::digest(&self.body)),
            }),
        )
    }

    /// The credential of this request: the token of `plaintext` under the rule of its host.
    /// A plaintext without one, and a token above what a node handles, are `record_invalid`.
    pub fn credential(&self, plaintext: &OauthPlaintext) -> Result<Credential, ApiError> {
        Ok(plaintext
            .credential(self.rule)
            .map_err(ProtocolError::from)?)
    }

    /// The request as it leaves, and the token its response is searched for. The headers are
    /// the credential header, `Accept-Encoding: identity` (the node searches the response and
    /// decodes no content coding), then the headers of the caller.
    pub fn outbound(self, credential: Credential) -> (OutboundRequest, Secret<String>) {
        let (header_value, token) = credential.into_parts();
        let mut headers = Vec::with_capacity(2 + self.headers.len());
        headers.push(OutboundHeader::secret(&self.rule.header, header_value));
        headers.push(OutboundHeader::plain("accept-encoding", "identity"));
        headers.extend(self.headers);
        let outbound = OutboundRequest::new(
            self.target.destination(),
            &self.method,
            headers,
            OutboundBody::Plain(self.body),
        );
        (outbound, token)
    }
}

/// Sends one request and reads its whole response, up to `deadline`, and checks the response
/// for the credential of the request. The body is read under the body memory of the node,
/// taken 1 MiB at a time for the account `user_id`. Returns the response and the share of
/// the body memory its body holds.
///
/// `turn` is held while the response is searched: a call that sends several requests
/// searches one response at a time, under the one share it took for the search.
pub async fn exchange(
    node: &Node,
    user_id: &str,
    outbound: OutboundRequest,
    token: Secret<String>,
    deadline: Instant,
    turn: &tokio::sync::Mutex<()>,
) -> Result<(CheckedResponse, Reservation), ApiError> {
    let budget = deadline.saturating_duration_since(Instant::now());
    let call = async {
        let mut exchange = node
            .egress
            .send_to_provider(
                node.platform.as_ref(),
                Some(user_id),
                outbound,
                node.now_ms(),
                budget,
            )
            .await
            .map_err(failure_of)?;
        if exchange
            .content_length
            .is_some_and(|length| length > BODY_BYTES as u64)
        {
            return Err(ApiError::from(ProtocolError::TooLarge).used());
        }
        // The request left: a call that cannot take the memory of the response used its
        // credential.
        let mut share = node
            .limits
            .reserve_for(user_id, 0)
            .map_err(|refusal| ApiError::from(refusal).used())?;
        let mut body: Vec<u8> = Vec::new();
        loop {
            match std::future::poll_fn(|context| exchange.poll_part(context)).await {
                None => break,
                Some(Err(error)) => return Err(failure_of(error)),
                Some(Ok(part)) => {
                    if body.len() + part.len() > BODY_BYTES {
                        return Err(ApiError::from(ProtocolError::TooLarge).used());
                    }
                    while body.len() + part.len() > share.bytes() {
                        share
                            .grow(BODY_STEP_BYTES)
                            .map_err(|refusal| ApiError::from(refusal).used())?;
                    }
                    body.extend_from_slice(&part);
                }
            }
        }
        let headers = std::mem::take(&mut exchange.headers);
        Ok((exchange.status, headers, body, share))
    };
    let (status, headers, body, share) = match tokio::time::timeout_at(deadline, call).await {
        Err(_) => return Err(ApiError::from(ProtocolError::Timeout).used()),
        Ok(outcome) => outcome?,
    };
    // The search reads the whole body, so it runs off the threads that serve the calls. A
    // search that panicked is a call whose request reached the provider.
    let _turn = turn.lock().await;
    let searched =
        tokio::task::spawn_blocking(move || response_check::check(&token, status, headers, body))
            .await
            .map_err(|_| ApiError::from(ProtocolError::ProviderUnreachable).used())?;
    let checked =
        searched.map_err(|withheld| ApiError::from(ProtocolError::from(withheld)).used())?;
    Ok((checked, share))
}

/// The end record of a body that was cut with the failure `error`.
pub fn cut(error: ProtocolError) -> StreamEnd {
    let failure = ApiError::from(error);
    StreamEnd::cut(failure.error.code(), failure.message)
}

/// Starts the task of a stream, which hands the body of `exchange` on until `deadline`, each
/// part after the search of `check`. Returns what the response body of the call reads the
/// elements of the stream from. `held` is what the call holds until its body has ended (its
/// slot and its shares of the body memory): the task drops it.
pub fn hand_on_body<Held: Send + 'static>(
    exchange: Exchange,
    check: StreamCheck,
    deadline: Instant,
    held: Held,
    ended: impl FnOnce(bool) + Send + 'static,
) -> tokio::sync::mpsc::Receiver<StreamElement> {
    let (elements, body) = tokio::sync::mpsc::channel(STREAM_ELEMENTS);
    tokio::spawn(hand_on_until(
        exchange, check, elements, deadline, held, ended,
    ));
    body
}

/// The task of a stream: hands the body on until it ends, is cut, the time limit of the call
/// passes or the caller is gone, and then frees what the call held before the end record
/// waits for the caller. The task does not depend on the caller reading the response: a
/// caller that reads slowly, or not at all, holds the call for its time limit at the longest.
/// `ended` is told whether the body was handed on whole.
async fn hand_on_until<Held>(
    mut exchange: Exchange,
    mut check: StreamCheck,
    elements: tokio::sync::mpsc::Sender<StreamElement>,
    deadline: Instant,
    held: Held,
    ended: impl FnOnce(bool),
) {
    let end = tokio::select! {
        end = tokio::time::timeout_at(deadline, hand_on(&mut exchange, &mut check, &elements)) => end,
        // The response body was dropped: the connection of the caller ended.
        _ = elements.closed() => Ok(None),
    };
    drop(exchange);
    drop(check);
    drop(held);
    let record = match end {
        Ok(Some(record)) => record,
        Ok(None) => {
            ended(false);
            return;
        }
        Err(_) => cut(ProtocolError::Timeout),
    };
    ended(record.complete);
    let end = Bytes::from(frame::encode_stream_end(&record));
    let _ = elements.send(StreamElement::End(end)).await;
}

/// Hands the body on in parts: every part goes through the search, and the bytes the search
/// lets go leave as parts of at most 1 MiB. The bytes the search holds back leave only at the
/// end of the body as its sender ended it: a body that is cut keeps them, because they may be
/// the beginning of a form of the credential. Returns the end record of the stream, or `None`
/// when the caller is gone.
async fn hand_on(
    exchange: &mut Exchange,
    check: &mut StreamCheck,
    elements: &tokio::sync::mpsc::Sender<StreamElement>,
) -> Option<StreamEnd> {
    loop {
        let received = std::future::poll_fn(|context| exchange.poll_part(context)).await;
        let (searched, last) = match received {
            Some(Ok(bytes)) => (check.take(&bytes), false),
            Some(Err(_)) => return Some(cut(ProtocolError::ProviderUnreachable)),
            None => (check.end(), true),
        };
        let Ok(bytes) = searched else {
            // The body holds the credential: it is cut in front of it.
            return Some(cut(ProtocolError::ResponseWithheld));
        };
        let mut rest = Bytes::from(bytes);
        while !rest.is_empty() {
            let part = rest.split_to(rest.len().min(frame::STREAM_PART_LIMIT_BYTES));
            let Some(prefix) = frame::stream_part_prefix(&part) else {
                return Some(cut(ProtocolError::Internal));
            };
            let prefix = StreamElement::Part(Bytes::copy_from_slice(&prefix));
            elements.send(prefix).await.ok()?;
            elements.send(StreamElement::Part(part)).await.ok()?;
        }
        if last {
            return Some(StreamEnd::complete());
        }
    }
}

/// Whether a call asks for its response as a stream: `stream` of the meta, a boolean. An
/// absent key is false.
fn stream_of(meta: &JsonBody) -> Result<bool, ApiError> {
    match meta.get("stream") {
        None => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| ApiError::invalid("stream is missing or invalid")),
    }
}

/// Reads the payload of a frame under the body memory of the node, counted for the account
/// `user_id`: the declared length is taken before a byte is read.
pub async fn payload_of(
    node: &Node,
    user_id: &str,
    frame: &mut FrameRequest,
) -> Result<(Bytes, Reservation), ApiError> {
    let declared = frame.body.declared_rest().unwrap_or(0);
    if declared > BODY_BYTES {
        return Err(ProtocolError::TooLarge.into());
    }
    let mut share = node.limits.reserve_for(user_id, declared)?;
    let payload = frame.body.rest(BODY_BYTES, &mut share).await?;
    Ok((payload, share))
}

async fn forwarded(node: &Arc<Node>, request: Request) -> Result<Response, ApiError> {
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
    // 2
    let release = release_of(node, &meta)?;
    // 3
    let record = record_of(&meta, "record")?;
    let definition = definition_of(&release, &record.provider)?;
    let streamed = stream_of(&meta)?;
    let timeout = timeout_of(
        &meta,
        match streamed {
            true => STREAM_TIMEOUT_MAX_MS,
            false => TIMEOUT_MAX_MS,
        },
    )?;
    let checked = Checked::read(meta.value(), payload, definition)?;
    // 4 and 5
    let (view, plaintext) = call.open(&record, record_kinds(definition))?;
    let kind = record.kind().ok_or(ProtocolError::RecordInvalid)?;
    let opened = OauthRecord::of(kind, plaintext).ok_or(ProtocolError::NotAllowed)?;
    // 6 to 9
    let sent = checked.event(&record, &release, &context, node.now_ms());
    let log_item = call.record(&view, vec![sent]).await?;
    // 10
    let plaintext = opened.parse().map_err(ProtocolError::from)?;
    let credential = checked.credential(&plaintext)?;
    drop(plaintext);
    // What the search of the response holds grows with the length of the token.
    share.grow(match streamed {
        true => StreamCheck::memory_bound(credential.token_bytes()),
        false => check_memory_bound(credential.token_bytes()),
    })?;
    let (outbound, token) = checked.outbound(credential);
    drop(meta);
    // 11. The time limit runs from here to the end of the body.
    let deadline = Instant::now() + timeout;
    if streamed {
        let head = tokio::time::timeout_at(
            deadline,
            node.egress.send_to_provider(
                node.platform.as_ref(),
                Some(&user_id),
                outbound,
                node.now_ms(),
                timeout,
            ),
        )
        .await;
        let mut exchange = match head {
            Err(_) => return Err(ApiError::from(ProtocolError::Timeout).used()),
            Ok(outcome) => outcome.map_err(failure_of)?,
        };
        // The request is on the wire: its body is no longer held.
        drop(payload_share);
        let status = exchange.status;
        let mut headers = std::mem::take(&mut exchange.headers);
        // The head: a response whose headers hold the credential, or whose body is under a
        // content coding, is not handed on. Nothing of it has left.
        let check = StreamCheck::begin(&token, &mut headers)
            .map_err(|withheld| ApiError::from(ProtocolError::from(withheld)).used())?;
        drop(token);
        // A stream holds one part of its body at a time.
        share
            .grow(frame::STREAM_PART_LIMIT_BYTES)
            .map_err(|refusal| ApiError::from(refusal).used())?;
        let held = (call.into_slot(), share);
        let body = hand_on_body(exchange, check, deadline, held, |_| {});
        return Ok(stream_response(
            &ForwardMeta {
                status,
                headers,
                log_item,
            },
            body,
            cut(ProtocolError::Timeout),
        ));
    }
    let turn = tokio::sync::Mutex::new(());
    let (response, body_share) = exchange(node, &user_id, outbound, token, deadline, &turn).await?;
    drop(payload_share);
    let (status, headers, body) = response.into_parts();
    Ok(frame_response(
        &ForwardMeta {
            status,
            headers,
            log_item,
        },
        vec![Bytes::from(body)],
        // The slot of the call is held until its response was written out.
        Arc::new((call.into_slot(), body_share)),
    ))
}
