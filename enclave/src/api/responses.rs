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
//! - a public value: a constant of the source, the node time, a count, node randomness, a
//!   public key, a hash;
//! - a value the caller gave in this call;
//! - a credential record: ciphertext under a user key;
//! - an envelope only a verified node can open;
//! - a signature of the node over such values, or its attestation document;
//! - a vault value sealed to a key its caller named, handed out after its record was stored;
//! - what a provider sent, after the check of the response.

use axum::body::Body;
use axum::http::header::{CONNECTION, CONTENT_TYPE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use credential_enclave_protocol::encoding::{to_json, Signed};
use serde::Serialize;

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

/// `GET /v4/health`. None of its values is a secret.
#[derive(Serialize)]
pub struct Health<'a> {
    pub node: String,
    pub release: &'a str,
    pub platform: &'a str,
    pub booted: bool,
    pub env: Option<&'a str>,
    pub role: Option<&'a str>,
    pub capabilities: [&'a str; 0],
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
