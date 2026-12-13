//! `POST /v4/refresh`: the node refreshes a token at the token address of its provider and
//! makes a new record of the same `id`.
//!
//! Some providers replace the refresh token at every refresh and end the one before. When the
//! response of such a refresh does not reach the caller, the record with the new refresh token
//! is lost, and the user has to connect the account again. So:
//!
//! - the node keeps the response of a refresh that succeeded for 3,600 seconds, under the
//!   `key_id` and the SHA-256 of the `ct` of the record the refresh was asked for, sixteen
//!   for one `key_id`. What it keeps is a record under the user key and public fields: no
//!   secret. A refresh of the same record gets that response as it is, without a new record
//!   and without a request to the token address;
//! - a request to the token address that passes the time limit of 15 seconds ends the call
//!   with `timeout` and `used` true, and the node goes on waiting for its response until 120
//!   seconds after the call began. A response that succeeds then is made into the record and
//!   kept, and a later refresh of the same record receives it;
//! - a refresh that arrives while another one of the same record waits for the token address
//!   sends nothing itself and waits for the outcome of that one. Two requests that carry the
//!   same refresh token would leave one of them with a token the provider has ended.
//!
//! A caller sends a refresh that ended with `used` true to the same node again: another node
//! holds no kept response. The node keeps nothing of a key whose delegation is gone.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{HeaderValue, CONTENT_TYPE};
use axum::response::Response;
use credential_enclave_protocol::definitions::ClientKind;
use credential_enclave_protocol::encoding::to_json;
use credential_enclave_protocol::record::Record;
use credential_enclave_protocol::ProtocolError;
use hyper::body::Bytes;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use super::definitions::{definition_of, provider_event, release_of};
use super::oauth::{Client, ClientUse};
use super::responses::Tokens;
use super::{provider_of, record_of, respond_use, ApiError, JsonBody, Use};
use crate::limits::Reservation;
use crate::oauth::{
    call_token_address, record_kinds, token_request, ClientId, ClientValues, OauthPlaintext,
    OauthRecord, ProviderError, TokenGrant, TOKEN_RECORD_SHARE_BYTES, TOKEN_RESPONSE_SHARE_BYTES,
    TOKEN_TIMEOUT,
};
use crate::state::{DefinitionRelease, Joined, Node, Refreshed, View};

/// How long after the start of a call the node waits for the response of the token address:
/// 120 seconds.
const LATE_LIMIT: Duration = Duration::from_secs(120);

pub async fn refresh(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = refreshed(&node, request).await;
    respond_use(&node, outcome)
}

/// The response of a refresh that ended with `outcome`.
fn answer(outcome: Refreshed) -> Result<Response, ApiError> {
    match outcome {
        Refreshed::Done(body) => {
            let mut response = Response::new(Body::from(body));
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(response)
        }
        Refreshed::Failed {
            error,
            used,
            provider,
        } => Err(ApiError {
            used,
            provider,
            ..ApiError::from(error)
        }),
    }
}

fn failed(failure: &ApiError) -> Refreshed {
    Refreshed::Failed {
        error: failure.error,
        used: failure.used,
        provider: failure.provider,
    }
}

/// `timeout` of a refresh whose request to the token address may be under way.
fn late() -> ApiError {
    ApiError::provider(ProtocolError::Timeout, 0, ProviderError::NONE).used()
}

async fn refreshed(node: &Arc<Node>, request: Request) -> Result<Response, ApiError> {
    let started = Instant::now();
    let mut body = JsonBody::read(node, request).await?;
    let user_id = body.user_id()?.to_string();
    let context = body.context()?.to_string();
    // 1
    let call = Use::begin(node, &user_id, provider_of(&body, "record"))?;
    body.attribute(&user_id)?;
    let share = node.limits.reserve_for(
        &user_id,
        TOKEN_RECORD_SHARE_BYTES + TOKEN_RESPONSE_SHARE_BYTES,
    )?;
    // 2
    let release = release_of(node, &body)?;
    // 3
    let record = record_of(&body, "record")?;
    let definition = definition_of(&release, &record.provider)?;
    let client = Client::read(&body, definition, ClientUse::Token)?;
    drop(body);
    // 4 and 5
    let (view, plaintext) = call.open(&record, record_kinds(definition))?;
    let kind = record.kind().ok_or(ProtocolError::RecordInvalid)?;
    let opened = OauthRecord::of(kind, plaintext).ok_or(ProtocolError::NotAllowed)?;

    // A refresh of this record that ended, or one that is under way.
    let ct: [u8; 32] = Sha256::digest(record.ct.as_bytes()).into();
    let lead = loop {
        match node.refreshes.join(&view.key_id, ct, node.now_ms()) {
            Joined::Kept(kept) => return answer(Refreshed::Done(kept)),
            Joined::Lead(lead) => break lead,
            Joined::Running(mut outcome) => {
                let waited = tokio::time::timeout_at(started + TOKEN_TIMEOUT, async {
                    loop {
                        if let Some(outcome) = outcome.borrow_and_update().clone() {
                            return Some(outcome);
                        }
                        if outcome.changed().await.is_err() {
                            return None;
                        }
                    }
                })
                .await;
                match waited {
                    Err(_) => return Err(late()),
                    Ok(Some(outcome)) => return answer(outcome),
                    // The run ended without an outcome: this call runs the refresh.
                    Ok(None) => continue,
                }
            }
        }
    };

    let run = Run {
        node: node.clone(),
        release,
        record,
        client,
        view,
        context,
        started,
    };
    // 6 to 10: every failure up to here is one of a call that sent nothing.
    let prepared = match run.prepare(&call, opened).await {
        Ok(prepared) => prepared,
        Err(failure) => {
            lead.finish(failed(&failure), node.now_ms());
            return Err(failure);
        }
    };
    // 11. The request goes on beside the call, which waits for it up to its time limit.
    let (done, outcome) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let outcome = run.exchange(prepared, share).await;
        let refreshed = match &outcome {
            Ok(body) => Refreshed::Done(body.clone()),
            Err(failure) => failed(failure),
        };
        lead.finish(refreshed.clone(), run.node.now_ms());
        let _ = done.send(refreshed);
    });
    match tokio::time::timeout_at(started + TOKEN_TIMEOUT, outcome).await {
        Ok(Ok(refreshed)) => answer(refreshed),
        // The task of the request ended without an outcome.
        Ok(Err(_)) => Err(ApiError::from(ProtocolError::Internal).used()),
        Err(_) => Err(late()),
    }
}

/// One refresh that sends a request to the token address.
struct Run {
    node: Arc<Node>,
    release: Arc<DefinitionRelease>,
    record: Record,
    client: Client,
    view: View,
    context: String,
    started: Instant,
}

/// What a refresh holds once its record is stored and its plaintext is read.
struct Prepared {
    plaintext: OauthPlaintext,
    log_item: String,
}

impl Run {
    /// Steps 6 to 10: the record of the refresh, the setting of the key, and the plaintext.
    async fn prepare(&self, call: &Use<'_>, opened: OauthRecord) -> Result<Prepared, ApiError> {
        let definition = definition_of(&self.release, &self.record.provider)?;
        let destination = definition.token_destination()?;
        let refresh = provider_event(
            "token_refresh",
            self.node.now_ms(),
            Some(&self.record.id),
            &self.context,
            definition,
            json!({
                "provider": self.record.provider,
                "definitions": self.release.release,
                "definitions_sha256": self.release.sha256,
                "host": destination.host(),
                "path": destination.request_target(),
            }),
        );
        let log_item = call.record(&self.view, vec![refresh]).await?;
        let plaintext = opened.parse().map_err(ProtocolError::from)?;
        plaintext
            .within_bounds(definition)
            .map_err(ProtocolError::from)?;
        // A refresh needs the refresh token of the record, and for a dynamically registered
        // client the client id the record holds.
        let unusable = !plaintext.has_refresh_token(&definition.token_container)
            || (definition.client == ClientKind::Dynamic && plaintext.client_id().is_none());
        if unusable {
            return Err(ProtocolError::RecordInvalid.into());
        }
        Ok(Prepared {
            plaintext,
            log_item,
        })
    }

    /// Step 11: the request to the token address, and the new record of the same `id`, kind
    /// and provider. Returns the body of the response of the call.
    async fn exchange(&self, prepared: Prepared, _share: Reservation) -> Result<Bytes, ApiError> {
        let node = self.node.as_ref();
        let definition = definition_of(&self.release, &self.record.provider)?;
        let container = definition.token_container.as_str();
        let refresh_token = prepared
            .plaintext
            .refresh_token(container)
            .ok_or(ProtocolError::RecordInvalid)?;
        // A dynamically registered client refreshes with the client id its record holds.
        let recorded = match definition.client {
            ClientKind::Dynamic => prepared.plaintext.client_id(),
            ClientKind::Static => None,
        };
        let request = token_request(
            definition,
            &ClientValues {
                client_id: match &recorded {
                    Some(client_id) => ClientId::Recorded(client_id),
                    None => ClientId::Configured(&self.client.client_id),
                },
                client_secret: &self.client.client_secret,
                publishable_key: &self.client.publishable_key,
            },
            &TokenGrant::Refresh {
                refresh_token: &refresh_token,
            },
        )?;
        let answered = tokio::time::timeout_at(
            self.started + LATE_LIMIT,
            call_token_address(node, definition, request),
        )
        .await;
        let response = match answered {
            Err(_) => return Err(late()),
            Ok(Err(failure)) if !failure.sent => {
                return Err(ApiError::provider(
                    ProtocolError::ProviderUnreachable,
                    0,
                    ProviderError::NONE,
                ))
            }
            Ok(Err(failure)) => {
                return Err(ApiError::provider(
                    ProtocolError::RefreshFailed,
                    failure.status,
                    failure.error,
                )
                .used())
            }
            Ok(Ok(response)) => response,
        };
        // The delegation the call looked at is gone: the node makes no record with a user
        // key it was told to erase.
        let now_ms = node.now_ms();
        if !node
            .delegations
            .holds(&self.view.key_id, self.view.instance, now_ms)
        {
            return Err(ApiError::from(ProtocolError::DelegationAbsent).used());
        }
        let refreshed = prepared.plaintext.refreshed(&response, container, now_ms);
        let public = refreshed
            .public_fields(definition, Some(&response))
            .map_err(|withheld| ApiError::from(ProtocolError::from(withheld)).used())?;
        let nonce = node
            .random::<12>()
            .map_err(|failure| ApiError::from(failure).used())?;
        let id = self
            .record
            .id_bytes()
            .map_err(|failure| ApiError::from(failure).used())?;
        // A token object a node would not read again from a record: no record is made.
        let record = refreshed
            .seal(&self.view, &id, &nonce, &self.record.provider)
            .ok_or_else(|| {
                ApiError::provider(ProtocolError::RefreshFailed, 200, ProviderError::NONE).used()
            })?;
        Ok(Bytes::from(to_json(&Tokens {
            record,
            public,
            log_item: prepared.log_item,
        })))
    }
}
