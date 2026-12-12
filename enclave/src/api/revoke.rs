//! `POST /v4/revoke`: the node asks the provider of a record to revoke its token.
//!
//! The token the request names is the refresh token of the record, or its access token when
//! it has none. A provider without a revocation address, and a revocation address that
//! refuses or does not answer, are no failure of the call: the response says `revoked` false.
//! What leaves the node of the answer of the provider is that one bit.
//!
//! Deleting the record the caller stored is no act of the node: the operator domain can keep
//! copies of a record.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::definitions::ClientKind;
use credential_enclave_protocol::record::Kind;
use credential_enclave_protocol::ProtocolError;
use serde_json::json;

use super::definitions::{definition_of, release_of};
use super::oauth::{Client, ClientUse};
use super::responses::Revoked;
use super::{event, json_ok, provider_of, record_of, respond_use, ApiError, JsonBody, Use};
use crate::oauth::{
    revoke_request, ClientId, ClientValues, OauthRecord, REVOKE_TIMEOUT, TOKEN_RECORD_SHARE_BYTES,
};
use crate::state::Node;

pub async fn revoke(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = revoked(&node, request).await;
    respond_use(&node, outcome)
}

async fn revoked(node: &Node, request: Request) -> Result<Response, ApiError> {
    let mut body = JsonBody::read(node, request).await?;
    let user_id = body.user_id()?.to_string();
    let context = body.context()?.to_string();
    // 1
    let call = Use::begin(node, &user_id, provider_of(&body, "record"))?;
    body.attribute(&user_id)?;
    let _share = node
        .limits
        .reserve_for(&user_id, TOKEN_RECORD_SHARE_BYTES)?;
    // 2
    let release = release_of(node, &body)?;
    // 3
    let record = record_of(&body, "record")?;
    let definition = definition_of(&release, &record.provider)?;
    let client = Client::read(&body, definition, ClientUse::Token)?;
    drop(body);
    // 4 and 5
    let (view, plaintext) = call.open(&record, &[Kind::Oauth, Kind::OauthImported])?;
    let kind = record.kind().ok_or(ProtocolError::RecordInvalid)?;
    let opened = OauthRecord::of(kind, plaintext).ok_or(ProtocolError::NotAllowed)?;
    // 6 to 9. The record is stored before the request, so it cannot hold the outcome: it
    // says whether the node sends a request to a revocation address.
    let destination = match &definition.revoke {
        Some(revoke) => definition
            .revoke_destination()
            .map(|destination| (revoke, destination)),
        None => None,
    };
    // A hidden definition has one host, and every event of its provider names it: the user
    // reads the host of that provider in the event of a revocation that sends no request too.
    let (host, path) = match &destination {
        Some((_, destination)) => (destination.host(), destination.request_target()),
        None => (definition.hidden_host().unwrap_or(""), ""),
    };
    let revocation = event(
        "token_revoke",
        node.now_ms(),
        Some(&record.id),
        &context,
        json!({
            "provider": record.provider,
            "definitions": release.release,
            "definitions_sha256": release.sha256,
            "host": host,
            "path": path,
            "sent": destination.is_some(),
        }),
    );
    let log_item = call.record(&view, vec![revocation]).await?;
    let Some((revoke, destination)) = destination else {
        return Ok(json_ok(&Revoked {
            revoked: false,
            log_item,
        }));
    };
    // 10
    let plaintext = opened.parse().map_err(ProtocolError::from)?;
    plaintext
        .within_bounds(definition)
        .map_err(ProtocolError::from)?;
    let (token, hint) = plaintext
        .revocation_token(&definition.token_container)
        .ok_or(ProtocolError::RecordInvalid)?;
    let recorded = match definition.client {
        ClientKind::Dynamic => plaintext.client_id(),
        ClientKind::Static => None,
    };
    // 11
    let request = revoke_request(
        revoke,
        destination,
        &ClientValues {
            client_id: match &recorded {
                Some(client_id) => ClientId::Recorded(client_id),
                None => ClientId::Configured(&client.client_id),
            },
            client_secret: &client.client_secret,
            publishable_key: &client.publishable_key,
        },
        &token,
        hint,
    );
    let answered = tokio::time::timeout(REVOKE_TIMEOUT, async {
        let exchange = node
            .egress
            .send_to_provider(
                node.platform.as_ref(),
                None,
                request,
                node.now_ms(),
                REVOKE_TIMEOUT,
            )
            .await
            .ok()?;
        Some(exchange.status)
    })
    .await;
    let revoked = matches!(answered, Ok(Some(status)) if (200..300).contains(&status));
    Ok(json_ok(&Revoked { revoked, log_item }))
}
