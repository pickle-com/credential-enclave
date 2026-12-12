//! `POST /v4/oauth/begin`, `POST /v4/oauth/complete` and `POST /v4/oauth/merge`.
//!
//! A provider issues an OAuth token to the node itself. The node makes the authorization
//! address and signs it together with the key the authorization is bound to, and later
//! exchanges the result of the authorization at the token address over a TLS connection that
//! ends inside the node. The token leaves the node as a record encrypted under the user key
//! of that key. With PKCE, an authorization code that passes through the operator domain is
//! of no use outside the node that began the authorization: the verifier never leaves it.
//!
//! A node keeps no client value. The client id, the client secret, the redirect address and
//! the publishable key are values of the operator domain, and each call that needs them
//! carries them.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::response::Response;
use credential_enclave_protocol::definitions::{ClientKind, Definition, Pkce};
use credential_enclave_protocol::encoding::b64u;
use credential_enclave_protocol::keys::is_key_id;
use credential_enclave_protocol::secret::Secret;
use credential_enclave_protocol::statement;
use credential_enclave_protocol::ProtocolError;
use serde_json::{json, Value};

use super::definitions::{definition_of, release_of};
use super::responses::{Begun, Tokens};
use super::{
    event, json_ok, missing, provider_of, record_of, respond, respond_use, ApiError, JsonBody, Use,
};
use crate::oauth::{
    authorization_url, call_token_address, check_params, token_request, ClientId, ClientValues,
    OauthRecord, PkceVerifier, ProviderError, TokenGrant, ISSUED_KINDS, TOKEN_RECORD_SHARE_BYTES,
    TOKEN_RESPONSE_SHARE_BYTES, TOKEN_TIMEOUT,
};
use crate::state::{Authorization, Node, AUTHORIZATION_MS};

/// Longest `operator_state`, in characters.
const OPERATOR_STATE_CHARS: usize = 1024;
/// Longest `client_id` and longest `publishable_key`, in characters.
const CLIENT_ID_CHARS: usize = 256;
/// Longest `client_secret`, in characters.
const CLIENT_SECRET_CHARS: usize = 1024;
/// Longest `redirect_uri`, in characters.
const REDIRECT_URI_CHARS: usize = 2048;
/// Longest authorization code, in bytes.
const CODE_BYTES: usize = 4096;

/// The client values of a call.
pub struct Client {
    pub client_id: String,
    pub client_secret: Secret<String>,
    pub redirect_uri: String,
    pub publishable_key: String,
}

/// Which client values a call has to carry.
///
/// The id of a dynamically registered client is no value the operator domain keeps: the
/// caller registers a client for one authorization and gives its id to `oauth/begin`. The
/// node keeps that id with the authorization in progress and writes it into the plaintext of
/// the record, so the calls after `oauth/begin` carry no client id for such a provider.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ClientUse {
    /// `oauth/begin`: the client id and the redirect address.
    Begin,
    /// `oauth/complete`: the redirect address, and the client id of a client the operator
    /// registered.
    Complete,
    /// `refresh` and `revoke`: the client id of a client the operator registered.
    Token,
}

fn without_control(text: &str, most: usize) -> bool {
    text.chars().count() <= most && !text.chars().any(char::is_control)
}

impl Client {
    /// Reads the object `client` of a call for a provider with the definition `definition`.
    /// A value of another form is `invalid_request`.
    pub fn read(
        body: &JsonBody,
        definition: &Definition,
        needed: ClientUse,
    ) -> Result<Client, ApiError> {
        let invalid = || ApiError::invalid("client is missing or invalid");
        let client = body.object("client").map_err(|_| invalid())?;
        let text = |key: &str| match client.get(key) {
            None | Some(Value::Null) => Ok(""),
            Some(value) => value.as_str().ok_or_else(invalid),
        };
        let client_id = text("client_id")?;
        let kept = needed != ClientUse::Begin && definition.client == ClientKind::Dynamic;
        if !without_control(client_id, CLIENT_ID_CHARS) || (client_id.is_empty() && !kept) {
            return Err(invalid());
        }
        let client_secret = text("client_secret")?;
        if !without_control(client_secret, CLIENT_SECRET_CHARS) {
            return Err(invalid());
        }
        let redirect_uri = text("redirect_uri")?;
        if !without_control(redirect_uri, REDIRECT_URI_CHARS)
            || redirect_uri.contains(' ')
            || (redirect_uri.is_empty() && needed != ClientUse::Token)
        {
            return Err(invalid());
        }
        // A provider whose authorization address or token address carries the publishable
        // key cannot be used without one.
        let publishable_key = text("publishable_key")?;
        let keyed = !definition.authorize.key_param.is_empty()
            || definition.token.bearer == "publishable_key";
        if !without_control(publishable_key, CLIENT_ID_CHARS)
            || (publishable_key.is_empty() && keyed)
        {
            return Err(invalid());
        }
        Ok(Client {
            client_id: client_id.to_string(),
            client_secret: Secret::new(client_secret.to_string()),
            redirect_uri: redirect_uri.to_string(),
            publishable_key: publishable_key.to_string(),
        })
    }
}

pub async fn begin(State(node): State<Arc<Node>>, request: Request) -> Response {
    respond(begun(&node, request).await)
}

/// Begins an authorization. The node begins one only for a key whose delegation it holds:
/// the delegation has the account signing public key the authorization is bound to and the
/// user key the token is encrypted under when the authorization is completed.
///
/// The statement the node signs names that public key. The secure program lets the app open
/// the authorization address only when the statement is one of a node it verified and the
/// key is its own: without that check the operator domain could begin the authorization
/// under a key it knows, and open the record of the token.
///
/// The call uses no credential: it creates no record and takes no slot.
async fn begun(node: &Node, request: Request) -> Result<Response, ApiError> {
    let body = JsonBody::read(node, request).await?;
    let user_id = body.user_id()?;
    let key_id = body.text("key_id")?;
    if !is_key_id(key_id) {
        return Err(missing("key_id"));
    }
    let provider = body.text("provider")?;
    let now_ms = node.now_ms();
    // 1. The delegation of the key, of the account of the call.
    let view = node
        .delegations
        .view(key_id, now_ms)
        .ok_or(ProtocolError::DelegationAbsent)?;
    if view.user_id != user_id {
        return Err(ProtocolError::UserMismatch.into());
    }
    // 2. The definition of the provider in the release the call names.
    let release = release_of(node, &body)?;
    let definition = definition_of(&release, provider)?;
    // 3. The parameters the caller chose.
    let empty = serde_json::Map::new();
    let params = match body.get("params") {
        None => &empty,
        Some(value) => value.as_object().ok_or_else(|| missing("params"))?,
    };
    let params = check_params(definition, params)?;
    // 4. The client values and the state of the caller.
    let client = Client::read(&body, definition, ClientUse::Begin)?;
    let operator_state = body.text("operator_state")?;
    let valid_state = (1..=OPERATOR_STATE_CHARS).contains(&operator_state.len())
        && operator_state
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid_state {
        return Err(missing("operator_state"));
    }
    // 5. The state and the PKCE verifier. The node does not read the state of the caller:
    // the caller finds the node and the account of an authorization by it.
    let node_state = b64u(&node.random::<16>()?);
    let pkce = match definition.pkce {
        Pkce::S256 => {
            let random = Secret::<[u8; 32]>::try_from_fn(|bytes| node.platform.fill_random(bytes))?;
            Some(PkceVerifier::new(&random))
        }
        Pkce::None => None,
    };
    let state = format!("{node_state}.{operator_state}");
    // 6. The authorization address carries the SHA-256 of the verifier, not the verifier.
    let challenge = pkce.as_ref().map(PkceVerifier::challenge);
    let url = authorization_url(
        definition,
        &client.client_id,
        &client.redirect_uri,
        &state,
        challenge.as_deref(),
        &client.publishable_key,
        &params,
    );
    // 7. The authorization in progress, for 600 seconds. When the key has eight in progress,
    // the one that began first is forgotten.
    let expires_ms = now_ms.saturating_add(AUTHORIZATION_MS);
    node.authorizations.begin(
        node_state,
        Authorization {
            state: state.clone(),
            user_id: user_id.to_string(),
            key_id: key_id.to_string(),
            sign_pk: view.sign_pk,
            provider: provider.to_string(),
            dynamic_client_id: (definition.client == ClientKind::Dynamic)
                .then(|| client.client_id.clone()),
            release: release.clone(),
            pkce,
            until_ms: expires_ms,
        },
        now_ms,
    );
    let statement = statement::oauth_begin(
        &node.keys,
        user_id,
        &view.sign_pk,
        provider,
        &url,
        expires_ms,
        now_ms,
    );
    Ok(json_ok(&Begun {
        authorization_url: url,
        state,
        statement,
        expires_ms,
    }))
}

pub async fn complete(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = completed(&node, request).await;
    respond_use(&node, outcome)
}

/// Completes an authorization: the node exchanges the code at the token address and makes
/// the record of the token under the user key of the key the authorization began under.
///
/// The authorization leaves the memory of the node right before the request to the token
/// address, so one authorization is used at the token address once. A call that ends before
/// that leaves it in place, and the caller can send the same call again within its time: a
/// node whose slots were full for a moment, or a log store that did not answer for a moment,
/// does not throw away the consent a user gave on the pages of a provider.
async fn completed(node: &Node, request: Request) -> Result<Response, ApiError> {
    let mut body = JsonBody::read(node, request).await?;
    let user_id = body.user_id()?.to_string();
    let context = body.context()?.to_string();
    let state = body.text("state")?.to_string();
    let node_state = state.split('.').next().unwrap_or_default().to_string();
    let found = node.authorizations.find(&node_state, node.now_ms());
    // 1. The slot, counted for the provider of the authorization.
    let provider = found
        .as_ref()
        .map_or("", |authorization| authorization.provider.as_str());
    let call = Use::begin(node, &user_id, provider)?;
    body.attribute(&user_id)?;
    // 2. The form of the request, and the authorization in progress.
    let code = body.text("code")?.to_string();
    if code.is_empty() || code.len() > CODE_BYTES || code.chars().any(char::is_control) {
        return Err(missing("code"));
    }
    let authorization = found
        .filter(|authorization| authorization.state == state)
        .ok_or(ProtocolError::StateUnknown)?;
    if authorization.user_id != user_id {
        return Err(ProtocolError::UserMismatch.into());
    }
    let release = authorization.release.clone();
    let definition = definition_of(&release, &authorization.provider)?;
    let client = Client::read(&body, definition, ClientUse::Complete)?;
    drop(body);
    // 4. The delegation is the one of the key the authorization began under: all 32 bytes
    // of the account signing public key, not the `key_id` alone.
    let view = call.delegation(&authorization.key_id)?;
    if view.sign_pk != authorization.sign_pk {
        return Err(ProtocolError::KeyMismatch.into());
    }
    // The response of the token address, and then the record and the public fields the call
    // answers with, are under the body memory of the node.
    let _share = node
        .limits
        .reserve_for(&user_id, TOKEN_RESPONSE_SHARE_BYTES)?;
    // 6 to 9. The record of the exchange names the record the node is about to make.
    let id = node.random::<16>()?;
    let nonce = node.random::<12>()?;
    let destination = definition.token_destination()?;
    let record_id = b64u(&id);
    let mut exchanged = json!({
        "provider": authorization.provider,
        "definitions": release.release,
        "definitions_sha256": release.sha256,
        "host": destination.host(),
        "path": destination.request_target(),
    });
    // The record of a connection under a hidden definition holds the opening of that
    // definition. The user reads in it what the definition is, and anyone the user hands it
    // to compares its hash with the name the public definition file states: what a connection
    // was made under is no longer known to the operator alone.
    if let (Some(opening), Some(keys)) = (definition.hidden_opening(), exchanged.as_object_mut()) {
        keys.insert("opening".to_string(), json!(b64u(opening)));
    }
    let exchange = event(
        "token_exchange",
        node.now_ms(),
        Some(&record_id),
        &context,
        exchanged,
    );
    let log_item = call.record(&view, vec![exchange]).await?;
    // 11. The authorization is used once: it is gone before the request leaves.
    let authorization = node
        .authorizations
        .take(&node_state, node.now_ms())
        .ok_or(ProtocolError::StateUnknown)?;
    // A dynamically registered client: the id the authorization began with.
    let client_id = authorization
        .dynamic_client_id
        .as_deref()
        .unwrap_or(&client.client_id);
    let request = token_request(
        definition,
        &ClientValues {
            client_id: ClientId::Configured(client_id),
            client_secret: &client.client_secret,
            publishable_key: &client.publishable_key,
        },
        &TokenGrant::Exchange {
            code: &code,
            redirect_uri: &client.redirect_uri,
            code_verifier: authorization.pkce.as_ref(),
        },
    )?;
    let answered =
        tokio::time::timeout(TOKEN_TIMEOUT, call_token_address(node, definition, request)).await;
    let response = match answered {
        Err(_) => {
            return Err(ApiError::provider(ProtocolError::Timeout, 0, ProviderError::NONE).used())
        }
        Ok(Err(failure)) if !failure.sent => {
            // No byte of the request left the node: the authorization was not used.
            node.authorizations.restore(node_state, authorization);
            return Err(ApiError::provider(
                ProtocolError::ProviderUnreachable,
                0,
                ProviderError::NONE,
            ));
        }
        Ok(Err(failure)) => {
            return Err(ApiError::provider(
                ProtocolError::ExchangeFailed,
                failure.status,
                failure.error,
            )
            .used())
        }
        Ok(Ok(response)) => response,
    };
    let obtained_ms = node.now_ms();
    let plaintext =
        response.into_plaintext(obtained_ms, authorization.dynamic_client_id.as_deref());
    let public = plaintext
        .public_fields(definition, None)
        .map_err(|withheld| ApiError::from(ProtocolError::from(withheld)).used())?;
    // A token object a node would not read again from a record: no record is made of it.
    let record = plaintext
        .seal(&view, &id, &nonce, &authorization.provider)
        .ok_or_else(|| {
            ApiError::provider(ProtocolError::ExchangeFailed, 200, ProviderError::NONE).used()
        })?;
    Ok(json_ok(&Tokens {
        record,
        public,
        log_item,
    }))
}

pub async fn merge(State(node): State<Arc<Node>>, request: Request) -> Response {
    let outcome = merged(&node, request).await;
    respond_use(&node, outcome)
}

/// Makes a record with the refresh token of an earlier record of the same key and provider,
/// when the record of the call has none. A provider can leave the refresh token out when an
/// account is connected a second time, and which earlier connection is of the same account
/// is known only after the authorization is completed: so this is a call of its own.
///
/// The call opens and makes records, so it is processed like every call that uses a
/// credential: the setting of the key is read before the user key opens a record. It sends
/// nothing to a provider, and what the caller receives is a record under the user key: it
/// gives the operator domain no plaintext.
async fn merged(node: &Node, request: Request) -> Result<Response, ApiError> {
    let mut body = JsonBody::read(node, request).await?;
    let user_id = body.user_id()?.to_string();
    let context = body.context()?.to_string();
    // 1
    let call = Use::begin(node, &user_id, provider_of(&body, "record"))?;
    body.attribute(&user_id)?;
    let _share = node
        .limits
        .reserve_for(&user_id, 2 * TOKEN_RECORD_SHARE_BYTES)?;
    // 2
    let release = release_of(node, &body)?;
    // 3
    let record = record_of(&body, "record")?;
    let previous = record_of(&body, "previous")?;
    drop(body);
    let definition = definition_of(&release, &record.provider)?;
    if record.key_id != previous.key_id || record.provider != previous.provider {
        return Err(ApiError::with_message(
            ProtocolError::NotAllowed,
            "the two records are of different keys or providers",
        ));
    }
    // 4 and 5. Both records hold a token a node received itself: the refresh token of an
    // imported record is not moved into a record a node made of a token response. The two
    // records name one provider, so they name one kind.
    let (view, new) = call.open(&record, &ISSUED_KINDS)?;
    let old = call.open_with(&view, &previous, &ISSUED_KINDS)?;
    let kind = record.kind().ok_or(ProtocolError::RecordInvalid)?;
    // 6 to 9
    let mut merged = json!({
        "provider": record.provider,
        "definitions": release.release,
        "definitions_sha256": release.sha256,
        "previous_record_id": previous.id,
    });
    // A hidden definition has one host, and every event of its provider names it.
    if let (Some(host), Some(keys)) = (definition.hidden_host(), merged.as_object_mut()) {
        keys.insert("host".to_string(), json!(host));
    }
    let merge = event(
        "token_merge",
        node.now_ms(),
        Some(&record.id),
        &context,
        merged,
    );
    let log_item = call.record(&view, vec![merge]).await?;
    // 10
    let invalid = || ApiError::from(ProtocolError::RecordInvalid);
    let new = OauthRecord::of(kind, new)
        .ok_or_else(invalid)?
        .parse()
        .map_err(ProtocolError::from)?;
    let old = OauthRecord::of(kind, old)
        .ok_or_else(invalid)?
        .parse()
        .map_err(ProtocolError::from)?;
    new.within_bounds(definition).map_err(ProtocolError::from)?;
    old.within_bounds(definition).map_err(ProtocolError::from)?;
    // 11. A record that has a refresh token, or whose earlier record has none, is returned
    // as it is.
    let container = definition.token_container.as_str();
    if new.has_refresh_token(container) || !old.has_refresh_token(container) {
        let public = new
            .public_fields(definition, None)
            .map_err(ProtocolError::from)?;
        return Ok(json_ok(&Tokens {
            record,
            public,
            log_item,
        }));
    }
    let merged = new.with_refresh_token_of(&old, container);
    let public = merged
        .public_fields(definition, None)
        .map_err(ProtocolError::from)?;
    let nonce = node.random::<12>()?;
    let record = merged
        .seal(&view, &record.id_bytes()?, &nonce, &record.provider)
        .ok_or_else(invalid)?;
    Ok(json_ok(&Tokens {
        record,
        public,
        log_item,
    }))
}
