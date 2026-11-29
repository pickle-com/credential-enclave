//! The OAuth calls: a provider issues a token to the node, and the token leaves the node as a
//! record under the user key of the key the authorization began under.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use credential_enclave_protocol::encoding::Signed;
use credential_enclave_protocol::record::Kind;
use credential_enclave_protocol::statement::open_oauth_begin;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::testing::{Device, Harness, Mode, Reply, Seen, Setup};

const ACCESS: &str = "ya29.a0Af-issued-access-token-0123456789";
const REFRESH: &str = "1//issued-refresh-token-0123456789";

fn id_token() -> String {
    let part = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    format!(
        "{}.{}.signature",
        part(json!({"alg": "RS256"})),
        part(json!({"sub": "1234", "email": "user@example.com", "email_verified": true}))
    )
}

/// The token address of `google_workspace` and of `granola`: what a provider answers to the
/// requests of the node.
fn token_address(seen: &Seen) -> Reply {
    match (seen.server_name.as_str(), seen.target.as_str()) {
        ("oauth2.googleapis.com", "/token") => match seen.form_value("grant_type").as_deref() {
            Some("authorization_code") if seen.form_value("code").as_deref() == Some("bad") => {
                Reply::json(
                    400,
                    &json!({"error": "invalid_grant", "error_description": ACCESS}),
                )
            }
            Some("authorization_code") => Reply::json(
                200,
                &json!({"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 3599,
                            "scope": "openid email", "token_type": "Bearer",
                            "id_token": id_token()}),
            ),
            Some("refresh_token")
                if seen.form_value("refresh_token").as_deref() == Some("revoked") =>
            {
                Reply::json(400, &json!({"error": "invalid_grant"}))
            }
            _ => Reply::json(
                200,
                &json!({"access_token": "ya29.refreshed-access-token-0123456789",
                            "expires_in": 3599, "token_type": "Bearer"}),
            ),
        },
        ("oauth2.googleapis.com", "/revoke") => Reply::with_body(200, &[], b"{}"),
        ("mcp-auth.granola.ai", "/oauth2/token") => Reply::json(
            200,
            &json!({"access_token": "granola-access-token-0123456789",
                    "refresh_token": "granola-refresh-token-0123456789", "expires_in": 600}),
        ),
        _ => Reply::with_body(404, &[], b""),
    }
}

async fn node() -> (Harness, Device, String) {
    let setup = Setup {
        hosts: vec!["oauth2.googleapis.com", "mcp-auth.granola.ai"],
        ..Setup::default()
    };
    let harness = Harness::start_with(setup, token_address).await;
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    let definitions = harness.define().await;
    (harness, device, definitions)
}

fn static_client() -> Value {
    json!({"client_id": "client-1.apps.example", "client_secret": "s3cr&t",
           "redirect_uri": "https://pickle.com/oauth/callback", "publishable_key": ""})
}

async fn begin(harness: &Harness, device: &Device, definitions: &str, provider: &str) -> Value {
    let answer = harness
        .post(
            "/v4/oauth/begin",
            json!({
                "user_id": device.user_id, "key_id": device.key_id(),
                "definitions_sha256": definitions, "provider": provider,
                "client": static_client(), "params": {"scope": "openid email"},
                "operator_state": "op-state.1",
            }),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    answer.json()
}

fn query_value(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

#[tokio::test]
async fn an_authorization_is_bound_to_a_key_and_its_token_leaves_as_a_record_of_that_key() {
    let (harness, device, definitions) = node().await;
    let begun = begin(&harness, &device, &definitions, "google_workspace").await;
    // The statement of the node names the key the authorization is bound to and the
    // address the app opens.
    let url = begun["authorization_url"].as_str().unwrap();
    let statement = Signed::from_value(&begun["statement"]).unwrap();
    let stated = open_oauth_begin(&harness.node.keys.sign_public(), &statement).unwrap();
    assert_eq!(stated.authorization_url, url);
    assert_eq!(stated.user_id, device.user_id);
    assert_eq!(
        stated.sign_pk,
        credential_enclave_protocol::encoding::b64u(&device.keys.sign_pk())
    );
    assert_eq!(stated.provider, "google_workspace");
    assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?response_type=code&"));
    let state = begun["state"].as_str().unwrap();
    assert_eq!(query_value(url, "state").as_deref(), Some(state));
    assert!(state.ends_with(".op-state.1"));
    assert_eq!(query_value(url, "scope").as_deref(), Some("openid email"));
    assert_eq!(
        query_value(url, "code_challenge_method").as_deref(),
        Some("S256")
    );
    let challenge = query_value(url, "code_challenge").unwrap();
    assert_eq!(harness.health().await["pending_authorizations"], 1);
    assert!(harness.log.written_of(&device.key_id()).len() == 1);

    // The log store does not confirm: the authorization stays, and the same call passes
    // once it does.
    let complete = json!({
        "user_id": device.user_id, "state": state, "code": "4/code",
        "client": static_client(), "context": "connecting",
    });
    harness.log.answer_writes(Mode::Status(500));
    let answer = harness.post("/v4/oauth/complete", complete.clone()).await;
    assert_eq!(answer.code(), "log_store_unavailable");
    assert!(harness.stand_in.requests().is_empty());
    harness.log.answer_writes(Mode::Confirm);
    let answer = harness.post("/v4/oauth/complete", complete.clone()).await;
    assert_eq!(answer.status, 200, "{}", answer.json());

    // The request to the token address: the code, the verifier of the challenge, the client
    // values of the call.
    let sent = harness.stand_in.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].form_value("code").as_deref(), Some("4/code"));
    assert_eq!(
        sent[0].form_value("client_secret").as_deref(),
        Some("s3cr&t")
    );
    let verifier = sent[0].form_value("code_verifier").unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        challenge
    );

    // What the caller receives: a record under the user key, and the public fields the
    // definition lists. No token is among them.
    let text = String::from_utf8_lossy(&answer.body).to_string();
    assert!(!text.contains(ACCESS) && !text.contains(REFRESH) && !text.contains(&verifier));
    let response = answer.json();
    let public = &response["public"];
    assert_eq!(
        public["token"],
        json!({"scope": "openid email", "expires_in": 3599, "token_type": "Bearer"})
    );
    assert_eq!(public["id_token_claims"]["email"], "user@example.com");
    assert_eq!(public["has_refresh_token"], true);
    let record = &response["record"];
    assert_eq!(
        (
            &record["kind"],
            &record["provider"],
            &record["user_id"],
            &record["key_id"]
        ),
        (
            &json!("oauth"),
            &json!("google_workspace"),
            &json!("user-1"),
            &json!(device.key_id())
        )
    );
    let plaintext = device.open(record);
    assert_eq!(plaintext["token"]["access_token"], ACCESS);
    assert_eq!(plaintext["token"]["refresh_token"], REFRESH);
    assert_eq!(plaintext["obtained_ms"], public["obtained_ms"]);
    // The record of the use names the record the node made, and was stored before the
    // request.
    let events = device.events(&harness);
    let exchange = &events.last().unwrap().1[0];
    assert_eq!(exchange["t"], "token_exchange");
    assert_eq!(exchange["record_id"], record["id"]);
    assert_eq!(
        (&exchange["host"], &exchange["path"]),
        (&json!("oauth2.googleapis.com"), &json!("/token"))
    );

    // An authorization is used once.
    let answer = harness.post("/v4/oauth/complete", complete).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (404, "state_unknown")
    );
    assert_eq!(harness.health().await["pending_authorizations"], 0);
}

#[tokio::test]
async fn a_refused_code_gives_the_status_and_a_word_of_the_provider_and_nothing_else() {
    let (harness, device, definitions) = node().await;
    let begun = begin(&harness, &device, &definitions, "google_workspace").await;
    let answer = harness
        .post(
            "/v4/oauth/complete",
            json!({"user_id": device.user_id, "state": begun["state"], "code": "bad",
                   "client": static_client()}),
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (502, "exchange_failed")
    );
    let failure = answer.json();
    assert_eq!(
        (
            &failure["used"],
            &failure["provider_status"],
            &failure["provider_error"]
        ),
        (&json!(true), &json!(400), &json!("invalid_grant"))
    );
    assert!(!String::from_utf8_lossy(&answer.body).contains(ACCESS));

    // An authorization of another account, a state the node did not give, and a key
    // without a delegation.
    let begun = begin(&harness, &device, &definitions, "google_workspace").await;
    let complete = |user_id: &str, state: &str| json!({"user_id": user_id, "state": state, "code": "4/code", "client": static_client()});
    let state = begun["state"].as_str().unwrap();
    let answer = harness
        .post("/v4/oauth/complete", complete("user-2", state))
        .await;
    assert_eq!(answer.code(), "user_mismatch");
    let answer = harness
        .post(
            "/v4/oauth/complete",
            complete("user-1", &format!("{state}x")),
        )
        .await;
    assert_eq!(answer.code(), "state_unknown");
    let stranger = Device::new("user-3", 3);
    let answer = harness
        .post(
            "/v4/oauth/begin",
            json!({"user_id": "user-3", "key_id": stranger.key_id(),
                   "definitions_sha256": definitions, "provider": "google_workspace",
                   "client": static_client(), "operator_state": "s"}),
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (409, "delegation_absent")
    );
    // A parameter the definition does not let a caller choose.
    let answer = harness
        .post(
            "/v4/oauth/begin",
            json!({"user_id": device.user_id, "key_id": device.key_id(),
                   "definitions_sha256": definitions, "provider": "google_workspace",
                   "client": static_client(), "params": {"redirect_uri": "https://evil.example"},
                   "operator_state": "s"}),
        )
        .await;
    assert_eq!(answer.code(), "not_allowed");
    // The off command ends the authorizations of the key with its delegation.
    device.off(&harness).await;
    let answer = harness
        .post("/v4/oauth/complete", complete("user-1", state))
        .await;
    assert_eq!(answer.code(), "state_unknown");
}

#[tokio::test]
async fn a_key_has_eight_authorizations_in_progress_and_the_ninth_takes_the_place_of_the_first() {
    let (harness, device, definitions) = node().await;
    let mut states = Vec::new();
    for _ in 0..8 {
        let begun = begin(&harness, &device, &definitions, "google_workspace").await;
        states.push(begun["state"].as_str().unwrap().to_string());
        harness.advance(1_000);
    }
    assert_eq!(harness.health().await["pending_authorizations"], 8);
    // The ninth begins: a user who closed the authorization window eight times in ten
    // minutes still connects. The one that began first is forgotten.
    let ninth = begin(&harness, &device, &definitions, "google_workspace").await;
    assert_eq!(harness.health().await["pending_authorizations"], 8);
    let complete = |state: &str| json!({"user_id": device.user_id, "state": state, "code": "4/code", "client": static_client()});
    let answer = harness
        .post("/v4/oauth/complete", complete(&states[0]))
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (404, "state_unknown")
    );
    // The second and the ninth are still in progress.
    let answer = harness
        .post("/v4/oauth/complete", complete(&states[1]))
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let answer = harness
        .post(
            "/v4/oauth/complete",
            complete(ninth["state"].as_str().unwrap()),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    // The authorizations of another key are not counted with those of this key.
    let other = Device::new("user-2", 2);
    other.delegate(&harness).await;
    begin(&harness, &other, &definitions, "google_workspace").await;
    assert_eq!(harness.health().await["pending_authorizations"], 7);
    // An authorization is gone 600 seconds after it began.
    harness.advance(600_001);
    assert_eq!(harness.health().await["pending_authorizations"], 0);
}

#[tokio::test]
async fn the_id_of_a_dynamically_registered_client_stays_with_its_authorization() {
    let (harness, device, definitions) = node().await;
    let answer = harness
        .post(
            "/v4/oauth/begin",
            json!({"user_id": device.user_id, "key_id": device.key_id(),
                   "definitions_sha256": definitions, "provider": "granola",
                   "client": {"client_id": "registered-client-7",
                              "redirect_uri": "https://pickle.com/oauth/callback"},
                   "operator_state": "s"}),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let state = answer.json()["state"].clone();
    // The call that completes the authorization carries no client id.
    let answer = harness
        .post(
            "/v4/oauth/complete",
            json!({"user_id": device.user_id, "state": state, "code": "c",
                   "client": {"client_id": "", "client_secret": "",
                              "redirect_uri": "https://pickle.com/oauth/callback",
                              "publishable_key": ""}}),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let sent = harness.stand_in.requests();
    assert_eq!(
        sent[0].form_value("client_id").as_deref(),
        Some("registered-client-7")
    );
    assert_eq!(sent[0].form_value("client_secret"), None);
    let record = answer.json()["record"].clone();
    assert_eq!(device.open(&record)["client_id"], "registered-client-7");

    // A refresh and a revocation carry none either: the node reads it from the record.
    let empty = json!({"client_id": "", "client_secret": "", "publishable_key": ""});
    let answer = harness
        .post(
            "/v4/refresh",
            json!({"user_id": device.user_id, "record": record,
                   "definitions_sha256": definitions, "client": empty}),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let sent = harness.stand_in.requests();
    assert_eq!(
        sent[1].form_value("grant_type").as_deref(),
        Some("refresh_token")
    );
    assert_eq!(
        sent[1].form_value("client_id").as_deref(),
        Some("registered-client-7")
    );
    // The provider has no revocation address: the call says so and sends nothing.
    let answer = harness
        .post(
            "/v4/revoke",
            json!({"user_id": device.user_id, "record": record,
                   "definitions_sha256": definitions, "client": empty}),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(answer.json()["revoked"], false);
    assert_eq!(harness.stand_in.requests().len(), 2);
    let events = device.events(&harness);
    let revocation = &events.last().unwrap().1[0];
    assert_eq!(
        (&revocation["t"], &revocation["sent"]),
        (&json!("token_revoke"), &json!(false))
    );
}

fn google_record(device: &Device, id: u8, token: Value) -> Value {
    device.record(
        id,
        Kind::Oauth,
        "google_workspace",
        &json!({"token": token, "obtained_ms": 5}),
    )
}

#[tokio::test]
async fn a_refresh_makes_a_record_of_the_same_id_and_is_answered_once_by_the_provider() {
    let (harness, device, definitions) = node().await;
    let record = google_record(
        &device,
        4,
        json!({"access_token": "ya29.old-access-token-0123456789", "refresh_token": REFRESH,
               "scope": "openid email", "expires_in": 10}),
    );
    let refresh = json!({
        "user_id": device.user_id, "record": record, "definitions_sha256": definitions,
        "client": {"client_id": "client-1.apps.example", "client_secret": "s3cr&t"},
        "context": "before a request",
    });
    let harness = Arc::new(harness);
    // Two refreshes of the same record at the same time: one request to the token address.
    let (first, second) = {
        let (one, other) = (harness.clone(), harness.clone());
        let (body, same) = (refresh.clone(), refresh.clone());
        tokio::join!(
            async move { one.post("/v4/refresh", body).await },
            async move { other.post("/v4/refresh", same).await },
        )
    };
    assert_eq!(first.status, 200, "{}", first.json());
    assert_eq!(second.status, 200, "{}", second.json());
    assert_eq!(first.body, second.body);
    let sent = harness.stand_in.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].form_value("refresh_token").as_deref(),
        Some(REFRESH)
    );
    // The new record: the same id, kind and provider, the token of the record with the
    // response written over it. The scope the response did not name stays.
    let refreshed = first.json()["record"].clone();
    assert_eq!(
        (&refreshed["id"], &refreshed["kind"], &refreshed["provider"]),
        (&record["id"], &record["kind"], &record["provider"])
    );
    assert_ne!(refreshed["nonce"], record["nonce"]);
    let token = device.open(&refreshed)["token"].clone();
    assert_eq!(
        token["access_token"],
        "ya29.refreshed-access-token-0123456789"
    );
    assert_eq!(token["refresh_token"], REFRESH);
    assert_eq!(token["scope"], "openid email");
    assert_eq!(first.json()["public"]["token"]["expires_in"], 3599);
    assert!(!String::from_utf8_lossy(&first.body).contains("ya29.refreshed"));

    // The same record once more, after the first refresh ended: the kept response, without
    // a request and without a record.
    let stored = harness.log.written().len();
    let again = harness.post("/v4/refresh", refresh.clone()).await;
    assert_eq!(again.body, first.body);
    assert_eq!(harness.stand_in.requests().len(), 1);
    assert_eq!(harness.log.written().len(), stored);
    // The kept response is gone with the delegation of the key.
    device.off(&harness).await;
    let answer = harness.post("/v4/refresh", refresh).await;
    assert_eq!(answer.code(), "delegation_absent");
}

#[tokio::test]
async fn a_refresh_the_provider_refuses_says_so_with_a_word_of_the_provider() {
    let (harness, device, definitions) = node().await;
    let client = json!({"client_id": "client-1.apps.example", "client_secret": "s3cr&t"});
    let record = google_record(
        &device,
        5,
        json!({"access_token": "ya29.old-access-token-0123456789", "refresh_token": "revoked"}),
    );
    let answer = harness
        .post(
            "/v4/refresh",
            json!({"user_id": device.user_id, "record": record,
                   "definitions_sha256": definitions, "client": client}),
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (502, "refresh_failed")
    );
    let failure = answer.json();
    assert_eq!(
        (
            &failure["used"],
            &failure["provider_status"],
            &failure["provider_error"]
        ),
        (&json!(true), &json!(400), &json!("invalid_grant"))
    );
    // A record without a refresh token: the record of the call is stored, and nothing is
    // sent.
    let sent = harness.stand_in.requests().len();
    let record = google_record(
        &device,
        6,
        json!({"access_token": "ya29.only-access-0123456789"}),
    );
    let answer = harness
        .post(
            "/v4/refresh",
            json!({"user_id": device.user_id, "record": record,
                   "definitions_sha256": definitions, "client": client}),
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (422, "record_invalid")
    );
    assert_eq!(answer.json()["used"], false);
    assert_eq!(harness.stand_in.requests().len(), sent);
    // A revocation names the refresh token, or the access token of a record without one.
    let answer = harness
        .post(
            "/v4/revoke",
            json!({"user_id": device.user_id, "record": record,
                   "definitions_sha256": definitions, "client": client}),
        )
        .await;
    assert_eq!(answer.json()["revoked"], true);
    let sent = harness.stand_in.requests();
    let revocation = sent.last().unwrap();
    assert_eq!(revocation.target, "/revoke");
    assert_eq!(
        revocation.form_value("token").as_deref(),
        Some("ya29.only-access-0123456789")
    );
    assert_eq!(
        revocation.form_value("token_type_hint").as_deref(),
        Some("access_token")
    );
}

#[tokio::test]
async fn a_merge_moves_the_refresh_token_of_an_earlier_record_inside_the_node() {
    let (harness, device, definitions) = node().await;
    let previous = google_record(
        &device,
        7,
        json!({"access_token": "ya29.earlier-access-0123456789", "refresh_token": REFRESH}),
    );
    let record = google_record(
        &device,
        8,
        json!({"access_token": "ya29.later-access-token-0123456789", "scope": "openid"}),
    );
    let merge = |record: &Value, previous: &Value| {
        json!({"user_id": device.user_id, "record": record, "previous": previous,
               "definitions_sha256": definitions, "context": "connected again"})
    };
    let answer = harness
        .post("/v4/oauth/merge", merge(&record, &previous))
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert!(!String::from_utf8_lossy(&answer.body).contains(REFRESH));
    let merged = answer.json()["record"].clone();
    assert_eq!(merged["id"], record["id"]);
    let token = device.open(&merged)["token"].clone();
    assert_eq!(token["access_token"], "ya29.later-access-token-0123456789");
    assert_eq!(token["refresh_token"], REFRESH);
    assert_eq!(answer.json()["public"]["has_refresh_token"], true);
    assert_eq!(answer.json()["public"]["obtained_ms"], 5);
    let events = device.events(&harness);
    let event = &events.last().unwrap().1[0];
    assert_eq!(
        (
            &event["t"],
            &event["record_id"],
            &event["previous_record_id"]
        ),
        (&json!("token_merge"), &record["id"], &previous["id"])
    );
    // A record that has a refresh token comes back as it is.
    let answer = harness
        .post("/v4/oauth/merge", merge(&previous, &record))
        .await;
    assert_eq!(answer.json()["record"], previous);
    // Records of two providers are not merged, and a token the operator domain held is not
    // moved into a record a node made.
    let other = device.record(9, Kind::Oauth, "microsoft", &json!({"token": {}}));
    let answer = harness
        .post("/v4/oauth/merge", merge(&record, &other))
        .await;
    assert_eq!(answer.code(), "not_allowed");
    let imported = device.record(
        10,
        Kind::OauthImported,
        "google_workspace",
        &json!({"token": {"access_token": "a", "refresh_token": REFRESH}, "obtained_ms": 1}),
    );
    let answer = harness
        .post("/v4/oauth/merge", merge(&record, &imported))
        .await;
    assert_eq!(answer.code(), "not_allowed");
    assert!(harness.stand_in.requests().is_empty());
}

#[tokio::test]
async fn a_definition_release_is_kept_by_the_hash_of_its_bytes() {
    let counted = Arc::new(AtomicUsize::new(0));
    let seen = counted.clone();
    let harness = Harness::start_with(Setup::default(), move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        Reply::with_body(404, &[], b"")
    })
    .await;
    let definitions = harness.define().await;
    assert_eq!(
        definitions,
        credential_enclave_protocol::encoding::hex(&Sha256::digest(
            crate::testing::definitions_bytes()
        ))
    );
    // The same bytes again: the same answer.
    assert_eq!(harness.define().await, definitions);
    // Bytes that break a rule of the definitions are not taken, and bytes above the limit
    // are not read.
    let broken = json!({"provider": {"client": "static", "unknown_key": 1}}).to_string();
    let answer = harness
        .post(
            "/v4/definitions",
            json!({"definitions": credential_enclave_protocol::encoding::b64u(broken.as_bytes())}),
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (403, "not_allowed")
    );
    assert_eq!(counted.load(Ordering::SeqCst), 0);
}
