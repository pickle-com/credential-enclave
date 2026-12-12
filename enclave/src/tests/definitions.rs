//! The hidden definitions: a definition release states a definition by the name of an opening
//! (the hash of its bytes), the node uses it only with the opening of that name, a token of it
//! goes to the one host of that opening, and its record has a kind of its own.

use credential_enclave_protocol::definitions::{hidden_name, Opening};
use credential_enclave_protocol::encoding::{b64u, Signed};
use credential_enclave_protocol::record::Kind;
use credential_enclave_protocol::statement::open_oauth_begin;
use serde_json::{json, Value};

use crate::testing::{definitions_bytes, Answer, Device, Harness, Reply, Seen, Setup, LOG_HOST};

const HOST: &str = "mcp.hidden.example";
const ACCESS: &str = "hidden-access-token-0123456789";
const REFRESH: &str = "hidden-refresh-token-0123456789";

/// An opening of the tests: the host and the paths a token goes to.
fn opening_of(host: &str, paths: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "salt": b64u(&[9u8; 32]),
        "host": host,
        "client": "dynamic",
        "client_auth": "none",
        "authorize": "/oauth/authorize",
        "token": "/oauth/token",
        "revoke": "/oauth/revoke",
        "resource": format!("https://{host}/mcp"),
        "paths": paths,
    }))
    .unwrap()
}

fn opening(paths: &[&str]) -> Vec<u8> {
    opening_of(HOST, paths)
}

/// The definition file of the tests with hidden definitions beside its definitions: the name
/// of each.
fn file(hidden: &[&str]) -> Vec<u8> {
    let mut file: Value = serde_json::from_slice(definitions_bytes()).unwrap();
    for name in hidden {
        file[*name] = json!({});
    }
    serde_json::to_vec(&file).unwrap()
}

/// The definition file that states the hidden definition of an opening.
fn file_of(opening: &[u8]) -> Vec<u8> {
    file(&[&hidden_name(opening)])
}

fn name_of(opening: &[u8]) -> String {
    Opening::read(opening).unwrap().name().to_string()
}

/// `POST /v4/definitions` with a definition file and openings.
async fn define(harness: &Harness, file: &[u8], openings: &[&[u8]]) -> Answer {
    let openings: Vec<String> = openings.iter().map(|opening| b64u(opening)).collect();
    harness
        .post(
            "/v4/definitions",
            json!({"definitions": b64u(file), "openings": openings}),
        )
        .await
}

/// Gives the node a release and openings that pass, and returns the SHA-256 a call names the
/// release by.
async fn defined(harness: &Harness, file: &[u8], openings: &[&[u8]]) -> String {
    let answer = define(harness, file, openings).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    answer.json()["definitions_sha256"]
        .as_str()
        .unwrap()
        .to_string()
}

/// What the provider of the hidden definition answers.
fn provider(seen: &Seen) -> Reply {
    match (seen.server_name.as_str(), seen.target.as_str()) {
        (HOST, "/oauth/token") => Reply::json(
            200,
            &json!({"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 3600,
                    "scope": "read", "token_type": "Bearer", "session": "no-public-field"}),
        ),
        (HOST, "/oauth/revoke") => Reply::with_body(200, &[], b"{}"),
        (HOST, "/mcp" | "/mcp/v2") => Reply::json(200, &json!({"result": "ok"})),
        _ => Reply::with_body(404, &[], b""),
    }
}

async fn node() -> (Harness, Device) {
    let setup = Setup {
        hosts: vec![HOST],
        ..Setup::default()
    };
    let harness = Harness::start_with(setup, provider).await;
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    (harness, device)
}

fn meta(device: &Device, definitions: &str, record: &Value, url: &str) -> Value {
    json!({
        "user_id": device.user_id, "record": record, "definitions_sha256": definitions,
        "method": "POST", "url": url, "context": "calling the server",
    })
}

fn query_value(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

#[tokio::test]
async fn every_event_of_the_provider_of_a_hidden_definition_names_its_host() {
    // A hidden definition without a revocation address: its revocation sends no request, and
    // its merge sends none either. Both events name the one host of the definition all the
    // same, so the user reads that host in every event of the provider.
    let (harness, device) = node().await;
    let mut opening: Value = serde_json::from_slice(&opening(&["/mcp"])).unwrap();
    opening["revoke"] = Value::Null;
    let opening = serde_json::to_vec(&opening).unwrap();
    let name = name_of(&opening);
    let definitions = defined(&harness, &file_of(&opening), &[&opening]).await;
    let record_of = |id: u8, token: Value| {
        device.record(
            id,
            Kind::OauthHidden,
            &name,
            &json!({"token": token, "obtained_ms": 5}),
        )
    };
    let previous = record_of(7, json!({"access_token": ACCESS, "refresh_token": REFRESH}));
    let record = record_of(8, json!({"access_token": "hidden-later-access-0123456789"}));
    let answer = harness
        .post(
            "/v4/oauth/merge",
            json!({"user_id": device.user_id, "record": record, "previous": previous,
                   "definitions_sha256": definitions}),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let merge = device.last_event(&harness);
    assert_eq!(
        (&merge["t"], &merge["provider"], &merge["host"]),
        (&json!("token_merge"), &json!(name), &json!(HOST))
    );
    let empty = json!({"client_id": "", "client_secret": "", "publishable_key": ""});
    let answer = harness
        .post(
            "/v4/revoke",
            json!({"user_id": device.user_id, "record": record,
                   "definitions_sha256": definitions, "client": empty}),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(answer.json()["revoked"], false);
    let revoke = device.last_event(&harness);
    assert_eq!(
        (
            &revoke["t"],
            &revoke["provider"],
            &revoke["host"],
            &revoke["path"],
            &revoke["sent"]
        ),
        (
            &json!("token_revoke"),
            &json!(name),
            &json!(HOST),
            &json!(""),
            &json!(false)
        )
    );
    // No request went to the provider: the host is named, not asked.
    assert!(harness.stand_in.requests().is_empty());
}

#[tokio::test]
async fn the_health_of_a_node_names_the_capability_of_hidden_definitions() {
    let (harness, _device) = node().await;
    let health = harness.health().await;
    assert_eq!(health["capabilities"], json!(["hidden_definitions"]));
}

#[tokio::test]
async fn a_hidden_definition_is_used_only_with_its_opening_and_its_token_goes_to_its_one_host() {
    let (harness, device) = node().await;
    let opening = opening(&["/mcp"]);
    let name = name_of(&opening);
    let file = file_of(&opening);
    let address = format!("https://{HOST}/mcp");

    // The release without the opening: the node names the hidden definition among the
    // providers of the release, and a call that needs its definition is told to give it.
    let answer = define(&harness, &file, &[]).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let stated = answer.json();
    let definitions = stated["definitions_sha256"].as_str().unwrap().to_string();
    assert!(stated["providers"]
        .as_array()
        .unwrap()
        .contains(&json!(name)));
    assert_eq!(stated["opened"], json!([]));
    let begin = json!({
        "user_id": device.user_id, "key_id": device.key_id(),
        "definitions_sha256": definitions, "provider": name,
        "client": {"client_id": "pickle-client",
                   "redirect_uri": "https://pickle.com/oauth/callback"},
        "params": {"scope": "read"}, "operator_state": "s",
    });
    let answer = harness.post("/v4/oauth/begin", begin.clone()).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (404, "definitions_unknown")
    );
    let record = device.record(
        1,
        Kind::OauthHidden,
        &name,
        &json!({"token": {"access_token": ACCESS}, "obtained_ms": 1}),
    );
    let answer = harness
        .frame(
            "/v4/forward",
            meta(&device, &definitions, &record, &address),
            b"{}",
        )
        .await;
    assert_eq!(answer.code(), "definitions_unknown");
    // A name of that form the release does not state is no provider of it.
    let unstated = name_of(&opening_of("other.hidden.example", &["/mcp"]));
    let mut other = begin.clone();
    other["provider"] = json!(unstated);
    let answer = harness.post("/v4/oauth/begin", other).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (404, "provider_unknown")
    );
    // None of these calls wrote a record or sent a request: the caller sends each again once
    // the node has the opening.
    assert!(harness.stand_in.requests().is_empty());
    assert!(device.events(&harness).is_empty());

    // With the opening, the authorization is one of the host of the opening, with PKCE.
    let answer = define(&harness, &file, &[&opening]).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(answer.json()["opened"], json!([name]));
    let answer = harness.post("/v4/oauth/begin", begin).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let begun = answer.json();
    let url = begun["authorization_url"].as_str().unwrap();
    assert!(
        url.starts_with(&format!(
            "https://{HOST}/oauth/authorize?response_type=code&"
        )),
        "{url}"
    );
    assert_eq!(
        query_value(url, "code_challenge_method").as_deref(),
        Some("S256")
    );
    assert_eq!(
        query_value(url, "resource").as_deref(),
        Some(address.as_str())
    );
    assert_eq!(query_value(url, "scope").as_deref(), Some("read"));
    let statement = Signed::from_value(&begun["statement"]).unwrap();
    let signed = open_oauth_begin(&harness.node.keys.sign_public(), &statement).unwrap();
    assert_eq!(signed.provider, name);
    assert_eq!(signed.authorization_url, url);

    // The token is issued by that host, and the values of its response that leave the node
    // are the three every hidden definition has.
    let answer = harness
        .post(
            "/v4/oauth/complete",
            json!({"user_id": device.user_id, "state": begun["state"], "code": "c",
                   "client": {"client_id": "", "client_secret": "",
                              "redirect_uri": "https://pickle.com/oauth/callback",
                              "publishable_key": ""},
                   "context": "connecting"}),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let sent = harness.stand_in.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0].server_name.as_str(), sent[0].target.as_str()),
        (HOST, "/oauth/token")
    );
    assert_eq!(
        sent[0].form_value("grant_type").as_deref(),
        Some("authorization_code")
    );
    assert_eq!(
        sent[0].form_value("client_id").as_deref(),
        Some("pickle-client")
    );
    assert_eq!(
        sent[0].form_value("resource").as_deref(),
        Some(address.as_str())
    );
    assert!(sent[0].form_value("code_verifier").is_some());
    let response = answer.json();
    assert_eq!(
        response["public"]["token"],
        json!({"scope": "read", "expires_in": 3600, "token_type": "Bearer"})
    );
    let record = response["record"].clone();
    assert_eq!(record["provider"], json!(name));
    // The record of a hidden definition has the kind of its own: a node release that does not
    // know hidden definitions opens no record of that kind.
    assert_eq!(record["kind"], json!("oauth_hidden"));
    assert_eq!(device.open(&record)["token"]["access_token"], ACCESS);
    // The record of the log names the hidden definition and the address the node wrote to,
    // and it holds the opening: its hash is the name, so the user of the connection can show
    // anyone what the definition the release states by that name is.
    let exchange = device.last_event(&harness);
    assert_eq!(exchange["opening"], json!(b64u(&opening)));
    assert_eq!(hidden_name(&opening), name);
    assert_eq!(
        (
            &exchange["t"],
            &exchange["provider"],
            &exchange["host"],
            &exchange["path"]
        ),
        (
            &json!("token_exchange"),
            &json!(name),
            &json!(HOST),
            &json!("/oauth/token")
        )
    );

    // A request with the token goes to a path of the opening on that host.
    let answer = harness
        .frame(
            "/v4/forward",
            meta(&device, &definitions, &record, &address),
            b"{}",
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let sent = harness.stand_in.requests();
    assert_eq!(
        (sent[1].server_name.as_str(), sent[1].target.as_str()),
        (HOST, "/mcp")
    );
    assert_eq!(
        sent[1].header("authorization"),
        Some(format!("Bearer {ACCESS}").as_str())
    );
    let request = device.last_event(&harness);
    assert_eq!(
        (
            &request["t"],
            &request["provider"],
            &request["host"],
            &request["path"]
        ),
        (
            &json!("provider_request"),
            &json!(name),
            &json!(HOST),
            &json!("/mcp")
        )
    );
    // And to no other address: another path of the host, the token address, another host.
    for refused in [
        format!("https://{HOST}/mcp/v2"),
        format!("https://{HOST}/oauth/token"),
        format!("https://{HOST}/oauth/revoke"),
        "https://other.hidden.example/mcp".to_string(),
        "https://gmail.googleapis.com/gmail/v1/users/me/profile".to_string(),
    ] {
        let answer = harness
            .frame(
                "/v4/forward",
                meta(&device, &definitions, &record, &refused),
                b"{}",
            )
            .await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (403, "not_allowed"),
            "{refused}"
        );
    }
    assert_eq!(harness.stand_in.requests().len(), 2);

    // The refresh and the revocation of the token go to the same host.
    let empty = json!({"client_id": "", "client_secret": "", "publishable_key": ""});
    let answer = harness
        .post(
            "/v4/refresh",
            json!({"user_id": device.user_id, "record": record,
                   "definitions_sha256": definitions, "client": empty}),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let answer = harness
        .post(
            "/v4/revoke",
            json!({"user_id": device.user_id, "record": record,
                   "definitions_sha256": definitions, "client": empty}),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(answer.json()["revoked"], true);
    let sent = harness.stand_in.requests();
    assert_eq!(
        (sent[2].server_name.as_str(), sent[2].target.as_str()),
        (HOST, "/oauth/token")
    );
    assert_eq!(
        sent[2].form_value("grant_type").as_deref(),
        Some("refresh_token")
    );
    assert_eq!(
        (sent[3].server_name.as_str(), sent[3].target.as_str()),
        (HOST, "/oauth/revoke")
    );
    // Every connection of the node went to the log store or to the host of the opening.
    assert!(harness
        .platform
        .connections()
        .iter()
        .all(|(host, _)| host == LOG_HOST || host == HOST));
}

#[tokio::test]
async fn an_opening_the_release_does_not_state_is_refused_and_none_of_its_request_is_kept() {
    let harness = Harness::start().await;
    let opening = opening(&["/mcp"]);
    let name = name_of(&opening);
    let file = file_of(&opening);
    let refused = |answer: Answer| (answer.status, answer.code());
    let not_allowed = (403, "not_allowed".to_string());

    // Another path of the same host under the same salt is another opening, of a name the
    // release does not state. The request is refused, and the opening that would pass is not
    // kept either.
    let widened = self::opening(&["/mcp", "/admin"]);
    assert_ne!(name_of(&widened), name);
    assert_eq!(
        refused(define(&harness, &file, &[&opening, &widened]).await),
        not_allowed
    );
    assert_eq!(
        refused(define(&harness, &file, &[&widened]).await),
        not_allowed
    );
    let answer = define(&harness, &file, &[]).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(answer.json()["opened"], json!([]));

    // An opening of another host gives a name the release does not state.
    let moved = opening_of("other.hidden.example", &["/mcp"]);
    assert_eq!(
        refused(define(&harness, &file, &[&moved]).await),
        not_allowed
    );
    // A release that states the name of another opening opens with that opening and not with
    // this one.
    let renamed = file_of(&moved);
    assert_eq!(
        refused(define(&harness, &renamed, &[&opening]).await),
        not_allowed
    );
    let answer = define(&harness, &renamed, &[&moved]).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(answer.json()["opened"], json!([name_of(&moved)]));
    // An opening whose token address a request with a token could reach breaks a rule of
    // openings: it opens nothing, though the release states its name.
    let reaching = self::opening(&["/mcp", "/oauth/token"]);
    assert_eq!(
        refused(define(&harness, &file_of(&reaching), &[&reaching]).await),
        not_allowed
    );

    // The openings of a request are a list of at most 64 base64url texts.
    for openings in [
        json!("openings"),
        json!([7]),
        json!(["no base64url text!"]),
        json!(vec![b64u(&opening); 65]),
    ] {
        let answer = harness
            .post(
                "/v4/definitions",
                json!({"definitions": b64u(&file), "openings": openings}),
            )
            .await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (400, "invalid_request")
        );
    }
    let answer = define(&harness, &file, &[]).await;
    assert_eq!(answer.json()["opened"], json!([]));
    let most: Vec<&[u8]> = vec![&opening; 64];
    let answer = define(&harness, &file, &most).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(answer.json()["opened"], json!([name]));
}

#[tokio::test]
async fn a_token_is_used_under_the_opening_it_was_issued_under_and_under_no_other() {
    let (harness, device) = node().await;
    // Two releases state the hidden definition of one host under one salt: the second one
    // with one more path. The openings differ, so their names do.
    let first = opening(&["/mcp"]);
    let second = opening(&["/mcp", "/mcp/v2"]);
    let name = name_of(&first);
    assert_ne!(name_of(&second), name);
    let first_file = file_of(&first);
    let second_file = file_of(&second);
    let first_release = defined(&harness, &first_file, &[&first]).await;
    let second_release = defined(&harness, &second_file, &[&second]).await;
    assert_ne!(first_release, second_release);
    // The opening of one release does not open the other.
    let answer = define(&harness, &first_file, &[&second]).await;
    assert_eq!(answer.code(), "not_allowed");

    // A record of the first opening is used with the release that states that opening, at the
    // paths of that opening. The release of the changed opening has no definition for it:
    // the user makes the connection to the changed definition anew.
    let record = device.record(
        1,
        Kind::OauthHidden,
        &name,
        &json!({"token": {"access_token": ACCESS}, "obtained_ms": 1}),
    );
    let call = |release: &str, path: &str| {
        harness.frame(
            "/v4/forward",
            meta(&device, release, &record, &format!("https://{HOST}{path}")),
            b"{}",
        )
    };
    assert_eq!(call(&first_release, "/mcp").await.status, 200);
    assert_eq!(call(&first_release, "/mcp/v2").await.code(), "not_allowed");
    assert_eq!(
        call(&second_release, "/mcp").await.code(),
        "provider_unknown"
    );
    assert_eq!(
        call(&second_release, "/mcp/v2").await.code(),
        "provider_unknown"
    );
    // A release that states both openings keeps the two apart: the record of the first one
    // does not reach the path of the second one.
    let both = self::file(&[&name, &name_of(&second)]);
    let both_release = defined(&harness, &both, &[&first, &second]).await;
    assert_eq!(call(&both_release, "/mcp").await.status, 200);
    assert_eq!(call(&both_release, "/mcp/v2").await.code(), "not_allowed");
    assert!(harness
        .stand_in
        .requests()
        .iter()
        .all(|seen| seen.server_name == HOST));

    // A release that states no definition of that name has none for the record.
    let plain = harness.define().await;
    assert_eq!(call(&plain, "/mcp").await.code(), "provider_unknown");
    // The node keeps what it opened when a later request for the release carries nothing.
    let answer = define(&harness, &first_file, &[]).await;
    assert_eq!(answer.json()["opened"], json!([name]));
    assert_eq!(call(&first_release, "/mcp").await.status, 200);
}

#[tokio::test]
async fn a_record_of_a_hidden_definition_is_opened_only_under_its_own_kind() {
    let (harness, device) = node().await;
    let opening = opening(&["/mcp"]);
    let name = name_of(&opening);
    let release = defined(&harness, &file_of(&opening), &[&opening]).await;
    let token = json!({"token": {"access_token": ACCESS}, "obtained_ms": 1});
    let forward = |record: Value| {
        let meta = meta(&device, &release, &record, &format!("https://{HOST}/mcp"));
        async { harness.frame("/v4/forward", meta, b"{}").await }
    };
    let record = device.record(1, Kind::OauthHidden, &name, &token);
    assert_eq!(forward(record.clone()).await.status, 200);
    // The outside of a record that names the hidden definition under the kind of a definition
    // stated in full, and the other way round, is refused before the record is opened. Such a
    // record is one no node makes.
    let mut as_full = record.clone();
    as_full["kind"] = json!("oauth");
    let mut renamed = record.clone();
    renamed["provider"] = json!("github");
    let mut as_hidden = device.record(2, Kind::Oauth, "github", &token);
    as_hidden["kind"] = json!("oauth_hidden");
    for changed in [as_full, renamed, as_hidden] {
        let answer = forward(changed).await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (422, "record_invalid")
        );
    }
    assert_eq!(harness.stand_in.requests().len(), 1);
}

#[tokio::test]
async fn an_authorization_in_progress_completes_by_the_definition_it_began_with() {
    let (harness, device) = node().await;
    let opening = opening(&["/mcp"]);
    let name = name_of(&opening);
    let release = defined(&harness, &file_of(&opening), &[&opening]).await;
    let answer = harness
        .post(
            "/v4/oauth/begin",
            json!({
                "user_id": device.user_id, "key_id": device.key_id(),
                "definitions_sha256": release, "provider": name,
                "client": {"client_id": "pickle-client",
                           "redirect_uri": "https://pickle.com/oauth/callback"},
                "operator_state": "s",
            }),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let state = answer.json()["state"].clone();

    // The node takes eight other releases, so it no longer keeps the release the
    // authorization began with: a call that names it is told to give it again.
    for index in 0..8 {
        let other = name_of(&opening_of(&format!("h{index}.hidden.example"), &["/mcp"]));
        defined(&harness, &file(&[&other]), &[]).await;
    }
    let record = device.record(
        1,
        Kind::OauthHidden,
        &name,
        &json!({"token": {"access_token": ACCESS}, "obtained_ms": 1}),
    );
    let answer = harness
        .frame(
            "/v4/forward",
            meta(&device, &release, &record, &format!("https://{HOST}/mcp")),
            b"{}",
        )
        .await;
    assert_eq!(answer.code(), "definitions_unknown");

    // The authorization still completes, at the token address of the opening it began with.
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
    assert_eq!(answer.json()["record"]["provider"], json!(name));
    assert_eq!(answer.json()["record"]["kind"], json!("oauth_hidden"));
    let sent = harness.stand_in.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0].server_name.as_str(), sent[0].target.as_str()),
        (HOST, "/oauth/token")
    );
}
