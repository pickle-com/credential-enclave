//! Hidden definitions: a definition whose text is not in the definition file is used only
//! with its opening, an authorization under it begins by the call every authorization begins
//! by, the events of its calls state its host and its label, and its token stays in records
//! of a kind of its own.

use credential_enclave_protocol::definitions::hidden_name;
use credential_enclave_protocol::encoding::{b64u, to_json, Signed};
use credential_enclave_protocol::record::Kind;
use credential_enclave_protocol::statement::open_oauth_begin;
use serde_json::{json, Value};

use crate::testing::{definitions_bytes, Device, Harness, Reply, Seen, Setup};

const HOST: &str = "mcp.provider.test";
const LABEL: &str = "provider_test";
const MCP: &str = "https://mcp.provider.test/mcp";
const ACCESS: &str = "hidden-issued-access-token-0123456789";
const REFRESH: &str = "hidden-issued-refresh-token-0123456789";
const REFRESHED: &str = "hidden-refreshed-access-token-0123456789";

/// The opening of the hidden definition of these tests, with the token path `token`.
fn opening_with(token: &str) -> Vec<u8> {
    to_json(&json!({
        "salt": b64u(&[9u8; 32]),
        "label": LABEL,
        "host": HOST,
        "authorize": "/oauth/authorize",
        "token": token,
        "revoke": "/oauth/revoke",
        "client": "dynamic",
        "client_auth": "none",
        "resource": "/mcp",
        "api": {"exact": ["/mcp"], "prefixes": []},
    }))
}

fn opening() -> Vec<u8> {
    opening_with("/oauth/token")
}

/// A definition file: the definitions of the repository and the hidden definition of these
/// tests.
fn file() -> Vec<u8> {
    let mut entries: serde_json::Map<String, Value> =
        serde_json::from_slice(definitions_bytes()).unwrap();
    entries.insert(hidden_name(&opening()), Value::Null);
    serde_json::to_vec(&entries).unwrap()
}

/// The server of the hidden definition.
fn provider(seen: &Seen) -> Reply {
    match (seen.server_name.as_str(), seen.target.as_str()) {
        (HOST, "/oauth/token") => match seen.form_value("grant_type").as_deref() {
            Some("authorization_code") => Reply::json(
                200,
                &json!({"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 600,
                        "scope": "read", "token_type": "Bearer"}),
            ),
            _ => Reply::json(200, &json!({"access_token": REFRESHED, "expires_in": 600})),
        },
        (HOST, "/oauth/revoke") => Reply::with_body(200, &[], b"{}"),
        (HOST, "/mcp") => Reply::json(200, &json!({"result": "ok"})),
        _ => Reply::with_body(404, &[], b""),
    }
}

fn providers(defined: &Value) -> Vec<String> {
    defined["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap().to_string())
        .collect()
}

/// A node that was given the file and the opening, a device whose key is delegated to it, the
/// SHA-256 a call names the file by, and the name of the hidden definition.
async fn node() -> (Harness, Device, String, String) {
    let setup = Setup {
        hosts: vec![HOST],
        ..Setup::default()
    };
    let harness = Harness::start_with(setup, provider).await;
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    let answer = harness
        .post(
            "/v4/definitions",
            json!({"definitions": b64u(&file()), "openings": [b64u(&opening())]}),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let definitions = answer.json()["definitions_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    (harness, device, definitions, hidden_name(&opening()))
}

fn begin(device: &Device, definitions: &str, provider: &str) -> Value {
    json!({
        "user_id": device.user_id, "key_id": device.key_id(),
        "definitions_sha256": definitions, "provider": provider,
        "client": {"client_id": "registered-client-7",
                   "redirect_uri": "https://pickle.com/oauth/callback"},
        "params": {"scope": "read"}, "operator_state": "s",
    })
}

fn query_value(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.into_owned())
}

#[tokio::test]
async fn a_hidden_definition_is_used_only_with_its_opening() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    let name = hidden_name(&opening());
    // A caller chooses the release it names to a node by this capability.
    assert_eq!(
        harness.health().await["capabilities"],
        json!(["hidden_definitions"])
    );
    let give = |openings: Option<Value>| {
        let mut request = json!({"definitions": b64u(&file())});
        if let Some(openings) = openings {
            request["openings"] = openings;
        }
        harness.post("/v4/definitions", request)
    };

    // The file alone: the node takes it, and handles no call by a hidden definition.
    let answer = give(None).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert!(!providers(&answer.json()).contains(&name));
    let definitions = answer.json()["definitions_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let begun = || harness.post("/v4/oauth/begin", begin(&device, &definitions, &name));
    let answer = begun().await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (404, "definitions_unknown")
    );

    // An opening that differs in one value from the one the file names is an opening of no
    // hidden definition of the file. It refuses the request, with the opening beside it.
    let other = opening_with("/oauth/other");
    let answer = give(Some(json!([b64u(&opening()), b64u(&other)]))).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (403, "not_allowed")
    );
    assert_eq!(begun().await.code(), "definitions_unknown");
    for invalid in [json!("text"), json!([1]), json!(["not base64url!"])] {
        let answer = give(Some(invalid)).await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (400, "invalid_request")
        );
    }

    // With its opening the definition is one a call is handled by, and stays one when the
    // file is given again without it.
    let answer = give(Some(json!([b64u(&opening())]))).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert!(providers(&answer.json()).contains(&name));
    assert!(providers(&give(None).await.json()).contains(&name));
    assert_eq!(begun().await.status, 200);

    // A hidden definition of the file whose opening was not given, and a name the file does
    // not have.
    let unopened = crate::testing::definitions().hidden_names()[0].to_string();
    let answer = harness
        .post("/v4/oauth/begin", begin(&device, &definitions, &unopened))
        .await;
    assert_eq!(answer.code(), "definitions_unknown");
    let absent = hidden_name(&other);
    let answer = harness
        .post("/v4/oauth/begin", begin(&device, &definitions, &absent))
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (404, "provider_unknown")
    );
}

#[tokio::test]
async fn an_authorization_under_a_hidden_definition_begins_by_the_call_of_every_authorization() {
    let (harness, device, definitions, name) = node().await;
    // The same request, and the same statement: the statement names the definition by its
    // name, and has the members of the statement of a definition whose text is public.
    let answer = harness
        .post("/v4/oauth/begin", begin(&device, &definitions, &name))
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let begun = answer.json();
    let statement = Signed::from_value(&begun["statement"]).unwrap();
    let stated = open_oauth_begin(&harness.node.keys.sign_public(), &statement).unwrap();
    assert_eq!(stated.provider, name);
    let mut request = begin(&device, &definitions, "granola");
    request["params"] = json!({});
    let public = harness.post("/v4/oauth/begin", request).await;
    assert_eq!(public.status, 200, "{}", public.json());
    let members = |statement: &Value| -> Vec<String> {
        let signed = Signed::from_value(statement).unwrap();
        let body: Value = serde_json::from_slice(
            &credential_enclave_protocol::encoding::b64u_decode(&signed.body).unwrap(),
        )
        .unwrap();
        body.as_object().unwrap().keys().cloned().collect()
    };
    assert_eq!(
        members(&begun["statement"]),
        members(&public.json()["statement"])
    );
    // The address is one of the host of the definition, with the one PKCE challenge of the
    // node and the resource of the definition.
    let url = begun["authorization_url"].as_str().unwrap();
    assert_eq!(stated.authorization_url, url);
    assert!(url.starts_with("https://mcp.provider.test/oauth/authorize?response_type=code&"));
    assert_eq!(url.matches("code_challenge=").count(), 1);
    assert_eq!(
        query_value(url, "code_challenge_method").as_deref(),
        Some("S256")
    );
    assert_eq!(query_value(url, "resource").as_deref(), Some(MCP));
    assert_eq!(query_value(url, "scope").as_deref(), Some("read"));
    // A caller chooses the scope and no other parameter.
    let mut request = begin(&device, &definitions, &name);
    request["params"] = json!({"code_challenge": "known"});
    let answer = harness.post("/v4/oauth/begin", request).await;
    assert_eq!(answer.code(), "not_allowed");
}

#[tokio::test]
async fn the_token_of_a_hidden_definition_stays_in_records_of_its_own_kind() {
    let (harness, device, definitions, name) = node().await;
    let begun = harness
        .post("/v4/oauth/begin", begin(&device, &definitions, &name))
        .await;
    assert_eq!(begun.status, 200, "{}", begun.json());
    let empty = json!({"client_id": "", "client_secret": "", "publishable_key": "",
                       "redirect_uri": "https://pickle.com/oauth/callback"});
    let answer = harness
        .post(
            "/v4/oauth/complete",
            json!({"user_id": device.user_id, "state": begun.json()["state"], "code": "c",
                   "client": empty}),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    // The token was issued at the host of the definition and is in a record of the kind
    // `oauth_hidden`. The record names the definition, and every event of the definition
    // states the host of the definition as its provider, and its label.
    let sent = harness.stand_in.requests();
    assert_eq!(
        (sent[0].server_name.as_str(), sent[0].target.as_str()),
        (HOST, "/oauth/token")
    );
    assert_eq!(sent[0].form_value("resource").as_deref(), Some(MCP));
    assert!(sent[0].form_value("code_verifier").is_some());
    let record = answer.json()["record"].clone();
    assert_eq!(
        (&record["kind"], &record["provider"]),
        (&json!("oauth_hidden"), &json!(name))
    );
    assert_eq!(device.open(&record)["token"]["refresh_token"], REFRESH);
    let stated = |kind: &str| {
        let event = device.last_event(&harness);
        assert_eq!(
            (&event["t"], &event["provider"], &event["label"]),
            (&json!(kind), &json!(HOST), &json!(LABEL))
        );
        event
    };
    stated("token_exchange");

    // A refresh makes a record of the same kind.
    let call = |record: &Value| {
        json!({"user_id": device.user_id, "record": record,
               "definitions_sha256": definitions, "client": empty})
    };
    let answer = harness.post("/v4/refresh", call(&record)).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let record = answer.json()["record"].clone();
    assert_eq!(record["kind"], "oauth_hidden");
    stated("token_refresh");

    // A request with the token goes to the paths of the host the opening names.
    let forward = |record: &Value, url: &str| {
        let mut meta = call(record);
        meta["method"] = json!("POST");
        meta["url"] = json!(url);
        harness.frame("/v4/forward", meta, b"{}")
    };
    let answer = forward(&record, MCP).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let sent = harness.stand_in.requests();
    assert_eq!(
        sent.last().unwrap().header("authorization"),
        Some(format!("Bearer {REFRESHED}").as_str())
    );
    assert_eq!(stated("provider_request")["host"], HOST);
    for url in [
        "https://mcp.provider.test/oauth/token",
        "https://mcp.provider.test/other",
        "https://other.provider.test/mcp",
    ] {
        assert_eq!(forward(&record, url).await.code(), "not_allowed", "{url}");
    }

    // A merge takes two records of that kind.
    let later = device.record(
        5,
        Kind::OauthHidden,
        &name,
        &json!({"token": {"access_token": "hidden-later-access-token-0123456789"},
                "obtained_ms": 7}),
    );
    let mut merge = call(&later);
    merge["previous"] = record.clone();
    let answer = harness.post("/v4/oauth/merge", merge).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let merged = answer.json()["record"].clone();
    assert_eq!(merged["kind"], "oauth_hidden");
    assert_eq!(device.open(&merged)["token"]["refresh_token"], REFRESH);
    stated("token_merge");

    // A record of another kind under the name of the hidden definition is no record of it: a
    // node that does not know hidden definitions makes such a record with a definition of
    // the same name whose text is public. No call uses it with the hidden definition.
    let sent = harness.stand_in.requests().len();
    let foreign = device.record(
        6,
        Kind::Oauth,
        &name,
        &json!({"token": {"access_token": "issued-elsewhere-access-token-0123456789",
                          "refresh_token": "issued-elsewhere-refresh-token-0123456789"},
                "obtained_ms": 1}),
    );
    for path in ["/v4/refresh", "/v4/revoke"] {
        let answer = harness.post(path, call(&foreign)).await;
        assert_eq!(answer.code(), "not_allowed", "{path}");
    }
    assert_eq!(forward(&foreign, MCP).await.code(), "not_allowed");
    let mut merge = call(&foreign);
    merge["previous"] = record.clone();
    let answer = harness.post("/v4/oauth/merge", merge).await;
    assert_eq!(answer.code(), "not_allowed");
    // And a record of the hidden kind is used with no definition whose text is public.
    let misplaced = device.record(
        7,
        Kind::OauthHidden,
        "google_workspace",
        &json!({"token": {"access_token": ACCESS}, "obtained_ms": 1}),
    );
    let answer = forward(
        &misplaced,
        "https://gmail.googleapis.com/gmail/v1/users/me/profile",
    )
    .await;
    assert_eq!(answer.code(), "not_allowed");
    assert_eq!(harness.stand_in.requests().len(), sent);

    // The revocation goes to the revocation address of the host.
    let answer = harness.post("/v4/revoke", call(&record)).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(answer.json()["revoked"], true);
    let sent = harness.stand_in.requests();
    assert_eq!(
        (
            sent.last().unwrap().server_name.as_str(),
            sent.last().unwrap().target.as_str()
        ),
        (HOST, "/oauth/revoke")
    );
    assert_eq!(stated("token_revoke")["sent"], true);
}
