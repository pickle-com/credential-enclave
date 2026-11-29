//! The start of a node: its boot values, its readiness, its role and its attestation document.

use credential_enclave_protocol::binding::{Env, LogStore, Role};
use credential_enclave_protocol::release::Trust;
use credential_enclave_protocol::verification::{verify_node, Verifier};
use credential_enclave_protocol::FORMAT;
use serde_json::{json, Value};

use crate::testing::{Harness, Reply, Setup, LOG_ACCOUNT, LOG_BUCKETS, LOG_NAME, LOG_REGION};

fn no_provider(_: &crate::testing::Seen) -> Reply {
    Reply::with_body(404, &[], b"")
}

#[tokio::test]
async fn a_node_takes_its_boot_values_once_and_is_ready_once_it_was_filled() {
    let harness = Harness::unbooted(&[], no_provider).await;
    // Before the boot values: `health` and `boot` and no other call.
    let health = harness.health().await;
    assert_eq!(health["booted"], false);
    assert_eq!(health["env"], Value::Null);
    assert_eq!(health["role"], Value::Null);
    assert_eq!(health["ready"], false);
    for (method, path) in [
        ("GET", "/v4/attestation"),
        ("POST", "/v4/challenge"),
        ("POST", "/v4/commands"),
    ] {
        let answer = harness.send(method, path, b"{}".to_vec()).await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (503, "not_booted"),
            "{path}"
        );
        assert_eq!(answer.json()["used"], false);
    }
    // A node of the platform `local` takes boot values of the env `local` only.
    let mut other_env = harness.boot_values(Role::Call, 8);
    other_env["env"] = json!("prod");
    let refused = harness.post("/v4/boot", other_env).await;
    assert_eq!(
        (refused.status, refused.code().as_str()),
        (403, "not_allowed")
    );
    let mut no_slots = harness.boot_values(Role::Call, 8);
    no_slots["slots"] = json!(0);
    assert_eq!(
        harness.post("/v4/boot", no_slots).await.code(),
        "invalid_request"
    );
    assert_eq!(harness.health().await["booted"], false);

    let values = harness.boot_values(Role::Call, 8);
    let booted = harness.post("/v4/boot", values.clone()).await;
    assert_eq!(booted.status, 200);
    assert_eq!(booted.json()["node"], harness.node_id());
    // The same values again get the same answer, and other values change nothing.
    assert_eq!(harness.post("/v4/boot", values).await.json(), booted.json());
    let other = harness
        .post("/v4/boot", harness.boot_values(Role::Reserve, 8))
        .await;
    assert_eq!((other.status, other.code().as_str()), (403, "not_allowed"));
    let health = harness.health().await;
    assert_eq!(
        (
            &health["booted"],
            &health["env"],
            &health["role"],
            &health["slots"]
        ),
        (&json!(true), &json!("local"), &json!("call"), &json!(8))
    );

    // Ready: credentials for the log store within their time, and the word that the node
    // took over its delegations.
    assert_eq!(health["ready"], false);
    let stored = harness
        .post("/v4/log-store/credentials", harness.log_credentials())
        .await;
    assert_eq!(stored.status, 200);
    assert_eq!(harness.health().await["ready"], false);
    // The word names the node the caller filled. A call that names no node, and one that
    // names another node, leave this node unfilled: a node that started in the place of
    // another one holds none of the delegations that one took.
    let unnamed = harness.post("/v4/fill/complete", json!({})).await;
    assert_eq!(
        (unnamed.status, unnamed.code().as_str()),
        (400, "invalid_request")
    );
    let another = Harness::unbooted(&[], no_provider).await.node_id();
    let misdirected = harness
        .post("/v4/fill/complete", json!({"node": another}))
        .await;
    assert_eq!(
        (misdirected.status, misdirected.code().as_str()),
        (400, "wrong_node")
    );
    assert_eq!(harness.health().await["filled"], false);
    let filled = harness
        .post("/v4/fill/complete", json!({"node": harness.node_id()}))
        .await;
    assert_eq!(filled.json(), json!({"filled": true}));
    let health = harness.health().await;
    assert_eq!(
        (&health["filled"], &health["ready"]),
        (&json!(true), &json!(true))
    );
    // Credentials whose time passed are no credentials.
    harness.advance(3_600_001);
    let health = harness.health().await;
    assert_eq!(
        (&health["credentials_expires_ms"], &health["ready"]),
        (&json!(0), &json!(false))
    );
}

#[tokio::test]
async fn the_document_of_a_node_states_its_keys_its_env_its_role_and_its_log_store() {
    let harness = Harness::start().await;
    let attested = harness.get("/v4/attestation").await.json();
    assert_eq!(attested["v"], 4);
    assert_eq!(attested["platform"], "local");
    assert_eq!(attested["node"], harness.node_id());
    let trust = Trust::embedded().unwrap();
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let verifier = Verifier {
        trust: &trust,
        env: Env::Local,
        log: &log,
        format: FORMAT,
        local: true,
    };
    let binding = verify_node(&harness.material().await, &verifier, &[Role::Call]).unwrap();
    assert_eq!(binding.sign, harness.node.keys.sign_public());
    assert_eq!(binding.seal, harness.node.keys.seal_public());
    assert_eq!(binding.node(), harness.node_id());
    // The same document does not verify as a node of another role or of another log store.
    assert!(verify_node(&harness.material().await, &verifier, &[Role::Send]).is_err());
    let other_log = LogStore::new("another-log", LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let elsewhere = Verifier {
        log: &other_log,
        ..verifier
    };
    assert!(verify_node(&harness.material().await, &elsewhere, &[Role::Call]).is_err());
}

#[tokio::test]
async fn a_node_of_the_send_role_takes_no_call_that_brings_a_user_key() {
    let setup = Setup {
        role: Role::Send,
        ..Setup::default()
    };
    let harness = Harness::start_with(setup, no_provider).await;
    for path in [
        "/v4/log-store/credentials",
        "/v4/challenge",
        "/v4/commands",
        "/v4/delegations/query",
        "/v4/log/list",
        "/v4/transfer/give",
        "/v4/transfer/take",
        "/v4/fill/complete",
    ] {
        // The body is not read: a body of no form gets the same answer.
        let answer = harness.send("POST", path, b"not json".to_vec()).await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (403, "not_allowed"),
            "{path}"
        );
    }
    // A node of the send role is ready without credentials and without a fill.
    assert_eq!(harness.health().await["ready"], true);
}

#[tokio::test]
async fn an_unknown_path_and_an_unknown_method_are_invalid_requests() {
    let harness = Harness::start().await;
    let unknown = harness.post("/v4/nothing", json!({})).await;
    assert_eq!(
        (unknown.status, unknown.code().as_str()),
        (404, "invalid_request")
    );
    let method = harness.get("/v4/challenge").await;
    assert_eq!(
        (method.status, method.code().as_str()),
        (405, "invalid_request")
    );
    let large = harness
        .send("POST", "/v4/challenge", vec![b' '; 1024 * 1024 + 1])
        .await;
    assert_eq!((large.status, large.code().as_str()), (413, "too_large"));
}

/// The bytes a node answered on a connection it then closed.
async fn answer_of(connection: &mut tokio::io::DuplexStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut answer = Vec::new();
    connection.read_to_end(&mut answer).await.unwrap();
    String::from_utf8_lossy(&answer).into_owned()
}

#[tokio::test(start_paused = true)]
async fn the_body_of_a_request_has_30_seconds_from_the_arrival_of_its_head() {
    use tokio::io::AsyncWriteExt;
    use tokio::time::{sleep, Duration};

    let harness = Harness::unbooted(&[], no_provider).await;
    let body = harness.boot_values(Role::Call, 8).to_string();
    let head = format!(
        "POST /v4/boot HTTP/1.1\r\nhost: node\r\nconnection: close\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    let (front, back) = body.as_bytes().split_at(body.len() / 2);

    // A connection that waited 20 seconds for its request: the body still has 30 seconds
    // from the head, and the rest of it arrives 25 seconds after the head.
    let mut connection = harness.connect();
    sleep(Duration::from_secs(20)).await;
    connection.write_all(head.as_bytes()).await.unwrap();
    connection.write_all(front).await.unwrap();
    sleep(Duration::from_secs(25)).await;
    connection.write_all(back).await.unwrap();
    let answer = answer_of(&mut connection).await;
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert_eq!(harness.health().await["booted"], true);

    // A body that has not arrived 30 seconds after its head: the node answers and ends the
    // connection.
    let mut connection = harness.connect();
    connection.write_all(head.as_bytes()).await.unwrap();
    connection.write_all(front).await.unwrap();
    sleep(Duration::from_secs(31)).await;
    let answer = answer_of(&mut connection).await;
    assert!(answer.starts_with("HTTP/1.1 400 "), "{answer}");
    assert!(answer.contains("\"code\":\"invalid_request\""), "{answer}");

    // A connection that carries no request ends after 30 seconds, without a response.
    let mut connection = harness.connect();
    sleep(Duration::from_secs(31)).await;
    assert_eq!(answer_of(&mut connection).await, "");
}
