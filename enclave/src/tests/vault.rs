//! The vault calls: a value leaves a node sealed to a key or to a verified node, after the
//! record of its use is stored, and only for a place it is bound to.

use std::time::Duration;

use credential_enclave_protocol::binding::Role;
use credential_enclave_protocol::encoding::{b64u, hex};
use credential_enclave_protocol::record::Kind;
use credential_enclave_protocol::vault::{device_plaintext, Reach, Receiver, SealedValue};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::testing::{Device, Harness, Mode, Reply, Seen, Setup};

const VALUE: &str = "sk-test-value-0123456789abcdef";
const PLACEHOLDER: &str = "PLACEHOLDER_0123456789";
const SITE: &str = "api.example.com";

fn no_provider(_: &Seen) -> Reply {
    Reply::with_body(404, &[], b"")
}

/// A node of the call role with a device whose key is delegated to it.
async fn call_node() -> (Harness, Device) {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    (harness, device)
}

/// A node of the send role whose stand-in plays the site of the request values.
async fn send_node(handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Harness {
    let setup = Setup {
        role: Role::Send,
        hosts: vec![SITE],
        ..Setup::default()
    };
    Harness::start_with(setup, handler).await
}

/// A record of kind `vault_secret` as the secure program makes it.
fn named_secret(device: &Device, id: u8, value: &str, sites: Value, slots: Value) -> Value {
    let reach = Reach::from_values(&sites, &slots).unwrap();
    let plaintext = device_plaintext(value, "API_KEY", &reach).unwrap();
    let plaintext: Value = serde_json::from_slice(&plaintext).unwrap();
    device.record(id, Kind::VaultSecret, "vault", &plaintext)
}

/// The caller of `vault/release`: the key pair it makes for one call.
fn receiver() -> Receiver {
    Receiver::from_random(&[9u8; 32])
}

fn release(device: &Device, source: Value, field: &str, origin: &str) -> Value {
    let mut request = json!({
        "user_id": device.user_id, "field": field, "origin": origin,
        "seal_to": receiver().seal_to(), "context": "typing into a page",
    });
    for (key, value) in source.as_object().unwrap() {
        request[key] = value.clone();
    }
    request
}

/// Opens `sealed` of a response as the caller that asked for `field` of `id` at `origin`.
fn opened(answer: &Value, device: &Device, id: &str, field: &str, origin: &str) -> Option<String> {
    let sealed: SealedValue = serde_json::from_value(answer["sealed"].clone()).ok()?;
    let value = receiver()
        .open(&device.user_id, id, field, origin, &sealed)
        .ok()?;
    String::from_utf8(value.to_vec()).ok()
}

#[tokio::test]
async fn a_value_is_released_under_a_seal_after_its_record_is_stored() {
    let (harness, device) = call_node().await;
    let password = device.record(
        1,
        Kind::VaultPassword,
        "vault",
        &json!({"value": "hunter2-pw"}),
    );
    let id = password["id"].as_str().unwrap();
    let origin = "https://login.example.com";

    // Without `seal_to` the call is no call: nothing reaches the log store.
    let stored = harness.stand_in.seen().len();
    let mut unsealed = release(&device, json!({"record": password}), "password", origin);
    unsealed.as_object_mut().unwrap().remove("seal_to");
    let answer = harness.post("/v4/vault/release", unsealed).await;
    assert_eq!(answer.code(), "invalid_request");
    assert_eq!(harness.stand_in.seen().len(), stored);

    // The store confirms late: there is no response before it did.
    harness
        .log
        .answer_writes(Mode::Late(Duration::from_millis(400)));
    let started = tokio::time::Instant::now();
    let request = release(&device, json!({"record": password}), "password", origin);
    let answer = harness.post("/v4/vault/release", request.clone()).await;
    assert!(started.elapsed() >= Duration::from_millis(400));
    assert_eq!(answer.status, 200, "{}", answer.json());
    harness.log.answer_writes(Mode::Confirm);
    // The value opens with the private key of the caller under the account, the record, the
    // field and the origin of the call, and under nothing else. It is nowhere in the clear.
    let response = answer.json();
    assert!(!String::from_utf8_lossy(&answer.body).contains("hunter2-pw"));
    assert_eq!(
        opened(&response, &device, id, "password", origin).as_deref(),
        Some("hunter2-pw")
    );
    assert_eq!(
        opened(&response, &device, id, "password", "https://evil.example"),
        None
    );
    assert_eq!(opened(&response, &device, id, "card_cvc", origin), None);
    let events = device.events(&harness);
    let event = &events.last().unwrap().1[0];
    assert_eq!(
        (
            &event["t"],
            &event["record_id"],
            &event["kind"],
            &event["field"],
            &event["origin"]
        ),
        (
            &json!("secret_release"),
            &json!(id),
            &json!("vault_password"),
            &json!("password"),
            &json!(origin)
        )
    );
    assert_eq!(event["name"], "");

    // The origin is what a browser gives as the origin of a document: a name a browser takes
    // for a host is no reason to refuse a login, and the record states the origin as it is.
    for origin in [
        "https://some_name.example.com",
        "https://[2001:db8::1]:8443",
        "https://localhost:3000",
    ] {
        let answer = harness
            .post(
                "/v4/vault/release",
                release(&device, json!({"record": password}), "password", origin),
            )
            .await;
        assert_eq!(answer.status, 200, "{origin}: {}", answer.json());
        assert_eq!(
            opened(&answer.json(), &device, id, "password", origin).as_deref(),
            Some("hunter2-pw"),
            "{origin}"
        );
        assert_eq!(device.last_event(&harness)["origin"], origin);
    }
    // A text that is no origin: nothing reaches the log store.
    let stored = harness.log.written().len();
    for origin in [
        "http://login.example.com",
        "https://",
        "https://login.example.com/",
        "https://login.example.com/path",
        "https://user@login.example.com",
        "https://login.example.com?next",
        "https://login example.com",
    ] {
        let answer = harness
            .post(
                "/v4/vault/release",
                release(&device, json!({"record": password}), "password", origin),
            )
            .await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (400, "invalid_request"),
            "{origin}"
        );
    }
    assert_eq!(harness.log.written().len(), stored);
    // A store that does not confirm: no value.
    harness.log.answer_writes(Mode::Status(500));
    let answer = harness.post("/v4/vault/release", request).await;
    assert_eq!(answer.code(), "log_store_unavailable");
    assert!(answer.json().get("sealed").is_none());
    harness.log.answer_writes(Mode::Confirm);

    // A TOTP seed stays in the node: what leaves is the code of the node time.
    let seed = "JBSWY3DPEHPK3PXP";
    let totp = device.record(2, Kind::VaultTotp, "vault", &json!({"value": seed}));
    let before = harness.node.now_ms();
    let answer = harness
        .post(
            "/v4/vault/release",
            release(&device, json!({"record": totp}), "totp", origin),
        )
        .await;
    let code = opened(
        &answer.json(),
        &device,
        totp["id"].as_str().unwrap(),
        "totp",
        origin,
    )
    .unwrap();
    let codes = [before, harness.node.now_ms()]
        .map(|time_ms| credential_enclave_protocol::totp::totp(seed, time_ms).unwrap());
    assert!(codes.contains(&code), "{code}");
    assert!(!String::from_utf8_lossy(&answer.body).contains(seed));
    assert_eq!(
        device.events(&harness).last().unwrap().1[0]["t"],
        "totp_code"
    );
    // A kind and a field that do not belong together, before any record.
    let stored = harness.log.written().len();
    let answer = harness
        .post(
            "/v4/vault/release",
            release(&device, json!({"record": totp}), "password", origin),
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (403, "not_allowed")
    );
    assert_eq!(harness.log.written().len(), stored);
}

#[tokio::test]
async fn a_named_secret_is_released_only_for_an_origin_it_is_bound_to() {
    let (harness, device) = call_node().await;
    let page = named_secret(&device, 3, VALUE, json!(["shop.example"]), json!(["field"]));
    let id = page["id"].as_str().unwrap();
    // The host of the value and a host below it.
    for origin in ["https://shop.example", "https://pay.shop.example:8443"] {
        let answer = harness
            .post(
                "/v4/vault/release",
                release(&device, json!({"record": page}), "value", origin),
            )
            .await;
        assert_eq!(answer.status, 200, "{}", answer.json());
        assert_eq!(
            opened(&answer.json(), &device, id, "value", origin).as_deref(),
            Some(VALUE)
        );
    }
    assert_eq!(
        device.events(&harness).last().unwrap().1[0]["name"],
        "API_KEY"
    );
    // Another origin: the record of the attempt is stored, and no value leaves.
    let stored = device.events(&harness).len();
    let origin = "https://notshop.example";
    let answer = harness
        .post(
            "/v4/vault/release",
            release(&device, json!({"record": page}), "value", origin),
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (403, "not_allowed")
    );
    assert!(answer.json().get("sealed").is_none());
    let events = device.events(&harness);
    assert_eq!(events.len(), stored + 1);
    assert_eq!(events.last().unwrap().1[0]["origin"], origin);
    // A text in the place of the host that is no host is in no list of hosts: the value is
    // not bound to such an origin, also when the text ends like a host of the value.
    for origin in [
        "https://some_name.shop.example",
        "https://Shop.example",
        "https://shop.example:80a",
        "https://[2001:db8::1]",
    ] {
        let stored = device.events(&harness).len();
        let answer = harness
            .post(
                "/v4/vault/release",
                release(&device, json!({"record": page}), "value", origin),
            )
            .await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (403, "not_allowed"),
            "{origin}"
        );
        assert!(answer.json().get("sealed").is_none());
        let events = device.events(&harness);
        assert_eq!(events.len(), stored + 1, "{origin}");
        assert_eq!(events.last().unwrap().1[0]["origin"], origin);
    }
    // A request value is put into requests and handed to no caller.
    let request_value = named_secret(
        &device,
        4,
        VALUE,
        json!([SITE]),
        json!(["header:authorization"]),
    );
    let answer = harness
        .post(
            "/v4/vault/release",
            release(
                &device,
                json!({"record": request_value}),
                "value",
                &format!("https://{SITE}"),
            ),
        )
        .await;
    assert_eq!(answer.code(), "not_allowed");
    assert!(answer.json().get("sealed").is_none());
}

#[tokio::test]
async fn a_value_is_released_for_the_keypad_of_a_call_to_a_number_it_is_bound_to() {
    let (harness, device) = call_node().await;
    let number = "tel:+8215881234";
    let pressed = named_secret(
        &device,
        5,
        "9001011234567",
        json!([number]),
        json!(["keypad"]),
    );
    let id = pressed["id"].as_str().unwrap();
    // The number of the value: the record of the use names the call, and the value leaves
    // under the seal of the caller.
    let answer = harness
        .post(
            "/v4/vault/release",
            release(&device, json!({"record": pressed}), "value", number),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(
        opened(&answer.json(), &device, id, "value", number).as_deref(),
        Some("9001011234567")
    );
    let events = device.events(&harness);
    assert_eq!(events.last().unwrap().1[0]["t"], "secret_release");
    assert_eq!(events.last().unwrap().1[0]["origin"], number);
    // Another number and a web page: the record of the attempt is stored, and no value leaves.
    for origin in ["tel:+8215881235", "https://shop.example"] {
        let stored = device.events(&harness).len();
        let answer = harness
            .post(
                "/v4/vault/release",
                release(&device, json!({"record": pressed}), "value", origin),
            )
            .await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (403, "not_allowed"),
            "{origin}"
        );
        assert!(answer.json().get("sealed").is_none());
        let events = device.events(&harness);
        assert_eq!(events.len(), stored + 1, "{origin}");
        assert_eq!(events.last().unwrap().1[0]["origin"], origin);
    }
    // A value that is typed into pages is pressed on no keypad.
    let page = named_secret(&device, 6, VALUE, json!(["shop.example"]), json!(["field"]));
    let answer = harness
        .post(
            "/v4/vault/release",
            release(&device, json!({"record": page}), "value", number),
        )
        .await;
    assert_eq!(answer.code(), "not_allowed");
    assert!(answer.json().get("sealed").is_none());
    // A number in another form is no origin: nothing is recorded.
    let stored = device.events(&harness).len();
    let answer = harness
        .post(
            "/v4/vault/release",
            release(&device, json!({"record": pressed}), "value", "tel:15881234"),
        )
        .await;
    assert_eq!(answer.code(), "invalid_request");
    assert_eq!(device.events(&harness).len(), stored);
}

fn bound_request(slot: &str, host: &str, body: &[u8]) -> Value {
    json!({
        "method": "POST", "host": host, "path": "/v1/chat", "query": "",
        "slot": slot, "placeholder": PLACEHOLDER,
        "body_bytes": body.len(),
        "body_sha256": match body.is_empty() { true => String::new(), false => hex(&Sha256::digest(body)) },
    })
}

async fn handoff(
    call: &Harness,
    device: &Device,
    source: Value,
    to: &Harness,
    request: Value,
) -> crate::testing::Answer {
    let mut body = json!({
        "user_id": device.user_id, "to": to.material().await, "request": request,
        "context": "calling the api",
    });
    for (key, value) in source.as_object().unwrap() {
        body[key] = value.clone();
    }
    call.post("/v4/vault/handoff", body).await
}

#[tokio::test]
async fn a_request_value_is_handed_to_a_verified_node_of_the_send_role_for_its_host_only() {
    let (call, device) = call_node().await;
    let send = send_node(no_provider).await;
    let record = named_secret(
        &device,
        5,
        VALUE,
        json!([SITE]),
        json!(["header:authorization"]),
    );
    let request = bound_request("header:authorization", SITE, b"");

    // A node of another role, and material that verifies as no node: no record.
    let stored = call.log.written().len();
    let other = Harness::start().await;
    let answer = handoff(
        &call,
        &device,
        json!({"record": record}),
        &other,
        request.clone(),
    )
    .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (403, "peer_unverified")
    );
    let mut forged = json!({
        "user_id": device.user_id, "record": record, "request": request,
        "to": {"document": "AAAA"},
    });
    let answer = call.post("/v4/vault/handoff", forged.clone()).await;
    assert_eq!(answer.code(), "peer_unverified");
    forged["to"] = json!({});
    assert_eq!(
        call.post("/v4/vault/handoff", forged).await.code(),
        "peer_unverified"
    );
    assert_eq!(call.log.written().len(), stored);

    // A host and a slot the value is not bound to: the record of the attempt is stored, and
    // no envelope leaves.
    for refused in [
        bound_request("header:authorization", "files.example.com", b""),
        bound_request("header:x-api-key", SITE, b""),
    ] {
        let stored = device.events(&call).len();
        let answer = handoff(
            &call,
            &device,
            json!({"record": record}),
            &send,
            refused.clone(),
        )
        .await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (403, "not_allowed")
        );
        assert!(answer.json().get("envelope").is_none());
        let events = device.events(&call);
        assert_eq!(events.len(), stored + 1);
        let event = &events.last().unwrap().1[0];
        assert_eq!(
            (&event["t"], &event["host"], &event["slot"]),
            (&json!("secret_request"), &refused["host"], &refused["slot"])
        );
    }
    // A value too short for the search of a response to find.
    let short = named_secret(
        &device,
        6,
        "short",
        json!([SITE]),
        json!(["header:authorization"]),
    );
    let answer = handoff(
        &call,
        &device,
        json!({"record": short}),
        &send,
        request.clone(),
    )
    .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (422, "record_invalid")
    );
    // A value that is typed into pages is put into no request.
    let page = named_secret(&device, 7, VALUE, json!([SITE]), json!(["field"]));
    let answer = handoff(
        &call,
        &device,
        json!({"record": page}),
        &send,
        request.clone(),
    )
    .await;
    assert_eq!(answer.code(), "not_allowed");

    let answer = handoff(&call, &device, json!({"record": record}), &send, request).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert!(!String::from_utf8_lossy(&answer.body).contains(VALUE));
    assert_eq!(answer.json()["envelope"]["to"], send.node_id());
    let event = device.last_event(&call);
    assert_eq!(
        (&event["name"], &event["path"]),
        (&json!("API_KEY"), &json!("/v1/chat"))
    );
}

/// Hands the value of `record` off for a request with `body` and returns the meta of the
/// `vault/send` call that carries the envelope.
async fn envelope_for(
    call: &Harness,
    device: &Device,
    record: &Value,
    send: &Harness,
    slot: &str,
    body: &[u8],
) -> Value {
    let answer = handoff(
        call,
        device,
        json!({"record": record}),
        send,
        bound_request(slot, SITE, body),
    )
    .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    answer.json()["envelope"].clone()
}

#[tokio::test]
async fn an_envelope_sends_one_request_with_the_value_at_its_place() {
    let (call, device) = call_node().await;
    let send = send_node(|seen| match seen.target.as_str() {
        "/v1/chat" if seen.body.starts_with(b"{\"echo\"") => {
            let token = seen.header("authorization").unwrap_or_default().to_string();
            Reply::json(200, &json!({"you_sent": token}))
        }
        "/v1/chat" if seen.body.starts_with(b"{\"move\"") => Reply::with_body(
            302,
            &[("location", "https://api.example.com/elsewhere")],
            b"",
        ),
        _ => Reply::json(200, &json!({"ok": true})),
    })
    .await;
    let record = named_secret(
        &device,
        8,
        VALUE,
        json!([SITE]),
        json!(["header:authorization"]),
    );
    let headers = json!([
        ["Authorization", format!("Bearer {PLACEHOLDER}")],
        ["Content-Type", "application/json"]
    ]);
    let body = b"{\"prompt\":\"hi\"}";
    let envelope = envelope_for(&call, &device, &record, &send, "header:authorization", body).await;

    // A body that is not the body the envelope names: the request is not sent, and the
    // number of the envelope is not used.
    let meta = json!({"envelope": envelope, "headers": headers});
    let answer = send
        .frame("/v4/vault/send", meta.clone(), b"{\"prompt\":\"ho\"}")
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (400, "invalid_request")
    );
    assert!(send.stand_in.requests().is_empty());

    let answer = send.frame("/v4/vault/send", meta.clone(), body).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let (head, response, end) = answer.stream();
    assert_eq!(head["status"], 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&response).unwrap(),
        json!({"ok": true})
    );
    assert_eq!(end, json!({"complete": true}));
    // The request the site received: the value in the slot of the envelope, the body of the
    // caller, and a connection for this one request.
    let sent = send.stand_in.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0].method.as_str(), sent[0].target.as_str()),
        ("POST", "/v1/chat")
    );
    assert_eq!(
        sent[0].header("authorization"),
        Some(format!("Bearer {VALUE}").as_str())
    );
    assert_eq!(sent[0].header("connection"), Some("close"));
    assert_eq!(sent[0].header("accept-encoding"), Some("identity"));
    assert_eq!(sent[0].body, body);
    // The node of the send role wrote no record and reached no log store, and the node of
    // the call role connected to its log store and to no host of a request.
    assert!(send.log.written().is_empty());
    assert!(send
        .platform
        .connections()
        .iter()
        .all(|(host, port)| (host.as_str(), *port) == (SITE, 443)));
    assert!(call
        .platform
        .connections()
        .iter()
        .all(|(host, _)| host == crate::testing::LOG_HOST));
    let counts = send.health().await["counts"].clone();
    assert_eq!(
        (
            &counts["calls_started"],
            &counts["calls_succeeded"],
            &counts["calls_delegation_absent"]
        ),
        (&json!(1), &json!(1), &json!(0))
    );

    // The same envelope a second time sends nothing.
    let answer = send.frame("/v4/vault/send", meta, body).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (400, "bad_challenge")
    );
    assert_eq!(send.stand_in.requests().len(), 1);
    // An envelope of another node of the send role does not open here.
    let other = send_node(no_provider).await;
    let elsewhere = envelope_for(
        &call,
        &device,
        &record,
        &other,
        "header:authorization",
        body,
    )
    .await;
    let answer = send
        .frame(
            "/v4/vault/send",
            json!({"envelope": elsewhere, "headers": headers}),
            body,
        )
        .await;
    assert_eq!(answer.code(), "wrong_node");

    // A response that holds the value does not leave, and a redirection is not followed.
    let echo = b"{\"echo\":true}";
    let envelope = envelope_for(&call, &device, &record, &send, "header:authorization", echo).await;
    let answer = send
        .frame(
            "/v4/vault/send",
            json!({"envelope": envelope, "headers": headers}),
            echo,
        )
        .await;
    assert_eq!(answer.status, 200);
    let (_, response, end) = answer.stream();
    assert!(!String::from_utf8_lossy(&response).contains(VALUE));
    assert_eq!(
        (&end["complete"], &end["code"]),
        (&json!(false), &json!("response_withheld"))
    );
    let moved = b"{\"move\":true}";
    let envelope = envelope_for(
        &call,
        &device,
        &record,
        &send,
        "header:authorization",
        moved,
    )
    .await;
    let sent = send.stand_in.requests().len();
    let answer = send
        .frame(
            "/v4/vault/send",
            json!({"envelope": envelope, "headers": headers}),
            moved,
        )
        .await;
    let (head, _, end) = answer.stream();
    assert_eq!(
        (&head["status"], &end["complete"]),
        (&json!(302), &json!(true))
    );
    assert_eq!(send.stand_in.requests().len(), sent + 1);

    // An envelope whose end passed sends nothing.
    let envelope = envelope_for(&call, &device, &record, &send, "header:authorization", body).await;
    send.advance(30_001);
    let answer = send
        .frame(
            "/v4/vault/send",
            json!({"envelope": envelope, "headers": headers}),
            body,
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (400, "bad_challenge")
    );
    assert_eq!(send.stand_in.requests().len(), sent + 1);
}

#[tokio::test]
async fn a_value_of_the_operator_domain_is_stored_under_the_user_key_of_a_delegation() {
    let (harness, device) = call_node().await;
    let store = |extra: Value| {
        let mut request =
            json!({"user_id": device.user_id, "key_id": device.key_id(), "context": "storing"});
        for (key, value) in extra.as_object().unwrap() {
            request[key] = value.clone();
        }
        request
    };
    let answer = harness
        .post(
            "/v4/store",
            store(
                json!({"kind": "vault_secret", "name": "OPENAI_API_KEY", "sites": [SITE],
                         "slots": ["header:authorization"], "value": VALUE}),
            ),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert!(!String::from_utf8_lossy(&answer.body).contains(VALUE));
    let record = answer.json()["record"].clone();
    assert_eq!(
        (&record["kind"], &record["provider"], &record["key_id"]),
        (
            &json!("vault_secret"),
            &json!("vault"),
            &json!(device.key_id())
        )
    );
    // The record opens under the user key, and its plaintext says where the value came from.
    assert_eq!(
        device.open(&record),
        json!({"value": VALUE, "name": "OPENAI_API_KEY", "sites": [SITE],
               "slots": ["header:authorization"], "source": "operator"})
    );
    let event = device.last_event(&harness);
    assert_eq!(
        (
            &event["t"],
            &event["record_id"],
            &event["kind"],
            &event["name"],
            &event["sites"]
        ),
        (
            &json!("secret_store"),
            &record["id"],
            &json!("vault_secret"),
            &json!("OPENAI_API_KEY"),
            &json!([SITE])
        )
    );
    let answer = harness
        .post(
            "/v4/store",
            store(json!({"kind": "vault_password", "value": "generated-pw"})),
        )
        .await;
    assert_eq!(
        device.open(&answer.json()["record"]),
        json!({"value": "generated-pw", "source": "operator"})
    );
    let answer = harness
        .post(
            "/v4/store",
            store(
                json!({"kind": "app_password", "username": "tester", "password": "abcdefgh1234"}),
            ),
        )
        .await;
    let record = answer.json()["record"].clone();
    assert_eq!(
        (&record["kind"], &record["provider"]),
        (&json!("app_password"), &json!("naver_mail"))
    );
    assert_eq!(device.open(&record)["source"], "operator");

    // A value that may go to every place is stored like a value of listed places.
    let answer = harness
        .post(
            "/v4/store",
            store(json!({"kind": "vault_secret", "name": "ANY", "sites": "any", "slots": ["field", "keypad"], "value": VALUE})),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(
        device.open(&answer.json()["record"]),
        json!({"value": VALUE, "name": "ANY", "sites": "any",
               "slots": ["field", "keypad"], "source": "operator"})
    );
    assert_eq!(device.last_event(&harness)["sites"], json!("any"));

    // A reach that is none is not stored, and a value above the limit is not read.
    let stored = harness.log.written().len();
    let answer = harness
        .post(
            "/v4/store",
            store(json!({"kind": "vault_secret", "name": "ANY", "sites": "any", "slots": ["path"], "value": VALUE})),
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (400, "invalid_request")
    );
    let answer = harness
        .post(
            "/v4/store",
            store(json!({"kind": "vault_password", "value": "v".repeat(12_001)})),
        )
        .await;
    assert_eq!((answer.status, answer.code().as_str()), (413, "too_large"));
    // A key without a delegation on this node.
    let stranger = Device::new("user-1", 7);
    let answer = harness
        .post(
            "/v4/store",
            json!({"user_id": "user-1", "key_id": stranger.key_id(), "kind": "vault_password", "value": "x"}),
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (409, "delegation_absent")
    );
    assert_eq!(harness.log.written().len(), stored);
    // A store that does not confirm: no record leaves.
    harness.log.answer_writes(Mode::Status(500));
    let answer = harness
        .post(
            "/v4/store",
            store(json!({"kind": "vault_password", "value": "pw"})),
        )
        .await;
    assert_eq!(answer.code(), "log_store_unavailable");
    assert!(answer.json().get("record").is_none());
}

fn one_time(id: u8, sites: Value, slots: Value) -> Value {
    json!({"id": b64u(&[id; 16]), "name": "ONE_TIME", "sites": sites, "slots": slots, "value": VALUE})
}

async fn release_one_time(harness: &Harness, device: &Device, id: &str) -> crate::testing::Answer {
    let source = json!({"one_time": {"key_id": device.key_id(), "id": id}});
    harness
        .post(
            "/v4/vault/release",
            release(device, source, "value", "https://anything.example"),
        )
        .await
}

#[tokio::test]
async fn a_one_time_value_stays_in_memory_until_its_time_or_its_discard() {
    let (harness, device) = call_node().await;
    // A node without the delegation of the key takes no value.
    let stranger = Device::new("user-9", 9);
    let reply = stranger
        .deposit(&harness, &one_time(1, json!("any"), json!(["field"])))
        .await;
    assert_eq!(
        (reply.ok, reply.code.as_str()),
        (false, "delegation_absent")
    );

    let value = one_time(1, json!("any"), json!(["field"]));
    let id = value["id"].as_str().unwrap();
    let reply = device.deposit(&harness, &value).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.command, "deposit");
    // The same value once more, from a device that received no reply.
    assert!(device.deposit(&harness, &value).await.ok);
    let events = device.events(&harness);
    let deposits: Vec<&Value> = events
        .iter()
        .flat_map(|(_, events)| events)
        .filter(|event| event["t"] == "one_time_deposit")
        .collect();
    assert_eq!(deposits.len(), 1);
    assert_eq!(
        (
            &deposits[0]["one_time_id"],
            &deposits[0]["name"],
            &deposits[0]["sites"]
        ),
        (&json!(id), &json!("ONE_TIME"), &json!("any"))
    );
    assert!(!String::from_utf8_lossy(&harness.log.written().last().unwrap().body).contains(VALUE));

    // The value is released, and the record of the use names it.
    let answer = release_one_time(&harness, &device, id).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(
        opened(
            &answer.json(),
            &device,
            id,
            "value",
            "https://anything.example"
        )
        .as_deref(),
        Some(VALUE)
    );
    let event = device.last_event(&harness);
    assert_eq!(
        (&event["one_time_id"], &event["kind"]),
        (&json!(id), &json!("one_time"))
    );
    assert!(event.get("record_id").is_none());
    // A value of every host goes to every origin, whatever stands in the place of its host.
    let source = json!({"one_time": {"key_id": device.key_id(), "id": id}});
    let origin = "https://some_name.example.com";
    let answer = harness
        .post(
            "/v4/vault/release",
            release(&device, source, "value", origin),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(
        opened(&answer.json(), &device, id, "value", origin).as_deref(),
        Some(VALUE)
    );
    // An hour after its first use the value is gone.
    harness.advance_with_credentials(3_599_000).await;
    assert_eq!(release_one_time(&harness, &device, id).await.status, 200);
    harness.advance_with_credentials(1_001).await;
    let answer = release_one_time(&harness, &device, id).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (409, "one_time_absent")
    );
    assert_eq!(answer.json()["used"], false);

    // A value that was never used is gone 24 hours after its deposit.
    let unused = one_time(2, json!(["shop.example"]), json!(["field"]));
    let unused_id = unused["id"].as_str().unwrap();
    assert!(device.deposit(&harness, &unused).await.ok);
    harness.advance_with_credentials(86_400_001).await;
    assert_eq!(
        release_one_time(&harness, &device, unused_id).await.code(),
        "one_time_absent"
    );

    // A discard erases a value at once, also when the log store does not answer.
    for (number, mode) in [(3u8, Mode::Confirm), (4u8, Mode::Status(500))] {
        let value = one_time(number, json!("any"), json!(["field"]));
        let id = value["id"].as_str().unwrap();
        assert!(device.deposit(&harness, &value).await.ok);
        harness.log.answer_writes(mode);
        let answer = harness
            .post(
                "/v4/vault/discard",
                json!({"user_id": device.user_id, "key_id": device.key_id(), "ids": [id]}),
            )
            .await;
        harness.log.answer_writes(Mode::Confirm);
        match mode {
            Mode::Confirm => assert_eq!(answer.json()["discarded"], 1),
            _ => assert_eq!(answer.code(), "log_store_unavailable"),
        }
        assert_eq!(
            release_one_time(&harness, &device, id).await.code(),
            "one_time_absent"
        );
        // The same discard once more erases nothing and writes nothing.
        let again = harness
            .post(
                "/v4/vault/discard",
                json!({"user_id": device.user_id, "key_id": device.key_id(), "ids": [id]}),
            )
            .await;
        assert_eq!(again.json(), json!({"discarded": 0, "log_item": ""}));
    }
    // The off command leaves no value behind.
    let value = one_time(5, json!("any"), json!(["field"]));
    assert!(device.deposit(&harness, &value).await.ok);
    device.off(&harness).await;
    device.delegate_again(&harness).await;
    let answer = release_one_time(&harness, &device, value["id"].as_str().unwrap()).await;
    assert_eq!(answer.code(), "one_time_absent");
}

#[tokio::test]
async fn a_one_time_value_moves_with_its_delegation_and_keeps_the_time_of_its_deposit() {
    // Three nodes of one env: they write to and read from one log store.
    let (giving, device) = call_node().await;
    let setup = Setup {
        role: Role::Reserve,
        log: Some(giving.log.clone()),
        ..Setup::default()
    };
    let reserve = Harness::start_with(setup, no_provider).await;
    let setup = Setup {
        log: Some(giving.log.clone()),
        ..Setup::default()
    };
    let taking = Harness::start_with(setup, no_provider).await;
    let value = one_time(1, json!("any"), json!(["field"]));
    let id = value["id"].as_str().unwrap();
    assert!(device.deposit(&giving, &value).await.ok);

    // Ten hours later the delegation moves to another node of the call role, by way of a
    // node of the reserve role.
    for node in [&giving, &reserve, &taking] {
        node.advance_with_credentials(36_000_000).await;
    }
    for (from, to) in [(&giving, &reserve), (&reserve, &taking)] {
        let given = from
            .post(
                "/v4/transfer/give",
                json!({"to": to.material().await, "select": {"key_id": device.key_id()}}),
            )
            .await
            .json();
        let taken = to
            .post(
                "/v4/transfer/take",
                json!({"from": from.material().await, "envelope": given["envelope"]}),
            )
            .await;
        assert_eq!(taken.json()["taken"], 1, "{}", taken.json());
    }
    assert_eq!(release_one_time(&taking, &device, id).await.status, 200);
    // The node of the reserve role holds the value and releases nothing.
    let answer = reserve
        .post(
            "/v4/vault/release",
            release(
                &device,
                json!({"one_time": {"key_id": device.key_id(), "id": id}}),
                "value",
                "https://a.example",
            ),
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (403, "not_allowed")
    );
    // A second value arrives for a delegation the node already holds.
    let second = one_time(2, json!("any"), json!(["field"]));
    assert!(device.deposit(&giving, &second).await.ok);
    let given = giving
        .post(
            "/v4/transfer/give",
            json!({"to": taking.material().await, "select": {"key_id": device.key_id()}}),
        )
        .await
        .json();
    let taken = taking
        .post(
            "/v4/transfer/take",
            json!({"from": giving.material().await, "envelope": given["envelope"]}),
        )
        .await;
    assert_eq!(taken.json(), json!({"taken": 0, "kept": 1}));
    assert_eq!(
        release_one_time(&taking, &device, second["id"].as_str().unwrap())
            .await
            .status,
        200
    );

    // 24 hours after the deposit on the first node, no node holds the first value: the time
    // of the deposit travelled with it. The second value, deposited ten hours later, stays.
    for node in [&giving, &reserve, &taking] {
        node.advance_with_credentials(50_400_001).await;
    }
    for node in [&giving, &taking] {
        assert_eq!(
            release_one_time(node, &device, id).await.code(),
            "one_time_absent"
        );
    }
    assert_eq!(
        release_one_time(&giving, &device, second["id"].as_str().unwrap())
            .await
            .status,
        200
    );
    // The reserve node takes a discard and a deposit.
    let answer = reserve
        .post(
            "/v4/vault/discard",
            json!({"user_id": device.user_id, "key_id": device.key_id(), "ids": [id]}),
        )
        .await;
    assert_eq!(answer.json()["discarded"], 0);
    assert!(
        device
            .deposit(&reserve, &one_time(3, json!("any"), json!(["field"])))
            .await
            .ok
    );
}

#[tokio::test]
async fn a_node_answers_the_vault_calls_of_its_role() {
    let send = send_node(no_provider).await;
    for path in [
        "/v4/vault/release",
        "/v4/vault/handoff",
        "/v4/store",
        "/v4/vault/discard",
    ] {
        let answer = send.send("POST", path, b"x".to_vec()).await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (403, "not_allowed"),
            "{path}"
        );
    }
    let (call, _) = call_node().await;
    let answer = call.send("POST", "/v4/vault/send", b"x".to_vec()).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (403, "not_allowed")
    );
    let setup = Setup {
        role: Role::Reserve,
        ..Setup::default()
    };
    let reserve = Harness::start_with(setup, no_provider).await;
    for path in [
        "/v4/vault/release",
        "/v4/vault/handoff",
        "/v4/store",
        "/v4/vault/send",
    ] {
        let answer = reserve.send("POST", path, b"x".to_vec()).await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (403, "not_allowed"),
            "{path}"
        );
    }
}
