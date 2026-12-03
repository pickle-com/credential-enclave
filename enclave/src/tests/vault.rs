//! The vault calls: a value leaves a node sealed to the key of its caller, after the record of
//! its use is stored, and only for a place it is bound to.

use std::time::Duration;

use credential_enclave_protocol::binding::Role;
use credential_enclave_protocol::encoding::b64u;
use credential_enclave_protocol::record::Kind;
use credential_enclave_protocol::vault::{device_plaintext, Reach, Receiver, SealedValue};
use serde_json::{json, Value};

use crate::testing::{Device, Harness, Mode, Reply, Seen, Setup};

const VALUE: &str = "sk-test-value-0123456789abcdef";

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

/// A record of kind `vault_secret` as the secure program makes it.
fn named_secret(device: &Device, id: u8, value: &str, sites: Value) -> Value {
    let reach = Reach::from_value(&sites).unwrap();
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
    let page = named_secret(&device, 3, VALUE, json!(["shop.example"]));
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
}

#[tokio::test]
async fn a_value_of_every_place_goes_to_a_command_and_a_value_of_listed_places_does_not() {
    let (harness, device) = call_node().await;
    let anywhere = named_secret(&device, 4, VALUE, json!("any"));
    let id = anywhere["id"].as_str().unwrap();
    // A value of every place: a web page of any host, a call to any number, a command of the
    // shell. The record of each use names the origin the caller stated.
    for origin in [
        "shell",
        "https://whatever.example",
        "https://some_name.example.com",
        "tel:+12025550123",
    ] {
        let answer = harness
            .post(
                "/v4/vault/release",
                release(&device, json!({"record": anywhere}), "value", origin),
            )
            .await;
        assert_eq!(answer.status, 200, "{origin}: {}", answer.json());
        assert!(!String::from_utf8_lossy(&answer.body).contains(VALUE));
        assert_eq!(
            opened(&answer.json(), &device, id, "value", origin).as_deref(),
            Some(VALUE),
            "{origin}"
        );
        let event = device.last_event(&harness);
        assert_eq!(
            (&event["t"], &event["origin"], &event["name"]),
            (&json!("secret_release"), &json!(origin), &json!("API_KEY")),
            "{origin}"
        );
    }
    // A value that names its places goes to no command: a node cannot tell where a command
    // sends a value. The record of the attempt is stored, and no value leaves.
    for (number, sites) in [
        (5u8, json!(["shop.example"])),
        (6u8, json!(["tel:+8215881234"])),
        (7u8, json!(["shop.example", "tel:+8215881234"])),
    ] {
        let listed = named_secret(&device, number, VALUE, sites.clone());
        let stored = device.events(&harness).len();
        let answer = harness
            .post(
                "/v4/vault/release",
                release(&device, json!({"record": listed}), "value", "shell"),
            )
            .await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (403, "not_allowed"),
            "{sites}"
        );
        assert!(answer.json().get("sealed").is_none());
        let events = device.events(&harness);
        assert_eq!(events.len(), stored + 1, "{sites}");
        assert_eq!(events.last().unwrap().1[0]["origin"], "shell");
    }
    // A text that is like the origin of a command and is none: nothing is recorded.
    let stored = device.events(&harness).len();
    for origin in ["Shell", "shell:", "shell "] {
        let answer = harness
            .post(
                "/v4/vault/release",
                release(&device, json!({"record": anywhere}), "value", origin),
            )
            .await;
        assert_eq!(answer.code(), "invalid_request", "{origin}");
    }
    assert_eq!(device.events(&harness).len(), stored);
}

#[tokio::test]
async fn a_value_is_released_for_the_keypad_of_a_call_to_a_number_it_is_bound_to() {
    let (harness, device) = call_node().await;
    let number = "tel:+8215881234";
    let pressed = named_secret(&device, 5, "9001011234567", json!([number]));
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
    // A value for the pages of a site is pressed on no keypad.
    let page = named_secret(&device, 6, VALUE, json!(["shop.example"]));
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
            store(json!({"kind": "vault_secret", "name": "OPENAI_API_KEY",
                         "sites": ["shop.example"], "value": VALUE})),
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
        json!({"value": VALUE, "name": "OPENAI_API_KEY", "sites": ["shop.example"],
               "source": "operator"})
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
            &json!(["shop.example"])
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
            store(json!({"kind": "vault_secret", "name": "ANY", "sites": "any", "value": VALUE})),
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(
        device.open(&answer.json()["record"]),
        json!({"value": VALUE, "name": "ANY", "sites": "any", "source": "operator"})
    );
    assert_eq!(device.last_event(&harness)["sites"], json!("any"));

    // Sites that are none are not stored, and a value above the limit is not read.
    let stored = harness.log.written().len();
    let answer = harness
        .post(
            "/v4/store",
            store(
                json!({"kind": "vault_secret", "name": "ANY", "sites": ["shell"], "value": VALUE}),
            ),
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

fn one_time(id: u8, sites: Value) -> Value {
    json!({"id": b64u(&[id; 16]), "name": "ONE_TIME", "sites": sites, "value": VALUE})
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
    let reply = stranger.deposit(&harness, &one_time(1, json!("any"))).await;
    assert_eq!(
        (reply.ok, reply.code.as_str()),
        (false, "delegation_absent")
    );

    let value = one_time(1, json!("any"));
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
    // A value of every place goes to every origin: a page whatever stands in the place of its
    // host, a call, and a command of the shell.
    for origin in ["https://some_name.example.com", "tel:+12025550123", "shell"] {
        let source = json!({"one_time": {"key_id": device.key_id(), "id": id}});
        let answer = harness
            .post(
                "/v4/vault/release",
                release(&device, source, "value", origin),
            )
            .await;
        assert_eq!(answer.status, 200, "{origin}: {}", answer.json());
        assert_eq!(
            opened(&answer.json(), &device, id, "value", origin).as_deref(),
            Some(VALUE),
            "{origin}"
        );
    }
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
    let unused = one_time(2, json!(["shop.example"]));
    let unused_id = unused["id"].as_str().unwrap();
    assert!(device.deposit(&harness, &unused).await.ok);
    harness.advance_with_credentials(86_400_001).await;
    assert_eq!(
        release_one_time(&harness, &device, unused_id).await.code(),
        "one_time_absent"
    );

    // A discard erases a value at once, also when the log store does not answer.
    for (number, mode) in [(3u8, Mode::Confirm), (4u8, Mode::Status(500))] {
        let value = one_time(number, json!("any"));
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
    let value = one_time(5, json!("any"));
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
    let value = one_time(1, json!("any"));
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
    let second = one_time(2, json!("any"));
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
            .deposit(&reserve, &one_time(3, json!("any")))
            .await
            .ok
    );
}

#[tokio::test]
async fn a_node_of_the_reserve_role_opens_and_makes_no_record() {
    let setup = Setup {
        role: Role::Reserve,
        ..Setup::default()
    };
    let reserve = Harness::start_with(setup, no_provider).await;
    for path in ["/v4/vault/release", "/v4/store"] {
        // The body is not read: a body of no form gets the same answer.
        let answer = reserve.send("POST", path, b"x".to_vec()).await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (403, "not_allowed"),
            "{path}"
        );
    }
}

#[tokio::test]
async fn a_value_is_sealed_to_the_hybrid_key_of_a_caller_that_names_one() {
    let (harness, device) = call_node().await;
    let password = device.record(
        1,
        Kind::VaultPassword,
        "vault",
        &json!({"value": "hunter2-pw"}),
    );
    let id = password["id"].as_str().unwrap();
    let origin = "https://login.example.com";
    // A caller that names `seal_to` only gets the classical seal: `sealed` states no KEM.
    let request = release(&device, json!({"record": password}), "password", origin);
    let answer = harness.post("/v4/vault/release", request.clone()).await;
    let sealed = answer.json()["sealed"].clone();
    assert_eq!(
        sealed.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["enc", "ct"]
    );

    // A caller that names a hybrid key as well gets the value under the hybrid seal, for the
    // account, the record, the field and the origin of the call.
    let caller = Receiver::from_random_hybrid(&[9u8; 32], &[10u8; 32]);
    let mut hybrid = request.clone();
    hybrid["seal_to_hybrid"] = json!(caller.seal_to_hybrid().unwrap());
    let answer = harness.post("/v4/vault/release", hybrid.clone()).await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let sealed: SealedValue = serde_json::from_value(answer.json()["sealed"].clone()).unwrap();
    assert_eq!(sealed.kem.as_deref(), Some("mlkem768-x25519"));
    let open = |origin: &str| caller.open(&device.user_id, id, "password", origin, &sealed);
    assert_eq!(open(origin).unwrap().as_slice(), b"hunter2-pw");
    assert!(open("https://evil.example").is_err());
    // The X25519 private key of the caller alone does not open it.
    assert!(receiver()
        .open(&device.user_id, id, "password", origin, &sealed)
        .is_err());

    // A `seal_to_hybrid` that is no key a hybrid seal can be made for: nothing reaches the
    // log store, and no value leaves under the classical seal in its place.
    let stored = harness.log.written().len();
    for key in [
        json!(b64u(&[1u8; 32])),
        json!(b64u(&[0xffu8; 1216])),
        json!(7),
    ] {
        hybrid["seal_to_hybrid"] = key;
        let answer = harness.post("/v4/vault/release", hybrid.clone()).await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (400, "invalid_request")
        );
        assert!(answer.json().get("sealed").is_none());
    }
    assert_eq!(harness.log.written().len(), stored);
}
