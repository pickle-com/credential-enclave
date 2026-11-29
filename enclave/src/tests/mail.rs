//! The mail calls: a mail application password signs in to the mail service after the record
//! of the call is stored, what the service answers is a result of the call, and a signed-in
//! connection is kept for the next read of its record.

use std::sync::Arc;
use std::time::Duration;

use credential_enclave_protocol::record::Kind;
use serde_json::{json, Value};

use crate::testing::{Device, Harness, MailScript, MailServer, Mode, Reply, Setup, MAIL_MESSAGE};

const PASSWORD: &str = "naver-secret-marker-2e7c06830e6f";

/// A node with the stand-in of the mail service, a device whose key is delegated to it, and
/// a record of that key with a mail application password.
async fn node(script: MailScript) -> (Harness, Device, Value, Arc<MailServer>) {
    let server = MailServer::start(script).await;
    let setup = Setup {
        mail: Some(server.clone()),
        ..Setup::default()
    };
    let harness = Harness::start_with(setup, |_| Reply::with_body(404, &[], b"")).await;
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    let record = device.record(
        1,
        Kind::AppPassword,
        "naver_mail",
        &json!({"username": "Tester@naver.com", "password": PASSWORD}),
    );
    (harness, device, record, server)
}

fn meta(device: &Device, record: &Value, request: Value) -> Value {
    json!({"user_id": device.user_id, "record": record, "context": "mail", "request": request})
}

async fn read(
    harness: &Harness,
    device: &Device,
    record: &Value,
    request: Value,
) -> (Value, Vec<u8>) {
    let answer = harness
        .frame("/v4/mail/read", meta(device, record, request), b"")
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert!(!String::from_utf8_lossy(&answer.body).contains(PASSWORD));
    answer.frame()
}

#[tokio::test]
async fn a_verification_signs_in_at_both_addresses_after_its_record_is_stored() {
    let (harness, device, record, server) = node(MailScript::default()).await;
    // The log store does not confirm: the node opens no connection to the mail service.
    harness.log.answer_writes(Mode::Status(500));
    let answer = harness
        .frame("/v4/mail/verify", meta(&device, &record, json!({})), b"")
        .await;
    assert_eq!(answer.code(), "log_store_unavailable");
    assert_eq!(server.connections(), 0);
    harness.log.answer_writes(Mode::Confirm);

    let answer = harness
        .frame("/v4/mail/verify", meta(&device, &record, json!({})), b"")
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let (response, payload) = answer.frame();
    assert_eq!(response["result"], "ok");
    assert_eq!(
        serde_json::from_slice::<Value>(&payload).unwrap(),
        json!({"identity": "tester@naver.com"})
    );
    assert_eq!(
        server.passwords(),
        vec![PASSWORD.to_string(), PASSWORD.to_string()]
    );
    // One record with the two addresses the password went to.
    let events = device.events(&harness);
    let (name, events) = events.last().unwrap();
    assert_eq!(name.kinds, vec![("mail_request".to_string(), 2)]);
    assert_eq!(
        (
            &events[0]["host"],
            &events[0]["port"],
            &events[1]["host"],
            &events[1]["port"]
        ),
        (
            &json!("imap.naver.com"),
            &json!(993),
            &json!("smtp.naver.com"),
            &json!(465)
        )
    );
    assert_eq!(events[0]["action"], "verify");
    // The connections a verification made are not kept.
    assert_eq!(harness.node.mail_sessions.count(), 0);

    // A record of another kind, and a plaintext a mail call cannot use: the first ends
    // before a record, the second after it, and neither reaches the service.
    let connections = server.connections();
    let token = device.record(2, Kind::Oauth, "naver_mail", &json!({"token": {}}));
    let answer = harness
        .frame("/v4/mail/verify", meta(&device, &token, json!({})), b"")
        .await;
    assert_eq!(answer.code(), "not_allowed");
    let short = device.record(
        3,
        Kind::AppPassword,
        "naver_mail",
        &json!({"username": "tester", "password": "short"}),
    );
    let answer = harness
        .frame("/v4/mail/verify", meta(&device, &short, json!({})), b"")
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (422, "record_invalid")
    );
    assert_eq!(server.connections(), connections);
}

#[tokio::test]
async fn reads_of_one_record_share_one_sign_in() {
    let (harness, device, record, server) = node(MailScript::default()).await;
    let (response, payload) = read(&harness, &device, &record, json!({"action": "folders"})).await;
    assert_eq!(response["result"], "ok");
    assert_eq!(
        serde_json::from_slice::<Value>(&payload).unwrap(),
        json!({"folders": [{"name": "INBOX"}, {"name": "Sent Messages"}]})
    );
    let (_, payload) = read(
        &harness,
        &device,
        &record,
        json!({"action": "search", "mailbox": "INBOX", "from": "friend", "limit": 5}),
    )
    .await;
    let page: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(
        (&page["uid_validity"], &page["next_uid"]),
        (&json!(42), &Value::Null)
    );
    assert_eq!(page["messages"][0]["uid"], 7);
    assert_eq!(page["messages"][0]["size"], MAIL_MESSAGE.len());
    assert_eq!(
        credential_enclave_protocol::encoding::b64u_decode(
            page["messages"][0]["headers"].as_str().unwrap()
        )
        .unwrap(),
        b"Subject: a test\r\nMessage-ID: <one@pickle.com>\r\n\r\n"
    );
    let (_, payload) = read(
        &harness,
        &device,
        &record,
        json!({"action": "read", "uid_validity": 42, "uid": 7}),
    )
    .await;
    assert_eq!(payload, MAIL_MESSAGE);
    // Three reads, one connection and one sign-in, and every read has a record of its own.
    assert_eq!(server.passwords().len(), 1);
    assert_eq!(server.connections(), 1);
    assert_eq!(device.events(&harness).len(), 3);
    assert_eq!(harness.node.mail_sessions.count(), 1);

    // A record with another ciphertext signs in anew, and the off command ends the kept
    // connections of the key.
    let replaced = device.record(
        1,
        Kind::AppPassword,
        "naver_mail",
        &json!({"username": "tester", "password": PASSWORD}),
    );
    read(&harness, &device, &replaced, json!({"action": "folders"})).await;
    assert_eq!(server.passwords().len(), 2);
    device.off(&harness).await;
    assert_eq!(harness.node.mail_sessions.count(), 0);
}

#[tokio::test]
async fn what_the_mail_service_refuses_is_a_result_and_not_a_failure_of_the_call() {
    let (harness, device, record, _server) = node(MailScript::default()).await;
    // A mailbox the service does not open is told apart from a service that cannot be
    // reached.
    let (response, payload) = read(
        &harness,
        &device,
        &record,
        json!({"action": "search", "mailbox": "No Such Box"}),
    )
    .await;
    assert_eq!(response["result"], "mailbox_not_found");
    assert!(payload.is_empty());
    let (response, _) = read(
        &harness,
        &device,
        &record,
        json!({"action": "read", "uid_validity": 41, "uid": 7}),
    )
    .await;
    assert_eq!(
        (&response["result"], &response["uid_validity"]),
        (&json!("mailbox_changed"), &json!(42))
    );
    let (response, _) = read(
        &harness,
        &device,
        &record,
        json!({"action": "read", "uid_validity": 42, "uid": 99}),
    )
    .await;
    assert_eq!(response["result"], "message_not_found");
    // A request of no form creates no record.
    let stored = harness.log.written().len();
    for request in [
        json!({"action": "delete"}),
        json!({"action": "read", "uid": 7}),
    ] {
        let answer = harness
            .frame("/v4/mail/read", meta(&device, &record, request), b"")
            .await;
        assert_eq!(answer.code(), "invalid_request");
    }
    assert_eq!(harness.log.written().len(), stored);

    // A password the service refuses: the caller learns that the connection needs a new
    // one.
    let (harness, device, record, _server) = node(MailScript {
        login_reply: Some("NO [AUTHENTICATIONFAILED] Authentication failed."),
        ..MailScript::default()
    })
    .await;
    let (response, _) = read(&harness, &device, &record, json!({"action": "folders"})).await;
    assert_eq!(response["result"], "login_refused");
    let answer = harness
        .frame("/v4/mail/verify", meta(&device, &record, json!({})), b"")
        .await;
    assert_eq!(answer.frame().0["result"], "login_refused");
    // Another refusal of the sign-in is no refusal of the password, and no refusal of a
    // command either: the service does not let the account sign in now.
    let (harness, device, record, _server) = node(MailScript {
        login_reply: Some("NO [UNAVAILABLE] try later"),
        ..MailScript::default()
    })
    .await;
    let (response, _) = read(&harness, &device, &record, json!({"action": "folders"})).await;
    assert_eq!(response["result"], "sign_in_unavailable");
    let answer = harness
        .frame("/v4/mail/verify", meta(&device, &record, json!({})), b"")
        .await;
    assert_eq!(answer.frame().0["result"], "sign_in_unavailable");
}

#[tokio::test]
async fn a_connection_that_ends_around_the_sign_in_is_opened_once_more() {
    let (harness, device, record, server) = node(MailScript {
        drop_logins: 1,
        ..MailScript::default()
    })
    .await;
    let (response, _) = read(&harness, &device, &record, json!({"action": "folders"})).await;
    assert_eq!(response["result"], "ok");
    assert_eq!(server.connections(), 2);
    // A service that ends every connection is not reached, and the call used the password.
    let (harness, device, record, server) = node(MailScript {
        drop_logins: 8,
        ..MailScript::default()
    })
    .await;
    let answer = harness
        .frame(
            "/v4/mail/read",
            meta(&device, &record, json!({"action": "folders"})),
            b"",
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (502, "provider_unreachable")
    );
    assert_eq!(answer.json()["used"], true);
    assert_eq!(server.connections(), 2);
    // A service the node cannot connect to: the password was not used.
    harness.platform.refuse_host("imap.naver.com");
    let answer = harness
        .frame(
            "/v4/mail/read",
            meta(&device, &record, json!({"action": "folders"})),
            b"",
        )
        .await;
    assert_eq!(answer.code(), "provider_unreachable");
    assert_eq!(answer.json()["used"], false);
}

#[tokio::test]
async fn a_message_that_holds_the_password_and_an_input_above_the_bound_do_not_leave() {
    let (harness, device, record, _server) = node(MailScript {
        reflect_password: true,
        ..MailScript::default()
    })
    .await;
    let answer = harness
        .frame(
            "/v4/mail/read",
            meta(
                &device,
                &record,
                json!({"action": "read", "uid_validity": 42, "uid": 7}),
            ),
            b"",
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (502, "response_withheld")
    );
    assert!(!String::from_utf8_lossy(&answer.body).contains(PASSWORD));

    // A server that declares more than a listing may read: the connection ends there. The
    // call held no memory for the declaration and is not refused for the room of the node.
    let (harness, device, record, _server) = node(MailScript {
        oversized_list: true,
        ..MailScript::default()
    })
    .await;
    let started = tokio::time::Instant::now();
    let answer = harness
        .frame(
            "/v4/mail/read",
            meta(&device, &record, json!({"action": "folders"})),
            b"",
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (502, "provider_unreachable")
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(harness.health().await["memory"]["body_in_use_bytes"], 0);
}

#[tokio::test]
async fn a_submission_is_sent_once() {
    let message = b"From: tester@naver.com\r\nSubject: hello\r\n\r\n.a line with a dot\r\nbye\r\n";
    let (harness, device, record, server) = node(MailScript {
        recipient_reply: Some("550 no such user\r\n"),
        ..MailScript::default()
    })
    .await;
    let to = |addresses: Value| meta(&device, &record, json!({"recipients": addresses}));
    let answer = harness
        .frame(
            "/v4/mail/submit",
            to(json!(["friend@example.com"])),
            message,
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let (response, payload) = answer.frame();
    assert_eq!(
        (&response["result"], &response["smtp_code"]),
        (&json!("accepted"), &json!(250))
    );
    assert!(payload.is_empty());
    assert_eq!(server.submissions(), vec![message.to_vec()]);
    let events = device.events(&harness);
    let event = &events.last().unwrap().1[0];
    assert_eq!(
        (&event["action"], &event["host"], &event["recipients"]),
        (&json!("submit"), &json!("smtp.naver.com"), &json!(1))
    );
    // A recipient the service rejects: no message is sent to the others.
    let answer = harness
        .frame(
            "/v4/mail/submit",
            to(json!(["friend@example.com", "refused@example.com"])),
            message,
        )
        .await;
    let (response, _) = answer.frame();
    assert_eq!(
        (&response["result"], &response["smtp_code"]),
        (&json!("rejected"), &json!(550))
    );
    assert_eq!(server.submissions().len(), 1);
    // A message whose bytes could be read as commands is no submission.
    let stored = harness.log.written().len();
    for message in [&b"line\nwithout carriage return\r\n"[..], b"no end"] {
        let answer = harness
            .frame(
                "/v4/mail/submit",
                to(json!(["friend@example.com"])),
                message,
            )
            .await;
        assert_eq!(answer.code(), "invalid_request");
    }
    assert_eq!(harness.log.written().len(), stored);

    // The connection ends after the message left and before the final reply: the node does
    // not know whether the message was sent, and sends it no second time.
    let (harness, device, record, server) = node(MailScript {
        drop_after_data: true,
        ..MailScript::default()
    })
    .await;
    let answer = harness
        .frame(
            "/v4/mail/submit",
            meta(
                &device,
                &record,
                json!({"recipients": ["friend@example.com"]}),
            ),
            message,
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (502, "outcome_unknown")
    );
    assert_eq!(answer.json()["used"], true);
    assert_eq!(server.submissions().len(), 1);
}
