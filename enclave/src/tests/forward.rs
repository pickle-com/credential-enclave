//! `forward` and `forward/batch`: a request with the credential of a record leaves after its
//! record is stored and the setting of its key is read, goes to an address of the definition
//! only, and its response is searched for the credential before it is handed on.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use credential_enclave_protocol::binding::{LogStore, Role};
use credential_enclave_protocol::log::{
    family_prefix, marker_name, notice_name, setting_name, Family, Setting,
};
use credential_enclave_protocol::record::Kind;
use serde_json::{json, Value};

use crate::testing::{
    Device, Harness, Mode, Reply, Seen, Setup, LOG_ACCOUNT, LOG_BUCKETS, LOG_HOST, LOG_NAME,
    LOG_REGION,
};

const TOKEN: &str = "ya29.a0Af-test-token-0123456789";
const PROFILE: &str = "https://gmail.googleapis.com/gmail/v1/users/me/profile";

/// A node with the definitions of the tests, a device whose key is delegated to it, and a
/// record of that key with a token of `google_workspace`.
async fn google(
    handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
) -> (Harness, Device, String, Value) {
    let setup = Setup {
        hosts: vec!["gmail.googleapis.com", "oauth2.googleapis.com"],
        ..Setup::default()
    };
    let harness = Harness::start_with(setup, handler).await;
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    let definitions = harness.define().await;
    let record = device.record(
        1,
        Kind::Oauth,
        "google_workspace",
        &json!({"token": {"access_token": TOKEN, "refresh_token": "1//refresh-0123456789"},
                "obtained_ms": 1}),
    );
    (harness, device, definitions, record)
}

fn meta(device: &Device, definitions: &str, record: &Value, method: &str, url: &str) -> Value {
    json!({
        "user_id": device.user_id, "record": record, "definitions_sha256": definitions,
        "method": method, "url": url, "context": "reading the profile",
    })
}

fn profile(_: &Seen) -> Reply {
    Reply::json(200, &json!({"emailAddress": "user@example.com"}))
}

#[tokio::test]
async fn a_request_carries_the_credential_to_the_address_of_its_record() {
    let (harness, device, definitions, record) = google(profile).await;
    let mut request = meta(&device, &definitions, &record, "GET", PROFILE);
    request["headers"] = json!([
        ["Accept", "application/json"],
        ["authorization", "Bearer of-the-caller"],
        ["Cookie", "a=b"],
        ["Range", "bytes=0-1"],
        ["X-Goog-Api-Client", "pickle"],
    ]);
    let answer = harness.frame("/v4/forward", request, b"").await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let (response, payload) = answer.frame();
    assert_eq!(response["status"], 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&payload).unwrap(),
        json!({"emailAddress": "user@example.com"})
    );
    // No byte of the token is in what the caller received.
    assert!(!String::from_utf8_lossy(&answer.body).contains(TOKEN));

    // The request the provider received: the credential of the record, the encoding the
    // node can search, the headers of the caller without those the node drops.
    let sent = harness.stand_in.requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].server_name, "gmail.googleapis.com");
    assert_eq!(
        (sent[0].method.as_str(), sent[0].target.as_str()),
        ("GET", "/gmail/v1/users/me/profile")
    );
    assert_eq!(
        sent[0].header("authorization"),
        Some(format!("Bearer {TOKEN}").as_str())
    );
    assert_eq!(sent[0].header("accept-encoding"), Some("identity"));
    assert_eq!(sent[0].header("x-goog-api-client"), Some("pickle"));
    assert_eq!(sent[0].header("accept"), Some("application/json"));
    for dropped in ["cookie", "range"] {
        assert_eq!(sent[0].header(dropped), None, "{dropped}");
    }

    // The record of the use: stored before the request left, with the setting of the key
    // read before it too.
    let seen = harness.stand_in.seen();
    let at = |wanted: &dyn Fn(&Seen) -> bool| seen.iter().rposition(wanted).unwrap();
    let written = at(&|seen| seen.server_name == LOG_HOST && seen.method == "PUT");
    let read = at(&|seen| seen.server_name == LOG_HOST && seen.method == "GET");
    let requested = at(&|seen| seen.server_name == "gmail.googleapis.com");
    assert!(written < requested && read < requested);
    let events = device.events(&harness);
    assert_eq!(events.len(), 1);
    let (name, events) = &events[0];
    assert_eq!(name.kinds, vec![("provider_request".to_string(), 1)]);
    let event = &events[0];
    assert_eq!(event["t"], "provider_request");
    assert_eq!(event["record_id"], record["id"]);
    assert_eq!(event["context"], "reading the profile");
    assert_eq!(
        (
            &event["provider"],
            &event["method"],
            &event["host"],
            &event["path"],
            &event["query"]
        ),
        (
            &json!("google_workspace"),
            &json!("GET"),
            &json!("gmail.googleapis.com"),
            &json!("/gmail/v1/users/me/profile"),
            &json!("")
        )
    );
    assert_eq!(event["definitions_sha256"], definitions);
    assert_eq!(event["body_bytes"], 0);
    let stored = harness.log.written_of(&device.key_id());
    assert_eq!(response["log_item"], stored.last().unwrap().name);

    let health = harness.health().await;
    let counts = &health["counts"];
    assert_eq!(
        (
            &counts["calls_received"],
            &counts["calls_started"],
            &counts["calls_succeeded"]
        ),
        (&json!(1), &json!(1), &json!(1))
    );
    assert_eq!(health["slots_in_use"], 0);
}

#[tokio::test]
async fn no_request_leaves_before_the_log_store_confirmed_its_record() {
    let (harness, device, definitions, record) = google(profile).await;
    let harness = Arc::new(harness);
    let request = meta(&device, &definitions, &record, "GET", PROFILE);

    // The store confirms late: the request waits for it.
    harness
        .log
        .answer_writes(Mode::Late(Duration::from_millis(600)));
    let calling = harness.clone();
    let late = request.clone();
    let call = tokio::spawn(async move { calling.frame("/v4/forward", late, b"").await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(harness.stand_in.requests().is_empty());
    assert_eq!(call.await.unwrap().status, 200);
    assert_eq!(harness.stand_in.requests().len(), 1);

    // The store does not confirm: nothing leaves, and the call says that no credential was
    // used.
    harness.log.answer_writes(Mode::Status(500));
    let answer = harness.frame("/v4/forward", request.clone(), b"").await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (503, "log_store_unavailable")
    );
    assert_eq!(answer.json()["used"], false);
    assert_eq!(harness.stand_in.requests().len(), 1);

    // The record is stored and the setting cannot be read: nothing leaves either.
    harness.log.answer_writes(Mode::Confirm);
    harness.log.answer_reads(Mode::Status(500));
    let answer = harness.frame("/v4/forward", request, b"").await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (503, "log_store_unavailable")
    );
    assert_eq!(harness.stand_in.requests().len(), 1);
}

#[tokio::test]
async fn the_record_of_a_call_is_written_to_the_hashed_bucket_of_its_key() {
    let (harness, device, definitions, record) = google(profile).await;
    let request = meta(&device, &definitions, &record, "GET", PROFILE);
    assert_eq!(harness.frame("/v4/forward", request, b"").await.status, 200);
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let front = family_prefix(&device.key_id(), Family::Events);
    let buckets: Vec<String> = harness
        .log
        .writes_of(&device.key_id())
        .into_iter()
        .filter(|write| write.name.starts_with(&front))
        .map(|write| write.bucket)
        .collect();
    assert_eq!(buckets, vec![log.hashed_bucket_of(&device.key_id())]);
}

#[tokio::test]
async fn a_call_whose_setting_could_not_be_read_says_that_its_record_was_not_used() {
    let (harness, device, definitions, record) = google(profile).await;
    let request = meta(&device, &definitions, &record, "GET", PROFILE);
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let key_id = device.key_id();
    let front = family_prefix(&key_id, Family::Events);
    let tails = |harness: &Harness| -> Vec<String> {
        harness
            .log
            .written_of(&key_id)
            .into_iter()
            .filter_map(|written| written.name.strip_prefix(&front).map(str::to_string))
            .collect()
    };

    // The setting of a key is read from its two buckets. One of them cannot be read: the
    // record of the call is stored, the setting is not read, and nothing leaves. The record
    // would stand in the access log as a use, so the call writes that it was not one.
    for (round, bucket) in [
        log.numbered_bucket_of(&key_id),
        log.hashed_bucket_of(&key_id),
    ]
    .into_iter()
    .enumerate()
    {
        harness.log.answer_reads_of(&bucket, Mode::Status(503));
        let answer = harness.frame("/v4/forward", request.clone(), b"").await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (503, "log_store_unavailable")
        );
        assert_eq!(answer.json()["used"], false);
        assert!(harness.stand_in.requests().is_empty());
        harness.log.answer_reads_of(&bucket, Mode::Confirm);

        let events = device.events(&harness);
        assert_eq!(events.len(), 2 * (round + 1));
        let names = tails(&harness);
        let (stated, unused) = events.last().unwrap();
        assert_eq!(stated.kinds, vec![("no_provider_request".to_string(), 1)]);
        assert_eq!(unused[0]["t"], "no_provider_request");
        assert_eq!(unused[0]["of"], names[names.len() - 2].as_str());
        assert_eq!(unused[0]["record_id"], record["id"]);
    }
    // The delegation stays: the node read no setting that ends it. With both buckets read
    // the same call passes.
    assert_eq!(harness.health().await["delegations"], 1);
    assert_eq!(harness.frame("/v4/forward", request, b"").await.status, 200);
    assert_eq!(harness.stand_in.requests().len(), 1);
}

/// Sends the call `request` to the node and returns its answer.
async fn call(harness: &Harness, request: &Value) -> crate::testing::Answer {
    harness.frame("/v4/forward", request.clone(), b"").await
}

/// The readings of the names of `bucket` the log store took so far.
fn readings(harness: &Harness, bucket: &str) -> usize {
    harness
        .stand_in
        .seen()
        .iter()
        .filter(|seen| {
            seen.server_name == LOG_HOST
                && seen.method == "GET"
                && seen.path().trim_start_matches('/') == bucket
        })
        .count()
}

/// Puts a setting record of the key of `device` into `bucket`.
fn plant_setting(harness: &Harness, device: &Device, bucket: &str, setting: Setting) {
    let name = setting_name(
        &device.key_id(),
        &device.keys.name_key(),
        harness.node.now_ms(),
        &setting,
        b"content",
    )
    .unwrap();
    harness.log.plant(bucket, &name, b"content");
}

#[tokio::test]
async fn a_call_reads_the_numbered_bucket_until_the_hashed_bucket_states_the_setting_by_itself() {
    let (harness, device, definitions, record) = google(profile).await;
    let request = meta(&device, &definitions, &record, "GET", PROFILE);
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let hashed = log.hashed_bucket_of(&device.key_id());
    let numbered = log.numbered_bucket_of(&device.key_id());
    let read = |harness: &Harness| (readings(harness, &hashed), readings(harness, &numbered));

    // The first call of a delegation reads the setting from both buckets of the key. The
    // hashed bucket states the setting that comes first, so the calls behind it read the
    // hashed bucket alone.
    let before = read(&harness);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 1, before.1 + 1));
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 3, before.1 + 1));

    // A setting another node recorded since is in the hashed bucket: every node writes a
    // setting record there. The user turned the delegation off on another node, and this
    // node reads it.
    plant_setting(&harness, &device, &hashed, Setting::off(8));
    let answer = call(&harness, &request).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (409, "delegation_absent")
    );
    assert_eq!(harness.health().await["delegations"], 0);

    // A delegation the node takes afterwards is another one: its first call reads both
    // buckets again.
    let reply = device.set(&harness, Some(Setting::off(8)), 30).await;
    assert!(reply.ok, "{}", reply.code);
    let before = read(&harness);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 1, before.1 + 1));
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 2, before.1 + 1));
}

#[tokio::test]
async fn a_call_goes_on_reading_both_buckets_while_the_numbered_one_states_the_setting_alone() {
    let (harness, device, definitions, record) = google(profile).await;
    let request = meta(&device, &definitions, &record, "GET", PROFILE);
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let hashed = log.hashed_bucket_of(&device.key_id());
    let numbered = log.numbered_bucket_of(&device.key_id());
    let query = json!({"user_id": device.user_id, "key_ids": [device.key_id()]});
    let deadline = |answer: &Value| answer["delegations"][0]["deadline_ms"].as_u64().unwrap();

    // A node of a release that writes to no hashed bucket recorded a shorter period: the
    // setting that comes first stands in the numbered bucket alone. Every call reads both
    // buckets and follows that setting.
    let before = harness
        .post("/v4/delegations/query", query.clone())
        .await
        .json();
    plant_setting(&harness, &device, &numbered, Setting::on(8, 1));
    let read = readings(&harness, &numbered);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(readings(&harness, &numbered), read + 2);
    let after = harness.post("/v4/delegations/query", query).await.json();
    assert_eq!(deadline(&before) - deadline(&after), 29 * 86_400_000);

    // A renew command wrote that setting to the hashed bucket: the next call reads both
    // buckets once more, finds the hashed bucket stating it, and the calls behind it read
    // the hashed bucket alone.
    plant_setting(&harness, &device, &hashed, Setting::on(8, 1));
    let read = readings(&harness, &numbered);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(readings(&harness, &numbered), read + 1);

    // From then on the node does not read a record that stands in the numbered bucket alone.
    // No node writes such a record beside this one: a node of this release runs only where
    // every node writes its setting records to the hashed bucket.
    plant_setting(&harness, &device, &numbered, Setting::off(9));
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(readings(&harness, &numbered), read + 1);
}

/// The readings of the latest version of an object the log store took so far.
fn marker_readings(harness: &Harness) -> usize {
    harness
        .stand_in
        .seen()
        .iter()
        .filter(|seen| seen.server_name == LOG_HOST && seen.method == "HEAD")
        .count()
}

/// The two buckets of the key of `device`: the hashed one and the numbered one.
fn buckets_of(device: &Device) -> (String, String) {
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    (
        log.hashed_bucket_of(&device.key_id()),
        log.numbered_bucket_of(&device.key_id()),
    )
}

#[tokio::test]
async fn a_call_reads_the_change_marker_once_the_device_stated_that_every_node_marks() {
    let (harness, device, definitions, record) = google(profile).await;
    let request = meta(&device, &definitions, &record, "GET", PROFILE);
    let key_id = device.key_id();
    let (hashed, numbered) = buckets_of(&device);
    let read = |harness: &Harness| {
        (
            marker_readings(harness),
            readings(harness, &hashed),
            readings(harness, &numbered),
        )
    };

    // A delegation whose device stated nothing of the other nodes: the node lists the names
    // before every use and reads no change marker.
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(marker_readings(&harness), 0);

    // The device states that every node of its account marks a change of a setting. The
    // renew command reads the change marker, lists the names behind it (the setting records
    // of both buckets and the notices of the hashed bucket) and keeps the version. The
    // calls behind it read the change marker alone.
    let before = read(&harness);
    let reply = device.renew_marked(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::on(7, 30)));
    assert_eq!(read(&harness), (before.0 + 1, before.1 + 2, before.2 + 1));
    let before = read(&harness);
    for _ in 0..3 {
        assert_eq!(call(&harness, &request).await.status, 200);
    }
    assert_eq!(read(&harness), (before.0 + 3, before.1, before.2));
    // A renew command of that device is answered from the kept version as well.
    let reply = device.renew_marked(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::on(7, 30)));
    assert_eq!(read(&harness), (before.0 + 4, before.1, before.2));
    let counts = harness.health().await["counts"].clone();
    assert_eq!(
        (&counts["marker_reads"], &counts["marker_hits"]),
        (&json!(5), &json!(4))
    );

    // Whoever can write to the bucket adds a version of the change marker and deletes it
    // again: the node lists the names once for each version it did not keep, and reads the
    // same setting.
    harness.log.plant(&hashed, &marker_name(&key_id), b"");
    let before = read(&harness);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 1, before.1 + 2, before.2 + 1));
    harness.log.unplant(&hashed, &marker_name(&key_id));
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 2, before.1 + 4, before.2 + 2));
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 3, before.1 + 4, before.2 + 2));

    // Another node of the account takes the off command of the user. It keeps the marking
    // rule: the notice, a version of the change marker, then the record. The next call
    // reads a version it did not keep, lists the names and reads the `off`.
    let off = setting_name(
        &key_id,
        &device.keys.name_key(),
        harness.node.now_ms(),
        &Setting::off(8),
        b"content",
    )
    .unwrap();
    harness
        .log
        .plant(&hashed, &notice_name(&key_id, &off).unwrap(), b"");
    harness.log.plant(&hashed, &marker_name(&key_id), b"");
    harness.log.plant(&hashed, &off, b"content");
    harness.log.plant(&numbered, &off, b"content");
    let answer = call(&harness, &request).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (409, "delegation_absent")
    );
    assert_eq!(harness.health().await["delegations"], 0);
}

#[tokio::test]
async fn a_node_keeps_no_version_of_the_change_marker_while_a_notice_waits_for_its_record() {
    let (harness, device, definitions, record) = google(profile).await;
    let request = meta(&device, &definitions, &record, "GET", PROFILE);
    let key_id = device.key_id();
    let (hashed, numbered) = buckets_of(&device);
    let read = |harness: &Harness| (marker_readings(harness), readings(harness, &hashed));

    // Another node announced a setting record and wrote the change marker. Its record is on
    // its way to the store.
    let off = setting_name(
        &key_id,
        &device.keys.name_key(),
        harness.node.now_ms(),
        &Setting::off(8),
        b"content",
    )
    .unwrap();
    harness
        .log
        .plant(&hashed, &notice_name(&key_id, &off).unwrap(), b"");
    harness.log.plant(&hashed, &marker_name(&key_id), b"");
    let reply = device.renew_marked(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    // The node keeps no version: it lists the names before every use and does not read the
    // change marker for five minutes.
    let before = read(&harness);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0, before.1 + 2));
    // The record arrives: the next call reads it in the list.
    harness.log.plant(&hashed, &off, b"content");
    harness.log.plant(&numbered, &off, b"content");
    let answer = call(&harness, &request).await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (409, "delegation_absent")
    );

    // An object under the front of the notices whose name carries no tag of the key is the
    // notice of no record: it keeps the node from nothing.
    let other = Device::new("user-2", 2);
    other.set_marked(&harness, None, 30).await;
    let (other_hashed, _) = buckets_of(&other);
    let forged = setting_name(
        &other.key_id(),
        &device.keys.name_key(),
        harness.node.now_ms(),
        &Setting::off(8),
        b"content",
    )
    .unwrap();
    harness.log.plant(
        &other_hashed,
        &notice_name(&other.key_id(), &forged).unwrap(),
        b"",
    );
    let before = harness.health().await["counts"]["marker_hits"]
        .as_u64()
        .unwrap();
    assert!(other.renew_marked(&harness).await.ok);
    assert!(other.renew_marked(&harness).await.ok);
    assert_eq!(
        harness.health().await["counts"]["marker_hits"],
        json!(before + 1)
    );

    // A notice named longer ago than a record a node took as written needs to be in a list
    // waits for no such record: the node keeps the version.
    let third = Device::new("user-3", 3);
    assert!(third.set_marked(&harness, None, 30).await.ok);
    let (third_hashed, _) = buckets_of(&third);
    let late = setting_name(
        &third.key_id(),
        &third.keys.name_key(),
        harness.node.now_ms() - crate::limits::NOTICE_PENDING_MS - 1_000,
        &Setting::off(9),
        b"content",
    )
    .unwrap();
    harness.log.plant(
        &third_hashed,
        &notice_name(&third.key_id(), &late).unwrap(),
        b"",
    );
    harness
        .log
        .plant(&third_hashed, &marker_name(&third.key_id()), b"");
    let before = harness.health().await["counts"]["marker_hits"]
        .as_u64()
        .unwrap();
    assert!(third.renew_marked(&harness).await.ok);
    assert!(third.renew_marked(&harness).await.ok);
    assert_eq!(
        harness.health().await["counts"]["marker_hits"],
        json!(before + 1)
    );
}

#[tokio::test]
async fn a_kept_version_of_the_change_marker_is_used_until_the_deadline_of_its_reading() {
    const DAY_MS: u64 = 86_400_000;
    let setup = Setup {
        hosts: vec!["gmail.googleapis.com", "oauth2.googleapis.com"],
        ..Setup::default()
    };
    let harness = Harness::start_with(setup, profile).await;
    let device = Device::new("user-1", 1);
    let reply = device.set_marked(&harness, None, 2).await;
    assert!(reply.ok, "{}", reply.code);
    let definitions = harness.define().await;
    let record = device.record(
        1,
        Kind::Oauth,
        "google_workspace",
        &json!({"token": {"access_token": TOKEN, "refresh_token": "1//refresh-0123456789"},
                "obtained_ms": 1}),
    );
    let request = meta(&device, &definitions, &record, "GET", PROFILE);
    let (hashed, _) = buckets_of(&device);
    let read = |harness: &Harness| (marker_readings(harness), readings(harness, &hashed));

    // The first call lists the names behind the change marker and keeps its version, until
    // the deadline the delegation has now: two days from the set command.
    assert_eq!(call(&harness, &request).await.status, 200);
    let before = read(&harness);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 1, before.1));
    // A day later a renew command moves the deadline of the delegation. The node answers it
    // from the kept version, and the time until which it keeps that version does not move.
    harness.advance_with_credentials(DAY_MS).await;
    assert!(device.renew_marked(&harness).await.ok);
    assert_eq!(read(&harness), (before.0 + 2, before.1));
    // Behind the first deadline the delegation is in place and the kept version is not
    // used: the node lists the names again, whatever the change marker says.
    harness.advance_with_credentials(DAY_MS + 1_000).await;
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 3, before.1 + 2));
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 4, before.1 + 2));
}

#[tokio::test]
async fn a_node_that_cannot_read_the_change_marker_lists_the_names() {
    let (harness, device, definitions, record) = google(profile).await;
    let request = meta(&device, &definitions, &record, "GET", PROFILE);
    let key_id = device.key_id();
    let (hashed, _) = buckets_of(&device);
    let read = |harness: &Harness| (marker_readings(harness), readings(harness, &hashed));
    assert!(device.renew_marked(&harness).await.ok);

    // A delete marker covers the change marker: the store names no version. The node lists
    // the names before every use and does not read the change marker again for five
    // minutes.
    harness.log.cover(&hashed, &marker_name(&key_id));
    let before = read(&harness);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 1, before.1 + 2));
    harness.advance_with_credentials(300_001).await;
    assert_eq!(call(&harness, &request).await.status, 200);
    assert_eq!(read(&harness), (before.0 + 2, before.1 + 3));

    // The credentials of the node may not read the object: the same.
    let other = Device::new("user-2", 2);
    harness.log.answer_heads(Mode::Status(403));
    assert!(other.set_marked(&harness, None, 30).await.ok);
    let reply = other.renew_marked(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::on(7, 30)));
    assert_eq!(harness.health().await["counts"]["marker_hits"], json!(0));
}

/// Puts a setting record of the key of `device` into the log store, as another node of the
/// assignment of its account does when it takes a command.
fn record_setting(harness: &Harness, device: &Device, setting: Setting) {
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let key_id = device.key_id();
    let name = setting_name(
        &key_id,
        &device.keys.name_key(),
        harness.node.now_ms(),
        &setting,
        b"content",
    )
    .unwrap();
    harness
        .log
        .plant(&log.numbered_bucket_of(&key_id), &name, b"content");
}

#[tokio::test]
async fn a_delegation_whose_setting_is_not_on_is_erased_and_its_credential_stays_unused() {
    let (harness, device, definitions, record) = google(profile).await;
    let request = meta(&device, &definitions, &record, "GET", PROFILE);
    // The user shortened the period on a node that is not this one: the deadline of this
    // node follows the setting it reads.
    let query = json!({"user_id": device.user_id, "key_ids": [device.key_id()]});
    let before = harness
        .post("/v4/delegations/query", query.clone())
        .await
        .json();
    record_setting(&harness, &device, Setting::on(8, 1));
    assert_eq!(
        harness
            .frame("/v4/forward", request.clone(), b"")
            .await
            .status,
        200
    );
    let after = harness
        .post("/v4/delegations/query", query.clone())
        .await
        .json();
    let deadline = |answer: &Value| answer["delegations"][0]["deadline_ms"].as_u64().unwrap();
    assert_eq!(deadline(&before) - deadline(&after), 29 * 86_400_000);

    // The user turned the delegation off on another node: this node did not take the off
    // command, reads the setting, uses nothing and erases the user key.
    record_setting(&harness, &device, Setting::off(9));
    let answer = harness.frame("/v4/forward", request.clone(), b"").await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (409, "delegation_absent")
    );
    assert_eq!(answer.json()["used"], false);
    assert_eq!(harness.stand_in.requests().len(), 1);
    let after = harness.post("/v4/delegations/query", query).await.json();
    assert_eq!(after["delegations"][0]["present"], false);
    assert_eq!(harness.health().await["delegations"], 0);
    // The record of that call was stored before the node read the setting. The call used
    // nothing, and says so in one more record: an event `no_provider_request` that names
    // the first record. A device shows neither and counts neither.
    let front = family_prefix(&device.key_id(), Family::Events);
    let events = device.events(&harness);
    let names: Vec<String> = harness
        .log
        .written_of(&device.key_id())
        .into_iter()
        .filter_map(|written| written.name.strip_prefix(&front).map(str::to_string))
        .collect();
    let (stated, unused) = events.last().unwrap();
    assert_eq!(stated.kinds, vec![("no_provider_request".to_string(), 1)]);
    assert_eq!(unused.len(), 1);
    assert_eq!(unused[0]["t"], "no_provider_request");
    assert_eq!(unused[0]["of"], names[names.len() - 2].as_str());
    assert_eq!(unused[0]["record_id"], record["id"]);
    let (first, request_event) = &events[events.len() - 2];
    assert_eq!(first.kinds, vec![("provider_request".to_string(), 1)]);
    assert_eq!(request_event[0]["t"], "provider_request");
    // The node holds no delegation of the key now: the next call ends before a record.
    let stored = harness.log.written().len();
    let answer = harness.frame("/v4/forward", request, b"").await;
    assert_eq!(answer.code(), "delegation_absent");
    assert_eq!(harness.log.written().len(), stored);
}

#[tokio::test]
async fn an_address_or_a_request_the_definition_does_not_allow_is_refused_without_a_record() {
    let (harness, device, definitions, record) = google(profile).await;
    let stored = harness.log.written().len();
    for (method, url) in [
        // Another host, the token address, a path outside the prefixes of the host.
        ("GET", "https://example.com/gmail/v1/users/me/profile"),
        ("POST", "https://oauth2.googleapis.com/token"),
        ("GET", "https://gmail.googleapis.com/other/v1/users"),
        // Notations of a path that another reader would resolve to a place outside the
        // prefix.
        ("GET", "https://gmail.googleapis.com/gmail/v1/../../other"),
        (
            "GET",
            "https://gmail.googleapis.com/gmail/v1/%2e%2e/%2e%2e/other",
        ),
        (
            "GET",
            "https://gmail.googleapis.com/gmail/v1/%252e%252e/other",
        ),
        ("GET", "https://gmail.googleapis.com/gmail/v1/..;x/other"),
        ("GET", "https://gmail.googleapis.com/gmail/v1/a%2fb"),
        ("GET", "https://gmail.googleapis.com/gmail/v1//users"),
        ("GET", "https://gmail.googleapis.com:8443/gmail/v1/users"),
        ("GET", "https://user@gmail.googleapis.com/gmail/v1/users"),
        ("GET", "http://gmail.googleapis.com/gmail/v1/users"),
        (
            "GET",
            "https://gmail.googleapis.com/gmail/v1/users#fragment",
        ),
        // A method the node does not send.
        ("HEAD", PROFILE),
    ] {
        let request = meta(&device, &definitions, &record, method, url);
        let answer = harness.frame("/v4/forward", request, b"").await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (403, "not_allowed"),
            "{method} {url}"
        );
    }
    // A header that asks the provider for another method than the record names, and an
    // encoding of the response the node could not search.
    for header in [
        json!(["X-HTTP-Method-Override", "DELETE"]),
        json!(["x_http_method", "DELETE"]),
        json!(["Accept", "text/plain; charset=utf-16"]),
    ] {
        let mut request = meta(&device, &definitions, &record, "GET", PROFILE);
        request["headers"] = json!([header]);
        let answer = harness.frame("/v4/forward", request, b"").await;
        assert_eq!(answer.code(), "not_allowed", "{header}");
    }
    // A definition release the node does not hold, and a provider that release does not
    // define.
    let mut request = meta(&device, &definitions, &record, "GET", PROFILE);
    request["definitions_sha256"] = json!("0".repeat(64));
    let answer = harness.frame("/v4/forward", request, b"").await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (404, "definitions_unknown")
    );
    let other = device.record(2, Kind::Oauth, "unknown_provider", &json!({"token": {}}));
    let request = meta(&device, &definitions, &other, "GET", PROFILE);
    let answer = harness.frame("/v4/forward", request, b"").await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (404, "provider_unknown")
    );
    assert_eq!(harness.log.written().len(), stored);
    assert!(harness.stand_in.requests().is_empty());

    // A record of another account, and a record that does not open under the key.
    let stranger = Device::new("user-2", 1);
    let foreign = stranger.record(1, Kind::Oauth, "google_workspace", &json!({"token": {}}));
    let request = meta(&device, &definitions, &foreign, "GET", PROFILE);
    let answer = harness.frame("/v4/forward", request, b"").await;
    assert_eq!(answer.code(), "user_mismatch");
    let mut forged = record.clone();
    forged["provider"] = json!("microsoft");
    let request = meta(
        &device,
        &definitions,
        &forged,
        "GET",
        "https://graph.microsoft.com/v1.0/me",
    );
    let answer = harness.frame("/v4/forward", request, b"").await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (422, "record_invalid")
    );
    assert_eq!(harness.log.written().len(), stored);
}

#[tokio::test]
async fn a_response_that_holds_the_credential_does_not_leave_the_node() {
    let encoded = base64::engine::general_purpose::STANDARD.encode(TOKEN);
    let reflected = encoded.clone();
    let (harness, device, definitions, record) = google(move |seen| match seen.target.as_str() {
        "/gmail/v1/users/me/profile" => Reply::json(200, &json!({"echo": TOKEN})),
        "/gmail/v1/users/me/labels" => Reply::json(200, &json!({"echo": reflected})),
        "/gmail/v1/users/me/drafts" => {
            Reply::with_body(200, &[("x-debug", &format!("token={TOKEN}"))], b"{}")
        }
        "/gmail/v1/users/me/history" => {
            Reply::with_body(200, &[("content-encoding", "gzip")], b"\x1f\x8b")
        }
        _ => Reply::json(401, &json!({"error": "unauthenticated"})),
    })
    .await;
    for path in ["profile", "labels", "drafts", "history"] {
        let url = format!("https://gmail.googleapis.com/gmail/v1/users/me/{path}");
        let request = meta(&device, &definitions, &record, "GET", &url);
        let answer = harness.frame("/v4/forward", request, b"").await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (502, "response_withheld"),
            "{path}"
        );
        assert_eq!(answer.json()["used"], true);
        let text = String::from_utf8_lossy(&answer.body).to_string();
        assert!(!text.contains(TOKEN) && !text.contains(&encoded));
    }
    // A stream is cut in front of the credential, and its end record says so.
    let mut request = meta(&device, &definitions, &record, "GET", PROFILE);
    request["stream"] = json!(true);
    let answer = harness.frame("/v4/forward", request, b"").await;
    assert_eq!(answer.status, 200);
    let (_, body, end) = answer.stream();
    assert!(!String::from_utf8_lossy(&body).contains(TOKEN));
    assert_eq!(
        (&end["complete"], &end["code"]),
        (&json!(false), &json!("response_withheld"))
    );
    // The response of a provider that refuses the token goes back as it is.
    let url = "https://gmail.googleapis.com/gmail/v1/users/me/messages";
    let answer = harness
        .frame(
            "/v4/forward",
            meta(&device, &definitions, &record, "GET", url),
            b"",
        )
        .await;
    assert_eq!(answer.frame().0["status"], 401);
}

#[tokio::test]
async fn a_stream_hands_the_body_on_in_parts_and_ends_with_its_record() {
    let (harness, device, definitions, record) = google(|_| {
        Reply::chunked(
            200,
            &[("content-type", "text/plain")],
            &[b"first part, ", b"second part"],
            Duration::from_millis(50),
        )
    })
    .await;
    let mut request = meta(&device, &definitions, &record, "POST", PROFILE);
    request["stream"] = json!(true);
    let answer = harness.frame("/v4/forward", request, b"a body").await;
    assert_eq!(answer.status, 200);
    let (head, body, end) = answer.stream();
    assert_eq!(head["status"], 200);
    assert!(head["log_item"]
        .as_str()
        .is_some_and(|name| !name.is_empty()));
    assert_eq!(body, b"first part, second part");
    assert_eq!(end, json!({"complete": true}));
    let sent = harness.stand_in.requests();
    assert_eq!(sent[0].body, b"a body");
    assert_eq!(sent[0].header("content-length"), Some("6"));
    let events = device.events(&harness);
    assert_eq!(events[0].1[0]["body_bytes"], 6);
    assert_eq!(harness.health().await["slots_in_use"], 0);
}

#[tokio::test]
async fn a_provider_that_cannot_be_reached_left_the_credential_unused() {
    let (harness, device, definitions, record) = google(profile).await;
    harness.platform.refuse_host("gmail.googleapis.com");
    let mut request = meta(&device, &definitions, &record, "GET", PROFILE);
    request["timeout_ms"] = json!(1000);
    let answer = harness.frame("/v4/forward", request, b"").await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (502, "provider_unreachable")
    );
    assert_eq!(answer.json()["used"], false);
    // The record of the call stays: the log holds no fewer uses than took place.
    assert_eq!(device.events(&harness).len(), 1);
}

#[tokio::test]
async fn a_batch_sends_its_requests_under_one_record() {
    let (harness, device, definitions, record) = google(|seen| match seen.target.as_str() {
        "/gmail/v1/users/me/profile" => Reply::json(200, &json!({"n": 1})),
        "/gmail/v1/users/me/labels" => Reply::Hang,
        "/gmail/v1/users/me/drafts" => Reply::json(200, &json!({"echo": TOKEN})),
        _ => Reply::with_body(201, &[], &seen.body),
    })
    .await;
    let url = |path: &str| format!("https://gmail.googleapis.com/gmail/v1/users/me/{path}");
    let request = json!({
        "user_id": device.user_id, "record": record, "definitions_sha256": definitions,
        "timeout_ms": 1000,
        "requests": [
            {"method": "GET", "url": url("profile")},
            {"method": "GET", "url": url("labels")},
            {"method": "POST", "url": url("messages"), "body_bytes": 5},
            {"method": "GET", "url": url("drafts")},
        ],
    });
    let answer = harness
        .frame("/v4/forward/batch", request.clone(), b"hello")
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let (response, payload) = answer.frame();
    let results = response["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);
    assert_eq!(
        (&results[0]["status"], &results[0]["body_bytes"]),
        (&json!(200), &json!(7))
    );
    assert_eq!(results[1], json!({"error": "timeout", "used": true}));
    assert_eq!(
        (&results[2]["status"], &results[2]["body_bytes"]),
        (&json!(201), &json!(5))
    );
    assert_eq!(
        results[3],
        json!({"error": "response_withheld", "used": true})
    );
    assert_eq!(payload, b"{\"n\":1}hello");
    // One record names all four requests.
    let events = device.events(&harness);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0.kinds, vec![("provider_request".to_string(), 4)]);
    assert_eq!(events[0].1[2]["body_bytes"], 5);

    // One request the definition does not allow fails the call, with its index, and
    // nothing is recorded or sent.
    let sent = harness.stand_in.requests().len();
    let mut refused = request;
    refused["requests"][2]["url"] = json!("https://example.com/");
    let answer = harness.frame("/v4/forward/batch", refused, b"hello").await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (403, "not_allowed")
    );
    assert_eq!(answer.json()["index"], 2);
    assert_eq!(device.events(&harness).len(), 1);
    assert_eq!(harness.stand_in.requests().len(), sent);
}

#[tokio::test]
async fn a_node_of_the_reserve_role_uses_no_credential() {
    let setup = Setup {
        role: Role::Reserve,
        ..Setup::default()
    };
    let harness = Harness::start_with(setup, profile).await;
    for path in [
        "/v4/definitions",
        "/v4/oauth/begin",
        "/v4/oauth/complete",
        "/v4/oauth/merge",
        "/v4/refresh",
        "/v4/revoke",
        "/v4/forward",
        "/v4/forward/batch",
        "/v4/mail/verify",
        "/v4/mail/read",
        "/v4/mail/submit",
    ] {
        let answer = harness.send("POST", path, b"not a request".to_vec()).await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (403, "not_allowed"),
            "{path}"
        );
    }
    // It takes commands and transfers: a user key is on it.
    Device::new("user-1", 1).delegate(&harness).await;
}

#[tokio::test]
async fn an_idle_connection_to_a_provider_carries_the_requests_of_one_account() {
    let (harness, device, definitions, record) =
        google(|_| Reply::json(200, &json!({"ok": true})).keep_alive()).await;
    let host = "gmail.googleapis.com";
    let request = meta(&device, &definitions, &record, "GET", PROFILE);
    for _ in 0..2 {
        let answer = harness.frame("/v4/forward", request.clone(), b"").await;
        assert_eq!(answer.status, 200, "{}", answer.json());
    }
    assert_eq!(harness.stand_in.accepted(host), 1);
    // Another account opens a connection of its own: a connection carries the requests of
    // one account, so a response that got out of step does not cross accounts.
    let other = Device::new("user-2", 2);
    other.delegate(&harness).await;
    let record_of_other = other.record(
        1,
        Kind::Oauth,
        "google_workspace",
        &json!({"token": {"access_token": "ya29.token-of-another-account-0123"}, "obtained_ms": 1}),
    );
    let answer = harness
        .frame(
            "/v4/forward",
            meta(&other, &definitions, &record_of_other, "GET", PROFILE),
            b"",
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(harness.stand_in.accepted(host), 2);
    // The provider closes its idle connections: a GET goes once more over a new one.
    harness.stand_in.close_idle_connections();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let answer = harness.frame("/v4/forward", request, b"").await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    assert_eq!(harness.stand_in.accepted(host), 3);
}

#[tokio::test]
async fn a_batch_sends_six_requests_at_a_time() {
    let (harness, device, definitions, record) =
        google(|_| Reply::json(200, &json!({"ok": true})).after(Duration::from_millis(150))).await;
    let requests: Vec<Value> = (0..14)
        .map(|_| json!({"method": "GET", "url": PROFILE}))
        .collect();
    let answer = harness
        .frame(
            "/v4/forward/batch",
            json!({"user_id": device.user_id, "record": record,
                   "definitions_sha256": definitions, "requests": requests}),
            b"",
        )
        .await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    let (response, _) = answer.frame();
    let results = response["results"].as_array().unwrap();
    assert!(results.iter().all(|result| result["status"] == 200));
    assert_eq!(harness.stand_in.most_in_flight(), 6);
}

#[tokio::test]
async fn a_provider_whose_connections_are_not_established_keeps_no_call_from_the_others() {
    let setup = Setup {
        hosts: vec!["gmail.googleapis.com", "www.googleapis.com"],
        ..Setup::default()
    };
    let harness =
        Arc::new(Harness::start_with(setup, |_| Reply::json(200, &json!({"ok": true}))).await);
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    let definitions = harness.define().await;
    let record = device.record(
        1,
        Kind::Oauth,
        "google_workspace",
        &json!({"token": {"access_token": TOKEN}, "obtained_ms": 1}),
    );

    // 47 calls of six requests each to a host whose connections are not established: 282
    // connections to open, more than the node opens at the same time.
    let stalled = "gmail.googleapis.com";
    harness.platform.stall_host(stalled);
    let requests: Vec<Value> = (0..6)
        .map(|_| json!({"method": "GET", "url": PROFILE}))
        .collect();
    let batch = json!({
        "user_id": device.user_id, "record": record, "definitions_sha256": definitions,
        "timeout_ms": 60_000, "requests": requests,
    });
    for _ in 0..47 {
        let (harness, batch) = (harness.clone(), batch.clone());
        tokio::spawn(async move { harness.frame("/v4/forward/batch", batch, b"").await });
    }
    // That destination holds three quarters of the 256 places, and the rest of its
    // connections wait for one of them.
    let opening = || {
        harness
            .platform
            .connections()
            .iter()
            .filter(|(host, _)| host == stalled)
            .count()
    };
    let began = tokio::time::Instant::now();
    while opening() < 192 {
        assert!(began.elapsed() < Duration::from_secs(20), "{}", opening());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(opening(), 192);

    // A call to another destination opens its connection, and so does a request to the log
    // store that finds no idle connection.
    let calendar = "https://www.googleapis.com/calendar/v3/users/me/calendarList";
    let mut other = meta(&device, &definitions, &record, "GET", calendar);
    other["timeout_ms"] = json!(5_000);
    let answer = harness.frame("/v4/forward", other, b"").await;
    assert_eq!(answer.status, 200, "{}", answer.json());
    harness.stand_in.close_idle_connections();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let renewed = device.renew(&harness).await;
    assert!(renewed.ok, "{}", renewed.code);
}
