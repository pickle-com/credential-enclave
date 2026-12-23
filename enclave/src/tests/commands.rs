//! The commands of a device: a user key enters a node, stays in it and leaves it by a command
//! the account signing key signed, and a setting is recorded only by the act of a user on a
//! screen that showed the setting.

use std::time::Duration;

use credential_enclave_protocol::binding::{LogStore, Role};
use credential_enclave_protocol::command::{renew_payload, set_payload};
use credential_enclave_protocol::log::{
    marker_name, notice_name, open_body, setting_name, Setting,
};
use serde_json::{json, Value};

use crate::testing::{
    Device, Harness, Mode, Reply, Setup, LOG_ACCOUNT, LOG_BUCKETS, LOG_NAME, LOG_REGION,
};

const DAY_MS: u64 = 86_400_000;

/// The least generation of the upper half: a node gives the first `off` of a key this
/// generation and half the `first_gen` of the off command.
const UPPER: u64 = 1 << 52;

/// Whether the node of `harness` holds the delegation of the key of `device`, and its
/// deadline.
async fn present(harness: &Harness, device: &Device) -> (bool, u64) {
    let answer = harness
        .post(
            "/v4/delegations/query",
            json!({"user_id": device.user_id, "key_ids": [device.key_id()]}),
        )
        .await
        .json();
    let delegation = &answer["delegations"][0];
    (
        delegation["present"].as_bool().unwrap(),
        delegation["deadline_ms"].as_u64().unwrap(),
    )
}

#[tokio::test]
async fn a_set_command_records_the_setting_before_the_node_keeps_the_user_key() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    assert_eq!(present(&harness, &device).await, (false, 0));

    let before = harness.node.now_ms();
    let reply = device.set(&harness, None, 30).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.command, "set");
    assert_eq!(reply.key_id, device.key_id());
    assert!(reply.setting_read);
    assert_eq!(reply.setting, Some(Setting::on(7, 30)));
    assert!(reply.deadline_ms >= before + 30 * DAY_MS);
    assert_eq!(present(&harness, &device).await, (true, reply.deadline_ms));
    assert_eq!(harness.health().await["delegations"], 1);

    // The record: one object in the bucket of the key, kept in compliance mode for 365 days,
    // encrypted with a key of Amazon S3, in a bucket the account of the binding has to own.
    let written = harness.log.written_of(&device.key_id());
    assert_eq!(written.len(), 1);
    // The record is one object of one name and one content in each of the two buckets of the
    // key: a node that reads one of the two alone reads it there.
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let writes = harness.log.writes_of(&device.key_id());
    assert_eq!(writes.len(), 2);
    assert_eq!(
        (&writes[0].name, &writes[0].body),
        (&writes[1].name, &writes[1].body)
    );
    let mut buckets: Vec<String> = writes.iter().map(|write| write.bucket.clone()).collect();
    buckets.sort();
    let mut both = vec![
        log.hashed_bucket_of(&device.key_id()),
        log.numbered_bucket_of(&device.key_id()),
    ];
    both.sort();
    assert_eq!(buckets, both);
    let request = &written[0].request;
    assert_eq!(request.header("x-amz-object-lock-mode"), Some("COMPLIANCE"));
    assert_eq!(
        request.header("x-amz-server-side-encryption"),
        Some("AES256")
    );
    assert_eq!(
        request.header("x-amz-expected-bucket-owner"),
        Some(LOG_ACCOUNT)
    );
    assert!(request
        .header("x-amz-object-lock-retain-until-date")
        .is_some());
    // The device reads the setting from the name alone, and the event inside says why the
    // record was made.
    let settings = device.settings(&harness);
    assert_eq!(settings.len(), 1);
    assert_eq!(settings[0].setting, Setting::on(7, 30));
    let events = open_body(device.keys.log_private(), &written[0].body).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["t"], "setting");
    assert_eq!(events[0]["cause"], "set");
    assert_eq!(
        (&events[0]["gen"], &events[0]["state"], &events[0]["days"]),
        (&json!(7), &json!("on"), &json!(30))
    );

    // A store that does not confirm: no delegation.
    let other = Device::new("user-2", 2);
    harness.log.answer_writes(Mode::Status(500));
    let reply = other.set(&harness, None, 30).await;
    assert_eq!(
        (reply.ok, reply.code.as_str()),
        (false, "log_store_unavailable")
    );
    assert_eq!(present(&harness, &other).await, (false, 0));
    assert_eq!(reply.deadline_ms, 0);
}

#[tokio::test]
async fn a_set_command_records_nothing_when_the_screen_showed_another_setting() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    let first = device.delegate(&harness).await;
    let deadline = present(&harness, &device).await.1;

    // The screen showed the state without a setting, and the key has one: nothing is
    // recorded, and the reply carries the setting the node read.
    let reply = device
        .command(&harness, |to| set_payload(&device.keys, to, None, 10, 9))
        .await
        .unwrap();
    assert_eq!((reply.ok, reply.code.as_str()), (false, "setting_changed"));
    assert!(reply.setting_read);
    assert_eq!(reply.setting, Some(first));
    assert_eq!(harness.log.written_of(&device.key_id()).len(), 1);
    assert_eq!(present(&harness, &device).await, (true, deadline));

    // The screen showed the setting of the key: the next generation is recorded.
    let reply = device.set(&harness, Some(first), 10).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::on(8, 10)));
    assert_eq!(harness.log.written_of(&device.key_id()).len(), 2);
    // A command of the same act that reaches the node after another node recorded it creates
    // no second record and puts the delegation in place.
    let reply = device.set(&harness, Some(first), 10).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::on(8, 10)));
    assert_eq!(harness.log.written_of(&device.key_id()).len(), 2);
    // A command that was made on the screen of the first setting and carries another period:
    // the setting changed since.
    let reply = device.set(&harness, Some(first), 20).await;
    assert_eq!((reply.ok, reply.code.as_str()), (false, "setting_changed"));
    assert_eq!(reply.setting, Some(Setting::on(8, 10)));
    assert_eq!(harness.log.written_of(&device.key_id()).len(), 2);
}

#[tokio::test]
async fn an_off_command_erases_the_user_key_without_waiting_for_the_log_store() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    assert!(present(&harness, &device).await.0);

    // The log store answers nothing for a second: the key is gone before it answers.
    let envelope = device
        .sealed(&harness, |to| {
            credential_enclave_protocol::command::off_payload(&device.keys, to, 9)
        })
        .await;
    harness
        .log
        .answer_reads(Mode::Late(Duration::from_millis(1000)));
    let started = tokio::time::Instant::now();
    let (reply, gone) = tokio::join!(device.deliver(&harness, envelope), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let gone = !present(&harness, &device).await.0;
        (gone, started.elapsed())
    });
    assert!(
        gone.0,
        "the node held the user key while it waited for the log store"
    );
    assert!(gone.1 < Duration::from_millis(900));
    let reply = reply.unwrap();
    assert!(reply.ok, "{}", reply.code);
    assert!(started.elapsed() >= Duration::from_millis(1000));
    // The first `off` of the key: a generation of the upper half, by the `first_gen` 9.
    assert_eq!(reply.setting, Some(Setting::off(UPPER + 4)));
    assert_eq!(reply.deadline_ms, 0);
    harness.log.answer_reads(Mode::Confirm);
    let settings = device.settings(&harness);
    assert_eq!(settings.len(), 2);

    // A renew command of a key whose setting is off puts no user key into the node.
    let reply = device.renew(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.deadline_ms, 0);
    assert!(!present(&harness, &device).await.0);
    // A set command that was made before the off, on the screen of the first setting, is
    // refused: the user turned the delegation off since.
    let reply = device.set(&harness, Some(Setting::on(7, 30)), 30).await;
    assert_eq!((reply.ok, reply.code.as_str()), (false, "setting_changed"));
    assert!(!present(&harness, &device).await.0);
    // A second off records `off` of the next generation. A set command that was made on the
    // screen of the first `off`, before the second, and is delivered after it is refused: the
    // user turned the delegation off since.
    let reply = device.off(&harness).await;
    assert!(reply.ok);
    assert_eq!(reply.setting, Some(Setting::off(UPPER + 5)));
    assert_eq!(harness.log.written_of(&device.key_id()).len(), 3);
    let reply = device
        .set(&harness, Some(Setting::off(UPPER + 4)), 30)
        .await;
    assert_eq!((reply.ok, reply.code.as_str()), (false, "setting_changed"));
    assert_eq!(reply.setting, Some(Setting::off(UPPER + 5)));
    assert!(!present(&harness, &device).await.0);
}

#[tokio::test]
async fn an_off_command_erases_the_user_key_when_the_log_store_fails() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    harness.log.answer_writes(Mode::Status(500));
    let reply = device.off(&harness).await;
    assert_eq!(
        (reply.ok, reply.code.as_str()),
        (false, "log_store_unavailable")
    );
    assert!(!present(&harness, &device).await.0);
    // The off of a key without any record is recorded too, with a generation of the upper
    // half (2^52 and half the `first_gen` of the command, which is 7): a set command made
    // before it is then refused, and the record of a first `on`, whose generation is below
    // 2^52, does not come first when it reaches the log store after this `off`. The `off` of
    // a key whose settings have generations below 2^52 gets such a generation as well, so
    // the same holds where an earlier first `on` was recorded and turned off.
    harness.log.answer_writes(Mode::Confirm);
    let fresh = Device::new("user-2", 2);
    let reply = fresh.off(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    let first_off = Setting::off(UPPER + 3);
    assert_eq!(reply.setting, Some(first_off));
    let reply = fresh.set(&harness, None, 30).await;
    assert_eq!((reply.ok, reply.code.as_str()), (false, "setting_changed"));
    let (hashed, _) = buckets_of(&fresh);
    let late = setting_name(
        &fresh.key_id(),
        &fresh.keys.name_key(),
        harness.node.now_ms(),
        &Setting::on(UPPER - 1, 30),
        b"content",
    )
    .unwrap();
    harness.log.plant(&hashed, &late, b"content");
    let reply = fresh.renew(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(first_off));
    assert!(!present(&harness, &fresh).await.0);
}

#[tokio::test]
async fn a_renew_command_sets_the_deadline_by_the_period_of_the_setting() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    // Without a setting there is nothing to renew.
    let reply = device.renew(&harness).await;
    assert!(reply.ok);
    assert_eq!((reply.setting, reply.deadline_ms), (None, 0));
    assert!(harness.log.written().is_empty());

    let setting = device.set(&harness, None, 2).await.setting.unwrap();
    let first = present(&harness, &device).await.1;
    harness.advance_with_credentials(DAY_MS).await;
    let reply = device.renew(&harness).await;
    assert!(reply.ok);
    assert_eq!(reply.setting, Some(setting));
    assert!(reply.deadline_ms >= first + DAY_MS);
    // The deadline passes: the delegation is gone, also before the sweep of the node.
    harness.advance_with_credentials(2 * DAY_MS + 1).await;
    assert_eq!(present(&harness, &device).await, (false, 0));
    // A period of more than 30 days is no period.
    let reply = device
        .command(&harness, |to| {
            set_payload(&device.keys, to, Some(&setting), 31, 9)
        })
        .await
        .unwrap();
    assert_eq!((reply.ok, reply.code.as_str()), (false, "bad_period"));
}

#[tokio::test]
async fn a_command_is_taken_once_from_the_account_it_names() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    // The account the backend established is another one than the command names.
    let envelope = device
        .sealed(&harness, |to| renew_payload(&device.keys, to))
        .await;
    let stranger = Device::new("user-2", 1);
    let reply = stranger.deliver(&harness, envelope).await.unwrap();
    assert_eq!((reply.ok, reply.code.as_str()), (false, "user_mismatch"));
    assert!(harness.log.written().is_empty());

    // A challenge serves one command: the same envelope a second time is refused.
    let envelope = device
        .sealed(&harness, |to| set_payload(&device.keys, to, None, 30, 7))
        .await;
    let reply = device.deliver(&harness, envelope.clone()).await.unwrap();
    assert!(reply.ok, "{}", reply.code);
    let reply = device.deliver(&harness, envelope.clone()).await.unwrap();
    assert_eq!((reply.ok, reply.code.as_str()), (false, "bad_challenge"));
    // A challenge is forgotten after 300 seconds.
    let late = device
        .sealed(&harness, |to| renew_payload(&device.keys, to))
        .await;
    harness.advance(300_001);
    let reply = device.deliver(&harness, late).await.unwrap();
    assert_eq!((reply.ok, reply.code.as_str()), (false, "bad_challenge"));

    // An envelope for another node, and one that is no envelope of this node.
    let mut elsewhere = envelope.clone();
    elsewhere["node"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let answer = device.deliver(&harness, elsewhere).await.unwrap_err();
    assert_eq!((answer.status, answer.code().as_str()), (400, "wrong_node"));
    let mut broken = envelope;
    broken["ct"] = Value::from("AAAA");
    let answer = device.deliver(&harness, broken).await.unwrap_err();
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (400, "open_failed")
    );
}

#[tokio::test]
async fn a_key_with_a_thousand_setting_records_gets_no_further_one_that_turns_it_on() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    let first = device.delegate(&harness).await;
    // 998 earlier setting records of the key, of a lower generation: with the one above the
    // key has 999.
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let key_id = device.key_id();
    for time_ms in 1..=998u64 {
        let name = setting_name(
            &key_id,
            &device.keys.name_key(),
            time_ms,
            &Setting::on(1, 30),
            b"content",
        )
        .unwrap();
        harness
            .log
            .plant(&log.numbered_bucket_of(&key_id), &name, b"content");
    }
    // The change of a key with 999 records is recorded.
    let reply = device.set(&harness, Some(first), 10).await;
    assert!(reply.ok, "{}", reply.code);
    let second = reply.setting.unwrap();
    assert_eq!(harness.log.written_of(&key_id).len(), 2);
    // The key has 1,000 records: a further change that turns the delegation on is not
    // recorded, and the reply carries the setting the node read.
    let reply = device.set(&harness, Some(second), 20).await;
    assert_eq!((reply.ok, reply.code.as_str()), (false, "account_limit"));
    assert_eq!(reply.setting, Some(second));
    assert_eq!(harness.log.written_of(&key_id).len(), 2);
    // The delegation the node holds stays, and the node still reads the setting of the key:
    // a renew command is taken.
    assert!(present(&harness, &device).await.0);
    let reply = device.renew(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    // An off command that turns a delegation off is not bound: it erases the user key and
    // records `off`.
    let reply = device.off(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert!(!present(&harness, &device).await.0);
    assert_eq!(harness.log.written_of(&key_id).len(), 3);
}

#[tokio::test]
async fn a_key_that_is_off_with_three_thousand_setting_records_gets_no_further_off() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    let key_id = device.key_id();
    let (hashed, numbered) = buckets_of(&device);
    let plant = |bucket: &str, time_ms: u64, setting: Setting| {
        let name = setting_name(
            &key_id,
            &device.keys.name_key(),
            time_ms,
            &setting,
            b"content",
        )
        .unwrap();
        harness.log.plant(bucket, &name, b"content");
    };
    // The first `off` of the key, and 2,998 earlier setting records of a lower generation:
    // the key has 2,999.
    let reply = device.off(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    let first = reply.setting.unwrap();
    for time_ms in 1..=2_998u64 {
        plant(&numbered, time_ms, Setting::on(1, 30));
    }
    // The key is off and has 2,999 records: an off command records `off` of the next
    // generation.
    let reply = device.off(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    let second = Setting::off(first.gen + 1);
    assert_eq!(reply.setting, Some(second));
    assert_eq!(harness.log.written_of(&key_id).len(), 2);
    // The key is off and has 3,000 records: a further off command records nothing. The node
    // writes a new version of the change marker and answers `account_limit` with the setting
    // it read, which no device takes as the confirmation of a turning off.
    let marks = harness.log.marks_of(&key_id).len();
    let reply = device.off(&harness).await;
    assert_eq!((reply.ok, reply.code.as_str()), (false, "account_limit"));
    assert_eq!(reply.setting, Some(second));
    assert_eq!(harness.log.written_of(&key_id).len(), 2);
    assert_eq!(harness.log.marks_of(&key_id).len(), marks + 1);
    // A key that is on is turned off whatever it holds: a node recorded a setting of `on`
    // above that `off`, and the off command records `off` above it.
    let on = Setting::on(second.gen + 1, 30);
    let now_ms = harness.node.now_ms();
    for bucket in [&hashed, &numbered] {
        plant(bucket, now_ms, on);
    }
    let reply = device.off(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::off(on.gen + 1)));
    assert_eq!(harness.log.written_of(&key_id).len(), 3);
}

#[tokio::test]
async fn the_ninth_delegation_of_an_account_is_not_made() {
    let harness = Harness::start().await;
    let devices: Vec<Device> = (1..=9).map(|seed| Device::new("user-1", seed)).collect();
    for device in &devices[..8] {
        device.delegate(&harness).await;
    }
    let ninth = &devices[8];
    let reply = ninth.set(&harness, None, 30).await;
    assert_eq!((reply.ok, reply.code.as_str()), (false, "account_limit"));
    assert!(harness.log.written_of(&ninth.key_id()).is_empty());
    // The delegations the node held stay as they are.
    for device in &devices[..8] {
        assert!(present(&harness, device).await.0);
    }
    assert_eq!(harness.health().await["delegations"], 8);
    // Another account is not touched by the bound of this one.
    Device::new("user-2", 20).delegate(&harness).await;
}

#[tokio::test]
async fn a_node_that_began_to_end_takes_off_commands_and_no_new_user_key() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    let closed = harness.post("/v4/close", json!({})).await;
    assert_eq!(
        closed.json(),
        json!({"closing": true, "slots_in_use": 0, "pending_authorizations": 0})
    );
    let health = harness.health().await;
    assert_eq!(
        (&health["closing"], &health["ready"]),
        (&json!(true), &json!(false))
    );
    // A renew command and a set command are refused in the signed reply, and the delegation
    // the node holds stays until an off command or its deadline.
    let reply = device.renew(&harness).await;
    assert_eq!((reply.ok, reply.code.as_str()), (false, "closing"));
    assert!(reply.deadline_ms > 0);
    let other = Device::new("user-2", 2);
    let reply = other.set(&harness, None, 30).await;
    assert_eq!((reply.ok, reply.code.as_str()), (false, "closing"));
    for path in [
        "/v4/delegations/query",
        "/v4/transfer/give",
        "/v4/transfer/take",
        "/v4/forward",
        "/v4/oauth/begin",
    ] {
        let answer = harness.send("POST", path, b"{}".to_vec()).await;
        assert_eq!(
            (answer.status, answer.code().as_str()),
            (503, "closing"),
            "{path}"
        );
    }
    // The user turns the delegation off: the node erases the key and records the off.
    let reply = device.off(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.deadline_ms, 0);
    assert_eq!(harness.health().await["delegations"], 0);
}

/// The log store of the tests, and the two buckets of the key of `device` in it: the hashed
/// one and the numbered one.
fn buckets_of(device: &Device) -> (String, String) {
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    (
        log.hashed_bucket_of(&device.key_id()),
        log.numbered_bucket_of(&device.key_id()),
    )
}

/// The setting records of the key of `device` that `bucket` holds, by the writes of the node.
fn settings_in(harness: &Harness, device: &Device, bucket: &str) -> Vec<Setting> {
    let key_id = device.key_id();
    let names: Vec<String> = harness
        .log
        .writes_of(&key_id)
        .into_iter()
        .filter(|write| write.bucket == bucket)
        .map(|write| write.name)
        .collect();
    credential_enclave_protocol::log::setting_records(
        &key_id,
        &device.keys.name_key(),
        names.iter().map(String::as_str),
    )
    .into_iter()
    .map(|record| record.setting)
    .collect()
}

#[tokio::test]
async fn a_setting_one_bucket_did_not_confirm_is_written_there_when_the_command_comes_again() {
    let harness = Harness::start().await;
    // The numbered bucket does not confirm the record of a set command: the command fails
    // and the node keeps no user key. The record stands in the hashed bucket alone.
    let device = Device::new("user-1", 1);
    let (hashed, numbered) = buckets_of(&device);
    harness.log.answer_writes_of(&numbered, Mode::Status(500));
    let reply = device.set(&harness, None, 30).await;
    assert_eq!(
        (reply.ok, reply.code.as_str()),
        (false, "log_store_unavailable")
    );
    assert_eq!(present(&harness, &device).await, (false, 0));
    assert_eq!(
        settings_in(&harness, &device, &hashed),
        vec![Setting::on(7, 30)]
    );
    assert!(settings_in(&harness, &device, &numbered).is_empty());
    // The device sends the command of the same act again. The node reads the setting the
    // command sets, in one bucket only, and writes it to the other before it keeps the user
    // key: a node that reads the numbered bucket alone reads the setting there.
    harness.log.answer_writes_of(&numbered, Mode::Confirm);
    let reply = device.set(&harness, None, 30).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::on(7, 30)));
    assert!(present(&harness, &device).await.0);
    assert_eq!(
        settings_in(&harness, &device, &hashed),
        vec![Setting::on(7, 30)]
    );
    assert_eq!(
        settings_in(&harness, &device, &numbered),
        vec![Setting::on(7, 30)]
    );
    // Both buckets state it: the command of the same act writes nothing more.
    let writes = harness.log.writes_of(&device.key_id()).len();
    let reply = device.set(&harness, None, 30).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(harness.log.writes_of(&device.key_id()).len(), writes);

    // The hashed bucket does not confirm the record of an off command: the user key is
    // erased and the command fails. The record goes to the numbered bucket only once the
    // hashed bucket confirmed it, so nothing stands in the numbered bucket alone: a reader of
    // the hashed bucket alone misses no record a node of this release wrote.
    harness.log.answer_writes_of(&hashed, Mode::Status(500));
    let reply = device.off(&harness).await;
    assert_eq!(
        (reply.ok, reply.code.as_str()),
        (false, "log_store_unavailable")
    );
    assert!(!present(&harness, &device).await.0);
    assert_eq!(
        settings_in(&harness, &device, &hashed),
        vec![Setting::on(7, 30)]
    );
    assert_eq!(
        settings_in(&harness, &device, &numbered),
        vec![Setting::on(7, 30)]
    );
    // The numbered bucket does not confirm it: the `off` stands in the hashed bucket alone,
    // and the command fails.
    harness.log.answer_writes_of(&hashed, Mode::Confirm);
    harness.log.answer_writes_of(&numbered, Mode::Status(500));
    let reply = device.off(&harness).await;
    assert_eq!(
        (reply.ok, reply.code.as_str()),
        (false, "log_store_unavailable")
    );
    assert_eq!(
        settings_in(&harness, &device, &hashed),
        vec![Setting::on(7, 30), Setting::off(UPPER + 3)]
    );
    assert_eq!(
        settings_in(&harness, &device, &numbered),
        vec![Setting::on(7, 30)]
    );
    // The device sends the off command again: the node records `off` of the next generation
    // in both buckets, so the numbered bucket holds an `off` that comes first there too.
    harness.log.answer_writes_of(&numbered, Mode::Confirm);
    let reply = device.off(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::off(UPPER + 4)));
    assert_eq!(
        settings_in(&harness, &device, &hashed),
        vec![
            Setting::on(7, 30),
            Setting::off(UPPER + 3),
            Setting::off(UPPER + 4)
        ]
    );
    assert_eq!(
        settings_in(&harness, &device, &numbered),
        vec![Setting::on(7, 30), Setting::off(UPPER + 4)]
    );
    // Every off command records an `off`: one record more in each bucket.
    let writes = harness.log.writes_of(&device.key_id()).len();
    assert!(device.off(&harness).await.ok);
    assert_eq!(harness.log.writes_of(&device.key_id()).len(), writes + 2);
}

#[tokio::test]
async fn a_setting_record_follows_its_notice_and_a_new_version_of_the_change_marker() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    let (hashed, numbered) = buckets_of(&device);
    let key_id = device.key_id();
    let marker = marker_name(&key_id);

    // A set command: the notice of the record, a version of the change marker and the
    // record go to the hashed bucket in this order, and the record goes to the numbered
    // bucket last. The notice and the change marker have no content and are kept like a
    // record.
    assert!(device.set(&harness, None, 30).await.ok);
    let record = harness.log.written_of(&key_id)[0].name.clone();
    let notice = notice_name(&key_id, &record).unwrap();
    assert_eq!(
        harness.log.order_of(&key_id),
        vec![
            (hashed.clone(), notice.clone()),
            (hashed.clone(), marker.clone()),
            (hashed.clone(), record.clone()),
            (numbered.clone(), record),
        ]
    );
    for mark in harness.log.marks_of(&key_id) {
        assert!(mark.body.is_empty());
        assert_eq!(
            mark.request.header("x-amz-object-lock-mode"),
            Some("COMPLIANCE")
        );
    }

    // An off command: the same order.
    assert!(device.off(&harness).await.ok);
    let order = harness.log.order_of(&key_id);
    let off = harness.log.written_of(&key_id)[1].name.clone();
    assert_eq!(
        order[4..],
        [
            (hashed.clone(), notice_name(&key_id, &off).unwrap()),
            (hashed.clone(), marker.clone()),
            (hashed.clone(), off.clone()),
            (numbered.clone(), off),
        ]
    );

    // An off command that finds `off` recorded records `off` of the next generation, in the
    // same order.
    assert!(device.off(&harness).await.ok);
    let order = harness.log.order_of(&key_id);
    let again = harness.log.written_of(&key_id)[2].name.clone();
    assert_eq!(
        order[8..],
        [
            (hashed.clone(), notice_name(&key_id, &again).unwrap()),
            (hashed.clone(), marker.clone()),
            (hashed.clone(), again.clone()),
            (numbered.clone(), again),
        ]
    );
    // A store that confirms no write: the command fails.
    harness.log.answer_writes(Mode::Status(500));
    let reply = device.off(&harness).await;
    assert_eq!(
        (reply.ok, reply.code.as_str()),
        (false, "log_store_unavailable")
    );
    harness.log.answer_writes(Mode::Confirm);

    // A set command of an act another node recorded: a version of the change marker and no
    // record.
    let other = Device::new("user-2", 2);
    let (other_hashed, _) = buckets_of(&other);
    assert!(other.set(&harness, None, 30).await.ok);
    let before = harness.log.order_of(&other.key_id()).len();
    assert!(other.set(&harness, None, 30).await.ok);
    assert_eq!(
        harness.log.order_of(&other.key_id())[before..],
        [(other_hashed, marker_name(&other.key_id()))]
    );
}

#[tokio::test]
async fn a_renew_command_writes_a_setting_the_hashed_bucket_does_not_state_there_once() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    let (hashed, numbered) = buckets_of(&device);
    let key_id = device.key_id();
    // The setting of the key stands in the numbered bucket alone, as a node of a release
    // that writes to no hashed bucket recorded it a day ago.
    let name = setting_name(
        &key_id,
        &device.keys.name_key(),
        harness.node.now_ms() - DAY_MS,
        &Setting::on(7, 30),
        b"content",
    )
    .unwrap();
    harness.log.plant(&numbered, &name, b"content");

    // The user opens the app: the node reads the setting from the numbered bucket, keeps
    // the user key, and writes one more record of that setting to the hashed bucket.
    let reply = device.renew(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::on(7, 30)));
    assert!(present(&harness, &device).await.0);
    for _ in 0..100 {
        if !harness.log.writes_of(&key_id).is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let writes = harness.log.writes_of(&key_id);
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].bucket, hashed);
    let events = open_body(device.keys.log_private(), &writes[0].body).unwrap();
    assert_eq!(
        (&events[0]["t"], &events[0]["cause"], &events[0]["gen"]),
        (&json!("setting"), &json!("renew"), &json!(7))
    );
    assert_eq!(
        settings_in(&harness, &device, &hashed),
        vec![Setting::on(7, 30)]
    );
    // The hashed bucket states the setting now, and its latest record is not seven days
    // old: the next renew command writes nothing.
    let reply = device.renew(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(harness.log.writes_of(&key_id).len(), 1);
}

/// The buckets a node of `role` writes to, in the order of its writes, for a renew command
/// when the latest record of the setting `on` of the key was made `age_ms` ago and stands in
/// both buckets of the key.
async fn renewal_writes(role: Role, age_ms: u64) -> Vec<String> {
    let setup = Setup {
        role,
        ..Setup::default()
    };
    let harness = Harness::start_with(setup, |_| Reply::with_body(404, &[], b"")).await;
    let device = Device::new("user-1", 1);
    let (hashed, numbered) = buckets_of(&device);
    let key_id = device.key_id();
    let name = setting_name(
        &key_id,
        &device.keys.name_key(),
        harness.node.now_ms() - age_ms,
        &Setting::on(7, 30),
        b"content",
    )
    .unwrap();
    harness.log.plant(&hashed, &name, b"content");
    harness.log.plant(&numbered, &name, b"content");
    let reply = device.renew(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::on(7, 30)));
    // The reply does not wait for the record of a renewal.
    tokio::time::sleep(Duration::from_millis(300)).await;
    harness
        .log
        .writes_of(&key_id)
        .into_iter()
        .map(|write| write.bucket)
        .collect()
}

#[tokio::test]
async fn one_node_of_an_account_writes_the_record_that_keeps_a_setting_on() {
    const HOUR_MS: u64 = 3_600_000;
    let (hashed, numbered) = buckets_of(&Device::new("user-1", 1));
    let both = vec![hashed, numbered];
    // A latest record that is not older than seven days: no node writes the setting again.
    assert!(renewal_writes(Role::Reserve, 7 * DAY_MS - HOUR_MS)
        .await
        .is_empty());
    // Older than seven days: the node of the reserve role writes it, to the hashed bucket
    // and then to the numbered one, and a node of the call role does not. The renew
    // commands of one opening of the app reach the three nodes of an account together.
    assert_eq!(
        renewal_writes(Role::Reserve, 7 * DAY_MS + HOUR_MS).await,
        both
    );
    assert!(renewal_writes(Role::Call, 7 * DAY_MS + HOUR_MS)
        .await
        .is_empty());
    // Older than eight days, as it is when no node of the reserve role handled a renew
    // command of the key: a node of the call role writes it.
    assert_eq!(renewal_writes(Role::Call, 8 * DAY_MS + HOUR_MS).await, both);
}

#[tokio::test]
async fn a_record_that_keeps_a_setting_on_follows_a_listing_of_both_buckets() {
    const HOUR_MS: u64 = 3_600_000;
    let setup = Setup {
        role: Role::Reserve,
        ..Setup::default()
    };
    let harness = Harness::start_with(setup, |_| Reply::with_body(404, &[], b"")).await;
    // Puts a setting record made `age_ms` ago into both buckets of the key of `device`, as a
    // node of a release without the marking rule writes it: no notice, and no new version of
    // the change marker.
    let plant = |device: &Device, setting: Setting, age_ms: u64| {
        let (hashed, numbered) = buckets_of(device);
        let name = setting_name(
            &device.key_id(),
            &device.keys.name_key(),
            harness.node.now_ms() - age_ms,
            &setting,
            b"content",
        )
        .unwrap();
        harness.log.plant(&hashed, &name, b"content");
        harness.log.plant(&numbered, &name, b"content");
    };
    // The latest record of the setting of two keys is an hour short of seven days old, and
    // each key has a change marker. The node lists the names behind it and keeps its version.
    let device = Device::new("user-1", 1);
    let other = Device::new("user-2", 2);
    for one in [&device, &other] {
        plant(one, Setting::on(7, 30), 7 * DAY_MS - HOUR_MS);
        let (hashed, _) = buckets_of(one);
        harness.log.plant(&hashed, &marker_name(&one.key_id()), b"");
        let reply = one.renew_marked(&harness).await;
        assert!(reply.ok, "{}", reply.code);
        assert_eq!(reply.setting, Some(Setting::on(7, 30)));
    }
    // A node of a release without the marking rule records an off of the first key.
    plant(&device, Setting::off(8), 0);
    // Two hours later the kept record of each key is older than seven days: the node would
    // write the setting again. It does not do so on the word of the kept version. It lists
    // both buckets first, reads the off of the first key, erases that delegation and writes
    // nothing for it.
    harness.advance_with_credentials(2 * HOUR_MS).await;
    let reply = device.renew_marked(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::off(8)));
    assert!(!present(&harness, &device).await.0);
    // The second key is `on` in that listing as well: the node writes its setting again, to
    // the hashed bucket and then to the numbered one.
    let reply = other.renew_marked(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::on(7, 30)));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(harness.log.writes_of(&device.key_id()).is_empty());
    assert!(harness.log.marks_of(&device.key_id()).is_empty());
    let (hashed, numbered) = buckets_of(&other);
    let written: Vec<String> = harness
        .log
        .writes_of(&other.key_id())
        .into_iter()
        .map(|write| write.bucket)
        .collect();
    assert_eq!(written, vec![hashed, numbered]);
}

#[tokio::test]
async fn an_off_in_the_numbered_bucket_alone_ends_the_delegation_of_a_renew_command() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    let first = device.delegate(&harness).await;
    let (_, numbered) = buckets_of(&device);
    let key_id = device.key_id();
    // A node of a release that writes to no hashed bucket took the off command of the user.
    let name = setting_name(
        &key_id,
        &device.keys.name_key(),
        harness.node.now_ms(),
        &Setting::off(first.gen + 1),
        b"content",
    )
    .unwrap();
    harness.log.plant(&numbered, &name, b"content");
    let reply = device.renew(&harness).await;
    assert!(reply.ok, "{}", reply.code);
    assert_eq!(reply.setting, Some(Setting::off(first.gen + 1)));
    assert_eq!(reply.deadline_ms, 0);
    assert!(!present(&harness, &device).await.0);
}
