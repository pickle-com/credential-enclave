//! `log/list`: the names of the records of a key, read by a node and signed by it.

use credential_enclave_protocol::binding::LogStore;
use credential_enclave_protocol::log::{family_prefix, Family, Setting};

use crate::testing::{Device, Harness, Mode, LOG_ACCOUNT, LOG_BUCKETS, LOG_NAME, LOG_REGION};

#[tokio::test]
async fn a_node_signs_the_names_it_read_for_the_key_that_signed_the_request() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    let first = device.delegate(&harness).await;
    let second = device.set(&harness, Some(first), 10).await.setting.unwrap();
    assert_eq!(second, Setting::on(8, 10));
    device.off(&harness).await;

    // The list holds the tails of the names of every record of the family, in byte order.
    let key_id = device.key_id();
    let front = family_prefix(&key_id, Family::Settings);
    let mut written: Vec<String> = harness
        .log
        .written_of(&key_id)
        .into_iter()
        .filter_map(|written| written.name.strip_prefix(&front).map(str::to_string))
        .collect();
    written.sort();
    assert_eq!(written.len(), 3);
    let list = device.list(&harness, Family::Settings, "").await;
    assert_eq!(list.key_id, key_id);
    assert_eq!(list.names, written);
    assert!(list.complete);
    // The node read the names in pages, and a reading goes on behind a name.
    harness.log.page_entries(1);
    assert_eq!(
        device.list(&harness, Family::Settings, "").await.names,
        written
    );
    let behind = device.list(&harness, Family::Settings, &written[0]).await;
    assert_eq!(behind.names, written[1..]);
    // An object another writer put under the names of the key is in the list: the node does
    // not judge names, and the device tells the records from the other objects by their tag.
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let planted = format!("{front}0000000000000.planted");
    harness
        .log
        .plant(&log.numbered_bucket_of(&key_id), &planted, b"x");
    let list = device.list(&harness, Family::Settings, "").await;
    assert_eq!(list.names.len(), 4);
    assert_eq!(device.settings(&harness).len(), 3);
    // The family of the events is another range.
    assert!(device
        .list(&harness, Family::Events, "")
        .await
        .names
        .is_empty());

    // A node that holds no delegation of the key, after the off command, answers the same
    // request. A store that cannot be read is a failure, not an empty list.
    harness.log.answer_reads(Mode::Status(500));
    let request = credential_enclave_protocol::log::list_request(
        &device.keys,
        &[7u8; 16],
        Family::Settings,
        "",
        0,
        100,
        false,
    );
    let answer = harness
        .post(
            "/v4/log/list",
            serde_json::json!({"user_id": device.user_id, "request": request}),
        )
        .await;
    assert_eq!(
        (answer.status, answer.code().as_str()),
        (503, "log_store_unavailable")
    );
}

#[tokio::test]
async fn a_node_that_holds_the_delegation_leaves_out_the_names_that_are_no_record() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    device.delegate(&harness).await;
    let key_id = device.key_id();
    let front = family_prefix(&key_id, Family::Settings);
    let record: Vec<String> = harness
        .log
        .written_of(&key_id)
        .into_iter()
        .filter_map(|written| written.name.strip_prefix(&front).map(str::to_string))
        .collect();
    assert_eq!(record.len(), 1);
    // Whoever can write to the bucket puts objects in front of the record of the key and
    // behind it: 60 names in front, one of them with a line break in it, and one behind.
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let bucket = log.numbered_bucket_of(&key_id);
    for index in 0..59 {
        let planted = format!("{front}0000000000000.planted-{index:02}");
        harness.log.plant(&bucket, &planted, b"x");
    }
    harness.log.plant(
        &bucket,
        &format!("{front}0000000000000.planted\nline"),
        b"x",
    );
    harness
        .log
        .plant(&bucket, &format!("{front}9999999999999.behind"), b"x");

    // The node holds the delegation and the request asks for the records only: the list is
    // the record, and it says so.
    let list = device.list(&harness, Family::Settings, "").await;
    assert!(list.sifted);
    assert_eq!(list.names, record);
    assert!(list.complete);
    assert_eq!(list.scanned.as_deref(), Some("9999999999999.behind"));

    // A request reads eight pages. With pages of five entries the node comes to the 40th
    // object and to no record: the list holds no name, did not end, and states the name the
    // node came to. The device reads on behind it and comes to the record.
    harness.log.page_entries(5);
    let first = device.list(&harness, Family::Settings, "").await;
    assert!(first.sifted && !first.complete);
    assert!(first.names.is_empty());
    let scanned = first.scanned.unwrap();
    assert!(scanned.starts_with("0000000000000.planted"));
    let second = device.list(&harness, Family::Settings, &scanned).await;
    assert_eq!(second.names, record);
    assert!(second.complete);

    // The versions of one name fill no second page: 100 versions of a name in front of
    // every other name leave the rest of the pages of the request to the names behind it.
    harness.log.page_entries(1000);
    let other = Device::new("user-2", 2);
    other.delegate(&harness).await;
    let other_id = other.key_id();
    let other_front = family_prefix(&other_id, Family::Settings);
    for _ in 0..100 {
        let planted = format!("{other_front}0000000000000.many");
        harness
            .log
            .plant(&log.numbered_bucket_of(&other_id), &planted, b"x");
    }
    harness.log.page_entries(5);
    let list = other.list(&harness, Family::Settings, "").await;
    assert_eq!(list.names.len(), 1);
    assert!(list.complete);

    // A node without the delegation of the key has no log name key: it writes every name it
    // read, and states the one it came to.
    harness.log.page_entries(1000);
    device.off(&harness).await;
    let list = device.list(&harness, Family::Settings, "").await;
    assert!(!list.sifted);
    assert_eq!(list.names.len(), 63);
    assert_eq!(list.scanned.as_deref(), Some("9999999999999.behind"));
    assert_eq!(device.settings(&harness).len(), 2);
}

#[tokio::test]
async fn a_list_holds_the_names_of_both_buckets_of_a_key() {
    let harness = Harness::start().await;
    let device = Device::new("user-1", 1);
    // The record of the set command: one name, in both buckets of the key.
    let first = device.delegate(&harness).await;
    let log = LogStore::new(LOG_NAME, LOG_REGION, LOG_ACCOUNT, LOG_BUCKETS).unwrap();
    let key_id = device.key_id();
    let front = family_prefix(&key_id, Family::Settings);
    let now_ms = harness.node.now_ms();
    // A record in the numbered bucket alone, as a node of a release that writes to no hashed
    // bucket made it, and one in the hashed bucket alone.
    let numbered = credential_enclave_protocol::log::setting_name(
        &key_id,
        &device.keys.name_key(),
        now_ms - 86_400_000,
        &Setting::on(3, 30),
        b"content",
    )
    .unwrap();
    harness
        .log
        .plant(&log.numbered_bucket_of(&key_id), &numbered, b"content");
    let hashed = credential_enclave_protocol::log::setting_name(
        &key_id,
        &device.keys.name_key(),
        now_ms + 60_000,
        &first,
        b"again",
    )
    .unwrap();
    harness
        .log
        .plant(&log.hashed_bucket_of(&key_id), &hashed, b"again");

    let mut names: Vec<String> = harness
        .log
        .written_of(&key_id)
        .into_iter()
        .map(|written| written.name)
        .chain([numbered, hashed])
        .filter_map(|name| name.strip_prefix(&front).map(str::to_string))
        .collect();
    names.sort();
    assert_eq!(names.len(), 3);
    // The list is the names of both buckets in byte order, each once.
    let list = device.list(&harness, Family::Settings, "").await;
    assert_eq!(list.names, names);
    assert!(list.complete);
    // The node read each bucket in pages, and a reading goes on behind a name in both.
    harness.log.page_entries(1);
    assert_eq!(
        device.list(&harness, Family::Settings, "").await.names,
        names
    );
    let behind = device.list(&harness, Family::Settings, &names[0]).await;
    assert_eq!(behind.names, names[1..]);
    assert!(behind.complete);
}
