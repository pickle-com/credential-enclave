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
    harness.log.plant(&log.bucket_of(&key_id), &planted, b"x");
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
