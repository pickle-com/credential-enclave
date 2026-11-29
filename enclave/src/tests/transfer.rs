//! The transfer of delegations between two nodes that verified each other.

use credential_enclave_protocol::assignment::assign;
use credential_enclave_protocol::binding::Role;
use serde_json::{json, Value};

use crate::testing::{Device, Harness, Reply, Seen, Setup};

fn no_provider(_: &Seen) -> Reply {
    Reply::with_body(404, &[], b"")
}

async fn node_of(role: Role) -> Harness {
    let setup = Setup {
        role,
        ..Setup::default()
    };
    Harness::start_with(setup, no_provider).await
}

async fn deadline(harness: &Harness, device: &Device) -> u64 {
    let answer = harness
        .post(
            "/v4/delegations/query",
            json!({"user_id": device.user_id, "key_ids": [device.key_id()]}),
        )
        .await
        .json();
    answer["delegations"][0]["deadline_ms"].as_u64().unwrap()
}

/// Carries what `giving` hands out for `select` to `taking`, as the process of the operator
/// domain does, and returns the answers of the two nodes.
async fn carry(giving: &Harness, taking: &Harness, select: Value) -> (Value, Value) {
    let given = giving
        .post(
            "/v4/transfer/give",
            json!({"to": taking.material().await, "select": select}),
        )
        .await;
    assert_eq!(given.status, 200, "{}", given.json());
    let given = given.json();
    if given["envelope"].is_null() {
        return (given, Value::Null);
    }
    let taken = taking
        .post(
            "/v4/transfer/take",
            json!({"from": giving.material().await, "envelope": given["envelope"]}),
        )
        .await;
    assert_eq!(taken.status, 200, "{}", taken.json());
    (given, taken.json())
}

#[tokio::test]
async fn a_delegation_moves_to_a_verified_node_with_the_deadline_it_had() {
    let giving = node_of(Role::Call).await;
    let taking = node_of(Role::Reserve).await;
    let device = Device::new("user-1", 1);
    device.delegate(&giving).await;
    let held = deadline(&giving, &device).await;

    let (given, taken) = carry(&giving, &taking, json!({"key_id": device.key_id()})).await;
    assert_eq!(
        (&given["delegations"], &given["next"]),
        (&json!(1), &Value::Null)
    );
    assert_eq!(taken, json!({"taken": 1, "kept": 0}));
    // The deadline is the one a command of the device gave, and the giving node keeps what
    // it handed out. A transfer reads no setting and writes no record.
    assert_eq!(deadline(&taking, &device).await, held);
    assert_eq!(deadline(&giving, &device).await, held);
    assert!(taking.log.written().is_empty());
    assert!(taking.stand_in.seen().is_empty());

    // The same delegation once more: the receiving node keeps its own.
    let (_, taken) = carry(&giving, &taking, json!({"key_id": device.key_id()})).await;
    assert_eq!(taken, json!({"taken": 0, "kept": 1}));
    // A later deadline of the giving node is taken.
    giving.advance(1000);
    device.renew(&giving).await;
    let later = deadline(&giving, &device).await;
    assert!(later > held);
    let (_, taken) = carry(&giving, &taking, json!({"key_id": device.key_id()})).await;
    assert_eq!(taken, json!({"taken": 1, "kept": 0}));
    assert_eq!(deadline(&taking, &device).await, later);

    // A key the giving node holds no delegation of: nothing to hand over.
    let (given, _) = carry(&giving, &taking, json!({"key_id": "0123456789abcdef"})).await;
    assert_eq!(
        given,
        json!({"envelope": null, "delegations": 0, "next": null})
    );
}

#[tokio::test]
async fn a_node_hands_over_the_delegations_of_the_accounts_assigned_to_the_receiver() {
    let giving = node_of(Role::Call).await;
    let taking = node_of(Role::Reserve).await;
    let devices: Vec<Device> = (1..=12)
        .map(|seed| Device::new(&format!("user-{seed}"), seed))
        .collect();
    for device in &devices {
        device.delegate(&giving).await;
    }
    // The receiver is node 1 of 3 of the pool `reserve`.
    let (given, taken) = carry(
        &giving,
        &taking,
        json!({"pool": "reserve", "ordinal": 1, "count": 3, "after": ""}),
    )
    .await;
    let assigned: Vec<&Device> = devices
        .iter()
        .filter(|device| assign("reserve", &device.user_id, 3) == Some(1))
        .collect();
    assert!(!assigned.is_empty() && assigned.len() < devices.len());
    assert_eq!(given["delegations"], assigned.len());
    assert_eq!(given["next"], Value::Null);
    assert_eq!(taken["taken"], assigned.len());
    for device in &devices {
        let moved = deadline(&taking, device).await != 0;
        assert_eq!(moved, assign("reserve", &device.user_id, 3) == Some(1));
    }
}

#[tokio::test]
async fn a_user_key_moves_only_between_nodes_that_verified_each_other() {
    let giving = node_of(Role::Call).await;
    let taking = node_of(Role::Reserve).await;
    let sending = node_of(Role::Send).await;
    let device = Device::new("user-1", 1);
    device.delegate(&giving).await;
    let select = json!({"key_id": device.key_id()});

    // A node of the send role takes no user key.
    let refused = giving
        .post(
            "/v4/transfer/give",
            json!({"to": sending.material().await, "select": select}),
        )
        .await;
    assert_eq!(
        (refused.status, refused.code().as_str()),
        (403, "peer_unverified")
    );
    assert_eq!(refused.json()["condition"], "role");
    // No document, and the node itself as the receiver.
    let refused = giving
        .post(
            "/v4/transfer/give",
            json!({"to": {"document": "AAAA"}, "select": select}),
        )
        .await;
    assert_eq!(
        (refused.status, refused.code().as_str()),
        (403, "peer_unverified")
    );
    let own = giving
        .post(
            "/v4/transfer/give",
            json!({"to": giving.material().await, "select": select}),
        )
        .await;
    assert_eq!(own.code(), "invalid_request");

    // An envelope is opened by the node it was sealed for, from the node that signed it.
    let given = giving
        .post(
            "/v4/transfer/give",
            json!({"to": taking.material().await, "select": select}),
        )
        .await
        .json();
    let other = node_of(Role::Reserve).await;
    let elsewhere = other
        .post(
            "/v4/transfer/take",
            json!({"from": giving.material().await, "envelope": given["envelope"]}),
        )
        .await;
    assert_eq!(
        (elsewhere.status, elsewhere.code().as_str()),
        (400, "wrong_node")
    );
    let impostor = taking
        .post(
            "/v4/transfer/take",
            json!({"from": other.material().await, "envelope": given["envelope"]}),
        )
        .await;
    assert_eq!(
        (impostor.status, impostor.code().as_str()),
        (403, "peer_unverified")
    );
    assert_eq!(deadline(&taking, &device).await, 0);
}
