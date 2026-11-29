//! The transfer of delegations between two nodes that verified each other.

use credential_enclave_protocol::assignment::assign;
use credential_enclave_protocol::binding::Role;
use serde_json::{json, Value};

use crate::testing::{Device, Harness, Mode, Reply, Seen, Setup};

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

#[tokio::test]
async fn a_transfer_brings_the_delegation_of_the_later_command() {
    // Two nodes of one env, which read the setting of a key from one log store. The device
    // turns its delegation on for 30 days at both.
    let stale = node_of(Role::Call).await;
    let setup = Setup {
        log: Some(stale.log.clone()),
        ..Setup::default()
    };
    let fresh = Harness::start_with(setup, no_provider).await;
    let device = Device::new("user-1", 1);
    let first = device.delegate(&stale).await;
    assert!(device.renew(&fresh).await.ok);
    let thirty_days = deadline(&stale, &device).await;

    // A day later the user shortens the period to 7 days, and one node misses the command.
    const DAY_MS: u64 = 86_400_000;
    for node in [&stale, &fresh] {
        node.advance_with_credentials(DAY_MS).await;
    }
    let shortened = device.set(&fresh, Some(first), 7).await;
    assert!(shortened.ok, "{}", shortened.code);
    let seven_days = deadline(&fresh, &device).await;
    assert!(seven_days < thirty_days);
    assert_eq!(deadline(&stale, &device).await, thirty_days);

    // The node of the later command keeps its delegation: the later deadline of the other
    // node comes from the earlier command.
    let select = json!({"key_id": device.key_id()});
    let (_, taken) = carry(&stale, &fresh, select.clone()).await;
    assert_eq!(taken, json!({"taken": 0, "kept": 1}));
    assert_eq!(deadline(&fresh, &device).await, seven_days);
    // The other node takes the delegation of the later command, with its earlier deadline.
    let (_, taken) = carry(&fresh, &stale, select).await;
    assert_eq!(taken, json!({"taken": 1, "kept": 0}));
    assert_eq!(deadline(&stale, &device).await, seven_days);

    // Seven days and an hour after the first command, within the 7 days of the later one:
    // both nodes hold the delegation and use it.
    for node in [&stale, &fresh] {
        node.advance_with_credentials(6 * DAY_MS + 3_600_000).await;
        let stored = node
            .post(
                "/v4/store",
                json!({"user_id": device.user_id, "key_id": device.key_id(),
                       "kind": "vault_password", "value": "generated-pw"}),
            )
            .await;
        assert_eq!(stored.status, 200, "{}", stored.json());
        assert_eq!(deadline(node, &device).await, seven_days);
    }
}

#[tokio::test]
async fn a_node_asked_for_the_delegation_of_one_key_reads_the_setting_of_the_key_first() {
    // A node of the reserve role and a node of the call role of one env: the device turns
    // its delegation on for 30 days at both.
    const DAY_MS: u64 = 86_400_000;
    let reserve = node_of(Role::Reserve).await;
    let setup = Setup {
        log: Some(reserve.log.clone()),
        ..Setup::default()
    };
    let call = Harness::start_with(setup, no_provider).await;
    let device = Device::new("user-1", 1);
    let first = device.delegate(&reserve).await;
    assert!(device.renew(&call).await.ok);
    let thirty_days = deadline(&reserve, &device).await;
    let select = json!({"key_id": device.key_id()});

    // The delegations of a pool leave without a reading: the node asks the log store nothing.
    let asked = reserve.stand_in.seen().len();
    let (given, _) = carry(
        &reserve,
        &call,
        json!({"pool": "call-a", "ordinal": 0, "count": 1, "after": ""}),
    )
    .await;
    assert_eq!(given["delegations"], 1);
    assert_eq!(reserve.stand_in.seen().len(), asked);

    // A setting the node cannot read: it hands nothing over and keeps its delegation.
    reserve.log.answer_reads(Mode::Status(500));
    let unread = reserve
        .post(
            "/v4/transfer/give",
            json!({"to": call.material().await, "select": select}),
        )
        .await;
    assert_eq!(
        (unread.status, unread.code().as_str()),
        (503, "log_store_unavailable")
    );
    reserve.log.answer_reads(Mode::Confirm);
    assert_eq!(deadline(&reserve, &device).await, thirty_days);

    // The user shortens the period to 7 days, and the command reaches the other node only:
    // the delegation leaves with the deadline the shorter period gives it.
    call.advance(1_000);
    let shortened = device.set(&call, Some(first), 7).await;
    assert!(shortened.ok, "{}", shortened.code);
    let (given, taken) = carry(&reserve, &call, select.clone()).await;
    assert_eq!(given["delegations"], 1);
    assert_eq!(deadline(&reserve, &device).await, thirty_days - 23 * DAY_MS);
    assert_eq!(taken, json!({"taken": 0, "kept": 1}));

    // The user turns the delegation off, and the command reaches the other node only: the
    // node that is asked erases its delegation and hands nothing over. No node stores the
    // record of a use.
    assert!(device.off(&call).await.ok);
    let recorded = device.events(&call).len();
    let (given, _) = carry(&reserve, &call, select).await;
    assert_eq!(
        given,
        json!({"envelope": null, "delegations": 0, "next": null})
    );
    assert_eq!(deadline(&reserve, &device).await, 0);
    assert_eq!(deadline(&call, &device).await, 0);
    assert_eq!(device.events(&call).len(), recorded);
}
