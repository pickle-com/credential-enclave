//! Writes `protocol/vectors.json`: the inputs and the expected outputs of what more than one
//! component computes.
//!
//! The node program and the public verification tool compute these values with the functions
//! of this crate. The secure program (JavaScript) and the backend (Python) implement the same
//! computations, and their tests read this file and compare. So the implementations give the
//! same value for the same input.
//!
//! Every value a node or a device would draw from a random source is derived here from a fixed
//! label, so a run always writes the committed file. The cases whose signatures are made with
//! random bytes (the proofs of releases, operator signatures and attestation documents) are
//! read from `protocol/tests/fixtures/verification-cases.json`, and this binary computes the
//! verdict of each of them.
//!
//! ```text
//! cargo run -p credential-enclave-protocol --bin vectors            # writes protocol/vectors.json
//! cargo run -p credential-enclave-protocol --bin vectors -- --check # fails when the file differs
//! cargo run -p credential-enclave-protocol --bin vectors -- --stdout
//! ```

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use credential_enclave_protocol::assignment::{assign, seed, DELEGATION_POOLS, POOLS};
use credential_enclave_protocol::attestation::local_document;
use credential_enclave_protocol::binding::{Binding, Env, LogStore, Role};
use credential_enclave_protocol::command::{
    deposit_payload, off_payload, open_command, open_reply, renew_payload, reply, seal_command,
    set_payload, Addressed, Reply,
};
use credential_enclave_protocol::encoding::{b64u, b64u_decode, hex, to_json, Signed};
use credential_enclave_protocol::keys::{record_key, AccountKeys, NodeKeys};
use credential_enclave_protocol::log::{
    body_hash, current_setting, event_name, family_prefix, list_request, list_statement, open_body,
    open_list_request, open_list_statement, prefix, read_event_name, read_setting_name, rtime,
    seal_body, setting_name, setting_records, tag, Family, Listed, Setting,
};
use credential_enclave_protocol::record::{record_aad, Kind, Record, CUSTODY, VAULT_PROVIDER};
use credential_enclave_protocol::release::{
    operator_approval_bytes, read_statement, verify_operator_signature, verify_proof,
    ApprovalError, ReleaseKind, ReleaseStatement, Repository, Trust,
};
use credential_enclave_protocol::seal::hpke_seal;
use credential_enclave_protocol::secret::Secret;
use credential_enclave_protocol::statement::{oauth_begin, open_oauth_begin};
use credential_enclave_protocol::totp::totp;
use credential_enclave_protocol::transfer::{open_transfer, seal_transfer, TransferDelegation};
use credential_enclave_protocol::vault::{
    device_plaintext, fits_request, is_host, is_name, is_one_time_value, is_phone, is_stored_value,
    open_send, operator_app_password_plaintext, operator_password_plaintext,
    operator_secret_plaintext, outgoing_request, padded_length, released_aad, seal_released,
    seal_send, BoundRequest, HeldOneTime, NamedSecret, OneTime, Origin, Reach, Receiver, SealTo,
    Slot, DROPPED_HEADERS, REFUSED_HEADERS, REFUSED_SCHEMES,
};
use credential_enclave_protocol::verification::{verify_node, Verifier};
use credential_enclave_protocol::{limits, purpose, ProtocolError, FORMAT, VERSION};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The account id of the cases.
const USER_ID: &str = "user-7f3a";

/// The node time of the cases: 2026-11-13.
const TIME_MS: u64 = 1_794_555_525_999;

/// One day, in milliseconds.
const DAY_MS: u64 = limits::DAY_MS;

/// The cases whose signatures are made with random bytes.
const VERIFICATION_CASES: &str = include_str!("../../tests/fixtures/verification-cases.json");

/// A fixed 32-byte value for a label. The seed text is the one the test vectors of the
/// releases before this structure were made with, so the master key of this file and the
/// values computed from it are the ones a deployed node computed.
fn fixed(label: &str) -> [u8; 32] {
    let mut hashed = Sha256::new();
    hashed.update(b"credential-enclave vectors v1\n");
    hashed.update(label.as_bytes());
    hashed.finalize().into()
}

fn fixed_prefix<const N: usize>(label: &str) -> [u8; N] {
    let mut output = [0u8; N];
    output.copy_from_slice(&fixed(label)[..N]);
    output
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("the texts of the vectors are UTF-8")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn signed_value(signed: &Signed) -> Value {
    json!({"body": signed.body, "sig": signed.sig})
}

fn body_text(signed: &Signed) -> String {
    text(&b64u_decode(&signed.body).expect("a body is base64url"))
}

fn account() -> AccountKeys {
    AccountKeys::derive(&fixed("master key"))
}

fn node_keys() -> NodeKeys {
    NodeKeys::from_random(&fixed("node sign seed"), &fixed("node seal private"))
}

fn receiving_node_keys() -> NodeKeys {
    NodeKeys::from_random(
        &fixed("receiving node sign seed"),
        &fixed("receiving node seal private"),
    )
}

fn log_store() -> LogStore {
    LogStore::new("credential-log-example", "us-west-2", "000000000000", 1024)
        .expect("the log store of the vectors has its form")
}

/// The text a failure is written as: its code.
fn code(error: ProtocolError) -> Value {
    Value::from(error.code())
}

fn encoding_section() -> Value {
    let cases: Vec<Value> = [
        "", "AA", "AQ", "AQI", "AQID", "-_8", "A", "AR", "AQJ", "AQ==", "AQ ", " AQ", "AQ\n",
        "+/8", "AQ.D",
    ]
    .into_iter()
    .map(|stated| {
        json!({
            "text": stated,
            "hex": b64u_decode(stated).ok().map(|bytes| hex(&bytes)),
        })
    })
    .collect();
    json!({ "b64u": cases })
}

fn keys_section() -> Value {
    let master_key = fixed("master key");
    let account = AccountKeys::derive(&master_key);
    json!({
        "master_key": b64u(&master_key),
        "sign_seed": b64u(account.sign_seed().as_slice()),
        "sign_pk": b64u(&account.sign_pk()),
        "log_private": b64u(&account.log_private().to_bytes()),
        "log_pk": b64u(&account.log_pk()),
        "user_key": b64u(account.user_key_bytes().as_slice()),
        "key_id": account.key_id(),
        "name_key": b64u(account.name_key_bytes().as_slice()),
    })
}

/// A record of the account of the cases with its inputs, and the record itself.
fn sealed_record(
    name: &str,
    id: [u8; 16],
    nonce: [u8; 12],
    kind: Kind,
    provider: &str,
    plaintext: &[u8],
) -> (Value, Record) {
    let account = account();
    let user_key = account.user_key();
    let key_id = account.key_id();
    let record = Record::seal(
        &user_key,
        &id,
        &nonce,
        USER_ID,
        &key_id,
        kind,
        provider,
        &Secret::new(plaintext.to_vec()),
    )
    .expect("the record of a case is made");
    let opened = record.open(&user_key).expect("the record of a case opens");
    assert_eq!(opened.expose_secret().as_slice(), plaintext);
    let aad = record_aad(
        &record.id,
        USER_ID,
        &key_id,
        CUSTODY,
        kind.as_str(),
        provider,
    );
    let case = json!({
        "name": name,
        "user_key": b64u(account.user_key_bytes().as_slice()),
        "id": b64u(&id),
        "nonce": b64u(&nonce),
        "user_id": USER_ID,
        "key_id": key_id,
        "kind": kind.as_str(),
        "provider": provider,
        "plaintext": b64u(plaintext),
        "plaintext_text": text(plaintext),
        "record_key": b64u(record_key(&account.user_key_bytes(), &id).as_slice()),
        "aad_text": text(&aad),
        "record": record.to_value(),
    });
    (case, record)
}

fn record_section() -> Value {
    let user_key = account().user_key();
    let (card, card_record) = sealed_record(
        "the record of the vectors of the node release v2.3.0",
        fixed_prefix("record id"),
        fixed_prefix("record nonce"),
        Kind::VaultCard,
        VAULT_PROVIDER,
        br#"{"number":"4242424242424242","cvc":"123"}"#,
    );
    // A record that was made before this structure opens with this computation.
    assert_eq!(
        card_record.ct,
        "kbMxkDEP-omxRjATel0_o6le_lpHIyeOubFE89MSSbAQkWjgYnUV3sA6czPQ29aXiQgMt90RtpLn"
    );
    let token = json!({
        "token": {
            "access_token": "ya29.example-access-token",
            "refresh_token": "1//example-refresh-token",
            "expires_in": 3599,
            "scope": "https://www.googleapis.com/auth/calendar.readonly",
            "token_type": "Bearer",
        },
        "obtained_ms": TIME_MS,
    });
    let (oauth, _) = sealed_record(
        "a record of kind oauth",
        fixed_prefix("oauth record id"),
        fixed_prefix("oauth record nonce"),
        Kind::Oauth,
        "google",
        &to_json(&token),
    );

    let refused = |name: &str, change: &dyn Fn(&mut Value)| {
        let mut record = card_record.to_value();
        change(&mut record);
        let verdict = Record::from_value(&record).and_then(|record| record.open(&user_key));
        let error = verdict.expect_err("a changed record does not open");
        json!({"name": name, "record": record, "code": code(error)})
    };
    let refused: Vec<Value> = vec![
        refused("another version", &|record| record["v"] = json!(2)),
        refused("the record of another account", &|record| {
            record["user_id"] = json!("user-0000")
        }),
        refused("another kind", &|record| {
            record["kind"] = json!("vault_password")
        }),
        refused("another provider", &|record| {
            record["provider"] = json!("google")
        }),
        refused("another custody", &|record| {
            record["custody"] = json!("device")
        }),
        refused("a key_id in upper case", &|record| {
            record["key_id"] = json!("7D611CD02AC17C7E")
        }),
        refused("an id of 15 bytes", &|record| {
            record["id"] = json!(b64u(&[1u8; 15]))
        }),
        refused("a nonce of 11 bytes", &|record| {
            record["nonce"] = json!(b64u(&[1u8; 11]))
        }),
        refused("a ciphertext with a padding character", &|record| {
            let ct = format!("{}=", record["ct"].as_str().unwrap_or_default());
            record["ct"] = json!(ct);
        }),
        refused("a ciphertext cut short", &|record| {
            let ct = record["ct"].as_str().unwrap_or_default().to_string();
            record["ct"] = json!(&ct[..ct.len() - 4]);
        }),
        refused("no user_id", &|record| {
            record
                .as_object_mut()
                .expect("a record is an object")
                .remove("user_id");
        }),
    ];
    json!({ "cases": [card, oauth], "refused": refused })
}

fn binding_section() -> Value {
    let keys = node_keys();
    let log = log_store();
    let binding = Binding::of(&keys, Env::Prod, Role::Call, &log);
    let bytes = binding.to_bytes();
    assert_eq!(Binding::from_bytes(&bytes).as_ref(), Some(&binding));

    let refused = |name: &str, change: &dyn Fn(&mut Value)| {
        let mut value: Value = serde_json::from_slice(&bytes).expect("a binding is JSON");
        change(&mut value);
        let changed = to_json(&value);
        assert_eq!(Binding::from_bytes(&changed), None, "{name}");
        json!({"name": name, "binding_text": text(&changed)})
    };
    let refused: Vec<Value> = vec![
        refused("another version", &|binding| binding["v"] = json!(3)),
        refused("an env that is none", &|binding| {
            binding["env"] = json!("staging")
        }),
        refused("a role that is none", &|binding| {
            binding["role"] = json!("primary")
        }),
        refused("a signing key of 31 bytes", &|binding| {
            binding["sign"] = json!(b64u(&[7u8; 31]))
        }),
        refused("no format", &|binding| {
            binding
                .as_object_mut()
                .expect("a binding is an object")
                .remove("format");
        }),
        refused("a log store without buckets", &|binding| {
            binding["log"]["buckets"] = json!(0)
        }),
        refused("more than 512 bytes", &|binding| {
            binding["padding"] = json!("x".repeat(512))
        }),
    ];

    let log_stores: Vec<Value> = [
        (
            "credential-log-example",
            "us-west-2",
            "000000000000",
            1024u64,
        ),
        ("abc", "ap-northeast-2", "123456789012", 1),
        (
            "credential-log-example",
            "us-gov-west-1",
            "000000000000",
            10_000,
        ),
        ("ab", "us-west-2", "000000000000", 1024),
        ("Credential-Log", "us-west-2", "000000000000", 1024),
        ("-credential-log", "us-west-2", "000000000000", 1024),
        ("credential-log-", "us-west-2", "000000000000", 1024),
        ("credential_log", "us-west-2", "000000000000", 1024),
        ("credential-log-example", "uswest2", "000000000000", 1024),
        (
            "credential-log-example",
            "us-west-222",
            "000000000000",
            1024,
        ),
        ("credential-log-example", "US-WEST-2", "000000000000", 1024),
        ("credential-log-example", "us-west-2", "00000000000", 1024),
        ("credential-log-example", "us-west-2", "00000000000a", 1024),
        ("credential-log-example", "us-west-2", "000000000000", 0),
        (
            "credential-log-example",
            "us-west-2",
            "000000000000",
            10_001,
        ),
    ]
    .into_iter()
    .map(|(name, region, account, buckets)| {
        let stated =
            json!({"name": name, "region": region, "account": account, "buckets": buckets});
        let valid = LogStore::from_value(&stated).is_some();
        json!({"log": stated, "valid": valid})
    })
    .collect();

    json!({
        "node_sign_seed": b64u(&fixed("node sign seed")),
        "node_seal_private": b64u(&fixed("node seal private")),
        "sign": b64u(&keys.sign_public()),
        "seal": b64u(&keys.seal_public()),
        "node": keys.node(),
        "env": Env::Prod.as_str(),
        "role": Role::Call.as_str(),
        "log": log.to_value(),
        "format": FORMAT,
        "binding_text": text(&bytes),
        "local_document_text": text(&local_document(&bytes)),
        "refused": refused,
        "log_stores": log_stores,
    })
}

fn assign_section() -> Value {
    let mut cases = Vec::new();
    for pool in DELEGATION_POOLS {
        for user_id in ["user-7f3a", "0", "\u{acc4}\u{c815}"] {
            for count in [1u64, 3, 64, 1000] {
                cases.push(json!({
                    "pool": pool,
                    "user_id": user_id,
                    "count": count,
                    "seed_hex": format!("{:016x}", seed(pool, user_id)),
                    "ordinal": assign(pool, user_id, count),
                }));
            }
        }
    }
    cases.push(json!({
        "pool": "call-a",
        "user_id": USER_ID,
        "count": 0,
        "seed_hex": format!("{:016x}", seed("call-a", USER_ID)),
        "ordinal": assign("call-a", USER_ID, 0),
    }));
    json!({
        "pools": POOLS,
        "delegation_pools": DELEGATION_POOLS,
        "cases": cases,
    })
}

/// The parts of the name of a record: what a reader compares its own computation with.
fn name_parts(name: &str) -> Value {
    let (front, tag_text) = name.rsplit_once('.').expect("a name has a tag");
    let tail = name
        .split_once('/')
        .and_then(|(_, rest)| rest.split_once('/'))
        .map(|(_, tail)| tail)
        .expect("a name has a tail");
    json!({"front": front, "tag": tag_text, "tail": tail, "name": name})
}

fn log_section() -> Value {
    let account = account();
    let key_id = account.key_id();
    let name_key = account.name_key();
    let other_key = Secret::new(fixed("another name key"));

    let buckets: Vec<Value> = [1024u64, 32, 1, 10_000]
        .into_iter()
        .map(|count| {
            let log = LogStore::new("credential-log-example", "us-west-2", "000000000000", count)
                .expect("the log store of a case has its form");
            json!({
                "log": log.to_value(),
                "key_id": key_id,
                "index": log.bucket_index(&key_id),
                "bucket": log.bucket_of(&key_id),
                "host": log.host(),
            })
        })
        .collect();

    // The content of a record.
    let events = vec![json!({
        "t": "provider_request",
        "time_ms": TIME_MS,
        "record_id": b64u(&fixed_prefix::<16>("oauth record id")),
        "context": "calendar: list the events of today",
        "provider": "google",
        "definitions": "definitions-v1",
        "definitions_sha256": sha256_hex(b"the bytes of a definition release"),
        "method": "GET",
        "host": "www.googleapis.com",
        "path": "/calendar/v3/calendars/primary/events",
        "query": "maxResults=10",
        "body_bytes": 0,
        "body_sha256": "",
    })];
    let hpke_seed = fixed("log body hpke seed");
    let content =
        seal_body(&account.log_pk(), &events, &hpke_seed).expect("the content of a case is made");
    assert_eq!(
        open_body(account.log_private(), &content).expect("the content of a case opens"),
        events
    );
    let body = json!({
        "log_private": b64u(&account.log_private().to_bytes()),
        "log_pk": b64u(&account.log_pk()),
        "hpke_seed": b64u(&hpke_seed),
        "events": events,
        "plaintext_text": text(&to_json(&json!({"v": VERSION, "events": events}))),
        "info_text": purpose::LOG_BODY,
        "aad_text": "",
        "content": b64u(&content),
        "body_hash": body_hash(&content),
    });

    let setting_case = |time_ms: u64, setting: Setting, content: &[u8]| {
        let name = setting_name(&key_id, &name_key, time_ms, &setting, content)
            .expect("the name of a case is made");
        assert!(read_setting_name(&key_id, &name_key, &name).is_some());
        let mut case = json!({
            "time_ms": time_ms,
            "setting": setting.to_value(),
            "content": b64u(content),
            "rtime": rtime(time_ms),
            "body_hash": body_hash(content),
        });
        merge(&mut case, name_parts(&name));
        case
    };
    let setting_names = vec![
        // The names of the reference computation of the design.
        setting_case(TIME_MS, Setting::on(4_503_599_627_370_001, 30), b"body"),
        setting_case(TIME_MS + 1, Setting::off(4_503_599_627_370_001), &content),
        setting_case(0, Setting::on(1, 1), b"body"),
        setting_case(
            limits::RTIME_MAX,
            Setting::on(limits::INTEGER_MAX, 7),
            b"body",
        ),
    ];

    let event_case = |time_ms: u64, kinds: &[(&str, usize)], content: &[u8]| {
        let name = event_name(&key_id, &name_key, time_ms, kinds, content)
            .expect("the name of a case is made");
        let read = read_event_name(&key_id, &name_key, &name).expect("the name of a case reads");
        let mut case = json!({
            "time_ms": time_ms,
            "kinds": kinds.iter().map(|(kind, count)| json!([kind, count])).collect::<Vec<Value>>(),
            "content": b64u(content),
            "rtime": rtime(time_ms),
            "body_hash": body_hash(content),
            "read_kinds": read.kinds.iter().map(|(kind, count)| json!([kind, count])).collect::<Vec<Value>>(),
        });
        merge(&mut case, name_parts(&name));
        case
    };
    let event_names = vec![
        // The name of the reference computation of the design.
        event_case(
            TIME_MS + 2_000,
            &[("provider_request", 3), ("token_refresh", 1)],
            b"body",
        ),
        event_case(TIME_MS, &[("provider_request", 1)], &content),
        // The kinds are written in their byte order, whatever order they are given in.
        event_case(
            TIME_MS,
            &[
                ("token_refresh", 2),
                ("secret_release", 1),
                ("one_time_discard", 8),
            ],
            b"body",
        ),
        event_case(TIME_MS, &[("secret_request", 128)], b"body"),
    ];

    // Names that are the name of no record. The ones that are named "form" carry the tag that
    // matches their front: the form of a name is judged whatever its tag is.
    let settings_front = family_prefix(&key_id, Family::Settings);
    let events_front = family_prefix(&key_id, Family::Events);
    let hash = body_hash(b"body");
    let tagged = |front: String| format!("{front}.{}", tag(&name_key, &front));
    let valid_setting = setting_name(&key_id, &name_key, TIME_MS, &Setting::on(5, 30), b"body")
        .expect("the name of a case is made");
    let valid_event = event_name(
        &key_id,
        &name_key,
        TIME_MS,
        &[("token_refresh", 1)],
        b"body",
    )
    .expect("the name of a case is made");
    let under_another_key = |name: &str| {
        let (front, _) = name.rsplit_once('.').expect("a name has a tag");
        format!("{front}.{}", tag(&other_key, front))
    };
    let other_prefix = prefix("0000000000000000");
    let refused_settings: Vec<(&str, String)> = vec![
        (
            "tag: the tag of another log name key",
            under_another_key(&valid_setting),
        ),
        (
            "tag: a tag cut short",
            valid_setting[..valid_setting.len() - 1].to_string(),
        ),
        (
            "form: the front of the names of another key",
            tagged(format!("{other_prefix}/s/8205444474000.5.on.30.{hash}")),
        ),
        (
            "form: a generation with a leading zero",
            tagged(format!("{settings_front}8205444474000.05.on.30.{hash}")),
        ),
        (
            "form: the generation 0",
            tagged(format!("{settings_front}8205444474000.0.on.30.{hash}")),
        ),
        (
            "form: a generation above 2^53 - 1",
            tagged(format!(
                "{settings_front}8205444474000.9007199254740992.on.30.{hash}"
            )),
        ),
        (
            "form: a period of 31 days",
            tagged(format!("{settings_front}8205444474000.5.on.31.{hash}")),
        ),
        (
            "form: a period of 0 days with the state on",
            tagged(format!("{settings_front}8205444474000.5.on.0.{hash}")),
        ),
        (
            "form: a period with the state off",
            tagged(format!("{settings_front}8205444474000.5.off.30.{hash}")),
        ),
        (
            "form: a state in upper case",
            tagged(format!("{settings_front}8205444474000.5.ON.30.{hash}")),
        ),
        (
            "form: an rtime of 12 digits",
            tagged(format!("{settings_front}820544447400.5.on.30.{hash}")),
        ),
        (
            "form: a body_hash of another length",
            tagged(format!("{settings_front}8205444474000.5.on.30.AAAA")),
        ),
        (
            "form: a part too many",
            tagged(format!("{settings_front}8205444474000.5.on.30.1.{hash}")),
        ),
        (
            "form: the name of a record of events",
            tagged(format!(
                "{settings_front}8205444474000.token_refresh-1.{hash}"
            )),
        ),
    ];
    let refused_events: Vec<(&str, String)> = vec![
        (
            "tag: the tag of another log name key",
            under_another_key(&valid_event),
        ),
        (
            "form: kinds that are not in their byte order",
            tagged(format!(
                "{events_front}8205444474000.token_refresh-1~provider_request-1.{hash}"
            )),
        ),
        (
            "form: a kind twice",
            tagged(format!(
                "{events_front}8205444474000.token_refresh-1~token_refresh-1.{hash}"
            )),
        ),
        (
            "form: a count of 0",
            tagged(format!(
                "{events_front}8205444474000.token_refresh-0.{hash}"
            )),
        ),
        (
            "form: a count with a leading zero",
            tagged(format!(
                "{events_front}8205444474000.token_refresh-01.{hash}"
            )),
        ),
        (
            "form: a count of 129",
            tagged(format!(
                "{events_front}8205444474000.token_refresh-129.{hash}"
            )),
        ),
        (
            "form: more than 128 events in all",
            tagged(format!(
                "{events_front}8205444474000.provider_request-100~token_refresh-29.{hash}"
            )),
        ),
        (
            "form: a kind in upper case",
            tagged(format!("{events_front}8205444474000.Token-1.{hash}")),
        ),
        (
            "form: a kind of 33 characters",
            tagged(format!(
                "{events_front}8205444474000.{}-1.{hash}",
                "a".repeat(33)
            )),
        ),
        (
            "form: no kind",
            tagged(format!("{events_front}8205444474000..{hash}")),
        ),
    ];
    let refused_names: Vec<Value> = refused_settings
        .into_iter()
        .map(|(name, stated)| {
            assert!(
                read_setting_name(&key_id, &name_key, &stated).is_none(),
                "{name}"
            );
            json!({"family": "s", "name": name, "stated": stated})
        })
        .chain(refused_events.into_iter().map(|(name, stated)| {
            assert!(
                read_event_name(&key_id, &name_key, &stated).is_none(),
                "{name}"
            );
            json!({"family": "e", "name": name, "stated": stated})
        }))
        .collect();

    json!({
        "user_key": b64u(account.user_key_bytes().as_slice()),
        "key_id": key_id,
        "name_key": b64u(account.name_key_bytes().as_slice()),
        "prefix": prefix(&key_id),
        "buckets": buckets,
        "body": body,
        "setting_names": setting_names,
        "event_names": event_names,
        "refused_names": refused_names,
    })
}

/// Adds the members of `more` to the object `value`.
fn merge(value: &mut Value, more: Value) {
    let (Some(object), Value::Object(more)) = (value.as_object_mut(), more) else {
        return;
    };
    object.extend(more);
}

fn current_setting_section() -> Value {
    let account = account();
    let key_id = account.key_id();
    let name_key = account.name_key();
    let other_key = Secret::new(fixed("another name key"));
    let start = TIME_MS;
    let name = |setting: Setting, time_ms: u64| {
        setting_name(&key_id, &name_key, time_ms, &setting, b"body")
            .expect("the name of a case is made")
    };
    // A name of the right form whose tag was not computed with the log name key of the key:
    // the name of an object the operator wrote into the bucket.
    let forged = |setting: Setting, time_ms: u64| {
        setting_name(&key_id, &other_key, time_ms, &setting, b"body")
            .expect("the name of a case is made")
    };
    let case = |title: &str, names: Vec<String>, now_ms: u64| {
        let records = setting_records(&key_id, &name_key, names.iter().map(String::as_str));
        let current = current_setting(&records, now_ms);
        json!({
            "name": title,
            "names": names,
            "now_ms": now_ms,
            "records": records.len(),
            "result": current.map(|current| json!({
                "gen": current.setting.gen,
                "state": current.setting.state(),
                "days": current.setting.days,
                "last_ms": current.last_ms,
            })),
            "renew": current.is_some_and(|current| current.is_due_for_renewal(now_ms)),
        })
    };
    let on = Setting::on;
    let off = Setting::off;
    let cases = vec![
        case("no record: the key has no setting", Vec::new(), start),
        case(
            "one record of on",
            vec![name(on(5, 30), start)],
            start + DAY_MS,
        ),
        case(
            "on and off of one generation: off comes first",
            vec![name(on(5, 30), start), name(off(5), start + 1_000)],
            start + DAY_MS,
        ),
        case(
            "on and off of one generation, the record of on made later: off comes first",
            vec![name(off(5), start), name(on(5, 30), start + 1_000)],
            start + DAY_MS,
        ),
        case(
            "two periods of one generation: the shorter comes first",
            vec![name(on(5, 30), start + 1_000), name(on(5, 7), start)],
            start + DAY_MS,
        ),
        case(
            "the higher generation comes first",
            vec![
                name(off(5), start + 2_000),
                name(on(6, 14), start + 1_000),
                name(on(4, 30), start + 3_000),
            ],
            start + DAY_MS,
        ),
        case(
            "last_ms is the latest record of the setting that comes first",
            vec![
                name(on(5, 30), start),
                name(on(5, 30), start + 9 * DAY_MS),
                name(on(4, 30), start + 10 * DAY_MS),
            ],
            start + 11 * DAY_MS,
        ),
        case(
            "a record of on one millisecond before 364 days: on",
            vec![name(on(5, 30), start)],
            start + 364 * DAY_MS - 1,
        ),
        case(
            "a record of on at 364 days: off of its generation",
            vec![name(on(5, 30), start)],
            start + 364 * DAY_MS,
        ),
        case(
            "a record of on written again: on from the later record",
            vec![
                name(on(5, 30), start),
                name(on(5, 30), start + 300 * DAY_MS),
            ],
            start + 364 * DAY_MS,
        ),
        case(
            "a record of off at 364 days: off",
            vec![name(off(5), start)],
            start + 364 * DAY_MS,
        ),
        case(
            "a record of on under a record of off of a lower generation, at 364 days",
            vec![name(off(4), start + DAY_MS), name(on(5, 30), start)],
            start + 364 * DAY_MS,
        ),
        case(
            "names whose tag does not match are no records",
            vec![
                name(on(5, 30), start),
                forged(off(9), start + 1_000),
                forged(off(5), start + 2_000),
            ],
            start + DAY_MS,
        ),
        case(
            "only names whose tag does not match: no setting",
            vec![forged(on(5, 30), start)],
            start + DAY_MS,
        ),
        case(
            "a name that occurs twice counts once",
            vec![name(on(5, 30), start), name(on(5, 30), start)],
            start + DAY_MS,
        ),
        case(
            "the latest record of on is 7 days old: not written again",
            vec![name(on(5, 30), start)],
            start + 7 * DAY_MS,
        ),
        case(
            "the latest record of on is older than 7 days: written again",
            vec![name(on(5, 30), start)],
            start + 7 * DAY_MS + 1,
        ),
        case(
            "the latest record of off is older than 7 days: not written again",
            vec![name(off(5), start)],
            start + 8 * DAY_MS,
        ),
    ];
    json!({
        "key_id": key_id,
        "name_key": b64u(account.name_key_bytes().as_slice()),
        "cases": cases,
    })
}

/// The object of a one-time value of the cases.
fn one_time_object(label: &str, sites: Value, slots: Value, value: &str) -> Value {
    json!({
        "id": b64u(&fixed_prefix::<16>(label)),
        "name": "RESIDENT_NUMBER",
        "sites": sites,
        "slots": slots,
        "value": value,
    })
}

fn command_section() -> Value {
    let account = account();
    let other_account = AccountKeys::derive(&fixed("another master key"));
    let node = node_keys();
    let other_node = receiving_node_keys();
    let node_id = node.node();
    let challenge = b64u(&fixed_prefix::<16>("challenge"));

    let sealed = |payload: &[u8], signer: &AccountKeys, to: &NodeKeys, named: &str, label: &str| {
        seal_command(
            signer,
            named,
            &to.seal_public(),
            payload,
            &fixed(&format!("{label} hpke seed")),
        )
        .expect("the envelope of a case is made")
    };
    let signed_text = |envelope: &Value| {
        let bytes =
            |key: &str| b64u_decode(envelope[key].as_str().unwrap_or_default()).expect("base64url");
        node.open(
            &bytes("enc"),
            purpose::COMMAND_SEAL.as_bytes(),
            node_id.as_bytes(),
            &bytes("ct"),
        )
        .map(|signed| text(signed.expose_secret()))
        .expect("the envelope of a case opens")
    };

    let seen = Setting::on(4_503_599_627_370_001, 30);
    let deposited = one_time_object(
        "one-time value id",
        json!(["shop.example"]),
        json!(["field"]),
        "900101-1234567",
    );
    let nonces: [[u8; 16]; 5] = [
        fixed_prefix("renew nonce"),
        fixed_prefix("set nonce"),
        fixed_prefix("set again nonce"),
        fixed_prefix("off nonce"),
        fixed_prefix("deposit nonce"),
    ];
    let to = |index: usize| Addressed {
        user_id: USER_ID,
        node: &node_id,
        challenge: &challenge,
        nonce: &nonces[index],
    };
    let payloads: Vec<(&str, Vec<u8>)> = vec![
        ("renew", renew_payload(&account, &to(0)).to_vec()),
        (
            "set, from the state without a setting",
            set_payload(&account, &to(1), None, 30, 4_503_599_627_370_001).to_vec(),
        ),
        (
            "set, from a setting the screen showed",
            set_payload(&account, &to(2), Some(&seen), 7, 1_234_567_890_123).to_vec(),
        ),
        (
            "off",
            off_payload(&account, &to(3), 2_345_678_901_234).to_vec(),
        ),
        (
            "deposit",
            deposit_payload(&account, &to(4), &deposited).to_vec(),
        ),
    ];
    let cases: Vec<Value> = payloads
        .iter()
        .map(|(name, payload)| {
            let envelope = sealed(payload, &account, &node, &node_id, name);
            let opened = open_command(&node, &envelope).expect("the command of a case opens");
            assert!(opened.body.is_ok(), "{name}");
            json!({
                "name": name,
                "command": opened.command,
                "hpke_seed": b64u(&fixed(&format!("{name} hpke seed"))),
                "payload_text": text(payload),
                "sig": b64u(&account.sign_detached(purpose::COMMAND, payload)),
                "signed_text": signed_text(&envelope),
                "envelope": envelope,
            })
        })
        .collect();

    // Commands a node answers with a failure response: the checks 1 to 4.
    let renew = &payloads[0].1;
    let changed_payload = |change: &dyn Fn(&mut Value)| {
        let mut command: Value = serde_json::from_slice(renew).expect("a payload is JSON");
        change(&mut command);
        to_json(&command)
    };
    let refused = |name: &str, envelope: Value| {
        let error = open_command(&node, &envelope).expect_err("a refused command does not open");
        json!({"name": name, "envelope": envelope, "code": code(error)})
    };
    let good = sealed(renew, &account, &node, &node_id, "refused");
    let mut earlier = good.clone();
    earlier["v"] = json!(3);
    let mut cut = good.clone();
    cut["ct"] = json!(b64u(&[0u8; 48]));
    let refused: Vec<Value> = vec![
        refused("another version of the envelope", earlier),
        refused(
            "an envelope for another node",
            sealed(renew, &account, &other_node, &other_node.node(), "refused"),
        ),
        refused(
            "an envelope sealed to another node under the name of this node",
            sealed(renew, &account, &other_node, &node_id, "refused"),
        ),
        refused("a ciphertext that is not the one of this envelope", cut),
        refused(
            "a command of a type that is none",
            sealed(
                &changed_payload(&|command| command["type"] = json!("grant")),
                &account,
                &node,
                &node_id,
                "refused",
            ),
        ),
        refused(
            "another version of the command",
            sealed(
                &changed_payload(&|command| command["v"] = json!(3)),
                &account,
                &node,
                &node_id,
                "refused",
            ),
        ),
        refused(
            "a command signed by another key than its sign_pk",
            sealed(renew, &other_account, &node, &node_id, "refused"),
        ),
    ];

    // Commands a node answers with a signed reply that states a failure: check 6.
    let replied = |name: &str, payload: Vec<u8>| {
        let envelope = sealed(&payload, &account, &node, &node_id, "replied");
        let opened = open_command(&node, &envelope).expect("the command opens");
        let error = opened.body.expect_err("the form of the command is wrong");
        json!({
            "name": name,
            "envelope": envelope,
            "payload_text": text(&payload),
            "command": opened.command,
            "nonce": opened.nonce,
            "code": code(error),
        })
    };
    let set = &payloads[1].1;
    let changed_set = |change: &dyn Fn(&mut Value)| {
        let mut command: Value = serde_json::from_slice(set).expect("a payload is JSON");
        change(&mut command);
        to_json(&command)
    };
    let replied: Vec<Value> = vec![
        replied(
            "a command for another node inside an envelope of this node",
            changed_payload(&|command| command["node"] = json!(other_node.node())),
        ),
        replied(
            "a nonce of 15 bytes",
            changed_payload(&|command| command["nonce"] = json!(b64u(&[1u8; 15]))),
        ),
        replied(
            "a user key of 31 bytes",
            changed_payload(&|command| command["user_key"] = json!(b64u(&[1u8; 31]))),
        ),
        replied(
            "a log_pk HPKE cannot seal to",
            changed_payload(&|command| command["log_pk"] = json!(b64u(&[0u8; 32]))),
        ),
        replied(
            "a period of 31 days",
            changed_set(&|command| command["days"] = json!(31)),
        ),
        replied(
            "a period of 0 days",
            changed_set(&|command| command["days"] = json!(0)),
        ),
        replied(
            "a first_gen of 2^52",
            changed_set(&|command| command["first_gen"] = json!(1u64 << 52)),
        ),
        replied(
            "a seen that is no setting",
            changed_set(&|command| command["seen"] = json!({"gen": 5, "state": "on", "days": 31})),
        ),
    ];

    json!({
        "master_key": b64u(&fixed("master key")),
        "node_sign_seed": b64u(&fixed("node sign seed")),
        "node_seal_private": b64u(&fixed("node seal private")),
        "node": node_id,
        "node_seal": b64u(&node.seal_public()),
        "user_id": USER_ID,
        "challenge": challenge,
        "info_text": purpose::COMMAND_SEAL,
        "aad_text": node_id,
        "signed_context_text": purpose::COMMAND,
        "cases": cases,
        "refused": refused,
        "replied": replied,
    })
}

fn reply_section() -> Value {
    let node = node_keys();
    let key_id = account().key_id();
    let nonce = b64u(&fixed_prefix::<16>("renew nonce"));
    let stated = |command: &str,
                  ok: bool,
                  code: &str,
                  setting: Option<Setting>,
                  read: bool,
                  deadline_ms: u64| {
        Reply {
            command: command.to_string(),
            ok,
            code: code.to_string(),
            nonce: nonce.clone(),
            key_id: key_id.clone(),
            setting_read: read,
            setting,
            deadline_ms,
            time_ms: TIME_MS,
        }
    };
    let cases: Vec<Value> = [
        (
            "a renewed delegation",
            stated(
                "renew",
                true,
                "",
                Some(Setting::on(4_503_599_627_370_001, 30)),
                true,
                TIME_MS + 30 * DAY_MS,
            ),
        ),
        (
            "a delegation that was turned off",
            stated(
                "off",
                true,
                "",
                Some(Setting::off(4_503_599_627_370_002)),
                true,
                0,
            ),
        ),
        (
            "a key without a setting",
            stated("renew", false, "delegation_absent", None, true, 0),
        ),
        (
            "a setting that changed since the screen showed it",
            stated(
                "set",
                false,
                "setting_changed",
                Some(Setting::on(4_503_599_627_370_003, 7)),
                true,
                0,
            ),
        ),
        (
            "a failure before the node read the setting",
            stated("set", false, "bad_challenge", None, false, 0),
        ),
    ]
    .into_iter()
    .map(|(name, stated)| {
        let signed = reply(&node, &stated);
        assert_eq!(
            open_reply(&node.sign_public(), &signed).as_ref(),
            Ok(&stated)
        );
        json!({
            "name": name,
            "reply": {
                "command": stated.command,
                "ok": stated.ok,
                "code": stated.code,
                "nonce": stated.nonce,
                "key_id": stated.key_id,
                "setting_read": stated.setting_read,
                "setting": stated.setting.as_ref().map(Setting::to_value),
                "deadline_ms": stated.deadline_ms,
                "time_ms": stated.time_ms,
            },
            "body_text": body_text(&signed),
            "signed": signed_value(&signed),
        })
    })
    .collect();
    json!({
        "node_sign_seed": b64u(&fixed("node sign seed")),
        "node": node.node(),
        "signed_context_text": purpose::REPLY,
        "cases": cases,
    })
}

fn list_section() -> Value {
    let account = account();
    let node = node_keys();
    let key_id = account.key_id();
    let name_key = account.name_key();
    let nonce: [u8; 16] = fixed_prefix("list nonce");

    let tail = |name: &str| {
        name.strip_prefix(family_prefix(&key_id, Family::Settings).as_str())
            .expect("a name of the family")
            .to_string()
    };
    let names: Vec<String> = [
        (Setting::on(4_503_599_627_370_001, 30), TIME_MS - 9 * DAY_MS),
        (Setting::on(4_503_599_627_370_001, 30), TIME_MS - 2 * DAY_MS),
    ]
    .into_iter()
    .map(|(setting, time_ms)| {
        tail(
            &setting_name(&key_id, &name_key, time_ms, &setting, b"body")
                .expect("the name of a case is made"),
        )
    })
    .collect();

    let request = list_request(&account, &nonce, Family::Settings, "", 0, 1000, true);
    let opened =
        open_list_request(&signed_value(&request)).expect("the request of a case verifies");
    let statement = list_statement(
        &node,
        &opened,
        &Listed {
            names: &names,
            complete: true,
            scanned: names.iter().max().map_or("", String::as_str),
            sifted: true,
        },
        TIME_MS,
    );
    let listed =
        open_list_statement(&node.sign_public(), &statement).expect("the list of a case verifies");
    // The node writes the names in their byte order: the record made last stands first.
    assert!(listed.names.windows(2).all(|pair| pair[0] < pair[1]));

    let later = list_request(
        &account,
        &fixed_prefix::<16>("another list nonce"),
        Family::Events,
        &names[0],
        TIME_MS - 30 * DAY_MS,
        5000,
        false,
    );
    let later_opened =
        open_list_request(&signed_value(&later)).expect("the request of a case verifies");
    // A list that holds no name and did not end: the node came to a name that is no record,
    // and the device reads on behind it.
    let partial = list_statement(
        &node,
        &later_opened,
        &Listed {
            names: &[],
            complete: false,
            scanned: "9999999999999.not-a-record",
            sifted: false,
        },
        TIME_MS,
    );

    let refused = |name: &str, request: Value| {
        let error = open_list_request(&request).expect_err("a refused request does not verify");
        json!({"name": name, "request": request, "code": code(error)})
    };
    let resigned = |change: &dyn Fn(&mut Value)| {
        let mut body: Value = serde_json::from_str(&body_text(&request)).expect("a body is JSON");
        change(&mut body);
        signed_value(&account.sign(purpose::LIST_REQUEST, &to_json(&body)))
    };
    let other_account = AccountKeys::derive(&fixed("another master key"));
    let refused: Vec<Value> = vec![
        refused(
            "a request signed by another key than its sign_pk",
            signed_value(&other_account.sign(
                purpose::LIST_REQUEST,
                &b64u_decode(&request.body).expect("base64url"),
            )),
        ),
        refused("another version", resigned(&|body| body["v"] = json!(3))),
        refused(
            "a family that is none",
            resigned(&|body| body["family"] = json!("x")),
        ),
        refused(
            "more than 5,000 names",
            resigned(&|body| body["max_names"] = json!(5001)),
        ),
        refused("no name", resigned(&|body| body["max_names"] = json!(0))),
        refused(
            "a nonce of 15 bytes",
            resigned(&|body| body["nonce"] = json!(b64u(&[1u8; 15]))),
        ),
        refused(
            "a sift that is no boolean",
            resigned(&|body| body["sift"] = json!("true")),
        ),
    ];

    json!({
        "master_key": b64u(&fixed("master key")),
        "node_sign_seed": b64u(&fixed("node sign seed")),
        "node": node.node(),
        "key_id": key_id,
        "request_context_text": purpose::LIST_REQUEST,
        "statement_context_text": purpose::STATEMENT,
        "cases": [
            {
                "name": "the settings of a key, read to their end",
                "request": {
                    "nonce": b64u(&nonce),
                    "family": "s",
                    "after": "",
                    "until_ms": 0,
                    "max_names": 1000,
                    "sift": true,
                    "body_text": body_text(&request),
                    "signed": signed_value(&request),
                },
                "statement": {
                    "names": listed.names,
                    "complete": true,
                    "scanned": listed.scanned,
                    "sifted": true,
                    "time_ms": TIME_MS,
                    "body_text": body_text(&statement),
                    "signed": signed_value(&statement),
                },
            },
            {
                "name": "a range the node did not read to its end",
                "request": {
                    "nonce": b64u(&fixed_prefix::<16>("another list nonce")),
                    "family": "e",
                    "after": names[0],
                    "until_ms": TIME_MS - 30 * DAY_MS,
                    "max_names": 5000,
                    "sift": false,
                    "body_text": body_text(&later),
                    "signed": signed_value(&later),
                },
                "statement": {
                    "names": [],
                    "complete": false,
                    "scanned": "9999999999999.not-a-record",
                    "sifted": false,
                    "time_ms": TIME_MS,
                    "body_text": body_text(&partial),
                    "signed": signed_value(&partial),
                },
            },
        ],
        "refused": refused,
    })
}

fn transfer_section() -> Value {
    let giving = node_keys();
    let receiving = receiving_node_keys();
    let log = log_store();
    let from = Binding::of(&giving, Env::Prod, Role::Call, &log);
    let to = Binding::of(&receiving, Env::Prod, Role::Reserve, &log);
    let first = account();
    let second = AccountKeys::derive(&fixed("another master key"));
    let held = HeldOneTime {
        one_time: OneTime::from_value(&one_time_object(
            "one-time value id",
            json!("any"),
            json!(["field"]),
            "900101-1234567",
        ))
        .expect("the one-time value of a case has its form"),
        deposited_ms: TIME_MS - 60_000,
    };
    let delegations = vec![
        TransferDelegation {
            user_id: USER_ID.to_string(),
            sign_pk: first.sign_pk(),
            log_pk: first.log_pk(),
            user_key: first.user_key(),
            deadline_ms: TIME_MS + 30 * DAY_MS,
            period_days: 30,
            one_time: vec![held],
        },
        TransferDelegation {
            user_id: "user-0002".to_string(),
            sign_pk: second.sign_pk(),
            log_pk: second.log_pk(),
            user_key: second.user_key(),
            deadline_ms: TIME_MS + DAY_MS,
            period_days: 1,
            one_time: Vec::new(),
        },
    ];
    let hpke_seed = fixed("transfer hpke seed");
    let envelope = seal_transfer(&giving, &to, TIME_MS, &delegations, &hpke_seed)
        .expect("the transfer of a case is made");
    let taken = open_transfer(&receiving, &from, &envelope).expect("the transfer of a case opens");
    assert_eq!(taken.len(), delegations.len());

    let aad = format!("{}\n{}", from.node(), to.node());
    let bytes =
        |key: &str| b64u_decode(envelope[key].as_str().unwrap_or_default()).expect("base64url");
    let signed = receiving
        .open(
            &bytes("enc"),
            purpose::TRANSFER_SEAL.as_bytes(),
            aad.as_bytes(),
            &bytes("ct"),
        )
        .expect("the transfer of a case opens");
    let signed_value: Value =
        serde_json::from_slice(signed.expose_secret()).expect("the signed transfer is JSON");
    let payload =
        b64u_decode(signed_value["payload"].as_str().unwrap_or_default()).expect("base64url");

    let refused = |name: &str, keys: &NodeKeys, from: &Binding, envelope: Value| {
        let error =
            open_transfer(keys, from, &envelope).expect_err("a refused transfer does not open");
        json!({"name": name, "envelope": envelope, "code": code(error)})
    };
    let stranger = NodeKeys::from_random(
        &fixed("another node sign seed"),
        &fixed("another node seal private"),
    );
    let from_stranger = Binding::of(&stranger, Env::Prod, Role::Call, &log);
    let mut earlier = envelope.clone();
    earlier["v"] = json!(3);
    let refused: Vec<Value> = vec![
        refused("another version", &receiving, &from, earlier),
        refused(
            "a transfer for another node",
            &stranger,
            &from,
            envelope.clone(),
        ),
        refused(
            "a transfer of a node that is not the verified one",
            &receiving,
            &from_stranger,
            envelope.clone(),
        ),
        refused(
            "the envelope of another node under the name of the verified node",
            &receiving,
            &from,
            {
                let mut forged = seal_transfer(&stranger, &to, TIME_MS, &[], &hpke_seed)
                    .expect("the transfer of a case is made");
                forged["from"] = json!(from.node());
                forged
            },
        ),
        refused(
            "a transfer signed by another key than the one of the verified node",
            &receiving,
            &from,
            {
                let forged = to_json(&json!({
                    "payload": b64u(&payload),
                    "sig": b64u(&stranger.sign_detached(purpose::TRANSFER, &payload)),
                }));
                let (enc, ct) = hpke_seal(
                    &to.seal,
                    purpose::TRANSFER_SEAL.as_bytes(),
                    aad.as_bytes(),
                    &forged,
                    &hpke_seed,
                )
                .expect("the envelope of a case is sealed");
                json!({
                    "v": VERSION,
                    "from": from.node(),
                    "to": to.node(),
                    "enc": b64u(&enc),
                    "ct": b64u(&ct),
                })
            },
        ),
    ];

    json!({
        "from_sign_seed": b64u(&fixed("node sign seed")),
        "from_seal_private": b64u(&fixed("node seal private")),
        "to_sign_seed": b64u(&fixed("receiving node sign seed")),
        "to_seal_private": b64u(&fixed("receiving node seal private")),
        "from": from.node(),
        "to": to.node(),
        "from_binding_text": text(&from.to_bytes()),
        "to_binding_text": text(&to.to_bytes()),
        "time_ms": TIME_MS,
        "hpke_seed": b64u(&hpke_seed),
        "payload_text": text(&payload),
        "signed_context_text": purpose::TRANSFER,
        "signed_text": text(signed.expose_secret()),
        "info_text": purpose::TRANSFER_SEAL,
        "aad_text": aad,
        "envelope": envelope,
        "refused": refused,
    })
}

fn statement_section() -> Value {
    let node = node_keys();
    let account = account();
    let url = "https://accounts.google.com/o/oauth2/v2/auth?client_id=example&response_type=code&state=example-state";
    let signed = oauth_begin(
        &node,
        USER_ID,
        &account.sign_pk(),
        "google",
        url,
        TIME_MS + 600_000,
        TIME_MS,
    );
    open_oauth_begin(&node.sign_public(), &signed).expect("the statement of a case verifies");
    json!({
        "node_sign_seed": b64u(&fixed("node sign seed")),
        "node": node.node(),
        "signed_context_text": purpose::STATEMENT,
        "oauth_begin": {
            "user_id": USER_ID,
            "sign_pk": b64u(&account.sign_pk()),
            "provider": "google",
            "authorization_url": url,
            "expires_ms": TIME_MS + 600_000,
            "time_ms": TIME_MS,
            "body_text": body_text(&signed),
            "signed": signed_value(&signed),
        },
    })
}

/// The proof a device gives the backend that it holds the private key of the key it registers
/// for its account. A node does not read it: the secure program signs it and the backend
/// verifies it.
fn registration_section() -> Value {
    const REGISTER: &str = "pickle.secure.v4.register\n";
    let account = account();
    json!({
        "master_key": b64u(&fixed("master key")),
        "user_id": USER_ID,
        "sign_pk": b64u(&account.sign_pk()),
        "log_pk": b64u(&account.log_pk()),
        "key_id": account.key_id(),
        "signed_text": format!("{REGISTER}{USER_ID}"),
        "proof": b64u(&account.sign_detached(REGISTER, USER_ID.as_bytes())),
    })
}

/// The release statements of the cases of the operator approval.
fn release_statements() -> Vec<Value> {
    let commit = "0123456789abcdef0123456789abcdef01234567";
    vec![
        json!({
            "kind": "node",
            "release": "v3.0.0",
            "git_commit": commit,
            "pcr0": "a0".repeat(48),
            "pcr1": "a1".repeat(48),
            "pcr2": "a2".repeat(48),
        }),
        json!({
            "kind": "node",
            "release": "v3.1.0-rc.2",
            "git_commit": commit,
            "pcr0": "b0".repeat(48),
            "pcr1": "b1".repeat(48),
            "pcr2": "b2".repeat(48),
        }),
        json!({
            "kind": "program",
            "release": "secure-program-v44",
            "git_commit": commit,
            "version": 44,
            "sha256": sha256_hex(b"the source of a secure program"),
        }),
        json!({
            "kind": "definitions",
            "release": "definitions-v1",
            "git_commit": commit,
            "sha256": sha256_hex(b"{}"),
        }),
    ]
}

/// Reads a release statement of whatever kind it names.
fn statement_of(value: &Value) -> Option<ReleaseStatement> {
    ReleaseKind::ALL
        .into_iter()
        .find_map(|kind| read_statement(value, kind))
}

fn operator_approval_section() -> Value {
    let cases: Vec<Value> = release_statements()
        .iter()
        .zip(["prod", "dev", "alpha", "prod"])
        .map(|(statement, env)| {
            let read = statement_of(statement).expect("the statement of a case reads");
            json!({
                "env": env,
                "statement": statement,
                "subject_text": read.subject_text(),
                "signed_text": text(&operator_approval_bytes(env, &read)),
            })
        })
        .collect();
    let refused: Vec<Value> = [
        ("a tag of another form", "release", json!("v3.0")),
        (
            "a tag with another suffix",
            "release",
            json!("v3.0.0-alpha-check"),
        ),
        ("a commit of 7 characters", "git_commit", json!("0123456")),
        (
            "a commit in upper case",
            "git_commit",
            json!("0123456789ABCDEF0123456789ABCDEF01234567"),
        ),
        ("a PCR that is all zero", "pcr1", json!("0".repeat(96))),
        ("a PCR in upper case", "pcr0", json!("A0".repeat(48))),
        ("a kind that is none", "kind", json!("image")),
    ]
    .into_iter()
    .map(|(name, key, value)| {
        let mut statement = release_statements().swap_remove(0);
        statement[key] = value;
        assert!(statement_of(&statement).is_none(), "{name}");
        json!({"name": name, "statement": statement})
    })
    .collect();
    json!({ "cases": cases, "refused_statements": refused })
}

fn verification_section() -> Value {
    let cases: Value =
        serde_json::from_str(VERIFICATION_CASES).expect("the file of the cases is JSON");
    let stated = &cases["trust"];
    let bytes = |value: &Value| b64u_decode(value.as_str().unwrap_or_default()).expect("base64url");
    let list = |key: &str| -> Vec<Vec<u8>> {
        stated[key]
            .as_array()
            .map(|values| values.iter().map(bytes).collect())
            .unwrap_or_default()
    };
    let part = |key: &str| {
        stated["repository"][key]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    let trust = Trust::new(
        list("nitro_roots"),
        stated["certificate_authorities"]
            .as_array()
            .map(|authorities| {
                authorities
                    .iter()
                    .map(|authority| (bytes(&authority["root"]), bytes(&authority["intermediate"])))
                    .collect()
            })
            .unwrap_or_default(),
        list("transparency_logs"),
        Repository {
            address: part("address"),
            id: part("id"),
            owner_id: part("owner_id"),
        },
        stated["operator_keys"]
            .as_array()
            .map(|keys| keys.iter().map(|key| bytes(&key["public"])).collect())
            .unwrap_or_default(),
    )
    .expect("the trust of the cases reads");
    let cases_of = |key: &str| cases[key].as_array().cloned().unwrap_or_default();
    let name_of = |case: &Value| case["name"].as_str().unwrap_or_default().to_string();

    let proofs: Vec<Value> = cases_of("proofs")
        .into_iter()
        .map(|case| {
            let kind = ReleaseKind::parse(case["kind"].as_str().unwrap_or_default())
                .expect("the kind of a case is a kind");
            let verdict = verify_proof(&case["proof"], kind, &trust);
            let check = verdict.as_ref().map_or_else(|error| error.check(), |_| 0);
            assert_eq!(
                Some(u64::from(check)),
                case["check"].as_u64(),
                "{}",
                name_of(&case)
            );
            json!({
                "name": case["name"],
                "kind": case["kind"],
                "proof": case["proof"],
                "check": check,
                "statement": verdict.ok().map(|statement| json!({
                    "kind": statement.kind().as_str(),
                    "release": statement.release,
                    "git_commit": statement.git_commit,
                    "subject_text": statement.subject_text(),
                })),
            })
        })
        .collect();

    let operator_signatures: Vec<Value> = cases_of("operator_signatures")
        .into_iter()
        .map(|case| {
            let statement =
                statement_of(&case["statement"]).expect("the statement of a case reads");
            let env = Env::parse(case["env"].as_str().unwrap_or_default())
                .expect("the env of a case is an env");
            let verdict =
                verify_operator_signature(&case["operator_signature"], &statement, env, &trust);
            let error = match verdict {
                Ok(()) => "",
                Err(ApprovalError::Form) => "form",
                Err(ApprovalError::Env) => "env",
                Err(ApprovalError::Key) => "key",
                Err(ApprovalError::Signature) => "signature",
            };
            assert_eq!(Some(error), case["error"].as_str(), "{}", name_of(&case));
            json!({
                "name": case["name"],
                "env": case["env"],
                "statement": case["statement"],
                "signed_text": text(&operator_approval_bytes(env.as_str(), &statement)),
                "operator_signature": case["operator_signature"],
                "error": error,
            })
        })
        .collect();

    let judged = |case: &Value| {
        let verifier = &case["verifier"];
        let log = LogStore::from_value(&verifier["log"]).expect("the log store of a case reads");
        let verifier = Verifier {
            trust: &trust,
            env: Env::parse(verifier["env"].as_str().unwrap_or_default())
                .expect("the env of a case is an env"),
            log: &log,
            format: verifier["format"].as_u64().unwrap_or_default(),
            local: verifier["local"].as_bool().unwrap_or_default(),
        };
        let roles: Vec<Role> = case["roles"]
            .as_array()
            .map(|roles| {
                roles
                    .iter()
                    .filter_map(|role| Role::parse(role.as_str().unwrap_or_default()))
                    .collect()
            })
            .unwrap_or_default();
        let verdict = verify_node(&case["material"], &verifier, &roles);
        json!({
            "name": case["name"],
            "verifier": case["verifier"],
            "roles": case["roles"],
            "material": case["material"],
            "condition": verdict.as_ref().map_or_else(|unverified| unverified.condition(), |_| ""),
            "binding_text": verdict.ok().map(|binding| text(&binding.to_bytes())),
        })
    };
    let mut nodes: Vec<Value> = cases_of("nodes")
        .into_iter()
        .map(|case| {
            let node = judged(&case);
            assert_eq!(node["condition"], case["condition"], "{}", name_of(&case));
            node
        })
        .collect();

    // The verification a development node makes: it reads the document of a development node
    // and checks the placement and the role.
    let keys = node_keys();
    let log = log_store();
    let local = |role: Role, env: Env, log: &LogStore| json!({"document": b64u(&local_document(&Binding::of(&keys, env, role, log).to_bytes()))});
    let verifier = json!({"env": "local", "log": log.to_value(), "format": FORMAT, "local": true});
    let elsewhere = LogStore::new("credential-log-example", "us-west-2", "000000000000", 32)
        .expect("the log store of a case has its form");
    for (name, roles, material, condition) in [
        (
            "a development node at a development node",
            json!(["call", "reserve"]),
            local(Role::Reserve, Env::Local, &log),
            "",
        ),
        (
            "placement: a development node of another log store",
            json!(["call", "reserve"]),
            local(Role::Call, Env::Local, &elsewhere),
            "placement",
        ),
        (
            "role: a development node of the call role asked for as a node of the send role",
            json!(["send"]),
            local(Role::Call, Env::Local, &log),
            "role",
        ),
        (
            "attestation: a text that is no document",
            json!(["call", "reserve"]),
            json!({"document": b64u(b"{}")}),
            "attestation",
        ),
    ] {
        let node = judged(&json!({
            "name": name,
            "verifier": verifier,
            "roles": roles,
            "material": material,
        }));
        assert_eq!(node["condition"], condition, "{name}");
        nodes.push(node);
    }

    json!({
        "trust": cases["trust"],
        "proofs": proofs,
        "operator_signatures": operator_signatures,
        "nodes": nodes,
    })
}

fn vault_secret_section() -> Value {
    let verdicts = |texts: &[&str], judge: &dyn Fn(&str) -> bool| -> Vec<Value> {
        texts
            .iter()
            .map(|stated| json!({"text": stated, "valid": judge(stated)}))
            .collect()
    };
    let long_name = "A".repeat(64);
    let longer_name = "A".repeat(65);
    let names = verdicts(
        &[
            "A",
            "OPENAI_API_KEY",
            "A1_",
            &long_name,
            "",
            "a",
            "openai_api_key",
            "1A",
            "_A",
            "A-B",
            "A B",
            &longer_name,
            "\u{c1}",
        ],
        &is_name,
    );
    let label_63 = format!("{}.example", "a".repeat(63));
    let label_64 = format!("{}.example", "a".repeat(64));
    let host_253 = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    let host_254 = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(62)
    );
    let hosts = verdicts(
        &[
            "api.openai.com",
            "a.b",
            "x-1.example.co.kr",
            "a.b9c",
            "xn--9n2bp8q.kr",
            &label_63,
            &host_253,
            "localhost",
            "API.openai.com",
            "api.openai.com.",
            ".api.openai.com",
            "api.openai.com:443",
            "https://api.openai.com",
            "api.openai.com/v1",
            "10.0.0.1",
            "host.0x7f",
            "host.1com",
            "-a.com",
            "a-.com",
            "a..com",
            "a_b.com",
            "ex\u{e4}mple.com",
            "*.example.com",
            &label_64,
            &host_254,
            "",
        ],
        &is_host,
    );
    let query_64 = format!("query:{}", "a".repeat(64));
    let query_65 = format!("query:{}", "a".repeat(65));
    let mut slot_texts: Vec<String> = [
        "field",
        "keypad",
        "Keypad",
        "keypad:1",
        "path",
        "basic:user",
        "basic:password",
        "header:authorization",
        "header:x-api-key",
        "header:cookie",
        "query:api_key",
        "query:a.b-c~d",
        "form:client_secret",
        "json:token",
        "json:auth.token",
        "json:\u{d0a4}",
        &query_64,
        "",
        "body",
        "Field",
        "basic",
        "basic:",
        "basic:other",
        "header:",
        "header:Authorization",
        "header:x_api_key",
        "header:content_length",
        "query:a b",
        "query:a%20",
        "query:a=b",
        "form:a&b",
        "json:",
        "json:a..b",
        "json:.a",
        "json:a.",
        "json:a b",
        "json:a\tb",
        "cookie:session",
        &query_65,
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    // No slot names a header a node of the send role drops or refuses.
    slot_texts.extend(
        DROPPED_HEADERS
            .iter()
            .chain(REFUSED_HEADERS.iter())
            .map(|header| format!("header:{header}")),
    );
    let slots: Vec<Value> = slot_texts
        .iter()
        .map(|stated| json!({"text": stated, "valid": Slot::parse(stated).is_some()}))
        .collect();

    // A phone number in the international form: `tel:+` and 7 to 15 digits, the first not 0.
    let phones = verdicts(
        &[
            "tel:+8215881234",
            "tel:+6831234",
            "tel:+123456789012345",
            "tel:+1234567890123456",
            "tel:+123456",
            "tel:+0215881234",
            "tel:15881234",
            "tel:+82-1588-1234",
            "tel:+82 15881234",
            "tel:+82158812a4",
            "tel:+",
            "TEL:+8215881234",
            "+8215881234",
            "8215881234",
            "shop.example",
            "",
        ],
        &is_phone,
    );

    // `sites` and `slots` together. `stored` says whether a record can hold the reach: a value
    // that may go to every host is a one-time value only.
    let nine_hosts: Vec<String> = (0..9).map(|index| format!("h{index}.example")).collect();
    let reaches: Vec<Value> = [
        (json!(["shop.example"]), json!(["field"])),
        (json!(["api.openai.com"]), json!(["header:authorization"])),
        (
            json!(["api.example.com", "files.example.com"]),
            json!([
                "header:authorization",
                "query:key",
                "form:token",
                "json:auth.token"
            ]),
        ),
        (
            json!(["api.example.com"]),
            json!(["basic:user", "basic:password", "path"]),
        ),
        (json!("any"), json!(["field"])),
        // A value that is pressed on the keypad of a call names phone numbers, and a value of
        // both slots a place of each kind.
        (json!(["tel:+8215881234"]), json!(["keypad"])),
        (
            json!(["shop.example", "tel:+8215881234"]),
            json!(["field", "keypad"]),
        ),
        (
            json!(["tel:+8215881234", "shop.example"]),
            json!(["keypad", "field"]),
        ),
        (json!("any"), json!(["keypad"])),
        (json!("any"), json!(["field", "keypad"])),
        (json!(["shop.example"]), json!(["keypad"])),
        (json!(["tel:+8215881234"]), json!(["field"])),
        (json!(["shop.example"]), json!(["field", "keypad"])),
        (json!(["tel:+8215881234"]), json!(["field", "keypad"])),
        (json!(["shop.example", "tel:+8215881234"]), json!(["field"])),
        (
            json!(["shop.example", "tel:+8215881234"]),
            json!(["keypad"]),
        ),
        (json!(["tel:+8215881234"]), json!(["path"])),
        (
            json!(["api.example.com", "tel:+8215881234"]),
            json!(["header:x-api-key"]),
        ),
        (json!(["tel:+8215881234"]), json!(["keypad", "path"])),
        (json!("any"), json!(["keypad", "path"])),
        (
            json!(["tel:+8215881234", "tel:+8215881234"]),
            json!(["keypad"]),
        ),
        (json!(["tel:15881234"]), json!(["keypad"])),
        (json!(["shop.example"]), json!(["field", "path"])),
        (json!(["shop.example"]), json!(["path", "field"])),
        (json!("any"), json!(["path"])),
        (json!("any"), json!(["header:authorization"])),
        (json!("all"), json!(["field"])),
        (json!("shop.example"), json!(["field"])),
        (json!([]), json!(["field"])),
        (json!(["shop.example", "shop.example"]), json!(["field"])),
        (json!(["Shop.example"]), json!(["field"])),
        (json!(nine_hosts), json!(["field"])),
        (json!(["shop.example"]), json!([])),
        (json!(["shop.example"]), json!(["path", "path"])),
        (json!(["shop.example"]), json!("field")),
        (json!(["shop.example"]), json!(["cookie:session"])),
        (
            json!(["api.example.com"]),
            json!(["path", "query:a", "form:b", "json:c", "header:d"]),
        ),
    ]
    .into_iter()
    .map(|(sites, slots)| {
        let reach = Reach::from_values(&sites, &slots);
        json!({
            "sites": sites,
            "slots": slots,
            "valid": reach.is_some(),
        })
    })
    .collect();

    // The plaintext of a record of kind `vault_secret`.
    let typed = Reach::from_values(&json!(["shop.example"]), &json!(["field"]))
        .expect("the reach of a case has its form");
    let sent = Reach::from_values(&json!(["api.openai.com"]), &json!(["header:authorization"]))
        .expect("the reach of a case has its form");
    let device = device_plaintext("sk-example-secret-value", "OPENAI_API_KEY", &sent)
        .expect("the plaintext of a case is made");
    let operator = operator_secret_plaintext(
        &Secret::new("sk-example-secret-value".to_string()),
        "OPENAI_API_KEY",
        &sent,
    )
    .expect("the plaintext of a case is made");
    let base = json!({
        "value": "correct horse battery staple",
        "name": "SHOP_PIN",
        "sites": ["shop.example"],
        "slots": ["field"],
        "source": "device",
    });
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut plaintext = base.clone();
        change(&mut plaintext);
        text(&to_json(&plaintext))
    };
    let remove = |key: &'static str| {
        move |plaintext: &mut Value| {
            plaintext
                .as_object_mut()
                .expect("a plaintext is an object")
                .remove(key);
        }
    };
    let plaintext_cases: Vec<(&str, String)> = vec![
        ("a value the device stored, with its padding", text(&device)),
        (
            "a value the operator domain handed over",
            text(operator.expose_secret()),
        ),
        ("a value that is typed into pages", changed(&|_| {})),
        (
            "keys the format does not name are passed over",
            changed(&|plaintext| plaintext["later"] = json!({"key": 1})),
        ),
        (
            "refused: a field and a place of a request together",
            changed(&|plaintext| plaintext["slots"] = json!(["field", "path"])),
        ),
        (
            "a value of every place",
            changed(&|plaintext| plaintext["sites"] = json!("any")),
        ),
        (
            "refused: sites that are neither a list nor any",
            changed(&|plaintext| plaintext["sites"] = json!("all")),
        ),
        (
            "refused: a source that is none",
            changed(&|plaintext| plaintext["source"] = json!("backend")),
        ),
        ("refused: no source", changed(&remove("source"))),
        ("refused: no value", changed(&remove("value"))),
        (
            "refused: a value that is no text",
            changed(&|plaintext| plaintext["value"] = json!(1234)),
        ),
        (
            "refused: a name that is no name",
            changed(&|plaintext| plaintext["name"] = json!("shop_pin")),
        ),
        (
            "refused: a host in upper case",
            changed(&|plaintext| plaintext["sites"] = json!(["Shop.example"])),
        ),
        ("refused: a text that is no JSON object", "[]".to_string()),
    ];
    let plaintexts: Vec<Value> = plaintext_cases
        .into_iter()
        .map(|(name, stated)| {
            let read = NamedSecret::read(&Secret::new(stated.clone().into_bytes()));
            json!({
                "name": name,
                "plaintext_text": stated,
                "valid": read.is_ok(),
                "read": read.ok().map(|secret| json!({
                    "name": secret.name,
                    "sites": secret.reach.sites().to_value(),
                    "slots": secret.reach.slot_texts(),
                    "source": secret.source.as_str(),
                    "value": secret.value.expose_secret().as_str(),
                })),
            })
        })
        .collect();

    // The length the secure program pads a plaintext to.
    let padding: Vec<Value> = [
        1usize, 164, 165, 420, 421, 932, 1_956, 4_004, 8_100, 8_101, 12_000,
    ]
    .into_iter()
    .map(|value_bytes| {
        let value = "v".repeat(value_bytes);
        let padded =
            device_plaintext(&value, "SHOP_PIN", &typed).expect("the plaintext of a case is made");
        let pad = padded
            .iter()
            .rev()
            .skip(2)
            .take_while(|byte| **byte == b'.')
            .count();
        assert_eq!(Some(padded.len()), padded_length(padded.len() - pad));
        json!({
            "name": "SHOP_PIN",
            "sites": ["shop.example"],
            "slots": ["field"],
            "value_bytes": value_bytes,
            "unpadded_bytes": padded.len() - pad,
            "pad_bytes": pad,
            "padded_bytes": padded.len(),
        })
    })
    .collect();

    let (record, _) = sealed_record(
        "a record of kind vault_secret the device made",
        fixed_prefix("vault secret record id"),
        fixed_prefix("vault secret record nonce"),
        Kind::VaultSecret,
        VAULT_PROVIDER,
        &device,
    );

    // The plaintexts a node writes for a value the operator domain handed it.
    let password = operator_password_plaintext(&Secret::new("a generated password".to_string()))
        .expect("the plaintext of a case is made");
    let app_password = operator_app_password_plaintext(
        "someone@naver.com",
        &Secret::new("ABCDEFGHIJKL".to_string()),
    );
    // A value a record stores, and a value a node takes as a one-time value.
    let stored_values: Vec<Value> = [
        "a",
        "",
        "line one\nline two",
        "nul\u{0}inside",
        "tab\tinside",
    ]
    .into_iter()
    .map(|value| {
        json!({
            "value": value,
            "stored": is_stored_value(value),
            "one_time": is_one_time_value(value),
        })
    })
    .collect();

    json!({
        "names": names,
        "hosts": hosts,
        "phones": phones,
        "slots": slots,
        "reaches": reaches,
        "plaintexts": plaintexts,
        "pad_steps": limits::VAULT_SECRET_PADDED_BYTES,
        "padding": padding,
        "record": record,
        "operator_plaintexts": {
            "vault_secret": text(operator.expose_secret()),
            "vault_password": text(password.expose_secret()),
            "app_password": text(app_password.expose_secret()),
        },
        "values": stored_values,
        "limits": {
            "stored_value_bytes": limits::VAULT_VALUE_BYTES,
            "one_time_value_bytes": limits::ONE_TIME_VALUE_BYTES,
            "plaintext_bytes": limits::VAULT_SECRET_PLAINTEXT_BYTES,
            "request_value_bytes_min": limits::REQUEST_VALUE_BYTES_MIN,
        },
    })
}

fn vault_reach_section() -> Value {
    let origins: Vec<Value> = [
        "https://shop.example",
        "https://pay.shop.example:8443",
        "https://shop.example:1",
        "https://10.0.0.1",
        "http://shop.example",
        "https://Shop.example",
        "https://shop.example/",
        "https://shop.example/login",
        "https://shop.example:",
        "https://shop.example:123456",
        "https://shop.example:80a",
        "https://user@shop.example",
        "https://",
        "shop.example",
        "",
        "https://some_name.example.com",
        "https://localhost:3000",
        "https://[2001:db8::1]",
        "https://[2001:db8::1]:8443",
        "https://shop.example?next",
        "https://shop.example#top",
        "https://shop.example\\",
        "https://shop .example",
        "https://shop.example\n",
        // The origin of a phone call is the phone number of the call.
        "tel:+8215881234",
        "tel:+12025550123",
        "tel:15881234",
        "tel:+82-1588-1234",
        "tel:+8215881234/",
        "tel://+8215881234",
    ]
    .into_iter()
    .map(|stated| {
        let origin = Origin::parse(stated);
        json!({
            "text": stated,
            "valid": origin.is_some(),
            "host": origin.as_ref().map(|origin| origin.host().to_string()),
            "phone": origin.as_ref().and_then(|origin| origin.phone().map(str::to_string)),
        })
    })
    .collect();

    // A value that is pressed on the keypad of a call: a number names itself as a whole, and
    // `"any"` every number. A value is handed out for the origin of a web page by its slot
    // `field` and for the origin of a phone call by its slot `keypad`.
    let keypad: Vec<Value> = [
        (
            json!(["tel:+8215881234"]),
            json!(["keypad"]),
            "tel:+8215881234",
        ),
        (
            json!(["tel:+8215881234"]),
            json!(["keypad"]),
            "tel:+8215881235",
        ),
        (
            json!(["tel:+8215881234"]),
            json!(["keypad"]),
            "tel:+821588123",
        ),
        (
            json!(["tel:+8215881234", "tel:+12025550123"]),
            json!(["keypad"]),
            "tel:+12025550123",
        ),
        (
            json!(["tel:+8215881234"]),
            json!(["keypad"]),
            "https://shop.example",
        ),
        (json!("any"), json!(["keypad"]), "tel:+12025550123"),
        (json!("any"), json!(["keypad"]), "https://shop.example"),
        (json!("any"), json!(["field"]), "tel:+12025550123"),
        (json!("any"), json!(["field", "keypad"]), "tel:+12025550123"),
        (
            json!("any"),
            json!(["field", "keypad"]),
            "https://shop.example",
        ),
        (json!(["shop.example"]), json!(["field"]), "tel:+8215881234"),
        (
            json!(["shop.example", "tel:+8215881234"]),
            json!(["field", "keypad"]),
            "tel:+8215881234",
        ),
        (
            json!(["shop.example", "tel:+8215881234"]),
            json!(["field", "keypad"]),
            "https://pay.shop.example",
        ),
        (
            json!(["shop.example", "tel:+8215881234"]),
            json!(["field", "keypad"]),
            "tel:+8215881235",
        ),
    ]
    .into_iter()
    .map(|(sites, slots, stated)| {
        let reach = Reach::from_values(&sites, &slots).expect("the reach of a case has its form");
        let origin = Origin::parse(stated).expect("the origin of a case has its form");
        let admits = match origin.phone() {
            Some(number) => reach.admits_keypad(number),
            None => reach.admits_field(origin.host()),
        };
        json!({"sites": sites, "slots": slots, "origin": stated, "admits": admits})
    })
    .collect();

    // A value that is typed into pages: its hosts name themselves and the hosts below them.
    let field: Vec<Value> = [
        (json!(["shop.example"]), "https://shop.example"),
        (json!(["shop.example"]), "https://pay.shop.example"),
        (json!(["shop.example"]), "https://a.b.shop.example:8443"),
        (json!(["shop.example"]), "https://notshop.example"),
        (json!(["shop.example"]), "https://shop.example.evil.test"),
        (json!(["shop.example"]), "https://example"),
        (json!(["pay.shop.example"]), "https://shop.example"),
        (
            json!(["shop.example", "bank.example"]),
            "https://login.bank.example",
        ),
        (json!(["shop.example"]), "https://.shop.example"),
        (json!("any"), "https://whatever.example"),
        // The text in the place of the host of an origin is compared as it stands: one that
        // is no host is in no list of hosts, and `"any"` is every origin.
        (json!(["example.com"]), "https://some_name.example.com"),
        (json!(["shop.example"]), "https://Shop.example"),
        (json!(["shop.example"]), "https://shop.example:80a"),
        (json!(["shop.example"]), "https://[2001:db8::1]:8443"),
        (json!("any"), "https://some_name.example.com"),
        (json!("any"), "https://[2001:db8::1]:8443"),
    ]
    .into_iter()
    .map(|(sites, stated)| {
        let reach = Reach::from_values(&sites, &json!(["field"]))
            .expect("the reach of a case has its form");
        let origin = Origin::parse(stated).expect("the origin of a case has its form");
        json!({
            "sites": sites,
            "slots": ["field"],
            "origin": stated,
            "admits": reach.admits_field(origin.host()),
        })
    })
    .collect();

    // A value that is put into requests: a host names itself and no host below it, and the
    // slot is one of the slots of the value.
    let request: Vec<Value> = [
        (
            json!(["api.openai.com"]),
            json!(["header:authorization"]),
            "api.openai.com",
            "header:authorization",
        ),
        (
            json!(["api.openai.com"]),
            json!(["header:authorization"]),
            "files.api.openai.com",
            "header:authorization",
        ),
        (
            json!(["api.openai.com"]),
            json!(["header:authorization"]),
            "openai.com",
            "header:authorization",
        ),
        (
            json!(["api.openai.com"]),
            json!(["header:authorization"]),
            "api.openai.com",
            "header:x-api-key",
        ),
        (
            json!(["api.openai.com"]),
            json!(["header:authorization"]),
            "api.openai.com",
            "path",
        ),
        (
            json!(["api.example.com", "files.example.com"]),
            json!(["query:key", "path"]),
            "files.example.com",
            "query:key",
        ),
        (
            json!(["api.example.com", "files.example.com"]),
            json!(["query:key", "path"]),
            "files.example.com",
            "query:other",
        ),
        (
            json!(["api.example.com"]),
            json!(["basic:password"]),
            "api.example.com",
            "basic:password",
        ),
        (
            json!(["api.example.com"]),
            json!(["basic:password"]),
            "api.example.com",
            "basic:user",
        ),
        (
            json!(["shop.example"]),
            json!(["field"]),
            "shop.example",
            "path",
        ),
    ]
    .into_iter()
    .map(|(sites, slots, host, slot)| {
        let reach = Reach::from_values(&sites, &slots).expect("the reach of a case has its form");
        let asked = Slot::parse(slot).expect("the slot of a case has its form");
        json!({
            "sites": sites,
            "slots": slots,
            "host": host,
            "slot": slot,
            "admits": reach.admits_request(host, &asked),
        })
    })
    .collect();

    json!({ "origins": origins, "field": field, "keypad": keypad, "request": request })
}

fn vault_release_section() -> Value {
    let private = fixed("release receiver private key");
    let receiver = Receiver::from_random(&private);
    let seal_to = SealTo::parse(&receiver.seal_to()).expect("the key of a case can be sealed to");
    let case = |name: &str, label: &str, id: String, field: &str, origin: &str, value: &str| {
        let hpke_seed = fixed(&format!("{label} hpke seed"));
        let stated = Origin::parse(origin).expect("the origin of a case has its form");
        let sealed = seal_released(
            &seal_to,
            USER_ID,
            &id,
            field,
            &stated,
            &Secret::new(value.to_string()),
            &hpke_seed,
        )
        .expect("the value of a case is sealed");
        let opened = receiver
            .open(USER_ID, &id, field, origin, &sealed)
            .expect("the value of a case opens");
        assert_eq!(opened.as_slice(), value.as_bytes());
        json!({
            "name": name,
            "user_id": USER_ID,
            "id": id,
            "field": field,
            "origin": origin,
            "value_text": value,
            "hpke_seed": b64u(&hpke_seed),
            "info_text": purpose::VAULT_RELEASE,
            "aad_text": text(&released_aad(USER_ID, &id, field, origin)),
            "sealed": {"enc": sealed.enc, "ct": sealed.ct},
        })
    };
    let record_id = b64u(&fixed_prefix::<16>("released record id"));
    let cases = vec![
        case(
            "the password of a login",
            "release",
            record_id.clone(),
            "password",
            "https://shop.example",
            "correct horse battery staple",
        ),
        case(
            "a TOTP code",
            "totp release",
            record_id.clone(),
            "totp",
            "https://login.shop.example:8443",
            "287082",
        ),
        case(
            "a one-time value",
            "one-time release",
            b64u(&fixed_prefix::<16>("one-time value id")),
            "value",
            "https://gov.example",
            "900101-1234567",
        ),
    ];
    let seal_to_texts: Vec<Value> = [
        receiver.seal_to(),
        b64u(&[0u8; 32]),
        b64u(&[1u8; 31]),
        format!("{}=", receiver.seal_to()),
        String::new(),
    ]
    .into_iter()
    .map(|stated| json!({"text": stated, "valid": SealTo::parse(&stated).is_some()}))
    .collect();
    json!({
        "receiver_private": b64u(&private),
        "seal_to": receiver.seal_to(),
        "cases": cases,
        "seal_to_texts": seal_to_texts,
    })
}

fn vault_totp_section() -> Value {
    // The seed of RFC 6238 appendix B: the ASCII text `12345678901234567890` in base32.
    const RFC_SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let cases: Vec<Value> = [
        (RFC_SEED, 59_000u64),
        (RFC_SEED, 1_111_111_109_000),
        (RFC_SEED, 1_111_111_111_000),
        (RFC_SEED, 1_234_567_890_000),
        (RFC_SEED, 2_000_000_000_000),
        (RFC_SEED, 20_000_000_000_000),
        (RFC_SEED, 29_999),
        (RFC_SEED, 30_000),
        ("JBSWY3DPEHPK3PXP", TIME_MS),
        ("JBSWY3DPEHPK3PXP====", TIME_MS),
        ("jbswy3dpehpk3pxp", TIME_MS),
        ("", TIME_MS),
        ("====", TIME_MS),
        ("JBSW Y3DP", TIME_MS),
        ("JBSWY3DP1", TIME_MS),
        ("A", TIME_MS),
    ]
    .into_iter()
    .map(|(seed, time_ms)| json!({"seed": seed, "time_ms": time_ms, "code": totp(seed, time_ms).ok()}))
    .collect();
    json!({ "cases": cases })
}

/// The host of the requests of the cases.
const HOST: &str = "api.example.com";

/// The placeholder of the requests of the cases.
const PLACEHOLDER: &str = "PICKLE_PLACEHOLDER_3f9a1c";

fn send_node() -> (NodeKeys, Binding) {
    let keys = NodeKeys::from_random(
        &fixed("send node sign seed"),
        &fixed("send node seal private"),
    );
    let binding = Binding::of(&keys, Env::Prod, Role::Send, &log_store());
    (keys, binding)
}

/// The request object of a request with the body `body`.
fn request_object(method: &str, path: &str, query: &str, slot: &str, body: &[u8]) -> Value {
    json!({
        "method": method,
        "host": HOST,
        "path": path,
        "query": query,
        "slot": slot,
        "placeholder": PLACEHOLDER,
        "body_bytes": body.len(),
        "body_sha256": if body.is_empty() { String::new() } else { sha256_hex(body) },
    })
}

/// One case of a request a value is put into: the request object a caller of `vault/handoff`
/// states, the value, and the headers and the body a caller of `vault/send` gives. The result
/// is the bytes of the request a node of the send role sends, or who refuses and with which
/// code: `request` (the request object does not have its form), `value` (the value cannot be
/// put into the slot) or `send` (the headers and the body are not the request of the
/// envelope).
fn request_case(name: &str, request: Value, headers: Value, body: &[u8], value: &str) -> Value {
    let (keys, binding) = send_node();
    let mut case = json!({
        "name": name,
        "request": request,
        "value_text": value,
        "headers": headers,
        "body": b64u(body),
        "body_text": text(body),
    });
    let refused = |case: &mut Value, by: &str, error: ProtocolError| {
        case["sent"] = Value::Null;
        case["refused_by"] = json!(by);
        case["code"] = code(error);
    };
    let bound = match BoundRequest::from_value(&case["request"]) {
        Ok(bound) => bound,
        Err(error) => {
            refused(&mut case, "request", error);
            return case;
        }
    };
    let envelope = match seal_send(
        &binding,
        TIME_MS,
        &fixed_prefix("send nonce"),
        USER_ID,
        &Secret::new(value.to_string()),
        &bound,
        &fixed("send hpke seed"),
    ) {
        Ok(envelope) => envelope,
        Err(error) => {
            assert!(!fits_request(value, bound.slot()));
            refused(&mut case, "value", error);
            return case;
        }
    };
    let send = open_send(&keys, &envelope).expect("the envelope of a case opens");
    match outgoing_request(&send, Some(&case["headers"]), body) {
        Ok(outgoing) => {
            let sent = outgoing.to_bytes();
            case["sent"] = json!(b64u(sent.expose_secret()));
            case["sent_text"] = json!(text(sent.expose_secret()));
        }
        Err(error) => refused(&mut case, "send", error),
    }
    case
}

fn vault_request_section() -> Value {
    let p = PLACEHOLDER;
    let token = "sk-example-secret-value";
    let bearer = || json!([["Authorization", format!("Bearer {p}")]]);
    let header = |name: &str, request: Value, headers: Value| {
        request_case(name, request, headers, b"", token)
    };
    let get = |slot: &str| request_object("GET", "/v1/models", "", slot, b"");
    let basic = |credentials: String| format!("Basic {}", STANDARD.encode(credentials));
    let form_type = || json!(["Content-Type", "application/x-www-form-urlencoded"]);
    let json_type = || json!(["Content-Type", "application/json"]);
    let form_body = format!("grant_type=client_credentials&client_secret={p}&scope=read");
    let json_body = format!(r#"{{"model":"example","auth":{{"token":"{p}"}}}}"#);
    let post = |slot: &str, body: &[u8]| request_object("POST", "/v1/items", "", slot, body);

    let mut cases: Vec<Value> = vec![
        // A value at each kind of slot.
        header(
            "header: a bearer token",
            get("header:authorization"),
            bearer(),
        ),
        header(
            "header: a header of its own",
            get("header:x-api-key"),
            json!([["X-Api-Key", p], ["Accept", "application/json"]]),
        ),
        header(
            "header: behind a name and an equals sign",
            get("header:cookie"),
            json!([["Cookie", format!("theme=dark; session={p}")]]),
        ),
        header(
            "header: inside quotes",
            get("header:authorization"),
            json!([[
                "Authorization",
                format!("Token token=\"{p}\", scope=\"read\"")
            ]]),
        ),
        header(
            "header: the whole value of an authorization header",
            get("header:authorization"),
            json!([["Authorization", p]]),
        ),
        request_case(
            "query: the value is percent-encoded",
            request_object(
                "GET",
                "/v1/search",
                &format!("q=cats&api_key={p}&page=2"),
                "query:api_key",
                b"",
            ),
            json!([["Accept", "application/json"]]),
            b"",
            "va&lue=1+2 3/4?5#6%7",
        ),
        request_case(
            "path: the value is percent-encoded",
            request_object(
                "GET",
                &format!("/bot{p}/getUpdates"),
                "offset=1",
                "path",
                b"",
            ),
            json!([]),
            b"",
            "123456:AAH-example/token value",
        ),
        request_case(
            "form: the value is percent-encoded",
            post("form:client_secret", form_body.as_bytes()),
            json!([form_type()]),
            form_body.as_bytes(),
            "s3cr&t=va lue+1",
        ),
        request_case(
            "json: the value is written as the content of a JSON string",
            post("json:auth.token", json_body.as_bytes()),
            json!([json_type()]),
            json_body.as_bytes(),
            "quo\"te\\back\nline\ttab \u{d55c}\u{ae00}",
        ),
        request_case(
            "json: a media type whose subtype ends with +json, and a charset of UTF-8",
            post("json:auth.token", json_body.as_bytes()),
            json!([["content-type", "application/vnd.api+json; charset=UTF-8"]]),
            json_body.as_bytes(),
            token,
        ),
        request_case(
            "basic:password: the node writes the header anew",
            get("basic:password"),
            json!([["Authorization", basic(format!("account:{p}"))]]),
            b"",
            "pass:word-value",
        ),
        request_case(
            "basic:user: the node writes the header anew",
            get("basic:user"),
            json!([["Authorization", basic(format!("{p}:"))]]),
            b"",
            token,
        ),
        // The headers the node writes itself.
        request_case(
            "a request with a body the value is not in",
            request_object(
                "PUT",
                "/v1/items/1",
                "",
                "header:authorization",
                br#"{"n":1}"#,
            ),
            json!([["Authorization", format!("Bearer {p}")], json_type()]),
            br#"{"n":1}"#,
            token,
        ),
        request_case(
            "a POST without a body states the length 0",
            request_object("POST", "/v1/items/1/close", "", "header:authorization", b""),
            bearer(),
            b"",
            token,
        ),
        request_case(
            "a DELETE without a body states no length",
            request_object("DELETE", "/v1/items/1", "", "header:authorization", b""),
            bearer(),
            b"",
            token,
        ),
        request_case(
            "no list of headers and a value in the path",
            request_object("GET", &format!("/v1/keys/{p}"), "", "path", b""),
            Value::Null,
            b"",
            token,
        ),
    ];

    // The headers a node drops: every one of them is given, and none of them is sent.
    let mut dropped: Vec<Value> = vec![json!(["Authorization", format!("Bearer {p}")])];
    dropped.extend(
        DROPPED_HEADERS
            .iter()
            .map(|name| json!([name, "the value of the caller"])),
    );
    dropped.push(json!(["Accept_Charset", "the value of the caller"]));
    dropped.push(json!(["X-Kept", "kept"]));
    cases.push(header(
        "dropped: every header the node does not send for its caller",
        get("header:authorization"),
        Value::Array(dropped),
    ));

    // The headers a node refuses a call for.
    for name in REFUSED_HEADERS {
        cases.push(header(
            &format!("refused header: {name}"),
            get("header:authorization"),
            json!([["Authorization", format!("Bearer {p}")], [name, "other"]]),
        ));
    }
    cases.push(header(
        "refused header: a name written with an underscore and in upper case",
        get("header:authorization"),
        json!([
            ["Authorization", format!("Bearer {p}")],
            ["X_FORWARDED_HOST", "other"]
        ]),
    ));
    cases.push(header(
        "refused header: an accept header that names another character encoding",
        get("header:authorization"),
        json!([
            ["Authorization", format!("Bearer {p}")],
            ["Accept", "text/html; charset=utf-16"]
        ]),
    ));
    cases.push(header(
        "an accept header that names UTF-8 is sent",
        get("header:authorization"),
        json!([
            ["Authorization", format!("Bearer {p}")],
            ["Accept", "text/html; charset=\"UTF-8\""]
        ]),
    ));

    // The schemes of an authorization header.
    for scheme in [
        "Bearer",
        "bearer",
        "Token",
        "token",
        "ApiKey",
        "AWS4-HMAC-SHA256 Credential=",
    ] {
        let front = match scheme.ends_with('=') {
            true => scheme.to_string(),
            false => format!("{scheme} "),
        };
        cases.push(header(
            &format!("scheme: {scheme}"),
            get("header:authorization"),
            json!([["Authorization", format!("{front}{p}")]]),
        ));
    }
    for scheme in REFUSED_SCHEMES {
        let upper = scheme.to_ascii_uppercase();
        let mut title = scheme.to_string();
        if let Some(first) = title.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        for written in [scheme.to_string(), upper, title] {
            cases.push(header(
                &format!("scheme: {written}"),
                get("header:authorization"),
                json!([["Authorization", format!("{written} {p}")]]),
            ));
        }
    }
    cases.push(header(
        "scheme: a refused scheme in a header whose name holds the word authorization",
        get("header:x-amz-authorization"),
        json!([["X-Amz-Authorization", format!("Digest username=\"{p}\"")]]),
    ));
    cases.push(header(
        "scheme: the word of a refused scheme in a header that carries no credentials",
        get("header:x-note"),
        json!([["X-Note", format!("basic {p}")]]),
    ));
    cases.push(header(
        "scheme: a text outside ASCII in front of the value",
        get("header:authorization"),
        json!([["Authorization", format!("B\u{e9}arer {p}")]]),
    ));

    // Requests that are not the request of their envelope.
    cases.extend([
        header(
            "send: the placeholder in two headers",
            get("header:authorization"),
            json!([["Authorization", format!("Bearer {p}")], ["X-Copy", p]]),
        ),
        header(
            "send: the placeholder twice in its header",
            get("header:authorization"),
            json!([["Authorization", format!("Bearer {p} {p}")]]),
        ),
        header(
            "send: the placeholder in another header than the one of the slot",
            get("header:authorization"),
            json!([["X-Api-Key", p]]),
        ),
        header(
            "send: the placeholder in the name of a header",
            get("header:authorization"),
            json!([[format!("X-{p}"), "value"]]),
        ),
        header(
            "send: no placeholder",
            get("header:authorization"),
            json!([]),
        ),
        header(
            "send: the header of the slot twice",
            get("header:authorization"),
            json!([
                ["Authorization", format!("Bearer {p}")],
                ["authorization", "Bearer other"]
            ]),
        ),
        header(
            "send: the header of the slot under a name written with an underscore",
            get("header:x-api-key"),
            json!([["X_Api_Key", p]]),
        ),
        header(
            "send: the placeholder behind other characters of a word",
            get("header:authorization"),
            json!([["Authorization", format!("Bearer abc{p}")]]),
        ),
        header(
            "send: the placeholder behind a character that is none of blank, =, : and \"",
            get("header:authorization"),
            json!([["Authorization", format!("Bearer %{p}")]]),
        ),
        header(
            "send: a header name that is no token",
            get("header:authorization"),
            json!([["Authorization", format!("Bearer {p}")], ["Bad Name", "x"]]),
        ),
        header(
            "send: a header value with a line break",
            get("header:authorization"),
            json!([
                ["Authorization", format!("Bearer {p}")],
                ["X-A", "one\r\ntwo"]
            ]),
        ),
        header(
            "send: headers that are no list of pairs",
            get("header:authorization"),
            json!({"Authorization": format!("Bearer {p}")}),
        ),
        request_case(
            "send: a form body without the type of a form",
            post("form:client_secret", form_body.as_bytes()),
            json!([["Content-Type", "text/plain"]]),
            form_body.as_bytes(),
            token,
        ),
        request_case(
            "send: a form body without a content type",
            post("form:client_secret", form_body.as_bytes()),
            json!([]),
            form_body.as_bytes(),
            token,
        ),
        request_case(
            "send: a form body under a content encoding",
            post("form:client_secret", form_body.as_bytes()),
            json!([form_type(), ["Content-Encoding", "gzip"]]),
            form_body.as_bytes(),
            token,
        ),
        request_case(
            "send: a form body in another character encoding",
            post("form:client_secret", form_body.as_bytes()),
            json!([[
                "Content-Type",
                "application/x-www-form-urlencoded; charset=euc-kr"
            ]]),
            form_body.as_bytes(),
            token,
        ),
        request_case(
            "send: two content types",
            post("form:client_secret", form_body.as_bytes()),
            json!([form_type(), json_type()]),
            form_body.as_bytes(),
            token,
        ),
        {
            let body = format!("client_secret=x{p}");
            request_case(
                "send: the placeholder is not the whole value of the form field",
                post("form:client_secret", body.as_bytes()),
                json!([form_type()]),
                body.as_bytes(),
                token,
            )
        },
        {
            let body = format!("other={p}");
            request_case(
                "send: the placeholder in another form field",
                post("form:client_secret", body.as_bytes()),
                json!([form_type()]),
                body.as_bytes(),
                token,
            )
        },
        request_case(
            "send: a JSON body without the type of JSON",
            post("json:auth.token", json_body.as_bytes()),
            json!([form_type()]),
            json_body.as_bytes(),
            token,
        ),
        {
            let body = format!(r#"{{"auth":{{"token":"x","token":"{p}"}}}}"#);
            request_case(
                "send: the member of the slot named twice",
                post("json:auth.token", body.as_bytes()),
                json!([json_type()]),
                body.as_bytes(),
                token,
            )
        },
        {
            let body = format!(r#"{{"auth":{{}},"auth":{{"token":"{p}"}}}}"#);
            request_case(
                "send: an object on the way to the member named twice",
                post("json:auth.token", body.as_bytes()),
                json!([json_type()]),
                body.as_bytes(),
                token,
            )
        },
        {
            let body = format!(r#"{{"auth":{{"token":"Bearer {p}"}}}}"#);
            request_case(
                "send: the placeholder is not the whole content of the string",
                post("json:auth.token", body.as_bytes()),
                json!([json_type()]),
                body.as_bytes(),
                token,
            )
        },
        {
            let body = format!(r#"{{"auth":{{"token":["{p}"]}}}}"#);
            request_case(
                "send: the member of the slot is no string",
                post("json:auth.token", body.as_bytes()),
                json!([json_type()]),
                body.as_bytes(),
                token,
            )
        },
        {
            let body = format!(r#"{{"auth":{{"other":"{p}"}}}}"#);
            request_case(
                "send: the placeholder in another member",
                post("json:auth.token", body.as_bytes()),
                json!([json_type()]),
                body.as_bytes(),
                token,
            )
        },
        {
            let body = format!(r#"{{"auth":{{"token":"{p}"}}}} trailing"#);
            request_case(
                "send: a body that is no JSON document",
                post("json:auth.token", body.as_bytes()),
                json!([json_type()]),
                body.as_bytes(),
                token,
            )
        },
        request_case(
            "send: the placeholder as the other half of the credentials",
            get("basic:password"),
            json!([["Authorization", basic(format!("{p}:password"))]]),
            b"",
            "pass-word-value",
        ),
        request_case(
            "send: the placeholder inside a half of the credentials",
            get("basic:password"),
            json!([["Authorization", basic(format!("account:x{p}"))]]),
            b"",
            "pass-word-value",
        ),
        request_case(
            "send: credentials without a colon",
            get("basic:password"),
            json!([["Authorization", basic(p.to_string())]]),
            b"",
            "pass-word-value",
        ),
        request_case(
            "send: credentials in base64 without its padding",
            get("basic:password"),
            json!([[
                "Authorization",
                format!(
                    "Basic {}",
                    STANDARD.encode(format!("user1:{p}")).trim_end_matches('=')
                )
            ]]),
            b"",
            "pass-word-value",
        ),
        request_case(
            "send: credentials in the base64 alphabet of URLs",
            get("basic:password"),
            json!([[
                "Authorization",
                format!("Basic {}", b64u(format!("us>r?:{p}").as_bytes()))
            ]]),
            b"",
            "pass-word-value",
        ),
        request_case(
            "send: two authorization headers",
            get("basic:password"),
            json!([
                ["Authorization", basic(format!("account:{p}"))],
                ["Authorization", "Bearer other"]
            ]),
            b"",
            "pass-word-value",
        ),
        request_case(
            "send: another scheme than Basic",
            get("basic:password"),
            json!([[
                "Authorization",
                format!("Bearer {}", STANDARD.encode(format!("account:{p}")))
            ]]),
            b"",
            "pass-word-value",
        ),
        request_case(
            "send: the placeholder as it stands next to the credentials",
            get("basic:password"),
            json!([
                ["Authorization", basic(format!("account:{p}"))],
                ["X-Copy", p]
            ]),
            b"",
            "pass-word-value",
        ),
    ]);

    // The body of the call is another body than the one the envelope names.
    {
        let stated = br#"{"n":1}"#;
        let mut case = request_case(
            "send: another body than the one the envelope names",
            request_object("PUT", "/v1/items/1", "", "header:authorization", stated),
            json!([["Authorization", format!("Bearer {p}")], json_type()]),
            br#"{"n":2}"#,
            token,
        );
        case["note"] = json!("body is the body of the call; body_sha256 of the request is the SHA-256 of another body of the same length");
        cases.push(case);
    }

    // Values that cannot be put into the slot of the request.
    cases.extend([
        request_case(
            "value: 8 bytes are sent",
            get("header:authorization"),
            bearer(),
            b"",
            "12345678",
        ),
        request_case(
            "value: shorter than 8 bytes",
            get("header:authorization"),
            bearer(),
            b"",
            "1234567",
        ),
        request_case(
            "value: shorter than 8 bytes without the white space at its ends",
            get("header:authorization"),
            bearer(),
            b"",
            "  \t1234567\u{feff}\n",
        ),
        request_case(
            "value: a line break for a header",
            get("header:authorization"),
            bearer(),
            b"",
            "line one\nline two",
        ),
        request_case(
            "value: a colon for the user-id of HTTP Basic",
            get("basic:user"),
            json!([["Authorization", basic(format!("{p}:x"))]]),
            b"",
            "user:name-value",
        ),
        request_case(
            "value: a control character for the password of HTTP Basic",
            get("basic:password"),
            json!([["Authorization", basic(format!("account:{p}"))]]),
            b"",
            "pass\u{7f}word-value",
        ),
    ]);
    // Request objects that do not have their form.
    let object = |name: &str, change: &dyn Fn(&mut Value)| {
        let mut request = get("header:authorization");
        change(&mut request);
        request_case(name, request, bearer(), b"", token)
    };
    cases.extend([
        object("request: the slot field", &|request| {
            request["slot"] = json!("field")
        }),
        object("request: a slot that is none", &|request| {
            request["slot"] = json!("cookie:session")
        }),
        object("request: a method that is none", &|request| {
            request["method"] = json!("TRACE")
        }),
        object("request: a method in lower case", &|request| {
            request["method"] = json!("get")
        }),
        object("request: a host in upper case", &|request| {
            request["host"] = json!("API.example.com")
        }),
        object("request: a host with a port", &|request| {
            request["host"] = json!("api.example.com:8443")
        }),
        object("request: an address in the place of a host", &|request| {
            request["host"] = json!("10.0.0.1")
        }),
        object("request: a path without its slash", &|request| {
            request["path"] = json!("v1/models")
        }),
        object("request: a path with a question mark", &|request| {
            request["path"] = json!("/v1/models?x=1")
        }),
        object("request: a path with a blank", &|request| {
            request["path"] = json!("/v1/my models")
        }),
        object("request: a path outside ASCII", &|request| {
            request["path"] = json!("/v1/\u{d55c}")
        }),
        object("request: a query with a fragment", &|request| {
            request["query"] = json!("a=1#b")
        }),
        object("request: a path above 8,192 bytes", &|request| {
            request["path"] = json!(format!("/{}", "a".repeat(8_192)))
        }),
        object("request: a placeholder of 15 characters", &|request| {
            request["placeholder"] = json!("A".repeat(15))
        }),
        object(
            "request: a placeholder with a character outside its alphabet",
            &|request| request["placeholder"] = json!("PICKLE.PLACEHOLDER.3f9a1c"),
        ),
        object(
            "request: the placeholder of a header slot in the path",
            &|request| request["path"] = json!(format!("/v1/{p}")),
        ),
        object(
            "request: the placeholder of a header slot in the query",
            &|request| request["query"] = json!(format!("key={p}")),
        ),
        object("request: a body above 64 MiB", &|request| {
            request["body_bytes"] = json!(67_108_865u64);
            request["body_sha256"] = json!(sha256_hex(b"x"));
        }),
        object("request: a body without its SHA-256", &|request| {
            request["body_bytes"] = json!(1)
        }),
        object("request: a SHA-256 without a body", &|request| {
            request["body_sha256"] = json!(sha256_hex(b"x"))
        }),
        object("request: a SHA-256 in upper case", &|request| {
            request["body_bytes"] = json!(1);
            request["body_sha256"] = json!(sha256_hex(b"x").to_ascii_uppercase());
        }),
        object("request: no query", &|request| {
            request
                .as_object_mut()
                .expect("a request is an object")
                .remove("query");
        }),
    ]);
    let address = |name: &str, path: String, query: String, slot: &str| {
        request_case(
            name,
            request_object("GET", &path, &query, slot, b""),
            json!([]),
            b"",
            token,
        )
    };
    cases.extend([
        address("request: a path slot without the placeholder", "/v1/keys".to_string(), String::new(), "path"),
        address("request: the placeholder twice in the path", format!("/v1/{p}/{p}"), String::new(), "path"),
        address("request: the placeholder of a path slot in the query as well", format!("/v1/{p}"), format!("key={p}"), "path"),
        address("request: the placeholder behind a percent sign", format!("/v1/%{p}"), String::new(), "path"),
        address("request: the placeholder behind a percent sign and one digit", format!("/v1/%4{p}"), String::new(), "path"),
        address("request: the placeholder behind an encoded percent sign", format!("/v1/%25{p}"), String::new(), "path"),
        address("request: the placeholder behind a percent sign encoded three times", format!("/v1/%252525{p}"), String::new(), "path"),
        address("request: the placeholder behind a percent sign and one digit, the percent sign encoded three times", format!("/v1/%2525252{p}"), String::new(), "path"),
        address("a percent sign encoded four times is read no further", format!("/v1/%25252525{p}"), String::new(), "path"),
        address("the placeholder behind a whole percent escape", format!("/v1/%41{p}"), String::new(), "path"),
        address("request: the placeholder is not the whole value of the parameter", "/v1".to_string(), format!("api_key=x{p}"), "query:api_key"),
        address("request: the placeholder in another parameter", "/v1".to_string(), format!("other={p}"), "query:api_key"),
        address("request: the placeholder in two parameters", "/v1".to_string(), format!("api_key={p}&again={p}"), "query:api_key"),
        address("the parameter of the slot twice, the placeholder the whole value of one of the two", "/v1".to_string(), format!("api_key=x&api_key={p}"), "query:api_key"),
        address("request: the placeholder of a query slot in the path as well", format!("/v1/{p}"), format!("api_key={p}"), "query:api_key"),
    ]);

    json!({
        "node_sign_seed": b64u(&fixed("send node sign seed")),
        "node_seal_private": b64u(&fixed("send node seal private")),
        "host": HOST,
        "placeholder": PLACEHOLDER,
        "dropped_headers": DROPPED_HEADERS,
        "refused_headers": REFUSED_HEADERS,
        "refused_schemes": REFUSED_SCHEMES,
        "cases": cases,
    })
}

fn vault_send_section() -> Value {
    let (keys, binding) = send_node();
    let node = keys.node();
    let nonce: [u8; 16] = fixed_prefix("send nonce");
    let hpke_seed = fixed("send hpke seed");
    let request = request_object(
        "POST",
        "/v1/chat/completions",
        "",
        "header:authorization",
        br#"{"model":"example"}"#,
    );
    let bound = BoundRequest::from_value(&request).expect("the request of a case has its form");
    let value = "sk-example-secret-value";
    let envelope = seal_send(
        &binding,
        TIME_MS,
        &nonce,
        USER_ID,
        &Secret::new(value.to_string()),
        &bound,
        &hpke_seed,
    )
    .expect("the envelope of a case is made");
    let send = open_send(&keys, &envelope).expect("the envelope of a case opens");
    assert_eq!(send.request(), &bound);
    let bytes = |envelope: &Value, key: &str| {
        b64u_decode(envelope[key].as_str().unwrap_or_default()).expect("base64url")
    };
    let payload = keys
        .open(
            &bytes(&envelope, "enc"),
            purpose::VAULT_SEND.as_bytes(),
            node.as_bytes(),
            &bytes(&envelope, "ct"),
        )
        .expect("the envelope of a case opens");

    // Envelopes a node of the send role does not take. An envelope has no signature, so the
    // cases are sealed here with a payload of the wrong form.
    let other = receiving_node_keys();
    let sealed_payload = |change: &dyn Fn(&mut Value)| {
        let mut body: Value =
            serde_json::from_slice(payload.expose_secret()).expect("a payload is JSON");
        change(&mut body);
        let (enc, ct) = hpke_seal(
            &keys.seal_public(),
            purpose::VAULT_SEND.as_bytes(),
            node.as_bytes(),
            &to_json(&body),
            &fixed("refused send hpke seed"),
        )
        .expect("the envelope of a case is sealed");
        json!({"v": VERSION, "to": node, "enc": b64u(&enc), "ct": b64u(&ct)})
    };
    let refused = |name: &str, envelope: Value| {
        let error = open_send(&keys, &envelope).expect_err("a refused envelope does not open");
        json!({"name": name, "envelope": envelope, "code": code(error)})
    };
    let mut earlier = envelope.clone();
    earlier["v"] = json!(3);
    let mut renamed = envelope.clone();
    renamed["to"] = json!(other.node());
    let mut cut = envelope.clone();
    cut["ct"] = json!(b64u(&[0u8; 48]));
    let refused: Vec<Value> = vec![
        refused("another version of the envelope", earlier),
        refused("an envelope for another node", renamed),
        refused("a ciphertext that is not the one of this envelope", cut),
        refused(
            "another version of the payload",
            sealed_payload(&|body| body["v"] = json!(3)),
        ),
        refused(
            "a payload of another type",
            sealed_payload(&|body| body["type"] = json!("transfer")),
        ),
        refused(
            "a payload for another node inside an envelope of this node",
            sealed_payload(&|body| body["to"] = json!(other.node())),
        ),
        refused(
            "a nonce of 15 bytes",
            sealed_payload(&|body| body["nonce"] = json!(b64u(&[1u8; 15]))),
        ),
        refused(
            "a value shorter than 8 bytes",
            sealed_payload(&|body| body["value"] = json!("1234567")),
        ),
        refused(
            "a request for an input field of a web page",
            sealed_payload(&|body| body["request"]["slot"] = json!("field")),
        ),
        refused(
            "a time that is no integer",
            sealed_payload(&|body| body["not_after_ms"] = json!("soon")),
        ),
    ];

    json!({
        "node_sign_seed": b64u(&fixed("send node sign seed")),
        "node_seal_private": b64u(&fixed("send node seal private")),
        "node": node,
        "node_seal": b64u(&keys.seal_public()),
        "binding_text": text(&binding.to_bytes()),
        "time_ms": TIME_MS,
        "not_after_ms": send.not_after_ms(),
        "nonce": b64u(&nonce),
        "user_id": USER_ID,
        "value_text": value,
        "request": request,
        "hpke_seed": b64u(&hpke_seed),
        "payload_text": text(payload.expose_secret()),
        "info_text": purpose::VAULT_SEND,
        "aad_text": node,
        "envelope": envelope,
        "refused": refused,
    })
}

fn one_time_section() -> Value {
    let stated = one_time_object(
        "one-time value id",
        json!("any"),
        json!(["field"]),
        "900101-1234567",
    );
    let changed = |name: &str, change: &dyn Fn(&mut Value)| {
        let mut value = stated.clone();
        change(&mut value);
        json!({"name": name, "one_time": value, "valid": OneTime::from_value(&value).is_ok()})
    };
    let cases: Vec<Value> = vec![
        changed("a value that may go to every host", &|_| {}),
        changed("a value for the pages of one site", &|value| {
            value["sites"] = json!(["gov.example"])
        }),
        changed("a value that is put into requests", &|value| {
            value["sites"] = json!(["api.example.com"]);
            value["slots"] = json!(["header:authorization"]);
        }),
        changed("refused: every host with a place of a request", &|value| {
            value["slots"] = json!(["path"])
        }),
        changed("refused: an id of 15 bytes", &|value| {
            value["id"] = json!(b64u(&[1u8; 15]))
        }),
        changed("refused: a name that is no name", &|value| {
            value["name"] = json!("resident number")
        }),
        changed("refused: no value", &|value| value["value"] = json!("")),
        changed("refused: a value with a line break", &|value| {
            value["value"] = json!("900101\n1234567")
        }),
        changed("refused: a value of 1,025 bytes", &|value| {
            value["value"] = json!("9".repeat(1_025))
        }),
    ];
    let mut held = stated.clone();
    held["deposited_ms"] = json!(TIME_MS - 60_000);
    assert!(HeldOneTime::from_value(&held).is_ok());
    json!({ "cases": cases, "transferred": held })
}

/// The whole file.
fn vectors() -> Value {
    json!({
        "v": VERSION,
        "description": "Test vectors of the credential enclave: the inputs and the expected outputs of what more than one component computes. Written by `cargo run -p credential-enclave-protocol --bin vectors` from fixed inputs. Byte values are base64url without padding, and hashes and identifiers the formats write in hexadecimal are lower-case hexadecimal. A key that ends with `_text` holds bytes as UTF-8 text: the bytes that are signed, hashed or encrypted are the UTF-8 bytes of that text. An `hpke_seed` is the input keying material of the HPKE ephemeral key pair: the pair is DeriveKeyPair(hpke_seed) of RFC 9180 section 7.1.3, so a sealing with that seed gives the `enc` and the `ct` of the case. A case that is refused states the failure code as `code`. The cases under `verification` hold signatures that are made with random bytes: they are read from protocol/tests/fixtures/verification-cases.json, and their verdicts are computed when this file is written. Every other value is derived from a label and is the same on every run.",
        "encoding": encoding_section(),
        "keys": keys_section(),
        "record": record_section(),
        "binding": binding_section(),
        "assign": assign_section(),
        "log": log_section(),
        "current_setting": current_setting_section(),
        "command": command_section(),
        "reply": reply_section(),
        "list": list_section(),
        "transfer": transfer_section(),
        "statement": statement_section(),
        "registration": registration_section(),
        "operator_approval": operator_approval_section(),
        "verification": verification_section(),
        "vault_secret": vault_secret_section(),
        "vault_reach": vault_reach_section(),
        "vault_release": vault_release_section(),
        "vault_totp": vault_totp_section(),
        "vault_request": vault_request_section(),
        "vault_send": vault_send_section(),
        "one_time": one_time_section(),
    })
}

fn main() -> ExitCode {
    let mut written = serde_json::to_string_pretty(&vectors()).expect("the vectors are JSON");
    written.push('\n');
    let path = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/vectors.json"));
    match std::env::args().nth(1).as_deref() {
        None => match std::fs::write(&path, written) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}: {error}", path.display());
                ExitCode::FAILURE
            }
        },
        Some("--stdout") => {
            print!("{written}");
            ExitCode::SUCCESS
        }
        Some("--check") => match std::fs::read_to_string(&path) {
            Ok(committed) if committed == written => ExitCode::SUCCESS,
            Ok(_) => {
                eprintln!(
                    "{} is not the output of this binary: run it without an argument and commit the file",
                    path.display()
                );
                ExitCode::FAILURE
            }
            Err(error) => {
                eprintln!("{}: {error}", path.display());
                ExitCode::FAILURE
            }
        },
        Some(other) => {
            eprintln!("unknown argument {other}: expected --check, --stdout or no argument");
            ExitCode::FAILURE
        }
    }
}
