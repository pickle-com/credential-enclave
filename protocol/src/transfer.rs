//! The delegation transfer: a node hands delegations to another node it verified.
//!
//! ```text
//! payload  = UTF-8(JSON {"v":4,"type":"transfer","from":"<giving node>","to":"<receiving node>","time_ms":n,
//!                        "delegations":[{"user_id":"...","sign_pk":"...","log_pk":"...","user_key":"...",
//!                                        "deadline_ms":n,"period_days":n,"one_time":[...]}]})
//! signed   = UTF-8(JSON {"payload": b64u(payload),
//!                        "sig": b64u(Ed25519(signing key of the giving node, "pickle.secure.v4.transfer\n" || payload))})
//! envelope = JSON {"v":4,"from":"<giving node>","to":"<receiving node>","enc":b64u,"ct":b64u}
//!            HPKE seal: recipient = the sealing public key of the receiving node,
//!                       info = UTF-8("pickle.secure.v4.transfer"), aad = UTF-8(from + "\n" + to), plaintext = signed
//! ```
//!
//! `one_time` is the list of the one-time values that belong to the delegation
//! ([`HeldOneTime`]), empty when there is none.
//!
//! A transfer takes place between two nodes that verified each other
//! ([`crate::verification::verify_node`]): the giving node seals to the sealing key of the
//! binding of the receiving node, and the receiving node verifies the signature with the
//! signing key of the binding of the giving node. The operator domain carries the envelope.
//! The giving node writes the deadline and the period of a delegation as they are, so a
//! transfer does not move a deadline.

use serde_json::Value;
use zeroize::Zeroizing;

use crate::binding::Binding;
use crate::encoding::{b64u, b64u_decode, b64u_decode_array, to_json, verify_detached, wipe_json};
use crate::keys::NodeKeys;
use crate::seal::{hpke_seal, is_usable_seal_key};
use crate::secret::Secret;
use crate::vault::HeldOneTime;
use crate::{is_valid_name, limits, purpose, ProtocolError, VERSION};

/// One delegation inside a transfer: what a node holds of the delegation of a key.
#[derive(Debug)]
pub struct TransferDelegation {
    /// The id of the account the delegation was made for.
    pub user_id: String,
    /// The account signing public key. The `key_id` of the delegation is computed from it.
    pub sign_pk: [u8; 32],
    /// The log decryption public key.
    pub log_pk: [u8; 32],
    pub user_key: Secret<[u8; 32]>,
    /// The node time at which a node wipes the user key of the delegation.
    pub deadline_ms: u64,
    /// The delegation period the deadline was set with, in days: 1 to 30.
    pub period_days: u8,
    /// The one-time values that belong to the delegation.
    pub one_time: Vec<HeldOneTime>,
}

/// The HPKE AAD of a transfer: `UTF-8(from + "\n" + to)`.
fn transfer_aad(from: &str, to: &str) -> Vec<u8> {
    format!("{from}\n{to}").into_bytes()
}

/// The payload of a transfer. It holds user keys, so it is a secret: it leaves a node inside
/// the seal of [`seal_transfer`] only.
fn transfer_payload(
    from: &str,
    to: &str,
    time_ms: u64,
    delegations: &[TransferDelegation],
) -> Secret<Vec<u8>> {
    let items: Vec<Value> = delegations
        .iter()
        .map(|delegation| {
            serde_json::json!({
                "user_id": delegation.user_id,
                "sign_pk": b64u(&delegation.sign_pk),
                "log_pk": b64u(&delegation.log_pk),
                "user_key": b64u(delegation.user_key.expose_secret()),
                "deadline_ms": delegation.deadline_ms,
                "period_days": delegation.period_days,
                "one_time": delegation.one_time.iter().map(HeldOneTime::written).collect::<Vec<Value>>(),
            })
        })
        .collect();
    let mut body = serde_json::json!({
        "v": VERSION,
        "type": "transfer",
        "from": from,
        "to": to,
        "time_ms": time_ms,
        "delegations": items,
    });
    let payload = Secret::new(to_json(&body));
    wipe_json(&mut body);
    payload
}

/// Signs a transfer of `delegations` with the signing key of the giving node and seals it to
/// the receiving node. `to` is the binding of the receiving node, read from the verification
/// material the giving node verified. `random` is 32 fresh random bytes.
///
/// User keys leave a node by this function, inside a seal only the receiving node opens. More
/// than 1,000 delegations and a sealing key HPKE cannot seal to are `invalid_request`.
pub fn seal_transfer(
    keys: &NodeKeys,
    to: &Binding,
    time_ms: u64,
    delegations: &[TransferDelegation],
    random: &[u8; 32],
) -> Result<Value, ProtocolError> {
    if delegations.len() > limits::TRANSFER_DELEGATIONS {
        return Err(ProtocolError::InvalidRequest);
    }
    let from = keys.node();
    let to_node = to.node();
    let payload = transfer_payload(&from, &to_node, time_ms, delegations);
    let signature = keys.sign_detached(purpose::TRANSFER, payload.expose_secret());
    let payload_text = Zeroizing::new(b64u(payload.expose_secret()));
    let signed = Secret::new(to_json(&serde_json::json!({
        "payload": payload_text.as_str(),
        "sig": b64u(&signature),
    })));
    let (enc, ct) = hpke_seal(
        &to.seal,
        purpose::TRANSFER_SEAL.as_bytes(),
        &transfer_aad(&from, &to_node),
        signed.expose_secret(),
        random,
    )?;
    Ok(serde_json::json!({
        "v": VERSION,
        "from": from,
        "to": to_node,
        "enc": b64u(&enc),
        "ct": b64u(&ct),
    }))
}

/// Opens the envelope of a transfer as the receiving node and verifies the transfer inside it.
/// `from` is the binding of the giving node, read from the verification material the
/// receiving node verified. The checks, in this order:
///
/// | Check | Failure |
/// | --- | --- |
/// | the envelope is an object with the texts `from`, `to`, `enc` and `ct` | `invalid_request` |
/// | `envelope.v` is 4 | `unsupported_version` |
/// | `envelope.to` is the identifier of this node | `wrong_node` |
/// | `envelope.from` is the identifier of the node of `from` | `peer_unverified` |
/// | `enc` and `ct` are base64url and the envelope opens with the sealing key of this node | `open_failed` |
/// | `signed` is a JSON object with the base64url texts `payload` and `sig` | `invalid_request` |
/// | `sig` is the signature of the signing key of `from` over the payload bytes as carried | `bad_signature` |
/// | `payload.v` is 4 | `unsupported_version` |
/// | `payload.type` is `transfer`, `payload.from` and `payload.to` are those of the envelope, `time_ms` is an integer, there are at most 1,000 delegations and each has its form | `invalid_request` |
///
/// A delegation has its form when `user_id` keeps the rule of the names, `sign_pk` and
/// `user_key` are the base64url of 32 bytes, `log_pk` is the base64url of 32 bytes HPKE can
/// seal to, `deadline_ms` is an integer, `period_days` is from 1 to 30, and `one_time` is a
/// list of one-time values ([`HeldOneTime::from_value`]). Which of the delegations a node
/// takes (none whose deadline passed, none that would be the ninth of its account) is the
/// node's to judge.
pub fn open_transfer(
    keys: &NodeKeys,
    from: &Binding,
    envelope: &Value,
) -> Result<Vec<TransferDelegation>, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    let object = envelope.as_object().ok_or(INVALID)?;
    let text = |key: &str| object.get(key).and_then(Value::as_str).ok_or(INVALID);
    let (stated_from, stated_to, enc, ct) = (text("from")?, text("to")?, text("enc")?, text("ct")?);
    if object.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ProtocolError::UnsupportedVersion);
    }
    let node = keys.node();
    if stated_to != node {
        return Err(ProtocolError::WrongNode);
    }
    let from_node = from.node();
    if stated_from != from_node {
        return Err(ProtocolError::PeerUnverified);
    }
    let enc = b64u_decode(enc).map_err(|_| ProtocolError::OpenFailed)?;
    let ct = b64u_decode(ct).map_err(|_| ProtocolError::OpenFailed)?;
    let signed = keys
        .open(
            &enc,
            purpose::TRANSFER_SEAL.as_bytes(),
            &transfer_aad(&from_node, &node),
            &ct,
        )
        .map_err(|_| ProtocolError::OpenFailed)?;
    // The opened envelope holds user keys, so its parsed form is a secret as well.
    let outer =
        Secret::new(serde_json::from_slice::<Value>(signed.expose_secret()).map_err(|_| INVALID)?);
    open_signed(&from.sign, &from_node, &node, outer.expose_secret())
}

fn text_of<'a>(value: &'a Value, key: &str) -> Result<&'a str, ProtocolError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or(ProtocolError::InvalidRequest)
}

fn open_signed(
    from_sign_public: &[u8; 32],
    from: &str,
    to: &str,
    outer: &Value,
) -> Result<Vec<TransferDelegation>, ProtocolError> {
    let payload = Zeroizing::new(b64u_decode(text_of(outer, "payload")?)?);
    let signature = b64u_decode(text_of(outer, "sig")?)?;
    verify_detached(from_sign_public, purpose::TRANSFER, &payload, &signature)?;
    let mut body: Value =
        serde_json::from_slice(&payload).map_err(|_| ProtocolError::InvalidRequest)?;
    let result = read_transfer(from, to, &body);
    wipe_json(&mut body);
    result
}

fn read_transfer(
    from: &str,
    to: &str,
    body: &Value,
) -> Result<Vec<TransferDelegation>, ProtocolError> {
    const INVALID: ProtocolError = ProtocolError::InvalidRequest;
    if !body.is_object() {
        return Err(INVALID);
    }
    if body.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(ProtocolError::UnsupportedVersion);
    }
    if text_of(body, "type")? != "transfer"
        || text_of(body, "from")? != from
        || text_of(body, "to")? != to
    {
        return Err(INVALID);
    }
    let number = |value: &Value, key: &str| {
        value
            .get(key)
            .and_then(Value::as_u64)
            .filter(|number| *number <= limits::INTEGER_MAX)
            .ok_or(INVALID)
    };
    number(body, "time_ms")?;
    let items = body
        .get("delegations")
        .and_then(Value::as_array)
        .filter(|items| items.len() <= limits::TRANSFER_DELEGATIONS)
        .ok_or(INVALID)?;
    let mut delegations = Vec::with_capacity(items.len());
    for item in items {
        let user_id = text_of(item, "user_id")?;
        let log_pk: [u8; 32] = b64u_decode_array(text_of(item, "log_pk")?)?;
        let period_days = number(item, "period_days")?;
        if !is_valid_name(user_id)
            || !is_usable_seal_key(&log_pk)
            || !(1..=limits::PERIOD_DAYS_MAX).contains(&period_days)
        {
            return Err(INVALID);
        }
        let one_time = item
            .get("one_time")
            .and_then(Value::as_array)
            .ok_or(INVALID)?
            .iter()
            .map(HeldOneTime::from_value)
            .collect::<Result<Vec<HeldOneTime>, ProtocolError>>()?;
        delegations.push(TransferDelegation {
            user_id: user_id.to_string(),
            sign_pk: b64u_decode_array(text_of(item, "sign_pk")?)?,
            log_pk,
            user_key: Secret::new(b64u_decode_array::<32>(text_of(item, "user_key")?)?),
            deadline_ms: number(item, "deadline_ms")?,
            period_days: period_days as u8,
            one_time,
        });
    }
    Ok(delegations)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::{Env, LogStore, Role};
    use crate::keys::AccountKeys;
    use crate::vault::OneTime;

    struct Peers {
        giving: NodeKeys,
        receiving: NodeKeys,
    }

    fn peers() -> Peers {
        Peers {
            giving: NodeKeys::from_random(&[0x11; 32], &[0x22; 32]),
            receiving: NodeKeys::from_random(&[0x33; 32], &[0x44; 32]),
        }
    }

    fn binding(keys: &NodeKeys) -> Binding {
        let log = LogStore::new("log-store", "us-west-2", "000000000000", 4).unwrap();
        Binding::of(keys, Env::Local, Role::Reserve, &log)
    }

    fn delegations() -> Vec<TransferDelegation> {
        let account = AccountKeys::derive(&[0x55; 32]);
        let one_time = OneTime::from_value(&serde_json::json!({
            "id": b64u(&[9u8; 16]), "name": "ONE", "sites": ["shop.example"],
            "slots": ["field"], "value": "one-time-value",
        }))
        .unwrap();
        vec![
            TransferDelegation {
                user_id: "user-1".to_string(),
                sign_pk: account.sign_pk(),
                log_pk: account.log_pk(),
                user_key: account.user_key(),
                deadline_ms: 1_800_000_000_000,
                period_days: 30,
                one_time: vec![HeldOneTime {
                    one_time,
                    deposited_ms: 1_799_999_000_000,
                }],
            },
            TransferDelegation {
                user_id: "user-2".to_string(),
                sign_pk: [7u8; 32],
                log_pk: AccountKeys::derive(&[0x56; 32]).log_pk(),
                user_key: Secret::new([8u8; 32]),
                deadline_ms: 5,
                period_days: 1,
                one_time: Vec::new(),
            },
        ]
    }

    #[test]
    fn a_transfer_opens_to_its_delegations_at_the_node_it_was_sealed_for() {
        let peers = peers();
        let given = delegations();
        let envelope = seal_transfer(
            &peers.giving,
            &binding(&peers.receiving),
            77,
            &given,
            &[0x66; 32],
        )
        .unwrap();
        assert_eq!(envelope["v"], 4);
        assert_eq!(envelope["from"], peers.giving.node());
        assert_eq!(envelope["to"], peers.receiving.node());
        let taken = open_transfer(&peers.receiving, &binding(&peers.giving), &envelope).unwrap();
        assert_eq!(taken.len(), 2);
        for (taken, given) in taken.iter().zip(&given) {
            assert_eq!(taken.user_id, given.user_id);
            assert_eq!(taken.sign_pk, given.sign_pk);
            assert_eq!(taken.log_pk, given.log_pk);
            assert_eq!(
                taken.user_key.expose_secret(),
                given.user_key.expose_secret()
            );
            assert_eq!(taken.deadline_ms, given.deadline_ms);
            assert_eq!(taken.period_days, given.period_days);
            assert_eq!(taken.one_time.len(), given.one_time.len());
        }
        let held = &taken[0].one_time[0];
        assert_eq!(held.deposited_ms, 1_799_999_000_000);
        assert_eq!(held.one_time.name, "ONE");
        assert_eq!(held.one_time.value.expose_secret(), "one-time-value");
    }

    #[test]
    fn a_transfer_is_bound_to_both_nodes() {
        let peers = peers();
        let envelope = seal_transfer(
            &peers.giving,
            &binding(&peers.receiving),
            77,
            &delegations(),
            &[0x66; 32],
        )
        .unwrap();
        let error = |keys: &NodeKeys, from: &NodeKeys, envelope: &Value| {
            open_transfer(keys, &binding(from), envelope)
                .map(|_| ())
                .unwrap_err()
        };
        // Another node than the one the envelope names.
        let third = NodeKeys::from_random(&[0x77; 32], &[0x88; 32]);
        assert_eq!(
            error(&third, &peers.giving, &envelope),
            ProtocolError::WrongNode
        );
        // A giving node the receiving node did not verify.
        assert_eq!(
            error(&peers.receiving, &third, &envelope),
            ProtocolError::PeerUnverified
        );
        let mut other_version = envelope.clone();
        other_version["v"] = serde_json::json!(1);
        assert_eq!(
            error(&peers.receiving, &peers.giving, &other_version),
            ProtocolError::UnsupportedVersion
        );
        let mut other_ct = envelope.clone();
        other_ct["ct"] = serde_json::json!(b64u(&[0u8; 80]));
        assert_eq!(
            error(&peers.receiving, &peers.giving, &other_ct),
            ProtocolError::OpenFailed
        );
        // Signed by another node and sealed under the names of the two: the seal opens, the
        // signature is not the one of the verified giving node.
        let signed_elsewhere = {
            let payload = transfer_payload(
                &peers.giving.node(),
                &peers.receiving.node(),
                77,
                &delegations(),
            );
            let signature = third.sign_detached(purpose::TRANSFER, payload.expose_secret());
            let signed = to_json(&serde_json::json!({
                "payload": b64u(payload.expose_secret()),
                "sig": b64u(&signature),
            }));
            let (enc, ct) = hpke_seal(
                &peers.receiving.seal_public(),
                purpose::TRANSFER_SEAL.as_bytes(),
                &transfer_aad(&peers.giving.node(), &peers.receiving.node()),
                &signed,
                &[0x66; 32],
            )
            .unwrap();
            serde_json::json!({
                "v": 4, "from": peers.giving.node(), "to": peers.receiving.node(),
                "enc": b64u(&enc), "ct": b64u(&ct),
            })
        };
        assert_eq!(
            error(&peers.receiving, &peers.giving, &signed_elsewhere),
            ProtocolError::BadSignature
        );
    }

    #[test]
    fn a_transfer_holds_at_most_1000_delegations() {
        let peers = peers();
        let many: Vec<TransferDelegation> = (0..1_001)
            .map(|index| TransferDelegation {
                user_id: format!("user-{index}"),
                sign_pk: [1u8; 32],
                log_pk: AccountKeys::derive(&[0x56; 32]).log_pk(),
                user_key: Secret::new([2u8; 32]),
                deadline_ms: 9,
                period_days: 30,
                one_time: Vec::new(),
            })
            .collect();
        assert_eq!(
            seal_transfer(
                &peers.giving,
                &binding(&peers.receiving),
                1,
                &many,
                &[1u8; 32]
            )
            .map(|_| ()),
            Err(ProtocolError::InvalidRequest)
        );
        assert!(seal_transfer(
            &peers.giving,
            &binding(&peers.receiving),
            1,
            &many[..1_000],
            &[1u8; 32]
        )
        .is_ok());
    }
}
