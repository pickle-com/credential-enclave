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
//! envelope = JSON {"v":4,"from":"<giving node>","to":"<receiving node>","enc":b64u,"ct":b64u,"kem":"mlkem768-x25519"}
//!            hybrid HPKE seal: recipient = the hybrid sealing public key of the receiving node,
//!                       the same info, aad and plaintext
//! ```
//!
//! `one_time` is the list of the one-time values that belong to the delegation
//! ([`HeldOneTime`]), empty when there is none.
//!
//! A transfer takes place between two nodes that verified each other
//! ([`crate::verification::verify_node`]): the giving node seals to the receiving node it
//! verified, and the receiving node verifies the signature with the signing key of the binding
//! of the giving node. The operator domain carries the envelope. The giving node writes the
//! deadline and the period of a delegation as they are, so a transfer does not move a
//! deadline.
//!
//! The envelope without `kem` is the classical seal, to the sealing key of the binding of the
//! receiving node. The envelope with `kem` is the hybrid seal ([`crate::seal`]), to the hybrid
//! sealing key of the receiving node. The giving node makes the hybrid envelope for a
//! receiving node whose binding states a hybrid sealing key, and the classical envelope for
//! every other one. A node opens both.
//!
//! Inside a hybrid envelope, and inside no other, a delegation whose giving node holds a log
//! sealer ([`LogSealer`]) carries it behind `one_time`:
//!
//! ```text
//! "log_sender":{"enc":b64u(1,120 bytes),"secret":b64u(the 32 bytes of body_secret)}
//! ```
//!
//! The receiving node goes on sealing the contents of the records of that key with it. A
//! classical envelope does not carry it: a value that opens contents sealed with the hybrid
//! seal does not travel under the classical one. A node that takes a delegation without a log
//! sealer writes the classical content until a command of the device gives it a hybrid log
//! public key.

use serde_json::Value;
use zeroize::Zeroizing;

use crate::binding::Binding;
use crate::encoding::{b64u, b64u_decode, b64u_decode_array, to_json, verify_detached, wipe_json};
use crate::keys::NodeKeys;
use crate::log::LogSealer;
use crate::seal::{
    hpke_seal, hpke_seal_hybrid, is_usable_seal_key, HYBRID_ENC_BYTES, HYBRID_ESEED_BYTES,
    HYBRID_KEM,
};
use crate::secret::Secret;
use crate::vault::HeldOneTime;
use crate::verification::VerifiedNode;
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
    /// The log sealer of the delegation, when the giving node holds one. A hybrid envelope
    /// carries it (`log_sender`), and a classical envelope does not.
    pub log_sealer: Option<LogSealer>,
}

/// The HPKE AAD of a transfer: `UTF-8(from + "\n" + to)`.
fn transfer_aad(from: &str, to: &str) -> Vec<u8> {
    format!("{from}\n{to}").into_bytes()
}

/// The payload of a transfer. It holds user keys, so it is a secret: it leaves a node inside
/// the seal of [`seal_transfer`] only. The payload of a hybrid envelope (`hybrid`) holds the
/// log sealers of the delegations as well.
fn transfer_payload(
    from: &str,
    to: &str,
    time_ms: u64,
    delegations: &[TransferDelegation],
    hybrid: bool,
) -> Secret<Vec<u8>> {
    let items: Vec<Value> = delegations
        .iter()
        .map(|delegation| {
            let mut item = serde_json::json!({
                "user_id": delegation.user_id,
                "sign_pk": b64u(&delegation.sign_pk),
                "log_pk": b64u(&delegation.log_pk),
                "user_key": b64u(delegation.user_key.expose_secret()),
                "deadline_ms": delegation.deadline_ms,
                "period_days": delegation.period_days,
                "one_time": delegation.one_time.iter().map(HeldOneTime::written).collect::<Vec<Value>>(),
            });
            let sealer = delegation.log_sealer.as_ref().filter(|_| hybrid);
            if let (Some(sealer), Some(object)) = (sealer, item.as_object_mut()) {
                object.insert(
                    "log_sender".to_string(),
                    serde_json::json!({
                        "enc": b64u(sealer.enc()),
                        "secret": b64u(sealer.body_secret().expose_secret()),
                    }),
                );
            }
            item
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
/// the receiving node `to`, which the giving node verified. The seal is the hybrid seal, to the
/// hybrid sealing key of `to`, when the binding of `to` states one, and the classical seal to
/// the sealing key of that binding otherwise.
///
/// `random` is 64 fresh random bytes: the randomness of the hybrid seal, and its first 32
/// bytes the input keying material of the classical seal.
///
/// User keys and log sealers leave a node by this function, inside a seal only the receiving
/// node opens. More than 1,000 delegations and a sealing key no seal can be made for are
/// `invalid_request`.
pub fn seal_transfer(
    keys: &NodeKeys,
    to: &VerifiedNode,
    time_ms: u64,
    delegations: &[TransferDelegation],
    random: &[u8; HYBRID_ESEED_BYTES],
) -> Result<Value, ProtocolError> {
    if delegations.len() > limits::TRANSFER_DELEGATIONS {
        return Err(ProtocolError::InvalidRequest);
    }
    let from = keys.node();
    let to_node = to.binding().node();
    let seal_hybrid = to.seal_hybrid();
    let payload = transfer_payload(&from, &to_node, time_ms, delegations, seal_hybrid.is_some());
    let signature = keys.sign_detached(purpose::TRANSFER, payload.expose_secret());
    let payload_text = Zeroizing::new(b64u(payload.expose_secret()));
    let signed = Secret::new(to_json(&serde_json::json!({
        "payload": payload_text.as_str(),
        "sig": b64u(&signature),
    })));
    let (info, aad) = (
        purpose::TRANSFER_SEAL.as_bytes(),
        transfer_aad(&from, &to_node),
    );
    let mut envelope = serde_json::json!({"v": VERSION, "from": from, "to": to_node});
    let (enc, ct, kem) = match seal_hybrid {
        Some(seal_hybrid) => {
            let (enc, ct) =
                hpke_seal_hybrid(seal_hybrid, info, &aad, signed.expose_secret(), random)?;
            (b64u(&enc), ct, Some(HYBRID_KEM))
        }
        None => {
            let seed = random.first_chunk::<32>().ok_or(ProtocolError::Internal)?;
            let (enc, ct) =
                hpke_seal(&to.binding().seal, info, &aad, signed.expose_secret(), seed)?;
            (b64u(&enc), ct, None)
        }
    };
    if let Some(object) = envelope.as_object_mut() {
        object.insert("enc".to_string(), Value::from(enc));
        object.insert("ct".to_string(), Value::from(b64u(&ct)));
        if let Some(kem) = kem {
            object.insert("kem".to_string(), Value::from(kem));
        }
    }
    Ok(envelope)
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
/// | `envelope.kem`, when the envelope holds that key, is `mlkem768-x25519` | `invalid_request` |
/// | `enc` and `ct` are base64url and the envelope opens with the sealing key of this node: the hybrid sealing key for an envelope with `kem`, the X25519 sealing key for one without | `open_failed` |
/// | `signed` is a JSON object with the base64url texts `payload` and `sig` | `invalid_request` |
/// | `sig` is the signature of the signing key of `from` over the payload bytes as carried | `bad_signature` |
/// | `payload.v` is 4 | `unsupported_version` |
/// | `payload.type` is `transfer`, `payload.from` and `payload.to` are those of the envelope, `time_ms` is an integer, there are at most 1,000 delegations and each has its form | `invalid_request` |
///
/// A delegation has its form when `user_id` keeps the rule of the names, `sign_pk` and
/// `user_key` are the base64url of 32 bytes, `log_pk` is the base64url of 32 bytes HPKE can
/// seal to, `deadline_ms` is an integer, `period_days` is from 1 to 30, `one_time` is a list
/// of one-time values ([`HeldOneTime::from_value`]) and, in a hybrid envelope, `log_sender`,
/// when the delegation holds that key, is an object whose `enc` is the base64url of 1,120
/// bytes and whose `secret` the base64url of 32 bytes. `log_sender` of a delegation of a
/// classical envelope is not read: such a delegation has no log sealer. Which of the
/// delegations a node takes (none whose deadline passed, none that would be the ninth of its
/// account) is the node's to judge.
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
    let hybrid = match object.get("kem") {
        None => false,
        Some(kem) if kem.as_str() == Some(HYBRID_KEM) => true,
        Some(_) => return Err(INVALID),
    };
    let enc = b64u_decode(enc).map_err(|_| ProtocolError::OpenFailed)?;
    let ct = b64u_decode(ct).map_err(|_| ProtocolError::OpenFailed)?;
    let (info, aad) = (
        purpose::TRANSFER_SEAL.as_bytes(),
        transfer_aad(&from_node, &node),
    );
    let signed = match hybrid {
        true => keys.open_hybrid(&enc, info, &aad, &ct),
        false => keys.open(&enc, info, &aad, &ct),
    }
    .map_err(|_| ProtocolError::OpenFailed)?;
    // The opened envelope holds user keys, so its parsed form is a secret as well.
    let outer =
        Secret::new(serde_json::from_slice::<Value>(signed.expose_secret()).map_err(|_| INVALID)?);
    open_signed(&from.sign, &from_node, &node, hybrid, outer.expose_secret())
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
    hybrid: bool,
    outer: &Value,
) -> Result<Vec<TransferDelegation>, ProtocolError> {
    let payload = Zeroizing::new(b64u_decode(text_of(outer, "payload")?)?);
    let signature = b64u_decode(text_of(outer, "sig")?)?;
    verify_detached(from_sign_public, purpose::TRANSFER, &payload, &signature)?;
    let mut body: Value =
        serde_json::from_slice(&payload).map_err(|_| ProtocolError::InvalidRequest)?;
    let result = read_transfer(from, to, hybrid, &body);
    wipe_json(&mut body);
    result
}

/// Reads `log_sender` of a delegation of a hybrid envelope: the log sealer of its two values.
fn read_log_sender(stated: &Value) -> Result<LogSealer, ProtocolError> {
    let enc = b64u_decode(text_of(stated, "enc")?)?;
    let enc = Box::<[u8; HYBRID_ENC_BYTES]>::try_from(enc.into_boxed_slice())
        .map_err(|_| ProtocolError::InvalidRequest)?;
    let body_secret = Secret::new(b64u_decode_array::<32>(text_of(stated, "secret")?)?);
    Ok(LogSealer::from_parts(enc, body_secret))
}

fn read_transfer(
    from: &str,
    to: &str,
    hybrid: bool,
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
        let log_sealer = match item.get("log_sender").filter(|_| hybrid) {
            None => None,
            Some(stated) => Some(read_log_sender(stated)?),
        };
        delegations.push(TransferDelegation {
            user_id: user_id.to_string(),
            sign_pk: b64u_decode_array(text_of(item, "sign_pk")?)?,
            log_pk,
            user_key: Secret::new(b64u_decode_array::<32>(text_of(item, "user_key")?)?),
            deadline_ms: number(item, "deadline_ms")?,
            period_days: period_days as u8,
            one_time,
            log_sealer,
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
    use sha2::{Digest, Sha256};

    struct Peers {
        giving: NodeKeys,
        receiving: NodeKeys,
    }

    fn peers() -> Peers {
        Peers {
            giving: NodeKeys::from_random(&[0x11; 32], &[0x22; 32], &[0x23; 32]),
            receiving: NodeKeys::from_random(&[0x33; 32], &[0x44; 32], &[0x45; 32]),
        }
    }

    fn binding(keys: &NodeKeys) -> Binding {
        let log = LogStore::new("log-store", "us-west-2", "000000000000", 4).unwrap();
        Binding::of(keys, Env::Local, Role::Reserve, &log)
    }

    /// The node of `keys` as a giving node verified it: with its hybrid sealing key.
    fn verified(keys: &NodeKeys) -> VerifiedNode {
        let material = serde_json::json!({"seal_hybrid": b64u(&keys.seal_hybrid_public())});
        VerifiedNode::from_verified_binding(binding(keys), &material).unwrap()
    }

    /// The node of `keys` when its binding states no hybrid sealing key.
    fn verified_classical(keys: &NodeKeys) -> VerifiedNode {
        let classical = Binding {
            seal_hybrid_hash: None,
            ..binding(keys)
        };
        VerifiedNode::from_verified_binding(classical, &serde_json::json!({})).unwrap()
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
                log_sealer: Some(LogSealer::new(&account.log_hybrid_pk(), &[0x57; 64]).unwrap()),
            },
            TransferDelegation {
                user_id: "user-2".to_string(),
                sign_pk: [7u8; 32],
                log_pk: AccountKeys::derive(&[0x56; 32]).log_pk(),
                user_key: Secret::new([8u8; 32]),
                deadline_ms: 5,
                period_days: 1,
                one_time: Vec::new(),
                log_sealer: None,
            },
        ]
    }

    /// The payload of an envelope, opened and verified by hand.
    fn payload_of(keys: &NodeKeys, from: &NodeKeys, envelope: &Value) -> Value {
        let enc = b64u_decode(envelope["enc"].as_str().unwrap()).unwrap();
        let ct = b64u_decode(envelope["ct"].as_str().unwrap()).unwrap();
        let (info, aad) = (
            purpose::TRANSFER_SEAL.as_bytes(),
            transfer_aad(&from.node(), &keys.node()),
        );
        let signed = match envelope.get("kem") {
            Some(_) => keys.open_hybrid(&enc, info, &aad, &ct),
            None => keys.open(&enc, info, &aad, &ct),
        }
        .unwrap();
        let outer: Value = serde_json::from_slice(signed.expose_secret()).unwrap();
        serde_json::from_slice(&b64u_decode(outer["payload"].as_str().unwrap()).unwrap()).unwrap()
    }

    #[test]
    fn a_transfer_opens_to_its_delegations_at_the_node_it_was_sealed_for() {
        let peers = peers();
        let given = delegations();
        for (to, hybrid) in [
            (verified(&peers.receiving), true),
            (verified_classical(&peers.receiving), false),
        ] {
            let envelope = seal_transfer(&peers.giving, &to, 77, &given, &[0x66; 64]).unwrap();
            assert_eq!(envelope["v"], 4);
            assert_eq!(envelope["from"], peers.giving.node());
            assert_eq!(envelope["to"], peers.receiving.node());
            let enc = b64u_decode(envelope["enc"].as_str().unwrap()).unwrap();
            match hybrid {
                true => {
                    assert_eq!(envelope["kem"], "mlkem768-x25519");
                    assert_eq!(enc.len(), 1_120);
                }
                false => {
                    assert!(envelope.get("kem").is_none());
                    assert_eq!(enc.len(), 32);
                }
            }
            let taken =
                open_transfer(&peers.receiving, &binding(&peers.giving), &envelope).unwrap();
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

            // The log sealer of a delegation travels inside the hybrid envelope only.
            let payload = payload_of(&peers.receiving, &peers.giving, &envelope);
            let item = &payload["delegations"][0];
            let carried = taken[0].log_sealer.as_ref();
            match hybrid {
                true => {
                    let sealer = given[0].log_sealer.as_ref().unwrap();
                    assert_eq!(
                        item["log_sender"],
                        serde_json::json!({
                            "enc": b64u(sealer.enc()),
                            "secret": b64u(sealer.body_secret().expose_secret()),
                        })
                    );
                    let carried = carried.unwrap();
                    assert_eq!(carried.enc(), sealer.enc());
                    assert_eq!(
                        carried.body_secret().expose_secret(),
                        sealer.body_secret().expose_secret()
                    );
                }
                false => {
                    assert!(item.get("log_sender").is_none());
                    assert!(carried.is_none());
                }
            }
            assert!(payload["delegations"][1].get("log_sender").is_none());
            assert!(taken[1].log_sealer.is_none());
        }
    }

    /// An envelope of a payload a test wrote, signed by `signer` and sealed for the receiving
    /// node under the names of the two nodes.
    fn sealed_by_hand(peers: &Peers, signer: &NodeKeys, payload: &[u8], hybrid: bool) -> Value {
        let signature = signer.sign_detached(purpose::TRANSFER, payload);
        let signed = to_json(&serde_json::json!({
            "payload": b64u(payload),
            "sig": b64u(&signature),
        }));
        let (info, aad) = (
            purpose::TRANSFER_SEAL.as_bytes(),
            transfer_aad(&peers.giving.node(), &peers.receiving.node()),
        );
        let mut envelope = serde_json::json!({
            "v": 4, "from": peers.giving.node(), "to": peers.receiving.node(),
        });
        match hybrid {
            true => {
                let (enc, ct) = hpke_seal_hybrid(
                    &peers.receiving.seal_hybrid_public(),
                    info,
                    &aad,
                    &signed,
                    &[0x66; 64],
                )
                .unwrap();
                envelope["enc"] = serde_json::json!(b64u(&enc));
                envelope["ct"] = serde_json::json!(b64u(&ct));
                envelope["kem"] = serde_json::json!(HYBRID_KEM);
            }
            false => {
                let (enc, ct) = hpke_seal(
                    &peers.receiving.seal_public(),
                    info,
                    &aad,
                    &signed,
                    &[0x66; 32],
                )
                .unwrap();
                envelope["enc"] = serde_json::json!(b64u(&enc));
                envelope["ct"] = serde_json::json!(b64u(&ct));
            }
        }
        envelope
    }

    #[test]
    fn a_transfer_is_bound_to_both_nodes() {
        let peers = peers();
        let error = |keys: &NodeKeys, from: &NodeKeys, envelope: &Value| {
            open_transfer(keys, &binding(from), envelope)
                .map(|_| ())
                .unwrap_err()
        };
        let third = NodeKeys::from_random(&[0x77; 32], &[0x88; 32], &[0x89; 32]);
        for (to, hybrid) in [
            (verified(&peers.receiving), true),
            (verified_classical(&peers.receiving), false),
        ] {
            let envelope =
                seal_transfer(&peers.giving, &to, 77, &delegations(), &[0x66; 64]).unwrap();
            // Another node than the one the envelope names.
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
            // Signed by another node and sealed under the names of the two: the seal opens,
            // the signature is not the one of the verified giving node.
            let payload = transfer_payload(
                &peers.giving.node(),
                &peers.receiving.node(),
                77,
                &delegations(),
                hybrid,
            );
            let signed_elsewhere = sealed_by_hand(&peers, &third, payload.expose_secret(), hybrid);
            assert_eq!(
                error(&peers.receiving, &peers.giving, &signed_elsewhere),
                ProtocolError::BadSignature
            );
        }
    }

    #[test]
    fn a_node_opens_the_envelope_of_either_seal_and_of_no_other_kem() {
        let peers = peers();
        let error = |envelope: &Value| {
            open_transfer(&peers.receiving, &binding(&peers.giving), envelope)
                .map(|_| ())
                .unwrap_err()
        };
        let hybrid = seal_transfer(
            &peers.giving,
            &verified(&peers.receiving),
            77,
            &delegations(),
            &[0x66; 64],
        )
        .unwrap();
        let classical = seal_transfer(
            &peers.giving,
            &verified_classical(&peers.receiving),
            77,
            &delegations(),
            &[0x66; 64],
        )
        .unwrap();
        for kem in [
            serde_json::json!("x25519"),
            serde_json::json!(""),
            serde_json::json!(null),
        ] {
            let mut other = hybrid.clone();
            other["kem"] = kem;
            assert_eq!(error(&other), ProtocolError::InvalidRequest);
        }
        // A seal under the name of the other one does not open.
        let mut unnamed = hybrid.clone();
        unnamed.as_object_mut().unwrap().remove("kem");
        assert_eq!(error(&unnamed), ProtocolError::OpenFailed);
        let mut named = classical.clone();
        named["kem"] = serde_json::json!("mlkem768-x25519");
        assert_eq!(error(&named), ProtocolError::OpenFailed);
    }

    #[test]
    fn a_log_sender_is_read_in_a_hybrid_envelope_only_and_has_its_form_there() {
        let peers = peers();
        let payload = transfer_payload(
            &peers.giving.node(),
            &peers.receiving.node(),
            77,
            &delegations(),
            true,
        );
        // The payload of a hybrid envelope under the classical seal: the sealer is not read.
        let classical = sealed_by_hand(&peers, &peers.giving, payload.expose_secret(), false);
        let taken = open_transfer(&peers.receiving, &binding(&peers.giving), &classical).unwrap();
        assert_eq!(taken.len(), 2);
        assert!(taken.iter().all(|taken| taken.log_sealer.is_none()));

        let changed = |change: fn(&mut Value), hybrid: bool| {
            let mut body: Value = serde_json::from_slice(payload.expose_secret()).unwrap();
            change(&mut body["delegations"][0]["log_sender"]);
            let envelope = sealed_by_hand(&peers, &peers.giving, &to_json(&body), hybrid);
            open_transfer(&peers.receiving, &binding(&peers.giving), &envelope).map(|_| ())
        };
        for change in [
            (|sender: &mut Value| sender["enc"] = serde_json::json!(b64u(&[1u8; 32])))
                as fn(&mut Value),
            |sender| sender["enc"] = serde_json::json!(b64u(&[1u8; 1121])),
            |sender| sender["secret"] = serde_json::json!(b64u(&[1u8; 31])),
            |sender| {
                sender.as_object_mut().unwrap().remove("secret");
            },
            |sender| *sender = serde_json::json!(null),
            |sender| *sender = serde_json::json!("sealer"),
        ] {
            assert_eq!(changed(change, true), Err(ProtocolError::InvalidRequest));
            assert_eq!(changed(change, false), Ok(()));
        }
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
                log_sealer: None,
            })
            .collect();
        let to = verified(&peers.receiving);
        assert_eq!(
            seal_transfer(&peers.giving, &to, 1, &many, &[1u8; 64]).map(|_| ()),
            Err(ProtocolError::InvalidRequest)
        );
        assert!(seal_transfer(&peers.giving, &to, 1, &many[..1_000], &[1u8; 64]).is_ok());
        // A hybrid sealing key no seal can be made for.
        let material = serde_json::json!({"seal_hybrid": b64u(&[0xffu8; 1216])});
        let unusable = Binding {
            seal_hybrid_hash: Some(Sha256::digest([0xffu8; 1216]).into()),
            ..binding(&peers.receiving)
        };
        let unusable = VerifiedNode::from_verified_binding(unusable, &material).unwrap();
        assert_eq!(
            seal_transfer(&peers.giving, &unusable, 1, &many[..1], &[1u8; 64]).map(|_| ()),
            Err(ProtocolError::InvalidRequest)
        );
    }
}
