//! Encodings: base64url without padding, standard base64, lower-case hexadecimal, the rule a
//! JSON value is written by, the strict reading of a JSON text, the `{body, sig}` carriage of a
//! signed value and the Ed25519 signature over a purpose string and a message.

use std::fmt;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroize;

use crate::{limits, ProtocolError};

/// base64url without padding (RFC 4648 section 5).
pub fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url without padding. Padding characters, white space, characters outside the
/// alphabet and a last character with bits that belong to no byte are rejected with
/// `invalid_request`.
pub fn b64u_decode(text: &str) -> Result<Vec<u8>, ProtocolError> {
    URL_SAFE_NO_PAD
        .decode(text.as_bytes())
        .map_err(|_| ProtocolError::InvalidRequest)
}

/// Decodes base64url into an array of exactly `N` bytes.
pub fn b64u_decode_array<const N: usize>(text: &str) -> Result<[u8; N], ProtocolError> {
    let mut bytes = b64u_decode(text)?;
    let result = <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| ProtocolError::InvalidRequest);
    bytes.zeroize();
    result
}

/// Standard base64 (RFC 4648 section 4) with its padding.
pub fn base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decodes standard base64 (RFC 4648 section 4) with its padding. A character outside the
/// alphabet, white space, missing or surplus padding and bits behind the last byte are
/// refused: a text has one reading or none.
pub fn base64_decode(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text.as_bytes()).ok()
}

/// Lower-case hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        for half in [byte >> 4, byte & 0x0f] {
            text.extend(char::from_digit(u32::from(half), 16));
        }
    }
    text
}

/// Reads `N` bytes from twice as many lower-case hexadecimal characters. Upper-case digits and
/// every other text are `None`.
pub fn hex_decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != N {
        return None;
    }
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    let mut value = [0u8; N];
    for (byte, [high, low]) in value.iter_mut().zip(pairs) {
        *byte = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(value)
}

/// True for `count` lower-case hexadecimal characters.
pub fn is_hex(text: &str, count: usize) -> bool {
    text.len() == count
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Reads a JSON text strictly: the bytes are UTF-8 and one JSON value, no object names a key
/// twice, and at most 32 arrays and objects stand inside one another. Every other text is
/// `None`.
///
/// A text that could be read in more than one way is refused: readers of JSON do not agree on
/// which of two members of one name counts, so a text with such members would be another value
/// for the node than for the secure program.
pub fn read_strict_json(bytes: &[u8]) -> Option<Value> {
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    let value = Strict(0).deserialize(&mut reader).ok()?;
    reader.end().ok()?;
    Some(value)
}

/// The reader of [`read_strict_json`], with the number of arrays and objects around it.
struct Strict(usize);

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_string()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        if self.0 >= limits::JSON_DEPTH {
            return Err(A::Error::custom(
                "too many arrays and objects inside one another",
            ));
        }
        let mut values = Vec::new();
        while let Some(value) = items.next_element_seed(Strict(self.0 + 1))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut members: A) -> Result<Value, A::Error> {
        if self.0 >= limits::JSON_DEPTH {
            return Err(A::Error::custom(
                "too many arrays and objects inside one another",
            ));
        }
        let mut object = serde_json::Map::new();
        while let Some(key) = members.next_key::<String>()? {
            let value = members.next_value_seed(Strict(self.0 + 1))?;
            if object.insert(key, value).is_some() {
                return Err(A::Error::custom("an object names a key twice"));
            }
        }
        Ok(Value::Object(object))
    }
}

/// Serializes a value by the rule a JSON value of this protocol is written by: no white space,
/// keys in the order the type declares them, integers without an exponent, UTF-8 without a
/// byte order mark.
///
/// Types passed here are structs whose field order is the order the protocol writes, or
/// `serde_json::Value` built with the `preserve_order` feature.
#[expect(
    clippy::expect_used,
    reason = "the values of this protocol are JSON values and structures of strings, integers \
              and such values, with string keys: their serialization does not fail"
)]
pub fn to_json<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).expect("protocol values serialize to JSON")
}

/// Overwrites every string inside a JSON value with zeros. Used for parsed plaintexts that hold
/// keys or tokens.
pub fn wipe_json(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe_json),
        Value::Object(map) => map.iter_mut().for_each(|(_, item)| wipe_json(item)),
        _ => {}
    }
}

/// A signed JSON value as it is carried: `{"body": b64u(body bytes), "sig": b64u(signature)}`.
///
/// The signature covers the body bytes exactly as carried. A verifier checks the signature over
/// the received bytes and parses the body afterwards. It does not write the parsed body again
/// and verify over those bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    pub body: String,
    pub sig: String,
}

impl Signed {
    /// Reads a signed value from parsed JSON: an object with the strings `body` and `sig`.
    /// Every other value is `invalid_request`. Keys the protocol does not define are ignored.
    pub fn from_value(value: &Value) -> Result<Signed, ProtocolError> {
        let text = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or(ProtocolError::InvalidRequest)
        };
        Ok(Signed {
            body: text("body")?,
            sig: text("sig")?,
        })
    }
}

/// Signs `body` with Ed25519. The signed bytes are the purpose string `context` (ASCII, ends
/// with a line feed) followed by the body bytes.
pub fn sign(key: &SigningKey, context: &str, body: &[u8]) -> Signed {
    let mut message = Vec::with_capacity(context.len() + body.len());
    message.extend_from_slice(context.as_bytes());
    message.extend_from_slice(body);
    let signature = key.sign(&message);
    Signed {
        body: b64u(body),
        sig: b64u(&signature.to_bytes()),
    }
}

/// Verifies a signed value over its received body bytes and returns those bytes.
///
/// A `body` or `sig` that is not base64url is `invalid_request`. A signature that does not
/// verify, a signature of the wrong length and a public key that is not a valid Ed25519 key are
/// `bad_signature`.
pub fn verify(
    public_key: &[u8; 32],
    context: &str,
    signed: &Signed,
) -> Result<Vec<u8>, ProtocolError> {
    let body = b64u_decode(&signed.body)?;
    let signature = b64u_decode(&signed.sig)?;
    verify_detached(public_key, context, &body, &signature)?;
    Ok(body)
}

/// Verifies an Ed25519 signature over `context || message`.
pub fn verify_detached(
    public_key: &[u8; 32],
    context: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), ProtocolError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| ProtocolError::BadSignature)?;
    let signature = Signature::from_slice(signature).map_err(|_| ProtocolError::BadSignature)?;
    let mut input = Vec::with_capacity(context.len() + message.len());
    input.extend_from_slice(context.as_bytes());
    input.extend_from_slice(message);
    let result = key
        .verify_strict(&input, &signature)
        .map_err(|_| ProtocolError::BadSignature);
    input.zeroize();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::purpose;

    #[test]
    fn b64u_has_no_padding_and_uses_the_url_alphabet() {
        assert_eq!(b64u(&[0xfb, 0xff]), "-_8");
        assert_eq!(b64u(&[]), "");
        assert_eq!(b64u(&[0u8; 16]).len(), 22);
        assert_eq!(b64u(&[0u8; 32]).len(), 43);
        assert_eq!(b64u_decode("-_8").unwrap(), vec![0xfb, 0xff]);
    }

    #[test]
    fn b64u_decode_rejects_padding_other_alphabets_and_trailing_bits() {
        assert_eq!(b64u_decode("-_8="), Err(ProtocolError::InvalidRequest));
        assert_eq!(b64u_decode("+/8"), Err(ProtocolError::InvalidRequest));
        assert_eq!(b64u_decode("a b"), Err(ProtocolError::InvalidRequest));
        // "-_9" carries bits that belong to no byte: it is the encoding of no byte string.
        assert_eq!(b64u_decode("-_9"), Err(ProtocolError::InvalidRequest));
        assert_eq!(
            b64u_decode_array::<32>(&b64u(&[1u8; 31])),
            Err(ProtocolError::InvalidRequest)
        );
        assert_eq!(b64u_decode_array::<4>("AQIDBA").unwrap(), [1, 2, 3, 4]);
    }

    #[test]
    fn hexadecimal_and_standard_base64_have_one_form() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(hex_decode::<3>("00abff"), Some([0x00, 0xab, 0xff]));
        assert_eq!(hex_decode::<3>("00ABFF"), None);
        assert_eq!(hex_decode::<3>("00abf"), None);
        assert!(is_hex("0123456789abcdef", 16));
        assert!(!is_hex("0123456789abcdeF", 16));
        assert_eq!(base64_decode("AQID"), Some(vec![1, 2, 3]));
        assert_eq!(base64_decode("AQI="), Some(vec![1, 2]));
        assert_eq!(base64_decode("AQI"), None);
        assert_eq!(base64_decode("AQI=="), None);
        assert_eq!(base64_decode("AQ I="), None);
        assert_eq!(base64_decode("AQJ="), None);
        assert_eq!(base64_decode("-_8="), None);
    }

    #[test]
    fn a_json_text_is_read_in_one_way_or_not_at_all() {
        assert_eq!(
            read_strict_json(br#"{"a":[1,{"b":null}],"c":"x"}"#),
            Some(serde_json::json!({"a": [1, {"b": null}], "c": "x"}))
        );
        assert_eq!(read_strict_json(br#"{"a":1,"a":2}"#), None);
        assert_eq!(read_strict_json(br#"{"a":{"b":1,"b":1}}"#), None);
        assert_eq!(read_strict_json(br#"{"a":1} x"#), None);
        assert_eq!(read_strict_json(b"\xef\xbb\xbf{}"), None);
        assert_eq!(read_strict_json(b"{\"a\":\"\xff\"}"), None);
        let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        assert!(read_strict_json(nested(32).as_bytes()).is_some());
        assert!(read_strict_json(nested(33).as_bytes()).is_none());
    }

    #[test]
    fn json_is_compact_ordered_and_utf8() {
        #[derive(Serialize)]
        struct Sample {
            v: u8,
            name: &'static str,
            big: u64,
            flag: bool,
        }
        let bytes = to_json(&Sample {
            v: 1,
            name: "사용자/1",
            big: 1_759_190_400_000,
            flag: false,
        });
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "{\"v\":1,\"name\":\"사용자/1\",\"big\":1759190400000,\"flag\":false}"
        );
        let value = serde_json::json!({"t": "x", "b": 1, "a": 2});
        assert_eq!(
            String::from_utf8(to_json(&value)).unwrap(),
            "{\"t\":\"x\",\"b\":1,\"a\":2}"
        );
    }

    #[test]
    fn sign_and_verify_cover_context_and_received_bytes() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let public = key.verifying_key().to_bytes();
        // The body is not written by the rule on purpose: verification is over the carried
        // bytes.
        let body = b"{ \"v\" : 4 }";
        let signed = sign(&key, purpose::REPLY, body);
        assert_eq!(verify(&public, purpose::REPLY, &signed).unwrap(), body);
        assert_eq!(
            verify(&public, purpose::STATEMENT, &signed),
            Err(ProtocolError::BadSignature)
        );
        let mut tampered = signed.clone();
        tampered.body = b64u(b"{\"v\":4}");
        assert_eq!(
            verify(&public, purpose::REPLY, &tampered),
            Err(ProtocolError::BadSignature)
        );
        let other = SigningKey::from_bytes(&[8u8; 32])
            .verifying_key()
            .to_bytes();
        assert_eq!(
            verify(&other, purpose::REPLY, &signed),
            Err(ProtocolError::BadSignature)
        );
        let mut short = signed.clone();
        short.sig = b64u(&[0u8; 63]);
        assert_eq!(
            verify(&public, purpose::REPLY, &short),
            Err(ProtocolError::BadSignature)
        );
        let mut garbled = signed;
        garbled.sig = "not base64url!".to_string();
        assert_eq!(
            verify(&public, purpose::REPLY, &garbled),
            Err(ProtocolError::InvalidRequest)
        );
    }

    #[test]
    fn signature_matches_rfc_8032_test_vector() {
        // RFC 8032 section 7.1, TEST 2: one-byte message 0x72. With an empty context the
        // signed bytes are the message itself.
        let seed =
            hex_decode::<32>("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
                .unwrap();
        let key = SigningKey::from_bytes(&seed);
        assert_eq!(
            hex(&key.verifying_key().to_bytes()),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        );
        let signed = sign(&key, "", &[0x72]);
        assert_eq!(
            hex(&b64u_decode(&signed.sig).unwrap()),
            concat!(
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            )
        );
    }

    #[test]
    fn wipe_json_clears_every_string() {
        let mut value = serde_json::json!({"a": "secret", "b": ["x", {"c": "y"}], "n": 1});
        wipe_json(&mut value);
        assert_eq!(
            value,
            serde_json::json!({"a": "", "b": ["", {"c": ""}], "n": 1})
        );
    }
}
