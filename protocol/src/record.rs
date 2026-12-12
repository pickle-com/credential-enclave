//! The credential record: one credential, encrypted under a key derived from the user key and
//! bound to its own `id`, its account, its key, its kind and its provider.
//!
//! ```text
//! record = JSON {"v":1,"id":<id>,"user_id":"...","key_id":"...","custody":"enclave","kind":"...",
//!                "provider":"...","nonce":b64u(12 bytes),"ct":b64u}
//! id     = b64u(16 random bytes)                                                  (22 characters)
//! aad    = UTF-8("pickle.secure.v1.record\n1\n" + id + "\n" + user_id + "\n" + key_id + "\n"
//!                + custody + "\n" + kind + "\n" + provider)
//! ct     = ChaCha20-Poly1305(record key, nonce, aad, plaintext)   (ciphertext, then the 16-byte tag)
//! ```
//!
//! The AAD binds the `id` of the record, the id of the account, the `key_id`, the kind and the
//! provider to the ciphertext, so the operator domain cannot have a record used as the record
//! of another account or of another provider. The form is the one of the records that exist:
//! a record that was made before this structure opens with the same computation.

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::definitions::is_hidden_name;
use crate::encoding::{b64u, b64u_decode};
use crate::keys::{is_key_id, record_key};
use crate::secret::Secret;
use crate::{is_valid_name, limits, purpose, ProtocolError};

/// The value of `custody` of every record. The field is part of the AAD, so it stays as it
/// is. A node and the secure program open no record with another value and create none.
pub const CUSTODY: &str = "enclave";

/// The `provider` of every record of the vault.
pub const VAULT_PROVIDER: &str = "vault";

/// The `provider` of a record of kind `app_password`: the name of the mail service in the
/// source of the node program.
pub const MAIL_PROVIDER: &str = "naver_mail";

/// The kinds of a record. The kind is part of the AAD of a record, so a record that opens has
/// the kind it names.
///
/// | kind | provider | plaintext (UTF-8 JSON) | made by |
/// | --- | --- | --- | --- |
/// | `oauth` | the name of a provider definition that is stated in full | `{"token":{token object},"obtained_ms":n}`, with `"client_id"` for a provider whose definition has the client `dynamic` | a node, from a token response it received itself |
/// | `oauth_hidden` | the name of a hidden definition | as `oauth` | a node, from a token response it received itself under a hidden definition |
/// | `oauth_imported` | the name of a provider definition | as `oauth` | no component makes a new record of this kind. A refresh writes one again under the same kind |
/// | `app_password` | `naver_mail` | `{"username":"...","password":"..."}` | the secure program, or a node from a value the operator domain gave it |
/// | `vault_password` | `vault` | `{"value":"..."}`, with `"source":"operator"` when a node made it | the secure program, or a node from a value the operator domain gave it |
/// | `vault_totp` | `vault` | `{"value":"<the seed in base32>"}` | the secure program |
/// | `vault_card` | `vault` | `{"number":"...","cvc":"..."}` | the secure program |
/// | `vault_secret` | `vault` | the plaintext of a named secret ([`crate::vault`]) | the secure program, or a node from a value the operator domain gave it |
///
/// A record names the kind `oauth_hidden` exactly when its provider is the name of a hidden
/// definition ([`crate::definitions::is_hidden_name`]): [`Record::check_form`] refuses a
/// record that names one without the other, and [`Record::seal`] makes none. A node release
/// that does not know hidden definitions does not know the kind, so it opens no record of a
/// hidden definition, whatever definition a file it takes states under that name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Oauth,
    OauthHidden,
    OauthImported,
    AppPassword,
    VaultPassword,
    VaultTotp,
    VaultCard,
    VaultSecret,
}

impl Kind {
    /// Every kind.
    pub const ALL: [Kind; 8] = [
        Kind::Oauth,
        Kind::OauthHidden,
        Kind::OauthImported,
        Kind::AppPassword,
        Kind::VaultPassword,
        Kind::VaultTotp,
        Kind::VaultCard,
        Kind::VaultSecret,
    ];

    /// The name the record writes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::Oauth => "oauth",
            Kind::OauthHidden => "oauth_hidden",
            Kind::OauthImported => "oauth_imported",
            Kind::AppPassword => "app_password",
            Kind::VaultPassword => "vault_password",
            Kind::VaultTotp => "vault_totp",
            Kind::VaultCard => "vault_card",
            Kind::VaultSecret => "vault_secret",
        }
    }

    /// Reads a kind name. Any other string is `None`.
    pub fn parse(text: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|kind| kind.as_str() == text)
    }
}

/// A credential record as it is carried.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub v: u8,
    pub id: String,
    pub user_id: String,
    pub key_id: String,
    pub custody: String,
    pub kind: String,
    pub provider: String,
    pub nonce: String,
    pub ct: String,
}

impl Record {
    /// Reads a record from parsed JSON and makes the checks of its outside
    /// ([`Record::check_form`]). A `v` other than the integer 1 is `unsupported_version`. A
    /// missing or non-string field is `record_invalid`, and so is a `ct` of more than
    /// [`limits::RECORD_CT_CHARS`] characters: a reader makes no copy of such a record and
    /// does not open it. Keys the protocol does not define are ignored.
    pub fn from_value(value: &Value) -> Result<Record, ProtocolError> {
        let record = Record::read(value)?;
        record.check_form()?;
        Ok(record)
    }

    fn read(value: &Value) -> Result<Record, ProtocolError> {
        let object = value.as_object().ok_or(ProtocolError::RecordInvalid)?;
        if object.get("v").and_then(Value::as_u64) != Some(1) {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let ct_chars = object.get("ct").and_then(Value::as_str).map_or(0, str::len);
        if ct_chars > limits::RECORD_CT_CHARS {
            return Err(ProtocolError::RecordInvalid);
        }
        let text = |key: &str| {
            object
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or(ProtocolError::RecordInvalid)
        };
        Ok(Record {
            v: 1,
            id: text("id")?,
            user_id: text("user_id")?,
            key_id: text("key_id")?,
            custody: text("custody")?,
            kind: text("kind")?,
            provider: text("provider")?,
            nonce: text("nonce")?,
            ct: text("ct")?,
        })
    }

    /// The record as JSON: the nine keys in the order the format writes them.
    pub fn to_value(&self) -> Value {
        serde_json::json!({
            "v": self.v,
            "id": self.id,
            "user_id": self.user_id,
            "key_id": self.key_id,
            "custody": self.custody,
            "kind": self.kind,
            "provider": self.provider,
            "nonce": self.nonce,
            "ct": self.ct,
        })
    }

    /// The 16 bytes of the record `id`.
    pub fn id_bytes(&self) -> Result<[u8; 16], ProtocolError> {
        let bytes = b64u_decode(&self.id).map_err(|_| ProtocolError::RecordInvalid)?;
        <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| ProtocolError::RecordInvalid)
    }

    /// The 12 bytes of the nonce.
    fn nonce_bytes(&self) -> Result<[u8; 12], ProtocolError> {
        b64u_decode(&self.nonce)
            .ok()
            .and_then(|nonce| <[u8; 12]>::try_from(nonce).ok())
            .ok_or(ProtocolError::RecordInvalid)
    }

    /// The kind of the record, when it is one this crate knows.
    pub fn kind(&self) -> Option<Kind> {
        Kind::parse(&self.kind)
    }

    /// The checks of the outside of a record, the ones that need no key:
    ///
    /// 1. `v` is 1. Otherwise `unsupported_version`.
    /// 2. `id` is the base64url of 16 bytes, `nonce` the base64url of 12 bytes, `key_id` 16
    ///    lower-case hexadecimal characters, `custody` is `enclave`, and `user_id`, `kind` and
    ///    `provider` keep the rule of the names. The kind is `oauth_hidden` exactly when the
    ///    provider is the name of a hidden definition. Otherwise `record_invalid`.
    ///
    /// A node makes them before it looks for the delegation of the `key_id`, and compares
    /// `user_id` with the account of the call between the two.
    pub fn check_form(&self) -> Result<(), ProtocolError> {
        if self.v != 1 {
            return Err(ProtocolError::UnsupportedVersion);
        }
        self.id_bytes()?;
        self.nonce_bytes()?;
        if !is_key_id(&self.key_id)
            || self.custody != CUSTODY
            || !is_valid_name(&self.user_id)
            || !is_valid_name(&self.kind)
            || !is_valid_name(&self.provider)
            || (self.kind == Kind::OauthHidden.as_str()) != is_hidden_name(&self.provider)
            || self.ct.len() > limits::RECORD_CT_CHARS
        {
            return Err(ProtocolError::RecordInvalid);
        }
        Ok(())
    }
}

/// `aad` = `UTF-8("pickle.secure.v1.record\n1\n" + id + "\n" + user_id + "\n" + key_id + "\n" +
/// custody + "\n" + kind + "\n" + provider)`.
pub fn record_aad(
    id: &str,
    user_id: &str,
    key_id: &str,
    custody: &str,
    kind: &str,
    provider: &str,
) -> Vec<u8> {
    format!(
        "{}\n1\n{id}\n{user_id}\n{key_id}\n{custody}\n{kind}\n{provider}",
        purpose::RECORD
    )
    .into_bytes()
}

impl Record {
    /// Opens the record with the user key and returns its plaintext.
    ///
    /// Makes the checks of [`Record::check_form`] and verifies the AEAD tag. A `v` other than
    /// 1 is `unsupported_version`. Every other failure is `record_invalid`, and so is a
    /// plaintext of more than 65,536 bytes. The caller compares `user_id` with the account of
    /// the call and finds the delegation of `key_id` before it calls this function, and judges
    /// the kind after it.
    pub fn open(&self, user_key: &Secret<[u8; 32]>) -> Result<Secret<Vec<u8>>, ProtocolError> {
        self.check_form()?;
        let id = self.id_bytes()?;
        let nonce = self.nonce_bytes()?;
        let ct = b64u_decode(&self.ct).map_err(|_| ProtocolError::RecordInvalid)?;
        if ct.len() > limits::RECORD_PLAINTEXT_BYTES + 16 {
            return Err(ProtocolError::RecordInvalid);
        }
        let key = record_key(user_key.expose_secret(), &id);
        let aad = record_aad(
            &self.id,
            &self.user_id,
            &self.key_id,
            &self.custody,
            &self.kind,
            &self.provider,
        );
        let mut plaintext = ChaCha20Poly1305::new(Key::from_slice(key.as_slice()))
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| ProtocolError::RecordInvalid)?;
        Ok(Secret::new(std::mem::take(&mut *plaintext)))
    }

    /// Creates a record: `ct` = `ChaCha20-Poly1305(record key, nonce, aad, plaintext)`, the
    /// ciphertext followed by the 16-byte tag. `id` and `nonce` are fresh random bytes.
    /// Writing the same `id` again (a token refresh) uses a new nonce and keeps `id`, `kind`
    /// and `provider`.
    ///
    /// A secret leaves a node by this function as the ciphertext of a record, encrypted under
    /// a key derived from the user key. A `user_id` or a provider that breaks the rule of the
    /// names, a `key_id` of another form, a plaintext of more than 65,536 bytes, and a kind
    /// that is `oauth_hidden` without the name of a hidden definition as the provider (or the
    /// other way round) are `record_invalid`: no such record is made.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        user_key: &Secret<[u8; 32]>,
        id: &[u8; 16],
        nonce: &[u8; 12],
        user_id: &str,
        key_id: &str,
        kind: Kind,
        provider: &str,
        plaintext: &Secret<Vec<u8>>,
    ) -> Result<Record, ProtocolError> {
        if !is_valid_name(user_id)
            || !is_valid_name(provider)
            || !is_key_id(key_id)
            || (kind == Kind::OauthHidden) != is_hidden_name(provider)
            || plaintext.expose_secret().len() > limits::RECORD_PLAINTEXT_BYTES
        {
            return Err(ProtocolError::RecordInvalid);
        }
        let id_text = b64u(id);
        let key = record_key(user_key.expose_secret(), id);
        let aad = record_aad(&id_text, user_id, key_id, CUSTODY, kind.as_str(), provider);
        let ct = ChaCha20Poly1305::new(Key::from_slice(key.as_slice()))
            .encrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: plaintext.expose_secret(),
                    aad: &aad,
                },
            )
            .map_err(|_| ProtocolError::RecordInvalid)?;
        Ok(Record {
            v: 1,
            id: id_text,
            user_id: user_id.to_string(),
            key_id: key_id.to_string(),
            custody: CUSTODY.to_string(),
            kind: kind.as_str().to_string(),
            provider: provider.to_string(),
            nonce: b64u(nonce),
            ct: b64u(&ct),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::b64u_decode_array;

    // The record of the test vectors of the node release v2.3.0: a record that was made before
    // this structure opens with this computation.
    fn deployed() -> (Secret<[u8; 32]>, Record) {
        let user_key =
            b64u_decode_array::<32>("MxvlePlwYJVP6wc5oHueSG3ctjyZ1kLhTNfFYTpOHd4").unwrap();
        let record = Record::from_value(&serde_json::json!({
            "v": 1,
            "id": "ARUgUDnTSlTyTpffFFUt0w",
            "user_id": "user-7f3a",
            "key_id": "7d611cd02ac17c7e",
            "custody": "enclave",
            "kind": "vault_card",
            "provider": "vault",
            "nonce": "cHC-OgyJUj0_hgZz",
            "ct": "kbMxkDEP-omxRjATel0_o6le_lpHIyeOubFE89MSSbAQkWjgYnUV3sA6czPQ29aXiQgMt90RtpLn",
        }))
        .unwrap();
        (Secret::new(user_key), record)
    }

    #[test]
    fn a_deployed_record_opens_and_is_written_again_byte_for_byte() {
        let (user_key, record) = deployed();
        let plaintext = record.open(&user_key).unwrap();
        assert_eq!(
            plaintext.expose_secret().as_slice(),
            br#"{"number":"4242424242424242","cvc":"123"}"#
        );
        let again = Record::seal(
            &user_key,
            &record.id_bytes().unwrap(),
            &b64u_decode_array::<12>(&record.nonce).unwrap(),
            &record.user_id,
            &record.key_id,
            Kind::VaultCard,
            &record.provider,
            &plaintext,
        )
        .unwrap();
        assert_eq!(again, record);
        assert_eq!(Record::from_value(&record.to_value()).unwrap(), record);
    }

    #[test]
    fn a_record_does_not_open_as_the_record_of_another_account_kind_or_provider() {
        let (user_key, record) = deployed();
        let changes: [fn(&mut Record); 6] = [
            |record| record.id = "o8pWdCenQkuEjyKdbkEOUw".to_string(),
            |record| record.user_id = "user-0000".to_string(),
            |record| record.key_id = "0000000000000000".to_string(),
            |record| record.kind = "vault_password".to_string(),
            |record| record.provider = "other".to_string(),
            |record| record.nonce = "cHC-OgyJUj0_hgZy".to_string(),
        ];
        for change in changes {
            let mut changed = record.clone();
            change(&mut changed);
            assert_eq!(
                changed.open(&user_key).map(|_| ()),
                Err(ProtocolError::RecordInvalid)
            );
        }
        let other_key = Secret::new([9u8; 32]);
        assert_eq!(
            record.open(&other_key).map(|_| ()),
            Err(ProtocolError::RecordInvalid)
        );
    }

    #[test]
    fn the_outside_of_a_record_is_judged_without_a_key() {
        let (_, record) = deployed();
        assert_eq!(record.check_form(), Ok(()));
        let mut other_custody = record.clone();
        other_custody.custody = "operator".to_string();
        assert_eq!(
            other_custody.check_form(),
            Err(ProtocolError::RecordInvalid)
        );
        let mut other_version = record.to_value();
        other_version["v"] = serde_json::json!(2);
        assert_eq!(
            Record::from_value(&other_version),
            Err(ProtocolError::UnsupportedVersion)
        );
        let mut without_kind = record.to_value();
        without_kind.as_object_mut().unwrap().remove("kind");
        assert_eq!(
            Record::from_value(&without_kind),
            Err(ProtocolError::RecordInvalid)
        );
        for change in [
            (|record: &mut Record| record.id = "AQ".to_string()) as fn(&mut Record),
            |record| record.nonce = "AQ".to_string(),
            |record| record.key_id = "7D611CD02AC17C7E".to_string(),
            |record| record.user_id = String::new(),
            |record| record.kind = "a\nb".to_string(),
            |record| record.provider = "p".repeat(129),
        ] {
            let mut changed = record.clone();
            change(&mut changed);
            assert_eq!(changed.check_form(), Err(ProtocolError::RecordInvalid));
        }
    }

    #[test]
    fn a_plaintext_above_the_limit_is_neither_made_nor_opened() {
        let user_key = Secret::new([3u8; 32]);
        let make = |length: usize| {
            Record::seal(
                &user_key,
                &[1u8; 16],
                &[2u8; 12],
                "user-1",
                "0123456789abcdef",
                Kind::Oauth,
                "google_workspace",
                &Secret::new(vec![b'a'; length]),
            )
        };
        let longest = make(limits::RECORD_PLAINTEXT_BYTES).unwrap();
        assert_eq!(longest.ct.len(), limits::RECORD_CT_CHARS);
        assert!(longest.open(&user_key).is_ok());
        assert_eq!(
            make(limits::RECORD_PLAINTEXT_BYTES + 1).map(|_| ()),
            Err(ProtocolError::RecordInvalid)
        );
        let mut value = longest.to_value();
        value["ct"] = serde_json::json!(format!("{}A", longest.ct));
        assert_eq!(
            Record::from_value(&value),
            Err(ProtocolError::RecordInvalid)
        );
    }

    #[test]
    fn kinds_read_back() {
        for kind in Kind::ALL {
            assert_eq!(Kind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(Kind::parse("token"), None);
    }

    #[test]
    fn a_record_names_the_kind_of_a_hidden_definition_exactly_under_the_name_of_one() {
        let user_key = Secret::new([3u8; 32]);
        let hidden = format!("hidden_{}", "5a".repeat(32));
        let make = |kind: Kind, provider: &str| {
            Record::seal(
                &user_key,
                &[1u8; 16],
                &[2u8; 12],
                "user-1",
                "0123456789abcdef",
                kind,
                provider,
                &Secret::new(b"{}".to_vec()),
            )
        };
        // The kind and the name go together: a node makes no record with one of them alone.
        let record = make(Kind::OauthHidden, &hidden).unwrap();
        assert_eq!(record.kind, "oauth_hidden");
        assert!(record.open(&user_key).is_ok());
        assert!(make(Kind::Oauth, "google_workspace").is_ok());
        for (kind, provider) in [
            (Kind::Oauth, hidden.as_str()),
            (Kind::OauthImported, hidden.as_str()),
            (Kind::OauthHidden, "google_workspace"),
            (Kind::OauthHidden, "hidden_google"),
        ] {
            assert_eq!(
                make(kind, provider).map(|_| ()),
                Err(ProtocolError::RecordInvalid),
                "{} {provider}",
                kind.as_str()
            );
        }
        // And a record whose outside names one of them alone is refused before any key is
        // used: the record of a hidden definition under the kind of a definition stated in
        // full, and the other way round.
        let mut as_full = record.clone();
        as_full.kind = Kind::Oauth.as_str().to_string();
        assert_eq!(as_full.check_form(), Err(ProtocolError::RecordInvalid));
        let mut renamed = record.clone();
        renamed.provider = "google_workspace".to_string();
        assert_eq!(renamed.check_form(), Err(ProtocolError::RecordInvalid));
        let mut as_hidden = make(Kind::Oauth, "google_workspace").unwrap();
        as_hidden.kind = Kind::OauthHidden.as_str().to_string();
        assert_eq!(as_hidden.check_form(), Err(ProtocolError::RecordInvalid));
    }
}
