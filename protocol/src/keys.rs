//! The computations from the master key, `key_id` and the identifier of a node.
//!
//! ```text
//! master key MK            = 32 random bytes (the secure program makes them on the device)
//!
//! account signing seed     = HKDF(ikm = MK, salt = none, info = "pickle.secure.v1.sign", 32)
//!                            -> Ed25519 key pair, public key sign_pk
//! log decryption private   = HKDF(ikm = MK, salt = none, info = "pickle.secure.v1.log", 32)
//!                            -> X25519 private key, public key log_pk
//! hybrid log seed          = HKDF(ikm = MK, salt = none, info = "pickle.secure.v1.log-hybrid", 32)
//!                            -> X-Wing key pair, public key log_hybrid_pk         (1,216 bytes)
//! user key UK              = HKDF(ikm = MK, salt = none, info = "pickle.secure.v1.user-key", 32)
//! key_id                   = hex(the first 8 bytes of SHA-256(sign_pk))                (16 characters)
//!
//! record key               = HKDF(ikm = UK, salt = the 16 bytes of the record id,
//!                                 info = "pickle.secure.v1.record", 32)
//! log name key NK          = HKDF(ikm = UK, salt = none, info = "pickle.secure.v4.log-name", 32)
//!
//! node identifier          = b64u(node signing public key)                             (43 characters)
//! ```
//!
//! HKDF is HKDF-SHA256 (RFC 5869), and "salt = none" is the salt of length zero. The X25519
//! private key is the 32 bytes HKDF gave, as they are: the X25519 function clamps them. The
//! hybrid log seed is the private key of the KEM of the hybrid seal ([`crate::seal`]), as it
//! is.
//!
//! A node never receives the master key. It receives the user key and the two public keys
//! (`sign_pk`, `log_pk`) from the device, and the log name key in the place of the user key in
//! an `off` command. A device whose secure program makes hybrid seals sends the hybrid log
//! public key (`log_hybrid_pk`) with them. A node that received the user key computes the log
//! name key from it.

use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::encoding::{b64u, hex, is_hex, Signed};
use crate::purpose;
use crate::seal::{HybridPrivate, HYBRID_PUBLIC_BYTES};
pub use crate::secret::NodeKeys;
use crate::secret::Secret;

/// `node` = `b64u(node signing public key)`: 43 characters.
pub fn node_id(sign_public: &[u8; 32]) -> String {
    b64u(sign_public)
}

/// `key_id` = lower-case hexadecimal of the first 8 bytes of `SHA-256(sign_pk)`: 16 characters.
///
/// The `key_id` is a name of 16 characters. Where a signature is verified, and where the key
/// that began an authorization is compared with the key that completes it, the 32 bytes of
/// `sign_pk` are compared.
pub fn key_id(sign_pk: &[u8; 32]) -> String {
    let digest = Sha256::digest(sign_pk);
    hex(digest.get(..8).unwrap_or_default())
}

/// True for the form of a `key_id`: 16 lower-case hexadecimal characters.
pub fn is_key_id(text: &str) -> bool {
    is_hex(text, 16)
}

/// HKDF-SHA256 with a 32-byte output (RFC 5869). An empty `salt` is the salt of length zero.
#[expect(
    clippy::expect_used,
    reason = "HKDF-SHA256 refuses an output of more than 8,160 bytes and nothing else: the \
              output here is the 32 bytes of the array, whatever the three arguments are"
)]
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &str) -> Zeroizing<[u8; 32]> {
    let mut output = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info.as_bytes(), output.as_mut_slice())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    output
}

/// record key = `HKDF(ikm = user key, salt = the 16 bytes of the record id,
/// info = "pickle.secure.v1.record", 32)`.
pub fn record_key(user_key: &[u8; 32], record_id: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    hkdf_sha256(user_key, record_id, purpose::RECORD)
}

/// log name key = `HKDF(ikm = user key, salt = none, info = "pickle.secure.v4.log-name", 32)`:
/// the key of the tag of the names of the records of the credential log of a key.
pub fn name_key(user_key: &Secret<[u8; 32]>) -> Secret<[u8; 32]> {
    Secret::new(*hkdf_sha256(
        user_key.expose_secret(),
        &[],
        purpose::LOG_NAME,
    ))
}

/// The keys the secure program computes from one master key, on the device.
///
/// A node does not hold a value of this type: it never receives a master key. The generator of
/// the test vectors, the tests and a tool that plays the device use it.
pub struct AccountKeys {
    sign: SigningKey,
    log_private: StaticSecret,
    log_hybrid: HybridPrivate,
    user_key: Zeroizing<[u8; 32]>,
}

impl AccountKeys {
    /// The keys of the master key `master_key`.
    pub fn derive(master_key: &[u8; 32]) -> AccountKeys {
        AccountKeys {
            sign: SigningKey::from_bytes(&hkdf_sha256(master_key, &[], purpose::SIGN)),
            log_private: StaticSecret::from(*hkdf_sha256(master_key, &[], purpose::LOG)),
            log_hybrid: HybridPrivate::from_seed(&hkdf_sha256(
                master_key,
                &[],
                purpose::LOG_HYBRID,
            )),
            user_key: hkdf_sha256(master_key, &[], purpose::USER_KEY),
        }
    }

    /// The seed of the account signing key.
    pub fn sign_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.sign.to_bytes())
    }

    /// The account signing public key (Ed25519).
    pub fn sign_pk(&self) -> [u8; 32] {
        self.sign.verifying_key().to_bytes()
    }

    /// The log decryption private key (X25519).
    pub fn log_private(&self) -> &StaticSecret {
        &self.log_private
    }

    /// The log decryption public key (X25519).
    pub fn log_pk(&self) -> [u8; 32] {
        PublicKey::from(&self.log_private).to_bytes()
    }

    /// The hybrid log decryption private key (X-Wing): the key pair of the hybrid log seed.
    pub fn log_hybrid_private(&self) -> &HybridPrivate {
        &self.log_hybrid
    }

    /// The hybrid log decryption public key (X-Wing): 1,216 bytes.
    pub fn log_hybrid_pk(&self) -> [u8; HYBRID_PUBLIC_BYTES] {
        self.log_hybrid.public()
    }

    /// `key_id` of the account signing public key.
    pub fn key_id(&self) -> String {
        key_id(&self.sign_pk())
    }

    /// The user key.
    pub fn user_key(&self) -> Secret<[u8; 32]> {
        Secret::new(*self.user_key)
    }

    /// The bytes of the user key, for the command the device writes it into.
    pub fn user_key_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.user_key.clone()
    }

    /// The log name key.
    pub fn name_key(&self) -> Secret<[u8; 32]> {
        Secret::new(*self.name_key_bytes())
    }

    /// The bytes of the log name key, for the command the device writes it into.
    pub fn name_key_bytes(&self) -> Zeroizing<[u8; 32]> {
        hkdf_sha256(self.user_key.as_slice(), &[], purpose::LOG_NAME)
    }

    /// Signs `body` with the account signing key and carries it as `{body, sig}`. The signed
    /// bytes are the purpose string `context` followed by the body bytes.
    pub fn sign(&self, context: &str, body: &[u8]) -> Signed {
        crate::encoding::sign(&self.sign, context, body)
    }

    /// The Ed25519 signature of the account signing key over `context || message`.
    pub fn sign_detached(&self, context: &str, message: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer;
        let mut input = Zeroizing::new(Vec::with_capacity(context.len() + message.len()));
        input.extend_from_slice(context.as_bytes());
        input.extend_from_slice(message);
        self.sign.sign(&input).to_bytes()
    }
}

impl std::fmt::Debug for AccountKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AccountKeys(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::b64u_decode_array;

    // The master key of the test vectors of the node release v2.3.0 and the values that file
    // states for it. A master key that was made before this structure gives the same keys.
    const MASTER_KEY: &str = "7uY-kJUV44Ut3TClO8Jn3hSy_ISHLhVJdlW5ziXILgE";

    #[test]
    fn the_keys_of_a_master_key_are_those_of_the_deployed_computation() {
        let master: [u8; 32] = b64u_decode_array(MASTER_KEY).unwrap();
        let keys = AccountKeys::derive(&master);
        assert_eq!(
            b64u(keys.sign_seed().as_slice()),
            "0NssrWQ1HPV3-I9rKnvpIkfTWyxfhabWeI4L558ddJI"
        );
        assert_eq!(
            b64u(&keys.sign_pk()),
            "PLKrMQdx5_RfQcqkci7Gu8qt9sPLBUUKHv2_60wQBxI"
        );
        assert_eq!(
            b64u(&keys.log_private().to_bytes()),
            "rHFJEJz6tPlHrtzaJL3cIyrDkpecpfBDiROCuoO93y4"
        );
        assert_eq!(
            b64u(&keys.log_pk()),
            "iYLnXzJQNPfoTfIx4YKvhIS7mlkEXTSnYmrhRaFJ6kY"
        );
        assert_eq!(
            b64u(keys.user_key().expose_secret()),
            "MxvlePlwYJVP6wc5oHueSG3ctjyZ1kLhTNfFYTpOHd4"
        );
        assert_eq!(keys.key_id(), "7d611cd02ac17c7e");
        assert_eq!(
            b64u(keys.name_key().expose_secret()),
            "KcCw6llWmt0jFEUf7HrySB2PTPUgj2sJhWkvG01bcM0"
        );
        assert_eq!(
            b64u(name_key(&keys.user_key()).expose_secret()),
            b64u(keys.name_key().expose_secret())
        );
        assert!(is_key_id(&keys.key_id()));
        assert!(!is_key_id("7D611CD02AC17C7E"));
        assert!(!is_key_id("7d611cd02ac17c7"));
    }

    #[test]
    fn hkdf_matches_rfc_5869_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let mut output = [0u8; 42];
        Hkdf::<Sha256>::new(Some(&salt), &ikm)
            .expand(&(0xf0..=0xf9).collect::<Vec<u8>>(), &mut output)
            .unwrap();
        assert_eq!(
            hex(&output),
            concat!(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865"
            )
        );
    }
}
