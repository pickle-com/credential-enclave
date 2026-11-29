//! The encryption that only its recipient opens: HPKE (RFC 9180) in base mode, one message per
//! seal, with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305.
//!
//! The result of a seal is `enc` (32 bytes) and `ct` (the ciphertext and the 16-byte tag behind
//! it). Every use of the seal has an `info` and an `aad` of its own: the envelope of a command,
//! the envelope of a delegation transfer, the content of a record of the credential log, a
//! vault value that is handed out and the envelope a node of the send role opens.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::{CryptoRng, RngCore};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::ProtocolError;

/// True when HPKE can seal to `public_key`: the X25519 function does not map it to the all-zero
/// output. RFC 9180 section 7.1.4 requires a sender to abort on an all-zero shared secret, so a
/// node could not encrypt the content of a record for a `log_pk` that fails this check.
pub fn is_usable_seal_key(public_key: &[u8; 32]) -> bool {
    // The shared secret is all zero exactly when the point has small order, for every clamped
    // scalar. One fixed scalar decides it.
    let probe = StaticSecret::from([0x42u8; 32]);
    probe
        .diffie_hellman(&PublicKey::from(*public_key))
        .was_contributory()
}

/// The X25519 public key of a private key. The 32 bytes of the private key are used as they
/// are: the X25519 function clamps them.
pub fn seal_public(private: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*private)).to_bytes()
}

/// A random source that yields one fixed 32-byte value. The HPKE sender reads exactly 32 bytes
/// to derive its ephemeral key pair, so the ephemeral key pair becomes
/// `DeriveKeyPair(seed)` of RFC 9180 section 7.1.3.
struct SeedSource {
    seed: Zeroizing<[u8; 32]>,
    used: bool,
}

impl RngCore for SeedSource {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    #[expect(
        clippy::expect_used,
        reason = "the HPKE sender of the pinned crate reads the key material of its one \
                  ephemeral key pair, 32 bytes, once; a sender that read anything else must \
                  not get bytes that are no fresh key material, and every seal of the tests \
                  and of the test vectors passes through here"
    )]
    fn fill_bytes(&mut self, destination: &mut [u8]) {
        self.try_fill_bytes(destination)
            .expect("the HPKE sender reads its 32-byte key material exactly once");
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), hpke::rand_core::Error> {
        if self.used || destination.len() != self.seed.len() {
            return Err(hpke::rand_core::Error::from(
                core::num::NonZeroU32::new(hpke::rand_core::Error::CUSTOM_START)
                    .unwrap_or(core::num::NonZeroU32::MAX),
            ));
        }
        destination.copy_from_slice(self.seed.as_slice());
        self.used = true;
        Ok(())
    }
}

impl CryptoRng for SeedSource {}

type SealKem = X25519HkdfSha256;
type SealKdf = HkdfSha256;
type SealAead = ChaCha20Poly1305;

/// Seals one message. Returns `enc` (32 bytes) and `ct` (ciphertext followed by the 16-byte
/// tag).
///
/// `seed` is the input keying material of the ephemeral key pair: the pair is
/// `DeriveKeyPair(seed)` (RFC 9180 section 7.1.3). A caller outside of tests and vector
/// generation passes 32 fresh random bytes. A recipient key HPKE cannot seal to is
/// `invalid_request`.
pub fn hpke_seal(
    recipient_public: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    seed: &[u8; 32],
) -> Result<([u8; 32], Vec<u8>), ProtocolError> {
    let recipient = <SealKem as Kem>::PublicKey::from_bytes(recipient_public)
        .map_err(|_| ProtocolError::InvalidRequest)?;
    let mut source = SeedSource {
        seed: Zeroizing::new(*seed),
        used: false,
    };
    let (enc, ct) = hpke::single_shot_seal::<SealAead, SealKdf, SealKem, _>(
        &OpModeS::Base,
        &recipient,
        info,
        plaintext,
        aad,
        &mut source,
    )
    .map_err(|_| ProtocolError::InvalidRequest)?;
    let mut enc_bytes = [0u8; 32];
    enc_bytes.copy_from_slice(&enc.to_bytes());
    Ok((enc_bytes, ct))
}

/// Opens one message, the inverse of [`hpke_seal`]. Every failure is `open_failed`.
pub fn hpke_open(
    recipient_private: &StaticSecret,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let mut private_bytes = recipient_private.to_bytes();
    let private = <SealKem as Kem>::PrivateKey::from_bytes(&private_bytes);
    private_bytes.zeroize();
    let private = private.map_err(|_| ProtocolError::OpenFailed)?;
    let enc =
        <SealKem as Kem>::EncappedKey::from_bytes(enc).map_err(|_| ProtocolError::OpenFailed)?;
    hpke::single_shot_open::<SealAead, SealKdf, SealKem>(
        &OpModeR::Base,
        &private,
        &enc,
        info,
        ct,
        aad,
    )
    .map(Zeroizing::new)
    .map_err(|_| ProtocolError::OpenFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::hex_decode;

    fn bytes(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn hpke_matches_rfc_9180_appendix_a_2_1() {
        // RFC 9180 A.2.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, base mode.
        let array = |text: &str| hex_decode::<32>(text).unwrap();
        let ikm_e = array("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
        let pk_e = array("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a");
        let ikm_r = bytes("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df");
        let sk_r = array("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
        let pk_r = array("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a");
        let info = bytes("4f6465206f6e2061204772656369616e2055726e");
        let plaintext = bytes("4265617574792069732074727574682c20747275746820626561757479");
        let aad = bytes("436f756e742d30");
        let expected_ct = bytes(concat!(
            "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db",
            "21993c62ce81883d2dd1b51a28"
        ));

        let (derived_private, derived_public) = <SealKem as Kem>::derive_keypair(&ikm_r);
        assert_eq!(derived_private.to_bytes().as_slice(), sk_r.as_slice());
        assert_eq!(derived_public.to_bytes().as_slice(), pk_r.as_slice());
        assert_eq!(seal_public(&sk_r), pk_r);

        let (enc, ct) = hpke_seal(&pk_r, &info, &aad, &plaintext, &ikm_e).unwrap();
        assert_eq!(enc, pk_e);
        assert_eq!(ct, expected_ct);

        let opened = hpke_open(&StaticSecret::from(sk_r), &enc, &info, &aad, &ct).unwrap();
        assert_eq!(opened.as_slice(), plaintext.as_slice());
        assert_eq!(
            hpke_open(&StaticSecret::from(sk_r), &enc, &info, b"Count-1", &ct).map(|_| ()),
            Err(ProtocolError::OpenFailed)
        );
    }

    #[test]
    fn small_order_public_keys_cannot_be_sealed_to() {
        assert!(!is_usable_seal_key(&[0u8; 32]));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(!is_usable_seal_key(&one));
        let usable = seal_public(&[5u8; 32]);
        assert!(is_usable_seal_key(&usable));
        assert_eq!(
            hpke_seal(&[0u8; 32], b"info", b"aad", b"text", &[1u8; 32]).map(|_| ()),
            Err(ProtocolError::InvalidRequest)
        );
    }
}
