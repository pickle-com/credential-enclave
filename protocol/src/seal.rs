//! The encryption that only its recipient opens: HPKE (RFC 9180) in base mode, one message per
//! seal, with HKDF-SHA256 (KDF id `0x0001`), ChaCha20-Poly1305 (AEAD id `0x0003`) and one of
//! two KEMs.
//!
//! | Seal | KEM | Recipient key | `enc` |
//! | --- | --- | --- | --- |
//! | classical | DHKEM(X25519, HKDF-SHA256), KEM id `0x0020` | an X25519 public key, 32 bytes | 32 bytes |
//! | hybrid | `MLKEM768-X25519` (X-Wing), KEM id `0x647a` | an X-Wing public key, 1,216 bytes | 1,120 bytes |
//!
//! The result of a seal is `enc` and `ct` (the ciphertext and the 16-byte tag behind it). Every
//! use of the seal has an `info` and an `aad` of its own: the envelope of a command, the
//! envelope of a delegation transfer, the content of a record of the credential log and a
//! vault value that is handed out. The hybrid seal of a use has the `info` and the `aad` of its
//! classical seal: the KEM id is part of every value the key schedule of HPKE derives, so the
//! two never give the same key.
//!
//! The KEM of the hybrid seal joins ML-KEM-768 (FIPS 203) and X25519: its shared secret stays
//! secret as long as one of the two does. The private key of an X-Wing key pair is its 32-byte
//! seed, used as it is: it does not pass through the key derivation of HPKE. The public key is
//! the ML-KEM-768 encapsulation key (1,184 bytes) with the X25519 public key behind it, and
//! `enc` is the ML-KEM-768 ciphertext (1,088 bytes) with the X25519 public key of the sender
//! behind it.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::{X25519HkdfSha256, XWing};
use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::ProtocolError;

/// The name of the KEM of the hybrid seal in the JSON of this protocol (`kem`).
pub const HYBRID_KEM: &str = "mlkem768-x25519";
/// The bytes of the public key of a hybrid seal.
pub const HYBRID_PUBLIC_BYTES: usize = 1216;
/// The bytes of `enc` of a hybrid seal.
pub const HYBRID_ENC_BYTES: usize = 1120;
/// The random bytes one hybrid seal takes: 32 for the encapsulation of ML-KEM-768 and, behind
/// them, the 32 of the X25519 private key of the sender.
pub const HYBRID_ESEED_BYTES: usize = 64;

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

/// A random source that yields one fixed value of `N` bytes. The HPKE sender reads the random
/// bytes of its one encapsulation in one piece: the 32 bytes the classical KEM derives its
/// ephemeral key pair from (`DeriveKeyPair(seed)` of RFC 9180 section 7.1.3), or the 64 bytes
/// of one X-Wing encapsulation.
struct SeedSource<const N: usize> {
    seed: Zeroizing<[u8; N]>,
    used: bool,
}

impl<const N: usize> SeedSource<N> {
    fn of(seed: &[u8; N]) -> SeedSource<N> {
        SeedSource {
            seed: Zeroizing::new(*seed),
            used: false,
        }
    }
}

impl<const N: usize> TryRng for SeedSource<N> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    #[expect(
        clippy::panic,
        reason = "the HPKE sender of the pinned crate reads the random bytes of its one \
                  encapsulation, `N` bytes, once; a sender that read anything else must not \
                  get bytes that are no fresh key material, and every seal of the tests and of \
                  the test vectors passes through here"
    )]
    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Infallible> {
        if self.used || destination.len() != N {
            panic!("the HPKE sender reads the random bytes of its one encapsulation exactly once");
        }
        destination.copy_from_slice(self.seed.as_slice());
        self.used = true;
        Ok(())
    }
}

impl<const N: usize> TryCryptoRng for SeedSource<N> {}

type SealKem = X25519HkdfSha256;
type SealKdf = HkdfSha256;
type SealAead = ChaCha20Poly1305;
type HybridKem = XWing;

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
    let (enc, ct) = hpke::single_shot_seal_with_rng::<SealAead, SealKdf, SealKem>(
        &OpModeS::Base,
        &recipient,
        info,
        plaintext,
        aad,
        &mut SeedSource::of(seed),
    )
    .map_err(|_| ProtocolError::InvalidRequest)?;
    Ok((enc.to_bytes().into(), ct))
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

/// The private key of a hybrid seal: an X-Wing key pair, held as the KEM holds it. Its bytes
/// are overwritten with zeros when it is dropped. It has no `Debug`, no `Clone` and no
/// serialization.
pub struct HybridPrivate(<HybridKem as Kem>::PrivateKey);

impl HybridPrivate {
    /// The key pair of `seed`. The 32 bytes are the private key of the KEM as they are.
    #[expect(
        clippy::expect_used,
        reason = "the private key of the KEM is any 32 bytes: its reading fails for another \
                  length only, and the argument has 32"
    )]
    pub fn from_seed(seed: &[u8; 32]) -> HybridPrivate {
        HybridPrivate(
            <HybridKem as Kem>::PrivateKey::from_bytes(seed)
                .expect("an X-Wing private key is any 32 bytes"),
        )
    }

    /// The public key of the pair: 1,216 bytes.
    pub fn public(&self) -> [u8; HYBRID_PUBLIC_BYTES] {
        <HybridKem as Kem>::sk_to_pk(&self.0).to_bytes().into()
    }
}

/// The recipient key of a hybrid seal, read: 1,216 bytes whose first 1,184 pass the check of an
/// ML-KEM-768 encapsulation key (FIPS 203 section 7.2). `None` for every other value.
fn hybrid_recipient(
    public_key: &[u8; HYBRID_PUBLIC_BYTES],
) -> Option<<HybridKem as Kem>::PublicKey> {
    <HybridKem as Kem>::PublicKey::from_bytes(public_key).ok()
}

/// True when a hybrid seal can be made for `public_key`: its first 1,184 bytes pass the check
/// of an ML-KEM-768 encapsulation key (FIPS 203 section 7.2), which a sender makes before it
/// encapsulates. The 32 bytes behind them are an X25519 public key, and every value is one: a
/// key the X25519 function maps to the all-zero output leaves the shared secret to ML-KEM-768.
pub fn is_usable_hybrid_key(public_key: &[u8; HYBRID_PUBLIC_BYTES]) -> bool {
    hybrid_recipient(public_key).is_some()
}

/// One encapsulation of the KEM of the hybrid seal for `recipient_public`: `enc` and the shared
/// secret of the KEM. The first 32 bytes of `eseed` are the randomness of the ML-KEM-768
/// encapsulation, the last 32 the X25519 private key of the sender.
///
/// No seal of this protocol calls this function: a seal goes through [`hpke_seal_hybrid`]. It
/// is the reference of the KEM for the test vectors. A recipient key no seal can be made for is
/// `invalid_request`.
pub fn hybrid_encapsulate(
    recipient_public: &[u8; HYBRID_PUBLIC_BYTES],
    eseed: &[u8; HYBRID_ESEED_BYTES],
) -> Result<([u8; HYBRID_ENC_BYTES], Zeroizing<[u8; 32]>), ProtocolError> {
    let recipient = hybrid_recipient(recipient_public).ok_or(ProtocolError::InvalidRequest)?;
    let (shared, enc) =
        <HybridKem as Kem>::encap_with_rng(&recipient, None, &mut SeedSource::of(eseed))
            .map_err(|_| ProtocolError::InvalidRequest)?;
    Ok((enc.to_bytes().into(), Zeroizing::new(shared.0.into())))
}

/// The shared secret of the KEM of the hybrid seal for `enc`, the inverse of
/// [`hybrid_encapsulate`]. An `enc` of another length is `open_failed`. An `enc` of the right
/// length gives a shared secret whatever its bytes: one nobody encapsulated gives a secret
/// nobody else holds.
pub fn hybrid_decapsulate(
    recipient_private: &HybridPrivate,
    enc: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ProtocolError> {
    let enc =
        <HybridKem as Kem>::EncappedKey::from_bytes(enc).map_err(|_| ProtocolError::OpenFailed)?;
    let shared = <HybridKem as Kem>::decap(&recipient_private.0, None, &enc)
        .map_err(|_| ProtocolError::OpenFailed)?;
    Ok(Zeroizing::new(shared.0.into()))
}

/// Seals one message with the hybrid KEM. Returns `enc` (1,120 bytes) and `ct` (ciphertext
/// followed by the 16-byte tag).
///
/// `eseed` is the randomness of the one encapsulation ([`hybrid_encapsulate`]). A caller
/// outside of tests and vector generation passes 64 fresh random bytes. A recipient key no
/// seal can be made for ([`is_usable_hybrid_key`]) is `invalid_request`.
pub fn hpke_seal_hybrid(
    recipient_public: &[u8; HYBRID_PUBLIC_BYTES],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    eseed: &[u8; HYBRID_ESEED_BYTES],
) -> Result<([u8; HYBRID_ENC_BYTES], Vec<u8>), ProtocolError> {
    let recipient = hybrid_recipient(recipient_public).ok_or(ProtocolError::InvalidRequest)?;
    let (enc, ct) = hpke::single_shot_seal_with_rng::<SealAead, SealKdf, HybridKem>(
        &OpModeS::Base,
        &recipient,
        info,
        plaintext,
        aad,
        &mut SeedSource::of(eseed),
    )
    .map_err(|_| ProtocolError::InvalidRequest)?;
    Ok((enc.to_bytes().into(), ct))
}

/// Opens one message, the inverse of [`hpke_seal_hybrid`]. Every failure is `open_failed`.
pub fn hpke_open_hybrid(
    recipient_private: &HybridPrivate,
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let enc =
        <HybridKem as Kem>::EncappedKey::from_bytes(enc).map_err(|_| ProtocolError::OpenFailed)?;
    hpke::single_shot_open::<SealAead, SealKdf, HybridKem>(
        &OpModeR::Base,
        &recipient_private.0,
        &enc,
        info,
        ct,
        aad,
    )
    .map(Zeroizing::new)
    .map_err(|_| ProtocolError::OpenFailed)
}

/// Sets up the sender of a hybrid seal for `recipient_public` that seals no message, and
/// returns `enc` and the 32 bytes the sender exports under `exporter_context`
/// (`Context.Export` of RFC 9180 section 5.3). The receiver of `enc` exports the same bytes
/// ([`hpke_receiver_export_hybrid`]).
///
/// `eseed` is the randomness of the one encapsulation, as in [`hpke_seal_hybrid`]. A recipient
/// key no seal can be made for is `invalid_request`.
pub fn hpke_sender_export_hybrid(
    recipient_public: &[u8; HYBRID_PUBLIC_BYTES],
    info: &[u8],
    exporter_context: &[u8],
    eseed: &[u8; HYBRID_ESEED_BYTES],
) -> Result<([u8; HYBRID_ENC_BYTES], Zeroizing<[u8; 32]>), ProtocolError> {
    let recipient = hybrid_recipient(recipient_public).ok_or(ProtocolError::InvalidRequest)?;
    let (enc, sender) = hpke::setup_sender_with_rng::<SealAead, SealKdf, HybridKem>(
        &OpModeS::Base,
        &recipient,
        info,
        &mut SeedSource::of(eseed),
    )
    .map_err(|_| ProtocolError::InvalidRequest)?;
    let mut exported = Zeroizing::new([0u8; 32]);
    sender
        .export(exporter_context, exported.as_mut_slice())
        .map_err(|_| ProtocolError::InvalidRequest)?;
    Ok((enc.to_bytes().into(), exported))
}

/// The 32 bytes the receiver of `enc` exports under `exporter_context`, the inverse of
/// [`hpke_sender_export_hybrid`]. An `enc` of another length is `open_failed`. No tag is
/// checked here: an `enc` nobody made for this key gives bytes nobody else holds.
pub fn hpke_receiver_export_hybrid(
    recipient_private: &HybridPrivate,
    enc: &[u8],
    info: &[u8],
    exporter_context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, ProtocolError> {
    let enc =
        <HybridKem as Kem>::EncappedKey::from_bytes(enc).map_err(|_| ProtocolError::OpenFailed)?;
    let receiver = hpke::setup_receiver::<SealAead, SealKdf, HybridKem>(
        &OpModeR::Base,
        &recipient_private.0,
        &enc,
        info,
    )
    .map_err(|_| ProtocolError::OpenFailed)?;
    let mut exported = Zeroizing::new([0u8; 32]);
    receiver
        .export(exporter_context, exported.as_mut_slice())
        .map_err(|_| ProtocolError::OpenFailed)?;
    Ok(exported)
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

        // The crate writes a private key out clamped (RFC 9180 section 7.1.2): the private key
        // of the RFC, whose bytes the X25519 function clamps to these.
        let mut sk_r_clamped = sk_r;
        sk_r_clamped[0] &= 0xf8;
        sk_r_clamped[31] = (sk_r_clamped[31] & 0x7f) | 0x40;
        let (derived_private, derived_public) = <SealKem as Kem>::derive_keypair(&ikm_r);
        assert_eq!(
            derived_private.to_bytes().as_slice(),
            sk_r_clamped.as_slice()
        );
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
    fn the_kem_of_the_hybrid_seal_matches_the_first_test_vector_of_x_wing() {
        // The first test vector of the X-Wing specification
        // (draft-connolly-cfrg-xwing-kem, `spec/test-vectors.json`). Its public key (1,216
        // bytes) and its ciphertext (1,120 bytes) are compared by their SHA-256.
        use sha2::{Digest, Sha256};
        let seed =
            hex_decode::<32>("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
                .unwrap();
        let eseed: [u8; 64] = bytes(concat!(
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2",
            "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2"
        ))
        .try_into()
        .unwrap();
        let shared =
            hex_decode::<32>("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384")
                .unwrap();
        let sha256 = |bytes: &[u8]| crate::encoding::hex(&Sha256::digest(bytes));

        let private = HybridPrivate::from_seed(&seed);
        let public = private.public();
        assert_eq!(
            sha256(&public),
            "2e816deebcd76c5c80d0cd2d174478871658e8e2ff42bc9d4a6e486372e856bb"
        );
        let (enc, encapsulated) = hybrid_encapsulate(&public, &eseed).unwrap();
        assert_eq!(
            sha256(&enc),
            "17cd532d657e44c897ca6583e548a5424fc70bf54f99515a4d2bcf99e3469f33"
        );
        assert_eq!(*encapsulated, shared);
        assert_eq!(*hybrid_decapsulate(&private, &enc).unwrap(), shared);
        assert_eq!(
            hybrid_decapsulate(&private, &enc[..1_119]).map(|_| ()),
            Err(ProtocolError::OpenFailed)
        );
    }

    #[test]
    fn a_hybrid_seal_opens_with_its_private_key_for_its_info_and_aad_only() {
        let private = HybridPrivate::from_seed(&[5u8; 32]);
        let public = private.public();
        let (enc, ct) = hpke_seal_hybrid(&public, b"info", b"aad", b"text", &[6u8; 64]).unwrap();
        // `ct` is the ciphertext and its 16-byte tag.
        assert_eq!(ct.len(), 4 + 16);
        let open = |private: &HybridPrivate, enc: &[u8], info: &[u8], aad: &[u8], ct: &[u8]| {
            hpke_open_hybrid(private, enc, info, aad, ct).map(|opened| opened.to_vec())
        };
        assert_eq!(open(&private, &enc, b"info", b"aad", &ct).unwrap(), b"text");
        // The same randomness gives the same seal.
        assert_eq!(
            hpke_seal_hybrid(&public, b"info", b"aad", b"text", &[6u8; 64]).unwrap(),
            (enc, ct.clone())
        );
        let failed = Err(ProtocolError::OpenFailed);
        let other = HybridPrivate::from_seed(&[7u8; 32]);
        assert_eq!(open(&other, &enc, b"info", b"aad", &ct), failed);
        assert_eq!(open(&private, &enc, b"other", b"aad", &ct), failed);
        assert_eq!(open(&private, &enc, b"info", b"other", &ct), failed);
        assert_eq!(open(&private, &enc[..1_119], b"info", b"aad", &ct), failed);
        assert_eq!(open(&private, &enc[..32], b"info", b"aad", &ct), failed);
        let mut changed = enc;
        changed[0] ^= 1;
        assert_eq!(open(&private, &changed, b"info", b"aad", &ct), failed);
        let mut changed = enc;
        changed[1_119] ^= 1;
        assert_eq!(open(&private, &changed, b"info", b"aad", &ct), failed);

        // What the sender exports, the receiver of `enc` exports, under the same context only.
        let (enc, exported) =
            hpke_sender_export_hybrid(&public, b"info", b"context", &[6u8; 64]).unwrap();
        let received = |private: &HybridPrivate, info: &[u8], context: &[u8]| {
            *hpke_receiver_export_hybrid(private, &enc, info, context).unwrap()
        };
        assert_eq!(received(&private, b"info", b"context"), *exported);
        assert_ne!(received(&private, b"info", b"other"), *exported);
        assert_ne!(received(&private, b"other", b"context"), *exported);
        assert_ne!(received(&other, b"info", b"context"), *exported);
        assert_eq!(
            hpke_receiver_export_hybrid(&private, &enc[..1_119], b"info", b"context").map(|_| ()),
            Err(ProtocolError::OpenFailed)
        );

        // A key whose first 1,184 bytes are no ML-KEM-768 encapsulation key.
        let unusable = [0xffu8; HYBRID_PUBLIC_BYTES];
        assert!(is_usable_hybrid_key(&public));
        assert!(!is_usable_hybrid_key(&unusable));
        assert_eq!(
            hpke_seal_hybrid(&unusable, b"info", b"aad", b"text", &[6u8; 64]).map(|_| ()),
            Err(ProtocolError::InvalidRequest)
        );
        assert_eq!(
            hpke_sender_export_hybrid(&unusable, b"info", b"context", &[6u8; 64]).map(|_| ()),
            Err(ProtocolError::InvalidRequest)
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
