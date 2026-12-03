//! Attestation documents: the document AWS Nitro Enclaves signs for a running enclave, and the
//! unsigned document of a development node.
//!
//! The attestation document of a node is the document its Nitro Secure Module (NSM) made once,
//! when the node finished booting, with the binding of the node as its `user_data` and without
//! a nonce and a public key. It shows that the private keys of the two public keys of the
//! binding were made inside the enclave of the measurement the document states. That does not
//! change with time, so a verifier does not ask when a document was made.
//!
//! Everything that reads an attestation document reads it here: the node program that verifies
//! another node, the public verification tool, and a node that reads the time and its own
//! measurement from the documents of its own NSM. The secure program implements the same
//! verification.
//!
//! The verification of this module does not judge whether a measurement is one of a public
//! build. That is the verification of a node ([`crate::verification::verify_node`]).

use std::fmt;
use std::time::Duration;

use rustls_pki_types::{CertificateDer, UnixTime};
use webpki::{
    anchor_from_trusted_cert, EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter,
};

use crate::binding::{Binding, Env};
use crate::encoding::{b64u, b64u_decode, to_json};
use crate::VERSION;

/// Why an attestation document was not accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttestationError {
    /// The bytes do not have the form of the document: the COSE_Sign1 structure with the ES384
    /// header and the fields of an attestation payload (steps 1 to 3), or the form of the
    /// document of a development node.
    Malformed,
    /// The certificate chain does not lead from the certificate of the document to a root
    /// certificate of the verifier at the time of the document (step 4).
    Untrusted,
    /// The signature does not verify under the key of the certificate of the document
    /// (step 5).
    Forged,
    /// PCR0, PCR1 or PCR2 is all zero: the enclave was started in debug mode (step 6).
    DebugMode,
    /// The user data of the document is not the binding of a node of the env `prod`, `dev` or
    /// `alpha` (step 7).
    Binding,
}

impl fmt::Display for AttestationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            AttestationError::Malformed => "the document does not have the expected form",
            AttestationError::Untrusted => {
                "the certificate chain of the document does not lead to a root certificate"
            }
            AttestationError::Forged => "the signature of the document does not verify",
            AttestationError::DebugMode => "the enclave of the document runs in debug mode",
            AttestationError::Binding => "the user data of the document is not a binding",
        })
    }
}

impl std::error::Error for AttestationError {}

/// What a Nitro attestation document states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NitroDocument {
    /// `module_id`: the identifier of the enclave.
    pub module_id: String,
    /// `timestamp`: the time the NSM created the document, in Unix epoch milliseconds.
    pub timestamp_ms: u64,
    /// PCR0: the measurement of the enclave image file.
    pub pcr0: [u8; 48],
    /// PCR1: the measurement of the kernel and the boot ramdisk.
    pub pcr1: [u8; 48],
    /// PCR2: the measurement of the application.
    pub pcr2: [u8; 48],
    /// `user_data`: the binding of a node. `None` when the document was requested without user
    /// data (it then holds null).
    pub user_data: Option<Vec<u8>>,
}

impl NitroDocument {
    /// PCR0, PCR1 and PCR2: the measurement.
    pub fn pcrs(&self) -> [[u8; 48]; 3] {
        [self.pcr0, self.pcr1, self.pcr2]
    }

    /// True when PCR0, PCR1 or PCR2 is all zero: the measurement of a debug-mode enclave,
    /// whose memory the parent instance can read.
    pub fn is_debug_mode(&self) -> bool {
        [&self.pcr0, &self.pcr1, &self.pcr2]
            .iter()
            .any(|pcr| pcr.iter().all(|byte| *byte == 0))
    }
}

/// What a verified attestation document of a node states: its measurement and its binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attested {
    /// PCR0, PCR1 and PCR2 of the enclave.
    pub pcrs: [[u8; 48]; 3],
    /// The binding of the node.
    pub binding: Binding,
}

/// Verifies the attestation document of a node on the platform `nitro` and returns its
/// measurement and its binding. `roots` are the root certificates of AWS Nitro Enclaves the
/// verifier holds (DER): the verification passes with one of them.
///
/// | Step | Check | Failure |
/// | --- | --- | --- |
/// | 1 | the document is CBOR: an array of four elements `[protected(bstr), unprotected(map), payload(bstr), signature(bstr)]`, with or without the tag 18. Arrays and maps are read with a definite and with an indefinite length, strings with a definite length | `Malformed` |
/// | 2 | `protected` is the CBOR map `{1: -35}` and `signature` is 96 bytes | `Malformed` |
/// | 3 | `payload` is a CBOR map with `module_id` (text), `digest` (the text `SHA384`), `timestamp` (uint, milliseconds), `pcrs` (a map from uint to byte strings of 48 bytes), `certificate` (bstr, DER), `cabundle` (an array of one byte string or more) and `user_data` (bstr) | `Malformed` |
/// | 4 | the certificate chain: the leaf is `certificate`, the intermediate certificates are the elements of `cabundle` from the second to the last, and the chain ends at a root certificate of `roots`. The first element of `cabundle` is not read. The certificates are judged at the time `timestamp`. Extended key usages, CRLs and OCSP are not looked at | `Untrusted` |
/// | 5 | the signature: the signed message is the CBOR array `["Signature1", protected, h'', payload]`, with `protected` and `payload` as the bytes the document carries. `signature` is `r` and `s`, 48 bytes each, and verifies as an ECDSA SHA-384 signature under the P-384 key of the leaf certificate | `Forged` |
/// | 6 | none of PCR0, PCR1 and PCR2 is all zero | `DebugMode` |
/// | 7 | `user_data` is a binding ([`Binding::from_bytes`]) whose env is `prod`, `dev` or `alpha` | `Binding` |
pub fn verify_nitro_document(
    document: &[u8],
    roots: &[Vec<u8>],
) -> Result<Attested, AttestationError> {
    let stated = verify_signed_document(document, roots)?;
    // 6
    if stated.is_debug_mode() {
        return Err(AttestationError::DebugMode);
    }
    // 7
    let binding = stated
        .user_data
        .as_deref()
        .and_then(Binding::from_bytes)
        .filter(|binding| binding.env != Env::Local)
        .ok_or(AttestationError::Binding)?;
    Ok(Attested {
        pcrs: stated.pcrs(),
        binding,
    })
}

/// Steps 1 to 5 of [`verify_nitro_document`]: the form of the document, its certificate chain
/// to one of `roots` and its signature.
fn verify_signed_document(
    document: &[u8],
    roots: &[Vec<u8>],
) -> Result<NitroDocument, AttestationError> {
    // 1 to 3
    let (cose, payload) = parse_nitro_document(document)?;

    // 4
    let leaf = CertificateDer::from(payload.certificate);
    let leaf = EndEntityCert::try_from(&leaf).map_err(|_| AttestationError::Untrusted)?;
    let intermediates: Vec<CertificateDer<'_>> = payload
        .cabundle
        .iter()
        .skip(1)
        .map(|certificate| CertificateDer::from(*certificate))
        .collect();
    let time = UnixTime::since_unix_epoch(Duration::from_secs(payload.timestamp_ms / 1000));
    let chained = roots.iter().any(|root_der| {
        let root = CertificateDer::from(root_der.as_slice());
        anchor_from_trusted_cert(&root).is_ok_and(|anchor| {
            leaf.verify_for_usage(
                &[webpki::ring::ECDSA_P384_SHA384],
                &[anchor],
                &intermediates,
                time,
                AnyKeyPurpose,
                None,
                None,
            )
            .is_ok()
        })
    });
    if !chained {
        return Err(AttestationError::Untrusted);
    }

    // 5
    let message = sig_structure(cose.protected, cose.payload);
    let signature = ecdsa_der(cose.signature).ok_or(AttestationError::Malformed)?;
    leaf.verify_signature(webpki::ring::ECDSA_P384_SHA384, &message, &signature)
        .map_err(|_| AttestationError::Forged)?;
    Ok(payload.document())
}

/// Reads a Nitro attestation document without verifying its certificate chain and its
/// signature: what [`verify_nitro_document`] reads in its steps 1 to 3, with the same reader,
/// except that the user data may be null.
///
/// This is for a node that reads documents it received from its own NSM (the time, its own
/// measurement). Nothing a document from anywhere else states is known before
/// [`verify_nitro_document`] accepted it.
pub fn read_unverified_nitro_document(document: &[u8]) -> Result<NitroDocument, AttestationError> {
    let (_, payload) = parse_nitro_document(document)?;
    Ok(payload.document())
}

/// The document of a development node (a node on the platform `local`) with the binding
/// `binding`: `UTF-8(JSON {"v":4,"platform":"local","binding":b64u(binding)})`. It has no
/// signature: it proves nothing, it is only read.
pub fn local_document(binding: &[u8]) -> Vec<u8> {
    to_json(&serde_json::json!({
        "v": VERSION,
        "platform": "local",
        "binding": b64u(binding),
    }))
}

/// Reads the document of a development node and returns its binding. Only a verifier that is
/// a development node itself reads a document this way.
pub fn read_local_document(document: &[u8]) -> Result<Binding, AttestationError> {
    let read = || {
        let value: serde_json::Value = serde_json::from_slice(document).ok()?;
        if value.get("v")?.as_u64()? != VERSION || value.get("platform")?.as_str()? != "local" {
            return None;
        }
        Binding::from_bytes(&b64u_decode(value.get("binding")?.as_str()?).ok()?)
    };
    read().ok_or(AttestationError::Malformed)
}

/// Steps 1 to 3: the COSE_Sign1 structure with the ES384 header and a signature of 96 bytes,
/// and the fields of its payload.
fn parse_nitro_document(
    document: &[u8],
) -> Result<(CoseSign1<'_>, NitroPayload<'_>), AttestationError> {
    let cose = CoseSign1::parse(document).map_err(|_| AttestationError::Malformed)?;
    if !is_es384_header(cose.protected) || cose.signature.len() != ECDSA_P384_SIGNATURE_BYTES {
        return Err(AttestationError::Malformed);
    }
    let payload = NitroPayload::parse(cose.payload).map_err(|_| AttestationError::Malformed)?;
    Ok((cose, payload))
}

/// The certificates of an attestation document are not TLS certificates, and the verification
/// names no extended key usage: every purpose is accepted. A malformed extension is not.
struct AnyKeyPurpose;

impl ExtendedKeyUsageValidator for AnyKeyPurpose {
    fn validate(&self, purposes: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        for purpose in purposes {
            purpose?;
        }
        Ok(())
    }
}

/// Length of an ECDSA P-384 signature as COSE carries it: `r` and `s`, 48 bytes each.
const ECDSA_P384_SIGNATURE_BYTES: usize = 96;

/// The DER form (`SEQUENCE { INTEGER r, INTEGER s }`) of a raw ECDSA P-384 signature. The
/// certificate verifier takes signatures in this form. This is a change of encoding, not a
/// computation on the values.
fn ecdsa_der(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() != ECDSA_P384_SIGNATURE_BYTES {
        return None;
    }
    let mut body = Vec::with_capacity(ECDSA_P384_SIGNATURE_BYTES + 6);
    for half in raw.chunks(ECDSA_P384_SIGNATURE_BYTES / 2) {
        // A DER integer is the shortest two's complement form: no leading zero bytes, and one
        // zero byte in front of a value whose first bit is set.
        // The digits from the first one that is not zero, or the last digit of a value of
        // zero: one digit at the least.
        let start = half
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(half.len().saturating_sub(1));
        let digits = half.get(start..)?;
        let pad = digits.first()? & 0x80 != 0;
        body.push(0x02);
        body.push(u8::try_from(digits.len() + usize::from(pad)).ok()?);
        if pad {
            body.push(0x00);
        }
        body.extend_from_slice(digits);
    }
    // Two integers of at most 49 bytes with their headers: at most 102 bytes, a short length.
    let mut der = vec![0x30, u8::try_from(body.len()).ok()?];
    der.extend_from_slice(&body);
    Some(der)
}

/// The message a COSE_Sign1 signature covers: the CBOR encoding of the array
/// `["Signature1", protected, h'', payload]`, with `protected` and `payload` as the byte
/// strings the document carries and an empty byte string as the external data.
fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(protected.len() + payload.len() + 32);
    message.push(0x84);
    message.push(0x6a);
    message.extend_from_slice(b"Signature1");
    push_bytes(&mut message, protected);
    push_bytes(&mut message, &[]);
    push_bytes(&mut message, payload);
    message
}

/// Appends a CBOR byte string with the shortest form of its length.
fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = bytes.len() as u64;
    let major = CBOR_BYTES << 5;
    if length < 24 {
        out.push(major | length as u8);
    } else if let Ok(short) = u8::try_from(length) {
        out.extend_from_slice(&[major | 24, short]);
    } else if let Ok(short) = u16::try_from(length) {
        out.push(major | 25);
        out.extend_from_slice(&short.to_be_bytes());
    } else if let Ok(short) = u32::try_from(length) {
        out.push(major | 26);
        out.extend_from_slice(&short.to_be_bytes());
    } else {
        out.push(major | 27);
        out.extend_from_slice(&length.to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

/// True when `protected` is the CBOR map `{1: -35}`: the algorithm ES384 and nothing else.
fn is_es384_header(protected: &[u8]) -> bool {
    let mut reader = CborReader::new(protected);
    let Ok(mut pairs) = reader.map() else {
        return false;
    };
    reader.has_next(&mut pairs) == Ok(true)
        && reader.head() == Ok((CBOR_UNSIGNED, 1))
        // The negative integer -35 has the argument 34.
        && reader.head() == Ok((CBOR_NEGATIVE, 34))
        && reader.has_next(&mut pairs) == Ok(false)
        && reader.is_end()
}

/// A CBOR item that is not what the reader expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Malformed;

const CBOR_UNSIGNED: u8 = 0;
const CBOR_NEGATIVE: u8 = 1;
const CBOR_BYTES: u8 = 2;
const CBOR_TEXT: u8 = 3;
const CBOR_ARRAY: u8 = 4;
const CBOR_MAP: u8 = 5;
const CBOR_TAG: u8 = 6;
/// The additional information of an initial byte that announces an indefinite length.
const CBOR_INDEFINITE: u8 = 31;
/// The byte that ends an indefinite-length array or map.
const CBOR_BREAK: u8 = 0xff;
/// The simple value null.
const CBOR_NULL: u8 = 0xf6;
const CBOR_NESTING_LIMIT: u32 = 16;

/// What is left to read of an array (items) or of a map (pairs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Items {
    /// A definite-length container: this many are left.
    Left(u64),
    /// An indefinite-length container: it ends with a break.
    UntilBreak,
}

/// Reads CBOR items. Every read is bounds-checked: the input can come from anywhere.
///
/// Arrays and maps are read in both of their forms, with a definite and with an indefinite
/// length: the Nitro Secure Module writes the payload of an attestation document as an
/// indefinite-length map (`0xbf` ... `0xff`). Indefinite-length byte and text strings do not
/// occur in attestation documents and are malformed here.
struct CborReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> CborReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        CborReader { data, position: 0 }
    }

    /// True when every byte was read.
    fn is_end(&self) -> bool {
        self.position == self.data.len()
    }

    /// The next byte, without reading it.
    fn peek(&self) -> Result<u8, Malformed> {
        self.data.get(self.position).copied().ok_or(Malformed)
    }

    fn take(&mut self, length: u64) -> Result<&'a [u8], Malformed> {
        let length = usize::try_from(length).map_err(|_| Malformed)?;
        let end = self.position.checked_add(length).ok_or(Malformed)?;
        let slice = self.data.get(self.position..end).ok_or(Malformed)?;
        self.position = end;
        Ok(slice)
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, Malformed> {
        self.take(1)?.first().copied().ok_or(Malformed)
    }

    /// Reads the head of the next item: its major type and its argument. An indefinite length
    /// is malformed here: [`CborReader::array`] and [`CborReader::map`] read the two items that
    /// may have one. A break outside of such a container is malformed as well.
    fn head(&mut self) -> Result<(u8, u64), Malformed> {
        let initial = self.byte()?;
        let major = initial >> 5;
        let argument = match initial & 0x1f {
            small @ 0..=23 => u64::from(small),
            24 => u64::from(self.byte()?),
            25 => u64::from(u16::from_be_bytes(
                self.take(2)?.try_into().map_err(|_| Malformed)?,
            )),
            26 => u64::from(u32::from_be_bytes(
                self.take(4)?.try_into().map_err(|_| Malformed)?,
            )),
            27 => u64::from_be_bytes(self.take(8)?.try_into().map_err(|_| Malformed)?),
            _ => return Err(Malformed),
        };
        Ok((major, argument))
    }

    /// Reads the head of an item of the major type `major` and returns its argument.
    fn expect(&mut self, major: u8) -> Result<u64, Malformed> {
        match self.head()? {
            (found, argument) if found == major => Ok(argument),
            _ => Err(Malformed),
        }
    }

    /// Reads a byte string.
    fn bytes(&mut self) -> Result<&'a [u8], Malformed> {
        let length = self.expect(CBOR_BYTES)?;
        self.take(length)
    }

    /// Reads a byte string, or the null that stands in the place of an absent one.
    fn bytes_or_null(&mut self) -> Result<Option<&'a [u8]>, Malformed> {
        if self.peek()? == CBOR_NULL {
            self.position += 1;
            return Ok(None);
        }
        self.bytes().map(Some)
    }

    /// Reads a text string.
    fn text(&mut self) -> Result<&'a str, Malformed> {
        let length = self.expect(CBOR_TEXT)?;
        std::str::from_utf8(self.take(length)?).map_err(|_| Malformed)
    }

    /// Reads the head of an array, of a definite or an indefinite length. Its items are read
    /// while [`CborReader::has_next`] says there is one.
    fn array(&mut self) -> Result<Items, Malformed> {
        self.container(CBOR_ARRAY)
    }

    /// Reads the head of a map, of a definite or an indefinite length. Its pairs are read
    /// while [`CborReader::has_next`] says there is one.
    fn map(&mut self) -> Result<Items, Malformed> {
        self.container(CBOR_MAP)
    }

    fn container(&mut self, major: u8) -> Result<Items, Malformed> {
        if self.peek()? == (major << 5) | CBOR_INDEFINITE {
            self.position += 1;
            return Ok(Items::UntilBreak);
        }
        Ok(Items::Left(self.expect(major)?))
    }

    /// True when the container has a further item (a map: a further pair). At the end of an
    /// indefinite-length container this reads its break.
    fn has_next(&mut self, items: &mut Items) -> Result<bool, Malformed> {
        match items {
            Items::Left(0) => Ok(false),
            Items::Left(left) => {
                *left -= 1;
                Ok(true)
            }
            Items::UntilBreak => {
                if self.peek()? == CBOR_BREAK {
                    self.position += 1;
                    return Ok(false);
                }
                Ok(true)
            }
        }
    }

    /// Like [`CborReader::has_next`], for a place where a further item must follow.
    fn item(&mut self, items: &mut Items) -> Result<(), Malformed> {
        if self.has_next(items)? {
            return Ok(());
        }
        Err(Malformed)
    }

    /// Skips one item with everything nested inside it.
    fn skip(&mut self, depth: u32) -> Result<(), Malformed> {
        if depth > CBOR_NESTING_LIMIT {
            return Err(Malformed);
        }
        match self.peek()? >> 5 {
            CBOR_ARRAY => {
                let mut items = self.array()?;
                while self.has_next(&mut items)? {
                    self.skip(depth + 1)?;
                }
            }
            CBOR_MAP => {
                let mut pairs = self.map()?;
                while self.has_next(&mut pairs)? {
                    self.skip(depth + 1)?;
                    self.skip(depth + 1)?;
                }
            }
            _ => {
                let (major, argument) = self.head()?;
                match major {
                    CBOR_BYTES | CBOR_TEXT => {
                        self.take(argument)?;
                    }
                    CBOR_TAG => self.skip(depth + 1)?,
                    // Integers, simple values and floats end with their head.
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

/// The parts of a COSE_Sign1 structure: the array
/// `[protected(bstr), unprotected(map), payload(bstr), signature(bstr)]`, with or without the
/// tag 18. `protected` and `payload` are the bytes inside their byte strings, exactly as the
/// document carries them: the signature covers these bytes and nothing re-encodes them.
struct CoseSign1<'a> {
    protected: &'a [u8],
    payload: &'a [u8],
    signature: &'a [u8],
}

impl<'a> CoseSign1<'a> {
    fn parse(document: &'a [u8]) -> Result<Self, Malformed> {
        let mut reader = CborReader::new(document);
        if reader.peek()? >> 5 == CBOR_TAG && reader.expect(CBOR_TAG)? != 18 {
            return Err(Malformed);
        }
        let mut items = reader.array()?;
        reader.item(&mut items)?;
        let protected = reader.bytes()?;
        reader.item(&mut items)?;
        let mut pairs = reader.map()?;
        while reader.has_next(&mut pairs)? {
            reader.skip(1)?;
            reader.skip(1)?;
        }
        reader.item(&mut items)?;
        let payload = reader.bytes()?;
        reader.item(&mut items)?;
        let signature = reader.bytes()?;
        if reader.has_next(&mut items)? || !reader.is_end() {
            return Err(Malformed);
        }
        Ok(CoseSign1 {
            protected,
            payload,
            signature,
        })
    }
}

/// Reads the `pcrs` map of an attestation payload (uint to a byte string of 48 bytes) and
/// returns PCR0, PCR1 and PCR2.
fn read_pcrs(reader: &mut CborReader<'_>) -> Result<[[u8; 48]; 3], Malformed> {
    let mut entries = reader.map()?;
    let mut pcrs: [Option<[u8; 48]>; 3] = [None; 3];
    while reader.has_next(&mut entries)? {
        let index = reader.expect(CBOR_UNSIGNED)?;
        let value: [u8; 48] = reader.bytes()?.try_into().map_err(|_| Malformed)?;
        if let Some(slot) = usize::try_from(index)
            .ok()
            .and_then(|index| pcrs.get_mut(index))
        {
            if slot.replace(value).is_some() {
                return Err(Malformed);
            }
        }
    }
    match pcrs {
        [Some(pcr0), Some(pcr1), Some(pcr2)] => Ok([pcr0, pcr1, pcr2]),
        _ => Err(Malformed),
    }
}

/// The fields of an attestation payload (step 3).
struct NitroPayload<'a> {
    module_id: &'a str,
    timestamp_ms: u64,
    pcrs: [[u8; 48]; 3],
    certificate: &'a [u8],
    cabundle: Vec<&'a [u8]>,
    /// `None` when the document was requested without user data: it then holds null.
    user_data: Option<&'a [u8]>,
}

impl<'a> NitroPayload<'a> {
    /// Reads the payload map. Each of `module_id` (text), `digest` (the text `SHA384`),
    /// `timestamp` (uint), `pcrs`, `certificate` (bstr), `cabundle` (an array of at least one
    /// bstr) and `user_data` (bstr or null) is present exactly once with that type. Other keys
    /// are skipped.
    fn parse(payload: &'a [u8]) -> Result<Self, Malformed> {
        let mut reader = CborReader::new(payload);
        let mut pairs = reader.map()?;
        let mut module_id = None;
        let mut digest = None;
        let mut timestamp_ms = None;
        let mut pcrs = None;
        let mut certificate = None;
        let mut cabundle = None;
        let mut user_data = None;
        fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), Malformed> {
            match slot.replace(value) {
                None => Ok(()),
                Some(_) => Err(Malformed),
            }
        }
        while reader.has_next(&mut pairs)? {
            match reader.text()? {
                "module_id" => once(&mut module_id, reader.text()?)?,
                "digest" => once(&mut digest, reader.text()?)?,
                "timestamp" => once(&mut timestamp_ms, reader.expect(CBOR_UNSIGNED)?)?,
                "pcrs" => once(&mut pcrs, read_pcrs(&mut reader)?)?,
                "certificate" => once(&mut certificate, reader.bytes()?)?,
                "cabundle" => {
                    let mut items = reader.array()?;
                    let mut certificates = Vec::new();
                    while reader.has_next(&mut items)? {
                        certificates.push(reader.bytes()?);
                    }
                    if certificates.is_empty() {
                        return Err(Malformed);
                    }
                    once(&mut cabundle, certificates)?;
                }
                "user_data" => once(&mut user_data, reader.bytes_or_null()?)?,
                _ => reader.skip(1)?,
            }
        }
        if !reader.is_end() || digest != Some("SHA384") {
            return Err(Malformed);
        }
        Ok(NitroPayload {
            module_id: module_id.ok_or(Malformed)?,
            timestamp_ms: timestamp_ms.ok_or(Malformed)?,
            pcrs: pcrs.ok_or(Malformed)?,
            certificate: certificate.ok_or(Malformed)?,
            cabundle: cabundle.ok_or(Malformed)?,
            user_data: user_data.ok_or(Malformed)?,
        })
    }

    /// What the payload states, without the certificates.
    fn document(&self) -> NitroDocument {
        let [pcr0, pcr1, pcr2] = self.pcrs;
        NitroDocument {
            module_id: self.module_id.to_string(),
            timestamp_ms: self.timestamp_ms,
            pcr0,
            pcr1,
            pcr2,
            user_data: self.user_data.map(<[u8]>::to_vec),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::{LogStore, Role};
    use crate::encoding::hex;
    use crate::keys::NodeKeys;
    use crate::testing::{nitro_document, NitroAuthority, NitroParts, DOCUMENT_TIME_MS, PCRS};

    /// A real attestation document of a production-mode enclave, issued on 2026-10-01. Its
    /// payload is an indefinite-length map (`0xbf` ... `0xff`), the form the NSM writes. Its
    /// user data is a binding of the form of that time.
    const OPERATIONAL_DOCUMENT: &[u8] =
        include_bytes!("../tests/fixtures/nitro-attestation-document-operational.cbor");
    const AWS_ROOT: &[u8] = include_bytes!("../trust/aws-nitro-enclaves-root-g1.der");
    /// A self-signed root that has nothing to do with the chain of that document.
    const UNRELATED_ROOT: &[u8] = include_bytes!("../tests/fixtures/unrelated-root.der");

    fn find(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
            .unwrap()
    }

    #[test]
    fn a_real_document_chains_to_the_aws_root_at_its_own_time() {
        let roots = vec![AWS_ROOT.to_vec()];
        let stated = verify_signed_document(OPERATIONAL_DOCUMENT, &roots).unwrap();
        assert_eq!(stated.module_id, "i-00e27c4213a488340-enc01a0f59ef3fce7ac");
        assert_eq!(stated.timestamp_ms, 1_790_827_255_513);
        assert_eq!(
            hex(&stated.pcr0),
            "904d4e19f2cece358d8c0bcfdb278573decfcc739ce320c587c59d9ee73f5db594cd0c8e73539a087138e069223d8f47"
        );
        assert!(!stated.is_debug_mode());
        assert_eq!(
            read_unverified_nitro_document(OPERATIONAL_DOCUMENT),
            Ok(stated)
        );
        // Its user data is a binding of another form: the document is the document of no node
        // of this protocol.
        assert_eq!(
            verify_nitro_document(OPERATIONAL_DOCUMENT, &roots),
            Err(AttestationError::Binding)
        );

        // The chain leads to a root of the verifier only. The document carries its own copy
        // of the AWS root, which is no ground for trust.
        assert_eq!(
            verify_signed_document(OPERATIONAL_DOCUMENT, &[UNRELATED_ROOT.to_vec()]),
            Err(AttestationError::Untrusted)
        );
        assert_eq!(
            verify_signed_document(OPERATIONAL_DOCUMENT, &[]),
            Err(AttestationError::Untrusted)
        );
        // One of several roots is enough.
        assert!(verify_signed_document(
            OPERATIONAL_DOCUMENT,
            &[UNRELATED_ROOT.to_vec(), AWS_ROOT.to_vec()]
        )
        .is_ok());

        // One changed bit in what the signature covers, and in the signature itself.
        let changed = |position: usize| {
            let mut document = OPERATIONAL_DOCUMENT.to_vec();
            document[position] ^= 1;
            verify_signed_document(&document, &roots)
        };
        let user_data = find(OPERATIONAL_DOCUMENT, b"v0.0.0-diag.local");
        assert_eq!(changed(user_data), Err(AttestationError::Forged));
        assert_eq!(
            changed(OPERATIONAL_DOCUMENT.len() - 1),
            Err(AttestationError::Forged)
        );
        // A changed certificate.
        let certificate = find(OPERATIONAL_DOCUMENT, b"kcertificate") + 12 + 3;
        assert_eq!(changed(certificate + 200), Err(AttestationError::Untrusted));

        // The chain is verified at the time of the document. A document dated a day later
        // carries a certificate that is over at that time, and the time of the verifier plays
        // no part.
        let timestamp = find(OPERATIONAL_DOCUMENT, b"itimestamp") + 10;
        let mut later = OPERATIONAL_DOCUMENT.to_vec();
        let dated = 1_790_827_255_513u64 + 86_400_000;
        later[timestamp + 1..timestamp + 9].copy_from_slice(&dated.to_be_bytes());
        assert_eq!(
            verify_signed_document(&later, &roots),
            Err(AttestationError::Untrusted)
        );

        // A cut document, a document with a byte behind it, the same document under the tag
        // 18, and no document.
        assert_eq!(
            verify_signed_document(
                &OPERATIONAL_DOCUMENT[..OPERATIONAL_DOCUMENT.len() - 1],
                &roots
            ),
            Err(AttestationError::Malformed)
        );
        let mut longer = OPERATIONAL_DOCUMENT.to_vec();
        longer.push(0);
        assert_eq!(
            verify_signed_document(&longer, &roots),
            Err(AttestationError::Malformed)
        );
        let mut tagged = vec![0xd2];
        tagged.extend_from_slice(OPERATIONAL_DOCUMENT);
        assert!(verify_signed_document(&tagged, &roots).is_ok());
        assert_eq!(
            verify_signed_document(&[], &roots),
            Err(AttestationError::Malformed)
        );
    }

    fn binding(env: Env) -> Binding {
        let keys = NodeKeys::from_random(&[0x11; 32], &[0x22; 32], &[0x23; 32]);
        let log = LogStore::new("log-store", "us-west-2", "000000000000", 4).unwrap();
        Binding::of(&keys, env, Role::Call, &log)
    }

    #[test]
    fn the_document_of_a_node_verifies_to_its_measurement_and_its_binding() {
        let authority = NitroAuthority::new();
        let roots = vec![authority.root.clone()];
        let bound = binding(Env::Prod);
        let document = nitro_document(&authority, &bound.to_bytes(), &PCRS);
        assert_eq!(
            verify_nitro_document(&document, &roots),
            Ok(Attested {
                pcrs: PCRS,
                binding: bound.clone(),
            })
        );
        // The payload as a definite-length map, and the document under the tag 18.
        let parts = NitroParts::new(&authority, &bound.to_bytes(), &PCRS);
        let mut definite = parts.clone();
        definite.indefinite = false;
        assert!(verify_nitro_document(&definite.signed_by(&authority.leaf_key), &roots).is_ok());
        let mut tagged = parts.clone();
        tagged.tagged = true;
        assert!(verify_nitro_document(&tagged.signed_by(&authority.leaf_key), &roots).is_ok());
        // Another authority of the same shape.
        let other = NitroAuthority::new();
        assert_eq!(
            verify_nitro_document(&document, std::slice::from_ref(&other.root)),
            Err(AttestationError::Untrusted)
        );
        // Signed by a key that is not the key of the certificate.
        assert_eq!(
            verify_nitro_document(&parts.signed_by(&other.leaf_key), &roots),
            Err(AttestationError::Forged)
        );
        // A document dated after the validity of its certificate.
        let dated = parts
            .clone()
            .with_timestamp(DOCUMENT_TIME_MS + 11 * 86_400_000);
        assert_eq!(
            verify_nitro_document(&dated.signed_by(&authority.leaf_key), &roots),
            Err(AttestationError::Untrusted)
        );
    }

    #[test]
    fn a_debug_mode_enclave_and_a_user_data_that_is_no_binding_are_refused() {
        let authority = NitroAuthority::new();
        let roots = vec![authority.root.clone()];
        let bound = binding(Env::Dev).to_bytes();
        for index in 0..3 {
            let mut pcrs = PCRS;
            pcrs[index] = [0; 48];
            assert_eq!(
                verify_nitro_document(&nitro_document(&authority, &bound, &pcrs), &roots),
                Err(AttestationError::DebugMode),
                "PCR{index}"
            );
        }
        // The binding of a development node inside a signed document: the env `local` is the
        // env of no enclave.
        let local = binding(Env::Local).to_bytes();
        assert_eq!(
            verify_nitro_document(&nitro_document(&authority, &local, &PCRS), &roots),
            Err(AttestationError::Binding)
        );
        assert_eq!(
            verify_nitro_document(&nitro_document(&authority, b"{}", &PCRS), &roots),
            Err(AttestationError::Binding)
        );
        let without = NitroParts::new(&authority, &bound, &PCRS).with_null_user_data();
        assert_eq!(
            verify_nitro_document(&without.signed_by(&authority.leaf_key), &roots),
            Err(AttestationError::Binding)
        );
        // What a node reads from a document of its own NSM that it asked for without user
        // data: the time and the measurement.
        let read = read_unverified_nitro_document(&without.signed_by(&authority.leaf_key)).unwrap();
        assert_eq!(
            (read.timestamp_ms, read.pcrs(), read.user_data),
            (DOCUMENT_TIME_MS, PCRS, None)
        );
    }

    #[test]
    fn the_document_of_a_development_node_is_read_and_proves_nothing() {
        let bound = binding(Env::Local);
        let document = local_document(&bound.to_bytes());
        assert_eq!(
            String::from_utf8(document.clone()).unwrap(),
            format!(
                r#"{{"v":4,"platform":"local","binding":"{}"}}"#,
                b64u(&bound.to_bytes())
            )
        );
        assert_eq!(read_local_document(&document), Ok(bound));
        assert_eq!(
            read_local_document(br#"{"v":4,"platform":"nitro","binding":"e30"}"#),
            Err(AttestationError::Malformed)
        );
        assert_eq!(
            read_local_document(b"not a document"),
            Err(AttestationError::Malformed)
        );
        // A development document is no attestation document.
        assert_eq!(
            verify_nitro_document(&document, &[AWS_ROOT.to_vec()]),
            Err(AttestationError::Malformed)
        );
    }
}
