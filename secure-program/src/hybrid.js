// The hybrid seal: HPKE (RFC 9180) in base mode with the KEM MLKEM768-X25519 (X-Wing,
// draft-connolly-cfrg-xwing-kem, KEM id 0x647a), HKDF-SHA256 and ChaCha20-Poly1305. The seal of
// the bridge (native.hpkeSeal) knows the KEM X25519 only, so the program computes this one: the
// KEM from ML-KEM-768 (mlkem.js), SHA-3 (sha3.js) and the X25519 of the bridge, the key schedule
// from the HMAC and the HKDF of the bridge, and the sealing with the ChaCha20-Poly1305 of the
// bridge. A seal to a node whose binding states a hybrid sealing key is made here, and the body
// secret of a content of the access log that a node sealed to the hybrid log key of the account
// is exported here.

// The name of the KEM in the JSON of this protocol.
const HYBRID_KEM = "mlkem768-x25519";
// A public key: the ML-KEM-768 encapsulation key (1,184 bytes) and the X25519 public key.
const HYBRID_PUBLIC_BYTES = 1216;
// An encapsulation: the ML-KEM-768 ciphertext (1,088 bytes) and the X25519 public key of the sender.
const HYBRID_ENC_BYTES = 1120;
// The label of the combiner of X-Wing.
const HYBRID_LABEL = new Uint8Array([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]);
// What every labeled value of the key schedule begins with: "HPKE-v1" and the suite id, which is
// "HPKE", the KEM id 0x647a, the KDF id 0x0001 and the AEAD id 0x0003 (RFC 9180, 5.1).
const HYBRID_SUITE = concat(utf8("HPKE-v1"), utf8("HPKE"), new Uint8Array([0x64, 0x7a, 0x00, 0x01, 0x00, 0x03]));

/** The hybrid key pair of a seed (32 bytes, base64url): {publicKey, decapsulationKey, privateX}.
 *  SHAKE256 of the seed gives the seeds d and z of the ML-KEM-768 key pair and the X25519 private
 *  key. publicKey is the 1,216 bytes of the public key; decapsulationKey (the ML-KEM-768
 *  decapsulation key) and privateX (the X25519 private key, base64url) are what a decapsulation
 *  reads, so a pair that is kept pays the key generation once. */
function hybridKeyPair(seed) {
  const seedBytes = bytesOf(seed);
  const expanded = shake256(seedBytes, 96);
  const pair = mlkemKeyPair(expanded.subarray(0, 32), expanded.subarray(32, 64));
  const privateX = b64u(expanded.subarray(64, 96));
  wipe(seedBytes, expanded);
  return {
    publicKey: concat(pair.ek, bytesOf(native.x25519PublicKey(privateX))), decapsulationKey: pair.dk,
    privateX: privateX,
  };
}

/** The combiner of X-Wing: SHA3-256 of the ML-KEM-768 shared secret, the X25519 shared secret, the
 *  X25519 public key of the sender, the X25519 public key of the recipient and the label. */
function hybridCombine(sharedM, sharedX, senderX, recipientX) {
  const input = concat(sharedM, sharedX, senderX, recipientX, HYBRID_LABEL);
  const secret = sha3_256(input);
  wipe(input);
  return secret;
}

/** The encapsulation to a hybrid public key with eseed, 64 bytes: the first 32 are the randomness
 *  of the ML-KEM-768 encapsulation and the last 32 the X25519 private key of the sender. Returns
 *  {enc, secret}: the 1,120 bytes for the recipient and the shared secret, 32 bytes. A key of
 *  another length, and a key whose first 1,184 bytes do not pass the check of an ML-KEM-768
 *  encapsulation key (FIPS 203, 7.2), is refused before anything is computed: crypto_failed, the
 *  failure of a seal of the bridge. */
function hybridEncapsulate(publicKey, eseed) {
  if (publicKey.length !== HYBRID_PUBLIC_BYTES || !mlkemKeyChecked(publicKey.subarray(0, MLKEM_EK_BYTES))) {
    throw fail("crypto_failed", "hybrid public key");
  }
  const recipientX = publicKey.subarray(MLKEM_EK_BYTES);
  const privateX = b64u(eseed.subarray(32, 64));
  const senderX = bytesOf(native.x25519PublicKey(privateX));
  const sharedX = bytesOf(native.x25519(privateX, b64u(recipientX)));
  const made = mlkemEncapsulate(publicKey.subarray(0, MLKEM_EK_BYTES), eseed.subarray(0, 32));
  const secret = hybridCombine(made.secret, sharedX, senderX, recipientX);
  wipe(made.secret, sharedX);
  return { enc: concat(made.ciphertext, senderX), secret: secret };
}

/** The shared secret (32 bytes) of an encapsulation for a hybrid key pair. An enc of another
 *  length than 1,120 bytes is refused (crypto_failed). An enc that was not made for the pair gives
 *  another secret and no failure: the ML-KEM-768 part rejects implicitly. */
function hybridDecapsulate(pair, enc) {
  if (enc.length !== HYBRID_ENC_BYTES) throw fail("crypto_failed", "hybrid enc");
  const senderX = enc.subarray(MLKEM_CT_BYTES);
  const sharedX = bytesOf(native.x25519(pair.privateX, b64u(senderX)));
  const sharedM = mlkemDecapsulate(pair.decapsulationKey, enc.subarray(0, MLKEM_CT_BYTES));
  const secret = hybridCombine(sharedM, sharedX, senderX, pair.publicKey.subarray(MLKEM_EK_BYTES));
  wipe(sharedM, sharedX);
  return secret;
}

/** The key schedule context of the base mode for an info (RFC 9180, 5.1): the mode 0x00,
 *  psk_id_hash and info_hash. Each hash is LabeledExtract without a salt, which is HMAC-SHA256
 *  under 32 zero bytes. */
function hybridContext(info) {
  const hashed = function (label, value) {
    return bytesOf(native.hmac("sha256", b64u(new Uint8Array(32)), b64u(concat(HYBRID_SUITE, utf8(label), value))));
  };
  return concat(new Uint8Array(1), hashed("psk_id_hash", new Uint8Array(0)), hashed("info_hash", info));
}

/** One value of the key schedule of a shared secret (RFC 9180, 5.1), length bytes in base64url:
 *  LabeledExpand(secret, label, context, length), where secret is LabeledExtract(shared secret,
 *  "secret", ""). The HKDF of the bridge extracts and expands in one call, so the shared secret is
 *  its salt and the labeled empty value its input. label is key, base_nonce or exp. */
function hybridScheduled(sharedSecret, label, context, length) {
  return native.hkdf(
    "sha256", b64u(concat(HYBRID_SUITE, utf8("secret"))), b64u(sharedSecret),
    b64u(concat(new Uint8Array([0, length]), HYBRID_SUITE, utf8(label), context)), length);
}

/** Seals plaintext to a hybrid public key (1,216 bytes) with an info and an aad, all bytes:
 *  {enc, ciphertext} in base64url, the form in which native.hpkeSeal answers. The 64 random bytes
 *  of the encapsulation are new with every seal, and the key and the nonce of the seal are used
 *  this once. Throws crypto_failed for a key no seal can be made for (hybridEncapsulate). */
function hybridSeal(publicKey, info, aad, plaintext) {
  const eseed = bytesOf(native.randomBytes(64));
  const made = hybridEncapsulate(publicKey, eseed);
  wipe(eseed);
  const context = hybridContext(info);
  const key = hybridScheduled(made.secret, "key", context, 32);
  const nonce = hybridScheduled(made.secret, "base_nonce", context, 12);
  wipe(made.secret);
  return {
    enc: b64u(made.enc),
    ciphertext: native.aeadSeal({
      alg: "chacha20poly1305", key: key, nonce: nonce, aad: b64u(aad), plaintext: b64u(plaintext),
    }),
  };
}

/** Export(exporterContext, 32) of the HPKE receiver context a hybrid key pair sets up for an enc
 *  with an info (RFC 9180, 5.3), in base64url: LabeledExpand(exporter_secret, "sec",
 *  exporterContext, 32), which for 32 bytes is one HMAC-SHA256 under the exporter secret. Throws
 *  crypto_failed for an enc of another length than 1,120 bytes. */
function hybridExport(pair, enc, info, exporterContext) {
  const secret = hybridDecapsulate(pair, enc);
  const exporter = hybridScheduled(secret, "exp", hybridContext(info), 32);
  wipe(secret);
  return native.hmac("sha256", exporter, b64u(concat(
    new Uint8Array([0, 32]), HYBRID_SUITE, utf8("sec"), exporterContext, new Uint8Array([1]))));
}
