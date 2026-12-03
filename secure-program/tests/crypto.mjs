// The cryptography of the test models, on the crypto of Node: what the bridge primitives of an app
// compute, and what a node and the backend compute with the same formats.
import crypto from "node:crypto";

export function b64u(buffer) {
  return Buffer.from(buffer).toString("base64url");
}

export function b64(buffer) {
  return Buffer.from(buffer).toString("base64");
}

export function bytes(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value)) throw new Error("not base64url");
  return Buffer.from(value, "base64url");
}

export function utf8(text) {
  return Buffer.from(text, "utf8");
}

export function sha256(data) {
  return crypto.createHash("sha256").update(data).digest();
}

export function hash(algorithm, data) {
  return crypto.createHash(algorithm).update(data).digest();
}

export function hmac(algorithm, key, data) {
  return crypto.createHmac(algorithm, key).update(data).digest();
}

export function hkdf(algorithm, ikm, salt, info, length) {
  return Buffer.from(crypto.hkdfSync(algorithm, ikm, salt === null ? Buffer.alloc(0) : salt, info, length));
}

const ED25519_PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI = Buffer.from("302a300506032b6570032100", "hex");
const X25519_PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const X25519_SPKI = Buffer.from("302a300506032b656e032100", "hex");

function privateKeyObject(prefix, raw) {
  return crypto.createPrivateKey({ key: Buffer.concat([prefix, raw]), format: "der", type: "pkcs8" });
}

function publicKeyObject(prefix, raw) {
  return crypto.createPublicKey({ key: Buffer.concat([prefix, raw]), format: "der", type: "spki" });
}

function rawPublicKey(privateKey) {
  return crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32);
}

export function ed25519PublicKey(seed) {
  return rawPublicKey(privateKeyObject(ED25519_PKCS8, seed));
}

export function ed25519Sign(seed, message) {
  return crypto.sign(null, message, privateKeyObject(ED25519_PKCS8, seed));
}

export function ed25519Verify(publicKey, message, signature) {
  try {
    return publicKey.length === 32 && crypto.verify(null, message, publicKeyObject(ED25519_SPKI, publicKey), signature);
  } catch (error) {
    return false;
  }
}

export function x25519PublicKey(privateKey) {
  return rawPublicKey(privateKeyObject(X25519_PKCS8, privateKey));
}

export function x25519(privateKey, publicKey) {
  return crypto.diffieHellman({
    privateKey: privateKeyObject(X25519_PKCS8, privateKey), publicKey: publicKeyObject(X25519_SPKI, publicKey),
  });
}

const AEADS = { chacha20poly1305: "chacha20-poly1305", aes256gcm: "aes-256-gcm" };

export function aeadSeal(algorithm, key, nonce, aad, plaintext) {
  const cipher = crypto.createCipheriv(AEADS[algorithm], key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: plaintext.length });
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

export function aeadOpen(algorithm, key, nonce, aad, ciphertext) {
  if (ciphertext.length < 16) throw new Error("ciphertext is shorter than the tag");
  const decipher = crypto.createDecipheriv(AEADS[algorithm], key, nonce, { authTagLength: 16 });
  decipher.setAAD(aad, { plaintextLength: ciphertext.length - 16 });
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([decipher.update(ciphertext.subarray(0, ciphertext.length - 16)), decipher.final()]);
}

// ---- HPKE (RFC 9180), base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305 ----

function i2osp2(value) {
  return Buffer.from([value >> 8, value & 255]);
}

function labeledExtract(suiteId, salt, label, ikm) {
  return crypto.createHmac("sha256", salt === null ? Buffer.alloc(32) : salt)
    .update(Buffer.concat([utf8("HPKE-v1"), suiteId, utf8(label), ikm])).digest();
}

function labeledExpand(suiteId, prk, label, info, length) {
  return expand(prk, Buffer.concat([i2osp2(length), utf8("HPKE-v1"), suiteId, utf8(label), info]), length);
}

/** HKDF-Expand with SHA-256. */
function expand(prk, info, length) {
  const blocks = [];
  let previous = Buffer.alloc(0);
  for (let counter = 1; Buffer.concat(blocks).length < length; counter += 1) {
    previous = crypto.createHmac("sha256", prk).update(Buffer.concat([previous, info, Buffer.from([counter])])).digest();
    blocks.push(previous);
  }
  return Buffer.concat(blocks).subarray(0, length);
}

const KEM_SUITE = Buffer.concat([utf8("KEM"), i2osp2(0x0020)]);
const HPKE_SUITE = Buffer.concat([utf8("HPKE"), i2osp2(0x0020), i2osp2(0x0001), i2osp2(0x0003)]);

function hpkeSharedSecret(dh, kemContext) {
  const eaePrk = labeledExtract(KEM_SUITE, null, "eae_prk", dh);
  return labeledExpand(KEM_SUITE, eaePrk, "shared_secret", kemContext, 32);
}

/** The key schedule of a suite in base mode from the shared secret of its KEM: the key and the
 *  nonce of the first sealing, and the exporter secret. */
function hpkeKeySchedule(suiteId, sharedSecret, info) {
  const pskIdHash = labeledExtract(suiteId, null, "psk_id_hash", Buffer.alloc(0));
  const infoHash = labeledExtract(suiteId, null, "info_hash", info);
  const context = Buffer.concat([Buffer.from([0]), pskIdHash, infoHash]);
  const secret = labeledExtract(suiteId, sharedSecret, "secret", Buffer.alloc(0));
  return {
    key: labeledExpand(suiteId, secret, "key", context, 32),
    nonce: labeledExpand(suiteId, secret, "base_nonce", context, 12),
    exporter: labeledExpand(suiteId, secret, "exp", context, 32),
  };
}

/** One HPKE seal: {enc, ciphertext}. seed (32 bytes), when given, is the input keying material of
 *  the ephemeral key pair (DeriveKeyPair of RFC 9180 7.1.3); without it the pair is random. */
export function hpkeSeal(recipientPublicKey, info, aad, plaintext, seed) {
  const ephemeral = seed === undefined ? crypto.randomBytes(32)
    : labeledExpand(KEM_SUITE, labeledExtract(KEM_SUITE, null, "dkp_prk", seed), "sk", Buffer.alloc(0), 32);
  const enc = x25519PublicKey(ephemeral);
  const shared = hpkeSharedSecret(x25519(ephemeral, recipientPublicKey), Buffer.concat([enc, recipientPublicKey]));
  const schedule = hpkeKeySchedule(HPKE_SUITE, shared, info);
  return { enc: enc, ciphertext: aeadSeal("chacha20poly1305", schedule.key, schedule.nonce, aad, plaintext) };
}

export function hpkeOpen(recipientPrivateKey, enc, info, aad, ciphertext) {
  const recipientPublicKey = x25519PublicKey(recipientPrivateKey);
  const shared = hpkeSharedSecret(x25519(recipientPrivateKey, enc), Buffer.concat([enc, recipientPublicKey]));
  const schedule = hpkeKeySchedule(HPKE_SUITE, shared, info);
  return aeadOpen("chacha20poly1305", schedule.key, schedule.nonce, aad, ciphertext);
}

// ---- The hybrid seal: the same HPKE with the KEM MLKEM768-X25519 (KEM id 0x647a) ----
//
// The shared secret of that KEM enters the key schedule as the KEM gives it. The KEM itself is no
// part of this file: the crypto of Node does not have it in every version the tests run on, and
// the models take it from the program (harness.mjs).

const HYBRID_SUITE = Buffer.concat([utf8("HPKE"), i2osp2(0x647a), i2osp2(0x0001), i2osp2(0x0003)]);

/** The key, the nonce and the exporter secret of a hybrid seal from the shared secret of its KEM. */
export function hybridSchedule(sharedSecret, info) {
  return hpkeKeySchedule(HYBRID_SUITE, sharedSecret, info);
}

/** The secret of length bytes a hybrid seal exports for a context (RFC 9180, 5.3). */
export function hybridExport(exporter, context, length) {
  return labeledExpand(HYBRID_SUITE, exporter, "sec", context, length);
}

// ---- ECDSA ----

const EC_SPKI_HEADS = {
  p256: Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex"),
  p384: Buffer.from("3076301006072a8648ce3d020106052b81040022036200", "hex"),
};

/** The public key object of an uncompressed point on p256 or p384. */
export function ecPublicKey(curve, point) {
  return crypto.createPublicKey({ key: Buffer.concat([EC_SPKI_HEADS[curve], point]), format: "der", type: "spki" });
}

/** Verifies an ECDSA signature: format is raw (r and s joined) or der. */
export function ecdsaVerify(curve, hashName, format, point, message, signature) {
  try {
    return crypto.verify(hashName, message, {
      key: ecPublicKey(curve, point), dsaEncoding: format === "der" ? "der" : "ieee-p1363",
    }, signature);
  } catch (error) {
    return false;
  }
}

// ---- What is computed from a master key (node.md) ----

/** The keys of a master key (32 bytes), as Buffers, and the key_id. logHybridSeed is the seed of
 *  the hybrid log key pair. */
export function deriveKeys(masterKey) {
  const info = (name) => utf8(name);
  const signSeed = hkdf("sha256", masterKey, null, info("pickle.secure.v1.sign"), 32);
  const logSk = hkdf("sha256", masterKey, null, info("pickle.secure.v1.log"), 32);
  const userKey = hkdf("sha256", masterKey, null, info("pickle.secure.v1.user-key"), 32);
  const signPk = ed25519PublicKey(signSeed);
  return {
    masterKey: masterKey, signSeed: signSeed, signPk: signPk, logSk: logSk, logPk: x25519PublicKey(logSk),
    logHybridSeed: hkdf("sha256", masterKey, null, info("pickle.secure.v1.log-hybrid"), 32),
    userKey: userKey, nameKey: nameKeyOf(userKey), keyId: keyIdOf(signPk),
  };
}

export function nameKeyOf(userKey) {
  return hkdf("sha256", userKey, null, utf8("pickle.secure.v4.log-name"), 32);
}

export function keyIdOf(signPk) {
  return sha256(signPk).subarray(0, 8).toString("hex");
}

// ---- The credential records (node.md) ----

function recordAad(record) {
  return utf8(["pickle.secure.v1.record", "1", record.id, record.user_id, record.key_id, record.custody, record.kind,
    record.provider].join("\n"));
}

function recordKey(keys, record) {
  return hkdf("sha256", keys.userKey, bytes(record.id), utf8("pickle.secure.v1.record"), 32);
}

/** The plaintext object of a credential record, opened with the user key of keys. */
export function openRecord(keys, record) {
  const plain = aeadOpen("chacha20poly1305", recordKey(keys, record), bytes(record.nonce), recordAad(record), bytes(record.ct));
  return JSON.parse(plain.toString("utf8"));
}

/** A credential record of custody enclave whose plaintext is the JSON of plain, made with the
 *  user key of keys (provider vault without another one). */
export function sealRecord(keys, userId, kind, plain, provider) {
  const record = {
    v: 1, id: b64u(crypto.randomBytes(16)), user_id: userId, key_id: keys.keyId, custody: "enclave", kind: kind,
    provider: provider === undefined ? "vault" : provider, nonce: b64u(crypto.randomBytes(12)), ct: "",
  };
  record.ct = b64u(aeadSeal("chacha20poly1305", recordKey(keys, record), bytes(record.nonce), recordAad(record),
    utf8(JSON.stringify(plain))));
  return record;
}

/** A value a party signs: {body, sig} over the purpose line and the bytes of the JSON of object. */
export function signedValue(seed, purposeLine, object) {
  const body = utf8(JSON.stringify(object));
  return { body: b64u(body), sig: b64u(ed25519Sign(seed, Buffer.concat([utf8(purposeLine), body]))) };
}
