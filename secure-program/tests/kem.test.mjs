// What the program computes by itself for the hybrid seal, compared with the test vectors of its
// specifications: SHA-3 and its extendable-output functions (FIPS 202), ML-KEM-768 (FIPS 203) and
// the KEM MLKEM768-X25519 (X-Wing, draft-connolly-cfrg-xwing-kem). The vectors are the files of
// fixtures/, each a subset of what its origin publishes: the member origin of a file states the
// source, the files it was made from with their SHA-256, and what was changed.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import * as c from "./crypto.mjs";
import { Device, World, buildSource, probeSource } from "./harness.mjs";

// What the comparison calls inside the program.
const PROBED = [
  "sha3_256", "sha3_512", "shake128", "shake256", "mlkemKeyPair", "mlkemKeyChecked", "mlkemEncapsulate",
  "mlkemDecapsulate", "hybridKeyPair", "hybridEncapsulate", "hybridDecapsulate",
];

function fixture(name) {
  return JSON.parse(fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures", name), "utf8"));
}

function probe() {
  const device = new Device(new World({ nodes: 0 }), { userId: "user-1" });
  device.load(probeSource(buildSource(), PROBED));
  return device.probe;
}

function unhex(text) {
  return new Uint8Array(Buffer.from(text, "hex"));
}

/** The bytes the program made, in the hexadecimal of a stated value (the files of NIST write it in
 *  upper case). */
function hexLike(stated, bytes) {
  const text = Buffer.from(bytes).toString("hex");
  return stated === stated.toUpperCase() ? text.toUpperCase() : text;
}

test("SHA-3 and the extendable-output functions give the answers of the NIST response files", () => {
  const program = probe();
  // The first eight characters of the name of a response file name its function. Len and Outputlen
  // count bits.
  const answers = {
    SHA3_256: (message) => program.sha3_256(message),
    SHA3_512: (message) => program.sha3_512(message),
    SHAKE128: (message, item) => program.shake128(message, item.Outputlen / 8),
    SHAKE256: (message, item) => program.shake256(message, item.Outputlen / 8),
  };
  const computed = new Set();
  for (const item of fixture("sha3-cavp.json").cases) {
    const name = item.file.slice(0, 8);
    // A response file writes a message of no bits as the byte 00.
    const message = item.Len === 0 ? new Uint8Array(0) : unhex(item.Msg);
    const stated = item.MD === undefined ? item.Output : item.MD;
    assert.equal(hexLike(stated, answers[name](message, item)), stated,
      item.file + " " + (item.Len === undefined ? "Outputlen " + item.Outputlen : "Len " + item.Len));
    computed.add(name);
  }
  assert.deepEqual(Array.from(computed).sort(), Object.keys(answers));
});

test("ML-KEM-768 gives the keys, the ciphertexts and the shared secrets of the NIST ACVP vectors", () => {
  const program = probe();
  const vectors = fixture("mlkem768-acvp.json");
  for (const item of vectors.keyGen) {
    const pair = program.mlkemKeyPair(unhex(item.d), unhex(item.z));
    assert.equal(hexLike(item.ek, pair.ek), item.ek, "keyGen " + item.tcId);
    assert.equal(hexLike(item.dk, pair.dk), item.dk, "keyGen " + item.tcId);
  }
  for (const item of vectors.encapsulation) {
    const ek = unhex(item.ek);
    assert.equal(program.mlkemKeyChecked(ek), true, "encapsulation " + item.tcId);
    const made = program.mlkemEncapsulate(ek, unhex(item.m));
    assert.equal(hexLike(item.c, made.ciphertext), item.c, "encapsulation " + item.tcId);
    assert.equal(hexLike(item.k, made.secret), item.k, "encapsulation " + item.tcId);
  }
  // The shared secret of a modified ciphertext is the one of the implicit rejection.
  const reasons = new Set();
  for (const item of vectors.decapsulation) {
    assert.equal(hexLike(item.k, program.mlkemDecapsulate(unhex(item.dk), unhex(item.c))), item.k, "decapsulation " + item.tcId);
    reasons.add(item.reason);
  }
  assert.deepEqual(Array.from(reasons).sort(), ["modified ciphertext", "valid decapsulation"]);
  const checked = new Set();
  for (const item of vectors.encapsulationKeyCheck) {
    assert.equal(program.mlkemKeyChecked(unhex(item.ek)), item.testPassed, "encapsulationKeyCheck " + item.tcId);
    checked.add(item.testPassed);
  }
  assert.deepEqual(Array.from(checked).sort(), [false, true]);
  // A key of another length is no encapsulation key.
  const ek = unhex(vectors.encapsulation[0].ek);
  assert.equal(program.mlkemKeyChecked(ek.subarray(0, 1183)), false);
  assert.equal(program.mlkemKeyChecked(new Uint8Array(1185)), false);
});

test("the KEM MLKEM768-X25519 gives the keys, the encapsulations and the shared secrets of the draft", () => {
  const program = probe();
  const vectors = fixture("xwing-draft.json").vectors;
  assert.equal(vectors.length, 3);
  for (const [index, item] of vectors.entries()) {
    // The decapsulation key of the draft is the seed of the key pair.
    assert.equal(item.sk, item.seed, "vector " + index);
    const pair = program.hybridKeyPair(c.b64u(Buffer.from(item.seed, "hex")));
    assert.equal(hexLike(item.pk, pair.publicKey), item.pk, "vector " + index);
    const made = program.hybridEncapsulate(unhex(item.pk), unhex(item.eseed));
    assert.equal(hexLike(item.ct, made.enc), item.ct, "vector " + index);
    assert.equal(hexLike(item.ss, made.secret), item.ss, "vector " + index);
    assert.equal(hexLike(item.ss, program.hybridDecapsulate(pair, unhex(item.ct))), item.ss, "vector " + index);
    // An encapsulation another bit of which is set gives another secret and no failure.
    const other = unhex(item.ct);
    other[index * 500] ^= 1;
    assert.notEqual(hexLike(item.ss, program.hybridDecapsulate(pair, other)), item.ss, "vector " + index);
  }
  const first = vectors[0];
  const pair = program.hybridKeyPair(c.b64u(Buffer.from(first.seed, "hex")));
  // A public key or an encapsulation of another length, and a public key whose ML-KEM-768 part is
  // no encapsulation key, are refused before anything is computed.
  const refused = (work) => assert.throws(work, (error) => error.code === "crypto_failed");
  refused(() => program.hybridEncapsulate(unhex(first.pk).subarray(0, 1215), unhex(first.eseed)));
  refused(() => program.hybridEncapsulate(new Uint8Array(1216).fill(255), unhex(first.eseed)));
  refused(() => program.hybridDecapsulate(pair, unhex(first.ct).subarray(0, 1119)));
});
