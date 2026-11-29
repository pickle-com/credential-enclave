// The parties whose values the verifications of the program start from, for the tests: a
// certificate authority that issues a certificate to a workflow run as Fulcio does, a transparency
// log of the form Rekor v1, an operator signing key, and the authority that signs the attestation
// document of an enclave as AWS Nitro Enclaves does. Every key is made here and signs what a test
// asks for, so a test states values that verify and values that differ from them in one place.
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { b64, b64u, sha256, utf8 } from "./crypto.mjs";

// ---- DER ----

function derLength(length) {
  if (length < 0x80) return Buffer.from([length]);
  const digits = [];
  for (let rest = length; rest > 0; rest = Math.floor(rest / 256)) digits.unshift(rest % 256);
  return Buffer.from([0x80 | digits.length].concat(digits));
}

function tlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

export const der = {
  tlv: tlv,
  sequence: (...items) => tlv(0x30, Buffer.concat(items)),
  set: (...items) => tlv(0x31, Buffer.concat(items)),
  integer: (value) => {
    const digits = Buffer.isBuffer(value) ? value.toString("hex") : value.toString(16);
    let content = Buffer.from(digits.length % 2 === 1 ? "0" + digits : digits, "hex");
    while (content.length > 1 && content[0] === 0 && content[1] < 0x80) content = content.subarray(1);
    if (content[0] >= 0x80) content = Buffer.concat([Buffer.from([0]), content]);
    return tlv(0x02, content);
  },
  oid: (dotted) => {
    const parts = dotted.split(".").map(Number);
    const content = [40 * parts[0] + parts[1]];
    for (const part of parts.slice(2)) {
      const digits = [part % 128];
      for (let rest = Math.floor(part / 128); rest > 0; rest = Math.floor(rest / 128)) digits.unshift(0x80 | (rest % 128));
      content.push(...digits);
    }
    return tlv(0x06, Buffer.from(content));
  },
  utf8: (value) => tlv(0x0c, Buffer.from(value, "utf8")),
  printable: (value) => tlv(0x13, Buffer.from(value, "ascii")),
  boolean: (value) => tlv(0x01, Buffer.from([value ? 0xff : 0x00])),
  octets: (value) => tlv(0x04, value),
  bits: (value) => tlv(0x03, Buffer.concat([Buffer.from([0]), value])),
  explicit: (number, content) => tlv(0xa0 | number, content),
  time: (seconds) => {
    const date = new Date(seconds * 1000);
    const two = (value) => String(value).padStart(2, "0");
    return tlv(0x17, Buffer.from(two(date.getUTCFullYear() % 100) + two(date.getUTCMonth() + 1) + two(date.getUTCDate()) +
      two(date.getUTCHours()) + two(date.getUTCMinutes()) + two(date.getUTCSeconds()) + "Z", "ascii"));
  },
};

const OID = {
  ecdsaSha256: "1.2.840.10045.4.3.2", ecdsaSha384: "1.2.840.10045.4.3.3", organization: "2.5.4.10",
  commonName: "2.5.4.3", basicConstraints: "2.5.29.19", fulcio: "1.3.6.1.4.1.57264.1",
};

function name(organization, commonName) {
  return der.sequence(
    der.set(der.sequence(der.oid(OID.organization), der.printable(organization))),
    der.set(der.sequence(der.oid(OID.commonName), der.printable(commonName))));
}

export function pem(label, content) {
  return "-----BEGIN " + label + "-----\n" + b64(content).match(/.{1,64}/g).join("\n") + "\n-----END " + label + "-----\n";
}

/** A key pair on a curve (prime256v1, secp384r1): {privateKey, publicKey, spki, point}. */
export function ecKeyPair(curve) {
  const pair = crypto.generateKeyPairSync("ec", { namedCurve: curve });
  const spki = pair.publicKey.export({ format: "der", type: "spki" });
  const size = curve === "prime256v1" ? 65 : 97;
  return { privateKey: pair.privateKey, publicKey: pair.publicKey, spki: spki, point: spki.subarray(spki.length - size) };
}

export function ecdsaSign(key, hashName, message, raw) {
  return crypto.sign(hashName, message, { key: key.privateKey, dsaEncoding: raw ? "ieee-p1363" : "der" });
}

let serial = 1;

/** An X.509 certificate in DER. options: key (the key pair it holds), signer (the key pair that
 *  signs it), subject and issuer (names in DER), notBefore and notAfter (seconds since 1970),
 *  authority (true, false or undefined: the basic constraints state a certificate authority, state
 *  none, or are absent), texts ({number: text}: the extensions 1.3.6.1.4.1.57264.1.{number}), hash. */
export function certificate(options) {
  const hashName = options.hash || "sha384";
  const algorithm = der.sequence(der.oid(hashName === "sha256" ? OID.ecdsaSha256 : OID.ecdsaSha384));
  const extensions = [];
  if (options.authority !== undefined) {
    extensions.push(der.sequence(der.oid(OID.basicConstraints), der.boolean(true),
      der.octets(options.authority ? der.sequence(der.boolean(true)) : der.sequence())));
  }
  for (const number of Object.keys(options.texts || {})) {
    extensions.push(der.sequence(der.oid(OID.fulcio + "." + number), der.octets(der.utf8(options.texts[number]))));
  }
  serial += 1;
  const parts = [
    der.explicit(0, der.integer(2)), der.integer(serial), algorithm, options.issuer,
    der.sequence(der.time(options.notBefore), der.time(options.notAfter)), options.subject, options.key.spki,
  ];
  if (extensions.length > 0) parts.push(der.explicit(3, der.sequence(...extensions)));
  const signed = der.sequence(...parts);
  return der.sequence(signed, algorithm, der.bits(ecdsaSign(options.signer, hashName, signed)));
}

// ---- The certificate authority of the workflow runs ----

function makeAuthority() {
  const rootKey = ecKeyPair("secp384r1");
  const intermediateKey = ecKeyPair("secp384r1");
  const rootName = name("sigstore.dev", "sigstore");
  const intermediateName = name("sigstore.dev", "sigstore-intermediate");
  const authority = {
    rootKey: rootKey, intermediateKey: intermediateKey, intermediateName: intermediateName,
    root: certificate({
      key: rootKey, signer: rootKey, subject: rootName, issuer: rootName, notBefore: 1600000000, notAfter: 1950000000,
      authority: true,
    }),
    intermediate: certificate({
      key: intermediateKey, signer: rootKey, subject: intermediateName, issuer: rootName, notBefore: 1600000000,
      notAfter: 1950000000, authority: true,
    }),
  };
  /** The certificate of a workflow run for key, valid for ten minutes. edit replaces options. */
  authority.issue = (key, texts, edit) => certificate(Object.assign({
    key: key, signer: intermediateKey, subject: der.sequence(), issuer: intermediateName,
    notBefore: 1795000000, notAfter: 1795000600, authority: false, texts: texts,
  }, edit || {}));
  return authority;
}

// ---- The transparency log ----

function treeHash(leaves) {
  if (leaves.length === 1) return leaves[0];
  let split = 1;
  while (split * 2 < leaves.length) split *= 2;
  return sha256(Buffer.concat([Buffer.from([1]), treeHash(leaves.slice(0, split)), treeHash(leaves.slice(split))]));
}

function auditPath(index, leaves) {
  if (leaves.length === 1) return [];
  let split = 1;
  while (split * 2 < leaves.length) split *= 2;
  return index < split
    ? auditPath(index, leaves.slice(0, split)).concat([treeHash(leaves.slice(split))])
    : auditPath(index - split, leaves.slice(split)).concat([treeHash(leaves.slice(0, split))]);
}

function makeLog() {
  const key = ecKeyPair("prime256v1");
  const log = { key: key, id: sha256(key.spki).toString("hex"), origin: "log.example - 1" };
  log.promise = (body, integratedTime, logIndex) => b64(ecdsaSign(key, "sha256", utf8(
    "{\"body\":\"" + body + "\",\"integratedTime\":" + integratedTime + ",\"logID\":\"" + log.id +
    "\",\"logIndex\":" + logIndex + "}")));
  log.checkpoint = (size, root, signer) => {
    const note = log.origin + "\n" + size + "\n" + b64(root) + "\n";
    const by = signer || log;
    const signature = Buffer.concat([Buffer.from(by.id, "hex").subarray(0, 4), ecdsaSign(by.key, "sha256", utf8(note))]);
    return note + "\n" + String.fromCharCode(0x2014) + " " + log.origin.split(" ")[0] + " " + b64(signature) + "\n";
  };
  log.include = (body, index, size) => {
    const leaves = [];
    for (let at = 0; at < size; at += 1) {
      leaves.push(at === index ? sha256(Buffer.concat([Buffer.from([0]), body])) : sha256(utf8("leaf " + at)));
    }
    const root = treeHash(leaves);
    return { logIndex: index, treeSize: size, rootHash: root, hashes: auditPath(index, leaves), checkpoint: log.checkpoint(size, root) };
  };
  return log;
}

// ---- CBOR, for the attestation document of an enclave ----

function cborHead(major, argument) {
  if (argument < 24) return Buffer.from([(major << 5) | argument]);
  if (argument < 0x100) return Buffer.from([(major << 5) | 24, argument]);
  if (argument < 0x10000) return Buffer.from([(major << 5) | 25, argument >> 8, argument & 255]);
  if (argument < 0x100000000) {
    const head = Buffer.alloc(5);
    head[0] = (major << 5) | 26;
    head.writeUInt32BE(argument, 1);
    return head;
  }
  const head = Buffer.alloc(9);
  head[0] = (major << 5) | 27;
  head.writeBigUInt64BE(BigInt(argument), 1);
  return head;
}

export function cbor(value) {
  if (Buffer.isBuffer(value)) return Buffer.concat([cborHead(2, value.length), value]);
  if (typeof value === "string") return Buffer.concat([cborHead(3, Buffer.byteLength(value)), utf8(value)]);
  if (typeof value === "number") return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
  if (Array.isArray(value)) return Buffer.concat([cborHead(4, value.length)].concat(value.map(cbor)));
  if (value instanceof Map) {
    const items = [cborHead(5, value.size)];
    value.forEach((item, key) => { items.push(cbor(key), cbor(item)); });
    return Buffer.concat(items);
  }
  throw new Error("no CBOR form for the value");
}

// ---- The parties ----

export const REPOSITORY = { address: "https://github.com/pickle-com/credential-enclave", id: "1400118248", owner_id: "151645824" };
export const COMMIT = "5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e5ca1ab1e";
const PREDICATE_TYPE = "https://pickle.com/credential-enclave/statement/v4";
const PAYLOAD_TYPE = "application/vnd.in-toto+json";

/** The parties of one test world. */
export function makeParties() {
  const nitroRootKey = ecKeyPair("secp384r1");
  const nitroName = name("Amazon", "aws.nitro-enclaves");
  const operatorKey = ecKeyPair("prime256v1");
  const parties = {
    authority: makeAuthority(),
    log: makeLog(),
    operator: { key: operatorKey, id: sha256(operatorKey.point).subarray(0, 8).toString("hex") },
    nitro: {
      rootKey: nitroRootKey, name: nitroName,
      root: certificate({
        key: nitroRootKey, signer: nitroRootKey, subject: nitroName, issuer: nitroName, notBefore: 1600000000,
        notAfter: 1950000000, authority: true,
      }),
    },
  };
  return parties;
}

/** Writes the folder of the trust values of the parties in the form of protocol/trust/ and
 *  returns its path. */
export function writeTrust(parties) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "secure-program-trust-"));
  fs.writeFileSync(path.join(folder, "nitro-root.der"), parties.nitro.root);
  fs.writeFileSync(path.join(folder, "ca-root.pem"), pem("CERTIFICATE", parties.authority.root));
  fs.writeFileSync(path.join(folder, "ca-intermediate.pem"), pem("CERTIFICATE", parties.authority.intermediate));
  fs.writeFileSync(path.join(folder, "log-key.pem"), pem("PUBLIC KEY", parties.log.key.spki));
  fs.writeFileSync(path.join(folder, "trust.json"), JSON.stringify({
    nitro_roots: ["nitro-root.der"],
    certificate_authorities: [{ root: "ca-root.pem", intermediate: "ca-intermediate.pem" }],
    transparency_logs: ["log-key.pem"],
    repository: REPOSITORY,
    operator_keys: [{ key: parties.operator.id, public: b64u(parties.operator.key.point) }],
  }));
  return folder;
}

/** What the certificate of the run that attests a release statement states, by the number of its
 *  extension. */
function identityOf(statement) {
  const ref = "refs/tags/" + statement.release;
  return {
    8: "https://token.actions.githubusercontent.com", 11: "github-hosted", 12: REPOSITORY.address,
    13: statement.git_commit, 14: ref, 15: REPOSITORY.id, 16: "https://github.com/pickle-com", 17: REPOSITORY.owner_id,
    19: statement.git_commit, 20: "push", 22: "public",
  };
}

/** The record of a release in the public ledger (the proof): a Sigstore bundle with the
 *  certificate of the run, the envelope of the in-toto statement whose predicate is the release
 *  statement, and the entry of the log. options change one part: identity ({number: text or
 *  null}), certificate (options of certificate()), predicate, predicateType, signer, log, entry
 *  ((entry) => void), bundle ((bundle) => void), integratedTime. */
export function proofOf(parties, statement, options) {
  const given = options || {};
  const log = given.log || parties.log;
  const key = ecKeyPair("prime256v1");
  const texts = identityOf(statement);
  for (const number of Object.keys(given.identity || {})) {
    if (given.identity[number] === null) delete texts[number];
    else texts[number] = given.identity[number];
  }
  const leaf = parties.authority.issue(key, texts, given.certificate);
  const attested = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: "subject", digest: { sha256: sha256(utf8(statement.release)).toString("hex") } }],
    predicateType: given.predicateType === undefined ? PREDICATE_TYPE : given.predicateType,
    predicate: given.predicate || statement,
  };
  const payload = utf8(JSON.stringify(attested));
  const type = utf8(PAYLOAD_TYPE);
  const signature = ecdsaSign(given.signer || key, "sha256", Buffer.concat([
    utf8("DSSEv1 " + type.length + " "), type, utf8(" " + payload.length + " "), payload]));
  const record = {
    apiVersion: "0.0.1", kind: "dsse",
    spec: {
      envelopeHash: { algorithm: "sha256", value: sha256(payload).toString("hex") },
      payloadHash: { algorithm: "sha256", value: sha256(payload).toString("hex") },
      signatures: [{ signature: b64(signature), verifier: b64(utf8(pem("CERTIFICATE", leaf))) }],
    },
  };
  const bodyBytes = utf8(JSON.stringify(record));
  const body = b64(bodyBytes);
  const integratedTime = given.integratedTime === undefined ? 1795000100 : given.integratedTime;
  const logIndex = 4100000001;
  const included = log.include(bodyBytes, 5, 11);
  const entry = {
    logIndex: String(logIndex), logId: { keyId: b64(Buffer.from(log.id, "hex")) },
    kindVersion: { kind: "dsse", version: "0.0.1" }, integratedTime: String(integratedTime),
    inclusionPromise: { signedEntryTimestamp: log.promise(body, integratedTime, logIndex) },
    inclusionProof: {
      logIndex: String(included.logIndex), rootHash: b64(included.rootHash), treeSize: String(included.treeSize),
      hashes: included.hashes.map(b64), checkpoint: { envelope: included.checkpoint },
    },
    canonicalizedBody: body,
  };
  if (given.entry) given.entry(entry);
  const bundle = {
    mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
    verificationMaterial: { certificate: { rawBytes: b64(leaf) }, tlogEntries: [entry], timestampVerificationData: {} },
    dsseEnvelope: { payload: b64(payload), payloadType: PAYLOAD_TYPE, signatures: [{ sig: b64(signature) }] },
  };
  if (given.bundle) given.bundle(bundle);
  return bundle;
}

/** The release statement of a program release for a source. */
export function programStatement(version, source) {
  return {
    kind: "program", release: "secure-program-v" + version, git_commit: COMMIT, version: version,
    sha256: sha256(utf8(source)).toString("hex"),
  };
}

/** The release statement of a node release with a measurement {pcr0, pcr1, pcr2}. */
export function nodeStatement(release, measurement) {
  return {
    kind: "node", release: release, git_commit: COMMIT, pcr0: measurement.pcr0, pcr1: measurement.pcr1,
    pcr2: measurement.pcr2,
  };
}

/** The operator signature of the parties for a release statement and an env. signer replaces the
 *  operator key. */
export function operatorSignature(parties, statement, env, signer) {
  const subject = statement.kind === "node" ? statement.pcr0 + "." + statement.pcr1 + "." + statement.pcr2
    : statement.kind === "program" ? String(statement.version) + "." + statement.sha256 : statement.sha256;
  const approved = utf8("pickle.secure.v4.operator-approval\n" + env + "\n" + statement.kind + "\n" + statement.release +
    "\n" + statement.git_commit + "\n" + subject + "\n");
  const by = signer || parties.operator;
  return { v: 4, env: env, key: by.id, sig: b64u(ecdsaSign(by.key, "sha256", approved)) };
}

/** A random measurement. */
export function randomMeasurement() {
  return {
    pcr0: crypto.randomBytes(48).toString("hex"), pcr1: crypto.randomBytes(48).toString("hex"),
    pcr2: crypto.randomBytes(48).toString("hex"),
  };
}

/** The attestation document of an enclave with a measurement whose user_data is binding (bytes):
 *  COSE_Sign1 signed by a certificate the root of the parties issued. options: timestamp (ms),
 *  signer (another key pair signs the document), pcrs (replaces the measurement map). */
export function nitroDocument(parties, measurement, binding, options) {
  const given = options || {};
  const leafKey = ecKeyPair("secp384r1");
  const leaf = certificate({
    key: leafKey, signer: parties.nitro.rootKey, subject: name("Amazon", "enclave"), issuer: parties.nitro.name,
    notBefore: 1794990000, notAfter: 1795010000,
  });
  const pcrs = given.pcrs || new Map([
    [0, Buffer.from(measurement.pcr0, "hex")], [1, Buffer.from(measurement.pcr1, "hex")],
    [2, Buffer.from(measurement.pcr2, "hex")],
  ]);
  const payload = cbor(new Map([
    ["module_id", "i-0123456789abcdef0-enc0123456789abcdef"], ["digest", "SHA384"],
    ["timestamp", given.timestamp === undefined ? 1795000000000 : given.timestamp], ["pcrs", pcrs],
    ["certificate", leaf], ["cabundle", [parties.nitro.root]], ["user_data", binding],
  ]));
  const protectedHeader = cbor(new Map([[1, -35]]));
  const signed = cbor(["Signature1", protectedHeader, Buffer.alloc(0), payload]);
  const signature = ecdsaSign(given.signer || leafKey, "sha384", signed, true);
  return Buffer.concat([Buffer.from([0x84]), cbor(protectedHeader), cbor(new Map()), cbor(payload), cbor(signature)]);
}
