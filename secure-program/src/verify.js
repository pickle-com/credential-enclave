// The verifications: the attestation document of a node, the record of a release in the public
// ledger (the proof), the operator signature, a node, and a value a node signed. No function of
// this module reads the clock of the device or sends a request.

/** The failure of a verification. reason names the check that failed; it is no secret. */
function unverified(reason) {
  return fail("unverified", reason);
}

// What the verifications start from, read from TRUST at the first use (the top level reads
// nothing): the certificates read, the logs with their identifiers, the operator keys.
let trustRead = null;

function trust() {
  if (trustRead === null) {
    trustRead = {
      nitroRoots: TRUST.nitro_roots,
      authorities: TRUST.certificate_authorities.map(function (authority) {
        return {
          root: readCertificate(bytesOf(authority.root)),
          intermediate: readCertificate(bytesOf(authority.intermediate)),
        };
      }),
      logs: TRUST.transparency_logs.map(function (encoded) {
        const point = bytesOf(encoded);
        const id = sha256(p256Spki(point));
        return { id: hex(id), hint: id.subarray(0, 4), key: p256Key(point) };
      }),
      repository: TRUST.repository,
      operatorKeys: TRUST.operator_keys.map(function (item) {
        return { key: item.key, public: p256Key(bytesOf(item.public)) };
      }),
    };
  }
  return trustRead;
}

// ---- The binding and the attestation document ----

/** Whether a value has the form of a log store value: {name, region, account, buckets}. */
function isLogStore(value) {
  return isObject(value) && typeof value.name === "string" && /^[a-z0-9][a-z0-9-]{1,56}[a-z0-9]$/.test(value.name) &&
    typeof value.region === "string" && /^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$/.test(value.region) &&
    typeof value.account === "string" && /^[0-9]{12}$/.test(value.account) &&
    Number.isSafeInteger(value.buckets) && value.buckets >= 1 && value.buckets <= 10000;
}

function sameLogStore(a, b) {
  return a.name === b.name && a.region === b.region && a.account === b.account && a.buckets === b.buckets;
}

/** Reads the binding a node put into its document: UTF-8 JSON of at most 512 bytes with v 4, the
 *  signing and the sealing public key (32 bytes each), env, role, log and format. local is whether
 *  the document is one of a development node: an attested document states prod, dev or alpha with
 *  a log store and a format, and whether the env of a development node is the one of the verifier
 *  is judged with the placement. A binding that holds seal_hybrid_hash states a hybrid sealing
 *  key by its SHA-256 (32 bytes): sealHybridHash of the result is that value, and null for a
 *  binding without the member. Members the program does not know are passed over. Throws
 *  unverified for any other bytes. */
function readBinding(bytes, local) {
  const binding = bytes.length <= 512 ? jsonOfBytes(bytes) : undefined;
  const sign = b64uOfLength(member(binding, "sign"), 32);
  const seal = b64uOfLength(member(binding, "seal"), 32);
  if (!isObject(binding) || binding.v !== 4 || sign === null || seal === null) throw unverified("binding");
  const envs = local ? ["prod", "dev", "alpha", "local"] : ["prod", "dev", "alpha"];
  if (envs.indexOf(binding.env) < 0 || ["call", "reserve"].indexOf(binding.role) < 0) throw unverified("binding");
  if (!local && (!isLogStore(binding.log) || !Number.isSafeInteger(binding.format))) throw unverified("binding");
  const stated = member(binding, "seal_hybrid_hash");
  const sealHybridHash = stated === undefined ? null : b64uOfLength(stated, 32);
  if (stated !== undefined && sealHybridHash === null) throw unverified("binding");
  return {
    sign: sign, seal: seal, env: binding.env, role: binding.role, log: binding.log, format: binding.format,
    sealHybridHash: sealHybridHash,
  };
}

/** The rule of the hybrid sealing key. The hybrid sealing public key of a node (1,216 bytes) is
 *  too long for its binding, so the binding states the SHA-256 of the key and the verification
 *  material carries the key as seal_hybrid. For a binding that states the hash, seal_hybrid of the
 *  material is the base64url of 1,216 bytes whose SHA-256 is that value, and the result is that
 *  text; a material without it, with a value of another form or length, or with another key throws
 *  unverified. So whoever carries the material cannot make this device seal with X25519 alone to a
 *  node that states a hybrid sealing key. For a binding that states no hash the result is null,
 *  and seal_hybrid of the material is not read, whatever it holds. */
function readSealHybrid(material, binding) {
  if (binding.sealHybridHash === null) return null;
  const carried = member(material, "seal_hybrid");
  const key = b64uOfLength(carried, HYBRID_PUBLIC_BYTES);
  if (key === null || !equal(sha256(key), binding.sealHybridHash)) throw unverified("hybrid sealing key");
  return carried;
}

/** Verifies the attestation document of a node of platform nitro (COSE_Sign1 over a CBOR payload)
 *  against the AWS Nitro Enclaves root certificates and returns {pcr0, pcr1, pcr2, binding}: the
 *  measurement (lower-case hexadecimal) and the binding read from user_data. The certificates are
 *  judged at the time the document states. A document of an enclave in debug mode (a PCR that is
 *  all zero) does not verify. Throws unverified. */
function verifyAttestation(document) {
  let cose = null;
  let header = null;
  let fields = null;
  try {
    cose = cborDecode(document);
    if (!Array.isArray(cose) || cose.length !== 4 || !(cose[0] instanceof Uint8Array) || !(cose[1] instanceof Map) ||
        !(cose[2] instanceof Uint8Array) || !(cose[3] instanceof Uint8Array)) {
      throw malformed("cose");
    }
    header = cborDecode(cose[0]);
    fields = cborDecode(cose[2]);
  } catch (error) {
    if (failureCode(error) === "cancelled") throw error;
    throw unverified("document form");
  }
  const signature = cose[3];
  if (!(header instanceof Map) || header.size !== 1 || header.get(1) !== -35 || signature.length !== 96) {
    throw unverified("document algorithm");
  }
  if (!(fields instanceof Map)) throw unverified("document fields");
  const timestamp = fields.get("timestamp");
  const pcrs = fields.get("pcrs");
  const certificate = fields.get("certificate");
  const bundle = fields.get("cabundle");
  const userData = fields.get("user_data");
  if (typeof fields.get("module_id") !== "string" || fields.get("digest") !== "SHA384" ||
      !Number.isSafeInteger(timestamp) || timestamp < 0 || !(pcrs instanceof Map) ||
      !(certificate instanceof Uint8Array) || !Array.isArray(bundle) || bundle.length < 1 ||
      !(userData instanceof Uint8Array)) {
    throw unverified("document fields");
  }
  for (const authority of bundle) {
    if (!(authority instanceof Uint8Array)) throw unverified("document fields");
  }
  const measurement = {};
  for (const index of [0, 1, 2]) {
    const value = pcrs.get(index);
    if (!(value instanceof Uint8Array) || value.length !== 48) throw unverified("measurement");
    if (/^0+$/.test(hex(value))) throw unverified("debug mode");
    measurement["pcr" + index] = hex(value);
  }
  // The chain: the leaf is certificate, the intermediates are the elements of cabundle from the
  // second on, the anchors are the root certificates of this program.
  const leaf = b64u(certificate);
  const chain = native.x509Verify({
    leaf: leaf, intermediates: bundle.slice(1).map(b64u), anchors: trust().nitroRoots,
    atEpochS: Math.floor(timestamp / 1000),
  });
  if (!isObject(chain) || chain.ok !== true) throw unverified("certificate chain");
  const key = native.x509PublicKey(leaf);
  if (!isObject(key) || key.algorithm !== "ec" || key.bits !== 384) throw unverified("certificate key");
  const signed = native.ecdsaVerify({
    curve: "p384", hash: "sha384", format: "raw", publicKey: key.publicKey,
    message: b64u(coseSignedBytes(cose[0], cose[2])), signature: b64u(signature),
  });
  if (signed !== true) throw unverified("document signature");
  return {
    pcr0: measurement.pcr0, pcr1: measurement.pcr1, pcr2: measurement.pcr2, binding: readBinding(userData, false),
  };
}

/** Reads the document of a development node: UTF-8 JSON {v: 4, platform: "local", binding} without
 *  a signature. Returns its binding. Throws unverified. */
function readLocalDocument(document) {
  const fields = jsonOfBytes(document);
  const binding = b64uBytes(member(fields, "binding"));
  if (!isObject(fields) || fields.v !== 4 || fields.platform !== "local" || binding === null) {
    throw unverified("local document");
  }
  return readBinding(binding, true);
}

// ---- The record of a release in the public ledger ----

const PROOF_MAX_BYTES = 65536;
const PROOF_PATH_HASHES = 64;
const PROOF_PAYLOAD_TYPE = "application/vnd.in-toto+json";
const PROOF_PREDICATE_TYPE = "https://pickle.com/credential-enclave/statement/v4";
const PROOF_TOKEN_ISSUER = "https://token.actions.githubusercontent.com";

function isHex(value, length) {
  return typeof value === "string" && value.length === length && /^[0-9a-f]+$/.test(value);
}

/** Reads a release statement of the kind given (node, program, definitions) from the predicate of
 *  an in-toto statement: the members of that kind in their forms, with release in the form of the
 *  tag of that kind. Returns the statement or null. Other members are not read. */
function readReleaseStatement(predicate, kind) {
  if (!isObject(predicate) || predicate.kind !== kind || typeof predicate.release !== "string" ||
      !isHex(predicate.git_commit, 40)) {
    return null;
  }
  const read = { kind: kind, release: predicate.release, git_commit: predicate.git_commit };
  if (kind === "node") {
    if (!/^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$/.test(read.release)) return null;
    for (const name of ["pcr0", "pcr1", "pcr2"]) {
      if (!isHex(predicate[name], 96) || /^0+$/.test(predicate[name])) return null;
      read[name] = predicate[name];
    }
    return read;
  }
  if (!isHex(predicate.sha256, 64)) return null;
  read.sha256 = predicate.sha256;
  if (kind === "program") {
    if (!Number.isSafeInteger(predicate.version) || predicate.version < 1 ||
        read.release !== "secure-program-v" + String(predicate.version)) {
      return null;
    }
    read.version = predicate.version;
    return read;
  }
  return kind === "definitions" && /^definitions-v[0-9]+$/.test(read.release) ? read : null;
}

/** The bytes the signature of a DSSE envelope covers (its pre-authentication encoding). */
function preAuthentication(payloadType, payload) {
  const type = utf8(payloadType);
  return concat(utf8("DSSEv1 " + type.length + " "), type, utf8(" " + payload.length + " "), payload);
}

/** The root of the Merkle tree of size leaves (RFC 6962) in which the leaf index has the hash
 *  leaf, by the audit path from that leaf upwards; null when the index is not below the size and
 *  when the path is shorter or longer than the way from that leaf to the root. */
function auditRoot(leaf, index, size, path) {
  if (!(index < size)) return null;
  const inner = new Uint8Array([0x01]);
  let node = index;
  let last = size - 1;
  let root = leaf;
  for (const sibling of path) {
    if (last === 0) return null;
    if (node % 2 === 1 || node === last) {
      root = sha256(concat(inner, sibling, root));
      while (node % 2 === 0 && node !== 0) {
        node = Math.floor(node / 2);
        last = Math.floor(last / 2);
      }
    } else {
      root = sha256(concat(inner, root, sibling));
    }
    node = Math.floor(node / 2);
    last = Math.floor(last / 2);
  }
  return last === 0 ? root : null;
}

/** Whether checkpoint is the note of the head of the tree of treeSize leaves with the root
 *  rootHash that log signed. The part before the first empty line, with the line feed that ends
 *  it, is the note: its first line is not empty, its second line the size in decimal and its third
 *  line the standard base64 of the root. A line after the empty line is a line of the log when it
 *  is U+2014, a space, a name, a space and the standard base64 of more than four bytes that begin
 *  with the first four bytes of the identifier of the log. The checkpoint holds at least one line
 *  of the log, and the bytes after the first four of every line of the log are an ECDSA signature
 *  of the log key over the note. */
function checkpointSigned(checkpoint, treeSize, rootHash, log) {
  if (typeof checkpoint !== "string") return false;
  const cut = checkpoint.indexOf("\n\n");
  if (cut < 0) return false;
  const lines = checkpoint.slice(0, cut).split("\n");
  const stated = lines.length >= 3 ? b64Bytes(lines[2]) : null;
  if (lines[0] === "" || lines[1] !== String(treeSize) || stated === null || !equal(stated, rootHash)) return false;
  const note = utf8(checkpoint.slice(0, cut) + "\n");
  const head = String.fromCharCode(0x2014) + " ";
  let signed = false;
  for (const line of checkpoint.slice(cut + 2).split("\n")) {
    const space = line.indexOf(" ", 2);
    const named = line.slice(0, 2) === head && space > 2 ? b64Bytes(line.slice(space + 1)) : null;
    if (named === null || named.length <= 4 || !equal(named.subarray(0, 4), log.hint)) continue;
    if (!ecdsaSigned(log.key, "sha256", note, named.subarray(4))) return false;
    signed = true;
  }
  return signed;
}

/** Verifies the record of a release in the public ledger (proof: a Sigstore bundle as GitHub
 *  writes it for an attestation) for the kind of release expected and returns the release
 *  statement it holds. The checks, in this order: the form of the bundle; the release statement
 *  (the predicate of the in-toto statement of the envelope); the time the ledger took the entry;
 *  the certificate (issued by a certificate authority of this program, and valid with it at that
 *  time); what the certificate states of the run (the public repository, the tag and the commit
 *  of the statement, a push); the signature of the envelope; the entry of the ledger (its body,
 *  its signed entry timestamp, its inclusion proof and its checkpoint). Throws unverified with the
 *  first check that fails. */
function verifyProof(proof, kind) {
  const held = trust();
  const material = member(proof, "verificationMaterial");
  const certificateText = member(member(material, "certificate"), "rawBytes");
  const entries = member(material, "tlogEntries");
  const envelope = member(proof, "dsseEnvelope");
  const payloadText = member(envelope, "payload");
  const payloadType = member(envelope, "payloadType");
  const signatures = member(envelope, "signatures");
  if (!isObject(proof) || typeof certificateText !== "string" || !Array.isArray(entries) || entries.length !== 1 ||
      !isObject(entries[0]) || typeof payloadText !== "string" || typeof payloadType !== "string" ||
      !Array.isArray(signatures) || signatures.length !== 1 || typeof member(signatures[0], "sig") !== "string" ||
      !soundJson(proof, 0) || jsonBytes(proof).length > PROOF_MAX_BYTES) {
    throw unverified("proof form");
  }
  const entry = entries[0];

  const payload = b64Bytes(payloadText);
  const attested = payload === null ? undefined : jsonOfBytes(payload);
  const statement = payloadType === PROOF_PAYLOAD_TYPE && member(attested, "predicateType") === PROOF_PREDICATE_TYPE
    ? readReleaseStatement(member(attested, "predicate"), kind) : null;
  if (statement === null) throw unverified("release statement");

  const integratedTime = countOf(member(entry, "integratedTime"));
  if (integratedTime === null) throw unverified("entry time");

  const leafDer = b64Bytes(certificateText);
  const leaf = leafDer === null ? null : readCertificate(leafDer);
  const hash = leaf === null ? undefined : OID_ECDSA_HASHES[leaf.algorithm];
  const authority = leaf === null || hash === undefined ? undefined : held.authorities.find(function (item) {
    return item.root !== null && item.intermediate !== null && equal(leaf.issuer, item.intermediate.subject) &&
      ecdsaSigned(ecKey(item.intermediate.key), hash, leaf.tbs, leaf.signature);
  });
  if (authority === undefined) throw unverified("certificate issuer");
  for (const certificate of [leaf, authority.intermediate, authority.root]) {
    if (!(certificate.notBefore <= integratedTime && integratedTime <= certificate.notAfter)) {
      throw unverified("certificate validity");
    }
  }
  if (certificateAuthority(leaf)) throw unverified("certificate authority");

  const run = [
    [8, PROOF_TOKEN_ISSUER], [12, held.repository.address], [13, statement.git_commit],
    [14, "refs/tags/" + statement.release], [15, held.repository.id], [17, held.repository.owner_id], [20, "push"],
  ];
  for (const item of run) {
    if (fulcioText(leaf, item[0]) !== item[1]) throw unverified("run " + item[0]);
  }

  const signature = b64Bytes(member(signatures[0], "sig"));
  const leafKey = ecKey(leaf.key);
  if (signature === null || leafKey === null || leafKey.curve !== "p256" ||
      !ecdsaSigned(leafKey, "sha256", preAuthentication(payloadType, payload), signature)) {
    throw unverified("statement signature");
  }

  const keyId = b64Bytes(member(member(entry, "logId"), "keyId"));
  const logId = keyId === null || keyId.length !== 32 ? "" : hex(keyId);
  const log = held.logs.find(function (item) { return item.id === logId; });
  if (log === undefined) throw unverified("ledger");
  const bodyText = member(entry, "canonicalizedBody");
  const body = b64Bytes(bodyText);
  const record = body === null ? undefined : jsonOfBytes(body);
  const spec = member(record, "spec");
  const payloadHash = member(spec, "payloadHash");
  if (member(record, "kind") !== "dsse" || member(record, "apiVersion") !== "0.0.1" ||
      member(payloadHash, "algorithm") !== "sha256" || member(payloadHash, "value") !== hex(sha256(payload))) {
    throw unverified("entry body");
  }
  const logged = member(spec, "signatures");
  const first = Array.isArray(logged) && logged.length === 1 ? logged[0] : undefined;
  const loggedSignature = b64Bytes(member(first, "signature"));
  const verifier = b64Bytes(member(first, "verifier"));
  const verifierText = verifier === null ? null : utf8Text(verifier);
  const loggedCertificate = verifierText === null ? null : pemCertificate(verifierText);
  if (loggedSignature === null || !equal(loggedSignature, signature) || loggedCertificate === null ||
      !equal(loggedCertificate, leafDer)) {
    throw unverified("entry signature");
  }
  const logIndex = countOf(member(entry, "logIndex"));
  const timestamp = b64Bytes(member(member(entry, "inclusionPromise"), "signedEntryTimestamp"));
  const promised = logIndex === null ? null : utf8("{\"body\":\"" + bodyText + "\",\"integratedTime\":" +
    String(integratedTime) + ",\"logID\":\"" + log.id + "\",\"logIndex\":" + String(logIndex) + "}");
  if (promised === null || timestamp === null || !ecdsaSigned(log.key, "sha256", promised, timestamp)) {
    throw unverified("entry timestamp");
  }
  const inclusion = member(entry, "inclusionProof");
  const leafIndex = countOf(member(inclusion, "logIndex"));
  const treeSize = countOf(member(inclusion, "treeSize"));
  const rootHash = b64Bytes(member(inclusion, "rootHash"));
  const hashes = member(inclusion, "hashes");
  let path = Array.isArray(hashes) && hashes.length <= PROOF_PATH_HASHES ? [] : null;
  for (const item of path === null ? [] : hashes) {
    const sibling = b64Bytes(item);
    if (sibling === null || sibling.length !== 32) {
      path = null;
      break;
    }
    path.push(sibling);
  }
  const root = path === null || leafIndex === null || treeSize === null || rootHash === null || rootHash.length !== 32
    ? null : auditRoot(sha256(concat(new Uint8Array([0x00]), body)), leafIndex, treeSize, path);
  if (root === null || !equal(root, rootHash)) throw unverified("inclusion proof");
  if (!checkpointSigned(member(member(inclusion, "checkpoint"), "envelope"), treeSize, rootHash, log)) {
    throw unverified("checkpoint");
  }
  return statement;
}

// ---- The operator signature ----

/** The bytes an operator signature covers for a release statement and an env. */
function operatorApprovalBytes(statement, env) {
  const subject = statement.kind === "node" ? statement.pcr0 + "." + statement.pcr1 + "." + statement.pcr2
    : statement.kind === "program" ? String(statement.version) + "." + statement.sha256 : statement.sha256;
  return utf8("pickle.secure.v4.operator-approval\n" + env + "\n" + statement.kind + "\n" + statement.release +
    "\n" + statement.git_commit + "\n" + subject + "\n");
}

/** Verifies an operator signature {v, env, key, sig} for a verified release statement and the
 *  env of the verifier: its env is that env, its key is an operator signing key of this program,
 *  and its sig is the ECDSA P-256 SHA-256 signature (ASN.1 DER) of that key over the bytes made
 *  from the statement and that env. Throws unverified. */
function verifyOperatorSignature(signature, statement, env) {
  const sig = b64uBytes(member(signature, "sig"));
  const key = trust().operatorKeys.find(function (item) { return item.key === member(signature, "key"); });
  if (!isObject(signature) || signature.v !== 4 || signature.env !== env || sig === null || key === undefined ||
      !ecdsaSigned(key.public, "sha256", operatorApprovalBytes(statement, env), sig)) {
    throw unverified("operator signature");
  }
}

// ---- A node ----

// The documents this runtime verified, by the hexadecimal SHA-256 of their bytes: what verifyNode
// returned for them. A node hands out one document while it runs. The table lives in the memory
// of the runtime only.
const verifiedDocuments = new Map();

/** Verifies a node from its verification material {document, proof, operator_signature,
 *  seal_hybrid} for a verifier {env, log, format} and returns {node, sign_pk, seal_pk, role} read
 *  from the binding of its document. For a node whose binding states a hybrid sealing key the
 *  result holds seal_hybrid_pk as well (that key, the base64url of 1,216 bytes): a seal to such a
 *  node is a hybrid seal to that key and never a seal to seal_pk. The conditions, in this order:
 *  attestation (the attestation document verifies, and the material keeps the rule of the hybrid
 *  sealing key of readSealHybrid), proof (the proof is the record of a node release in the public
 *  ledger whose measurement is the one of the document), operator_signature (the operator
 *  signature approves that release for the env of the verifier), placement (the env, the log store
 *  and the log format of the binding are those of the verifier). The role of a node is no
 *  condition: a node of either role (call, reserve) takes user keys, and a binding that states
 *  another role is no binding. A verifier whose env is local takes the document of a development
 *  node instead of the first three conditions, and judges the rule of the hybrid sealing key on
 *  its binding. A verifier whose log is null compares no log store. Throws node_unverified whose
 *  message names the first condition that does not hold. */
function verifyNodeFor(material, verifier) {
  const failed = function (condition) { return fail("node_unverified", condition); };
  const document = b64uBytes(member(material, "document"));
  if (document === null) throw failed("attestation");
  let binding = null;
  let sealHybrid = null;
  if (verifier.env === "local") {
    try {
      binding = readLocalDocument(document);
      sealHybrid = readSealHybrid(material, binding);
    } catch (error) {
      throw failed("attestation");
    }
  } else {
    let attested = null;
    try {
      attested = verifyAttestation(document);
      sealHybrid = readSealHybrid(material, attested.binding);
    } catch (error) {
      throw failed("attestation");
    }
    let statement = null;
    try {
      statement = verifyProof(member(material, "proof"), "node");
      if (statement.pcr0 !== attested.pcr0 || statement.pcr1 !== attested.pcr1 || statement.pcr2 !== attested.pcr2) {
        throw unverified("measurement");
      }
    } catch (error) {
      throw failed("proof");
    }
    try {
      verifyOperatorSignature(member(material, "operator_signature"), statement, verifier.env);
    } catch (error) {
      throw failed("operator_signature");
    }
    binding = attested.binding;
  }
  if (binding.env !== verifier.env) throw failed("placement");
  if (verifier.log !== null && (!isLogStore(binding.log) || !sameLogStore(binding.log, verifier.log) ||
      binding.format !== verifier.format)) {
    throw failed("placement");
  }
  const verified = {
    node: b64u(binding.sign), sign_pk: b64u(binding.sign), seal_pk: b64u(binding.seal), role: binding.role,
  };
  if (sealHybrid !== null) verified.seal_hybrid_pk = sealHybrid;
  return verified;
}

/** Verifies a node for this device: the env is the env of the device, the log store the value of
 *  that env in LOG_STORES, and the log format LOG_FORMAT. A device
 *  whose env is local gives the user key to development nodes only, and compares no log store.
 *  A document that verified once in this runtime is not verified again. The hybrid sealing key
 *  travels beside the document, so its rule is judged on every material: with a document that
 *  verified with a hybrid sealing key, seal_hybrid of the material is the text that verified (the
 *  base64url of bytes has one text), and a material without it or with another one is the material
 *  of no node. Throws node_unverified. */
function verifyNode(material) {
  const document = b64uBytes(member(material, "document"));
  if (document === null) throw fail("node_unverified", "attestation");
  const digest = hex(sha256(document));
  const kept = verifiedDocuments.get(digest);
  if (kept !== undefined) {
    if (kept.seal_hybrid_pk !== undefined && member(material, "seal_hybrid") !== kept.seal_hybrid_pk) {
      throw fail("node_unverified", "attestation");
    }
    return kept;
  }
  const env = deviceEnv();
  const store = LOG_STORES[env];
  if (env !== "local" && store === undefined) throw fail("node_unverified", "placement");
  const verified = verifyNodeFor(material, {
    env: env, log: env === "local" ? null : store, format: LOG_FORMAT,
  });
  verifiedDocuments.set(digest, verified);
  return verified;
}

/** Opens a value a node signed, {body, sig}: the signature is the Ed25519 signature of signPk
 *  over the purpose line followed by the bytes of body as they were received, and the body is
 *  read as JSON only after the signature verified. Returns the object of the body when its v is
 *  4, or null. */
function openSigned(signed, signPk, purposeLine) {
  const body = b64uBytes(member(signed, "body"));
  const sig = member(signed, "sig");
  if (body === null || typeof sig !== "string" || b64uOfLength(sig, 64) === null) return null;
  let valid = false;
  try {
    valid = native.ed25519Verify(signPk, b64u(concat(utf8(purposeLine), body)), sig) === true;
  } catch (error) {
    if (failureCode(error) === "cancelled") throw error;
    valid = false;
  }
  const value = valid ? jsonOfBytes(body) : undefined;
  return isObject(value) && value.v === 4 ? value : null;
}
