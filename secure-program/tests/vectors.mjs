// The comparison of the program with protocol/vectors.json: the cases of what more than one
// component computes give, in the implementation of the program, the results that file states.
// The node program (Rust) and the secure program (JavaScript) implement the same formats apart.
import crypto from "node:crypto";
import fs from "node:fs";

import * as c from "./crypto.mjs";
import { Device, World, buildSource, hybridKeyPair, hybridOpen, probeSource } from "./harness.mjs";

// What the comparison calls inside the program.
const PROBED = [
  "b64uBytes", "deriveKeys", "recordKey", "recordAad", "sealRecord", "openRecord", "registrationProof", "readBinding",
  "isLogStore", "readLocalDocument", "logPrefix", "parseName", "openBody", "currentSetting", "renewCommand",
  "setCommand", "offCommand", "depositCommand", "sealCommand", "readReply", "openSigned", "listRequest",
  "signedAuthorization", "operatorApprovalBytes", "readReleaseStatement", "verifyProof", "verifyOperatorSignature",
  "verifyNodeFor", "isSiteHost", "isSitePhone", "readSites", "readSecretPlaintext", "secretPlaintext",
  "readOneTime", "originPhone",
  "SECRET_NAME", "VAULT_PADDED_BYTES", "VAULT_VALUE_BYTES", "ONE_TIME_VALUE_BYTES",
  "originHost",
  "HYBRID_KEM", "hybridKeyPair", "hybridEncapsulate", "hybridDecapsulate", "hybridSeal", "hybridLogKey",
  "logBodySecret", "readSealHybrid",
];

// The check of verifyProof that each reason of a failed verification belongs to.
const PROOF_CHECKS = [
  [/^proof form$/, 1], [/^release statement$/, 2], [/^entry time$/, 3], [/^certificate /, 4], [/^run /, 5],
  [/^statement signature$/, 6], [/^(ledger|entry body|entry signature|entry timestamp|inclusion proof|checkpoint)$/, 7],
];

/** The trust values of the vectors in the form the program carries them. */
function trustOf(given) {
  const spkiPoint = (encoded) => {
    const spki = c.bytes(encoded);
    return c.b64u(spki.subarray(spki.length - 65));
  };
  return {
    nitro_roots: given.nitro_roots, certificate_authorities: given.certificate_authorities,
    transparency_logs: given.transparency_logs.map(spkiPoint), repository: given.repository,
    operator_keys: given.operator_keys,
  };
}

/** A runtime of the program with its inner functions, on a bridge whose random bytes and whose
 *  HPKE ephemeral key are what a case states. The 64 random bytes of a hybrid seal are the eseed
 *  of its case. */
function probeRuntime(trust) {
  const world = new World({ nodes: 0 });
  const device = new Device(world, { userId: "user-7f3a" });
  const control = { random: [], seed: null };
  const bridge = Object.assign({}, device.bridge(), {
    randomBytes: (n) => (control.random.length > 0 ? control.random.shift() : c.b64u(crypto.randomBytes(n))),
    hpkeSeal: (args) => {
      const sealed = c.hpkeSeal(c.bytes(args.recipientPublicKey), c.bytes(args.info), c.bytes(args.aad),
        c.bytes(args.plaintext), control.seed === null ? undefined : control.seed);
      return { enc: c.b64u(sealed.enc), ciphertext: c.b64u(sealed.ciphertext) };
    },
  });
  device.load(probeSource(buildSource(trust === undefined ? {} : { trust: trust }), PROBED), Object.freeze(bridge));
  return { probe: device.probe, control: control };
}

function plain(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value));
}

function same(a, b) {
  return JSON.stringify(plain(a)) === JSON.stringify(plain(b));
}

/** Whether a call throws. */
function throws(work) {
  try {
    work();
    return false;
  } catch (error) {
    return true;
  }
}

/** What a call returns, or null when it throws. */
function attempt(work) {
  try {
    return work();
  } catch (error) {
    return null;
  }
}

/** Compares the program with the vectors of a file. Returns {compared, failures}: the number of
 *  comparisons made, and one line for every comparison that did not hold. */
export function compareVectors(file) {
  const vectors = JSON.parse(fs.readFileSync(file, "utf8"));
  const failures = [];
  let compared = 0;
  const expect = (name, holds) => {
    compared += 1;
    if (!holds) failures.push(name);
  };
  const { probe, control } = probeRuntime();
  const text = (value) => c.utf8(value);

  // The strict base64url.
  for (const item of vectors.encoding.b64u) {
    const decoded = probe.b64uBytes(item.text);
    expect("encoding " + JSON.stringify(item.text), item.hex === null ? decoded === null : decoded !== null && Buffer.from(decoded).toString("hex") === item.hex);
  }

  // What is computed from a master key.
  const stated = vectors.keys;
  const key = probe.deriveKeys(stated.master_key);
  expect("keys", same(
    [key.signSeed, key.signPk, key.logSk, key.logPk, key.userKey, key.keyId, key.nameKey],
    [stated.sign_seed, stated.sign_pk, stated.log_private, stated.log_pk, stated.user_key, stated.key_id, stated.name_key]));
  expect("registration", probe.registrationProof(probe.deriveKeys(vectors.registration.master_key), vectors.registration.user_id) === vectors.registration.proof);

  // The credential records.
  for (const item of vectors.record.cases.concat([vectors.vault_secret.record])) {
    const holder = { userKey: item.user_key, keyId: item.key_id };
    expect("record key: " + item.name, probe.recordKey(item.user_key, item.id) === item.record_key);
    expect("record aad: " + item.name, Buffer.from(c.bytes(probe.recordAad(item.record))).toString("utf8") === item.aad_text);
    control.random = [item.nonce];
    expect("record seal: " + item.name, same(probe.sealRecord(holder, item.user_id, item.kind, item.provider, text(item.plaintext_text), item.id), item.record));
    const opened = probe.openRecord(holder, item.record);
    expect("record open: " + item.name, opened !== null && Buffer.from(opened).toString("utf8") === item.plaintext_text);
  }
  const first = vectors.record.cases[0];
  for (const item of vectors.record.refused) {
    expect("record refused: " + item.name, probe.openRecord({ userKey: first.user_key, keyId: first.key_id }, item.record) === null);
  }

  // The binding of a node.
  const binding = vectors.binding;
  const read = probe.readBinding(text(binding.binding_text), false);
  expect("binding", same([c.b64u(read.sign), c.b64u(read.seal), read.env, read.role, read.log, read.format],
    [binding.sign, binding.seal, binding.env, binding.role, binding.log, binding.format]));
  for (const item of binding.refused) {
    expect("binding refused: " + item.name, throws(() => probe.readBinding(text(item.binding_text), false)));
  }
  for (const item of binding.log_stores) expect("log store " + JSON.stringify(item.log), probe.isLogStore(item.log) === item.valid);
  expect("local document", c.b64u(probe.readLocalDocument(text(binding.local_document_text)).sign) === binding.sign);

  // The names and the contents of the records of the log.
  const log = vectors.log;
  const reader = { keyId: log.key_id, nameKey: log.name_key, logSk: log.body.log_private };
  expect("log prefix", probe.logPrefix(log.key_id) === log.prefix);
  for (const item of log.setting_names) {
    const parsed = probe.parseName(reader, "s", item.tail);
    expect("setting name " + item.tail, parsed !== null && parsed.time_ms === item.time_ms && parsed.rtime === item.rtime &&
      parsed.body_hash === item.body_hash && same([parsed.gen, parsed.state, parsed.days], [item.setting.gen, item.setting.state, item.setting.days]));
  }
  for (const item of log.event_names) {
    const parsed = probe.parseName(reader, "e", item.tail);
    expect("event name " + item.tail, parsed !== null && parsed.time_ms === item.time_ms &&
      same(parsed.kinds.map((entry) => [entry.kind, entry.count]), item.read_kinds));
  }
  for (const item of log.refused_names) {
    const head = log.prefix + "/" + item.family + "/";
    const tail = item.stated.startsWith(head) ? item.stated.slice(head.length) : item.stated.slice(item.stated.indexOf("/", item.stated.indexOf("/") + 1) + 1);
    expect("refused name: " + item.name, probe.parseName(reader, item.family, tail) === null);
  }
  const events = probe.openBody(reader, { body_hash: log.body.body_hash }, c.b64(c.bytes(log.body.content)));
  expect("log body", same(events, log.body.events));

  // The setting of the delegation.
  const settings = vectors.current_setting;
  const settingReader = { keyId: settings.key_id, nameKey: settings.name_key };
  const settingHead = probe.logPrefix(settings.key_id) + "/s/";
  for (const item of settings.cases) {
    const records = new Map();
    for (const name of item.names) {
      const parsed = name.startsWith(settingHead) ? probe.parseName(settingReader, "s", name.slice(settingHead.length)) : null;
      if (parsed !== null) records.set(name, parsed);
    }
    const result = probe.currentSetting(Array.from(records.values()), item.now_ms);
    expect("current setting: " + item.name, records.size === item.records && same(result, item.result));
  }

  // The commands, the answers, the lists and the statement of an authorization.
  const command = vectors.command;
  const sender = probe.deriveKeys(command.master_key);
  const node = { node: command.node, seal_pk: command.node_seal, sign_pk: command.node };
  // The command of a case as the program makes it for a node that states a hybrid sealing key
  // (hybrid) or for one that states none.
  const commandOf = (key, item, hybrid) => {
    const sent = JSON.parse(item.payload_text);
    const base = { user_id: sent.user_id, node: sent.node, challenge: sent.challenge, nonce: sent.nonce, hybrid: hybrid };
    return item.command === "renew" ? probe.renewCommand(key, base)
      : item.command === "set" ? probe.setCommand(key, base, sent.seen, sent.days, sent.first_gen)
        : item.command === "off" ? probe.offCommand(key, base, sent.first_gen)
          : probe.depositCommand(key, base, sent.one_time);
  };
  for (const item of command.cases) {
    const made = commandOf(sender, item, false);
    expect("command payload: " + item.name, JSON.stringify(made) === item.payload_text);
    control.seed = c.bytes(item.hpke_seed);
    expect("command envelope: " + item.name, same(probe.sealCommand(sender, node, made), item.envelope));
    control.seed = null;
  }
  const replies = vectors.reply;
  for (const item of replies.cases) {
    const opened = probe.openSigned(item.signed, replies.node, replies.signed_context_text);
    expect("reply open: " + item.name, same(opened, JSON.parse(item.body_text)));
    const one = { node: { node: replies.node, sign_pk: replies.node }, nonce: item.reply.nonce, type: item.reply.command };
    const taken = probe.readReply({ reply: item.signed }, one, item.reply.key_id);
    expect("reply read: " + item.name, taken !== null && taken.ok === item.reply.ok && same(taken.setting, item.reply.setting) && taken.deadline_ms === item.reply.deadline_ms);
    expect("reply for another command: " + item.name, probe.readReply({ reply: item.signed }, Object.assign({}, one, { nonce: "AAAAAAAAAAAAAAAAAAAAAA" }), item.reply.key_id) === null);
  }
  const lists = vectors.list;
  const lister = probe.deriveKeys(lists.master_key);
  for (const item of lists.cases) {
    const asked = item.request;
    expect("list request: " + item.name, same(probe.listRequest(lister, asked.nonce, asked.family, asked.after, asked.until_ms, asked.max_names, asked.sift), asked.signed));
    expect("list statement: " + item.name, same(probe.openSigned(item.statement.signed, lists.node, lists.statement_context_text), JSON.parse(item.statement.body_text)));
  }
  const begun = vectors.statement;
  expect("oauth_begin", same(probe.openSigned(begun.oauth_begin.signed, begun.node, begun.signed_context_text), JSON.parse(begun.oauth_begin.body_text)));

  // The bytes an operator signature covers.
  for (const item of vectors.operator_approval.cases) {
    const read = probe.readReleaseStatement(item.statement, item.statement.kind);
    expect("operator approval " + item.env + " " + item.statement.kind, read !== null &&
      Buffer.from(probe.operatorApprovalBytes(read, item.env)).toString("utf8") === item.signed_text);
  }
  for (const item of vectors.operator_approval.refused_statements) {
    expect("refused statement: " + item.name, probe.readReleaseStatement(item.statement, item.statement.kind) === null);
  }

  // The verifications, with the trust values of the vectors.
  const verification = vectors.verification;
  const verifier = probeRuntime(trustOf(verification.trust)).probe;
  for (const item of verification.proofs) {
    let check = 0;
    let statement = null;
    try {
      statement = verifier.verifyProof(item.proof, item.kind);
    } catch (error) {
      const found = PROOF_CHECKS.find((entry) => entry[0].test(String(error.message)));
      check = found === undefined ? -1 : found[1];
    }
    const subject = statement === null ? "" : statement.kind === "node" ? [statement.pcr0, statement.pcr1, statement.pcr2].join(".")
      : statement.kind === "program" ? statement.version + "." + statement.sha256 : statement.sha256;
    expect("proof: " + item.name, check === item.check && (check !== 0 || same(
      [statement.kind, statement.release, statement.git_commit, subject],
      [item.statement.kind, item.statement.release, item.statement.git_commit, item.statement.subject_text])));
  }
  for (const item of verification.operator_signatures) {
    const read = verifier.readReleaseStatement(item.statement, item.statement.kind);
    const refused = read === null || throws(() => verifier.verifyOperatorSignature(item.operator_signature, read, item.env));
    expect("operator signature: " + item.name, refused === (item.error !== ""));
  }
  // The verdict of a node: the condition that does not hold, or the node of the binding and the
  // hybrid sealing key of the node (sealHybrid: null for a node that states none).
  const nodeVerdict = (runtime, item, sealHybrid) => {
    let condition = "";
    let verified = null;
    try {
      verified = runtime.verifyNodeFor(item.material, {
        env: item.verifier.env, log: item.verifier.log, format: item.verifier.format,
      });
    } catch (error) {
      condition = String(error.message);
    }
    return condition === item.condition && (condition !== "" || (verified.node === JSON.parse(item.binding_text).sign &&
      verified.seal_hybrid_pk === (sealHybrid === null ? undefined : sealHybrid)));
  };
  for (const item of verification.nodes) expect("node: " + item.name, nodeVerdict(verifier, item, null));

  // The form of a named secret.
  const secrets = vectors.vault_secret;
  for (const item of secrets.names) expect("secret name " + JSON.stringify(item.text), probe.SECRET_NAME.test(item.text) === item.valid);
  for (const item of secrets.hosts) expect("host " + JSON.stringify(item.text), probe.isSiteHost(item.text) === item.valid);
  for (const item of secrets.phones) expect("phone " + JSON.stringify(item.text), probe.isSitePhone(item.text) === item.valid);
  for (const item of secrets.reaches) {
    expect("places " + JSON.stringify(item.sites), (probe.readSites(item.sites) !== null) === item.valid);
  }
  for (const item of secrets.plaintexts) {
    const taken = probe.readSecretPlaintext(JSON.parse(item.plaintext_text));
    expect("secret plaintext: " + item.name, item.valid ? same(taken, { value: item.read.value, name: item.read.name, sites: item.read.sites, source: item.read.source }) : taken === null);
  }
  expect("pad steps", same(probe.VAULT_PADDED_BYTES, secrets.pad_steps) && probe.VAULT_VALUE_BYTES === secrets.limits.stored_value_bytes &&
    probe.ONE_TIME_VALUE_BYTES === secrets.limits.one_time_value_bytes);
  // The host a row shows of an origin a node took is the host the node compares with the hosts of
  // a value. An origin without such a host (an empty one in the file) has no host to compare.
  for (const item of vectors.vault_reach.origins) {
    if (item.valid && item.host !== "") expect("host of the origin " + item.text, probe.originHost(item.text) === item.host);
    // The number a row shows of the origin of a call is the number the node compares, without "tel:".
    if (item.valid) {
      expect("phone of the origin " + item.text,
        probe.originPhone(item.text) === (item.phone === null ? null : item.phone.slice(4)));
    }
  }
  // The places of the cases a node judges are places this program reads.
  for (const item of vectors.vault_reach.admits) {
    expect("places of the case " + JSON.stringify([item.sites, item.origin]), probe.readSites(item.sites) !== null);
  }
  for (const item of secrets.padding) {
    let length = null;
    try {
      length = probe.secretPlaintext("v".repeat(item.value_bytes), item.name, item.sites, "device").length;
    } catch (error) {
      length = String(error.code);
    }
    expect("padding of a value of " + item.value_bytes + " bytes", length === item.padded_bytes);
  }
  for (const item of secrets.values) {
    const stored = !throws(() => probe.secretPlaintext(item.value, "SHOP_PIN", ["shop.example"], "device"));
    const oneTime = probe.readOneTime({ id: "n9Z5QwhOttmGGPA8PDR4Hg", name: "SHOP_PIN", sites: ["shop.example"], value: item.value }) !== null;
    expect("value " + JSON.stringify(item.value), stored === item.stored && oneTime === item.one_time);
  }
  expect("operator plaintext", probe.readSecretPlaintext(JSON.parse(secrets.operator_plaintexts.vault_secret)) !== null);
  for (const item of vectors.one_time.cases) {
    expect("one-time value: " + item.name, (probe.readOneTime(item.one_time) !== null) === item.valid);
  }

  // The hybrid seal. The KEM: the key pair of a seed, an encapsulation and its decapsulation.
  const hybrid = vectors.hybrid;
  const kem = hybrid.kem;
  const kemPair = probe.hybridKeyPair(kem.seed);
  const encapsulated = attempt(() => probe.hybridEncapsulate(c.bytes(kem.public), c.bytes(kem.eseed)));
  expect("hybrid kem", probe.HYBRID_KEM === kem.name && c.b64u(kemPair.publicKey) === kem.public && encapsulated !== null &&
    same([c.b64u(encapsulated.enc), c.b64u(encapsulated.secret)], [kem.enc, kem.shared_secret]) &&
    c.b64u(probe.hybridDecapsulate(kemPair, c.bytes(kem.enc))) === kem.shared_secret);
  // A seal of the program with the eseed of a case is the seal of the case. The program opens no
  // hybrid seal: its decapsulation opens the cases with the key schedule of the test models
  // (hybridOpen of harness.mjs) and opens none of the refused ones, so the node of the tests opens
  // what a node opens.
  for (const item of hybrid.seal.cases) {
    control.random = [item.eseed];
    const sealed = attempt(() => probe.hybridSeal(
      c.bytes(item.recipient_public), text(item.info_text), text(item.aad_text), c.bytes(item.plaintext)));
    expect("hybrid seal: " + item.name, control.random.length === 0 && same(sealed, { enc: item.enc, ciphertext: item.ct }));
    const recipient = hybridKeyPair(c.bytes(item.recipient_seed));
    const opened = attempt(() => hybridOpen(
      recipient, c.bytes(item.enc), text(item.info_text), text(item.aad_text), c.bytes(item.ct)));
    expect("hybrid open: " + item.name, c.b64u(recipient.publicKey) === item.recipient_public && opened !== null &&
      c.b64u(opened) === item.plaintext);
  }
  for (const item of hybrid.seal.refused) {
    expect("hybrid open refused: " + item.name, throws(() => hybridOpen(
      hybridKeyPair(c.bytes(item.recipient_seed)), c.bytes(item.enc), text(item.info_text), text(item.aad_text), c.bytes(item.ct))));
  }

  // The hybrid log key of an account and the hybrid contents of the records of its log.
  const account = hybrid.account;
  const holder = probe.deriveKeys(account.master_key);
  expect("hybrid log key", c.b64u(probe.hybridLogKey(holder).publicKey) === account.log_hybrid_pk &&
    c.b64u(probe.hybridKeyPair(account.log_hybrid_seed).publicKey) === account.log_hybrid_pk &&
    c.b64u(c.deriveKeys(c.bytes(account.master_key)).logHybridSeed) === account.log_hybrid_seed);
  const bodies = hybrid.log_body;
  expect("hybrid log body: the key of the contents", bodies.log_hybrid_pk === account.log_hybrid_pk);
  expect("hybrid log body: the body secret", probe.logBodySecret(holder, c.bytes(bodies.enc)) === bodies.body_secret);
  for (const item of bodies.cases) {
    expect("hybrid log body: " + item.name, same(probe.openBody(holder, { body_hash: item.body_hash }, c.b64(c.bytes(item.body))), item.events));
  }
  for (const item of bodies.refused) {
    const content = c.bytes(item.body);
    expect("hybrid log body refused: " + item.name, probe.openBody(holder, { body_hash: c.b64u(c.sha256(content)) }, c.b64(content)) === null);
  }

  // The binding of a node that states a hybrid sealing key, and the key its material carries.
  const bound = hybrid.binding;
  const hybridBinding = probe.readBinding(text(bound.binding_text), false);
  expect("hybrid binding", same(
    [c.b64u(hybridBinding.sign), c.b64u(hybridBinding.seal), hybridBinding.env, hybridBinding.role, hybridBinding.log,
      hybridBinding.format, c.b64u(hybridBinding.sealHybridHash)],
    [bound.sign, bound.seal, bound.env, bound.role, bound.log, bound.format, bound.seal_hybrid_hash]));
  for (const item of bound.refused) {
    expect("hybrid binding refused: " + item.name, throws(() => probe.readBinding(text(item.binding_text), false)));
  }
  expect("hybrid local document", c.b64u(probe.readLocalDocument(text(bound.local_document_text)).sealHybridHash) === bound.seal_hybrid_hash);
  expect("hybrid sealing key of a binding",
    attempt(() => probe.readSealHybrid({ seal_hybrid: bound.seal_hybrid }, hybridBinding)) === bound.seal_hybrid &&
    throws(() => probe.readSealHybrid({}, hybridBinding)) && throws(() => probe.readSealHybrid({ seal_hybrid: kem.public }, hybridBinding)));
  // A binding without the member states no hybrid sealing key, and the key of a material is not read.
  expect("binding without a hybrid sealing key", read.sealHybridHash === null && probe.readSealHybrid({ seal_hybrid: 5 }, read) === null);
  const hybridVerifier = probeRuntime(trustOf(hybrid.verification.trust)).probe;
  for (const item of hybrid.verification.nodes) expect("hybrid node: " + item.name, nodeVerdict(hybridVerifier, item, item.seal_hybrid));

  // The commands for a node that states a hybrid sealing key.
  const hybridCommand = hybrid.command;
  const hybridSender = probe.deriveKeys(hybridCommand.master_key);
  const hybridNode = {
    node: hybridCommand.node, seal_pk: bound.seal, sign_pk: hybridCommand.node, seal_hybrid_pk: hybridCommand.node_seal_hybrid,
  };
  for (const item of hybridCommand.cases) {
    const made = commandOf(hybridSender, item, true);
    expect("hybrid command payload: " + item.name, JSON.stringify(made) === item.payload_text);
    control.random = [item.eseed];
    expect("hybrid command envelope: " + item.name,
      same(attempt(() => probe.sealCommand(hybridSender, hybridNode, made)), item.envelope) && control.random.length === 0);
  }
  return { compared: compared, failures: failures };
}
