// The model of what a secure program runs against, for the tests: the bridge primitives of an app
// build with protected screens, the routes of the backend, and the nodes with their log store.
// The model counts the requests and has switches that delay requests and make them fail.
//
// The clock of the model is a value the tests move. nowMs and sleep of the bridge, the delays of
// the backend and the time of the nodes do not read real time: no test waits for real time.
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { assemble } from "../build.mjs";
import * as c from "./crypto.mjs";
import * as party from "./parties.mjs";

export const DAY_MS = 86400000;
const RTIME_TOP = 9999999999999;

export class SecureError extends Error {
  constructor(code, message) {
    super(message === undefined ? "" : String(message));
    this.name = "SecureError";
    this.code = code;
  }
}

// ---- The program under test ----

export const PARTIES = party.makeParties();
const TRUST_FOLDER = party.writeTrust(PARTIES);

/** The source of the program assembled with the trust values of the test parties. options:
 *  screens (the SHA-256 of a definition of the protected screens, or null for none), version (another version number), trust (other trust
 *  values, in the form the program carries them). */
export function buildSource(options) {
  const given = options || {};
  const source = assemble({ trust: given.trust === undefined ? TRUST_FOLDER : given.trust, screensDigest: given.screens });
  return given.version === undefined ? source : withVersion(source, given.version);
}

// The values and the actions of every protected screen, as screens/contract.json of this
// repository names them.
export const CONTRACT = JSON.parse(fs.readFileSync(
  path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "screens", "contract.json"), "utf8"));

// The SHA-256 of the definition of the protected screens the device of the tests holds. That
// definition draws every screen contract.json names: the tests of the program look at what the
// program hands a screen and takes from it, not at what a screen looks like.
export const HELD_DEFINITION = "the definition the device of the tests holds";
export const HELD_SCREENS = crypto.createHash("sha256").update(HELD_DEFINITION).digest("hex");

/** The SHA-256 a program names to have every protected screen of contract.json to open. */
export function bareScreens() {
  return HELD_SCREENS;
}

/** What a program released without a definition names: it opens no protected screen. */
export function emptyScreens() {
  return null;
}

/** The same source with the functions and values named put on the global __probe, so a check can
 *  call what the program computes inside. Only checks and tests evaluate such a source. */
export function probeSource(source, names) {
  const end = "\n})();\n";
  if (!source.endsWith(end)) throw new Error("the source does not end as the assembly writes it");
  const members = names.map((name) => name + ": " + name).join(", ");
  return source.slice(0, source.length - end.length) + "\n  globalThis.__probe = { " + members + " };" + end;
}

/** The same source with another version number. */
export function withVersion(source, version) {
  const line = /\n {2}const VERSION = [0-9]+;\n/;
  if (!line.test(source)) throw new Error("the source has no VERSION line");
  return source.replace(line, "\n  const VERSION = " + version + ";\n");
}

/** The same source naming another definition of the protected screens: its SHA-256. */
export function withScreens(source, digest) {
  const line = /\n {2}const SCREENS_DIGEST = (null|"[0-9a-f]{64}");\n/;
  if (!line.test(source)) throw new Error("the source has no SCREENS_DIGEST line");
  return source.replace(line, "\n  const SCREENS_DIGEST = " + JSON.stringify(digest) + ";\n");
}

/** The source of the program release of a version, as its tag holds it, or null in a checkout
 *  that does not hold that tag (a clone without the tags of the repository). */
export function releasedSource(version) {
  const shown = spawnSync("git", [
    "-C", path.dirname(fileURLToPath(import.meta.url)), "show",
    "secure-program-v" + version + ":secure-program/secure-program.js",
  ], { encoding: "utf8", maxBuffer: 16 * 1024 * 1024 });
  return shown.status === 0 ? shown.stdout : null;
}

// The log store of each env, as the program holds it.
export const LOG_STORES = {
  prod: { name: "character-credential-log-prod", region: "us-west-2", account: "553424001018", buckets: 1024 },
  dev: { name: "character-credential-log-dev", region: "us-west-2", account: "553424001018", buckets: 32 },
  alpha: { name: "character-credential-log-alpha", region: "us-west-2", account: "553424001018", buckets: 32 },
};

// ---- The clock ----

export class Clock {
  constructor(start) {
    this.now = start;
    this.timers = [];
    this.count = 0;
  }

  /** A promise that ends when the clock has moved ms further. */
  sleep(ms) {
    return new Promise((resolve) => {
      this.count += 1;
      this.timers.push({ at: this.now + Math.max(0, ms), order: this.count, resolve: resolve });
    });
  }

  /** Lets everything run that waits for no time. */
  async flush() {
    for (let i = 0; i < 3; i += 1) await new Promise((resolve) => setImmediate(resolve));
  }

  next(limit) {
    let found = null;
    for (const timer of this.timers) {
      if (timer.at > limit) continue;
      if (found === null || timer.at < found.at || (timer.at === found.at && timer.order < found.order)) found = timer;
    }
    return found;
  }

  fire(timer) {
    this.timers.splice(this.timers.indexOf(timer), 1);
    if (timer.at > this.now) this.now = timer.at;
    timer.resolve();
  }

  /** Moves the clock ms further, ending the sleeps that fall into that time in their order. */
  async advance(ms) {
    const target = this.now + ms;
    for (;;) {
      await this.flush();
      const timer = this.next(target);
      if (timer === null) break;
      this.fire(timer);
    }
    this.now = target;
    await this.flush();
  }

  /** Moves the clock until promise settles and returns its value (or throws its failure). */
  async until(promise, limitMs) {
    const outcome = { done: false, failed: false, value: undefined };
    Promise.resolve(promise).then(
      (value) => { outcome.done = true; outcome.value = value; },
      (error) => { outcome.done = true; outcome.failed = true; outcome.value = error; });
    const end = this.now + (limitMs === undefined ? 30 * 60000 : limitMs);
    for (;;) {
      await this.flush();
      if (outcome.done) break;
      const timer = this.next(end);
      if (timer === null) throw new Error("the promise did not settle within the time of the model");
      this.fire(timer);
    }
    if (outcome.failed) throw outcome.value;
    return outcome.value;
  }
}

/** A promise with its resolve: a response a test releases by hand. */
export function gate() {
  let open = null;
  const promise = new Promise((resolve) => { open = resolve; });
  return { promise: promise, open: open };
}

// ---- The records of the log store ----

export function logPrefix(keyId) {
  return c.sha256(c.utf8("pickle.secure.v4.log-prefix\n" + keyId)).toString("hex").slice(0, 32);
}

function rtimeOf(timeMs) {
  return String(RTIME_TOP - timeMs).padStart(13, "0");
}

function nameTag(nameKey, front) {
  return c.b64u(c.hmac("sha256", nameKey, c.utf8("pickle.secure.v4.log-name\n" + front)));
}

function leads(a, b) {
  if (a === null) return false;
  if (b === null) return true;
  if (a.gen !== b.gen) return a.gen > b.gen;
  if (a.state !== b.state) return a.state === "off";
  return a.state === "on" && a.days < b.days;
}

function sameSetting(a, b) {
  if (a === null || b === null) return a === b;
  return a.gen === b.gen && a.state === b.state && a.days === b.days;
}

function plainSetting(setting) {
  return setting === null ? null : { gen: setting.gen, state: setting.state, days: setting.days };
}

// ---- The hybrid seal of the models ----
//
// A node that states a hybrid sealing key opens the commands sealed to that key and seals the
// contents of its records with HPKE whose KEM is MLKEM768-X25519. The crypto of Node does not have
// that KEM in every version the tests run on, so the models take the KEM from the program itself,
// in a runtime of the assembled source that nothing else uses, and compute the rest of the seal
// with crypto.mjs. What the program computes for the KEM is compared with values of another origin
// elsewhere: with the vectors of its standards (kem.test.mjs) and with protocol/vectors.json
// (vectors.mjs).

export const HYBRID_KEM = "mlkem768-x25519";
const KEM_PROBED = ["hybridKeyPair", "hybridEncapsulate", "hybridDecapsulate"];
let kemRuntime = null;

function kem() {
  if (kemRuntime === null) {
    const context = vm.createContext({ native: Object.freeze(commonBridge(null, null)), SecureError: SecureError });
    vm.runInContext(probeSource(buildSource(), KEM_PROBED), context, { filename: "secure-program.js" });
    kemRuntime = context.__probe;
  }
  return kemRuntime;
}

/** The hybrid key pair of a seed (32 bytes): {publicKey (1,216 bytes), pair (what the KEM of the
 *  program decapsulates with)}. */
export function hybridKeyPair(seed) {
  const pair = kem().hybridKeyPair(c.b64u(seed));
  return { publicKey: Buffer.from(pair.publicKey), pair: pair };
}

/** The plaintext of a hybrid seal to a key pair of hybridKeyPair. Throws for a seal that does not
 *  open. */
export function hybridOpen(keyPair, enc, info, aad, ciphertext) {
  const schedule = c.hybridSchedule(Buffer.from(kem().hybridDecapsulate(keyPair.pair, enc)), info);
  return c.aeadOpen("chacha20poly1305", schedule.key, schedule.nonce, aad, ciphertext);
}

/** A sealer of the contents of records for a hybrid log public key: {enc, secret}, the
 *  encapsulation to that key and the body secret the HPKE context of it exports. A node makes one
 *  for a hybrid log public key and seals the content of every record of that key with it. Throws
 *  for a key no encapsulation can be made to. */
export function hybridSealer(logHybridPk) {
  const made = kem().hybridEncapsulate(logHybridPk, crypto.randomBytes(64));
  const schedule = c.hybridSchedule(Buffer.from(made.secret), c.utf8("pickle.secure.v4.log-body"));
  return {
    enc: Buffer.from(made.enc), secret: c.hybridExport(schedule.exporter, c.utf8("pickle.secure.v4.log-body-secret"), 32),
  };
}

/** The hybrid content of a record with a plaintext, as a sealer writes it: 32 zero bytes, the enc
 *  of the sealer, a salt of 16 bytes (a new random one without salt), and the plaintext under the
 *  key of the record with a nonce of 12 zero bytes and no aad. */
export function hybridBody(sealer, plaintext, salt) {
  const used = salt === undefined ? crypto.randomBytes(16) : salt;
  const key = c.hkdf("sha256", sealer.secret, used, c.utf8("pickle.secure.v4.log-body-key"), 32);
  return Buffer.concat([
    Buffer.alloc(32), sealer.enc, used, c.aeadSeal("chacha20poly1305", key, Buffer.alloc(12), Buffer.alloc(0), plaintext),
  ]);
}

// ---- A node ----

class NodeModel {
  constructor(world, options) {
    const given = options || {};
    this.world = world;
    this.role = given.role || "call";
    this.env = given.env || world.env;
    this.seed = crypto.randomBytes(32);
    this.signPk = c.ed25519PublicKey(this.seed);
    this.sealSk = crypto.randomBytes(32);
    this.sealPk = c.x25519PublicKey(this.sealSk);
    // A node that states a hybrid sealing key holds the key pair of that key besides its X25519
    // sealing key, and its binding states the SHA-256 of the public key. sealHybrid is what its
    // verification material carries as seal_hybrid (null: the material has no such member): a
    // test changes it to a value the node did not make.
    this.hybrid = (given.hybrid === undefined ? world.hybrid : given.hybrid) ? hybridKeyPair(crypto.randomBytes(32)) : null;
    this.sealHybrid = this.hybrid === null ? null : c.b64u(this.hybrid.publicKey);
    this.sealers = new Map();
    this.id = c.b64u(this.signPk);
    this.route = given.route || "node-" + (world.nodes.length + 1);
    this.assigned = given.assigned !== false;
    this.down = false;
    // storeDown: the node reaches the log store neither to read nor to write. writeDown: it reads
    // the records and no record it writes is confirmed.
    this.storeDown = false;
    this.writeDown = false;
    this.offsetMs = 0;
    this.challenges = new Set();
    this.delegations = new Map();
    this.received = [];
    this.blind = new Set();
    this.binding = { v: 4, sign: c.b64u(this.signPk), seal: c.b64u(this.sealPk), env: this.env, role: this.role };
    if (this.env !== "local") {
      this.binding.log = given.log || LOG_STORES[this.env];
      this.binding.format = given.format === undefined ? 4 : given.format;
    }
    if (this.hybrid !== null) this.binding.seal_hybrid_hash = c.b64u(c.sha256(this.hybrid.publicKey));
    const bindingBytes = c.utf8(JSON.stringify(this.binding));
    if (this.env === "local") {
      this.document = c.utf8(JSON.stringify({ v: 4, platform: "local", binding: c.b64u(bindingBytes) }));
      this.proof = null;
      this.operatorSignature = null;
    } else {
      const measurement = given.measurement || party.randomMeasurement();
      const statement = party.nodeStatement(given.release || "v3.0.0", given.stated || measurement);
      this.document = party.nitroDocument(world.parties, measurement, bindingBytes, given.document);
      this.proof = party.proofOf(world.parties, statement, given.proof);
      this.operatorSignature = party.operatorSignature(world.parties, statement, given.approvedEnv || this.env, given.approver);
    }
  }

  now() {
    return this.world.clock.now + this.offsetMs;
  }

  material() {
    const material = { document: c.b64u(this.document), proof: this.proof, operator_signature: this.operatorSignature };
    if (this.sealHybrid !== null) material.seal_hybrid = this.sealHybrid;
    return material;
  }

  /** The bytes a command envelope seals. An envelope that names the KEM of the hybrid seal is
   *  opened with the hybrid sealing key of the node, an envelope that names no KEM with its X25519
   *  sealing key. Throws for an envelope that does not open. */
  opened(envelope) {
    const info = c.utf8("pickle.secure.v4.command");
    return envelope.kem === undefined
      ? c.hpkeOpen(this.sealSk, c.bytes(envelope.enc), info, c.utf8(this.id), c.bytes(envelope.ct))
      : hybridOpen(this.hybrid, c.bytes(envelope.enc), info, c.utf8(this.id), c.bytes(envelope.ct));
  }

  /** The sealer of this node for a hybrid log public key (base64url), made once for a key, or
   *  null for a value no sealer can be made for. */
  sealerOf(logHybridPk) {
    if (!this.sealers.has(logHybridPk)) {
      let sealer = null;
      try {
        sealer = hybridSealer(c.bytes(logHybridPk));
      } catch (error) {
        sealer = null;
      }
      this.sealers.set(logHybridPk, sealer);
    }
    return this.sealers.get(logHybridPk);
  }

  challenge() {
    const value = c.b64u(crypto.randomBytes(16));
    this.challenges.add(value);
    return value;
  }

  signed(purposeLine, object) {
    return c.signedValue(this.seed, purposeLine, object);
  }

  /** Handles one command envelope the backend carried for the account userId: {reply} or {code}. */
  command(userId, envelope) {
    let command = null;
    try {
      if (envelope.v !== 4) return { code: "unsupported_version" };
      if (envelope.node !== this.id) return { code: "wrong_node" };
      // An envelope names the KEM of the hybrid seal or no KEM, and only a node that states a
      // hybrid sealing key takes one that names it.
      if (envelope.kem !== undefined && (envelope.kem !== HYBRID_KEM || this.hybrid === null)) return { code: "invalid_request" };
      const signed = JSON.parse(this.opened(envelope).toString("utf8"));
      const payload = c.bytes(signed.payload);
      command = JSON.parse(payload.toString("utf8"));
      if (!c.ed25519Verify(c.bytes(command.sign_pk), Buffer.concat([c.utf8("pickle.secure.v4.command\n"), payload]),
        c.bytes(signed.sig))) {
        return { code: "bad_signature" };
      }
    } catch (error) {
      return { code: "open_failed" };
    }
    const keyId = c.keyIdOf(c.bytes(command.sign_pk));
    const answer = (fields) => ({
      reply: this.signed("pickle.secure.v4.reply\n", Object.assign({
        v: 4, type: "reply", command: command.type, ok: true, code: "", node: this.id, nonce: command.nonce,
        key_id: keyId, setting_read: false, setting: null, deadline_ms: 0, time_ms: this.now(),
      }, fields)),
    });
    const refused = (code, more) => answer(Object.assign({ ok: false, code: code }, more || {}));
    if (command.user_id !== userId) return refused("user_mismatch");
    if (command.node !== this.id) return refused("wrong_node");
    if (!this.challenges.delete(command.challenge)) return refused("bad_challenge");
    const kem = envelope.kem === undefined ? null : envelope.kem;
    this.received.push({ type: command.type, command: command, kem: kem, at: this.world.clock.now });
    this.world.commands.push({ node: this.id, type: command.type, command: command, kem: kem, at: this.world.clock.now });
    if (this.storeDown) {
      if (command.type === "off") this.delegations.delete(keyId);
      return refused("log_store_unavailable");
    }
    const keys = {
      keyId: keyId, logPk: command.log_pk === undefined ? null : c.bytes(command.log_pk),
      nameKey: command.type === "off" ? c.bytes(command.name_key)
        : command.type === "deposit" ? null : c.nameKeyOf(c.bytes(command.user_key)),
      sealer: null,
    };
    // A node that states a hybrid sealing key seals the contents of the records of a key whose
    // command states a hybrid log public key with its sealer for that key, and takes no command
    // that states a value it can make no sealer for.
    if (this.hybrid !== null && command.log_hybrid_pk !== undefined) {
      keys.sealer = this.sealerOf(command.log_hybrid_pk);
      if (keys.sealer === null) return refused("invalid_request");
    }
    const hold = (setting) => {
      const kept = this.delegations.get(keyId);
      const deadline = this.now() + setting.days * DAY_MS;
      this.delegations.set(keyId, {
        userId: userId, signPk: command.sign_pk, logPk: command.log_pk, userKey: command.user_key, days: setting.days,
        deadline: deadline, oneTimes: kept === undefined ? new Map() : kept.oneTimes, sealer: keys.sealer,
      });
      return deadline;
    };
    if (command.type === "renew") {
      const read = this.world.currentSetting(keys, this.now(), this);
      if (read === null || read.state !== "on") {
        this.delegations.delete(keyId);
        return answer({ setting_read: true, setting: plainSetting(read) });
      }
      const deadline = hold(read);
      // The record of a setting of on is written again while the user opens the app. The answer
      // does not wait for that write.
      if (this.now() - read.last_ms > 7 * DAY_MS && !this.writeDown) this.world.putSetting(keys, read, this.now(), "renew");
      return answer({ setting_read: true, setting: plainSetting(read), deadline_ms: deadline });
    }
    if (command.type === "set") {
      if (!(Number.isInteger(command.days) && command.days >= 1 && command.days <= 30)) return refused("bad_period");
      const target = { gen: command.seen === null ? command.first_gen : command.seen.gen + 1, state: "on", days: command.days };
      const read = this.world.currentSetting(keys, this.now(), this);
      if (sameSetting(read, target)) return answer({ setting_read: true, setting: target, deadline_ms: hold(target) });
      if (sameSetting(read, command.seen)) {
        // A record the log store did not confirm is no setting: the answer carries the setting
        // the node read, and the node holds no delegation by this command.
        if (this.writeDown) return refused("log_store_unavailable", { setting_read: true, setting: plainSetting(read) });
        this.world.putSetting(keys, target, this.now(), "set");
        return answer({ setting_read: true, setting: target, deadline_ms: hold(target) });
      }
      if (read === null || read.state !== "on") this.delegations.delete(keyId);
      return refused("setting_changed", { setting_read: true, setting: plainSetting(read) });
    }
    if (command.type === "off") {
      this.delegations.delete(keyId);
      const top = this.world.topSetting(keys, this);
      if (top === null || top.state === "on") {
        // The user key stays erased whatever the log store answers.
        if (this.writeDown) {
          return refused("log_store_unavailable", { setting_read: true, setting: plainSetting(this.world.currentSetting(keys, this.now(), this)) });
        }
        this.world.putSetting(keys, { gen: top === null ? command.first_gen : top.gen + 1, state: "off", days: 0 }, this.now(), "off");
      }
      return answer({ setting_read: true, setting: plainSetting(this.world.currentSetting(keys, this.now(), this)) });
    }
    if (command.type === "deposit") {
      const held = this.delegations.get(keyId);
      if (held === undefined || held.deadline <= this.now() || held.signPk !== command.sign_pk) return refused("delegation_absent");
      const one = command.one_time;
      if (held.oneTimes.has(one.id)) return answer({ deadline_ms: held.deadline });
      if (held.oneTimes.size >= 8) return refused("account_limit");
      const reading = {
        keyId: keyId, logPk: c.bytes(held.logPk), nameKey: c.nameKeyOf(c.bytes(held.userKey)), sealer: held.sealer,
      };
      if (this.writeDown) return refused("log_store_unavailable");
      this.world.putEvents(reading, [{
        t: "one_time_deposit", time_ms: this.now(), one_time_id: one.id, name: one.name, sites: one.sites,
      }], this.now());
      const read = this.world.currentSetting(reading, this.now(), this);
      if (read === null || read.state !== "on") {
        this.delegations.delete(keyId);
        return refused("delegation_absent", { setting_read: true, setting: plainSetting(read) });
      }
      held.oneTimes.set(one.id, one);
      return answer({ setting_read: true, setting: plainSetting(read), deadline_ms: held.deadline });
    }
    return refused("invalid_request");
  }

  /** Handles one request for a list of record names: {statement} or {code}. The node looks at
   *  the names of the range in their order, world.scanLimit of them at most for one request, and
   *  states the name it came to (scanned). A node that holds the delegation of the key that signed
   *  the request leaves out the names that are no record of the key when the request asks for it
   *  (sift), and states so (sifted). With world.plainLists the node answers as a node release
   *  before that: it reads sift not and states neither scanned nor sifted. */
  list(request) {
    let body = null;
    try {
      const raw = c.bytes(request.body);
      body = JSON.parse(raw.toString("utf8"));
      if (!c.ed25519Verify(c.bytes(body.sign_pk), Buffer.concat([c.utf8("pickle.secure.v4.list-request\n"), raw]),
        c.bytes(request.sig))) {
        return { code: "bad_signature" };
      }
    } catch (error) {
      return { code: "invalid_request" };
    }
    const plain = this.world.plainLists;
    if (!plain && body.sift !== undefined && typeof body.sift !== "boolean") return { code: "invalid_request" };
    if (this.storeDown) return { code: "log_store_unavailable" };
    const keyId = c.keyIdOf(c.bytes(body.sign_pk));
    const head = logPrefix(keyId) + "/" + body.family + "/";
    const tails = [];
    for (const name of this.world.records.keys()) {
      if (name.startsWith(head)) tails.push(name.slice(head.length));
    }
    tails.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
    const held = this.delegations.get(keyId);
    const sifted = !plain && body.sift === true && held !== undefined && held.deadline > this.now() &&
      held.signPk === body.sign_pk;
    const nameKey = sifted ? c.nameKeyOf(c.bytes(held.userKey)) : null;
    const limit = Math.min(body.max_names, this.world.listLimit);
    const names = [];
    let complete = true;
    let scanned = body.after;
    let looked = 0;
    for (const tail of tails) {
      if (body.after !== "" && Buffer.compare(Buffer.from(tail), Buffer.from(body.after)) <= 0) continue;
      const rtime = /^[0-9]{13}\./.test(tail) ? Number(tail.slice(0, 13)) : null;
      if (body.until_ms !== 0 && rtime !== null && rtime > RTIME_TOP - body.until_ms) break;
      if (names.length >= limit || looked >= this.world.scanLimit) {
        complete = false;
        break;
      }
      looked += 1;
      scanned = tail;
      if (nameKey !== null && tail.slice(-43) !== nameTag(nameKey, head + tail.slice(0, Math.max(0, tail.length - 44)))) continue;
      names.push(tail);
    }
    this.world.lists.push({
      node: this.id, key_id: keyId, family: body.family, after: body.after, until_ms: body.until_ms, sifted: sifted,
    });
    const stated = {
      v: 4, type: "list", node: this.id, nonce: body.nonce, key_id: keyId, family: body.family, after: body.after,
      until_ms: body.until_ms, names: names, complete: complete,
    };
    if (!plain) {
      stated.scanned = scanned;
      stated.sifted = sifted;
    }
    stated.time_ms = this.now();
    return { statement: this.signed("pickle.secure.v4.statement\n", stated) };
  }
}

// ---- The world: the backend, the nodes and the log store ----

export class World {
  constructor(options) {
    const given = options || {};
    this.env = given.env || "local";
    this.clock = new Clock(given.now === undefined ? 1795000000000 : given.now);
    this.parties = PARTIES;
    this.accounts = new Map();
    this.nodes = [];
    this.records = new Map();
    this.requests = [];
    this.commands = [];
    this.lists = [];
    this.faults = [];
    this.listLimit = 5000;
    // The names a node looks at for one request for a list, and whether the nodes answer a
    // request for a list as a node release that neither sifts nor states the name it came to.
    this.scanLimit = 8000;
    this.plainLists = false;
    // Whether the nodes the world makes state a hybrid sealing key, and whether the backend
    // carries a transfer as a relay that knows neither ek nor kem_ct: it keeps neither value.
    this.hybrid = given.hybrid === true;
    this.plainTransfers = false;
    this.withholdBodies = false;
    this.loseReplies = false;
    this.editReplies = null;
    this.lateNodes = [];
    this.programs = [];
    this.transfers = new Map();
    this.completions = new Map();
    this.authorizations = [];
    this.pushes = [];
    this.devices = [];
    this.earlier = { status: 200, ledgers: new Map(), nodes: [], gone: false, revokes: [], entries: new Map() };
    for (let i = 0; i < (given.nodes === undefined ? 3 : given.nodes); i += 1) {
      this.addNode({ role: i === 2 ? "reserve" : "call" });
    }
  }

  addNode(options) {
    const node = new NodeModel(this, options);
    this.nodes.push(node);
    return node;
  }

  account(userId) {
    let account = this.accounts.get(userId);
    if (account === undefined) {
      account = {
        userId: userId, keyId: null, signPk: null, logPk: null, namedSecrets: false, connections: [],
        logins: new Map(), cards: new Map(), secrets: new Map(), oneTimes: new Map(), mailSetup: null, writes: [],
      };
      this.accounts.set(userId, account);
    }
    return account;
  }

  // ---- The log store ----

  /** Stores the record of a setting as a node writes it and returns its tail. keys: {keyId,
   *  nameKey, logPk, sealer}; sealer is the sealer of a node for the hybrid log public key of the
   *  key (hybridSealer), and with none the content is sealed to logPk. */
  putSetting(keys, setting, timeMs, cause) {
    const body = this.sealBody(keys, [{
      t: "setting", time_ms: timeMs, gen: setting.gen, state: setting.state, days: setting.days, cause: cause || "set",
    }]);
    const front = logPrefix(keys.keyId) + "/s/" + rtimeOf(timeMs) + "." + setting.gen + "." + setting.state + "." +
      setting.days + "." + c.b64u(c.sha256(body));
    const name = front + "." + nameTag(keys.nameKey, front);
    this.records.set(name, body);
    return name.slice(logPrefix(keys.keyId).length + 3);
  }

  /** Stores an event record as a node writes it and returns its tail. */
  putEvents(keys, events, timeMs) {
    const body = this.sealBody(keys, events);
    const counts = new Map();
    for (const event of events) counts.set(event.t, (counts.get(event.t) || 0) + 1);
    const kinds = Array.from(counts.keys()).sort().map((kind) => kind + "-" + counts.get(kind)).join("~");
    const front = logPrefix(keys.keyId) + "/e/" + rtimeOf(timeMs) + "." + kinds + "." + c.b64u(c.sha256(body));
    const name = front + "." + nameTag(keys.nameKey, front);
    this.records.set(name, body);
    return name.slice(logPrefix(keys.keyId).length + 3);
  }

  /** The content of a record with events as a node seals it for keys: a hybrid content of the
   *  sealer of the keys (hybridBody), or with no sealer the seal to the log decryption public key. */
  sealBody(keys, events) {
    const plaintext = c.utf8(JSON.stringify({ v: 4, events: events }));
    if (keys.sealer !== undefined && keys.sealer !== null) return hybridBody(keys.sealer, plaintext);
    if (keys.logPk === null) return crypto.randomBytes(64);
    const sealed = c.hpkeSeal(keys.logPk, c.utf8("pickle.secure.v4.log-body"), Buffer.alloc(0), plaintext);
    return Buffer.concat([sealed.enc, sealed.ciphertext]);
  }

  /** The setting records of a key whose names carry the tag of nameKey. viewer is the node that
   *  reads: a record of its blind names is one it has not seen yet (a record another node stored
   *  after this node read the list). */
  settingRecords(keys, viewer) {
    const head = logPrefix(keys.keyId) + "/s/";
    const found = [];
    for (const name of this.records.keys()) {
      if (!name.startsWith(head)) continue;
      if (viewer !== undefined && viewer.blind.has(name)) continue;
      const parts = name.slice(head.length).split(".");
      if (parts.length !== 6) continue;
      const front = name.slice(0, name.length - 44);
      if (nameTag(keys.nameKey, front) !== parts[5]) continue;
      found.push({ gen: Number(parts[1]), state: parts[2], days: Number(parts[3]), time_ms: RTIME_TOP - Number(parts[0]) });
    }
    return found;
  }

  topSetting(keys, viewer) {
    let top = null;
    for (const record of this.settingRecords(keys, viewer)) {
      if (top === null || leads(record, top)) top = record;
    }
    return top;
  }

  /** The setting of the delegation of a key at a time: {gen, state, days, last_ms} or null. */
  currentSetting(keys, nowMs, viewer) {
    const records = this.settingRecords(keys, viewer);
    const top = this.topSetting(keys, viewer);
    if (top === null) return null;
    let last = 0;
    for (const record of records) {
      if (sameSetting(record, top) && record.time_ms > last) last = record.time_ms;
    }
    if (top.state === "on" && nowMs - last >= 364 * DAY_MS) return { gen: top.gen, state: "off", days: 0, last_ms: last };
    return { gen: top.gen, state: top.state, days: top.days, last_ms: last };
  }

  // ---- The switches ----

  /** Makes requests behave otherwise. match: {method, path} (path: a text the path begins with, or
   *  a RegExp) or a function of the request. effect: {status, detail}, {transport: true},
   *  {delayMs}, {gate} (the answer is computed when the request arrives and given when the gate
   *  opens). times: how many requests it applies to (all without it). */
  fault(match, effect, times) {
    const rule = { match: match, effect: effect, left: times === undefined ? Infinity : times };
    this.faults.push(rule);
    return rule;
  }

  clearFaults() {
    this.faults = [];
  }

  faultFor(request) {
    for (const rule of this.faults) {
      if (rule.left <= 0) continue;
      const hit = typeof rule.match === "function" ? rule.match(request)
        : (rule.match.method === undefined || rule.match.method === request.method) &&
          (rule.match.path === undefined || (rule.match.path instanceof RegExp
            ? rule.match.path.test(request.path) : request.path.startsWith(rule.match.path)));
      if (hit) {
        rule.left -= 1;
        return rule.effect;
      }
    }
    return null;
  }

  /** The requests seen whose path begins with prefix (and whose method is method, when given). */
  sent(prefix, method) {
    return this.requests.filter((request) => request.path.startsWith(prefix) && (method === undefined || request.method === method));
  }

  /** The commands of a type the nodes received. */
  received(type) {
    return this.commands.filter((entry) => entry.type === type);
  }

  // ---- The backend ----

  async http(device, request) {
    const method = (request.method || "GET").toUpperCase();
    let body = null;
    if (typeof request.body === "string") {
      try {
        body = JSON.parse(request.body);
      } catch (error) {
        body = null;
      }
    }
    const seen = { user: device.userId, method: method, path: String(request.path), query: JSON.parse(JSON.stringify(request.query || {})), body: body, at: this.clock.now };
    this.requests.push(seen);
    if (!device.signedIn) throw new SecureError("signed_out", "");
    const effect = this.faultFor(seen);
    if (effect !== null && effect.transport === true) {
      if (effect.delayMs) await this.clock.sleep(effect.delayMs);
      throw new SecureError("transport", "");
    }
    let answer = effect !== null && effect.status !== undefined
      ? [effect.status, effect.status === 200 ? effect.body : { detail: effect.detail }]
      : this.route(device, seen);
    if (effect !== null && effect.delayMs) await this.clock.sleep(effect.delayMs);
    if (effect !== null && effect.gate) await effect.gate.promise;
    if (typeof answer[2] === "function") answer = answer[2]();
    const text = JSON.stringify(answer[1]);
    return { status: answer[0], headers: {}, body: text, bodyBase64: c.b64u(c.utf8(text)) };
  }

  route(device, request) {
    const account = this.account(device.userId);
    const path = request.path;
    const body = request.body === null ? {} : request.body;
    const key = request.method + " " + path;
    const ok = (json) => [200, json];
    const failed = (status, detail) => [status, { detail: detail }];
    let match = null;

    // The served program.
    if (key === "GET /api/secure/v4/program") {
      return ok({ releases: this.programs.map((item) => ({ version: item.version, sha256: item.sha256 })) });
    }
    match = /^\/api\/secure\/v4\/program\/([0-9]+)$/.exec(path);
    if (request.method === "GET" && match !== null) {
      const served = this.programs.find((item) => String(item.version) === match[1]);
      if (served === undefined) return failed(404, "not_found");
      const answer = { version: served.version, source: served.source, proof: served.proof, operator_signature: served.operator_signature };
      // The definition of the protected screens of the release, when the backend has it.
      if (served.screens !== undefined) answer.screens = served.screens;
      return ok(answer);
    }

    // The key of the account.
    if (key === "GET /api/secure/v4/account") {
      const answer = { user_id: account.userId, key_id: account.keyId };
      if (account.namedSecrets) answer.named_secrets = true;
      return ok(answer);
    }
    if (key === "PUT /api/secure/v4/account/key") {
      const signPk = c.bytes(body.sign_pk);
      if (!c.ed25519Verify(signPk, c.utf8("pickle.secure.v4.register\n" + account.userId), c.bytes(body.proof))) {
        return failed(400, "bad_signature");
      }
      const keyId = c.keyIdOf(signPk);
      if (account.keyId !== null && account.keyId !== keyId && body.replace !== true) return failed(409, "key_exists");
      account.keyId = keyId;
      account.signPk = body.sign_pk;
      account.logPk = body.log_pk;
      return ok({ key_id: keyId });
    }

    // The nodes and the commands.
    if (key === "POST /api/secure/v4/nodes") {
      const nodes = this.nodes.filter((node) => node.assigned && !node.down);
      return ok({
        user_id: account.userId,
        nodes: nodes.map((node) => ({ route: node.route, material: node.material(), challenge: node.challenge() })),
      });
    }
    if (key === "POST /api/secure/v4/commands") {
      const carry = (item) => {
        const node = this.nodes.find((one) => one.route === item.route && one.assigned);
        if (node === undefined) return { route: item.route, reply: null, code: "wrong_node" };
        if (node.down) return { route: item.route, reply: null, code: "unavailable" };
        const outcome = node.command(account.userId, item.envelope);
        if (this.loseReplies) return { route: item.route, reply: null, code: "unavailable" };
        return outcome.reply === undefined ? { route: item.route, reply: null, code: outcome.code } : { route: item.route, reply: outcome.reply };
      };
      // A node of lateNodes handles its command when the answer is given (after a delay or a
      // gate of the request), the other nodes when the request arrives.
      const late = this.lateNodes.slice();
      const early = body.commands.map((item) => (late.indexOf(item.route) >= 0 ? null : carry(item)));
      return [200, null, () => {
        let replies = body.commands.map((item, at) => (early[at] === null ? carry(item) : early[at]));
        if (this.editReplies !== null) replies = this.editReplies(replies, body.commands);
        return [200, { replies: replies }];
      }];
    }

    // The log.
    if (key === "POST /api/secure/v4/log/list") {
      const node = this.nodes.find((one) => one.assigned && !one.down);
      if (node === undefined) return failed(503, "unavailable");
      const listed = (this.listNode || node).list(body.request);
      if (listed.statement === undefined) return failed(listed.code === "log_store_unavailable" ? 503 : 400, listed.code === "log_store_unavailable" ? "unavailable" : "invalid_input");
      return ok({ statement: listed.statement, node: (this.listNode || node).material() });
    }
    if (key === "POST /api/secure/v4/log/bodies") {
      const head = logPrefix(body.key_id) + "/" + body.family + "/";
      return ok({
        bodies: body.names.map((tail) => {
          const content = this.records.get(head + tail);
          return content === undefined || this.withholdBodies ? null : c.b64(content);
        }),
      });
    }

    // The connections.
    if (key === "POST /api/secure/v4/connections/begin") {
      if (account.keyId === null) return failed(409, "key_required");
      const node = this.nodes.find((one) => one.assigned && one.role === "call" && this.holds(one, account));
      if (node === undefined) return failed(409, "grant_required");
      const signer = this.beginNode || node;
      const state = c.b64u(crypto.randomBytes(16)).slice(0, 22);
      const statement = Object.assign({
        v: 4, type: "oauth_begin", node: signer.id, user_id: account.userId, sign_pk: account.signPk, provider: body.target,
        authorization_url: "https://provider.example/authorize?state=" + state, expires_ms: signer.now() + 600000,
        time_ms: signer.now(),
      }, this.beginStatement || {});
      this.authorizations.push({ state: state, user: account.userId, target: body.target, back: body["return"] });
      return ok({
        statement: signer.signed("pickle.secure.v4.statement\n", statement), node: signer.material(), state: state,
        ephemeral_session: body.new_account === true,
      });
    }
    if (key === "GET /api/secure/v4/connections/completion") {
      const kept = this.completions.get(request.query.state);
      return ok({ completion: kept === undefined || kept.user !== account.userId ? null : kept.completion });
    }
    if (key === "PUT /api/secure/v4/connections/naver_mail/app-password") {
      if (account.keyId === null) return failed(409, "key_required");
      if (!this.nodes.some((one) => one.assigned && one.role === "call" && this.holds(one, account))) return failed(409, "grant_required");
      if (body.record.kind !== "app_password" || body.record.provider !== "naver_mail") return failed(400, "invalid_input");
      if (this.mailRefuses) return failed(400, "authentication_failed");
      account.connections.push({ provider: "naver_mail", record: body.record });
      return ok({ provider: "naver_mail", connection_id: "mail-1", identity: "someone@naver.com" });
    }
    if (key === "POST /api/secure/v4/connections/naver_mail/setup") {
      if (account.keyId === null) return failed(409, "key_required");
      if (!this.nodes.some((one) => one.assigned && one.role === "call" && this.holds(one, account))) return failed(409, "grant_required");
      account.mailSetup = { identity: body.identity, request_id: body.request_id };
      return ok({ setup_id: "setup-0000000000000000001" });
    }
    if (key === "DELETE /api/secure/v4/connections/naver_mail/setup") {
      account.mailSetup = null;
      return ok({ cleared: true });
    }
    match = /^\/api\/integrations\/([^/]+)\/([^/]+)\/writes$/.exec(path);
    if (request.method === "PUT" && match !== null) {
      account.writes.push({ provider: match[1], connection_id: match[2], kind: body.kind, enabled: body.enabled });
      return ok({});
    }
    match = /^\/api\/integrations\/([^/]+)\/installation-url$/.exec(path);
    if (request.method === "POST" && match !== null) {
      return ok({ url: this.installationUrl || "https://github.com/apps/pickle/installations/new" });
    }

    // The transfers of a master key.
    if (path === "/api/secure/v4/transfers" || path.startsWith("/api/secure/v4/transfers/")) return this.transferRoute(account, request, body);

    // The vault.
    if (path.startsWith("/api/secure/v4/vault/") || path.startsWith("/api/vault/")) return this.vaultRoute(account, request, body);

    // The routes of the structure before the rebuild.
    if (key === "GET /api/secure/ledger") {
      if (this.earlier.status !== 200) return failed(this.earlier.status, this.earlier.status === 404 ? "not_found" : "unavailable");
      const sealed = this.earlier.ledgers.get(account.userId);
      return ok({ ledger: sealed === undefined ? null : sealed });
    }
    if (key === "GET /api/secure/nodes") {
      if (this.earlier.gone) return failed(404, "not_found");
      return ok({ nodes: this.earlier.nodes.map((node) => node.attestation()) });
    }
    match = /^\/api\/secure\/nodes\/([A-Za-z0-9_-]+)\/messages$/.exec(path);
    if (request.method === "POST" && match !== null) {
      const node = this.earlier.nodes.find((one) => one.id === match[1]);
      if (node === undefined) return failed(404, "not_found");
      this.earlier.revokes.push(node.open(body.envelope));
      return ok({ reply: null });
    }
    if (key === "POST /api/secure/earlier-log") {
      const all = (this.earlier.entries.get(account.userId) || []).slice().sort((a, b) => b.time_ms - a.time_ms);
      const eligible = all.filter((entry) => body.before_ms === 0 || entry.time_ms < body.before_ms);
      return ok({ entries: eligible.slice(0, body.limit), has_more: eligible.length > body.limit });
    }
    return failed(404, "not_found");
  }

  /** Whether a node holds a delegation of the key the account uses that is within its time. */
  holds(node, account) {
    const held = node.delegations.get(account.keyId);
    return held !== undefined && held.deadline > node.now() && held.userId === account.userId;
  }

  transferRoute(account, request, body) {
    const ok = (json) => [200, json];
    const failed = (status, detail) => [status, { detail: detail }];
    const mine = (id) => {
      const transfer = this.transfers.get(id);
      return transfer !== undefined && transfer.user === account.userId && transfer.expires_ms > this.clock.now ? transfer : null;
    };
    const shown = (transfer) => {
      const copy = Object.assign({}, transfer);
      delete copy.user;
      return copy;
    };
    const rest = request.path.slice("/api/secure/v4/transfers".length);
    if (rest === "" && request.method === "POST") {
      const transfer = {
        user: account.userId, request_id: c.b64u(crypto.randomBytes(16)).slice(0, 22), phase: "requested",
        device: body.device, approver: null, created_ms: this.clock.now, expires_ms: this.clock.now + 600000,
        yb: null, ya: null, ta: null, ciphertext: null, tb: null, failure: null,
      };
      // The ML-KEM-768 encapsulation key of the request and the encapsulation of the approval: null
      // until a device gave the value.
      if (!this.plainTransfers) Object.assign(transfer, { ek: body.ek === undefined ? null : body.ek, kem_ct: null });
      this.transfers.set(transfer.request_id, transfer);
      this.pushes.push({ user: account.userId, secure: { reason: "transfer_request" } });
      return ok({ transfer: shown(transfer) });
    }
    if (rest === "" && request.method === "GET") {
      const pending = [];
      for (const transfer of this.transfers.values()) {
        if (transfer.user === account.userId && transfer.phase === "requested" && transfer.expires_ms > this.clock.now) pending.push(shown(transfer));
      }
      return ok({ transfers: pending });
    }
    const match = /^\/([A-Za-z0-9_-]{22})(\/[a-z]+)?$/.exec(rest);
    if (match === null) return failed(404, "not_found");
    const transfer = mine(match[1]);
    if (transfer === null) return failed(404, "not_found");
    const step = match[2] || "";
    const move = (from, to, fields) => {
      if (transfer.phase !== from) return failed(409, "invalid_phase");
      Object.assign(transfer, fields, { phase: to });
      return ok({ transfer: shown(transfer) });
    };
    if (step === "" && request.method === "GET") return ok({ transfer: shown(transfer) });
    if (step === "/approval" && request.method === "PUT") {
      return move("requested", "approved", Object.assign(
        { yb: body.yb, approver: body.device },
        this.plainTransfers || body.kem_ct === undefined ? {} : { kem_ct: body.kem_ct }));
    }
    if (step === "/reply" && request.method === "PUT") return move("approved", "replied", { ya: body.ya, ta: body.ta });
    if (step === "/envelope" && request.method === "PUT") return move("replied", "sealed", { ciphertext: body.ciphertext, tb: body.tb });
    if (step === "/fail" && request.method === "POST") return move("replied", "failed", { failure: "code_mismatch" });
    if (step === "/ack" && request.method === "POST") {
      if (transfer.phase !== "sealed") return failed(409, "invalid_phase");
      this.transfers.delete(transfer.request_id);
      return ok({ acknowledged: true });
    }
    if (step === "" && request.method === "DELETE") {
      if (request.query.reason === "declined") return move("requested", "declined", { failure: "declined" });
      if (["done", "failed", "declined", "cancelled"].indexOf(transfer.phase) >= 0) return failed(409, "invalid_phase");
      transfer.phase = "cancelled";
      transfer.failure = "cancelled";
      return ok({ transfer: shown(transfer) });
    }
    return failed(404, "not_found");
  }

  vaultRoute(account, request, body) {
    const ok = (json) => [200, json];
    const failed = (status, detail) => [status, { detail: detail }];
    const key = request.method + " " + request.path;
    const sameList = (one, other) => JSON.stringify(Array.isArray(one) ? one.slice().sort() : one) ===
      JSON.stringify(Array.isArray(other) ? other.slice().sort() : other);
    let match = null;
    if (key === "PUT /api/secure/v4/vault/login") {
      const kept = account.logins.get(body.name) || { name: body.name, username: "", password: null, totp: null };
      kept.username = body.username;
      if (body.password !== undefined) kept.password = body.password;
      if (body.totp !== undefined) kept.totp = body.totp;
      account.logins.set(body.name, kept);
      return ok({ name: body.name });
    }
    match = /^\/api\/secure\/v4\/vault\/login\/([^/]+)\/passwords$/.exec(request.path);
    if (request.method === "GET" && match !== null) {
      const kept = account.logins.get(decodeURIComponent(match[1]));
      if (kept === undefined) return failed(404, "not_found");
      return ok({ current: kept.password === null ? null : { made_by: kept.madeBy || "user", at: 1, record: kept.madeBy === "vault" ? kept.password : undefined } });
    }
    if (key === "PUT /api/secure/v4/vault/card") {
      // The backend refuses a member it does not know, and a brand or last digits without a value.
      const known = ["name", "cardholder", "brand", "last4", "exp_month", "exp_year", "postal", "value", "request_id"];
      if (Object.keys(body).some((member) => known.indexOf(member) < 0) ||
          (body.value === undefined && (body.brand !== undefined || body.last4 !== undefined))) {
        return failed(400, "invalid_input");
      }
      const name = body.name === "" ? "card-" + (account.cards.size + 1) : body.name;
      account.cards.set(name, Object.assign({}, account.cards.get(name) || {}, body, { name: name }));
      return ok({ name: name });
    }
    match = /^\/api\/vault\/payment_card\/([^/]+)$/.exec(request.path);
    if (request.method === "DELETE" && match !== null) {
      return account.cards.delete(decodeURIComponent(match[1])) ? ok({}) : failed(404, "not_found");
    }
    if (key === "POST /api/secure/v4/vault/secret") {
      const name = (body.label.toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^[^A-Z]+/, "") || "SECRET").slice(0, 64);
      account.secrets.set(name, { name: name, label: body.label, sites: body.sites, record: null, one_time: false, source: "" });
      return ok({ name: name, sites: body.sites });
    }
    match = /^\/api\/secure\/v4\/vault\/secret\/([A-Z0-9_]+)(\/binding)?$/.exec(request.path);
    if (match !== null) {
      const item = account.secrets.get(match[1]);
      if (item === undefined) return failed(404, "not_found");
      const held = item.one_time ? account.oneTimes.has(item.name) : item.record !== null;
      if (request.method === "GET" && match[2] === undefined) {
        const shown = { name: item.name, label: item.label, sites: item.sites, state: held ? "ready" : "empty", one_time: item.one_time };
        if (!item.one_time && item.record !== null) shown.record = item.record;
        return ok(shown);
      }
      if (request.method === "PUT" && match[2] === undefined) {
        if (!sameList(body.sites, item.sites)) return failed(409, "binding_changed");
        if (body.one_time_id !== undefined) {
          if (!item.one_time) return failed(400, "invalid_input");
          account.oneTimes.set(item.name, { id: body.one_time_id, source: body.source });
        } else {
          if (item.one_time) return failed(400, "invalid_input");
          if (body.record.key_id !== account.keyId) return failed(409, "key_mismatch");
          item.record = body.record;
          item.source = body.source === "operator" ? "operator" : "device";
        }
        return ok({ name: item.name, state: "ready" });
      }
      if (request.method === "POST" && match[2] === "/binding") {
        if (body.record !== undefined && item.one_time) return failed(400, "invalid_input");
        if (body.record === undefined && item.record !== null) return failed(400, "invalid_input");
        if (body.record !== undefined) item.record = body.record;
        item.sites = body.sites;
        return ok({ name: item.name, sites: item.sites });
      }
      if (request.method === "DELETE" && match[2] === undefined) {
        account.secrets.delete(item.name);
        account.oneTimes.delete(item.name);
        return ok({});
      }
    }
    return failed(404, "not_found");
  }
}

// ---- A device and the bridge of an app build with protected screens ----

/** The bridge operations every app build has in the same form: the cryptography, the clock, the
 *  log. */
export function commonBridge(world, device) {
  const optional = (value) => (value === null || value === undefined ? Buffer.alloc(0) : c.bytes(value));
  return {
    error: (code, message) => new SecureError(code, message),
    randomBytes: (n) => c.b64u(crypto.randomBytes(n)),
    sha256: (data) => c.b64u(c.hash("sha256", c.bytes(data))),
    sha384: (data) => c.b64u(c.hash("sha384", c.bytes(data))),
    sha512: (data) => c.b64u(c.hash("sha512", c.bytes(data))),
    hmac: (algorithm, key, data) => c.b64u(c.hmac(algorithm, c.bytes(key), c.bytes(data))),
    hkdf: (algorithm, ikm, salt, info, length) => c.b64u(c.hkdf(algorithm, c.bytes(ikm), salt === null || salt === undefined ? null : c.bytes(salt), optional(info), length)),
    x25519PublicKey: (privateKey) => c.b64u(c.x25519PublicKey(c.bytes(privateKey))),
    x25519: (privateKey, publicKey) => c.b64u(c.x25519(c.bytes(privateKey), c.bytes(publicKey))),
    ed25519PublicKey: (seed) => c.b64u(c.ed25519PublicKey(c.bytes(seed))),
    ed25519Sign: (seed, message) => c.b64u(c.ed25519Sign(c.bytes(seed), c.bytes(message))),
    ed25519Verify: (publicKey, message, signature) => c.ed25519Verify(c.bytes(publicKey), c.bytes(message), c.bytes(signature)),
    ecdsaVerify: (args) => c.ecdsaVerify(args.curve, args.hash, args.format, c.bytes(args.publicKey), c.bytes(args.message), c.bytes(args.signature)),
    aeadSeal: (args) => c.b64u(c.aeadSeal(args.alg, c.bytes(args.key), c.bytes(args.nonce), optional(args.aad), c.bytes(args.plaintext))),
    aeadOpen: (args) => {
      try {
        return c.b64u(c.aeadOpen(args.alg, c.bytes(args.key), c.bytes(args.nonce), optional(args.aad), c.bytes(args.ciphertext)));
      } catch (error) {
        throw new SecureError("crypto_failed", "aead");
      }
    },
    hpkeSeal: (args) => {
      const sealed = c.hpkeSeal(c.bytes(args.recipientPublicKey), optional(args.info), optional(args.aad), c.bytes(args.plaintext));
      return { enc: c.b64u(sealed.enc), ciphertext: c.b64u(sealed.ciphertext) };
    },
    hpkeOpen: (args) => {
      try {
        return c.b64u(c.hpkeOpen(c.bytes(args.recipientPrivateKey), c.bytes(args.enc), optional(args.info), optional(args.aad), c.bytes(args.ciphertext)));
      } catch (error) {
        throw new SecureError("crypto_failed", "hpke");
      }
    },
    x509Verify: (args) => x509Verify(args),
    x509PublicKey: (certificate) => {
      const parsed = new crypto.X509Certificate(c.bytes(certificate));
      const spki = parsed.publicKey.export({ format: "der", type: "spki" });
      const bits = parsed.publicKey.asymmetricKeyDetails.namedCurve === "secp384r1" ? 384 : 256;
      return { algorithm: "ec", bits: bits, publicKey: c.b64u(spki.subarray(spki.length - (bits === 384 ? 97 : 65))) };
    },
    nowMs: () => world.clock.now + device.clockSkewMs,
    sleep: (ms) => world.clock.sleep(Math.min(Math.max(0, Number(ms) || 0), 60000)),
    log: (message) => { device.logs.push(String(message)); },
    http: (request) => {
      device.httpCalls += 1;
      return world.http(device, request);
    },
    deviceOwnerAuth: (reason) => {
      device.ownerAuths.push(String(reason));
      return Promise.resolve(typeof device.ownerAuth === "function" ? device.ownerAuth(reason) : device.ownerAuth);
    },
    webAuth: (args) => {
      device.webAuths.push(Object.assign({}, args));
      if (typeof device.webAuth !== "function") return Promise.resolve(null);
      return Promise.resolve(device.webAuth(args));
    },
  };
}

/** Verifies a certificate chain as the bridge does: the leaf, through the intermediates, to one
 *  of the anchors, each certificate valid at atEpochS. */
function x509Verify(args) {
  try {
    const parse = (encoded) => new crypto.X509Certificate(c.bytes(encoded));
    const anchors = (args.anchors || []).map(parse);
    const pool = (args.intermediates || []).map(parse).concat(anchors);
    const at = args.atEpochS * 1000;
    const valid = (certificate) => Date.parse(certificate.validFrom) <= at && at <= Date.parse(certificate.validTo);
    let current = parse(args.leaf);
    for (let depth = 0; depth < 8; depth += 1) {
      if (!valid(current)) return { ok: false, error: "validity" };
      const issuer = pool.find((candidate) => current.checkIssued(candidate) && current.verify(candidate.publicKey));
      if (issuer === undefined) return { ok: false, error: "no issuer" };
      if (anchors.some((anchor) => anchor.raw.equals(issuer.raw))) {
        return valid(issuer) ? { ok: true, error: null } : { ok: false, error: "validity" };
      }
      current = issuer;
    }
    return { ok: false, error: "depth" };
  } catch (error) {
    return { ok: false, error: "malformed" };
  }
}

export class Device {
  constructor(world, options) {
    const given = options || {};
    this.world = world;
    this.userId = given.userId || "user-1";
    this.platform = given.platform || "ios";
    this.env = given.env || world.env;
    this.model = given.model || "iPhone17,1";
    this.language = given.language || "en";
    this.clockSkewMs = given.clockSkewMs || 0;
    this.foreground = given.foreground !== false;
    this.signedIn = given.signedIn !== false;
    this.store = new Map();
    this.keyStore = new Map();
    this.keyStoreWrites = [];
    this.pendingNames = [];
    this.state = {};
    this.runtime = {};
    this.logs = [];
    this.ownerAuth = true;
    this.ownerAuths = [];
    this.webAuth = null;
    this.webAuths = [];
    this.httpCalls = 0;
    this.accepted = [];
    this.screen = null;
    this.screens = [];
    this.screenCount = 0;
    // Whether the app build of this device draws panels, and the panels on its display by place.
    this.drawsPanels = false;
    this.panels = new Map();
    this.program = null;
    this.source = null;
    world.account(this.userId);
    world.devices.push(this);
  }

  /** The bridge of an app build with protected screens. */
  bridge() {
    const world = this.world;
    const device = this;
    const native = commonBridge(world, device);
    Object.assign(native, {
      deviceInfo: () => Object.assign(
        { platform: device.platform, env: device.env, language: device.language, model: device.model },
        device.drawsPanels ? { panels: true } : {}),
      appState: () => ({ foreground: device.foreground, signed_in: device.signedIn }),
      keyStoreNames: () => Array.from(device.keyStore.keys()),
      keyStoreRead: (name) => (device.keyStore.has(name) ? device.keyStore.get(name) : null),
      keyStoreAdd: (name, value) => {
        if (device.keyStore.has(name)) throw new SecureError("key_exists", name);
        device.keyStore.set(name, value);
        device.keyStoreWrites.push(name);
        return null;
      },
      keyStorePendingNames: () => device.pendingNames.slice(),
      storeGet: (key) => (device.store.has(key) ? device.store.get(key) : null),
      storeSet: (key, value) => {
        if (typeof value === "string") device.store.set(key, value);
        else device.store.delete(key);
        return null;
      },
      programInfo: () => ({
        version: device.program.version, sha256: c.sha256(c.utf8(device.source)).toString("hex"),
        screens_sha256: device.heldScreens === undefined ? null : device.heldScreens,
      }),
      programAccept: (args) => {
        device.accepted.push(args.screens === undefined
          ? { version: args.version, source: args.source }
          : { version: args.version, source: args.source, screens: args.screens });
        return Promise.resolve(null);
      },
      publish: (fields) => {
        const given = fields === null || typeof fields !== "object" ? null : fields.state;
        if (given === null || typeof given !== "object") return null;
        for (const key of Object.keys(given)) {
          if (given[key] === null) delete device.state[key];
          else device.state[key] = JSON.parse(JSON.stringify(given[key]));
        }
        return null;
      },
      webAuthCapability: () => ({ any_scheme: true, fixed_callback: "pickle://secure/callback" }),
      screenOpen: (args) => device.screenOpen(args),
      screenUpdate: (args) => device.screenUpdate(args),
      screenClose: (args) => device.screenClose(args),
    });
    return Object.freeze(native);
  }

  // ---- The protected screens ----

  async screenOpen(args) {
    // An app draws the definition whose SHA-256 the running program names, and no other.
    const drawn = this.program.protectedScreensDigest === HELD_SCREENS && CONTRACT[args.screen] !== undefined;
    if (!this.foreground || !drawn) {
      throw new SecureError("screen_unavailable", String(args.screen));
    }
    // A build that draws panels puts a screen opened with a place there. Any other build knows no
    // place and opens the screen over the whole display.
    const anchor = this.drawsPanels && typeof args.anchor === "string" ? args.anchor : null;
    if (this.screen !== null || this.opening || (anchor !== null && this.panels.has(anchor))) {
      throw new SecureError("screen_busy", String(args.screen));
    }
    this.opening = true;
    await this.world.clock.sleep(this.screenOpenMs || 0);
    this.opening = false;
    this.screenCount += 1;
    const screen = {
      id: "screen-" + this.screenCount, screen: args.screen, anchor: anchor,
      values: JSON.parse(JSON.stringify(args.values || {})),
      actions: args.actions || {}, onClose: args.onClose || null, updates: [],
    };
    if (anchor === null) this.screen = screen;
    else this.panels.set(anchor, screen);
    this.screens.push(screen);
    return { id: screen.id };
  }

  /** The screen or the panel on the display with an id, or null. */
  shown(id) {
    if (this.screen !== null && this.screen.id === id) return this.screen;
    for (const panel of this.panels.values()) {
      if (panel.id === id) return panel;
    }
    return null;
  }

  screenUpdate(args) {
    const screen = this.shown(args.id);
    if (screen === null) return Promise.reject(new SecureError("screen_closed", ""));
    for (const key of Object.keys(args.values)) {
      if (!(key in screen.values)) return Promise.reject(new SecureError("invalid_argument", key));
    }
    Object.assign(screen.values, JSON.parse(JSON.stringify(args.values)));
    screen.updates.push(JSON.parse(JSON.stringify(args.values)));
    return Promise.resolve(null);
  }

  /** Closes the screen of an id. With screenCloseMs the screen is gone, and the program is told,
   *  that much later: as on a device, where the closing is not told within the same call. */
  screenClose(args) {
    const close = () => {
      const screen = this.shown(args.id);
      if (screen !== null && screen.anchor !== null) this.closePanel(screen.anchor, "closed");
      else if (screen !== null) this.closeScreen("closed");
      return null;
    };
    if (!this.screenCloseMs) return Promise.resolve(close());
    return this.world.clock.sleep(this.screenCloseMs).then(close);
  }

  /** Takes the panel of a place off the display. The reason dismissed is the app taking it away
   *  because its place is gone. */
  closePanel(anchor, reason) {
    const panel = this.panels.get(anchor);
    if (panel === undefined) return;
    this.panels.delete(anchor);
    panel.closed = reason;
    if (typeof panel.onClose === "function") panel.onClose({ reason: reason });
  }

  /** Sends an action of the panel of a place and returns the promise of its result. */
  panelAction(anchor, name, args) {
    const panel = this.panels.get(anchor);
    if (panel === undefined) return Promise.reject(new SecureError("screen_closed", ""));
    const handler = panel.actions[name];
    if (typeof handler !== "function") return Promise.reject(new SecureError("unknown_action", name));
    try {
      return Promise.resolve(handler(args === undefined ? {} : args)).then(plainResult);
    } catch (error) {
      return Promise.reject(error);
    }
  }

  closeScreen(reason) {
    const screen = this.screen;
    if (screen === null) return;
    this.screen = null;
    screen.closed = reason;
    if (typeof screen.onClose === "function") screen.onClose({ reason: reason });
  }

  /** Sends an action of the open protected screen and returns the promise of its result. */
  action(name, args) {
    const screen = this.screen;
    if (screen === null) return Promise.reject(new SecureError("screen_closed", ""));
    const handler = screen.actions[name];
    if (typeof handler !== "function") return Promise.reject(new SecureError("unknown_action", name));
    try {
      return Promise.resolve(handler(args === undefined ? {} : args)).then(plainResult);
    } catch (error) {
      return Promise.reject(error);
    }
  }

  // ---- The runtime ----

  /** Evaluates a source as the runtime of this device and returns the program. */
  load(source, native) {
    const bridge = native || this.bridge();
    const context = vm.createContext({ native: bridge, SecureError: SecureError, console: { log: (message) => bridge.log(message) } });
    vm.runInContext(source, context, { filename: "secure-program.js" });
    const program = context.secureProgram;
    if (program === null || typeof program !== "object" || typeof program.procedures !== "object") {
      throw new Error("the source did not register secureProgram.procedures");
    }
    this.program = program;
    this.probe = context.__probe === undefined ? null : context.__probe;
    this.source = source;
    this.runtime = {};
    return program;
  }

  /** Calls a procedure and returns the promise of its result. */
  call(name, args) {
    const procedure = this.program.procedures[name];
    if (typeof procedure !== "function") return Promise.reject(new SecureError("unknown_procedure", name));
    try {
      return Promise.resolve(procedure.call(this.program.procedures, args === undefined ? {} : args)).then(plainResult);
    } catch (error) {
      return Promise.reject(error);
    }
  }

  /** Calls a procedure and moves the clock until it ends. */
  run(name, args) {
    return this.world.clock.until(this.call(name, args));
  }

  /** Sends an event and lets everything run that waits for no time. */
  async event(name, payload) {
    this.program.onEvent(name, payload === undefined ? null : payload);
    await this.world.clock.flush();
  }

  /** What the device keeps under a key of the program store, parsed. */
  kept(key) {
    return this.store.has(key) ? JSON.parse(this.store.get(key)) : null;
  }

  /** Puts a master key into the key store under the name of its key_id and returns its keys. */
  holdKey(masterKey) {
    const keys = c.deriveKeys(masterKey || crypto.randomBytes(32));
    this.keyStore.set("k." + keys.keyId, c.b64u(keys.masterKey));
    return keys;
  }
}

/** A result as the app receives it: a value moved through JSON; a value that is no object is an
 *  empty object. */
function plainResult(value) {
  const moved = value === undefined ? null : JSON.parse(JSON.stringify(value));
  return moved === null || typeof moved !== "object" || Array.isArray(moved) ? {} : moved;
}

/** Registers the keys on the account of a device at the backend of the model. */
export function register(world, userId, keys) {
  const account = world.account(userId);
  account.keyId = keys.keyId;
  account.signPk = c.b64u(keys.signPk);
  account.logPk = c.b64u(keys.logPk);
  return account;
}

// ---- What a test does with a protected screen ----

/** Calls a procedure that opens a protected screen and returns {ended} once the screen is on the
 *  display (or the procedure ended without one). ended is the promise of the procedure: it
 *  settles when the screen closed. */
export async function open(device, name, args) {
  const procedure = device.call(name, args);
  procedure.catch(() => {});
  await device.world.clock.advance(0);
  return { ended: procedure };
}

/** The failure a procedure ends with that opens no screen. */
export async function openFails(device, name, args) {
  return failureOf((await open(device, name, args)).ended);
}

/** Sends an action of the open screen and moves the clock until it ends. */
export function act(device, name, args) {
  return device.world.clock.until(device.action(name, args));
}

/** Sends an action of the panel of a place and moves the clock until it ends. */
export function actOn(device, anchor, name, args) {
  return device.world.clock.until(device.panelAction(anchor, name, args));
}

/** Lets the time pass in which a screen that just came to the display takes no confirmation. */
export function arm(device) {
  return device.world.clock.advance(500);
}

/** A failure a promise ends with, as its code; fails when the promise does not fail. */
export async function failureOf(promise) {
  try {
    await promise;
  } catch (error) {
    return error !== null && typeof error === "object" && typeof error.code === "string" ? error.code : "program_error:" + String(error && error.message);
  }
  throw new Error("the promise did not fail");
}

export { c as cryptography };
