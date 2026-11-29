// The model of the bridge of the app builds without protected screens (the builds whose secure
// executor has no operation appState), and of what the structure before the rebuild left for the
// program to read: the master key item and the ledger of a program before the rebuild, the sealed
// ledger the backend keeps, the nodes of the earlier pool and the records they wrote.
import crypto from "node:crypto";

import * as c from "./crypto.mjs";
import { Device, SecureError, commonBridge } from "./harness.mjs";
import { cbor } from "./parties.mjs";

const KEY_SERVICE = "com.pickle.client.secure.master-key";
const LEDGER_SERVICE = "com.pickle.client.secure.ledger";

function keychainName(item) {
  const service = String(item.service);
  if (service !== "com.pickle.client.secure" && !service.startsWith("com.pickle.client.secure.")) {
    throw new SecureError("invalid_argument", "keychain service");
  }
  return service + "\n" + String(item.account);
}

export class EarlierDevice extends Device {
  constructor(world, options) {
    super(world, options);
    const given = options || {};
    this.keychain = new Map();
    this.keychainDeletes = [];
    this.locale = given.locale || "en_US";
    this.serverTarget = given.serverTarget || (this.env === "local" ? "prod" : this.env);
    this.debugBuild = given.debugBuild === undefined ? this.env === "local" : given.debugBuild;
    this.platformStore = given.platformStore || null;
  }

  /** The bridge of such a build: the cryptography, the keychain, the device store of the account,
   *  publish with its two trees, deviceInfo in its form, and no operation of a later build. */
  bridge() {
    const world = this.world;
    const device = this;
    const native = commonBridge(world, device);
    Object.assign(native, {
      keychainGet: (item) => {
        const name = keychainName(item);
        let kept = device.keychain.get(name);
        // An item of the platform account store reaches a device when it is read by its name.
        if (kept === undefined && device.platformStore !== null && device.platformStore.has(name)) {
          kept = device.platformStore.get(name);
          device.keychain.set(name, kept);
        }
        if (kept === undefined) return null;
        if (item.synchronizable !== undefined && kept.synchronizable !== item.synchronizable) return null;
        return kept.value;
      },
      keychainSet: (item) => {
        const kept = { value: String(item.value), synchronizable: item.synchronizable === true };
        device.keychain.set(keychainName(item), kept);
        if (kept.synchronizable && device.platformStore !== null) device.platformStore.set(keychainName(item), kept);
        return null;
      },
      keychainDelete: (item) => {
        device.keychainDeletes.push(keychainName(item));
        device.keychain.delete(keychainName(item));
        return null;
      },
      storeGet: (key) => (device.store.has(key) ? device.store.get(key) : null),
      storeSet: (key, value) => {
        if (typeof value === "string") device.store.set(key, value);
        else device.store.delete(key);
        return null;
      },
      publish: (fields) => {
        for (const tree of ["state", "runtime"]) {
          const given = fields === null || typeof fields !== "object" ? null : fields[tree];
          if (given === null || typeof given !== "object") continue;
          for (const key of Object.keys(given)) {
            if (given[key] === null) delete device[tree][key];
            else device[tree][key] = JSON.parse(JSON.stringify(given[key]));
          }
        }
        return null;
      },
      deviceInfo: () => ({
        platform: device.platform, app_version: "1.1.0", app_build: "1", system_version: "26.0", model: device.model,
        server_target: device.serverTarget, user_id: device.userId, program_origin: "server", locale: device.locale,
        debug_build: device.debugBuild,
      }),
      secureEnclaveAvailable: () => false,
    });
    return Object.freeze(native);
  }

  /** Puts the master key item of a program before the rebuild on the device (its name is the
   *  account id) and returns its keys. */
  holdEarlierKey(masterKey) {
    const keys = c.deriveKeys(masterKey || crypto.randomBytes(32));
    this.keychain.set(KEY_SERVICE + "\n" + this.userId, { value: c.b64u(keys.masterKey), synchronizable: true });
    return keys;
  }

  /** Puts the ledger of a program before the rebuild into the device store. */
  keepLedger(ledger) {
    this.store.set("ledger", JSON.stringify(ledger));
  }

  /** Puts the ledger of a program before the rebuild into the keychain item of the account. */
  keepLedgerItem(ledger) {
    this.keychain.set(LEDGER_SERVICE + "\n" + this.userId, { value: c.b64u(c.utf8(JSON.stringify(ledger))), synchronizable: true });
  }

  /** The master key items of the keychain, as {name: value}. */
  keyItems() {
    const items = {};
    for (const name of this.keychain.keys()) {
      if (name.startsWith(KEY_SERVICE + "\n")) items[name.slice(KEY_SERVICE.length + 1)] = this.keychain.get(name).value;
    }
    return items;
  }
}

/** A ledger of a program before the rebuild. fields: revoked_ms, resumed_ms, ttl_days, ttl_set_ms,
 *  granted (whether a grant command succeeded). */
export function earlierLedger(fields) {
  const given = fields || {};
  const nodes = {};
  if (given.granted !== false) {
    nodes[c.b64u(crypto.randomBytes(32))] = {
      sign_pk: c.b64u(crypto.randomBytes(32)), seal_pk: c.b64u(crypto.randomBytes(32)), platform: "nitro",
      release: "v2.4.0", first_ms: 1790000000000, granted_ms: 1794000000000, not_after_ms: 1796000000000,
      checkpoint: { seq: 0, hash: c.b64u(Buffer.alloc(32)), time_ms: 0 }, final: null, gone_ms: 0, origin: "grant",
    };
  }
  return {
    v: 1, revoked_ms: given.revoked_ms || 0, resumed_ms: given.resumed_ms || 0,
    ttl_days: given.ttl_days === undefined ? 30 : given.ttl_days, ttl_set_ms: given.ttl_set_ms || 0, nodes: nodes,
  };
}

/** The ledger the devices of an account shared through the backend: sealed under a key derived
 *  from the master key and bound to the account and the key_id. */
export function sealLedger(keys, userId, ledger) {
  const ledgerKey = c.hkdf("sha256", keys.masterKey, null, c.utf8("pickle.secure.v1.ledger"), 32);
  const nonce = crypto.randomBytes(12);
  const ct = c.aeadSeal("chacha20poly1305", ledgerKey, nonce,
    c.utf8("pickle.secure.v1.ledger\n" + userId + "\n" + keys.keyId), c.utf8(JSON.stringify(ledger)));
  return { key_id: keys.keyId, nonce: c.b64u(nonce), ct: c.b64u(ct) };
}

/** A node of the pool before the rebuild: it gives an attestation response and opens the commands
 *  sent to it. */
export class EarlierNode {
  constructor(platform) {
    this.platform = platform || "nitro";
    this.seed = crypto.randomBytes(32);
    this.signPk = c.ed25519PublicKey(this.seed);
    this.sealSk = crypto.randomBytes(32);
    this.id = c.b64u(this.signPk);
    this.binding = c.utf8(JSON.stringify({
      v: 1, sign: this.id, seal: c.b64u(c.x25519PublicKey(this.sealSk)), release: "v2.4.0",
    }));
  }

  attestation() {
    const document = this.platform === "nitro"
      ? Buffer.concat([Buffer.from([0x84]), cbor(cbor(new Map([[1, -35]]))), cbor(new Map()),
        cbor(cbor(new Map([["module_id", "i-0"], ["user_data", this.binding]]))), cbor(Buffer.alloc(96))])
      : c.utf8(JSON.stringify({ v: 1, platform: "local", binding: c.b64u(this.binding), nonce: "", time_ms: 0 }));
    return {
      v: 1, platform: this.platform, document: c.b64u(document), node: this.id, challenge: c.b64u(crypto.randomBytes(16)),
      challenge_statement: { body: "", sig: "" },
    };
  }

  /** Opens a command envelope: {command, signed}; signed is whether the signature of the command
   *  verifies with its sign_pk. */
  open(envelope) {
    const signed = JSON.parse(c.hpkeOpen(this.sealSk, c.bytes(envelope.enc), c.utf8("pickle.secure.v1.message"),
      c.utf8(this.id), c.bytes(envelope.ct)).toString("utf8"));
    const payload = c.bytes(signed.payload);
    const command = JSON.parse(payload.toString("utf8"));
    return {
      node: this.id, command: command,
      signed: c.ed25519Verify(c.bytes(command.sign_pk), Buffer.concat([c.utf8("pickle.secure.v1.command\n"), payload]),
        c.bytes(signed.sig)),
    };
  }
}

/** One record of the structure before the rebuild, as the backend gives it: {time_ms, body}. The
 *  events are sealed to the log decryption public key of the keys. format: 1 (one event), 2 or 3. */
export function earlierEntry(keys, userId, events, timeMs, format, seq) {
  const version = format || 2;
  const node = c.b64u(crypto.randomBytes(32));
  const number = seq === undefined ? Math.floor(timeMs / 1000) % 100000 : seq;
  const plain = c.utf8(JSON.stringify(version === 1 ? events[0] : events));
  const sealed = c.hpkeSeal(keys.logPk, c.utf8("pickle.secure.v" + version + ".log-entry"),
    c.utf8([node, userId, keys.keyId, String(number)].join("\n")), plain);
  const body = {
    v: version, node: node, user_id: userId, key_id: keys.keyId, seq: number, time_ms: timeMs, count: events.length,
    enc: c.b64u(sealed.enc), ct: c.b64u(sealed.ciphertext),
  };
  return { time_ms: timeMs, body: c.b64u(c.utf8(JSON.stringify(body))) };
}
