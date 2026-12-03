// The transfer of a master key between two devices of one account. The device without the key the
// account uses (the requesting device) receives it from a device that holds it (the approving
// device). The user enters the 6-digit code the approving device shows into the requesting
// device; the two devices agree on a session key with CPace (a PAKE over X25519: the generator is
// the hash of the account, the request and the code, mapped with Elligator 2), and the approving
// device seals the master key with that key. The requesting device also offers a one-time
// ML-KEM-768 encapsulation key (ek) with its request, and an approving device that reads one
// answers with an encapsulation to it (kem_ct) in its approval: the session key is then made from
// the X25519 shared secret and the ML-KEM-768 shared secret together. A transfer in which either
// value is missing (the other device runs a program that knows neither) agrees on the session key
// with CPace alone. The backend carries the public messages (ya, yb, ek, kem_ct), the confirmation
// tags (ta, tb) and the ciphertext; the code, the PAKE secrets, the ML-KEM-768 secrets, the
// session key and the master key exist on the two devices only. The secrets of a transfer in
// progress live in the variable transferRun of the runtime only.

const TRANSFER_PATH = "/api/secure/v4/transfers";
// How long the entry of the code waits inside itself for the sealed master key.
const TRANSFER_INLINE_WAIT_MS = 60000;
const TRANSFER_CODE_MODULUS = 1000000;
// The phases that end a transfer: done, failed (a confirmation tag or the envelope did not fit),
// expired, cancelled (by the requesting device), declined (by the approving device), taken
// (another device approved first).
const TRANSFER_TERMINAL = ["done", "failed", "expired", "cancelled", "declined", "taken"];
// The field of X25519 (2^255 - 19), the Montgomery coefficient A, and the non-square Z of
// Elligator 2 (RFC 9380 8.5).
const FIELD_P = (1n << 255n) - 19n;
const CURVE_A = 486662n;
const ELLIGATOR_Z = 2n;
// The sealing nonce: a session key seals exactly once.
const TRANSFER_NONCE = b64u(new Uint8Array(12));

let transferRun = null;
let transferLoopActive = false;

function fieldMod(x) {
  const r = x % FIELD_P;
  return r < 0n ? r + FIELD_P : r;
}

function fieldPow(base, exponent) {
  let result = 1n;
  let b = fieldMod(base);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % FIELD_P;
    b = (b * b) % FIELD_P;
    e >>= 1n;
  }
  return result;
}

function fieldIsSquare(x) {
  const v = fieldMod(x);
  return v === 0n || fieldPow(v, (FIELD_P - 1n) / 2n) === 1n;
}

/** The u coordinate of Elligator 2 (RFC 9380 F.3) for curve25519 (A = 486662, B = 1, Z = 2). */
function elligator2(u) {
  let tv1 = fieldMod(ELLIGATOR_Z * u * u);
  if (tv1 === FIELD_P - 1n) tv1 = 0n;
  const x1 = fieldMod(-CURVE_A * fieldPow(tv1 + 1n, FIELD_P - 2n));
  const gx1 = fieldMod(((x1 + CURVE_A) * x1 + 1n) * x1);
  const x2 = fieldMod(-x1 - CURVE_A);
  return fieldIsSquare(gx1) ? x1 : x2;
}

function fieldFromBytes(bytes) {
  let v = 0n;
  for (let i = 0; i < bytes.length; i += 1) v = (v << 8n) | BigInt(bytes[i]);
  return fieldMod(v);
}

/** A field element as an X25519 u coordinate (32 bytes, little-endian). */
function fieldToBytes(x) {
  const out = new Uint8Array(32);
  let v = x;
  for (let i = 0; i < 32; i += 1) {
    out[i] = Number(v & 255n);
    v >>= 8n;
  }
  return out;
}

/** The PAKE generator (an X25519 public key): the SHA-512 of the account, the request and the
 *  code, reduced to a field element and mapped with Elligator 2. */
function transferGenerator(run, code) {
  const seed = utf8("pickle.secure.v1.transfer.pake\n" + run.userId + "\n" + run.requestId + "\n" + code);
  return b64u(fieldToBytes(elligator2(fieldFromBytes(bytesOf(native.sha512(b64u(seed)))))));
}

function transferTranscript(run, ya, yb) {
  return concat(utf8(run.userId), utf8(run.requestId), bytesOf(ya), bytesOf(yb));
}

/** The session key: from the X25519 shared secret, with the account, the request, ya and yb
 *  bound into the info. On a device whose env is not prod the info ends with the byte 0A and the
 *  name of the env, so a master key sealed between two devices of different envs does not open.
 *  In a transfer with an ML-KEM-768 shared secret (run.kem) the input is the X25519 shared secret
 *  followed by that secret, and the info has a label of its own and binds the SHA-256 of ek and
 *  the SHA-256 of kem_ct behind yb. */
function transferSessionKey(shared, run, ya, yb) {
  const env = deviceEnv();
  const transcript = transferTranscript(run, ya, yb);
  const suffix = env === "prod" ? new Uint8Array(0) : concat(new Uint8Array([0x0a]), utf8(env));
  if (run.kem === null) {
    const info = concat(utf8("pickle.secure.v1.transfer.session"), transcript, suffix);
    return native.hkdf("sha256", shared, null, b64u(info), 32);
  }
  const input = concat(bytesOf(shared), run.kem.secret);
  const info = concat(utf8("pickle.secure.v1.transfer.session-hybrid"), transcript, run.kem.bound, suffix);
  const sessionKey = native.hkdf("sha256", b64u(input), null, b64u(info), 32);
  wipe(input);
  return sessionKey;
}

/** The one-time ML-KEM-768 key pair of a requesting device {ek, dk}, from 64 new random bytes. */
function transferKemPair() {
  const seeds = bytesOf(native.randomBytes(64));
  const pair = mlkemKeyPair(seeds.subarray(0, 32), seeds.subarray(32, 64));
  wipe(seeds);
  return pair;
}

/** The ML-KEM-768 encapsulation key a request offers, or null: the base64url of 1,184 bytes that
 *  pass the check of an encapsulation key (FIPS 203, 7.2). A request without one, or with any
 *  other value, is answered as the request of a device that offers none. */
function transferOfferedKey(carried) {
  const ek = b64uOfLength(carried, MLKEM_EK_BYTES);
  return ek !== null && mlkemKeyChecked(ek) ? ek : null;
}

/** The ML-KEM-768 part of a session key {secret, bound}: the shared secret, and the SHA-256 of ek
 *  followed by the SHA-256 of kem_ct, which the info of the session key binds. */
function transferKem(secret, ek, ciphertext) {
  return { secret: secret, bound: concat(sha256(ek), sha256(ciphertext)) };
}

/** Drops the ML-KEM-768 secrets of a transfer: the one-time decapsulation key of a requesting
 *  device and the shared secret. */
function transferForgetKem(run) {
  if (run.kemKey !== null) wipe(run.kemKey);
  if (run.kem !== null) wipe(run.kem.secret);
  run.kemKey = null;
  run.kem = null;
}

/** The requesting device: reads kem_ct of an approval. With the base64url of 1,088 bytes, the
 *  ML-KEM-768 shared secret of the transfer is its decapsulation with the one-time key. Without
 *  one (the approving device runs a program that makes none) the session key is the one of CPace
 *  alone. The one-time key is dropped either way. Returns false for any other value. */
function transferReadKem(run, carried) {
  if (carried === undefined || carried === null) {
    transferForgetKem(run);
    return true;
  }
  const ciphertext = b64uOfLength(carried, MLKEM_CT_BYTES);
  if (ciphertext === null) return false;
  const secret = mlkemDecapsulate(run.kemKey, ciphertext);
  transferForgetKem(run);
  run.kem = transferKem(secret, run.ek, ciphertext);
  return true;
}

function transferTag(sessionKey, side) {
  return native.hmac("sha256", sessionKey, b64u(utf8("pickle.secure.v1.transfer.confirm." + side)));
}

function transferEnvelope(sessionKey, run, ya, yb) {
  return {
    alg: "chacha20poly1305",
    key: native.hkdf("sha256", sessionKey, null, b64u(utf8("pickle.secure.v1.transfer.envelope")), 32),
    nonce: TRANSFER_NONCE,
    aad: b64u(transferTranscript(run, ya, yb)),
  };
}

/** The 6-digit code, drawn without bias from 4 random bytes. */
function transferCode() {
  for (;;) {
    const bytes = bytesOf(native.randomBytes(4));
    const value = bytes[0] * 16777216 + bytes[1] * 65536 + bytes[2] * 256 + bytes[3];
    if (value < 4294000000) {
      const digits = String(value % TRANSFER_CODE_MODULUS);
      return "000000".slice(digits.length) + digits;
    }
  }
}

/** What this device says of itself in a transfer: the platform, the model and the app version of
 *  deviceInfo, each at most 64 characters. A value the app build does not give is the empty text. */
function transferDevice() {
  const device = native.deviceInfo();
  const field = function (name) { return declaredText(device[name], DECLARED_TEXT_CHARS); };
  return { platform: field("platform"), model: field("model"), app_version: field("app_version") };
}

/** What the operator domain says of a device in a transfer, as a screen may show it. */
function declaredDevice(value) {
  const field = function (name) { return declaredText(member(value, name), DECLARED_TEXT_CHARS); };
  return { platform: field("platform"), model: field("model"), app_version: field("app_version") };
}

function transferTerminal(phase) {
  return TRANSFER_TERMINAL.indexOf(phase) >= 0;
}

function transferActive() {
  return transferRun !== null && !transferTerminal(transferRun.phase);
}

/** The transfer of this runtime without its secrets, or null. */
function transferView() {
  if (transferRun === null) return null;
  return {
    role: transferRun.role, phase: transferRun.phase, request_id: transferRun.requestId,
    device: transferRun.device, approver: transferRun.approver, expires_ms: transferRun.expiresMs,
    failure: transferRun.failure,
  };
}

/** The code the approving device shows, while it shows it; otherwise null. */
function transferShownCode() {
  return transferRun !== null && transferRun.role === "approving" && transferRun.phase === "approved"
    ? transferRun.code : null;
}

/** Shows the transfer as it stands now: on its protected screen, and on an app build without
 *  protected screens as the values its own transfer screen reads. */
function showTransfer() {
  if (has("screenOpen")) transferScreenShow();
  else compatPublishTransfer();
}

/** A transfer of this runtime. ek is the ML-KEM-768 encapsulation key of the request (on an
 *  approving device null when the request offers none), kemKey the one-time decapsulation key of a
 *  requesting device until it read the approval, and kem the ML-KEM-768 part of the session key
 *  (transferKem), null in a transfer whose session key is the one of CPace alone. */
function newTransferRun(role, judged, request, device, approver, ek, kemKey) {
  return {
    role: role, userId: judged.userId, keyId: judged.keyId, requestId: String(request.request_id),
    phase: role === "requesting" ? "requested" : "pending_approval", device: device, approver: approver,
    expiresMs: Number(request.expires_ms), failure: null, yb: null, ya: null, scalar: null, sessionKey: null,
    code: null, ek: ek, kemKey: kemKey, kem: null,
  };
}

/** Whether a value the backend gave is a transfer the program can take up. */
function isTransfer(value) {
  return isObject(value) && typeof value.request_id === "string" && /^[A-Za-z0-9_-]{22}$/.test(value.request_id) &&
    Number.isFinite(Number(value.expires_ms));
}

/** Drops the transfer of this runtime from memory. */
function forgetTransfer() {
  if (transferRun !== null) transferForgetKem(transferRun);
  transferRun = null;
}

function resetTransfer() {
  forgetTransfer();
  showTransfer();
}

/** Ends the transfer in this runtime: keeps the phase and the cause, and drops the secrets (the
 *  PAKE scalar, the ML-KEM-768 secrets, the session key, the code). */
function transferSettle(run, phase, failure) {
  if (transferRun !== run) return;
  run.phase = phase;
  run.failure = failure === undefined ? null : failure;
  run.scalar = null;
  run.sessionKey = null;
  run.code = null;
  transferForgetKem(run);
  showTransfer();
}

/** One step: reads the state of the transfer at the backend and does what the role of this device
 *  does next. A transfer that is gone (404) is an expiry, or the cleaning up of the other device. */
async function transferStep() {
  const run = transferRun;
  if (run === null || transferTerminal(run.phase)) return;
  let remote = null;
  try {
    remote = (await api("GET", TRANSFER_PATH + "/" + run.requestId)).transfer;
  } catch (error) {
    if (failureCode(error) !== "not_found") throw error;
    remote = null;
  }
  if (transferRun !== run || transferTerminal(run.phase)) return;
  if (!isObject(remote)) {
    // A transfer that is gone after this device handed the sealed key over was received.
    transferSettle(run, run.role === "approving" && run.phase === "sealed" ? "done" : "expired");
    return;
  }
  const phase = remote.phase;
  if (phase === "failed" || phase === "cancelled" || phase === "declined") {
    transferSettle(run, phase, typeof remote.failure === "string" && remote.failure !== "" ? remote.failure : phase);
    return;
  }
  if (run.role === "requesting") {
    if (phase === "approved" && run.phase === "requested") {
      if (b64uOfLength(remote.yb, 32) === null || !transferReadKem(run, remote.kem_ct)) {
        transferSettle(run, "failed", "bad_message");
        return;
      }
      run.yb = remote.yb;
      run.approver = declaredDevice(remote.approver);
      run.phase = "code_entry";
      showTransfer();
    } else if (phase === "sealed" && run.phase === "replied") {
      await transferReceive(run, remote);
    }
  } else if (phase === "replied" && run.phase === "approved") {
    await transferSeal(run, remote);
  }
}

/** Reads the state of the transfer in progress every TRANSFER_POLL_MS until it ends. A read that
 *  ended with a failure of the transport, with its time limit or with a status of 500 or more is
 *  left to the next read; any other failure ends the transfer with it. */
async function transferLoop() {
  if (transferLoopActive) return;
  transferLoopActive = true;
  try {
    while (transferActive()) {
      const run = transferRun;
      if (native.nowMs() > run.expiresMs) {
        transferSettle(run, "expired");
        break;
      }
      await native.sleep(TRANSFER_POLL_MS);
      try {
        await onLine("user", transferStep);
      } catch (error) {
        const code = failureCode(error);
        if (code === "transport" || code === "timeout" || (Number.isInteger(error.status) && error.status >= 500)) continue;
        transferSettle(run, "failed", code);
      }
    }
  } finally {
    transferLoopActive = false;
  }
}

/** The requesting device: asks for a transfer and waits for the approval. It holds only while the
 *  key the account uses is not on this device. The request offers the encapsulation key of a
 *  one-time ML-KEM-768 key pair made for it. */
async function beginTransfer(turn) {
  if (transferActive()) return transferView();
  const judged = await judgeKey(turn);
  if (judged.keyState !== "waiting") throw fail("invalid_state", judged.keyState);
  const device = transferDevice();
  const pair = transferKemPair();
  let created = null;
  try {
    created = (await api("POST", TRANSFER_PATH, { device: device, ek: b64u(pair.ek) }, null, null, turn)).transfer;
    if (!isTransfer(created)) throw fail("unavailable", "transfer");
  } catch (error) {
    wipe(pair.dk);
    throw error;
  }
  transferRun = newTransferRun("requesting", judged, created, device, null, pair.ek, pair.dk);
  showTransfer();
  transferLoop().then(noop, noop);
  return transferView();
}

/** The requesting device: makes the PAKE message and the confirmation tag from the code the
 *  approving device shows, sends them, and waits a while for the sealed master key. */
async function enterTransferCode(entered, turn) {
  const code = typeof entered === "string" ? entered.replace(/[^0-9]/g, "") : "";
  if (code.length !== 6) throw fail("invalid_input", "code");
  const run = transferRun;
  if (run === null || run.role !== "requesting" || run.phase !== "code_entry") {
    throw fail("invalid_state", run === null ? "none" : run.phase);
  }
  const scalar = native.randomBytes(32);
  const ya = native.x25519(scalar, transferGenerator(run, code));
  const sessionKey = transferSessionKey(native.x25519(scalar, run.yb), run, ya, run.yb);
  await api("PUT", TRANSFER_PATH + "/" + run.requestId + "/reply", { ya: ya, ta: transferTag(sessionKey, "request") },
    null, null, turn);
  if (transferRun !== run) return transferView();
  run.ya = ya;
  run.sessionKey = sessionKey;
  run.phase = "replied";
  transferForgetKem(run);
  showTransfer();
  // The sealed key of the approving device comes within seconds of the reply, so the entry waits
  // for it inside itself and the screen shows the result at once. The loop takes over after that.
  const until = native.nowMs() + Math.min(TRANSFER_INLINE_WAIT_MS, Math.max(0, turn.remaining() - 10000));
  while (transferRun === run && !transferTerminal(run.phase) && native.nowMs() < until) {
    await native.sleep(TRANSFER_POLL_MS);
    try {
      await transferStep();
    } catch (error) {
      const failed = failureCode(error);
      if (failed !== "transport" && failed !== "timeout" && !(Number.isInteger(error.status) && error.status >= 500)) {
        throw error;
      }
    }
  }
  if (transferRun === run && !transferTerminal(run.phase)) transferLoop().then(noop, noop);
  return transferView();
}

/** The requesting device: receives the sealed master key. The confirmation tag of the approving
 *  device is compared and the ciphertext opened; the item of the key is made only when the key_id
 *  computed from the key is the one registered on the account. Any other key is dropped and the
 *  transfer ends as failed. */
async function transferReceive(run, remote) {
  const tb = b64uOfLength(remote.tb, 32);
  if (tb === null || !equal(bytesOf(transferTag(run.sessionKey, "approve")), tb)) {
    transferSettle(run, "failed", "bad_tag");
    return;
  }
  let masterKey = null;
  try {
    const envelope = transferEnvelope(run.sessionKey, run, run.ya, run.yb);
    masterKey = native.aeadOpen({
      alg: envelope.alg, key: envelope.key, nonce: envelope.nonce, aad: envelope.aad,
      ciphertext: String(remote.ciphertext),
    });
  } catch (error) {
    transferSettle(run, "failed", "bad_envelope");
    return;
  }
  if (b64uOfLength(masterKey, 32) === null) {
    transferSettle(run, "failed", "bad_envelope");
    return;
  }
  const key = deriveKeys(masterKey);
  const account = await api("GET", "/api/secure/v4/account");
  if (account.key_id !== key.keyId) {
    transferSettle(run, "failed", "key_mismatch");
    return;
  }
  if (deviceKey(key.keyId) === null) keyStoreAdd("k." + key.keyId, masterKey);
  forgetJudgedKey();
  await settled(api("POST", TRANSFER_PATH + "/" + run.requestId + "/ack", {}));
  transferSettle(run, "done");
  // The device does not know the setting of the delegation of the key: the renewal of wake reads
  // the list of the setting records first.
  await settled(judgeKey());
  wake();
}

/** The approving device: when the key the account uses is on this device and no transfer is in
 *  progress, takes up the oldest transfer another device of the account asked for. */
async function readTransferRequests(judged) {
  if (judged.keyState !== "present" || transferActive()) return;
  const listed = await api("GET", TRANSFER_PATH);
  const asked = (Array.isArray(listed.transfers) ? listed.transfers : []).find(isTransfer);
  if (asked === undefined || transferActive()) return;
  if (transferRun !== null && transferRun.requestId === asked.request_id) return;
  transferRun = newTransferRun(
    "approving", judged, asked, declaredDevice(asked.device), transferDevice(), transferOfferedKey(asked.ek), null);
  showTransfer();
}

/** The text of the device owner authentication of an approval, in the language of the device (en,
 *  ko, ja). It names the requesting device, so the prompt itself says what is approved. */
function transferAuthReason(device) {
  const model = device.model !== "" ? device.model : null;
  const info = native.deviceInfo();
  const language = String(info.language || info.locale || "");
  if (language.indexOf("ko") === 0) return (model === null ? "이 기기" : model) + "에 암호화 키 공유 승인";
  if (language.indexOf("ja") === 0) return (model === null ? "このデバイス" : model) + "への暗号化キー共有の承認";
  return "Approve sharing your encryption key with " + (model === null ? "this device" : model);
}

/** The approving device: after the device owner authentication, makes the code and the PAKE
 *  message, sends the approval and shows the code. The code is made here only. For a request that
 *  offers an ML-KEM-768 encapsulation key the approval carries an encapsulation to it (kem_ct),
 *  made with 32 new random bytes; an approval of any other request carries none. The shared
 *  secret of that encapsulation joins the transfer once the backend took the approval, and is
 *  dropped when it did not. */
async function approveTransfer(turn) {
  const run = transferRun;
  if (run === null || run.role !== "approving" || run.phase !== "pending_approval") {
    throw fail("invalid_state", run === null ? "none" : run.phase);
  }
  await presentKey(turn);
  const passed = await turn.user(native.deviceOwnerAuth(transferAuthReason(run.device)));
  if (passed !== true) throw fail("auth_failed", "device owner authentication");
  if (transferRun !== run || run.phase !== "pending_approval") throw fail("invalid_state", run.phase);
  const code = transferCode();
  const scalar = native.randomBytes(32);
  const yb = native.x25519(scalar, transferGenerator(run, code));
  const approval = { yb: yb, device: run.approver };
  transferForgetKem(run);
  let kem = null;
  if (run.ek !== null) {
    const randomness = bytesOf(native.randomBytes(32));
    const made = mlkemEncapsulate(run.ek, randomness);
    wipe(randomness);
    approval.kem_ct = b64u(made.ciphertext);
    kem = transferKem(made.secret, run.ek, made.ciphertext);
  }
  try {
    await api("PUT", TRANSFER_PATH + "/" + run.requestId + "/approval", approval, null, null, turn);
  } catch (error) {
    if (kem !== null) wipe(kem.secret);
    const failed = failureCode(error);
    if (failed !== "invalid_phase" && failed !== "not_found") throw error;
    transferSettle(run, failed === "invalid_phase" ? "taken" : "expired");
    return transferView();
  }
  if (transferRun !== run) {
    if (kem !== null) wipe(kem.secret);
    return transferView();
  }
  run.kem = kem;
  run.code = code;
  run.scalar = scalar;
  run.yb = yb;
  run.phase = "approved";
  showTransfer();
  transferLoop().then(noop, noop);
  return transferView();
}

/** The approving device: takes the one reply of the requesting device for the code. A reply that
 *  does not fit what the code gives ends the transfer and drops the code, so one approval of the
 *  user is one try at the code. A reply that fits is answered with the master key sealed with the
 *  session key. */
async function transferSeal(run, remote) {
  const ya = remote.ya;
  const ta = b64uOfLength(remote.ta, 32);
  const sessionKey = b64uOfLength(ya, 32) === null ? null
    : transferSessionKey(native.x25519(run.scalar, ya), run, ya, run.yb);
  if (sessionKey === null || ta === null || !equal(bytesOf(transferTag(sessionKey, "request")), ta)) {
    await settled(api("POST", TRANSFER_PATH + "/" + run.requestId + "/fail", {}));
    transferSettle(run, "failed", "code_mismatch");
    return;
  }
  const key = deviceKey(run.keyId);
  if (key === null) {
    transferSettle(run, "failed", "key_required");
    return;
  }
  const envelope = transferEnvelope(sessionKey, run, ya, run.yb);
  const ciphertext = native.aeadSeal({
    alg: envelope.alg, key: envelope.key, nonce: envelope.nonce, aad: envelope.aad, plaintext: key.masterKey,
  });
  await api("PUT", TRANSFER_PATH + "/" + run.requestId + "/envelope", {
    ciphertext: ciphertext, tb: transferTag(sessionKey, "approve"),
  });
  if (transferRun !== run) return;
  run.scalar = null;
  run.code = null;
  run.phase = "sealed";
  transferForgetKem(run);
  showTransfer();
}

/** Both devices: ends the transfer in progress at the backend (declined on an approving device
 *  that waits for the approval, cancelled otherwise) and clears it here. A transfer that ended is
 *  cleared only. */
async function cancelTransfer(turn) {
  const run = transferRun;
  if (run === null) return;
  if (!transferTerminal(run.phase)) {
    const declined = run.role === "approving" && run.phase === "pending_approval";
    try {
      await api("DELETE", TRANSFER_PATH + "/" + run.requestId, null, declined ? { reason: "declined" } : null, null, turn);
    } catch (error) {
      const failed = failureCode(error);
      if (failed !== "not_found" && failed !== "invalid_phase") throw error;
    }
  }
  if (transferRun === run) resetTransfer();
}

/** Both devices: reads the state now and keeps reading while the transfer goes on. */
async function pollTransfer() {
  if (transferActive()) {
    await transferStep();
    if (transferActive()) transferLoop().then(noop, noop);
  }
  return transferView();
}
