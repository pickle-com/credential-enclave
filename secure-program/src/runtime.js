// The frame of the program: what the app build can do, the events, the lines the work runs on,
// the time limits, the requests to the backend and the values kept on the device.

// ---- What the app build can do ----

/** Whether the app build has the bridge primitive name. Every other part of the program asks
 *  through this function and through the functions below, and never reads native for a primitive
 *  an app build may lack. */
function has(name) {
  return typeof native[name] === "function";
}

// The env of the device of this runtime (null: not read yet).
let envOfDevice = null;

/** The env of the device: prod, dev, alpha or local. */
function deviceEnv() {
  if (envOfDevice === null) envOfDevice = has("appState") ? String(native.deviceInfo().env) : compatDeviceEnv();
  return envOfDevice;
}

/** {foreground, signed_in}: whether the app is on the screen and whether an account is logged in. */
function appState() {
  return has("appState") ? native.appState() : compatAppState();
}

function keyStoreNames() {
  return has("keyStoreNames") ? native.keyStoreNames() : compatKeyStoreNames();
}

function keyStoreRead(name) {
  return has("keyStoreRead") ? native.keyStoreRead(name) : compatKeyStoreRead(name);
}

function keyStoreAdd(name, value) {
  return has("keyStoreAdd") ? native.keyStoreAdd(name, value) : compatKeyStoreAdd(name, value);
}

/** The names of the master key items the platform account store does not hold yet. */
function keyStorePendingNames() {
  return has("keyStorePendingNames") ? native.keyStorePendingNames() : [];
}

/** {version, sha256} of the program of this runtime. */
function programInfo() {
  return has("programInfo") ? native.programInfo() : compatProgramInfo();
}

// ---- Small helpers ----

function noop() {}

/** The outcome of a promise as a value: {ok: true, value} or {ok: false, error}. */
function settled(promise) {
  return Promise.resolve(promise).then(
    function (value) { return { ok: true, value: value }; },
    function (error) { return { ok: false, error: error }; });
}

// ---- Time limits ----

/** A promise that ends after ms of the bridge (sleep takes at most 60,000 at a time). */
async function sleepFor(ms) {
  let left = Math.max(0, ms);
  do {
    const step = Math.min(left, 60000);
    await native.sleep(step);
    left -= step;
  } while (left > 0);
}

/** The value of promise, or the failure timeout when ms pass first. What a request answers after
 *  its time passed is dropped. */
function within(ms, promise) {
  return new Promise(function (resolve, reject) {
    let done = false;
    Promise.resolve(promise).then(
      function (value) { if (!done) { done = true; resolve(value); } },
      function (error) { if (!done) { done = true; reject(error); } });
    sleepFor(ms).then(function () { if (!done) { done = true; reject(fail("timeout")); } }, noop);
  });
}

/** The bounded time of one piece of work (a procedure, an action of a protected screen): limitMs
 *  from now, without the time the user spends. check fails with timeout once the time passed, so
 *  no further step starts; user waits for something the user does without counting its time. */
function newTurn(limitMs) {
  const turn = {
    limitAt: native.nowMs() + limitMs,
    remaining: function () { return turn.limitAt - native.nowMs(); },
    check: function () { if (turn.remaining() <= 0) throw fail("timeout"); },
    user: async function (promise) {
      const from = native.nowMs();
      try {
        return await promise;
      } finally {
        turn.limitAt += Math.max(0, native.nowMs() - from);
      }
    },
  };
  return turn;
}

/** The time a step may take: ms, or what is left of turn when that is less. */
function stepLimit(ms, turn) {
  if (turn === undefined || turn === null) return ms;
  turn.check();
  return Math.min(ms, turn.remaining());
}

// ---- The lines ----

// The three lines: the work of one line runs one after another, the lines do not wait for each
// other. user: the procedures and the actions of the protected screens. delegation: what wake
// starts. read: the reads of the records.
const lines = { user: Promise.resolve(), delegation: Promise.resolve(), read: Promise.resolve() };

/** Runs work on a line after the work before it ended. A failure of work goes to its caller only. */
function onLine(line, work) {
  const run = lines[line].then(work);
  lines[line] = run.then(noop, noop);
  return run;
}

// ---- Requests to the backend ----

/** One request to the backend. The JSON object of a response of status 200; every other response
 *  is a failure with a code: too_many_requests for 429, otherwise the text detail of the body, or
 *  unavailable when there is none. The failure carries the status. timeoutMs is the limit of the
 *  request (REQUEST_TIMEOUT_MS without it), and turn the turn of the work that sends it. */
async function api(method, path, body, query, timeoutMs, turn) {
  const limit = stepLimit(timeoutMs === undefined || timeoutMs === null ? REQUEST_TIMEOUT_MS : timeoutMs, turn);
  const request = { method: method, path: path, timeoutMs: limit };
  if (query !== undefined && query !== null) request.query = query;
  if (body !== undefined && body !== null) request.body = JSON.stringify(body);
  const response = await within(limit, native.http(request));
  const json = parseJson(response.body);
  if (response.status === 200) {
    if (!isObject(json)) throw fail("unavailable", method + " " + path);
    return json;
  }
  const detail = member(json, "detail");
  const code = response.status === 429 ? "too_many_requests"
    : typeof detail === "string" && /^[a-z0-9_]{1,64}$/.test(detail) ? detail : "unavailable";
  const failure = fail(code, method + " " + path);
  failure.status = response.status;
  throw failure;
}

// ---- The values kept on the device ----

function isSetting(value) {
  return isObject(value) && Number.isSafeInteger(value.gen) && value.gen >= 1 &&
    (value.state === "on" || value.state === "off") && Number.isSafeInteger(value.days) &&
    (value.state === "on" ? value.days >= 1 && value.days <= 30 : value.days === 0);
}

function isPeriod(value) {
  return Number.isSafeInteger(value) && value >= 1 && value <= 30;
}

/** Whether a kept value has the form of its key. */
function storedForm(key, value) {
  if (key.indexOf("delegation.") === 0) {
    return (value.setting === null || isSetting(value.setting)) && typeof value.off_pending === "boolean" &&
      isPeriod(value.period_days);
  }
  if (key.indexOf("first_gen.") === 0) {
    return Number.isSafeInteger(value.gen) && value.gen >= 1 && value.gen < FIRST_GEN_BOUND &&
      Number.isSafeInteger(value.made_ms) && value.made_ms >= 0;
  }
  if (key.indexOf("log.") === 0) return Number.isSafeInteger(value.read_ms) && value.read_ms >= 0;
  if (key === "account") {
    return typeof value.key_id === "string" && /^[0-9a-f]{16}$/.test(value.key_id) &&
      (value.user_id === undefined || (typeof value.user_id === "string" && value.user_id !== ""));
  }
  if (key.indexOf("compat.") === 0) return compatStoredForm(key, value);
  return false;
}

/** The value kept under key, or null: a value that is absent, is not JSON, is not an object, has
 *  another v, or has a field outside its form is no value. */
function readStored(key) {
  const value = parseJson(native.storeGet(key));
  return isObject(value) && value.v === 1 && storedForm(key, value) ? value : null;
}

/** Keeps the fields of value under key (null removes the key). */
function writeStored(key, value) {
  native.storeSet(key, value === null ? null : JSON.stringify(Object.assign({ v: 1 }, value)));
}

// ---- What the program publishes to the ordinary screens ----

/** The values the ordinary screens read: key_state, delegation, key_pending, named_secrets
 *  (whether the vault of named secrets is on for the account, as the backend told the device) and
 *  secret_site_switch (true: the panel of a value card of this program draws the switch that
 *  keeps a value to named places, and an ordinary screen draws the look of that panel).
 *  They are values of the operator domain, and the program judges nothing by them. */
function publicValues() {
  const judged = judgedKey();
  const kept = readStored("account");
  const keys = deviceKeys();
  const keyId = judged !== null ? judged.keyId : kept === null ? null : kept.key_id;
  const held = keyId !== null && keys.some(function (key) { return key.keyId === keyId; });
  const values = { key_state: judged !== null ? judged.keyState : held ? "present" : null, delegation: null };
  const delegation = held ? readStored("delegation." + keyId) : null;
  if (delegation !== null) {
    values.delegation = knowsOn(delegation)
      ? { state: "on", days: delegation.setting.days } : { state: "off", days: delegation.period_days };
  }
  values.key_pending = keyStorePendingNames().length > 0;
  values.named_secrets = judged !== null && judged.namedSecrets === true;
  values.secret_site_switch = true;
  return values;
}

/** Publishes the values anew. */
function publishState() {
  if (has("screenOpen")) native.publish({ state: publicValues() });
  else compatPublishState();
}

// ---- The events ----

// How many pieces of work of wake the delegation line holds (one running and one waiting at most).
let wakeJobs = 0;

/** The work of an app that came to the screen: the check of the served program, the judgement of
 *  the key of the account with the renewal of its delegation and the turning off that is not
 *  confirmed, and the read of the master key transfer requests. It starts the work and does not
 *  wait for it. */
function wake() {
  if (wakeJobs >= 2) return;
  wakeJobs += 1;
  onLine("delegation", async function () {
    try {
      await wakeWork();
    } finally {
      wakeJobs -= 1;
    }
  }).then(noop, noop);
}

async function wakeWork() {
  if (appState().signed_in !== true) return;
  const checked = settled(checkProgram());
  const renewed = settled((async function () {
    const judged = await judgeKey();
    if (judged.key !== null) await renew(judged.key);
    await settled(resendOffs(judged));
    await readTransferRequests(judged);
  })());
  await checked;
  await renewed;
}

/** One event of the app. A failure of the handling is dropped: it is no signal of a problem, and
 *  what was not done is done at a later event. */
function handleEvent(name, payload) {
  if (name === "start") {
    deviceEnv();
    publishState();
    handKeptAppKeyRoot();
    wake();
  } else if (name === "foreground") {
    screenForegrounded();
    wake();
  } else if (name === "session") {
    if (isObject(payload) && payload.signed_in === true) {
      wake();
      return;
    }
    closeOpenScreen();
    forgetTransfer();
    forgetJudgedKey();
    forgetAppKeyRoot();
    if (has("screenOpen")) {
      native.publish({ state: { key_state: null, delegation: null, key_pending: null, named_secrets: null, secret_site_switch: null } });
    }
  } else if (name === "push") {
    onLine("delegation", async function () {
      if (appState().signed_in !== true) return;
      await readTransferRequests(await judgeKey());
    }).then(noop, noop);
  }
}
