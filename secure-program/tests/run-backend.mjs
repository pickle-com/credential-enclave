// Runs procedures of the secure program against a real backend, without a device: the source is
// loaded into one of the two models of the bridge, and the http operation of the model sends the
// requests of the program to the backend given. The clock is real time here.
//
//   node secure-program/tests/run-backend.mjs --backend URL [options] PROCEDURE [JSON-ARGS] ...
//
//   --backend URL          the address of the backend (for example http://localhost:8000)
//   --header 'Name: value' a header of every request: the login of the account. Repeatable
//   --bridge earlier       the bridge of an app build without protected screens (the default)
//   --bridge screens       the bridge of an app build with protected screens
//   --panels               the app build draws panels (bridge screens): a screen opened with a
//                          place stands there as a panel, the actions given go to it, and it is
//                          taken away after the last one
//   --env ENV              the env of the device: local (the default), dev, alpha or prod
//   --state FILE           the file that keeps what the device holds between runs: the master
//                          key items, the kept values, the published state. Without it the
//                          device is a new one every run
//   --user-id ID           the account id the app is bound to (the bridge earlier names the
//                          master key item of the earlier programs by it). Read from the backend
//                          without it
//   --source FILE          the source to run. Without it the assembly of this work tree. On the
//                          bridge screens that assembly names the definition the model of the
//                          device holds (every screen of screens/contract.json), so the program
//                          has its screens to open
//   --action NAME[:JSON]   an action to send to the protected screen a procedure opens, in the
//                          order given (bridge screens). Repeatable. The first goes out 700 ms
//                          after the screen opened; a screen that is still open after the last
//                          one is closed with the action close. The name wait is no action of
//                          a screen: --action 'wait:{"ms":600}' lets that time pass before the
//                          next one (a confirmation is refused for a while after the screen
//                          changed what it shows)
//   --return ADDRESS       what the authentication window returns (null without it: the user
//                          closed the window). With the word ask the command prints the address
//                          the program opens and waits for one line of the standard input: the
//                          address the window returned, or an empty line for a window the user
//                          closed. The program then asks the backend whether the authorization
//                          ended, so an authorization finished in a browser counts
//   --no-start             do not send the start event before the procedures
//   --verbose              print the requests and the log lines of the program
//
// More than one procedure may follow: PROCEDURE JSON-ARGS PROCEDURE JSON-ARGS ...
// The command prints one JSON line for every procedure and ends with the status 1 when one failed.
import fs from "node:fs";
import process from "node:process";
import readline from "node:readline";

import { assemble } from "../build.mjs";
import { Device, SecureError, bareScreens } from "./harness.mjs";
import { EarlierDevice } from "./earlier.mjs";

function usage(message) {
  if (message) console.error(message);
  console.error(fs.readFileSync(new URL(import.meta.url), "utf8").split("\n").filter((line) => line.startsWith("//")).map((line) => line.slice(3)).join("\n"));
  process.exit(2);
}

function parse(argv) {
  const options = { backend: null, headers: {}, bridge: "earlier", env: "local", state: null, userId: null, source: null, actions: [], panels: false, back: null, start: true, verbose: false, calls: [] };
  for (let at = 0; at < argv.length; at += 1) {
    const arg = argv[at];
    if (arg === "--help") usage();
    else if (arg === "--backend") options.backend = argv[++at].replace(/\/+$/, "");
    else if (arg === "--header") {
      const text = argv[++at];
      const colon = text.indexOf(":");
      if (colon < 1) usage("a header is 'Name: value'");
      options.headers[text.slice(0, colon).trim()] = text.slice(colon + 1).trim();
    } else if (arg === "--bridge") options.bridge = argv[++at];
    else if (arg === "--env") options.env = argv[++at];
    else if (arg === "--state") options.state = argv[++at];
    else if (arg === "--user-id") options.userId = argv[++at];
    else if (arg === "--source") options.source = argv[++at];
    else if (arg === "--action") {
      const text = argv[++at];
      const colon = text.indexOf(":");
      options.actions.push(colon < 0 ? { name: text, args: {} } : { name: text.slice(0, colon), args: JSON.parse(text.slice(colon + 1)) });
    } else if (arg === "--panels") options.panels = true;
    else if (arg === "--return") options.back = argv[++at];
    else if (arg === "--no-start") options.start = false;
    else if (arg === "--verbose") options.verbose = true;
    else if (arg.startsWith("--")) usage("unknown option " + arg);
    else {
      const next = argv[at + 1];
      const hasArgs = next !== undefined && (next.startsWith("{") || next.startsWith("["));
      options.calls.push({ name: arg, args: hasArgs ? JSON.parse(argv[++at]) : {} });
    }
  }
  if (options.backend === null) usage("--backend is required");
  if (options.bridge !== "earlier" && options.bridge !== "screens") usage("--bridge is earlier or screens");
  return options;
}

/** What stands in for the world of the models: real time, and requests that go to the backend. */
class RealWorld {
  constructor(options) {
    this.options = options;
    this.env = options.env;
    this.devices = [];
    this.pending = 0;
    this.lastRequestAt = Date.now();
    const world = this;
    this.clock = {
      get now() { return Date.now(); },
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
      flush: () => world.quiet(),
    };
  }

  account() {
    return {};
  }

  async http(device, request) {
    const method = (request.method || "GET").toUpperCase();
    const query = new URLSearchParams(request.query || {}).toString();
    const address = this.options.backend + request.path + (query === "" ? "" : "?" + query);
    const headers = Object.assign({}, this.options.headers, request.headers || {});
    if (typeof request.body === "string") headers["Content-Type"] = "application/json";
    this.pending += 1;
    const started = Date.now();
    try {
      const response = await fetch(address, {
        method: method, headers: headers, body: typeof request.body === "string" ? request.body : undefined,
        signal: AbortSignal.timeout(Number(request.timeoutMs) > 0 ? Number(request.timeoutMs) + 5000 : 60000),
      });
      const bytes = Buffer.from(await response.arrayBuffer());
      if (this.options.verbose) console.error("  " + method + " " + request.path + " -> " + response.status + " (" + (Date.now() - started) + " ms)");
      const received = {};
      response.headers.forEach((value, name) => { received[name.toLowerCase()] = value; });
      return { status: response.status, headers: received, body: bytes.toString("utf8"), bodyBase64: bytes.toString("base64url") };
    } catch (error) {
      if (this.options.verbose) console.error("  " + method + " " + request.path + " -> transport failure: " + error.message);
      throw new SecureError("transport", "");
    } finally {
      this.pending -= 1;
      this.lastRequestAt = Date.now();
    }
  }

  /** Waits until no request is under way for a moment (the work an event started has ended). */
  async quiet() {
    const end = Date.now() + 60000;
    for (;;) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      if (this.pending === 0 && Date.now() - this.lastRequestAt >= 400) return;
      if (Date.now() > end) return;
    }
  }
}

async function main() {
  const options = parse(process.argv.slice(2));
  const world = new RealWorld(options);
  const kept = options.state !== null && fs.existsSync(options.state) ? JSON.parse(fs.readFileSync(options.state, "utf8")) : {};
  if (options.userId === null && options.bridge === "earlier") {
    const account = await world.http(null, { method: "GET", path: "/api/secure/v4/account" });
    if (account.status !== 200) throw new Error("GET /api/secure/v4/account answered " + account.status + ": " + account.body);
    options.userId = JSON.parse(account.body).user_id;
  }
  const device = options.bridge === "earlier"
    ? new EarlierDevice(world, { userId: options.userId, env: options.env, debugBuild: options.env === "local", serverTarget: options.env === "local" ? "prod" : options.env })
    : new Device(world, { userId: options.userId || "", env: options.env });
  for (const key of Object.keys(kept.store || {})) device.store.set(key, kept.store[key]);
  for (const name of Object.keys(kept.keys || {})) {
    if (options.bridge === "earlier") device.keychain.set(name, kept.keys[name]);
    else device.keyStore.set(name, kept.keys[name]);
  }
  device.state = kept.state || {};
  if (options.panels) device.drawsPanels = true;
  device.webAuth = async (args) => {
    console.error("the program opens the authentication window at " + args.url);
    if (options.back !== "ask") return options.back;
    console.error("finish it in a browser, then enter the address it returned (or an empty line):");
    const lines = readline.createInterface({ input: process.stdin });
    const line = await new Promise((resolve) => {
      lines.once("line", resolve);
      lines.once("close", () => resolve(""));
    });
    lines.close();
    return line.trim() === "" ? null : line.trim();
  };
  let source = null;
  if (options.source !== null) source = fs.readFileSync(options.source, "utf8");
  else if (options.bridge === "screens") source = assemble({ screensDigest: bareScreens() });
  else source = assemble();
  device.load(source);
  console.error("program version " + device.program.version + " on the bridge " + options.bridge + ", env " + options.env);

  // The protected screens of the model take the actions given, one after another.
  const actions = options.actions.slice();
  const opened = device.screenOpen.bind(device);
  device.screenOpen = async (args) => {
    const shown = await opened(args);
    const screen = device.shown(shown.id);
    // A panel stands at its place; any other screen is the one screen of the display.
    const anchor = screen.anchor;
    const standing = () => (anchor === null ? device.screen === screen : device.panels.get(anchor) === screen);
    console.log(JSON.stringify({ screen: args.screen, values: screen.values }));
    (async () => {
      await new Promise((resolve) => setTimeout(resolve, 700));
      while (actions.length > 0 && standing()) {
        const next = actions.shift();
        if (next.name === "wait") {
          await new Promise((resolve) => setTimeout(resolve, Number(next.args.ms)));
          continue;
        }
        try {
          const sent = anchor === null ? device.action(next.name, next.args) : device.panelAction(anchor, next.name, next.args);
          console.log(JSON.stringify({ action: next.name, result: await sent }));
        } catch (error) {
          console.log(JSON.stringify({ action: next.name, failure: error && error.code ? error.code : String(error) }));
        }
        await world.quiet();
      }
      if (standing()) {
        console.log(JSON.stringify({ screen: screen.screen, values: screen.values }));
        if (anchor === null) await device.action("close", {}).catch(() => null);
        else device.closePanel(anchor, "dismissed");
      }
    })();
    return shown;
  };

  if (options.start) {
    device.program.onEvent(options.bridge === "earlier" ? "session_ready" : "start", null);
    await world.quiet();
  }
  let failed = false;
  for (const call of options.calls) {
    try {
      console.log(JSON.stringify({ procedure: call.name, result: await device.call(call.name, call.args) }));
    } catch (error) {
      failed = true;
      console.log(JSON.stringify({ procedure: call.name, failure: error && error.code ? error.code : String(error), message: error && error.message ? error.message : "" }));
    }
    await world.quiet();
  }
  console.log(JSON.stringify({ published: { state: device.state, runtime: device.runtime } }));
  if (options.verbose) for (const line of device.logs) console.error("  log: " + line);
  if (options.state !== null) {
    const keys = {};
    if (options.bridge === "earlier") device.keychain.forEach((value, name) => { keys[name] = value; });
    else device.keyStore.forEach((value, name) => { keys[name] = value; });
    const store = {};
    device.store.forEach((value, key) => { store[key] = value; });
    fs.writeFileSync(options.state, JSON.stringify({ store: store, keys: keys, state: device.state }, null, 2) + "\n", { mode: 0o600 });
  }
  process.exit(failed ? 1 : 0);
}

main().catch((error) => {
  console.error(String(error && error.stack ? error.stack : error));
  process.exit(1);
});
