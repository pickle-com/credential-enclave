// The checks of the secure program. Every check that does not hold ends the command with a status
// that is not 0. The checks do not lean on the results of each other.
//
//   node secure-program/check.mjs                     every check but assembly
//   node secure-program/check.mjs evaluate vectors    the checks named
//   node secure-program/check.mjs --release N         every check, for the release of version N:
//                                                     VERSION is N, and N is above every other
//                                                     secure-program-v tag of 100 or more
//   node secure-program/check.mjs --accepts PROOF [--program FILE]
//                                                     whether the verification of a program (the
//                                                     committed secure-program.js, or FILE) takes
//                                                     PROOF as the record of the release of the
//                                                     committed secure-program.js
//
// assembly compares the committed secure-program.js with what build.mjs writes. The file is
// committed in the commit a release tag names, so the check belongs to a release.
//
// contract looks at screens/contract.json: the names of the values the program hands every
// protected screen and of the actions it takes. The definition of the protected screens is no
// file of this repository.
//
// binding looks at required-node-binding.json: what the binding of a node must state for the
// program to take an answer of that node as the confirmation of a change of a setting. The file
// goes into the folder of the program release as it is, and a deployment reads it there: a
// program release is served in an env only where every node states what the file names.
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { assemble, startedAs } from "./build.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const COMMITTED = path.join(HERE, "secure-program.js");
const REQUIRED_BINDING = path.join(HERE, "required-node-binding.json");

function versionOfFile() {
  return Number(fs.readFileSync(path.join(HERE, "VERSION"), "utf8").trim());
}

/** The source the checks evaluate: the committed file of a release, otherwise the assembly. */
function sourceUnderCheck(release) {
  return release === null ? assemble() : fs.readFileSync(COMMITTED, "utf8");
}

// ---- The definition of the protected screens ----

function isPlain(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function listed(names) {
  return Array.from(names).sort().join(", ");
}

/** Where contract.json is not, for every protected screen, the names of the values the program
 *  hands it and of the actions it takes, and where a screen, a value or an action of the release
 *  before is gone. The definition an app carries runs with a later program, so the names two
 *  releases share stay. */
function contractFailures() {
  const contract = JSON.parse(fs.readFileSync(path.join(HERE, "screens", "contract.json"), "utf8"));
  const failures = [];
  const names = (list) => Array.isArray(list) && list.every((item) => typeof item === "string" && item !== "") &&
    new Set(list).size === list.length;
  for (const screen of Object.keys(contract).sort()) {
    const stated = contract[screen];
    if (!isPlain(stated) || !names(stated.values) || !names(stated.actions)) {
      failures.push(screen + ": not {values, actions} of names, none twice");
      continue;
    }
    // A panel stands at a place of an ordinary screen and takes no closing action: the user
    // leaves it by pressing outside of it, and the app takes it away with its place.
    if (stated.panel !== undefined && stated.panel !== true) {
      failures.push(screen + ": panel is true or absent");
      continue;
    }
    for (const closing of stated.panel === true ? [] : ["close", "back"]) {
      if (stated.actions.indexOf(closing) < 0) failures.push(screen + ": the action " + closing + " every screen takes is not named");
    }
  }
  const previous = previousContract();
  if (isPlain(previous)) {
    for (const screen of Object.keys(previous).sort()) {
      if (!isPlain(contract[screen])) {
        failures.push(screen + ": a screen of the release before is gone");
        continue;
      }
      for (const part of ["values", "actions"]) {
        const now = Array.isArray(contract[screen][part]) ? contract[screen][part] : [];
        const gone = (Array.isArray(previous[screen][part]) ? previous[screen][part] : []).filter((name) => now.indexOf(name) < 0);
        if (gone.length > 0) failures.push(screen + ": " + part + " of the release before are gone: " + listed(gone));
      }
    }
  }
  return failures;
}

/** contract.json of the program release before this one that named a definition: the release of
 *  the highest version of 100 or more below VERSION. null when there is none, or when it named no
 *  definition (a release without a definition bound no name). */
function previousContract() {
  const git = (args) => spawnSync("git", ["-C", HERE].concat(args), { encoding: "utf8" });
  const tags = git(["tag", "--list", "secure-program-v*"]);
  if (tags.status !== 0) throw new Error("git tag --list failed: " + tags.stderr);
  const version = versionOfFile();
  let before = 0;
  for (const tag of tags.stdout.split("\n")) {
    const match = /^secure-program-v([1-9][0-9]*)$/.exec(tag.trim());
    if (match !== null && Number(match[1]) >= 100 && Number(match[1]) < version && Number(match[1]) > before) before = Number(match[1]);
  }
  if (before === 0) return null;
  const tag = "secure-program-v" + before;
  const held = git(["ls-tree", "--name-only", tag, "secure-program/SCREENS_SHA256"]);
  if (held.status !== 0 || held.stdout.trim() === "") return null;
  const shown = git(["show", tag + ":secure-program/screens/contract.json"]);
  return shown.status === 0 ? JSON.parse(shown.stdout) : null;
}

// ---- What the program requires of the binding of a node ----

/** The lowest number of the marking rule a binding must state for the verification of the
 *  program to return a node that marks (verifyNodeFor of src/verify.js: marks), or null when the
 *  verification returns no such member. The program takes the answer of a node to a set command
 *  and to an off command as the confirmation of the change only when the node marks
 *  (carryCommands of src/delegation.js), so this number is what the program requires of a node.
 *  It is read from the program itself: the verification is called with the document of a
 *  development node whose binding states mark 0, 1, 2 and so on. */
async function requiredMark(source) {
  const { Device, World, probeSource } = await import("./tests/harness.mjs");
  const device = new Device(new World({ nodes: 0 }), {});
  device.load(probeSource(source, ["verifyNodeFor"]));
  const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
  const verified = (mark) => {
    const binding = { v: 4, sign: b64u(new Uint8Array(32).fill(1)), seal: b64u(new Uint8Array(32).fill(2)), env: "local", role: "call" };
    if (mark > 0) binding.mark = mark;
    const document = { v: 4, platform: "local", binding: b64u(Buffer.from(JSON.stringify(binding), "utf8")) };
    return device.probe.verifyNodeFor({ document: b64u(Buffer.from(JSON.stringify(document), "utf8")) }, { env: "local", log: null, format: null });
  };
  if (verified(0).marks === undefined) return null;
  for (let mark = 0; mark <= 16; mark += 1) {
    if (verified(mark).marks === true) return mark;
  }
  throw new Error("the verification of the program returns a node that marks for no marking rule up to 16");
}

/** The bytes required-node-binding.json must hold for a program that requires the marking rule
 *  mark, or null for a program that requires nothing of a binding: such a program has no file. */
function requiredBindingBytes(mark) {
  return mark === null || mark === 0 ? null : Buffer.from(JSON.stringify({ mark: mark }) + "\n", "utf8");
}

// ---- The checks ----

const CHECKS = {
  /** The committed secure-program.js is, byte for byte, what build.mjs writes. */
  assembly() {
    if (!fs.existsSync(COMMITTED)) throw new Error("secure-program.js is not in the folder");
    if (!Buffer.from(assemble(), "utf8").equals(fs.readFileSync(COMMITTED))) {
      throw new Error("secure-program.js is not what build.mjs writes from src/, SCREENS_SHA256 and protocol/trust/");
    }
  },

  /** The source evaluates where every read of a property of native throws, and registers what an
   *  app reads from it. */
  evaluate(release) {
    const refusing = new Proxy({}, {
      get() { throw new Error("the top level of the source read native"); },
      has() { throw new Error("the top level of the source read native"); },
    });
    class SecureError extends Error {
      constructor(code, message) {
        super(message);
        this.code = code;
      }
    }
    const context = vm.createContext({ native: refusing, SecureError: SecureError, console: { log() {} } });
    vm.runInContext(sourceUnderCheck(release), context, { filename: "secure-program.js" });
    const program = context.secureProgram;
    const version = versionOfFile();
    if (program === null || typeof program !== "object") throw new Error("secureProgram is not registered");
    if (program.version !== version || !(version >= 100)) throw new Error("secureProgram.version is not the number of VERSION, or is below 100");
    if (program.procedures === null || typeof program.procedures !== "object") throw new Error("secureProgram.procedures is no object");
    if (typeof program.onEvent !== "function") throw new Error("secureProgram.onEvent is no function");
    const digest = program.protectedScreensDigest;
    if (digest !== null && !(typeof digest === "string" && /^[0-9a-f]{64}$/.test(digest))) {
      throw new Error("secureProgram.protectedScreensDigest is neither null nor 64 hexadecimal digits");
    }
  },

  /** contract.json names values and actions for every protected screen, and no screen, value or
   *  action of the program release before is gone. */
  contract() {
    const failures = contractFailures();
    if (failures.length > 0) throw new Error(failures.length + " not as it must be:\n  " + failures.join("\n  "));
  },

  /** required-node-binding.json holds, byte for byte, what the program requires of the binding of
   *  a node, and is not in the folder when the program requires nothing. */
  async binding(release) {
    const wanted = requiredBindingBytes(await requiredMark(sourceUnderCheck(release)));
    const held = fs.existsSync(REQUIRED_BINDING) ? fs.readFileSync(REQUIRED_BINDING) : null;
    if (wanted === null && held !== null) throw new Error("the program requires nothing of the binding of a node, and required-node-binding.json is in the folder");
    if (wanted !== null && held === null) throw new Error("required-node-binding.json is not in the folder: the program requires " + wanted.toString("utf8").trim());
    if (wanted !== null && !wanted.equals(held)) {
      throw new Error("required-node-binding.json is not " + wanted.toString("utf8").trim() + " and a line end, which the program requires");
    }
  },

  /** The cases of protocol/vectors.json give the results that file states. */
  async vectors() {
    const { compareVectors } = await import("./tests/vectors.mjs");
    const outcome = compareVectors(path.join(HERE, "..", "protocol", "vectors.json"));
    if (outcome.failures.length > 0) throw new Error(outcome.failures.length + " of " + outcome.compared + " comparisons differ: " + outcome.failures.join("; "));
  },

  /** The tests of secure-program/tests pass. */
  tests() {
    const files = fs.readdirSync(path.join(HERE, "tests")).filter((name) => name.endsWith(".test.mjs")).sort()
      .map((name) => path.join(HERE, "tests", name));
    const run = spawnSync(process.execPath, ["--test"].concat(files), { stdio: ["ignore", "pipe", "pipe"], encoding: "utf8" });
    if (run.status !== 0) throw new Error("node --test failed:\n" + run.stdout + run.stderr);
  },
};

/** The conditions of a release of version N besides the checks. */
function releaseConditions(version) {
  if (versionOfFile() !== version) throw new Error("VERSION is not " + version);
  const listed = spawnSync("git", ["-C", HERE, "tag", "--list", "secure-program-v*"], { encoding: "utf8" });
  if (listed.status !== 0) throw new Error("git tag --list failed: " + listed.stderr);
  for (const tag of listed.stdout.split("\n")) {
    const match = /^secure-program-v([1-9][0-9]*)$/.exec(tag.trim());
    const other = match === null ? 0 : Number(match[1]);
    if (other >= 100 && other !== version && other >= version) throw new Error("the tag " + tag.trim() + " is not below this version");
  }
}

/** Whether the verification of a program takes proof as the record of the release of the
 *  committed source. The operator signature is no part of this. */
async function accepts(proofFile, programFile) {
  const { Device, World, probeSource } = await import("./tests/harness.mjs");
  const released = fs.readFileSync(COMMITTED, "utf8");
  const verifying = programFile === null ? released : fs.readFileSync(programFile, "utf8");
  const device = new Device(new World({ nodes: 0 }), {});
  device.load(probeSource(verifying, ["verifyProof"]));
  const statement = device.probe.verifyProof(JSON.parse(fs.readFileSync(proofFile, "utf8")), "program");
  const digest = crypto.createHash("sha256").update(Buffer.from(released, "utf8")).digest("hex");
  if (statement.sha256 !== digest) throw new Error("the proof names another source");
  if (statement.version !== versionOfFile()) throw new Error("the proof names another version");
  return statement;
}

async function main(argv) {
  const names = [];
  let release = null;
  let proof = null;
  let program = null;
  for (let at = 0; at < argv.length; at += 1) {
    if (argv[at] === "--release") release = Number(argv[++at]);
    else if (argv[at] === "--accepts") proof = argv[++at];
    else if (argv[at] === "--program") program = argv[++at];
    else if (CHECKS[argv[at]] !== undefined) names.push(argv[at]);
    else throw new Error("unknown argument " + argv[at]);
  }
  if (proof !== null) {
    const statement = await accepts(proof, program);
    console.log("accepted " + statement.release + " " + statement.sha256);
    return 0;
  }
  if (release !== null && !(Number.isSafeInteger(release) && release >= 100)) throw new Error("--release takes a version of 100 or more");
  const chosen = names.length > 0 ? names : Object.keys(CHECKS).filter((name) => name !== "assembly" || release !== null);
  let failed = 0;
  if (release !== null) {
    try {
      releaseConditions(release);
      console.log("ok      release " + release);
    } catch (error) {
      failed += 1;
      console.log("failed  release " + release + ": " + error.message);
    }
  }
  for (const name of chosen) {
    try {
      await CHECKS[name](release);
      console.log("ok      " + name);
    } catch (error) {
      failed += 1;
      console.log("failed  " + name + ": " + error.message);
    }
  }
  return failed === 0 ? 0 : 1;
}

if (startedAs(import.meta.url)) {
  main(process.argv.slice(2)).then((status) => { process.exitCode = status; }, (error) => {
    console.error(String(error && error.message ? error.message : error));
    process.exitCode = 1;
  });
}
