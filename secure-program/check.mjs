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
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { assemble } from "./build.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const COMMITTED = path.join(HERE, "secure-program.js");

function versionOfFile() {
  return Number(fs.readFileSync(path.join(HERE, "VERSION"), "utf8").trim());
}

/** The source the checks evaluate: the committed file of a release, otherwise the assembly. */
function sourceUnderCheck(release) {
  return release === null ? assemble() : fs.readFileSync(COMMITTED, "utf8");
}

const CHECKS = {
  /** The committed secure-program.js is, byte for byte, what build.mjs writes. */
  assembly() {
    if (!fs.existsSync(COMMITTED)) throw new Error("secure-program.js is not in the folder");
    if (!Buffer.from(assemble(), "utf8").equals(fs.readFileSync(COMMITTED))) {
      throw new Error("secure-program.js is not what build.mjs writes from src/, screens/ and protocol/trust/");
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
    if (typeof vm.runInContext("JSON.stringify(secureProgram.protectedScreens)", context) !== "string") {
      throw new Error("secureProgram.protectedScreens is not written as JSON");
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

main(process.argv.slice(2)).then((status) => { process.exitCode = status; }, (error) => {
  console.error(String(error && error.message ? error.message : error));
  process.exitCode = 1;
});
