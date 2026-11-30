// The served program: the running program receives the source of a higher version, verifies it
// and hands it to the app binary.
import assert from "node:assert/strict";
import test from "node:test";

import * as c from "./crypto.mjs";
import { Device, HELD_DEFINITION, HELD_SCREENS, PARTIES, World, buildSource, withVersion } from "./harness.mjs";
import { EarlierDevice } from "./earlier.mjs";
import * as party from "./parties.mjs";

// The program of these tests names the definition the backend of the tests serves beside it.
const SOURCE = buildSource({ screens: HELD_SCREENS });
// The version of the assembly of this work tree: the program the devices of these tests run.
const RUNNING = Number(/\n {2}const VERSION = ([0-9]+);\n/.exec(SOURCE)[1]);

/** A release the backend serves: the source of a version with its proof and the operator signature
 *  for an env, and the definition of the protected screens the source names. edit changes the
 *  served values. base is the source the release is a version of (SOURCE without it). */
function release(version, env, edit, base) {
  const source = withVersion(base === undefined ? SOURCE : base, version);
  const statement = party.programStatement(version, source);
  const served = {
    version: version, sha256: c.sha256(c.utf8(source)).toString("hex"), source: source, screens: HELD_DEFINITION,
    proof: party.proofOf(PARTIES, statement), operator_signature: party.operatorSignature(PARTIES, statement, env),
  };
  if (edit) edit(served, statement);
  return served;
}

async function started(world, env) {
  const device = new Device(world, { userId: "user-1", env: env });
  device.load(SOURCE);
  await device.event("start");
  return device;
}

test("a served program of a higher version that verifies is handed over", async () => {
  const world = new World({ env: "dev" });
  world.programs = [release(RUNNING - 1, "dev"), release(RUNNING + 3, "dev")];
  const device = await started(world, "dev");
  assert.equal(device.accepted.length, 1);
  assert.equal(device.accepted[0].version, RUNNING + 3);
  assert.equal(device.accepted[0].source, world.programs[1].source);
  assert.deepEqual(world.sent("/api/secure/v4/program")[0].query, { running: String(RUNNING) });
  assert.deepEqual(world.sent("/api/secure/v4/program/").map((request) => request.path), ["/api/secure/v4/program/" + (RUNNING + 3)]);
});

test("no higher version, no hand-over; and the check is not repeated within its interval", async () => {
  const world = new World({ env: "dev" });
  world.programs = [release(RUNNING - 2, "dev"), release(RUNNING - 1, "dev")];
  const device = await started(world, "dev");
  assert.equal(device.accepted.length, 0);
  assert.equal(world.sent("/api/secure/v4/program/").length, 0);
  await world.clock.advance(9 * 60000);
  await device.event("foreground");
  assert.equal(world.sent("/api/secure/v4/program").length, 1);
  await world.clock.advance(2 * 60000);
  await device.event("foreground");
  assert.equal(world.sent("/api/secure/v4/program").length, 2);
});

test("a source that does not verify is not handed over", async () => {
  const cases = {
    "another source": (served) => { served.source += "\n// changed"; },
    "a proof of another source": (served, statement) => { served.proof = party.proofOf(PARTIES, Object.assign({}, statement, { sha256: "00".repeat(32) })); },
    "a proof of another version": (served) => { served.proof = release(RUNNING + 4, "dev").proof; },
    "a proof of a node release": (served) => { served.proof = party.proofOf(PARTIES, party.nodeStatement("v3.0.0", party.randomMeasurement())); },
    "no operator signature": (served) => { served.operator_signature = null; },
    "an operator signature for another env": (served, statement) => { served.operator_signature = party.operatorSignature(PARTIES, statement, "prod"); },
    "an operator signature of another key": (served, statement) => {
      const other = party.ecKeyPair("prime256v1");
      served.operator_signature = party.operatorSignature(PARTIES, statement, "dev", { key: other, id: PARTIES.operator.id });
    },
    "a proof from another repository": (served, statement) => { served.proof = party.proofOf(PARTIES, statement, { identity: { 12: "https://github.com/other/credential-enclave" } }); },
    "a proof whose entry another log signed": (served, statement) => {
      const others = party.makeParties();
      served.proof = party.proofOf(PARTIES, statement, { log: others.log });
    },
  };
  for (const name of Object.keys(cases)) {
    const world = new World({ env: "dev" });
    world.programs = [release(RUNNING + 3, "dev", cases[name])];
    const device = await started(world, "dev");
    assert.equal(device.accepted.length, 0, name);
  }
});

test("when the highest version does not verify the next one is received, three sources at most", async () => {
  const world = new World({ env: "dev" });
  const broken = (served) => { served.operator_signature = null; };
  world.programs = [release(RUNNING, "dev"), release(RUNNING + 1, "dev"), release(RUNNING + 2, "dev", broken), release(RUNNING + 3, "dev", broken)];
  const device = await started(world, "dev");
  assert.deepEqual(world.sent("/api/secure/v4/program/").map((request) => request.path),
    ["/api/secure/v4/program/" + (RUNNING + 3), "/api/secure/v4/program/" + (RUNNING + 2), "/api/secure/v4/program/" + (RUNNING + 1)]);
  assert.deepEqual(device.accepted.map((entry) => entry.version), [RUNNING + 1]);
  const more = new World({ env: "dev" });
  more.programs = [release(RUNNING, "dev"), release(RUNNING + 1, "dev", broken), release(RUNNING + 2, "dev", broken), release(RUNNING + 3, "dev", broken)];
  const other = await started(more, "dev");
  assert.equal(more.sent("/api/secure/v4/program/").length, 3);
  assert.equal(other.accepted.length, 0);
});

test("a list, a source or a request that fails ends the check and the program runs on", async () => {
  const world = new World({ env: "dev" });
  world.programs = [release(RUNNING + 3, "dev")];
  world.fault({ path: "/api/secure/v4/program" }, { status: 503, detail: "unavailable" }, 1);
  const device = await started(world, "dev");
  assert.equal(device.accepted.length, 0);
  // The other work of the event went on.
  assert.equal(device.state.key_state, "absent");
  world.fault({ path: "/api/secure/v4/program/" + (RUNNING + 3) }, { transport: true }, 1);
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(device.accepted.length, 0);
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.equal(device.accepted.length, 1);
});

test("a device whose env is local hands over a source with another SHA-256 without verification, at every check", async () => {
  const world = new World({ env: "local" });
  const other = withVersion(SOURCE, RUNNING) + "// edited\n";
  world.programs = [{ version: RUNNING, sha256: c.sha256(c.utf8(other)).toString("hex"), source: other, proof: null, operator_signature: null }];
  const device = await started(world, "local");
  assert.equal(device.accepted.length, 1);
  assert.equal(device.accepted[0].source, other);
  // No interval between the checks of such a device.
  await device.event("foreground");
  assert.equal(device.accepted.length, 2);
  // The same source as the running one is not handed over.
  const same = new World({ env: "local" });
  same.programs = [{ version: RUNNING, sha256: c.sha256(c.utf8(SOURCE)).toString("hex"), source: SOURCE, proof: null, operator_signature: null }];
  const unchanged = await started(same, "local");
  assert.equal(unchanged.accepted.length, 0);
});

test("a device whose env is local takes no release of a lower version", async () => {
  const world = new World({ env: "local" });
  const lower = withVersion(SOURCE, RUNNING - 1);
  world.programs = [{ version: RUNNING - 1, sha256: c.sha256(c.utf8(lower)).toString("hex"), source: lower, proof: null, operator_signature: null }];
  const device = await started(world, "local");
  assert.equal(device.accepted.length, 0);
  assert.equal(world.sent("/api/secure/v4/program/").length, 0);
});

test("a source that names a definition is handed over only with that definition", async () => {
  const cases = {
    "the definition it names": [() => {}, 1],
    "no definition": [(served) => { delete served.screens; }, 0],
    "an empty definition": [(served) => { served.screens = ""; }, 0],
    "another definition": [(served) => { served.screens = HELD_DEFINITION + " "; }, 0],
  };
  for (const name of Object.keys(cases)) {
    const world = new World({ env: "dev" });
    world.programs = [release(RUNNING + 3, "dev", cases[name][0])];
    const device = await started(world, "dev");
    assert.equal(device.accepted.length, cases[name][1], name);
    if (cases[name][1] === 1) assert.equal(device.accepted[0].screens, HELD_DEFINITION, name);
  }
  // A release without its definition is passed over, and a lower one that verifies is taken. The
  // release passed over is received again when the backend serves its definition.
  const world = new World({ env: "dev" });
  world.programs = [release(RUNNING + 1, "dev"), release(RUNNING + 3, "dev", (served) => { delete served.screens; })];
  const device = await started(world, "dev");
  assert.deepEqual(device.accepted.map((entry) => entry.version), [RUNNING + 1]);
  world.programs[1].screens = HELD_DEFINITION;
  await world.clock.advance(11 * 60000);
  await device.event("foreground");
  assert.deepEqual(device.accepted.map((entry) => entry.version), [RUNNING + 1, RUNNING + 3]);
  // A source that names no definition is handed over as it came.
  const bare = new World({ env: "dev" });
  bare.programs = [release(RUNNING + 3, "dev", (served) => { delete served.screens; }, buildSource({ screens: null }))];
  const other = await started(bare, "dev");
  assert.equal(other.accepted.length, 1);
  assert.equal(other.accepted[0].screens, undefined);
});

test("an app build that replaces the program by itself is asked nothing", async () => {
  const world = new World();
  world.programs = [release(RUNNING + 3, "local")];
  const device = new EarlierDevice(world, { userId: "user-1" });
  device.load(SOURCE);
  await device.event("session_ready");
  assert.equal(world.sent("/api/secure/v4/program").length, 0);
});
