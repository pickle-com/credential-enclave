// The cases of protocol/vectors.json give, in the implementation of the program, the results that
// file states.
import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { compareVectors } from "./vectors.mjs";

const VECTORS = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "protocol", "vectors.json");

test("the program computes what the vectors state", () => {
  const outcome = compareVectors(VECTORS);
  assert.deepEqual(outcome.failures, []);
  assert.ok(outcome.compared > 300);
});
