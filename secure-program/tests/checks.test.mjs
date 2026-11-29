// The checks of the definition of the protected screens (vocabulary, marker, contract, strings),
// run on a small definition written here: what a definition that holds is, and what each check
// finds in one that does not.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { checkScreens } from "../check.mjs";

const FIXTURES = path.join(path.dirname(fileURLToPath(import.meta.url)), "fixtures");
const VOCABULARY = JSON.parse(fs.readFileSync(path.join(FIXTURES, "protected_vocabulary.json"), "utf8"));
const PICKS = JSON.parse(fs.readFileSync(path.join(FIXTURES, "marker_picks.json"), "utf8"));
const HUES = ["#EE2B2B", "#EEBD2B", "#8CEE2B", "#2BEE5B", "#2BEEEE", "#2B5BEE", "#8C2BEE", "#EE2BBD"];

/** The device marker: eight places across the width, and at each place one of eight colors. */
function marker() {
  const hue = (anchor) => ({
    type: "device_mark", props: { group: "marker.hue" },
    children: HUES.map((color, at) => ({ type: "marker_bar", props: { color: color, hue: at + 1, anchor: anchor } })),
  });
  return {
    props: {},
    tree: {
      type: "stack", props: { axis: "z" }, style: { max_width: "fill", height: 12, hit_disabled: true },
      children: [{
        type: "device_mark", props: { group: "marker.anchor" },
        children: [1, 2, 3, 4, 5, 6, 7, 8].map((place) => ({
          type: "stack", props: { axis: "h" }, style: { max_width: "fill" },
          children: [{ type: "spacer", props: { weight: place } }, hue(place), { type: "spacer", props: { weight: 9 - place } }],
        })),
      }],
    },
  };
}

/** A definition of one screen that holds in all four checks. */
function definition() {
  return {
    contract: { sample: { values: ["note", "rows", "name"], actions: ["confirm", "close", "back"] } },
    shared: { tokens: { color: { textPrimary: "#000000/#F4F5F7" } }, styles: {}, motion: {} },
    strings: {
      "sample.title": { en: "Hello ${params.name}", ko: "${params.name} 안녕하세요" },
      "sample.confirm": { en: "Confirm", ko: "확인" },
      "marker.label": { en: "Device mark: color ${props.hue}, position ${props.anchor}", ko: "기기 표식: 색 ${props.hue}번, 위치 ${props.anchor}번" },
    },
    images: ["key-large@2x.png"],
    components: {
      device_marker: marker(),
      marker_bar: {
        props: { color: { type: "color" }, hue: { type: "int" }, anchor: { type: "int" } },
        tree: {
          type: "stack", props: { axis: "z", accessibility_label: { $m: "marker.label" } },
          children: [{ type: "shape", props: { kind: "capsule", fill: "props.color" }, style: { width: 44, height: 5 } }],
        },
      },
      sample_label: {
        props: { label: { type: "string" } },
        tree: { type: "text", props: { content: "props.label" }, style: { font_size: 16, color: "@textPrimary" } },
      },
      sample: {
        props: {},
        tree: {
          type: "stack", props: { axis: "v" },
          children: [
            { type: "device_marker" },
            { type: "text", props: { content: { $m: "sample.title" } } },
            { type: "image", props: { runtime_path: "definition_image/key-large" }, style: { width: 40, height: "device.safe_area_top + 6" } },
            { type: "text", visible: "params.note != null && screen.visible", props: { content: "${params.note}" } },
            {
              type: "stack", props: { axis: "v" }, repeat: { source: "params.rows", item_name: "row" },
              children: [{ type: "text", props: { content: "${row.title}: ${local.count ?? 0}" } }],
            },
            {
              type: "button",
              // An argument named type or action is no node and no action.
              on: { tap: [{
                action: "secure_run", procedure: "confirm", args: { value: "local.value", type: "local.kind", action: "local.next" },
                error_local: "error", on_success: [{ action: "haptic", name: "success_notification" }],
              }] },
              children: [{ type: "sample_label", props: { label: { $m: "sample.confirm" } } }],
            },
            { type: "button", on: { tap: [{ action: "secure_run", procedure: "close" }] } },
          ],
        },
      },
    },
  };
}

/** Writes a definition into a folder of the form of screens/ and runs the four checks on it. */
function check(written, options) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "secure-program-checks-"));
  try {
    fs.mkdirSync(path.join(folder, "components"));
    fs.mkdirSync(path.join(folder, "images"));
    for (const name of ["contract", "shared", "strings"]) fs.writeFileSync(path.join(folder, name + ".json"), JSON.stringify(written[name]));
    for (const name of Object.keys(written.components)) {
      fs.writeFileSync(path.join(folder, "components", name + ".json"), JSON.stringify(written.components[name]));
    }
    for (const file of written.images) fs.writeFileSync(path.join(folder, "images", file), Buffer.from([1, 2, 3]));
    return checkScreens(folder, Object.assign({ vocabulary: VOCABULARY, picks: PICKS, previous: null, serviceImages: [] }, options || {}));
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
}

/** The failures of one check after a change of the definition that holds; the other checks must
 *  still hold unless named in also. */
function after(name, change, options, also) {
  const written = definition();
  change(written);
  const found = check(written, options);
  for (const other of Object.keys(found)) {
    if (other !== name && (also || []).indexOf(other) < 0) assert.deepEqual(found[other], [], other + " after a change for " + name);
  }
  assert.notEqual(found[name].length, 0, name + " found nothing");
  return found[name].join("\n");
}

const nodes = (written) => written.components.sample.tree.children;

test("a definition that draws its marker, reads its values and names its texts holds", () => {
  assert.deepEqual(check(definition()), { vocabulary: [], marker: [], contract: [], strings: [] });
  // A folder without components is the definition without a screen.
  const empty = definition();
  empty.components = {};
  assert.deepEqual(check(empty), { vocabulary: [], marker: [], contract: [], strings: [] });
});

test("vocabulary finds what the first app build with protected screens cannot draw or run", () => {
  assert.match(after("vocabulary", (written) => { nodes(written).push({ type: "html_artifact" }); }), /atom or component html_artifact/);
  assert.match(after("vocabulary", (written) => { nodes(written)[3].visible = "session.character_name != ''"; }),
    /session\.character_name is no value/);
  assert.match(after("vocabulary", (written) => { nodes(written)[2].style.height = "device.platform == 'android' ? 42 : 53"; }),
    /binding source device\.platform/);
  assert.match(after("vocabulary", (written) => { nodes(written)[6].on.tap.push({ action: "open_url", url: "'https://pickle.com'" }); }),
    /the action open_url/);
  assert.match(after("vocabulary", (written) => { nodes(written)[6].on.change = []; }), /the event change of button/);
  assert.match(after("vocabulary", (written) => { nodes(written)[1].style = { frame_anchor: "title" }; }), /style property frame_anchor/);
  assert.match(after("vocabulary", (written) => { written.strings["sample.confirm"].ko = "${secure.state.key_state} 확인"; }),
    /strings\.json sample\.confirm \(ko\): the name secure\.state/);
  // A name a repeat gives is read only where that repeat stands.
  assert.match(after("vocabulary", (written) => { nodes(written)[1].visible = "row.title != ''"; }), /row\.title is no value/);
  // An event of a component is an event of the atom its tree begins with.
  assert.match(after("vocabulary", (written) => { nodes(written)[5].children[0].on = { copied: [] }; }), /the event copied of sample_label/);
});

test("marker finds a screen without the marker, a mark outside it and looks that changed", () => {
  assert.match(after("marker", (written) => { nodes(written).shift(); }), /sample: the device marker is in its tree not at all/);
  assert.match(after("marker", (written) => { nodes(written).push({ type: "device_marker" }); }), /more than once/);
  assert.match(after("marker", (written) => { nodes(written)[0].repeat = { source: "params.rows", item_name: "row" }; }), /more than once/);
  assert.match(after("marker", (written) => {
    nodes(written).push({ type: "device_mark", props: { group: "marker.hue" }, children: [{ type: "spacer" }] });
  }), /components\/sample\.json: device_mark outside device_marker/);
  assert.match(after("marker", (written) => {
    written.components.marker_bar.tree.on = { tap: [{ action: "set_local", name: "picked", value: "props.hue" }] };
  }), /an action or an event under the device_mark marker\.hue/);
  // Two colors change their places: the same device would show another color.
  const swapped = after("marker", (written) => {
    for (const place of written.components.device_marker.tree.children[0].children) {
      const looks = place.children[1].children;
      [looks[0], looks[1]] = [looks[1], looks[0]];
    }
  });
  assert.match(swapped, /the looks of the group marker\.hue/);
  assert.match(after("marker", (written) => { written.components.device_marker.tree.children[0].children.pop(); }), /the looks of the group marker\.anchor/);
  assert.match(after("marker", (written) => { written.components.device_marker.tree.children[0].props.group = "marker.place"; }), /the groups/);
  assert.match(after("marker", (written) => {
    written.components.device_marker.tree.children[0].children[0].children[1].children.pop();
  }), /two device_mark of the group marker\.hue with different looks/);
  // The size and the shape of a look are no part of what the fixture holds.
  const reshaped = definition();
  reshaped.components.marker_bar.tree.children[0].style = { width: 60, height: 3 };
  reshaped.components.marker_bar.tree.children[0].props.kind = "rect";
  assert.deepEqual(check(reshaped).marker, []);
});

test("contract finds a value a screen does not read, an action it does not send and a name that is gone", () => {
  assert.match(after("contract", (written) => { written.contract.sample.values.push("unused"); }), /it does not read unused/);
  assert.match(after("contract", (written) => { written.contract.sample.values = ["note", "rows"]; }), /the contract does not name name/);
  assert.match(after("contract", (written) => { written.contract.sample.actions.push("delete"); }), /it does not send delete/);
  assert.match(after("contract", (written) => { nodes(written)[6].on.tap[0].procedure = "leave"; }),
    /it does not send close; the contract does not name leave/);
  assert.match(after("contract", (written) => { nodes(written)[6].on.tap[0].procedure = "${local.next}"; }, null, ["vocabulary"]),
    /an action whose name is no fixed text/);
  assert.match(after("contract", (written) => { written.contract.sample.actions = ["confirm", "close"]; }), /the action back every screen takes/);
  assert.match(after("contract", (written) => { written.contract.other = { values: [], actions: ["close", "back"] }; }), /other: no component/);
  // The names of the release before stay.
  const before = { sample: { values: ["note", "title"], actions: ["confirm", "close", "back", "retry"] }, gone: { values: [], actions: ["close", "back"] } };
  const kept = after("contract", () => {}, { previous: before });
  assert.match(kept, /gone: a screen of the release before is gone/);
  assert.match(kept, /sample: values of the release before are gone: title/);
  assert.match(kept, /sample: actions of the release before are gone: retry/);
  assert.deepEqual(check(definition(), { previous: { sample: { values: ["note"], actions: ["close", "back"] } } }).contract, []);
});

test("strings finds a text that is not written in every language, a text no one names and an image that is not there", () => {
  assert.match(after("strings", (written) => { delete written.strings["sample.confirm"].ko; }), /the text sample\.confirm is not written in ko/);
  assert.match(after("strings", (written) => { delete written.strings["sample.confirm"]; }), /no text of the id sample\.confirm/);
  assert.match(after("strings", (written) => { written.strings["sample.old"] = { en: "Old", ko: "예전" }; }), /no component names the text sample\.old/);
  assert.match(after("strings", (written) => { written.images = []; }), /no image key-large/);
  assert.match(after("strings", () => {}, { serviceImages: ["product-gmail"] }), /no image product-gmail/);
  // A language one text is written in is a language of every text.
  assert.match(after("strings", (written) => { written.strings["sample.title"].ja = "こんにちは"; }), /sample\.confirm is not written in ja/);
});

test("the script of the checks runs when it is started through a symbolic link", () => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "secure-program-link-"));
  try {
    const linked = path.join(folder, "linked");
    fs.symlinkSync(path.join(FIXTURES, "..", ".."), linked, "dir");
    // An argument the script does not know ends it at once with a status that is not 0. A script
    // that took itself for an imported module would say nothing and end with the status 0, and a
    // release would pass its checks without one of them having run.
    const run = spawnSync(process.execPath, [path.join(linked, "check.mjs"), "no-such-check"], { encoding: "utf8" });
    assert.equal(run.status, 1);
    assert.match(run.stderr, /unknown argument no-such-check/);
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
});
