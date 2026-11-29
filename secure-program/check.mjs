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
// vocabulary, marker, contract and strings look at the definition of the protected screens in
// screens/. While that folder holds no component the program carries no screen, and the four
// checks have nothing to look at but the form of contract.json.
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { assemble, readScreenFiles } from "./build.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const COMMITTED = path.join(HERE, "secure-program.js");
const FIXTURES = path.join(HERE, "tests", "fixtures");

function versionOfFile() {
  return Number(fs.readFileSync(path.join(HERE, "VERSION"), "utf8").trim());
}

/** The source the checks evaluate: the committed file of a release, otherwise the assembly. */
function sourceUnderCheck(release) {
  return release === null ? assemble() : fs.readFileSync(COMMITTED, "utf8");
}

// ---- The definition of the protected screens ----

// The names an expression reads that are no binding source: the local state of a screen, the
// values the program handed it, the props of a component and its derived values.
const SCOPES = ["local", "params", "props", "derived"];
// The component every protected screen holds once, and the atom only that component uses.
const MARKER = "device_marker";
const MARK = "device_mark";

function isPlain(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function sameSet(one, other) {
  return one.size === other.size && Array.from(one).every((item) => other.has(item));
}

function listed(names) {
  return Array.from(names).sort().join(", ");
}

// The kinds of a prop of an atom and of a parameter of an action whose text is a name and never an
// expression.
const NAME_KINDS = [
  "local_name", "asset_name", "enum", "motion_ref", "shadow_name", "glyph_name", "anchor_name", "route_name",
  "haptic_name", "bool", "false_only", "offset_pair", "number_array", "data_ref",
];

/** The expressions of a string of a definition: the interpolations ${...} of a text, and for a
 *  string that stands where an expression may stand and holds no interpolation, the whole string.
 *  template: the string stands where a text stands (a text without an interpolation reads nothing). */
function expressionsOf(text, template) {
  if (text.indexOf("${") < 0) return template ? [] : [text];
  const found = [];
  let at = 0;
  for (;;) {
    const open = text.indexOf("${", at);
    if (open < 0) break;
    if (open > 0 && text[open - 1] === "\\") {
      at = open + 2;
      continue;
    }
    let depth = 1;
    let end = open + 2;
    let quoted = false;
    while (end < text.length && depth > 0) {
      const symbol = text[end];
      if (quoted) {
        if (symbol === "\\") end += 1;
        else if (symbol === "'") quoted = false;
      } else if (symbol === "'") quoted = true;
      else if (symbol === "{") depth += 1;
      else if (symbol === "}") depth -= 1;
      end += 1;
    }
    found.push(text.slice(open + 2, depth === 0 ? end - 1 : end));
    at = end;
  }
  return found;
}

/** The paths an expression reads: [first name, second name] of every name.name outside its
 *  quoted strings. */
function pathsOf(expression) {
  const bare = expression.replace(/'(?:[^'\\]|\\.)*'/g, "''");
  const pattern = /(?<![A-Za-z0-9_.$@\/-])([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)/g;
  const found = [];
  for (let match = pattern.exec(bare); match !== null; match = pattern.exec(bare)) found.push([match[1], match[2]]);
  return found;
}

// The keys under which a definition holds actions wherever they stand: the rows of a menu and the
// actions that follow another action.
const ACTION_KEYS = ["on_tap", "on_success", "on_failure", "steps", "on_abort"];

/** What one component file holds, read from its tree, its derived values and the defaults of its
 *  props: the node types, the events and the style properties of its nodes, its actions, the
 *  actions it sends to the program, the ids of its texts, the components it uses, and its strings.
 *  A node is an object where a node stands (the tree, the children of a node, a prop of the kind
 *  node), and an action an object where an action stands (the events of a node, the keys of
 *  ACTION_KEYS): a value that only has a member named type or action is neither. A string is kept
 *  with the names a repeat gives where it stands and with whether it stands where a text stands
 *  (template). A prop an atom of the vocabulary does not have is passed over, as the app passes it
 *  over, and so is a string that is a name by the kind of its prop. */
function factsOf(component, components, vocabulary) {
  const facts = {
    types: [], events: [], style: [], actions: [], procedures: [], texts: new Set(), strings: [], uses: new Set(),
    items: new Set(),
  };
  // A value that is neither a node nor an action.
  const walkValue = (value, names, template) => {
    if (typeof value === "string") {
      facts.strings.push({ text: value, names: names, template: template === true });
    } else if (Array.isArray(value)) {
      for (const item of value) walkValue(item, names, template);
    } else if (isPlain(value)) {
      const keys = Object.keys(value);
      if (keys.length === 1 && keys[0] === "$m" && typeof value.$m === "string") {
        facts.texts.add(value.$m);
        return;
      }
      for (const key of keys) {
        if (ACTION_KEYS.indexOf(key) >= 0) walkActions(value[key], names);
        else walkValue(value[key], names, template);
      }
    }
  };
  // One action, or the actions of a list.
  const walkActions = (value, names) => {
    if (Array.isArray(value)) {
      for (const item of value) walkActions(item, names);
      return;
    }
    if (!isPlain(value) || typeof value.action !== "string") {
      walkValue(value, names, false);
      return;
    }
    const params = vocabulary.actions[value.action] === undefined ? {} : vocabulary.actions[value.action];
    facts.actions.push(value.action);
    if (value.action === "secure_run") facts.procedures.push(value.procedure);
    for (const key of Object.keys(value)) {
      if (key === "action" || key === "platforms" || key === "busy_local" || key === "error_local" || key === "result_local") continue;
      if (ACTION_KEYS.indexOf(key) >= 0 || params[key] === "action_list") walkActions(value[key], names);
      else if (params[key] === undefined || NAME_KINDS.indexOf(params[key]) < 0) walkValue(value[key], names, params[key] === "template");
    }
  };
  // One node, or the nodes of a list.
  const walkNode = (value, names) => {
    if (Array.isArray(value)) {
      for (const item of value) walkNode(item, names);
      return;
    }
    if (!isPlain(value) || typeof value.type !== "string") {
      walkValue(value, names, false);
      return;
    }
    let inner = names;
    if (isPlain(value.repeat) && typeof value.repeat.item_name === "string") {
      inner = new Set(names);
      inner.add(value.repeat.item_name);
      facts.items.add(value.repeat.item_name);
    }
    const atom = vocabulary.atoms[value.type];
    const used = components[value.type];
    facts.types.push(value.type);
    if (used !== undefined) facts.uses.add(value.type);
    for (const key of Object.keys(value)) {
      const held = value[key];
      if (key === "type" || key === "platforms") continue;
      if (key === "children") walkNode(held, inner);
      else if (key === "on" && isPlain(held)) {
        for (const event of Object.keys(held)) {
          facts.events.push([value.type, event]);
          walkActions(held[event], inner);
        }
      } else if (key === "style" && isPlain(held)) {
        for (const property of Object.keys(held)) {
          facts.style.push(property);
          walkValue(held[property], inner, false);
        }
      } else if (key === "repeat" && isPlain(held)) {
        for (const field of Object.keys(held)) {
          if (field !== "item_name" && field !== "id_field") walkValue(held[field], inner, false);
        }
      } else if (key === "motion") {
        if (isPlain(held)) {
          for (const field of Object.keys(held)) {
            if (["atom", "curve", "transition", "transition_atom"].indexOf(field) < 0) walkValue(held[field], inner, false);
          }
        }
      } else if (key === "props" && isPlain(held) && used !== undefined) {
        const declared = isPlain(used.props) ? used.props : {};
        for (const prop of Object.keys(held)) {
          const type = isPlain(declared[prop]) ? declared[prop].type : undefined;
          if (type === "node" || type === "node_list") walkNode(held[prop], inner);
          else if (type !== undefined && type !== "enum") walkValue(held[prop], inner, type === "string" || type === "object" || type === "list");
        }
      } else if (key === "props" && isPlain(held) && atom !== undefined) {
        for (const prop of Object.keys(held)) {
          const kind = atom.props[prop];
          if (kind === "node") walkNode(held[prop], inner);
          else if (kind !== undefined && NAME_KINDS.indexOf(kind) < 0) walkValue(held[prop], inner, kind === "template");
        }
      } else walkValue(held, inner, false);
    }
  };
  walkNode(component.tree, new Set());
  if (isPlain(component.derived)) walkValue(component.derived, new Set(), false);
  if (isPlain(component.props)) {
    for (const prop of Object.keys(component.props)) {
      const declared = component.props[prop];
      if (!isPlain(declared) || declared.default === undefined) continue;
      if (declared.type === "node" || declared.type === "node_list") walkNode(declared.default, new Set());
      else if (declared.type !== "enum") walkValue(declared.default, new Set(), declared.type === "string");
    }
  }
  return facts;
}

/** The components the tree of a component reaches, itself among them. */
function reachOf(name, facts, stop) {
  const found = new Set();
  const queue = [name];
  while (queue.length > 0) {
    const next = queue.pop();
    if (found.has(next) || facts[next] === undefined || next === stop) continue;
    found.add(next);
    for (const used of facts[next].uses) queue.push(used);
  }
  return found;
}

/** The atom the tree of a component begins with, through the components it begins with. */
function rootAtom(name, components) {
  const seen = new Set();
  let type = name;
  while (components[type] !== undefined && !seen.has(type)) {
    seen.add(type);
    type = isPlain(components[type].tree) ? components[type].tree.type : undefined;
  }
  return typeof type === "string" ? type : null;
}

/** The names a definition uses that the app build of the vocabulary cannot draw or run. */
function vocabularyFailures(definition) {
  const { components, facts, vocabulary, strings } = definition;
  const failures = [];
  const items = new Set();
  for (const name of Object.keys(facts)) for (const item of facts[name].items) items.add(item);
  const readsOf = (where, text, names, template) => {
    for (const expression of expressionsOf(text, template)) {
      for (const [head, field] of pathsOf(expression)) {
        if (SCOPES.indexOf(head) >= 0 || names.has(head)) continue;
        const fields = vocabulary.sources[head];
        if (fields === undefined) failures.push(where + ": the name " + head + "." + field + " is no value a protected screen reads");
        else if (fields.indexOf(field) < 0) failures.push(where + ": the binding source " + head + "." + field);
      }
    }
  };
  for (const name of Object.keys(facts).sort()) {
    const found = facts[name];
    const where = "components/" + name + ".json";
    for (const type of found.types) {
      if (components[type] === undefined && vocabulary.atoms[type] === undefined && !/^props\.[A-Za-z_][A-Za-z0-9_]*$/.test(type)) {
        failures.push(where + ": the atom or component " + type);
      }
    }
    for (const [type, event] of found.events) {
      const atom = vocabulary.atoms[components[type] === undefined ? type : rootAtom(type, components)];
      if (atom !== undefined && atom.events.indexOf(event) < 0) failures.push(where + ": the event " + event + " of " + type);
    }
    for (const action of found.actions) {
      if (vocabulary.actions[action] === undefined) failures.push(where + ": the action " + action);
    }
    for (const property of found.style) {
      if (vocabulary.style.indexOf(property) < 0) failures.push(where + ": the style property " + property);
    }
    for (const item of found.strings) readsOf(where, item.text, item.names, item.template);
    for (const id of found.texts) {
      const texts = strings[id];
      if (!isPlain(texts)) continue;
      for (const language of Object.keys(texts)) {
        if (typeof texts[language] === "string") readsOf("strings.json " + id + " (" + language + ")", texts[language], items, true);
      }
    }
  }
  return Array.from(new Set(failures));
}

/** What tells one look of a device mark from the others of its group: the weights of its spacers
 *  and its colors, in the order of its tree, without what a device mark inside it holds. The size,
 *  the shape and the motion of a look are no part of it. */
function lookOf(node, definition, into) {
  const { components, shared } = definition;
  const colors = isPlain(shared.tokens) && isPlain(shared.tokens.color) ? shared.tokens.color : {};
  const values = (value) => {
    if (typeof value === "string") {
      if (/^#[0-9A-Fa-f]{6}/.test(value)) into.push(value.toUpperCase());
      else if (value[0] === "@" && typeof colors[value.slice(1)] === "string") into.push(colors[value.slice(1)].toUpperCase());
    } else if (Array.isArray(value)) {
      for (const item of value) values(item);
    } else if (isPlain(value) && typeof value.type !== "string") {
      for (const key of Object.keys(value)) values(value[key]);
    }
  };
  const walk = (value) => {
    if (Array.isArray(value)) {
      for (const item of value) walk(item);
      return;
    }
    if (!isPlain(value)) return;
    if (typeof value.type === "string") {
      if (value.type === MARK) return;
      if (value.type === "spacer" && isPlain(value.props) && typeof value.props.weight === "number") into.push(value.props.weight);
      values(value.props);
      values(value.style);
      if (components[value.type] !== undefined) walk(components[value.type].tree);
    }
    for (const key of Object.keys(value)) {
      if (key !== "type" && key !== "style") walk(value[key]);
    }
  };
  walk(node);
  return into;
}

/** Every device mark of a tree, with the components the tree uses unfolded: [{group, children,
 *  node}]. */
function marksOf(node, components, into, seen) {
  if (Array.isArray(node)) {
    for (const item of node) marksOf(item, components, into, seen);
    return into;
  }
  if (!isPlain(node)) return into;
  if (node.type === MARK) into.push({ group: isPlain(node.props) ? node.props.group : undefined, children: Array.isArray(node.children) ? node.children : [], node: node });
  else if (typeof node.type === "string" && components[node.type] !== undefined && !seen.has(node.type)) {
    marksOf(components[node.type].tree, components, into, new Set(seen).add(node.type));
  }
  for (const key of Object.keys(node)) {
    if (key !== "type") marksOf(node[key], components, into, seen);
  }
  return into;
}

/** Whether a tree, with the components it uses unfolded, holds an action or a node with events. */
function hasActions(node, components, seen) {
  if (Array.isArray(node)) return node.some((item) => hasActions(item, components, seen));
  if (!isPlain(node)) return false;
  if (typeof node.action === "string" || (typeof node.type === "string" && node.on !== undefined)) return true;
  if (typeof node.type === "string" && components[node.type] !== undefined && !seen.has(node.type) &&
      hasActions(components[node.type].tree, components, new Set(seen).add(node.type))) {
    return true;
  }
  return Object.keys(node).some((key) => key !== "type" && hasActions(node[key], components, seen));
}

/** How often the tree of a component draws the device marker, with the components it uses
 *  unfolded. A marker inside a repeat counts as more than one: a repeat draws its node any number
 *  of times. */
function markersIn(name, components, seen) {
  const count = (node, repeated) => {
    if (Array.isArray(node)) return node.reduce((sum, item) => sum + count(item, repeated), 0);
    if (!isPlain(node)) return 0;
    const inside = repeated || node.repeat !== undefined;
    let sum = 0;
    if (node.type === MARKER) sum += inside ? 2 : 1;
    else if (typeof node.type === "string" && components[node.type] !== undefined && !seen.has(node.type)) {
      const within = markersIn(node.type, components, new Set(seen).add(node.type));
      sum += inside && within > 0 ? 2 : within;
    }
    for (const key of Object.keys(node)) {
      if (key !== "type") sum += count(node[key], inside);
    }
    return sum;
  };
  return count(components[name].tree, false);
}

/** Where the device marker of a definition is not what every protected screen must show. */
function markerFailures(definition) {
  const { components, facts, contract, picks } = definition;
  const failures = [];
  if (components[MARKER] === undefined) return ["components/" + MARKER + ".json is not in the folder"];
  for (const screen of Object.keys(contract).sort()) {
    if (components[screen] === undefined) continue;
    const drawn = markersIn(screen, components, new Set([screen]));
    if (drawn !== 1) failures.push(screen + ": the device marker is in its tree " + (drawn === 0 ? "not at all" : "more than once"));
    // The atom of the mark stands inside the marker only.
    for (const name of reachOf(screen, facts, MARKER)) {
      if (facts[name].types.indexOf(MARK) >= 0) failures.push("components/" + name + ".json: " + MARK + " outside " + MARKER);
    }
  }
  if (facts[MARKER].types.some((type) => /^props\./.test(type))) failures.push(MARKER + " takes a node from the component that uses it");
  const groups = {};
  for (const mark of marksOf(components[MARKER].tree, components, [], new Set([MARKER]))) {
    if (typeof mark.group !== "string" || mark.group === "" || mark.group.indexOf("${") >= 0) {
      failures.push(MARKER + ": a " + MARK + " whose group is no fixed text");
      continue;
    }
    if (hasActions(mark.children, components, new Set())) failures.push(MARKER + ": an action or an event under the " + MARK + " " + mark.group);
    const looks = mark.children.map((child) => lookOf(child, definition, []));
    if (groups[mark.group] === undefined) groups[mark.group] = looks;
    else if (JSON.stringify(groups[mark.group]) !== JSON.stringify(looks)) {
      failures.push(MARKER + ": two " + MARK + " of the group " + mark.group + " with different looks");
    }
  }
  if (JSON.stringify(Object.keys(groups).sort()) !== JSON.stringify(Object.keys(picks).sort())) {
    failures.push(MARKER + ": the groups " + listed(Object.keys(groups)) + "; tests/fixtures/marker_picks.json names " + listed(Object.keys(picks)));
  }
  for (const group of Object.keys(groups).sort()) {
    if (picks[group] !== undefined && JSON.stringify(groups[group]) !== JSON.stringify(picks[group])) {
      failures.push(MARKER + ": the looks of the group " + group + " are not, in number and order, those of tests/fixtures/marker_picks.json");
    }
  }
  return Array.from(new Set(failures));
}

/** Where the values and the actions of contract.json are not the ones the screens read and send,
 *  and where a key or a name of the release before is gone. */
function contractFailures(definition) {
  const { components, facts, contract, strings, previous } = definition;
  const failures = [];
  const names = (list) => Array.isArray(list) && list.every((item) => typeof item === "string" && item !== "") &&
    new Set(list).size === list.length;
  for (const screen of Object.keys(contract).sort()) {
    const stated = contract[screen];
    if (!isPlain(stated) || !names(stated.values) || !names(stated.actions)) {
      failures.push(screen + ": not {values, actions} of names, none twice");
      continue;
    }
    for (const closing of ["close", "back"]) {
      if (stated.actions.indexOf(closing) < 0) failures.push(screen + ": the action " + closing + " every screen takes is not named");
    }
    if (Object.keys(components).length === 0) continue;
    if (components[screen] === undefined) {
      failures.push(screen + ": no component of that name");
      continue;
    }
    const read = new Set();
    const sent = new Set(["back"]);
    const collect = (text, template) => {
      for (const expression of expressionsOf(text, template)) {
        for (const [head, field] of pathsOf(expression)) if (head === "params") read.add(field);
      }
    };
    for (const name of reachOf(screen, facts, null)) {
      for (const item of facts[name].strings) collect(item.text, item.template);
      for (const id of facts[name].texts) {
        if (!isPlain(strings[id])) continue;
        for (const language of Object.keys(strings[id])) if (typeof strings[id][language] === "string") collect(strings[id][language], true);
      }
      for (const procedure of facts[name].procedures) {
        if (typeof procedure !== "string" || procedure === "" || procedure.indexOf("${") >= 0) {
          failures.push(screen + ": components/" + name + ".json sends an action whose name is no fixed text");
        } else sent.add(procedure);
      }
    }
    const values = new Set(stated.values);
    const actions = new Set(stated.actions);
    if (!sameSet(read, values)) {
      const unread = stated.values.filter((key) => !read.has(key));
      const unnamed = Array.from(read).filter((key) => !values.has(key));
      failures.push(screen + ": the screen reads the values " + listed(read) + (unread.length > 0 ? "; it does not read " + listed(unread) : "") +
        (unnamed.length > 0 ? "; the contract does not name " + listed(unnamed) : ""));
    }
    if (!sameSet(sent, actions)) {
      const unsent = stated.actions.filter((name) => !sent.has(name));
      const unnamed = Array.from(sent).filter((name) => !actions.has(name));
      failures.push(screen + ": the screen sends the actions " + listed(sent) + (unsent.length > 0 ? "; it does not send " + listed(unsent) : "") +
        (unnamed.length > 0 ? "; the contract does not name " + listed(unnamed) : ""));
    }
  }
  // The names two releases share stay: the definition an app carries runs with a later program.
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

/** Where the texts and the images of a definition are not all there, in every language, and
 *  where strings.json holds a text no component names. */
function stringsFailures(definition) {
  const { facts, strings, images, serviceImages } = definition;
  const failures = [];
  if (Object.keys(facts).length === 0) return failures;
  const named = new Set();
  const drawn = new Set(serviceImages);
  for (const name of Object.keys(facts)) {
    for (const id of facts[name].texts) named.add(id);
    for (const item of facts[name].strings) {
      const pattern = /definition_image\/([A-Za-z0-9_.-]+)/g;
      for (let match = pattern.exec(item.text); match !== null; match = pattern.exec(item.text)) drawn.add(match[1]);
    }
  }
  const languages = new Set(["en"]);
  for (const id of Object.keys(strings)) if (isPlain(strings[id])) for (const language of Object.keys(strings[id])) languages.add(language);
  for (const id of Array.from(named).sort()) {
    if (!isPlain(strings[id])) {
      failures.push("strings.json has no text of the id " + id);
      continue;
    }
    const absent = Array.from(languages).filter((language) => typeof strings[id][language] !== "string" || strings[id][language] === "");
    if (absent.length > 0) failures.push("strings.json: the text " + id + " is not written in " + listed(absent));
  }
  for (const id of Object.keys(strings).sort()) {
    if (!named.has(id)) failures.push("strings.json: no component names the text " + id);
  }
  for (const image of Array.from(drawn).sort()) {
    if (images[image] === undefined) failures.push("screens/images/ has no image " + image);
  }
  return failures;
}

/** The four checks of a folder of screen definitions: {vocabulary, marker, contract, strings},
 *  each the list of what does not hold. options: vocabulary (the names an app build draws and
 *  runs), picks (the looks of the device marker), previous (contract.json of the release before,
 *  or null), serviceImages (the images the rows of the program name). */
export function checkScreens(folder, options) {
  const files = readScreenFiles(folder);
  const facts = {};
  for (const name of Object.keys(files.components)) {
    const component = files.components[name];
    if (!isPlain(component) || !isPlain(component.tree)) throw new Error("screens/components/" + name + ".json: no tree");
    facts[name] = factsOf(component, files.components, options.vocabulary);
  }
  const definition = {
    components: files.components, facts: facts, shared: files.shared, strings: files.strings, contract: files.contract,
    images: files.images, vocabulary: options.vocabulary, picks: options.picks, previous: options.previous,
    serviceImages: options.serviceImages,
  };
  const drawn = Object.keys(files.components).length > 0;
  return {
    vocabulary: drawn ? vocabularyFailures(definition) : [],
    marker: drawn ? markerFailures(definition) : [],
    contract: contractFailures(definition),
    strings: stringsFailures(definition),
  };
}

/** contract.json of the program release before this one that carried screens: the release of the
 *  highest version of 100 or more below VERSION. null when there is none, or when it carried no
 *  component (a release without a definition bound no name). */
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
  const held = git(["ls-tree", "--name-only", tag, "secure-program/screens/components/"]);
  if (held.status !== 0 || held.stdout.trim() === "") return null;
  const shown = git(["show", tag + ":secure-program/screens/contract.json"]);
  return shown.status === 0 ? JSON.parse(shown.stdout) : null;
}

let screensChecked = null;

/** The four checks of screens/ of this repository, made once in a run. */
async function screensOfRepository() {
  if (screensChecked === null) {
    const folder = path.join(HERE, "screens");
    let serviceImages = [];
    if (Object.keys(readScreenFiles(folder).components).length > 0) {
      const { Device, World, probeSource } = await import("./tests/harness.mjs");
      const device = new Device(new World({ nodes: 0 }), {});
      device.load(probeSource(assemble(), ["SERVICES"]));
      serviceImages = Array.from(device.probe.SERVICES.values(), (service) => service.image);
    }
    screensChecked = checkScreens(folder, {
      vocabulary: JSON.parse(fs.readFileSync(path.join(FIXTURES, "protected_vocabulary.json"), "utf8")),
      picks: JSON.parse(fs.readFileSync(path.join(FIXTURES, "marker_picks.json"), "utf8")),
      previous: previousContract(), serviceImages: serviceImages,
    });
  }
  return screensChecked;
}

async function screenCheck(name) {
  const failures = (await screensOfRepository())[name];
  if (failures.length > 0) throw new Error(failures.length + " not as it must be:\n  " + failures.join("\n  "));
}

// ---- The checks ----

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

  /** Every atom, event, action, binding source and style property the definition of the protected
   *  screens uses is one of tests/fixtures/protected_vocabulary.json: the names the first app build
   *  with protected screens draws and runs. */
  vocabulary() {
    return screenCheck("vocabulary");
  },

  /** Every protected screen holds the device marker exactly once, the atom of the mark stands
   *  inside the marker only and carries no action, and the looks of the marker are those of
   *  tests/fixtures/marker_picks.json. */
  marker() {
    return screenCheck("marker");
  },

  /** The values a screen reads and the actions it sends are the ones contract.json names for it,
   *  and no key or name of the program release before is gone. */
  contract() {
    return screenCheck("contract");
  },

  /** Every text the definition names is in strings.json in every language, strings.json holds no
   *  other text, and every image the definition and the rows of the program name is in
   *  screens/images/. */
  strings() {
    return screenCheck("strings");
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

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((status) => { process.exitCode = status; }, (error) => {
    console.error(String(error && error.message ? error.message : error));
    process.exitCode = 1;
  });
}
