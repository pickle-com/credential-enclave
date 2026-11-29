// The assembly of the secure program: secure-program.js from VERSION, src/, screens/ and the trust
// values of protocol/trust/. The same inputs give the same bytes.
//
//   node secure-program/build.mjs                 writes secure-program/secure-program.js
//   node secure-program/build.mjs --out FILE      writes FILE
//   node secure-program/build.mjs --stdout        writes the source to the standard output
//   node secure-program/build.mjs --trust DIR     reads trust.json and its files from DIR
//                                                 (protocol/trust/ of this repository without it)
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));

// The modules of the source in the order of their assembly.
export const MODULES = [
  "bytes.js", "constants.js", "trust.js", "runtime.js", "keys.js", "der.js", "verify.js", "update.js",
  "delegation.js", "log.js", "rows.js", "connections.js", "transfer.js", "screens.js", "screen_flows.js",
  "vault.js", "compat_bridge.js", "compat_keys.js", "compat_migrate.js", "compat_log.js", "compat_ui.js",
  "procedures.js",
];

const FIRST_LINE = "// Pickle secure program. Source: https://github.com/pickle-com/credential-enclave (secure-program/).";

function b64u(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

/** The DER of a file of the trust folder: the bytes of a .der file, or the one PEM block of the
 *  kind label of a .pem file. */
function derOf(file, label) {
  const bytes = fs.readFileSync(file);
  if (file.endsWith(".der")) return bytes;
  const text = bytes.toString("utf8");
  const match = new RegExp("-----BEGIN " + label + "-----([A-Za-z0-9+/=\\s]+)-----END " + label + "-----").exec(text);
  if (match === null) throw new Error(file + ": no PEM block of the kind " + label);
  return Buffer.from(match[1].replace(/\s+/g, ""), "base64");
}

// The first bytes of the SubjectPublicKeyInfo of an ECDSA P-256 key with an uncompressed point.
const P256_SPKI_HEAD = Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex");

/** The uncompressed point of the P-256 public key of a SubjectPublicKeyInfo. */
function p256Point(spki, file) {
  if (spki.length !== P256_SPKI_HEAD.length + 65 || !spki.subarray(0, P256_SPKI_HEAD.length).equals(P256_SPKI_HEAD) ||
      spki[P256_SPKI_HEAD.length] !== 4) {
    throw new Error(file + ": not a P-256 public key with an uncompressed point");
  }
  return spki.subarray(P256_SPKI_HEAD.length);
}

/** The trust values the program carries, read from trust.json of folder and the files it names:
 *  certificates as the base64url of their DER, public keys as the base64url of their
 *  uncompressed point. */
export function readTrust(folder) {
  const listed = JSON.parse(fs.readFileSync(path.join(folder, "trust.json"), "utf8"));
  const file = (name) => path.join(folder, name);
  const operatorKeys = listed.operator_keys.map((item) => {
    const point = Buffer.from(item.public, "base64url");
    const key = crypto.createHash("sha256").update(point).digest().subarray(0, 8).toString("hex");
    if (point.length !== 65 || point[0] !== 4 || key !== item.key) {
      throw new Error("trust.json: the operator key " + item.key + " does not name its public key");
    }
    return { key: item.key, public: b64u(point) };
  });
  return {
    nitro_roots: listed.nitro_roots.map((name) => b64u(derOf(file(name), "CERTIFICATE"))),
    certificate_authorities: listed.certificate_authorities.map((authority) => ({
      root: b64u(derOf(file(authority.root), "CERTIFICATE")),
      intermediate: b64u(derOf(file(authority.intermediate), "CERTIFICATE")),
    })),
    transparency_logs: listed.transparency_logs.map((name) => b64u(p256Point(derOf(file(name), "PUBLIC KEY"), name))),
    repository: {
      address: String(listed.repository.address), id: String(listed.repository.id),
      owner_id: String(listed.repository.owner_id),
    },
    operator_keys: operatorKeys,
  };
}

/** JSON without white space whose object keys are in the order of their bytes. */
export function sortedJson(value) {
  if (Array.isArray(value)) return "[" + value.map(sortedJson).join(",") + "]";
  if (value !== null && typeof value === "object") {
    const keys = Object.keys(value).sort((a, b) => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")));
    return "{" + keys.map((key) => JSON.stringify(key) + ":" + sortedJson(value[key])).join(",") + "}";
  }
  return JSON.stringify(value);
}

/** Replaces every text reference {"$m": id} of a component with the texts of that id by language
 *  {"$t": {language: text}}. */
function withTexts(node, strings, file) {
  if (Array.isArray(node)) return node.map((item) => withTexts(item, strings, file));
  if (node === null || typeof node !== "object") return node;
  const keys = Object.keys(node);
  if (keys.length === 1 && keys[0] === "$m") {
    const texts = strings[node.$m];
    if (texts === undefined) throw new Error(file + ": no text of the id " + node.$m);
    return { $t: texts };
  }
  const out = {};
  for (const key of keys) out[key] = withTexts(node[key], strings, file);
  return out;
}

/** The files of a screens folder as they are written: {shared, strings, contract, components,
 *  images}. components: the JSON of each file of components/ under its name. images: the file
 *  name and the bytes of each file of images/ under the name of the image. A file that is absent
 *  reads as an empty object. */
export function readScreenFiles(folder) {
  const read = (name) => {
    const file = path.join(folder, name);
    return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {};
  };
  const list = (name) => {
    const directory = path.join(folder, name);
    return fs.existsSync(directory) ? fs.readdirSync(directory).filter((file) => !file.startsWith(".")).sort() : [];
  };
  const components = {};
  for (const file of list("components")) {
    if (!file.endsWith(".json")) throw new Error("screens/components/" + file + ": not a component file");
    components[file.slice(0, -5)] = read(path.join("components", file));
  }
  const images = {};
  for (const file of list("images")) {
    const match = /^(.+)@([123])x\.(png|jpg)$/.exec(file);
    if (match === null) throw new Error("screens/images/" + file + ": the name is not {name}@{scale}x.{ext}");
    if (images[match[1]] !== undefined) throw new Error("screens/images/" + file + ": the image " + match[1] + " twice");
    images[match[1]] = { file: file, ext: match[3], scale: Number(match[2]), bytes: fs.readFileSync(path.join(folder, "images", file)) };
  }
  return {
    shared: read("shared.json"), strings: read("strings.json"), contract: read("contract.json"),
    components: components, images: images,
  };
}

/** The definition of the protected screens from the files of screens/ (the JSON object of the
 *  form the apps read). A folder without components gives the definition without a screen: a
 *  program assembled from it opens no protected screen. */
export function readScreens(folder) {
  const files = readScreenFiles(folder);
  if (Object.keys(files.components).length === 0) {
    return { tokens: {}, styles: {}, motion: {}, components: {}, protected_screens: [], images: {} };
  }
  const components = {};
  for (const name of Object.keys(files.components)) {
    components[name] = withTexts(files.components[name], files.strings, "screens/components/" + name + ".json");
  }
  const images = {};
  for (const name of Object.keys(files.images)) {
    const image = files.images[name];
    images[name] = { ext: image.ext, scale: image.scale, data: image.bytes.toString("base64") };
  }
  const screens = Object.keys(files.contract).sort();
  for (const screen of screens) {
    if (components[screen] === undefined) throw new Error("screens/contract.json: no component of the screen " + screen);
  }
  const shared = files.shared;
  return {
    tokens: shared.tokens === undefined ? {} : shared.tokens,
    styles: shared.styles === undefined ? {} : shared.styles,
    motion: shared.motion === undefined ? {} : shared.motion,
    components: components, protected_screens: screens, images: images,
  };
}

/** One module with the value of its placeholder line put in. */
function moduleSource(name, values) {
  let source = fs.readFileSync(path.join(HERE, "src", name), "utf8");
  for (const placeholder of Object.keys(values)) {
    const line = "/* @" + placeholder + " */";
    if (source.split("\n").filter((text) => text === line).length > 1) throw new Error(name + ": the line " + line + " twice");
    source = source.split("\n").map((text) => (text === line ? values[placeholder] : text)).join("\n");
  }
  return source;
}

/** The source of the program. */
export function assemble(options) {
  const given = options || {};
  const present = fs.readdirSync(path.join(HERE, "src")).filter((name) => name.endsWith(".js")).sort();
  const wanted = MODULES.slice().sort();
  if (JSON.stringify(present) !== JSON.stringify(wanted)) {
    throw new Error("src/ holds " + present.join(", ") + "; the modules of the assembly are " + wanted.join(", "));
  }
  const versionText = fs.readFileSync(path.join(HERE, "VERSION"), "utf8");
  if (!/^[1-9][0-9]*\n$/.test(versionText)) throw new Error("VERSION: not one decimal number and one line feed");
  // trust: a folder of the form of protocol/trust/, or the trust values themselves.
  const trust = given.trust !== null && typeof given.trust === "object"
    ? given.trust : readTrust(given.trust === undefined ? path.join(HERE, "..", "protocol", "trust") : given.trust);
  const screens = readScreens(given.screens === undefined ? path.join(HERE, "screens") : given.screens);
  const values = {
    trust: "const TRUST = " + sortedJson(trust) + ";",
    screens: "const SCREENS = " + sortedJson(screens) + ";",
  };
  const lines = [FIRST_LINE, "(function () {", "  \"use strict\";", "  const VERSION = " + versionText.trim() + ";"];
  for (const name of MODULES) {
    lines.push("  // ---- " + name + " ----");
    const source = moduleSource(name, values);
    const body = source.endsWith("\n") ? source.slice(0, -1) : source;
    for (const line of body.split("\n")) lines.push(line === "" ? "" : "  " + line);
  }
  lines.push("})();");
  return lines.join("\n") + "\n";
}

function main(argv) {
  const options = {};
  let out = path.join(HERE, "secure-program.js");
  for (let at = 0; at < argv.length; at += 1) {
    if (argv[at] === "--out") out = argv[++at];
    else if (argv[at] === "--stdout") out = null;
    else if (argv[at] === "--trust") options.trust = argv[++at];
    else if (argv[at] === "--screens") options.screens = argv[++at];
    else throw new Error("unknown argument " + argv[at]);
  }
  const source = assemble(options);
  if (out === null) process.stdout.write(source);
  else fs.writeFileSync(out, source);
}

/** Whether node was started with the file of this URL as its script. The two paths are compared
 *  without their symbolic links: node names its script by the path it was given and a module by
 *  the path the links lead to, so a comparison of the two as they stand would take a script
 *  started through a link for an imported module, and the script would do nothing. */
export function startedAs(url) {
  if (process.argv[1] === undefined) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(url));
  } catch (error) {
    return false;
  }
}

if (startedAs(import.meta.url)) main(process.argv.slice(2));
