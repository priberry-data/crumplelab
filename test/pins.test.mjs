// Every pinned version in the repo must equal package.json, so a release can't ship a manifest,
// README, listing or site that points at an older crumplelab.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const read = (f) => fs.readFileSync(path.join(ROOT, f), "utf8");
const { version } = JSON.parse(read("package.json"));

test("manifest versions equal package.json", () => {
  const server = JSON.parse(read("server.json"));
  assert.equal(server.version, version, "server.json version");
  for (const p of server.packages) assert.equal(p.version, version, "server.json package version");
  assert.equal(JSON.parse(read("gemini-extension.json")).version, version, "gemini-extension.json");
  assert.equal(JSON.parse(read(".claude-plugin/plugin.json")).version, version, ".claude-plugin/plugin.json");
});

test("every crumplelab@x.y.z pin equals package.json", () => {
  let seen = 0;
  for (const f of ["README.md", "smithery.yaml", "site/index.html"]) {
    let text = read(f);
    // Deep links such as Cursor's carry the MCP config base64-encoded.
    for (const m of text.matchAll(/config=([A-Za-z0-9+/]+=*)/g)) text += "\n" + Buffer.from(m[1], "base64").toString("utf8");
    for (const m of text.matchAll(/crumplelab(?:@|%40|<span>@<\/span>)(\d+\.\d+\.\d+)/g)) {
      seen++;
      assert.equal(m[1], version, `${f} pins crumplelab@${m[1]}, package.json is ${version}`);
    }
  }
  assert.ok(seen >= 3, "expected pins in the README, smithery.yaml and the site");
});

test("the site shows the current version", () => {
  const v = version.replace(/\./g, "\\.");
  assert.match(read("site/index.html"), new RegExp(`class="dim ver"> ${v}<`), "site header version");
  assert.match(read("site/index.html"), new RegExp(`crumple bios v${v} `), "site boot line version");
  assert.match(read("site/llms.txt"), new RegExp(`Status: v${v},`), "llms.txt status");
  assert.match(read("site/term-data.js"), new RegExp(`"version":"${v}"`), "term-data.js (run node site/build-term.mjs)");
});

test("the plugin marketplace lists the six Priberry plugins and names all ten tools", () => {
  const m = JSON.parse(read(".claude-plugin/marketplace.json"));
  assert.deepEqual(m.plugins.map((p) => p.name).sort(), ["crumple", "greenlit", "launch-blockers", "priberry", "rolelock", "tare"]);
  for (const name of ["Launch Blockers", "Rolelock", "Meterlock", "Data Map", "Package Guard", "Greenlit", "Snapshot", "Crumple", "Tare", "MarkOS"]) assert.ok(m.description.includes(name), `marketplace description names ${name}`);
});
