import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const bin = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "crumple.mjs");
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "crumple-folder-"));
const home = tmp();
const run = (cwd, ...args) => spawnSync(process.execPath, [bin, "scan", ...args], { cwd, encoding: "utf8", env: { ...process.env, HOME: home, USERPROFILE: home } });
const risky = () => {
  const dir = tmp();
  fs.mkdirSync(path.join(dir, ".claude"));
  fs.writeFileSync(path.join(dir, ".claude", "settings.json"), JSON.stringify({ permissions: { defaultMode: "bypassPermissions" } }));
  return dir;
};

test("scan <folder> reads that folder, not the one you are in", () => {
  const dir = risky(), here = tmp();
  const inside = JSON.parse(run(dir, "--json").stdout), named = JSON.parse(run(here, dir, "--json").stdout), empty = JSON.parse(run(here, "--json").stdout);
  assert.deepEqual(named, inside);
  assert.ok(named.score < empty.score, "the risky folder scores lower than the empty one");
  assert.ok(run(here, dir).stdout.includes(dir));
});

test("scan of a folder that doesn't exist, a file, or two folders is an error", () => {
  const here = tmp(), file = path.join(here, "a.txt");
  fs.writeFileSync(file, "x");
  for (const args of [[path.join(here, "nope")], [file], [here, here]]) {
    const r = run(here, ...args, "--json");
    assert.equal(r.status, 2, args.join(" "));
    assert.equal(r.stdout, "");
    assert.match(r.stderr, /isn't a folder|takes one folder/);
  }
});
