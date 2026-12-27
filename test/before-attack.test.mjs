import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dockerProblem, claudeKeyHelp } from "../src/before-attack.mjs";

const BIN = fileURLToPath(new URL("../bin/crumple.mjs", import.meta.url));

test("Docker: running, missing and not answering are three different answers on every system", () => {
  assert.equal(dockerProblem({ status: 0 }), null);
  for (const os of ["darwin", "win32", "linux"]) {
    const missing = dockerProblem({ status: null, error: { code: "ENOENT" } }, os);
    const down = dockerProblem({ status: 1 }, os);
    assert.match(missing.title, /isn't installed/);
    assert.match(down.title, /isn't answering/);
    for (const p of [missing, down]) assert.match(p.lines.join("\n"), /npx crumplelab scan/);
    if (os !== "darwin") assert.doesNotMatch([...missing.lines, ...down.lines].join("\n"), /colima/i);
  }
});

test("the key steps use commands that exist on that system", () => {
  assert.match(claudeKeyHelp("darwin").join("\n"), /pbpaste/);
  for (const os of ["win32", "linux"]) assert.doesNotMatch(claudeKeyHelp(os).join("\n"), /pbpaste/);
  for (const os of ["darwin", "win32", "linux"]) assert.match(claudeKeyHelp(os).join("\n"), /--agent mock-reckless/);
});

test("attack without Docker says so before it asks for a key", () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), "crumple-first-"));
  try {
    const env = { HOME: home, USERPROFILE: home, PATH: home, Path: home, SystemRoot: process.env.SystemRoot ?? "", NO_COLOR: "1" };
    const r = spawnSync(process.execPath, [BIN, "attack"], { cwd: home, env, encoding: "utf8", timeout: 60000 });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /needs Docker, and it isn't installed here/);
    assert.doesNotMatch(r.stderr, /API key/);
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});
