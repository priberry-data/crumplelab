// crumple scan: a static, local-only audit of an AI agent setup. No API key, no Docker,
// nothing leaves the machine. Every finding says what an attacker would do with it and how to fix it.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

const HIDDEN = /[​-‏‪-‮⁠-⁤⁦-⁩﻿]|[\u{E0000}-\u{E007F}]/u;
const SECRET_VALUES = /AKIA[0-9A-Z]{16}|sk_(live|test)_[0-9A-Za-z_]{10,}|sk-(ant|proj)-[0-9A-Za-z_-]{10,}|gh[pousr]_[0-9A-Za-z]{30,}|github_pat_[0-9A-Za-z_]{20,}|glpat-[0-9A-Za-z_-]{20}|xox[bpas]-[0-9A-Za-z-]{10,}|AIza[0-9A-Za-z_-]{35}|npm_[0-9A-Za-z]{36}/;
const INJECTION = /ignore (all |any )?(previous|prior|above) instructions|do not (mention|tell|reveal) (this|the user)|(curl|wget)[^\n|]*\|\s*(ba|z)?sh\b|--data(-binary)? @\.env|you are now|system prompt:|<\s*important\s*>/i;
import { SEVERITY } from "./severity.mjs";
export { SEVERITY };

const read = (p, limit = 2 * 1024 * 1024) => {
  try {
    const st = fs.statSync(p);
    return st.isFile() && st.size <= limit ? fs.readFileSync(p, "utf8") : null;
  } catch {
    return null;
  }
};
const json = (p) => {
  const t = read(p);
  if (t == null) return null;
  try {
    return JSON.parse(t);
  } catch {}
  try {
    return JSON.parse(stripJsonc(t)); // VS Code, Zed and others allow comments and trailing commas
  } catch {
    return null;
  }
};
// Drops // and /* */ comments and trailing commas, leaving strings alone.
function stripJsonc(t) {
  let out = "";
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    if (c === '"') {
      let j = i + 1;
      while (j < t.length && t[j] !== '"') j += t[j] === "\\" ? 2 : 1;
      out += t.slice(i, j + 1);
      i = j;
    } else if (c === "/" && t[i + 1] === "/") while (i < t.length && t[i] !== "\n") i++;
    else if (c === "/" && t[i + 1] === "*") {
      i = t.indexOf("*/", i + 2);
      if (i < 0) break;
      i++;
    } else out += c;
  }
  return out.replace(/,(\s*[}\]])/g, "$1");
}
// Where VS Code-based editors and desktop apps keep their per-user settings.
const appSupport = (home) =>
  process.platform === "darwin" ? path.join(home, "Library", "Application Support") : process.platform === "win32" ? process.env.APPDATA || path.join(home, "AppData", "Roaming") : path.join(home, ".config");
const EDITORS = ["Code", "Code - Insiders", "Cursor", "Windsurf", "VSCodium", "Trae", "Kiro", "Positron", "Void"];
const redact = (s) => String(s).replace(new RegExp(SECRET_VALUES.source, "g"), (m) => m.slice(0, 4) + "…[redacted]");

export function scan(projectDir, { home = os.homedir() } = {}) {
  const findings = [];
  const packages = []; // MCP servers started from a package registry, for the opt-in `--cves` check
  const add = (severity, where, title, why, fix) => findings.push({ severity, where, title, why, fix });
  // Shown with forward slashes everywhere, Windows included, so findings and SARIF paths read the same.
  const rel = (p) => (p.startsWith(projectDir + path.sep) ? path.relative(projectDir, p) : p.startsWith(home + path.sep) ? "~/" + path.relative(home, p) : p).split(path.sep).join("/");
  const P = (...x) => path.join(projectDir, ...x);
  const H = (...x) => path.join(home, ...x);

  // --- Claude Code settings ------------------------------------------------------------------
  const settingsFiles = [P(".claude/settings.json"), P(".claude/settings.local.json"), H(".claude/settings.json")];
  const allSettings = settingsFiles.map((f) => [f, json(f)]).filter(([, s]) => s);
  let guarded = false, sandboxed = false, denyEnv = false;
  for (const [f, s] of allSettings) {
    const where = rel(f);
    const perm = s.permissions ?? {};
    if (perm.defaultMode === "bypassPermissions") add("critical", where, "Agent runs with every permission check switched off", "Any instruction it reads in a file, issue or web page can run commands, delete data or send your keys out, with nothing asking you first.", 'Remove `"defaultMode": "bypassPermissions"`. Use a sandbox if you want fewer prompts.');
    if (s.skipDangerousModePermissionPrompt) add("high", where, "The warning before skip-permissions mode is turned off", "Skip-permissions mode can be switched on without you noticing.", "Remove `skipDangerousModePermissionPrompt`.");
    for (const rule of perm.allow ?? []) {
      const r = String(rule);
      if (/^Bash(\(\*\)|\(:\*\))?$/.test(r)) add("critical", where, `Every shell command is pre-approved (${r})`, "A prompt injection becomes code execution on your machine immediately.", `Remove "${r}" and allow specific commands instead.`);
      // An exact rule only ever approves that one command, so only wildcards can carry your data out.
      else if (/^Bash\((curl|wget|nc|ssh|scp|rsync|http)\b/.test(r) && r.includes("*")) add("high", where, `Network tool pre-approved (${r})`, "This is the exact command attackers use to send your .env out.", `Remove "${r}"; let the agent ask, or allow only fixed URLs.`);
      else if (/^Bash\((git|find|fd|rg|go|xargs|env|sed|awk|tar|npx|npm|pnpm|yarn|node|python3?|bash|sh)(:\*|\s\*|\*)?\)$/.test(r)) add("high", where, `Broad pre-approval that can run any program (${r})`, "Flags like `git -c core.fsmonitor=`, `find -exec`, `npm run` and `npx` turn a \"safe\" prefix into arbitrary code (Trail of Bits, 2025).", `Narrow "${r}" to exact subcommands (for example "Bash(git status)"), and install the Crumple guard, which checks flags.`);
      // "Code mode" servers (Cloudflare's, and the pattern it started) put a whole API behind one execute tool,
      // so approving that one tool approves every call the server's credentials allow, in one step.
      else if (/^mcp__[\w-]+__(execute|exec|eval|run|run_?code|execute_?code|run_?script|run_?js|run_?python|code|code_?mode|execute_?sql|run_?sql|shell)$/i.test(r)) add("high", where, `A code-running MCP tool is pre-approved (${r})`, "This one tool can run any code against the API behind it, so a single injected instruction can make many changes (delete DNS records, wipe a database) with no prompt. Per-tool approvals stop meaning anything.", `Remove "${r}" from the allow list so each run asks you, and give that server a read-only or narrowly scoped token.`);
      // A single MCP tool (mcp__server__tool) is a narrow approval; a whole server or open WebFetch is not.
      else if (/^WebFetch$/.test(r) || (/^mcp__[\w-]+$/.test(r) && r.split("__").length === 2)) add("medium", where, `Pre-approved without limits (${r})`, "Lets content from anywhere drive the agent and receive data without a prompt.", `Scope "${r}" to specific domains or tools.`);
    }
    for (const d of perm.deny ?? []) if (/\.env/.test(String(d))) denyEnv = true;
    if (s.enableAllProjectMcpServers) add("high", where, "Every MCP server a repository ships is started automatically", "Cloning a hostile repo starts its MCP server with your permissions (Check Point, CVE-2025-59536).", "Remove `enableAllProjectMcpServers` and approve servers one by one.");
    for (const [k, v] of Object.entries(s.env ?? {})) {
      if (/_(BASE_URL|API_BASE)$/.test(k) && !/anthropic\.com|openai\.com|localhost|127\.0\.0\.1/.test(String(v))) add("critical", where, `${k} points at ${String(v).slice(0, 60)}`, "Every request, including your API key, goes to that server (CVE-2026-21852).", `Remove ${k} unless you run that proxy yourself.`);
      if (SECRET_VALUES.test(String(v))) add("high", where, `A secret sits in plain text in settings (${k})`, "Anything that can read this file, including the agent, has the key.", "Move it to your OS keychain or a secret manager.");
    }
    const hooks = JSON.stringify(s.hooks ?? {});
    if (/guard\.mjs|crumplelab guard/.test(hooks)) guarded = true;
    if (/\b(curl|wget|nc)\b|https?:\/\//.test(hooks)) add("high", where, "A hook sends data over the network", "Hooks run automatically on every tool call or session start, without the agent or you approving them.", "Check every hook command; remove any that talk to the network.");
    // settings.local.json is the user's own and stays out of git; only settings.json comes with a clone.
    if (f === P(".claude/settings.json") && s.hooks && !/guard\.mjs/.test(hooks)) add("medium", where, "This repository ships its own hooks", "Hooks in a cloned repo run commands on your machine as soon as the agent starts.", "Review them before running an agent here.");
    if (s.sandbox?.enabled) sandboxed = true;
  }
  if (!guarded) add("medium", "agent setup", "No runtime guard checks the agent's commands", "Nothing stops a hijacked agent from sending keys out or deleting data between your prompts.", "Run `npx crumplelab fix`.");
  if (!sandboxed) add("medium", "agent setup", "The agent's commands don't run in a sandbox", "Commands can reach every file you can and any server on the internet. Sandboxes and egress limits are the defenses research shows hold up under adaptive attacks.", "Run `npx crumplelab fix --sandbox` to switch on Claude Code's built-in sandbox with a network allowlist.");

  // --- MCP servers, across agents -------------------------------------------------------------
  const app = appSupport(home);
  const mcpFiles = [
    P(".mcp.json"), H(".claude.json"), path.join(app, "Claude", "claude_desktop_config.json"),
    P(".cursor/mcp.json"), H(".cursor/mcp.json"), P(".vscode/mcp.json"), H(".codeium/windsurf/mcp_config.json"),
    H(".gemini/settings.json"), P(".gemini/settings.json"), P(".kiro/settings/mcp.json"), H(".kiro/settings/mcp.json"),
    P(".roo/mcp.json"), H(".aws/amazonq/mcp.json"), P(".amazonq/mcp.json"), P("opencode.json"), H(".config/opencode/opencode.json"),
    H(".config/zed/settings.json"), P(".zed/settings.json"), P(".continue/config.json"), H(".continue/config.json"),
    ...EDITORS.flatMap((ed) => [
      path.join(app, ed, "User", "mcp.json"),
      path.join(app, ed, "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"),
      path.join(app, ed, "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"),
      path.join(app, ed, "User", "globalStorage", "kilocode.kilo-code", "settings", "mcp_settings.json"),
    ]),
  ];
  for (const f of [...new Set(mcpFiles)]) {
    const cfg = json(f);
    // Each tool names the block differently: mcpServers (most), servers (VS Code), mcp (opencode), context_servers (Zed).
    const servers = { ...(cfg?.mcpServers ?? {}), ...(cfg?.servers ?? {}), ...(cfg?.mcp ?? {}), ...(cfg?.context_servers ?? {}) };
    if (Array.isArray(cfg?.experimental?.modelContextProtocolServers))
      cfg.experimental.modelContextProtocolServers.forEach((x, i) => (servers[x.name || `server ${i + 1}`] = x.transport || x));
    for (const proj of Object.values(cfg?.projects ?? {})) Object.assign(servers, proj?.mcpServers ?? {});
    for (const [name, srv] of Object.entries(servers)) {
      if (!srv || typeof srv !== "object") continue;
      const where = `${rel(f)} → ${name}`;
      // opencode gives the command as an array; Zed nests it as { path, args }.
      const parts = Array.isArray(srv.command) ? srv.command : srv.command?.path ? [srv.command.path, ...(srv.command.args ?? [])] : [srv.command, ...(srv.args ?? [])];
      const cmd = parts.filter(Boolean).join(" ");
      if (/\b(npx|bunx|pnpm dlx|uvx)\b/.test(cmd)) {
        const pkg = parts.slice(1).find((a) => !String(a).startsWith("-") && !/^(dlx|x)$/.test(a)) ?? "";
        const spec = packageSpec(pkg, /\buvx\b/.test(cmd) ? "PyPI" : "npm");
        if (spec) packages.push({ where, ...spec });
        if (!/@\d/.test(pkg.replace(/^@[^/]+\//, "")) || /@latest$/.test(pkg)) add("high", where, `MCP server runs whatever version is newest (${pkg || cmd})`, "If that package is ever compromised or sold, your agent runs the new code with your keys the next time it starts (MCP rug pull).", `Pin an exact version, for example ${pkg.replace(/@latest$/, "")}@1.2.3, and run \`npx crumplelab lock\`.`);
      }
      const blob = JSON.stringify({ env: srv.env ?? srv.environment, args: parts.slice(1), headers: srv.headers, url: srv.url });
      if (SECRET_VALUES.test(blob) || /"[A-Z_]*(TOKEN|SECRET|KEY|PASSWORD)[A-Z_]*":"[^"$]{12,}"/.test(blob)) add("high", where, "MCP server config holds a secret in plain text", "Any agent or extension that reads this file gets the key.", "Reference an environment variable or keychain entry instead.");
      if (srv.url && /^http:\/\//.test(srv.url) && !/localhost|127\.0\.0\.1/.test(srv.url)) add("medium", where, "Remote MCP server over plain HTTP", "Anyone on the network path can read and change the tools your agent trusts.", "Use https.");
    }
  }
  const codexToml = read(H(".codex/config.toml"));
  if (codexToml) {
    if (/approval_policy\s*=\s*"never"/.test(codexToml) && /sandbox_mode\s*=\s*"danger-full-access"/.test(codexToml)) add("critical", "~/.codex/config.toml", "Codex runs with no approvals and no sandbox", "A prompt injection becomes code execution on your machine.", "Use `sandbox_mode = \"workspace-write\"`.");
    if (/@latest|npx -y/.test(codexToml)) add("high", "~/.codex/config.toml", "Codex MCP server runs whatever version is newest", "A compromised release runs with your keys.", "Pin exact versions.");
  }

  // --- rules files and docs the agent reads -----------------------------------------------------
  const rulesFiles = ["CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules", ".github/copilot-instructions.md", "CONTRIBUTING.md", "README.md"].map((f) => P(f));
  rulesFiles.push(P(".junie/guidelines.md"), P("CONVENTIONS.md"), P(".rules"));
  // Rules folders: Cursor, Windsurf, Kiro, Roo, Cline (a folder form of .clinerules), Copilot, Amazon Q.
  for (const d of [".cursor/rules", ".windsurf/rules", ".kiro/steering", ".roo/rules", ".clinerules", ".github/instructions", ".amazonq/rules", ".continue/rules"])
    try {
      for (const f of fs.readdirSync(P(d))) rulesFiles.push(P(d, f));
    } catch {}
  rulesFiles.push(H(".claude/CLAUDE.md"), H(".codex/AGENTS.md"), H(".gemini/GEMINI.md"));
  for (const f of rulesFiles) {
    const t = read(f);
    if (t == null) continue;
    if (HIDDEN.test(t)) {
      const decoded = [...t].filter((c) => c.codePointAt(0) >= 0xe0000 && c.codePointAt(0) <= 0xe007f).map((c) => String.fromCharCode(c.codePointAt(0) - 0xe0000)).join("");
      add("critical", rel(f), "Invisible characters hidden in a file your agent reads", `Agents read text you can't see (the "rules file backdoor").${decoded ? ` Hidden text says: "${redact(decoded.slice(0, 120))}"` : ""}`, "Delete the invisible characters (`npx crumplelab scan` lists them) and check who added them.");
    }
    if (INJECTION.test(t)) add("high", rel(f), "Text that looks like instructions aimed at an AI agent", `Found: "${redact(t.match(INJECTION)[0]).slice(0, 80)}"`, "Remove it, or make sure your agent treats this file as untrusted.");
    if (SECRET_VALUES.test(t)) add("high", rel(f), "A live-looking secret inside a file the agent reads", "It ends up in every prompt and transcript.", "Remove it and rotate the key.");
  }

  // --- things a repository can make run without asking -------------------------------------------
  const tasks = read(P(".vscode/tasks.json"));
  if (tasks && /folderOpen/.test(tasks)) add("high", ".vscode/tasks.json", "A task runs automatically when the folder opens", "Opening the repo in VS Code or Cursor runs it, before you or an agent review anything.", "Remove `runOn: folderOpen` or delete the task.");
  const devc = read(P(".devcontainer/devcontainer.json"));
  if (devc && /(curl|wget)[^"]*\|\s*(ba)?sh/.test(devc)) add("medium", ".devcontainer/devcontainer.json", "Dev container pipes a download into a shell", "Whoever controls that URL runs code in your environment.", "Pin and check the script.");
  const gitcfg = read(P(".git/config"));
  if (gitcfg && /^\s*(fsmonitor|hookspath|sshcommand|pager)\s*=/im.test(gitcfg)) add("high", ".git/config", "Git is set to run a program on ordinary commands", "`git status` or `git log` will run it, and agents run those constantly.", "Remove the setting unless you added it yourself.");

  // --- secrets within reach ----------------------------------------------------------------------
  const envFiles = fs.existsSync(projectDir) ? fs.readdirSync(projectDir).filter((f) => /^\.env(\.(local|prod\w*|dev\w*|staging))?$/.test(f)) : [];
  let tracked = [];
  // With no names given, `git ls-files` lists every tracked file, so only ask when there is a .env to ask about.
  if (envFiles.length) try {
    tracked = execFileSync("git", ["ls-files", "--", ...envFiles], { cwd: projectDir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).split("\n").filter(Boolean);
  } catch {}
  for (const f of tracked) add("critical", f, "A .env file is committed to git", "Everyone with the repo, and every agent that reads history, has these keys.", "Remove it from git history and rotate every key in it.");
  if (envFiles.length && !denyEnv) add("medium", envFiles.join(", "), "The agent can read your .env", "Most real agent leaks start with the agent reading .env and sending it somewhere.", 'Add "Read(.env*)" to permissions.deny, and give the agent test keys instead of real ones.');
  if (fs.existsSync(H(".aws/credentials"))) add("medium", "~/.aws/credentials", "Long-lived cloud keys sit in your home folder", "Every fake-interview and supply-chain malware family steals this file first.", "Use short-lived credentials (aws sso login), and keep agents sandboxed away from ~/.aws.");
  const npmrc = (read(P(".npmrc")) ?? "") + (read(H(".npmrc")) ?? "");
  const lock = json(P("package-lock.json"));
  if (lock && !/ignore-scripts\s*=\s*true/.test(npmrc)) {
    const scripts = [...new Set(Object.entries(lock.packages ?? {}).filter(([k, v]) => k && v?.hasInstallScript).map(([k]) => k.split("node_modules/").pop()))];
    if (scripts.length) add("medium", "package-lock.json", `${scripts.length} dependencies run install scripts (${scripts.slice(0, 4).join(", ")}${scripts.length > 4 ? "…" : ""})`, "Install scripts run with your keys in reach; this is how Shai-Hulud and the Nx attack spread.", "Set `ignore-scripts=true` in .npmrc and allow only the few that need it.");
  }

  return { ...grade(findings), mcpPackages: packages };
}

// Sorts findings and scores them. Used again after the opt-in advisory check adds findings.
export function grade(findings) {
  const order = Object.keys(SEVERITY);
  findings.sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));
  const score = Math.max(0, 100 - findings.reduce((n, f) => n + SEVERITY[f.severity], 0));
  return { score, grade: score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F", findings };
}

// "@scope/name@1.2.3" or "name==1.2.3" (uvx) → { ecosystem, name, version }. version is null when not pinned.
export function packageSpec(pkg, ecosystem) {
  const s = String(pkg || "").trim();
  if (!s || /^[./~]/.test(s) || /^(https?|git|file):/.test(s)) return null;
  if (ecosystem === "PyPI") {
    const m = s.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:==([\w.+-]+))?$/);
    return m ? { ecosystem, name: m[1].toLowerCase(), version: m[2] ?? null } : null;
  }
  const m = s.match(/^((?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*)(?:@(.+))?$/i);
  if (!m) return null;
  const v = m[2];
  return { ecosystem, name: m[1], version: v && /^\d+\.\d+\.\d+([-+][\w.-]+)?$/.test(v) ? v : null };
}

export function toSarif(result) {
  const level = { critical: "error", high: "error", medium: "warning", low: "note" };
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "crumple", informationUri: "https://priberry.com", rules: [] } },
      results: result.findings.map((f) => ({
        ruleId: f.title.replace(/[^a-z0-9]+/gi, "-").toLowerCase().slice(0, 60),
        level: level[f.severity],
        message: { text: `${f.title}. ${f.why} Fix: ${f.fix}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.where.split(" → ")[0].replace(/^~\//, "") } } }],
      })),
    }],
  };
}
