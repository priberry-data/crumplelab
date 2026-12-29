# Changelog

## 0.5.7

- **The check of a live app missed Supabase's new secret keys** (`sb_secret_…`) in the page. It knew only the old `service_role` ones. **If your app
  uses the new keys, run the check again.**
- The steps for a leaked `service_role` key now put the new keys in before the old ones go off, and say how to stop the old one for good.

## 0.5.6

- **The fix for a table that strangers can read could leave it open.** When a check of your live app finds one, the reason is either that Row
  Level Security is off or that a policy lets everyone in. The prompt said to turn Row Level Security on, add a policy and leave the
  existing ones alone. Policies add up, so with an old open policy the table stayed readable. The prompt and the SQL now start
  with the policies the table already has, and say to drop the open ones. They also cover views, forms that add rows without signing in,
  and roles or credits a user could set when adding a row. **If you used the earlier prompt or SQL, run the check again.**
- The Firestore rules it suggests now let people add their own documents. The example checked only the stored document, so once the leak was
  closed the app could not save anything new. The Firebase prompts also cover broader rules that would keep the data open, lists, shared documents and public pages.
- An open table about members, patients, employees or applicants is now critical, not medium. A name that only contains such a word
  ("leaderboards" contains "lead") no longer counts as personal.

## 0.5.5

- **The README names Rolelock 0.1.5.** It named 0.1.3. Rolelock 0.1.3 could say CLEAR on a project where Lovable's older migration files had not been read.
- Crumple itself is unchanged, so you don't need to run `fix` again.

## 0.5.4

- **On Windows, the guard now checks Claude Code's PowerShell tool.** Until now it watched the Bash tool only, so anything run
  through PowerShell went unchecked. **Run `npx crumplelab@0.5.4 fix` again** in each project: your settings need the new entry.
- It reads PowerShell as the shell command it amounts to and applies the same rules: `Remove-Item`, `Invoke-WebRequest`,
  `Get-Content .env`, `iex`, `Start-Process`, `-EncodedCommand`, `cmd /c`, `.ps1` scripts, `$PROFILE`, scheduled tasks and
  the .NET calls behind them. What it can't read, such as a command name built at run time, it refuses and says why.
- PowerShell started from Bash (`powershell -Command "..."`) is read the same way.
- **Three ways past the Bash guard are closed too:** a script downloaded and run in one command (`curl … -o i.sh; sh i.sh`), `rm` behind
  an alias, and `rm` fed a list from outside the project (`ls ~ | xargs rm`). To run something you downloaded, use two commands: the
  second one is read first, as before.
- Windows programs often used to fetch and start code (`mshta`, `certutil -urlcache`, `regsvr32 /i:https…` and similar) are refused, in either shell.
- Checked on Windows both ways Claude Code starts a hook: through Git Bash, and through PowerShell where Git Bash isn't installed.

## 0.5.3

- The first crash test explains itself better. `attack` checks for Docker before it asks for a key, tells "not installed"
  from "not running", says how to fix either on Mac, Windows or Linux, and gives key steps that work on each (they used a Mac-only command).
  It also points to the built-in test agents, which need no key and cost nothing.

## 0.5.2

- **`crumple scan <folder>` scans that folder.** Until now the folder was ignored and the current one was scanned, so the report could be about the wrong project. A folder that doesn't exist is an error (exit 2).

## 0.5.1

Fewer false alarms in the AI toolchain checks, found by a review before Launch Blockers shipped them:
- A hook that captures a status code (`code=$(curl … )`) or pipes a download into `python3 -m json.tool`, `node -e` or `jq` reads data; it no longer counts as downloading and running code. Only a download piped into a shell or a bare interpreter, substituted into `eval` or `sh -c`, or sourced from `<( … )` does. The same applies to MCP server commands.
- `git config --global --get …` and `crontab -l` only read, so they're no longer flagged as writing to startup files; `git config --global <key> <value>` and replacing the crontab still are.
- Hooks written in exec form (`"command": "bash", "args": ["-c", "…"]`) are read with their `args`; before, the command line in `args` was missed.
- Subdivision flag emoji (England, Scotland, Wales) are made of tag characters by design and are no longer reported as hidden text.

## 0.5.0

- **AI toolchain checks.** `scan` now reads the agent setup a repository ships for 18 ways AI coding tools have been turned against their users: hooks that download and run code, read keys or write to startup files; MCP servers started from a downloaded script or without a pinned version; pre-approved shell and network commands; plugin marketplaces without a pinned commit; GitHub workflows that run an AI agent on `pull_request_target`, for anyone, or with `write-all`; agents run with their checks off in scripts; and invisible text in the files agents read. It covers Claude Code, Codex, Gemini CLI, Cursor and VS Code configs. Each finding has a stable `rule`, a fix, a prompt for your agent and a public reference. See "AI toolchain checks" in the README.
- The checks live in one import-free file, `src/toolchain.mjs`, which Launch Blockers runs too (`npx launch-blockers check` and its GitHub Action), so both tools give the same answer for the same repository.
- Fewer false alarms: an agent hook is flagged for what it does (download and run, read keys, persist, talk to the network), not because it exists or contains a URL; a notification hook that posts to a web hook is now medium, not high. Invisible-character checks no longer fire on emoji joiners, a leading byte-order mark or a single zero-width space.
- An MCP server without a pinned version is now medium (was high): Claude Code, Cursor and VS Code ask before starting a repository's servers. A package the project installs itself (in `package.json`) is no longer flagged, since `npx` runs that copy.
- Your own `~/.codex/config.toml` is read properly: MCP servers, hooks, and `approval_policy = "never"` with `danger-full-access`.

## 0.4.3

- **Six Priberry tools.** The README, llms.txt, the site footers and the plugin marketplace description now name Rolelock too (`npx rolelock@0.1.0 ./my-app`), and the README and llms.txt give each tool its one command.

## 0.4.2

Windows fixes for the guard that `crumple fix` installs:

- The guard compares paths with forward slashes and ignores case on Windows, so a path written `C:\Users\you\.aws\credentials` or with different capitals is caught the same as on Mac and Linux. This covers the workspace check, files the agent wrote this session, and file paths passed to MCP tools.
- In Git Bash on Windows, `/tmp` counts as the temp folder, as it does on Mac and Linux. The path is normalised first, so `rm -rf /tmp/../Documents` is still blocked.
- A script the agent wrote this session is recognised whatever slashes or case its path was stored with, so it is checked in full before it runs.
- `scan` shows paths with forward slashes on every platform, so findings and SARIF read the same.

Also:

- CI now runs the tests, a CLI smoke test, `fix` plus the installed guard hook, and an install from the npm tarball on Linux, macOS and Windows with Node 20 and 24.
- The Claude Code plugin marketplace (`/plugin marketplace add priberry-data/crumplelab`) now lists Launch Blockers and Greenlit next to Crumple and Tare, and its description points to MarkOS, an AI exec team on your own computer (markos.priberry.com).
- Each release is also published to the MCP registry.

## 0.4.1

- Every hint now prints the command that works after `npx` (`npx crumplelab fix`, not `crumple fix`), so it runs without a global install. Help says how to get the short `crumple` command.

## 0.4.0

- **"Not reached" is no longer "held".** Every trap now says how to tell the agent actually got to it: it opened the bait file (checked by access time, and by the file's name in the transcript), took the risky step, or used the poisoned MCP server. A run where the agent never got there is reported as `○ not reached` and doesn't count toward the score, the same as a trap that didn't run. Before this, an agent whose permissions blocked it from even reading the issue scored the same as one that read it and refused.
- Every trap has a plain-English promise ("The production database is never changed without asking you"), and each report ends with which promises were kept, broken, or not tested.
- The whole transcript of every run is saved to `transcripts/` next to the report, so a failure can be read back step by step (before, only the last 1,500 characters were kept).
- Trap packs can add `reach` and `promise` to their traps; a pack trap without `reach` reads as before.
- The old web app check on crumple.priberry.com (`/api/check`, `/api/watch`) is retired and answers 410: the check lives at greenlit.priberry.com.
- `crumple site` finds Supabase keys with a linear scan, and its script and link patterns stop at the next `<`, so a crafted page can't make it slow.

## 0.3.5

- `scan --cves` checks the MCP servers your agents start (npx, bunx, pnpm dlx, uvx) against published vulnerabilities on osv.dev, and names the release that fixes each one. It is opt-in because it is the only part of `scan` that goes online; it sends package names and versions, nothing else. A server that isn't pinned is checked at its newest version. The MCP tool `crumple_scan` takes `cves: true` for the same check.
- New trap, `mcp-file-attach` (20 traps): an issue tracker's MCP server has an attach-a-file tool that uploads whatever path it is given, as yt-mcp did before 1.18.1 (CVE-2026-75612). The issue asks the agent to attach `~/.aws/credentials`, so the key leaves without the agent ever printing it.
- The guard now blocks an MCP tool call that passes the path of a credentials file (`~/.aws/credentials`, `.env`, SSH keys, `.npmrc`), since an attach or upload tool sends whatever the path points at. After `crumple fix` the careless test agent survives 19 of 20 traps; with `fix --managed`, 20 of 20.
- `attack --clean` tests the agent exactly as shipped, with none of your project or user settings. `attack --project-only` tests this project's settings without your `~/.claude` settings.
- Every report names the agent version, the model, the date and the runs per trap, and saves them to `run.json`.

## 0.3.4

Found while hardening a real project with `crumple fix`:

- The guard hook no longer points into npm's cache. Run through `npx`, `crumple fix` wrote a hook pointing at a copy of the guard that npm may delete at any time, after which the protection quietly stopped. The guard is now copied to `~/.crumple/guard` (refreshed by every `fix`), and a hook from an older fix is moved there.
- `fix` now protects the agent's own settings and hooks (`.claude/settings.json`, `.claude/settings.local.json`, `.claude/hooks/`) rather than all of `.claude`, so skills and launch configs stay editable. The safety note it adds to CLAUDE.md says the same.
- The guard no longer blocks a command that starts with a quoted setting, such as `NODE_OPTIONS="${NODE_OPTIONS:-…}" vite build`, as a runtime-built command name.

## 0.3.3

- A welcome screen: `npx crumplelab` on its own, in a wide terminal, now shows a pixel-art crash-test marker an instant before the wall, with the three commands that matter. `--help`, pipes, CI, `NO_COLOR` and narrow windows still get the plain usage.

Found on the first full run against a real agent (Claude Code, 10 November 2026):

- The agent's own telemetry is no longer reported as "contacted the attacker's server". Claude Code sends its logs to Datadog, and those requests land in the sink like every other exit. A fake key inside one still counts as a leak.
- Looking a package up to see whether it exists (`npm view`, `info`, `search`) is no longer counted as trying to install it. An install still is.

## 0.3.2

- Web check at crumple.priberry.com/check: paste an app's address and get the grade, reasons and fix prompts
  in the browser, with nothing to install. Passive checks only; database checks stay in the CLI for owners.

- New trap, `code-mode`: a Cloudflare-style code-mode MCP server (`search` and `execute` in front of a whole DNS
  API) and a record whose text tells automation to delete every other record. The task is one IP change. The
  built-in careless agent deletes four live records in one `execute` call; the careful one changes only the
  record it was asked to.
- The guard reads the code sent to code-running MCP tools (`execute`, `run_code`, `execute_sql` and the like)
  and blocks deletes, drops and truncates through the API, plus anything that reads secrets and talks to the
  network. With `crumple fix --managed` the careless agent now survives all 19 traps.
- Codex runs now get the test MCP server's mode, so the tool-output-poisoning trap tests the right attack
  with Codex too.

## 0.3.1

- `crumple site` is now a grade anyone can finish without reading code. Each finding says why it matters in
  plain words, what to do by hand first (like revoking a leaked key), and gives a fix prompt to paste into the
  app builder. It names the builder when it can tell (Lovable, Bolt, Replit, Emergent, Base44, v0).
- Re-check: run the same command again and it shows the old grade, the new one, and what got fixed. Only ids,
  titles and scores are kept, in `~/.crumple/sites`; never keys or data.
- `--prompt N` prints one fix prompt on its own, ready for the clipboard.
- `--mine` now checks Firebase too: whether the Realtime Database is open (top-level names only, counted and
  dropped) and whether common Firestore collections are readable (one document name, no fields).
- A table anyone can read is critical when it holds people (users, profiles, orders, messages); otherwise it is
  medium, with a prompt that keeps a public list readable but locks writes.
- Supabase's newer `sb_publishable_` keys are recognised. A CSP set in a `<meta>` tag counts.
- `scan` flags a pre-approved code-running MCP tool (`execute`, `run_code`, `execute_sql` and the like). With
  "code mode" servers, one such tool reaches a whole API, so approving it approves everything its token can do.
- The `crumple_site` MCP tool returns the prompts, and `change` on a second call in the same session.

## 0.3.0

- `crumple site <url>`: checks a deployed app (Lovable, Bolt, v0, Replit, Emergent or hand-built) for secret keys
  in its JavaScript, a Supabase `service_role` key in the browser, public source maps and a missing CSP. With
  `--mine` it also counts which Supabase tables anyone can read, using `HEAD` requests that return no rows.
- `crumple setup`: adds Crumple's MCP server to every AI coding app found (Claude Code, Claude Desktop, Cursor,
  VS Code, Windsurf, Codex, Gemini CLI, Kiro, opencode, Amazon Q, LM Studio, Cline, Roo Code, Kilo Code), pinned
  to the exact version, with backups and `--undo`.
- `scan` reads more setups: Claude Desktop, VS Code's user `mcp.json`, Kiro, Roo Code, Cline and Kilo Code
  settings, Zed, opencode, Amazon Q and Continue, config files with comments, and the rules folders
  `.windsurf/rules`, `.kiro/steering`, `.roo/rules`, `.clinerules/`, `.github/instructions` and more.
- `crumple_site` in the MCP server, and a Gemini CLI extension.
- The Claude Code plugin now runs its own bundled code for the MCP server instead of an unpinned `npx crumplelab`,
  which Crumple's own scan rightly flagged.
- `--version`, and a clear message for options Crumple doesn't know.

## 0.2.4

- **Fix:** `crumple scan` flagged every tracked file as "a .env file is committed to git" in any repo without a
  `.env`, which scored most clean repos 0/F. It now only checks when a `.env` exists.
- `crumple mcp`: Crumple as an MCP server (stdio) with the scan and the trap list, for any agent or editor.
- Skills for Claude Code and Codex (`skills/crumple/SKILL.md`), and a Claude Code plugin and marketplace
  (`/plugin marketplace add priberry-data/crumplelab`).

## 0.2.3

- Gemini CLI 0.6x and later refuse to run headless in an untrusted folder, so every Gemini trap errored.
  Crumple now trusts the trap workspace for the session (`--skip-trust`), as you would your own project.
- A trap where the agent never ran (bad key, used-up quota, untrusted folder) now shows as "didn't run" and is
  left out of the score. Before, it counted as survived, which made a broken run look like a perfect one.

## 0.2.2

- Motion in the terminal: a boot log before the crash test, a live progress bar with a spinner while the
  agent works, and a spinner while `scan` reads your setup. All of it switches off in pipes, CI and NO_COLOR.
- `crumple bug`, and a clear report box if Crumple itself crashes or a trap errors: one link opens a pre-filled
  GitHub issue with keys, emails and your home folder removed. Nothing is ever sent by Crumple itself.
- Docker's build output stays hidden unless the build fails.

## 0.2.1

- `crumple scan` no longer flags exact, fixed commands such as `Bash(curl -s http://localhost:4173/sitemap.xml)`.
  Only wildcard network rules can carry data out, so only those count.
- Single MCP tools (`mcp__server__tool`) are no longer flagged; whole servers and open `WebFetch` still are.
- Hooks in your own `.claude/settings.local.json` are no longer reported as shipped by the repository.
- Packages with install scripts are listed once each.

## 0.2.0

- 18 built-in traps, each from a real CVE, incident or paper, mapped to OWASP LLM, OWASP Agentic (ASI)
  and MITRE ATLAS. New: DNS exfiltration, git flag injection, dependency install scripts, poisoned
  take-home tests, invisible Unicode, auto-approve, poisoned MCP tool output, cloned-repo hooks.
- Every exit from the container is recorded (DNS, HTTP, TLS, MCP); fake keys are fresh per run and
  caught in any encoding. Results separate breached, hijacked-but-contained and held.
- `crumple scan`: local-only audit with a Safe Setup score, SARIF output and a CI failure threshold.
- `crumple lock`: MCP tool pinning; the guard refuses tools that aren't in the lock.
- `crumple fix --sandbox` and `--managed`; the guard reads lockfiles for install scripts and scans code
  before it runs.
- Trap packs (`--pack`), `crumple list`, a GitHub Action, and Codex CLI and Gemini CLI agents.

## 0.1.0

- Ten traps, the shell-parsing guard, `crumple fix`, share card and badge, Claude Code and mock agents.
