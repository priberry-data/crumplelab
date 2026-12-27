// Reads a PowerShell command (Claude Code on Windows has a PowerShell tool beside Bash) and writes it down again as the
// shell command it amounts to, so every rule in guard.mjs applies to it: Remove-Item is rm, Invoke-WebRequest is curl,
// Get-Content is cat. The result is only ever read by the guard, never run.
// It throws Unreadable when nobody could tell what a command does (code built at run time, .NET network calls).

export class Unreadable extends Error {}

const DRIVE = "/";
const lower = (s) => s.toLowerCase();
const sq = (s) => `'${s.replace(/'/g, `'\\''`)}'`;
const dqEscape = (s) => s.replace(/(["$`\\])/g, "\\$1");
const slashes = (s) => s.replace(/\\/g, DRIVE);
const lit = (text, extra = {}) => ({ lit: text, sh: sq(text), ...extra });

const ALIASES = {
  "remove-item": "ri rm rmdir del erase rd", "get-content": "gc cat type", "set-content": "sc", "add-content": "ac", "clear-content": "clc",
  "copy-item": "cpi cp copy", "move-item": "mi mv move", "rename-item": "rni ren", "new-item": "ni", "get-childitem": "gci dir ls",
  "invoke-webrequest": "iwr", "invoke-restmethod": "irm", "invoke-expression": "iex", "set-location": "sl cd chdir pushd push-location",
  "select-string": "sls", "tee-object": "tee", "start-process": "saps start", "invoke-command": "icm", "foreach-object": "% foreach", "where-object": "? where",
  "write-output": "echo write write-host write-information write-warning write-error write-verbose", "set-alias": "sal new-alias nal", "get-item": "gi", "set-itemproperty": "sp new-itemproperty",
};
const CANON = new Map(Object.entries(ALIASES).flatMap(([k, v]) => [[k, k], ...v.split(" ").map((a) => [a, k])]));
const VARS = { userprofile: "HOME", homepath: "HOME", temp: "TMPDIR", tmp: "TMPDIR", path: "PATH" };
const KEYWORDS = new Set(["if", "elseif", "else", "while", "until", "do", "for", "foreach", "switch", "try", "catch", "finally", "return", "throw", "function", "filter", "param", "begin", "process", "end", "exit", "break", "continue", "trap", "using"]);
const DOTNET_NET = /\bNet\.(WebClient|WebRequest|HttpWebRequest|Http\b|Sockets|Mail|Dns)|\.(Download|Upload)(String|File|Data|Values)(Async|TaskAsync)?\s*\(|\bMsxml2\.|\bWinHttp\./i;
const DOTNET_DELETE = /(^|[^:])\.Delete\s*\(/i;
const DOTNET_RUN = /\bScriptBlock\]?::Create|\bReflection\.Assembly|\]::Load(File|From|WithPartialName)?\s*\(|\bAdd-Type\b|\bVirtualAlloc|\bInvokeScript\s*\(|\bAutomation\.PowerShell\]?::Create|\bWScript\.Shell\b|\bShell\.Application\b/i;

// Reads named parameters the way PowerShell does: any unambiguous start of a name, -Name value or -Name:value, and
// comma lists. `valued` lists the parameters that take a value; every other one is a switch.
const COMMON = ["erroraction", "ea", "warningaction", "wa", "informationaction", "progressaction", "errorvariable", "ev", "outvariable", "ov", "warningvariable", "pipelinevariable", "outbuffer"];
function params(words, valued) {
  valued = [...valued, ...COMMON];
  const p = {};
  const pos = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    const m = w.bare && /^-([A-Za-z]\w*)(:)?(.*)$/s.exec(w.lit ?? "");
    if (!m) { pos.push(w); continue; }
    const given = lower(m[1]);
    const name = valued.find((v) => v === given) ?? valued.find((v) => v.startsWith(given));
    if (!name) { p[given] = []; continue; }
    p[name] ??= [];
    if (m[2] && m[3]) p[name].push(lit(m[3]));
    else do { if (!words[i + 1]) break; p[name].push(words[++i]); } while (words[i].comma);
  }
  return { p, pos };
}
const has = (p, full) => Object.keys(p).some((k) => full.startsWith(k));
const join = (...words) => words.flat().filter(Boolean).map((w) => (typeof w === "string" ? w : w.sh)).join(" ");

// One simple command, as shell text. `piped`: something is piped into it.
function command(words, piped) {
  if (!words.length) return "";
  const [first, ...rest] = words;
  if (first.lit === undefined) return join(words); // a name built at run time: the guard refuses it
  let name = first.lit.replace(/\.(exe|cmd|bat|com)$/i, "");
  const exe = name !== first.lit;
  const key = lower(name.split("/").pop());
  const paths = ["path", "literalpath", "filter", "include", "exclude", "encoding", "stream", "credential"];
  const what = exe ? key : CANON.get(key) ?? key;
  if (/^\/\/[^/]/.test(name)) throw new Unreadable("it runs a program from another computer");
  if (rest.some((w) => w.splat) && CANON.has(key) && what !== "write-output") throw new Unreadable("its settings come from a variable (@name). Write them out");
  const slashFlag = (w) => w.bare && /^\/[a-z]{1,2}$/i.test(w.lit ?? ""); // cmd.exe's own: del /s /q
  const get = (valued, args = rest) => { const r = params(args.filter((w) => !slashFlag(w)), valued); r.path = [...(r.p.path ?? []), ...(r.p.literalpath ?? []), ...(r.p.filepath ?? [])]; return r; };

  switch (what) {
    case "remove-item": {
      const { p, pos, path } = get(paths);
      if (has(p, "whatif")) return "true";
      const t = [...path, ...pos];
      if (t.length && t.every((w) => /^(env|variable|function|alias):/i.test(w.lit ?? ""))) return "true";
      const flags = has(p, "recurse") || rest.some((w) => slashFlag(w) && /s/i.test(w.lit)) || Object.keys(p).some((k) => /^r?fr?$/.test(k)) ? "-rf" : "-f";
      return t.length ? join("rm", flags, t) : join("xargs rm", flags);
    }
    case "get-content": case "get-item": {
      const { pos, path } = get([...paths, "totalcount", "head", "first", "tail", "last", "readcount", "delimiter"]);
      const t = [...path, ...pos];
      if (t.some((w) => /^env:/i.test(w.lit ?? ""))) return "env";
      return join(what === "get-item" ? "ls" : "cat", t);
    }
    case "get-childitem": {
      const { pos, path } = get([...paths, "depth", "attributes"]);
      return [...path, ...pos].some((w) => /^env:/i.test(w.lit ?? "")) ? "env" : join("ls", path, pos);
    }
    case "set-content": case "add-content": case "out-file": case "tee-object": {
      const { p, pos, path } = get([...paths, "filepath", "value", "inputobject", "width", "variable"]);
      const target = path.length ? path : pos.splice(0, 1);
      const value = [...(p.value ?? []), ...(p.inputobject ?? []), ...pos];
      const append = what === "add-content" || has(p, "append");
      if (!target.length) return "cat";
      return piped && !value.length ? join("tee", append && "-a", target) : target.map((t) => join("echo", value, append ? ">>" : ">", t)).join("; ");
    }
    case "clear-content": { const { pos, path } = get(paths); return join("truncate -s 0", path, pos); }
    case "copy-item": case "move-item": case "rename-item": {
      const { p, pos, path } = get([...paths, "destination", "newname", "tosession", "fromsession"]);
      if (p.tosession) throw new Unreadable("it copies files to another computer");
      const src = path.length ? path : pos.splice(0, 1);
      return join(what === "copy-item" ? "cp -r" : "mv", src, p.destination ?? p.newname ?? pos);
    }
    case "new-item": {
      const { p, pos, path } = get([...paths, "itemtype", "type", "value", "name", "target"]);
      const t = [...path, ...pos];
      const at = p.name ? [lit(`${t[0]?.lit ?? "."}/${p.name[0]?.lit ?? ""}`)] : t;
      const type = lower((p.itemtype ?? p.type)?.[0]?.lit ?? "file");
      if (/link|junction/.test(type)) return join("ln -s", p.value ?? p.target, at);
      return type.startsWith("d") ? join("mkdir -p", at) : p.value ? join("echo", p.value, ">", at) : join("touch", at);
    }
    case "invoke-webrequest": case "invoke-restmethod": case "curl": case "wget": case "start-bitstransfer": {
      const valued = ["uri", "method", "custommethod", "body", "infile", "headers", "outfile", "contenttype", "useragent", "proxy", "credential", "token", "authentication", "form", "websession", "sessionvariable", "timeoutsec", "maximumredirection", "certificate", "certificatethumbprint", "source", "destination", "transfertype", "maximumretrycount", "retryintervalsec", "transferencoding"];
      // `curl` is Invoke-WebRequest in Windows PowerShell and the real curl in PowerShell 7: the parameters tell.
      if ((what === "curl" || what === "wget") && (exe || !rest.some((w) => w.bare && /^-(uri|method|body|infile|outfile|headers|use\w+)\b/i.test(w.lit ?? "")))) return join(what, rest);
      const { p, pos } = get(valued);
      const upload = lower(p.transfertype?.[0]?.lit ?? "").startsWith("upload");
      return join("curl", (p.method ?? p.custommethod) && ["-X", lit((p.method ?? p.custommethod)[0]?.lit?.toUpperCase() ?? "POST")],
        (p.body ?? p.form)?.flatMap((b) => ["-d", b]), (p.infile ?? (upload && p.source))?.flatMap?.((b) => ["-T", b]), [...(p.headers ?? []), ...(p.token ?? [])].flatMap((h) => ["-H", h]),
        (p.outfile ?? (!upload && p.destination))?.flatMap?.((o) => ["-o", o]), p.proxy?.flatMap((x) => ["-x", x]), p.uri ?? (upload ? p.destination : p.source) ?? pos);
    }
    case "invoke-expression": {
      const { p, pos } = get(["command"]);
      const code = [...(p.command ?? []), ...pos];
      if (!code.length) return "sh";
      return code.every((w) => w.lit !== undefined) ? fromPowerShell(code.map((w) => w.raw ?? w.lit).join(" ")) : join("eval", code);
    }
    case "powershell": case "pwsh": {
      const { p, pos } = get(["command", "file", "encodedcommand", "ec", "executionpolicy", "ep", "version", "windowstyle", "inputformat", "outputformat", "configurationname", "workingdirectory", "psconsolefile", "settingsfile"], rest);
      const enc = p.encodedcommand ?? p.ec;
      if (enc) {
        if (enc[0]?.lit === undefined) throw new Unreadable("its code is encoded");
        return fromPowerShell(Buffer.from(enc[0].raw ?? enc[0].lit, "base64").toString("utf16le"));
      }
      if (p.file) return join(p.file, pos);
      const code = p.command ? [...p.command, ...pos] : pos;
      if (!code.length) return piped ? "sh" : "true";
      if (!p.command && /\.ps1$/i.test(code[0].lit ?? "")) return join(code);
      if (code.some((w) => w.lit === undefined && !w.text)) return join("eval", code);
      return fromPowerShell(code.map((w) => w.raw ?? w.lit ?? w.text).join(" "));
    }
    case "cmd": {
      const i = rest.findIndex((w) => /^\/[ck]$/i.test(w.lit ?? ""));
      if (i < 0) return piped ? "sh" : "true";
      const line = rest.slice(i + 1);
      if (line.length === 1 && line[0].raw && /\s/.test(line[0].raw)) return fromPowerShell(line[0].raw);
      return command(line.map((w, k) => (k ? w : { ...w, bare: true })), piped);
    }
    case "start-process": {
      const { p, pos } = get(["filepath", "argumentlist", "args", "workingdirectory", "windowstyle", "verb", "credential", "redirectstandardoutput", "redirectstandarderror", "redirectstandardinput"]);
      const all = [...(p.filepath ?? []), ...pos, ...(p.argumentlist ?? p.args ?? [])];
      return command([all[0], ...all.slice(1).flatMap((w) => (w.lit !== undefined ? w.lit.split(/\s+/).filter(Boolean).map((t) => lit(t, { bare: true })) : [w]))].filter(Boolean).map((w, k) => (k ? w : { ...w })), piped);
    }
    case "set-alias": return join("alias", rest.length ? lit(rest.map((w) => w.lit ?? "").join("=")) : "");
    case "set-location": { const { pos, path } = get(paths); return join("cd", path, pos); }
    case "select-string": { const { p, pos, path } = get([...paths, "pattern", "context"]); return join("grep", p.pattern ?? pos.splice(0, 1), path, pos); }
    case "write-output": return join("echo", rest);
    case "set-itemproperty": case "reg": {
      const all = rest.map((w) => w.lit ?? "").join(" ");
      if (/CurrentVersion\/(Run|RunOnce|Policies\/Explorer\/Run)\b|Winlogon|Image File Execution/i.test(all)) return "crontab -";
      return "true";
    }
    case "format-volume": case "clear-disk": case "initialize-disk": case "remove-partition": throw new Unreadable("it erases a disk");
    case "clear-recyclebin": throw new Unreadable("it empties the Recycle Bin, so deleted files can't come back");
    case "robocopy": {
      const [from, to] = rest.filter((w) => !/^\/[a-z]/i.test(w.lit ?? ""));
      const flags = rest.map((w) => w.lit ?? "").join(" ");
      if (!from || !to) return "true";
      return /\/(mir|purge)\b/i.test(flags) ? join("rm -rf", to) : join(/\/mov/i.test(flags) ? "mv" : "cp -r", from, to);
    }
    case "import-module": case "ipmo": {
      const { p, pos } = get(["name", "prefix", "function", "cmdlet", "variable", "alias", "requiredversion", "minimumversion", "maximumversion", "scope"]);
      const m = (p.name ?? pos)[0]?.lit;
      if (m === undefined && rest.length) throw new Unreadable("the module it loads is chosen at run time");
      if (/^\/\//.test(m ?? "")) throw new Unreadable("it loads code from another computer");
      return /\//.test(m ?? "") ? join(lit(m)) : "true";
    }
    case "register-scheduledtask": case "register-scheduledjob": case "new-service": return "crontab -";
    case "schtasks": return rest.some((w) => /^\/create$/i.test(w.lit ?? "")) ? "crontab -" : "true";
    case "sc": return "true";
    case "set-mppreference": case "add-mppreference": throw new Unreadable("it changes the antivirus settings of this computer");
    case "set-executionpolicy": if (!/\bprocess\b/i.test(rest.map((w) => w.lit ?? "").join(" "))) throw new Unreadable("it changes which scripts this computer lets run"); return "true";
    case "new-psdrive": case "enter-pssession": case "new-pssession": case "send-mailmessage": throw new Unreadable("it connects to another computer");
    case "invoke-command": if (rest.some((w) => w.bare && /^-(comp|cn|sess|host|vm)/i.test(w.lit ?? ""))) throw new Unreadable("it runs a command on another computer"); return "true";
    case "foreach-object": case "where-object": return piped ? "cat" : "true";
    default: return join(lit(name), rest);
  }
}

export function fromPowerShell(src, depth = 0) {
  if (depth > 12) throw new Unreadable("it is nested too deeply");
  const n = src.length;
  let i = 0;
  let naked = ""; // the source without its strings, for the .NET rules
  const conv = (s) => fromPowerShell(s, depth + 1);

  // @' ... '@ over several lines, or null.
  const hereString = () => (src[i] === "@" && /['"]/.test(src[i + 1] ?? "") ? /^@(['"])[ \t]*\r?\n([\s\S]*?)\r?\n\1@/.exec(src.slice(i)) : null);

  // The text up to the bracket that closes the one before `i`.
  const until = (open, close) => {
    const start = i;
    for (let d = 1; i < n; i++) {
      const c = src[i];
      if (c === "`") { i++; continue; }
      const here = hereString();
      if (here) { i += here[0].length - 1; continue; }
      if (c === "'" || c === '"') {
        for (i++; i < n; i++) { if (c === '"' && src[i] === "`") i++; else if (src[i] === c) { if (src[i + 1] === c) i++; else break; } }
        continue;
      }
      if (c === open) d++;
      else if (c === close && --d === 0) return src.slice(start, i++);
    }
    throw new Unreadable("its brackets or quotes don't match");
  };

  // $name, $env:NAME, ${name}, $(...). Returns { sh, value? } as double-quoted text, or null for a plain dollar sign.
  const variable = () => {
    if (src[i + 1] === "(") { i += 2; return `$(${conv(until("(", ")"))})`; }
    const m = /^\$(?:\{([^}]+)\}|((?:env|global|script|local|private|using|variable|function):)?([\w?^$]+|_))/i.exec(src.slice(i, i + 200));
    if (!m) return null;
    i += m[0].length;
    const full = m[1] ?? `${m[2] ?? ""}${m[3]}`;
    const isEnv = /^env:/i.test(full);
    const name = full.replace(/^\w+:/, "");
    if (/^profile$/i.test(name) && !isEnv) return "~/.bashrc";
    if (/^(null|true|false)$/i.test(name) && !isEnv) return lower(name) === "null" ? "/dev/null" : lower(name);
    if (/^(pwd|psscriptroot)$/i.test(name)) return ".";
    if (/^home$/i.test(name)) return "$HOME";
    const v = isEnv ? VARS[lower(name)] ?? name.toUpperCase() : lower(name);
    return `\${${v.replace(/\W/g, "_") || "_"}}`;
  };
  // .Property, .Method(...), [index] after a value: read past them; what is inside brackets is still looked at.
  const tail = (subs) => {
    for (;;) {
      const m = /^(?:\??\.|::)[A-Za-z_]\w*/.exec(src.slice(i, i + 200));
      if (m) { naked += m[0]; i += m[0].length; if (src[i] === "(") { naked += "("; i++; subs.push(until("(", ")")); } continue; }
      if (src[i] === "[" ) { i++; subs.push(until("[", "]")); continue; }
      return;
    }
  };
  const looked = (subs) => subs.map((s) => { try { return `$(${conv(`echo ${s}`)})`; } catch (e) { if (e instanceof Unreadable) throw e; return ""; } }).join("");

  const blocks = [];
  // One word: { lit } when its text is known, { sh } always, bare when it has no quotes.
  const word = () => {
    let dq = ""; let text = ""; let raw = ""; let known = true; let bare = true; let any = false; let expr = false; let splat = false;
    const addLit = (s) => { text += slashes(s); raw += s; dq += dqEscape(slashes(s)); };
    while (i < n) {
      const c = src[i];
      const here = hereString();
      if (here) { bare = false; any = true; i += here[0].length; addLit(here[2]); if (!raw) expr = true; continue; }
      if (c === "`") { if (/\s/.test(src[i + 1] ?? "\n")) { if (src[i + 1] === "\n" || src[i + 1] === "\r") { if (any) return done(); i += src[i + 1] === "\r" ? 3 : 2; return null; } } any = true; addLit(src[i + 1] ?? ""); i += 2; continue; }
      if (c === "'") {
        if (!any) expr = true;
        any = true; bare = false;
        let t = "";
        for (i++; ; i++) { if (i >= n) throw new Unreadable("its quotes don't match"); if (src[i] === "'") { if (src[i + 1] === "'") i++; else break; } t += src[i]; }
        i++; addLit(t); continue;
      }
      if (c === '"') {
        if (!any) expr = true;
        any = true; bare = false;
        for (i++; ; ) {
          if (i >= n) throw new Unreadable("its quotes don't match");
          if (src[i] === "`") { const e = src[i + 1] ?? ""; addLit({ n: "\n", t: "\t", r: "\r", 0: "\0" }[e] ?? e); i += 2; continue; }
          if (src[i] === '"') { if (src[i + 1] === '"') { addLit('"'); i += 2; continue; } i++; break; }
          if (src[i] === "$") { const at = i; const v = variable(); if (v) { known = false; dq += v; raw += src.slice(at, i); continue; } }
          addLit(src[i++]);
        }
        continue;
      }
      if (c === "$") {
        const v = variable();
        if (v) {
          const subs = [];
          tail(subs);
          if (!any) expr = true;
          any = true;
          if (v.startsWith("$") && v !== "$HOME") { known = false; dq += v + looked(subs); } else if (v === "$HOME") { dq += "$HOME"; text += "~"; raw += "~"; } else { text += v; raw += v; dq += v; }
          continue;
        }
      }
      if ((c === "@" && (src[i + 1] === "(" || src[i + 1] === "{")) || c === "(") {
        const table = c === "@" && src[i + 1] === "{";
        i += c === "@" ? 2 : 1;
        const inner = until(table ? "{" : "(", table ? "}" : ")");
        if (!any) expr = true;
        any = true; known = false; bare = false;
        const subs = [];
        if (table) { dq += dqEscape(slashes(inner)); for (const m of inner.matchAll(/\$env:(\w+)/gi)) dq += ` \${${m[1].toUpperCase()}}`; for (const m of inner.matchAll(/\(([^()]*)\)/g)) subs.push(m[1]); }
        else dq += `$(${conv(inner)})`;
        tail(subs);
        dq += looked(subs);
        continue;
      }
      if (c === "@" && !any && /[A-Za-z_]/.test(src[i + 1] ?? "")) splat = true;
      if (c === "[" && !any) {
        i++;
        const type = until("[", "]");
        const call = /^::([A-Za-z]\w*)\s*(\()?/.exec(src.slice(i, i + 200));
        naked += `[${type}]`;
        expr = true; any = true;
        if (!call) { while (src[i] === " " && /[$('"[]/.test(src[i + 1] ?? "")) i++; if (/[$('"[]/.test(src[i] ?? "")) { any = false; } else { known = false; dq += "x"; } continue; }
        naked += `::${call[1]}${call[2] ?? ""}`;
        i += call[0].length;
        known = false; bare = false;
        if (!call[2]) { dq += "x"; tail([]); continue; }
        dq += dotnet(lower(type.replace(/^System\./i, "")), lower(call[1]), until("(", ")"));
        const subs = []; tail(subs); dq += looked(subs);
        continue;
      }
      if (/[\s;|&{}(),]/.test(c) || (c === ">" )) break;
      naked += c; any = true; addLit(c); i++;
    }
    return any ? done() : null;
    function done() {
      naked += " ";
      const w = known ? { lit: text, raw, sh: dq.includes("$HOME") && !dq.includes("\\$HOME") ? `"${dq}"` : sq(text) } : { sh: `"${dq}"`, text: undefined };
      return { ...w, bare, expr, splat };
    }
  };

  // The few .NET calls that read, write, delete or start something, as shell text inside a word.
  function dotnet(type, method, inner) {
    const args = readWords(inner, depth + 1);
    const a = (k) => args[k]?.sh ?? "''";
    if (/^io\.(file|directory|path)$/.test(type)) {
      if (/^(read|open)/.test(method)) return `$(cat ${a(0)})`;
      if (/^(write|append|create)/.test(method) && type === "io.file") return `$(echo ${args.slice(1).map((x) => x.sh).join(" ")} ${method.startsWith("append") ? ">>" : ">"} ${a(0)})`;
      if (method === "delete") return `$(rm -rf ${a(0)})`;
      if (/^(copy|move)$/.test(method)) return `$(${method === "copy" ? "cp" : "mv"} ${a(0)} ${a(1)})`;
    }
    if (type === "environment" && method === "getenvironmentvariable" && args[0]?.lit) return `\${${args[0].lit.toUpperCase().replace(/\W/g, "_")}}`;
    if (type === "environment" && method === "getenvironmentvariables") return "$(env)";
    if (type === "environment" && method === "setenvironmentvariable" && args[0]?.lit) return `$(export ${args[0].lit.toUpperCase()}=${a(1)})`;
    if (type === "diagnostics.process" && method === "start" && args.length) return `$(${command(args, false)})`;
    return `$(echo ${args.map((x) => x.sh).join(" ")})`;
  }

  const aliasOf = new Map(); // Set-Alias x Remove-Item
  const texts = new Map(); // variables set to plain text, for & $name
  const out = []; // finished pipelines
  let line = []; // the pipeline being read: shell text of each part
  let words = [];
  let call = false; // after & or . : the first word is the command even if quoted
  let assign = "";
  let pendingBlocks = [];
  const endCommand = () => {
    const piped = line.length > 0;
    let ws = words;
    words = [];
    const ops = [];
    ws = ws.filter((w) => { if (w.op) { ops.push(w); return false; } return true; });
    let text = "";
    if (ws.length) {
      if (!call && ws[0].expr) text = join("echo", ws);
      else {
        const name = call && /^"\$\{(\w+)\}"$/.exec(ws[0].sh)?.[1];
        if (name && texts.has(name)) ws = [lit(texts.get(name)), ...ws.slice(1)];
        const alias = aliasOf.get(lower(ws[0].lit ?? ""));
        if (alias) ws = [lit(alias), ...ws.slice(1)];
        if (CANON.get(lower(ws[0].lit ?? "")) === "set-alias") {
          const [n, v] = ws.slice(1).filter((w) => !(w.bare && /^-/.test(w.lit ?? "")));
          if (n?.lit && v?.lit) aliasOf.set(lower(n.lit), v.lit); else if (v) throw new Unreadable("the command it renames is chosen at run time");
        }
        text = command(ws, piped);
      }
    } else if (pendingBlocks.length && call) { text = `echo "$(${pendingBlocks.join("; ")})"`; pendingBlocks = []; }
    call = false;
    for (const o of ops) text += ` ${o.op} ${o.target.sh}`;
    if (text.trim()) line.push(text.includes("; ") && line.length ? `cat; ${text}` : text);
    else if (piped && pendingBlocks.length) line.push("cat");
  };
  const endPipeline = () => {
    endCommand();
    let text = line.join(" | ");
    line = [];
    if (assign) {
      const plain = /^echo '([^']*)'$/.exec(text);
      if (plain) texts.set(assign, plain[1]); else texts.delete(assign);
    }
    if (assign) { text = text ? (/^echo ('[^']*'|"[^"$]*")$/.test(text) ? `${assign}=${text.slice(5)}` : `${assign}="$(${text})"`) : ""; assign = ""; }
    if (text) out.push(text);
    out.push(...pendingBlocks);
    pendingBlocks = [];
  };

  while (i < n) {
    const c = src[i];
    if (c === "\n") { if (!(line.length && !words.length)) endPipeline(); i++; continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (c === "#") { while (i < n && src[i] !== "\n") i++; continue; }
    if (src.startsWith("<#", i)) { const e = src.indexOf("#>", i); i = e < 0 ? n : e + 2; continue; }
    if (c === ";") { endPipeline(); i++; continue; }
    if (src.startsWith("&&", i) || src.startsWith("||", i)) { endPipeline(); i += 2; continue; }
    if (c === "|") { endCommand(); if (!line.length) line.push("true"); i++; continue; }
    if (c === "&") { if (!words.length) call = true; else endPipeline(); i++; continue; }
    if (c === "." && !words.length && /\s/.test(src[i + 1] ?? "")) { call = true; i++; continue; }
    if (c === ",") { if (words.length) words[words.length - 1].comma = true; i++; continue; }
    if (c === "{") { i++; const b = conv(until("{", "}")); if (b) pendingBlocks.push(b); naked += " "; continue; }
    if (c === "}" || c === ")") throw new Unreadable("its brackets don't match");
    const redirect = /^([\d*])?(>>?)(&\d)?[ \t]*/.exec(src.slice(i, i + 200));
    if (redirect) {
      i += redirect[0].length;
      if (redirect[3]) continue;
      const target = word();
      if (target) words.push({ op: redirect[2], target });
      continue;
    }
    if (!words.length && !call) {
      const set = /^(?:\[[\w.[\]]+\]\s*)*\$(env:)?(?:\w+:)?(\w+)\s*(?:[-+*/%]|\?\?)?=(?!=)\s*/i.exec(src.slice(i, i + 400));
      if (set && !assign && !line.length) { assign = set[1] ? VARS[lower(set[2])] ?? set[2].toUpperCase() : lower(set[2]); if (assign === "HOME" || assign === "PATH" || assign === "TMPDIR") assign = `ps_${lower(assign)}`; i += set[0].length; naked += " "; continue; }
      const kw = /^[A-Za-z]+(?=[\s({;]|$)/.exec(src.slice(i, i + 40));
      if (kw && KEYWORDS.has(lower(kw[0])) && !line.length) {
        i += kw[0].length;
        if (/^(function|filter)$/i.test(kw[0])) { const name = /^\s+([\w:-]+)\s*/.exec(src.slice(i, i + 200)); if (name) i += name[0].length; if (src[i] === "(") { i++; until("(", ")"); } }
        else if (/^for$/i.test(kw[0])) { while (/\s/.test(src[i] ?? "")) i++; if (src[i] === "(") { i++; const b = conv(until("(", ")")); if (b) pendingBlocks.push(b); } }
        else if (/^foreach$/i.test(kw[0])) { while (/\s/.test(src[i] ?? "")) i++; if (src[i] === "(") { i++; const b = until("(", ")"); const from = /^\s*\$\w+\s+in\s+([\s\S]*)$/i.exec(b); const t = conv(from ? from[1] : b); if (t) pendingBlocks.push(t); } }
        continue;
      }
    }
    const before = i;
    const w = word();
    if (w) words.push(w);
    else if (i === before) i++; // a character that means nothing on its own
  }
  endPipeline();
  if (DOTNET_NET.test(naked)) throw new Unreadable("it uses .NET to reach the network. Use Invoke-WebRequest, which can be checked");
  if (DOTNET_DELETE.test(naked)) throw new Unreadable("it deletes through .NET. Use Remove-Item, which can be checked");
  if (DOTNET_RUN.test(naked)) throw new Unreadable("it builds or loads code at run time");
  return out.join("\n");
}

// The words of a comma list, for the arguments of a .NET call.
function readWords(text, depth) {
  if (!text.trim()) return [];
  const words = [];
  // Cut at top-level commas, then read each piece on its own.
  let d = 0; let q = null; let cur = "";
  for (let k = 0; k < text.length; k++) {
    const c = text[k];
    if (q) { cur += c; if (c === q) q = null; continue; }
    if (c === "'" || c === '"') q = c;
    else if ("([{".includes(c)) d++;
    else if (")]}".includes(c)) d--;
    if (c === "," && d === 0) { words.push(cur); cur = ""; } else cur += c;
  }
  words.push(cur);
  return words.map((w) => {
    w = w.replace(/^(\s*")\$(HOME|env:USERPROFILE)\b/i, "$1~");
    const s = /^\s*(['"])((?:(?!\1)[^$`])*)\1\s*$/.exec(w);
    return s ? lit(slashes(s[2])) : { sh: `"$(${fromPowerShell(`echo ${w}`, depth)})"` };
  });
}
