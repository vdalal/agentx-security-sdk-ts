// A wrapped tool whose code changed under a team rule that names it (Python's tool_changes.py).
//
// A team rule names a tool and stays as written when the tool's code changes, so a rule can quietly
// stop fitting what the tool now does. When `agentxProtect` or `agentxWatch` wraps a tool that a
// rule in this project's `.agentx/team-rules.json` names, its `execute` source is fingerprinted and
// compared with the fingerprints kept from earlier runs. One not seen before prints one line on
// stderr, once. A tool no rule names is never fingerprinted or kept.
//
// The rules file is found as the Python SDK finds it (AGENTX_TEAM_RULES_FILE, else the project
// named by AGENTX_PROJECT_DIR, else the git repo root above the working folder, else the nearest
// folder holding `.agentx`, never the home folder or above). The fingerprints are this machine's,
// so they live in `~/.agentx/tool-fingerprints/<project>.json`, the file the Python SDK writes, under
// `ts:` keys; never beside the rules file, which a team commits.
//
// Never throws: this runs when a tool is wrapped, and a tool must work whether or not the files can
// be read or written.
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";

// Fingerprints remembered per tool name: two wrapped tools can share a name, and each must not read
// as a change to the other.
export const KEEP_PER_NAME = 5;
type Named = Map<string, Array<{ id: string; why: string }>>;
let rulesCache: { key: string | null; named: Named } = { key: null, named: new Map() };

const isDir = (p: string) => { try { return fs.statSync(p).isDirectory(); } catch { return false; } };

function isHomeOrAbove(p: string): boolean {
  try {
    // `.native`, as Python's realpath: it gives the path's real case on Windows, so `c:\Users\me`
    // and `C:\Users\me` compare equal (code review: the two SDKs disagreed about home).
    const home = fs.realpathSync.native(os.homedir());
    const real = fs.realpathSync.native(p);
    if (home === real) return true;
    const prefix = real.endsWith(path.sep) ? real : real + path.sep;
    return home.startsWith(prefix);
  } catch {
    return false;
  }
}

/** The project root, as the Python SDK's `_anchored_root` finds it. */
export function projectRoot(start: string = process.cwd()): string {
  const named = process.env.AGENTX_PROJECT_DIR;
  if (named && isDir(named)) return path.resolve(named);
  const startAbs = path.resolve(start);
  let cur = startAbs;
  let gitRoot: string | null = null;
  let agentxRoot: string | null = null;
  for (;;) {
    if (isDir(path.join(cur, ".git"))) { gitRoot = cur; break; }        // repo root wins
    if (agentxRoot === null && isDir(path.join(cur, ".agentx"))) agentxRoot = cur;
    const parent = path.dirname(cur);
    if (parent === cur) break;                                          // the filesystem root
    cur = parent;
  }
  const found = gitRoot ?? agentxRoot ?? startAbs;
  return isHomeOrAbove(found) ? startAbs : found;
}

export function rulesPath(): string {
  return process.env.AGENTX_TEAM_RULES_FILE || path.join(projectRoot(), ".agentx", "team-rules.json");
}

/** The rules file's absolute path as both SDKs write it: forward slashes, lower case on Windows. */
export function projectKey(rules: string): string {
  const p = path.resolve(rules).replace(/\\/g, "/");
  return process.platform === "win32" ? p.toLowerCase() : p;
}

/** `~/.agentx/tool-fingerprints/<project>.json`, or the same file name in
 *  AGENTX_TOOL_FINGERPRINTS_DIR when it is set (as the Python SDK). */
export function storePath(rules: string = rulesPath()): string {
  let folder = process.env.AGENTX_TOOL_FINGERPRINTS_DIR;
  if (!folder) {
    let home = os.homedir();
    if (!home || !path.isAbsolute(home)) home = os.tmpdir();
    folder = path.join(home, ".agentx", "tool-fingerprints");
  }
  const digest = crypto.createHash("sha256").update(projectKey(rules), "utf8").digest("hex").slice(0, 16);
  return path.join(folder, digest + ".json");
}

/** For tests: forget the rules read so far. */
export function resetToolChanges(): void {
  rulesCache = { key: null, named: new Map() };
}

function namedTools(): Named {
  const p = rulesPath();
  let key: string;
  try {
    const st = fs.statSync(p);
    key = `${p}|${st.mtimeMs}|${st.size}`;
  } catch {
    return new Map();
  }
  if (rulesCache.key === key) return rulesCache.named;
  const named: Named = new Map();
  try {
    const doc = JSON.parse(fs.readFileSync(p, "utf8"));
    for (const r of Array.isArray(doc?.rules) ? doc.rules : []) {
      if (!r || r.active === false || !Array.isArray(r.tools)) continue;
      for (const t of r.tools) {
        if (typeof t !== "string") continue;
        const list = named.get(t) ?? [];
        list.push({ id: String(r.id), why: String(r.why) });
        named.set(t, list);
      }
    }
  } catch {
    named.clear();
  }
  rulesCache = { key, named };
  return named;
}

export function fingerprint(fn: unknown): string | null {
  if (typeof fn !== "function") return null;
  try {
    return "sha256:" + crypto.createHash("sha256").update(Function.prototype.toString.call(fn), "utf8").digest("hex");
  } catch {
    return null;
  }
}

/** Compare a just-wrapped tool with the fingerprints kept for its name when a team rule names it,
 *  keep the new one, and print one line when it was not seen before. Returns the line, or null. */
export function noteToolChange(name: string, execute: unknown): string | null {
  try {
    const rules = namedTools().get(name);
    if (!rules || !rules.length) return null;
    const now = fingerprint(execute);
    if (!now) return null;
    const file = storePath();
    let kept: Record<string, unknown> = {};
    try {
      const doc = JSON.parse(fs.readFileSync(file, "utf8"));
      if (doc && typeof doc === "object" && !Array.isArray(doc)) kept = doc;
    } catch { /* none yet, or unreadable: start again */ }
    const key = "ts:" + name;
    const raw = kept[key];
    const seen = Array.isArray(raw) ? raw.filter((s): s is string => typeof s === "string") : [];
    // Already known: nothing to say and nothing to write (code review: two tools of one name
    // rewrote the file on every start only to reorder it).
    if (seen.includes(now)) return null;
    const first = seen.length === 0;
    kept[key] = [now, ...seen].slice(0, KEEP_PER_NAME);
    try {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      // One temporary name per writer: a Python or another Node process writing the same file at
      // the same moment never shares it (code review).
      const tmp = `${file}.${process.pid}.ts.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(kept, null, 2));
      fs.renameSync(tmp, file);
    } catch {
      return null;
    }
    if (first) return null; // first time seen: nothing to compare with
    const more = rules.length > 1 ? ` and ${rules.length - 1} more` : "";
    // Its own next step (copy pass): a TypeScript user may not have the Python `agentx` command.
    const verb = rules.length > 1 ? "name" : "names";
    // A reason written as a sentence ends in a full stop; inside the brackets it would read
    // "(... check them.). Check".
    const why = String(rules[0].why ?? "").trim().replace(/\.+$/, "");
    const line = `[AgentX] ${name} changed since this project last ran it, and team rule ${rules[0].id}${more} ${verb} it (${why}). Check the rule still fits what the tool does: see .agentx/team-rules.json`;
    process.stderr.write(line + "\n");
    return line;
  } catch {
    return null;
  }
}
