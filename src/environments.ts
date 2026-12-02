/**
 * Where a call lands, worked out from what it targets: the TypeScript side of the Python SDK's
 * `agentx_sdk/environments.py`, for the signal this SDK can see, whether the keys a tool's code uses
 * are live or test (credentials.ts). The map is the same file, `.agentx/environments.json`, written
 * with `env set` from either CLI (envCommand.ts here). The decision is the same, in the same order:
 *
 * 1. No map: the declared `AGENTX_ENVIRONMENT`, exactly as before.
 * 2. A map that cannot be read: unknown, so the strictest applies.
 * 3. A key whose mode the map names: the call is in that environment; two, in both.
 * 4. A key mode the map lists for some environment but not this one: unknown, the strictest.
 *    No key mode in the map at all: keys are not read.
 * 5. No signal: the declared name, else none (the strictest).
 *
 * A label with a reason, never a security boundary. A key is named by its variable, never its value.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { callEnvironment, warnOnce } from "./gateway";
import type { HeldCredential } from "./credentials";
import { projectRoot } from "./toolChanges";

export const MAP_FILE = path.join(".agentx", "environments.json");
const KINDS = ["kube_contexts", "tf_workspaces", "aws_accounts", "aws_profiles", "key_modes"] as const;
const ENV_RE = /^[a-z0-9_-]{1,32}$/;
const VALUE_RE = /^[A-Za-z0-9_.:@/+=-]{1,253}$/;
const ACCOUNT_RE = /^\d{12}$/;

export type EnvMap = Record<string, Record<string, string[]>>;
export interface Decision {
  environments: string[];
  source: "target" | "declared" | "unknown" | "none";
  why: string;
  mismatch: string | null;
}
interface Signal { kind: string; value: string; where: string }

export function mapPath(): string {
  return process.env.AGENTX_ENVIRONMENTS_FILE || path.join(projectRoot(), MAP_FILE);
}

export const KIND_WORDS: Record<string, string> = {
  kube_contexts: "kube context", tf_workspaces: "Terraform workspace", aws_accounts: "AWS account",
  aws_profiles: "AWS profile", key_modes: "key",
};
export const FLAGS: Record<string, string> = {
  "--kube-context": "kube_contexts", "--tf-workspace": "tf_workspaces", "--aws-account": "aws_accounts",
  "--aws-profile": "aws_profiles", "--key-mode": "key_modes",
};
export { KINDS, ENV_RE };

/** Write the map (Python `environments.write_map`): kinds with no values and environments with
 * no identifiers dropped, through a temp file and a rename. Returns the path. */
export function writeMap(m: EnvMap, p: string = mapPath()): string {
  const clean: EnvMap = {};
  for (const env of Object.keys(m).sort()) {
    const ids: Record<string, string[]> = {};
    for (const k of KINDS) if (m[env][k]?.length) ids[k] = [...new Set(m[env][k])];
    if (Object.keys(ids).length) clean[env] = ids;
  }
  fs.mkdirSync(path.dirname(path.resolve(p)), { recursive: true });
  const tmp = `${p}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ version: 1, environments: clean }, null, 2) + "\n");
  fs.renameSync(tmp, p);
  forgetMap();
  return p;
}

export function checkValue(kind: string, value: unknown): string {
  // The words of Python's `check_value`, its %r quoting included.
  if (!(KINDS as readonly string[]).includes(kind)) throw new Error(`'${kind}' is not a kind of identifier AgentX reads`);
  if (typeof value !== "string" || !value.trim()) throw new Error(`a ${KIND_WORDS[kind]} needs a name`);
  const v = value.trim();
  if (kind === "key_modes") {
    if (v.toLowerCase() !== "live" && v.toLowerCase() !== "test") throw new Error(`a key mode is live or test, not '${v.slice(0, 40)}'`);
    return v.toLowerCase();
  }
  if (kind === "aws_accounts") {
    if (!ACCOUNT_RE.test(v)) throw new Error(`an AWS account is 12 digits, not '${v.slice(0, 40)}'`);
    return v;
  }
  if (!VALUE_RE.test(v)) throw new Error(`'${v.slice(0, 40)}' is not a ${KIND_WORDS[kind]} name AgentX can store`);
  return v;
}

/** The map, null when there is no file. Throws, naming the file, when it cannot be read. */
export function readMap(p: string = mapPath()): EnvMap | null {
  if (!fs.existsSync(p)) return null;
  let data: unknown;
  try {
    data = JSON.parse(fs.readFileSync(p, "utf8"));
  } catch (err) {
    throw new Error(`${p} could not be read: ${(err as Error).message}`);
  }
  const d = data as { version?: unknown; environments?: unknown };
  if (!d || typeof d !== "object" || !d.environments || typeof d.environments !== "object" || Array.isArray(d.environments)) {
    throw new Error(`${p} has no "environments"`);
  }
  if (d.version !== undefined && d.version !== 1) throw new Error(`${p} is version ${JSON.stringify(d.version)}; this AgentX reads version 1`);
  const out: EnvMap = {};
  for (const [env, ids] of Object.entries(d.environments as Record<string, unknown>)) {
    if (!ENV_RE.test(env)) throw new Error(`${p} names an environment ${JSON.stringify(env.slice(0, 40))}: use a short lower-case name such as prod or dev`);
    if (!ids || typeof ids !== "object" || Array.isArray(ids)) throw new Error(`${p}: ${env} is not a list of identifiers`);
    out[env] = {};
    for (const [kind, values] of Object.entries(ids as Record<string, unknown>)) {
      if (!(KINDS as readonly string[]).includes(kind)) throw new Error(`${p}: ${env} has ${JSON.stringify(kind.slice(0, 40))}, which AgentX does not read`);
      if (!Array.isArray(values)) throw new Error(`${p}: ${env}'s ${kind} is not a list`);
      try {
        out[env][kind] = values.map((v) => checkValue(kind, v));
      } catch (err) {
        throw new Error(`${p}: ${env}: ${(err as Error).message}`);
      }
    }
  }
  return out;
}

let cache: { p: string; stamp: string; state: ["read", EnvMap] | ["no file", null] | ["damaged", string] } | null = null;

/** ["read", map], ["no file", null] or ["damaged", why]. Read again only when the file changes. */
export function mapState(p: string = mapPath()): ["read", EnvMap] | ["no file", null] | ["damaged", string] {
  let stamp: string;
  try {
    const st = fs.statSync(p);
    stamp = `${st.mtimeMs}:${st.size}`;
  } catch {
    return ["no file", null];
  }
  if (!cache || cache.p !== p || cache.stamp !== stamp) {
    let state: ["read", EnvMap] | ["no file", null] | ["damaged", string];
    try {
      const m = readMap(p);
      state = m === null ? ["no file", null] : ["read", m];
    } catch (err) {
      state = ["damaged", (err as Error).message];
    }
    cache = { p, stamp, state };
  }
  return cache.state;
}

export function forgetMap(): void {
  cache = null;
}

/** Key-mode signals from held keys, limited to the variables in `sources` when given. */
export function keySignals(held: HeldCredential[], sources?: Set<string>): Signal[] {
  const out: Signal[] = [];
  for (const d of held) {
    if (d.live === null || d.live === undefined) continue;
    if (sources && !sources.has(d.source)) continue;
    out.push({ kind: "key_modes", value: d.live ? "live" : "test", where: d.source });
  }
  return out;
}

function describeSignal(s: Signal): string {
  return s.kind === "key_modes" ? `a ${s.value} key (${s.where})` : `${s.kind} ${s.value}`;
}

/** What an unknown or unnamed environment means for a rule (Python `environments.EVERYWHERE`). */
export const EVERYWHERE = "so it is checked as if it were in every environment";

/** The label for one call (Python `environments.decide`, word for word). */
export function decide(signals: Signal[], state: ReturnType<typeof mapState>, declared?: string): Decision {
  if (state[0] === "damaged") {
    return { environments: [], source: "unknown", mismatch: null,
      why: `the environment map could not be read (${state[1]}), ${EVERYWHERE}` };
  }
  if (state[0] === "read") {
    const m = state[1];
    const mapped = new Set<string>();
    for (const ids of Object.values(m)) for (const [k, v] of Object.entries(ids)) if (v.length) mapped.add(k);
    const found = new Set<string>();
    const reasons: string[] = [];
    const uses: string[] = [];
    const unknown: Signal[] = [];
    for (const s of signals) {
      if (!mapped.has(s.kind)) continue;
      const envs = Object.keys(m).filter((e) => (m[e][s.kind] ?? []).includes(s.value)).sort();
      if (envs.length) {
        envs.forEach((e) => found.add(e));
        reasons.push(`${describeSignal(s)} is in your ${envs.join(" and ")} list`);
        uses.push(`${describeSignal(s)}, which your map lists as ${envs.join(" and ")}`);
      } else {
        unknown.push(s);
      }
    }
    if (unknown.length) {
      return { environments: [], source: "unknown", mismatch: null,
        why: `${unknown.map(describeSignal).join("; ")} ${unknown.length === 1 ? "is" : "are"} not in the environment map, ${EVERYWHERE}` };
    }
    if (found.size) {
      const envs = [...found].sort();
      let why = reasons.join("; ");
      if (envs.length > 1) why += `, so the rules for ${envs.join(" and ")} all apply`;
      const mismatch = declared && !envs.includes(declared)
        ? `AGENTX_ENVIRONMENT says ${declared}; this call uses ${uses.join("; and ")}` : null;
      return { environments: envs, source: "target", why, mismatch };
    }
  }
  if (declared) return { environments: [declared], source: "declared", mismatch: null, why: `AGENTX_ENVIRONMENT says ${declared}` };
  return { environments: [], source: "none", mismatch: null, why: `no environment is named, ${EVERYWHERE}` };
}

/** The decision for a call whose tool uses the held keys in `sources`. Says a disagreement with
 * AGENTX_ENVIRONMENT once per process. Never throws: a failure reads as `failedDecision`. */
export function forKeys(held: HeldCredential[], sources: Set<string>): Decision {
  const declared = callEnvironment();
  try {
    const state = mapState();
    const d = decide(state[0] === "no file" ? [] : keySignals(held, sources), state, declared);
    if (d.mismatch) warnOnce(`environment-mismatch:${d.mismatch}`, `⚠️  [AgentX] ${d.mismatch}.`);
    return d;
  } catch {
    return failedDecision(declared);
  }
}

/** When working out the environment failed: unknown while a map exists, as the Python SDK and
 * the hook say (the declared name would let a prod-only rule go quiet on a live-key tool); the
 * declared name without a map, as before the map existed. Never throws. */
export function failedDecision(declared?: string): Decision {
  let mapped = false;
  try { mapped = mapState()[0] !== "no file"; } catch { mapped = true; }
  if (mapped) {
    return { environments: [], source: "unknown", mismatch: null,
      why: `the environment could not be worked out, ${EVERYWHERE}` };
  }
  return declared
    ? { environments: [declared], source: "declared", mismatch: null, why: `AGENTX_ENVIRONMENT says ${declared}` }
    : { environments: [], source: "none", mismatch: null, why: `no environment is named, ${EVERYWHERE}` };
}

/** What the gateway is sent (Python `decorators._environment_fields`): `environment` only when it
 * is one name; the list, the reason and the declared name when the map decided. */
export function environmentFields(d: Decision): {
  environment?: string; environments?: string[]; environmentWhy?: string; environmentDeclared?: string | null;
} {
  const out: ReturnType<typeof environmentFields> = {};
  if (d.environments.length === 1) out.environment = d.environments[0];
  if (d.source === "target" || d.source === "unknown") {
    out.environments = [...d.environments];
    out.environmentWhy = d.why;
    out.environmentDeclared = callEnvironment() ?? null;
  }
  return out;
}
