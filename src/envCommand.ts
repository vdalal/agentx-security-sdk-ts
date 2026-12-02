/**
 * `npx @agentx-core/security-sdk env [draft | set ENV ... | remove ENV ...]`: the map in
 * `.agentx/environments.json` that says which environment a call lands in, shared with the Python
 * CLI's `agentx env` (one file, the same words). This SDK labels a call by whether the keys its
 * tool's code uses are live or test, so `env` and `env draft` show keys; `env set` and `env remove`
 * take every identifier, since a teammate's Claude Code or Codex hook reads the same file for
 * Kubernetes contexts, Terraform workspaces and AWS accounts. Never prints a key's value.
 */
import * as path from "node:path";
import type { Io } from "./cli";
import { heldIn } from "./credentials";
import {
  checkValue, ENV_RE, FLAGS, KINDS, KIND_WORDS, mapPath, mapState, writeMap, type EnvMap,
} from "./environments";
import { callEnvironment } from "./gateway";

export const ENV_COMMAND = "npx @agentx-core/security-sdk env";

const USAGE = `usage: ${ENV_COMMAND}                    where this folder's calls land, by your map
       ${ENV_COMMAND} draft              the live and test keys here, with suggestions
       ${ENV_COMMAND} set ENV [identifiers]
       ${ENV_COMMAND} remove ENV [identifiers]

A team rule kept to one environment (--only-in prod) is checked only for calls
that land there. This SDK works that out from whether the keys a tool's code
uses are live or test, using the map in .agentx/environments.json: commit it,
and teammates' calls are labelled the same way. A key mode the map does not
name is checked as if it were in every environment. Without a map,
AGENTX_ENVIRONMENT names the environment. The Python CLI's agentx env reads
and writes the same file.

Identifiers (repeat any of them):
  --key-mode live|test  calls using a live or a test key (Stripe)
  --kube-context NAME   a Kubernetes context (read by the Claude Code and Codex hook)
  --tf-workspace NAME   a Terraform workspace (read by the hook)
  --aws-account ID      an AWS account (read by the hook)
  --aws-profile NAME    an AWS profile (read by the hook)`;

const FLAG_OF: Record<string, string> = Object.fromEntries(Object.entries(FLAGS).map(([f, k]) => [k, f]));

function display(p: string): string {
  const rel = path.relative(process.cwd(), p);
  return rel.startsWith("..") || path.isAbsolute(rel) ? p : rel;
}

function idWords(kind: string, value: string): string {
  return kind === "key_modes" ? `${value} keys` : `${KIND_WORDS[kind]} ${value}`;
}

function idsWords(ids: Record<string, string[]>): string {
  const out: string[] = [];
  for (const k of KINDS) for (const v of ids[k] ?? []) out.push(idWords(k, v));
  return out.join("; ");
}

function listedIn(m: EnvMap, kind: string, value: string): string[] {
  return Object.keys(m).filter((e) => (m[e][kind] ?? []).includes(value)).sort();
}

/** The live and test keys this process holds: [mode, variable]. Never the value. */
function keysHere(env: NodeJS.ProcessEnv): Array<[string, string]> {
  const seen: Array<[string, string]> = [];
  for (const d of heldIn(env)) {
    if (d.live === null || d.live === undefined) continue;
    seen.push([d.live ? "live" : "test", d.source]);
  }
  return seen;
}

function parseIds(args: string[]): [string, Record<string, string[]>] {
  if (!args.length || args[0].startsWith("--")) {
    throw new Error(`name the environment first, such as: ${ENV_COMMAND} set prod --key-mode live`);
  }
  const env = args[0];
  if (!ENV_RE.test(env)) throw new Error(`'${env.slice(0, 40)}' is not an environment name: use a short lower-case name such as prod or dev`);
  const ids: Record<string, string[]> = {};
  for (let i = 1; i < args.length; i += 2) {
    const kind = FLAGS[args[i]];
    if (!kind || i + 1 >= args.length) throw new Error(`${args[i]} is not an identifier AgentX reads (${Object.keys(FLAGS).join(", ")})`);
    (ids[kind] ??= []).push(checkValue(kind, args[i + 1]));
  }
  return [env, ids];
}

function show(io: Io, env: NodeJS.ProcessEnv): number {
  const state = mapState();
  const p = display(mapPath());
  const declared = callEnvironment(env);
  if (state[0] === "damaged") {
    io.out(`${state[1]}.`);
    io.out("Until it is fixed, every rule kept to an environment is checked on every call.");
    io.out(`Fix the file by hand, or put back the copy git has: git restore ${p}`);
    return 1;
  }
  if (state[0] === "no file") {
    io.out(`No environment map here yet (${p}).`);
    io.out(`Without one, a call's environment is AGENTX_ENVIRONMENT: ${declared ?? "not set, so a rule kept to one environment checks every call"}.`);
    io.out(`To start one from the keys here: ${ENV_COMMAND} draft`);
    return 0;
  }
  const m = state[1];
  io.out(`Your environment map (${p}):`);
  const width = Math.max(...Object.keys(m).map((e) => e.length));
  for (const e of Object.keys(m).sort()) io.out(`  ${e.padEnd(width)}  ${idsWords(m[e]) || "(nothing listed)"}`);
  const keyModesMapped = Object.values(m).some((ids) => (ids.key_modes ?? []).length);
  const lines = keysHere(env).map(([mode, source]) => {
    const envs = listedIn(m, "key_modes", mode);
    if (envs.length) return `  a ${mode} key (${source}): ${envs.join(" and ")}`;
    return keyModesMapped ? `  a ${mode} key (${source}): not in the map, so a call using it is checked as if it were in every environment` : null;
  }).filter((l): l is string => l !== null);
  if (lines.length) {
    io.out("");
    io.out("The keys here:");
    for (const l of lines) io.out(l);
  }
  io.out("");
  io.out(`AGENTX_ENVIRONMENT: ${declared ?? "not set"}. It names a call's environment only when the tool uses no key the map names.`);
  return 0;
}

function draft(io: Io, env: NodeJS.ProcessEnv): number {
  const state = mapState();
  if (state[0] === "damaged") {
    io.out(`${state[1]}.`);
    io.out(`Fix the file by hand, or put back the copy git has: git restore ${display(mapPath())}`);
    return 1;
  }
  const keys = keysHere(env);
  if (!keys.length) {
    io.out("This process holds no live or test key to map (Stripe's are the ones that say which).");
    io.out(`Write one by hand: ${ENV_COMMAND} set prod --key-mode live`);
    return 0;
  }
  const m = state[0] === "read" ? state[1] : {};
  io.out("The keys here. A live key usually means production: check each one before you save it.");
  const rows = keys.map(([mode, source]) => [`a ${mode} key (${source})`, mode] as const);
  const width = Math.max(...rows.map(([w]) => w.length));
  const suggest = new Map<string, string>();
  for (const [what, mode] of rows) {
    const already = listedIn(m, "key_modes", mode);
    if (already.length) {
      io.out(`  ${what.padEnd(width)}  already in your map as ${already.join(" and ")}`);
    } else {
      const hint = mode === "live" ? "prod" : "dev";
      io.out(`  ${what.padEnd(width)}  looks like ${hint}`);
      suggest.set(mode, hint);
    }
  }
  if (suggest.size) {
    io.out("");
    io.out("To save the suggestions, run these (change any that are wrong first):");
    for (const [mode, hint] of suggest) io.out(`  ${ENV_COMMAND} set ${hint} --key-mode ${mode}`);
  }
  io.out("");
  io.out(`Nothing is saved until you run ${ENV_COMMAND} set. The map goes in ${display(mapPath())}; commit it.`);
  return 0;
}

function set(args: string[], io: Io): number {
  const [env, ids] = parseIds(args);
  if (!Object.keys(ids).length) throw new Error("name at least one identifier, such as --key-mode live");
  const state = mapState();
  if (state[0] === "damaged") throw new Error(state[1]);
  const m: EnvMap = state[0] === "read" ? JSON.parse(JSON.stringify(state[1])) : {};
  for (const [kind, values] of Object.entries(ids)) {
    for (const v of values) {
      const other = listedIn(m, kind, v).filter((e) => e !== env);
      if (other.length) {
        throw new Error(`${idWords(kind, v)} ${kind === "key_modes" ? "are" : "is"} already in ${other[0]}'s list. To move it, first run: ${ENV_COMMAND} remove ${other[0]} ${FLAG_OF[kind]} ${v}`);
      }
    }
  }
  m[env] ??= {};
  for (const [kind, values] of Object.entries(ids)) m[env][kind] = [...new Set([...(m[env][kind] ?? []), ...values])];
  const p = writeMap(m);
  io.out(`Saved in ${display(p)}. ${env} now lists: ${idsWords(m[env])}.`);
  io.out("Commit the file, and teammates' calls are labelled the same way.");
  // This package has no `env check` (it reads keys only): `env` says where this process's keys land.
  io.out(`To see where this process's keys land: ${ENV_COMMAND}`);
  return 0;
}

function remove(args: string[], io: Io): number {
  const [env, ids] = parseIds(args);
  const state = mapState();
  if (state[0] === "damaged") throw new Error(state[1]);
  const m: EnvMap = state[0] === "read" ? JSON.parse(JSON.stringify(state[1])) : {};
  if (!m[env]) throw new Error(`the environment map lists no ${env}`);
  if (!Object.keys(ids).length) {
    const removed = Object.entries(m[env]).filter(([, v]) => v.length).map(([k]) => k);
    delete m[env];
    const p = writeMap(m);
    io.out(`Removed ${env} from ${display(p)}. ${afterRemoval(removed, m, io.env ?? process.env)}`);
    return 0;
  }
  for (const [kind, values] of Object.entries(ids)) {
    const missing = values.find((v) => !(m[env][kind] ?? []).includes(v));
    if (missing !== undefined) throw new Error(`${env} does not list ${KIND_WORDS[kind]} ${missing}`);
    m[env][kind] = (m[env][kind] ?? []).filter((v) => !values.includes(v));
  }
  const p = writeMap(m);
  io.out(`Saved in ${display(p)}. ${env} now lists: ${idsWords(m[env]) || "nothing, so it was removed"}.`);
  const after = afterRemoval(Object.keys(ids), m, io.env ?? process.env);
  if (after) io.out(after);
  return 0;
}

const KIND_PLURALS: Record<string, string> = {
  kube_contexts: "kube contexts", tf_workspaces: "Terraform workspaces", aws_accounts: "AWS accounts",
  aws_profiles: "AWS profiles", key_modes: "live or test keys",
};

/** What a call to a removed identifier now gets (Python `environments._after_removal`, word for
 * word): checked as if in every environment while another environment lists that kind; once
 * the map lists none of the kind, it is no longer read and AGENTX_ENVIRONMENT decides. */
function afterRemoval(kinds: string[], m: EnvMap, environ: NodeJS.ProcessEnv): string {
  const left = new Set<string>();
  for (const idsOf of Object.values(m)) for (const [k, v] of Object.entries(idsOf)) if (v.length) left.add(k);
  const awsLeft = left.has("aws_accounts") || left.has("aws_profiles");
  const still = kinds.filter((k) => (k.startsWith("aws_") ? awsLeft : left.has(k)));
  const gone = kinds.filter((k) => !still.includes(k));
  const said: string[] = [];
  if (still.length) said.push("A call to what you removed is now checked as if it were in every environment, unless another environment lists it or something else in the call is in your map.");
  if (gone.length) {
    // The environment this command was given, as Python's `environ`.
    const declared = callEnvironment(environ);
    said.push(`Your map lists no ${gone.map((k) => KIND_PLURALS[k]).join(" or ")} now, so AgentX stops reading them: a call to one takes AGENTX_ENVIRONMENT, ${declared ? `which says ${declared} here` : "which is not set here, so it is checked as if it were in every environment"}, unless something else in the call is in your map.`);
  }
  return said.join(" ");
}

/** `env [draft | set | remove]`. Returns an exit code. */
export function envCommand(args: string[], io: Io): number {
  const env = io.env ?? process.env;
  if (args[0] === "--help" || args[0] === "-h" || args[0] === "help") {
    io.out(USAGE);
    return 0;
  }
  try {
    if (!args.length) return show(io, env);
    const [sub, ...rest] = args;
    if (sub === "draft" && !rest.length) return draft(io, env);
    if (sub === "set") return set(rest, io);
    if (sub === "remove") return remove(rest, io);
  } catch (err) {
    io.out(`Nothing changed: ${(err as Error).message}`);
    return 1;
  }
  io.out(USAGE);
  return 1;
}
