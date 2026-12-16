/**
 * `run`'s CI mode (the Python `agentx run`'s twin, agentx_sdk/run_ci.py): run the command, then fail
 * the job when its agent broke a rule.
 *
 *     npx @agentx-core/security-sdk run --fail-on-catch node agent.js
 *     npx @agentx-core/security-sdk run --fail-on-catch=stopped node agent.js
 *
 * The flags come before the command. With one, `run` gives the command a run id (AGENTX_RUN_ID),
 * which every process of the command writes on each call row of the record, so this run counts its
 * own catches and never an earlier run's in the same folder. When the command ends it prints one line
 * ("N calls broke a rule in this run") and exits: the command's own non-zero code wins; a command
 * ended by a signal ends `run` the same way; else 1 when the run caught something, 0 when it did not.
 * The evidence file comes with Python's `agentx run` today (`--evidence`); here the flag says so.
 * Without a flag nothing changes.
 */
import * as path from "node:path";
import { readLedger, LEDGER_FILE } from "./ledger";

/**
 * Calls that ran unchecked: the gateway could not be reached and the call failed open (UNCHECKED), or
 * it answered with an error while watching (FAULT). This package has no checks of its own, so these
 * were checked by nothing.
 */
export const UNCHECKED_STATUSES = ["UNCHECKED", "FAULT"] as const;
/** A call stopped, one that would have been (watching), one held for a person, one that could not be checked (and so did not run, or ran unchecked). */
export const CATCH_STATUSES = ["CHALLENGED", "WOULD_BLOCK", "HELD", "REFUSED", ...UNCHECKED_STATUSES] as const;
/** `--fail-on-catch=stopped`: only calls stopped, or that would have been. */
export const STOPPED_STATUSES = ["CHALLENGED", "WOULD_BLOCK"] as const;

export const CI_USAGE = `CI mode, flags before the command:
    --fail-on-catch           exit 1 when the run caught anything: a call stopped, one that would
                              have been (watching), one held for a person, or one that could not
                              be checked; and when no call was recorded at all
    --fail-on-catch=stopped   exit 1 only for calls stopped, or that would have been; and when no
                              call was recorded at all
    --allow-no-calls          a run that recorded no call passes (an agent that makes none)
It needs an AgentX key: without one this package checks nothing, so no call can fail the job.
The command's own non-zero exit code, or the signal that ended it, always wins. The evidence file
comes with Python's agentx run today (agentx run --evidence FOLDER).`;

/** Said under the summary when the run had no key: this package checks nothing without one, so nothing could fail the job. */
export const NO_KEY_CHECKS_NOTHING = "agentx run: there was no AgentX key, so these calls were recorded but not checked, and none of them could fail this job.";

/** The same, when the key may be in the project's .env, which run cannot see the app load: what the record shows, no guess about the key. */
export const NOTHING_CHECKED = "agentx run: none of this run's calls was checked by your gateway, so none of them could fail this job.";

/** A run that recorded no call, under --fail-on-catch: unknown, not clean, so the job fails and says where the record may have gone. */
export const NO_CALLS_FAILS = "agentx run: no call was recorded in this run, so nothing was checked, and the job fails. The agent may have made no tool call, written its record in another folder (set AGENTX_TS_LEDGER_PATH to an absolute path in the environment run starts with, not only in .env), or used an @agentx-core/security-sdk older than 0.2.13, which does not mark calls with the run. If it makes no tool call, add --allow-no-calls.";

export const EVIDENCE_WITH_PYTHON = "agentx run: the evidence file comes with Python's agentx run today (agentx run --fail-on-catch --evidence FOLDER), so none was saved.";

export interface CiOptions {
  failOn?: "any" | "stopped";
  evidence?: string;
  /** A run that recorded no call passes. */
  allowNoCalls?: boolean;
}

/** (options, the command): the CI flags read from the front of `argv`, up to the command. */
export function parseCi(argv: string[]): { opts: CiOptions; rest: string[] } {
  const opts: CiOptions = {};
  let i = 0;
  for (; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--fail-on-catch") opts.failOn = "any";
    else if (a === "--fail-on-catch=stopped") opts.failOn = "stopped";
    else if (a === "--allow-no-calls") opts.allowNoCalls = true;
    else if (a === "--evidence" && i + 1 < argv.length) opts.evidence = argv[++i];
    else if (a.startsWith("--evidence=")) opts.evidence = a.slice("--evidence=".length);
    else break;
  }
  return { opts, rest: argv.slice(i) };
}

export const ciOn = (o: CiOptions) => !!(o.failOn || o.evidence);

/** The record the command writes, resolved as its processes resolve it (ledger.ts `ledgerPath`). */
export function ciLedgerPath(env: NodeJS.ProcessEnv, cwd: string = process.cwd()): string {
  return path.resolve(cwd, (env.AGENTX_TS_LEDGER_PATH ?? "").trim() || LEDGER_FILE);
}

/** {status: calls} this run recorded; undefined when the record cannot be read. */
export function countRun(file: string, runId: string): Record<string, number> | undefined {
  const read = readLedger(file);
  if (!read.readable) return undefined;
  const out: Record<string, number> = {};
  for (const r of read.rows) {
    if (r.runId !== runId) continue;
    const s = r.status ?? "RECORDED";
    out[s] = (out[s] ?? 0) + 1;
  }
  return out;
}

const calls = (n: number) => (n === 1 ? "1 call" : `${n} calls`);

/** The one line at the end, in Python's words. */
export function ciSummary(counts: Record<string, number> | undefined): string {
  if (counts === undefined) return "agentx run: the record of this run could not be read, so its catches are not known.";
  if (!Object.keys(counts).length) return "agentx run: no call was recorded in this run.";
  const n = (s: string) => counts[s] ?? 0;
  const broke = n("CHALLENGED") + n("WOULD_BLOCK") + n("HELD");
  const parts: string[] = [];
  if (n("CHALLENGED")) parts.push(`${n("CHALLENGED")} stopped`);
  if (n("WOULD_BLOCK")) parts.push(`${n("WOULD_BLOCK")} would have been stopped`);
  if (n("HELD")) parts.push(`${n("HELD")} held for a person`);
  const unchecked = UNCHECKED_STATUSES.reduce((t, s) => t + n(s), 0);
  // "No call broke a rule" is said only of checked calls: an unchecked one was checked by nothing.
  let line = broke ? `agentx run: ${calls(broke)} broke a rule in this run: ${parts.join(", ")}.`
    : unchecked ? "agentx run: no call your gateway checked broke a rule in this run." : "agentx run: no call broke a rule in this run.";
  if (n("REFUSED")) line += ` ${calls(n("REFUSED"))} could not be checked, so ${n("REFUSED") === 1 ? "it was" : "they were"} not run.`;
  if (unchecked) line += ` ${calls(unchecked)} ran unchecked: your gateway could not be reached, or answered with an error, so its rules did not run.`;
  return line;
}

/** A run that recorded no call, under --fail-on-catch without --allow-no-calls: it fails, as unknown. */
export function ciNoCalls(counts: Record<string, number> | undefined, opts: CiOptions): boolean {
  return !!opts.failOn && !opts.allowNoCalls && counts !== undefined && !Object.keys(counts).length;
}

/** Whether the run fails the job: any catch, or only stopped ones; a record it cannot read fails. */
export function ciCaught(counts: Record<string, number> | undefined, failOn: "any" | "stopped"): boolean {
  if (counts === undefined) return true;
  const statuses: readonly string[] = failOn === "stopped" ? STOPPED_STATUSES : CATCH_STATUSES;
  return statuses.some((s) => (counts[s] ?? 0) > 0);
}
