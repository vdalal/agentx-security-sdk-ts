/**
 * One AgentX key per customer, chosen per block of work (Python `use_key`): one process checks, keeps
 * and holds calls for many customers, each under that customer's own key.
 *
 *     await useKey(dealer.agentxKey, () => runAgentFor(dealer));
 *
 * The key is the only wall between two customers' records, so the rules below keep it a wall:
 *   1. No silent fallback. A blank key throws at once: falling back to AGENTX_API_KEY would file a
 *      customer's call under another key, or check it as keyless.
 *   2. AGENTX_REQUIRE_CALL_KEY=1 makes a protected call outside any `useKey` throw instead of using
 *      the process key, so a missed wrapper is an error, not a misfiled call.
 *   3. No admin keys: an admin key approves held calls, so an agent holding one could approve its own.
 *   4. The key follows the async context (`AsyncLocalStorage`): everything the block awaits, timers
 *      and callbacks it schedules included. Work handed to a worker thread does not carry it; rule 2
 *      catches that.
 * Each block is its own run: its calls are grouped apart from the run outside, so one customer's
 * blocked retries never count towards the next customer's loop check.
 */
import { processStore } from "./processStore";

// One store per process, not per copy of this package (processStore.ts): a key the app's useKey() set
// must reach the protect() that run's copy installed, or that call goes out under another key, and
// with AGENTX_REQUIRE_CALL_KEY it throws.
const callKey = processStore<string>("useKey/v1");

export const REQUIRE_CALL_KEY_ENV = "AGENTX_REQUIRE_CALL_KEY";
const ADMIN_KEY_PREFIX = "agentx_sk_a_";
const HOSTED_KEY_PREFIX = "agentx_sk_h_";
const HOSTED_KEY_RE = /^agentx_sk_h_[0-9a-f]{64}$/;

/** A key `useKey` refuses, or a protected call with no key of its own while AGENTX_REQUIRE_CALL_KEY is set. Not a block: nothing was checked, and the call did not run. */
export class AgentXKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AgentXKeyError";
  }
}

/** The key of the enclosing `useKey` block, or undefined. */
export function currentCallKey(): string | undefined {
  return callKey.getStore();
}

/**
 * Refuses a key that cannot be a key, at the line that passed it, instead of a 401 at the first call
 * deep inside the block (Python `_check_key_shape`, the same words). Never repeats the key.
 */
export function checkKeyShape(value: string): void {
  if (value.length >= 2 && value[0] === value[value.length - 1] && (value[0] === "'" || value[0] === '"')) {
    throw new AgentXKeyError("useKey() was given a key wrapped in quotes. Pass the key alone: the quotes are probably from the file or setting it was read from.");
  }
  if (value.toLowerCase().startsWith("bearer ")) {
    throw new AgentXKeyError("useKey() was given 'Bearer ' and a key. Pass the key alone: the SDK adds 'Bearer '.");
  }
  if ([...value].some((ch) => /\s/.test(ch) || !(ch > " " && ch <= "~"))) {
    throw new AgentXKeyError("useKey() was given a key with a space, a line break or a character an HTTP header cannot carry. Check this customer's key was copied whole.");
  }
  const rest = value.startsWith(HOSTED_KEY_PREFIX) ? value.slice(HOSTED_KEY_PREFIX.length) : undefined;
  if (!rest) return;
  const allHex = /^[0-9a-fA-F]+$/.test(rest);
  // ... or 64 characters with at most two that are not hex: one typed O for 0, a stray letter.
  const damaged = rest.length === 64 && [...rest].filter((c) => !/[0-9a-fA-F]/.test(c)).length <= 2;
  if ((allHex || damaged) && !HOSTED_KEY_RE.test(value)) {
    const what = allHex ? "hex characters" : "characters";
    const why = !allHex ? ", some of them not 0-9 or a-f" : rest === rest.toLowerCase() ? "" : ", some of them upper-case";
    throw new AgentXKeyError(`useKey() was given a hosted key that is not whole: a hosted key is agentx_sk_h_ and 64 lower-case hex characters, and this one has ${rest.length} ${what} after agentx_sk_h_${why}. Check this customer's key was copied whole.`);
  }
}

/** The key, checked: the same refusals as Python's `use_key`. */
function checkedKey(key: unknown): string {
  const value = typeof key === "string" ? key.trim() : "";
  if (!value) {
    throw new AgentXKeyError("useKey() needs an AgentX key, and this one is blank: check that this customer's key is set. It does not fall back to the process's key (AGENTX_API_KEY), so a call is never filed under the wrong key.");
  }
  if (value.startsWith(ADMIN_KEY_PREFIX)) {
    throw new AgentXKeyError("useKey() was given an admin key (agentx_sk_a_...). An admin key approves held calls, so an agent holding one could approve its own. Pass the customer's agent key (agentx_sk_h_...).");
  }
  checkKeyShape(value);
  return value;
}

// Set by protect.ts, which owns runs: a new run for the block (agentxSession). Kept as a hook so
// this module does not import protect.ts, which imports this one.
let newRun: <R>(fn: () => R) => R = (fn) => fn();
export function setRunStarter(fn: <R>(fn: () => R) => R): void {
  newRun = fn;
}

/**
 * Checks, keeps and holds every protected call inside `fn` under `key`, as its own run. The key is
 * checked here, before `fn` runs, so a blank, admin or malformed key throws at the line that passed it.
 */
export function useKey<R>(key: string, fn: () => R): R {
  const value = checkedKey(key);
  return callKey.run(value, () => newRun(fn));
}

/** AGENTX_REQUIRE_CALL_KEY is on (1, true, yes or on), from the process environment only. Read on each call. */
export function callKeyRequired(env: NodeJS.ProcessEnv = process.env): boolean {
  return ["1", "true", "yes", "on"].includes((env[REQUIRE_CALL_KEY_ENV] ?? "").trim().toLowerCase());
}

/** Throws when AGENTX_REQUIRE_CALL_KEY is on and this protected call has no key of its own. Asked before the call is checked, recorded or run. */
export function checkCallKey(toolName: string, env: NodeJS.ProcessEnv = process.env): void {
  if (callKeyRequired(env) && !callKey.getStore()) {
    throw new AgentXKeyError(`${toolName} did not run: AGENTX_REQUIRE_CALL_KEY is set and this call is outside any useKey(). Wrap the customer's work in useKey(key, () => ...). Work handed to a worker thread does not carry the key.`);
  }
}
