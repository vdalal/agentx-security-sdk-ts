/**
 * `agentxWatch(tool)`: wrap a tool so every call is written down. Watches and records; blocks
 * nothing. The free, keyless rung for TypeScript, and the TypeScript analogue of the Python
 * `@agentx_protect` decorator in its watching posture.
 *
 * NO IMPACT ON THE WRAPPED CODE. The original `execute` is called with the same `this`, the
 * same arguments and the same context, and whatever it returns or throws passes straight
 * through. Recording happens first, inside its own try/catch, so an unwritable folder or a
 * full disk costs a ledger row and never a tool call. The wrapper does not make a sync tool
 * async and does not touch the arguments object.
 *
 * THE PART THAT RECORDS AND REPORTS IS SEPARATE FROM THE PART THAT WRAPS, deliberately
 * (shape.ts / ledger.ts / report.ts against this file). If blocking ever arrives it is a
 * different wrapper over the same record, not a rewrite.
 */
import { callShape, type Action } from "./shape";
import { appendCall, appendKeys, appendResult, appendRoster, ledgerPath, readLedger, trimLedger, type CallRow, type ResultShape } from "./ledger";
import { beginCall, callRaised, callReadBack, callReturned, callStarted, currentModel, currentRun, setTraceProvider, type Effect, type PendingCall, type ReadBack } from "./runs";
import { readNovelty, advanceMark, sessionNoveltyLine, noveltyPath } from "./novelty";
import * as pulse from "./pulse";
import { callEnvironment, keyFingerprint, resolveApiKey, resolvePosture } from "./gateway";
import { AUDIT_COMMAND, DID_NOT_RUN, plural } from "./report";
import { noteToolChange } from "./toolChanges";
import { held, linker, type KeyUse } from "./credentials";
import { processValue } from "./processStore";

// The keys on this machine's ledger (`agentx-ts` report), once per process per agent and per tool,
// never per call: written right after a call's own row, so the ledger exists. Never throws.
const heldNoted = new Set<string>();
const linksNoted = new Set<string>();

// `links` is the calling wrapper's own linker, never one looked up by tool name: two wrapped tools
// with one name (one per agent) took each other's links from a name-keyed registry (scoped review).
function noteKeys(agent: string, tool: string, file: string, links?: () => KeyUse[] | undefined): void {
  try {
    if (!heldNoted.has(agent)) {
      const keys = held();
      const environment = callEnvironment();
      if (!keys.length || appendKeys({ k: "held", ts: Date.now(), agent, ...(environment ? { environment } : {}), keys }, file)) {
        heldNoted.add(agent);
      }
    }
    const lk = `${agent}\u0000${tool}`;
    if (!linksNoted.has(lk)) {
      const uses = links?.() ?? [];
      if (!uses.length || appendKeys({ k: "links", ts: Date.now(), agent, tool, uses }, file)) linksNoted.add(lk);
    }
  } catch {
    /* keys on the ledger are a nicety; never a tool problem */
  }
}

/**
 * Any object with an `execute` function: a Vercel AI SDK `tool()`, or your own. A LangChain.js
 * tool is a class instance driven through `invoke`, and this wrapper does not cover it.
 */
export interface WatchableTool {
  description?: string;
  execute: (...args: any[]) => any;
  [k: string]: unknown;
}

export interface WatchOptions {
  /**
   * The tool's name as it appears on the report. A Vercel AI SDK `tool()` carries none (its
   * name is the key in your `tools` object), so pass it here or use `agentxWatchAll`, which
   * takes the keys. Unnamed tools report as "(unnamed)".
   */
  name?: string;
  /** Which agent made the call. Shown on the report only when more than one agent is on it. */
  agentId?: string;
  /** The closed action vocabulary the rest of the product uses. Fills the SURFACE column when the names leave it blank. */
  action?: Action;
  /**
   * What the tool changes, for `agentx match`: "books" or "cancels" (Python `effect=`). Written on
   * the call's line in the run file; any other value is left off.
   */
  effect?: Effect;
  /**
   * The field of what the tool returns that holds the id of the record it made or changed, such as
   * "id" or "ticket.id" (Python `record_id=`). Unset, the result's own `id`, `uuid` or `sid` is read.
   * The run file keeps a keyed hash of that id, never the id, unless values are kept.
   */
  recordId?: string;
}

const session = {
  totalCalls: 0,
  toolNames: new Set<string>(),
  /** Every tool WRAPPED this process, called or not. The roster's whole source. */
  wrapped: new Set<string>(),
  /** Groups this run's roster rows together. See RosterRow in ledger.ts. */
  id: `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`,
  hooked: false,
  reported: false,
  rosterWritten: false,
  ending: false,
  ledgerNoticed: false,
  /** Calls sent to a gateway, by the status recorded for them (ALLOWED, CHALLENGED, WOULD_BLOCK, UNCHECKED, FAULT, HELD, REFUSED, HALTED). */
  verdicts: new Map<string, number>(),
  /** Something answered at a gateway address this run (the pulse's `gateway_present`). */
  gatewayReached: false,
  /** The gateway's reasoning tier: true once any verdict said on, false if only off was seen, null if none said. */
  reasoningEnabled: null as boolean | null,
  /** The posture of the last call asked of a gateway; null when no call was. */
  posture: null as "audit" | "enforce" | null,
  /** Calls held for a person (Python `human_escalations`). */
  holds: 0,
  /** Of those, the ones approved, so they ran; ALLOWED counts them too (Python `held_approved`). */
  holdsApproved: 0,
  /** Calls the gateway's rules stopped (Python `intercepts`): not its loop breaker, not a refusal. */
  policyBlocks: 0,
  /** Calls recorded while watching, and their tools: the pulse's audit rung. */
  auditCalls: 0,
  auditTools: new Set<string>(),
};

/** TEST ONLY. */
export function __resetSessionForTests(): void {
  session.totalCalls = 0;
  session.toolNames.clear();
  session.wrapped.clear();
  session.id = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  session.reported = false;
  session.rosterWritten = false;
  session.ending = false;
  session.ledgerNoticed = false;
  session.verdicts.clear();
  session.gatewayReached = false;
  session.reasoningEnabled = null;
  session.posture = null;
  session.holds = 0;
  session.holdsApproved = 0;
  session.policyBlocks = 0;
  session.auditCalls = 0;
  session.auditTools.clear();
  heldNoted.clear();
  linksNoted.clear();
}

/**
 * Write down what this run WRAPPED, so the screen has a denominator: 23 wrapped, 4 called, 19
 * that never ran. The set is already in hand at wrap time and was previously thrown away.
 *
 * ⚠️ ONLY WHEN A CALL WAS RECORDED, which is a deliberate limit and not an oversight.
 * `appendRoster` refuses to create the ledger, so a process that wraps tools and calls none
 * leaves no file behind, exactly as before this shipped. The denominator is only meaningful
 * beside a numerator, and `audit` already has an honest empty screen for the other case.
 */
function writeRoster(): void {
  if (session.rosterWritten || !session.wrapped.size || session.totalCalls === 0) return;
  session.rosterWritten = true;
  appendRoster({ k: "roster", ts: Date.now(), session: session.id, tools: [...session.wrapped] });
}

/** TEST ONLY. The session-end lines, which otherwise print only from the exit hook. */
export function __printReportForTests(): void {
  printReport();
}

/** TEST ONLY. The counters as the pulse will see them. */
export function __sessionStatsForTests(): pulse.SessionStats {
  return stats();
}

function stats(): pulse.SessionStats {
  const n = (s: string) => session.verdicts.get(s) ?? 0;
  return {
    totalCalls: session.totalCalls,
    distinctTools: session.toolNames.size,
    gatewayReached: session.gatewayReached,
    reasoningEnabled: session.reasoningEnabled,
    // The install's posture at the end of the session, as Python stamps it from its one resolver:
    // with a key it enforces unless AGENTX_POSTURE says otherwise, whatever one tool was pinned to.
    posture: installPosture(),
    blocks: session.policyBlocks,
    holds: session.holds,
    wouldBlocks: n("WOULD_BLOCK"),
    auditCalls: session.auditCalls,
    auditTools: session.auditTools.size,
  };
}

function installPosture(): "audit" | "enforce" {
  try {
    // Keyless, this package only watches, whatever AGENTX_POSTURE says, so it never asks the
    // resolver (which would print a "Using 'enforce'... to block" line under a watch-only run).
    if (resolveApiKey() === undefined) return "audit";
    return resolvePosture(undefined, true);
  } catch {
    return "audit";
  }
}

/** What one gateway exchange said about the gateway, for the pulse. Never throws. */
export function noteGateway(seen: { answered: boolean; reasoning: boolean | null; posture: "audit" | "enforce" }): void {
  try {
    installHooks();
    if (seen.answered) session.gatewayReached = true;
    // As Python reads it: one "on" wins for the run; "off" only stands if nothing said "on".
    if (seen.reasoning === true) session.reasoningEnabled = true;
    else if (seen.reasoning === false && session.reasoningEnabled !== true) session.reasoningEnabled = false;
    session.posture = seen.posture;
  } catch {
    /* a count is never worth a failed call */
  }
}

/** A call was held for a person. */
export function noteHold(): void {
  session.holds += 1;
}

/** A held call was approved, so it runs. */
export function noteHoldApproved(): void {
  session.holdsApproved += 1;
}

/** The gateway's rules stopped a call. */
export function noteBlock(): void {
  session.policyBlocks += 1;
}

function stderr(line: string): void {
  try {
    process.stderr.write(line + "\n");
  } catch {
    /* a closed stderr is not our problem to raise */
  }
}

/**
 * The session-end line, to stderr, only when something was wrapped and called. Says what it
 * counted ("tool calls", every one of them) and that nothing was blocked, so the count cannot
 * be read as protection.
 */
function printReport(): void {
  if (session.reported || session.totalCalls === 0) return;
  session.reported = true;
  const rule = "─".repeat(60);
  stderr(rule);
  const n = (s: string) => session.verdicts.get(s) ?? 0;
  // Only calls the gateway gave a verdict on count as "checked". A call it never answered
  // (UNCHECKED) or that could not be sent (FAULT) is said separately, never folded in.
  const decided = n("ALLOWED") + n("CHALLENGED") + n("WOULD_BLOCK") + n("HELD");
  const sent = [...session.verdicts.values()].reduce((a, b) => a + b, 0);
  if (sent) {
    // "caught and stopped": the website's word with what happened to the call, as the Python
    // session summary's "Caught, stopped" line.
    // A held call that was approved is one of the allowed ones, and says so. Not "by a person": a key can be let
    // answer its own holds.
    const approved = session.holdsApproved ? ` (${session.holdsApproved} held first, then approved)` : "";
    const parts = [`${n("ALLOWED")} allowed${approved}`, `${n("CHALLENGED")} caught and stopped`];
    // "caught while watching", as the Python summary's "Caught, watching"; not "would have been
    // stopped": a watched scrub is counted here too, and it would have changed the result, not
    // stopped the call.
    if (n("HELD")) parts.push(`${n("HELD")} held for a person and not approved`);
    if (n("WOULD_BLOCK")) parts.push(`${n("WOULD_BLOCK")} caught while watching (${n("WOULD_BLOCK") === 1 ? "it" : "they"} ran)`);
    // Only when the gateway decided something: "checked 0 tool calls: 0 allowed, 0 stopped" over a
    // call that ran unchecked reads as though nothing happened (founder walk, row 8).
    if (decided) stderr(` Your AgentX gateway checked ${plural(decided, "tool call")} across ${plural(session.toolNames.size, "tool")} this run: ${parts.join(", ")}.`);
    if (n("UNCHECKED")) stderr(` ${plural(n("UNCHECKED"), "call")} ran with no check: the gateway did not answer.`);
    if (n("FAULT")) stderr(` ${plural(n("FAULT"), "call")} could not be checked: see the AUDIT lines above.`);
    if (n("REFUSED")) stderr(` ${plural(n("REFUSED"), "call")} did not run: AgentX could not get a verdict (see above).`);
    // A loop breaker's stop: its own line, never counted as checked or stopped by a rule.
    if (n("HALTED")) stderr(` ${plural(n("HALTED"), "call")} halted as a runaway loop.`);
    stderr(" What your agent did:");
  } else {
    stderr(` AgentX watched ${plural(session.totalCalls, "tool call")} across ${plural(session.toolNames.size, "tool")} this run.`);
    stderr(" Watching records and blocks nothing. What your agent did:");
  }
  stderr(`     ${AUDIT_COMMAND}`);
  printSessionNovelty();
  stderr(rule);
}

/**
 * ONE LINE saying how much is new, and NOT the block itself.
 *
 * 🔴 IT USED TO PRINT THE WHOLE BLOCK, AND A FOUNDER WALK IS WHAT KILLED THAT. The common path
 * is run the agent, then read the report. On that path the exit line printed four novelty lines
 * and `audit` printed the same four again, immediately below. Correct by design and tiresome to
 * read.
 *
 * A COUNT AND A POINTER KEEPS BOTH PROPERTIES THE TWO MARKS EXIST FOR. Nothing is eaten: this
 * screen advances only its OWN mark, so `audit` still has the whole thing to say. And nothing is
 * repeated, because the detail only ever lives in one place. Collapsing to a single shared mark
 * would have removed the repetition too, by reintroducing the bug the two marks prevent.
 *
 * Wrapped whole in a try/catch and bounded to the same cheap read `audit` does. This runs while
 * someone else's program is exiting: a novelty line is a nicety, and it must never be the reason
 * a run ends badly.
 */
function printSessionNovelty(): void {
  try {
    const read = readLedger();
    if (!read.readable || !read.rows.length) return;
    const marks = noveltyPath();
    const novelty = readNovelty("session", read.rows, marks);
    // The wording lives in novelty.ts as a pure function, because this call site is inside an
    // exit hook where no test can read what it printed.
    const line = sessionNoveltyLine(novelty);
    if (!line) return;
    stderr(line);
    // Only after the line is actually out. See the note in novelty.ts on not consuming a read.
    advanceMark("session", novelty.current, marks);
  } catch {
    /* a novelty line is never worth a broken exit */
  }
}

async function onBeforeExit(): Promise<void> {
  // `beforeExit` fires again once the awaited send below drains the loop; the flag stops the
  // second pass from sending a second pulse.
  if (session.ending) return;
  session.ending = true;
  writeRoster();
  printReport();
  trimLedger();
  await pulse.onSessionEnd(stats());
}

function onExit(): void {
  // Result lines still waiting for their turn of the event loop: a script that calls a tool and
  // then process.exit() never reaches it, so they are written here, at once.
  drainResults();
  writeRoster();
  printReport();
  if (!session.ending) {
    // process.exit() skipped beforeExit, so nothing async can run now: queue the counts and
    // the next run sends them. One run late is honest; never is a lost install.
    session.ending = true;
    pulse.queuePending(stats());
  }
}

function installHooks(): void {
  if (session.hooked) return;
  if (typeof process === "undefined" || typeof process.on !== "function") return;
  session.hooked = true;
  process.once("beforeExit", () => {
    void onBeforeExit();
  });
  process.on("exit", onExit);
}

/** What a gateway decided about a call, for its ledger row. Absent for a watched call. */
export interface CallVerdict {
  /** ALLOWED, CHALLENGED, WOULD_BLOCK, HALTED (the Python ledger's words), and this package's UNCHECKED, FAULT, HELD, REFUSED. */
  status: string;
  policy?: string;
  posture?: "audit" | "enforce";
}

/** Note a tool as wrapped, for the run's roster (the "could have called" denominator). */
export function noteWrapped(name: string): void {
  try { session.wrapped.add(name); } catch { /* the roster is never worth a failed wrap */ }
}

// Every call this process recorded, whichever copy of this package did (processStore.ts): under `run`
// the app's own wrapped tools are recorded by the app's copy, and run's says at exit whether there were any.
const recorded = processValue("calls/v1", () => ({ calls: 0 }));
export function recordedCalls(): number {
  return recorded.calls;
}

/**
 * Count and record one call. `agentxWatch` calls it for every call; `agentxProtect` calls it with
 * the gateway's verdict. A ledger write that fails is swallowed here, and the call's id still comes
 * back, so its line in the run file is written.
 */
export function recordCall(name: string, args: unknown, description: string | undefined, opts: WatchOptions, verdict?: CallVerdict, links?: () => KeyUse[] | undefined): string {
  installHooks();
  session.totalCalls += 1;
  recorded.calls += 1;
  session.toolNames.add(name);
  if (verdict) session.verdicts.set(verdict.status, (session.verdicts.get(verdict.status) ?? 0) + 1);
  if (!verdict || verdict.posture === "audit") {
    session.auditCalls += 1;
    session.auditTools.add(name);
  }
  // The call's id is made here, not by the ledger write, so the call's line in the run file does
  // not depend on the ledger: a ledger that cannot be written (read-only, held by another process)
  // must not leave a task's reply with no call behind it (code review, feat/ts-evidence).
  const cid = newCallId();
  // The call's line in the run file (runs.ts), started now with the arguments as the call had
  // them, and written once the tool has run (`observeResult`). Only for a call that runs: one the
  // gateway stopped, refused, halted or held gets none, and so takes no place in the queue below.
  if (!verdict || !DID_NOT_RUN.has(verdict.status)) {
    try {
      const pending = beginCall(name, args, { agent: opts.agentId, effect: opts.effect, recordId: opts.recordId, trace: sessionOf() });
      if (pending) {
        pendingCalls.set(cid, pending);
        if (pendingCalls.size > MAX_PENDING_CALLS) pendingCalls.delete(pendingCalls.keys().next().value as string);
      }
    } catch {
      /* the run file is never a tool problem */
    }
  }
  try {
    record(name, args, description, opts, verdict, links, cid);
  } catch {
    /* a ledger problem is never a tool problem; the run file still gets the call's line */
  }
  return cid;
}


// Call lines waiting for their tool to run, by ledger row. A call the gateway stopped never runs,
// so its entry is never taken: the oldest go past this many.
const pendingCalls = new Map<string, PendingCall>();
const MAX_PENDING_CALLS = 4096;

/** protect.ts's hook: what the tool's `verify` found, for the call's line. Never throws. */
export function noteReadBack(cid: string | undefined, word: ReadBack): void {
  if (!cid) return;
  const pending = pendingCalls.get(cid);
  pendingCalls.delete(cid);
  try {
    callReadBack(pending, word);
  } catch {
    /* the run file is never a tool problem */
  }
}

// The run a call is made in (protect.ts owns the trace; it registers this at load, so this module
// does not import it back). Absent when only this module is loaded.
let sessionOf: () => string | undefined = () => undefined;
/** protect.ts's hook: the current run's id, read without its one-time "one run per process" line. */
export function setSessionProvider(fn: () => string | undefined): void {
  sessionOf = fn;
  setTraceProvider(fn);
}

function newCallId(): string {
  const g = globalThis as { crypto?: { randomUUID?: () => string } };
  const id = g.crypto?.randomUUID ? g.crypto.randomUUID() : `${Date.now().toString(16)}${Math.random().toString(16).slice(2)}`;
  return id.replace(/-/g, "").slice(0, 16);
}

/** At most this many of a result's top-level field names are kept (Python `RESULT_FIELDS_MAX`). */
const RESULT_FIELDS_MAX = 20;

/** What a call returned, reduced to its shape (Python `_hook_note.result_shape`). Never the result itself. */
export function resultShape(value: unknown, ok: boolean): ResultShape {
  let text: string;
  if (typeof value === "string") text = value;
  else {
    try {
      text = JSON.stringify(value) ?? String(value);
    } catch {
      text = String(value);
    }
  }
  const shape: ResultShape = { ok, size: text.length, fields: [] };
  if (value && typeof value === "object" && !Array.isArray(value)) {
    // Only a key shaped like a field name is kept (Python `_hook_note.field_names`): a map keyed by
    // its data (an email, a ticket's key PROJ-123, an order number) would put that data in the
    // record. The rest are counted.
    const keys = Object.keys(value as object);
    const named = keys.filter((k) => /^[A-Za-z_][A-Za-z0-9_]{0,39}$/.test(k) && !/\d{3}/.test(k));
    shape.fields = named.sort().slice(0, RESULT_FIELDS_MAX);
    if (keys.length > named.length) shape.otherFields = keys.length - named.length;
  }
  return shape;
}

const pendingResults: (() => void)[] = [];

function drainResults(): void {
  while (pendingResults.length) pendingResults.shift()!();
}

function noteResult(cid: string | undefined, value: unknown, ok: boolean): void {
  if (!cid) return;
  const write = () => {
    try {
      appendResult({ k: "result", ts: Date.now(), cid, ...resultShape(ok ? value : (value instanceof Error ? value.message : value), ok) });
    } catch {
      /* a ledger problem, or a result changed while it is read, is never a tool problem */
    }
  };
  // On the next turn of the event loop, not in the tool's return: the shape reads the whole result
  // (`JSON.stringify` for its size), and the caller should not wait for that. Queued, so an exit
  // before that turn still writes it (`onExit`).
  if (typeof setImmediate !== "function") return write();
  pendingResults.push(write);
  setImmediate(drainResults);
}

/**
 * Run the tool and note what it returned against its row `cid`: a value or a promise's value as
 * ok, a throw or a rejection as an error. What the caller gets back is untouched: the same value,
 * the same promise, the same error.
 */
export function observeResult<R>(cid: string | undefined, run: () => R, opts: { readBack?: boolean } = {}): R {
  // The call's run-file line (runs.ts), if it has one: stamped now, as the tool starts. With a
  // `verify` it stays here until `noteReadBack` says what the check found.
  let pending: PendingCall | undefined;
  if (cid) {
    pending = pendingCalls.get(cid);
    if (pending && opts.readBack) pending.awaitsReadBack = true;
    else pendingCalls.delete(cid);
    callStarted(pending);
  }
  const raised = (err: unknown) => {
    if (cid) pendingCalls.delete(cid);
    try { callRaised(pending, err); } catch { /* never a tool problem */ }
  };
  const returned = (v: unknown, seen: boolean) => {
    try { callReturned(pending, v, seen); } catch { /* never a tool problem */ }
  };
  let out: R;
  try {
    out = run();
  } catch (err) {
    noteResult(cid, err, false);
    raised(err);
    throw err;
  }
  if (out !== null && typeof out === "object" && Object.getPrototypeOf(out) === Promise.prototype) {
    // A plain promise runs once whoever listens, so a second listener costs nothing. Not a
    // subclass: a lazy one (p-lazy) starts its work on its first `.then`.
    (out as unknown as Promise<unknown>).then((v) => { noteResult(cid, v, true); returned(v, true); }, (e) => { noteResult(cid, e, false); raised(e); });
  } else if (out && typeof (out as { then?: unknown }).then === "function") {
    // Any other thenable is left alone: a query builder (Supabase, Knex, a Mongoose Query) runs its
    // query each time `.then` is called, so listening here would send it twice. No shape for it,
    // and its line names no record.
    returned(undefined, false);
  } else {
    noteResult(cid, out, true);
    returned(out, true);
  }
  return out;
}

function record(name: string, args: unknown, description: string | undefined, opts: WatchOptions, verdict: CallVerdict | undefined, links: (() => KeyUse[] | undefined) | undefined, cid: string): string {
  // REDUCE FIRST. Only the shape exists past this line; there is no variable holding a value
  // for the ledger writer to reach.
  const shape = callShape(name, args, description, opts.action);
  const trace = sessionOf();
  const turn = currentRun();
  const model = currentModel();
  // Set by `run --fail-on-catch` for its command (runCi.ts), so the run counts its own catches.
  const runId = (process.env.AGENTX_RUN_ID ?? "").trim().slice(0, 64);
  // Which key this call went out under, one-way: a file made for one key lists only its calls.
  const key = resolveApiKey();
  const row: CallRow = {
    k: "call",
    ts: Date.now(),
    tool: name,
    args: shape.argNames,
    surface: shape.targetClass,
    amount: shape.amount,
    quantity: shape.quantity,
    agent: opts.agentId ?? "",
    ...(verdict ? { status: verdict.status, ...(verdict.policy ? { policy: verdict.policy } : {}), ...(verdict.posture ? { posture: verdict.posture } : {}) } : {}),
    cid,
    ...(trace ? { trace } : {}),
    ...(turn ? { turn } : {}),
    ...(model ? { model } : {}),
    ...(runId ? { runId } : {}),
    ...(key ? { kf: keyFingerprint(key) } : {}),
  };
  const file = ledgerPath();
  const { created } = appendCall(row, file);
  noteKeys(row.agent, name, file, links);
  // 🔴 KEYED ON LEDGER CREATION, AND AN ATTEMPT TO WIDEN THAT WAS REVERTED. Someone upgrading
  // from a version that wrote no mark file already has a ledger, so `created` is false for them
  // forever and they are never told about `.agentx-novelty.json`. The fix tried was to also fire
  // when the MARK file is absent. That is worse: the mark is written only by `advanceMark` at
  // session exit, only when a novelty line was non-empty, and `saveMarkFile` swallows write
  // errors. A process killed with SIGKILL, a read-only directory, or several processes sharing a
  // directory then print this notice on EVERY run, turning a first-run line into a nag. Inferring
  // "already told" from a file a different code path may never write is the defect, not the
  // wording. Creation of the ledger is the one event that happens exactly once, so it stays.
  //
  // The upgrading reader is covered in prose instead: both READMEs name this file and say to
  // ignore it, and `published-surface.test.ts` reddens if either stops.
  if (created && !session.ledgerNoticed) {
    session.ledgerNoticed = true;
    // NAMES BOTH FILES. The novelty mark sits beside the ledger, so a developer who followed this
    // notice exactly still found an untracked `.agentx-novelty.json` in `git status`, or committed
    // one. A notice that lists some of what we write is worse than none, because it reads as all.
    //
    // 🔴 A GITIGNORE LINE IS A PATTERN, NOT A PATH, AND THIS WENT WRONG IN BOTH DIRECTIONS BEFORE
    // SETTLING HERE. First it printed the two default constants, which ignored a moved ledger and
    // named a file that was not there. The fix for that printed the RESOLVED ABSOLUTE paths, which
    // is worse: git anchors any pattern containing a slash to the .gitignore's own directory, so
    // an absolute path matches nothing and both files stay tracked, and on Windows the separator
    // is a backslash, which git reads as an escape. The common case was broken to serve a rare one.
    //
    // The basename of each real path is right in both cases: `.agentx-calls.jsonl` by default, and
    // the moved ledger's own name when someone moved it. It is DERIVED rather than retyped from
    // LEDGER_FILE / NOVELTY_FILE on purpose -- a constant repeated here would be a second copy of
    // the same fact, free to drift, which is the defect class this whole file keeps paying for.
    // 🔴 BOTH FILES ON THE UNCONDITIONAL LINE. Naming the novelty file only on the gitignore
    // line meant that once that line became conditional, a developer whose ledger sits outside
    // the folder was told about one of the two files we write. "A notice that lists some of what
    // we write is worse than none" was already the rule three fixes ago; making another line
    // conditional quietly broke it, and the guard that should have caught it had been weakened.
    stderr(`[agentx] recording wrapped tool calls to ${file} (tool and argument NAMES, never values).`);
    stderr(`[agentx] it also keeps ${noveltyPath()}, which remembers what you have already seen.`);
    // 🔴 NO .gitignore ADVICE HERE, AND THE ABSENCE IS THE DECISION. Four attempts at that one
    // line were each wrong in a different way: the default constants ignored a moved ledger;
    // absolute paths are not valid gitignore patterns at all, so both files stayed tracked; a
    // bare basename ignores nothing when the file sits outside the folder AND matches at every
    // depth, so it can untrack an unrelated `calls.jsonl` someone wants committed; and making
    // the line conditional left the novelty file named nowhere in the suppressed case.
    //
    // Four wrong answers to "what pattern should we print" is not a run of bad luck, it is the
    // question being wrong. We do not know the reader's repository root, whether this folder is
    // even in a repository, or which of several `.gitignore` files would apply. The two lines
    // above say exactly what we do know: which files we write and where. What to do about them
    // is the developer's call, and the READMEs cover the ordinary case in prose, where a wrong
    // guess costs a sentence rather than a silently untracked file.
  }
  return cid;
}

/**
 * A plain function has no `execute`, so returning it untouched leaves a tool that looks wrapped and
 * is not: run from JavaScript with a key, `rm -rf /` ran and the gateway heard nothing. TypeScript's
 * compiler already refuses it; this is for code that compiler never sees. It throws when the tool is
 * wrapped, on the developer's first run, and no tool call is ever at stake. Only a function: a null
 * entry, a client-side tool and any other object still come back untouched.
 */
export function refusePlainFunction(tool: unknown, wrapper: string, name?: string): void {
  if (typeof tool !== "function" || typeof (tool as { execute?: unknown }).execute === "function") return;
  const shown = name || tool.name;
  throw new TypeError(
    `${wrapper}: ${shown ? `'${shown}' is` : "this is"} a plain function, so it cannot be wrapped and nothing ` +
      `would check it. Pass an object with an execute function: { execute: ${shown || "yourFunction"} }, or a ` +
      "Vercel AI SDK tool().",
  );
}

const warnedNotWrapped = new Set<string>();

function hasOtherFunction(tool: object): boolean {
  for (let o: object | null = tool; o && o !== Object.prototype; o = Object.getPrototypeOf(o)) {
    for (const key of Object.getOwnPropertyNames(o)) {
      if (key === "constructor") continue;
      const about = Object.getOwnPropertyDescriptor(o, key);
      if (about && typeof about.value === "function") return true;
    }
  }
  return false;
}

/**
 * An object with no `execute` comes back untouched, and a Vercel AI SDK tool the client or the
 * provider runs has to. `inputSchema` marks one and it stays silent: the schema itself can be a
 * function there, so the functions on it say nothing. Any other object with a function on it
 * (`{ run }`, a LangChain.js tool's `invoke`) looks wrapped and is not, so it says so, once per name;
 * tools with no name are not the same tool, so each says so. A warning and not a throw: an error
 * could stop a valid tool, and this never touches a call. Never raises.
 */
export function warnIfNotWrapped(tool: unknown, wrapper: string, name?: string): void {
  try {
    if (!tool || typeof tool !== "object" || typeof (tool as { execute?: unknown }).execute === "function") return;
    if ("inputSchema" in tool || !hasOtherFunction(tool)) return;
    const own = (tool as { name?: unknown }).name;
    const shown = name || (typeof own === "string" && own) || "";
    if (shown && warnedNotWrapped.has(shown)) return;
    if (shown) warnedNotWrapped.add(shown);
    console.error(
      `[AgentX] ${wrapper}: '${shown || "(unnamed)"}' has no execute function, so it was not wrapped and nothing checks or ` +
        "records its calls. Pass an object with an execute function, or a Vercel AI SDK tool().",
    );
  } catch {
    /* an object that cannot be read is never a tool problem */
  }
}

/**
 * On every `execute` this package wraps, so `agentx run` never checks a call twice. A global
 * symbol: an app's own copy of the package and the copy `npx` runs both read it.
 */
export const WRAPPED = Symbol.for("agentx.wrapped");

/** True when `fn` is an `execute` that `agentxWatch` or `agentxProtect` made. */
export function isWrapped(fn: unknown): boolean {
  return typeof fn === "function" && (fn as unknown as Record<symbol, unknown>)[WRAPPED] === true;
}

export function markWrapped<F extends Function>(fn: F): F {
  Object.defineProperty(fn, WRAPPED, { value: true });
  return fn;
}

/**
 * Wrap one tool. Returns a new object with the same shape; the original is not mutated.
 */
export function agentxWatch<T extends WatchableTool>(tool: T, opts: WatchOptions = {}): T {
  refusePlainFunction(tool, "agentxWatch", opts.name);
  warnIfNotWrapped(tool, "agentxWatch", opts.name);
  // Anything else without an `execute` function comes back untouched: a null or undefined entry
  // in a tools map, a Vercel AI SDK client-side tool, an untyped caller's object. Manufacturing
  // an `execute` for it would make the SDK run the tool server-side and throw inside this
  // wrapper.
  if (!tool || typeof tool.execute !== "function") return tool;
  const original = tool.execute;
  const name = opts.name ?? (typeof tool.name === "string" && tool.name ? tool.name : "(unnamed)");
  noteWrapped(name);
  // A tool a team rule names, changed since this project last ran it, says so once (toolChanges.ts).
  noteToolChange(name, original);
  // Which of the agent's keys this tool's own code uses, for the ledger (credentials.ts): this
  // wrapper's own, handed to each call's record.
  const links = linker(original);
  const description = typeof tool.description === "string" ? tool.description : undefined;
  const execute = function (this: unknown, ...callArgs: any[]) {
    let cid: string | undefined;
    try {
      cid = recordCall(name, callArgs[0], description, opts, undefined, links);
    } catch {
      /* a ledger problem is never a tool problem */
    }
    return observeResult(cid, () => original.apply(this, callArgs));
  };
  markWrapped(execute);
  // The copy keeps the tool's prototype and every own property, so a class-based tool whose
  // `execute` calls `this.query(...)` still finds it: the SDK invokes `wrapped.execute`, so
  // `this` inside the original is this copy.
  const copy = Object.create(Object.getPrototypeOf(tool), Object.getOwnPropertyDescriptors(tool));
  Object.defineProperty(copy, "execute", { value: execute, writable: true, configurable: true, enumerable: true });
  return copy as T;
}

/**
 * Wrap a whole `tools` map, naming each by its key. The Vercel AI SDK shape:
 *
 *     tools: agentxWatchAll({ runSql, sendEmail })
 */
export function agentxWatchAll<T extends Record<string, WatchableTool>>(
  tools: T,
  opts: Omit<WatchOptions, "name"> = {},
): T {
  const out: Record<string, WatchableTool> = {};
  for (const [key, tool] of Object.entries(tools)) {
    out[key] = agentxWatch(tool, { ...opts, name: key });
  }
  return out as T;
}
