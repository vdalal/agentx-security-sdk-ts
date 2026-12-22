/**
 * The request an agent is working on, and what it said at the end: the Python SDK's
 * `agentx_sdk.turn()`, for a TypeScript agent.
 *
 * `turn(text, fn)` runs one turn: every call made inside `fn`, in its async context, carries the
 * turn's run id on its ledger row, until `turn.reply()` or `fn` ends. If `fn` throws, an `end` line
 * names the error's type only. The
 * request and `by`, and the reply's text, go only to the local run file beside the ledger
 * (`<ledger>.runs.jsonl`, the same lines the Python SDK writes); nothing is sent anywhere. The reply's `reasoning` is kept only with
 * AGENTX_KEEP_ARG_VALUES=1, since it holds what the agent saw.
 *
 * Each wrapped call that ran is a `call` line too, as Python writes it, when a task is running or
 * values are kept: its tool, its agent, its argument names, what its `verify` found, the name of the
 * error it threw, and the keyed hash of the record id it returned (`link`, linkKey.ts). With
 * AGENTX_KEEP_ARG_VALUES=1, the argument values and the returned record ids too, by Python's
 * withholding rule (keep.ts). So `agentx match --from-sdk <this file>` checks a TypeScript agent's
 * work as it checks a Python agent's.
 *
 * The run id is random and new on each turn. The ledger never holds the task's own id: the
 * developer chose it, and it can be a ticket number or an address.
 */
import { processStore } from "./processStore";
import * as fs from "fs";
import { dirname } from "path";
import { ledgerPath } from "./ledger";
import { warnOnce } from "./gateway";
import { kept } from "./keep";
import { recordIds, recordLink } from "./linkKey";

export const KEEP_VALUES_ENV = "AGENTX_KEEP_ARG_VALUES";
/** A task's or a reply's text past this is cut, and says so (Python `runs._MAX_TEXT_CHARS`). */
export const MAX_TEXT_CHARS = 4000;
/** The run file's size cap; past it the newest half is kept, from its first task line (Python `runs._MAX_BYTES`). */
export const MAX_RUN_FILE_BYTES = 10 * 1024 * 1024;
/** What a tool may declare it changes (Python `runs.EFFECTS`), for `agentx match`. */
export const EFFECTS = ["books", "cancels"] as const;
export type Effect = (typeof EFFECTS)[number];
/** What `verify` found, in the run file's words. */
export type ReadBack = "confirmed" | "not_confirmed" | "could_not_check";
/** A run of calls between tasks ends after this long with no call (Python `runs._GAP_IDLE_SECONDS`). */
export const GAP_IDLE_MS = 30 * 60 * 1000;
/** Past this many open gaps, the idle ones are dropped (Python `runs._GAPS_SWEEP_AT`). */
const GAPS_SWEEP_AT = 256;

interface Current {
  task: string;
  run: string;
  model?: string;
}

// One store per process, not per copy (processStore.ts): a turn the app's copy opened is the one run's
// copy records the call in.
const current = processStore<Current | null>("turn/v1");

function newId(): string {
  const g = globalThis as { crypto?: { randomUUID?: () => string } };
  const id = g.crypto?.randomUUID ? g.crypto.randomUUID() : `${Date.now().toString(16)}${Math.random().toString(16).slice(2)}`;
  return id.replace(/-/g, "").slice(0, 12);
}

/** The run file beside the ledger. */
export function runFilePath(env: NodeJS.ProcessEnv = process.env): string {
  return ledgerPath(env) + ".runs.jsonl";
}

export function keepingValues(env: NodeJS.ProcessEnv = process.env): boolean {
  return ["1", "true", "yes", "on"].includes(String(env[KEEP_VALUES_ENV] ?? "").trim().toLowerCase());
}

function cut(text: unknown): string {
  const s = text == null ? "" : String(text);
  return s.length > MAX_TEXT_CHARS ? `${s.slice(0, MAX_TEXT_CHARS)} [cut: ${s.length} characters in all]` : s;
}

// The trace this context is in (protect.ts owns it, handed over through wrap.ts). Absent when only
// wrap.ts is loaded: the lines then say `trace: null`, as Python's do with no session.
let traceOf: () => string | undefined = () => undefined;
/** wrap.ts's hook: the current trace, read without any one-time line. */
export function setTraceProvider(fn: () => string | undefined): void {
  traceOf = fn;
}

// Which session a turn runs in (protect.ts owns sessions and registers this at load). Absent when only
// this module is loaded: the turn then runs where it is.
let inTurnSession: <R>(conversation: string | undefined, fn: () => R) => R = (_conversation, fn) => fn();
/** protect.ts's hook: run `fn` in the session of the conversation the turn names. */
export function setTurnSession(fn: <R>(conversation: string | undefined, fn: () => R) => R): void {
  inTurnSession = fn;
}

function trace(): string | null {
  try {
    return traceOf() || null;
  } catch {
    return null;
  }
}

/** The trace this context is in, or undefined (the ledger's `trace`, as call rows carry it). */
export function currentTrace(): string | undefined {
  return trace() ?? undefined;
}

function write(entry: Record<string, unknown>, file: string = runFilePath()): void {
  try {
    // The first write of each kind says what is kept and where, once: the developer asked for it,
    // and should know the file exists and what it holds (Python `runs._say_once`, the same words).
    if ("args" in entry) {
      warnOnce("run-file-values", `[AgentX] Keeping the arguments of each wrapped call, values included, in ${file} (${KEEP_VALUES_ENV} is set). A value under a secret's name is kept as [withheld]. On this machine only; nothing is sent anywhere.`);
    } else {
      warnOnce("run-file", `[AgentX] Keeping the request, the agent's reply and each call's argument names in ${file}, for 'agentx match'. On this machine only; nothing is sent anywhere.`);
    }
    // A turn's first line comes before its first call, so the ledger has not made the folder yet.
    if (!fs.existsSync(file)) fs.mkdirSync(dirname(file), { recursive: true });
    fs.appendFileSync(file, JSON.stringify(entry) + "\n", "utf8");
    if (fs.statSync(file).size > MAX_RUN_FILE_BYTES) cutRunFile(file);
  } catch {
    /* the run file is never worth a failed agent */
  }
}

/**
 * Keep the newest half of the lines, from the first task line in that half, so no task is kept
 * without its start (Python `runs._cut`). Lines before that task line that belong to no task (calls
 * between tasks) need no start, and stay. With no task line in the newer half, it all stays.
 */
export function cutRunFile(file: string): void {
  const lines = fs.readFileSync(file, "utf8").split("\n").filter((l) => l.trim());
  const kept = lines.slice(Math.floor(lines.length / 2));
  const parsed = (l: string): Record<string, unknown> | undefined => {
    try {
      const e = JSON.parse(l);
      return e && typeof e === "object" && !Array.isArray(e) ? e : undefined;
    } catch {
      return undefined;
    }
  };
  let start = kept.findIndex((l) => parsed(l)?.kind === "task");
  let head: string[] = [];
  if (start < 0) start = 0;
  else {
    head = kept.slice(0, start).filter((l) => {
      const e = parsed(l);
      return e !== undefined && (e.task == null || e.task === "");
    });
  }
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, [...head, ...kept.slice(start)].map((l) => l + "\n").join(""), "utf8");
  fs.renameSync(tmp, file);
}

// --- Calls made between tasks (values kept, no task running): one run per gap ---------------------
//
// A gap belongs to the trace, so calls made from other async contexts of the same session stay in
// it. It ends when a turn starts or replies, or after GAP_IDLE_MS with no call.

const gaps = new Map<string, { run: string; last: number }>();
let nextSweep = GAPS_SWEEP_AT;
const NO_TRACE = "\u0000none";

function gapRun(at: string | null): string {
  const now = Date.now();
  const key = at ?? NO_TRACE;
  let gap = gaps.get(key);
  if (!gap || now - gap.last > GAP_IDLE_MS) {
    gap = { run: newId(), last: now };
    if (gaps.size >= nextSweep) {
      for (const [k, g] of gaps) if (now - g.last > GAP_IDLE_MS) gaps.delete(k);
      // When most gaps are still active, the next sweep waits until the map has doubled.
      nextSweep = Math.max(GAPS_SWEEP_AT, 2 * gaps.size);
    }
    gaps.set(key, gap);
  }
  gap.last = now;
  return gap.run;
}

function endGap(): void {
  gaps.delete(trace() ?? NO_TRACE);
}

/** TEST ONLY. */
export function __resetGapsForTests(): void {
  gaps.clear();
  nextSweep = GAPS_SWEEP_AT;
}

export interface TaskOptions {
  /**
   * The conversation's id. Turns with the same id are one run, so the gateway's loop and repeat checks
   * and a limit counted by session see the whole conversation. Do not pass a new id per message. With no
   * id, each turn is checked on its own. Kept in the run file only.
   */
  id?: string;
  /** Who asked: the person or system that gave the agent the request. Kept in the run file only. */
  by?: string;
  /** The model the agent runs on for this turn, as your model client names it: recorded on each call's ledger row. */
  model?: string;
}

/** Options for `turn()`. */
export type TurnOptions = TaskOptions;

/** The turn's state and its request line, made from `text` and `opts` (Python `runs._begin`). */
function begin(text: string, opts: TaskOptions): Current {
  const taskId = opts.id != null && String(opts.id) !== "" ? String(opts.id) : newId();
  const run = newId();
  const model = opts.model != null && String(opts.model) !== "" ? String(opts.model).slice(0, 200) : undefined;
  const state: Current = { task: taskId, run, ...(model ? { model } : {}) };
  endGap();
  const entry: Record<string, unknown> = { kind: "task", time: new Date().toISOString(), task: taskId, run, trace: trace(), text: cut(text) };
  if (opts.by != null && String(opts.by) !== "") entry.by = cut(opts.by);
  write(entry);
  return state;
}

/** The reply line for the turn `now`, and its end in this async context (Python `runs._end_with_reply`). */
function endWithReply(now: Current, text: string, opts: ReplyOptions): void {
  const entry: Record<string, unknown> = { kind: "reply", time: new Date().toISOString(), task: now.task, run: now.run, trace: trace(), text: cut(text) };
  if (opts.reasoning != null && String(opts.reasoning) !== "" && keepingValues()) entry.reasoning = cut(opts.reasoning);
  write(entry);
  current.enterWith(null);
  endGap();
}

/** One turn, handed to `turn()`'s function: its id, and `reply()` for the agent's answer. */
export class Turn {
  /** The turn's id: the one given in `opts.id`, or a new one. */
  readonly id: string;
  /** @internal */
  readonly state: Current;
  /** @internal */
  ended = false;

  /** @internal */
  constructor(state: Current) {
    this.state = state;
    this.id = state.task;
  }

  /**
   * Record what the agent told the person, and end the turn: the claim `agentx match` checks
   * against the records. Called after the turn ended (a second reply, or after its function
   * returned), nothing is kept and stderr says so once.
   */
  reply(text: string, opts: ReplyOptions = {}): void {
    if (this.ended) {
      warnOnce("turn-reply-after-end", "[AgentX] A turn's reply() was called after the turn had ended (a second reply, or after its function returned), so the reply was not kept.");
      return;
    }
    this.ended = true;
    endWithReply(this.state, text, opts);
  }
}

/**
 * Run one turn: the request the agent is working on (`text`), and `fn`, the agent's work for it.
 * Every call made inside `fn`, in its async context, is recorded as part of the turn;
 * `turn.reply(answer)` records what the agent told the person. The turn ends when `fn` returns or
 * throws, whether or not it replied. If `fn` throws, the run file says the turn ended on an error,
 * by the error's type only (`TypeError`), never its message, and the error is thrown on as before.
 * Returns what `fn` returns.
 *
 *     await turn("Book Ana a cleaning on Friday", async (t) => {
 *       ...
 *       t.reply("Booked Ana for Friday at 10:00.");
 *     }, { id: conversationId, by: "support inbox" });
 *
 * The request, `by` and the reply go only to the local run file beside the ledger; nothing is
 * sent anywhere.
 */
export async function turn<T>(text: string, fn: (turn: Turn) => T | Promise<T>, opts: TurnOptions = {}): Promise<T> {
  endGap(); // calls made before the turn, in the session they had
  return inTurnSession(opts.id != null && String(opts.id) !== "" ? String(opts.id) : undefined, () => runTurn(text, fn, opts));
}

async function runTurn<T>(text: string, fn: (turn: Turn) => T | Promise<T>, opts: TurnOptions): Promise<T> {
  const state = begin(text, opts);
  const t = new Turn(state);
  return current.run(state, async () => {
    try {
      return await fn(t);
    } catch (err) {
      if (!t.ended) {
        t.ended = true;
        write({ kind: "end", time: new Date().toISOString(), task: state.task, run: state.run, trace: trace(), error: errorName(err) });
      }
      throw err;
    } finally {
      t.ended = true;
      endGap();
    }
  });
}

export interface ReplyOptions {
  /** The model's own summary of its reasoning, when your model client gives one. Kept only with AGENTX_KEEP_ARG_VALUES=1. */
  reasoning?: string;
}

// The TypeScript SDK's one way in is `turn()`: the package exports no task() or reply(). These two
// TEST-ONLY helpers start and end a turn without a function around it, so the run-file tests can
// drive the same lines `turn()` writes.

/** TEST ONLY. Starts a turn in this async context, as `turn()` does, with no function around it. */
export function __task(text: string, opts: TaskOptions = {}): string {
  const state = begin(text, opts);
  current.enterWith(state);
  return state.task;
}

/** TEST ONLY. Ends the turn running in this async context with a reply; with none, keeps nothing. */
export function __reply(text: string, opts: ReplyOptions = {}): void {
  const now = current.getStore();
  if (!now) {
    warnOnce("no-task-reply", "[AgentX] A reply was given with no turn running here, so it was not kept. Use t.reply() inside turn().");
    return;
  }
  endWithReply(now, text, opts);
}

/** The run id of the task running in this async context, or undefined: the ledger's `turn`. */
export function currentRun(): string | undefined {
  return current.getStore()?.run;
}

/** The model the running task named, or undefined. */
export function currentModel(): string | undefined {
  return current.getStore()?.model;
}

// --- Call lines (Python `runs.note_call_later`) -----------------------------------------------------

/** A call's line, started when its ledger row is written and finished once the tool has run. */
export interface PendingCall {
  entry: Record<string, unknown>;
  keep: boolean;
  tool: string;
  recordId?: string;
  ledger: string;
  file: string;
  /** Set when the tool has a `verify`: the line waits for what it found. */
  awaitsReadBack: boolean;
  written: boolean;
}

export interface CallInfo {
  agent?: string;
  effect?: unknown;
  /** The returned field that holds the record id (Python `record_id=`), such as "id" or "ticket.id". */
  recordId?: string;
  trace?: string;
}

/**
 * Start a call's line, in the caller's context: its task and run, its trace, its argument names
 * and, with values kept, the values as the call had them. Undefined when nothing is to be written
 * (no task running and AGENTX_KEEP_ARG_VALUES unset). Never throws.
 */
export function beginCall(tool: string, args: unknown, info: CallInfo = {}): PendingCall | undefined {
  try {
    const now = current.getStore();
    const keep = keepingValues();
    if (!now && !keep) return undefined;
    const at = info.trace ? info.trace : trace();
    const record: Record<string, unknown> =
      args && typeof args === "object" && !Array.isArray(args) ? (args as Record<string, unknown>) : {};
    const names = Object.keys(record).sort();
    const entry: Record<string, unknown> = {
      kind: "call", time: new Date().toISOString(), task: now ? now.task : null, run: now ? now.run : gapRun(at),
      trace: at, tool, arg_names: names,
    };
    if ((EFFECTS as readonly unknown[]).includes(info.effect)) entry.effect = info.effect;
    if (info.agent != null && String(info.agent) !== "") entry.agent = String(info.agent);
    // The values now: an agent that reuses one argument object and changes it for its next call
    // would otherwise have the changed value recorded for this one.
    if (keep) entry.args = Object.fromEntries(names.map((k) => [k, kept(k, record[k])]));
    const ledger = ledgerPath();
    return { entry, keep, tool, recordId: info.recordId, ledger, file: ledger + ".runs.jsonl", awaitsReadBack: false, written: false };
  } catch {
    return undefined;
  }
}

/** The tool is about to run: the line carries this time, not the time it is written. */
export function callStarted(p: PendingCall | undefined): void {
  if (p) p.entry.time = new Date().toISOString();
}

function finish(p: PendingCall): void {
  if (p.written) return;
  p.written = true;
  write(p.entry, p.file);
}

/**
 * What the tool returned: the record id it names, as a keyed hash (`link`), and the id itself only
 * with values kept; nothing else it returned. `seen` is false when the result could not be read (a
 * thenable that is not a plain promise). Written now, unless a `verify` is still to say what it
 * found. Never throws.
 */
export function callReturned(p: PendingCall | undefined, value: unknown, seen = true): void {
  if (!p) return;
  try {
    if (seen) {
      const ids = recordIds(value, p.tool, p.recordId);
      const link = ids.length ? recordLink(ids, p.ledger) : undefined;
      if (link) p.entry.link = link;
      if (p.keep && ids.length) p.entry.records = Object.fromEntries(ids.map(([f, v]) => [f, kept(f, v)]));
    }
  } catch {
    /* a result that cannot be read names no record */
  }
  if (!p.awaitsReadBack) finish(p);
}

// An error's name is the developer's text: kept short.
const MAX_RAISED_NAME = 100;

/**
 * What a thrown value is called, as Python names `type(e).__name__`: one rule for every place the
 * SDK names an error (a tool that threw, a `verify` that threw). Never throws.
 */
export function errorName(err: unknown): string {
  let name = "Error";
  try {
    // The error's own name first, unless it is only the inherited "Error": a fetch timeout says
    // "TimeoutError", and a library's error keeps its name in a minified bundle. Then the class,
    // as Python names `type(e).__name__`: `class BookingConflict extends Error {}` inherits name
    // "Error". A thrown plain object is named by its `name` field, else "Object", never "Error".
    const obj = err !== null && typeof err === "object" ? (err as { name?: unknown; constructor?: { name?: string } }) : undefined;
    const own = obj && typeof obj.name === "string" ? obj.name : "";
    const cls = obj?.constructor?.name || "";
    if (own && own !== "Error") name = own;
    else if (cls && cls !== "Error" && cls !== "Object") name = cls;
    else if (err instanceof Error) name = "Error";
    else if (obj) name = "Object";
    else name = typeof err;
  } catch {
    /* the name is all that is kept; with none, "Error" */
  }
  return String(name).slice(0, MAX_RAISED_NAME);
}

/** The tool threw: its work may still have landed, so it is a call like any other, marked with the error's name. */
export function callRaised(p: PendingCall | undefined, err: unknown): void {
  if (!p) return;
  p.entry.raised = errorName(err);
  finish(p);
}

/** What `verify` found; the line is written. */
export function callReadBack(p: PendingCall | undefined, word: ReadBack): void {
  if (!p) return;
  p.entry.read_back = word;
  finish(p);
}
