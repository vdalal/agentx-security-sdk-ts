/**
 * `agentxProtect(tool)`: with an AgentX key, the gateway decides each call before it runs.
 * Without a key it records the call and runs it, exactly as `agentxWatch` does, plus the tool's
 * `verify` if it has one.
 *
 * WITH A KEY THIS IS THE PYTHON `@agentx_protect` EXPERIENCE, ported line by line from
 * `agentx_sdk/decorators.py`: with a key, the experience is the same in both languages. The
 * same lines on stdout and stderr, the same block string
 * handed to the model, the same wait for a person on a held call, the same environment
 * variables. `gateway.ts` holds the request and the reading of the answer.
 *
 * WHERE IT CANNOT BE THE SAME, said here so nobody has to find it:
 *  - A block is RETURNED as a string, the shape a Vercel AI SDK tool hands back to the model.
 *    Python raises for a tool whose return type is not a string; TypeScript has no return type at
 *    run time to read. `isBlock(result)` tells the caller's code which results were blocks.
 *  - The wrapped `execute` is async, because asking the gateway is. A tool that returned a value
 *    synchronously now returns a promise of it; the Vercel AI SDK awaits either.
 *  - No local checks: when the gateway cannot answer, AGENTX_FAIL_MODE decides (open runs the
 *    tool unchecked and says so; closed refuses it).
 *  - A retry names the block it answers by putting `receipt_id` in its arguments, as a Python
 *    caller passes `receipt_id=` (see `takeReceipt`). Only a receipt this process handed out is
 *    taken; any other `receipt_id` is the tool's own argument and is left alone.
 */
import { createHash } from "crypto";
import { processStore, processValue } from "./processStore";
import {
  buildPayload, callEnvironment, cleanVerdict, expireHold, flattenQuery, stripControl, gatewayAnswered, getStatus, hitlTimeoutSeconds, maxCognitiveTurns,
  noVerdictWords, postEvaluate, resolveApiKey, resolveFailMode, resolveGatewayUrl, resolvePosture,
  sanitizeDetail, warnOnce, watchSource, HITL_POLL_INTERVAL_S, type GatewayConfig, type Posture,
} from "./gateway";
import { checkCallKey, currentCallKey, setRunStarter } from "./useKey";
import { markWrapped, noteBlock, noteGateway, noteHold, noteHoldApproved, noteReadBack, noteWrapped, observeResult, recordCall, refusePlainFunction, setSessionProvider, warnIfNotWrapped, type WatchableTool, type WatchOptions } from "./wrap";
import { appendBlankNote, appendUnconfirmed, callRowsWritten } from "./ledger";
import { errorName, setTurnSession } from "./runs";
import { AUDIT_COMMAND, HOLDS_COMMAND } from "./report";
import { noteToolChange } from "./toolChanges";
import { recordTeamRuleStop } from "./rulesForAgent";
import { held, heldToSend, linker, markSent, refOf, type KeyUse } from "./credentials";
import { environmentFields, failedDecision, forKeys } from "./environments";
import { BLANK_IDENTIFIER_COLUMNS, BLANK_NOTE_NO_NAMES, honouredTargets, pyList, scrubResult, unhonouredTargets } from "./scrub";

export interface ProtectOptions extends WatchOptions {
  /** 'enforce' or 'audit'. Unset: a key enforces, no key watches. Beats AGENTX_POSTURE. */
  posture?: string;
  /** The gateway address. Beats AGENTX_GATEWAY_URL and ./.env. Default http://localhost:8000. */
  gatewayUrl?: string;
  /**
   * Groups calls into one run for the gateway's loop checks. Default: the enclosing
   * `agentxSession`'s run, or, outside one, one run for the whole process (a script).
   */
  traceId?: string;
  /**
   * Peers that share one budget: the gateway adds up their spend (Python `budget_pool_id`).
   * Beats AGENTX_BUDGET_POOL_ID. Unset: no pooling.
   */
  budgetPoolId?: string;
  /**
   * Reads the change back after the tool has run: `verify(args, result)`, and exactly `true` means
   * confirmed. Anything else tells the agent the change is not confirmed, an error in `verify`
   * tells it the result is unknown, and both tell it not to report the call as done and not to
   * repeat it. The tool's own result is withheld, a line is printed, and the audit screen counts
   * it. Runs in this process with your credentials, needs no key, and acts while watching too,
   * because you asked for it on this tool and the call has already run. It does not run when the
   * call was stopped or when the tool threw.
   */
  verify?: (args: any, result: any) => unknown;
}

/** Thrown when the gateway (or, offline, this process) stops an agent repeating a refused call. Python `AgentXCircuitBreakerTripped`. */
export class AgentXCircuitBreakerTripped extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AgentXCircuitBreakerTripped";
  }
}

const BLOCK_PREFIX = "🚨 [AgentX Security Block]";
const DEFAULT_INSTRUCTION = "Your request has been blocked. Revise the action to a safe form and retry your tool execution turn immediately.";

/** A team rule that counts calls stopped it: retrying at once is stopped again, so the agent is told to
 * wait (Python's `_limit_instruction`, the same words). */
export function limitInstruction(retryAfter: string): string {
  return `This call is past a limit your team set. Do not retry it before ${retryAfter.replace("T", " ").replace(/Z$/, "")} UTC: do other work meanwhile, or stop and report when it can run.`;
}

/** The block string the model reads, character for character Python's `_format_block_payload`. */
export function formatBlock(policy: string, receiptId: string, challenge: string, safePath?: string, instruction: string = DEFAULT_INSTRUCTION): string {
  // A blank one (an org override of only spaces) gives no label with nothing after it.
  const safe = endSentence(safePath) ? ` Safe alternative: ${endSentence(safePath)}` : "";
  return `${BLOCK_PREFIX} | policy: '${policy}' | receipt_id: '${receiptId}' | Challenge/Constraint: ${challenge}${safe} System Instruction: ${instruction}`;
}

/**
 * What the agent reads when its held call is denied or dismissed: `instruction`, then, when the rule names
 * the safe way to do it (a team rule's `safe_alternative`, sent as `safe_path` on the hold), that alternative
 * in the words a stop uses, ending with a full stop as the rule's line does. Python `_with_safe_alternative`.
 */
export function withSafeAlternative(instruction: string, safePath: unknown): string {
  if (typeof safePath !== "string" || !endSentence(safePath)) return instruction;
  return `${instruction} Safe alternative: ${endSentence(safePath)}`;
}

/**
 * Python `_end_sentence`: spaces, tabs and line ends stripped (not `trim()`, which drops characters
 * Python's `strip()` keeps), then a full stop unless it ends a sentence already; "" for none.
 */
export function endSentence(text: unknown): string {
  const s = String(text ?? "").replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "");
  return !s || ".!?".includes(s.slice(-1)) ? s : `${s}.`;
}

// How a held call that did not run starts: `onHold` hands back one of these as JSON (`pyJson`).
const NOT_APPROVED = [
  "AgentX Human Override Denied",
  "AgentX Human Escalation Dismissed",
  "AgentX Held Call Replaced",
  "AgentX Human Approval Unavailable",
  "AgentX Human Escalation Timed Out",
  "Unauthorized Polling",
].map((error) => `{"error": ${JSON.stringify(error)}`);
// How a call nothing decided starts: the gateway refused the key or the request, or cannot be used.
const NO_VERDICT = "AgentX System Error: ";

/**
 * Whether a protected tool's result is an AgentX stop rather than the tool's own answer (Python
 * `is_block`): a block, a held call no person approved, or a call nothing decided, such as when the
 * gateway refuses the key (`isNoVerdict`). The tool did not run.
 */
export function isBlock(result: unknown): boolean {
  return typeof result === "string" && (result.startsWith(BLOCK_PREFIX) || NOT_APPROVED.some((start) => result.startsWith(start)) || isNoVerdict(result));
}

/**
 * Whether nothing decided the call: the gateway refused the key or the request, could not be used, or
 * could not be reached with AGENTX_FAIL_MODE=closed (Python's `.no_verdict`). Fix the key or the
 * gateway; changing the call does not help.
 */
export function isNoVerdict(result: unknown): boolean {
  return typeof result === "string" && (result.startsWith(NO_VERDICT) || blockDetailsByText.get(result)?.receiptId === "failclosed-no-engine");
}

// NEVER "FAILED", AND NEVER "NOT EXECUTED". The call ran. An agent told it failed retries, and if
// the write did land, or is only slow, that retry is the double refund. So both messages say the
// same two things: do not report it as done, and do not repeat it. The tool's own result is left
// out of both, because its "success" is the word the model would repeat.
const UNCONFIRMED_PREFIX = "⚠️ [AgentX Unconfirmed]";

/** The sentence the model reads, character for character Python's `_unconfirmed_message`. */
export function unconfirmedMessage(tool: string, reason: "not_confirmed" | "could_not_check"): string {
  if (reason === "could_not_check") {
    return `${UNCONFIRMED_PREFIX} '${tool}' ran, but the read-back itself failed, so the result is unknown. Do not report this as done, and do not repeat the call. Tell the user it is unconfirmed.`;
  }
  return `${UNCONFIRMED_PREFIX} '${tool}' ran, but reading it back did not show the change. Do not report this as done. Do not repeat the call until you have checked the current state. Tell the user it is unconfirmed.`;
}

/** True if a protected tool ran and its `verify` did not confirm the change. Never true of a block: nothing was stopped. */
export function isUnconfirmed(result: unknown): boolean {
  return typeof result === "string" && result.startsWith(UNCONFIRMED_PREFIX);
}

/** The parts of a block, for the caller's code (Python's `AgentXBlock` attributes). */
export interface BlockDetails {
  policy: string;
  receiptId: string;
  challenge: string;
  safePath?: string;
  /** When a team rule that counts calls ("at most 20 in any hour") stopped it: the UTC time the next
   * call can run, "2026-12-07T14:32:05Z" (Python's `AgentXBlock.retry_after`). */
  retryAfter?: string;
}

const RETRY_AFTER_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** The `retry_after` a gateway reply carries, only in that exact shape (Python's `retry_after_of`). */
export function retryAfterOf(body: Record<string, unknown>): string | undefined {
  const v = body.retry_after;
  return typeof v === "string" && RETRY_AFTER_RE.test(v) ? v : undefined;
}

// A block is a string, so its parts cannot ride on it as Python's `AgentXBlock` attributes do.
// They are kept here, keyed by the exact string this process returned, and read back by
// `blockDetails`. Never parsed out of the text: a challenge can contain any words, so the text
// cannot be split back reliably. Bounded, oldest first out.
const BLOCK_DETAILS_MAX = 256;
const blockDetailsByText = new Map<string, BlockDetails>();
/**
 * The scrub each call was given, for the tool's own `toModelOutput` to be cleaned the same way.
 * By the call's `toolCallId` first: the AI SDK keeps it in the chat history and hands it to
 * `toModelOutput` (v6: `toModelOutput({ toolCallId, input, output })`), so a history rebuilt from
 * the browser's copy on the next turn is still found (review). By the result object as well, for
 * AI SDK v5, which calls `toModelOutput(output)` with no id; there, one object returned by two
 * calls carries both calls' categories. Bounded, oldest first out.
 */
const SCRUB_CALLS_MAX = 1024;
const scrubTargetsByCall = new Map<string, unknown[]>();
const scrubTargetsByOutput = new WeakMap<object, unknown[]>();

function rememberScrub(toolCallId: unknown, output: unknown, targets: unknown[]): void {
  if (typeof toolCallId === "string" && toolCallId) {
    // Added to, never replaced: a provider that reuses ids (a local server sending "call_0" every
    // time) would otherwise let one call's categories stand in for another's (review).
    const had = scrubTargetsByCall.get(toolCallId) ?? [];
    scrubTargetsByCall.delete(toolCallId);
    scrubTargetsByCall.set(toolCallId, [...new Set([...had, ...targets])]);
    if (scrubTargetsByCall.size > SCRUB_CALLS_MAX) scrubTargetsByCall.delete(scrubTargetsByCall.keys().next().value as string);
  }
  if (output && typeof output === "object") {
    const had = scrubTargetsByOutput.get(output as object) ?? [];
    scrubTargetsByOutput.set(output as object, [...new Set([...had, ...targets])]);
  }
}

/** The categories for one `toModelOutput` call, in either AI SDK shape, or undefined. */
function scrubFor(arg: unknown): unknown[] | undefined {
  if (arg && typeof arg === "object" && "toolCallId" in arg && "output" in arg) {
    const { toolCallId, output } = arg as { toolCallId?: unknown; output?: unknown };
    const byId = typeof toolCallId === "string" ? scrubTargetsByCall.get(toolCallId) : undefined;
    const byOutput = output && typeof output === "object" ? scrubTargetsByOutput.get(output as object) : undefined;
    // A v5 result that itself carries `toolCallId` and `output` keys reaches here as the result.
    const byArg = scrubTargetsByOutput.get(arg as object);
    // The call's own id wins on v6: a cached result shared by two calls carries both calls'
    // categories in the object map, and would redact more than this call was asked (review).
    const all = byId ? [...byId, ...(byArg ?? [])] : [...(byOutput ?? []), ...(byArg ?? [])];
    return all.length ? [...new Set(all)] : undefined;
  }
  return arg && typeof arg === "object" ? scrubTargetsByOutput.get(arg as object) : undefined;
}

// Parts of a `toModelOutput` "content" result that carry base64 bytes. Never cleaned: a digit run
// inside an image's base64 reads as a phone about once in a hundred screenshots, and a redaction
// there breaks the image rather than removing anyone's data (review).
const MEDIA_PART_TYPES = new Set(["media", "image-data", "file-data", "image", "file"]);

function scrubModelOutput(made: unknown, targets: unknown[]): { value: unknown; unreadable: boolean } {
  const m = made as { type?: unknown; value?: unknown } | null;
  if (m && typeof m === "object" && m.type === "content" && Array.isArray(m.value)) {
    let unreadable = false;
    const parts = m.value.map((part: unknown) => {
      const t = part && typeof part === "object" ? (part as { type?: unknown }).type : undefined;
      if (typeof t === "string" && MEDIA_PART_TYPES.has(t)) return part;
      const done = scrubResult(part, targets);
      unreadable = unreadable || done.unreadable;
      return done.value;
    });
    return { value: { ...m, value: parts }, unreadable };
  }
  return scrubResult(made, targets);
}

/** Receipts this process handed out on a block: the only `receipt_id` values a retry may carry. */
const issuedReceipts = new Set<string>();

function remember(text: string, details: BlockDetails): string {
  blockDetailsByText.delete(text);
  blockDetailsByText.set(text, details);
  if (blockDetailsByText.size > BLOCK_DETAILS_MAX) blockDetailsByText.delete(blockDetailsByText.keys().next().value as string);
  if (details.receiptId) {
    issuedReceipts.delete(details.receiptId);
    issuedReceipts.add(details.receiptId);
    if (issuedReceipts.size > BLOCK_DETAILS_MAX) issuedReceipts.delete(issuedReceipts.values().next().value as string);
  }
  return text;
}

/**
 * The policy, receipt, challenge and safe alternative of a block this process returned, or null
 * for anything else (a tool's own answer, a block from another process, or a held call no person
 * approved or a refused key: `isBlock` is true for those two, and there is nothing to revise and send
 * again).
 *
 *     const out = await tools.runSql.execute({ sql });
 *     const block = blockDetails(out);
 *     if (block) await tools.runSql.execute({ sql: revised, receipt_id: block.receiptId });
 */
export function blockDetails(result: unknown): BlockDetails | null {
  if (typeof result !== "string") return null;
  const d = blockDetailsByText.get(result);
  return d ? { ...d } : null;
}

/**
 * A retry's `receipt_id`, taken out of the arguments before anything reads them (Python pops
 * the `receipt_id` keyword for the same reason: the tool never sees it, and the gateway gets
 * the call as the tool would). Only a receipt this process issued is taken. A tool whose own
 * argument is called `receipt_id` keeps it, and so does a model that made one up.
 */
function takeReceipt(args: unknown): { args: unknown; receiptId?: string } {
  if (!args || typeof args !== "object" || Array.isArray(args)) return { args };
  const value = (args as Record<string, unknown>).receipt_id;
  if (typeof value !== "string" || !issuedReceipts.has(value)) return { args };
  const { receipt_id: _taken, ...rest } = args as Record<string, unknown>;
  return { args: rest, receiptId: value };
}

// Every line a wrapped call prints goes to stderr, like Python's: it runs inside the developer's
// own process, whose stdout may be a stdio MCP server's JSON-RPC stream or piped data, and a line
// there made an MCP client drop the session. stderr reaches the same terminal. The CLI (cli.ts)
// keeps stdout for its own screens.
function out(line: string): void {
  err(line);
}
function err(line: string): void {
  try {
    process.stderr.write(line + "\n");
  } catch {
    /* nor a closed stderr */
  }
}

function newId(): string {
  const g = globalThis as { crypto?: { randomUUID?: () => string } };
  if (g.crypto?.randomUUID) return g.crypto.randomUUID();
  return `${Date.now().toString(16)}-${Math.random().toString(16).slice(2)}`;
}

/**
 * WHERE A RUN STARTS IS SAID BY THE DEVELOPER, NEVER INFERRED. The gateway's loop breaker, read
 * budget and per-run memories all key on the trace, so the trace must cover one run: one user's
 * conversation, not a whole server (eight users' ordinary calls on one trace tripped the breaker
 * for the last four, review round 1) and not one model turn.
 *
 * Inferring the run from the async context was tried and does not hold (review round 2):
 * `AsyncLocalStorage.enterWith` binds the HTTP parser before Node 24, so requests on one
 * keep-alive socket shared a trace, and on Node 24 it does not reach the caller, so each
 * `generateText` turn was its own run. Same code, different runs by Node version.
 *
 * So: inside `agentxSession(fn)` the calls are one run (`AsyncLocalStorage.run`, which holds on
 * every Node version). Outside one, the process is one run, which is what a Python script gets
 * from its ContextVar, and the first call that uses it SAYS so, once (review round 3). Saying it
 * on the first use is a fact about the call; saying it only when two calls overlap was itself an
 * inference, and it missed a server whose requests never overlap and fired on a script whose
 * model asked for two tools at once. A call given its own `traceId` never reaches this.
 */
interface Spend {
  /** What the developer reported through `recordSpend`. Authoritative when non-zero. */
  reportedTokens: number;
  reportedCostUsd: number;
  /** The fallback: a quarter of the characters sent, per call (Python `auto_tokens_estimate`). */
  estimatedTokens: number;
  /** The part of reportedTokens a copy that counts per session also filed under a session (0.2.14 on). */
  reportedViaSessions?: number;
}
const newSpend = (): Spend => ({ reportedTokens: 0, reportedCostUsd: 0, estimatedTokens: 0 });

// One store per process, not per copy (processStore.ts): a session the app's copy opened is the one
// run's copy files the call under.
// `by`: what started it when the app did not, a `turn()` or a `useKey` block. Absent: the app's own.
interface Session {
  trace: string;
  spend: Spend;
  by?: "turn" | "key";
  /** The conversation id the running turn was given: a `useKey` block inside it finds that conversation under its key. */
  conversation?: string;
}
const traces = processStore<Session>("session/v1");
/**
 * The session of each conversation a `turn()` named, least recently used first (Python
 * `runs._conversations`). In memory only, and the id is never sent anywhere.
 */
const conversations = processValue("conversations/v1", () => new Map<string, string>());
export const MAX_CONVERSATIONS = 1000;
// Spend belongs to the run, as the trace does: inside `agentxSession` it is that session's,
// outside one it is the process's (a Python process keeps one total for the same reason). The
// process's own run, its spend, and whether the developer said where runs begin are one object per
// process (processStore.ts), so a `recordSpend` or `newSession` made through the app's copy
// reaches the protect() run's copy installed: else the budget ceiling never sees the reported spend.
const proc = processValue("process/v1", () => ({ trace: "", spend: newSpend(), runSaid: false }));

function currentSpend(): Spend {
  return traces.getStore()?.spend ?? proc.spend;
}

/**
 * The tokens the gateway's budget ceiling reads are the SESSION's (since 0.2.14; Python
 * `_session_tokens_of`): session (trace) -> its reported and estimated tokens, the most recently used last,
 * at most SESSION_TOKENS_KEPT (a dropped one starts again at 0, as a dropped conversation does). One total
 * per process would hold every customer on a server once their sum passed the ceiling. The dollar total
 * stays the run's `Spend`.
 */
interface Tokens { reported: number; estimated: number }
const sessionTokens = processValue("session-tokens/v1", () => new Map<string, Tokens>());
export const SESSION_TOKENS_KEPT = 1000;

function tokensOf(trace: string): Tokens {
  const mine = sessionTokens.get(trace) ?? { reported: 0, estimated: 0 };
  sessionTokens.delete(trace);
  sessionTokens.set(trace, mine); // put back last: now the most recently used
  for (const oldest of sessionTokens.keys()) {
    if (sessionTokens.size <= SESSION_TOKENS_KEPT) break;
    sessionTokens.delete(oldest);
  }
  return mine;
}

/** The run in force, read without the "one run for the whole process" line (as the ledger reads it). */
function runTrace(): string {
  const have = traces.getStore();
  if (have) return have.trace;
  if (!proc.trace) proc.trace = newId();
  return proc.trace;
}

/**
 * Report this run's REAL model spend, so the gateway's budget ceiling sees true usage (Python
 * `record_spend`). Call it after each completion with your provider's own TOTAL, which on a
 * reasoning model includes the thinking tokens you cannot otherwise see:
 *
 *     recordSpend(result.usage.totalTokens);
 *
 * Without it the SDK sends an estimate from the length of each call, which sees one tool call
 * and never your prompt, history or thinking, so it undercounts on every model. The dollar
 * ceiling has no estimate at all: it works only once you pass `costUsd`.
 */
export function recordSpend(tokens: number = 0, costUsd: number = 0): void {
  const s = currentSpend();
  if (Number.isFinite(tokens) && tokens) {
    s.reportedTokens += Math.trunc(tokens);
    // What this copy counted per session too, so a report from an older copy of the SDK on the same run
    // (one that writes reportedTokens only) can be told apart in decide().
    s.reportedViaSessions = (s.reportedViaSessions ?? 0) + Math.trunc(tokens);
    // And to the session in force, which is what the ceiling reads: call it inside the turn whose
    // model call it was.
    tokensOf(runTrace()).reported += Math.trunc(tokens);
  }
  if (Number.isFinite(costUsd) && costUsd) s.reportedCostUsd += costUsd;
}

// `proc.runSaid`: set once the developer starts a run themselves outside `agentxSession`
// (`newSession`): they have said where runs begin, so the "one run for the whole process"
// line is no longer true.

function currentTrace(): string {
  const have = traces.getStore();
  if (have) return have.trace;
  if (!proc.trace) proc.trace = newId();
  if (!proc.runSaid) warnOnce("process-run",
    "[AgentX] Calls outside agentxSession share one run for this whole process, so your gateway's loop and repeat checks see them together. Right for a script. On a server, give each request a turn() with its conversation's id, or wrap each conversation: agentxSession(async () => { ... }).");
  return proc.trace;
}

// The ledger's `session` on each call row: the run this call is made in, read without the "one run
// for the whole process" line (that line is about the gateway's checks, and a watched call never
// reaches the gateway).
setSessionProvider(() => {
  const have = traces.getStore();
  if (have) return have.trace;
  if (!proc.trace) proc.trace = newId();
  return proc.trace;
});

/**
 * Start a new run: inside `agentxSession`, for that session; outside one, for the process (Python
 * `new_session`). Returns the id.
 *
 * Most apps need neither this nor anything else: `turn()` with the conversation's id starts and keeps
 * each conversation's run, even after this was called. This is for code with no turns. Call it once
 * per run, never once for a whole server: outside `agentxSession` and outside a turn, every later
 * call in the process joins it.
 */
export function newSession(): string {
  const id = newId();
  const have = traces.getStore();
  if (have) {
    have.trace = id;
    delete have.by; // the app's own now, for the rest of the turn or block it is in
  } else {
    proc.trace = id;
    proc.runSaid = true;
  }
  // Tokens are the session's (tokensOf, keyed by the trace), so the new run starts its own count, as
  // Python's `new_session` does since 0.6.5. The dollar total is the run's Spend and is not reset.
  return id;
}

/** The old name of `newSession()`, which it calls. Keeps working; says so once per process. */
export function startSecureSession(): string {
  warnOnce("start-secure-session",
    "[AgentX SDK] startSecureSession() is now newSession(); the old name keeps working. Most apps need neither: turn() with the conversation's id starts each conversation's session.");
  return newSession();
}

/**
 * Run `fn` as one run, with its own trace: wrap each request, or each conversation, on a server.
 * `app.post("/chat", (req, res) => agentxSession(async () => { ... generateText(...) ... }))`
 */
export function agentxSession<R>(fn: () => R): R {
  return traces.run({ trace: newId(), spend: newSpend() }, fn);
}
// A `useKey` block is its own run (useKey.ts): one customer's retries never count towards the next's.
// Inside `turn()` with an id it is that conversation under this key (Python `use_key`), so the
// conversation is still one run from one message to the next.
setRunStarter((fn) => {
  const conversation = traces.getStore()?.conversation;
  return traces.run(conversation === undefined
    ? { trace: newId(), spend: newSpend(), by: "key" }
    : { trace: conversationTrace(conversation), spend: newSpend(), by: "key", conversation }, fn);
});

/**
 * The session of the conversation `id` names, a new one the first time it is seen. Under a `useKey` key
 * the id is that key's own: ticket 7 of one customer is never ticket 7 of another.
 */
function conversationTrace(id: string): string {
  const key = currentCallKey();
  const name = `${key ? createHash("sha256").update(key).digest("hex") : ""}:${id}`;
  const found = conversations.get(name) ?? newId();
  conversations.delete(name);
  conversations.set(name, found); // put back last: now the most recently used
  for (const oldest of conversations.keys()) {
    if (conversations.size <= MAX_CONVERSATIONS) break;
    conversations.delete(oldest);
  }
  return found;
}

/**
 * Run a turn in its session (Python `runs._enter_session`). The turn's id names the conversation, even
 * inside a session the app started. With no id, a session the app started is kept,
 * a turn inside another keeps that one's, and any other is on its own. The session is the turn's alone:
 * `newSession` inside it ends with the turn. Tokens are the session's (tokensOf): a conversation keeps
 * its count from one message to the next, and another conversation has its own. The dollar total
 * carries on from where the turn was opened.
 */
setTurnSession((id, fn) => {
  if (id !== undefined) {
    return traces.run({ trace: conversationTrace(id), spend: currentSpend(), by: "turn", conversation: id }, fn);
  }
  const have = traces.getStore();
  // Each kept run is run in a copy, so a `newSession` inside the turn ends with it (Python puts
  // the session back when a turn ends). Spend is the same object: the turn still adds to it.
  if (!have && proc.runSaid) return traces.run({ trace: proc.trace, spend: currentSpend() }, fn);
  if (have && !have.by) return traces.run({ ...have }, fn);
  if (have?.by === "turn") return traces.run({ ...have }, fn);
  // A useKey block inside turn(id) is that conversation: a turn with no id inside it is part of it (Python keeps it too).
  if (have?.by === "key" && have.conversation !== undefined) return traces.run({ ...have }, fn);
  return traces.run({ trace: newId(), spend: currentSpend(), by: "turn" }, fn);
});

/** Consecutive calls refused by this process while the gateway was down, per tool (Python's offline strikes). */
const offlineStrikes = new Map<string, number>();
/** Causes of "no verdict" already shown in full; later ones get one line (Python's fail-open banner). */
const degradedShown = new Set<string>();

let sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
/** TEST ONLY. */
export function __setSleepForTests(fn: (ms: number) => Promise<void>): void {
  sleep = fn;
}
/** TEST ONLY: the spend the next call reports, as this copy sees it. */
export function __spendForTests(): Spend {
  return { ...currentSpend() };
}
/** TEST ONLY. */
export function __resetProtectForTests(): void {
  auditBannerShown = false;
  proc.trace = "";
  proc.runSaid = false;
  proc.spend = newSpend();
  conversations.clear();
  sessionTokens.clear();
  blockDetailsByText.clear();
  issuedReceipts.clear();
  scrubTargetsByCall.clear();
  offlineStrikes.clear();
  degradedShown.clear();
  sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
}

/**
 * A JSON string spaced the way Python's `json.dumps` spaces it, so a hold's outcome reaches the
 * model as the same characters from either SDK.
 */
function pyJson(obj: Record<string, string>): string {
  return "{" + Object.entries(obj).map(([k, v]) => `${JSON.stringify(k)}: ${JSON.stringify(v)}`).join(", ") + "}";
}

let auditBannerShown = false;
/** Python's once-per-process AUDIT banner (`_emit_audit_banner`), the two variants a key reaches. */
function auditBanner(viaOption: boolean): void {
  if (auditBannerShown) return;
  auditBannerShown = true;
  const rule = "═".repeat(60);
  const thin = "─".repeat(60);
  const e = typeof process !== "undefined" && process.env ? process.env : {};
  const named = (e.AGENTX_POSTURE ?? "").trim() ? "AGENTX_POSTURE" : undefined;
  err("");
  err(rule);
  if (viaOption || !named) {
    err(" ⚠️  AgentX is in AUDIT mode for this tool");
    err(thin);
    err(" Detections are RECORDED but NOT blocked: a flagged call");
    err(' still runs. This tool sets it in code (posture: "audit"),');
    err(" which stays until you remove it.");
  } else {
    err(` ⚠️  AgentX is in AUDIT mode (${named}=audit)`);
    err(thin);
    err(" Detections are RECORDED but NOT blocked. Your agent is NOT");
    err(" protected: a flagged call still runs. This is observe-first.");
  }
  err(` See what your agent did:  ${AUDIT_COMMAND}`);
  err(rule);
}

/**
 * Who is watching, for every watch-only line. "This tool is set to watch" only when THIS tool's
 * watch came from its own `posture` option while the install as a whole enforces (AGENTX_POSTURE,
 * or a key with nothing set): then other tools do block, and "Nothing is blocking" would be false.
 * Every other case says "Nothing is blocking", which is true or errs on the safe side: the error
 * to avoid is implying other tools block when they do not. The Python SDK's rule.
 */
function watchScope(c: CallContext): string {
  const ownOption = c.opts.posture !== undefined && c.opts.posture !== null;
  if (c.posture === "audit" && ownOption && resolvePosture(undefined, true) === "enforce") {
    return "This tool is set to watch";
  }
  return "Nothing is blocking";
}

function wouldHaveStopped(c: CallContext, policy: string, recorded: boolean): void {
  out(`🔍 [AgentX SDK] Would have stopped '${c.name}':`);
  out(`   ${policy}. ${watchScope(c)}, so it ran ${recorded ? `and was recorded. See it:  ${AUDIT_COMMAND}` : "but could not be recorded."}`);
}

function failOpenBanner(tool: string, reason: string, identified: boolean, detail?: string): void {
  const w = noVerdictWords(reason, identified);
  const said = detail ? sanitizeDetail(detail) : "";
  const cls = w.short;
  if (degradedShown.has(cls)) {
    err(`[AgentX] DEGRADED: '${tool}' ran with gateway bypassed (${w.short}; NO checks).${said ? ` Engine said: ${said}` : ""}`);
    return;
  }
  degradedShown.add(cls);
  const rule = "═".repeat(60);
  err("");
  err(rule);
  err(" ⚠️  AgentX DEGRADED PROTECTION: failing OPEN");
  err("─".repeat(60));
  err(` ${w.sentence}`);
  err(` Tool '${tool}' was executed.`);
  err(" This SDK has no offline checks, so this tool ran with NO AgentX checks.");
  if (said) err(` Engine said: ${said}`);
  err(` ${w.next}`);
  err(rule);
}

type Run = () => Promise<unknown>;

interface CallContext {
  name: string;
  args: unknown;
  description: string | undefined;
  opts: ProtectOptions;
  posture: Posture;
  cfg: GatewayConfig;
  run: Run;
  receiptId?: string;
  /** The AI SDK's id for this call (execute's second argument), for `toModelOutput`. */
  toolCallId?: unknown;
  /** The held keys this tool's own code links it to (credentials.ts), read once per tool. */
  credentialRefs?: () => unknown[] | undefined;
  /** This call's ledger row, once written, so `run` notes the result against it. */
  row?: { cid?: string };
}

/** Writes this call's row. Returns whether it landed, so no line claims a record that is not there. */
function record(c: CallContext, status: string, policy?: string): boolean {
  const before = callRowsWritten();     // recordCall swallows a failed write, and this is one synchronous step
  try {
    const cid = recordCall(c.name, c.args, c.description, c.opts, { status, policy, posture: c.posture },
      c.credentialRefs as (() => KeyUse[] | undefined) | undefined);
    if (c.row) c.row.cid = cid;
  } catch {
    /* a ledger problem is never a tool problem */
  }
  return callRowsWritten() > before;
}

/**
 * ONE ROW PER CALL, WHATEVER HAPPENED TO IT, as `agentxWatch` writes one for every call. A call
 * that did not run says why: CHALLENGED (the gateway stopped it), HELD (held
 * for a person, not approved), REFUSED (no verdict could be had: fail-closed, a key or address
 * error, an answer this client does not know), HALTED (a loop breaker stopped it: the gateway's
 * loop abort, the offline loop breaker). HALTED is never CHALLENGED, which readers count as a
 * policy block, and never REFUSED, whose words say no verdict could be had (the Python SDK
 * records it the same way). Before, these left no row, so a run that
 * only refused ended with no summary at all.
 */
function refused(c: CallContext, why?: string): void {
  record(c, "REFUSED", why);
}

async function runAllowed(c: CallContext, policy?: string): Promise<unknown> {
  record(c, "ALLOWED", policy);
  offlineStrikes.set(c.name, 0);
  return c.run();
}

/** The gateway gave no verdict. Python `decorators.py`, the REASONING_ENGINE_UNREACHABLE branch. */
async function onNoVerdict(c: CallContext, reason: string, identified: boolean, detail?: string): Promise<unknown> {
  if (c.posture === "enforce") {
    const strikes = offlineStrikes.get(c.name) ?? 0;
    const ceiling = maxCognitiveTurns();
    if (strikes >= ceiling) {
      record(c, "HALTED", "Offline loop breaker");
      throw new AgentXCircuitBreakerTripped(
        `[OFFLINE FALLBACK] Agent failed to self-correct on '${c.name}' ${strikes} times and the AgentX gateway is unreachable. Halting to prevent token drain.`);
    }
    if (resolveFailMode() === "closed") {
      const w = noVerdictWords(reason, identified);
      err(`[AgentX] FAIL-CLOSED: '${c.name}' BLOCKED. ${w.sentence} Action NOT executed (AGENTX_FAIL_MODE=closed). Set AGENTX_FAIL_MODE=open to allow.`);
      offlineStrikes.set(c.name, strikes + 1);
      refused(c, "Fail-Closed (Reasoning Engine Unavailable)");
      const details: BlockDetails = {
        policy: "Fail-Closed (Reasoning Engine Unavailable)",
        receiptId: "failclosed-no-engine",
        challenge: "This action could not be verified because the AgentX Reasoning Engine is unavailable and AGENTX_FAIL_MODE=closed.",
      };
      return remember(formatBlock(details.policy, details.receiptId, details.challenge, undefined,
        "The action was NOT executed. Do not retry blindly; wait for the engine to recover or escalate to a human operator."), details);
    }
  } else if (resolveFailMode() === "closed") {
    warnOnce("audit-failclosed",
      "[AgentX] AGENTX_FAIL_MODE=closed has no effect right now: this install is watching, which never blocks, so a call we cannot verify still runs. Set AGENTX_POSTURE=enforce if you want unverified calls refused.");
  }
  failOpenBanner(c.name, reason, identified, detail);
  offlineStrikes.set(c.name, 0);
  // UNCHECKED, not ALLOWED: nothing looked at this call. Python records a fail-open run as
  // allowed only because its local checks still screened it; this package has none (review r1).
  record(c, "UNCHECKED");
  return c.run();
}

/** Greedy word wrap, as the Python SDK wraps the same line. A `command` in backticks is one word,
 * so it is never split across lines (the founder's walk got one that could not be copied). */
export function wrapWords(text: string, width: number): string[] {
  const lines: string[] = [];
  let cur = "";
  for (const word of text.match(/(?:`[^`]*`|\S)+/g) ?? []) {
    if (cur && cur.length + 1 + word.length > width) {
      lines.push(cur);
      cur = word;
    } else {
      cur = cur ? `${cur} ${word}` : word;
    }
  }
  if (cur) lines.push(cur);
  return lines;
}

/**
 * Set on the options `agentx run` passes for an MCP call: a held call is answered at once, never
 * waited on, because an MCP client can time out in seconds (Python's `no_hold_wait` door). Not
 * part of the public options and not exported from the package.
 */
export const NO_HOLD_WAIT = Symbol.for("agentx.run.noHoldWait");
/** `run`'s stand-in tool (instrument.ts `protectedFor`): its execute is not the tool's code, so none is read from it. */
export const STAND_IN = Symbol.for("agentx.run.standIn");

/** What a held call answered at once says to the model: not run, tell the user, do not retry. Python's words. */
export class HeldNow extends String {
  constructor(readonly tool: string, readonly policy: string, readonly receiptId: string) {
    super(`AgentX held this call on '${tool}' before it ran: it needs a person's approval (${policy}), so it ` +
      "was not run. Tell the user it needs their approval. Do not retry it.");
  }
}

/** A held call: wait for a person, as the Python SDK does. */
async function onHold(c: CallContext, body: Record<string, any>): Promise<unknown> {
  const receipt = String(body.receipt_id ?? "");
  if (c.posture === "audit") {
    const policy = body.policy_triggered || "Human Approval Required";
    wouldHaveStopped(c, policy, record(c, "WOULD_BLOCK", policy));
    return c.run();
  }
  noteHold();
  const heldFor = String(body.policy_triggered || "Human Approval Required");
  const notApproved = () => record(c, "HELD", heldFor);
  if ((c.opts as { [NO_HOLD_WAIT]?: boolean })[NO_HOLD_WAIT]) {
    notApproved();
    return new HeldNow(c.name, heldFor, receipt);
  }
  const limit = hitlTimeoutSeconds();
  out("");
  out("🚨 [AgentX SDK] Task suspended. This call is held for a person.");
  out(`⏳ [AgentX SDK] Polling for human decision (Receipt: ${receipt})...`);
  const how = typeof body.how_to_answer === "string" ? body.how_to_answer.trim() : "";
  if (how) {
    // The gateway says how to answer where our own text is wrong (a hosted tenant runs
    // no gateway and no dashboard shows its holds), as the Python SDK prints it.
    out(`   Waiting up to ${limit}s for a person to Approve or Deny.`);
    for (const line of wrapWords(how, 90)) out(`   ${line}`);
    // The gateway's words name the Python CLI; this package has the same command. Only its LIST:
    // only the hosted gateway sends this line, and there a person signed in at /app answers, so
    // approve|deny run with the project's key (the agent's) are refused.
    out(`   From this package: ${HOLDS_COMMAND} lists what is waiting.`);
    out("   Nothing runs until they do.");
  } else {
    out(`   Waiting up to ${limit}s for a person to Approve or Deny`);
    out("   in the dashboard's Held Calls tab. Nothing runs until they do.");
    // The dashboard refuses an answer once the gateway has an admin key; this package's `holds`
    // sends the admin key from the shell (package 0.2.4).
    out(`   On a gateway with an admin key, answer with ${HOLDS_COMMAND} approve|deny <receipt>.`);
  }
  out("   Set AGENTX_HITL_TIMEOUT_SECONDS to wait longer.");
  let elapsed = 0;
  while (elapsed < limit) {
    await sleep(HITL_POLL_INTERVAL_S * 1000);
    elapsed += HITL_POLL_INTERVAL_S;
    const got = await getStatus(c.cfg, receipt);
    if ("failed" in got) {
      out(`⚠️ Ignore transient network drops. Keep trying. Polling error: ${got.failed}`);
      continue;
    }
    if (got.code === 200) {
      const status = got.body && typeof got.body === "object" ? (got.body as Record<string, unknown>).status : undefined;
      if (status === "APPROVED") {
        out("\n✅ [AgentX SDK] The held call was approved.");
        noteHoldApproved();
        return runAllowed(c);
      }
      if (status === "DENIED") {
        out("\n❌ [AgentX SDK] The held call was denied.");
        notApproved();
        return pyJson({ error: "AgentX Human Override Denied", instruction: withSafeAlternative("This action was denied while it was held. Do not retry it: find an alternative path or fail the task.", body.safe_path) });
      }
      if (status === "DISMISSED") {
        out("\n🗂️ [AgentX SDK] The held call was dismissed without being approved.");
        notApproved();
        return pyJson({ error: "AgentX Human Escalation Dismissed", instruction: withSafeAlternative("This held action was dismissed without being approved. Treat it as not approved: find an alternative path or fail the task.", body.safe_path) });
      }
      // REPLACED, as the Python SDK: the same payment was sent again while this one waited, and the
      // gateway moved the hold to the newer call, so one approval pays once.
      if (status === "REPLACED") {
        out("\n🔁 [AgentX SDK] The held call was replaced by a later retry of the same payment, which waits for a person instead. This call did not run.");
        notApproved();
        return pyJson({ error: "AgentX Held Call Replaced", instruction: "The same payment was sent again while this call was held, and that later call now carries it and waits for a person. This call did not run: treat it as not run, and do not send it again." });
      }
      continue;
    }
    if (got.code === 401) {
      out("\n❌ [AgentX SDK] Auth Error: Gateway rejected polling request.");
      notApproved();
      return pyJson({ error: "Unauthorized Polling" });
    }
    if (got.code === 403) {
      out("\n🚫 [AgentX SDK] This gateway does not serve human-approval status, so there is nothing to wait for.");
      const msg = got.body && typeof got.body === "object" ? (got.body as Record<string, unknown>).message : undefined;
      if (typeof msg === "string") out(`   Gateway: ${sanitizeDetail(msg)}`);
      out("   The action was NOT executed. Waiting longer cannot change this; the request was refused, not unanswered.");
      await expireHold(c.cfg, receipt);
      notApproved();
      return pyJson({ error: "AgentX Human Approval Unavailable", instruction: "This gateway refuses to report human-approval status, so the escalation can never be answered here and the action did not run. Do not retry the same call: either find an alternative path that does not need approval, or tell the user this action requires a human reviewer on a gateway that provides one." });
    }
    // 404, 5xx and the rest: keep waiting, as Python does.
  }
  await expireHold(c.cfg, receipt);
  out(`⚠️ [AgentX SDK] No human decision within ${limit}s. The action was NOT executed.`);
  out("   Set AGENTX_HITL_TIMEOUT_SECONDS to give a person longer.");
  notApproved();
  return pyJson({ error: "AgentX Human Escalation Timed Out", instruction: `No person decided within ${limit}s, so this action was NOT run and the request has expired. Do not retry it. Find an alternative path or fail the task, and say the action needs a person to run it.` });
}

// Whether "this key is set to enforce on the gateway" was said in this process.
let keyPostureSaid = false;

/** The environment fields for a call whose tool uses the held keys `refs` names. Never throws:
 * a failure is unknown while a map exists, else the declared AGENTX_ENVIRONMENT
 * (`failedDecision`). */
function callLands(refs: KeyUse[] | undefined): ReturnType<typeof environmentFields> {
  try {
    const wanted = new Set((refs ?? []).map((r) => r.ref));
    const keys = held();
    return environmentFields(forKeys(keys, new Set(keys.filter((d) => wanted.has(refOf(d))).map((d) => d.source))));
  } catch {
    try {
      return environmentFields(failedDecision(callEnvironment()));
    } catch {
      const declared = callEnvironment();
      return declared ? { environment: declared } : {};
    }
  }
}

async function decide(c: CallContext): Promise<unknown> {
  if (c.posture === "audit") auditBanner(c.opts.posture !== undefined);
  out(`🛡️ [AgentX SDK] Checking '${c.name}'...`);
  const spend = currentSpend();
  // Python adds the estimate on every call before asking, at least one token each.
  const sent = flattenQuery(c.args).length + `Autonomous validation thread tracking function route: '${c.name}'`.length;
  const estimate = Math.max(1, Math.floor(sent / 4));
  spend.estimatedTokens += estimate;
  const refs = c.credentialRefs ? c.credentialRefs() : undefined;
  const traceId = (c.opts.traceId ?? "").trim() || currentTrace();
  // This session's total, not the process's (0.2.14): a server's customers no longer add up to one ceiling.
  const mine = tokensOf(traceId);
  mine.estimated += estimate;
  // Reported tokens: this session's. An older copy of the SDK on the same run (0.2.13 and before) writes the
  // run's total only; what it reported, and no more, is added (it cannot say which session it was for). A
  // tool given its own traceId counts only what was reported under that trace: recordSpend files under the
  // run, never under a tool's own trace.
  const fromOlderCopy = Math.max(0, spend.reportedTokens - (spend.reportedViaSessions ?? 0));
  const reported = mine.reported + fromOlderCopy;
  const payload = buildPayload({
    agentId: c.opts.agentId ?? "ts-agent",
    tool: c.name,
    args: c.args,
    traceId,
    posture: c.posture,
    action: c.opts.action,
    receiptId: c.receiptId,
    sessionTokens: reported || mine.estimated,
    sessionCostUsd: spend.reportedCostUsd,
    budgetPoolId: c.opts.budgetPoolId || (process.env.AGENTX_BUDGET_POOL_ID ?? "").trim() || undefined,
    watchSource: watchSource(c.opts.posture, c.posture),
    // Where this call lands: from the keys this tool's code uses, through the map in
    // .agentx/environments.json, else AGENTX_ENVIRONMENT (environments.ts).
    ...callLands(refs as KeyUse[] | undefined),
    credentials: heldToSend(c.opts.agentId ?? "ts-agent"),
    credentialRefs: refs,
  });
  const outcome = await postEvaluate(c.cfg, payload);
  // The held list counts as delivered only once a gateway gave a verdict on the call carrying it.
  if (payload.credentials && outcome.kind === "verdict") markSent(c.opts.agentId ?? "ts-agent");
  noteGateway({ answered: gatewayAnswered(outcome), reasoning: outcome.kind === "verdict" ? outcome.reasoning : null, posture: c.posture });

  if (outcome.kind === "unreachable") return onNoVerdict(c, outcome.reason, outcome.identified, outcome.detail);

  if (outcome.kind === "error") {
    if (outcome.detail) err(`[AgentX] Detail: ${outcome.detail}`);
    if (c.posture === "audit") {
      err(`[AgentX] AUDIT: '${c.name}' could not be evaluated (${outcome.message}). The call RAN and is counted as a FAULT, not a detection. It is NOT in your audit findings. An unevaluated call is not a clean one; fix this before trusting the report.`);
      record(c, "FAULT");
      return c.run();
    }
    // Said to the person, not only to the model, and kept on the row (review): a bad key or an
    // unusable address otherwise ends the run with "see the lines above" and nothing above.
    err(`[AgentX] '${c.name}' did NOT run: ${outcome.message}`);
    refused(c, outcome.cause);
    return `${NO_VERDICT}${outcome.message}`;
  }

  // The gateway keeps this key's posture and it enforces: a call set here to only watch is
  // checked as an enforcing one (a block stops it, a hold waits for the person), as Python does.
  // A call may be stricter than its key, never looser.
  if (c.posture === "audit" && outcome.keyPosture === "enforce") {
    c.posture = "enforce";
    if (!keyPostureSaid) {
      keyPostureSaid = true;
      out("🔒 [AgentX SDK] This AgentX key is set to enforce on the gateway, so the calls the gateway checks are enforced even where this code says only watch. A person changes that at agentx-core.com/app.");
    }
  }

  const body = cleanVerdict(outcome.body);
  const status = typeof body.status === "string" ? body.status : "";

  if (body.error === "AgentX Policy Violation") {
    const policy = String(body.policy_triggered || "Unknown Policy");
    if (c.posture === "audit") {
      wouldHaveStopped(c, policy, record(c, "WOULD_BLOCK", policy));
      return c.run();
    }
    record(c, "CHALLENGED", policy);
    // A team rule's stop puts the rule's reason in front of the agent: the record of what it was told.
    recordTeamRuleStop(body);
    // The pulse's block count is the gateway's rule blocks only, as Python's `intercepts` is.
    noteBlock();
    out(`🛑 [AgentX SDK] Stopped '${c.name}': ${policy} (your gateway).`);
    const safePath = body.safe_path || body.preferred_alternative || undefined;
    const retryAfter = retryAfterOf(body);
    const details: BlockDetails = {
      policy,
      receiptId: String(body.receipt_id || "no-receipt"),
      challenge: String(body.challenge || "Policy violation detected. Please revise your intent."),
      ...(safePath ? { safePath: String(safePath) } : {}),
      ...(retryAfter ? { retryAfter } : {}),
    };
    return remember(formatBlock(details.policy, details.receiptId, details.challenge, details.safePath,
      retryAfter ? limitInstruction(retryAfter) : undefined), details);
  }

  if (body.error === "AgentX Cognitive Loop Aborted") {
    if (c.posture === "audit") {
      // Watching, a loop is not a would-block (block readers would count it as a rule's catch):
      // the call runs and is recorded as one that ran, with a line saying what enforce would do.
      // The Python SDK's release (decorators.py `_halt_narration`).
      // The head carries only the tool name, so a long name stays inside the 75 columns.
      out(`🔍 [AgentX SDK] Would have halted '${c.name}'.`);
      // Who is watching follows `watchScope`: one tool can watch while the rest of the app blocks.
      out(`   It was a runaway loop. ${watchScope(c)}, so it ran.`);
      return runAllowed(c);
    }
    // HALTED, not CHALLENGED: a loop was stopped, no rule blocked this call. The gateway's own
    // name for which loop it was (repeated stops vs repeated identical allowed calls).
    record(c, "HALTED", String(body.policy_triggered || "Circuit Breaker"));
    out("🛑 [AgentX SDK] Circuit Breaker threshold met. Killing loop natively.");
    throw new AgentXCircuitBreakerTripped(
      `AgentX Circuit Breaker Triggered: ${body.challenge || "Maximum consecutive policy retry attempts reached."}`);
  }

  if (status === "ESCALATED") return onHold(c, body);

  if (status === "ALLOWED" || status === "success") {
    out(`✅ [AgentX SDK] Allowed '${c.name}'.`);
    const asked: unknown[] = Array.isArray(body.pii_targets_to_scrub) ? body.pii_targets_to_scrub : [];
    // A `SELECT *` read: the gateway names the sensitive identifier columns to blank by name.
    const blankColumns = Array.isArray(body.columns_to_blank) && body.columns_to_blank.length > 0;
    const targets: unknown[] = blankColumns ? [...asked, BLANK_IDENTIFIER_COLUMNS] : asked;
    if (!targets.length) return runAllowed(c);
    if (c.posture === "audit") {
      // Watching never changes a result (the tool's own `verify` is the developer's, and the one
      // exception), so a scrub becomes a record of what would have been
      // removed, as Python's audit release files it.
      const recorded = record(c, "WOULD_BLOCK", "Local DLP (PII scrub)");
      const said = asked.length ? pyList(asked.map((t) => stripControl(String(t)))) : "the sensitive identifier columns";
      // "any of": decided before the tool runs, so the line cannot say the result held it (Python's words).
      out(`🔍 [AgentX SDK] Would have scrubbed any of ${said} from '${c.name}' output:`);
      out(`   ${watchScope(c)}, so the result was returned unchanged${recorded ? ` and recorded. See it:  ${AUDIT_COMMAND}` : ". It could not be recorded."}`);
      return c.run();
    }
    // Python's `_apply_scrub`: say what is honoured, name what is not, then redact the result.
    const honoured = honouredTargets(asked);
    const unhonoured = unhonouredTargets(asked);
    // The names are printed cleaned; `asked` itself is left as it is, so redaction still finds them.
    // stderr, as the line beside it: stdout may be a protocol stream (a stdio MCP server).
    if (honoured.length) err(`🧹 [AgentX SDK] Local DLP Active. Scrubbing ${pyList(honoured.map(stripControl))} from output...`);
    if (unhonoured.length) err(`⚠️  [AgentX SDK] Asked to scrub ${pyList(unhonoured.map(stripControl))}, which this build cannot redact. Those values were NOT removed.`);
    const done = scrubResult(await runAllowed(c), targets);
    // Said, never implied by the line above: part of the result could not be read, so it was not cleaned.
    if (done.unreadable) err(`⚠️  [AgentX SDK] Part of '${c.name}' output has no form this build can read, so it was NOT scrubbed.`);
    // Python's words for the same gap, said and marked on the call's record (`audit --calls`).
    if (done.noColumnNames) {
      err(`⚠️  [AgentX SDK] '${c.name}' returned no column names, so only social security and card numbers could be blanked in it; other identifiers (license, passport, tax id, bank account) were not.`);
      if (c.row?.cid) appendBlankNote(c.row.cid, BLANK_NOTE_NO_NAMES);
    }
    // Kept for the tool's own `toModelOutput`, which is handed this value and decides what the
    // model gets from it (a Buffer read as text, a Map's entries): that is cleaned too.
    rememberScrub(c.toolCallId, done.value, targets);
    return done.value;
  }

  // A verdict-shaped body this client does not recognise. Never read as an allow.
  if (c.posture === "audit") {
    err(`[AgentX] AUDIT: '${c.name}' could not be evaluated (${sanitizeDetail(String(body.message ?? status) || "no verdict in the reply")}). The call RAN and is counted as a FAULT, not a detection. It is NOT in your audit findings. An unevaluated call is not a clean one; fix this before trusting the report.`);
    record(c, "FAULT");
    return c.run();
  }
  // The gateway's own text is sanitised wherever it is repeated: to the person, and to the model.
  const why = sanitizeDetail(String(body.message ?? status) || "no verdict in the reply");
  err(`[AgentX] '${c.name}' did NOT run: the gateway's answer is not one this SDK knows (${why}).`);
  // A fixed label on the row: the gateway's own text is not written to the ledger.
  refused(c, "Unrecognised gateway answer");
  return `${NO_VERDICT}${why}`;
}

/**
 * Run `verify` on what the tool returned. Hands back the tool's result when it is confirmed, and
 * otherwise the message for the model, having told the person and written the row. An error's text
 * can quote the developer's own code, so it is printed and reaches neither the model nor the ledger.
 */
async function readBack(name: string, opts: ProtectOptions, args: unknown, result: unknown, said?: (word: "confirmed" | "not_confirmed" | "could_not_check") => void): Promise<unknown> {
  const notConfirmed = (reason: "not_confirmed" | "could_not_check", why?: string): string => {
    said?.(reason);
    if (reason === "could_not_check") {
      err(`⚠️  [AgentX SDK] '${name}' ran, but its verify check could not run: ${why}. The caller was told the result is unknown.`);
    } else {
      // "The caller", not "the agent": as often, the code itself calls the tool.
      err(`⚠️  [AgentX SDK] '${name}' ran, but reading it back did not show the change${why ? ` (${why})` : ""}. The caller was told it is not confirmed.`);
    }
    try {
      appendUnconfirmed({ k: "unconfirmed", ts: Date.now(), tool: name, agent: opts.agentId ?? "", reason });
    } catch {
      /* a ledger problem is never a tool problem */
    }
    return unconfirmedMessage(name, reason);
  };
  // A generator handed back has not started, or only the caller knows: "ran" may be false, and
  // dropping it would drop the work. Python's words, on the first call.
  if (/^\[object (Async)?Generator\]$/.test(Object.prototype.toString.call(result))) {
    throw new TypeError(`verify on '${name}' cannot work: it returned a generator, so verify cannot tell whether the work is done. Have the tool finish its work and return the result.`);
  }
  // A streaming tool's `execute` hands back an iterable with the work still to do, so a read-back
  // now would come before the write.
  if (result && typeof (result as { [Symbol.asyncIterator]?: unknown })[Symbol.asyncIterator] === "function") {
    return notConfirmed("could_not_check", "the tool streams its result, so nothing has finished when it returns");
  }
  let answer: unknown;
  try {
    answer = await (opts.verify as NonNullable<ProtectOptions["verify"]>)(args, result);
  } catch (e) {
    // Named as a tool's error is (runs.ts errorName), as Python's `_verify_error` names it.
    const text = e instanceof Error ? `${errorName(e)}: ${e.message}` : String(e);
    return notConfirmed("could_not_check", sanitizeDetail(text) || "an error");
  }
  // Only exactly true confirms. A forgotten `return` is undefined, and a record returned instead
  // of a comparison is truthy either way, so neither may read as confirmed.
  if (answer === true) {
    said?.("confirmed");
    return result;
  }
  if (answer === false) return notConfirmed("not_confirmed");
  return notConfirmed("not_confirmed", `verify returned ${answer === null ? "null" : typeof answer}, not true or false`);
}

/**
 * Wrap one tool. Returns a new object with the same shape; the original is not mutated. A
 * Vercel AI SDK `tool()` carries no name, so pass `name`, or use `agentxProtectAll`.
 */
export function agentxProtect<T extends WatchableTool>(tool: T, opts: ProtectOptions = {}): T {
  refusePlainFunction(tool, "agentxProtect", opts.name);
  warnIfNotWrapped(tool, "agentxProtect", opts.name);
  if (opts.verify !== undefined && typeof opts.verify !== "function") {
    throw new TypeError(`verify must be a function taking (args, result), or the check would never run. Got ${typeof opts.verify}.`);
  }
  if (!tool || typeof tool.execute !== "function") return tool;
  const original = tool.execute;
  const name = opts.name ?? (typeof tool.name === "string" && tool.name ? tool.name : "(unnamed)");
  // Calling a generator runs none of its body, so the read-back would come first, and the message
  // would say "ran" about work that never started. Python's words, refused at the same moment.
  if (opts.verify !== undefined && /^(Async)?GeneratorFunction$/.test((original as { constructor?: { name?: string } }).constructor?.name ?? "")) {
    throw new TypeError(`verify on '${name}' cannot work: it is a generator, so nothing has happened yet when the call returns.`);
  }
  noteWrapped(name);
  // `run`'s own stand-in (instrument.ts) has no code of the tool's to read: its `execute` only runs
  // the call in flight, so reading it would fingerprint the stand-in, not the tool.
  const standIn = (opts as { [STAND_IN]?: boolean })[STAND_IN] === true;
  // A tool a team rule names, changed since this project last ran it, says so once (toolChanges.ts).
  if (!standIn) noteToolChange(name, original);
  // Which of the agent's keys this tool uses, as far as its own code says (credentials.ts).
  const credentialRefs = standIn ? undefined : linker(original);
  const description = typeof tool.description === "string" ? tool.description : undefined;
  const execute = async function (this: unknown, ...callArgs: any[]) {
    const self = this;
    // AGENTX_REQUIRE_CALL_KEY: a call outside any useKey() does not run (useKey.ts, rule 2).
    checkCallKey(name);
    const key = resolveApiKey();
    // A retry's receipt comes out before anything reads the arguments: the ledger, the gateway
    // and the tool all see the call without it.
    const taken: { args: unknown; receiptId?: string } = key ? takeReceipt(callArgs[0]) : { args: callArgs[0] };
    const toolArgs = taken.receiptId ? [taken.args, ...callArgs.slice(1)] : callArgs;
    // Wrapped HERE, not in `runAllowed`: this is the one thing every path that runs the tool calls,
    // and watching, no key and an unanswered gateway all run it without going through `runAllowed`.
    // The result is noted against the call's row (`row.cid`, set when the row is written), before
    // any read-back: its shape is what the tool returned.
    const row: { cid?: string } = {};
    const call = () => observeResult(row.cid, () => original.apply(self, toolArgs), { readBack: opts.verify !== undefined });
    const run: Run = opts.verify
      ? async () => {
        const result = await call();
        // What the check found goes on the call's run-file line (runs.ts); a check that threw could not check.
        let word: "confirmed" | "not_confirmed" | "could_not_check" = "could_not_check";
        try {
          return await readBack(name, opts, toolArgs[0], result, (w) => { word = w; });
        } finally {
          noteReadBack(row.cid, word);
        }
      }
      : async () => call();
    if (!key) {
      // No key: there is no gateway to ask. Record and run, as `agentxWatch` does.
      try {
        row.cid = recordCall(name, callArgs[0], description, opts, undefined, credentialRefs);
      } catch {
        /* a ledger problem is never a tool problem */
      }
      return run();
    }
    const addr = resolveGatewayUrl(opts.gatewayUrl);
    const c: CallContext = {
      name, args: toolArgs[0], description, opts,
      posture: resolvePosture(opts.posture, true),
      cfg: { url: addr.url, source: addr.source, key },
      run,
      receiptId: taken.receiptId,
      toolCallId: callArgs[1] && typeof callArgs[1] === "object" ? (callArgs[1] as { toolCallId?: unknown }).toolCallId : undefined,
      credentialRefs,
      row,
    };
    return decide(c);
  };
  markWrapped(execute);
  const copy = Object.create(Object.getPrototypeOf(tool), Object.getOwnPropertyDescriptors(tool));
  Object.defineProperty(copy, "execute", { value: execute, writable: true, configurable: true, enumerable: true });
  // WHAT THE MODEL IS HANDED IS WHAT IS CLEANED. Without `toModelOutput` the AI SDK hands the model
  // the result's JSON form, which `scrubResult` cleaned. With one, the model gets what IT returns,
  // read from the raw result (a Buffer as text, a Map's entries), so that is cleaned as well, with
  // the same categories (review).
  const ownModelOutput = (tool as { toModelOutput?: unknown }).toModelOutput;
  if (typeof ownModelOutput === "function") {
    const toModelOutput = function (this: unknown, ...a: any[]) {
      const made = (ownModelOutput as (...x: any[]) => unknown).apply(this, a);
      const targets = scrubFor(a[0]);
      if (!targets) return made;
      const clean = (r: unknown) => {
        const done = scrubModelOutput(r, targets);
        if (done.unreadable) err(`⚠️  [AgentX SDK] Part of '${name}' model output has no form this build can read, so it was NOT scrubbed.`);
        return done.value;
      };
      return made && typeof (made as { then?: unknown }).then === "function" ? (made as Promise<unknown>).then(clean) : clean(made);
    };
    Object.defineProperty(copy, "toModelOutput", { value: toModelOutput, writable: true, configurable: true, enumerable: true });
  }
  return copy as T;
}

/** Wrap a whole `tools` map, naming each by its key. `tools: agentxProtectAll({ runSql, sendEmail }, { agentId: "billing" })`. */
export function agentxProtectAll<T extends Record<string, WatchableTool>>(tools: T, opts: Omit<ProtectOptions, "name" | "verify"> = {}): T {
  // Refused and not ignored: one read-back cannot fit every tool, and silently dropping it would
  // leave the developer believing their writes are checked.
  if ((opts as ProtectOptions).verify !== undefined) {
    throw new TypeError("verify is for one tool: pass it to agentxProtect on the tool it reads back, not to agentxProtectAll.");
  }
  const out: Record<string, WatchableTool> = {};
  for (const [key, tool] of Object.entries(tools)) out[key] = agentxProtect(tool, { ...opts, name: key });
  return out as T;
}
