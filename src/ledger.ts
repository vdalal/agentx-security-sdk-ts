/**
 * The local record: one JSON line per wrapped call, in the current directory.
 *
 * Kept per FOLDER, like the Python SDK's `.agentx.db`, so an agent run in ~/proj and an
 * `audit` run from ~ read two different files. The screens name the path for exactly that
 * reason. Retention is the Python SDK's: the last 30 days or 10,000 rows, and a trim is
 * written down (a `trim` line carrying the cumulative count) so a reader can say "what was
 * KEPT" instead of "everything your agent has ever done".
 *
 * Rows hold what `shape.ts` produced and nothing else. There is no code path from a raw
 * argument value to this file; `wrap.ts` reduces before it records.
 */
import * as fs from "fs";
import * as path from "path";
import type { TargetClass } from "./shape";
import type { HeldCredential, KeyUse } from "./credentials";

export const LEDGER_FILE = ".agentx-calls.jsonl";
export const RETENTION_DAYS = 30;
export const RETENTION_MAX_ROWS = 10000;

export interface CallRow {
  k: "call";
  /** Epoch milliseconds. */
  ts: number;
  tool: string;
  args: string[];
  surface: TargetClass;
  amount: number;
  quantity: number;
  agent: string;
  /**
   * What a gateway decided, for a call `agentxProtect` sent to one: the Python ledger's status
   * words (ALLOWED, CHALLENGED, WOULD_BLOCK), plus UNCHECKED (the gateway did not answer and the call
   * ran) and FAULT (it could not be sent while watching), and the calls that did not run: HELD,
   * REFUSED, HALTED (a loop breaker stopped it). Absent on a watched call.
   */
  status?: string;
  /** The rule a stopped or would-be-stopped call matched, as the gateway named it. For REFUSED and HALTED, why it did not run. */
  policy?: string;
  posture?: "audit" | "enforce";
  /** This call's id, random, so its result line (`ResultRow`) finds it. Absent on rows written before it existed. */
  cid?: string;
  /**
   * The run this call was made in: the `agentxSession`'s trace, or the process's (the Python
   * ledger's `session_id`). Named `trace`: a roster row's `session` is the wrapping process, and the
   * run file's `run` is a task's run, which is this row's `turn`.
   */
  trace?: string;
  /** The turn: the run id `turn()` made, absent with no turn running (the Python ledger's `turn_id`). */
  turn?: string;
  /** The model the running turn named (`turn(..., fn, { model })`). */
  model?: string;
  /** The `run --fail-on-catch` run that made it (AGENTX_RUN_ID; the Python ledger's `run_id`). Absent outside that mode. */
  runId?: string;
  /** The key the call went out under, as `keyFingerprint` (gateway.ts), never the key. Absent with no key, and on rows written before it. */
  kf?: string;
  /** What the tool returned, as its shape only: merged in from its result line by the reader. */
  result?: ResultShape;
  /**
   * The blanking mark: the result had no column names, so of the sensitive identifier columns
   * only SSN and card numbers could be blanked (the Python ledger's `result_shape.blank_note`).
   * Merged in from its `blank` line by the reader; a trimmed ledger carries it in the call row.
   */
  blankNote?: string;
}

/** A call's blanking mark, written after the tool returns. Joined to its call by `cid`. */
interface BlankRow {
  k: "blank";
  ts: number;
  cid: string;
  note: string;
}

/** Append a call's blanking mark. Never creates the file (its call row did), never throws. */
export function appendBlankNote(cid: string, note: string, file: string = ledgerPath()): void {
  try {
    if (!cid || !fs.existsSync(file)) return;
    const row: BlankRow = { k: "blank", ts: Date.now(), cid, note };
    fs.appendFileSync(file, JSON.stringify(row) + "\n", "utf8");
  } catch {
    /* a ledger problem is never a tool problem */
  }
}

/** What a call returned, reduced to its shape: success or error, its size in characters, and an object's top-level field names. Never the result itself. */
export interface ResultShape {
  ok: boolean;
  size: number;
  fields: string[];
  /** How many top-level keys were not shaped like a field name (data used as a key), so not named. */
  otherFields?: number;
}

/**
 * A call's result shape, written after the tool returns (its call row is written before it runs).
 * Joined to its call by `cid`; a reader that knows nothing of this kind skips it.
 */
export interface ResultRow extends ResultShape {
  k: "result";
  ts: number;
  cid: string;
}

interface TrimRow {
  k: "trim";
  ts: number;
  /** Cumulative rows dropped from this ledger over its life. */
  dropped: number;
}

/**
 * The tools that were WRAPPED, whether or not any of them ran. The denominator the call rows
 * cannot supply: a wrapped tool that never executed appears in no call row, so without this the
 * screen can say what the agent did and not what it could have done.
 *
 * Carries a per-process `session` because a program may wrap several tool maps, and the answer
 * wanted is "what could this run have called", not "every tool this folder has ever held". The
 * reader takes the newest roster row's session and unions every row sharing it.
 */
export interface RosterRow {
  k: "roster";
  ts: number;
  session: string;
  tools: string[];
}

/**
 * A call that ran and whose `verify` did not confirm the change. Its own kind and not a call's
 * status: the call already has its row, and a second call row would count it twice. A reader that
 * knows nothing of this kind skips it.
 */
export interface UnconfirmedRow {
  k: "unconfirmed";
  ts: number;
  tool: string;
  agent: string;
  /** "not_confirmed" (the read-back did not show the change) or "could_not_check" (it failed). */
  reason: string;
}

/**
 * The keys an agent held, described without the key (credentials.ts), written once per process
 * per agent, never per call, and only into a ledger that exists. A reader keeps the newest per
 * agent.
 */
export interface HeldRow {
  k: "held";
  ts: number;
  agent: string;
  environment?: string;
  keys: HeldCredential[];
}

/** The held keys one tool's own code links it to, once per process per agent and tool. */
export interface LinksRow {
  k: "links";
  ts: number;
  agent: string;
  tool: string;
  uses: KeyUse[];
}

/**
 * Team rules put in front of the agent (the Python ledger's `rule_exposure`): by `rulesForAgent()`, or in
 * the text of a gateway stop. Ids and versions only, never a rule's words. A reader that knows nothing
 * of this kind skips it. Trimmed with the calls, by the same days and rows.
 */
/** How a rule reached the agent: the Python ledger's four routes (`db.EXPOSURE_ROUTES`), one list. */
export const TOLD_ROUTES = ["system_prompt", "stop", "instructions", "session_message"] as const;
export type ToldRoute = (typeof TOLD_ROUTES)[number];

export interface ToldRow {
  k: "told";
  ts: number;
  /**
   * "system_prompt" (handed to the code by `rulesForAgent()`) or "stop" (in a stop's text); the
   * Python ledger's other two, "instructions" and "session_message", belong to an instructions-file
   * export neither SDK writes yet, and are read here when it does (`TOLD_ROUTES`).
   */
  route: ToldRoute;
  /** "exact": AgentX put the text in front of the agent, or handed it to the code that does; "in_file": it was in a file the agent loads. */
  how: "exact" | "in_file";
  rules: { id: string; ver?: string }[];
  trace?: string;
  turn?: string;
}

type Row = CallRow | TrimRow | RosterRow | UnconfirmedRow | HeldRow | LinksRow | ResultRow | ToldRow | BlankRow;

// "Told" lines written before this process's first call wait here: `rulesForAgent()` usually runs before
// the agent's first call, and a ledger created by it would hide the first-run notice, which keys on the
// call that creates the file (`appendCall`'s `created`).
let pendingTold: ToldRow[] = [];

/** Write a "told" line, or keep it for the first call when the ledger does not exist yet. Never throws. */
export function appendTold(row: ToldRow, file: string = ledgerPath()): void {
  try {
    if (!fs.existsSync(file)) {
      pendingTold.push(row);
      return;
    }
    fs.appendFileSync(file, JSON.stringify(row) + "\n", "utf8");
  } catch {
    /* the record of what was told is never worth a failed agent */
  }
}

/** TEST ONLY. */
export function __pendingToldForTests(): ToldRow[] {
  return pendingTold;
}

/** Where the ledger lives. `AGENTX_TS_LEDGER_PATH` moves it (tests, and a shared folder). */
export function ledgerPath(env: NodeJS.ProcessEnv = process.env): string {
  return path.resolve(env.AGENTX_TS_LEDGER_PATH || LEDGER_FILE);
}

/** Append one call. Returns whether this write CREATED the file (the first-run notice keys on it). */
export function appendCall(row: CallRow, file: string = ledgerPath()): { created: boolean } {
  const created = !fs.existsSync(file);
  const told = pendingTold;
  pendingTold = [];
  try {
    // `AGENTX_TS_LEDGER_PATH=records/acme.jsonl` with no `records` folder recorded nothing.
    if (created) fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.appendFileSync(file, [...told, row].map((r) => JSON.stringify(r) + "\n").join(""), "utf8");
  } catch (e) {
    // What the agent was told waits for the next write that lands.
    pendingTold = [...told, ...pendingTold];
    noteLost(file, e);
    throw e;
  }
  written += 1;
  noteLanded();
  return { created };
}

let written = 0;

/** How many call rows this process has written: whether one call's row landed is whether this moved. */
export function callRowsWritten(): number {
  return written;
}

// Each outage speaks for itself, as in Python (`db._note_lost`): said when writes start to fail and,
// with how many calls are missing, when one lands again.
let outage = 0;

function say(line: string): void {
  try {
    process.stderr.write(line + "\n");
  } catch {
    /* nor a closed stderr */
  }
}

function noteLost(file: string, e: unknown): void {
  outage += 1;
  if (outage === 1) say(`⚠️ [AgentX SDK] Could not write to the local record, ${file} (${e instanceof Error ? e.message : String(e)}). Your tools still run, but their calls are not recorded until this is fixed.`);
}

function noteLanded(): void {
  if (!outage) return;
  const lost = outage;
  outage = 0;
  say(`✅ [AgentX SDK] The local record can be written again. ${lost === 1 ? "1 entry is" : `${lost} entries are`} missing from it.`);
}

/** Append a call's result shape. Never creates the file (its call row did), never throws. */
export function appendResult(row: ResultRow, file: string = ledgerPath()): void {
  try {
    if (!fs.existsSync(file)) return;
    fs.appendFileSync(file, JSON.stringify(row) + "\n", "utf8");
  } catch {
    /* a ledger problem is never a tool problem */
  }
}

/** Append one unconfirmed call. Throws what the write throws; the caller swallows it. */
export function appendUnconfirmed(row: UnconfirmedRow, file: string = ledgerPath()): void {
  fs.appendFileSync(file, JSON.stringify(row) + "\n", "utf8");
}

/** Write a held-keys or links row. Never creates the file, never throws: keys alone are no record. */
export function appendKeys(row: HeldRow | LinksRow, file: string = ledgerPath()): boolean {
  try {
    if (!fs.existsSync(file)) return false;
    fs.appendFileSync(file, JSON.stringify(row) + "\n", "utf8");
    return true;
  } catch {
    return false;
  }
}

/** Write this run's roster. Never creates the file: a roster with no calls is not a record of a run. */
export function appendRoster(row: RosterRow, file: string = ledgerPath()): void {
  try {
    if (!fs.existsSync(file)) return;
    fs.appendFileSync(file, JSON.stringify(row) + "\n", "utf8");
  } catch {
    /* the denominator is a nicety; losing it is never worth a broken exit */
  }
}

export interface LedgerRead {
  path: string;
  exists: boolean;
  /** False when the file is there and could not be read. Never confused with empty. */
  readable: boolean;
  /** Oldest first. */
  rows: CallRow[];
  /** Cumulative rows dropped by retention. 0 means the rows are everything ever recorded. */
  dropped: number;
  /** Every tool the most recent run WRAPPED, called or not. Empty on a ledger with no roster row. */
  roster: string[];
  /** Calls that ran and whose `verify` did not confirm them, oldest first. Never counted in `rows`. */
  unconfirmed: UnconfirmedRow[];
  /** The newest held-keys row per agent. */
  held: HeldRow[];
  /** The newest links row per agent and tool. */
  links: LinksRow[];
  /** What the agent was told, oldest first. Never counted in `rows`. */
  told: ToldRow[];
  coversAll: boolean;
  /** Epoch ms of the oldest kept row, or null. */
  windowStart: number | null;
  /** Bytes the read covered, and whether they ended on a line break. trimLedger's carry-over keys on both. */
  bytes: number;
  cleanEnd: boolean;
}

function parseLines(text: string): { rows: CallRow[]; dropped: number; rosters: RosterRow[]; unconfirmed: UnconfirmedRow[]; held: HeldRow[]; links: LinksRow[]; told: ToldRow[] } {
  const rows: CallRow[] = [];
  const rosters: RosterRow[] = [];
  const unconfirmed: UnconfirmedRow[] = [];
  const told: ToldRow[] = [];
  const heldBy = new Map<string, HeldRow>();
  const linksBy = new Map<string, LinksRow>();
  const results = new Map<string, ResultShape>();
  const blanks = new Map<string, string>();
  let dropped = 0;
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      continue; // a torn line from a crash mid-write is skipped, not fatal
    }
    const r = parsed as Partial<Row>;
    if (r && r.k === "trim" && typeof r.dropped === "number") {
      dropped = Math.max(dropped, r.dropped);
    } else if (r && r.k === "roster" && Array.isArray(r.tools) && typeof r.ts === "number") {
      rosters.push({ k: "roster", ts: r.ts, session: String(r.session ?? ""), tools: r.tools.map(String) });
    } else if (r && r.k === "held" && typeof r.agent === "string" && Array.isArray(r.keys) && typeof r.ts === "number") {
      // Each key checked as the call row's fields are: one `null` or string in the list threw in
      // the report and stopped `audit` outright (scoped review). A bad item is left out, and a row
      // whose every item is bad is no row: it never replaces an older good one (scoped review).
      const prev = heldBy.get(r.agent);
      const keys = r.keys.filter(isHeldItem);
      if ((keys.length || !r.keys.length) && (!prev || r.ts >= prev.ts)) heldBy.set(r.agent, { ...(r as HeldRow), keys });
    } else if (r && r.k === "links" && typeof r.agent === "string" && typeof r.tool === "string" && Array.isArray(r.uses)) {
      const key = `${r.agent}\u0000${r.tool}`;
      const prev = linksBy.get(key);
      const uses = r.uses.filter(isUseItem);
      if ((uses.length || !r.uses.length) && (!prev || (r.ts ?? 0) >= prev.ts)) linksBy.set(key, { ...(r as LinksRow), uses });
    } else if (r && r.k === "result" && typeof r.cid === "string" && typeof r.ok === "boolean") {
      // The first result for a call stands: a call returns once.
      if (!results.has(r.cid)) results.set(r.cid, resultShape(r));
    } else if (r && r.k === "blank" && typeof r.cid === "string" && typeof r.note === "string" && r.note) {
      if (!blanks.has(r.cid)) blanks.set(r.cid, r.note);
    } else if (r && r.k === "told" && typeof r.ts === "number" && Array.isArray(r.rules)
      && typeof r.route === "string" && (TOLD_ROUTES as readonly string[]).includes(r.route)) {
      const rules = (r.rules as unknown[])
        .map((x) => x as { id?: unknown; ver?: unknown } | null)
        .filter((x) => !!x && typeof x === "object" && typeof x.id === "string")
        .map((x) => ({ id: String(x!.id), ...(typeof x!.ver === "string" ? { ver: x!.ver } : {}) }));
      if (rules.length) {
        told.push({
          // "in_file": the rule was in a file the agent loads, which AgentX cannot see it read (Python `EXPOSURE_HOW`).
          k: "told", ts: r.ts, route: r.route as ToldRoute, how: r.how === "in_file" ? "in_file" : "exact", rules,
          ...(typeof r.trace === "string" && r.trace ? { trace: r.trace } : {}),
          ...(typeof r.turn === "string" && r.turn ? { turn: r.turn } : {}),
        });
      }
    } else if (r && r.k === "unconfirmed" && typeof r.tool === "string" && typeof r.ts === "number") {
      unconfirmed.push({ k: "unconfirmed", ts: r.ts, tool: r.tool, agent: typeof r.agent === "string" ? r.agent : "", reason: String(r.reason ?? "") });
    } else if (r && r.k === "call" && typeof r.tool === "string" && typeof r.ts === "number") {
      rows.push({
        k: "call",
        ts: r.ts,
        tool: r.tool,
        args: Array.isArray(r.args) ? r.args.map(String) : [],
        surface: (r.surface as TargetClass) || "other",
        amount: typeof r.amount === "number" ? r.amount : 0,
        quantity: typeof r.quantity === "number" ? r.quantity : 0,
        agent: typeof r.agent === "string" ? r.agent : "",
        ...(typeof r.status === "string" ? { status: r.status } : {}),
        ...(typeof r.policy === "string" ? { policy: r.policy } : {}),
        ...(r.posture === "audit" || r.posture === "enforce" ? { posture: r.posture } : {}),
        ...(typeof r.cid === "string" && r.cid ? { cid: r.cid } : {}),
        ...(typeof r.trace === "string" && r.trace ? { trace: r.trace } : {}),
        ...(typeof r.turn === "string" && r.turn ? { turn: r.turn } : {}),
        ...(typeof r.model === "string" && r.model ? { model: r.model } : {}),
        ...(typeof r.runId === "string" && r.runId ? { runId: r.runId } : {}),
        ...(typeof r.kf === "string" && r.kf ? { kf: r.kf } : {}),
        // A trimmed ledger carries the result inside its call row.
        ...(r.result && typeof r.result === "object" && typeof r.result.ok === "boolean" ? { result: resultShape(r.result) } : {}),
        ...(typeof r.blankNote === "string" && r.blankNote ? { blankNote: r.blankNote } : {}),
      });
    }
  }
  for (const row of rows) {
    if (!row.result && row.cid && results.has(row.cid)) row.result = results.get(row.cid);
    if (!row.blankNote && row.cid && blanks.has(row.cid)) row.blankNote = blanks.get(row.cid);
  }
  return { rows, dropped, rosters, unconfirmed, held: [...heldBy.values()], links: [...linksBy.values()], told };
}

function resultShape(r: Partial<ResultShape>): ResultShape {
  return {
    ok: r.ok === true,
    size: typeof r.size === "number" && Number.isFinite(r.size) ? r.size : 0,
    fields: Array.isArray(r.fields) ? r.fields.map(String) : [],
    ...(typeof r.otherFields === "number" && r.otherFields > 0 ? { otherFields: r.otherFields } : {}),
  };
}

/**
 * The newest run's roster: the session id on the latest roster row, then every tool named by any
 * row sharing it. Sorted, deduplicated, and empty when the ledger holds no roster row at all,
 * which is every ledger written before this shipped.
 */
export function latestRoster(rosters: readonly RosterRow[]): string[] {
  if (!rosters.length) return [];
  const newest = rosters.reduce((a, b) => (b.ts >= a.ts ? b : a));
  const names = new Set<string>();
  for (const r of rosters) {
    if (r.session === newest.session) for (const t of r.tools) names.add(t);
  }
  return [...names].sort();
}

/** A held key as the report reads it: every field it names, a string (live may be null). */
function isHeldItem(k: unknown): k is HeldCredential {
  const x = k as Record<string, unknown> | null;
  return !!x && typeof x === "object" && typeof x.provider === "string" && typeof x.kind === "string"
    && typeof x.label === "string" && typeof x.source === "string";
}

/** A link as the report reads it: a ref, and how the tool's code reaches the key. */
function isUseItem(u: unknown): u is KeyUse {
  const x = u as Record<string, unknown> | null;
  return !!x && typeof x === "object" && typeof x.ref === "string";
}

export function readLedger(file: string = ledgerPath()): LedgerRead {
  const base: LedgerRead = {
    path: file, exists: false, readable: true, rows: [], dropped: 0, roster: [], unconfirmed: [], held: [], links: [], told: [], coversAll: true,
    windowStart: null, bytes: 0, cleanEnd: true,
  };
  if (!fs.existsSync(file)) return base;
  base.exists = true;
  let buf: Buffer;
  try {
    buf = fs.readFileSync(file);
  } catch {
    // UNREADABLE IS NOT EMPTY. A reader that renders this as "no calls" makes a false
    // statement about the developer's own data.
    return { ...base, readable: false };
  }
  const { rows, dropped, rosters, unconfirmed, held, links, told } = parseLines(buf.toString("utf8"));
  rows.sort((a, b) => a.ts - b.ts);
  return {
    ...base,
    rows,
    dropped,
    roster: latestRoster(rosters),
    unconfirmed,
    held,
    links,
    told,
    coversAll: dropped === 0,
    windowStart: rows.length ? rows[0].ts : null,
    bytes: buf.length,
    cleanEnd: buf.length === 0 || buf[buf.length - 1] === 0x0a,
  };
}

/**
 * Apply retention: drop rows older than RETENTION_DAYS, then the oldest past RETENTION_MAX_ROWS.
 * Rewrites atomically (temp file + rename) only when something was dropped, and records the
 * cumulative drop count so `readLedger` can say the ledger was trimmed. Never throws.
 */
export function trimLedger(
  file: string = ledgerPath(),
  now: number = Date.now(),
  maxAgeDays: number = RETENTION_DAYS,
  maxRows: number = RETENTION_MAX_ROWS,
): { dropped: number } {
  const tmp = `${file}.${process.pid}.tmp`;
  try {
    const read = readLedger(file);
    if (!read.exists || !read.readable) return { dropped: 0 };
    const cutoff = now - maxAgeDays * 86400 * 1000;
    let kept = read.rows.filter((r) => r.ts >= cutoff);
    if (kept.length > maxRows) kept = kept.slice(kept.length - maxRows);
    const droppedNow = read.rows.length - kept.length;
    if (droppedNow === 0) return { dropped: 0 };
    const trim: TrimRow = { k: "trim", ts: now, dropped: read.dropped + droppedNow };
    // 🔴 THE ROSTER IS CARRIED THROUGH THE REWRITE, and leaving it out was the first version of
    // this. `read.rows` holds CALL rows only, so a rewrite built from them alone silently drops
    // the roster and the screen loses its denominator the first time retention fires. The
    // carried row is the newest run's, rebuilt from `read.roster`, so the rewrite is also where
    // older runs' rosters are collapsed away rather than accumulating forever.
    const carried: RosterRow[] = read.roster.length
      ? [{ k: "roster", ts: now, session: "carried", tools: read.roster }]
      : [];
    // Carried for the same reason, or the screen's count would vanish the first time retention
    // fires. Aged out by the same rule as the calls.
    const keptUnconfirmed = read.unconfirmed.filter((r) => r.ts >= cutoff).slice(-maxRows);
    // What the agent was told: carried, aged out and capped by the same rule as the calls.
    const keptTold = read.told.filter((r) => r.ts >= cutoff).slice(-maxRows);
    // The held keys and each tool's links are carried too: written once per process, they would
    // otherwise vanish the first time retention fires and the screen would lose its keys.
    const lines = [
      JSON.stringify(trim),
      ...carried.map((r) => JSON.stringify(r)),
      ...read.held.map((r) => JSON.stringify(r)),
      ...read.links.map((r) => JSON.stringify(r)),
      ...keptUnconfirmed.map((r) => JSON.stringify(r)),
      ...keptTold.map((r) => JSON.stringify(r)),
      ...kept.map((r) => JSON.stringify(r)),
    ].join("\n") + "\n";
    fs.writeFileSync(tmp, lines, "utf8");
    // Other processes write this file too: an agent appending in another terminal, or a second
    // exiting agent running its own trim. Rows appended after the read (the file grew, and what
    // was read ended on a line break) are copied onto the end of the rewrite. If the file
    // shrank, someone else rewrote it and this pass no longer describes it; the rewrite is
    // abandoned rather than renamed over a file this process did not read.
    const nowBytes = fs.statSync(file).size;
    if (nowBytes < read.bytes) throw new Error("ledger rewritten during trim");
    if (nowBytes > read.bytes) {
      if (!read.cleanEnd) throw new Error("ledger tail is mid-line; skip this trim");
      const fd = fs.openSync(file, "r");
      try {
        const tail = Buffer.alloc(nowBytes - read.bytes);
        const got = fs.readSync(fd, tail, 0, tail.length, read.bytes);
        fs.appendFileSync(tmp, tail.subarray(0, got));
      } finally {
        fs.closeSync(fd);
      }
    }
    fs.renameSync(tmp, file);
    return { dropped: droppedNow };
  } catch {
    try {
      fs.unlinkSync(tmp);
    } catch {
      /* nothing to remove */
    }
    return { dropped: 0 };
  }
}
