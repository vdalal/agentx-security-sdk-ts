/**
 * Turns: one request the agent worked on (one `turn()`), the calls it made for it, and what the record
 * holds for it, said element by element, with each missing element said as missing and why (Python
 * `turns.py`, the same words). The ledger holds the calls and their results; the run file beside it
 * holds the request, the reasoning and the reply (runs.ts). Read by `audit` (the TURNS section) and
 * `evidence` (the `turns` list). Never inferred: an element in neither file is missing.
 */
import * as fs from "node:fs";
import { readLedger, type CallRow, type LedgerRead, type ToldRow } from "./ledger";
import { KEEP_VALUES_ENV, runFilePath } from "./runs";

/** Calls that did not run, so they returned nothing: stopped, held, refused, halted (Python `NOT_RUN_STATUSES`). */
const NOT_RUN = new Set(["CHALLENGED", "RECOVERED", "HELD", "REFUSED", "HALTED"]);

const plural = (n: number, word: string, many?: string) => `${n} ${n === 1 ? word : (many ?? `${word}s`)}`;

export interface Told {
  rule: string;
  version?: string;
  route: ToldRow["route"];
  how: string;
  at: number;
  /** "this turn": before its first call; "during this turn": after it (a stop always is). */
  when: "this turn" | "during this turn";
}

export interface TurnSeen {
  agent: string;
  door: "sdk";
  trace: string;
  turn: string;
  /** Epoch milliseconds. */
  first: number;
  last: number;
  calls: number;
  tools: string[];
  results: number;
  errors: number;
  notRun: number;
  noResult: number;
  has: string[];
  missing: string[];
  told: Told[];
}

/** (turns, calls in no turn) from the ledger's call rows, oldest first (Python `db.turns_seen`). */
export function turnsSeen(rows: CallRow[]): { turns: TurnSeen[]; loose: number } {
  const byKey = new Map<string, TurnSeen>();
  let loose = 0;
  for (const r of [...rows].sort((a, b) => a.ts - b.ts)) {
    if (!r.turn) {
      loose += 1;
      continue;
    }
    let t = byKey.get(r.turn);
    if (!t) {
      t = { agent: r.agent ?? "", door: "sdk", trace: r.trace ?? "", turn: r.turn, first: r.ts, last: r.ts, calls: 0, tools: [],
        results: 0, errors: 0, notRun: 0, noResult: 0, has: [], missing: [], told: [] };
      byKey.set(r.turn, t);
    }
    t.last = r.ts;
    t.calls += 1;
    if (r.tool && !t.tools.includes(r.tool)) t.tools.push(r.tool);
    if (r.status && NOT_RUN.has(r.status)) t.notRun += 1;
    else if (r.result) {
      t.results += 1;
      if (r.result.ok === false) t.errors += 1;
    } else t.noResult += 1;
  }
  return { turns: [...byKey.values()], loose };
}

interface RunLines {
  request?: boolean;
  said?: boolean;
  reasoning?: boolean;
  error?: string;
}

/** {run: what the run file holds for it} (Python `_run_lines`, the SDK's lines). */
export function runLines(file: string): Map<string, RunLines> {
  const out = new Map<string, RunLines>();
  let text: string;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    return out;
  }
  for (const line of text.split("\n")) {
    let e: Record<string, unknown>;
    try {
      e = JSON.parse(line);
    } catch {
      continue;
    }
    if (!e || typeof e.run !== "string" || !["task", "reply", "end"].includes(String(e.kind))) continue;
    const slot = out.get(e.run) ?? {};
    out.set(e.run, slot);
    if (e.kind === "end") {
      if (typeof e.error === "string" && e.error.trim()) slot.error = e.error.trim().slice(0, 100);
    } else if (e.kind === "task") {
      slot.request = true;
    } else {
      slot.said = true;
      if (typeof e.reasoning === "string" && e.reasoning.trim()) slot.reasoning = true;
    }
  }
  return out;
}

/** (has, missing) for one turn: phrases, each missing one with its reason (Python `elements`, the SDK's door). */
export function elements(turn: TurnSeen, found: RunLines = {}): { has: string[]; missing: string[] } {
  const has: string[] = [];
  const missing: string[] = [];
  if (found.request) has.push("the request");
  if (found.said) has.push("what it said");
  if (!found.request && !found.said) missing.push("the request and what it said (no longer on record)");
  else if (!found.request) missing.push("the request (no longer on record)");
  else if (!found.said) {
    missing.push(found.error ? `what it said (the turn ended on an error: ${found.error})` : "what it said (no turn.reply() for it)");
  }
  if (turn.results) {
    const e = turn.errors;
    has.push(plural(turn.results, "result") + (!e ? "" : turn.results === 1 ? " (an error)" : e > 1 ? ` (${e} of them errors)` : " (1 of them an error)"));
  }
  if (found.reasoning) has.push("the reasoning");
  else missing.push(`the reasoning (kept only when passed to turn.reply() with ${KEEP_VALUES_ENV}=1)`);
  if (turn.notRun) {
    missing.push(`${plural(turn.notRun, "result")} (${turn.notRun === 1 ? "a call stopped before it ran" : "calls stopped before they ran"})`);
  }
  if (turn.noResult) missing.push(`${plural(turn.noResult, "result")} (none recorded)`);
  return { has, missing };
}

/** The team rules the agent was told in this turn, from the ledger's "told" lines with this turn's id (Python `told_for`). This turn only, never guessed. */
export function toldFor(turn: TurnSeen, told: ToldRow[]): Told[] {
  const out: Told[] = [];
  for (const row of told) {
    if (!row.turn || row.turn !== turn.turn) continue;
    const before = row.route !== "stop" && row.ts <= turn.first;
    for (const r of row.rules) {
      out.push({ rule: r.id, ...(r.ver ? { version: r.ver } : {}), route: row.route, how: row.how, at: row.ts, when: before ? "this turn" : "during this turn" });
    }
  }
  return out;
}

// How the rule reached the agent, in this package's names (Python `_ROUTE_WORDS`). `instructions` and
// `session_message` belong to an instructions-file export neither SDK writes yet; they read here when it does.
const ROUTE_WORDS: Record<string, string> = {
  system_prompt: "through rulesForAgent()",
  stop: "in a stop",
  instructions: "in the instructions file",
  session_message: "in a message",
};

/** "the rules it had been told: 3 through rulesForAgent() at the start of this turn, 1 in a stop during this turn, after its first call". */
export function toldPhrase(told: Told[]): string {
  const order = ["this turn", "during this turn"];
  const whenWords: Record<string, string> = { "this turn": "at the start of this turn", "during this turn": "during this turn, after its first call" };
  const groups = new Map<string, Set<string>>();
  for (const t of told) {
    const k = `${t.route}\u0000${t.when}`;
    if (!groups.has(k)) groups.set(k, new Set());
    groups.get(k)!.add(t.rule);
  }
  const parts = [...groups.entries()]
    .map(([k, ids]) => ({ route: k.split("\u0000")[0], when: k.split("\u0000")[1], n: ids.size }))
    .sort((a, b) => order.indexOf(a.when) - order.indexOf(b.when) || a.route.localeCompare(b.route))
    .map((g) => `${g.n} ${ROUTE_WORDS[g.route] ?? g.route} ${whenWords[g.when]}`);
  return `the rules it had been told: ${parts.join(", ")}`;
}

export const TURNS_SHOWN = 5;

/** The run file beside the ledger being read (runs.ts writes it there), whichever ledger that is. */
function besideLedger(read: LedgerRead): string {
  return read.path ? `${read.path}.runs.jsonl` : runFilePath();
}

/** "today 14:02", "yesterday 09:10", or the date and the time, in local time (Python `_turn_when`). */
export function turnWhen(ms: number, now: Date = new Date()): string {
  const d = new Date(ms);
  const clock = `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
  const day = (x: Date) => `${x.getFullYear()}-${String(x.getMonth() + 1).padStart(2, "0")}-${String(x.getDate()).padStart(2, "0")}`;
  const yesterday = new Date(now);
  yesterday.setDate(now.getDate() - 1);
  if (day(d) === day(now)) return `today ${clock}`;
  if (day(d) === day(yesterday)) return `yesterday ${clock}`;
  return `${day(d)} ${clock}`;
}

/** Words wrapped at 75 columns: the first line after `indent`, the rest after `indent + hang`. */
function wrap(text: string, indent: string, hang = ""): string[] {
  const lines: string[] = [];
  let line = "";
  for (const word of text.split(" ")) {
    const lead = lines.length ? indent + hang : indent;
    if (line && lead.length + line.length + 1 + word.length > 75) {
      lines.push(lead + line);
      line = word;
    } else line = line ? `${line} ${word}` : word;
  }
  if (line) lines.push((lines.length ? indent + hang : indent) + line);
  return lines;
}

/**
 * The TURNS section of `audit`: the newest turns, newest first, each with what the record holds for
 * it and what it does not, and why (Python `_print_turns`). Nothing when no call belongs to a turn.
 */
export function turnsLines(read: LedgerRead, runFile: string = besideLedger(read)): string[] {
  const { turns, loose } = readTurns(read, runFile);
  if (!turns.length) return [];
  const shown = [...turns].reverse().slice(0, TURNS_SHOWN);
  const head = turns.length > shown.length ? `the last ${shown.length} of ${turns.length}` : `all ${turns.length}`;
  const out = [`  TURNS, ${head} (one request each, and what the record holds for it)`];
  // What every turn shown is missing, for the same reason, is said once under the list.
  const common = shown.length > 1 ? shown[0].missing.filter((m) => shown.every((t) => t.missing.includes(m))) : [];
  for (const t of shown) {
    const named = t.tools.slice(0, 3).join(", ") + (t.tools.length > 3 ? ` and ${t.tools.length - 3} more` : "");
    let line = `${t.agent || "no agent name"}, ${turnWhen(t.first)}, ${plural(t.calls, "call")}${named ? ` (${named})` : ""}.`;
    if (t.has.length) line += ` Has: ${t.has.join(", ")}.`;
    const missing = t.missing.filter((m) => !common.includes(m));
    if (missing.length) line += ` Missing: ${missing.join("; ")}.`;
    out.push(...wrap(line, "    ", "  "));
  }
  if (common.length) out.push(...wrap(`Missing from every turn here: ${common.join("; ")}.`, "  "));
  if (loose) out.push(...wrap(`${loose === 1 ? "1 call belongs to" : `${loose} calls belong to`} no turn (a call made outside turn()).`, "  "));
  out.push(...wrap("To check these turns against the system's own record (the Python CLI):", "  "));
  out.push("      agentx match --from-sdk --records <export file>");
  out.push("");
  return out;
}

/** The evidence file's `turns` list, oldest first (Python evidence's `turns`): identifiers, counts, has, missing and told. */
export function evidenceTurns(read: LedgerRead, runFile: string = besideLedger(read)): Record<string, unknown>[] {
  const iso = (ms: number) => new Date(ms).toISOString();
  return readTurns(read, runFile).turns.map((t) => ({
    agent: t.agent, door: t.door, session: t.trace, turn: t.turn, first: iso(t.first), last: iso(t.last), calls: t.calls,
    tools: t.tools, results: t.results, errors: t.errors, has: t.has, missing: t.missing,
    told: t.told.map((x) => ({ rule: x.rule, version: x.version ?? null, route: x.route, how_known: x.how, at: iso(x.at), when: x.when })),
  }));
}

/** The turns, each with what it has, what it is missing and what it was told; and calls in no turn (Python `turns.read`). Never throws. */
export function readTurns(ledger?: LedgerRead, runFile: string = runFilePath()): { turns: TurnSeen[]; loose: number } {
  try {
    const read = ledger ?? readLedger();
    const { turns, loose } = turnsSeen(read.rows);
    const lines = turns.length ? runLines(runFile) : new Map<string, RunLines>();
    for (const t of turns) {
      const { has, missing } = elements(t, lines.get(t.turn));
      t.has = has;
      t.missing = missing;
      t.told = toldFor(t, read.told);
      if (t.told.length) t.has.push(toldPhrase(t.told));
    }
    return { turns, loose };
  } catch {
    return { turns: [], loose: 0 };
  }
}
