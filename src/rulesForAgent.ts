/**
 * The team rules as text for the agent's instructions: the Python SDK's `agentx_sdk.rules_for_agent()`.
 *
 * One line per active rule, in the words `agentx rule add` shows the person: what needs a person, why,
 * the safe alternative when the rule names one, and `[id, version VERSION]`, so a record can say which
 * wording the agent was told. With AGENTX_API_KEY set, the gateway's copy (with a key the gateway
 * decides); otherwise this project's `.agentx/team-rules.json`. Called inside `turn()`, it writes a
 * "told" line to the local ledger: ids and versions only, never the words.
 *
 * Every sentence and version is Python's, character for character: `test/rulesForAgent.test.ts` checks
 * this file against `test/fixtures/rule-vectors.json`, which a Python test holds to Python's own answer.
 */
import * as crypto from "crypto";
import * as fs from "fs";
import { commandRequest, resolveApiKey, resolveGatewayUrl, warnOnce } from "./gateway";
import { appendTold } from "./ledger";
import { currentRun, currentTrace } from "./runs";
import { rulesPath } from "./toolChanges";

export interface TeamRule {
  id: string;
  tools: string[];
  match: string[];
  why: string;
  action?: string;
  where_ask_unsupported?: string;
  active?: boolean;
  only_in?: string[];
  argument?: string;
  hold_at?: number | Record<string, number>;
  currency?: string;
  currency_field?: string;
  unit?: string;
  recipient?: string;
  safe_alternative?: string;
  // A rule that counts calls over time, checked by a gateway only.
  at_most?: number;
  per?: string;
  by?: string;
  then?: string;
  [extra: string]: unknown;
}

export const RULES_BLOCK_TITLE = "Team rules (kept by AgentX):";
const SHELL = "shell";
const SHELL_TOOLS = ["Bash", "PowerShell"];
const ID_PREFIX = "team-";
const SAFE_ALTERNATIVE_MAX = 300;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f]/;
// eslint-disable-next-line no-control-regex
const CONTROL_ALL_RE = /[\u0000-\u001f\u007f-\u009f]/g;

// The fields that change what a rule checks or says (Python `team_rules.RULE_VERSION_FIELDS`).
const RULE_VERSION_FIELDS = ["tools", "match", "argument", "hold_at", "currency", "currency_field", "unit",
  "recipient", "only_in", "action", "where_ask_unsupported", "why", "safe_alternative",
  "at_most", "per", "by", "then"];
const RULE_VERSION_DEFAULTS: Record<string, unknown> = { action: "ask", where_ask_unsupported: "warn" };

/**
 * JSON as Python's `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)` writes it:
 * keys sorted, no spaces, every character past ASCII as `\uXXXX`.
 */
export function canonicalJson(v: unknown): string {
  if (v === null || typeof v !== "object") {
    const s = JSON.stringify(v);
    return typeof v === "string" ? s.replace(/[\u0080-￿]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")) : s;
  }
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  const obj = v as Record<string, unknown>;
  return "{" + Object.keys(obj).sort().map((k) => canonicalJson(k) + ":" + canonicalJson(obj[k])).join(",") + "}";
}

/** 8 hex characters naming what one rule checks and says, or null for something that is not a rule (Python `rule_version`). */
export function ruleVersion(rule: unknown): string | null {
  try {
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) return null;
    const r = rule as Record<string, unknown>;
    const body: Record<string, unknown> = { ...RULE_VERSION_DEFAULTS };
    for (const k of RULE_VERSION_FIELDS) {
      if (k in r && r[k] !== null && r[k] !== undefined) body[k] = r[k];
    }
    return crypto.createHash("sha256").update(canonicalJson(body), "utf8").digest("hex").slice(0, 8);
  } catch {
    return null;
  }
}

function joined(items: string[], word: string): string {
  return items.length === 1 ? items[0] : `${items.slice(0, -1).join(", ")} ${word} ${items[items.length - 1]}`;
}

function leadingName(tool: string): string {
  if (tool.startsWith("mcp__")) {
    const first = tool.indexOf("__");
    const second = tool.indexOf("__", first + 2);
    if (second >= 0 && tool.slice(second + 2)) return tool.slice(second + 2);
  }
  return tool;
}

function shownPhrases(rule: TeamRule): string[] {
  const tools = rule.tools || [];
  const match = [...(rule.match || [])];
  if (tools.length === 1 && tools[0] !== SHELL && !SHELL_TOOLS.includes(tools[0])) {
    const lead = leadingName(tools[0]).toLowerCase();
    const full = String(tools[0]).toLowerCase();
    return match.filter((m) => !lead.includes(String(m).toLowerCase()) && String(m).toLowerCase() !== full);
  }
  return match;
}

function everyCall(rule: TeamRule): boolean {
  const tools = rule.tools || [];
  return !("argument" in rule) && tools.length === 1 && tools[0] !== SHELL && !SHELL_TOOLS.includes(tools[0])
    && (rule.match || []).length > 0 && shownPhrases(rule).length === 0;
}

function onlyInWords(rule: TeamRule): string {
  const only = rule.only_in;
  if (!only || !only.length) return "";
  return `, when it targets ${joined(only, "or")}${only.length > 1 ? ", or" : " or"} its environment is unknown`;
}

/** Python's `"{:,}".format(n)`, with a whole float written as an integer. */
function num(n: number): string {
  return n.toLocaleString("en-US", { useGrouping: true, maximumFractionDigits: 20 });
}

function holdAtWords(holdAt: number | Record<string, number>, currency?: string): string {
  const unit = currency ? " " + currency.toUpperCase() : "";
  if (typeof holdAt !== "object" || holdAt === null) return num(holdAt as number) + unit;
  const parts = Object.entries(holdAt).map(([env, n]) => `${num(n)}${unit} on ${env}`);
  const said = parts.length === 1 ? parts[0] : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
  return `${said}, and ${num(Math.min(...Object.values(holdAt)))}${unit} anywhere else`;
}

const PER_RE = /^([1-9][0-9]{0,5})([mhd])$/;

/** "1h" -> "the last hour", "30m" -> "the last 30 minutes" (Python `_window_words`). */
function windowWords(per: unknown): string {
  const m = PER_RE.exec(String(per));
  if (!m) return `the last ${String(per)}`;
  const n = Number(m[1]);
  const unit = ({ m: "minute", h: "hour", d: "day" } as Record<string, string>)[m[2]];
  return n === 1 ? `the last ${unit}` : `the last ${n} ${unit}s`;
}

/** A rule that counts calls over time (it has `at_most`); only a gateway counts. */
export function isCountRule(rule: TeamRule): boolean {
  return "at_most" in rule;
}

/** "once 20 such calls for the same account ran in the last hour" (Python `count_says`). */
function countSays(rule: TeamRule): string {
  const by = String(rule.by);
  const whose = by === "key" ? "" : by === "agent" ? " from the same agent" : by === "session" ? " in the same session"
    : ` for the same ${by.split(".").pop()!.replace(/_/g, " ")}`;
  const n = Number(rule.at_most);
  return `once ${n} such call${n === 1 ? "" : "s"}${whose} ran in ${windowWords(rule.per)}`;
}

function describe(rule: TeamRule): string {
  const quoted = (xs: string[]) => xs.map((m) => `"${m}"`);
  if (isCountRule(rule)) {
    const shown = shownPhrases(rule);
    const words = shown.length ? ` that contains ${joined(quoted(shown), "and")}` : "";
    return `${joined(rule.tools.map((t) => `a call to the tool '${t}'`), "or")}${words}, ${countSays(rule)}${onlyInWords(rule)}`;
  }
  if ("argument" in rule && "hold_at" in rule && rule.hold_at !== undefined) {
    const shown = shownPhrases(rule);
    const words = shown.length ? ` that contains ${joined(quoted(shown), "and")} and` : "";
    return `${joined(rule.tools.map((t) => `a call to the tool '${t}'`), "or")}${words} whose ${rule.argument} is at or above ${holdAtWords(rule.hold_at, rule.currency)}${onlyInWords(rule)}`;
  }
  if (everyCall(rule)) return `every call to the tool '${rule.tools[0]}'${onlyInWords(rule)}`;
  const tools = joined(rule.tools.map((t) => (t === SHELL ? "any shell command" : `a call to the tool '${t}'`)), "or");
  return `${tools} that contains ${joined(quoted(shownPhrases(rule)), "and")}${onlyInWords(rule)}`;
}

/** Python `_sentence_end`: control characters as spaces, spaces stripped (not `trim()`, which keeps
 * characters Python's `strip()` drops), then a full stop unless it already ends a sentence. */
function sentenceEnd(text: unknown): string {
  const s = String(text ?? "").replace(CONTROL_ALL_RE, " ").replace(/^ +| +$/g, "");
  return !s || ".!?".includes(s[s.length - 1]) ? s : s + ".";
}

/** The one line the agent is told for `rule` (Python `rule_sentence`). `counted`: a gateway counts this
 * agent's calls; without one a counting rule is said as a limit to keep. */
export function ruleSentence(rule: TeamRule, counted = true): string {
  let first = `Ask a person before ${describe(rule)}.`;
  if (isCountRule(rule)) {
    const d = describe(rule);
    const said = !counted ? "is past your team's limit; stay under it"
      : rule.then === "stop" ? "is stopped, and the stop says when the next call can run" : "needs a person first";
    first = `${d.slice(0, 1).toUpperCase()}${d.slice(1)}, ${said}.`;
  }
  const parts = [first, `Why: ${sentenceEnd(rule.why)}`];
  if (typeof rule.safe_alternative === "string" && rule.safe_alternative.trim()) {
    parts.push(`Safe alternative: ${sentenceEnd(rule.safe_alternative)}`);
  }
  parts.push(`[${rule.id}, version ${ruleVersion(rule)}]`);
  // One line, whatever the rule holds: a line break in its why or a phrase would start a line of
  // its own in the agent's instructions. Python's `rule_sentence` does the same.
  return parts.join(" ").replace(CONTROL_ALL_RE, " ");
}

/** The block the agent is told, or "" when no rule is active (Python `rules_block`). */
export function rulesBlock(rules: readonly TeamRule[], counted = true): string {
  const active = rules.filter((r) => r.active !== false);
  if (!active.length) return "";
  return [RULES_BLOCK_TITLE, ...active.map((r) => "- " + ruleSentence(r, counted))].join("\n");
}

/** Why `value` cannot be a rule's safe alternative, or null when it can (Python `safe_alternative_problem`). */
export function safeAlternativeProblem(value: unknown): string | null {
  if (typeof value !== "string") return "is not text";
  if (!value.trim()) return "is empty";
  if (value.length > SAFE_ALTERNATIVE_MAX) return `is longer than ${SAFE_ALTERNATIVE_MAX} characters`;
  if (CONTROL_RE.test(value)) return "holds a line break or another control character";
  return null;
}

/** A rule as the readers accept it, or null: the checks the sentence depends on (Python `_check_rule`'s core). */
function checkedRule(r: unknown): TeamRule | null {
  if (!r || typeof r !== "object" || Array.isArray(r)) return null;
  const x = r as TeamRule;
  const strings = (v: unknown) => Array.isArray(v) && v.length > 0 && v.every((s) => typeof s === "string" && s.trim());
  if (typeof x.id !== "string" || !x.id.startsWith(ID_PREFIX)) return null;
  if (typeof x.why !== "string" || !x.why.trim()) return null;
  if (!strings(x.tools) || !strings(x.match)) return null;
  if (x.active !== undefined && typeof x.active !== "boolean") return null;
  if ("safe_alternative" in x && safeAlternativeProblem(x.safe_alternative)) return null;
  if ("only_in" in x && !strings(x.only_in)) return null;
  return x;
}

/** This project's rules file, every rule checked. Throws for a file that exists and cannot be read. */
function readFileRules(file: string): TeamRule[] {
  if (!fs.existsSync(file)) return [];
  const doc = JSON.parse(fs.readFileSync(file, "utf8").replace(/^﻿/, ""));
  if (!doc || typeof doc !== "object" || !Array.isArray(doc.rules)) throw new Error(`${file} is not a team rules file`);
  return doc.rules.map((r: unknown) => {
    const c = checkedRule(r);
    if (!c) throw new Error(`${file} holds a rule that cannot be read`);
    return c;
  });
}

function fingerprint(rules: readonly unknown[]): string {
  return crypto.createHash("sha256").update(canonicalJson(rules), "utf8").digest("hex").slice(0, 16);
}

export interface RulesForAgentOptions {
  /** The gateway's address; else AGENTX_GATEWAY_URL, as the rest of this package reads it. */
  gatewayUrl?: string;
  /** The key; else AGENTX_API_KEY. "" reads the file even when the variable is set. */
  key?: string;
}

// The gateway's answer to GET /v1/rules, kept a minute per (gateway, key): a prompt built per request
// would otherwise wait up to 3 s on the gateway each time. Python `_gateway_rules`.
const GATEWAY_RULES_TTL_MS = 60_000;
const gatewayRulesSeen = new Map<string, { at: number; listed: TeamRule[] | null; counts?: boolean }>();

/** For tests: forget the gateway answers kept. */
export function __resetGatewayRulesForTests(): void {
  gatewayRulesSeen.clear();
}

async function gatewayRules(address: ReturnType<typeof resolveGatewayUrl>, key: string, waitS = 3): Promise<TeamRule[] | null> {
  const slot = `${address.url}\n${key}`;
  const seen = gatewayRulesSeen.get(slot);
  if (seen && Date.now() - seen.at < GATEWAY_RULES_TTL_MS) return seen.listed;
  const got = await commandRequest({ url: address.url, source: address.source, key }, "GET", "/v1/rules", undefined, waitS);
  const view = "body" in got && got.code === 200 ? (got.body as Record<string, unknown> | null) : null;
  const listed = view && Array.isArray(view.list) && view.readable !== false && view.source !== "none"
    ? (view.list as unknown[]).map(checkedRule).filter((r): r is TeamRule => r !== null)
    : null;
  gatewayRulesSeen.set(slot, { at: Date.now(), listed, counts: view?.counts_calls === true });
  return listed;
}

/** Whether the gateway last read for this key said it counts calls for a rule with a limit (Python
 * `_gateway_counts_calls`). False when unknown. */
function gatewayCountsCalls(address: ReturnType<typeof resolveGatewayUrl>, key: string): boolean {
  return gatewayRulesSeen.get(`${address.url}\n${key}`)?.counts === true;
}

/**
 * {team rule id: its safe alternative}: the gateway's copy, else this project's file; an empty map
 * when neither can be read. For `holds`, so the person deciding sees what the agent reads if the
 * call is denied (Python `_hold_safe_alternatives`). Never throws.
 */
export async function ruleSafeAlternatives(address: ReturnType<typeof resolveGatewayUrl>, key: string | null,
  waitS = 3): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  try {
    // `holds` passes its own longer wait: with 3 s, a gateway still waking up lost every safe alternative.
    let rules = key ? await gatewayRules(address, key, waitS) : null;
    if (rules === null) rules = readFileRules(rulesPath());
    for (const r of rules) {
      if (typeof r.safe_alternative === "string" && r.safe_alternative.trim()) out.set(r.id, r.safe_alternative.trim());
    }
  } catch {
    /* a hint for the person deciding, never a failed listing */
  }
  return out;
}

/** The team rules calls are checked against, and where they came from (Python `rules_in_force`). */
export async function rulesInForce(opts: RulesForAgentOptions = {}): Promise<{ rules: TeamRule[]; source: "gateway" | "file" }> {
  const file = rulesPath();
  const local = readFileRules(file);
  const key = opts.key !== undefined ? opts.key : resolveApiKey();
  if (!key) return { rules: local, source: "file" };
  const address = resolveGatewayUrl(opts.gatewayUrl);
  const listed = await gatewayRules(address, key);
  if (!listed) {
    warnOnce("rules-for-agent-gateway", `⚠️  [AgentX] Could not read your gateway's team rules, so the agent is told the ones in ${file} instead. Your gateway checks calls against its own copy: agentx rule list shows whether the two match.`);
    return { rules: local, source: "file" };
  }
  if (fingerprint(listed) !== fingerprint(local)) {
    warnOnce("rules-for-agent-differ", `⚠️  [AgentX] Your gateway's team rules differ from ${file}. The agent is told the gateway's, since those are the ones it checks calls against; agentx rule pull copies them into the file.`);
  }
  return { rules: listed, source: "gateway" };
}

/**
 * When a gateway stop came from a team rule, write its id and version to the record of what the agent
 * was told (route "stop"). Only a stop the agent reads: a hold is not. Never throws (Python
 * `_record_team_rule_stop`).
 */
export function recordTeamRuleStop(body: Record<string, unknown> | null | undefined): void {
  try {
    if (!body || body.detection_layer !== "team_rule" || body.status === "ESCALATED") return;
    if (typeof body.policy_id !== "string" || !body.policy_id) return;
    const trace = currentTrace();
    const turn = currentRun();
    appendTold({
      k: "told", ts: Date.now(), route: "stop", how: "exact",
      rules: [{ id: body.policy_id, ...(typeof body.rule_version === "string" ? { ver: body.rule_version } : {}) }],
      ...(trace ? { trace } : {}), ...(turn ? { turn } : {}),
    });
  } catch {
    /* the record is never worth a failed call */
  }
}

/**
 * The team rules as text for your agent's instructions (its system prompt), or "" when no rule is
 * active. Called inside `turn()`, it notes in the record which rules the agent was told; outside
 * one, nothing is noted. Never throws: a rules file that cannot be read gives "" and one line on
 * stderr.
 */
export async function rulesForAgent(opts: RulesForAgentOptions = {}): Promise<string> {
  let rules: TeamRule[];
  let source: "gateway" | "file";
  try {
    ({ rules, source } = await rulesInForce(opts));
  } catch (err) {
    warnOnce("rules-for-agent-unreadable", `⚠️  [AgentX] Could not read the team rules (${(err as Error).message}), so the agent is told none.`);
    return "";
  }
  // "Is stopped" only where the gateway said it counts (Python's `rules_for_agent`); otherwise a
  // counting rule is told as a limit to keep.
  const key = opts.key !== undefined ? opts.key : resolveApiKey();
  const counted = source === "gateway" && !!key && gatewayCountsCalls(resolveGatewayUrl(opts.gatewayUrl), key);
  const text = rulesBlock(rules, counted);
  // Recorded only inside turn(), as Python's `_record_handed`: outside one the turn is not known,
  // and a note with no turn says nothing true about which turn was told.
  const turn = currentRun();
  if (text && turn) {
    try {
      const trace = currentTrace();
      appendTold({
        k: "told", ts: Date.now(), route: "system_prompt", how: "exact",
        rules: rules.filter((r) => r.active !== false).map((r) => ({ id: r.id, ver: ruleVersion(r) ?? undefined })),
        ...(trace ? { trace } : {}), turn,
      });
    } catch {
      /* the record is never worth a failed agent */
    }
  }
  return text;
}
