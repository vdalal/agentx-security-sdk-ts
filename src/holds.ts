/**
 * `npx @agentx-core/security-sdk holds [approve|deny|dismiss <receipt>]`: the calls your gateway is
 * holding for a person, and your answer to one. A port of `agentx holds` (agentx_sdk/cli.py
 * `execute_holds`): the same routes, the same key rules, the same sentences, so a TypeScript team
 * with an admin key can answer a hold without installing the Python package.
 *
 * Listing works with either key. Answering sends AGENTX_ADMIN_KEY: a gateway with admin keys
 * refuses an answer made with the agent's key, so an agent can never approve its own held call. A
 * single-key gateway with no admin key still accepts AGENTX_API_KEY.
 */
import type { Io } from "./cli";
import {
  commandRequest, projectDotenvHasKey, resolveAdminKey, resolveApiKey, resolveGatewayUrl, sanitizeDetail, stripControl,
  unusableGatewayUrl, type CommandAnswer, type GatewayConfig,
} from "./gateway";
import { KEY_COMMAND, KEY_ONLY_IN_DOTENV, keyEnding, savedKeyForCommand, usingSavedKeyCommandLine } from "./keyStep";
import { wrapWords } from "./protect";
import { HOLDS_COMMAND, plural, zonePhrase } from "./report";
import { ruleSafeAlternatives } from "./rulesForAgent";

export { HOLDS_COMMAND };
const RULE = "=".repeat(75);
const VERDICTS: Record<string, string> = { approve: "APPROVED", deny: "DENIED", dismiss: "DISMISSED" };
/** How long `holds` waits for the gateway, in seconds: Python's `team_rules._PATIENT_TIMEOUT` answer wait. */
export const WAIT_S = 30;
let waitS = WAIT_S;
let stillWaitingMs = 3000;
/** TEST ONLY: shorter waits. */
export function __setHoldsWaitForTests(seconds: number, sayAfterMs: number): void {
  waitS = seconds;
  stillWaitingMs = sayAfterMs;
}

/** True when the request went out and no answer came in time: it may have arrived. */
const noAnswer = (a: CommandAnswer) => "failed" in a && a.failed.startsWith("no answer within");

/** Whether this command has said it is waiting: a command that asks twice says it once. Reset by `holds()`. */
let saidWaiting = false;

/** From now until the returned function is called, one line on stderr if the wait gets long, once per command. */
function sayWhileWaiting(io: Io): () => void {
  const timer = setTimeout(() => {
    if (saidWaiting) return;
    saidWaiting = true;
    io.err("   Still waiting for your gateway...");
  }, stillWaitingMs);
  return () => clearTimeout(timer);
}

/**
 * One request with the patient wait, one line on stderr when it is long (Python's `_patiently`).
 * `askAgain`: a read with no answer is asked once more; never a send, which may have arrived.
 */
async function patiently(io: Io, cfg: GatewayConfig, method: "GET" | "POST", route: string, body?: unknown,
  askAgain = false): Promise<CommandAnswer> {
  const stop = sayWhileWaiting(io);
  try {
    const first = await commandRequest(cfg, method, route, body, waitS);
    return askAgain && noAnswer(first) ? await commandRequest(cfg, method, route, body, waitS) : first;
  } finally {
    stop();
  }
}

/** Python's `_REFUSAL_DETAIL_MAX`: how much of a gateway's refusal is printed. */
const DETAIL_MAX = 600;

function detailOf(a: CommandAnswer): string {
  if ("failed" in a) return a.failed;
  const d = a.body && typeof a.body === "object" ? (a.body as Record<string, unknown>).detail : undefined;
  // Python's `detail or res.text`: an empty detail falls back to the body, and a structured one
  // (FastAPI's 422 list) is printed as JSON, never "[object Object]" (review).
  const empty = Array.isArray(d) ? !d.length : d && typeof d === "object" ? !Object.keys(d).length : !d;
  const raw = empty ? a.text ?? "" : typeof d === "string" ? d : JSON.stringify(d);
  return sanitizeDetail(raw, DETAIL_MAX);
}

function when(v: unknown): string {
  const d = new Date(String(v ?? ""));
  if (Number.isNaN(d.getTime())) return sanitizeDetail(String(v ?? ""));
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** The team rule id that held `row`: its `policy_id`, else the "Team rule <id>" name (Python `_hold_rule_id`). */
function holdRuleId(row: Record<string, unknown>): string | null {
  if (typeof row.policy_id === "string" && row.policy_id.startsWith("team-")) return row.policy_id;
  const m = /^team rule (team-\S+)/i.exec(String(row.policy_violated ?? ""));
  return m ? m[1] : null;
}

function incidentsOf(a: CommandAnswer): Record<string, unknown>[] | null {
  if ("failed" in a || a.code !== 200) return null;
  const list = a.body && typeof a.body === "object" ? (a.body as Record<string, unknown>).incidents : undefined;
  return Array.isArray(list) ? list.filter((r): r is Record<string, unknown> => !!r && typeof r === "object") : null;
}

export async function holds(args: string[], io: Io): Promise<number> {
  saidWaiting = false;
  const e = io.env ?? process.env;
  const sub = (args[0] ?? "list").toLowerCase();
  // An own key only: `in` also matches `constructor` and `__proto__`, which survive the lowercasing (review).
  const isVerdict = Object.prototype.hasOwnProperty.call(VERDICTS, sub);
  if (!(sub === "list" || isVerdict) || (isVerdict && args.length < 2)) {
    io.out("\n⚠️  Usage:");
    io.out(`   ${HOLDS_COMMAND}                     the calls your gateway is holding for you`);
    io.out(`   ${HOLDS_COMMAND} approve <receipt>   let that call run`);
    io.out(`   ${HOLDS_COMMAND} deny <receipt>      stop it`);
    io.out(`   ${HOLDS_COMMAND} dismiss <receipt>   clear it from the list without an answer`);
    io.out(RULE);
    return 2;
  }
  const saved = savedKeyForCommand(e);
  if (saved) io.err(usingSavedKeyCommandLine(saved.key, saved.insteadOfEnv));
  const address = saved?.address ?? resolveGatewayUrl(undefined, e);
  const [adminKey, adminRefusal] = resolveAdminKey(address.source, e);
  const apiKey = saved?.key ?? resolveApiKey(e);
  // Listing uses the agent's key when there is one: the admin key travels only with an answer.
  const key = apiKey ?? adminKey;
  if (!key && adminRefusal) {
    io.out(`\n❌ Nothing was sent. ${adminRefusal}`);
    io.out(RULE);
    return 1;
  }
  if (!key && projectDotenvHasKey()) {
    KEY_ONLY_IN_DOTENV.forEach((line) => io.out(line));
    io.out(RULE);
    return 1;
  }
  if (!key) {
    io.out("\n⚠️  No AGENTX_API_KEY, so there is no gateway to ask. Without a key, no call is");
    io.out("   held for a person. Get a free key, in about a minute:");
    io.out(`   ▶ ${KEY_COMMAND}`);
    io.out(RULE);
    return 1;
  }
  const bad = unusableGatewayUrl(address.url);
  if (bad) {
    io.out(`\n❌ The gateway address cannot be used: ${bad}. Nothing was sent.`);
    io.out(RULE);
    return 1;
  }
  const cfg: GatewayConfig = { url: address.url, source: address.source, key };

  if (isVerdict) {
    const receipt = args[1];
    const shown = sanitizeDetail(receipt);
    if (adminRefusal) {
      io.out(`\n❌ Nothing was sent. ${adminRefusal}`);
      io.out(RULE);
      return 1;
    }
    // Only a call that is WAITING may be approved or denied: the resolve route takes a verdict on
    // any receipt. Dismiss clears any item, as the dashboard's does.
    let seen: string | undefined;     // the status the list showed: undefined = not seen
    if (sub !== "dismiss") {
      const rows = incidentsOf(await patiently(io, cfg, "GET", "/v1/incidents"));
      if (rows) {
        const row = rows.find((r) => r.receipt_id === receipt);
        if (row && row.status === "REPLACED") {
          // A later retry of the same payment holds it now (gateway 2026.11.14), as in Python.
          io.out(`\n❌ This held call (receipt ${shown}) was replaced by a later retry of the same payment, so nothing was sent.`);
          io.out("   Answer the newer held call for that payment instead: it is the one that pays if approved.");
          io.out(`   ▶ ${HOLDS_COMMAND}   (lists the calls waiting)`);
          io.out(RULE);
          return 1;
        }
        if (row && row.status !== "ESCALATED" && row.status !== "EXPIRED") {
          io.out(`\n❌ ${shown} is not waiting for an answer (its record says ${sanitizeDetail(String(row.status)).slice(0, 20)}), so nothing was sent.`);
          io.out(`   ▶ ${HOLDS_COMMAND}   (lists the calls that are)`);
          io.out(RULE);
          return 1;
        }
        seen = row ? String(row.status) : undefined;
      }
    }
    const answer = await patiently(io, { ...cfg, key: adminKey ?? key }, "POST",
      `/v1/incidents/${encodeURIComponent(receipt)}/resolve`, { status: VERDICTS[sub] });
    if ("failed" in answer && !answer.neverSent) {
      // No reply, and the request may have arrived (a timeout, a connection dropped after sending): the
      // gateway may have taken it (Python's `_unreached`).
      io.out(`\n❌ Your gateway at ${cfg.url} did not finish answering, so whether it took the answer is not known (${HOLDS_COMMAND} says): ${answer.failed}`);
      io.out(RULE);
      return 1;
    }
    if ("failed" in answer) {
      io.out(`\n❌ Your gateway at ${cfg.url} could not be reached (${answer.failed}), so the call was not answered.`);
      io.out(RULE);
      return 1;
    }
    if (answer.code === 404) {
      io.out(`\n❌ Your gateway holds no call with receipt ${shown}.`);
      io.out(`   ▶ ${HOLDS_COMMAND}   (lists the ones it does)`);
      io.out(RULE);
      return 1;
    }
    if (answer.code !== 200) {
      io.out(`\n❌ Your gateway refused the answer (${answer.code}): ${detailOf(answer)}`);
      if (answer.code >= 500 && answer.code <= 599) {
        // A 5xx can arrive after the answer was recorded.
        io.out("   Whether the answer was recorded is not known.");
        io.out(`   ▶ ${HOLDS_COMMAND}   (lists the calls still waiting)`);
      }
      io.out(RULE);
      return 1;
    }
    let said = { approve: "approved: the agent's call runs when it next checks",
      deny: "denied: the agent's call does not run",
      dismiss: "dismissed: cleared from the list" }[sub as "approve" | "deny" | "dismiss"];
    if (sub === "approve" && seen === "EXPIRED") {
      said = "approved, but the agent had stopped waiting, so that call did not run";
    } else if (sub === "approve" && seen !== "ESCALATED") {
      // Not in the list (it failed, or the hold is older than its newest rows): the gateway also
      // takes an approval on an expired hold, so promise nothing.
      said = "approved: the agent's call runs if it was still waiting";
    }
    io.out(`\n✅ ${shown} ${said}.`);
    io.out(RULE);
    return 0;
  }

  const listed = await patiently(io, cfg, "GET", "/v1/incidents", undefined, true);
  if ("failed" in listed) {
    io.out(`\n❌ Could not reach your gateway at ${cfg.url}: ${listed.failed}`);
    io.out(RULE);
    return 1;
  }
  const all = incidentsOf(listed);
  if (all === null) {
    io.out(`\n❌ Your gateway would not list its held calls (${listed.code}): ${detailOf(listed)}`);
    io.out(RULE);
    return 1;
  }
  const rows = all.filter((r) => r.status === "ESCALATED");
  if (!rows.length) {
    // Which key was asked: another terminal's agent can be on a different one, and its held call is not in this
    // list. With only the admin key, no call is "on" the key asked with, so none is named.
    const which = keyEnding(apiKey ?? "");
    io.out(`\n✅ No calls are waiting ${apiKey ? `on this key${which ? ` (${which.slice(2)})` : ""}` : "for your answer"}.`);
    io.out(RULE);
    return 0;
  }
  // The safe alternative of each team rule that held a row, read only when one did.
  let alts = new Map<string, string>();
  if (rows.some((r) => holdRuleId(r))) {
    const stop = sayWhileWaiting(io);
    try {
      alts = await ruleSafeAlternatives(address, key, waitS);
    } finally {
      stop();
    }
  }
  io.out(`\n⏸️  ${plural(rows.length, "call")} waiting for your answer, newest first${zonePhrase()}:`);
  for (const r of rows) {
    io.out(`\n   ${stripControl(String(r.receipt_id))}   ${when(r.created_at)}`);
    // No tool name = none was recorded, so "called a tool" would say more than the record does.
    const who = stripControl(String(r.agent_id || "an agent"));
    // "your team's rule", as the website's held card says it, not "Team rule team-3fa9...": the
    // why below names the rule (Python's `agentx holds` too).
    const named = stripControl(String(r.policy_violated || "a rule"));
    const rule = /^team rule\b/i.test(named) ? "your team's rule" : named;
    if (r.tool_name) io.out(`   ${who} called ${stripControl(String(r.tool_name))}, held by ${rule}`);
    else io.out(`   ${who}'s call was held by ${rule}`);
    // Why it was held, as the gateway told the agent: the person answering needs it.
    // Redacted as Python's `_sanitize_detail(..., limit=700)`: it quotes what the call contained,
    // which can be a token (review).
    const why = sanitizeDetail(String(r.challenge_issued || ""), 700);
    for (const line of wrapWords(why, 68)) io.out(`     ${line}`);
    // What the agent reads if the call is denied or dismissed, so the person deciding sees it too.
    const alt = alts.get(holdRuleId(r) ?? "");
    if (alt) {
      // Ending as the agent reads it (Python `_sentence_end`): with a full stop.
      const shown = sanitizeDetail(alt, 300);
      const ended = ".!?".includes(shown.slice(-1)) ? shown : `${shown}.`;
      for (const line of wrapWords(`Safe alternative: ${ended}`, 68)) io.out(`     ${line}`);
    }
  }
  io.out(`\n   ▶ ${HOLDS_COMMAND} approve|deny <receipt>`);
  io.out(RULE);
  return 0;
}
