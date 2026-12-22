/**
 * `agentx run`'s one-minute key step, the terminal half (the website half: ui/utils/cliPair.ts). When
 * `run` finds no key, it asks whether to get a free one. Only on a yes does it reach the website: it
 * sends the SHA-256 of a secret it keeps, prints the link the site returns, and asks every few seconds
 * until the person has signed up in the browser; then it collects the key, which only this secret
 * opens. The key is never printed. After a second yes it is saved in a per-user credentials file
 * outside any project (~/.agentx/credentials, readable only by the user, as gh and the AWS CLI keep
 * theirs), which only `agentx run` reads, and only when neither the environment nor the project's
 * .env sets AGENTX_API_KEY: a key there always wins. The decorator and `agentxProtect` outside `run` never read it.
 *
 * Every line after the question comes from the site's reply, so Python's `agentx run` (agentx_sdk/
 * key_step.py) and this one print the same words. The few lines that come before anything is fetched
 * live here and in key_step.py alike, and a test compares them.
 *
 * 🔴 THE THIRD PLACE THIS PACKAGE REACHES THE NETWORK (test/network-boundary.test.ts names it): only
 * after the person says yes, only to the AgentX website (AGENTX_SITE_URL to point it elsewhere).
 */
import { createHash, randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { postureWord, projectDotenvValue, resolvePosture } from "./gateway";

// www, never the bare domain: that answers 307 to www, which Python does not follow on a POST.
export const SITE_URL = "https://www.agentx-core.com";

// ---- The words that come before anything is fetched (key_step.py has the same) ----------------------

export const KEY_QUESTION = "No AgentX key, so nothing is stopped and your team's rules aren't checked. Get a free key now, in about a minute? [Y/n] ";
/** After a "no": run will not ask again, and the way back (each language names its own command). */
export function declinedLine(keyCommand: string): string {
  return `agentx run will not ask again. To get a key later: ${keyCommand}`;
}
export const KEY_COMMAND = "npx @agentx-core/security-sdk key";
export const USING_SAVED_KEY = "agentx run: using your AgentX key from ~/.agentx/credentials. Calls that break a rule are now stopped. To only watch, set AGENTX_POSTURE=audit; a key already set to enforce also needs setting to watch at agentx-core.com/app.";
/** The same, when AGENTX_POSTURE already says to watch: calls are then recorded, not stopped, except on a key the gateway
 *  already keeps at enforce (its first call without AGENTX_POSTURE=audit sets that). */
export const USING_SAVED_KEY_WATCHING = "agentx run: using your AgentX key from ~/.agentx/credentials. AGENTX_POSTURE says to watch, so calls that break a rule are recorded, not stopped, unless this key is already set to enforce (change that at agentx-core.com/app).";

/** The line `run` says when it hands its command the saved key, true to the posture the command will run in. */
export function usingSavedKeyLine(env: NodeJS.ProcessEnv): string {
  return resolvePosture(undefined, true, env) === "audit" ? USING_SAVED_KEY_WATCHING : USING_SAVED_KEY;
}
/** When AGENTX_API_KEY is set but blank and the project's .env has a key: `run` drops the blank one (childEnv), which may
 *  have been set on purpose to run with no key, so it is never done unsaid. */
export const BLANK_KEY_IGNORED = "agentx run: AGENTX_API_KEY is set but blank, so it is ignored. If your app loads the project's .env, the key there is used: calls go to your gateway, and those that break a rule are stopped. To run with no key, take it out of .env.";
export const BLANK_KEY_IGNORED_WATCHING = "agentx run: AGENTX_API_KEY is set but blank, so it is ignored. If your app loads the project's .env, the key there is used: calls go to your gateway, and those that break a rule are recorded, not stopped, unless that key is already set to enforce. To run with no key, take it out of .env.";
/** Either line's end, in place of its full stop, when a key is saved too: with the .env's gone, `run` would use that one. */
export const KEY_SAVED_TOO = " and move ~/.agentx/credentials, which has a saved key too.";

/** That line, true to the posture the app will have: the shell's AGENTX_POSTURE when it is set at all, since dotenv
 *  leaves it alone, else the .env's own. */
export function blankKeyLine(env: NodeJS.ProcessEnv, cwd?: string, home?: string): string {
  const posture = env.AGENTX_POSTURE !== undefined ? env.AGENTX_POSTURE : projectDotenvValue("AGENTX_POSTURE", cwd);
  const line = postureWord(posture) === "audit" ? BLANK_KEY_IGNORED_WATCHING : BLANK_KEY_IGNORED;
  return readCredentials(home) ? line.slice(0, -1) + KEY_SAVED_TOO : line;
}
export function unreachableLine(why: string): string {
  return `agentx run: could not reach the AgentX website for a key (${why}), so this run goes on without one.`;
}
/**
 * Asked before any key is made. Anyone who saw the pairing code can approve it with their own address,
 * and the key would then file this person's calls under theirs: the masked address (the site's
 * `approved_by`, v***@gmail.com) is how the person at the terminal tells. Default no.
 */
export function approvedByQuestion(masked: string): string {
  return `This link was approved in the browser as ${masked}. Is that you? [y/N] `;
}
/** After a no to that question, from run: the pairing is dropped and no key is made. */
export function notYouRunLine(keyCommand: string): string {
  return `No key was made, so this run goes on without one: someone who saw the code may have approved the link. For a new link, run ${keyCommand}, and keep the code it shows to yourself.`;
}
/** The same from the key command. */
export function notYouKeyLine(keyCommand: string): string {
  return `No key was made: someone who saw the code may have approved the link. For a new link, run ${keyCommand} again, and keep the code it shows to yourself.`;
}
/** The site's reply did not say who approved: no key is made (it fails closed). */
export const NO_APPROVER = "The site did not say who approved this link, so no key was made.";

/** A save that failed, after the key was made: the save question is asked again, so it is not lost (an email can get only three keys a day). */
export function couldNotSaveLine(why: string): string {
  return `Could not save the key to ~/.agentx/credentials (${why}). You still have it here: fix that, then answer yes to try again.`;
}

/** The key command's: it has no run to go on with. */
export function unreachableKeyCommandLine(why: string): string {
  return `agentx key: could not reach the AgentX website for a key (${why}). Try again in a minute.`;
}

// ---- The credentials file -----------------------------------------------------------------------------

export function agentxHome(home: string = os.homedir()): string {
  return path.join(home, ".agentx");
}
export function credentialsPath(home: string = os.homedir()): string {
  return path.join(agentxHome(home), "credentials");
}
function declineFile(home: string): string {
  return path.join(agentxHome(home), "key-step-declined");
}

export interface GotKey {
  key: string;
  gatewayUrl: string;
}

/** The saved key and gateway address, or undefined when there is no file or no key in it. */
export function readCredentials(home: string = os.homedir()): GotKey | undefined {
  let text: string;
  try {
    text = fs.readFileSync(credentialsPath(home), "utf8");
  } catch {
    return undefined;
  }
  const values: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([A-Z_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (m) values[m[1]] = m[2];
  }
  const key = (values.AGENTX_API_KEY ?? "").trim();
  return key ? { key, gatewayUrl: (values.AGENTX_GATEWAY_URL ?? "").trim() } : undefined;
}

/** The file's text with the key and address set: each replaced where it is, else added. */
export function withKeyLines(text: string, key: string, gatewayUrl: string): string {
  const want: Record<string, string> = { AGENTX_API_KEY: key, AGENTX_GATEWAY_URL: gatewayUrl };
  const seen = new Set<string>();
  const lines = text.split(/\r?\n/).map((line) => {
    const m = /^\s*(AGENTX_API_KEY|AGENTX_GATEWAY_URL)\s*=/.exec(line);
    if (!m) return line;
    seen.add(m[1]);
    return `${m[1]}=${want[m[1]]}`;
  });
  while (lines.length && lines[lines.length - 1] === "") lines.pop();
  for (const name of Object.keys(want)) if (!seen.has(name)) lines.push(`${name}=${want[name]}`);
  return `${lines.join("\n")}\n`;
}

/**
 * Saves the key for `agentx run`, readable only by this user (the folder 0700, the file 0600). Written
 * beside the file and then moved over it, so a save that fails (a full disk) keeps the older key.
 */
export function saveCredentials(got: GotKey, home: string = os.homedir()): void {
  fs.mkdirSync(agentxHome(home), { recursive: true, mode: 0o700 });
  let file = credentialsPath(home);
  try {
    file = fs.realpathSync(file); // a linked file stays a link
  } catch {
    /* a new file */
  }
  const beside = `${file}.${randomBytes(6).toString("hex")}.tmp`;
  let text = "";
  try {
    text = fs.readFileSync(file, "utf8");
  } catch {
    /* a new file */
  }
  try {
    fs.writeFileSync(beside, withKeyLines(text, got.key, got.gatewayUrl), { mode: 0o600, flag: "wx" });
    fs.renameSync(beside, file);
  } catch (e) {
    fs.rmSync(beside, { force: true }); // it can hold the key
    throw e;
  }
  try {
    fs.chmodSync(file, 0o600);
  } catch {
    /* Windows keeps a user's profile folder to that user already */
  }
}

// ---- Whether to offer the step ------------------------------------------------------------------------

export interface KeyStepOptions {
  env: NodeJS.ProcessEnv;
  /** Both stdin and stderr are a terminal: a person is there to answer. */
  interactive: boolean;
  home?: string;
}

/** `run` offers the step: no key, no saved key, a person at a terminal, not CI, never declined. */
export function offersKeyStep(opts: KeyStepOptions): boolean {
  const env = opts.env;
  const home = opts.home ?? os.homedir();
  if ((env.AGENTX_API_KEY ?? "").trim()) return false;
  if (readCredentials(home)) return false;
  if (!opts.interactive) return false;
  if ((env.CI ?? "").trim() && env.CI !== "false") return false;
  return !fs.existsSync(declineFile(home));
}

function rememberDecline(home: string): void {
  try {
    fs.mkdirSync(agentxHome(home), { recursive: true, mode: 0o700 });
    fs.writeFileSync(declineFile(home), new Date().toISOString());
  } catch {
    /* not remembered: asked again next time */
  }
}

function forgetDecline(home: string): void {
  try {
    fs.rmSync(declineFile(home), { force: true });
  } catch {
    /* nothing to forget */
  }
}

// ---- The step -----------------------------------------------------------------------------------------

export interface KeyStepIo {
  err: (line: string) => void;
  /** Asks and resolves to the answer; undefined when there is no answer (stdin closed). */
  ask: (question: string) => Promise<string | undefined>;
  /** Resolves when the person presses Ctrl+C, so the wait can stop. */
  interrupted?: Promise<void>;
  sleep?: (ms: number) => Promise<void>;
  fetch?: typeof fetch;
}

const yes = (answer: string | undefined) => answer !== undefined && /^(|y|yes)$/i.test(answer.trim());

/**
 * The step. `fromRun`: asked by `run` (a "no" is remembered, and said); else the `key` command (asked
 * on purpose, so no question first). Resolves to the key and gateway address for this run, or
 * undefined. Never throws: a run goes on without a key whatever happens here.
 */
export async function keyStep(opts: KeyStepOptions & { fromRun: boolean }, io: KeyStepIo): Promise<GotKey | undefined> {
  try {
    return await keyStepInner(opts, io);
  } catch (e) {
    io.err((opts.fromRun ? unreachableLine : unreachableKeyCommandLine)(e instanceof Error ? e.message : String(e)));
    return undefined;
  }
}

async function keyStepInner(opts: KeyStepOptions & { fromRun: boolean }, io: KeyStepIo): Promise<GotKey | undefined> {
  const home = opts.home ?? os.homedir();
  if (opts.fromRun) {
    const answer = await io.ask(KEY_QUESTION);
    if (!yes(answer)) {
      if (answer !== undefined) {
        rememberDecline(home);
        io.err(declinedLine(KEY_COMMAND));
      }
      return undefined;
    }
  }
  forgetDecline(home);
  // The key command has no run to go on with: its own lines where the run's would say "this run".
  const after = opts.fromRun ? "" : "_key_command";
  const unreachable = opts.fromRun ? unreachableLine : unreachableKeyCommandLine;
  const site =((opts.env.AGENTX_SITE_URL ?? "").trim() || SITE_URL).replace(/\/+$/, "");
  const sleep = io.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const secret = randomBytes(32).toString("base64url");
  const post = async (route: string, body: unknown) => {
    const init: RequestInit = {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(15_000),
    };
    // A direct call, so test/network-boundary.test.ts sees this reach; tests pass their own.
    const res = io.fetch ? await io.fetch(`${site}${route}`, init) : await fetch(`${site}${route}`, init);
    let data: any = {};
    try {
      data = await res.json();
    } catch {
      /* not JSON */
    }
    return { status: res.status, data };
  };

  const started = await post("/api/cli-pair", { secret_sha256: createHash("sha256").update(secret).digest("hex"), client: "node" });
  if (started.status !== 200 || typeof started.data?.code !== "string") {
    io.err(unreachable(typeof started.data?.error === "string" ? started.data.error : `HTTP ${started.status}`));
    return undefined;
  }
  const say: Record<string, string> = started.data.say ?? {};
  const line = (k: string) => {
    if (typeof say[k] === "string" && say[k]) io.err(say[k]);
  };
  line("link");
  line("code");
  line("waiting");

  const interval = Math.max(1, Number(started.data.interval) || 3) * 1000;
  const deadline = Date.now() + (Number(started.data.expires_in) || 600) * 1000;
  let stopped = false;
  io.interrupted?.then(() => {
    stopped = true;
  });
  while (!stopped && Date.now() < deadline) {
    await Promise.race([sleep(interval), io.interrupted ?? new Promise(() => undefined)]);
    if (stopped) break;
    let polled;
    try {
      polled = await post("/api/cli-pair/poll", { code: started.data.code, secret });
    } catch {
      continue; // a dropped request: ask again on the next tick
    }
    let status = polled.data?.status;
    if (status === "pending" || polled.status === 429) continue;
    if (status === "approved") {
      // Who approved, before any key exists: anyone who saw the code could have. A no (or no answer)
      // drops the pairing with nothing minted, so none of the owner's keys for the day is spent.
      const by = typeof polled.data.approved_by === "string" ? polled.data.approved_by.trim() : "";
      const mine = !!by && /^(y|yes)$/i.test(((await io.ask(approvedByQuestion(by))) ?? "").trim());
      if (!mine) {
        try {
          await post("/api/cli-pair/poll", { code: started.data.code, secret, decline: true });
        } catch {
          /* it expires on its own in minutes */
        }
        io.err(by ? (opts.fromRun ? notYouRunLine : notYouKeyLine)(KEY_COMMAND) : NO_APPROVER);
        return undefined;
      }
      // As the poll does: a busy reply or a dropped request is asked again until the link's deadline.
      // A retry after a reply that was lost gets "gone", so it can never make two keys.
      let confirmed;
      while (!stopped && Date.now() < deadline) {
        try {
          confirmed = await post("/api/cli-pair/poll", { code: started.data.code, secret, confirm: true });
        } catch {
          confirmed = undefined;
        }
        if (confirmed && confirmed.status !== 429) break;
        await Promise.race([sleep(interval), io.interrupted ?? new Promise(() => undefined)]);
      }
      if (!confirmed || confirmed.status === 429) {
        if (!stopped) line(`expired${after}`);
        return undefined;
      }
      polled = confirmed;
      status = polled.data?.status;
    }
    if (status === "ready" && typeof polled.data.key === "string") {
      const got = { key: polled.data.key, gatewayUrl: String(polled.data.gateway_url ?? "") };
      line("ready");
      while (yes(await io.ask(say.save_question || "Save it for agentx run on this computer? [Y/n] "))) {
        try {
          saveCredentials(got, home);
        } catch (e) {
          io.err(couldNotSaveLine(e instanceof Error ? e.message : String(e)));
          continue;
        }
        line(`saved${after}`);
        return got;
      }
      line(`not_saved${after}`);
      return got;
    }
    if (status === "expired") {
      line(`expired${after}`);
      return undefined;
    }
    if (status === "refused") {
      io.err(`agentx ${opts.fromRun ? "run" : "key"}: ${String(polled.data.error ?? "the key could not be made")}`);
      return undefined;
    }
    io.err(unreachable(`HTTP ${polled.status}`));
    return undefined;
  }
  if (!stopped) line(`expired${after}`);
  return undefined;
}
