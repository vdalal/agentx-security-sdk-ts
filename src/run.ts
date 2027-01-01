/**
 * `npx @agentx-core/security-sdk run <command>`: start a Node app with AgentX checking and recording
 * its tool calls, with no change to its code (the Python `agentx run`'s twin, agentx_sdk/run.py).
 *
 *     npx @agentx-core/security-sdk run node agent.js
 *     npx @agentx-core/security-sdk run npx tsx agent.ts
 *
 * It starts the command as given, with runPreload.js added to NODE_OPTIONS, so every Node process
 * the command starts loads it first. It exits with the command's own exit code, and a command a
 * signal ended ends this process the same way. 127: no such command; 126: it could not start.
 *
 * 🔴 THE ONE PLACE THIS PACKAGE STARTS A PROCESS (test/network-boundary.test.ts names it): the
 * command the person typed, nothing else.
 */
import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import * as readline from "node:readline";
import { randomUUID } from "node:crypto";
import { CI_USAGE, ciCaught, ciLedgerPath, ciNoCalls, ciOn, ciSummary, countRun, EVIDENCE_WITH_PYTHON, NO_CALLS_FAILS, NO_KEY_CHECKS_NOTHING, NOTHING_CHECKED, parseCi } from "./runCi";
import { kindsPhrase } from "./runWords";
import { DEFAULT_GATEWAY_URL, projectDotenvHasKey, projectDotenvValue } from "./gateway";
import { blankKeyLine, insteadOfEnvAddress, keyInDotenvLine, keyInShellLine, keyStep, offersKeyStep, readCredentials, usingSavedKeyLine, type GotKey, type KeyStepIo } from "./keyStep";

export interface RunIo {
  err: (line: string) => void;
  out: (line: string) => void;
}

export const RUN_USAGE = `npx @agentx-core/security-sdk run <command> [its arguments]

Starts the command with AgentX checking and recording the tool calls its Node code makes through
${kindsPhrase()}, with no change to the code. For example:

    npx @agentx-core/security-sdk run node agent.js
    npx @agentx-core/security-sdk run npx tsx agent.ts

With an AgentX key, the AgentX gateway checks each call before it runs. Without one, each call is
recorded and runs, and run offers to get you a free key. The key comes from AGENTX_API_KEY, else
from the project's .env (your app has to load it), else from ~/.agentx/credentials, where
\`npx @agentx-core/security-sdk key\` saves one.`;

export const KEY_USAGE = `npx @agentx-core/security-sdk key

Gets a free AgentX key in about a minute: it prints a link, you sign up in the browser, and the key
comes back to this terminal. It is never shown. If you say yes, it is saved in ~/.agentx/credentials
(only you can read it). run, holds and evidence use the saved key when neither your shell nor your
project's .env sets one.`;

/** Said by the key command when the shell, else the project's .env, already sets a key (Python's key_step.py, word for word). */
export const SHELL_KEY_WINS = "Your shell already sets AGENTX_API_KEY, so agentx run uses that key here, not one from this command.";
export const ENV_KEY_WINS = "Your project's .env already sets AGENTX_API_KEY, so agentx run uses that key here, not one from this command.";
export const ENV_KEY_ANYWAY = "Get another key for this computer anyway? An email can get three keys a day. [y/N] ";

/** `npx @agentx-core/security-sdk key`: the key step on purpose, with no question first. */
export async function keyCommand(argv: string[], io: RunIo, env: NodeJS.ProcessEnv = process.env, deps: RunKeyDeps = { interactive: !!process.stdin.isTTY && !!process.stderr.isTTY }): Promise<number> {
  if (["-h", "--help", "help"].includes(argv[0] ?? "")) {
    io.out(KEY_USAGE);
    return 0;
  }
  if (!deps.interactive) {
    io.err("agentx key: this needs a terminal you can answer in. Run it in one, or set AGENTX_API_KEY.");
    return 2;
  }
  if (readCredentials(deps.home)) io.err("You already have a key saved in ~/.agentx/credentials. A new one replaces it if you save it.");
  const own = deps.keyIo ? undefined : terminalKeyIo(io);
  try {
    // A key the shell or the project's .env sets wins in agentx run, the shell's first, so a key got here
    // would go unused there, and it spends one of this email's three keys for the day: said, and asked, first.
    const wins = (env.AGENTX_API_KEY ?? "").trim() ? SHELL_KEY_WINS : projectDotenvHasKey(deps.cwd) ? ENV_KEY_WINS : undefined;
    if (wins) {
      io.err(wins);
      if (!/^(y|yes)$/i.test(((await (deps.keyIo ?? own!.keyIo).ask(ENV_KEY_ANYWAY)) ?? "").trim())) return 0;
    }
    const got = await keyStep({ env, interactive: true, home: deps.home, fromRun: false }, deps.keyIo ?? own!.keyIo);
    return got ? 0 : 1;
  } finally {
    own?.done();
  }
}

/** The preload, beside this file in the built package. */
export function preloadPath(dir: string = __dirname): string {
  return path.join(dir, "runPreload.js");
}

/**
 * The command's environment: the preload first in NODE_OPTIONS, once, and no blank AGENTX_API_KEY, the
 * rest as it was. The path is written with forward slashes and quoted, which Node reads on every
 * platform. A blank key is no key, but dotenv leaves any name already set alone, so passed on it would
 * keep the app's own .env key out and the app would run with none, unsaid.
 */
export function childEnv(env: NodeJS.ProcessEnv = process.env, preload: string = preloadPath()): NodeJS.ProcessEnv {
  const quoted = JSON.stringify(preload.replace(/\\/g, "/"));
  const flag = `--require ${quoted}`;
  const rest = (env.NODE_OPTIONS ?? "").split(flag).join(" ").replace(/\s+/g, " ").trim();
  const out: NodeJS.ProcessEnv = { ...env, NODE_OPTIONS: rest ? `${flag} ${rest}` : flag };
  delete out.AGENTX_RUN_SAID;
  if (!(out.AGENTX_API_KEY ?? "").trim()) delete out.AGENTX_API_KEY;
  return out;
}

const BATCH = new Set([".bat", ".cmd"]);
const CMD_SPECIAL = /[&|<>^%"]/;

/**
 * The program `name` is on Windows, found as PowerShell finds it: the first PATH folder holding a
 * match, in PATHEXT order inside it. Undefined when PATH has none. Elsewhere spawn looks it up.
 */
export function resolveOnWindows(name: string, env: NodeJS.ProcessEnv = process.env): string | undefined {
  const exts = (env.PATHEXT || ".COM;.EXE;.BAT;.CMD").split(";").filter(Boolean);
  const hasExt = path.extname(name) !== "";
  const candidates = (base: string) => (hasExt ? [base, ...exts.map((e) => base + e)] : exts.map((e) => base + e));
  if (path.dirname(name) !== ".") {
    return candidates(name).find((c) => isFile(c));
  }
  for (const dir of (env.PATH ?? env.Path ?? "").split(path.delimiter).filter(Boolean)) {
    const hit = candidates(path.join(dir, name)).find((c) => isFile(c));
    if (hit) return hit;
  }
  return undefined;
}

function isFile(p: string): boolean {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

/** Why a .bat or .cmd shim is not started (cmd.exe would read an argument as its own), else undefined. Python's words. */
export function batchRefusal(program: string, args: string[]): string | undefined {
  if (!BATCH.has(path.extname(program).toLowerCase())) return undefined;
  if (!args.some((a) => CMD_SPECIAL.test(a))) return undefined;
  return `agentx run: did not start '${program}'. It is a batch file, which Windows runs through cmd.exe, and ` +
    "cmd.exe would read a special character in your arguments (& | < > ^ % or \") as its own. Give the full " +
    "path of the program it starts instead.";
}

const quoteForCmd = (a: string) => (/[\s]/.test(a) || a === "" ? `"${a}"` : a);

/** What `run` needs from the terminal for the key step; tests pass their own. */
export interface RunKeyDeps {
  interactive: boolean;
  home?: string;
  keyIo?: KeyStepIo;
  /** Where the project's `.env` is looked for; the working directory when unset. */
  cwd?: string;
}

// How long the terminal is read for what was typed before a question. It is already waiting there, so this is only
// the time to hand it over.
const TYPED_AHEAD_MS = 80;

/**
 * Throw away what was typed at the terminal before a question is asked. The terminal keeps it, and it was then taken
 * as the answer: an Enter left over from pasting the command said no to "Is that you?" minutes later, before the
 * person could answer. Node cannot empty the terminal's buffer, so it reads it, a key at
 * a time, and drops it. `stop`: Ctrl+C was among it. Never touches a pipe.
 *
 * 🔴 IT LEAVES THE TERMINAL BEING READ, key by key, for the question to take over at once; `done` then lets go. Both
 * ways of stopping in between failed on a real Windows console: stopped after leaving key-by-key mode, Node types an
 * Enter of its own, which answered the next question; stopped before, it never starts to read again.
 */
export async function dropTypedAhead(stdin: NodeJS.ReadStream, ms = TYPED_AHEAD_MS): Promise<{ stop: boolean; done: () => void }> {
  if (!stdin.isTTY || typeof stdin.setRawMode !== "function") return { stop: false, done: () => undefined };
  let stop = false;
  const drop = (keys: Buffer | string) => {
    if (keys.toString().includes("\u0003")) stop = true; // read a key at a time, Ctrl+C arrives as one
  };
  stdin.setRawMode(true);
  stdin.on("data", drop);
  stdin.resume();
  await new Promise((r) => setTimeout(r, ms));
  return { stop, done: () => stdin.removeListener("data", drop) };
}

/** A question on the terminal; undefined when there is no answer (Ctrl+C, stdin closed). Only what is typed after it counts. */
export async function terminalAsk(question: string): Promise<string | undefined> {
  const early = await dropTypedAhead(process.stdin);
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    early.done();
    let answered = false;
    if (early.stop) {
      rl.close(); // lets go of the terminal the way every question does
      resolve(undefined);
      return;
    }
    rl.question(question, (answer) => {
      answered = true;
      rl.close();
      resolve(answer);
    });
    rl.on("close", () => {
      if (!answered) resolve(undefined);
    });
  });
}

/** The terminal's own io for the step: questions on stderr, Ctrl+C ends the wait. */
export function terminalKeyIo(io: RunIo): { keyIo: KeyStepIo; done: () => void } {
  let onInt: (() => void) | undefined;
  const interrupted = new Promise<void>((resolve) => {
    onInt = () => resolve();
    process.once("SIGINT", onInt);
  });
  return {
    keyIo: { err: io.err, ask: terminalAsk, interrupted },
    done: () => {
      if (onInt) process.removeListener("SIGINT", onInt);
    },
  };
}

/**
 * The key this run's command gets, when the environment has none: the saved one (said, with what it
 * changes), else the key step's, when a person is there to say yes. A key in the environment or in the
 * project's .env always wins, so one key per customer (`useKey`, or a key set per process) and a
 * team's key are never overridden.
 */
export async function keyForRun(env: NodeJS.ProcessEnv, io: RunIo, deps: RunKeyDeps): Promise<Partial<NodeJS.ProcessEnv>> {
  const setAlready = (env.AGENTX_API_KEY ?? "").trim();
  if (setAlready) {
    io.err(keyInShellLine(setAlready, deps.home));
    return {};
  }
  // A key in the project's .env is the app's own: no question, and no saved key injected over it.
  if (projectDotenvHasKey(deps.cwd)) {
    // Set, and blank: a real one returned above.
    io.err(env.AGENTX_API_KEY !== undefined ? blankKeyLine(env, deps.cwd, deps.home) : keyInDotenvLine(projectDotenvValue("AGENTX_API_KEY", deps.cwd)!, deps.home));
    return {};
  }
  const saved = readCredentials(deps.home);
  const add = (got: GotKey) => ({
    AGENTX_API_KEY: got.key,
    // Always an address with the key, also when none was saved with it: left out, the app took the one in the
    // project's .env, which anyone can write, and sent it the key.
    ...(!(env.AGENTX_GATEWAY_URL ?? "").trim() ? { AGENTX_GATEWAY_URL: got.gatewayUrl || DEFAULT_GATEWAY_URL } : {}),
  });
  if (saved) {
    io.err(usingSavedKeyLine(env, saved.key, insteadOfEnvAddress(saved.gatewayUrl, env, deps.cwd)));
    return add(saved);
  }
  if (!offersKeyStep({ env, interactive: deps.interactive, home: deps.home })) return {};
  const own = deps.keyIo ? undefined : terminalKeyIo(io);
  try {
    const got = await keyStep({ env, interactive: deps.interactive, home: deps.home, fromRun: true }, deps.keyIo ?? own!.keyIo);
    return got ? add(got) : {};
  } finally {
    own?.done();
  }
}

/** Runs the command and resolves to the exit code this process should end with. */
export async function runCommand(
  argv: string[],
  io: RunIo,
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  deps: RunKeyDeps = { interactive: !!process.stdin.isTTY && !!process.stderr.isTTY },
): Promise<number> {
  if (argv[0] === "--") argv = argv.slice(1);
  // CI mode's flags come before the command (runCi.ts); without one, nothing below changes.
  const { opts: ci, rest } = parseCi(argv);
  argv = rest[0] === "--" ? rest.slice(1) : rest;
  if (!argv.length || ["-h", "--help", "help"].includes(argv[0])) {
    io.out(RUN_USAGE);
    io.out("");
    io.out(CI_USAGE);
    return argv.length ? 0 : 2;
  }
  const childEnvironment = { ...childEnv(env), ...(await keyForRun(env, io, deps)) };
  if (!ciOn(ci)) return startCommand(argv, io, env, platform, childEnvironment);
  const runId = randomUUID().replace(/-/g, "");
  childEnvironment.AGENTX_RUN_ID = runId;
  // SIGINT is passed on too when no person is at the terminal: a CI runner's cancel reaches only run.
  const code = await startCommand(argv, io, env, platform, childEnvironment, { forwardSigint: !deps.interactive });
  const counts = countRun(ciLedgerPath(childEnvironment), runId);
  // No call recorded is unknown, not clean: under --fail-on-catch the job fails and the line says why.
  // A command that failed on its own fails the job anyway: its line is the plain summary, never
  // advice to add --allow-no-calls, which would change nothing.
  const noCalls = code === 0 && ciNoCalls(counts, ci);
  // Without a key this package checks nothing: "no call broke a rule" would be false over a call that
  // broke one unchecked, so that line says only what happened. A key the app loads from its own .env
  // is not in this environment, so a row the gateway answered is what shows there was one; with a key
  // in .env and no such row, the line says what the record shows and guesses nothing about the key.
  const gatewayAnswered = !!counts && Object.keys(counts).some((s) => s !== "RECORDED");
  const nothingRecorded = !counts || !Object.keys(counts).length;
  io.err(noCalls ? NO_CALLS_FAILS
    : nothingRecorded || (childEnvironment.AGENTX_API_KEY ?? "").trim() || gatewayAnswered ? ciSummary(counts)
    : projectDotenvHasKey() ? NOTHING_CHECKED : NO_KEY_CHECKS_NOTHING);
  if (ci.evidence) io.err(EVIDENCE_WITH_PYTHON);
  if (code !== 0) return code;
  return noCalls || (ci.failOn && ciCaught(counts, ci.failOn)) ? 1 : 0;
}

function startCommand(argv: string[], io: RunIo, env: NodeJS.ProcessEnv, platform: NodeJS.Platform, childEnvironment: NodeJS.ProcessEnv,
  how: { forwardSigint?: boolean } = {}): Promise<number> {
  let program = argv[0];
  let shell = false;
  if (platform === "win32") {
    const found = resolveOnWindows(program, env);
    if (!found) {
      io.err(`agentx run: no command named '${program}' was found on PATH.`);
      return Promise.resolve(127);
    }
    const refusal = batchRefusal(found, argv.slice(1));
    if (refusal) {
      io.err(refusal);
      return Promise.resolve(126);
    }
    program = found;
    // Windows starts a .bat or .cmd only through cmd.exe (npm, npx and tsx are .cmd shims).
    shell = BATCH.has(path.extname(found).toLowerCase());
  }
  return new Promise((resolve) => {
    let child;
    try {
      child = shell
        ? spawn([program, ...argv.slice(1)].map(quoteForCmd).join(" "), { stdio: "inherit", env: childEnvironment, shell: true })
        : spawn(program, argv.slice(1), { stdio: "inherit", env: childEnvironment });
    } catch (e) {
      io.err(`agentx run: could not start '${argv[0]}' (${e instanceof Error ? e.message : String(e)}).`);
      resolve(126);
      return;
    }
    // Ctrl+C reaches the whole process group from the terminal, so the command already has it:
    // this process only waits (passing it on would deliver it twice, which many programs read as
    // "force quit"). A stop sent to this process alone (a cancelled CI job, `kill`, a supervisor's
    // SIGTERM or SIGHUP) is passed on, so the command is never left running without it.
    const handlers = new Map<NodeJS.Signals, () => void>([
      ["SIGINT", how.forwardSigint ? () => { try { child.kill("SIGINT"); } catch { /* already gone */ } } : () => undefined],
      ["SIGTERM", () => { try { child.kill("SIGTERM"); } catch { /* already gone */ } }],
      ["SIGHUP", () => { try { child.kill("SIGHUP"); } catch { /* already gone */ } }],
    ]);
    for (const [s, h] of handlers) {
      try {
        process.on(s, h);
      } catch {
        /* a signal this platform lacks */
      }
    }
    const release = () => {
      for (const [s, h] of handlers) process.removeListener(s, h);
    };
    const done = (code: number) => {
      release();
      resolve(code);
    };
    child.on("error", (e: NodeJS.ErrnoException) => {
      if (e.code === "ENOENT") {
        io.err(`agentx run: no command named '${argv[0]}' was found.`);
        done(127);
      } else {
        io.err(`agentx run: could not start '${argv[0]}' (${e.message}).`);
        done(126);
      }
    });
    child.on("exit", (code, signal) => {
      if (signal) {
        // Ended by a signal: end this process the same way, so a supervisor sees what happened.
        release();
        try {
          process.kill(process.pid, signal);
        } catch {
          /* fall through to the conventional code */
        }
        resolve(128 + (osSignalNumber(signal) ?? 1));
        return;
      }
      done(code ?? 1);
    });
  });
}

function osSignalNumber(signal: NodeJS.Signals): number | undefined {
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const n = (require("node:os").constants.signals as Record<string, number>)[signal];
  return typeof n === "number" ? n : undefined;
}
