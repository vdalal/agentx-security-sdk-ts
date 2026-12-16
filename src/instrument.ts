/**
 * What `agentx run` arms in each Node process it starts (runPreload.ts loads this): a tool call made
 * through MCP, the Vercel AI SDK, LangChain.js or LangGraph.js goes through `agentxProtect` under the
 * tool's own name, with no change to the app's code. The Python `agentx run`'s twin
 * (instrumentation.py, mcp_client.py, framework_tools.py): the same lines, the same tool names.
 *
 * - MCP: `Client.callTool` in `@modelcontextprotocol/sdk`, named `mcp__<server>__<tool>`. A held
 *   call is answered at once and not run (an MCP client can time out in seconds), as in Python.
 * - The Vercel AI SDK: the `tools` given to `generateText`, `streamText` and `ToolLoopAgent`, each
 *   named by its key, as `agentxProtectAll` names them.
 * - LangChain.js and LangGraph.js: every tool, at `StructuredTool.call` in `@langchain/core/tools`,
 *   which `invoke` and LangGraph's `ToolNode` reach. Only the tool's own function is replaced, so
 *   LangChain still parses the input and shapes the result, a stop included.
 *
 * With a key the gateway checks each call (built-in checks, team rules, holds); with none the call is
 * recorded and runs, as `agentxProtect` does with no key. Never twice: a tool the app already wrapped
 * (`agentxWatch`, `agentxProtect`), and an MCP call made inside a framework tool, which that tool's
 * check covers. Never raises into the app: a check that cannot be made stops the call when blocking
 * and runs it, said once, when watching.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import { agentxProtect, AgentXCircuitBreakerTripped, blockDetails, isBlock, HeldNow, NO_HOLD_WAIT, STAND_IN, type ProtectOptions } from "./protect";
import { noteToolChange } from "./toolChanges";
import { resolveApiKey, resolvePosture } from "./gateway";
import { isWrapped, recordedCalls, type WatchableTool } from "./wrap";
import { nothingSeenText, type Target } from "./runWords";

export type { Target } from "./runWords";

/** The npm package each target is. The scan names the same frameworks (scan/src/detect.ts `moduleFramework`); a test compares them. */
export const PACKAGES: Readonly<Record<Target, string>> = {
  mcp: "@modelcontextprotocol/sdk",
  "vercel-ai": "ai",
  langchain: "@langchain/core",
};

/** The one module file of each package that is patched, as a path inside the package (CommonJS and ES builds). */
export const FILES: ReadonlyArray<{ target: Target; re: RegExp }> = [
  { target: "mcp", re: /\/node_modules\/@modelcontextprotocol\/sdk\/dist\/(esm|cjs)\/client\/index\.js$/ },
  { target: "vercel-ai", re: /\/node_modules\/ai\/dist\/index\.(js|mjs|cjs)$/ },
  { target: "langchain", re: /\/node_modules\/@langchain\/core\/dist\/tools\/index\.(js|cjs)$/ },
];

/** The target a resolved file belongs to, or undefined. Takes a file URL or a path. */
export function targetOf(urlOrPath: string): Target | undefined {
  const p = urlOrPath.replace(/\\/g, "/").split("?")[0];
  return FILES.find((f) => f.re.test(p))?.target;
}

/** The names of the Vercel AI SDK's exports this replaces, in the ES build's stand-in module. */
export const AI_OVERRIDES = ["generateText", "streamText", "ToolLoopAgent", "Experimental_Agent"] as const;

const err = (line: string) => {
  try {
    process.stderr.write(`${line}\n`);
  } catch {
    /* a closed stderr is never the app's problem */
  }
};

// ---- What this process has checked ------------------------------------------------------------

let checked = 0;
const said = new Set<string>();
function sayOnce(key: string, line: string): void {
  if (said.has(key)) return;
  said.add(key);
  err(line);
}

/** Calls checked in this process: the nothing-seen line reads it. */
export function checkedCalls(): number {
  return checked;
}

/** TEST ONLY. */
export function __resetInstrumentForTests(): void {
  checked = 0;
  said.clear();
  protectedTools.clear();
}

// Set while a framework tool is being checked, so an MCP call it makes inside is not checked again.
const inFramework = new AsyncLocalStorage<true>();
// The call in flight, for the one protected tool per name (Python's `_call_var`).
const callVar = new AsyncLocalStorage<() => unknown>();
const protectedTools = new Map<string, WatchableTool>();

/** One protected tool per (agent, name, door): its `execute` runs whatever call is in flight. */
function protectedFor(agentId: string, name: string, extra: Partial<ProtectOptions> & { [NO_HOLD_WAIT]?: boolean } = {}): WatchableTool {
  const key = `${agentId}\u0000${name}`;
  let tool = protectedTools.get(key);
  if (!tool) {
    const run = function runInFlight() {
      const fn = callVar.getStore();
      return fn ? fn() : undefined;
    };
    // STAND_IN: this execute is not the tool's code, so protect reads none from it (a change line,
    // key links); a framework whose tool code run holds says the change itself (checkedAiTools).
    tool = agentxProtect({ execute: (_args: unknown) => run() }, { name, agentId, ...extra, [STAND_IN]: true } as ProtectOptions);
    protectedTools.set(key, tool);
  }
  return tool;
}

/** Runs `call` through the check for `name`, with `args` as the arguments the check and the record see. */
function check(agentId: string, name: string, args: unknown, call: () => unknown, extra: Partial<ProtectOptions> & { [NO_HOLD_WAIT]?: boolean } = {}): Promise<unknown> {
  let tool: WatchableTool;
  try {
    tool = protectedFor(agentId, name, extra);
  } catch (e) {
    return Promise.resolve(cannotCheck(name, e, call));
  }
  checked += 1;
  return Promise.resolve(callVar.run(call, () => tool.execute(args))).catch((e: unknown) => {
    // A loop breaker's halt comes back as the tool's output, never raised into the framework's
    // run (Python `_halted_words`). Anything else the tool itself threw is the tool's own error.
    if (e instanceof AgentXCircuitBreakerTripped) return haltedWords(e);
    throw e;
  });
}

/** A loop breaker's halt, as the tool's output (Python framework_tools.py `_halted_words`). */
export function haltedWords(e: Error): string {
  return `AgentX halted this tool: ${e.message.trim() || "the same call kept being stopped."} Stop retrying it, and tell the user what you could not do.`;
}

export const UNCHECKED_POLICY = "AgentX could not check this call";

/**
 * A call the wrapper could not check (Python `_cannot_check`). Fail closed: blocking, it is stopped
 * and the model told why; watching, it runs, said once. Never "nothing found".
 */
function cannotCheck(name: string, e: unknown, call: () => unknown): unknown {
  const why = e instanceof Error ? e.name : typeof e;
  let enforcing = true;
  try {
    enforcing = resolvePosture(undefined, !!resolveApiKey()) === "enforce";
  } catch {
    /* unknown posture: treated as blocking */
  }
  if (!enforcing) {
    sayOnce(`unchecked:${name}`, `⚠️  [AgentX] Could not check calls to '${name}' (${why}); they run unchecked.`);
    return call();
  }
  return `AgentX could not check this call on '${name}' (${why}), so it was not run. Tell the user it needs a look.`;
}

function safely<T>(what: string, fn: () => T, fallback: T): T {
  try {
    return fn();
  } catch (e) {
    sayOnce(`patch:${what}`, `⚠️  [AgentX] Could not instrument ${what} (${e instanceof Error ? e.message : String(e)}). The app runs as it would without AgentX.`);
    return fallback;
  }
}

const PATCHED = Symbol.for("agentx.run.patched");
const isPatched = (fn: unknown) => typeof fn === "function" && (fn as unknown as Record<symbol, unknown>)[PATCHED] === true;
function markPatched<F extends Function>(fn: F): F {
  Object.defineProperty(fn, PATCHED, { value: true });
  return fn;
}

// ---- MCP ----------------------------------------------------------------------------------------

export const MCP_AGENT = "mcp_client";

function serverName(client: any): string {
  try {
    const info = typeof client?.getServerVersion === "function" ? client.getServerVersion() : undefined;
    if (info && typeof info.name === "string" && info.name.trim()) return info.name.trim();
  } catch {
    /* fall through */
  }
  try {
    const t = client?.transport ?? client?._transport;
    const cmd = t?._serverParams?.command;
    if (typeof cmd === "string" && cmd) return cmd.replace(/\\/g, "/").split("/").pop()!.replace(/\.(exe|cmd|bat)$/i, "");
    const url = t?._url;
    if (url) return new URL(String(url)).hostname;
  } catch {
    /* fall through */
  }
  return "mcp";
}

/** `mcp__<server>__<tool>`, as the Python `agentx run` and agentx-mcp name an MCP tool. */
export function mcpToolName(server: string, tool: string): string {
  if (server.includes("__")) {
    sayOnce(`mcp-name:${server}`, `⚠️  [AgentX] The MCP server '${server}' has '__' in its name. AgentX names its tools mcp__<server>__<tool>, so its records may read oddly.`);
  }
  return `mcp__${server}__${tool}`;
}

/** An AgentX answer in the MCP result shape the client expects: an error result the model reads. */
export function mcpErrorResult(answer: unknown): Record<string, unknown> {
  const text = String(answer);
  const meta: Record<string, unknown> = {};
  if (answer instanceof HeldNow) {
    meta.decision = "held";
    if (answer.receiptId) meta.receipt_id = answer.receiptId;
    meta.policy = answer.policy;
  } else if (isBlock(text)) {
    meta.decision = "blocked";
    const d = blockDetails(text);
    if (d?.receiptId) meta.receipt_id = d.receiptId;
    if (d?.policy) meta.policy = d.policy;
  } else {
    meta.decision = "stopped";
  }
  return { content: [{ type: "text", text }], isError: true, _meta: { agentx: meta } };
}

export function patchMcp(ns: any): void {
  safely("MCP (@modelcontextprotocol/sdk)", () => {
    const proto = ns?.Client?.prototype;
    if (!proto || typeof proto.callTool !== "function" || isPatched(proto.callTool)) return;
    const original = proto.callTool;
    proto.callTool = markPatched(function checkedCallTool(this: any, params: any, ...rest: any[]) {
      if (inFramework.getStore() || !params || typeof params.name !== "string") return original.call(this, params, ...rest);
      const client = this;
      const name = mcpToolName(serverName(client), params.name);
      const args = params.arguments ?? {};
      return check(MCP_AGENT, name, args, () => original.call(client, params, ...rest), { [NO_HOLD_WAIT]: true })
        .then((out) => (out !== null && typeof out === "object" && !(out instanceof String) ? out : mcpErrorResult(out)));
    });
  }, undefined);
}

// ---- The Vercel AI SDK --------------------------------------------------------------------------

export const AI_AGENT = "vercel_ai";
const aiWrapped = new WeakMap<object, Map<string, unknown>>();

/** The `tools` record with each runnable tool checked under its key. Tools already wrapped, and client-side tools, as they were. */
export function checkedAiTools(tools: unknown): unknown {
  if (!tools || typeof tools !== "object") return tools;
  const out: Record<string, unknown> = {};
  for (const [key, tool] of Object.entries(tools as Record<string, any>)) {
    if (!tool || typeof tool !== "object" || typeof tool.execute !== "function" || isWrapped(tool.execute) || isPatched(tool.execute)) {
      out[key] = tool;
      continue;
    }
    let byName = aiWrapped.get(tool);
    if (!byName) aiWrapped.set(tool, (byName = new Map()));
    let made = byName.get(key);
    if (!made) {
      const original = tool.execute;
      // The tool's own code, here and nowhere else under run: a tool a team rule names, changed
      // since this project last ran it, says so once (toolChanges.ts).
      noteToolChange(key, original);
      const execute = markPatched(function checkedExecute(this: unknown, input: unknown, ...rest: unknown[]) {
        const self = this;
        return inFramework.run(true, () => check(AI_AGENT, key, input, () => original.call(self, input, ...rest)));
      });
      made = Object.create(Object.getPrototypeOf(tool), Object.getOwnPropertyDescriptors(tool));
      Object.defineProperty(made, "execute", { value: execute, writable: true, configurable: true, enumerable: true });
      byName.set(key, made);
    }
    out[key] = made;
  }
  return out;
}

function withCheckedTools(settings: any): any {
  return settings && typeof settings === "object" && settings.tools ? { ...settings, tools: checkedAiTools(settings.tools) } : settings;
}

/** The replacements for the Vercel AI SDK's exports that take `tools` (the ES stand-in exports these; CommonJS patches them in place). */
export function aiOverrides(ns: any): Record<string, unknown> {
  return safely("the Vercel AI SDK (ai)", () => {
    const out: Record<string, unknown> = {};
    for (const fname of ["generateText", "streamText"] as const) {
      const f = ns?.[fname];
      if (typeof f !== "function") continue;
      out[fname] = isPatched(f) ? f : markPatched(function checked(this: unknown, settings: unknown, ...rest: unknown[]) {
        return f.call(this, withCheckedTools(settings), ...rest);
      });
    }
    // ai@6+ names the agent class ToolLoopAgent (Experimental_Agent an alias of it); ai@5 exports
    // Experimental_Agent alone. Each name that is there is replaced; one class under two names
    // gets one replacement.
    const made = new Map<unknown, unknown>();
    for (const cname of ["ToolLoopAgent", "Experimental_Agent"] as const) {
      const Agent = ns?.[cname];
      if (typeof Agent !== "function") continue;
      if (!made.has(Agent)) {
        made.set(Agent, isPatched(Agent) ? Agent : markPatched(class extends Agent {
          constructor(settings: unknown, ...rest: unknown[]) {
            super(withCheckedTools(settings), ...rest);
          }
        }));
      }
      out[cname] = made.get(Agent);
    }
    return out;
  }, {});
}

/**
 * CommonJS: the exports object, patched. In place where every replaced export can be redefined;
 * else (a bundled build exports through getters that cannot be, as esbuild's does) a replacement
 * object with every export and the replacements, which the caller puts in `require`'s cache and
 * returns, so `ai`'s calls are checked either way. Returns the object to use.
 */
export function patchAiExports(ns: any): any {
  const over = aiOverrides(ns);
  let stuck = false;
  for (const [k, v] of Object.entries(over)) {
    if (ns[k] === v) continue;
    try {
      Object.defineProperty(ns, k, { value: v, writable: true, configurable: true, enumerable: true });
      if (ns[k] !== v) stuck = true;
    } catch {
      stuck = true;
    }
  }
  if (!stuck) return ns;
  return safely("the Vercel AI SDK (ai)", () => {
    const copy: Record<string, unknown> = Object.create(Object.getPrototypeOf(ns));
    for (const k of Reflect.ownKeys(ns)) {
      const d = Object.getOwnPropertyDescriptor(ns, k)!;
      Object.defineProperty(copy, k, { value: (ns as any)[k], writable: true, configurable: true, enumerable: !!d.enumerable });
    }
    for (const [k, v] of Object.entries(over)) {
      Object.defineProperty(copy, k, { value: v, writable: true, configurable: true, enumerable: true });
    }
    return copy;
  }, ns);
}

// ---- LangChain.js and LangGraph.js -------------------------------------------------------------

export const LANGCHAIN_AGENT = "langchain";

export function patchLangChain(ns: any): void {
  safely("LangChain.js (@langchain/core)", () => {
    const proto = ns?.StructuredTool?.prototype;
    if (!proto || typeof proto.call !== "function" || isPatched(proto.call)) return;
    const original = proto.call;
    proto.call = markPatched(function checkedCall(this: any, arg: unknown, config: unknown, ...rest: unknown[]) {
      if (inFramework.getStore()) return original.call(this, arg, config, ...rest);
      const self = this;
      const name = typeof self?.name === "string" && self.name ? self.name : (self?.constructor?.name || "tool");
      // Only the tool's own function goes through the check, after LangChain has parsed the input:
      // a stop comes back as the tool's output and LangChain shapes it as it shapes any result.
      const shadow = Object.create(self, {
        _call: {
          value: (input: unknown, ...more: unknown[]) => check(LANGCHAIN_AGENT, name, input, () => self._call(input, ...more)),
        },
      });
      return inFramework.run(true, () => original.call(shadow, arg, config, ...rest));
    });
  }, undefined);
}

/** Patches what a loaded module of `target` offers. CommonJS calls this with the exports; the ES stand-in with the namespace. */
export function patchTarget(target: Target, ns: any): void {
  if (target === "mcp") patchMcp(ns);
  else if (target === "langchain") patchLangChain(ns);
}

// ---- The line at exit ---------------------------------------------------------------------------

/**
 * What `agentx run` says when its app's process ends having checked no tool call, else undefined
 * (Python `nothing_seen_line`). Said only by the process running the app's own script, never a
 * launcher such as npm or npx (their script lives with their packages), and not after a crash.
 */
export function nothingSeenLine(opts: { calls?: number; exitCode?: number; script?: string; execPath?: string } = {}): string | undefined {
  // Run's own checks, and the calls of tools the app wrapped itself (as Python counts every checked call).
  const calls = opts.calls ?? Math.max(checked, recordedCalls());
  if (calls > 0) return undefined;
  if ((opts.exitCode ?? 0) !== 0) return undefined;
  const script = (opts.script ?? process.argv[1] ?? "").replace(/\\/g, "/");
  if (!script || script.includes("/node_modules/")) return undefined;
  const folder = script.split("/").slice(-2, -1)[0] ?? "";
  if (folder === "bin" || folder === ".bin") return undefined;
  return nothingSeenText(opts.execPath ?? process.execPath);
}
