/**
 * The words `agentx run` prints, in one place, with no imports: the preload says the start line
 * before anything else is loaded, and instrument.ts says the rest. Python's run says the same lines
 * (instrumentation.py `_say_armed`, `nothing_seen_line`).
 */
export type Target = "mcp" | "vercel-ai" | "langchain";
export const TARGETS: readonly Target[] = ["mcp", "vercel-ai", "langchain"];

// What each target covers, in the words every line about it uses (one list, one wording).
const KINDS: Record<Target, string[]> = {
  mcp: ["MCP"],
  "vercel-ai": ["the Vercel AI SDK"],
  langchain: ["LangChain.js", "LangGraph.js"],
};

/** "MCP, the Vercel AI SDK, LangChain.js and LangGraph.js" (Python `kinds_phrase`). */
export function kindsPhrase(targets: readonly Target[] = TARGETS): string {
  const names = TARGETS.filter((t) => targets.includes(t)).flatMap((t) => KINDS[t]);
  return names.length < 2 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/** The start line, once per Node program per command. */
export function startLine(execPath: string): string {
  return `[AgentX] Checking and recording the tool calls this Node process makes through ${kindsPhrase()} (${execPath}).`;
}

/** The line when this Node cannot see ES-module apps (no `module.registerHooks`). */
export function oldNodeLine(version: string): string {
  return `⚠️  [AgentX] Node ${version} lets agentx run see tool calls only in CommonJS apps. Node 22.15 or newer sees ES-module apps too.`;
}

/**
 * The line when the app loads its own copy of this package that is older than run's: that copy's
 * wrapped tools carry no mark run can see, so run checks them again where it checks a tool by its
 * mark: the tools record handed to the Vercel AI SDK (instrument.ts `checkedAiTools`).
 */
export function olderCopyLine(theirs: string, ours: string): string {
  return `⚠️  [AgentX] This project's @agentx-core/security-sdk is ${theirs}, older than run's ${ours}: a tool it wraps and hands to the Vercel AI SDK is checked again by run, so each of its calls is checked and counted twice. Upgrade it: npm install @agentx-core/security-sdk@latest`;
}

/** "0.2.12" < "0.2.13": the three numbers, a pre-release tag ignored. Unreadable reads as not older. */
export function olderVersion(theirs: string, ours: string): boolean {
  const parts = (v: string) => v.split("-")[0].split(".").map((x) => Number.parseInt(x, 10));
  const a = parts(theirs), b = parts(ours);
  if (a.length < 3 || b.length < 3 || [...a, ...b].some((n) => !Number.isFinite(n))) return false;
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] < b[i];
  return false;
}

/** The line at exit when the app's own process checked no tool call. */
export function nothingSeenText(execPath: string): string {
  return `agentx run: this Node process checked no tool call (${execPath}), so nothing it did is on record. ` +
    `agentx run sees the tool calls made through ${kindsPhrase()}; for any other tool, wrap it with agentxProtect.`;
}
