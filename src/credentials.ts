// Which keys an agent holds, read from its own environment, never the key itself.
//
// The SDK runs inside the agent's process, so it can see the credentials the agent was started
// with. This module turns them into descriptions a person can read: the provider, the kind of
// key, the environment variable it came from, its last four characters and a short id to tell
// two keys apart. The value itself never leaves this module.
//
// A recognised key shape (KEY_KINDS) is long and random, so its last four characters and a
// 12-character sha256 prefix say nothing usable about it. Anything else, a connection string's
// password above all, gets no fingerprint and no hash: a short hash of a weak password can be
// guessed. A connection string is described by user@host only, and the user only when the string
// also carries a password (user:pw@), because a bare token@host puts the secret where the user goes.
//
// KEY_KINDS is pinned row for row to agentx_sdk/credentials.py by sdk_tests/test_credentials.py.

import * as crypto from "crypto";
import { parse as acornParse } from "acorn";

export interface HeldCredential {
  provider: string;
  kind: string;
  label: string;
  source: string;
  live: boolean | null;
  last4?: string;
  id?: string;
  account?: string;
}

// [provider, kind, label, pattern, live]. `pattern` must match the WHOLE value. Same strings as
// KEY_KINDS in agentx_sdk/credentials.py, which notes GitHub's JWT installation tokens and
// Slack's rotating `xoxe.` tokens.
export const KEY_KINDS: [string, string, string, string, boolean | null][] = [
  ["Stripe", "secret_live", "live secret key", "sk_live_[0-9A-Za-z]{20,}", true],
  ["Stripe", "secret_test", "test secret key", "sk_test_[0-9A-Za-z]{20,}", false],
  ["Stripe", "restricted_live", "live restricted key", "rk_live_[0-9A-Za-z]{20,}", true],
  ["Stripe", "restricted_test", "test restricted key", "rk_test_[0-9A-Za-z]{20,}", false],
  ["AWS", "access_key_long_lived", "long-lived access key", "AKIA[0-9A-Z]{16}", null],
  ["AWS", "access_key_temporary", "temporary access key", "ASIA[0-9A-Z]{16}", null],
  ["GitHub", "pat_classic", "personal access token (classic)", "ghp_[0-9A-Za-z]{36}", null],
  ["GitHub", "pat_fine_grained", "fine-grained personal access token", "github_pat_[0-9A-Za-z_]{60,}", null],
  ["GitHub", "oauth", "OAuth token", "gho_[0-9A-Za-z]{36}", null],
  ["GitHub", "app_installation", "app installation token", "ghs_[0-9A-Za-z._-]{36,}", null],
  ["GitHub", "app_user", "app user token", "ghu_[0-9A-Za-z]{36}", null],
  ["GitHub", "app_refresh", "app refresh token", "ghr_[0-9A-Za-z]{36,}", null],
  ["OpenAI", "project_key", "project key", "sk-proj-[0-9A-Za-z_-]{20,}", null],
  ["OpenAI", "service_account_key", "service account key", "sk-svcacct-[0-9A-Za-z_-]{20,}", null],
  ["OpenAI", "admin_key", "admin key", "sk-admin-[0-9A-Za-z_-]{20,}", null],
  ["OpenAI", "api_key_older", "API key (older format)", "sk-[0-9A-Za-z]{20}T3BlbkFJ[0-9A-Za-z]{20}", null],
  ["Anthropic", "api_key", "API key", "sk-ant-api[0-9]{2}-[0-9A-Za-z_-]{20,}", null],
  ["Anthropic", "admin_key", "admin key", "sk-ant-admin[0-9]{2}-[0-9A-Za-z_-]{20,}", null],
  ["Slack", "bot_token", "bot token", "(?:xoxe[.])?xoxb-[0-9A-Za-z-]{20,}", null],
  ["Slack", "user_token", "user token", "(?:xoxe[.])?xoxp-[0-9A-Za-z-]{20,}", null],
  ["Slack", "app_token", "app-level token", "(?:xoxe[.])?xapp-[0-9A-Za-z-]{20,}", null],
  ["Slack", "refresh_token", "refresh token", "xoxe-[0-9A-Za-z-]{20,}", null],
  ["Slack", "workflow_token", "workflow token", "xwfp-[0-9A-Za-z-]{20,}", null],
  ["Google", "api_key", "API key", "AIza[0-9A-Za-z_-]{35}", null],
];

export const CONNECTION_SCHEMES: [string, string][] = [
  ["postgres", "Postgres"],
  ["postgresql", "Postgres"],
  ["mysql", "MySQL"],
  ["mongodb", "MongoDB"],
  ["mongodb+srv", "MongoDB"],
  ["redis", "Redis"],
  ["rediss", "Redis"],
];

// Run names that raise the "live key in a dev or test run" flag; any other name raises nothing.
export const DEV_ENVIRONMENTS = ["dev", "development", "test", "testing", "local", "staging"];

const COMPILED = KEY_KINDS.map(
  ([provider, kind, label, pattern, live]) =>
    [provider, kind, label, new RegExp(`^(?:${pattern})$`), live] as const,
);
const KEY_SHAPES_ANYWHERE = KEY_KINDS.map(([, , , pattern]) => new RegExp(pattern));
const SCHEMES = new Map(CONNECTION_SCHEMES);
const SKIP_PREFIX = "AGENTX_"; // our own settings: the AgentX key is not one of the agent's powers

function connection(name: string, value: string): HeldCredential | null {
  const at = value.indexOf("://");
  if (at < 0) return null;
  const provider = SCHEMES.get(value.slice(0, at).toLowerCase());
  if (!provider) return null;
  const rest = value.slice(at + 3);
  const stop = rest.search(/[/?#]/);
  let authority = stop < 0 ? rest : rest.slice(0, stop);
  // An `@` after the first `/`, `?` or `#` makes the string ambiguous: a token holding one of
  // those characters, unencoded, would be cut at it and read as the host. Described as nothing.
  if (stop >= 0 && rest.slice(stop + 1).includes("@")) return null;
  let user = "";
  const cut = authority.lastIndexOf("@");
  if (cut >= 0) {
    const userinfo = authority.slice(0, cut);
    authority = authority.slice(cut + 1);
    const colon = userinfo.indexOf(":");
    // user:password@ -> the user is a name; an empty password leaves it unnamed.
    if (colon >= 0 && userinfo.slice(colon + 1)) user = userinfo.slice(0, colon);
  }
  // A key in the user place is not a name: MongoDB's AWS sign-in puts the access key id there
  // (`AKIA...:secret@host/?authMechanism=MONGODB-AWS`). The host alone is said (scoped review).
  if (user && KEY_SHAPES_ANYWHERE.some((rx) => rx.test(user))) user = "";
  const host = authority.startsWith("[")
    ? authority.split("]", 1)[0] + "]"
    : authority.split(":", 1)[0];
  if (!host) return null;
  return {
    provider, kind: "connection_string", label: "connection string", source: name, live: null,
    account: user ? `${user}@${host}` : host,
  };
}

/** One environment variable as a held credential, or null when it is not one we recognise.
 * The result never contains the value. */
export function describe(name: string, value: unknown): HeldCredential | null {
  if (typeof value !== "string" || !name || name.startsWith(SKIP_PREFIX)) return null;
  const v = value.trim();
  if (!v) return null;
  if (name === "AWS_PROFILE") {
    return { provider: "AWS", kind: "profile", label: "named profile", source: name, live: null, account: v };
  }
  for (const [provider, kind, label, rx, live] of COMPILED) {
    if (rx.test(v)) {
      return {
        provider, kind, label, source: name, live,
        last4: v.slice(-4),
        id: crypto.createHash("sha256").update(v, "utf8").digest("hex").slice(0, 12),
      };
    }
  }
  return connection(name, v);
}

/** Every recognised credential in `env`, sorted by provider then variable name. */
export function heldIn(env: Record<string, string | undefined>): HeldCredential[] {
  const found: HeldCredential[] = [];
  for (const [k, v] of Object.entries(env)) {
    const d = describe(k, v);
    if (d) found.push(d);
  }
  return found.sort((a, b) =>
    a.provider === b.provider ? (a.source < b.source ? -1 : a.source > b.source ? 1 : 0)
      : a.provider < b.provider ? -1 : 1);
}

// --- which held key a tool uses, read from its source ------------------------------------
//
// Read ONCE, when the tool is wrapped, from its execute function's text (a TypeScript tool has
// no module source to read). Two kinds of evidence, the same as the Python SDK's:
//   "reads"  the body reads the key's variable (process.env.X, process.env["X"]).
//   "client" the body MAKES a provider's client, and the key it was given is known by data flow:
//            the variable read where it is made (`new OpenAI({ apiKey: process.env.X })`,
//            `new Stripe(process.env.X)`), or, when nothing passes a key, the variable the
//            provider's library reads by default (DEFAULT_ENV). Never "the only key held".
// Anything else is "not known". With no module source, a client made outside the tool's body
// cannot be followed, so a tool that only uses one shows "not known".
//
// The text is PARSED (acorn), never scanned: a syntax tree keeps strings, template text,
// regular expressions and comments apart from code, so none of them can be evidence. A function
// whose text does not parse (native code, a bound function) gives no evidence at all. Known gap:
// code compiled to CommonJS (`new stripe_1.default(...)`) and `const { X } = process.env` are
// not followed: links missed, never false ones.

export interface ToolReads { env: string[]; clientEnv: string[]; clientDefault: string[][] }
export interface KeyUse { ref: string; how: "reads" | "client" }

/** A provider's client class, constructed with `new` in the tool's body. */
export const CLIENT_CLASSES: [string, string][] = [
  ["Stripe", "Stripe"], ["OpenAI", "OpenAI"], ["Anthropic", "Anthropic"], ["WebClient", "Slack"],
  ["Octokit", "GitHub"], ["GoogleGenerativeAI", "Google"], ["GoogleGenAI", "Google"],
  ["MongoClient", "MongoDB"], ["Redis", "Redis"], ["S3Client", "AWS"], ["DynamoDBClient", "AWS"],
  ["LambdaClient", "AWS"], ["SQSClient", "AWS"], ["SNSClient", "AWS"], ["SecretsManagerClient", "AWS"],
  ["STSClient", "AWS"],
];
const CLASSES = new Map(CLIENT_CLASSES);

// The variables a CONSTRUCTOR reads when the code passes it no key, per its library's documentation,
// in the order the library tries them. Only the constructors whose Node default is certain: the AWS
// SDK's order between keys and a profile, and Google's, differ from Python's, so they link nothing.
// Agrees with agentx_sdk/credentials.py DEFAULT_ENV for the same constructors.
export const DEFAULT_ENV: [string, string[]][] = [
  ["OpenAI", ["OPENAI_API_KEY"]],
  ["Anthropic", ["ANTHROPIC_API_KEY"]],
];
const DEFAULTS = new Map(DEFAULT_ENV);
// Option properties that never carry a key. A default is used only when the construction passes
// nothing else: no spread, no variable as the options, no other property.
// (Not `defaultHeaders`: it can carry an Authorization header.)
const NO_KEY_PROPS = new Set(["baseURL", "timeout", "maxRetries", "organization", "dangerouslyAllowBrowser"]);

// Option properties that carry a credential: when one is passed (or a variable is read in a
// positional argument) the key is what it passes, and the library's default is NOT used.
const CREDENTIAL_PROPS = new Set(["apiKey", "key", "token", "auth", "authToken", "accessToken",
  "accessKeyId", "secretAccessKey", "sessionToken", "credentials", "password", "connectionString", "url", "host"]);

// A tool body longer than this is not read (a parse of a pathological body can take seconds).
const MAX_TOOL_TEXT = 256 * 1024;

type Node = { type: string; [k: string]: any };

function parseFunction(text: string): Node | null {
  if (text.length > MAX_TOOL_TEXT) return null;
  // `async (a) => ...` and `function f(){}` parse as expressions; a method's text (`execute(a) {}`)
  // only inside an object literal.
  for (const wrapped of [`(${text})`, `({${text}})`]) for (const sourceType of ["module", "script"] as const) {
    try {
      // Lenient where a method's text is lifted out of its class: private fields, `super`,
      // `import.meta` are valid where the code really lives. A module first (import.meta), then a
      // script (sloppy-mode code a module's strict rules refuse).
      const prog = acornParse(wrapped, {
        ecmaVersion: "latest", sourceType, allowImportExportEverywhere: true,
        checkPrivateFields: false, allowSuperOutsideMethod: true, allowAwaitOutsideFunction: true,
        allowReturnOutsideFunction: true,
      }) as unknown as Node;
      let e: Node | undefined = prog.body?.[0]?.expression;
      if (e?.type === "ObjectExpression") e = e.properties?.[0]?.value;
      if (e && (e.type === "FunctionExpression" || e.type === "ArrowFunctionExpression")) return e;
    } catch {
      /* try the next shape */
    }
  }
  return null;
}

function children(n: Node): Node[] {
  const out: Node[] = [];
  for (const k of Object.keys(n)) {
    const v = n[k];
    if (Array.isArray(v)) { for (const c of v) if (c && typeof c.type === "string") out.push(c); }
    else if (v && typeof v === "object" && typeof v.type === "string") out.push(v);
  }
  return out;
}

/** Every node under `root`, each with its parent; iterative, so deep code cannot overflow. */
function* nodes(root: Node): Generator<[Node, Node | null]> {
  const stack: [Node, Node | null][] = [[root, null]];
  while (stack.length) {
    const [n, p] = stack.pop()!;
    yield [n, p];
    for (const c of children(n)) stack.push([c, n]);
  }
}

function patternNames(p: Node | null | undefined, out: Set<string>): void {
  if (!p) return;
  for (const [n, parent] of nodes(p)) {
    // An identifier in a pattern binds, except a property KEY in `{ key: value }` or a default.
    if (n.type !== "Identifier") continue;
    if (parent?.type === "Property" && parent.key === n && parent.value !== n) continue;
    if (parent?.type === "AssignmentPattern" && parent.right === n) continue;
    if (parent?.type === "MemberExpression") continue;
    out.add(n.name);
  }
}

/** The `process.env` variable a node reads, or null (an assignment or `delete` is not a read). */
function envRead(n: Node, parent: Node | null, bound: Set<string>): string | null {
  if (n.type !== "MemberExpression" || n.object?.type !== "MemberExpression" || n.object.computed
      || n.object.object?.type !== "Identifier" || n.object.object.name !== "process"
      || n.object.property?.type !== "Identifier" || n.object.property.name !== "env" || bound.has("process")) return null;
  if ((parent?.type === "AssignmentExpression" && parent.left === n)
      || (parent?.type === "UnaryExpression" && parent.operator === "delete")) return null;
  const name = !n.computed && n.property?.type === "Identifier" ? n.property.name
    : n.computed && n.property?.type === "Literal" && typeof n.property.value === "string" ? n.property.value : null;
  return name && /^[A-Za-z_][A-Za-z0-9_]*$/.test(name) ? name : null;
}

function envReadsIn(root: Node | null | undefined, bound: Set<string>): string[] {
  const out: string[] = [];
  if (!root) return out;
  for (const [n, p] of nodes(root)) {
    const name = envRead(n, p, bound);
    if (name) out.push(name);
  }
  return out;
}

function propName(prop: Node): string {
  return prop.key?.type === "Identifier" ? prop.key.name : prop.key?.type === "Literal" ? String(prop.key.value) : "";
}

/** True when a construction visibly passes no key: no arguments, or one object literal of only
 * properties known never to carry one (no spread, no variable as the options). */
function plain(call: Node): boolean {
  const args = call.arguments ?? [];
  if (args.length === 0) return true;
  if (args.length > 1 || args[0]?.type !== "ObjectExpression") return false;
  return (args[0].properties ?? []).every((p: Node) => p.type === "Property" && NO_KEY_PROPS.has(propName(p)));
}

/** (keys, default) of a provider construction, by data flow (as Python's _call_keys). */
function constructionKeys(call: Node, className: string, bound: Set<string>): { keys: string[]; dflt: string[] | null } {
  const passed: Node[] = [];
  const positionalReads: string[] = [];
  for (const arg of call.arguments ?? []) {
    if (arg?.type === "ObjectExpression") {
      for (const prop of arg.properties ?? []) {
        if (prop.type === "Property" && CREDENTIAL_PROPS.has(propName(prop))) passed.push(prop.value);
      }
    } else {
      positionalReads.push(...envReadsIn(arg, bound));
    }
  }
  if (passed.length || positionalReads.length) {
    return { keys: [...passed.flatMap((v) => envReadsIn(v, bound)), ...positionalReads], dflt: null };
  }
  const d = DEFAULTS.get(className);
  return { keys: [], dflt: d && plain(call) ? [...d] : null };
}

/** What a tool's code says about the keys it uses. Never the code itself. */
export function toolReads(fn: unknown): ToolReads {
  const none: ToolReads = { env: [], clientEnv: [], clientDefault: [] };
  try {
    if (typeof fn !== "function") return none;
    const f = parseFunction(Function.prototype.toString.call(fn));
    if (!f) return none;
    const bound = new Set<string>();
    for (const p of f.params ?? []) patternNames(p, bound);
    for (const [n] of nodes(f.body)) {
      if (n.type === "VariableDeclarator") patternNames(n.id, bound);
      else if ((n.type === "FunctionDeclaration" || n.type === "ClassDeclaration") && n.id) bound.add(n.id.name);
      else if (n.type === "CatchClause") patternNames(n.param, bound);
      else if ((n.type === "FunctionExpression" || n.type === "ArrowFunctionExpression")) for (const p of n.params ?? []) patternNames(p, bound);
      else if (n.type === "AssignmentExpression" && n.left?.type === "Identifier") bound.add(n.left.name);
    }
    const env = new Set(envReadsIn(f.body, bound));
    for (const p of f.params ?? []) for (const name of envReadsIn(p, bound)) env.add(name); // defaults
    const clientEnv = new Set<string>();
    const clientDefault = new Map<string, string[]>();
    for (const [n] of nodes(f.body)) {
      if (n.type !== "NewExpression") continue;
      let className: string | undefined;
      if (n.callee?.type === "Identifier" && !bound.has(n.callee.name) && CLASSES.has(n.callee.name)) className = n.callee.name;
      else if (n.callee?.type === "MemberExpression" && !n.callee.computed && n.callee.object?.type === "Identifier"
          && n.callee.object.name === "pg" && !bound.has("pg")
          && (n.callee.property?.name === "Pool" || n.callee.property?.name === "Client")) className = "pg." + n.callee.property.name;
      if (!className) continue;
      const { keys, dflt } = constructionKeys(n, className, bound);
      for (const name of keys) clientEnv.add(name);
      if (dflt) clientDefault.set(dflt.join(","), dflt);
    }
    for (const name of env) clientEnv.delete(name);
    return {
      env: [...env].sort(), clientEnv: [...clientEnv].sort(),
      clientDefault: [...clientDefault.values()].sort((a, b) => (a.join() < b.join() ? -1 : 1)),
    };
  } catch {
    return none;
  }
}

/** A held key's reference on the wire: its id, or `env:<variable>` when it has no id. */
export function refOf(d: HeldCredential): string {
  return d.id || `env:${d.source}`;
}

/** The held keys a tool's code links it to, each with how it was linked. */
export function keysUsed(reads: ToolReads, heldList: HeldCredential[]): KeyUse[] {
  const out = new Map<string, "reads" | "client">();
  for (const d of heldList) if (reads.env.includes(d.source)) out.set(refOf(d), "reads");
  for (const d of heldList) if (reads.clientEnv.includes(d.source) && !out.has(refOf(d))) out.set(refOf(d), "client");
  // The library reads these in order and uses the first that is set: link that one only.
  for (const order of reads.clientDefault ?? []) {
    const first = order.map((v) => heldList.find((d) => d.source === v)).find((d) => d !== undefined);
    if (first && !out.has(refOf(first))) out.set(refOf(first), "client");
  }
  return [...out.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([ref, how]) => ({ ref, how }));
}

let HELD: HeldCredential[] | null = null;

/** This process's held credentials, read once and cached; `forget()` after changing the
 * environment on purpose, as tests do. */
export function held(): HeldCredential[] {
  if (HELD === null) HELD = heldIn(process.env);
  return HELD.map((d) => ({ ...d }));
}

export function forget(): void {
  HELD = null;
  SENT.clear();
}

// The held list rides an agent's first call to the gateway, then at most once every
// RESEND_SECONDS, so a gateway that restarted learns it again without every call carrying it.
export const RESEND_SECONDS = 600;
const SENT = new Map<string, number>();

/** The held list when this agent's call should carry it, else undefined. Never throws. Due until
 * a gateway has ANSWERED a call that carried it (`markSent`). Timed on a monotonic clock, as the
 * Python SDK is, so a wall clock stepped back does not stop the resend. */
export function heldToSend(agentId: string, nowMs: number = performance.now()): HeldCredential[] | undefined {
  try {
    const last = SENT.get(agentId);
    if (last !== undefined && nowMs - last < RESEND_SECONDS * 1000) return undefined;
    const list = held();
    return list.length ? list : undefined;
  } catch {
    return undefined;
  }
}

/** A gateway answered a call that carried this agent's held list. */
export function markSent(agentId: string, nowMs: number = performance.now()): void {
  SENT.set(agentId, nowMs);
}

/** A tool's links, computed at its first call (the environment is settled by then) and kept. */
export function linker(fn: unknown): () => KeyUse[] | undefined {
  let reads: ToolReads | null = null;
  try {
    reads = toolReads(fn);
  } catch {
    reads = null;
  }
  let uses: KeyUse[] | null = null;
  return () => {
    if (!reads) return undefined;
    try {
      if (uses === null) uses = keysUsed(reads, held());
      return uses.length ? uses : undefined;
    } catch {
      return undefined;
    }
  };
}
