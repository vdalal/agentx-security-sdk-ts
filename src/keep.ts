/**
 * Which argument values the run file keeps, and how: the Python SDK's rule (`agentx_sdk/runs.py`
 * `_kept`, `_withheld`, `_plain`, `_without_secrets`, and `decorators._is_secret_default` with
 * `flow._secret_strength`), ported as data and one function, so a TypeScript agent's run file says
 * what a Python agent's would for the same values.
 *
 * Used only with AGENTX_KEEP_ARG_VALUES=1. A value under a secret's name is kept as "[withheld]", at
 * any depth; a value longer than 1,000 characters is cut and says so; an object graph that points
 * back at itself, or past 500 objects or 32 levels deep, is withheld past that point. Anything this
 * cannot read as plain data is withheld, never printed.
 *
 * Python's sizes count characters (code points), and its text is `json.dumps` with its default
 * separators (", " and ": "), so both are measured that way here.
 */

export const WITHHELD = "[withheld]";
/** A value longer than this is cut, and says so (Python `runs._MAX_VALUE_CHARS`). */
export const MAX_VALUE_CHARS = 1000;
/** Containers and objects one argument may open before the rest is withheld (Python `runs._MAX_OBJECTS`). */
export const MAX_OBJECTS = 500;
/** Levels deep a value is read before the rest is withheld (Python `_without_secrets`' depth). */
export const MAX_DEPTH = 32;

// --- The SDK's own secret rule (Python `flow._secret_strength`, `decorators._is_secret_default`) ---

const SECRET_NAME_WORDS = new Set([
  "secret", "secrets", "password", "passwords", "passwd", "pwd", "passphrase", "credential",
  "credentials", "creds", "dsn", "authorization", "bearer", "apikey", "privatekey",
]);
const SECRET_COMPOUNDS = ["database_url", "connection_string", "conn_str", "set_cookie"];
const SECRET_NAMES = new Set(["token", "cookie", "cookies", "session_cookie"]);
const SECRET_LAST_WORDS = new Set(["token", "tokens", "key", "keys"]);
const TRAILING_FORM_WORDS = new Set(["value", "raw", "pem", "b64", "base64", "str", "string", "hex",
  "encoded", "der", "bytes", "text"]);
const ORDINARY_BEFORE_KEY = new Set([
  "page", "next", "continuation", "cursor", "sort", "partition", "range", "cache",
  "idempotency", "dedup", "dedupe", "primary", "foreign", "public", "publishable", "object",
  "row", "s3", "lookup", "group", "shard", "hash", "map", "dict", "index", "sync", "csrf",
]);

// --- The run file's floor on top of it (Python `runs._FLOOR_WORDS` and the rest) ---

const FLOOR_WORDS = new Set(["auth", "key", "session", "otp", "totp", "mfa", "jwt", "pin", "ssn", "cvv", "cvc",
  "cookie", "passcode"]);
const FLOOR_ENDINGS = ["card_number", "credit_card", "social_security", "social_security_number"];
const FLOOR_NAMES = new Set(["conn", "cursor", "db_session"]);
const COUNT_WORDS = new Set(["count", "counts", "limit", "max", "min", "budget", "total", "num", "per",
  "remaining", "left", "index", "offset"]);
const USAGE_WORDS = new Set(["used", "usage", "prompt", "completion", "input", "output", "cached", "cache",
  "reasoning", "audio", "image"]);
const TOKENIZER_NOUNS = new Set(["tokenizer", "tokenizers", "tokeniser", "tokenisers"]);
const CREDENTIAL_WORDS = new Set(["refresh", "access", "auth", "api", "bearer", "id", "session", "csrf", "oauth",
  "secret", "jwt", "reset", "invite", "verify", "verification", "push", "device"]);

/** The words of a field or argument name: `authToken` gives auth, token; `api_key` gives api, key (Python `flow._name_words`). */
export function nameWords(name: string): string[] {
  const text = String(name).replace(/([a-z0-9])([A-Z])/g, "$1 $2");
  return text.toLowerCase().split(/[^A-Za-z0-9]+/).filter((w) => w);
}

/** 2 for a strong secret name, 1 for a weak one, 0 for neither (Python `flow._secret_strength`). */
export function secretStrength(name: string): number {
  const words = nameWords(name);
  while (words.length > 1 && TRAILING_FORM_WORDS.has(words[words.length - 1])) words.pop();
  const joined = words.join("_");
  if (SECRET_NAMES.has(joined) || words.some((w) => SECRET_NAME_WORDS.has(w))) return 2;
  if (SECRET_COMPOUNDS.some((c) => joined.includes(c))) return 2;
  if (words.length >= 2 && SECRET_LAST_WORDS.has(words[words.length - 1]) && !ORDINARY_BEFORE_KEY.has(words[words.length - 2])) return 1;
  return 0;
}

/** Python's `numbers.Number`, which counts a bool. */
function isPyNumber(v: unknown): boolean {
  return typeof v === "number" || typeof v === "bigint" || typeof v === "boolean";
}

/** Python's `str()` of a name: a bool as True or False, a missing value as None. */
function pyStr(v: unknown): string {
  if (v === true) return "True";
  if (v === false) return "False";
  if (v === null || v === undefined) return "None";
  return String(v);
}

/** A value under a secret's name (Python `runs._withheld`). Never throws: a name it cannot read is withheld. */
export function withheld(name: unknown, value: unknown): boolean {
  try {
    const n = pyStr(name);
    const strength = secretStrength(n);
    if (strength >= 2) return true;
    if (strength === 1 && value != null && !isPyNumber(value)) return true;
    const words = nameWords(n);
    const joined = words.join("_");
    // A word with "token" in it is a token, withheld, unless it is a count: a number beside a count
    // word, or for the plural beside a model-usage word, and never beside a credential word.
    const tokenWords = words.filter((w) => w.includes("token") && !TOKENIZER_NOUNS.has(w));
    if (tokenWords.length) {
      const number = typeof value === "number" || typeof value === "bigint";
      const credential = words.some((w) => CREDENTIAL_WORDS.has(w)) || tokenWords.some((w) => w !== "token" && w !== "tokens");
      const plural = tokenWords.includes("tokens");
      const counted = number && !credential && (words.some((w) => COUNT_WORDS.has(w)) || (plural && words.some((w) => USAGE_WORDS.has(w))));
      if (!counted) return true;
    }
    return words.some((w) => FLOOR_WORDS.has(w)) || FLOOR_NAMES.has(joined) || FLOOR_ENDINGS.some((e) => joined.endsWith(e));
  } catch {
    return true;
  }
}

// --- Text as Python measures and writes it ---

/** Characters as Python counts them (code points), not UTF-16 units. */
export function pyLen(s: string): number {
  let n = s.length;
  for (let i = 0; i < s.length - 1; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        n -= 1;
        i += 1;
      }
    }
  }
  return n;
}

/** The first `count` characters (code points) of `s`: Python's `s[:count]`. */
export function pySlice(s: string, count: number): string {
  if (count <= 0) return "";
  if (s.length <= count) return s;
  let i = 0;
  let seen = 0;
  while (i < s.length && seen < count) {
    const c = s.charCodeAt(i);
    i += c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && s.charCodeAt(i + 1) >= 0xdc00 && s.charCodeAt(i + 1) <= 0xdfff ? 2 : 1;
    seen += 1;
  }
  return s.slice(0, i);
}

/** A number as Python's `json.dumps` writes it. JavaScript has one number type, so 1.0 is written 1. */
function pyNumber(n: number): string {
  if (Number.isNaN(n)) return "NaN";
  if (n === Infinity) return "Infinity";
  if (n === -Infinity) return "-Infinity";
  const a = Math.abs(n);
  if (a !== 0 && (a >= 1e16 || a < 1e-4)) {
    // Python's repr pads the exponent to two digits: 1e-05, 1e+16.
    return n.toExponential().replace(/e([+-])(\d)$/, "e$10$2");
  }
  return String(n);
}

/** Python's `json.dumps(value, ensure_ascii=False)` of plain data: its separators are ", " and ": ". */
export function pyDumps(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") return pyNumber(value);
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(pyDumps).join(", ") + "]";
  if (typeof value === "object") {
    return "{" + Object.entries(value as Record<string, unknown>).map(([k, v]) => `${JSON.stringify(k)}: ${pyDumps(v)}`).join(", ") + "}";
  }
  return JSON.stringify(String(value));
}

// --- Seeing into a value (Python `runs._plain`) ---

/** A plain object: what Python reads as a dict. */
function isPlainObject(v: object): boolean {
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

/** A Date as Python's `str()` of an aware UTC datetime: date, a space, the time, then "+00:00". */
function dateText(d: Date): string {
  const iso = d.toISOString();
  const ms = d.getUTCMilliseconds();
  return iso.slice(0, 10) + " " + iso.slice(11, 19) + (ms ? "." + String(ms).padStart(3, "0") + "000" : "") + "+00:00";
}

type Plain = { kind: "dict"; entries: [unknown, unknown][] } | { kind: "list"; items: unknown[] } | { kind: "text"; text: string };

/**
 * `value` in a form the secret rule can see into: a Map or an object's own fields as a dict, a Set
 * as a list, a Date or a URL as its text. Anything else, and anything that fails, is withheld:
 * never its `String()`, which can print a secret.
 */
function plain(value: object): Plain {
  try {
    if (Array.isArray(value)) return { kind: "list", items: value };
    if (value instanceof Set) return { kind: "list", items: [...value] };
    if (value instanceof Map) return { kind: "dict", entries: [...value.entries()] };
    if (value instanceof Date) return Number.isNaN(value.getTime()) ? { kind: "text", text: WITHHELD } : { kind: "text", text: dateText(value) };
    if (typeof URL !== "undefined" && value instanceof URL) return { kind: "text", text: value.href };
    if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return { kind: "text", text: WITHHELD };
    if (typeof value === "function") return { kind: "text", text: WITHHELD };
    if (isPlainObject(value)) return { kind: "dict", entries: Object.entries(value) };
    // An object made by a class: its own public fields, as Python reads an object's __dict__.
    const fields = Object.entries(value).filter(([k]) => !k.startsWith("_"));
    if (fields.length) return { kind: "dict", entries: fields };
  } catch {
    return { kind: "text", text: WITHHELD };
  }
  return { kind: "text", text: WITHHELD };
}

// --- The walk (Python `runs._without_secrets`) ---

interface Walk {
  seen: Set<object>;
  left: number;
  /** A floor on the JSON text kept so far: once past the limit the walk stops. */
  chars: number;
  stopped: boolean;
  /** Set only when something was then skipped or shortened: only that makes a value "cut". */
  leftOut: boolean;
  unreadable: boolean;
}

function newWalk(): Walk {
  return { seen: new Set(), left: MAX_OBJECTS, chars: 0, stopped: false, leftOut: false, unreadable: false };
}

function spent(walk: Walk, n: number): boolean {
  walk.chars += n;
  if (walk.chars > MAX_VALUE_CHARS) walk.stopped = true;
  return walk.stopped;
}

const WITHHELD_CHARS = WITHHELD.length + 2;

function withheldHere(walk: Walk): string {
  spent(walk, WITHHELD_CHARS);
  return WITHHELD;
}

/** A plain value as the walk writes it: a bigint as a number when it fits, else withheld. */
function scalar(value: unknown, walk: Walk): unknown {
  if (typeof value === "string") {
    const room = Math.max(0, MAX_VALUE_CHARS - walk.chars);
    if (pyLen(value) > room + 1) {
      walk.stopped = walk.leftOut = true;
      return pySlice(value, room + 1);
    }
    spent(walk, pyLen(value) + 2);
    return value;
  }
  if (typeof value === "bigint") {
    if (value > BigInt(Number.MAX_SAFE_INTEGER) || value < BigInt(Number.MIN_SAFE_INTEGER)) return withheldHere(walk);
    value = Number(value);
  }
  if (value === undefined) value = null;
  spent(walk, pyDumps(value).length);
  return value;
}

function isScalar(v: unknown): boolean {
  return v === null || v === undefined || ["string", "number", "boolean", "bigint"].includes(typeof v);
}

/** The text JSON writes for a dict key, or undefined for a key it cannot write. */
function keyText(key: unknown): string | undefined {
  if (typeof key === "string") return key;
  if (typeof key === "number" || typeof key === "boolean" || key === null || key === undefined) return pyDumps(key);
  if (typeof key === "bigint") return key.toString();
  return undefined;
}

function withoutSecrets(value: unknown, depth: number, walk: Walk): unknown {
  if (depth > MAX_DEPTH) return withheldHere(walk);
  if (isScalar(value)) return scalar(value, walk);
  if (typeof value !== "object" && typeof value !== "function") return withheldHere(walk); // a symbol
  const obj = value as object;
  if (walk.seen.has(obj) || walk.left <= 0) return withheldHere(walk);
  walk.seen.add(obj);
  walk.left -= 1;
  const p = plain(obj);
  if (p.kind === "dict") {
    spent(walk, 2);
    const out: Record<string, unknown> = {};
    const written = new Set<string>();
    for (const [k, v] of p.entries) {
      const text = keyText(k);
      if (text === undefined || written.has(text)) {
        // A key JSON cannot write, or two keys that write as one: withheld whole (`kept`).
        walk.unreadable = true;
        return out;
      }
      written.add(text);
      if (walk.stopped || spent(walk, typeof k === "string" ? pyLen(k) : text.length)) {
        walk.leftOut = true;
        break;
      }
      out[text] = withheld(k, v) ? withheldHere(walk) : withoutSecrets(v, depth + 1, walk);
    }
    return out;
  }
  if (p.kind === "list") {
    spent(walk, 2);
    const out: unknown[] = [];
    for (const v of p.items) {
      if (walk.stopped) {
        walk.leftOut = true;
        break;
      }
      // A (name, value) pair, as HTTP clients take headers and params.
      if (Array.isArray(v) && v.length === 2 && typeof v[0] === "string" && withheld(v[0], v[1])) {
        spent(walk, pyLen(v[0]) + 4);
        out.push([v[0], withheldHere(walk)]);
      } else {
        out.push(withoutSecrets(v, depth + 1, walk));
      }
    }
    return out;
  }
  return scalar(p.text, walk);
}

function cutText(text: string, more: boolean): string {
  return `${pySlice(text, MAX_VALUE_CHARS)} [cut: ${more ? "more than " : ""}${pyLen(text)} characters in all]`;
}

/**
 * One argument's value as the run file keeps it (Python `runs._kept`): "[withheld]" under a
 * secret's name, secrets inside it withheld at any depth, and cut past 1,000 characters. Never
 * throws: what cannot be read is withheld.
 */
export function kept(name: unknown, value: unknown): unknown {
  try {
    if (withheld(name, value)) return WITHHELD;
    if (value === undefined) value = null;
    if (typeof value === "bigint") {
      const digits = value.toString();
      if (digits.length > MAX_VALUE_CHARS) return cutText(digits, false);
      // Written exactly only as a number JavaScript can hold.
      return value > BigInt(Number.MAX_SAFE_INTEGER) || value < BigInt(Number.MIN_SAFE_INTEGER) ? WITHHELD : Number(value);
    }
    if (value === null || typeof value === "boolean" || typeof value === "number") {
      const text = pyDumps(value);
      return text.length <= MAX_VALUE_CHARS ? value : cutText(text, false);
    }
    let text: string;
    if (typeof value === "string") {
      text = value;
    } else {
      const walk = newWalk();
      const walked = withoutSecrets(value, 0, walk);
      if (walk.unreadable) return WITHHELD;
      if (walked !== null && typeof walked === "object") {
        text = pyDumps(walked);
        if (!walk.leftOut && pyLen(text) <= MAX_VALUE_CHARS) return walked;
      } else {
        text = typeof walked === "string" ? walked : pyDumps(walked);
      }
      if (walk.leftOut) return cutText(text, true);
    }
    return pyLen(text) > MAX_VALUE_CHARS ? cutText(text, false) : text;
  } catch {
    return WITHHELD;
  }
}
