/**
 * Which record a call made or changed, as a keyed hash: the Python SDK's `record_link`
 * (`agentx_sdk/_hook_note.py`), so `agentx match` can join a TypeScript agent's call to its record
 * with argument values off, exactly as it does a Python agent's.
 *
 * The secret sits beside the ledger, `<ledger>.link-key`: 32 random bytes written as 64 lowercase
 * hex characters, readable by its owner only. Python reads the same file, so a link written here
 * checks there. The run file holds only the hash, never the id.
 *
 * WHICH RETURNED FIELD IS THE RECORD ID: ONE FIELD, NEVER A GUESS AMONG SEVERAL (Python's rule).
 * The tool's declared field (`recordId`), else the field listed for the tool's name, else the
 * result's own `id`, `uuid` or `sid`, else the own id of the one object it wraps under a generic key
 * (`data`, `result`, `record`, `item`, `object`). Never a related id, and never an object named for
 * a thing (`ticket`, `customer`).
 */
import { createHmac, randomBytes } from "crypto";
import * as fs from "fs";
import * as path from "path";
import { warnOnce } from "./gateway";

export const LINK_KEY_SUFFIX = ".link-key";
/** Characters of a text answer read for a record id (Python `LINK_TEXT_MAX`). */
export const LINK_TEXT_MAX = 100000;
/** 128 bits of the HMAC, as hex (Python `_LINK_HEX`). */
const LINK_HEX = 32;
const WRAPPERS = new Set(["data", "result", "record", "item", "object"]);
const ENVELOPE_KEYS = new Set(["content", "isError", "structuredContent", "_meta"]);
const MCP_BLOCKS = new Set(["text", "image", "audio", "resource", "resource_link"]);
const ID_NAMES = ["id", "uuid", "sid"];
/** Fields the guess leaves out, per tool: every word on the left in the tool's name, then the field (Python `RECORD_ID_FIELDS`). */
export const RECORD_ID_FIELDS: ReadonlyArray<readonly [readonly string[], string]> = [
  [["jira"], "key"],
  [["linear"], "identifier"],
  [["github", "issue"], "number"],
  [["github", "pull"], "number"],
  [["slack"], "ts"],
];

type Dict = Record<string, unknown>;

function isDict(v: unknown): v is Dict {
  if (!v || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function toolWords(tool: unknown): Set<string> {
  const text = String(tool ?? "").replace(/([a-z0-9])([A-Z])/g, "$1 $2");
  return new Set(text.toLowerCase().split(/[^A-Za-z0-9]+/).filter((w) => w));
}

function idValue(value: unknown): string | undefined {
  let text: string;
  if (typeof value === "string") text = value.trim();
  else if (typeof value === "number" && Number.isInteger(value)) text = String(value);
  else if (typeof value === "bigint") text = value.toString();
  else return undefined;
  return text && text.length <= 200 ? text : undefined;
}

function ownId(obj: Dict): [string, string] | undefined {
  for (const want of ID_NAMES) {
    for (const name of Object.keys(obj)) {
      if (name.toLowerCase() === want) {
        const v = idValue(obj[name]);
        if (v) return [name, v];
      }
    }
  }
  return undefined;
}

function at(obj: unknown, dotted: string): unknown {
  for (const part of String(dotted).split(".")) {
    if (!isDict(obj) || !(part in obj)) return undefined;
    obj = obj[part];
  }
  return obj;
}

/**
 * The object a tool returned, if it returned one: an object as it is; an MCP result's
 * `structuredContent`, or its first text block when that holds a JSON object; a JSON object in a
 * string (Python `result_object`).
 */
export function resultObject(response: unknown): Dict | undefined {
  let value: unknown = response;
  if (isDict(value) && isDict(value.structuredContent)) return value.structuredContent;
  if (isDict(value) && Array.isArray(value.content)) {
    const blocks = value.content as unknown[];
    const keys = Object.keys(value);
    const envelope = "isError" in value || keys.every((k) => ENVELOPE_KEYS.has(k)) ||
      (blocks.length > 0 && blocks.every((b) => isDict(b) && MCP_BLOCKS.has(b.type as string)) && ownId(value) === undefined);
    if (envelope) value = blocks;
  }
  if (Array.isArray(value)) {
    const texts = value.filter((b) => isDict(b) && b.type === "text").map((b) => (b as Dict).text);
    value = texts.length ? texts[0] : undefined;
  }
  if (typeof value === "string") {
    const text = value.trim();
    if (!text.startsWith("{") || text.length > LINK_TEXT_MAX) return undefined;
    try {
      value = JSON.parse(text);
    } catch {
      return undefined;
    }
  }
  return isDict(value) ? value : undefined;
}

/** [[field, id]] for the one record id in what a tool returned, or [] (Python `record_ids`). Never throws. */
export function recordIds(response: unknown, tool?: string, declared?: string): [string, string][] {
  try {
    const obj = resultObject(response);
    if (!obj) return [];
    if (declared) {
      const v = idValue(at(obj, declared));
      return v ? [[String(declared), v]] : [];
    }
    const words = toolWords(tool);
    for (const [need, field] of RECORD_ID_FIELDS) {
      if (need.every((w) => words.has(w))) {
        const v = idValue(at(obj, field));
        if (v) return [[field, v]];
      }
    }
    const own = ownId(obj);
    if (own) return [own];
    const wrapped: [string, [string, string]][] = [];
    for (const name of Object.keys(obj)) {
      const inner = obj[name];
      if (isDict(inner) && WRAPPERS.has(name.toLowerCase())) {
        const id = ownId(inner);
        if (id) wrapped.push([name, id]);
      }
    }
    if (wrapped.length === 1) {
      const [name, [field, id]] = wrapped[0];
      return [[`${name}.${field}`, id]];
    }
  } catch {
    /* a result that cannot be read names no record */
  }
  return [];
}

const keys = new Map<string, Buffer>();

/** TEST ONLY. */
export function __resetLinkKeysForTests(): void {
  keys.clear();
}

/**
 * This ledger's secret for record links, made on first use (32 random bytes, hex, in
 * `<ledger>.link-key`, readable by its owner only); undefined when it cannot be read or made. Two
 * processes making it at once: one wins, the other reads the winner's. Kept for the process once
 * read. Never throws.
 */
export function linkKey(ledger: string, create = true): Buffer | undefined {
  let file: string;
  try {
    file = path.resolve(ledger + LINK_KEY_SUFFIX);
  } catch {
    return undefined;
  }
  const have = keys.get(file);
  if (have) return have;
  for (let i = 0; i < 2; i++) {
    try {
      const text = fs.readFileSync(file, "ascii").trim();
      if (/^[0-9a-f]{64}$/.test(text)) {
        const key = Buffer.from(text, "hex");
        keys.set(file, key);
        return key;
      }
      return undefined;                     // being written, or not ours: no link this time
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code !== "ENOENT" || !create) return undefined;
    }
    try {
      if (!fs.statSync(path.dirname(file)).isDirectory()) return undefined;
      const fd = fs.openSync(file, "wx", 0o600);
      try {
        fs.writeSync(fd, randomBytes(32).toString("hex"), null, "ascii");
      } finally {
        fs.closeSync(fd);
      }
      // Said once, as the ledger and the run file are: a notice that lists some of what we write
      // reads as all of it, and this one is a secret (code review, feat/ts-evidence).
      warnOnce(`link-key:${file}`, `[AgentX] Made ${file}: the secret each record id's link in the run file is made with (with AGENTX_KEEP_ARG_VALUES=1 the ids themselves are in the file too). Keep it out of git, like the ledger: with it, an id that can be guessed (a ticket number) can be found from its link.`);
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code === "EEXIST") continue;   // another process made it: read theirs
      return undefined;
    }
  }
  return undefined;
}

/** The keyed hash of one record id: what the run file keeps, and what `agentx match` computes from an export's id. */
export function linkHash(key: Buffer, value: unknown): string {
  return createHmac("sha256", key).update(String(value).trim(), "utf8").digest("hex").slice(0, LINK_HEX);
}

/** The `link` for record ids already read (`recordIds`), or undefined when there are none or no key. Never throws. */
export function recordLink(ids: [string, string][], ledger: string): string | undefined {
  try {
    if (!ids.length) return undefined;
    const key = linkKey(ledger);
    if (!key) return undefined;
    const hashes: string[] = [];
    for (const [, v] of ids) {
      const h = linkHash(key, v);
      if (!hashes.includes(h)) hashes.push(h);
    }
    return hashes.join(",");
  } catch {
    return undefined;
  }
}
