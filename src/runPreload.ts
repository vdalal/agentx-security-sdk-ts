/**
 * Loaded first in every Node process `agentx run` starts (`--require` in NODE_OPTIONS), before the
 * app's own code, CommonJS or ES modules. It watches module loading and, when the app loads MCP, the
 * Vercel AI SDK or LangChain.js, hands that module to instrument.ts to patch. Nothing else is loaded
 * until then, so a launcher such as npm or npx, which runs under it too, pays almost nothing.
 *
 * ES modules: `module.registerHooks` (Node 22.15+), in this thread. A patched package's module is
 * served through a stand-in that imports the real one, re-exports it, patches it, and replaces the
 * exports instrument.ts replaces. CommonJS: the exports object `require` returns is patched in place.
 * Never raises into the app.
 */
import Module = require("node:module");
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { isMainThread } from "node:worker_threads";
import { oldNodeLine, olderCopyLine, olderVersion, startLine } from "./runWords";

const STAND_IN = "agentx-run=stand-in";
const REAL = "agentx-run=real";
const HOOK = Symbol.for("agentx.run");

type Instrument = typeof import("./instrument");
let inst: Instrument | undefined;
function instrument(): Instrument {
  // Loaded on first use only: the start-up cost falls on a process that loads a framework.
  if (!inst) inst = require("./instrument") as Instrument;
  return inst;
}

// The few lines the stand-in module calls, reachable from an ES module the hook wrote.
(globalThis as Record<symbol, unknown>)[HOOK] = {
  patch: (target: string, ns: unknown) => instrument().patchTarget(target as never, ns),
  aiOverrides: (ns: unknown) => instrument().aiOverrides(ns),
};

/** Which target a file URL is, without loading instrument.ts (a cheap path test first). */
function targetOf(url: string): string | undefined {
  if (!url.includes("node_modules")) return undefined;
  if (!/(@modelcontextprotocol|[\\/]ai[\\/]|@langchain)/.test(url)) return undefined;
  return instrument().targetOf(url);
}

// The app's own copy of this package, when older than run's: its wrapped tools carry no mark run
// can see (wrap.ts `WRAPPED` is newer), so run checks their calls again. Said once per process.
const OWN_ROOT = path.resolve(__dirname, "..");
let olderSaid = false;
const rootsSeen = new Set<string>();
function checkAppCopy(fileOrUrl: string): void {
  if (olderSaid || !/@agentx-core[\\/]security-sdk[\\/]/.test(fileOrUrl)) return;
  const file = fileOrUrl.startsWith("file:") ? fileURLToPath(fileOrUrl) : fileOrUrl;
  const at = file.search(/@agentx-core[\\/]security-sdk[\\/]/);
  const root = path.resolve(file.slice(0, at) + "@agentx-core" + path.sep + "security-sdk");
  // Each copy is read once: every file a copy loads resolves through here.
  if (root === OWN_ROOT || rootsSeen.has(root)) return;
  rootsSeen.add(root);
  const theirs = String(JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")).version ?? "");
  const ours = String(JSON.parse(fs.readFileSync(path.join(OWN_ROOT, "package.json"), "utf8")).version ?? "");
  if (olderVersion(theirs, ours)) {
    olderSaid = true;
    process.stderr.write(`${olderCopyLine(theirs, ours)}\n`);
  }
}

function withQuery(url: string, q: string): string {
  return url + (url.includes("?") ? "&" : "?") + q;
}

function standInSource(target: string, real: string, realSource: string): string {
  const r = JSON.stringify(real);
  let src = `import * as o from ${r};\nexport * from ${r};\nconst agentx = globalThis[Symbol.for("agentx.run")];\nagentx.patch(${JSON.stringify(target)}, o);\n`;
  if (target === "vercel-ai") {
    // Only names the real module exports: a stand-in must not add an export the package lacks.
    const names = instrument().AI_OVERRIDES.filter((n) => new RegExp(`\\b${n}\\b`).test(realSource));
    if (names.length) {
      src += "const w = agentx.aiOverrides(o);\n";
      src += `export const ${names.map((n) => `${n} = w.${n} ?? o.${n}`).join(", ")};\n`;
    }
  }
  return src;
}

const registerHooks = (Module as unknown as { registerHooks?: (hooks: unknown) => unknown }).registerHooks;
let seesEsm = false;
if (typeof registerHooks === "function") {
  try {
    registerHooks({
      resolve(specifier: string, context: { parentURL?: string }, next: (s: string, c: unknown) => { url: string; format?: string }) {
        const r = next(specifier, context);
        try {
          checkAppCopy(r.url);
        } catch {
          /* never break resolution */
        }
        try {
          if (r.format === "module" && !r.url.includes("agentx-run=") && targetOf(r.url)) {
            return { ...r, url: withQuery(r.url, STAND_IN) };
          }
        } catch {
          /* never break resolution */
        }
        return r;
      },
      load(url: string, context: unknown, next: (u: string, c: unknown) => { source?: unknown; format?: string }) {
        if (url.includes(STAND_IN)) {
          const real = url.replace(STAND_IN, REAL);
          try {
            const target = targetOf(url);
            if (target) {
              const loaded = next(url.replace(`?${STAND_IN}`, "").replace(`&${STAND_IN}`, ""), context);
              const text = loaded.source == null ? "" : String(loaded.source);
              return { format: "module", source: standInSource(target, real, text), shortCircuit: true };
            }
          } catch {
            /* fall back to the real module, unpatched */
          }
          return next(url.replace(`?${STAND_IN}`, "").replace(`&${STAND_IN}`, ""), context);
        }
        if (url.includes(REAL)) return next(url.replace(`?${REAL}`, "").replace(`&${REAL}`, ""), context);
        return next(url, context);
      },
    });
    seesEsm = true;
  } catch {
    seesEsm = false;
  }
}

// CommonJS: the exports object `require` returns, patched in place; for the Vercel AI SDK, replaced
// when a bundled build's exports cannot be redefined (instrument.ts `patchAiExports`), here and in
// `require`'s cache, so every later `require("ai")` gets the checked one too.
const M = Module as unknown as { _load: (...a: any[]) => any; _resolveFilename: (...a: any[]) => string; _cache: Record<string, { exports: unknown } | undefined> };
const originalLoad = M._load;
M._load = function agentxLoad(this: unknown, request: string, parent: unknown, isMain: boolean) {
  let exported = originalLoad.apply(this, [request, parent, isMain]);
  try {
    if (typeof request === "string" && request.startsWith("@agentx-core/security-sdk")) {
      checkAppCopy(M._resolveFilename(request, parent, isMain));
    }
  } catch {
    /* never break require */
  }
  try {
    if (typeof request === "string" && /(@modelcontextprotocol|^ai($|\/)|@langchain)/.test(request)) {
      const file = M._resolveFilename(request, parent, isMain);
      const target = targetOf(pathToFileURL(file).href);
      if (target === "vercel-ai") {
        const used = instrument().patchAiExports(exported);
        if (used !== exported) {
          const cached = M._cache[file];
          if (cached) cached.exports = used;
          exported = used;
        }
      } else if (target) instrument().patchTarget(target as never, exported);
    }
  } catch {
    /* never break require */
  }
  return exported;
};

// The start line, once per Node program per command (a launcher and the app share it).
try {
  const said = (process.env.AGENTX_RUN_SAID ?? "").split("\n").filter(Boolean);
  if (!said.includes(process.execPath)) {
    process.env.AGENTX_RUN_SAID = [...said, process.execPath].join("\n");
    process.stderr.write(`${startLine(process.execPath)}\n`);
    if (!seesEsm) process.stderr.write(`${oldNodeLine(process.version)}\n`);
  }
} catch {
  /* a closed stderr is never the app's problem */
}

// At exit: say so when this process ran the app's own script and checked nothing, as far as run can tell (an
// older copy of this package bundled into the app's own file leaves nothing to see).
// Each worker thread loads this file and counts its own calls, so a worker never speaks for the process,
// and the main thread says nothing once the app started one. Node's own hooks thread (`module.register`,
// which some versions of tsx use) fires the same event and runs none of the app.
let startedWorker = false;
process.on("worker", (w: unknown) => {
  if ((w as { constructor?: { name?: string } } | undefined)?.constructor?.name !== "InternalWorker") startedWorker = true;
});
process.on("exit", (code) => {
  try {
    if (!isMainThread || startedWorker) return;
    // An older copy of this package does not count its calls where run can see them, and a Node that cannot
    // show ES modules (the old-Node line said so) cannot show that copy either.
    if (olderSaid || !seesEsm) return;
    const line = inst ? inst.nothingSeenLine({ exitCode: code }) : nothingSeenWithoutLoading(code);
    if (line) process.stderr.write(`${line}\n`);
  } catch {
    /* never at exit */
  }
});

/** No framework was loaded at all, so instrument.ts never was: the same line, from it, only now. */
function nothingSeenWithoutLoading(code: number): string | undefined {
  const script = (process.argv[1] ?? "").replace(/\\/g, "/");
  if (code !== 0 || !script || script.includes("/node_modules/")) return undefined;
  return instrument().nothingSeenLine({ exitCode: code });
}
