/**
 * One async store per process, not per copy of this package. Under `run`, the preload loads run's own
 * copy and the app loads its copy (npx, a monorepo, a second version), so the protect() run's copy
 * installed must see what the app's copy set: the key a `useKey()` block chose, the session a block
 * runs in and its spend, the turn a `turn()` opened. A registered symbol is the same in every copy.
 *
 * The name carries the value's shape version: a copy that changes what it keeps in a store takes a
 * new name, so an older copy never reads a shape it does not know. Values kept here are plain data.
 */
import { AsyncLocalStorage } from "node:async_hooks";

export function processStore<T>(name: string): AsyncLocalStorage<T> {
  return processValue(name, () => new AsyncLocalStorage<T>());
}

/**
 * One plain object per process, for state kept outside any async context (the process's own run and
 * spend): made by the first copy that asks, the same object for every later one. Same naming rule.
 */
export function processValue<T>(name: string, make: () => T): T {
  const key = Symbol.for(`@agentx-core/security-sdk/${name}`);
  const g = globalThis as unknown as Record<symbol, T | undefined>;
  return g[key] ?? (g[key] = make());
}
