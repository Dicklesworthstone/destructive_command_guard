/**
 * The page's handle on dcg's real engine, which runs in a Web Worker (worker.ts) as WebAssembly built from the same
 * Rust as the release binary (web/engine/). Nothing is downloaded until the first request or `warm()`; the main
 * thread only posts messages, so the page keeps scrolling while the module downloads, compiles and works.
 *
 *   import { engine, warm } from "../engine/client";
 *   warm();                                  // as a demo comes near, so the first answer is quick
 *   const v = await engine.test("git reset --hard", { dialect: "posix" });
 *   v.decision, v.rule_id, v.matched_span    // exactly what `dcg test --format json` prints, plus elapsed_us
 */
import type { EngineRequest } from "./host";
import type { CommandOptions, EngineInfo, ExplainResult, PacksResult, ScanFile, ScanResult, TestResult } from "./types";
import type { Reply } from "./worker";

export type * from "./types";

/** The worker's and the module's addresses, content-hashed, written in by src/build.ts. */
declare const __DCG_ENGINE__: { worker: string; wasm: string };

/** The engine refused a request or could not start. `message` says why. */
export class EngineError extends Error {
  override name = "EngineError";
}

interface Deferred<T> {
  promise: Promise<T>;
  resolve(value: T): void;
  reject(error: Error): void;
}
function deferred<T>(): Deferred<T> {
  const d = {} as Deferred<T>;
  d.promise = new Promise<T>((resolve, reject) => Object.assign(d, { resolve, reject }));
  // A page that never reads `ready` must not see an unhandled rejection when a start fails.
  d.promise.catch(() => {});
  return d;
}

let worker: Worker | undefined;
let starting: Promise<EngineInfo> | undefined;
let ready = deferred<EngineInfo>();
const waiting = new Map<number, { resolve(value: unknown): void; reject(error: Error): void }>();
let lastId = 0;

function post(message: { start: string } | { request: EngineRequest }): Promise<unknown> {
  const id = ++lastId;
  return new Promise((resolve, reject) => {
    // The worker can fail between a request's warm() and its post; that request fails, and the next one restarts.
    if (!worker) return reject(new EngineError("The engine's worker stopped."));
    waiting.set(id, { resolve, reject });
    worker.postMessage({ id, ...message });
  });
}

/** Give up on this worker: everything waiting fails, and the next request starts a new one. */
function abandon(error: Error) {
  worker?.terminate();
  worker = undefined;
  starting = undefined;
  for (const w of waiting.values()) w.reject(error);
  waiting.clear();
}

/**
 * Start the engine if it has not started: download, compile, instantiate and warm it, all in the worker. Resolves
 * with the dcg version and how long each stage took. Safe to call any number of times.
 */
export function warm(): Promise<EngineInfo> {
  if (starting) return starting;
  const { worker: workerUrl, wasm } = __DCG_ENGINE__;
  worker = new Worker(workerUrl, { type: "module", name: "dcg engine" });
  worker.onmessage = (e: MessageEvent<Reply>) => {
    const w = waiting.get(e.data.id);
    if (!w) return;
    waiting.delete(e.data.id);
    if ("error" in e.data) w.reject(new EngineError(e.data.error));
    else w.resolve(e.data.value);
  };
  worker.onerror = (e) => {
    e.preventDefault();
    abandon(new EngineError(e.message || "The engine's worker could not start."));
  };
  const attempt = ready;
  starting = post({ start: new URL(wasm, location.href).href }) as Promise<EngineInfo>;
  starting.then(attempt.resolve, (error: Error) => {
    abandon(error);
    // The next call tries again, with a fresh `ready` for it.
    ready = deferred();
    attempt.reject(error);
  });
  return starting;
}

async function call<T>(request: EngineRequest): Promise<T> {
  await warm();
  const answer = (await post({ request })) as Record<string, unknown>;
  if (typeof answer.error === "string") throw new EngineError(answer.error);
  return answer as T;
}

export const engine = {
  /**
   * Settles when the engine has started, without starting it: a demo can show "live" once someone else (a request,
   * or `warm()`) has brought it up. Rejects if a start fails; the next request then tries again.
   */
  get ready(): Promise<EngineInfo> {
    return ready.promise;
  },
  warm,
  /** `dcg test --format json --dialect D [--with-packs P] -- COMMAND`. */
  test(command: string, options: CommandOptions = {}): Promise<TestResult> {
    return call({ op: "test", command, dialect: options.dialect ?? "posix", packs: options.packs ?? [] });
  },
  /** `dcg explain --format json --dialect D [--with-packs P] -- COMMAND`. */
  explain(command: string, options: CommandOptions = {}): Promise<ExplainResult> {
    return call({ op: "explain", command, dialect: options.dialect ?? "posix", packs: options.packs ?? [] });
  },
  /** `dcg scan --format json --paths .` in a repository holding exactly `files`. */
  scan(files: ScanFile[], options: { packs?: string[] } = {}): Promise<ScanResult> {
    return call({ op: "scan", files, packs: options.packs ?? [] });
  },
  /** `dcg packs --format json`, with `packs` enabled on top of the defaults. */
  packs(options: { packs?: string[] } = {}): Promise<PacksResult> {
    return call({ op: "packs", packs: options.packs ?? [] });
  },
};
