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
import type {
  BatchItem,
  BatchProgress,
  BatchResult,
  CommandOptions,
  EngineInfo,
  ExplainResult,
  PacksResult,
  ScanFile,
  ScanResult,
  TestResult,
  XrayResult,
} from "./types";
import type { Reply } from "./worker";

export type * from "./types";

/** The worker's and the module's addresses, content-hashed, written in by src/build.ts. */
declare const __DCG_ENGINE__: { worker: string; wasm: string; bench: string };

/** web/data/bench.json's address (content-hashed by src/build.ts), for the benchmark figure to fetch on demand. */
export const benchUrl = () => __DCG_ENGINE__.bench;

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
/**
 * After a start fails, every request fails at once for this long, with the same error, rather than each one starting
 * a worker of its own: a reader typing into a demo would otherwise download and compile the module once a keystroke.
 */
const RETRY_AFTER_MS = 10_000;
let failed: { at: number; error: Error } | undefined;
const waiting = new Map<number, { resolve(value: unknown): void; reject(error: Error): void; progress?(p: BatchProgress): void }>();
let lastId = 0;

function post(
  message: { start: string } | { request: EngineRequest; chunk?: number },
  progress?: (p: BatchProgress) => void,
): Promise<unknown> {
  const id = ++lastId;
  return new Promise((resolve, reject) => {
    // The worker can fail between a request's warm() and its post; that request fails, and the next one restarts.
    if (!worker) return reject(new EngineError("The engine's worker stopped."));
    waiting.set(id, { resolve, reject, progress });
    worker.postMessage({ id, ...message });
  });
}

/**
 * A UTF-8 byte span from `test` or `batch` (`matched_span`) as UTF-16 offsets into the same command, which is how JS
 * strings index: `command.slice(...utf8SpanToUtf16(command, v.matched_span))` is the matched text. A byte inside a
 * character counts from that character's start (for `start`) or to its end (for `end`).
 */
export function utf8SpanToUtf16(command: string, [start, end]: readonly [number, number]): [number, number] {
  let bytes = 0;
  let start16 = -1;
  let i = 0;
  while (i < command.length) {
    const cp = command.codePointAt(i)!;
    const width = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
    if (start16 < 0 && start < bytes + width) start16 = i;
    if (end <= bytes) return [start16 < 0 ? i : start16, i];
    bytes += width;
    i += cp > 0xffff ? 2 : 1;
  }
  return [start16 < 0 ? i : start16, i];
}

/** web/data/bench.json's commands, in run order, as `engine.batch` items (see src/engine-corpus.ts for the format). */
export function benchItems(data: { dialects: string; commands: string[] }): BatchItem[] {
  return data.commands.map((cmd, i) => ({ cmd, dialect: data.dialects[i] === "s" ? "ps" : data.dialects[i] === "c" ? "cmd" : "posix" }));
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
 * with the dcg version and how long each stage took. Safe to call any number of times. After a failed start it
 * rejects at once until RETRY_AFTER_MS have passed, then tries again.
 */
export function warm(): Promise<EngineInfo> {
  if (starting) return starting;
  if (failed && performance.now() - failed.at < RETRY_AFTER_MS) return Promise.reject(failed.error);
  const { worker: workerUrl, wasm } = __DCG_ENGINE__;
  worker = new Worker(workerUrl, { type: "module", name: "dcg engine" });
  worker.onmessage = (e: MessageEvent<Reply>) => {
    const w = waiting.get(e.data.id);
    if (!w) return;
    if ("progress" in e.data) return w.progress?.(e.data.progress);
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
  starting.then(
    (info) => {
      failed = undefined;
      attempt.resolve(info);
    },
    (error: Error) => {
      abandon(error);
      // A call after RETRY_AFTER_MS tries again, with a fresh `ready` for it.
      failed = { at: performance.now(), error };
      ready = deferred();
      attempt.reject(error);
    },
  );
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
   * or `warm()`) has brought it up. Rejects if a start fails; a request after RETRY_AFTER_MS then tries again.
   */
  get ready(): Promise<EngineInfo> {
    return ready.promise;
  },
  warm,
  /** `dcg test --format json --dialect D [--with-packs P] -- COMMAND`. */
  test(command: string, options: CommandOptions = {}): Promise<TestResult> {
    return call({ op: "test", command, dialect: options.dialect ?? "posix", packs: options.packs ?? [] });
  },
  /** How dcg reads the command (spans, masking, wrappers, segments, embedded scripts), with `test`'s verdict. */
  xray(command: string, options: CommandOptions = {}): Promise<XrayResult> {
    return call({ op: "xray", command, dialect: options.dialect ?? "posix", packs: options.packs ?? [] });
  },
  /**
   * Many commands, each evaluated exactly as `test` would, answered compactly. With `onProgress` the worker runs them
   * `chunk` at a time (default 100) and reports each chunk's answers as it finishes, for a view that fills as it
   * runs; without it they run in one call. Resolves with every answer, in order.
   */
  async batch(
    items: BatchItem[],
    options: { chunk?: number; onProgress?: (p: BatchProgress) => void } = {},
  ): Promise<{ results: BatchResult[]; elapsed_us: number }> {
    await warm();
    const chunk = options.onProgress ? (options.chunk ?? 100) : items.length;
    // A batch sent in chunks delivers its answers only with its progress reports (worker.ts); they are collected here.
    const collected: BatchResult[] = [];
    const onProgress = options.onProgress && ((p: BatchProgress) => (collected.push(...p.results), options.onProgress!(p)));
    const answer = (await post({ request: { op: "batch", items }, chunk }, onProgress)) as Record<string, unknown>;
    if (typeof answer.error === "string") throw new EngineError(answer.error);
    const results = answer.streamed ? collected : (answer.results as BatchResult[]);
    return { results, elapsed_us: answer.elapsed_us as number };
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
