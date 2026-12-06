/**
 * The engine's own thread. It downloads and compiles dcg.wasm, starts it, warms it up, and answers requests one at a
 * time, so that compiling a 12 MB module and evaluating commands never touch the page's main thread.
 *
 * Messages in:  { id, start: wasmUrl }  once, then { id, request, chunk? }.
 * Messages out: { id, value } or { id, error }, and for a batch first { id, progress } after each chunk.
 */
import { EngineHost, type EngineRequest } from "./host";
import type { BatchItem, BatchProgress, BatchResult, EngineInfo } from "./types";

type Incoming = { id: number; start: string } | { id: number; request: EngineRequest; chunk?: number };
export type Reply = { id: number; value: unknown } | { id: number; error: string } | { id: number; progress: BatchProgress };

// The project's TypeScript library is the DOM's, where `self` is a window; in a worker it is the worker's scope.
const scope = self as unknown as { onmessage: ((e: MessageEvent<Incoming>) => void) | null; postMessage(reply: Reply): void };

let host: Promise<EngineHost> | undefined;
let info: EngineInfo | undefined;
// Requests are answered in the order they arrive: the engine is one instance with one stack.
let queue: Promise<unknown> = Promise.resolve();

async function boot(url: string): Promise<EngineHost> {
  const t0 = performance.now();
  let module: WebAssembly.Module;
  try {
    module = await WebAssembly.compileStreaming(fetch(url));
  } catch (e) {
    // compileStreaming needs the response to say application/wasm; a host that serves it as anything else still
    // gets a working engine, compiled from the whole download instead of while it streams.
    if (!(e instanceof TypeError)) throw e;
    const response = await fetch(url);
    if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
    module = await WebAssembly.compile(await response.arrayBuffer());
  }
  const t1 = performance.now();
  const engine = await EngineHost.create(module);
  const t2 = performance.now();
  const failed = await engine.warm();
  if (failed) throw new Error(`The engine started but could not answer: ${failed}`);
  const version = await engine.call({ op: "version" });
  const t3 = performance.now();
  const download = performance.getEntriesByName(url).at(-1) as PerformanceResourceTiming | undefined;
  info = {
    dcg_version: String(version.dcg_version),
    timings: {
      fetch: download ? download.responseEnd - download.startTime : NaN,
      compile: t1 - t0,
      instantiate: t2 - t1,
      warmup: t3 - t2,
      total: t3 - t0,
    },
  };
  return engine;
}

/**
 * A batch, `chunk` commands per call into the module, with the answers posted after each call so the page can draw
 * them as they come. A batch sent in chunks has already delivered every answer by the end, so its last reply carries
 * only the total time (the client puts the answers back together); copying thousands of answers across a second time
 * would cost the page's main thread a long task just as the run finishes. A batch in one call resolves with them all.
 */
async function batch(engine: EngineHost, id: number, items: BatchItem[], chunk: number) {
  const results: BatchResult[] = [];
  const streamed = chunk < items.length;
  let done = 0;
  let elapsed = 0;
  for (let at = 0; at < items.length || at === 0; at += chunk) {
    // A batch in chunks runs beside the queue (see onmessage): before each chunk it lets messages that arrived meanwhile
    // be read, then waits for every request already queued, so someone typing in the console during a 3,000-command
    // benchmark waits for one chunk at most, not for the whole run. Each call into the engine runs to its end before
    // anything else can, so a chunk and a queued request never overlap.
    if (streamed) {
      await new Promise((resolve) => setTimeout(resolve, 0));
      await queue;
    }
    const answer = await engine.call({ op: "batch", items: items.slice(at, at + chunk) });
    if (typeof answer.error === "string") throw new Error(answer.error);
    const part = answer.results as BatchResult[];
    done += part.length;
    elapsed += answer.elapsed_us as number;
    if (streamed) scope.postMessage({ id, progress: { done, total: items.length, results: part } });
    else results.push(...part);
  }
  return { results, elapsed_us: elapsed, streamed };
}

scope.onmessage = (e) => {
  const message = e.data;
  const reply = (work: () => Promise<unknown>) => {
    queue = queue
      .then(work)
      .then(
        (value) => scope.postMessage({ id: message.id, value }),
        (error: unknown) => scope.postMessage({ id: message.id, error: error instanceof Error ? error.message : String(error) }),
      );
  };
  if ("start" in message) {
    host ??= boot(message.start);
    reply(async () => {
      await host;
      return info;
    });
  } else if (message.request.op === "batch" && Math.max(1, message.chunk ?? message.request.items.length) < message.request.items.length) {
    // A chunked batch does not join the queue, so it never holds up the requests behind it (see batch()).
    const { items } = message.request;
    const chunk = Math.max(1, message.chunk!);
    (async () => {
      if (!host) throw new Error("The engine was asked a question before it was started.");
      return batch(await host, message.id, items, chunk);
    })().then(
      (value) => scope.postMessage({ id: message.id, value }),
      (error: unknown) => scope.postMessage({ id: message.id, error: error instanceof Error ? error.message : String(error) }),
    );
  } else {
    reply(async () => {
      if (!host) throw new Error("The engine was asked a question before it was started.");
      const engine = await host;
      const { request } = message;
      if (request.op === "batch") return batch(engine, message.id, request.items, Math.max(1, message.chunk ?? request.items.length));
      return engine.call(request);
    });
  }
};
