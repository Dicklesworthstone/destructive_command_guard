/**
 * dcg's engine at build time: the same dcg.wasm the page's demos run, instantiated in Bun on the same WASI host
 * (src/engine/host.ts). Figures whose commands are not in the recorded corpus get their server-rendered verdicts
 * here, so what a reader sees before scripts run, or without them, is what the live engine will say, and
 * `bun run engine:parity` holds that engine to the release binary's answers.
 */
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { root } from "./data";
import { EngineHost } from "./engine/host";
import type { BatchItem, BatchResult, Dialect, ScanFile, ScanResult, TestResult, XrayResult } from "./engine/types";

const file = join(root, "engine/pkg/dcg.wasm");
if (!existsSync(file)) throw new Error(`${file} is missing. Build the engine with \`bun run engine\`.`);
const host = await EngineHost.create(await WebAssembly.compile(readFileSync(file)));
const failed = await host.warm();
if (failed) throw new Error(`The engine could not warm up at build time: ${failed}`);

function ask<T>(request: object): T {
  const answer = JSON.parse(host.raw(JSON.stringify(request))) as T & { error?: string };
  if (typeof answer.error === "string") throw new Error(`The engine refused ${JSON.stringify(request)}: ${answer.error}`);
  return answer;
}

/** `dcg test --format json`, as the release answers it. */
export const judge = (command: string, dialect: Dialect = "posix", packs: string[] = []) =>
  ask<TestResult>({ op: "test", command, dialect, packs });

/** Many commands in one call, each judged as `test` would, with its own evaluation time. */
export const batch = (items: BatchItem[]) => ask<{ results: BatchResult[]; elapsed_us: number }>({ op: "batch", items });

/** How dcg reads a command, with its verdict (src/engine/types.ts XrayResult). */
export const xray = (command: string, dialect: Dialect = "posix", packs: string[] = []) =>
  ask<XrayResult>({ op: "xray", command, dialect, packs });

/**
 * `dcg scan --format json --paths .` in a repository holding exactly `files`. A scan goes through the host's `call`,
 * not `raw`, because the host writes the files into the engine's scan directory first, as the page's worker does.
 */
export async function scan(files: ScanFile[], packs: string[] = []): Promise<ScanResult> {
  const answer = (await host.call({ op: "scan", files, packs })) as unknown as ScanResult & { error?: string };
  if (typeof answer.error === "string") throw new Error(`The engine refused to scan ${files.map((f) => f.path).join(", ")}: ${answer.error}`);
  return answer;
}
