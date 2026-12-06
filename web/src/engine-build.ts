/**
 * Builds the in-browser engine: dcg's own library compiled to WebAssembly (web/engine/), shrunk with wasm-opt and
 * written to web/engine/pkg/dcg.wasm, which `bun run build` then publishes under a content hash. It also writes the
 * benchmark corpus, web/data/bench.json (engine-corpus.ts).
 *
 *   bun run engine
 *
 * Needs the toolchain the repository pins (rust-toolchain.toml) with the wasm32-wasip1 target, binaryen's wasm-opt,
 * and the WASI SDK, whose clang and libc compile the tree-sitter grammars in C. Point WASI_SDK_PATH at the SDK
 * (https://github.com/WebAssembly/wasi-sdk/releases). CARGO_TARGET_DIR is honoured, so the build can live on another
 * disk; RCH_ENABLED=0 keeps a remote-build wrapper from taking it, since the artifact is needed here.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";
import { benchCorpus } from "./engine-corpus";

const web = resolve(import.meta.dir, "..");
const crate = join(web, "engine");
const target = process.env.CARGO_TARGET_DIR ?? join(crate, "target");
const out = join(crate, "pkg", "dcg.wasm");

const sdk = [process.env.WASI_SDK_PATH, "/opt/wasi-sdk"].find((p) => p && existsSync(join(p, "bin", "clang")));
if (!sdk) {
  console.error("The WASI SDK was not found. Download it from https://github.com/WebAssembly/wasi-sdk/releases and set WASI_SDK_PATH.");
  process.exit(1);
}
const wasmOpt = Bun.which("wasm-opt");
if (!wasmOpt) {
  console.error("wasm-opt was not found on PATH. Install binaryen (brew install binaryen).");
  process.exit(1);
}

function run(argv: string[], env: Record<string, string> = {}) {
  const started = performance.now();
  const p = Bun.spawnSync(argv, { cwd: crate, env: { ...process.env, ...env }, stdout: "inherit", stderr: "inherit" });
  if (p.exitCode !== 0) {
    console.error(`${argv[0]} failed (exit ${p.exitCode})`);
    process.exit(p.exitCode ?? 1);
  }
  return ((performance.now() - started) / 1000).toFixed(1);
}

const cargoTime = run(["cargo", "build", "--release", "--locked", "--target", "wasm32-wasip1"], {
  CARGO_TARGET_DIR: target,
  RCH_ENABLED: "0",
  CC_wasm32_wasip1: join(sdk, "bin", "clang"),
  AR_wasm32_wasip1: join(sdk, "bin", "llvm-ar"),
});
const built = join(target, "wasm32-wasip1", "release", "dcg_engine.wasm");

mkdirSync(join(crate, "pkg"), { recursive: true });
// The features rustc's wasm32-wasip1 target emits by default; wasm-opt refuses instructions it was not told about.
const optTime = run([
  wasmOpt,
  built,
  "-Oz",
  "--enable-bulk-memory",
  "--enable-bulk-memory-opt",
  "--enable-sign-ext",
  "--enable-mutable-globals",
  "--enable-nontrapping-float-to-int",
  "--enable-multivalue",
  "--enable-reference-types",
  "--strip-debug",
  "--strip-producers",
  "-o",
  out,
]);

const bytes = readFileSync(out);
const mb = (n: number) => `${(n / 1048576).toFixed(2)} MB`;
const gz = gzipSync(bytes, { level: 9 }).length;
const br = brotliCompressSync(bytes, { params: { [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: bytes.length } }).length;
const sizes = { raw: bytes.length, gzip: gz, brotli: br, unoptimized: readFileSync(built).length };
writeFileSync(join(crate, "pkg", "sizes.json"), JSON.stringify(sizes, null, 2) + "\n");
console.log(
  `dcg.wasm: ${mb(sizes.raw)} raw (${mb(sizes.unoptimized)} before wasm-opt), ${mb(gz)} gzip, ${mb(br)} brotli. cargo ${cargoTime}s, wasm-opt ${optTime}s.`,
);

// The benchmark corpus the page runs through the engine (see engine-corpus.ts).
const corpus = benchCorpus();
writeFileSync(join(web, "data", "bench.json"), corpus.json + "\n");
console.log(`data/bench.json: ${corpus.count} commands, ${(Buffer.byteLength(corpus.json) / 1024).toFixed(1)} KB.`);
