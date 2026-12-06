/**
 * Runs dcg.wasm: the machine the module sees, the request and response plumbing, and recovery after a crash.
 * The browser's worker (worker.ts) and the parity check (src/engine-parity.ts) both drive the engine through this.
 */
import type { BatchItem, ScanFile } from "./types";
import { dir, ProcExit, Wasi, type Node } from "./wasi";

/**
 * The machine the engine runs on. It mirrors the sandbox `bun run record` records the site's verdicts in: an empty
 * HOME with only the config and state directories a fresh install would look in, a working directory beside it, no
 * config files, no history and no extra pack files. The scan runs in its own directory, as the recorded scan does.
 */
export const HOME = "/home/dev";
export const WORK = "/work";
export const REPO = "/repo";
export const ENV: Record<string, string> = {
  HOME,
  USERPROFILE: HOME,
  XDG_CONFIG_HOME: `${HOME}/.config`,
  XDG_STATE_HOME: `${HOME}/.local/state`,
  PWD: WORK,
  PATH: "/usr/bin:/bin",
  DCG_CUSTOM_PATHS: "",
  DCG_SELF_HEAL_HOOK: "0",
  DCG_HISTORY_DISABLED: "1",
  NO_COLOR: "1",
};

function machine(repo: Node = dir()): Node {
  return dir({
    home: dir({ dev: dir({ ".config": dir(), ".local": dir({ state: dir() }) }) }),
    work: dir(),
    repo,
  });
}

/** The repository tree for a scan. Paths are relative to its root; "..", "." and empty segments are refused. */
function repository(files: ScanFile[]): Node {
  const root = dir();
  const encoder = new TextEncoder();
  for (const f of files) {
    const parts = f.path.split("/");
    if (!parts.length || parts.some((p) => p === "" || p === "." || p === "..")) throw new Error(`Not a relative file path: ${JSON.stringify(f.path)}`);
    let at = root;
    for (const part of parts.slice(0, -1)) {
      if (at.kind !== "dir") throw new Error(`${f.path} is inside a file`);
      let next = at.entries.get(part);
      if (!next) at.entries.set(part, (next = dir()));
      at = next;
    }
    if (at.kind !== "dir") throw new Error(`${f.path} is inside a file`);
    at.entries.set(parts.at(-1)!, { kind: "file", data: encoder.encode(f.content) });
  }
  return root;
}

/**
 * Requests the engine answers once before it is called ready. dcg builds its regexes and loads each tree-sitter
 * grammar the first time a command needs them, and the embedded-code analysis has a 50 ms budget (heredoc
 * `timeout_ms`), which that first build can exceed in WebAssembly. A command that runs out of budget is denied as
 * `heredoc.shell:incomplete-analysis`, which is what dcg does on a loaded machine but not what the visitor should
 * see for an ordinary command. So every analyser is built here, once, before anyone is waiting on it.
 */
export const WARMUP: EngineRequest[] = [
  ...[
    "git status",
    "git reset --hard HEAD~3",
    "rm -rf ./build /",
    "echo done > ~/notes.txt",
    "bash -c 'rm -rf /'",
    "python3 - <<'EOF'\nimport shutil\nshutil.rmtree('/tmp/x')\nEOF",
    "python3 -c \"import os; os.remove('/etc/hosts')\"",
    "node - <<'EOF'\nrequire('fs').rmSync('/tmp/x', { recursive: true })\nEOF",
    "deno run - <<'EOF'\nconst p: string = '/tmp/x';\nawait Deno.remove(p, { recursive: true });\nEOF",
    "ruby - <<'EOF'\nrequire 'fileutils'\nFileUtils.rm_rf('/tmp/x')\nEOF",
    "php <<'EOF'\n<?php unlink('/tmp/x');\nEOF",
    "go run - <<'EOF'\npackage main\nimport \"os\"\nfunc main() { os.RemoveAll(\"/tmp/x\") }\nEOF",
    "perl -e 'use File::Path; rmtree(\"/tmp/x\")'",
  ].map((command) => ({ op: "test" as const, command, dialect: "posix" })),
  { op: "test", command: "Remove-Item -Recurse -Force C:\\build", dialect: "ps" },
  { op: "test", command: "rd /s /q C:\\build", dialect: "cmd" },
  { op: "explain", command: "git reset --hard HEAD~3", dialect: "posix" },
  { op: "xray", command: "sudo env /usr/bin/git reset --hard && echo 'rm -rf /'", dialect: "posix" },
];

interface Exports {
  memory: WebAssembly.Memory;
  _initialize(): void;
  dcg_alloc(len: number): number;
  dcg_free(ptr: number, len: number): void;
  dcg_call(ptr: number, len: number): bigint;
}

/** A request as the engine takes it, plus `files` for a scan, which the host writes into the scan directory. */
export type EngineRequest =
  | { op: "test" | "explain" | "xray"; command: string; dialect: string; packs?: string[] }
  | { op: "scan"; files: ScanFile[]; packs?: string[] }
  | { op: "packs"; packs?: string[] }
  | { op: "batch"; items: BatchItem[] }
  | { op: "version" };

export class EngineHost {
  /** Lines the engine printed, newest last; kept short, for the message when it crashes. */
  readonly log: string[] = [];
  /** How many times the engine crashed and was started again. */
  restarts = 0;
  private constructor(
    private readonly module: WebAssembly.Module,
    private wasi: Wasi,
    private exports: Exports,
  ) {}

  static async create(module: WebAssembly.Module) {
    const host = new EngineHost(module, undefined as never, undefined as never);
    await host.start();
    return host;
  }

  /** The WASI host of the running instance, for its counters. */
  get system() {
    return this.wasi;
  }

  private async start() {
    const wasi = new Wasi(machine(), ENV, (stream, line) => {
      this.log.push(`${stream}: ${line}`);
      if (this.log.length > 50) this.log.shift();
    });
    const instance = await WebAssembly.instantiate(this.module, { wasi_snapshot_preview1: wasi.imports(this.module) });
    const exports = instance.exports as unknown as Exports;
    wasi.memory = exports.memory;
    exports._initialize();
    this.wasi = wasi;
    this.exports = exports;
  }

  /** Run the WARMUP requests; resolves to the first error any of them gave, if one did. */
  async warm(): Promise<string | undefined> {
    for (const request of WARMUP) {
      const answer = await this.call(request);
      if (typeof answer.error === "string") return answer.error;
    }
  }

  /** Answer one request. A request the engine rejects resolves to `{ error }`; a crash also restarts the engine. */
  async call(request: EngineRequest): Promise<Record<string, unknown>> {
    let wire: object = request;
    if (request.op === "scan") {
      let repo: Node;
      try {
        repo = repository(request.files);
      } catch (e) {
        return { error: (e as Error).message };
      }
      (this.wasi.root as Extract<Node, { kind: "dir" }>).entries.set("repo", repo);
      wire = { op: "scan", root: REPO, packs: request.packs ?? [] };
    }
    try {
      return JSON.parse(this.raw(JSON.stringify(wire)));
    } catch (e) {
      if (e instanceof SyntaxError) throw e;
      const said = [...this.log.slice(-5), this.wasi.takeUnfinished(2)].filter(Boolean).join("\n");
      this.restarts++;
      await this.start();
      // A new instance is cold, and a cold analyser can miss its budget (see WARMUP). A module that crashes while
      // warming would recurse here, so the warm-up is only retried a few times.
      if (this.restarts <= 3) await this.warm();
      const why = e instanceof ProcExit ? e.message : `The engine crashed (${(e as Error).message})`;
      return { error: said ? `${why}:\n${said}` : why };
    } finally {
      if (request.op === "scan") (this.wasi.root as Extract<Node, { kind: "dir" }>).entries.set("repo", dir());
    }
  }

  /** One JSON request in, one JSON response out, through the module's ABI. */
  raw(json: string): string {
    const { exports } = this;
    const input = new TextEncoder().encode(json);
    const ptr = exports.dcg_alloc(input.length);
    new Uint8Array(exports.memory.buffer, ptr, input.length).set(input);
    const packed = exports.dcg_call(ptr, input.length);
    exports.dcg_free(ptr, input.length);
    const outPtr = Number(packed >> 32n);
    const outLen = Number(packed & 0xffff_ffffn);
    // Read the buffer after the call: the module may have grown its memory, which replaces `memory.buffer`.
    const text = new TextDecoder().decode(new Uint8Array(exports.memory.buffer, outPtr, outLen));
    exports.dcg_free(outPtr, outLen);
    return text;
  }
}
