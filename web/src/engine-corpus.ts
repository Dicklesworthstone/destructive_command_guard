/**
 * The benchmark corpus for the in-browser engine: about 3,000 commands from the repository's own tests, each with
 * the shell it is evaluated as, written to web/data/bench.json for a page to run through `engine.batch`.
 *
 *   bun src/engine-corpus.ts          # also run at the end of `bun run engine`
 *
 * Sources, in this order of preference: the regression corpus (tests/corpus), asked in every shell, as the
 * cross-dialect corpus is; the per-pack fixtures (tests/fixtures/*.yaml); the process corpus; and the Python
 * provenance fixtures as heredocs. Exact duplicates are dropped, and the order is shuffled with a fixed seed, so a
 * histogram that fills while the batch runs fills evenly, and every build writes the same file.
 *
 * The file is `{ source, count, dialects, commands }`: `commands` in run order, and `dialects` one letter per command
 * (p, s, c for posix, ps, cmd), which costs far less than naming the shell on every entry. `benchItems` in
 * src/engine/client.ts turns it into `engine.batch` items in the page.
 */
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";

type Dialect = "posix" | "ps" | "cmd";
const web = resolve(import.meta.dir, "..");
const repo = resolve(web, "..");
const TARGET = 3000;
const MAX_BYTES = 150 * 1024;
/** Commands longer than this are left out: they would crowd out many short ones for the size budget. */
const MAX_COMMAND = 400;

function tomlFiles(dir: string): string[] {
  return readdirSync(dir)
    .sort()
    .flatMap((name) => {
      const path = join(dir, name);
      return statSync(path).isDirectory() ? tomlFiles(path) : name.endsWith(".toml") ? [path] : [];
    });
}

export function benchCorpus() {
  const seen = new Set<string>();
  const picked: { cmd: string; dialect: Dialect }[] = [];
  const add = (cmd: unknown, dialect: Dialect) => {
    if (typeof cmd !== "string" || !cmd || cmd.length > MAX_COMMAND) return;
    const key = `${dialect}\u0000${cmd}`;
    if (seen.has(key)) return;
    seen.add(key);
    picked.push({ cmd, dialect });
  };
  const corpus = tomlFiles(join(repo, "tests/corpus")).flatMap((file) => {
    const crossPack = relative(repo, file).includes("cross_pack_fp");
    return ((Bun.TOML.parse(readFileSync(file, "utf8")) as { case?: { command?: unknown; dialects?: unknown }[] }).case ?? []).map((c) => ({
      command: c.command,
      dialects: crossPack && Array.isArray(c.dialects) ? (c.dialects as string[]) : undefined,
    }));
  });
  // Every corpus command as the shell it names, or as POSIX; then the same commands in the other two shells.
  for (const c of corpus) for (const d of c.dialects ?? ["posix"]) if (d === "posix" || d === "ps" || d === "cmd") add(c.command, d);
  for (const name of ["destructive_commands.yaml", "safe_commands.yaml", "edge_cases.yaml"])
    for (const line of readFileSync(join(repo, "tests/fixtures", name), "utf8").split("\n")) {
      const m = /^\s*- command:\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*')\s*$/.exec(line);
      if (m) add(m[1]!.startsWith('"') ? JSON.parse(m[1]!) : m[1]!.slice(1, -1).replaceAll("''", "'"), "posix");
    }
  for (const line of readFileSync(join(repo, "tests/fixtures/system_processes_corpus.tsv"), "utf8").split("\n")) {
    const m = /^(?:allow|deny)\t(.+)$/.exec(line);
    if (m) add(m[1], "posix");
  }
  for (const c of corpus) for (const d of ["ps", "cmd"] as const) add(c.command, d);
  for (const name of ["python_tempfile_provenance.json", "python_reflective_rmtree.json"])
    for (const x of JSON.parse(readFileSync(join(repo, "tests/fixtures", name), "utf8")) as { source?: unknown }[])
      if (typeof x.source === "string") add(`python3 - <<'EOF'\n${x.source}\nEOF`, "posix");

  // A fixed-seed shuffle (mulberry32), so the file is the same on every build.
  let seed = 0x5eed;
  const random = () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const chosen = picked.slice(0, TARGET);
  for (let i = chosen.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [chosen[i], chosen[j]] = [chosen[j]!, chosen[i]!];
  }

  const encode = (items: typeof chosen) =>
    JSON.stringify({
      source: "tests/corpus (every shell), tests/fixtures/*.yaml, system_processes_corpus.tsv, Python provenance fixtures as heredocs",
      count: items.length,
      dialects: items.map(({ dialect }) => CODE[dialect]).join(""),
      commands: items.map(({ cmd }) => cmd),
    });
  // Shrink from the end of the shuffled list until the file fits.
  let items = chosen;
  let json = encode(items);
  while (Buffer.byteLength(json) > MAX_BYTES && items.length > 1000) {
    items = items.slice(0, Math.max(1000, Math.floor(items.length * 0.95)));
    json = encode(items);
  }
  return { json, count: items.length };
}

/** The one-letter shell codes in bench.json; `benchItems` in engine/client.ts reads them back. */
const CODE: Record<Dialect, string> = { posix: "p", ps: "s", cmd: "c" };

if (import.meta.main) {
  const { json, count } = benchCorpus();
  writeFileSync(join(web, "data/bench.json"), json + "\n");
  console.log(`data/bench.json: ${count} commands, ${(Buffer.byteLength(json) / 1024).toFixed(1)} KB.`);
}
