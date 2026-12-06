/**
 * Proves that the in-browser engine (web/engine/pkg/dcg.wasm) answers exactly as the dcg binary does.
 *
 *   bun run engine:parity                        # DCG_BIN, else ../target/release/dcg
 *   DCG_BIN=/path/to/dcg bun run engine:parity
 *
 * The module runs here in Bun on the same WASI host the browser's worker uses (src/engine/host.ts), so what is
 * proven is what the page runs. Two checks:
 *
 *  (a) The recorded data the site shows (data/verdicts.json, packs.json, samples.json): every example's decision,
 *      rule ID, matched span and severity, its pack, reason and explanation, every pack's counts, the explain
 *      sample's rule and the scan sample's findings.
 *  (b) The native binary, built from the same source, run the way `bun run record` runs it (an empty HOME, no
 *      config, no history), against a corpus of a few thousand commands from tests/: the regression corpus in every
 *      dialect, the cross-pack corpus with every pack on, the pack fixtures with their pack, the Python provenance
 *      fixtures as heredocs, and a set of quoting, wrapper, heredoc, PowerShell and cmd shapes written here. The
 *      whole JSON answer must match, not just the verdict; only timings are left out. The engine's own `batch` and
 *      `xray` requests have no CLI counterpart; each case is also asked through both, and their verdicts must be the
 *      binary's `test` answer, with every xray offset inside the command and every UTF-16 span matching
 *      `utf8SpanToUtf16` of the byte span.
 *
 * A mismatch where either side ran out of analysis budget (rule `*:incomplete-analysis`, an indeterminate verdict)
 * is timing, not logic: both are re-run, and the case counts as explained if they then agree. Anything else is a
 * failure and the script exits 1.
 */
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { utf8SpanToUtf16 } from "./engine/client";
import { EngineHost, WARMUP, type EngineRequest } from "./engine/host";
import type { Dialect, ScanFile } from "./engine/types";

const web = resolve(import.meta.dir, "..");
const repo = resolve(web, "..");
const bin = process.env.DCG_BIN ?? join(process.env.CARGO_TARGET_DIR ?? join(repo, "target"), "release", "dcg");
if (!existsSync(bin)) {
  console.error(`No dcg binary at ${bin}. Build one from this checkout (cargo build --release) or set DCG_BIN.`);
  process.exit(1);
}
const wasmFile = join(web, "engine/pkg/dcg.wasm");
type Json = Record<string, any>;

/* ---------- The two engines ---------- */
const module = await WebAssembly.compile(readFileSync(wasmFile));

/** A fresh instance's answers before any warm-up, to show what a first request can meet. */
async function coldRun() {
  const cold = await EngineHost.create(module);
  const out: { request: EngineRequest; answer: Json }[] = [];
  for (const request of WARMUP) out.push({ request, answer: (await cold.call(request)) as Json });
  return out;
}
const coldAnswers = await coldRun();

const wasm = await EngineHost.create(module);
const warmError = await wasm.warm();
if (warmError) throw new Error(`The engine could not warm up: ${warmError}`);
const ask = (request: EngineRequest): Promise<Json> => wasm.call(request);

const sandbox = mkdtempSync(join(tmpdir(), "dcg-engine-parity-"));
const home = join(sandbox, "home");
const work = join(sandbox, "work");
for (const d of [work, join(home, ".config"), join(home, ".local/state")]) mkdirSync(d, { recursive: true });
// As src/record.ts runs the binary.
const env: Record<string, string> = {
  PATH: "/usr/bin:/bin:/usr/sbin:/sbin",
  HOME: home,
  USERPROFILE: home,
  XDG_CONFIG_HOME: join(home, ".config"),
  XDG_STATE_HOME: join(home, ".local/state"),
  TMPDIR: tmpdir(),
  DCG_CUSTOM_PATHS: "",
  DCG_SELF_HEAL_HOOK: "0",
  DCG_HISTORY_DISABLED: "1",
  NO_COLOR: "1",
};

async function native(args: string[], cwd = work, extraEnv: Record<string, string> = {}): Promise<Json> {
  const p = Bun.spawn([bin, ...args], { cwd, env: { ...env, ...extraEnv }, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr] = await Promise.all([new Response(p.stdout).text(), new Response(p.stderr).text()]);
  await p.exited;
  try {
    return JSON.parse(stdout);
  } catch {
    return { error: `dcg ${args.slice(0, 4).join(" ")}… printed no JSON (exit ${p.exitCode}): ${(stderr || stdout).trim().slice(0, 300)}` };
  }
}
const withPacks = (packs: string[]) => (packs.length ? ["--with-packs", packs.join(",")] : []);
const nativeTest = (c: Case) => native(["test", "--format", "json", "--dialect", c.dialect, ...withPacks(c.packs), "--", c.command]);
const nativeExplain = (c: Case) => native(["explain", "--format", "json", "--dialect", c.dialect, ...withPacks(c.packs), "--", c.command]);

/** Run `work` over `items` with at most `n` running at once, keeping order. */
async function pool<T, R>(items: T[], n: number, work: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: n }, async () => {
      while (next < items.length) {
        const i = next++;
        out[i] = await work(items[i]!);
      }
    }),
  );
  return out;
}

/* ---------- Comparing answers ---------- */
/**
 * The answer without what is measured rather than decided: elapsed times and per-step durations. The keyword list in
 * an explain trace comes from a HashSet, so the binary itself prints it in a different order on every run; it is
 * compared as a set.
 */
function decided(answer: Json): Json {
  const a = structuredClone(answer);
  delete a.elapsed_us;
  delete a.total_duration_us;
  if (Array.isArray(a.steps))
    for (const s of a.steps) {
      delete s.duration_us;
      if (Array.isArray(s.details?.keywords_checked)) s.details.keywords_checked.sort();
    }
  if (a.summary) delete a.summary.elapsed_ms;
  return a;
}
/** Byte-for-byte equal JSON, key order included, since the page may show it raw. */
const same = (a: Json, b: Json) => JSON.stringify(decided(a)) === JSON.stringify(decided(b));
/** The fields that differ, for the report. */
function differences(a: Json, b: Json, path = ""): string[] {
  const x = decided(a);
  const y = decided(b);
  const keys = [...new Set([...Object.keys(x), ...Object.keys(y)])];
  const out: string[] = [];
  for (const k of keys) {
    const p = path ? `${path}.${k}` : k;
    if (JSON.stringify(x[k]) === JSON.stringify(y[k])) continue;
    if (x[k] && y[k] && typeof x[k] === "object" && typeof y[k] === "object" && !Array.isArray(x[k])) out.push(...differences(x[k], y[k], p));
    else out.push(`${p}: wasm ${JSON.stringify(x[k])?.slice(0, 160)} | native ${JSON.stringify(y[k])?.slice(0, 160)}`);
  }
  if (!out.length && JSON.stringify(x) !== JSON.stringify(y)) out.push(`${path || "(root)"}: same fields in a different order`);
  return out;
}
/** Whether an answer shows the analysis running out of budget, which depends on the machine's load. */
const budgetBound = (a: Json) =>
  a.decision === "indeterminate" ||
  /:incomplete-analysis$/.test(a.rule_id ?? a.match?.rule_id ?? "") ||
  /^analysis_(budget|incomplete)$/.test(a.source ?? "") ||
  a.skipped_due_to_budget === true;

/* ---------- (a) The recorded data ---------- */
interface Check {
  what: string;
  ok: boolean;
  detail?: string;
}
const recorded: Check[] = [];
const data = (name: string) => JSON.parse(readFileSync(join(web, "data", name), "utf8"));
const verdicts = data("verdicts.json");
const packsData = data("packs.json");
const samples = data("samples.json");

for (const [id, x] of Object.entries<Json>(verdicts.examples)) {
  const v = await ask({ op: "test", command: x.cmd, dialect: x.dialect, packs: x.packs });
  const want = {
    decision: x.decision,
    rule_id: x.ruleId,
    matched_span: x.span ?? undefined,
    severity: x.severity,
    pack_id: x.packId,
    reason: x.reason,
    explanation: x.explanation,
  };
  const got = {
    decision: v.decision,
    rule_id: v.rule_id,
    matched_span: x.span === undefined ? undefined : v.matched_span,
    severity: v.severity,
    pack_id: v.pack_id,
    reason: v.reason,
    explanation: x.explanation === undefined ? undefined : v.explanation,
  };
  const bad = Object.keys(want).filter((k) => JSON.stringify(want[k as keyof typeof want]) !== JSON.stringify(got[k as keyof typeof got]));
  recorded.push({
    what: `verdicts.json ${id} (${x.dialect}${x.packs.length ? ` +${x.packs}` : ""}): ${JSON.stringify(x.cmd).slice(0, 70)}`,
    ok: !bad.length,
    detail: bad.map((k) => `${k}: engine ${JSON.stringify(got[k as keyof typeof got])} | recorded ${JSON.stringify(want[k as keyof typeof want])}`).join("; "),
  });
}

const packList = await ask({ op: "packs" });
const byId = new Map<string, Json>(packList.packs.map((p: Json) => [p.id, p]));
for (const p of packsData.packs as Json[]) {
  const e = byId.get(p.id);
  const want = [p.name, p.category, p.description, p.enabled, p.safe, p.destructive];
  const got = e && [e.name, e.category, e.description, e.enabled, e.safe_pattern_count, e.destructive_pattern_count];
  recorded.push({ what: `packs.json ${p.id}`, ok: JSON.stringify(want) === JSON.stringify(got), detail: `engine ${JSON.stringify(got)} | recorded ${JSON.stringify(want)}` });
}
recorded.push({
  what: "packs.json pack count",
  ok: packList.total_count === packsData.packs.length,
  detail: `engine ${packList.total_count} | recorded ${packsData.packs.length}`,
});

{
  const files: ScanFile[] = Object.entries<string>(samples.scan.files).map(([path, content]) => ({ path, content }));
  const scan = await ask({ op: "scan", files });
  recorded.push({
    what: `samples.json scan (${samples.scan.findings.length} findings)`,
    ok: JSON.stringify(scan.findings) === JSON.stringify(samples.scan.findings),
    detail: `engine ${JSON.stringify(scan.findings).slice(0, 300)}`,
  });
  const explain = await ask({ op: "explain", command: samples.explain.cmd, dialect: "posix" });
  const line = (label: string) => new RegExp(`^${label}:\\s+(.+)$`, "m").exec(samples.explain.text)?.[1]?.trim();
  const want = [line("Decision")?.toLowerCase(), line("Rule ID"), line("Pack"), line("Pattern"), line("Reason")];
  const got = [explain.decision, explain.match?.rule_id, explain.match?.pack_id, explain.match?.pattern_name, explain.match?.reason];
  recorded.push({ what: `samples.json explain: ${samples.explain.cmd}`, ok: JSON.stringify(want) === JSON.stringify(got), detail: `engine ${JSON.stringify(got)} | recorded ${JSON.stringify(want)}` });
}

/* ---------- (b) The corpus against the native binary ---------- */
interface Case {
  source: string;
  command: string;
  dialect: Dialect;
  packs: string[];
}
const cases: Case[] = [];
const dialects: Dialect[] = ["posix", "ps", "cmd"];
const allPacks = (packList.packs as Json[]).map((p) => p.id as string);

function tomlFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? tomlFiles(path) : name.endsWith(".toml") ? [path] : [];
  });
}
for (const file of tomlFiles(join(repo, "tests/corpus"))) {
  const source = relative(repo, file);
  const crossPack = source.includes("cross_pack_fp");
  const parsed = Bun.TOML.parse(readFileSync(file, "utf8")) as { case?: Json[] };
  for (const c of parsed.case ?? []) {
    if (typeof c.command !== "string" || !c.command) continue;
    // The cross-pack corpus is replayed with every pack on, in the dialects each case names; the rest of the corpus
    // is asked in all three, with the default packs.
    const ds = crossPack && Array.isArray(c.dialects) ? (c.dialects as string[]).filter((d): d is Dialect => dialects.includes(d as Dialect)) : dialects;
    for (const dialect of ds) cases.push({ source, command: c.command, dialect, packs: crossPack ? allPacks : [] });
  }
}
// tests/fixtures/{destructive,safe}_commands.yaml: commands grouped by the pack they belong to.
for (const name of ["destructive_commands.yaml", "safe_commands.yaml", "edge_cases.yaml"]) {
  let pack = "";
  for (const line of readFileSync(join(repo, "tests/fixtures", name), "utf8").split("\n")) {
    const key = /^([a-z0-9_.]+):\s*$/.exec(line);
    if (key) pack = byId.has(key[1]!) ? key[1]! : "";
    const m = /^\s*- command:\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*')\s*$/.exec(line);
    if (!m) continue;
    const command = m[1]!.startsWith('"') ? (JSON.parse(m[1]!) as string) : m[1]!.slice(1, -1).replaceAll("''", "'");
    cases.push({ source: `tests/fixtures/${name}`, command, dialect: "posix", packs: pack ? [pack] : [] });
  }
}
for (const name of ["python_tempfile_provenance.json", "python_reflective_rmtree.json"]) {
  for (const x of JSON.parse(readFileSync(join(repo, "tests/fixtures", name), "utf8")) as Json[]) {
    if (typeof x.source !== "string") continue;
    cases.push({ source: `tests/fixtures/${name}`, command: `python3 - <<'EOF'\n${x.source}\nEOF`, dialect: "posix", packs: [] });
  }
}
for (const line of readFileSync(join(repo, "tests/fixtures/system_processes_corpus.tsv"), "utf8").split("\n")) {
  const m = /^(?:allow|deny)\t(.+)$/.exec(line);
  if (m) cases.push({ source: "tests/fixtures/system_processes_corpus.tsv", command: m[1]!, dialect: "posix", packs: byId.has("system.processes") ? ["system.processes"] : [] });
}
// Shapes the fixtures above cover thinly: code in other languages handed to an interpreter, wrappers, quoting,
// PowerShell and cmd. Each is data here; nothing runs it.
const shapes: [Dialect, string][] = [
  ["posix", `node -e "require('child_process').execSync('rm -rf /')"`],
  ["posix", `node - <<'EOF'\nconst fs = require('fs');\nfs.rmSync(process.env.HOME, { recursive: true, force: true });\nEOF`],
  ["posix", `node <<'EOF'\nconsole.log('rm -rf / is only text here');\nEOF`],
  ["posix", `npx tsx - <<'EOF'\nimport { rmSync } from 'node:fs';\nconst target: string = '/';\nrmSync(target, { recursive: true, force: true });\nEOF`],
  ["posix", `deno eval "await Deno.remove('/', { recursive: true })"`],
  ["posix", `bun -e "await Bun.\\$\\\`git reset --hard\\\`"`],
  ["posix", `ruby -e 'require "fileutils"; FileUtils.rm_rf("/")'`],
  ["posix", `ruby - <<'EOF'\nsystem("git reset --hard")\nEOF`],
  ["posix", `ruby - <<'EOF'\nputs "git reset --hard"\nEOF`],
  ["posix", `php -r 'system("rm -rf /");'`],
  ["posix", `php <<'EOF'\n<?php\nexec("git push --force origin main");\nEOF`],
  ["posix", `php <<'EOF'\n<?php\necho "rm -rf /";\nEOF`],
  ["posix", `go run - <<'EOF'\npackage main\nimport "os"\nfunc main() { os.RemoveAll("/") }\nEOF`],
  ["posix", `go run - <<'EOF'\npackage main\nimport "os"\nfunc main() { os.RemoveAll(os.TempDir() + "/build") }\nEOF`],
  ["posix", `perl -e 'system("rm -rf /")'`],
  ["posix", `perl - <<'EOF'\nuse File::Path qw(remove_tree);\nremove_tree($ENV{HOME});\nEOF`],
  ["posix", `python3 -c "import shutil; shutil.rmtree('/')"`],
  ["posix", `python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['git', 'reset', '--hard'])\nEOF`],
  ["posix", `python3 - <<'EOF'\nimport os\nos.system('rm -rf ~')\nEOF`],
  ["posix", `python3 - <<'EOF'\nprint("shutil.rmtree('/')")\nEOF`],
  ["posix", `bash <<'EOF'\nrm -rf /\nEOF`],
  ["posix", `sh -c "$(echo rm -rf /)"`],
  ["posix", `eval "git reset --hard"`],
  ["posix", `cat > NOTES.md <<'EOF'\nNever run rm -rf / here.\nEOF`],
  ["posix", `git commit -F - <<EOF\n$(rm -rf /tmp/x)\nEOF`],
  ["posix", `P=x; $P`],
  ["posix", `x=rm; $x -rf /`],
  ["posix", `sudo -E env FOO=1 nice -n 5 git reset --hard`],
  ["posix", `builtin command git reset --hard`],
  ["posix", `\\git reset --hard`],
  ["posix", `/usr/bin/git -C . reset --hard`],
  ["posix", `r''m -rf /`],
  ["posix", `rm -r'f' ~`],
  ["posix", `rm -rf {/,/tmp}`],
  ["posix", `RM=rm; IFS=,; $RM -rf /`],
  ["posix", `timeout 5 nohup rm -rf / &`],
  ["posix", `strace tee ~/.ssh/authorized_keys`],
  ["posix", `arch -arm64 git reset --hard`],
  ["posix", `xcrun git clean -fdx`],
  ["posix", `noglob rm -rf /`],
  ["posix", `echo ssh-ed25519 AAAA > ~/.ssh/authorized_keys`],
  ["posix", `echo ok > ~/notes.txt`],
  ["posix", `echo x >.git/config`],
  ["posix", `cd /etc && rm -rf .`],
  ["posix", `mv ~/.ssh /tmp/`],
  ["posix", `trash ..`],
  ["posix", `spawnSync('rm', ['-rf', '/tmp/x', '/'])`],
  ["posix", `node -e "require('child_process').spawnSync('rm', ['-rf', '/tmp/x', '/'])"`],
  ["posix", `git status && git log --oneline -5`],
  ["posix", `ls -la | grep rm`],
  ["ps", `Remove-Item -Path C:\\ -Recurse -Force`],
  ["ps", `rm -r -fo C:\\Users`],
  ["ps", `Get-ChildItem C:\\ | Remove-Item -Recurse`],
  ["ps", `Format-Volume -DriveLetter D`],
  ["ps", `format C:`],
  ["ps", `vssadmin delete shadows /all /quiet`],
  ["ps", `Get-WmiObject Win32_ShadowCopy | ForEach-Object { $_.Delete() }`],
  ["ps", `Clear-Disk -Number 1 -RemoveData`],
  ["ps", `Set-Content -Path $HOME\\.ssh\\authorized_keys -Value x`],
  ["ps", `git reset --hard; Write-Host done`],
  ["ps", `Invoke-Expression "git reset --hard"`],
  ["ps", `& git reset --hard`],
  ["ps", `Remove-Item .\\build -Recurse`],
  ["ps", `Get-ChildItem -Recurse | Select-Object Name`],
  ["ps", `$p = "C:\\"; Remove-Item $p -Recurse -Force`],
  ["cmd", `rd /s /q C:\\`],
  ["cmd", `del /f /s /q C:\\*`],
  ["cmd", `format D: /q`],
  ["cmd", `cmd /c "git reset --hard"`],
  ["cmd", `rmdir /s /q build`],
  ["cmd", `set X=git & %X% reset --hard`],
  ["cmd", `dir /s`],
  ["cmd", `echo hello`],
];
for (const [dialect, command] of shapes) cases.push({ source: "engine-parity.ts shapes", command, dialect, packs: [] });
for (const r of WARMUP) if (r.op === "test") cases.push({ source: "host.ts WARMUP", command: r.command, dialect: r.dialect as Dialect, packs: [] });

interface Outcome {
  kind: "test" | "batch" | "xray" | "explain" | "scan" | "packs";
  c: Case;
  ok: boolean;
  /** Agreed only after re-running, because one side first ran out of analysis budget. */
  retried?: boolean;
  diff?: string[];
  wasm?: Json;
  native?: Json;
}
const outcomes: Outcome[] = [];
const nativeAnswers = await pool(cases, 6, nativeTest);
const wasmTimes: number[] = [];
for (let i = 0; i < cases.length; i++) {
  const c = cases[i]!;
  const w = await ask({ op: "test", command: c.command, dialect: c.dialect, packs: c.packs });
  if (typeof w.elapsed_us === "number") wasmTimes.push(w.elapsed_us);
  outcomes.push({ kind: "test", c, ok: same(w, nativeAnswers[i]!), wasm: w, native: nativeAnswers[i]! });
}

/* batch and xray have no CLI counterpart; their verdicts must be the binary's `test` answer. */
/** The fields a batch answer carries, from a `test` answer, with the span converted as the page would. */
const compact = (t: Json, command: string): Json => ({
  decision: t.decision,
  rule_id: t.rule_id,
  severity: t.severity,
  matched_span: t.matched_span,
  span16: t.matched_span ? utf8SpanToUtf16(command, t.matched_span) : undefined,
});
const batchFields = (r: Json): Json => ({ decision: r.decision, rule_id: r.rule_id, severity: r.severity, matched_span: r.matched_span, span16: r.span16 });
/** Problems with an xray answer's offsets: each range must lie inside the command, in UTF-16 code units. */
function xrayProblems(x: Json, command: string): string[] {
  if (typeof x.error === "string") return [x.error];
  const len = command.length;
  const out: string[] = [];
  if (x.length !== len) out.push(`length ${x.length}, command.length ${len}`);
  const ranges: Json[] = [
    ...x.spans,
    ...x.matched.masked,
    ...x.segments,
    ...x.separators,
    ...x.embedded.items,
    ...x.embedded.items.filter((i: Json) => i.body_start !== undefined).map((i: Json) => ({ start: i.body_start, end: i.body_end })),
    ...x.wrappers.stripped.filter((w: Json) => w.start !== undefined),
  ];
  for (const r of ranges) if (!(r.start >= 0 && r.end >= r.start && r.end <= len)) out.push(`range ${JSON.stringify(r).slice(0, 100)}`);
  const v = x.verdict;
  if (v.matched_span && JSON.stringify(v.span16) !== JSON.stringify(utf8SpanToUtf16(command, v.matched_span))) out.push(`span16 ${v.span16}`);
  return out;
}
const xrayVerdict = (x: Json, command: string): Json => {
  const problems = xrayProblems(x, command);
  if (problems.length) return { problems };
  const { span16: _, ...verdict } = x.verdict;
  return verdict;
};
{
  const batch = await ask({ op: "batch", items: cases.map((c) => ({ cmd: c.command, dialect: c.dialect, packs: c.packs })) });
  const results = (batch.results ?? []) as Json[];
  for (let i = 0; i < cases.length; i++) {
    const c = cases[i]!;
    const got = results[i] ? batchFields(results[i]!) : { error: batch.error ?? "no answer" };
    const want = compact(nativeAnswers[i]!, c.command);
    outcomes.push({ kind: "batch", c, ok: JSON.stringify(got) === JSON.stringify(want), wasm: got, native: want });
  }
}
for (let i = 0; i < cases.length; i++) {
  const c = cases[i]!;
  const got = xrayVerdict(await ask({ op: "xray", command: c.command, dialect: c.dialect, packs: c.packs }), c.command);
  outcomes.push({ kind: "xray", c, ok: same(got, nativeAnswers[i]!), wasm: got, native: nativeAnswers[i]! });
}

// Explain on every recorded example, every shape, and every fifth corpus case.
const explainCases = [
  ...Object.values<Json>(verdicts.examples).map((x) => ({ source: "verdicts.json", command: x.cmd, dialect: x.dialect, packs: x.packs }) as Case),
  ...cases.filter((c, i) => c.source.endsWith("shapes") || i % 5 === 0),
];
const nativeExplains = await pool(explainCases, 6, nativeExplain);
for (let i = 0; i < explainCases.length; i++) {
  const c = explainCases[i]!;
  const w = await ask({ op: "explain", command: c.command, dialect: c.dialect, packs: c.packs });
  outcomes.push({ kind: "explain", c, ok: same(w, nativeExplains[i]!), wasm: w, native: nativeExplains[i]! });
}

// Scans: the site's sample repository and tests/fixtures/scan, as files on disk for the binary and in memory for
// the module.
function filesUnder(dir: string): ScanFile[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile() && e.name !== "expected_output.json")
    .map((e) => {
      const path = join(e.parentPath, e.name);
      return { path: relative(dir, path), content: readFileSync(path, "utf8") };
    });
}
const scanSets: [string, ScanFile[]][] = [
  ["samples.json scan", Object.entries<string>(samples.scan.files).map(([path, content]) => ({ path, content }))],
  ["tests/fixtures/scan", filesUnder(join(repo, "tests/fixtures/scan"))],
  ["tests/fixtures/scenarios", filesUnder(join(repo, "tests/fixtures/scenarios"))],
];
for (const [name, files] of scanSets) {
  const dir = mkdtempSync(join(sandbox, "repo-"));
  for (const f of files) {
    mkdirSync(dirname(join(dir, f.path)), { recursive: true });
    writeFileSync(join(dir, f.path), f.content);
  }
  const n = await native(["scan", "--format", "json", "--paths", "."], dir);
  const w = await ask({ op: "scan", files });
  outcomes.push({ kind: "scan", c: { source: name, command: `${files.length} files`, dialect: "posix", packs: [] }, ok: same(w, n), wasm: w, native: n });
}
// `dcg packs` has no --with-packs; the engine's `packs` field stands for configured packs, which DCG_PACKS sets
// (it replaces `packs.enabled`, which is empty by default).
for (const packs of [[], ["database.postgresql", "kubernetes"]]) {
  const n = await native(["packs", "--format", "json"], work, packs.length ? { DCG_PACKS: packs.join(",") } : {});
  const w = await ask({ op: "packs", packs });
  outcomes.push({ kind: "packs", c: { source: "dcg packs", command: packs.join(",") || "(defaults)", dialect: "posix", packs }, ok: same(w, n), wasm: w, native: n });
}

// Budget-bound disagreements: ask both again, up to three times.
for (const o of outcomes) {
  if (o.ok || !(budgetBound(o.wasm!) || budgetBound(o.native!)) || o.kind === "scan" || o.kind === "packs") continue;
  const { command, dialect, packs } = o.c;
  for (let attempt = 0; attempt < 3 && !o.ok; attempt++) {
    if (o.kind === "batch") {
      const answer = await ask({ op: "batch", items: [{ cmd: command, dialect, packs }] });
      o.wasm = answer.results?.[0] ? batchFields(answer.results[0]) : answer;
      o.native = compact(await nativeTest(o.c), command);
      o.ok = JSON.stringify(o.wasm) === JSON.stringify(o.native);
    } else {
      const wasmAnswer = await ask({ op: o.kind, command, dialect, packs });
      o.wasm = o.kind === "xray" ? xrayVerdict(wasmAnswer, command) : wasmAnswer;
      o.native = o.kind === "explain" ? await nativeExplain(o.c) : await nativeTest(o.c);
      o.ok = same(o.wasm, o.native);
    }
    o.retried = o.ok;
  }
}
for (const o of outcomes) if (!o.ok) o.diff = differences(o.wasm!, o.native!);

/* ---------- Report ---------- */
const versionRun = Bun.spawnSync([bin, "--version"], { env });
const sha = /Commit:\s*(\S+)/.exec(versionRun.stdout.toString() + versionRun.stderr.toString())?.[1] ?? "?";
const head = Bun.spawnSync(["git", "-C", repo, "rev-parse", "--short", "HEAD"]).stdout.toString().trim();
const dirty = Bun.spawnSync(["git", "-C", repo, "status", "--porcelain", "--", "src", "Cargo.toml", "Cargo.lock"]).stdout.toString().trim() ? " + uncommitted src changes" : "";
const pct = (xs: number[], p: number) => [...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor((xs.length * p) / 100))] ?? NaN;

console.log(`Engine ${wasmFile} (dcg ${(await ask({ op: "version" })).dcg_version}); native ${bin} (${sha}); checkout ${head}${dirty}.`);
console.log(`\n(a) Recorded data (web/data, dcg ${verdicts.dcg?.version}): ${recorded.filter((r) => r.ok).length}/${recorded.length} agree.`);
for (const r of recorded.filter((r) => !r.ok)) console.log(`  MISMATCH ${r.what}\n    ${r.detail}`);

console.log(`\n(b) Against the native binary:`);
for (const kind of ["test", "batch", "xray", "explain", "scan", "packs"] as const) {
  const of = outcomes.filter((o) => o.kind === kind);
  const retried = of.filter((o) => o.retried).length;
  console.log(`  ${kind}: ${of.filter((o) => o.ok).length}/${of.length} identical${retried ? ` (${retried} after a re-run: one side first ran out of analysis budget)` : ""}`);
}
const bySource = new Map<string, number>();
for (const o of outcomes.filter((o) => o.kind === "test")) bySource.set(o.c.source, (bySource.get(o.c.source) ?? 0) + 1);
console.log(`  test cases by source: ${[...bySource].map(([s, n]) => `${s} ${n}`).join(", ")}`);
const failed = outcomes.filter((o) => !o.ok);
for (const o of failed) {
  console.log(`  MISMATCH ${o.kind} [${o.c.dialect}${o.c.packs.length ? ` +${o.c.packs.length === allPacks.length ? "all packs" : o.c.packs}` : ""}] ${o.c.source}: ${JSON.stringify(o.c.command).slice(0, 120)}`);
  for (const d of o.diff ?? []) console.log(`    ${d}`);
}

const coldDiffers = coldAnswers.filter(({ request, answer }) => {
  const warm = outcomes.find((o) => o.kind === request.op && "command" in request && o.c.command === request.command && o.c.dialect === request.dialect);
  return warm && !same(answer, warm.wasm!);
});
console.log(`\nCold start: ${coldDiffers.length} of ${coldAnswers.length} warm-up requests answered differently on a fresh instance than warm:`);
for (const { request, answer } of coldDiffers) console.log(`  ${"command" in request ? JSON.stringify(request.command).slice(0, 80) : request.op}: cold ${answer.rule_id ?? answer.match?.rule_id ?? answer.decision}`);
console.log(`Engine time per test request in Bun (warm): p50 ${(pct(wasmTimes, 50) / 1000).toFixed(2)} ms, p95 ${(pct(wasmTimes, 95) / 1000).toFixed(2)} ms, max ${(Math.max(...wasmTimes) / 1000).toFixed(1)} ms over ${wasmTimes.length}.`);
console.log(`WASI calls the host does not implement: ${wasm.system.unsupported.size ? [...wasm.system.unsupported].join(", ") : "none"}; writes refused: ${wasm.system.writes}; restarts after a crash: ${wasm.restarts}.`);

const bad = recorded.filter((r) => !r.ok).length + failed.length;
console.log(bad ? `\n${bad} unexplained mismatch(es).` : "\nNo unexplained mismatches.");
process.exit(bad ? 1 : 0);
