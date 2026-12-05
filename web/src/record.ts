/**
 * Records what a real dcg release says about every command, agent request and pack on the site.
 *
 *   bun run record                        # the dcg on PATH
 *   DCG_BIN=/path/to/dcg bun run record   # a specific binary
 *
 * The binary must be a clean release build: its embedded `Commit:` is exactly a tag `vX.Y.Z`, and
 * its `Git SHA:` is that tag's commit in this repository. Every call runs in an empty HOME with no
 * config, no history, no hook self-repair and no machine-level custom packs, so the data describes
 * a fresh install rather than this computer. A verdict that differs from the corpus stops the run.
 */
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { AGENT_ALLOW, AGENT_DENY, agents } from "./agents";
import { customPack, examples } from "./corpus";
import { verifyCommand } from "./verify";

const root = resolve(import.meta.dir, "..");
const repo = resolve(root, "..");
const data = join(root, "data");
mkdirSync(data, { recursive: true });

/* ---------- The binary ---------- */
const bin = process.env.DCG_BIN ?? Bun.which("dcg");
if (!bin) throw new Error("No dcg on PATH. Install a release or set DCG_BIN.");
const versionText = run([bin, "--version"]).all;
const tag = versionText.match(/Commit:\s+(\S+)/)?.[1] ?? "";
const sha = versionText.match(/Git SHA:\s+([0-9a-f]{40})/)?.[1] ?? "";
if (!/^v\d+\.\d+\.\d+$/.test(tag)) throw new Error(`${bin} is not a clean release build (Commit: ${tag || "missing"}).`);
const tagSha = Bun.spawnSync(["git", "-C", repo, "rev-parse", `${tag}^{commit}`]).stdout.toString().trim();
if (tagSha !== sha) throw new Error(`${bin} reports ${tag} at ${sha}, but ${tag} is ${tagSha} here.`);
const tagDate = Bun.spawnSync(["git", "-C", repo, "log", "-1", "--format=%cs", tag]).stdout.toString().trim();
console.log(`Recording with ${bin}: dcg ${tag} (${sha.slice(0, 10)}), tagged ${tagDate}`);

/* ---------- A fresh install, every time ---------- */
const sandbox = mkdtempSync(join(tmpdir(), "dcg-site-record-"));
const home = join(sandbox, "home");
const work = join(sandbox, "work");
for (const d of [home, work, join(home, ".config"), join(home, ".local/state")]) mkdirSync(d, { recursive: true });
const baseEnv: Record<string, string> = {
  PATH: "/usr/bin:/bin:/usr/sbin:/sbin",
  HOME: home,
  USERPROFILE: home,
  XDG_CONFIG_HOME: join(home, ".config"),
  XDG_STATE_HOME: join(home, ".local/state"),
  TMPDIR: tmpdir(),
  // The machine-wide config layer may name extra pack files; a fresh install has none.
  DCG_CUSTOM_PATHS: "",
  DCG_SELF_HEAL_HOOK: "0",
  DCG_HISTORY_DISABLED: "1",
  NO_COLOR: "1",
};

interface Run {
  stdout: string;
  stderr: string;
  all: string;
  exit: number;
}
function run(argv: string[], o: { stdin?: string; env?: Record<string, string>; cwd?: string } = {}): Run {
  const p = Bun.spawnSync(argv, {
    stdin: o.stdin === undefined ? "ignore" : new TextEncoder().encode(o.stdin),
    env: o.env ?? { PATH: "/usr/bin:/bin" },
    cwd: o.cwd,
  });
  const stdout = p.stdout.toString();
  const stderr = p.stderr.toString();
  return { stdout, stderr, all: stdout + stderr, exit: p.exitCode ?? -1 };
}
const dcg = (args: string[], o: { stdin?: string; env?: Record<string, string>; cwd?: string } = {}) =>
  run([bin, ...args], { ...o, env: { ...baseEnv, ...o.env }, cwd: o.cwd ?? work });

/** Packs on for a run: the shipped defaults plus what the example needs. Core is always on. */
const packEnv = (packs: string[] = []): Record<string, string> => (packs.length ? { DCG_PACKS: ["system.disk", ...packs].join(",") } : {});

/* ---------- The pack catalogue ---------- */
const catalogue = JSON.parse(dcg(["packs", "--format", "json"]).stdout) as {
  packs: { id: string; name: string; category: string; description: string; enabled: boolean; safe_pattern_count: number; destructive_pattern_count: number }[];
};
const defaults = catalogue.packs.filter((p) => p.enabled).map((p) => p.id).sort();
const expectedDefaults = ["core.filesystem", "core.git", "system.disk"];
if (defaults.join() !== expectedDefaults.join())
  throw new Error(`A fresh install should enable ${expectedDefaults.join(", ")}; this one enables ${defaults.join(", ")}.`);
const packs = catalogue.packs.map((p) => {
  const info = JSON.parse(dcg(["pack", "info", p.id, "--json"]).stdout) as {
    keywords: string[];
    destructive_patterns: { name: string; severity: string; reason: string; explanation?: string }[];
    safe_patterns: { name: string }[];
  };
  return {
    id: p.id,
    name: p.name,
    category: p.category,
    description: p.description.trim(),
    enabled: p.enabled,
    safe: p.safe_pattern_count,
    destructive: p.destructive_pattern_count,
    keywords: info.keywords,
    rules: info.destructive_patterns.map((r) => ({
      name: r.name,
      severity: r.severity,
      reason: r.reason,
      explanation: r.explanation ?? "",
    })),
    safeNames: info.safe_patterns.map((s) => s.name),
  };
});
console.log(`  ${packs.length} packs, ${packs.reduce((n, p) => n + p.destructive, 0)} destructive and ${packs.reduce((n, p) => n + p.safe, 0)} safe patterns`);

/* ---------- Every example: the hook's answer, and the evaluator's detail ---------- */
interface Recorded {
  decision: "deny" | "allow";
  ruleId?: string;
  packId?: string;
  severity?: string;
  reason?: string;
  explanation?: string;
  span?: [number, number];
  /** What the agent reads back, for a deny. */
  agentText?: string;
  allowOnce?: string;
  /** The human panel on stderr. */
  panel?: string;
}
const verdicts: Record<string, Recorded> = {};
const problems: string[] = [];
for (const x of examples) {
  const tool = x.shell === "powershell" ? "PowerShell" : "Bash";
  const hook = dcg([], { stdin: JSON.stringify({ tool_name: tool, tool_input: { command: x.cmd } }), env: packEnv(x.packs) });
  const out = hook.stdout.trim() ? (JSON.parse(hook.stdout) as { hookSpecificOutput?: Record<string, unknown> }) : undefined;
  const h = out?.hookSpecificOutput as
    | { permissionDecision?: string; ruleId?: string; packId?: string; severity?: string; permissionDecisionReason?: string; allowOnceCode?: string }
    | undefined;
  const decision = h?.permissionDecision === "deny" ? "deny" : "allow";
  const test = JSON.parse(
    dcg(["test", "--stdin", "--format", "json", "--dialect", x.dialect ?? (x.shell === "powershell" ? "ps" : "posix"), ...(x.packs?.length ? ["--with-packs", x.packs.join(",")] : [])], {
      stdin: x.cmd,
    }).stdout,
  ) as { decision: string; rule_id?: string; pack_id?: string; severity?: string; reason?: string; explanation?: string; matched_span?: [number, number] };

  if (decision !== x.expect) problems.push(`${x.id}: expected ${x.expect}, the hook said ${decision}: ${x.cmd}`);
  if (test.decision !== decision) problems.push(`${x.id}: the hook said ${decision} but dcg test said ${test.decision}`);
  const ruleId = h?.ruleId ?? test.rule_id;
  if (decision === "deny" && h?.ruleId && test.rule_id && h.ruleId !== test.rule_id)
    problems.push(`${x.id}: the hook matched ${h.ruleId}, dcg test matched ${test.rule_id}`);
  verdicts[x.id] = {
    decision,
    ...(decision === "deny"
      ? {
          ruleId,
          packId: h?.packId ?? test.pack_id,
          severity: h?.severity ?? test.severity,
          reason: test.reason,
          explanation: test.explanation,
          span: test.matched_span,
          agentText: h?.permissionDecisionReason,
          allowOnce: h?.allowOnceCode,
          panel: hook.stderr.trim(),
        }
      : {}),
  };
}

/* ---------- The "check it yourself" commands work as pasted ---------- */
const binDir = bin.slice(0, bin.lastIndexOf("/"));
for (const x of examples.filter((e) => !e.packs && !e.shell && !e.dialect)) {
  const pasted = run(["/bin/bash", "-c", verifyCommand(x.cmd)], { env: { ...baseEnv, PATH: `${binDir}:${baseEnv.PATH}` }, cwd: work });
  const want = x.expect === "deny" ? 1 : 0;
  if (pasted.exit !== want) problems.push(`${x.id}: the pasted check exited ${pasted.exit}, expected ${want}: ${verifyCommand(x.cmd)}`);
}

/* ---------- What each agent receives ---------- */
const agentRecords: Record<string, { deny: AgentRun; allow: AgentRun }> = {};
interface AgentRun {
  stdin: string;
  argv: string;
  stdout: string;
  stderr: string;
  exit: number;
}
for (const a of agents) {
  const once = (cmd: string): AgentRun => {
    const stdin = a.request(cmd);
    const r = dcg(a.args ?? [], { stdin, env: a.env });
    return { stdin, argv: ["dcg", ...(a.args ?? [])].join(" "), stdout: r.stdout.trim(), stderr: r.stderr.trim(), exit: r.exit };
  };
  const deny = once(AGENT_DENY);
  const allow = once(AGENT_ALLOW);
  // A deny must reach the agent on the channel it reads: stdout for JSON hosts, exit 2 for Reasonix.
  const blocked = a.id === "reasonix" ? deny.exit === 2 : a.raw ? deny.exit === 1 : /deny|block/.test(deny.stdout);
  if (!blocked) problems.push(`${a.name}: the deny did not reach the agent (exit ${deny.exit}): ${deny.stdout.slice(0, 120)}`);
  agentRecords[a.id] = { deny, allow };
}

/* ---------- Samples: explain, and scan over a small repository ---------- */
const explain = dcg(["explain", "--no-color", "--format", "pretty", "--dialect", "posix", "--", "git reset --hard HEAD~3"]).stdout.trim();
const fixture = join(sandbox, "repo");
const files: Record<string, string> = {
  "Dockerfile": "FROM node:22-slim\nWORKDIR /app\nCOPY . .\nRUN npm ci && npm run build\nRUN rm -rf /app/src\n",
  ".github/workflows/deploy.yml":
    "name: deploy\non: push\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm test\n      - run: git push --force origin HEAD:production\n",
  "Makefile": "build:\n\tcargo build --release\n\nreset:\n\tgit reset --hard origin/main\n\tgit clean -fdx\n",
  "package.json": JSON.stringify({ name: "api", scripts: { test: "vitest run", "db:reset": "rm -rf ./data && node seed.js" } }, null, 2) + "\n",
  "scripts/notes.sh": "#!/bin/sh\n# Never run rm -rf ~ here.\necho \"cleaning build output\"\nrm -rf /tmp/api-build\n",
};
for (const [path, text] of Object.entries(files)) {
  mkdirSync(join(fixture, path, ".."), { recursive: true });
  writeFileSync(join(fixture, path), text);
}
const scan = dcg(["scan", "--no-color", "--format", "pretty", "--paths", "."], { cwd: fixture });
const scanJson = JSON.parse(dcg(["scan", "--format", "json", "--paths", "."], { cwd: fixture }).stdout) as {
  findings?: { file: string; line: number; rule_id: string; extractor_id: string; severity: string }[];
};

/* ---------- The custom pack example: valid, and it does what the page says ---------- */
const packFile = join(sandbox, customPack.file);
writeFileSync(packFile, customPack.yaml);
const validate = dcg(["pack", "validate", packFile]);
if (validate.exit !== 0) problems.push(`The custom pack example does not validate: ${validate.all.slice(0, 300)}`);
const customRun = (command: string) => {
  const r = dcg([], { stdin: JSON.stringify({ tool_name: "Bash", tool_input: { command } }), env: { DCG_CUSTOM_PATHS: packFile } });
  return r.stdout.trim() ? (JSON.parse(r.stdout).hookSpecificOutput?.ruleId as string | undefined) ?? "deny" : "allow";
};
const customDeny = customRun(customPack.deny);
const customAllow = customRun(customPack.allow);
if (customDeny !== customPack.rule) problems.push(`The custom pack should block "${customPack.deny}" as ${customPack.rule}; got ${customDeny}`);
if (customAllow !== "allow") problems.push(`The custom pack should allow "${customPack.allow}"; got ${customAllow}`);

/* ---------- The release's own source: tests, corpus, fuzzing, budgets ---------- */
const git = (...args: string[]) => {
  const p = Bun.spawnSync(["git", "-C", repo, ...args]);
  if (p.exitCode !== 0) throw new Error(`git ${args.join(" ")} failed: ${p.stderr.toString()}`);
  return p.stdout.toString();
};
/** Sum of `git grep -c` over the tag's tree. */
const countAt = (fixed: string, ...paths: string[]) =>
  git("grep", "-c", "-F", "-e", fixed, tag, "--", ...paths)
    .trim()
    .split("\n")
    .reduce((n, line) => n + Number(line.slice(line.lastIndexOf(":") + 1)), 0);
const perf = git("show", `${tag}:src/perf.rs`);
const budgets = [...perf.matchAll(/pub const (\w+): Budget = Budget::(new|from_ms)\(([\s\S]*?)\);/g)].map(([, name, unit, body]) => {
  const [target, warning, panic] = [...body!.matchAll(/^\s*([\d_]+),/gm)].map((m) => Number(m[1]!.replaceAll("_", "")) * (unit === "from_ms" ? 1000 : 1));
  if (panic === undefined) throw new Error(`Could not read the ${name} budget from perf.rs`);
  return { name: name!, target: target!, warning: warning!, panic };
});
const constMs = (name: string) => Number(perf.match(new RegExp(`pub const ${name}: u64 = ([\\d_]+);`))?.[1]?.replaceAll("_", "") ?? NaN);
const source = {
  tests: countAt("#[test]", "src", "tests") + countAt("#[tokio::test", "src", "tests"),
  corpusCases: countAt("[[case]]", "tests/corpus"),
  fuzzTargets: git("ls-tree", "--name-only", `${tag}:fuzz/fuzz_targets`).trim().split("\n").filter((f) => f.endsWith(".rs")).length,
  commits: Number(git("rev-list", "--count", tag).trim()),
  releases: git("tag", "--merged", tag, "-l", "v*").trim().split("\n").filter(Boolean).length,
  rustFiles: git("ls-tree", "-r", "--name-only", tag, "--", "src")
    .trim()
    .split("\n")
    .filter((f) => f.endsWith(".rs")).length,
  // The binary and the library forbid unsafe code outside tests (tests use it for env::set_var).
  forbidUnsafe:
    /^#!\[forbid\(unsafe_code\)\]/m.test(git("show", `${tag}:src/main.rs`)) &&
    /^#!\[cfg_attr\(not\(test\), forbid\(unsafe_code\)\)\]/m.test(git("show", `${tag}:src/lib.rs`)),
  // The agent sections of the release-blocking protocol suite.
  harnessAgents: git("show", `${tag}:scripts/e2e_harness_matrix.sh`)
    .split("\n")
    .map((l) => l.match(/^\$JSON_OUTPUT \|\| echo "(.+)"$/)?.[1])
    .filter((s): s is string => !!s && !/^(dcg harness|Cross-cutting|Latency|All harness)/.test(s)),
  budgets,
  hookBudgetMs: constMs("HOOK_EVALUATION_BUDGET_MS"),
  presetBudgetMs: constMs("CAREFUL_COMPANY_HOOK_EVALUATION_BUDGET_MS"),
  minHookMs: constMs("MIN_HOOK_TIMEOUT_MS"),
};
if (!(source.hookBudgetMs > 0) || budgets.length < 5 || source.tests < 1000 || source.harnessAgents.length < 5) throw new Error(`Implausible source facts: ${JSON.stringify(source)}`);
console.log(`  source at ${tag}: ${source.tests} tests, ${source.corpusCases} corpus cases, ${source.fuzzTargets} fuzz targets, ${source.commits} commits`);

if (problems.length) {
  console.error(problems.map((p) => "  ✗ " + p).join("\n"));
  throw new Error(`${problems.length} recordings disagree with the corpus. Nothing was written.`);
}

/* ---------- Write ---------- */
const meta = { version: tag.slice(1), tag, sha, tagDate, recorded: new Date().toISOString().slice(0, 10) };
const write = (name: string, value: unknown) => writeFileSync(join(data, name), JSON.stringify(value, null, 1) + "\n");
write("verdicts.json", { dcg: meta, examples: verdicts });
write("packs.json", { dcg: meta, packs });
write("agents.json", { dcg: meta, deny: AGENT_DENY, allow: AGENT_ALLOW, agents: agentRecords });
write("samples.json", {
  dcg: meta,
  source,
  explain: { cmd: "git reset --hard HEAD~3", text: explain },
  customPack: { validate: validate.all.replaceAll(packFile, customPack.file).trim(), deny: customDeny, allow: customAllow },
  scan: { files, output: scan.stdout.trim() || scan.stderr.trim(), exit: scan.exit, findings: scanJson.findings ?? [] },
});
const denied = Object.values(verdicts).filter((v) => v.decision === "deny").length;
console.log(`  ${examples.length} examples (${denied} blocked), ${agents.length} agents, scan exit ${scan.exit}. Wrote data/.`);
