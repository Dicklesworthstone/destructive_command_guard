/**
 * Records what a real dcg release says about every command, agent request and pack on the site.
 *
 *   bun run record                        # the dcg on PATH
 *   DCG_BIN=/path/to/dcg bun run record   # a specific binary
 *
 * The binary must be a clean release build: its embedded `Commit:` is exactly a tag `vX.Y.Z`, and its `Git SHA:` is
 * that tag's commit in this repository. Every call runs in an empty HOME with no user config, no history and no hook
 * self-repair; a machine-wide config may name extra pack files (they are switched off) but nothing else, or the run
 * stops. So the data describes a fresh install rather than this computer. Any recording that disagrees with the
 * corpus, any block that would not reach its agent, and any pasted check that exits wrongly stops the run before a
 * file is written.
 */
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { AGENT_ALLOW, AGENT_DENY, agents, type Agent } from "./agents";
import { customPack, examples } from "./corpus";
import { verifyCommand } from "./verify";

const root = resolve(import.meta.dir, "..");
const repo = resolve(root, "..");
const data = join(root, "data");
mkdirSync(data, { recursive: true });
const problems: string[] = [];

/* ---------- The binary ---------- */
const named = process.env.DCG_BIN;
const located = named ? (named.includes("/") ? resolve(named) : Bun.which(named)) : Bun.which("dcg");
if (!located || !existsSync(located)) throw new Error(`No dcg binary at ${named ?? "PATH"}. Install a release or set DCG_BIN.`);
const bin = realpathSync(located);
const versionText = run([bin, "--version"]).all;
const tag = versionText.match(/Commit:\s+(\S+)/)?.[1] ?? "";
const sha = versionText.match(/Git SHA:\s+([0-9a-f]{40})/)?.[1] ?? "";
if (!/^v\d+\.\d+\.\d+$/.test(tag)) throw new Error(`${bin} is not a clean release build (Commit: ${tag || "missing"}).`);
const tagSha = Bun.spawnSync(["git", "-C", repo, "rev-parse", `${tag}^{commit}`]).stdout.toString().trim();
if (tagSha !== sha) throw new Error(`${bin} reports ${tag} at ${sha}, but ${tag} is ${tagSha} here.`);
// When the tag was made, not when its commit was written.
const tagDate = Bun.spawnSync(["git", "-C", repo, "for-each-ref", "--format=%(creatordate:short)", `refs/tags/${tag}`]).stdout.toString().trim();
console.log(`Recording with ${bin}: dcg ${tag} (${sha.slice(0, 10)}), tagged ${tagDate}`);

/* ---------- This machine's dcg configuration must not color the data ---------- */
// The machine-wide layer (src/config.rs system_config_dir). Extra pack files are switched off below; anything else
// it could set (policy modes, disabled packs, allowlist entries, timeouts, trailers) would change the verdicts.
const systemDir = process.platform === "darwin" ? "/private/etc/dcg" : "/etc/dcg";
const systemConfig = join(systemDir, "config.toml");
if (existsSync(systemConfig)) {
  const parsed = Bun.TOML.parse(readFileSync(systemConfig, "utf8")) as Record<string, unknown>;
  const keys = Object.entries(parsed).flatMap(([k, v]) =>
    v && typeof v === "object" && !Array.isArray(v) ? Object.keys(v).map((s) => `${k}.${s}`) : [k],
  );
  const extra = keys.filter((k) => k !== "packs.custom_paths");
  if (extra.length) throw new Error(`${systemConfig} sets ${extra.join(", ")}, which changes what a fresh install does. Record elsewhere.`);
}
const systemAllowlist = join(systemDir, "allowlist.toml");
if (existsSync(systemAllowlist)) {
  const parsed = Bun.TOML.parse(readFileSync(systemAllowlist, "utf8")) as { allow?: unknown[] };
  if (parsed.allow?.length) throw new Error(`${systemAllowlist} grants ${parsed.allow.length} exceptions, which a fresh install does not have.`);
}

/* ---------- A fresh install, every time ---------- */
const sandbox = mkdtempSync(join(tmpdir(), "dcg-site-record-"));
const home = join(sandbox, "home");
const work = join(sandbox, "work");
const sandboxBin = join(sandbox, "bin");
for (const d of [home, work, sandboxBin, join(home, ".config"), join(home, ".local/state")]) mkdirSync(d, { recursive: true });
// `dcg` on PATH is exactly the binary under test, for the pasted checks.
symlinkSync(bin, join(sandboxBin, "dcg"));
const baseEnv: Record<string, string> = {
  PATH: `${sandboxBin}:/usr/bin:/bin:/usr/sbin:/sbin`,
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
const readJson = (s: string): Record<string, any> | undefined => {
  try {
    const v = JSON.parse(s);
    return v && typeof v === "object" ? v : undefined;
  } catch {
    return undefined;
  }
};

/** Packs on for a run: the shipped defaults plus what the example needs. Core is always on. */
const packEnv = (packs: string[] = []): Record<string, string> => (packs.length ? { DCG_PACKS: ["system.disk", ...packs].join(",") } : {});

/* ---------- The pack catalogue ---------- */
const catalogue = readJson(dcg(["packs", "--format", "json"]).stdout) as {
  packs: { id: string; name: string; category: string; description: string; enabled: boolean; safe_pattern_count: number; destructive_pattern_count: number }[];
};
if (!catalogue?.packs?.length) throw new Error("dcg packs --format json returned no packs.");
const defaults = catalogue.packs.filter((p) => p.enabled).map((p) => p.id).sort();
const expectedDefaults = ["core.filesystem", "core.git", "system.disk"];
if (defaults.join() !== expectedDefaults.join())
  throw new Error(`A fresh install should enable ${expectedDefaults.join(", ")}; this one enables ${defaults.join(", ")}.`);
const packs = catalogue.packs.map((p) => {
  const info = readJson(dcg(["pack", "info", p.id, "--json"]).stdout) as {
    keywords: string[];
    destructive_patterns: { name: string; severity: string; reason: string; explanation?: string }[];
    safe_patterns: { name: string }[];
  };
  if (!info?.destructive_patterns) throw new Error(`dcg pack info ${p.id} --json gave no rules.`);
  if (info.destructive_patterns.length !== p.destructive_pattern_count) problems.push(`${p.id}: pack info lists ${info.destructive_patterns.length} rules, packs says ${p.destructive_pattern_count}`);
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
  /** What was evaluated, so the build can tell when the corpus has moved on. */
  cmd: string;
  packs: string[];
  shell: string;
  dialect: string;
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
for (const x of examples) {
  const tool = x.shell === "powershell" ? "PowerShell" : "Bash";
  const dialect = x.dialect ?? (x.shell === "powershell" ? "ps" : "posix");
  const hook = dcg([], { stdin: JSON.stringify({ tool_name: tool, tool_input: { command: x.cmd } }), env: packEnv(x.packs) });
  const h = readJson(hook.stdout)?.hookSpecificOutput as
    | { permissionDecision?: string; ruleId?: string; packId?: string; severity?: string; permissionDecisionReason?: string; allowOnceCode?: string }
    | undefined;
  // Silence is an allow; a deny is a deny; anything else (an ask, an unreadable answer, a failed hook) is a problem.
  const decision: "deny" | "allow" | undefined = !hook.stdout.trim() ? "allow" : h?.permissionDecision === "deny" ? "deny" : undefined;
  if (hook.exit !== 0 || !decision) {
    problems.push(`${x.id}: the hook exited ${hook.exit} with ${hook.stdout.trim().slice(0, 140) || "no output"}`);
    continue;
  }
  const testRun = dcg(["test", "--stdin", "--format", "json", "--dialect", dialect, ...(x.packs?.length ? ["--with-packs", x.packs.join(",")] : [])], {
    stdin: x.cmd,
  });
  const test = readJson(testRun.stdout) as
    | { decision: string; rule_id?: string; pack_id?: string; severity?: string; reason?: string; explanation?: string; matched_span?: [number, number] }
    | undefined;
  if (!test) {
    problems.push(`${x.id}: dcg test gave no JSON (exit ${testRun.exit})`);
    continue;
  }
  if (decision !== x.expect) problems.push(`${x.id}: expected ${x.expect}, the hook said ${decision}: ${x.cmd}`);
  if (test.decision !== decision) problems.push(`${x.id}: the hook said ${decision} but dcg test said ${test.decision}`);
  const ruleId = h?.ruleId ?? test.rule_id;
  if (decision === "deny" && h?.ruleId && test.rule_id && h.ruleId !== test.rule_id)
    problems.push(`${x.id}: the hook matched ${h.ruleId}, dcg test matched ${test.rule_id}`);
  if (decision === "deny" && !ruleId) problems.push(`${x.id}: blocked without a rule id`);
  verdicts[x.id] = {
    cmd: x.cmd,
    packs: x.packs ?? [],
    shell: x.shell ?? "posix",
    dialect,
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
for (const x of examples.filter((e) => !e.packs && !e.shell && !e.dialect)) {
  const pasted = run(["/bin/bash", "-c", verifyCommand(x.cmd)], { env: baseEnv, cwd: work });
  const want = x.expect === "deny" ? 1 : 0;
  if (pasted.exit !== want) problems.push(`${x.id}: the pasted check exited ${pasted.exit}, expected ${want}: ${verifyCommand(x.cmd)}`);
}

/* ---------- What each agent receives ---------- */
interface AgentRun {
  stdin: string;
  argv: string;
  /** The variables set for this agent on top of the hermetic environment; the page shows them beside the argv. */
  env: Record<string, string>;
  stdout: string;
  stderr: string;
  exit: number;
}
/** What the host would conclude from dcg's answer: "deny", "allow", or a description of what went wrong. */
function hostReads(a: Agent, r: AgentRun): string {
  const j = r.stdout ? readJson(r.stdout) : undefined;
  const c = a.channel;
  if (c.kind === "exit") return r.exit === 2 && !r.stdout && r.stderr ? "deny" : r.exit === 0 && !r.stdout ? "allow" : `exit ${r.exit}`;
  if (c.kind === "robot") return r.exit === 1 && j?.decision === "deny" ? "deny" : r.exit === 0 && j?.decision === "allow" ? "allow" : `exit ${r.exit}`;
  if (r.exit !== 0) return `exit ${r.exit}, which this host treats as a hook failure`;
  if (!r.stdout) return a.explicitAllow ? "silence, which the plugin treats as no verdict" : "allow";
  if (!j) return "output that is not JSON";
  if (a.explicitAllow && j.dcg_verdict === "allow") return "allow";
  const value = c.kind === "hook" ? j.hookSpecificOutput?.permissionDecision : c.kind === "top" ? j.permissionDecision : j.decision;
  const denyWord = c.kind === "decision" ? c.deny : "deny";
  // Hermes reads either key, depending on its version; both must carry the block.
  if (value === denyWord && (denyWord !== "block" || j.action === "block")) return "deny";
  return `a decision of ${JSON.stringify(value)}`;
}
const agentRecords: Record<string, { deny: AgentRun; allow: AgentRun }> = {};
for (const a of agents) {
  const once = (cmd: string): AgentRun => {
    const stdin = a.request(cmd);
    const r = dcg(a.args ?? [], { stdin, env: a.env });
    return { stdin, argv: ["dcg", ...(a.args ?? [])].join(" "), env: a.env ?? {}, stdout: r.stdout.trim(), stderr: r.stderr.trim(), exit: r.exit };
  };
  const deny = once(AGENT_DENY);
  const allow = once(AGENT_ALLOW);
  const sawDeny = hostReads(a, deny);
  const sawAllow = hostReads(a, allow);
  if (sawDeny !== "deny") problems.push(`${a.name}: a block would read as ${sawDeny}`);
  if (sawAllow !== "allow") problems.push(`${a.name}: an allowed command would read as ${sawAllow}`);
  agentRecords[a.id] = { deny, allow };
}

/* ---------- Samples: explain, and scan over a small repository ---------- */
const explainRun = dcg(["explain", "--no-color", "--format", "pretty", "--dialect", "posix", "--", "git reset --hard HEAD~3"]);
const explain = explainRun.stdout.trim();
if (!explain.includes("core.git:reset-hard")) problems.push(`dcg explain did not name the rule (exit ${explainRun.exit})`);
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
const scanJsonRun = dcg(["scan", "--format", "json", "--paths", "."], { cwd: fixture });
const findings = readJson(scanJsonRun.stdout)?.findings as
  | { file: string; line: number; extractor_id: string; extracted_command: string; rule_id: string; reason: string; suggestion?: string }[]
  | undefined;
if (!Array.isArray(findings) || !findings.length) problems.push(`dcg scan --format json gave no findings (exit ${scanJsonRun.exit})`);
else
  for (const f of findings)
    if (!(f.file.replace(/^\.\//, "") in files) || !(f.line >= 1)) problems.push(`dcg scan reported an unexpected location: ${f.file}:${f.line}`);
if (scan.exit !== 1) problems.push(`dcg scan should exit 1 on blocking findings; it exited ${scan.exit}`);

/* ---------- The custom pack example: valid, and it does what the page says ---------- */
const packFile = join(sandbox, customPack.file);
writeFileSync(packFile, customPack.yaml);
const validate = dcg(["pack", "validate", packFile]);
if (validate.exit !== 0) problems.push(`The custom pack example does not validate: ${validate.all.slice(0, 300)}`);
if (/warning/i.test(validate.all)) problems.push(`The custom pack example validates with warnings: ${validate.all.slice(0, 300)}`);
const customRun = (command: string) => {
  const r = dcg([], { stdin: JSON.stringify({ tool_name: "Bash", tool_input: { command } }), env: { DCG_CUSTOM_PATHS: packFile } });
  return r.stdout.trim() ? (readJson(r.stdout)?.hookSpecificOutput?.ruleId as string | undefined) ?? "deny" : "allow";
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
/** Lines matching an extended regular expression in the tag's tree. git grep exits 1 when nothing matches. */
const countAt = (pattern: string, ...paths: string[]) => {
  const p = Bun.spawnSync(["git", "-C", repo, "grep", "-c", "-E", "-e", pattern, tag, "--", ...paths]);
  if (p.exitCode === 1) return 0;
  if (p.exitCode !== 0) throw new Error(`git grep ${pattern} failed: ${p.stderr.toString()}`);
  return p.stdout
    .toString()
    .trim()
    .split("\n")
    .reduce((n, line) => n + Number(line.slice(line.lastIndexOf(":") + 1)), 0);
};
const perf = git("show", `${tag}:src/perf.rs`);
const budgets = [...perf.matchAll(/pub const (\w+): Budget = Budget::(new|from_ms)\(([\s\S]*?)\);/g)].map(([, name, unit, body]) => {
  const [target, warning, panic] = [...body!.matchAll(/^\s*([\d_]+),/gm)].map((m) => Number(m[1]!.replaceAll("_", "")) * (unit === "from_ms" ? 1000 : 1));
  if (panic === undefined) throw new Error(`Could not read the ${name} budget from perf.rs`);
  return { name: name!, target: target!, warning: warning!, panic };
});
const constMs = (name: string) => Number(perf.match(new RegExp(`pub const ${name}: u64 = ([\\d_]+);`))?.[1]?.replaceAll("_", "") ?? NaN);
const source = {
  // Test attributes at the start of a line, so mentions in comments and docs are not counted.
  tests: countAt("^[[:space:]]*#\\[(tokio::)?test[](]", "src", "tests"),
  // Live cases in the corpus files, not commented-out ones or examples in its README.
  corpusCases: countAt("^\\[\\[case\\]\\][[:space:]]*$", "tests/corpus/*.toml"),
  // Targets cargo-fuzz can run: the ones registered in fuzz/Cargo.toml.
  fuzzTargets: (git("show", `${tag}:fuzz/Cargo.toml`).match(/^\[\[bin\]\]\s*$/gm) ?? []).length,
  commits: Number(git("rev-list", "--count", tag).trim()),
  releases: git("tag", "--merged", tag, "-l", "v*").trim().split("\n").filter(Boolean).length,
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
if (!(source.hookBudgetMs > 0) || budgets.length < 5 || source.tests < 1000 || source.corpusCases < 100 || source.fuzzTargets < 1 || source.harnessAgents.length < 5)
  throw new Error(`Implausible source facts: ${JSON.stringify(source)}`);
console.log(`  source at ${tag}: ${source.tests} tests, ${source.corpusCases} corpus cases, ${source.fuzzTargets} fuzz targets, ${source.commits} commits`);

if (problems.length) {
  console.error(problems.map((p) => "  ✗ " + p).join("\n"));
  throw new Error(`${problems.length} problems. Nothing was written.`);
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
  customPack: { yaml: customPack.yaml, validate: validate.all.replaceAll(packFile, customPack.file).trim(), deny: customDeny, allow: customAllow },
  scan: { files, output: scan.stdout.trim() || scan.stderr.trim(), exit: scan.exit, findings },
});
const denied = Object.values(verdicts).filter((v) => v.decision === "deny").length;
console.log(`  ${examples.length} examples (${denied} blocked), ${agents.length} agents, scan exit ${scan.exit}. Wrote data/.`);
