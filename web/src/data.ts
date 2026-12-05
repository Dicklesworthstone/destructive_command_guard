/** The recorded data, typed, plus what the build reads from the repository itself. */
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import agentsJson from "../data/agents.json";
import packsJson from "../data/packs.json";
import samplesJson from "../data/samples.json";
import verdictsJson from "../data/verdicts.json";
import { AGENT_ALLOW, AGENT_DENY, agents } from "./agents";
import { byId, customPack, examples, type Example } from "./corpus";

export const root = resolve(import.meta.dir, "..");
export const repoRoot = resolve(root, "..");

export interface Release {
  version: string;
  tag: string;
  sha: string;
  tagDate: string;
  recorded: string;
}
export interface Recorded {
  /** What was evaluated, checked against the corpus below. */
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
  agentText?: string;
  allowOnce?: string;
  panel?: string;
}
export interface Rule {
  name: string;
  severity: string;
  reason: string;
  explanation: string;
}
export interface Pack {
  id: string;
  name: string;
  category: string;
  description: string;
  enabled: boolean;
  safe: number;
  destructive: number;
  keywords: string[];
  rules: Rule[];
  safeNames: string[];
}
export interface AgentRun {
  stdin: string;
  argv: string;
  env: Record<string, string>;
  stdout: string;
  stderr: string;
  exit: number;
}

export const release = verdictsJson.dcg as Release;
for (const file of [packsJson, agentsJson, samplesJson])
  if ((file.dcg as Release).sha !== release.sha) throw new Error("data/ mixes recordings from two releases. Run `bun run record`.");

const stale = (what: string) => new Error(`${what} Run \`bun run record\`.`);
const recorded = verdictsJson.examples as unknown as Record<string, Recorded>;
for (const x of examples) {
  const r = recorded[x.id];
  if (!r) throw stale(`No recording for "${x.id}".`);
  // A recording is only good for the exact command, packs and shell it was made with.
  const dialect = x.dialect ?? (x.shell === "powershell" ? "ps" : "posix");
  if (r.cmd !== x.cmd || (r.packs ?? []).join() !== (x.packs ?? []).join() || r.shell !== (x.shell ?? "posix") || r.dialect !== dialect)
    throw stale(`The recording for "${x.id}" was made for a different command, pack set or shell.`);
  if (r.decision !== x.expect) throw new Error(`"${x.id}" is recorded as ${r.decision} but the corpus expects ${x.expect}.`);
}
for (const id of Object.keys(recorded)) if (!byId.has(id)) throw stale(`data/verdicts.json has "${id}", which the corpus no longer has.`);

/** What dcg did with an example. The fields describing what was evaluated are left out; they matched above. */
export const verdictOf = (id: string) => {
  const { cmd: _cmd, packs: _packs, shell: _shell, dialect: _dialect, ...verdict } = recorded[id]!;
  return verdict;
};
/** An example with its recording, ready for a page or a figure. */
export const shown = (x: Example) => ({ ...x, ...verdictOf(x.id) });
export type Shown = ReturnType<typeof shown>;

export const packs = packsJson.packs as Pack[];
export const packById = new Map(packs.map((p) => [p.id, p]));

export const agentRuns = agentsJson.agents as Record<string, { deny: AgentRun; allow: AgentRun }>;
export const agentCommands = { deny: agentsJson.deny, allow: agentsJson.allow };
if (agentCommands.deny !== AGENT_DENY || agentCommands.allow !== AGENT_ALLOW) throw stale("data/agents.json was recorded for other commands.");
for (const a of agents) {
  const r = agentRuns[a.id];
  if (!r) throw stale(`No recording for the ${a.name} agent.`);
  const sameEnv = (env: Record<string, string> | undefined) => JSON.stringify(env ?? {}) === JSON.stringify(a.env ?? {});
  if (
    r.deny.stdin !== a.request(AGENT_DENY) ||
    r.allow.stdin !== a.request(AGENT_ALLOW) ||
    [r.deny, r.allow].some((run) => run.argv !== ["dcg", ...(a.args ?? [])].join(" ") || !sameEnv(run.env))
  )
    throw stale(`The ${a.name} recording was made with a different request, argv or environment.`);
}
for (const id of Object.keys(agentRuns)) if (!agents.some((a) => a.id === id)) throw stale(`data/agents.json has "${id}", which agents.ts no longer has.`);

export const samples = samplesJson as typeof samplesJson & {
  scan: { files: Record<string, string>; output: string; exit: number; findings: { file: string; line: number; extractor_id: string; extracted_command: string; rule_id: string; reason: string; suggestion?: string }[] };
};
if (samples.customPack.yaml !== customPack.yaml) throw stale("The custom pack recording was made from different YAML.");
export const source = samples.source;

export const totals = {
  packs: packs.length,
  defaults: packs.filter((p) => p.enabled).length,
  destructive: packs.reduce((n, p) => n + p.destructive, 0),
  safe: packs.reduce((n, p) => n + p.safe, 0),
  categories: new Set(packs.map((p) => p.category.split(".")[0])).size,
};

/** The README's verified install recipe, byte for byte, so the site and the docs pin the same release. */
const readme = readFileSync(join(repoRoot, "README.md"), "utf8");
const recipeBlock = readme.match(/<!-- verified-release-install:begin -->\n```bash\n([\s\S]*?)```\n<!-- verified-release-install:end -->/);
if (!recipeBlock) throw new Error("README.md no longer has the verified-release-install block.");
export const recipe = {
  text: recipeBlock[1]!,
  tag: recipeBlock[1]!.match(/readonly dcg_tag='(v[\d.]+)'/)?.[1] ?? "",
  key: recipeBlock[1]!.match(/readonly dcg_key='([^']+)'/)?.[1] ?? "",
};
if (!recipe.tag || !recipe.key) throw new Error("Could not read the pinned tag and key from the README recipe.");
/** The minisign key ID the README names for current releases. */
export const keyId = readme.match(/Current releases use key ID\s+`([0-9A-F]{16})`/)?.[1] ?? "";
if (!keyId) throw new Error("Could not read the release key ID from README.md.");
