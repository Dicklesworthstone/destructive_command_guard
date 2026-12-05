/** The recorded data, typed, plus what the build reads from the repository itself. */
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import agentsJson from "../data/agents.json";
import packsJson from "../data/packs.json";
import samplesJson from "../data/samples.json";
import verdictsJson from "../data/verdicts.json";
import { byId, examples, type Example } from "./corpus";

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
  stdout: string;
  stderr: string;
  exit: number;
}

export const release = verdictsJson.dcg as Release;
for (const file of [packsJson, agentsJson, samplesJson])
  if ((file.dcg as Release).sha !== release.sha) throw new Error("data/ mixes recordings from two releases. Run `bun run record`.");

const recorded = verdictsJson.examples as unknown as Record<string, Recorded>;
for (const x of examples) {
  const r = recorded[x.id];
  if (!r) throw new Error(`No recording for "${x.id}". Run \`bun run record\`.`);
  if (r.decision !== x.expect) throw new Error(`"${x.id}" is recorded as ${r.decision} but the corpus expects ${x.expect}.`);
}
for (const id of Object.keys(recorded)) if (!byId.has(id)) throw new Error(`data/verdicts.json has "${id}", which the corpus no longer has. Run \`bun run record\`.`);

export const verdictOf = (id: string) => recorded[id]!;
/** An example with its recording, ready for a page or a figure. */
export const shown = (x: Example) => ({ ...x, ...verdictOf(x.id) });
export type Shown = ReturnType<typeof shown>;

export const packs = packsJson.packs as Pack[];
export const packById = new Map(packs.map((p) => [p.id, p]));
export const agentRuns = agentsJson.agents as Record<string, { deny: AgentRun; allow: AgentRun }>;
export const agentCommands = { deny: agentsJson.deny, allow: agentsJson.allow };

export const samples = samplesJson as typeof samplesJson & {
  scan: { files: Record<string, string>; output: string; exit: number; findings: { file: string; line: number; extractor_id: string; extracted_command: string; rule_id: string; reason: string; suggestion?: string }[] };
};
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
