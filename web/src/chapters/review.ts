import { release, samples } from "../data";
import type { ScanFinding, ScanResult } from "../engine/types";
import { scan } from "../engineAtBuild";
import { findingsHtml, hitsIn, ms, panelHtml, SCAN_ICON, tabHtml, totalsSaid, type Format } from "../figures/scan";
import { escape } from "../layout";
import { chapterClose, chapterOpen, copy, figure, icon, section, type Chapter, type IconName } from "../parts";

const meta: Chapter = {
  id: "review",
  number: "06",
  label: "Review",
  short: "Scan",
  colour: "#4fd1c5",
  title: "Catch it in review, *before any agent runs it*.",
  thesis:
    "The same rules run outside the hook. `dcg scan` reads Dockerfiles, CI workflows, Makefiles, package.json scripts, Terraform provisioners, Compose files and shell, PowerShell and batch scripts. It pulls out only the commands that will execute, skips comments and data, and runs as a pre-commit hook or a CI step.",
  sections: [
    ["scan", "Scan a repository"],
    ["elsewhere", "Other ways in"],
  ],
};

/* ---------- The live scan ---------- */
/**
 * Every format `dcg scan` reads (src/scan.rs, one extractor each). The first five are the files of the sample
 * repository, which `bun run record` scanned with the release binary. Each of the others is a file the reader can
 * add, written the way a real one is, with one command the engine must block (`blocks`) and, in most, a line that
 * only mentions danger, in a comment or a string, which it must leave alone. The build checks both.
 */
const FORMATS: (Format & { blocks?: string })[] = [
  { id: "dockerfile", label: "Dockerfile", reads: "`RUN` lines", path: "Dockerfile" },
  { id: "actions", label: "GitHub Actions", reads: "`run:` steps", path: ".github/workflows/deploy.yml" },
  { id: "make", label: "Makefile", reads: "recipe lines", path: "Makefile" },
  { id: "npm", label: "package.json", reads: "`scripts`", path: "package.json" },
  { id: "shell", label: "Shell script", reads: "commands, not comments", path: "scripts/notes.sh" },
  {
    id: "gitlab",
    label: "GitLab CI",
    reads: "`script:` lines",
    path: ".gitlab-ci.yml",
    blocks: "core.git:push-force-short",
    content: ["stages: [deploy]", "", "deploy:", "  stage: deploy", "  script:", '    - echo "Never git push -f by hand"', "    - git push -f origin HEAD:main"].join("\n"),
  },
  {
    id: "circleci",
    label: "CircleCI",
    reads: "`run:` steps",
    path: ".circleci/config.yml",
    blocks: "core.git:clean-force",
    content: ["version: 2.1", "jobs:", "  build:", "    docker:", "      - image: cimg/node:22.11", "    steps:", "      - checkout", "      # git clean -n only lists files", "      - run: git clean -ffdx"].join("\n"),
  },
  {
    id: "azure",
    label: "Azure Pipelines",
    reads: "`script:` steps",
    path: "azure-pipelines.yml",
    blocks: "core.git:reset-hard",
    content: ["trigger:", "  - main", "", "steps:", "  - script: npm ci && npm test", "  - script: git reset --hard origin/main", "    displayName: Sync to main"].join("\n"),
  },
  {
    id: "compose",
    label: "Docker Compose",
    reads: "`command:` and `entrypoint:`",
    path: "docker-compose.yml",
    blocks: "core.filesystem:rm-rf-root-home",
    content: ["services:", "  db:", "    image: postgres:17", "    environment:", '      NOTE: "never rm -rf the data volume"', "  reset:", "    image: alpine", "    command: rm -rf /var/lib/postgresql/data"].join("\n"),
  },
  {
    id: "terraform",
    label: "Terraform",
    reads: "`local-exec` and `remote-exec`",
    path: "main.tf",
    blocks: "system.disk:mkfs",
    content: ['resource "null_resource" "disk" {', "  # mkfs erases a volume, so it runs once", '  provisioner "remote-exec" {', '    inline = ["sudo mkfs.ext4 /dev/xvdf"]', "  }", "}"].join("\n"),
  },
  {
    id: "powershell",
    label: "PowerShell",
    reads: "commands, not comments",
    path: "scripts/deploy.ps1",
    blocks: "core.filesystem:powershell-remove-item-recursive",
    content: ["# rm -r -fo is Remove-Item -Recurse -Force", 'Write-Host "Deploying"', "rm -r -fo C:\\app"].join("\n"),
  },
  {
    id: "batch",
    label: "Batch file",
    reads: "commands, not `REM`",
    path: "scripts/clean.cmd",
    blocks: "core.git:stash-clear",
    content: ["@echo off", "REM git stash clear drops every stash", "echo Cleaning up", "git stash clear"].join("\n"),
  },
];

const where = (f: Pick<ScanFinding, "file" | "line" | "rule_id" | "extracted_command">) => `${f.file}:${f.line} ${f.rule_id} \`${f.extracted_command}\``;

/**
 * The sample repository, scanned by the engine at build time, and each file a reader can add, scanned alone. The
 * build stops if the engine's findings in the sample differ from the release's recorded `dcg scan`, or if an added
 * file does not produce exactly the one finding it was written for, so the figure never shows a finding the live
 * engine would not give.
 */
async function scanned() {
  const sample = Object.entries(samples.scan.files).map(([path, content]) => ({ path, content: content.replace(/\n$/, "") }));
  for (const f of sample)
    if (!FORMATS.some((x) => x.path === f.path && !x.content)) throw new Error(`The scan figure lists no format for the sample file ${f.path}.`);
  // The first scan in a fresh engine builds the scanner's own tables, and a busy build machine makes any one timing
  // noisy, so the time shown is the median of five warm scans: what a keystroke costs. The page's script replaces it
  // with its own, also from a warm scan.
  await scan(sample);
  const runs: ScanResult[] = [];
  for (let i = 0; i < 5; i++) runs.push(await scan(sample));
  const result = runs.sort((a, b) => a.elapsed_us - b.elapsed_us)[2]!;
  const recorded = samples.scan.findings.map(where);
  const engine = result.findings.map(where);
  if (recorded.join("\n") !== engine.join("\n"))
    throw new Error(
      `The engine's scan of the sample repository differs from release ${release.version}'s recorded \`dcg scan\`.\n  recorded: ${recorded.join("\n            ")}\n  engine:   ${engine.join("\n            ")}`,
    );
  const formats: Format[] = [];
  for (const { blocks, ...f } of FORMATS) {
    if (f.content === undefined) {
      formats.push(f);
      continue;
    }
    const r = await scan([{ path: f.path, content: f.content }]);
    const ok = r.summary.files_scanned === 1 && r.findings.length === 1 && r.findings[0]!.rule_id === blocks && r.findings[0]!.decision === "deny";
    if (!ok)
      throw new Error(
        `The scan figure's ${f.path} should give one finding, ${blocks}, but the engine gave ${r.findings.map(where).join(", ") || "none"} (${r.summary.files_scanned} file scanned).`,
      );
    formats.push({ ...f, found: r.findings });
  }
  return { sample, result, formats };
}
const { sample, result, formats } = await scanned();

function scanFigure() {
  const byPath = new Map(formats.map((f) => [f.path, f]));
  const indexOf = (path: string) => sample.findIndex((f) => f.path === path);
  const count = (path: string) => result.findings.filter((f) => f.file === `./${path}`).length;
  const tabs = sample.map((f, i) => tabHtml(i, f.path, byPath.get(f.path)!.id, count(f.path), i === 0)).join("");
  const panels = sample.map((f, i) => panelHtml(i, f.path, f.content, byPath.get(f.path)!, hitsIn(result.findings, f.path), i === 0)).join("");
  const adds = formats
    .filter((f) => f.content !== undefined)
    .map((f) => `<button type="button" data-add="${f.id}" title="Add ${escape(f.path)}">${SCAN_ICON.plus}${escape(f.label)}</button>`)
    .join("");
  // The editor is as tall as the longest file it can show, so changing tabs does not move what is below it.
  const rows = Math.max(...sample.map((f) => f.content.split("\n").length), ...formats.map((f) => (f.content ?? "").split("\n").length));
  const s = result.summary;
  return figure({
    name: "scan",
    todo: "Edit any file, or add one. dcg scans the whole repository again on every keystroke, in your browser.",
    kind: "live",
    data: { formats, findings: result.findings },
    body: `<div class="sc" style="--rows:${rows}">
<div class="sc-stats">
<p class="sc-stat"><b data-s="files">${s.files_scanned}</b><span>files read</span></p>
<p class="sc-stat"><b data-s="commands">${s.commands_extracted}</b><span>commands checked</span></p>
<p class="sc-stat deny"><b data-s="blocked">${s.decisions.deny}</b><span>blocked</span></p>
<p class="sc-stat fast"><b><span data-s="ms">${ms(result.elapsed_us)}</span><small>ms</small></b><span>per scan</span></p>
<p class="sc-live" data-status><span class="lamp-dot on" aria-hidden="true"></span><span>Scanned by dcg ${escape(release.version)} at build time</span></p>
</div>
<p class="sr-only" data-said aria-live="polite">${totalsSaid(s.decisions.deny, s.files_scanned)}</p>
<div class="sc-work">
<div class="sc-files"><div class="sc-head"><p class="micro">Repository</p><button type="button" class="sc-reset needs-js" data-reset disabled>${SCAN_ICON.redo}Reset</button></div><div class="sc-tabs" role="tablist" aria-label="Files">${tabs}</div></div>
<div class="sc-add needs-js" data-adds><p class="micro">Add a file</p><div class="sc-formats">${adds}</div></div>
<div class="sc-editor" data-editor>${panels}</div>
<div class="sc-out"><div class="sc-head"><p class="micro">Findings</p><span class="sc-count" data-s="count">${result.findings.length}</span></div><ul class="sc-list" data-list>${findingsHtml(result.findings, indexOf)}</ul></div>
</div>
</div>`,
  });
}

/* ---------- Other ways in ---------- */
function elsewhereFigure() {
  const items: [IconName, string, string, string][] = [
    ["scan", "Pre-commit hook", "Fails a commit that stages a destructive command.", "dcg scan install-pre-commit"],
    ["layers", "CI and code scanning", "Scans a pull request’s diff and reports SARIF.", "dcg scan --git-diff origin/main..HEAD --format sarif"],
    ["plug", "MCP server", "Agents call `check_command` before they act.", "dcg mcp-server"],
    ["gauge", "Rollout rehearsal", "Replays a command log against a new config.", "dcg simulate --file commands.log"],
    ["eye", "Allowlist suggestions", "Turns repeated blocks in history into allowlist entries.", "dcg suggest-allowlist"],
  ];
  return figure({
    name: "elsewhere",
    todo: "The same engine, outside the agent’s hook.",
    body: `<ul class="elsewhere">${items
      .map(([ic, t, d, c]) => `<li><span class="el-i">${icon(ic)}</span><h4>${escape(t)}</h4><p>${copy(d)}</p><div class="el-cmd"><code>${escape(c)}</code></div></li>`)
      .join("")}</ul>`,
  });
}

function render() {
  return (
    chapterOpen(meta) +
    section({
      id: "scan",
      eyebrow: "dcg scan",
      title: "It knows which lines *will execute*.",
      kicker:
        "dcg reads Dockerfiles, CI workflows, Makefiles, package.json scripts, shell scripts, Compose files and Terraform, and judges only the lines that will execute. Comments, docs and echo strings don’t count.",
      body: scanFigure(),
    }) +
    section({
      id: "elsewhere",
      eyebrow: "Other ways in",
      title: "Use the rules *wherever commands appear*.",
      kicker: "The engine that guards your agent also guards commits, CI, MCP clients and config rollouts.",
      body: elsewhereFigure(),
    }) +
    chapterClose
  );
}

export const reviewChapter = { meta, render };
