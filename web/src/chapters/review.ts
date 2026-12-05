import { release, samples } from "../data";
import { escape } from "../layout";
import { chapterClose, chapterOpen, copy, figure, icon, section, spell, type Chapter, type IconName } from "../parts";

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

function scanFigure() {
  const { files, findings } = samples.scan;
  const byFile = new Map<string, Map<number, (typeof findings)[number]>>();
  for (const f of findings) {
    const path = f.file.replace(/^\.\//, "");
    if (!byFile.has(path)) byFile.set(path, new Map());
    byFile.get(path)!.set(f.line, f);
  }
  const names = Object.keys(files);
  const tabs = names
    .map((name, i) => {
      const n = byFile.get(name)?.size ?? 0;
      return `<button type="button" role="tab" id="scan-tab-${i}" aria-controls="scan-file-${i}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}">${icon("file")}${escape(name)}<span class="${n ? "n bad" : "n"}">${n}<span class="sr-only"> ${n === 1 ? "finding" : "findings"}</span></span></button>`;
    })
    .join("");
  const panels = names
    .map((name, i) => {
      const hits = byFile.get(name) ?? new Map();
      const lines = files[name]!.replace(/\n$/, "").split("\n");
      const body = lines
        .map((l, k) => {
          const hit = hits.get(k + 1);
          return `<span class="sl${hit ? " hit" : ""}"><i>${k + 1}</i>${escape(l) || " "}${hit ? `<b class="sl-rule">${escape(hit.rule_id)}</b>` : ""}</span>`;
        })
        .join("");
      // The one clean file is there to show what scan leaves alone; say what that is.
      const why = name === "scripts/notes.sh" ? " The comment is skipped and the path under <code>/tmp</code> is allowed." : "";
      const empty = hits.size ? "" : `<p class="scan-clean">${icon("check")}No findings.${why}</p>`;
      return `<div class="scan-file${i === 0 ? " on" : ""}" role="tabpanel" id="scan-file-${i}" aria-labelledby="scan-tab-${i}" tabindex="0"><pre class="scan-pre"><code>${body}</code></pre>${empty}</div>`;
    })
    .join("");
  const summary = samples.scan.output.split("\n").filter((l) => /^(Files|Commands extracted|Findings|Severities):/.test(l));
  return figure({
    name: "scan",
    todo: "Open each file in a small repository. Highlighted lines are what `dcg scan` reported.",
    kind: "recorded",
    mount: true,
    note: `Findings recorded from release ${release.version} running \`dcg scan --paths .\` over these ${spell(names.length)} files, which exited ${samples.scan.exit} because it found blocking commands.`,
    body: `<div class="scan"><div class="scan-tabs" role="tablist" aria-label="Files">${tabs}</div><div class="scan-files">${panels}</div><pre class="scan-sum"><code>${escape(summary.join("\n"))}</code></pre></div>`,
  });
}

function elsewhereFigure() {
  const items: [IconName, string, string, string][] = [
    ["scan", "Before a commit", "Install a pre-commit hook that scans staged files and fails the commit on a blocking finding.", "dcg scan install-pre-commit"],
    ["layers", "In CI", "Scan only what a pull request changed. SARIF output feeds GitHub code scanning and similar dashboards.", "dcg scan --git-diff origin/main..HEAD --format sarif"],
    ["plug", "As an MCP server", "Agents that speak MCP can ask before they act, with the tools `check_command`, `scan_file` and `explain_pattern`.", "dcg mcp-server"],
    ["gauge", "Before a rollout", "Replay a log of real commands against a new config to see what it would block before you turn it on.", "dcg simulate --file commands.log"],
    ["eye", "After the fact", "With history turned on, dcg keeps a redacted record of its decisions and can suggest allowlist entries from repeated blocks.", "dcg suggest-allowlist"],
  ];
  return figure({
    name: "elsewhere",
    todo: "The same engine, used outside the agent’s hook.",
    body: `<ul class="elsewhere">${items
      .map(([ic, t, d, c]) => `<li>${icon(ic, "el-i")}<div><h4>${escape(t)}</h4><p>${copy(d)}</p><code class="el-cmd">${escape(c)}</code></div></li>`)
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
        "A grep for `rm -rf` flags comments, docs and test fixtures. The scanner reads each file in its own format: the `RUN` lines of a Dockerfile, the `run:` steps of a workflow, the recipe lines of a Makefile, the `scripts` of package.json. Then it judges those commands with the same rules as the hook.",
      body: scanFigure(),
    }) +
    section({
      id: "elsewhere",
      eyebrow: "Other ways in",
      title: "Use the rules *wherever commands appear*.",
      kicker: "Commands reach a shell from more places than an agent’s tool call, and the same rules can check them at each one.",
      body: elsewhereFigure(),
    }) +
    chapterClose
  );
}

export const reviewChapter = { meta, render };
