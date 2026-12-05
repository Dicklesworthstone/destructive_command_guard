import { agents } from "../agents";
import { keyId, release, source } from "../data";
import { escape, repo } from "../layout";
import { chapterClose, chapterOpen, copy, figure, fmt, icon, section, type Chapter } from "../parts";

const meta: Chapter = {
  id: "proof",
  number: "07",
  label: "Proof",
  short: "Proof",
  colour: "#cbd5e1",
  title: "A guard has to be right *every time*.",
  thesis: `dcg runs before every shell command your agents send, so a mistake in it costs either a lost afternoon or a blocked workflow. It is written in Rust${source.forbidUnsafe ? " with unsafe code forbidden" : ""}, and release ${release.version} ships with ${fmt(source.tests)} tests, a ${fmt(source.corpusCases)}-case regression corpus that includes known bypass attempts, and ${source.fuzzTargets} fuzz targets.`,
  sections: [
    ["numbers", "The test suite"],
    ["failure", "When it can’t finish"],
    ["budget", "Speed budgets"],
    ["releases", "Signed releases"],
    ["limits", "What it doesn’t do"],
  ],
};

function numbersFigure() {
  const items: [string, string, string][] = [
    [fmt(source.tests), "tests", "Unit and integration tests in the release source."],
    [fmt(source.corpusCases), "corpus cases", "Known dangerous commands, known safe ones, and spellings meant to slip past, each with the verdict it must get."],
    [String(source.fuzzTargets), "fuzz targets", "Parsers and evaluators fed generated input to find crashes and wrong answers."],
    [String(source.harnessAgents.length), "agent protocols checked per release", "A release-blocking suite sends each format’s real request to the release binary and checks the answer, the exit code and which stream it went to."],
    [fmt(source.commits), "commits", `In the repository’s history up to ${release.tag}.`],
    [String(source.releases), "tagged versions", "From the first release to this one."],
  ];
  return figure({
    name: "numbers",
    todo: `Counted from the ${release.tag} source when this site was built.`,
    body: `<ul class="numbers">${items.map(([n, l, d]) => `<li><b>${n}</b><strong>${l}</strong><span>${escape(d)}</span></li>`).join("")}</ul>`,
  });
}

function failureFigure() {
  const rows: [string, string, "closed" | "open" | "fallback"][] = [
    [`Evaluation runs past the ${fmt(source.hookBudgetMs)} ms deadline`, "The result is indeterminate. Agents that support review ask you; the rest block.", "closed"],
    ["The command is too large to analyze in full", "Treated the same way: review where possible, otherwise blocked.", "closed"],
    ["A rule’s regular expression fails partway", "Any block it already proved stands. Otherwise review or block, never a silent allow.", "closed"],
    ["Embedded code can’t be parsed in time", "A bounded fallback scan still checks for the dangerous calls. Strict mode blocks instead.", "fallback"],
    ["A plugin bridge starts dcg but gets no answer", "Blocked, with the reason shown, for OpenCode, Oh My Pi and Amp.", "closed"],
    ["The session runs without anyone watching", "When the agent reports a bypass-permissions mode, unverifiable commands are denied instead of asked about.", "closed"],
    ["The hook input itself is malformed JSON", "dcg still scans the raw text for a command and blocks it if it is destructive. If none is found, it allows by default; `fail_closed = true` blocks.", "open"],
  ];
  const tag = { closed: "Fails closed", fallback: "Falls back", open: "Configurable" };
  return figure({
    name: "failure",
    todo: "What happens in each case where dcg can’t reach a clean answer.",
    note: "From the bounded failure policy in the README. A slow evaluation never counts as proof that a command is safe.",
    body: `<div class="table-wrap"><table class="failure stack-sm"><thead><tr><th scope="col">When</th><th scope="col">What dcg does</th><th scope="col"><span class="sr-only">Posture</span></th></tr></thead><tbody>${rows
      .map(([w, d, t]) => `<tr><th scope="row">${escape(w)}</th><td>${copy(d)}</td><td class="posture-cell"><span class="posture ${t}">${tag[t]}</span></td></tr>`)
      .join("")}</tbody></table></div>`,
  });
}

const STAGES: Record<string, string> = {
  QUICK_REJECT: "Quick reject: no relevant keyword",
  HEREDOC_TRIGGER: "Check for embedded code",
  LANGUAGE_DETECT: "Detect the embedded language",
  FAST_PATH: "Safe command with a keyword",
  PATTERN_MATCH: "Full pattern evaluation",
  HEREDOC_EXTRACT: "Extract embedded code",
  FULL_HEREDOC_PIPELINE: "Parse and match embedded code",
};
const human = (us: number) => (us >= 1000 ? `${fmt(us / 1000)} ms` : `${us} µs`);

function budgetFigure() {
  const decades = 6; // 1 µs to 1 s
  const at = (us: number) => `${(Math.log10(Math.max(us, 1)) / decades) * 100}%`;
  const rows = [...source.budgets].sort((a, b) => a.target - b.target);
  const axis = [1, 10, 100, 1000, 10000, 100000, 1000000];
  return figure({
    name: "budget",
    todo: "Each stage of an evaluation has a target, a warning line and a hard ceiling. The scale is logarithmic.",
    note: `Budgets read from \`src/perf.rs\` at ${release.tag}. The per-stage numbers are design targets that benchmark runs report against. The ${fmt(source.hookBudgetMs)} ms deadline is enforced on every hook call, and a release-blocking test measures the hook’s cost against it.`,
    // The bars are drawing only; each row's name and numbers stay readable text, so the list is the accessible version.
    body: `<div class="budget">
<div class="budget-axis" aria-hidden="true">${axis.map((u) => `<span style="--at:${at(u)}">${human(u)}</span>`).join("")}</div>
<ul class="budget-rows" aria-label="Time budget per stage, log scale">${rows
      .map(
        (b) =>
          `<li><span class="b-name">${escape(STAGES[b.name] ?? b.name)}</span><span class="b-track" aria-hidden="true"><i class="b-ok" style="--w:${at(b.target)}"></i><i class="b-warn" style="--l:${at(b.target)};--w2:${at(b.warning)}"></i><i class="b-cap" style="--at:${at(b.panic)}"></i></span><span class="b-val">${human(b.target)}<small> target · ${human(b.panic)} ceiling</small></span></li>`,
      )
      .join("")}<li class="deadline"><span class="b-name">Hook deadline, then indeterminate</span><span class="b-track" aria-hidden="true"><i class="b-cap hard" style="--at:${at(source.hookBudgetMs * 1000)}"></i></span><span class="b-val">${fmt(source.hookBudgetMs)} ms<small> hard stop</small></span></li></ul>
<div class="budget-key" aria-hidden="true"><span><i class="k-ok"></i>Target</span><span><i class="k-warn"></i>Warning range</span><span><i class="k-cap"></i>Ceiling</span></div></div>`,
  });
}

function releasesFigure() {
  const platforms: [string, string][] = [
    ["Linux x86_64", "static, musl"],
    ["Linux ARM64", "glibc"],
    ["macOS Apple Silicon", ""],
    ["macOS Intel", ""],
    ["Windows x64", "native"],
    ["Windows ARM64", "native"],
  ];
  return figure({
    name: "releases",
    todo: "What you download, and how the installer checks it.",
    body: `<div class="rel"><ul class="platforms">${platforms.map(([p, n]) => `<li>${escape(p)}${n ? `<small>${n}</small>` : ""}</li>`).join("")}</ul>
<ol class="rel-checks"><li><b>SHA-256</b><span>Every archive has a checksum file next to it.</span></li><li><b>Minisign</b><span>Every archive and installer is signed with the project key <code>${escape(keyId)}</code>. The verified install recipe checks the installer’s signature and pinned hash before running a line of it.</span></li><li><b>Provenance</b><span>Each binary records the exact tag and commit it was built from. <code>dcg --version</code> prints them, and <code>dcg update</code> refuses to replace a local build that is ahead of the release.</span></li></ol></div>`,
  });
}

function limitsFigure() {
  const items: [string, string][] = [
    ["It isn’t a sandbox.", "dcg assumes an agent that means well and makes mistakes. Someone determined to get around a hook can. Treat it as a guard rail, not a security boundary."],
    ["It reads the command line, not the files a command runs.", "If an agent writes a script to disk and runs `./cleanup.sh`, dcg sees that call, not the script’s contents."],
    ["It sees shell commands only.", "Files an agent changes with its own editing tool never pass through a shell, so dcg never sees them."],
    ["It doesn’t replace backups.", "Keep committing and pushing. dcg stops the commands that destroy work; it can’t restore what was lost some other way."],
  ];
  return figure({
    name: "limits",
    todo: "Four things to know before you rely on it.",
    body: `<ul class="limits">${items.map(([t, d]) => `<li>${icon("warn")}<div><h4>${escape(t)}</h4><p>${copy(d)}</p></div></li>`).join("")}</ul>`,
  });
}

function render() {
  return (
    chapterOpen(meta) +
    section({ id: "numbers", eyebrow: "The test suite", title: "Tested like it sits *in front of your work*.", kicker: "Much of the suite is regression tests. When a command slips through, or gets blocked when it shouldn’t, the fix lands together with that command as a test, so the same mistake can’t return unnoticed.", body: numbersFigure() }) +
    section({ id: "failure", eyebrow: "When it can’t finish", title: "An unfinished check is *never a yes*.", kicker: "Evaluation can run out of time, hit a parser limit, or meet input it can’t read. dcg takes the safe side in every case but one: hook input it cannot parse at all is allowed by default, after a scan for destructive commands, and one setting changes that.", body: failureFigure() }) +
    section({ id: "budget", eyebrow: "Speed budgets", title: "Fast enough to *run on every command*.", kicker: "A guard that slows the agent down gets uninstalled. Most commands contain no keyword any enabled pack cares about, and those leave after a single scan of the text. Only commands that might matter reach the full evaluation.", body: budgetFigure() }) +
    section({ id: "releases", eyebrow: "Releases", title: "Signed binaries for *six platforms*.", kicker: "Native builds for Linux, macOS and Windows, on x86 and ARM, each published with a checksum and a signature.", body: releasesFigure() }) +
    section({ id: "limits", eyebrow: "Limits", title: "What dcg *doesn’t do*.", kicker: "These are the gaps, stated plainly, so you can plan around them.", body: limitsFigure() }) +
    chapterClose
  );
}

export const proofChapter = { meta, render, repo };
