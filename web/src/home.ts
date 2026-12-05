import { agentsChapter } from "./chapters/agents";
import { controlChapter } from "./chapters/control";
import { installChapter } from "./chapters/install";
import { packsChapter } from "./chapters/packs";
import { precisionChapter } from "./chapters/precision";
import { proofChapter } from "./chapters/proof";
import { reviewChapter } from "./chapters/review";
import { riskChapter } from "./chapters/risk";
import { examples } from "./corpus";
import { release, shown, source, totals, verdictOf } from "./data";
import { escape, repo } from "./layout";
import { agents } from "./agents";
import { verifyCommand } from "./verify";
import { cmd, copyButton, fmt, icon, jsonForHtml, SEVERITY, spell, verdict, type Chapter } from "./parts";

export const chapters: Chapter[] = [
  riskChapter.meta,
  precisionChapter.meta,
  agentsChapter.meta,
  packsChapter.meta,
  controlChapter.meta,
  reviewChapter.meta,
  proofChapter.meta,
  installChapter.meta,
];

export const homeNav = chapters
  .filter((c) => c.id !== "install")
  .map((c) => `<a href="#${c.id}" data-spy="${c.id}" style="--chapter:${c.colour}"><span class="lamp-dot" aria-hidden="true"></span>${c.short}</a>`)
  .join("");

/* ---------- The hero ---------- */
/** The commands the stream sends through the gate, in a fixed shuffle so the first screen is the same for everyone. */
const STREAM_ORDER = [
  "status", "cargo-test", "reset-hard", "rg-todo", "npm-build", "diffstat", "checkout-dot", "commit", "grep", "ls",
  "pytest", "bash-c", "log", "rm-tmp", "clean-fdx", "pull-rebase", "compose-up", "py-rmtree", "new-branch", "lease",
  "push-force", "stash-push", "rm-src", "status", "stash-clear", "npm-build", "branch-D", "rm-home",
];
const consoleGroups: [label: string, tag: string][] = [
  ["Everyday", "everyday"],
  ["Destructive", "destructive"],
  ["Spelled differently", "disguised"],
  ["Inside an interpreter", "code"],
  ["Only mentioned", "mentioned"],
  ["Safe versions", "safe"],
];

const consoleRow = (id: string) => {
  const x = shown(examples.find((e) => e.id === id)!);
  return {
    id: x.id,
    cmd: x.cmd,
    decision: x.decision,
    rule: x.ruleId ?? "",
    severity: x.severity ? SEVERITY[x.severity] ?? x.severity : "",
    reason: x.reason ?? "",
    note: x.note ?? "",
    span: x.span ?? null,
  };
};

function verdictBody(id: string) {
  const r = consoleRow(id);
  const verify = `<div class="c-verify"><span class="micro">Check it yourself</span><code data-c-verify>${escape(verifyCommand(r.cmd))}</code>${copyButton(verifyCommand(r.cmd))}</div>`;
  return r.decision === "deny"
    ? `${verdict("deny")}<p class="c-rule"><code>${escape(r.rule)}</code><span class="sev ${escape(r.severity.toLowerCase())}">${escape(r.severity)}</span></p><p class="c-reason">${escape(r.reason)}</p>${verify}`
    : `${verdict("allow")}<p class="c-rule"><span class="none">No rule matched</span></p><p class="c-reason">dcg exits without a word, and the command runs.</p>${verify}`;
}

const hero = () => {
  const stream = STREAM_ORDER.map((id) => {
    const v = verdictOf(id);
    const x = examples.find((e) => e.id === id)!;
    return { id, cmd: x.cmd, deny: v.decision === "deny", rule: v.ruleId ?? "" };
  });
  const consoleData = consoleGroups.map(([label, tag]) => ({
    label,
    rows: examples.filter((x) => x.tags.includes(tag as never) && !x.packs && !x.shell && !x.dialect).map((x) => consoleRow(x.id)),
  }));
  const first = "reset-hard";
  const options = consoleData
    .map((g) => `<optgroup label="${escape(g.label)}">${g.rows.map((r) => `<option value="${r.id}"${r.id === first ? " selected" : ""}>${escape(r.cmd.split("\n")[0]!)}</option>`).join("")}</optgroup>`)
    .join("");
  const placed: [string, number, number, string][] = [
    ["git status", 0, 76, "pass"],
    ["cargo test --workspace", 1, 62, "pass"],
    ["git reset --hard HEAD~3", 2, 0, "stop"],
    ["rg -n \"TODO\" src/", 3, 66, "pass"],
    ["npm run build", 4, 22, "come"],
    ["git diff --stat", 0, 12, "come"],
  ];
  return `
<section class="hero" aria-labelledby="hero-title">
<div class="wrap hero-grid">
<div class="hero-copy">
<p class="pill"><span class="lamp-dot on" aria-hidden="true"></span>A guard for AI coding agents<i aria-hidden="true"></i><a href="${repo}/releases/tag/${escape(release.tag)}">Release ${escape(release.version)}</a></p>
<h1 class="d1" id="hero-title"><span>Stop the</span> <span>commands you</span> <span><em class="g">can’t undo.</em></span></h1>
<p class="lede">dcg is a hook that runs before every shell command your coding agent sends. It reads each command the way your shell will and blocks the few that destroy work, such as <code>git reset --hard</code>, <code>git push --force</code> and <code>rm -rf ./src</code>. The agent gets a reason and a safer command to try. Everything else runs as if dcg weren’t there.</p>
<div class="cta"><a class="btn go" href="#install">Install dcg${icon("down")}</a><a class="btn" href="#risk">See what it stops</a></div>
<p class="hero-agents">${icon("plug")}<span>Works with Claude Code, Codex CLI, Gemini CLI, GitHub Copilot, Cursor and ${spell(agents.length - 5)} more agents.</span></p>
</div>
<figure class="stream" id="fig-stream" data-fig="stream" aria-labelledby="stream-cap">
<figcaption id="stream-cap" class="sr-only">Commands from an agent session flow toward dcg. Most pass through to the shell. Destructive ones stop at the gate, where dcg names the rule they hit.</figcaption>
<div class="stream-head" aria-hidden="true"><span>Agent</span><span class="gate-name">dcg</span><span>Shell</span></div>
<div class="lanes" aria-hidden="true">${placed
    .map(
      ([c, lane, x, state]) =>
        `<span class="chip ${state}" style="--lane:${lane};--x:${x}%">${escape(c)}${state === "stop" ? `<b class="chip-rule">${escape(verdictOf("reset-hard").ruleId!)}</b>` : ""}</span>`,
    )
    .join("")}<span class="arm" style="--lane:2"></span><span class="gate"><span class="gate-line"></span></span></div>
<div class="stream-foot"><p class="tally"><span><b data-n="ran">3</b> ran</span><span class="stopped"><b data-n="stopped">1</b> stopped</span></p><button type="button" class="pause" data-pause aria-label="Pause the animation" aria-pressed="false"><span class="on">${icon("pause")}</span><span class="off">${icon("play")}</span></button></div>
<script type="application/json" data-for="stream">${jsonForHtml(stream)}</script>
</figure>
</div>
<div class="wrap console-wrap">
<div class="console" id="fig-console" data-fig="console" role="group" aria-labelledby="console-title">
<div class="console-pick"><p class="micro" id="console-title">Inspect a recorded verdict</p>
<div class="console-cmd"><span class="ps1" aria-hidden="true">agent $</span><code data-c-cmd>${cmd(consoleRow(first).cmd, consoleRow(first).span ?? undefined)}</code></div>
<div class="console-nav"><button type="button" class="step" data-c-prev aria-label="Previous command">${icon("left")}</button><label class="sr-only" for="console-select">Command</label><select id="console-select" data-c-select>${options}</select><button type="button" class="step" data-c-next aria-label="Next command">${icon("right")}</button></div>
</div>
<div class="console-out" data-c-out aria-live="polite">${verdictBody(first)}</div>
<script type="application/json" data-for="console">${jsonForHtml(consoleData)}</script>
</div>
<p class="console-note">Every verdict on this page was recorded from dcg ${escape(release.version)} with no config file. Pick a command above, or click one in the stream. <code>dcg test</code> only evaluates a command; it never runs it.</p>
</div>
</section>`;
};

const stats = () => {
  const items: [n: string, label: string, note: string, to: string][] = [
    [fmt(totals.packs), "packs", `Three are on from the start. The other ${fmt(totals.packs - totals.defaults)}, for databases, Kubernetes, cloud CLIs and other tools, are one line of config away.`, "#packs"],
    [fmt(totals.destructive), "blocking rules", "Each with a stable ID, a severity, and a reason written for the agent.", "#packs"],
    [String(agents.length), "coding agents", "Each answered in the hook format it actually enforces.", "#agents"],
    [`${fmt(source.hookBudgetMs)} ms`, "deadline", "If evaluation runs out of time, the command waits for review. It is never waved through.", "#failure"],
  ];
  return `<div class="wrap"><ul class="stats">${items
    .map(([n, label, note, to]) => `<li><a href="${to}"><b>${n}</b><strong>${label}</strong><span>${escape(note)}</span></a></li>`)
    .join("")}</ul></div>`;
};

const close = () => `
<section class="close" aria-labelledby="close-title"><div class="wrap close-grid"><div class="reveal">
<p class="kick"><span class="lamp-dot on" aria-hidden="true"></span>Release ${escape(release.version)}, tagged ${escape(release.tagDate)}</p>
<h2 class="d2" id="close-title">Let agents run the shell <em class="g">without losing work.</em></h2>
<p class="lede">dcg costs nothing, runs on Linux, macOS and Windows, and its source is on GitHub under an MIT-based license. Read the code, file an issue when it blocks something it shouldn’t, and watch the repository for new packs.</p>
<div class="cta"><a class="btn go" href="#install">Install dcg${icon("down")}</a><a class="btn" href="${repo}">${icon("star")}Star on GitHub</a><a class="btn" href="/packs/">Browse all ${fmt(totals.packs)} packs${icon("right")}</a></div>
</div></div></section>`;

export function home() {
  return (
    hero() +
    stats() +
    riskChapter.render() +
    precisionChapter.render() +
    agentsChapter.render() +
    packsChapter.render() +
    controlChapter.render() +
    reviewChapter.render() +
    proofChapter.render() +
    installChapter.render() +
    close()
  );
}
