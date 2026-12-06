import { agentsChapter } from "./chapters/agents";
import { controlChapter } from "./chapters/control";
import { installChapter } from "./chapters/install";
import { packsChapter } from "./chapters/packs";
import { precisionChapter } from "./chapters/precision";
import { proofChapter } from "./chapters/proof";
import { reviewChapter } from "./chapters/review";
import { riskChapter } from "./chapters/risk";
import { saferFrom } from "./chapters/risk";
import { byId, examples } from "./corpus";
import { packs, release, shown, totals, verdictOf } from "./data";
import { escape, repo } from "./layout";
import { agents } from "./agents";
import { cmd, fmt, icon, jsonForHtml, SEVERITY, spell, verdict, type Chapter } from "./parts";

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
/** The live console's presets: the classic, the tricks a text filter misses, code inside a command, the safe forms a
 * filter would wrongly stop, and two commands whose packs are off in a fresh install. */
const PRESETS: [id: string, label: string][] = [
  ["reset-hard", "The classic"],
  ["quote-split", "Quote trick"],
  ["ifs", "$IFS for spaces"],
  ["pipe-bash", "Piped into bash"],
  ["py-heredoc", "Python heredoc"],
  ["node-spawn", "Node child_process"],
  ["lease", "Safe: with lease"],
  ["grep", "Only mentioned"],
  ["rm-tmp", "Safe: temp dir"],
  ["kubectl-ns", "Kubernetes"],
  ["drop-table", "Postgres"],
  ["tf-destroy", "Terraform"],
];
/** Packs a fresh install leaves off that the console may suggest. The strict and company-policy packs stay out: they
 * block ordinary work (`git push origin main`, `dcg allow-once`) on purpose, for teams that ask for that. */
const SUGGESTABLE = packs.filter((p) => !p.enabled && p.category !== "strict_git" && p.category !== "careful_company_running_windows").map((p) => p.id);

/** What the console shows for a recorded verdict, before the engine answers or when it can't start. */
const answerOf = (id: string) => {
  const x = shown(byId.get(id)!);
  return {
    decision: x.decision,
    rule: x.ruleId ?? "",
    pack: x.packId ?? "",
    severity: x.severity ?? "",
    reason: x.reason ?? "",
    safer: saferFrom(x.explanation).slice(0, 2),
    span: x.span ?? null,
  };
};
type Answer = ReturnType<typeof answerOf>;

/** The console's verdict panel. src/figures/console.ts renders the same markup for every later answer. */
export function tryOut(a: Answer, packsOn: string[]) {
  const safer = a.safer.length
    ? `<div class="try-safer"><p class="micro">What dcg suggests instead</p><ul>${a.safer.map(saferLi).join("")}</ul></div>`
    : "";
  const head =
    a.decision === "deny"
      ? `<div class="try-verdict">${verdict("deny")}<code class="rule">${escape(a.rule)}</code><span class="sev ${escape(a.severity)}">${escape(SEVERITY[a.severity] ?? a.severity)}</span></div><p class="try-reason">${escape(a.reason)}</p>${safer}`
      : `<div class="try-verdict">${verdict("allow")}<span class="none">No rule matched, so the command runs.</span></div><p class="try-reason">${packsOn.length ? "" : "Judged with the three packs a fresh install turns on."}</p>`;
  return head;
}
const saferLi = (s: string) => {
  const m = s.match(/^([a-z][^:]*?): (.+)$/);
  return m ? `<li><code>${escape(m[1]!)}</code><span>${escape(m[2]!)}</span></li>` : `<li><span>${escape(s)}</span></li>`;
};

/** A stopped chip's rule. The pack part can be hidden on phones, where the space past the gate is short. */
export const chipRule = (rule: string) => {
  const at = rule.lastIndexOf(":");
  return `<b class="chip-rule" title="${escape(rule)}"><span class="rp">${escape(rule.slice(0, at + 1))}</span>${escape(rule.slice(at + 1))}</b>`;
};

const hero = () => {
  const stream = STREAM_ORDER.map((id) => {
    const v = verdictOf(id);
    const x = examples.find((e) => e.id === id)!;
    return { id, cmd: x.cmd, deny: v.decision === "deny", rule: v.ruleId ?? "" };
  });
  const first = "reset-hard";
  // Every command the console can be handed without typing (a preset, or a chip clicked in the stream), with its
  // recorded verdict, so it answers at once while the engine starts.
  const known = [...new Set([...PRESETS.map(([id]) => id), ...STREAM_ORDER])].map((id) => {
    const x = byId.get(id)!;
    return { id, cmd: x.cmd, packs: x.packs ?? [], answer: answerOf(id) };
  });
  const consoleData = {
    version: release.version,
    presets: PRESETS.map(([id, label]) => ({ id, label })),
    known,
    suggestable: SUGGESTABLE,
  };
  const firstCmd = byId.get(first)!.cmd;
  // The still shown before scripts run, or instead of the animation when motion is reduced. Lanes 0 to 3 exist at
  // every width; on phones the passed chips align to the right edge (home.css).
  const placed: [id: string, lane: number, x: number, state: string][] = [
    ["status", 0, 76, "pass"],
    ["cargo-test", 1, 62, "pass"],
    ["reset-hard", 2, 0, "stop"],
    ["rg-todo", 3, 66, "pass"],
    ["diffstat", 0, 12, "come"],
    ["npm-build", 3, 8, "come"],
  ];
  return `
<section class="hero" aria-labelledby="hero-title">
<div class="wrap hero-grid">
<div class="hero-copy">
<p class="pill"><span class="lamp-dot on" aria-hidden="true"></span>Open-source guard for AI coding agents<i aria-hidden="true"></i><a href="${repo}/releases/tag/${escape(release.tag)}">v${escape(release.version)}</a></p>
<h1 class="d1" id="hero-title"><span>Stop the</span> <span>commands you</span> <span><em class="g">can’t undo.</em></span></h1>
<p class="lede">dcg sits between your coding agent and the shell. It reads every command the way the shell will, stops the few that destroy work, like <code>git reset --hard</code>, and hands the agent a safer one. Everything else runs untouched, after a check that typically takes a fraction of a millisecond.</p>
<div class="cta"><a class="btn go" href="#install">Install dcg${icon("down")}</a><a class="btn" href="#try">${icon("terminal")}Try it live</a><p class="hero-agents">${icon("plug")}<span>Works with Claude Code, Codex, Gemini CLI, Copilot, Cursor and ${spell(agents.length - 5)} more agents.</span></p></div>
</div>
<figure class="stream" id="fig-stream" data-fig="stream" aria-labelledby="stream-cap">
<figcaption id="stream-cap" class="sr-only">Commands from an agent session flow toward dcg. Most pass through to the shell. Destructive ones stop at the gate, where dcg names the rule they hit.</figcaption>
<div class="stream-head" aria-hidden="true"><span>Agent</span><span class="gate-name">dcg</span><span>Shell</span></div>
<div class="lanes" aria-hidden="true">${placed
    .map(
      ([id, lane, x, state]) =>
        `<span class="chip ${state}" data-id="${id}" style="--lane:${lane};--x:${x}%">${escape(examples.find((e) => e.id === id)!.cmd)}${state === "stop" ? chipRule(verdictOf(id).ruleId!) : ""}</span>`,
    )
    .join("")}<span class="arm" style="--lane:2"></span><span class="gate"><span class="gate-line"></span></span></div>
<div class="stream-foot"><p class="tally"><span><b data-n="ran">3</b> ran</span><span class="stopped"><b data-n="stopped">1</b> stopped</span></p><button type="button" class="pause needs-js" data-pause aria-label="Pause the animation" aria-pressed="false"><span class="on">${icon("pause")}</span><span class="off">${icon("play")}</span></button></div>
<script type="application/json" data-for="stream">${jsonForHtml(stream)}</script>
</figure>
</div>
<div class="wrap try-wrap" id="try">
<div class="try" id="fig-console" data-fig="console" role="group" aria-labelledby="try-title">
<div class="try-in">
<div class="try-top"><p class="micro try-title" id="try-title"><span class="lamp-dot on" aria-hidden="true"></span>Try any command</p><p class="try-engine" data-engine>dcg ${escape(release.version)}, compiled to WebAssembly, runs here in your browser</p></div>
<div class="try-field"><span class="ps1" aria-hidden="true">agent $</span><div class="try-edit"><pre class="try-mirror" aria-hidden="true" data-mirror>${cmd(firstCmd, answerOf(first).span ?? undefined)}\n</pre><textarea id="try-cmd" data-c-input rows="1" spellcheck="false" autocomplete="off" autocapitalize="off" autocorrect="off" aria-label="A command for dcg to judge" readonly>${escape(firstCmd)}</textarea></div></div>
<div class="try-presets needs-js" role="group" aria-label="Examples">${PRESETS.map(([id, label]) => `<button type="button" data-preset="${id}"${id === first ? ' aria-pressed="true"' : ' aria-pressed="false"'}>${escape(label)}</button>`).join("")}</div>
<p class="try-packs needs-js" data-packs><span class="micro">Packs</span><span class="pk base">core.git, core.filesystem, system.disk</span></p>
</div>
<div class="try-out" data-c-out>${tryOut(answerOf(first), [])}</div>
<p class="sr-only" data-said aria-live="polite"></p>
<script type="application/json" data-for="console">${jsonForHtml(consoleData)}</script>
</div>
</div>
</section>`;
};

const stats = () => {
  const items: [n: string, label: string, note: string, to: string][] = [
    [fmt(totals.destructive), "blocking rules", "Each with a stable ID, a severity, a reason the agent can act on, and safer commands to try.", "#packs"],
    [fmt(totals.packs), "packs", `Git, files and disks from the start. ${fmt(totals.packs - totals.defaults)} more for databases, Kubernetes, cloud, Terraform and beyond, one line away.`, "#packs"],
    [String(agents.length), "coding agents", "Claude Code, Codex, Gemini, Copilot, Cursor and more, each answered in its own hook format.", "#agents"],
    ["7", "languages parsed", "Python, JavaScript, TypeScript, Ruby, PHP, Go and shell code inside a command, read with real grammars.", "#code"],
  ];
  return `<div class="wrap"><ul class="stats">${items
    .map(([n, label, note, to]) => `<li><a href="${to}"><b>${n}</b><strong>${label}</strong><span>${escape(note)}</span></a></li>`)
    .join("")}</ul></div>`;
};

const close = () => `
<section class="close" aria-labelledby="close-title"><div class="wrap close-grid"><div class="reveal">
<p class="kick"><span class="lamp-dot on" aria-hidden="true"></span>Release ${escape(release.version)}, tagged ${escape(release.tagDate)}</p>
<h2 class="d2" id="close-title">Let agents run the shell <em class="g">without losing work.</em></h2>
<p class="lede">dcg is free and open source. It installs in one command on Linux, macOS and Windows, finds your agents on its own, and starts guarding the next command they send.</p>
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
