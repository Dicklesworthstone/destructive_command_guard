import { agents, INSTALLER } from "../agents";
import { agentCommands, agentRuns, release, source } from "../data";
import { escape } from "../layout";
import { chapterClose, chapterOpen, copy, figure, icon, section, seg, spell, type Chapter } from "../parts";

const meta: Chapter = {
  id: "agents",
  number: "03",
  label: "Agents",
  short: "Agents",
  colour: "#6cb4ff",
  title: "One guard for *every agent* you run.",
  thesis:
    "Each coding agent has its own hook format, and they disagree about what a refusal looks like. Codex rejects fields it doesn’t know. Reasonix reads only the exit code. Hermes never blocks on an exit code at all. A hook that answers in the wrong shape gets ignored, and the command runs anyway. dcg works out which agent called it and answers in that agent’s format.",
  sections: [
    ["wire", "The same block in each format"],
    ["setup", "How it gets wired in"],
  ],
};

/** Pretty-print a JSON line when it is JSON; leave anything else alone. */
const pretty = (s: string) => {
  try {
    return JSON.stringify(JSON.parse(s), null, 2);
  } catch {
    return s;
  }
};
/** Escaped JSON with its keys marked, so the field names that differ between agents stand out. The bytes are unchanged. */
const keyed = (s: string) => escape(pretty(s)).replace(/^(\s*)(&quot;[\w-]+&quot;)(:)/gm, '$1<span class="jk">$2</span>$3');

export function agentView(id: string, which: "deny" | "allow") {
  const a = agents.find((x) => x.id === id)!;
  const r = agentRuns[id]![which];
  const channel =
    r.stdout === ""
      ? `<p class="wire-empty">${which === "allow" ? "Nothing on stdout. Silence means the command may run." : "Nothing on stdout."}</p>`
      : `<pre class="wire-pre"><code>${keyed(r.stdout)}</code></pre>`;
  const stderr = r.stderr && which === "deny" && a.id === "reasonix" ? `<p class="micro">stderr</p><pre class="wire-pre small"><code>${escape(r.stderr.split("\n").slice(0, 14).join("\n"))}${r.stderr.split("\n").length > 14 ? "\n…" : ""}</code></pre>` : "";
  return `<div class="wire-col"><p class="micro">${escape(a.name)} sends</p><p class="wire-argv"><code>${escape(r.argv)}</code>${a.env ? Object.entries(a.env).map(([k, v]) => ` <code class="env">${escape(k)}=${escape(v)}</code>`).join("") : ""}</p><pre class="wire-pre"><code>${a.raw ? escape(r.stdin) : keyed(r.stdin)}</code></pre></div>
<div class="wire-col"><p class="micro">dcg answers <span class="exit ${r.exit === 0 ? "" : "nz"}">exit ${r.exit}</span></p>${channel}${stderr}</div>`;
}

function wireFigure() {
  const list = agents
    .map(
      (a, i) =>
        `<li><button type="button" data-agent="${a.id}" aria-pressed="${i === 0}"><b>${escape(a.name)}</b><span>${escape(a.protocol)}</span></button></li>`,
    )
    .join("");
  const first = agents[0]!;
  // A command to run is shown as code; an agent the installer sets up on its own gets a plain sentence instead.
  const setup = (install: string) =>
    install === INSTALLER ? `${icon("down")}<span>${escape(install)}</span>` : `${icon("terminal")}<code>${escape(install)}</code>`;
  const views: Record<string, { deny: string; allow: string; quirk: string; install: string; where: string; name: string }> = {};
  for (const a of agents)
    views[a.id] = { deny: agentView(a.id, "deny"), allow: agentView(a.id, "allow"), quirk: a.quirk, install: setup(a.install), where: a.where, name: a.name };
  return figure({
    name: "wire",
    todo: "Pick an agent. See the request it sends and the exact answer dcg gives it.",
    kind: "live",
    note: `Requests follow each agent’s documented hook format, the format dcg’s end-to-end suite uses for the ${spell(source.harnessAgents.length)} agents it covers. Answers are what release ${release.version} printed for the blocked command \`${agentCommands.deny}\` and the allowed command \`${agentCommands.allow}\`, unedited. Long answers scroll inside their box.`,
    data: views,
    body: `<div class="wire">
<ul class="agent-list" aria-label="Agents">${list}</ul>
<div class="wire-panel">
<div class="wire-head"><div><h4 data-w="name">${escape(first.name)}</h4><p class="wire-quirk" data-w="quirk">${escape(first.quirk)}</p></div>${seg("which", "Command", [["deny", "Blocked command"], ["allow", "Allowed command"]], "deny")}</div>
<p class="wire-setup"><span data-w="install">${views[first.id]!.install}</span><span>${icon("file")}<code data-w="where">${escape(first.where)}</code></span></p>
<div class="wire-cols" data-w="view">${views[first.id]!.deny}</div><p class="sr-only" data-w="said" aria-live="polite"></p>
</div></div>`,
  });
}

function setupFigure() {
  const steps: [string, string, string][] = [
    ["Install", "The installer downloads the binary for your platform and verifies its signature.", "dcg_install --easy-mode"],
    ["Detect", "It looks for each supported agent’s config directory or binary on the machine.", "~/.claude  ~/.codex  ~/.gemini  ~/.cursor …"],
    ["Register", "It adds dcg to each agent’s hook settings, keeps every other hook in place, and leaves malformed files untouched.", "dcg install --grok   # or add one later"],
    ["Check", "Doctor verifies every registration. `dcg setup` can also add a shell startup check that warns if Claude Code’s hook ever disappears.", "dcg doctor"],
  ];
  return figure({
    name: "setup",
    todo: "What happens when you install, in order.",
    body: `<ol class="setup-steps">${steps
      .map(([t, d, c], i) => `<li><span class="setup-n">${i + 1}</span><h4>${t}</h4><p>${copy(d)}</p><code>${escape(c)}</code></li>`)
      .join("")}</ol>`,
  });
}

function render() {
  return (
    chapterOpen(meta) +
    section({
      id: "wire",
      eyebrow: `${agents.length} agents, one binary`,
      title: "The same block, *in each agent’s format*.",
      kicker:
        `A hook that prints the wrong shape fails silently: the agent sees no refusal and runs the command. dcg’s release-blocking suite sends ${spell(source.harnessAgents.length)} agent request formats to the real binary and checks what comes back. The panel below shows recordings for all ${spell(agents.length)}.`,
      body: wireFigure(),
    }) +
    section({
      id: "setup",
      eyebrow: "Setup",
      title: "Installed once, *found by every agent*.",
      kicker:
        "You don’t configure agents one by one. The installer finds the ones on your machine and registers dcg with each. Agents released later can be added with `dcg install` and a flag.",
      body: setupFigure(),
    }) +
    chapterClose
  );
}

export const agentsChapter = { meta, render };
