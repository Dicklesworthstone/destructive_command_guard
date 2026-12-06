import { byId, incidents, replay } from "../corpus";
import { shown, verdictOf } from "../data";
import { escape } from "../layout";
import { chapterClose, chapterOpen, cmd, copy, figure, icon, section, SEVERITY, verdict, type Chapter, type IconName } from "../parts";

const meta: Chapter = {
  id: "risk",
  number: "01",
  label: "The risk",
  short: "Risk",
  colour: "#ff6b6b",
  title: "One command can erase *a day of work*.",
  thesis:
    "Coding agents run hundreds of shell commands in a session, and almost all of them are harmless. The dangerous ones look just as ordinary. An agent cleaning up after a failed pull types `git checkout -- .`, and every uncommitted change in the repository is gone. Git never stored those changes, so nothing can bring them back.",
  sections: [
    ["incidents", "Seven ordinary tasks"],
    ["replay", "What the agent sees"],
    ["postures", "Three ways to run an agent"],
  ],
};

/** The "Safer alternatives" a rule's explanation lists, if it lists any. */
export function saferFrom(explanation = ""): string[] {
  const m = explanation.match(/Safer alternatives?:\n((?:- .+\n?(?:  .+\n?)*)+)/);
  if (!m) return [];
  return m[1]!
    .split(/\n(?=- )/)
    .map((l) => l.replace(/^- /, "").replace(/\s*\n\s*/g, " ").trim())
    .filter(Boolean);
}

/** A list item that may start with a command: "git stash: Save changes" → command + text. */
const saferItem = (s: string) => {
  const m = s.match(/^([a-z][^:]*?): (.+)$/);
  return m ? `<li><code>${escape(m[1]!)}</code><span>${escape(m[2]!)}</span></li>` : `<li><span>${escape(s)}</span></li>`;
};

function incidentsFigure() {
  const tabs = incidents
    .map(
      (inc, i) =>
        `<button type="button" role="tab" id="inc-tab-${inc.id}" aria-controls="inc-${inc.id}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}"><span class="inc-n" aria-hidden="true">${String(i + 1).padStart(2, "0")}</span>${escape(inc.task)}</button>`,
    )
    .join("");
  const panels = incidents
    .map((inc, i) => {
      const x = shown(byId.get(inc.id)!);
      const safer = saferFrom(x.explanation);
      return `<div class="inc-panel${i === 0 ? " on" : ""}" role="tabpanel" id="inc-${inc.id}" aria-labelledby="inc-tab-${inc.id}" tabindex="0">
<p class="micro">The agent runs</p><pre class="cmdline"><code>${cmd(x.cmd, x.span)}</code></pre>${x.note ? `<p class="inc-note">${escape(x.note)}</p>` : ""}
<p class="micro">What it destroys</p><p class="inc-loss">${escape(inc.loss)}</p>
<div class="inc-verdict">${verdict("deny")}<code class="rule">${escape(x.ruleId!)}</code><span class="sev ${x.severity}">${SEVERITY[x.severity!]}</span>${x.packs ? `<span class="pack-need">with <code>${escape(x.packs.join(", "))}</code> on</span>` : ""}</div>
<p class="inc-reason">${escape(x.reason!)}</p>${safer.length ? `<p class="micro">What dcg suggests instead</p><ul class="safer">${safer.map(saferItem).join("")}</ul>` : ""}
</div>`;
    })
    .join("");
  return figure({
    name: "incidents",
    todo: "Pick a task. See the command an agent reaches for, what it would destroy, and what dcg does.",
    kind: "recorded",
    mount: true,
    body: `<div class="incidents"><div class="inc-list" role="tablist" aria-label="Tasks" aria-orientation="vertical">${tabs}</div><div class="inc-panels">${panels}</div></div>`,
  });
}

function replayFigure() {
  const steps = replay.map((s) => {
    const x = byId.get(s.id)!;
    const v = verdictOf(s.id);
    return {
      cmd: x.cmd,
      deny: v.decision === "deny",
      rule: v.ruleId ?? "",
      text: v.agentText ?? "",
      output: s.output ?? "",
      thought: s.thought ?? "",
    };
  });
  const transcript = steps
    .map(
      (s, i) => `<li class="t-step${s.deny ? " denied" : ""}" data-step="${i}">
<p class="t-cmd"><span class="ps1" aria-hidden="true">$</span><code>${escape(s.cmd)}</code><span class="t-badge">${s.deny ? `${icon("stop")}Blocked by dcg` : `${icon("check")}Ran`}</span></p>
${s.deny ? `<p class="t-out deny">${escape(s.rule)}: ${escape(firstLine(s.text, "Reason: "))}</p>` : s.output ? `<pre class="t-out">${escape(s.output)}</pre>` : ""}
${s.thought ? `<p class="t-thought"><span>Agent</span>${escape(s.thought)}</p>` : ""}</li>`,
    )
    .join("");
  const denied = steps.find((s) => s.deny)!;
  // The counter is printed with the text replay.ts opens on, so the controls wrap the same way before and after it
  // runs: written into an empty slot it pushed the controls onto a second line on phones, and the page below moved
  // 20px. With reduced motion the script opens on step 2, the same width in the monospaced counter.
  const at = `Step 1 of ${steps.length}`;
  return figure({
    name: "replay",
    todo: "Step through a session. The right side shows exactly what dcg sent back to the agent.",
    kind: "live",
    note: "A typical session. Every reply from dcg is the release binary’s actual output for that command.",
    data: steps,
    body: `<div class="replay"><div class="replay-term"><div class="term-bar" aria-hidden="true"><i></i><i></i><i></i><span>agent session</span></div><ol class="transcript" data-label="Agent session">${transcript}</ol><div class="replay-ctl needs-js"><button type="button" class="btn sm" data-back aria-label="Previous step">${icon("left")}</button><button type="button" class="btn sm go" data-next>Next step${icon("right")}</button><button type="button" class="btn sm ghost" data-restart aria-label="Start over">${icon("redo")}</button><span class="replay-at" data-at>${at}</span><p class="sr-only" data-said aria-live="polite"></p></div></div>
<div class="replay-reply"><p class="micro">What dcg sent back</p><div class="reply-box" data-reply><p class="reply-cmd deny"><code>${escape(denied.cmd)}</code></p><pre class="reply-text">${escape(denied.text)}</pre></div></div></div>`,
  });
}

const firstLine = (text: string, prefix: string) => text.split("\n").find((l) => l.startsWith(prefix))?.slice(prefix.length) ?? "";

function posturesFigure() {
  // Each setup answers the same five questions; the bad and good answers are marked, never by colour alone.
  type Cell = [text: string, tone?: "bad" | "good"];
  const qs = ["Who reads each command", "`git status`", "`git reset --hard`", "What it asks of you", "Runs unattended"];
  const cols: { name: string; sub: string; cls: string; icon: IconName; cells: Cell[] }[] = [
    {
      name: "Approve every command",
      sub: "The default prompt",
      cls: "slow",
      icon: "eye",
      cells: [["You, every time"], ["Waits for your click", "bad"], ["Looks like the 200 approvals before it", "bad"], ["Attention on every command", "bad"], ["No", "bad"]],
    },
    {
      name: "Skip all approvals",
      sub: "`--yolo`, `--dangerously-skip-permissions`",
      cls: "risky",
      icon: "warn",
      cells: [["Nobody", "bad"], ["Runs"], ["Runs, and the work is gone", "bad"], ["Nothing, until something is lost", "bad"], ["Yes"]],
    },
    {
      name: "With dcg",
      sub: "Fast and guarded",
      cls: "us",
      icon: "check",
      cells: [["dcg, before it runs", "good"], ["Runs", "good"], ["Stops with a reason and a safer command", "good"], ["Attention only when something would be destroyed", "good"], ["Yes", "good"]],
    },
  ];
  // The icons are hidden from assistive technology, so the judgement is also said in words.
  const mark = { bad: `${icon("cross")}<span class="sr-only">Drawback: </span>`, good: `${icon("check")}<span class="sr-only">Strength: </span>` };
  return figure({
    name: "postures",
    todo: "The same five questions, under each way of running an agent.",
    body: `<div class="pcards">${cols
      .map(
        (c) =>
          `<article class="pcard ${c.cls}"><header>${icon(c.icon)}<div><h4>${escape(c.name)}</h4><p>${copy(c.sub)}</p></div></header><dl>${c.cells
            .map(([t, tone], i) => `<div class="${tone ?? ""}"><dt>${copy(qs[i]!)}</dt><dd>${tone ? mark[tone] : ""}<span>${escape(t)}</span></dd></div>`)
            .join("")}</dl></article>`,
      )
      .join("")}</div>`,
  });
}

function render() {
  return (
    chapterOpen(meta) +
    section({
      id: "incidents",
      eyebrow: "Seven ordinary tasks",
      title: "Reasonable tasks, *irreversible commands*.",
      kicker:
        "None of these needs a malicious agent. Each command is the shortest path to the goal the agent was given, and each destroys something that has no backup.",
      body: incidentsFigure(),
    }) +
    section({
      id: "replay",
      eyebrow: "What the agent sees",
      title: "A block the agent can *act on*.",
      kicker:
        "A bare refusal leaves an agent guessing, and a guessing agent may try the same thing another way. dcg’s answer names the rule, explains what the command would destroy, offers a safer command, and tells the agent not to reword the command to get it past the guard. The agent can then reach its goal another way, such as stashing instead of discarding.",
      body: replayFigure(),
    }) +
    section({
      id: "postures",
      eyebrow: "Three ways to run an agent",
      title: "Ask about *the few commands* that matter.",
      kicker:
        "Approval prompts ask about every command. After the fiftieth `git status`, people stop reading them or switch them off. dcg lets routine commands run and stops only the ones that destroy work, which is when a person should be looking.",
      body: posturesFigure(),
    }) +
    chapterClose
  );
}

export const riskChapter = { meta, render };
