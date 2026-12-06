import { byId, tagged, type Tag } from "../corpus";
import { release, shown } from "../data";
import { escape } from "../layout";
import { chapterClose, chapterOpen, cmd, copy, figure, icon, section, seg, SEVERITY, verdict, type Chapter } from "../parts";

const meta: Chapter = {
  id: "precision",
  number: "02",
  label: "Precision",
  short: "Precision",
  colour: "#ff9a4d",
  title: "It reads commands *the way the shell does*.",
  thesis:
    "A list of forbidden strings fails in both directions. It misses `rm -r'f' ~`, which the shell runs as `rm -rf ~`, and it blocks `grep \"rm -rf\" notes.md`, which deletes nothing. dcg parses the command line first: quoting, wrappers, pipes, nested shells, heredocs and inline scripts. Then it judges only what will execute.",
  sections: [
    ["duel", "Against a substring filter"],
    ["code", "Code inside a command"],
    ["windows", "PowerShell and cmd.exe"],
  ],
};

/** The filter a careful person might write first. It is the starting point of the duel, not a straw man. */
export const NAIVE = String.raw`rm\s+-rf|git\s+reset\s+--hard|git\s+clean\s+-f|git\s+push\s+(-f|--force)|git\s+checkout\s+--\s`;

const groups: [tag: Tag, label: string][] = [
  ["disguised", "Spelled differently"],
  ["code", "Inside an interpreter"],
  ["mentioned", "Only mentioned"],
  ["safe", "Safe versions"],
];

function duelFigure() {
  const rows = groups.flatMap(([tag]) =>
    tagged(tag)
      .filter((x) => !x.packs && !x.shell)
      .map((x) => {
        const s = shown(x);
        return { group: tag, cmd: s.cmd, deny: s.decision === "deny", rule: s.ruleId ?? "", note: s.note ?? "", span: s.span ?? null };
      }),
  );
  const re = new RegExp(NAIVE);
  const naiveRight = rows.filter((r) => re.test(r.cmd) === r.deny).length;
  // The group a phone opens on (duel.ts and the .phone-start rules in home.css name it too).
  const phoneRows = rows.filter((r) => r.group === "disguised");
  const phoneRight = phoneRows.filter((r) => re.test(r.cmd) === r.deny).length;
  // The two score cards. The live set is the one duel.ts keeps up to date. The other holds the score of the phone's
  // opening group and is shown, in place of the live set, only while a phone shows that group before the script runs:
  // "17 of 36" and "9 of 15" wrap differently on a narrow phone, so the live numbers would change the figure's height
  // when the script takes over.
  const score = (right: number, total: number, live: boolean) =>
    `<div class="duel-score${live ? "" : " phone-score"}"><div class="score naive"><b${live ? ` data-score="naive"` : ""}>${right}</b><span>of <i${live ? " data-total" : ""}>${total}</i> right</span><small>Your filter</small><div class="meter" aria-hidden="true"><i${live ? ` data-meter="naive"` : ""} style="--p:${(right / total) * 100}%"></i></div></div><div class="score dcg"><b${live ? ` data-score="dcg"` : ""}>${total}</b><span>of <i${live ? " data-total" : ""}>${total}</i> right</span><small>dcg ${escape(release.version)}</small><div class="meter" aria-hidden="true"><i style="--p:100%"></i></div></div></div>`;
  const cell = (blocked: boolean, right: boolean) =>
    `${verdict(blocked ? "deny" : "allow", true)}<span class="judge ${right ? "right" : "wrong"}">${right ? icon("check") : icon("cross")}<span class="sr-only">${right ? "correct" : "wrong"}</span></span>`;
  const body = rows
    .map((r) => {
      const naive = re.test(r.cmd);
      return `<tr data-group="${r.group}"><td class="d-cmd"><code>${cmd(r.cmd, r.deny ? r.span ?? undefined : undefined)}</code>${r.note ? `<small>${escape(r.note)}</small>` : ""}</td><td class="d-naive" data-label="Your filter">${cell(naive, naive === r.deny)}</td><td class="d-dcg" data-label="dcg">${cell(r.deny, true)}${r.rule ? `<code class="rule">${escape(r.rule)}</code>` : ""}</td></tr>`;
    })
    .join("");
  return figure({
    name: "duel",
    todo: "Edit your filter and try to get every row right.",
    kind: "live",
    note: `The filter runs in your browser as a JavaScript regular expression. Each dcg verdict was recorded from release ${release.version}. A row counts as right when the verdict matches what the command does: block it if running it destroys something, allow it if not.`,
    data: { rows, naive: NAIVE },
    // "phone-start": on a phone the figure opens on one group, and CSS shows only that group's rows and score from
    // the first paint so the page does not change height when the script takes over.
    body: `<div class="duel phone-start">
<div class="duel-bar">${seg("group", "Which commands", [["all", "All"], ...groups.map(([t, l]): [string, string] => [t, l])], "all")}</div>
<div class="duel-filter"><label for="duel-re"><span>Your substring filter</span><small>A JavaScript regular expression. A match means blocked.</small></label><div class="duel-input"><input id="duel-re" type="text" spellcheck="false" autocomplete="off" autocapitalize="off" value="${escape(NAIVE)}" data-re><button type="button" class="btn sm ghost" data-reset>${icon("redo")}Reset</button></div><p class="duel-err" data-err role="alert" hidden></p></div>
<p class="sr-only" data-said aria-live="polite"></p>${score(naiveRight, rows.length, true)}${score(phoneRight, phoneRows.length, false)}
<div class="table-wrap" tabindex="0" role="region" aria-label="Verdicts for each command, scrollable" data-label="Verdicts for each command" data-scroller data-named><table class="duel-table"><thead><tr><th scope="col">Command</th><th scope="col">Your filter</th><th scope="col">dcg</th></tr></thead><tbody data-rows>${body}</tbody></table></div>
</div>`,
  });
}

function codeFigure() {
  const x = shown(byId.get("py-heredoc")!);
  const [head, ...rest] = x.cmd.split("\n");
  const bodyLines = rest.slice(0, -1);
  const end = rest.at(-1)!;
  const hit = bodyLines.findIndex((l) => l.includes("rmtree"));
  const step = (n: string, t: string, d: string, inner: string) =>
    `<li class="tier"><div class="tier-n">${n}</div><div class="tier-text"><h4>${escape(t)}</h4><p>${copy(d)}</p></div><div class="tier-show">${inner}</div></li>`;
  const tiers = [
    step(
      "1",
      "Notice",
      "A fast first pass over the whole command sees an interpreter reading a heredoc. Commands without one skip the next two steps.",
      `<pre class="cmdline"><code><mark class="soft">${escape(head!)}</mark>\n${escape(bodyLines.join("\n"))}\n${escape(end)}</code></pre>`,
    ),
    step(
      "2",
      "Extract",
      "The body between the markers is pulled out, with limits on its size and on the time spent.",
      `<pre class="cmdline"><code>${escape(bodyLines.join("\n"))}</code></pre>`,
    ),
    step(
      "3",
      "Parse",
      "A Python grammar turns the body into a syntax tree. The rules look for calls such as `shutil.rmtree`, `os.remove`, `os.system` and `subprocess.run`, then check what they are pointed at.",
      `<pre class="cmdline"><code>${bodyLines.map((l, i) => (i === hit ? `<mark>${escape(l)}</mark>` : escape(l))).join("\n")}</code></pre>`,
    ),
  ].join("");
  const more = ["py-system", "node-spawn", "ruby-rmrf", "perl-rmtree"].map((id) => shown(byId.get(id)!));
  return figure({
    name: "tiers",
    todo: "Follow one command through the three stages that handle embedded code.",
    kind: "recorded",
    body: `<ol class="tiers">${tiers}</ol>
<div class="tier-verdict">${verdict("deny")}<code class="rule">${escape(x.ruleId!)}</code><span class="sev ${x.severity}">${SEVERITY[x.severity!]}</span><span class="tier-reason">${escape(x.reason!)}</span></div>
<div class="langs"><p class="micro">Languages it parses</p><ul class="lang-list">${["Python", "JavaScript", "TypeScript", "Ruby", "PHP", "Go", "Bash and other shells"].map((l) => `<li>${l}</li>`).join("")}<li class="lang-heur">Perl, by pattern</li></ul></div>
<div class="code-more"><p class="micro">More one-liners, recorded</p><ul class="mini-verdicts">${more
      .map((m) => `<li><code>${cmd(m.cmd, m.span)}</code><span>${verdict("deny", true)}<code class="rule">${escape(m.ruleId!)}</code></span>${m.note ? `<small>${escape(m.note)}</small>` : ""}</li>`)
      .join("")}</ul></div>`,
  });
}

function windowsFigure() {
  const rows = tagged("windows").map(shown);
  return figure({
    name: "windows",
    todo: "Recorded verdicts for Windows shell commands, sent through each agent’s PowerShell or shell tool.",
    kind: "recorded",
    body: `<ul class="mini-verdicts wide">${rows
      .map(
        (r) =>
          `<li><span class="shell-tag">${r.shell === "powershell" ? "PowerShell" : r.dialect === "cmd" ? "cmd.exe" : "Shell"}</span><code>${escape(r.cmd)}</code><span>${verdict(r.decision, true)}${r.ruleId ? `<code class="rule">${escape(r.ruleId)}</code>` : ""}</span>${r.note ? `<small>${escape(r.note)}</small>` : ""}</li>`,
      )
      .join("")}</ul>`,
  });
}

function render() {
  return (
    chapterOpen(meta) +
    section({
      id: "duel",
      eyebrow: "A substring filter against dcg",
      title: "Try to write *a better filter*.",
      kicker:
        "A homemade guard is usually a list of dangerous strings. The left column runs one in your browser. The right column is what dcg did with the same commands. Edit the expression and see how many rows you can get right without breaking others.",
      body: duelFigure(),
    }) +
    section({
      id: "code",
      eyebrow: "Heredocs and inline scripts",
      title: "Code inside a command *gets parsed too*.",
      kicker:
        "When a command hands code to an interpreter, through `python3 -c`, `node -e`, a heredoc or a pipe, dcg pulls the code out and parses it with a real grammar for that language. A call that deletes a directory or runs `git reset --hard` is caught where a text search would see only a string.",
      body: codeFigure(),
    }) +
    section({
      id: "windows",
      eyebrow: "PowerShell and cmd.exe",
      title: "Windows shells *are covered too*.",
      kicker:
        "dcg ships a native Windows binary and reads PowerShell and cmd.exe syntax as well as POSIX shells. On Windows, and for any request that arrives from a PowerShell or cmd.exe tool, it also turns on the `windows.filesystem` and `windows.system` packs.",
      body: windowsFigure(),
    }) +
    chapterClose
  );
}

export const precisionChapter = { meta, render };
