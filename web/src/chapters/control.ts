import { release, samples, verdictOf } from "../data";
import { escape } from "../layout";
import { chapterClose, chapterOpen, code, copy, figure, icon, section, type Chapter } from "../parts";

const meta: Chapter = {
  id: "control",
  number: "05",
  label: "Control",
  short: "Control",
  colour: "#b69cff",
  title: "You decide *the exceptions*.",
  thesis:
    "You can always let a blocked command through. Every denial carries a six-digit code that lets that exact command run once, in that directory, within 24 hours. Rules you trip on purpose go in an allowlist with a reason, an optional expiry and a path scope. Each rule has a stable ID, so the policy can be written down, reviewed and versioned.",
  sections: [
    ["anatomy", "Anatomy of a block"],
    ["exceptions", "Three kinds of exception"],
    ["policy", "Deny, ask, warn or log"],
    ["trust", "What a repository can change"],
  ],
};

const NOTES: [test: RegExp, label: string][] = [
  [/^\|\s+\^+/, "The part of the command that matched"],
  [/EXPLANATION:/, "What the command destroys, in plain words"],
  [/Safer alternatives:/, "Commands that reach the same goal without the loss"],
  [/Pack: /, "The pack, the rule and its severity"],
  [/\$ dcg explain/, "A full trace of how dcg decided"],
  [/\$ dcg allow-once/, "A code that lets this exact command run once"],
  [/\$ dcg allowlist add/, "Make a lasting exception, by rule ID"],
];

function anatomyFigure() {
  const v = verdictOf("reset-hard");
  let n = 0;
  const used: [number, string][] = [];
  const lines = v.panel!.split("\n").map((line) => {
    const hit = NOTES.find(([re], i) => re.test(line) && !used.some(([k]) => k === i + 1));
    if (!hit) return `<span class="ln">${escape(line) || " "}</span>`;
    const k = NOTES.indexOf(hit) + 1;
    used.push([k, hit[1]]);
    n++;
    return `<span class="ln hot" data-n="${k}"><i class="pin" aria-hidden="true">${k}</i>${escape(line)}</span>`;
  });
  if (used.length !== NOTES.length)
    throw new Error(`The recorded panel no longer has every annotated part (found ${used.length} of ${NOTES.length}). Update NOTES in control.ts.`);
  const legend = used
    .sort((a, b) => a[0] - b[0])
    // Focusable, so a keyboard or a tap can light a note's line as a pointer does (home.css).
    .map(([k, label]) => `<li data-n="${k}" tabindex="0"><i class="pin" aria-hidden="true">${k}</i>${escape(label)}</li>`)
    .join("");
  const explainLines = samples.explain.text.split("\n");
  return figure({
    name: "anatomy",
    todo: "Point at, tap or tab to a note to find it in the panel. This is what a person sees on the terminal when dcg blocks.",
    kind: "recorded",
    note: `Recorded from release ${release.version} for \`${samples.explain.cmd}\`. The agent receives the same facts as plain text, shown in [What the agent sees](#replay).`,
    body: `<div class="anatomy"><div class="anatomy-panel"><pre class="panel-pre"><code>${lines.join("\n")}</code></pre></div><ol class="anatomy-legend">${legend}</ol></div>
<details class="explain"><summary>${icon("eye")}What <code>dcg explain</code> prints for the same command</summary><pre class="panel-pre"><code>${escape(explainLines.join("\n"))}</code></pre></details>`,
  });
}

function exceptionsFigure() {
  const code6 = verdictOf("reset-hard").allowOnce;
  if (!code6) throw new Error("The reset-hard recording has no allow-once code. Run `bun run record`.");
  // An expiry that is still ahead of anyone reading about this release: the January after the year it was tagged.
  const expires = `${Number(release.tagDate.slice(0, 4)) + 1}-01-31T00:00:00Z`;
  const cards: [string, string, string, string][] = [
    [
      "Once",
      "For a command you meant to run. The code is tied to the exact command text and directory, is used up by the first run, and expires after 24 hours.",
      `dcg allow-once ${code6}`,
      "The denial tells the agent to ask you. The opt-in `careful_company_running_windows.guardrails` pack also stops agents from running `dcg allow-once` or `dcg allowlist add` themselves.",
    ],
    [
      "Always, with a reason",
      "For a rule your workflow trips on purpose. Entries name the rule, carry a reason, and can be limited to a repository and given an expiry.",
      `dcg allowlist add core.git:reset-hard \\\n  -r "CI resets its scratch clone" \\\n  --path "$PWD" --path "$PWD/**" \\\n  --expires ${expires}`,
      "Lists, validation and pruning of expired entries are built in.",
    ],
    [
      "During a rebase",
      "A failed pull can leave a messy tree, and the usual fix, `git checkout -- .`, is one dcg blocks. While `.git/rebase-merge` exists, it allows the four discard rules. Afterwards, one command issues a single-use, two-minute permit.",
      "dcg rebase-recover",
      "`git reset --hard`, `git clean -f` and force pushes stay blocked throughout.",
    ],
  ];
  return figure({
    name: "exceptions",
    todo: "Pick the narrowest exception that does the job.",
    body: `<ul class="exc">${cards
      .map(([t, d, c, foot]) => `<li><h4>${escape(t)}</h4><p>${copy(d)}</p>${code(c, { prompt: true })}<p class="exc-foot">${copy(foot)}</p></li>`)
      .join("")}</ul>`,
  });
}

function policyFigure() {
  const rows: [string, string, string, string][] = [
    ["Critical", "deny", "Blocked", "core.git:reset-hard"],
    ["High", "deny", "Blocked", "core.git:checkout-discard"],
    ["Medium", "warn", "Runs, with a warning on record", "core.git:stash-drop"],
    ["Low", "log", "Runs, recorded silently", "cicd.github_actions:gh-actions-run-cancel"],
  ];
  return figure({
    name: "policy",
    todo: "Severity sets the default. One line per rule changes it.",
    body: `<div class="policy"><div class="table-wrap"><table class="policy-table stack-sm"><thead><tr><th scope="col">Severity</th><th scope="col">Default mode</th><th scope="col">What happens</th><th scope="col">Example rule</th></tr></thead><tbody>${rows
      .map(
        ([s, m, w, r]) =>
          `<tr><th scope="row"><span class="sev ${s.toLowerCase()}">${s}</span></th><td data-label="Default mode"><code>${m}</code></td><td data-label="What happens">${w}</td><td data-label="Example rule"><code class="rule">${r}</code></td></tr>`,
      )
      .join("")}</tbody></table></div>
${code(
  `[policy.rules]\n"core.git:branch-delete" = "ask"          # let the agent propose it; a person approves\n"core.git:stash-drop" = "deny"             # stricter than the default warn\n"core.filesystem:rm-rf-general" = "warn"   # let it run, but keep a record`,
  { label: "~/.config/dcg/config.toml" },
)}
<p class="policy-note">${icon("warn")}<span>${copy(
      "A broad `warn` or `log`, for a whole pack or as the global default, is raised back to `deny` for critical rules. Relaxing a critical rule takes an entry naming that rule. `ask` requests a person’s review where the agent supports it, and blocks where it doesn’t.",
    )}</span></p></div>`,
  });
}

function trustFigure() {
  const can = [
    "Turn on built-in packs",
    "Add `deny` entries for rules",
    "Block on unreadable hook input (`fail_closed`)",
    "Turn on heredoc scanning, or remove its fallbacks",
    "Refuse commands dcg couldn’t verify in time",
  ];
  const cannot = [
    "Allow a command or a rule",
    "Turn packs off",
    "Load custom packs or regular expressions",
    "Raise size limits or narrow the scanned languages",
    "Exempt paths, or rewrite the text agents read",
    "Activate its own checked-in allowlist",
  ];
  return figure({
    name: "trust",
    todo: "What a `.dcg.toml` in a freshly cloned repository is allowed to change.",
    note: "To give a project file full authority after reviewing it, select it explicitly for that run: `DCG_CONFIG=.dcg.toml`. A symlinked `.dcg.toml` is refused on every platform.",
    body: `<div class="trust"><div class="trust-col yes"><h4>${icon("check")}It can tighten</h4><ul>${can.map((c) => `<li>${copy(c)}</li>`).join("")}</ul></div><div class="trust-col no"><h4>${icon("cross")}It can’t loosen</h4><ul>${cannot.map((c) => `<li>${copy(c)}</li>`).join("")}</ul></div></div>`,
  });
}

function render() {
  return (
    chapterOpen(meta) +
    section({
      id: "anatomy",
      eyebrow: "Anatomy of a block",
      title: "Every block says *why, and what to do*.",
      kicker:
        "The panel goes to the terminal; a plain-text version goes to the agent. Both carry the same facts: the matched text, the rule ID, an explanation, safer commands, and the ways a person can let the command through.",
      body: anatomyFigure(),
    }) +
    section({
      id: "exceptions",
      eyebrow: "Exceptions",
      title: "Narrow exceptions, *each with a record*.",
      kicker:
        "An exception should be as small as the need. dcg offers three, scoped to one command, one rule or one rebase. For emergencies, `DCG_BYPASS=1` turns the guard off for a single invocation, and `dcg doctor` reports it whenever it is set.",
      body: exceptionsFigure(),
    }) +
    section({
      id: "policy",
      eyebrow: "Policy",
      title: "Deny, ask, warn *or log*.",
      kicker:
        "Not every match needs a hard stop. Each rule resolves to one of four modes. Medium-severity rules, like dropping a single stash, warn by default: the command runs and the decision is recorded.",
      body: policyFigure(),
    }) +
    section({
      id: "trust",
      eyebrow: "Trust boundary",
      title: "A cloned repository can’t *loosen your guard*.",
      kicker:
        "Projects can ship a `.dcg.toml`, and dcg reads it automatically. Because a repository is untrusted the moment you clone it, that file may only add protection. Anything that grants trust is ignored unless you choose the file yourself.",
      body: trustFigure(),
    }) +
    chapterClose
  );
}

export const controlChapter = { meta, render };
