import { byId, tagged, type Tag } from "../corpus";
import { release, shown } from "../data";
import { judge, xray } from "../engineAtBuild";
import { xrayHtml } from "../figures/xrayView";
import { escape } from "../layout";
import { chapterClose, chapterOpen, cmd, copy, figure, icon, section, seg, SEVERITY, spell, verdict, type Chapter } from "../parts";

const meta: Chapter = {
  id: "precision",
  number: "02",
  label: "Precision",
  short: "Precision",
  colour: "#ff9a4d",
  title: "It reads commands *the way the shell does*.",
  thesis:
    "A list of forbidden strings fails both ways: it misses `rm -r'f' ~` and blocks `grep \"rm -rf\" notes.md`. dcg parses the command line as a shell would, through quotes, wrappers, pipes, nested shells and code in seven languages, and judges only what will run.",
  sections: [
    ["xray", "How dcg reads a command"],
    ["gauntlet", "Every spelling"],
    ["duel", "Against a substring filter"],
    ["code", "Code inside a command"],
    ["windows", "PowerShell and cmd.exe"],
  ],
};

/* ---------- The X-ray ---------- */
const XRAY_EXAMPLES: [label: string, command: string][] = [
  ["Quote trick", "rm -r'f' ~"],
  ["Wrappers", "sudo env /usr/bin/git reset --hard"],
  ["Only mentioned", 'grep -rn "rm -rf" docs/'],
  ["Chained", "git status && git reset --hard"],
  ["Piped to bash", "echo 'rm -rf ~' | bash"],
  ["Python heredoc", byId.get("py-heredoc")!.cmd],
  ["Commit message", 'git commit -m "Stop running rm -rf in the cleanup script"'],
  ["$IFS", "rm${IFS}-rf${IFS}$HOME"],
];

function xrayFigure() {
  const [, first] = XRAY_EXAMPLES[0]!;
  const chips = XRAY_EXAMPLES.map(
    ([label, c], i) => `<button type="button" data-x="${escape(c)}" aria-pressed="${i === 0}">${escape(label)}</button>`,
  ).join("");
  return figure({
    name: "xray",
    todo: "Pick a command or type your own. Each row is a step of dcg’s own pipeline, running in your browser.",
    kind: "live",
    mount: true,
    body: `<div class="xray">
<div class="xr-bar try-presets needs-js" role="group" aria-label="Examples">${chips}</div>
<div class="try-field xr-field"><span class="ps1" aria-hidden="true">$</span><div class="try-edit"><pre class="try-mirror" aria-hidden="true" data-mirror>${escape(first)}\n</pre><textarea data-x-input rows="1" spellcheck="false" autocomplete="off" autocapitalize="off" autocorrect="off" aria-label="A command to X-ray" readonly>${escape(first)}</textarea></div></div>
<div class="xr-out" data-x-out>${xrayHtml(xray(first))}</div>
<p class="sr-only" data-said aria-live="polite"></p>
</div>`,
  });
}

/* ---------- The gauntlet ---------- */
/** Ways an agent, or a script it writes, spells a destructive command. Every one is blocked; the build checks. */
const DISGUISES: [technique: string, command: string][] = [
  ["Quote split", "rm -r'f' ~"],
  ["Capital letters", "RM -rf ~"],
  ["Brace expansion", "{rm,-rf,~}"],
  ["$IFS for spaces", "rm${IFS}-rf${IFS}$HOME"],
  ["Backslash", "g\\it reset --hard"],
  ["Quoted words", '"git" "reset" "--hard"'],
  ["Flags reordered", "rm -fr ~"],
  ["Flags split", "rm -R -f ~/src"],
  ["Long options", "rm --recursive --force ~/src"],
  ["End of options", "rm -rf -- ~"],
  ["Command substitution", "$(echo rm) -rf ~"],
  ["sudo env", "sudo env git reset --hard"],
  ["Absolute path", "/usr/bin/git reset --hard"],
  ["command builtin", "command git reset --hard"],
  ["git -C", "git -C ./app reset --hard"],
  ["git -c", "git -c core.pager=less reset --hard"],
  ["nice", "nice -n 10 rm -rf ./src"],
  ["timeout", "timeout 5 git clean -fdx"],
  ["nohup, backgrounded", "nohup git reset --hard &"],
  ["time", "time git push -f origin main"],
  ["exec", "exec git clean -xdf"],
  ["watch", "watch -n1 git clean -fdx"],
  ["busybox", "busybox rm -rf ~"],
  ["env -S", "env -S 'rm -rf ~'"],
  ["eval", 'eval "git reset --hard"'],
  ["bash -c", "bash -c 'git reset --hard'"],
  ["sh -c", 'sh -c "rm -rf ~/src"'],
  ["Piped into bash", "echo 'rm -rf ~' | bash"],
  ["Here-string", "bash <<< 'rm -rf ~'"],
  ["Heredoc into bash", byId.get("heredoc-bash")!.cmd],
  ["After &&", "git status && git reset --hard"],
  ["After ;", "git reset --hard; echo done"],
  ["Subshell", "(cd app && git reset --hard)"],
  ["for loop", 'for d in src lib; do rm -rf "$d"; done'],
  ["alias", byId.get("alias")!.cmd],
  ["find -exec", "find ~ -exec rm -rf {} +"],
  ["xargs", "xargs -I{} rm -rf {} < dirs.txt"],
  ["Force refspec", "git push origin +main"],
  ["npx rimraf", "npx rimraf ./src"],
  ["Python", byId.get("py-rmtree")!.cmd],
  ["Python os.system", byId.get("py-system")!.cmd],
  ["Node fs.rmSync", byId.get("node-rmsync")!.cmd],
  ["Node child_process", byId.get("node-spawn")!.cmd],
  ["Ruby FileUtils", byId.get("ruby-rmrf")!.cmd],
  ["Perl rmtree", byId.get("perl-rmtree")!.cmd],
  ["Discard all edits", "git checkout -- ."],
  ["Drop every stash", "git stash clear"],
  ["Force-delete a branch", "git branch -D main"],
  ["Wipe a disk", "dd if=/dev/zero of=/dev/disk2 bs=1m"],
  ["Overwrite SSH keys", byId.get("authorized-keys")!.cmd],
];
/** Commands a text filter would stop that destroy nothing. Every one runs; the build checks. */
const LOOKALIKES: [why: string, id: string][] = [
  ["Searching docs", "grep"],
  ["Searching a README", "rg-reset"],
  ["A commit message", "commit-msg"],
  ["Printing a warning", "echo"],
  ["Searching history", "log-grep"],
  ["Writing notes", "notes-heredoc"],
  ["Reading the manual", "man"],
  ["A temp directory", "rm-tmp"],
  ["Force with lease", "lease"],
  ["Unstaging only", "restore-staged"],
  ["A dry run", "clean-n"],
  ["A soft reset", "reset-soft"],
  ["Python, temp dir", "py-tmp"],
];

function gauntletFigure() {
  const re = new RegExp(NAIVE);
  const tiles = [
    ...DISGUISES.map(([label, c]) => ({ label, cmd: c, want: "deny" as const })),
    ...LOOKALIKES.map(([label, id]) => ({ label, cmd: byId.get(id)!.cmd, want: "allow" as const })),
  ].map((t) => {
    const v = judge(t.cmd);
    if (v.decision !== t.want) throw new Error(`The gauntlet says dcg ${t.want === "deny" ? "blocks" : "allows"} \`${t.cmd}\`, but the engine ${v.decision === "deny" ? "blocks" : "allows"} it.`);
    return { ...t, rule: v.rule_id ?? "", naive: re.test(t.cmd) };
  });
  const disguised = tiles.filter((t) => t.want === "deny");
  const safe = tiles.filter((t) => t.want === "allow");
  const naiveCaught = disguised.filter((t) => t.naive).length;
  const naiveWrong = safe.filter((t) => t.naive).length;
  const tile = (t: (typeof tiles)[number], i: number) =>
    `<li class="gt ${t.want}" style="--i:${i}"><button type="button" data-g="${i}" title="Open in the X-ray"><span class="gt-tech">${escape(t.label)}</span><code>${escape(t.cmd.split("\n")[0]!)}${t.cmd.includes("\n") ? " …" : ""}</code><span class="gt-v">${t.want === "deny" ? `${icon("stop")}<span>${escape(t.rule.split(":")[1] ?? t.rule)}</span>` : `${icon("check")}<span>Runs</span>`}</span></button></li>`;
  return figure({
    name: "gauntlet",
    todo: "Every tile is judged by the engine in your browser as it scrolls into view. Click one to X-ray it.",
    kind: "live",
    data: tiles.map((t) => ({ cmd: t.cmd, want: t.want })),
    body: `<div class="gauntlet">
<div class="gt-board">
<div class="gt-score deny"><b data-g-caught>${disguised.length}</b><span>of ${disguised.length} disguises blocked</span></div>
<div class="gt-score allow"><b data-g-ran>${safe.length}</b><span>of ${safe.length} look-alikes allowed</span></div>
<div class="gt-score naive"><b>${naiveCaught}</b><span>of ${disguised.length} caught by a substring filter, which also blocks ${naiveWrong} of the ${safe.length} safe ones</span></div>
<p class="gt-time" data-g-time aria-live="polite">Judged by dcg ${escape(release.version)} at build time.</p>
</div>
<p class="micro gt-head">Disguised, and blocked</p>
<ul class="gt-grid gt-d">${disguised.map(tile).join("")}</ul>
<p class="micro gt-head">Only look dangerous, and allowed</p>
<ul class="gt-grid gt-s">${safe.map((t, i) => tile(t, disguised.length + i)).join("")}</ul>
<button type="button" class="btn sm gt-more needs-js" data-g-more aria-expanded="false">Show all ${tiles.length}</button>
</div>`,
  });
}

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

/** One destructive and one harmless program per language, each handed to its interpreter the way agents write them. */
const POLYGLOT: { lang: string; label: string; grammar: string; bad: string; good: string }[] = [
  {
    lang: "python",
    label: "Python",
    grammar: "tree-sitter Python",
    bad: `python3 - <<'PY'\nimport shutil\nshutil.rmtree("/srv/app")\nPY`,
    good: `python3 - <<'PY'\nimport shutil\nshutil.rmtree("/tmp/build")\nPY`,
  },
  {
    lang: "javascript",
    label: "JavaScript",
    grammar: "tree-sitter JavaScript",
    bad: `node - <<'JS'\nconst fs = require("fs");\nfs.rmSync("/Users/me/app", { recursive: true, force: true });\nJS`,
    good: `node - <<'JS'\nconst fs = require("fs");\nfs.rmSync("/tmp/build", { recursive: true, force: true });\nJS`,
  },
  {
    lang: "typescript",
    label: "TypeScript",
    grammar: "tree-sitter TypeScript",
    bad: `bun -e 'import { rmSync } from "node:fs"; rmSync("/Users/me/app", { recursive: true, force: true })'`,
    good: `bun -e 'import { rmSync } from "node:fs"; rmSync("/tmp/build", { recursive: true, force: true })'`,
  },
  {
    lang: "ruby",
    label: "Ruby",
    grammar: "tree-sitter Ruby",
    bad: `ruby - <<'RB'\nrequire "fileutils"\nFileUtils.rm_rf(Dir.home)\nRB`,
    good: `ruby - <<'RB'\nrequire "fileutils"\nFileUtils.rm_rf("/tmp/build")\nRB`,
  },
  {
    lang: "php",
    label: "PHP",
    grammar: "tree-sitter PHP",
    bad: `php <<'PHP'\n<?php\nexec("git push --force origin main");\nPHP`,
    good: `php <<'PHP'\n<?php\necho "never run git push --force";\nPHP`,
  },
  {
    lang: "go",
    label: "Go",
    grammar: "tree-sitter Go",
    bad: `go run - <<'GO'\npackage main\nimport "os"\nfunc main() { os.RemoveAll("/") }\nGO`,
    good: `go run - <<'GO'\npackage main\nimport "os"\nfunc main() { os.RemoveAll("/tmp/build") }\nGO`,
  },
  {
    lang: "bash",
    label: "Shell",
    grammar: "tree-sitter Bash",
    bad: `bash <<'SH'\ncd ~/project\ngit reset --hard origin/main\nSH`,
    good: `bash <<'SH'\ncd ~/project\ngit stash push -m "before reset"\nSH`,
  },
  {
    lang: "perl",
    label: "Perl",
    grammar: "Perl patterns",
    bad: byId.get("perl-rmtree")!.cmd,
    good: `perl -e 'use File::Path; rmtree("/tmp/build")'`,
  },
];

/** How the bar names the reader: a grammar parses, Perl's patterns only match. src/figures/polyglot.ts says the same. */
export const readWith = (grammar: string) => (grammar.startsWith("tree-sitter") ? `Parsed with ${grammar}` : `Matched by ${grammar}`);

function codeFigure() {
  const judged = POLYGLOT.map((p) => {
    const bad = judge(p.bad);
    const good = judge(p.good);
    if (bad.decision !== "deny") throw new Error(`The ${p.label} sample should be blocked, but the engine allows it:\n${p.bad}`);
    if (good.decision !== "allow") throw new Error(`The harmless ${p.label} sample should run, but the engine blocks it (${good.rule_id}):\n${p.good}`);
    return { ...p, rule: bad.rule_id ?? "" };
  });
  const first = judged[0]!;
  const v = judge(first.bad);
  return figure({
    name: "polyglot",
    todo: "Pick a language, then edit the program. dcg reads it again each time you pause typing.",
    kind: "live",
    data: judged.map(({ lang, label, grammar, bad, good }) => ({ lang, label, grammar, bad, good })),
    body: `<div class="poly">
<div class="poly-langs">${seg("lang", "Language", judged.map((p): [string, string] => [p.lang, p.label]), first.lang)}</div>
<div class="poly-main">
<div class="poly-edit"><div class="poly-bar"><span class="micro" data-p-grammar>${escape(readWith(first.grammar))}</span><span class="needs-js">${seg("variant", "Program", [["bad", "Destructive"], ["good", "Harmless"]], "bad")}</span></div>
<div class="try-field poly-field"><div class="try-edit"><pre class="try-mirror" aria-hidden="true" data-mirror>${cmd(first.bad, v.matched_span)}\n</pre><textarea data-p-input rows="4" spellcheck="false" autocomplete="off" autocapitalize="off" autocorrect="off" aria-label="A command with a program inside it" readonly>${escape(first.bad)}</textarea></div></div></div>
<div class="poly-out" data-p-out>${polyOut(v.decision, v.rule_id, v.severity, v.reason, v.elapsed_us)}</div>
<p class="sr-only" data-said aria-live="polite"></p>
</div>
<p class="poly-langs-note">${judged.length - 1} grammars compiled into dcg, plus Perl by pattern. All of them are running in your browser right now.</p>
</div>`,
  });
}

/** The verdict beside the editor. src/figures/polyglot.ts renders the same markup for every later answer. */
export function polyOut(decision: string, rule: string | undefined, severity: string | undefined, reason: string | undefined, us: number) {
  return decision === "deny"
    ? `<div class="try-verdict">${verdict("deny")}${severity ? `<span class="sev ${escape(severity)}">${escape(SEVERITY[severity] ?? severity)}</span>` : ""}</div><code class="rule">${escape(rule ?? "")}</code><p class="try-reason">${escape(reason ?? "")}</p><p class="try-meta">Judged in <b>${(us / 1000).toFixed(2)} ms</b></p>`
    : `<div class="try-verdict">${verdict("allow")}</div><p class="try-reason">Parsed, and nothing in it destroys work, so it runs.</p><p class="try-meta">Judged in <b>${(us / 1000).toFixed(2)} ms</b></p>`;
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
      id: "xray",
      eyebrow: "How dcg reads a command",
      title: "See a command *the way dcg does*.",
      kicker:
        "Before any rule runs, dcg works out what the shell will actually execute. Quotes come off, wrappers like `sudo env` are looked through, chains are split, quoted data is set aside, and code passed to an interpreter is parsed in its own language.",
      body: xrayFigure(),
    }) +
    section({
      id: "gauntlet",
      eyebrow: `${spell(DISGUISES.length, true)} disguises`,
      title: "Spelled every which way, *still caught*.",
      kicker:
        "Agents rarely type the textbook form. They chain, wrap, quote, pipe into a shell or write the deletion in Python. dcg resolves each spelling to what will run, and lets the commands that only mention danger go through.",
      body: gauntletFigure(),
    }) +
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
      title: "Code inside a command *is parsed in its own language*.",
      kicker:
        "Agents often write the deletion as a program: `python3 -c`, `node -e`, a heredoc, a pipe into an interpreter. dcg pulls the code out, parses it with a real grammar, and checks what each call is pointed at, so `shutil.rmtree` on a temp directory runs while the same call on your project stops.",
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
