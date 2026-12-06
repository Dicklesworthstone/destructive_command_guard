import { andList, byCategory, categoryName, defaultPacks, packOrder, packUrl } from "../catalogue";
import { configToml } from "../packConfig";
import { customPack, tagged } from "../corpus";
import { judge } from "../engineAtBuild";
import { detailHtml, type BuilderPack } from "../figures/builder";
import { builtMeta, chipHtml, PROMPT, proofHtml, verdictHtml } from "../figures/packTester";
import { anchorExamples, severityCounts, suggestable } from "../packExamples";
import { packById, packs, release, samples, shown, totals } from "../data";
import { escape } from "../layout";
import { chapterClose, chapterOpen, cmd, code, copyButton, fmt, figure, icon, section, spell, verdict, type Chapter } from "../parts";

const meta: Chapter = {
  id: "packs",
  number: "04",
  label: "Packs",
  short: "Packs",
  colour: "#3ddc97",
  title: "Start with git and files. *Add your stack.*",
  thesis: `A fresh install turns on ${spell(defaultPacks.length)} packs: ${andList(defaultPacks)}. ${fmt(totals.packs - totals.defaults)} more cover databases, Kubernetes, cloud CLIs, Terraform, secrets managers, CI systems and over a dozen other kinds of tool. Add the ones you use with one line of config.toml.`,
  sections: [
    ["builder", "Build and test a config"],
    ["pack-verdicts", "Packs at work"],
    ["custom", "Your own tools"],
  ],
};

/** The pack the builder starts with ticked and shown: its example is the tester's first command. */
const START = "database.postgresql";

function builderFigure() {
  const list: BuilderPack[] = packs.map((p) => {
    const a = anchorExamples(p);
    return {
      id: p.id,
      name: p.name,
      cat: categoryName(p.category),
      desc: p.description.split("\n")[0]!,
      on: p.enabled,
      core: p.category === "core",
      n: p.destructive,
      safe: p.safe,
      sev: severityCounts(p).map(([s, n]): [string, number] => [s, n]),
      ex: [a.block, a.allow].map((x): [string, string, string] => [x.cmd, x.decision, x.dialect]),
    };
  });
  const data = { version: release.version, packs: list, defaults: defaultPacks, suggestable, start: START };
  const start = packById.get(START)!;
  const startConfig = configToml({ enabled: [START], disabled: [], defaults: defaultPacks });
  const groups = byCategory
    .map(
      (c) => `<li class="pk-group" data-cat="${c.id}"><p class="pk-cat">${escape(c.name)}<span>${c.packs.length}</span></p><ul>${c.packs
        .map(
          (p) =>
            `<li class="pk-row" data-pack="${p.id}" data-text="${escape((p.id + " " + p.name + " " + p.keywords.join(" ")).toLowerCase())}"><label class="pk-check"><input type="checkbox" id="pk-${p.id}" aria-label="Enable ${escape(p.name)}"${p.enabled || p.id === START ? " checked" : ""}${p.category === "core" ? " disabled" : ""}></label><button type="button" class="pk-pick" data-show="${p.id}" aria-pressed="${p.id === START}"><b>${escape(p.name)}</b><code>${escape(p.id)}</code></button>${p.enabled ? `<span class="pk-default">${p.category === "core" ? "Always on" : "Default"}</span>` : "<span></span>"}<span class="pk-row-n" title="${p.destructive} blocking rules">${p.destructive}</span></li>`,
        )
        .join("")}</ul></li>`,
    )
    .join("");

  // The tester's first state, judged here by the same engine the page runs: the start pack's destructive example
  // with that pack on, and again without it, which is the line that shows what the pack is for.
  const first = anchorExamples(start).block;
  const without = judge(first.cmd, first.dialect, []);
  const out = verdictHtml(
    { decision: first.decision, rule_id: first.rule, severity: first.severity, reason: first.reason },
    proofHtml(`Untick <b>${escape(start.name)}</b> and`, without),
    builtMeta(),
  );
  // Chips for the ticked packs, the start pack first, in the order the script draws them.
  const ticked = [START, ...packOrder.filter((p) => p.enabled).map((p) => p.id)];
  const chips = ticked
    .flatMap((id) => list.find((p) => p.id === id)!.ex)
    .map(([c, decision, dialect]) => chipHtml(c, decision, dialect, c === first.cmd))
    .join("");

  return figure({
    name: "builder",
    todo: "Tick the packs for your tools. The config updates, and the tester judges commands with exactly those packs on.",
    kind: "live",
    note: `A category name enables every pack in it: \`enabled = ["database"]\` turns on all ${packs.filter((p) => p.category === "database").length} database packs. Packs, rules and the engine are from release ${release.version}.`,
    data,
    // The tester comes first in the markup, so on a phone it sits above the list it answers to; on a wide screen the
    // list takes the left column and the tester heads the right one.
    body: `<div class="builder">
<div class="lt pk-try" data-tester data-dialect="posix" role="group" aria-labelledby="pk-try-t">
<div class="lt-top"><p class="micro lt-title" id="pk-try-t"><span class="lamp-dot on" aria-hidden="true"></span>Try a command with your packs</p><p class="lt-engine" data-engine>dcg ${escape(release.version)} runs right here, in WebAssembly</p></div>
<div class="lt-field"><span class="lt-ps1" aria-hidden="true" data-ps1>${PROMPT.posix}</span><div class="lt-edit"><pre class="lt-mirror" aria-hidden="true" data-mirror>${cmd(first.cmd, first.span)}\n</pre><textarea data-t-input rows="1" spellcheck="false" autocomplete="off" autocapitalize="off" autocorrect="off" aria-label="A command for dcg to judge with the packs you ticked" readonly>${escape(first.cmd)}</textarea></div></div>
<div class="lt-chips" role="group" aria-label="Examples from the packs you ticked" data-chips>${chips}</div>
<div class="lt-out" data-t-out>${out}</div>
<p class="sr-only" data-t-said aria-live="polite"></p>
</div>
<div class="pk-pick-col"><label class="pk-filter">${icon("search")}<span class="sr-only">Filter packs</span><input type="search" placeholder="Filter: kubectl, terraform, redis…" data-filter autocomplete="off" spellcheck="false"></label><p class="pk-count" data-count aria-live="polite">${fmt(totals.packs)} packs</p><ul class="pk-groups" data-groups>${groups}</ul></div>
<div class="pk-side"><div class="pk-detail" data-detail>${detailHtml(list.find((p) => p.id === START)!)}</div><p class="sr-only" data-said aria-live="polite"></p>
<div class="pk-config"><div class="code-bar"><span>config.toml</span>${copyButton(startConfig)}</div><pre class="code-pre"><code data-config>${escape(startConfig)}</code></pre></div></div>
</div>`,
  });
}

/** The recorded pack examples, one card per pack: what it stops, and what it lets through. */
function verdictsFigure() {
  const rows = tagged("pack").map(shown);
  const byPack = new Map<string, typeof rows>();
  for (const r of rows) byPack.set(r.packs![0]!, [...(byPack.get(r.packs![0]!) ?? []), r]);
  const cards = [...byPack]
    .map(([id, list]) => {
      const p = packById.get(id)!;
      return `<li class="pv-card"><a class="pv-pack" href="${packUrl(id)}"><b>${escape(p.name)}</b><code>${escape(id)}</code></a><ul>${list
        .map(
          (r) =>
            `<li class="pv-row ${r.decision}"><code class="pv-cmd">${cmd(r.cmd, r.span)}</code><span class="pv-v">${verdict(r.decision, true)}${r.ruleId ? `<code class="rule">${escape(r.ruleId.split(":")[1]!)}</code>` : ""}</span></li>`,
        )
        .join("")}</ul></li>`;
    })
    .join("");
  return figure({
    name: "pack-verdicts",
    todo: "Commands for the tools those packs cover, each judged with its pack switched on.",
    kind: "recorded",
    body: `<ul class="pv-grid">${cards}</ul>`,
  });
}

function customFigure() {
  const validation = samples.customPack.validate.split("\n").filter((l) => !/^(Add to your config|\s*\[packs\]|custom_paths)/.test(l)).join("\n").trim();
  return figure({
    name: "custom",
    todo: "A pack for an in-house deploy tool, checked by dcg before you rely on it.",
    kind: "recorded",
    body: `<div class="custom">
<div>${code(customPack.yaml, { label: `~/.config/dcg/packs/${customPack.file}` })}${code(`[packs]\ncustom_paths = ["~/.config/dcg/packs/*.yaml"]`, { label: "config.toml" })}</div>
<div class="custom-side"><div class="code"><div class="code-bar"><span>dcg pack validate ${escape(customPack.file)}</span></div><pre class="code-pre term"><code>${escape(validation)}</code></pre></div>
<ul class="mini-verdicts"><li><code>${escape(customPack.deny)}</code><span>${verdict("deny", true)}<code class="rule">${escape(samples.customPack.deny)}</code></span></li><li><code>${escape(customPack.allow)}</code><span>${verdict("allow", true)}</span><small>The safe pattern matches first</small></li></ul></div>
</div>`,
  });
}

function render() {
  return (
    chapterOpen(meta) +
    section({
      id: "builder",
      eyebrow: `${fmt(totals.packs)} packs, ${fmt(totals.destructive)} blocking rules`,
      title: "Turn on the packs *for your tools*.",
      kicker:
        "Tick a pack and try a command against it. dcg’s real engine runs in your browser, so each verdict is the one your agent would get, rule ID and all. Read commands stay allowed; only operations that delete, overwrite or tear down are stopped. [Browse every pack and rule](/packs/).",
      body: builderFigure(),
    }) +
    section({
      id: "pack-verdicts",
      eyebrow: "With the packs on",
      title: "Each pack knows *the safe forms* too.",
      kicker: "The query, the plan and the listing go through. The drop, the destroy and the prune stop.",
      body: verdictsFigure(),
    }) +
    section({
      id: "custom",
      eyebrow: "Custom packs",
      title: "Write rules for *your own tools*.",
      kicker:
        "Internal deploy scripts and admin CLIs can do as much damage as `rm`. A pack is a short YAML file: keywords that wake it up, patterns to block with a reason, and patterns that are always safe. `dcg pack validate` checks it before you rely on it.",
      body: customFigure(),
    }) +
    chapterClose
  );
}

export const packsChapter = { meta, render };
