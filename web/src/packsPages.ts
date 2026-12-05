import { andList, byCategory, categoryName, defaultPacks, packOrder, packUrl, ruleAnchor, watches } from "./catalogue";
import { examples } from "./corpus";
import { release, shown, totals, type Pack } from "./data";
import { escape } from "./layout";
import { code, copyButton, fmt, icon, SEVERITY, spell, verdict } from "./parts";

const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const paras = (s: string) =>
  s
    .trim()
    .split(/\n{2,}/)
    .map((p) => `<p>${escape(p.replace(/\s*\n\s*/g, " "))}</p>`)
    .join("");

export function packsIndex() {
  const groups = byCategory
    .map(
      (c) => `<section class="cat" id="cat-${c.id}" aria-labelledby="cat-${c.id}-t" data-cat><h2 class="cat-t" id="cat-${c.id}-t">${escape(c.name)}<span>${c.packs.length}</span></h2><ul class="pack-cards">${c.packs
        .map(
          (p) =>
            `<li data-text="${escape((p.id + " " + p.name + " " + p.description + " " + p.keywords.join(" ")).toLowerCase())}"><a href="${packUrl(p.id)}"><span class="pc-top"><b>${escape(p.name)}</b>${p.enabled ? `<span class="pk-default">${p.category === "core" ? "Always on" : "On by default"}</span>` : ""}</span><code>${escape(p.id)}</code><span class="pc-desc">${escape(p.description.split("\n")[0]!)}</span><span class="pc-n"><b>${p.destructive}</b> blocking · <b>${p.safe}</b> safe</span></a></li>`,
        )
        .join("")}</ul></section>`,
    )
    .join("");
  return `<div class="page-head"><div class="wrap"><p class="kick"><span class="lamp-dot on" aria-hidden="true"></span>Release ${escape(release.version)} · ${fmt(totals.packs)} packs · ${fmt(totals.destructive)} blocking rules</p>
<h1 class="d2">Every pack, <em class="g">every rule</em>.</h1>
<p class="lede">A pack is a set of rules for one tool or area. ${spell(defaultPacks.length, true)} are on in a fresh install: ${andList(defaultPacks.map((id) => `<code>${escape(id)}</code>`))}. Turn on any other by adding its ID, or a whole category, to <code>[packs] enabled</code> in <code>~/.config/dcg/config.toml</code>.</p>
<label class="pk-filter big needs-js">${icon("search")}<span class="sr-only">Filter packs and search rules</span><input type="search" placeholder="A tool or a command: psql, kubectl, FLUSHALL, --force…" data-pack-filter autocomplete="off" spellcheck="false"></label><p class="pk-count" data-pack-count aria-live="polite"></p>
<section class="rule-hits" data-rule-hits hidden><h2 class="d4">Matching rules</h2><ol data-rule-list></ol></section>
<nav class="cat-nav" aria-label="Categories">${byCategory.map((c) => `<a href="#cat-${c.id}">${escape(c.name)}</a>`).join("")}</nav></div></div>
<div class="wrap packs-list">${groups}<p class="no-match" data-no-match hidden>No pack matches that. dcg may still cover the tool under another name; <a class="txt" href="https://github.com/Dicklesworthstone/destructive_command_guard/issues">ask for a pack</a> or <a class="txt" href="/#custom">write your own</a>.</p></div>`;
}

export function packPage(p: Pack) {
  const rules = [...p.rules].sort((a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9) || a.name.localeCompare(b.name));
  const counts: Record<string, number> = {};
  for (const r of rules) counts[r.severity] = (counts[r.severity] ?? 0) + 1;
  // One id per rule, kept unique even if two names reduce to the same anchor.
  const anchors = new Map<(typeof rules)[number], string>();
  const used = new Set<string>();
  for (const r of rules) {
    let id = ruleAnchor(r.name);
    for (let n = 2; used.has(id); n++) id = `${ruleAnchor(r.name)}-${n}`;
    used.add(id);
    anchors.set(r, id);
  }
  const recorded = examples
    .filter((x) => !x.tags.includes("claim") && (x.packs?.includes(p.id) || shown(x).packId === p.id))
    .map(shown)
    .slice(0, 12);
  const enable =
    p.category === "core"
      ? `<p class="pp-note">${icon("check")}Always on. Core packs can’t be removed from evaluation, though each rule’s mode can be changed in <code>[policy.rules]</code>.</p>`
      : p.enabled
        ? `<p class="pp-note">${icon("check")}On by default. To turn it off:</p>${code(`[packs]\ndisabled = ["${p.id}"]`, { label: "~/.config/dcg/config.toml" })}`
        : code(`[packs]\nenabled = ["${p.id}"]`, { label: "~/.config/dcg/config.toml" });
  const at = packOrder.indexOf(p);
  const prev = packOrder[at - 1];
  const next = packOrder[at + 1];
  const words = watches(p);
  return `<div class="page-head pp"><div class="wrap"><nav class="crumbs" aria-label="Breadcrumb"><a href="/packs/">Packs</a><span aria-hidden="true">/</span><a href="/packs/#cat-${p.category}">${escape(categoryName(p.category))}</a></nav>
<h1 class="d2">${escape(p.name)}</h1><p class="pp-id"><code>${escape(p.id)}</code>${copyButton(p.id)}</p><div class="pp-desc">${paras(p.description)}</div>
<ul class="pp-facts"><li><b>${p.destructive}</b><span>blocking rules</span></li><li><b>${p.safe}</b><span>safe patterns</span></li>${["critical", "high", "medium", "low"]
    .filter((s) => counts[s])
    .map((s) => `<li><b>${counts[s]}</b><span class="sev ${s}">${SEVERITY[s]}</span></li>`)
    .join("")}</ul>
<div class="pp-enable">${enable}</div>${words.length ? `<p class="pp-wakes">Evaluated when a command contains ${words.map((w) => `<code>${escape(w)}</code>`).join(", ")}.</p>` : ""}</div></div>
<div class="wrap pp-body" data-pagefind-body>
${recorded.length ? `<section class="pp-sec" aria-labelledby="pp-rec"><h2 id="pp-rec" class="d4">Recorded verdicts</h2><ul class="mini-verdicts wide">${recorded.map((r) => `<li><code>${escape(r.cmd)}</code><span>${verdict(r.decision, true)}${r.ruleId ? `<code class="rule">${escape(r.ruleId)}</code>` : ""}</span></li>`).join("")}</ul></section>` : ""}
<section class="pp-sec" aria-labelledby="pp-rules"><h2 id="pp-rules" class="d4">Blocking rules</h2><p class="pp-sub">Each rule ID is <code>${escape(p.id)}:&lt;name&gt;</code>. Use it in allowlists and <code>[policy.rules]</code>.</p>
<ol class="rule-list">${rules
    .map(
      (r) =>
        `<li><div class="rl-head"><h3 class="rl-name" id="${escape(anchors.get(r)!)}"><code>${escape(r.name)}</code></h3><span class="sev ${r.severity}">${SEVERITY[r.severity] ?? r.severity}</span></div><p class="rl-reason">${escape(r.reason || "Matched by dcg’s structural analysis rather than a single pattern.")}</p>${r.explanation ? `<details><summary>Explanation</summary><div class="rl-expl">${escape(r.explanation)}</div></details>` : ""}</li>`,
    )
    .join("")}</ol></section>
${p.safeNames.length ? `<section class="pp-sec" aria-labelledby="pp-safe"><h2 id="pp-safe" class="d4">Safe patterns</h2><p class="pp-sub">Checked first. A command that matches one is never blocked by this pack.</p><ul class="safe-list">${p.safeNames.map((s) => `<li><code>${escape(s)}</code></li>`).join("")}</ul></section>` : ""}
<nav class="pp-pager" aria-label="Other packs">${prev ? `<a href="${packUrl(prev.id)}">${icon("left")}<span><small>Previous</small>${escape(prev.name)}</span></a>` : "<span></span>"}${next ? `<a class="next" href="${packUrl(next.id)}"><span><small>Next</small>${escape(next.name)}</span>${icon("right")}</a>` : ""}</nav>
</div>`;
}
