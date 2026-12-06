import { andList, byCategory, categoryName, defaultPacks, packOrder, packUrl, ruleAnchor, watches } from "./catalogue";
import { judge } from "./engineAtBuild";
import { builtMeta, chipHtml, noteHtml, PROMPT, proofHtml, sevBarHtml, verdictHtml } from "./figures/packTester";
import { anchorExamples, dialectOf, packExamples, severityCounts, suggestable } from "./packExamples";
import { packs, release, totals, type Pack } from "./data";
import { ticks } from "./figures/tabs";
import { escape } from "./layout";
import { cmd, code, copyButton, fmt, icon, jsonForHtml, SEVERITY, spell } from "./parts";

const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const paras = (s: string) =>
  s
    .trim()
    .split(/\n{2,}/)
    .map((p) => `<p>${ticks(p.replace(/\s*\n\s*/g, " "))}</p>`)
    .join("");

/** A pack's rules as one bar, a segment per severity. */
export const sevBar = (p: Pack, className = "") => sevBarHtml(severityCounts(p), className);
/** The bar's key: a swatch and a count per severity. */
const sevKey = (counts: readonly (readonly [string, number])[]) =>
  `<span class="sev-key">${counts.map(([s, n]) => `<span><i class="${s}" aria-hidden="true"></i><b>${fmt(n)}</b> ${SEVERITY[s]!.toLowerCase()}</span>`).join("")}</span>`;

export function packsIndex() {
  const all = (["critical", "high", "medium", "low"] as const)
    .map((s) => [s, packs.reduce((n, p) => n + p.rules.filter((r) => r.severity === s).length, 0)] as const)
    .filter(([, n]) => n > 0);
  const groups = byCategory
    .map((c) => {
      const rules = c.packs.reduce((n, p) => n + p.destructive, 0);
      return `<section class="cat" id="cat-${c.id}" aria-labelledby="cat-${c.id}-t" data-cat><h2 class="cat-t" id="cat-${c.id}-t">${escape(c.name)}<span>${c.packs.length} ${c.packs.length === 1 ? "pack" : "packs"} · ${fmt(rules)} rules</span></h2><ul class="pack-cards">${c.packs
        .map((p) => {
          const eg = anchorExamples(p).block;
          return `<li data-text="${escape((p.id + " " + p.name + " " + p.description + " " + p.keywords.join(" ") + " " + eg.cmd).toLowerCase())}"><a href="${packUrl(p.id)}"><span class="pc-top"><b>${escape(p.name)}</b>${p.enabled ? `<span class="pk-default">${p.category === "core" ? "Always on" : "On by default"}</span>` : ""}</span><code class="pc-id">${escape(p.id)}</code><span class="pc-desc">${escape(p.description.split("\n")[0]!)}</span><span class="pc-eg" title="Blocked by this pack">${icon("stop")}<code>${escape(eg.cmd)}</code></span><span class="pc-foot">${sevBar(p)}<span class="pc-n"><b>${p.destructive}</b> rules · <b>${p.safe}</b> safe</span></span></a></li>`;
        })
        .join("")}</ul></section>`;
    })
    .join("");
  return `<div class="page-head"><div class="wrap"><p class="kick"><span class="lamp-dot on" aria-hidden="true"></span>Release ${escape(release.version)} · try any pack live on its page</p>
<h1 class="d2">Every pack, <em class="g">every rule</em>.</h1>
<p class="lede">A pack is a set of rules for one tool or area. ${spell(defaultPacks.length, true)} are on in a fresh install: ${andList(defaultPacks.map((id) => `<code>${escape(id)}</code>`))}. Add any other with one line in <code>~/.config/dcg/config.toml</code>, and try it live on its page first.</p>
<ul class="px-stats"><li><b>${fmt(totals.packs)}</b><span>packs</span></li><li><b>${fmt(totals.destructive)}</b><span>blocking rules</span></li><li><b>${fmt(totals.safe)}</b><span>safe patterns</span></li><li><b>${byCategory.length}</b><span>categories</span></li><li class="px-sev">${sevBarHtml(all, "wide")}${sevKey(all)}</li></ul>
<label class="pk-filter big needs-js">${icon("search")}<span class="sr-only">Filter packs and search rules</span><input type="search" placeholder="A tool or a command: psql, kubectl, FLUSHALL, --force…" data-pack-filter autocomplete="off" spellcheck="false"></label><p class="pk-count" data-pack-count aria-live="polite"></p>
<section class="rule-hits" data-rule-hits hidden><h2 class="d4">Matching rules</h2><ol data-rule-list></ol></section>
<nav class="cat-nav" aria-label="Categories">${byCategory.map((c) => `<a href="#cat-${c.id}">${escape(c.name)}<span>${c.packs.length}</span></a>`).join("")}</nav></div></div>
<div class="wrap packs-list">${groups}<p class="no-match" data-no-match hidden>No pack matches that yet. <a class="txt" href="https://github.com/Dicklesworthstone/destructive_command_guard/issues">Ask for a pack</a> or <a class="txt" href="/#custom">write your own</a> in a few lines of YAML.</p></div>`;
}

/** The tester at the top of a pack's page: that pack on, its examples as chips, the first one judged by the build. */
function tester(p: Pack) {
  const ex = packExamples(p);
  const first = ex.find((x) => x.decision === "deny") ?? ex[0] ?? { cmd: "", dialect: dialectOf(p.id), decision: "allow" as const };
  const core = p.category === "core";
  // The line under the first verdict, judged here as the page's script words it live: a default pack is on
  // everywhere, and for any other pack the same command is asked again without it.
  let extra = "";
  if (first.decision === "deny" && first.rule?.startsWith(`${p.id}:`)) {
    extra = p.enabled
      ? noteHtml(`This pack is on in every install${core ? "" : " by default"}.`)
      : proofHtml("Without this pack,", judge(first.cmd, first.dialect, []));
  }
  const out = first.cmd
    ? verdictHtml({ decision: first.decision, rule_id: first.rule, severity: first.severity, reason: first.reason }, extra, builtMeta())
    : `<p class="lt-reason">Type a command that uses ${escape(p.name)}.</p>`;
  const data = { version: release.version, pack: p.id, on: p.enabled, core, suggestable: suggestable.filter((id) => id !== p.id) };
  return `<div class="lt pp-try" id="try" data-tester data-dialect="${first.dialect}" role="group" aria-labelledby="pp-try-t">
<div class="lt-top"><p class="micro lt-title" id="pp-try-t"><span class="lamp-dot on" aria-hidden="true"></span>Try it live</p><p class="lt-engine" data-engine>dcg ${escape(release.version)} runs right here, in WebAssembly</p></div>
<div class="lt-field"><span class="lt-ps1" aria-hidden="true" data-ps1>${PROMPT[first.dialect]}</span><div class="lt-edit"><pre class="lt-mirror" aria-hidden="true" data-mirror>${cmd(first.cmd, first.span)}\n</pre><textarea data-t-input rows="1" spellcheck="false" autocomplete="off" autocapitalize="off" autocorrect="off" aria-label="A command for dcg to judge with the ${escape(p.name)} pack on" readonly>${escape(first.cmd)}</textarea></div></div>
${ex.length ? `<div class="lt-chips" role="group" aria-label="Examples" data-chips>${ex.map((x) => chipHtml(x.cmd, x.decision, x.dialect, x.cmd === first.cmd)).join("")}</div>` : ""}
<div class="lt-out" data-t-out>${out}</div>
<p class="sr-only" data-t-said aria-live="polite"></p>
<p class="lt-packs"><span class="micro">Packs on</span><code class="on">${escape(p.id)}</code><span>${p.enabled ? `and the other ${spell(defaultPacks.length - 1)} defaults` : `+ the ${spell(defaultPacks.length)} defaults`}</span></p>
<script type="application/json" data-for="tester">${jsonForHtml(data)}</script>
</div>`;
}

export function packPage(p: Pack) {
  const rules = [...p.rules].sort((a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9) || a.name.localeCompare(b.name));
  const counts = severityCounts(p);
  // One id per rule, kept unique even if two names reduce to the same anchor.
  const anchors = new Map<(typeof rules)[number], string>();
  const used = new Set<string>();
  for (const r of rules) {
    let id = ruleAnchor(r.name);
    for (let n = 2; used.has(id); n++) id = `${ruleAnchor(r.name)}-${n}`;
    used.add(id);
    anchors.set(r, id);
  }
  // The tester's blocked examples, by the rule that stops each, so a rule's card can offer its own.
  const byRule = new Map(packExamples(p).filter((x) => x.decision === "deny").map((x) => [x.rule!.slice(p.id.length + 1), x]));
  // The note's words sit in one span, so the flex line keeps them one paragraph beside the icon.
  const enable =
    p.category === "core"
      ? `<p class="pp-note">${icon("check")}<span>Always on. Each rule’s mode can still be tuned in <code>[policy.rules]</code>.</span></p>`
      : p.enabled
        ? `<p class="pp-note">${icon("check")}<span>On by default. To turn it off:</span></p>${code(`[packs]\ndisabled = ["${p.id}"]`, { label: "~/.config/dcg/config.toml" })}`
        : `<p class="pp-note">${icon("plug")}<span>Turn it on with one line:</span></p>${code(`[packs]\nenabled = ["${p.id}"]`, { label: "~/.config/dcg/config.toml" })}`;
  const at = packOrder.indexOf(p);
  const prev = packOrder[at - 1];
  const next = packOrder[at + 1];
  const words = watches(p);
  // What each severity does under dcg's default policy, for the severities this pack has below high.
  const has = (s: string) => counts.some(([c]) => c === s);
  const lighter = [has("medium") ? "medium rules warn" : "", has("low") ? "low rules log" : ""].filter(Boolean);
  const policy = lighter.length ? ` Critical and high rules block; ${andList(lighter)} by default, and the command runs.` : "";
  return `<div class="page-head pp"><div class="wrap pp-grid">
<div class="pp-main"><nav class="crumbs" aria-label="Breadcrumb"><a href="/packs/">Packs</a><span aria-hidden="true">/</span><a href="/packs/#cat-${p.category}">${escape(categoryName(p.category))}</a></nav>
<h1 class="d2">${escape(p.name)}</h1><p class="pp-id"><code>${escape(p.id)}</code>${copyButton(p.id)}</p><div class="pp-desc">${paras(p.description)}</div></div>
${tester(p)}
<div class="pp-side"><div class="pp-stats"><p><b>${p.destructive}</b><span>blocking rules</span></p><p><b>${p.safe}</b><span>safe patterns</span></p><div class="pp-sev">${sevBar(p, "wide")}${sevKey(counts)}</div></div>
<div class="pp-enable">${enable}</div>${words.length ? `<p class="pp-wakes"><span class="micro">Wakes on</span>${words.map((w) => `<code>${escape(w)}</code>`).join("")}</p>` : ""}</div>
</div></div>
<div class="wrap pp-body" data-pagefind-body>
<section class="pp-sec" aria-labelledby="pp-rules"><div class="pp-sec-head"><h2 id="pp-rules" class="d4">Rules <span class="pp-count">${rules.length}</span></h2>${
    counts.length > 1
      ? `<div class="seg sev-filter needs-js" role="group" aria-label="Show rules by severity" data-sev-filter><button type="button" data-v="all" aria-pressed="true">All <b>${rules.length}</b></button>${counts.map(([s, n]) => `<button type="button" data-v="${s}" aria-pressed="false"><i class="${s}" aria-hidden="true"></i>${SEVERITY[s]} <b>${n}</b></button>`).join("")}</div>`
      : ""
  }</div>
<p class="pp-sub">Each rule ID is <code>${escape(p.id)}:&lt;name&gt;</code>, for allowlists and <code>[policy.rules]</code>.${policy}</p>
<ol class="rule-list">${rules
    .map((r) => {
      const eg = byRule.get(r.name);
      return `<li class="rl ${r.severity}" data-sev="${r.severity}"><div class="rl-head"><h3 class="rl-name" id="${escape(anchors.get(r)!)}"><code>${escape(r.name)}</code></h3><span class="sev ${r.severity}">${SEVERITY[r.severity] ?? r.severity}</span></div><p class="rl-reason">${ticks(r.reason)}</p>${
        eg
          ? `<p class="rl-eg"><span class="micro">Blocks</span><code>${escape(eg.cmd)}</code><button type="button" class="rl-try needs-js" data-try data-cmd="${escape(eg.cmd)}" data-dialect="${eg.dialect}">Try it${icon("right")}</button></p>`
          : ""
      }${r.explanation ? `<details><summary>Explanation</summary><div class="rl-expl">${ticks(r.explanation)}</div></details>` : ""}</li>`;
    })
    .join("")}</ol></section>
${p.safeNames.length ? `<section class="pp-sec" aria-labelledby="pp-safe"><h2 id="pp-safe" class="d4">Safe patterns <span class="pp-count">${p.safeNames.length}</span></h2><p class="pp-sub">Checked first. A command that matches one is never blocked by this pack.</p><ul class="safe-list">${p.safeNames.map((s) => `<li><code>${escape(s)}</code></li>`).join("")}</ul></section>` : ""}
<nav class="pp-pager" aria-label="Other packs">${prev ? `<a href="${packUrl(prev.id)}">${icon("left")}<span><small>Previous</small>${escape(prev.name)}</span></a>` : "<span></span>"}${next ? `<a class="next" href="${packUrl(next.id)}"><span><small>Next</small>${escape(next.name)}</span>${icon("right")}</a>` : ""}</nav>
</div>`;
}
