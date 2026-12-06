/**
 * The site's share cards: what each one shows, drawn from the recorded data and the engine's verdicts. src/stills.ts
 * draws them in Chrome (`bun run stills`) into media/share/; src/build.ts points each page's og:image and
 * twitter:image at its card; src/check.ts fails the build when a card on disk was drawn from other content than this
 * module now produces (media/share/cards.json holds each card's content hash).
 *
 * Open Graph cards are 1200 × 630. X shows large cards at 2:1, so the home page and the pack index also get a
 * 1200 × 600 version laid out for that shape; a pack page's card keeps its important content inside the middle
 * 600 px, so it survives X's crop.
 */
import { agents } from "./agents";
import { byCategory, categoryName } from "./catalogue";
import { byId } from "./corpus";
import { packs, release, shown, totals, type Pack } from "./data";
import { escape, mark } from "./layout";
import { anchorExamples, severityCounts } from "./packExamples";

export interface Card {
  /** The file's name under media/share/, without the extension. */
  file: string;
  width: number;
  height: number;
  /** The card's markup, styled by src/stills.ts. */
  html: string;
  alt: string;
}

const n = (x: number) => x.toLocaleString("en-US");
const SEV = ["critical", "high", "medium", "low"] as const;
const STOP = `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M8.2 3h7.6L21 8.2v7.6L15.8 21H8.2L3 15.8V8.2z"/><path d="M8 12h8"/></svg>`;
const CHECK = `<svg class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>`;
const short = (s: string, max: number) => (s.length > max ? `${s.slice(0, max - 1)}…` : s);

/** One line of the session panel: a command and what dcg did with it. */
function line(id: string) {
  const x = shown(byId.get(id)!);
  const deny = x.decision === "deny";
  const rule = (x.ruleId ?? "").split(":")[1] ?? "";
  return `<div class="ln ${deny ? "no" : "ok"}"><span class="ps">$</span><code>${escape(short(x.cmd.split("\n")[0]!, 34))}</code><span class="v">${deny ? `${STOP}${escape(rule)}` : `${CHECK}runs`}</span></div>`;
}

function homeCard(width: number, height: number): Card {
  const facts = [
    [n(totals.destructive), "rules"],
    [n(totals.packs), "packs"],
    [String(agents.length), "agents"],
    ["7", "languages"],
    ["< 1 ms", "typical check"],
  ];
  const reset = shown(byId.get("reset-hard")!);
  const html = `<div class="card home${height < 630 ? " x" : ""}" style="--h:${height}px">
<div class="glow"></div><div class="beam"></div>
<header><span class="brand">${mark}<b>dcg</b></span><span class="tag">Destructive Command Guard</span></header>
<div class="split">
<div class="pitch"><h1><span>Stop the</span><span>commands you</span><span><em>can’t undo.</em></span></h1><p>The open-source guard between AI coding agents and the shell.</p></div>
<div class="term"><div class="bar"><i></i><i></i><i></i><span>agent session</span></div>
${line("status")}${line("cargo-test")}
<div class="ln no big"><span class="ps">$</span><code>${escape(reset.cmd)}</code></div>
<div class="verdict-row"><span class="pill no">${STOP}Blocked</span><code class="rule">${escape(reset.ruleId ?? "")}</code><span class="sev critical">Critical</span></div>
<div class="safer">Try instead <code>git stash</code></div>
${line("quote-split")}${line("py-rmtree")}${line("lease")}
</div></div>
<footer><div class="facts">${facts.map(([v, l]) => `<span><b>${v}</b>${l}</span>`).join("")}</div><span class="url">dcg-tool.com</span></footer>
</div>`;
  return {
    file: width === 1200 && height === 600 ? "home-x" : "home",
    width,
    height,
    html,
    alt: `dcg: Stop the commands you can’t undo. An agent session where git status and cargo test run, git reset --hard is blocked by core.git:reset-hard with git stash suggested, and disguised deletions are blocked. ${n(totals.destructive)} rules, ${n(totals.packs)} packs, ${agents.length} agents.`,
  };
}

function indexCard(width: number, height: number): Card {
  const all = packs.flatMap((p) => p.rules);
  const sev = SEV.map((s) => all.filter((r) => r.severity === s).length);
  // Policy presets are opt-in team settings, not tools, so the card leaves them out.
  const cats = byCategory
    .filter((c) => c.packs.length && c.id !== "careful_company_running_windows" && c.id !== "strict_git")
    .sort((a, b) => b.packs.reduce((s, p) => s + p.destructive, 0) - a.packs.reduce((s, p) => s + p.destructive, 0))
    .slice(0, 10);
  const html = `<div class="card index${height < 630 ? " x" : ""}" style="--h:${height}px">
<div class="glow"></div>
<header><span class="brand">${mark}<b>dcg</b></span><span class="tag">Packs · release ${escape(release.version)}</span></header>
<h1><b>${n(totals.packs)}</b> packs. <em>${n(totals.destructive)} rules.</em></h1>
<p class="lead">Git, files and disks from the start. Databases, Kubernetes, cloud, Terraform and more, one line away.</p>
<div class="cats">${cats.map((c) => `<span><b>${n(c.packs.reduce((s, p) => s + p.destructive, 0))}</b>${escape(c.name)}</span>`).join("")}</div>
<div class="sevbar">${SEV.map((s, i) => `<i class="${s}" style="flex:${sev[i]}"></i>`).join("")}</div>
<div class="sevkey">${SEV.map((s, i) => `<span class="${s}"><i></i>${n(sev[i]!)} ${s}</span>`).join("")}</div>
<footer><span class="url">dcg-tool.com/packs</span></footer>
</div>`;
  return {
    file: height === 600 ? "packs-x" : "packs",
    width,
    height,
    html,
    alt: `dcg packs: ${n(totals.packs)} packs with ${n(totals.destructive)} blocking rules across git, filesystems, databases, Kubernetes, containers, cloud CLIs and more, with the rules' severity mix.`,
  };
}

function packCard(p: Pack): Card {
  const counts = Object.fromEntries(severityCounts(p)) as Record<string, number>;
  const ex = anchorExamples(p).block;
  const prompt = ex.dialect === "ps" ? "PS&gt;" : "$";
  const html = `<div class="card pack" style="--h:630px">
<div class="glow"></div>
<header><span class="brand">${mark}<b>dcg</b></span><span class="tag">${escape(categoryName(p.category))} pack</span></header>
<div class="ptitle"><div><h1${p.name.length > 20 ? ` style="font-size:${p.name.length > 30 ? 54 : 66}px"` : ""}>${escape(p.name)}</h1><code class="pid">${escape(p.id)}</code></div><div class="count"><b>${p.destructive}</b><span>blocking rules</span></div></div>
<div class="term one"><div class="ln no big"><span class="ps">${prompt}</span><code>${escape(short(ex.cmd.split("\n")[0]!, 52))}</code></div>
<div class="verdict-row"><span class="pill no">${STOP}Blocked</span><code class="rule">${escape(ex.rule ?? "")}</code>${ex.severity ? `<span class="sev ${escape(ex.severity)}">${escape(ex.severity)}</span>` : ""}</div></div>
<div class="sevbar">${SEV.map((s) => `<i class="${s}" style="flex:${counts[s] ?? 0}"></i>`).join("")}</div>
<div class="sevkey">${SEV.filter((s) => counts[s]).map((s) => `<span class="${s}"><i></i>${counts[s]} ${s}</span>`).join("")}${p.safe ? `<span class="safe"><i></i>${p.safe} safe patterns</span>` : ""}</div>
<footer><span class="url">dcg-tool.com/packs/${escape(p.id)}</span>${p.enabled ? `<span class="on">On by default</span>` : `<span class="off">One line to turn on</span>`}</footer>
</div>`;
  return {
    file: `packs/${p.id}`,
    width: 1200,
    height: 630,
    html,
    alt: `dcg’s ${p.name} pack (${p.id}): ${p.destructive} blocking rules. Example: ${ex.cmd.split("\n")[0]} is blocked by ${ex.rule}.`,
  };
}

/** What a card shows, as one hash: its markup and its size. The card stylesheet (src/stills.ts) is not in it, so
 * restyling the cards takes a `bun run stills` by hand, but a change in the data never goes unnoticed. */
export const cardHash = (card: { html: string; width: number; height: number }) => Bun.hash(`${card.width}x${card.height}\n${card.html}`).toString(16);

/** Every card the site uses, in drawing order. */
export function shareCards(): Card[] {
  return [homeCard(1200, 630), homeCard(1200, 600), indexCard(1200, 630), indexCard(1200, 600), ...packs.map(packCard)];
}
