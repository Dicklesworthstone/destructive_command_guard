/**
 * The X-ray's stages, drawn from one `xray` answer (src/engine/types.ts). The server renders the first example with
 * this at build time and src/figures/xray.ts renders every later answer, so the two can never disagree on markup.
 *
 * Each stage is one public step of dcg's own pipeline: what the shell will execute and what is only data, the
 * wrappers it looks through, the separate commands, the text the rules never see, the code handed to an
 * interpreter, and the decision. A stage with nothing to do says so, dimmed, rather than disappearing, so the
 * figure keeps its shape from one command to the next.
 */
import type { XrayResult } from "../engine/types";

const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
const SEVERITY: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const KIND_LABEL: Record<string, string> = {
  executed: "Runs",
  argument: "Argument",
  data: "Data",
  inline_code: "Inline code",
  heredoc_body: "Heredoc body",
  comment: "Comment",
  unknown: "Unclear",
};
const ICON_STOP =
  '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8.2 3h7.6L21 8.2v7.6L15.8 21H8.2L3 15.8V8.2z"/><path d="M8 12h8"/></svg>';
const ICON_CHECK =
  '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>';

/** `text` with each range wrapped in a span of its class; ranges must not overlap. */
function paint(text: string, ranges: { start: number; end: number; cls: string; title?: string }[]) {
  let at = 0;
  let html = "";
  for (const r of [...ranges].sort((a, b) => a.start - b.start)) {
    if (r.start < at || r.end <= r.start) continue;
    html += esc(text.slice(at, r.start));
    html += `<span class="${r.cls}"${r.title ? ` title="${esc(r.title)}"` : ""}>${esc(text.slice(r.start, r.end))}</span>`;
    at = r.end;
  }
  return html + esc(text.slice(at));
}

const stage = (n: number, key: string, name: string, what: string, body: string, idle: boolean) =>
  `<li class="xr-stage${idle ? " idle" : ""}" data-k="${key}"><span class="xr-n" aria-hidden="true">${n}</span><div class="xr-label"><b>${name}</b><small>${what}</small></div><div class="xr-show">${body}</div></li>`;

export function xrayHtml(x: XrayResult) {
  const cmd = x.command;
  const v = x.verdict;
  const deny = v.decision === "deny";

  // 1. Read: every character, coloured by what the shell will do with it.
  const kinds = [...new Set(x.spans.map((s) => s.kind))];
  const read = `<code class="xr-line">${paint(
    cmd,
    x.spans.map((s) => ({ start: s.start, end: s.end, cls: `k-${s.kind}`, title: KIND_LABEL[s.kind] })),
  )}</code><p class="xr-key">${kinds.map((k) => `<span class="k-${k}">${KIND_LABEL[k] ?? k}</span>`).join("")}</p>`;

  // 2. Normalize: the wrappers it looks through, and the command as the shell will run it.
  const changed = x.normalized !== cmd;
  const wrappers = x.wrappers.stripped.map((w) => `<s class="xr-wrap">${esc(w.text)}</s>`).join("");
  const normalize = changed
    ? `<p class="xr-flow">${wrappers}${wrappers ? '<span class="xr-arrow" aria-hidden="true">→</span>' : ""}<code>${esc(x.normalized)}</code></p>`
    : `<p class="xr-none">Nothing to unwrap or unquote.</p>`;

  // 3. Split: the separate commands, with the operators between them.
  const segs = x.segments.filter((s) => s.end > s.start);
  const parts: string[] = [];
  segs.forEach((s, i) => {
    parts.push(`<code class="xr-seg">${esc(cmd.slice(s.start, s.end).trim())}</code>`);
    const sep = x.separators.find((p) => p.start >= s.end && (i + 1 >= segs.length || p.end <= segs[i + 1]!.start));
    if (sep && i + 1 < segs.length) parts.push(`<span class="xr-op">${esc(sep.op === "\n" ? "newline" : sep.op)}</span>`);
  });
  const split = segs.length > 1 ? `<p class="xr-flow">${parts.join("")}</p>` : `<p class="xr-none">One simple command.</p>`;

  // 4. Mask: what the rules match against, with inert text blanked out.
  const masked = x.matched.masked.filter((m) => m.end > m.start);
  const mask = masked.length
    ? `<code class="xr-line">${paint(
        cmd,
        masked.map((m) => ({ start: m.start, end: m.end, cls: "xr-masked", title: "Data: the rules never see this" })),
      )}</code><p class="xr-sub">${masked.length === 1 ? "One stretch" : `${masked.length} stretches`} of quoted data hidden from every rule.</p>`
    : `<p class="xr-none">No quoted data to hide.</p>`;

  // 5. Parse: code handed to an interpreter, read with that language's grammar.
  const span = v.span16;
  const items = x.embedded.items;
  const parse = items.length
    ? items
        .map((it) => {
          const at = it.body_start ?? -1;
          const hit = span && at >= 0 && span[0] >= at && span[1] <= at + it.body.length ? [span[0] - at, span[1] - at] : null;
          const body = hit ? paint(it.body, [{ start: hit[0]!, end: hit[1]!, cls: "xr-hit" }]) : esc(it.body);
          return `<div class="xr-code"><p class="xr-lang"><b>${esc(it.language)}</b>${esc(it.kind === "inline" ? "inline program" : it.kind)}${it.target ? ` for <code>${esc(it.target)}</code>` : ""}</p><pre><code>${body}</code></pre></div>`;
        })
        .join("")
    : `<p class="xr-none">No code handed to an interpreter.</p>`;

  // 6. Decide.
  const matched = deny && span ? `<p class="xr-sub">Matched <code class="xr-hit">${esc(cmd.slice(span[0], span[1]))}</code></p>` : "";
  const decide = deny
    ? `<p class="xr-verdict"><span class="verdict deny sm">${ICON_STOP}Blocked</span><code class="rule">${esc(v.rule_id ?? "")}</code>${v.severity ? `<span class="sev ${esc(v.severity)}">${SEVERITY[v.severity] ?? v.severity}</span>` : ""}</p>${matched}`
    : `<p class="xr-verdict"><span class="verdict allow sm">${ICON_CHECK}Allowed</span></p><p class="xr-sub">${x.quick_rejected ? "No word in it that any enabled pack watches, so it left after one scan." : "Every rule checked; none matched what will run."}</p>`;

  return `<ol class="xr-stages">${[
    stage(1, "read", "Read", "What runs, and what is only data", read, false),
    stage(2, "normalize", "Normalize", "Wrappers, quotes and paths resolved", normalize, !changed),
    stage(3, "split", "Split", "Each command on its own", split, segs.length <= 1),
    stage(4, "mask", "Mask", "Quoted text the rules never see", mask, !masked.length),
    stage(5, "parse", "Parse", "Code inside the command", parse, !items.length),
    stage(6, "decide", "Decide", `In ${(x.elapsed_us / 1000).toFixed(2)} ms`, decide, false),
  ].join("")}</ol>`;
}
