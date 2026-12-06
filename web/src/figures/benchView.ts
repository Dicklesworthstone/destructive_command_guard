/**
 * The speed figure, drawn from per-command evaluation times. The build renders it from the same commands run through
 * the same engine in Bun; src/figures/bench.ts redraws it as the browser's own run comes in.
 */
import type { BatchResult } from "../engine/types";

/** Histogram bins, in microseconds: each bin holds times from its edge up to the next. */
export const EDGES = [0, 25, 50, 100, 250, 500, 1000, 2500];
const LABELS = ["< 25 µs", "25–50 µs", "50–100 µs", "0.1–0.25 ms", "0.25–0.5 ms", "0.5–1 ms", "1–2.5 ms", "≥ 2.5 ms"];

export interface BenchStats {
  n: number;
  blocked: number;
  p50: number;
  p95: number;
  p99: number;
  /** Commands per second, from the summed evaluation times. */
  rate: number;
  bins: number[];
}

export const binOf = (us: number) => {
  let i = EDGES.length - 1;
  while (i > 0 && us < EDGES[i]!) i--;
  return i;
};

export function summarize(results: Pick<BatchResult, "decision" | "elapsed_us">[]): BenchStats {
  const times = results.map((r) => r.elapsed_us).sort((a, b) => a - b);
  const at = (q: number) => times[Math.min(times.length - 1, Math.floor(q * times.length))] ?? 0;
  const total = times.reduce((s, t) => s + t, 0);
  const bins = EDGES.map(() => 0);
  for (const t of times) bins[binOf(t)]!++;
  return {
    n: results.length,
    blocked: results.filter((r) => r.decision === "deny").length,
    p50: at(0.5),
    p95: at(0.95),
    p99: at(0.99),
    rate: total ? Math.round(results.length / (total / 1e6)) : 0,
    bins,
  };
}

export const ms = (us: number) => (us < 1000 ? `${(us / 1000).toFixed(us < 100 ? 3 : 2)} ms` : `${(us / 1000).toFixed(1)} ms`);
const n = (x: number) => x.toLocaleString("en-US");

/** The numbers and the bars. `mode` says whose run they are: the build's, or the browser's. */
export function benchHtml(s: BenchStats, total: number, mode: "build" | "live") {
  const peak = Math.max(1, ...s.bins);
  const bars = s.bins
    .map(
      (c, i) =>
        `<li class="bn-bar" style="--h:${(c / peak).toFixed(4)}"><span class="bn-c" data-bn-c>${n(c)}</span><i aria-hidden="true"></i><span class="bn-l">${LABELS[i]}</span></li>`,
    )
    .join("");
  return `<div class="bench" data-mode="${mode}">
<div class="bn-stats">
<div><b data-bn="n">${n(s.n)}</b><span>commands judged</span></div>
<div><b data-bn="p50">${ms(s.p50)}</b><span>median per command</span></div>
<div><b data-bn="p99">${ms(s.p99)}</b><span>99th percentile</span></div>
<div><b data-bn="rate">${n(s.rate)}</b><span>commands a second</span></div>
<div><b data-bn="blocked">${n(s.blocked)}</b><span>blocked</span></div>
</div>
<ol class="bn-hist" aria-label="How many commands took each length of time">${bars}</ol>
<div class="bn-foot"><div class="bn-progress" aria-hidden="true"><i style="--p:${(s.n / Math.max(1, total)).toFixed(4)}"></i></div><p class="bn-status" data-bn-status aria-live="polite">${mode === "build" ? "Measured with the same engine when this page was built. It runs again in your browser as it scrolls into view." : "Measured live in your browser."}</p><button type="button" class="btn sm needs-js" data-bn-run>Run it again</button></div>
</div>`;
}
