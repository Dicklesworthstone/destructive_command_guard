/**
 * The speed figure, live: when it comes into view, the 3,000 corpus commands go through the engine in the worker in
 * chunks, and the numbers and bars follow each chunk. Bars move by transform alone, so the compositor animates them
 * and a run costs the page no layout.
 */
import { benchItems, benchUrl, engine } from "../engine/client";
import type { BatchResult } from "../engine/types";
import { ms, summarize } from "./benchView";
import { reducedMotion } from "./tabs";

export default function mount(root: HTMLElement) {
  const bars = [...root.querySelectorAll<HTMLElement>(".bn-bar")];
  const counts = bars.map((b) => b.querySelector<HTMLElement>("[data-bn-c]")!);
  const stat = (k: string) => root.querySelector<HTMLElement>(`[data-bn="${k}"]`)!;
  const status = root.querySelector<HTMLElement>("[data-bn-status]")!;
  const progress = root.querySelector<HTMLElement>(".bn-progress i")!;
  const again = root.querySelector<HTMLButtonElement>("[data-bn-run]")!;
  const reduced = reducedMotion();
  let running = false;

  /**
   * While the run is going only the bars and the progress line move, and they move by transform, so a redraw costs a
   * style pass and no layout. The numbers are text: they change once, at the end, so the page is laid out once.
   */
  const draw = (results: Pick<BatchResult, "decision" | "elapsed_us">[], total: number, final: boolean) => {
    const s = summarize(results);
    progress.style.setProperty("--p", (s.n / total).toFixed(4));
    // The run starts on its own as the figure scrolls in; with reduced motion only the progress line moves meanwhile.
    if (!final && reduced) return;
    const peak = Math.max(1, ...s.bins);
    s.bins.forEach((c, i) => bars[i]!.style.setProperty("--h", (c / peak).toFixed(4)));
    if (!final) return;
    s.bins.forEach((c, i) => (counts[i]!.textContent = c.toLocaleString("en-US")));
    stat("n").textContent = s.n.toLocaleString("en-US");
    stat("p50").textContent = ms(s.p50);
    stat("p99").textContent = ms(s.p99);
    stat("rate").textContent = s.rate.toLocaleString("en-US");
    stat("blocked").textContent = s.blocked.toLocaleString("en-US");
  };

  const run = async () => {
    if (running) return;
    running = true;
    again.disabled = true;
    status.textContent = "Judging 3,000 commands live in your browser…";
    try {
      const items = benchItems(await (await fetch(benchUrl())).json());
      const seen: Pick<BatchResult, "decision" | "elapsed_us">[] = [];
      let timer = 0;
      const started = performance.now();
      await engine.batch(items, {
        chunk: 150,
        onProgress: (p) => {
          for (const r of p.results) seen.push(r);
          // About eight redraws a second, however fast the chunks come; the bars' transitions fill in between.
          timer ||= window.setTimeout(() => ((timer = 0), draw(seen, items.length, false)), 120);
        },
      });
      clearTimeout(timer);
      draw(seen, items.length, true);
      const wall = performance.now() - started;
      root.querySelector(".bench")!.setAttribute("data-mode", "live");
      status.textContent = `Measured live in your browser: ${items.length.toLocaleString("en-US")} commands in ${Math.round(wall)} ms.`;
    } catch {
      status.textContent = "The live engine didn’t start here; these numbers are from the same engine when the page was built.";
    } finally {
      running = false;
      again.disabled = false;
    }
  };

  again.addEventListener("click", () => void run());
  const seen = new IntersectionObserver(
    (entries) => {
      if (!entries.some((e) => e.isIntersecting)) return;
      seen.disconnect();
      void run();
    },
    { threshold: 0.3 },
  );
  seen.observe(root);
}
