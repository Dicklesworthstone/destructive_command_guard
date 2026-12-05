/** The verdict inspector under the hero: pick a command, or click one in the stream, and read what dcg decided. */
import { verifyCommand } from "../verify";
import { badge, dataFor, esc, markSpan } from "./tabs";

const COPY_ICON =
  '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="8.5" y="8.5" width="11" height="11" rx="2"/><path d="M15.5 8.5V6a1.5 1.5 0 0 0-1.5-1.5H6A1.5 1.5 0 0 0 4.5 6v8A1.5 1.5 0 0 0 6 15.5h2.5"/></svg>';
const verify = (cmd: string) => {
  const v = verifyCommand(cmd);
  return `<div class="c-verify"><span class="micro">Check it yourself</span><code data-c-verify>${esc(v)}</code><button type="button" class="copy" data-copy="${esc(v)}" aria-label="Copy to clipboard">${COPY_ICON}<span>Copy</span></button></div>`;
};

interface Row {
  id: string;
  cmd: string;
  decision: "deny" | "allow";
  rule: string;
  severity: string;
  reason: string;
  note: string;
  span: [number, number] | null;
}

export default function mount(root: HTMLElement) {
  const groups = dataFor<{ label: string; rows: Row[] }[]>(root, "console");
  const rows = groups.flatMap((g) => g.rows);
  const select = root.querySelector<HTMLSelectElement>("[data-c-select]")!;
  const cmd = root.querySelector<HTMLElement>("[data-c-cmd]")!;
  const out = root.querySelector<HTMLElement>("[data-c-out]")!;
  let at = Math.max(0, select.selectedIndex);

  const show = (i: number, from: "select" | "step" | "stream") => {
    at = (i + rows.length) % rows.length;
    const r = rows[at]!;
    if (from !== "select") select.selectedIndex = at;
    cmd.innerHTML = markSpan(r.cmd, r.span);
    out.innerHTML =
      r.decision === "deny"
        ? `${badge(true)}<p class="c-rule"><code>${esc(r.rule)}</code><span class="sev ${esc(r.severity.toLowerCase())}">${esc(r.severity)}</span></p><p class="c-reason">${esc(r.reason)}</p>${r.note ? `<p class="c-note">${esc(r.note)}</p>` : ""}${verify(r.cmd)}`
        : `${badge(false)}<p class="c-rule"><span class="none">No rule matched</span></p><p class="c-reason">dcg exits without a word, and the command runs.</p>${r.note ? `<p class="c-note">${esc(r.note)}</p>` : ""}${verify(r.cmd)}`;
    root.classList.remove("flash");
    void root.offsetWidth;
    root.classList.add("flash");
  };
  select.addEventListener("change", () => show(select.selectedIndex, "select"));
  root.querySelector("[data-c-prev]")!.addEventListener("click", () => show(at - 1, "step"));
  root.querySelector("[data-c-next]")!.addEventListener("click", () => show(at + 1, "step"));
  document.addEventListener("dcg:inspect", (e) => {
    const i = rows.findIndex((r) => r.id === (e as CustomEvent<string>).detail);
    if (i < 0) return;
    show(i, "stream");
    // On a phone the console is usually below the screen when a chip is tapped; bring the answer into view.
    const box = root.getBoundingClientRect();
    if (box.top > innerHeight - 80 || box.bottom < 80)
      root.scrollIntoView({ block: "nearest", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  });
}
