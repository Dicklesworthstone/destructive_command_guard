/**
 * Tabs that follow the ARIA pattern: click or arrow keys move the selection, Home and End jump, and only the
 * selected tab is in the tab order. Panels are shown by the `on` class, so without scripts every panel stays visible.
 */
export function tabs(list: HTMLElement, onChange?: (panel: HTMLElement) => void) {
  const all = [...list.querySelectorAll<HTMLElement>('[role="tab"]')];
  const vertical = list.getAttribute("aria-orientation") === "vertical";
  const select = (tab: HTMLElement, focus: boolean) => {
    for (const t of all) {
      const on = t === tab;
      t.setAttribute("aria-selected", String(on));
      t.tabIndex = on ? 0 : -1;
      document.getElementById(t.getAttribute("aria-controls")!)?.classList.toggle("on", on);
    }
    if (focus) tab.focus();
    const panel = document.getElementById(tab.getAttribute("aria-controls")!);
    if (panel) onChange?.(panel);
  };
  for (const t of all) t.addEventListener("click", () => select(t, false));
  list.addEventListener("keydown", (e) => {
    const i = all.indexOf(document.activeElement as HTMLElement);
    if (i < 0) return;
    const prev = vertical ? "ArrowUp" : "ArrowLeft";
    const next = vertical ? "ArrowDown" : "ArrowRight";
    let to = -1;
    if (e.key === next) to = (i + 1) % all.length;
    else if (e.key === prev) to = (i - 1 + all.length) % all.length;
    else if (e.key === "Home") to = 0;
    else if (e.key === "End") to = all.length - 1;
    if (to < 0) return;
    e.preventDefault();
    select(all[to]!, true);
  });
  return { select: (i: number) => all[i] && select(all[i]!, false), count: all.length };
}

/** The JSON a figure carries, written by the build next to it. */
export const dataFor = <T>(root: HTMLElement, name: string): T =>
  JSON.parse(root.querySelector(`script[data-for="${name}"]`)?.textContent ?? "null") as T;

export const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

/**
 * `fn`, once: when the figure is actually on screen, or as soon as someone reaches for it. Figures mount about 700px
 * early; starting the engine's 2.4 MB download then would spend a phone's data on figures that only scroll past.
 */
export function whenSeen(root: HTMLElement, fn: () => void) {
  let done = false;
  const once = () => {
    if (done) return;
    done = true;
    seen.disconnect();
    fn();
  };
  const seen = new IntersectionObserver((entries) => entries.some((e) => e.isIntersecting) && once(), { threshold: 0.15 });
  seen.observe(root);
  // A tap or focus, not pointerdown, which a finger starting a scroll over the figure also sends.
  root.addEventListener("click", once, { once: true });
  root.addEventListener("focusin", once, { once: true });
}

/**
 * `fn`, once typing pauses. A live verdict on every keystroke flashes through half-typed commands: `git r` on the way
 * to `git reset` is an unknown git alias, which dcg blocks, so "Blocked" would blink mid-word.
 */
export function afterPause<A extends unknown[]>(fn: (...args: A) => void, ms = 170) {
  let timer = 0;
  return (...args: A) => {
    clearTimeout(timer);
    timer = window.setTimeout(() => fn(...args), ms);
  };
}

export const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/** dcg's own prose (pack descriptions, rule reasons and explanations) marks code with backticks: shown as code. */
export const ticks = (s: string) => esc(s).replace(/`([^`\n]+)`/g, "<code>$1</code>");

/** A command with the bytes a rule matched marked, as the server renders it. */
export function markSpan(s: string, span: [number, number] | null | undefined) {
  if (!span) return esc(s);
  const bytes = new TextEncoder().encode(s);
  const dec = new TextDecoder();
  const a = dec.decode(bytes.slice(0, span[0])).length;
  const b = dec.decode(bytes.slice(0, span[1])).length;
  if (b <= a) return esc(s);
  return `${esc(s.slice(0, a))}<mark>${esc(s.slice(a, b))}</mark>${esc(s.slice(b))}`;
}

export const ICON = {
  stop: '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M8.2 3h7.6L21 8.2v7.6L15.8 21H8.2L3 15.8V8.2z"/><path d="M8 12h8"/></svg>',
  check: '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>',
  cross: '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 7l10 10M17 7 7 17"/></svg>',
};
export const badge = (deny: boolean, small = false) =>
  deny
    ? `<span class="verdict deny${small ? " sm" : ""}">${ICON.stop}Blocked</span>`
    : `<span class="verdict allow${small ? " sm" : ""}">${ICON.check}Allowed</span>`;
