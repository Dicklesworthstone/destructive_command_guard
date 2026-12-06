/**
 * The pack builder: filter the list, tick packs, read the config it produces, look inside any pack, and try commands
 * against exactly the ticked packs with dcg's own engine (src/figures/packTester.ts).
 */
import type { Dialect, TestResult } from "../engine/client";
import { configToml } from "../packConfig";
import { chipHtml, mountTester, noteHtml, proofHtml, sevBarHtml } from "./packTester";
import { dataFor, esc, ticks } from "./tabs";

/** A pack as the build describes it to the builder (src/chapters/packs.ts). */
export interface BuilderPack {
  id: string;
  name: string;
  cat: string;
  desc: string;
  on: boolean;
  core: boolean;
  n: number;
  safe: number;
  sev: [severity: string, count: number][];
  /** The pack's blocked and allowed example: command, decision with the pack on, shell. */
  ex: [cmd: string, decision: string, dialect: string][];
}
interface Data {
  version: string;
  packs: BuilderPack[];
  defaults: string[];
  suggestable: string[];
  start: string;
}

const ARROW =
  '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg>';

/** The detail panel for one pack. The build renders the first one with this too. */
export const detailHtml = (p: Pick<BuilderPack, "id" | "name" | "cat" | "desc" | "n" | "safe" | "sev">) =>
  `<p class="pk-d-cat">${esc(p.cat)}</p><div class="pk-d-name"><h4>${esc(p.name)}</h4><code>${esc(p.id)}</code></div><p class="pk-d-desc">${ticks(p.desc)}</p><div class="pk-d-stats">${sevBarHtml(p.sev)}<span class="pk-d-n"><b>${p.n}</b> rules · <b>${p.safe}</b> safe</span><a class="more" href="/packs/${encodeURIComponent(p.id)}/">All rules${ARROW}</a></div>`;

/** Chips shown at most, two per pack, newest ticks first: a row that stays easy to scan. */
const MAX_PACKS = 6;

export default function mount(root: HTMLElement) {
  const { version, packs, defaults, suggestable, start } = dataFor<Data>(root, "builder");
  const byId = new Map(packs.map((p) => [p.id, p]));
  const detail = root.querySelector<HTMLElement>("[data-detail]")!;
  const said = root.querySelector<HTMLElement>("[data-said]")!;
  const config = root.querySelector<HTMLElement>("[data-config]")!;
  const copyBtn = root.querySelector<HTMLButtonElement>(".pk-config button[data-copy]")!;
  const filter = root.querySelector<HTMLInputElement>("[data-filter]")!;
  const count = root.querySelector<HTMLElement>("[data-count]")!;
  const chips = root.querySelector<HTMLElement>("[data-chips]")!;
  const rows = [...root.querySelectorAll<HTMLElement>(".pk-row")];
  const groups = [...root.querySelectorAll<HTMLElement>(".pk-group")];
  const box = (id: string) => root.querySelector<HTMLInputElement>(`#pk-${CSS.escape(id)}`)!;

  /** Ticked packs, most recently ticked first. Defaults that were never touched follow in page order. */
  const recent: string[] = [start];
  const ticked = () => new Set(rows.filter((r) => r.querySelector<HTMLInputElement>("input")!.checked).map((r) => r.dataset.pack!));
  /** What the engine is asked to add: the browser always runs the defaults, as a fresh install does. */
  const extra = () => [...ticked()].filter((id) => !byId.get(id)!.on);

  const tester = mountTester(
    root.querySelector<HTMLElement>("[data-tester]")!,
    version,
    {
      packs: extra,
      follow: async (v: TestResult, ask) => {
        const on = ticked();
        if (v.decision === "deny" && v.pack_id && byId.has(v.pack_id)) {
          const p = byId.get(v.pack_id)!;
          if (p.on && !on.has(p.id)) return noteHtml(`<b>${esc(p.name)}</b> is unticked, but this page always runs the three default packs.`);
          if (p.on) return noteHtml(`<b>${esc(p.name)}</b> is on in every install${p.core ? "" : " by default"}.`);
          const without = await ask(extra().filter((id) => id !== p.id));
          return proofHtml(`Untick <b>${esc(p.name)}</b> and`, without);
        }
        if (v.decision === "allow" && suggestable.length) {
          // Would a pack that is off stop it? One more question, with every pack a team might turn on.
          const wide = await ask([...new Set([...extra(), ...suggestable])]);
          const q = wide.pack_id ? byId.get(wide.pack_id) : undefined;
          if (wide.decision === "deny" && q && !on.has(q.id))
            return `<div class="lt-hint"><p>Tick <b>${esc(q.name)}</b> and dcg blocks this as <code class="rule">${esc(wide.rule_id ?? "")}</code>.</p><button type="button" class="btn sm" data-tick="${esc(q.id)}">Tick ${esc(q.name)}</button></div>`;
        }
        return "";
      },
    },
    { warmWhenNear: true },
  );

  const update = () => {
    const checked = ticked();
    // Packs that are off by default go in `enabled` when ticked; default packs (other than core) go in `disabled`
    // when unticked. Rows follow the page's order, so the lists do too.
    const order = rows.map((r) => byId.get(r.dataset.pack!)!);
    const enabled = order.filter((p) => !p.on && checked.has(p.id)).map((p) => p.id);
    const disabled = order.filter((p) => p.on && !p.core && !checked.has(p.id)).map((p) => p.id);
    const text = configToml({ enabled, disabled, defaults });
    config.textContent = text;
    copyBtn.dataset.copy = text;
  };
  const drawChips = () => {
    const on = ticked();
    const order = [...recent.filter((id) => on.has(id)), ...rows.map((r) => r.dataset.pack!).filter((id) => on.has(id) && !recent.includes(id))];
    chips.innerHTML = order
      .slice(0, MAX_PACKS)
      .flatMap((id) => byId.get(id)!.ex.map(([cmd, decision, dialect]) => chipHtml(cmd, decision, dialect)))
      .join("");
    chips.scrollLeft = 0;
    tester.press();
  };
  const show = (id: string) => {
    const p = byId.get(id)!;
    for (const b of root.querySelectorAll(".pk-pick")) b.setAttribute("aria-pressed", String((b as HTMLElement).dataset.show === id));
    detail.innerHTML = detailHtml(p);
    // The detail box changes; a screen reader hears only which pack it now shows.
    said.textContent = `${p.name}: ${p.n} blocking rules. Details shown.`;
  };

  /** Set when a tick comes from the tester's own suggestion, which must not replace the command being judged. */
  let fromHint = false;
  root.addEventListener("change", (e) => {
    if (!(e.target instanceof HTMLInputElement) || e.target.type !== "checkbox") return;
    const row = e.target.closest<HTMLElement>(".pk-row");
    if (!row) return;
    const id = row.dataset.pack!;
    recent.splice(0, recent.length, ...recent.filter((x) => x !== id));
    if (e.target.checked) recent.unshift(id);
    update();
    drawChips();
    if (e.target.checked) show(id);
    // A fresh tick puts that pack's destructive example in the field, unless the reader typed their own command,
    // which is judged again with the new packs instead.
    const ex = byId.get(id)!.ex[0];
    if (e.target.checked && tester.pristine && !fromHint && ex) tester.load(ex[0], ex[2] as Dialect);
    else tester.judge();
  });
  root.addEventListener("click", (e) => {
    const t = e.target instanceof Element ? e.target : null;
    const b = t?.closest<HTMLElement>(".pk-pick");
    if (b) show(b.dataset.show!);
    const tick = t?.closest<HTMLElement>("[data-tick]");
    if (tick) {
      const input = box(tick.dataset.tick!);
      if (!input.checked) {
        input.checked = true;
        fromHint = true;
        input.dispatchEvent(new Event("change", { bubbles: true }));
        fromHint = false;
      }
      // The button goes when the verdict is redrawn. A keyboard press (detail 0) keeps its place in the tester's
      // field; a tap there would raise a phone's keyboard.
      if (e.detail === 0) root.querySelector<HTMLElement>("[data-t-input]")?.focus();
    }
  });
  filter.addEventListener("input", () => {
    const q = filter.value.trim().toLowerCase();
    let n = 0;
    for (const r of rows) {
      const hit = !q || r.dataset.text!.includes(q);
      r.hidden = !hit;
      if (hit) n++;
    }
    for (const g of groups) g.hidden = !g.querySelector(".pk-row:not([hidden])");
    count.textContent = q ? `${n} of ${rows.length} packs` : `${rows.length} packs`;
  });
  // Reaching for the list means a tick, and a question for the engine, is close.
  filter.addEventListener("focus", tester.wake, { once: true });
  // A mouse over the list, or a tap; not a finger starting a scroll, which also sends pointerenter.
  const list = root.querySelector("[data-groups]")!;
  list.addEventListener("pointerenter", (e) => (e as PointerEvent).pointerType === "mouse" && tester.wake(), { passive: true });
  list.addEventListener("click", tester.wake, { once: true });
  update();
}
