/**
 * The hero: commands from an agent session move toward the gate. Allowed ones pass to the shell; blocked ones stop,
 * the barrier arm drops across their lane, and the rule they hit is shown. Every verdict is a recording.
 *
 * One animation frame loop moves every chip on the stream's own clock. It stops when the figure is off screen, when
 * the tab is hidden, or when the reader presses pause. With reduced motion the server-drawn still stays, and its
 * chips can still be clicked to inspect them.
 */
import { dataFor, esc, reducedMotion } from "./tabs";

interface Item {
  id: string;
  cmd: string;
  deny: boolean;
  rule: string;
}
interface Chip {
  item: Item;
  el: HTMLElement;
  lane: number;
  x: number;
  /** The x its transform shows; NaN until the first write. */
  drawn: number;
  w: number;
  state: "come" | "stop" | "drop" | "gone";
  since: number;
  counted: boolean;
}

const GAP = 14;
const HOLD = 1900;
const DROP = 420;
const shorten = (s: string, n: number) => {
  const line = s.split("\n")[0]!;
  return line.length > n ? line.slice(0, n - 1) + "…" : line;
};
/** The same markup as chipRule in src/home.ts: the pack part can hide on phones. */
const ruleLabel = (rule: string) => {
  const at = rule.lastIndexOf(":");
  return `<b class="chip-rule" title="${esc(rule)}"><span class="rp">${esc(rule.slice(0, at + 1))}</span>${esc(rule.slice(at + 1))}</b>`;
};
const inspect = (id: string) => document.dispatchEvent(new CustomEvent("dcg:inspect", { detail: id }));

export default function mount(root: HTMLElement) {
  const field = root.querySelector<HTMLElement>(".lanes")!;
  if (reducedMotion()) {
    // The still stays, and nothing moves, so there is nothing to pause.
    for (const chip of field.querySelectorAll<HTMLElement>(".chip[data-id]")) chip.addEventListener("click", () => inspect(chip.dataset.id!));
    root.querySelector("[data-pause]")?.setAttribute("hidden", "");
    root.classList.add("clickable");
    return;
  }
  const items = dataFor<Item[]>(root, "stream");
  const pause = root.querySelector<HTMLButtonElement>("[data-pause]")!;
  const count = { ran: root.querySelector<HTMLElement>('[data-n="ran"]')!, stopped: root.querySelector<HTMLElement>('[data-n="stopped"]')! };
  const brand = document.querySelector<HTMLElement>(".top .brand");
  for (const el of field.querySelectorAll(".chip, .arm")) el.remove();

  const read = () => {
    const s = getComputedStyle(root);
    return { lanes: Number(s.getPropertyValue("--lanes")) || 5, gate: Number(s.getPropertyValue("--gate")) || 0.6 };
  };
  let { lanes, gate: gateAt } = read();
  let width = field.clientWidth;
  let gate = width * gateAt;
  const arms: HTMLElement[] = [];
  const buildArms = () => {
    for (const a of arms) a.remove();
    arms.length = 0;
    for (let i = 0; i < lanes; i++) {
      const a = document.createElement("span");
      a.className = "arm";
      a.style.setProperty("--lane", String(i));
      field.append(a);
      arms.push(a);
    }
  };
  buildArms();

  let chips: Chip[] = [];
  let next = 0;
  let ran = 0;
  let stopped = 0;
  let clock = 0;
  let last = 0;
  let sinceSpawn = 1e9;
  let frame = 0;
  let flash = 0;
  let userPaused = false;
  let visible = false;
  let warming = true;
  const speed = () => Math.max(70, Math.min(120, width / 6.2));
  const maxChars = () => (width < 420 ? 22 : width < 560 ? 26 : 32);
  // The wide scene has more lanes and longer ones, so it needs commands more often to look like a busy session.
  const spawnEvery = () => (width < 560 ? 1250 : width > 700 ? 700 : 980);

  const make = (item: Item) => {
    const el = document.createElement("span");
    el.className = "chip come";
    el.innerHTML = esc(shorten(item.cmd, maxChars()));
    el.addEventListener("click", () => inspect(item.id));
    return el;
  };
  // Chips for the next items, made and measured together, in the order spawn() takes them. Only warm() fills this,
  // and it empties it before it returns: a width read in one task can be stale in the next (a web font may land in
  // between), while within the warm-up nothing that sizes a new chip changes.
  let ahead: { el: HTMLElement; w: number }[] = [];
  const measureAhead = (n: number) => {
    const els = Array.from({ length: n }, (_, i) => make(items[(next + i) % items.length]!));
    field.append(...els);
    // One layout for all of them, where measuring each as it spawns would lay out the field once per chip.
    ahead = els.map((el) => ({ el, w: el.offsetWidth }));
    for (const el of els) el.remove();
  };
  /** Writes a chip's transform only when its x moved since the last write; nothing is written during the warm-up. */
  const draw = (c: Chip) => {
    if (warming || c.x === c.drawn) return;
    c.drawn = c.x;
    c.el.style.transform = `translate3d(${c.x}px,0,0)`;
  };

  function spawn() {
    // The lane with the most room at its start, if any has room.
    let best = -1;
    let room = -Infinity;
    for (let lane = 0; lane < lanes; lane++) {
      const r = chips.filter((c) => c.lane === lane).reduce((m, c) => Math.min(m, c.x - GAP), Infinity);
      if (r > room) {
        room = r;
        best = lane;
      }
    }
    if (best < 0 || room < 40) return;
    const item = items[next++ % items.length]!;
    const made = ahead.shift();
    const el = made?.el ?? make(item);
    el.style.setProperty("--lane", String(best));
    el.title = item.cmd;
    field.append(el);
    const w = made?.w ?? el.offsetWidth;
    const chip: Chip = { item, el, lane: best, x: -w - 8, drawn: NaN, w, state: "come", since: clock, counted: false };
    draw(chip);
    chips.push(chip);
  }

  function step(now: number) {
    frame = 0;
    const dt = Math.min(0.05, (now - (last || now)) / 1000);
    last = now;
    clock += dt * 1000;
    sinceSpawn += dt * 1000;
    if (sinceSpawn > spawnEvery()) {
      spawn();
      sinceSpawn = 0;
    }
    const v = speed();
    for (let lane = 0; lane < lanes; lane++) {
      // Front to back, so each chip can stop behind the one ahead.
      const inLane = chips.filter((c) => c.lane === lane).sort((a, b) => b.x - a.x);
      let limit = Infinity;
      let armDown = false;
      for (const c of inLane) {
        if (c.state === "come") {
          let nx = c.x + v * dt;
          if (c.item.deny) nx = Math.min(nx, gate - c.w - 6);
          nx = Math.min(nx, limit - c.w - GAP);
          c.x = Math.max(c.x, nx);
          if (c.item.deny && c.x >= gate - c.w - 6.5) {
            c.state = "stop";
            c.since = clock;
            c.el.classList.add("stop");
            c.el.insertAdjacentHTML("beforeend", ruleLabel(c.item.rule));
            stopped++;
            count.stopped.textContent = String(stopped);
            if (!warming) {
              // One timer for every flash, so a second block extends the first instead of cutting it short.
              clearTimeout(flash);
              brand?.classList.add("blocking");
              root.classList.add("blocking");
              flash = window.setTimeout(() => {
                brand?.classList.remove("blocking");
                root.classList.remove("blocking");
              }, 700);
            }
          }
          if (!c.item.deny && !c.counted && c.x > gate) {
            c.counted = true;
            c.el.classList.add("passed");
            ran++;
            count.ran.textContent = String(ran);
          }
          if (c.x > width + 10) c.state = "gone";
        } else if (c.state === "stop") {
          armDown = true;
          if (clock - c.since > HOLD) {
            c.state = "drop";
            c.since = clock;
            c.el.classList.add("drop");
          }
        } else if (c.state === "drop") {
          armDown = true;
          if (clock - c.since > DROP) c.state = "gone";
        }
        if (c.state !== "gone") limit = c.x;
        // Stopped chips, and those queued behind them, hold still for seconds: rewriting the same transform every frame
        // would only cost a CSS parse.
        draw(c);
      }
      arms[lane]?.classList.toggle("down", armDown);
    }
    for (const c of chips) if (c.state === "gone") c.el.remove();
    chips = chips.filter((c) => c.state !== "gone");
    if (running()) frame = requestAnimationFrame(step);
  }

  const running = () => visible && !userPaused && !document.hidden && !warming;
  const kick = () => {
    if (running() && !frame) {
      last = 0;
      frame = requestAnimationFrame(step);
    }
  };
  const halt = () => {
    if (frame) cancelAnimationFrame(frame);
    frame = 0;
  };
  /**
   * Runs the stream ahead on a synthetic clock, so the field is busy at once. Nothing flashes meanwhile. All the steps
   * run in one task, so nothing paints between them: the chips they will spawn are measured together first, and each
   * chip's transform is written once, at the end.
   */
  const warm = (steps: number) => {
    const wasRunning = frame !== 0;
    halt();
    warming = true;
    last = 0;
    // A spawn takes at most one item, and the steps reach the spawn interval at most this many times (once more for
    // the first step). Should that ever fall short, spawn() measures the chip itself.
    measureAhead(Math.ceil((steps * 45) / spawnEvery()) + 1);
    for (let t = 0; t <= steps; t++) step(t * 45);
    warming = false;
    ahead = [];
    for (const c of chips) draw(c);
    last = 0;
    if (wasRunning) kick();
  };

  new ResizeObserver(() => {
    width = field.clientWidth;
    const r = read();
    gate = width * r.gate;
    if (r.lanes !== lanes) {
      // A different lane count (crossing the phone breakpoint) starts the field over, busy again even if paused.
      lanes = r.lanes;
      for (const c of chips) c.el.remove();
      chips = [];
      buildArms();
      warm(120);
    }
  }).observe(field);

  count.ran.textContent = "0";
  count.stopped.textContent = "0";
  root.classList.add("live", "clickable");
  warm(160);

  new IntersectionObserver((entries) => {
    visible = entries.some((e) => e.isIntersecting);
    if (visible) kick();
    else halt();
  }).observe(root);
  document.addEventListener("visibilitychange", () => (document.hidden ? halt() : kick()));
  pause.addEventListener("click", () => {
    userPaused = !userPaused;
    // The label names the control; the pressed state says whether it is on.
    pause.setAttribute("aria-pressed", String(userPaused));
    root.classList.toggle("paused", userPaused);
    if (userPaused) halt();
    else kick();
  });
}
