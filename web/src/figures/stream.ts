/**
 * The hero: commands from an agent session move toward the gate. Allowed ones pass to the shell; blocked ones stop,
 * the barrier arm drops across their lane, and the rule they hit is shown. Every verdict is a recording.
 *
 * One animation frame loop moves every chip on the stream's own clock. It stops when the figure is off screen, when
 * the tab is hidden, or when the reader presses pause. With reduced motion the server-drawn still stays.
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

export default function mount(root: HTMLElement) {
  if (reducedMotion()) return;
  const items = dataFor<Item[]>(root, "stream");
  const field = root.querySelector<HTMLElement>(".lanes")!;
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
  let userPaused = false;
  let visible = false;
  let warming = true;
  const speed = () => Math.max(70, Math.min(120, width / 6.2));
  const maxChars = () => (width < 420 ? 22 : width < 560 ? 26 : 32);

  new ResizeObserver(() => {
    width = field.clientWidth;
    const r = read();
    gate = width * r.gate;
    if (r.lanes !== lanes) {
      lanes = r.lanes;
      for (const c of chips) c.el.remove();
      chips = [];
      buildArms();
    }
  }).observe(field);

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
    const el = document.createElement("span");
    el.className = "chip come";
    el.style.setProperty("--lane", String(best));
    el.innerHTML = esc(shorten(item.cmd, maxChars()));
    el.title = item.cmd;
    el.addEventListener("click", () => document.dispatchEvent(new CustomEvent("dcg:inspect", { detail: item.id })));
    field.append(el);
    const w = el.offsetWidth;
    const chip: Chip = { item, el, lane: best, x: -w - 8, w, state: "come", since: clock, counted: false };
    el.style.transform = `translate3d(${chip.x}px,0,0)`;
    chips.push(chip);
  }

  function step(now: number) {
    frame = 0;
    const dt = Math.min(0.05, (now - (last || now)) / 1000);
    last = now;
    clock += dt * 1000;
    sinceSpawn += dt * 1000;
    if (sinceSpawn > (width < 560 ? 1250 : 980)) {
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
            c.el.insertAdjacentHTML("beforeend", `<b class="chip-rule">${esc(c.item.rule)}</b>`);
            stopped++;
            count.stopped.textContent = String(stopped);
            if (!warming) {
              brand?.classList.add("blocking");
              root.classList.add("blocking");
              setTimeout(() => {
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
        c.el.style.transform = `translate3d(${c.x}px,0,0)`;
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

  // Run a few seconds ahead before the first paint, so the field is already busy.
  count.ran.textContent = "0";
  count.stopped.textContent = "0";
  root.classList.add("live");
  for (let t = 0; t <= 160; t++) step(t * 45);
  warming = false;
  last = 0;

  new IntersectionObserver((entries) => {
    visible = entries.some((e) => e.isIntersecting);
    if (visible) kick();
    else halt();
  }).observe(root);
  document.addEventListener("visibilitychange", () => (document.hidden ? halt() : kick()));
  pause.addEventListener("click", () => {
    userPaused = !userPaused;
    pause.setAttribute("aria-pressed", String(userPaused));
    pause.setAttribute("aria-label", userPaused ? "Play the animation" : "Pause the animation");
    root.classList.toggle("paused", userPaused);
    if (userPaused) halt();
    else kick();
  });
}
