/** The home page's behaviour: the chapter marker, and figures that load as they come near. Entrances are pure CSS
 * (scroll-driven, in static/site.css). */

// Tells the watchdog in the page head (src/build.ts) that this module runs, so the page keeps its scripted form:
// controls that need scripts, tab panels, and the scroll-driven entrances.
document.documentElement.classList.add("js", "ready");

const figures: Record<string, () => Promise<{ default: (root: HTMLElement) => void }>> = {
  stream: () => import("../figures/stream"),
  console: () => import("../figures/console"),
  incidents: () => import("../figures/incidents"),
  replay: () => import("../figures/replay"),
  xray: () => import("../figures/xray"),
  gauntlet: () => import("../figures/gauntlet"),
  duel: () => import("../figures/duel"),
  polyglot: () => import("../figures/polyglot"),
  bench: () => import("../figures/bench"),
  wire: () => import("../figures/wire"),
  builder: () => import("../figures/builder"),
  scan: () => import("../figures/scan"),
  install: () => import("../figures/install"),
};

async function mount(el: HTMLElement) {
  const load = figures[el.dataset.fig!];
  if (!load) return;
  try {
    (await load()).default(el);
    el.dataset.ready = "";
  } catch (error) {
    console.error(`Figure ${el.dataset.fig} did not start`, error);
    const note = document.createElement("p");
    note.className = "fig-error";
    note.textContent = "This figure didn’t load. Reloading the page usually brings it back.";
    el.append(note);
  }
}

const near = new IntersectionObserver(
  (entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      near.unobserve(e.target);
      void mount(e.target as HTMLElement);
    }
  },
  { rootMargin: "700px 0px" },
);
for (const el of document.querySelectorAll<HTMLElement>("[data-fig]")) near.observe(el);

// Marks the chapter being read in the header: the one that spans a line 38% of the way down the window. The observer's
// root is shrunk to that line, so it speaks only when a chapter edge crosses it; scrolling within a chapter runs no
// script and reads no layout. Percentages keep the line at 38% when the window is resized. Chrome rounds root margins
// to whole pixels, so where 38% of the height has a fraction the line there is a pixel thick and the next chapter
// lights a pixel of scroll sooner.
const spies = [...document.querySelectorAll<HTMLElement>("[data-spy]")];
const chapters = [...document.querySelectorAll<HTMLElement>("[data-chapter]")];
const onLine = new Set<Element>();
let current = "";
const spy = new IntersectionObserver(
  (entries) => {
    for (const e of entries) {
      if (e.isIntersecting) onLine.add(e.target);
      else onLine.delete(e.target);
    }
    // A line has no height, so a chapter that ends exactly on it still touches it. Chapters follow one another
    // without gaps, so at a boundary both touch the line, and the one that begins there is the one being read.
    let hit: HTMLElement | undefined;
    for (const c of chapters) if (onLine.has(c)) hit = c;
    const id = hit?.dataset.chapter ?? "";
    if (id === current) return;
    current = id;
    for (const a of spies) {
      if (a.dataset.spy === id) a.setAttribute("aria-current", "true");
      else a.removeAttribute("aria-current");
    }
  },
  { rootMargin: "-38% 0px -62% 0px" },
);
for (const c of chapters) spy.observe(c);
