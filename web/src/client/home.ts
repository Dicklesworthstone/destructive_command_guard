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
  duel: () => import("../figures/duel"),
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

// Marks the chapter being read in the header.
const spies = [...document.querySelectorAll<HTMLElement>("[data-spy]")];
const chapters = [...document.querySelectorAll<HTMLElement>("[data-chapter]")];
let current = "";
let queued = 0;
const spy = () => {
  queued = 0;
  const line = innerHeight * 0.38;
  const hit = chapters.find((c) => {
    const box = c.getBoundingClientRect();
    return box.top <= line && box.bottom > line;
  });
  const id = hit?.dataset.chapter ?? "";
  if (id === current) return;
  current = id;
  for (const a of spies) {
    if (a.dataset.spy === id) a.setAttribute("aria-current", "true");
    else a.removeAttribute("aria-current");
  }
};
addEventListener("scroll", () => (queued ||= requestAnimationFrame(spy)), { passive: true });
spy();
