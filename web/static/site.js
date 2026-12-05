// Behaviour every page shares: copy buttons, the reading-progress line, and the menu.

const root = document.documentElement;

/* Copy buttons carry their text in data-copy. */
const live = document.createElement("p");
live.className = "sr-only";
live.setAttribute("aria-live", "polite");
document.body.append(live);
document.addEventListener("click", async (e) => {
  const button = e.target instanceof Element ? e.target.closest("button[data-copy]") : null;
  if (!button) return;
  const text = button.getAttribute("data-copy") ?? "";
  let ok = false;
  try {
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch {
    // Older browsers, or a page served without a secure context.
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    document.body.append(area);
    area.select();
    ok = document.execCommand("copy");
    area.remove();
  }
  const label = button.querySelector("span");
  if (label) {
    const was = label.textContent;
    label.textContent = ok ? "Copied" : "Press ⌘C";
    button.classList.toggle("done", ok);
    setTimeout(() => {
      label.textContent = was;
      button.classList.remove("done");
    }, 1600);
  }
  live.textContent = ok ? "Copied to clipboard" : "Copy failed; select the text instead";
});

/* The line under the header shows how far down the page the reader is, and the header firms up once it scrolls. */
const bar = document.querySelector(".progress i");
let queued = 0;
const onScroll = () => {
  queued = 0;
  const max = root.scrollHeight - innerHeight;
  if (bar) bar.style.transform = `scaleX(${max > 0 ? Math.min(1, scrollY / max) : 0})`;
  root.classList.toggle("scrolled", scrollY > 8);
};
addEventListener("scroll", () => (queued ||= requestAnimationFrame(onScroll)), { passive: true });
addEventListener("resize", () => (queued ||= requestAnimationFrame(onScroll)), { passive: true });
onScroll();

/* A code block that scrolls must be reachable by keyboard; one that fits needs no extra tab stop. */
const scrollers = () => {
  for (const el of document.querySelectorAll("pre, .table-wrap")) {
    const over = el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1;
    if (over && !el.hasAttribute("tabindex")) {
      el.tabIndex = 0;
      el.dataset.scroller = "";
    } else if (!over && "scroller" in el.dataset) {
      el.removeAttribute("tabindex");
      delete el.dataset.scroller;
    }
  }
};
let scrollQueued = 0;
const queueScrollers = () => (scrollQueued ||= requestAnimationFrame(() => ((scrollQueued = 0), scrollers())));
addEventListener("load", queueScrollers);
addEventListener("resize", queueScrollers, { passive: true });
document.addEventListener("click", queueScrollers);
new MutationObserver(queueScrollers).observe(document.querySelector("main") ?? document.body, { childList: true, subtree: true });
queueScrollers();

/* The menu closes when a link in it is followed, on Escape, and when the page is tapped elsewhere. */
const menu = document.querySelector("details.menu");
if (menu) {
  menu.addEventListener("click", (e) => {
    if (e.target instanceof Element && e.target.closest("a")) menu.removeAttribute("open");
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && menu.hasAttribute("open")) {
      menu.removeAttribute("open");
      menu.querySelector("summary")?.focus();
    }
  });
  document.addEventListener("click", (e) => {
    if (menu.hasAttribute("open") && e.target instanceof Node && !menu.contains(e.target)) menu.removeAttribute("open");
  });
}
