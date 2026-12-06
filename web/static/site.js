// Behaviour every page shares: copy buttons, keyboard access to scrolling blocks, the reading-progress line, and the menu.

const root = document.documentElement;

/* Copy buttons carry their text in data-copy. */
const live = document.createElement("p");
live.className = "sr-only";
live.setAttribute("aria-live", "polite");
document.body.append(live);
const fallbackCopy = (text) => {
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.opacity = "0";
  document.body.append(area);
  area.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  area.remove();
  return ok;
};
/** When copying is refused, select the text on the page so the reader can copy it with the keyboard. */
const selectSource = (button) => {
  const source = button.closest(".code, .c-verify, .pp-id, .pk-config")?.querySelector("pre, code");
  if (!source) return false;
  const range = document.createRange();
  range.selectNodeContents(source);
  const selection = getSelection();
  selection?.removeAllRanges();
  selection?.addRange(range);
  return true;
};
document.addEventListener("click", async (e) => {
  const button = e.target instanceof Element ? e.target.closest("button[data-copy]") : null;
  if (!button) return;
  const text = button.getAttribute("data-copy") ?? "";
  let ok = false;
  try {
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch {
    ok = fallbackCopy(text);
  }
  const selected = ok ? false : selectSource(button);
  const label = button.querySelector("span");
  if (label) {
    // The original label is kept once, so a second click inside the window cannot store "Copied" as the label.
    label.dataset.label ??= label.textContent ?? "Copy";
    clearTimeout(Number(button.dataset.timer));
    label.textContent = ok ? "Copied" : selected ? "Selected" : "Failed";
    button.classList.toggle("done", ok);
    button.dataset.timer = String(
      setTimeout(() => {
        label.textContent = label.dataset.label ?? "Copy";
        button.classList.remove("done");
      }, 1600),
    );
  }
  live.textContent = ok
    ? "Copied to clipboard"
    : selected
      ? "Copying was blocked. The text is selected; copy it with your keyboard."
      : "Copying was blocked by the browser.";
});

/*
 * A block that scrolls must be reachable by keyboard; one that fits needs no extra tab stop. A block marked
 * data-scroller in the HTML (focusable for readers without scripts) is managed here like the rest.
 */
// A pre hidden from assistive technology is drawing, such as the highlighted twin under an editable field; it never
// scrolls on its own and must never become a tab stop.
const SCROLLER = "pre:not([aria-hidden]), .table-wrap, .transcript";
const audit = (blocks) => {
  for (const el of blocks) {
    if (!el.isConnected) continue;
    const over = el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1;
    if (over && !el.hasAttribute("tabindex")) {
      el.tabIndex = 0;
      el.dataset.scroller = "";
      // A named region, so a screen reader says what the stop is. Names come from the nearest label on the page, and
      // a number is added if another scrolling region already has the same one.
      if (!el.hasAttribute("aria-label")) {
        const base =
          el.dataset.label ||
          el.closest(".code")?.querySelector(".code-bar span")?.textContent ||
          el.parentElement?.querySelector(":scope > .micro")?.textContent?.trim() ||
          (el.matches(".table-wrap") ? "Table" : "Code");
        const taken = new Set([...document.querySelectorAll("[data-named]")].map((n) => n.getAttribute("aria-label")));
        let name = `${base}, scrollable`;
        for (let n = 2; taken.has(name); n++) name = `${base} ${n}, scrollable`;
        // A list keeps its own role and takes only the name.
        if (!el.matches("ol, ul")) el.setAttribute("role", "region");
        el.setAttribute("aria-label", name);
        el.dataset.named = "";
      }
    } else if (!over && "scroller" in el.dataset) {
      el.removeAttribute("tabindex");
      delete el.dataset.scroller;
      if ("named" in el.dataset) {
        el.removeAttribute("role");
        el.removeAttribute("aria-label");
        delete el.dataset.named;
      }
    }
  }
};
// One audit a frame at most: of every block after a load, a resize or a click, otherwise only of the blocks a change
// to the page touched. A live figure that repaints its own text should not make every block on the page be measured.
let scrollQueued = 0;
let auditAll = false;
const touched = new Set();
const flushScrollers = () => {
  scrollQueued = 0;
  audit(auditAll ? document.querySelectorAll(SCROLLER) : touched);
  auditAll = false;
  touched.clear();
};
const queueScrollers = () => {
  auditAll = true;
  scrollQueued ||= requestAnimationFrame(flushScrollers);
};
addEventListener("load", queueScrollers);
addEventListener("resize", queueScrollers, { passive: true });
// A click can also change a block's size through styles alone (a :target or :checked rule), which no change to the page
// records.
document.addEventListener("click", queueScrollers);
/*
 * A change to the page audits again only when it can change whether a block scrolls: it lands in a block, on an
 * element that holds one, or brings one in. Removing a block needs nothing, since the audit only changes blocks still
 * on the page. Content here is shown and hidden by the hidden attribute (replay steps), a class (tab panels) or a
 * details opening, so those attributes count; style does not, as the hero's stream moves its chips by style on every
 * frame. The stream also adds and removes chips and rewrites its counters several times a second without touching a
 * block, and auditing after each of those measured every block on the page again for nothing.
 */
/** The blocks a change can resize: the one it lands in, those inside its target, and those it brings in. */
const blocksOf = (record) => {
  const found = [];
  const t = record.target instanceof Element ? record.target : record.target.parentElement;
  if (t) {
    const around = t.closest(SCROLLER);
    if (around) found.push(around);
    found.push(...t.querySelectorAll(SCROLLER));
  }
  for (const n of record.addedNodes) if (n instanceof Element) found.push(...(n.matches(SCROLLER) ? [n] : []), ...n.querySelectorAll(SCROLLER));
  return found;
};
new MutationObserver((records) => {
  for (const r of records) for (const el of blocksOf(r)) touched.add(el);
  if (touched.size) scrollQueued ||= requestAnimationFrame(flushScrollers);
}).observe(document.querySelector("main") ?? document.body, {
  childList: true,
  subtree: true,
  attributeFilter: ["hidden", "class", "open"],
});
queueScrollers();

/*
 * The line under the header shows how far down the page the reader is, and the header firms up once it scrolls.
 * Where the browser allows, no script runs for either while the page scrolls: a scroll handler that reads the page's
 * height on every frame makes the browser bring its styles up to date first.
 * - The line is a CSS animation on the page's scroll position (site.css), which also follows resizes and content that
 *   grows on its own. Browsers without scroll-driven animations get the line from the scroll handler here instead.
 * - The header is firm once the page is more than 8px down. An observer watches an invisible 8px marker at the very
 *   top of the page: the marker touches the window up to exactly 8px down (observers count a shared edge as
 *   touching) and has left it past that. Chrome reports the change a frame later than a scroll handler would; the
 *   header's 0.3s fade hides that.
 */
const FIRM = 8;
if (!CSS.supports("animation-timeline", "scroll()")) {
  const bar = document.querySelector(".progress i");
  let queued = 0;
  const onScroll = () => {
    queued = 0;
    const max = root.scrollHeight - innerHeight;
    if (bar) bar.style.transform = `scaleX(${max > 0 ? Math.min(1, scrollY / max) : 0})`;
  };
  addEventListener("scroll", () => (queued ||= requestAnimationFrame(onScroll)), { passive: true });
  addEventListener("resize", () => (queued ||= requestAnimationFrame(onScroll)), { passive: true });
  queued = requestAnimationFrame(onScroll);
}
const marker = document.createElement("span");
marker.setAttribute("aria-hidden", "true");
marker.dataset.topSentinel = "";
// Outside main, so the scrolling-block audit above never sees it; hidden, so nothing paints, hits or reads it.
marker.style.cssText = `position:absolute;top:0;left:0;width:1px;height:${FIRM}px;visibility:hidden`;
document.body.append(marker);
// Set in the first frame, so a page opened part way down is firm from the first paint; the observer keeps it from
// here. Reading scrollY lays the page out, so it waits for the frame that lays the page out anyway rather than
// forcing that layout while the module runs, before the page has even finished loading.
requestAnimationFrame(() => root.classList.toggle("scrolled", scrollY > FIRM));
new IntersectionObserver((entries) => root.classList.toggle("scrolled", !entries[entries.length - 1].isIntersecting)).observe(marker);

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
