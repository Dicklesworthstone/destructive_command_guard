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
const scrollers = () => {
  for (const el of document.querySelectorAll("pre, .table-wrap, .transcript")) {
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
let scrollQueued = 0;
const queueScrollers = () => (scrollQueued ||= requestAnimationFrame(() => ((scrollQueued = 0), scrollers())));
addEventListener("load", queueScrollers);
addEventListener("resize", queueScrollers, { passive: true });
document.addEventListener("click", queueScrollers);
new MutationObserver(queueScrollers).observe(document.querySelector("main") ?? document.body, { childList: true, subtree: true });
queueScrollers();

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
