/**
 * The pack index: typing filters the pack cards at once and, from two letters on, searches the text of every rule
 * through the Pagefind index the build writes. Without scripts every pack is listed.
 */
interface Sub {
  title: string;
  url: string;
  excerpt: string;
}
interface Hit {
  url: string;
  meta: { title?: string };
  sub_results?: Sub[];
}
interface Pagefind {
  init(): Promise<void>;
  search(q: string): Promise<{ results: { data(): Promise<Hit> }[] } | null>;
  debouncedSearch?: unknown;
}

document.documentElement.classList.add("js", "ready");
const input = document.querySelector<HTMLInputElement>("[data-pack-filter]");
const count = document.querySelector<HTMLElement>("[data-pack-count]");
const none = document.querySelector<HTMLElement>("[data-no-match]");
const hits = document.querySelector<HTMLElement>("[data-rule-hits]");
const hitList = document.querySelector<HTMLElement>("[data-rule-list]");
const cards = [...document.querySelectorAll<HTMLElement>(".pack-cards > li")];
const cats = [...document.querySelectorAll<HTMLElement>("[data-cat]")];
const catLinks = new Map(cats.map((s) => [s, document.querySelector<HTMLElement>(`.cat-nav a[href="#${s.id}"]`)]));
/** The count line is the one live region: the pack count at once, and the rule count when the search returns. */
let packLine = "";
const say = (rules?: number) => {
  if (!count) return;
  // The rule list is capped, so it names how many are shown, not how many exist.
  count.textContent = packLine && rules ? `${packLine}. ${rules === 1 ? "One matching rule" : `${rules} matching rules`} shown below.` : packLine;
};
const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

let pagefind: Promise<Pagefind> | undefined;
const load = () => {
  // Resolved at run time: the index only exists after the build, so the bundler must not look for it.
  const path = new URL("/pagefind/pagefind.js", location.href).href;
  pagefind ??= (import(path) as Promise<Pagefind>).then(async (p) => (await p.init(), p));
  return pagefind;
};

let asked = 0;
async function searchRules(q: string) {
  const ticket = ++asked;
  if (!hits || !hitList) return;
  if (q.length < 2) {
    hits.hidden = true;
    say();
    return;
  }
  try {
    const found = await (await load()).search(q);
    if (ticket !== asked || !found) return;
    const pages = await Promise.all(found.results.slice(0, 10).map((r) => r.data()));
    if (ticket !== asked) return;
    const rows = pages.flatMap((page) =>
      (page.sub_results ?? [])
        .filter((s) => s.url.includes("#r-"))
        .slice(0, 3)
        .map((s) => ({ pack: page.meta.title ?? "", ...s })),
    );
    hitList.innerHTML = rows
      .slice(0, 14)
      .map(
        (r) =>
          `<li><a href="${esc(r.url)}"><span class="rh-pack">${esc(r.pack)}</span><code>${esc(r.title)}</code><span class="rh-text">${r.excerpt}</span></a></li>`,
      )
      .join("");
    hits.hidden = rows.length === 0;
    if (none && rows.length) none.hidden = true;
    say(Math.min(rows.length, 14));
  } catch {
    hits.hidden = true;
    say();
  }
}

if (input && count) {
  let timer = 0;
  const run = () => {
    const words = input.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    let n = 0;
    for (const c of cards) {
      const hit = words.every((w) => c.dataset.text!.includes(w));
      c.hidden = !hit;
      if (hit) n++;
    }
    for (const s of cats) {
      s.hidden = !s.querySelector(".pack-cards > li:not([hidden])");
      const link = catLinks.get(s);
      if (link) link.hidden = s.hidden;
    }
    packLine = words.length ? `${n} of ${cards.length} packs match` : "";
    say();
    if (none) none.hidden = n > 0 || words.length === 0;
    const url = new URL(location.href);
    if (words.length) url.searchParams.set("q", input.value.trim());
    else url.searchParams.delete("q");
    history.replaceState(null, "", url);
    clearTimeout(timer);
    timer = window.setTimeout(() => void searchRules(input.value.trim()), 160);
  };
  input.value = new URL(location.href).searchParams.get("q") ?? "";
  input.addEventListener("input", run);
  input.addEventListener("focus", () => void load(), { once: true });
  if (input.value) run();
}
