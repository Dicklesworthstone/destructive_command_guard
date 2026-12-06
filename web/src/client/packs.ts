/**
 * The pack pages' behaviour.
 *
 * The index: typing filters the pack cards at once and, from two letters on, searches the text of every rule through
 * the Pagefind index the build writes. Without scripts every pack is listed.
 *
 * A pack's page: the live tester at the top (src/figures/packTester.ts, loaded only on pages that have one, and the
 * engine only once a reader reaches for it), the severity filter over the rules, and each rule's "Try it".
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
const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/* ---------- The index ---------- */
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

/* ---------- A pack's page ---------- */
const sevFilter = document.querySelector<HTMLElement>("[data-sev-filter]");
if (sevFilter) {
  const rules = [...document.querySelectorAll<HTMLElement>(".rule-list > li")];
  sevFilter.addEventListener("click", (e) => {
    const b = e.target instanceof Element ? e.target.closest<HTMLButtonElement>("button[data-v]") : null;
    if (!b) return;
    for (const o of sevFilter.querySelectorAll("button")) o.setAttribute("aria-pressed", String(o === b));
    for (const r of rules) r.hidden = b.dataset.v !== "all" && r.dataset.sev !== b.dataset.v;
  });
}

const testerRoot = document.querySelector<HTMLElement>("[data-tester]");
if (testerRoot) void mountPackTester(testerRoot);

interface TesterData {
  version: string;
  pack: string;
  on: boolean;
  core: boolean;
  suggestable: string[];
}
async function mountPackTester(root: HTMLElement) {
  const data = JSON.parse(root.querySelector('script[data-for="tester"]')!.textContent!) as TesterData;
  // Loaded here rather than with the page: the index never needs it, and a pack page needs it only to run.
  const { mountTester, noteHtml, proofHtml } = await import("../figures/packTester");
  const name = (id: string, text = id) => `<a class="txt" href="/packs/${encodeURIComponent(id)}/">${esc(text)}</a>`;
  const tester = mountTester(root, data.version, {
    packs: () => [data.pack],
    follow: async (v, ask) => {
      if (v.decision === "deny" && v.pack_id === data.pack) {
        if (data.on) return noteHtml(`This pack is on in every install${data.core ? "" : " by default"}.`);
        return proofHtml("Without this pack,", await ask([]));
      }
      if (v.decision === "deny" && v.pack_id) return noteHtml(`Blocked by ${name(v.pack_id)}, one of the packs on by default.`);
      if (v.decision === "allow") {
        // Another pack may cover this tool: say which rule would stop it, and link to that pack.
        const wide = await ask([data.pack, ...data.suggestable]);
        if (wide.decision === "deny" && wide.pack_id && wide.pack_id !== data.pack)
          return `<div class="lt-hint"><p>Another pack stops this one: ${name(wide.pack_id, wide.rule_id ?? wide.pack_id)}.</p></div>`;
      }
      return "";
    },
  });
  // A rule's "Try it" puts its example in the tester and brings the tester into view.
  document.addEventListener("click", (e) => {
    const b = e.target instanceof Element ? e.target.closest<HTMLElement>("[data-try]") : null;
    if (!b) return;
    tester.load(b.dataset.cmd!, (b.dataset.dialect as "posix" | "ps" | "cmd" | undefined) ?? "posix");
    const box = root.getBoundingClientRect();
    if (box.top < 0 || box.bottom > innerHeight)
      root.scrollIntoView({ block: "center", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  });
}
