/**
 * Checks the built site: one h1 per page, unique ids, every internal link and anchor resolves, every page has a real
 * share card whose numbers match the data, the install recipe (shown and copied) is the README's byte for byte, and
 * the headline counts on the home page match the recording.
 */
import assert from "node:assert/strict";
import { readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { agents } from "./agents";
import { examples } from "./corpus";
import { cardHash, shareCards } from "./shareCards";
import { recipe, release, totals } from "./data";
import { host, origin } from "./layout";

const root = resolve(import.meta.dir, "..");
const out = join(root, "out");

const pages = new Map<string, { links: Set<string>; ids: Set<string>; text: string }>();
for (const path of new Bun.Glob("**/*.html").scanSync({ cwd: out })) {
  const url = "/" + path.replace(/index\.html$/, "");
  const links = new Set<string>();
  const ids = new Set<string>();
  const cards = new Map<string, string>();
  let titles = 0;
  const html = readFileSync(join(out, path), "utf8");
  await new HTMLRewriter()
    .on("[id]", {
      element(el) {
        const id = el.getAttribute("id")!;
        assert(!ids.has(id), `${url} repeats #${id}`);
        ids.add(id);
      },
    })
    .on("a[href], link[href], script[src], img[src]", {
      element(el) {
        links.add((el.getAttribute("href") ?? el.getAttribute("src"))!);
      },
    })
    .on("meta[property], meta[name]", {
      element(el) {
        cards.set((el.getAttribute("property") ?? el.getAttribute("name"))!, el.getAttribute("content") ?? "");
      },
    })
    .on("h1", {
      element() {
        titles++;
      },
    })
    .transform(new Response(html))
    .text();
  assert.equal(titles, 1, `${url} needs exactly one h1.`);
  assert(cards.get("description"), `${url} has no description.`);
  for (const key of ["og:image", "twitter:image"]) {
    const card = cards.get(key) ?? "";
    assert(card.startsWith(host + "/media/share/") && /\?v=\w+$/.test(card), `${url} has no hashed ${key}`);
    const bytes = readFileSync(join(out, new URL(card).pathname));
    assert(bytes.length > 20_000 && bytes[0] === 0xff && bytes[1] === 0xd8, `${card} is not a JPEG`);
  }
  assert(cards.get("og:image:alt"), `${url} does not describe its share card`);
  pages.set(url, { links, ids, text: html });
}

let checked = 0;
for (const [from, { links }] of pages) {
  for (const link of links) {
    const dest = new URL(link, origin + from);
    if (dest.origin !== origin) continue;
    if (from === "/404.html" && dest.pathname === "/404/") continue;
    const target = pages.get(dest.pathname);
    if (target && dest.hash) assert(target.ids.has(decodeURIComponent(dest.hash.slice(1))), `${from} links to a missing anchor ${dest.pathname}${dest.hash}`);
    else if (!target) assert(statSync(join(out, decodeURIComponent(dest.pathname)), { throwIfNoEntry: false })?.isFile(), `${from} links to missing ${dest.href}`);
    checked++;
  }
}

/* The page says what the recording says. */
const home = pages.get("/")!.text;
// One pass, so "&amp;lt;" becomes "&lt;" and not "<".
const ENTITIES: Record<string, string> = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'" };
const unescape = (s: string) => s.replace(/&(?:amp|lt|gt|quot|#39);/g, (m) => ENTITIES[m]!);
// The recipe as a reader sees it (the code block's text) and as the copy button copies it, each byte for byte.
const blocks = [...home.matchAll(/<pre class="code-pre[^"]*"[^>]*><code>([\s\S]*?)<\/code><\/pre>/g)].map((m) => unescape(m[1]!));
const copies = [...home.matchAll(/data-copy="([^"]*)"/g)].map((m) => unescape(m[1]!));
assert(blocks.includes(recipe.text), "The install recipe shown on the page differs from the README's.");
assert(copies.includes(recipe.text), "The install recipe's copy button copies something other than the README's recipe.");
// Each headline stat is a number followed by its label, so a stray <b>17</b> elsewhere cannot satisfy the check.
const shownNumbers: [number, string][] = [
  [totals.packs, "packs"],
  [totals.destructive, "blocking rules"],
  [agents.length, "coding agents"],
];
for (const [n, label] of shownNumbers)
  assert(home.includes(`<b>${n.toLocaleString("en-US")}</b><strong>${label}</strong>`), `The home page's stats do not show ${n} ${label}.`);
assert(home.includes(`Release ${release.version}`), "The home page does not name the recorded release.");
// The duel's own rows, without the <mark> around the matched span; the console lists the same commands elsewhere.
const duelRows = home.match(/<tbody data-rows>([\s\S]*?)<\/tbody>/)?.[1] ?? "";
const duelText = unescape(duelRows.replace(/<[^>]+>/g, ""));
// The same selection precision.ts makes for the duel.
for (const x of examples.filter((e) => e.tags.includes("disguised") && !e.packs && !e.shell))
  assert(duelText.includes(x.cmd.split("\n")[0]!), `The duel lost "${x.cmd}".`);

/* Every share card on disk was drawn from what src/shareCards.ts describes now. */
const drawn = JSON.parse(readFileSync(join(root, "media/share/cards.json"), "utf8")) as Record<string, string>;
for (const c of shareCards()) assert.equal(drawn[c.file], cardHash(c), `The share card ${c.file}.jpg shows other content than the data. Run \`bun run stills\`.`);
assert.equal(pages.size, 3 + totals.packs, "Expected the home page, the pack index, the 404 page and one page per pack.");
const search = JSON.parse(readFileSync(join(out, "pagefind/pagefind-entry.json"), "utf8")) as { languages: Record<string, { page_count: number }> };
assert.equal(search.languages.en?.page_count, totals.packs, "The rule search should index exactly one page per pack.");

console.log(`Checked ${pages.size} pages and ${checked} internal links; data from dcg ${release.version}.`);
