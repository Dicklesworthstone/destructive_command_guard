/**
 * Checks the built site: one title per page, unique ids, every internal link and anchor resolves, every page has a
 * real share card, the install recipe is the README's byte for byte, and every number the home page states agrees
 * with the recording it came from.
 */
import assert from "node:assert/strict";
import { readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { examples } from "./corpus";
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
const unescape = (s: string) => s.replaceAll("&amp;", "&").replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&quot;", '"');
assert(unescape(home).includes(recipe.text.trimEnd()), "The install recipe on the page differs from the README's.");
for (const n of [totals.packs, totals.destructive].map((v) => v.toLocaleString("en-US"))) assert(home.includes(`<b>${n}</b>`), `The home page does not show ${n}.`);
assert(home.includes(`Release ${release.version}`), "The home page does not name the recorded release.");
for (const x of examples.filter((e) => e.tags.includes("disguised"))) assert(unescape(home).includes(x.cmd.split("\n")[0]!), `The duel lost "${x.cmd}".`);
assert.equal(pages.size, 3 + totals.packs, "Expected the home page, the pack index, the 404 page and one page per pack.");
const search = JSON.parse(readFileSync(join(out, "pagefind/pagefind-entry.json"), "utf8")) as { languages: Record<string, { page_count: number }> };
assert.equal(search.languages.en?.page_count, totals.packs, "The rule search should index exactly one page per pack.");

console.log(`Checked ${pages.size} pages and ${checked} internal links; data from dcg ${release.version}.`);
