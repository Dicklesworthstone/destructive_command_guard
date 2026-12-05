/**
 * Draws the share card in Chrome: media/share/home.jpg, 1200 × 630.
 *
 *   bun run stills
 *
 * The card uses the site's own fonts and recorded data, so it changes when the numbers do.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { chromium } from "playwright-core";
import { cardFacts } from "./card";
import { escape, mark } from "./layout";

const root = resolve(import.meta.dir, "..");
const font = (pkg: string, file: string) =>
  readFileSync(join(root, "node_modules/@fontsource-variable", pkg, "files", `${file}.woff2`)).toString("base64");
const css = readFileSync(join(root, "static/site.css"), "utf8").replace(/@font-face\s*{[^}]*}/g, "");
const rule = cardFacts.rule;

const html = `<!doctype html><html><head><meta charset="utf-8"><style>
@font-face{font-family:Inter;src:url(data:font/woff2;base64,${font("inter", "inter-latin-opsz-normal")}) format("woff2");font-weight:100 900}
@font-face{font-family:"JetBrains Mono";src:url(data:font/woff2;base64,${font("jetbrains-mono", "jetbrains-mono-latin-wght-normal")}) format("woff2");font-weight:100 800}
${css}
html,body{width:1200px;height:630px;margin:0;overflow:hidden}
.card{position:relative;width:1200px;height:630px;padding:56px 64px;background:
 radial-gradient(700px 380px at 85% 30%, rgb(255 138 61 / .14), transparent 70%),
 radial-gradient(500px 300px at 0% 0%, rgb(255 107 107 / .08), transparent 70%),
 repeating-linear-gradient(180deg, transparent 0 63px, rgb(198 214 238 / .04) 63px 64px), #07090c}
.brand{font-size:30px}.brand .mark{width:52px}
.sub{font:600 14px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--muted);margin-left:auto}
.row{display:flex;align-items:center}
h1{margin-top:44px;font-size:84px;line-height:.95;font-weight:800;letter-spacing:-.052em}
h1 span{display:block}
h1 em{font-style:normal;background:linear-gradient(100deg,#ff5f57,#ff8a3d 48%,#ffc069);-webkit-background-clip:text;background-clip:text;color:transparent}
.lanes{position:absolute;right:64px;bottom:112px;width:472px;height:216px;border-radius:18px;border:1px solid var(--line-2);background:rgb(14 18 23 / .85);overflow:hidden}
.lane{position:absolute;left:0;right:0;height:72px;border-bottom:1px solid var(--line)}
.gate{position:absolute;top:0;bottom:0;left:292px;width:2px;background:#ff8a3d;box-shadow:0 0 18px rgb(255 138 61 / .5)}
.c{position:absolute;height:36px;display:flex;align-items:center;gap:9px;padding:0 13px;border-radius:10px;border:1px solid var(--line-2);background:var(--panel-2);font:520 16px/1 var(--mono);color:var(--soft);white-space:nowrap}
.c.ok{border-color:rgb(61 220 151 / .4);color:var(--text)}
.c.ok::before{content:"";width:7px;height:7px;border-radius:50%;background:var(--allow);box-shadow:0 0 8px var(--allow)}
.c.no{color:var(--deny-soft);border-color:rgb(255 107 107 / .7);background:rgb(60 20 22);box-shadow:0 0 0 4px rgb(255 107 107 / .12)}
.arm{position:absolute;left:289px;top:80px;width:8px;height:56px;border-radius:4px;background:repeating-linear-gradient(180deg,#ff6b6b 0 7px,#f3f5f8 7px 13px)}
.r{position:absolute;left:309px;top:98px;font:650 13px/1 var(--mono);color:var(--deny)}
.foot{position:absolute;left:64px;right:64px;bottom:48px;display:flex;justify-content:space-between;font:600 17px/1 var(--mono);color:var(--muted)}
.foot b{color:var(--brand-2);font-weight:650}
</style></head><body><div class="card">
<div class="row"><span class="brand">${mark}<span>dcg</span></span><span class="sub">Destructive Command Guard</span></div>
<h1><span>Stop the</span><span>commands you</span><span><em>can’t undo.</em></span></h1>
<div class="lanes"><div class="lane" style="top:0"></div><div class="lane" style="top:72px"></div><div class="lane" style="top:144px;border:0"></div><span class="gate"></span>
<span class="c ok" style="left:316px;top:18px">git status</span>
<span class="c no" style="left:30px;top:90px">git reset --hard HEAD~3</span><span class="arm"></span><span class="r">${escape(rule)}</span>
<span class="c ok" style="left:322px;top:162px">cargo test</span><span class="c" style="left:-28px;top:162px">npm run build</span></div>
<div class="foot"><span><b>dcg-tool.com</b></span><span>${cardFacts.agents} agents · ${cardFacts.packs} packs · release ${escape(cardFacts.release)}</span></div>
</div></body></html>`;

const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  await page.setContent(html, { waitUntil: "load" });
  await page.evaluate(() => document.fonts.ready);
  mkdirSync(join(root, "media/share"), { recursive: true });
  await page.screenshot({ path: join(root, "media/share/home.jpg"), type: "jpeg", quality: 90 });
  // What the picture states, so the build can tell when the card is older than the data (src/check.ts).
  writeFileSync(join(root, "media/share/home.card.json"), JSON.stringify(cardFacts, null, 2) + "\n");
  console.log("Wrote media/share/home.jpg and home.card.json");
} finally {
  await browser.close();
}
