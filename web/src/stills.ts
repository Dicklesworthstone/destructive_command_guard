/**
 * Draws the share cards in Chrome: every card src/shareCards.ts describes, into media/share/ as JPEG.
 *
 *   bun run stills
 *
 * The cards use the site's own fonts, colours and mark, and the recorded data and engine verdicts, so they change
 * when the numbers do. media/share/cards.json records the content hash of each card drawn; src/check.ts compares it
 * with what shareCards() produces now and fails the build when a card is stale.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { chromium } from "playwright-core";
import { cardHash, shareCards } from "./shareCards";

const root = resolve(import.meta.dir, "..");
const font = (pkg: string, file: string) =>
  readFileSync(join(root, "node_modules/@fontsource-variable", pkg, "files", `${file}.woff2`)).toString("base64");
const site = readFileSync(join(root, "static/site.css"), "utf8").replace(/@font-face\s*{[^}]*}/g, "");

const CARD_CSS = `
html,body{margin:0;background:#07090c}
.card{position:relative;box-sizing:border-box;width:1200px;height:var(--h);padding:50px 60px 46px;overflow:hidden;display:flex;flex-direction:column;
 background:radial-gradient(760px 440px at 82% 38%,rgb(255 138 61 / .17),transparent 70%),radial-gradient(560px 360px at 0% 0%,rgb(255 107 107 / .1),transparent 70%),
 linear-gradient(90deg,rgb(198 214 238 / .035) 1px,transparent 1px) 0 0/48px 48px,linear-gradient(180deg,rgb(198 214 238 / .035) 1px,transparent 1px) 0 0/48px 48px,#07090c}
.card::after{content:"";position:absolute;inset:0;background:linear-gradient(180deg,transparent 70%,rgb(7 9 12 / .55));pointer-events:none}
.glow{position:absolute;right:-160px;bottom:-260px;width:680px;height:680px;border-radius:50%;background:radial-gradient(closest-side,rgb(255 138 61 / .16),transparent);pointer-events:none}
.beam{position:absolute;top:0;bottom:0;left:612px;width:2px;background:linear-gradient(180deg,transparent,rgb(255 138 61 / .5) 30%,rgb(255 138 61 / .5) 70%,transparent);box-shadow:0 0 30px rgb(255 138 61 / .35);opacity:.0}
header,.split,footer,h1,.lead,.cats,.sevbar,.sevkey,.ptitle,.term{position:relative;z-index:1}
header{display:flex;align-items:center;justify-content:space-between}
.brand{display:flex;align-items:center;gap:14px;font:800 36px/1 var(--sans);letter-spacing:-.03em;color:#fff}
.brand .mark{width:60px;height:auto}
.tag{font:650 15px/1 var(--mono);letter-spacing:.16em;text-transform:uppercase;color:var(--muted)}
em{font-style:normal;background:linear-gradient(100deg,#ff5f57,#ff8a3d 48%,#ffc069);-webkit-background-clip:text;background-clip:text;color:transparent}
.ic{width:15px;height:15px;flex:none}
/* Home */
.home .split{flex:1;min-height:0;display:grid;grid-template-columns:minmax(0,1fr) 510px;gap:36px;align-items:center}
.home h1{margin:0;font:850 76px/.93 var(--sans);letter-spacing:-.056em;color:#fff}
.home h1 span{display:block;white-space:nowrap}
.home .pitch p{margin:24px 0 0;font:500 23px/1.38 var(--sans);color:var(--soft);max-width:440px}
.term{border-radius:18px;border:1px solid rgb(198 214 238 / .17);background:linear-gradient(180deg,rgb(22 28 37 / .97),rgb(10 13 17 / .98));box-shadow:0 34px 90px -24px rgb(0 0 0 / .85),0 0 0 1px rgb(255 138 61 / .07),0 0 60px -10px rgb(255 138 61 / .18);overflow:hidden;padding-bottom:12px}
.bar{display:flex;align-items:center;gap:7px;padding:12px 16px;border-bottom:1px solid rgb(198 214 238 / .08);font:650 12px/1 var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--faint)}
.bar i{width:11px;height:11px;border-radius:50%;background:#2a313c}
.bar span{margin-left:8px}
.ln{display:flex;align-items:center;gap:10px;padding:7px 18px;font:500 17px/1.3 var(--mono);color:var(--soft)}
.ln .ps{color:var(--brand);font-weight:700}
.ln code{flex:1;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:#e9eef5;background:none;border:0;padding:0;font:inherit}
.ln .v{display:flex;align-items:center;gap:6px;font:650 13px/1 var(--mono);white-space:nowrap}
.ln.ok .v{color:var(--allow)}
.ln.no .v{color:var(--deny)}
.ln.big{padding-top:13px;font-size:20px}
.ln.big code{color:#ffd9d9}
.verdict-row{display:flex;align-items:center;gap:10px;padding:5px 18px 5px 38px}
.pill{display:inline-flex;align-items:center;gap:7px;padding:8px 14px 8px 11px;border-radius:999px;font:750 14px/1 var(--mono);letter-spacing:.07em;text-transform:uppercase}
.pill.no{color:#ff6b6b;background:rgb(255 107 107 / .14);box-shadow:inset 0 0 0 1px rgb(255 107 107 / .5),0 0 34px rgb(255 107 107 / .28)}
.rule{font:600 16px/1 var(--mono);color:#fff;background:none;border:0;padding:0}
.sev{font:750 11px/1 var(--mono);letter-spacing:.11em;text-transform:uppercase;padding:6px 8px;border-radius:6px}
.sev.critical{color:#ff6b6b;background:rgb(255 107 107 / .15)}
.sev.high{color:#ff9a4d;background:rgb(255 154 77 / .15)}
.sev.medium{color:#f6c344;background:rgb(246 195 68 / .15)}
.sev.low{color:#9aa5b4;background:rgb(154 165 180 / .15)}
.safer{padding:6px 18px 12px 38px;font:500 15px/1 var(--sans);color:var(--muted)}
.safer code{margin-left:6px;padding:4px 8px;border-radius:6px;color:#b8f5d6;background:rgb(61 220 151 / .1);border:0;font:600 15px/1 var(--mono)}
footer{display:flex;align-items:center;justify-content:space-between;margin-top:auto}
.facts{display:flex;gap:30px}
.facts span{display:flex;align-items:baseline;gap:8px;font:500 17px/1 var(--sans);color:var(--muted)}
.facts b{font:800 27px/1 var(--sans);letter-spacing:-.02em;color:#fff}
.url{font:650 19px/1 var(--mono);color:var(--brand-2)}
.home.x{padding-block:36px 34px}
.home.x h1{font-size:72px}
.home.x .pitch p{margin-top:18px;font-size:21px}
.home.x .bar{padding-block:9px}
.home.x .ln{padding-block:4px}
.home.x .ln.big{padding-top:8px}
.home.x .safer{padding-bottom:8px}
/* Packs index */
.index h1{margin:54px 0 0;font:850 100px/1 var(--sans);letter-spacing:-.052em;color:#fff}
.lead{margin:18px 0 0;font:500 25px/1.38 var(--sans);color:var(--soft);max-width:960px}
.cats{display:flex;flex-wrap:wrap;gap:10px;margin-top:30px;max-height:96px;overflow:hidden}
.cats span{display:flex;align-items:baseline;gap:9px;padding:10px 15px;border-radius:999px;border:1px solid rgb(198 214 238 / .16);background:rgb(19 24 32 / .85);font:600 17px/1 var(--sans);color:var(--soft)}
.cats b{font:750 17px/1 var(--mono);color:var(--brand-2)}
.sevbar{display:flex;gap:3px;height:14px;margin-top:30px;border-radius:7px;overflow:hidden}
.sevbar i.critical{background:#ff6b6b}.sevbar i.high{background:#ff9a4d}.sevbar i.medium{background:#f6c344}.sevbar i.low{background:#9aa5b4}
.sevkey{display:flex;gap:24px;margin-top:13px;font:600 15px/1 var(--mono);color:var(--muted)}
.sevkey span{display:flex;align-items:center;gap:8px}
.sevkey i{width:11px;height:11px;border-radius:3px}
.sevkey .critical i{background:#ff6b6b}.sevkey .high i{background:#ff9a4d}.sevkey .medium i{background:#f6c344}.sevkey .low i{background:#9aa5b4}.sevkey .safe i{background:#3ddc97}
.index.x h1{margin-top:40px;font-size:94px}
.index.x .cats{margin-top:24px}
/* A pack */
.pack .ptitle{display:flex;align-items:flex-end;justify-content:space-between;gap:30px;margin-top:44px}
.pack h1{margin:0;font:850 86px/.95 var(--sans);letter-spacing:-.05em;color:#fff;max-width:800px}
.pid{display:inline-block;margin-top:16px;font:600 23px/1 var(--mono);color:var(--brand-2);background:none;border:0;padding:0}
.count{display:flex;flex-direction:column;align-items:flex-end;flex:none}
.count b{font:850 118px/.86 var(--sans);letter-spacing:-.05em;background:linear-gradient(180deg,#fff,#ffb07a);-webkit-background-clip:text;background-clip:text;color:transparent}
.count span{margin-top:10px;font:650 15px/1 var(--mono);letter-spacing:.15em;text-transform:uppercase;color:var(--muted)}
.term.one{margin-top:34px;padding:8px 0 14px}
.pack .sevbar{margin-top:30px}
footer .on{font:650 16px/1 var(--mono);color:#3ddc97}
footer .off{font:650 16px/1 var(--mono);color:var(--muted)}
`;

const cards = shareCards();
const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  await page.setContent(
    `<!doctype html><html><head><meta charset="utf-8"><style>
@font-face{font-family:Inter;src:url(data:font/woff2;base64,${font("inter", "inter-latin-opsz-normal")}) format("woff2");font-weight:100 900}
@font-face{font-family:"JetBrains Mono";src:url(data:font/woff2;base64,${font("jetbrains-mono", "jetbrains-mono-latin-wght-normal")}) format("woff2");font-weight:100 800}
${site}${CARD_CSS}</style></head><body></body></html>`,
    { waitUntil: "load" },
  );
  const manifest: Record<string, string> = {};
  for (const card of cards) {
    await page.setViewportSize({ width: card.width, height: card.height });
    await page.evaluate((html) => (document.body.innerHTML = html), card.html);
    await page.evaluate(() => document.fonts.ready);
    const path = join(root, "media/share", `${card.file}.jpg`);
    mkdirSync(dirname(path), { recursive: true });
    await page.screenshot({ path, type: "jpeg", quality: 88, clip: { x: 0, y: 0, width: card.width, height: card.height } });
    manifest[card.file] = cardHash(card);
  }
  writeFileSync(join(root, "media/share/cards.json"), JSON.stringify(manifest, null, 2) + "\n");
  console.log(`Drew ${cards.length} share cards into media/share/.`);
} finally {
  await browser.close();
}
