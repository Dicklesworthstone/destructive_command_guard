import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { packUrl } from "./catalogue";
import { packs, release, totals } from "./data";
import { home, homeNav } from "./home";
import { escape, origin, shell, type Shell } from "./layout";
import { packPage, packsIndex } from "./packsPages";
import { fmt, icon } from "./parts";
import { shareCards } from "./shareCards";

const root = resolve(import.meta.dir, "..");
const out = join(root, "out");
// Pagefind leaves content-addressed shards from earlier runs in its output directory.
rmSync(out, { recursive: true, force: true });

function emit(path: string, data: string | Uint8Array) {
  const dest = join(out, path);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, data);
}
const hash = (data: string | Uint8Array) => Bun.hash(data).toString(16).padStart(16, "0").slice(0, 10);
const versions = new Map<string, string>();
/** A static file's address, with its content hash so that a deploy never mixes two versions. */
function asset(file: string) {
  if (!versions.has(file)) versions.set(file, `${file}?v=${hash(readFileSync(join(root, "static", file)))}`);
  return versions.get(file)!;
}

/* ---------- Scripts ---------- */
const assetPath = (output: string) => `/assets/${output.replace(/^\.?\//, "")}`;
// The live demos run dcg's own evaluator: web/engine/pkg/dcg.wasm (`bun run engine`), driven by a worker. Both get
// content-hashed names, and the page scripts learn them through the __DCG_ENGINE__ constant (src/engine/client.ts),
// which is why they are built first. Nothing here loads them; a demo does, when it is first used.
const wasmFile = join(root, "engine/pkg/dcg.wasm");
if (!existsSync(wasmFile)) throw new Error(`${wasmFile} is missing. Build the engine with \`bun run engine\`.`);
const wasm = readFileSync(wasmFile);
const wasmPath = `/assets/dcg-${hash(wasm)}.wasm`;
emit(wasmPath, wasm);
const engineWorker = await Bun.build({
  entrypoints: [join(root, "src/engine/worker.ts")],
  target: "browser",
  format: "esm",
  minify: true,
  naming: "engine-[hash].[ext]",
});
if (!engineWorker.success) throw new AggregateError(engineWorker.logs, "The engine's worker did not bundle");
const workerOutput = engineWorker.outputs.find((o) => o.kind === "entry-point")!;
emit(assetPath(workerOutput.path), new Uint8Array(await workerOutput.arrayBuffer()));
// The in-browser benchmark's 3,000 corpus commands (src/engine-corpus.ts), fetched only when someone runs it.
const bench = readFileSync(join(root, "data/bench.json"));
const benchPath = `/assets/bench-${hash(bench)}.json`;
emit(benchPath, bench);

const bundle = await Bun.build({
  entrypoints: [join(root, "src/client/home.ts"), join(root, "src/client/packs.ts")],
  target: "browser",
  format: "esm",
  splitting: true,
  minify: true,
  naming: { entry: "[name]-[hash].[ext]", chunk: "[name]-[hash].[ext]" },
  metafile: true,
  define: { __DCG_ENGINE__: JSON.stringify({ worker: assetPath(workerOutput.path), wasm: wasmPath, bench: benchPath }) },
});
if (!bundle.success) throw new AggregateError(bundle.logs, "The figures did not bundle");
/** Each page script's output, by the script's name ("home", "packs"), as the bundler names it in its metafile. */
const entry: Record<string, string> = {};
for (const file of bundle.outputs) {
  if (file.kind === "entry-point") entry[file.path.replace(/^\.?\//, "").split("-")[0]!] = file.path;
  emit(assetPath(file.path), new Uint8Array(await file.arrayBuffer()));
}
const chunks = bundle.metafile!.outputs;
/** The output built from src/figures/<name>.ts, which home.ts loads with import() when that figure comes near. */
function figureChunk(name: string) {
  const source = join(root, "src/figures", `${name}.ts`);
  const found = Object.keys(chunks).find((k) => chunks[k]!.entryPoint && resolve(chunks[k]!.entryPoint!) === source);
  if (!found) throw new Error(`No bundled chunk for the figure "${name}"`);
  return found;
}
/** The given outputs and every chunk they import statically, dependencies first: all a browser needs to run them. */
function withImports(outputs: string[]) {
  const seen = new Set<string>();
  const order: string[] = [];
  const visit = (k: string) => {
    if (seen.has(k)) return;
    seen.add(k);
    const chunk = chunks[k];
    if (!chunk) throw new Error(`The bundler's metafile does not list ${k}`);
    for (const i of chunk.imports) if (i.kind === "import-statement") visit(i.path);
    order.push(k);
  };
  outputs.forEach(visit);
  return order;
}

/* ---------- Pages ---------- */
const cards = new Map(shareCards().map((c) => [c.file, c]));
/** A page's share card (src/shareCards.ts, drawn by `bun run stills`), with a content hash so platforms refetch it
 * when it changes, and its 2:1 version for X where there is one. */
function share(file = "home"): Shell["share"] {
  const url = (name: string) => {
    const path = `/media/share/${name}.jpg`;
    const disk = join(root, path);
    if (!existsSync(disk)) throw new Error(`${disk} is missing. Draw the share cards with \`bun run stills\`.`);
    return `${path}?v=${hash(readFileSync(disk))}`;
  };
  const card = cards.get(file);
  if (!card) throw new Error(`src/shareCards.ts has no card named ${file}.`);
  return { src: url(file), alt: card.alt, x: cards.has(`${file}-x`) ? url(`${file}-x`) : undefined };
}
const rel = { version: release.version, date: release.tagDate };
/** A pack's one-line description as a sentence, for a meta description that goes on after it. */
const sentence = (s: string) => (/[.!?]$/.test(s.trim()) ? s.trim() : `${s.trim()}.`);
const page = (o: Omit<Shell, "version" | "share" | "release">, card?: string) =>
  emit(`${o.path}index.html`.replace(/^\//, ""), shell({ ...o, share: share(card), version: asset, release: rel }));
// The class is set before the first paint, so content waits for its entrance only where scripts run. Module scripts
// run before DOMContentLoaded, so if the page's module has not marked the page "ready" by then (it failed, was
// blocked, or the browser has no modules) the class comes off and everything is shown as plain HTML. A slow network
// only delays that moment; it never strips the class and puts it back.
const js = `<script>(function(d){d.classList.add("js");document.addEventListener("DOMContentLoaded",function(){if(!d.classList.contains("ready"))d.classList.remove("js")})})(document.documentElement)</script>`;
// A page's module, with the chunks it asks for at once preloaded from the head. Without the preload the browser would
// learn of a figure's chunk only once the page was parsed and the module had run, and would fetch it a round trip
// later. `figures` names the figures that mount as soon as the module runs; the others load when scrolled near.
const script = (name: string, figures: string[] = []) =>
  withImports([entry[name]!, ...figures.map(figureChunk)])
    .map((k) => `<link rel="modulepreload" href="${assetPath(k)}">`)
    .join("") + `<script type="module" src="${assetPath(entry[name]!)}" onerror="document.documentElement.classList.remove('js')"></script>`;

page({
  path: "/",
  title: "dcg · Stop the commands your coding agent can’t undo",
  body: home(),
  nav: homeNav,
  // The hero's stream and the console under it come within home.ts's 700 px mount margin on first paint at every
  // common window size down to 360 px wide (the console is on screen at 1440×900 and 285 px below the fold at
  // 390×844), so they load with the page anyway; preloading only moves their requests earlier. Later figures are
  // over 1,100 px below the fold everywhere and stay lazy, so a phone that never scrolls never fetches them.
  head: `${js}<link rel="stylesheet" href="${asset("/home.css")}">${script("home", ["stream", "console"])}`,
});
page({
  path: "/packs/",
  title: "All packs and rules",
  description: `All ${fmt(totals.packs)} dcg packs and their ${fmt(totals.destructive)} blocking rules: git, filesystems, disks, databases, Kubernetes, Docker, cloud CLIs, Terraform, secrets managers and more. Recorded from release ${release.version}.`,
  body: packsIndex(),
  head: `${js}<link rel="stylesheet" href="${asset("/packs.css")}">${script("packs")}`,
}, "packs");
packs.forEach((p) =>
  page({
    path: packUrl(p.id),
    title: `${p.name} pack (${p.id})`,
    // dcg marks code with backticks; a meta description is plain text, so they go.
    description: `${sentence(p.description.split("\n")[0]!.replaceAll("`", ""))} ${p.destructive} blocking rules and ${p.safe} safe patterns in dcg’s ${p.id} pack.`,
    body: packPage(p),
    // The pack index's script also runs each pack's live tester. It loads the tester's code when the page runs and
    // the engine itself (src/engine/) only when a reader reaches for the tester.
    head: `${js}<link rel="stylesheet" href="${asset("/packs.css")}">${script("packs")}`,
  }, `packs/${p.id}`),
);
emit(
  "404.html",
  shell({
    path: "/404/",
    title: "Page not found",
    share: share(),
    version: asset,
    release: rel,
    noindex: true,
    head: `<link rel="stylesheet" href="${asset("/packs.css")}">`,
    body: `<div class="page-head missing"><div class="wrap"><p class="kick"><span class="lamp-dot on" aria-hidden="true"></span>404</p><h1 class="d2">Nothing at <em class="g">this path</em>.</h1><p class="lede">The page may have moved, or the link may have a typo. Nothing was deleted, we checked.</p><div class="cta"><a class="btn go" href="/">Go to the overview${icon("right")}</a><a class="btn" href="/packs/">Browse the packs</a></div></div></div>`,
  }),
);

/* ---------- Files ---------- */
const notFinderJunk = (f: string) => !/(^|\/)(\.DS_Store|\._[^/]*)$/.test(f);
cpSync(join(root, "static"), out, { recursive: true, filter: notFinderJunk });
// The share cards' manifest (cards.json) and the old card's facts file are for src/check.ts, not for visitors.
if (existsSync(join(root, "media")))
  cpSync(join(root, "media"), join(out, "media"), { recursive: true, filter: (f) => notFinderJunk(f) && !/(\.card|\/cards)\.json$/.test(f) });
for (const [font, pkg, file] of [
  ["inter-latin", "inter", "inter-latin-opsz-normal"],
  ["mono-latin", "jetbrains-mono", "jetbrains-mono-latin-wght-normal"],
] as const) {
  const dir = join(root, "node_modules/@fontsource-variable", pkg);
  emit(`fonts/${font}.woff2`, readFileSync(join(dir, "files", `${file}.woff2`)));
  emit(`fonts/${pkg}-license.txt`, readFileSync(join(dir, "LICENSE")));
}
const urls = ["/", "/packs/", ...packs.map((p) => packUrl(p.id))];
emit(
  "sitemap.xml",
  `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${urls.map((p) => `<url><loc>${escape(origin + p)}</loc></url>`).join("")}</urlset>`,
);
emit("robots.txt", `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
// Read by hosts that take a headers file. Files under /assets/ have a content hash in their names, so they never
// change. The fonts keep stable names (the stylesheet and the preload links point at them), so they are cached for a
// week and then revalidated, which picks up a new version after a dependency update.
// Every page is cross-origin isolated (src/serve.ts sends the same two headers). The site loads nothing from other
// origins, so this costs nothing, and it lets the browser time the live demos to 5 µs instead of 100 µs: without it,
// Chrome rounds performance.now(), which the engine's clock reads, and the benchmark's fast bins come out empty.
emit(
  "_headers",
  "/*\n  Cross-Origin-Opener-Policy: same-origin\n  Cross-Origin-Embedder-Policy: require-corp\n/assets/*\n  Cache-Control: public, max-age=31536000, immutable\n/fonts/*\n  Cache-Control: public, max-age=604800\n",
);
console.log(`Built ${urls.length} pages from dcg ${release.version}: ${totals.packs} packs, ${totals.destructive} rules.`);
