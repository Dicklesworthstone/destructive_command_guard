import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { packUrl } from "./catalogue";
import { packs, release, totals } from "./data";
import { home, homeNav } from "./home";
import { escape, origin, shell, type Shell } from "./layout";
import { packPage, packsIndex } from "./packsPages";
import { fmt, icon } from "./parts";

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
const bundle = await Bun.build({
  entrypoints: [join(root, "src/client/home.ts"), join(root, "src/client/packs.ts")],
  target: "browser",
  format: "esm",
  splitting: true,
  minify: true,
  naming: { entry: "[name]-[hash].[ext]", chunk: "[name]-[hash].[ext]" },
});
if (!bundle.success) throw new AggregateError(bundle.logs, "The figures did not bundle");
const entry: Record<string, string> = {};
for (const file of bundle.outputs) {
  const path = `/assets/${file.path.replace(/^\.?\//, "")}`;
  if (file.kind === "entry-point") entry[file.path.replace(/^\.?\//, "").split("-")[0]!] = path;
  emit(path, new Uint8Array(await file.arrayBuffer()));
}

/* ---------- Pages ---------- */
function share(): Shell["share"] {
  const path = "/media/share/home.jpg";
  const disk = join(root, path);
  return {
    src: existsSync(disk) ? `${path}?v=${hash(readFileSync(disk))}` : path,
    alt: "dcg. Stop the commands you can’t undo. Agent commands flow toward a barrier; git reset --hard is stopped with its rule ID while git status passes.",
  };
}
const rel = { version: release.version, date: release.tagDate };
/** A pack's one-line description as a sentence, for a meta description that goes on after it. */
const sentence = (s: string) => (/[.!?]$/.test(s.trim()) ? s.trim() : `${s.trim()}.`);
const page = (o: Omit<Shell, "version" | "share" | "release">) => emit(`${o.path}index.html`.replace(/^\//, ""), shell({ ...o, share: share(), version: asset, release: rel }));
// The class is set before the first paint, so content waits for its entrance only where scripts run. Module scripts
// run before DOMContentLoaded, so if the page's module has not marked the page "ready" by then (it failed, was
// blocked, or the browser has no modules) the class comes off and everything is shown as plain HTML. A slow network
// only delays that moment; it never strips the class and puts it back.
const js = `<script>(function(d){d.classList.add("js");document.addEventListener("DOMContentLoaded",function(){if(!d.classList.contains("ready"))d.classList.remove("js")})})(document.documentElement)</script>`;
const script = (name: string) => `<link rel="modulepreload" href="${entry[name]}"><script type="module" src="${entry[name]}" onerror="document.documentElement.classList.remove('js')"></script>`;

page({
  path: "/",
  title: "dcg · Stop the commands your coding agent can’t undo",
  body: home(),
  nav: homeNav,
  head: `${js}<link rel="stylesheet" href="${asset("/home.css")}">${script("home")}`,
});
page({
  path: "/packs/",
  title: "All packs and rules",
  description: `All ${fmt(totals.packs)} dcg packs and their ${fmt(totals.destructive)} blocking rules: git, filesystems, disks, databases, Kubernetes, Docker, cloud CLIs, Terraform, secrets managers and more. Recorded from release ${release.version}.`,
  body: packsIndex(),
  head: `${js}<link rel="stylesheet" href="${asset("/packs.css")}">${script("packs")}`,
});
packs.forEach((p) =>
  page({
    path: packUrl(p.id),
    title: `${p.name} pack (${p.id})`,
    description: `${sentence(p.description.split("\n")[0]!)} ${p.destructive} blocking rules and ${p.safe} safe patterns in dcg’s ${p.id} pack.`,
    body: packPage(p),
    head: `<link rel="stylesheet" href="${asset("/packs.css")}">`,
  }),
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
// The share card's facts file is for src/check.ts, not for visitors.
if (existsSync(join(root, "media")))
  cpSync(join(root, "media"), join(out, "media"), { recursive: true, filter: (f) => notFinderJunk(f) && !f.endsWith(".card.json") });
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
emit(
  "_headers",
  "/assets/*\n  Cache-Control: public, max-age=31536000, immutable\n/fonts/*\n  Cache-Control: public, max-age=604800\n",
);
console.log(`Built ${urls.length} pages from dcg ${release.version}: ${totals.packs} packs, ${totals.destructive} rules.`);
