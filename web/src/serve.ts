/**
 * A local preview of out/, answering like the Worker's asset handling: a directory without its trailing slash
 * redirects to it, a directory serves its index.html, and a miss serves 404.html.
 */
import { existsSync, statSync } from "node:fs";
import { join, normalize, resolve } from "node:path";

const out = resolve(import.meta.dir, "../out");
const port = Number(process.env.PORT ?? 8787);
// The same cross-origin isolation the deployed site sends (the /* rule in out/_headers), so the live demos' timings
// have the same resolution here as there.
const ISOLATED = { "cross-origin-opener-policy": "same-origin", "cross-origin-embedder-policy": "require-corp" };
Bun.serve({
  port,
  fetch(req) {
    // A redirect's headers are immutable, so every answer is copied into one whose headers can take the two more.
    const res = answer(req);
    const headers = new Headers(res.headers);
    for (const [k, v] of Object.entries(ISOLATED)) headers.set(k, v);
    return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
  },
});
function answer(req: Request): Response {
  {
    const url = new URL(req.url);
    let path: string;
    try {
      path = normalize(decodeURIComponent(url.pathname));
    } catch {
      return new Response("Bad path", { status: 400 });
    }
    let file = join(out, path);
    if (file !== out && !file.startsWith(out + "/")) return new Response("Bad path", { status: 400 });
    if (existsSync(file) && statSync(file).isDirectory()) {
      // Built from the origin, and with one leading slash, so "//packs" cannot become a redirect to a host "packs".
      if (!url.pathname.endsWith("/")) return Response.redirect(`${url.origin}${url.pathname.replace(/^\/+/, "/")}/${url.search}`, 308);
      file = join(file, "index.html");
    }
    if (existsSync(file)) return new Response(Bun.file(file));
    return new Response(Bun.file(join(out, "404.html")), { status: 404, headers: { "content-type": "text/html; charset=utf-8" } });
  }
}
console.log(`Serving out/ at http://localhost:${port}`);
