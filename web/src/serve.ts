/**
 * A local preview of out/, answering like the Worker's asset handling: a directory without its trailing slash
 * redirects to it, a directory serves its index.html, and a miss serves 404.html.
 */
import { existsSync, statSync } from "node:fs";
import { join, normalize, resolve } from "node:path";

const out = resolve(import.meta.dir, "../out");
const port = Number(process.env.PORT ?? 8787);
Bun.serve({
  port,
  fetch(req) {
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
  },
});
console.log(`Serving out/ at http://localhost:${port}`);
