/** A local preview of out/, answering like the Worker: directories serve index.html, misses serve 404.html. */
import { existsSync, statSync } from "node:fs";
import { join, normalize, resolve } from "node:path";

const out = resolve(import.meta.dir, "../out");
const port = Number(process.env.PORT ?? 8787);
Bun.serve({
  port,
  fetch(req) {
    const path = normalize(decodeURIComponent(new URL(req.url).pathname));
    let file = join(out, path);
    if (!file.startsWith(out)) return new Response("Bad path", { status: 400 });
    if (existsSync(file) && statSync(file).isDirectory()) file = join(file, "index.html");
    if (existsSync(file)) return new Response(Bun.file(file));
    return new Response(Bun.file(join(out, "404.html")), { status: 404, headers: { "content-type": "text/html; charset=utf-8" } });
  },
});
console.log(`Serving out/ at http://localhost:${port}`);
