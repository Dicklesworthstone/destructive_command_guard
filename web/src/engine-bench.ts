/**
 * Measures the in-browser engine in Chrome: how long it takes to start (download, compile, instantiate, warm up), how
 * long each command takes once it runs, and whether any of it costs the page's main thread a long task or a frame
 * while the page scrolls.
 *
 *   bun run build && bun run engine:bench           # serves out/ with src/serve.ts on port 8852
 *   bun run engine:bench http://127.0.0.1:8819      # a preview that is already running out/
 *
 * The site's pages do not load the engine yet, so the page is handed src/engine/client.ts as an extra script, built
 * exactly as src/build.ts builds it and pointed at the worker and module in out/assets.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { chromium } from "playwright-core";

const web = resolve(import.meta.dir, "..");
const assets = join(web, "out/assets");
const find = (re: RegExp) => {
  const name = readdirSync(assets).find((f) => re.test(f));
  if (!name) throw new Error(`No ${re} in out/assets. Run \`bun run build\` first.`);
  return `/assets/${name}`;
};
const urls = { worker: find(/^engine-.*\.js$/), wasm: find(/^dcg-.*\.wasm$/) };

const probe = await Bun.build({
  entrypoints: [join(web, "src/engine/client.ts")],
  target: "browser",
  format: "esm",
  minify: true,
  define: { __DCG_ENGINE__: JSON.stringify(urls) },
});
if (!probe.success) throw new AggregateError(probe.logs, "The client did not bundle");
const probeCode = await probe.outputs[0]!.text();

/** A few hundred commands of every shape from the regression corpus, for per-command latency. */
function corpus(): string[] {
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) walk(path);
      else if (name.endsWith(".toml")) files.push(path);
    }
  };
  walk(join(web, "../tests/corpus"));
  const all = files.flatMap((f) => ((Bun.TOML.parse(readFileSync(f, "utf8")) as { case?: { command?: unknown }[] }).case ?? []).map((c) => c.command));
  return [...new Set(all.filter((c): c is string => typeof c === "string" && c.length > 0))].slice(0, 400);
}
const commands = corpus();

let server: ReturnType<typeof Bun.spawn> | undefined;
let base = process.argv[2];
if (!base) {
  const port = 8852;
  server = Bun.spawn(["bun", "src/serve.ts"], { cwd: web, env: { ...process.env, PORT: String(port) }, stdout: "ignore", stderr: "inherit" });
  base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 50; i++) {
    if (await fetch(base).then((r) => r.ok).catch(() => false)) break;
    await Bun.sleep(100);
  }
}
base = new URL(base).origin;
// A GET, since Bun's server leaves Content-Type off its answers to HEAD.
const head = await fetch(base + urls.wasm);
await head.body?.cancel();
console.log(`${base}${urls.wasm}: ${head.status}, Content-Type ${head.headers.get("content-type")}, ${head.headers.get("content-length")} bytes`);

const browser = await chromium.launch({ channel: "chrome", headless: true });
const profiles = [
  { name: "localhost", network: undefined },
  // Roughly a good home connection: the page's own requests and the worker's go through the same throttle.
  { name: "50 Mbit/s, 30 ms", network: { latency: 30, downloadThroughput: (50e6 / 8) | 0, uploadThroughput: (10e6 / 8) | 0 } },
];
try {
  for (const profile of profiles) {
    const context = await browser.newContext({ baseURL: base, viewport: { width: 1440, height: 900 } });
    const page = await context.newPage();
    if (profile.network) {
      const cdp = await context.newCDPSession(page);
      await cdp.send("Network.enable");
      await cdp.send("Network.emulateNetworkConditions", { offline: false, ...profile.network });
    }
    await page.route("**/__engine-probe.js", (route) => route.fulfill({ body: probeCode, contentType: "text/javascript" }));
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(e.message));
    await page.goto("/", { waitUntil: "load" });
    await page.waitForTimeout(2000);

    const result = await page.evaluate(async (commands) => {
      const longTasks: { start: number; duration: number }[] = [];
      const observer = new PerformanceObserver((list) => {
        for (const e of list.getEntries()) longTasks.push({ start: e.startTime, duration: e.duration });
      });
      observer.observe({ type: "longtask" });
      // Scroll the page the whole time, as a visitor reading on would, and record every frame.
      const frames: number[] = [];
      let scrolling = true;
      let last = performance.now();
      const tick = (t: number) => {
        frames.push(t - last);
        last = t;
        window.scrollBy(0, 3);
        if (window.scrollY + innerHeight >= document.body.scrollHeight - 2) window.scrollTo(0, 0);
        if (scrolling) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);

      // A quiet stretch first, so the page's own long tasks (its figures) are known.
      await new Promise((r) => setTimeout(r, 3000));
      const baselineTasks = longTasks.length;
      const baselineFrames = frames.length;
      const marks = { engineStart: performance.now() };

      const m = (await import("/__engine-probe.js" as string)) as typeof import("./engine/client");
      const t0 = performance.now();
      const info = await m.warm();
      const t1 = performance.now();
      const first = await m.engine.test("git reset --hard HEAD~3");
      const t2 = performance.now();
      const roundTrips: number[] = [];
      const inside: number[] = [];
      for (const command of commands) {
        const s = performance.now();
        const v = await m.engine.test(command, { dialect: "posix" });
        roundTrips.push(performance.now() - s);
        inside.push(v.elapsed_us / 1000);
      }
      const explainStart = performance.now();
      const explain = await m.engine.explain("git reset --hard HEAD~3");
      const explainMs = performance.now() - explainStart;
      const scanStart = performance.now();
      const scan = await m.engine.scan([
        { path: "Makefile", content: "reset:\n\tgit reset --hard origin/main\n" },
        { path: ".github/workflows/ci.yml", content: "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: rm -rf /\n" },
      ]);
      const scanMs = performance.now() - scanStart;
      scrolling = false;
      observer.disconnect();
      const engineTasks = longTasks.filter((t) => t.start >= marks.engineStart);
      const engineFrames = frames.slice(baselineFrames);
      return {
        info,
        warmWall: t1 - t0,
        firstCall: t2 - t1,
        first: { decision: first.decision, rule_id: first.rule_id },
        roundTrips,
        inside,
        explain: { ms: explainMs, rule: explain.match?.rule_id },
        scan: { ms: scanMs, findings: scan.findings.length },
        baseline: { longTasks: baselineTasks, frames: baselineFrames },
        engineWindowMs: performance.now() - marks.engineStart,
        engineLongTasks: engineTasks,
        engineFrames: {
          count: engineFrames.length,
          maxGap: Math.max(...engineFrames),
          over34: engineFrames.filter((f) => f > 34).length,
        },
      };
    }, commands);

    const pct = (xs: number[], p: number) => [...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor((xs.length * p) / 100))]!;
    const ms = (n: number) => `${n.toFixed(1)} ms`;
    const t = result.info.timings;
    console.log(`\n${profile.name}: dcg ${result.info.dcg_version}`);
    console.log(
      `  start (in the worker): fetch ${ms(t.fetch)}, compile done ${ms(t.compile)} after the request began, instantiate ${ms(t.instantiate)}, warm-up ${ms(t.warmup)}, total ${ms(t.total)}; page-side warm() ${ms(result.warmWall)}`,
    );
    console.log(`  first command after warm(): ${ms(result.firstCall)} (${result.first.decision} ${result.first.rule_id})`);
    console.log(
      `  ${result.roundTrips.length} corpus commands: round trip p50 ${ms(pct(result.roundTrips, 50))}, p95 ${ms(pct(result.roundTrips, 95))}, max ${ms(Math.max(...result.roundTrips))}; inside the engine p50 ${ms(pct(result.inside, 50))}, p95 ${ms(pct(result.inside, 95))}`,
    );
    console.log(`  explain ${ms(result.explain.ms)} (${result.explain.rule}); scan of 2 files ${ms(result.scan.ms)} (${result.scan.findings} findings)`);
    console.log(
      `  main thread over ${ms(result.engineWindowMs)} with the engine starting and working, page scrolling: ${result.engineLongTasks.length} long tasks${result.engineLongTasks.length ? ` (${result.engineLongTasks.map((l) => ms(l.duration)).join(", ")})` : ""}; ${result.engineFrames.count} frames, longest ${ms(result.engineFrames.maxGap)}, ${result.engineFrames.over34} over 34 ms. Before the engine: ${result.baseline.longTasks} long tasks in 3 s.`,
    );
    if (errors.length) console.log(`  page errors: ${errors.join("; ")}`);
    await context.close();
  }
} finally {
  await browser.close();
  server?.kill();
}
