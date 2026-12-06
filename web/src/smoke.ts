/**
 * Drives a running site in Chrome: every figure mounts, the controls change what they say they change, rule search
 * finds rules, nothing scrolls sideways on a phone, and no page logs an error.
 *
 *   bun run smoke                         # the local preview (bun run serve)
 *   bun run smoke https://dcg-tool.com    # a deployment
 */
import assert from "node:assert/strict";
import { chromium, type Page } from "playwright-core";

const base = new URL(process.argv[2] ?? "http://localhost:8787").origin;
const browser = await chromium.launch({ channel: "chrome", headless: true });
const errors: string[] = [];
const watch = (page: Page) => {
  page.on("pageerror", (e) => errors.push(`${page.url()}: ${e.message}`));
  // The visit to a missing page is deliberate; Chrome logs its 404 as a console error.
  page.on("console", (m) => m.type() === "error" && !page.url().endsWith("/no-such-page/") && errors.push(`${page.url()}: ${m.text()}`));
  page.on("response", (r) => {
    if (r.status() >= 400 && !r.url().endsWith("/no-such-page/")) errors.push(`${r.status()} ${r.url()}`);
  });
  return page;
};
const sideways = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
const visitAll = (page: Page) =>
  page.evaluate(async () => {
    for (let y = 0; y < document.body.scrollHeight; y += 600) {
      window.scrollTo(0, y);
      await new Promise((r) => setTimeout(r, 30));
    }
  });
const into = (page: Page, sel: string) => page.evaluate((s) => document.querySelector(s)!.scrollIntoView({ block: "center", behavior: "instant" }), sel);

try {
  const page = watch(await browser.newPage({ baseURL: base, viewport: { width: 1440, height: 900 } }));
  await page.goto("/");

  /* The stream runs, counts what it lets through and stops, and pauses on request. */
  await page.locator("#fig-stream[data-ready]").waitFor({ timeout: 15_000 });
  const tally = async () => Number(await page.locator('#fig-stream [data-n="ran"]').innerText()) + Number(await page.locator('#fig-stream [data-n="stopped"]').innerText());
  const before = await tally();
  await page.waitForTimeout(2500);
  assert((await tally()) > before, "The stream did not move.");
  await page.getByRole("button", { name: "Pause the animation" }).click();
  const paused = await tally();
  await page.waitForTimeout(1500);
  assert.equal(await tally(), paused, "Pause did not stop the stream.");

  /* The live console: dcg's engine, in WebAssembly, judges a typed command, then a preset, and suggests a pack. */
  await page.locator("#fig-console[data-ready]").waitFor();
  const field = page.locator("[data-c-input]");
  await field.fill("rm -r'f' ~/src");
  await page.locator("#fig-console .try-meta b").waitFor({ timeout: 20_000 });
  assert((await page.locator("#fig-console [data-c-out]").innerText()).includes("core.filesystem:rm-rf-root-home"), "The engine did not block a typed rm -rf.");
  assert((await page.locator("#fig-console [data-mirror] mark").innerText()).length > 0, "The console did not mark the matched text.");
  await page.locator('#fig-console [data-preset="kubectl-ns"]').click();
  await page.waitForFunction(() => document.querySelector("#fig-console [data-c-out]")!.textContent!.includes("kubernetes.kubectl:delete-namespace"));
  await field.fill("terraform destroy -auto-approve");
  await page.getByRole("button", { name: "Turn it on" }).click({ timeout: 10_000 });
  await page.waitForFunction(() => document.querySelector("#fig-console [data-c-out]")!.textContent!.includes("infrastructure.terraform:destroy"));

  /* Every figure mounts once it comes near. */
  await visitAll(page);
  for (const name of ["incidents", "replay", "duel", "wire", "builder", "scan", "install"]) {
    await page.locator(`[data-fig="${name}"][data-ready]`).waitFor({ timeout: 10_000 }).catch(() => {
      throw Error(`The ${name} figure did not mount.`);
    });
  }

  /* Incidents: picking a task shows its panel. */
  await into(page, "#fig-incidents");
  await page.getByRole("tab", { name: /rejected push/ }).click();
  assert(await page.locator("#inc-push-force").isVisible(), "The incident tab did not switch panels.");

  /* Replay: steps forward and back. */
  await into(page, "#fig-replay");
  await page.locator("#fig-replay [data-restart]").click();
  await page.locator("#fig-replay [data-next]").click();
  assert.equal(await page.locator("#fig-replay [data-at]").innerText(), "Step 2 of 6");
  assert((await page.locator("#fig-replay [data-reply]").innerText()).includes("BLOCKED by dcg"), "Step 2 should show dcg's denial.");

  /* Duel: a filter that matches everything gets the allowed rows wrong; an empty one gets the blocked rows wrong. */
  await into(page, "#fig-duel");
  const score = async () => Number(await page.locator('#fig-duel [data-score="naive"]').innerText());
  const total = Number(await page.locator("#fig-duel [data-total]").first().innerText());
  await page.locator("#duel-re").fill(".");
  const everything = await score();
  await page.locator("#duel-re").fill("");
  const nothing = await score();
  assert.equal(everything + nothing, total, "Match-all and match-none should split the rows exactly.");
  await page.locator("#duel-re").fill("(");
  assert(await page.locator("#fig-duel [data-err]").isVisible(), "An invalid expression should explain itself.");
  await page.locator("#fig-duel [data-reset]").click();

  /* Agents: switching agent and command changes the recorded answer. */
  await into(page, "#fig-wire");
  await page.getByRole("button", { name: /^Reasonix/ }).click();
  // innerText applies the label's text-transform, so match without regard to case.
  assert(/exit 2/i.test(await page.locator('#fig-wire [data-w="view"]').innerText()), "Reasonix blocks with exit 2.");
  await page.locator('#fig-wire [data-seg="which"] [data-v="allow"]').click();
  assert(/exit 0/i.test(await page.locator('#fig-wire [data-w="view"]').innerText()), "Allowed commands exit 0.");

  /* Builder: ticking a pack adds it to the config; the filter narrows the list. */
  await into(page, "#fig-builder");
  await page.locator("#pk-kubernetes\\.kubectl").check();
  assert((await page.locator("[data-config]").innerText()).includes('"kubernetes.kubectl"'), "The config missed a ticked pack.");
  await page.locator("[data-filter]").fill("terraform");
  assert(await page.locator('.pk-row[data-pack="infrastructure.terraform"]').isVisible(), "The filter hid Terraform.");
  assert(!(await page.locator('.pk-row[data-pack="database.redis"]').isVisible()), "The filter kept Redis.");

  /* Scan and install tabs switch. */
  await into(page, "#fig-scan");
  await page.getByRole("tab", { name: /Makefile/ }).click();
  assert(await page.locator("#scan-file-2").isVisible(), "The Makefile tab did not open.");
  await into(page, "#fig-install");
  await page.getByRole("tab", { name: /Homebrew/ }).click();
  assert((await page.locator("#ipanel-brew").innerText()).includes("brew install"), "The Homebrew tab did not open.");

  /* The pack catalogue: filtering cards and searching rule text. */
  await page.goto("/packs/");
  await page.locator("[data-pack-filter]").fill("flushall");
  await page.locator("[data-rule-hits]:not([hidden]) li").first().waitFor({ timeout: 10_000 });
  const firstHit = await page.locator("[data-rule-hits] a").first().getAttribute("href");
  assert(firstHit?.includes("/packs/database.redis/#r-"), `Searching FLUSHALL should find the Redis pack, got ${firstHit}`);
  await page.goto(firstHit!);
  assert(await page.locator(".rl-name:target").isVisible(), "The rule link should land on its rule.");

  /* Phones: no sideways scroll anywhere a visitor lands. */
  const phone = watch(await browser.newPage({ baseURL: base, viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }));
  for (const path of ["/", "/packs/", "/packs/careful_company_running_windows.guardrails/", "/no-such-page/"]) {
    await phone.goto(path);
    await visitAll(phone);
    assert.equal(await sideways(phone), 0, `${path} scrolls sideways on a phone.`);
  }
  assert.equal((await phone.goto("/no-such-page/"))?.status(), 404, "A missing page should answer 404.");

  assert.deepEqual(errors, [], "Errors while browsing.");
  console.log(`Smoke passed against ${base}.`);
} finally {
  await browser.close();
}
