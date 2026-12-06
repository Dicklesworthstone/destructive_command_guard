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
  // Typed input is judged once typing pauses, and the previous answer stays up meanwhile, so wait for this one's rule.
  await page
    .waitForFunction(() => document.querySelector("#fig-console [data-c-out]")!.textContent!.includes("core.filesystem:rm-rf-root-home"), null, { timeout: 20_000 })
    .catch(() => assert.fail("The engine did not block a typed rm -rf."));
  await page.locator("#fig-console .try-meta b").waitFor();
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

  /* Builder, live: a ticked pack's command typed into the tester is blocked by the engine with that pack's rule.
     Unticking the pack lets it run, and the tester's offer to tick it again blocks it without losing the command. */
  const blockedBy = (fig: string, rule: string) =>
    page.waitForFunction(
      ([f, r]) => {
        const out = document.querySelector(`${f} [data-t-out]`)!;
        return !!out.querySelector(".verdict.deny") && !!out.querySelector(".lt-meta.live") && out.querySelector(".lt-verdict")!.textContent!.includes(r!);
      },
      [fig, rule],
      { timeout: 20_000 },
    );
  await page.locator("[data-filter]").fill("");
  await page.locator("#pk-database\\.redis").check();
  await page.locator("#fig-builder [data-t-input]").fill("redis-cli FLUSHALL");
  await blockedBy("#fig-builder", "database.redis:flushall");
  assert((await page.locator("#fig-builder [data-t-out]").innerText()).includes("Untick Redis and dcg lets this run"), "The builder should show that the pack is what stops it.");
  await page.locator("#pk-database\\.redis").uncheck();
  await page.locator('#fig-builder [data-tick="database.redis"]').click({ timeout: 20_000 });
  await blockedBy("#fig-builder", "database.redis:flushall");
  assert(await page.locator("#pk-database\\.redis").isChecked(), "Tick Redis should tick the pack.");
  assert.equal(await page.locator("#fig-builder [data-t-input]").inputValue(), "redis-cli FLUSHALL", "Ticking from the tester must keep the typed command.");

  /* Scan and install tabs switch. */
  await into(page, "#fig-scan");
  await page.getByRole("tab", { name: /Makefile/ }).click();
  assert(await page.locator("#scan-file-2").isVisible(), "The Makefile tab did not open.");

  /* Scan, live: a command typed into the clean script is found and lit, an added file brings its finding, and Reset
     puts the repository back. Each answer comes from the engine re-scanning every file in the browser. */
  const scanText = () => page.locator("#fig-scan [data-list]").innerText();
  await page.getByRole("tab", { name: /notes\.sh/ }).click();
  const notes = page.locator("#scan-file-4 .sc-input");
  await notes.click();
  await notes.evaluate((t: HTMLTextAreaElement) => t.setSelectionRange(t.value.length, t.value.length));
  await page.keyboard.type("\ngit stash clear");
  await page.waitForFunction(() => document.querySelector("#fig-scan [data-list]")!.textContent!.includes("stash-clear"), null, { timeout: 20_000 });
  assert.equal(await page.locator('#fig-scan [data-s="blocked"]').innerText(), "6", "The typed command should make six blocked.");
  assert((await page.locator("#scan-file-4 .sc-l.hit").innerText()).includes("git stash clear"), "The typed line was not lit.");
  assert((await page.locator("#scan-tab-4").innerText()).includes("1"), "The notes.sh tab should count one finding.");
  await page.locator("#fig-scan").getByRole("button", { name: "GitLab CI", exact: true }).click();
  await page.waitForFunction(() => document.querySelector("#fig-scan [data-list]")!.textContent!.includes("push-force-short"), null, { timeout: 10_000 });
  assert(await page.locator("#fig-scan .scan-file.on .sc-l.hit").isVisible(), "The added .gitlab-ci.yml should open with its line lit.");
  await page.locator("#fig-scan [data-reset]").click();
  await page.waitForFunction(() => document.querySelector('#fig-scan [data-s="blocked"]')!.textContent === "5", null, { timeout: 10_000 });
  assert(!(await scanText()).includes("stash-clear"), "Reset should drop the typed finding.");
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

  /* A pack's page: the engine's worker starts only once the reader reaches for the tester. An example chip is then
     blocked live with the pack's rule, a rule's "Try it" loads its own example, and the severity filter narrows. */
  await page.goto("/packs/kubernetes.kubectl/");
  await page.waitForTimeout(600);
  assert.equal(page.workers().length, 0, "A pack page started the engine before anyone used its tester.");
  await page.locator('.pp-try [data-ex][data-cmd="kubectl delete pvc data-postgres-0"]').click();
  await blockedBy(".pp-try", "kubernetes.kubectl:delete-pvc");
  assert(page.workers().length > 0, "The tester answered without the engine's worker.");
  assert((await page.locator(".pp-try [data-t-out]").innerText()).includes("Without this pack, dcg lets this run"), "The pack page should show what the pack changes.");
  const tryIt = page.locator(".rule-list [data-try]").first();
  const tryCmd = (await tryIt.getAttribute("data-cmd"))!;
  await tryIt.click();
  await page.waitForFunction((c) => (document.querySelector(".pp-try [data-t-input]") as HTMLTextAreaElement).value === c, tryCmd);
  await page.locator('[data-sev-filter] [data-v="critical"]').click();
  assert.deepEqual([...new Set(await page.locator(".rule-list > li:not([hidden])").evaluateAll((els) => els.map((e) => (e as HTMLElement).dataset.sev)))], ["critical"], "The severity filter should show only critical rules.");

  /* Phones: no sideways scroll anywhere a visitor lands. */
  const phone = watch(await browser.newPage({ baseURL: base, viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true }));
  for (const path of ["/", "/packs/", "/packs/careful_company_running_windows.guardrails/", "/packs/database.postgresql/", "/no-such-page/"]) {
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
