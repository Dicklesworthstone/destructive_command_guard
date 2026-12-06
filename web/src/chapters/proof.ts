import { readFileSync } from "node:fs";
import { join } from "node:path";
import { agents } from "../agents";
import { keyId, release, root, source } from "../data";
import { benchItems } from "../engine/client";
import { batch } from "../engineAtBuild";
import { benchHtml, summarize } from "../figures/benchView";
import { escape, repo } from "../layout";
import { chapterClose, chapterOpen, figure, fmt, icon, section, type Chapter } from "../parts";

const meta: Chapter = {
  id: "proof",
  number: "07",
  label: "Proof",
  short: "Proof",
  colour: "#cbd5e1",
  title: "Built to be right *every time*.",
  thesis: `dcg stands in front of every command your agents run, so it has to be right and it has to be fast. It is written in Rust${source.forbidUnsafe ? " with unsafe code forbidden" : ""}, and release ${release.version} ships with ${fmt(source.tests)} tests, a ${fmt(source.corpusCases)}-case corpus of known bypass attempts and ${source.fuzzTargets} fuzz targets.`,
  sections: [
    ["numbers", "The test suite"],
    ["speed", "Speed, measured here"],
    ["failsafe", "Fails safe"],
    ["releases", "Signed releases"],
  ],
};

function numbersFigure() {
  const items: [string, string, string][] = [
    [fmt(source.tests), "tests", "Unit and integration tests in the release source."],
    [fmt(source.corpusCases), "corpus cases", "Dangerous commands, safe ones, and spellings built to slip past, each pinned to the verdict it must get."],
    [String(source.fuzzTargets), "fuzz targets", "Parsers and evaluators fed generated input around the clock."],
    [String(source.harnessAgents.length), "agent protocols", "Checked end to end against the release binary before every release."],
    [fmt(source.commits), "commits", `Of history up to ${release.tag}.`],
    [String(source.releases), "releases", "Tagged, signed and published."],
  ];
  return figure({
    name: "numbers",
    todo: `Counted from the ${release.tag} source when this site was built.`,
    body: `<ul class="numbers">${items.map(([n, l, d]) => `<li><b>${n}</b><strong>${l}</strong><span>${escape(d)}</span></li>`).join("")}</ul>`,
  });
}

function speedFigure() {
  const data = JSON.parse(readFileSync(join(root, "data/bench.json"), "utf8")) as { dialects: string; commands: string[]; source: string };
  const items = benchItems(data);
  // The same 3,000 commands through the same engine at build time, so the figure shows real numbers before it runs.
  const { results } = batch(items);
  const at = summarize(results);
  return figure({
    name: "bench",
    todo: `${fmt(items.length)} commands from dcg’s own test corpus, judged one by one by the engine in your browser as this comes into view.`,
    kind: "live",
    mount: true,
    note: `The commands are drawn from \`tests/corpus\` and the pack fixtures in every shell dialect, heredocs included. This is the WebAssembly build in a browser tab; the native binary your agents call runs faster still.`,
    body: benchHtml(at, items.length, "build"),
  });
}

function failsafeFigure() {
  const cards: [string, string][] = [
    ["Out of time", `Past the ${fmt(source.hookBudgetMs)} ms deadline the command waits for your review, or is blocked where an agent can’t ask. Slow never means safe.`],
    ["Too large to read", "An oversized command is treated the same way: review or block."],
    ["Code it can’t parse in time", "A bounded fallback scan still looks for the dangerous calls; strict mode blocks outright."],
    ["A plugin gets no answer", "OpenCode, Oh My Pi and Amp bridges block, with the reason shown."],
    ["Nobody watching", "When an agent reports it skips approvals, commands dcg can’t verify are denied instead of asked about."],
  ];
  return figure({
    name: "failsafe",
    todo: "What dcg does when it can’t reach a clean answer.",
    body: `<ul class="failsafe">${cards.map(([t, d]) => `<li>${icon("stop")}<div><h4>${escape(t)}</h4><p>${escape(d)}</p></div></li>`).join("")}</ul>`,
  });
}

function releasesFigure() {
  const platforms: [string, string][] = [
    ["Linux x86_64", "static, musl"],
    ["Linux ARM64", "glibc"],
    ["macOS Apple Silicon", ""],
    ["macOS Intel", ""],
    ["Windows x64", "native"],
    ["Windows ARM64", "native"],
  ];
  return figure({
    name: "releases",
    todo: "What you download, and how the installer checks it.",
    body: `<div class="rel"><ul class="platforms">${platforms.map(([p, n]) => `<li>${escape(p)}${n ? `<small>${n}</small>` : ""}</li>`).join("")}</ul>
<ol class="rel-checks"><li><b>SHA-256</b><span>Every archive ships with its checksum.</span></li><li><b>Minisign</b><span>Every archive and installer is signed with the project key <code>${escape(keyId)}</code>, and the verified install recipe checks the installer’s signature and pinned hash before it runs a line.</span></li><li><b>Provenance</b><span>Each binary records the tag and commit it was built from; <code>dcg --version</code> prints them.</span></li></ol></div>`,
  });
}

function render() {
  return (
    chapterOpen(meta) +
    section({
      id: "numbers",
      eyebrow: "The test suite",
      title: "Tested like it sits *in front of your work*.",
      kicker: "Every command that once slipped through, or was stopped by mistake, comes back as a regression test, so the same mistake can’t return unnoticed.",
      body: numbersFigure(),
    }) +
    section({
      id: "speed",
      eyebrow: "Speed, measured here",
      title: "Thousands of commands, *in a blink*.",
      kicker: `Most commands name no tool any enabled pack watches and leave after one keyword scan. The rest get the full reading. Either way your agent doesn’t wait: here are ${fmt(3000)} real commands, timed in your browser.`,
      body: speedFigure(),
    }) +
    section({
      id: "failsafe",
      eyebrow: "Fails safe",
      title: "When in doubt, *it stops*.",
      kicker: "A guard that guesses is no guard. Whenever dcg can’t finish its reading, it takes the safe side.",
      body: failsafeFigure(),
    }) +
    section({
      id: "releases",
      eyebrow: "Releases",
      title: "Signed binaries for *six platforms*.",
      kicker: `Native builds for Linux, macOS and Windows on x86 and ARM, for every one of the ${agents.length} agents it guards.`,
      body: releasesFigure(),
    }) +
    chapterClose
  );
}

export const proofChapter = { meta, render, repo };
