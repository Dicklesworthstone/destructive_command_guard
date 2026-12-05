import { byCategory, categoryName, packUrl, topRules } from "../catalogue";
import { customPack, tagged } from "../corpus";
import { packs, release, samples, shown, totals } from "../data";
import { escape } from "../layout";
import { chapterClose, chapterOpen, code, copyButton, fmt, figure, icon, section, verdict, type Chapter } from "../parts";

const meta: Chapter = {
  id: "packs",
  number: "04",
  label: "Packs",
  short: "Packs",
  colour: "#3ddc97",
  title: "Start with git and files. *Add your stack.*",
  thesis: `A fresh install turns on three packs: core.git, core.filesystem and system.disk. The other ${fmt(totals.packs - totals.defaults)} cover databases, Kubernetes, cloud CLIs, Terraform, secrets managers, CI systems and more than a dozen other kinds of tool. Each stays off until you list it in config.toml, so dcg only judges the tools you actually use.`,
  sections: [
    ["builder", "Build a config"],
    ["pack-verdicts", "Packs at work"],
    ["custom", "Your own tools"],
  ],
};

/** The config a set of checked packs produces. Shared with the figure's script through the same rules. */
export function configToml(enabled: string[], diskOff: boolean) {
  const lines = ["# ~/.config/dcg/config.toml", "[packs]"];
  if (enabled.length) lines.push("enabled = [", ...enabled.map((id) => `    "${id}",`), "]");
  else lines.push("enabled = []  # core.git, core.filesystem and system.disk are on already");
  if (diskOff) lines.push('disabled = ["system.disk"]');
  return lines.join("\n");
}

function builderFigure() {
  const data = packs.map((p) => ({
    id: p.id,
    name: p.name,
    category: categoryName(p.category),
    description: p.description.split("\n")[0],
    on: p.enabled,
    core: p.category === "core",
    destructive: p.destructive,
    safe: p.safe,
    rules: topRules(p, 4).map((r) => [r.name, r.severity, r.reason] as const),
  }));
  const groups = byCategory
    .map(
      (c) => `<li class="pk-group" data-cat="${c.id}"><p class="pk-cat">${escape(c.name)}<span>${c.packs.length}</span></p><ul>${c.packs
        .map(
          (p) =>
            `<li class="pk-row" data-pack="${p.id}" data-text="${escape((p.id + " " + p.name + " " + p.keywords.join(" ")).toLowerCase())}"><label class="pk-check"><input type="checkbox" id="pk-${p.id}" aria-label="Enable ${escape(p.name)}"${p.enabled ? " checked" : ""}${p.category === "core" ? " disabled" : ""}></label><button type="button" class="pk-pick" data-show="${p.id}"${p.id === "database.postgresql" ? ' aria-pressed="true"' : ' aria-pressed="false"'}><b>${escape(p.name)}</b><code>${escape(p.id)}</code></button>${p.enabled ? `<span class="pk-default">${p.category === "core" ? "Always on" : "On by default"}</span>` : ""}</li>`,
        )
        .join("")}</ul></li>`,
    )
    .join("");
  const first = packs.find((p) => p.id === "database.postgresql")!;
  const detail = `<p class="pk-d-cat">${escape(categoryName(first.category))}</p><h4>${escape(first.name)}</h4><p class="pk-d-id"><code>${escape(first.id)}</code></p><p class="pk-d-desc">${escape(first.description)}</p><p class="pk-d-counts"><span><b>${first.destructive}</b> blocking rules</span><span><b>${first.safe}</b> safe patterns</span></p><ul class="pk-rules">${topRules(first, 4)
    .map((r) => `<li><code>${escape(r.name)}</code><span class="sev ${r.severity}">${escape(r.severity)}</span><p>${escape(r.reason)}</p></li>`)
    .join("")}</ul><a class="more" href="${packUrl(first.id)}">All rules in ${escape(first.id)}${icon("right")}</a>`;
  return figure({
    name: "builder",
    todo: "Tick the packs for the tools you use, and the config file updates as you go.",
    kind: "live",
    note: `A category name enables every pack in it: \`enabled = ["database"]\` turns on all ${packs.filter((p) => p.category === "database").length} database packs. Pack descriptions and rules are from release ${release.version}.`,
    data: data,
    body: `<div class="builder">
<div class="pk-pick-col"><label class="pk-filter">${icon("search")}<span class="sr-only">Filter packs</span><input type="search" placeholder="Filter: kubectl, terraform, redis…" data-filter autocomplete="off" spellcheck="false"></label><p class="pk-count" data-count aria-live="polite">${fmt(totals.packs)} packs</p><ul class="pk-groups" data-groups>${groups}</ul></div>
<div class="pk-side"><div class="pk-detail" data-detail aria-live="polite">${detail}</div>
<div class="pk-config"><div class="code-bar"><span>config.toml</span>${copyButton(configToml([], false))}</div><pre class="code-pre"><code data-config>${escape(configToml([], false))}</code></pre></div></div>
</div>`,
  });
}

function verdictsFigure() {
  const rows = tagged("pack").map(shown);
  return figure({
    name: "pack-verdicts",
    todo: "Commands for the tools those packs cover, each judged with its pack switched on.",
    kind: "recorded",
    body: `<div class="table-wrap"><table class="pv-table stack-sm"><thead><tr><th scope="col">Command</th><th scope="col">Pack</th><th scope="col">Verdict</th></tr></thead><tbody>${rows
      .map(
        (r) =>
          `<tr><td class="pv-cmd"><code>${escape(r.cmd)}</code></td><td data-label="Pack"><a class="txt mono" href="${packUrl(r.packs![0]!)}">${escape(r.packs![0]!)}</a></td><td data-label="Verdict">${verdict(r.decision, true)}${r.ruleId ? `<code class="rule">${escape(r.ruleId.split(":")[1]!)}</code>` : ""}</td></tr>`,
      )
      .join("")}</tbody></table></div>`,
  });
}

function customFigure() {
  const validation = samples.customPack.validate.split("\n").filter((l) => !/^(Add to your config|\s*\[packs\]|custom_paths)/.test(l)).join("\n").trim();
  return figure({
    name: "custom",
    todo: "A pack for an in-house deploy tool, checked by dcg before you rely on it.",
    kind: "recorded",
    body: `<div class="custom">
<div>${code(customPack.yaml, { label: `~/.config/dcg/packs/${customPack.file}` })}${code(`[packs]\ncustom_paths = ["~/.config/dcg/packs/*.yaml"]`, { label: "config.toml" })}</div>
<div class="custom-side"><div class="code"><div class="code-bar"><span>dcg pack validate ${escape(customPack.file)}</span></div><pre class="code-pre term"><code>${escape(validation)}</code></pre></div>
<ul class="mini-verdicts"><li><code>${escape(customPack.deny)}</code><span>${verdict("deny", true)}<code class="rule">${escape(samples.customPack.deny)}</code></span></li><li><code>${escape(customPack.allow)}</code><span>${verdict("allow", true)}</span><small>The safe pattern matches first</small></li></ul></div>
</div>`,
  });
}

function render() {
  return (
    chapterOpen(meta) +
    section({
      id: "builder",
      eyebrow: `${fmt(totals.packs)} packs, ${fmt(totals.destructive)} blocking rules`,
      title: "Turn on the packs *for your tools*.",
      kicker:
        "Every pack lists the commands it blocks and the safe forms it lets through, such as `terraform plan` next to `terraform destroy`. Read commands stay allowed. Only operations that delete, overwrite or tear down are stopped. [Browse every pack and rule](/packs/).",
      body: builderFigure(),
    }) +
    section({
      id: "pack-verdicts",
      eyebrow: "With the packs on",
      title: "Each pack knows *the safe forms* too.",
      kicker: "Rows below that share a tool show both sides: the query, the plan and the listing go through, while the drop, the destroy and the prune stop.",
      body: verdictsFigure(),
    }) +
    section({
      id: "custom",
      eyebrow: "Custom packs",
      title: "Write rules for *your own tools*.",
      kicker:
        "Internal deploy scripts and admin CLIs can do as much damage as `rm`. A pack is a short YAML file: keywords that wake it up, patterns to block with a reason, and patterns that are always safe. `dcg pack validate` checks it before you rely on it.",
      body: customFigure(),
    }) +
    chapterClose
  );
}

export const packsChapter = { meta, render };
