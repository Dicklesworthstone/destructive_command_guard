/** The pack builder: filter the list, tick packs, read the config it produces, and look inside any pack. */
import { dataFor, esc } from "./tabs";

interface Pack {
  id: string;
  name: string;
  category: string;
  description: string;
  on: boolean;
  core: boolean;
  destructive: number;
  safe: number;
  rules: [name: string, severity: string, reason: string][];
}

/** Must match `configToml` in src/chapters/packs.ts, which renders the first state. */
function configToml(enabled: string[], diskOff: boolean) {
  const lines = ["# ~/.config/dcg/config.toml", "[packs]"];
  if (enabled.length) lines.push("enabled = [", ...enabled.map((id) => `    "${id}",`), "]");
  else lines.push("enabled = []  # core.git, core.filesystem and system.disk are on already");
  if (diskOff) lines.push('disabled = ["system.disk"]');
  return lines.join("\n");
}

export default function mount(root: HTMLElement) {
  const packs = dataFor<Pack[]>(root, "builder");
  const byId = new Map(packs.map((p) => [p.id, p]));
  const detail = root.querySelector<HTMLElement>("[data-detail]")!;
  const config = root.querySelector<HTMLElement>("[data-config]")!;
  const copyBtn = root.querySelector<HTMLButtonElement>(".pk-config button[data-copy]")!;
  const filter = root.querySelector<HTMLInputElement>("[data-filter]")!;
  const count = root.querySelector<HTMLElement>("[data-count]")!;
  const rows = [...root.querySelectorAll<HTMLElement>(".pk-row")];
  const groups = [...root.querySelectorAll<HTMLElement>(".pk-group")];

  const update = () => {
    const checked = rows.filter((r) => r.querySelector<HTMLInputElement>("input")!.checked).map((r) => r.dataset.pack!);
    const enabled = checked.filter((id) => !byId.get(id)!.on);
    const diskOff = !checked.includes("system.disk");
    const text = configToml(enabled, diskOff);
    config.textContent = text;
    copyBtn.dataset.copy = text;
  };
  const show = (id: string) => {
    const p = byId.get(id)!;
    for (const b of root.querySelectorAll(".pk-pick")) b.setAttribute("aria-pressed", String((b as HTMLElement).dataset.show === id));
    detail.innerHTML = `<p class="pk-d-cat">${esc(p.category)}</p><h4>${esc(p.name)}</h4><p class="pk-d-id"><code>${esc(p.id)}</code></p><p class="pk-d-desc">${esc(p.description)}</p><p class="pk-d-counts"><span><b>${p.destructive}</b> blocking rules</span><span><b>${p.safe}</b> safe patterns</span></p><ul class="pk-rules">${p.rules
      .map(([n, s, r]) => `<li><code>${esc(n)}</code><span class="sev ${esc(s)}">${esc(s)}</span><p>${esc(r)}</p></li>`)
      .join("")}</ul><a class="more" href="/packs/${encodeURIComponent(p.id)}/">All rules in ${esc(p.id)}<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg></a>`;
  };

  root.addEventListener("change", (e) => {
    if (!(e.target instanceof HTMLInputElement) || e.target.type !== "checkbox") return;
    update();
    const row = e.target.closest<HTMLElement>(".pk-row");
    if (row && e.target.checked) show(row.dataset.pack!);
  });
  root.addEventListener("click", (e) => {
    const b = e.target instanceof Element ? e.target.closest<HTMLElement>(".pk-pick") : null;
    if (b) show(b.dataset.show!);
  });
  filter.addEventListener("input", () => {
    const q = filter.value.trim().toLowerCase();
    let n = 0;
    for (const r of rows) {
      const hit = !q || r.dataset.text!.includes(q);
      r.hidden = !hit;
      if (hit) n++;
    }
    for (const g of groups) g.hidden = !g.querySelector(".pk-row:not([hidden])");
    count.textContent = q ? `${n} of ${rows.length} packs` : `${rows.length} packs`;
  });
  update();
}
