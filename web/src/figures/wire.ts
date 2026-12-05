/** The agent panel: pick an agent, then switch between the blocked and the allowed command. All of it is recorded. */
import { dataFor } from "./tabs";

interface View {
  deny: string;
  allow: string;
  quirk: string;
  install: string;
  where: string;
  name: string;
}

export default function mount(root: HTMLElement) {
  const views = dataFor<Record<string, View>>(root, "wire");
  const field = (k: string) => root.querySelector<HTMLElement>(`[data-w="${k}"]`)!;
  let agent = Object.keys(views)[0]!;
  let which: "deny" | "allow" = "deny";
  const render = () => {
    const v = views[agent]!;
    field("name").textContent = v.name;
    field("quirk").textContent = v.quirk;
    field("install").innerHTML = v.install;
    field("where").textContent = v.where;
    field("view").innerHTML = v[which];
    // A short status instead of a live region over the whole request and answer.
    field("said").textContent = `${v.name}, ${which === "deny" ? "blocked" : "allowed"} command: request and answer shown.`;
  };
  for (const b of root.querySelectorAll<HTMLButtonElement>("[data-agent]"))
    b.addEventListener("click", () => {
      agent = b.dataset.agent!;
      for (const o of root.querySelectorAll("[data-agent]")) o.setAttribute("aria-pressed", String(o === b));
      render();
    });
  for (const b of root.querySelectorAll<HTMLButtonElement>('[data-seg="which"] button'))
    b.addEventListener("click", () => {
      which = b.dataset.v as "deny" | "allow";
      for (const o of root.querySelectorAll('[data-seg="which"] button')) o.setAttribute("aria-pressed", String(o === b));
      render();
    });
}
