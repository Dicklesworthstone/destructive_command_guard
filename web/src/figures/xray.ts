/**
 * The X-ray: type a command, or pick one, and see each step of dcg's pipeline as the engine in the worker runs it.
 * The gauntlet below sends its tiles here with a `dcg:xray` event.
 */
import { engine, warm } from "../engine/client";
import { xrayHtml } from "./xrayView";

export default function mount(root: HTMLElement) {
  const input = root.querySelector<HTMLTextAreaElement>("[data-x-input]")!;
  const mirror = root.querySelector<HTMLElement>("[data-mirror]")!;
  const out = root.querySelector<HTMLElement>("[data-x-out]")!;
  const chips = [...root.querySelectorAll<HTMLButtonElement>("[data-x]")];
  let asked = 0;

  const show = async (text: string) => {
    const n = ++asked;
    mirror.textContent = `${text}\n`;
    if (!text.trim()) return;
    out.classList.add("waiting");
    try {
      const x = await engine.xray(text, { dialect: "posix" });
      if (n !== asked) return;
      out.innerHTML = xrayHtml(x);
    } catch {
      if (n === asked) out.innerHTML = `<p class="xr-none">The live engine didn’t start here, so this command can’t be X-rayed. The example above shows a real run.</p>`;
    } finally {
      if (n === asked) out.classList.remove("waiting");
    }
  };
  const pick = (text: string, from?: HTMLButtonElement) => {
    input.value = text;
    for (const c of chips) c.setAttribute("aria-pressed", String(c === from));
    void show(text);
  };

  input.readOnly = false;
  root.querySelector(".xray")!.classList.add("editable");
  // The engine starts when the figure is near, so the first answer comes quickly.
  void warm().catch(() => {});
  input.addEventListener("input", () => {
    for (const c of chips) c.setAttribute("aria-pressed", "false");
    void show(input.value);
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) e.preventDefault();
  });
  for (const c of chips) c.addEventListener("click", () => pick(c.dataset.x!, c));
  document.addEventListener("dcg:xray", (e) => {
    pick((e as CustomEvent<string>).detail);
    root.scrollIntoView({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  });
}
