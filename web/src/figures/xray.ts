/**
 * The X-ray: type a command, or pick one, and see each step of dcg's pipeline as the engine in the worker runs it.
 * The gauntlet below sends its tiles here with a `dcg:xray` event.
 */
import { engine, warm } from "../engine/client";
import { afterPause, whenSeen } from "./tabs";
import { xrayHtml } from "./xrayView";

export default function mount(root: HTMLElement) {
  const input = root.querySelector<HTMLTextAreaElement>("[data-x-input]")!;
  const mirror = root.querySelector<HTMLElement>("[data-mirror]")!;
  const out = root.querySelector<HTMLElement>("[data-x-out]")!;
  const chips = [...root.querySelectorAll<HTMLButtonElement>("[data-x]")];
  // The stages are redrawn on every keystroke, so they are not a live region; this line is, and changes only with
  // the verdict.
  const said = root.querySelector<HTMLElement>("[data-said]")!;
  const say = (sentence: string) => {
    if (said.textContent !== sentence) said.textContent = sentence;
  };
  // The build's X-ray of the first example, shown again if the engine cannot start and the field holds that example.
  const built = { text: input.value, html: out.innerHTML };
  let asked = 0;

  const show = async (text: string) => {
    const n = ++asked;
    mirror.textContent = `${text}\n`;
    if (!text.trim()) {
      out.classList.remove("waiting");
      return;
    }
    out.classList.add("waiting");
    try {
      const x = await engine.xray(text, { dialect: "posix" });
      if (n !== asked) return;
      out.innerHTML = xrayHtml(x);
      say(x.verdict.decision === "deny" ? `Blocked by ${x.verdict.rule_id ?? "a rule"}.` : "Allowed.");
    } catch {
      if (n !== asked) return;
      if (text === built.text) out.innerHTML = built.html;
      else {
        out.innerHTML = `<p class="xr-none">The live engine didn’t start in this browser, so only the first example has an X-ray here.</p>`;
        say("No X-ray: the live engine didn’t start in this browser.");
      }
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
  // The engine starts once the figure is on screen, so the first answer comes quickly.
  whenSeen(root, () => void warm().catch(() => {}));
  const showSoon = afterPause((text: string) => void show(text));
  input.addEventListener("input", () => {
    for (const c of chips) c.setAttribute("aria-pressed", "false");
    // The twin sizes the field at once; the X-ray follows once typing pauses.
    mirror.textContent = `${input.value}\n`;
    showSoon(input.value);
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
