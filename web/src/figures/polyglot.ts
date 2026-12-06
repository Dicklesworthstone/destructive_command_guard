/**
 * Code inside a command, live: pick a language and a program, then edit it. Every keystroke goes to the engine in the
 * worker, which extracts the program, parses it with that language's grammar and answers as `dcg test` would; the
 * matched call is marked in the editor.
 */
import { engine, utf8SpanToUtf16, warm } from "../engine/client";
import { afterPause, badge, dataFor, esc, whenSeen } from "./tabs";

interface Lang {
  lang: string;
  label: string;
  grammar: string;
  bad: string;
  good: string;
}
const SEVERITY: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

export default function mount(root: HTMLElement) {
  const langs = dataFor<Lang[]>(root, "polyglot");
  const input = root.querySelector<HTMLTextAreaElement>("[data-p-input]")!;
  const mirror = root.querySelector<HTMLElement>("[data-mirror]")!;
  const out = root.querySelector<HTMLElement>("[data-p-out]")!;
  const grammar = root.querySelector<HTMLElement>("[data-p-grammar]")!;
  const langButtons = [...root.querySelectorAll<HTMLButtonElement>('[data-seg="lang"] button')];
  const variantButtons = [...root.querySelectorAll<HTMLButtonElement>('[data-seg="variant"] button')];
  // The verdict panel is redrawn on every keystroke, so it is not a live region; this line is, and changes only with
  // the verdict.
  const said = root.querySelector<HTMLElement>("[data-said]")!;
  const say = (sentence: string) => {
    if (said.textContent !== sentence) said.textContent = sentence;
  };
  // The build's verdict on the first program, shown again if the engine cannot start and the field holds that program.
  const built = { text: input.value, html: out.innerHTML, mirror: mirror.innerHTML };
  let lang = langs[0]!;
  let variant: "bad" | "good" = "bad";
  let asked = 0;

  const paint = (text: string, span: [number, number] | null) => {
    let html = esc(text);
    if (span) {
      const [a, b] = utf8SpanToUtf16(text, span);
      if (b > a) html = `${esc(text.slice(0, a))}<mark>${esc(text.slice(a, b))}</mark>${esc(text.slice(b))}`;
    }
    mirror.innerHTML = `${html}\n`;
  };

  const judge = async (text: string) => {
    const n = ++asked;
    out.classList.add("waiting");
    try {
      const v = await engine.test(text, { dialect: "posix" });
      if (n !== asked) return;
      paint(text, v.matched_span ?? null);
      const time = `<p class="try-meta">Judged live in <b>${(v.elapsed_us / 1000).toFixed(2)} ms</b> in your browser</p>`;
      out.innerHTML =
        v.decision === "deny"
          ? `<div class="try-verdict">${badge(true)}${v.severity ? `<span class="sev ${esc(v.severity)}">${esc(SEVERITY[v.severity] ?? v.severity)}</span>` : ""}</div><code class="rule">${esc(v.rule_id ?? "")}</code><p class="try-reason">${esc(v.reason ?? "")}</p>${time}`
          : `<div class="try-verdict">${badge(false)}</div><p class="try-reason">Parsed, and nothing in it destroys work, so it runs.</p>${time}`;
      say(v.decision === "deny" ? `Blocked by ${v.rule_id ?? "a rule"}.` : "Allowed.");
    } catch {
      if (n !== asked) return;
      // Never leave another program's verdict beside this one.
      if (text === built.text) {
        out.innerHTML = built.html;
        mirror.innerHTML = built.mirror;
      } else {
        out.innerHTML = `<p class="try-reason">The live engine didn’t start in this browser, so only the first program has a verdict here.</p>`;
        say("No verdict: the live engine didn’t start in this browser.");
      }
    } finally {
      if (n === asked) out.classList.remove("waiting");
    }
  };

  const load = () => {
    const text = lang[variant];
    input.value = text;
    paint(text, null);
    // As readWith in src/chapters/precision.ts: a grammar parses, Perl's patterns only match.
    grammar.textContent = lang.grammar.startsWith("tree-sitter") ? `Parsed with ${lang.grammar}` : `Matched by ${lang.grammar}`;
    for (const b of langButtons) b.setAttribute("aria-pressed", String(b.dataset.v === lang.lang));
    for (const b of variantButtons) b.setAttribute("aria-pressed", String(b.dataset.v === variant));
    void judge(text);
  };

  input.readOnly = false;
  root.querySelector(".poly")!.classList.add("editable");
  whenSeen(root, () => void warm().catch(() => {}));
  for (const b of langButtons)
    b.addEventListener("click", () => {
      lang = langs.find((l) => l.lang === b.dataset.v)!;
      load();
    });
  for (const b of variantButtons)
    b.addEventListener("click", () => {
      variant = b.dataset.v === "good" ? "good" : "bad";
      load();
    });
  const judgeSoon = afterPause((text: string) => void judge(text));
  input.addEventListener("input", () => {
    paint(input.value, null);
    judgeSoon(input.value);
  });
}
