/**
 * The live console under the hero. Type any command and dcg's own engine, the release's Rust compiled to WebAssembly
 * and running in a worker (src/engine/), judges it exactly as `dcg test` would. A preset, or a chip clicked in the
 * stream, shows its recorded verdict at once and the live answer as soon as the engine is up.
 *
 * When a command is allowed only because its pack is off in a fresh install, the console says which pack would stop
 * it and offers to turn that pack on.
 */
import { engine, utf8SpanToUtf16, warm, type TestResult } from "../engine/client";
import { afterPause, badge, dataFor, esc } from "./tabs";

interface Answer {
  decision: string;
  rule: string;
  pack: string;
  severity: string;
  reason: string;
  safer: string[];
  /** UTF-8 bytes, as dcg reports them. */
  span: [number, number] | null;
}
interface Known {
  id: string;
  cmd: string;
  packs: string[];
  answer: Answer;
}
interface Data {
  version: string;
  presets: { id: string; label: string }[];
  known: Known[];
  suggestable: string[];
}

const SEVERITY: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const WARN =
  '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 4 2.8 19.5h18.4z"/><path d="M12 10v4.5M12 17.2v.3"/></svg>';
const DEFAULTS = "core.git, core.filesystem, system.disk";

/** The "Safer alternatives" a rule's explanation lists, as src/chapters/risk.ts reads them on the server. */
function saferFrom(explanation = ""): string[] {
  const m = explanation.match(/Safer alternatives?:\n((?:- .+\n?(?:  .+\n?)*)+)/);
  if (!m) return [];
  return m[1]!
    .split(/\n(?=- )/)
    .map((l) => l.replace(/^- /, "").replace(/\s*\n\s*/g, " ").trim())
    .filter(Boolean);
}
const saferLi = (s: string) => {
  const m = s.match(/^([a-z][^:]*?): (.+)$/);
  return m ? `<li><code>${esc(m[1]!)}</code><span>${esc(m[2]!)}</span></li>` : `<li><span>${esc(s)}</span></li>`;
};
const fromTest = (v: TestResult): Answer => ({
  // Medium rules warn and low rules log in dcg's default policy; both still name the rule that matched.
  decision: v.decision === "deny" || v.decision === "warn" || v.decision === "log" ? v.decision : "allow",
  rule: v.rule_id ?? "",
  pack: v.pack_id ?? "",
  severity: v.severity ?? "",
  reason: v.reason ?? "",
  safer: saferFrom(v.explanation).slice(0, 2),
  span: v.matched_span ?? null,
});
const ms = (us: number) => (us < 1000 ? `${(us / 1000).toFixed(2)} ms` : `${(us / 1000).toFixed(1)} ms`);
/** The verdict in a few words, for a screen reader. */
const spoken = (a: Answer) =>
  a.decision === "deny" ? `Blocked by ${a.rule}.` : a.decision === "warn" ? `Warns: ${a.rule}.` : a.decision === "log" ? `Logged: ${a.rule}.` : "Allowed.";
const FAILED = "The live engine didn’t start here; the examples still show recorded verdicts.";

export default function mount(root: HTMLElement) {
  const data = dataFor<Data>(root, "console");
  const input = root.querySelector<HTMLTextAreaElement>("[data-c-input]")!;
  const mirror = root.querySelector<HTMLElement>("[data-mirror]")!;
  const out = root.querySelector<HTMLElement>("[data-c-out]")!;
  const status = root.querySelector<HTMLElement>("[data-engine]")!;
  // The panel is redrawn on every keystroke, so it is not a live region; this line is, and it changes only when the
  // verdict does.
  const said = root.querySelector<HTMLElement>("[data-said]")!;
  const say = (sentence: string) => {
    if (said.textContent !== sentence) said.textContent = sentence;
  };
  const packLine = root.querySelector<HTMLElement>("[data-packs]")!;
  const presetButtons = [...root.querySelectorAll<HTMLButtonElement>("[data-preset]")];
  const byId = new Map(data.known.map((k) => [k.id, k]));
  const byCmd = new Map(data.known.map((k) => [k.cmd, k]));

  let packs: string[] = [];
  let asked = 0;
  let live = false;

  /** The textarea's twin underneath it, which carries the highlight and sets the field's height. */
  const paint = (text: string, span: [number, number] | null) => {
    let html = esc(text);
    if (span) {
      const [a, b] = utf8SpanToUtf16(text, span);
      if (b > a) html = `${esc(text.slice(0, a))}<mark>${esc(text.slice(a, b))}</mark>${esc(text.slice(b))}`;
    }
    // A trailing newline keeps a last empty line as tall in the twin as in the textarea.
    mirror.innerHTML = `${html}\n`;
  };

  const showPacks = () => {
    packLine.innerHTML = `<span class="micro">Packs</span><span class="pk base">${DEFAULTS}</span>${packs
      .map((p) => `<button type="button" class="pk extra" data-drop="${esc(p)}" aria-label="Turn off ${esc(p)}">+ ${esc(p)}<span aria-hidden="true">×</span></button>`)
      .join("")}`;
  };

  const render = (a: Answer, timing: string, hint = "") => {
    const safer = a.safer.length ? `<div class="try-safer"><p class="micro">What dcg suggests instead</p><ul>${a.safer.map(saferLi).join("")}</ul></div>` : "";
    const ruleLine = `<code class="rule">${esc(a.rule)}</code>${a.severity ? `<span class="sev ${esc(a.severity)}">${esc(SEVERITY[a.severity] ?? a.severity)}</span>` : ""}`;
    out.innerHTML =
      a.decision === "deny"
        ? `<div class="try-verdict">${badge(true)}${ruleLine}</div><p class="try-reason">${esc(a.reason)}</p>${safer}${timing}`
        : a.decision === "warn" || a.decision === "log"
          ? `<div class="try-verdict"><span class="verdict warn">${WARN}${a.decision === "warn" ? "Warns" : "Logged"}</span>${ruleLine}</div><p class="try-reason">${esc(a.reason)}</p><p class="try-reason">${a.decision === "warn" ? "A medium-severity rule: the command runs and the agent sees this warning." : "A low-severity rule: the command runs and dcg records it."}</p>${timing}`
          : `<div class="try-verdict">${badge(false)}<span class="none">No rule matched, so the command runs.</span></div>${hint || `<p class="try-reason">${packs.length ? "" : "Judged with the three packs a fresh install turns on."}</p>`}${timing}`;
  };

  const timingLine = (v: { elapsed_us: number }) =>
    `<p class="try-meta"><span class="lamp-dot on" aria-hidden="true"></span>Judged live in <b>${ms(v.elapsed_us)}</b> by dcg ${esc(data.version)} in your browser</p>`;

  /** Ask the engine, and show the answer unless a newer question has been asked meanwhile. */
  const judge = async (text: string) => {
    const n = ++asked;
    if (!text.trim()) {
      paint(text, null);
      out.classList.remove("waiting");
      out.innerHTML = `<p class="try-reason">Type a command, or pick an example.</p>`;
      return;
    }
    // A known command with the same packs answers from its recording at once; the live answer replaces it.
    const k = byCmd.get(text);
    const recorded = k && sameSet(k.packs, packs) ? k : undefined;
    if (recorded && !live) {
      paint(text, recorded.answer.span);
      render(recorded.answer, `<p class="try-meta">Recorded from dcg ${esc(data.version)}. Starting the live engine…</p>`);
      say(spoken(recorded.answer));
    } else if (!live) {
      // No recording for this text, and the engine is still on its way: say so, rather than leave the last
      // command's verdict under this one.
      out.innerHTML = `<p class="try-reason">Starting dcg in your browser…</p>`;
      out.classList.add("waiting");
    }
    try {
      const v = await engine.test(text, { dialect: "posix", packs });
      if (n !== asked) return;
      const a = fromTest(v);
      let hint = "";
      let more = "";
      if (a.decision === "allow" && data.suggestable.length) {
        // Would a pack that is off stop it? One more evaluation, with every pack a team might turn on.
        const wide = await engine.test(text, { dialect: "posix", packs: [...new Set([...packs, ...data.suggestable])] });
        if (n !== asked) return;
        if (wide.decision === "deny" && wide.pack_id && !packs.includes(wide.pack_id)) {
          hint = `<div class="try-hint"><p>Its pack is off in a fresh install. Turn on <code>${esc(wide.pack_id)}</code> and dcg blocks it as <code class="rule">${esc(wide.rule_id ?? "")}</code>.</p><button type="button" class="btn sm" data-add="${esc(wide.pack_id)}">Turn it on</button></div>`;
          more = ` Turning on ${wide.pack_id} would block it.`;
        }
      }
      paint(text, a.span);
      render(a, timingLine(v), hint);
      say(spoken(a) + more);
    } catch {
      if (n !== asked) return;
      // Never leave the last command's verdict under a new one: show this command's recording, or say why there is
      // no verdict.
      if (live) {
        // The engine runs, but refused this text (a broken character, for example).
        paint(text, null);
        out.innerHTML = `<p class="try-reason">dcg couldn’t read this command. Try another, or pick an example.</p>`;
        say("dcg couldn’t read this command.");
      } else if (recorded) {
        status.textContent = FAILED;
        paint(text, recorded.answer.span);
        render(recorded.answer, `<p class="try-meta">Recorded from dcg ${esc(data.version)}.</p>`);
      } else {
        status.textContent = FAILED;
        paint(text, null);
        out.innerHTML = `<p class="try-reason">The live engine didn’t start in this browser, so only the examples have verdicts here.</p>`;
        say("No verdict: the live engine didn’t start in this browser.");
      }
    } finally {
      if (n === asked) out.classList.remove("waiting");
    }
  };

  const choose = (id: string) => {
    const k = byId.get(id);
    if (!k) return;
    packs = [...k.packs];
    showPacks();
    input.value = k.cmd;
    for (const b of presetButtons) b.setAttribute("aria-pressed", String(b.dataset.preset === id));
    void judge(k.cmd);
  };

  // Start the engine as soon as someone shows interest, so the first typed command answers quickly.
  let interested = false;
  const interest = () => {
    if (interested) return;
    interested = true;
    void warm().then(
      (info) => {
        live = true;
        status.innerHTML = `<span class="lamp-dot on" aria-hidden="true"></span>dcg ${esc(info.dcg_version)} is live in your browser: real Rust, compiled to WebAssembly`;
        root.classList.add("live");
        // Whatever is in the field now gets a live answer, with its timing, in place of the recording.
        void judge(input.value);
      },
      () => (status.textContent = FAILED),
    );
  };
  // A mouse coming over it, a tap or focus. A touch also sends pointerenter when a finger starts a scroll on the
  // console, and the live answer that follows would redraw the console under the moving page.
  root.addEventListener("pointerenter", (e) => e.pointerType === "mouse" && interest());
  root.addEventListener("focusin", interest, { once: true });
  root.addEventListener("click", interest, { once: true });
  // On a wide screen with a fast connection the engine starts on its own a moment after the page settles.
  const conn = (navigator as Navigator & { connection?: { saveData?: boolean; effectiveType?: string } }).connection;
  if (matchMedia("(pointer: fine)").matches && !conn?.saveData && (!conn?.effectiveType || conn.effectiveType === "4g")) {
    const later = () => setTimeout(interest, 1200);
    if (document.readyState === "complete") later();
    else addEventListener("load", later, { once: true });
  }

  input.readOnly = false;
  root.classList.add("editable");
  showPacks();
  const judgeSoon = afterPause((text: string) => void judge(text));
  input.addEventListener("input", () => {
    for (const b of presetButtons) b.setAttribute("aria-pressed", "false");
    // The twin follows every keystroke at once; the verdict and its highlight follow once typing pauses.
    paint(input.value, null);
    judgeSoon(input.value);
  });
  // Enter judges, as a terminal would; Shift+Enter makes a heredoc's next line.
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      void judge(input.value);
    }
  });
  for (const b of presetButtons) b.addEventListener("click", () => choose(b.dataset.preset!));
  root.addEventListener("click", (e) => {
    const t = e.target as HTMLElement;
    // Both buttons are redrawn away, so focus moves to the pack line rather than falling back to the page.
    const add = t.closest<HTMLElement>("[data-add]");
    if (add) {
      const id = add.dataset.add!;
      packs = [...new Set([...packs, id])];
      showPacks();
      void judge(input.value);
      packLine.querySelector<HTMLElement>(`[data-drop="${id}"]`)?.focus();
    }
    const drop = t.closest<HTMLElement>("[data-drop]");
    if (drop) {
      const at = packs.indexOf(drop.dataset.drop!);
      packs = packs.filter((p) => p !== drop.dataset.drop);
      showPacks();
      void judge(input.value);
      const rest = [...packLine.querySelectorAll<HTMLElement>("[data-drop]")];
      // A keyboard press (detail 0) with no pack left goes to the field; a tap there would raise a phone's keyboard.
      (rest[Math.min(at, rest.length - 1)] ?? (e.detail === 0 ? input : undefined))?.focus();
    }
  });
  document.addEventListener("dcg:inspect", (e) => {
    choose((e as CustomEvent<string>).detail);
    const box = root.getBoundingClientRect();
    if (box.top > innerHeight - 80 || box.bottom < 80)
      root.scrollIntoView({ block: "nearest", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  });
}

const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));
