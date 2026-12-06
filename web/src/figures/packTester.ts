/**
 * The live pack tester, in the home page's builder and at the top of every pack's page. Its command goes to dcg's own
 * engine, the release's Rust compiled to WebAssembly and running in a worker (src/engine/), which answers exactly as
 * `dcg test --format json` would with the tester's packs added to the three defaults. The matched text is marked in
 * the field, and a second question shows what the pack itself changes.
 *
 * The build renders the first verdict with `verdictHtml`, so mounting changes nothing on screen. The engine starts
 * only when someone reaches for a tester (hover, focus, touch), or, where the page asks, when one scrolls near.
 */
import { engine, utf8SpanToUtf16, warm, type Dialect, type TestResult } from "../engine/client";
import { afterPause, ICON, esc } from "./tabs";

/** The parts of a verdict the panel shows. TestResult has them all; the build passes what it judged. */
export interface Shown {
  decision: string;
  rule_id?: string;
  severity?: string;
  reason?: string;
}

const SEVERITY: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
const WARN =
  '<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 4 2.8 19.5h18.4z"/><path d="M12 10v4.5M12 17.2v.3"/></svg>';
export const PROMPT: Record<Dialect, string> = { posix: "agent $", ps: "PS>", cmd: "cmd>" };

const sev = (s?: string) => (s ? `<span class="sev ${esc(s)}">${esc(SEVERITY[s] ?? s)}</span>` : "");
const rule = (id?: string) => (id ? `<code class="rule">${esc(id)}</code>` : "");

/**
 * The verdict panel: the decision, the rule and its severity, dcg's reason, then `extra` (what the pack changes) and
 * `meta` (where and how fast it was judged). Medium rules warn rather than block in dcg's default policy, so a warn is
 * shown as one.
 */
export function verdictHtml(v: Shown, extra = "", meta = "") {
  if (v.decision === "deny")
    return `<div class="lt-verdict"><span class="verdict deny">${ICON.stop}Blocked</span>${rule(v.rule_id)}${sev(v.severity)}</div><p class="lt-reason">${esc(v.reason ?? "")}</p>${extra}${meta}`;
  if (v.decision === "allow")
    return `<div class="lt-verdict"><span class="verdict allow">${ICON.check}Allowed</span><span class="lt-none">No rule matched, so it runs.</span></div>${extra}${meta}`;
  // Medium rules warn and low rules log in dcg's default policy: the command runs either way.
  const [label, what] =
    v.decision === "warn" ? ["Warns", "It runs, and the agent sees this warning."] : v.decision === "log" ? ["Logged", "It runs, and dcg records it in its log."] : [v.decision, ""];
  return `<div class="lt-verdict"><span class="verdict warn">${WARN}${esc(label)}</span>${rule(v.rule_id)}${sev(v.severity)}</div><p class="lt-reason">${esc(v.reason ?? "")}</p>${what ? `<p class="lt-proof">${ICON.check}<span>${what}</span></p>` : ""}${meta}`;
}

/**
 * What taking the pack away changes, from a second judgement without it: `lead` is "Untick <b>PostgreSQL</b> and" or
 * "Without this pack,".
 */
export const proofHtml = (lead: string, without: { decision: string; rule_id?: string }) =>
  without.decision === "allow"
    ? `<p class="lt-proof">${ICON.check}<span>${lead} dcg lets this run.</span></p>`
    : `<p class="lt-proof still">${ICON.stop}<span>${lead} <code>${esc(without.rule_id ?? "")}</code> still blocks it.</span></p>`;
export const noteHtml = (html: string) => `<p class="lt-proof">${ICON.check}<span>${html}</span></p>`;

/** An example chip. The dot is the verdict the example gets with its pack on, which is the only way it is offered. */
export const chipHtml = (cmd: string, decision: string, dialect: string, pressed = false) =>
  `<button type="button" class="lt-chip" data-ex data-cmd="${esc(cmd)}" data-dialect="${esc(dialect)}" aria-pressed="${pressed}" title="${esc(cmd)}"><i class="lt-dot ${decision === "deny" ? "deny" : "allow"}" aria-hidden="true"></i><span class="sr-only">${decision === "deny" ? "Blocked" : "Allowed"} example: </span><span class="lt-chip-t">${esc(cmd)}</span></button>`;

/** A pack's rules as one bar, a segment per severity, wide in proportion to its count. */
export function sevBarHtml(sev: readonly (readonly [string, number])[], className = "") {
  const label = sev.map(([s, n]) => `${n} ${s}`).join(", ");
  return `<span class="sevbar${className ? ` ${className}` : ""}" role="img" aria-label="Rules by severity: ${label}" title="${label}">${sev
    .map(([s, n]) => `<i class="${esc(s)}" style="flex-grow:${n}"></i>`)
    .join("")}</span>`;
}

const ms = (us: number) => `${(us / 1000).toFixed(us < 10_000 ? 2 : 1)} ms`;
const FAILED = "The live engine didn’t start in this browser. The verdict shown is dcg’s, from the build.";
/**
 * The line under a verdict computed by the build, before the engine has started here. It and the live line below are
 * kept about the same length, so the first live answer does not change the panel's height on a phone. The version
 * is in the status line above.
 */
export const builtMeta = () => `<p class="lt-meta">Judged at build time. Type to judge live.</p>`;
// The words sit in one span: in the flex line each bare text run would otherwise wrap as a column of its own.
const liveMeta = (us: number) =>
  `<p class="lt-meta live"><span class="lamp-dot on" aria-hidden="true"></span><span>Judged live in <b>${ms(us)}</b> in your browser</span></p>`;

export interface Hooks {
  /** The packs to enable on top of the defaults, at the moment of asking. */
  packs(): string[];
  /**
   * One more line under a verdict: what the pack changes, or which pack would stop an allowed command. `ask` judges
   * the same command with other packs, in the same turn, so a newer keystroke still wins.
   */
  follow?(v: TestResult, ask: (packs: string[]) => Promise<TestResult>): Promise<string>;
}

export interface Tester {
  /** Put a command in the field, in its shell, and judge it. */
  load(cmd: string, dialect: Dialect): void;
  /** Judge what is in the field now, for example because the packs changed. */
  judge(): void;
  /** Whether the field holds one of the examples rather than something typed. */
  readonly pristine: boolean;
  /** Mark the chip that matches the field, after the chips were redrawn. */
  press(): void;
  /** Start the engine now. */
  wake(): void;
}

export function mountTester(root: HTMLElement, version: string, hooks: Hooks, o: { warmWhenNear?: boolean } = {}): Tester {
  const input = root.querySelector<HTMLTextAreaElement>("[data-t-input]")!;
  const mirror = root.querySelector<HTMLElement>("[data-mirror]")!;
  const out = root.querySelector<HTMLElement>("[data-t-out]")!;
  const ps1 = root.querySelector<HTMLElement>("[data-ps1]");
  const status = root.querySelector<HTMLElement>("[data-engine]");
  // The panel is redrawn on every keystroke, so it is not a live region; this line is, and changes only with the
  // verdict.
  const said = root.querySelector<HTMLElement>("[data-t-said]");
  const say = (sentence: string) => {
    if (said && said.textContent !== sentence) said.textContent = sentence;
  };
  let dialect = (root.dataset.dialect as Dialect | undefined) ?? "posix";
  let typed = false;
  let live = false;
  // What the build judged: shown again if the engine cannot start while the field, its shell and its packs are those.
  const built = { text: input.value, dialect, packs: hooks.packs().join(" "), html: out.innerHTML, mirror: mirror.innerHTML };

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
  const press = () => {
    for (const b of root.querySelectorAll<HTMLElement>("[data-ex]"))
      b.setAttribute("aria-pressed", String(!typed && b.dataset.cmd === input.value && (b.dataset.dialect ?? "posix") === dialect));
  };

  // One question at a time: the worker answers in order, so keystrokes that arrive while it works are folded into
  // one more question about the field as it then stands, and an answer that a newer edit has overtaken is dropped.
  let busy = false;
  let again = false;
  const cycle = async () => {
    busy = true;
    do {
      again = false;
      const text = input.value;
      const d = dialect;
      const packs = hooks.packs();
      if (!text.trim()) {
        paint(text, null);
        out.innerHTML = `<p class="lt-reason">Type a command, or pick an example.</p>`;
        continue;
      }
      if (!live) out.classList.add("waiting");
      try {
        const v = await engine.test(text, { dialect: d, packs });
        if (again) continue;
        const ask = (more: string[]) => engine.test(text, { dialect: d, packs: more });
        const extra = hooks.follow ? await hooks.follow(v, ask) : "";
        if (again) continue;
        paint(text, v.matched_span ?? null);
        out.innerHTML = verdictHtml(v, extra, liveMeta(v.elapsed_us));
        say(v.decision === "allow" ? "Allowed." : `${v.decision === "deny" ? "Blocked by" : v.decision === "warn" ? "Warns:" : "Logged:"} ${v.rule_id ?? "a rule"}.`);
        markLive();
      } catch {
        if (again) continue;
        // Never leave another command's verdict under this one.
        if (live) {
          // The engine runs, but refused this text (a broken character, for example).
          paint(text, null);
          out.innerHTML = `<p class="lt-reason">dcg couldn’t read this command. Try another, or pick an example.</p>`;
          say("dcg couldn’t read this command.");
        } else if (text === built.text && d === built.dialect && packs.join(" ") === built.packs) {
          if (status) status.textContent = FAILED;
          out.innerHTML = built.html;
          mirror.innerHTML = built.mirror;
        } else {
          if (status) status.textContent = FAILED;
          paint(text, null);
          out.innerHTML = `<p class="lt-reason">The live engine didn’t start in this browser, so this command can’t be judged here.</p>`;
          say("No verdict: the live engine didn’t start in this browser.");
        }
      }
    } while (again);
    out.classList.remove("waiting");
    busy = false;
  };
  const judge = () => {
    if (busy) again = true;
    else void cycle();
  };

  const markLive = () => {
    if (live) return;
    live = true;
    root.classList.add("live");
    if (status) status.innerHTML = `<span class="lamp-dot on" aria-hidden="true"></span>dcg ${esc(version)} is live in your browser`;
  };
  // The first answer comes from the build. Once the engine is up, the field gets a live answer, with its timing.
  let woken = false;
  const wake = () => {
    if (woken) return;
    woken = true;
    if (status && !live) status.textContent = "Starting dcg in your browser…";
    void warm().then(judge, () => {
      if (status) status.textContent = FAILED;
    });
  };
  // A mouse coming over it, a tap, or focus. Not pointerdown: a finger that starts a scroll on the tester presses it
  // too, and waking then redrew the tester's status under the moving page.
  root.addEventListener("pointerenter", (e) => e.pointerType === "mouse" && wake(), { passive: true });
  root.addEventListener("focusin", wake);
  root.addEventListener("click", wake);
  if (o.warmWhenNear && "IntersectionObserver" in window) {
    const near = new IntersectionObserver(
      (entries) => {
        if (!entries.some((e) => e.isIntersecting)) return;
        near.disconnect();
        wake();
      },
      { rootMargin: "200px 0px" },
    );
    near.observe(root);
  }

  const load = (cmd: string, d: Dialect) => {
    typed = false;
    dialect = d;
    if (ps1) ps1.textContent = PROMPT[d];
    input.value = cmd;
    paint(cmd, null);
    press();
    wake();
    judge();
  };

  input.readOnly = false;
  root.classList.add("editable");
  const judgeSoon = afterPause(() => judge());
  input.addEventListener("input", () => {
    typed = true;
    press();
    // The twin follows every keystroke at once; the verdict and its highlight follow once typing pauses.
    paint(input.value, null);
    judgeSoon();
  });
  // Enter judges, as a terminal would; Shift+Enter makes a heredoc's next line.
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      judge();
    }
  });
  root.addEventListener("click", (e) => {
    const b = e.target instanceof Element ? e.target.closest<HTMLElement>("[data-ex]") : null;
    if (b && root.contains(b)) load(b.dataset.cmd!, (b.dataset.dialect as Dialect | undefined) ?? "posix");
  });

  return {
    load,
    judge,
    get pristine() {
      return !typed;
    },
    press,
    wake,
  };
}
