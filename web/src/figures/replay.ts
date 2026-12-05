/**
 * The replay: a session revealed one command at a time. The right pane always shows what dcg sent back for the
 * latest command. It plays once by itself when it first comes into view, unless motion is reduced or the reader
 * has already used the controls.
 */
import { dataFor, esc, reducedMotion } from "./tabs";

interface Step {
  cmd: string;
  deny: boolean;
  rule: string;
  text: string;
  output: string;
  thought: string;
}

export default function mount(root: HTMLElement) {
  const steps = dataFor<Step[]>(root, "replay");
  const items = [...root.querySelectorAll<HTMLElement>(".t-step")];
  const reply = root.querySelector<HTMLElement>("[data-reply]")!;
  const at = root.querySelector<HTMLElement>("[data-at]")!;
  const nextBtn = root.querySelector<HTMLButtonElement>("[data-next]")!;
  const backBtn = root.querySelector<HTMLButtonElement>("[data-back]")!;
  const list = root.querySelector<HTMLElement>(".transcript")!;
  let shown = reducedMotion() ? 2 : 1;
  let timer = 0;
  let touched = false;

  const render = () => {
    items.forEach((li, i) => {
      li.hidden = i >= shown;
      li.classList.toggle("latest", i === shown - 1);
    });
    const s = steps[shown - 1]!;
    reply.innerHTML = s.deny
      ? `<p class="reply-cmd deny"><code>${esc(s.cmd)}</code></p><pre class="reply-text">${esc(s.text)}</pre>`
      : `<p class="reply-cmd"><code>${esc(s.cmd)}</code></p><p class="reply-none">Nothing. dcg writes no output and exits, and the command runs.</p>`;
    at.textContent = `Step ${shown} of ${steps.length}`;
    nextBtn.disabled = shown >= steps.length;
    backBtn.disabled = shown <= 1;
    list.scrollTop = list.scrollHeight;
  };
  const stopAuto = () => {
    clearTimeout(timer);
    timer = 0;
  };
  const auto = () => {
    if (touched || shown >= steps.length) return;
    timer = window.setTimeout(() => {
      shown++;
      render();
      auto();
    }, steps[shown - 1]?.deny ? 4200 : 2200);
  };
  const user = (fn: () => void) => () => {
    touched = true;
    stopAuto();
    fn();
    render();
  };
  nextBtn.addEventListener("click", user(() => (shown = Math.min(steps.length, shown + 1))));
  backBtn.addEventListener("click", user(() => (shown = Math.max(1, shown - 1))));
  root.querySelector("[data-restart]")!.addEventListener("click", user(() => (shown = 1)));
  render();

  if (!reducedMotion()) {
    const io = new IntersectionObserver(
      (entries) => {
        if (!entries.some((e) => e.isIntersecting)) return;
        io.disconnect();
        auto();
      },
      { threshold: 0.45 },
    );
    io.observe(root);
  }
}
