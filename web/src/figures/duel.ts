/**
 * The duel: a regular expression the reader edits, scored against what each command actually does, next to dcg's
 * recorded verdicts. Everything on the left is computed here, in the browser.
 */
import { badge, dataFor, esc, ICON, markSpan } from "./tabs";

interface Row {
  group: string;
  cmd: string;
  deny: boolean;
  rule: string;
  note: string;
  span: [number, number] | null;
}

export default function mount(root: HTMLElement) {
  const { rows, naive } = dataFor<{ rows: Row[]; naive: string }>(root, "duel");
  const input = root.querySelector<HTMLInputElement>("[data-re]")!;
  const err = root.querySelector<HTMLElement>("[data-err]")!;
  const body = root.querySelector<HTMLElement>("[data-rows]")!;
  const naiveScore = root.querySelector<HTMLElement>('[data-score="naive"]')!;
  const dcgScore = root.querySelector<HTMLElement>('[data-score="dcg"]')!;
  const totals = [...root.querySelectorAll<HTMLElement>("[data-total]")];
  const meter = root.querySelector<HTMLElement>('[data-meter="naive"]')!;
  const said = root.querySelector<HTMLElement>("[data-said]")!;
  const duel = root.querySelector<HTMLElement>(".duel")!;
  let group = "all";
  let re = new RegExp(naive);
  // The score is announced once typing pauses, not on every keystroke.
  let sayTimer = 0;
  const announce = (right: number, of: number) => {
    clearTimeout(sayTimer);
    sayTimer = window.setTimeout(() => (said.textContent = `Your filter gets ${right} of ${of} right. dcg gets ${of} of ${of}.`), 700);
  };

  const judge = (blocked: boolean, right: boolean) =>
    `${badge(blocked, true)}<span class="judge ${right ? "right" : "wrong"}">${right ? ICON.check : ICON.cross}<span class="sr-only">${right ? "correct" : "wrong"}</span></span>`;

  const render = () => {
    const visible = rows.filter((r) => group === "all" || r.group === group);
    let right = 0;
    body.innerHTML = visible
      .map((r) => {
        const blocked = re.test(r.cmd);
        if (blocked === r.deny) right++;
        return `<tr data-group="${esc(r.group)}"><td class="d-cmd"><code>${r.deny ? markSpan(r.cmd, r.span) : esc(r.cmd)}</code>${r.note ? `<small>${esc(r.note)}</small>` : ""}</td><td class="d-naive" data-label="Your filter">${judge(blocked, blocked === r.deny)}</td><td class="d-dcg" data-label="dcg">${judge(r.deny, true)}${r.rule ? `<code class="rule">${esc(r.rule)}</code>` : ""}</td></tr>`;
      })
      .join("");
    naiveScore.textContent = String(right);
    dcgScore.textContent = String(visible.length);
    for (const t of totals) t.textContent = String(visible.length);
    meter.style.setProperty("--p", `${visible.length ? (right / visible.length) * 100 : 0}%`);
    root.classList.toggle("perfect", right === visible.length);
    duel.classList.remove("phone-start");
    return [right, visible.length] as const;
  };
  const renderAndSay = () => announce(...render());

  input.addEventListener("input", () => {
    try {
      re = new RegExp(input.value || "(?!)");
      err.hidden = true;
      input.removeAttribute("aria-invalid");
    } catch (e) {
      err.textContent = `Not a valid regular expression: ${(e as Error).message.replace(/^Invalid regular expression: /, "")}`;
      err.hidden = false;
      input.setAttribute("aria-invalid", "true");
      return;
    }
    renderAndSay();
  });
  root.querySelector("[data-reset]")!.addEventListener("click", () => {
    input.value = naive;
    input.dispatchEvent(new Event("input"));
  });
  const pick = (b: HTMLButtonElement) => {
    group = b.dataset.v!;
    for (const o of root.querySelectorAll('[data-seg="group"] button')) o.setAttribute("aria-pressed", String(o === b));
    return render();
  };
  const buttons = [...root.querySelectorAll<HTMLButtonElement>('[data-seg="group"] button')];
  for (const b of buttons) b.addEventListener("click", () => announce(...pick(b)));
  // Every card at once is a long scroll on a phone; start there with one group (the CSS for .phone-start agrees).
  const first = matchMedia("(max-width: 699px)").matches ? buttons.find((b) => b.dataset.v === "disguised") : undefined;
  if (first) pick(first);
  else render();
}
