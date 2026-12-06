/**
 * The scan figure: a small repository the reader can edit and add files to. Every edit sends all the files to dcg's
 * engine in the worker, which answers exactly as `dcg scan --format json --paths .` would, and the figure redraws from
 * that answer: the lit lines in each file, the count on each tab, the list of findings and the totals.
 *
 * The markup functions are shared with the server (src/chapters/review.ts), which draws the first scan from the same
 * engine at build time, so the figure a reader sees before the script runs is the one the script would draw.
 */
import { engine, warm, type ScanFinding, type ScanResult } from "../engine/client";
import { dataFor, reducedMotion, whenSeen } from "./tabs";

/** A format `dcg scan` reads (src/scan.rs has one extractor for each). */
export interface Format {
  id: string;
  label: string;
  /** What dcg reads as commands in this format, with `code` in backticks. */
  reads: string;
  /** The sample repository's file in this format, or the file that adding the format creates. */
  path: string;
  /** For a format the sample repository lacks: the text of the file it adds. */
  content?: string;
  /** For a format the reader can add: the engine's findings in that file at build time, drawn until it answers. */
  found?: ScanFinding[];
}

/** What the server hands the script. */
export interface ScanData {
  formats: Format[];
  /** The sample repository's findings, from the engine at build time. */
  findings: ScanFinding[];
}

const esc = (s: string) => s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");
const svg = (d: string) =>
  `<svg class="i" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
export const SCAN_ICON = {
  file: svg('<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>'),
  stop: svg('<path d="M8.2 3h7.6L21 8.2v7.6L15.8 21H8.2L3 15.8V8.2z"/><path d="M8 12h8"/>'),
  warn: svg('<path d="M12 4 2.8 19.5h18.4z"/><path d="M12 10v4.5M12 17.2v.3"/>'),
  check: svg('<path d="m5 12.5 4.5 4.5L19 7.5"/>'),
  plus: svg('<path d="M12 5v14M5 12h14"/>'),
  redo: svg('<path d="M4 12a8 8 0 1 0 2.6-5.9M4 4v5h5"/>'),
};

/** A finding's file as the repository names it; the CLI prints "./Makefile". */
export const pathOf = (f: ScanFinding) => f.file.replace(/^\.\//, "");
const baseName = (path: string) => path.slice(path.lastIndexOf("/") + 1);
/** The first sentence of a rule's reason, which says what the command destroys. */
const gist = (reason = "") => /^.+?[.!?](?=\s|$)/.exec(reason)?.[0] ?? reason;
/** Engine time in milliseconds, as the totals show it. */
export const ms = (us: number) => (us / 1000).toFixed(1);
/** The sentence a screen reader hears when the totals change. */
export const totalsSaid = (blocked: number, files: number) =>
  `${blocked} ${blocked === 1 ? "command" : "commands"} blocked in ${files} ${files === 1 ? "file" : "files"}.`;

/** The lines of `path` that findings name, each with the command dcg extracted from it (the first, if several). */
export function hitsIn(findings: ScanFinding[], path: string) {
  const hits = new Map<number, string>();
  for (const f of findings) if (pathOf(f) === path && !hits.has(f.line)) hits.set(f.line, f.extracted_command);
  return hits;
}

/**
 * The editor's twin: one block per line of `text`, drawn under the textarea in the same grid cell, so each line wraps
 * exactly where the textarea wraps it and the twin sets the field's height. A lit line carries a band, and the
 * command dcg extracted from it is marked where the line spells it out; the rest of the line is the format's own
 * syntax (`RUN`, `- run:`, a JSON key). An empty line holds a zero-width space to keep its height. Line numbers are a
 * CSS counter, outside the text, so they never change where a line wraps.
 */
export function linesHtml(text: string, hits: Map<number, string>) {
  return text
    .split("\n")
    .map((line, i) => {
      const cmd = hits.get(i + 1);
      if (cmd === undefined) return `<span class="sc-l">${esc(line) || "​"}</span>`;
      const at = cmd ? line.indexOf(cmd) : -1;
      const body = at < 0 ? esc(line) : `${esc(line.slice(0, at))}<mark>${esc(cmd)}</mark>${esc(line.slice(at + cmd.length))}`;
      return `<span class="sc-l hit">${body || "​"}</span>`;
    })
    .join("");
}

export const countHtml = (n: number) =>
  `<span class="sc-n${n ? " bad" : ""}">${n}<span class="sr-only"> ${n === 1 ? "finding" : "findings"}</span></span>`;

export const tabHtml = (i: number, path: string, format: string, n: number, on: boolean) =>
  `<button type="button" role="tab" id="scan-tab-${i}" aria-controls="scan-file-${i}" aria-selected="${on}" tabindex="${on ? 0 : -1}" data-path="${esc(path)}" data-format="${esc(format)}" title="${esc(path)}">${SCAN_ICON.file}<span class="sc-name">${esc(baseName(path))}</span>${countHtml(n)}</button>`;

export const panelHtml = (i: number, path: string, text: string, format: Format, hits: Map<number, string>, on: boolean) =>
  `<div class="scan-file${on ? " on" : ""}" role="tabpanel" id="scan-file-${i}" aria-labelledby="scan-tab-${i}">` +
  // The format is named unless the file's own name already says it (Dockerfile, Makefile, package.json).
  `<div class="sc-bar"><code class="sc-path">${esc(path)}</code><span class="sc-reads">${format.label === baseName(path) ? "" : `<b>${esc(format.label)}</b>`}<span>checks ${esc(format.reads).replace(/`(.+?)`/g, "<code>$1</code>")}</span></span></div>` +
  `<div class="sc-ed"><pre class="sc-mirror" aria-hidden="true">${linesHtml(text, hits)}</pre>` +
  // The parser drops a newline that opens a textarea's content, so one that the text itself opens with is doubled.
  `<textarea class="sc-input" rows="1" spellcheck="false" autocomplete="off" autocapitalize="off" autocorrect="off" aria-label="${esc(path)}" readonly>${text.startsWith("\n") ? "\n" : ""}${esc(text)}</textarea></div></div>`;

/** The findings list; `indexOf` gives the tab of a file, which a finding's button opens. */
export function findingsHtml(findings: ScanFinding[], indexOf: (path: string) => number) {
  if (!findings.length) return `<li class="sc-none">${SCAN_ICON.check}<span>Nothing here destroys work. Every command runs.</span></li>`;
  return findings
    .map((f) => {
      const path = pathOf(f);
      const rule = f.rule_id ?? "";
      const cut = rule.indexOf(":") + 1;
      const deny = f.decision === "deny";
      return (
        // No aria-label: the card's own text (file, line, rule, command and reason) is its name, as a sighted reader sees it.
        `<li><button type="button" class="sc-f${deny ? "" : " warn"}" data-file="${indexOf(path)}" data-line="${f.line}">` +
        `<span class="sc-at">${deny ? SCAN_ICON.stop : SCAN_ICON.warn}<span>${esc(baseName(path))}</span><b>:${f.line}</b></span>` +
        `<span class="sc-rule">${esc(rule.slice(0, cut))}<b>${esc(rule.slice(cut))}</b></span>` +
        `<code class="sc-cmd">${esc(f.extracted_command)}</code><span class="sc-why">${esc(gist(f.reason))}</span></button></li>`
      );
    })
    .join("");
}

/**
 * The lines still lit after an edit, before the engine answers for it. Lines above and below the edit keep their
 * state, shifted by any lines added or removed, and a line edited in place stays lit until the answer says otherwise.
 * Without this every keystroke would clear the highlights for the few milliseconds the engine takes.
 */
function carry(before: string, after: string, hits: Map<number, string>) {
  if (!hits.size) return hits;
  const a = before.split("\n");
  const b = after.split("\n");
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head++;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  const shift = b.length - a.length;
  const next = new Map<number, string>();
  for (const [line, cmd] of hits) {
    if (line - 1 < head) next.set(line, cmd);
    else if (line - 1 >= a.length - tail) next.set(line + shift, cmd);
    else if (!shift) next.set(line, cmd);
  }
  return next;
}

/** Enter keeps the line's indentation, as code editors do: a Makefile recipe starts with a tab, a YAML step with spaces. */
function keepIndent(e: KeyboardEvent) {
  if (e.key !== "Enter" || e.shiftKey || e.altKey || e.ctrlKey || e.metaKey || e.isComposing) return;
  const input = e.currentTarget as HTMLTextAreaElement;
  const start = input.value.lastIndexOf("\n", input.selectionStart - 1) + 1;
  const lead = /^[\t ]*/.exec(input.value.slice(start, input.selectionStart))![0];
  if (!lead) return;
  e.preventDefault();
  // insertText keeps the edit in the field's undo history and fires `input` as typing does.
  if (!document.execCommand("insertText", false, `\n${lead}`)) {
    input.setRangeText(`\n${lead}`, input.selectionStart, input.selectionEnd, "end");
    input.dispatchEvent(new Event("input"));
  }
}

interface Open {
  path: string;
  format: Format;
  tab: HTMLElement;
  panel: HTMLElement;
  input: HTMLTextAreaElement;
  mirror: HTMLElement;
  /** The text the twin was last drawn from, the lines lit in it, and the markup that drew them. */
  text: string;
  hits: Map<number, string>;
  html: string;
  /** The count on the tab. */
  n: number;
}

export default function mount(root: HTMLElement) {
  const data = dataFor<ScanData>(root, "scan");
  const formats = new Map(data.formats.map((f) => [f.id, f]));
  const tablist = root.querySelector<HTMLElement>('[role="tablist"]')!;
  const editor = root.querySelector<HTMLElement>("[data-editor]")!;
  const list = root.querySelector<HTMLElement>("[data-list]")!;
  const said = root.querySelector<HTMLElement>("[data-said]")!;
  const status = root.querySelector<HTMLElement>("[data-status]")!;
  const addBox = root.querySelector<HTMLElement>("[data-adds]")!;
  const adders = [...root.querySelectorAll<HTMLButtonElement>("[data-add]")];
  const resetButton = root.querySelector<HTMLButtonElement>("[data-reset]")!;
  const stat = (k: string, v: string | number) => {
    const el = root.querySelector<HTMLElement>(`[data-s="${k}"]`)!;
    if (el.textContent !== String(v)) el.textContent = String(v);
  };
  const motion = (): ScrollBehavior => (reducedMotion() ? "auto" : "smooth");
  const files: Open[] = [];
  const original = new Map<string, string>();
  const indexOf = (path: string) => files.findIndex((f) => f.path === path);
  let listHtml = findingsHtml(data.findings, indexOf);

  const draw = (f: Open) => {
    const html = linesHtml(f.text, f.hits);
    if (html === f.html) return;
    f.mirror.innerHTML = html;
    f.html = html;
  };

  const select = (i: number) => {
    files.forEach((f, k) => {
      const on = k === i;
      f.tab.setAttribute("aria-selected", String(on));
      f.tab.tabIndex = on ? 0 : -1;
      f.panel.classList.toggle("on", on);
    });
    // On a phone the tabs are one row that scrolls sideways; bring the chosen one into that row without moving the page.
    const tab = files[i]!.tab;
    if (tablist.scrollWidth > tablist.clientWidth) tablist.scrollLeft = tab.offsetLeft - (tablist.clientWidth - tab.offsetWidth) / 2;
  };

  /* ---------- Scanning ---------- */
  // Every edit bumps `version`. One scan runs at a time; when it answers, an answer for text that has since changed is
  // dropped and the loop scans again, so a burst of keystrokes costs one scan in flight and one after it.
  let version = 0;
  let busy = false;
  let live = false;

  const apply = (r: ScanResult) => {
    for (const f of files) {
      const mine = r.findings.filter((x) => pathOf(x) === f.path);
      f.hits = hitsIn(mine, f.path);
      draw(f);
      if (mine.length !== f.n) {
        f.n = mine.length;
        f.tab.querySelector(".sc-n")!.outerHTML = countHtml(f.n);
      }
    }
    const html = findingsHtml(r.findings, indexOf);
    if (html !== listHtml) {
      list.innerHTML = html;
      listHtml = html;
    }
    const s = r.summary;
    stat("files", s.files_scanned);
    stat("commands", s.commands_extracted);
    stat("blocked", s.decisions.deny);
    stat("count", r.findings.length);
    stat("ms", ms(r.elapsed_us));
    const sentence = totalsSaid(s.decisions.deny, s.files_scanned);
    if (said.textContent !== sentence) said.textContent = sentence;
  };

  const rescan = async () => {
    if (busy) return;
    busy = true;
    try {
      for (let sent = -1; sent !== version; ) {
        sent = version;
        const r = await engine.scan(files.map((f) => ({ path: f.path, content: f.input.value })));
        if (sent === version) apply(r);
      }
    } catch {
      live = false;
      root.classList.remove("live");
      status.lastElementChild!.textContent = "The live engine didn’t start here, so these are the build’s findings";
    } finally {
      busy = false;
    }
  };
  const changed = () => {
    version++;
    void rescan();
  };

  /* ---------- Files ---------- */
  const open = (tab: HTMLElement, hits: Map<number, string>) => {
    const panel = document.getElementById(tab.getAttribute("aria-controls")!)!;
    const input = panel.querySelector<HTMLTextAreaElement>(".sc-input")!;
    const f: Open = {
      path: tab.dataset.path!,
      format: formats.get(tab.dataset.format!)!,
      tab,
      panel,
      input,
      mirror: panel.querySelector<HTMLElement>(".sc-mirror")!,
      text: input.value,
      hits,
      html: linesHtml(input.value, hits),
      n: Number(tab.querySelector(".sc-n")!.firstChild!.textContent),
    };
    files.push(f);
    input.readOnly = false;
    input.addEventListener("keydown", keepIndent);
    input.addEventListener("input", () => {
      // The twin follows every keystroke at once; the highlights follow the engine's answer a few milliseconds later.
      const text = input.value;
      f.hits = carry(f.text, text, f.hits);
      f.text = text;
      draw(f);
      resetButton.disabled = false;
      if (!live) status.lastElementChild!.textContent = "Starting dcg in your browser…";
      changed();
    });
    return f;
  };
  for (const tab of tablist.querySelectorAll<HTMLElement>('[role="tab"]')) {
    const f = open(tab, hitsIn(data.findings, tab.dataset.path!));
    original.set(f.path, f.text);
  }
  const sample = files.length;

  const add = (button: HTMLButtonElement) => {
    const format = formats.get(button.dataset.add!)!;
    const i = files.length;
    const found = format.found ?? [];
    const hits = hitsIn(found, format.path);
    tablist.insertAdjacentHTML("beforeend", tabHtml(i, format.path, format.id, found.length, false));
    editor.insertAdjacentHTML("beforeend", panelHtml(i, format.path, format.content ?? "", format, hits, false));
    const f = open(tablist.lastElementChild as HTMLElement, hits);
    const hadFocus = document.activeElement === button;
    button.hidden = true;
    addBox.hidden = adders.every((b) => b.hidden);
    select(i);
    if (hadFocus) f.tab.focus({ preventScroll: true });
    // On a phone the formats sit below the findings, so the new file may be above the screen.
    f.panel.scrollIntoView({ block: "nearest", behavior: motion() });
    resetButton.disabled = false;
    changed();
  };

  const reset = () => {
    for (const f of files.splice(sample)) {
      f.tab.remove();
      f.panel.remove();
    }
    for (const b of adders) b.hidden = false;
    addBox.hidden = false;
    for (const f of files) {
      const text = original.get(f.path)!;
      if (f.input.value !== text) f.input.value = text;
      f.text = text;
      f.hits = hitsIn(data.findings, f.path);
      draw(f);
    }
    select(0);
    resetButton.disabled = true;
    changed();
  };

  /**
   * A finding's line: its file opens, the caret goes to the end of the line and the line flashes in the twin. The
   * caret does not select the line, so the next keystroke adds to it rather than replacing it.
   */
  const show = (i: number, line: number) => {
    const f = files[i];
    if (!f) return;
    select(i);
    const rows = f.text.split("\n");
    const end = rows.slice(0, line).reduce((n, r) => n + r.length + 1, 0) - 1;
    // A touch screen would raise its keyboard for a focused field, so there the line is only shown.
    if (!matchMedia("(pointer: coarse)").matches) {
      f.input.focus({ preventScroll: true });
      f.input.setSelectionRange(end, end);
    }
    const row = f.mirror.children[line - 1] as HTMLElement | undefined;
    if (!row) return;
    row.scrollIntoView({ block: "nearest", behavior: motion() });
    if (!reducedMotion()) row.animate([{ filter: "brightness(2.2)" }, { filter: "none" }], { duration: 900, easing: "ease-out" });
  };

  /* ---------- Controls ---------- */
  tablist.addEventListener("click", (e) => {
    const tab = (e.target as HTMLElement).closest<HTMLElement>('[role="tab"]');
    const i = files.findIndex((f) => f.tab === tab);
    if (i >= 0) select(i);
  });
  tablist.addEventListener("keydown", (e) => {
    const i = files.findIndex((f) => f.tab === document.activeElement);
    if (i < 0) return;
    const n = files.length;
    const to =
      e.key === "ArrowDown" || e.key === "ArrowRight"
        ? (i + 1) % n
        : e.key === "ArrowUp" || e.key === "ArrowLeft"
          ? (i - 1 + n) % n
          : e.key === "Home"
            ? 0
            : e.key === "End"
              ? n - 1
              : -1;
    if (to < 0) return;
    e.preventDefault();
    select(to);
    files[to]!.tab.focus();
  });
  list.addEventListener("click", (e) => {
    const b = (e.target as HTMLElement).closest<HTMLElement>("[data-file]");
    if (b) show(Number(b.dataset.file), Number(b.dataset.line));
  });
  for (const b of adders) b.addEventListener("click", () => add(b));
  resetButton.addEventListener("click", reset);

  // The engine starts once the figure is on screen (or reached for), and a live scan replaces the build's timing. The
  // first scan in a fresh engine builds the scanner's own tables, so it runs unshown: bumping `version` again while it
  // is in flight drops its answer, and the loop shows the second, warm scan, the one every keystroke matches.
  whenSeen(root, () =>
    void warm().then(
      (info) => {
        live = true;
        root.classList.add("live");
        status.lastElementChild!.textContent = `dcg ${info.dcg_version}, live in your browser`;
        changed();
        version++;
      },
      () => (status.lastElementChild!.textContent = "The live engine didn’t start here, so these are the build’s findings"),
    ),
  );
}
