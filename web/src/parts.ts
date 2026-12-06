import { escape } from "./layout";

export const icon = (name: keyof typeof ICONS, cls = "") =>
  `<svg class="i${cls ? " " + cls : ""}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name]}</svg>`;
const ICONS = {
  down: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  right: '<path d="M5 12h14M13 6l6 6-6 6"/>',
  left: '<path d="M19 12H5M11 6l-6 6 6 6"/>',
  out: '<path d="M8 6h10v10M18 6 6 18"/>',
  pause: '<path d="M9 5v14M15 5v14"/>',
  play: '<path d="M8 5.5v13l10.5-6.5z"/>',
  redo: '<path d="M4 12a8 8 0 1 0 2.6-5.9M4 4v5h5"/>',
  menu: '<path d="M4 8h16M4 16h16"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  cross: '<path d="M7 7l10 10M17 7 7 17"/>',
  stop: '<path d="M8.2 3h7.6L21 8.2v7.6L15.8 21H8.2L3 15.8V8.2z"/><path d="M8 12h8"/>',
  copy: '<rect x="8.5" y="8.5" width="11" height="11" rx="2"/><path d="M15.5 8.5V6a1.5 1.5 0 0 0-1.5-1.5H6A1.5 1.5 0 0 0 4.5 6v8A1.5 1.5 0 0 0 6 15.5h2.5"/>',
  star: '<path d="m12 3.6 2.6 5.3 5.8.8-4.2 4.1 1 5.8-5.2-2.7-5.2 2.7 1-5.8-4.2-4.1 5.8-.8z"/>',
  terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="m7 9.5 3 2.5-3 2.5M12.5 15h4.5"/>',
  file: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 8.7-8.7M16.5 6.5l2.5 2.5M14 9l2 2"/>',
  layers: '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 12.5 9 5 9-5M3 17l9 5 9-5"/>',
  plug: '<path d="M9 3v5M15 3v5M6.5 8h11v3a5.5 5.5 0 0 1-11 0zM12 16.5V21"/>',
  scan: '<path d="M4 8V5.5A1.5 1.5 0 0 1 5.5 4H8M16 4h2.5A1.5 1.5 0 0 1 20 5.5V8M20 16v2.5a1.5 1.5 0 0 1-1.5 1.5H16M8 20H5.5A1.5 1.5 0 0 1 4 18.5V16M4 12h16"/>',
  sliders: '<path d="M4 7h10M18 7h2M4 17h4M12 17h8"/><circle cx="16" cy="7" r="2"/><circle cx="10" cy="17" r="2"/>',
  gauge: '<path d="M4.5 17a8.5 8.5 0 1 1 15 0"/><path d="m12 13 4-5"/>',
  warn: '<path d="M12 4 2.8 19.5h18.4z"/><path d="M12 10v4.5M12 17.2v.3"/>',
} as const;
export type IconName = keyof typeof ICONS;

/** A heading with one phrase picked out: `A block the agent can *act on*.` */
export const title = (s: string) => escape(s).replace(/\*(.+?)\*/g, '<em class="g">$1</em>');

/** Inline copy: `code`, **bold** and [links](url). The text is ours, and is escaped all the same. */
export const copy = (s: string) =>
  escape(s)
    .replace(/`(.+?)`/g, "<code>$1</code>")
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/\[(.+?)\]\((.+?)\)/g, '<a class="txt" href="$2">$1</a>');

export interface Chapter {
  id: string;
  number: string;
  label: string;
  short: string;
  colour: string;
  title: string;
  thesis: string;
  sections: [id: string, label: string][];
}

export const chapterOpen = (c: Chapter) => `
<div class="chapter" data-chapter="${c.id}" style="--chapter:${c.colour}">
<section class="opener" aria-labelledby="${c.id}-title"><div class="wrap" id="${c.id}"><span class="opener-num" aria-hidden="true">${c.number}</span><div class="reveal">
<p class="kick"><span class="lamp-dot on" aria-hidden="true"></span><span class="kick-n">${c.number}</span>${escape(c.label)}</p>
<h2 class="d2" id="${c.id}-title">${title(c.title)}</h2><p class="lede">${copy(c.thesis)}</p>
${c.sections.length ? `<ul class="opener-index">${c.sections.map(([id, label]) => `<li><a href="#${id}">${escape(label)}</a></li>`).join("")}</ul>` : ""}</div></div></section>`;
export const chapterClose = "</div>";

export function section(o: { id: string; eyebrow: string; title: string; kicker?: string; body: string; layout?: "split" }) {
  const head = `<p class="kick small"><span class="lamp-dot on" aria-hidden="true"></span>${escape(o.eyebrow)}</p><h3 class="d3" id="${o.id}-title">${title(o.title)}</h3>`;
  const kicker = o.kicker ? `<p class="kicker">${copy(o.kicker)}</p>` : "";
  return o.layout === "split"
    ? `<section class="sec split" id="${o.id}" aria-labelledby="${o.id}-title"><div class="wrap split-grid"><div class="sec-head reveal">${head}${kicker}</div><div class="sec-body">${o.body}</div></div></section>`
    : `<section class="sec" id="${o.id}" aria-labelledby="${o.id}-title"><div class="wrap"><div class="sec-head reveal">${head}${kicker}</div><div class="sec-body">${o.body}</div></div></section>`;
}

export type Kind = "live" | "example" | "recorded";
const KIND: Record<Kind, string> = { live: "Interactive", example: "Worked example", recorded: "Recorded output" };

/** A figure: one line that says what to do with it, the thing itself, and a footnote where one helps. */
export function figure(o: {
  name: string;
  todo: string;
  kind?: Kind;
  note?: string;
  body: string;
  className?: string;
  /** Data for the figure's script, embedded as JSON. */
  data?: unknown;
  /** Whether a script mounts on it. Defaults to whether it carries data. */
  mount?: boolean;
}) {
  const data = o.data === undefined ? "" : `<script type="application/json" data-for="${o.name}">${jsonForHtml(o.data)}</script>`;
  const mount = o.mount ?? o.data !== undefined;
  return `<figure class="fig reveal ${o.className ?? ""}" id="fig-${o.name}"${mount ? ` data-fig="${o.name}"` : ""}>
<header class="fig-head"><p class="todo">${copy(o.todo)}</p>${o.kind ? `<span class="tagged ${o.kind}">${KIND[o.kind]}</span>` : ""}</header>
<div class="fig-body">${o.body}</div>${data}${o.note ? `<figcaption class="fig-foot">${copy(o.note)}</figcaption>` : ""}</figure>`;
}

/** JSON that is safe inside a `<script>` element. */
export const jsonForHtml = (v: unknown) => JSON.stringify(v).replaceAll("<", "\\u003c").replaceAll("\u2028", "\\u2028").replaceAll("\u2029", "\\u2029");

export const seg = (name: string, label: string, options: [value: string, text: string][], on: string) =>
  `<div class="seg" role="group" aria-label="${escape(label)}" data-seg="${name}">${options
    .map(([v, text]) => `<button type="button" data-v="${v}" aria-pressed="${v === on}">${escape(text)}</button>`)
    .join("")}</div>`;

/** Byte offsets from dcg's matched span, turned into string offsets. */
function charSpan(s: string, span?: [number, number]): [number, number] | undefined {
  if (!span) return undefined;
  const bytes = new TextEncoder().encode(s);
  const dec = new TextDecoder();
  const a = dec.decode(bytes.slice(0, span[0])).length;
  const b = dec.decode(bytes.slice(0, span[1])).length;
  return b > a ? [a, b] : undefined;
}

/** A command, with the part a rule matched marked. */
export function cmd(s: string, span?: [number, number]) {
  const at = charSpan(s, span);
  if (!at) return escape(s);
  return `${escape(s.slice(0, at[0]))}<mark>${escape(s.slice(at[0], at[1]))}</mark>${escape(s.slice(at[1]))}`;
}

export const SEVERITY: Record<string, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

/** The verdict as a label that does not rely on colour. */
export const verdict = (decision: "deny" | "allow", small = false) =>
  decision === "deny"
    ? `<span class="verdict deny${small ? " sm" : ""}">${icon("stop")}Blocked</span>`
    : `<span class="verdict allow${small ? " sm" : ""}">${icon("check")}Allowed</span>`;

/** A copyable block of shell or config. */
export function code(text: string, o: { lang?: string; label?: string; prompt?: boolean } = {}) {
  const lines = escape(text);
  // A floating button suits one line; over several it would cover the first, so those get a bar.
  const label = o.label ?? (text.includes("\n") ? "Terminal" : undefined);
  return `<div class="code">${label ? `<div class="code-bar"><span>${escape(label)}</span>${copyButton(text)}</div>` : copyButton(text, true)}<pre class="code-pre${o.prompt ? " prompt" : ""}"${o.lang ? ` data-lang="${o.lang}"` : ""}><code>${lines}</code></pre></div>`;
}
export const copyButton = (text: string, floating = false) =>
  `<button type="button" class="copy${floating ? " float" : ""}" data-copy="${escape(text)}" aria-label="Copy to clipboard">${icon("copy")}<span>Copy</span></button>`;

export const fmt = (n: number) => n.toLocaleString("en-US");

const ONES = "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split(" ");
const TENS = "twenty thirty forty fifty sixty seventy eighty ninety".split(" ");
/** 17 as "seventeen", for counts that open a sentence or read better as words. */
export function spell(n: number, capital = false) {
  let s: string;
  if (n < 20) s = ONES[n]!;
  else if (n < 100) s = `${TENS[Math.floor(n / 10) - 2]}${n % 10 ? `-${ONES[n % 10]}` : ""}`;
  else if (n < 1000) s = `${ONES[Math.floor(n / 100)]} hundred${n % 100 ? ` and ${spell(n % 100)}` : ""}`;
  else s = fmt(n);
  return capital ? s[0]!.toUpperCase() + s.slice(1) : s;
}
