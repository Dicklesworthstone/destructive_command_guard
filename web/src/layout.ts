import { icon } from "./parts";

export const origin = "https://dcg-tool.com";
/** Where this build is served. Link previews are fetched from here; the canonical address is always `origin`. */
export const host = process.env.SITE_ORIGIN?.replace(/\/$/, "") || origin;
export const repo = "https://github.com/Dicklesworthstone/destructive_command_guard";
export const escape = (s: string) =>
  s.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;");

/** The mark: a boom barrier. The striped arm is down, which is what dcg does to a destructive command. */
export const mark = `<svg class="mark" viewBox="0 0 44 32" aria-hidden="true"><rect class="post" x="4" y="9" width="6" height="21" rx="2"/><circle class="lamp" cx="7" cy="5" r="2.6"/><g class="boom"><path class="boom-base" d="M7 13.5h34"/><path class="boom-stripe" d="M7 13.5h34"/><circle class="pivot" cx="7" cy="13.5" r="3.4"/></g></svg>`;

export interface Shell {
  title: string;
  path: string;
  body: string;
  description?: string;
  /** The middle of the header: the chapters of the home page, or the site's sections. */
  nav?: string;
  head?: string;
  /** The page's share card, with its content hash, what it shows, and a 2:1 version for X where there is one. */
  share: { src: string; alt: string; x?: string };
  version: (file: string) => string;
  /** The release the page describes, for the footer. */
  release: { version: string; date: string };
  /** A page with no address of its own (the 404 page): no canonical link, and kept out of search results. */
  noindex?: boolean;
}

const sections: [to: string, label: string][] = [
  ["/", "Overview"],
  ["/packs/", "All packs"],
  ["/#install", "Install"],
];
/**
 * The site's sections. In the home page's menu the chapters come first, so the link to the page itself is left out.
 * On a pack's page, "All packs" is the section the reader is in, not the page itself.
 */
const siteNav = (path: string, belowChapters = false) =>
  sections
    .filter(([to]) => !(belowChapters && to === "/"))
    .map(([to, label]) => {
      const current = path === to ? "page" : to === "/packs/" && path.startsWith("/packs/") ? "true" : "";
      return `<a href="${to}"${current ? ` aria-current="${current}"` : ""}><span class="lamp-dot" aria-hidden="true"></span>${label}</a>`;
    })
    .join("");

export const DESCRIPTION =
  "dcg is a pre-execution hook for AI coding agents. It blocks destructive shell commands such as git reset --hard, rm -rf and DROP TABLE before Claude Code, Codex, Gemini, Copilot, Cursor and other agents run them, and lets everything else through.";

export function shell(o: Shell) {
  const description = o.description ?? DESCRIPTION;
  const full = o.path === "/" ? o.title : `${o.title} · dcg`;
  const nav = o.nav ?? siteNav(o.path);
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover"><meta name="theme-color" content="#07090c"><title>${escape(full)}</title><meta name="description" content="${escape(description)}">${o.noindex ? `<meta name="robots" content="noindex">` : `<link rel="canonical" href="${origin + o.path}">`}<meta property="og:type" content="website"><meta property="og:site_name" content="dcg"><meta property="og:title" content="${escape(full)}"><meta property="og:description" content="${escape(description)}">${o.noindex ? "" : `<meta property="og:url" content="${host + o.path}">`}<meta property="og:image" content="${host + o.share.src}"><meta property="og:image:type" content="image/jpeg"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta property="og:image:alt" content="${escape(o.share.alt)}"><meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${escape(full)}"><meta name="twitter:description" content="${escape(description)}"><meta name="twitter:image" content="${host + (o.share.x ?? o.share.src)}"><meta name="twitter:image:alt" content="${escape(o.share.alt)}"><link rel="icon" href="/icon.svg" type="image/svg+xml"><link rel="preload" href="/fonts/inter-latin.woff2" as="font" type="font/woff2" crossorigin><link rel="preload" href="/fonts/mono-latin.woff2" as="font" type="font/woff2" crossorigin><link rel="stylesheet" href="${o.version("/site.css")}">${o.head ?? ""}<script type="module" src="${o.version("/site.js")}"></script></head>
<body><a class="skip" href="#main">Skip to content</a><header class="top"><div class="bar"><a href="/" class="brand" aria-label="dcg home">${mark}<span>dcg</span></a><nav class="chapters" aria-label="${o.nav ? "Chapters" : "Site"}">${nav}</nav><div class="tools">${o.nav ? `<a class="btn ghost sm show-xl" href="/packs/">All packs</a>` : ""}<a class="btn ghost sm hide-sm" href="${repo}">${icon("star")}GitHub</a><a class="btn go sm" href="/#install">Install</a><details class="menu"><summary aria-label="Menu">${icon("menu")}</summary><nav aria-label="Menu">${o.nav ? o.nav + `<hr>` + siteNav(o.path, true) : siteNav(o.path)}<a href="${repo}">GitHub${icon("out")}</a></nav></details></div></div><span class="progress" aria-hidden="true"><i></i></span></header>
<main id="main">${o.body}</main>
<footer class="end"><div class="wrap end-grid"><div class="end-brand"><a href="/" class="brand">${mark}<span>dcg</span></a><p>Destructive Command Guard. A pre-execution hook that stops AI coding agents from running commands that destroy work.</p><p class="end-release">Release ${escape(o.release.version)}, tagged ${escape(o.release.date)}. Every verdict on this site was recorded from that release.</p></div><nav class="end-links" aria-label="Footer"><div><h2>Site</h2><a href="/">Overview</a><a href="/packs/">All packs</a><a href="/#install">Install</a></div><div><h2>Project</h2><a href="${repo}">Source on GitHub</a><a href="${repo}/releases">Releases</a><a href="${repo}/blob/main/README.md">README</a><a href="${repo}/issues">Report an issue</a></div><div><h2>Docs</h2><a href="${repo}/blob/main/docs/configuration.md">Configuration</a><a href="${repo}/blob/main/docs/agents.md">Agents</a><a href="${repo}/blob/main/docs/custom-packs.md">Custom packs</a><a href="${repo}/blob/main/docs/windows.md">Windows</a></div></nav></div><div class="wrap end-credit"><p>Created by <a href="https://github.com/Dicklesworthstone">Jeffrey Emanuel</a>. <a href="https://github.com/Dowwie">Darin Gordon</a> wrote the first Rust port. <a href="${repo}/blob/main/LICENSE">License</a>.</p></div></footer></body></html>`;
}
