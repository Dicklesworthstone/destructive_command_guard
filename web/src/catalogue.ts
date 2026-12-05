/** How the packs are grouped and named on the site. The packs themselves come from the recording. */
import { packs, type Pack } from "./data";

/** Category ids in reading order, with display names. Every recorded category must appear here. */
export const CATEGORIES: [id: string, name: string][] = [
  ["core", "Core"],
  ["system", "System"],
  ["database", "Databases"],
  ["kubernetes", "Kubernetes"],
  ["containers", "Containers"],
  ["cloud", "Cloud providers"],
  ["infrastructure", "Infrastructure as code"],
  ["storage", "Object storage"],
  ["secrets", "Secrets managers"],
  ["secret_disclosure", "Secret disclosure"],
  ["cicd", "CI/CD"],
  ["platform", "Platforms"],
  ["cdn", "CDN and edge"],
  ["dns", "DNS"],
  ["apigateway", "API gateways"],
  ["loadbalancer", "Load balancers"],
  ["messaging", "Messaging"],
  ["search", "Search engines"],
  ["monitoring", "Monitoring"],
  ["backup", "Backup"],
  ["email", "Email"],
  ["payment", "Payments"],
  ["featureflags", "Feature flags"],
  ["remote", "Remote copy"],
  ["package_managers", "Package managers"],
  ["strict_git", "Strict git"],
  ["windows", "Windows"],
  ["careful_company_running_windows", "Careful company (Windows preset)"],
];
const known = new Set(CATEGORIES.map(([id]) => id));
for (const p of packs) if (!known.has(p.category)) throw new Error(`Pack ${p.id} has a category the site does not name: ${p.category}`);

export const categoryName = (id: string) => CATEGORIES.find(([c]) => c === id)?.[1] ?? id;

export const byCategory: { id: string; name: string; packs: Pack[] }[] = CATEGORIES.map(([id, name]) => ({
  id,
  name,
  packs: packs.filter((p) => p.category === id).sort((a, b) => Number(b.enabled) - Number(a.enabled) || a.id.localeCompare(b.id)),
})).filter((c) => c.packs.length);

export const packUrl = (id: string) => `/packs/${id}/`;

/** Every pack in the order the index lists them, for the previous and next links on each pack's page. */
export const packOrder = byCategory.flatMap((c) => c.packs);
/** The packs a fresh install turns on, as the recording found them. */
export const defaultPacks = packOrder.filter((p) => p.enabled).map((p) => p.id);
export { andList } from "./packConfig";

/** An HTML id for a rule name. Some names are phrases ("removes AWS resources"), and an id cannot hold a space. */
export const ruleAnchor = (name: string) =>
  "r-" +
  name
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "");

/** Rules shown first: the most severe, then by name. */
const RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
export const topRules = (p: Pack, n: number) =>
  [...p.rules].filter((r) => r.reason).sort((a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9) || a.name.localeCompare(b.name)).slice(0, n);

/** Plain words for the tools a pack watches, from its keywords. */
export const watches = (p: Pack) =>
  [...new Set(p.keywords.map((k) => k.replace(/^\//, "")).filter((k) => /^[\w.-]+$/.test(k)))].slice(0, 10);
