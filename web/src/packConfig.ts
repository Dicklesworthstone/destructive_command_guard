/**
 * The config the pack builder writes. Shared by the page (src/chapters/packs.ts renders the first state) and the
 * figure's script (src/figures/builder.ts), so the two can never disagree. It imports nothing, so the browser
 * bundle stays small.
 */

/** "a, b and c". */
export const andList = (items: string[]) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`);

export function configToml(o: { enabled: string[]; disabled: string[]; defaults: string[] }) {
  const lines = ["# ~/.config/dcg/config.toml", "[packs]"];
  if (o.enabled.length) lines.push("enabled = [", ...o.enabled.map((id) => `    "${id}",`), "]");
  else lines.push(`enabled = []  # ${andList(o.defaults)} are on already`);
  if (o.disabled.length) lines.push(`disabled = [${o.disabled.map((id) => `"${id}"`).join(", ")}]`);
  return lines.join("\n");
}
