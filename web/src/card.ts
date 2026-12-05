/** The facts the share card (media/share/home.jpg) prints. src/stills.ts records them beside the picture; src/check.ts compares. */
import { agents } from "./agents";
import { release, totals, verdictOf } from "./data";

export const cardFacts = {
  release: release.version,
  agents: agents.length,
  packs: totals.packs,
  rule: verdictOf("reset-hard").ruleId ?? "",
};
