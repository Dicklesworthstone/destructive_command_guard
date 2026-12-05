# dcg-tool.com

The website for dcg, served at [dcg-tool.com](https://dcg-tool.com). The home page explains what dcg stops and why, with interactive figures. `/packs/` lists every pack and every rule, with search over the rule text.

Every verdict, rule, agent answer and count on the site is recorded from a real dcg release. The site never invents a verdict, and the build fails if a recording disagrees with what the page says.

## Build and preview

Run these in `web/` with Bun installed.

```sh
bun install --frozen-lockfile
bun run build      # writes out/, indexes it for search, then checks it
bun run serve      # http://localhost:8787 (PORT=… to change)
bun run smoke      # drives the local preview in Chrome; pass a URL to check a deployment
bun run test       # type-checks
```

`bun run build` stops if a page has more than one `<h1>`, repeats an id, links to a missing page or anchor, lacks a share card, or shows an install recipe that differs from the README's. It also checks that the search index covers exactly one page per pack.

## Recording

```sh
bun run record                          # the dcg on PATH
DCG_BIN=/path/to/dcg bun run record     # a specific binary
```

`src/record.ts` refuses any binary that is not a clean release build: its `Commit:` must be exactly a tag `vX.Y.Z`, and its `Git SHA:` must be that tag's commit in this repository. It runs every call in an empty home directory with no config, no history, no hook self-repair and no machine-level custom packs, so the data describes a fresh install. It writes `data/`:

| File | Holds |
| --- | --- |
| `verdicts.json` | The hook's answer and `dcg test`'s detail for every command in `src/corpus.ts` |
| `packs.json` | Every pack with its rules, from `dcg packs` and `dcg pack info` |
| `agents.json` | What dcg answered to each agent's request format, from `src/agents.ts` |
| `samples.json` | `dcg explain` and `dcg scan` output, the custom pack check, and facts read from the release's source: test counts, corpus size, fuzz targets and the budgets in `src/perf.rs` |

The recording stops without writing anything when a verdict differs from what `src/corpus.ts` expects, when a deny does not reach an agent on the channel that agent reads, when the custom pack example fails `dcg pack validate`, or when any "check it yourself" command on the page exits differently in bash. After a new release, run `bun run record`, read the diff in `data/`, then build.

## Layout

| Path | Holds |
| --- | --- |
| `src/corpus.ts`, `src/agents.ts` | The commands and agent requests the site shows, with the verdicts they must get |
| `src/home.ts`, `src/chapters/` | The home page, one module per chapter |
| `src/packsPages.ts`, `src/catalogue.ts` | `/packs/` and one page per pack |
| `src/figures/`, `src/client/` | The scripts behind the interactive figures, loaded as they near the screen |
| `src/stills.ts` | Draws the share card (`bun run stills`) |
| `static/` | Stylesheets, the script every page shares, and the icon |

## Publish

`bun run deploy` rebuilds and publishes to the Cloudflare Worker in `wrangler.jsonc`, which serves dcg-tool.com from `out/` and redirects www to it.
