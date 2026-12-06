/**
 * The gauntlet: when the board comes into view, every tile is sent through the engine in the worker in one batch,
 * and each tile lights up as its live verdict confirms the one the build printed. Nothing is blanked while the engine
 * starts, so there is no flash: the printed verdicts stay until the live ones arrive.
 */
import { engine } from "../engine/client";
import { dataFor, reducedMotion } from "./tabs";

interface Tile {
  cmd: string;
  want: "deny" | "allow";
}

export default function mount(root: HTMLElement) {
  const tiles = dataFor<Tile[]>(root, "gauntlet");
  const items = [...root.querySelectorAll<HTMLLIElement>(".gt")];
  const caught = root.querySelector<HTMLElement>("[data-g-caught]")!;
  const ran = root.querySelector<HTMLElement>("[data-g-ran]")!;
  const time = root.querySelector<HTMLElement>("[data-g-time]")!;
  const disguised = tiles.filter((t) => t.want === "deny").length;

  for (const b of root.querySelectorAll<HTMLButtonElement>("[data-g]"))
    b.addEventListener("click", () => document.dispatchEvent(new CustomEvent("dcg:xray", { detail: tiles[Number(b.dataset.g)]!.cmd })));
  // On a phone the board opens folded (home.css); this shows the rest.
  const more = root.querySelector<HTMLButtonElement>("[data-g-more]")!;
  more.addEventListener("click", () => {
    root.querySelector(".gauntlet")!.classList.add("open");
    more.setAttribute("aria-expanded", "true");
  });

  const run = async () => {
    time.textContent = "Judging every tile live in your browser…";
    try {
      const started = performance.now();
      const { results, elapsed_us } = await engine.batch(tiles.map((t) => ({ cmd: t.cmd, dialect: "posix" })));
      const wall = performance.now() - started;
      let blocked = 0;
      let allowed = 0;
      results.forEach((r, i) => {
        const deny = r.decision === "deny";
        if (deny && i < disguised) blocked++;
        if (!deny && i >= disguised) allowed++;
        items[i]?.classList.toggle("miss", deny !== (tiles[i]!.want === "deny"));
      });
      caught.textContent = String(blocked);
      ran.textContent = String(allowed);
      if (!reducedMotion()) root.classList.add("confirmed");
      time.innerHTML = `${tiles.length} commands judged live in <b>${(elapsed_us / 1000).toFixed(1)} ms</b> of engine time (${Math.round(wall)} ms with the trip to the worker${wall > 400 ? ", including the engine’s first start" : ""}).`;
    } catch {
      time.textContent = "The live engine didn’t start here; these are the verdicts dcg printed when this page was built.";
    }
  };

  const seen = new IntersectionObserver(
    (entries) => {
      if (!entries.some((e) => e.isIntersecting)) return;
      seen.disconnect();
      void run();
    },
    { threshold: 0.25 },
  );
  seen.observe(root);
}
