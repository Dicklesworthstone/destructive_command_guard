import { keyId, recipe, release } from "../data";
import { escape, repo } from "../layout";
import { chapterClose, chapterOpen, code, copy, icon, type Chapter } from "../parts";

const meta: Chapter = {
  id: "install",
  number: "08",
  label: "Install",
  short: "Install",
  colour: "#ffc069",
  title: "Put dcg in front of *your agents*.",
  thesis:
    "The installer downloads the binary for your platform, checks its signature, and registers dcg with every supported agent it finds. After that there is nothing to run by hand: each agent calls dcg before every shell command.",
  sections: [],
};

const step = (n: number, title: string, body: string) =>
  `<li class="istep"><span class="istep-n" aria-hidden="true">${n}</span><div class="istep-body"><h3>${title}</h3>${body}</div></li>`;

function panels() {
  const script = `<ol class="isteps">${step(1, "Install minisign", `<p>${copy("The recipe uses it to check the installer’s signature. Get it from your package manager.")}</p>${code("brew install minisign", { label: "macOS", prompt: true })}${code("sudo apt install minisign", { label: "Debian, Ubuntu", prompt: true })}`)}${step(
    2,
    "Define the verified installer",
    `<p>${copy(
      `Paste this function into Bash. It downloads the ${recipe.tag} installer, refuses to run it unless the Minisign signature verifies against the project key and the SHA-256 matches the pinned value, and only then runs it.`,
    )}</p>${code(recipe.text, { label: "bash" })}`,
  )}${step(3, "Run it", `<p>${copy("Easy mode also adds dcg to your PATH. Use `--system` to install to /usr/local/bin with sudo, after verification.")}</p>${code("dcg_install --easy-mode", { prompt: true })}`)}</ol>`;
  const brew = `<ol class="isteps">${step(1, "Install the binary", `<p>${copy("The tap covers Apple Silicon and Intel Macs and ARM64 and x86_64 Linux.")}</p>${code("brew install dicklesworthstone/tap/dcg", { prompt: true })}`)}${step(
    2,
    "Register the hooks",
    `<p>${copy("Homebrew installs only the binary. This finds your agents and adds dcg to each one.")}</p>${code("dcg install", { prompt: true })}`,
  )}</ol>`;
  const windows = `<ol class="isteps">${step(
    1,
    "Use the verified PowerShell recipe",
    `<p>${copy(
      "The PowerShell installer checks its own pinned SHA-256 and Minisign signature before it runs, then requires a signature on the native `dcg.exe` too. It adds dcg to your user PATH, runs a self-test, and configures the agents it finds.",
    )}</p><p><a class="btn" href="${repo}/blob/main/docs/windows.md#verified-release-installation">Open the Windows instructions${icon("out")}</a></p>`,
  )}${step(2, "What you get", `<p>${copy("On Windows the `windows.filesystem` and `windows.system` packs are on by default, so `del /s`, `rd /s`, `Remove-Item -Recurse`, `format` and `vssadmin delete shadows` are blocked from the start.")}</p>`)}</ol>`;
  const cargo = `<ol class="isteps">${step(
    1,
    "Build from crates.io",
    `<p>${copy("Needs Rust 1.95 or newer. The crates.io build can trail the newest GitHub release; `dcg --version` tells you which you have.")}</p>${code("cargo install --locked destructive_command_guard", { prompt: true })}`,
  )}${step(2, "Register the hooks", code("dcg install", { prompt: true }))}</ol>`;
  return [
    ["script", "Verified script", "macOS, Linux, WSL", script],
    ["brew", "Homebrew", "macOS, Linux", brew],
    ["windows", "PowerShell", "Windows", windows],
    ["cargo", "Cargo", "Any platform with Rust", cargo],
  ] as const;
}

function render() {
  const p = panels();
  const tabs = p
    .map(
      ([id, label, sub], i) =>
        `<button type="button" role="tab" id="itab-${id}" aria-controls="ipanel-${id}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}"><b>${label}</b><span>${sub}</span></button>`,
    )
    .join("");
  const bodies = p
    .map(([id, , , body], i) => `<div class="ipanel${i === 0 ? " on" : ""}" role="tabpanel" id="ipanel-${id}" aria-labelledby="itab-${id}" tabindex="0">${body}</div>`)
    .join("");
  const after = `<div class="after"><h3 class="d4">Then check it</h3><ul class="after-list">
<li><p>${copy("Confirm every agent hook is registered and the config parses.")}</p>${code("dcg doctor", { prompt: true })}</li>
<li><p>${copy("See a block without risking anything. `dcg test` evaluates a command and never runs it.")}</p>${code('dcg test "git reset --hard HEAD~3"', { prompt: true })}</li>
<li><p>${copy("Turn on packs for your stack, then start your agent as usual.")}</p>${code("dcg packs --verbose", { prompt: true })}</li></ul>
<p class="after-note">${copy(
    recipe.tag === release.tag
      ? `The verified script installs release ${release.version}, the release every verdict on this site was recorded from. Release signing key ID: \`${keyId}\`.`
      : `The verified script pins ${recipe.tag}, the release the README currently verifies. The verdicts on this site were recorded from ${release.version}. Release signing key ID: \`${keyId}\`.`,
  )}</p></div>`;
  return `${chapterOpen(meta)}<section class="sec install-sec" aria-label="Install options"><div class="wrap"><div class="install" data-fig="install" id="fig-install"><div class="itabs" role="tablist" aria-label="Install method">${tabs}</div><div class="ipanels">${bodies}</div></div>${after}</div></section>${chapterClose}`;
}

export const installChapter = { meta, render };
