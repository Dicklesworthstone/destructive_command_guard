/**
 * The agents dcg guards, how each is wired, and the exact request each one sends.
 *
 * Payload shapes come from scripts/e2e_harness_matrix.sh, the plugin and extension sources in src/cli.rs, and
 * docs/*-integration.md. `bun run record` sends each request to the real binary, stores what came back, and checks
 * that the block arrives on the field and exit status the host reads, so the agent panel shows recorded bytes.
 */

/** How a host reads dcg's answer. */
export type Channel =
  /** `hookSpecificOutput.permissionDecision` on stdout, exit 0. */
  | { kind: "hook" }
  /** A top-level `permissionDecision` on stdout, exit 0. */
  | { kind: "top" }
  /** A top-level `decision` with this value on stdout, exit 0. */
  | { kind: "decision"; deny: string }
  /** The exit status alone: 2 blocks, with the reason on stderr. */
  | { kind: "exit" }
  /** dcg's robot JSON for the Oh My Pi bridge: `decision` on stdout, exit 1 when blocked. */
  | { kind: "robot" };

export interface Agent {
  id: string;
  name: string;
  /** How dcg gets wired in: a command, or the installer. */
  install: string;
  /** Where the hook or plugin lives. */
  where: string;
  /** The wire format family, for grouping. */
  protocol: string;
  /** What is particular about this agent's format, in one sentence. */
  quirk: string;
  /** What the agent pipes to dcg for a shell call. */
  request: (cmd: string) => string;
  /** How the agent starts dcg, after the binary path. */
  args?: string[];
  /** Environment the host sets for its hook process. */
  env?: Record<string, string>;
  /** When stdin is the raw command rather than JSON. */
  raw?: boolean;
  /** Where the host looks for the verdict. */
  channel: Channel;
  /** The plugin asks for an explicit allow line instead of silence. */
  explicitAllow?: boolean;
}

/** Agents the platform installers (install.sh, install.ps1) wire up; `dcg install` has no flag for them. */
export const INSTALLER = "Set up by install.sh or install.ps1";

const json = (o: unknown) => JSON.stringify(o);
const claude = (cmd: string) => json({ tool_name: "Bash", tool_input: { command: cmd } });

export const agents: Agent[] = [
  {
    id: "claude",
    name: "Claude Code",
    install: "dcg install",
    where: "~/.claude/settings.json",
    protocol: "Claude hook JSON",
    quirk:
      "A PreToolUse hook covering the Bash, PowerShell and Monitor tools. The denial carries the rule, the reason and a one-time approval code.",
    request: claude,
    channel: { kind: "hook" },
  },
  {
    id: "codex",
    name: "Codex CLI",
    install: INSTALLER,
    where: "~/.codex/hooks.json",
    protocol: "Codex hook JSON",
    quirk: "Codex rejects hook output with fields it does not know, so dcg sends only the documented ones.",
    request: (cmd) => json({ tool_name: "Bash", tool_input: { command: cmd }, turn_id: "turn_1" }),
    channel: { kind: "hook" },
  },
  {
    id: "gemini",
    name: "Gemini CLI",
    install: INSTALLER,
    where: "~/.gemini/settings.json",
    protocol: "Gemini BeforeTool",
    quirk: "Gemini calls the hook before run_shell_command and reads a decision and reason.",
    request: (cmd) => json({ hook_event_name: "BeforeTool", tool_name: "run_shell_command", tool_input: { command: cmd } }),
    channel: { kind: "decision", deny: "deny" },
  },
  {
    id: "copilot",
    name: "GitHub Copilot CLI",
    install: INSTALLER,
    where: "~/.copilot/hooks/dcg.json",
    protocol: "Copilot hook JSON",
    quirk: "Copilot sends camelCase fields and reads a top-level permissionDecision.",
    request: (cmd) => json({ sessionId: "s1", timestamp: 1, cwd: "/work", toolName: "bash", toolArgs: { command: cmd } }),
    channel: { kind: "top" },
  },
  {
    id: "vscode",
    name: "VS Code Copilot Chat",
    install: "dcg install",
    where: "~/.claude/settings.json",
    protocol: "Claude hook JSON",
    quirk: "VS Code loads Claude Code’s settings file, so the Claude Code hook also covers its runTerminalCommand tool.",
    request: (cmd) => json({ hook_event_name: "PreToolUse", tool_name: "runTerminalCommand", tool_input: { command: cmd } }),
    channel: { kind: "hook" },
  },
  {
    id: "cursor",
    name: "Cursor",
    install: INSTALLER,
    where: "~/.cursor/hooks.json",
    protocol: "Claude hook JSON",
    quirk:
      "The installer adds a bridge to Cursor’s own hooks. Cursor also runs Claude Code’s hooks for its Shell tool; that request is the one shown.",
    request: (cmd) =>
      json({ hook_event_name: "PreToolUse", cursor_version: "2026.09.28", conversation_id: "c1", tool_name: "Shell", tool_input: { command: cmd } }),
    channel: { kind: "hook" },
  },
  {
    id: "hermes",
    name: "Hermes Agent",
    install: INSTALLER,
    where: "~/.hermes/config.yaml",
    protocol: "Hermes block JSON",
    quirk: "Hermes never blocks on a hook’s exit code, so the block has to be a JSON decision.",
    request: (cmd) => json({ hook_event_name: "pre_tool_call", tool_name: "terminal", tool_input: { command: cmd } }),
    channel: { kind: "decision", deny: "block" },
  },
  {
    id: "grok",
    name: "Grok",
    install: "dcg install --grok",
    where: "~/.grok/hooks/dcg.json",
    protocol: "Grok hook JSON",
    quirk: "Grok’s camelCase envelope gets a decision of deny with a reason.",
    request: (cmd) => json({ hookEventName: "pre_tool_use", toolName: "run_terminal_cmd", toolInput: { command: cmd } }),
    channel: { kind: "decision", deny: "deny" },
  },
  {
    id: "agy",
    name: "Antigravity CLI",
    install: "dcg install --agy",
    where: "~/.gemini/config/hooks.json",
    protocol: "Antigravity strict JSON",
    quirk: "Antigravity’s parser accepts exactly a decision and a reason, nothing more.",
    request: (cmd) => json({ toolCall: { name: "run_command", args: { CommandLine: cmd } }, conversationId: "c1", stepIdx: 1 }),
    channel: { kind: "decision", deny: "deny" },
  },
  {
    id: "crush",
    name: "Crush",
    install: "dcg install --crush",
    where: "~/.config/crush/crush.json",
    protocol: "Crush decision JSON",
    quirk: "An allow answer in Crush would skip your own permission prompt, so dcg answers only to deny.",
    request: (cmd) => json({ event: "PreToolUse", session_id: "s1", cwd: "/work", tool_name: "bash", tool_input: { command: cmd } }),
    channel: { kind: "decision", deny: "deny" },
  },
  {
    id: "reasonix",
    name: "Reasonix",
    install: "dcg install --reasonix",
    where: "~/.reasonix/settings.json",
    protocol: "Exit status",
    quirk: "Reasonix reads only the exit status. dcg exits 2 and writes the reason to stderr.",
    request: (cmd) => json({ event: "PreToolUse", cwd: "/work", toolName: "bash", toolArgs: { command: cmd } }),
    channel: { kind: "exit" },
  },
  {
    id: "muse",
    name: "Muse Code",
    install: "dcg install --muse",
    where: "~/.config/muse/settings.json",
    protocol: "Codex hook JSON",
    quirk: "Muse clears the hook’s environment, so the hook command passes --agent muse to identify itself.",
    request: (cmd) => json({ turn_id: "t1", tool_name: "shell", tool_input: { command: cmd } }),
    args: ["--agent", "muse"],
    channel: { kind: "hook" },
  },
  {
    id: "droid",
    name: "Factory Droid",
    install: "dcg install --droid",
    where: "~/.factory/settings.json",
    protocol: "Claude hook JSON",
    quirk: "Droid’s shell tool is called Execute; dcg registers for exactly that name.",
    request: (cmd) =>
      json({ session_id: "s1", hook_event_name: "PreToolUse", tool_name: "Execute", tool_input: { command: cmd, timeout: 60 } }),
    args: ["--agent", "droid"],
    channel: { kind: "hook" },
  },
  {
    id: "posit",
    name: "Posit Assistant",
    install: INSTALLER,
    where: "~/.posit/assistant/settings.json",
    protocol: "Claude hook JSON",
    quirk: "Posit matches tool names exactly and in lowercase, so the hook registers for bash and powershell.",
    request: (cmd) => json({ tool_name: "bash", tool_input: { command: cmd }, tool_use_id: "t1", permission_mode: "default" }),
    env: { PA_PROJECT_DIR: "/work" },
    channel: { kind: "hook" },
  },
  {
    id: "opencode",
    name: "OpenCode",
    install: "dcg install --opencode",
    where: "~/.config/opencode/plugins/dcg-guard.js",
    protocol: "Plugin",
    quirk: "A plugin asks dcg for an explicit verdict, so silence from a crashed dcg blocks instead of passing.",
    request: (cmd) => json({ tool_name: "Bash", tool_input: { command: cmd }, dcg_explicit_verdict: true }),
    env: { OPENCODE: "1" },
    channel: { kind: "hook" },
    explicitAllow: true,
  },
  {
    id: "amp",
    name: "Amp",
    install: "dcg install --amp",
    where: "~/.config/amp/plugins/dcg-guard.js",
    protocol: "Plugin",
    quirk: "Amp runs tools without asking, so its plugin rejects the call and hands the agent dcg’s reason.",
    request: (cmd) => json({ tool_name: "Bash", tool_input: { command: cmd }, dcg_explicit_verdict: true }),
    args: ["--agent", "amp"],
    channel: { kind: "hook" },
    explicitAllow: true,
  },
  {
    id: "omp",
    name: "Oh My Pi",
    install: "dcg install --omp",
    where: "~/.omp/agent/extensions/dcg-guard.ts",
    protocol: "Plugin",
    quirk: "An extension sends the raw command to dcg’s robot mode and blocks on deny, ask or no answer.",
    request: (cmd) => cmd,
    // The argv the generated extension uses (src/cli.rs), for a command run by OMP's embedded POSIX shell.
    args: ["--robot", "test", "--stdin", "--agent", "omp", "--dialect", "posix", "--format", "json", "--omp-bridge-output"],
    raw: true,
    channel: { kind: "robot" },
  },
];

/** The command every agent panel shows being blocked, and one it lets through. */
export const AGENT_DENY = "git reset --hard HEAD~3";
export const AGENT_ALLOW = "git status";
