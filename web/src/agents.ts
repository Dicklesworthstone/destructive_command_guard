/**
 * The agents dcg guards, how each is wired, and the exact request each one sends.
 *
 * Payload shapes come from scripts/e2e_harness_matrix.sh and docs/*-integration.md. `bun run record`
 * sends each request to the real binary and stores what came back, so the agent panel on the home
 * page shows recorded bytes rather than a description of them.
 */

export interface Agent {
  id: string;
  name: string;
  /** How dcg gets wired in. */
  install: string;
  /** Where the hook or plugin lives. */
  where: string;
  /** The wire format family, for grouping. */
  protocol: string;
  /** What is particular about this agent's format, in one sentence. */
  quirk: string;
  /** What the agent pipes to dcg for a shell call. `{cmd}` is replaced by the command. */
  request: (cmd: string) => string;
  /** How the agent starts dcg, after the binary path. */
  args?: string[];
  /** Environment the host sets for its hook process. */
  env?: Record<string, string>;
  /** When stdin is the raw command rather than JSON. */
  raw?: boolean;
}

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
  },
  {
    id: "codex",
    name: "Codex CLI",
    install: "dcg install",
    where: "~/.codex/hooks.json",
    protocol: "Codex hook JSON",
    quirk: "Codex rejects hook output with fields it does not know, so dcg sends only the documented ones.",
    request: (cmd) => json({ tool_name: "Bash", tool_input: { command: cmd }, turn_id: "turn_1" }),
  },
  {
    id: "gemini",
    name: "Gemini CLI",
    install: "dcg install",
    where: "~/.gemini/settings.json",
    protocol: "Gemini BeforeTool",
    quirk: "Gemini calls the hook before run_shell_command and reads a decision and reason.",
    request: (cmd) => json({ hook_event_name: "BeforeTool", tool_name: "run_shell_command", tool_input: { command: cmd } }),
  },
  {
    id: "copilot",
    name: "GitHub Copilot CLI",
    install: "dcg install",
    where: "~/.copilot/hooks/dcg.json",
    protocol: "Copilot hook JSON",
    quirk: "Copilot sends camelCase fields and reads a top-level permissionDecision.",
    request: (cmd) => json({ sessionId: "s1", timestamp: 1, cwd: "/work", toolName: "bash", toolArgs: { command: cmd } }),
  },
  {
    id: "vscode",
    name: "VS Code Copilot Chat",
    install: "dcg install",
    where: "~/.claude/settings.json",
    protocol: "Claude hook JSON",
    quirk: "VS Code loads Claude's settings file, so the Claude Code hook covers its runTerminalCommand tool too.",
    request: (cmd) => json({ hook_event_name: "PreToolUse", tool_name: "runTerminalCommand", tool_input: { command: cmd } }),
  },
  {
    id: "cursor",
    name: "Cursor",
    install: "dcg install",
    where: "~/.cursor/hooks.json",
    protocol: "Claude hook JSON",
    quirk: "Cursor runs Claude-style hooks for its Shell tool; a bridge blocks anything dcg could not answer.",
    request: (cmd) =>
      json({ hook_event_name: "PreToolUse", cursor_version: "2026.09.28", conversation_id: "c1", tool_name: "Shell", tool_input: { command: cmd } }),
  },
  {
    id: "hermes",
    name: "Hermes Agent",
    install: "dcg install",
    where: "~/.hermes/config.yaml",
    protocol: "Hermes block JSON",
    quirk: "Hermes ignores a hook's exit code, so the block has to be a JSON decision.",
    request: (cmd) => json({ hook_event_name: "pre_tool_call", tool_name: "terminal", tool_input: { command: cmd } }),
  },
  {
    id: "grok",
    name: "Grok",
    install: "dcg install --grok",
    where: "~/.grok/hooks/dcg.json",
    protocol: "Grok hook JSON",
    quirk: "Grok's camelCase envelope gets a decision of deny with a reason.",
    request: (cmd) => json({ hookEventName: "pre_tool_use", toolName: "run_terminal_cmd", toolInput: { command: cmd } }),
  },
  {
    id: "agy",
    name: "Antigravity CLI",
    install: "dcg install --agy",
    where: "~/.gemini/config/hooks.json",
    protocol: "Antigravity strict JSON",
    quirk: "Antigravity's parser accepts exactly a decision and a reason, nothing more.",
    request: (cmd) => json({ toolCall: { name: "run_command", args: { CommandLine: cmd } }, conversationId: "c1", stepIdx: 1 }),
  },
  {
    id: "crush",
    name: "Crush",
    install: "dcg install --crush",
    where: "~/.config/crush/crush.json",
    protocol: "Crush decision JSON",
    quirk: "An allow answer in Crush would skip your own permission prompt, so dcg answers only to deny.",
    request: (cmd) => json({ event: "PreToolUse", session_id: "s1", cwd: "/work", tool_name: "bash", tool_input: { command: cmd } }),
  },
  {
    id: "reasonix",
    name: "Reasonix",
    install: "dcg install --reasonix",
    where: "~/.reasonix/settings.json",
    protocol: "Exit status",
    quirk: "Reasonix reads only the exit status. dcg exits 2 and writes the reason to stderr.",
    request: (cmd) => json({ event: "PreToolUse", cwd: "/work", toolName: "bash", toolArgs: { command: cmd } }),
  },
  {
    id: "muse",
    name: "Muse Code",
    install: "dcg install --muse",
    where: "~/.config/muse/settings.json",
    protocol: "Codex hook JSON",
    quirk: "Muse clears the hook's environment, so the hook command passes --agent muse to identify itself.",
    request: (cmd) => json({ turn_id: "t1", tool_name: "shell", tool_input: { command: cmd } }),
    args: ["--agent", "muse"],
  },
  {
    id: "droid",
    name: "Factory Droid",
    install: "dcg install --droid",
    where: "~/.factory/settings.json",
    protocol: "Claude hook JSON",
    quirk: "Droid's shell tool is called Execute; dcg registers for exactly that name.",
    request: (cmd) =>
      json({ session_id: "s1", hook_event_name: "PreToolUse", tool_name: "Execute", tool_input: { command: cmd, timeout: 60 } }),
    args: ["--agent", "droid"],
  },
  {
    id: "posit",
    name: "Posit Assistant",
    install: "dcg install",
    where: "~/.posit/assistant/settings.json",
    protocol: "Claude hook JSON",
    quirk: "Posit matches tool names exactly and in lowercase, so the hook registers for bash and powershell.",
    request: (cmd) => json({ tool_name: "bash", tool_input: { command: cmd }, tool_use_id: "t1", permission_mode: "default" }),
    env: { PA_PROJECT_DIR: "/work" },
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
  },
  {
    id: "amp",
    name: "Amp",
    install: "dcg install --amp",
    where: "~/.config/amp/plugins/dcg-guard.js",
    protocol: "Plugin",
    quirk: "Amp runs tools without asking, so its plugin rejects the call and hands the agent dcg's reason.",
    request: (cmd) => json({ tool_name: "Bash", tool_input: { command: cmd }, dcg_explicit_verdict: true }),
    args: ["--agent", "amp"],
  },
  {
    id: "omp",
    name: "Oh My Pi",
    install: "dcg install --omp",
    where: "~/.omp/agent/extensions/dcg-guard.ts",
    protocol: "Plugin",
    quirk: "An extension sends the raw command to dcg's robot mode and blocks on deny, ask or no answer.",
    request: (cmd) => cmd,
    args: ["--robot", "test", "--stdin", "--agent", "omp", "--format", "json", "--dialect", "posix"],
    raw: true,
  },
];

/** The command every agent panel shows being blocked, and one it lets through. */
export const AGENT_DENY = "git reset --hard HEAD~3";
export const AGENT_ALLOW = "git status";
