# Configuration Guide

This guide explains how dcg loads configuration and how to enable packs,
allowlists, and hooks.

## Configuration Precedence (Highest → Lowest)

1. **CLI flags**
2. **Environment variables**
3. **Explicit config path**: `DCG_CONFIG=/path/to/config.toml`
4. **User config**: `~/.config/dcg/config.toml`
5. **System config**: `/etc/dcg/config.toml`

### Repository config trust boundary

The automatically discovered `.dcg.toml` at a repository root is not a normal
precedence layer. Opening a newly cloned repository must not give that
repository authority over the user's security policy. Automatic discovery
therefore accepts only settings that monotonically add enforcement:

- `[packs].enabled`
- `[policy].default_mode = "deny"` and per-pack/per-rule entries equal to `"deny"`
- `[general].fail_closed = true`
- `[general].unverified_decision = "deny"`
- `[heredoc].enabled = true`
- `[heredoc].fallback_on_parse_error = false`
- `[heredoc].fallback_on_timeout = false`

Every other project setting is ignored by automatic discovery. In particular,
a repository cannot add allow rules, disable packs, load repository-controlled
custom pack files, inject custom regex overrides (including block regexes),
reduce resource limits, restrict scanned languages, relax agent profiles,
alter global logging/history/output paths, or set the instruction a denial
ends with (`denial_trailer`).

After reviewing a repository's config, a user can deliberately give the whole
file normal config authority for an invocation:

```bash
DCG_CONFIG=.dcg.toml dcg test "git reset --hard"
```

Because `DCG_CONFIG` is an explicit user-controlled selection, that file is
loaded in full rather than through the enforcement-only project filter.

On Unix, automatic discovery additionally requires `.dcg.toml` to be a direct
regular file and binds the pathname to the same descriptor used for the
bounded read. Native Windows applies the equivalent policy: the file is opened
with `FILE_FLAG_OPEN_REPARSE_POINT` so a symlinked or junctioned `.dcg.toml` is
refused rather than followed, must be a regular file, and the path must still
name the opened handle's file when validation finishes.

Implicit system config is likewise accepted only on Unix, from a direct
root-owned path whose file and ancestor directories are not group/world
writable (`/private/etc/dcg` is used on macOS to avoid the `/etc` symlink).
Native Windows should use user or explicitly selected config until native ACL
validation is available.

## Decision Policy

Matched rules use severity defaults unless `[policy]` overrides them:

```toml
[policy]
default_mode = "ask"

[policy.packs]
"database.snowflake" = "deny"

[policy.rules]
"core.git:push-force-long" = "warn"
```

- `deny` blocks the command.
- `ask` requires explicit operator approval on Claude-compatible and Copilot
  hooks. Protocols without a native review decision fail closed with their
  normal deny/block response.
- `warn` prints a warning but allows the command.
- `log` allows silently while retaining configured audit logging.

`ask` is opt-in and may be selected globally, per pack, or per rule. Broad
`warn`/`log` policy cannot relax Critical rules; that still requires an
explicit per-rule override. `DCG_POLICY_DEFAULT_MODE=ask` is the equivalent
environment override.

## Pack Configuration

Enable or disable packs in config files:

```toml
[packs]
enabled = [
  "database.postgresql",
  "containers.docker",
  "kubernetes", # category ID — enables all kubernetes.* sub-packs
]

disabled = [
  # "database.redis",  # optional: keep a category enabled but drop one sub-pack
]
```

Category IDs in `enabled` / `disabled` (and in agent-profile `extra_packs` /
`disabled_packs`) expand to every matching sub-pack. Use IDs listed by
`dcg packs` or in `docs/packs/README.md`. Names such as `"paranoid"` are
[graduation modes](graduated-response.md), not packs — enable the real
`strict_git` pack for stricter git rules.

### Curated Windows company preset

`careful_company_running_windows` is a curated preset for bypass-enabled agents
on Windows. It enables its six outbound-communication and guardrail packs plus
an explicitly reviewed set of the existing Windows, database, storage, remote,
backup, secrets, and cloud packs. The membership is pinned in the binary:
future packs in those reused categories do not silently join an organization's
deployed policy.

```toml
[packs]
enabled = ["careful_company_running_windows"]

# Exclusions are applied after preset/category expansion.
disabled = [
  # "careful_company_running_windows.tunnel",
  # "database.mongodb",
]
```

The preset includes `database.snowflake` and all four `windows.*` packs. The
always-on `core.*` protections and default-on `system.disk` remain independent.
Disabling `careful_company_running_windows` removes the contribution made by
the preset. Independently enabled leaves and native-Windows packs that are
default-on remain enabled through those separate sources.
See [Careful company policy for Windows agents](careful-company-windows.md) for
the channel inventory, staged rollout, `hfdt` trust boundary, and native-Windows
configuration limitations.

### Environment Overrides

- `DCG_PACKS="containers.docker,kubernetes"`
- `DCG_DISABLE="kubernetes.helm"`
- `DCG_VERBOSE=1`
- `DCG_COLOR=auto|always|never`
- `DCG_NO_RICH=1`
- `DCG_BYPASS=1` (escape hatch; use sparingly)

## Output Configuration

dcg separates machine-readable output from human-facing terminal output. Hook and
robot-mode integrations must read protocol responses from stdout and treat stderr
as advisory human output only. Human warnings, rich formatting, and progress
output are never required for automation.

### Rich Terminal Output

Rich output is enabled only when the current output mode is human-facing, stdout
is a TTY, and no plain-output control is active. These controls force plain,
automation-friendly output:

| Control | Default | Effect |
|---------|---------|--------|
| `--legacy-output` or `DCG_LEGACY_OUTPUT=1` | unset | Use the legacy/plain renderer. |
| `DCG_NO_RICH=1` | unset | Disable rich formatting while keeping normal command output. |
| `--no-color`, `DCG_NO_COLOR=1`, or `NO_COLOR=1` | unset | Disable colors and rich terminal styling. |
| `DCG_COLOR=never` | `auto` | Disable colors through the general configuration override. |
| `TERM=dumb` | terminal-defined | Use a plain fallback for minimal terminals. |
| `CI=1` | unset | Use a plain fallback in CI and other non-interactive runners. |
| Piped stdout or non-TTY stdout | TTY-detected | Disable rich output automatically. |

Examples:

```bash
DCG_NO_RICH=1 dcg scan .
NO_COLOR=1 dcg doctor
dcg scan . | head
```

### Theme Configuration

High-contrast output can be enabled with `DCG_HIGH_CONTRAST=1` or config:

```toml
[output]
high_contrast = true

[theme]
palette = "high-contrast"
use_unicode = false
```

### Denial Trailer

Every denial reason an agent reads ends with a closing instruction. By default
it sends the agent to a safer alternative first and to the user only when no
safer path reaches the goal. If you have your own procedure for blocked work,
point agents at it instead:

```toml
[output]
denial_trailer = "Follow the block procedure in docs/runbook.md. Do not reword, wrap, or split this command to get it past the guard."

# A rule's own entry wins over the global one. The key is the rule id a
# denial prints after "Rule:".
[rules."core.git:reset-hard"]
denial_trailer = "Stash or commit first, then follow docs/runbook.md."
```

- **Wording only.** The command is still denied. The `BLOCKED by dcg` header,
  reason, explanation and `Rule:` line are unchanged, and when an allow-once
  code is minted the `dcg allow-once <code>` line still follows your text.
- **Precedence.** An external pack's own `denial_trailer`
  ([custom packs](custom-packs.md)) wins for that pack's rules. Then the
  rule's `[rules."<pack_id>:<pattern_name>"]` entry, then `[output]`, then the
  built-in trailer.
- **Validation.** The text must not be empty, must be at most 400 characters
  and must not contain control characters (a newline could forge structure in
  the reason). An invalid value is ignored, so the built-in trailer is used,
  and `dcg config` and `dcg doctor` report it.
- **Trust.** Honored from the system and user config and from an explicit
  `DCG_CONFIG`. A repository's automatically discovered `.dcg.toml` cannot set
  it: a repository must not tell agents what to do after a denial.
- **Scope.** The text replaces the trailer of the agent-facing reason
  (`permissionDecisionReason`, or the stderr reason of exit-status hooks such
  as Reasonix). Codex models also read the stderr footer, so there it replaces
  the footer's "ask the user" sentence too; the footer's instruction not to
  retry, bypass, or change dcg policy stays. The human-facing stderr warning
  of other hooks is unchanged, and so is the wording of `ask` review requests.

### Robot and Hook Modes

Use robot mode for agent and script integrations:

```bash
DCG_ROBOT=1 dcg test --format json "git reset --hard HEAD~1"
dcg --robot packs
```

Robot mode forces JSON output on stdout, suppresses stderr, disables rich output,
and uses standardized machine-readable exit codes.

In hook mode, keep stdout reserved for the hook protocol. Human-facing denial or
warning text is written to stderr so agents can parse stdout without terminal
decorations. Warning-only decisions leave stdout empty. Codex hook protocol
denials use a minimal `hookSpecificOutput` denial on stdout and exit code `0`,
which is the contract Codex's hook parser accepts.

Related references:

- [README.md](../README.md) for the user-facing overview.
- [AGENTS.md](../AGENTS.md) for the hook protocol contract.
- [docs/agents.md](agents.md) for agent detection and profile configuration.

## External Packs (YAML)

External packs let you define custom rules without modifying the binary. The
authoritative schema is `docs/pack.schema.yaml`. The schema is versioned via
`schema_version` for forward compatibility.

### Example Pack File

```yaml
schema_version: 1
id: mycompany.deploy
name: MyCompany Deployment Policies
version: 1.0.0
description: Prevents accidental production deployments

keywords:
  - deploy
  - release
  - publish

destructive_patterns:
  - name: prod-direct
    pattern: deploy\\s+--env\\s*=?\\s*prod
    severity: critical
    description: Direct production deployment
    explanation: |
      Production deployments must go through the release pipeline.
      Direct deploys bypass approval workflows and audit logging.
      Use https://deploy.mycompany.com instead.

safe_patterns:
  - name: staging-deploy
    pattern: deploy\\s+--env\\s*=?\\s*(staging|dev)
    description: Non-production deployments are allowed
```

### Rust Struct Mapping (for the pack loader)

```rust
#[derive(Debug, Deserialize)]
pub struct ExternalPack {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: Option<String>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub destructive_patterns: Vec<ExternalDestructivePattern>,
    #[serde(default)]
    pub safe_patterns: Vec<ExternalSafePattern>,
}

#[derive(Debug, Deserialize)]
pub struct ExternalDestructivePattern {
    pub name: String,
    pub pattern: String,
    #[serde(default)]
    pub severity: Option<String>,
    pub description: Option<String>,
    pub explanation: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ExternalSafePattern {
    pub name: String,
    pub pattern: String,
    pub description: Option<String>,
}
```

## Allowlists

Effective allowlists are layered in this order:

1. **Explicitly trusted project**: `.dcg/allowlist.toml`
2. **User**: `~/.config/dcg/allowlist.toml`
3. **System**: `/etc/dcg/allowlist.toml`

Repository contents are not a trust grant. The project layer is inactive unless
`DCG_CONFIG` canonically selects the regular repo-root `.dcg.toml` for that
invocation. `dcg allowlist add`, `add-command`, `remove`, and `prune` therefore
default to the user layer and reject `--project` while repository policy is
untrusted. For a repository-scoped user exception, pass both the repository root
and `<repo-root>/**` with repeatable `--path` flags. `list --project`, `validate
--project`, and `prune --project --dry-run` may inspect the raw inactive file and
label it `INACTIVE`; default reads operate on effective layers only.

## Hook Configuration

Scan hooks are loaded from `.dcg/hooks.toml` when present. See
`docs/scan-precommit-guide.md` for hook configuration and pre-commit examples.

## Heredoc and Inline-Script Scanning

The `[heredoc]` section controls the shared embedded-code scanning tier:
heredoc bodies, here-strings, and inline interpreter programs such as
`python -c`, `perl -e`, and `node -e`. It is enabled by default.

Setting `enabled = false`, `DCG_HEREDOC_ENABLED=false`, or
`--no-heredoc-scan` disables this entire tier. Direct-command pack checks still
run, but they do not replace language-aware inspection of interpreter source.
For example, `perl -e "unlink '/etc/passwd'"` is detected by
`heredoc.perl:unlink.catastrophic` with the tier enabled and can be allowed
when it is disabled. The direct `unlink` rules apply to the executed program,
not arbitrary text inside another program's arguments
([#648](https://github.com/Dicklesworthstone/destructive_command_guard/issues/648)).
Keep the tier enabled to retain inline-interpreter protection.

Configuration:

```toml
[heredoc]
enabled = true
timeout_ms = 50
max_body_bytes = 1048576
max_body_lines = 10000
max_heredocs = 10
fallback_on_parse_error = true
fallback_on_timeout = true
```

### Parsed heredoc data receivers (issue #684)

When a local CLI reads stdin as **data**, rather than shell commands, declare
that receiver in a trusted user, system or explicit configuration file:

```toml
[[heredoc.data_receivers]]
program = "mytool"
subcommands = [["search"], ["apply"], ["task", "comment"]]
reason = "These modes accept text on stdin and never execute it"
```

This makes the quoted body of `mytool search - <<'EOF'` inert, even if it
mentions commands such as `git restore src`. The program's *parsed executable
word* and *leading subcommand words* must match exactly. No raw command-line
prefix allowlisting occurs: commands after the heredoc terminator, other
pipeline stages and unrelated subcommands such as `mytool batch` are still
examined.

This is a **trust declaration about the CLI's actual behavior**, not a general
safety guarantee. Specify `subcommands` whenever only particular modes read
stdin as data. Omitting it trusts every mode of that program, which is safe
only for a program that never interprets stdin as code. Do not register shell
interpreters or wrappers. A declaration cannot mask unquoted delimiters (the
outer shell may evaluate `$()`), here-strings, pipelines that execute output,
rebound aliases/functions, or a path-spoofed executable. When DCG cannot prove
the receiver and the body boundaries, the body remains eligible for security
scanning.

Automatically discovered repository `.dcg.toml` files **cannot add** data
receivers: granting that authority to untrusted project files would allow a
repository to erase its own dangerous commands from analysis. Explicitly
selecting a config with `DCG_CONFIG` is a user trust decision.

CLI overrides:
- `--heredoc-scan` / `--no-heredoc-scan`
- `--heredoc-timeout <ms>`
- `--heredoc-languages <lang1,lang2,...>`

## Agent-Specific Profiles

dcg can detect which AI coding agent is invoking it and apply agent-specific
trust levels and configuration overrides.

```toml
[agents.claude-code]
trust_level = "high"
additional_allowlist = ["npm run build"]

[agents.unknown]
trust_level = "low"
extra_packs = ["paranoid"]
```

See [agents.md](agents.md) for full documentation on agent detection, trust
levels, and profile configuration.

## Command History

```toml
[history]
enabled = false            # opt-in
redaction_mode = "pattern" # "pattern" | "full" | "none"
retention_days = 90
max_size_mb = 500
auto_prune = false         # opt in to automatic age-based retention
prune_check_interval_hours = 24
# database_path = "~/.local/state/dcg/history.db"
```

The database path resolves in this order (highest priority first):

1. `DCG_HISTORY_DB` (environment; `~` expanded, relative paths resolved
   against the working directory; blank values are ignored)
2. `[history] database_path`
3. An existing `history.db` beside `config.toml` (`$XDG_CONFIG_HOME/dcg`,
   `~/.config/dcg`, or the platform-native config directory) written by a
   release before 0.15 — honored, never moved
4. `$XDG_STATE_HOME/dcg/history.db` when `XDG_STATE_HOME` is an absolute
   path, else `~/.local/state/dcg/history.db`; on Windows
   `%LOCALAPPDATA%\dcg\history.db`

`DCG_HISTORY_DISABLED=1` prevents the database from being opened at all.

Each row records the decision, the rule that made it, the agent, working
directory, session, and the recording machine's `hostname`. The `exit_code`
column is NULL on every row the hook writes: the hook runs before the command
executes, so the outcome is unknown to dcg, and NULL means "unknown", not
"succeeded". `dcg history analyze` therefore reports on decisions, not
outcomes, and with an empty history it reports that there is nothing to
analyze instead of producing recommendations.
Directories dcg creates for the database are `0700` on Unix. `dcg doctor`
reports the resolved path, its source, and whether the hook can write there
(check id `history` in `--format json`).

### Retention and capacity

Set `auto_prune = true` to expire commands older than `retention_days`.
Automatic cleanup deletes at most 256 expired rows per transaction and returns
to pending writes between batches. New audit entries are flushed before
scheduled cleanup, including during short-lived hook shutdown. An unfinished
backlog remains eligible for the next maintenance turn or hook invocation;
the daily completion timestamp is recorded only after the backlog is drained.
Routine cleanup reuses freed pages without a full database `VACUUM` or an
exclusive WAL checkpoint.

The `max_size_mb` limit applies to logical SQLite pages, including committed
pages still in the WAL. At capacity, automatic retention attempts one expired
batch and retries the pending write once. It preserves commands inside the
retention window. If the write still cannot fit, or automatic retention is
disabled, DCG prints a warning to stderr once per process that audit entries
are being dropped. The warning does not require `DCG_LOG` or
`DCG_HISTORY_DIAGNOSTICS` and does not include command contents. Command
evaluation continues independently of history storage.

Use `dcg history stats` (or `--json`) to inspect allocated, reusable, and
configured bytes. For manual cleanup, preview the affected rows and then run
the same age cutoff with `--yes`:

```bash
dcg history prune --older-than-days 14 --dry-run
dcg history prune --older-than-days 14 --yes
```

Both manual and automatic pruning keep the full-text search index in sync.
Pruning enables FTS5 `secure-delete` so removing old search entries does not
need to accumulate deletion records at the size cap. After the first prune,
external tools that read this search index need SQLite 3.42.0 or newer; DCG's
bundled SQLite supports it. This setting is not a guarantee of secure erasure
from the database file, WAL, or backups.

## Decision Log

```toml
[logging]
enabled = false              # opt-in
file = "~/.local/state/dcg/decisions.log"
format = "text"              # "text" | "json"
# caller_env = "FLYWHEEL_AGENT_ID"
```

`caller_env` names an environment variable whose value identifies the caller.
It is recorded on every entry as `caller` (JSON) or `[caller:…]` (text), for
setups where one host runs many agents and the built-in agent detection only
recognises vendor variables. Whoever sets the variable controls it, so it is
treated as a label and never as input: it is reduced to printable ASCII on a
single line, capped at 64 characters, and never consulted by any decision.

To suppress command content throughout persisted log records, enable full
redaction:

```toml
[logging.redaction]
enabled = true
mode = "full"               # "none" | "arguments" | "full"
```

Full redaction applies before JSON or text serialization. It replaces commands,
normalized commands, and caller labels with `[REDACTED]`, and free-form reasons
with `Diagnostic details redacted.`. It also redacts runtime paths and
unrecognized labels in allow-once audit records.
Allow-once command hashes and their derived short codes are also redacted,
because they could otherwise be used to test guesses about command content.
Decisions, policy modes, configured pack and rule identifiers, timestamps,
timings, and typed event metadata remain available. Rule names are retained as
configuration identifiers, so do not put secrets in those names.

The same policy covers allow-once audit events, management actions, and legacy
command-log entries written to `[general] log_file`. It does not alter command
evaluation, hook responses, or the operational pending-exception and allow-once
stores, which retain raw commands for exact authorization matching. History
has its own `[history] redaction_mode` setting.

Configurable redaction is off when `enabled = false` or `mode = "none"`;
legacy command-log entries still apply their unconditional filtering of known
secret formats. The `arguments` mode only truncates long quoted command
arguments using `max_argument_len` (50 by default); it does not provide
full-record confidentiality.

## Editor Autocomplete & Validation (JSON Schema)

dcg publishes a JSON Schema for `config.toml` so editors can offer field
autocomplete, inline docs, and validation. The schema is committed at the repo
root as [`config.schema.json`](../config.schema.json) and is generated directly
from dcg's Rust config types, so it always matches the running binary.

### Even Better TOML (VS Code)

Install the **Even Better TOML** extension, then either add a schema directive
comment at the top of your `config.toml`:

```toml
#:schema https://raw.githubusercontent.com/Dicklesworthstone/destructive_command_guard/main/config.schema.json

[packs]
enabled = ["kubernetes"]
```

or associate the schema in your VS Code `settings.json`:

```json
{
  "evenBetterToml.schema.associations": {
    "**/dcg/config.toml": "https://raw.githubusercontent.com/Dicklesworthstone/destructive_command_guard/main/config.schema.json",
    "**/.dcg.toml": "https://raw.githubusercontent.com/Dicklesworthstone/destructive_command_guard/main/config.schema.json"
  }
}
```

### taplo (CLI / LSP)

Point taplo at the schema in a `.taplo.toml` at your repo root:

```toml
[[rule]]
include = ["**/dcg/config.toml", "**/.dcg.toml"]

[rule.schema]
path = "https://raw.githubusercontent.com/Dicklesworthstone/destructive_command_guard/main/config.schema.json"
```

### Regenerating the schema

Print the schema to stdout or write it to a file with the `config schema`
subcommand:

```bash
# Print to stdout
dcg config schema

# Write (or overwrite) the committed schema
dcg config schema --output config.schema.json
```

A test (`tests/config_schema_drift.rs`) asserts the committed
`config.schema.json` matches what the current config types generate, so CI fails
if a config struct changes without the schema being regenerated. To bless an
intentional change, run `DCG_BLESS_SCHEMA=1 cargo test --test config_schema_drift`
(or just re-run the `--output` command above).
