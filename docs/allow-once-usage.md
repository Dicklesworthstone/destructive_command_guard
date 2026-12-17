# Allow-Once: Temporary Exception Flow

This guide explains how to use the allow-once feature to temporarily override dcg's blocking behavior for specific commands.

---

## Overview

When dcg blocks a command, it prints a 6-digit numeric code that can be used to temporarily allow that exact command. This provides an escape hatch for false positives without permanently weakening your security policy.

**Key properties:**
- Exceptions are scoped to the exact command + directory (project root in git repos, cwd otherwise)
- Exceptions expire after 24 hours
- By default an exception is single-use: it is consumed by the first command
  it allows (`--reusable` keeps it valid until expiry instead)
- All exceptions are logged for audit

---

## Example: Blocked Command Output

When dcg blocks a command, you'll see output like this:

```
ALLOW-24H CODE: [123456] | run: dcg allow-once 123456
Tip: dcg explain "git reset --hard HEAD"

╭─────────────────────── COMMAND BLOCKED ────────────────────────╮
│                                                                 │
│  🛑 BLOCKED: Destructive command detected                      │
│                                                                 │
│  Pack: core.git                                                 │
│  Rule: reset-hard                                               │
│                                                                 │
│  Reason: git reset --hard discards uncommitted changes          │
│          and can cause irreversible data loss                   │
│                                                                 │
│  Command: git reset --hard HEAD                                 │
│                                                                 │
╰─────────────────────────────────────────────────────────────────╯
```

The first line contains the allow-once code (`123456` in this example).

---

## Allowing a Blocked Command

Give the code and the original command to the person reviewing the denial.
In a separate terminal, the reviewer can inspect the pending request and then
confirm it:

```bash
dcg allow-once 123456 --dry-run
dcg allow-once 123456
```

This creates a temporary exception that:
- Allows the exact command that was blocked
- Is scoped to the project root (if in a git repo) or current directory (otherwise)
- Expires after 24 hours
- Is consumed by the first matching command (unless created with `--reusable`)

DCG requires an interactive confirmation for new grants, including permanent
allowlist additions. A code identifies the request to review. Piped input,
robot mode and detected agent sessions cannot grant approval. The reviewer
should check the command, directory, and lifetime shown at the prompt.
Automation can still preview, list, revoke, and clear exceptions.

DCG uses local terminal and agent signals. An agent with full control of the
reviewer's OS account can also control terminals or modify the grant stores.
Deployments that need independent authorization must isolate the approval
interface and protect policy and grant storage from the agent.

### Single-Use (Default) and Reusable Exceptions

An allow-once grant is consumed by the first command it allows. To keep it valid
for repeated runs of the same command until it expires:

```bash
dcg allow-once 123456 --reusable
```

A reusable grant is a bypass with a time window, so use it only when you really
need to repeat the command. `--single-use` is still accepted and matches the
default. Before #378 the default was reusable.

---

## Expiry and Scope

### Time Limit

All allow-once exceptions expire after **24 hours** from creation. This cannot be changed.

DCG checks this limit when reading stored grants and pending codes, as well as
when creating them. Records with an unsupported schema, malformed timestamps,
future creation time, non-positive lifetime, or lifetime longer than 24 hours
are rejected. A grant is expired at its expiration timestamp. Invalid records
are skipped without disabling valid neighboring grants and are removed during
store maintenance.

### Directory Scope

Exceptions are scoped based on whether the command was blocked inside a git repository:

- **project scope** (automatic in git repos): If the blocked command was inside a git repository, the exception applies anywhere within that repository (root and all subdirectories).
- **cwd scope** (outside git repos): If blocked outside a git repository, the exception only applies in the exact directory where the command was blocked.

The scope is automatically determined—you cannot override it. This ensures exceptions are appropriately scoped: broad enough to be useful within a project, but not so broad that they leak across unrelated directories.

Scope checks use the requested command's working directory, including a
directory supplied by the agent hook. Paths are resolved before comparison so
`..` components and symlinks cannot escape a scope. A project scope must name
an existing repository root, cannot cover a filesystem root, and does not
extend into a nested repository, submodule, or separate worktree. A missing,
relative, or unknown directory cannot authorize a grant or be replaced with
the directory where someone redeems the code.

### Exact Command Match

The exception only applies to the **exact command text** that was blocked. Even minor differences (extra spaces, different arguments) will not match.

---

## Redaction and Security

### Default Behavior

By default, dcg redacts potentially sensitive information from commands when displaying them. Recognised credential shapes (provider API keys, forge tokens, JWTs, `Authorization:` headers, `scheme://user:password@host` URLs, private-key headers, and `password=`/`secret=` assignments) are replaced with a bracketed placeholder, and quoted arguments longer than `max_argument_len` are truncated:

```bash
dcg allow-once list
# Shows: git clone https://[URL_CREDENTIALS]@github.com/...
```

This is a mitigation over known shapes, not a guarantee: a credential in an
unrecognised format still reaches the store. Use `redaction_mode = "full"` when
the command text itself must never be persisted.

### Viewing Raw Commands

To see the actual command text (useful for debugging), use `--show-raw`:

```bash
dcg allow-once list --show-raw
# Shows: git clone https://token@github.com/...
```

**Security note:** Only use `--show-raw` in trusted environments. The raw command may contain tokens, passwords, or other sensitive data.

---

## Precedence and Force Override

### Normal Allow-Once

A standard allow-once exception overrides pack-based denials but does **not** override explicit blocklist entries in your config file (`.dcg.toml` or `~/.config/dcg/config.toml`).

### Force Override

If you've explicitly blocked a command in your config and need to override it, use `--force`:

```bash
dcg allow-once 123456 --force
```

This requires additional confirmation because:
1. You explicitly added the block to your config
2. Overriding it may indicate a mistake or policy conflict
3. The action is logged for audit purposes

---

## Managing Exceptions

### List Active Exceptions

To see pending codes and active allow-once entries:

```bash
dcg allow-once list
```

Add `--show-raw` to see unredacted commands:

```bash
dcg allow-once list --show-raw
```

### Revoke an Exception

To revoke a pending code or active exception:

```bash
dcg allow-once revoke 123456
```

You can also revoke by full hash (useful when multiple codes collide):

```bash
dcg allow-once revoke 0123abcd...
```

### Clear All Exceptions

To clear expired entries:

```bash
dcg allow-once clear
```

To wipe all pending codes:

```bash
dcg allow-once clear --pending
```

To wipe all active allow-once entries:

```bash
dcg allow-once clear --allow-once
```

To wipe everything:

```bash
dcg allow-once clear --all
```

---

## Command Reference

### Basic Usage

```bash
dcg allow-once <CODE>              # Apply an allow-once code
dcg allow-once <CODE> --reusable   # Keep the exception until it expires
dcg allow-once <CODE> --force      # Override config blocklist
dcg allow-once <CODE> --dry-run    # Preview without applying
```

### Management Commands

```bash
dcg allow-once list                # List pending and active entries
dcg allow-once list --show-raw     # List with unredacted commands
dcg allow-once revoke <CODE>       # Revoke a specific exception
dcg allow-once clear               # Clear expired entries
dcg allow-once clear --all         # Wipe all entries
```

### Collision Handling

When multiple blocked commands share the same short code, you must disambiguate:

```bash
dcg allow-once 123456 --pick 1       # Select by index (1-based)
dcg allow-once 123456 --hash 0123... # Select by full hash
```

Without disambiguation, the CLI will show a list of matching entries to choose from.

### Additional Flags

| Flag | Description |
|------|-------------|
| `--yes`, `-y` | Skip confirmation for revoke and clear. Creating a grant always requires interactive confirmation. |
| `--json` | Output JSON for automation |
| `--show-raw` | Show unredacted command text |
| `--dry-run` | Preview without applying |
| `--single-use` | Consumed after first allow (the default) |
| `--reusable` | Stay valid until expiry instead of being consumed |
| `--force` | Override config blocklist |
| `--pick <N>` | Select by index when codes collide |
| `--hash <HASH>` | Select by full hash when codes collide |

---

## Logging and Audit

All allow-once actions are logged:

- **Pending code creation**: Logged when a command is blocked
- **Exception application**: Logged when `dcg allow-once` is run
- **Exception consumption**: Logged when a single-use exception is used
- **Exception expiry**: Logged when entries are pruned

Enable verbose logging for detailed audit trails:

```bash
DCG_VERBOSE=1 dcg allow-once 123456
```

Log files are stored in `~/.config/dcg/dcg.log` by default (configurable).

---

## Storage Locations

| File | Purpose | Written by |
|------|---------|------------|
| `~/.local/state/dcg/pending_exceptions.jsonl` | Pending codes from blocked commands | the hook |
| `~/.config/dcg/allow_once.jsonl` | Active allow-once entries | `dcg allow-once` (and the hook, when it may) |
| `~/.local/state/dcg/allow_once_consumed.jsonl` | Single-use grants redeemed by a hook that could not write `allow_once.jsonl` | the hook |

`~/.local/state/dcg/` is `$XDG_STATE_HOME/dcg/` when that is set, and
`%LOCALAPPDATA%\dcg\` on Windows: the directory that holds `history.db`.
Earlier releases kept pending codes in `~/.config/dcg/`; a code issued before
upgrading is not found afterwards, so re-run the blocked command for a fresh
one.

These can be overridden with environment variables:
- `DCG_PENDING_EXCEPTIONS_PATH`
- `DCG_ALLOW_ONCE_PATH`
- `DCG_ALLOW_ONCE_CONSUMED_PATH` (defaults beside `DCG_ALLOW_ONCE_PATH` when
  that is set, else to the state directory)

### Sandboxes that bind the config directory read-only

The hook writes only to the state directory. A sandbox can bind
`~/.config/dcg` read-only and the state directory writable: the hook still
records codes when it blocks a command, and still honors grants. It reads
`allow_once.jsonl` without writing it, and records each single-use grant it
redeems in `allow_once_consumed.jsonl`; every reader skips a grant recorded
there, and the next `dcg allow-once` run outside the sandbox drops it from
`allow_once.jsonl`. If the hook cannot write that record, it does not honor the
single-use grant. Inside such a sandbox the agent can neither create a grant nor
edit one. It can edit the consumption record, so within a single-use grant's
lifetime (at most 24 hours) it could make a redeemed grant usable again.

With `careful_company_running_windows.guardrails` enabled, the
`dcg-policy-self-weakening` rule also checks shell writes to the authorization
stores, including redirects and common filesystem-writing commands. Reads and
writes to unrelated files remain available.

These files are local authorization state, not an independent security boundary
against a process that can modify them. Record validation enforces the lifetime
and scope limits; it does not authenticate who approved a grant. The optional
short-code secret below does not sign stored grants, and a shell hook cannot
intercept writes made through a separate file-editing tool.

---

## Optional HMAC Hardening

Set `DCG_ALLOW_ONCE_SECRET` to harden short-code generation with HMAC-SHA256.
Newly generated codes then depend on the secret as well as the request metadata.
This does not authenticate records loaded from either authorization store.

Trade-offs:
- **Generation**: a party without the secret cannot recompute newly issued codes
  from the command, directory, and timestamp alone.
- **Rotation**: changing the secret changes future codes. Already stored pending
  codes and approved grants retain their own expiration and scope limits; secret
  rotation does not revoke them. Use `revoke` or `clear` to remove them.

Keep the secret stable when you need consistent code generation across hooks.

---

## Best Practices

1. **Reach for `--reusable` sparingly** - The default single-use grant covers a one-off operation; a reusable grant keeps the bypass open until it expires.

2. **Review before applying** - Use `dcg explain "<command>"` to understand why the command was blocked before allowing it.

3. **Use `--force` sparingly** - If you find yourself frequently needing `--force`, consider updating your config blocklist instead.

4. **Monitor logs** - Periodically review allow-once activity for security auditing.

5. **Clear old entries** - Run `dcg allow-once clear` periodically to remove expired entries.

---

## Troubleshooting

### "Code not found or expired"

The short code may have expired (24-hour limit) or been revoked. Re-run the blocked command to generate a new code.

### "Code matches multiple entries"

Use `--pick <N>` or `--hash <HASH>` to disambiguate:

```bash
dcg allow-once 123456 --pick 1
```

### "Cannot override config blocklist without --force"

The blocked command is in your config blocklist. Add `--force` if you're certain:

```bash
dcg allow-once 123456 --force
```

### Permissions Error

Ensure you have write access to `~/.config/dcg/`. The allow-once stores are user-scoped by default.
