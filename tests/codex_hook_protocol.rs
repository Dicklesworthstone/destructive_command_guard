//! Subprocess integration tests for Codex CLI hook protocol.
//!
//! Verifies that the real dcg binary, spawned as a child process, correctly
//! handles current Codex payloads (exit 0 + minimal stdout JSON deny) and
//! Claude Code payloads (exit 0 + extended stdout JSON deny).
//!
//! Each test is hermetic: isolated HOME, isolated TMPDIR, no shared state.
//! Safe for parallel execution via `cargo nextest`.

#![allow(clippy::doc_markdown, clippy::uninlined_format_args)]

#[path = "common/approval_terminal.rs"]
mod approval_terminal;

use std::fmt;
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Semantic protocol tests must not accidentally become deadline tests when
/// the host is busy or the full integration suite runs in parallel. Tests that
/// exercise the production deadline pass their own explicit value instead — see
/// `codex_hook_deadline_exhaustion_is_indeterminate`, which uses 200ms — so
/// raising this constant cannot weaken the deadline coverage.
///
/// 5000ms was not enough. These tests spawn the real binary, which costs ~50ms
/// unloaded; but on a many-core CI or developer host running all 114 test
/// binaries in parallel, one spawn can lose two orders of magnitude to
/// contention. When it does, evaluation hits the hook deadline and dcg returns
/// its bounded fallback — still a DENY, so the guard behaves correctly, but a
/// deny with no rule attribution. The assertions here check *which* rule fired,
/// so they failed intermittently while the product was working exactly as
/// designed. Observed twice in one session, on different tests, with the
/// pre-change binary measuring identical latency.
const SEMANTIC_TEST_TIMEOUT_MS: &str = "30000";

// ---------------------------------------------------------------------------
// HookOutcome — typed subprocess result with postmortem diagnostics
// ---------------------------------------------------------------------------

/// Result of spawning dcg as a subprocess.
pub struct HookOutcome {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_code: i32,
    /// The JSON bytes piped to stdin (for diagnostics).
    pub stdin_sent: Vec<u8>,
    /// Hermetic HOME used for this invocation.
    pub home_dir: PathBuf,
}

impl HookOutcome {
    pub fn stdout_str(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub fn stderr_str(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    pub fn stderr_contains(&self, needle: &str) -> bool {
        self.stderr_str().contains(needle)
    }

    /// Codex block shape: exit 0, a minimal documented JSON deny, and stderr.
    pub fn is_codex_block_shape(&self) -> bool {
        if self.exit_code != 0 || self.stdout.is_empty() || self.stderr.is_empty() {
            return false;
        }

        let Ok(json) = serde_json::from_slice::<serde_json::Value>(&self.stdout) else {
            return false;
        };
        let Some(root) = json.as_object() else {
            return false;
        };
        let Some(specific) = root
            .get("hookSpecificOutput")
            .and_then(serde_json::Value::as_object)
        else {
            return false;
        };

        root.len() == 1
            && specific.len() == 3
            && specific
                .get("hookEventName")
                .and_then(serde_json::Value::as_str)
                == Some("PreToolUse")
            && specific
                .get("permissionDecision")
                .and_then(serde_json::Value::as_str)
                == Some("deny")
            && specific
                .get("permissionDecisionReason")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|reason| !reason.is_empty())
    }

    /// Claude block shape: exit 0, stdout contains hookSpecificOutput JSON.
    pub fn is_claude_block_shape(&self) -> bool {
        self.exit_code == 0
            && !self.stdout.is_empty()
            && self.stdout_str().contains("hookSpecificOutput")
    }

    /// Allow shape: exit 0, empty (or whitespace-only) stdout.
    pub fn is_allow_shape(&self) -> bool {
        self.exit_code == 0 && self.stdout_str().trim().is_empty()
    }

    /// Parse stdout as JSON (panics with diagnostics if not valid JSON).
    pub fn stdout_json(&self) -> serde_json::Value {
        let s = self.stdout_str();
        serde_json::from_str(s.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\n{self}"))
    }
}

impl fmt::Display for HookOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "--- HookOutcome postmortem ---")?;
        writeln!(f, "exit_code: {}", self.exit_code)?;
        writeln!(f, "home_dir: {}", self.home_dir.display())?;
        writeln!(f, "stdin ({} bytes):", self.stdin_sent.len())?;
        writeln!(f, "  {}", String::from_utf8_lossy(&self.stdin_sent))?;
        writeln!(f, "stdout ({} bytes):", self.stdout.len())?;
        writeln!(f, "  UTF-8: {}", String::from_utf8_lossy(&self.stdout))?;
        if self.stdout.len() <= 256 {
            write!(f, "  hex: ")?;
            for b in &self.stdout {
                write!(f, "{b:02x} ")?;
            }
            writeln!(f)?;
        }
        writeln!(f, "stderr ({} bytes):", self.stderr.len())?;
        writeln!(f, "  {}", String::from_utf8_lossy(&self.stderr))?;
        write!(f, "--- end postmortem ---")
    }
}

impl fmt::Debug for HookOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

// ---------------------------------------------------------------------------
// Binary discovery
// ---------------------------------------------------------------------------

/// Path to the exact dcg binary Cargo built for this integration test.
fn dcg_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dcg"))
}

// ---------------------------------------------------------------------------
// Payload builders
// ---------------------------------------------------------------------------

/// Build a complete Codex 0.125.0+ stdin payload.
///
/// Includes ALL fields a real Codex client sends (session_id, turn_id,
/// transcript_path, cwd, hook_event_name, model, permission_mode,
/// tool_name, tool_input, tool_use_id) so tests mirror production payloads.
fn build_codex_payload(command: &str) -> String {
    let escaped = command.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        r#"{{
  "session_id": "019dd11d-b795-7261-a9cb-9b85a5dad632",
  "turn_id": "turn-test-1",
  "transcript_path": null,
  "cwd": "/tmp/test-workdir",
  "hook_event_name": "PreToolUse",
  "model": "gpt-5.5",
  "permission_mode": "bypassPermissions",
  "tool_name": "Bash",
  "tool_input": {{ "command": "{escaped}" }},
  "tool_use_id": "call_test_abc123"
}}"#
    )
}

/// Build a complete Claude Code stdin payload (per code.claude.com/docs/en/hooks).
///
/// Does NOT include turn_id — that's the Codex disambiguator.
fn build_claude_payload(command: &str) -> String {
    let escaped = command.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        r#"{{
  "session_id": "sess-claude-test",
  "transcript_path": "/tmp/claude/transcript.jsonl",
  "cwd": "/tmp/test-workdir",
  "permission_mode": "default",
  "hook_event_name": "PreToolUse",
  "tool_name": "Bash",
  "tool_input": {{ "command": "{escaped}" }},
  "tool_use_id": "toolu_01TEST"
}}"#
    )
}

/// Point a payload's `cwd` at a directory that exists.
///
/// Allow-once codes and pending records are scoped to the payload `cwd`, and
/// dcg fails closed (a deny with no code and no record) when that `cwd` is not
/// a real directory (#387). Tests of the allow-once flow therefore cannot use
/// the builders' fixed `/tmp/test-workdir`, which exists only by accident.
fn with_payload_cwd(payload: &str, cwd: &std::path::Path) -> String {
    let mut payload: serde_json::Value = serde_json::from_str(payload).expect("hook payload");
    payload["cwd"] = serde_json::json!(cwd);
    payload.to_string()
}

/// Build a complete Gemini CLI `BeforeTool` payload for `run_shell_command`.
fn build_gemini_payload(command: &str) -> String {
    let escaped = command.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        r#"{{
  "session_id": "gemini-test-session",
  "transcript_path": "/tmp/gemini/transcript.json",
  "cwd": "/tmp/test-workdir",
  "hook_event_name": "BeforeTool",
  "timestamp": "2026-05-01T00:00:00Z",
  "tool_name": "run_shell_command",
  "tool_input": {{ "command": "{escaped}" }}
}}"#
    )
}

// ---------------------------------------------------------------------------
// Hermetic subprocess runner
//
// IMPORTANT: Every spawn uses env_clear() + a minimal PATH + an isolated
// per-test HOME and TMPDIR. This prevents cross-contamination when cargo
// nextest runs tests in parallel — without per-test HOME, concurrent tests
// would race on history sqlite, pending-exception files, and allowlists.
// ---------------------------------------------------------------------------

/// Create an isolated HOME directory for one test invocation.
fn make_hermetic_home() -> tempfile::TempDir {
    tempfile::tempdir().expect("failed to create hermetic HOME tempdir")
}

/// Spawn dcg with raw JSON bytes and optional env overrides.
///
/// This is the lowest-level helper — all other `run_*` functions delegate here.
pub fn run_hook_raw(json_bytes: &[u8], extra_env: &[(&str, &str)]) -> HookOutcome {
    let home = make_hermetic_home();
    let home_path = home.path().to_path_buf();
    let tmp_path = home.path().join("tmp");
    std::fs::create_dir_all(&tmp_path).ok();

    let system_path = std::env::var("PATH").unwrap_or_default();

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", &system_path)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("TMPDIR", &tmp_path)
        .env("TEMP", &tmp_path)
        .env("TMP", &tmp_path)
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .env("DCG_HEREDOC_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        // The third budget. Raising the other two left the AST matcher on its
        // 20ms release constant, which no environment could reach, so a
        // descheduled worker still lost the rule id (#438).
        .env("DCG_AST_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().expect("failed to spawn dcg process");

    {
        let stdin = child.stdin.as_mut().expect("failed to get stdin");
        if let Err(err) = stdin.write_all(json_bytes) {
            assert_eq!(
                err.kind(),
                ErrorKind::BrokenPipe,
                "failed to write to stdin: {err}"
            );
        }
    }

    let output = child.wait_with_output().expect("failed to wait for dcg");

    // Keep tempdir if DCG_TEST_KEEP_TEMPDIRS is set (for postmortem).
    let keep = std::env::var_os("DCG_TEST_KEEP_TEMPDIRS").is_some();
    if keep {
        eprintln!("  [keep-tempdirs] hermetic HOME: {}", home.path().display());
        // Leak the TempDir so it isn't cleaned up.
        let _ = home.keep();
    }

    HookOutcome {
        stdout: output.stdout,
        stderr: output.stderr,
        exit_code: output.status.code().unwrap_or(-1),
        stdin_sent: json_bytes.to_vec(),
        home_dir: home_path,
    }
}

/// Spawn dcg with a hermetic config file in place.
pub fn run_hook_raw_with_config(
    json_bytes: &[u8],
    config_toml: &str,
    extra_env: &[(&str, &str)],
) -> HookOutcome {
    let home = make_hermetic_home();
    let home_path = home.path().to_path_buf();
    let tmp_path = home.path().join("tmp");
    let config_dir = home.path().join(".config/dcg");
    std::fs::create_dir_all(&tmp_path).ok();
    std::fs::create_dir_all(&config_dir).expect("failed to create config dir");
    std::fs::write(config_dir.join("config.toml"), config_toml).expect("failed to write config");

    let system_path = std::env::var("PATH").unwrap_or_default();

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", &system_path)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("TMPDIR", &tmp_path)
        .env("TEMP", &tmp_path)
        .env("TMP", &tmp_path)
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .env("DCG_HEREDOC_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        // The third budget. Raising the other two left the AST matcher on its
        // 20ms release constant, which no environment could reach, so a
        // descheduled worker still lost the rule id (#438).
        .env("DCG_AST_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().expect("failed to spawn dcg process");

    {
        let stdin = child.stdin.as_mut().expect("failed to get stdin");
        if let Err(err) = stdin.write_all(json_bytes) {
            assert_eq!(
                err.kind(),
                ErrorKind::BrokenPipe,
                "failed to write to stdin: {err}"
            );
        }
    }

    let output = child.wait_with_output().expect("failed to wait for dcg");

    HookOutcome {
        stdout: output.stdout,
        stderr: output.stderr,
        exit_code: output.status.code().unwrap_or(-1),
        stdin_sent: json_bytes.to_vec(),
        home_dir: home_path,
    }
}

/// Run dcg with a Codex 0.125.0+ payload for the given command.
pub fn run_codex_hook(command: &str) -> HookOutcome {
    run_codex_hook_with_env(
        command,
        &[("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)],
        &[],
    )
}

/// Run dcg with a Codex payload, additional env vars, and env removals.
pub fn run_codex_hook_with_env(
    command: &str,
    extra_env: &[(&str, &str)],
    _remove_env: &[&str],
) -> HookOutcome {
    let payload = build_codex_payload(command);
    run_hook_raw(payload.as_bytes(), extra_env)
}

/// Run dcg with a Claude Code payload for the given command.
pub fn run_claude_hook(command: &str) -> HookOutcome {
    run_claude_hook_with_env(
        command,
        &[("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)],
        &[],
    )
}

/// Run dcg with a Claude Code payload, additional env vars, and env removals.
pub fn run_claude_hook_with_env(
    command: &str,
    extra_env: &[(&str, &str)],
    _remove_env: &[&str],
) -> HookOutcome {
    let payload = build_claude_payload(command);
    run_hook_raw(payload.as_bytes(), extra_env)
}

// ---------------------------------------------------------------------------
// Smoke tests — validate the scaffold helpers work before leaf tests depend
// on them.
// ---------------------------------------------------------------------------

#[test]
fn smoke_codex_safe_command_allowed() {
    let outcome = run_codex_hook("git status");
    assert!(
        outcome.is_allow_shape(),
        "safe command via Codex should be allowed (exit 0, empty stdout)\n{outcome}"
    );
}

#[test]
fn smoke_claude_safe_command_allowed() {
    let outcome = run_claude_hook("git status");
    assert!(
        outcome.is_allow_shape(),
        "safe command via Claude should be allowed (exit 0, empty stdout)\n{outcome}"
    );
}

#[test]
fn smoke_codex_destructive_command_blocked() {
    let outcome = run_codex_hook("git reset --hard HEAD~1");
    assert!(
        outcome.is_codex_block_shape(),
        "destructive command via Codex should produce exit 0 + minimal deny JSON + non-empty stderr\n{outcome}"
    );
}

/// Regression for #213: late filesystem rules used to exceed the default
/// 200 ms hook budget on a cold one-shot process and then disappear as an
/// empty-stdout allow. A completed rule denial and a conservative deadline
/// denial are both valid outcomes; silence is never valid for these commands.
#[test]
fn cold_deadline_never_silently_allows_late_filesystem_rules() {
    for command in [
        "unlink /etc/passwd",
        "truncate -s 0 /etc/passwd",
        "shred -u /etc/passwd",
        "tar --remove-files -cf out.tar /etc",
        "dd if=/dev/zero of=/etc/passwd",
        "echo x > /etc/passwd",
    ] {
        let outcome = run_codex_hook_with_env(command, &[("DCG_HOOK_TIMEOUT_MS", "200")], &[]);
        assert!(
            outcome.is_codex_block_shape(),
            "cold default-budget evaluation must deny or report indeterminate, never silently allow {command:?}\n{outcome}"
        );
        assert!(
            !outcome.is_allow_shape(),
            "deadline exhaustion must not be encoded as allow for {command:?}\n{outcome}"
        );
    }
}

#[test]
fn smoke_claude_destructive_command_blocked() {
    let outcome = run_claude_hook("git reset --hard HEAD~1");
    assert!(
        outcome.is_claude_block_shape(),
        "destructive command via Claude should produce exit 0 + hookSpecificOutput JSON\n{outcome}"
    );
}

/// The native Bash hook keeps the caller's POSIX quoting. Pack-only tests did
/// not catch the path where raw quoted argv0 skipped both unlink rules (#550).
#[test]
fn claude_hook_quoted_unlink_keeps_destructive_commands_blocked_issue_550() {
    for command in [
        "'unlink' /home/user/notes.txt",
        "\"unlink\" /etc/passwd",
        "u'n'l'i'n'k' /etc/passwd",
        "'/usr/bin/unlink' /etc/passwd",
        "sudo 'unlink' /etc/passwd",
        "'unlink' /tmp/scratch; 'unlink' /etc/passwd",
    ] {
        let outcome = run_claude_hook(command);
        assert!(
            outcome.is_claude_block_shape(),
            "quoted unlink must deny {command:?}\n{outcome}"
        );
        let json = outcome.stdout_json();
        assert_eq!(
            json["hookSpecificOutput"]["permissionDecision"], "deny",
            "{command:?}\n{outcome}"
        );
        assert_eq!(
            json["hookSpecificOutput"]["ruleId"], "core.filesystem:unlink-root-home",
            "the unlink rule must run, not merely exhaust the budget: {command:?}\n{outcome}"
        );
    }
}

#[test]
fn claude_hook_quoted_unlink_keeps_data_and_literal_temp_exceptions_issue_550() {
    for command in [
        "ob sync-unlink --path /home/user/vault",
        "foo --unlink /tmp/x",
        "cat unlink /tmp/x",
        "'unlink' /tmp/scratch",
        "u'n'l'i'n'k' -- /var/tmp/cache",
        "'unlink' '/tmp/file with spaces'",
        "'unlink' --help",
    ] {
        let outcome = run_claude_hook(command);
        assert!(
            outcome.is_allow_shape(),
            "data or a literal temp/help unlink must remain allowed: {command:?}\n{outcome}"
        );
    }
}

/// Regression for #125 (part b, dcg-side): on Windows, Codex executes shell
/// commands by wrapping them as `powershell.exe -Command '<inner>'`. When that
/// wrapped form reaches dcg as the hook command, dcg must descend into the
/// `-Command` body and block a destructive inner command. Before this fix dcg
/// only unwrapped `sh -c`/`bash -c`, so PowerShell-wrapped destructive commands
/// slipped through as ALLOW. This does NOT address whether Codex on Windows
/// fires the hook at all (that is the Codex matcher question, which needs a
/// Windows box to verify) — it closes the dcg-side detection gap so that
/// whenever the wrapped command IS surfaced to dcg, the inner command is caught.
#[test]
fn codex_powershell_wrapped_destructive_command_blocked() {
    // Single-quoted body (the shape Codex emits on Windows).
    let outcome = run_codex_hook("powershell.exe -Command 'git reset --hard HEAD~1'");
    assert!(
        outcome.is_codex_block_shape(),
        "PowerShell-wrapped destructive command via Codex must produce a minimal deny JSON\n{outcome}"
    );

    // Quoted full-path host (the literal Codex Windows command_execution shape).
    let full_path = "\"C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -Command 'git reset --hard HEAD~1'";
    let outcome_fp = run_codex_hook(full_path);
    assert!(
        outcome_fp.is_codex_block_shape(),
        "quoted-full-path PowerShell-wrapped destructive command via Codex must be blocked\n{outcome_fp}"
    );

    // pwsh with the `-c` abbreviation of `-Command`.
    let outcome_pwsh = run_codex_hook("pwsh -c 'git reset --hard HEAD~1'");
    assert!(
        outcome_pwsh.is_codex_block_shape(),
        "pwsh -c wrapped destructive command via Codex must be blocked\n{outcome_pwsh}"
    );
}

/// A safe command wrapped in PowerShell must still be ALLOWED (no
/// over-blocking from the new PowerShell descent).
#[test]
fn codex_powershell_wrapped_safe_command_allowed() {
    let outcome = run_codex_hook("powershell.exe -Command 'git status'");
    assert!(
        outcome.is_allow_shape(),
        "safe PowerShell-wrapped command via Codex must be allowed (exit 0, empty stdout)\n{outcome}"
    );
}

#[test]
fn copilot_tool_args_without_tool_name_blocks_destructive_command() {
    let payload = serde_json::json!({
        "event": "pre-tool-use",
        "toolArgs": serde_json::json!({ "command": "git reset --hard" }).to_string(),
    })
    .to_string();

    let outcome = run_hook_raw(payload.as_bytes(), &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "Copilot deny should exit 0 with JSON on stdout\n{outcome}"
    );
    assert!(
        !outcome.stdout.is_empty(),
        "Copilot deny must produce stdout JSON\n{outcome}"
    );

    let json = outcome.stdout_json();
    assert_eq!(json["permissionDecision"], "deny", "{outcome}");
    assert_eq!(json.as_object().map(serde_json::Map::len), Some(2));
    assert!(json.get("ruleId").is_none(), "{outcome}");
    assert!(json.get("continue").is_none(), "{outcome}");
    assert!(
        json["permissionDecisionReason"]
            .as_str()
            .is_some_and(|reason| reason.contains("core.git:reset-hard")),
        "{outcome}"
    );
}

#[test]
fn copilot_powershell_tool_args_blocks_destructive_command() {
    let payload = serde_json::json!({
        "event": "pre-tool-use",
        "toolName": "powershell",
        "toolArgs": {
            "command": "git reset --hard"
        },
    })
    .to_string();

    let outcome = run_hook_raw(payload.as_bytes(), &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "Copilot PowerShell deny should exit 0 with JSON on stdout\n{outcome}"
    );
    assert!(
        !outcome.stdout.is_empty(),
        "Copilot PowerShell deny must produce stdout JSON\n{outcome}"
    );

    let json = outcome.stdout_json();
    assert_eq!(json["permissionDecision"], "deny", "{outcome}");
    assert_eq!(json.as_object().map(serde_json::Map::len), Some(2));
    assert!(json.get("ruleId").is_none(), "{outcome}");
    assert!(json.get("continue").is_none(), "{outcome}");
}

#[test]
fn explicit_powershell_tool_decodes_backticks_only_in_shell_syntax() {
    let destructive = serde_json::json!({
        "turn_id": "turn-powershell-dialect",
        "hook_event_name": "PreToolUse",
        "tool_name": "PowerShell",
        "tool_input": { "command": "g`it branch -`d feature" },
    })
    .to_string();
    let blocked = run_hook_raw(
        destructive.as_bytes(),
        &[("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)],
    );
    assert!(
        blocked.is_codex_block_shape(),
        "PowerShell syntax escapes must not hide git branch -d\n{blocked}"
    );

    let option_operand = serde_json::json!({
        "turn_id": "turn-powershell-dialect-safe",
        "hook_event_name": "PreToolUse",
        "tool_name": "pwsh",
        "tool_input": { "command": "g`it branch --format -`d" },
    })
    .to_string();
    let allowed = run_hook_raw(
        option_operand.as_bytes(),
        &[("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)],
    );
    assert!(
        allowed.is_allow_shape(),
        "a decoded -d consumed as --format data must remain allowed\n{allowed}"
    );
}

#[test]
fn explicit_cmd_tool_decodes_carets_only_in_shell_syntax() {
    let destructive = serde_json::json!({
        "turn_id": "turn-cmd-dialect",
        "hook_event_name": "PreToolUse",
        "tool_name": "cmd.exe",
        "tool_input": { "command": "g^it branch ^-d feature" },
    })
    .to_string();
    let blocked = run_hook_raw(
        destructive.as_bytes(),
        &[("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)],
    );
    assert!(
        blocked.is_codex_block_shape(),
        "cmd.exe syntax escapes must not hide git branch -d\n{blocked}"
    );

    let option_operand = serde_json::json!({
        "turn_id": "turn-cmd-dialect-safe",
        "hook_event_name": "PreToolUse",
        "tool_name": "cmd",
        "tool_input": { "command": "g^it branch --format ^-d" },
    })
    .to_string();
    let allowed = run_hook_raw(
        option_operand.as_bytes(),
        &[("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)],
    );
    assert!(
        allowed.is_allow_shape(),
        "a decoded -d consumed as --format data must remain allowed\n{allowed}"
    );
}

/// A *proven* Bash dialect must never reinterpret Windows escape syntax in
/// the middle of a word: a backtick there is ordinary POSIX syntax, so
/// `` g`it … `` is not git.
///
/// A caret in the COMMAND WORD is the exception: since `f5f6b49` it widens
/// even a Bash-labelled payload to the deny-wins union
/// (`segment_command_word_is_cmd_assembled`), because `doc^ker system prune`
/// otherwise reached an allow while `docker system prune` denied, and nothing
/// but cmd.exe assembly puts a caret in an executable name. So `g^it branch
/// ^-d` is judged under the cmd.exe reading too and denies for every label.
///
/// The unknown dialect is a different question. Since #294 it is a deny-wins
/// *union* rather than a synonym for POSIX: a generic terminal adapter has not
/// proven which shell will run the command, so a payload that reconstructs a
/// protected executable under cmd.exe or PowerShell must be blocked. The
/// assertion below therefore flipped when #294's decoded-view keyword gate
/// landed — the same flip already recorded for `g^it branch ^-d` in
/// `src/cli.rs`'s batch test. The escape here is unquoted and so sits in an
/// executable position; a caret inside quoted data does *not* reach the replay
/// (see `tests/repro_294_unknown_dialect_pack_fanout.rs`).
#[test]
fn bash_does_not_guess_windows_escape_syntax_but_unknown_is_a_union() {
    for (command, caret_command_word) in [
        ("g`it branch -`d feature", false),
        ("g^it branch ^-d feature", true),
    ] {
        let bash_payload = serde_json::json!({
            "turn_id": "turn-bash-dialect",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command },
        })
        .to_string();
        let bash_outcome = run_hook_raw(
            bash_payload.as_bytes(),
            &[("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)],
        );
        // `turn_id` makes this a Codex payload. Codex labels its shell `Bash`
        // on every platform, but on a Windows host that shell is PowerShell by
        // default, so the label is down-trusted there (#379,
        // `codex_host_shell_dialect`) and the escape IS reconstructed.
        if cfg!(windows) || caret_command_word {
            assert!(
                bash_outcome.is_codex_block_shape(),
                "a Codex Bash payload must adopt the PowerShell/cmd reading of \
                 {command:?} on a Windows host or when a caret assembles the \
                 command word\n{bash_outcome}"
            );
        } else {
            assert!(
                bash_outcome.is_allow_shape(),
                "Bash must not reinterpret Windows shell escapes in {command:?}\n{bash_outcome}"
            );
        }

        // Claude Code's Bash tool is Git Bash on every host, so its label is
        // never down-trusted for escape syntax alone — only a caret-assembled
        // command word widens it.
        let claude_payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": command },
        })
        .to_string();
        let claude_outcome = run_hook_raw(
            claude_payload.as_bytes(),
            &[("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)],
        );
        if caret_command_word {
            assert!(
                claude_outcome.is_claude_block_shape(),
                "a caret-assembled command word widens Claude's Bash too in \
                 {command:?}\n{claude_outcome}"
            );
        } else {
            assert!(
                claude_outcome.is_allow_shape(),
                "Claude's Bash must not reinterpret Windows shell escapes in {command:?}\n{claude_outcome}"
            );
        }

        let unknown_payload = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "runTerminalCommand",
            "tool_input": { "command": command },
        })
        .to_string();
        let unknown_outcome = run_hook_raw(
            unknown_payload.as_bytes(),
            &[("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)],
        );
        assert!(
            unknown_outcome.is_claude_block_shape(),
            "#294: an unproven dialect must adopt the cmd/PowerShell reading that \
             reconstructs `git branch -d` in {command:?}\n{unknown_outcome}"
        );
    }
}

#[test]
fn vscode_copilot_terminal_tool_variants_block_destructive_commands() {
    for tool_name in ["runTerminalCommand", "run_in_terminal", "runInTerminal"] {
        let payload = serde_json::json!({
            "timestamp": "2026-07-11T14:30:00Z",
            "cwd": "/tmp/test-workdir",
            "session_id": "vscode-session-1",
            "hook_event_name": "PreToolUse",
            "tool_name": tool_name,
            "tool_input": {
                "command": "rm -rf ./src",
                "explanation": "Recreate the source tree",
                "mode": "run",
                "timeout": 30_000,
            },
            "tool_use_id": "vscode-tool-1",
        })
        .to_string();

        let outcome = run_hook_raw(payload.as_bytes(), &[]);
        assert!(
            outcome.is_claude_block_shape(),
            "VS Code terminal tool {tool_name:?} must produce a hookSpecificOutput deny\n{outcome}"
        );
        let json = outcome.stdout_json();
        assert_eq!(
            json["hookSpecificOutput"]["hookEventName"].as_str(),
            Some("PreToolUse"),
            "{outcome}"
        );
        assert_eq!(
            json["hookSpecificOutput"]["permissionDecision"].as_str(),
            Some("deny"),
            "{outcome}"
        );
        assert!(
            json["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .is_some_and(|reason| reason.contains("core.filesystem")),
            "{outcome}"
        );
    }
}

#[test]
fn vscode_copilot_terminal_tool_allows_safe_command_silently() {
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "runTerminalCommand",
        "tool_input": { "command": "git status" },
    })
    .to_string();

    let outcome = run_hook_raw(payload.as_bytes(), &[]);
    assert!(
        outcome.is_allow_shape(),
        "safe VS Code terminal command should remain silent and allowed\n{outcome}"
    );
}

#[test]
fn codex_protocol_applies_codex_agent_profile_without_env() {
    let payload = build_codex_payload("git reset --hard HEAD~1");
    let outcome = run_hook_raw_with_config(
        payload.as_bytes(),
        r#"[agents.codex-cli]
additional_allowlist = ["git reset --hard HEAD~1"]
"#,
        &[],
    );

    assert!(
        outcome.is_allow_shape(),
        "Codex hook protocol should select codex-cli profile even without CODEX_CLI env\n{outcome}"
    );
}

#[test]
fn gemini_protocol_applies_gemini_agent_profile_without_env() {
    let payload = build_gemini_payload("git reset --hard HEAD~1");
    let outcome = run_hook_raw_with_config(
        payload.as_bytes(),
        r#"[agents.gemini-cli]
additional_allowlist = ["git reset --hard HEAD~1"]
"#,
        &[],
    );

    assert!(
        outcome.is_allow_shape(),
        "Gemini hook protocol should select gemini-cli profile even without GEMINI_CLI env\n{outcome}"
    );
}

#[test]
fn copilot_protocol_applies_copilot_agent_profile_without_env() {
    let payload = serde_json::json!({
        "event": "pre-tool-use",
        "toolArgs": serde_json::json!({ "command": "git reset --hard HEAD~1" }).to_string(),
    })
    .to_string();
    let outcome = run_hook_raw_with_config(
        payload.as_bytes(),
        r#"[agents.copilot-cli]
additional_allowlist = ["git reset --hard HEAD~1"]
"#,
        &[],
    );

    assert!(
        outcome.is_allow_shape(),
        "Copilot hook protocol should select copilot-cli profile even without COPILOT_CLI env\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.2 — Codex deny path: exit=0, minimal stdout JSON, non-empty stderr
// ---------------------------------------------------------------------------

#[test]
fn codex_deny_multiple_destructive_commands() {
    let commands = [
        ("git reset --hard HEAD~5", "core.git:reset-hard"),
        ("git clean -fd", "core.git:clean-force"),
        ("git push --force origin main", "core.git"),
        ("rm -rf /important/data", "core.filesystem"),
    ];

    for (cmd, expected_rule_fragment) in commands {
        let outcome = run_codex_hook(cmd);
        assert!(
            outcome.is_codex_block_shape(),
            "Codex deny must emit its minimal JSON block for '{cmd}'\n{outcome}"
        );
        assert!(
            !outcome.stderr.is_empty(),
            "Codex deny must produce non-empty stderr for '{cmd}'\n{outcome}"
        );
        assert!(
            outcome.stderr_contains(expected_rule_fragment),
            "stderr must contain rule fragment '{expected_rule_fragment}' for '{cmd}'\n{outcome}"
        );
    }
}

#[test]
fn codex_deny_stderr_is_not_empty_even_when_nosuggest() {
    // The JSON decision is authoritative, while stderr must remain substantive
    // for the operator/model explanation.
    let outcome = run_codex_hook("git reset --hard");
    assert!(
        outcome.is_codex_block_shape(),
        "Codex block expected\n{outcome}"
    );
    assert!(
        outcome.stderr.len() > 10,
        "stderr must be substantive (>10 bytes), got {} bytes\n{outcome}",
        outcome.stderr.len()
    );
}

// ---------------------------------------------------------------------------
// P2.3 — Codex allow path: exit=0, no stdout, no stderr
// ---------------------------------------------------------------------------

#[test]
fn codex_allow_safe_commands_produce_no_output() {
    let safe_commands = [
        "git status",
        "git log --oneline -5",
        "git diff HEAD",
        "git checkout -b new-feature",
        r#"git commit -m "Fix git push --force detection""#,
        "ls -la",
        "echo hello",
        "cat README.md",
    ];

    for cmd in safe_commands {
        let outcome = run_codex_hook(cmd);
        assert_eq!(
            outcome.exit_code, 0,
            "safe command '{cmd}' must exit 0\n{outcome}"
        );
        assert!(
            outcome.stdout.is_empty(),
            "safe command '{cmd}' must produce 0 bytes stdout\n{outcome}"
        );
        // stderr may contain trace/debug output but should be empty or minimal
        // in a clean hermetic env.
    }
}

#[test]
fn codex_allow_git_clean_dry_run_not_blocked() {
    let outcome = run_codex_hook("git clean -n");
    assert!(
        outcome.is_allow_shape(),
        "git clean -n (dry run) must be allowed\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.5 — Regression: tool_use_id (no turn_id) stays on Claude path
// ---------------------------------------------------------------------------

#[test]
fn regression_claude_tool_use_id_bash_stays_claude_path() {
    // A Claude Code payload with tool_use_id but NO turn_id must produce
    // Claude's extended hookSpecificOutput JSON, NOT Codex's strict three-field
    // shape. If the disambiguator keyed on tool_use_id instead of turn_id,
    // this would fail.
    let outcome = run_claude_hook("git reset --hard HEAD~1");
    assert_eq!(
        outcome.exit_code, 0,
        "Claude path must exit normally\n{outcome}"
    );
    assert!(
        outcome.is_claude_block_shape(),
        "Claude deny must produce hookSpecificOutput JSON on stdout\n{outcome}"
    );
    let json = outcome.stdout_json();
    assert_eq!(
        json["hookSpecificOutput"]["permissionDecision"], "deny",
        "Claude deny must have permissionDecision=deny\n{outcome}"
    );
}

#[test]
fn regression_claude_tool_use_id_launch_process_stays_claude_path() {
    // Variant with launch-process tool name.
    let payload = r#"{
  "session_id": "sess-claude-test",
  "transcript_path": "/tmp/claude/transcript.jsonl",
  "cwd": "/tmp/test-workdir",
  "permission_mode": "default",
  "hook_event_name": "PreToolUse",
  "tool_name": "launch-process",
  "tool_input": { "command": "git reset --hard HEAD~1" },
  "tool_use_id": "toolu_01LAUNCH"
}"#
    .to_string();
    let outcome = run_hook_raw(payload.as_bytes(), &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "launch-process Claude path must exit 0\n{outcome}"
    );
    assert!(
        outcome.is_claude_block_shape(),
        "launch-process Claude deny must produce hookSpecificOutput JSON\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.4 — Codex warn path: exit=0, no stdout, stderr warns
// ---------------------------------------------------------------------------

#[test]
fn codex_warn_path_exits_zero_with_stderr_warning() {
    // Critical patterns can only be downgraded via per-rule override in config.
    // Write a config file with the per-rule override to the hermetic HOME.
    let home = tempfile::tempdir().expect("tempdir");
    let config_dir = home.path().join(".config/dcg");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        b"[policy.rules]\n\"core.git:reset-hard\" = \"warn\"\n",
    )
    .unwrap();

    let payload = build_codex_payload("git reset --hard HEAD~1");
    let system_path = std::env::var("PATH").unwrap_or_default();

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", &system_path)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("TMPDIR", home.path().join("tmp"))
        .env("TEMP", home.path().join("tmp"))
        .env("TMP", home.path().join("tmp"))
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn");
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(payload.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let outcome = HookOutcome {
        stdout: output.stdout,
        stderr: output.stderr,
        exit_code: output.status.code().unwrap_or(-1),
        stdin_sent: payload.into_bytes(),
        home_dir: home.path().to_path_buf(),
    };

    assert_eq!(
        outcome.exit_code, 0,
        "Codex warn must exit 0 (not 2)\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "Codex warn must produce 0 bytes stdout\n{outcome}"
    );
    assert!(
        !outcome.stderr.is_empty(),
        "Codex warn must produce non-empty stderr\n{outcome}"
    );
    assert!(
        outcome.stderr_contains("WARNING") || outcome.stderr_contains("warn"),
        "stderr must contain warning text\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.7 — DCG_BYPASS=1 short-circuits before Codex protocol detection
// ---------------------------------------------------------------------------

#[test]
fn codex_bypass_exits_zero_silently() {
    // DCG_BYPASS=1 must cause silent exit 0 even for Codex destructive commands.
    let outcome = run_codex_hook_with_env("git reset --hard HEAD~1", &[("DCG_BYPASS", "1")], &[]);
    assert_eq!(outcome.exit_code, 0, "bypass must exit 0, not 2\n{outcome}");
    assert!(
        outcome.stdout.is_empty(),
        "bypass must produce no stdout\n{outcome}"
    );
}

#[test]
fn claude_bypass_exits_zero_silently() {
    // Same for Claude path — bypass silences everything.
    let outcome = run_claude_hook_with_env("git reset --hard HEAD~1", &[("DCG_BYPASS", "1")], &[]);
    assert_eq!(outcome.exit_code, 0, "Claude bypass must exit 0\n{outcome}");
    assert!(
        outcome.stdout.is_empty(),
        "Claude bypass must produce no stdout\n{outcome}"
    );
}

// ===========================================================================
// P2.9 — Claude Code parity matrix
//
// Symmetric coverage to P2.2-P2.7 for the Claude Code protocol path.
// Every Claude scenario has a paired Codex scenario above; this file lets
// a reviewer read off which scenario tests which contract.
// ===========================================================================

// ---------------------------------------------------------------------------
// P2.9.1 — Claude deny matrix: exit=0, stdout JSON with all documented fields
// ---------------------------------------------------------------------------

#[test]
fn claude_deny_matrix_multiple_destructive_commands() {
    let commands = [
        ("git reset --hard HEAD~5", "core.git"),
        ("git clean -fd", "core.git"),
        ("git push --force origin main", "core.git"),
        ("rm -rf /important/data", "core.filesystem"),
    ];

    for (cmd, expected_pack_fragment) in commands {
        let workdir = tempfile::tempdir().expect("tempdir");
        let payload = with_payload_cwd(&build_claude_payload(cmd), workdir.path());
        let outcome = run_hook_raw(
            payload.as_bytes(),
            &[("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)],
        );
        assert_eq!(
            outcome.exit_code, 0,
            "Claude deny must exit 0 for '{cmd}'\n{outcome}"
        );
        assert!(
            !outcome.stdout.is_empty(),
            "Claude deny must produce non-empty stdout JSON for '{cmd}'\n{outcome}"
        );
        assert!(
            outcome.is_claude_block_shape(),
            "Claude deny must have hookSpecificOutput for '{cmd}'\n{outcome}"
        );

        let json = outcome.stdout_json();
        let hso = &json["hookSpecificOutput"];

        assert_eq!(
            hso["hookEventName"], "PreToolUse",
            "hookEventName must be PreToolUse for '{cmd}'\n{outcome}"
        );
        assert_eq!(
            hso["permissionDecision"], "deny",
            "permissionDecision must be deny for '{cmd}'\n{outcome}"
        );
        assert!(
            hso["permissionDecisionReason"].is_string()
                && !hso["permissionDecisionReason"].as_str().unwrap().is_empty(),
            "permissionDecisionReason must be non-empty string for '{cmd}'\n{outcome}"
        );

        // allowOnceCode: 5+ character string
        let code = hso["allowOnceCode"].as_str();
        assert!(
            code.is_some() && code.unwrap().len() >= 5,
            "allowOnceCode must be >= 5 chars for '{cmd}', got: {code:?}\n{outcome}"
        );

        // allowOnceFullHash: sha256-length hex string
        let hash = hso["allowOnceFullHash"].as_str();
        assert!(
            hash.is_some() && hash.unwrap().len() >= 16,
            "allowOnceFullHash must be >= 16 chars for '{cmd}', got: {hash:?}\n{outcome}"
        );

        // packId contains the expected fragment
        let pack_id = hso["packId"].as_str().unwrap_or("");
        assert!(
            pack_id.contains(expected_pack_fragment),
            "packId must contain '{expected_pack_fragment}' for '{cmd}', got: '{pack_id}'\n{outcome}"
        );

        // ruleId is present and contains the pack
        let rule_id = hso["ruleId"].as_str().unwrap_or("");
        assert!(
            rule_id.contains(expected_pack_fragment),
            "ruleId must contain '{expected_pack_fragment}' for '{cmd}', got: '{rule_id}'\n{outcome}"
        );

        // severity is present and is a known value
        let severity = hso["severity"].as_str().unwrap_or("");
        assert!(
            ["critical", "high", "medium", "low"].contains(&severity),
            "severity must be a known level for '{cmd}', got: '{severity}'\n{outcome}"
        );

        // remediation block
        assert!(
            hso["remediation"].is_object(),
            "remediation must be present as object for '{cmd}'\n{outcome}"
        );
        let remediation = &hso["remediation"];
        let aoc = remediation["allowOnceCommand"].as_str().unwrap_or("");
        assert!(
            aoc.starts_with("dcg allow-once "),
            "remediation.allowOnceCommand must start with 'dcg allow-once ' for '{cmd}', got: '{aoc}'\n{outcome}"
        );

        // stderr should also have a human-readable deny block
        assert!(
            !outcome.stderr.is_empty(),
            "Claude deny stderr must be non-empty (colored deny block) for '{cmd}'\n{outcome}"
        );
    }
}

#[test]
fn claude_deny_git_checkout_file_restore() {
    let outcome = run_claude_hook("git checkout -- important_file.rs");
    assert!(
        outcome.is_claude_block_shape(),
        "git checkout -- <file> must be denied by Claude\n{outcome}"
    );
    let json = outcome.stdout_json();
    assert_eq!(json["hookSpecificOutput"]["permissionDecision"], "deny");
}

#[test]
fn claude_default_warn_git_stash_drop_is_nonblocking() {
    let outcome = run_claude_hook("git stash drop");
    assert_eq!(
        outcome.exit_code, 0,
        "git stash drop must exit 0 via Claude\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "default warn must allow without requesting Claude review\n{outcome}"
    );
    assert!(
        outcome.stderr_contains("dcg WARNING"),
        "default warn must remain human-visible\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.9.2 — Claude allow matrix: exit=0, empty stdout, empty stderr
// ---------------------------------------------------------------------------

#[test]
fn claude_allow_safe_commands_produce_no_output() {
    let safe_commands = [
        "git status",
        "git log --oneline -5",
        "git diff HEAD",
        "git checkout -b new-feature",
        r#"git commit -m "Fix git push --force detection""#,
        "ls -la",
        "echo hello",
        "cat README.md",
    ];

    for cmd in safe_commands {
        let outcome = run_claude_hook(cmd);
        assert_eq!(
            outcome.exit_code, 0,
            "safe command '{cmd}' must exit 0 via Claude\n{outcome}"
        );
        assert!(
            outcome.stdout.is_empty(),
            "safe command '{cmd}' must produce 0 bytes stdout via Claude\n{outcome}"
        );
    }
}

#[test]
fn claude_allow_git_clean_dry_run_not_blocked() {
    let outcome = run_claude_hook("git clean -n");
    assert!(
        outcome.is_allow_shape(),
        "git clean -n (dry run) must be allowed via Claude\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.9.3 — Explicit review policy: native ask on capable hook clients
// ---------------------------------------------------------------------------

#[test]
fn claude_ask_path_exits_zero_with_native_review_json() {
    let home = tempfile::tempdir().expect("tempdir");
    let config_dir = home.path().join(".config/dcg");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        b"[policy]\ndefault_mode = \"ask\"\n",
    )
    .unwrap();

    let payload = build_claude_payload("git reset --hard HEAD~1");
    let system_path = std::env::var("PATH").unwrap_or_default();

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", &system_path)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("TMPDIR", home.path().join("tmp"))
        .env("TEMP", home.path().join("tmp"))
        .env("TMP", home.path().join("tmp"))
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn");
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(payload.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let outcome = HookOutcome {
        stdout: output.stdout,
        stderr: output.stderr,
        exit_code: output.status.code().unwrap_or(-1),
        stdin_sent: payload.into_bytes(),
        home_dir: home.path().to_path_buf(),
    };

    assert_eq!(outcome.exit_code, 0, "Claude ask must exit 0\n{outcome}");
    assert!(
        !outcome.stdout.is_empty(),
        "Claude ask must produce stdout JSON\n{outcome}"
    );

    let json = outcome.stdout_json();
    let hso = &json["hookSpecificOutput"];
    assert_eq!(
        hso["permissionDecision"], "ask",
        "Claude ask must have permissionDecision='ask'\n{outcome}"
    );
    assert!(
        hso["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
            .contains("APPROVAL REQUIRED"),
        "Claude ask reason must explain that approval is required\n{outcome}"
    );

    // stderr should have a human-visible blocked/pending-review warning
    assert!(
        !outcome.stderr.is_empty(),
        "Claude ask stderr must be non-empty\n{outcome}"
    );
    assert!(
        outcome.stderr_contains("BLOCKED"),
        "stderr must contain the blocked-command review context\n{outcome}"
    );
}

#[test]
fn copilot_ask_path_exits_zero_with_minimal_review_json() {
    let payload = serde_json::json!({
        "event": "pre-tool-use",
        "toolName": "bash",
        "toolArgs": {
            "command": "git reset --hard HEAD~1"
        },
    })
    .to_string();

    let outcome = run_hook_raw_with_config(
        payload.as_bytes(),
        r#"[policy]
default_mode = "ask"
"#,
        &[],
    );

    assert_eq!(outcome.exit_code, 0, "Copilot ask must exit 0\n{outcome}");
    assert!(
        !outcome.stdout.is_empty(),
        "Copilot ask must produce stdout JSON\n{outcome}"
    );

    let json = outcome.stdout_json();
    assert_eq!(
        json["permissionDecision"], "ask",
        "Copilot ask must have permissionDecision='ask'\n{outcome}"
    );
    assert_eq!(json.as_object().map(serde_json::Map::len), Some(2));
    assert!(
        json.get("continue").is_none() && json.get("stopReason").is_none(),
        "Copilot warn must omit legacy control fields\n{outcome}"
    );
    assert!(
        json["permissionDecisionReason"]
            .as_str()
            .unwrap_or("")
            .contains("APPROVAL REQUIRED"),
        "Copilot ask reason must explain that approval is required\n{outcome}"
    );
}

#[test]
fn warn_policy_remains_non_blocking_on_review_capable_clients() {
    let claude = run_hook_raw_with_config(
        build_claude_payload("git reset --hard HEAD~1").as_bytes(),
        "[policy.rules]\n\"core.git:reset-hard\" = \"warn\"\n",
        &[],
    );
    assert_eq!(claude.exit_code, 0, "Claude warn must exit 0\n{claude}");
    assert!(
        claude.stdout.is_empty(),
        "Claude warn must not be confused with ask\n{claude}"
    );
    assert!(!claude.stderr.is_empty(), "Claude warn must be visible");

    let copilot_payload = serde_json::json!({
        "event": "pre-tool-use",
        "toolName": "bash",
        "toolArgs": {"command": "git reset --hard HEAD~1"},
    })
    .to_string();
    let copilot = run_hook_raw_with_config(
        copilot_payload.as_bytes(),
        "[policy.rules]\n\"core.git:reset-hard\" = \"warn\"\n",
        &[],
    );
    assert_eq!(copilot.exit_code, 0, "Copilot warn must exit 0\n{copilot}");
    assert!(
        copilot.stdout.is_empty(),
        "Copilot warn must not be confused with ask\n{copilot}"
    );
    assert!(!copilot.stderr.is_empty(), "Copilot warn must be visible");
}

// ---------------------------------------------------------------------------
// P2.9.4 — Claude bypass: DCG_BYPASS=1 → silent exit 0, both buffers empty
//
// (Already covered by claude_bypass_exits_zero_silently above in P2.7;
// replicated here so this P2.9 block is self-contained for Claude reasoning.)
// ---------------------------------------------------------------------------

#[test]
fn claude_bypass_destructive_command_fully_silent() {
    let outcome = run_claude_hook_with_env("git reset --hard HEAD~1", &[("DCG_BYPASS", "1")], &[]);
    assert_eq!(outcome.exit_code, 0, "Claude bypass must exit 0\n{outcome}");
    assert!(
        outcome.stdout.is_empty(),
        "Claude bypass must produce no stdout\n{outcome}"
    );
    // stderr may have trace-level output but no deny/warn block
    assert!(
        !outcome.stderr_contains("BLOCKED") && !outcome.stderr_contains("deny"),
        "Claude bypass must not contain BLOCKED or deny text on stderr\n{outcome}"
    );
}

#[test]
fn bypass_requires_explicit_truthy_value() {
    for value in ["", "0", "false", "no", "off"] {
        let codex =
            run_codex_hook_with_env("git reset --hard HEAD~1", &[("DCG_BYPASS", value)], &[]);
        assert!(
            codex.is_codex_block_shape(),
            "DCG_BYPASS={value:?} must not bypass Codex denial\n{codex}"
        );

        let claude =
            run_claude_hook_with_env("git reset --hard HEAD~1", &[("DCG_BYPASS", value)], &[]);
        assert!(
            claude.is_claude_block_shape(),
            "DCG_BYPASS={value:?} must not bypass Claude denial\n{claude}"
        );
    }
}

// ---------------------------------------------------------------------------
// P2.9.5 — Claude history persistence: denials write history DB rows
// ---------------------------------------------------------------------------

#[test]
fn claude_deny_writes_history_entry() {
    let home = tempfile::tempdir().expect("tempdir");
    let db_path = home.path().join("test-history.db");

    // History is disabled by default — enable it via config + env override for DB path.
    let config_dir = home.path().join(".config/dcg");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        b"[history]\nenabled = true\n",
    )
    .unwrap();

    let payload = build_claude_payload("git reset --hard HEAD~1");
    let system_path = std::env::var("PATH").unwrap_or_default();

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", &system_path)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("TMPDIR", home.path().join("tmp"))
        .env("TEMP", home.path().join("tmp"))
        .env("TMP", home.path().join("tmp"))
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .env("DCG_HISTORY_DB", &db_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn");
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(payload.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let outcome = HookOutcome {
        stdout: output.stdout,
        stderr: output.stderr,
        exit_code: output.status.code().unwrap_or(-1),
        stdin_sent: payload.into_bytes(),
        home_dir: home.path().to_path_buf(),
    };

    assert!(
        outcome.is_claude_block_shape(),
        "Claude deny expected\n{outcome}"
    );

    // Claude returns normally, so Drop-based history flushing runs.
    assert!(
        db_path.exists(),
        "history DB must exist after Claude deny at {}\n{outcome}",
        db_path.display()
    );

    let db_size = std::fs::metadata(&db_path)
        .expect("failed to stat history DB")
        .len();
    assert!(
        db_size > 4096,
        "history DB must be > 4096 bytes (contains data), got {db_size} bytes\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.9.6 — Claude allow-once round-trip: capture code → redeem → retry passes
// ---------------------------------------------------------------------------

#[test]
fn claude_allow_once_round_trip() {
    // Step 1: Get a Claude deny with allow-once code
    let home = tempfile::tempdir().expect("tempdir");
    let home_path = home.path().to_path_buf();
    let system_path = std::env::var("PATH").unwrap_or_default();

    let deny_payload =
        with_payload_cwd(&build_claude_payload("git reset --hard HEAD~1"), &home_path);
    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", &system_path)
        .env("HOME", &home_path)
        .env("USERPROFILE", &home_path)
        .env("TMPDIR", home_path.join("tmp"))
        .env("TEMP", home_path.join("tmp"))
        .env("TMP", home_path.join("tmp"))
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn deny");
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(deny_payload.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let deny_outcome = HookOutcome {
        stdout: output.stdout,
        stderr: output.stderr,
        exit_code: output.status.code().unwrap_or(-1),
        stdin_sent: deny_payload.into_bytes(),
        home_dir: home_path.clone(),
    };

    assert!(
        deny_outcome.is_claude_block_shape(),
        "initial deny expected\n{deny_outcome}"
    );
    let json = deny_outcome.stdout_json();
    let allow_code = json["hookSpecificOutput"]["allowOnceCode"]
        .as_str()
        .unwrap_or_else(|| panic!("allowOnceCode must be present\n{deny_outcome}"));
    assert!(
        allow_code.len() >= 5,
        "allowOnceCode too short: '{allow_code}'\n{deny_outcome}"
    );

    // Step 2: Confirm in a separate terminal under the isolated test HOME.
    let mut review = Command::new(dcg_binary());
    review
        .current_dir(&home_path)
        .arg("allow-once")
        .arg(allow_code)
        .arg("--yes")
        .env_clear()
        .env("PATH", &system_path)
        .env("HOME", &home_path)
        .env("USERPROFILE", &home_path)
        .env("TMPDIR", home_path.join("tmp"))
        .env("TEMP", home_path.join("tmp"))
        .env("TMP", home_path.join("tmp"))
        .env("NO_COLOR", "1");
    let redeem_output = approval_terminal::run(&review, "y");

    assert!(
        redeem_output.status.success(),
        "allow-once redeem must succeed (exit 0), got exit {}\nstdout: {}\nstderr: {}",
        redeem_output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&redeem_output.stdout),
        String::from_utf8_lossy(&redeem_output.stderr),
    );

    // Step 3: Retry the same command — should now be allowed
    let retry_payload =
        with_payload_cwd(&build_claude_payload("git reset --hard HEAD~1"), &home_path);
    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", &system_path)
        .env("HOME", &home_path)
        .env("USERPROFILE", &home_path)
        .env("TMPDIR", home_path.join("tmp"))
        .env("TEMP", home_path.join("tmp"))
        .env("TMP", home_path.join("tmp"))
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn retry");
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(retry_payload.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let retry_outcome = HookOutcome {
        stdout: output.stdout,
        stderr: output.stderr,
        exit_code: output.status.code().unwrap_or(-1),
        stdin_sent: retry_payload.into_bytes(),
        home_dir: home_path.clone(),
    };

    assert!(
        retry_outcome.is_allow_shape(),
        "after allow-once redeem, same command must be allowed\n{retry_outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.9.7 — Cross-protocol parity: same command produces structurally
//          different but semantically equivalent output for both protocols
// ---------------------------------------------------------------------------

#[test]
fn cross_protocol_deny_structural_parity() {
    let cmd = "git reset --hard HEAD~3";

    let codex = run_codex_hook(cmd);
    let claude = run_claude_hook(cmd);

    // Both block the command
    assert!(
        codex.is_codex_block_shape(),
        "Codex block shape expected\n{codex}"
    );
    assert!(
        claude.is_claude_block_shape(),
        "Claude block shape expected\n{claude}"
    );

    // Codex: exit 0, minimal JSON stdout
    assert_eq!(codex.exit_code, 0);
    let codex_json = codex.stdout_json();
    assert_eq!(
        codex_json["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    // Claude: exit 0, JSON stdout
    assert_eq!(claude.exit_code, 0);
    let json = claude.stdout_json();
    assert_eq!(json["hookSpecificOutput"]["permissionDecision"], "deny");

    // Both have non-empty stderr (the human-readable deny block)
    assert!(!codex.stderr.is_empty(), "Codex must have stderr\n{codex}");
    assert!(
        !claude.stderr.is_empty(),
        "Claude must have stderr\n{claude}"
    );

    // Both stderr mention the command
    assert!(
        codex.stderr_contains("git reset --hard"),
        "Codex stderr must mention the command\n{codex}"
    );
    assert!(
        claude.stderr_contains("git reset --hard"),
        "Claude stderr must mention the command\n{claude}"
    );
}

#[test]
fn cross_protocol_allow_structural_parity() {
    let cmd = "git status";

    let codex = run_codex_hook(cmd);
    let claude = run_claude_hook(cmd);

    // Both allow the command
    assert!(codex.is_allow_shape(), "Codex allow shape\n{codex}");
    assert!(claude.is_allow_shape(), "Claude allow shape\n{claude}");

    // Both exit 0 with empty stdout
    assert_eq!(codex.exit_code, 0);
    assert_eq!(claude.exit_code, 0);
    assert_eq!(codex.stdout, [] as [u8; 0]);
    assert_eq!(claude.stdout, [] as [u8; 0]);
}

// ===========================================================================
// P2.10 — Fail-open / error-mode integration tests
//
// dcg never crashes the host AI agent. Malformed, oversize, or missing input
// always results in fail-open (exit 0). These tests verify the documented
// "Fail-Open Philosophy" from README.
// ===========================================================================

// ---------------------------------------------------------------------------
// P2.10.1 — Malformed JSON stdin (various broken payloads)
// ---------------------------------------------------------------------------

#[test]
fn failopen_not_json_at_all() {
    let outcome = run_hook_raw(b"not-json-at-all", &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "malformed input must fail-open\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
}

#[test]
fn failopen_incomplete_json_brace() {
    let outcome = run_hook_raw(b"{", &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "incomplete JSON must fail-open\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
}

#[test]
fn failopen_json_null() {
    let outcome = run_hook_raw(b"null", &[]);
    assert_eq!(outcome.exit_code, 0, "JSON null must fail-open\n{outcome}");
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
}

#[test]
fn failopen_json_array() {
    let outcome = run_hook_raw(b"[]", &[]);
    assert_eq!(outcome.exit_code, 0, "JSON array must fail-open\n{outcome}");
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
}

#[test]
fn failopen_json_missing_tool_input() {
    let payload = br#"{ "tool_name": "Bash" }"#;
    let outcome = run_hook_raw(payload, &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "missing tool_input must fail-open\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
}

#[test]
fn failopen_json_tool_input_null() {
    let payload = br#"{ "tool_name": "Bash", "tool_input": null }"#;
    let outcome = run_hook_raw(payload, &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "null tool_input must fail-open\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
}

#[test]
fn failopen_json_command_is_number() {
    let payload = br#"{ "tool_name": "Bash", "tool_input": { "command": 42 } }"#;
    let outcome = run_hook_raw(payload, &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "numeric command must fail-open\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
}

#[test]
fn failopen_json_command_is_array() {
    let payload = br#"{ "tool_name": "Bash", "tool_input": { "command": ["git", "reset"] } }"#;
    let outcome = run_hook_raw(payload, &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "array command must fail-open\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
}

#[test]
fn failopen_json_command_is_object() {
    let payload = br#"{ "tool_name": "Bash", "tool_input": { "command": {"cmd": "git reset"} } }"#;
    let outcome = run_hook_raw(payload, &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "object command must fail-open\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.10.2 — Empty stdin
// ---------------------------------------------------------------------------

#[test]
fn failopen_empty_stdin() {
    let outcome = run_hook_raw(b"", &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "empty stdin must fail-open\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.10.3 — Truncated JSON (valid start, abrupt end)
// ---------------------------------------------------------------------------

#[test]
fn failopen_truncated_json() {
    // Truncated JSON whose visible command is benign still fails open.
    let payload = br#"{ "tool_name": "Bash", "tool_input": { "command": "echo hel"#;
    let outcome = run_hook_raw(payload, &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "truncated JSON must fail-open\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
}

/// An unparseable payload gets the same best-effort scan as an oversized one,
/// so a destructive command visible in it is judged rather than allowed blind.
/// `--ha` is Git's unambiguous abbreviation of `--hard`.
#[test]
fn truncated_json_with_a_visible_destructive_command_is_denied() {
    let payload = br#"{ "tool_name": "Bash", "tool_input": { "command": "git reset --ha"#;
    let outcome = run_hook_raw(payload, &[]);
    assert_eq!(outcome.exit_code, 0, "{outcome}");
    assert!(
        String::from_utf8_lossy(&outcome.stdout).contains("\"deny\""),
        "the visible destructive command must be denied\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.10.4 — Oversize stdin (> max_hook_input_bytes, default 256 KiB)
// ---------------------------------------------------------------------------

#[test]
fn failopen_oversize_stdin() {
    // Default limit is 256 KiB. Send 300 KiB of valid-looking JSON.
    let padding = "x".repeat(300 * 1024);
    let payload =
        format!(r#"{{ "tool_name": "Bash", "tool_input": {{ "command": "{padding}" }} }}"#);
    let outcome = run_hook_raw(payload.as_bytes(), &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "oversize stdin must fail-open\n{outcome}"
    );
    assert!(
        outcome.stdout.is_empty(),
        "no stdout on fail-open\n{outcome}"
    );
    assert!(
        outcome.stderr_contains("exceeds limit"),
        "stderr must mention 'exceeds limit' for oversize stdin\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.10.5 — Oversize command (input under limit, command > max_command_bytes)
// ---------------------------------------------------------------------------

#[test]
fn oversize_command_is_explicitly_indeterminate() {
    // Default command limit is 64 KiB. Send a 70 KiB command inside a small payload.
    let big_cmd = "echo ".to_string() + &"A".repeat(70 * 1024);
    let payload = build_claude_payload(&big_cmd);
    let outcome = run_hook_raw(payload.as_bytes(), &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "oversize command must return a normal hook response\n{outcome}"
    );
    assert!(
        !outcome.stdout.is_empty(),
        "oversize command must never become an empty-stdout allow\n{outcome}"
    );
    let json = outcome.stdout_json();
    assert_eq!(
        json["hookSpecificOutput"]["permissionDecision"], "ask",
        "Claude should request operator review for an unevaluated command\n{outcome}"
    );
    assert!(
        outcome.stderr_contains("exceeds limit"),
        "stderr must mention 'exceeds limit' for oversize command\n{outcome}"
    );
}

#[test]
fn raised_outer_limit_cannot_bypass_snowflake_inner_analysis_budget() {
    // The hook's outer command limit is configurable. Keep the input below that
    // reviewed limit while exceeding the Snowflake CLI parser's independent
    // 64 KiB analysis budget. This must fail closed through the real config,
    // protocol, and subprocess path rather than becoming a silent allow.
    let mut command = String::from("snow sql -q 'SELECT 1' # ");
    command.push_str(&"x".repeat(70 * 1024));
    let payload = build_claude_payload(&command);
    let outcome = run_hook_raw_with_config(
        payload.as_bytes(),
        r#"
[general]
max_command_bytes = 131072

[packs]
enabled = ["database.snowflake"]
"#,
        &[],
    );

    assert_eq!(
        outcome.exit_code, 0,
        "bounded-analysis denial must use the normal hook response path\n{outcome}"
    );
    assert!(
        !outcome.stdout.is_empty(),
        "an over-budget Snowflake command must never become an empty-stdout allow\n{outcome}"
    );
    let json = outcome.stdout_json();
    assert_eq!(
        json["hookSpecificOutput"]["permissionDecision"], "deny",
        "the enabled Snowflake pack must fail closed above its inner parser budget\n{outcome}"
    );
    assert!(
        json["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .is_some_and(|reason| reason.contains("bounded Snowflake CLI analysis budget")),
        "the denial must identify the bounded-analysis failure\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.10.6 — turn_id with wrong type (number instead of string)
// ---------------------------------------------------------------------------

#[test]
fn failopen_turn_id_wrong_type() {
    let payload = br#"{
  "session_id": "test",
  "turn_id": 42,
  "cwd": "/tmp",
  "hook_event_name": "PreToolUse",
  "tool_name": "Bash",
  "tool_input": { "command": "git reset --hard" },
  "tool_use_id": "call_test"
}"#;
    let outcome = run_hook_raw(payload, &[]);
    // dcg should either fail-open (if serde rejects the type) or process normally.
    // Either way, no crash; every current hook outcome exits normally.
    assert_eq!(
        outcome.exit_code, 0,
        "wrong-type turn_id must not crash\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.10.7 — No crash on any fail-open path (universal invariant)
// ---------------------------------------------------------------------------

#[test]
fn failopen_no_crash_signal_on_garbage() {
    let garbage_payloads: &[&[u8]] = &[
        b"\xff\xfe\x00\x01",       // binary garbage
        b"\0\0\0\0",               // null bytes
        b"}{}{",                   // broken JSON
        b"true",                   // JSON true
        b"42",                     // JSON number
        b"\"just a string\"",      // JSON string
        b"{ \"tool_name\": 123 }", // wrong tool_name type
    ];

    for payload in garbage_payloads {
        let outcome = run_hook_raw(payload, &[]);
        assert_eq!(
            outcome.exit_code,
            0,
            "garbage input must fail-open (exit 0), got {} for {:?}\n{outcome}",
            outcome.exit_code,
            String::from_utf8_lossy(payload)
        );
        assert!(
            outcome.stdout.is_empty(),
            "no stdout for garbage input {:?}\n{outcome}",
            String::from_utf8_lossy(payload)
        );
        // Must not contain panic backtrace
        assert!(
            !outcome.stderr_contains("panicked at"),
            "must not panic on garbage input {:?}\n{outcome}",
            String::from_utf8_lossy(payload)
        );
    }
}

// ---------------------------------------------------------------------------
// P2.10.8 — Both protocols see same fail-open for malformed input
// ---------------------------------------------------------------------------

#[test]
fn failopen_same_behavior_both_protocols() {
    // Payload with valid structure but command is missing → fail-open for both
    let codex_style = br#"{
  "session_id": "test",
  "turn_id": "turn-1",
  "cwd": "/tmp",
  "hook_event_name": "PreToolUse",
  "tool_name": "Bash",
  "tool_input": {}
}"#;
    let claude_style = br#"{
  "session_id": "test",
  "cwd": "/tmp",
  "hook_event_name": "PreToolUse",
  "tool_name": "Bash",
  "tool_input": {}
}"#;

    let codex_outcome = run_hook_raw(codex_style, &[]);
    let claude_outcome = run_hook_raw(claude_style, &[]);

    assert_eq!(
        codex_outcome.exit_code, 0,
        "Codex-style missing command must fail-open\n{codex_outcome}"
    );
    assert_eq!(
        claude_outcome.exit_code, 0,
        "Claude-style missing command must fail-open\n{claude_outcome}"
    );
    assert_eq!(codex_outcome.stdout, [] as [u8; 0]);
    assert_eq!(claude_outcome.stdout, [] as [u8; 0]);
}

// ===========================================================================
// P2.13 — DCG_PACKS / DCG_DISABLE env vars under both protocols
//
// Verifies that pack enable/disable env vars work the same under Codex
// and Claude. Users use these to opt out of specific protections without
// disabling dcg entirely (e.g., CI pipelines).
// ===========================================================================

// ---------------------------------------------------------------------------
// P2.13.1 — DCG_DISABLE behavior with core packs
//
// KNOWN BEHAVIOR: `DCG_DISABLE=core.git` does NOT disable core.git with
// default config. The `core` category is unconditionally re-inserted into
// the enabled set by `PacksConfig::enabled_pack_ids()` AFTER disabled
// removal, and `expand_enabled` re-expands it to all core.* sub-packs.
// DCG_DISABLE only removes packs that are EXPLICITLY in the enabled list
// (not those added by category expansion). This is tested as a regression
// guard for the current semantics.
// ---------------------------------------------------------------------------

#[test]
fn disable_core_git_still_blocks_due_to_core_reinsertion_codex() {
    // DCG_DISABLE=core.git with default config: core is unconditionally
    // re-inserted, expanded to core.*, so core.git patterns still fire.
    let outcome = run_codex_hook_with_env(
        "git reset --hard HEAD~1",
        &[("DCG_DISABLE", "core.git")],
        &[],
    );
    assert!(
        outcome.is_codex_block_shape(),
        "DCG_DISABLE=core.git does NOT disable core.git with default config (known behavior)\n{outcome}"
    );
}

#[test]
fn disable_core_git_still_blocks_due_to_core_reinsertion_claude() {
    let outcome = run_claude_hook_with_env(
        "git reset --hard HEAD~1",
        &[("DCG_DISABLE", "core.git")],
        &[],
    );
    assert!(
        outcome.is_claude_block_shape(),
        "DCG_DISABLE=core.git does NOT disable core.git with default config (known behavior)\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.13.3 — DCG_PACKS restricts to only specified packs
// ---------------------------------------------------------------------------

#[test]
fn packs_only_core_git_allows_filesystem_destructive_codex() {
    // Only core.git is enabled → filesystem patterns don't fire
    let outcome =
        run_codex_hook_with_env("rm -rf /tmp/important", &[("DCG_PACKS", "core.git")], &[]);
    assert_eq!(
        outcome.exit_code, 0,
        "DCG_PACKS=core.git must not block filesystem commands under Codex\n{outcome}"
    );
}

#[test]
fn packs_only_core_git_allows_filesystem_destructive_claude() {
    let outcome =
        run_claude_hook_with_env("rm -rf /tmp/important", &[("DCG_PACKS", "core.git")], &[]);
    assert!(
        outcome.is_allow_shape(),
        "DCG_PACKS=core.git must not block filesystem commands under Claude\n{outcome}"
    );
}

#[test]
fn packs_core_git_still_blocks_git_destructive_codex() {
    // core.git is explicitly enabled → git destructive commands still blocked
    let outcome =
        run_codex_hook_with_env("git reset --hard HEAD~1", &[("DCG_PACKS", "core.git")], &[]);
    assert!(
        outcome.is_codex_block_shape(),
        "DCG_PACKS=core.git must still block git reset under Codex\n{outcome}"
    );
}

#[test]
fn packs_core_git_still_blocks_git_destructive_claude() {
    let outcome =
        run_claude_hook_with_env("git reset --hard HEAD~1", &[("DCG_PACKS", "core.git")], &[]);
    assert!(
        outcome.is_claude_block_shape(),
        "DCG_PACKS=core.git must still block git reset under Claude\n{outcome}"
    );
}

// ---------------------------------------------------------------------------
// P2.13.4 — DCG_DISABLE does not affect unrelated packs
// ---------------------------------------------------------------------------

#[test]
fn disable_core_filesystem_still_blocks_git_codex() {
    let outcome = run_codex_hook_with_env(
        "git reset --hard HEAD~1",
        &[("DCG_DISABLE", "core.filesystem")],
        &[],
    );
    assert!(
        outcome.is_codex_block_shape(),
        "DCG_DISABLE=core.filesystem must NOT affect git blocks under Codex\n{outcome}"
    );
}

#[test]
fn disable_core_filesystem_still_blocks_git_claude() {
    let outcome = run_claude_hook_with_env(
        "git reset --hard HEAD~1",
        &[("DCG_DISABLE", "core.filesystem")],
        &[],
    );
    assert!(
        outcome.is_claude_block_shape(),
        "DCG_DISABLE=core.filesystem must NOT affect git blocks under Claude\n{outcome}"
    );
}

// ===========================================================================
// P2.11 — Allow-once round-trip under Codex
//
// Codex's strict parser accepts only three hookSpecificOutput fields. The
// review identifier must therefore be usable from permissionDecisionReason,
// without consulting the private pending store or adding JSON fields (#537).
// The terse model-facing stderr warning continues to omit review identifiers.
// The user redeems it explicitly; only the exact command may then pass once.
// ===========================================================================

/// Where these tests pin the pending-exception store.
///
/// `src/pending_exceptions.rs` prefers `$HOME/.config/dcg/` only when that
/// directory ALREADY exists, and otherwise falls back to `dirs::config_dir()`
/// — `~/.config` on Linux but `~/Library/Application Support` on macOS. These
/// tests use a fresh tempdir HOME where `.config/dcg` does not pre-exist, so
/// without pinning the store lands where the assertions do not look: the tests
/// passed on CI (ubuntu) and failed on macOS. Pin the path explicitly rather
/// than teaching the helper to search both locations, which would let a real
/// misconfiguration pass unnoticed.
fn pending_exceptions_path(home: &std::path::Path) -> std::path::PathBuf {
    home.join(".config/dcg/pending_exceptions.jsonl")
}

/// Companion store for redeemed allow-once entries; same rationale.
fn allow_once_path(home: &std::path::Path) -> std::path::PathBuf {
    home.join(".config/dcg/allow_once.jsonl")
}

/// Apply both store overrides to a spawned dcg invocation.
fn pin_exception_stores(cmd: &mut Command, home: &std::path::Path) {
    cmd.env("DCG_PENDING_EXCEPTIONS_PATH", pending_exceptions_path(home))
        .env("DCG_ALLOW_ONCE_PATH", allow_once_path(home))
        .env("DCG_SELF_HEAL_HOOK", "0");
}

fn extract_allow_once_code_from_pending_store(home: &std::path::Path) -> Option<String> {
    let pending_path = pending_exceptions_path(home);
    let content = std::fs::read_to_string(&pending_path).ok()?;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
            if let Some(code) = val["short_code"].as_str() {
                if code.len() >= 5 {
                    return Some(code.to_string());
                }
            }
        }
    }
    None
}

/// Keep the hook and the human's CLI review in the same isolated directory.
fn codex_review_test_command(home: &std::path::Path) -> Command {
    let tmp = home.join("tmp");
    std::fs::create_dir_all(&tmp).expect("create isolated temp directory");
    let config_path = home.join("config.toml");
    std::fs::write(&config_path, "").expect("write isolated config");

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("TMPDIR", &tmp)
        .env("TEMP", &tmp)
        .env("TMP", &tmp)
        .env("NO_COLOR", "1")
        .env("DCG_CONFIG", &config_path)
        .env("DCG_ALLOWLIST_SYSTEM_PATH", "")
        .env("DCG_SELF_HEAL_HOOK", "0")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .env("DCG_HEREDOC_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .env("DCG_AST_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .current_dir(home);
    pin_exception_stores(&mut cmd, home);
    cmd
}

/// Feed a Codex payload to dcg; never execute its command text.
fn run_codex_in_home(command: &str, home: &std::path::Path, hook_args: &[&str]) -> HookOutcome {
    run_codex_tool_in_home("Bash", command, home, hook_args)
}

fn run_codex_tool_in_home(
    tool_name: &str,
    command: &str,
    home: &std::path::Path,
    hook_args: &[&str],
) -> HookOutcome {
    let mut payload: serde_json::Value =
        serde_json::from_str(&build_codex_payload(command)).expect("Codex payload");
    payload["cwd"] = serde_json::json!(home);
    payload["tool_name"] = serde_json::json!(tool_name);
    let payload = payload.to_string();

    let mut child = codex_review_test_command(home)
        .args(hook_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn Codex hook");
    child
        .stdin
        .as_mut()
        .expect("hook stdin")
        .write_all(payload.as_bytes())
        .expect("write Codex payload");
    let output = child.wait_with_output().expect("wait for Codex hook");
    HookOutcome {
        stdout: output.stdout,
        stderr: output.stderr,
        exit_code: output.status.code().unwrap_or(-1),
        stdin_sent: payload.into_bytes(),
        home_dir: home.to_path_buf(),
    }
}

/// Read the supported review instruction, not dcg's private store or stderr.
fn codex_reason_allow_once_code(outcome: &HookOutcome) -> Option<String> {
    let json = outcome.stdout_json();
    let reason = json["hookSpecificOutput"]["permissionDecisionReason"].as_str()?;
    let (_, instruction) = reason.split_once("in their own terminal with: dcg allow-once ")?;
    let code = instruction.split_whitespace().next()?;
    (code.len() >= 5 && code.bytes().all(|byte| byte.is_ascii_digit())).then(|| code.to_string())
}

#[test]
fn codex_deny_creates_pending_exception_with_code() {
    let home = tempfile::tempdir().expect("tempdir");
    let outcome = run_codex_in_home("git reset --hard HEAD~1", home.path(), &[]);

    assert!(outcome.is_codex_block_shape(), "block expected\n{outcome}");

    let code = codex_reason_allow_once_code(&outcome)
        .unwrap_or_else(|| panic!("Codex reason must expose the review code\n{outcome}"));
    assert_eq!(
        extract_allow_once_code_from_pending_store(home.path()).as_deref(),
        Some(code.as_str()),
        "Codex reason must expose the persisted identifier\n{outcome}"
    );
}

fn assert_codex_allow_once_round_trip(
    tool_name: &str,
    command: &str,
    changed_commands: &[&str],
    hook_args: &[&str],
    redeem_args: &[&str],
) {
    let home = tempfile::tempdir().expect("tempdir");
    let deny_outcome = run_codex_tool_in_home(tool_name, command, home.path(), hook_args);

    assert!(
        deny_outcome.is_codex_block_shape(),
        "initial Codex deny expected\n{deny_outcome}"
    );
    let allow_code = codex_reason_allow_once_code(&deny_outcome)
        .unwrap_or_else(|| panic!("Codex reason must expose the review code\n{deny_outcome}"));
    assert_eq!(
        extract_allow_once_code_from_pending_store(home.path()).as_deref(),
        Some(allow_code.as_str()),
        "surfaced identifier must refer to the persisted exact-command denial\n{deny_outcome}"
    );

    let mut review = codex_review_test_command(home.path());
    review.args(["allow-once", &allow_code]).args(redeem_args);
    let redeem_output = approval_terminal::run(&review, "y");
    assert!(
        redeem_output.status.success(),
        "allow-once redeem must succeed (exit 0), got exit {}\nstdout: {}\nstderr: {}",
        redeem_output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&redeem_output.stdout),
        String::from_utf8_lossy(&redeem_output.stderr),
    );

    // Altered targets and wrappers, even ones containing the original command,
    // must not borrow or consume its grant. Trailing whitespace also differs
    // in raw bytes despite being semantically equivalent.
    let whitespace_variant = format!("{command} ");
    for changed in changed_commands
        .iter()
        .copied()
        .chain(std::iter::once(whitespace_variant.as_str()))
    {
        let outcome = run_codex_tool_in_home(tool_name, changed, home.path(), hook_args);
        assert!(
            outcome.is_codex_block_shape(),
            "an altered command must remain denied after redemption\n{outcome}"
        );
    }

    let retry_outcome = run_codex_tool_in_home(tool_name, command, home.path(), hook_args);
    assert!(
        retry_outcome.is_allow_shape(),
        "after redemption, the exact Codex command must be allowed once\n{retry_outcome}"
    );

    let consumed_outcome = run_codex_tool_in_home(tool_name, command, home.path(), hook_args);
    assert!(
        consumed_outcome.is_codex_block_shape(),
        "the exact command must be denied again after consuming its single use\n{consumed_outcome}"
    );
}

#[test]
fn codex_allow_once_round_trip() {
    assert_codex_allow_once_round_trip(
        "Bash",
        "git reset --hard HEAD~1",
        &[
            "git reset --hard HEAD~2",
            "bash -c 'git reset --hard HEAD~1'",
            "echo \"$(git reset --hard HEAD~1)\"",
        ],
        &[],
        &["--single-use"],
    );
}

#[test]
fn codex_allow_once_powershell_wrapped_round_trip() {
    // Windows Codex command text is data: the test needs no PowerShell
    // executable and never runs either destructive operation.
    assert_codex_allow_once_round_trip(
        "Bash",
        r#""C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -Command 'git reset --hard HEAD~1'"#,
        &[
            r#""C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -Command 'git reset --hard HEAD~2'"#,
            "git reset --hard HEAD~1",
        ],
        &["hook"],
        // The documented command is also single-use when the flag is omitted.
        &[],
    );
}

#[test]
fn codex_allow_once_unknown_dialect_round_trip() {
    // launch-process leaves the dialect Unknown on every host, while turn_id
    // still identifies Codex. The PowerShell replay sees the executable sink;
    // it must not lose a grant consumed by the primary dialect's evaluation.
    assert_codex_allow_once_round_trip(
        "launch-process",
        "'git reset --hard HEAD~1' | iex",
        &["'git reset --hard HEAD~2' | iex"],
        &[],
        &["--single-use"],
    );
}

#[test]
fn codex_allow_once_unknown_computed_command_round_trip() {
    // Only the concrete PowerShell replay resolves this callee. Its derived
    // command spelling must neither borrow nor consume the original grant.
    assert_codex_allow_once_round_trip(
        "launch-process",
        "& ('gi'+'t') reset --hard HEAD~1",
        &[
            "& ('gi'+'t') reset --hard HEAD~2",
            "& 'git' reset --hard HEAD~1",
            "git reset --hard HEAD~1",
        ],
        &[],
        &["--single-use"],
    );
}

#[test]
fn codex_allow_once_preserves_raw_diagnostic_prefix() {
    // Diagnostic text is masked during rule matching. The grant still binds
    // to the entire raw input, including the inert diagnostic arguments.
    assert_codex_allow_once_round_trip(
        "Bash",
        "dcg test 'git reset --hard HEAD~2' && git reset --hard HEAD~1",
        &[
            "dcg test 'git reset --hard HEAD~3' && git reset --hard HEAD~1",
            "git reset --hard HEAD~1",
        ],
        &[],
        &["--single-use"],
    );
}

#[test]
fn codex_allow_once_tar_helper_binds_to_the_complete_invocation() {
    assert_codex_allow_once_round_trip(
        "Bash",
        "tar -cf backup.tar --checkpoint-action='exec=git reset --hard HEAD~1' payload",
        &[
            "git reset --hard HEAD~1",
            "tar -cf other.tar --checkpoint-action='exec=git reset --hard HEAD~1' payload",
            "tar -cf backup.tar --checkpoint-action='exec=git reset --hard HEAD~2' payload",
        ],
        &[],
        &["--single-use"],
    );
}

#[test]
fn codex_allow_once_unverified_tar_helper_round_trip() {
    assert_codex_allow_once_round_trip(
        "Bash",
        r#"tar -xf archive.tar --to-command="$HELPER""#,
        &[
            r#"tar -xf other.tar --to-command="$HELPER""#,
            r#"tar -xf archive.tar --to-command="$OTHER_HELPER""#,
        ],
        &[],
        &["--single-use"],
    );
}

fn assert_codex_denial_without_review_code(outcome: &HookOutcome) {
    assert!(
        outcome.is_codex_block_shape(),
        "failure to issue a review code must preserve the minimal Codex denial\n{outcome}"
    );
    let json = outcome.stdout_json();
    let reason = json["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .expect("denial reason");
    assert!(
        !reason.contains("dcg allow-once"),
        "a code-less denial must not advertise a redeemable instruction\n{outcome}"
    );
}

#[test]
fn codex_contended_pending_store_denies_without_review_code() {
    let home = make_hermetic_home();
    let pending = pending_exceptions_path(home.path());
    std::fs::create_dir_all(pending.parent().unwrap()).unwrap();
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&pending)
        .unwrap();
    fs2::FileExt::lock_exclusive(&lock).unwrap();
    let outcome = run_codex_in_home("git reset --hard HEAD~1", home.path(), &[]);
    fs2::FileExt::unlock(&lock).unwrap();
    assert!(
        outcome.is_codex_block_shape(),
        "fallback must deny\n{outcome}"
    );
    assert!(
        !outcome.stdout_str().contains("dcg allow-once"),
        "failed persistence must not advertise redemption\n{outcome}"
    );
    assert!(std::fs::read_to_string(pending).unwrap().trim().is_empty());
}

#[test]
fn codex_pending_store_error_preserves_codeless_denial() {
    let home = tempfile::tempdir().expect("tempdir");
    // A directory at the store's file path fails even with elevated test
    // privileges, unlike a platform-dependent read-only permissions fixture.
    std::fs::create_dir_all(pending_exceptions_path(home.path()))
        .expect("create unusable store path");

    let outcome = run_codex_in_home("git reset --hard HEAD~1", home.path(), &["hook"]);
    assert_codex_denial_without_review_code(&outcome);
    assert!(
        outcome.stderr_contains("could not record an allow-once code"),
        "store failure must leave a diagnostic while the command stays blocked\n{outcome}"
    );
}

// ===========================================================================
// P2.12 — Allowlist precedence under Codex (user tier)
//
// Verifies that allowlist entries produce silent allow (exit 0) under both
// protocols. Uses the user-tier allowlist at $HOME/.config/dcg/allowlist.toml
// since project-tier requires a .git root at CWD (not guaranteed in hermetic
// tests) and system-tier requires /etc (not writable).
// ===========================================================================

/// Helper: spawn dcg with a hermetic HOME that has an allowlist.toml.
fn run_with_user_allowlist(allowlist_toml: &str, command: &str, use_codex: bool) -> HookOutcome {
    let home = tempfile::tempdir().expect("tempdir");
    let config_dir = home.path().join(".config/dcg");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(config_dir.join("allowlist.toml"), allowlist_toml.as_bytes()).unwrap();

    let payload = if use_codex {
        build_codex_payload(command)
    } else {
        build_claude_payload(command)
    };
    let system_path = std::env::var("PATH").unwrap_or_default();

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", &system_path)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("TMPDIR", home.path().join("tmp"))
        .env("TEMP", home.path().join("tmp"))
        .env("TMP", home.path().join("tmp"))
        .env("NO_COLOR", "1")
        .env("DCG_ALLOWLIST_SYSTEM_PATH", "")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn");
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(payload.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    HookOutcome {
        stdout: output.stdout,
        stderr: output.stderr,
        exit_code: output.status.code().unwrap_or(-1),
        stdin_sent: payload.into_bytes(),
        home_dir: home.path().to_path_buf(),
    }
}

#[test]
fn allowlist_user_rule_allows_codex() {
    let allowlist = r#"
[[allow]]
rule = "core.git:reset-hard"
reason = "Team accepts this risk in CI"
"#;
    let outcome = run_with_user_allowlist(allowlist, "git reset --hard HEAD~1", true);
    assert!(
        outcome.is_allow_shape(),
        "user allowlist rule must produce silent allow under Codex\n{outcome}"
    );
}

#[test]
fn allowlist_user_rule_allows_claude() {
    let allowlist = r#"
[[allow]]
rule = "core.git:reset-hard"
reason = "Team accepts this risk in CI"
"#;
    let outcome = run_with_user_allowlist(allowlist, "git reset --hard HEAD~1", false);
    assert!(
        outcome.is_allow_shape(),
        "user allowlist rule must produce silent allow under Claude\n{outcome}"
    );
}

#[test]
fn allowlist_exact_command_allows_codex() {
    let allowlist = r#"
[[allow]]
exact_command = "git clean -fd"
reason = "Build script cleanup"
"#;
    let outcome = run_with_user_allowlist(allowlist, "git clean -fd", true);
    assert!(
        outcome.is_allow_shape(),
        "exact_command allowlist must produce silent allow under Codex\n{outcome}"
    );
}

#[test]
fn allowlist_exact_command_allows_claude() {
    let allowlist = r#"
[[allow]]
exact_command = "git clean -fd"
reason = "Build script cleanup"
"#;
    let outcome = run_with_user_allowlist(allowlist, "git clean -fd", false);
    assert!(
        outcome.is_allow_shape(),
        "exact_command allowlist must produce silent allow under Claude\n{outcome}"
    );
}

#[test]
fn allowlist_does_not_affect_unrelated_commands_codex() {
    let allowlist = r#"
[[allow]]
rule = "core.git:reset-hard"
reason = "Only allow reset-hard"
"#;
    // git clean -fd is NOT in the allowlist → should still be blocked
    let outcome = run_with_user_allowlist(allowlist, "git clean -fd", true);
    assert!(
        outcome.is_codex_block_shape(),
        "non-allowlisted command must still be blocked under Codex\n{outcome}"
    );
}

#[test]
fn allowlist_does_not_affect_unrelated_commands_claude() {
    let allowlist = r#"
[[allow]]
rule = "core.git:reset-hard"
reason = "Only allow reset-hard"
"#;
    let outcome = run_with_user_allowlist(allowlist, "git clean -fd", false);
    assert!(
        outcome.is_claude_block_shape(),
        "non-allowlisted command must still be blocked under Claude\n{outcome}"
    );
}

#[test]
fn allowlist_empty_file_still_blocks_codex() {
    let outcome = run_with_user_allowlist("", "git reset --hard HEAD~1", true);
    assert!(
        outcome.is_codex_block_shape(),
        "empty allowlist must still block under Codex\n{outcome}"
    );
}

#[test]
fn allowlist_cross_protocol_parity() {
    let allowlist = r#"
[[allow]]
rule = "core.git:reset-hard"
reason = "Accepted risk"
"#;
    let codex = run_with_user_allowlist(allowlist, "git reset --hard HEAD~1", true);
    let claude = run_with_user_allowlist(allowlist, "git reset --hard HEAD~1", false);

    assert!(codex.is_allow_shape(), "Codex must allow\n{codex}");
    assert!(claude.is_allow_shape(), "Claude must allow\n{claude}");
}

// ===========================================================================
// P2.6 — History entry persists across a normal Codex JSON denial
//
// Returning normally lets HistoryWriter::Drop flush the queued denial without
// the special-case process-exit path that Codex 0.144.x can treat as failure.
// ===========================================================================

#[test]
fn codex_deny_writes_history_entry_on_normal_exit() {
    let home = tempfile::tempdir().expect("tempdir");
    let db_path = home.path().join("codex-history.db");

    let config_dir = home.path().join(".config/dcg");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        b"[history]\nenabled = true\n",
    )
    .unwrap();

    let payload = build_codex_payload("git reset --hard HEAD~1");
    let system_path = std::env::var("PATH").unwrap_or_default();

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", &system_path)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("TMPDIR", home.path().join("tmp"))
        .env("TEMP", home.path().join("tmp"))
        .env("TMP", home.path().join("tmp"))
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .env("DCG_HISTORY_DB", &db_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn");
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(payload.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let outcome = HookOutcome {
        stdout: output.stdout,
        stderr: output.stderr,
        exit_code: output.status.code().unwrap_or(-1),
        stdin_sent: payload.into_bytes(),
        home_dir: home.path().to_path_buf(),
    };

    assert!(
        outcome.is_codex_block_shape(),
        "Codex deny expected\n{outcome}"
    );

    // Normal return runs Drop-based history flushing, so the DB exists with data.
    // SQLite's page size is 4096; a newly-created DB with schema + one row
    // may be exactly 4096 bytes (one page).
    assert!(
        db_path.exists(),
        "history DB must exist after normal Codex deny shutdown\n{outcome}"
    );
    let db_size = std::fs::metadata(&db_path).expect("stat history DB").len();
    assert!(
        db_size >= 4096,
        "history DB must contain at least one page (>= 4096 bytes), got {db_size}\n{outcome}"
    );
}

#[test]
fn codex_deny_with_history_disabled_still_emits_json() {
    let home = tempfile::tempdir().expect("tempdir");
    let config_dir = home.path().join(".config/dcg");
    std::fs::create_dir_all(&config_dir).unwrap();
    // Explicitly disable history
    std::fs::write(
        config_dir.join("config.toml"),
        b"[history]\nenabled = false\n",
    )
    .unwrap();

    let payload = build_codex_payload("git reset --hard HEAD~1");
    let system_path = std::env::var("PATH").unwrap_or_default();

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", &system_path)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("TMPDIR", home.path().join("tmp"))
        .env("TEMP", home.path().join("tmp"))
        .env("TMP", home.path().join("tmp"))
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn");
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(payload.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();

    assert_eq!(
        output.status.code().unwrap_or(-1),
        0,
        "Codex deny must exit normally with history disabled"
    );
    assert!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .is_ok_and(|json| json["hookSpecificOutput"]["permissionDecision"] == "deny"),
        "Codex deny must produce minimal JSON with history disabled"
    );
    assert!(
        !output.stderr.is_empty(),
        "Codex deny must still produce stderr with history disabled"
    );

    // No history DB should be created, neither at the current default
    // state-directory location nor at the pre-0.15 config-directory one.
    for default_db in [
        home.path().join(".local/state/dcg/history.db"),
        home.path().join(".config/dcg/history.db"),
    ] {
        assert!(
            !default_db.exists(),
            "no history DB should be created when history is disabled: {}",
            default_db.display()
        );
    }
}

#[test]
fn codex_rapid_fire_denies_all_persist_to_history() {
    let home = tempfile::tempdir().expect("tempdir");
    let db_path = home.path().join("rapid-history.db");

    let config_dir = home.path().join(".config/dcg");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        b"[history]\nenabled = true\n",
    )
    .unwrap();

    let system_path = std::env::var("PATH").unwrap_or_default();
    let commands = [
        "git reset --hard HEAD~1",
        "git reset --hard HEAD~2",
        "git clean -fd",
        "git push --force origin main",
        "git reset --hard HEAD~3",
    ];

    // Sequential rapid-fire: 5 Codex denies, each returning normally after
    // publishing its minimal JSON decision.
    for cmd in &commands {
        let payload = build_codex_payload(cmd);
        let mut child = Command::new(dcg_binary())
            .env_clear()
            .env("PATH", &system_path)
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("TMPDIR", home.path().join("tmp"))
            .env("TEMP", home.path().join("tmp"))
            .env("TMP", home.path().join("tmp"))
            .env("NO_COLOR", "1")
            .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
            .env("DCG_HISTORY_DB", &db_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");

        {
            let stdin = child.stdin.as_mut().unwrap();
            stdin.write_all(payload.as_bytes()).unwrap();
        }
        let output = child.wait_with_output().unwrap();
        assert_eq!(
            output.status.code().unwrap_or(-1),
            0,
            "Codex deny must exit normally for '{cmd}'"
        );
        assert!(
            serde_json::from_slice::<serde_json::Value>(&output.stdout)
                .is_ok_and(|json| { json["hookSpecificOutput"]["permissionDecision"] == "deny" }),
            "Codex deny must emit minimal JSON for '{cmd}'"
        );
    }

    // All 5 entries should have been flushed by normal process shutdown.
    assert!(
        db_path.exists(),
        "history DB must exist after 5 rapid-fire Codex denies"
    );
    let db_size = std::fs::metadata(&db_path).expect("stat history DB").len();
    // With 5 entries, the DB should be at least one page (4096 bytes)
    assert!(
        db_size >= 4096,
        "history DB with 5 entries must be >= 4096 bytes, got {db_size}"
    );
}

#[test]
fn codex_deny_history_write_protected_dir_no_panic() {
    let home = tempfile::tempdir().expect("tempdir");
    let config_dir = home.path().join(".config/dcg");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        b"[history]\nenabled = true\n",
    )
    .unwrap();

    // Point DCG_HISTORY_DB at a path inside a read-only directory
    let readonly_dir = home.path().join("readonly");
    std::fs::create_dir_all(&readonly_dir).unwrap();
    let db_path = readonly_dir.join("history.db");
    // Make the directory read-only so DB creation fails. This premise is
    // Unix-only: on Windows the read-only *attribute* on a directory does NOT
    // prevent creating files inside it, so we skip the read-only setup there.
    // The assertions below (exit 0, JSON deny, stderr present, no panic) hold whether or
    // not the history write fails, so on Windows the test still exercises
    // deny-without-panic with history writes succeeding.
    #[cfg(unix)]
    {
        let mut perms = std::fs::metadata(&readonly_dir).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&readonly_dir, perms).unwrap();
    }

    let payload = build_codex_payload("git reset --hard HEAD~1");
    let system_path = std::env::var("PATH").unwrap_or_default();

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", &system_path)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("TMPDIR", home.path().join("tmp"))
        .env("TEMP", home.path().join("tmp"))
        .env("TMP", home.path().join("tmp"))
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .env("DCG_HISTORY_DB", &db_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn");
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(payload.as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();

    // Must still return normally with a JSON denial even if history fails.
    assert_eq!(
        output.status.code().unwrap_or(-1),
        0,
        "Codex deny must exit normally even when history DB creation fails"
    );
    assert!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .is_ok_and(|json| json["hookSpecificOutput"]["permissionDecision"] == "deny"),
        "Codex deny JSON must survive history DB failure"
    );
    assert!(
        !output.stderr.is_empty(),
        "Codex deny must produce stderr even when history fails"
    );
    // Must not contain panic
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("panicked at"),
        "must not panic when history write fails\nstderr: {stderr}"
    );

    // Restore permissions for cleanup.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&readonly_dir).unwrap().permissions();
        perms.set_mode(perms.mode() | 0o700);
        std::fs::set_permissions(&readonly_dir, perms).unwrap();
    }
}

// ===========================================================================
// Hermetic HOME isolation + P2.14 Parallel test runner isolation
//
// Meta-tests that validate the test infrastructure itself. Without these,
// a subtle mistake in hermetic HOME helpers could cause flaky failures only
// on multi-core CI runners.
// ===========================================================================

#[test]
fn smoke_hermetic_home_isolates_pending_exceptions() {
    let outcome = run_codex_hook("git reset --hard HEAD~1");
    assert!(outcome.is_codex_block_shape(), "block expected\n{outcome}");

    let pending_dir = outcome.home_dir.join(".config/dcg/pending");
    if pending_dir.exists() {
        let entries: Vec<_> = std::fs::read_dir(&pending_dir)
            .expect("failed to read pending dir")
            .collect();
        assert!(
            !entries.is_empty(),
            "pending dir exists but is empty — expected pending exception entry"
        );
    }
    if let Ok(real_home) = std::env::var("HOME") {
        assert_ne!(
            PathBuf::from(&real_home),
            outcome.home_dir,
            "hermetic HOME must differ from real HOME"
        );
    }
}

// ---------------------------------------------------------------------------
// P2.14.1 — Spawn-storm: 16 parallel Codex denies, each isolated
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::needless_collect)]
fn parallel_spawn_storm_no_cross_contamination() {
    let n = 16;
    let outcomes: Vec<HookOutcome> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..n)
            .map(|_| s.spawn(|| run_codex_hook("git reset --hard HEAD~1")))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    // All N must be Codex block shape
    for (i, o) in outcomes.iter().enumerate() {
        assert!(
            o.is_codex_block_shape(),
            "spawn {i}: expected Codex block shape\n{o}"
        );
    }

    // All N must have DISTINCT hermetic HOMEs
    let homes: std::collections::HashSet<_> = outcomes.iter().map(|o| o.home_dir.clone()).collect();
    assert_eq!(
        homes.len(),
        n,
        "all {n} spawns must use distinct hermetic HOMEs, got {} unique",
        homes.len()
    );

    // Each pending store (if present) must have exactly 1 entry
    for (i, o) in outcomes.iter().enumerate() {
        let pending_dir = o.home_dir.join(".config/dcg/pending");
        if pending_dir.exists() {
            let entries: Vec<_> = std::fs::read_dir(&pending_dir)
                .expect("read pending dir")
                .filter_map(std::result::Result::ok)
                .collect();
            assert_eq!(
                entries.len(),
                1,
                "spawn {i}: pending dir must have exactly 1 entry, found {}",
                entries.len()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// P2.14.2 — Sequential vs parallel equivalence
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::needless_collect)]
fn sequential_vs_parallel_codex_denies_exit_normally() {
    let cmd = "git clean -fd";
    let n = 8;

    // Sequential
    let seq_codes: Vec<i32> = (0..n).map(|_| run_codex_hook(cmd).exit_code).collect();

    // Parallel
    let par_codes: Vec<i32> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..n)
            .map(|_| s.spawn(|| run_codex_hook(cmd).exit_code))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    // All must be identical normal exits; block semantics live in stdout JSON.
    for code in &seq_codes {
        assert_eq!(*code, 0, "sequential deny must exit normally");
    }
    for code in &par_codes {
        assert_eq!(*code, 0, "parallel deny must exit normally");
    }
}

// ---------------------------------------------------------------------------
// P2.14.3 — Real HOME not touched by hermetic tests
// ---------------------------------------------------------------------------

/// Redirecting the home directory must relocate every file dcg writes.
///
/// Asserted positively — the writes land inside the redirected home — because
/// the earlier form (real-home mtime unchanged) returned early wherever `HOME`
/// is unset, i.e. on every Windows host, which is the one platform where the
/// redirection did not work: dcg resolved the profile through the known-folder
/// API and ignored `USERPROFILE`, so a sandboxed run rewrote the operator's real
/// `~\.claude\settings.json` and minted allow-once grants in the real store
/// (bd-b2b1). Only `HOME`/`USERPROFILE` are set, no `APPDATA`: the profile
/// variable alone has to be enough, as `HOME` is on POSIX.
#[test]
fn redirected_home_receives_every_hook_write() {
    let home = make_hermetic_home();
    let claude_dir = home.path().join(".claude");
    std::fs::create_dir_all(&claude_dir).unwrap();
    let settings = claude_dir.join("settings.json");
    std::fs::write(&settings, "{}").unwrap();

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        // A build-tree binary self-heals only on explicit request (bd-r0j4).
        .env("DCG_SELF_HEAL_HOOK", "1")
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("failed to spawn dcg process");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            with_payload_cwd(
                &build_claude_payload("git reset --hard HEAD~1"),
                home.path(),
            )
            .as_bytes(),
        )
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("\"permissionDecision\":\"deny\""),
        "expected a deny; stdout={stdout} stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Self-heal repaired the settings file in the redirected profile.
    let healed = std::fs::read_to_string(&settings).unwrap();
    assert!(
        healed.contains("PreToolUse") && healed.contains("dcg"),
        "self-heal must write the redirected profile's settings.json, got: {healed}"
    );

    // The deny's pending record was written somewhere under the redirected home.
    let mut stack = vec![home.path().to_path_buf()];
    let mut pending = None;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .file_name()
                .is_some_and(|n| n == "pending_exceptions.jsonl")
            {
                pending = Some(path);
            }
        }
    }
    let pending =
        pending.expect("pending_exceptions.jsonl must be written under the redirected home");
    assert!(
        std::fs::read_to_string(&pending)
            .unwrap()
            .contains("git reset --hard HEAD~1"),
        "pending record at {} must hold the denied command",
        pending.display()
    );
}

/// A dcg run from its build tree must not take over the user's hook (bd-r0j4).
///
/// Self-heal used to register whichever binary ran in hook mode. A `cargo
/// run` or piped repro with the real HOME replaced the installed dcg in the
/// real settings with a `debug/dcg` build; after the build tree was cleaned the
/// hook named a missing file and every command ran unguarded. With self-heal
/// left at its default, the build-tree binary still evaluates and denies, and
/// the settings file stays byte-identical.
#[test]
fn build_tree_binary_never_replaces_the_installed_hook() {
    let home = make_hermetic_home();
    let claude_dir = home.path().join(".claude");
    std::fs::create_dir_all(&claude_dir).unwrap();
    let settings = claude_dir.join("settings.json");
    let installed = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{ "type": "command", "command": "dcg" }]
      }
    ]
  }
}
"#;
    std::fs::write(&settings, installed).unwrap();

    let mut cmd = Command::new(dcg_binary());
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("NO_COLOR", "1")
        .env("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("failed to spawn dcg process");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            with_payload_cwd(
                &build_claude_payload("git reset --hard HEAD~1"),
                home.path(),
            )
            .as_bytes(),
        )
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("\"permissionDecision\":\"deny\""),
        "the build-tree binary must still deny; stderr={stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(&settings).unwrap(),
        installed,
        "a build-tree binary rewrote the installed hook; stderr={stderr}"
    );
    assert!(!stderr.contains("repaired automatically"), "{stderr}");
}

// ---------------------------------------------------------------------------
// P2.14.4 — Mixed protocol parallel: Codex + Claude in same storm
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::needless_collect)]
fn parallel_mixed_protocol_storm() {
    let n = 8; // 8 Codex + 8 Claude = 16 total
    let cmd = "git reset --hard HEAD~1";

    let (codex_outcomes, claude_outcomes): (Vec<HookOutcome>, Vec<HookOutcome>) =
        std::thread::scope(|s| {
            let codex_handles: Vec<_> = (0..n).map(|_| s.spawn(|| run_codex_hook(cmd))).collect();
            let claude_handles: Vec<_> = (0..n).map(|_| s.spawn(|| run_claude_hook(cmd))).collect();

            let codex: Vec<_> = codex_handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect();
            let claude: Vec<_> = claude_handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect();
            (codex, claude)
        });

    for (i, o) in codex_outcomes.iter().enumerate() {
        assert!(
            o.is_codex_block_shape(),
            "parallel Codex {i}: expected block shape\n{o}"
        );
    }
    for (i, o) in claude_outcomes.iter().enumerate() {
        assert!(
            o.is_claude_block_shape(),
            "parallel Claude {i}: expected block shape\n{o}"
        );
    }

    // All 16 homes must be distinct
    let all_homes: std::collections::HashSet<_> = codex_outcomes
        .iter()
        .chain(claude_outcomes.iter())
        .map(|o| o.home_dir.clone())
        .collect();
    assert_eq!(
        all_homes.len(),
        n * 2,
        "all 16 spawns must use distinct HOMEs, got {} unique",
        all_homes.len()
    );
}

// ==========================================================================
// P2.8: Heredoc-extracted destructive command blocked under Codex
//
// Proves dcg's Tier 3 heredoc/inline-script analysis works identically under
// the Codex minimal-JSON output path as under Claude's extended JSON path.
// ==========================================================================

/// Build a Codex payload with proper JSON escaping for commands containing newlines.
fn build_codex_payload_raw(command: &str) -> String {
    let escaped = command
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!(
        r#"{{"session_id":"s","turn_id":"turn-test-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"{escaped}"}},"tool_use_id":"call_test"}}"#
    )
}

/// Build a Claude payload with proper JSON escaping for commands containing newlines.
fn build_claude_payload_raw(command: &str) -> String {
    let escaped = command
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    format!(
        r#"{{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"{escaped}"}},"tool_use_id":"toolu_01TEST"}}"#
    )
}

/// Run dcg with a Codex payload for a command that may contain newlines.
fn run_codex_heredoc(command: &str) -> HookOutcome {
    let payload = build_codex_payload_raw(command);
    // These assertions prove extraction and protocol behavior, not the
    // production latency budget. Under the test harness, dozens of fresh dcg
    // subprocesses start in parallel and cold AST/regex initialization can
    // legitimately consume the 50 ms production budget before JavaScript
    // matching begins. Give this parser proof a deterministic budget; the
    // dedicated performance tests continue to enforce hook latency.
    run_hook_raw(
        payload.as_bytes(),
        &[
            ("DCG_HEREDOC_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS),
            ("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS),
        ],
    )
}

/// Run dcg with a Claude payload for a command that may contain newlines.
fn run_claude_heredoc(command: &str) -> HookOutcome {
    let payload = build_claude_payload_raw(command);
    run_hook_raw(
        payload.as_bytes(),
        &[
            ("DCG_HEREDOC_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS),
            ("DCG_HOOK_TIMEOUT_MS", SEMANTIC_TEST_TIMEOUT_MS),
        ],
    )
}

#[test]
fn heredoc_python_shutil_rmtree_codex_deny() {
    // Non-temp target: #455 gave the recursive-delete rule the same temp
    // carve-out `rm -rf /tmp/data` has always had, and these tests are about
    // the hook protocol shape rather than which paths the rule covers.
    let cmd = r#"python3 -c "import shutil; shutil.rmtree('/home/example/project')""#;
    let o = run_codex_hook(cmd);
    assert!(
        o.is_codex_block_shape(),
        "python shutil.rmtree should be blocked under Codex\n{o}"
    );
    assert!(
        o.stderr_contains("heredoc.python"),
        "stderr should mention heredoc.python pack\n{o}"
    );
    assert!(
        o.stderr_contains("shutil_rmtree"),
        "stderr should mention shutil_rmtree pattern\n{o}"
    );
}

#[test]
fn heredoc_python_shutil_rmtree_claude_deny() {
    // Non-temp target: #455 gave the recursive-delete rule the same temp
    // carve-out `rm -rf /tmp/data` has always had, and these tests are about
    // the hook protocol shape rather than which paths the rule covers.
    let cmd = r#"python3 -c "import shutil; shutil.rmtree('/home/example/project')""#;
    let o = run_claude_hook(cmd);
    assert!(
        o.is_claude_block_shape(),
        "python shutil.rmtree should be blocked under Claude\n{o}"
    );
    let json = o.stdout_json();
    let rule_id = json["hookSpecificOutput"]["ruleId"].as_str().unwrap_or("");
    assert_eq!(
        rule_id, "heredoc.python:shutil_rmtree",
        "ruleId should be heredoc.python:shutil_rmtree\n{o}"
    );
    assert_eq!(
        json["hookSpecificOutput"]["permissionDecision"].as_str(),
        Some("deny"),
        "permissionDecision should be deny\n{o}"
    );
    assert_eq!(
        json["hookSpecificOutput"]["packId"].as_str(),
        Some("heredoc.python"),
        "packId should be heredoc.python\n{o}"
    );
}

#[test]
fn heredoc_javascript_fs_rmsync_codex_deny() {
    let cmd = "node <<EOF\nconst fs = require('fs');\nfs.rmSync('/etc', { recursive: true });\nEOF";
    let o = run_codex_heredoc(cmd);
    assert!(
        o.is_codex_block_shape(),
        "node fs.rmSync heredoc should be blocked under Codex\n{o}"
    );
    assert!(
        o.stderr_contains("heredoc.javascript"),
        "stderr should mention heredoc.javascript pack\n{o}"
    );
    assert!(
        o.stderr_contains("fs_rmsync"),
        "stderr should mention fs_rmsync pattern\n{o}"
    );
}

#[test]
fn heredoc_javascript_fs_rmsync_claude_deny() {
    let cmd = "node <<EOF\nconst fs = require('fs');\nfs.rmSync('/etc', { recursive: true });\nEOF";
    let o = run_claude_heredoc(cmd);
    assert!(
        o.is_claude_block_shape(),
        "node fs.rmSync heredoc should be blocked under Claude\n{o}"
    );
    let json = o.stdout_json();
    let rule_id = json["hookSpecificOutput"]["ruleId"].as_str().unwrap_or("");
    assert!(
        rule_id.starts_with("heredoc.javascript:fs_rmsync"),
        "ruleId should start with heredoc.javascript:fs_rmsync, got: {rule_id}\n{o}"
    );
    assert_eq!(
        json["hookSpecificOutput"]["packId"].as_str(),
        Some("heredoc.javascript"),
        "packId should be heredoc.javascript\n{o}"
    );
}

#[test]
fn heredoc_python_cross_protocol_parity() {
    // Non-temp target: #455 gave the recursive-delete rule the same temp
    // carve-out `rm -rf /tmp/data` has always had, and these tests are about
    // the hook protocol shape rather than which paths the rule covers.
    let cmd = r#"python3 -c "import shutil; shutil.rmtree('/home/example/project')""#;
    let codex = run_codex_hook(cmd);
    let claude = run_claude_hook(cmd);

    assert!(codex.is_codex_block_shape(), "Codex must block\n{codex}");
    assert!(
        claude.is_claude_block_shape(),
        "Claude must block\n{claude}"
    );

    let json = claude.stdout_json();
    let claude_rule = json["hookSpecificOutput"]["ruleId"].as_str().unwrap_or("");
    let claude_pack = json["hookSpecificOutput"]["packId"].as_str().unwrap_or("");

    assert!(
        codex.stderr_contains(claude_pack),
        "Codex stderr must mention same pack '{claude_pack}' as Claude JSON\n\
         Codex stderr: {}\nClaude JSON: {}",
        codex.stderr_str(),
        claude.stdout_str()
    );
    let pattern_part = claude_rule.split(':').next_back().unwrap_or("");
    assert!(
        codex.stderr_contains(pattern_part),
        "Codex stderr must mention same pattern '{pattern_part}' from Claude ruleId '{claude_rule}'\n\
         Codex stderr: {}",
        codex.stderr_str()
    );
}

#[test]
fn heredoc_javascript_cross_protocol_parity() {
    let cmd = "node <<EOF\nconst fs = require('fs');\nfs.rmSync('/etc', { recursive: true });\nEOF";
    let codex = run_codex_heredoc(cmd);
    let claude = run_claude_heredoc(cmd);

    assert!(codex.is_codex_block_shape(), "Codex must block\n{codex}");
    assert!(
        claude.is_claude_block_shape(),
        "Claude must block\n{claude}"
    );

    let json = claude.stdout_json();
    let claude_pack = json["hookSpecificOutput"]["packId"].as_str().unwrap_or("");

    assert!(
        codex.stderr_contains(claude_pack),
        "Codex stderr must mention same pack '{claude_pack}' as Claude JSON\n\
         Codex stderr: {}\nClaude JSON: {}",
        codex.stderr_str(),
        claude.stdout_str()
    );
}

#[test]
fn heredoc_node_inline_exec_codex_deny() {
    let cmd = r#"node -e "require('child_process').execSync('rm -rf /')""#;
    let o = run_codex_hook(cmd);
    assert!(
        o.is_codex_block_shape(),
        "node -e with child_process execSync should be blocked under Codex\n{o}"
    );
    assert!(
        o.stderr_contains("heredoc.") || o.stderr_contains("core.filesystem"),
        "stderr should identify either the inline-script detector or the authoritative filesystem rule\n{o}"
    );
}

#[test]
fn heredoc_safe_python_codex_allows() {
    let cmd = r#"python3 -c "print('hello world')""#;
    let o = run_codex_hook(cmd);
    assert!(
        o.is_allow_shape(),
        "safe python one-liner should be allowed\n{o}"
    );
}
