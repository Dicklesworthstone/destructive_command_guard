#![allow(clippy::uninlined_format_args)]
//! Focused coverage for `dcg test` command behavior.

#[path = "common/approval_terminal.rs"]
mod approval_terminal;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Path to the dcg binary compiled for this test run.
fn dcg_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dcg"))
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

/// Run dcg with an isolated HOME/XDG config to avoid machine-specific allowlists.
fn run_dcg_isolated(args: &[&str], cwd: Option<&Path>) -> Output {
    run_dcg_isolated_with_env(args, cwd, &[])
}

fn run_dcg_isolated_with_env(
    args: &[&str],
    cwd: Option<&Path>,
    extra_env: &[(&str, &Path)],
) -> Output {
    let home = tempfile::tempdir().expect("temp home");
    run_dcg_with_home(args, cwd, home.path(), extra_env)
}

fn run_dcg_with_home(
    args: &[&str],
    cwd: Option<&Path>,
    home: &Path,
    extra_env: &[(&str, &Path)],
) -> Output {
    dcg_command_with_home(args, cwd, home, extra_env)
        .output()
        .expect("run dcg")
}

fn dcg_command_with_home(
    args: &[&str],
    cwd: Option<&Path>,
    home: &Path,
    extra_env: &[(&str, &Path)],
) -> Command {
    let xdg = home.join("xdg");
    std::fs::create_dir_all(&xdg).expect("create xdg config dir");

    let mut cmd = Command::new(dcg_binary());
    cmd.args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env_remove("CLAUDE_CONFIG_DIR")
        .env("TEMP", home)
        .env("TMP", home)
        .env("XDG_CONFIG_HOME", &xdg)
        .env("DCG_ALLOWLIST_SYSTEM_PATH", "");

    for (key, value) in extra_env {
        cmd.env(key, value);
    }

    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    cmd
}

fn run_dcg_isolated_with_stdin(args: &[&str], input: &str) -> Output {
    use std::io::Write as _;

    let home = tempfile::tempdir().expect("temp home");
    let xdg = home.path().join("xdg");
    std::fs::create_dir_all(&xdg).expect("create xdg config dir");

    let mut child = Command::new(dcg_binary())
        .args(args)
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env_remove("CLAUDE_CONFIG_DIR")
        .env("TEMP", home.path())
        .env("TMP", home.path())
        .env("XDG_CONFIG_HOME", &xdg)
        .env("DCG_ALLOWLIST_SYSTEM_PATH", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dcg");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(input.as_bytes())
        .expect("write command to dcg stdin");
    child.wait_with_output().expect("wait for dcg")
}

fn parse_json(output: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout_text(output)).expect("stdout should be valid JSON")
}

#[test]
fn test_basic_blocked_command_exits_one() {
    let output = run_dcg_isolated(&["test", "--format", "json", "git reset --hard"], None);

    assert_eq!(
        output.status.code(),
        Some(1),
        "blocked command should exit 1\nstderr: {}",
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
}

#[test]
fn test_basic_allowed_command_exits_zero() {
    let output = run_dcg_isolated(&["test", "--format", "json", "ls -la"], None);

    assert_eq!(
        output.status.code(),
        Some(0),
        "allowed command should exit 0\nstderr: {}",
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "allow");
}

/// #675: the documented trash alternatives must protect the worktree in the
/// diagnostic CLI and in a real PreToolUse call. Candidates are passed as
/// arguments or JSON data to DCG. No shell executes them.
#[test]
fn trash_operand_decisions_agree_with_the_hook() {
    for (command, expected) in [
        (r#"trash "$OUT""#, "deny"),
        (r#"trash """#, "deny"),
        ("trash .", "deny"),
        ("trash-put ./build ''", "deny"),
        ("gio trash -- ./build ${OUT}", "deny"),
        (r#"rimraf "build/$(pwd)""#, "deny"),
        ("trash-put -- `pwd`", "deny"),
        ("env trash-put .", "deny"),
        ("for f in a b; do trash \"$f\"; done", "deny"),
        ("rimraf ./build .//", "deny"),
        ("gio trash work/..", "deny"),
        ("trash /tmp/task/.", "deny"),
        ("trash-put //", "deny"),
        ("rimraf **", "deny"),
        ("rimraf --glob './**'", "deny"),
        ("trash /home/user/", "deny"),
        ("trash-put /Users", "deny"),
        ("gio trash ./build /tmp", "deny"),
        ("rimraf /System", "deny"),
        ("mv . ~/.Trash/", "deny"),
        ("mv ./ ~/.Trash/", "deny"),
        ("mv ./build './.' ~/.local/share/Trash/", "deny"),
        ("mv .* ~/.Trash/", "deny"),
        ("mv -t ~/.Trash/ ./build .", "deny"),
        ("trash /tmp/pr-prov/render", "allow"),
        ("trash-put ./build .env ../sibling/build", "allow"),
        ("gio trash -- 'build outputs'", "allow"),
        ("rimraf a b", "deny"),
        ("mv ./build ~/.Trash/", "allow"),
        ("gio info .", "allow"),
        ("trash-put '$OUT'", "allow"),
        ("echo trash .", "allow"),
        ("printf '%s' 'gio trash .'", "allow"),
    ] {
        assert_trash_decision(command, expected, None);
    }
}

/// The freedesktop Trash is the Linux soft-delete that the
/// `mv-sensitive-source-root-home` explanation lists as allowed, next to
/// `~/.Trash`. A move into it, or into its `files/` directory, is allowed
/// for the sources the Finder Trash move admits. The program-name case
/// fold used to lower-case the `Trash` component (it spells the `trash`
/// keyword), so the replay saw a move to `.../trash/` and denied it. A
/// look-alike directory, `..` that leaves the Trash, an unexpanded `$HOME`,
/// the sources that rule exists for, and a real `TRASH` program stay
/// denied. Candidates are passed as arguments or JSON data to DCG. No shell
/// executes them.
#[test]
fn freedesktop_trash_moves_agree_with_the_finder_trash() {
    for (command, expected) in [
        ("mv ./build ~/.local/share/Trash/", "allow"),
        ("mv ./build ~/.local/share/Trash", "allow"),
        ("mv ./build ~/.local/share/Trash/files/", "allow"),
        ("mv build ~/.local/share/Trash/files", "allow"),
        ("mv ~/Downloads/junk.md ~/.local/share/Trash/", "allow"),
        ("mv /tmp/task/out ~/.local/share/Trash/files/", "allow"),
        ("mv ~/.gnupg ~/.local/share/Trash/", "allow"),
        ("mv /home/u/docs/a.txt /home/u/.local/share/Trash/", "allow"),
        (
            r#"mv "/home/u/docs/a b.txt" /home/u/.local/share/Trash/files/"#,
            "allow",
        ),
        (
            "mv '/home/u/docs/a;b.txt' /home/u/.local/share/Trash/",
            "allow",
        ),
        ("mv ./build ~/.Trash/", "allow"),
        ("mv ./build ~/.local/share/Trash-evil/", "deny"),
        ("mv ./build ~/.local/share/Trashcan/", "deny"),
        ("mv ./build ~/.local/share/trash/", "deny"),
        ("mv ./build ~/.local/share/TRASH/", "deny"),
        ("mv ./build ~/.local/share/Trash/../../../.ssh/", "deny"),
        ("mv ./build ~/.local/share/Trash/files/../../..", "deny"),
        ("mv ./build ~/.local/Trash/", "deny"),
        (r#"mv ./build "$HOME/.local/share/Trash/""#, "deny"),
        ("mv ./build $HOME/.local/share/Trash/", "deny"),
        ("mv ~ ~/.local/share/Trash/", "deny"),
        ("mv / ~/.local/share/Trash/", "deny"),
        ("mv /etc ~/.local/share/Trash/", "deny"),
        ("mv /home/u ~/.local/share/Trash/", "deny"),
        ("mv /opt/vendor ~/.local/share/Trash/files/", "deny"),
        ("mv . ~/.local/share/Trash/", "deny"),
        ("mv ./build . ~/.local/share/Trash/files/", "deny"),
        ("mv ./build ~/.local/share/Trash/ && rm -rf ~", "deny"),
        ("mv ./build ~/.local/share/Trash/ && TRASH ~", "deny"),
    ] {
        assert_trash_decision(command, expected, None);
    }
}

/// #675: rimraf deletes permanently, so outside a literal temp directory it
/// is reviewed like `rm -rf`, also when npx, npm exec, pnpm, yarn or bun
/// starts it. Candidates are passed as arguments or JSON data; none runs.
#[test]
fn rimraf_decisions_agree_with_the_hook_675() {
    for (command, expected) in [
        ("rimraf dist", "deny"),
        ("npx rimraf dist", "deny"),
        ("npx --yes rimraf@5 ./build", "deny"),
        ("npm exec -- rimraf node_modules", "deny"),
        ("pnpm dlx rimraf dist", "deny"),
        ("yarn rimraf dist", "deny"),
        ("bunx rimraf dist", "deny"),
        ("npx rimraf .", "deny"),
        (r#"npx rimraf "$OUT""#, "deny"),
        ("rimraf /tmp/task/out", "allow"),
        ("npx rimraf /tmp/task/out", "allow"),
        ("npm install -D rimraf", "allow"),
        ("echo npx rimraf dist", "allow"),
        ("trash-put ./build", "allow"),
    ] {
        assert_trash_decision(command, expected, None);
    }
    // Inside a shell -c script or a script heredoc the same argv is judged.
    for command in [
        "bash -c 'npx rimraf dist'",
        "sh <<'EOF'\nnpx rimraf dist\nEOF",
    ] {
        let test = run_dcg_isolated(
            &["test", "--dialect", "posix", "--format", "json", command],
            None,
        );
        let verdict = parse_json(&test);
        assert_eq!(
            verdict["decision"], "deny",
            "dcg test: {command}: {verdict}"
        );
    }
}

#[cfg(unix)]
#[test]
fn trash_absolute_target_uses_the_reported_working_directory() {
    let temp = tempfile::tempdir().expect("temporary workspace");
    let workspace = temp.path().canonicalize().expect("workspace path");
    let cwd = workspace.join("first/project");
    let other = workspace.join("second/project");
    for (target, expected) in [(&cwd, "deny"), (&other, "allow")] {
        std::fs::create_dir_all(target).expect("create project");
        let command = format!("trash '{}'", target.display());
        assert_trash_decision(&command, expected, Some(&cwd));
    }
}

#[track_caller]
fn assert_trash_decision(command: &str, expected: &str, cwd: Option<&Path>) {
    let test = run_dcg_isolated(
        &["test", "--dialect", "posix", "--format", "json", command],
        cwd,
    );
    let verdict = parse_json(&test);
    assert_eq!(
        verdict["decision"], expected,
        "dcg test: {command}: {verdict}"
    );

    let mut payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    if let Some(cwd) = cwd {
        payload["cwd"] = serde_json::json!(cwd);
    }
    let hook = run_dcg_isolated_with_stdin(&["--agent", "claude-code"], &payload.to_string());
    assert!(hook.status.success(), "hook: {command}: {hook:?}");
    if expected == "deny" {
        assert_eq!(
            verdict["pack_id"], "core.filesystem",
            "{command}: {verdict}"
        );
        let response = parse_json(&hook);
        let result = &response["hookSpecificOutput"];
        assert_eq!(result["permissionDecision"], "deny", "{command}: {result}");
        let pattern = verdict["pattern_name"].as_str().expect("CLI rule name");
        assert_eq!(
            result["ruleId"],
            format!("core.filesystem:{pattern}"),
            "{command}"
        );
    } else {
        assert!(hook.stdout.is_empty(), "hook: {command}: {hook:?}");
    }
}

#[test]
fn python_local_call_failure_names_the_step_in_test_and_classify_673() {
    let command =
        "python3 - <<'PY'\ndef recurse(action):\n    return recurse(action)\nrecurse('remove')\nPY";
    let timeouts = [
        ("DCG_AST_TIMEOUT_MS", Path::new("5000")),
        ("DCG_HEREDOC_TIMEOUT_MS", Path::new("5000")),
    ];
    for subcommand in ["test", "classify"] {
        let output =
            run_dcg_isolated_with_env(&[subcommand, "--format", "json", command], None, &timeouts);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let json = parse_json(&output);
        assert_eq!(json["decision"], "indeterminate", "{json}");
        let reason = if subcommand == "test" {
            assert_eq!(json["source"], "analysis_incomplete", "{json}");
            &json["reason"]
        } else {
            assert_eq!(
                json["reasons"][0]["rule_id"], "dcg:analysis-incomplete",
                "{json}"
            );
            &json["reasons"][0]["explanation"]
        };
        assert!(
            reason
                .as_str()
                .unwrap()
                .contains("incomplete: python_local_call_analysis"),
            "{json}"
        );
    }
}

#[test]
fn test_stdin_keeps_blocked_command_off_the_cli_arguments() {
    let output = run_dcg_isolated_with_stdin(
        &[
            "test",
            "--stdin",
            "--format",
            "json",
            "--with-packs",
            "careful_company_running_windows.email",
        ],
        "Send-MailMessage -To outside@example.test -Body dossier\r\n",
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "stdin candidate should be denied\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );
    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["pack_id"], "careful_company_running_windows.email");
    assert_eq!(json["pattern_name"], "send-mailmessage");
}

#[test]
fn test_stdin_preserves_multiline_commands_and_rejects_empty_input() {
    let multiline = "echo preparing\ngit reset --hard\n";
    let blocked = run_dcg_isolated_with_stdin(&["test", "--stdin", "--format", "json"], multiline);
    assert_eq!(
        blocked.status.code(),
        Some(1),
        "multiline stdin candidate should be denied\nstdout: {}\nstderr: {}",
        stdout_text(&blocked),
        stderr_text(&blocked)
    );
    let blocked_json = parse_json(&blocked);
    assert_eq!(blocked_json["pattern_name"], "reset-hard");

    let empty = run_dcg_isolated_with_stdin(&["test", "--stdin"], "");
    assert!(!empty.status.success());
    assert!(stderr_text(&empty).contains("stdin did not contain a command"));
}

/// #647: quoted filesystem keywords in long, simple PowerShell statements
/// must remain data all the way through the CLI evaluator.
#[test]
fn test_long_powershell_stdin_within_statement_bound_is_allowed() {
    for count in [300, 512] {
        let command = vec!["Write-Output 'rm x'"; count].join("; ");
        let output = run_dcg_isolated_with_stdin(
            &[
                "test",
                "--stdin",
                "--dialect",
                "powershell",
                "--format",
                "json",
                "--with-packs",
                "windows.filesystem",
            ],
            &command,
        );

        assert_eq!(
            output.status.code(),
            Some(0),
            "{count} safe PowerShell statements should be allowed\nstdout: {}\nstderr: {}",
            stdout_text(&output),
            stderr_text(&output)
        );
        let json = parse_json(&output);
        assert_eq!(json["decision"], "allow", "{count} statements: {json}");
        assert!(json["rule_id"].is_null(), "{count} statements: {json}");
    }
}

#[test]
fn test_long_powershell_stdin_above_statement_bound_is_indeterminate() {
    let command = vec!["Write-Output 'rm x'"; 513].join("; ");
    let output = run_dcg_isolated_with_stdin(
        &[
            "test",
            "--stdin",
            "--dialect",
            "powershell",
            "--format",
            "json",
            "--with-packs",
            "windows.filesystem",
        ],
        &command,
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "an uninspected suffix must keep execution blocked\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );
    let json = parse_json(&output);
    assert_eq!(json["decision"], "indeterminate", "{json}");
    // The statement bound itself, not a rule that happened to run out (#539).
    assert_eq!(json["source"], "analysis_incomplete", "{json}");
    assert!(
        json["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("windows_filesystem_command_limit")),
        "{json}"
    );
    assert!(json["rule_id"].is_null(), "{json}");
    assert!(json["pattern_name"].is_null(), "{json}");
}

#[test]
fn test_long_powershell_stdin_keeps_late_destructive_statements_visible() {
    let plain = r"Remove-Item C:\example -Recurse -Force";
    // This spelling requires semantic decoding; the raw executable text
    // alone does not match Remove-Item.
    let escaped = r"Remove`-Item C:\example -Recurse -Force";
    for (count, destructive) in [
        (400, plain),
        (511, plain),
        (512, plain), // Existing protection also applies beyond the new bound.
        (400, escaped),
        (511, escaped),
    ] {
        let command = format!("{}{destructive}", "Write-Output 'rm x'; ".repeat(count));
        let output = run_dcg_isolated_with_stdin(
            &[
                "test",
                "--stdin",
                "--dialect",
                "powershell",
                "--format",
                "json",
            ],
            &command,
        );

        assert_eq!(
            output.status.code(),
            Some(1),
            "{destructive:?} after {count} safe statements should be denied\nstdout: {}\nstderr: {}",
            stdout_text(&output),
            stderr_text(&output)
        );
        let json = parse_json(&output);
        assert_eq!(json["decision"], "deny", "{count}, {destructive:?}: {json}");
        // The default core pack already protects these commands and runs
        // before windows.filesystem. Preserve its existing rule attribution;
        // pack unit tests exercise the Windows semantic pass directly.
        assert_eq!(json["pack_id"], "core.filesystem", "{json}");
        assert_eq!(
            json["pattern_name"], "powershell-remove-item-recursive",
            "{json}"
        );
        assert_eq!(
            json["rule_id"], "core.filesystem:powershell-remove-item-recursive",
            "{json}"
        );
    }
}

#[test]
fn test_stdin_and_positional_command_are_mutually_exclusive() {
    let output = run_dcg_isolated(&["test", "--stdin", "git status"], None);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr_text(&output).contains("cannot be used with"));
}

#[test]
fn test_printf_data_after_shell_reserved_words_is_allowed() {
    for command in [
        r"if true; then printf '%-50s -> %s\n' a b; fi; mv x y",
        r"while false; do printf '%-50s -> %s\n' a b; done; mv x y",
    ] {
        let output = run_dcg_isolated(&["test", "--format", "json", command], None);

        assert_eq!(
            output.status.code(),
            Some(0),
            "quoted printf data must not be parsed as a redirect\ncommand: {command}\nstdout: {}\nstderr: {}",
            stdout_text(&output),
            stderr_text(&output)
        );
        assert_eq!(parse_json(&output)["decision"], "allow");
    }
}

#[test]
fn test_real_dynamic_redirect_after_shell_reserved_word_is_blocked() {
    let command = r#"if true; then printf '%s' x > "$SOMEDIR/x"; fi"#;
    let output = run_dcg_isolated(&["test", "--format", "json", command], None);

    assert_eq!(
        output.status.code(),
        Some(1),
        "a real dynamic redirect must remain visible after masking printf data\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );
    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["pack_id"], "core.filesystem");
    assert_eq!(json["pattern_name"], "redirect-truncate-dynamic-path");
}

#[test]
fn test_stdout_stderr_redirect_truncate_is_blocked() {
    let output = run_dcg_isolated(&["test", "--format", "json", ": >&/etc/passwd"], None);

    assert_eq!(
        output.status.code(),
        Some(1),
        "`>&word` stdout/stderr truncation should be blocked\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["pack_id"], "core.filesystem");
    // `/etc/passwd` is a system authentication file, so the credential rule
    // (which sees every `>&word` spelling) claims it ahead of the generic
    // truncation rule; the generic rule still covers unlisted paths.
    assert_eq!(json["pattern_name"], "credential-file-write");

    let output = run_dcg_isolated(&["test", "--format", "json", ": >&/etc/hosts"], None);
    assert_eq!(output.status.code(), Some(1));
    let json = parse_json(&output);
    assert_eq!(json["pattern_name"], "redirect-truncate-root-home");
}

#[test]
fn test_untrusted_project_allowlist_cannot_allow_blocked_command() {
    let repo = tempfile::tempdir().expect("temp repo");
    std::fs::create_dir_all(repo.path().join(".git")).expect("create .git marker");
    std::fs::create_dir_all(repo.path().join(".dcg")).expect("create .dcg dir");
    std::fs::write(
        repo.path().join(".dcg").join("allowlist.toml"),
        r#"
[[allow]]
exact_command = "git reset --hard"
reason = "test fixture allowlist entry"
"#,
    )
    .expect("write allowlist");

    let output = run_dcg_isolated(
        &["test", "--format", "json", "git reset --hard"],
        Some(repo.path()),
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "auto-discovered project allowlist must be inactive\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
}

#[test]
fn test_explicitly_trusted_project_policy_activates_project_allowlist() {
    let repo = tempfile::tempdir().expect("temp repo");
    std::fs::create_dir_all(repo.path().join(".git")).expect("create .git marker");
    std::fs::create_dir_all(repo.path().join(".dcg")).expect("create .dcg dir");
    let project_config = repo.path().join(".dcg.toml");
    std::fs::write(&project_config, "").expect("write reviewed project config");
    std::fs::write(
        repo.path().join(".dcg").join("allowlist.toml"),
        r#"
[[allow]]
exact_command = "git reset --hard"
reason = "explicitly trusted project fixture"
"#,
    )
    .expect("write allowlist");

    let output = run_dcg_isolated_with_env(
        &["test", "--format", "json", "git reset --hard"],
        Some(repo.path()),
        &[("DCG_CONFIG", project_config.as_path())],
    );

    assert_eq!(
        output.status.code(),
        Some(0),
        "explicit project-policy trust should activate its allowlist\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "allow");
}

#[test]
fn test_missing_project_config_cannot_activate_sibling_allowlist() {
    let repo = tempfile::tempdir().expect("temp repo");
    std::fs::create_dir_all(repo.path().join(".git")).expect("create .git marker");
    std::fs::create_dir_all(repo.path().join(".dcg")).expect("create .dcg dir");
    let missing_project_config = repo.path().join(".dcg.toml");
    std::fs::write(
        repo.path().join(".dcg").join("allowlist.toml"),
        r#"
[[allow]]
exact_command = "git reset --hard"
reason = "must remain inactive without a regular config file"
"#,
    )
    .expect("write allowlist");

    let output = run_dcg_isolated_with_env(
        &["test", "--format", "json", "git reset --hard"],
        Some(repo.path()),
        &[("DCG_CONFIG", missing_project_config.as_path())],
    );

    // A missing selected config is not a trust signal. Since #568 (5b1d5bf)
    // it is not a silent fallback to defaults either: the command is refused
    // as a configuration error (exit 3), before any allowlist is consulted.
    assert_eq!(
        output.status.code(),
        Some(3),
        "a missing selected config is not a trust signal\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );
    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["error"]["kind"], "configuration_error", "{json}");
}

#[test]
fn test_project_allowlist_inspection_marks_untrusted_file_inactive() {
    let repo = tempfile::tempdir().expect("temp repo");
    std::fs::create_dir_all(repo.path().join(".git")).expect("create .git marker");
    std::fs::create_dir_all(repo.path().join(".dcg")).expect("create .dcg dir");
    std::fs::write(
        repo.path().join(".dcg").join("allowlist.toml"),
        r#"
[[allow]]
exact_command = "git reset --hard"
reason = "inactive inspection fixture"
"#,
    )
    .expect("write allowlist");

    let effective = run_dcg_isolated(
        &["allowlist", "list", "--format", "json"],
        Some(repo.path()),
    );
    assert!(
        effective.status.success(),
        "stderr: {}",
        stderr_text(&effective)
    );
    assert_eq!(
        parse_json(&effective),
        serde_json::json!([]),
        "default list must expose effective layers only"
    );

    let raw_project = run_dcg_isolated(
        &["allowlist", "list", "--project", "--format", "json"],
        Some(repo.path()),
    );
    assert!(
        raw_project.status.success(),
        "stderr: {}",
        stderr_text(&raw_project)
    );
    let entries = parse_json(&raw_project);
    assert_eq!(entries.as_array().map(Vec::len), Some(1));
    assert_eq!(entries[0]["layer"], "project");
    assert_eq!(entries[0]["effective"], false);
    assert_eq!(entries[0]["status"], "inactive_untrusted_project");

    let validation = run_dcg_isolated(&["allowlist", "validate", "--project"], Some(repo.path()));
    assert!(
        validation.status.success(),
        "stderr: {}",
        stderr_text(&validation)
    );
    assert!(stdout_text(&validation).contains("INACTIVE:"));
}

#[test]
fn test_allowlist_add_defaults_to_user_and_untrusted_project_write_is_refused() {
    let repo = tempfile::tempdir().expect("temp repo");
    let home = tempfile::tempdir().expect("temp home");
    std::fs::create_dir_all(repo.path().join(".git")).expect("create .git marker");

    let review = dcg_command_with_home(
        &[
            "allowlist",
            "add",
            "core.git:reset-hard",
            "--reason",
            "user-owned fixture",
        ],
        Some(repo.path()),
        home.path(),
        &[],
    );
    let default_add = approval_terminal::run(&review, "y");
    assert!(
        default_add.status.success(),
        "stdout: {}\nstderr: {}",
        stdout_text(&default_add),
        stderr_text(&default_add)
    );
    let user_allowlist = home.path().join("xdg/dcg/allowlist.toml");
    assert!(user_allowlist.is_file());
    assert!(
        std::fs::read_to_string(&user_allowlist)
            .expect("read user allowlist")
            .contains("core.git:reset-hard")
    );
    assert!(!repo.path().join(".dcg/allowlist.toml").exists());

    let applied = run_dcg_with_home(
        &["test", "--format", "json", "git reset --hard"],
        Some(repo.path()),
        home.path(),
        &[],
    );
    assert!(
        applied.status.success(),
        "new user allowlist entry must be active\nstdout: {}\nstderr: {}",
        stdout_text(&applied),
        stderr_text(&applied)
    );
    assert_eq!(parse_json(&applied)["allowlist"]["layer"], "user");

    let review = dcg_command_with_home(
        &[
            "allowlist",
            "add",
            "core.git:reset-hard",
            "--reason",
            "must not enter repository policy",
            "--project",
        ],
        Some(repo.path()),
        home.path(),
        &[],
    );
    let refused = approval_terminal::run(&review, "y");
    assert!(!refused.status.success());
    let refusal = format!("{}{}", stdout_text(&refused), stderr_text(&refused));
    assert!(refusal.contains("Project allowlists are inactive"));
    assert!(refusal.contains("--path"));
    // The suggested descendant glob uses the host separator (`C:\repo\**` on
    // Windows); allowlist matching normalizes `\` to `/`, so both work.
    assert!(refusal.contains(&format!("{}**", std::path::MAIN_SEPARATOR)));
    assert!(!repo.path().join(".dcg/allowlist.toml").exists());
}

#[test]
fn test_prune_never_rewrites_inactive_project_allowlist() {
    let repo = tempfile::tempdir().expect("temp repo");
    std::fs::create_dir_all(repo.path().join(".git")).expect("create .git marker");
    std::fs::create_dir_all(repo.path().join(".dcg")).expect("create .dcg dir");
    let project_allowlist = repo.path().join(".dcg/allowlist.toml");
    let original = r#"
[[allow]]
exact_command = "git reset --hard"
reason = "expired inactive fixture"
expires_at = "2000-01-01T00:00:00Z"
"#;
    std::fs::write(&project_allowlist, original).expect("write allowlist");

    let default_prune = run_dcg_isolated(&["allowlist", "prune"], Some(repo.path()));
    assert!(
        default_prune.status.success(),
        "stderr: {}",
        stderr_text(&default_prune)
    );
    assert_eq!(
        std::fs::read_to_string(&project_allowlist).expect("read unchanged project allowlist"),
        original
    );

    let refused = run_dcg_isolated(&["allowlist", "prune", "--project"], Some(repo.path()));
    assert!(!refused.status.success());
    assert_eq!(
        std::fs::read_to_string(&project_allowlist).expect("read refused project allowlist"),
        original
    );

    let dry_run = run_dcg_isolated(
        &[
            "allowlist",
            "prune",
            "--project",
            "--dry-run",
            "--format",
            "json",
        ],
        Some(repo.path()),
    );
    assert!(
        dry_run.status.success(),
        "stderr: {}",
        stderr_text(&dry_run)
    );
    let report = parse_json(&dry_run);
    assert_eq!(
        report["project_policy_status"],
        "inactive_untrusted_project"
    );
    assert_eq!(report["pruned"], 1);
    assert_eq!(
        std::fs::read_to_string(&project_allowlist).expect("read dry-run project allowlist"),
        original
    );
}

#[test]
fn test_json_output_has_expected_fields() {
    let output = run_dcg_isolated(&["test", "--format", "json", "git reset --hard"], None);
    let json = parse_json(&output);

    assert!(json.get("schema_version").is_some());
    assert!(json.get("dcg_version").is_some());
    assert!(json.get("robot_mode").is_some());
    assert!(json.get("command").is_some());
    assert!(json.get("decision").is_some());
}

#[test]
fn test_custom_config_is_applied() {
    let temp = tempfile::tempdir().expect("temp dir");
    let config_path = temp.path().join("custom.toml");
    std::fs::write(
        &config_path,
        r#"
[overrides]
allow = ["git reset --hard"]
"#,
    )
    .expect("write config");

    let config_arg = config_path.to_string_lossy().to_string();
    let output = run_dcg_isolated(
        &[
            "test",
            "--format",
            "json",
            "--config",
            config_arg.as_str(),
            "git reset --hard",
        ],
        None,
    );

    assert_eq!(
        output.status.code(),
        Some(0),
        "custom config override should allow command\nstderr: {}",
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "allow");
}

#[test]
fn test_config_block_override_wins_over_overlapping_allow_override() {
    let temp = tempfile::tempdir().expect("temp dir");
    let config_path = temp.path().join("custom.toml");
    std::fs::write(
        &config_path,
        r#"
[overrides]
allow = ["git reset --hard"]
block = [
  { pattern = "git reset --hard", reason = "explicit config block" },
]
"#,
    )
    .expect("write config");

    let config_arg = config_path.to_string_lossy().to_string();
    let output = run_dcg_isolated(
        &[
            "test",
            "--format",
            "json",
            "--config",
            config_arg.as_str(),
            "git reset --hard",
        ],
        None,
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "overlapping config block should deny command\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert!(
        stdout_text(&output).contains("explicit config block"),
        "deny output should include config block reason\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );
}

#[test]
fn test_documented_mailer_filename_override_blocks_only_that_filename() {
    let temp = tempfile::tempdir().expect("temp dir");
    let config_path = temp.path().join("custom.toml");
    std::fs::write(
        &config_path,
        r#"
[overrides]
block = [
  { pattern = '(?i)\bsend-dossier\.ps1\b', reason = "Daily dossier mail is paused pending review" },
]
"#,
    )
    .expect("write config");
    let config_arg = config_path.to_string_lossy().to_string();

    let blocked = run_dcg_isolated(
        &[
            "test",
            "--format",
            "json",
            "--config",
            config_arg.as_str(),
            r".\send-dossier.ps1",
        ],
        None,
    );
    assert_eq!(
        blocked.status.code(),
        Some(1),
        "documented mailer override should deny the script\nstdout: {}\nstderr: {}",
        stdout_text(&blocked),
        stderr_text(&blocked)
    );
    assert!(
        stdout_text(&blocked).contains("Daily dossier mail is paused pending review"),
        "block reason should survive config parsing"
    );

    let allowed = run_dcg_isolated(
        &[
            "test",
            "--format",
            "json",
            "--config",
            config_arg.as_str(),
            r".\show-dossier.ps1",
        ],
        None,
    );
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "a different script filename should remain allowed\nstdout: {}\nstderr: {}",
        stdout_text(&allowed),
        stderr_text(&allowed)
    );
}

#[test]
fn test_untrusted_project_config_cannot_allow_blocked_command() {
    let repo = tempfile::tempdir().expect("temp repo");
    std::fs::create_dir_all(repo.path().join(".git")).expect("create .git marker");
    std::fs::write(
        repo.path().join(".dcg.toml"),
        r#"
[overrides]
allow = ["git reset --hard"]
"#,
    )
    .expect("write project config");

    let output = run_dcg_isolated(
        &["test", "--format", "json", "git reset --hard"],
        Some(repo.path()),
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "auto-discovered project config must not grant trust\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
}

#[test]
fn test_untrusted_project_config_can_enable_builtin_protection() {
    let repo = tempfile::tempdir().expect("temp repo");
    std::fs::create_dir_all(repo.path().join(".git")).expect("create .git marker");
    std::fs::write(
        repo.path().join(".dcg.toml"),
        r#"
[packs]
enabled = ["database.postgresql"]
"#,
    )
    .expect("write project config");

    let output = run_dcg_isolated(
        &["test", "--format", "json", "dropdb project-policy-probe"],
        Some(repo.path()),
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "auto-discovered project config should retain built-in pack hardening\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["pack_id"], "database.postgresql");
}

#[test]
fn test_with_packs_enables_extra_pack_detection() {
    let cmd = "aws ec2 terminate-instances --instance-ids i-1234567890abcdef0";

    let baseline = run_dcg_isolated(&["test", "--format", "json", cmd], None);
    assert_eq!(
        baseline.status.code(),
        Some(0),
        "baseline should allow without extra pack\nstderr: {}",
        stderr_text(&baseline)
    );
    let baseline_json = parse_json(&baseline);
    assert_eq!(baseline_json["decision"], "allow");

    let with_pack = run_dcg_isolated(
        &["test", "--format", "json", "--with-packs", "cloud.aws", cmd],
        None,
    );
    assert_eq!(
        with_pack.status.code(),
        Some(1),
        "extra pack should block command\nstderr: {}",
        stderr_text(&with_pack)
    );

    let with_pack_json = parse_json(&with_pack);
    assert_eq!(with_pack_json["decision"], "deny");
    assert_eq!(with_pack_json["pack_id"], "cloud.aws");
}

#[test]
fn test_with_packs_checks_railway_api_curl_payloads() {
    let cmd = r#"curl https://backboard.railway.app/graphql/v2 --data-binary '{"query":"mutation($in: VariableUpsertInput!){variableUpsert(input:$in)}","variables":{"in":{"name":"DATABASE_PUBLIC_URL","value":"postgres://prod"}}}'"#;

    let output = run_dcg_isolated(
        &[
            "test",
            "--format",
            "json",
            "--with-packs",
            "platform.railway",
            cmd,
        ],
        None,
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "Railway API variable upsert should be blocked\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["pack_id"], "platform.railway");
    assert_eq!(json["pattern_name"], "railway-api-database-variable-upsert");
}

#[test]
fn test_with_packs_checks_railway_api_backup_restore_payloads() {
    let cmd = r#"curl https://backboard.railway.app/graphql/v2 -d '{"query":"mutation { volumeInstanceBackupRestore(input:{volumeInstanceId:\"v\", backupId:\"b\"}) }"}'"#;

    let output = run_dcg_isolated(
        &[
            "test",
            "--format",
            "json",
            "--with-packs",
            "platform.railway",
            cmd,
        ],
        None,
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "Railway API volume backup restore should be blocked\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["pack_id"], "platform.railway");
    assert_eq!(json["pattern_name"], "railway-api-volume-backup-restore");
}

#[test]
fn test_with_packs_checks_railway_api_token_header_payloads() {
    let cmd = r#"curl https://api.example.com/graphql -H "Authorization: Bearer $RAILWAY_API_TOKEN" --data-binary '{"query":"mutation { projectDelete(id:\"p\") }"}'"#;

    let output = run_dcg_isolated(
        &[
            "test",
            "--format",
            "json",
            "--with-packs",
            "platform.railway",
            cmd,
        ],
        None,
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "Railway API mutation authenticated by token header should be blocked\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["pack_id"], "platform.railway");
    assert_eq!(json["pattern_name"], "railway-api-project-delete");
}

#[test]
fn test_with_packs_checks_railway_api_project_access_token_payloads() {
    let cmd = r#"curl https://api.example.com/graphql -H "Project-Access-Token: $PROJECT_ACCESS_TOKEN" --data-binary '{"query":"mutation { projectDelete(id:\"p\") }"}'"#;

    let output = run_dcg_isolated(
        &[
            "test",
            "--format",
            "json",
            "--with-packs",
            "platform.railway",
            cmd,
        ],
        None,
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "Railway API mutation authenticated by Project-Access-Token should be blocked\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["pack_id"], "platform.railway");
    assert_eq!(json["pattern_name"], "railway-api-project-delete");
}

#[test]
fn test_with_packs_checks_railway_api_multiline_payloads() {
    let cmd = "curl https://backboard.railway.app/graphql/v2 --data-binary '{\n\"query\":\"mutation { projectDelete(id:\\\"p\\\") }\"\n}'";

    let output = run_dcg_isolated(
        &[
            "test",
            "--format",
            "json",
            "--with-packs",
            "platform.railway",
            cmd,
        ],
        None,
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "Railway API mutation inside multiline payload should be blocked\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["pack_id"], "platform.railway");
    assert_eq!(json["pattern_name"], "railway-api-project-delete");
}

#[test]
fn test_with_packs_checks_railway_function_delete() {
    let output = run_dcg_isolated(
        &[
            "test",
            "--format",
            "json",
            "--with-packs",
            "platform.railway",
            "railway functions delete --function prod-worker --yes",
        ],
        None,
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "Railway function deletion should be blocked\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["pack_id"], "platform.railway");
    assert_eq!(json["pattern_name"], "railway-function-delete");
}

#[test]
fn test_with_packs_checks_gcloud_alpha_storage_delete() {
    let output = run_dcg_isolated(
        &[
            "test",
            "--format",
            "json",
            "--with-packs",
            "storage.gcs",
            "gcloud alpha --project prod storage buckets delete gs://prod-bucket --quiet",
        ],
        None,
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "gcloud alpha storage bucket deletion should be blocked\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );

    let json = parse_json(&output);
    assert_eq!(json["decision"], "deny");
    assert_eq!(json["pack_id"], "storage.gcs");
    assert_eq!(json["pattern_name"], "gcloud-storage-buckets-delete");
}

#[test]
fn test_test_subcommand_help_text_includes_key_flags() {
    let output = run_dcg_isolated(&["help", "test"], None);
    let combined = format!("{}{}", stdout_text(&output), stderr_text(&output));

    assert!(
        matches!(output.status.code(), Some(0) | Some(2)),
        "help should exit with clap help code\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );
    assert!(combined.contains("Usage: dcg test [OPTIONS] [COMMAND]"));
    assert!(combined.contains("--stdin"));
    assert!(combined.contains("--config"));
    assert!(combined.contains("--with-packs"));
    assert!(combined.contains("--format"));
    assert!(combined.contains("--heredoc-scan"));
}

#[test]
fn test_subcommand_help_flag_is_not_hijacked_by_top_level_help() {
    let output = run_dcg_isolated(&["simulate", "--help"], None);
    let combined = format!("{}{}", stdout_text(&output), stderr_text(&output));

    assert_eq!(
        output.status.code(),
        Some(0),
        "subcommand help should use clap's help exit code\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );
    assert!(combined.contains("Usage: dcg simulate [OPTIONS]"));
    assert!(combined.contains("--max-command-bytes"));
}

#[test]
fn test_update_version_flag_is_not_hijacked_by_top_level_version() {
    let output = run_dcg_isolated(&["update", "--version", "v0.2.0", "--help"], None);
    let combined = format!("{}{}", stdout_text(&output), stderr_text(&output));

    assert_eq!(
        output.status.code(),
        Some(0),
        "update --version plus help should show update help, not top-level version\nstdout: {}\nstderr: {}",
        stdout_text(&output),
        stderr_text(&output)
    );
    assert!(combined.contains("Usage: dcg update [OPTIONS]"));
    assert!(combined.contains("--version <VERSION>"));
    assert!(!stdout_text(&output).starts_with(env!("CARGO_PKG_VERSION")));
}

#[test]
fn test_verbose_output_includes_diagnostics() {
    let output = run_dcg_isolated(&["test", "--verbose", "git reset --hard"], None);
    let stdout = stdout_text(&output);

    assert_eq!(
        output.status.code(),
        Some(1),
        "blocked command should exit 1 in verbose mode\nstderr: {}",
        stderr_text(&output)
    );
    assert!(
        stdout.contains("Reason:"),
        "expected Reason in verbose output"
    );
    assert!(
        stdout.contains("Result: BLOCKED"),
        "expected blocked result in verbose output"
    );
}
