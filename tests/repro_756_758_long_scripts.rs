//! #756: a written JavaScript file with a few hundred arrow functions used the
//! whole hook budget, because each of its lines parsed the script again.
//! #758: about 14 KB of prose in a heredoc exhausted the 100,000-step search of
//! `core.filesystem:redirect-truncate-root-home`, though it holds no redirect.
//! Commands are data only; nothing is run.

use destructive_command_guard::evaluator::{
    EvaluationResult, evaluate_command_with_pack_order_at_path_in_dialect,
};
use destructive_command_guard::hook::refine_shell_dialect;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, LayeredAllowlist};
use std::io::Write;
use std::process::{Command, Stdio};

/// The default pack set, read as the hook reads a `Bash` command.
fn evaluate(cmd: &str) -> EvaluationResult {
    let config = Config::default();
    let enabled_packs = config.enabled_pack_ids();
    let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let keyword_index = REGISTRY
        .build_enabled_keyword_index(&ordered_packs)
        .expect("keyword index should build for enabled pack set");
    evaluate_command_with_pack_order_at_path_in_dialect(
        cmd,
        &REGISTRY.collect_enabled_keywords(&enabled_packs),
        &ordered_packs,
        Some(&keyword_index),
        &config.overrides.compile(),
        &LayeredAllowlist::default(),
        &config.heredoc_settings(),
        None,
        refine_shell_dialect(cmd, ShellDialect::Posix),
    )
}

fn rule(result: &EvaluationResult) -> Option<&str> {
    result.pattern_info.as_ref()?.pattern_name.as_deref()
}

fn assert_allowed(cmd: &str) {
    let result = evaluate(cmd);
    assert!(
        !result.is_denied() && !result.is_indeterminate(),
        "{} bytes: rule={:?} stage={:?} regex_failure={:?} budget={}",
        cmd.len(),
        rule(&result),
        result.incomplete_stage,
        result.regex_failure,
        result.skipped_due_to_budget
    );
}

/// `dcg test`, without this host's own packs and with the time envelope the
/// other hook suites use: the JavaScript passes have 20 ms budgets of their
/// own, which an unoptimized build on a busy worker can use up. What a line of
/// arrows costs is counted in heredoc.rs instead. Returns decision and rule.
fn cli_decision(cmd: &str) -> (String, String) {
    let home = tempfile::tempdir().expect("isolated home");
    let mut child = Command::new(env!("CARGO_BIN_EXE_dcg"))
        .args(["test", "--stdin", "--dialect", "posix", "--format", "json"])
        .env_clear()
        .env("DCG_CUSTOM_PATHS", "")
        .env("DCG_ALLOWLIST_SYSTEM_PATH", "")
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env("DCG_NO_SELF_HEAL", "1")
        .env("DCG_HISTORY_DISABLED", "1")
        .env("DCG_HOOK_TIMEOUT_MS", "5000")
        .env("DCG_AST_TIMEOUT_MS", "5000")
        .env("DCG_HEREDOC_TIMEOUT_MS", "5000")
        .current_dir(home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn the classifier, never the command");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(cmd.as_bytes())
        .expect("write classifier input");
    let output = child.wait_with_output().expect("classifier response");
    let verdict: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("a JSON verdict");
    let text = |key: &str| verdict[key].as_str().unwrap_or_default().to_owned();
    (text("decision"), text("rule_id"))
}

fn prose_heredoc(lines: usize, rest: &str) -> String {
    let prose = "The quick brown fox reads the page.\n".repeat(lines);
    format!("python3 - <<'EOF'\nc = '''\n{prose}'''\nEOF\n{rest}")
}

#[test]
fn a_long_heredoc_before_a_second_interpreter_is_checked_issue_758() {
    for lines in [360, 400, 900] {
        assert_allowed(&prose_heredoc(lines, "python3 b.py"));
    }
}

#[test]
fn a_redirect_after_a_long_heredoc_still_denies_issue_758() {
    for (redirect, expected) in [
        ("echo x > /etc/hosts", "redirect-truncate-root-home"),
        ("echo x > /etc/passwd", "credential-file-write"),
        ("echo x >| /usr/lib/x", "redirect-truncate-root-home"),
        (
            "echo x > .git/config",
            "redirect-truncate-git-internals-relative",
        ),
        (
            "echo x >> .git/hooks/pre-commit",
            "redirect-append-git-internals-relative",
        ),
        ("echo x > \"$OUT\"", "redirect-truncate-dynamic-path"),
    ] {
        let result = evaluate(&prose_heredoc(20, redirect));
        assert!(result.is_denied(), "{redirect}");
        assert_eq!(rule(&result), Some(expected), "{redirect}");
    }
}

#[test]
fn a_written_script_with_many_arrows_is_checked_issue_756() {
    let written = |line: &str, lines: usize| {
        let body = line.repeat(lines);
        format!("cat > /tmp/x/a.js <<'EOF'\n{body}EOF\nnode /tmp/x/a.js")
    };
    let plain = "const add = (a, b) => a + b;\n";
    // 0.18.1 denies even one line of this script, as a redirect. It stays short
    // here because a long one still has a limit: at 200 lines an unoptimized
    // build used up the literal pass's 20 ms and could not finish.
    let template = "f((a) => `id-${a}`);\n";
    for (line, lines) in [(plain, 200), (template, 1), (template, 20)] {
        let (decision, rule) = cli_decision(&written(line, lines));
        assert_eq!(decision, "allow", "{lines} x {line}: {rule}");
    }
    let then_deletes = format!("{}\nrm -rf /etc/nginx", written(plain, 200));
    let (decision, rule) = cli_decision(&then_deletes);
    assert_eq!(decision, "deny");
    assert_eq!(rule, "core.filesystem:rm-rf-root-home");
}

#[test]
fn a_shell_that_reads_the_written_script_still_denies_issue_756() {
    // The same text run by a shell truncates `$OUT` on every line.
    let body = "const add = (a, b) => $OUT;\n".repeat(20);
    let written = |consumer: &str| {
        evaluate(&format!(
            "cat > /tmp/x/a.js <<'EOF'\n{body}EOF\n{consumer} /tmp/x/a.js"
        ))
    };
    assert!(!written("node").is_denied());
    assert!(written("bash").is_denied());
}
