//! Issue #696: ANSI-C $'...' escaped apostrophes must not hide later shell
//! commands, and redirects inside those quotes are literal data.
//! Covers the parser, the full POSIX evaluator, and the real PreToolUse hook.

use destructive_command_guard::context::{
    offset_is_quoted_data, sanitize_for_pattern_matching,
};
use destructive_command_guard::evaluator::evaluate_command_with_pack_order_at_path_in_dialect;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, LayeredAllowlist};

fn evaluate_posix(command: &str) -> destructive_command_guard::EvaluationResult {
    let config = Config::default();
    let packs = config.enabled_pack_ids();
    let keywords = REGISTRY.collect_enabled_keywords(&packs);
    let ordered = REGISTRY.expand_enabled_ordered(&packs);
    let index = REGISTRY
        .build_enabled_keyword_index(&ordered)
        .expect("default pack keyword index");
    let overrides = config.overrides.compile();
    let allowlists = LayeredAllowlist::default();
    let mut heredoc = config.heredoc_settings();
    heredoc.limits.timeout_ms = 5000;
    evaluate_command_with_pack_order_at_path_in_dialect(
        command,
        &keywords,
        &ordered,
        Some(&index),
        &overrides,
        &allowlists,
        &heredoc,
        None,
        ShellDialect::Posix,
    )
}

#[test]
fn ansi_c_quote_does_not_mask_executing_commands_after_argument() {
    for command in [
        r"echo $'it\'s' ; rm -rf /",
        r"echo $'\'' && rm -rf ~/",
        r"git commit -m $'it\'s' && git reset --hard",
        r"printf %s $'\'' ; git push --force origin main",
        r"grep -e $'\'' f ; git clean -fdx",
        r"echo $'it\'s' > /etc/passwd",
        r"echo $'\'' > .git/config",
        r"bash -c $'rm -rf /'",
    ] {
        let result = evaluate_posix(command);
        assert!(
            result.is_denied(),
            "real shell command or redirect was hidden: {command:?} -> {result:?}"
        );
    }
}

#[test]
fn ansi_c_quote_keeps_embedded_credential_like_text_literal() {
    for command in [
        r"git commit -m $'it\'s done\n\nCo-authored-by: A <a@example.com>\nSigned-off-by: B <b@example.com>'",
        r"python3 commit.py -m $'it\'s done\n\nCo-authored-by: A <a@example.com>\nSigned-off-by: B <b@example.com>' 2>&1 | tail -3",
        r"git commit -m $'it\'s done' -m $'Co-authored-by: A <a@example.com>\nSigned-off-by: B <b@example.com>'",
        r"mytool --msg $'it\'s <x>\nnext'",
        r"git commit -m $'its done\n\nCo-authored-by: A <a@example.com>\nSigned-off-by: B <b@example.com>'",
    ] {
        let result = evaluate_posix(command);
        assert!(
            result.is_allowed(),
            "quoted data was mistaken for a redirect: {command:?} -> {result:?}"
        );
    }
}

#[test]
fn ansi_c_quote_parser_keeps_live_suffix_and_quoted_redirect_separate() {
    for command in [
        r"echo $'it\'s' ; rm -rf /",
        r"git commit -m $'it\'s' && git reset --hard",
    ] {
        let suffix = command
            .split_once(" ; ")
            .or_else(|| command.split_once(" && "))
            .expect("command suffix")
            .1;
        let view = sanitize_for_pattern_matching(command);
        assert!(
            view.contains(suffix),
            "a live command was sanitized away: {command:?} -> {view:?}"
        );
    }
    let quoted = r"git commit -m $'it\'s done\nCo-authored-by: A <a@example.com>'";
    assert!(offset_is_quoted_data(
        quoted,
        quoted.find('>').expect("address's >")
    ));
    for command in [
        r"echo $'it\'s' > /etc/passwd",
        r#"echo "$'" > /etc/passwd"#,
        r"echo \$'x' > /etc/passwd",
    ] {
        assert!(
            !offset_is_quoted_data(command, command.find('>').expect("redirect")),
            "real redirect misclassified as quoted: {command:?}"
        );
        assert!(evaluate_posix(command).is_denied(), "{command:?}");
    }
}

#[cfg(unix)]
#[test]
fn ansi_c_quote_bypass_is_denied_by_real_pretooluse_hook() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let home = tempfile::tempdir().expect("isolated hook home");
    let config = home.path().join("config.toml");
    std::fs::write(&config, "").expect("empty config");

    for (command, deny) in [
        (r"echo $'it\'s' ; rm -rf /", true),
        (r"git commit -m $'it\'s' && git reset --hard", true),
        (r"echo $'it\'s' > /etc/passwd", true),
        (r"git commit -m $'it\'s done\nCo-authored-by: A <a@example.com>'", false),
    ] {
        let payload = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "hook_event_name": "PreToolUse",
            "cwd": home.path(),
        });
        let mut child = Command::new(env!("CARGO_BIN_EXE_dcg"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .current_dir(home.path())
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("TEMP", home.path())
            .env("TMP", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("DCG_CONFIG", &config)
            .env("DCG_NO_SELF_HEAL", "1")
            .env("DCG_SELF_HEAL_HOOK", "0")
            .env("DCG_HOOK_TIMEOUT_MS", "5000")
            .env_remove("DCG_BYPASS")
            .spawn()
            .expect("spawn dcg hook");
        child
            .stdin
            .take()
            .expect("hook stdin")
            .write_all(payload.to_string().as_bytes())
            .expect("write payload");
        let output = child.wait_with_output().expect("hook output");
        assert!(output.status.success(), "{command}: {output:?}");
        if deny {
            let value: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("denial JSON");
            assert_eq!(
                value["hookSpecificOutput"]["permissionDecision"],
                "deny",
                "{command}: {value}"
            );
        } else {
            assert!(
                output.stdout.is_empty(),
                "{command}: {}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
    }
}
