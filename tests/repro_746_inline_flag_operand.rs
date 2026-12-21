//! Regression tests for issue #746: after an inline-code flag answered by an
//! unquoted operand (`-e K=V`, `-c true`), the next quoted argument was read
//! as code, so a `>` inside it was denied as a truncating redirect to a
//! dynamic path. Commands are data only; nothing is run.

use destructive_command_guard::evaluator::evaluate_command_with_pack_order_at_path_in_dialect;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{LayeredAllowlist, config::Config};

/// Whether the command is denied, and by which rule, as the Bash hook
/// evaluates it: POSIX dialect, default packs, keyword index.
fn hook_verdict(cmd: &str) -> (bool, Option<String>) {
    let config = Config::default();
    let packs = config.enabled_pack_ids();
    let keywords = REGISTRY.collect_enabled_keywords(&packs);
    let ordered = REGISTRY.expand_enabled_ordered(&packs);
    let index = REGISTRY
        .build_enabled_keyword_index(&ordered)
        .expect("keyword index");
    let overrides = config.overrides.compile();
    let allowlists = LayeredAllowlist::default();
    let heredoc = config.heredoc_settings();
    let result = evaluate_command_with_pack_order_at_path_in_dialect(
        cmd,
        &keywords,
        &ordered,
        Some(&index),
        &overrides,
        &allowlists,
        &heredoc,
        None,
        ShellDialect::Posix,
    );
    let rule = result.pattern_info.as_ref().and_then(|info| {
        Some(format!(
            "{}:{}",
            info.pack_id.as_deref()?,
            info.pattern_name.as_deref()?
        ))
    });
    (result.is_denied(), rule)
}

#[test]
fn a_quoted_argument_after_an_answered_flag_is_data_issue_746() {
    for cmd in [
        "sh -c 'exec \"$@\"' job tool -e K=V --filter 'x > $y' t.bats 2>&1",
        "python3 -c pass -e K=V 'a > $y' 2>&1",
        // The quoted word is `$0` / `sys.argv[1]`, which these literal
        // scripts never run.
        "bash -c /bin/true 'rm -rf ~'",
        "python3 -c pass 'rm -rf ~'",
    ] {
        let (denied, rule) = hook_verdict(cmd);
        assert!(!denied, "must be allowed: {cmd:?} ({rule:?})");
    }
}

/// An operand that may name a later word, a shell operand that may name a
/// function (an exported one can read `$0`), and any operand of an
/// interpreter that can run its argv without one, leave the flag pending.
#[test]
fn an_operand_that_may_run_a_later_word_keeps_it_code_issue_746() {
    for cmd in [
        "bash -c \\$0 'rm -rf ~'",
        "bash -c \\$1 x 'rm -rf ~'",
        "sh -c $script 'rm -rf ~'",
        "env 'BASH_FUNC_f%%=() { eval \"$0\"; }' bash -c f 'rm -rf ~/a'",
        "perl -e eval+shift 'system(\"rm -rf ~\")'",
        "env -S true 'rm -rf ~'",
    ] {
        let (denied, rule) = hook_verdict(cmd);
        assert!(denied, "must stay denied: {cmd:?} ({rule:?})");
    }
}

/// A shell option may take the next word as its name (`-o pipefail`), so the
/// literal word after it is not the script; the quoted word after that is.
#[test]
fn a_shell_option_name_is_not_the_script_issue_746() {
    for cmd in [
        "bash -Eco pipefail 'rm -rf ~/a'",
        "bash -Bco pipefail \"rm -rf ~/a\"",
        "bash -c -E -o interactive-comments 'rm -rf ~/a'",
        "bash -c -E -O compat44 'rm -rf ~/a'",
        "bash -c -o errexit 'rm -rf ~/a'",
        "bash -co pipefail 'rm -rf ~/a'",
        "bash -c +x 'rm -rf ~/a'",
    ] {
        let (denied, rule) = hook_verdict(cmd);
        assert!(denied, "must stay denied: {cmd:?} ({rule:?})");
    }
}

#[test]
fn code_after_an_option_or_a_redirection_stays_code_issue_746() {
    for cmd in [
        "bash -c -x 'cat x > $T'",
        "bash -c -- 'cat x > $T'",
        "bash -c 2>/dev/null 'cat x > $T'",
        "bash -c > out 'cat x > $T'",
        "bash -c 2>&1 'cat x > $T'",
        "sh -c 'exec \"$@\"' job tool -e K=V --filter 'x > $y' t.bats > \"$OUT\"",
    ] {
        assert_eq!(
            hook_verdict(cmd),
            (
                true,
                Some("core.filesystem:redirect-truncate-dynamic-path".to_string())
            ),
            "{cmd:?}"
        );
    }
    for cmd in [
        "perl -E say -e 'system(\"rm -rf ~\")'",
        "node -r ts-node/register -e 'require(\"fs\").rmSync(\"/\", {recursive: true})'",
    ] {
        let (denied, rule) = hook_verdict(cmd);
        assert!(denied, "must stay denied: {cmd:?} ({rule:?})");
    }
}
