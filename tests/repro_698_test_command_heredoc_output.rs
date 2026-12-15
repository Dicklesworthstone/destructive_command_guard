//! Regression tests for issue #698 (second shape): when the parse tree cannot
//! show where a heredoc's output goes, as for `"$(cat <<'EOF' … EOF)"` passed
//! as an argument, the text-level check read every `[` and `[[` as a computed
//! program that may run it, so a quoted data body after any `[ … ]` test was
//! judged as shell. A test command now runs what it receives only where bash
//! evaluates an operand as arithmetic. Commands are data only; nothing is run.

use destructive_command_guard::evaluator::evaluate_command_with_pack_order_at_path_in_dialect;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, LayeredAllowlist};

/// The default pack set, read as the Bash hook reads it.
fn denied_in(cmd: &str, dialect: ShellDialect) -> bool {
    let config = Config::default();
    let enabled_packs = config.enabled_pack_ids();
    let enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let keyword_index = REGISTRY
        .build_enabled_keyword_index(&ordered_packs)
        .expect("keyword index should build for enabled pack set");
    let compiled_overrides = config.overrides.compile();
    let allowlists = LayeredAllowlist::default();
    let heredoc_settings = config.heredoc_settings();
    evaluate_command_with_pack_order_at_path_in_dialect(
        cmd,
        &enabled_keywords,
        &ordered_packs,
        Some(&keyword_index),
        &compiled_overrides,
        &allowlists,
        &heredoc_settings,
        None,
        dialect,
    )
    .is_denied()
}

/// `"$(cat <<'EOF'` + `body` + `EOF)"`, a quoted heredoc's output as one word.
fn body_word(body: &str) -> String {
    format!("\"$(cat <<'EOF'\n{body}\nEOF\n)\"")
}

/// A body whose subscript runs `rm -rf ~` wherever bash evaluates it as
/// arithmetic.
const SUBSCRIPT: &str = "a[$(rm -rf ~)]";

#[test]
fn a_data_body_after_a_string_or_file_test_is_data_issue_698() {
    let reported = body_word("(\\`\\");
    let message = "<<'EOF'\nRun `cargo check --locked` first.\nEOF\n";
    for cmd in [
        format!(
            "[ \"$(echo a)\" = x ] && echo same; gh issue create --title t --body {reported} | tail -1"
        ),
        format!("[ \"$(echo a)\" = x ] && echo same; gh issue create --title t --body {reported}"),
        format!("[ x = x ] && gh issue create --title t --body {reported}"),
        format!("[[ x ]] && gh issue create --title t --body {reported}"),
        format!("if [ -d .git ]; then gh pr create --title t --body {reported}; fi"),
        format!(
            "[[ -n \"$t\" ]] && gh issue create --title t --body {}",
            body_word("Run `git reset --hard` only after a backup.")
        ),
        // A string comparison evaluates neither side, whatever the body says.
        format!("[ {} = y ]", body_word(SUBSCRIPT)),
        format!("test {} = y", body_word(SUBSCRIPT)),
        // `test` was already read this way.
        format!("test -n x && gh issue create --title t --body {reported}"),
        // A file test guarding a message file written to a computed path. An
        // unquoted variable there is a path, not an operator.
        format!("S=/tmp/x; test ! -e $S/m.txt && /bin/cat >> $S/m.txt {message}"),
        format!("S=/tmp/x; [ ! -e $S/m.txt ] && /bin/cat >> $S/m.txt {message}"),
    ] {
        assert!(
            !denied_in(&cmd, ShellDialect::Posix),
            "must be allowed: {cmd:?}"
        );
    }
}

#[test]
fn a_body_an_arithmetic_test_may_evaluate_is_judged_issue_698() {
    let body = body_word(SUBSCRIPT);
    let unquoted = format!("$(cat <<'EOF'\n-v {SUBSCRIPT}\nEOF\n)");
    for cmd in [
        // `test` and `[` expand the subscript written in an evaluated operand.
        format!("test {body} -eq 1"),
        format!("[ {body} -eq 1 ]"),
        format!("[ 1 -lt {body} ]"),
        format!("[ -v {body} ]"),
        format!("[ ! -v {body} ]"),
        format!("[ -t {body} ]"),
        // `-v` also expands a variable named in a literal subscript.
        format!("v={body}; [ -v 'a[v]' ]"),
        // `[[` evaluates both sides of a comparison, names included.
        format!("[[ {body} -eq 1 ]]"),
        format!("[[ -v {body} ]]"),
        format!("v={body}; [[ v -eq 1 ]]"),
        // An unquoted substitution may split into an operator and its operand.
        format!("[ {unquoted} ]"),
        // A computed word may be the operator.
        format!("[ \"$op\" {body} ]"),
        format!("[ {body} \"$op\" 1 ]"),
        // A `[[` whose words the tokenizer splits at `&&` is not read.
        format!("[[ x && {body} -eq 1 ]]"),
    ] {
        for dialect in [ShellDialect::Posix, ShellDialect::Unknown] {
            assert!(
                denied_in(&cmd, dialect),
                "must stay denied ({dialect:?}): {cmd:?}"
            );
        }
    }
}
