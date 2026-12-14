//! Regression tests for issue #703: `cp "$f" "$D/$f"` was denied as a
//! credential write even when `D` and `f` are bound to literals in the same
//! command. With every operand literal, the write is judged as the
//! spelled-out command would be. Commands are data only.

use destructive_command_guard::evaluator::evaluate_command_with_pack_order_at_path_in_dialect;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, LayeredAllowlist};

/// The default pack set, read as the Bash hook reads it.
fn denied(cmd: &str) -> bool {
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
        ShellDialect::Posix,
    )
    .is_denied()
}

#[test]
fn literal_bound_copy_operands_are_judged_spelled_out_issue_703() {
    for cmd in [
        r#"D=/tmp/wt; for f in a.txt b.txt; do cp "$f" "$D/$f"; done"#,
        r#"D=/tmp/wt; f=a.txt; cp "$f" "$D/$f""#,
        r#"D=../wt; for f in a.txt b.txt; do cp "$f" "$D/$f"; done"#,
        r#"D=/tmp/wt; for f in a.txt b.txt; do ln -s "$f" "$D/$f"; done"#,
    ] {
        assert!(!denied(cmd), "must be allowed: {cmd:?}");
    }
}

#[test]
fn unknown_or_protected_bindings_keep_the_denial_issue_703() {
    for cmd in [
        // Nothing is known about either name.
        r#"cp "$f" "$D/$f""#,
        // The destination is the home directory.
        r#"D=$HOME; for f in .aws .ssh; do cp -r "$f" "$D/$f"; done"#,
        // A tilde in an assignment expands to the home directory.
        r#"D=~; f=.aws; cp -r "$f" "$D/$f""#,
        // A spelled-out home path names the credential directory. The
        // classifier passes `cp -r .aws /home/u/.aws` written out, so the
        // proof must refuse anything that might name a protected path.
        r#"D=/home/u; for f in .aws x; do cp -r "$f" "$D/$f"; done"#,
        r#"D=/home/u; f=.aws; cp -r "$f" "$D/$f""#,
        r#"D=/Users/u; for f in .ssh x; do cp -r "$f" "$D/$f"; done"#,
        r#"D=/root; f=.aws; cp -r "$f" "$D/$f""#,
        r#"D=/tmp/wt; f=.ssh; cp -r "$f" ~/"$f""#,
        // A second binding makes the value uncertain.
        r#"D=/tmp/wt; f=a.txt; f=$G; cp "$f" "$D/$f""#,
        // One bound name is not enough when another is unbound.
        r#"for f in .aws .ssh; do cp -r "$f" "$HOME/$f"; done"#,
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}
