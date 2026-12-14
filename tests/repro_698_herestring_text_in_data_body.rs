//! Regression tests for issue #698 (first shape): a `<<<` written as text in
//! a quoted heredoc body that only becomes data was mined as a live
//! here-string, and its operand (a lone backquote) then failed to parse as
//! shell. Commands are data only.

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
fn a_herestring_written_as_text_in_a_data_body_is_data_issue_698() {
    for cmd in [
        "cat > notes.md <<'EOF'\nRedirections (`<`, `>`, `<<<`) are not targets.\nEOF",
        "cat > notes.md <<'EOF'\n`<<<`\nEOF",
        "git commit -F - <<'EOF'\ndocs: explain `<<<`\nEOF",
        // A documented here-string in a notes file is text, as a documented
        // heredoc there already is (#604).
        "cat > notes.md <<'EOF'\nbash <<< 'git reset --hard'\nEOF",
    ] {
        assert!(!denied(cmd), "must be allowed: {cmd:?}");
    }
}

#[test]
fn a_herestring_that_runs_keeps_its_analysis_issue_698() {
    for cmd in [
        // The body is a shell script, so its here-string is live.
        "bash <<'EOF'\nbash <<< 'git reset --hard'\nEOF",
        // The written file is then run.
        "cat > a.sh <<'EOF'\nbash <<< 'git reset --hard'\nEOF\nbash a.sh",
        // A here-string after the body is outer-shell input.
        "cat > notes.md <<'EOF'\nhi\nEOF\nbash <<< 'git reset --hard'",
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}
