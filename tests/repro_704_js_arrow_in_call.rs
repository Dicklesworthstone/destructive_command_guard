//! Regression tests for issue #704: in a script written from a quoted
//! heredoc and run by `node`, an arrow inside a call
//! (``xs.map((x) => `${x}.txt`)``) was read as a shell redirect whose
//! template-literal destination could name a credential file. Commands are
//! data only.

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

fn written(body: &str, consumer: &str) -> String {
    format!("cat > a.mjs <<'EOF'\n{body}\nEOF\n{consumer}")
}

#[test]
fn an_arrow_inside_a_call_is_not_a_redirect_issue_704() {
    for body in [
        "const names = (xs) => xs.map((x) => `${x}.txt`);",
        "const names = (xs) => xs.map((x) => `a`);",
        "f(x => `a`);",
        "f(() => `a`);",
    ] {
        let cmd = written(body, "node a.mjs");
        assert!(!denied(&cmd), "must be allowed: {cmd:?}");
    }
}

#[test]
fn real_redirects_and_shell_readers_keep_the_denial_issue_704() {
    let arrow = "const names = (xs) => xs.map((x) => `${x}.txt`);";
    let cases = [
        // A shell runs the file, so `=>` is a redirect there.
        written(arrow, "bash a.mjs"),
        // An unquoted delimiter lets the shell run the backquotes.
        format!("cat > a.mjs <<EOF\n{arrow}\nEOF\nnode a.mjs"),
        // A redirect inside a string handed to a shell is still judged.
        written(
            &format!(
                "{arrow}\nrequire('child_process').execSync('echo k > ~/.ssh/authorized_keys');"
            ),
            "node a.mjs",
        ),
    ];
    for cmd in cases {
        assert!(denied(&cmd), "must stay denied: {cmd:?}");
    }
}
