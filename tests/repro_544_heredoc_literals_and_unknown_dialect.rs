//! GH#544: when dcg cannot prove which program reads a quoted heredoc body
//! (a launcher such as `mise exec -- python -`, or an interpreter in a
//! virtualenv's `bin`), it reads the body's string literals as commands a
//! shell may run. The denial named only the shell finding, here backquotes
//! in a Markdown fence. It now says why the body was read as shell and names
//! the receiver. The verdict is unchanged.
//!
//! The other #544 change, the `dcg test --explain` note about the hook's
//! dialect, is unit-tested in `src/cli.rs`.
//!
//! Commands are data only; nothing is run.

use destructive_command_guard::evaluator::evaluate_command_with_pack_order_at_path_in_dialect;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{LayeredAllowlist, config::Config};

/// Whether the command is denied, the rule and the reason, as the Bash hook
/// evaluates it: POSIX dialect, default packs, keyword index.
fn hook_verdict(cmd: &str) -> (bool, Option<String>, String) {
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
    let reason = result
        .pattern_info
        .as_ref()
        .map(|info| info.reason.clone())
        .unwrap_or_default();
    (result.is_denied(), rule, reason)
}

/// The reporter's body.
const BODY: &str = "def n(i):\n    t='```python\\n'+str(i)+'\\n```'\n    return t\nprint(n(1))\n";

#[test]
fn a_launcher_denial_says_why_the_body_was_read_as_shell() {
    for (launcher, receiver) in [
        ("mise exec -- python -", "mise"),
        ("mise x -- python -", "mise"),
        ("/x/venv/bin/python -", "python"),
        (".venv/bin/python -", "python"),
    ] {
        let command = format!("{launcher} <<'PY'\n{BODY}PY");
        let (denied, rule, reason) = hook_verdict(&command);
        assert!(
            denied,
            "{command:?} stays denied: dcg cannot prove the receiver"
        );
        assert_eq!(
            rule.as_deref(),
            Some("heredoc.posix:substitution-unverified"),
            "{command:?}"
        );
        let note = format!(
            "dcg could not prove that this heredoc is read by a Python interpreter \
             (its receiver is `{receiver}`), so it read the body's string literals as \
             commands a shell may run"
        );
        assert!(reason.ends_with(&note), "{command:?}: {reason}");
    }

    // The proven interpreter reads the same body as data.
    let proven = format!("python3 - <<'PY'\n{BODY}PY");
    let (denied, rule, _) = hook_verdict(&proven);
    assert!(!denied, "{proven:?} must be allowed, denied by {rule:?}");
}
