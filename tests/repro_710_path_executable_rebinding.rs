//! Regression tests for issue #710: `S=/opt/x/tool; $S zoom "$B"; $S zoom "$B"`
//! was denied because the first call's `"$B"` argument was taken as able to
//! rebind `S`. A command named by a path is a file to run, never a builtin or
//! a function, and a plain `$B` only reads. Commands are data only.

use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{
    config::Config, evaluator::evaluate_command, load_default_allowlists,
};

fn denied(cmd: &str) -> bool {
    let config = Config::default();
    let compiled_overrides = config.overrides.compile();
    let allowlists = load_default_allowlists();
    let enabled_packs = config.enabled_pack_ids();
    let keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    evaluate_command(cmd, &config, &keywords, &compiled_overrides, &allowlists).is_denied()
}

#[test]
fn a_path_executable_with_plain_expansions_keeps_its_binding_issue_710() {
    for cmd in [
        r#"S=/opt/x/tool; $S zoom "$B"; $S zoom "$B""#,
        r#"S=/opt/x/tool; "$S" zoom "$B"; "$S" zoom "$B""#,
        r#"S=/opt/x/tool; $S zoom "$B"; $S list"#,
    ] {
        assert!(!denied(cmd), "must be allowed: {cmd:?}");
    }
}

#[test]
fn rebinding_shapes_stay_denied_issue_710() {
    for cmd in [
        // A builtin can rebind.
        r#"S=eval; $S "$B"; $S "$B""#,
        // Nothing binds `S`.
        r#"$S zoom "$B"; $S -c "$B""#,
        // An assigning expansion in the first call can rebind `S`.
        r#"S=/opt/x/tool; $S zoom ${S:=bash}; $S -c "rm -rf /""#,
        // A bare name could be a function that rebinds.
        r#"S=tool; $S zoom "$B"; $S -c "rm -rf /""#,
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}
