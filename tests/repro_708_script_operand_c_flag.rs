//! Regression tests for issue #708: a `-c` after a shell's script operand is
//! the script's own argument, and `./query.sh` is a script, not a shell named
//! `sh`. Both were judged as `sh -c "$Q"`. Commands are data only.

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
fn a_c_flag_after_a_script_operand_is_the_scripts_argument_issue_708() {
    for cmd in [
        r#"bash query.sh -c "$Q""#,
        r#"bash -x query.sh -c "$Q""#,
        r#"./query.sh -c "$Q""#,
        r#"Q="select 1"; ./query.sh -c "$Q""#,
        r#"/opt/tools/run.sh -c "$Q""#,
    ] {
        assert!(!denied(cmd), "must be allowed: {cmd:?}");
    }
}

#[test]
fn a_shells_own_c_flag_stays_judged_issue_708() {
    for cmd in [
        r#"bash -c "$Q""#,
        r#"sh -c "$Q""#,
        r#"bash -x -c "$Q""#,
        r#"/bin/sh -c "$Q""#,
        "bash -c 'git reset --hard'",
        "bash -o pipefail -c 'git reset --hard'",
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}
