//! Regression tests for issue #744: `2>&1` was read as a write to a file
//! named `1`, so a later `sed -n 1,80p` looked like it ran the file a quoted
//! heredoc had just written, and the body was judged as shell commands.
//! Commands are data only.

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
fn a_duplicated_descriptor_does_not_run_the_written_file_issue_744() {
    let reported = "cat > \"/tmp/x/new.txt\" <<'EOF'\ncp \"$a/$t\" \"$b/$t\"\nEOF\n\
                    bats -f \"example\" t.bats 2>&1; sed -n 1,80p t.bats";
    assert!(!denied(reported), "must be allowed: {reported:?}");
    let write = "cat > /tmp/a.txt <<'EOF'\ngit reset --hard\nEOF\n";
    for tail in ["x 2>&1; y 1", "x 1>&2; y 2", "x 2>&1; sed -n 1,80p t.bats"] {
        let cmd = format!("{write}{tail}");
        assert!(!denied(&cmd), "must be allowed: {cmd:?}");
    }
}

#[test]
fn running_the_written_file_keeps_the_body_judged_issue_744() {
    for cmd in [
        "cat > /tmp/a.txt <<'EOF'\ngit reset --hard\nEOF\nx 2>&1; sh /tmp/a.txt",
        "cat > 1 <<'EOF'\ngit reset --hard\nEOF\nx 2>&1; sh 1",
        "cat <<'EOF' >& run.sh\ngit reset --hard\nEOF\nsh run.sh",
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}
