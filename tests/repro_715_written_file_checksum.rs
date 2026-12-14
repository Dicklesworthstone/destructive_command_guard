//! Regression tests for issue #715: a quoted heredoc written by `cat` was
//! judged as a script that will run because a later `sha256sum` named the
//! file. A checksum only reads the bytes. Commands are data only.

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

const WRITE: &str = "cat > /tmp/a.sh <<'EOF'\n$BB unzip -d $M\nEOF\n";

#[test]
fn a_checksum_of_a_written_file_does_not_run_it_issue_715() {
    for tail in [
        "sha256sum /tmp/a.sh",
        "md5sum /tmp/a.sh",
        "shasum -a 256 /tmp/a.sh",
    ] {
        let cmd = format!("{WRITE}{tail}");
        assert!(!denied(&cmd), "must be allowed: {cmd:?}");
    }
}

#[test]
fn running_or_copying_a_written_file_keeps_the_body_judged_issue_715() {
    let destructive = "cat > /tmp/a.sh <<'EOF'\ngit reset --hard\nEOF\n";
    for tail in [
        "bash /tmp/a.sh",
        "sh /tmp/a.sh",
        "cp /tmp/a.sh /tmp/b.sh && bash /tmp/b.sh",
    ] {
        let cmd = format!("{destructive}{tail}");
        assert!(denied(&cmd), "must stay denied: {cmd:?}");
    }
}
