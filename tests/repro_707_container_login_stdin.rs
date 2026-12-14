//! Regression tests for issue #707: `echo pw | docker login --password-stdin
//! "$R"` was denied as an unverifiable pipeline consumer once the registry was
//! a variable, although `docker login` never runs its stdin. Commands are data
//! only; nothing is run.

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
fn a_literal_non_exec_subcommand_never_runs_stdin_issue_707() {
    for cmd in [
        r#"R=example.com; echo pw | docker login -u a --password-stdin "$R""#,
        r#"echo pw | docker login --password-stdin "$R""#,
        r#"R=example.com; echo pw | podman login --password-stdin "$R""#,
        r#"echo pw | docker --context prod login --password-stdin "$R""#,
    ] {
        assert!(!denied(cmd), "must be allowed: {cmd:?}");
    }
}

#[test]
fn exec_or_dynamic_subcommands_stay_denied_issue_707() {
    for cmd in [
        r#"R=example.com; echo pw | docker exec -i c sh -c "$R""#,
        r#"C=app; echo 'git reset --hard' | docker exec -i "$C" sh"#,
        r#"echo 'git reset --hard' | docker "$SUB" -i c sh"#,
        r#"echo 'git reset --hard' | docker --context "$X" exec -i c sh"#,
        r#"echo 'git reset --hard' | docker container exec -i "$C" sh"#,
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}

#[test]
fn a_quoted_variable_container_with_a_non_shell_command_issue_707() {
    for cmd in [
        r#"C=app; echo hi | docker exec -i "$C" cat"#,
        r#"echo hi | docker exec -i "$C" cat"#,
        r#"echo hi | docker exec -i "${C}" cat"#,
        r#"echo hi | podman exec -i "$C" cat"#,
        r#"echo hi | docker container exec -i "$C" cat"#,
        r#"echo hi | docker exec -i -u root "$C" cat"#,
    ] {
        assert!(!denied(cmd), "must be allowed: {cmd:?}");
    }
    for cmd in [
        // Unquoted, the expansion can split into `c sh -s`.
        r#"echo 'git reset --hard' | docker exec -i $C cat"#,
        // The slot word may be a flag, making `app` the container and `sh`
        // the command, or an option taking `app` as its value.
        r#"echo 'git reset --hard' | docker exec -i "$C" app sh"#,
        r#"echo 'git reset --hard' | docker exec -i "$C" app x sh"#,
        // A shell, a second expansion, or a redirect is never inferred.
        r#"echo 'git reset --hard' | docker exec -i "$C" bash -s"#,
        r#"echo 'git reset --hard' | docker exec -i "$C" "$SH""#,
        r#"echo 'git reset --hard' | docker exec -i "$C" sh < /dev/stdin"#,
        // An option word after the slot is outside the bounded table.
        r#"echo 'git reset --hard' | docker exec -i "$C" app -Q sh"#,
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}
