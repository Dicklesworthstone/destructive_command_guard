//! Regression tests for issue #709: a literal executable binding (#608) was
//! dropped whenever the command contained `&&`, so `P=/opt/x/psql; $P -c "…"`
//! was allowed but `P=/opt/x/psql; $P -c "…" && echo ok` was denied as a
//! dynamically assembled launcher. Commands are data only; nothing is run.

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
fn a_binding_before_an_and_list_still_proves_the_executable_issue_709() {
    for cmd in [
        // What follows the use cannot change its binding.
        r#"P=/opt/x/psql; $P -c "select 1" && echo ok"#,
        r#"P=/opt/x/psql; $P -c "select 1" || echo failed"#,
        r#"P=python3; $P -c "print(1)" && echo ok"#,
        // An assignment always succeeds, so the next link always sees it.
        r#"P=/opt/x/psql && $P -c "select 1""#,
    ] {
        assert!(!denied(cmd), "must be allowed: {cmd:?}");
    }
}

#[test]
fn unproven_or_destructive_executables_stay_denied_issue_709() {
    for cmd in [
        // Nothing binds `P`.
        r#"$P -c "select 1" && echo ok"#,
        // The resolved program is still judged.
        r#"P=bash; $P -c "git reset --hard" && echo ok"#,
        // After `||`, `P` may hold either value.
        r#"P=/opt/x/psql || P=bash; $P -c "rm -rf /""#,
        // An unbound `$X` must not stop the scan before a proven destructive use.
        r"P=git && $X foo && $P reset --hard",
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}

#[test]
fn a_multi_word_client_binding_still_resolves_in_a_pipeline_issue_709() {
    for cmd in [
        // An unquoted value splits into the words of the client invocation.
        r#"P="docker exec -i pg psql"; $P -c "select 1" | cat"#,
        r#"P="docker exec -i pg psql -U postgres"; $P -c "VACUUM ANALYZE t;" | tail -1"#,
        r#"P="/opt/x/psql -X"; $P -c "select 1" | head -5"#,
    ] {
        assert!(!denied(cmd), "must be allowed: {cmd:?}");
    }
}

#[test]
fn multi_word_bindings_in_pipelines_keep_their_rules_issue_709() {
    for cmd in [
        // The resolved words are judged like the literal command.
        r#"P="git reset"; $P --hard | cat"#,
        r#"P="git branch"; $P -D topic | cat"#,
        // A split value that adds an inline-code flag stays a launcher.
        r#"P="bash -c"; $P "git reset --hard" | cat"#,
        // A prefix that assigns IFS changes how the value splits.
        r"IFS=x; P=gitxreset; $P --hard | cat",
        // A sibling stage's assignment is no binding.
        r#"P="docker exec -i pg psql" | $P -c "select 1" | cat"#,
        // Glob characters in an unquoted value may expand.
        r#"P="docker exec -i pg ps*"; $P -c "select 1" | cat"#,
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}
