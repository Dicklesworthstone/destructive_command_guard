//! A quote inside a parameter expansion (`"${x#"'"}"`, `"${x:-'}"`) is read
//! differently by shells and by operator, and dcg's quote readings model
//! none of it. Read as a quote that runs to the end of the command, it hid a
//! truncating redirect or a later command from every rule. From such an
//! expansion on, nothing is treated as quoted data. Commands are data only.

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
fn a_quote_inside_a_parameter_expansion_hides_nothing_after_it() {
    for cmd in [
        r#"echo "${x#"'"}" > ~/.bashrc"#,
        r#"true "${x#"'"}" > $F"#,
        r#"echo "${x:-"'"}" > $HOME/.profile"#,
        r#"echo "${x:-'}" > ~/.bashrc"#,
        r#"true "${x#"'"}" $'\'' > $F"#,
        "echo \"${x#\"'\"}\"\nrm -rf /\necho '",
        r#"echo "${x#"'"}" ; rm -rf / ; echo '"#,
    ] {
        assert!(denied(cmd), "must be denied: {cmd:?}");
    }
}

#[test]
fn data_before_the_expansion_keeps_its_reading() {
    for cmd in [
        r#"echo "${x#"'"}""#,
        r#"echo "rm -rf / is what the rule blocks" "${x:-"a"}""#,
        r#"echo "${HOME:-/tmp}""#,
    ] {
        assert!(!denied(cmd), "must stay allowed: {cmd:?}");
    }
}
