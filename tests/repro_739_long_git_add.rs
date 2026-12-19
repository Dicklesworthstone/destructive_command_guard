//! #739: a `git add -- <490 paths>` of about 21 KB came back indeterminate.
//! `core.git:checkout-ref-discard` walked its `git (word )*checkout` prefix
//! across every path and exhausted the 100,000-step backtracking cap, though
//! the command names no checkout. Commands are data only; nothing is run.

use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{
    config::Config, evaluator::evaluate_command, load_default_allowlists,
};

/// (denied, indeterminate, rule) for one command.
fn verdict(cmd: &str) -> (bool, bool, Option<String>) {
    let config = Config::default();
    let compiled_overrides = config.overrides.compile();
    let allowlists = load_default_allowlists();
    let enabled_packs = config.enabled_pack_ids();
    let keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    let result = evaluate_command(cmd, &config, &keywords, &compiled_overrides, &allowlists);
    let rule = result.pattern_info.as_ref().and_then(|info| {
        Some(format!(
            "{}:{}",
            info.pack_id.as_deref()?,
            info.pattern_name.as_deref()?
        ))
    });
    (result.is_denied(), result.is_indeterminate(), rule)
}

/// The report's generator: `git add -- ` and 490 paths of `width` bytes.
fn git_add(width: usize) -> String {
    let paths: Vec<String> = (0..490)
        .map(|i| format!("p{i:0>w$}", w = width - 1))
        .collect();
    format!("git add -- {}", paths.join(" "))
}

/// Why an evaluation stopped short, for a failure message.
fn incomplete_cause(cmd: &str) -> String {
    let config = Config::default();
    let compiled_overrides = config.overrides.compile();
    let allowlists = load_default_allowlists();
    let enabled_packs = config.enabled_pack_ids();
    let keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    let result = evaluate_command(cmd, &config, &keywords, &compiled_overrides, &allowlists);
    format!(
        "stage={:?} regex_failure={:?} budget={}",
        result.incomplete_stage, result.regex_failure, result.skipped_due_to_budget
    )
}

#[test]
fn a_long_git_add_is_fully_checked_issue_739() {
    for width in [39, 42, 64] {
        let cmd = git_add(width);
        let (denied, indeterminate, rule) = verdict(&cmd);
        assert!(
            !denied && !indeterminate,
            "{} bytes: denied={denied} indeterminate={indeterminate} rule={rule:?} {}",
            cmd.len(),
            incomplete_cause(&cmd)
        );
    }
}

#[test]
fn checkout_ref_discard_is_unchanged_issue_739() {
    // The superset only decides which text reaches the rule's own search;
    // the rule and its `-b` / `--orphan` exclusions are unchanged.
    assert_eq!(
        verdict("git checkout main -- src/lib.rs"),
        (
            true,
            false,
            Some("core.git:checkout-ref-discard".to_string())
        )
    );
    for cmd in [
        "git checkout -b feature -- src/lib.rs",
        "git checkout --orphan gh-pages -- .",
    ] {
        assert_ne!(
            verdict(cmd).2.as_deref(),
            Some("core.git:checkout-ref-discard"),
            "{cmd}"
        );
    }
}

/// #744: past dcg's 512-word Git bound, a literal `git add` of 520 paths was
/// denied as an unverifiable alias. Git never applies an alias that shadows
/// a known command, so the words past the bound cannot make it one.
#[test]
fn a_git_add_past_the_word_bound_is_not_an_alias_issue_744() {
    let paths: Vec<String> = (0..520).map(|i| format!("p{i:04}")).collect();
    let paths = paths.join(" ");
    let cmd = format!("git add -- {paths}");
    let (denied, indeterminate, rule) = verdict(&cmd);
    assert!(
        !denied && !indeterminate,
        "denied={denied} indeterminate={indeterminate} rule={rule:?} {}",
        incomplete_cause(&cmd)
    );
    // An option before the command keeps the conservative answer.
    let cmd = format!("git -C repo add -- {paths}");
    assert!(verdict(&cmd).0, "{:?}", verdict(&cmd).2);
    // A destructive command past the bound still denies.
    let cmd = format!("git reset --hard {paths}");
    assert!(verdict(&cmd).0, "{:?}", verdict(&cmd).2);
}
