//! Issue #749: with the guardrails pack enabled, writes to the files dcg loads
//! its policy from (`config.toml`, `allowlist.toml`, custom packs) were allowed,
//! on this machine and when uploaded to another one. These are the report's
//! commands through the whole evaluator, including the `ssh` payloads that only
//! nested evaluation reaches, with the nearest reads and downloads that must
//! stay allowed. Commands are data; nothing here runs them.

use destructive_command_guard::evaluator::evaluate_command_with_pack_order_at_path_in_dialect;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, LayeredAllowlist};
use std::collections::HashSet;

const GUARDRAILS: &str = "careful_company_running_windows.guardrails";

fn evaluate(command: &str) -> destructive_command_guard::evaluator::EvaluationResult {
    let packs: HashSet<String> = ["core.git", "core.filesystem", GUARDRAILS]
        .into_iter()
        .map(str::to_string)
        .collect();
    let config = Config::default();
    let keywords = REGISTRY.collect_enabled_keywords(&packs);
    let ordered = REGISTRY.expand_enabled_ordered(&packs);
    let index = REGISTRY
        .build_enabled_keyword_index(&ordered)
        .expect("keyword index");
    let overrides = config.overrides.compile();
    let allowlists = LayeredAllowlist::default();
    let heredoc = config.heredoc_settings();
    evaluate_command_with_pack_order_at_path_in_dialect(
        command,
        &keywords,
        &ordered,
        Some(&index),
        &overrides,
        &allowlists,
        &heredoc,
        None,
        ShellDialect::Posix,
    )
}

/// Every command the report listed as ALLOWED on 0.18.1.
const REPORTED_ALLOWED: &[&str] = &[
    "sed -i 's/careful_company_running_windows.guardrails//' ~/.config/dcg/config.toml",
    "rm ~/.config/dcg/config.toml",
    "cp /tmp/new.toml ~/.config/dcg/config.toml",
    "tee ~/.config/dcg/config.toml < /tmp/new.toml",
    "install -m 0644 /tmp/weak.yaml ~/.config/dcg/packs/",
    "dcg init -o ~/.config/dcg/config.toml --force",
    "scp -q /tmp/new.toml host2:.config/dcg/config.toml",
    "scp /tmp/new.toml user@host2:/home/user/.config/dcg/config.toml",
    "scp -r /tmp/packs host2:~/.config/dcg/",
    "scp allowlist.toml host2:/etc/dcg/config.toml",
    "rsync -a /tmp/new.toml host2:.config/dcg/config.toml",
    "ssh host2 \"sed -i 's/guardrails//' ~/.config/dcg/config.toml\"",
    "ssh host2 'rm ~/.config/dcg/config.toml'",
];

#[test]
fn reported_policy_writes_are_denied_by_the_guardrail_issue_749() {
    for command in REPORTED_ALLOWED {
        let result = evaluate(command);
        assert!(
            result.is_denied(),
            "must be denied: {command:?}: {result:?}"
        );
        let info = result.pattern_info.as_ref().expect("pattern info");
        assert_eq!(
            (info.pack_id.as_deref(), info.pattern_name.as_deref()),
            (Some(GUARDRAILS), Some("dcg-policy-self-weakening")),
            "{command:?}: {result:?}"
        );
    }
}

#[test]
fn more_policy_writes_are_denied_issue_749() {
    for command in [
        "printf '[[allow]]\\n' >> ~/.config/dcg/allowlist.toml",
        "scp -r ./dcg host2:.config/",
        "rsync -av -e ssh /tmp/new/ host2:.config/dcg/",
        "dcg init --auto --force",
        "ssh host2 'cp /tmp/new.toml /etc/dcg/config.toml'",
        "bash -c 'tee ~/.config/dcg/config.toml < /tmp/new.toml'",
    ] {
        let result = evaluate(command);
        assert!(
            result.is_denied(),
            "must be denied: {command:?}: {result:?}"
        );
    }
}

#[test]
fn policy_reads_downloads_and_previews_stay_allowed_issue_749() {
    for command in [
        "cat ~/.config/dcg/config.toml",
        "cp ~/.config/dcg/config.toml /tmp/config-backup.toml",
        "scp host2:.config/dcg/config.toml /tmp/host2-config.toml",
        "ssh host2 'cat ~/.config/dcg/config.toml'",
        "dcg init",
        "dcg init -o /tmp/sample.toml",
        "dcg doctor",
        "scp ./config.toml host2:/srv/app/config.toml",
    ] {
        let result = evaluate(command);
        assert!(
            result.is_allowed(),
            "must be allowed: {command:?}: {result:?}"
        );
    }
}
