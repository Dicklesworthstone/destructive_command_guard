//! #539: a long quoted Python argument stayed unverified. Its text held
//! something like `-> /srv/b`, which sent a redirect rule over every byte, and
//! past about 14 KB that ran out of the rule's 100,000 steps. At 54 KB other
//! rules ran out as well. A search that runs out is now repeated from the
//! places where the rule could start.
//! Commands are data only; nothing is run.

use destructive_command_guard::evaluator::{
    EvaluationResult, evaluate_command_with_pack_order_at_path_in_dialect,
};
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, LayeredAllowlist};

fn evaluate(cmd: &str, dialect: ShellDialect) -> EvaluationResult {
    let config = Config::default();
    let enabled_packs = config.enabled_pack_ids();
    let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let keyword_index = REGISTRY
        .build_enabled_keyword_index(&ordered_packs)
        .expect("keyword index should build for enabled pack set");
    evaluate_command_with_pack_order_at_path_in_dialect(
        cmd,
        &REGISTRY.collect_enabled_keywords(&enabled_packs),
        &ordered_packs,
        Some(&keyword_index),
        &config.overrides.compile(),
        &LayeredAllowlist::default(),
        &config.heredoc_settings(),
        None,
        dialect,
    )
}

fn rule(result: &EvaluationResult) -> Option<&str> {
    result.pattern_info.as_ref()?.pattern_name.as_deref()
}

/// About `lines * 60` bytes of plain Python with `mark` in the middle.
fn source(mark: &str, lines: usize) -> String {
    let half = "total = total + count  # the quick brown fox reads the page\n".repeat(lines / 2);
    format!("{half}{mark}\n{half}")
}

const MARKS: [&str; 4] = [
    "",
    r#"note = "moved a -> /srv/b""#,
    r#"note = "a => ~/b""#,
    r#"helper = "assert d[\"E:\"]>=25000000000,d\n""#,
];
const SHELLS: [(ShellDialect, &str); 2] = [
    (ShellDialect::PowerShell, r"C:\Python313\python.exe -B -c"),
    (ShellDialect::Posix, "python3 -B -c"),
];

#[test]
fn a_long_quoted_argument_is_fully_checked_issue_539() {
    for (dialect, python) in SHELLS {
        for mark in MARKS {
            for lines in [300, 900] {
                let source = source(mark, lines);
                let mut commands = vec![format!("{python} '{source}'")];
                if matches!(dialect, ShellDialect::PowerShell) {
                    commands.push(format!("{python} @'\n{source}'@"));
                }
                for command in commands {
                    let result = evaluate(&command, dialect);
                    assert!(
                        !result.is_denied() && !result.is_indeterminate(),
                        "{dialect:?}, {mark}, {} bytes: rule={:?} regex_failure={:?}",
                        command.len(),
                        rule(&result),
                        result.regex_failure
                    );
                }
            }
        }
    }
}

#[test]
fn a_real_command_after_a_long_quoted_argument_still_denies_issue_539() {
    for (dialect, python) in SHELLS {
        for mark in MARKS {
            for lines in [20, 900] {
                for (real, expected) in [
                    ("echo x > /etc/hosts", "redirect-truncate-root-home"),
                    ("git reset --hard", "reset-hard"),
                    ("git clean -fd", "clean-force"),
                    ("git push --force origin main", "push-force-long"),
                ] {
                    let command = format!("{python} '{}'; {real}", source(mark, lines));
                    let result = evaluate(&command, dialect);
                    assert!(
                        result.is_denied(),
                        "{dialect:?}, {mark}, {lines} lines: {real}"
                    );
                    assert_eq!(
                        rule(&result),
                        Some(expected),
                        "{dialect:?}, {mark}, {lines} lines: {real}"
                    );
                }
            }
        }
    }
}
