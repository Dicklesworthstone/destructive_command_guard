//! #755: a `^` in a Python regex made the Bash hook also read a written script
//! as cmd.exe and PowerShell, where more than 128 statements left the command
//! unverified and the message blamed the time budget. The same source fed on
//! stdin was checked, and the written form is now too. In a command that is
//! read as cmd.exe, only statements that can spell the command the scan looks
//! for count. Commands are data only.

use destructive_command_guard::evaluator::{
    EvaluationResult, evaluate_command_with_pack_order_at_path_in_dialect,
};
use destructive_command_guard::hook::{command_is_windows_shell_payload, refine_shell_dialect};
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, LayeredAllowlist};

/// The default pack set, read as the hook reads a command labeled `dialect`.
fn evaluate(cmd: &str, dialect: ShellDialect) -> EvaluationResult {
    let config = Config::default();
    let enabled_packs = config.enabled_pack_ids();
    let enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let keyword_index = REGISTRY
        .build_enabled_keyword_index(&ordered_packs)
        .expect("keyword index should build for enabled pack set");
    evaluate_command_with_pack_order_at_path_in_dialect(
        cmd,
        &enabled_keywords,
        &ordered_packs,
        Some(&keyword_index),
        &config.overrides.compile(),
        &LayeredAllowlist::default(),
        &config.heredoc_settings(),
        None,
        refine_shell_dialect(cmd, dialect),
    )
}

fn written_python(regex: &str, lines: usize) -> String {
    format!(
        "cat > /tmp/x/a.py <<'EOF'\nimport re\ndef f(t): return re.findall(r'{regex}', t)\n\
         assert 1 != 2\n{}EOF\npython3 /tmp/x/a.py",
        "y = 1\n".repeat(lines)
    )
}

#[test]
fn a_caret_in_a_written_python_regex_is_checked_issue_755() {
    // On Windows an interpreter's shell calls do run cmd.exe, so its source
    // keeps being read as Windows text there.
    if cfg!(windows) {
        return;
    }
    for regex in ["(?=^x)", "(^x)", "a|^x", "(?=x)", "^x"] {
        for lines in [100, 130, 1000] {
            let command = written_python(regex, lines);
            assert!(
                !command_is_windows_shell_payload(&command),
                "{regex} x{lines} must not turn on the Windows packs"
            );
            let result = evaluate(&command, ShellDialect::Posix);
            assert!(
                !result.is_denied() && !result.is_indeterminate(),
                "{regex} x{lines}: stage={:?} rule={:?}",
                result.incomplete_stage,
                result.pattern_info
            );
        }
    }
}

#[test]
fn a_hidden_name_after_many_statements_still_denies_issue_755() {
    let filler = "echo okay & ".repeat(300);
    for hidden in [
        "v^ssadmin delete shadows /all",
        "vssad%EMPTY%min delete shadows /all",
    ] {
        let result = evaluate(&format!("{filler}{hidden}"), ShellDialect::Cmd);
        assert!(
            result.is_denied(),
            "{hidden}: {:?}",
            result.incomplete_stage
        );
        assert_eq!(
            result
                .pattern_info
                .as_ref()
                .and_then(|info| info.pattern_name.as_deref()),
            Some("vssadmin-delete-shadows"),
            "{hidden}"
        );
    }
}

#[test]
fn a_reached_statement_limit_is_named_issue_755() {
    let result = evaluate(&"echo %x% & ".repeat(129), ShellDialect::Cmd);
    assert!(result.is_indeterminate(), "{:?}", result.pattern_info);
    assert_eq!(result.incomplete_stage, Some("cmd_statement_limit"));
    assert!(
        !result.skipped_due_to_budget,
        "the time budget did not run out"
    );
}
