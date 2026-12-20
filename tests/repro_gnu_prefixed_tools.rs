//! GNU rm installed as `grm` is rm. Homebrew's coreutils (and the BSD ports)
//! install GNU rm as `grm` beside the system's own. No rule named it, so
//! `grm -rf ~/work`, `sudo grm -rf ~/work` and `find . -exec grm -rf {} +`
//! were allowed. Each row is judged as the hook judges it (POSIX dialect,
//! keyword index) and as the library entry point does. Commands are data
//! only; nothing is run.

use destructive_command_guard::evaluator::evaluate_command_with_pack_order_at_path_in_dialect;
use destructive_command_guard::normalize::{
    ShellDialect, normalize_command, normalize_command_in_dialect,
};
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{
    LayeredAllowlist, config::Config, evaluator::evaluate_command, load_default_allowlists,
};

/// The decision and the rule that decided it, from the library entry point.
fn library_verdict(cmd: &str) -> (bool, Option<String>) {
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
    (result.is_denied(), rule)
}

/// The decision and the rule that decided it, as the Bash hook evaluates a
/// command: POSIX dialect, default packs, keyword index.
fn hook_verdict(cmd: &str) -> (bool, Option<String>) {
    let config = Config::default();
    let packs = config.enabled_pack_ids();
    let keywords = REGISTRY.collect_enabled_keywords(&packs);
    let ordered = REGISTRY.expand_enabled_ordered(&packs);
    let index = REGISTRY
        .build_enabled_keyword_index(&ordered)
        .expect("keyword index");
    let overrides = config.overrides.compile();
    let allowlists = LayeredAllowlist::default();
    let heredoc = config.heredoc_settings();
    let result = evaluate_command_with_pack_order_at_path_in_dialect(
        cmd,
        &keywords,
        &ordered,
        Some(&index),
        &overrides,
        &allowlists,
        &heredoc,
        None,
        ShellDialect::Posix,
    );
    let rule = result.pattern_info.as_ref().and_then(|info| {
        Some(format!(
            "{}:{}",
            info.pack_id.as_deref()?,
            info.pattern_name.as_deref()?
        ))
    });
    (result.is_denied(), rule)
}

/// Both verdicts, hook first.
fn verdicts(cmd: &str) -> [(bool, Option<String>); 2] {
    [hook_verdict(cmd), library_verdict(cmd)]
}

/// Ways to write GNU rm's command word, each with the same spelling of rm.
const SPELLINGS: &[(&str, &str)] = &[
    ("grm", "rm"),
    ("\"grm\"", "\"rm\""),
    ("'grm'", "'rm'"),
    ("g\\rm", "\\rm"),
    ("/opt/homebrew/bin/grm", "/opt/homebrew/bin/rm"),
    ("\"/opt/homebrew/bin/grm\"", "\"/opt/homebrew/bin/rm\""),
    (
        "/usr/local/opt/coreutils/grm",
        "/usr/local/opt/coreutils/rm",
    ),
];

/// Denied rm invocations and the places rm runs from; `{c}` is the command
/// word.
const DENIED: &[&str] = &[
    "{c} -rf ~/work",
    "{c} -r /etc",
    "{c} ~/.ssh/id_rsa",
    "{c} -rf /",
    "sudo {c} -rf /",
    "env {c} -rf /",
    "true && {c} -rf ~/work",
    "if true; then {c} -rf /; fi",
    "( {c} -rf / )",
    "find / -exec {c} -rf {} +",
    "echo / | xargs {c} -rf",
    "bash -c '{c} -rf ~/work'",
    "x={c}; $x -rf ~/work",
];

/// Bare `grm` is denied in every row, and each spelling of `grm` gets the
/// decision the same spelling of `rm` gets in the same place.
#[test]
fn grm_is_judged_as_rm_wherever_it_runs() {
    let mut failures = Vec::new();
    for context in DENIED {
        let plain = context.replace("{c}", "rm");
        for (path, verdict) in ["hook", "library"].iter().zip(verdicts(&plain)) {
            assert!(
                verdict.0,
                "{path}: the plain form must be denied: {plain:?}"
            );
        }
        for (path, verdict) in ["hook", "library"]
            .iter()
            .zip(verdicts(&context.replace("{c}", "grm")))
        {
            if !verdict.0 {
                failures.push(format!("{path}: bare grm allowed: {context}"));
            }
        }
        for (prefixed, rm) in SPELLINGS {
            let expected = verdicts(&context.replace("{c}", rm));
            let got = verdicts(&context.replace("{c}", prefixed));
            for ((path, got), expected) in ["hook", "library"].iter().zip(got).zip(expected) {
                if got.0 != expected.0 {
                    failures.push(format!(
                        "{path}: {prefixed} in {context}: denied={}, {rm} gave denied={}",
                        got.0, expected.0
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The bare word gets the plain word's rule, not only a denial.
#[test]
fn grm_gets_rms_rule() {
    for context in ["{c} -rf ~/work", "{c} ~/.ssh/id_rsa", "sudo {c} -r /etc"] {
        let plain = verdicts(&context.replace("{c}", "rm"));
        let prefixed = verdicts(&context.replace("{c}", "grm"));
        assert_eq!(prefixed, plain, "{context}");
    }
}

/// `grm` is allowed where rm is: the temp-directory exemption and a plain
/// file. A `grm` that is another program (a git repository manager ships one)
/// gets rm's verdict for the same words, which allows these.
#[test]
fn grm_is_allowed_where_rm_is() {
    for context in [
        "{c} -rf /tmp/a/b",
        "{c} notes.txt",
        "{c} repos sync config --config grm.toml",
    ] {
        let plain = context.replace("{c}", "rm");
        let prefixed = context.replace("{c}", "grm");
        for (path, verdict) in ["hook", "library"].iter().zip(verdicts(&plain)) {
            assert!(
                !verdict.0,
                "{path}: the plain form must be allowed: {plain:?}"
            );
        }
        for (path, verdict) in ["hook", "library"].iter().zip(verdicts(&prefixed)) {
            assert!(!verdict.0, "{path}: must be allowed: {prefixed:?}");
        }
    }
}

/// `grm` as data gets the plain word's reading as data.
#[test]
fn grm_as_data_reads_as_rm() {
    for context in [
        "echo {c} -rf ~/work",
        "grep -r {c} .",
        "git commit -m 'use {c} -rf for cleanup'",
    ] {
        let plain = verdicts(&context.replace("{c}", "rm"));
        let prefixed = verdicts(&context.replace("{c}", "grm"));
        assert_eq!(prefixed, plain, "{context}");
    }
}

/// Only a whole word that is `grm`, bare or ending a path, is rewritten.
#[test]
fn only_whole_grm_words_are_rewritten() {
    for (input, output) in [
        ("grm -rf ~/work", "rm -rf ~/work"),
        ("/opt/homebrew/bin/grm -rf x", "rm -rf x"),
        ("echo a | gxargs grm -f", "echo a | gxargs rm -f"),
        ("cd /tmp && grm a", "cd /tmp && rm a"),
    ] {
        assert_eq!(normalize_command(input), output, "{input}");
    }
    for unchanged in [
        "grmx -rf ~/work",
        "agrm -rf ~/work",
        "grmdir a",
        "git rm -r src",
        "ls ./grm.d",
        "lgrm -rf x",
    ] {
        assert_eq!(normalize_command(unchanged), unchanged);
    }
}

/// PowerShell and cmd.exe have no `g`-prefixed GNU tools; their words are
/// left alone.
#[test]
fn windows_dialects_are_not_rewritten() {
    for dialect in [ShellDialect::PowerShell, ShellDialect::Cmd] {
        assert_eq!(normalize_command_in_dialect("grm x", dialect), "grm x");
    }
}
