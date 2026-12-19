//! A path to rm is rm. `/bin/rm -r /etc` was denied like `rm -r /etc`, but a
//! path to rm in any directory not ending in `bin/` reached no rm verdict:
//! `/opt/x/rm -r /etc`, `"/opt/x/rm" -rf ~`, `./rm ~/.ssh/id_rsa` and
//! `find / -exec "/opt/x/rm" -rf {} +` were allowed. Commands are data only;
//! nothing is run.

use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{
    config::Config, evaluator::evaluate_command, load_default_allowlists,
};

/// The decision and the rule that decided it.
fn verdict(cmd: &str) -> (bool, Option<String>) {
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

/// Ways to name rm by a path; `rm` is replaced by each.
///
/// A quoted path with whitespace in a directory (`"/opt/my tools/rm"`) is one
/// shell word. Command-word normalization used to drop the quotes and split it
/// into two, so the rm classifier saw a command named `/opt/my`.
const SPELLINGS: &[&str] = &[
    "/opt/x/rm",
    "\"/opt/x/rm\"",
    "'/opt/x/rm'",
    "./rm",
    "\"./rm\"",
    "\"/opt/my tools/rm\"",
    "'/opt/my tools/rm'",
];

/// Quoted text with whitespace that is not a path to a program keeps the old
/// reading: the words inside it are read as a command line.
#[test]
fn quoted_command_text_without_a_directory_keeps_its_reading() {
    for cmd in [
        "\"rm -rf /\"",
        "\"rm -rf ~\" && true",
        "\"/usr/bin/rm -rf /\"",
    ] {
        assert!(verdict(cmd).0, "{cmd}: {:?}", verdict(cmd).1);
    }
}

/// The same holds for unlink, which had the same split in the default view.
#[test]
fn a_quoted_path_with_a_space_to_unlink_is_unlink() {
    let (denied, rule) = verdict("\"/opt/my tools/unlink\" /etc/passwd");
    assert!(denied, "{rule:?}");
    assert_eq!(verdict("unlink /etc/passwd").0, denied);
}

/// rm invocations, each written with a bare `rm` command word.
const DENIED: &[&str] = &[
    "rm -rf /",
    "rm -r /etc",
    "rm -rf ~",
    "rm -rf \"$HOME\"",
    "rm ~/.ssh/id_rsa",
    "rm -rf /*",
    "rm -rf ./build",
];

/// Where rm runs from; `{c}` is the rm command word.
const CONTEXTS: &[&str] = &[
    "sudo {c} -rf /",
    "env {c} -rf /",
    "if true; then {c} -rf /; fi",
    "( {c} -rf / )",
    "find / -exec {c} -rf {} +",
    "echo / | xargs {c} -rf",
];

#[test]
fn a_path_to_rm_is_denied_as_bare_rm_is() {
    let mut failures = Vec::new();
    for bare in DENIED {
        let expected = verdict(bare);
        assert!(expected.0, "the bare form must be denied: {bare:?}");
        for spelling in SPELLINGS {
            let cmd = bare.replacen("rm", spelling, 1);
            let got = verdict(&cmd);
            if got != expected {
                failures.push(format!("{cmd:?}: {got:?}, bare gave {expected:?}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_path_to_rm_is_denied_behind_wrappers_and_frontends() {
    let mut failures = Vec::new();
    for context in CONTEXTS {
        let bare = context.replace("{c}", "rm");
        assert!(verdict(&bare).0, "the bare form must be denied: {bare:?}");
        for spelling in SPELLINGS {
            let cmd = context.replace("{c}", spelling);
            if !verdict(&cmd).0 {
                failures.push(cmd);
            }
        }
    }
    assert!(failures.is_empty(), "allowed:\n{}", failures.join("\n"));
}

/// A path to rm gets the bare form's verdict on the allow side too: the
/// temp-directory exemption and a plain file.
#[test]
fn a_path_to_rm_is_allowed_where_bare_rm_is() {
    for bare in ["rm -rf /tmp/a/b", "rm notes.txt"] {
        assert!(!verdict(bare).0, "the bare form must be allowed: {bare:?}");
        for spelling in SPELLINGS {
            let cmd = bare.replacen("rm", spelling, 1);
            assert!(!verdict(&cmd).0, "must be allowed: {cmd:?}");
        }
    }
}

/// Only a last path component that is exactly `rm` names rm, and only in
/// command position.
#[test]
fn other_names_and_arguments_are_not_rm() {
    for cmd in [
        "echo \"/opt/x/rm\" -rf /",
        "grep -r \"/opt/x/rm\" /",
        "ls -l /opt/x/rm",
        "\"/opt/x/rmdir\" -p a/b",
        "\"/opt/x/farm\" -rf /",
        "\"/opt/x/rm.sh\" -rf /",
        "/opt/rm/tool -rf /",
    ] {
        assert!(!verdict(cmd).0, "must be allowed: {cmd:?}");
    }
}

/// A quoted command line kept as data and run later is read as before: an
/// array element, a call argument, or a path followed by options or operands.
/// Reading it as one program path hid the command from every rule.
#[test]
fn quoted_command_lines_run_later_keep_their_verdict() {
    for command in [
        "cmds=(\"/bin/rm -rf /srv/data/x\"); ${cmds[0]}",
        "cmds=(\n  \"/bin/rm -rf /srv/data/x\"\n)\nfor c in \"${cmds[@]}\"; do $c; done",
        "\"/bin/rm -rf /srv/data/x\"",
        "\"/usr/bin/git reset --hard origin/main\"",
    ] {
        let (denied, rule) = verdict(command);
        assert!(denied, "{command:?}: {rule:?}");
    }
}
