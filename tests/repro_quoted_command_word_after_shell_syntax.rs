//! A quoted command word is the command the shell runs wherever a command can
//! start. `'shred' -u /etc/passwd` was denied, but the same quoted word after
//! a subshell's `(`, a group's `{`, `!`, `time`, a control keyword such as
//! `if` or `do`, a prefix assignment `x=1` or a function header `f()` was
//! read as quoted data, and every rule that matched it was dropped. Commands
//! are data only; nothing is run.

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

/// Commands denied when written at the top level, each with its command word
/// quoted.
const COMMANDS: &[&str] = &[
    "'shred' -u /etc/passwd",
    "\"shred\" -u /etc/passwd",
    "'find' / -delete",
    "'truncate' -s 0 /etc/passwd",
    "'git' reset --hard",
];

/// Where the command sits; `{c}` is the command.
const PLACES: &[&str] = &[
    "( {c} )",
    "({c})",
    "( ( {c} ) )",
    "{{ {c}; }}",
    "! {c}",
    "time {c}",
    "if {c}; then :; fi",
    "if true; then {c}; fi",
    "if true; then :; else {c}; fi",
    "while :; do {c}; done",
    "x=1 {c}",
    "x=1 y='a b' {c}",
    "f() {{ {c}; }}; f",
    "true; {c}",
];

#[test]
fn a_quoted_command_word_is_judged_after_shell_syntax() {
    let mut allowed = Vec::new();
    for place in PLACES {
        for command in COMMANDS {
            assert!(denied(command), "the bare form must be denied: {command:?}");
            let full = place.replace("{c}", command);
            if !denied(&full) {
                allowed.push(full);
            }
        }
    }
    assert_eq!(allowed, Vec::<String>::new());
}

#[test]
fn quoted_arguments_after_shell_syntax_stay_data() {
    for cmd in [
        "( echo 'shred -u /etc/passwd' )",
        "( 'echo' 'shred -u /etc/passwd' )",
        "{ echo 'git reset --hard'; }",
        "if true; then echo 'git reset --hard'; fi",
        "while :; do printf '%s\\n' 'rm -rf /'; done",
        "time echo 'rm -rf /'",
        "! grep -q 'git reset --hard' notes.md",
        "x=1 echo 'rm -rf /'",
        "x='rm -rf /' true",
        "f() { echo 'git reset --hard'; }; f",
        "echo then 'shred -u /etc/passwd'",
        "echo '( shred -u /etc/passwd )'",
        "for w in 'git reset --hard'; do echo \"$w\"; done",
        "git commit -m 'x=1 rm -rf /'",
    ] {
        assert!(!denied(cmd), "must stay allowed: {cmd:?}");
    }
}
