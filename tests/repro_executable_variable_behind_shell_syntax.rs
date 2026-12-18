//! A command word held in a variable is judged the same behind shell syntax
//! as on its own. `r=git; "$r" reset --hard` was denied, but the same use
//! after a subshell's `(`, a function header `f() {`, a case pattern `x)` or
//! a control keyword the binding model stops at was allowed, and so was an
//! unbound `"$r" reset --hard` behind those heads. Commands are data only;
//! nothing is run.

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

/// (value bound to `r`, the use) — each is denied written out at the top
/// level.
const FAMILIES: &[(&str, &str)] = &[
    ("git", r#""$r" reset --hard"#),
    ("git", r#""$r" branch -D main"#),
    ("git", r#""$r" push --force origin main"#),
    ("git", r#""$r" clean -fdx"#),
    ("rm", r#""$r" -rf /"#),
    ("find", r#""$r" / -delete"#),
    ("dd", r#""$r" if=/dev/zero of=/dev/sda"#),
    ("shred", r#""$r" -u /etc/passwd"#),
    ("truncate", r#""$r" -s 0 /etc/passwd"#),
];

/// Where the use sits; `{v}` is the bound value and `{c}` the use.
const PLACES: &[&str] = &[
    "r={v}; f() {{ {c}; }}; f",
    "r={v}; f() ( {c} ); f",
    "r={v}; function f {{ {c}; }}; f",
    "r={v}; ( {c} )",
    "r={v}; ( echo; {c} )",
    "r={v}; ( ( {c} ) )",
    "r={v}; case x in x) {c};; esac",
    "r={v}; case x in a) :;; x) {c};; esac",
    "r={v}; case x in (x) {c};; esac",
    "r={v}; if true; then echo; {c}; fi",
    "r={v}; while true; do {c}; done",
    "r={v}; for n in 1; do f() {{ {c}; }}; f; done",
    "r={v}; if true; then ( {c} ); fi",
    "r={v}; . ./lib.sh; {c}",
    "r={v}\nf() {{\n  {c}\n}}\nf",
    "r={v}\nif true; then\n  {c}\nfi",
];

#[test]
fn a_bound_command_word_is_judged_behind_shell_syntax() {
    let mut allowed = Vec::new();
    for (value, use_) in FAMILIES {
        let top = format!("r={value}; {use_}");
        assert!(denied(&top), "control must be denied: {top:?}");
        for place in PLACES {
            let cmd = place.replace("{v}", value).replace("{c}", use_);
            let cmd = cmd.replace("{{", "{").replace("}}", "}");
            if !denied(&cmd) {
                allowed.push(cmd);
            }
        }
    }
    assert_eq!(allowed, Vec::<String>::new());
}

/// A function body runs when it is called, with the value the name holds
/// then, not when it is defined.
#[test]
fn a_function_body_sees_the_value_at_the_call() {
    for cmd in [
        r#"r=/x/vm.sh; f() { "$r" branch -D main; }; r=git; f"#,
        r#"r=/x/vm.sh; f() { "$r" branch -D main; }; r=git && f"#,
        r#"r=/x/vm.sh; f() ( "$r" reset --hard ); r=git; f"#,
        r#"r=/x/vm.sh; f() { "$r" if=/dev/zero of=/dev/sda; }; r=dd; f"#,
        r#"r=/x/vm.sh; g() { r=dd; }; f() { "$r" of=/dev/sda; }; g; f"#,
        r#"for r in ls dd; do f() { "$r" of=/dev/sda; }; f; done"#,
    ] {
        assert!(denied(cmd), "must be denied: {cmd:?}");
    }
}

/// With no binding in the command, Git and rm still read an unknown command
/// word as possibly theirs, behind these heads too.
#[test]
fn an_unbound_command_word_is_judged_behind_shell_syntax() {
    for cmd in [
        r#"f() { "$r" reset --hard; }; f"#,
        r"f() { $r branch -D main; }; f",
        r#"f() ( "$r" reset --hard ); f"#,
        r#"( "$r" reset --hard )"#,
        r#"("$r" reset --hard)"#,
        r#"( echo; "$r" reset --hard )"#,
        r#"( "$r" reset --hard ) > /dev/null 2>&1"#,
        r#"case x in x) "$r" reset --hard;; esac"#,
        r#"case x in a) :;; x) "$r" push --force;; esac"#,
        r#"f() { "$r" -rf /; }; f"#,
        r#"case x in x) "$r" -rf /;; esac"#,
    ] {
        assert!(denied(cmd), "must be denied: {cmd:?}");
    }
}

/// Reading through the heads changes nothing for what was already allowed.
#[test]
fn harmless_commands_behind_shell_syntax_stay_allowed() {
    for cmd in [
        r#"r=/x/vm.sh; "$r" -d x"#,
        r"f() { /x/vm.sh -d x; }; f",
        r#"r=ls; if true; then "$r" -la; fi"#,
        r#"r=ls; f() { "$r" -la; }; f"#,
        r#"r=ls; ( "$r" -la )"#,
        r#"for t in git hg; do "$t" status; done"#,
        r#"case "$1" in start) "$SVC" status;; esac"#,
        r"( cd /tmp && ls )",
        r#"( "$CMD" --version )"#,
        r#"f() { "$1" --help; }; f git"#,
        r#"run() { "$@"; }; run ls"#,
        "( git status )",
        "f() { git status; }; f",
        r#"x=$(git rev-parse HEAD); ( echo "$x" )"#,
        "(( n = 1 + 2 ))",
    ] {
        assert!(!denied(cmd), "must stay allowed: {cmd:?}");
    }
}
