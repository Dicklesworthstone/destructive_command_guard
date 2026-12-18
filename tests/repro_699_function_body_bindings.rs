//! Regression tests for issue #699: a literal binding made inside a function
//! body resolves a later use of it in the same body, as it does at the top
//! level. `local NAME=VALUE` assigns there. Bindings never cross the body
//! boundary, and anything in the command that can change what the body's
//! assignment does keeps the original denial. A quoted use of a value whose
//! last path component is literal (`r="/x/$1/vm.sh"`) runs that file, so it
//! is judged by that basename. Commands are data only; nothing is run.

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

/// The issue's table: each row was denied as `core.git:branch-dynamic-token`.
#[test]
fn a_binding_inside_a_function_body_resolves_its_use_issue_699() {
    for cmd in [
        r#"f() { r=/x/vm.sh; "$r" -d x; }; f"#,
        r#"f() { local r=/x/vm.sh; "$r" -d x; }; f"#,
        r#"f() { local r=/x/vm.sh; "$r" -D x; }; f"#,
        r#"f() { local r=/x/vm.sh; "$r" -f x; }; f"#,
        // Other definition and layout forms.
        r#"function f { local r=/x/vm.sh; "$r" -d x; }; f"#,
        r#"function f() { local r=/x/vm.sh; "$r" -d x; }; f"#,
        r#"f() ( r=/x/vm.sh; "$r" -d x ); f"#,
        "f() {\n  local r=/x/vm.sh\n  \"$r\" -d x\n}\nf",
        r#"f() { local r='/x/vm.sh'; "$r" -d x; }; f"#,
        // Called in parallel, as in the report.
        r#"f() { local r=/x/vm.sh; "$r" -d x; }; f a & f b & wait"#,
        // Two functions, each with its own binding.
        r#"f() { local r=/x/vm.sh; "$r" -d x; }; g() { local s=/y/run.sh; "$s" -D y; }; f; g"#,
        // Not Git even with Git's argv.
        r#"f() { r=/x/vm.sh; "$r" branch -D main; }; f"#,
    ] {
        assert!(!denied(cmd), "must be allowed: {cmd:?}");
    }
}

/// Rows of the table that were already allowed stay allowed.
#[test]
fn the_already_allowed_rows_stay_allowed_issue_699() {
    for cmd in [
        r#"r=/x/vm.sh; "$r" -d x"#,
        r#"f() { local r=/x/vm.sh; "$r" -m x; }; f"#,
        "f() { /x/vm.sh -d x; }; f",
    ] {
        assert!(!denied(cmd), "must be allowed: {cmd:?}");
    }
}

/// A binding never crosses the body boundary in either direction.
#[test]
fn bindings_do_not_cross_the_body_boundary_issue_699() {
    for cmd in [
        // `local` outside a function fails, so `r` is never set.
        r#"local r=/x/vm.sh; "$r" -d x"#,
        // The function can run after the outer value changed.
        r#"r=/x/vm.sh; f() { "$r" -d x; }; f"#,
        // The function runs after the outer value changed.
        r#"r=/x/vm.sh; f() { "$r" branch -D main; }; r=git; f"#,
        // A body's binding does not reach the caller.
        r#"f() { local r=/x/vm.sh; }; f; "$r" -d x"#,
        // Nor another function.
        r#"f() { local r=/x/vm.sh; }; g() { "$r" -d x; }; f; g"#,
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}

/// What the binding names is judged: a body binding of Git is Git.
#[test]
fn a_body_binding_is_judged_by_what_it_names_issue_699() {
    for cmd in [
        r#"f() { local r=git; "$r" branch -D main; }; f"#,
        r#"f() { r=/usr/bin/git; "$r" reset --hard; }; f"#,
        r#"f() { local r=rm; "$r" -rf /; }; f"#,
        // A proven body does not hide its siblings.
        r#"f() { r=/x/vm.sh; "$r" -d x; git reset --hard; }; f"#,
        r#"f() { r=/x/vm.sh; "$r" -d x; }; f; git branch -D main"#,
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}

/// Inside the body the model reads statements exactly as at the top level:
/// anything between the assignment and the use keeps the denial.
#[test]
fn the_body_follows_the_top_level_rules_issue_699() {
    for cmd in [
        r#"f() { r=/x/vm.sh; g; "$r" branch -D main; }; f"#,
        r#"f() { r=/x/vm.sh || true; "$r" branch -D main; }; f"#,
        r#"f() { r="/x/$(id -u)/vm.sh"; "$r" branch -D main; }; f a"#,
        r#"f() { local -r r=/x/vm.sh; "$r" branch -D main; }; f"#,
        r#"f() { local r; "$r" branch -D main; }; f"#,
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
    // Several assignments in one statement read the same in a body.
    for (top, body) in [
        (
            r#"x=1 r=/x/vm.sh; "$r" -d x"#,
            r#"f() { local x=1 r=/x/vm.sh; "$r" -d x; }; f"#,
        ),
        (
            r#"x=1 r=/x/vm.sh; "$r" -d x"#,
            r#"f() { x=1 r=/x/vm.sh; "$r" -d x; }; f"#,
        ),
    ] {
        assert_eq!(denied(top), denied(body), "{top:?} vs {body:?}");
    }
}

/// The body's proof holds only if nothing in the command can change what its
/// assignment does. Each hazard is checked against the same command without
/// it, which is allowed.
#[test]
fn anything_that_can_change_the_assignment_keeps_the_denial_issue_699() {
    let body = r#"f() { r=/x/vm.sh; "$r" branch -D main; }; f"#;
    let local_body = r#"f() { local r=/x/vm.sh; "$r" branch -D main; }; f"#;
    assert!(!denied(body), "control must be allowed: {body:?}");
    assert!(
        !denied(local_body),
        "control must be allowed: {local_body:?}"
    );
    for prefix in [
        // Read-only or an attribute that rewrites the value.
        "readonly r=git; ",
        "declare -r r=git; ",
        "typeset -l r; ",
        "export -n r; ",
        // Code the model cannot read, run before the call.
        "eval \"$SETUP\"; ",
        "source ./setup.sh; ",
        ". ./setup.sh; ",
        "builtin eval \"$SETUP\"; ",
        "command eval \"$SETUP\"; ",
        // A DEBUG trap runs between the assignment and the use.
        "trap 'r=git' DEBUG; ",
        // Shell options and aliases.
        "shopt -s localvar_inherit; ",
        "alias local=:; ",
        // An unresolved dynamic command can be any of the above.
        "$SETUP; ",
        "\"$SETUP\" x; ",
    ] {
        for control in [body, local_body] {
            let cmd = format!("{prefix}{control}");
            assert!(denied(&cmd), "must stay denied: {cmd:?}");
        }
    }
    // A hazard later in the body matters too: the function can run again.
    let cmd = r#"f() { r=/x/vm.sh; "$r" branch -D main; eval "$X"; }; f; f"#;
    assert!(denied(cmd), "must stay denied: {cmd:?}");
    // A function that replaces `local`.
    let cmd = format!("local() {{ :; }}; {local_body}");
    assert!(denied(&cmd), "must stay denied: {cmd:?}");
    // The caller may set IFS, so an unquoted use is not proven.
    let cmd = r"IFS=/; f() { r=/x/vm.sh; $r branch -D main; }; f";
    assert!(denied(cmd), "must stay denied: {cmd:?}");
}

/// `r="/x/$1/vm.sh"; "$r" -d x`: the quoted expansion is one word naming a
/// file by path, so it is never Git, whatever `$1` holds.
#[test]
fn a_quoted_fixed_basename_is_judged_by_its_basename_issue_699() {
    for cmd in [
        r#"r="/x/$1/vm.sh"; "$r" -d x"#,
        r#"r="/x/$1/vm.sh"; "$r" -D x; "$r" -f y"#,
        r#"r="$HOME/bin/vm.sh"; "$r" branch -D main"#,
        r#"r=${BASE}/run.sh; "$r" -d x"#,
        r#"r="$BASE"/'run.sh'; "$r" -d x"#,
        r#"f() { local r="/data/exp-$1/repo/test/vm.sh"; "$r" -d x; }; f a"#,
        r#"f() { r="/data/exp-$1/repo/test/vm.sh"; "$r" -d x; }; f a & f b & wait"#,
    ] {
        assert!(!denied(cmd), "must be allowed: {cmd:?}");
    }
}

/// Only that exact shape: everything else keeps the denial.
#[test]
fn other_dynamic_values_and_uses_stay_denied_issue_699() {
    for cmd in [
        // Unquoted: `$1` can split into other words.
        r#"r="/x/$1/vm.sh"; $r branch -D main"#,
        // No literal path suffix: the value can be `git`.
        r#"r="$1"; "$r" branch -D main"#,
        r#"r="vm-$1"; "$r" branch -D main"#,
        r#"r="/x/$1"; "$r" branch -D main"#,
        r#"r="/x/$1/"; "$r" branch -D main"#,
        r#"r="/x/$1/.."; "$r" branch -D main"#,
        // Expansions that run code or assign.
        r#"r="/x/$(id -u)/vm.sh"; "$r" branch -D main"#,
        r#"r="/x/`id -u`/vm.sh"; "$r" branch -D main"#,
        r#"r="/x/${y:=1}/vm.sh"; "$r" branch -D main"#,
        r#"r="/x/$((y=1))/vm.sh"; "$r" branch -D main"#,
        r#"r="/x/$@/vm.sh"; "$r" branch -D main"#,
        // Not straight after the assignment.
        r#"r="/x/$1/vm.sh"; cd /tmp; "$r" branch -D main"#,
        r#"r="/x/$1/vm.sh" && "$r" branch -D main"#,
        r#"true || x=1; r="/x/$1/vm.sh"; "$r" branch -D main"#,
        // Behind a wrapper.
        r#"r="/x/$1/vm.sh"; sudo "$r" branch -D main"#,
        // Several assignments in one statement.
        r#"f() { local x="$1" r="/x/$1/vm.sh"; "$r" branch -D main; }; f a"#,
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}

/// The basename is what runs, so it is judged as that program.
#[test]
fn a_fixed_basename_is_judged_as_the_program_it_names_issue_699() {
    for cmd in [
        r#"r="$HOME/bin/git"; "$r" branch -D main"#,
        r#"r="$HOME/bin/git"; "$r" reset --hard"#,
        r#"r="$D/rm"; "$r" -rf /"#,
        r#"f() { local r="$1/git"; "$r" push --force origin main; }; f /usr/bin"#,
    ] {
        assert!(denied(cmd), "must stay denied: {cmd:?}");
    }
}
