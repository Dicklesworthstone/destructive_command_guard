//! bd-binding-model-variants-fd5q: real-binary CLI + PreToolUse hook tests for
//! POSIX executable binding model improvements:
//!   (a) per-segment separator handling (`||`, `|`, `&&`, `&`)
//!   (b) stepping over neutral commands (`echo`, `:`, `[ ]`, `[[ ]]`, `test`, `true`, `X=1 true`)
//!   (c) `export` / `readonly` / `declare` bindings and use-site wrappers (`sudo`, `env`, `time`, `exec`, `command`, `nohup`, `nice`)
//!   (d) unified quoted `"$VAR"` handling between `posix` and `unknown`
//!   (e) bounded >64 assignment handling without blanket fail-closed on later unrelated vars
//!   (f) #680: inherited literal bindings retain their proof inside pipelines
//!   (g) shared binding proofs distinguish parent assignments from pipeline and comment text

use std::io::Write;
use std::process::{Command, Stdio};

fn dcg_test_verdict(command: &str, dialect: &str) -> serde_json::Value {
    let scratch = tempfile::tempdir().expect("scratch dir");
    let home = scratch.path().join("home");
    std::fs::create_dir(&home).expect("home dir");

    let mut child = Command::new(env!("CARGO_BIN_EXE_dcg"))
        .args(["test", "--stdin", "--dialect", dialect, "--format", "json"])
        .env_clear()
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("DCG_ALLOWLIST_SYSTEM_PATH", "")
        .env("DCG_NO_SELF_HEAL", "1")
        .env("DCG_SELF_HEAL_HOOK", "0")
        .env("DCG_HISTORY_DISABLED", "1")
        .env("DCG_HOOK_TIMEOUT_MS", "5000")
        .env("DCG_AST_TIMEOUT_MS", "5000")
        .env("DCG_HEREDOC_TIMEOUT_MS", "5000")
        .current_dir(scratch.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dcg test");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(command.as_bytes())
        .expect("write command");
    let output = child.wait_with_output().expect("wait dcg test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
        panic!("invalid JSON for {command:?} ({dialect}): {err}\nstdout={stdout}\nstderr={stderr}")
    })
}

fn hook_decision(command: &str, tool_name: &str) -> (String, String) {
    let scratch = tempfile::tempdir().expect("scratch dir");
    let home = scratch.path().join("home");
    std::fs::create_dir(&home).expect("home dir");
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": tool_name,
        "tool_input": { "command": command }
    })
    .to_string();

    let mut child = Command::new(env!("CARGO_BIN_EXE_dcg"))
        .env_clear()
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("DCG_ALLOWLIST_SYSTEM_PATH", "")
        .env("DCG_NO_SELF_HEAL", "1")
        .env("DCG_SELF_HEAL_HOOK", "0")
        .env("DCG_HISTORY_DISABLED", "1")
        .env("DCG_HOOK_TIMEOUT_MS", "5000")
        .env("DCG_AST_TIMEOUT_MS", "5000")
        .env("DCG_HEREDOC_TIMEOUT_MS", "5000")
        .current_dir(scratch.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dcg hook");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.as_bytes())
        .expect("write hook payload");
    let output = child.wait_with_output().expect("wait dcg hook");
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    if stdout.is_empty() {
        assert!(output.status.success(), "{command:?}: {stderr}");
        return ("allow".to_string(), stdout);
    }
    let value: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid hook JSON for {command:?}: {e}; stdout={stdout}"));
    let decision = value["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    (decision, stdout)
}

fn assert_binding_verdict(command: &str, expected: &str, rule: Option<&str>) {
    for dialect in ["posix", "unknown"] {
        let verdict = dcg_test_verdict(command, dialect);
        assert_eq!(
            verdict["decision"].as_str(),
            Some(expected),
            "{command:?} ({dialect}): {verdict}"
        );
        if let Some(rule) = rule {
            assert_eq!(
                verdict["rule_id"].as_str(),
                Some(rule),
                "resolved command must keep its rule: {command:?} ({dialect}): {verdict}"
            );
        }
    }
    let (decision, stdout) = hook_decision(command, "Bash");
    assert_eq!(decision, expected, "hook: {command:?}: {stdout}");
    if let Some(rule) = rule {
        let verdict: serde_json::Value = serde_json::from_str(&stdout).expect("hook denial JSON");
        assert_eq!(
            verdict["hookSpecificOutput"]["ruleId"].as_str(),
            Some(rule),
            "hook must keep the resolved command's rule: {command:?}: {stdout}"
        );
    }
}

#[test]
fn issue_680_literal_executable_bindings_allow_benign_pipelines() {
    for command in [
        "T=/usr/bin/true; $T -d | cat",
        "T=/usr/bin/true; $T -D | cat",
        "T=/usr/bin/true; $T -f | cat",
        "T=/usr/bin/true; $T -dump | grep -c y",
        r#"T=/usr/bin/true; "$T" -d | cat"#,
        "T=/usr/bin/true; ${T} -D | cat",
        r#"T='/usr/bin/true'; "${T}" -f | cat"#,
        "T=/usr/bin/true\n$T -d | cat",
        "T=/usr/bin/true; $T -d |& cat",
        "T=/usr/bin/true; echo x | $T -d",
        "T=/usr/bin/true; echo x | $T -d | cat",
        "T=/usr/bin/true; $T -d | $T -f",
        r#"LSR=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister; $LSR -dump 2>/dev/null | grep -c "identifier: *com.example.app$""#,
        // Literal and non-pipeline controls from the issue remain allowed.
        "/usr/bin/true -dump | grep -c y",
        "T=/usr/bin/true; $T -d x",
        "T=/usr/bin/true; $T -dump",
        "T=/usr/bin/true; $T -x | cat",
        // Reconstruct the complete pipeline so literal stdin stays analyzable.
        "S=sh; printf 'echo safe' | $S",
    ] {
        assert_binding_verdict(command, "allow", None);
    }
}

#[test]
fn issue_680_bound_pipeline_producer_preserves_literal_dialect_policy() {
    let bound = "P=printf; $P 'echo safe' | sh";
    // POSIX quoting preserves the executable word. Unknown dialect analysis
    // must still apply its conservative PowerShell view to that literal form.
    let literal = "P=printf; 'printf' 'echo safe' | sh";
    for dialect in ["posix", "unknown"] {
        let bound_verdict = dcg_test_verdict(bound, dialect);
        let literal_verdict = dcg_test_verdict(literal, dialect);
        assert_eq!(
            bound_verdict["decision"], literal_verdict["decision"],
            "binding must preserve literal pipeline policy ({dialect}): \
             bound={bound_verdict}; literal={literal_verdict}"
        );
        if dialect == "posix" {
            assert_eq!(
                bound_verdict["decision"].as_str(),
                Some("allow"),
                "literal shell stdin must remain analyzable: {bound_verdict}"
            );
        }
    }
    let plain_literal = "printf 'echo safe' | sh";
    let plain_verdict = dcg_test_verdict(plain_literal, "posix");
    assert_eq!(
        plain_verdict["decision"].as_str(),
        Some("allow"),
        "literal POSIX pipeline control: {plain_verdict}"
    );
    for command in [bound, literal, plain_literal] {
        let (decision, stdout) = hook_decision(command, "Bash");
        assert_eq!(decision, "allow", "Bash hook: {command:?}: {stdout}");
    }
}

#[test]
fn issue_680_bound_git_commands_in_pipelines_keep_destructive_rules() {
    for (command, rule) in [
        ("G=git; $G branch -d topic | cat", "core.git:branch-delete"),
        (
            r#"G=/usr/bin/git; "$G" branch -D topic | cat"#,
            "core.git:branch-force-delete",
        ),
        (
            "G=git; ${G} branch -f topic HEAD | cat",
            "core.git:branch-force-delete",
        ),
        ("G=git; $G reset --hard | cat", "core.git:reset-hard"),
        (
            "G=git; echo x | $G reset --hard | cat",
            "core.git:reset-hard",
        ),
        (
            "G='git branch'; $G -d topic | cat",
            "core.git:branch-delete",
        ),
        // A safe resolved stage cannot hide an independently destructive stage.
        (
            "T=/usr/bin/true; $T -d | git reset --hard",
            "core.git:reset-hard",
        ),
        (
            "T=/usr/bin/true; $T -d | cat; git reset --hard",
            "core.git:reset-hard",
        ),
    ] {
        assert_binding_verdict(command, "deny", Some(rule));
    }
}

#[test]
fn issue_680_unproven_or_stage_local_bindings_cannot_hide_destructive_commands() {
    for command in [
        "$T -d | cat",
        "T=$OTHER; $T -d | cat",
        "T=/usr/bin/true; read T; $T -d | cat",
        // wait -p may unset its output variable, exposing Git as the command.
        "T=/usr/bin/true; wait -n -p T; $T git branch -D topic | cat",
        // Array subscripts in shell tests can execute arithmetic assignments.
        "T=/usr/bin/true; [[ -v X[T=1] ]]; $T -d | cat",
        // The safe conditional assignment is skipped, so Git still executes.
        "T=git; false && T=/usr/bin/true; $T branch -d topic | cat",
        "false && # note\nT=/usr/bin/true\n$T -d | cat",
        // Assignments in a producer cannot prove a sibling's executable or IFS.
        "T=/usr/bin/true | $T -d",
        "T='git branch'; IFS= | $T -d topic",
        // Neither |& nor a comment makes a pipeline assignment unconditional.
        "echo hi |& T=/usr/bin/true; $T -d | cat",
        "echo hi | # note\nT=/usr/bin/true\n$T -d | cat",
        // A producer's assignment cannot replace the parent shell's Git binding.
        "T=git; T=/usr/bin/true | cat; $T branch -D topic",
        // An asynchronous assignment likewise supplies no parent-shell proof.
        "T=git; T=/usr/bin/true & $T branch -f topic HEAD | cat",
        // An altered command lookup cannot lend its benign spelling as proof.
        "hash -p /usr/bin/git true; T=true; $T branch -D topic | cat",
        // Resolving either endpoint must retain the stdin producer/consumer edge.
        "S=sh; printf 'git reset --hard' | $S",
        "P=printf; $P 'git reset --hard' | sh",
        // Arguments to an otherwise harmless stage may still execute commands.
        r#"T=/usr/bin/true; $T -d "$(git reset --hard)" | cat"#,
    ] {
        assert_binding_verdict(command, "deny", None);
    }
}

#[test]
fn parent_binding_proofs_reject_pipeline_conditional_and_comment_assignments() {
    // These prefixes never establish an unconditional binding in the parent
    // shell. The apparent temporary path must not authorize use of an ambient
    // variable by any of the shared resolver's permission-lifting callers.
    for prefix in [
        "echo x |& D=/tmp/dcg-scope; ",
        "echo x | # pipeline continues\nD=/tmp/dcg-scope\n",
        "echo x |& # pipeline continues\nD=/tmp/dcg-scope\n",
        "false && # assignment is skipped\nD=/tmp/dcg-scope\n",
        "true || # assignment is skipped\nD=/tmp/dcg-scope\n",
        "echo x | \\\nD=/tmp/dcg-scope\n",
        "false && \\\nD=/tmp/dcg-scope\n",
        "true || \\\nD=/tmp/dcg-scope\n",
        "# comment; D=/tmp/dcg-scope\n",
        "echo x # comment; D=/tmp/dcg-scope\n",
        "D=/tmp/dcg-scope && true & ",
        "D=/tmp/dcg-scope || true & ",
    ] {
        for use_site in [
            r#"rm -rf "$D""#,
            r#"mv "$D" /tmp/dcg-destination"#,
            r#"printf x > "$D""#,
        ] {
            assert_binding_verdict(&format!("{prefix}{use_site}"), "deny", None);
        }
    }
}

#[test]
fn parent_binding_proofs_preserve_independent_literal_assignments() {
    // Comments and operator-looking data do not prevent an independent
    // statement from assigning in the parent. A preceding background operator
    // affects the previous command, not this assignment.
    for prefix in [
        "D=/tmp/dcg-scope; ",
        "echo x\nD=/tmp/dcg-scope\n",
        "echo x & D=/tmp/dcg-scope; ",
        "echo x & # prior command only\nD=/tmp/dcg-scope\n",
        "# comment mentions |& and &&\nD=/tmp/dcg-scope\n",
    ] {
        for use_site in [
            r#"rm -rf "$D""#,
            r#"mv "$D" /tmp/dcg-destination"#,
            r#"printf x > "$D""#,
        ] {
            assert_binding_verdict(&format!("{prefix}{use_site}"), "allow", None);
        }
    }
    // Quoted operator data is inert in POSIX. Unknown-dialect evaluation may
    // still refuse a variable whose binding has different PowerShell syntax.
    for use_site in [
        r#"rm -rf "$D""#,
        r#"mv "$D" /tmp/dcg-destination"#,
        r#"printf x > "$D""#,
    ] {
        let command = format!("echo '# |& &&'; D=/tmp/dcg-scope; {use_site}");
        let verdict = dcg_test_verdict(&command, "posix");
        assert_eq!(verdict["decision"].as_str(), Some("allow"), "{verdict}");
        let (decision, stdout) = hook_decision(&command, "Bash");
        assert_eq!(decision, "allow", "{command:?}: {stdout}");
    }
}

#[test]
fn background_loop_bindings_prove_local_uses_only() {
    for use_site in [
        r#"rm -rf "$D""#,
        r#"mv "$D" /tmp/dcg-destination"#,
        r#"printf x > "$D""#,
    ] {
        for (command, expected) in [
            (
                format!("for D in /tmp/dcg-scope; do {use_site}; done &"),
                "allow",
            ),
            (
                format!("true && for D in /tmp/dcg-scope; do {use_site}; done &"),
                "allow",
            ),
            (
                format!("for D in /tmp/dcg-scope; do :; done & {use_site}"),
                "deny",
            ),
        ] {
            let verdict = dcg_test_verdict(&command, "posix");
            assert_eq!(verdict["decision"].as_str(), Some(expected), "{verdict}");
            let (decision, stdout) = hook_decision(&command, "Bash");
            assert_eq!(decision, expected, "{command:?}: {stdout}");
        }
    }
}

#[test]
fn fd5q_separators_neutral_commands_declarations_and_wrappers_deny_destructive() {
    let destructive = [
        // (a) Per-segment separator handling (`||`, `|`, `&&`, `&`)
        "d=mkfs.ext4; false || $d /dev/sda",
        "false || d=git; $d reset --hard",
        "d=mkfs.ext4; echo x | $d /dev/sda",
        "d=mkfs.ext4; true & $d /dev/sda",
        // (b) Stepping over neutral commands between binding and use
        "d=mkfs.ext4; echo checking; $d /dev/sda",
        "d=mkfs.ext4; :; $d /dev/sda",
        "d=mkfs.ext4; [ -d /tmp ]; $d /dev/sda",
        "d=mkfs.ext4; [[ -d /tmp ]]; $d /dev/sda",
        "d=mkfs.ext4; test -d /tmp && $d /dev/sda",
        "d=mkfs.ext4; true; $d /dev/sda",
        "d=mkfs.ext4; X=1 true; $d /dev/sda",
        // (c) export / readonly / declare bindings
        "export d=mkfs.ext4; $d /dev/sda",
        "readonly d=mkfs.ext4; $d /dev/sda",
        "declare d=mkfs.ext4; $d /dev/sda",
        "declare -x d=mkfs.ext4; $d /dev/sda",
        // (c) Use-site wrappers
        "d=mkfs.ext4; sudo $d /dev/sda",
        "d=mkfs.ext4; sudo -u root $d /dev/sda",
        "d=mkfs.ext4; env $d /dev/sda",
        "d=mkfs.ext4; env FOO=1 $d /dev/sda",
        "d=mkfs.ext4; time $d /dev/sda",
        "d=mkfs.ext4; exec $d /dev/sda",
        "d=mkfs.ext4; command $d /dev/sda",
        "d=mkfs.ext4; nohup $d /dev/sda",
        "d=mkfs.ext4; nice -n 5 $d /dev/sda",
    ];
    for command in destructive {
        for dialect in ["posix", "unknown"] {
            let verdict = dcg_test_verdict(command, dialect);
            assert_eq!(
                verdict["decision"].as_str(),
                Some("deny"),
                "{command:?} ({dialect}): {verdict}"
            );
        }
        let (decision, stdout) = hook_decision(command, "Bash");
        assert_eq!(decision, "deny", "hook must deny {command:?}: {stdout}");
    }
}

#[test]
fn fd5q_quoted_var_argv0_unified_between_posix_and_unknown() {
    for command in [
        r#""$VAR" reset --hard"#,
        r#"g"$X"it reset --hard"#,
        r#""/usr/bin/$VAR" reset --hard"#,
    ] {
        let posix = dcg_test_verdict(command, "posix");
        let unknown = dcg_test_verdict(command, "unknown");
        assert_eq!(
            posix["decision"].as_str(),
            Some("deny"),
            "posix must deny {command:?}: {posix}"
        );
        assert_eq!(
            unknown["decision"].as_str(),
            Some("deny"),
            "unknown must deny {command:?}: {unknown}"
        );
        let (decision, stdout) = hook_decision(command, "Bash");
        assert_eq!(decision, "deny", "hook must deny {command:?}: {stdout}");
    }

    // Planted benign negatives: single-quoted literal or no destructive tail.
    for command in [
        "'$VAR' reset --hard",
        r#""$X" "$Y""#,
        r#""$BIN" run "$ARG""#,
        r#""$VAR" status"#,
    ] {
        for dialect in ["posix", "unknown"] {
            let verdict = dcg_test_verdict(command, dialect);
            assert_eq!(
                verdict["decision"].as_str(),
                Some("allow"),
                "benign control must allow {command:?} ({dialect}): {verdict}"
            );
        }
    }
}

#[test]
fn fd5q_benign_neutral_wrappers_and_over_64_assignments() {
    let mut prefix_66 = String::new();
    for i in 0..66 {
        use std::fmt::Write as _;
        let _ = write!(prefix_66, "v{i}=val{i}; ");
    }

    // Benign controls must all allow (including >64 assignments followed by a benign
    // bound variable or an unrelated unbound variable).
    let benign_binding_66 = format!("{prefix_66}b=echo; $b hi");
    let benign_unbound_66 = format!("{prefix_66}$u hi");
    let benign_controls = [
        "d=echo; false || $d hi".to_string(),
        "d=cat; echo hi | $d".to_string(),
        "d=echo; :; $d hi".to_string(),
        "d=echo; [ -d /tmp ]; $d hi".to_string(),
        "d=echo; [[ -d /tmp ]]; $d hi".to_string(),
        "d=echo; test -d /tmp && $d hi".to_string(),
        "d=echo; X=1 true; $d hi".to_string(),
        "export d=echo; sudo $d hi".to_string(),
        "declare d=echo; env $d hi".to_string(),
        benign_binding_66,
        benign_unbound_66,
    ];
    for command in &benign_controls {
        for dialect in ["posix", "unknown"] {
            let verdict = dcg_test_verdict(command, dialect);
            assert_eq!(
                verdict["decision"].as_str(),
                Some("allow"),
                "benign must allow {command:?} ({dialect}): {verdict}"
            );
        }
        let (decision, stdout) = hook_decision(command, "Bash");
        assert_eq!(decision, "allow", "hook must allow {command:?}: {stdout}");
    }

    // >64 assignments followed by a fresh destructive binding must still catch it.
    let destructive_fresh_66 = format!("{prefix_66}d=git; $d reset --hard");
    for dialect in ["posix", "unknown"] {
        let verdict = dcg_test_verdict(&destructive_fresh_66, dialect);
        assert_eq!(
            verdict["decision"].as_str(),
            Some("deny"),
            "fresh destructive binding after 66 vars must deny ({dialect}): {verdict}"
        );
        assert_eq!(
            verdict["rule_id"].as_str(),
            Some("core.git:reset-hard"),
            "{dialect}: {verdict}"
        );
    }

    // An actually evicted earlier binding used later must fail closed (never allow).
    let evicted_early = format!("d=mkfs.ext4; {prefix_66}$d /dev/sda");
    for dialect in ["posix", "unknown"] {
        let verdict = dcg_test_verdict(&evicted_early, dialect);
        assert_eq!(
            verdict["decision"].as_str(),
            Some("deny"),
            "evicted binding must fail closed ({dialect}): {verdict}"
        );
    }
    let (decision, stdout) = hook_decision(&evicted_early, "Bash");
    assert_eq!(
        decision, "deny",
        "hook must fail closed on evicted binding: {stdout}"
    );
}
