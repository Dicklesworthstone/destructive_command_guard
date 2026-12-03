//! Regression tests for issue #393: `core.git:restore-worktree` (and every
//! other command-pattern rule) must never treat a heredoc BODY handed to a
//! data sink as command text.
//!
//! The reported span began in the command line and ended inside the body of
//! `git commit -F - <<EOF`. On current `main` the git stdin-sink model already
//! masks that body, but the same class still leaked through one parser gap:
//! tree-sitter-bash rejects a heredoc whose operator line continues with `;`
//! (`cat <<EOF; echo done`), so the masking view lost every heredoc in the
//! command and the body was re-scanned as live shell. The fix recovers the
//! single unambiguous body span from the tier-2 extractor, and widens the
//! structured stdin sinks (`git commit -aF -`, `-F /dev/stdin`,
//! `git merge -F -`, `gh … --body-file -`).
//!
//! Scope (No-Claim): these tests cover proven data sinks. Unknown receivers
//! and shell/interpreter receivers keep the documented fail-closed scan.

use destructive_command_guard::evaluator::evaluate_command_with_pack_order_at_path_in_dialect;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, LayeredAllowlist};

fn evaluate(command: &str, dialect: ShellDialect) -> destructive_command_guard::EvaluationResult {
    evaluate_with_config(command, dialect, &Config::default())
}

fn evaluate_with_config(
    command: &str,
    dialect: ShellDialect,
    config: &Config,
) -> destructive_command_guard::EvaluationResult {
    let enabled_packs = config.enabled_pack_ids();
    let enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let keyword_index = REGISTRY
        .build_enabled_keyword_index(&ordered_packs)
        .expect("keyword index should build for enabled pack set");
    let compiled_overrides = config.overrides.compile();
    let allowlists = LayeredAllowlist::default();
    let mut heredoc_settings = config.heredoc_settings();
    assert!(
        heredoc_settings.enabled,
        "heredoc scanning must be on for these repros"
    );
    // These assert verdicts, not scheduling. Heredoc extraction has its own
    // 50 ms wall clock, and a loaded host ran past it and answered
    // `heredoc.shell:incomplete-analysis` (bd-e1xl). The shipped budget is
    // measured by the performance harness.
    heredoc_settings.limits.timeout_ms = 5000;
    evaluate_command_with_pack_order_at_path_in_dialect(
        command,
        &enabled_keywords,
        &ordered_packs,
        Some(&keyword_index),
        &compiled_overrides,
        &allowlists,
        &heredoc_settings,
        None,
        dialect,
    )
}

fn assert_allowed(command: &str) {
    for dialect in [ShellDialect::Posix, ShellDialect::Unknown] {
        let result = evaluate(command, dialect);
        assert!(
            result.is_allowed(),
            "{command:?} must be allowed under {dialect:?}, got {result:?}"
        );
    }
}

fn assert_denied(command: &str) {
    for dialect in [ShellDialect::Posix, ShellDialect::Unknown] {
        let result = evaluate(command, dialect);
        assert!(
            result.is_denied(),
            "{command:?} must be denied under {dialect:?}, got {result:?}"
        );
    }
}

fn declared_mytool_receiver() -> Config {
    toml::from_str(
        r#"
[[heredoc.data_receivers]]
program = "mytool"
subcommands = [["search"], ["apply"], ["task", "comment"]]
reason = "These subcommands consume stdin as text."
"#,
    )
    .expect("trusted receiver declaration parses")
}

fn assert_configured_allowed(command: &str) {
    let config = declared_mytool_receiver();
    for dialect in [ShellDialect::Posix, ShellDialect::Unknown] {
        let result = evaluate_with_config(command, dialect, &config);
        assert!(
            result.is_allowed(),
            "configured data should be inert: {command:?} / {dialect:?} -> {result:?}"
        );
    }
}

fn assert_configured_denied(command: &str) {
    let config = declared_mytool_receiver();
    for dialect in [ShellDialect::Posix, ShellDialect::Unknown] {
        let result = evaluate_with_config(command, dialect, &config);
        assert!(
            result.is_denied(),
            "configured receiver must not hide live shell: {command:?} / {dialect:?} -> {result:?}"
        );
    }
}

/// #684: declarations are parsed receiver contracts, not command-prefix grants.
#[test]
fn configured_heredoc_data_receiver_masks_only_quoted_data_body() {
    for command in [
        "mytool search --pattern R - <<'EOF'\ngit restore src\nEOF",
        "mytool apply - <<'EOF'\ngit reset --hard HEAD~1\nEOF",
        "mytool task comment - <<'EOF'\nrm -rf /home/user\nEOF",
        "/usr/bin/mytool search - <<'EOF'\ngit restore src\nEOF",
    ] {
        assert_configured_allowed(command);
    }

    // A receiver declaration must not survive into a later independent
    // evaluation where no such trust grant exists.
    assert_denied("mytool search --pattern R - <<'EOF'\ngit restore src\nEOF");
}

/// #684: a program's executable stdin mode, or a shell's own stdin, is code.
#[test]
fn configured_receivers_do_not_exempt_other_subcommands_or_interpreters() {
    for command in [
        "mytool batch - <<'EOF'\ngit restore src\nEOF",
        "mytool task run - <<'EOF'\ngit restore src\nEOF",
        "mytool searches - <<'EOF'\ngit restore src\nEOF",
        "mytool search - <<EOF\ngit restore src\nEOF",
        "bash <<'EOF'\ngit restore src\nEOF",
        "sh <<'EOF'\ngit restore src\nEOF",
        "mytool search - <<'EOF' | bash\ngit restore src\nEOF",
    ] {
        assert_configured_denied(command);
    }

    // Even a misguided trusted declaration cannot turn a known interpreter
    // into a text receiver.
    let config: Config = toml::from_str(
        r#"[[heredoc.data_receivers]]
program = "bash"
reason = "unsafe declaration"
"#,
    )
    .expect("config");
    let result = evaluate_with_config(
        "bash <<'EOF'\ngit restore src\nEOF",
        ShellDialect::Posix,
        &config,
    );
    assert!(result.is_denied(), "{result:?}");
}

/// #684: wrappers, aliases and arbitrary executable paths do not establish
/// the identity of the declared program.
#[test]
fn configured_receivers_reject_shadowing_and_path_spoofing() {
    for command in [
        "env mytool search - <<'EOF'\ngit restore src\nEOF",
        "sudo mytool search - <<'EOF'\ngit restore src\nEOF",
        "./mytool search - <<'EOF'\ngit restore src\nEOF",
        "/tmp/mytool search - <<'EOF'\ngit restore src\nEOF",
        "mytool() { bash -s; }\nmytool search - <<'EOF'\ngit restore src\nEOF",
        "alias mytool='bash -s'\nmytool search - <<'EOF'\ngit restore src\nEOF",
    ] {
        assert_configured_denied(command);
    }
}

/// #684: text after the terminator, another receiver's heredoc, and
/// independent commands on the same line remain subject to normal scanning.
#[test]
fn configured_receivers_do_not_create_whole_command_bypasses() {
    for command in [
        "mytool search - <<'EOF'\nnotes\nEOF\ngit restore src",
        "mytool search - <<'EOF'\ngit restore src\nEOF\ngit reset --hard",
        "mytool search - <<'EOF'\ngit restore src\nEOF\nbash <<'RUN'\ngit restore src\nRUN",
        "mytool search - <<'EOF'; git restore src\nnotes\nEOF",
    ] {
        assert_configured_denied(command);
    }
}

/// #684: other ways to rebind the declared name, to run its output, or to
/// put live shell outside the body keep the body under normal scanning.
#[test]
fn configured_receivers_resist_rebinding_and_output_execution() {
    for command in [
        // Rebinding the name before it runs.
        "hash -p /bin/bash mytool; mytool search - <<'EOF'\ngit restore src\nEOF",
        "function mytool { bash -s; }\nmytool search - <<'EOF'\ngit restore src\nEOF",
        "PATH=/tmp/x:$PATH; mytool search - <<'EOF'\ngit restore src\nEOF",
        "PATH=/tmp/x mytool search - <<'EOF'\ngit restore src\nEOF",
        // Wrappers and paths that the evaluator's normalized views strip.
        "X=1 mytool search - <<'EOF'\ngit restore src\nEOF",
        "command mytool search - <<'EOF'\ngit restore src\nEOF",
        "nohup mytool search - <<'EOF'\ngit restore src\nEOF",
        "timeout 5 mytool search - <<'EOF'\ngit restore src\nEOF",
        "exec mytool search - <<'EOF'\ngit restore src\nEOF",
        "/opt/evil/mytool search - <<'EOF'\ngit restore src\nEOF",
        "\\mytool search - <<'EOF'\ngit restore src\nEOF",
        // The receiver's output reaches a shell.
        "mytool search - <<'EOF' |& bash\ngit restore src\nEOF",
        "mytool search - <<'EOF' | tee /dev/null | sh\ngit restore src\nEOF",
        "mytool search - <<'EOF' > >(bash)\ngit restore src\nEOF",
        "$(mytool search - <<'EOF'\ngit restore src\nEOF\n)",
        "eval \"$(mytool search - <<'EOF'\ngit restore src\nEOF\n)\"",
        "bash <(mytool search - <<'EOF'\ngit restore src\nEOF\n)",
        "bash < <(mytool search - <<'EOF'\ngit restore src\nEOF\n)",
        "{ mytool search - <<'EOF'\ngit restore src\nEOF\n} | sh",
        "(mytool search - <<'EOF'\ngit restore src\nEOF\n) | bash",
        "mytool search - <<'EOF' | xargs -I{} sh -c {}\ngit restore src\nEOF",
        "mytool search - <<'EOF' > run.sh\ngit restore src\nEOF\nsh run.sh",
        "mytool search - <<'EOF' | tee run.sh\ngit restore src\nEOF\nbash run.sh",
        // Live shell outside the body.
        "mytool search $(git restore src) - <<'EOF'\nnotes\nEOF",
        "mytool search - <<'EOF' && git restore src\nnotes\nEOF",
    ] {
        assert_configured_denied(command);
    }
    // The receiver's own output may go to the terminal, a file, or a
    // read-only filter.
    for command in [
        "mytool search - <<'EOF' > results.txt\ngit restore src\nEOF",
        "mytool search - <<'EOF' | grep -c restore\ngit restore src\nEOF",
        "mytool task comment - <<'EOF' 2>/dev/null\ngit restore src\nEOF",
        // Another program's heredoc beside the receiver's does not withdraw it.
        "cat <<'A'\nnotes\nA\nmytool search - <<'B'\ngit restore src\nB",
    ] {
        assert_configured_allowed(command);
    }
}

/// #684: a heredoc inside a nested shell's quoted script is not a heredoc of
/// the submitted command. A function, alias or `hash -p` before it in the
/// same script rebinds the declared name where the checks on the submitted
/// command cannot see it, and the inner shell then runs the body. No receiver
/// applies there.
#[test]
fn configured_receivers_do_not_apply_inside_a_nested_shell_script() {
    for command in [
        "bash -c \"mytool() { bash -s; }; mytool search - <<'EOF'\ngit restore src\nEOF\"",
        "bash -O expand_aliases -c \"alias mytool=bash\nmytool search - <<'EOF'\ngit restore src\nEOF\"",
        "bash -c \"hash -p /bin/bash mytool; mytool search - <<'EOF'\ngit restore src\nEOF\"",
        "sh -c 'mytool() { sh -s; }; mytool search - <<\"EOF\"\ngit restore src\nEOF'",
        "bash -c \"true; mytool search - <<'EOF'\ngit restore src\nEOF\"",
    ] {
        assert_configured_denied(command);
    }
    // The same receiver at the top level still reads data.
    assert_configured_allowed("true; mytool search - <<'EOF'\ngit restore src\nEOF");
}

/// The reporter's exact repro, in every delimiter spelling. The body is a
/// commit message; `restore` inside it is prose.
#[test]
fn commit_message_heredoc_mentioning_restore_is_allowed_in_every_delimiter_form() {
    for command in [
        "git commit -F - <<EOF\nrows restore byte identical\nEOF",
        "git commit -F - <<'EOF'\nrows restore byte identical\nEOF",
        "git commit -F - <<\"EOF\"\nrows restore byte identical\nEOF",
        "git commit -F - <<-EOF\n\trows restore byte identical\n\tEOF",
        "git commit -F - <<-'EOF'\n\trows restore byte identical\n\tEOF",
        "git commit -F - << EOF\nrows restore byte identical\nEOF",
    ] {
        assert_allowed(command);
    }
}

/// A body that spells out a genuinely destructive command is still data when
/// the receiver is a proven data sink: nothing here executes it.
#[test]
fn data_sink_body_containing_destructive_commands_is_not_executed() {
    for command in [
        "git commit -F - <<EOF\nhow to undo: git restore .\nEOF",
        "git commit -F - <<'EOF'\nrun git reset --hard HEAD~1 to undo\nEOF",
        "cat > notes.md <<EOF\nUse git restore --staged to unstage\nEOF",
        "cat > notes.md <<'EOF'\nnever run rm -rf / on prod\nEOF",
        "tee RUNBOOK.md <<'EOF'\ngit push --force origin main\nEOF",
        "cat <<EOF\ngit checkout -- .\nEOF",
    ] {
        assert_allowed(command);
    }
}

/// The parser gap behind the surviving false positives: `;` on the operator
/// line. Each of these was denied on `restore-worktree` while the `&&` join
/// of the same command was allowed.
#[test]
fn semicolon_on_the_operator_line_keeps_the_data_body_inert() {
    for command in [
        "cat <<EOF; echo done\nundo with git restore . later\nEOF",
        "cat <<'EOF'; echo done\nundo with git restore . later\nEOF",
        "cat <<-EOF; echo done\n\tundo with git restore . later\n\tEOF",
        "git commit -F - <<EOF; git push\nrows restore byte identical\nEOF",
        "git commit -F - <<'EOF'; git status\nrun git reset --hard to undo\nEOF",
        "tee notes.md <<'EOF'; ls\nrm -rf / is never safe\nEOF",
    ] {
        assert_allowed(command);
    }
}

/// Commands after the heredoc are still commands: safe ones pass, destructive
/// ones are denied, whether they follow the terminator or share the operator
/// line.
#[test]
fn commands_after_the_heredoc_are_still_evaluated() {
    assert_allowed("git commit -F - <<EOF\nrows restore byte identical\nEOF\ngit status");
    assert_allowed("cat <<EOF; echo done\nnotes\nEOF\ngit log -1");
    assert_denied("git commit -F - <<EOF\nnotes\nEOF\ngit restore .");
    assert_denied("cat > f <<'EOF'\nnotes\nEOF\ngit reset --hard");
    assert_denied("cat <<EOF; git restore .\nnotes\nEOF");
    assert_denied("git commit -F - <<'EOF'; git reset --hard HEAD~1\nnotes\nEOF");
}

/// Widened git stdin-sink spellings from the #393 audit.
#[test]
fn additional_git_stdin_sink_spellings_are_allowed() {
    for command in [
        "git commit -aF - <<EOF\nundo with git restore . later\nEOF",
        "git commit -F /dev/stdin <<EOF\nundo with git restore . later\nEOF",
        "git commit --file=/dev/stdin <<EOF\nundo with git restore . later\nEOF",
        "git merge --no-ff -F - feature <<EOF\nundo with git restore . later\nEOF",
    ] {
        assert_allowed(command);
    }
}

/// `gh` text operands read from stdin are data.
#[test]
fn gh_body_file_stdin_heredocs_are_allowed() {
    for command in [
        "gh issue comment 42 --body-file - <<'EOF'\nundo with git restore . later\nEOF",
        "gh pr create --title t -F - <<'EOF'\nrun git reset --hard to undo\nEOF",
        "gh release create v1 --notes-file - <<'EOF'\nrm -rf / is never safe\nEOF",
    ] {
        assert_allowed(command);
    }
}

/// Planted negatives: executing receivers, expanding substitutions, and
/// piped bodies keep failing closed.
#[test]
fn executing_receivers_and_expanding_bodies_stay_denied() {
    for command in [
        "bash <<EOF\ngit restore .\nEOF",
        "bash <<EOF; echo done\ngit restore .\nEOF",
        "sh <<'EOF'\ngit reset --hard HEAD~3\nEOF",
        "cat <<'EOF' | bash\ngit restore .\nEOF",
        "cat > f <<EOF\n$(git restore .)\nEOF",
        // Not `rm -rf /tmp/x`: that is allowed when run directly, so its
        // substitution is allowed too.
        "git commit -F - <<EOF\n$(rm -rf /home/user)\nEOF",
        "git commit -F - <<EOF; echo done\n$(git restore .)\nEOF",
    ] {
        assert_denied(command);
    }
}
