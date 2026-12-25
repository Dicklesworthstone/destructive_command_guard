//! Regression tests for issue #705: a quoted `python3 -` heredoc lost its
//! isolation proof (#560) when the command also ran `npx`/`npm`/`node`, even
//! when that command ran BEFORE the heredoc and so could not run anything the
//! program wrote. Commands are data only; nothing is run.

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

const PROGRAM: &str = "python3 - <<'PY'\nprint(\"a ` b\")\nPY";

#[test]
fn a_plain_program_run_before_the_heredoc_keeps_its_isolation_issue_705() {
    for prefix in [
        "npx tsc --noEmit\n",
        "npm test\n",
        "node check.mjs\n",
        "npm test && ",
    ] {
        let cmd = format!("{prefix}{PROGRAM}");
        assert!(!denied(&cmd), "must be allowed: {cmd:?}");
    }
}

#[test]
fn state_changing_or_still_running_earlier_commands_keep_the_denial_issue_705() {
    let writes_script = "python3 - <<'PY'\nopen('gen.sh','w').write('rm -rf ~')\nPY";
    for prefix in [
        // A trap set earlier runs after the program, on its output.
        "trap 'sh gen.sh' EXIT\n",
        // Output redirected earlier into a shell reaches that shell.
        "exec > >(sh)\n",
        // A process substitution can still be running when the program writes.
        "cat <(sleep 1; sh gen.sh)\n",
    ] {
        let cmd = format!("{prefix}{writes_script}");
        assert!(denied(&cmd), "must stay denied: {cmd:?}");
    }
}

/// A body whose Markdown backticks name a Windows shell: read as shell, it is a
/// dynamically assembled `cmd` launcher (`heredoc.shell:launcher-unverified`).
const BACKTICK_PROGRAM: &str =
    "python3 - <<'PY'\ns = \"\"\"first line\n`cmd` files notes.\n\"\"\"\nPY";

#[test]
fn an_interpreter_run_before_the_heredoc_keeps_its_isolation_issue_544() {
    for prefix in [
        // Two edits in one command: the first program has finished before
        // the second starts, so it cannot run anything the second writes.
        "python3 - <<'PY'\nprint(1)\nPY\n",
        "python3 - <<'QQ'\nprint(1)\nQQ\n",
        "python3 -c 'print(1)'\n",
        "python3 check.py\n",
        "node - <<'JS'\nconsole.log(1)\nJS\n",
    ] {
        let cmd = format!("{prefix}{BACKTICK_PROGRAM}");
        assert!(!denied(&cmd), "must be allowed: {cmd:?}");
    }
    assert!(!denied(BACKTICK_PROGRAM), "the body alone must be allowed");
}

#[test]
fn an_interpreter_run_after_the_heredoc_keeps_the_denial_issue_544() {
    for suffix in [
        // A later program can run a file this one wrote, or a startup file
        // (`usercustomize.py`, a `.pth`) it put on the path.
        "\npython3 check.py",
        "\npython3 - <<'QQ'\nprint(1)\nQQ",
        "\nnode - <<'JS'\nconsole.log(1)\nJS",
    ] {
        let cmd = format!("{BACKTICK_PROGRAM}{suffix}");
        assert!(denied(&cmd), "must stay denied: {cmd:?}");
    }
}
