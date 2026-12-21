//! Regression tests for issue #544: `uv run python -` delivers a quoted
//! heredoc to the same Python interpreter as `python -`, so it gets the same
//! treatment. Options outside a closed list, `uv run -`, a path to uv and an
//! override of `uv` keep the body judged as before. Commands are data only;
//! nothing is run.
//!
//! The assertions that a command is allowed, and the parity check, live in
//! `evaluator::tests::uv_run_launcher_544`: their allow rests on the bounded
//! literal recovery, which here runs under the production AST budget (this
//! test builds dcg without `cfg(test)`), so on a loaded worker one spelling
//! could time out and be denied. The denials below hold either way.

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

fn heredoc(launcher: &str, body: &str) -> String {
    format!("{launcher} <<'EOF'\n{body}EOF")
}

/// A printed string naming a guarded command.
const PRINTED: &str = "print(\"`git reset --hard`\")\n";
const SYSTEM: &str = "import os\nos.system(\"git reset --hard\")\n";
const SUBPROCESS: &str = "import subprocess\nsubprocess.run(\"git reset --hard\", shell=True)\n";

#[test]
fn uv_shapes_outside_the_proof_keep_the_body_judged_issue_544() {
    for launcher in [
        // uv reads the program itself.
        "uv run -",
        // Extra packages can add executables to the environment.
        "uv run --with rich python -",
        "uv run --with=rich python -",
        // An interpreter path or an unknown option is not proven.
        "uv run --python /bin/sh python -",
        "uv run --frobnicate python -",
        "uv run -m foo -",
        "uv run --env-file .env python -",
        // Not Python.
        "uv run bash -",
        "uv run sh -s",
        // Not the bare `uv run`.
        "./uv run python -",
        "uv tool run python -",
        "uvx python -",
    ] {
        let cmd = heredoc(launcher, PRINTED);
        assert!(denied(&cmd), "must stay denied: {cmd:?}");
    }
}

#[test]
fn an_override_of_uv_keeps_the_body_judged_issue_544() {
    for prefix in ["uv() { bash; }; ", "uv() { sh -s; }\n", "alias uv=bash; "] {
        let cmd = format!("{prefix}{}", heredoc("uv run python -", PRINTED));
        assert!(denied(&cmd), "must stay denied: {cmd:?}");
    }
}

/// uv also takes its interpreter from the environment. Setting one of those
/// names is the `--python /bin/sh` choice made another way, so the body is
/// judged as before. A body printed as Python would run as shell here.
#[test]
fn an_assignment_that_picks_uvs_interpreter_keeps_the_body_judged_issue_544() {
    for launcher in [
        "UV_PYTHON=/bin/sh uv run python -",
        "UV_PROJECT_ENVIRONMENT=/tmp/w uv run python -",
        "UV_ENV_FILE=/tmp/w/.env uv run python -",
        "VIRTUAL_ENV=/tmp/w uv run --active python -",
        "CONDA_PREFIX=/tmp/w uv run --active python -",
        "export UV_PYTHON=/bin/sh && uv run python -",
        "UV_PYTHON=/bin/sh; export UV_PYTHON; uv run python -",
        "env UV_PYTHON=/bin/sh uv run python -",
    ] {
        let cmd = heredoc(launcher, PRINTED);
        assert!(denied(&cmd), "must stay denied: {cmd:?}");
    }
    // The plain launcher keeping the proof is asserted in-crate. (Any
    // environment prefix, even one that cannot pick the interpreter, is
    // refused by the isolation proof.)
}

#[test]
fn python_sinks_under_uv_run_stay_denied_issue_544() {
    for launcher in ["uv run python -", "uv run --no-project python3 -"] {
        for body in [SYSTEM, SUBPROCESS] {
            let cmd = heredoc(launcher, body);
            assert!(denied(&cmd), "must stay denied: {cmd:?}");
        }
    }
    // An unquoted delimiter lets the shell run the backquotes first.
    let unquoted = format!("uv run python - <<EOF\n{PRINTED}EOF");
    assert!(denied(&unquoted), "must stay denied: {unquoted:?}");
}
