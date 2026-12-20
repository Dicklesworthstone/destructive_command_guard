//! Regression tests for issue #544: `uv run python -` delivers a quoted
//! heredoc to the same Python interpreter as `python -`, so it gets the same
//! treatment. Options outside a closed list, `uv run -`, a path to uv and an
//! override of `uv` keep the body judged as before. Commands are data only;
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

fn heredoc(launcher: &str, body: &str) -> String {
    format!("{launcher} <<'EOF'\n{body}EOF")
}

/// The reporter's edit-script shape: Markdown with backticks in a string.
const MARKDOWN: &str = "from pathlib import Path\nprint(\"`cmd <x>`\")\n";
/// A printed string naming a guarded command.
const PRINTED: &str = "print(\"`git reset --hard`\")\n";
const SYSTEM: &str = "import os\nos.system(\"git reset --hard\")\n";
const SUBPROCESS: &str = "import subprocess\nsubprocess.run(\"git reset --hard\", shell=True)\n";

#[test]
fn uv_run_python_reads_its_program_from_the_heredoc_issue_544() {
    for launcher in [
        "uv run python -",
        "uv run python3 -",
        "uv run python3.12 -",
        "uv run python",
        "uv run --no-project python -",
        "uv run --frozen --no-sync -q python -",
        "uv run --project ../tool python -",
        "uv run --directory=../tool python -",
        "uv run --python 3.12 python -",
        "uv run --python=3.12 python -",
        "uv run -- python -",
        "uv run python -I -",
        "uv run python - arg1 arg2",
    ] {
        for body in [MARKDOWN, PRINTED] {
            let cmd = heredoc(launcher, body);
            assert!(!denied(&cmd), "must be allowed: {cmd:?}");
        }
    }
}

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
    // The plain launcher keeps the proof. (Any environment prefix, even one
    // that cannot pick the interpreter, is refused by the isolation proof.)
    let cmd = heredoc("uv run python -", PRINTED);
    assert!(!denied(&cmd), "must be allowed: {cmd:?}");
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

/// The change claims only that `uv run PYTHON ARGS` is the receiver
/// `PYTHON ARGS`. Every argument list, body and following command must get
/// the same decision either way.
#[test]
fn uv_run_python_matches_python_for_the_same_arguments_and_body_issue_544() {
    let bodies = [
        MARKDOWN,
        PRINTED,
        SYSTEM,
        SUBPROCESS,
        "from pathlib import Path\nprint(\"`git reset --hard`\")\n",
        "print('ok')\n",
        "open('gen.sh', 'w').write('rm -rf ~')\n",
    ];
    for args in ["-", "-I -", "", "- x", "-c 'import sys'"] {
        for body in bodies {
            for after in ["", "\nsh gen.sh", "\ngit status"] {
                let direct = format!(
                    "{}{after}",
                    heredoc(format!("python3 {args}").trim_end(), body)
                );
                let uv = format!(
                    "{}{after}",
                    heredoc(format!("uv run python3 {args}").trim_end(), body)
                );
                assert_eq!(denied(&direct), denied(&uv), "{direct:?} vs {uv:?}");
            }
        }
    }
}

/// Row 3 of the report: an import line alone withdrew the proof that the
/// program only prints, so a printed literal was read as shell. An unused
/// pathlib import no longer does; using the name, or another import, still
/// withdraws the proof.
#[test]
fn an_unused_pathlib_import_keeps_a_printed_literal_data_issue_544() {
    for import in ["from pathlib import Path\n", "import pathlib\n"] {
        for launcher in ["python3 -", "uv run python -"] {
            let cmd = heredoc(launcher, &format!("{import}{PRINTED}"));
            assert!(!denied(&cmd), "must be allowed: {cmd:?}");
        }
    }
    for body in [
        "from pathlib import Path\nprint(Path(\"`git reset --hard`\"))\n",
        "import pathlib\nprint(pathlib.Path(\"`git reset --hard`\"))\n",
        "import os\nprint(\"`git reset --hard`\")\n",
        "from os import system\nprint(\"`git reset --hard`\")\n",
        "from pathlib import Path as print\nprint(\"`git reset --hard`\")\n",
    ] {
        let cmd = heredoc("python3 -", body);
        assert!(denied(&cmd), "must stay denied: {cmd:?}");
    }
}
