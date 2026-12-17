//! #706: `cat data.json | node x.mjs` was denied as `pipeline-consumer`,
//! while `cat data.json | python3 x.py` and `cat data.json | bash x.sh` were
//! allowed.
//!
//! An interpreter given a script file runs that file, so the pipe is the
//! script's data, not a program. Node, Ruby, Perl and PHP now read a script
//! operand the way Python and the shells already did. A script word the shell
//! fills in, a code-loading setting (`NODE_OPTIONS=…`), a stdin program
//! (`-`, `/dev/stdin`), no program at all, and a debugger that takes its
//! commands from stdin keep the pipe judged as code.
//!
//! Every case goes through the real Claude Code `PreToolUse` hook. The
//! commands are data passed to the hook on stdin and are never executed.

use std::io::Write;
use std::process::{Command, Stdio};

/// `(decision, rule id)` from the real hook for one Bash command.
fn hook(command: &str) -> (String, String) {
    let temp = tempfile::tempdir().expect("temp dir");
    let home = temp.path().join("home");
    std::fs::create_dir_all(&home).expect("home");
    let payload = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": command},
    })
    .to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_dcg"))
        .env_clear()
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("DCG_ALLOWLIST_SYSTEM_PATH", "")
        .env("DCG_NO_SELF_HEAL", "1")
        .env("DCG_HOOK_TIMEOUT_MS", "5000")
        .current_dir(temp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dcg");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(payload.as_bytes())
        .expect("write payload");
    let out = child.wait_with_output().expect("wait");
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if stdout.is_empty() {
        assert!(out.status.success(), "silent non-zero exit for {command:?}");
        return ("allow".to_string(), String::new());
    }
    let parsed: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("bad hook output for {command:?} ({e}): {stdout}"));
    let output = &parsed["hookSpecificOutput"];
    (
        output["permissionDecision"]
            .as_str()
            .unwrap_or("<missing>")
            .to_string(),
        output["ruleId"].as_str().unwrap_or_default().to_string(),
    )
}

#[test]
fn piped_data_into_a_script_file_is_data() {
    for command in [
        // The reported shapes.
        "cat data.json | node x.mjs",
        "printf 'a' | node scripts/x.js",
        "cat data.json | ruby x.rb",
        "cat data.json | perl x.pl",
        // The shapes that were already allowed, for parity.
        "cat data.json | python3 x.py",
        "cat data.json | bash x.sh",
        "node x.mjs < data.json",
        // Options that leave the script the program.
        "cat data.json | node --no-warnings x.mjs",
        "cat data.json | node -r dotenv/config x.js",
        "cat data.json | ruby -rjson x.rb",
        "cat data.json | perl -w x.pl",
        "cat data.json | perl -n x.pl",
        "cat data.json | php x.php",
        "git log --format=%H | node scripts/count.mjs",
    ] {
        assert_eq!(hook(command).0, "allow", "{command}");
    }
}

#[test]
fn piped_text_that_may_run_as_code_stays_judged() {
    for command in [
        // No program: the pipe is the program.
        "cat prog.txt | node",
        "cat prog.txt | python3",
        "cat prog.txt | ruby",
        "cat prog.txt | perl",
        // The program named as stdin.
        "cat prog.txt | node -",
        "cat prog.txt | perl /dev/stdin",
        "cat prog.txt | ruby /dev/fd/0",
        // A script word the shell fills in can name stdin.
        "cat prog.txt | node \"$SCRIPT\"",
        "cat prog.txt | ruby $F",
        // A setting that loads code before the script.
        "cat prog.txt | NODE_OPTIONS=--require=./x.js node x.js",
        "cat prog.txt | PERL5OPT=-MFoo perl x.pl",
        // A debugger or REPL that takes its commands from stdin.
        "cat prog.txt | node inspect x.js",
        "cat prog.txt | node -i x.js",
        "cat prog.txt | perl -d x.pl",
        "cat prog.txt | ruby -rdebug x.rb",
        "cat prog.txt | ruby -r debug/start x.rb",
        "cat prog.txt | php -a",
        // Code loaded from a path before the script.
        "cat prog.txt | ruby -r ./x.rb y.rb",
        "cat prog.txt | node --require ./x.js y.js",
    ] {
        let (decision, rule) = hook(command);
        assert_eq!(decision, "deny", "{command}: {rule}");
        assert!(!rule.is_empty(), "the denial names its rule: {command}");
    }
}

/// A script the same command writes is still read when a pipeline stage runs
/// it: the pipe in front changes nothing about the program, so each piped run
/// gets the decision the bare run gets.
#[test]
fn a_written_script_run_by_a_pipeline_stage_is_still_read() {
    for command in [
        "cat > /tmp/x/a.js <<'EOF'\nrequire('fs').rmSync('/home/user', {recursive: true});\nEOF\ncat data.json | node /tmp/x/a.js",
        "cat > /tmp/x/a.js <<'EOF' && cat data.json | node /tmp/x/a.js\nrequire('fs').rmSync('/home/user', {recursive: true});\nEOF",
        "cat > /tmp/x/a.py <<'EOF'\nimport shutil\nshutil.rmtree('/home/user')\nEOF\ncat data.json | python3 /tmp/x/a.py",
        "cat > /tmp/x/a.sh <<'EOF'\ngit reset --hard\nEOF\ncat d | bash /tmp/x/a.sh",
    ] {
        let (decision, rule) = hook(command);
        assert_eq!(decision, "deny", "{command}: {rule}");
    }
    for (interpreter, file, body) in [
        (
            "node",
            "/tmp/x/a.js",
            "require('fs').rmSync('/home/user', {recursive: true});",
        ),
        (
            "python3",
            "/tmp/x/a.py",
            "import shutil\nshutil.rmtree('/home/user')",
        ),
        (
            "ruby",
            "/tmp/x/a.rb",
            "require 'fileutils'\nFileUtils.rm_rf('/home/user')",
        ),
        (
            "perl",
            "/tmp/x/a.pl",
            "use File::Path;\nrmtree('/home/user');",
        ),
        ("php", "/tmp/x/a.php", "<?php system('git reset --hard');"),
        ("bash", "/tmp/x/a.sh", "rm -rf /home/user"),
    ] {
        let write = format!("cat > {file} <<'EOF'\n{body}\nEOF\n");
        let bare = hook(&format!("{write}{interpreter} {file}"));
        let piped = hook(&format!("{write}cat data.json | {interpreter} {file}"));
        assert_eq!(
            piped.0, bare.0,
            "{interpreter}: piped {piped:?}, bare {bare:?}"
        );
    }
}
