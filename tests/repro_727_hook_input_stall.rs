//! GH #727: a hook whose stdin never reaches end-of-file must still finish.
//!
//! On Windows, Codex runs `pwsh` → `dcg.exe`. When that shell ends while
//! another process still holds the write end of dcg's stdin, end-of-file never
//! comes, and dcg used to wait for it forever (the reporter counted 62 idle
//! `dcg.exe` processes). These tests hold the pipe open the same way and check
//! that dcg finishes after its idle wait: a whole request is still judged, and
//! a cut-off one ends through the malformed-input path.

use destructive_command_guard::hook::HOOK_INPUT_IDLE_WAIT;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Generous: the idle wait is 10 s and loaded test hosts add to it.
const FINISH_WITHIN: Duration = Duration::from_secs(90);

/// A hook process with self-heal off and a scratch profile, as in
/// `agent_exit_codes.rs`, so the run cannot touch the caller's agent settings.
fn spawn_hook(home: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_dcg"))
        .env("DCG_SELF_HEAL_HOOK", "0")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("DCG_HOOK_TIMEOUT_MS", "5000")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dcg")
}

fn drain(mut pipe: impl Read + Send + 'static) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = pipe.read_to_string(&mut text);
        text
    })
}

/// Write `payload`, keep stdin open, and wait for dcg to finish on its own.
/// Returns the exit status, stdout, stderr and the time from the write to exit.
fn run_with_stdin_held_open(payload: &str) -> (ExitStatus, String, String, Duration) {
    let home = tempfile::tempdir().expect("tempdir");
    let mut child = spawn_hook(home.path());
    let stdout = drain(child.stdout.take().expect("stdout"));
    let stderr = drain(child.stderr.take().expect("stderr"));
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(payload.as_bytes()).expect("write payload");
    stdin.flush().expect("flush payload");
    let written = Instant::now();

    let mut status = None;
    while written.elapsed() < FINISH_WITHIN {
        if let Some(done) = child.try_wait().expect("poll dcg") {
            status = Some(done);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let elapsed = written.elapsed();
    let Some(status) = status else {
        // Our own child: stop it so the test run does not leak it either.
        let _ = child.kill();
        let _ = child.wait();
        drop(stdin);
        panic!("dcg was still waiting on an open stdin after {elapsed:?}");
    };
    drop(stdin);
    (
        status,
        stdout.join().expect("stdout reader"),
        stderr.join().expect("stderr reader"),
        elapsed,
    )
}

#[test]
fn gh727_a_whole_request_on_a_pipe_that_never_closes_is_still_denied() {
    let payload = r#"{"tool_name":"Bash","tool_input":{"command":"git reset --hard"}}"#;
    let (status, stdout, stderr, elapsed) = run_with_stdin_held_open(payload);

    assert_eq!(status.code(), Some(0), "stderr: {stderr}");
    let json: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|err| panic!("deny JSON expected ({err}); stdout: {stdout:?}"));
    assert_eq!(
        json["hookSpecificOutput"]["permissionDecision"], "deny",
        "stdout: {stdout}"
    );
    assert!(
        elapsed + Duration::from_secs(1) >= HOOK_INPUT_IDLE_WAIT,
        "dcg answered before its idle wait ({elapsed:?}); was end-of-file seen?"
    );
}

#[test]
fn gh727_a_cut_off_request_on_a_pipe_that_never_closes_ends() {
    // The reporter's reproduction: `{` written, the pipe kept open.
    let (status, stdout, stderr, _elapsed) = run_with_stdin_held_open("{");

    assert_eq!(status.code(), Some(0), "stderr: {stderr}");
    assert!(stdout.trim().is_empty(), "stdout: {stdout}");
    assert!(
        stderr.contains("could not parse hook input"),
        "a cut-off request takes the malformed-input path; stderr: {stderr}"
    );
}
