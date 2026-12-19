//! #730 and #731: two commands were allowed while a sibling spelling of the
//! same operation was denied. A forced `diskutil` unmount got no review that
//! `umount -f` gets, and `os.execvp` with a literal argv list was allowed
//! while `subprocess.run` with the same list was denied. Commands are data
//! only; nothing is run.

use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{
    config::Config, evaluator::evaluate_command, load_default_allowlists,
};

/// The decision and the rule that decided it.
fn verdict(cmd: &str) -> (bool, Option<String>) {
    let config = Config::default();
    let compiled_overrides = config.overrides.compile();
    let allowlists = load_default_allowlists();
    let enabled_packs = config.enabled_pack_ids();
    let keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    let result = evaluate_command(cmd, &config, &keywords, &compiled_overrides, &allowlists);
    let rule = result.pattern_info.as_ref().and_then(|info| {
        Some(format!(
            "{}:{}",
            info.pack_id.as_deref()?,
            info.pattern_name.as_deref()?
        ))
    });
    (result.is_denied(), rule)
}

#[test]
fn forced_diskutil_unmount_is_reviewed_like_umount_force_issue_730() {
    // The comparison the report makes.
    assert!(verdict("umount -f /Volumes/x").0);
    for cmd in [
        "diskutil unmountDisk force /dev/disk9",
        "diskutil unmount force /Volumes/x",
        "diskutil umountDisk force disk9",
        "sudo diskutil unmountDisk force /dev/disk9",
    ] {
        assert_eq!(
            verdict(cmd),
            (true, Some("system.disk:diskutil-unmount-force".to_string())),
            "{cmd}"
        );
    }
    for cmd in [
        "diskutil unmountDisk /dev/disk9",
        "diskutil unmount /Volumes/x",
        "diskutil list",
        "diskutil info /dev/disk9",
    ] {
        assert!(!verdict(cmd).0, "{cmd}: {:?}", verdict(cmd).1);
    }
}

#[test]
fn python_process_calls_get_the_subprocess_verdict_issue_731() {
    let list = "['rm','-rf','/home/user']";
    // The comparison the report makes.
    let subprocess = format!("python3 -c \"import subprocess; subprocess.run({list})\"");
    assert!(verdict(&subprocess).0, "{subprocess}");
    for call in [
        format!("os.execvp('rm', {list})"),
        format!("os.execv('/bin/rm', {list})"),
        "os.execl('/bin/rm', 'rm', '-rf', '/home/user')".to_string(),
        format!("os.spawnv(os.P_WAIT, '/bin/rm', {list})"),
        format!("os.posix_spawn('/bin/rm', {list}, os.environ)"),
    ] {
        let cmd = format!("python3 -c \"import os; {call}\"");
        let (denied, rule) = verdict(&cmd);
        assert!(denied, "{cmd}: {rule:?}");
    }
    let heredoc = "python3 - <<'PY'\nimport os\nos.execvp('git', ['git', 'reset', '--hard'])\nPY";
    assert!(verdict(heredoc).0, "{heredoc}: {:?}", verdict(heredoc).1);
    // An environment is not covered by the argv proof: bash runs the command
    // substitution in BASH_ENV, so its literal is still judged on its own.
    let env_payload = "python3 - <<'PY'\nimport os\nos.execve('/bin/bash', ['bash', '-c', 'true'], {'BASH_ENV': '$(rm -rf ~)'})\nPY";
    assert!(
        verdict(env_payload).0,
        "{env_payload}: {:?}",
        verdict(env_payload).1
    );
    for call in [
        "os.execvp('ls', ['ls', '-la'])",
        "os.execv('/bin/echo', ['echo', 'hello'])",
        "os.spawnv(os.P_WAIT, '/bin/rm', ['rm', '-rf', '/tmp/build'])",
    ] {
        let cmd = format!("python3 -c \"import os; {call}\"");
        let (denied, rule) = verdict(&cmd);
        assert!(!denied, "{cmd}: {rule:?}");
    }
}
