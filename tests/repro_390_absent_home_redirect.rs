//! Repro for issue #390: `> ~/absent-file` outside a VCS worktree is file
//! creation, not truncation, and must be allowed exactly like `>>` to the
//! same absent path and like `>` to an absent file inside a worktree (#337).
//!
//! Runs the real binary in hook mode against an isolated `HOME` so every row
//! of the report's table is exercised end to end, including the `~`
//! expansion and the two evaluator call sites that consult the carve-out.
//! Issue #681 also checks that harmless sibling redirects do not invalidate
//! the creation proof, while every destructive sibling remains visible.
//!
//! The existing-file fixture is `~/.vimrc`: since v0.14.2 the shell rc files
//! and the credential files are guarded by
//! `core.filesystem:credential-file-write`, which outranks this carve-out
//! (see `tests/credential_file_write_e2e.rs`), so a neutral dotfile is what
//! proves the truncation verdict itself.

#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn dcg_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_dcg"))
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Allow,
    Deny(&'static str),
}

const RULES: &[&str] = &[
    "redirect-truncate-root-home",
    "redirect-truncate-dynamic-path",
    "credential-file-write",
    "redirect-truncate-git-internals-relative",
    "reset-hard",
];

/// Evaluate one shell command in hook mode with `home` as `$HOME`.
fn verdict(command: &str, home: &Path) -> Verdict {
    let config_path = home.join("dcg-test-config.toml");
    fs::write(&config_path, "").expect("write empty config");
    let payload = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": { "command": command }
    })
    .to_string();

    let mut child = Command::new(dcg_binary())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("xdg_config"))
        .env("DCG_CONFIG", &config_path)
        .env("DCG_ALLOWLIST_SYSTEM_PATH", "")
        .env(
            "DCG_PENDING_EXCEPTIONS_PATH",
            home.join("pending_exceptions.jsonl"),
        )
        .env("DCG_SELF_HEAL_HOOK", "0")
        .env("DCG_HOOK_TIMEOUT_MS", "5000")
        .current_dir(home)
        .spawn()
        .expect("spawn dcg");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.as_bytes())
        .expect("write payload");
    let output = child.wait_with_output().expect("wait for dcg");
    assert_eq!(
        output.status.code(),
        Some(0),
        "hook protocol exit code for {command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.contains(r#""permissionDecision":"deny""#) {
        let rule = RULES
            .iter()
            .copied()
            .find(|rule| stdout.contains(rule))
            .unwrap_or_else(|| panic!("unexpected rule for {command:?}: {stdout}"));
        Verdict::Deny(rule)
    } else {
        assert!(
            stdout.trim().is_empty(),
            "allow must be an empty response for {command:?}: {stdout}"
        );
        Verdict::Allow
    }
}

#[test]
fn absent_literal_home_targets_are_creation_regardless_of_vcs() {
    let home = tempfile::tempdir().expect("temp home");
    let home = home.path();
    for dir in [".claude", ".config", ".ssh", "repo/docs", "repo/.git"] {
        fs::create_dir_all(home.join(dir)).expect("fixture dir");
    }
    fs::write(home.join(".vimrc"), b"keep").expect("dotfile");
    fs::write(home.join("repo/docs/README.md"), b"keep").expect("tracked file");

    // The report's table, in order.
    assert_eq!(
        verdict("echo hi > ~/.claude/absent.txt", home),
        Verdict::Allow
    );
    assert_eq!(
        verdict("echo hi > ~/.config/absent.txt", home),
        Verdict::Allow
    );
    assert_eq!(verdict("echo hi > ~/repo/absent.txt", home), Verdict::Allow);
    assert_eq!(
        verdict("echo hi >> ~/.claude/absent.txt", home),
        Verdict::Allow
    );
    assert_eq!(
        verdict("echo hi > ~/.vimrc", home),
        Verdict::Deny("redirect-truncate-root-home")
    );
    assert_eq!(
        verdict("echo hi > ~/repo/docs/README.md", home),
        Verdict::Deny("redirect-truncate-root-home")
    );

    // A top-level file takes the same path as a dotdir. (`$HOME/...` is not
    // in this table: `redirect-truncate-dynamic-path` fails closed on an
    // unproven ambient `$HOME`, independent of this carve-out. Bounded proofs
    // of temporary redirect targets are a separate exemption (#249, #536).)
    assert_eq!(verdict("echo hi > ~/absent-note.md", home), Verdict::Allow);

    // Credential files are not "creation like any other": the carve-out
    // would call the absent `authorized_keys` harmless, but
    // `credential-file-write` is consulted first and denies the write whether
    // the file exists or not (v0.14.2).
    assert_eq!(
        verdict("echo key > ~/.ssh/authorized_keys", home),
        Verdict::Deny("credential-file-write")
    );
    fs::write(home.join(".ssh/authorized_keys"), b"keep").expect("keys");
    assert_eq!(
        verdict("echo key > ~/.ssh/authorized_keys", home),
        Verdict::Deny("credential-file-write")
    );

    // Every other guard stays exactly as it was.
    assert_eq!(
        verdict("echo hi > ~/missing-parent/absent.txt", home),
        Verdict::Deny("redirect-truncate-root-home")
    );
    // A redirect into any `.git` directory is repository state, not a new
    // file: since #492 (c6bced6) the protected-path classifier, which runs
    // ahead of the redirect regexes, decodes these targets and denies them
    // under the Critical Git redirect rule, whose grant is separate from the
    // home rule's. The absent-file carve-out never reaches them.
    assert_eq!(
        verdict("echo hi > ~/repo/.git/HEAD-new", home),
        Verdict::Deny("redirect-truncate-git-internals-relative")
    );
    assert_eq!(
        verdict("echo hi > ~/.claude/.git/config", home),
        Verdict::Deny("redirect-truncate-git-internals-relative")
    );
    assert_eq!(
        verdict("echo hi > ~/.claude/absent.txt > ~/.vimrc", home),
        Verdict::Deny("redirect-truncate-root-home")
    );
    assert_eq!(
        verdict("echo hi > /etc/absent-dcg-probe", home),
        Verdict::Deny("redirect-truncate-root-home")
    );

    // Targets the shell rewrites before `open()` are not literal: the path
    // dcg would stat is absent while the file the shell truncates exists
    // (`{c..c}` is a one-word brace sequence in bash and zsh; zsh MULTIOS
    // writes `{,}` to both words; quote removal turns `.vim"rc"` into
    // `.vimrc`). Each of these was allowed between #390 and this fix. (A
    // brace at the home root, `~/{.vimrc,x}`, can expand to a credential
    // file and is `credential-file-write`'s call instead.)
    for command in [
        "echo hi > ~/.vimr{c..c}",
        "echo hi > ~/.vimrc{,}",
        "echo hi > ~/.vim{rc,absent.txt}",
        "echo hi > ~/.vim\"rc\"",
        "echo hi > ~/'.vimrc'",
        "echo hi > ~/.vimr(c|d)",
        "echo hi > \"~/absent.txt\"",
    ] {
        assert_eq!(
            verdict(command, home),
            Verdict::Deny("redirect-truncate-root-home"),
            "{command}"
        );
    }
    // Non-ASCII file names are not shell syntax and stay literal.
    assert_eq!(
        verdict("echo hi > ~/.config/héllo-wörld.toml", home),
        Verdict::Allow
    );

    // Nothing was created by evaluating.
    assert!(!home.join(".claude/absent.txt").exists());
    assert!(!home.join(".config/absent.txt").exists());
    assert!(!home.join(".config/héllo-wörld.toml").exists());
    assert_eq!(
        fs::read(home.join(".vimrc")).expect("dotfile survives"),
        b"keep"
    );
}

#[test]
fn harmless_sibling_redirects_preserve_home_creation_681() {
    let home = tempfile::tempdir().expect("temp home");
    let home = home.path();
    fs::create_dir_all(home.join("proj/tmp")).expect("existing parent");
    fs::write(home.join("proj/tmp/existing.txt"), b"keep").expect("append target");

    for command in [
        "/usr/bin/true > ~/proj/tmp/out.txt",
        "/usr/bin/true 2>/dev/null",
        "/usr/bin/true 2>/dev/null > ~/proj/tmp/out.txt",
        "/usr/bin/true > ~/proj/tmp/out.txt 2>/dev/null",
        "/usr/bin/true 2>/dev/null>~/proj/tmp/out.txt",
        "/usr/bin/true>~/proj/tmp/out.txt 2>/dev/null",
        "/usr/bin/true 2>/dev/null 1>|~/proj/tmp/out.txt",
        "/usr/bin/true >|~/proj/tmp/out.txt 2>/dev/null",
        "/usr/bin/true 2>&1 > ~/proj/tmp/out.txt",
        "/usr/bin/true > ~/proj/tmp/out.txt 2>&1",
        "/usr/bin/true > ~/proj/tmp/out.txt 2>~/proj/tmp/err.txt",
        "/usr/bin/true 2>/dev/null > ~/proj/tmp/out.txt > ~/proj/tmp/second.txt",
        "/usr/bin/true > ~/proj/tmp/out.txt > ~/proj/tmp/second.txt 2>/dev/null",
        "/usr/bin/true 2>'/dev/null' > ~/proj/tmp/out.txt",
        "/usr/bin/true > ~/proj/tmp/out.txt 42>/dev/null",
        "/usr/bin/true 2>/tmp/dcg-681.err > ~/proj/tmp/out.txt",
        "/usr/bin/true > ~/proj/tmp/out.txt 2>build.log",
        "/usr/bin/true 2>>~/proj/tmp/existing.txt > ~/proj/tmp/out.txt",
        "/usr/bin/true > ~/proj/tmp/out.txt 2>>~/proj/tmp/existing.txt",
        "env /usr/bin/true 2>/dev/null > ~/proj/tmp/out.txt",
        "true && /usr/bin/true > ~/proj/tmp/out.txt 2>/dev/null",
        "/usr/bin/true 2>/dev/null > ~/proj/tmp/out.txt && true",
    ] {
        assert_eq!(verdict(command, home), Verdict::Allow, "{command}");
    }

    for name in ["out.txt", "err.txt", "second.txt"] {
        assert!(
            !home.join("proj/tmp").join(name).exists(),
            "evaluating redirects must not create {name}"
        );
    }
    assert!(!home.join("build.log").exists());
    assert_eq!(
        fs::read(home.join("proj/tmp/existing.txt")).expect("append target survives"),
        b"keep"
    );
}

#[test]
fn literal_absolute_home_creation_survives_sibling_redirects_681() {
    // `/tmp/...` does not match the home/system rule at all. `/var/tmp/...`
    // gives this Unix-only test a writable absolute spelling that DOES match,
    // so the issue's literal-path reproduction must exercise the carve-out.
    let home = tempfile::Builder::new()
        .prefix("dcg-681-")
        .tempdir_in("/var/tmp")
        .expect("temp home under a protected absolute prefix");
    let home = home.path();
    fs::create_dir_all(home.join("proj/tmp")).expect("existing parent");
    let target = home.join("proj/tmp/out.txt");
    let target = target.display();
    let pattern = destructive_command_guard::packs::REGISTRY
        .get("core.filesystem")
        .expect("filesystem pack")
        .destructive_patterns
        .iter()
        .find(|pattern| pattern.name == Some("redirect-truncate-root-home"))
        .expect("home truncation rule");
    assert!(pattern.regex.is_match(&format!("/usr/bin/true > {target}")));

    for command in [
        format!("/usr/bin/true > {target}"),
        format!("/usr/bin/true 2>/dev/null > {target}"),
        format!("/usr/bin/true > {target} 2>/dev/null"),
        format!("/usr/bin/true 2>/dev/null>{target}"),
        format!("/usr/bin/true>{target} 2>/dev/null"),
        format!("/usr/bin/true 2>/dev/null > '{target}'"),
        format!("/usr/bin/true > \"{target}\" 2>/dev/null"),
    ] {
        assert_eq!(verdict(&command, home), Verdict::Allow, "{command}");
    }
    assert!(!home.join("proj/tmp/out.txt").exists());

    fs::write(home.join("proj/tmp/out.txt"), b"keep").expect("existing target");
    for command in [
        format!("/usr/bin/true 2>/dev/null > {target}"),
        format!("/usr/bin/true > {target} 2>/dev/null"),
    ] {
        assert_eq!(
            verdict(&command, home),
            Verdict::Deny("redirect-truncate-root-home"),
            "{command}"
        );
    }
    assert_eq!(
        fs::read(home.join("proj/tmp/out.txt")).expect("target survives"),
        b"keep"
    );
}

#[test]
fn home_creation_never_exempts_destructive_sibling_redirects_681() {
    use std::os::unix::fs::symlink;

    let home = tempfile::tempdir().expect("temp home");
    let home = home.path();
    for dir in ["proj/tmp", "proj/.git", ".ssh"] {
        fs::create_dir_all(home.join(dir)).expect("fixture directory");
    }
    fs::write(home.join("proj/tmp/existing.txt"), b"keep").expect("existing target");
    symlink("existing.txt", home.join("proj/tmp/link.txt")).expect("symlink target");
    symlink("missing.txt", home.join("proj/tmp/dangling.txt")).expect("dangling target");

    for (target, rule) in [
        ("~/proj/tmp/existing.txt", "redirect-truncate-root-home"),
        ("~/proj/tmp/link.txt", "redirect-truncate-root-home"),
        ("~/proj/tmp/dangling.txt", "redirect-truncate-root-home"),
        ("~/missing-parent/out.txt", "redirect-truncate-root-home"),
        ("/etc/absent-dcg-probe", "redirect-truncate-root-home"),
        (
            "~/proj/.git/config",
            "redirect-truncate-git-internals-relative",
        ),
        ("~/.ssh/authorized_keys", "credential-file-write"),
    ] {
        for command in [
            format!("/usr/bin/true 2>/dev/null > ~/proj/tmp/new.txt > {target}"),
            format!("/usr/bin/true > {target} > ~/proj/tmp/new.txt 2>/dev/null"),
        ] {
            assert_eq!(verdict(&command, home), Verdict::Deny(rule), "{command}");
        }
    }

    assert!(!home.join("proj/tmp/new.txt").exists());
    assert_eq!(
        fs::read(home.join("proj/tmp/existing.txt")).expect("existing target survives"),
        b"keep"
    );
    assert!(fs::symlink_metadata(home.join("proj/tmp/dangling.txt")).is_ok());
}

#[test]
fn home_creation_proof_keeps_dynamic_targets_and_execution_visible_681() {
    let home = tempfile::tempdir().expect("temp home");
    let home = home.path();
    fs::create_dir_all(home.join("proj/tmp")).expect("existing parent");
    fs::write(home.join("proj/tmp/existing.txt"), b"keep").expect("source fixture");

    for command in [
        "/usr/bin/true 2>$UNKNOWN > ~/proj/tmp/new.txt",
        "/usr/bin/true > ~/proj/tmp/new.txt 2>$UNKNOWN",
        "/usr/bin/true 2>/dev/null > ~/proj/tmp/${UNKNOWN:=out.txt}",
        "/usr/bin/true > ~/proj/tmp/${UNKNOWN:=out.txt} 2>/dev/null",
        "/usr/bin/true 2>/dev/null > ~/proj/tmp/$(git reset --hard)",
        "/usr/bin/true > ~/proj/tmp/$(git reset --hard) 2>/dev/null",
        "/usr/bin/true $(git reset --hard) 2>/dev/null > ~/proj/tmp/new.txt",
        "git reset --hard > ~/proj/tmp/new.txt 2>/dev/null",
        "/usr/bin/true > ~/proj/tmp/new.txt 2>/dev/null; git reset --hard",
    ] {
        assert!(
            matches!(verdict(command, home), Verdict::Deny(_)),
            "must deny {command}"
        );
    }

    // Argument expansions run before the redirect opens its target. These
    // copies would make the supposedly absent file exist first; neither an
    // echo-argument mask nor wrapper normalization may hide that from the
    // creation proof. The cp command alone is harmless and is not the denial.
    for command in [
        "echo > ~/proj/tmp/new.txt 2>/dev/null \"$(cp ~/proj/tmp/existing.txt ~/proj/tmp/new.txt)\"",
        "echo 2>/dev/null > ~/proj/tmp/new.txt \"$(cp ~/proj/tmp/existing.txt ~/proj/tmp/new.txt)\"",
        "echo > ~/proj/tmp/new.txt 2>/dev/null \"${MISSING:=$(cp ~/proj/tmp/existing.txt ~/proj/tmp/new.txt)}\"",
        "env echo > ~/proj/tmp/new.txt 2>/dev/null \"$(cp ~/proj/tmp/existing.txt ~/proj/tmp/new.txt)\"",
    ] {
        assert_eq!(
            verdict(command, home),
            Verdict::Deny("redirect-truncate-root-home"),
            "source expansion must invalidate the creation proof: {command}"
        );
    }
    assert!(!home.join("proj/tmp/new.txt").exists());
    assert!(!home.join("proj/tmp/out.txt").exists());
    assert_eq!(
        fs::read(home.join("proj/tmp/existing.txt")).expect("source fixture survives"),
        b"keep"
    );
}
