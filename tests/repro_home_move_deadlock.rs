//! Home-subtree move deadlock: two `core.filesystem` rules each recommend the
//! command the other denies.
//!
//! Reported shape (ordinary personal file organisation under `~/Documents`):
//!
//! 1. `mv "~/Documents/Personal/Admin/<dir>" "~/Documents/_archived/"` is
//!    denied by `mv-sensitive-source-root-home`, whose guidance recommends
//!    "copy, verify, then delete the source".
//! 2. That recursive delete of the source is denied by `rm-rf-root-home`,
//!    whose guidance recommends relocating the tree to
//!    `/tmp/delete-me-<timestamp>`.
//! 3. That relocation is denied by `mv-sensitive-source-root-home` again.
//!
//! Every sanctioned escape is blocked by the other rule, so no verified
//! move-then-cleanup completes inside a home directory and plain renames need
//! a per-command `dcg allow-once`.
//!
//! Two independent causes, pinned separately below.
//!
//! **Cause 1 — no rescue for a rename that never leaves the home tree.** The
//! rule's own bypass story is cross-segment relocate-then-delete. A move whose
//! source and destination are both at least two components below the same
//! home-root form cannot be that: nothing leaves the tree, and a later
//! recursive delete of the destination is denied exactly as before.
//! `mv-within-home` rescues that class only.
//!
//! **Cause 2 — the rescues are quote-blind while the denial is not.** The
//! destructive path alternation is prefixed with `['"\\]?`, so it sees through
//! quotes; every safe pattern that could rescue a home path reads bare words
//! only. Quoting therefore only ever moves a command toward deny — and a
//! filename containing a space MUST be quoted. `mv <path> ~/.Trash/` (the
//! soft-delete dcg itself recommends) is allowed unquoted and denied the
//! moment the path contains a space. `mv-to-trash-quoted` closes that.
//!
//! The `#316` suggestion self-consistency test did not catch this: it
//! evaluates `PatternSuggestion` commands, and both dead-end recommendations
//! live in the rules' prose `explanation` text, which nothing evaluates. The
//! guidance cases below pin those prose commands directly.

use destructive_command_guard::packs::PackRegistry;

#[track_caller]
fn assert_allowed(command: &str) {
    let registry = PackRegistry::new();
    let pack = registry
        .get("core.filesystem")
        .expect("core.filesystem pack resolves");
    if let Some(hit) = pack.check(command) {
        panic!(
            "expected ALLOW, got deny from core.filesystem:{} for {command:?}",
            hit.name.unwrap_or("unnamed"),
        );
    }
}

#[track_caller]
fn assert_denied(command: &str) {
    let registry = PackRegistry::new();
    let pack = registry
        .get("core.filesystem")
        .expect("core.filesystem pack resolves");
    assert!(
        pack.check(command).is_some(),
        "expected DENY, got allow for {command:?}",
    );
}

// ---------------------------------------------------------------------------
// The reported chain
// ---------------------------------------------------------------------------

/// Step 1 of the report: the move the user actually wanted, quoted because the
/// directory name contains spaces.
#[test]
fn reported_quoted_move_within_documents_is_allowed() {
    assert_allowed(
        r#"mv "/Users/merlin/Documents/Personal/Admin/758 Texola Court Sale" "/Users/merlin/Documents/_archived/""#,
    );
}

/// Steps 2 and 3 stay denied on purpose. The deadlock is broken by making
/// step 1 work, not by opening a relocate-then-delete path out of the home
/// tree: a recursive delete of a home directory and a hop into /tmp are both
/// still the bypass the rules exist to stop.
#[test]
fn deletion_and_tmp_relocation_of_a_home_tree_stay_denied() {
    assert_denied(r#"rm -rf "/Users/merlin/Documents/Personal/Admin""#);
    assert_denied(r#"mv "/Users/merlin/Documents/Personal/Admin" /tmp/delete-me-20260831"#);
    assert_denied("mv /Users/merlin/Documents/Personal/Admin /tmp/delete-me-20260831");
}

// ---------------------------------------------------------------------------
// Cause 1 — ordinary renames inside one home subtree
// ---------------------------------------------------------------------------

#[test]
fn renames_within_a_home_subtree_are_allowed() {
    for command in [
        "mv /Users/merlin/Documents/a.txt /Users/merlin/Documents/b.txt",
        "mv ~/Documents/a.txt ~/Documents/b.txt",
        "mv ~/Documents/Personal ~/Documents/_archived/",
        "mv -v ~/Downloads/report.pdf ~/Documents/",
        "mv /home/user/docs/notes /home/user/docs/archive/",
        "mv ~/Documents/a.txt ~/Documents/b.txt ~/Documents/dest/",
        "mv ~/notes/scratch.txt ~/notes/scratch.txt.deleted-20260831",
        r"mv '/Users/merlin/Documents/a b.txt' '/Users/merlin/Desktop/'",
        r#"mv "/Users/merlin/Documents/a b.txt" "/Users/merlin/Desktop/""#,
    ] {
        assert_allowed(command);
    }
}

/// Every boundary of the new rescue, each one load-bearing. A home root, a
/// top-level home directory, a dotfile tree, a `..` escape, a dynamic path, a
/// flag that takes a target value, and any hop out of the home tree all keep
/// the deny.
#[test]
fn home_roots_dotfiles_and_escapes_stay_denied() {
    for command in [
        // home roots and top-level home directories are never movable
        "mv ~ /tmp/x",
        "mv ~/ /tmp/x",
        "mv /Users/merlin /tmp/x",
        "mv /home/user /tmp/x",
        "mv ~/Documents /tmp/x",
        "mv ~/Documents ~/Docs",
        "mv /Users/merlin/Documents /Users/merlin/Docs",
        // dotfile trees keep the deny on both sides
        "mv ~/.ssh/id_rsa ~/Documents/x",
        "mv ~/Documents/x ~/.ssh/authorized_keys",
        "mv ~/.config/app/settings.json ~/Documents/settings.json",
        r#"mv "/Users/merlin/.aws/credentials" "/Users/merlin/Documents/c""#,
        // system trees are untouched
        "mv /etc /tmp/x",
        "mv /etc/passwd ~/Documents/p",
        "mv ~/Documents/a /etc/x",
        "mv /var/log/system.log ~/Documents/log",
        // no climbing out of the named tree
        "mv ~/Documents/a ~/Documents/../../etc/x",
        "mv ~/Documents/../.ssh/key ~/Documents/x",
        r#"mv "/Users/merlin/Documents/../.ssh/key" "/Users/merlin/Documents/x""#,
        // dynamic expansion still fails closed
        r#"mv "$HOME/Documents/a" ~/Documents/b"#,
        "mv ~/Documents/`whoami`/a ~/Documents/b",
        // a flag may not carry a target value
        "mv -t /etc ~/Documents/a",
        "mv --target-directory=/etc ~/Documents/a",
        // whole-command anchor: a second destructive segment is not rescued
        "mv ~/Documents/a ~/Documents/b && rm -rf /etc",
        "mv ~/Documents/a ~/Documents/b; rm -rf /etc",
        // leaving the home tree is still the relocate half of the bypass
        "mv ~/Documents/a/b /tmp/x",
        "mv ~/Documents/a/b /var/tmp/x",
    ] {
        assert_denied(command);
    }
}

// ---------------------------------------------------------------------------
// Cause 2 — quote-blind rescues
// ---------------------------------------------------------------------------

/// The unquoted spelling was already allowed; the quoted one is the same
/// operation on a filename that contains a space, and the resolved spelling is
/// what an agent that has already expanded `~` writes.
#[test]
fn trash_soft_delete_is_allowed_quoted_and_with_a_resolved_home() {
    for command in [
        "mv /Users/merlin/Documents/Personal/Admin ~/.Trash/",
        r#"mv "/Users/merlin/Documents/a b.txt" ~/.Trash/"#,
        r#"mv "/Users/merlin/Documents/Personal/Admin" /Users/merlin/.Trash/"#,
        r"mv '/Users/merlin/Documents/a b.txt' '/Users/merlin/.Trash/'",
        "mv ~/Documents/a.txt ~/.local/share/Trash/",
        r#"mv "/home/user/docs/a b.txt" /home/user/.local/share/Trash/"#,
        r#"mv "/Users/merlin/Documents/a b.txt" "/Users/merlin/Documents/c d.txt" ~/.Trash/"#,
    ] {
        assert_allowed(command);
    }
}

#[test]
fn trash_rescue_does_not_launder_a_sensitive_source() {
    for command in [
        "mv /etc ~/.Trash/",
        r#"mv "/etc/passwd" ~/.Trash/"#,
        "mv ~ ~/.Trash/",
        "mv /Users/merlin ~/.Trash/",
        "mv /var/log/x ~/.Trash/",
        r#"mv "$HOME/x" ~/.Trash/"#,
        r#"mv "/Users/merlin/Documents/../../etc/x" ~/.Trash/"#,
    ] {
        assert_denied(command);
    }
}

// ---------------------------------------------------------------------------
// Guidance executability
// ---------------------------------------------------------------------------

/// Every remediation printed in these two rules' prose `explanation`, applied
/// to the home path that triggered the denial, must actually run. A denial
/// that recommends a command the same pack blocks is the dead end `#316`
/// closed for structured suggestions; the prose carried the same defect.
#[test]
fn prose_remediations_are_executable_for_a_home_path() {
    for command in [
        // rm-rf-root-home
        "find /Users/merlin/Documents/Personal/Admin -type f | head -20",
        "rm -ri /Users/merlin/Documents/Personal/Admin",
        "mv /Users/merlin/Documents/Personal/Admin ~/.Trash/",
        "mv /home/user/docs/admin ~/.local/share/Trash/",
        // mv-sensitive-source-root-home
        "mv ~/Documents/Personal ~/Documents/Personal-2026",
        "mv ~/Documents/Personal/notes.txt ~/Documents/Personal/notes.txt.deleted-20260831",
        "cp -a /Users/merlin/Documents/Personal/Admin /Users/merlin/Documents/Personal/Admin.bak",
        "mv /tmp/a /tmp/b",
    ] {
        assert_allowed(command);
    }
}

/// GitHub #605: both explanations recommended `mv <path> ~/.Trash/` as if any
/// source qualified, but the Trash carve-out admits only home, temp and
/// relative sources. The prose must say so, and the moves it rules out must
/// stay denied: a Trash move is not a way out for a tree outside home.
#[test]
fn prose_scopes_the_trash_move_to_the_sources_it_admits() {
    let registry = PackRegistry::new();
    let pack = registry
        .get("core.filesystem")
        .expect("core.filesystem pack resolves");
    for (command, rule) in [
        ("rm -rf /etc/vendor", "rm-rf-root-home"),
        (
            "mv /Applications/Probe.app ~/.Trash/",
            "mv-sensitive-source-root-home",
        ),
    ] {
        let hit = pack
            .check(command)
            .unwrap_or_else(|| panic!("expected DENY for {command:?}"));
        assert_eq!(hit.name, Some(rule), "{command:?}");
        let prose = hit.explanation.expect("explanation");
        assert!(
            prose.contains("not for any other absolute path"),
            "{rule} must scope its Trash advice: {prose}"
        );
    }
    for command in [
        "mv /Applications/Probe.app ~/.Trash/",
        r#"mv "/Library/Application Support/Vendor" ~/.Trash/"#,
        "mv /usr/local/vendor ~/.Trash/",
        "mv /opt/vendor ~/.local/share/Trash/",
    ] {
        assert_denied(command);
    }
}

/// GitHub #605 follow-up: the "still gated" bullet said a top-level home
/// directory or dotfile tree could not be moved, but the Trash move accepts
/// both (it stays recoverable, and deleting from the Trash is gated). The
/// prose must name that exception, and the verdicts it describes must hold.
#[test]
fn prose_names_the_trash_exception_to_the_home_depth_rule() {
    let registry = PackRegistry::new();
    let pack = registry
        .get("core.filesystem")
        .expect("core.filesystem pack resolves");
    let hit = pack
        .check("mv ~/.ssh ~/ssh-old")
        .expect("expected DENY for a dotfile tree rename");
    assert_eq!(hit.name, Some("mv-sensitive-source-root-home"));
    let prose = hit.explanation.expect("explanation");
    assert!(
        prose.contains("anywhere but the Trash is still gated"),
        "the bullet must name the Trash exception: {prose}"
    );
    for command in [
        "mv ~/Documents ~/.Trash/",
        "mv ~/.ssh ~/.Trash/",
        "mv ~/Library ~/.Trash/",
        "mv ~/.gnupg ~/.local/share/Trash/",
    ] {
        assert_allowed(command);
    }
    for command in [
        "mv ~ ~/.Trash/",
        "mv ~/Documents ~/Documents-old",
        "mv ~/.ssh ~/ssh-old",
        "rm -rf ~/.Trash/.ssh",
        "rm -rf ~/.local/share/Trash/files/Documents",
    ] {
        assert_denied(command);
    }
}

/// GitHub #605 follow-up: the home-move bullet said "quoted or not", but a
/// path quoted only in part is denied. The prose must say which quoting is
/// read, and the spelling it recommends for a name with a space must work.
#[test]
fn prose_says_which_quoting_the_home_move_reads() {
    let registry = PackRegistry::new();
    let pack = registry
        .get("core.filesystem")
        .expect("core.filesystem pack resolves");
    let hit = pack
        .check("mv ~/Documents/\"a b\" ~/Documents/c")
        .expect("expected DENY for a partly quoted path");
    assert_eq!(hit.name, Some("mv-sensitive-source-root-home"));
    let prose = hit.explanation.expect("explanation");
    assert!(!prose.contains("quoted or not"), "{prose}");
    assert!(
        prose.contains("put one pair of quotes around all of it")
            && prose.contains("`mv \"/Users/<you>/Documents/a b\" \"/Users/<you>/Documents/c\"`"),
        "the prose must name the quoting it reads: {prose}"
    );
    for command in [
        "mv ~/Documents/a ~/Documents/b",
        "mv \"/Users/u/Documents/a b\" \"/Users/u/Documents/c\"",
        "mv '/home/u/Documents/a b' '/home/u/Documents/c d'",
        "mv \"/Users/u/Documents/a b\" /Users/u/.Trash/",
        "mv \"/Users/u/Documents/a b\" ~/.Trash/",
    ] {
        assert_allowed(command);
    }
}

// ---------------------------------------------------------------------------
// GitHub #422: the same rename written with a relative source
// ---------------------------------------------------------------------------
//
// `mv-within-home` requires BOTH operands to be home-rooted, so moving a file
// into a home directory from the directory it already sits in fell through to
// the broad denial while the identical move with an absolute source was
// allowed. `mv-relative-into-home` closes that.
//
// The boundary it relaxes was already not holding: `mv Documents backup/` run
// from `$HOME` moves a top-level home directory and is allowed today, because
// no absolute home path appears in the command. The rule was keying on a
// spelling, not on a risk.

/// The reported case, and the two spellings that already worked.
#[test]
fn relative_source_into_a_home_destination_is_allowed() {
    for command in [
        "mv a.md /home/ubuntu/project/dcg-repro.aBcDeF/docs/a.md",
        "mv a.md /Users/merlin/Documents/Personal/a.md",
        "mv ./a.md /home/ubuntu/project/x/a.md",
        "mv docs/a.md /home/ubuntu/project/x/a.md",
        "mv -n a.md /home/ubuntu/project/x/a.md",
        "mv a.md b.md /home/ubuntu/project/x/",
        "mv a.md ~/project/x/a.md",
        r#"mv "my notes.md" /home/ubuntu/project/x/notes.md"#,
        // Unchanged, and still allowed by the older rules.
        "mv /home/ubuntu/project/x/a.md /home/ubuntu/project/x/docs/a.md",
        "mv a.md docs/a.md",
    ] {
        assert_allowed(command);
    }
}

/// Every boundary on the new source side, each load-bearing. A miss here is a
/// path out of the working directory, a hidden tree, or an escape from the
/// whole-command anchor.
#[test]
fn relative_source_rescue_keeps_its_boundaries() {
    for command in [
        // `..` must not climb out of the tree the source names.
        "mv ../../secrets /home/ubuntu/project/x/s",
        "mv a/../../b /home/ubuntu/project/x/b",
        // Dotfile trees stay denied on the source side.
        "mv .ssh /home/ubuntu/backup/ssh",
        "mv .aws/credentials /home/ubuntu/x/c",
        // A home-rooted or absolute source belongs to the other rules, which
        // enforce the two-components-below-home floor.
        "mv ~/Documents /home/ubuntu/backup/d",
        "mv /etc/passwd /home/ubuntu/x/p",
        // A flag must not be read as a relative source.
        "mv -t /etc a.md /home/ubuntu/x/a.md",
        // The destination still has to be a real home path, not a home root,
        // not a top-level home directory, and not a dotfile tree.
        "mv a.md /etc/passwd",
        "mv a.md /home/ubuntu",
        "mv a.md ~",
        "mv a.md /home/ubuntu/.ssh/authorized_keys",
        // Traversal hidden in the destination.
        "mv a.md /home/ubuntu/x/../../../etc/passwd",
        // Dynamic expansion on either side.
        "mv $f /home/ubuntu/project/x/a.md",
        "mv a.md /home/ubuntu/project/$d/a.md",
        "mv a.md `cat f`",
        // Anchored whole-command: a destructive second segment is not rescued.
        "mv a.md /home/ubuntu/x/a.md; rm -rf /",
        "mv a.md /home/ubuntu/x/a.md && rm -rf ~",
    ] {
        assert_denied(command);
    }
}

// ---------------------------------------------------------------------------
// GitHub #407: a relative redirect names the same file an absolute one does
// ---------------------------------------------------------------------------
//
// `redirect-truncate-root-home` matches the literal text of the target, so it
// only saw the absolute spelling. The same write to the same file was allowed
// the moment it was written relatively — including the `.git` internals that
// rule's reason text promises to protect.
//
// A relative target cannot be resolved in general (dcg does not know the
// working directory, and denying every relative redirect would deny
// `> out.txt`). A `.git/` path component is the case that does not need the
// cwd: it names a git internal wherever the shell is standing.

#[test]
fn relative_redirect_into_git_internals_is_denied_issue_407() {
    for command in [
        // The reported shapes.
        "cat > .git/config",
        "cat > ./.git/config",
        "cat > .git/HEAD",
        // Writing a hook is code execution on the next commit.
        "echo x > .git/hooks/pre-commit",
        // Deeper in a relative path, and in a sibling checkout.
        "cat > sub/.git/config",
        "cat > proj/.git/refs/heads/main",
        // The redirect operator variants the sibling rules already cover.
        "cat >| .git/config",
        "cat 1> .git/config",
        "cat &> .git/config",
        r#"cat > "./.git/config""#,
        // A safe rm in the same segment must not shadow the redirect.
        "rm -f /tmp/x && cat > .git/config",
    ] {
        assert_denied(command);
    }
}

/// The neighbours of `.git` are ordinary files and must stay writable.
#[test]
fn relative_redirect_git_rule_does_not_overreach_issue_407() {
    for command in [
        "cat > .gitignore",
        "cat > .gitattributes",
        "cat > .gitmodules",
        "cat > .github/workflows/ci.yml",
        "cat > out.txt",
        "cat > git/config",
        "cat > mygit/config",
        // Reading is not writing.
        "cat < .git/config",
        // The same neighbours under the appending spelling #457 added. The
        // component has to be exactly `.git` followed by a separator, so none
        // of these reach the new rule either.
        "cat >> .gitignore",
        "cat >> .gitattributes",
        "cat >> .github/workflows/ci.yml",
        "cat >> notes/git.md",
    ] {
        assert_allowed(command);
    }
}
