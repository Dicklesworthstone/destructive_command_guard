//! Regression tests for issue #697: `git show <ref>:<path> | tee <path>`
//! overwrites the working-tree file exactly like the denied
//! `git show <ref>:<path> > <path>` (`core.git:show-redirect-overwrite-source`),
//! but the `tee` sits in a later pipeline segment, where no core.git pattern
//! looks. A whole-pipeline pass now follows the shown path to the `tee`.

use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{
    config::Config, evaluator::evaluate_command, load_default_allowlists,
};

fn rule_of(cmd: &str) -> Option<String> {
    let config = Config::default();
    let compiled_overrides = config.overrides.compile();
    let allowlists = load_default_allowlists();
    let enabled_packs = config.enabled_pack_ids();
    let keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    let result = evaluate_command(cmd, &config, &keywords, &compiled_overrides, &allowlists);
    if !result.is_denied() {
        return None;
    }
    let info = result.pattern_info?;
    Some(format!(
        "{}:{}",
        info.pack_id.unwrap_or_default(),
        info.pattern_name.unwrap_or_default()
    ))
}

#[test]
fn git_show_piped_into_tee_of_the_same_path_is_denied_issue_697() {
    for cmd in [
        "git show HEAD:file.txt | tee file.txt",
        "git show HEAD:file.txt | tee -a file.txt",
        "git show HEAD:file.txt | tee ./file.txt",
        "git show HEAD:./file.txt | tee file.txt",
        "git show origin/main:src/lib.rs | tee src/lib.rs > /dev/null",
        "git show HEAD:file.txt | tee other.txt file.txt",
        "git show HEAD:file.txt | sed 's/a/b/' | tee file.txt",
        "git --no-pager show HEAD:file.txt | tee file.txt",
        "git -C . show HEAD:file.txt | tee file.txt",
        "git show HEAD:file.txt | sudo tee file.txt",
        "git show HEAD:file.txt | /usr/bin/tee -- file.txt",
        "git show HEAD:'file.txt' | tee \"file.txt\"",
        "git show HEAD:file.txt |& tee file.txt",
        "cd repo && git show HEAD:file.txt | tee file.txt",
        // Found by review: other stages that write the shown path, and the
        // staged version (`:path`).
        "git show HEAD:file.txt | cat > file.txt",
        "git show HEAD:file.txt | sed 's/a/b/' >> ./file.txt",
        "git show HEAD:file.txt | cat >file.txt",
        "git show HEAD:file.txt | wc -l 2> file.txt",
        "git show HEAD:file.txt | sponge file.txt",
        "git show :file.txt | tee file.txt",
    ] {
        assert_eq!(
            rule_of(cmd).as_deref(),
            Some("core.git:show-redirect-overwrite-source"),
            "{cmd}"
        );
    }
}

#[test]
fn git_show_into_tee_of_another_file_stays_allowed_issue_697() {
    for cmd in [
        "git show HEAD:file.txt | tee file.txt.from-ref",
        "git show HEAD:file.txt | tee /tmp/file.txt",
        "git show HEAD:file.txt | less",
        "git show HEAD:file.txt",
        "git show HEAD:file.txt; echo x | tee file.txt",
        "git show HEAD:file.txt && cat x | tee file.txt",
        "git log -1 | tee file.txt",
        "git show HEAD | tee HEAD.patch",
        "git show HEAD:file.txt | cat > other.txt",
        "git show HEAD:file.txt | cat 2>&1",
        "git show HEAD:file.txt | cat >&2",
        "git show HEAD:file.txt | diff - file.txt",
        "git show HEAD:file.txt | cat < file.txt",
        "cat file.txt | tee file.txt.bak",
    ] {
        assert_eq!(rule_of(cmd), None, "{cmd}");
    }
}

#[test]
fn a_dd_sink_is_denied_whichever_rule_reports_it_issue_697() {
    // `dd of=` is a writer this pass follows, but the general `dd` rule in
    // core.filesystem already denies any `dd of=<file>` and reports first.
    assert!(rule_of("git show HEAD:file.txt | dd of=file.txt status=none").is_some());
}

#[test]
fn the_redirect_form_is_still_denied_issue_697() {
    for cmd in [
        "git show HEAD:file.txt > file.txt",
        "git show :file.txt > file.txt",
    ] {
        assert_eq!(
            rule_of(cmd).as_deref(),
            Some("core.git:show-redirect-overwrite-source"),
            "{cmd}"
        );
    }
}
