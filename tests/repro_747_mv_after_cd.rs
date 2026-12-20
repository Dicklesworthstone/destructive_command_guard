//! Regression tests for issue #747: an mv whose relative operands sit in a
//! directory a literal `cd` moved into, or whose rooted operand climbs with
//! `..`, moved a home or system tree the absolute spelling denies.
//! Commands are data only; nothing is run.

use destructive_command_guard::evaluator::evaluate_command_with_pack_order_at_path_in_dialect;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{LayeredAllowlist, config::Config};

/// Whether the command is denied, and by which rule, as the Bash hook
/// evaluates it: POSIX dialect, default packs, keyword index.
fn hook_verdict(cmd: &str) -> (bool, Option<String>) {
    let config = Config::default();
    let packs = config.enabled_pack_ids();
    let keywords = REGISTRY.collect_enabled_keywords(&packs);
    let ordered = REGISTRY.expand_enabled_ordered(&packs);
    let index = REGISTRY
        .build_enabled_keyword_index(&ordered)
        .expect("keyword index");
    let overrides = config.overrides.compile();
    let allowlists = LayeredAllowlist::default();
    let heredoc = config.heredoc_settings();
    let result = evaluate_command_with_pack_order_at_path_in_dialect(
        cmd,
        &keywords,
        &ordered,
        Some(&index),
        &overrides,
        &allowlists,
        &heredoc,
        None,
        ShellDialect::Posix,
    );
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
fn an_mv_after_a_literal_cd_is_judged_where_it_runs_issue_747() {
    for cmd in [
        "cd ~/.local/share/t && mv 20261018 /srv/overflow/",
        "cd /home/u/.local/share/t && mv -n 20261018 /srv/overflow/",
        "cd ~/.local/share/t; mv 20261018 /srv/x/",
        "cd ~/.local/share/t && mv ./20261018 /srv/x/",
        "cd \"$HOME/.local/share/t\" && mv 20261018 /srv/x/",
        "cd ~ && cd .local/share && mv t /srv/x/",
        "pushd /home/u/.local && mv share /srv/x/",
        "( cd /home/u/.ssh && mv id_ed25519 /srv/x/ )",
        "( cd /home/u/.ssh && mv notes.txt /srv/x/ )",
        "env -C /home/u/.ssh mv id_rsa /tmp/k",
        "env -C /home/u/.ssh mv config.bak /tmp/k",
        "cd /home/u && mv .ssh /srv/x/",
        "cd ~ && mv Documents /tmp/x",
        "cd ~/.ssh && mv id_rsa ~/project/x",
        "cd ~/.ssh && mv id_rsa /srv/x/",
        "cd /etc && mv hosts hosts.bak",
        "cd /srv && mv ../home/u/.ssh /tmp/x",
        "mv /srv/../home/u/.ssh /tmp/x",
    ] {
        assert_eq!(
            hook_verdict(cmd),
            (
                true,
                Some("core.filesystem:mv-sensitive-source-root-home".to_string())
            ),
            "{cmd:?}"
        );
    }
}

#[test]
fn moves_the_absolute_spelling_allows_stay_allowed_issue_747() {
    for cmd in [
        "cd /srv/a && mv a /srv/x/",
        "mv 20261018 /srv/x/",
        "cd ~/project && mv a.md ~/project/docs/",
        "cd ~/project && mv a.md docs/",
        "cd ~/.local/share/t && mv a b",
        "cd ~/project && mv junk ~/.Trash/",
        "cd ~/Documents && mv old.pdf ~/.Trash/",
        "cd ~/.ssh && mv id_rsa ~/.Trash/",
        "cd ~/.ssh && mv known_hosts ~/.Trash/",
        "mv ~/.ssh/id_rsa ~/.Trash/",
        "( cd ~/.ssh ); mv id_rsa /srv/x/",
        "cd \"$DIR\" && mv a /srv/x/",
        "mv /tmp/a/../b /tmp/c",
    ] {
        let (denied, rule) = hook_verdict(cmd);
        assert!(!denied, "must stay allowed: {cmd:?} ({rule:?})");
    }
}
