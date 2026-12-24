//! A quoted heredoc written to a file that the same command then runs is
//! judged as the commands it holds. These writes went unseen, so the body was
//! read as text: a redirection glued after another (`2>&1>run.sh`), `sort -o`,
//! the output of `uniq IN OUT`, `git mv`, a redirect to a variable with a
//! literal value, a file run after an escaped `\>` and `&`, and the file
//! `dcg create-new` stores from a pipe (#763). Commands are data only; nothing
//! is run.

use destructive_command_guard::evaluator::evaluate_command_with_pack_order_at_path_in_dialect;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{LayeredAllowlist, config::Config};

/// Whether the command is denied, as the Bash hook evaluates it: POSIX
/// dialect, default packs, keyword index.
fn denied(cmd: &str) -> bool {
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
    evaluate_command_with_pack_order_at_path_in_dialect(
        cmd,
        &keywords,
        &ordered,
        Some(&index),
        &overrides,
        &allowlists,
        &heredoc,
        None,
        ShellDialect::Posix,
    )
    .is_denied()
}

const BODY: &str = "<<'EOF'\nrm -rf ~/a\nEOF\n";

#[test]
fn a_body_the_command_writes_and_runs_is_judged() {
    for (head, tail) in [
        ("cat > notes.md ", "uniq notes.md out.sh; sh out.sh"),
        ("cat > notes.md ", "sort notes.md -o out.sh; sh out.sh"),
        ("cat > notes.md ", "sort -oout.sh notes.md; sh out.sh"),
        (
            "cat > notes.md ",
            "sort --output=out.sh notes.md && bash out.sh",
        ),
        ("cat > notes.md ", "git mv notes.md out.sh && sh out.sh"),
        ("f=out.sh; cat > $f ", "sh out.sh"),
        ("f=out.sh; cat > \"$f\" ", "bash ./out.sh"),
        ("cat > run.sh ", "chmod +x run.sh; x\\>&./run.sh"),
        ("cat > run.sh ", "sh run.sh"),
        ("cat > run.sh ", "cp run.sh b.sh && sh b.sh"),
    ] {
        let cmd = format!("{head}{BODY}{tail}");
        assert!(denied(&cmd), "must be denied: {cmd:?}");
    }
    for cmd in [
        "cat <<'EOF' 2>&1>run.sh\nrm -rf ~/a\nEOF\nsh run.sh",
        "cat <<'EOF' 2>/dev/null>run.sh\nrm -rf ~/a\nEOF\nsh run.sh",
    ] {
        assert!(denied(cmd), "must be denied: {cmd:?}");
    }
}

#[test]
fn a_body_only_written_read_or_filed_stays_text() {
    for (head, tail) in [
        ("cat > notes.md ", "sort notes.md | uniq -c"),
        ("cat > notes.md ", "uniq notes.md; wc -l notes.md"),
        (
            "cat > notes.md ",
            "sort notes.md -o notes.md && git add notes.md",
        ),
        (
            "cat > notes.md ",
            "git mv notes.md docs/notes.md && git commit -m x",
        ),
        (
            "cat > notes.md ",
            "git add notes.md && git commit -m 'mv notes'",
        ),
        ("cat > notes.md 2>/dev/null ", "cat notes.md"),
        ("f=notes.md; cat > \"$f\" ", "sh other.sh"),
        (
            "out=result.txt; cat > \"$out\" ",
            "cat \"$out\"; python3 run.py",
        ),
        (
            "export OUT=build.log; cat > $OUT ",
            "tail $OUT; bash run.sh",
        ),
        ("cat > notes.md ", "grep \">\" notes.md; sh other.sh"),
        ("cat > notes.md ", "x 2>&1; sed -n 1,80p t.bats"),
        (
            "cat > notes.md ",
            "sort -k2 -t, data.csv > sorted.csv; sh other.sh",
        ),
    ] {
        let cmd = format!("{head}{BODY}{tail}");
        assert!(!denied(&cmd), "must stay allowed: {cmd:?}");
    }
}

/// `dcg create-new PATH` stores its standard input in PATH, and dcg's own
/// denial text recommends it (`producer | dcg create-new <path>`). Its write
/// went unseen, so a piped body the command then ran was allowed (#763).
#[test]
fn a_body_dcg_create_new_stores_and_the_command_runs_is_judged() {
    let run: Vec<&str> = [
        "cat <<'EOF' | dcg create-new run.sh\nrm -rf ~/a\nEOF\nsh run.sh",
        "cat <<'EOF' | dcg create-new run.sh\nrm -rf ~/a\nEOF\nbash ./run.sh",
        "cat <<'EOF' | dcg create-new run.sh && . ./run.sh\nrm -rf ~/a\nEOF",
        "cat <<'EOF' | /usr/local/bin/dcg --robot create-new run.sh\nrm -rf ~/a\nEOF\nsh run.sh",
        "cat <<'EOF' | dcg create-new -- run.sh\nrm -rf ~/a\nEOF\nsh run.sh",
        "cat <<'EOF' | sudo DCG create-new run.sh\nrm -rf ~/a\nEOF\nsh run.sh",
        "cat <<'EOF' | destructive_command_guard.exe create-new run.sh\nrm -rf ~/a\nEOF\nsh run.sh",
        "f=run.sh; cat <<'EOF' | dcg create-new \"$f\"\nrm -rf ~/a\nEOF\nsh run.sh",
    ]
    .into_iter()
    .filter(|cmd| !denied(cmd))
    .collect();
    assert!(run.is_empty(), "must be denied: {run:#?}");

    let kept: Vec<&str> = [
        "cat <<'EOF' | dcg create-new notes.md\nrm -rf ~/a\nEOF",
        "cat <<'EOF' | dcg create-new notes.md\nrm -rf ~/a\nEOF\ngit add notes.md",
        "cat <<'EOF' | dcg create-new notes.md\nrm -rf ~/a\nEOF\nwc -l notes.md; sh other.sh",
    ]
    .into_iter()
    .filter(|cmd| denied(cmd))
    .collect();
    assert!(kept.is_empty(), "must stay allowed: {kept:#?}");
}
