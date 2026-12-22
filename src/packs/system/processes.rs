//! Process-signal patterns: kills that choose their targets by pattern, by a
//! parent-tree walk or by broadcast instead of by a PID the caller recorded.
//!
//! Opt-in (`enabled = ["system.processes"]`). `pkill` and `killall` are routine
//! on a single-user laptop, but on a workstation or build host shared by several
//! coding agents a pattern kill reaches every agent, terminal and service the
//! user owns. Two incidents on one developer Mac shaped these rules:
//!
//! - `pkill -f 'sleep 90' -P 1`. BSD/macOS `pkill` stops reading options at the
//!   first pattern, so `-P` and `1` became two more patterns and every process
//!   with a `1` in its argv got SIGTERM: agent panes, the terminal, a launchd
//!   service.
//! - `kill_tree() { for c in $(pgrep -P $p); do kill_tree $c; done; kill -TERM $p; }`
//!   was handed `$(ps -o ppid= -p <job>)` for a `nohup`'d job whose parent was
//!   launchd (PID 1). It walked down from PID 1 and SIGTERMed about 220 user
//!   processes until the tool call timed out.
//!
//! `tmux kill-server` and `tmux kill-session` (#686) are the same hazard one
//! level up: agents often share one tmux server, several to a session, and
//! these end every process in every pane they reach. `kill-pane` and
//! `kill-window` of a target the agent created stay allowed.
//!
//! Deliberately not blocked: `kill <literal pid>`, `kill -TERM -- -$PGID` of a
//! recorded job (agents stop their own process groups this way many times a
//! day), `kill -0`, `kill -l`, `kill %1`, `kill $!` and `kill "$(cat <pidfile>)"`.
//!
//! The rules were first proven as an external YAML pack: 129 corpus cases on
//! dcg 0.15.3 and 0.17.0, and a replay of 3,541 real agent kill/launchctl
//! commands in which nearly every denial was a genuine pattern kill (bd-wx2x).

use crate::destructive_pattern;
use crate::packs::{DestructivePattern, Pack, PatternSuggestion};
use regex::Regex;
use std::sync::LazyLock;

/// A kill whose every operand is a literal PID, a job spec, `$!`, a plain
/// variable or a pidfile read back with `$(cat f)` / `$(< f)`, and nothing else
/// in the segment. The pidfile path may use variables (`$S/lane.pid`, `$$`) but
/// never contains `(`, so no substitution can hide inside it. The whole segment
/// is anchored, so a second operand (`kill $(cat x.pid) $(pgrep y)`) loses the
/// exemption and `kill-computed-pids` still answers. Only a stderr/stdout
/// redirect to a descriptor or /dev/null may follow.
static RECORDED_PID_KILL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^\s*kill(?:\s+-[A-Za-z0-9]+|\s+-[sn]\s+\S+)?(?:\s+--)?(?:\s+"?(?:\$\(\s*(?:cat\s+|<\s*)(?:[^()`;|&$]|\$[^()`;|&])+\)|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$!|[0-9]+|%[0-9]+)"?)+(?:\s+[0-9]?>>?\s*(?:&[0-9]|/dev/null))*\s*$"#,
    )
    .expect("recorded-PID kill regex is valid")
});

/// Whether `cmd` is one kill that signals only PIDs the caller recorded.
///
/// This is a semantic proof rather than a safe pattern because the evaluator
/// masks the body of every nested `$(...)` before built-in safe and destructive
/// regexes run, so no regex can see that the substitution is `cat job.pid`
/// rather than `pgrep -f x`. The proof reads the unmasked segment.
#[must_use]
pub(crate) fn kill_signals_only_recorded_pids(cmd: &str) -> bool {
    RECORDED_PID_KILL.is_match(cmd)
}

/// Keywords shared by the pack and its `PACK_ENTRIES` row, so the two lists
/// cannot drift (#441).
///
/// `kill` also covers `pkill`, `killall`, `os.kill(` and `process.kill(`, but
/// those words are listed anyway so each rule's own command word is visible
/// here. `ssh` lets the remote-command backstop run when the heredoc extractor
/// is off, `launchctl` gates the domain bootout rule, and `psutil` gates the
/// `process_iter()` loops that call `.terminate()` or `.send_signal()` without
/// any `kill`.
pub const KEYWORDS: &[&str] = &[
    "kill",
    "pkill",
    "killall",
    "killall5",
    "launchctl",
    "ssh",
    "psutil",
    "tmux",
];

const RECORDED_PID_SUGGESTIONS: &[PatternSuggestion] = &[
    PatternSuggestion::new(
        "kill -TERM \"$(cat {pidfile})\"",
        "Signal the PID you saved (`echo $! > {pidfile}`) when you started the job",
    ),
    PatternSuggestion::new(
        "ps -o pid,ppid,pgid,command -p {pid}",
        "Confirm the PID is still your process before signalling it",
    ),
    PatternSuggestion::new(
        "timeout -k 10 600 {command}",
        "Bound the job when you start it, so it never needs a kill",
    ),
];

const SINGLE_PROCESS_SUGGESTIONS: &[PatternSuggestion] = &[
    PatternSuggestion::new(
        "kill -HUP {pid}",
        "Name the signal and give one PID; a -1 after the signal, `--` or a PID signals every process",
    ),
    PatternSuggestion::new(
        "kill -TERM -- -{pgid}",
        "Stop a process group you started and recorded",
    ),
];

const REMOTE_SUGGESTIONS: &[PatternSuggestion] = &[PatternSuggestion::new(
    "ssh {host} 'P=$(cat {pidfile}); kill -TERM \"$P\"'",
    "Read the PID you recorded on that host, then signal only it",
)];

const INTERPRETER_SUGGESTIONS: &[PatternSuggestion] = &[PatternSuggestion::new(
    "proc = subprocess.Popen(...); proc.terminate()",
    "Keep the handle of the process you started and stop that one",
)];

const LAUNCHCTL_SUGGESTIONS: &[PatternSuggestion] = &[PatternSuggestion::new(
    "launchctl bootout gui/$(id -u)/{label}",
    "Boot out one named service instead of the whole domain",
)];

const TMUX_SUGGESTIONS: &[PatternSuggestion] = &[
    PatternSuggestion::new(
        "tmux kill-pane -t {pane_id}",
        "Close only a pane you created; print its id with `tmux display -p '#{pane_id}'` when you create it",
    ),
    PatternSuggestion::new(
        "tmux list-sessions",
        "See which sessions the server hosts, and ask the user before ending one",
    ),
];

/// Create the Processes pack.
#[must_use]
pub fn create_pack() -> Pack {
    Pack {
        id: "system.processes".to_string(),
        name: "Processes",
        description: "Protects shared machines against kills that pick their targets by \
                      pattern, parent-tree walk or broadcast: pkill, killall, kill -1, \
                      pgrep/lsof/ps-fed kill loops, xargs/find kills, remote pattern kills \
                      over ssh, interpreter broadcast kills, launchctl domain bootouts and \
                      tmux kill-server/kill-session (opt-in)",
        keywords: KEYWORDS,
        // No regex safe patterns: the recorded-PID exemption is the semantic
        // proof `kill_signals_only_recorded_pids`, which
        // `Pack::semantic_safe_decision` applies to the unmasked segment.
        safe_patterns: Vec::new(),
        destructive_patterns: create_destructive_patterns(),
        keyword_matcher: None,
        safe_regex_set: None,
        safe_regex_set_is_complete: false,
    }
}

#[allow(clippy::too_many_lines)]
fn create_destructive_patterns() -> Vec<DestructivePattern> {
    vec![
        destructive_pattern!(
            "pkill",
            r"\bpkill\b",
            "pkill signals every process whose name or command line matches a pattern.",
            High,
            "A pattern kill on a shared machine also reaches other agents, terminals, \
             desktop apps and services that happen to match. On BSD and macOS, pkill \
             stops reading options at the first pattern, so `pkill -f 'x' -P 1` treats \
             `-P` and `1` as two more patterns and signals every process with a 1 in its \
             command line.\n\n\
             Record the PID when you start a job and signal only that:\n  \
             cmd & echo $! > job.pid\n  \
             kill -TERM \"$(cat job.pid)\"",
            RECORDED_PID_SUGGESTIONS,
            executables = ["pkill"]
        ),
        destructive_pattern!(
            "killall",
            r"\bkillall5?\b",
            "killall signals every process with a given name, including other users' work.",
            High,
            "killall matches by name across the whole machine. Other agents' builds, \
             terminals and services share names with yours (`node`, `cargo`, `python3`), \
             and killall5 signals every process outside the caller's session.\n\n\
             Signal the PIDs you recorded instead:\n  \
             kill -TERM \"$(cat job.pid)\"",
            RECORDED_PID_SUGGESTIONS,
            executables = ["killall", "killall5"]
        ),
        // kill reads only its first `-N` word as the signal; every later
        // word, including one after a PID, is a target. The first branch
        // also matches a leading `-1` (`kill -1 <pid>` is SIGHUP to one PID),
        // which `kill_signals_only_recorded_pids` exempts. The second branch
        // is a `-1` after any other word on the same line.
        destructive_pattern!(
            "kill-every-process",
            r"(?<![\w-])kill(?:(?:\s+-[sn]\s+\S+|\s+-[A-Za-z0-9]+)*?\s+(?:--\s+)?|(?:[^\S\n]+[^\s;&|<>()]+)+?[^\S\n]+)-1(?!\w)",
            "A kill target of -1 signals every process the user owns (every app, terminal and agent).",
            Critical,
            "A target of -1 means \"every process I am allowed to signal\": as root that \
             is the whole machine, as a user it is every app, terminal, agent and daemon \
             they own. kill reads only its first -N argument as the signal, so \
             `kill -1 <pid>` sends SIGHUP to that one PID and is allowed. A later -1 is a \
             target: after the signal or `--` (`kill -9 -1`, `kill -s HUP -1`, \
             `kill -- -1`) or after a PID (`kill <pid> -1`). A bare `kill -1` with no \
             PID is blocked too.\n\n\
             Write the signal by name and give one PID:\n  \
             kill -HUP <pid>",
            SINGLE_PROCESS_SUGGESTIONS,
            executables = ["kill", "builtin"]
        ),
        // The PIDs come from a command substitution evaluated at run time. A
        // pidfile read back on its own (`kill "$(cat job.pid)"`) is exempted by
        // `kill_signals_only_recorded_pids`; `kill -0` only probes.
        destructive_pattern!(
            "kill-computed-pids",
            r#"(?<![\w.-])kill(?!\s+-0\b)(?:\s+[^\s;&|]+)*?\s+"?(?:\$\(|`)"#,
            "The PIDs to kill are computed by a command substitution at run time.",
            High,
            "`kill $(pgrep ...)`, `kill $(lsof -t ...)` and `kill $(ps -o ppid= ...)` \
             signal whatever the lookup returns at that moment: another agent's process, \
             an app, or the init process itself (PID 1), whose children are everything the \
             user runs. `ps -o ppid=` of a nohup'd job is PID 1.\n\n\
             Read a PID you recorded into a variable first, then signal it:\n  \
             P=$(cat job.pid); kill -TERM \"$P\"",
            RECORDED_PID_SUGGESTIONS,
            executables = ["kill", "builtin"]
        ),
        destructive_pattern!(
            "xargs-kill",
            r"\bxargs\b[^|;&\n]*?(?<![\w-])kill(?![\w-])",
            "Piping a PID lookup into xargs kill signals whatever the lookup matched.",
            High,
            "`pgrep ... | xargs kill` and `lsof -t ... | xargs kill` are pattern kills: \
             the lookup matches every process with that name or open file, not just \
             yours.\n\n\
             Signal the PIDs you recorded when you started your processes:\n  \
             kill -TERM \"$(cat job.pid)\"",
            RECORDED_PID_SUGGESTIONS,
            executables = ["xargs"]
        ),
        destructive_pattern!(
            "find-exec-kill",
            r"\bfind\b[^|;&\n]*?-exec(?:dir)?\s+(?:\S*/)?kill(?![\w-])",
            "find -exec kill signals processes chosen by a file search.",
            High,
            "The PIDs come from whatever files the search finds, and a stale pidfile \
             names a PID that has since been reused by an unrelated process.\n\n\
             Check each PID before signalling it:\n  \
             ps -o pid,ppid,pgid,command -p <pid>",
            RECORDED_PID_SUGGESTIONS,
            executables = ["find"]
        ),
        // Unscoped on purpose: the lookup and the kill are different segments
        // (`p=$(pgrep x); kill $p`, `for c in $(pgrep -P $p); do kill $c; done`,
        // `ps ... | while read p; do kill $p; done`), so no single argv0 owns the
        // match. The kill must take a variable operand, which a literal-PID kill
        // later in the same command does not (`pgrep -fl x; kill 12345`).
        destructive_pattern!(
            "pid-lookup-feeds-kill",
            r#"(?s)\A.*?(?:(?<![\w/.-])(?:/usr/bin/)?(?:pgrep|pidof)\s|(?<![\w/.-])lsof\b[^|;&\n]*?\s-[A-Za-z]*t|(?:\$\(|`)\s*ps\b[^)`]*?\bppid=|(?:\$\(|`)\s*ps\b(?![^)`]*?\s-p\s)|(?<![\w/.-])ps\b[^|;&\n]*\|[^\n]*?\bwhile\b).*?(?<![\w.-])kill(?!\s+-0\b)(?:\s+-[A-Za-z0-9]+|\s+-[sn]\s+\S+)*(?:\s+--)?\s+"?-?\\?\$"#,
            "A process lookup by pattern (pgrep, pidof, lsof -t, a ps listing or ps -o ppid=) feeds a kill in the same command.",
            High,
            "Looking PIDs up by pattern and killing them in one command, often in a loop \
             or a recursive kill_tree function, kills whatever the lookup returned. When \
             the lookup returns the parent of a nohup'd job, that parent is init or \
             launchd (PID 1), and a tree walk from there signals every process the user \
             runs.\n\n\
             Look up in one command, check each PID, then signal only your own recorded \
             PIDs in a separate command:\n  \
             pgrep -fl <pattern>\n  \
             ps -o pid,ppid,pgid,command -p <pid>",
            RECORDED_PID_SUGGESTIONS
        ),
        // Backstop for when the heredoc extractor does not lift the remote
        // command out of `ssh host '...'`; with it on, the local rules above
        // answer for the extracted text as well.
        destructive_pattern!(
            "ssh-remote-pattern-kill",
            r#"\bssh\b.*?(?:(?<![\w|-])(?:pkill|killall5?)\s+(?:-|['"\w^])|(?<![\w.-])kill(?:(?:\s+-[A-Za-z0-9]+)*?\s+(?:--\s+)?|(?:[^\S\n]+[^\s;&|<>()]+)+?[^\S\n]+)-1(?!\w)|(?<![\w/.-])(?:pgrep|pidof)\s.*?(?<![\w.-])kill(?!\s+-0\b)(?:\s+-[A-Za-z0-9]+)*(?:\s+--)?\s+"?-?\\?\$)"#,
            "The remote command kills processes by pattern on another host.",
            High,
            "Remote build and CI hosts run other people's and other agents' jobs, \
             workers and services. A pattern kill there stops their work too.\n\n\
             Read the PID you recorded on that host, then signal only it:\n  \
             ssh <host> 'P=$(cat job.pid); kill -TERM \"$P\"'",
            REMOTE_SUGGESTIONS,
            executables = ["ssh"]
        ),
        // Unscoped: the code arrives as an interpreter argument or heredoc body
        // (`python3 -c '...'`, `node -e '...'`).
        destructive_pattern!(
            "interpreter-signals-everything",
            r"(?:\bos\.kill\(\s*-1\b|\bos\.killpg\(\s*[01]\s*,|\bprocess\.kill\(\s*-1\b|\bpsutil\.process_iter\b[\s\S]*?\.(?:kill|terminate|send_signal)\(|\.(?:kill|terminate|send_signal)\([^)]*\)[\s\S]*?\bpsutil\.process_iter\b)",
            "An inline script signals every process (-1, process group 0 or 1) or kills processes found by a psutil scan.",
            High,
            "`os.kill(-1, ...)` and `process.kill(-1)` signal every process the user owns; \
             `os.killpg(0, ...)` signals the caller's own process group (often the agent \
             and its shell) and `os.killpg(1, ...)` init's; a `psutil.process_iter()` loop \
             that kills its matches is a pattern kill.\n\n\
             Keep the handle of the process you started and stop that one:\n  \
             proc = subprocess.Popen(...); proc.terminate()",
            INTERPRETER_SUGGESTIONS
        ),
        destructive_pattern!(
            "launchctl-bootout-domain",
            r"\blaunchctl\s+bootout\s+(?:gui|user|login)/(?:[0-9]+|\$\{?UID\}?|\$\([^)]*\)|`[^`]*`)(?=\s*(?:$|[;&|)]))",
            "Booting out a whole launchd domain stops every app and agent in the user session.",
            Critical,
            "`launchctl bootout gui/<uid>` with no service name tears down the user's \
             entire GUI domain: every app, login item, terminal and agent in the session.\n\n\
             Name the one service:\n  \
             launchctl bootout gui/$(id -u)/<label>",
            LAUNCHCTL_SUGGESTIONS,
            executables = ["launchctl"]
        ),
        // #686. Agents on a shared host often run inside panes of one tmux
        // server, several to a session. Before the command name, a tmux
        // invocation may hold options, other commands and tmux's own `\;`,
        // `';'` or `";"` separators, but no shell separator. The name may
        // follow an opening quote (`if-shell true 'kill-server'`), and tmux
        // accepts any unambiguous prefix (`kill-ser`, `kill-ses`).
        destructive_pattern!(
            "tmux-kill-server",
            r#"\btmux\b(?:[^\n;&|\\]|\\.|';'|";")*?\s['"]?kill-ser(?:v(?:er?)?)?\b"#,
            "tmux kill-server ends every session on the tmux server, with every process in its panes.",
            Critical,
            "On a shared host one tmux server often hosts the panes of several agents \
             and the user's own terminals; kill-server ends all of them. A command run \
             inside a pane reaches the server named by the inherited TMUX variable, so \
             setting TMUX_TMPDIR does not make it private, and a socket chosen with -L \
             or -S may be one that other agents use too.\n\n\
             Close only the pane you created:\n  \
             tmux kill-pane -t <pane id>",
            TMUX_SUGGESTIONS,
            executables = ["tmux"]
        ),
        destructive_pattern!(
            "tmux-kill-session",
            r#"\btmux\b(?:[^\n;&|\\]|\\.|';'|";")*?\s['"]?kill-ses(?:s(?:i(?:on?)?)?)?\b"#,
            "tmux kill-session ends a whole session (with -a, every other session), with every process in its panes.",
            High,
            "A tmux session on a shared host can hold the panes of several agents, and \
             with no -t the session is chosen for you; -a ends every session but one. \
             A session name or socket name does not show that only your work is \
             inside.\n\n\
             Close only the pane you created, or ask the user before ending a session:\n  \
             tmux kill-pane -t <pane id>",
            TMUX_SUGGESTIONS,
            executables = ["tmux"]
        ),
    ]
    .into_iter()
    .map(|mut pattern| {
        if pattern.name == Some("pid-lookup-feeds-kill") {
            pattern.regex = pattern
                .regex
                .requiring_linear_superset(PID_LOOKUP_KILL_LINEAR_SUPERSET);
        }
        pattern
    })
    .collect()
}

/// The `pid-lookup-feeds-kill` rule without its lookarounds and its leading
/// `\A.*?`; its two `ps` substitution branches become one that covers both. It
/// matches wherever the rule does, and the linear engine runs it in one pass.
/// The rule reads the whole command from its first byte, so its search cannot
/// be repeated from candidates (#539), and about 16 KB without any lookup used
/// up its steps and left the command unverified.
const PID_LOOKUP_KILL_LINEAR_SUPERSET: &str = r#"(?s)(?:(?:pgrep|pidof)\s|lsof\b[^|;&\n]*?\s-[A-Za-z]*t|(?:\$\(|`)\s*ps\b|ps\b[^|;&\n]*\|[^\n]*?\bwhile\b).*?kill(?:\s+-[A-Za-z0-9]+|\s+-[sn]\s+\S+)*(?:\s+--)?\s+"?-?\\?\$"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packs::Severity;
    use crate::packs::test_helpers::*;

    #[test]
    fn pack_is_well_formed() {
        let pack = create_pack();
        validate_pack(&pack);
        assert_eq!(pack.id, "system.processes");
        for pattern in &pack.destructive_patterns {
            assert!(
                pattern.explanation.is_some(),
                "{:?} has no explanation",
                pattern.name
            );
            assert!(
                !pattern.suggestions.is_empty(),
                "{:?} has no suggestion",
                pattern.name
            );
        }
    }

    /// The two incidents the pack exists for, verbatim apart from the PIDs.
    #[test]
    fn the_incident_commands_are_denied() {
        let pack = create_pack();
        assert_blocks_with_pattern(&pack, "pkill -f 'sleep 90' -P 1", "pkill");
        assert_blocks_with_pattern(
            &pack,
            "kill_tree() { local p=$1; for c in $(pgrep -P $p); do kill_tree $c; done; \
             kill -TERM $p 2>/dev/null; }; for p in $(pgrep -f 'verify_loop[.]sh'); do \
             kill_tree $(ps -o ppid= -p $p | tr -d ' '); done; sleep 2",
            "pid-lookup-feeds-kill",
        );
    }

    /// #539: the linear superset matches wherever `pid-lookup-feeds-kill` does,
    /// so text it misses can skip a search that ran out of steps on long
    /// commands without any process lookup.
    #[test]
    fn pid_lookup_search_runs_only_where_the_linear_superset_matches_issue_539() {
        let pack = create_pack();
        let rule = pack
            .destructive_patterns
            .iter()
            .find(|p| p.name == Some("pid-lookup-feeds-kill"))
            .expect("the rule must exist");
        let superset =
            regex::Regex::new(PID_LOOKUP_KILL_LINEAR_SUPERSET).expect("superset compiles");

        let mut denied = Vec::new();
        for lookup in [
            "p=$(pgrep -f x)",
            "for p in $(/usr/bin/pgrep -P $q)",
            "p=`pidof x`",
            "p=$(lsof -nP -iTCP:80 -t)",
            "p=$(ps -o ppid= -p $q)",
            "p=$(ps aux | awk '{print $2}')",
            "ps ax | grep x | while read p",
        ] {
            for kill in [
                "kill $p",
                "kill -9 \"$p\"",
                "kill -s TERM -- \"-$p\"",
                "/bin/kill \\$p",
            ] {
                denied.push(format!("{lookup}; do {kill}; done"));
                denied.push(format!("{lookup}\n# then\n{kill}"));
            }
        }
        for command in &denied {
            assert!(superset.is_match(command), "superset must match: {command}");
            assert!(rule.regex.is_match(command), "rule must match: {command}");
        }
        // The superset ignores the lookarounds; the rule still decides.
        for probe in [
            "p=$(pgrep -f x); kill -0 $p",
            "my-pgrep x; kill $p",
            "p=$(pidof x); pkill $p",
            "p=$(ps -p 7 -o stat=); kill $p",
        ] {
            assert!(superset.is_match(probe), "{probe}");
            assert!(!rule.regex.is_match(probe), "{probe}");
        }

        let source = "print('ps aux', kill, \"$p\")\n".repeat(2_200);
        for command in [
            format!("python3 - <<'EOF'\n{source}EOF"),
            format!("{source}kill $p"),
            format!("pgrep -f x\n{source}"),
        ] {
            let scope = crate::packs::regex_engine::RegexEvaluationScope::enter();
            assert!(!rule.regex.is_match(&command));
            assert!(
                !scope.has_failed(),
                "{} bytes without a lookup-fed kill must not exhaust the search",
                command.len()
            );
        }
        // A real one in front of the same text is still found.
        assert!(
            rule.regex
                .is_match(&format!("kill $(pgrep x); p=$(pgrep x); kill $p\n{source}"))
        );
    }

    #[test]
    fn broadcast_targets_are_critical() {
        let pack = create_pack();
        for command in [
            "kill -TERM -1",
            "kill -9 -1",
            "kill -- -1",
            "kill -s KILL -1",
        ] {
            assert_blocks_with_severity(&pack, command, Severity::Critical);
        }
        assert_blocks_with_severity(&pack, "launchctl bootout gui/501", Severity::Critical);
    }

    /// #676: kill reads only its first `-N` word as the signal. A `-1` after
    /// the signal, after `--` or after a PID is a broadcast target, so the
    /// explanation's "after the signal or a PID" must hold for the rule too.
    #[test]
    fn a_later_minus_one_is_a_broadcast_target() {
        let pack = create_pack();
        for command in [
            "kill 12345 -1",
            "kill -9 12345 -1",
            "kill -TERM \"$PID\" -1",
            "kill -s HUP 12345 -1",
            "kill -- 12345 -1",
            "kill %1 -1",
            "kill -1 -1",
            "kill -1 12345 -1",
            "/bin/kill 12345 -1",
        ] {
            assert_no_safe_match(&pack, command);
            assert_blocks_with_pattern(&pack, command, "kill-every-process");
            assert_blocks_with_severity(&pack, command, Severity::Critical);
        }
        assert_blocks_with_pattern(
            &pack,
            "ssh build-1 'kill 12345 -1'",
            "ssh-remote-pattern-kill",
        );
        // A -1 that is not kill's own argument, and a process group whose ID
        // merely starts with 1, stay allowed.
        for command in [
            "kill 12345; ls -1",
            "kill 12345 && ls -1 /tmp",
            "kill 12345\nls -1",
            "kill 12345 -10",
            "kill -TERM -12345",
            "ssh build-1 'kill 12345; ls -1'",
        ] {
            assert_allows(&pack, command);
        }
    }

    /// Recorded-PID and process-group kills are what the explanations tell
    /// agents to do instead, so they must stay allowed.
    #[test]
    fn recorded_pid_and_group_kills_are_allowed() {
        let pack = create_pack();
        for command in [
            "kill 12345",
            "kill -TERM 12345",
            "kill -9 12345 12346",
            "kill -s TERM 12345",
            "kill -0 12345",
            "kill -l",
            "kill %1",
            "kill $!",
            "kill -TERM \"$PID\"",
            "kill -HUP 4242",
            "kill -TERM -12345",
            "kill -TERM -$PGID",
            "kill -9 -- -$pg",
        ] {
            assert_allows(&pack, command);
        }
        // #676: a leading -1 is the signal number (SIGHUP), not a target.
        for command in ["kill -1 12345", "kill -1 12345 12346"] {
            assert_safe_pattern_matches(&pack, command);
            assert_allows(&pack, command);
        }
        for command in [
            "kill \"$(cat /tmp/job.pid)\"",
            "kill -TERM $(cat \"$S/lane.pid\")",
            "kill $(< /tmp/job.pid)",
            "kill $(cat /var/run/job/gate.pid) 2>/dev/null",
            "kill $(cat /tmp/$$.pid)",
            "kill -9 $(cat \"${RUN_DIR}/w.pid\")",
        ] {
            assert_safe_pattern_matches(&pack, command);
            assert_allows(&pack, command);
        }
    }

    /// A pidfile read is exempt only on its own: a second, computed operand
    /// must not ride along on the exemption.
    #[test]
    fn the_pidfile_exemption_does_not_cover_extra_operands() {
        let pack = create_pack();
        for command in [
            "kill $(cat job.pid) $(pgrep -f other)",
            "kill $(cat job.pid; pgrep -f other)",
            "kill -9 $(pgrep -f foo)",
            // The path itself must not hide a substitution or a pipeline.
            "kill $(cat $(pgrep -f other))",
            "kill $(cat /tmp/$$(pgrep -f other))",
            "kill $(cat job.pid | head -1)",
            "kill `cat job.pid`",
        ] {
            assert_no_safe_match(&pack, command);
            assert!(pack.check(command).is_some(), "{command:?} must be denied");
        }
    }

    #[test]
    fn interpreter_broadcasts_are_denied_and_single_pids_allowed() {
        let pack = create_pack();
        for command in [
            "python3 -c 'import os; os.kill(-1, 9)'",
            "python3 -c 'import os; os.killpg(0, 15)'",
            "node -e 'process.kill(-1, \"SIGTERM\")'",
            "python3 -c 'import psutil; [p.kill() for p in psutil.process_iter() if \"x\" in p.name()]'",
        ] {
            assert_blocks_with_pattern(&pack, command, "interpreter-signals-everything");
        }
        for command in [
            "python3 -c 'import os; os.kill(12345, 15)'",
            "python3 -c 'import psutil; print(len(list(psutil.process_iter())))'",
            "grep -rn os.kill src/",
        ] {
            assert_allows(&pack, command);
        }
    }

    /// #686: ending a whole tmux server or session is denied, whatever socket
    /// or prefix spelling selects it.
    #[test]
    fn tmux_server_and_session_kills_are_denied_issue_686() {
        let pack = create_pack();
        for command in [
            "tmux kill-server",
            "tmux -L work kill-server",
            "tmux -S /tmp/tmux-test/sock kill-server",
            "tmux -f /dev/null -L private-123 kill-server",
            "tmux kill-ser",
            "tmux kill-serv",
            "tmux ls \\; kill-server",
            "tmux new -d -s x\\; kill-server",
            "tmux new -d -s x ';' kill-server",
            "tmux if-shell true kill-server",
            "tmux set-hook -g client-detached kill-server",
        ] {
            assert_blocks_with_pattern(&pack, command, "tmux-kill-server");
            assert_blocks_with_severity(&pack, command, Severity::Critical);
        }
        for command in [
            "tmux kill-session",
            "tmux kill-session -t agents",
            "tmux kill-session -a",
            "tmux kill-session -a -t mine",
            "tmux -L work kill-ses -t x",
            "tmux kill-sess -t x",
            "tmux has-session -t x \\; kill-session -t x",
        ] {
            assert_blocks_with_pattern(&pack, command, "tmux-kill-session");
        }
    }

    /// #686: ordinary tmux use, including closing a pane or window the agent
    /// created, stays allowed, as do other commands that only mention tmux.
    #[test]
    fn ordinary_tmux_use_is_allowed_issue_686() {
        let pack = create_pack();
        for command in [
            "tmux ls",
            "tmux list-sessions -F '#{session_name}'",
            "tmux has-session -t agents",
            "tmux new-session -d -s scratch",
            "tmux kill-pane -t %12",
            "tmux kill-window -t scratch:1",
            "tmux capture-pane -p -t %3",
            "tmux display-message -p '#{pane_id}'",
            "tmux send-keys -t %3 'echo done' Enter",
            "tmux list-keys | grep kill-server",
            "tmux ls; echo kill-server",
            "tmux kill-s",
            "tmux kill-serverless",
            "man tmux",
        ] {
            assert_allows(&pack, command);
        }
    }

    #[test]
    fn reading_process_state_is_allowed() {
        let pack = create_pack();
        for command in [
            "pgrep -fl verify_loop",
            "pgrep -f 'ab_driver[.]sh' | head",
            "pgrep -fl myjob; kill 12345",
            "kill 12345; sleep 1; pgrep -fl myjob",
            "ps -o pid,ppid,pgid,command -p 12345",
            "ps -o ppid= -p 4242",
            "timeout -k 10 600 cargo test",
            "launchctl bootout gui/501/com.example.agent",
            "launchctl kickstart -k gui/501/com.example.agent",
        ] {
            assert_allows(&pack, command);
        }
    }
}
