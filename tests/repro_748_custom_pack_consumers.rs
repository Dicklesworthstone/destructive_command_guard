//! Issue #748, option 2: a custom pack can say that it judges the input dcg
//! rebuilds for a program (`consumers: [psql]`). Its rule then denies the SQL
//! on the command line and also from `-f`, a redirect, a pipe or a heredoc,
//! with the client's built-in pack disabled. Without the field a pack judges
//! the command line only, as before.
//!
//! Runs the real binary: custom packs load once per process. Commands are
//! data; nothing here runs them.

#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Feature flags change through an admin console, never through SQL.
const OPTED_IN: &str = r"schema_version: 1
id: acme.flags
name: Feature flag changes
version: 1.0.0
keywords: [feature_flags]
consumers: [psql]
destructive_patterns:
  - name: flag-update
    pattern: (?i)\bupdate\s+feature_flags\b
    severity: critical
    description: Change feature flags in the admin console
";

const FLAG_UPDATE: &str = "UPDATE feature_flags SET enabled = false WHERE name = 'beta';";
const DENIED: (&str, &str) = ("deny", "acme.flags:flag-update");

fn pack_with(consumers: Option<&str>) -> String {
    match consumers {
        Some(list) => OPTED_IN.replace("consumers: [psql]", &format!("consumers: {list}")),
        None => OPTED_IN.replace("consumers: [psql]\n", ""),
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    config: PathBuf,
}

impl Fixture {
    fn new(pack: &str) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().to_path_buf();
        let pack_path = root.join("pack.yaml");
        fs::write(&pack_path, pack).expect("write pack");
        let config = root.join("config.toml");
        fs::write(
            &config,
            format!(
                "[packs]\ncustom_paths = [{}]\n",
                serde_json::to_string(&pack_path).expect("pack path")
            ),
        )
        .expect("write config");
        let cwd = root.join("cwd");
        fs::create_dir_all(&cwd).expect("cwd");
        fs::write(cwd.join("flags.sql"), format!("{FLAG_UPDATE}\n")).expect("flags.sql");
        fs::write(
            cwd.join("report.sql"),
            "SELECT name, enabled FROM feature_flags;\n",
        )
        .expect("report.sql");
        Self {
            _dir: dir,
            root,
            config,
        }
    }

    fn pack_path(&self) -> PathBuf {
        self.root.join("pack.yaml")
    }

    /// A user-level grant for `rule`, in both places a user allowlist is read.
    fn allow_rule(&self, rule: &str) {
        let allowlist =
            format!("[[allow]]\nrule = \"{rule}\"\nreason = \"reviewed flag change\"\n");
        for dir in ["xdg/dcg", ".config/dcg"] {
            let dir = self.root.join(dir);
            fs::create_dir_all(&dir).expect("allowlist directory");
            fs::write(dir.join("allowlist.toml"), &allowlist).expect("write allowlist");
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dcg"));
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.root)
            .env("XDG_CONFIG_HOME", self.root.join("xdg"))
            .env("DCG_CONFIG", &self.config)
            .env("DCG_ALLOWLIST_SYSTEM_PATH", "")
            .env("DCG_HISTORY_DISABLED", "1")
            .env("DCG_SELF_HEAL_HOOK", "0")
            .env(
                "DCG_PENDING_EXCEPTIONS_PATH",
                self.root.join("pending.jsonl"),
            )
            .current_dir(self.root.join("cwd"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = self.command().args(args).spawn().expect("spawn dcg");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(stdin.as_bytes())
            .expect("write stdin");
        child.wait_with_output().expect("dcg output")
    }

    /// `(decision, rule_id)` from `dcg test` for a POSIX command.
    fn classify(&self, command: &str) -> (String, String) {
        let output = self.run(
            &["test", "--stdin", "--dialect", "posix", "--format", "json"],
            command,
        );
        let json: serde_json::Value =
            serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
                panic!(
                    "dcg test JSON for {command:?}: {err}: {}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
            });
        (
            json["decision"].as_str().unwrap_or_default().to_string(),
            json["rule_id"].as_str().unwrap_or_default().to_string(),
        )
    }

    /// Whether the hook, the surface that enforces, denies `command`.
    fn hook_denies(&self, command: &str) -> bool {
        let payload = serde_json::json!({"tool_name": "Bash", "tool_input": {"command": command}})
            .to_string();
        let output = self.run(&["--agent", "claude-code"], &payload);
        String::from_utf8_lossy(&output.stdout).contains("\"permissionDecision\":\"deny\"")
    }

    fn validate(&self, path: &Path) -> Output {
        self.command()
            .args(["pack", "validate"])
            .arg(path)
            .output()
            .expect("dcg pack validate")
    }
}

/// Every row's `(decision, rule_id)`, compared in one pass so that a failing
/// run reports them all. `None` compares the decision only.
fn expect(fixture: &Fixture, rows: &[(&str, (&str, Option<&str>))]) {
    let mut failures = Vec::new();
    for (command, (decision, rule)) in rows {
        let got = fixture.classify(command);
        if got.0 != *decision || rule.is_some_and(|rule| got.1 != rule) {
            failures.push(format!(
                "{command:?} -> {got:?}, expected {decision} {rule:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn denied() -> (&'static str, Option<&'static str>) {
    (DENIED.0, Some(DENIED.1))
}

const ALLOWED: (&str, Option<&str>) = ("allow", None);

#[test]
fn an_opted_in_pack_denies_its_sql_however_psql_receives_it_issue_748() {
    let fixture = Fixture::new(OPTED_IN);
    let command_line = format!("psql -c \"{FLAG_UPDATE}\"");
    let heredoc = format!("psql <<'SQL'\n{FLAG_UPDATE}\nSQL");
    expect(
        &fixture,
        &[
            (command_line.as_str(), denied()),
            ("psql -f flags.sql", denied()),
            ("psql -U app -d app -f flags.sql", denied()),
            ("psql < flags.sql", denied()),
            ("cat flags.sql | psql", denied()),
            ("cat flags.sql | psql -U app", denied()),
            (heredoc.as_str(), denied()),
        ],
    );
    assert!(fixture.hook_denies("psql -f flags.sql"));
    assert!(fixture.hook_denies("cat flags.sql | psql"));
}

#[test]
fn an_opted_in_pack_leaves_other_input_and_other_programs_alone_issue_748() {
    let fixture = Fixture::new(OPTED_IN);
    expect(
        &fixture,
        &[
            ("psql -f report.sql", ALLOWED),
            ("cat report.sql | psql", ALLOWED),
            // No program that the pack names reads the file.
            ("cat flags.sql", ALLOWED),
            ("wc -l flags.sql", ALLOWED),
            ("mysql < flags.sql", ALLOWED),
            ("cat flags.sql | sqlite3 app.db", ALLOWED),
        ],
    );
    assert!(!fixture.hook_denies("psql -f report.sql"));
}

#[test]
fn a_consumer_stands_for_its_family_issue_748() {
    let fixture = Fixture::new(&pack_with(Some("[mysql]")));
    expect(
        &fixture,
        &[
            ("mysql < flags.sql", denied()),
            ("mariadb < flags.sql", denied()),
            ("cat flags.sql | mariadb app", denied()),
            ("psql -f flags.sql", ALLOWED),
        ],
    );
}

#[test]
fn without_the_field_a_pack_judges_the_command_line_only_issue_748() {
    let fixture = Fixture::new(&pack_with(None));
    let command_line = format!("psql -c \"{FLAG_UPDATE}\"");
    expect(
        &fixture,
        &[
            (command_line.as_str(), denied()),
            ("psql -f flags.sql", ALLOWED),
            ("psql < flags.sql", ALLOWED),
            ("cat flags.sql | psql", ALLOWED),
        ],
    );
}

#[test]
fn an_allowlisted_rule_covers_the_rebuilt_input_issue_748() {
    let fixture = Fixture::new(OPTED_IN);
    fixture.allow_rule(DENIED.1);
    let command_line = format!("psql -c \"{FLAG_UPDATE}\"");
    expect(
        &fixture,
        &[
            (command_line.as_str(), ALLOWED),
            ("psql -f flags.sql", ALLOWED),
            ("psql < flags.sql", ALLOWED),
            ("cat flags.sql | psql", ALLOWED),
            // The grant covers that rule only: input dcg cannot read is still
            // refused, under the pack's own unverified-input rule.
            (
                "psql -f \"$FILE\"",
                ("deny", Some("acme.flags:stdin-unverified")),
            ),
            (
                "psql -f missing.sql",
                ("deny", Some("acme.flags:stdin-unverified")),
            ),
        ],
    );
}

#[test]
fn pack_validate_checks_consumer_names_issue_748() {
    let fixture = Fixture::new(OPTED_IN);
    let accepted = fixture.validate(&fixture.pack_path());
    assert!(
        accepted.status.success(),
        "the opted-in pack must validate: {}{}",
        String::from_utf8_lossy(&accepted.stdout),
        String::from_utf8_lossy(&accepted.stderr)
    );

    for list in ["[psqll]", "[psql, pg_dump]"] {
        let fixture = Fixture::new(&pack_with(Some(list)));
        let refused = fixture.validate(&fixture.pack_path());
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&refused.stdout),
            String::from_utf8_lossy(&refused.stderr)
        );
        assert!(!refused.status.success(), "{list} must be refused: {text}");
        assert!(
            text.contains("Unknown consumer"),
            "{list}: the refusal must name the field: {text}"
        );
    }
}

#[test]
fn a_safe_pattern_does_not_exempt_the_rebuilt_input_issue_748() {
    // The safe pattern matches every psql command line; the SQL psql reads is
    // still judged by the pack's destructive patterns.
    let pack = format!("{OPTED_IN}safe_patterns:\n  - name: any-psql\n    pattern: \\bpsql\\b\n");
    let fixture = Fixture::new(&pack);
    expect(
        &fixture,
        &[
            ("psql -f flags.sql", denied()),
            ("cat flags.sql | psql", denied()),
            ("psql -f report.sql", ALLOWED),
        ],
    );
}

#[test]
fn a_pack_with_an_unknown_consumer_is_not_loaded_issue_748() {
    // dcg refuses the pack as it refuses any invalid pack, so not even its
    // command-line rule applies. The same pack with a known name denies it.
    let command_line = format!("psql -c \"{FLAG_UPDATE}\"");
    let refused = Fixture::new(&pack_with(Some("[psqll]")));
    expect(&refused, &[(command_line.as_str(), ALLOWED)]);
    let loaded = Fixture::new(OPTED_IN);
    expect(&loaded, &[(command_line.as_str(), denied())]);
}
