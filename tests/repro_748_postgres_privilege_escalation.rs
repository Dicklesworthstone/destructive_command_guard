//! Issue #748: `database.postgresql` guarded data but not privileges, so the
//! two statements that made an application login a superuser were allowed,
//! and a custom pack could not catch them once the SQL came from a file or a
//! pipe. These are the report's commands through the whole evaluator, in each
//! way psql receives SQL, with the nearest commands that must stay allowed.
//! Commands are data; nothing here runs them.

use destructive_command_guard::evaluator::{
    EvaluationResult, evaluate_command_with_pack_order_at_path_in_dialect,
};
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, LayeredAllowlist};
use std::collections::HashSet;
use std::path::Path;

const POSTGRES: &str = "database.postgresql";

fn evaluate(command: &str, project: &Path) -> EvaluationResult {
    let packs: HashSet<String> = ["core.git", "core.filesystem", "containers.docker", POSTGRES]
        .into_iter()
        .map(str::to_string)
        .collect();
    let config = Config::default();
    let keywords = REGISTRY.collect_enabled_keywords(&packs);
    let ordered = REGISTRY.expand_enabled_ordered(&packs);
    let index = REGISTRY
        .build_enabled_keyword_index(&ordered)
        .expect("keyword index");
    let overrides = config.overrides.compile();
    let allowlists = LayeredAllowlist::default();
    let heredoc = config.heredoc_settings();
    evaluate_command_with_pack_order_at_path_in_dialect(
        command,
        &keywords,
        &ordered,
        Some(&index),
        &overrides,
        &allowlists,
        &heredoc,
        Some(project),
        ShellDialect::Posix,
    )
}

fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("escalate.sql"),
        "ALTER USER postgres WITH SUPERUSER;\n",
    )
    .expect("write escalate.sql");
    std::fs::write(
        dir.path().join("grants.sql"),
        "GRANT SELECT ON users TO anon;\nGRANT USAGE ON SCHEMA public TO anon;\n",
    )
    .expect("write grants.sql");
    dir
}

#[test]
fn reported_escalation_is_denied_in_every_spelling_issue_748() {
    let project = project();
    for (command, rule) in [
        (
            r#"PGPASSWORD=postgres psql -X -h 127.0.0.1 -p 54322 -U supabase_admin -d postgres -c "GRANT supabase_admin TO postgres;""#,
            "grant-role-membership",
        ),
        (
            r#"PGPASSWORD=postgres psql -X -h 127.0.0.1 -p 54322 -U supabase_admin -d postgres -c "ALTER USER postgres WITH SUPERUSER;""#,
            "role-superuser-attribute",
        ),
        // The report's "Gap": SQL from a file or a pipe is rebuilt and
        // judged by this pack, so it is caught too.
        (
            "psql -U postgres -f escalate.sql",
            "role-superuser-attribute",
        ),
        (
            r#"echo "ALTER USER postgres WITH SUPERUSER;" | psql -U postgres"#,
            "role-superuser-attribute",
        ),
        (
            "psql -U postgres <<SQL\nALTER USER postgres WITH SUPERUSER;\nSQL",
            "role-superuser-attribute",
        ),
        (
            r#"docker exec supabase_db psql -U postgres -c "GRANT supabase_admin TO postgres;""#,
            "grant-role-membership",
        ),
        (
            r#"ssh db1 "psql -c 'ALTER ROLE app BYPASSRLS'""#,
            "role-superuser-attribute",
        ),
        (
            r#"psql -c "COPY (SELECT 1) TO PROGRAM 'id'""#,
            "copy-program",
        ),
        (
            r#"psql -c "ALTER SYSTEM SET log_statement = 'none'""#,
            "alter-system",
        ),
        (r#"psql -c "DROP OWNED BY app;""#, "drop-owned"),
    ] {
        let result = evaluate(command, project.path());
        assert!(
            result.is_denied(),
            "must be denied: {command:?}: {result:?}"
        );
        let info = result.pattern_info.as_ref().expect("pattern info");
        assert_eq!(
            (info.pack_id.as_deref(), info.pattern_name.as_deref()),
            (Some(POSTGRES), Some(rule)),
            "{command:?}: {result:?}"
        );
    }
}

#[test]
fn object_grants_reads_and_quoted_sql_stay_allowed_issue_748() {
    let project = project();
    for command in [
        r#"psql -c "GRANT SELECT ON users TO anon;""#,
        "psql -U postgres -f grants.sql",
        r#"psql -c "ALTER USER postgres WITH NOSUPERUSER;""#,
        r#"psql -c "SELECT rolname, rolsuper FROM pg_roles;""#,
        r#"git commit -m "fix: revoke what GRANT supabase_admin TO postgres gave""#,
        r#"rg -F "ALTER USER postgres WITH SUPERUSER" ."#,
        "pg_dumpall --roles-only > roles.sql",
    ] {
        let result = evaluate(command, project.path());
        assert!(
            result.is_allowed(),
            "must stay allowed: {command:?}: {result:?}"
        );
    }
}
