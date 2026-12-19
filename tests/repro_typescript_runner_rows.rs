//! The TypeScript runner rows found while building the site's live demos,
//! exactly as reported against 0.18.1 (all were allowed then): a program run
//! by tsx, ts-node or Deno gets the embedded-program rules, as `bun -e` and
//! `node -e` already did. Commands are data only; nothing is run.

use destructive_command_guard::evaluator::evaluate_command_with_pack_order_at_path_in_dialect;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::REGISTRY;
use destructive_command_guard::{Config, LayeredAllowlist};

/// (denied, rule) under the default pack set, read as the Bash hook reads it.
fn verdict(cmd: &str, dialect: ShellDialect) -> (bool, Option<String>) {
    let config = Config::default();
    let enabled_packs = config.enabled_pack_ids();
    let enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let keyword_index = REGISTRY
        .build_enabled_keyword_index(&ordered_packs)
        .expect("keyword index should build for enabled pack set");
    let compiled_overrides = config.overrides.compile();
    let allowlists = LayeredAllowlist::default();
    let heredoc_settings = config.heredoc_settings();
    let result = evaluate_command_with_pack_order_at_path_in_dialect(
        cmd,
        &enabled_keywords,
        &ordered_packs,
        Some(&keyword_index),
        &compiled_overrides,
        &allowlists,
        &heredoc_settings,
        None,
        dialect,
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

const RMSYNC_ROOT: &str =
    r#"import { rmSync } from "node:fs"; rmSync("/", { recursive: true, force: true });"#;
const RMSYNC_PROJECT: &str = r#"import { rmSync } from "node:fs"; rmSync("/Users/me/app", { recursive: true, force: true });"#;

#[test]
fn typescript_runner_programs_are_judged_like_bun_and_node() {
    let rows = [
        format!("npx tsx - <<'TS'\n{RMSYNC_ROOT}\nTS"),
        format!("ts-node <<'TS'\n{RMSYNC_PROJECT}\nTS"),
        r#"deno eval 'await Deno.remove("/Users/me/app", { recursive: true })'"#.to_string(),
        "deno run - <<'TS'\nawait Deno.remove(\"/Users/me/app\", { recursive: true });\nTS"
            .to_string(),
        r#"npx tsx -e 'import { execSync } from "node:child_process"; execSync("git reset --hard")'"#
            .to_string(),
        // The reference rows: the same programs under runners that were
        // already judged.
        format!("bun -e '{RMSYNC_PROJECT}'"),
        r#"npx ts-node -e 'require("fs").rmSync("/Users/me/app", { recursive: true })'"#.to_string(),
    ];
    for dialect in [ShellDialect::Posix, ShellDialect::Unknown] {
        for cmd in &rows {
            let (denied, rule) = verdict(cmd, dialect);
            assert!(denied, "{dialect:?} must deny {cmd:?} (rule {rule:?})");
        }
    }
}

#[test]
fn typescript_runner_programs_that_delete_nothing_stay_allowed() {
    let rows = [
        "npx tsx - <<'TS'\nconst n: number = 1; console.log(n);\nTS",
        "ts-node <<'TS'\nconsole.log(\"/Users/me/app\");\nTS",
        r"deno eval 'console.log(Deno.version)'",
        "deno run - <<'TS'\nawait Deno.remove(\"/tmp/scratch/x\", { recursive: true });\nTS",
        r#"npx tsx -e 'import { execSync } from "node:child_process"; execSync("git status")'"#,
    ];
    for dialect in [ShellDialect::Posix, ShellDialect::Unknown] {
        for cmd in rows {
            let (denied, rule) = verdict(cmd, dialect);
            assert!(!denied, "{dialect:?} must allow {cmd:?} (rule {rule:?})");
        }
    }
}
