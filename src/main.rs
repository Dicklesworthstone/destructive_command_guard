#![forbid(unsafe_code)]
//! Destructive Command Guard (dcg) for Claude Code.
//!
//! Blocks destructive commands that can lose uncommitted work or delete files.
//! This hook runs before Bash commands execute and can deny dangerous operations.
//!
//! Exit behavior:
//!   - Exit 0 with JSON {"hookSpecificOutput": {"permissionDecision": "deny", ...}} = block
//!   - Exit 0 with no output = allow
//!
//! # Performance
//!
//! This hook is invoked for every Bash command, so latency is critical:
//! - Quick rejection filter skips regex for 99%+ of commands
//! - Lazy-initialized static patterns compiled once
//! - `Cow<str>` avoids allocation when no path normalization needed
//! - `memchr` SIMD-accelerated substring search for quick rejection
//! - Inlined hot paths for better codegen

use clap::Parser;
use colored::Colorize;
use destructive_command_guard::agent::{Agent, DetectionMethod, detect_agent_with_details};
use destructive_command_guard::allowlist::LayeredAllowlist;
use destructive_command_guard::cli::{self, Cli};
// Exit codes are used by cli.rs for robot mode; main.rs uses them for hook mode errors
use destructive_command_guard::config::{CompiledOverrides, Config, HeredocSettings};
#[cfg(test)]
use destructive_command_guard::evaluator::evaluate_command_with_pack_order_deadline_at_path;
use destructive_command_guard::evaluator::{
    AllowOnceCwdScope, EvaluationDecision, EvaluationResult,
    evaluate_command_with_pack_order_deadline_at_path_in_dialect,
};
#[allow(unused_imports)]
use destructive_command_guard::exit_codes::{
    EXIT_BROKEN_PIPE, EXIT_DENIED, EXIT_PARSE_ERROR, EXIT_REASONIX_WARNING, EXIT_SUCCESS,
};
use destructive_command_guard::history::{
    CommandEntry, HistoryWriter, Outcome as HistoryOutcome, ResolvedHistoryPath,
};
use destructive_command_guard::hook;
use destructive_command_guard::load_default_allowlists;
use destructive_command_guard::normalize::ShellDialect;
#[cfg(test)]
use destructive_command_guard::normalize::normalize_command;
use destructive_command_guard::packs::load_external_packs;
#[cfg(test)]
use destructive_command_guard::packs::pack_aware_quick_reject;
use destructive_command_guard::packs::{DecisionMode, EnabledKeywordIndex, REGISTRY};
use destructive_command_guard::pending_exceptions::{
    MaintenanceRecheck, PendingExceptionStore, PersistBudget, log_maintenance,
};
use destructive_command_guard::perf::{
    self, Deadline, HOOK_EVALUATION_BUDGET, HookProfile, ProfilePhase, phase,
};
use destructive_command_guard::update::{GIT_DESCRIBE, GIT_SHA};
use destructive_command_guard::{emit_stderr, emit_stdout};
// Import HookInput for parsing stdin JSON in hook mode
#[cfg(test)]
use destructive_command_guard::hook::HookInput;
#[cfg(test)]
use std::borrow::Cow;
use std::collections::HashSet;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// Build metadata from vergen (set by build.rs)
const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");
const BUILD_TIMESTAMP: Option<&str> = option_env!("VERGEN_BUILD_TIMESTAMP");
const RUSTC_SEMVER: Option<&str> = option_env!("VERGEN_RUSTC_SEMVER");
const RUSTC_COMMIT_HASH: Option<&str> = option_env!("VERGEN_RUSTC_COMMIT_HASH");
const RUSTC_COMMIT_DATE: Option<&str> = option_env!("VERGEN_RUSTC_COMMIT_DATE");
const RUSTC_HOST_TRIPLE: Option<&str> = option_env!("VERGEN_RUSTC_HOST_TRIPLE");
const CARGO_TARGET: Option<&str> = option_env!("VERGEN_CARGO_TARGET_TRIPLE");

// NOTE: HookInput, ToolInput, HookOutput, HookSpecificOutput types are now defined
// in the hook module. Use hook::HookInput, hook::read_hook_input(), etc.

/// Configure colored output based on TTY detection.
///
/// Disables colors if stderr is not a terminal (e.g., piped to a file).
fn configure_colors() {
    let color_disabled = std::env::var_os("NO_COLOR").is_some()
        || destructive_command_guard::output::env_flag_enabled("DCG_NO_COLOR")
        || !io::stderr().is_terminal();

    if color_disabled {
        colored::control::set_override(false);
        return;
    }

    // Color is enabled on a real terminal — enable Windows VT processing.
    enable_windows_ansi();
}

/// Enable Windows virtual-terminal processing so the hand-rolled ANSI escapes
/// used across the codebase (output/denial.rs, update.rs, trace.rs, …) render as
/// colors instead of a literal `<-[33m` on legacy conhost. `colored`'s helper
/// targets the STDOUT handle (covers `dcg explain`, `dcg packs`, `dcg update
/// --list-backups`, …). Idempotent; a no-op off-Windows.
///
/// The blocked-command panel is written to STDERR. Modern Windows consoles
/// (Windows Terminal, PowerShell 7, Win10 1607+) enable VT for stderr
/// automatically; enabling it on the stderr handle on *legacy* conhost would
/// require an unsafe `SetConsoleMode`, which this crate forbids
/// (`#![forbid(unsafe_code)]`). That legacy-conhost stderr path is validated on
/// a real Windows box in win-validate-color (.7.4).
#[inline]
fn enable_windows_ansi() {
    #[cfg(windows)]
    {
        let _ = colored::control::set_virtual_terminal(true);
    }
}

/// The one history database every writer and reader agrees on
/// (`DCG_HISTORY_DB` > `[history] database_path` > legacy > state dir).
fn history_db_path(config: &destructive_command_guard::config::HistoryConfig) -> PathBuf {
    ResolvedHistoryPath::resolve(config).path
}

fn create_history_writer(
    config: &destructive_command_guard::config::HistoryConfig,
) -> HistoryWriter {
    let _phase = phase(ProfilePhase::HistoryInit);
    HistoryWriter::new(Some(history_db_path(config)), config)
}

fn record_history(writer: &HistoryWriter, entry: CommandEntry) {
    let _phase = phase(ProfilePhase::HistoryRecord);
    writer.log(entry);
}

fn drop_history_writer(writer: Option<HistoryWriter>) {
    if let Some(writer) = writer {
        let _phase = phase(ProfilePhase::HistoryFlush);
        drop(writer);
    }
}

fn build_history_entry(
    agent_type: &str,
    command: &str,
    working_dir: &str,
    outcome: HistoryOutcome,
    eval_duration: Duration,
    pack_id: Option<&str>,
    pattern_name: Option<&str>,
    allowlist_layer: Option<&str>,
) -> CommandEntry {
    let _phase = phase(ProfilePhase::HistoryRecord);
    let eval_duration_us = u64::try_from(eval_duration.as_micros()).unwrap_or(u64::MAX);

    CommandEntry {
        agent_type: agent_type.to_string(),
        working_dir: working_dir.to_string(),
        command: command.to_string(),
        outcome,
        pack_id: pack_id.map(str::to_string),
        pattern_name: pattern_name.map(str::to_string),
        eval_duration_us,
        allowlist_layer: allowlist_layer.map(str::to_string),
        ..Default::default()
    }
}

fn history_agent_type_for_protocol(protocol: hook::HookProtocol, detected_agent: &Agent) -> &str {
    match protocol {
        hook::HookProtocol::Codex if *detected_agent == Agent::Muse => detected_agent.config_key(),
        hook::HookProtocol::Codex => Agent::CodexCli.config_key(),
        hook::HookProtocol::Gemini => Agent::GeminiCli.config_key(),
        hook::HookProtocol::Copilot => Agent::CopilotCli.config_key(),
        hook::HookProtocol::Hermes => Agent::Hermes.config_key(),
        hook::HookProtocol::Grok => Agent::Grok.config_key(),
        hook::HookProtocol::Antigravity => Agent::Antigravity.config_key(),
        hook::HookProtocol::Crush => Agent::Crush.config_key(),
        hook::HookProtocol::Reasonix => Agent::Reasonix.config_key(),
        hook::HookProtocol::ClaudeCompatible => detected_agent.config_key(),
    }
}

/// The agent whose `[agents.<key>]` profile, history label and self-heal
/// target apply to a request answered in `protocol`.
///
/// The wire protocol normally names the host, whatever the environment
/// suggests. Muse Code (#572) is the exception: it sends Codex's payload shape
/// (a `turn_id`) and reads Codex's minimal answer, so the protocol alone said
/// "Codex" and an `[agents.muse]` profile never applied. Muse runs hooks in a
/// cleared environment, so the identity comes only from the installer-written
/// `--agent muse`; it is never inferred from the payload, so a payload cannot
/// claim to be Muse.
fn effective_agent_for_hook_protocol(
    protocol: hook::HookProtocol,
    detected_agent: &Agent,
) -> Agent {
    match protocol {
        hook::HookProtocol::Codex if *detected_agent == Agent::Muse => Agent::Muse,
        hook::HookProtocol::Codex => Agent::CodexCli,
        hook::HookProtocol::Gemini => Agent::GeminiCli,
        hook::HookProtocol::Copilot => Agent::CopilotCli,
        hook::HookProtocol::Hermes => Agent::Hermes,
        hook::HookProtocol::Grok => Agent::Grok,
        hook::HookProtocol::Antigravity => Agent::Antigravity,
        hook::HookProtocol::Crush => Agent::Crush,
        hook::HookProtocol::Reasonix => Agent::Reasonix,
        hook::HookProtocol::ClaudeCompatible => detected_agent.clone(),
    }
}

/// The protocol dcg answers in once the payload has named its own.
///
/// Muse Code reads only `hookSpecificOutput.permissionDecision` and rejects
/// shapes it does not know (a bare `allow`, a legacy `decision`), so it is
/// answered in the minimal Codex shape it is known to enforce, including for a
/// payload that happens to lack `turn_id` and would otherwise get Claude's
/// extended document. Every other host keeps the protocol its payload selects.
fn host_hook_protocol(protocol: hook::HookProtocol, detected_agent: &Agent) -> hook::HookProtocol {
    if *detected_agent == Agent::Muse && protocol == hook::HookProtocol::ClaudeCompatible {
        hook::HookProtocol::Codex
    } else {
        protocol
    }
}

/// Hosts whose behavior when a hook cannot answer is undocumented, so dcg
/// blocks every request it cannot read instead of failing open (#572). Muse
/// Code documents an `onFailure` fallback for a hook that exits non-zero,
/// times out or prints invalid output, but not what happens without one; an
/// unreadable payload therefore blocks here rather than relying on it.
fn host_requires_fail_closed(detected_agent: &Agent) -> bool {
    *detected_agent == Agent::Muse
}

/// Maximum time the deny path may wait for the pending-exceptions store lock
/// before emitting its denial without an allow-once code (issue #291).
///
/// Wide enough that a short burst of concurrent hook denials (each holding
/// the lock for a scan + append + fsync) still gets codes, while a wedged or
/// long-held lock degrades to a code-less denial well inside the 1000ms
/// evaluation budget instead of stalling the protocol response indefinitely.
const ALLOW_ONCE_LOCK_WAIT: Duration = Duration::from_millis(150);

/// Minimum remaining deadline budget required before the deny path lets the
/// pending-exceptions store run maintenance (full scan + prune/archive
/// rewrite) while recording a block (issue #291).
const ALLOW_ONCE_MAINTENANCE_MIN_BUDGET: Duration = Duration::from_millis(250);

/// Minimum remaining deadline budget required before hook mode runs the
/// settings.json self-heal check (issue #293).
///
/// Sized just above the self-heal advisory lock's own bounded wait (5 attempts
/// × 10ms) plus the read/parse/rename it guards, so a deliberately tight
/// `general.hook_timeout_ms` spends its budget on evaluation rather than on
/// housekeeping. Self-heal is idempotent and reruns on the next invocation.
const SELF_HEAL_MIN_BUDGET: Duration = Duration::from_millis(60);

const INDETERMINATE_HISTORY_PACK: &str = "dcg.internal";
const INDETERMINATE_HISTORY_PATTERN: &str = "evaluation-deadline";

/// The indeterminate reason published when a command exceeds
/// `general.max_command_bytes`.
///
/// Shared by the pre-writer primary-command refusal and the per-entry batch
/// refusal so the two sites cannot drift: both must emit identical bytes.
fn format_oversized_command_reason(command_len: usize, max_command_bytes: usize) -> String {
    format!(
        "Command is {command_len} bytes and exceeds limit {max_command_bytes} bytes; \
         DCG did not evaluate it. Reduce the command size or raise \
         general.max_command_bytes after review."
    )
}

/// What incomplete evaluation reports beyond its stage (#571, #643): the
/// exhausted budget and bounded rule provenance, the wall time spent, and the
/// CPU time the process actually got.
/// Wall time close to the budget with little CPU means the host did not
/// schedule dcg; CPU close to the wall time means the input was slow.
#[derive(Debug, Clone, Copy)]
struct IndeterminateDetail {
    exhaustion: perf::BudgetExhaustion,
    elapsed: Duration,
    cpu: Option<Duration>,
}

impl IndeterminateDetail {
    fn now(exhaustion: perf::BudgetExhaustion, deadline: &Deadline) -> Self {
        Self {
            exhaustion,
            elapsed: deadline.elapsed(),
            cpu: perf::process_cpu_time(),
        }
    }
}

/// Use the selected evaluation's provenance, not a prior diagnostic or policy
/// probe on this thread. Keep deadline evidence independently of regex failure.
fn take_evaluation_exhaustion(
    failure: Option<perf::RegexFailure>,
    stage: Option<&'static str>,
) -> perf::BudgetExhaustion {
    let mut exhaustion = perf::take_budget_exhaustion();
    if let Some(failure) = failure {
        let phase = match failure.operation {
            perf::RegexOperation::Compile => ProfilePhase::RegexCompile,
            _ => ProfilePhase::RegexMatch,
        };
        exhaustion.incomplete = Some((failure.operation.as_str(), Some(phase)));
    } else {
        exhaustion.incomplete = stage.map(|stage| {
            let phase = exhaustion
                .incomplete
                .filter(|(observed, _)| *observed == stage)
                .and_then(|(_, phase)| phase);
            (stage, phase)
        });
    }
    exhaustion.regex_failure = failure;
    exhaustion
}

fn format_indeterminate_reason(
    stage: &str,
    budget: Duration,
    detail: &IndeterminateDetail,
) -> String {
    use std::fmt::Write as _;
    let mut context = format!("stage: {stage}");
    let exhaustion = detail.exhaustion;
    // A bounded step that gave up while hook budget remained is the cause;
    // otherwise name where the deadline itself was noticed.
    let incomplete = exhaustion
        .incomplete
        .filter(|_| detail.elapsed < budget || exhaustion.deadline.is_none());
    if let Some((step, step_phase)) = incomplete {
        if let Some(step_phase) = step_phase {
            let _ = write!(context, ", phase: {}", perf::phase_name(step_phase));
        }
        let _ = write!(context, ", incomplete: {step}");
    } else if let Some(Some(deadline_phase)) = exhaustion.deadline {
        let _ = write!(context, ", phase: {}", perf::phase_name(deadline_phase));
    }
    let _ = write!(context, "; elapsed {}ms", detail.elapsed.as_millis());
    if let Some(cpu) = detail.cpu {
        let _ = write!(context, ", process CPU {}ms", cpu.as_millis());
    }
    // The hook deadline did not run out: an analysis step (a regex work
    // limit, an unterminated heredoc a proof needs, a step's own clock) gave
    // up first, so the deadline is not blamed (bd-indeterminate-reason-
    // wording-jcpy). Some steps' clocks do grow with the remaining hook
    // budget (dynamic-source analysis) or follow `[heredoc] timeout_ms`, so
    // the message names no setting rather than one that may not help.
    if (detail.elapsed < budget || exhaustion.deadline.is_none())
        && let Some(failure) = exhaustion.regex_failure
    {
        return format!(
            "DCG could not finish analyzing this command ({context}): {failure}; \
             the command was not verified. Review the affected rule and review the \
             command manually."
        );
    }
    if incomplete.is_some() || (detail.elapsed < budget && exhaustion.deadline.is_none()) {
        return format!(
            "DCG could not finish analyzing this command ({context}): an analysis step \
             stopped before reaching a verdict, so the command was not verified. \
             Review manually."
        );
    }
    if let Some(failure) = exhaustion.regex_failure {
        return format!(
            "DCG could not complete safety evaluation within {}ms ({context}); \
             command was not verified. Regex analysis also stopped: {failure}. \
             Review the affected rule and command manually.",
            budget.as_millis()
        );
    }
    format!(
        "DCG could not complete safety evaluation within {}ms ({context}); \
         command was not verified. Review manually or increase hook_timeout_ms.",
        budget.as_millis()
    )
}

/// Exit status for a blocking verdict (deny, ask, or indeterminate) after
/// its publication attempt.
///
/// `Ok` means the JSON reached stdout and the protocol's exit-0 contract
/// applies. `Err` means the host stopped reading before the verdict was
/// written — with `SIGPIPE` ignored that is an `EPIPE` on the write — and
/// exit 0 with nothing on stdout reads as "proceed" on every host, so the
/// protocol's blocking exit status has to carry the verdict instead
/// (`HookProtocol::undeliverable_block_exit_code`). The stderr line is
/// best-effort: Claude Code feeds it back to the model on exit 2, and a host
/// that closed stderr too simply gets the status.
fn blocking_verdict_exit_code(protocol: hook::HookProtocol, delivery: io::Result<()>) -> i32 {
    match delivery {
        // Reasonix reads only the exit status (#358): exit 0 would let the
        // command run whatever was written.
        Ok(()) if protocol.blocks_by_exit_status() => protocol.undeliverable_block_exit_code(),
        Ok(()) => EXIT_SUCCESS,
        Err(error) => {
            let exit_code = protocol.undeliverable_block_exit_code();
            emit_stderr!(
                "[dcg] BLOCKED: the verdict could not be written to stdout ({error}); exiting {exit_code} so the host fails closed."
            );
            exit_code
        }
    }
}

/// The protocol for a verdict published WITHOUT a parsed payload: a
/// fail-closed parse failure, or a proven deny salvaged from an oversized or
/// non-UTF-8 payload.
///
/// Normally that is the env/process-detected agent's protocol
/// ([`hook_protocol_for_agent`]). When no agent was identified, that falls
/// back to the Claude shape, which answers with exit 0, and a host that reads
/// only the exit status takes exit 0 as a pass. That is the ordinary case for
/// Reasonix (#358): it sets no env marker, and process-ancestry detection is
/// Unix-only. Antigravity also needs its native JSON response when its env
/// marker is absent. So when the agent is unknown, the envelope markers still
/// readable in the raw `prefix` decide instead
/// ([`hook::protocol_from_truncated_json`]). They never override an
/// identified agent: a planted marker must not be able to switch, say,
/// Codex's JSON deny into an exit status Codex treats as a pass.
fn payloadless_hook_protocol(detected_agent: &Agent, prefix: Option<&str>) -> hook::HookProtocol {
    if !detected_agent.is_known() {
        if let Some(protocol) = prefix.and_then(hook::protocol_from_truncated_json) {
            return protocol;
        }
    }
    hook_protocol_for_agent(detected_agent)
}

/// Leave hook mode with `exit_code`.
///
/// Exit 0 is the ordinary return from `main`. A non-zero status goes through
/// `process::exit`, which skips `Drop`, so callers must have dropped (and
/// thereby flushed) the history writer first.
fn finish_hook_mode(exit_code: i32) {
    perf::finish_hook_profile();
    if exit_code != EXIT_SUCCESS {
        std::process::exit(exit_code);
    }
}

/// Publish one conservative protocol decision for every deadline exit path
/// and return the process exit status (see `blocking_verdict_exit_code`).
///
/// Deadline exhaustion is not an allow: Claude/Copilot can ask the operator,
/// while protocols without an `ask` decision receive their documented block
/// response. The protocol response is flushed before best-effort history is
/// queued, and the history worker is detached before return: once the
/// evaluation budget is exhausted, no audit sink may delay hook-process exit.
/// History records deadline decisions as denied because no supported protocol
/// lets the command execute without a subsequent human approval.
fn handle_indeterminate_evaluation(
    protocol: hook::HookProtocol,
    history_writer: Option<&mut HistoryWriter>,
    history_agent_type: &str,
    command: &str,
    working_dir: &str,
    stage: &str,
    exhaustion: perf::BudgetExhaustion,
    deadline: &Deadline,
    deny_unverified: bool,
) -> i32 {
    let detail = IndeterminateDetail::now(exhaustion, deadline);
    let elapsed = detail.elapsed;
    let budget = deadline.max_duration();

    let reason = format_indeterminate_reason(stage, budget, &detail);
    let delivery = hook::output_indeterminate_for_protocol(protocol, &reason, deny_unverified);

    if let Some(writer) = history_writer {
        let entry = build_history_entry(
            history_agent_type,
            command,
            working_dir,
            HistoryOutcome::Deny,
            elapsed,
            Some(INDETERMINATE_HISTORY_PACK),
            Some(INDETERMINATE_HISTORY_PATTERN),
            None,
        );
        record_history(writer, entry);
        writer.detach_worker_on_drop();
    }
    blocking_verdict_exit_code(protocol, delivery)
}

/// Handle hook input that could not be parsed (issue #160).
///
/// Records an audit-trail entry to history — so operators can see malformed
/// inputs even though dcg fails open by default — and, when fail-closed mode is
/// enabled (`DCG_FAIL_CLOSED` / `general.fail_closed`) AND the failure is a JSON
/// parse error, emits a Claude-compatible deny so the agent blocks the command
/// instead of silently allowing it. Transient IO errors keep the historic
/// fail-open behavior even under fail-closed, since they are not attacker-
/// controlled malformed payloads.
/// Map an env/process-detected [`Agent`] to its hook wire protocol.
///
/// Used when dcg must emit a denial WITHOUT a parsed payload (a fail-closed
/// parse failure, issue #160): protocol detection normally reads the payload,
/// which is exactly what failed here, so fall back to the detected agent so the
/// deny matches what that agent actually understands (for example, Codex gets
/// its minimal `hookSpecificOutput` JSON rather than Claude's extended fields).
fn hook_protocol_for_agent(agent: &Agent) -> hook::HookProtocol {
    match agent {
        Agent::CodexCli => hook::HookProtocol::Codex,
        Agent::GeminiCli => hook::HookProtocol::Gemini,
        Agent::CopilotCli => hook::HookProtocol::Copilot,
        Agent::Hermes => hook::HookProtocol::Hermes,
        Agent::Grok => hook::HookProtocol::Grok,
        Agent::Antigravity => hook::HookProtocol::Antigravity,
        Agent::Crush => hook::HookProtocol::Crush,
        // Reasonix reads only the exit status: the Claude-shaped fallback
        // below would exit 0 and let the command run.
        Agent::Reasonix => hook::HookProtocol::Reasonix,
        // Muse Code enforces the minimal Codex deny (#572).
        Agent::Muse => hook::HookProtocol::Codex,
        _ => hook::HookProtocol::ClaudeCompatible,
    }
}

fn handle_unparseable_hook_input(
    config: &Config,
    detected_agent: &Agent,
    read_err: &hook::HookReadError,
    max_input_bytes: usize,
) -> i32 {
    // Block when fail-closed AND the failure is an attacker-influenceable
    // payload problem: a JSON parse error OR an oversized input (padding a
    // command past the size limit must not skip evaluation under fail-closed —
    // issue #160). Transient IO read errors always fail open; they are not
    // malformed payloads.
    let blockable = matches!(
        read_err,
        hook::HookReadError::Json { .. }
            | hook::HookReadError::InputTooLarge { .. }
            | hook::HookReadError::InvalidUtf8 { .. }
    );
    // A host that does not document what it does when a hook cannot answer
    // gets a block for every request dcg could not read, transient IO
    // included: the command was not verified either way (#572).
    let host_fail_closed = host_requires_fail_closed(detected_agent);
    let block = (blockable && config.is_fail_closed()) || host_fail_closed;

    // Audit trail: record the event to history (best-effort, never fatal).
    if config.history.enabled {
        let working_dir = std::env::current_dir().ok().map_or_else(
            || "<unknown>".to_string(),
            |p| p.to_string_lossy().to_string(),
        );
        let outcome = if block {
            HistoryOutcome::Deny
        } else {
            HistoryOutcome::Allow
        };
        let mut writer = create_history_writer(&config.history);
        writer.limit_drop_wait_to(HOOK_EVALUATION_BUDGET);
        let entry = build_history_entry(
            detected_agent.config_key(),
            "<unparseable hook input>",
            &working_dir,
            outcome,
            Duration::ZERO,
            None,
            None,
            Some("parse-error"),
        );
        record_history(&writer, entry);
        // Flush synchronously because this parse-error path returns
        // immediately after publishing its fail-open/fail-closed decision.
        {
            let _phase = phase(ProfilePhase::HistoryFlush);
            writer.flush_sync();
        }
        drop_history_writer(Some(writer));
    }

    if !block {
        // Fail-open (default), but never silently: a hook whose input it cannot
        // read is providing no protection at all, and the operator has to be
        // able to see that from the terminal. The audit row above needs
        // `[history] enabled = true`, so with history off a silent exit left no
        // trace anywhere — dcg looked installed and working while allowing
        // every command (issue #410). Both arms therefore warn unconditionally,
        // matching what README's bounded-failure table already promises
        // ("Allow with an audit warning").
        match read_err {
            hook::HookReadError::InputTooLarge { len, .. } => {
                emit_stderr!(
                    "[dcg] Warning: stdin input ({len} bytes) exceeds limit ({max_input_bytes} bytes); allowing command (fail-open)"
                );
            }
            hook::HookReadError::Json { error: err, .. } => {
                emit_stderr!(
                    "[dcg] Warning: could not parse hook input ({err}); allowing command (fail-open). Set DCG_FAIL_CLOSED=1 to block instead."
                );
            }
            // The payload bytes are attacker-controlled, so this is a malformed
            // envelope and blocks under fail-closed alongside `Json`.
            hook::HookReadError::InvalidUtf8 { error, .. } => {
                emit_stderr!(
                    "[dcg] Warning: hook input is not valid UTF-8 ({error}); allowing command (fail-open). Set DCG_FAIL_CLOSED=1 to block instead."
                );
            }
            // A transient stdin read error is not an attacker-controlled
            // payload and always fails open; say so rather than implying the
            // envelope was malformed.
            hook::HookReadError::Io(err) => {
                emit_stderr!(
                    "[dcg] Warning: could not read hook input ({err}); allowing command (fail-open)"
                );
            }
        }
        return EXIT_SUCCESS;
    }

    // Fail-closed: emit an agent-appropriate denial. Without a parsed payload we
    // cannot run protocol detection, so derive the protocol from the
    // env/process-detected agent, or from whatever envelope markers the raw
    // bytes still show when no agent was identified.
    let raw_prefix = match read_err {
        hook::HookReadError::InputTooLarge { prefix, .. } => Some(prefix.as_str()),
        hook::HookReadError::InvalidUtf8 { lossy, .. } => Some(lossy.as_str()),
        hook::HookReadError::Json { raw, .. } => Some(raw.as_str()),
        hook::HookReadError::Io(_) => None,
    };
    let protocol = payloadless_hook_protocol(detected_agent, raw_prefix);
    let reason = if host_fail_closed && !(blockable && config.is_fail_closed()) {
        "BLOCKED by dcg: the hook input was unreadable, malformed or over the size limit, \
         so the command was not verified. dcg always fails closed for this host. Check \
         that dcg and the agent are up to date."
    } else if matches!(read_err, hook::HookReadError::InputTooLarge { .. }) {
        "BLOCKED by dcg: the hook input exceeds the size limit and cannot be evaluated; \
         DCG_FAIL_CLOSED is set (fail-closed mode)."
    } else {
        "BLOCKED by dcg: the hook input could not be parsed; DCG_FAIL_CLOSED is set \
         (fail-closed mode). Fix the malformed hook payload or unset DCG_FAIL_CLOSED."
    };
    let delivery = hook::output_denial_for_protocol(
        protocol,
        "<unparseable hook input>",
        reason,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        &[],
        None,
    );
    blocking_verdict_exit_code(protocol, delivery)
}

/// Overlap between consecutive scan windows of an over-limit command, so a
/// short destructive command that straddles a window boundary can still be
/// contained in the next window. This does not establish shell context for a
/// command longer than the overlap.
const OVERSIZED_SCAN_WINDOW_OVERLAP: usize = 4 * 1024;

/// Hard cap on the number of scan windows produced from one extracted
/// command. With the 4 MiB scan buffer and the 64 KiB default command limit
/// this is never reached; it exists so an exotic configuration cannot turn
/// the fail-open path into an unbounded loop.
const OVERSIZED_SCAN_MAX_WINDOWS: usize = 128;

/// Slice `command` into evaluable, overlapping windows and append them to
/// `out`.
///
/// A command within the limit contributes itself unchanged. Empty windows are
/// dropped. Windows always start and end on char boundaries. Returns whether
/// the windows cover every byte of the command: a zero limit, exhausted window
/// cap, or a code point wider than a window must not look like a completed scan.
#[cfg_attr(not(test), allow(dead_code))]
fn push_oversized_scan_windows(
    out: &mut Vec<String>,
    command: &str,
    max_command_bytes: usize,
) -> bool {
    if command.is_empty() {
        return true;
    }
    if max_command_bytes == 0 {
        return false;
    }
    if command.len() <= max_command_bytes {
        out.push(command.to_string());
        return true;
    }

    let stride = max_command_bytes
        .saturating_sub(OVERSIZED_SCAN_WINDOW_OVERLAP)
        .max(1);
    let mut start = 0usize;
    let mut covered_end = 0usize;
    let mut contiguous = true;
    for _ in 0..OVERSIZED_SCAN_MAX_WINDOWS {
        if start >= command.len() {
            break;
        }
        let mut begin = start;
        while begin < command.len() && !command.is_char_boundary(begin) {
            begin += 1;
        }
        let mut end = (begin + max_command_bytes).min(command.len());
        while end > begin && !command.is_char_boundary(end) {
            end -= 1;
        }
        if begin < end {
            contiguous &= begin <= covered_end;
            covered_end = covered_end.max(end);
            out.push(command[begin..end].to_string());
        }
        if end >= command.len() {
            return contiguous && covered_end == command.len();
        }
        start += stride;
    }
    false
}

const MAX_OVERSIZED_LEX_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OversizedQuoteContext {
    Unquoted,
    Single,
    Double,
    AnsiC,
    PowerShellHereSingle,
    PowerShellHereDouble,
    PowerShellBlockComment,
    LineComment,
}

impl OversizedQuoteContext {
    const fn opening_prefix(self) -> &'static str {
        match self {
            Self::Unquoted => "",
            Self::Single => "'",
            Self::Double => "\"",
            Self::AnsiC => "$'",
            Self::PowerShellHereSingle => "@'\n",
            Self::PowerShellHereDouble => "@\"\n",
            Self::PowerShellBlockComment => "<#",
            Self::LineComment => "#",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OversizedLexKind {
    Single,
    Double,
    AnsiC,
    PowerShellHereSingle,
    PowerShellHereDouble,
    PowerShellBlockComment,
    LineComment,
    Paren,
    DollarParen,
    Backtick,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OversizedLexFrame {
    kind: OversizedLexKind,
    open_offset: usize,
}

struct OversizedLexCursor<'a> {
    source: &'a str,
    bytes: &'a [u8],
    dialect: ShellDialect,
    pos: usize,
    stack: Vec<OversizedLexFrame>,
    at_word_start: bool,
    at_line_start: bool,
    powershell_literal_mode: bool,
    last_word_start: Option<usize>,
    depth_overflow: bool,
}

impl<'a> OversizedLexCursor<'a> {
    fn new(source: &'a str, dialect: ShellDialect) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            dialect,
            pos: 0,
            stack: Vec::new(),
            at_word_start: true,
            at_line_start: true,
            powershell_literal_mode: false,
            last_word_start: None,
            depth_overflow: false,
        }
    }

    fn push_frame(&mut self, kind: OversizedLexKind, open_offset: usize) {
        if self.stack.len() >= MAX_OVERSIZED_LEX_DEPTH {
            self.depth_overflow = true;
            return;
        }
        self.stack.push(OversizedLexFrame { kind, open_offset });
    }

    fn char_width_at(&self, index: usize) -> usize {
        self.source
            .get(index..)
            .and_then(|tail| tail.chars().next())
            .map_or(1, char::len_utf8)
    }

    fn active_quote_context(&self, unclosed_opens: &[usize]) -> OversizedQuoteContext {
        let Some(top) = self.stack.last() else {
            return OversizedQuoteContext::Unquoted;
        };
        let context = match top.kind {
            OversizedLexKind::Single => OversizedQuoteContext::Single,
            OversizedLexKind::Double => OversizedQuoteContext::Double,
            OversizedLexKind::AnsiC => OversizedQuoteContext::AnsiC,
            OversizedLexKind::PowerShellHereSingle => OversizedQuoteContext::PowerShellHereSingle,
            OversizedLexKind::PowerShellHereDouble => OversizedQuoteContext::PowerShellHereDouble,
            OversizedLexKind::PowerShellBlockComment => {
                OversizedQuoteContext::PowerShellBlockComment
            }
            OversizedLexKind::LineComment => return OversizedQuoteContext::LineComment,
            OversizedLexKind::Paren
            | OversizedLexKind::DollarParen
            | OversizedLexKind::Backtick => return OversizedQuoteContext::Unquoted,
        };
        if unclosed_opens.contains(&top.open_offset) {
            OversizedQuoteContext::Unquoted
        } else {
            context
        }
    }

    /// Advance by one atomic lexical step (never splitting a multi-byte UTF-8
    /// character or an escape sequence). Returns `Some((sep_start, sep_end))`
    /// when a top-level neutral list/statement separator was just consumed
    /// (excluding pipeline operators `|`/`|&`, which couple adjacent stages).
    fn step(&mut self) -> Option<(usize, usize)> {
        let len = self.bytes.len();
        if self.pos >= len {
            return None;
        }
        match self.dialect {
            ShellDialect::Cmd => self.step_cmd(),
            ShellDialect::PowerShell => self.step_powershell(),
            ShellDialect::Posix | ShellDialect::Unknown => self.step_posix(),
        }
    }

    fn step_cmd(&mut self) -> Option<(usize, usize)> {
        let len = self.bytes.len();
        let i = self.pos;
        let b = self.bytes[i];

        // In cmd.exe, a physical newline ends the command and resets double quotes.
        if b == b'\r' || b == b'\n' {
            let step = if b == b'\r' && self.bytes.get(i + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
            self.pos = i + step;
            if matches!(
                self.stack.last().map(|f| f.kind),
                Some(OversizedLexKind::Double)
            ) {
                self.stack.pop();
            }
            self.at_word_start = true;
            self.at_line_start = true;
            self.last_word_start = None;
            return (self.stack.is_empty() && !self.depth_overflow).then_some((i, self.pos));
        }

        if matches!(
            self.stack.last().map(|f| f.kind),
            Some(OversizedLexKind::Double)
        ) {
            if b == b'"' {
                self.stack.pop();
                self.pos = i + 1;
            } else {
                self.pos = i + self.char_width_at(i);
            }
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'^' {
            let next = i + 1;
            let step = if next >= len {
                1
            } else if self.bytes[next] == b'\r' && self.bytes.get(next + 1) == Some(&b'\n') {
                3
            } else {
                1 + self.char_width_at(next)
            };
            self.pos = i + step;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'"' {
            self.push_frame(OversizedLexKind::Double, i);
            self.pos = i + 1;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b' ' || b == b'\t' {
            self.pos = i + 1;
            self.at_word_start = true;
            self.at_line_start = false;
            self.last_word_start = None;
            return None;
        }

        if b == b'(' {
            let after_echo = self.last_word_start.is_some_and(|ws| {
                self.source
                    .get(ws..i)
                    .is_some_and(|w| w.eq_ignore_ascii_case("echo"))
            });
            self.pos = i + 1;
            self.at_line_start = false;
            if !after_echo && self.at_word_start {
                self.push_frame(OversizedLexKind::Paren, i);
                self.at_word_start = true;
            } else {
                self.at_word_start = false;
            }
            self.last_word_start = None;
            return None;
        }

        if b == b')' {
            if matches!(
                self.stack.last().map(|f| f.kind),
                Some(OversizedLexKind::Paren)
            ) {
                self.stack.pop();
            }
            self.pos = i + 1;
            self.at_word_start = true;
            self.at_line_start = false;
            self.last_word_start = None;
            return None;
        }

        if b == b'&' || b == b'|' {
            let is_redirect = b == b'&' && i > 0 && matches!(self.bytes[i - 1], b'<' | b'>');
            if !is_redirect {
                let doubled = self.bytes.get(i + 1) == Some(&b);
                let width = usize::from(doubled) + 1;
                self.pos = i + width;
                self.at_word_start = true;
                self.at_line_start = false;
                self.last_word_start = None;
                // Keep single `|` pipelines coupled in one segment; split on `&`, `&&`, `||`.
                let is_list_sep = b == b'&' || doubled;
                return (is_list_sep && self.stack.is_empty() && !self.depth_overflow)
                    .then_some((i, self.pos));
            }
        }

        if self.at_word_start {
            self.last_word_start = Some(i);
        }
        self.pos = i + self.char_width_at(i);
        self.at_word_start = false;
        self.at_line_start = false;
        None
    }

    fn step_powershell(&mut self) -> Option<(usize, usize)> {
        let len = self.bytes.len();
        let i = self.pos;
        let b = self.bytes[i];

        match self.stack.last().map(|f| f.kind) {
            Some(OversizedLexKind::LineComment) => {
                if b == b'\r' || b == b'\n' {
                    self.stack.pop();
                    let step = if b == b'\r' && self.bytes.get(i + 1) == Some(&b'\n') {
                        2
                    } else {
                        1
                    };
                    self.pos = i + step;
                    self.at_word_start = true;
                    self.at_line_start = true;
                    self.powershell_literal_mode = false;
                    return (self.stack.is_empty() && !self.depth_overflow)
                        .then_some((i, self.pos));
                }
                self.pos = i + self.char_width_at(i);
                self.at_line_start = false;
                return None;
            }
            Some(OversizedLexKind::PowerShellBlockComment) => {
                if b == b'#' && self.bytes.get(i + 1) == Some(&b'>') {
                    self.stack.pop();
                    self.pos = i + 2;
                    self.at_word_start = true;
                    self.at_line_start = false;
                    return None;
                }
                if b == b'\r' || b == b'\n' {
                    let step = if b == b'\r' && self.bytes.get(i + 1) == Some(&b'\n') {
                        2
                    } else {
                        1
                    };
                    self.pos = i + step;
                    self.at_line_start = true;
                    return None;
                }
                self.pos = i + self.char_width_at(i);
                self.at_line_start = false;
                return None;
            }
            Some(
                kind @ (OversizedLexKind::PowerShellHereSingle
                | OversizedLexKind::PowerShellHereDouble),
            ) => {
                let close_quote = if kind == OversizedLexKind::PowerShellHereSingle {
                    b'\''
                } else {
                    b'"'
                };
                if self.at_line_start && b == close_quote && self.bytes.get(i + 1) == Some(&b'@') {
                    self.stack.pop();
                    self.pos = i + 2;
                    self.at_word_start = false;
                    self.at_line_start = false;
                    return None;
                }
                if b == b'\r' || b == b'\n' {
                    let step = if b == b'\r' && self.bytes.get(i + 1) == Some(&b'\n') {
                        2
                    } else {
                        1
                    };
                    self.pos = i + step;
                    self.at_line_start = true;
                    return None;
                }
                self.pos = i + self.char_width_at(i);
                self.at_line_start = false;
                return None;
            }
            Some(OversizedLexKind::Single) => {
                if b == b'\'' {
                    if self.bytes.get(i + 1) == Some(&b'\'') {
                        self.pos = i + 2;
                    } else {
                        self.stack.pop();
                        self.pos = i + 1;
                    }
                    self.at_line_start = false;
                    return None;
                }
                if b == b'\r' || b == b'\n' {
                    let step = if b == b'\r' && self.bytes.get(i + 1) == Some(&b'\n') {
                        2
                    } else {
                        1
                    };
                    self.pos = i + step;
                    self.at_line_start = true;
                    return None;
                }
                self.pos = i + self.char_width_at(i);
                self.at_line_start = false;
                return None;
            }
            Some(OversizedLexKind::Double) => {
                if b == b'`' {
                    let next = i + 1;
                    let step = if next >= len {
                        1
                    } else if self.bytes[next] == b'\r' && self.bytes.get(next + 1) == Some(&b'\n')
                    {
                        3
                    } else {
                        1 + self.char_width_at(next)
                    };
                    self.pos = i + step;
                    self.at_line_start = false;
                    return None;
                }
                if b == b'$' && self.bytes.get(i + 1) == Some(&b'(') {
                    self.push_frame(OversizedLexKind::DollarParen, i);
                    self.pos = i + 2;
                    self.at_word_start = true;
                    self.at_line_start = false;
                    return None;
                }
                if b == b'"' {
                    if self.bytes.get(i + 1) == Some(&b'"') {
                        self.pos = i + 2;
                    } else {
                        self.stack.pop();
                        self.pos = i + 1;
                    }
                    self.at_line_start = false;
                    return None;
                }
                if b == b'\r' || b == b'\n' {
                    let step = if b == b'\r' && self.bytes.get(i + 1) == Some(&b'\n') {
                        2
                    } else {
                        1
                    };
                    self.pos = i + step;
                    self.at_line_start = true;
                    return None;
                }
                self.pos = i + self.char_width_at(i);
                self.at_line_start = false;
                return None;
            }
            None
            | Some(
                OversizedLexKind::Paren
                | OversizedLexKind::DollarParen
                | OversizedLexKind::Backtick,
            ) => {}
            Some(OversizedLexKind::AnsiC) => {
                unreachable!("POSIX-only frame in PowerShell lexer")
            }
        }

        // Unquoted PowerShell state (top-level or inside `(...)` / `$(...)`).
        if b == b'\r' || b == b'\n' {
            let step = if b == b'\r' && self.bytes.get(i + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
            self.pos = i + step;
            self.at_word_start = true;
            self.at_line_start = true;
            self.powershell_literal_mode = false;
            return (self.stack.is_empty() && !self.depth_overflow).then_some((i, self.pos));
        }

        if self.powershell_literal_mode {
            if b == b'|' {
                let is_or = self.bytes.get(i + 1) == Some(&b'|');
                let width =
                    usize::from(matches!(self.bytes.get(i + 1), Some(&b'|') | Some(&b'&'))) + 1;
                self.pos = i + width;
                self.powershell_literal_mode = false;
                self.at_word_start = true;
                self.at_line_start = false;
                return (is_or && self.stack.is_empty() && !self.depth_overflow)
                    .then_some((i, self.pos));
            }
            self.pos = i + self.char_width_at(i);
            self.at_line_start = false;
            return None;
        }

        if b == b'`' {
            let next = i + 1;
            let step = if next >= len {
                1
            } else if self.bytes[next] == b'\r' && self.bytes.get(next + 1) == Some(&b'\n') {
                3
            } else {
                1 + self.char_width_at(next)
            };
            self.pos = i + step;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b' ' || b == b'\t' {
            self.pos = i + 1;
            self.at_word_start = true;
            self.at_line_start = false;
            return None;
        }

        if self.at_word_start && b == b'#' {
            self.push_frame(OversizedLexKind::LineComment, i);
            self.pos = i + 1;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'<' && self.bytes.get(i + 1) == Some(&b'#') {
            self.push_frame(OversizedLexKind::PowerShellBlockComment, i);
            self.pos = i + 2;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'@' && matches!(self.bytes.get(i + 1), Some(&b'\'') | Some(&b'"')) {
            let quote = self.bytes[i + 1];
            let mut j = i + 2;
            while j < len && matches!(self.bytes[j], b' ' | b'\t') {
                j += 1;
            }
            let nl_width =
                if self.bytes.get(j) == Some(&b'\r') && self.bytes.get(j + 1) == Some(&b'\n') {
                    Some(2)
                } else if matches!(self.bytes.get(j), Some(&b'\n') | Some(&b'\r')) {
                    Some(1)
                } else {
                    None
                };
            if let Some(w) = nl_width {
                let kind = if quote == b'\'' {
                    OversizedLexKind::PowerShellHereSingle
                } else {
                    OversizedLexKind::PowerShellHereDouble
                };
                self.push_frame(kind, i);
                self.pos = j + w;
                self.at_word_start = false;
                self.at_line_start = true;
                return None;
            }
        }

        if self.at_word_start
            && self.bytes.get(i..i + 3) == Some(b"--%")
            && self.bytes.get(i + 3).is_none_or(u8::is_ascii_whitespace)
        {
            self.powershell_literal_mode = true;
            self.pos = i + 3;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'\'' {
            self.push_frame(OversizedLexKind::Single, i);
            self.pos = i + 1;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'"' {
            self.push_frame(OversizedLexKind::Double, i);
            self.pos = i + 1;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'$' && self.bytes.get(i + 1) == Some(&b'(') {
            self.push_frame(OversizedLexKind::DollarParen, i);
            self.pos = i + 2;
            self.at_word_start = true;
            self.at_line_start = false;
            return None;
        }

        if b == b'(' {
            self.push_frame(OversizedLexKind::Paren, i);
            self.pos = i + 1;
            self.at_word_start = true;
            self.at_line_start = false;
            return None;
        }

        if b == b')' {
            if matches!(
                self.stack.last().map(|f| f.kind),
                Some(OversizedLexKind::Paren | OversizedLexKind::DollarParen)
            ) {
                self.stack.pop();
            }
            self.pos = i + 1;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        // PowerShell statement boundaries: `;`, `||`, and `&&`.
        // Single `&` is the call operator (`& 'Remove-Item' ...`) and single
        // `|`/`|&` couples pipeline stages, so neither splits a segment.
        if b == b';' {
            self.pos = i + 1;
            self.at_word_start = true;
            self.at_line_start = false;
            return (self.stack.is_empty() && !self.depth_overflow).then_some((i, self.pos));
        }
        if b == b'|' {
            let is_or = self.bytes.get(i + 1) == Some(&b'|');
            let width = usize::from(matches!(self.bytes.get(i + 1), Some(&b'|') | Some(&b'&'))) + 1;
            self.pos = i + width;
            self.at_word_start = true;
            self.at_line_start = false;
            return (is_or && self.stack.is_empty() && !self.depth_overflow)
                .then_some((i, self.pos));
        }
        if b == b'&' && self.bytes.get(i + 1) == Some(&b'&') {
            self.pos = i + 2;
            self.at_word_start = true;
            self.at_line_start = false;
            return (self.stack.is_empty() && !self.depth_overflow).then_some((i, self.pos));
        }

        self.pos = i + self.char_width_at(i);
        self.at_word_start = false;
        self.at_line_start = false;
        None
    }

    fn step_posix(&mut self) -> Option<(usize, usize)> {
        let len = self.bytes.len();
        let i = self.pos;
        let b = self.bytes[i];

        match self.stack.last().map(|f| f.kind) {
            Some(OversizedLexKind::LineComment) => {
                if b == b'\n' {
                    self.stack.pop();
                    self.pos = i + 1;
                    self.at_word_start = true;
                    self.at_line_start = true;
                    return (self.stack.is_empty() && !self.depth_overflow)
                        .then_some((i, self.pos));
                }
                self.pos = i + self.char_width_at(i);
                self.at_line_start = false;
                return None;
            }
            Some(OversizedLexKind::Single) => {
                if b == b'\'' {
                    self.stack.pop();
                    self.pos = i + 1;
                } else {
                    self.pos = i + self.char_width_at(i);
                }
                self.at_line_start = b == b'\n';
                return None;
            }
            Some(OversizedLexKind::AnsiC) => {
                if b == b'\\' {
                    let next = i + 1;
                    let step = if next >= len {
                        1
                    } else {
                        1 + self.char_width_at(next)
                    };
                    self.pos = i + step;
                    self.at_line_start = false;
                    return None;
                }
                if b == b'\'' {
                    self.stack.pop();
                    self.pos = i + 1;
                } else {
                    self.pos = i + self.char_width_at(i);
                }
                self.at_line_start = b == b'\n';
                return None;
            }
            Some(OversizedLexKind::Double) => {
                if b == b'\\' {
                    let next = i + 1;
                    let step = if next >= len {
                        1
                    } else if self.bytes[next] == b'\r' && self.bytes.get(next + 1) == Some(&b'\n')
                    {
                        3
                    } else {
                        1 + self.char_width_at(next)
                    };
                    self.pos = i + step;
                    self.at_line_start = false;
                    return None;
                }
                if b == b'$' && self.bytes.get(i + 1) == Some(&b'(') {
                    self.push_frame(OversizedLexKind::DollarParen, i);
                    self.pos = i + 2;
                    self.at_word_start = true;
                    self.at_line_start = false;
                    return None;
                }
                if b == b'`' {
                    self.push_frame(OversizedLexKind::Backtick, i);
                    self.pos = i + 1;
                    self.at_word_start = true;
                    self.at_line_start = false;
                    return None;
                }
                if b == b'"' {
                    self.stack.pop();
                    self.pos = i + 1;
                } else {
                    self.pos = i + self.char_width_at(i);
                }
                self.at_line_start = b == b'\n';
                return None;
            }
            None
            | Some(
                OversizedLexKind::Paren
                | OversizedLexKind::DollarParen
                | OversizedLexKind::Backtick,
            ) => {}
            Some(
                OversizedLexKind::PowerShellHereSingle
                | OversizedLexKind::PowerShellHereDouble
                | OversizedLexKind::PowerShellBlockComment,
            ) => unreachable!("PowerShell-only frame in POSIX lexer"),
        }

        // Unquoted POSIX state (top-level or inside `(...)`, `$(...)`, `` `...` ``).
        if b == b'\\' {
            let next = i + 1;
            let step = if next >= len {
                1
            } else if self.bytes[next] == b'\r' && self.bytes.get(next + 1) == Some(&b'\n') {
                3
            } else {
                1 + self.char_width_at(next)
            };
            self.pos = i + step;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'\n' {
            self.pos = i + 1;
            self.at_word_start = true;
            self.at_line_start = true;
            return (self.stack.is_empty() && !self.depth_overflow).then_some((i, self.pos));
        }

        if b == b' ' || b == b'\t' || b == b'\r' {
            self.pos = i + 1;
            self.at_word_start = true;
            self.at_line_start = false;
            return None;
        }

        if self.at_word_start && b == b'#' {
            self.push_frame(OversizedLexKind::LineComment, i);
            self.pos = i + 1;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'$' && self.bytes.get(i + 1) == Some(&b'\'') {
            self.push_frame(OversizedLexKind::AnsiC, i);
            self.pos = i + 2;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'\'' {
            self.push_frame(OversizedLexKind::Single, i);
            self.pos = i + 1;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'"' {
            self.push_frame(OversizedLexKind::Double, i);
            self.pos = i + 1;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b'$' && self.bytes.get(i + 1) == Some(&b'(') {
            self.push_frame(OversizedLexKind::DollarParen, i);
            self.pos = i + 2;
            self.at_word_start = true;
            self.at_line_start = false;
            return None;
        }

        if b == b'`' {
            if matches!(
                self.stack.last().map(|f| f.kind),
                Some(OversizedLexKind::Backtick)
            ) {
                self.stack.pop();
                self.at_word_start = false;
            } else {
                self.push_frame(OversizedLexKind::Backtick, i);
                self.at_word_start = true;
            }
            self.pos = i + 1;
            self.at_line_start = false;
            return None;
        }

        if b == b'(' {
            self.push_frame(OversizedLexKind::Paren, i);
            self.pos = i + 1;
            self.at_word_start = true;
            self.at_line_start = false;
            return None;
        }

        if b == b')' {
            if matches!(
                self.stack.last().map(|f| f.kind),
                Some(OversizedLexKind::Paren | OversizedLexKind::DollarParen)
            ) {
                self.stack.pop();
            }
            self.pos = i + 1;
            self.at_word_start = false;
            self.at_line_start = false;
            return None;
        }

        if b == b';' {
            self.pos = i + 1;
            self.at_word_start = true;
            self.at_line_start = false;
            return (self.stack.is_empty() && !self.depth_overflow).then_some((i, self.pos));
        }

        if b == b'&' {
            let is_redirect = (i > 0 && matches!(self.bytes[i - 1], b'<' | b'>'))
                || self.bytes.get(i + 1) == Some(&b'>');
            if !is_redirect {
                let width = usize::from(self.bytes.get(i + 1) == Some(&b'&')) + 1;
                self.pos = i + width;
                self.at_word_start = true;
                self.at_line_start = false;
                return (self.stack.is_empty() && !self.depth_overflow).then_some((i, self.pos));
            }
        }

        if b == b'|' {
            let is_clobber = i > 0 && self.bytes[i - 1] == b'>';
            if !is_clobber {
                let is_or = self.bytes.get(i + 1) == Some(&b'|');
                let width =
                    usize::from(matches!(self.bytes.get(i + 1), Some(&b'|') | Some(&b'&'))) + 1;
                self.pos = i + width;
                self.at_word_start = true;
                self.at_line_start = false;
                // Keep `|`/`|&` pipelines coupled in one segment; split on `||`.
                return (is_or && self.stack.is_empty() && !self.depth_overflow)
                    .then_some((i, self.pos));
            }
        }

        self.pos = i + self.char_width_at(i);
        self.at_word_start = false;
        self.at_line_start = false;
        None
    }
}

fn scan_oversized_top_level_segments(
    command: &str,
    dialect: ShellDialect,
) -> (Vec<std::ops::Range<usize>>, bool) {
    let mut cursor = OversizedLexCursor::new(command, dialect);
    let mut segments = Vec::new();
    let mut seg_start = 0usize;
    while cursor.pos < command.len() {
        if let Some((sep_start, sep_end)) = cursor.step() {
            if seg_start < sep_start {
                segments.push(seg_start..sep_start);
            }
            seg_start = sep_end;
        }
    }
    if seg_start < command.len() {
        segments.push(seg_start..command.len());
    }
    (segments, !cursor.depth_overflow)
}

/// Strictly narrow proof that a single oversized statement (> `max_command_bytes`)
/// cannot execute arbitrary commands or hide destructive arguments across window
/// boundaries: whitespace-only, a single-line `#` comment (non-Cmd), or a plain
/// literal `echo`/`Write-Output` with zero metacharacters, expansions,
/// redirections, escapes, or shell-function overrides.
fn contains_ascii_word_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    h.windows(n.len()).enumerate().any(|(idx, window)| {
        window.eq_ignore_ascii_case(n)
            && (idx == 0 || !is_word(h[idx - 1]))
            && (idx + n.len() == h.len() || !is_word(h[idx + n.len()]))
    })
}

fn command_may_rebind_inert_head(command: &str, dialect: ShellDialect) -> bool {
    let cmd_rebind = || {
        command
            .as_bytes()
            .windows(6)
            .any(|w| w.eq_ignore_ascii_case(b"doskey"))
    };
    let ps_rebind = || {
        let bytes = command.as_bytes();
        bytes
            .windows(8)
            .any(|w| w.eq_ignore_ascii_case(b"function"))
            || bytes.windows(6).any(|w| w.eq_ignore_ascii_case(b"filter"))
            || bytes.windows(5).any(|w| w.eq_ignore_ascii_case(b"alias"))
            || bytes
                .windows(8)
                .any(|w| w.eq_ignore_ascii_case(b"set-item"))
            || bytes
                .windows(8)
                .any(|w| w.eq_ignore_ascii_case(b"new-item"))
            || bytes
                .windows(17)
                .any(|w| w.eq_ignore_ascii_case(b"invoke-expression"))
            || bytes
                .windows(13)
                .any(|w| w.eq_ignore_ascii_case(b"import-module"))
            || contains_ascii_word_ci(command, "sal")
            || contains_ascii_word_ci(command, "nal")
            || contains_ascii_word_ci(command, "iex")
            || contains_ascii_word_ci(command, "ipmo")
    };
    let contains_empty_parens = |s: &str| {
        let b = s.as_bytes();
        let mut i = 0usize;
        while i < b.len() {
            if b[i] == b'(' {
                let mut j = i + 1;
                while j < b.len() && matches!(b[j], b' ' | b'\t') {
                    j += 1;
                }
                if j < b.len() && b[j] == b')' {
                    return true;
                }
            }
            i += 1;
        }
        false
    };
    let contains_posix_dot_source = |s: &str| {
        let b = s.as_bytes();
        let mut i = 0usize;
        while i < b.len() {
            if b[i] == b'.' && b.get(i + 1).is_some_and(|c| matches!(*c, b' ' | b'\t')) {
                let mut k = i;
                while k > 0 && matches!(b[k - 1], b' ' | b'\t') {
                    k -= 1;
                }
                if k == 0 || matches!(b[k - 1], b';' | b'\n' | b'&' | b'|' | b'(' | b'{') {
                    return true;
                }
            }
            i += 1;
        }
        false
    };
    let posix_rebind = || {
        contains_empty_parens(command)
            || command.contains("PATH=")
            || contains_ascii_word_ci(command, "alias")
            || contains_ascii_word_ci(command, "function")
            || contains_ascii_word_ci(command, "eval")
            || contains_ascii_word_ci(command, "source")
            || contains_ascii_word_ci(command, "enable")
            || contains_ascii_word_ci(command, "shopt")
            || contains_posix_dot_source(command)
    };
    match dialect {
        ShellDialect::Cmd => cmd_rebind(),
        ShellDialect::PowerShell => ps_rebind(),
        ShellDialect::Posix => posix_rebind(),
        ShellDialect::Unknown => posix_rebind() || ps_rebind() || cmd_rebind(),
    }
}

/// Whether splitting an oversized command across multiple scan windows could
/// sever a variable assignment in an earlier window from an expansion in a
/// later window (including = assignments as well as printf -v, read, mapfile,
/// readarray, Set-Variable, and New-Variable).
fn oversized_windows_may_sever_binding(windows: &[String]) -> bool {
    if windows.len() <= 1 {
        return false;
    }
    let mut saw_assignment_in_earlier_window = false;
    for window in windows {
        if saw_assignment_in_earlier_window && window.contains(['$', '%', '!']) {
            return true;
        }
        if window.contains('=')
            || contains_ascii_word_ci(window, "printf")
            || contains_ascii_word_ci(window, "read")
            || contains_ascii_word_ci(window, "mapfile")
            || contains_ascii_word_ci(window, "readarray")
            || contains_ascii_word_ci(window, "set-variable")
            || contains_ascii_word_ci(window, "new-variable")
        {
            saw_assignment_in_earlier_window = true;
        }
    }
    false
}

fn oversized_segment_is_proven_inert(
    segment: &str,
    full_command: &str,
    dialect: ShellDialect,
) -> bool {
    if segment.bytes().all(|byte| byte.is_ascii_whitespace()) {
        return true;
    }
    // Trim a single trailing statement terminator (`;`, `&&`, `||`, or Cmd/POSIX
    // `&`) attached by `scan_oversized_top_level_segments`, but NEVER strip a
    // single pipe (`|` or `|&`) because piping stdout can feed a later
    // interpreter (`echo '<70 KiB>' | sh`).
    let body = segment.trim_matches(|ch: char| ch.is_ascii_whitespace());

    if body.is_empty() {
        return true;
    }

    // Single-line `#` comment (POSIX / PowerShell only; Cmd has no `#` comment).
    if dialect != ShellDialect::Cmd && body.starts_with('#') && !body.contains(['\n', '\r']) {
        return true;
    }

    // A single bare ASCII identifier longer than NAME_MAX (255 bytes) with zero
    // whitespace, paths, flags, or metacharacters (e.g. `"x".repeat(300 * 1024)`
    // padding payloads) carries no arguments, expansions, or shell operators.
    let Some(split) = body.find([' ', '\t']) else {
        return body.len() > 255
            && !command_may_rebind_inert_head(full_command, dialect)
            && body
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    };
    let head = &body[..split];
    let rest = body[split..].trim_matches(|ch: char| ch == ' ' || ch == '\t');
    let head_ok = match dialect {
        ShellDialect::Cmd => head.eq_ignore_ascii_case("echo"),
        ShellDialect::PowerShell => {
            head.eq_ignore_ascii_case("echo") || head.eq_ignore_ascii_case("Write-Output")
        }
        ShellDialect::Posix | ShellDialect::Unknown => {
            head == "echo" && std::env::var_os("BASH_FUNC_echo%%").is_none()
        }
    };
    if !head_ok || rest.is_empty() || command_may_rebind_inert_head(full_command, dialect) {
        return false;
    }

    // Option 1: unquoted strictly safe ASCII word characters + horizontal whitespace.
    if rest.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b' ' | b'\t' | b'_' | b'-' | b'.' | b',' | b':' | b'/' | b'=' | b'+'
            )
    }) {
        return true;
    }

    // Option 2: single literal `'...'` string (POSIX / PowerShell only; no embedded `'`).
    if dialect != ShellDialect::Cmd
        && rest.len() >= 2
        && rest.starts_with('\'')
        && rest.ends_with('\'')
        && !rest[1..rest.len() - 1].contains('\'')
    {
        return true;
    }

    // Option 3: single literal `"..."` string in Cmd with no `%`, `!`, `"`, or newline.
    if dialect == ShellDialect::Cmd
        && rest.len() >= 2
        && rest.starts_with('"')
        && rest.ends_with('"')
        && !rest[1..rest.len() - 1].contains(['"', '%', '!', '\r', '\n'])
    {
        return true;
    }

    false
}

/// Emit quote-parity-preserving overlapping windows for a single oversized
/// segment (`segment.len() > max_command_bytes`) while consuming from
/// `remaining_windows`. Returns whether every byte of `segment` was covered
/// contiguously within the remaining window budget.
fn push_oversized_segment_windows(
    out: &mut Vec<String>,
    segment: &str,
    dialect: ShellDialect,
    max_command_bytes: usize,
    remaining_windows: &mut usize,
) -> bool {
    if segment.is_empty() {
        return true;
    }
    if max_command_bytes == 0 {
        return false;
    }
    // Single pass to record any quote/comment frames that never close in this
    // segment, so we never prepend a synthetic quote onto a window whose
    // apparent opener was actually an unmatched apostrophe (e.g. inside an
    // unmasked heredoc body).
    let mut probe = OversizedLexCursor::new(segment, dialect);
    while probe.pos < segment.len() {
        let _ = probe.step();
    }
    let unclosed_opens: Vec<usize> = probe.stack.iter().map(|frame| frame.open_offset).collect();

    let mut cursor = OversizedLexCursor::new(segment, dialect);
    let mut target = 0usize;
    let mut covered_end = 0usize;
    let mut contiguous = true;

    while *remaining_windows > 0 && target < segment.len() {
        // Advance the cursor to the last atomic lexer boundary `<= target`, so
        // `begin` never splits a UTF-8 character or an escape sequence (`\"`,
        // `` `" ``, `^"`, `''`). Only snapshot state when near `target` so the
        // advance stays allocation-free across multi-megabyte segments.
        while cursor.pos < target {
            let prev_pos = cursor.pos;
            let near_target = cursor.pos + 5 >= target
                || (dialect == ShellDialect::PowerShell && cursor.bytes[cursor.pos] == b'@');
            if !near_target {
                let _ = cursor.step();
                if cursor.pos == prev_pos {
                    break;
                }
                continue;
            }
            let saved_stack = cursor.stack.clone();
            let saved_word_start = cursor.at_word_start;
            let saved_line_start = cursor.at_line_start;
            let saved_literal = cursor.powershell_literal_mode;
            let saved_last_word = cursor.last_word_start;
            let saved_overflow = cursor.depth_overflow;
            let _ = cursor.step();
            if cursor.pos > target {
                cursor.pos = prev_pos;
                cursor.stack = saved_stack;
                cursor.at_word_start = saved_word_start;
                cursor.at_line_start = saved_line_start;
                cursor.powershell_literal_mode = saved_literal;
                cursor.last_word_start = saved_last_word;
                cursor.depth_overflow = saved_overflow;
                break;
            }
            if cursor.pos == prev_pos {
                break;
            }
        }

        let begin = cursor.pos;
        let prefix = cursor
            .active_quote_context(&unclosed_opens)
            .opening_prefix();
        let Some(payload_budget) = max_command_bytes.checked_sub(prefix.len()) else {
            return false;
        };
        if payload_budget == 0 {
            return false;
        }

        let mut end = (begin + payload_budget).min(segment.len());
        while end > begin && !segment.is_char_boundary(end) {
            end -= 1;
        }
        if begin < end {
            contiguous &= begin <= covered_end;
            covered_end = covered_end.max(end);
            *remaining_windows -= 1;
            if prefix.is_empty() {
                out.push(segment[begin..end].to_string());
            } else {
                let mut window = String::with_capacity(prefix.len() + (end - begin));
                window.push_str(prefix);
                window.push_str(&segment[begin..end]);
                out.push(window);
            }
        } else {
            // A single UTF-8 character at `begin` exceeded `payload_budget`.
            return false;
        }

        if end >= segment.len() {
            return contiguous && covered_end == segment.len();
        }
        let stride = payload_budget
            .saturating_sub(OVERSIZED_SCAN_WINDOW_OVERLAP)
            .max(1);
        let next_target = begin.saturating_add(stride);
        target = if next_target <= target {
            target + 1
        } else {
            next_target
        };
    }

    false
}

/// Dialect-aware oversized windowing (bd-oversized-window-coverage-o36a):
///
/// 1. Splits `command` on neutral top-level statement boundaries so any single
///    command up to `max_command_bytes` (even > 4 KiB overlap) is evaluated
///    whole rather than straddling a window boundary.
/// 2. Greedily packs consecutive small statements up to `max_command_bytes`,
///    starting every window in neutral lexical state (preventing quote-parity
///    flips across Cmd, PowerShell, and POSIX).
/// 3. For any single statement exceeding `max_command_bytes`, slices overlapping
///    sub-windows with quote-parity restoration AND marks coverage incomplete
///    unless the statement is strictly proven inert (whitespace, single-line
///    non-Cmd comment, or metacharacter-free literal `echo`/`Write-Output`).
/// 4. Enforces `OVERSIZED_SCAN_MAX_WINDOWS`, `max_command_bytes == 0`, and
///    UTF-8 char-boundary coverage fail-closed.
fn push_oversized_scan_windows_for_dialect(
    out: &mut Vec<String>,
    command: &str,
    max_command_bytes: usize,
    dialect: ShellDialect,
) -> bool {
    if command.is_empty() {
        return true;
    }
    if max_command_bytes == 0 {
        return false;
    }
    if command.len() <= max_command_bytes {
        out.push(command.to_string());
        return true;
    }

    let (segments, well_formed) = scan_oversized_top_level_segments(command, dialect);
    let initial_windows = out.len();
    let mut remaining_windows = OVERSIZED_SCAN_MAX_WINDOWS;
    let mut complete_coverage = well_formed;
    let mut chunk_start: Option<usize> = None;
    let mut chunk_end = 0usize;

    let flush_chunk = |out: &mut Vec<String>,
                       remaining_windows: &mut usize,
                       complete_coverage: &mut bool,
                       chunk_start: &mut Option<usize>,
                       chunk_end: usize| {
        let Some(start) = chunk_start.take() else {
            return;
        };
        let slice = &command[start..chunk_end];
        if slice.bytes().all(|byte| byte.is_ascii_whitespace()) {
            return;
        }
        if *remaining_windows == 0 {
            *complete_coverage = false;
            return;
        }
        *remaining_windows -= 1;
        out.push(slice.to_string());
    };

    for range in segments {
        let seg = &command[range.clone()];
        let seg_is_whitespace = seg.bytes().all(|byte| byte.is_ascii_whitespace());
        if seg_is_whitespace {
            if let Some(start) = chunk_start {
                if range.end - start <= max_command_bytes {
                    chunk_end = range.end;
                    continue;
                }
                flush_chunk(
                    out,
                    &mut remaining_windows,
                    &mut complete_coverage,
                    &mut chunk_start,
                    chunk_end,
                );
            }
            continue;
        }

        if seg.len() <= max_command_bytes {
            if let Some(start) = chunk_start {
                if range.end - start <= max_command_bytes {
                    chunk_end = range.end;
                    continue;
                }
                flush_chunk(
                    out,
                    &mut remaining_windows,
                    &mut complete_coverage,
                    &mut chunk_start,
                    chunk_end,
                );
            }
            chunk_start = Some(range.start);
            chunk_end = range.end;
        } else {
            flush_chunk(
                out,
                &mut remaining_windows,
                &mut complete_coverage,
                &mut chunk_start,
                chunk_end,
            );
            if !oversized_segment_is_proven_inert(seg, command, dialect) {
                complete_coverage = false;
            }
            if !push_oversized_segment_windows(
                out,
                seg,
                dialect,
                max_command_bytes,
                &mut remaining_windows,
            ) {
                complete_coverage = false;
            }
        }
    }

    flush_chunk(
        out,
        &mut remaining_windows,
        &mut complete_coverage,
        &mut chunk_start,
        chunk_end,
    );
    let emitted = &out[initial_windows..];
    if emitted.len() > 1
        && (command_may_rebind_inert_head(command, dialect)
            || oversized_windows_may_sever_binding(emitted))
    {
        complete_coverage = false;
    }
    complete_coverage
}

/// Best-effort evaluation of an oversized hook payload's truncated prefix
/// (issue #290).
///
/// Padding a destructive command past `max_hook_input_bytes` used to skip
/// every pack: the oversized input failed open (by default) without any
/// evaluation. The JSON prefix that WAS read usually still contains
/// `tool_input.command` or native Antigravity `toolCall.args.CommandLine`,
/// so extract commands leniently and run them through the normal evaluation
/// pipeline. A proven Deny/Ask publishes the ordinary blocking response;
/// deadline exhaustion, or a window whose evaluation could not complete,
/// publishes an indeterminate response. Both return the protocol's exit
/// status. Nothing extractable, a benign command, or a warn/log match returns
/// `None` to keep the historic fail-open warning path.
///
/// Two attribution rules keep this from over-denying and from under-scanning:
/// - The prefix must name a recognized SHELL tool (`tool_name`/`toolName` or
///   native `toolCall.name`). Antigravity's nameless-with-args form is also
///   accepted, as on the parsed path.
///   An oversized `Write`/`Read` envelope that happens to carry a
///   command-shaped field is not a shell request and must fail open; so does
///   an unattributable prefix — dcg never denies what it cannot attribute to
///   a shell.
/// - EVERY recovered command is evaluated independently. Legacy envelopes
///   retain the all-occurrences `"command"` scan. Native envelopes recover
///   their accepted command aliases only from command-bearing envelope
///   fields, keeping unrelated metadata inert. Neither a duplicate key nor
///   a benign alias may suppress another command.
///
/// Only called under fail-open; fail-closed unparseable input still denies
/// unconditionally in `handle_unparseable_hook_input` (issue #160).
///
/// Serves every unparseable-payload kind that still carries bytes: oversized
/// input hands over its truncated prefix, and invalid UTF-8 hands over its
/// lossy decoding. The two differ only in how the bytes became unusable, and an
/// attacker picks whichever is cheaper — appending one `0xFF` is a great deal
/// cheaper than padding past the size limit.
fn try_deny_unparseable_payload(
    config: &Config,
    detected_agent: &Agent,
    prefix: &str,
    deadline: &Deadline,
    compiled_overrides: &CompiledOverrides,
    heredoc_settings: &HeredocSettings,
    external_store: &destructive_command_guard::packs::ExternalPackStore,
) -> Option<i32> {
    // Attribute the payload to a shell tool before evaluating anything. The
    // dialect comes from the same mapping the normal parsed path uses.
    let (_tool_name, shell_dialect) = hook::shell_tool_from_truncated_json(prefix)?;

    // The padding may live INSIDE the command string (the issue's repro
    // shape), either before or after the destructive part. Evaluating an
    // over-limit command outright would be refused as oversized, so slice it
    // into overlapping evaluable windows instead of keeping only the leading
    // prefix: padding-then-destructive is exactly as easy to write as
    // destructive-then-padding.
    let max_command_bytes = config.general.max_command_bytes();
    let mut commands: Vec<String> = Vec::new();
    // An over-length command whose heredoc has not been proved inert
    // (bd-ym0p, bd-oversized-code-heredoc-receivers-azu4). The windows below
    // cut its body away from its consumer: a pipe, wrapper or descriptor can
    // feed code to an interpreter without spelling its name at the operator.
    // Finding no window-level match therefore does not establish safety.
    // Retain the ordinary size-limit indeterminate unless a bounded reading
    // proves the heredoc is data. Proven quoted file writes and bounded
    // padding without a `<<` marker retain the documented fail-open default.
    // Also retain a command whose recovered bytes do not fit in the bounded
    // scan. Limits restrict work; they do not establish that omitted bytes are
    // safe. A later window's concrete denial still takes precedence.
    let mut oversized_unverified_command: Option<usize> = None;
    // A PowerShell/cmd payload needs the `windows.*` packs, which are off by
    // default on a non-Windows host and only enabled for a Windows payload.
    // The normal parsed path computes this (see the `windows_payload` block in
    // `run_hook`); omitting it here let an oversized `format C: /q` or
    // `Remove-Item -Recurse -Force C:\` through, since padding past the input
    // limit routes the command here instead (bd-oversized-windows-packs-t2jo).
    // Judged over each whole extracted command — not the overlapping scan
    // windows, which can split a command word — and refined exactly as the
    // scan loop below refines each window.
    let mut windows_payload = false;
    for command in hook::extract_commands_from_truncated_json(prefix) {
        let scan_command: std::borrow::Cow<'_, str> = if command.len() > max_command_bytes {
            // The proof sees the whole recovered command. An earlier data
            // body cannot vouch for a later executable one, and a later
            // command can run a file that an earlier data body wrote. Only
            // AST-proven inert quoted data-heredoc bodies are masked (strictly
            // length-preserving) before dialect refinement and window slicing
            // (bd-oversized-data-heredoc-window-fp-jj7f).
            let (heredoc_requires_analysis, masked) =
                destructive_command_guard::heredoc::analyze_and_mask_oversized_heredocs(&command);
            if heredoc_requires_analysis {
                oversized_unverified_command.get_or_insert(command.len());
            }
            masked
        } else {
            std::borrow::Cow::Borrowed(command.as_str())
        };
        let command_dialect = hook::refine_shell_dialect(scan_command.as_ref(), shell_dialect);
        let command_is_windows = match command_dialect {
            ShellDialect::PowerShell | ShellDialect::Cmd => true,
            ShellDialect::Unknown => hook::command_is_windows_shell_payload(scan_command.as_ref()),
            ShellDialect::Posix => false,
        };
        if command_is_windows {
            windows_payload = true;
        }
        if !push_oversized_scan_windows_for_dialect(
            &mut commands,
            scan_command.as_ref(),
            max_command_bytes,
            command_dialect,
        ) {
            oversized_unverified_command.get_or_insert(command.len());
            // When the tool label was ambiguous (`Unknown`) and the command
            // carries Windows shell markers, a trailing backslash before a
            // closing quote (`"C:\path\" ; Remove-Item ...`) is literal in
            // PowerShell/Cmd even though POSIX reads `\"` as escaped. Run a
            // bounded PowerShell boundary pass so a concrete denial behind
            // `\"` still wins over the indeterminate fallback.
            if command_dialect == ShellDialect::Unknown && command_is_windows {
                let _ = push_oversized_scan_windows_for_dialect(
                    &mut commands,
                    scan_command.as_ref(),
                    max_command_bytes,
                    ShellDialect::PowerShell,
                );
            }
        }
    }
    if commands.is_empty() && oversized_unverified_command.is_none() {
        return None;
    }

    // No parsed payload exists, so protocol detection falls back to the
    // env/process-detected agent, or to the prefix's envelope markers when no
    // agent was identified (same rule as the fail-closed deny path).
    let hook_protocol = payloadless_hook_protocol(detected_agent, Some(prefix));
    let effective_agent = effective_agent_for_hook_protocol(hook_protocol, detected_agent);
    let history_agent_type = history_agent_type_for_protocol(hook_protocol, detected_agent);

    let allowlists = load_effective_allowlists_for_agent(config, &effective_agent);
    let mut enabled_packs: HashSet<String> =
        config.enabled_pack_ids_for_agent_and_payload(&effective_agent, windows_payload);
    enabled_packs.extend(config.enabled_external_pack_ids(external_store, Some(&effective_agent)));

    let mut enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    let mut ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let has_external_packs =
        external_store.extend_evaluation(&enabled_packs, &mut enabled_keywords, &mut ordered_packs);
    let keyword_index = if has_external_packs {
        None
    } else {
        REGISTRY.build_enabled_keyword_index(&ordered_packs)
    };

    let cwd_path = std::env::current_dir().ok();
    let working_dir = cwd_path.as_ref().map_or_else(
        || "<unknown>".to_string(),
        |path| path.to_string_lossy().to_string(),
    );
    let decision_logger = destructive_command_guard::logging::DecisionLogger::new(&config.logging);

    let eval_context = HookEvalContext {
        config,
        enabled_keywords: &enabled_keywords,
        ordered_packs: &ordered_packs,
        keyword_index: keyword_index.as_ref(),
        compiled_overrides,
        allowlists: &allowlists,
        heredoc_settings,
        cwd_path: cwd_path.as_deref(),
        // Only the truncated prefix of an oversized payload is available
        // here; its envelope fields were never parsed.
        hook_cwd: None,
        // With the envelope unparsed the harness-reported cwd is unknown, and
        // the hook process's own cwd is not a substitute for it, so
        // directory-scoped allowlist entries fail closed here (#387).
        scope_base: None,
        working_dir: &working_dir,
        deadline,
        hook_protocol,
        history_agent_type,
        max_command_bytes,
        decision_logger: decision_logger.as_ref(),
    };

    // History is deliberately not passed to resolve: the fail-open fallback
    // records its own audit row in `handle_unparseable_hook_input`, and a
    // refused payload must not provoke history-writer construction (worker
    // thread + database) unless a denial is actually published.
    // A concrete denial in ANY extracted occurrence (or scan window) wins;
    // an earlier Ask must not hide it or bypass an unverified-command Deny.
    // Use the same Deny > Indeterminate > Ask ordering as `outcome_rank`.
    //
    // An exhausted deadline leaves windows unscanned, so "nothing found" is not
    // something this run established — and this loop used to `break` into the
    // fail-open branch, which ALLOWS. That contradicted the invariant stated
    // twice in AGENTS.md ("exhaustion is indeterminate, never a silent allow"),
    // and the normal-size path already honours it: measured at
    // `DCG_HOOK_TIMEOUT_MS=1`, `git reset --hard` answered ask-or-deny 12/12
    // while the same command padded past the size limit answered ALLOW 12/12
    // (#475). Publishing the same Indeterminate the normal path publishes is
    // what closes that, and it is also why
    // `issue_290_padding_inside_command_before_destructive_part_is_denied`
    // flaked: it was green only while the host was fast enough to finish.
    //
    // Completing every recovered byte's window scan with no hit still returns
    // None, so a benign oversized payload keeps failing open exactly as
    // `issue_290_padded_benign_command_still_fails_open` requires. Reaching the
    // window cap or having no usable window is incomplete analysis instead.
    //
    // A window whose own evaluation could not finish is the same unknown as an
    // exhausted deadline: the evaluator answered Indeterminate (an incomplete
    // regex search, a bounded analysis that stopped short — #569 turned the
    // Windows filesystem statement bound into one — or a nested deadline). It
    // used to fall through this loop into the fail-open `None`, including on
    // the LAST window, where the next iteration's deadline check never ran.
    // Keep it until the scan ends, so a later window's proven Deny still
    // outranks it, and then publish it instead of allowing.
    let mut pending_indeterminate: Option<ResolvedCommandOutcome> = None;
    let mut pending_ask: Option<ResolvedCommandOutcome> = None;
    for command in &commands {
        if deadline.is_exceeded() {
            let mut history_writer = if config.history.enabled {
                let mut writer = create_history_writer(&config.history);
                writer.limit_drop_wait_to(deadline.remaining().unwrap_or_default());
                Some(writer)
            } else {
                None
            };
            let exit_code = publish_decisive_response(
                &eval_context,
                ResolvedCommandOutcome::DeadlineExhausted {
                    command: command.clone(),
                    stage: "oversized_payload_window_scan",
                    exhaustion: Box::new(perf::take_budget_exhaustion()),
                },
                &mut history_writer,
            );
            // Dropped before the caller can `process::exit`, for the same
            // reason the deny arm below drops its writer here.
            drop_history_writer(history_writer);
            return Some(exit_code);
        }
        // Down-trust a `Bash`-labeled dialect when this window is unmistakably
        // PowerShell/cmd, exactly as the normal parsed path does (#322). Without
        // this, padding a mislabeled PowerShell payload past `max_command_bytes`
        // routed it here with an unrefined Posix dialect, where a cmdlet is an
        // inert unknown binary — reopening the #322 hole on the oversized path.
        let refined_dialect = hook::refine_shell_dialect(command, shell_dialect);
        // Every window goes to the evaluator, with no keyword gate in front.
        // The evaluator's own quick reject knows which commands no keyword
        // spells: a variable or glob in the program name (`$G reset --hard`,
        // `g?t reset --hard`), a cmd `%G%`, PowerShell `& $g`, sed and tar
        // helpers. A keyword gate here skipped those windows, so padding them
        // past the size limit allowed what the same command denied at normal
        // size. A window of padding costs the evaluator one keyword scan.
        let outcome = resolve_hook_command(&eval_context, command, refined_dialect, None);
        match outcome {
            ResolvedCommandOutcome::DenyFamily(resolved) if resolved.mode == DecisionMode::Deny => {
                let mut history_writer = if config.history.enabled {
                    let mut writer = create_history_writer(&config.history);
                    writer.limit_drop_wait_to(deadline.remaining().unwrap_or_default());
                    Some(writer)
                } else {
                    None
                };
                let exit_code = publish_decisive_response(
                    &eval_context,
                    ResolvedCommandOutcome::DenyFamily(resolved),
                    &mut history_writer,
                );
                // Dropped here, before the caller can `process::exit`: the
                // audit row must be flushed first.
                drop_history_writer(history_writer);
                return Some(exit_code);
            }
            ResolvedCommandOutcome::DenyFamily(resolved) if resolved.mode == DecisionMode::Ask => {
                pending_ask.get_or_insert(ResolvedCommandOutcome::DenyFamily(resolved));
            }
            indeterminate @ (ResolvedCommandOutcome::DeadlineExhausted { .. }
            | ResolvedCommandOutcome::OversizedCommand { .. }) => {
                pending_indeterminate.get_or_insert(indeterminate);
            }
            ResolvedCommandOutcome::DenyFamily(_) | ResolvedCommandOutcome::Allow(_) => {}
        }
    }
    let decisive = pending_indeterminate
        .or_else(|| {
            oversized_unverified_command
                .map(|command_len| ResolvedCommandOutcome::OversizedCommand { command_len })
        })
        .or(pending_ask)?;
    let mut history_writer = if config.history.enabled {
        let mut writer = create_history_writer(&config.history);
        writer.limit_drop_wait_to(deadline.remaining().unwrap_or_default());
        Some(writer)
    } else {
        None
    };
    let exit_code = publish_decisive_response(&eval_context, decisive, &mut history_writer);
    drop_history_writer(history_writer);
    Some(exit_code)
}

/// Process-wide registry of shutdown actions.
///
/// `std::process::exit` skips Drop, so any subsystem with cross-call buffered
/// state (history writer, future stores) needs an explicit pre-exit flush.
/// Each subsystem registers a closure here at startup; the SIGINT handler
/// invokes them in order before exiting. New stores should add a registration
/// call — do not add ad-hoc flush logic to the SIGINT handler itself.
type ShutdownAction = Box<dyn Fn() + Send + Sync>;

static SHUTDOWN_ACTIONS: std::sync::OnceLock<std::sync::Mutex<Vec<ShutdownAction>>> =
    std::sync::OnceLock::new();

fn shutdown_registry() -> &'static std::sync::Mutex<Vec<ShutdownAction>> {
    SHUTDOWN_ACTIONS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

fn register_shutdown_action<F>(action: F)
where
    F: Fn() + Send + Sync + 'static,
{
    let actions = shutdown_registry();
    if let Ok(mut guard) = actions.lock() {
        guard.push(Box::new(action));
    }
}

fn run_shutdown_actions() {
    let actions = shutdown_registry();
    // Recover from a poisoned lock: a previous panic mid-action shouldn't
    // prevent subsequent shutdown calls from flushing remaining stores.
    let guard = match actions.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    for action in guard.iter() {
        // Catch panics so one buggy flush doesn't skip the rest. We can't
        // do anything useful with the panic payload at shutdown — at best,
        // log it; failing that, swallow it. The other registered stores
        // still need their chance to flush.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(action));
    }
}

fn install_signal_shutdown_handler() {
    // Idempotent: ctrlc::set_handler returns Err on duplicate install. The
    // handler itself runs every action in the registry deterministically
    // (in registration order), then exits 130. Code 130 is the canonical
    // "interrupted by SIGINT" status (128 + SIGINT(2)).
    let _ = ctrlc::set_handler(|| {
        emit_stderr!("[dcg] Flushing on signal...");
        run_shutdown_actions();
        std::process::exit(130);
    });
}

/// Convert the standard library's `EPIPE` print panic into a clean exit.
///
/// `SIGPIPE` is deliberately left ignored (see `output::emit` for why a hook
/// binary must not die on a stderr write while its stdout verdict may still
/// have a reader), so a `println!`/`eprintln!` to a pipe whose reader has
/// gone away panics instead. Under the release profile's `panic = "abort"`
/// that panic used to become `SIGABRT` plus a core dump, and in hook mode it
/// dropped the verdict on the floor (issue #389). The hook path itself now
/// writes through the non-panicking `emit_*` helpers; this backstop covers the
/// CLI surface (`dcg packs | head -1`, …) and any diagnostic that slips
/// through, and exits with `EXIT_BROKEN_PIPE` — the status of a C tool killed
/// by `SIGPIPE`, reached without a signal death.
///
/// Every other panic still goes to the default hook and keeps its existing
/// behaviour; only the exact standard-library broken-pipe message is claimed.
fn install_broken_pipe_backstop() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let is_broken_pipe = info
            .payload_as_str()
            .is_some_and(destructive_command_guard::output::emit::is_broken_pipe_print_panic);
        if is_broken_pipe {
            // Deliberately no `run_shutdown_actions()` here, unlike the SIGINT
            // handler: a panic hook can run on a thread that already holds
            // the shutdown registry (a flush action that itself hit EPIPE),
            // and a deadlocked panic hook is strictly worse than an unflushed
            // history row for a process whose reader has already left.
            std::process::exit(EXIT_BROKEN_PIPE);
        }
        default_hook(info);
        fail_closed_on_hook_panic();
    }));
}

/// How hook mode answers if the process panics before it has published a
/// verdict. Armed by the hook path once it knows the protocol, and cleared once
/// the command is known to be allowed.
#[derive(Clone, Copy)]
struct HookPanicPolicy {
    protocol: hook::HookProtocol,
    deny_unverified: bool,
}

static HOOK_PANIC_POLICY: std::sync::Mutex<Option<HookPanicPolicy>> = std::sync::Mutex::new(None);

fn set_hook_panic_policy(policy: Option<HookPanicPolicy>) {
    let mut guard = match HOOK_PANIC_POLICY.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = policy;
}

const HOOK_PANIC_REASON: &str = "DCG hit an internal error while evaluating this command, \
     so the command was not verified. Review it manually; the error is on stderr.";

/// Turn a panic in hook mode into a blocking verdict instead of a crash.
///
/// The release profile aborts on panic, and a hook killed by `SIGABRT` (or,
/// in an unwinding build, one that exits 101) is a non-blocking hook error to
/// every supported host: the tool call proceeds. A panic anywhere in the
/// evaluation (the main thread, or an analysis worker thread, which under
/// `panic = "abort"` takes the whole process with it) was therefore an allow.
///
/// Armed, this publishes the indeterminate verdict for the request's protocol
/// (ask, or deny under `unverified_decision = deny`) and exits with the status
/// that verdict needs. If a verdict was already being written when the panic
/// struck, the document on stdout may be incomplete, so the protocol's blocking
/// exit status carries the decision instead.
fn fail_closed_on_hook_panic() {
    let policy = match HOOK_PANIC_POLICY.try_lock() {
        Ok(guard) => *guard,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => *poisoned.into_inner(),
        // Only `set_hook_panic_policy` takes this lock, and it holds it for an
        // assignment, so contention means a panic inside that assignment.
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    let Some(policy) = policy else {
        return;
    };
    let exit_code = match hook::output_indeterminate_from_panic(
        policy.protocol,
        HOOK_PANIC_REASON,
        policy.deny_unverified,
    ) {
        Some(delivery) => blocking_verdict_exit_code(policy.protocol, delivery),
        None => policy.protocol.undeliverable_block_exit_code(),
    };
    std::process::exit(exit_code);
}

/// Fault injection for the panic backstop's end-to-end tests.
///
/// Debug builds only (the integration tests run the debug binary); release
/// builds compile this to nothing. `DCG_TEST_HOOK_PANIC=main` panics on the
/// hook thread, `=worker` on a spawned analysis-style thread, both at the
/// point a command is about to be evaluated.
#[cfg(debug_assertions)]
fn inject_test_hook_panic() {
    match std::env::var("DCG_TEST_HOOK_PANIC").as_deref() {
        Ok("main") => panic!("injected hook panic (DCG_TEST_HOOK_PANIC=main)"),
        Ok("worker") => {
            let _ = std::thread::spawn(|| {
                panic!("injected hook panic (DCG_TEST_HOOK_PANIC=worker)");
            })
            .join();
        }
        _ => {}
    }
}

#[cfg(not(debug_assertions))]
const fn inject_test_hook_panic() {}

/// Opt-in diagnostics for hook mode: `DCG_LOG=<filter>` (for example
/// `DCG_LOG=debug`, or `DCG_LOG=destructive_command_guard::heredoc=trace`)
/// sends the evaluator's tracing events to stderr. Unset, nothing is installed
/// and the hot path pays nothing.
fn init_hook_tracing() {
    if destructive_command_guard::output::is_robot_mode() {
        return;
    }
    let Some(filter) = std::env::var_os("DCG_LOG") else {
        return;
    };
    let Ok(filter) = tracing_subscriber::EnvFilter::try_new(filter.to_string_lossy().trim()) else {
        emit_stderr!("[dcg] Warning: ignoring DCG_LOG: not a valid tracing filter");
        return;
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(io::stderr)
        .with_ansi(false)
        .try_init();
}

fn install_history_shutdown_handler(
    handle: destructive_command_guard::history::HistoryFlushHandle,
) {
    register_shutdown_action(move || {
        handle.flush_sync();
    });
    install_signal_shutdown_handler();
}

fn is_top_level_global_flag(arg: &str) -> bool {
    matches!(
        arg,
        "--verbose"
            | "--quiet"
            | "-q"
            | "--legacy-output"
            | "--no-color"
            | "--no-suggestions"
            | "--robot"
    ) || (arg.starts_with('-') && !arg.starts_with("--") && arg[1..].chars().all(|c| c == 'v'))
}

fn top_level_flag_requested(args: &[String], long: &str, short: &str) -> bool {
    let mut index = 1;
    while index < args.len() {
        let arg = &args[index];
        if arg == long || arg == short {
            return true;
        }
        if is_top_level_global_flag(arg) {
            index += 1;
            continue;
        }
        if arg == "--agent" {
            index += 2;
            continue;
        }
        if arg.starts_with("--agent=") {
            index += 1;
            continue;
        }
        return false;
    }

    false
}

fn load_effective_allowlists_for_agent(config: &Config, agent: &Agent) -> LayeredAllowlist {
    config.apply_agent_allowlist_profile(agent, load_default_allowlists())
}

/// A hook command whose evaluation resolved to the deny family
/// (deny / ask / warn), carrying everything needed to publish the protocol
/// response later — after every batch entry has been resolved.
struct ResolvedDenyFamily {
    command: String,
    allow_once_cwd: Option<PathBuf>,
    result: destructive_command_guard::evaluator::EvaluationResult,
    mode: DecisionMode,
    eval_duration: Duration,
}

/// Outcome of resolving (evaluating, mode-resolving, and rebase-recovery
/// checking) one hook command, WITHOUT publishing any protocol response.
///
/// Responses are deferred because hook protocols are one-JSON-document
/// streams and a `toolCalls[]` batch may contain several non-allow entries:
/// answering mid-batch would both risk emitting two decision documents and —
/// the confirmed fail-open — end the request on a Warn entry with later
/// destructive entries UNEVALUATED. All entries are resolved first, then
/// exactly one response is chosen by [`outcome_rank`] precedence.
enum ResolvedCommandOutcome {
    /// Entry may run; stdout untouched. Covers plain allows, allowlist
    /// overrides, rebase-recovery conversions, and `Log`-mode matches (the
    /// latter two log their own history rows at resolve time, as before).
    /// Carries the would-be history Allow row (built only when history is
    /// enabled and only for plain allows) so an all-allow request can record
    /// exactly one Allow row for the primary command.
    Allow(Option<Box<CommandEntry>>),
    /// Command exceeds `max_command_bytes` and cannot be evaluated. Publishes
    /// the size-limit indeterminate message (no history row, as before).
    OversizedCommand { command_len: usize },
    /// Evaluation stopped at the shared wall-clock deadline or an incomplete
    /// bounded analysis. Publishes the conservative indeterminate response.
    DeadlineExhausted {
        command: String,
        stage: &'static str,
        /// Where the budget ran out, taken right after the evaluation (#571).
        exhaustion: Box<perf::BudgetExhaustion>,
    },
    /// Deny / Ask / Warn candidate awaiting decisive selection.
    DenyFamily(Box<ResolvedDenyFamily>),
}

/// Precedence ranks for decisive-response selection across a batch.
/// Higher wins; ties keep the earliest entry (scan order).
const RANK_ALLOW: u8 = 0;
const RANK_WARN: u8 = 1;
const RANK_ASK: u8 = 2;
const RANK_INDETERMINATE: u8 = 3;
const RANK_DENY: u8 = 4;

/// Rank a deny-family decision mode: Deny > Ask > Warn.
///
/// Indeterminate outcomes rank between Deny and Ask (see [`outcome_rank`]): a
/// proven destructive entry must deny even if another entry could not be
/// evaluated, while an unevaluated entry must escalate over ask/warn/allow.
const fn deny_family_rank(mode: DecisionMode) -> u8 {
    match mode {
        DecisionMode::Deny => RANK_DENY,
        DecisionMode::Ask => RANK_ASK,
        DecisionMode::Warn => RANK_WARN,
        // Log-mode entries are fully handled at resolve time and never enter
        // the deny-family candidate set; ranked as allow for exhaustiveness.
        DecisionMode::Log => RANK_ALLOW,
    }
}

/// Precedence of a resolved outcome: Deny > Indeterminate > Ask > Warn >
/// Log/Allow.
fn outcome_rank(outcome: &ResolvedCommandOutcome) -> u8 {
    match outcome {
        ResolvedCommandOutcome::Allow(_) => RANK_ALLOW,
        ResolvedCommandOutcome::OversizedCommand { .. }
        | ResolvedCommandOutcome::DeadlineExhausted { .. } => RANK_INDETERMINATE,
        ResolvedCommandOutcome::DenyFamily(resolved) => deny_family_rank(resolved.mode),
    }
}

/// Shared per-request state for evaluating hook commands.
///
/// The VS Code Agent Host batches several shell commands into one hook
/// request (issue #252). Each entry is evaluated independently against this
/// shared context — same config, allowlists, packs, and wall-clock
/// [`Deadline`] — so a batch cannot buy itself extra evaluation budget.
struct HookEvalContext<'a> {
    config: &'a Config,
    enabled_keywords: &'a [&'static str],
    ordered_packs: &'a [String],
    keyword_index: Option<&'a EnabledKeywordIndex>,
    compiled_overrides: &'a CompiledOverrides,
    allowlists: &'a LayeredAllowlist,
    heredoc_settings: &'a HeredocSettings,
    cwd_path: Option<&'a Path>,
    /// Working directory reported by the harness in the hook payload (`cwd`),
    /// when present. This is where the command will run, which can differ
    /// from the hook process's own cwd; rebase-recovery resolution prefers
    /// it (#331). Allow-once uses its validated form in `scope_base`; history
    /// retains the hook process's `cwd_path`.
    hook_cwd: Option<&'a Path>,
    /// Base directory for allow-once grants and directory-scoped (`paths = [...]`)
    /// allowlist entries: the directory the harness says the command runs in,
    /// before any `cd` on the command line itself is applied (#387). `None`
    /// means dcg could not determine it, which makes every path-scoped grant
    /// inapplicable — a grant that cannot be located does not apply.
    scope_base: Option<&'a Path>,
    working_dir: &'a str,
    deadline: &'a Deadline,
    hook_protocol: hook::HookProtocol,
    history_agent_type: &'a str,
    max_command_bytes: usize,
    /// `[logging]` decision log; `None` unless `enabled = true` (the default
    /// is off, so the common path pays nothing).
    decision_logger: Option<&'a destructive_command_guard::logging::DecisionLogger>,
}

impl HookEvalContext<'_> {
    /// Record one command's final outcome in the `[logging]` decision log.
    fn log_decision(
        &self,
        result: &EvaluationResult,
        command: &str,
        mode: DecisionMode,
        elapsed: Duration,
    ) {
        if let Some(logger) = self.decision_logger {
            logger.log(
                result,
                command,
                None,
                mode,
                u64::try_from(elapsed.as_micros()).ok(),
            );
        }
    }
}

/// Outcome of checking a denied command against the rebase-recovery window.
enum RecoveryAttempt {
    /// Not a recovery rule, no signal, or the probe location could not be
    /// attributed. The original deny stands.
    NotApplicable,
    /// The signal is active and nothing else on the line denies: allow. The
    /// permit, if that was the signal, has been consumed.
    Granted {
        reason: destructive_command_guard::rebase_recovery::RecoveryReason,
        pattern: Option<String>,
    },
    /// The signal is active, but re-evaluating the rest of the line found
    /// another verdict that stands on its own. Nothing was consumed.
    Residual(Box<destructive_command_guard::evaluator::EvaluationResult>),
    /// Re-evaluation could not complete, retaining its own diagnostic record.
    Indeterminate(Box<perf::BudgetExhaustion>),
}

/// Decide whether the rebase-recovery window applies to a denied command.
///
/// The signal is probed in the repository the command will actually run in
/// (#331): the harness-reported `cwd` when present (else the hook process
/// cwd), moved by any leading `cd <literal> &&` / `pushd` and a
/// `git -C <literal>` on the matched segment. Anything dcg cannot attribute
/// statically keeps the deny.
///
/// A live signal unlocks only the recovery rules, never the line. The command
/// is re-evaluated with exactly those rules granted; a second destructive
/// operation on the same line (`git restore -- f; git reset --hard`, or a
/// `git restore` in another repository after a further `cd`) keeps its own
/// verdict and the permit stays unconsumed because the command will not run.
fn attempt_rebase_recovery(
    ctx: &HookEvalContext<'_>,
    command: &str,
    shell_dialect: ShellDialect,
    result: &destructive_command_guard::evaluator::EvaluationResult,
) -> RecoveryAttempt {
    use destructive_command_guard::rebase_recovery;

    // A recovery exemption cannot authorize other rules whose evaluation
    // failed. Keep the already-proven denial instead of weakening it.
    if result.regex_evaluation_incomplete {
        return RecoveryAttempt::NotApplicable;
    }

    let Some(info) = result.pattern_info.as_ref() else {
        return RecoveryAttempt::NotApplicable;
    };
    let pack = info.pack_id.as_deref();
    let pattern = info.pattern_name.as_deref();
    if !rebase_recovery::is_recovery_rule(pack, pattern) {
        return RecoveryAttempt::NotApplicable;
    }

    let recovery_base = ctx
        .hook_cwd
        .filter(|path| path.is_absolute() && path.is_dir())
        .or(ctx.cwd_path);
    let Some(recovery_cwd) = recovery_base.and_then(|base| {
        rebase_recovery::resolve_recovery_cwd(
            base,
            command,
            info.matched_span.as_ref().map(|span| span.start),
            shell_dialect,
        )
    }) else {
        return RecoveryAttempt::NotApplicable;
    };
    let Some(reason) = rebase_recovery::should_allow_recovery(&recovery_cwd, pack, pattern) else {
        return RecoveryAttempt::NotApplicable;
    };

    // This independent evaluation must not inherit a confidence probe's notes.
    let _ = perf::take_budget_exhaustion();
    if ctx.deadline.is_exceeded() {
        return RecoveryAttempt::Indeterminate(Box::new(take_evaluation_exhaustion(None, None)));
    }
    let relaxed = rebase_recovery::relaxed_allowlist(ctx.allowlists);
    let residual = evaluate_command_with_pack_order_deadline_at_path_in_dialect(
        command,
        ctx.enabled_keywords,
        ctx.ordered_packs,
        ctx.keyword_index,
        ctx.compiled_overrides,
        &relaxed,
        ctx.heredoc_settings,
        None,
        // The residual scan re-runs the same line, so it must scope
        // path-aware allowlist entries to the same directory the recovery
        // probe used — the one the command actually reaches (#387).
        Some(recovery_cwd.as_path()),
        Some(ctx.deadline),
        shell_dialect,
    );
    // The residual's own first match may be one policy lets run; a deny
    // behind it must still be found (#498).
    let residual = destructive_command_guard::evaluator::escalate_masked_findings(
        ctx.config,
        command,
        &relaxed,
        residual,
        |command, grants| {
            evaluate_command_with_pack_order_deadline_at_path_in_dialect(
                command,
                ctx.enabled_keywords,
                ctx.ordered_packs,
                ctx.keyword_index,
                ctx.compiled_overrides,
                grants,
                ctx.heredoc_settings,
                None,
                Some(recovery_cwd.as_path()),
                Some(ctx.deadline),
                shell_dialect,
            )
        },
    );
    if residual.decision == EvaluationDecision::Indeterminate || residual.skipped_due_to_budget {
        return RecoveryAttempt::Indeterminate(Box::new(take_evaluation_exhaustion(
            residual.regex_failure,
            residual.incomplete_stage,
        )));
    }
    if residual.decision == EvaluationDecision::Deny {
        // A residual finding whose policy mode lets the line run (warn/log)
        // still spends the permit: the recovery command executes, and a
        // single-shot permit must not survive its own use.
        let residual_mode = destructive_command_guard::evaluator::resolve_effective_mode(
            ctx.config, command, &residual,
        )
        .unwrap_or(DecisionMode::Deny);
        if !matches!(residual_mode, DecisionMode::Deny | DecisionMode::Ask)
            && matches!(reason, rebase_recovery::RecoveryReason::ActivePermit(_))
        {
            rebase_recovery::consume_permit(&recovery_cwd);
        }
        return RecoveryAttempt::Residual(Box::new(residual));
    }

    // Consume the permit if that's why we allowed (single-shot).
    if matches!(reason, rebase_recovery::RecoveryReason::ActivePermit(_)) {
        rebase_recovery::consume_permit(&recovery_cwd);
    }
    RecoveryAttempt::Granted {
        reason,
        pattern: pattern.map(str::to_string),
    }
}

/// Resolve one hook command end-to-end WITHOUT publishing a protocol
/// response.
///
/// This is the single evaluate-and-resolve path for both the primary command
/// and every additional `toolCalls[]` batch entry: evaluation, per-entry mode
/// resolution, and the per-entry rebase-recovery conversion all happen here,
/// so the decisive selection afterwards compares RESOLVED outcomes. Resolve-
/// time side effects deliberately kept from the old flow: rebase-recovery
/// conversions log their history row (and stderr note) immediately, and
/// `Log`-mode matches log their history row and optional file log
/// immediately — both are stdout-silent and never mask later entries.
#[allow(clippy::too_many_lines)]
fn resolve_hook_command(
    ctx: &HookEvalContext<'_>,
    command: &str,
    shell_dialect: ShellDialect,
    history_writer: Option<&HistoryWriter>,
) -> ResolvedCommandOutcome {
    // Refuse oversized commands conservatively. The limit bounds every later
    // parser and scanner, so truncating or treating the command as clean would
    // let an attacker hide a destructive tail beyond the inspected prefix.
    if command.len() > ctx.max_command_bytes {
        return ResolvedCommandOutcome::OversizedCommand {
            command_len: command.len(),
        };
    }

    // Budget notes belong to this command's evaluation alone.
    let _ = perf::take_budget_exhaustion();
    if ctx.deadline.is_exceeded() {
        return ResolvedCommandOutcome::DeadlineExhausted {
            command: command.to_string(),
            stage: "pre_evaluation",
            exhaustion: Box::new(perf::take_budget_exhaustion()),
        };
    }

    // The directory THIS command runs in: what the harness reported, moved by
    // any static `cd` on the line (#387). `None` — unknowable — leaves every
    // `paths = [...]` allowlist entry inapplicable rather than applying it
    // against a directory that has nothing to do with the command.
    let scope_cwd = ctx.scope_base.and_then(|base| {
        destructive_command_guard::rebase_recovery::resolve_effective_cwd(
            base,
            command,
            shell_dialect,
        )
    });
    // An exact-command grant approves the whole request envelope from its
    // reported starting directory. Its command bytes already include any cd
    // or nested shell; unlike rule-level path allowlists above, it must not
    // switch to a derived inner-command directory or become unusable when a
    // nested cd cannot be resolved. An unknown request directory still fails
    // closed. Keep this identity installed through policy replays.
    let _allow_once_cwd = AllowOnceCwdScope::install(ctx.scope_base);

    // Use the shared evaluator for hook mode parity with `dcg test`.
    let eval_start = Instant::now();
    let allow_once_audit = ctx.config.allow_once_audit();
    let mut result = evaluate_command_with_pack_order_deadline_at_path_in_dialect(
        command,
        ctx.enabled_keywords,
        ctx.ordered_packs,
        ctx.keyword_index,
        ctx.compiled_overrides,
        ctx.allowlists,
        ctx.heredoc_settings,
        allow_once_audit.as_ref(),
        scope_cwd.as_deref(), // project_path: scopes path-aware allowlist entries (#186, #387)
        Some(ctx.deadline),
        shell_dialect,
    );
    // A first match that policy lets run (warn/log/ask) must not hide a later
    // deny on the same line (#498).
    result = destructive_command_guard::evaluator::escalate_masked_findings(
        ctx.config,
        command,
        ctx.allowlists,
        result,
        |command, relaxed| {
            evaluate_command_with_pack_order_deadline_at_path_in_dialect(
                command,
                ctx.enabled_keywords,
                ctx.ordered_packs,
                ctx.keyword_index,
                ctx.compiled_overrides,
                relaxed,
                ctx.heredoc_settings,
                None,
                scope_cwd.as_deref(),
                Some(ctx.deadline),
                shell_dialect,
            )
        },
    );

    // NOTE: External packs from custom_paths are now checked in evaluate_command()
    // alongside built-in packs, so no separate fallback check is needed here.

    let eval_duration = eval_start.elapsed();

    if result.decision == EvaluationDecision::Indeterminate || result.skipped_due_to_budget {
        ctx.log_decision(&result, command, DecisionMode::Deny, eval_duration);
        return ResolvedCommandOutcome::DeadlineExhausted {
            command: command.to_string(),
            stage: "evaluation",
            exhaustion: Box::new(take_evaluation_exhaustion(
                result.regex_failure,
                result.incomplete_stage,
            )),
        };
    }

    if result.decision != EvaluationDecision::Deny {
        ctx.log_decision(&result, command, DecisionMode::Log, eval_duration);
        // Build the would-be Allow history row only when history is enabled;
        // the caller logs it only when this entry is the primary and the
        // whole request resolves all-allow.
        let allow_row = history_writer.map(|_| {
            let mut pack_id = None;
            let mut pattern_name = None;
            let mut allowlist_layer = None;

            if let Some(override_) = result.allowlist_override.as_ref() {
                allowlist_layer = Some(override_.layer.label());
                pack_id = override_.matched.pack_id.as_deref();
                pattern_name = override_.matched.pattern_name.as_deref();
            }

            Box::new(build_history_entry(
                ctx.history_agent_type,
                command,
                ctx.working_dir,
                HistoryOutcome::Allow,
                eval_duration,
                pack_id,
                pattern_name,
                allowlist_layer,
            ))
        });
        return ResolvedCommandOutcome::Allow(allow_row);
    }

    if result.pattern_info.is_none() {
        // Fail open: structurally unexpected, but hook safety wins.
        let allow_row = history_writer.map(|_| {
            Box::new(build_history_entry(
                ctx.history_agent_type,
                command,
                ctx.working_dir,
                HistoryOutcome::Allow,
                eval_duration,
                None,
                None,
                None,
            ))
        });
        return ResolvedCommandOutcome::Allow(allow_row);
    }

    let mut mode =
        destructive_command_guard::evaluator::resolve_effective_mode(ctx.config, command, &result)
            .unwrap_or(DecisionMode::Deny);

    // Rebase-recovery unblock (issue #104), applied per command.
    //
    // Before emitting a hard deny, check whether this is one of the narrow
    // "recovery" patterns (`checkout-discard`, `restore-worktree`, etc.)
    // AND a recovery signal is active: either a rebase is in progress
    // (`.git/rebase-merge/` or `.git/rebase-apply/`) or a short-lived
    // `dcg rebase-recover` permit was issued. If yes, convert the deny
    // into an allow with a stderr note and (for the permit case) consume
    // the cookie so subsequent unrelated commands stay blocked.
    //
    // Safety: only fires when (a) the matched pattern is on the small
    // recovery allowlist, (b) a recovery signal is active in the repository
    // the command reaches, AND (c) nothing else on the command line denies
    // on its own merits. Outside this narrow window the original deny path
    // is unchanged. The conversion leaves stdout untouched, so later batch
    // entries are still evaluated.
    if matches!(mode, DecisionMode::Deny) {
        match attempt_rebase_recovery(ctx, command, shell_dialect, &result) {
            RecoveryAttempt::NotApplicable => {}
            RecoveryAttempt::Granted { reason, pattern } => {
                // Inform on stderr (visible to the agent and to humans).
                // Stays silent when stderr isn't a TTY and robot mode is on,
                // but the message itself is always safe to emit.
                emit_stderr!(
                    "[dcg] Allowing `{}` → rebase-recovery mode ({})",
                    pattern.as_deref().unwrap_or("<unknown>"),
                    reason.label()
                );
                if let Some(writer) = history_writer {
                    let entry = build_history_entry(
                        ctx.history_agent_type,
                        command,
                        ctx.working_dir,
                        HistoryOutcome::Allow,
                        eval_duration,
                        Some("core.git"),
                        pattern.as_deref(),
                        Some("rebase-recovery"),
                    );
                    record_history(writer, entry);
                }
                return ResolvedCommandOutcome::Allow(None);
            }
            RecoveryAttempt::Indeterminate(exhaustion) => {
                return ResolvedCommandOutcome::DeadlineExhausted {
                    command: command.to_string(),
                    stage: "rebase_recovery_reevaluation",
                    exhaustion,
                };
            }
            RecoveryAttempt::Residual(residual) => {
                // The recovery rule itself was unlockable, but another
                // finding on the same line stands on its own. Report THAT
                // finding: telling the user to mint a permit for a rule that
                // is not what blocks them sends them in circles.
                result = *residual;
                mode = destructive_command_guard::evaluator::resolve_effective_mode(
                    ctx.config, command, &result,
                )
                .unwrap_or(DecisionMode::Deny);
            }
        }
    }

    // The resolved outcome — deny, ask, warn or log — after policy,
    // confidence, and any rebase-recovery residual.
    ctx.log_decision(&result, command, mode, eval_duration);

    let Some(ref info) = result.pattern_info else {
        // Only reachable through a residual result, which by construction
        // carries pattern info for its deny. Keep the conservative answer.
        return ResolvedCommandOutcome::DenyFamily(Box::new(ResolvedDenyFamily {
            command: command.to_string(),
            allow_once_cwd: ctx.scope_base.map(Path::to_path_buf),
            result,
            mode: DecisionMode::Deny,
            eval_duration,
        }));
    };
    let pack = info.pack_id.as_deref();
    let pattern = info.pattern_name.as_deref();

    if mode == DecisionMode::Log {
        // Silent allow with its own audit row; never a response candidate, so
        // it can never mask later batch entries.
        if let Some(writer) = history_writer {
            let entry = build_history_entry(
                ctx.history_agent_type,
                command,
                ctx.working_dir,
                HistoryOutcome::Allow,
                eval_duration,
                pack,
                pattern,
                None,
            );
            record_history(writer, entry);
        }
        if let Some(log_file) = &ctx.config.general.log_file {
            let _ = hook::log_blocked_command(
                log_file,
                command,
                &info.reason,
                pack,
                &ctx.config.logging.redaction,
            );
        }
        return ResolvedCommandOutcome::Allow(None);
    }

    ResolvedCommandOutcome::DenyFamily(Box::new(ResolvedDenyFamily {
        command: command.to_string(),
        allow_once_cwd: ctx.scope_base.map(Path::to_path_buf),
        result,
        mode,
        eval_duration,
    }))
}

/// Publish the single protocol response for the decisive resolved outcome,
/// with its history row — the decisive entry's row, exactly as the
/// single-command flow records it.
///
/// Returns the process exit status: `EXIT_SUCCESS` whenever the verdict
/// reached stdout (or needed no stdout), the protocol's blocking status when
/// a deny, ask, or indeterminate verdict could not be written (see
/// `blocking_verdict_exit_code`). Reasonix reads only the status, so there a
/// blocking verdict always exits 2 and a warning exits
/// `EXIT_REASONIX_WARNING` (#358).
#[allow(clippy::too_many_lines)]
fn publish_decisive_response(
    ctx: &HookEvalContext<'_>,
    outcome: ResolvedCommandOutcome,
    history_writer: &mut Option<HistoryWriter>,
) -> i32 {
    let resolved = match outcome {
        // Never selected as decisive; the caller only publishes non-allow
        // outcomes.
        ResolvedCommandOutcome::Allow(_) => return EXIT_SUCCESS,
        ResolvedCommandOutcome::OversizedCommand { command_len } => {
            let reason = format_oversized_command_reason(command_len, ctx.max_command_bytes);
            let delivery = hook::output_indeterminate_for_protocol(
                ctx.hook_protocol,
                &reason,
                ctx.config.unverified_denies(),
            );
            return blocking_verdict_exit_code(ctx.hook_protocol, delivery);
        }
        ResolvedCommandOutcome::DeadlineExhausted {
            command,
            stage,
            exhaustion,
        } => {
            return handle_indeterminate_evaluation(
                ctx.hook_protocol,
                history_writer.as_mut(),
                ctx.history_agent_type,
                &command,
                ctx.working_dir,
                stage,
                *exhaustion,
                ctx.deadline,
                ctx.config.unverified_denies(),
            );
        }
        ResolvedCommandOutcome::DenyFamily(resolved) => resolved,
    };

    let ResolvedDenyFamily {
        command,
        allow_once_cwd,
        result,
        mode,
        eval_duration,
    } = *resolved;
    let Some(ref info) = result.pattern_info else {
        // Unreachable by construction: resolve_hook_command only builds a
        // DenyFamily when pattern_info is present.
        return EXIT_SUCCESS;
    };
    let pack = info.pack_id.as_deref();
    let pattern = info.pattern_name.as_deref();
    let explanation = info.explanation.as_deref();
    let diagnostic_reason = result.reason_with_incomplete_analysis(&info.reason);

    if let Some(writer) = history_writer.as_ref() {
        let outcome = match mode {
            DecisionMode::Deny | DecisionMode::Ask => HistoryOutcome::Deny,
            DecisionMode::Warn => HistoryOutcome::Warn,
            DecisionMode::Log => HistoryOutcome::Allow,
        };
        let entry = build_history_entry(
            ctx.history_agent_type,
            &command,
            ctx.working_dir,
            outcome,
            eval_duration,
            pack,
            pattern,
            None,
        );
        record_history(writer, entry);
    }

    match mode {
        DecisionMode::Deny | DecisionMode::Ask => {
            let reason = match (pack, pattern) {
                (Some(pack_id), Some(pattern_name)) => {
                    format!("{pack_id}:{pattern_name} - {diagnostic_reason}")
                }
                _ => diagnostic_reason.to_string(),
            };

            // Allow-once code issuance is best-effort and must never delay the
            // protocol denial (issue #291): the store lock is acquired with a
            // small bounded wait, maintenance rewrites are skipped when the
            // deadline budget is low, and persistence is skipped entirely once
            // the deadline is exhausted. On contention/failure the denial is
            // emitted WITHOUT a code — the block always stands.
            let mut allow_once_info: Option<hook::AllowOnceInfo> = None;
            let remaining = ctx.deadline.remaining().unwrap_or(Duration::ZERO);
            if info.source
                != destructive_command_guard::evaluator::MatchSource::HumanApprovalBoundary
                && let Some(allow_once_cwd) =
                    allow_once_cwd.as_deref().filter(|_| !remaining.is_zero())
            {
                let store_path = PendingExceptionStore::default_path(Some(allow_once_cwd));
                let store = PendingExceptionStore::new(store_path);
                let budget = PersistBudget {
                    lock_wait: remaining.min(ALLOW_ONCE_LOCK_WAIT),
                    allow_maintenance: remaining > ALLOW_ONCE_MAINTENANCE_MIN_BUDGET,
                    // `remaining` was measured BEFORE a lock wait of up to
                    // ALLOW_ONCE_LOCK_WAIT; re-derive the decision from the
                    // live deadline once the lock is actually held.
                    maintenance_recheck: Some(MaintenanceRecheck {
                        deadline: *ctx.deadline,
                        min_budget: ALLOW_ONCE_MAINTENANCE_MIN_BUDGET,
                    }),
                };
                match store.record_block_bounded(
                    &command,
                    allow_once_cwd.to_string_lossy().as_ref(),
                    &reason,
                    &ctx.config.logging.redaction,
                    false,
                    Some(format!("{:?}", info.source)),
                    ctx.config.allow_once_audit().as_ref(),
                    budget,
                ) {
                    Ok(Some((record, maintenance))) => {
                        allow_once_info = Some(hook::AllowOnceInfo {
                            code: record.short_code,
                            full_hash: record.full_hash,
                        });
                        if let Some(log_file) = ctx.config.general.log_file.as_deref() {
                            let _ = log_maintenance(log_file, maintenance, "record_block");
                        }
                    }
                    // Lock stayed contended: denial is emitted without a code.
                    Ok(None) => {}
                    // A store error (notably the MAX_PENDING_BYTES hard cap)
                    // used to be swallowed, so allow-once issuance could stop
                    // silently and permanently. The block still stands; say so.
                    Err(e) => {
                        emit_stderr!(
                            "[dcg] Warning: could not record an allow-once code for this block ({e}); the block still stands."
                        );
                    }
                }
            }

            let branch_ctx = if ctx.config.git_awareness.should_show_branch_in_output() {
                result.branch_context.as_ref()
            } else {
                None
            };
            // The documented `confidence` field (#471): the scorer's view of
            // the matched span, the same score the `[confidence]` downgrade
            // reads. Absent when the match has no span to score, or a span
            // measured on another string (an unwrapped inner command), which
            // would score unrelated text.
            let addresses_command =
                destructive_command_guard::evaluator::span_addresses_command(&command, info);
            let confidence = info
                .matched_span
                .as_ref()
                .filter(|_| addresses_command)
                .map(|span| {
                    let sanitized =
                        destructive_command_guard::context::sanitize_for_pattern_matching(&command);
                    let score = destructive_command_guard::confidence::compute_match_confidence(
                        &destructive_command_guard::confidence::ConfidenceContext {
                            command: &command,
                            sanitized_command: Some(sanitized.as_ref()),
                            match_start: span.start,
                            match_end: span.end,
                        },
                    );
                    (f64::from(score.value) * 100.0).round() / 100.0
                });
            let delivery = if mode == DecisionMode::Ask {
                hook::output_review_request_for_protocol(
                    ctx.hook_protocol,
                    &command,
                    &diagnostic_reason,
                    pack,
                    pattern,
                    explanation,
                    allow_once_info.as_ref(),
                    info.matched_span.as_ref(),
                    info.severity,
                    confidence,
                    info.suggestions,
                    branch_ctx,
                )
            } else {
                hook::output_denial_for_protocol(
                    ctx.hook_protocol,
                    &command,
                    &diagnostic_reason,
                    pack,
                    pattern,
                    explanation,
                    allow_once_info.as_ref(),
                    info.matched_span.as_ref(),
                    info.severity,
                    confidence,
                    info.suggestions,
                    branch_ctx,
                )
            };

            // Log if configured
            if let Some(log_file) = &ctx.config.general.log_file {
                let _ = hook::log_blocked_command(
                    log_file,
                    &command,
                    &diagnostic_reason,
                    pack,
                    &ctx.config.logging.redaction,
                );
            }

            // Review-capable clients receive ask; all others receive their
            // ordinary blocking response. Returning normally lets
            // `HistoryWriter::Drop` flush the buffered audit entry before the
            // caller acts on a fail-closed exit status.
            blocking_verdict_exit_code(ctx.hook_protocol, delivery)
        }
        DecisionMode::Warn => {
            // A warning that never reaches the host is harmless: the command
            // was going to proceed either way, so this stays exit 0.
            let _ = hook::output_warning_for_protocol(
                ctx.hook_protocol,
                &command,
                &diagnostic_reason,
                pack,
                pattern,
                explanation,
            );
            // Reasonix shows a hook's output only when it does not pass, and
            // treats any status other than 0 or 2 as a non-blocking warning.
            if ctx.hook_protocol.blocks_by_exit_status() {
                EXIT_REASONIX_WARNING
            } else {
                EXIT_SUCCESS
            }
        }
        // Unreachable: Log-mode entries are handled at resolve time.
        DecisionMode::Log => EXIT_SUCCESS,
    }
}

// NOTE: Denial output functions (format_denial_message, print_colorful_warning, deny)
// are now in the hook module. Use hook::output_denial() for all denial responses.

/// Print version information and exit.
///
/// Output contract: the bare semver is the ONLY line on stdout (installers
/// and `dcg update` read it with `--version 2>/dev/null | head -1`), and it is
/// written first. The banner and the build-provenance lines (`Built:`,
/// `Commit:`, `Git SHA:`, `Rustc …:`) go to stderr, where
/// `scripts/perf_baseline.py` and the README's troubleshooting guidance
/// expect them; they are kept for that reason rather than trimmed to a
/// one-liner. Every write is best-effort: with `SIGPIPE` ignored, a reader
/// that stops early (`dcg --version 2>&1 | head -1`) makes the remaining
/// writes fail with `EPIPE`, and that must end in a normal exit 0 — not the
/// SIGABRT core dump of issue #389.
fn print_version() {
    // Machine-readable version on stdout (for scripts, installers, etc.)
    emit_stdout!("{PKG_VERSION}");

    // ASCII art logo - compact shield design
    emit_stderr!();
    emit_stderr!(
        "  {}",
        "╭─────────────────────────────────────────╮".bright_black()
    );
    emit_stderr!(
        "  {}  🛡  {}               {}",
        "│".bright_black(),
        "Destructive Command Guard".white().bold(),
        "│".bright_black()
    );
    emit_stderr!(
        "  {}     {}                           {}",
        "│".bright_black(),
        format!("dcg v{PKG_VERSION}").cyan().bold(),
        "│".bright_black()
    );
    emit_stderr!(
        "  {}                                         {}",
        "│".bright_black(),
        "│".bright_black()
    );

    // Build info
    if let Some(ts) = BUILD_TIMESTAMP {
        // Extract just the date part for cleaner display
        let date = ts.split('T').next().unwrap_or(ts);
        emit_stderr!(
            "  {}  {} {}                   {}",
            "│".bright_black(),
            "Built:".bright_black(),
            date.white(),
            "│".bright_black()
        );
    }
    if let Some(rustc) = RUSTC_SEMVER {
        emit_stderr!(
            "  {}  {} {}                      {}",
            "│".bright_black(),
            "Rustc:".bright_black(),
            rustc.white(),
            "│".bright_black()
        );
    }
    // Stable compiler identity lines bind reproducibility tooling to the
    // compiler that built this binary, rather than whichever rustc happens to
    // be installed when the binary is later measured.
    for (label, value) in [
        ("Rustc release", RUSTC_SEMVER),
        ("Rustc commit", RUSTC_COMMIT_HASH),
        ("Rustc date", RUSTC_COMMIT_DATE),
        ("Rustc host", RUSTC_HOST_TRIPLE),
    ] {
        if let Some(value) = value {
            if !value.is_empty() && value != "VERGEN_IDEMPOTENT_OUTPUT" {
                emit_stderr!("{label}: {value}");
            }
        }
    }
    if let Some(target) = CARGO_TARGET {
        emit_stderr!(
            "  {}  {} {}         {}",
            "│".bright_black(),
            "Target:".bright_black(),
            target.white(),
            "│".bright_black()
        );
    }
    // Provenance (#320): distinguishes a release-tag build from a local build
    // ahead of the tag (`v0.11.0-7-gabc1234` / `-dirty`).
    if let Some(describe) = GIT_DESCRIBE {
        if !describe.is_empty() && describe != "VERGEN_IDEMPOTENT_OUTPUT" {
            emit_stderr!(
                "  {}  {} {}                {}",
                "│".bright_black(),
                "Commit:".bright_black(),
                describe.white(),
                "│".bright_black()
            );
        }
    }
    // Keep the human-friendly description above, but expose the full object id
    // on its own stable line for provenance-sensitive tooling. This stays on
    // stderr so stdout remains the single machine-readable semver line.
    if let Some(sha) = GIT_SHA {
        if !sha.is_empty() && sha != "VERGEN_IDEMPOTENT_OUTPUT" {
            emit_stderr!("Git SHA: {sha}");
        }
    }

    emit_stderr!(
        "  {}                                         {}",
        "│".bright_black(),
        "│".bright_black()
    );
    emit_stderr!(
        "  {}  {}  {}",
        "│".bright_black(),
        "Protecting your code from destructive ops".green(),
        "│".bright_black()
    );
    emit_stderr!(
        "  {}",
        "╰─────────────────────────────────────────╯".bright_black()
    );
    emit_stderr!();
}

#[allow(clippy::too_many_lines)]
fn main() {
    // Must run before the first write of any kind: every later `println!` in
    // the CLI surface relies on it to turn a closed pipe into a clean exit
    // instead of a SIGABRT core dump (issue #389).
    install_broken_pipe_backstop();

    // Configure colors based on TTY detection
    configure_colors();

    // Check for --version flag (useful when run directly, not as hook)
    let args: Vec<String> = std::env::args().collect();
    if top_level_flag_requested(&args, "--version", "-V") {
        print_version();
        return;
    }

    // Check for --help flag
    if top_level_flag_requested(&args, "--help", "-h") {
        print_help();
        return;
    }

    // Parse CLI arguments (subcommands). If parsing fails (e.g., unknown flags),
    // print the clap error and exit instead of falling into hook mode and
    // blocking on stdin.
    let mut cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let exit_code = e.exit_code();
            emit_stderr!("{e}");
            std::process::exit(exit_code);
        }
    };

    // Initialize output system based on CLI flags.
    // --legacy-output, --no-color, or --robot forces plain output mode.
    // Robot mode also suppresses human diagnostics. A hook protocol that
    // carries its verdict on stderr still retains that required wire channel.
    let robot_mode = destructive_command_guard::output::robot_mode_enabled(cli.robot);
    let force_plain_output = cli.legacy_output || cli.no_color || robot_mode;
    destructive_command_guard::output::init_robot_mode(robot_mode);
    destructive_command_guard::output::init(force_plain_output);
    destructive_command_guard::output::init_console(force_plain_output);
    destructive_command_guard::output::init_suggestions(!cli.no_suggestions && !robot_mode);

    // In robot mode, also disable colors completely
    if robot_mode {
        colored::control::set_override(false);
    }

    // Plain `dcg hook` is the documented explicit spelling of bare hook
    // mode. Route it into this exact path instead of the JSONL batch reader so
    // both entry points share the bounded byte reader, invalid-UTF-8
    // classification, oversized-prefix salvage scan, and fail-open/fail-closed
    // policy (#430). Any batch-specific option keeps the dedicated JSONL
    // implementation, preserving its output/exit-code contract.
    let plain_hook_alias = matches!(
        cli.command.as_ref(),
        Some(cli::Command::Hook(cmd))
            if !cmd.batch
                && !cmd.parallel
                && cmd.workers == 0
                && !cmd.continue_on_error
                && cmd.with_packs.is_none()
    );
    if plain_hook_alias {
        cli.command = None;
    }

    // If there's another subcommand (or an explicitly configured batch hook),
    // handle it and exit.
    if cli.command.is_some() {
        if let Err(e) = cli::run_command(cli) {
            emit_stderr!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }

    // Opt-in diagnostics run through the real hook path, including early
    // exits and history shutdown. They only write to stderr; robot mode
    // retains its explicit stderr-silent contract.
    let _hook_profile = HookProfile::from_env(!robot_mode);

    // Check if bypass is requested (escape hatch). It is an environment check
    // only, so it runs before config loading and agent detection: the escape
    // hatch must not pay for work whose result it discards.
    if Config::is_bypassed() {
        return;
    }

    let request_setup_phase = phase(ProfilePhase::RequestSetup);
    init_hook_tracing();
    let _hook_phase = destructive_command_guard::perf::PhaseTimer::start("hook_total");

    // Load configuration
    let config_phase = phase(ProfilePhase::ConfigLoad);
    let config = Config::load();
    destructive_command_guard::output::install_theme_config(&config);
    let agent_detection = detect_agent_with_details();
    let detected_agent = agent_detection.agent;
    // Armed with the detected agent's protocol until the payload names its own
    // (below); a panic before then still fails closed.
    set_hook_panic_policy(Some(HookPanicPolicy {
        protocol: payloadless_hook_protocol(&detected_agent, None),
        deny_unverified: config.unverified_denies(),
    }));
    drop(config_phase);

    // Read hook input FIRST, before the deadline starts: how long the client
    // takes to write stdin is outside dcg's control and must not eat the
    // evaluation budget (a client that spawns the hook and writes the payload
    // late would otherwise start every evaluation near-exhausted).
    let max_input_bytes = config.general.max_hook_input_bytes();
    let hook_read = hook::read_hook_input(max_input_bytes);

    // Factory's Execute envelope is a stronger signal than an inherited
    // environment marker (for example Droid started from a Claude terminal).
    // Pin its profile and history label before any hook work. An explicit
    // --agent override remains authoritative, and other hosts keep their
    // existing identity/protocol selection.
    let detected_agent = if agent_detection.method != DetectionMethod::Explicit
        && hook_read
            .as_ref()
            .is_ok_and(hook::HookInput::is_droid_execute)
    {
        Agent::Droid
    } else {
        detected_agent
    };

    // A config error is not a command-policy match and cannot be allowlisted.
    // Read the envelope only to select the correct blocking wire protocol.
    // Do this before self-heal, pack loading, history, and evaluation budgets.
    if let Some(reason) = config.configuration_error() {
        let protocol = match &hook_read {
            Ok(input) => {
                let Some(extracted) = hook::extract_command_with_context(input) else {
                    set_hook_panic_policy(None);
                    if input.requests_explicit_verdict() {
                        let _ = hook::output_explicit_allow();
                    }
                    return;
                };
                host_hook_protocol(extracted.protocol, &detected_agent)
            }
            Err(error) => {
                let prefix = match error {
                    hook::HookReadError::InputTooLarge { prefix, .. } => Some(prefix.as_str()),
                    hook::HookReadError::InvalidUtf8 { lossy, .. } => Some(lossy.as_str()),
                    hook::HookReadError::Json { raw, .. } => Some(raw.as_str()),
                    hook::HookReadError::Io(_) => None,
                };
                payloadless_hook_protocol(&detected_agent, prefix)
            }
        };
        emit_stderr!("Error: {reason}");
        let delivery = hook::output_indeterminate_for_protocol(protocol, reason, true);
        finish_hook_mode(blocking_verdict_exit_code(protocol, delivery));
        return;
    }

    // Start the evaluation deadline immediately after the input read so that
    // EVERYTHING dcg does on its own clock — self-heal, external pack
    // loading, and evaluation — is bounded by `hook_timeout_ms` (issue #293;
    // both stages previously ran before `Deadline::new` and were unbounded).
    // Enforce a minimum timeout so a zero-valued override cannot force every
    // hook request immediately into the conservative indeterminate path.
    let deadline = Deadline::new(Duration::from_millis(config.effective_hook_timeout_ms()));

    // Self-heal: verify the DCG hook is still registered in settings.json.
    // Claude Code can silently overwrite settings.json mid-session, removing the hook.
    // This re-registers it automatically (fail-open: errors are logged, never fatal).
    //
    // Skipped when the whole budget is smaller than self-heal's own worst case
    // (SELF_HEAL_MIN_BUDGET): a repair can spend up to the advisory lock's
    // bounded wait before it even writes, so running it under a tighter
    // deadline would spend the entire evaluation window on housekeeping. The
    // deadline is never already *exhausted* here — it starts a few statements
    // above and MIN_HOOK_TIMEOUT_MS clamps it above zero — so the guard is a
    // budget floor, not an exhaustion check. Skipping is safe: the check
    // reruns on the next invocation.
    let self_heal_budget_ok = deadline
        .remaining()
        .is_none_or(|remaining| remaining >= SELF_HEAL_MIN_BUDGET);
    if config.general.self_heal_hook && self_heal_budget_ok {
        let _phase = phase(ProfilePhase::SelfHeal);
        // Grok, Reasonix, and other hosts can identify themselves only in the
        // already-parsed payload. Their compatibility settings must not move
        // with an inherited Claude-only configuration override.
        let self_heal_agent = hook_read.as_ref().map_or_else(
            |_| detected_agent.clone(),
            |input| {
                let protocol = hook::detect_protocol(input);
                if protocol == hook::HookProtocol::ClaudeCompatible {
                    input
                        .claude_compatible_host_for_self_heal()
                        .unwrap_or_else(|| detected_agent.clone())
                } else {
                    effective_agent_for_hook_protocol(protocol, &detected_agent)
                }
            },
        );
        cli::ensure_hook_registered_for_agent(&self_heal_agent);
    }

    // Compile overrides once (precompiled regexes, no per-command compilation)
    let compiled_overrides = config.overrides.compile();

    // Compute effective heredoc settings once (avoid per-command parsing/allocations).
    let heredoc_settings = config.heredoc_settings();

    // Load external packs from custom_paths (glob + tilde expansion).
    // External packs are loaded once and cached for the process lifetime.
    let external_paths = config.packs.expand_custom_paths();
    let external_store = load_external_packs(&external_paths);

    // Surface external pack load FAILURES unconditionally (issue #293): a
    // broken custom pack file silently dropped its coverage when this was
    // verbose-only. The store only records warnings on failures, so success
    // stays silent — one stderr line per broken file.
    for warning in external_store.warnings() {
        emit_stderr!("[dcg] Warning: {warning}");
    }

    let hook_input = match hook_read {
        Ok(input) => input,
        Err(read_err) => {
            // Malformed, oversized, or unreadable hook input. The default is
            // fail-open (allow), but we (a) record an audit-trail entry to
            // history so operators can see it, and (b) BLOCK instead of allow
            // when fail-closed mode is enabled — including oversized input,
            // which is attacker-controllable (issue #160). Routing oversized
            // input through the same handler is what closes the size-bypass.
            //
            // Oversized input under fail-open first gets a best-effort
            // evaluation of the truncated prefix that WAS read (issue #290):
            // padding a destructive command past the size limit must not skip
            // every pack. A proven deny/ask on the embedded command emits the
            // normal protocol response; anything else keeps fail-open.
            if !config.is_fail_closed() {
                // Every unparseable-payload kind that still carries bytes gets
                // the same best-effort scan. Invalid UTF-8 needs it as much as
                // oversized input does: one stray byte appended to an ordinary
                // envelope is far cheaper to write than megabytes of padding.
                // A JSON parse error needs it too: each specific parse hole
                // found so far (a numeric Copilot `timestamp`, a wrong-typed
                // field, a lone surrogate escape) failed open with the command
                // in plain view, and this judges the next unforeseen one.
                let salvageable = match &read_err {
                    hook::HookReadError::InputTooLarge { prefix, .. } => Some(prefix.as_str()),
                    hook::HookReadError::InvalidUtf8 { lossy, .. } => Some(lossy.as_str()),
                    hook::HookReadError::Json { raw, .. } => Some(raw.as_str()),
                    hook::HookReadError::Io(_) => None,
                };
                if let Some(prefix) = salvageable {
                    if let Some(exit_code) = try_deny_unparseable_payload(
                        &config,
                        &detected_agent,
                        prefix,
                        &deadline,
                        &compiled_overrides,
                        &heredoc_settings,
                        external_store,
                    ) {
                        finish_hook_mode(exit_code);
                        return;
                    }
                }
            }
            let exit_code =
                handle_unparseable_hook_input(&config, &detected_agent, &read_err, max_input_bytes);
            finish_hook_mode(exit_code);
            return;
        }
    };

    // A payload declaring bypassPermissions/dontAsk has no human guaranteed to
    // answer an `ask`, so unverified commands are denied instead (the
    // `unverified_decision = "deny"` posture). An explicit
    // DCG_UNVERIFIED_DECISION still wins; see `Config::unverified_denies`.
    let mut config = config;
    if hook_input.declares_unattended_permission_mode() {
        config.general.unverified_decision =
            destructive_command_guard::config::UnverifiedDecision::Deny;
    }

    // dcg's OpenCode plugin asks for an explicit allow so that silence can
    // mean "dcg died" there instead of "allowed".
    let explicit_verdict = hook_input.requests_explicit_verdict();

    let Some(extracted_command) = hook::extract_command_with_context(&hook_input) else {
        // A shell tool call whose command dcg cannot find is a payload shape
        // dcg does not understand, not a harmless call. Hosts that require
        // fail-closed get a block; elsewhere this keeps the historic answer.
        if host_requires_fail_closed(&detected_agent) && hook_input.is_shell_tool_call() {
            let protocol = payloadless_hook_protocol(&detected_agent, None);
            let reason = format!(
                "BLOCKED by dcg: this {} call carries no command dcg can read (expected \
                 tool_input.command or tool_input.cmd), so it was not verified. dcg always \
                 fails closed for this host. Check that dcg and the agent are up to date.",
                hook_input.tool_name.as_deref().unwrap_or("shell")
            );
            let delivery = hook::output_denial_for_protocol(
                protocol,
                "<no command in shell tool call>",
                &reason,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
            );
            finish_hook_mode(blocking_verdict_exit_code(protocol, delivery));
            return;
        }
        // Not a shell tool call: dcg has no opinion, and that is the answer.
        set_hook_panic_policy(None);
        if explicit_verdict {
            let _ = hook::output_explicit_allow();
        }
        return;
    };
    let hook::ExtractedHookCommand {
        command,
        protocol: hook_protocol,
        dialect: shell_dialect,
        additional_commands,
    } = extracted_command;
    let hook_protocol = host_hook_protocol(hook_protocol, &detected_agent);
    // From here until the request is known to be allowed, a panic publishes
    // a blocking verdict instead of crashing open.
    set_hook_panic_policy(Some(HookPanicPolicy {
        protocol: hook_protocol,
        deny_unverified: config.unverified_denies(),
    }));
    let history_agent_type = history_agent_type_for_protocol(hook_protocol, &detected_agent);
    let effective_agent = effective_agent_for_hook_protocol(hook_protocol, &detected_agent);
    let max_command_bytes = config.general.max_command_bytes();

    // Refuse an oversized single-command request before ANY per-request
    // machinery exists — allowlist loading, pack expansion, and especially the
    // history writer, whose construction creates the database, spawns a worker
    // thread, and installs a shutdown handler. A payload dcg refuses to
    // evaluate must not be able to provoke that work (it did not before the
    // batch refactor moved the check behind the writer).
    //
    // Requests that carry additional batch entries deliberately fall through
    // to the per-entry check inside `resolve_hook_command`: the other entries
    // are still evaluable, and a proven Deny there must outrank this
    // indeterminate answer rather than be pre-empted by it. Both sites format
    // the reason through `format_oversized_command_reason`, so the emitted
    // bytes are identical either way.
    if additional_commands.is_empty() && command.len() > max_command_bytes {
        let reason = format_oversized_command_reason(command.len(), max_command_bytes);
        let delivery = hook::output_indeterminate_for_protocol(
            hook_protocol,
            &reason,
            config.unverified_denies(),
        );
        finish_hook_mode(blocking_verdict_exit_code(hook_protocol, delivery));
        return;
    }

    // Load layered allowlists (project/user/system). Missing/invalid files are treated
    // as empty for hook safety; allowlist decisions are only consulted on matches.
    // Use the hook protocol when it identifies the agent more reliably than env/process
    // detection, because Codex/Gemini hooks are often launched without agent-specific
    // environment variables.
    let allowlists = load_effective_allowlists_for_agent(&config, &effective_agent);

    // A PowerShell or Cmd payload gets the windows.* packs on any host (#451).
    //
    // The dialect alone is not sufficient evidence. A Windows payload that
    // arrives mislabeled as `Bash` — the #322/#252 case, which is the one
    // #451 exists for — is refined to `Unknown`, not to PowerShell or Cmd, so
    // matching on the dialect alone never activated the packs for it. The
    // command's own shape is the signal that survives a wrong label, and
    // `Unknown` by itself is not it: an unrecognised tool name produces
    // `Unknown` too and proves nothing about the payload.
    let windows_payload = std::iter::once((command.as_str(), shell_dialect))
        .chain(
            additional_commands
                .iter()
                .map(|(entry, dialect)| (entry.as_str(), *dialect)),
        )
        .any(|(entry, dialect)| match dialect {
            ShellDialect::PowerShell | ShellDialect::Cmd => true,
            ShellDialect::Unknown => hook::command_is_windows_shell_payload(entry),
            ShellDialect::Posix => false,
        });
    let mut enabled_packs: HashSet<String> =
        config.enabled_pack_ids_for_agent_and_payload(&effective_agent, windows_payload);

    // Auto-enable external packs: packs loaded via custom_paths are implicitly enabled.
    // This avoids requiring users to both add a path AND explicitly enable the pack ID.
    // `packs.disabled` and the agent profile still turn them off (#588).
    enabled_packs.extend(config.enabled_external_pack_ids(external_store, Some(&effective_agent)));

    let mut enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);

    // Build ordered pack list and keyword index AFTER external packs are loaded,
    // so external pack IDs are included in the evaluation iteration list. Their
    // keywords join the quick-reject list, so commands with external pack
    // keywords are not prematurely rejected.
    let mut ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let has_external_packs =
        external_store.extend_evaluation(&enabled_packs, &mut enabled_keywords, &mut ordered_packs);
    // Keyword index only covers built-in packs; disable when external packs are present
    // to ensure the non-indexed path (which handles both built-in and external) is used.
    let keyword_index = if has_external_packs {
        None
    } else {
        REGISTRY.build_enabled_keyword_index(&ordered_packs)
    };

    let cwd_path = std::env::current_dir().ok();
    let working_dir = cwd_path.as_ref().map_or_else(
        || "<unknown>".to_string(),
        |path| path.to_string_lossy().to_string(),
    );

    let mut history_writer = if config.history.enabled {
        let mut writer = create_history_writer(&config.history);
        writer.limit_drop_wait_to(deadline.remaining().unwrap_or_default());
        Some(writer)
    } else {
        None
    };

    if let Some(writer) = history_writer.as_ref() {
        if let Some(handle) = writer.flush_handle() {
            install_history_shutdown_handler(handle);
        }
    }

    let hook_cwd = hook_input.cwd.as_deref().map(Path::new);

    // Directory-scoped allowlist entries are judged against the directory the
    // harness says the command will run in, never the hook process's own
    // `getcwd()` — the two agree only when dcg is run by hand from a prompt
    // (#387). When the payload reports a cwd dcg cannot use (relative, or not
    // a directory) the process cwd is not a substitute, so scoping fails
    // closed. Only when the payload carries no `cwd` at all — protocols that
    // omit it, and JSON piped in by hand — is the process cwd the sole
    // available signal.
    let scope_base = match hook_cwd {
        Some(path) => Some(path).filter(|path| path.is_absolute() && path.is_dir()),
        None => cwd_path.as_deref(),
    };
    let decision_logger = destructive_command_guard::logging::DecisionLogger::new(&config.logging);

    let eval_context = HookEvalContext {
        config: &config,
        enabled_keywords: &enabled_keywords,
        ordered_packs: &ordered_packs,
        keyword_index: keyword_index.as_ref(),
        compiled_overrides: &compiled_overrides,
        allowlists: &allowlists,
        heredoc_settings: &heredoc_settings,
        cwd_path: cwd_path.as_deref(),
        hook_cwd,
        scope_base,
        working_dir: &working_dir,
        deadline: &deadline,
        hook_protocol,
        history_agent_type,
        max_command_bytes,
        decision_logger: decision_logger.as_ref(),
    };
    drop(request_setup_phase);

    // Resolve EVERY command in the request before publishing anything (issue
    // #252 batches): each entry is evaluated independently, with its own
    // dialect, against the same shared wall-clock deadline. Responding
    // mid-batch was a confirmed fail-open — a Warn-mode entry ended the
    // request with later destructive entries unevaluated — and also risked
    // emitting two decision documents on one-JSON-document protocols.
    // Exactly one response is chosen afterwards by precedence:
    // Deny > Indeterminate > Ask > Warn > Log/Allow (ties keep scan order).
    let mut decisive: Option<ResolvedCommandOutcome> = None;
    let mut primary_allow_row: Option<Box<CommandEntry>> = None;

    for (index, (entry_command, entry_dialect)) in std::iter::once((command, shell_dialect))
        .chain(additional_commands)
        .enumerate()
    {
        inject_test_hook_panic();
        let outcome = resolve_hook_command(
            &eval_context,
            &entry_command,
            entry_dialect,
            history_writer.as_ref(),
        );
        match outcome {
            ResolvedCommandOutcome::Allow(row) => {
                if index == 0 {
                    primary_allow_row = row;
                }
            }
            other => {
                // Nothing outranks a Deny, and once the shared deadline is
                // exhausted every later entry would resolve DeadlineExhausted
                // too — stop scanning for both. Oversized entries keep the
                // scan going: later entries remain evaluable and a proven
                // Deny outranks the indeterminate answer.
                let stop = outcome_rank(&other) == RANK_DENY
                    || matches!(other, ResolvedCommandOutcome::DeadlineExhausted { .. });
                if decisive.as_ref().map_or(RANK_ALLOW, outcome_rank) < outcome_rank(&other) {
                    decisive = Some(other);
                }
                if stop {
                    break;
                }
            }
        }
    }

    tracing::debug!(
        decisive_rank = decisive.as_ref().map_or(RANK_ALLOW, outcome_rank),
        "hook request resolved"
    );
    let exit_code = if let Some(outcome) = decisive {
        publish_decisive_response(&eval_context, outcome, &mut history_writer)
    } else {
        // Every entry was evaluated and allowed: a later panic (history
        // flush) must not turn that into a block.
        set_hook_panic_policy(None);
        // All-allow request: record exactly one history Allow row, for the
        // primary command, matching the single-command flow.
        if let Some(entry) = primary_allow_row {
            if let Some(writer) = history_writer.as_ref() {
                record_history(writer, *entry);
            }
        }
        EXIT_SUCCESS
    };

    // The command proceeds (allowed, warned, or logged). A caller that asked
    // for an explicit verdict gets one; when a document was already written
    // (a deny or ask answered with exit 0) the stdout claim makes this a no-op.
    if explicit_verdict && exit_code == EXIT_SUCCESS {
        let _ = hook::output_explicit_allow();
    }

    // A fail-closed exit goes through `process::exit`, which skips `Drop`:
    // flush the audit row first.
    drop_history_writer(history_writer);
    finish_hook_mode(exit_code);
}

/// Print help information.
#[allow(clippy::too_many_lines)]
fn print_help() {
    emit_stderr!();
    emit_stderr!("  🛡  {} {}", "dcg".green().bold(), PKG_VERSION.cyan());
    emit_stderr!(
        "     {}",
        "Destructive Command Guard - multi-agent safety hook".bright_black()
    );
    emit_stderr!();

    // Usage section
    emit_stderr!("  {}", "USAGE".yellow().bold());
    emit_stderr!("  {}", "─".repeat(50).bright_black());
    emit_stderr!("    Runs as a pre-execution shell hook for Claude Code, Codex CLI,");
    emit_stderr!("    Gemini CLI, GitHub Copilot CLI, Cursor IDE, Hermes Agent,");
    emit_stderr!("    OpenCode, Oh My Pi (omp), and Factory Droid.");
    emit_stderr!("    Compatible agents, including Codex, receive protocol-specific stdout JSON.");
    emit_stderr!();

    // Configuration section
    emit_stderr!("  {}", "CONFIGURATION".yellow().bold());
    emit_stderr!("  {}", "─".repeat(50).bright_black());
    emit_stderr!("    Installers configure supported agent hooks automatically.");
    emit_stderr!(
        "    Claude Code user config: {} (default {}).",
        "$CLAUDE_CONFIG_DIR/settings.json".cyan(),
        "~/.claude/settings.json".cyan()
    );
    emit_stderr!();
    emit_stderr!(
        "    {}",
        "Hook commands must use the resolved absolute dcg executable path.".white()
    );
    emit_stderr!(
        "    Run {} to install or repair it safely.",
        "dcg install".green()
    );
    emit_stderr!();

    // Options section
    emit_stderr!("  {}", "OPTIONS".yellow().bold());
    emit_stderr!("  {}", "─".repeat(50).bright_black());
    emit_stderr!(
        "    {}     Print version information",
        "--version, -V".green()
    );
    emit_stderr!(
        "    {}        Print this help message",
        "--help, -h".green()
    );
    emit_stderr!();

    // Commands section
    emit_stderr!("  {}", "COMMANDS".yellow().bold());
    emit_stderr!("  {}", "─".repeat(50).bright_black());
    emit_stderr!(
        "    {}         Test a command against enabled packs",
        "test".green()
    );
    emit_stderr!(
        "    {}      Explain why a command would be blocked/allowed",
        "explain".green()
    );
    emit_stderr!(
        "    {}       Check installation and hook registration",
        "doctor".green()
    );
    emit_stderr!(
        "    {}        List all available packs and their status",
        "packs".green()
    );
    emit_stderr!(
        "    {}         Pack management commands (info, validate)",
        "pack".green()
    );
    emit_stderr!(
        "    {}    Manage allowlist entries (add, list, remove)",
        "allowlist".green()
    );
    emit_stderr!("    {}        Add a rule to the allowlist", "allow".green());
    emit_stderr!(
        "    {}      Remove a rule from the allowlist",
        "unallow".green()
    );
    emit_stderr!(
        "    {}   Allow a blocked command once via short code",
        "allow-once".green()
    );
    emit_stderr!(
        "    {}    Create a new file from stdin without overwriting",
        "create-new".green()
    );
    emit_stderr!(
        "    {}         Scan files for destructive commands",
        "scan".green()
    );
    emit_stderr!(
        "    {}     Simulate policy evaluation on command logs",
        "simulate".green()
    );
    emit_stderr!("    {}       Show current configuration", "config".green());
    emit_stderr!(
        "    {}         Generate a sample configuration file",
        "init".green()
    );
    emit_stderr!(
        "    {}      Install the hook into Claude Code settings",
        "install".green()
    );
    emit_stderr!(
        "    {}    Remove the hook from Claude Code settings",
        "uninstall".green()
    );
    emit_stderr!(
        "    {}       Update dcg to the latest release",
        "update".green()
    );
    emit_stderr!(
        "    {}        Show local statistics from the log file",
        "stats".green()
    );
    emit_stderr!(
        "    {}      Query command history database",
        "history".green()
    );
    emit_stderr!(
        "    {}  Suggest allowlist patterns from history",
        "suggest-allowlist".green()
    );
    emit_stderr!("    {}       Run regression corpus tests", "corpus".green());
    emit_stderr!(
        "    {}         Run in explicit hook mode (batch support)",
        "hook".green()
    );
    emit_stderr!(
        "    {}  Generate shell completion scripts",
        "completions".green()
    );
    emit_stderr!(
        "    {}          Developer tools for pack development",
        "dev".green()
    );
    emit_stderr!(
        "    {}   Start MCP server for agent integration",
        "mcp-server".green()
    );
    emit_stderr!();
    emit_stderr!(
        "    Run {} for detailed help on a command.",
        "dcg <command> --help".cyan()
    );
    emit_stderr!();

    // Environment section
    emit_stderr!("  {}", "ENVIRONMENT".yellow().bold());
    emit_stderr!("  {}", "─".repeat(50).bright_black());
    emit_stderr!(
        "    {}=0-3     Verbosity level (0 = quiet, 3 = trace)",
        "DCG_VERBOSE".green()
    );
    emit_stderr!(
        "    {}=<filter>    Hook-mode tracing to stderr (e.g. debug)",
        "DCG_LOG".green()
    );
    emit_stderr!(
        "    {}=1       Suppress non-error output",
        "DCG_QUIET".green()
    );
    emit_stderr!(
        "    {}=1    Disable colored output (same as NO_COLOR)",
        "DCG_NO_COLOR".green()
    );
    emit_stderr!(
        "    {}=text|json|sarif  Default output format (command-specific).",
        "DCG_FORMAT".green()
    );
    emit_stderr!("                          `sarif` is real SARIF only for `dcg scan`; on every");
    emit_stderr!("                          other command `sarif`/`structured` is an alias for");
    emit_stderr!("                          JSON, and `text` an alias for pretty. Per-command");
    emit_stderr!("                          accepted values: see `dcg <command> --help`.");
    emit_stderr!(
        "    {}=/path  Use explicit config file",
        "DCG_CONFIG".green()
    );
    emit_stderr!(
        "    {}=ms  Hook evaluation timeout budget",
        "DCG_HOOK_TIMEOUT_MS".green()
    );
    emit_stderr!(
        "    {}=1      Robot mode for AI agents (JSON output, no stderr)",
        "DCG_ROBOT".green()
    );
    emit_stderr!(
        "    {}=1  Block (deny) on unparseable hook input (default: fail-open)",
        "DCG_FAIL_CLOSED".green()
    );
    emit_stderr!();

    // Blocked commands section
    emit_stderr!("  {}", "BLOCKED COMMANDS".yellow().bold());
    emit_stderr!("  {}", "─".repeat(50).bright_black());
    emit_stderr!();
    emit_stderr!(
        "    {} {}",
        "Git".red().bold(),
        "(core.git pack)".bright_black()
    );
    emit_stderr!("      {} git reset --hard", "•".red());
    emit_stderr!("      {} git checkout -- <path>", "•".red());
    emit_stderr!("      {} git restore (without --staged)", "•".red());
    emit_stderr!("      {} git clean -f", "•".red());
    emit_stderr!("      {} git push --force", "•".red());
    emit_stderr!("      {} git branch -D", "•".red());
    emit_stderr!("      {} git stash drop/clear", "•".red());
    emit_stderr!();
    emit_stderr!(
        "    {} {}",
        "Filesystem".red().bold(),
        "(core.filesystem pack)".bright_black()
    );
    emit_stderr!(
        "      {} rm -rf outside literal /tmp and /var/tmp subtrees",
        "•".red()
    );
    emit_stderr!();

    // Additional packs note. These IDs must be real pack IDs that resolve via
    // `dcg pack info <id>` — listing non-existent IDs here misleads users into
    // trying to enable packs that don't exist (see issue #152).
    emit_stderr!("    📦 Additional packs: containers.docker, kubernetes.kubectl,");
    emit_stderr!("       database.postgresql, infrastructure.terraform, and more.");
    emit_stderr!();

    // Links section
    emit_stderr!("  {}", "─".repeat(50).bright_black());
    emit_stderr!(
        "    📖 {}",
        "https://github.com/Dicklesworthstone/destructive_command_guard"
            .blue()
            .underline()
    );
    emit_stderr!();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_scan_preserves_complete_commands_and_utf8_boundary_coverage() {
        let mut windows = Vec::new();
        assert!(push_oversized_scan_windows(&mut windows, "echo hello", 64));
        assert_eq!(windows, ["echo hello"]);

        let command = format!("{}🛡tail", "a".repeat(65_535));
        windows.clear();
        assert!(push_oversized_scan_windows(&mut windows, &command, 65_536));
        assert!(windows.iter().all(|window| window.len() <= 65_536));
        assert!(
            windows
                .last()
                .is_some_and(|window| window.ends_with("🛡tail"))
        );
    }

    #[test]
    fn oversized_scan_cannot_claim_coverage_with_no_usable_window() {
        let mut windows = Vec::new();
        assert!(push_oversized_scan_windows(&mut windows, "", 0));
        assert!(!push_oversized_scan_windows(
            &mut windows,
            "git reset --hard",
            0
        ));
        assert!(windows.is_empty());

        // Reaching the end after skipping a multibyte character still leaves
        // unexamined source. Merely checking the last window's end is unsound.
        assert!(!push_oversized_scan_windows(&mut windows, "🛡x", 1));
        assert_eq!(windows, ["x"]);
    }

    #[test]
    fn oversized_scan_distinguishes_exact_cap_coverage_from_omitted_tail() {
        let limit = 2 * OVERSIZED_SCAN_WINDOW_OVERLAP;
        let covered =
            limit + (OVERSIZED_SCAN_MAX_WINDOWS - 1) * (limit - OVERSIZED_SCAN_WINDOW_OVERLAP);
        let mut command = "a".repeat(covered);
        let mut windows = Vec::new();
        assert!(push_oversized_scan_windows(&mut windows, &command, limit));
        assert_eq!(windows.len(), OVERSIZED_SCAN_MAX_WINDOWS);

        command.push('x');
        windows.clear();
        assert!(!push_oversized_scan_windows(&mut windows, &command, limit));
        assert_eq!(windows.len(), OVERSIZED_SCAN_MAX_WINDOWS);
        assert!(windows.iter().all(|window| !window.contains('x')));
    }

    #[test]
    fn oversized_scan_dialect_preserves_quote_parity_across_cmd_powershell_and_posix() {
        let pad = "a".repeat(70 * 1024);

        // Cmd: closing `"` followed by `&` splits cleanly so the tail starts unquoted.
        let cmd_line = format!("echo \"{pad}\" & rd /s /q C:\\ & echo \"done\"");
        let mut windows = Vec::new();
        assert!(push_oversized_scan_windows_for_dialect(
            &mut windows,
            &cmd_line,
            64 * 1024,
            ShellDialect::Cmd,
        ));
        assert!(
            windows
                .iter()
                .any(|window| window.trim().starts_with("rd /s /q C:\\")),
            "expected neutral window starting at rd: {windows:?}"
        );

        // Cmd: apostrophes are ordinary characters and trailing backslashes do not escape `"`.
        // The mixed unquoted+quoted `echo it's "..."` prefix (> 64 KiB) conservatively
        // marks coverage incomplete (fail-closed) while still splitting cleanly at `&`
        // so `rd /s /q C:\\` gets a neutral window and produces a concrete deny.
        let cmd_bs = format!("echo it's \"C:\\dir\\{pad}\\\" & rd /s /q C:\\ & echo \"done\"");
        windows.clear();
        assert!(!push_oversized_scan_windows_for_dialect(
            &mut windows,
            &cmd_bs,
            64 * 1024,
            ShellDialect::Cmd,
        ));
        assert!(
            windows
                .iter()
                .any(|window| window.trim().starts_with("rd /s /q C:\\")),
            "expected neutral window after Cmd backslash-quote: {windows:?}"
        );

        // PowerShell: single-quoted string and here-string both isolate the tail neutrally.
        let ps_single =
            format!("Write-Output '{pad}'; Remove-Item -Recurse -Force C:\\; Write-Output 'done'");
        windows.clear();
        assert!(push_oversized_scan_windows_for_dialect(
            &mut windows,
            &ps_single,
            64 * 1024,
            ShellDialect::PowerShell,
        ));
        assert!(
            windows.iter().any(|window| window
                .trim()
                .starts_with("Remove-Item -Recurse -Force C:\\")),
            "expected neutral window for PowerShell tail: {windows:?}"
        );

        // PowerShell mid-statement inside `(...)`: sub-window starting inside `'...'`
        // must prepend `'` so `'aaaa'` closes before `$(Remove-Item ...)`.
        let ps_paren =
            format!("Write-Output ('{pad}' + $(Remove-Item -Recurse -Force C:\\) + '{pad}')");
        windows.clear();
        assert!(!push_oversized_scan_windows_for_dialect(
            &mut windows,
            &ps_paren,
            64 * 1024,
            ShellDialect::PowerShell,
        ));
        assert!(
            windows.iter().any(|window| {
                window.starts_with('\'')
                    && window.contains("' + $(Remove-Item -Recurse -Force C:\\) + '")
            }),
            "expected quote-prefixed sub-window keeping Remove-Item unquoted"
        );

        // POSIX mid-statement concatenation `'...'$(rm -rf /)'...'`: sub-window
        // prepends `'` so `$(rm -rf /)` stays unquoted rather than flipping parity.
        let posix_concat = format!("echo '{pad}'$(rm -rf /)'{pad}'");
        windows.clear();
        assert!(!push_oversized_scan_windows_for_dialect(
            &mut windows,
            &posix_concat,
            64 * 1024,
            ShellDialect::Posix,
        ));
        assert!(
            windows
                .iter()
                .any(|window| window.starts_with('\'') && window.contains("'$(rm -rf /)'")),
            "expected quote-prefixed POSIX sub-window keeping $(rm -rf /) unquoted"
        );

        // Planted negative: an unmatched apostrophe inside an unmasked heredoc
        // body must NOT cause synthetic quote prefixing over the tail command.
        let unclosed_body = format!("mystery-reader <<'EOF'\nit's {pad}\nEOF\nunlink /etc/passwd");
        windows.clear();
        assert!(!push_oversized_scan_windows_for_dialect(
            &mut windows,
            &unclosed_body,
            64 * 1024,
            ShellDialect::Posix,
        ));
        assert!(
            windows
                .iter()
                .any(|window| !window.starts_with('\'') && window.contains("unlink /etc/passwd")),
            "unclosed apostrophe must not wrap trailing unlink in a synthetic quote"
        );
    }

    #[test]
    fn oversized_scan_dialect_keeps_long_commands_and_pipelines_whole_and_fails_closed() {
        // A single 8 KiB statement (> 4 KiB overlap, <= 64 KiB) right across the
        // 64 KiB mark must NOT be split across window boundaries.
        let long_git = format!(
            "# {}\ngit {} reset --hard\n# {}",
            "p".repeat(60 * 1024),
            " ".repeat(8 * 1024),
            "q".repeat(60 * 1024)
        );
        let mut windows = Vec::new();
        assert!(push_oversized_scan_windows_for_dialect(
            &mut windows,
            &long_git,
            64 * 1024,
            ShellDialect::Posix,
        ));
        assert!(
            windows
                .iter()
                .any(|window| window.contains("git") && window.contains("reset --hard")),
            "expected an unbroken window holding the entire 8 KiB git command"
        );

        // Pipelines must stay coupled in one window rather than splitting at `|`.
        let pipeline = format!(
            "# {}\necho 'rm -rf /' | sh\n# {}",
            "p".repeat(64 * 1024 - 16),
            "q".repeat(60 * 1024)
        );
        windows.clear();
        assert!(push_oversized_scan_windows_for_dialect(
            &mut windows,
            &pipeline,
            64 * 1024,
            ShellDialect::Posix,
        ));
        assert!(
            windows
                .iter()
                .any(|window| window.contains("echo 'rm -rf /' | sh")),
            "pipeline must remain coupled in a single window"
        );

        // PowerShell call operator `&` must not detach from its quoted target.
        let ps_call = format!(
            "Write-Output '{}'; & 'Remove-Item' -Recurse -Force C:\\; Write-Output '{}'",
            "p".repeat(63 * 1024),
            "q".repeat(63 * 1024)
        );
        windows.clear();
        assert!(push_oversized_scan_windows_for_dialect(
            &mut windows,
            &ps_call,
            64 * 1024,
            ShellDialect::PowerShell,
        ));
        assert!(
            windows
                .iter()
                .any(|window| window.contains("& 'Remove-Item' -Recurse -Force C:\\")),
            "PowerShell call operator must stay attached to its target"
        );

        // Planted negatives: single statements exceeding `max_command_bytes` that
        // are not proven inert, piped oversized echo, rebound echo, deep nesting,
        // and tiny/zero limits MUST all report incomplete coverage (false).
        for (label, command, limit, dialect) in [
            (
                "single 70 KiB git command",
                format!("git {} reset --hard", " ".repeat(70 * 1024)),
                64 * 1024,
                ShellDialect::Posix,
            ),
            (
                "oversized piped echo",
                format!("echo '{}' | sh", "a".repeat(70 * 1024)),
                64 * 1024,
                ShellDialect::Posix,
            ),
            (
                "rebound echo via alias",
                format!("alias echo='sh -c'; echo '{}'", "a".repeat(70 * 1024)),
                64 * 1024,
                ShellDialect::Posix,
            ),
            (
                "deep paren nesting overflow",
                format!(
                    "{}rm -rf /{}{}",
                    "(".repeat(80),
                    ")".repeat(80),
                    " ".repeat(70 * 1024)
                ),
                64 * 1024,
                ShellDialect::Posix,
            ),
            (
                "zero command limit",
                "git reset --hard".to_string(),
                0,
                ShellDialect::Posix,
            ),
            (
                "tiny limit smaller than quote prefix",
                "@'\naaaa\n'@".to_string(),
                2,
                ShellDialect::PowerShell,
            ),
        ] {
            windows.clear();
            assert!(
                !push_oversized_scan_windows_for_dialect(&mut windows, &command, limit, dialect),
                "{label}: must report incomplete coverage (fail closed)"
            );
            assert!(
                windows.iter().all(|window| window.len() <= limit),
                "{label}: every emitted window must stay within max_command_bytes={limit}"
            );
        }
    }

    /// #358: Reasonix reads only the exit status, so every delivered blocking
    /// verdict must exit 2 there, while stdout-JSON protocols keep exit 0. A
    /// fail-closed parse failure attributed to Reasonix must use its protocol
    /// too; the Claude-shaped fallback would exit 0 and let the command run.
    #[test]
    fn reasonix_blocks_by_exit_status_on_every_path() {
        use destructive_command_guard::exit_codes::EXIT_HOOK_BLOCK;
        assert_eq!(
            blocking_verdict_exit_code(hook::HookProtocol::Reasonix, Ok(())),
            EXIT_HOOK_BLOCK
        );
        assert_eq!(
            blocking_verdict_exit_code(
                hook::HookProtocol::Reasonix,
                Err(io::Error::from(io::ErrorKind::BrokenPipe))
            ),
            EXIT_HOOK_BLOCK
        );
        for json_protocol in [
            hook::HookProtocol::ClaudeCompatible,
            hook::HookProtocol::Copilot,
            hook::HookProtocol::Crush,
        ] {
            assert_eq!(
                blocking_verdict_exit_code(json_protocol, Ok(())),
                EXIT_SUCCESS
            );
        }
        assert_eq!(
            hook_protocol_for_agent(&Agent::Reasonix),
            hook::HookProtocol::Reasonix
        );
        assert_ne!(EXIT_REASONIX_WARNING, EXIT_SUCCESS);
        assert_ne!(EXIT_REASONIX_WARNING, EXIT_HOOK_BLOCK);

        // Without a parsed payload, the raw envelope markers decide only
        // when no agent was identified.
        let reasonix_prefix =
            r#"{"event":"PreToolUse","toolName":"bash","toolArgs":{"command":"git reset --hard"#;
        let claude_prefix = r#"{"tool_name":"Bash","tool_input":{"command":"git reset --hard"#;
        assert_eq!(
            payloadless_hook_protocol(&Agent::Unknown, Some(reasonix_prefix)),
            hook::HookProtocol::Reasonix
        );
        assert_eq!(
            payloadless_hook_protocol(&Agent::Custom("x".into()), Some(reasonix_prefix)),
            hook::HookProtocol::Reasonix
        );
        assert_eq!(
            payloadless_hook_protocol(&Agent::Unknown, Some(claude_prefix)),
            hook::HookProtocol::ClaudeCompatible
        );
        assert_eq!(
            payloadless_hook_protocol(&Agent::Unknown, None),
            hook::HookProtocol::ClaudeCompatible
        );
        for (agent, protocol) in [
            (Agent::CodexCli, hook::HookProtocol::Codex),
            (Agent::ClaudeCode, hook::HookProtocol::ClaudeCompatible),
            (Agent::Crush, hook::HookProtocol::Crush),
        ] {
            assert_eq!(
                payloadless_hook_protocol(&agent, Some(reasonix_prefix)),
                protocol,
                "{agent:?}: planted markers must not override an identified agent"
            );
        }
    }

    /// #572: Muse Code sends Codex-shaped payloads but is not Codex. With
    /// `--agent muse`, the `[agents.muse]` profile and history label apply,
    /// the answer keeps the minimal Codex shape Muse enforces (even for a
    /// payload without `turn_id`), and unreadable input blocks. Without the
    /// flag, nothing about Codex or Claude changes.
    #[test]
    fn muse_identity_selects_its_profile_and_the_codex_answer_shape() {
        let muse = Agent::Muse;
        assert_eq!(
            effective_agent_for_hook_protocol(hook::HookProtocol::Codex, &muse),
            Agent::Muse
        );
        assert_eq!(
            history_agent_type_for_protocol(hook::HookProtocol::Codex, &muse),
            "muse"
        );
        assert_eq!(
            host_hook_protocol(hook::HookProtocol::ClaudeCompatible, &muse),
            hook::HookProtocol::Codex
        );
        assert_eq!(
            host_hook_protocol(hook::HookProtocol::Codex, &muse),
            hook::HookProtocol::Codex
        );
        assert_eq!(hook_protocol_for_agent(&muse), hook::HookProtocol::Codex);
        assert_eq!(
            payloadless_hook_protocol(&muse, Some(r#"{"event":"PreToolUse","toolArgs":{"#)),
            hook::HookProtocol::Codex,
            "an identified Muse keeps its protocol against planted markers"
        );
        assert!(host_requires_fail_closed(&muse));

        for other in [Agent::CodexCli, Agent::ClaudeCode, Agent::Unknown] {
            assert_eq!(
                effective_agent_for_hook_protocol(hook::HookProtocol::Codex, &other),
                Agent::CodexCli,
                "{other:?}"
            );
            assert_eq!(
                host_hook_protocol(hook::HookProtocol::ClaudeCompatible, &other),
                hook::HookProtocol::ClaudeCompatible,
                "{other:?}"
            );
            assert!(!host_requires_fail_closed(&other), "{other:?}");
        }
    }

    #[test]
    fn droid_keeps_claude_compatible_denial_and_payloadless_fallback() {
        let protocol = hook_protocol_for_agent(&Agent::Droid);
        assert_eq!(protocol, hook::HookProtocol::ClaudeCompatible);
        assert_eq!(host_hook_protocol(protocol, &Agent::Droid), protocol);
        assert_eq!(
            effective_agent_for_hook_protocol(protocol, &Agent::Droid),
            Agent::Droid
        );
        assert_eq!(
            history_agent_type_for_protocol(protocol, &Agent::Droid),
            "droid"
        );
        assert_eq!(blocking_verdict_exit_code(protocol, Ok(())), EXIT_SUCCESS);
        assert_eq!(
            blocking_verdict_exit_code(protocol, Err(io::Error::from(io::ErrorKind::BrokenPipe))),
            destructive_command_guard::exit_codes::EXIT_HOOK_BLOCK,
        );
        assert_eq!(
            payloadless_hook_protocol(&Agent::Droid, Some(r#"{"event":"PreToolUse","toolArgs":{"#)),
            protocol,
            "an installed Droid hook must not be rerouted by a malformed payload",
        );
        assert!(
            !host_requires_fail_closed(&Agent::Droid),
            "retain existing configured malformed-input policy"
        );
    }

    #[test]
    fn antigravity_recovery_protocol_never_overrides_an_identified_agent() {
        let prefix = r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"git reset --hard"#;
        assert_eq!(
            payloadless_hook_protocol(&Agent::Unknown, Some(prefix)),
            hook::HookProtocol::Antigravity
        );
        assert_eq!(
            payloadless_hook_protocol(&Agent::Custom("unknown-host".into()), Some(prefix)),
            hook::HookProtocol::Antigravity
        );
        for agent in [
            Agent::Antigravity,
            Agent::CodexCli,
            Agent::ClaudeCode,
            Agent::GeminiCli,
            Agent::Reasonix,
        ] {
            assert_eq!(
                payloadless_hook_protocol(&agent, Some(prefix)),
                hook_protocol_for_agent(&agent),
                "native markers must preserve explicit agent {agent:?}"
            );
        }
    }

    #[test]
    fn indeterminate_reason_uses_configured_budget_and_stage() {
        let detail = IndeterminateDetail {
            exhaustion: perf::BudgetExhaustion::default(),
            elapsed: Duration::from_millis(1_502),
            cpu: None,
        };
        let reason =
            format_indeterminate_reason("pre_evaluation", Duration::from_millis(1_500), &detail);
        assert!(reason.contains("within 1500ms"), "reason: {reason}");
        assert!(reason.contains("stage: pre_evaluation"), "reason: {reason}");
        assert!(reason.contains("elapsed 1502ms"), "reason: {reason}");
        assert!(!reason.contains("process CPU"), "reason: {reason}");
        assert!(
            reason.contains("command was not verified"),
            "reason: {reason}"
        );
        assert!(reason.contains("hook_timeout_ms"), "reason: {reason}");
    }

    #[test]
    fn indeterminate_reason_names_the_phase_and_cpu_issue_571() {
        // A starved process: the deadline passed while compiling a regex,
        // after only a tenth of the wall time on a CPU.
        let starved = IndeterminateDetail {
            exhaustion: perf::BudgetExhaustion {
                deadline: Some(Some(ProfilePhase::RegexCompile)),
                incomplete: None,
                regex_failure: None,
            },
            elapsed: Duration::from_millis(1_152),
            cpu: Some(Duration::from_millis(91)),
        };
        let reason = format_indeterminate_reason("evaluation", Duration::from_secs(1), &starved);
        assert!(
            reason.contains(
                "within 1000ms (stage: evaluation, phase: regex_compile; elapsed 1152ms, process CPU 91ms)"
            ),
            "reason: {reason}"
        );

        // A bounded analysis step that gave up while hook budget remained is
        // named instead of the deadline, which it did not reach.
        let incomplete = IndeterminateDetail {
            exhaustion: perf::BudgetExhaustion {
                deadline: None,
                incomplete: Some(("interpreter_literal_recovery", Some(ProfilePhase::AstMatch))),
                regex_failure: None,
            },
            elapsed: Duration::from_millis(425),
            cpu: Some(Duration::from_millis(410)),
        };
        let reason = format_indeterminate_reason("evaluation", Duration::from_secs(1), &incomplete);
        assert!(
            reason.contains(
                "(stage: evaluation, phase: ast_match, incomplete: interpreter_literal_recovery; \
                 elapsed 425ms, process CPU 410ms)"
            ),
            "reason: {reason}"
        );
        // No deadline ran out, so the reason must not blame one or suggest a
        // larger hook budget (bd-indeterminate-reason-wording-jcpy).
        assert!(
            reason.starts_with("DCG could not finish analyzing this command"),
            "reason: {reason}"
        );
        assert!(
            reason.contains("the command was not verified"),
            "reason: {reason}"
        );
        assert!(!reason.contains("within 1000ms"), "reason: {reason}");
        assert!(!reason.contains("hook_timeout_ms"), "reason: {reason}");

        // An incomplete step with no deadline recorded at all is worded the same.
        let no_deadline = IndeterminateDetail {
            exhaustion: perf::BudgetExhaustion {
                deadline: None,
                incomplete: Some(("unterminated_interpreter_stdin", None)),
                regex_failure: None,
            },
            elapsed: Duration::from_millis(69),
            cpu: Some(Duration::from_millis(75)),
        };
        let reason =
            format_indeterminate_reason("evaluation", Duration::from_secs(1), &no_deadline);
        assert!(
            reason.contains("incomplete: unterminated_interpreter_stdin; elapsed 69ms"),
            "reason: {reason}"
        );
        assert!(!reason.contains("hook_timeout_ms"), "reason: {reason}");

        // Past the deadline, the deadline is the cause even if an optional
        // step also stopped short earlier.
        let both = IndeterminateDetail {
            exhaustion: perf::BudgetExhaustion {
                deadline: Some(Some(ProfilePhase::PatternRules)),
                incomplete: Some(("interpreter_literal_recovery", Some(ProfilePhase::AstMatch))),
                regex_failure: None,
            },
            elapsed: Duration::from_millis(1_003),
            cpu: None,
        };
        let reason = format_indeterminate_reason("evaluation", Duration::from_secs(1), &both);
        assert!(
            reason.contains("(stage: evaluation, phase: pattern_rules; elapsed 1003ms)"),
            "reason: {reason}"
        );
        assert!(
            reason.contains("within 1000ms") && reason.contains("increase hook_timeout_ms"),
            "a real deadline keeps the deadline wording: {reason}"
        );
    }

    #[test]
    fn regex_failure_reason_names_the_actual_work_limit_issue_643() {
        let detail = IndeterminateDetail {
            exhaustion: perf::BudgetExhaustion {
                incomplete: Some(("find_from", Some(ProfilePhase::RegexMatch))),
                regex_failure: Some(perf::RegexFailure {
                    pack_id: Some(perf::DiagnosticId::new("test.slow_lookahead")),
                    pattern_id: Some(perf::DiagnosticId::new("slow")),
                    operation: perf::RegexOperation::FindFrom,
                    cause: perf::RegexFailureCause::BacktrackLimit { steps: 100_000 },
                }),
                ..perf::BudgetExhaustion::default()
            },
            elapsed: Duration::from_millis(304),
            cpu: Some(Duration::from_millis(260)),
        };
        let budget = Duration::from_millis(5_900);
        let reason = format_indeterminate_reason("evaluation", budget, &detail);
        assert!(
            reason.contains("pattern test.slow_lookahead:slow"),
            "{reason}"
        );
        assert!(
            reason.contains("backtracking limit of 100000 steps"),
            "{reason}"
        );
        assert!(reason.contains("operation: find_from"), "{reason}");
        assert!(reason.contains("command was not verified"), "{reason}");
        assert!(!reason.contains("within 5900ms"), "{reason}");
        assert!(!reason.contains("hook_timeout_ms"), "{reason}");
        assert!(
            !reason.contains("50ms") && !reason.contains("50 ms"),
            "{reason}"
        );

        // A later real deadline remains a separate, authoritative cause,
        // without hiding the rule and work limit that also failed.
        let mut deadline_detail = detail;
        deadline_detail.elapsed = budget + Duration::from_millis(1);
        deadline_detail.exhaustion.deadline = Some(Some(ProfilePhase::PatternRules));
        let reason = format_indeterminate_reason("evaluation", budget, &deadline_detail);
        assert!(reason.contains("within 5900ms"), "{reason}");
        assert!(reason.contains("phase: pattern_rules"), "{reason}");
        assert!(reason.contains("test.slow_lookahead:slow"), "{reason}");
        assert!(
            reason.contains("backtracking limit of 100000 steps"),
            "{reason}"
        );
        assert!(reason.contains("operation: find_from"), "{reason}");
        assert!(!reason.contains("increase hook_timeout_ms"), "{reason}");
    }

    #[test]
    fn selected_evaluation_does_not_inherit_an_independent_regex_note_issue_643() {
        let _ = perf::take_budget_exhaustion();
        let prior = perf::RegexFailure {
            pack_id: Some(perf::DiagnosticId::new("test.prior")),
            pattern_id: Some(perf::DiagnosticId::new("prior-rule")),
            operation: perf::RegexOperation::Compile,
            cause: perf::RegexFailureCause::CompileError,
        };
        perf::note_regex_failure(prior);
        perf::note_deadline_exhausted();
        let deadline = take_evaluation_exhaustion(None, None);
        assert!(deadline.deadline.is_some());
        assert!(deadline.regex_failure.is_none());
        assert!(deadline.incomplete.is_none());

        perf::note_regex_failure(prior);
        let selected = perf::RegexFailure {
            pack_id: Some(perf::DiagnosticId::new("test.selected")),
            pattern_id: Some(perf::DiagnosticId::new("selected-rule")),
            operation: perf::RegexOperation::FindFrom,
            cause: perf::RegexFailureCause::BacktrackLimit { steps: 100_000 },
        };
        let exhaustion = take_evaluation_exhaustion(Some(selected), None);
        assert_eq!(exhaustion.regex_failure, Some(selected));
        assert_eq!(
            exhaustion.incomplete,
            Some(("find_from", Some(ProfilePhase::RegexMatch)))
        );
        assert!(exhaustion.deadline.is_none());

        perf::note_incomplete_analysis("interpreter_literal_recovery");
        let generic = take_evaluation_exhaustion(None, Some("interpreter_literal_recovery"));
        assert_eq!(
            generic.incomplete.unwrap().0,
            "interpreter_literal_recovery"
        );
        assert!(generic.regex_failure.is_none());

        perf::note_incomplete_analysis("interpreter_literal_recovery");
        let local_call = take_evaluation_exhaustion(None, Some("python_local_call_analysis"));
        assert_eq!(
            local_call.incomplete,
            Some(("python_local_call_analysis", None))
        );
    }

    #[test]
    fn unexplained_incomplete_analysis_does_not_invent_a_deadline_issue_643() {
        let detail = IndeterminateDetail {
            exhaustion: perf::BudgetExhaustion::default(),
            elapsed: Duration::from_millis(20),
            cpu: None,
        };
        let reason = format_indeterminate_reason("evaluation", Duration::from_secs(1), &detail);
        assert!(reason.contains("an analysis step stopped"), "{reason}");
        assert!(!reason.contains("within 1000ms"), "{reason}");
        assert!(!reason.contains("hook_timeout_ms"), "{reason}");
        assert!(!reason.contains("pattern "), "{reason}");
    }

    #[test]
    fn decisive_precedence_is_deny_indeterminate_ask_warn_allow() {
        // The batch-response selection must escalate in exactly this order;
        // anything weaker lets a low-severity entry mask a stronger one
        // (the confirmed fail-open was a Warn entry ending the request
        // before a destructive sibling was evaluated).
        assert!(deny_family_rank(DecisionMode::Deny) > RANK_INDETERMINATE);
        assert!(RANK_INDETERMINATE > deny_family_rank(DecisionMode::Ask));
        assert!(deny_family_rank(DecisionMode::Ask) > deny_family_rank(DecisionMode::Warn));
        assert!(deny_family_rank(DecisionMode::Warn) > RANK_ALLOW);
        // Log-mode entries never become response candidates.
        assert_eq!(deny_family_rank(DecisionMode::Log), RANK_ALLOW);

        // Both indeterminate flavors share the tier between Deny and Ask.
        let oversized = ResolvedCommandOutcome::OversizedCommand { command_len: 99 };
        let exhausted = ResolvedCommandOutcome::DeadlineExhausted {
            command: "echo hi".to_string(),
            stage: "evaluation",
            exhaustion: Box::default(),
        };
        assert_eq!(outcome_rank(&oversized), RANK_INDETERMINATE);
        assert_eq!(outcome_rank(&exhausted), RANK_INDETERMINATE);
        assert_eq!(
            outcome_rank(&ResolvedCommandOutcome::Allow(None)),
            RANK_ALLOW
        );
    }

    mod top_level_dispatch_tests {
        use super::*;

        fn args(items: &[&str]) -> Vec<String> {
            items.iter().map(|item| (*item).to_string()).collect()
        }

        #[test]
        fn top_level_help_is_detected_before_subcommands() {
            assert!(top_level_flag_requested(
                &args(&["dcg", "--help"]),
                "--help",
                "-h"
            ));
            assert!(top_level_flag_requested(
                &args(&["dcg", "--no-color", "-h"]),
                "--help",
                "-h"
            ));
        }

        #[test]
        fn subcommand_help_is_left_for_clap() {
            assert!(!top_level_flag_requested(
                &args(&["dcg", "simulate", "--help"]),
                "--help",
                "-h"
            ));
            assert!(!top_level_flag_requested(
                &args(&["dcg", "--robot", "test", "-h"]),
                "--help",
                "-h"
            ));
        }

        #[test]
        fn update_version_flag_is_not_top_level_version() {
            assert!(!top_level_flag_requested(
                &args(&["dcg", "update", "--version", "v0.2.0"]),
                "--version",
                "-V"
            ));
            assert!(top_level_flag_requested(
                &args(&["dcg", "-vv", "--version"]),
                "--version",
                "-V"
            ));
        }

        #[test]
        fn top_level_agent_override_does_not_hide_global_flags() {
            assert!(top_level_flag_requested(
                &args(&["dcg", "--agent", "custom-agent", "--version"]),
                "--version",
                "-V"
            ));
            assert!(top_level_flag_requested(
                &args(&["dcg", "--agent=custom-agent", "--help"]),
                "--help",
                "-h"
            ));
        }

        #[test]
        fn subcommand_agent_override_is_left_for_clap() {
            assert!(!top_level_flag_requested(
                &args(&["dcg", "test", "--agent", "custom-agent", "--help"]),
                "--help",
                "-h"
            ));
        }
    }

    mod input_parsing_tests {
        use super::*;

        fn parse_and_get_command(json: &str) -> Option<String> {
            let hook_input: HookInput = serde_json::from_str(json).ok()?;
            hook::extract_command(&hook_input)
        }

        #[test]
        fn parses_valid_bash_input() {
            let json = r#"{"tool_name": "Bash", "tool_input": {"command": "git status"}}"#;
            assert_eq!(parse_and_get_command(json), Some("git status".to_string()));
        }

        #[test]
        fn rejects_non_bash_tool() {
            let json = r#"{"tool_name": "Read", "tool_input": {"command": "git status"}}"#;
            assert_eq!(parse_and_get_command(json), None);
        }

        #[test]
        fn parses_valid_copilot_input() {
            let json = r#"{"event":"pre-tool-use","toolName":"run_shell_command","toolInput":{"command":"git status"}}"#;
            assert_eq!(parse_and_get_command(json), Some("git status".to_string()));
        }

        #[test]
        fn rejects_missing_tool_name() {
            let json = r#"{"tool_input": {"command": "git status"}}"#;
            assert_eq!(parse_and_get_command(json), None);
        }

        #[test]
        fn rejects_missing_tool_input() {
            let json = r#"{"tool_name": "Bash"}"#;
            assert_eq!(parse_and_get_command(json), None);
        }

        #[test]
        fn rejects_missing_command() {
            let json = r#"{"tool_name": "Bash", "tool_input": {}}"#;
            assert_eq!(parse_and_get_command(json), None);
        }

        #[test]
        fn rejects_empty_command() {
            let json = r#"{"tool_name": "Bash", "tool_input": {"command": ""}}"#;
            assert_eq!(parse_and_get_command(json), None);
        }

        #[test]
        fn rejects_non_string_command() {
            let json = r#"{"tool_name": "Bash", "tool_input": {"command": 123}}"#;
            assert_eq!(parse_and_get_command(json), None);
        }

        #[test]
        fn rejects_invalid_json() {
            assert_eq!(parse_and_get_command("not json"), None);
            assert_eq!(parse_and_get_command("{invalid}"), None);
        }
    }

    mod history_entry_tests {
        use super::*;

        #[test]
        fn build_history_entry_uses_detected_agent_key() {
            let entry = build_history_entry(
                Agent::CodexCli.config_key(),
                "git status",
                "/tmp/project",
                HistoryOutcome::Allow,
                Duration::from_micros(42),
                None,
                None,
                None,
            );

            assert_eq!(entry.agent_type, "codex-cli");
            assert_eq!(entry.command, "git status");
            assert_eq!(entry.eval_duration_us, 42);
        }

        #[test]
        fn history_agent_type_prefers_definitive_hook_protocols() {
            assert_eq!(
                history_agent_type_for_protocol(hook::HookProtocol::Codex, &Agent::Unknown),
                "codex-cli"
            );
            assert_eq!(
                history_agent_type_for_protocol(hook::HookProtocol::Gemini, &Agent::Unknown),
                "gemini-cli"
            );
            assert_eq!(
                history_agent_type_for_protocol(hook::HookProtocol::Copilot, &Agent::Unknown),
                "copilot-cli"
            );
        }

        #[test]
        fn history_agent_type_preserves_detected_claude_compatible_agent() {
            let custom = Agent::Custom("internal-agent".to_string());

            assert_eq!(
                history_agent_type_for_protocol(hook::HookProtocol::ClaudeCompatible, &custom),
                "internal-agent"
            );
        }
    }

    mod deny_output_tests {
        use super::*;
        use destructive_command_guard::hook::{HookOutput, HookSpecificOutput};

        fn capture_deny_output(command: &str, reason: &str) -> HookOutput<'static> {
            HookOutput {
                hook_specific_output: HookSpecificOutput {
                    hook_event_name: "PreToolUse",
                    permission_decision: "deny",
                    permission_decision_reason: Cow::Owned(format!(
                        "BLOCKED by dcg\n\n\
                         Reason: {reason}\n\n\
                         Command: {command}\n\n\
                         If this operation is truly needed, ask the user for explicit \
                         permission and have them run the command manually."
                    )),
                    allow_once_code: None,
                    allow_once_full_hash: None,
                    rule_id: None,
                    pack_id: None,
                    severity: None,
                    confidence: None,
                    remediation: None,
                },
            }
        }

        #[test]
        fn deny_output_has_correct_structure() {
            let output = capture_deny_output("git reset --hard", "test reason");
            let json = serde_json::to_string(&output).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();

            assert_eq!(parsed["hookSpecificOutput"]["hookEventName"], "PreToolUse");
            assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny");
            assert!(
                parsed["hookSpecificOutput"]["permissionDecisionReason"]
                    .as_str()
                    .unwrap()
                    .contains("git reset --hard")
            );
            assert!(
                parsed["hookSpecificOutput"]["permissionDecisionReason"]
                    .as_str()
                    .unwrap()
                    .contains("test reason")
            );
        }

        #[test]
        fn deny_output_is_valid_json() {
            let output = capture_deny_output("rm -rf /", "dangerous");
            let json = serde_json::to_string(&output).unwrap();
            assert!(serde_json::from_str::<serde_json::Value>(&json).is_ok());
        }
    }

    /// Regression tests for git_safety_guard-99e.1 (BUG: Non-core packs unreachable)
    ///
    /// These tests verify that when non-core packs (docker, kubectl, etc.) are enabled,
    /// their commands actually reach the pack checking logic and get blocked appropriately.
    ///
    /// The bug was that `global_quick_reject` only checked for "git" and "rm" keywords,
    /// causing all non-git/rm commands to be allowed before reaching pack checks.
    mod pack_reachability_tests {
        use super::*;
        use std::collections::HashSet;

        /// Test that `pack_aware_quick_reject` does NOT reject docker commands
        /// when docker keywords are in the enabled keywords list.
        #[test]
        fn pack_aware_quick_reject_allows_docker_when_enabled() {
            // Docker pack keywords
            let docker_keywords: Vec<&str> = vec!["docker", "prune", "rmi", "volume"];

            // Commands that should NOT be rejected (contain docker keywords)
            assert!(
                !pack_aware_quick_reject("docker system prune", &docker_keywords),
                "docker system prune should NOT be quick-rejected when docker pack enabled"
            );
            assert!(
                !pack_aware_quick_reject("docker volume prune", &docker_keywords),
                "docker volume prune should NOT be quick-rejected when docker pack enabled"
            );
            assert!(
                !pack_aware_quick_reject("docker ps", &docker_keywords),
                "docker ps should NOT be quick-rejected when docker pack enabled"
            );
            assert!(
                !pack_aware_quick_reject("docker rmi -f myimage", &docker_keywords),
                "docker rmi should NOT be quick-rejected when docker pack enabled"
            );

            // Commands that SHOULD be rejected (no docker keywords)
            assert!(
                pack_aware_quick_reject("ls -la", &docker_keywords),
                "ls should be quick-rejected (no docker keywords)"
            );
            assert!(
                pack_aware_quick_reject("cargo build", &docker_keywords),
                "cargo should be quick-rejected (no docker keywords)"
            );
        }

        /// Test that `pack_aware_quick_reject` does NOT reject kubectl commands
        /// when kubectl keywords are in the enabled keywords list.
        #[test]
        fn pack_aware_quick_reject_allows_kubectl_when_enabled() {
            // kubectl pack keywords (from kubernetes/kubectl.rs)
            let kubectl_keywords: Vec<&str> = vec!["kubectl", "delete", "drain", "cordon", "taint"];

            // Commands that should NOT be rejected
            assert!(
                !pack_aware_quick_reject("kubectl delete namespace foo", &kubectl_keywords),
                "kubectl delete should NOT be quick-rejected when kubectl pack enabled"
            );
            assert!(
                !pack_aware_quick_reject("kubectl get pods", &kubectl_keywords),
                "kubectl get should NOT be quick-rejected when kubectl pack enabled"
            );

            // Commands that SHOULD be rejected
            assert!(
                pack_aware_quick_reject("ls -la", &kubectl_keywords),
                "ls should be quick-rejected (no kubectl keywords)"
            );
        }

        /// Test that the pack registry correctly blocks docker system prune
        /// when the containers.docker pack is enabled.
        #[test]
        fn registry_blocks_docker_prune_when_pack_enabled() {
            let mut enabled = HashSet::new();
            enabled.insert("containers.docker".to_string());

            let result = REGISTRY.check_command("docker system prune", &enabled);
            assert!(
                result.blocked,
                "docker system prune should be blocked when containers.docker pack is enabled"
            );
            assert_eq!(
                result.pack_id.as_deref(),
                Some("containers.docker"),
                "Block should be attributed to containers.docker pack"
            );
        }

        /// Test that docker ps is allowed (safe pattern) even when docker pack enabled.
        #[test]
        fn registry_allows_docker_ps_when_pack_enabled() {
            let mut enabled = HashSet::new();
            enabled.insert("containers.docker".to_string());

            let result = REGISTRY.check_command("docker ps", &enabled);
            assert!(
                !result.blocked,
                "docker ps should be allowed (safe pattern) even when containers.docker pack enabled"
            );
        }

        /// Test that docker system prune is NOT blocked when docker pack is disabled.
        #[test]
        fn registry_allows_docker_prune_when_pack_disabled() {
            // Only core pack enabled (default)
            let mut enabled = HashSet::new();
            enabled.insert("core".to_string());

            let result = REGISTRY.check_command("docker system prune", &enabled);
            assert!(
                !result.blocked,
                "docker system prune should be allowed when containers.docker pack is NOT enabled"
            );
        }

        /// Test that kubectl delete namespace is blocked when kubectl pack enabled.
        #[test]
        fn registry_blocks_kubectl_delete_namespace_when_pack_enabled() {
            let mut enabled = HashSet::new();
            enabled.insert("kubernetes.kubectl".to_string());

            let result = REGISTRY.check_command("kubectl delete namespace production", &enabled);
            assert!(
                result.blocked,
                "kubectl delete namespace should be blocked when kubernetes.kubectl pack is enabled"
            );
            assert_eq!(
                result.pack_id.as_deref(),
                Some("kubernetes.kubectl"),
                "Block should be attributed to kubernetes.kubectl pack"
            );
        }

        /// Test that enabling a category enables all sub-packs.
        #[test]
        fn registry_expands_category_to_subpacks() {
            let mut enabled = HashSet::new();
            enabled.insert("containers".to_string()); // Category, not specific pack

            let result = REGISTRY.check_command("docker system prune", &enabled);
            assert!(
                result.blocked,
                "docker system prune should be blocked when 'containers' category is enabled"
            );
        }

        /// Test that `collect_enabled_keywords` includes docker keywords when docker pack enabled.
        #[test]
        fn collect_enabled_keywords_includes_docker() {
            let mut enabled = HashSet::new();
            enabled.insert("containers.docker".to_string());

            let keywords = REGISTRY.collect_enabled_keywords(&enabled);

            assert!(
                keywords.contains(&"docker"),
                "Enabled keywords should include 'docker' when containers.docker pack is enabled"
            );
            // "prune" is NOT a keyword for containers.docker (it would trigger on git prune)
            // assert!(
            //    keywords.contains(&"prune"),
            //    "Enabled keywords should include 'prune' when containers.docker pack is enabled"
            // );
        }

        /// Integration test: full pipeline blocks docker prune with pack enabled.
        /// This simulates what happens in hook mode when docker pack is enabled.
        #[test]
        fn full_pipeline_blocks_docker_prune_with_pack_enabled() {
            let command = "docker system prune";

            // Simulate config with docker pack enabled
            let mut enabled_packs = HashSet::new();
            enabled_packs.insert("core".to_string());
            enabled_packs.insert("containers.docker".to_string());

            // Collect keywords from enabled packs
            let enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);

            // Step 1: pack_aware_quick_reject should NOT reject this command
            assert!(
                !pack_aware_quick_reject(command, &enabled_keywords),
                "docker system prune should NOT be quick-rejected with docker pack enabled"
            );

            // Step 2: Normalize command
            let normalized = normalize_command(command);

            // Step 3: Check against pack registry (should block)
            let result = REGISTRY.check_command(&normalized, &enabled_packs);
            assert!(
                result.blocked,
                "docker system prune should be blocked by pack registry"
            );
            assert_eq!(
                result.pack_id.as_deref(),
                Some("containers.docker"),
                "Block should be from containers.docker pack"
            );
        }

        /// Integration test: full pipeline allows docker ps with pack enabled.
        #[test]
        fn full_pipeline_allows_docker_ps_with_pack_enabled() {
            let command = "docker ps";

            let mut enabled_packs = HashSet::new();
            enabled_packs.insert("core".to_string());
            enabled_packs.insert("containers.docker".to_string());

            let enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);

            // Should NOT be quick-rejected
            assert!(
                !pack_aware_quick_reject(command, &enabled_keywords),
                "docker ps should NOT be quick-rejected"
            );

            let normalized = normalize_command(command);
            let result = REGISTRY.check_command(&normalized, &enabled_packs);

            assert!(
                !result.blocked,
                "docker ps should be allowed (matches safe pattern)"
            );
        }
    }

    mod agent_profile_hook_tests {
        use super::*;
        use destructive_command_guard::allowlist::{
            AllowEntry, AllowSelector, AllowlistFile, AllowlistLayer, LoadedAllowlistLayer, RuleId,
        };
        use destructive_command_guard::config::AgentProfile;
        use destructive_command_guard::evaluator::EvaluationResult;
        use std::collections::HashMap;
        use std::path::PathBuf;

        fn project_allowlist_for_rule(rule: &str) -> LayeredAllowlist {
            LayeredAllowlist {
                layers: vec![LoadedAllowlistLayer {
                    layer: AllowlistLayer::Project,
                    path: PathBuf::from("project-allowlist.toml"),
                    file: AllowlistFile {
                        entries: vec![AllowEntry {
                            selector: AllowSelector::Rule(
                                RuleId::parse(rule).expect("rule id should parse"),
                            ),
                            reason: "project override".to_string(),
                            added_by: None,
                            added_at: None,
                            expires_at: None,
                            ttl: None,
                            session: None,
                            session_id: None,
                            context: None,
                            conditions: HashMap::new(),
                            environments: Vec::new(),
                            paths: None,
                            risk_acknowledged: false,
                        }],
                        errors: Vec::new(),
                    },
                }],
            }
        }

        fn evaluate_with_agent(config: &Config, agent: &Agent, command: &str) -> EvaluationResult {
            let enabled_packs = config.enabled_pack_ids_for_agent(agent);
            let enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
            let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
            let keyword_index = REGISTRY.build_enabled_keyword_index(&ordered_packs);
            let compiled_overrides = config.overrides.compile();
            let allowlists =
                config.apply_agent_allowlist_profile(agent, LayeredAllowlist::default());

            evaluate_command_with_pack_order_deadline_at_path(
                command,
                &enabled_keywords,
                &ordered_packs,
                keyword_index.as_ref(),
                &compiled_overrides,
                &allowlists,
                &config.heredoc_settings(),
                None,
                None,
                None,
            )
        }

        #[test]
        fn hook_agent_disabled_allowlist_ignores_base_and_agent_entries() {
            let mut config = Config::default();
            config.agents.profiles.insert(
                "unknown".to_string(),
                AgentProfile {
                    disabled_allowlist: true,
                    additional_allowlist: vec!["git reset --hard".to_string()],
                    ..Default::default()
                },
            );

            let allowlists = config.apply_agent_allowlist_profile(
                &Agent::Unknown,
                project_allowlist_for_rule("core.git:reset-hard"),
            );

            assert!(
                allowlists.layers.is_empty(),
                "disabled_allowlist should suppress project/user/system and agent entries"
            );

            let compiled_overrides = config.overrides.compile();
            let result = destructive_command_guard::evaluate_command(
                "git reset --hard",
                &config,
                &["git"],
                &compiled_overrides,
                &allowlists,
            );

            assert_eq!(result.decision, EvaluationDecision::Deny);
            assert!(result.allowlist_override.is_none());
        }

        #[test]
        fn hook_agent_additional_allowlist_allows_exact_command() {
            let mut config = Config::default();
            config.agents.profiles.insert(
                "claude-code".to_string(),
                AgentProfile {
                    additional_allowlist: vec!["git reset --hard".to_string()],
                    ..Default::default()
                },
            );

            let allowlists = config
                .apply_agent_allowlist_profile(&Agent::ClaudeCode, LayeredAllowlist::default());
            let compiled_overrides = config.overrides.compile();
            let result = destructive_command_guard::evaluate_command(
                "git reset --hard",
                &config,
                &["git"],
                &compiled_overrides,
                &allowlists,
            );

            assert_eq!(result.decision, EvaluationDecision::Allow);
            assert_eq!(allowlists.layers[0].layer, AllowlistLayer::Agent);
        }

        #[test]
        fn hook_agent_extra_packs_participate_in_evaluation() {
            let mut config = Config::default();
            config.agents.profiles.insert(
                "unknown".to_string(),
                AgentProfile {
                    extra_packs: vec!["containers.docker".to_string()],
                    ..Default::default()
                },
            );

            let result = evaluate_with_agent(&config, &Agent::Unknown, "docker system prune");

            assert_eq!(result.decision, EvaluationDecision::Deny);
            assert_eq!(
                result
                    .pattern_info
                    .as_ref()
                    .and_then(|info| info.pack_id.as_deref()),
                Some("containers.docker")
            );
        }

        #[test]
        fn hook_agent_disabled_packs_are_removed_from_evaluation() {
            let mut config = Config::default();
            config.packs.enabled = vec!["containers.docker".to_string()];
            config.agents.profiles.insert(
                "unknown".to_string(),
                AgentProfile {
                    disabled_packs: vec!["containers".to_string()],
                    ..Default::default()
                },
            );

            let result = evaluate_with_agent(&config, &Agent::Unknown, "docker system prune");

            assert_eq!(result.decision, EvaluationDecision::Allow);
            assert!(result.pattern_info.is_none());
        }

        #[test]
        fn hook_agent_cannot_disable_mandatory_core_packs() {
            let mut config = Config::default();
            config.agents.profiles.insert(
                "unknown".to_string(),
                AgentProfile {
                    disabled_packs: vec!["core".to_string(), "core.git".to_string()],
                    ..Default::default()
                },
            );

            let result = evaluate_with_agent(&config, &Agent::Unknown, "git reset --hard HEAD~1");

            assert_eq!(result.decision, EvaluationDecision::Deny);
            assert_eq!(
                result
                    .pattern_info
                    .as_ref()
                    .and_then(|info| info.pack_id.as_deref()),
                Some("core.git")
            );
        }
    }

    // ========================================================================
    // Input size limit tests (git_safety_guard-99e.10)
    // ========================================================================

    mod input_limit_tests {
        use super::*;

        #[test]
        fn config_default_limits() {
            let config = Config::default();
            // Verify defaults are set correctly
            assert_eq!(config.general.max_hook_input_bytes(), 256 * 1024);
            assert_eq!(config.general.max_command_bytes(), 64 * 1024);
            assert_eq!(config.general.max_findings_per_command(), 100);
        }

        #[test]
        fn config_custom_limits() {
            let mut config = Config::default();
            config.general.max_hook_input_bytes = Some(128 * 1024);
            config.general.max_command_bytes = Some(32 * 1024);
            config.general.max_findings_per_command = Some(50);

            assert_eq!(config.general.max_hook_input_bytes(), 128 * 1024);
            assert_eq!(config.general.max_command_bytes(), 32 * 1024);
            assert_eq!(config.general.max_findings_per_command(), 50);
        }

        #[test]
        #[allow(clippy::assertions_on_constants)]
        fn default_constants_are_reasonable() {
            use destructive_command_guard::config::{
                DEFAULT_MAX_COMMAND_BYTES, DEFAULT_MAX_FINDINGS_PER_COMMAND,
                DEFAULT_MAX_HOOK_INPUT_BYTES,
            };
            // Verify constants are reasonable sizes (compile-time validations)
            assert!(DEFAULT_MAX_HOOK_INPUT_BYTES >= 64 * 1024); // At least 64KB
            assert!(DEFAULT_MAX_HOOK_INPUT_BYTES <= 1024 * 1024); // At most 1MB
            assert!(DEFAULT_MAX_COMMAND_BYTES >= 16 * 1024); // At least 16KB
            assert!(DEFAULT_MAX_COMMAND_BYTES <= 256 * 1024); // At most 256KB
            assert!(DEFAULT_MAX_FINDINGS_PER_COMMAND >= 10); // At least 10
            assert!(DEFAULT_MAX_FINDINGS_PER_COMMAND <= 1000); // At most 1000
        }
    }

    mod shutdown_registry_tests {
        use super::*;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[test]
        fn registered_actions_all_run_on_shutdown_invocation() {
            // Each registered closure increments a shared counter. We verify
            // BOTH ran (after - before >= 2) without depending on ordering
            // between this test and other tests that may have registered
            // actions in the same process — the registry is process-wide.
            let counter = Arc::new(AtomicUsize::new(0));

            let c1 = Arc::clone(&counter);
            register_shutdown_action(move || {
                c1.fetch_add(1, Ordering::SeqCst);
            });
            let c2 = Arc::clone(&counter);
            register_shutdown_action(move || {
                c2.fetch_add(1, Ordering::SeqCst);
            });

            let before = counter.load(Ordering::SeqCst);
            run_shutdown_actions();
            let after = counter.load(Ordering::SeqCst);

            assert!(
                after - before >= 2,
                "both registered actions must run; before={before} after={after}"
            );
        }

        #[test]
        fn run_shutdown_actions_continues_after_panicking_action() {
            // git_safety_guard-i5gd defense: a buggy or panicking flush
            // closure must not skip subsequent registered actions. We
            // register a panicker and a counter-incrementer; after the
            // panic-catching shutdown invocation the counter must have
            // advanced, proving the second action ran.
            let counter = Arc::new(AtomicUsize::new(0));

            register_shutdown_action(|| {
                panic!("simulated flush failure");
            });
            let c = Arc::clone(&counter);
            register_shutdown_action(move || {
                c.fetch_add(1, Ordering::SeqCst);
            });

            let before = counter.load(Ordering::SeqCst);
            run_shutdown_actions();
            let after = counter.load(Ordering::SeqCst);

            assert!(
                after > before,
                "panicking action must not block subsequent ones; before={before} after={after}"
            );
        }

        #[test]
        fn oversized_scan_windows_rejects_rebind_and_cross_window_bindings_fe5() {
            let pad = "a".repeat(70 * 1024);

            // Rebinding an inert head with whitespace before `()` must fail closed.
            let fn_rebind = format!("echo  () {{ eval \"$1\"; }}; echo '{pad}'");
            assert!(
                !oversized_command_windows_complete(
                    &fn_rebind,
                    destructive_command_guard::normalize::ShellDialect::Posix,
                ),
                "rebound POSIX function head must fail closed"
            );

            // PowerShell alias rebind `sal echo iex` must fail closed.
            let ps_rebind = format!("sal echo iex; echo '{pad}'");
            assert!(
                !oversized_command_windows_complete(
                    &ps_rebind,
                    destructive_command_guard::normalize::ShellDialect::PowerShell,
                ),
                "PowerShell `sal` rebind must fail closed"
            );

            // Cross-window variable assignment + later expansion must fail closed.
            let comment_pad = "# ".to_string() + &"x".repeat(70 * 1024);
            let split_binding = format!("d=mkfs.ext4\n{comment_pad}\n$d /dev/sda");
            assert!(
                !oversized_command_windows_complete(
                    &split_binding,
                    destructive_command_guard::normalize::ShellDialect::Posix,
                ),
                "cross-window assignment + expansion must not claim complete coverage"
            );

            // Whitespace inside function parens must fail closed.
            let spaced_fn = format!("echo ( ) {{ eval \"$1\"; }}; echo '{pad}'");
            assert!(
                !oversized_command_windows_complete(
                    &spaced_fn,
                    destructive_command_guard::normalize::ShellDialect::Posix,
                ),
                "POSIX function rebind with spaces inside parens must fail closed"
            );

            // Unspaced separator before POSIX dot-source must fail closed.
            let tight_dot = format!("true;. /tmp/helper; echo '{pad}'");
            assert!(
                !oversized_command_windows_complete(
                    &tight_dot,
                    destructive_command_guard::normalize::ShellDialect::Posix,
                ),
                "POSIX dot-source without space after separator must fail closed"
            );

            // Cross-window equals-free binding (printf -v) + later expansion must fail closed.
            let printf_binding = format!("printf -v d mkfs.ext4\n{comment_pad}\n$d /dev/sda");
            assert!(
                !oversized_command_windows_complete(
                    &printf_binding,
                    destructive_command_guard::normalize::ShellDialect::Posix,
                ),
                "cross-window printf -v binding + expansion must fail closed"
            );

            // Benign negative: oversized metacharacter-free literal echo keeps complete coverage.
            let benign_echo = format!("echo '{pad}'");
            assert!(
                oversized_command_windows_complete(
                    &benign_echo,
                    destructive_command_guard::normalize::ShellDialect::Posix,
                ),
                "benign oversized literal echo must stay complete"
            );
        }

        fn oversized_command_windows_complete(
            command: &str,
            dialect: destructive_command_guard::normalize::ShellDialect,
        ) -> bool {
            let mut windows = Vec::new();
            push_oversized_scan_windows_for_dialect(&mut windows, command, 65_536, dialect)
        }
    }
}
