//! dcg's evaluator as a wasm32-wasip1 reactor, for the website's live demos.
//!
//! The module exports three functions and keeps its state between calls, so
//! the packs, regexes and grammars are built once per page:
//!
//! * `dcg_alloc(len) -> ptr` reserves `len` bytes for a request;
//! * `dcg_call(ptr, len) -> u64` answers the JSON request at `ptr..ptr+len`
//!   and returns the response's address in the high 32 bits and its length in
//!   the low 32 bits;
//! * `dcg_free(ptr, len)` releases a request or a response.
//!
//! A request is one JSON object with an `op`:
//!
//! * `{"op":"test","command":"…","dialect":"posix"|"ps"|"cmd","packs":[…]}`
//!   answers what `dcg test --format json --dialect D --with-packs P -- CMD`
//!   prints;
//! * `{"op":"explain", …same fields}` answers `dcg explain --format json`;
//! * `{"op":"scan","root":"/repo","packs":[…]}` answers
//!   `dcg scan --format json --paths .` run in `root`, a directory the host
//!   has filled through its WASI file system;
//! * `{"op":"packs","packs":[…]}` answers `dcg packs --format json`;
//! * `{"op":"version"}` names the dcg release this module was built from;
//! * `{"op":"xray", …same fields as test}` shows how dcg reads the command
//!   (see xray.rs), with `test`'s verdict;
//! * `{"op":"batch","items":[{"cmd":"…","dialect":"…","packs":[…]}]}`
//!   evaluates many commands in one call and answers each compactly.
//!
//! Every answer is the CLI's JSON object with one more key, `elapsed_us`: the
//! time the request took inside the module. A request that cannot be answered
//! gets `{"error":"…"}`. The last two have no CLI counterpart; their verdicts
//! are `test`'s, field for field.
//!
//! The handlers below follow `src/cli.rs` step for step and call the same
//! library functions, because the CLI module itself is built only natively
//! (it needs a terminal, SQLite and a process). The output structs that live
//! in `cli.rs` are mirrored here field for field; `web/src/engine-parity.ts`
//! compares this module's JSON with the native binary's to keep them equal.

mod xray;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use destructive_command_guard::agent::{DetectionMethod, detect_agent_with_details};
use destructive_command_guard::config::{CompiledOverrides, Config, HeredocSettings};
use destructive_command_guard::evaluator::{
    EvaluationDecision, EvaluationResult, MatchSource, PatternMatch,
    evaluate_command_with_pack_order_deadline_at_path_in_dialect,
};
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::{
    DecisionMode, EnabledKeywordIndex, ExternalPackStore, REGISTRY, Severity, get_external_packs,
    load_external_packs,
};
use destructive_command_guard::scan::{
    ScanEvalContext, ScanFailOn, ScanFormat, ScanOptions, ScanRedactMode, scan_paths,
};
use destructive_command_guard::trace::{AllowlistInfo, MatchInfo, TraceCollector, TraceDetails};
use destructive_command_guard::{allowlist::LayeredAllowlist, load_default_allowlists};
use serde::{Deserialize, Serialize};

/// The product release this module was built from (see build.rs).
const DCG_VERSION: &str = env!("DCG_VERSION");

/// `cli::TEST_OUTPUT_SCHEMA_VERSION`.
const TEST_OUTPUT_SCHEMA_VERSION: u32 = 1;

/// `cli::INDETERMINATE_REASON`.
const INDETERMINATE_REASON: &str = "Safety evaluation did not complete within the analysis budget";

/// Where `scan` looks when the request names no root.
const DEFAULT_SCAN_ROOT: &str = "/repo";

// ---------------------------------------------------------------------------
// The exported ABI
// ---------------------------------------------------------------------------

/// Reserve `len` bytes in linear memory for the host to write a request into.
#[unsafe(no_mangle)]
pub extern "C" fn dcg_alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0_u8; len].into_boxed_slice()).cast()
}

/// Release a buffer from `dcg_alloc` or a response from `dcg_call`.
///
/// # Safety
///
/// `ptr` and `len` must describe exactly one live buffer this module handed
/// out, and the host must not touch it afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dcg_free(ptr: *mut u8, len: usize) {
    // SAFETY: the caller passes back a pointer and length that came from a
    // leaked `Box<[u8]>` of exactly that length (`dcg_alloc` or `respond`).
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) });
}

/// Answer the JSON request at `ptr..ptr+len`; see the module documentation.
///
/// # Safety
///
/// `ptr..ptr+len` must be readable memory, normally a buffer from
/// `dcg_alloc` that the host has filled. The module does not free it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dcg_call(ptr: *const u8, len: usize) -> u64 {
    // SAFETY: the caller guarantees the range is readable for this call.
    let request = unsafe { std::slice::from_raw_parts(ptr, len) };
    let response = handle(request);
    let bytes = Box::into_raw(response.into_bytes().into_boxed_slice());
    // wasm32 pointers and lengths are 32 bits, so both fit in one u64.
    let (out_ptr, out_len) = (bytes.cast::<u8>() as usize as u64, bytes.len() as u64);
    (out_ptr << 32) | out_len
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Request {
    Test {
        command: String,
        dialect: Dialect,
        #[serde(default)]
        packs: Vec<String>,
    },
    Explain {
        command: String,
        dialect: Dialect,
        #[serde(default)]
        packs: Vec<String>,
    },
    Scan {
        #[serde(default)]
        root: Option<String>,
        #[serde(default)]
        packs: Vec<String>,
    },
    Packs {
        #[serde(default)]
        packs: Vec<String>,
    },
    Version,
    Xray {
        command: String,
        dialect: Dialect,
        #[serde(default)]
        packs: Vec<String>,
    },
    Batch {
        items: Vec<BatchItem>,
    },
}

#[derive(Deserialize)]
struct BatchItem {
    #[serde(alias = "command")]
    cmd: String,
    #[serde(default)]
    dialect: Option<Dialect>,
    #[serde(default)]
    packs: Vec<String>,
}

/// `cli::DialectArg` without `unknown`: the site always knows which shell a
/// command is for, as the hook does, and the all-dialect union exists only to
/// diagnose commands whose shell nobody named.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
enum Dialect {
    #[serde(alias = "bash", alias = "sh")]
    #[serde(rename = "posix")]
    Posix,
    #[serde(alias = "pwsh", alias = "powershell")]
    #[serde(rename = "ps")]
    Ps,
    #[serde(rename = "cmd")]
    Cmd,
}

impl Dialect {
    /// `cli::DialectArg::is_windows_payload` for the dialects above.
    const fn is_windows_payload(self) -> bool {
        matches!(self, Self::Ps | Self::Cmd)
    }

    const fn shell(self) -> ShellDialect {
        match self {
            Self::Posix => ShellDialect::Posix,
            Self::Ps => ShellDialect::PowerShell,
            Self::Cmd => ShellDialect::Cmd,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Posix => "posix",
            Self::Ps => "ps",
            Self::Cmd => "cmd",
        }
    }
}

/// A CLI answer with the time it took inside the module after it.
#[derive(Serialize)]
struct Timed<T> {
    #[serde(flatten)]
    body: T,
    elapsed_us: u64,
}

#[derive(Serialize)]
struct ErrorOutput {
    error: String,
}

#[derive(Serialize)]
struct VersionOutput {
    dcg_version: &'static str,
}

fn handle(request: &[u8]) -> String {
    let started = Instant::now();
    let answer = match serde_json::from_slice::<Request>(request) {
        Ok(request) => answer(request, started),
        Err(error) => Err(format!("bad request: {error}")),
    };
    answer.unwrap_or_else(|error| {
        serde_json::to_string(&ErrorOutput { error }).expect("a string serializes")
    })
}

fn answer(request: Request, started: Instant) -> Result<String, String> {
    let config = config()?;
    let timed = |body: Result<serde_json::Value, String>| {
        let body = body?;
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        serde_json::to_string(&Timed { body, elapsed_us }).map_err(|e| e.to_string())
    };
    match request {
        Request::Test {
            command,
            dialect,
            packs,
        } => timed(to_value(test_command(config, &command, packs, dialect))),
        Request::Explain {
            command,
            dialect,
            packs,
        } => timed(to_value(explain_command(config, &command, packs, dialect))),
        Request::Scan { root, packs } => timed(scan_command(
            config,
            Path::new(root.as_deref().unwrap_or(DEFAULT_SCAN_ROOT)),
            packs,
        )),
        Request::Packs { packs } => timed(to_value(list_packs(config, packs))),
        Request::Version => timed(to_value(VersionOutput {
            dcg_version: DCG_VERSION,
        })),
        Request::Xray {
            command,
            dialect,
            packs,
        } => timed(to_value(xray::xray(config, &command, packs, dialect))),
        Request::Batch { items } => timed(to_value(batch(config, items))),
    }
}

fn to_value(body: impl Serialize) -> Result<serde_json::Value, String> {
    serde_json::to_value(body).map_err(|e| e.to_string())
}

/// The configuration every request starts from, loaded once as `dcg` loads it
/// at startup (`cli::run_command`), from the environment the host gives the
/// module. The site's host gives no config files, so this is a fresh install's
/// configuration.
fn config() -> Result<&'static Config, String> {
    static CONFIG: OnceLock<Result<Config, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            // A WASI program starts in "/". The host names the directory the
            // commands run in as `PWD`, the way a shell would, and both the
            // project config lookup and every path-aware rule read it.
            if let Some(dir) = std::env::var_os("PWD") {
                std::env::set_current_dir(&dir).map_err(|e| format!("PWD {dir:?}: {e}"))?;
            }
            // main.rs: `--robot` is off and suggestions are on by default.
            destructive_command_guard::output::init_robot_mode(false);
            destructive_command_guard::output::init_suggestions(true);
            let config = Config::load();
            if let Some(error) = config.configuration_error() {
                return Err(format!("configuration error: {error}"));
            }
            destructive_command_guard::output::install_theme_config(&config);
            Ok(config)
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// `config` with `packs` appended to `packs.enabled`, as `--with-packs` does.
fn with_packs(config: &Config, packs: Vec<String>) -> Config {
    let mut modified = config.clone();
    modified.packs.enabled.extend(packs);
    modified
}

// ---------------------------------------------------------------------------
// test: cli::test_command with --format json, no --robot, no --force, no
// --enforce-budget, no heredoc flags and no --command-cwd.
// ---------------------------------------------------------------------------

/// `cli::TestOutput`.
#[derive(Serialize)]
struct TestOutput {
    schema_version: u32,
    dcg_version: String,
    robot_mode: bool,
    command: String,
    decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pack_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pattern_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    explanation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_span: Option<(usize, usize)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allowlist: Option<AllowlistOverrideInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent: Option<AgentInfo>,
    // `dialect_divergence` is reported only for `--dialect unknown`, which
    // this module does not take.
}

/// `cli::AllowlistOverrideInfo`.
#[derive(Serialize)]
struct AllowlistOverrideInfo {
    layer: String,
    reason: String,
}

/// `cli::AgentInfo`.
#[derive(Clone, Serialize)]
struct AgentInfo {
    detected: String,
    trust_level: String,
    detection_method: String,
}

/// What `cli::test_command` derives from the configuration before it
/// evaluates anything. A `test` request builds one; a `batch` builds one per
/// distinct pack list and shell, because none of it depends on the command.
struct Prepared {
    config: Config,
    dialect: Dialect,
    heredoc_settings: HeredocSettings,
    compiled_overrides: CompiledOverrides,
    allowlists: LayeredAllowlist,
    enabled_keywords: Vec<&'static str>,
    ordered_packs: Vec<String>,
    keyword_index: Option<EnabledKeywordIndex>,
    agent_info: AgentInfo,
    project_path: Option<PathBuf>,
}

impl Prepared {
    fn new(config: &Config, packs: Vec<String>, dialect: Dialect) -> Self {
        let cli_extra_packs = packs.clone();
        let effective_config = with_packs(config, packs);
        let heredoc_settings = effective_config.heredoc_settings();
        let compiled_overrides = effective_config.overrides.compile();
        let external_paths = effective_config.packs.expand_custom_paths();
        let external_store = load_external_packs(&external_paths);

        let detection = detect_agent_with_details();
        let trust_level = effective_config.trust_level_for_agent(&detection.agent);
        let agent_info = AgentInfo {
            detected: detection.agent.config_key().to_string(),
            trust_level: format!("{trust_level:?}").to_lowercase(),
            detection_method: match detection.method {
                DetectionMethod::Environment => "environment_variable",
                DetectionMethod::Explicit => "explicit",
                DetectionMethod::Process => "process",
                DetectionMethod::None => "none",
            }
            .to_string(),
        };

        let mut enabled_packs = effective_config
            .enabled_pack_ids_for_agent_and_payload(&detection.agent, dialect.is_windows_payload());
        let allowlists = effective_config
            .apply_agent_allowlist_profile(&detection.agent, load_default_allowlists());
        enabled_packs.extend(
            effective_config.enabled_external_pack_ids(external_store, Some(&detection.agent)),
        );
        enabled_packs.extend(cli_extra_packs);

        let mut enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
        let mut ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
        let has_external_packs = external_store.extend_evaluation(
            &enabled_packs,
            &mut enabled_keywords,
            &mut ordered_packs,
        );
        let keyword_index = if has_external_packs {
            None
        } else {
            REGISTRY.build_enabled_keyword_index(&ordered_packs)
        };

        Self {
            config: effective_config,
            dialect,
            heredoc_settings,
            compiled_overrides,
            allowlists,
            enabled_keywords,
            ordered_packs,
            keyword_index,
            agent_info,
            project_path: std::env::current_dir().ok(),
        }
    }

    /// The evaluation `dcg test` runs, with the policy mode it resolves.
    fn evaluate(&self, command: &str) -> (EvaluationResult, Option<DecisionMode>) {
        let evaluate = |command: &str, allowlists: &LayeredAllowlist| {
            evaluate_command_with_pack_order_deadline_at_path_in_dialect(
                command,
                &self.enabled_keywords,
                &self.ordered_packs,
                self.keyword_index.as_ref(),
                &self.compiled_overrides,
                allowlists,
                &self.heredoc_settings,
                None,
                self.project_path.as_deref(),
                None,
                self.dialect.shell(),
            )
        };
        let mut result = destructive_command_guard::evaluator::escalate_masked_findings(
            &self.config,
            command,
            &self.allowlists,
            evaluate(command, &self.allowlists),
            evaluate,
        );
        result.record_and_graduate(command, &self.config.response);
        let resolved_mode = destructive_command_guard::evaluator::resolve_effective_mode(
            &self.config,
            command,
            &result,
        );
        // The CLI exits after one command; here the next request must not see
        // this one's notes about configured target exemptions.
        drop(destructive_command_guard::config::take_rule_target_suppressions());
        (result, resolved_mode)
    }
}

fn test_command(
    config: &Config,
    command: &str,
    packs: Vec<String>,
    dialect: Dialect,
) -> TestOutput {
    let prepared = Prepared::new(config, packs, dialect);
    let (result, resolved_mode) = prepared.evaluate(command);
    test_output(command, &result, resolved_mode, &prepared.agent_info)
}

// ---------------------------------------------------------------------------
// batch: many `test` requests in one call, answered compactly.
// ---------------------------------------------------------------------------

/// One command's verdict: `test`'s fields that a gauntlet or a histogram
/// needs, plus the span in UTF-16 code units and the command's own time.
#[derive(Serialize)]
struct BatchResult {
    decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_span: Option<(usize, usize)>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span16: Option<(usize, usize)>,
    elapsed_us: u64,
}

#[derive(Serialize)]
struct BatchOutput {
    results: Vec<BatchResult>,
}

/// Each item is evaluated exactly as `test` evaluates it; only the setup that
/// does not depend on the command is shared between items with the same packs
/// and shell.
fn batch(config: &Config, items: Vec<BatchItem>) -> BatchOutput {
    let mut prepared: Vec<(Vec<String>, Dialect, Prepared)> = Vec::new();
    let mut results = Vec::with_capacity(items.len());
    for item in items {
        let dialect = item.dialect.unwrap_or(Dialect::Posix);
        let index = match prepared
            .iter()
            .position(|(packs, d, _)| *d == dialect && *packs == item.packs)
        {
            Some(index) => index,
            None => {
                let ready = Prepared::new(config, item.packs.clone(), dialect);
                prepared.push((item.packs, dialect, ready));
                prepared.len() - 1
            }
        };
        let context = &prepared[index].2;
        // Timed from here, so the shared setup is not charged to whichever
        // command happened to need it first.
        let started = Instant::now();
        let (result, resolved_mode) = context.evaluate(&item.cmd);
        let output = test_output(&item.cmd, &result, resolved_mode, &context.agent_info);
        let utf16 = xray::Utf16::new(&item.cmd);
        results.push(BatchResult {
            decision: output.decision,
            rule_id: output.rule_id,
            severity: output.severity,
            span16: output.matched_span.map(|(s, e)| utf16.range(s, e)),
            matched_span: output.matched_span,
            elapsed_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        });
    }
    BatchOutput { results }
}

/// The JSON `cli::test_command` prints for an evaluated command.
fn test_output(
    command: &str,
    result: &EvaluationResult,
    resolved_mode: Option<DecisionMode>,
    agent_info: &AgentInfo,
) -> TestOutput {
    let base = |decision: String| TestOutput {
        schema_version: TEST_OUTPUT_SCHEMA_VERSION,
        dcg_version: DCG_VERSION.to_string(),
        robot_mode: false,
        command: command.to_string(),
        decision,
        mode: None,
        rule_id: None,
        pack_id: None,
        pattern_name: None,
        reason: None,
        explanation: None,
        source: None,
        matched_span: None,
        severity: None,
        allowlist: None,
        agent: Some(agent_info.clone()),
    };
    match result.decision {
        EvaluationDecision::Allow => TestOutput {
            allowlist: result
                .allowlist_override
                .as_ref()
                .map(|info| AllowlistOverrideInfo {
                    layer: info.layer.label().to_string(),
                    reason: info.reason.clone(),
                }),
            ..base("allow".to_string())
        },
        EvaluationDecision::Deny => {
            let mode = resolved_mode
                .unwrap_or(DecisionMode::Deny)
                .label()
                .to_string();
            let mut output = TestOutput {
                mode: Some(mode.clone()),
                ..base(mode)
            };
            if let Some(info) = result.pattern_info.as_ref() {
                output.rule_id = info
                    .pack_id
                    .as_ref()
                    .and_then(|p| info.pattern_name.as_ref().map(|n| format!("{p}:{n}")));
                output.pack_id.clone_from(&info.pack_id);
                output.pattern_name.clone_from(&info.pattern_name);
                output.reason = Some(
                    result
                        .reason_with_incomplete_analysis(&info.reason)
                        .into_owned(),
                );
                output.explanation.clone_from(&info.explanation);
                output.source = Some(source_label(info.source).to_string());
                output.matched_span = info.matched_span.as_ref().map(|s| (s.start, s.end));
                output.severity = info.severity.map(|s| severity_label(s).to_string());
            }
            output
        }
        EvaluationDecision::Indeterminate => TestOutput {
            reason: Some(indeterminate_reason(result)),
            explanation: Some(
                "Execution is blocked because DCG could not complete safety analysis.".to_string(),
            ),
            source: Some(
                if indeterminate_stage(result).is_some() {
                    "analysis_incomplete"
                } else {
                    "analysis_budget"
                }
                .to_string(),
            ),
            ..base("indeterminate".to_string())
        },
    }
}

const fn source_label(source: MatchSource) -> &'static str {
    match source {
        MatchSource::ConfigOverride => "config_override",
        MatchSource::HumanApprovalBoundary => "human_approval_boundary",
        MatchSource::LegacyPattern => "legacy_pattern",
        MatchSource::Pack => "pack",
        MatchSource::HeredocAst => "heredoc_ast",
    }
}

const fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
    }
}

/// `cli::indeterminate_stage`.
fn indeterminate_stage(result: &EvaluationResult) -> Option<&'static str> {
    result
        .incomplete_stage
        .filter(|_| !result.skipped_due_to_budget)
}

/// `cli::indeterminate_reason`.
fn indeterminate_reason(result: &EvaluationResult) -> String {
    if let Some(stage) = indeterminate_stage(result) {
        return format!(
            "Safety evaluation could not finish (incomplete: {stage}). The command was not verified."
        );
    }
    if !result.skipped_due_to_budget
        && let Some(failure) = &result.regex_failure
    {
        return format!("Safety evaluation did not complete: {failure}; command was not verified");
    }
    result
        .reason_with_incomplete_analysis(INDETERMINATE_REASON)
        .into_owned()
}

// ---------------------------------------------------------------------------
// explain: cli::handle_explain with --format json.
// ---------------------------------------------------------------------------

fn explain_command(
    config: &Config,
    command: &str,
    packs: Vec<String>,
    dialect: Dialect,
) -> destructive_command_guard::trace::ExplainJsonOutput {
    let effective_config = with_packs(config, packs);
    let mut enabled_packs =
        effective_config.enabled_pack_ids_for_payload(dialect.is_windows_payload());
    let mut enabled_keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
    let heredoc_settings = effective_config.heredoc_settings();
    let compiled_overrides = effective_config.overrides.compile();
    let allowlists = load_default_allowlists();

    let external_paths = effective_config.packs.expand_custom_paths();
    let external_store = load_external_packs(&external_paths);
    enabled_packs.extend(effective_config.enabled_external_pack_ids(external_store, None));

    let mut ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
    let has_external_packs =
        external_store.extend_evaluation(&enabled_packs, &mut enabled_keywords, &mut ordered_packs);
    let keyword_index = if has_external_packs {
        None
    } else {
        REGISTRY.build_enabled_keyword_index(&ordered_packs)
    };

    let mut collector = TraceCollector::new(command);
    let project_path = std::env::current_dir().ok();

    collector.begin_step();
    let evaluate = |command: &str, allowlists: &LayeredAllowlist| {
        evaluate_command_with_pack_order_deadline_at_path_in_dialect(
            command,
            &enabled_keywords,
            &ordered_packs,
            keyword_index.as_ref(),
            &compiled_overrides,
            allowlists,
            &heredoc_settings,
            None,
            project_path.as_deref(),
            None,
            dialect.shell(),
        )
    };
    let result = destructive_command_guard::evaluator::escalate_masked_findings(
        &effective_config,
        command,
        &allowlists,
        evaluate(command, &allowlists),
        evaluate,
    );
    collector.end_step(
        "full_evaluation",
        TraceDetails::KeywordGating {
            quick_rejected: result.quick_rejected,
            keywords_checked: enabled_keywords.iter().map(|s| (*s).to_string()).collect(),
            first_match: result.pattern_info.as_ref().and_then(|p| p.pack_id.clone()),
        },
    );
    collector.set_budget_skip(result.skipped_due_to_budget);

    let match_info = |pattern: &PatternMatch| MatchInfo {
        rule_id: pattern
            .pack_id
            .as_ref()
            .zip(pattern.pattern_name.as_ref())
            .map(|(pack, name)| format!("{pack}:{name}")),
        pack_id: pattern.pack_id.clone(),
        pattern_name: pattern.pattern_name.clone(),
        severity: pattern.severity,
        reason: pattern.reason.clone(),
        source: pattern.source,
        match_start: pattern.matched_span.map(|s| s.start),
        match_end: pattern.matched_span.map(|s| s.end),
        matched_text_preview: pattern.matched_text_preview.clone(),
        explanation: pattern.explanation.clone(),
    };
    if let Some(ref pattern) = result.pattern_info {
        collector.set_match(match_info(pattern));
    }
    if let Some(ref allowlisted) = result.allowlist_override {
        collector.set_allowlist(AllowlistInfo {
            layer: allowlisted.layer,
            entry_reason: allowlisted.reason.clone(),
            original_match: match_info(&allowlisted.matched),
        });
    }

    let mut trace = collector.finish(result.decision);
    trace.set_effective_mode(
        destructive_command_guard::evaluator::resolve_effective_mode(
            &effective_config,
            command,
            &result,
        ),
    );
    // The JSON form prints no target-exemption notes; drain them as the
    // process exit would.
    drop(destructive_command_guard::config::take_rule_target_suppressions());
    trace.to_json_output()
}

// ---------------------------------------------------------------------------
// scan: cli::handle_scan with --format json --paths . and every scan setting
// at its default (no .dcg/hooks.toml, as in a fresh checkout).
// ---------------------------------------------------------------------------

fn scan_command(
    config: &Config,
    root: &Path,
    packs: Vec<String>,
) -> Result<serde_json::Value, String> {
    let effective_config = with_packs(config, packs);
    let options = ScanOptions {
        format: ScanFormat::Json,
        fail_on: ScanFailOn::Error,
        max_file_size_bytes: 1_048_576,
        max_findings: 100,
        redact: ScanRedactMode::None,
        truncate: 200,
    };
    let ctx = ScanEvalContext::from_config(&effective_config);

    // `dcg scan --paths .` names files relative to where it runs, so the scan
    // runs in `root`, and the module returns to its usual directory after.
    let home = std::env::current_dir().map_err(|e| format!("current directory: {e}"))?;
    std::env::set_current_dir(root).map_err(|e| format!("{}: {e}", root.display()))?;
    // The CLI passes the enclosing repository's root, which only anchors
    // `--include`/`--exclude` globs. A scan with neither never reads it.
    let report = scan_paths(
        &[PathBuf::from(".")],
        &options,
        &effective_config,
        &ctx,
        &[],
        &[],
        None,
    );
    drop(destructive_command_guard::config::take_rule_target_suppressions());
    std::env::set_current_dir(&home).map_err(|e| format!("{}: {e}", home.display()))?;
    serde_json::to_value(report?).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// packs: cli::list_packs with --format json.
// ---------------------------------------------------------------------------

/// `cli::PacksOutput`.
#[derive(Serialize)]
struct PacksOutput {
    packs: Vec<PackInfo>,
    enabled_count: usize,
    total_count: usize,
}

/// `cli::PackInfo`.
#[derive(Serialize)]
struct PackInfo {
    id: String,
    name: String,
    category: String,
    description: String,
    enabled: bool,
    safe_pattern_count: usize,
    destructive_pattern_count: usize,
}

fn list_packs(config: &Config, packs: Vec<String>) -> PacksOutput {
    let config = with_packs(config, packs);
    // `dcg packs` loads the configured pack files before listing them.
    let _ = load_external_packs(&config.packs.expand_custom_paths());

    let enabled_packs = config.enabled_pack_ids();
    let infos = REGISTRY.list_packs(&enabled_packs);
    let mut pack_list: Vec<PackInfo> = infos
        .iter()
        .map(|info| PackInfo {
            id: info.id.clone(),
            name: info.name.to_string(),
            category: info.id.split('.').next().unwrap_or(&info.id).to_string(),
            description: info.description.to_string(),
            enabled: info.enabled,
            safe_pattern_count: info.safe_pattern_count,
            destructive_pattern_count: info.destructive_pattern_count,
        })
        .collect();
    if let Some(external_store) = get_external_packs() {
        let enabled_external = config.enabled_external_pack_ids(external_store, None);
        for (id, pack) in external_store.iter_packs() {
            pack_list.push(PackInfo {
                id: id.clone(),
                name: pack.name.to_string(),
                category: id.split('.').next().unwrap_or(id).to_string(),
                description: pack.description.to_string(),
                enabled: enabled_external.contains(id),
                safe_pattern_count: pack.safe_patterns.len(),
                destructive_pattern_count: pack.destructive_patterns.len(),
            });
        }
    }
    let total_count = infos.len() + get_external_packs().map_or(0, ExternalPackStore::len);
    let enabled_count = pack_list.iter().filter(|p| p.enabled).count();
    PacksOutput {
        packs: pack_list,
        enabled_count,
        total_count,
    }
}
