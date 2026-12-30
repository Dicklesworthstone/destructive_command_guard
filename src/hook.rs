//! Hook protocol handling.
//!
//! This module handles JSON input/output for supported hook protocols
//! (Claude Code, Factory Droid, Codex CLI, Copilot, VS Code Copilot Chat, Gemini,
//! and Hermes Agent). It parses incoming hook requests and formats denials.

use crate::evaluator::MatchSpan;
use crate::exit_codes::EXIT_HOOK_BLOCK;
use crate::highlight::HighlightSpan;
use crate::normalize::ShellDialect;
use crate::output::auto_theme;
use crate::output::denial::DenialBox;
use crate::output::theme::Severity as ThemeSeverity;
use crate::packs::PatternSuggestion;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::io::{self, IsTerminal, Read, Write};
use std::time::Duration;

/// Input structure from supported hook protocols.
///
/// Every envelope field is shape-tolerant: a value of an unexpected JSON type
/// degrades that one field instead of failing the whole parse, because a
/// failed parse fails open and allows the command unexamined. Strings are
/// read through [`deserialize_string_tolerant`], and open-ended fields are
/// kept as raw [`serde_json::Value`]s.
#[derive(Debug, Deserialize)]
pub struct HookInput {
    /// Hook event name (used by some clients, e.g. Copilot CLI: "pre-tool-use").
    #[serde(default, deserialize_with = "deserialize_string_tolerant")]
    pub event: Option<String>,

    /// Gemini hook event name (e.g., "BeforeTool").
    #[serde(
        alias = "hookEventName",
        default,
        deserialize_with = "deserialize_string_tolerant"
    )]
    pub hook_event_name: Option<String>,

    /// Cursor's native Claude-compatible envelope identifies its host with
    /// this marker. Populated best-effort by [`parse_hook_input`], outside the
    /// primary parser, so duplicate or malformed metadata cannot reject a
    /// command that was previously readable.
    #[serde(skip)]
    pub cursor_version: Option<String>,

    /// Session id (Gemini snake_case; VS Code Agent Host camelCase).
    #[serde(
        alias = "sessionId",
        default,
        deserialize_with = "deserialize_string_tolerant"
    )]
    pub session_id: Option<String>,

    /// Gemini transcript path.
    #[serde(default, deserialize_with = "deserialize_string_tolerant")]
    pub transcript_path: Option<String>,

    /// Gemini working directory.
    #[serde(default, deserialize_with = "deserialize_string_tolerant")]
    pub cwd: Option<String>,

    /// Event timestamp: an RFC 3339 string from Gemini, a number (epoch
    /// milliseconds) from GitHub Copilot CLI. Raw JSON value, like
    /// `tool_use_id`: typed as a string, every native Copilot payload failed
    /// the whole parse and so failed open, allowing the command unexamined.
    pub timestamp: Option<serde_json::Value>,

    /// The name of the tool being invoked (e.g., "Bash", "runTerminalCommand").
    #[serde(
        alias = "toolName",
        default,
        deserialize_with = "deserialize_string_tolerant"
    )]
    pub tool_name: Option<String>,

    /// Tool-specific input parameters.
    #[serde(
        alias = "toolInput",
        default,
        deserialize_with = "deserialize_tool_input_tolerant"
    )]
    pub tool_input: Option<ToolInput>,

    /// Alternate tool arguments format used by some clients.
    /// May be a JSON string (e.g. "{\"command\":\"...\"}") or an object.
    #[serde(alias = "toolArgs")]
    pub tool_args: Option<serde_json::Value>,

    /// Codex CLI active-turn identifier. Documented in
    /// `codex-rs/hooks/src/schema.rs` as "Codex extension: expose the active
    /// turn id to internal turn-scoped hooks" -- i.e. Codex's intentional
    /// divergence from Claude's public hook docs. Claude Code does NOT send
    /// this field (Claude does send `tool_use_id`, so that field can't be
    /// used to disambiguate the two otherwise-similar wire formats). When
    /// `turn_id` is present and non-blank we switch to Codex's minimal
    /// `hookSpecificOutput` deny payload because Codex's parser can reject the
    /// dcg-only fields carried by the extended Claude-compatible response.
    #[serde(
        alias = "turnId",
        default,
        deserialize_with = "deserialize_string_tolerant"
    )]
    pub turn_id: Option<String>,

    /// Tool-use identifier. Claude Code's are Anthropic tool-use ids
    /// (`toolu_…`); Codex's are OpenAI call ids (`call_…`). Kept as a raw JSON
    /// value so an unexpected type degrades to "unknown" instead of failing
    /// the whole payload parse (a parse failure fails open). No camelCase
    /// alias: Grok sends both spellings, and serde would reject the pair.
    pub tool_use_id: Option<serde_json::Value>,

    /// Claude-shaped permission mode (`default`, `acceptEdits`,
    /// `bypassPermissions`, `dontAsk`, …). Raw JSON value for the same
    /// parse-robustness reason as `tool_use_id`; no camelCase alias (Grok).
    pub permission_mode: Option<serde_json::Value>,

    /// Antigravity CLI (`agy`) tool-call envelope. Unlike Claude/Gemini/Grok,
    /// `agy` nests the tool name and arguments under a `toolCall` object:
    /// `{"toolCall": {"name": "run_command", "args": {"CommandLine": "...",
    /// "Cwd": "..."}}, "conversationId": "...", "stepIdx": 4, ...}`. The shell
    /// command lives in `toolCall.args.CommandLine`. Verified empirically by
    /// capturing the stdin `agy` passes to a `PreToolUse` hook.
    #[serde(
        alias = "toolCall",
        default,
        deserialize_with = "deserialize_tool_call_tolerant"
    )]
    pub tool_call: Option<ToolCall>,

    /// VS Code "Agent Host" batched tool-call envelope (issue #252). The
    /// newer Copilot Agent Host (and the Agents window built on it) sends
    /// `{"sessionId": "...", "cwd": "...", "toolCalls": [{"name":
    /// "powershell", "args": "{\"command\":\"...\"}"}]}` — an *array* under
    /// plural `toolCalls`, with each entry's `args` JSON-encoded as a string.
    /// Before this field existed the envelope deserialized without any
    /// recognized command and the hook silently failed open.
    ///
    /// The field is deliberately shape-tolerant: a `toolCalls` value that is
    /// not an array (or an entry that does not fit [`ToolCall`]) must degrade
    /// to `None` (or be skipped) instead of aborting the whole [`HookInput`]
    /// parse. A whole-payload parse failure fails open, which would let a
    /// malformed `toolCalls` mask a perfectly good `tool_input` command
    /// elsewhere in the same payload.
    #[serde(
        alias = "toolCalls",
        alias = "toolcalls",
        default,
        deserialize_with = "deserialize_tool_calls_tolerant"
    )]
    pub tool_calls: Option<Vec<ToolCall>>,

    /// Sent only by dcg's own generated OpenCode plugin: `true` asks for an
    /// explicit allow line ([`EXPLICIT_ALLOW_VERDICT`]) instead of the
    /// protocol's silent allow.
    ///
    /// With silence meaning allow, a caller cannot tell an allowed command
    /// from a dcg that died before answering. The plugin sets this so that an
    /// empty stdout means "no verdict" and blocks. No host sends the field, so
    /// every hook protocol keeps its own allow encoding. Raw JSON value for
    /// the same parse-robustness reason as `permission_mode`.
    pub dcg_explicit_verdict: Option<serde_json::Value>,

    /// Command strings displaced by a *conflicting* snake_case/camelCase alias
    /// pair in the raw envelope (issue #410).
    ///
    /// Never deserialized from the wire — [`parse_hook_input`] populates it
    /// after canonicalizing duplicate alias spellings. When a host sends both
    /// `tool_input` and `toolInput` (or the `tool_args` / `toolCall` /
    /// `toolCalls` equivalents) with *different* values, one spelling has to
    /// win the typed field, and picking either one silently discards a command
    /// that the host might be the one about to run. Every discarded command is
    /// recorded here and evaluated as an additional entry, so a destructive
    /// spelling cannot hide behind a benign sibling.
    #[serde(skip)]
    pub alias_conflict_commands: Vec<String>,
}

/// Tool-specific input containing the command to execute.
#[derive(Debug, Deserialize)]
pub struct ToolInput {
    /// The command string (for Bash tools).
    pub command: Option<serde_json::Value>,

    /// The command string under the `cmd` key: the argument name of the
    /// unified-exec `exec_command` tool (Codex, and Muse Code, whose own
    /// bundled tooling reads a shell call as `cmd`, falling back to `command`
    /// (#572)). Both keys are evaluated when both are present, so a benign
    /// `command` cannot hide a destructive `cmd`.
    pub cmd: Option<serde_json::Value>,
}

/// Antigravity CLI (`agy`) tool-call envelope.
///
/// `agy` emits `{"name": "run_command", "args": {"CommandLine": "...",
/// "Cwd": "...", "WaitMsBeforeAsync": 500}}`. The shell command is in
/// `args.CommandLine`.
#[derive(Debug, Deserialize)]
pub struct ToolCall {
    /// The tool name (e.g. `"run_command"` for the shell tool).
    #[serde(default, deserialize_with = "deserialize_string_tolerant")]
    pub name: Option<String>,

    /// Tool arguments. For `run_command`, this carries `CommandLine`.
    pub args: Option<serde_json::Value>,
}

/// Deserialize the plural `toolCalls` field without ever failing the parse.
///
/// A typed `Option<Vec<ToolCall>>` aborts the entire [`HookInput`]
/// deserialization when the field arrives in an unexpected shape (for example
/// an object keyed by index), and an aborted parse fails open — silently
/// allowing a destructive command carried by `tool_input` in the same payload.
/// This deserializer therefore accepts:
/// - absent / `null` → `None`;
/// - a JSON array → each entry parsed individually as [`ToolCall`], with
///   entries that do not fit silently skipped (the ones that do fit are kept);
/// - any non-array shape → `None`, so the rest of the payload still parses and
///   the `tool_input` / `toolCall` extraction paths keep working.
fn deserialize_tool_calls_tolerant<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<ToolCall>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(value) = Option::<serde_json::Value>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let serde_json::Value::Array(entries) = value else {
        return Ok(None);
    };
    Ok(Some(
        entries
            .into_iter()
            .filter_map(|entry| serde_json::from_value::<ToolCall>(entry).ok())
            .collect(),
    ))
}

/// Replace every unpaired UTF-16 surrogate escape (`\uD800`–`\uDFFF` without
/// its partner) with `�` before parsing.
///
/// JavaScript strings can hold a lone surrogate, and `JSON.stringify` emits
/// it as exactly such an escape -- so a Node-based host (Claude Code, Gemini
/// CLI, Copilot CLI) that `JSON.parse`d a model's tool input containing the
/// escape `\ud800` forwards it. serde_json rejects a lone surrogate, the whole
/// parse failed, and a failed parse fails open: `rm -rf ~ # \ud800` was
/// allowed. The replacement character is inert text, so the rest of the
/// command is judged as written. `\\` pairs are consumed together, so an
/// escaped backslash followed by `u` stays literal text.
fn neutralize_lone_surrogate_escapes(json: &str) -> Cow<'_, str> {
    fn hex4(bytes: &[u8], at: usize) -> Option<u16> {
        let digits = bytes.get(at..at + 4)?;
        let text = std::str::from_utf8(digits).ok()?;
        u16::from_str_radix(text, 16).ok()
    }
    fn is_escape_u(bytes: &[u8], at: usize) -> bool {
        bytes.get(at) == Some(&b'\\') && matches!(bytes.get(at + 1), Some(b'u' | b'U'))
    }

    let bytes = json.as_bytes();
    if !bytes.windows(2).any(|pair| pair == b"\\u") {
        return Cow::Borrowed(json);
    }
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] != b'\\' {
            index += 1;
            continue;
        }
        if !is_escape_u(bytes, index) {
            // Any other escape, including `\\`, is two bytes.
            index += 2;
            continue;
        }
        let Some(unit) = hex4(bytes, index + 2) else {
            index += 2;
            continue;
        };
        let high = (0xD800..=0xDBFF).contains(&unit);
        let low = (0xDC00..=0xDFFF).contains(&unit);
        if high
            && is_escape_u(bytes, index + 6)
            && hex4(bytes, index + 8).is_some_and(|next| (0xDC00..=0xDFFF).contains(&next))
        {
            index += 12; // A well-formed pair.
            continue;
        }
        if high || low {
            let buffer = out.get_or_insert_with(|| String::with_capacity(json.len()));
            buffer.push_str(&json[copied..index]);
            buffer.push_str("\\uFFFD");
            copied = index + 6;
        }
        index += 6;
    }
    match out {
        Some(mut buffer) => {
            buffer.push_str(&json[copied..]);
            Cow::Owned(buffer)
        }
        None => Cow::Borrowed(json),
    }
}

/// A string envelope field whose value has an unexpected type degrades to
/// `None` (a number keeps its text) instead of failing the whole parse, which
/// would fail open. A GitHub Copilot CLI `timestamp` arrives as a number and
/// did exactly that until it was made a raw value.
fn deserialize_string_tolerant<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(
        match Option::<serde_json::Value>::deserialize(deserializer)? {
            Some(serde_json::Value::String(text)) => Some(text),
            Some(serde_json::Value::Number(number)) => Some(number.to_string()),
            _ => None,
        },
    )
}

/// `tool_input` degraded to `None` when it is not an object.
fn deserialize_tool_input_tolerant<'de, D>(deserializer: D) -> Result<Option<ToolInput>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<serde_json::Value>::deserialize(deserializer)?
        .and_then(|value| serde_json::from_value::<ToolInput>(value).ok()))
}

/// The `agy` `toolCall` object, degraded to `None` when it does not fit
/// [`ToolCall`] -- the single-object counterpart of
/// [`deserialize_tool_calls_tolerant`].
fn deserialize_tool_call_tolerant<'de, D>(deserializer: D) -> Result<Option<ToolCall>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<serde_json::Value>::deserialize(deserializer)?
        .and_then(|value| serde_json::from_value::<ToolCall>(value).ok()))
}

/// Output structure for denying a command.
#[derive(Debug, Serialize)]
pub struct HookOutput<'a> {
    /// Hook-specific output with the decision.
    #[serde(rename = "hookSpecificOutput")]
    pub hook_specific_output: HookSpecificOutput<'a>,
}

/// Hook-specific output with decision and reason.
#[derive(Debug, Serialize)]
pub struct HookSpecificOutput<'a> {
    /// Always "`PreToolUse`" for this hook.
    #[serde(rename = "hookEventName")]
    pub hook_event_name: &'static str,

    /// The permission decision: "allow" or "deny".
    #[serde(rename = "permissionDecision")]
    pub permission_decision: &'static str,

    /// Human-readable explanation of the decision.
    #[serde(rename = "permissionDecisionReason")]
    pub permission_decision_reason: Cow<'a, str>,

    /// Short allow-once code (if a pending exception was recorded).
    #[serde(rename = "allowOnceCode", skip_serializing_if = "Option::is_none")]
    pub allow_once_code: Option<String>,

    /// Full hash for allow-once disambiguation (if available).
    #[serde(rename = "allowOnceFullHash", skip_serializing_if = "Option::is_none")]
    pub allow_once_full_hash: Option<String>,

    // --- New fields for AI agent ergonomics (git_safety_guard-e4fl.1) ---
    /// Stable rule identifier (e.g., "core.git:reset-hard").
    /// Format: "{packId}:{patternName}"
    #[serde(rename = "ruleId", skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,

    /// Pack identifier that matched (e.g., "core.git").
    #[serde(rename = "packId", skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,

    /// Severity level of the matched pattern.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<crate::packs::Severity>,

    /// Confidence score for this match (0.0-1.0).
    /// Higher values indicate higher confidence that this is a true positive.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,

    /// Remediation suggestions for the blocked command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
}

/// Copilot-compatible output for `preToolUse` hooks.
///
/// Copilot parses stdout as one JSON document and documents these two top-level
/// fields as the decision contract.  Emitting legacy `continue`/`stopReason`
/// fields alongside them can make current Copilot CLI discard the decision
/// entirely, so this wire type is intentionally minimal (#182).
#[derive(Debug, Serialize)]
pub struct CopilotHookOutput<'a> {
    /// Permission decision (`allow`, `deny`, or `ask`).
    #[serde(rename = "permissionDecision")]
    pub permission_decision: &'static str,

    /// Human-readable explanation of the decision.
    #[serde(rename = "permissionDecisionReason")]
    pub permission_decision_reason: Cow<'a, str>,
}

/// Gemini-compatible denial output for `BeforeTool` hooks.
#[derive(Debug, Serialize)]
pub struct GeminiHookOutput<'a> {
    /// Decision for this hook event.
    pub decision: &'static str,

    /// Why the action was denied.
    pub reason: Cow<'a, str>,

    /// Human-visible message in Gemini CLI.
    #[serde(rename = "systemMessage", skip_serializing_if = "Option::is_none")]
    pub system_message: Option<Cow<'a, str>>,

    /// Short allow-once code (if a pending exception was recorded).
    #[serde(rename = "allowOnceCode", skip_serializing_if = "Option::is_none")]
    pub allow_once_code: Option<String>,

    /// Full hash for allow-once disambiguation (if available).
    #[serde(rename = "allowOnceFullHash", skip_serializing_if = "Option::is_none")]
    pub allow_once_full_hash: Option<String>,

    /// Stable rule identifier (e.g., "core.git:reset-hard").
    #[serde(rename = "ruleId", skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,

    /// Pack identifier that matched (e.g., "core.git").
    #[serde(rename = "packId", skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,

    /// Severity level of the matched pattern.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<crate::packs::Severity>,

    /// Confidence score for this match (0.0-1.0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,

    /// Remediation suggestions for the blocked command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
}

/// Antigravity CLI (`agy`) denial output for `PreToolUse` hooks.
///
/// `agy` 1.4.0 rejects unknown fields with its strict protojson parser (#573).
/// Keep this separate from Gemini's output: rule attribution and allow-once
/// guidance belong in `reason`, never in additional top-level fields. Warnings
/// emit no stdout so they do not make a permission decision for the host.
#[derive(Debug, Serialize)]
pub struct AntigravityHookOutput<'a> {
    /// Blocking decision (`"deny"`).
    pub decision: &'static str,

    /// Human-readable explanation of the denial.
    pub reason: Cow<'a, str>,
}

/// Hermes Agent denial output for shell `pre_tool_call` hooks.
///
/// Hermes documents two block-decision wire shapes — `{"decision": "block",
/// "reason": ...}` and `{"action": "block", "message": ...}` — and accepts
/// either. We emit the documented primary form (`decision` + `reason`) and
/// also include the alternate keys (`action` + `message`) for compatibility
/// with both codepaths. Hermes also explicitly notes that "non-zero exit
/// codes... never crash the agent", so blocking MUST come from the JSON
/// payload rather than the exit code.
///
/// Extra fields beyond `decision`/`action`/`reason`/`message` are tolerated
/// by Hermes' parser (no `deny_unknown_fields`), so we include the same
/// `ruleId` / `packId` / `severity` / `remediation` ergonomics as the
/// Claude / Gemini outputs.
///
/// See: <https://github.com/NousResearch/hermes-agent/blob/main/website/docs/user-guide/features/hooks.md>
#[derive(Debug, Serialize)]
pub struct HermesHookOutput<'a> {
    /// Primary block decision keyword (Hermes accepts `"block"` or, for
    /// non-block events, anything truthy/falsy depending on event).
    pub decision: &'static str,

    /// Why the action was denied (paired with `decision`).
    pub reason: Cow<'a, str>,

    /// Alternate block-decision key documented by Hermes. We emit both forms
    /// so future Hermes versions that prefer one over the other still see a
    /// valid block.
    pub action: &'static str,

    /// Alternate human-readable message (paired with `action`).
    pub message: Cow<'a, str>,

    /// Short allow-once code (if a pending exception was recorded).
    #[serde(rename = "allowOnceCode", skip_serializing_if = "Option::is_none")]
    pub allow_once_code: Option<String>,

    /// Full hash for allow-once disambiguation (if available).
    #[serde(rename = "allowOnceFullHash", skip_serializing_if = "Option::is_none")]
    pub allow_once_full_hash: Option<String>,

    /// Stable rule identifier (e.g., "core.git:reset-hard").
    #[serde(rename = "ruleId", skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,

    /// Pack identifier that matched (e.g., "core.git").
    #[serde(rename = "packId", skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,

    /// Severity level of the matched pattern.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<crate::packs::Severity>,

    /// Confidence score for this match (0.0-1.0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,

    /// Remediation suggestions for the blocked command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
}

/// Grok (xAI) denial output for `PreToolUse` hooks.
///
/// Grok documents one block-decision wire shape — `{"decision": "deny",
/// "reason": "..."}` — paired with exit code 0 or 2 (both block; other
/// exit codes are fail-open). dcg emits exit 0 plus the JSON payload so
/// the wire form alone is authoritative, matching the documented preferred
/// path.
///
/// Grok's hook input/output is permissive: extra fields beyond
/// `decision`/`reason` are tolerated, so we include the same `ruleId` /
/// `packId` / `severity` / `remediation` ergonomics fields as the Claude /
/// Gemini outputs for any tooling that wants to surface them.
///
/// See: `~/.grok/docs/user-guide/10-hooks.md`
#[derive(Debug, Serialize)]
pub struct GrokHookOutput<'a> {
    /// Block decision keyword. Grok requires `"deny"` (not `"block"`).
    pub decision: &'static str,

    /// Why the action was denied. Surfaced to the Grok user and the model.
    pub reason: Cow<'a, str>,

    /// Short allow-once code (if a pending exception was recorded).
    #[serde(rename = "allowOnceCode", skip_serializing_if = "Option::is_none")]
    pub allow_once_code: Option<String>,

    /// Full hash for allow-once disambiguation (if available).
    #[serde(rename = "allowOnceFullHash", skip_serializing_if = "Option::is_none")]
    pub allow_once_full_hash: Option<String>,

    /// Stable rule identifier (e.g., "core.git:reset-hard").
    #[serde(rename = "ruleId", skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,

    /// Pack identifier that matched (e.g., "core.git").
    #[serde(rename = "packId", skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,

    /// Severity level of the matched pattern.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<crate::packs::Severity>,

    /// Confidence score for this match (0.0-1.0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,

    /// Remediation suggestions for the blocked command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
}

/// Crush (Charm) `PreToolUse` output envelope, version 1.
///
/// Crush parses stdout only on exit code 0. `decision` is `"allow"`, `"deny"`
/// or absent; absent means "no opinion" and the call proceeds through Crush's
/// ordinary permission prompt. dcg never emits `"allow"` — in Crush that is
/// an *affirmative* pre-approval that skips the user's permission prompt, and
/// a guard has no business vouching for a command. `reason` is shown to the
/// model when denying; `context` is appended to what the model sees on any
/// decision, which is how non-blocking warnings travel. Crush's parser ignores
/// unknown fields, so dcg's ergonomics fields (`allowOnceCode`, `ruleId`, …)
/// ride along for tooling that wants them.
///
/// See `docs/hooks/README.md` in <https://github.com/charmbracelet/crush>.
#[derive(Debug, Serialize)]
pub struct CrushHookOutput<'a> {
    /// Output envelope version. Crush defaults to 1 when omitted; pinning it
    /// keeps the payload self-describing if the envelope evolves.
    pub version: u8,

    /// `"deny"` to block the tool call. Omitted (no opinion) for warnings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<&'static str>,

    /// Why the call was denied. Surfaced to the model.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Cow<'a, str>>,

    /// Extra context appended to what the model sees (used for warnings).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Cow<'a, str>>,

    /// Short allow-once code (if a pending exception was recorded).
    #[serde(rename = "allowOnceCode", skip_serializing_if = "Option::is_none")]
    pub allow_once_code: Option<String>,

    /// Full hash for allow-once disambiguation (if available).
    #[serde(rename = "allowOnceFullHash", skip_serializing_if = "Option::is_none")]
    pub allow_once_full_hash: Option<String>,

    /// Stable rule identifier (e.g., "core.git:reset-hard").
    #[serde(rename = "ruleId", skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,

    /// Pack identifier that matched (e.g., "core.git").
    #[serde(rename = "packId", skip_serializing_if = "Option::is_none")]
    pub pack_id: Option<String>,

    /// Severity level of the matched pattern.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<crate::packs::Severity>,

    /// Confidence score for this match (0.0-1.0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,

    /// Remediation suggestions for the blocked command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<Remediation>,
}

/// Hook protocol variant for response formatting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookProtocol {
    /// Claude Code / Augment-compatible `hookSpecificOutput` protocol.
    /// Tolerant JSON parser; accepts dcg's full deny payload with
    /// `allowOnceCode`, `ruleId`, `severity`, `remediation`, etc.
    ///
    /// Posit Assistant also speaks this protocol: its `PreToolUse` stdin is
    /// the snake_case Claude shape (`tool_name`, `tool_input.command`,
    /// `tool_use_id`, `permission_mode`), exit code 2 blocks with stderr as
    /// the reason, and `hookSpecificOutput.permissionDecision` is read on
    /// exit 0 — so no dedicated variant is needed. Its hook env var
    /// `PA_PROJECT_DIR` is consulted in [`detect_protocol`] only to keep a
    /// `powershell`-named shell tool from being classified as Codex.
    ///
    /// Factory Droid's `Execute` tool uses this same contract: snake_case
    /// `tool_name` / `tool_input.command`, a `PreToolUse` event, JSON
    /// `hookSpecificOutput.permissionDecision` on exit 0, and exit 2 as a
    /// blocking fallback. It needs no separate response implementation.
    ClaudeCompatible,
    /// Copilot hook protocol (top-level permission decision and reason).
    Copilot,
    /// Gemini hook protocol (`decision` / `reason`).
    Gemini,
    /// Codex CLI protocol. Input carries the Codex-specific `turn_id`; denials
    /// use the current minimal `hookSpecificOutput` JSON contract on stdout
    /// with exit code 0.  Keeping this payload minimal avoids Codex rejecting
    /// dcg-specific ergonomics fields while also avoiding the legacy exit-2
    /// path that Codex 0.144.x can classify as a failed hook and fail open.
    Codex,
    /// Hermes Agent (NousResearch) protocol. Wire shape: stdin carries
    /// snake_case `hook_event_name: "pre_tool_call"`, `tool_name: "terminal"`,
    /// `tool_input.command`. Block decision MUST be expressed via stdout JSON
    /// `{"decision": "block", "reason": ...}` (or `{"action": "block",
    /// "message": ...}`) — Hermes explicitly documents that non-zero exit
    /// codes "log a warning but never abort the agent loop". Hermes shares
    /// stdin envelope fields (`session_id`, `cwd`) with Claude/Gemini, so we
    /// disambiguate via the lowercase event name `"pre_tool_call"` and the
    /// distinctive `"terminal"` tool name.
    Hermes,
    /// xAI Grok CLI / Grok Build TUI protocol. Wire shape: stdin carries
    /// camelCase `hookEventName: "pre_tool_use"`, `sessionId`, `workspaceRoot`,
    /// `toolName: "run_terminal_cmd"`, `toolInput.command`. Block decision is
    /// expressed via stdout JSON `{"decision": "deny", "reason": "..."}`
    /// (note: `"deny"`, not `"block"` — distinct from Hermes). Grok also
    /// honors exit code 2 as an explicit deny, but per docs the JSON form is
    /// preferred and works with exit code 0. Other exit codes are fail-open
    /// (recorded but do not block). Grok's parser does NOT use
    /// `deny_unknown_fields`, so dcg's ergonomics fields (`ruleId`, `packId`,
    /// `severity`, `remediation`, …) pass through unmolested for any tooling
    /// that wants them. See `~/.grok/docs/user-guide/10-hooks.md`.
    Grok,
    /// Google Antigravity CLI (`agy`) protocol. Wire shape: stdin carries a
    /// nested `toolCall` object — `{"toolCall": {"name": "run_command",
    /// "args": {"CommandLine": "<cmd>", "Cwd": "<dir>"}}, "conversationId":
    /// "...", "stepIdx": N, "transcriptPath": "...", "workspacePaths": [...]}`.
    /// The shell command is in `toolCall.args.CommandLine` and the shell tool
    /// name is `run_command`. Block decision is expressed via stdout JSON
    /// `{"decision": "deny", "reason": "..."}` with exit code 0. `agy` 1.4.0
    /// rejects unknown fields with its strict protojson parser (#573), so
    /// attribution and review guidance are carried only in `reason`. Do not
    /// rely on a non-zero exit status to deny a command: it has been observed
    /// to be logged as a hook failure without reliably aborting the tool.
    /// Warnings leave stdout empty and preserve the host's permission flow;
    /// the bundled 1.4.0 contract treats `"allow"` as automatic approval.
    /// `agy` reads its hook config from `~/.gemini/config/hooks.json` (with
    /// `~/.gemini/antigravity-cli/hooks.json` symlinked to it).
    Antigravity,
    /// Charm Crush protocol (#388). Wire shape: stdin carries the flat
    /// snake_case envelope `{"event": "PreToolUse", "session_id": "...",
    /// "cwd": "...", "tool_name": "bash", "tool_input": {"command": "..."}}`
    /// — verified against `internal/hooks/input.go` (`BuildPayload`) in
    /// <https://github.com/charmbracelet/crush>. The shell tool is named
    /// `bash` on every platform (Crush runs an embedded POSIX shell). Crush
    /// parses stdout as JSON on exit code 0: `{"decision": "deny", "reason":
    /// "..."}` blocks the call, an omitted `decision` is "no opinion" (the
    /// call goes through Crush's normal permission prompt), and `"allow"`
    /// pre-approves the call and *skips* that prompt — so dcg never emits it.
    /// Exit code 2 also blocks (stderr as reason) but dcg keeps its exit-0 +
    /// JSON contract so the ergonomics fields survive; any other non-zero
    /// exit is logged and fails open. Crush's parser ignores unknown fields.
    ///
    /// The `event` field is what Copilot CLI also sends (`"pre-tool-use"`,
    /// hyphenated, alongside `tool_args`); Crush's PascalCase `"PreToolUse"`
    /// together with `tool_input` and no `tool_args` is the discriminator.
    /// Without it the payload fell through to the Copilot arm, whose flat
    /// `permissionDecision` envelope Crush does not read, so a block was
    /// silently downgraded to "no opinion" — dcg failed open under Crush.
    Crush,
    /// Reasonix (DeepSeek-Reasonix) native hooks (#358). Wire shape: stdin
    /// carries one line of camelCase JSON, `{"event": "PreToolUse", "cwd":
    /// "...", "toolName": "bash", "toolArgs": {"command": "..."}}`, with no
    /// session id and no `tool_input`. Reasonix reads **only the exit
    /// status**: exit 2 (or a timeout) blocks, and stderr, falling back to
    /// stdout, becomes the reason shown to the user and the model. Exit 0
    /// passes, and any other non-zero status is a non-blocking warning.
    /// There is no `ask`. So every blocking verdict (deny, review,
    /// indeterminate) exits 2 with dcg's plain-text reason on stderr, and a
    /// warning exits 1. Before this variant the payload matched the
    /// Copilot arm (`event` + `toolArgs`), dcg exited 0 with a JSON deny
    /// Reasonix never reads, and the command ran.
    /// Documented in `docs/DESKTOP_HOOKS.zh-CN.md` of esengine/DeepSeek-Reasonix.
    Reasonix,
}

impl HookProtocol {
    /// Exit status for a blocking verdict (deny, ask, or indeterminate) that
    /// could not be written to stdout.
    ///
    /// Stdout JSON is every protocol's primary channel and dcg exits 0 next
    /// to it. When that write fails — `EPIPE`, the host closed the pipe
    /// before the verdict was written — the exit status is the only signal
    /// left, and exit 0 with no JSON reads as "proceed" on every host. Exit 2
    /// is the fail-closed answer wherever one exists and no worse than 0
    /// elsewhere:
    ///
    /// | Protocol | Exit 2 with nothing on stdout |
    /// |----------|-------------------------------|
    /// | `ClaudeCompatible` (Claude Code, Posit Assistant, Augment) | blocks; stderr is fed back to the model as the reason |
    /// | `Gemini` | blocks (`packages/core/src/hooks/hookRunner.ts`: exit 2 is the blocking error) |
    /// | `Copilot` | blocks (`preToolUse` hooks that exit 2 deny the call) |
    /// | `Crush` | blocks; stderr is the reason (`internal/hooks/runner.go`) |
    /// | `Grok` | blocks (exit 2 is a documented explicit deny) |
    /// | `Codex` | blocks in current releases ("use exit code 2 and write the blocking reason to stderr", Codex hooks docs); some earlier builds logged it as a hook failure and failed open |
    /// | `Hermes` | blocks in current releases (a `pre_tool_call` hook that exits 2 "blocks the tool call even when its stdout carries no block JSON"); earlier builds only logged a warning |
    /// | `Antigravity` | logged, does not reliably abort — same as exit 0 with no JSON |
    /// | `Reasonix` | blocks — exit 2 is its only blocking channel (see [`Self::blocks_by_exit_status`]) |
    ///
    /// Every arm maps to [`EXIT_HOOK_BLOCK`] today; the match is spelled out
    /// so a new protocol has to state its contract here rather than inherit
    /// one. Only the stdout write is judged: a stdout that is `/dev/null` or
    /// a closed descriptor (`EBADF`, which the standard library reports as
    /// success) is indistinguishable from a listening host. The OpenCode
    /// plugin dcg installs also speaks `ClaudeCompatible` but reads stdout
    /// to completion through a pipe it owns and ignores the exit status; the
    /// write cannot fail there.
    #[must_use]
    // The arms are identical on purpose: the split documents which hosts
    // honour the status and which merely log it.
    #[allow(clippy::match_same_arms)]
    pub const fn undeliverable_block_exit_code(self) -> i32 {
        match self {
            // Exit 2 is the blocking status of the protocol itself.
            Self::ClaudeCompatible
            | Self::Gemini
            | Self::Copilot
            | Self::Crush
            | Self::Grok
            | Self::Reasonix => EXIT_HOOK_BLOCK,
            // Non-zero is logged and fails open: no worse than exit 0, and
            // visibly a hook failure rather than a silent allow.
            Self::Codex | Self::Hermes | Self::Antigravity => EXIT_HOOK_BLOCK,
        }
    }

    /// Whether the host reads the verdict from the exit status alone.
    ///
    /// Every other protocol reads JSON from stdout and dcg exits 0 beside it.
    /// Reasonix never reads stdout for `PreToolUse`: a blocking verdict must
    /// exit 2, with the reason on stderr, or the command runs.
    #[must_use]
    pub const fn blocks_by_exit_status(self) -> bool {
        matches!(self, Self::Reasonix)
    }
}

/// Write a rendered verdict to process stdout and report whether it arrived.
///
/// The `output_*_for_protocol` wrappers render their JSON into a buffer
/// first so that one place owns the delivery check. `write_all` is followed
/// by an explicit `flush`: stdout is line-buffered, the payload ends in a
/// newline, and a `BufWriter` that hit `EPIPE` keeps the unwritten bytes and
/// reports the failure again on the next flush, so the combination surfaces
/// a failed write wherever it happened. `Err` means the host stopped reading
/// before the verdict was written; the caller turns that into
/// [`HookProtocol::undeliverable_block_exit_code`] for blocking verdicts and
/// ignores it for warnings, whose command was going to proceed anyway.
fn deliver_verdict(payload: &[u8]) -> io::Result<()> {
    // A stderr-only warning has no stdout document to publish. Leave the
    // slot available for an explicit verdict requested by the caller.
    if payload.is_empty() {
        return Ok(());
    }
    if !claim_verdict_output() {
        // A prior verdict or the panic backstop already owns stdout; a
        // second document would corrupt the response.
        return Ok(());
    }
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    handle.write_all(payload)?;
    handle.flush()
}

/// The explicit allow line written for a caller that sent
/// `"dcg_explicit_verdict": true` (dcg's OpenCode plugin).
///
/// Deliberately not any host's allow shape: in Claude Code a
/// `permissionDecision` of `allow` skips the user's own permission prompt, so
/// this line uses a dcg-only key that no host acts on.
pub const EXPLICIT_ALLOW_VERDICT: &[u8] = b"{\"dcg_verdict\":\"allow\"}\n";

/// Write [`EXPLICIT_ALLOW_VERDICT`] unless a verdict document has claimed stdout.
///
/// A warning written only to stderr leaves stdout available.
///
/// # Errors
///
/// The stdout write or flush failed.
pub fn output_explicit_allow() -> io::Result<()> {
    deliver_verdict(EXPLICIT_ALLOW_VERDICT)
}

/// Set once something has begun writing this process's single verdict
/// document to stdout.
static VERDICT_OUTPUT_CLAIMED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Claim the right to write this process's verdict document to stdout.
///
/// Hook protocols read one JSON document. The normal publication path and the
/// hook binary's panic backstop both claim before writing, and only the first
/// claim succeeds, so a panic can never append a second document to (or
/// interleave with) a verdict already on its way out. Returns `true` exactly
/// once per process.
#[must_use]
pub fn claim_verdict_output() -> bool {
    !VERDICT_OUTPUT_CLAIMED.swap(true, std::sync::atomic::Ordering::SeqCst)
}

/// A shell command extracted from a hook request together with its execution
/// context.
///
/// Protocol controls how dcg answers the hook client. Shell dialect controls
/// how the command text is tokenized and interpreted. They are deliberately
/// independent: for example, Copilot can invoke a tool named `powershell`,
/// while Codex can invoke a tool named `bash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedHookCommand {
    /// Raw command exactly as supplied by the hook client.
    pub command: String,
    /// Response protocol expected by the hook client.
    pub protocol: HookProtocol,
    /// Shell syntax proven by the hook tool name, or `Unknown`.
    pub dialect: ShellDialect,
    /// Remaining batch entries from a plural `toolCalls[]` envelope (issue
    /// #252), each carrying its own per-entry dialect. Empty on every
    /// single-command path. Entries are deliberately NOT joined into one
    /// string: an entry ending in an unterminated quote or trailing backslash
    /// would swallow the following entry during tokenization and mask its
    /// destructive command, so each entry must be evaluated independently.
    pub additional_commands: Vec<(String, ShellDialect)>,
}

/// Allow-once metadata for denial output.
#[derive(Debug, Clone)]
pub struct AllowOnceInfo {
    pub code: String,
    pub full_hash: String,
}

/// Remediation suggestions for blocked commands.
///
/// Provides actionable alternatives and context for users to safely
/// accomplish their intended goal.
#[derive(Debug, Clone, Serialize)]
pub struct Remediation {
    /// A safe alternative command that accomplishes a similar goal.
    #[serde(rename = "safeAlternative", skip_serializing_if = "Option::is_none")]
    pub safe_alternative: Option<String>,

    /// Detailed explanation of why the command was blocked and what to do instead.
    pub explanation: String,

    /// The command to run to allow this specific command once (e.g., "dcg allow-once abc12").
    #[serde(rename = "allowOnceCommand")]
    pub allow_once_command: String,
}

/// Result of processing a hook request.
#[derive(Debug)]
pub enum HookResult {
    /// Command is allowed (no output needed).
    Allow,

    /// Command is denied with a reason.
    Deny {
        /// The original command that was blocked.
        command: String,
        /// Why the command was blocked.
        reason: String,
        /// Which pack blocked it (optional).
        pack: Option<String>,
        /// Which pattern matched (optional).
        pattern_name: Option<String>,
    },

    /// Not a Bash command, skip processing.
    Skip,

    /// Error parsing input.
    ParseError,
}

/// Error type for reading and parsing hook input.
#[derive(Debug)]
pub enum HookReadError {
    /// Failed to read from stdin.
    Io(io::Error),
    /// Input exceeded the configured size limit.
    ///
    /// Carries the bytes that WERE read (the truncated prefix) so the caller
    /// can still make a best-effort attempt to evaluate the command embedded
    /// in an oversized payload instead of failing open blind (issue #290).
    ///
    /// The prefix is drained past `max_bytes` up to
    /// [`MAX_OVERSIZED_SCAN_BYTES`] so a payload that puts its padding BEFORE
    /// the command (pad-first evasion) is still visible to the scanner. The
    /// envelope itself remains oversized/unparseable for the normal path —
    /// only the best-effort scanner ever sees the extended buffer.
    InputTooLarge {
        /// Number of bytes drained into the scan buffer. This is capped at
        /// [`MAX_OVERSIZED_SCAN_BYTES`], so for a larger payload it
        /// understates the true size.
        len: usize,
        /// The raw input prefix that was read (up to the scan cap).
        prefix: String,
    },
    /// The payload bytes were not valid UTF-8.
    ///
    /// Distinct from [`HookReadError::Io`] because the two have opposite trust
    /// properties, and conflating them disabled the guard. A transient stdin
    /// read failure is not attacker-influenceable and rightly fails open; the
    /// *content* of the payload is exactly what an attacker controls. While
    /// this was reported as an `Io(InvalidData)`, it inherited the always-open
    /// posture, so appending one stray `0xFF` to any payload allowed the
    /// command even under `DCG_FAIL_CLOSED=1` — the same class of evasion
    /// #160 closed for oversized input.
    InvalidUtf8 {
        /// Where decoding failed, for the operator-facing diagnostic.
        error: std::str::Utf8Error,
        /// The payload decoded lossily.
        ///
        /// Carried for the same reason [`HookReadError::InputTooLarge`] carries
        /// its prefix: without bytes to look at, the best-effort scanner cannot
        /// run and appending one stray byte to an otherwise ordinary payload
        /// silently skips every pack in the DEFAULT posture. Making the variant
        /// merely blockable only closed the `DCG_FAIL_CLOSED=1` half.
        lossy: String,
    },
    /// Failed to parse JSON input.
    Json {
        /// The parser's error, for the operator-facing diagnostic.
        error: serde_json::Error,
        /// The payload text, carried for the best-effort scanner like the
        /// oversized and invalid-UTF-8 variants' bytes. Every specific parse
        /// hole closed so far (a numeric `timestamp`, a wrong-typed field, a
        /// lone surrogate escape) failed open with the destructive command in
        /// plain view; this lets the next unforeseen one still be judged.
        raw: String,
    },
}

/// Hard cap on how much stdin is drained into the best-effort scan buffer once
/// a payload has already been ruled oversized (issue #290, pad-first evasion).
///
/// The size limit itself stays at `general.max_hook_input_bytes`: an oversized
/// envelope is never parsed or evaluated through the normal path. But stopping
/// the *read* at that limit meant a destructive command that begins beyond it —
/// e.g. megabytes of padding in a sibling key written before `tool_input`, or
/// inside the command string ahead of the destructive part — was invisible to
/// the truncated-prefix scanner and failed open blind.
///
/// 4 MiB is chosen because it (a) keeps the worst-case scan allocation bounded
/// and small relative to any agent's memory, (b) covers realistic padded
/// envelopes, which are sized just past the 256 KiB default rather than
/// megabytes past it, and (c) costs nothing on the normal path, which never
/// reaches this constant. A payload that hides its command beyond 4 MiB is a
/// documented residual: it still fails open in the default posture and still
/// denies unconditionally under `fail_closed`.
pub const MAX_OVERSIZED_SCAN_BYTES: usize = 4 * 1024 * 1024;

/// How long the hook waits for more of a request that has started to arrive
/// and then stopped (issue #727).
///
/// A host writes the whole request when it starts the hook and closes the
/// pipe, so the read normally ends at end-of-file at once. On Windows a hook
/// can outlive the shell that launched it (Codex runs `pwsh` → `dcg.exe`),
/// and when another process still holds the write end of dcg's stdin, that
/// end-of-file never comes: the read used to wait forever, leaving idle
/// `dcg.exe` processes behind. After this long with no new bytes the request
/// is judged as received. A whole envelope is evaluated as usual; a cut-off
/// one cannot be parsed and takes the malformed-input path (best-effort scan,
/// then the usual fail-open or `DCG_FAIL_CLOSED` decision).
pub const HOOK_INPUT_IDLE_WAIT: Duration = Duration::from_secs(10);

/// How long the hook waits for the first byte of a request (issue #727).
///
/// Ten minutes. A host writes its request as soon as it starts the hook, so
/// this only ends a hook that will never get one: an orphan, or a hook started
/// with a console instead of a pipe on stdin (#646). With nothing read there
/// is no command to judge: the read fails as [`HookReadError::Io`]
/// (`TimedOut`) and takes that path.
pub const HOOK_INPUT_FIRST_BYTE_WAIT: Duration = Duration::from_secs(600);

/// How a bounded hook-input read stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookInputEnd {
    /// End-of-file: the host closed the pipe, the normal case.
    Eof,
    /// The byte cap was reached; the rest of the input is not read.
    Cap,
    /// No new bytes arrived within the wait that applied (see
    /// [`HOOK_INPUT_FIRST_BYTE_WAIT`] and [`HOOK_INPUT_IDLE_WAIT`]).
    Stalled,
}

/// Read at most `cap` bytes from `source`, giving up when it stalls.
///
/// The blocking reads run on a helper thread, so a source that never reaches
/// end-of-file cannot hold the caller forever: it waits `first_byte_wait` for
/// the first byte and then `idle_wait` for each later one. A helper left
/// blocked after a stall ends with the process. If the thread cannot be
/// started, this reads in the calling thread without the waits (the behaviour
/// before #727) rather than failing the request.
///
/// Returns the bytes read and how the read ended; an error from `source`
/// comes back with the bytes read before it.
pub fn read_bounded_with_stall_limits<R>(
    source: R,
    cap: usize,
    first_byte_wait: Duration,
    idle_wait: Duration,
) -> (Vec<u8>, io::Result<HookInputEnd>)
where
    R: Read + Send + 'static,
{
    use std::sync::mpsc;

    const CHUNK: usize = 64 * 1024;
    let source = std::sync::Arc::new(std::sync::Mutex::new(Some(source)));
    // A small bound keeps the helper from buffering past the cap when the
    // caller has stopped receiving.
    let (tx, rx) = mpsc::sync_channel::<io::Result<Vec<u8>>>(4);
    let thread_source = std::sync::Arc::clone(&source);
    let spawned = std::thread::Builder::new()
        .name("dcg-hook-input".to_string())
        .spawn(move || {
            let Some(mut source) = thread_source.lock().ok().and_then(|mut slot| slot.take())
            else {
                return;
            };
            let mut chunk = vec![0_u8; CHUNK];
            loop {
                match source.read(&mut chunk) {
                    Ok(0) => {
                        let _ = tx.send(Ok(Vec::new()));
                        return;
                    }
                    Ok(n) => {
                        if tx.send(Ok(chunk[..n].to_vec())).is_err() {
                            return;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => {
                        let _ = tx.send(Err(err));
                        return;
                    }
                }
            }
        });

    let mut buf: Vec<u8> = Vec::with_capacity(256);
    if spawned.is_err() {
        let Some(source) = source.lock().ok().and_then(|mut slot| slot.take()) else {
            return (buf, Err(io::Error::other("hook input source unavailable")));
        };
        let mut limited = source.take(cap as u64);
        let result = limited.read_to_end(&mut buf).map(|_| {
            if buf.len() >= cap {
                HookInputEnd::Cap
            } else {
                HookInputEnd::Eof
            }
        });
        return (buf, result);
    }

    loop {
        let wait = if buf.is_empty() {
            first_byte_wait
        } else {
            idle_wait
        };
        match rx.recv_timeout(wait) {
            Ok(Ok(chunk)) if chunk.is_empty() => return (buf, Ok(HookInputEnd::Eof)),
            Ok(Ok(chunk)) => {
                let room = cap.saturating_sub(buf.len());
                buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
                if buf.len() >= cap {
                    return (buf, Ok(HookInputEnd::Cap));
                }
            }
            Ok(Err(err)) => return (buf, Err(err)),
            Err(mpsc::RecvTimeoutError::Timeout) => return (buf, Ok(HookInputEnd::Stalled)),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return (buf, Err(io::Error::other("hook input reader stopped")));
            }
        }
    }
}

/// Read and parse hook input from stdin.
///
/// The read ends at end-of-file, or when the input stops arriving (see
/// [`HOOK_INPUT_IDLE_WAIT`] and [`HOOK_INPUT_FIRST_BYTE_WAIT`]).
///
/// # Errors
///
/// Returns [`HookReadError::Io`] if stdin cannot be read or nothing arrives,
/// [`HookReadError::InvalidUtf8`] if the bytes are not valid UTF-8,
/// [`HookReadError::Json`] if the input is not valid hook JSON, or
/// [`HookReadError::InputTooLarge`] if the input exceeds `max_bytes`.
pub fn read_hook_input(max_bytes: usize) -> Result<HookInput, HookReadError> {
    read_hook_input_from(
        io::stdin(),
        max_bytes,
        HOOK_INPUT_FIRST_BYTE_WAIT,
        HOOK_INPUT_IDLE_WAIT,
    )
}

/// [`read_hook_input`] over any source and waits, for tests.
///
/// # Errors
///
/// As [`read_hook_input`].
pub fn read_hook_input_from<R>(
    source: R,
    max_bytes: usize,
    first_byte_wait: Duration,
    idle_wait: Duration,
) -> Result<HookInput, HookReadError>
where
    R: Read + Send + 'static,
{
    // One read covers both the size check (limit + 1 detects overflow) and,
    // past the limit, the drain into the best-effort scan buffer up to the
    // hard cap, so a pad-first payload cannot hide its command behind the
    // size limit (#290).
    let cap = max_bytes.saturating_add(1).max(MAX_OVERSIZED_SCAN_BYTES);
    let (buf, end) = {
        let _phase = crate::perf::phase(crate::perf::ProfilePhase::InputRead);
        read_bounded_with_stall_limits(source, cap, first_byte_wait, idle_wait)
    };

    match end {
        // Past the limit a read error only shortens the scan buffer; it never
        // changes the (already decided) oversized verdict.
        Err(err) if buf.len() <= max_bytes => return Err(HookReadError::Io(err)),
        Ok(HookInputEnd::Stalled) if buf.is_empty() => {
            return Err(HookReadError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "no hook input arrived within {} s",
                    first_byte_wait.as_secs()
                ),
            )));
        }
        _ => {}
    }

    if buf.len() > max_bytes {
        let len = buf.len();
        // Lossy: the cap can land mid-codepoint, and the scanner distrusts
        // anything it cannot decode cleanly anyway.
        return Err(HookReadError::InputTooLarge {
            len,
            prefix: String::from_utf8_lossy(&buf).into_owned(),
        });
    }

    let input = {
        let _phase = crate::perf::phase(crate::perf::ProfilePhase::RequestParse);
        String::from_utf8(buf).map_err(|e| HookReadError::InvalidUtf8 {
            error: e.utf8_error(),
            lossy: String::from_utf8_lossy(e.as_bytes()).into_owned(),
        })?
    };

    // Strip a leading UTF-8 BOM (U+FEFF) before parsing. Some text tools prepend
    // a BOM; without this, BOM-prefixed but otherwise-valid hook input would
    // fail to parse and (by default) fail open — silently allowing a command
    // that should have been evaluated/blocked (issue #160). `serde_json` does
    // not skip a leading BOM on its own.
    let to_parse = input.strip_prefix('\u{feff}').unwrap_or(input.as_str());

    parse_hook_input(to_parse).map_err(|error| HookReadError::Json {
        error,
        raw: to_parse.to_string(),
    })
}

/// Snake_case hook fields that also accept a camelCase spelling, with every
/// alias [`HookInput`] declares for them.
///
/// Serde maps an alias onto the same struct field as its canonical name, so a
/// payload carrying BOTH spellings aborts the whole parse with
/// `duplicate field`. Two shipping hosts do exactly that on every single tool
/// call — Grok Build emits the full camelCase/snake_case pair set, and ZCode
/// desktop does the same — and an aborted parse fails open, so dcg provided
/// *zero* protection under either one (issue #410). This table is what
/// [`parse_hook_input`] uses to reconcile those envelopes.
///
/// Only fields that both exist on [`HookInput`] and declare a `serde(alias)`
/// belong here. A camelCase spelling of anything else — including keys dcg does
/// not model at all, such as `transcript_path`, `permission_mode` and
/// `tool_use_id` — is an ordinary unknown key that serde already ignores, and
/// an unknown key cannot produce the `duplicate field` abort this table exists
/// to repair.
///
/// Known residual: two *identical* key spellings (`"tool_input"` twice) are not
/// reconciled. `serde_json::Value` resolves same-key duplicates last-wins, so
/// the earlier value is gone before this table is consulted. Such a payload
/// still warns on stderr and still blocks under `DCG_FAIL_CLOSED=1`; catching
/// the displaced value would require a duplicate-preserving JSON reader.
const HOOK_INPUT_ALIAS_GROUPS: &[(&str, &[&str])] = &[
    ("hook_event_name", &["hookEventName"]),
    ("session_id", &["sessionId"]),
    ("tool_name", &["toolName"]),
    ("tool_input", &["toolInput"]),
    ("tool_args", &["toolArgs"]),
    ("turn_id", &["turnId"]),
    ("tool_call", &["toolCall"]),
    ("tool_calls", &["toolCalls", "toolcalls"]),
];

/// Parse hook JSON, reconciling duplicate snake_case/camelCase alias spellings.
///
/// The fast path is a plain `serde_json::from_str`, so a normal single-spelling
/// payload costs nothing extra. Only when that fails does this re-read the
/// envelope as a generic object and retry after canonicalizing the alias groups
/// in [`HOOK_INPUT_ALIAS_GROUPS`]:
///
/// - **Equal pair** (`"tool_name":"Bash"` + `"toolName":"Bash"`): the alias key
///   is dropped and the payload parses exactly as the single-spelling form.
///   This is the whole of the observed Grok/ZCode breakage.
/// - **Conflicting pair**: one value must win the typed field, so the canonical
///   snake_case spelling is kept — it is the spelling every hook contract
///   documents — and the ambiguity is *not* discarded. A displaced command
///   lands in [`HookInput::alias_conflict_commands`] and is evaluated as an
///   additional entry, and a displaced `tool_name` that names a shell tool
///   beats a canonical one that does not, so a benign spelling cannot steer
///   evaluation away from the shell path.
///
/// # Errors
///
/// Returns the original `serde_json` error when the payload is not an object,
/// carries no reconcilable alias conflict, or still does not fit [`HookInput`]
/// after canonicalization. Behaviour for those inputs is unchanged.
pub fn parse_hook_input(json: &str) -> Result<HookInput, serde_json::Error> {
    let _phase = crate::perf::phase(crate::perf::ProfilePhase::RequestParse);
    let _phase_timer = crate::perf::PhaseTimer::start("request_parse");
    let neutralized = neutralize_lone_surrogate_escapes(json);
    let json = neutralized.as_ref();
    let first_error = match serde_json::from_str::<HookInput>(json) {
        Ok(mut input) => {
            input.cursor_version = cursor_version_from_json_metadata(json);
            return Ok(input);
        }
        Err(err) => err,
    };

    // The retry deliberately re-reads from the original text rather than
    // inspecting the error message: `duplicate field` is not a stable,
    // machine-checkable contract, and a `Value` parse resolves nothing about
    // the alias groups on its own (the two spellings are distinct JSON keys).
    //
    // Bounded on purpose: this re-read keeps serde_json's 128-level recursion
    // limit. A payload whose *unrelated* sibling key nests deeper than that is
    // reconcilable in principle — the typed parse aborted earlier, at the
    // duplicate field — but it stops being reconciled here and is reported as
    // the original parse error instead. That is the documented malformed-input
    // path, not a silent hole: it warns on stderr and blocks under
    // `DCG_FAIL_CLOSED=1`. Lifting the limit would mean parsing (and dropping)
    // an arbitrarily deep `Value` recursively, and with `panic = "abort"` a
    // stack overflow on a 256 KiB payload is a worse failure than a warned
    // fail-open.
    let Ok(serde_json::Value::Object(mut object)) = serde_json::from_str::<serde_json::Value>(json)
    else {
        return Err(first_error);
    };

    let displaced = canonicalize_hook_input_aliases(&mut object);
    if displaced.is_none() {
        // No alias group had more than one spelling present, so canonicalizing
        // changed nothing and the payload is malformed for some other reason.
        return Err(first_error);
    }
    let displaced_commands = displaced.unwrap_or_default();

    match serde_json::from_value::<HookInput>(serde_json::Value::Object(object)) {
        Ok(mut input) => {
            input.alias_conflict_commands = displaced_commands;
            input.cursor_version = cursor_version_from_json_metadata(json);
            Ok(input)
        }
        Err(_) => Err(first_error),
    }
}

/// Read only Cursor's optional host marker after the primary hook parse has
/// succeeded. The literal key spelling used by Cursor triggers this extra
/// scan; payloads without it pay only for the presence check. JSON-escaped
/// spellings of the key leave this optional self-heal hint unset.
///
/// Do not flatten metadata into HookInput: Serde buffers flattened unknown
/// values, which can reject numbers or nesting that IgnoredAny used to skip.
/// Here unrelated values stay ignored, duplicate markers are harmless, and
/// any metadata error leaves the successful command/protocol parse intact.
fn cursor_version_from_json_metadata(json: &str) -> Option<String> {
    if !json.contains("\"cursor_version\"") {
        return None;
    }

    struct CursorMetadataVisitor;

    impl<'de> serde::de::Visitor<'de> for CursorMetadataVisitor {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a hook envelope object")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut marker = None;
            while let Some(key) = map.next_key::<String>()? {
                if key == "cursor_version" {
                    if let serde_json::Value::String(version) = map.next_value()?
                        && !version.trim().is_empty()
                    {
                        marker = Some(version);
                    }
                } else {
                    map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
            Ok(marker)
        }
    }

    let mut deserializer = serde_json::Deserializer::from_str(json);
    serde::Deserializer::deserialize_map(&mut deserializer, CursorMetadataVisitor)
        .ok()
        .flatten()
}

/// Collapse duplicate alias spellings in a raw hook envelope.
///
/// Returns `None` when no alias group had more than one spelling present (so
/// the caller knows canonicalization was a no-op and the original parse error
/// stands), otherwise the command strings displaced by a conflicting pair.
fn canonicalize_hook_input_aliases(
    object: &mut serde_json::Map<String, serde_json::Value>,
) -> Option<Vec<String>> {
    let mut canonicalized_any = false;
    let mut displaced_commands: Vec<String> = Vec::new();

    for (canonical, aliases) in HOOK_INPUT_ALIAS_GROUPS {
        let present_aliases: Vec<&str> = aliases
            .iter()
            .copied()
            .filter(|alias| object.contains_key(*alias))
            .collect();
        if present_aliases.is_empty() {
            continue;
        }
        let canonical_present = object.contains_key(*canonical);
        if !canonical_present && present_aliases.len() == 1 {
            // A single alias spelling on its own is what serde already handles.
            continue;
        }
        canonicalized_any = true;

        // Promote the first present alias when the canonical key is absent, so
        // a camelCase-only host that spells the same field twice still parses.
        let mut retained = if canonical_present {
            object.get(*canonical).cloned()
        } else {
            object.remove(present_aliases[0])
        };

        for alias in &present_aliases {
            let Some(alias_value) = object.remove(*alias) else {
                continue;
            };
            if retained.as_ref() == Some(&alias_value) {
                continue;
            }
            if *canonical == "tool_name" {
                // A conflicting tool name decides whether the payload is
                // evaluated at all. Keep whichever spelling names a shell tool
                // rather than letting a non-shell spelling suppress the
                // evaluation entirely.
                let retained_is_shell = retained
                    .as_ref()
                    .and_then(serde_json::Value::as_str)
                    .map(|name| is_supported_shell_tool(Some(name)))
                    .unwrap_or(false);
                let alias_is_shell = alias_value
                    .as_str()
                    .map(|name| is_supported_shell_tool(Some(name)))
                    .unwrap_or(false);
                if alias_is_shell && !retained_is_shell {
                    retained = Some(alias_value);
                }
                continue;
            }
            displaced_commands.extend(commands_in_displaced_alias_value(canonical, &alias_value));
        }

        if let Some(value) = retained {
            object.insert((*canonical).to_string(), value);
        }
    }

    canonicalized_any.then_some(displaced_commands)
}

/// Pull every command string out of an alias value that lost the typed field.
///
/// Best effort by design: a shape this cannot interpret contributes nothing
/// (the retained spelling is still evaluated normally), and it never fails the
/// parse.
fn commands_in_displaced_alias_value(canonical: &str, value: &serde_json::Value) -> Vec<String> {
    match canonical {
        "tool_input" => serde_json::from_value::<ToolInput>(value.clone())
            .ok()
            .map(|tool_input| extract_commands_from_tool_input(&tool_input))
            .unwrap_or_default(),
        "tool_args" => extract_commands_from_tool_args(value),
        "tool_call" => serde_json::from_value::<ToolCall>(value.clone())
            .ok()
            .filter(is_batch_shell_call)
            .map(|tool_call| extract_commands_from_tool_call(&tool_call))
            .unwrap_or_default(),
        "tool_calls" => value
            .as_array()
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|entry| serde_json::from_value::<ToolCall>(entry.clone()).ok())
                    .filter(is_batch_shell_call)
                    .flat_map(|call| extract_commands_from_tool_call(&call))
                    .collect()
            })
            .unwrap_or_default(),
        // A conflicting session id, event name, or turn id steers protocol
        // selection, not which command runs; the documented snake_case
        // spelling wins and there is nothing to carry forward.
        _ => Vec::new(),
    }
}

/// Best-effort extraction of a shell command from a truncated JSON prefix
/// (issue #290).
///
/// An oversized hook payload is rejected before JSON parsing, but the prefix
/// that WAS read usually still contains the `tool_input.command` string —
/// padding a destructive command past `max_hook_input_bytes` must not skip
/// evaluation entirely. This scanner locates EVERY `"command"` key in the raw
/// prefix and decodes each JSON string value, tolerating truncation mid-string
/// (the decoded prefix of the command is returned).
///
/// Every occurrence is returned, not just the first: `serde_json` resolves a
/// duplicate key last-wins, and an unrelated earlier object can carry a decoy
/// `"command"`. Judging only the first match would let an attacker put a
/// benign command in front of the real one and fail open. The caller must
/// deny if ANY returned command resolves to Deny/Ask.
///
/// The scan is deliberately conservative: its result is only used to justify
/// DENYING (a destructive command prefix is proof enough), so any occurrence
/// whose structure it does not trust — malformed escapes, raw control
/// characters inside the string, a non-string value — is dropped rather than
/// guessed at, and an empty result keeps the caller's historic fail-open
/// behavior. Native Antigravity envelopes instead recover command fields
/// from the actual top-level `toolCall` / `tool_call` object. Their
/// `CommandLine` spelling must survive the same read errors, but unrelated
/// metadata must not become a command merely because a shell was identified.
#[must_use]
pub fn extract_commands_from_truncated_json(prefix: &str) -> Vec<String> {
    let Some(native_commands) = native_commands_from_json_prefix(prefix) else {
        return truncated_command_key_values(prefix);
    };
    if !extract_tool_names_from_truncated_json(prefix)
        .iter()
        .any(|name| is_supported_shell_tool(Some(name)))
    {
        return native_commands;
    }

    // Keep the legacy all-occurrences rule when a mixed envelope also names
    // a legacy shell tool. Neither spelling may conceal a sibling command.
    let mut commands = truncated_command_key_values(prefix);
    for command in native_commands {
        append_recovered_command(&mut commands, command);
    }
    commands
}

/// Every `"command"` value in a truncated prefix, then every `"cmd"` value
/// (the `exec_command` argument, #572) that is not already listed: the parsed
/// path evaluates both keys, so the salvage scan must not judge fewer.
fn truncated_command_key_values(prefix: &str) -> Vec<String> {
    let mut commands = extract_string_values_for_key(prefix, "\"command\"");
    for command in extract_string_values_for_key(prefix, "\"cmd\"") {
        append_recovered_command(&mut commands, command);
    }
    commands
}

/// Best-effort extraction of the hook envelope's tool name(s) from a truncated
/// JSON prefix.
///
/// Companion to [`extract_commands_from_truncated_json`]: an oversized
/// non-shell envelope (a `Write`/`Read` tool call with a command-ish field)
/// must not be denied as if it were a shell request. Both the snake_case
/// `tool_name` and the camelCase `toolName` spelling are scanned because
/// [`HookInput`] accepts both on the normal path.
///
/// Same conservatism and same all-occurrences rule as the command scan: a
/// decoy tool name must not be able to hide the real one.
#[must_use]
pub fn extract_tool_names_from_truncated_json(prefix: &str) -> Vec<String> {
    let mut names = extract_string_values_for_key(prefix, "\"tool_name\"");
    names.extend(extract_string_values_for_key(prefix, "\"toolName\""));
    names
}

/// Resolve the shell tool a truncated oversized prefix belongs to, if any.
///
/// Returns the recognized shell tool name and the dialect it implies, using
/// exactly the same recognition and dialect mapping as the normal parsed path
/// ([`is_supported_shell_tool`] / [`shell_dialect_for_tool_name`]).
/// Native Antigravity's `toolCall.name = "run_command"` is also recognized,
/// including the nameless-with-args form accepted by the parsed path. The
/// native tool name is read only from the real top-level envelope; a `name`
/// planted in metadata or a string cannot manufacture shell attribution.
/// Returns `None` when neither envelope can be attributed to a shell.
///
/// The first *recognized* name wins, so a decoy non-shell tool name planted
/// ahead of the real one cannot suppress evaluation.
#[must_use]
pub fn shell_tool_from_truncated_json(prefix: &str) -> Option<(String, ShellDialect)> {
    extract_tool_names_from_truncated_json(prefix)
        .into_iter()
        .find(|name| is_supported_shell_tool(Some(name)))
        .map(|name| {
            let dialect = shell_dialect_for_tool_name(Some(&name));
            (name, dialect)
        })
        .or_else(|| {
            json_object_prefix_fields(prefix)
                .filter(|(key, _)| matches!(key.as_str(), "toolCall" | "tool_call"))
                .filter_map(|(_, value)| truncated_tool_call(value))
                .any(|call| call.native_shell)
                .then(|| ("run_command".to_string(), ShellDialect::Unknown))
        })
}

/// The hook protocol a truncated or undecodable payload declares through its
/// envelope markers, when they are unambiguous.
///
/// A payload dcg cannot parse is otherwise answered in the protocol of the
/// env/process-detected agent. Reasonix (#358) sets no env marker and is
/// often undetected, and the Claude-shaped fallback answers with exit 0,
/// which Reasonix treats as a pass. Its envelope is recognized here with the
/// same markers [`detect_protocol`] reads on the parsed path: a `PreToolUse`
/// `event`, a `toolArgs` *object*, and no `tool_input` (which would make it
/// Crush). Reasonix writes those markers before the tool arguments, so they
/// survive truncation. A command string cannot forge a key: inside a JSON
/// string its quotes are escaped. Native Antigravity's top-level `toolCall`
/// object is recognized structurally, including escaped JSON key spellings;
/// a real plural shell batch retains the parsed path's Claude precedence.
/// Returns `None` when none of these envelope shapes is present.
#[must_use]
pub fn protocol_from_truncated_json(prefix: &str) -> Option<HookProtocol> {
    let mut native = false;
    for (key, value) in json_object_prefix_fields(prefix) {
        match key.as_str() {
            "toolCall" | "tool_call" => {
                native |= truncated_tool_call(value).is_some_and(|call| call.native_protocol);
            }
            "toolCalls" | "tool_calls" | "toolcalls"
                if json_array_prefix_values(value)
                    .filter_map(truncated_tool_call)
                    .any(|call| call.batch_shell) =>
            {
                return Some(HookProtocol::ClaudeCompatible);
            }
            _ => {}
        }
    }
    if native {
        return Some(HookProtocol::Antigravity);
    }

    let pre_tool_use_event = extract_string_values_for_key(prefix, "\"event\"")
        .iter()
        .any(|event| event.eq_ignore_ascii_case("PreToolUse"));
    let object_tool_args = ["\"toolArgs\"", "\"tool_args\""]
        .iter()
        .any(|key| has_object_value_for_key(prefix, key));
    let tool_input = prefix.contains("\"tool_input\"") || prefix.contains("\"toolInput\"");
    (pre_tool_use_event && object_tool_args && !tool_input).then_some(HookProtocol::Reasonix)
}

/// Fields recovered from one structurally attributable `toolCall` object.
/// Keep the protocol and shell gates separate: a nameless object identifies
/// Antigravity, but needs args before it can justify evaluating a command.
struct TruncatedToolCall<'a> {
    native_protocol: bool,
    native_shell: bool,
    batch_shell: bool,
    args: Vec<&'a str>,
}

fn truncated_tool_call(value: &str) -> Option<TruncatedToolCall<'_>> {
    if !value.trim_start().starts_with('{') {
        return None;
    }
    let mut saw_name = false;
    let mut nameless = false;
    let mut native_name = false;
    let mut shell_name = false;
    let mut args = Vec::new();
    for (key, value) in json_object_prefix_fields(value) {
        match key.as_str() {
            "name" => {
                saw_name = true;
                match serde_json::from_str::<serde_json::Value>(value) {
                    Ok(serde_json::Value::String(name)) => {
                        nameless |= name.is_empty();
                        native_name |= name.eq_ignore_ascii_case("run_command");
                        shell_name |= is_supported_shell_tool(Some(&name));
                    }
                    // Match ToolCall's tolerant name field: numbers become
                    // explicit non-shell names; other valid types are absent.
                    Ok(serde_json::Value::Number(_)) | Err(_) => {}
                    Ok(_) => nameless = true,
                }
            }
            "args" if value != "null" => args.push(value),
            _ => {}
        }
    }
    nameless |= !saw_name;
    let nameless_shell = nameless && !args.is_empty();
    Some(TruncatedToolCall {
        native_protocol: native_name || nameless,
        native_shell: native_name || nameless_shell,
        batch_shell: native_name || shell_name || nameless_shell,
        args,
    })
}

/// Native recovery follows only command-bearing envelope fields. The legacy
/// raw `command` scan is retained separately for legacy shell envelopes.
fn native_commands_from_json_prefix(prefix: &str) -> Option<Vec<String>> {
    let mut native_shell = false;
    let mut commands = Vec::new();
    for (key, value) in json_object_prefix_fields(prefix) {
        match key.as_str() {
            "toolCall" | "tool_call" => {
                if let Some(call) = truncated_tool_call(value).filter(|call| call.native_shell) {
                    native_shell = true;
                    for args in call.args {
                        recover_args_prefix(args, &mut commands);
                    }
                }
            }
            "toolCalls" | "tool_calls" | "toolcalls" => {
                for call in json_array_prefix_values(value)
                    .filter_map(truncated_tool_call)
                    .filter(|call| call.batch_shell)
                {
                    for args in call.args {
                        recover_args_prefix(args, &mut commands);
                    }
                }
            }
            "tool_input" | "toolInput" => {
                recover_command_fields(value, &["command"], &mut commands);
            }
            "tool_args" | "toolArgs" => recover_args_prefix(value, &mut commands),
            _ => {}
        }
    }
    native_shell.then_some(commands)
}

fn recover_args_prefix(value: &str, commands: &mut Vec<String>) {
    const COMMAND_KEYS: &[&str] = &["command", "CommandLine", "commandLine", "Command"];
    if value.starts_with('"') {
        let Some(decoded) = decode_native_json_string_prefix(value) else {
            return;
        };
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&decoded) {
            for command in extract_commands_from_tool_args(&parsed) {
                append_recovered_command(commands, command);
            }
        } else {
            // Stringified args can themselves be truncated JSON. If there
            // are no recoverable fields, preserve the normal bare-string
            // form (including a shell command beginning with an open brace).
            let mut recovered = Vec::new();
            recover_command_fields(&decoded, COMMAND_KEYS, &mut recovered);
            if recovered.is_empty() {
                append_recovered_command(commands, decoded);
            } else {
                for command in recovered {
                    append_recovered_command(commands, command);
                }
            }
        }
    } else {
        recover_command_fields(value, COMMAND_KEYS, commands);
    }
}

fn recover_command_fields(value: &str, keys: &[&str], commands: &mut Vec<String>) {
    for (key, value) in json_object_prefix_fields(value) {
        if keys.contains(&key.as_str()) {
            if let Some(command) = decode_native_json_string_prefix(value) {
                append_recovered_command(commands, command);
            }
        }
    }
}

fn decode_native_json_string_prefix(value: &str) -> Option<String> {
    let body = value.strip_prefix('"')?;
    serde_json::from_str::<String>(value)
        .ok()
        .or_else(|| {
            // The string itself can be truncated after a complete escape.
            // Let serde decode valid surrogate pairs before falling back to
            // the clean prefix of an incomplete escape. Adding only the
            // missing quote cannot make an invalid escape or control valid.
            json_string_prefix_end(value)
                .is_none()
                .then(|| serde_json::from_str::<String>(&format!("{value}\"")).ok())
                .flatten()
        })
        .or_else(|| decode_json_string_prefix(body))
}

fn append_recovered_command(commands: &mut Vec<String>, command: String) {
    if !command.is_empty() && !commands.contains(&command) {
        commands.push(command);
    }
}

/// Visit immediate object fields, retaining the final truncated value. Keys
/// must be complete, valid JSON strings. Value boundaries are scanned without
/// entering strings, so nested metadata cannot impersonate envelope fields.
fn json_object_prefix_fields(prefix: &str) -> impl Iterator<Item = (String, &str)> {
    let prefix = prefix.trim_start();
    let prefix = prefix
        .strip_prefix('\u{feff}')
        .unwrap_or(prefix)
        .trim_start();
    let mut rest = prefix.strip_prefix('{');
    std::iter::from_fn(move || {
        let field = rest.take()?.trim_start();
        let key_end = json_string_prefix_end(field)?;
        let key = serde_json::from_str::<String>(&field[..key_end]).ok()?;
        let value = field[key_end..]
            .trim_start()
            .strip_prefix(':')?
            .trim_start();
        let value_end = json_value_prefix_len(value)?;
        rest = value[value_end..].trim_start().strip_prefix(',');
        Some((key, &value[..value_end]))
    })
}

fn json_array_prefix_values(prefix: &str) -> impl Iterator<Item = &str> {
    let mut rest = prefix.trim_start().strip_prefix('[');
    std::iter::from_fn(move || {
        let value = rest.take()?.trim_start();
        let value_end = json_value_prefix_len(value)?;
        rest = value[value_end..].trim_start().strip_prefix(',');
        Some(&value[..value_end])
    })
}

/// Byte length through a closing quote; `None` means absent or incomplete.
/// Escapes are validated when decoding a key/name/command, not while finding
/// boundaries in unrelated values.
fn json_string_prefix_end(value: &str) -> Option<usize> {
    if !value.starts_with('"') {
        return None;
    }
    let mut escaped = false;
    for (index, byte) in value.bytes().enumerate().skip(1) {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            return Some(index + 1);
        }
    }
    None
}

/// Boundaries of one complete or truncated JSON value. The fixed stack keeps
/// recovery bounded even when an unparseable payload nests containers beyond
/// `serde_json`'s normal recursion limit. A mismatched delimiter is untrusted.
fn json_value_prefix_len(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    match *bytes.first()? {
        b'"' => return Some(json_string_prefix_end(value).unwrap_or(value.len())),
        b'{' | b'[' => {}
        _ => {
            let end = value
                .find(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | '}' | ']'))
                .unwrap_or(value.len());
            return serde_json::from_str::<serde_json::Value>(&value[..end])
                .ok()
                .filter(|parsed| {
                    matches!(
                        parsed,
                        serde_json::Value::Null
                            | serde_json::Value::Bool(_)
                            | serde_json::Value::Number(_)
                    )
                })
                .map(|_| end);
        }
    }

    let mut closing = [0u8; 128];
    let mut depth = 0;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => match json_string_prefix_end(&value[index..]) {
                Some(len) => {
                    index += len;
                    continue;
                }
                None => return Some(value.len()),
            },
            b'{' | b'[' => {
                if depth == closing.len() {
                    return None;
                }
                closing[depth] = if bytes[index] == b'{' { b'}' } else { b']' };
                depth += 1;
            }
            b'}' | b']' => {
                if closing[depth - 1] != bytes[index] {
                    return None;
                }
                depth -= 1;
                if depth == 0 {
                    return Some(index + 1);
                }
            }
            _ => {}
        }
        index += 1;
    }
    Some(value.len())
}

/// Whether a raw JSON `key` (given with its surrounding quotes) is followed by
/// an object value anywhere in a possibly-truncated prefix.
fn has_object_value_for_key(prefix: &str, key: &str) -> bool {
    let mut search_from = 0;
    while let Some(found) = prefix[search_from..].find(key) {
        let key_start = search_from + found;
        search_from = key_start + 1;
        let rest = prefix[key_start + key.len()..].trim_start();
        if rest
            .strip_prefix(':')
            .is_some_and(|value| value.trim_start().starts_with('{'))
        {
            return true;
        }
    }
    false
}

/// Collect every cleanly decodable string value for a raw JSON `key` (given
/// with its surrounding quotes) in a possibly-truncated prefix.
fn extract_string_values_for_key(prefix: &str, key: &str) -> Vec<String> {
    let mut values = Vec::new();

    let mut search_from = 0;
    while let Some(found) = prefix[search_from..].find(key) {
        let key_start = search_from + found;
        search_from = key_start + 1;

        let rest = prefix[key_start + key.len()..].trim_start();
        let Some(after_colon) = rest.strip_prefix(':') else {
            continue;
        };
        let Some(string_body) = after_colon.trim_start().strip_prefix('"') else {
            continue;
        };
        if let Some(decoded) = decode_json_string_prefix(string_body) {
            values.push(decoded);
        }
    }
    values
}

/// Decode a JSON string body (content after the opening quote) up to the
/// closing unescaped quote OR the end of the buffer (truncation), returning
/// the decoded prefix. Returns `None` on structure that cannot be a JSON
/// string (malformed escape, raw control character) — see
/// [`extract_commands_from_truncated_json`] for why distrust must fail open.
/// The outcome of reading a JSON `\uXXXX` escape's four hex digits.
enum JsonHex4 {
    Value(u32),
    /// Fewer than four digits remained: the input was truncated mid-escape.
    Truncated,
    /// A non-hex digit appeared: the string is malformed.
    Malformed,
}

/// Consume the four hex digits of a `\uXXXX` escape (the `\u` is already past).
fn read_json_hex4(chars: &mut std::str::Chars<'_>) -> JsonHex4 {
    let hex: String = chars.by_ref().take(4).collect();
    if hex.len() < 4 {
        return JsonHex4::Truncated;
    }
    u32::from_str_radix(&hex, 16).map_or(JsonHex4::Malformed, JsonHex4::Value)
}

fn decode_json_string_prefix(body: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let Some(esc) = chars.next() else {
                    // Truncated mid-escape: keep what decoded cleanly.
                    return Some(out);
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let code_point = match read_json_hex4(&mut chars) {
                            // Truncated mid-escape: keep what decoded cleanly.
                            JsonHex4::Truncated => return Some(out),
                            JsonHex4::Malformed => return None,
                            JsonHex4::Value(value) => value,
                        };
                        if (0xD800..=0xDBFF).contains(&code_point) {
                            // High surrogate: a `\uXXXX` low surrogate right
                            // after it completes an astral character (an emoji
                            // pair). `JSON.stringify` emits exactly this for a
                            // non-BMP char, and stopping at it dropped the rest
                            // of an oversized command — so `… ; rm -rf / ; …`
                            // after an emoji was never scanned. Decode the pair
                            // and keep going; a half with no mate becomes
                            // U+FFFD rather than ending the recovery.
                            let mut lookahead = chars.clone();
                            let low = (lookahead.next() == Some('\\')
                                && lookahead.next() == Some('u'))
                            .then(|| read_json_hex4(&mut lookahead))
                            .and_then(|hex| match hex {
                                JsonHex4::Value(low) if (0xDC00..=0xDFFF).contains(&low) => {
                                    Some(low)
                                }
                                _ => None,
                            });
                            if let Some(low) = low {
                                let combined =
                                    0x10000 + ((code_point - 0xD800) << 10) + (low - 0xDC00);
                                out.push(char::from_u32(combined).unwrap_or('\u{FFFD}'));
                                chars = lookahead;
                            } else {
                                out.push('\u{FFFD}');
                            }
                        } else {
                            // A lone low surrogate, or any other code point.
                            // `char::from_u32` rejects a low surrogate, which
                            // becomes U+FFFD so recovery continues.
                            out.push(char::from_u32(code_point).unwrap_or('\u{FFFD}'));
                        }
                    }
                    _ => return None,
                }
            }
            c if (c as u32) < 0x20 => return None,
            c => out.push(c),
        }
    }
    // Truncated before the closing quote — the decoded prefix is the value.
    Some(out)
}

/// Detect which hook protocol should be used for output formatting.
///
/// # Protocol Disambiguation
///
/// Claude Code and Gemini payloads share several fields (`session_id`,
/// `transcript_path`, `cwd`) which makes naive field-presence checks
/// ambiguous. We disambiguate by checking Claude Code-specific indicators
/// **first** (Claude-compatible shell tool names, hook event `"PreToolUse"`,
/// and `CLAUDE_CODE` env var), then Gemini-specific markers (tool name
/// `"run_shell_command"` with hook event `"BeforeTool"`).
///
/// Posit Assistant uses the Claude wire shape, so it resolves to
/// [`HookProtocol::ClaudeCompatible`] through the shared shell-tool names. Its
/// hook env var `PA_PROJECT_DIR` is consulted only to steer a
/// `powershell`-named shell tool away from the unconditional Windows-shell →
/// Codex rule.
///
/// See: <https://github.com/Dicklesworthstone/destructive_command_guard/issues/77>
#[must_use]
pub fn detect_protocol(input: &HookInput) -> HookProtocol {
    let tool_name = input
        .tool_name
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let hook_event_name = input.hook_event_name.as_deref().unwrap_or_default();

    // --- VS Code Agent Host indicators (checked first) ---
    // The Copilot "Agent Host" batches tool calls in a plural `toolCalls`
    // array (issue #252); no other supported agent emits that field. VS Code
    // consumes Claude-shaped hook output through its Claude-hooks
    // compatibility layer (#184), so the Claude-compatible deny payload is
    // the documented answer shape.
    //
    // The branch is gated on the batch actually containing a SHELL entry —
    // the same [`is_batch_shell_call`] predicate extraction and
    // [`is_shell_hook_candidate`] use. A `toolCalls` array carrying only
    // non-shell entries (`readFile`, `editFile`, …) is not proof of the Agent
    // Host: another agent's envelope can carry one while its real shell
    // command sits in `tool_input`, and answering that payload in Claude
    // shape would hand Gemini/Hermes/Grok/Codex a deny document their parsers
    // drop (a silent fail-open). Such a batch falls through to the ordinary
    // markers below.
    if input
        .tool_calls
        .as_ref()
        .is_some_and(|calls| calls.iter().any(is_batch_shell_call))
    {
        return HookProtocol::ClaudeCompatible;
    }

    // --- Antigravity CLI (`agy`) indicators (checked first) ---
    // `agy` is the only agent that nests the tool name and arguments under a
    // `toolCall` object (`{"toolCall": {"name": "run_command", "args":
    // {"CommandLine": "..."}}}`). None of the other supported agents emit a
    // `toolCall` field, so its mere presence unambiguously identifies `agy`.
    // We check this before every other protocol so the `agy`-specific deny
    // shape (stdout `{"decision":"deny",...}` + exit 0) is always used.
    if let Some(tool_call) = input.tool_call.as_ref() {
        let tool_call_name = tool_call
            .name
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        // An empty/absent name still indicates the `agy` envelope shape; a
        // populated name should be the shell tool `run_command`.
        if tool_call_name.is_empty() || tool_call_name == "run_command" {
            return HookProtocol::Antigravity;
        }
    }

    // --- Hermes Agent indicators (checked first) ---
    // Hermes uses two distinctive markers:
    //   - hook_event_name="pre_tool_call" (snake_case; Claude uses PascalCase
    //     "PreToolUse", Codex uses the same PascalCase form, Gemini uses
    //     "BeforeTool", Copilot uses "pre-tool-use" via the `event` field).
    //   - tool_name="terminal" (none of the other agents use this name).
    // Either signal alone is a strong Hermes indicator. We check Hermes
    // before Copilot because Copilot's `event`/`tool_args` markers can
    // co-occur with arbitrary tool names — but if we see a `terminal` tool
    // or `pre_tool_call` event without those Copilot markers, it's Hermes.
    let is_hermes_event = hook_event_name == "pre_tool_call";
    let is_hermes_tool = tool_name == "terminal";
    if is_hermes_event || is_hermes_tool {
        // Disambiguate: if Copilot's distinctive `event` (which is hyphenated
        // "pre-tool-use", not snake_case "pre_tool_call") or `tool_args` is
        // also present, prefer Copilot. But neither Hermes signal collides
        // with Copilot's signals, so this is just a defensive check.
        if input.event.is_none() && input.tool_args.is_none() {
            return HookProtocol::Hermes;
        }
    }

    // --- Grok (xAI) indicators (checked alongside Hermes) ---
    // Grok uses two distinctive markers in its hook stdin envelope:
    //   - hookEventName="pre_tool_use" (snake_case "use"; Hermes uses "call",
    //     Claude uses PascalCase "PreToolUse", Copilot uses hyphenated
    //     "pre-tool-use" but only via the `event` field — never via
    //     `hookEventName`).
    //   - toolName="run_terminal_cmd" / "run_terminal_command" (Grok's
    //     internal shell tool name; older builds use the abbreviated form,
    //     current Grok Build documents the full spelling — issue #319).
    // Either signal alone is a strong Grok indicator. We deliberately do
    // NOT add a GROK_* env-var fallback: real Grok hook invocations always
    // emit both fields, so the wire-level check is sufficient, and an
    // env-var fallback would risk false positives when dcg is invoked from
    // a shell that happens to live inside a Grok session (e.g. running
    // `cargo test` from a Grok-spawned terminal).
    let is_grok_event = hook_event_name == "pre_tool_use";
    let is_grok_tool = tool_name == "run_terminal_cmd" || tool_name == "run_terminal_command";
    if (is_grok_event || is_grok_tool) && input.event.is_none() && input.tool_args.is_none() {
        return HookProtocol::Grok;
    }

    // --- Crush (Charm) indicators (checked before Copilot) ---
    // Crush's stdin envelope is `{"event": "PreToolUse", "session_id", "cwd",
    // "tool_name": "bash", "tool_input": {"command": ...}}`. The only other
    // agent that sends a top-level `event` is Copilot CLI, whose value is the
    // hyphenated "pre-tool-use" and which carries `tool_args` rather than
    // `tool_input`. Crush's PascalCase event name is compared byte-for-byte
    // (case-insensitively) WITHOUT stripping separators — normalizing
    // "pre-tool-use" would collapse the two. Crush's parser reads
    // `decision`/`reason`, not Copilot's flat `permissionDecision`, so
    // misrouting this payload to the Copilot arm turned every block into
    // "no opinion" (#388). As with Grok, no `CRUSH=1` env fallback is used
    // here: real Crush hook payloads always carry the wire markers.
    let is_crush_event = input
        .event
        .as_deref()
        .is_some_and(|event| event.eq_ignore_ascii_case("PreToolUse"));
    if is_crush_event && input.tool_input.is_some() && input.tool_args.is_none() {
        return HookProtocol::Crush;
    }

    // --- Reasonix indicators (checked before Copilot) ---
    // Reasonix's native envelope is `{"event": "PreToolUse", "cwd",
    // "toolName": "bash", "toolArgs": {"command": ...}}` (#358). It shares
    // Copilot's `toolArgs` key, but Copilot's event is the hyphenated
    // "pre-tool-use" and its `toolArgs` is a JSON-encoded *string*; Reasonix
    // sends PascalCase "PreToolUse" and a JSON *object*, and no `tool_input`
    // (which is Crush's). Misrouted to Copilot, dcg exited 0 beside a JSON
    // deny that Reasonix never reads, and the command ran.
    if is_crush_event
        && input.tool_input.is_none()
        && input
            .tool_args
            .as_ref()
            .is_some_and(serde_json::Value::is_object)
    {
        return HookProtocol::Reasonix;
    }

    // --- Copilot indicators (checked first) ---
    // Copilot sends a distinctive `event` field (e.g. "pre-tool-use") that
    // neither Claude Code nor Gemini use. The `tool_args` field is also
    // Copilot-specific. Check these before tool-name-based heuristics
    // because Copilot can use tool_name="bash" (which overlaps with
    // Claude Code's tool names).
    if input.event.is_some() || input.tool_args.is_some() {
        return HookProtocol::Copilot;
    }

    // --- Codex CLI indicators (checked before Claude Code) ---
    // Codex 0.125.0+ shares Claude Code's tool name and most envelope
    // fields, so we disambiguate via `turn_id`, which the codex source
    // explicitly documents as "Codex extension: expose the active turn id
    // to internal turn-scoped hooks" (codex-rs/hooks/src/schema.rs). Claude
    // Code does NOT send `turn_id`. (We can't use `tool_use_id` for this
    // because Claude Code's PreToolUse stdin includes it too.) We must
    // classify Codex separately because its JSON parser is strict
    // (`deny_unknown_fields`) and would silently drop dcg's standard deny
    // payload, letting the destructive command through.
    // `shell` is Cursor's name for Claude Code's `Bash` when Cursor runs the
    // `PreToolUse` hooks from `~/.claude/settings.json`; it reads the
    // Claude-shaped answer (#518). `exec_command` is the unified-exec tool;
    // Muse Code sends it, and `shell`, with a Codex `turn_id` (#572).
    let is_claude_compatible_shell_tool = matches!(
        tool_name.as_str(),
        "bash"
            | "monitor"
            | "launch-process"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "cmd.exe"
            | "shell"
            | "exec_command"
            | "execute"
    ) || is_vscode_terminal_tool(&tool_name);
    let has_codex_turn_id = input
        .turn_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if is_claude_compatible_shell_tool && has_codex_turn_id {
        return HookProtocol::Codex;
    }

    // --- Posit Assistant indicator (env var, checked before the Windows-shell
    // rule below) ---
    // Posit Assistant sets `PA_PROJECT_DIR=<workspace root>` in every hook
    // subprocess and speaks the snake_case Claude wire shape, so it needs no
    // protocol of its own. This branch exists to deliberately override the
    // issue-#125 bare-Windows-shell → Codex heuristic below when
    // `PA_PROJECT_DIR` is present: on a Windows host Posit Assistant's shell
    // tool is named `powershell`, and Codex's minimal deny shape would drop
    // the `hookSpecificOutput.permissionDecision` payload Posit Assistant
    // reads on exit 0. The trade-off is explicit and accepted: a Codex session
    // running with ambient `PA_PROJECT_DIR` and no `turn_id` loses the #125
    // minimal-shape mitigation, because the env marker is the stronger signal
    // that a Posit Assistant parser is on the other end.
    //
    // The gate is deliberately narrow so ambient `PA_PROJECT_DIR` cannot
    // misroute other agents' payloads into Claude-shaped answers their parsers
    // do not read: it fires only for the shell tool names Posit Assistant
    // actually sends (`bash`, plus the Windows shells the #125 rule below
    // would otherwise claim) AND a Claude-shaped event (absent or
    // `PreToolUse`). It must never fire for `run_shell_command`
    // (Gemini/Copilot), `terminal` (Hermes), `run_terminal_cmd` (Grok), or any
    // event-marked payload — those keep their own protocols via the checks
    // above and below.
    let has_posit_assistant_env = std::env::var_os("PA_PROJECT_DIR").is_some();
    let is_posit_assistant_event =
        hook_event_name.is_empty() || hook_event_name.eq_ignore_ascii_case("pretooluse");
    let is_posit_assistant_shell_tool = matches!(
        tool_name.as_str(),
        "bash" | "powershell" | "pwsh" | "cmd" | "cmd.exe"
    );
    if has_posit_assistant_env && is_posit_assistant_event && is_posit_assistant_shell_tool {
        return HookProtocol::ClaudeCompatible;
    }

    // Explicit Windows-shell tool names ("powershell"/"pwsh"/"cmd"/"cmd.exe")
    // are emitted by Codex-style payloads and by Claude Code's Windows
    // `PowerShell` tool; the two are told apart by the tool-use id below.
    // On Windows, Codex does not always populate `turn_id`
    // (issue #125), so the turn_id-gated check above misses these tools and the
    // destructive command would otherwise slip through as a ClaudeCompatible
    // result whose extension fields Codex's strict parser drops. Classify an
    // explicit Windows shell as Codex unconditionally so the minimal Codex
    // JSON path is used.
    // (`bash`/`launch-process` stay turn_id-gated because Claude Code
    // legitimately uses those names.)
    let is_explicit_windows_shell = matches!(
        tool_name.as_str(),
        "powershell" | "pwsh" | "cmd" | "cmd.exe"
    );
    // Claude Code on Windows DOES send `PowerShell` (dcg's own installer
    // registers its Claude hook for `Bash|PowerShell|Monitor`), and classifying those
    // payloads as Codex answered every deny in the minimal shape — no ruleId,
    // packId, severity, allow-once code or remediation. An Anthropic tool-use
    // id (`toolu_…`) is the precise wire marker: Codex never emits one. The
    // environment is deliberately not consulted — a Codex session launched
    // inside Claude Code inherits `CLAUDECODE`, and answering Codex in Claude
    // shape is the direction that fails open.
    let has_anthropic_tool_use_id = input
        .tool_use_id
        .as_ref()
        .and_then(serde_json::Value::as_str)
        .is_some_and(|id| id.starts_with("toolu_"));
    if is_explicit_windows_shell && !has_anthropic_tool_use_id {
        return HookProtocol::Codex;
    }

    // --- Claude-compatible indicators ---
    // Claude Code uses tool_name="Bash", "Monitor" or "launch-process"; Codex-style
    // shell payloads can also use PowerShell names. These tool names are not
    // Gemini's shell tool names, so check them before Gemini envelope fields.
    // Claude Code payloads also include session_id/cwd/transcript_path, which
    // would otherwise trigger a false Gemini classification (issue #77).
    if is_claude_compatible_shell_tool {
        return HookProtocol::ClaudeCompatible;
    }

    // The CLAUDE_CODE env var provides a strong secondary signal when the
    // tool name is ambiguous or absent.
    let is_claude_event =
        hook_event_name.is_empty() || hook_event_name.eq_ignore_ascii_case("pretooluse");
    let has_claude_env = std::env::var_os("CLAUDE_CODE").is_some()
        || std::env::var_os("CLAUDE_SESSION_ID").is_some();
    if has_claude_env && is_claude_event {
        return HookProtocol::ClaudeCompatible;
    }

    // --- Gemini indicators ---
    // Gemini uses tool_name="run_shell_command" and hook_event_name="BeforeTool".
    // It also sends envelope fields (session_id, transcript_path, cwd, timestamp)
    // but those alone are NOT sufficient since Claude Code also sends them.
    let is_gemini_tool = matches!(
        tool_name.as_str(),
        "run_shell_command" | "run-shell-command"
    );
    let is_gemini_event = hook_event_name.eq_ignore_ascii_case("beforetool");
    let has_gemini_envelope = input.session_id.is_some()
        || input.transcript_path.is_some()
        || input.cwd.is_some()
        || input.timestamp.is_some();

    // Strong Gemini signal: BeforeTool event with run_shell_command tool.
    if is_gemini_event && is_gemini_tool {
        return HookProtocol::Gemini;
    }

    // Weaker Gemini signal: envelope fields present AND Gemini-specific
    // event name (but possibly a different tool name).
    if is_gemini_event && has_gemini_envelope {
        return HookProtocol::Gemini;
    }

    // Envelope fields alone with a Gemini tool name (some integrations
    // omit hook_event_name).
    if has_gemini_envelope && is_gemini_tool {
        return HookProtocol::Gemini;
    }

    // Bare run_shell_command without Gemini context -- treat as Copilot
    // (some Copilot integrations use this tool name without `event`).
    if is_gemini_tool {
        return HookProtocol::Copilot;
    }

    // --- Default: Claude Code compatible (safest default) ---
    HookProtocol::ClaudeCompatible
}

/// Return whether `tool_name` is a VS Code Copilot Chat terminal tool.
///
/// Current VS Code documentation uses `runTerminalCommand`; live payloads have
/// also used `run_in_terminal`, and `runInTerminal` appears in compatibility
/// layers. Names are lowercased by the caller before reaching this helper.
fn is_vscode_terminal_tool(tool_name: &str) -> bool {
    matches!(
        tool_name,
        "runterminalcommand" | "run_in_terminal" | "runinterminal"
    )
}

pub(crate) fn is_supported_shell_tool(tool_name: Option<&str>) -> bool {
    let Some(tool_name) = tool_name else {
        return false;
    };

    let normalized = tool_name.to_ascii_lowercase();
    is_vscode_terminal_tool(&normalized)
        || matches!(
            normalized.as_str(),
            "bash"
            // Claude Code's Monitor command is a POSIX shell script. Its
            // commandless WebSocket form is ignored during extraction (#529).
            | "monitor"
            | "launch-process"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "cmd.exe"
            | "run_shell_command"
            | "run-shell-command"
            // Cursor's shell tool. Cursor runs Claude Code's `PreToolUse`
            // hooks from `~/.claude/settings.json` and renames `Bash` to
            // `Shell` on the way (its "third-party hooks" mapping), so a dcg
            // installed for Claude Code that did not know the name let every
            // Cursor command through unjudged (#518).
            | "shell"
            // The unified-exec shell tool, argument `cmd` (see `ToolInput`).
            // Muse Code exposes it next to `shell` (#572); a matched call
            // that dcg did not recognize had no opinion, and so ran.
            | "exec_command"
            // Factory Droid's Execute tool uses tool_input.command (#617).
            // It names a generic shell executor, not a particular dialect.
            | "execute"
            // Hermes Agent shell tool. Distinct from Cursor's "terminal"
            // wrapper script which translates upstream to "Bash" before
            // invoking dcg, so the only path here is genuine Hermes input.
            | "terminal"
            // Grok (xAI) shell tool. Grok aliases Claude-style "Bash" to an
            // internal terminal tool before invoking hooks. Older builds put
            // `run_terminal_cmd` on the wire; current Grok Build documents
            // `run_terminal_command` (issue #319). Accept both spellings —
            // missing either one makes the hook silently fail open on the
            // exact path Grok uses.
            | "run_terminal_cmd"
            | "run_terminal_command"
        )
}

impl HookInput {
    /// Whether the envelope identifies Factory Droid's direct `Execute`
    /// hook. Factory tool names and matchers are case-sensitive; a generic
    /// lowercased shell alias is sufficient to evaluate a command, but must
    /// not by itself select a different agent's profile. Other hosts' strong
    /// markers keep their established protocol and identity.
    #[must_use]
    pub fn is_droid_execute(&self) -> bool {
        self.tool_name.as_deref() == Some("Execute")
            && self
                .hook_event_name
                .as_deref()
                .is_none_or(|event| event == "PreToolUse")
            && self.cursor_version.is_none()
            && self.tool_call.is_none()
            && self.tool_calls.is_none()
            && detect_protocol(self) == HookProtocol::ClaudeCompatible
    }

    /// Identify an unambiguous non-Claude host sharing Claude's response
    /// protocol, solely to select its self-healing settings path. Call only
    /// after [`detect_protocol`] returned [`HookProtocol::ClaudeCompatible`]
    /// so these markers never override another protocol's wire identity.
    #[must_use]
    pub fn claude_compatible_host_for_self_heal(&self) -> Option<crate::agent::Agent> {
        if self
            .tool_calls
            .as_ref()
            .is_some_and(|calls| calls.iter().any(is_batch_shell_call))
        {
            return Some(crate::agent::Agent::Custom("vscode-agent-host".to_owned()));
        }
        if self
            .cursor_version
            .as_deref()
            .is_some_and(|version| !version.trim().is_empty())
        {
            return Some(crate::agent::Agent::CursorIde);
        }
        if self.is_droid_execute() {
            return Some(crate::agent::Agent::Droid);
        }
        None
    }

    /// Whether the caller asked for an explicit allow line (see
    /// [`Self::dcg_explicit_verdict`]). Only a JSON `true` counts.
    #[must_use]
    pub fn requests_explicit_verdict(&self) -> bool {
        matches!(
            self.dcg_explicit_verdict,
            Some(serde_json::Value::Bool(true))
        )
    }

    /// Whether this payload is a shell tool call by its envelope alone,
    /// whether or not a command could be extracted from it. A host that fails
    /// closed (#572) blocks a shell call with no readable command instead of
    /// treating it as "not a shell call".
    #[must_use]
    pub fn is_shell_tool_call(&self) -> bool {
        is_shell_hook_candidate(self)
    }

    /// Whether the payload declares a permission mode in which no human is
    /// guaranteed to answer a prompt (`bypassPermissions`, `dontAsk`).
    ///
    /// Claude Code documents that a hook `deny` blocks in every mode,
    /// including `bypassPermissions`, but not what a hook `ask` does there.
    /// dcg answers an unverified command (deadline or size exhausted) with
    /// `ask` by default, which in these modes may be waved through for
    /// exactly the command dcg declined to inspect, so such payloads get the
    /// `unverified_decision = "deny"` posture automatically.
    #[must_use]
    pub fn declares_unattended_permission_mode(&self) -> bool {
        self.permission_mode
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .is_some_and(|mode| {
                mode.eq_ignore_ascii_case("bypassPermissions")
                    || mode.eq_ignore_ascii_case("dontAsk")
            })
    }
}

/// Infer the command parser's dialect from an explicit, trustworthy shell
/// tool name.
///
/// Generic terminal adapters do not identify the shell that ultimately
/// executes their command, so they intentionally remain [`ShellDialect::Unknown`].
/// A protocol classification must never be used as a dialect proxy.
#[must_use]
pub(crate) fn shell_dialect_for_tool_name(tool_name: Option<&str>) -> ShellDialect {
    let Some(tool_name) = tool_name else {
        return ShellDialect::Unknown;
    };

    match tool_name.to_ascii_lowercase().as_str() {
        "bash" | "monitor" => ShellDialect::Posix,
        "powershell" | "pwsh" => ShellDialect::PowerShell,
        "cmd" | "cmd.exe" => ShellDialect::Cmd,
        _ => ShellDialect::Unknown,
    }
}

/// Resolve the dialect a `Bash`-labeled Codex or Reasonix payload is evaluated
/// under.
///
/// Codex names its shell tool `Bash` on every platform (its hooks schema
/// mirrors Claude Code's), but its PreToolUse payload carries only
/// `{"command": …}` (`codex-rs/core/src/tools/handlers/unified_exec/exec_command.rs`,
/// `pre_tool_use_payload`) — not the shell the command will run in. On native
/// Windows that shell is PowerShell by default
/// (`codex-rs/shell-command/src/shell_detect.rs`), yet the tool's `shell`
/// parameter lets the model request `bash`/`sh` (Git Bash, or WSL's launcher,
/// whichever is on `PATH`), and Codex falls back to `cmd.exe` when the
/// requested shell is missing. The label alone therefore cannot name the
/// dialect.
///
/// Evaluating every such payload as POSIX turned PowerShell's backtick escape
/// (`"`n"`) into an unterminated command substitution and denied a read-only
/// command (#379). Evaluating every one as PowerShell instead let the
/// POSIX-only forms a requested bash would execute — a backquoted
/// substitution in an expanding heredoc, ``x=`…` ``, `eval '…'`, a
/// backslash-continued line — pass unseen. The command text separates the
/// two cases: a command whose POSIX substitution parse fails cannot run under
/// bash (the shell rejects it as well), so it is evaluated as PowerShell;
/// anything that parses as POSIX is evaluated as `Unknown`, the fail-closed
/// union of every dialect, exactly as a mislabeled Agent Host payload is
/// (#322). A command the parser refuses for its size says nothing about the
/// shell and keeps the union.
///
/// Reasonix (#358) has the same ambiguity. Its shell tool is named `bash`
/// unless the host rebinds it as `pwsh`, and the interpreter behind the name
/// is "real bash, or PowerShell on a Windows host without bash"
/// (`internal/tool/builtin/bash.go`). So a `bash`-labeled Reasonix payload on
/// Windows gets the same resolution.
///
/// Claude Code's `Bash` tool on Windows is Git Bash, so the resolution is
/// gated on those two protocols. A hook always runs on the host that executes
/// the command, so `host_is_windows` (`cfg!(windows)` at the call site) is
/// the platform signal: a Codex session under WSL runs a Linux dcg and keeps
/// POSIX. Explicit `powershell`/`pwsh`/`cmd` labels are never touched.
#[must_use]
pub(crate) fn codex_host_shell_dialect(
    labeled: ShellDialect,
    protocol: HookProtocol,
    host_is_windows: bool,
    command: &str,
) -> ShellDialect {
    let label_is_ambiguous = matches!(protocol, HookProtocol::Codex | HookProtocol::Reasonix);
    if labeled != ShellDialect::Posix || !label_is_ambiguous || !host_is_windows {
        return labeled;
    }
    if command.len() > crate::heredoc::MAX_SUBSTITUTION_SOURCE_BYTES {
        return ShellDialect::Unknown;
    }
    // The same masked view the POSIX evaluation path parses, so the verdict
    // here matches the one that path would reach.
    let data_view = crate::heredoc::mask_non_expanding_data_heredocs(command);
    let posix_view = crate::heredoc::mask_inert_interpreter_stdin(data_view.as_ref());
    match crate::heredoc::extract_posix_command_substitutions(posix_view.as_ref()) {
        Ok(_) => ShellDialect::Unknown,
        Err(crate::heredoc::PosixCommandSubstitutionParseError) => ShellDialect::PowerShell,
    }
}

/// PowerShell approved verbs (the `Verb-Noun` cmdlet naming standard).
///
/// Compared case-insensitively against the verb half of a candidate cmdlet
/// token. This is the full Microsoft approved-verb list rather than a
/// destructive subset: the list only ever WIDENS a dialect to `Unknown`
/// (fail-closed union), so an over-broad match costs one extra dialect's
/// evaluation, while an omission re-opens the #322 hole for cmdlets built on
/// that verb.
const POWERSHELL_APPROVED_VERBS: &[&str] = &[
    "add",
    "approve",
    "assert",
    "backup",
    "block",
    "build",
    "checkpoint",
    "clear",
    "close",
    "compare",
    "complete",
    "compress",
    "confirm",
    "connect",
    "convert",
    "convertfrom",
    "convertto",
    "copy",
    "debug",
    "deny",
    "deploy",
    "disable",
    "disconnect",
    "dismount",
    "edit",
    "enable",
    "enter",
    "exit",
    "expand",
    "export",
    "find",
    "format",
    "get",
    "grant",
    "group",
    "hide",
    "import",
    "initialize",
    "install",
    "invoke",
    "join",
    "limit",
    "lock",
    "measure",
    "merge",
    "mount",
    "move",
    "new",
    "open",
    "optimize",
    "out",
    "ping",
    "pop",
    "protect",
    "publish",
    "push",
    "read",
    "receive",
    "redo",
    "register",
    "remove",
    "rename",
    "repair",
    "request",
    "reset",
    "resize",
    "resolve",
    "restart",
    "restore",
    "resume",
    "revoke",
    "save",
    "search",
    "select",
    "send",
    "set",
    "show",
    "skip",
    "split",
    "start",
    "step",
    "stop",
    "submit",
    "suspend",
    "switch",
    "sync",
    "test",
    "trace",
    "unblock",
    "undo",
    "uninstall",
    "unlock",
    "unprotect",
    "unpublish",
    "unregister",
    "update",
    "use",
    "wait",
    "watch",
    "write",
];

/// Return whether `token` has the shape of a PowerShell cmdlet invocation:
/// `Verb-Noun` where the verb is on the approved-verb list and the noun is a
/// single alphanumeric word.
fn is_powershell_cmdlet_token(token: &str) -> bool {
    let Some((verb, noun)) = token.split_once('-') else {
        return false;
    };
    if verb.is_empty()
        || noun.is_empty()
        || !verb.bytes().all(|b| b.is_ascii_alphabetic())
        || !noun.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return false;
    }
    POWERSHELL_APPROVED_VERBS
        .iter()
        .any(|approved| verb.eq_ignore_ascii_case(approved))
}

/// Windows destructive commands whose *bare name* collides with POSIX (`rm`,
/// `del`) or is simply unknown to POSIX (`rd`, `ri`). The name alone is
/// ambiguous, so widening additionally requires a Windows-shell-only argument
/// shape (see [`segment_is_windows_alias_invocation`]).
const WINDOWS_DESTRUCTIVE_ALIASES: &[&str] = &["rm", "ri", "del", "rd", "rmdir", "erase"];

/// Cmd built-ins that write, rename or link a file the credential/`.git`
/// classifier already judges. `core::credential_files::shell::windows_shells`
/// implements every one of them, but `classify_cmd_builtin` is reached only
/// under `ShellDialect::Cmd`, and a `Bash`-labeled payload never became `Cmd`:
/// `command_has_powershell_shape` recognised cmd *deleters* (`del /s /q`) and
/// `format D:` but no cmd *writer*, so `copy nul .git\config` kept the Posix
/// dialect, where `\config` is an escape rather than a separator, and was
/// allowed. Prepending an unrelated `Get-Item z;` to the identical command
/// denied it, which is what isolates this to the dialect rather than to the
/// rules behind it.
///
/// These are ordinary English words, so — exactly as with the aliases above —
/// the bare verb is never enough; see [`segment_is_cmd_writer_invocation`].
const CMD_WRITER_VERBS: &[&str] = &[
    "copy", "xcopy", "robocopy", "move", "ren", "rename", "mklink",
];

/// Executable names with no POSIX counterpart, each already a keyword on a
/// default-on `windows.*` row with a rule behind it.
///
/// Unlike [`WINDOWS_DESTRUCTIVE_ALIASES`] and [`CMD_WRITER_VERBS`], these need
/// no corroborating argument shape: nothing on a POSIX system is called
/// `diskpart` or `bcdedit`, so the command word alone settles the payload.
///
/// Each was MEASURED allow-by-default and deny-when-the-pack-is-named before
/// being listed, because a name with no rule behind it would widen the hot
/// path and buy nothing — the same trade `KEYWORDS_DEAD_BUT_COVERED` records
/// for the registry rows:
///
/// ```text
/// diskpart /s script.txt                 -> windows.system:diskpart
/// bcdedit /deletevalue safeboot          -> windows.system:bcdedit-delete
/// cipher /w:C:\                          -> windows.system:cipher-wipe
/// wbadmin delete catalog -quiet          -> windows.system:wbadmin-delete
/// fsutil file setzerodata … C:\data.db   -> windows.system:fsutil-setzerodata
/// fsutil volume dismount C:              -> windows.system:fsutil-volume-dismount
/// ```
///
/// `icacls`, `cacls` and `takeown` are NOT here even though
/// `system.permissions` now claims them: that pack is opt-in, so the name would
/// widen the dialect for every host while buying coverage only where the pack
/// is enabled. They reach their rules through that pack's own keyword rows.
///
/// Deliberately absent, each for its own reason: `reg`, `sc` and `net` collide
/// with POSIX (samba ships `net`) and belong to the opt-in `windows.misc`;
/// `schtasks` and `attrib` have no rule claiming them yet, so listing them
/// would be a dead widening; and `format` keeps its drive-letter requirement in
/// [`segment_is_format_drive_invocation`] because the bare word is ordinary
/// English.
const WINDOWS_ONLY_EXECUTABLES: &[&str] = &["diskpart", "bcdedit", "cipher", "wbadmin", "fsutil"];

/// Windows verbs that delete a single FILE, as opposed to a tree.
///
/// [`WINDOWS_DESTRUCTIVE_ALIASES`] already covers the tree deletes, but it
/// requires a Windows-shell-only SWITCH (`-Recurse`, `/s`) to corroborate the
/// name — which is right for `rm`/`rd`, and is exactly what a single-file
/// delete never carries. So `del .git\config` and
/// `del %USERPROFILE%\.ssh\authorized_keys` kept the Posix dialect, and the
/// protected-file rule written for precisely them (`parse_cmd_protected_file_segment`,
/// #486) never ran: measured allowed while `rm .git/config` and
/// `rm ~/.ssh/authorized_keys` denied (#491).
///
/// `rm` is DELIBERATELY ABSENT. It is the most common destructive command
/// there is, and it takes POSIX escapes — `rm foo\ bar` would widen every
/// ordinary Bash deletion of a filename containing an escaped space. `rd` and
/// `rmdir` are absent for a different reason: they are directory verbs, the
/// switch rule already covers them, and `rd /s /q` is the spelling that
/// matters.
///
/// `ri` is PowerShell's `Remove-Item` alias and is here rather than in the
/// executables list because it is also Ruby's documentation browser: `ri Array`
/// must keep the Posix dialect, which the operand requirement below enforces
/// and `the_unknown_dialect_fanout_does_not_claim_ordinary_posix_deletes`
/// pins.
const WINDOWS_FILE_DELETE_VERBS: &[&str] = &["del", "erase", "ri"];

/// PowerShell `Remove-Item` parameter names used as the discriminator. A
/// single-dash token whose name is a >=3-character prefix of one of these is
/// unmistakably PowerShell: POSIX/GNU `rm` never accepts a single-dash
/// multi-letter *word* (`-rf` is a short-flag cluster, not `-recurse`), and
/// GNU long options use a double dash (`--recursive`). The 3-char floor keeps
/// `-r`/`-f`/`-rf` (POSIX) from ever matching.
const REMOVE_ITEM_PS_PARAM_WORDS: &[&str] = &[
    "recurse",
    "force",
    "path",
    "literalpath",
    "include",
    "exclude",
    "filter",
    "confirm",
    "whatif",
];

/// Return whether `token` is a single-dash PowerShell parameter (`-Recurse`,
/// `-Force`, `-Path`, …) rather than a POSIX short-flag cluster. Requires a
/// single leading `-`, an all-alphabetic name of length >= 3, and that name to
/// be a prefix of a known `Remove-Item` parameter.
fn is_powershell_parameter_token(token: &str) -> bool {
    let Some(name) = token.strip_prefix('-') else {
        return false;
    };
    // A second dash means a GNU long option (`--recursive`), not PowerShell.
    if name.starts_with('-') || name.len() < 3 || !name.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    REMOVE_ITEM_PS_PARAM_WORDS
        .iter()
        .any(|word| word.starts_with(&lower))
}

/// Return whether `token` is the cmd.exe recursion switch `/s` (alone or
/// stuck to `/q`). `/s` is the switch that makes `del`/`rd` catastrophic. A
/// literal `/s` *can* be a POSIX absolute path, so this is only consulted
/// after the segment already leads with a destructive alias, and widening to
/// `Unknown` is the fail-closed direction: the worst case is that a bizarre
/// POSIX `rm /s` gets the union-of-dialects evaluation (still allowed — no
/// windows rule matches a bare `rm` with a `/s` operand), never a fail-open.
/// Bare `/q`/`/f` do not recurse, so they are not widening triggers alone.
fn is_cmd_switch_token(token: &str) -> bool {
    matches!(token.to_ascii_lowercase().as_str(), "/s" | "/s/q" | "/q/s")
}

/// Return whether a single statement segment is a Windows-shell invocation of
/// a destructive alias — either PowerShell (`rm -Recurse -Force …`) or cmd
/// (`del /s /q …`, `rd /s …`). The bare alias is never enough; a
/// Windows-shell-only argument shape must accompany it so a plain POSIX
/// `rm -rf ./build` keeps the Posix dialect.
///
/// A bare `--` ends the scan: it is POSIX end-of-options, after which
/// `-Recurse`/`/s` are filenames, not flags. PowerShell never spells options
/// with `--`, so stopping there cannot miss a real PowerShell command while
/// it does stop `rm -- -Recurse` (deleting a file literally named
/// `-Recurse`) from being mis-widened.
fn segment_is_windows_alias_invocation(segment: &str) -> bool {
    let mut tokens = segment.split_whitespace();
    let Some(first) = tokens.next() else {
        return false;
    };
    let name = first
        .to_ascii_lowercase()
        .strip_suffix(".exe")
        .map_or_else(|| first.to_ascii_lowercase(), str::to_string);
    if !WINDOWS_DESTRUCTIVE_ALIASES.contains(&name.as_str()) {
        return false;
    }
    tokens
        .take_while(|token| *token != "--")
        .any(|token| is_powershell_parameter_token(token) || is_cmd_switch_token(token))
}

/// Return whether `token` is a Windows *path* rather than a POSIX word: a
/// drive-letter root (`C:\tmp\x`), a `%VAR%` expansion (`%USERPROFILE%\…`), or
/// a backslash used as a separator (`.git\config`).
///
/// The separator test requires the byte after `\` to be alphanumeric, which is
/// what keeps POSIX escapes out: `foo\ bar` (escaped space), `a\*b` and `a\$b`
/// all put punctuation there. A quoted `\n` would qualify, but this predicate
/// is only ever consulted once the leading token is already a cmd writer verb,
/// so that is not a shape a POSIX command reaches.
/// Return whether `token` is a cmd.exe `%VAR%` expansion.
///
/// Split out of [`is_windows_path_token`] so the command-word test can ask for
/// it WITHOUT the backslash-separator branch: `\rm -rf /tmp/x` is an ordinary
/// POSIX idiom for bypassing an alias, and a command word carrying a backslash
/// must not widen the dialect on that alone.
fn is_percent_expansion(token: &str) -> bool {
    token
        .split_once('%')
        .and_then(|(_, rest)| rest.split_once('%'))
        .is_some_and(|(name, _)| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

/// Return whether the segment's COMMAND WORD is assembled with cmd.exe syntax:
/// a `^` escape (`doc^ker`) or a `%VAR%` expansion (`%COMSPEC%`).
///
/// `cmd_caret_escaped_executable_denies_under_unknown_dialect` proves the
/// decoder behind this works — but it forces `ShellDialect::Unknown`, and
/// nothing widened a bare caret, so through the real hook
/// `doc^ker system prune -af` was ALLOWED while `docker system prune -af`
/// denied. A test that supplies the dialect cannot prove the dialect is
/// reachable.
///
/// A caret ANYWHERE is emphatically not the signal. `grep -rn '^fn main' src/`
/// and `sed -n 's/^use //p' src/lib.rs` are ordinary Bash, and widening on
/// those would down-trust a large fraction of real commands into the
/// fail-closed union. Restricting the test to the FIRST token is what
/// separates them, and it is exactly where the obfuscation has to sit to
/// change which executable runs. A quoted first token is data to whatever
/// shell runs it, not an executable name being assembled, so it is excluded.
fn segment_command_word_is_cmd_assembled(segment: &str) -> bool {
    use crate::normalize::{
        NormalizeTokenKind, ShellTokenDecoder, ShellTokenRole, tokenize_for_shell_dialect,
    };

    let Some(first) = segment.split_whitespace().next() else {
        return false;
    };
    if first.starts_with(['"', '\'']) {
        return false;
    }
    // A quote can begin inside a word: Python's r"^" is one such token
    // when the conservative heredoc scan encounters re.compile(r"^").
    // Only an unquoted caret can assemble a cmd executable; a quoted caret
    // is literal text. Keep real g^it / doc^ker evidence, including inside
    // interpreter strings passed through an opaque shell sink.
    let has_unquoted_caret = |word: &str| {
        let mut quote = None;
        for byte in word.bytes() {
            if let Some(delimiter) = quote {
                if byte == delimiter {
                    quote = None;
                }
            } else if matches!(byte, b'\'' | b'"') {
                quote = Some(byte);
            } else if byte == b'^' {
                return true;
            }
        }
        false
    };
    if !has_unquoted_caret(first) {
        return is_percent_expansion(first);
    }

    // A regex negated character class (`[^\n]*\n`, `[^a-z]+`) produced by
    // splitting a quoted regex at `|` starts with `[^` and closes `]`. In
    // cmd.exe `[` is a literal filename byte, never a separator or stripped
    // escape, so a solitary caret inside `[...]` cannot assemble a destructive
    // executable name. Preserve evidence if another unquoted caret, `%VAR%`,
    // or `!VAR!` appears in the same token.
    if let Some(after_negated_class) = first.strip_prefix("[^")
        && after_negated_class.contains(']')
        && !has_unquoted_caret(after_negated_class)
        && !first.contains(['%', '!'])
    {
        return false;
    }

    // The raw heredoc scan can split a regex at '(' and '|', presenting
    // ".*?)^\" as an apparent command word (#654). Cmd reads that as ".*?",
    // a closing group, and "^\": the only caret-bearing word decodes to a
    // directory root, which cannot be an executable. Use the existing Cmd
    // lexer so a real ")g^it" still supplies evidence. Do not infer anything
    // about runtime expansions or quote boundaries: the initial whitespace
    // split may end inside a quoted word, and Cmd does not quote apostrophes.
    // Bound this optional proof, which also runs before the whole-command
    // parse size gate.
    const MAX_CMD_SHAPE_WORD_BYTES: usize = 4096;
    // Another word beside the caret word may name an executable without
    // using a caret itself. Only punctuation-only fragments can lose evidence.
    if first.len() > MAX_CMD_SHAPE_WORD_BYTES
        || first.contains(['%', '!', '\'', '"'])
        || first
            .bytes()
            .any(|byte| byte.is_ascii_alphanumeric() || !byte.is_ascii())
    {
        return true;
    }
    // Cmd only splits ASCII whitespace. A Unicode whitespace byte can be
    // part of an executable path, so the apparent word must also be complete
    // under that rule before a directory-only fragment can withdraw evidence.
    let cmd_word_start = segment.trim_ascii_start();
    if !cmd_word_start.starts_with(first)
        || cmd_word_start
            .as_bytes()
            .get(first.len())
            .is_some_and(|byte| !byte.is_ascii_whitespace())
    {
        return true;
    }
    let mut decoder = ShellTokenDecoder::new(ShellDialect::Cmd);
    let mut saw_caret_word = false;
    for word in tokenize_for_shell_dialect(first, ShellDialect::Cmd)
        .iter()
        .filter(|token| token.kind == NormalizeTokenKind::Word)
        .filter_map(|token| token.text(first))
        .filter(|word| has_unquoted_caret(word))
    {
        saw_caret_word = true;
        if decoder
            .decode(word, ShellTokenRole::Syntax)
            .is_none_or(|decoded| {
                decoded.is_empty() || !decoded.bytes().all(|byte| matches!(byte, b'/' | b'\\'))
            })
        {
            return true;
        }
    }
    // A different tokenization that loses the candidate supplies no proof.
    !saw_caret_word
}

fn is_windows_path_token(token: &str) -> bool {
    let token = token.trim_matches(['"', '\'']);
    let bytes = token.as_bytes();
    let drive_root = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    let percent_expansion = token
        .split_once('%')
        .and_then(|(_, rest)| rest.split_once('%'))
        .is_some_and(|(name, _)| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        });
    let backslash_separator = bytes
        .windows(2)
        .any(|pair| pair[0] == b'\\' && pair[1].is_ascii_alphanumeric());
    drive_root || percent_expansion || backslash_separator
}

/// Return whether a single statement segment is a cmd *writer* invocation:
/// one of [`CMD_WRITER_VERBS`] carrying a Windows-path-shaped operand.
///
/// The operand requirement is the same discipline
/// [`segment_is_windows_alias_invocation`] applies, and for the same reason —
/// `copy`, `move` and `rename` are ordinary words, and a POSIX script named
/// `copy` must keep the Posix dialect. `--` ends the scan as POSIX
/// end-of-options.
fn segment_is_cmd_writer_invocation(segment: &str) -> bool {
    let mut tokens = segment.split_whitespace();
    let Some(first) = tokens.next() else {
        return false;
    };
    let lowered = first.to_ascii_lowercase();
    let name = lowered.strip_suffix(".exe").unwrap_or(&lowered);
    if !CMD_WRITER_VERBS.contains(&name) {
        return false;
    }
    tokens
        .take_while(|token| *token != "--")
        .any(is_windows_path_token)
}

/// Return whether a segment is a Windows single-FILE delete of a Windows path:
/// one of [`WINDOWS_FILE_DELETE_VERBS`] carrying a Windows-path-shaped operand.
///
/// The operand requirement is the same discipline the aliases and the cmd
/// writers are held to, and here it is what separates `del .git\config` from
/// `del notes.txt` and `ri .git\config` from `ri Array`.
fn segment_is_windows_file_delete_invocation(segment: &str) -> bool {
    let mut tokens = segment.split_whitespace();
    let Some(first) = tokens.next() else {
        return false;
    };
    let lowered = first.to_ascii_lowercase();
    let name = lowered.strip_suffix(".exe").unwrap_or(&lowered);
    if !WINDOWS_FILE_DELETE_VERBS.contains(&name) {
        return false;
    }
    tokens
        .take_while(|token| *token != "--")
        .any(is_windows_path_token)
}

/// Return whether a segment's command word is one of
/// [`WINDOWS_ONLY_EXECUTABLES`].
///
/// The name is taken after stripping any directory prefix and an `.exe`
/// suffix, so `C:\Windows\System32\diskpart.exe` and a git-bash
/// `/c/Windows/System32/bcdedit` both count.
fn segment_is_windows_only_executable(segment: &str) -> bool {
    let Some(first) = segment.split_whitespace().next() else {
        return false;
    };
    let lowered = first.trim_matches(['"', '\'']).to_ascii_lowercase();
    let base = lowered
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(lowered.as_str());
    let name = base.strip_suffix(".exe").unwrap_or(base);
    WINDOWS_ONLY_EXECUTABLES.contains(&name)
}

/// Return whether a segment runs Windows `format` against a drive letter
/// (`format D: /q`, `/c/Windows/System32/format.com E:`).
///
/// On a Windows host the Bash tool is git-bash, where `format.com` is on PATH,
/// but under the Posix dialect the `windows.filesystem` pack is skipped, so
/// `format D: /q` was allowed on exactly the platform its rule exists for.
/// Nothing on a POSIX system is spelled `format <letter>:`, so widening to the
/// fail-closed `Unknown` union costs nothing there.
fn segment_is_format_drive_invocation(segment: &str) -> bool {
    let mut tokens = segment.split_whitespace();
    let Some(first) = tokens.next() else {
        return false;
    };
    let base = first.rsplit(['/', '\\']).next().unwrap_or(first);
    if !["format", "format.com", "format.exe"]
        .iter()
        .any(|name| base.eq_ignore_ascii_case(name))
    {
        return false;
    }
    tokens.any(|token| {
        let token = token.trim_matches(['"', '\'']);
        let bytes = token.as_bytes();
        bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2..].iter().all(|&b| b == b'\\' || b == b'/')
    })
}

/// Return whether any statement/pipeline segment of `command` is unmistakably
/// Windows shell: a PowerShell cmdlet-shaped leading token (`Remove-Item …`,
/// `… ; Clear-Content …`), a destructive alias carrying a Windows-shell-only
/// argument (`rm -Recurse -Force …`, `del /s /q …`), or a cmd writer carrying a
/// Windows path (`copy nul .git\config`).
fn command_has_powershell_shape(command: &str) -> bool {
    use ast_grep_core::AstGrep;
    use ast_grep_language::SupportLang;

    let has_candidate = |source: &str| {
        source
            .split(['|', ';', '&', '\n', '\r', '(', '{'])
            .any(segment_has_windows_shape)
    };
    if !has_candidate(command) {
        return false;
    }
    // The cheap scan sees separators inside quoted arguments too: sed's
    // 's|^\./||' appeared to start a command with a cmd caret (#524). Only
    // withdraw that evidence when a complete, bounded Bash parse establishes
    // the actual command positions. Real substitutions, process substitutions,
    // groups and control-flow bodies are all visited, including inside quotes.
    // An invalid or oversized parse retains the conservative candidate.
    if command.len() > crate::heredoc::MAX_SUBSTITUTION_SOURCE_BYTES
        || crate::heredoc::longest_pipeline_stages(command)
            > crate::heredoc::MAX_PARSED_PIPELINE_STAGES
    {
        return true;
    }
    let Ok(ast) = AstGrep::try_new(
        crate::context::shell_parse_source(command).as_ref(),
        SupportLang::Bash,
    ) else {
        return true;
    };
    if ast.root().get_inner_node().has_error() {
        return true;
    }
    let mut pending = vec![ast.root()];
    while let Some(node) = pending.pop() {
        match node.kind().as_ref() {
            "ERROR" => return true,
            "command" if segment_has_windows_shape(node.text().as_ref()) => return true,
            // Interpreter source retains conservative Windows evidence:
            // an opaque or aliased sink can pass these strings to a shell.
            // Only the separately proven data bodies have been masked — and,
            // for pack activation off Windows, the proven inert interpreter
            // bodies (`command_is_windows_shell_payload_on_host`).
            "heredoc_body" if has_candidate(node.text().as_ref()) => return true,
            _ => {}
        }
        pending.extend(node.children());
    }
    false
}

fn segment_has_windows_shape(segment: &str) -> bool {
    segment
        .split_whitespace()
        .next()
        .is_some_and(is_powershell_cmdlet_token)
        || segment_is_windows_alias_invocation(segment)
        || segment_is_cmd_writer_invocation(segment)
        || segment_is_windows_file_delete_invocation(segment)
        || segment_is_windows_only_executable(segment)
        || segment_command_word_is_cmd_assembled(segment)
        || segment_is_format_drive_invocation(segment)
}

/// Down-trust a `Bash`-labeled dialect when the command itself is
/// unmistakably PowerShell.
///
/// VS Code's Agent Host transforms PowerShell tool calls before invoking
/// PreToolUse hooks and puts `tool_name: "Bash"` on the wire (#322, #252), so
/// dcg evaluated `Remove-Item -Recurse -Force` under the POSIX dialect —
/// where a cmdlet is just an unknown binary — and failed open. The tool-name
/// label is host-controlled and demonstrably wrong in the wild; when the
/// command's own shape contradicts it, the honest dialect is `Unknown`, which
/// evaluates the fail-closed union of every dialect. Explicit
/// `powershell`/`pwsh`/`cmd` labels are never widened (they already evaluate
/// the dialect the command will run under), and non-cmdlet POSIX commands are
/// unaffected.
pub fn refine_shell_dialect(command: &str, labeled: ShellDialect) -> ShellDialect {
    if labeled != ShellDialect::Posix {
        return labeled;
    }
    // A quoted heredoc body (`<<'EOF'`) is literal stdin data that no shell
    // executes, and it is a POSIX construct PowerShell does not have — its
    // presence corroborates the Bash label rather than contradicting it. Read
    // as command text, an ordinary hyphenated word in a commit message
    // (`Read-only`) looked like a verb-noun and down-trusted real Bash to
    // Unknown, where the fail-closed union denied the commit (issue #412).
    // Everything outside the body is still judged, so a genuinely mislabeled
    // `Remove-Item -Recurse -Force` is down-trusted exactly as before.
    //
    // Interpreter source keeps widening the dialect (see the `heredoc_body`
    // arm of `command_has_powershell_shape`), so the always-on rules still
    // judge Windows-shaped strings an opaque sink could run. It no longer
    // activates the disabled `windows.*` packs off Windows: that is
    // `command_is_windows_shell_payload`'s narrower question (#569).
    let visible = crate::heredoc::mask_non_expanding_data_heredocs(command);
    if command_has_powershell_shape(visible.as_ref()) {
        ShellDialect::Unknown
    } else {
        labeled
    }
}

/// [`command_is_windows_shell_payload`] with the host platform made explicit,
/// so both sides of its host-dependent interpreter-source rule are testable on
/// every CI platform.
///
/// Activation asks whether the payload IS a Windows-shell payload, which is a
/// narrower question than whether [`refine_shell_dialect`] should distrust the
/// label. A proven, quoted non-shell interpreter body (`python3 - <<'PY'`, see
/// [`crate::heredoc::mask_inert_interpreter_source`]) answers it no on a
/// non-Windows host (#569), and so does the same source written to a file from
/// a quoted heredoc and then run by that interpreter (#755). Its bytes are
/// Python/JavaScript/… source, and the heredoc operator around them is itself
/// proof that no PowerShell runs the payload: PowerShell reserves `<` and
/// rejects the whole script at parse time, and cmd.exe does not exist there. What the source can hand to a shell
/// is decided by its own runtime, and off Windows every implicit shell sink
/// (`os.system`, `shell=True`, `child_process.exec`, Ruby/Perl `system`, PHP
/// `shell_exec`) is `/bin/sh`. Counting a regex such as
/// `r'[^\n]{0,40}(x|y)'` (the `^` after `(x|y)` reads as a cmd caret) or prose
/// such as `install-l` as a Windows payload activated the disabled
/// `windows.*` packs on Linux/macOS, whose PowerShell and cmd segmenters then
/// judged the Python source and denied it as
/// `windows-filesystem-semantic-unverified` — after a statement bound that
/// 28 harmless lines stayed under and 29 crossed. The source itself still
/// reaches the raw-shell pack scan, the language analysis and the widened
/// dialect unchanged (#136, #278).
///
/// On a Windows host those implicit sinks run cmd.exe or PowerShell, so the
/// body keeps its evidence (the packs are on there by default anyway). Off
/// Windows the remaining routes are named by the text itself, and a command
/// that names one keeps the evidence too ([`names_windows_shell_route`]): a
/// PowerShell executable (`f("pwsh -c 'x; Clear-Content db'")` through an
/// aliased `os.system`), or a Windows `.exe` program, whose shell sinks are
/// cmd.exe even on a Linux host (WSL interop runs `python.exe - <<'PY'`).
/// Unquoted delimiters, shell receivers, `-c`/script-file owners, rebound
/// interpreter names and every other unproven case keep it on every host,
/// because `mask_inert_interpreter_source` declines to mask them.
fn command_is_windows_shell_payload_on_host(command: &str, host_is_windows: bool) -> bool {
    let visible = crate::heredoc::mask_non_expanding_data_heredocs(command);
    if !command_has_powershell_shape(visible.as_ref()) {
        return false;
    }
    if host_is_windows || names_windows_shell_route(command) {
        return true;
    }
    match crate::heredoc::mask_inert_interpreter_source(visible.as_ref()) {
        std::borrow::Cow::Borrowed(_) => true,
        std::borrow::Cow::Owned(outer) => command_has_powershell_shape(&outer),
    }
}

/// Whether `command` names, anywhere and quoted or not, a way for interpreter
/// source on a non-Windows host to reach a Windows shell: a PowerShell
/// executable (`pwsh`, `powershell`, any directory or `.exe`) as a whole word,
/// or any `.exe` program (WSL interop and Wine run them, and their implicit
/// shell is cmd.exe). Deliberately loose: it only ever keeps conservative
/// evidence.
pub(crate) fn names_windows_shell_route(command: &str) -> bool {
    command
        .split(|character: char| !character.is_ascii_alphanumeric())
        .any(|word| word.eq_ignore_ascii_case("pwsh") || word.eq_ignore_ascii_case("powershell"))
        || command.to_ascii_lowercase().contains(".exe")
}

/// Whether the command's own shape marks it a Windows-shell payload, which is
/// what `windows.*` pack activation asks (#451).
///
/// Activation matched `PowerShell | Cmd` only, and [`refine_shell_dialect`]
/// down-trusts a mislabeled `Bash` payload to `Unknown` — so on a non-Windows
/// host the packs never activated for the very payload shape #451 exists to
/// cover, and six rules that deny when the packs are explicitly enabled were
/// allowed by default. `format D: /q` is the sharpest case:
/// [`segment_is_format_drive_invocation`] was added *specifically* so that
/// command would reach `windows.filesystem:format-drive`, and the widening it
/// performs could not activate the pack it was widening for.
///
/// `Unknown` on its own must not activate the packs — it is also what an
/// unrecognised tool name produces, which proves nothing about the payload.
/// The command's shape is the signal, and it is the same one the refinement
/// already trusts enough to re-decide the entire dialect on — except that,
/// off Windows, proven inert interpreter source does not count as the payload
/// (#569; see [`command_is_windows_shell_payload_on_host`]).
pub fn command_is_windows_shell_payload(command: &str) -> bool {
    command_is_windows_shell_payload_on_host(command, cfg!(windows))
}

pub(crate) fn is_shell_hook_candidate(input: &HookInput) -> bool {
    if is_supported_shell_tool(input.tool_name.as_deref()) {
        return true;
    }

    // Antigravity CLI (`agy`): the shell tool is `run_command`, named under
    // `toolCall.name`, with the command in `toolCall.args.CommandLine`.
    if let Some(tool_call) = input.tool_call.as_ref() {
        let name = tool_call
            .name
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if name == "run_command" || (name.is_empty() && tool_call.args.is_some()) {
            return true;
        }
    }

    // VS Code Agent Host: any batched entry that looks like a shell call
    // (issue #252).
    if input
        .tool_calls
        .as_ref()
        .is_some_and(|calls| calls.iter().any(is_batch_shell_call))
    {
        return true;
    }

    input.tool_name.is_none()
        && matches!(detect_protocol(input), HookProtocol::Copilot)
        && (input.tool_input.is_some() || input.tool_args.is_some())
}

/// Return whether a batched `toolCalls[]` entry should be treated as a shell
/// invocation.
///
/// Mirrors the singular `toolCall` posture so the batch path can never be the
/// weaker gate (a fail-open direction): a supported shell tool name, the
/// Antigravity CLI's `run_command`, or a nameless entry that still carries
/// args all qualify.
fn is_batch_shell_call(call: &ToolCall) -> bool {
    let name = call
        .name
        .as_deref()
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    if name.is_empty() {
        return call.args.is_some();
    }
    name == "run_command" || is_supported_shell_tool(Some(&name))
}

/// Extract every shell command from an Antigravity (`agy`) `toolCall` envelope.
///
/// `agy`'s `run_command` tool carries the command in
/// `toolCall.args.CommandLine` (PascalCase); the shared args extraction also
/// accepts the lowercase `command` key used by other agents in case `agy` ever
/// normalizes.
fn extract_commands_from_tool_call(tool_call: &ToolCall) -> Vec<String> {
    tool_call
        .args
        .as_ref()
        .map(extract_commands_from_tool_args)
        .unwrap_or_default()
}

/// Every non-empty command string in a `tool_input` object: `command` first
/// (the historical primary), then a distinct `cmd` (#572). Returning only the
/// first one would let a harmless `command` answer for a destructive `cmd`.
fn extract_commands_from_tool_input(tool_input: &ToolInput) -> Vec<String> {
    let mut commands: Vec<String> = Vec::new();
    for value in [tool_input.command.as_ref(), tool_input.cmd.as_ref()] {
        if let Some(serde_json::Value::String(s)) = value {
            if !s.is_empty() && !commands.contains(s) {
                commands.push(s.clone());
            }
        }
    }
    commands
}

/// Extract every shell command from a `toolArgs` / `toolCall.args` /
/// `toolCalls[].args` value.
///
/// Accepts the dominant lowercase `command` object key (Claude / Copilot / VS
/// Code Agent Host), the `CommandLine` / `commandLine` / `Command` variants
/// (agy and Windows-shell payloads), a JSON-encoded string carrying any of
/// those object forms (the Agent Host stringifies `args`), and a bare
/// non-empty string as the command itself. Keep the historical primary-key
/// order, but retain every distinct command for independent evaluation: a
/// harmless `command` must not hide Antigravity's destructive `CommandLine`.
/// Joining conflicting values would let one value's unterminated quote or
/// trailing backslash absorb a sibling command, so the caller receives a list.
fn extract_commands_from_tool_args(tool_args: &serde_json::Value) -> Vec<String> {
    match tool_args {
        serde_json::Value::Object(map) => {
            let mut commands = Vec::new();
            for key in ["command", "CommandLine", "commandLine", "Command"] {
                if let Some(serde_json::Value::String(s)) = map.get(key) {
                    if !s.is_empty() && !commands.contains(s) {
                        commands.push(s.clone());
                    }
                }
            }
            commands
        }
        serde_json::Value::String(s) => {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(s) {
                extract_commands_from_tool_args(&parsed)
            } else if s.is_empty() {
                Vec::new()
            } else {
                vec![s.clone()]
            }
        }
        _ => Vec::new(),
    }
}

/// Extract a command and its independent protocol/dialect context from hook
/// input.
///
/// Commands displaced by a conflicting alias pair (issue #410) ride along in
/// `additional_commands`, so every spelling the host sent is evaluated and a
/// deny on any of them answers for the payload.
#[must_use]
pub fn extract_command_with_context(input: &HookInput) -> Option<ExtractedHookCommand> {
    let mut extracted = match extract_command_with_context_inner(input) {
        Some(extracted) => extracted,
        // The retained spelling of a conflicting alias pair carried no command,
        // but a displaced one did. Returning `None` here dropped it silently:
        // the payload PARSES, so there is no read error, no stderr warning, no
        // history row, and `DCG_FAIL_CLOSED` cannot catch it either — strictly
        // worse than the pre-#410 behaviour, where the duplicate key produced a
        // parse error that fail-closed operators did block. `{"tool_input":{},
        // "toolInput":{"command":"rm -rf /"}}` is the whole exploit.
        //
        // The `is_shell_hook_candidate` gate still applies, so a non-shell tool
        // is as ignored as it ever was.
        None => {
            let first = input
                .alias_conflict_commands
                .first()
                .filter(|_| is_shell_hook_candidate(input))?;
            let labeled = shell_dialect_for_tool_name(input.tool_name.as_deref());
            let protocol = detect_protocol(input);
            ExtractedHookCommand {
                command: first.clone(),
                protocol,
                dialect: refine_shell_dialect(
                    first,
                    codex_host_shell_dialect(labeled, protocol, cfg!(windows), first),
                ),
                additional_commands: Vec::new(),
            }
        }
    };
    if !input.alias_conflict_commands.is_empty() {
        let labeled = shell_dialect_for_tool_name(input.tool_name.as_deref());
        for command in &input.alias_conflict_commands {
            let already_present = extracted.command == *command
                || extracted
                    .additional_commands
                    .iter()
                    .any(|(existing, _)| existing == command);
            if already_present {
                continue;
            }
            let dialect = refine_shell_dialect(
                command,
                codex_host_shell_dialect(labeled, extracted.protocol, cfg!(windows), command),
            );
            extracted
                .additional_commands
                .push((command.clone(), dialect));
        }
    }
    Some(extracted)
}

fn extract_command_with_context_inner(input: &HookInput) -> Option<ExtractedHookCommand> {
    let protocol = detect_protocol(input);
    let labeled = shell_dialect_for_tool_name(input.tool_name.as_deref());
    // The label alone cannot name the dialect of a Codex `Bash` payload on
    // Windows (#379), so each command resolves its own; a Posix label whose
    // command is unmistakably PowerShell then widens to the union (#322).
    let resolve = |command: &str, label: ShellDialect| {
        refine_shell_dialect(
            command,
            codex_host_shell_dialect(label, protocol, cfg!(windows), command),
        )
    };

    // Only process shell-command invocations for supported clients. Copilot
    // can omit toolName and put the shell command directly in toolArgs, so
    // treat that distinctive envelope as a shell candidate too.
    if !is_shell_hook_candidate(input) {
        return None;
    }

    // VS Code Agent Host batches shell invocations in `toolCalls[]`, each
    // with a JSON-encoded `args` string (issue #252). Every shell entry is
    // extracted as its OWN command with its OWN per-entry dialect — never
    // joined into one string. Joining let an entry ending in an unterminated
    // quote or a trailing backslash absorb the following entry during
    // tokenization, masking its destructive command from the evaluator
    // (fail-open). The first extracted command is the primary; the rest ride
    // along in `additional_commands` for the hook driver to evaluate
    // independently.
    //
    // Every OTHER command-bearing field of the same envelope is appended as a
    // further entry: a singular `toolCall`, `tool_input.command`, and
    // `tool_args`. Returning on the batch alone let a destructive sibling in
    // those fields ride along unevaluated — e.g. `{"tool_name":"Bash",
    // "tool_input":{"command":"rm -rf /"},"toolCalls":[{"name":"bash",
    // "args":"{\"command\":\"ls -la\"}"}]}` was silently allowed because the
    // benign batch entry answered for the whole payload.
    // One collection for every envelope shape (#428). The batch branch used to
    // be the only one that gathered the sibling fields; the fall-through
    // returned on the first field it found, so a command in a
    // lower-precedence field was never evaluated:
    //
    //   {"tool_name":"Bash","tool_input":{"command":"ls"},
    //    "tool_args":{"command":"rm -rf /"}}                 -> was allowed
    //   {"tool_name":"Bash","tool_calls":[], …same fields…}   -> denied
    //
    // Adding an *empty* `tool_calls` array flipped the verdict, which is what
    // showed the difference was accidental. Collecting in one place keeps the
    // primary command exactly where it was for every existing shape —
    // `toolCalls[]` entries, then a singular `toolCall` (Antigravity nests the
    // command under `toolCall.args.CommandLine`), then `tool_input`, then
    // `tool_args` — and stops dropping the rest.
    let mut commands: Vec<(String, ShellDialect)> = Vec::new();
    if let Some(calls) = input.tool_calls.as_ref() {
        for call in calls {
            if !is_batch_shell_call(call) {
                continue;
            }
            for command in extract_commands_from_tool_call(call) {
                let entry_dialect =
                    resolve(&command, shell_dialect_for_tool_name(call.name.as_deref()));
                commands.push((command, entry_dialect));
            }
        }
    }
    if let Some(call) = input
        .tool_call
        .as_ref()
        .filter(|call| is_batch_shell_call(call))
    {
        for command in extract_commands_from_tool_call(call) {
            let entry_dialect = resolve(&command, labeled);
            commands.push((command, entry_dialect));
        }
    }
    if let Some(tool_input) = input.tool_input.as_ref() {
        for command in extract_commands_from_tool_input(tool_input) {
            let entry_dialect = resolve(&command, labeled);
            commands.push((command, entry_dialect));
        }
    }
    if let Some(args) = input.tool_args.as_ref() {
        for command in extract_commands_from_tool_args(args) {
            let entry_dialect = resolve(&command, labeled);
            commands.push((command, entry_dialect));
        }
    }

    let mut entries = commands.into_iter();
    let (command, primary_dialect) = entries.next()?;
    Some(ExtractedHookCommand {
        command,
        protocol,
        dialect: primary_dialect,
        additional_commands: entries.collect(),
    })
}

/// Extract command and protocol from hook input.
///
/// This compatibility wrapper preserves the original public API while the
/// typed context path additionally carries shell dialect information.
#[must_use]
pub fn extract_command_with_protocol(input: &HookInput) -> Option<(String, HookProtocol)> {
    extract_command_with_context(input).map(|extracted| (extracted.command, extracted.protocol))
}

/// Extract the command string from hook input.
#[must_use]
pub fn extract_command(input: &HookInput) -> Option<String> {
    extract_command_with_protocol(input).map(|(command, _)| command)
}

/// Configure colored output based on TTY detection.
pub fn configure_colors() {
    if std::env::var_os("NO_COLOR").is_some() || crate::output::env_flag_enabled("DCG_NO_COLOR") {
        colored::control::set_override(false);
        return;
    }

    if !io::stderr().is_terminal() {
        colored::control::set_override(false);
    }
}

/// Cap on the command text echoed back into a block message.
///
/// The block message becomes the hook's `permissionDecisionReason`, which
/// lands in an agent's context and is replayed on every later turn. Echoing
/// the command verbatim made the refusal grow with the payload — a 10 KB
/// heredoc write cost ~10.8 KB to report a one-line verdict, and a 50 KB one
/// cost ~50.8 KB (#339). The stderr box has always been a constant size; this
/// gives the JSON reason the same property. The cap is generous enough that
/// ordinary commands are untouched and stay copy-pasteable.
const MAX_EXPLAIN_HINT_COMMAND: usize = 400;

const EXPLAIN_STDIN_COMMAND: &str = "dcg test --stdin --explain";
const EXPLAIN_STDIN_INSTRUCTION: &str = "Pass the original command on stdin as data.";

/// Quote a complete argument only when it is literal in every supported shell.
///
/// The output APIs do not know which shell will receive a pasted hint. POSIX
/// single-quote escaping is not portable to PowerShell or cmd.exe, and double
/// quotes alone still expand substitutions and variables. Keep the convenient
/// inline form for a conservative ASCII subset; other commands use stdin.
fn inline_explain_command(command: &str, max_argument_bytes: usize) -> Option<String> {
    if command.is_empty()
        || command.len() > max_argument_bytes.saturating_sub(2)
        || !command.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b' ' | b'/' | b'.' | b'_' | b'-' | b':' | b'+' | b'=' | b',' | b'@' | b'~'
                )
        })
    {
        return None;
    }

    // Quoting keeps spaces in one argument; `--` also keeps a leading hyphen
    // in command data instead of letting Clap interpret it as a dcg option.
    Some(format!("dcg explain -- \"{command}\""))
}

fn json_character_bytes(character: char) -> usize {
    match character {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{8}' | '\u{c}' => 2,
        '\u{0}'..='\u{1f}' => 6,
        _ => character.len_utf8(),
    }
}

/// Bound the encoded display preview without ever slicing an escape sequence.
fn explain_command_preview(command: &str) -> (String, usize) {
    let fits = command
        .chars()
        .try_fold(2_usize, |bytes, character| {
            let next = bytes + json_character_bytes(character);
            (next <= MAX_EXPLAIN_HINT_COMMAND).then_some(next)
        })
        .is_some();

    let included = if fits {
        command.len()
    } else {
        // Reserve the JSON quotes and the display-only ellipsis. Count the
        // encoded size first, then serialize the whole retained source slice.
        let mut bytes = 5;
        let mut end = 0;
        for (offset, character) in command.char_indices() {
            bytes += json_character_bytes(character);
            if bytes > MAX_EXPLAIN_HINT_COMMAND {
                break;
            }
            end = offset + character.len_utf8();
        }
        end
    };
    let elided = command.len() - included;
    let mut preview = command[..included].to_string();
    if elided != 0 {
        preview.push_str("...");
    }
    (serde_json::Value::String(preview).to_string(), elided)
}

/// Format a copyable diagnostic invocation without interpolating shell source.
fn format_explain_hint(command: &str) -> String {
    if let Some(invocation) = inline_explain_command(command, MAX_EXPLAIN_HINT_COMMAND) {
        return format!("Tip: {invocation}");
    }

    let (preview, elided) = explain_command_preview(command);
    let mut hint = format!(
        "Tip: {EXPLAIN_STDIN_COMMAND}\n\
         {EXPLAIN_STDIN_INSTRUCTION}\n\
         Command preview (JSON string): {preview}"
    );
    if elided != 0 {
        use std::fmt::Write as _;
        let total = command.len();
        let _ = write!(
            hint,
            "\n(command truncated for this report: {elided} of {total} bytes elided; \
             supply the full command on stdin for the complete report)"
        );
    }
    hint
}

fn build_rule_id(pack: Option<&str>, pattern: Option<&str>) -> Option<String> {
    match (pack, pattern) {
        (Some(pack_id), Some(pattern_name)) => Some(format!("{pack_id}:{pattern_name}")),
        _ => None,
    }
}

fn format_explanation_text(
    explanation: Option<&str>,
    rule_id: Option<&str>,
    pack: Option<&str>,
) -> String {
    let trimmed = explanation.map(str::trim).filter(|text| !text.is_empty());

    if let Some(text) = trimmed {
        return text.to_string();
    }

    if let Some(rule) = rule_id {
        return format!(
            "Matched destructive pattern {rule}. No additional explanation is available yet. See pack documentation for details."
        );
    }

    if let Some(pack_name) = pack {
        return format!(
            "Matched destructive pack {pack_name}. No additional explanation is available yet. See pack documentation for details."
        );
    }

    "Matched a destructive pattern. No additional explanation is available yet. See pack documentation for details."
        .to_string()
}

fn format_explanation_block(explanation: &str) -> String {
    let mut lines = explanation.lines();
    let Some(first) = lines.next() else {
        return "Explanation:".to_string();
    };

    let mut output = format!("Explanation: {first}");
    for line in lines {
        output.push('\n');
        output.push_str("             ");
        output.push_str(line);
    }
    output
}

/// Closing instruction of a built-in denial when no allow-once code was
/// minted (#615).
pub const BUILTIN_DENIAL_TRAILER: &str = "If a safer alternative reaches the same goal, use it instead. \
     Do not reword, wrap, or split this command to get it past the guard. \
     If no safer path reaches the goal, ask the user for explicit permission and have them run \
     the command manually.";

/// Closing instruction of a built-in denial when an allow-once code was
/// minted; the `dcg allow-once <code>` line follows it (#615, GH#332).
pub const BUILTIN_DENIAL_TRAILER_WITH_APPROVAL_CODE: &str = "If a safer alternative reaches the same goal, use it instead. \
     Do not reword, wrap, or split this command to get it past the guard. \
     If no safer path reaches the goal, ask the user to approve this command.";

/// The operator's closing instruction (#679) for a denial by `pack`/`pattern`:
/// `None` when none is configured, or when the pack authored its own trailer
/// for the rule (#416), which keeps precedence.
fn operator_denial_trailer(pack: Option<&str>, pattern: Option<&str>) -> Option<String> {
    let pack_authored =
        pack.and_then(|pack_id| crate::packs::external_denial_trailer(pack_id, pattern));
    if pack_authored.is_some() {
        return None;
    }
    crate::config::active_denial_trailers()?
        .trailer_for(pack, pattern)
        .map(str::to_string)
}

/// The closing instruction a pack (#416) or the operator (#679) configured
/// for a denial by `pack`/`pattern`, leaving out dcg's built-in default.
///
/// A harness that shows the agent only the rule's short reason, such as the
/// Oh My Pi bridge (#716), appends this so the operator's instruction for
/// blocked work reaches every agent, not only the Claude Code hook's.
#[must_use]
pub(crate) fn configured_denial_trailer(
    pack: Option<&str>,
    pattern: Option<&str>,
) -> Option<String> {
    pack.and_then(|pack_id| crate::packs::external_denial_trailer(pack_id, pattern))
        .map(str::to_string)
        .or_else(|| operator_denial_trailer(pack, pattern))
}

/// Format the denial message for the JSON output (plain text).
///
/// When an allow-once code was minted for this denial, the message names the
/// scoped `dcg allow-once <code>` remedy (GH#332): harnesses commonly surface
/// only `permissionDecisionReason` to the model and drop the sibling JSON
/// fields, so a code that appears only in `allowOnceCode`/`remediation` is
/// emitted but never read. The wording keeps the human in the loop: the user
/// approves the single command, which is strictly safer than the fallback of
/// having them run the destructive command by hand.
#[must_use]
pub fn format_denial_message(
    command: &str,
    reason: &str,
    explanation: Option<&str>,
    pack: Option<&str>,
    pattern: Option<&str>,
    allow_once_code: Option<&str>,
) -> String {
    // An external pack may author the closing instruction (#416): for a
    // redirect-style rule, "have the user run it by hand" is the wrong
    // recovery. The `BLOCKED` header, rule and reason stay dcg's.
    //
    // The built-in trailer sends the agent to a safer path first (#615): most
    // denials list an alternative that reaches the same goal, and the old
    // "ask the user and have them run it" sent agents to the user even then.
    // It forbids rewording the command to get past the guard, and the command
    // itself still needs the user: with a code minted, the line after this
    // names `dcg allow-once`; without one, the user runs it by hand.
    //
    // An operator may replace that default from trusted config (#679), per
    // rule or globally, to point agents at their own procedure for blocked
    // work. A pack's own trailer still wins for that pack's rules, and the
    // allow-once line below is appended either way.
    let builtin = if allow_once_code.is_some() {
        BUILTIN_DENIAL_TRAILER_WITH_APPROVAL_CODE
    } else {
        BUILTIN_DENIAL_TRAILER
    };
    let pack_authored: Option<&str> =
        pack.and_then(|pack_id| crate::packs::external_denial_trailer(pack_id, pattern));
    let operator = operator_denial_trailer(pack, pattern);
    let trailer: &str = pack_authored.or(operator.as_deref()).unwrap_or(builtin);
    let mut message = format_matched_message(
        "BLOCKED by dcg",
        command,
        reason,
        explanation,
        pack,
        pattern,
        trailer,
    );
    if let Some(code) = allow_once_code {
        use std::fmt::Write as _;
        let _ = write!(
            message,
            "\n\nOnly the user may grant this approval. Ask them to review the blocked command in their own terminal with: dcg allow-once {code}"
        );
    }
    message
}

/// Format a native-review request for a matched destructive command.
#[must_use]
pub fn format_review_message(
    command: &str,
    reason: &str,
    explanation: Option<&str>,
    pack: Option<&str>,
    pattern: Option<&str>,
) -> String {
    format_matched_message(
        "APPROVAL REQUIRED by dcg",
        command,
        reason,
        explanation,
        pack,
        pattern,
        "The user must review the operation and its target in the approval prompt before this command can run.",
    )
}

fn format_matched_message(
    heading: &str,
    command: &str,
    reason: &str,
    explanation: Option<&str>,
    pack: Option<&str>,
    pattern: Option<&str>,
    instruction: &str,
) -> String {
    let explain_hint = format_explain_hint(command);
    let rule_id = build_rule_id(pack, pattern);
    let explanation_text = format_explanation_text(explanation, rule_id.as_deref(), pack);
    let explanation_block = format_explanation_block(&explanation_text);

    let rule_line = rule_id.as_deref().map_or_else(
        || {
            pack.map(|pack_name| format!("Pack: {pack_name}\n\n"))
                .unwrap_or_default()
        },
        |rule| format!("Rule: {rule}\n\n"),
    );

    // The command deliberately appears ONCE, in the hint or its preview. A hook
    // decision lands in the agent's transcript and is replayed on every
    // subsequent turn, so a second verbatim echo is paid for repeatedly and
    // tells the reader nothing the first did not — the agent just wrote this
    // command and has it in context. The diagnostic invocation remains
    // actionable even when a shell-sensitive or long command needs stdin.
    format!(
        "{heading}\n\n\
         {explain_hint}\n\n\
         Reason: {reason}\n\n\
         {explanation_block}\n\n\
         {rule_line}\
         {instruction}"
    )
}

/// Convert packs::Severity to theme::Severity
fn to_output_severity(s: crate::packs::Severity) -> ThemeSeverity {
    match s {
        crate::packs::Severity::Critical => ThemeSeverity::Critical,
        crate::packs::Severity::High => ThemeSeverity::High,
        crate::packs::Severity::Medium => ThemeSeverity::Medium,
        crate::packs::Severity::Low => ThemeSeverity::Low,
    }
}

const MAX_SUGGESTIONS: usize = 4;

/// Write a colorful denial warning to an arbitrary writer (test seam).
#[allow(clippy::too_many_lines)]
pub(crate) fn print_colorful_warning_to(
    writer: &mut impl Write,
    command: &str,
    _reason: &str,
    pack: Option<&str>,
    pattern: Option<&str>,
    explanation: Option<&str>,
    allow_once_code: Option<&str>,
    matched_span: Option<&MatchSpan>,
    pattern_suggestions: &[PatternSuggestion],
    severity: Option<crate::packs::Severity>,
    branch_context: Option<&crate::evaluator::BranchContext>,
    audience: WarningAudience,
) {
    let theme = auto_theme();

    let rule_id = build_rule_id(pack, pattern);
    let pattern_display = rule_id.as_deref().or(pack).unwrap_or("unknown pattern");

    let theme_severity = severity
        .map(to_output_severity)
        .unwrap_or(ThemeSeverity::High);

    // `[output] explanations_enabled` / `highlight_enabled` (default on). The
    // JSON denial on stdout is unaffected: these shape the human box only.
    let explanation_text = explanation
        .map(str::trim)
        .filter(|text| !text.is_empty() && crate::output::explanations_enabled());

    let span = matched_span
        .filter(|_| crate::output::highlight_enabled())
        .map(|s| HighlightSpan::new(s.start, s.end))
        .unwrap_or_else(|| HighlightSpan::new(0, 0));

    let alternatives = pattern_suggestion_alternatives(
        command,
        crate::output::suggestions_enabled(),
        pattern_suggestions,
    );

    let mut denial = DenialBox::new(command, span, pattern_display, theme_severity)
        .with_alternatives(alternatives);

    if let (Some(pack_id), Some(pattern_name)) = (pack, pattern) {
        if let Some(regex) = crate::highlight::find_pattern_regex(pack_id, pattern_name) {
            denial = denial.with_pattern_regex(regex);
        }
    }

    if let Some(text) = explanation_text {
        denial = denial.with_explanation(text);
    }

    if audience == WarningAudience::HumanOperator
        && let Some(code) = allow_once_code
    {
        denial = denial.with_allow_once_code(code);
    }

    if let Some(ctx) = branch_context {
        if let Some(name) = &ctx.branch_name {
            denial = denial.with_branch_context(name, ctx.is_protected);
        }
    }

    let _ = writeln!(writer, "{}", denial.render(&theme));

    let inline_explain = inline_explain_command(command, 45);
    let explain_cmd = inline_explain.as_deref().unwrap_or(EXPLAIN_STDIN_COMMAND);

    let footer_style = if theme.colors_enabled { "\x1b[90m" } else { "" };
    let reset = if theme.colors_enabled { "\x1b[0m" } else { "" };
    let cyan = if theme.colors_enabled { "\x1b[36m" } else { "" };

    match audience {
        WarningAudience::HumanOperator => {
            let _ = writeln!(writer, "{footer_style}Learn more:{reset}");
            let _ = writeln!(writer, "  $ {cyan}{explain_cmd}{reset}");
            if inline_explain.is_none() {
                let _ = writeln!(writer, "    {EXPLAIN_STDIN_INSTRUCTION}");
            }

            if let Some(code) = allow_once_code {
                let _ = writeln!(
                    writer,
                    "{footer_style}For the user to review in their own terminal:{reset}"
                );
                let _ = writeln!(writer, "  $ {cyan}dcg allow-once {code}{reset}");
            }

            let _ = writeln!(writer);
            let _ = writeln!(
                writer,
                "{footer_style}False positive? File an issue:{reset}"
            );
            let _ = writeln!(
                writer,
                "{footer_style}https://github.com/Dicklesworthstone/destructive_command_guard/issues/new?template=false_positive.yml{reset}"
            );
            let _ = writeln!(writer);
        }
        WarningAudience::CodexModel => {
            if let Some(ref rule) = rule_id {
                let _ = writeln!(writer, "{footer_style}Rule: {rule}{reset}");
            }
            // The model reads this footer beside the reason, so an operator's
            // closing instruction (#679) replaces the "ask the user" sentence
            // here as well. The no-bypass sentence always stays.
            let operator = operator_denial_trailer(pack, pattern);
            let closing = operator.as_deref().unwrap_or(
                "Ask the user for explicit permission if the operation is truly required.",
            );
            let _ = writeln!(
                writer,
                "{footer_style}This command is blocked. Do not retry it, create a bypass, or change dcg policy yourself. {closing}{reset}"
            );
            let _ = writeln!(writer);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WarningAudience {
    HumanOperator,
    CodexModel,
}

fn pattern_suggestion_alternatives(
    command: &str,
    suggestions_enabled: bool,
    pattern_suggestions: &[PatternSuggestion],
) -> Vec<String> {
    if !suggestions_enabled {
        return Vec::new();
    }

    let mut alternatives: Vec<String> = pattern_suggestions
        .iter()
        .filter(|suggestion| suggestion.platform.matches_current())
        .take(MAX_SUGGESTIONS)
        .map(|suggestion| {
            if suggestion.gated {
                format!(
                    "{}: {}  (dcg gates this too — it needs explicit approval)",
                    suggestion.description, suggestion.command
                )
            } else {
                format!("{}: {}", suggestion.description, suggestion.command)
            }
        })
        .collect();

    if alternatives.is_empty() {
        if let Some(suggestion) = get_contextual_suggestion(command) {
            alternatives.push(suggestion.to_string());
        }
    }

    alternatives
}

/// Print a colorful warning to stderr for human visibility.
#[allow(clippy::too_many_lines)]
pub fn print_colorful_warning(
    command: &str,
    reason: &str,
    pack: Option<&str>,
    pattern: Option<&str>,
    explanation: Option<&str>,
    allow_once_code: Option<&str>,
    matched_span: Option<&MatchSpan>,
    pattern_suggestions: &[PatternSuggestion],
    severity: Option<crate::packs::Severity>,
) {
    if crate::output::is_robot_mode() {
        return;
    }
    let stderr = io::stderr();
    let mut handle = stderr.lock();
    print_colorful_warning_to(
        &mut handle,
        command,
        reason,
        pack,
        pattern,
        explanation,
        allow_once_code,
        matched_span,
        pattern_suggestions,
        severity,
        None,
        WarningAudience::HumanOperator,
    );
}

/// Get context-specific suggestion based on the blocked command.
fn get_contextual_suggestion(command: &str) -> Option<&'static str> {
    if command.contains("reset") || command.contains("checkout") {
        Some("Consider using 'git stash' first to save your changes.")
    } else if command.contains("clean") {
        Some("Use 'git clean -n' first to preview what would be deleted.")
    } else if command.contains("push") && command.contains("force") {
        Some("Consider using '--force-with-lease' for safer force pushing.")
    } else if command.contains("rm -rf") || command.contains("rm -r") {
        Some("Verify the path carefully before running rm -rf manually.")
    } else if command.contains("DROP") || command.contains("drop") {
        Some("Consider backing up the database/table before dropping.")
    } else if command.contains("kubectl") && command.contains("delete") {
        Some("Use 'kubectl delete --dry-run=client' to preview changes first.")
    } else if command.contains("docker") && command.contains("prune") {
        Some("Use 'docker system df' to see what would be affected.")
    } else if command.contains("terraform") && command.contains("destroy") {
        Some("Use 'terraform plan -destroy' to preview changes first.")
    } else {
        None
    }
}

/// Write a denial response to arbitrary stdout/stderr writers.
///
/// This is public so integration tests and Criterion benchmarks can exercise
/// protocol formatting without touching process stdout/stderr.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn write_denial_to(
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    protocol: HookProtocol,
    command: &str,
    reason: &str,
    pack: Option<&str>,
    pattern: Option<&str>,
    explanation: Option<&str>,
    allow_once: Option<&AllowOnceInfo>,
    matched_span: Option<&MatchSpan>,
    severity: Option<crate::packs::Severity>,
    confidence: Option<f64>,
    pattern_suggestions: &[PatternSuggestion],
    branch_context: Option<&crate::evaluator::BranchContext>,
) {
    let allow_once_code = allow_once.map(|info| info.code.as_str());

    // Reasonix reads the exit status and shows stderr, verbatim, to the user
    // and the model (#358). The reason goes there as the same plain text other
    // hosts receive as `permissionDecisionReason`, without the decorated
    // terminal box, and nothing goes to stdout. The caller exits 2.
    if protocol.blocks_by_exit_status() {
        let message =
            format_denial_message(command, reason, explanation, pack, pattern, allow_once_code);
        let _ = writeln!(stderr, "{message}");
        return;
    }

    let warning_audience = match protocol {
        HookProtocol::Codex => WarningAudience::CodexModel,
        HookProtocol::ClaudeCompatible
        | HookProtocol::Copilot
        | HookProtocol::Gemini
        | HookProtocol::Hermes
        | HookProtocol::Grok
        | HookProtocol::Antigravity
        | HookProtocol::Crush
        | HookProtocol::Reasonix => WarningAudience::HumanOperator,
    };

    print_colorful_warning_to(
        stderr,
        command,
        reason,
        pack,
        pattern,
        explanation,
        allow_once_code,
        matched_span,
        pattern_suggestions,
        severity,
        branch_context,
        warning_audience,
    );

    // GH#332/#537: expose a successfully minted review identifier through the
    // supported reason text, including Codex's strict three-field contract.
    // This remains a denial; only explicit human redemption grants an exception.
    // If persistence failed (including lock timeout), there is no code to expose.
    let message =
        format_denial_message(command, reason, explanation, pack, pattern, allow_once_code);
    let rule_id = build_rule_id(pack, pattern);
    let remediation = allow_once.map(|info| {
        let explanation_text = format_explanation_text(explanation, rule_id.as_deref(), pack);
        Remediation {
            safe_alternative: get_contextual_suggestion(command).map(String::from),
            explanation: explanation_text,
            allow_once_command: format!("dcg allow-once {}", info.code),
        }
    });

    match protocol {
        HookProtocol::ClaudeCompatible => {
            let output = HookOutput {
                hook_specific_output: HookSpecificOutput {
                    hook_event_name: "PreToolUse",
                    permission_decision: "deny",
                    permission_decision_reason: Cow::Owned(message.clone()),
                    allow_once_code: allow_once.map(|info| info.code.clone()),
                    allow_once_full_hash: allow_once.map(|info| info.full_hash.clone()),
                    rule_id,
                    pack_id: pack.map(String::from),
                    severity,
                    confidence,
                    remediation,
                },
            };

            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Codex => {
            // Codex 0.144.x: emit only the documented PreToolUse fields.
            // Extra dcg metadata is intentionally omitted because Codex's
            // parser is stricter than Claude's. An allow-once review code can
            // appear in the supported reason string without adding fields.
            // Exit remains 0; some current Codex builds classify exit 2 as
            // hook failure and then fail open.
            let output = HookOutput {
                hook_specific_output: HookSpecificOutput {
                    hook_event_name: "PreToolUse",
                    permission_decision: "deny",
                    permission_decision_reason: Cow::Owned(message),
                    allow_once_code: None,
                    allow_once_full_hash: None,
                    rule_id: None,
                    pack_id: None,
                    severity: None,
                    confidence: None,
                    remediation: None,
                },
            };

            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Copilot => {
            let output = CopilotHookOutput {
                permission_decision: "deny",
                permission_decision_reason: Cow::Owned(message),
            };

            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Gemini => {
            let output = GeminiHookOutput {
                decision: "deny",
                reason: Cow::Owned(message),
                system_message: Some(Cow::Owned(format!("BLOCKED by dcg: {reason}"))),
                allow_once_code: allow_once.map(|info| info.code.clone()),
                allow_once_full_hash: allow_once.map(|info| info.full_hash.clone()),
                rule_id,
                pack_id: pack.map(String::from),
                severity,
                confidence,
                remediation,
            };

            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Hermes => {
            // Hermes uses the keyword "block" (not "deny") and accepts both
            // {"decision":"block","reason":...} and {"action":"block",
            // "message":...}. We emit both pairs so either Hermes codepath
            // sees a valid block, plus the dcg-specific ergonomics fields
            // (Hermes' parser does NOT use `deny_unknown_fields`, so the
            // extras pass through unmolested for any tooling that wants
            // them).
            let output = HermesHookOutput {
                decision: "block",
                reason: Cow::Owned(message.clone()),
                action: "block",
                message: Cow::Owned(message),
                allow_once_code: allow_once.map(|info| info.code.clone()),
                allow_once_full_hash: allow_once.map(|info| info.full_hash.clone()),
                rule_id,
                pack_id: pack.map(String::from),
                severity,
                confidence,
                remediation,
            };

            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Grok => {
            // Grok requires the keyword "deny" (not "block"). Exit code 0 +
            // JSON is the documented preferred path and Grok will block on
            // that alone. Other exit codes are fail-open, so we deliberately
            // avoid relying on the exit code here. The colored deny message
            // has already been written to stderr for human/model visibility.
            let output = GrokHookOutput {
                decision: "deny",
                reason: Cow::Owned(message),
                allow_once_code: allow_once.map(|info| info.code.clone()),
                allow_once_full_hash: allow_once.map(|info| info.full_hash.clone()),
                rule_id,
                pack_id: pack.map(String::from),
                severity,
                confidence,
                remediation,
            };

            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Antigravity => {
            // The strict Antigravity parser rejects Gemini's extra fields.
            // Preserve the full explanation and any minted review code in
            // the supported reason string; the verdict remains a denial.
            let output = AntigravityHookOutput {
                decision: "deny",
                reason: Cow::Owned(message),
            };

            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Crush => {
            // Crush parses stdout JSON on exit 0: `{"decision":"deny","reason":
            // ...}` blocks the bash tool call and shows `reason` to the model.
            // Exit code 2 would also block (stderr as the reason) but the JSON
            // path keeps dcg's ergonomics fields intact; Crush's parser ignores
            // the ones it does not know. The colored deny message has already
            // been written to stderr for the human operator.
            let output = CrushHookOutput {
                version: 1,
                decision: Some("deny"),
                reason: Some(Cow::Owned(message)),
                context: None,
                allow_once_code: allow_once.map(|info| info.code.clone()),
                allow_once_full_hash: allow_once.map(|info| info.full_hash.clone()),
                rule_id,
                pack_id: pack.map(String::from),
                severity,
                confidence,
                remediation,
            };

            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        // Returned above: exit-status protocols get their reason on stderr.
        HookProtocol::Reasonix => {}
    }
}

/// Write an operator-review request for a matched destructive command.
///
/// Claude-compatible and Copilot hooks receive their native `ask` decision.
/// Every other supported protocol receives its ordinary deny/block response;
/// an opt-in review policy must never become an allow merely because a client
/// cannot represent review.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn write_review_request_to(
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    protocol: HookProtocol,
    command: &str,
    reason: &str,
    pack: Option<&str>,
    pattern: Option<&str>,
    explanation: Option<&str>,
    allow_once: Option<&AllowOnceInfo>,
    matched_span: Option<&MatchSpan>,
    severity: Option<crate::packs::Severity>,
    confidence: Option<f64>,
    pattern_suggestions: &[PatternSuggestion],
    branch_context: Option<&crate::evaluator::BranchContext>,
) {
    if !matches!(
        protocol,
        HookProtocol::ClaudeCompatible | HookProtocol::Copilot
    ) {
        write_denial_to(
            stdout,
            stderr,
            protocol,
            command,
            reason,
            pack,
            pattern,
            explanation,
            allow_once,
            matched_span,
            severity,
            confidence,
            pattern_suggestions,
            branch_context,
        );
        return;
    }

    print_colorful_warning_to(
        stderr,
        command,
        reason,
        pack,
        pattern,
        explanation,
        allow_once.map(|info| info.code.as_str()),
        matched_span,
        pattern_suggestions,
        severity,
        branch_context,
        WarningAudience::HumanOperator,
    );

    let message = format_review_message(command, reason, explanation, pack, pattern);
    match protocol {
        HookProtocol::ClaudeCompatible => {
            let rule_id = build_rule_id(pack, pattern);
            let remediation = allow_once.map(|info| Remediation {
                safe_alternative: get_contextual_suggestion(command).map(String::from),
                explanation: format_explanation_text(explanation, rule_id.as_deref(), pack),
                allow_once_command: format!("dcg allow-once {}", info.code),
            });
            let output = HookOutput {
                hook_specific_output: HookSpecificOutput {
                    hook_event_name: "PreToolUse",
                    permission_decision: "ask",
                    permission_decision_reason: Cow::Owned(message),
                    allow_once_code: allow_once.map(|info| info.code.clone()),
                    allow_once_full_hash: allow_once.map(|info| info.full_hash.clone()),
                    rule_id,
                    pack_id: pack.map(String::from),
                    severity,
                    confidence,
                    remediation,
                },
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Copilot => {
            let output = CopilotHookOutput {
                permission_decision: "ask",
                permission_decision_reason: Cow::Owned(message),
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Gemini
        | HookProtocol::Codex
        | HookProtocol::Hermes
        | HookProtocol::Grok
        | HookProtocol::Antigravity
        | HookProtocol::Crush
        | HookProtocol::Reasonix => {
            unreachable!("non-review protocols returned through write_denial_to")
        }
    }
}

/// Process stderr for a hook response. Robot mode suppresses diagnostics,
/// while exit-status protocols retain their required stderr verdict reason.
/// The writer-based formatting APIs remain independent of process settings.
struct HookStderr(Option<io::StderrLock<'static>>);

impl Write for HookStderr {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .as_mut()
            .map_or_else(|| Ok(bytes.len()), |writer| writer.write(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.as_mut().map_or_else(|| Ok(()), Write::flush)
    }
}

fn hook_stderr(protocol: HookProtocol) -> HookStderr {
    let enabled = !crate::output::is_robot_mode() || protocol.blocks_by_exit_status();
    HookStderr(enabled.then(|| io::stderr().lock()))
}

/// Output a denial response to stdout (JSON for hook protocol).
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn output_denial_for_protocol(
    protocol: HookProtocol,
    command: &str,
    reason: &str,
    pack: Option<&str>,
    pattern: Option<&str>,
    explanation: Option<&str>,
    allow_once: Option<&AllowOnceInfo>,
    matched_span: Option<&MatchSpan>,
    severity: Option<crate::packs::Severity>,
    confidence: Option<f64>,
    pattern_suggestions: &[PatternSuggestion],
    branch_context: Option<&crate::evaluator::BranchContext>,
) -> io::Result<()> {
    let mut verdict = Vec::new();
    let mut err_handle = hook_stderr(protocol);
    write_denial_to(
        &mut verdict,
        &mut err_handle,
        protocol,
        command,
        reason,
        pack,
        pattern,
        explanation,
        allow_once,
        matched_span,
        severity,
        confidence,
        pattern_suggestions,
        branch_context,
    );
    deliver_verdict(&verdict)
}

/// Output an operator-review request using the active hook protocol.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn output_review_request_for_protocol(
    protocol: HookProtocol,
    command: &str,
    reason: &str,
    pack: Option<&str>,
    pattern: Option<&str>,
    explanation: Option<&str>,
    allow_once: Option<&AllowOnceInfo>,
    matched_span: Option<&MatchSpan>,
    severity: Option<crate::packs::Severity>,
    confidence: Option<f64>,
    pattern_suggestions: &[PatternSuggestion],
    branch_context: Option<&crate::evaluator::BranchContext>,
) -> io::Result<()> {
    let mut verdict = Vec::new();
    let mut err_handle = hook_stderr(protocol);
    write_review_request_to(
        &mut verdict,
        &mut err_handle,
        protocol,
        command,
        reason,
        pack,
        pattern,
        explanation,
        allow_once,
        matched_span,
        severity,
        confidence,
        pattern_suggestions,
        branch_context,
    );
    deliver_verdict(&verdict)
}

/// Output a denial response to stdout (JSON for hook protocol).
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub fn output_denial(
    command: &str,
    reason: &str,
    pack: Option<&str>,
    pattern: Option<&str>,
    explanation: Option<&str>,
    allow_once: Option<&AllowOnceInfo>,
    matched_span: Option<&MatchSpan>,
    severity: Option<crate::packs::Severity>,
    confidence: Option<f64>,
    pattern_suggestions: &[PatternSuggestion],
) -> io::Result<()> {
    output_denial_for_protocol(
        HookProtocol::ClaudeCompatible,
        command,
        reason,
        pack,
        pattern,
        explanation,
        allow_once,
        matched_span,
        severity,
        confidence,
        pattern_suggestions,
        None,
    )
}

/// Write a safety-evaluation indeterminate response to hook protocol streams.
///
/// An indeterminate result is neither an allow nor a rule-based denial: dcg
/// did not finish proving the command safe before its evaluation deadline.
/// Protocols with a supported native-review integration receive `ask`; the
/// others receive their documented blocking decision. This deliberately
/// never emits an explicit allow or an empty response.
#[cold]
#[inline(never)]
pub fn write_indeterminate_to(
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    protocol: HookProtocol,
    reason: &str,
    deny: bool,
) {
    let _ = writeln!(stderr);
    let _ = writeln!(stderr, "{} {reason}", "dcg INDETERMINATE:".yellow().bold());

    // `ask` presumes a human is present to answer. On an unattended session
    // that prompt either stalls forever or gets waved through by an
    // auto-approver — for exactly the commands dcg declined to inspect — so
    // `general.unverified_decision = "deny"` downgrades the review-capable
    // protocols to an outright denial (#338). Protocols without a native
    // `ask` decision already block below regardless of this setting.
    let review_decision = if deny { "deny" } else { "ask" };
    let review_reason: Cow<'_, str> = if deny {
        Cow::Owned(format!(
            "{reason} Denied without review because unverified commands are configured to deny \
             (general.unverified_decision)."
        ))
    } else {
        Cow::Borrowed(reason)
    };

    match protocol {
        HookProtocol::ClaudeCompatible => {
            let output = HookOutput {
                hook_specific_output: HookSpecificOutput {
                    hook_event_name: "PreToolUse",
                    permission_decision: review_decision,
                    permission_decision_reason: review_reason,
                    allow_once_code: None,
                    allow_once_full_hash: None,
                    rule_id: None,
                    pack_id: None,
                    severity: None,
                    confidence: None,
                    remediation: None,
                },
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Copilot => {
            let output = CopilotHookOutput {
                permission_decision: review_decision,
                permission_decision_reason: review_reason,
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Codex => {
            // Codex's hook parser is strict and does not support `ask`.
            // Emit only its accepted minimal deny envelope.
            let output = HookOutput {
                hook_specific_output: HookSpecificOutput {
                    hook_event_name: "PreToolUse",
                    permission_decision: "deny",
                    permission_decision_reason: Cow::Borrowed(reason),
                    allow_once_code: None,
                    allow_once_full_hash: None,
                    rule_id: None,
                    pack_id: None,
                    severity: None,
                    confidence: None,
                    remediation: None,
                },
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Gemini => {
            let output = GeminiHookOutput {
                decision: "deny",
                reason: Cow::Borrowed(reason),
                system_message: Some(Cow::Borrowed(reason)),
                allow_once_code: None,
                allow_once_full_hash: None,
                rule_id: None,
                pack_id: None,
                severity: None,
                confidence: None,
                remediation: None,
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Hermes => {
            let output = HermesHookOutput {
                decision: "block",
                reason: Cow::Borrowed(reason),
                action: "block",
                message: Cow::Borrowed(reason),
                allow_once_code: None,
                allow_once_full_hash: None,
                rule_id: None,
                pack_id: None,
                severity: None,
                confidence: None,
                remediation: None,
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Grok => {
            let output = GrokHookOutput {
                decision: "deny",
                reason: Cow::Borrowed(reason),
                allow_once_code: None,
                allow_once_full_hash: None,
                rule_id: None,
                pack_id: None,
                severity: None,
                confidence: None,
                remediation: None,
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Antigravity => {
            // Incomplete evaluation must also reach the strict parser as a
            // valid denial, never as a hook error or a no-op warning.
            let output = AntigravityHookOutput {
                decision: "deny",
                reason: Cow::Borrowed(reason),
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Crush => {
            // Crush has no `ask`: an omitted decision falls through to its
            // normal permission prompt, which an allowlist or auto-approver
            // may wave through — exactly the unattended case #338 guards
            // against. Deny outright with the plain reason, like the other
            // prompt-less protocols (the `unverified_decision` annotation is
            // for protocols whose `ask` was downgraded).
            let output = CrushHookOutput {
                version: 1,
                decision: Some("deny"),
                reason: Some(Cow::Borrowed(reason)),
                context: None,
                allow_once_code: None,
                allow_once_full_hash: None,
                rule_id: None,
                pack_id: None,
                severity: None,
                confidence: None,
                remediation: None,
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        // No `ask` exists: the reason above is on stderr, and the caller exits
        // 2 (`blocks_by_exit_status`), so an unverified command is blocked
        // whatever `unverified_decision` says.
        HookProtocol::Reasonix => {}
    }

    // A deadline response is useful only if the hook runner receives it before
    // its own process timeout. Stdout is normally a pipe in hook mode and is
    // therefore block-buffered, so do not rely on process teardown to publish
    // the conservative decision. Flush both protocol and diagnostic streams
    // before any caller performs optional audit I/O.
    let _ = stdout.flush();
    let _ = stderr.flush();
}

/// Emit the indeterminate response from the hook binary's panic backstop.
///
/// Same document as [`output_indeterminate_for_protocol`], but it takes the
/// stdout claim itself: `None` means a verdict was already being written when
/// the panic struck, so nothing is written and the caller must fall back to
/// the protocol's blocking exit status.
#[cold]
#[inline(never)]
pub fn output_indeterminate_from_panic(
    protocol: HookProtocol,
    reason: &str,
    deny: bool,
) -> Option<io::Result<()>> {
    if !claim_verdict_output() {
        return None;
    }
    let mut verdict = Vec::new();
    write_indeterminate_to(
        &mut verdict,
        &mut hook_stderr(protocol),
        protocol,
        reason,
        deny,
    );
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    Some(handle.write_all(&verdict).and_then(|()| handle.flush()))
}

/// Emit a safety-evaluation indeterminate response on process stdout/stderr.
#[cold]
#[inline(never)]
pub fn output_indeterminate_for_protocol(
    protocol: HookProtocol,
    reason: &str,
    deny: bool,
) -> io::Result<()> {
    let mut verdict = Vec::new();
    let mut err_handle = hook_stderr(protocol);
    write_indeterminate_to(&mut verdict, &mut err_handle, protocol, reason, deny);
    deliver_verdict(&verdict)
}

/// Write a warning response to arbitrary stdout/stderr writers (test seam).
#[cold]
#[inline(never)]
pub(crate) fn write_warning_to(
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    protocol: HookProtocol,
    command: &str,
    reason: &str,
    pack: Option<&str>,
    pattern: Option<&str>,
    explanation: Option<&str>,
) {
    // -- stderr: human-visible warning --
    {
        let _ = writeln!(stderr);
        let _ = writeln!(stderr, "{} {}", "dcg WARNING:".yellow().bold(), reason);

        let rule_id = build_rule_id(pack, pattern);
        let explanation_text = format_explanation_text(explanation, rule_id.as_deref(), pack);
        let mut explanation_lines = explanation_text.lines();

        if let Some(first) = explanation_lines.next() {
            let _ = writeln!(stderr, "  {} {}", "Explanation:".bright_black(), first);
            for line in explanation_lines {
                let _ = writeln!(stderr, "               {line}");
            }
        }

        if let Some(ref rule) = rule_id {
            let _ = writeln!(stderr, "  {} {}", "Rule:".bright_black(), rule);
        } else if let Some(pack_name) = pack {
            let _ = writeln!(stderr, "  {} {}", "Pack:".bright_black(), pack_name);
        }

        let _ = writeln!(stderr, "  {} {}", "Command:".bright_black(), command);
    }

    // -- stdout: protocol-specific non-blocking response --
    let rule_id = build_rule_id(pack, pattern);
    let warn_reason = format!("DCG warn: {reason}");

    match protocol {
        // Silence means "no blocking opinion" for these clients.
        // Keeping warn distinct from ask preserves the documented policy:
        // warn proceeds, while ask requires an explicit operator decision.
        // In particular, agy 1.4.0's bundled contract treats `allow` as
        // automatic approval. No stdout leaves its ordinary permission
        // checks in control, while the warning stays on stderr.
        HookProtocol::ClaudeCompatible
        | HookProtocol::Copilot
        | HookProtocol::Codex
        | HookProtocol::Antigravity => {}
        // The warning above is on stderr; the caller exits 1, which Reasonix
        // shows as a non-blocking warning (exit 0 would hide it).
        HookProtocol::Reasonix => {}
        HookProtocol::Gemini => {
            // Gemini hooks support allow/deny only. Preserve dcg warn as
            // non-blocking while still surfacing the warning text to Gemini.
            let output = GeminiHookOutput {
                decision: "allow",
                reason: Cow::Owned(warn_reason.clone()),
                system_message: Some(Cow::Owned(warn_reason)),
                allow_once_code: None,
                allow_once_full_hash: None,
                rule_id,
                pack_id: pack.map(String::from),
                severity: None,
                confidence: None,
                remediation: None,
            };

            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Hermes => {
            // Hermes hooks support a "block" decision but no documented
            // "ask" or "warn" decision. Surface dcg warnings to the user via
            // the documented `context` field (which `pre_llm_call` consumes
            // verbatim) AND keep the run going. For pre_tool_call, an empty
            // {} response means "no opinion, proceed normally", so we emit
            // {"context": "<warn message>"} which is structurally valid in
            // both events while preserving the warning text for any tooling
            // that surfaces context fields.
            #[derive(Serialize)]
            struct HermesWarningOutput<'a> {
                context: Cow<'a, str>,
            }
            let output = HermesWarningOutput {
                context: Cow::Owned(warn_reason),
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Grok => {
            // Grok hooks support `{"decision":"allow"}` and `{"decision":
            // "deny"}` but no documented "ask"/"warn" decision. Preserve dcg
            // warn semantics as non-blocking by emitting an explicit "allow"
            // (Grok's docs note that explicit allow short-circuits later
            // hooks; for dcg this is the safe choice because we never want
            // a warn to escalate to a deny later). The warning text is
            // preserved via the optional `reason` field, which Grok logs in
            // the hooks scrollback even on allow decisions.
            let output = GrokHookOutput {
                decision: "allow",
                reason: Cow::Owned(warn_reason),
                allow_once_code: None,
                allow_once_full_hash: None,
                rule_id,
                pack_id: pack.map(String::from),
                severity: None,
                confidence: None,
                remediation: None,
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
        HookProtocol::Crush => {
            // Crush's `"allow"` is an affirmative pre-approval that SKIPS the
            // user's permission prompt, so a warn must not be
            // expressed as an explicit allow — dcg would be vouching for a
            // command it only meant to annotate. Omit `decision` ("no
            // opinion": the call proceeds through Crush's ordinary permission
            // flow, exactly as if dcg had stayed silent) and carry the warning
            // in `context`, which Crush appends to what the model sees.
            let output = CrushHookOutput {
                version: 1,
                decision: None,
                reason: None,
                context: Some(Cow::Owned(warn_reason)),
                allow_once_code: None,
                allow_once_full_hash: None,
                rule_id,
                pack_id: pack.map(String::from),
                severity: None,
                confidence: None,
                remediation: None,
            };
            let _ = serde_json::to_writer(&mut *stdout, &output);
            let _ = writeln!(stdout);
        }
    }
}

/// Output a warning for a warn-severity match.
#[cold]
#[inline(never)]
pub fn output_warning_for_protocol(
    protocol: HookProtocol,
    command: &str,
    reason: &str,
    pack: Option<&str>,
    pattern: Option<&str>,
    explanation: Option<&str>,
) -> io::Result<()> {
    let mut verdict = Vec::new();
    let mut err_handle = hook_stderr(protocol);
    write_warning_to(
        &mut verdict,
        &mut err_handle,
        protocol,
        command,
        reason,
        pack,
        pattern,
        explanation,
    );
    deliver_verdict(&verdict)
}

/// Log a blocked command to a file (if logging is enabled).
///
/// Full logging redaction suppresses the command and diagnostic text. Other
/// modes retain the legacy unconditional filtering of recognised secrets,
/// followed by configured argument truncation.
///
/// # Errors
///
/// Returns any I/O errors encountered while creating directories or appending
/// to the log file.
pub fn log_blocked_command(
    log_file: &str,
    command: &str,
    reason: &str,
    pack: Option<&str>,
    redaction: &crate::logging::RedactionConfig,
) -> io::Result<()> {
    use std::fs::OpenOptions;

    // Expand ~ in path
    let path = if log_file.starts_with("~/") {
        crate::config::home_dir().map_or_else(
            || std::path::PathBuf::from(log_file),
            |h| h.join(&log_file[2..]),
        )
    } else {
        std::path::PathBuf::from(log_file)
    };

    // Ensure parent directory exists
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;

    let timestamp = chrono_lite_timestamp();
    let pack_str = pack.unwrap_or("unknown");

    // The log file outlives the hook invocation and a blocked command is
    // exactly where credentials turn up, so recognised secret shapes are
    // replaced before the line is written (issue #386). Full redaction also
    // covers the reason, which can contain arbitrary command-derived text
    // (#585), and avoids compiling or running secret-detection regexes.
    let (command, reason) = if redaction.is_full() {
        (
            crate::logging::redact_command(command, redaction),
            Cow::Owned(crate::logging::redact_reason(reason, redaction)),
        )
    } else {
        let command = crate::redaction::redact_secrets(command);
        let command = if redaction.enabled
            && matches!(redaction.mode, crate::logging::RedactionMode::Arguments)
        {
            crate::logging::redact_command(&command, redaction)
        } else {
            command
        };
        (command, Cow::Borrowed(reason))
    };
    writeln!(file, "[{timestamp}] [{pack_str}] {reason}")?;
    writeln!(file, "  Command: {command}")?;
    writeln!(file)?;

    Ok(())
}

/// Log a budget skip to a file (if logging is enabled).
///
/// # Errors
///
/// Returns any I/O errors encountered while creating directories or appending
/// to the log file.
pub fn log_budget_skip(
    log_file: &str,
    command: &str,
    stage: &str,
    elapsed: Duration,
    budget: Duration,
    redaction: &crate::logging::RedactionConfig,
) -> io::Result<()> {
    use std::fs::OpenOptions;

    // Expand ~ in path
    let path = if log_file.starts_with("~/") {
        crate::config::home_dir().map_or_else(
            || std::path::PathBuf::from(log_file),
            |h| h.join(&log_file[2..]),
        )
    } else {
        std::path::PathBuf::from(log_file)
    };

    // Ensure parent directory exists
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;

    let timestamp = chrono_lite_timestamp();
    // Stage labels are free text at this API boundary; apply the same policy
    // as other diagnostic metadata before any formatter sees them.
    let stage = if redaction.is_full() {
        Cow::Owned(crate::logging::redact_metadata(stage, redaction))
    } else {
        Cow::Borrowed(stage)
    };
    writeln!(
        file,
        "[{timestamp}] [budget] evaluation skipped due to budget at {stage}"
    )?;
    writeln!(
        file,
        "  Budget: {}ms, Elapsed: {}ms",
        budget.as_millis(),
        elapsed.as_millis()
    )?;
    // Same full/secret-pattern policy as `log_blocked_command`.
    let command = if redaction.is_full() {
        crate::logging::redact_command(command, redaction)
    } else {
        let command = crate::redaction::redact_secrets(command);
        if redaction.enabled && matches!(redaction.mode, crate::logging::RedactionMode::Arguments) {
            crate::logging::redact_command(&command, redaction)
        } else {
            command
        }
    };
    writeln!(file, "  Command: {command}")?;
    writeln!(file)?;

    Ok(())
}

/// Simple timestamp without chrono dependency.
/// Returns Unix epoch seconds as a string (e.g., "1704672000").
fn chrono_lite_timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();

    let secs = duration.as_secs();
    format!("{secs}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_env;

    #[derive(Default)]
    struct FlushProbe {
        bytes: Vec<u8>,
        flushes: usize,
    }

    impl std::io::Write for FlushProbe {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    struct EnvVarGuard {
        key: &'static str,
        previous: Option<String>,
    }

    impl EnvVarGuard {
        // SAFETY, for every `set_var`/`remove_var` below: the caller holds
        // `test_env::lock()`, which is now the single lock for env-mutating
        // tests in this crate, so no other test WRITES the environment
        // concurrently.
        //
        // That is the whole of the justification, and it is not sufficient on
        // its own: readers take no lock, and native readers cannot. The
        // previous wording here claimed "no concurrent access to environment
        // variables", which was never true — it was three per-module locks,
        // each serialising only against itself. Tracked in #445; closing it
        // means not mutating the environment from a threaded test process.

        fn set(key: &'static str, value: &str) -> Self {
            let previous = std::env::var(key).ok();
            unsafe { std::env::set_var(key, value) };
            Self { key, previous }
        }

        fn remove(key: &'static str) -> Self {
            let previous = std::env::var(key).ok();
            unsafe { std::env::remove_var(key) };
            Self { key, previous }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            if let Some(value) = self.previous.take() {
                // SAFETY: as on the constructors above — the caller holds
                // `test_env::lock()`, which excludes other env WRITERS only.
                unsafe { std::env::set_var(self.key, value) };
            } else {
                // SAFETY: as above.
                unsafe { std::env::remove_var(self.key) };
            }
        }
    }

    /// A pipe whose writer stays open: it yields `data`, then blocks like a
    /// read with no end-of-file until the test drops the paired sender.
    struct StallingSource {
        data: std::io::Cursor<Vec<u8>>,
        hold: std::sync::mpsc::Receiver<()>,
    }

    impl StallingSource {
        fn new(data: &[u8]) -> (Self, std::sync::mpsc::Sender<()>) {
            let (release, hold) = std::sync::mpsc::channel();
            (
                Self {
                    data: std::io::Cursor::new(data.to_vec()),
                    hold,
                },
                release,
            )
        }
    }

    impl Read for StallingSource {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = self.data.read(out)?;
            if n > 0 {
                return Ok(n);
            }
            let _ = self.hold.recv();
            Ok(0)
        }
    }

    const STALL_TEST_WAIT: Duration = Duration::from_millis(200);
    const STALL_TEST_LIMIT: Duration = Duration::from_secs(20);

    #[test]
    fn gh727_a_whole_request_without_end_of_file_is_judged_after_the_idle_wait() {
        let payload = r#"{"tool_name":"Bash","tool_input":{"command":"git reset --hard"}}"#;
        let (source, release) = StallingSource::new(payload.as_bytes());
        let started = std::time::Instant::now();
        let input = read_hook_input_from(source, 1024 * 1024, STALL_TEST_LIMIT, STALL_TEST_WAIT)
            .expect("a whole envelope parses although the pipe never closed");
        let elapsed = started.elapsed();
        drop(release);
        assert_eq!(
            extract_command(&input),
            Some("git reset --hard".to_string())
        );
        assert!(
            elapsed >= STALL_TEST_WAIT && elapsed < STALL_TEST_LIMIT,
            "the read must end after the idle wait, not at a deadline: {elapsed:?}"
        );
    }

    #[test]
    fn gh727_a_cut_off_request_takes_the_malformed_input_path() {
        // The reporter's reproduction: `{` written, pipe held open.
        let (source, release) = StallingSource::new(b"{");
        let started = std::time::Instant::now();
        let result = read_hook_input_from(source, 1024 * 1024, STALL_TEST_LIMIT, STALL_TEST_WAIT);
        let elapsed = started.elapsed();
        drop(release);
        match result {
            Err(HookReadError::Json { raw, .. }) => assert_eq!(raw, "{"),
            other => panic!("expected the malformed-input path, got {other:?}"),
        }
        assert!(elapsed < STALL_TEST_LIMIT, "read did not stop: {elapsed:?}");
    }

    #[test]
    fn gh727_nothing_written_is_a_timed_out_read() {
        let (source, release) = StallingSource::new(b"");
        let result = read_hook_input_from(source, 1024 * 1024, STALL_TEST_WAIT, STALL_TEST_LIMIT);
        drop(release);
        match result {
            Err(HookReadError::Io(err)) => {
                assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
            }
            other => panic!("expected a timed-out read, got {other:?}"),
        }
    }

    #[test]
    fn gh727_end_of_file_still_ends_the_read_at_once() {
        let payload = br#"{"tool_name":"Bash","tool_input":{"command":"git status"}}"#;
        let started = std::time::Instant::now();
        let (bytes, end) = read_bounded_with_stall_limits(
            std::io::Cursor::new(payload.to_vec()),
            1024,
            STALL_TEST_LIMIT,
            STALL_TEST_LIMIT,
        );
        assert_eq!(end.expect("read ends cleanly"), HookInputEnd::Eof);
        assert_eq!(bytes, payload);
        assert!(started.elapsed() < STALL_TEST_LIMIT);
    }

    #[test]
    fn gh727_oversized_input_still_drains_to_the_scan_cap() {
        // #290: past the size limit the read continues into the best-effort
        // scan buffer up to MAX_OVERSIZED_SCAN_BYTES, then stops.
        let source = std::io::Read::take(std::io::repeat(b'x'), 64 * 1024 * 1024);
        match read_hook_input_from(source, 1024, STALL_TEST_LIMIT, STALL_TEST_LIMIT) {
            Err(HookReadError::InputTooLarge { len, prefix }) => {
                assert_eq!(len, MAX_OVERSIZED_SCAN_BYTES);
                assert_eq!(prefix.len(), MAX_OVERSIZED_SCAN_BYTES);
            }
            other => panic!("expected InputTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_valid_bash_input() {
        let json = r#"{"tool_name":"Bash","tool_input":{"command":"git status"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(extract_command(&input), Some("git status".to_string()));
    }

    #[test]
    fn test_droid_execute_uses_shared_claude_command_extraction() {
        let input = parse_hook_input(
            r#"{
            "session_id": "droid-session-617",
            "transcript_path": "/home/user/.factory/sessions/session.jsonl",
            "cwd": "/work/project",
            "hook_event_name": "PreToolUse",
            "tool_name": "Execute",
            "tool_input": {
                "command": "git reset --hard HEAD",
                "timeout": 90,
                "riskLevel": "high",
                "riskLevelReason": "Discards work"
            },
            "tool_use_id": "call_execute_617"
        }"#,
        )
        .unwrap();
        assert!(input.is_droid_execute());
        assert!(input.is_shell_tool_call());
        assert_eq!(
            input.claude_compatible_host_for_self_heal(),
            Some(crate::agent::Agent::Droid)
        );
        let extracted = extract_command_with_context(&input).unwrap();
        assert_eq!(extracted.command, "git reset --hard HEAD");
        assert_eq!(extracted.protocol, HookProtocol::ClaudeCompatible);
        assert_eq!(extracted.dialect, ShellDialect::Unknown);
    }

    #[test]
    fn test_droid_identity_does_not_override_other_host_markers() {
        for payload in [
            r#"{"event":"pre-tool-use","tool_name":"Execute","tool_input":{"command":"git status"}}"#,
            r#"{"turn_id":"codex-turn","tool_name":"Execute","tool_input":{"command":"git status"}}"#,
            r#"{"cursor_version":"1.0","tool_name":"Execute","tool_input":{"command":"git status"}}"#,
            r#"{"tool_name":"execute","tool_input":{"command":"git status"}}"#,
            r#"{"hook_event_name":"PostToolUse","tool_name":"Execute","tool_input":{"command":"git status"}}"#,
        ] {
            let input = parse_hook_input(payload).unwrap();
            assert!(!input.is_droid_execute(), "{payload}");
        }
    }

    #[test]
    fn test_droid_script_is_not_misrepresented_as_a_shell_command() {
        // Script contains JavaScript and can invoke tools itself. Its text is
        // not a shell command; nested Execute coverage requires host evidence.
        for tool in ["Script", "Read", "ExecuteStatus", "mcp__other__Execute"] {
            let payload = serde_json::json!({
                "tool_name": tool,
                "tool_input": {"command": "git reset --hard", "code": "await Execute({ command: 'git reset --hard' })"}
            });
            let input = parse_hook_input(&payload.to_string()).unwrap();
            assert!(!input.is_droid_execute());
            assert!(extract_command_with_context(&input).is_none(), "{tool}");
        }
    }

    #[test]
    fn test_monitor_command_uses_claude_protocol_and_posix_dialect() {
        for tool_name in ["Monitor", "monitor", "MONITOR"] {
            let input: HookInput = serde_json::from_value(serde_json::json!({
                "tool_name": tool_name,
                "tool_input": { "command": "until git reset --hard HEAD; do sleep 1; done" },
                "hook_event_name": "PreToolUse",
                "session_id": "monitor-529",
                "tool_use_id": "toolu_monitor_529",
                "cwd": "/tmp",
            }))
            .unwrap();

            assert!(is_supported_shell_tool(input.tool_name.as_deref()));
            let extracted = extract_command_with_context(&input).expect("Monitor shell script");
            assert_eq!(
                extracted.command,
                "until git reset --hard HEAD; do sleep 1; done"
            );
            assert_eq!(extracted.protocol, HookProtocol::ClaudeCompatible);
            assert_eq!(extracted.dialect, ShellDialect::Posix);
        }
    }

    #[test]
    fn test_monitor_websocket_without_command_is_not_evaluated() {
        let input: HookInput = serde_json::from_value(serde_json::json!({
            "tool_name": "Monitor",
            "tool_input": { "ws": { "url": "wss://example.com/stream" } },
            "hook_event_name": "PreToolUse",
            "session_id": "monitor-529",
            "tool_use_id": "toolu_monitor_529",
            "cwd": "/tmp",
        }))
        .unwrap();

        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
        assert!(extract_command_with_context(&input).is_none());
        for tool_name in ["MonitorStatus", "MCP:monitor"] {
            assert!(!is_supported_shell_tool(Some(tool_name)));
        }
    }

    #[test]
    fn test_shell_dialect_inference_requires_explicit_shell_tool_name() {
        for tool_name in ["bash", "Bash", "BASH", "monitor", "Monitor", "MONITOR"] {
            assert_eq!(
                shell_dialect_for_tool_name(Some(tool_name)),
                ShellDialect::Posix
            );
        }
        for tool_name in ["powershell", "PowerShell", "pwsh", "PWSH"] {
            assert_eq!(
                shell_dialect_for_tool_name(Some(tool_name)),
                ShellDialect::PowerShell
            );
        }
        for tool_name in ["cmd", "CMD", "cmd.exe", "CMD.EXE"] {
            assert_eq!(
                shell_dialect_for_tool_name(Some(tool_name)),
                ShellDialect::Cmd
            );
        }

        for tool_name in [
            "launch-process",
            "runTerminalCommand",
            "run_in_terminal",
            "runInTerminal",
            "run_shell_command",
            "run-shell-command",
            "terminal",
            "run_terminal_cmd",
            "run_command",
            "powershell.exe",
            "shell",
            "Execute",
        ] {
            assert_eq!(
                shell_dialect_for_tool_name(Some(tool_name)),
                ShellDialect::Unknown,
                "generic or unsupported tool name {tool_name:?} must not guess a dialect"
            );
        }
        assert_eq!(shell_dialect_for_tool_name(None), ShellDialect::Unknown);
    }

    #[test]
    fn test_extracted_context_keeps_protocol_and_dialect_independent() {
        let cases = [
            (
                r#"{"event":"pre-tool-use","toolName":"powershell","toolArgs":{"command":"git status"}}"#,
                HookProtocol::Copilot,
                ShellDialect::PowerShell,
            ),
            (
                r#"{"tool_name":"bash","tool_input":{"command":"git status"},"turn_id":"turn-1"}"#,
                HookProtocol::Codex,
                // Codex's `Bash` tool on native Windows runs PowerShell by
                // default or a model-requested bash; a POSIX-parseable
                // command takes the fail-closed union (#379).
                if cfg!(windows) {
                    ShellDialect::Unknown
                } else {
                    ShellDialect::Posix
                },
            ),
            (
                r#"{"tool_name":"runTerminalCommand","tool_input":{"command":"git status"}}"#,
                HookProtocol::ClaudeCompatible,
                ShellDialect::Unknown,
            ),
            (
                r#"{"tool_name":"cmd.exe","tool_input":{"command":"git status"},"turn_id":"turn-2"}"#,
                HookProtocol::Codex,
                ShellDialect::Cmd,
            ),
        ];

        for (json, expected_protocol, expected_dialect) in cases {
            let input: HookInput = serde_json::from_str(json).unwrap();
            let extracted = extract_command_with_context(&input).expect("shell command");
            assert_eq!(extracted.command, "git status");
            assert_eq!(extracted.protocol, expected_protocol);
            assert_eq!(extracted.dialect, expected_dialect);
        }
    }

    #[test]
    fn test_379_codex_bash_tool_on_windows_host_resolves_powershell() {
        // Codex labels its shell tool `Bash` everywhere. On native Windows
        // the command runs under PowerShell by default, but the model may
        // request bash through the tool's `shell` parameter, which the hook
        // payload does not carry (#379). The command text decides.
        //
        // The reporter's command: PowerShell's backtick escape is an
        // unterminated POSIX substitution, so it can only be PowerShell.
        let ps_only =
            "$a=[IO.File]::ReadAllLines('x'); [string]::Join(\"`n\",$a[239..($a.Length-1)])";
        assert_eq!(
            codex_host_shell_dialect(ShellDialect::Posix, HookProtocol::Codex, true, ps_only),
            ShellDialect::PowerShell
        );
        // Commands a requested Git Bash would execute parse as POSIX; the
        // label cannot tell them from PowerShell, so they take the
        // fail-closed union.
        let posix_parseable = [
            "git status",
            "tee /private/tmp/sink.md <<EOF\n`git reset --hard`\nEOF",
            "x=`rm -rf ~/x`",
            "eval 'rm -rf ~/x'",
            "rm \\\n-rf ~/x",
            "Get-ChildItem -Recurse | Select-Object Name",
        ];
        for command in posix_parseable {
            assert_eq!(
                codex_host_shell_dialect(ShellDialect::Posix, HookProtocol::Codex, true, command),
                ShellDialect::Unknown,
                "{command:?}"
            );
        }
        // A command the parser refuses for its size keeps the union rather
        // than trusting a verdict that never looked at the syntax.
        let oversized = format!(
            "echo `{}`",
            "x".repeat(crate::heredoc::MAX_SUBSTITUTION_SOURCE_BYTES)
        );
        assert_eq!(
            codex_host_shell_dialect(ShellDialect::Posix, HookProtocol::Codex, true, &oversized),
            ShellDialect::Unknown
        );
        // The same payloads on a Unix host (including Codex under WSL) keep
        // the POSIX dialect: Codex runs the user's login shell there.
        for command in std::iter::once(ps_only).chain(posix_parseable) {
            assert_eq!(
                codex_host_shell_dialect(ShellDialect::Posix, HookProtocol::Codex, false, command),
                ShellDialect::Posix,
                "{command:?}"
            );
        }
        // Reasonix's `bash` tool is PowerShell on a Windows host without bash
        // (#358), so it resolves exactly like Codex, and keeps POSIX elsewhere.
        assert_eq!(
            codex_host_shell_dialect(ShellDialect::Posix, HookProtocol::Reasonix, true, ps_only),
            ShellDialect::PowerShell
        );
        for command in posix_parseable {
            assert_eq!(
                codex_host_shell_dialect(
                    ShellDialect::Posix,
                    HookProtocol::Reasonix,
                    true,
                    command
                ),
                ShellDialect::Unknown,
                "{command:?}"
            );
            assert_eq!(
                codex_host_shell_dialect(
                    ShellDialect::Posix,
                    HookProtocol::Reasonix,
                    false,
                    command
                ),
                ShellDialect::Posix,
                "{command:?}"
            );
        }
        // Claude Code's `Bash` tool on Windows is Git Bash — never re-mapped.
        for protocol in [
            HookProtocol::ClaudeCompatible,
            HookProtocol::Copilot,
            HookProtocol::Gemini,
            HookProtocol::Hermes,
            HookProtocol::Grok,
            HookProtocol::Antigravity,
            HookProtocol::Crush,
        ] {
            for command in [ps_only, "git status"] {
                assert_eq!(
                    codex_host_shell_dialect(ShellDialect::Posix, protocol, true, command),
                    ShellDialect::Posix,
                    "{protocol:?} must keep the POSIX label on Windows for {command:?}"
                );
            }
        }
        // Explicit labels are authoritative on every host.
        for labeled in [
            ShellDialect::PowerShell,
            ShellDialect::Cmd,
            ShellDialect::Unknown,
        ] {
            for host_is_windows in [true, false] {
                for command in [ps_only, "git status"] {
                    assert_eq!(
                        codex_host_shell_dialect(
                            labeled,
                            HookProtocol::Codex,
                            host_is_windows,
                            command
                        ),
                        labeled
                    );
                }
            }
        }

        // End to end through the extractor: the reporter's payload.
        let json = r#"{"tool_name":"Bash","turn_id":"turn-379","tool_input":{"command":"$a=[IO.File]::ReadAllLines('x'); [string]::Join(\"`n\",$a[239..($a.Length-1)])"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        let extracted = extract_command_with_context(&input).expect("shell command");
        assert_eq!(extracted.protocol, HookProtocol::Codex);
        assert_eq!(
            extracted.dialect,
            if cfg!(windows) {
                ShellDialect::PowerShell
            } else {
                ShellDialect::Posix
            }
        );
        // A POSIX-parseable Codex payload takes the union on Windows.
        let json = r#"{"tool_name":"Bash","turn_id":"turn-379","tool_input":{"command":"tee /private/tmp/sink.md <<EOF\n`git reset --hard`\nEOF"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        let extracted = extract_command_with_context(&input).expect("shell command");
        assert_eq!(extracted.protocol, HookProtocol::Codex);
        assert_eq!(
            extracted.dialect,
            if cfg!(windows) {
                ShellDialect::Unknown
            } else {
                ShellDialect::Posix
            }
        );
        // Without `turn_id` the payload is Claude Code's, whose Windows
        // `Bash` tool is Git Bash: the POSIX label stands on every host.
        let json = r#"{"tool_name":"Bash","tool_input":{"command":"$a=[IO.File]::ReadAllLines('x'); [string]::Join(\"`n\",$a[239..($a.Length-1)])"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        let extracted = extract_command_with_context(&input).expect("shell command");
        assert_eq!(extracted.protocol, HookProtocol::ClaudeCompatible);
        assert_eq!(extracted.dialect, ShellDialect::Posix);
    }

    #[test]
    fn test_322_powershell_shaped_command_widens_mislabeled_bash_dialect() {
        // VS Code Agent Host transforms PowerShell tool calls and puts
        // `tool_name: "Bash"` on the wire (#322/#252). A Posix-labeled
        // command that is unmistakably PowerShell must evaluate as
        // `Unknown` (fail-closed union of all dialects), not as Posix
        // where a cmdlet is an inert unknown binary.
        let json = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"Remove-Item -LiteralPath .\\pipelines -Recurse -Force"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        let extracted = extract_command_with_context(&input).expect("shell command");
        assert_eq!(extracted.dialect, ShellDialect::Unknown);

        // Cmdlet later in a statement list still widens.
        let json = r#"{"tool_name":"Bash","tool_input":{"command":"cd pipelines; Clear-Content secrets.txt"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        let extracted = extract_command_with_context(&input).expect("shell command");
        assert_eq!(extracted.dialect, ShellDialect::Unknown);

        // Ordinary POSIX commands keep the Posix dialect...
        for command in [
            "git status",
            "ls -la",
            "apt-get install jq",
            "docker-compose up -d",
            "add-apt-repository ppa:x/y",
            "start-stop-daemon --stop --name foo",
            "./remove-item",
            "echo Remove-Item is a cmdlet | cat",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Posix,
                "must not widen plain POSIX command {command:?}"
            );
        }

        // A quoted heredoc body is literal stdin data, so a verb-noun word in a
        // commit message must not down-trust real Bash (issue #412). Bodies the
        // masker cannot delimit — an unbalanced quote inside `"$(…)"` defeats
        // the trigger scanner — still widen; that residue is tracked in #412.
        // An unquoted body that feeds a data sink is data too, except for its
        // substitutions, which the shell runs.
        for command in [
            "git commit -q -F - <<'EOF'\na \" b\nRead-only\nEOF",
            "cat > msg.txt <<'EOF'\nRemove-Item -Recurse -Force C:\\x\nEOF",
            "git commit -q -m \"$(cat <<'EOF'\nRead-only\nEOF\n)\"",
            "cat <<EOF\nRemove-Item -Recurse -Force C:\\x\nEOF",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Posix,
                "quoted heredoc data must not widen: {command:?}"
            );
        }

        // A substitution in an UNquoted heredoc runs, and anything outside
        // any heredoc body is still command text, so both still widen.
        for command in [
            "cat <<EOF\n$(Remove-Item -Recurse -Force C:\\x)\nEOF",
            "Remove-Item -Recurse -Force C:\\x; cat <<'EOF'\nRead-only\nEOF",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Unknown,
                "executable PowerShell shape must still widen: {command:?}"
            );
        }

        // Destructive PowerShell/cmd ALIASES with a Windows-shell-only
        // argument widen too (fresh-eyes follow-up to #322): the alias name
        // alone is ambiguous with POSIX, but `-Recurse`/`-Force`/`/s` are not.
        for command in [
            "rm -Recurse -Force .\\pipelines",
            "rm -Force -Recurse .\\pipelines",
            "ri -Recurse C:\\build",
            "del /s /q C:\\src",
            "rd /s C:\\dir",
            "rmdir /s /q .\\out",
            "erase /q /s C:\\tmp",
            "cd build; rm -Recurse -Force .\\dist",
            "Del.exe /S /Q C:\\src",
            // Windows `format` against a drive letter: git-bash runs format.com,
            // so the Bash label must not skip the windows.filesystem pack.
            "format D: /q",
            "format /q /y E:",
            "FORMAT.COM d:\\",
            "/c/Windows/System32/format.com E: /fs:NTFS",
            "echo ok && format \"D:\" /q",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Unknown,
                "Windows alias invocation must widen: {command:?}"
            );
        }

        // But a plain POSIX invocation of the same aliases must NOT widen —
        // `-rf`/`-r`/`-f` are short-flag clusters, not `-Recurse`, and a
        // GNU long option uses a double dash.
        for command in [
            "rm -rf ./build",
            "rm -r -f ./build",
            "rm -fr /tmp/x",
            "rm --recursive --force ./build",
            "rm -rf --no-preserve-root /x",
            "del file.txt",
            "rm file.txt",
            "rmdir emptydir",
            // POSIX end-of-options: `-Recurse` here is a filename, not a flag,
            // and PowerShell never spells options with `--`.
            "rm -- -Recurse",
            "rm -- -Force ./weird-file",
            // `format` without a drive operand, or as part of another word.
            "format",
            "format --help",
            "clang-format -i src/main.c",
            "git format-patch -1",
            "cargo fmt; echo format done",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Posix,
                "plain POSIX alias usage must not widen: {command:?}"
            );
        }

        // ...and explicit shell labels are never second-guessed.
        assert_eq!(
            refine_shell_dialect("Remove-Item x", ShellDialect::PowerShell),
            ShellDialect::PowerShell
        );
        assert_eq!(
            refine_shell_dialect("Remove-Item x", ShellDialect::Cmd),
            ShellDialect::Cmd
        );
        assert_eq!(
            refine_shell_dialect("Remove-Item x", ShellDialect::Unknown),
            ShellDialect::Unknown
        );
    }

    /// Cmd *writers* must widen the dialect the way cmd *deleters* already do.
    ///
    /// `core::credential_files::shell::windows_shells::classify_cmd_builtin`
    /// implements `copy`/`xcopy`/`move`/`ren`/`mklink` and is reached only
    /// under `ShellDialect::Cmd`, which a `Bash`-labeled payload never became:
    /// only PowerShell shapes, `del /s /q` and `format D:` widened. So
    /// `copy nul .git\config` was evaluated as POSIX — where `\c` is an escape
    /// naming `.gitconfig`, not a separator naming `.git/config` — and allowed,
    /// while `Copy-Item x .git\config` denied. Measured end-to-end before the
    /// fix: prepending an unrelated `Get-Item z;` to the identical command
    /// denied it, which is what isolates this to the dialect rather than to the
    /// classifier or the rules behind it.
    #[test]
    fn cmd_writer_invocations_widen_the_dialect() {
        // A cmd writer carrying a Windows path is not a POSIX command.
        for command in [
            r"copy nul .git\config",
            r"copy /y nul .git\HEAD",
            r"copy C:\tmp\x .git\hooks\pre-commit",
            r"copy nul %USERPROFILE%\.ssh\authorized_keys",
            r"xcopy C:\tmp\x .git\",
            r"robocopy C:\tmp .git\objects",
            r"move /y C:\tmp\x .git\config",
            r"move C:\tmp\x .git/config",
            r"ren .git\config config.bak",
            r"rename .git\HEAD HEAD.bak",
            r"mklink .git\config C:\tmp\x",
            r"mklink /h .git\HEAD C:\tmp\x",
            r"Copy.exe C:\tmp\x .git\config",
            r"echo ok && copy nul .git\config",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Unknown,
                "cmd writer invocation must widen: {command:?}"
            );
        }

        // `copy`, `move` and `rename` are ordinary words, so the bare verb is
        // never enough — the same bar the destructive aliases are held to. A
        // POSIX script named `copy` must keep the Posix dialect.
        for command in [
            "copy src dst",
            "copy -r src dst",
            "move old new",
            "rename 's/a/b/' *.txt",
            "ren a b",
            "./copy file.txt backup.txt",
            "npm run copy-assets",
            // Backslash as a POSIX escape, not a separator: the byte after `\`
            // is punctuation in every one of these.
            r"copy foo\ bar dst",
            r"copy 'a\*b' dst",
            r"move a\$b dst",
            // POSIX end-of-options ends the scan.
            r"copy -- C:\tmp\x",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Posix,
                "plain POSIX writer usage must not widen: {command:?}"
            );
        }
    }

    /// A cmd-assembled COMMAND WORD widens the dialect.
    ///
    /// `repro_294`'s caret test forces `ShellDialect::Unknown` and passes, but
    /// nothing widened a bare caret, so through the real hook
    /// `doc^ker system prune -af` was ALLOWED while `docker system prune -af`
    /// denied. The decoder was never the problem; the route to it was.
    #[test]
    fn a_cmd_assembled_command_word_widens_the_dialect() {
        for command in [
            "doc^ker system prune -af",
            "dock^er volume prune -f",
            "psq^l -c 'DROP TABLE users'",
            "g^it reset --hard",
            "r^m -rf /etc",
            "%COMSPEC% /c git reset --hard",
            "%SystemRoot%\\System32\\cmd.exe /c del x",
            "echo ok && doc^ker system prune -af",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Unknown,
                "cmd-assembled command word must widen: {command:?}"
            );
        }

        // A caret ANYWHERE is not the signal — only in the command word.
        // These are ordinary Bash and must keep the Posix dialect, or a large
        // fraction of real commands would be down-trusted into the union.
        for command in [
            "grep -rn '^fn main' src/",
            "grep -E '^(a|b)$' file.txt",
            "sed -n 's/^use //p' src/lib.rs",
            "sed -i 's/^//' notes.txt",
            "awk '/^ERROR/ {print}' app.log",
            "rg '^\\s*fn ' src/",
            "echo a^b",
            "git commit -m 'fix ^ handling'",
            "python3 -c 'print(2 ^ 3)'",
            // A quoted first token is data, not an assembled executable name.
            "'doc^ker' --help",
            // Ordinary percent usage that is not a %VAR% expansion.
            "echo 100% done",
            "df -h | awk '{print $5}'",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Posix,
                "a caret outside the command word must not widen: {command:?}"
            );
        }
    }

    #[test]
    fn issue_654_regex_group_fragments_do_not_name_cmd_executables() {
        for fragment in [r".*?)^\", r".*?)^/^\", r".*?)^\^\"] {
            assert!(
                !segment_command_word_is_cmd_assembled(fragment),
                "a caret that only escapes directory separators is not an executable: {fragment:?}"
            );
        }
        for fragment in [
            "g^it reset --hard",
            "g\"\"^it reset --hard",
            "foo)g^it reset --hard",
            r"foo)^\)del/s/q C:\important",
            r"del/s/q)^\ C:\important",
            "g^)it reset --hard",
            "g\")\"^it reset --hard",
            "a')x'b^it reset --hard",
            r#"^\"Program Files\g^it.exe" reset --hard"#,
            "^\\\u{00a0}\\g^it reset --hard",
            "\u{2003}^\\\u{00a0}\\g^it reset --hard",
            r"r^d/s/q C:\Users",
            r"foo)^\g^it reset --hard",
            r"foo)^\%COMMAND%",
            r"foo)^\!COMMAND!",
            r"foo)^",
            r"foo)^\'",
        ] {
            assert!(
                segment_command_word_is_cmd_assembled(fragment),
                "real or unresolved command words must keep their evidence: {fragment:?}"
            );
        }
        let oversized = format!("{})^\\", "?".repeat(4096));
        assert!(segment_command_word_is_cmd_assembled(&oversized));
    }

    #[test]
    fn issue_654_conflict_marker_heredocs_keep_the_bash_dialect() {
        let command = r#"cat > /tmp/x/a.py <<'EOF'
p = r"^<<<<<<< [^\n]*\n(.*?)^\|\|\|\|\|\|\| [^\n]*\n(.*?)"
row's
EOF
python3 /tmp/x/a.py && for f in a.txt; do rg -c '^(<<<<<<<|=======|>>>>>>>)( |$)' "$f" || echo 0; done"#;
        for command in [
            command.to_string(),
            command.replace("python3 /tmp/x/a.py && ", ""),
            command.replacen("cat >", "cat >>", 1),
        ] {
            assert_eq!(
                refine_shell_dialect(&command, ShellDialect::Posix),
                ShellDialect::Posix,
                "quoted regex data must not contradict the Bash label: {command}"
            );
            for host_is_windows in [false, true] {
                assert!(
                    !command_is_windows_shell_payload_on_host(&command, host_is_windows),
                    "quoted regex data must not activate Windows packs: {command}"
                );
            }
        }
    }

    #[test]
    fn windows_shape_requires_executable_command_positions() {
        for command in [
            "for x in a b; do\nls | sed 's|^\\./||'\ndone",
            "printf '%s\\n' 'text; Remove-Item -Recurse -Force C:\\x'",
            "echo \"text|g^it reset --hard\"",
            "echo foo\\;^bar",
            "python3 - <<'PY'\na = 'it\\'s'\nb = '#'\nc = re.compile(r\"^\")\nPY",
            "python3 -c 'print(\"text|^prefix\")'",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Posix,
                "{command}"
            );
            assert!(!command_is_windows_shell_payload(command), "{command}");
        }
        for command in [
            "g^it reset --hard",
            "g\"\"^it reset --hard",
            "echo \"$(Remove-Item -Recurse -Force C:\\x)\"",
            "cat <(Remove-Item -Recurse -Force C:\\x)",
            "{ Remove-Item -Recurse -Force C:\\x; }",
            "bash <<'SH'\nRemove-Item -Recurse -Force C:\\x\nSH",
            "python3 - <<PY\n$(Remove-Item -Recurse -Force C:\\x)\nPY",
            "python3 script.py <<'PY'\ncopy nul .git\\config\nPY",
            // A missing closing token cannot certify quoted data boundaries.
            "echo \"$(true; g^it reset --hard)",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Unknown,
                "{command}"
            );
            assert!(command_is_windows_shell_payload(command), "{command}");
        }
    }

    /// #569: the source of a proven, quoted non-shell interpreter heredoc is
    /// not a Windows-shell payload. Off Windows it does not activate the
    /// disabled `windows.*` packs; on Windows, where the interpreter's own
    /// shell sinks run cmd.exe/PowerShell, it keeps its conservative evidence.
    /// It still widens the dialect on every host, so the always-on rules keep
    /// judging what an opaque sink could run (#136, 3a8c330b). The host is
    /// explicit so both sides run on every CI platform.
    #[test]
    fn issue_569_inert_interpreter_source_is_not_a_windows_payload_off_windows() {
        let tuples = " ('a', 'b'), ('c', 'd'),\n".repeat(29);
        let inert = [
            // The 30-byte reduction from the issue (a lone `install-l` reads
            // as an approved-verb cmdlet).
            "python3 - <<'PY'\ninstall-l ''''\n`\n\nPY".to_string(),
            // The generator from the issue: the `^` after `(x|y)` reads as a
            // cmd caret starting a command word.
            format!(
                "python3 - <<'EOF'\nimport re\ns = 'text'\nR = [\n{tuples}]\nfor m in re.finditer(r'[^\\n]{{0,40}}(x|y)[^\\n]{{0,40}}', s):\n    print(m.group(0))\nEOF"
            ),
            "python3 - <<'PY'\nimport os\nos.system(\"echo & rd /s /q C:\\\\Users\")\nPY"
                .to_string(),
            "python3 - <<\"PY\"\nprint('a|g^it status')\nPY".to_string(),
            "node - <<'JS'\nconsole.log('a|Remove-Item -Recurse -Force C:/x');\nJS".to_string(),
            // The same source written to a file and then run (#755).
            "cat > /tmp/x/a.py <<'EOF'\nprint('a|g^it status')\nEOF\npython3 /tmp/x/a.py"
                .to_string(),
        ];
        for command in &inert {
            assert!(
                !command_is_windows_shell_payload_on_host(command, false),
                "{command:?}"
            );
            assert!(
                command_is_windows_shell_payload_on_host(command, true),
                "{command:?}"
            );
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Unknown,
                "{command:?}"
            );
        }

        // Everything that is not a proven inert interpreter body — and inert
        // source whose text names a route to a Windows shell off Windows (a
        // PowerShell executable, or a WSL-interop/Wine `.exe` interpreter
        // whose `os.system` is cmd.exe) — stays a Windows payload on every
        // host.
        for command in [
            "python.exe - <<'PY'\nimport os\nos.system(\"echo & rd /s /q C:\\\\Users\")\nPY",
            "python3 - <<'PY'\nimport subprocess\nsubprocess.run('cmd.exe /c \"x & rd /s /q C:\\\\Users\"')\nPY",
            "bash <<'SH'\nRemove-Item -Recurse -Force C:\\x\nSH",
            "pwsh <<'PS'\nRemove-Item -Recurse -Force C:\\x\nPS",
            "python3 - <<PY\ninstall-l x\nRemove-Item -Recurse -Force C:\\x\nPY",
            "python3 script.py <<'PY'\ncopy nul .git\\config\nPY",
            "python3 -c 'import sys; exec(sys.stdin.read())' <<'PY'\nRemove-Item -Recurse -Force C:\\x\nPY",
            "python3() { bash -s; }; python3 - <<'PY'\nRemove-Item -Recurse -Force C:\\x\nPY",
            "Remove-Item -Recurse -Force C:\\x; python3 - <<'PY'\nprint(1)\nPY",
            "python3 - <<'PY'\nprint(1)\nPY\nRemove-Item -Recurse -Force C:\\x",
            "python3 - <<'PY'\nprint(1)\nPY\nformat D: /q",
            "python3 - <<'PY'\nimport os\nf = getattr(os, 'system')\nf(\"pwsh -c 'x; Clear-Content ~/important.db'\")\nPY",
            "python3 - <<'PY'\nimport os\nf = getattr(os, 'system')\nf(\"/usr/bin/powershell -c 'x; Remove-Item -Recurse -Force ~/x'\")\nPY",
            "python3 - <<'PY'\nopen('x.ps1', 'w').write('x; Remove-Item -Recurse -Force ~/x')\nPY\npwsh x.ps1",
            // A written file proves nothing when a shell runs it, when its
            // body expands, when it is appended to, or when another command
            // follows (#755).
            "cat > /tmp/x/a <<'EOF'\nRemove-Item -Recurse -Force C:\\x\nEOF\nbash /tmp/x/a",
            "cat > /tmp/x/a <<'EOF'\nRemove-Item -Recurse -Force C:\\x\nEOF\npwsh /tmp/x/a",
            "cat > /tmp/x/a.py <<EOF\nRemove-Item -Recurse -Force C:\\x\nEOF\npython3 /tmp/x/a.py",
            "cat >> /tmp/x/a.py <<'EOF'\nRemove-Item -Recurse -Force C:\\x\nEOF\npython3 /tmp/x/a.py",
            "cat > /tmp/x/a.py <<'EOF'\nprint(1)\nEOF\npython3 /tmp/x/a.py\nformat D: /q",
        ] {
            for host_is_windows in [false, true] {
                assert!(
                    command_is_windows_shell_payload_on_host(command, host_is_windows),
                    "{command:?} (windows host: {host_is_windows})"
                );
            }
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Unknown,
                "{command:?}"
            );
        }

        // Commands with no Windows shape at all stay what they were.
        for command in [
            "python3 - <<'PY'\nprint('hello')\nPY",
            "python3 - <<'PY'\nprint('pwsh.exe is mentioned, nothing is shaped')\nPY",
        ] {
            for host_is_windows in [false, true] {
                assert!(
                    !command_is_windows_shell_payload_on_host(command, host_is_windows),
                    "{command:?}"
                );
            }
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Posix
            );
        }
    }

    /// #769: a quoted heredoc written to a file and run by a non-shell
    /// interpreter keeps its #755 off-Windows exemption even when other
    /// unrelated statements (such as a backgrounded subshell) are present,
    /// while any shell consumer, append, override, or outer Windows-shaped
    /// command still retains Windows-shell evidence.
    #[test]
    fn issue_769_written_interpreter_source_keeps_exemption_with_other_statements() {
        let reported =
            "(sleep 1) &\ncat > a.py <<'E'\nimport re\np = re.compile(r'(^a)')\nE\npython3 a.py";
        let long_script = format!(
            "(sleep 1) &\ncat > a.py <<'E'\nimport re\np = re.compile(r'(^a)')\n{}E\npython3 a.py",
            "y = 1\n".repeat(150)
        );
        let inert = [
            reported.to_string(),
            long_script,
            "echo starting\ncat > a.py <<'E'\nimport re\np = re.compile(r'(^a)')\nE\npython3 a.py --flag\nrm -f a.py".to_string(),
            "(sleep 1) &\ntee a.py <<'E' >/dev/null\nprint('a|g^it status')\nE\npython3 a.py\necho done".to_string(),
        ];
        for command in &inert {
            assert!(
                !command_is_windows_shell_payload_on_host(command, false),
                "off Windows, unrelated statements must not lose the #755 exemption: {command:?}"
            );
            assert!(
                command_is_windows_shell_payload_on_host(command, true),
                "on Windows, interpreter source keeps Windows-shell evidence: {command:?}"
            );
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Unknown,
                "{command:?}"
            );
        }

        for command in [
            "cat > a.py <<'E'\nRemove-Item -Recurse -Force C:\\x\nE\npython3 a.py\nbash a.py",
            "cat > a.py <<'E'\nRemove-Item -Recurse -Force C:\\x\nE\npython3 a.py\ncp a.py b.sh && sh b.sh",
            "cat > a.py <<'E'\nRemove-Item -Recurse -Force C:\\x\nE\npython3 a.py\ncat a.py | sh",
            "cat > a.py <<'E'\nRemove-Item -Recurse -Force C:\\x\nE\npython3 a.py \"$(bash a.py)\"",
            "cat > a.py <<'E'\nRemove-Item -Recurse -Force C:\\x\nE\n$cmd a.py\npython3 a.py",
            "cat > a.py <<'E'\nRemove-Item -Recurse -Force C:\\x\nE\ncat >> a.py <<'E2'\nprint(1)\nE2\npython3 a.py",
            "python3() { bash \"$1\"; }\ncat > a.py <<'E'\nRemove-Item -Recurse -Force C:\\x\nE\npython3 a.py",
            "cat() { bash; }\ncat > a.py <<'E'\nRemove-Item -Recurse -Force C:\\x\nE\npython3 a.py",
            "(sleep 1) &\ncat > a.py <<'E'\nimport re\np = re.compile(r'(^a)')\nE\npython3 a.py\nformat D: /q",
            "tee a.py <<'E' | sh\nRemove-Item -Recurse -Force C:\\x\nE\npython3 a.py",
            // Wrapped tee writers whose stdout can escape into a pipe or
            // command substitution must not be exempted.
            "(tee a.py <<'E'\nClear-Content C:\\important.txt\nE\n) | cat\npython3 a.py",
            "{ tee a.py <<'E'\nClear-Content C:\\important.txt\nE\n; } | cat\npython3 a.py",
            "x=\"$(tee a.py <<'E'\nClear-Content C:\\important.txt\nE\n)\"\npython3 a.py",
            "cat <(tee a.py <<'E'\nClear-Content C:\\important.txt\nE\n)\npython3 a.py",
            "cat <(tee a.sh <<'E'\nClear-Content C:\\important.txt\nE\n)\nbash a.sh",
            "echo hi > >(tee a.py <<'E'\nClear-Content C:\\important.txt\nE\n)\npython3 a.py",
            "x=\"$(echo $(tee a.py <<'E'\nClear-Content C:\\important.txt\nE\n))\"\npython3 a.py",
            "x=\"$(echo $(tee a.sh <<'E'\nClear-Content C:\\important.txt\nE\n))\"\nbash a.sh",
            // Secondary writers via wrapper/escaped tee, dcg create-new,
            // read-write <> redirects, and dynamic redirect targets must fail closed.
            "cat > a.py <<'E'\nClear-Content C:\\important.txt\nE\necho 'print(1)' | command tee -a a.py\npython3 a.py",
            "cat > a.py <<'E'\nClear-Content C:\\important.txt\nE\necho 'print(1)' | env tee -a a.py\npython3 a.py",
            "cat > a.py <<'E'\nClear-Content C:\\important.txt\nE\necho 'print(1)' | \\tee -a a.py\npython3 a.py",
            "cat > a.py <<'E'\nClear-Content C:\\important.txt\nE\necho 'print(1)' | dcg create-new a.py\npython3 a.py",
            "cat > a.py <<'E'\nClear-Content C:\\important.txt\nE\necho 'print(1)' <> a.py\npython3 a.py",
            "cat > a.py <<'E'\nClear-Content C:\\important.txt\nE\necho 'print(1)' > \"$target\"\npython3 a.py",
        ] {
            for host_is_windows in [false, true] {
                assert!(
                    command_is_windows_shell_payload_on_host(command, host_is_windows),
                    "unproven or shell-executed script must stay a Windows payload (windows={host_is_windows}): {command:?}"
                );
            }
        }
    }

    /// Windows single-FILE deletes widen the dialect (#491).
    ///
    /// `WINDOWS_DESTRUCTIVE_ALIASES` requires a switch (`-Recurse`, `/s`) to
    /// corroborate the verb, which a single-file delete never carries — so
    /// `del .git\config` kept the Posix dialect and the protected-file rule
    /// written for it never ran, while `rm .git/config` denied.
    #[test]
    fn windows_single_file_deletes_widen_the_dialect() {
        for command in [
            r"del .git\config",
            r"erase .git\HEAD",
            r"del %USERPROFILE%\.ssh\authorized_keys",
            r"del /f /q %USERPROFILE%\.ssh\id_rsa",
            r"ri .git\config",
            r"ri $env:USERPROFILE\.ssh\id_rsa",
            r"DEL.EXE C:\Windows\System32\config\SAM",
            r"echo ok && del .git\config",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Unknown,
                "windows single-file delete must widen: {command:?}"
            );
        }

        // The verb alone is never enough, for the same reason it is not enough
        // for the aliases and the cmd writers.
        for command in [
            // `ri` is Ruby's documentation browser.
            "ri Array",
            "ri --no-pager String#split",
            // Ordinary relative targets.
            "del notes.txt",
            "erase build/out.txt",
            // `rm` is deliberately NOT in the verb list: a POSIX escape must
            // not widen the most common destructive command there is.
            r"rm foo\ bar",
            r"rm a\*b",
            r"rm -rf ./build",
            // A mention, not a command word.
            "echo del is a windows verb",
            "grep -rn erase notes.md",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Posix,
                "must not widen: {command:?}"
            );
        }
    }

    /// Bare Windows-only executables widen the dialect on the name alone.
    ///
    /// Each of these has a rule waiting on a default-on `windows.*` pack
    /// (`diskpart`, `bcdedit-delete`, `cipher-wipe`, `wbadmin-delete`, and
    /// `fsutil` zeroing/dismount rules) that was
    /// unreachable because nothing marked the payload Windows: the name is not
    /// a cmdlet, not a destructive alias, not a cmd writer, and not
    /// `format <drive>:`.
    #[test]
    fn bare_windows_only_executables_widen_the_dialect() {
        for command in [
            "diskpart /s script.txt",
            "diskpart",
            "bcdedit /deletevalue safeboot",
            "cipher /w:C:\\",
            "wbadmin delete catalog -quiet",
            "wbadmin delete backup -keepVersions:0",
            "fsutil file setzerodata offset=0 length=4096 C:\\data.db",
            "fsutil volume dismount C:",
            "DISKPART.EXE /s x.txt",
            "C:\\Windows\\System32\\bcdedit.exe /deletevalue safeboot",
            "/c/Windows/System32/diskpart /s x.txt",
            "echo ok && cipher /w:D:\\",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Unknown,
                "windows-only executable must widen: {command:?}"
            );
        }

        // The name has to be the COMMAND word, not an argument or a substring:
        // widening on a mention would down-trust ordinary Bash.
        for command in [
            "echo diskpart is a windows tool",
            "grep -rn bcdedit notes.md",
            "git commit -m 'document cipher usage'",
            "./diskpart-notes.sh",
            "cat wbadmin.log",
            "echo fsutil is a windows tool",
        ] {
            assert_eq!(
                refine_shell_dialect(command, ShellDialect::Posix),
                ShellDialect::Posix,
                "a mention must not widen: {command:?}"
            );
        }
    }

    #[test]
    fn windows_path_tokens_are_distinguished_from_posix_words() {
        for token in [
            r"C:\tmp\x",
            r"c:/tmp",
            r".git\config",
            r"%USERPROFILE%\.ssh",
            "%APPDATA%",
            r#""C:\Program Files""#,
        ] {
            assert!(
                is_windows_path_token(token),
                "must be a Windows path: {token:?}"
            );
        }
        for token in [
            "src",
            "./dst",
            "/etc/passwd",
            "~/.ssh/authorized_keys",
            r"foo\ bar",
            r"a\*b",
            r"a\$b",
            "100%",
            "%",
            "%%",
            "-r",
        ] {
            assert!(
                !is_windows_path_token(token),
                "must not be a Windows path: {token:?}"
            );
        }
    }

    #[test]
    fn test_322_cmdlet_token_shape() {
        for token in [
            "Remove-Item",
            "remove-item",
            "REMOVE-ITEM",
            "Clear-Content",
            "Set-ExecutionPolicy",
            "Stop-Process",
            "Format-Volume",
            "Invoke-Expression",
        ] {
            assert!(
                is_powershell_cmdlet_token(token),
                "{token:?} must be recognized as a cmdlet"
            );
        }
        for token in [
            "apt-get",
            "docker-compose",
            "git-crypt",
            "add-apt-repository",
            "start-stop-daemon",
            "-Recurse",
            "remove-",
            "-item",
            "get-pip.py",
            "remove_item",
            "rm",
        ] {
            assert!(
                !is_powershell_cmdlet_token(token),
                "{token:?} must NOT be recognized as a cmdlet"
            );
        }
    }

    #[test]
    fn test_legacy_extraction_wrappers_match_typed_context() {
        let cases = [
            r#"{"tool_name":"Bash","tool_input":{"command":"echo hello"}}"#,
            r#"{"event":"pre-tool-use","toolName":"powershell","toolArgs":"{\"command\":\"echo hello\"}"}"#,
            r#"{"tool_name":"run_terminal_cmd","hook_event_name":"pre_tool_use","tool_input":{"command":"echo hello"}}"#,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"echo hello"}}}"#,
        ];

        for json in cases {
            let input: HookInput = serde_json::from_str(json).unwrap();
            let extracted = extract_command_with_context(&input).expect("shell command");
            let legacy_with_protocol = extract_command_with_protocol(&input);
            let legacy_command = extract_command(&input);
            assert_eq!(
                legacy_with_protocol
                    .as_ref()
                    .map(|(command, protocol)| (command.as_str(), *protocol)),
                Some((extracted.command.as_str(), extracted.protocol))
            );
            assert_eq!(legacy_command.as_deref(), Some(extracted.command.as_str()));
        }
    }

    #[test]
    fn test_codex_protocol_detected_via_turn_id() {
        // Codex 0.125.0+ stdin: same Bash tool name as Claude Code, but
        // codex-rs/hooks/src/schema.rs annotates `turn_id` as "Codex
        // extension: expose the active turn id to internal turn-scoped
        // hooks". Claude Code does not send turn_id, so its presence on a
        // Bash payload is the disambiguator.
        let json = r#"{
            "session_id":"019dd11d-b795-7261-a9cb-9b85a5dad632",
            "turn_id":"turn-1",
            "transcript_path":null,
            "cwd":"/tmp/x",
            "hook_event_name":"PreToolUse",
            "model":"gpt-5.5",
            "permission_mode":"bypassPermissions",
            "tool_name":"Bash",
            "tool_input":{"command":"git reset --hard"},
            "tool_use_id":"call_abc123"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Codex);
        assert_eq!(
            extract_command(&input),
            Some("git reset --hard".to_string())
        );
    }

    /// #572: Muse Code's `PreToolUse` payload for its `shell` tool (the field
    /// set the issue captured from Muse 1.4.7/1.4.10), and its unified-exec
    /// `exec_command` tool, whose argument Muse's own tooling reads as `cmd`
    /// with `command` as the fallback. Both are shell calls answered in the
    /// Codex shape; every command-bearing key is evaluated.
    #[test]
    fn test_muse_shell_and_exec_command_payloads_are_judged() {
        let payload = |tool: &str, tool_input: &str| {
            format!(
                r#"{{"cwd":"/tmp/ws","hook_event_name":"PreToolUse","model":"unknown",
                "permission_mode":"default","session_id":"s","tool_input":{tool_input},
                "tool_name":"{tool}","tool_use_id":"user_shell_1","transcript_path":null,
                "turn_id":"t1"}}"#
            )
        };
        for (tool, tool_input, expected) in [
            (
                "shell",
                r#"{"command":"git reset --hard"}"#,
                vec!["git reset --hard"],
            ),
            (
                "exec_command",
                r#"{"cmd":"git reset --hard"}"#,
                vec!["git reset --hard"],
            ),
            (
                "exec_command",
                r#"{"command":"git reset --hard"}"#,
                vec!["git reset --hard"],
            ),
            // A benign `command` must not answer for a destructive `cmd`.
            (
                "exec_command",
                r#"{"command":"ls","cmd":"git reset --hard"}"#,
                vec!["ls", "git reset --hard"],
            ),
            ("exec_command", r#"{"command":"ls","cmd":"ls"}"#, vec!["ls"]),
        ] {
            let input = parse_hook_input(&payload(tool, tool_input)).expect("Muse payload parses");
            assert!(input.is_shell_tool_call(), "{tool} is a shell tool");
            let extracted = extract_command_with_context(&input).expect("command extracted");
            assert_eq!(
                extracted.protocol,
                HookProtocol::Codex,
                "{tool} {tool_input}"
            );
            let mut commands = vec![extracted.command.clone()];
            commands.extend(extracted.additional_commands.iter().map(|(c, _)| c.clone()));
            assert_eq!(commands, expected, "{tool} {tool_input}");
        }

        // A shell call with no readable command is still a shell call; a host
        // that fails closed blocks it instead of reading it as "not shell".
        let empty = parse_hook_input(&payload("exec_command", r#"{"cmd":""}"#)).unwrap();
        assert!(empty.is_shell_tool_call());
        assert!(extract_command_with_context(&empty).is_none());
        let other = parse_hook_input(&payload("read_file", r#"{"path":"x"}"#)).unwrap();
        assert!(!other.is_shell_tool_call());
        assert!(extract_command_with_context(&other).is_none());

        // The truncated-payload salvage scan reads `cmd` as well.
        let prefix = r#"{"tool_name":"exec_command","tool_input":{"cmd":"git reset --hard"#;
        assert_eq!(
            extract_commands_from_truncated_json(prefix),
            vec!["git reset --hard".to_string()]
        );
        assert!(shell_tool_from_truncated_json(prefix).is_some());
    }

    #[test]
    fn test_empty_turn_id_is_not_treated_as_codex() {
        // Defense in depth: only a non-empty turn_id flips us into Codex
        // mode. A literal empty string from a malformed client should fall
        // through to the Claude-compatible default rather than silently
        // dropping our deny payload.
        let json = r#"{
            "tool_name":"Bash",
            "tool_input":{"command":"git status"},
            "turn_id":""
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    #[test]
    fn test_explicit_windows_shell_without_turn_id_is_codex() {
        // issue #125: on Windows, Codex drives shell commands through
        // PowerShell or cmd.exe but does not always send `turn_id`. Without
        // the explicit-Windows-shell fallback this payload would be classified as
        // ClaudeCompatible (exit 0 + JSON that Codex's strict parser drops),
        // letting the destructive command through. Without an Anthropic
        // tool-use id (see the next test) these tool names must classify as
        // Codex even with no turn_id.
        //
        // Ambient `PA_PROJECT_DIR` (the Posit Assistant marker checked ahead
        // of the Windows-shell rule) would legitimately steer these payloads
        // to ClaudeCompatible, so pin it removed for a deterministic result.
        let _lock = test_env::lock();
        let _no_posit_env = EnvVarGuard::remove("PA_PROJECT_DIR");
        for tool in [
            "powershell",
            "pwsh",
            "PowerShell",
            "PWSH",
            "cmd",
            "CMD",
            "cmd.exe",
            "CMD.EXE",
        ] {
            let json = format!(
                r#"{{"tool_name":"{tool}","tool_input":{{"command":"git reset --hard HEAD~1"}}}}"#
            );
            let input: HookInput = serde_json::from_str(&json).unwrap();
            assert_eq!(
                detect_protocol(&input),
                HookProtocol::Codex,
                "explicit Windows shell tool_name {tool:?} must be treated as Codex"
            );
            assert_eq!(
                extract_command(&input),
                Some("git reset --hard HEAD~1".to_string())
            );
        }
    }

    /// Claude Code's Windows `PowerShell` tool carries an Anthropic tool-use id
    /// (`toolu_…`) and must get the full Claude answer (ruleId, allow-once
    /// code, remediation) instead of Codex's minimal one. Anything else —
    /// OpenAI `call_…` ids, no id, a non-string id — keeps the #125 Codex
    /// treatment, because answering Codex in Claude shape fails open.
    #[test]
    fn unattended_permission_mode_detection() {
        let parse = |mode: &str| -> HookInput {
            serde_json::from_str(&format!(
                r#"{{"tool_name":"Bash","tool_input":{{"command":"ls"}},"permission_mode":{mode}}}"#
            ))
            .expect("an odd permission_mode must not fail the whole parse")
        };
        for mode in [
            r#""bypassPermissions""#,
            r#""dontAsk""#,
            r#""BYPASSPERMISSIONS""#,
            r#""dontask""#,
        ] {
            assert!(parse(mode).declares_unattended_permission_mode(), "{mode}");
        }
        for mode in [
            r#""default""#,
            r#""acceptEdits""#,
            r#""plan""#,
            r#""""#,
            r#"" bypassPermissions""#,
            "null",
            "true",
            r#"["bypassPermissions"]"#,
        ] {
            assert!(!parse(mode).declares_unattended_permission_mode(), "{mode}");
        }
        let absent: HookInput =
            serde_json::from_str(r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#).unwrap();
        assert!(!absent.declares_unattended_permission_mode());
    }

    #[test]
    fn test_claude_powershell_tool_is_claude_compatible() {
        let _lock = test_env::lock();
        let _no_posit_env = EnvVarGuard::remove("PA_PROJECT_DIR");
        let payload = |tool: &str, id: &str| {
            format!(
                r#"{{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"{tool}","tool_input":{{"command":"git reset --hard"}},"tool_use_id":{id}}}"#
            )
        };
        for tool in ["PowerShell", "pwsh", "cmd"] {
            let input: HookInput =
                serde_json::from_str(&payload(tool, r#""toolu_01ABC""#)).unwrap();
            assert_eq!(
                detect_protocol(&input),
                HookProtocol::ClaudeCompatible,
                "{tool} with an Anthropic tool-use id"
            );
            for id in [r#""call_abc123""#, "null", "42", r#"{"x":1}"#, r#""""#] {
                let input: HookInput = serde_json::from_str(&payload(tool, id))
                    .expect("an odd tool_use_id must not fail the whole parse");
                assert_eq!(
                    detect_protocol(&input),
                    HookProtocol::Codex,
                    "{tool} with tool_use_id {id}"
                );
            }
        }
    }

    #[test]
    fn test_bash_without_turn_id_stays_claude_compatible() {
        // Regression guard for the #125 fix: only PowerShell names get the
        // unconditional-Codex treatment. `bash`/`launch-process` are shared
        // with Claude Code, so without a turn_id they must stay
        // ClaudeCompatible rather than being mis-flipped to Codex.
        for tool in ["Bash", "bash", "launch-process"] {
            let json =
                format!(r#"{{"tool_name":"{tool}","tool_input":{{"command":"git status"}}}}"#);
            let input: HookInput = serde_json::from_str(&json).unwrap();
            assert_eq!(
                detect_protocol(&input),
                HookProtocol::ClaudeCompatible,
                "{tool:?} without turn_id must stay ClaudeCompatible"
            );
        }
    }

    // --- Posit Assistant ---------------------------------------------------
    //
    // Posit Assistant's `PreToolUse` stdin is the snake_case Claude shape and
    // its shell tool is lowercase `bash` (or `powershell` on a Windows host).
    // These tests pin the classification for both tool names: the wire shape
    // is close enough to Codex's that a regression would silently answer
    // Posit Assistant with Codex's minimal deny payload.

    /// A `PreToolUse` payload as Posit Assistant sends it for a `bash` shell
    /// tool.
    const POSIT_ASSISTANT_BASH_PAYLOAD: &str = r#"{
        "session_id":"pa-session-42",
        "transcript_path":null,
        "cwd":"/home/user/analysis",
        "hook_event_name":"PreToolUse",
        "permission_mode":"normal",
        "tool_name":"bash",
        "tool_input":{"command":"git reset --hard"},
        "tool_use_id":"toolu_posit_01"
    }"#;

    #[test]
    fn test_posit_assistant_bash_payload_is_claude_compatible_without_env() {
        let _lock = test_env::lock();
        let _no_env = EnvVarGuard::remove("PA_PROJECT_DIR");

        let input: HookInput = serde_json::from_str(POSIT_ASSISTANT_BASH_PAYLOAD).unwrap();
        assert_eq!(
            extract_command(&input),
            Some("git reset --hard".to_string())
        );
        // The lowercase `bash` tool name alone is Claude-shaped; no env marker
        // is needed on a Unix host.
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    #[test]
    fn test_posit_assistant_payload_carries_no_foreign_markers() {
        // Guards the disambiguators this classification relies on: if Posit
        // Assistant ever grew a `turn_id`, `event`, or `tool_args` field, an
        // earlier branch would capture the payload before the Posit checks.
        let input: HookInput = serde_json::from_str(POSIT_ASSISTANT_BASH_PAYLOAD).unwrap();
        assert!(input.turn_id.is_none());
        assert!(input.event.is_none());
        assert!(input.tool_args.is_none());
        assert!(input.tool_call.is_none());
        assert!(input.tool_calls.is_none());
    }

    #[test]
    fn test_posit_assistant_powershell_payload_is_claude_compatible_via_env() {
        // On a Windows host Posit Assistant's shell tool is named
        // `powershell`, which on its own falls into the unconditional
        // Windows-shell → Codex rule. `PA_PROJECT_DIR` — which the hook
        // contract sets in the hook subprocess — must steer the payload back
        // to the Claude-compatible response Posit Assistant actually reads.
        let _lock = test_env::lock();
        let json = r#"{
            "session_id":"pa-session-42",
            "cwd":"C:\\Users\\user\\analysis",
            "hook_event_name":"PreToolUse",
            "permission_mode":"normal",
            "tool_name":"powershell",
            "tool_input":{"command":"Remove-Item -Recurse -Force C:\\data"},
            "tool_use_id":"toolu_posit_01"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();

        {
            let _no_env = EnvVarGuard::remove("PA_PROJECT_DIR");
            // Posit Assistant's Anthropic tool-use id alone already selects
            // the Claude shape it reads.
            assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
            let bare: HookInput = serde_json::from_str(
                &json.replace(r#""tool_use_id":"toolu_posit_01""#, r#""unrelated":"x""#),
            )
            .unwrap();
            assert!(bare.tool_use_id.is_none());
            assert_eq!(
                detect_protocol(&bare),
                HookProtocol::Codex,
                "without the env marker or an Anthropic id a bare `powershell` tool stays Codex"
            );
        }

        let _env = EnvVarGuard::set("PA_PROJECT_DIR", "C:\\Users\\user\\analysis");
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    #[test]
    fn test_posit_assistant_env_does_not_hijack_other_protocols() {
        // `PA_PROJECT_DIR` can leak into any process spawned inside a Posit
        // Assistant workspace, so a payload carrying another agent's own wire
        // markers must keep that agent's protocol. Every branch below runs
        // ahead of the Posit Assistant env check.
        let _lock = test_env::lock();
        let _env = EnvVarGuard::set("PA_PROJECT_DIR", "/home/user/analysis");

        // Gemini: BeforeTool event + run_shell_command tool.
        let gemini: HookInput = serde_json::from_str(
            r#"{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&gemini), HookProtocol::Gemini);

        // Copilot: the `event` field.
        let copilot: HookInput =
            serde_json::from_str(r#"{"event":"pre-tool-use","toolInput":{"command":"ls"}}"#)
                .unwrap();
        assert_eq!(detect_protocol(&copilot), HookProtocol::Copilot);

        // Hermes: pre_tool_call event + terminal tool.
        let hermes: HookInput = serde_json::from_str(
            r#"{"hook_event_name":"pre_tool_call","tool_name":"terminal","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&hermes), HookProtocol::Hermes);

        // Grok: pre_tool_use event + run_terminal_cmd tool.
        let grok: HookInput = serde_json::from_str(
            r#"{"hookEventName":"pre_tool_use","toolName":"run_terminal_cmd","toolInput":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&grok), HookProtocol::Grok);

        // Codex: a non-empty turn_id, even on a PreToolUse/bash payload.
        let codex: HookInput = serde_json::from_str(
            r#"{"hook_event_name":"PreToolUse","tool_name":"bash","turn_id":"turn-9","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&codex), HookProtocol::Codex);

        // agy: the nested toolCall envelope.
        let agy: HookInput = serde_json::from_str(
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"ls"}},"conversationId":"c-1"}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&agy), HookProtocol::Antigravity);

        // VS Code Agent Host: the plural toolCalls envelope. The expected
        // protocol is ClaudeCompatible either way; this pins that the
        // toolCalls branch (which also drives batched command extraction)
        // still fires first.
        let vscode: HookInput = serde_json::from_str(
            r#"{"sessionId":"s-1","toolCalls":[{"name":"powershell","args":"{\"command\":\"ls\"}"}]}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&vscode), HookProtocol::ClaudeCompatible);
    }

    #[test]
    fn test_posit_env_does_not_capture_gemini_payload_missing_event_name() {
        // Regression: the Posit Assistant env branch used to fire for ANY
        // payload whose event name was empty, so with `PA_PROJECT_DIR` set a
        // Gemini payload that omitted `hook_event_name` was answered in
        // Claude shape (Gemini's parser reads `decision`/`reason`, not
        // `hookSpecificOutput`, so the deny was dropped). The gate now also
        // requires a Posit-Assistant shell tool name.
        let _lock = test_env::lock();
        let _env = EnvVarGuard::set("PA_PROJECT_DIR", "/home/user/analysis");
        let _no_claude_env = EnvVarGuard::remove("CLAUDE_CODE");
        let _no_claude_session_env = EnvVarGuard::remove("CLAUDE_SESSION_ID");

        let gemini: HookInput = serde_json::from_str(
            r#"{"session_id":"g-1","cwd":"/w","tool_name":"run_shell_command","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(
            detect_protocol(&gemini),
            HookProtocol::Gemini,
            "Gemini envelope without hook_event_name must keep the Gemini protocol"
        );
    }

    #[test]
    fn test_posit_env_does_not_capture_non_posit_shell_tools() {
        // Regression companion: with `PA_PROJECT_DIR` set, payloads whose
        // shell tool is another agent's must keep that agent's protocol. The
        // Posit branch only exists to reroute `bash`/Windows-shell names away
        // from the #125 bare-Windows-shell → Codex rule.
        let _lock = test_env::lock();
        let _env = EnvVarGuard::set("PA_PROJECT_DIR", "/home/user/analysis");
        let _no_claude_env = EnvVarGuard::remove("CLAUDE_CODE");
        let _no_claude_session_env = EnvVarGuard::remove("CLAUDE_SESSION_ID");

        // Bare run_shell_command (Copilot fallback shape, no event field).
        let copilot: HookInput = serde_json::from_str(
            r#"{"tool_name":"run_shell_command","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&copilot), HookProtocol::Copilot);

        // Hermes' `terminal` tool without an event marker.
        let hermes: HookInput =
            serde_json::from_str(r#"{"tool_name":"terminal","tool_input":{"command":"ls"}}"#)
                .unwrap();
        assert_eq!(detect_protocol(&hermes), HookProtocol::Hermes);

        // Grok's `run_terminal_cmd` tool without an event marker.
        let grok: HookInput =
            serde_json::from_str(r#"{"toolName":"run_terminal_cmd","toolInput":{"command":"ls"}}"#)
                .unwrap();
        assert_eq!(detect_protocol(&grok), HookProtocol::Grok);

        // An event-marked payload (Gemini's BeforeTool) with a `bash`-like
        // tool name must not be captured either: the event gate fails.
        let event_marked: HookInput = serde_json::from_str(
            r#"{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&event_marked), HookProtocol::Gemini);
    }

    #[test]
    fn test_claude_code_with_tool_use_id_is_not_codex() {
        // Regression guard: Claude Code's PreToolUse stdin includes
        // `tool_use_id` (per code.claude.com/docs/en/hooks). A naive
        // disambiguator that keyed on tool_use_id would mis-classify Claude
        // Code as Codex and drop our full deny payload from stdout, which
        // would let destructive commands through. Detection must use
        // turn_id (Codex-only), so this Claude-shaped payload that has
        // tool_use_id but NOT turn_id stays Claude-compatible.
        let json = r#"{
            "session_id":"abc123",
            "transcript_path":"/home/user/.claude/projects/x/transcript.jsonl",
            "cwd":"/home/user/my-project",
            "permission_mode":"default",
            "hook_event_name":"PreToolUse",
            "tool_name":"Bash",
            "tool_input":{"command":"git status"},
            "tool_use_id":"toolu_01ABC"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    #[test]
    fn test_parse_non_bash_input() {
        let json = r#"{"tool_name":"Read","tool_input":{"command":"git status"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(extract_command(&input), None);
    }

    #[test]
    fn test_vscode_terminal_tool_variants_are_claude_compatible() {
        for tool_name in ["runTerminalCommand", "run_in_terminal", "runInTerminal"] {
            let json = serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": tool_name,
                "tool_input": {
                    "command": "git reset --hard",
                    "explanation": "Reset the repository",
                    "mode": "run",
                    "timeout": 30_000,
                },
            });
            let input: HookInput = serde_json::from_value(json).unwrap();

            assert!(
                is_supported_shell_tool(Some(tool_name)),
                "VS Code terminal tool {tool_name:?} must be evaluated"
            );
            assert_eq!(
                detect_protocol(&input),
                HookProtocol::ClaudeCompatible,
                "VS Code uses hookSpecificOutput, not the Copilot CLI wire format"
            );
            assert_eq!(
                extract_command(&input),
                Some("git reset --hard".to_string())
            );
        }
    }

    #[test]
    fn test_parse_missing_command() {
        let json = r#"{"tool_name":"Bash","tool_input":{}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(extract_command(&input), None);
    }

    #[test]
    fn test_parse_copilot_tool_input_command() {
        let json = r#"{"event":"pre-tool-use","toolName":"run_shell_command","toolInput":{"command":"git status"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(extract_command(&input), Some("git status".to_string()));
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
    }

    /// The native preToolUse input from the Copilot hooks reference:
    /// `{sessionId, timestamp, cwd, toolName, toolArgs}`, with a *numeric*
    /// timestamp and no `event` field. Every fixture above carries an `event`
    /// and no timestamp, so none noticed that a numeric timestamp failed the
    /// whole parse -- and a failed parse fails open.
    #[test]
    fn test_parse_copilot_native_envelope_with_numeric_timestamp() {
        for tool_args in [
            r#"{"command":"git reset --hard"}"#,
            r#""{\"command\":\"git reset --hard\"}""#,
        ] {
            let json = format!(
                r#"{{"sessionId":"a1b2","timestamp":1771286400000,"cwd":"/repo","toolName":"bash","toolArgs":{tool_args}}}"#
            );
            let input: HookInput =
                serde_json::from_str(&json).expect("the documented Copilot payload must parse");
            assert_eq!(detect_protocol(&input), HookProtocol::Copilot, "{json}");
            assert_eq!(
                extract_command(&input),
                Some("git reset --hard".to_string()),
                "{json}"
            );
        }
        // Gemini's RFC 3339 string still parses.
        let gemini: HookInput = serde_json::from_str(
            r#"{"hook_event_name":"BeforeTool","timestamp":"2026-02-24T00:00:00Z","tool_name":"run_shell_command","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&gemini), HookProtocol::Gemini);
    }

    /// A lone surrogate escape -- what `JSON.stringify` emits for a lone
    /// surrogate in a JavaScript string -- failed the whole parse, which
    /// fails open. It is neutralized to U+FFFD so the command is judged.
    #[test]
    fn lone_surrogate_escapes_do_not_fail_the_parse() {
        for escape in [r"\ud800", r"\uDBFF", r"\udc00", r"\uDFFF", r"\ud800\ud800"] {
            let json = format!(
                r#"{{"tool_name":"Bash","tool_input":{{"command":"rm -rf ~ # {escape}"}}}}"#
            );
            let input = parse_hook_input(&json).unwrap_or_else(|error| {
                panic!("{escape}: parse failed ({error}), which fails open")
            });
            let command = extract_command(&input).expect("command extracted");
            assert!(command.starts_with("rm -rf ~ # "), "{escape}: {command:?}");
            assert!(command.contains('\u{FFFD}'), "{escape}: {command:?}");
        }
        // A well-formed pair is kept exactly (U+1F600).
        let pair =
            parse_hook_input(r#"{"tool_name":"Bash","tool_input":{"command":"echo 😀"}}"#).unwrap();
        assert_eq!(extract_command(&pair).as_deref(), Some("echo \u{1F600}"));
        // An escaped backslash before `u` is literal text, not an escape.
        let literal =
            parse_hook_input(r#"{"tool_name":"Bash","tool_input":{"command":"printf '\\ud800'"}}"#)
                .unwrap();
        assert_eq!(
            extract_command(&literal).as_deref(),
            Some(r"printf '\ud800'")
        );
        // Nothing to neutralize borrows the input unchanged.
        assert!(matches!(
            neutralize_lone_surrogate_escapes(r#"{"a":"A"}"#),
            Cow::Borrowed(_)
        ));
    }

    /// No envelope field may fail the parse by its type: a failed parse fails
    /// open. Every string field, and the object-shaped ones, arrive here with
    /// the wrong JSON type beside a destructive command that must still be
    /// found.
    #[test]
    fn envelope_fields_of_the_wrong_type_never_fail_the_parse() {
        for bad in ["42", "true", "[1,2]", r#"{"k":"v"}"#, "null"] {
            let json = format!(
                r#"{{"event":{bad},"hook_event_name":{bad},"cursor_version":{bad},"session_id":{bad},"transcript_path":{bad},"cwd":{bad},"timestamp":{bad},"turn_id":{bad},"tool_use_id":{bad},"permission_mode":{bad},"toolCall":{bad},"toolCalls":{bad},"tool_name":"Bash","tool_input":{{"command":"git reset --hard"}}}}"#
            );
            let input: HookInput = serde_json::from_str(&json)
                .unwrap_or_else(|error| panic!("{bad}: parse failed ({error}), which fails open"));
            assert_eq!(
                extract_command(&input),
                Some("git reset --hard".to_string()),
                "{bad}"
            );
        }
        // A tool name or tool_input of the wrong type degrades to "no
        // command" rather than an error; a numeric tool name keeps its text.
        let input: HookInput =
            serde_json::from_str(r#"{"tool_name":7,"tool_input":"git reset --hard"}"#).unwrap();
        assert_eq!(input.tool_name.as_deref(), Some("7"));
        assert!(input.tool_input.is_none());
        // Formerly a hard parse error (and so a fail-open allow): an object
        // where the tool name belongs.
        let input =
            parse_hook_input(r#"{"tool_name":{"nested":true},"tool_input":{"command":"ls"}}"#)
                .expect("a wrong-typed tool name degrades, it does not fail the parse");
        assert!(input.tool_name.is_none());
    }

    #[test]
    fn cursor_metadata_scan_preserves_native_batch_parsing() {
        for (metadata, expected_marker) in [
            (
                r#""cursor_version":42,"cursor_version":"2026.09.28","cursor_version":null,"cursor_version":{}"#,
                Some("2026.09.28"),
            ),
            (
                r#""cursor_version":"2026.09.28","unknown":1e1000,"unknown":{"nested":[false,null]}"#,
                Some("2026.09.28"),
            ),
            (r#""cursor_version":1e1000"#, None),
            (r#""unknown":1e1000"#, None),
            (r#""unknown":{"cursor_version":"2026.09.28"}"#, None),
        ] {
            let payload = format!(
                r#"{{{metadata},"toolCalls":[{{"name":"bash","args":"{{\"command\":\"git reset --hard\"}}"}}]}}"#
            );
            let input = parse_hook_input(&payload)
                .unwrap_or_else(|error| panic!("metadata rejected a native batch: {error}"));
            assert_eq!(input.cursor_version.as_deref(), expected_marker);
            let command = extract_command_with_context(&input).expect("native shell batch");
            assert_eq!(command.protocol, HookProtocol::ClaudeCompatible);
            assert_eq!(command.command, "git reset --hard");
        }
    }

    #[test]
    fn test_parse_copilot_tool_args_json_string() {
        let json = r#"{"event":"pre-tool-use","toolName":"bash","toolArgs":"{\"command\":\"rm -rf /tmp/build\"}"}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(
            extract_command(&input),
            Some("rm -rf /tmp/build".to_string())
        );
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
    }

    #[test]
    fn test_parse_copilot_powershell_tool_args_object() {
        // GitHub Copilot CLI documents "powershell" as its Windows shell tool
        // name. It must be treated as a shell-command hook, not ignored as a
        // non-shell tool.
        let json = r#"{"event":"pre-tool-use","toolName":"powershell","toolArgs":{"command":"git reset --hard"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
        assert_eq!(
            extract_command(&input),
            Some("git reset --hard".to_string())
        );
    }

    #[test]
    fn test_parse_copilot_powershell_tool_input_command() {
        let json = r#"{"event":"pre-tool-use","toolName":"powershell","toolInput":{"command":"git reset --hard"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
        assert_eq!(
            extract_command(&input),
            Some("git reset --hard".to_string())
        );
    }

    #[test]
    fn test_parse_copilot_tool_args_without_tool_name() {
        let json = r#"{"event":"pre-tool-use","toolArgs":"{\"command\":\"git reset --hard\"}"}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
        assert_eq!(
            extract_command(&input),
            Some("git reset --hard".to_string())
        );
    }

    #[test]
    fn test_parse_copilot_tool_input_without_tool_name() {
        let json = r#"{"event":"pre-tool-use","toolInput":{"command":"git status"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
        assert_eq!(extract_command(&input), Some("git status".to_string()));
    }

    #[test]
    fn test_parse_gemini_before_tool_input() {
        let json = r#"{
            "session_id":"session-123",
            "transcript_path":"/tmp/transcript.json",
            "cwd":"/tmp",
            "hook_event_name":"BeforeTool",
            "timestamp":"2026-02-24T00:00:00Z",
            "tool_name":"run_shell_command",
            "tool_input":{"command":"git status"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(extract_command(&input), Some("git status".to_string()));
        assert_eq!(detect_protocol(&input), HookProtocol::Gemini);
    }

    #[test]
    fn test_hook_event_name_alone_does_not_force_gemini_protocol() {
        let json = r#"{
            "hook_event_name":"BeforeTool",
            "tool_name":"Bash",
            "tool_input":{"command":"git status"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(extract_command(&input), Some("git status".to_string()));
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    #[test]
    fn test_gemini_before_tool_marker_detects_gemini_without_session_fields() {
        let json = r#"{
            "hook_event_name":"BeforeTool",
            "tool_name":"run_shell_command",
            "tool_input":{"command":"git status"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(extract_command(&input), Some("git status".to_string()));
        assert_eq!(detect_protocol(&input), HookProtocol::Gemini);
    }

    #[test]
    fn test_gemini_hook_output_json_shape() {
        let output = GeminiHookOutput {
            decision: "deny",
            reason: Cow::Borrowed("blocked for safety"),
            system_message: Some(Cow::Borrowed("BLOCKED by dcg: test")),
            allow_once_code: None,
            allow_once_full_hash: None,
            rule_id: Some("core.git:reset-hard".to_string()),
            pack_id: Some("core.git".to_string()),
            severity: None,
            confidence: None,
            remediation: None,
        };
        let json = serde_json::to_value(&output).unwrap();
        assert_eq!(json["decision"], "deny");
        assert_eq!(json["reason"], "blocked for safety");
        assert_eq!(json["systemMessage"], "BLOCKED by dcg: test");
        assert!(json.get("continue").is_none());
        assert!(json.get("stopReason").is_none());
        assert_eq!(json["ruleId"], "core.git:reset-hard");
        assert_eq!(json["packId"], "core.git");
    }

    #[test]
    fn test_parse_non_string_command() {
        let json = r#"{"tool_name":"Bash","tool_input":{"command":123}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(extract_command(&input), None);
    }

    #[test]
    fn explain_hint_preserves_a_whole_literal_argument_and_leading_hyphens() {
        use clap::Parser as _;

        let _lock = test_env::lock();
        for command in [
            "git reset --hard",
            "printf path/to_file-1.2",
            "printf user@example.org:a+b=c,~/file",
            "--help",
            "--format=json",
        ] {
            let hint = format_explain_hint(command);
            let invocation = hint.strip_prefix("Tip: ").unwrap();
            let argv = shell_words::split(invocation).unwrap();
            assert_eq!(argv, ["dcg", "explain", "--", command]);

            let cli = crate::cli::Cli::try_parse_from(argv).unwrap();
            let Some(crate::cli::Command::Explain {
                command: actual, ..
            }) = cli.command
            else {
                panic!("hint must invoke explain: {hint}");
            };
            assert_eq!(actual, command, "command text must not become dcg options");
        }

        // The fallback is a supported CLI operation, not an invented
        // `dcg explain --stdin` flag.
        let cli = crate::cli::Cli::try_parse_from(["dcg", "test", "--stdin", "--explain"]).unwrap();
        assert!(matches!(
            cli.command,
            Some(crate::cli::Command::TestCommand {
                command: None,
                stdin: true,
                explain: true,
                ..
            })
        ));
    }

    #[test]
    fn explain_hint_keeps_shell_syntax_out_of_the_copyable_invocation() {
        for command in [
            "",
            "printf $(printf SUBSTITUTED)",
            "printf `printf SUBSTITUTED`",
            "printf $HOME",
            r#"printf \"; printf ESCAPED; #"#,
            "printf 'apostrophe'",
            "printf %PATH%",
            "printf !PATH!",
            r"printf C:\Users\Example",
            "printf ^& echo CONTROL",
            "printf first\nprintf second",
            "printf \r\t\0\u{1b}",
            "printf café 界 🛸",
            "printf \u{201c}smart quotes\u{201d}",
        ] {
            let hint = format_explain_hint(command);
            assert_eq!(
                hint.lines().next(),
                Some("Tip: dcg test --stdin --explain"),
                "shell-sensitive source must stay off the command line: {command:?}"
            );
            assert!(hint.contains(EXPLAIN_STDIN_INSTRUCTION));
            let preview = hint
                .lines()
                .find_map(|line| line.strip_prefix("Command preview (JSON string): "))
                .unwrap();
            let decoded: String = serde_json::from_str(preview).unwrap();
            assert_eq!(decoded, command, "the display preview must preserve data");
            assert!(!hint.contains("bytes elided"));
        }
    }

    #[test]
    fn explain_hint_truncation_keeps_json_complete_and_reports_exact_elision() {
        let commands = [
            "a".repeat(MAX_EXPLAIN_HINT_COMMAND),
            "\"".repeat(MAX_EXPLAIN_HINT_COMMAND),
            "\\".repeat(MAX_EXPLAIN_HINT_COMMAND),
            "\0".repeat(MAX_EXPLAIN_HINT_COMMAND),
            "界🛸".repeat(MAX_EXPLAIN_HINT_COMMAND),
            format!("{}\\\"; printf HARMLESS", "a".repeat(394)),
            format!("{}\"$(printf HARMLESS)", "a".repeat(395)),
        ];
        for command in commands {
            let hint = format_explain_hint(&command);
            assert_eq!(
                hint.lines().next(),
                Some("Tip: dcg test --stdin --explain"),
                "a truncated preview must never become a runnable reproduction"
            );
            let preview = hint
                .lines()
                .find_map(|line| line.strip_prefix("Command preview (JSON string): "))
                .unwrap();
            assert!(preview.len() <= MAX_EXPLAIN_HINT_COMMAND);
            let decoded: String = serde_json::from_str(preview).unwrap();
            let included = decoded.strip_suffix("...").unwrap();
            assert!(command.starts_with(included));
            let elided = command.len() - included.len();
            assert!(elided > 0);
            assert!(hint.contains(&format!("{elided} of {} bytes elided", command.len())));
        }
    }

    #[test]
    fn explain_hint_inline_limit_counts_the_complete_quoted_argument() {
        let command = "a".repeat(MAX_EXPLAIN_HINT_COMMAND - 2);
        assert_eq!(
            format_explain_hint(&command),
            format!("Tip: dcg explain -- \"{command}\"")
        );

        let longer = command + "a";
        let hint = format_explain_hint(&longer);
        assert!(hint.starts_with("Tip: dcg test --stdin --explain\n"));
        assert!(hint.contains("bytes elided"));
    }

    #[cfg(unix)]
    #[test]
    fn explain_hint_round_trips_through_a_real_shell_without_running_source() {
        // `dcg` is a shell function that ONLY captures argv. Every fixture
        // that could expose the old interpolation bug uses harmless printf
        // controls, so a regression cannot run a destructive target command.
        for (command, expected) in [
            ("printf hello", ["explain", "--", "printf hello"]),
            ("--help", ["explain", "--", "--help"]),
            (
                "printf $(printf SUBSTITUTED)",
                ["test", "--stdin", "--explain"],
            ),
            (
                "printf `printf SUBSTITUTED`",
                ["test", "--stdin", "--explain"],
            ),
            (
                r#"printf \"; printf ESCAPED; #"#,
                ["test", "--stdin", "--explain"],
            ),
            ("printf $HOME\\tail", ["test", "--stdin", "--explain"]),
        ] {
            let hint = format_explain_hint(command);
            let invocation = hint.lines().next().unwrap().strip_prefix("Tip: ").unwrap();
            let script = format!("dcg() {{ printf '%s\\0' \"$@\"; }}\n{invocation}");
            let output = std::process::Command::new("/bin/sh")
                .args(["-c", &script])
                .env_clear()
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            assert!(output.status.success(), "shell rejected hint: {hint}");
            assert!(output.stderr.is_empty(), "unexpected shell diagnostics");
            let mut expected_bytes = Vec::new();
            for argument in expected {
                expected_bytes.extend_from_slice(argument.as_bytes());
                expected_bytes.push(0);
            }
            assert_eq!(
                output.stdout, expected_bytes,
                "only literal argv may reach the capture function: {hint}"
            );
        }
    }

    #[test]
    fn explain_hint_human_warning_footer_uses_the_same_safe_command_policy() {
        for (command, expected) in [
            ("printf hello", "dcg explain -- \"printf hello\""),
            ("--help", "dcg explain -- \"--help\""),
            ("printf $(printf SUBSTITUTED)", EXPLAIN_STDIN_COMMAND),
            (
                "printf this harmless command exceeds the footer limit",
                EXPLAIN_STDIN_COMMAND,
            ),
        ] {
            let mut output = Vec::new();
            print_colorful_warning_to(
                &mut output,
                command,
                "fixture",
                None,
                None,
                None,
                None,
                None,
                &[],
                None,
                None,
                WarningAudience::HumanOperator,
            );
            let output = String::from_utf8(output).unwrap();
            assert!(output.contains(expected), "incorrect footer: {output}");
            if expected == EXPLAIN_STDIN_COMMAND {
                assert!(output.contains(EXPLAIN_STDIN_INSTRUCTION));
                assert!(!output.contains("dcg explain \""));
            }
        }
    }

    #[test]
    fn test_format_denial_message_includes_explanation_and_rule() {
        let message = format_denial_message(
            "git reset --hard",
            "destructive",
            Some("This is irreversible."),
            Some("core.git"),
            Some("reset-hard"),
            None,
        );

        assert!(message.contains("Reason: destructive"));
        assert!(message.contains("Explanation: This is irreversible."));
        assert!(message.contains("Rule: core.git:reset-hard"));
        assert!(message.contains("Tip: dcg explain"));
    }

    /// #339: the block message becomes `permissionDecisionReason`, so it must
    /// not grow with the payload it is reporting on. An ordinary command is
    /// still echoed whole; an oversize one is capped and says what it dropped.
    #[test]
    fn denial_message_does_not_grow_with_command_length() {
        let short = "git reset --hard";
        let short_message = format_denial_message(
            short,
            "destructive",
            None,
            Some("core.git"),
            Some("reset-hard"),
            None,
        );
        assert!(
            short_message.contains(short),
            "an ordinary command stays copy-pasteable: {short_message}"
        );

        let huge = "cat > notes.md <<'EOF'\n".to_string() + &"x".repeat(50_000) + "\nEOF\n";
        let huge_message = format_denial_message(
            &huge,
            "destructive",
            None,
            Some("core.filesystem"),
            Some("redirect-truncate"),
            None,
        );

        assert!(
            huge_message.len() < short_message.len() + MAX_EXPLAIN_HINT_COMMAND + 500,
            "reason must stay bounded, got {} bytes for a {} byte command",
            huge_message.len(),
            huge.len()
        );
        assert!(
            huge_message.contains("bytes elided"),
            "truncated reason must report what it dropped: {huge_message}"
        );
        // The verdict itself survives truncation.
        assert!(huge_message.contains("Rule: core.filesystem:redirect-truncate"));
    }

    /// GH#332: harnesses surface only `permissionDecisionReason` to the model,
    /// so a minted allow-once code must be named in the reason text itself.
    #[test]
    fn test_format_denial_message_names_allow_once_code_when_minted() {
        let message = format_denial_message(
            "rm -rf /Users/example/project",
            "destructive",
            None,
            Some("core.filesystem"),
            Some("rm-rf"),
            Some("137527"),
        );

        assert!(
            message.contains("dcg allow-once 137527"),
            "reason must name the scoped remedy: {message}"
        );
        // The scoped remedy stays human-in-the-loop.
        assert!(
            message.contains("Only the user may grant this approval."),
            "allow-once line must keep the user in the loop: {message}"
        );
    }

    /// GH#332 planted negative: with no code minted, the reason must not
    /// dangle a nonexistent allow-once remedy.
    #[test]
    fn test_format_denial_message_omits_allow_once_when_absent() {
        let message = format_denial_message(
            "git reset --hard",
            "destructive",
            None,
            Some("core.git"),
            Some("reset-hard"),
            None,
        );

        assert!(
            !message.contains("allow-once"),
            "no code minted, so no allow-once mention: {message}"
        );
    }

    /// GH#615: the built-in trailer points the agent at a safer path before
    /// the user, forbids rewording the command past the guard, and leaves the
    /// command itself to the user: approval when a code exists, a manual run
    /// when it does not.
    #[test]
    fn builtin_denial_trailer_prefers_a_safer_path_issue_615() {
        let without_code = format_denial_message(
            "git reset --hard",
            "destructive",
            Some("Safer alternatives:\n- git stash"),
            Some("core.git"),
            Some("reset-hard"),
            None,
        );
        let with_code = format_denial_message(
            "git reset --hard",
            "destructive",
            Some("Safer alternatives:\n- git stash"),
            Some("core.git"),
            Some("reset-hard"),
            Some("137527"),
        );
        for message in [&without_code, &with_code] {
            assert!(
                message.contains("If a safer alternative reaches the same goal, use it instead."),
                "{message}"
            );
            assert!(
                message.contains("Do not reword, wrap, or split this command"),
                "{message}"
            );
            assert!(!message.contains("truly needed"), "{message}");
        }
        assert!(
            without_code.ends_with(BUILTIN_DENIAL_TRAILER),
            "{without_code}"
        );
        assert!(without_code.contains("have them run the command manually"));
        let approval_at = with_code
            .find(BUILTIN_DENIAL_TRAILER_WITH_APPROVAL_CODE)
            .expect("approval trailer present");
        let code_at = with_code
            .find("dcg allow-once 137527")
            .expect("allow-once line present");
        assert!(
            approval_at < code_at,
            "the code follows the trailer: {with_code}"
        );
        assert!(
            !with_code.contains("run the command manually"),
            "{with_code}"
        );
    }

    /// #679: an operator trailer from trusted config replaces the built-in
    /// closing instruction, with or without an allow-once code. A rule's own
    /// entry wins over the global one, and the header, reason, rule line and
    /// allow-once line stay dcg's.
    #[test]
    fn operator_denial_trailer_replaces_the_builtin_issue_679() {
        let mut config = crate::config::Config::default();
        config.output.denial_trailer = Some("GLOBAL: follow the blocked-work runbook.".to_string());
        config.rules.insert(
            "core.git:reset-hard".to_string(),
            crate::config::RuleConfig {
                denial_trailer: Some("RULE: stash first, then follow the runbook.".to_string()),
                ..crate::config::RuleConfig::default()
            },
        );
        let scope = crate::config::DenialTrailerScope::install(&config);

        let rule_level = format_denial_message(
            "git reset --hard",
            "destructive",
            None,
            Some("core.git"),
            Some("reset-hard"),
            Some("137527"),
        );
        let global = format_denial_message(
            "git clean -fd",
            "destructive",
            None,
            Some("core.git"),
            Some("clean-force"),
            None,
        );
        drop(scope);
        let _no_trailers =
            crate::config::DenialTrailerScope::install(&crate::config::Config::default());
        let without_trailers = format_denial_message(
            "git clean -fd",
            "destructive",
            None,
            Some("core.git"),
            Some("clean-force"),
            None,
        );

        assert!(rule_level.starts_with("BLOCKED by dcg\n\n"), "{rule_level}");
        assert!(
            rule_level.contains("\n\nReason: destructive\n\n"),
            "{rule_level}"
        );
        assert!(
            rule_level.contains("Rule: core.git:reset-hard\n\nRULE: stash first"),
            "{rule_level}"
        );
        assert!(
            rule_level.ends_with(
                "RULE: stash first, then follow the runbook.\n\n\
                 Only the user may grant this approval. Ask them to review the blocked command in their own terminal with: \
                 dcg allow-once 137527"
            ),
            "the allow-once line still follows the operator trailer: {rule_level}"
        );
        assert!(!rule_level.contains("GLOBAL:"), "{rule_level}");
        assert!(
            !rule_level.contains(BUILTIN_DENIAL_TRAILER_WITH_APPROVAL_CODE),
            "{rule_level}"
        );

        assert!(
            global.ends_with(
                "Rule: core.git:clean-force\n\nGLOBAL: follow the blocked-work runbook."
            ),
            "{global}"
        );
        assert!(!global.contains(BUILTIN_DENIAL_TRAILER), "{global}");

        assert!(
            without_trailers.ends_with(BUILTIN_DENIAL_TRAILER),
            "a config without trailers keeps the built-in trailer: {without_trailers}"
        );
    }

    /// A hook decision is replayed in the agent transcript on every later
    /// turn, so the command must be echoed exactly ONCE. Guards against a
    /// second echo (e.g. a `Command:` line) creeping back in.
    #[test]
    fn test_block_message_echoes_the_command_exactly_once() {
        let command = "rm -rf /Users/example/dev/UNIQUEMARKER12345";

        for message in [
            format_denial_message(
                command,
                "destructive",
                None,
                Some("core.filesystem"),
                Some("rm-rf"),
                None,
            ),
            format_review_message(
                command,
                "needs review",
                None,
                Some("core.filesystem"),
                Some("rm-rf"),
            ),
        ] {
            assert_eq!(
                message.matches("UNIQUEMARKER12345").count(),
                1,
                "command echoed more than once in: {message}"
            );
            assert!(message.contains("Tip: dcg explain"));
            assert!(
                !message.contains("\nCommand: "),
                "the bare Command: echo is redundant with the Tip: line"
            );
        }
    }

    #[test]
    fn test_claude_compatible_review_ask_json_shape() {
        let output = HookOutput {
            hook_specific_output: HookSpecificOutput {
                hook_event_name: "PreToolUse",
                permission_decision: "ask",
                permission_decision_reason: Cow::Borrowed("APPROVAL REQUIRED by dcg"),
                allow_once_code: None,
                allow_once_full_hash: None,
                rule_id: Some("core.git:checkout-dot".to_string()),
                pack_id: Some("core.git".to_string()),
                severity: None,
                confidence: None,
                remediation: None,
            },
        };
        let json = serde_json::to_value(&output).unwrap();
        let specific = &json["hookSpecificOutput"];
        assert_eq!(specific["hookEventName"], "PreToolUse");
        assert_eq!(specific["permissionDecision"], "ask");
        assert!(
            specific["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .starts_with("APPROVAL REQUIRED")
        );
        assert_eq!(specific["ruleId"], "core.git:checkout-dot");
        assert_eq!(specific["packId"], "core.git");
    }

    #[test]
    fn test_copilot_review_ask_json_shape() {
        let output = CopilotHookOutput {
            permission_decision: "ask",
            permission_decision_reason: Cow::Borrowed("APPROVAL REQUIRED by dcg"),
        };
        let json = serde_json::to_value(&output).unwrap();
        assert_eq!(json["permissionDecision"], "ask");
        assert!(json.get("continue").is_none());
        assert!(json.get("stopReason").is_none());
    }

    #[test]
    fn test_gemini_warn_allow_json_shape() {
        let output = GeminiHookOutput {
            decision: "allow",
            reason: Cow::Borrowed("DCG warn: risky pattern"),
            system_message: Some(Cow::Borrowed("DCG warn: risky pattern")),
            allow_once_code: None,
            allow_once_full_hash: None,
            rule_id: None,
            pack_id: None,
            severity: None,
            confidence: None,
            remediation: None,
        };
        let json = serde_json::to_value(&output).unwrap();
        assert_eq!(json["decision"], "allow");
        assert!(json["reason"].as_str().unwrap().starts_with("DCG warn:"));
    }

    // =========================================================================
    // Hermes Agent (NousResearch) protocol tests — issue #110.
    // =========================================================================

    #[test]
    fn test_parse_hermes_pre_tool_call_input() {
        // Exact wire shape documented at
        // https://github.com/NousResearch/hermes-agent/blob/main/website/docs/user-guide/features/hooks.md
        let json = r#"{
            "hook_event_name":"pre_tool_call",
            "tool_name":"terminal",
            "tool_input":{"command":"rm -rf /"},
            "session_id":"sess_abc123",
            "cwd":"/home/user/project",
            "extra":{"task_id":"task-1","tool_call_id":"call-1"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(extract_command(&input), Some("rm -rf /".to_string()));
        assert_eq!(detect_protocol(&input), HookProtocol::Hermes);
    }

    #[test]
    fn test_hermes_detected_via_event_alone() {
        // pre_tool_call is the unique snake_case event name; even with a
        // non-Hermes-shaped tool name we still classify Hermes since no
        // other supported agent uses this event marker.
        let json = r#"{
            "hook_event_name":"pre_tool_call",
            "tool_name":"bash",
            "tool_input":{"command":"git status"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Hermes);
    }

    #[test]
    fn test_hermes_detected_via_terminal_tool_alone() {
        // tool_name="terminal" without an event field is still Hermes — no
        // other supported agent uses the literal string "terminal".
        let json = r#"{
            "tool_name":"terminal",
            "tool_input":{"command":"echo hi"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Hermes);
    }

    #[test]
    fn test_hermes_loses_to_copilot_when_event_field_present() {
        // If the Copilot-specific `event` field is present, we should
        // NOT misclassify as Hermes — Copilot's payloads can name their
        // own tools, and we must keep dispatching to Copilot's wire format.
        let json = r#"{
            "event":"pre-tool-use",
            "hook_event_name":"pre_tool_call",
            "tool_name":"terminal",
            "tool_input":{"command":"git status"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
    }

    #[test]
    fn test_hermes_loses_to_copilot_when_tool_args_present() {
        // tool_args is Copilot-distinctive; if it's present, route to
        // Copilot regardless of the Hermes-shaped event/tool name.
        let json = r#"{
            "hook_event_name":"pre_tool_call",
            "tool_name":"terminal",
            "tool_args":"{\"command\":\"git status\"}"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
    }

    #[test]
    fn test_hermes_pre_tool_call_with_session_envelope_not_gemini() {
        // Hermes shares `session_id`/`cwd` with Gemini, but the snake_case
        // event name disambiguates. Regression coverage in the spirit of
        // issue #77 (Claude/Gemini overlap).
        let json = r#"{
            "session_id":"sess",
            "cwd":"/tmp",
            "hook_event_name":"pre_tool_call",
            "tool_name":"terminal",
            "tool_input":{"command":"ls"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Hermes);
    }

    #[test]
    fn test_hermes_hook_output_block_decision_json_shape() {
        // The struct must serialize with "decision":"block" AND
        // "action":"block" so either Hermes codepath registers a block.
        let output = HermesHookOutput {
            decision: "block",
            reason: Cow::Borrowed("blocked for safety"),
            action: "block",
            message: Cow::Borrowed("blocked for safety"),
            allow_once_code: None,
            allow_once_full_hash: None,
            rule_id: Some("core.git:reset-hard".to_string()),
            pack_id: Some("core.git".to_string()),
            severity: None,
            confidence: None,
            remediation: None,
        };
        let json = serde_json::to_value(&output).unwrap();
        assert_eq!(json["decision"], "block");
        assert_eq!(json["reason"], "blocked for safety");
        assert_eq!(json["action"], "block");
        assert_eq!(json["message"], "blocked for safety");
        assert_eq!(json["ruleId"], "core.git:reset-hard");
        assert_eq!(json["packId"], "core.git");
        // Hermes rejects "deny"/"continue"/"stopReason" — those are the
        // wire shapes for OTHER agents and would be ignored here.
        assert!(json.get("permissionDecision").is_none());
        assert!(json.get("continue").is_none());
        assert!(json.get("hookSpecificOutput").is_none());
    }

    #[test]
    fn test_write_denial_hermes_produces_block_json() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_denial_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Hermes,
            "rm -rf /",
            "catastrophic filesystem deletion",
            Some("core.filesystem"),
            Some("rm-rf-root"),
            None,
            None,
            None,
            Some(crate::packs::Severity::Critical),
            None,
            &[],
            None,
        );

        let stdout_str = String::from_utf8_lossy(&stdout);
        let json: serde_json::Value = serde_json::from_str(stdout_str.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout: {stdout_str}"));

        assert_eq!(json["decision"], "block");
        assert_eq!(json["action"], "block");
        assert!(
            json["reason"]
                .as_str()
                .unwrap()
                .contains("catastrophic filesystem deletion")
        );
        assert!(
            json["message"]
                .as_str()
                .unwrap()
                .contains("catastrophic filesystem deletion")
        );
        // stderr must contain the colored warning text for human visibility.
        assert!(
            !stderr.is_empty(),
            "Hermes denial must still surface stderr warning text"
        );
    }

    #[test]
    fn test_write_warning_hermes_produces_context_json() {
        // Hermes has no documented "ask" / "warn" decision. We surface the
        // warn text via the documented `context` field which is allowed
        // for any pre_* event and treated as advisory metadata.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_warning_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Hermes,
            "git stash drop",
            "drops stashed changes",
            Some("core.git"),
            Some("stash-drop"),
            None,
        );

        let stdout_str = String::from_utf8_lossy(&stdout);
        let json: serde_json::Value = serde_json::from_str(stdout_str.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout: {stdout_str}"));

        assert!(json["context"].as_str().unwrap().starts_with("DCG warn:"));
        // Crucially: must NOT carry a "block" decision when warning.
        assert!(json.get("decision").is_none());
        assert!(json.get("action").is_none());
        assert!(!stderr.is_empty(), "stderr must contain warn text");
    }

    // =========================================================================
    // Grok (xAI) protocol detection + denial / warning JSON shape.
    //
    // Grok's wire shape and JSON contract are documented in
    // ~/.grok/docs/user-guide/10-hooks.md. The critical invariants:
    //   - hookEventName="pre_tool_use" (snake_case; distinct from Hermes
    //     "pre_tool_call" and Claude's PascalCase "PreToolUse").
    //   - toolName="run_terminal_cmd" (Grok's internal shell tool).
    //   - Block decision: {"decision":"deny","reason":...} — note "deny",
    //     NOT "block" (Hermes uses "block").
    //   - Allow / passive: {"decision":"allow"} or empty {}; exit 0 expected.
    // =========================================================================

    #[test]
    fn test_grok_detected_via_event_alone() {
        // pre_tool_use is unique to Grok; even with a generic toolName we
        // must still route to the Grok protocol.
        let json = r#"{
            "hookEventName":"pre_tool_use",
            "toolName":"bash",
            "toolInput":{"command":"git status"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Grok);
    }

    #[test]
    fn test_grok_detected_via_run_terminal_cmd_tool_alone() {
        // run_terminal_cmd is Grok's internal shell tool name; no other
        // supported agent uses it. Even without hookEventName we route to
        // Grok.
        let json = r#"{
            "toolName":"run_terminal_cmd",
            "toolInput":{"command":"echo hi"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Grok);
    }

    #[test]
    fn test_cursor_shell_tool_from_claude_hooks_is_judged_518() {
        // Cursor runs `~/.claude/settings.json` PreToolUse hooks and renames
        // `Bash` to `Shell`; it reads the Claude-shaped answer. The tool
        // could be bash, zsh or PowerShell, so the dialect stays the
        // fail-closed union.
        let json = r#"{
            "conversation_id":"c-518","generation_id":"g-518",
            "hook_event_name":"PreToolUse","cursor_version":"2026.09.28",
            "workspace_roots":["/repo"],"transcript_path":null,
            "tool_name":"Shell",
            "tool_input":{"command":"git stash clear","cwd":"/repo"},
            "tool_use_id":"call_1","cwd":"/repo"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert!(is_supported_shell_tool(input.tool_name.as_deref()));
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
        let extracted = extract_command_with_context(&input).expect("shell command");
        assert_eq!(extracted.command, "git stash clear");
        assert_eq!(extracted.protocol, HookProtocol::ClaudeCompatible);
        assert_eq!(
            shell_dialect_for_tool_name(Some("Shell")),
            ShellDialect::Unknown
        );

        for name in ["shell", "SHELL"] {
            assert!(is_supported_shell_tool(Some(name)), "{name}");
        }
        // Cursor's MCP tools are named `MCP:<tool>`; one called `shell` is
        // not Cursor's shell tool.
        assert!(!is_supported_shell_tool(Some("MCP:shell")));
    }

    #[test]
    fn test_grok_run_terminal_command_full_spelling_is_supported() {
        // Grok Build's own hooks guide documents the shell tool as
        // `run_terminal_command` (full spelling), not the abbreviated
        // `run_terminal_cmd` dcg originally shipped with. Before issue #319
        // this envelope was answered with a "skip" — a silent fail-open on
        // the exact path Grok uses. Both spellings must classify as Grok,
        // count as a supported shell tool, and yield the command.
        let json = r#"{
            "hookEventName":"pre_tool_use",
            "toolName":"run_terminal_command",
            "toolInput":{"command":"git reset --hard HEAD"},
            "cwd":"/home/user/proj",
            "workspaceRoot":"/home/user/proj"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Grok);
        assert!(is_supported_shell_tool(Some("run_terminal_command")));
        let extracted = extract_command_with_context(&input).expect("shell command");
        assert_eq!(extracted.command, "git reset --hard HEAD");
        assert_eq!(extracted.protocol, HookProtocol::Grok);

        // Tool name alone (no event marker) must also route to Grok.
        let json = r#"{
            "toolName":"run_terminal_command",
            "toolInput":{"command":"echo hi"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Grok);
    }

    #[test]
    fn test_grok_full_envelope_camelcase() {
        // Realistic Grok payload, every documented field present.
        let json = r#"{
            "hookEventName":"pre_tool_use",
            "sessionId":"sess-abc",
            "cwd":"/home/user/proj",
            "workspaceRoot":"/home/user/proj",
            "toolName":"run_terminal_cmd",
            "toolInput":{"command":"rm -rf /"},
            "timestamp":"2026-05-14T12:00:00Z"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Grok);
    }

    #[test]
    fn test_grok_loses_to_copilot_when_event_field_present() {
        // The Copilot-specific `event` field wins over Grok's hookEventName,
        // matching the Hermes guard. Copilot can ship its own tool names.
        let json = r#"{
            "event":"pre-tool-use",
            "hookEventName":"pre_tool_use",
            "toolName":"run_terminal_cmd",
            "toolInput":{"command":"git status"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
    }

    #[test]
    fn test_grok_loses_to_copilot_when_tool_args_present() {
        let json = r#"{
            "hookEventName":"pre_tool_use",
            "toolName":"run_terminal_cmd",
            "toolArgs":"{\"command\":\"git status\"}"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
    }

    #[test]
    fn test_grok_event_does_not_misroute_to_hermes() {
        // Regression guard: "pre_tool_use" must NOT match Hermes's
        // "pre_tool_call". The strings differ by one letter at the end.
        let json = r#"{
            "hook_event_name":"pre_tool_use",
            "tool_name":"run_terminal_cmd",
            "tool_input":{"command":"ls"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Grok);
    }

    #[test]
    fn test_grok_hook_output_deny_decision_json_shape() {
        // The wire shape must be EXACTLY {"decision":"deny","reason":...}
        // — Grok's parser will silently drop the block on "block"/"deny" mismatch.
        let output = GrokHookOutput {
            decision: "deny",
            reason: Cow::Borrowed("blocked for safety"),
            allow_once_code: None,
            allow_once_full_hash: None,
            rule_id: Some("core.git:reset-hard".to_string()),
            pack_id: Some("core.git".to_string()),
            severity: None,
            confidence: None,
            remediation: None,
        };
        let json = serde_json::to_value(&output).unwrap();
        assert_eq!(json["decision"], "deny");
        assert_eq!(json["reason"], "blocked for safety");
        assert_eq!(json["ruleId"], "core.git:reset-hard");
        assert_eq!(json["packId"], "core.git");
        // Must NOT carry other agents' decision keys.
        assert!(json.get("action").is_none(), "no Hermes 'action'");
        assert!(json.get("message").is_none(), "no Hermes 'message'");
        assert!(
            json.get("permissionDecision").is_none(),
            "no Claude 'permissionDecision'"
        );
        assert!(
            json.get("hookSpecificOutput").is_none(),
            "no Claude 'hookSpecificOutput'"
        );
        assert!(json.get("continue").is_none(), "no Copilot 'continue'");
    }

    #[test]
    fn test_write_denial_grok_produces_deny_json() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_denial_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Grok,
            "rm -rf /",
            "catastrophic filesystem deletion",
            Some("core.filesystem"),
            Some("rm-rf-root"),
            None,
            None,
            None,
            Some(crate::packs::Severity::Critical),
            None,
            &[],
            None,
        );

        let stdout_str = String::from_utf8_lossy(&stdout);
        let json: serde_json::Value = serde_json::from_str(stdout_str.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout: {stdout_str}"));

        assert_eq!(json["decision"], "deny");
        assert!(
            json["reason"]
                .as_str()
                .unwrap()
                .contains("catastrophic filesystem deletion"),
            "reason must surface the human-readable explanation, got: {}",
            json["reason"]
        );
        // Grok must NOT emit Hermes-style or Claude-style fields.
        assert!(json.get("action").is_none());
        assert!(json.get("message").is_none());
        assert!(json.get("hookSpecificOutput").is_none());
        // stderr must still carry the colored warning text for human/model visibility.
        assert!(
            !stderr.is_empty(),
            "Grok denial must still surface stderr warning text"
        );
    }

    #[test]
    fn test_write_warning_grok_produces_allow_with_reason() {
        // Grok has no "ask"/"warn" decision. We emit an explicit allow so the
        // tool call proceeds, with the warning text preserved in `reason`.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_warning_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Grok,
            "git stash drop",
            "drops stashed changes",
            Some("core.git"),
            Some("stash-drop"),
            None,
        );

        let stdout_str = String::from_utf8_lossy(&stdout);
        let json: serde_json::Value = serde_json::from_str(stdout_str.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout: {stdout_str}"));

        assert_eq!(
            json["decision"], "allow",
            "warn must NOT escalate to deny on Grok"
        );
        assert!(
            json["reason"].as_str().unwrap().starts_with("DCG warn:"),
            "reason should be prefixed so the model knows this is advisory"
        );
        assert!(!stderr.is_empty(), "stderr must contain warn text");
    }

    #[test]
    fn test_grok_run_terminal_cmd_recognized_as_shell_tool() {
        // is_supported_shell_tool() must know about Grok's tool name so the
        // command is actually evaluated rather than skipped.
        assert!(is_supported_shell_tool(Some("run_terminal_cmd")));
        assert!(is_supported_shell_tool(Some("RUN_TERMINAL_CMD")));
    }

    // =========================================================================
    // Crush (Charm) protocol tests (#388).
    //
    // The stdin shape below is what `hooks.BuildPayload` in
    // charmbracelet/crush (`internal/hooks/input.go`) marshals for a
    // PreToolUse hook: a flat snake_case envelope whose `event` is the
    // PascalCase "PreToolUse" and whose `tool_input` is the raw JSON the model
    // sent to the `bash` tool. Crush parses stdout on exit 0 and honors
    // `{"decision":"deny","reason":...}`; an omitted `decision` is "no
    // opinion" and `"allow"` skips the user's permission prompt entirely.
    // =========================================================================

    /// Verbatim shape of Crush's PreToolUse stdin payload.
    const CRUSH_DENY_PAYLOAD: &str = r#"{"event":"PreToolUse","session_id":"313909e","cwd":"/home/user/project","tool_name":"bash","tool_input":{"command":"git reset --hard HEAD~1"}}"#;

    #[test]
    fn test_crush_payload_detected_as_crush_protocol() {
        let input: HookInput = serde_json::from_str(CRUSH_DENY_PAYLOAD).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Crush);
    }

    #[test]
    fn test_crush_payload_command_is_extracted() {
        let input: HookInput = serde_json::from_str(CRUSH_DENY_PAYLOAD).unwrap();
        let extracted = extract_command_with_context(&input).expect("command present");
        assert_eq!(extracted.command, "git reset --hard HEAD~1");
        assert_eq!(extracted.protocol, HookProtocol::Crush);
        assert!(extracted.additional_commands.is_empty());
        assert!(is_supported_shell_tool(input.tool_name.as_deref()));
    }

    #[test]
    fn test_crush_event_name_is_case_insensitive_but_separator_sensitive() {
        // Crush's config loader accepts `pretooluse`; be tolerant of the case
        // in the payload too. The hyphenated Copilot spelling must NOT match:
        // stripping separators would fold "pre-tool-use" onto "pretooluse".
        for event in ["PreToolUse", "pretooluse", "PRETOOLUSE"] {
            let json = format!(
                r#"{{"event":"{event}","tool_name":"bash","tool_input":{{"command":"ls"}}}}"#
            );
            let input: HookInput = serde_json::from_str(&json).unwrap();
            assert_eq!(
                detect_protocol(&input),
                HookProtocol::Crush,
                "event {event}"
            );
        }
        for event in ["pre-tool-use", "pre_tool_use", "PreToolUsed"] {
            let json = format!(
                r#"{{"event":"{event}","tool_name":"bash","tool_input":{{"command":"ls"}}}}"#
            );
            let input: HookInput = serde_json::from_str(&json).unwrap();
            assert_ne!(
                detect_protocol(&input),
                HookProtocol::Crush,
                "event {event}"
            );
        }
    }

    #[test]
    fn test_copilot_payload_is_not_captured_by_crush() {
        // Copilot's `event` is hyphenated and it ships `tool_args`, not
        // `tool_input`. Both must keep routing to the Copilot arm.
        let json =
            r#"{"event":"pre-tool-use","tool_name":"bash","tool_args":"{\"command\":\"ls\"}"}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);

        // Even a PascalCase event loses to Copilot when `tool_args` is present.
        let json =
            r#"{"event":"PreToolUse","tool_name":"bash","tool_args":"{\"command\":\"ls\"}"}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);

        // A bare PascalCase event without any tool input is not Crush's shape.
        let json = r#"{"event":"PreToolUse","tool_name":"bash"}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
    }

    #[test]
    fn test_crush_non_shell_tool_is_still_crush_protocol_but_not_evaluated() {
        // A user may register dcg with a broader matcher; the envelope is
        // still Crush's, and the non-shell tool is ignored like everywhere else.
        let json = r#"{"event":"PreToolUse","session_id":"s","cwd":"/p","tool_name":"edit","tool_input":{"file_path":"/p/main.go","old_string":"a","new_string":"b"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Crush);
        assert!(!is_supported_shell_tool(input.tool_name.as_deref()));
        assert!(extract_command_with_context(&input).is_none());
    }

    #[test]
    fn test_crush_hook_output_deny_json_shape() {
        let output = CrushHookOutput {
            version: 1,
            decision: Some("deny"),
            reason: Some(Cow::Borrowed(
                "git reset --hard destroys uncommitted changes",
            )),
            context: None,
            allow_once_code: Some("abc123".to_string()),
            allow_once_full_hash: None,
            rule_id: Some("core.git:reset-hard".to_string()),
            pack_id: Some("core.git".to_string()),
            severity: Some(crate::packs::Severity::Critical),
            confidence: None,
            remediation: None,
        };
        let json = serde_json::to_value(&output).unwrap();
        assert_eq!(json["version"], 1);
        assert_eq!(json["decision"], "deny");
        assert_eq!(
            json["reason"],
            "git reset --hard destroys uncommitted changes"
        );
        assert!(json.get("context").is_none(), "context omitted when None");
        assert_eq!(json["allowOnceCode"], "abc123");
        assert_eq!(json["ruleId"], "core.git:reset-hard");
        // Never the Claude/Copilot/Hermes spellings.
        assert!(json.get("hookSpecificOutput").is_none());
        assert!(json.get("permissionDecision").is_none());
        assert!(json.get("action").is_none());
    }

    #[test]
    fn test_write_denial_crush_produces_deny_json() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_denial_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Crush,
            "git reset --hard HEAD~1",
            "git reset --hard destroys uncommitted changes",
            Some("core.git"),
            Some("reset-hard"),
            None,
            None,
            None,
            Some(crate::packs::Severity::Critical),
            None,
            &[],
            None,
        );

        let stdout_str = String::from_utf8_lossy(&stdout);
        let json: serde_json::Value = serde_json::from_str(stdout_str.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout: {stdout_str}"));

        assert_eq!(json["version"], 1);
        assert_eq!(json["decision"], "deny");
        assert!(
            json["reason"]
                .as_str()
                .unwrap()
                .contains("git reset --hard destroys uncommitted changes"),
            "reason must carry the human-readable explanation, got: {}",
            json["reason"]
        );
        assert_eq!(json["ruleId"], "core.git:reset-hard");
        assert_eq!(json["packId"], "core.git");
        assert!(json.get("hookSpecificOutput").is_none());
        assert!(json.get("permissionDecision").is_none());
        assert!(
            !stderr.is_empty(),
            "Crush denial must still surface the stderr warning box"
        );
    }

    #[test]
    fn test_write_warning_crush_has_no_decision_and_carries_context() {
        // In Crush an explicit "allow" is an affirmative pre-approval that
        // skips the user's permission prompt, so a warn must be expressed as
        // "no opinion" (decision omitted) with the text in `context`.
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_warning_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Crush,
            "git stash drop",
            "drops stashed changes",
            Some("core.git"),
            Some("stash-drop"),
            None,
        );

        let stdout_str = String::from_utf8_lossy(&stdout);
        let json: serde_json::Value = serde_json::from_str(stdout_str.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout: {stdout_str}"));

        assert!(
            json.get("decision").is_none(),
            "warn must not pre-approve (allow) or block (deny) on Crush: {json}"
        );
        assert!(
            json.get("reason").is_none(),
            "reason is deny/halt-only: {json}"
        );
        assert!(
            json["context"].as_str().unwrap().starts_with("DCG warn:"),
            "context should be prefixed so the model knows this is advisory"
        );
        assert_eq!(json["ruleId"], "core.git:stash-drop");
        assert!(!stderr.is_empty(), "stderr must contain warn text");
    }

    #[test]
    fn test_write_review_request_crush_falls_back_to_deny() {
        // Crush has no `ask` decision; review policy must not degrade to
        // "no opinion" (which an allowlist could wave through).
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_review_request_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Crush,
            "git push --force",
            "force push rewrites remote history",
            Some("core.git"),
            Some("push-force"),
            None,
            None,
            None,
            Some(crate::packs::Severity::High),
            None,
            &[],
            None,
        );

        let stdout_str = String::from_utf8_lossy(&stdout);
        let json: serde_json::Value = serde_json::from_str(stdout_str.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout: {stdout_str}"));
        assert_eq!(json["decision"], "deny");
    }

    // =========================================================================
    // Antigravity CLI (`agy`) protocol tests.
    //
    // The wire shapes below are taken verbatim from the stdin `agy` passes to a
    // PreToolUse hook (captured empirically in a sandboxed $HOME):
    //   {"toolCall":{"name":"run_command","args":{"CommandLine":"<cmd>",
    //     "Cwd":"<dir>","WaitMsBeforeAsync":500}},"conversationId":"...",
    //     "stepIdx":4,"transcriptPath":"...","workspacePaths":[...]}
    // The strict denial contract is stdout {"decision":"deny","reason":...}
    // with exit code 0 and no additional fields (#573).
    // =========================================================================

    fn parse_antigravity_denial(stdout: &[u8]) -> String {
        // Model the host's strict consumer, independently of dcg's output
        // structs. Any additional field is a protocol failure, even when
        // serde_json::Value would happily accept the document (#573).
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Denial {
            decision: String,
            reason: String,
        }

        let shape: serde_json::Value =
            serde_json::from_slice(stdout).expect("Antigravity denial must be valid JSON");
        assert!(shape.is_object(), "Antigravity denial must be an object");
        let denial: Denial = serde_json::from_slice(stdout)
            .expect("Antigravity denial must contain only decision and reason");
        assert_eq!(denial.decision, "deny");
        assert!(!denial.reason.trim().is_empty());
        denial.reason
    }

    #[test]
    fn test_antigravity_detected_via_tool_call_envelope() {
        let json = r#"{
            "toolCall":{"name":"run_command","args":{"CommandLine":"echo hi","Cwd":"/tmp","WaitMsBeforeAsync":500}},
            "conversationId":"a3bbcaba-0bb2-4e58-b614-49f42fa6f004",
            "stepIdx":4,
            "transcriptPath":"/home/u/.gemini/.../transcript_full.jsonl",
            "workspacePaths":["/data/projects/dcg"]
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Antigravity);
    }

    #[test]
    fn test_antigravity_command_extracted_from_command_line() {
        let json = r#"{
            "toolCall":{"name":"run_command","args":{"CommandLine":"rm -rf /","Cwd":"/tmp"}},
            "conversationId":"abc","stepIdx":1
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        let (command, protocol) = extract_command_with_protocol(&input).expect("command");
        assert_eq!(command, "rm -rf /");
        assert_eq!(protocol, HookProtocol::Antigravity);
    }

    #[test]
    fn test_command_key_conflicts_are_independent_for_every_args_envelope() {
        let args = serde_json::json!({
            "command": "echo harmless",
            "CommandLine": "git reset --hard",
            "commandLine": "echo second",
            "Command": "echo third"
        });
        for json in [
            serde_json::json!({"toolCall": {"name": "run_command", "args": args}}),
            serde_json::json!({"toolCalls": [{"name": "bash", "args": args}]}),
            serde_json::json!({"toolCalls": [{"name": "bash", "args": args.to_string()}]}),
            serde_json::json!({"tool_name": "Bash", "tool_args": args}),
            serde_json::json!({"tool_name": "Bash", "tool_args": args.to_string()}),
        ] {
            let input = parse_hook_input(&json.to_string()).unwrap();
            let extracted = extract_command_with_context(&input).unwrap();
            assert_eq!(extracted.command, "echo harmless", "{json}");
            let additional: Vec<&str> = extracted
                .additional_commands
                .iter()
                .map(|(command, _)| command.as_str())
                .collect();
            assert_eq!(
                additional,
                ["git reset --hard", "echo second", "echo third"],
                "each supported key needs its own evaluation: {json}"
            );
        }
    }

    #[test]
    fn test_command_key_aliases_preserve_dialects_and_do_not_join_values() {
        let input = parse_hook_input(
            &serde_json::json!({
                "toolCalls": [{
                    "name": "bash",
                    "args": {
                        "command": "echo '\\",
                        "CommandLine": "git reset --hard",
                        "Command": "Remove-Item -Recurse -Force C:\\Users\\user\\Documents"
                    }
                }]
            })
            .to_string(),
        )
        .unwrap();
        let extracted = extract_command_with_context(&input).unwrap();
        assert_eq!(extracted.command, "echo '\\");
        assert_eq!(extracted.additional_commands.len(), 2);
        assert_eq!(
            extracted.additional_commands[0],
            ("git reset --hard".to_string(), ShellDialect::Posix)
        );
        assert_eq!(extracted.additional_commands[1].1, ShellDialect::Unknown);
    }

    #[test]
    fn test_equal_command_keys_are_evaluated_once_and_empty_keys_do_not_hide_commands() {
        let input = parse_hook_input(
            &serde_json::json!({
                "toolCall": {
                    "name": "run_command",
                    "args": {"command": "", "CommandLine": "git status", "commandLine": "git status", "Command": null}
                }
            })
            .to_string(),
        )
        .unwrap();
        let extracted = extract_command_with_context(&input).unwrap();
        assert_eq!(extracted.command, "git status");
        assert!(extracted.additional_commands.is_empty());
    }

    #[test]
    fn test_non_shell_sibling_command_keys_remain_data() {
        let args = serde_json::json!({"command": "git reset --hard", "CommandLine": "rm -rf /"});
        for json in [
            serde_json::json!({
                "tool_name": "Bash",
                "tool_input": {"command": "git status"},
                "toolCall": {"name": "Read", "args": args}
            }),
            serde_json::json!({
                "tool_name": "Bash",
                "tool_input": {"command": "git status"},
                "tool_call": {"name": "Read", "args": {"command": "other data"}},
                "toolCall": {"name": "Read", "args": args},
                "toolCalls": [{"name": "Read", "args": args}]
            }),
        ] {
            let input = parse_hook_input(&json.to_string()).unwrap();
            let extracted = extract_command_with_context(&input).unwrap();
            assert_eq!(extracted.command, "git status", "{json}");
            assert!(extracted.additional_commands.is_empty(), "{json}");
        }
    }

    #[test]
    fn test_displaced_envelope_aliases_retain_every_command_key() {
        let args = serde_json::json!({"command": "echo alias", "CommandLine": "git reset --hard"});
        for json in [
            serde_json::json!({
                "tool_name": "Bash",
                "tool_args": {"command": "echo primary"},
                "toolArgs": args
            }),
            serde_json::json!({
                "tool_call": {"name": "run_command", "args": {"command": "echo primary"}},
                "toolCall": {"name": "run_command", "args": args}
            }),
            serde_json::json!({
                "tool_calls": [{"name": "bash", "args": {"command": "echo primary"}}],
                "toolCalls": [{"name": "bash", "args": args.to_string()}]
            }),
        ] {
            let input = parse_hook_input(&json.to_string()).unwrap();
            let extracted = extract_command_with_context(&input).unwrap();
            assert_eq!(extracted.command, "echo primary", "{json}");
            let additional: Vec<&str> = extracted
                .additional_commands
                .iter()
                .map(|(command, _)| command.as_str())
                .collect();
            assert_eq!(additional, ["echo alias", "git reset --hard"], "{json}");
        }
    }

    #[test]
    fn test_antigravity_is_shell_hook_candidate() {
        let json = r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"ls"}}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert!(is_shell_hook_candidate(&input));
    }

    // =========================================================================
    // VS Code Agent Host plural `toolCalls` robustness (issue #252 follow-up).
    // =========================================================================

    #[test]
    fn test_tool_calls_non_array_shape_does_not_abort_hook_input_parse() {
        // A typed Vec field would abort the WHOLE HookInput parse on a shape
        // mismatch, and an aborted parse fails open — masking the perfectly
        // good tool_input command in the same payload.
        let json =
            r#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /"},"toolCalls":{"0":{}}}"#;
        let input: HookInput =
            serde_json::from_str(json).expect("non-array toolCalls must not abort the parse");
        assert!(
            input.tool_calls.is_none(),
            "non-array shape degrades to None"
        );
        assert_eq!(extract_command(&input), Some("rm -rf /".to_string()));

        for shape in [r#""text""#, "5", "true"] {
            let json = format!(
                r#"{{"tool_name":"Bash","tool_input":{{"command":"git status"}},"toolCalls":{shape}}}"#
            );
            let input: HookInput = serde_json::from_str(&json)
                .unwrap_or_else(|e| panic!("toolCalls={shape} must not abort the parse: {e}"));
            assert!(input.tool_calls.is_none());
            assert_eq!(extract_command(&input), Some("git status".to_string()));
        }

        let null_json =
            r#"{"tool_name":"Bash","tool_input":{"command":"git status"},"toolCalls":null}"#;
        let input: HookInput = serde_json::from_str(null_json).unwrap();
        assert!(input.tool_calls.is_none());
    }

    #[test]
    fn test_tool_calls_array_skips_unfit_entries_and_keeps_fitting_ones() {
        let json =
            r#"{"toolCalls":[42,"junk",{"name":"bash","args":{"command":"echo hi"}},{"name":7}]}"#;
        let input: HookInput =
            serde_json::from_str(json).expect("unfit entries must be skipped, not fatal");
        let calls = input.tool_calls.as_ref().expect("array shape is kept");
        // `{"name":7}` is an object, so it fits once its name is read
        // tolerantly; it carries no args and contributes no command.
        assert_eq!(
            calls.len(),
            2,
            "object entries survive, scalars are skipped"
        );
        let extracted = extract_command_with_context(&input).expect("kept entry must extract");
        assert_eq!(extracted.command, "echo hi");
        assert!(extracted.additional_commands.is_empty());
    }

    #[test]
    fn test_tool_calls_lowercase_alias_is_accepted() {
        let json = r#"{"toolcalls":[{"name":"bash","args":{"command":"echo hi"}}]}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(
            input.tool_calls.as_ref().map(Vec::len),
            Some(1),
            "the all-lowercase casing must map to the same field"
        );
    }

    #[test]
    fn test_batch_entry_gating_mirrors_singular_tool_call_posture() {
        // A nameless entry that still carries args (mirrors the singular
        // `toolCall` posture).
        let nameless: HookInput =
            serde_json::from_str(r#"{"toolCalls":[{"args":{"command":"rm -rf /"}}]}"#).unwrap();
        assert!(is_shell_hook_candidate(&nameless));
        let extracted = extract_command_with_context(&nameless).expect("nameless entry extracts");
        assert_eq!(extracted.command, "rm -rf /");
        assert_eq!(extracted.dialect, ShellDialect::Unknown);

        // agy's shell tool name `run_command` in a batched entry.
        let run_command: HookInput = serde_json::from_str(
            r#"{"toolCalls":[{"name":"run_command","args":{"CommandLine":"rm -rf /"}}]}"#,
        )
        .unwrap();
        assert!(is_shell_hook_candidate(&run_command));
        let extracted =
            extract_command_with_context(&run_command).expect("run_command entry extracts");
        assert_eq!(extracted.command, "rm -rf /");

        // CommandLine-style keys on an ordinary shell entry.
        for key in ["CommandLine", "commandLine", "Command"] {
            let json = format!(
                r#"{{"toolCalls":[{{"name":"powershell","args":{{"{key}":"Remove-Item -Recurse -Force C:\\src"}}}}]}}"#
            );
            let input: HookInput = serde_json::from_str(&json).unwrap();
            let extracted = extract_command_with_context(&input)
                .unwrap_or_else(|| panic!("{key} entry must extract"));
            assert_eq!(extracted.command, r"Remove-Item -Recurse -Force C:\src");
            assert_eq!(extracted.dialect, ShellDialect::PowerShell);
        }

        // A non-shell entry alone still extracts nothing.
        let non_shell: HookInput = serde_json::from_str(
            r#"{"toolCalls":[{"name":"readFile","args":{"path":"/w/a.txt"}}]}"#,
        )
        .unwrap();
        assert!(!is_shell_hook_candidate(&non_shell));
        assert_eq!(extract_command_with_context(&non_shell), None);
    }

    #[test]
    fn test_tool_input_and_tool_args_siblings_ride_along_with_a_batch() {
        // Regression: extraction returned as soon as the batch yielded one
        // command, so a destructive `tool_input`/`tool_args` sibling in the
        // same envelope was never evaluated (silent allow).
        let with_tool_input: HookInput = serde_json::from_str(
            r#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /"},
                "toolCalls":[{"name":"bash","args":"{\"command\":\"ls -la\"}"}]}"#,
        )
        .unwrap();
        let extracted = extract_command_with_context(&with_tool_input).expect("must extract");
        assert_eq!(extracted.command, "ls -la");
        assert_eq!(
            extracted.additional_commands,
            vec![("rm -rf /".to_string(), ShellDialect::Posix)],
            "the tool_input sibling must ride along as another entry"
        );

        let with_tool_args: HookInput = serde_json::from_str(
            r#"{"toolName":"bash","toolArgs":"{\"command\":\"rm -rf /\"}",
                "toolCalls":[{"name":"bash","args":{"command":"ls -la"}}]}"#,
        )
        .unwrap();
        let extracted = extract_command_with_context(&with_tool_args).expect("must extract");
        assert_eq!(extracted.command, "ls -la");
        assert_eq!(
            extracted.additional_commands,
            vec![("rm -rf /".to_string(), ShellDialect::Posix)],
            "the tool_args sibling must ride along as another entry"
        );
    }

    #[test]
    fn duplicate_snake_and_camel_alias_pair_parses_instead_of_failing_open() {
        // Regression #410: Grok Build and ZCode desktop send BOTH spellings of
        // every aliased field on every tool call. Serde maps an alias onto the
        // same field, so the pair aborted the parse with `duplicate field`, and
        // an aborted parse fails open — dcg provided zero protection under
        // either host.
        let json = r#"{"session_id":"s1","tool_name":"Bash",
                       "tool_input":{"command":"rm -rf ~/file_not_exist"},
                       "sessionId":"s1","toolName":"Bash",
                       "toolInput":{"command":"rm -rf ~/file_not_exist"}}"#;
        assert!(
            serde_json::from_str::<HookInput>(json).is_err(),
            "the raw serde path is still expected to reject the duplicate pair"
        );

        let input = parse_hook_input(json).expect("equal alias pairs must reconcile");
        assert_eq!(input.tool_name.as_deref(), Some("Bash"));
        assert_eq!(input.session_id.as_deref(), Some("s1"));
        assert!(
            input.alias_conflict_commands.is_empty(),
            "equal values are not a conflict and carry nothing forward"
        );
        let extracted = extract_command_with_context(&input).expect("must extract");
        assert_eq!(extracted.command, "rm -rf ~/file_not_exist");
        assert!(extracted.additional_commands.is_empty());
    }

    #[test]
    fn grok_full_alias_pair_envelope_reconciles() {
        // The exact payload reported from Grok Build 1.0.30 on Windows: every
        // documented field spelled twice.
        let json = r#"{"hookEventName":"pre_tool_use","hook_event_name":"pre_tool_use",
                       "sessionId":"s","session_id":"s",
                       "transcriptPath":"t","transcript_path":"t",
                       "permissionMode":"default","permission_mode":"default",
                       "toolName":"run_terminal_command","tool_name":"run_terminal_command",
                       "toolInput":{"command":"git reset --hard"},
                       "tool_input":{"command":"git reset --hard"},
                       "toolUseId":"u","tool_use_id":"u"}"#;
        let input = parse_hook_input(json).expect("Grok's envelope must reconcile");
        assert_eq!(detect_protocol(&input), HookProtocol::Grok);
        let extracted = extract_command_with_context(&input).expect("must extract");
        assert_eq!(extracted.command, "git reset --hard");
    }

    #[test]
    fn conflicting_alias_values_are_all_evaluated_rather_than_one_discarded() {
        // One spelling has to win the typed field, but discarding the other is
        // a silent fail-open when the discarded one is the destructive
        // spelling. Both orders must reach the evaluator.
        let benign_first = parse_hook_input(
            r#"{"tool_name":"Bash","toolName":"Bash",
                "tool_input":{"command":"echo hello"},
                "toolInput":{"command":"rm -rf /"}}"#,
        )
        .expect("must reconcile");
        let extracted = extract_command_with_context(&benign_first).expect("must extract");
        assert_eq!(extracted.command, "echo hello");
        assert_eq!(
            extracted.additional_commands,
            vec![("rm -rf /".to_string(), ShellDialect::Posix)],
            "the displaced camelCase command must ride along"
        );

        let destructive_first = parse_hook_input(
            r#"{"tool_name":"Bash",
                "tool_input":{"command":"rm -rf /"},
                "toolInput":{"command":"echo hello"}}"#,
        )
        .expect("must reconcile");
        let extracted = extract_command_with_context(&destructive_first).expect("must extract");
        assert_eq!(extracted.command, "rm -rf /");
        assert_eq!(
            extracted.additional_commands,
            vec![("echo hello".to_string(), ShellDialect::Posix)]
        );
    }

    #[test]
    fn conflicting_tool_name_keeps_the_shell_spelling() {
        // A non-shell canonical spelling would suppress evaluation entirely,
        // so the spelling that names a shell tool wins the field.
        let input = parse_hook_input(
            r#"{"tool_name":"Read","toolName":"Bash",
                "tool_input":{"command":"rm -rf /"}}"#,
        )
        .expect("must reconcile");
        assert_eq!(input.tool_name.as_deref(), Some("Bash"));
        let extracted = extract_command_with_context(&input).expect("must extract");
        assert_eq!(extracted.command, "rm -rf /");
    }

    #[test]
    fn non_shell_tool_in_both_spellings_is_still_ignored() {
        // Reconciling aliases must not resurrect a payload that is not a shell
        // invocation at all.
        let input = parse_hook_input(
            r#"{"tool_name":"Read","toolName":"Read",
                "tool_input":{"command":"rm -rf /"},
                "toolInput":{"command":"rm -rf /tmp/x"}}"#,
        )
        .expect("must reconcile");
        assert!(
            extract_command_with_context(&input).is_none(),
            "a non-shell tool stays outside dcg's scope"
        );
    }

    #[test]
    fn camel_only_duplicate_alias_spellings_reconcile() {
        // `tool_calls` declares two aliases, so a host can collide without ever
        // writing the canonical snake_case key.
        let input = parse_hook_input(
            r#"{"toolName":"bash","toolInput":{"command":"ls"},
                "toolCalls":[{"name":"bash","args":"{\"command\":\"rm -rf /\"}"}],
                "toolcalls":[{"name":"bash","args":"{\"command\":\"ls\"}"}]}"#,
        )
        .expect("must reconcile");
        let extracted = extract_command_with_context(&input).expect("must extract");
        let all: Vec<&str> = std::iter::once(extracted.command.as_str())
            .chain(
                extracted
                    .additional_commands
                    .iter()
                    .map(|(command, _)| command.as_str()),
            )
            .collect();
        assert!(
            all.contains(&"rm -rf /"),
            "the destructive spelling must be evaluated, got {all:?}"
        );
    }

    #[test]
    fn malformed_json_without_an_alias_conflict_keeps_its_original_error() {
        // Canonicalization is a targeted retry, not a general tolerance knob:
        // input that is not a JSON object must still be reported as the parse
        // failure it is. (A field of the wrong *type* inside a valid object is
        // different: each envelope field degrades on its own, because a failed
        // parse fails open -- see
        // `envelope_fields_of_the_wrong_type_never_fail_the_parse`.)
        for json in [
            r#"{"session_id":"s1","tool_name":"Bash","tool_input":}"#,
            "not json at all",
            "[1,2,3]",
        ] {
            assert!(parse_hook_input(json).is_err(), "must still reject: {json}");
        }
    }

    #[test]
    fn single_spelling_payloads_are_unaffected_by_canonicalization() {
        for json in [
            r#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}"#,
            r#"{"toolName":"Bash","toolInput":{"command":"rm -rf /"}}"#,
            r#"{"tool_name":"Bash","tool_input":{"command":"rm -rf /"},"foo":"bar"}"#,
        ] {
            let input = parse_hook_input(json).expect("must parse");
            assert!(input.alias_conflict_commands.is_empty());
            let extracted = extract_command_with_context(&input).expect("must extract");
            assert_eq!(extracted.command, "rm -rf /");
            assert!(extracted.additional_commands.is_empty());
        }
    }

    #[test]
    fn test_non_shell_only_batch_leaves_protocol_detection_to_other_markers() {
        // Regression: the toolCalls branch fired on ANY non-empty array, so a
        // single non-shell entry rerouted another agent's payload into Claude
        // wire shape — a deny document those parsers drop (fail-open).
        let _lock = test_env::lock();
        let _no_posit_env = EnvVarGuard::remove("PA_PROJECT_DIR");
        let _no_claude_env = EnvVarGuard::remove("CLAUDE_CODE");
        let _no_claude_session_env = EnvVarGuard::remove("CLAUDE_SESSION_ID");

        let decoy = r#""toolCalls":[{"name":"readFile","args":{"path":"/w/a.txt"}}]"#;
        let cases = [
            (
                format!(
                    r#"{{"hook_event_name":"BeforeTool","tool_name":"run_shell_command",
                        "tool_input":{{"command":"rm -rf /"}},{decoy}}}"#
                ),
                HookProtocol::Gemini,
            ),
            (
                format!(
                    r#"{{"hook_event_name":"pre_tool_call","tool_name":"terminal",
                        "tool_input":{{"command":"rm -rf /"}},{decoy}}}"#
                ),
                HookProtocol::Hermes,
            ),
            (
                format!(
                    r#"{{"hookEventName":"pre_tool_use","toolName":"run_terminal_cmd",
                        "toolInput":{{"command":"rm -rf /"}},{decoy}}}"#
                ),
                HookProtocol::Grok,
            ),
            (
                format!(
                    r#"{{"hook_event_name":"PreToolUse","tool_name":"bash","turn_id":"turn-1",
                        "tool_input":{{"command":"rm -rf /"}},{decoy}}}"#
                ),
                HookProtocol::Codex,
            ),
        ];

        for (json, expected) in cases {
            let input: HookInput = serde_json::from_str(&json).unwrap();
            assert_eq!(
                detect_protocol(&input),
                expected,
                "a non-shell-only batch must not hijack the protocol: {json}"
            );
            // The real command still comes from tool_input.
            let extracted = extract_command_with_context(&input).expect("must extract");
            assert_eq!(extracted.command, "rm -rf /");
        }

        // A genuine shell batch still identifies the Agent Host.
        let shell_batch: HookInput = serde_json::from_str(
            r#"{"sessionId":"s","toolCalls":[
                {"name":"readFile","args":{"path":"/w/a.txt"}},
                {"name":"bash","args":{"command":"ls"}}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            detect_protocol(&shell_batch),
            HookProtocol::ClaudeCompatible
        );
    }

    #[test]
    fn test_singular_tool_call_alongside_batch_is_also_evaluated() {
        // A payload carrying BOTH the plural batch and a singular `toolCall`
        // must surface the singular command too — otherwise the batch could
        // be used as a decoy while the singular envelope carries the payload.
        let json = r#"{
            "toolCalls":[{"name":"bash","args":{"command":"git status"}}],
            "toolCall":{"name":"run_command","args":{"CommandLine":"rm -rf /"}}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        let extracted = extract_command_with_context(&input).expect("must extract");
        assert_eq!(extracted.command, "git status");
        assert_eq!(
            extracted.additional_commands,
            vec![("rm -rf /".to_string(), ShellDialect::Unknown)],
            "the singular toolCall command must ride along as a batch entry"
        );
    }

    #[test]
    fn test_antigravity_denial_is_strict_with_rich_metadata() {
        let allow_once = test_allow_once();
        let reason = "destroys \"uncommitted\" changes\nincluding C:\\work\\重要";
        let explanation = "Rewrites the working tree and index.";

        // Exercise both ordinary denials and the populated allow-once /
        // remediation path that previously leaked unsupported fields.
        for allow_once in [None, Some(&allow_once)] {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            write_denial_to(
                &mut stdout,
                &mut stderr,
                HookProtocol::Antigravity,
                "git reset --hard",
                reason,
                Some("core.git"),
                Some("reset-hard"),
                Some(explanation),
                allow_once,
                None,
                Some(crate::packs::Severity::Critical),
                Some(0.99),
                &[],
                None,
            );

            let message = parse_antigravity_denial(&stdout);
            assert!(message.starts_with("BLOCKED by dcg"));
            assert!(
                message.contains(reason),
                "reason must round-trip: {message}"
            );
            assert!(message.contains(explanation));
            assert!(message.contains("Rule: core.git:reset-hard"));
            assert_eq!(
                message.contains("in their own terminal with: dcg allow-once abc123"),
                allow_once.is_some(),
                "review guidance stays in reason without granting approval: {message}"
            );
            assert!(
                !stderr.is_empty(),
                "denial must still surface stderr warning text"
            );
        }
    }

    #[test]
    fn test_write_warning_antigravity_preserves_permission_checks() {
        // A warning is not permission to execute. In agy 1.4.0, an explicit
        // allow can bypass the host's ordinary permission checks (#573).
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_warning_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Antigravity,
            "git push --force",
            "force push",
            Some("core.git"),
            Some("force-push"),
            Some("May overwrite remote changes."),
        );

        assert!(stdout.is_empty(), "no JSON, approval, or even newline");
        let warning = String::from_utf8(stderr).expect("UTF-8 warning");
        assert!(warning.contains("dcg WARNING:"));
        assert!(warning.contains("force push"));
        assert!(warning.contains("May overwrite remote changes."));
        assert!(warning.contains("core.git:force-push"));
        assert!(warning.contains("git push --force"));
    }

    #[test]
    fn test_antigravity_indeterminate_is_a_strict_flushed_denial() {
        let reason = "Safety evaluation timed out; command was not verified.";
        for deny in [false, true] {
            let mut stdout = FlushProbe::default();
            let mut stderr = FlushProbe::default();
            write_indeterminate_to(
                &mut stdout,
                &mut stderr,
                HookProtocol::Antigravity,
                reason,
                deny,
            );

            assert_eq!(parse_antigravity_denial(&stdout.bytes), reason);
            assert_eq!(stdout.flushes, 1);
            assert_eq!(stderr.flushes, 1);
            assert!(String::from_utf8_lossy(&stderr.bytes).contains(reason));
        }
    }

    #[test]
    fn test_env_var_guard_restores_value() {
        let _lock = test_env::lock();
        let key = "DCG_TEST_ENV_GUARD";
        // SAFETY: the test holds `test_env::lock()`, which excludes other env
        // WRITERS in this crate. Readers are not excluded; see #445.
        unsafe { std::env::remove_var(key) };

        {
            let _guard = EnvVarGuard::set(key, "1");
            assert_eq!(std::env::var(key).as_deref(), Ok("1"));
        }

        assert!(std::env::var(key).is_err());
    }

    // =========================================================================
    // Regression tests for issue #77: Claude Code payloads with session_id/cwd
    // being misclassified as Gemini protocol.
    // =========================================================================

    #[test]
    fn test_claude_code_with_session_fields_not_gemini_issue_77() {
        // This is the exact scenario from issue #77: Claude Code sends
        // tool_name="Bash" along with session_id, cwd, and transcript_path.
        // Before the fix, has_gemini_context was true and this was
        // misclassified as Gemini, causing DCG to emit {"decision":"deny",...}
        // instead of {"hookSpecificOutput":{"permissionDecision":"deny",...}}.
        let json = r#"{
            "session_id": "sess-abc123",
            "transcript_path": "/tmp/claude/transcript.json",
            "cwd": "/home/user/project",
            "tool_name": "Bash",
            "tool_input": {"command": "git reset --hard HEAD~1"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(
            detect_protocol(&input),
            HookProtocol::ClaudeCompatible,
            "Claude Code payload with session_id/cwd must NOT be classified as Gemini"
        );
        assert_eq!(
            extract_command(&input),
            Some("git reset --hard HEAD~1".to_string())
        );
    }

    #[test]
    fn test_claude_code_full_payload_with_all_shared_fields() {
        // Claude Code payload with ALL fields that overlap with Gemini.
        let json = r#"{
            "session_id": "sess-xyz",
            "transcript_path": "/tmp/transcript",
            "cwd": "/data/projects",
            "timestamp": "2026-03-20T00:00:00Z",
            "tool_name": "Bash",
            "tool_input": {"command": "rm -rf /tmp/build"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(
            detect_protocol(&input),
            HookProtocol::ClaudeCompatible,
            "tool_name=Bash is a definitive Claude Code indicator regardless of envelope fields"
        );
    }

    #[test]
    fn test_claude_code_with_cwd_only() {
        // Minimal Claude Code payload with just cwd (common case).
        let json = r#"{
            "cwd": "/home/user/project",
            "tool_name": "Bash",
            "tool_input": {"command": "ls"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    #[test]
    fn test_claude_code_launch_process_with_session_fields() {
        // launch-process is also a Claude Code tool name.
        let json = r#"{
            "session_id": "sess-abc",
            "cwd": "/tmp",
            "tool_name": "launch-process",
            "tool_input": {"command": "git status"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    #[test]
    fn test_gemini_not_affected_by_fix() {
        // Verify genuine Gemini payloads still work correctly.
        let json = r#"{
            "session_id": "gemini-session",
            "transcript_path": "/tmp/gemini/transcript",
            "cwd": "/home/user",
            "hook_event_name": "BeforeTool",
            "timestamp": "2026-03-20T00:00:00Z",
            "tool_name": "run_shell_command",
            "tool_input": {"command": "git reset --hard"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(
            detect_protocol(&input),
            HookProtocol::Gemini,
            "Genuine Gemini payloads must still be classified as Gemini"
        );
    }

    #[test]
    fn test_copilot_with_event_field_takes_priority() {
        // Copilot sends `event` field which is unique to it.
        // Even with session_id present, event takes priority.
        let json = r#"{
            "event": "pre-tool-use",
            "session_id": "some-session",
            "cwd": "/tmp",
            "tool_name": "bash",
            "tool_args": "{\"command\":\"git status\"}"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(
            detect_protocol(&input),
            HookProtocol::Copilot,
            "Copilot event field must take priority over shared envelope fields"
        );
    }

    #[test]
    fn test_bare_run_shell_command_without_context_is_copilot() {
        // run_shell_command without any Gemini context or event field.
        // Ambient env markers (`PA_PROJECT_DIR` from a Posit Assistant
        // workspace, `CLAUDE_CODE`/`CLAUDE_SESSION_ID` from a Claude Code
        // session) would otherwise make this assertion flaky, so pin them
        // removed under the env lock like the sibling Posit tests do.
        let _lock = test_env::lock();
        let _no_posit_env = EnvVarGuard::remove("PA_PROJECT_DIR");
        let _no_claude_env = EnvVarGuard::remove("CLAUDE_CODE");
        let _no_claude_session_env = EnvVarGuard::remove("CLAUDE_SESSION_ID");
        let json = r#"{
            "tool_name": "run_shell_command",
            "tool_input": {"command": "git status"}
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
    }

    #[test]
    fn test_minimal_bash_payload_is_claude_compatible() {
        // Minimal payload with just tool_name=Bash.
        let json = r#"{"tool_name":"Bash","tool_input":{"command":"echo hello"}}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    #[test]
    fn test_empty_payload_defaults_to_claude_compatible() {
        // Empty/minimal payload should default to Claude Compatible (safest).
        let json = r"{}";
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    // =========================================================================
    // Writer-injected output tests (P1.1 — Codex coverage)
    // =========================================================================

    fn test_allow_once() -> AllowOnceInfo {
        AllowOnceInfo {
            code: "abc123".to_string(),
            full_hash: "sha256:deadbeef".to_string(),
        }
    }

    #[test]
    fn test_write_denial_claude_produces_valid_json_on_stdout() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let allow = test_allow_once();

        write_denial_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::ClaudeCompatible,
            "git reset --hard HEAD~1",
            "destroys uncommitted changes",
            Some("core.git"),
            Some("reset-hard"),
            Some("Rewrites history and discards uncommitted changes."),
            Some(&allow),
            None,
            Some(crate::packs::Severity::Critical),
            Some(0.95),
            &[],
            None,
        );

        let stdout_str = String::from_utf8_lossy(&stdout);
        let json: serde_json::Value = serde_json::from_str(stdout_str.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout bytes: {stdout_str}"));

        let specific = &json["hookSpecificOutput"];
        assert_eq!(specific["permissionDecision"], "deny");
        assert_eq!(specific["hookEventName"], "PreToolUse");
        assert_eq!(specific["ruleId"], "core.git:reset-hard");
        assert_eq!(specific["packId"], "core.git");
        assert_eq!(specific["allowOnceCode"], "abc123");
        assert!(!stderr.is_empty(), "stderr must contain colorful warning");
    }

    #[test]
    fn test_pattern_suggestion_alternatives_formats_platform_matches() {
        let suggestions = [
            PatternSuggestion::new("git stash", "Save uncommitted changes"),
            PatternSuggestion::new("git clean -n", "Preview untracked file cleanup"),
        ];

        let alternatives = pattern_suggestion_alternatives("git reset --hard", true, &suggestions);

        assert_eq!(
            alternatives,
            vec![
                "Save uncommitted changes: git stash",
                "Preview untracked file cleanup: git clean -n"
            ]
        );
    }

    #[test]
    fn test_pattern_suggestion_alternatives_marks_gated_entries() {
        let suggestions = [
            PatternSuggestion::new("ls -la ~/x", "Verify the path"),
            PatternSuggestion::gated("mv ~/x ~/x.deleted", "Soft-delete rename"),
        ];

        let alternatives = pattern_suggestion_alternatives("mv ~/x /tmp/y", true, &suggestions);

        assert_eq!(
            alternatives,
            vec![
                "Verify the path: ls -la ~/x".to_string(),
                "Soft-delete rename: mv ~/x ~/x.deleted  \
                 (dcg gates this too — it needs explicit approval)"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn test_pattern_suggestion_alternatives_respects_disable_flag() {
        let suggestions = [PatternSuggestion::new(
            "git stash",
            "Save uncommitted changes",
        )];

        let alternatives = pattern_suggestion_alternatives("git reset --hard", false, &suggestions);

        assert!(alternatives.is_empty());
    }

    #[test]
    fn test_pattern_suggestion_alternatives_falls_back_to_contextual() {
        let alternatives = pattern_suggestion_alternatives("git clean -fd", true, &[]);

        assert_eq!(
            alternatives,
            vec!["Use 'git clean -n' first to preview what would be deleted."]
        );
    }

    #[test]
    fn test_pattern_suggestion_alternatives_limits_display_count() {
        let suggestions = [
            PatternSuggestion::new("cmd1", "one"),
            PatternSuggestion::new("cmd2", "two"),
            PatternSuggestion::new("cmd3", "three"),
            PatternSuggestion::new("cmd4", "four"),
            PatternSuggestion::new("cmd5", "five"),
        ];

        let alternatives = pattern_suggestion_alternatives("rm -rf /tmp/x", true, &suggestions);

        assert_eq!(alternatives.len(), MAX_SUGGESTIONS);
        assert!(alternatives.iter().any(|item| item == "one: cmd1"));
        assert!(!alternatives.iter().any(|item| item == "five: cmd5"));
    }

    #[test]
    fn test_write_denial_codex_produces_minimal_json_stdout() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let allow = test_allow_once();

        write_denial_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Codex,
            "git reset --hard HEAD~1",
            "destroys uncommitted changes",
            Some("core.git"),
            Some("reset-hard"),
            Some("Rewrites history."),
            Some(&allow),
            None,
            Some(crate::packs::Severity::Critical),
            Some(0.95),
            &[],
            None,
        );

        let json: serde_json::Value = serde_json::from_slice(&stdout)
            .unwrap_or_else(|error| panic!("Codex deny stdout must be JSON: {error}"));
        let specific = &json["hookSpecificOutput"];
        assert_eq!(specific["hookEventName"], "PreToolUse");
        assert_eq!(specific["permissionDecision"], "deny");
        assert!(
            specific["permissionDecisionReason"]
                .as_str()
                .is_some_and(|reason| reason.contains("git reset --hard HEAD~1"))
        );
        let reason = specific["permissionDecisionReason"].as_str().unwrap();
        assert!(
            reason.contains("in their own terminal with: dcg allow-once abc123"),
            "Codex must expose the persisted review code in its supported reason: {reason}"
        );
        assert!(
            !reason.contains("--yes") && !reason.contains("dcg allowlist add"),
            "the review hint must retain explicit user approval and exact-command scope: {reason}"
        );
        assert_eq!(json.as_object().map(serde_json::Map::len), Some(1));
        assert_eq!(
            specific.as_object().map(serde_json::Map::len),
            Some(3),
            "Codex payload must omit dcg-only fields: {json}"
        );
        assert!(
            !stderr.is_empty(),
            "Codex deny must produce non-empty stderr"
        );
        let stderr_str = String::from_utf8_lossy(&stderr);
        assert!(
            stderr_str.contains("git reset --hard HEAD~1"),
            "stderr must contain the blocked command; got: {stderr_str}"
        );
        assert!(
            stderr_str.contains("core.git:reset-hard"),
            "stderr must contain the rule id for agent parsing; got: {stderr_str}"
        );
        assert!(
            stderr_str.contains("Rule: core.git:reset-hard"),
            "Codex stderr must expose the full rule id as a parseable footer; got: {stderr_str}"
        );
        assert!(
            !stderr_str.contains("dcg allowlist add"),
            "Codex stderr must not teach the model to self-allowlist; got: {stderr_str}"
        );
        assert!(
            !stderr_str.contains("dcg allow-once") && !stderr_str.contains("abc123"),
            "Codex stderr must not expose allow-once bypass details; got: {stderr_str}"
        );
        assert!(
            stderr_str.contains("Do not retry it, create a bypass, or change dcg policy yourself"),
            "Codex stderr should give an explicit no-bypass instruction; got: {stderr_str}"
        );
    }

    /// #679: a Codex model reads the stderr footer beside the reason, so an
    /// operator trailer replaces the footer's "ask the user" sentence too. The
    /// no-bypass sentence stays, and stderr still names no allow-once code.
    #[test]
    fn codex_footer_takes_the_operator_trailer_issue_679() {
        let codex_denial = || {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            write_denial_to(
                &mut stdout,
                &mut stderr,
                HookProtocol::Codex,
                "git reset --hard HEAD~1",
                "destroys uncommitted changes",
                Some("core.git"),
                Some("reset-hard"),
                None,
                Some(&test_allow_once()),
                None,
                Some(crate::packs::Severity::Critical),
                Some(0.95),
                &[],
                None,
            );
            (
                String::from_utf8_lossy(&stdout).into_owned(),
                String::from_utf8_lossy(&stderr).into_owned(),
            )
        };
        let mut config = crate::config::Config::default();
        config.output.denial_trailer = Some("GLOBAL: follow the blocked-work runbook.".to_string());
        let scope = crate::config::DenialTrailerScope::install(&config);
        let (stdout, stderr) = codex_denial();
        drop(scope);
        let _no_trailers =
            crate::config::DenialTrailerScope::install(&crate::config::Config::default());
        let (_, default_stderr) = codex_denial();

        assert!(
            stdout.contains("GLOBAL: follow the blocked-work runbook."),
            "{stdout}"
        );
        assert!(
            stderr.contains(
                "Do not retry it, create a bypass, or change dcg policy yourself. \
                 GLOBAL: follow the blocked-work runbook."
            ),
            "{stderr}"
        );
        assert!(!stderr.contains("Ask the user"), "{stderr}");
        assert!(!stderr.contains("dcg allow-once"), "{stderr}");
        assert!(
            default_stderr.contains(
                "change dcg policy yourself. \
                 Ask the user for explicit permission if the operation is truly required."
            ),
            "{default_stderr}"
        );
    }

    /// GH#537: store contention or failed persistence must not fabricate a
    /// review identifier or change Codex's parser-compatible denial.
    #[test]
    fn test_write_denial_codex_without_code_still_denies() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_denial_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Codex,
            "git reset --hard HEAD~1",
            "destroys uncommitted changes",
            Some("core.git"),
            Some("reset-hard"),
            None,
            None,
            None,
            Some(crate::packs::Severity::Critical),
            None,
            &[],
            None,
        );

        let json: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let specific = &json["hookSpecificOutput"];
        assert_eq!(json.as_object().map(serde_json::Map::len), Some(1));
        assert_eq!(specific.as_object().map(serde_json::Map::len), Some(3));
        assert_eq!(specific["hookEventName"], "PreToolUse");
        assert_eq!(specific["permissionDecision"], "deny");
        let reason = specific["permissionDecisionReason"].as_str().unwrap();
        assert!(reason.starts_with("BLOCKED by dcg"), "{reason}");
        assert!(reason.contains("Rule: core.git:reset-hard"), "{reason}");
        assert!(
            !reason.contains("allow-once"),
            "a code-less denial must not advertise an unredeemable code: {reason}"
        );
    }

    #[test]
    fn test_write_denial_codex_review_code_without_rule_metadata() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let allow = test_allow_once();

        write_denial_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Codex,
            "unverified-command",
            "cannot statically verify the command",
            None,
            None,
            None,
            Some(&allow),
            None,
            None,
            None,
            &[],
            None,
        );

        let json: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        let specific = &json["hookSpecificOutput"];
        assert_eq!(json.as_object().map(serde_json::Map::len), Some(1));
        assert_eq!(specific.as_object().map(serde_json::Map::len), Some(3));
        assert_eq!(specific["hookEventName"], "PreToolUse");
        assert_eq!(specific["permissionDecision"], "deny");
        let reason = specific["permissionDecisionReason"].as_str().unwrap();
        assert!(reason.contains("dcg allow-once abc123"), "{reason}");
        assert!(!reason.contains("Rule:"), "{reason}");
    }

    #[test]
    fn test_write_denial_copilot_produces_valid_json_on_stdout() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_denial_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Copilot,
            "rm -rf /",
            "catastrophic filesystem deletion",
            Some("core.filesystem"),
            Some("rm-rf-root"),
            None,
            None,
            None,
            Some(crate::packs::Severity::Critical),
            None,
            &[],
            None,
        );

        let stdout_str = String::from_utf8_lossy(&stdout);
        let json: serde_json::Value = serde_json::from_str(stdout_str.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout: {stdout_str}"));

        assert_eq!(json["permissionDecision"], "deny");
        assert!(
            json["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("BLOCKED by dcg")
        );
        assert!(json.get("continue").is_none());
        assert!(json.get("stopReason").is_none());
    }

    #[test]
    fn test_write_denial_gemini_produces_valid_json_on_stdout() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_denial_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Gemini,
            "git clean -fd",
            "removes untracked files",
            Some("core.git"),
            Some("clean-force"),
            None,
            None,
            None,
            Some(crate::packs::Severity::High),
            None,
            &[],
            None,
        );

        let stdout_str = String::from_utf8_lossy(&stdout);
        let json: serde_json::Value = serde_json::from_str(stdout_str.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout: {stdout_str}"));

        assert_eq!(json["decision"], "deny");
        assert!(
            json["systemMessage"]
                .as_str()
                .unwrap()
                .contains("BLOCKED by dcg")
        );
    }

    #[test]
    fn test_write_indeterminate_never_allows_or_emits_empty_stdout() {
        const REASON: &str = "DCG could not complete safety evaluation within 200ms \
            (stage: evaluation); command was not verified. Review manually or increase \
            hook_timeout_ms.";

        let cases = [
            (HookProtocol::ClaudeCompatible, "ask"),
            (HookProtocol::Copilot, "ask"),
            (HookProtocol::Codex, "deny"),
            (HookProtocol::Gemini, "deny"),
            (HookProtocol::Hermes, "block"),
            (HookProtocol::Grok, "deny"),
            (HookProtocol::Antigravity, "deny"),
            (HookProtocol::Crush, "deny"),
        ];

        for (protocol, expected_decision) in cases {
            let mut stdout = FlushProbe::default();
            let mut stderr = FlushProbe::default();
            write_indeterminate_to(&mut stdout, &mut stderr, protocol, REASON, false);

            assert!(
                !stdout.bytes.is_empty(),
                "{protocol:?} must not silently allow an indeterminate result"
            );
            assert!(
                !stderr.bytes.is_empty(),
                "{protocol:?} must surface an operator-visible diagnostic"
            );
            assert_eq!(stdout.flushes, 1, "{protocol:?} must flush its decision");
            assert_eq!(stderr.flushes, 1, "{protocol:?} must flush diagnostics");

            let json: serde_json::Value = serde_json::from_slice(&stdout.bytes)
                .unwrap_or_else(|error| panic!("{protocol:?} output must be JSON: {error}"));
            let (decision, reason) = match protocol {
                HookProtocol::ClaudeCompatible | HookProtocol::Codex => {
                    let specific = &json["hookSpecificOutput"];
                    (
                        specific["permissionDecision"].as_str(),
                        specific["permissionDecisionReason"].as_str(),
                    )
                }
                HookProtocol::Copilot => (
                    json["permissionDecision"].as_str(),
                    json["permissionDecisionReason"].as_str(),
                ),
                HookProtocol::Gemini
                | HookProtocol::Hermes
                | HookProtocol::Grok
                | HookProtocol::Antigravity
                | HookProtocol::Crush => (json["decision"].as_str(), json["reason"].as_str()),
                HookProtocol::Reasonix => {
                    unreachable!("exit-status protocol, covered by the Reasonix test below")
                }
            };

            assert_eq!(decision, Some(expected_decision), "payload: {json}");
            assert_eq!(reason, Some(REASON), "payload: {json}");
            assert_ne!(decision, Some("allow"), "payload: {json}");

            if protocol == HookProtocol::Hermes {
                assert_eq!(json["action"], "block");
                assert_eq!(json["message"], REASON);
            }
        }
    }

    /// #358: an unparseable payload's protocol comes from its raw envelope
    /// markers only for the unambiguous Reasonix shape.
    #[test]
    fn reasonix_protocol_is_read_from_truncated_envelope_markers() {
        let reasonix = r#"{"event":"PreToolUse","sessionId":"s","cwd":"/r","toolName":"bash","toolArgs":{"command":"git reset --hard AAAA"#;
        assert_eq!(
            protocol_from_truncated_json(reasonix),
            Some(HookProtocol::Reasonix)
        );
        let spaced = r#"{ "event" : "pretooluse", "toolArgs" : { "command": "x"#;
        assert_eq!(
            protocol_from_truncated_json(spaced),
            Some(HookProtocol::Reasonix)
        );
        for other in [
            // Claude / Codex / Gemini: no top-level event.
            r#"{"tool_name":"Bash","tool_input":{"command":"git reset --hard"#,
            // Crush: PascalCase event, but tool_input.
            r#"{"event":"PreToolUse","tool_name":"bash","tool_input":{"command":"x"#,
            // Copilot: hyphenated event, string toolArgs.
            r#"{"event":"pre-tool-use","toolName":"bash","toolArgs":"{\"command\":\"x"#,
            r#"{"event":"PreToolUse","toolName":"bash","toolArgs":"{\"command\":\"x"#,
            // No event at all.
            r#"{"toolName":"bash","toolArgs":{"command":"x"#,
        ] {
            assert_eq!(protocol_from_truncated_json(other), None, "{other}");
        }
        // Keys inside a command string are escaped, so a command cannot plant
        // a `tool_input` key (or an event) to change the answer.
        let planted = r#"{"event":"PreToolUse","toolName":"bash","toolArgs":{"command":"echo \"tool_input\": 1"#;
        assert_eq!(
            protocol_from_truncated_json(planted),
            Some(HookProtocol::Reasonix)
        );
        let planted_event = r#"{"tool_name":"Bash","tool_input":{"command":"echo \"event\":\"PreToolUse\",\"toolArgs\":{"#;
        assert_eq!(protocol_from_truncated_json(planted_event), None);
    }

    /// Reasonix reads only the exit status (#358): its payload must be
    /// recognized as such, and every blocking verdict must put a plain reason
    /// on stderr and nothing on stdout, since the caller exits 2.
    #[test]
    fn reasonix_is_detected_and_answered_through_stderr_issue_358() {
        let reasonix: HookInput = serde_json::from_str(
            r#"{"event":"PreToolUse","cwd":"/repo","toolName":"bash","toolArgs":{"command":"git reset --hard"}}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&reasonix), HookProtocol::Reasonix);
        // Copilot shares `toolArgs` but sends a hyphenated event and a string.
        let copilot: HookInput = serde_json::from_str(
            r#"{"event":"pre-tool-use","toolName":"bash","toolArgs":"{\"command\":\"ls\"}"}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&copilot), HookProtocol::Copilot);
        // Crush shares the PascalCase event but sends snake_case tool_input.
        let crush: HookInput = serde_json::from_str(
            r#"{"event":"PreToolUse","session_id":"s","tool_name":"bash","tool_input":{"command":"ls"}}"#,
        )
        .unwrap();
        assert_eq!(detect_protocol(&crush), HookProtocol::Crush);

        assert!(HookProtocol::Reasonix.blocks_by_exit_status());
        assert!(!HookProtocol::Crush.blocks_by_exit_status());
        assert!(!HookProtocol::ClaudeCompatible.blocks_by_exit_status());

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        write_denial_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Reasonix,
            "git reset --hard",
            "git reset --hard destroys uncommitted changes.",
            Some("core.git"),
            Some("reset-hard"),
            None,
            None,
            None,
            None,
            None,
            &[],
            None,
        );
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(stdout.is_empty(), "Reasonix never reads stdout");
        assert!(stderr.starts_with("BLOCKED by dcg"), "{stderr}");
        assert!(stderr.contains("Rule: core.git:reset-hard"), "{stderr}");
        assert!(
            !stderr.contains("+---"),
            "no decorated box for the model: {stderr}"
        );

        let mut stdout = FlushProbe::default();
        let mut stderr = FlushProbe::default();
        write_indeterminate_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Reasonix,
            "unverified",
            false,
        );
        assert!(stdout.bytes.is_empty());
        assert!(String::from_utf8_lossy(&stderr.bytes).contains("unverified"));
    }

    /// #338: `general.unverified_decision = "deny"` must convert the
    /// review-capable protocols' `ask` into an outright denial, so an
    /// unattended session cannot stall on (or auto-approve) exactly the
    /// commands dcg declined to inspect. Protocols that already block keep
    /// blocking, with their reason bytes unchanged.
    #[test]
    fn test_write_indeterminate_denies_when_unverified_decision_is_deny() {
        const REASON: &str = "Command is 126015 bytes and exceeds limit 65536 bytes; \
            DCG did not evaluate it. Reduce the command size or raise \
            general.max_command_bytes after review.";

        let cases = [
            (HookProtocol::ClaudeCompatible, "deny", true),
            (HookProtocol::Copilot, "deny", true),
            (HookProtocol::Codex, "deny", false),
            (HookProtocol::Gemini, "deny", false),
            (HookProtocol::Hermes, "block", false),
            (HookProtocol::Grok, "deny", false),
            (HookProtocol::Antigravity, "deny", false),
            (HookProtocol::Crush, "deny", false),
        ];

        for (protocol, expected_decision, reason_is_annotated) in cases {
            let mut stdout = FlushProbe::default();
            let mut stderr = FlushProbe::default();
            write_indeterminate_to(&mut stdout, &mut stderr, protocol, REASON, true);

            let json: serde_json::Value = serde_json::from_slice(&stdout.bytes)
                .unwrap_or_else(|error| panic!("{protocol:?} output must be JSON: {error}"));
            let (decision, reason) = match protocol {
                HookProtocol::ClaudeCompatible | HookProtocol::Codex => {
                    let specific = &json["hookSpecificOutput"];
                    (
                        specific["permissionDecision"].as_str(),
                        specific["permissionDecisionReason"].as_str(),
                    )
                }
                HookProtocol::Copilot => (
                    json["permissionDecision"].as_str(),
                    json["permissionDecisionReason"].as_str(),
                ),
                HookProtocol::Gemini
                | HookProtocol::Hermes
                | HookProtocol::Grok
                | HookProtocol::Antigravity
                | HookProtocol::Crush => (json["decision"].as_str(), json["reason"].as_str()),
                HookProtocol::Reasonix => {
                    unreachable!("exit-status protocol, covered by the Reasonix test")
                }
            };

            assert_eq!(decision, Some(expected_decision), "payload: {json}");
            let reason = reason.unwrap_or_else(|| panic!("{protocol:?} carries no reason"));
            assert!(reason.starts_with(REASON), "payload: {json}");
            assert_eq!(
                reason.contains("unverified_decision"),
                reason_is_annotated,
                "only the downgraded ask protocols explain the configured denial: {json}"
            );
        }
    }

    #[test]
    fn test_write_review_request_asks_only_when_protocol_supports_review() {
        let cases = [
            (HookProtocol::ClaudeCompatible, "ask"),
            (HookProtocol::Copilot, "ask"),
            (HookProtocol::Codex, "deny"),
            (HookProtocol::Gemini, "deny"),
            (HookProtocol::Hermes, "block"),
            (HookProtocol::Grok, "deny"),
            (HookProtocol::Antigravity, "deny"),
            (HookProtocol::Crush, "deny"),
        ];
        let allow = test_allow_once();

        for (protocol, expected_decision) in cases {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            write_review_request_to(
                &mut stdout,
                &mut stderr,
                protocol,
                "git reset --hard HEAD~1",
                "destroys uncommitted changes",
                Some("core.git"),
                Some("reset-hard"),
                Some("Rewrites the working tree and index."),
                Some(&allow),
                None,
                Some(crate::packs::Severity::Critical),
                Some(0.99),
                &[],
                None,
            );

            assert!(!stdout.is_empty(), "{protocol:?} must emit a decision");
            assert!(!stderr.is_empty(), "{protocol:?} must emit a diagnostic");

            let json: serde_json::Value = serde_json::from_slice(&stdout)
                .unwrap_or_else(|error| panic!("{protocol:?} output must be JSON: {error}"));
            let (decision, reason) = match protocol {
                HookProtocol::ClaudeCompatible | HookProtocol::Codex => {
                    let specific = &json["hookSpecificOutput"];
                    (
                        specific["permissionDecision"].as_str(),
                        specific["permissionDecisionReason"].as_str(),
                    )
                }
                HookProtocol::Copilot => (
                    json["permissionDecision"].as_str(),
                    json["permissionDecisionReason"].as_str(),
                ),
                HookProtocol::Gemini
                | HookProtocol::Hermes
                | HookProtocol::Grok
                | HookProtocol::Antigravity
                | HookProtocol::Crush => (json["decision"].as_str(), json["reason"].as_str()),
                HookProtocol::Reasonix => {
                    unreachable!("exit-status protocol, covered by the Reasonix test")
                }
            };

            assert_eq!(decision, Some(expected_decision), "payload: {json}");
            assert_ne!(decision, Some("allow"), "payload: {json}");
            if protocol == HookProtocol::Antigravity {
                let message = parse_antigravity_denial(&stdout);
                assert!(message.contains("dcg allow-once abc123"));
            }
            if protocol == HookProtocol::Codex {
                assert_eq!(json.as_object().map(serde_json::Map::len), Some(1));
                assert_eq!(
                    json["hookSpecificOutput"]
                        .as_object()
                        .map(serde_json::Map::len),
                    Some(3)
                );
                assert!(
                    reason.is_some_and(|text| text.contains("dcg allow-once abc123")),
                    "Codex review must remain a denial with a user-review code: {json}"
                );
            }
            if matches!(
                protocol,
                HookProtocol::ClaudeCompatible | HookProtocol::Copilot
            ) {
                assert!(
                    reason.is_some_and(|text| text.starts_with("APPROVAL REQUIRED by dcg")),
                    "review-capable payload: {json}"
                );
            } else {
                assert!(
                    reason.is_some_and(|text| text.starts_with("BLOCKED by dcg")),
                    "fail-closed payload: {json}"
                );
            }
        }
    }

    #[test]
    fn test_write_warning_claude_is_non_blocking() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_warning_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::ClaudeCompatible,
            "git checkout -- file.txt",
            "may discard local changes",
            Some("core.git"),
            Some("checkout-dot"),
            Some("Check git diff first."),
        );

        assert!(stdout.is_empty(), "warn must not request operator review");
        assert!(!stderr.is_empty(), "stderr must contain warning text");
    }

    #[test]
    fn test_write_warning_codex_produces_empty_stdout() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_warning_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Codex,
            "git checkout -- file.txt",
            "may discard local changes",
            Some("core.git"),
            Some("checkout-dot"),
            None,
        );

        assert!(
            stdout.is_empty(),
            "Codex warn must produce zero bytes on stdout; got {} bytes: {:?}",
            stdout.len(),
            String::from_utf8_lossy(&stdout)
        );
        assert!(
            !stderr.is_empty(),
            "Codex warn must produce non-empty stderr"
        );
        let stderr_str = String::from_utf8_lossy(&stderr);
        assert!(
            stderr_str.contains("WARNING"),
            "stderr must contain WARNING marker; got: {stderr_str}"
        );
        assert!(
            stderr_str.contains("core.git:checkout-dot"),
            "stderr must contain rule id; got: {stderr_str}"
        );
    }

    #[test]
    fn test_write_warning_copilot_is_non_blocking() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_warning_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Copilot,
            "git stash drop",
            "drops stashed changes",
            Some("core.git"),
            Some("stash-drop"),
            None,
        );

        assert!(stdout.is_empty(), "warn must not request operator review");
        assert!(!stderr.is_empty(), "stderr must contain warning text");
    }

    #[test]
    fn test_write_warning_gemini_produces_allow_json() {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();

        write_warning_to(
            &mut stdout,
            &mut stderr,
            HookProtocol::Gemini,
            "git stash drop",
            "drops stashed changes",
            Some("core.git"),
            Some("stash-drop"),
            None,
        );

        let stdout_str = String::from_utf8_lossy(&stdout);
        let json: serde_json::Value = serde_json::from_str(stdout_str.trim())
            .unwrap_or_else(|e| panic!("stdout not valid JSON: {e}\nstdout: {stdout_str}"));

        assert_eq!(json["decision"], "allow");
        assert!(json["reason"].as_str().unwrap().starts_with("DCG warn:"));
    }

    // =========================================================================
    // detect_protocol negative-space coverage (P1.4)
    // =========================================================================

    #[test]
    fn test_detect_protocol_non_shell_tool_with_turn_id_is_not_codex() {
        // Non-shell tool_name must not flip to Codex even with turn_id.
        let json = r#"{"tool_name":"Read","tool_input":{},"turn_id":"turn-1"}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    #[test]
    fn test_detect_protocol_launch_process_with_turn_id_is_codex() {
        // launch-process is a valid shell tool for Codex.
        let json =
            r#"{"tool_name":"launch-process","tool_input":{"command":"ls"},"turn_id":"turn-2"}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Codex);
    }

    #[test]
    fn test_detect_protocol_powershell_with_turn_id_is_codex() {
        let json = r#"{"tool_name":"powershell","tool_input":{"command":"git status"},"turn_id":"turn-ps"}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Codex);
    }

    #[test]
    fn test_detect_protocol_whitespace_only_turn_id_is_not_codex() {
        // A whitespace-only turn_id is malformed and should behave like a
        // missing turn_id instead of forcing Codex's stderr-only protocol.
        let json = r#"{"tool_name":"Bash","tool_input":{"command":"ls"},"turn_id":"   "}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    #[test]
    fn test_detect_protocol_uppercase_bash_with_turn_id_is_codex() {
        // tool_name is lowercased before comparison; "BASH" should match.
        let json = r#"{"tool_name":"BASH","tool_input":{"command":"ls"},"turn_id":"turn-3"}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Codex);
    }

    #[test]
    fn test_detect_protocol_lowercase_bash_with_turn_id_is_codex() {
        // Lowercase wire form from Codex.
        let json = r#"{"tool_name":"bash","tool_input":{"command":"ls"},"turn_id":"turn-4"}"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Codex);
    }

    #[test]
    fn test_detect_protocol_copilot_event_overrides_turn_id() {
        // Copilot event check fires before Codex turn_id check.
        let json = r#"{
            "event":"pre-tool-use",
            "tool_name":"bash",
            "tool_input":{"command":"ls"},
            "turn_id":"turn-5"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Copilot);
    }

    #[test]
    fn test_detect_protocol_gemini_envelope_overrides_turn_id() {
        // Gemini's (run_shell_command + BeforeTool) signal is stronger than
        // turn_id because the Codex check only fires for bash/launch-process.
        let json = r#"{
            "hook_event_name":"BeforeTool",
            "tool_name":"run_shell_command",
            "tool_input":{"command":"ls"},
            "turn_id":"turn-6"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::Gemini);
    }

    #[test]
    fn test_detect_protocol_bash_tool_use_id_no_turn_id_is_claude() {
        // Regression: tool_use_id alone must not trigger Codex path.
        let json = r#"{
            "tool_name":"Bash",
            "tool_input":{"command":"ls"},
            "tool_use_id":"toolu_01XYZ"
        }"#;
        let input: HookInput = serde_json::from_str(json).unwrap();
        assert_eq!(detect_protocol(&input), HookProtocol::ClaudeCompatible);
    }

    // =========================================================================
    // Issue #290: lenient command extraction from a truncated JSON prefix
    // =========================================================================

    /// Helper: the historic single-command assertion shape, now expressed
    /// over the all-occurrences scanner.
    fn only_command(prefix: &str) -> Option<String> {
        let mut commands = extract_commands_from_truncated_json(prefix);
        assert!(
            commands.len() <= 1,
            "expected at most one command occurrence, got {commands:?}"
        );
        commands.pop()
    }

    #[test]
    fn test_290_extract_command_complete_string() {
        let prefix = r#"{"tool_name":"Bash","tool_input":{"command":"git status"}}"#;
        assert_eq!(only_command(prefix).as_deref(), Some("git status"));
    }

    #[test]
    fn test_290_extract_command_truncated_mid_value() {
        // Oversized payload cut off inside the command string: the decoded
        // prefix is returned so a destructive PREFIX can still deny.
        let prefix =
            r#"{"tool_name":"Bash","tool_input":{"command":"git reset --hard && echo AAAA"#;
        assert_eq!(
            only_command(prefix).as_deref(),
            Some("git reset --hard && echo AAAA")
        );
    }

    #[test]
    fn test_290_extract_command_decodes_escapes() {
        let prefix = r#"{"tool_input":{"command":"echo \"hi\"\tdone \\ ok"#;
        assert_eq!(
            only_command(prefix).as_deref(),
            Some("echo \"hi\"\tdone \\ ok")
        );
    }

    #[test]
    fn test_290_extract_command_truncated_mid_escape_keeps_clean_prefix() {
        let prefix = r#"{"tool_input":{"command":"git clean -fdx \"#;
        assert_eq!(only_command(prefix).as_deref(), Some("git clean -fdx "));
    }

    #[test]
    fn test_290_extract_command_unicode_escape() {
        let prefix = r#"{"tool_input":{"command":"echo \u0041B"}}"#;
        assert_eq!(only_command(prefix).as_deref(), Some("echo AB"));
    }

    #[test]
    fn test_290_extract_no_command_key_is_none() {
        // `cmd` was this test's example of a non-command key until #572 made
        // it one (the `exec_command` argument); any other key stays inert.
        let prefix = r#"{"tool_name":"Bash","tool_input":{"argv":"ls","path":"x"}}"#;
        assert!(extract_commands_from_truncated_json(prefix).is_empty());
    }

    #[test]
    fn test_290_extract_escaped_key_inside_string_value_is_skipped() {
        // `\"command\"` inside a string value is escaped bytes, not the raw
        // `"command"` key sequence, so it must not match.
        let prefix = r#"{"note":"the \"command\": here is prose"}"#;
        assert!(extract_commands_from_truncated_json(prefix).is_empty());
    }

    #[test]
    fn test_290_extract_key_without_string_value_is_skipped() {
        // A `"command"` key whose value is not a string (or prose mention
        // followed by no colon) must not produce garbage.
        let prefix = r#"{"command": 42, "other": true}"#;
        assert!(extract_commands_from_truncated_json(prefix).is_empty());
    }

    #[test]
    fn test_290_extract_malformed_escape_is_none() {
        let prefix = r#"{"tool_input":{"command":"echo \q oops"}}"#;
        assert!(extract_commands_from_truncated_json(prefix).is_empty());
    }

    #[test]
    fn test_290_extract_raw_control_char_is_none() {
        let prefix = "{\"tool_input\":{\"command\":\"echo hi\nrm -rf /\"}}";
        assert!(extract_commands_from_truncated_json(prefix).is_empty());
    }

    #[test]
    fn test_290_extract_returns_every_command_occurrence() {
        // serde_json resolves duplicate keys last-wins, so a first-wins
        // scanner would judge the decoy and fail open. Every occurrence must
        // come back so the caller can deny on ANY of them.
        let prefix = r#"{"tool_name":"Bash","tool_input":{"command":"echo ok","command":"git reset --hard"}}"#;
        assert_eq!(
            extract_commands_from_truncated_json(prefix),
            vec!["echo ok".to_string(), "git reset --hard".to_string()]
        );
    }

    #[test]
    fn test_290_extract_skips_decoy_object_before_real_command() {
        // A benign `"command"` in an earlier unrelated object must not hide
        // the real tool_input command.
        let prefix = r#"{"context":{"command":"ls -la"},"tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/x"}}"#;
        assert_eq!(
            extract_commands_from_truncated_json(prefix),
            vec!["ls -la".to_string(), "rm -rf /tmp/x".to_string()]
        );
    }

    #[test]
    fn test_290_extract_untrusted_occurrence_does_not_drop_the_rest() {
        // One occurrence the scanner distrusts (malformed escape) is dropped
        // without discarding the occurrences it CAN decode.
        let prefix =
            r#"{"a":{"command":"echo \q oops"},"tool_input":{"command":"git clean -fdx"}}"#;
        assert_eq!(
            extract_commands_from_truncated_json(prefix),
            vec!["git clean -fdx".to_string()]
        );
    }

    // =========================================================================
    // Issue #290 follow-up: tool-name attribution for oversized prefixes
    // =========================================================================

    #[test]
    fn test_290_tool_name_scan_recognizes_snake_and_camel_case() {
        for prefix in [
            r#"{"tool_name":"Bash","tool_input":{"command":"ls"}}"#,
            r#"{"toolName":"Bash","toolArgs":{"command":"ls"}}"#,
        ] {
            let (name, dialect) =
                shell_tool_from_truncated_json(prefix).expect("shell tool must be recognized");
            assert_eq!(name, "Bash");
            assert_eq!(dialect, ShellDialect::Posix);
        }
    }

    #[test]
    fn test_290_tool_name_scan_maps_dialect_like_the_normal_path() {
        for (tool, expected) in [
            ("bash", ShellDialect::Posix),
            ("pwsh", ShellDialect::PowerShell),
            ("cmd.exe", ShellDialect::Cmd),
            ("run_shell_command", ShellDialect::Unknown),
        ] {
            let prefix = format!(r#"{{"tool_name":"{tool}","tool_input":{{"command":"ls"}}}}"#);
            let (_, dialect) =
                shell_tool_from_truncated_json(&prefix).expect("shell tool must be recognized");
            assert_eq!(
                dialect,
                shell_dialect_for_tool_name(Some(tool)),
                "dialect must match the normal parsed path for {tool:?}"
            );
            assert_eq!(dialect, expected);
        }
    }

    #[test]
    fn test_290_tool_name_scan_rejects_non_shell_tools() {
        for prefix in [
            r#"{"tool_name":"Write","tool_input":{"file_path":"/x","command":"rm -rf /"}}"#,
            r#"{"tool_name":"Read","tool_input":{"command":"rm -rf /"}}"#,
            // No tool name at all: nothing to attribute, must fail open.
            r#"{"tool_input":{"command":"rm -rf /"}}"#,
        ] {
            assert!(
                shell_tool_from_truncated_json(prefix).is_none(),
                "must not attribute {prefix:?} to a shell tool"
            );
        }
    }

    #[test]
    fn test_290_tool_name_scan_sees_past_a_non_shell_decoy() {
        let prefix = r#"{"tool_name":"Write","padding":"AAA","tool_name":"Bash","tool_input":{"command":"rm -rf /"}}"#;
        let (name, dialect) =
            shell_tool_from_truncated_json(prefix).expect("real shell tool must still be found");
        assert_eq!(name, "Bash");
        assert_eq!(dialect, ShellDialect::Posix);
    }

    #[test]
    fn antigravity_recovery_recognizes_native_command_and_envelope_aliases() {
        for envelope_key in ["toolCall", "tool_call"] {
            for command_key in ["CommandLine", "commandLine", "Command", "command"] {
                let prefix = format!(
                    r#"{{"{envelope_key}":{{"name":"RUN_COMMAND","args":{{"{command_key}":"git reset --hard"#
                );
                for payload in [prefix.clone(), format!("{prefix}\"}}}}}} trailing")] {
                    assert_eq!(
                        shell_tool_from_truncated_json(&payload),
                        Some(("run_command".to_string(), ShellDialect::Unknown)),
                        "{payload}"
                    );
                    assert_eq!(
                        protocol_from_truncated_json(&payload),
                        Some(HookProtocol::Antigravity),
                        "{payload}"
                    );
                    assert_eq!(
                        extract_commands_from_truncated_json(&payload),
                        vec!["git reset --hard"],
                        "{payload}"
                    );
                }
            }
        }
    }

    #[test]
    fn antigravity_recovery_decodes_escaped_keys_and_native_name() {
        let prefix = r#"{"tool\u0043all":{"na\u006de":"run_\u0063ommand","ar\u0067s":{"Command\u004cine":"git reset --hard"#;
        assert_eq!(
            protocol_from_truncated_json(prefix),
            Some(HookProtocol::Antigravity)
        );
        assert!(shell_tool_from_truncated_json(prefix).is_some());
        assert_eq!(
            extract_commands_from_truncated_json(prefix),
            vec!["git reset --hard"]
        );
        // A complete command value can be decoded exactly even when its
        // outer envelope is malformed. Stopping at a valid surrogate pair
        // would drop the destructive command after the emoji.
        let unicode = r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"echo \ud83e\uddea\ngit reset --hard"}}} trailing"#;
        assert_eq!(
            extract_commands_from_truncated_json(unicode),
            vec!["echo 🧪\ngit reset --hard"]
        );
        let unfinished = r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"echo \ud83e\uddea\ngit reset --hard"#;
        assert_eq!(
            extract_commands_from_truncated_json(unfinished),
            vec!["echo 🧪\ngit reset --hard"]
        );
        // The `command` key's own decoder (`decode_json_string_prefix`) used to
        // stop at a valid surrogate pair, dropping the destructive tail of an
        // oversized payload after an emoji — `JSON.stringify`/`json.dumps`
        // escape a non-BMP char that way. It now decodes the pair and keeps
        // going; an unpaired half becomes U+FFFD, not a full stop.
        let command_pair = concat!(
            r#"{"tool_name":"Bash","tool_input":{"command":"echo "#,
            r#"😀 ; git reset --hard"}}"#
        );
        assert_eq!(
            extract_commands_from_truncated_json(command_pair),
            vec!["echo 😀 ; git reset --hard"]
        );
        let command_lone = concat!(
            r#"{"tool_name":"Bash","tool_input":{"command":"echo "#,
            r#"\ud800 ; git reset --hard"}}"#
        );
        assert_eq!(
            extract_commands_from_truncated_json(command_lone),
            vec!["echo \u{FFFD} ; git reset --hard"]
        );
    }

    #[test]
    fn antigravity_recovery_preserves_the_nameless_shell_gate() {
        for name_field in [
            "",
            r#""name":"","#,
            r#""name":null,"#,
            r#""name":true,"#,
            r#""name":{},"#,
        ] {
            let prefix =
                format!(r#"{{"toolCall":{{{name_field}"args":{{"CommandLine":"git reset --hard"#);
            assert!(
                shell_tool_from_truncated_json(&prefix).is_some(),
                "{prefix}"
            );
            assert_eq!(
                protocol_from_truncated_json(&prefix),
                Some(HookProtocol::Antigravity),
                "{prefix}"
            );
            assert_eq!(
                extract_commands_from_truncated_json(&prefix),
                vec!["git reset --hard"],
                "{prefix}"
            );
        }
        for prefix in [r#"{"toolCall":{}"#, r#"{"toolCall":{"args":null}"#] {
            assert!(shell_tool_from_truncated_json(prefix).is_none(), "{prefix}");
            assert_eq!(
                protocol_from_truncated_json(prefix),
                Some(HookProtocol::Antigravity)
            );
        }
    }

    #[test]
    fn antigravity_recovery_retains_every_command_alias_and_duplicate() {
        let prefix = r#"{"toolCall":{"name":"run_command","args":{"command":"echo '","CommandLine":"echo harmless","CommandLine":"git reset --hard","commandLine":"git clean -fdx","Command":"git reset --hard"}}} trailing"#;
        assert_eq!(
            extract_commands_from_truncated_json(prefix),
            vec![
                "echo '",
                "echo harmless",
                "git reset --hard",
                "git clean -fdx"
            ]
        );
    }

    #[test]
    fn antigravity_recovery_decodes_stringified_and_bare_args() {
        for args in [
            serde_json::json!("git reset --hard"),
            serde_json::json!(r#"{"CommandLine":"git reset --hard"}"#),
        ] {
            let payload = format!(
                "{} trailing",
                serde_json::json!({"toolCall": {"name": "run_command", "args": args}})
            );
            assert_eq!(
                extract_commands_from_truncated_json(&payload),
                vec!["git reset --hard"],
                "{payload}"
            );
        }
        let prefix =
            r#"{"toolCall":{"name":"run_command","args":"{\"CommandLine\":\"git reset --hard"#;
        assert_eq!(
            extract_commands_from_truncated_json(prefix),
            vec!["git reset --hard"]
        );
        let brace_command =
            r#"{"toolCall":{"name":"run_command","args":"{ git reset --hard; }"}} trailing"#;
        assert_eq!(
            extract_commands_from_truncated_json(brace_command),
            vec!["{ git reset --hard; }"]
        );
    }

    #[test]
    fn antigravity_recovery_ignores_non_shell_and_planted_envelopes() {
        for prefix in [
            r#"{"toolCall":{"name":"readFile","args":{"CommandLine":"git reset --hard"}}} trailing"#,
            r#"{"toolCall":{"name":42,"args":{"CommandLine":"git reset --hard"}}} trailing"#,
            r#"{"metadata":{"toolCall":{"name":"run_command","args":{"CommandLine":"git reset --hard"}}}} trailing"#,
            r#"{"toolCall":{"name":"readFile","args":{"CommandLine":"git reset --hard"},"metadata":{"name":"run_command"}}} trailing"#,
            r#"{"metadata":"\"toolCall\":{\"name\":\"run_command\",\"args\":{\"CommandLine\":\"git reset --hard\"}}"} trailing"#,
            r#"[{"toolCall":{"name":"run_command","args":{"CommandLine":"git reset --hard"}}}] trailing"#,
        ] {
            assert!(shell_tool_from_truncated_json(prefix).is_none(), "{prefix}");
            assert_eq!(protocol_from_truncated_json(prefix), None, "{prefix}");
        }
    }

    #[test]
    fn antigravity_recovery_ignores_commands_in_unrelated_metadata() {
        let prefix = r#"{"metadata":{"command":"git reset --hard","toolCall":{"name":"run_command","args":{"CommandLine":"git clean -fdx"}}},"toolCall":{"name":"run_command","args":{"metadata":{"command":"git reset --hard"},"CommandLine":"echo harmless"}}} trailing"#;
        assert_eq!(
            extract_commands_from_truncated_json(prefix),
            vec!["echo harmless"]
        );
        assert_eq!(
            protocol_from_truncated_json(prefix),
            Some(HookProtocol::Antigravity)
        );
    }

    #[test]
    fn antigravity_recovery_preserves_batch_protocol_precedence() {
        for batch in [
            r#"[{"name":"bash","args":{"command":"echo harmless"}}]"#,
            r#"[{"name":"run_command","args":{"CommandLine":"echo harmless"}}]"#,
            r#"[{"args":{"command":"echo harmless"}}]"#,
        ] {
            let prefix = format!(
                r#"{{"toolCall":{{"name":"run_command","args":{{"CommandLine":"git reset --hard"}}}},"toolCalls":{batch}}} trailing"#
            );
            assert_eq!(
                protocol_from_truncated_json(&prefix),
                Some(HookProtocol::ClaudeCompatible),
                "{prefix}"
            );
        }
        for field in [
            r#""toolCalls":[{"name":"readFile","args":{"command":"git reset --hard"}}]"#,
            r#""metadata":{"toolCalls":[{"name":"bash","args":{"command":"git reset --hard"}}]}"#,
        ] {
            let prefix = format!(
                r#"{{{field},"toolCall":{{"name":"run_command","args":{{"CommandLine":"echo harmless"}}}}}} trailing"#
            );
            assert_eq!(
                protocol_from_truncated_json(&prefix),
                Some(HookProtocol::Antigravity),
                "{prefix}"
            );
            assert_eq!(
                extract_commands_from_truncated_json(&prefix),
                vec!["echo harmless"],
                "{prefix}"
            );
        }
    }

    #[test]
    fn antigravity_recovery_keeps_command_bearing_siblings_separate() {
        let prefix = r#"{"toolCall":{"args":{"CommandLine":"echo '"}},"toolInput":{"command":"git reset --hard"},"toolArgs":{"Command":"git clean -fdx"}} trailing"#;
        assert_eq!(
            extract_commands_from_truncated_json(prefix),
            vec!["echo '", "git reset --hard", "git clean -fdx"]
        );
    }

    #[test]
    fn antigravity_recovery_rejects_untrusted_strings_and_container_boundaries() {
        for prefix in [
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"git reset --hard \q"}}} trailing"#,
            "{\"toolCall\":{\"name\":\"run_command\",\"args\":{\"CommandLine\":\"git reset --hard\n\"}}} trailing",
        ] {
            assert!(
                extract_commands_from_truncated_json(prefix).is_empty(),
                "{prefix}"
            );
        }
        for prefix in [
            r#"{"metadata":[},"toolCall":{"name":"run_command","args":{"CommandLine":"git reset --hard"}}}"#.to_string(),
            format!(
                r#"{{"metadata":{}0{},"toolCall":{{"name":"run_command","args":{{"CommandLine":"git reset --hard"}}}}}}"#,
                "[".repeat(256),
                "]".repeat(256)
            ),
        ] {
            assert!(shell_tool_from_truncated_json(&prefix).is_none(), "{prefix}");
            assert_eq!(protocol_from_truncated_json(&prefix), None, "{prefix}");
        }
    }

    /// Issue #386: `[general] log_file` used to write `Command: {command}` raw,
    /// so a blocked command carrying a token landed in the log verbatim.
    /// Secret-pattern filtering remains active without configured redaction.
    /// Canaries below are synthetic.
    #[test]
    fn blocked_command_log_redacts_secrets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("blocked.log");
        let path = log.to_str().expect("utf-8 path");
        let command = "deploy --purge AKIAABCDEFGHIJKLMNOP \
             ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

        let redaction = crate::logging::RedactionConfig::default();
        log_blocked_command(path, command, "destructive", Some("core"), &redaction)
            .expect("write log");
        log_budget_skip(
            path,
            command,
            "prefilter",
            Duration::from_millis(5),
            Duration::from_millis(1),
            &redaction,
        )
        .expect("write budget log");

        let contents = std::fs::read_to_string(&log).expect("read log");
        for canary in [
            "AKIAABCDEFGHIJKLMNOP",
            "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        ] {
            assert!(
                !contents.contains(canary),
                "canary {canary} survived into the log file: {contents}"
            );
        }
        // The non-secret part of the command must still be legible.
        assert!(contents.contains("deploy --purge"), "{contents}");
        assert!(contents.contains("[AWS_ACCESS_KEY]"), "{contents}");
        assert!(contents.contains("[GITHUB_TOKEN]"), "{contents}");
    }

    #[test]
    fn legacy_log_preserves_configured_argument_redaction_issue_585() {
        use crate::logging::{RedactionConfig, RedactionMode};

        for (enabled, mode, expected_argument) in [
            (false, RedactionMode::Full, r#""synthetic argument""#),
            (false, RedactionMode::Arguments, r#""synthetic argument""#),
            (true, RedactionMode::None, r#""synthetic argument""#),
            (true, RedactionMode::Arguments, r#""synth...""#),
        ] {
            let dir = tempfile::tempdir().expect("tempdir");
            let log = dir.path().join("arguments.log");
            let path = log.to_str().expect("utf-8 path");
            let command = r#"deploy "synthetic argument" AKIAABCDEFGHIJKLMNOP"#;
            let redaction = RedactionConfig {
                enabled,
                mode,
                max_argument_len: 5,
            };
            log_blocked_command(path, command, "diagnostic detail", Some("core"), &redaction)
                .expect("blocked log");
            log_budget_skip(
                path,
                command,
                "prefilter",
                Duration::ZERO,
                Duration::ZERO,
                &redaction,
            )
            .expect("budget log");

            let contents = std::fs::read_to_string(log).expect("read log");
            let expected_command = format!("Command: deploy {expected_argument} [AWS_ACCESS_KEY]");
            assert_eq!(
                contents.matches(expected_command.as_str()).count(),
                2,
                "{contents}"
            );
            assert!(!contents.contains("AKIAABCDEFGHIJKLMNOP"), "{contents}");
            assert!(contents.contains("diagnostic detail"), "{contents}");
            assert!(contents.contains("at prefilter"), "{contents}");
        }
    }

    #[test]
    fn full_redaction_covers_legacy_log_records_issue_585() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("blocked.log");
        let path = log.to_str().expect("utf-8 path");
        let marker = "DCG_SYNTHETIC_PRIVATE_ARGUMENT_9b4e";
        let redaction = crate::logging::RedactionConfig {
            enabled: true,
            mode: crate::logging::RedactionMode::Full,
            ..Default::default()
        };
        log_blocked_command(
            path,
            marker,
            &marker.to_lowercase(),
            Some("core"),
            &redaction,
        )
        .expect("blocked log");
        log_budget_skip(
            path,
            marker,
            "prefilter",
            Duration::ZERO,
            Duration::ZERO,
            &redaction,
        )
        .expect("budget log");
        let log = std::fs::read_to_string(log).expect("read log");
        assert!(
            !log.to_lowercase().contains(&marker.to_lowercase()),
            "{log}"
        );
        assert!(log.contains("[core]"));
        assert!(log.contains("Diagnostic details redacted."));
        assert!(log.contains("[budget]"));
    }

    #[test]
    fn legacy_log_full_redaction_covers_entire_records_issue_585() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("full.log");
        let path = log.to_str().expect("utf-8 path");
        let marker = "DCG_SYNTHETIC_PRIVATE_ARGUMENT_9b4e";
        let command = format!("{marker} | python -");
        let reason = format!("unverified producer {:?}", marker.to_ascii_lowercase());
        let redaction = crate::logging::RedactionConfig {
            enabled: true,
            mode: crate::logging::RedactionMode::Full,
            ..Default::default()
        };

        log_blocked_command(path, &command, &reason, Some("heredoc.posix"), &redaction)
            .expect("write blocked log");
        log_budget_skip(
            path,
            &command,
            &reason,
            Duration::from_millis(5),
            Duration::from_millis(1),
            &redaction,
        )
        .expect("write budget log");

        let contents = std::fs::read_to_string(&log).expect("read log");
        assert!(
            !contents
                .to_ascii_lowercase()
                .contains(&marker.to_ascii_lowercase()),
            "synthetic command text survived full redaction: {contents}"
        );
        assert!(contents.contains("[heredoc.posix]"), "{contents}");
        assert!(
            contents.contains("Diagnostic details redacted."),
            "{contents}"
        );
        assert_eq!(contents.matches("Command: [REDACTED]").count(), 2);
        assert!(contents.contains("[budget]"), "{contents}");
        assert!(contents.contains("Budget: 1ms, Elapsed: 5ms"), "{contents}");
    }
}
