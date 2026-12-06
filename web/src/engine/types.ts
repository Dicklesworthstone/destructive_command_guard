/**
 * What the engine answers. Each type is the JSON the dcg CLI prints for the same request, field for field, plus
 * `elapsed_us`, the time the request took inside the engine. The Rust side of every shape is named in its comment.
 */

/** The shell a command is written for: `--dialect posix|ps|cmd`. */
export type Dialect = "posix" | "ps" | "cmd";

export interface CommandOptions {
  /** Defaults to "posix", the shell every agent's Bash tool runs. */
  dialect?: Dialect;
  /** Packs to enable on top of the defaults, as `--with-packs` does (for example "database.postgresql"). */
  packs?: string[];
}

interface Timed {
  /** Microseconds the request took inside the engine, from reading the request to writing the answer. */
  elapsed_us: number;
}

/** A policy decision. "warn", "log" and "ask" appear only under a configured policy, which the site never has. */
export type Decision = "allow" | "deny" | "warn" | "log" | "ask" | "indeterminate";
export type Severity = "critical" | "high" | "medium" | "low";

/** `dcg test --format json` (cli::TestOutput). */
export interface TestResult extends Timed {
  schema_version: number;
  dcg_version: string;
  robot_mode: boolean;
  command: string;
  decision: Decision;
  /** Present on a match: the resolved policy mode, equal to `decision`. */
  mode?: Exclude<Decision, "allow" | "indeterminate">;
  /** "pack:pattern", for example "core.git:reset-hard". */
  rule_id?: string;
  pack_id?: string;
  pattern_name?: string;
  reason?: string;
  explanation?: string;
  /** "pack", "heredoc_ast", "config_override", "legacy_pattern", or for indeterminate "analysis_incomplete"/"analysis_budget". */
  source?: string;
  /** Byte offsets [start, end) in `command` (UTF-8), not UTF-16 string indices. */
  matched_span?: [number, number];
  severity?: Severity;
  allowlist?: { layer: string; reason: string };
  agent?: { detected: string; trust_level: string; detection_method: string };
}

/** `dcg explain --format json` (trace::ExplainJsonOutput). */
export interface ExplainResult extends Timed {
  schema_version: number;
  command: string;
  normalized_command?: string;
  sanitized_command?: string;
  decision: "allow" | "deny" | "indeterminate";
  mode?: Exclude<Decision, "allow" | "indeterminate">;
  /** "allowed", "denied", … : the trace's own one-word verdict, lower case. */
  outcome: string;
  skipped_due_to_budget?: true;
  total_duration_us: number;
  steps: ExplainStep[];
  match?: ExplainMatch;
  allowlist?: { layer: string; entry_reason: string; original_match: ExplainMatch };
  pack_summary?: { enabled_count: number; evaluated: string[]; skipped: string[] };
  suggestions?: { kind: string; text: string; command?: string; url?: string }[];
}

export interface ExplainStep {
  name: string;
  duration_us: number;
  details: ExplainStepDetails;
}

/** trace::JsonTraceDetails, tagged by `type`. */
export type ExplainStepDetails =
  | { type: "input_parsing"; is_hook_input: boolean; command_len: number }
  | { type: "keyword_gating"; quick_rejected: boolean; keywords_checked: string[]; first_match: string | null }
  | { type: "normalization"; was_modified: boolean; stripped_prefix: string | null }
  | { type: "sanitization"; was_modified: boolean; spans_masked: number }
  | { type: "heredoc_detection"; triggered: boolean; scripts_extracted: number; languages: string[] }
  | { type: "allowlist_check"; layers_checked: number; matched: boolean; matched_layer: string | null }
  | { type: "pack_evaluation"; packs_evaluated: string[]; packs_skipped: string[]; matched_pack: string | null; matched_pattern: string | null }
  | { type: "config_override"; allow_matched: boolean; block_matched: boolean; reason: string | null }
  | { type: "policy_decision"; decision: string; allowlisted: boolean };

/** trace::JsonMatchInfo. */
export interface ExplainMatch {
  rule_id?: string;
  pack_id?: string;
  pattern_name?: string;
  severity?: Severity;
  reason: string;
  source: string;
  /** Byte offsets in `command`, as in TestResult. */
  matched_span?: { start: number; end: number };
  matched_text_preview?: string;
  explanation?: string;
}

/** A file for `scan`: a path relative to the repository root ("Makefile", ".github/workflows/ci.yml") and its text. */
export interface ScanFile {
  path: string;
  content: string;
}

/** `dcg scan --format json --paths .` (scan::ScanReport). */
export interface ScanResult extends Timed {
  schema_version: number;
  summary: {
    files_scanned: number;
    files_skipped: number;
    skipped?: { path: string; reason: string }[];
    paths_skipped?: { path: string; reason: string }[];
    commands_extracted: number;
    findings_total: number;
    decisions: { allow: number; warn: number; deny: number };
    severities: { info: number; warning: number; error: number };
    max_findings_reached: boolean;
    elapsed_ms?: number;
  };
  findings: ScanFinding[];
}

/** scan::ScanFinding. `file` is as the CLI prints it from the repository root: "./Makefile". */
export interface ScanFinding {
  file: string;
  line: number;
  col?: number;
  extractor_id: string;
  extracted_command: string;
  decision: "allow" | "warn" | "deny";
  severity: "info" | "warning" | "error";
  rule_id?: string;
  reason?: string;
  suggestion?: string;
}

/** `dcg packs --format json` (cli::PacksOutput). */
export interface PacksResult extends Timed {
  packs: {
    id: string;
    name: string;
    category: string;
    description: string;
    enabled: boolean;
    safe_pattern_count: number;
    destructive_pattern_count: number;
  }[];
  enabled_count: number;
  total_count: number;
}

/**
 * `xray`: how dcg reads a command, for a view that colours each character. Not a CLI command; every view is the
 * output of a public library function the evaluator itself calls. All offsets are UTF-16 code units, which is how JS
 * strings index, so `command.slice(start, end)` is the text; `verdict.matched_span` alone stays in UTF-8 bytes, as
 * `dcg test` prints it, with `verdict.span16` beside it. The views are POSIX readings; for "ps" and "cmd" a `note`
 * says where dcg's own dialect overlays (not public) differ.
 */
export interface XrayResult extends Timed {
  command: string;
  dialect: Dialect;
  /** The command's length in UTF-16 code units (`command.length`). */
  length: number;
  /** Exactly `test`'s answer for the command, plus `span16`. */
  verdict: Omit<TestResult, "elapsed_us"> & { span16?: [number, number] };
  /** The keyword gate passed the command without reading it against any pack: it names no tool a pack covers. */
  quick_rejected: boolean;
  /** classify_command: what the shell would execute and what is data. Gaps (whitespace) have no span. */
  spans: { start: number; end: number; kind: SpanKind }[];
  /**
   * sanitize_for_pattern_matching: the text the regex packs are run on. Inert data is replaced by ASCII spaces, one
   * per UTF-8 byte, so `text` has the command's byte length, not always its JS length; colour with `masked`, which is
   * in the command's own offsets.
   */
  matched: { text: string; masked: Range16[]; note?: string };
  /** strip_wrapper_prefixes: the wrappers dcg looks through (sudo, env, command, NAME=value, a leading backslash). */
  wrappers: {
    normalized: string;
    stripped: { kind: string; text: string; start?: number; end?: number }[];
    limit_reached: boolean;
    note?: string;
  };
  /** normalize_command_in_dialect: wrappers stripped and command words reduced to their names (/usr/bin/git → git). */
  normalized: string;
  /** The simple commands between `&&`, `||`, `;`, `|`, `&`, parentheses and newlines (heredoc bodies excluded). */
  segments: Range16[];
  separators: { start: number; end: number; op: string }[];
  /** check_triggers + extract_content: heredocs, here-strings and inline programs (`python -c`, `node -e`, …). */
  embedded: {
    triggered: boolean;
    status: "none" | "no_content" | "extracted" | "partial" | "skipped" | "failed";
    items: EmbeddedScript[];
    skipped?: string[];
    error?: string;
  };
}

export type SpanKind = "executed" | "argument" | "inline_code" | "data" | "heredoc_body" | "unknown" | "comment";

export interface Range16 {
  start: number;
  end: number;
}

export interface EmbeddedScript {
  kind: "heredoc" | "herestring" | "inline";
  language: "bash" | "go" | "php" | "python" | "ruby" | "perl" | "javascript" | "typescript" | "unknown";
  delimiter?: string;
  quoted: boolean;
  /** The program that receives the text, when dcg knows it ("python3", "bash", …). */
  target?: string;
  /** The whole construct, operator to terminator. */
  start: number;
  end: number;
  /** The body as it sits in the command, when it does verbatim. */
  body_start?: number;
  body_end?: number;
  body: string;
}

/** One command for `batch`. */
export interface BatchItem {
  cmd: string;
  dialect?: Dialect;
  packs?: string[];
}

/** One `batch` answer: `test`'s verdict fields, the span in UTF-16 too, and the command's own evaluation time. */
export interface BatchResult {
  decision: Decision;
  rule_id?: string;
  severity?: Severity;
  matched_span?: [number, number];
  span16?: [number, number];
  elapsed_us: number;
}

export interface BatchProgress {
  /** Commands answered so far, of `total`. */
  done: number;
  total: number;
  /** The answers for the commands just finished, in order: items `done - results.length` to `done - 1`. */
  results: BatchResult[];
}

/** How long the engine took to start, measured in the worker. All values are milliseconds. */
export interface EngineTimings {
  /** From the start of the request for dcg.wasm to its last byte. */
  fetch: number;
  /** From the start of the request to a compiled module; compiling streams alongside the download. */
  compile: number;
  /** Instantiating the module and running its initializer. */
  instantiate: number;
  /** The first request: loading the configuration and building the default packs. */
  warmup: number;
  /** From the worker being asked to start to the engine being ready. */
  total: number;
}

export interface EngineInfo {
  dcg_version: string;
  timings: EngineTimings;
}
