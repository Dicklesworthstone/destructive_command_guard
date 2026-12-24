//! External pack loading from YAML files.
//!
//! This module provides functionality to load custom pack definitions from YAML files,
//! enabling users to create their own pattern packs without modifying the dcg binary.
//!
//! # Schema
//!
//! External packs follow the schema defined in `docs/pack.schema.yaml`. See that file
//! for the full specification.
//!
//! # Example Pack File
//!
//! ```yaml
//! schema_version: 1
//! id: mycompany.deploy
//! name: MyCompany Deployment Policies
//! version: 1.0.0
//! description: Prevents accidental production deployments
//!
//! keywords:
//!   - deploy
//!   - release
//!
//! destructive_patterns:
//!   - name: prod-direct
//!     pattern: deploy\s+--env\s*=?\s*prod
//!     severity: critical
//!     description: Direct production deployment
//!     explanation: |
//!       Production deployments must go through the release pipeline.
//!
//! safe_patterns:
//!   - name: staging-deploy
//!     pattern: deploy\s+--env\s*=?\s*(staging|dev)
//!     description: Non-production deployments are allowed
//! ```

use serde::{Deserialize, Deserializer};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use super::regex_engine::LazyCompiledRegex;
use super::{DestructivePattern, Pack, REGISTRY, SafePattern, Severity};

/// Current schema version for external pack files.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// ID format regex pattern.
const ID_PATTERN: &str = r"^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$";

/// Version format regex pattern (semantic versioning).
const VERSION_PATTERN: &str = r"^\d+\.\d+\.\d+$";

/// Windows executable suffixes removed by runtime argv0 resolution.
const WINDOWS_EXECUTABLE_SUFFIXES: [&str; 4] = [".exe", ".cmd", ".bat", ".com"];

/// An external pack definition loaded from YAML.
#[derive(Debug, Clone, Deserialize)]
pub struct ExternalPack {
    /// Schema version for forward compatibility.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,

    /// Unique pack identifier (e.g., "mycompany.policies").
    /// Must match pattern: `^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`
    pub id: String,

    /// Human-readable pack name.
    pub name: String,

    /// Semantic version of the pack definition (e.g., "1.0.0").
    pub version: String,

    /// Description of what this pack protects against.
    #[serde(default)]
    pub description: Option<String>,

    /// Keywords that trigger evaluation for this pack.
    /// Commands without any of these keywords skip pattern matching.
    #[serde(default)]
    pub keywords: Vec<String>,

    /// Programs whose rebuilt input this pack judges as well as their command
    /// line (#748): the SQL dcg reads for `psql` from `-f`, a pipe, a redirect
    /// or a heredoc, for example. Each name must be one of
    /// [`INDIRECT_INPUT_CONSUMERS`].
    #[serde(default)]
    pub consumers: Vec<String>,

    /// Destructive patterns that block or warn based on severity.
    #[serde(default)]
    pub destructive_patterns: Vec<ExternalDestructivePattern>,

    /// Safe patterns that explicitly allow commands.
    #[serde(default)]
    pub safe_patterns: Vec<ExternalSafePattern>,

    /// Replaces "Destructive Command Detected" in the human-facing denial
    /// banner for this pack's rules (#416). The `BLOCKED` marker, rule id and
    /// decision are never pack-authored. A rule's own `denial_banner` wins.
    #[serde(default)]
    pub denial_banner: Option<String>,

    /// Replaces the closing instruction of the agent-facing denial reason (by
    /// default "ask the user … run the command manually"), for rules whose
    /// right recovery is something else, such as a redirect to a sanctioned
    /// tool (#416). A rule's own `denial_trailer` wins.
    #[serde(default)]
    pub denial_trailer: Option<String>,
}

/// The programs whose input dcg rebuilds, with the built-in pack that judges it (#748).
///
/// dcg rebuilds that input from a file, a pipe, a redirect or a heredoc. A
/// custom pack names programs from here in `consumers`. Programs of one family
/// (one built-in pack) share their input: a pack that names `mysql` also judges
/// what `mariadb` reads.
pub const INDIRECT_INPUT_CONSUMERS: &[(&str, &str)] = &[
    ("psql", "database.postgresql"),
    ("mysql", "database.mysql"),
    ("mariadb", "database.mysql"),
    ("mongosh", "database.mongodb"),
    ("mongo", "database.mongodb"),
    ("sqlite3", "database.sqlite"),
    ("redis-cli", "database.redis"),
    ("valkey-cli", "database.redis"),
    ("keydb-cli", "database.redis"),
    ("snow", "database.snowflake"),
    ("bq", "database.bigquery"),
    ("nsupdate", "dns.generic"),
];

/// The built-in pack that judges the rebuilt input of `program`, if dcg
/// rebuilds that program's input (#748).
#[must_use]
pub fn indirect_input_consumer_pack(program: &str) -> Option<&'static str> {
    INDIRECT_INPUT_CONSUMERS
        .iter()
        .find(|(name, _)| *name == program)
        .map(|(_, pack)| *pack)
}

/// Longest accepted `denial_banner`, in characters.
pub const MAX_DENIAL_BANNER_CHARS: usize = 80;
/// Longest accepted `denial_trailer`, in characters.
pub const MAX_DENIAL_TRAILER_CHARS: usize = 400;

/// Validate pack-authored denial text: agent-facing, so bounded and free of
/// control characters (a newline or escape could forge structure in the
/// reason the agent parses). Operator-configured trailers (#679) use the same
/// rules.
pub(crate) fn validate_denial_text(
    field: &str,
    text: &str,
    max_chars: usize,
) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if text.chars().count() > max_chars {
        return Err(format!("{field} exceeds {max_chars} characters"));
    }
    if text.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

/// Default schema version for packs that don't specify one.
const fn default_schema_version() -> u32 {
    1
}

/// A destructive pattern from an external pack file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalDestructivePattern {
    /// Stable pattern identifier within the pack.
    pub name: String,

    /// The regex pattern to match (fancy-regex syntax).
    pub pattern: String,

    /// Severity level (determines default decision mode).
    #[serde(default)]
    pub severity: ExternalSeverity,

    /// Short human-readable reason shown on denial.
    #[serde(default)]
    pub description: Option<String>,

    /// Longer explanation shown in verbose output.
    #[serde(default)]
    pub explanation: Option<String>,

    /// Safer command alternatives to suggest when this pattern matches.
    #[serde(default)]
    pub suggestions: Vec<ExternalSuggestion>,

    /// Executables this rule is about (issue #289).
    ///
    /// Omit the key to keep the rule unscoped. When present, the list must be
    /// non-empty and the rule only fires on command segments whose resolved
    /// argv0 is one of these canonical names — written lowercase ASCII,
    /// without a path or a `.exe`/`.cmd`/`.bat`/`.com` extension.
    #[serde(default, deserialize_with = "deserialize_present_executables")]
    pub executables: Option<Vec<String>>,

    /// Per-rule override of the pack's `denial_banner` (#416).
    #[serde(default)]
    pub denial_banner: Option<String>,

    /// Per-rule override of the pack's `denial_trailer` (#416).
    #[serde(default)]
    pub denial_trailer: Option<String>,
}

/// Deserialize an explicitly present `executables` key.
///
/// Serde does not call this function when the key is omitted because the field
/// has a default. A present YAML null (including a blank `executables:` value)
/// reaches this function as `None` and is rejected rather than silently
/// becoming an unscoped rule.
fn deserialize_present_executables<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<Vec<String>>::deserialize(deserializer)?
        .map(Some)
        .ok_or_else(|| {
            <D::Error as serde::de::Error>::custom(
                "`executables` must be a non-null sequence; omit the key for an unscoped rule",
            )
        })
}

/// A safer command suggestion from an external pack file.
#[derive(Debug, Clone, Deserialize)]
pub struct ExternalSuggestion {
    /// The safer command alternative.
    pub command: String,

    /// Brief explanation of why this alternative is safer.
    pub description: String,

    /// Platform this suggestion applies to (default: all).
    #[serde(default)]
    pub platform: ExternalPlatform,

    /// Whether dcg also gates this suggestion (default: false). A gated
    /// suggestion is a less-destructive form that still requires explicit
    /// approval; rendering marks it so agents do not retry it expecting an
    /// allow (#316).
    #[serde(default)]
    pub gated: bool,
}

/// Platform specifier for external pack suggestions.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ExternalPlatform {
    #[default]
    All,
    Linux,
    #[serde(alias = "macos")]
    MacOS,
    Windows,
    Bsd,
}

impl From<ExternalPlatform> for super::Platform {
    fn from(platform: ExternalPlatform) -> Self {
        match platform {
            ExternalPlatform::All => Self::All,
            ExternalPlatform::Linux => Self::Linux,
            ExternalPlatform::MacOS => Self::MacOS,
            ExternalPlatform::Windows => Self::Windows,
            ExternalPlatform::Bsd => Self::Bsd,
        }
    }
}

/// A safe pattern from an external pack file.
#[derive(Debug, Clone, Deserialize)]
pub struct ExternalSafePattern {
    /// Stable pattern identifier within the pack.
    pub name: String,

    /// The regex pattern to match (fancy-regex syntax).
    pub pattern: String,

    /// Short reason for allowlisting (for documentation).
    #[serde(default)]
    pub description: Option<String>,
}

/// Severity level as specified in external pack files.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ExternalSeverity {
    Low,
    Medium,
    #[default]
    High,
    Critical,
}

impl From<ExternalSeverity> for Severity {
    fn from(severity: ExternalSeverity) -> Self {
        match severity {
            ExternalSeverity::Low => Self::Low,
            ExternalSeverity::Medium => Self::Medium,
            ExternalSeverity::High => Self::High,
            ExternalSeverity::Critical => Self::Critical,
        }
    }
}

/// Errors that can occur when parsing a pack file.
#[derive(Debug)]
pub enum PackParseError {
    /// IO error reading the file.
    Io(io::Error),

    /// Pack file exceeds the size cap (issue #293).
    ///
    /// External packs load on every hook invocation; a runaway file must not
    /// be read (let alone YAML-parsed) inside the hook budget.
    FileTooLarge { size: u64, max: u64 },

    /// YAML parsing error.
    Yaml(serde_yaml::Error),

    /// Invalid pack ID format.
    InvalidId { id: String, reason: String },

    /// Invalid version format.
    InvalidVersion { version: String, reason: String },

    /// Schema version not supported.
    UnsupportedSchemaVersion { found: u32, max_supported: u32 },

    /// Invalid regex pattern.
    InvalidPattern {
        name: String,
        pattern: String,
        error: String,
    },

    /// Duplicate pattern name within a pack.
    DuplicatePattern { name: String },

    /// An `executables` key was present with no names.
    EmptyExecutables { pattern_name: String },

    /// An executable scope name was not in canonical form.
    InvalidExecutable {
        pattern_name: String,
        executable: String,
        reason: String,
    },

    /// Empty pack (no patterns defined).
    EmptyPack,

    /// A `denial_banner` / `denial_trailer` failed validation (#416).
    InvalidDenialText { location: String, reason: String },

    /// A `consumers` entry names a program whose input dcg does not rebuild
    /// (#748).
    UnknownConsumer { consumer: String },

    /// Pack ID collides with a built-in pack.
    ///
    /// External packs cannot override built-in security packs to prevent
    /// accidental or malicious security bypasses.
    IdCollision { id: String, builtin_name: String },
}

impl fmt::Display for PackParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "IO error: {e}"),
            Self::FileTooLarge { size, max } => {
                write!(f, "Pack file is {size} bytes; exceeds {max}-byte cap")
            }
            Self::Yaml(e) => write!(f, "YAML parse error: {e}"),
            Self::InvalidId { id, reason } => {
                write!(f, "Invalid pack ID '{id}': {reason}")
            }
            Self::InvalidVersion { version, reason } => {
                write!(f, "Invalid version '{version}': {reason}")
            }
            Self::UnsupportedSchemaVersion {
                found,
                max_supported,
            } => {
                write!(
                    f,
                    "Schema version {found} is not supported (max: {max_supported})"
                )
            }
            Self::InvalidPattern {
                name,
                pattern,
                error,
            } => {
                write!(f, "Invalid pattern '{name}' ({pattern}): {error}")
            }
            Self::DuplicatePattern { name } => {
                write!(f, "Duplicate pattern name: {name}")
            }
            Self::InvalidDenialText { location, reason } => {
                write!(f, "Invalid denial text in {location}: {reason}")
            }
            Self::UnknownConsumer { consumer } => {
                let known: Vec<&str> = INDIRECT_INPUT_CONSUMERS
                    .iter()
                    .map(|(name, _)| *name)
                    .collect();
                write!(
                    f,
                    "Unknown consumer '{consumer}': dcg rebuilds the input of {}",
                    known.join(", ")
                )
            }
            Self::EmptyExecutables { pattern_name } => {
                write!(
                    f,
                    "Invalid executables for pattern '{pattern_name}': list must not be empty"
                )
            }
            Self::InvalidExecutable {
                pattern_name,
                executable,
                reason,
            } => {
                write!(
                    f,
                    "Invalid executable '{executable}' for pattern '{pattern_name}': {reason}"
                )
            }
            Self::EmptyPack => write!(f, "Pack has no patterns defined"),
            Self::IdCollision { id, builtin_name } => {
                write!(
                    f,
                    "Pack ID '{id}' collides with built-in pack '{builtin_name}'. \
                     External packs cannot override built-in security packs."
                )
            }
        }
    }
}

impl std::error::Error for PackParseError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Yaml(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for PackParseError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_yaml::Error> for PackParseError {
    fn from(e: serde_yaml::Error) -> Self {
        Self::Yaml(e)
    }
}

/// Parse an external pack from a YAML file.
///
/// This function reads the file, parses the YAML, and validates the pack structure.
///
/// # Errors
///
/// Returns `PackParseError` if:
/// - The file cannot be read
/// - The YAML is malformed
/// - The pack fails validation (invalid ID, version, patterns, etc.)
pub fn parse_pack_file(path: &Path) -> Result<ExternalPack, PackParseError> {
    let content = read_pack_file_capped(path)?;
    parse_pack_string(&content)
}

/// Maximum size of a single external pack YAML file (issue #293).
///
/// Real pack files are a few KiB; 1 MiB leaves generous headroom while
/// keeping a mistakenly-globbed large file from being read and YAML-parsed
/// inside the hook budget on every command.
pub const MAX_PACK_FILE_BYTES: u64 = 1024 * 1024;

/// Read a pack file, refusing files over [`MAX_PACK_FILE_BYTES`].
fn read_pack_file_capped(path: &Path) -> Result<String, PackParseError> {
    let size = std::fs::metadata(path)?.len();
    if size > MAX_PACK_FILE_BYTES {
        return Err(PackParseError::FileTooLarge {
            size,
            max: MAX_PACK_FILE_BYTES,
        });
    }
    Ok(std::fs::read_to_string(path)?)
}

/// Parse an external pack from a YAML string.
///
/// This function parses the YAML and validates the pack structure.
///
/// # Errors
///
/// Returns `PackParseError` if the YAML is malformed or the pack fails validation.
pub fn parse_pack_string(content: &str) -> Result<ExternalPack, PackParseError> {
    let pack: ExternalPack = serde_yaml::from_str(content)?;
    validate_pack(&pack)?;
    Ok(pack)
}

/// Return why an external executable scope name is not canonical.
fn external_executable_name_error(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        return Some("name must not be empty");
    }
    if !name.is_ascii() {
        return Some("name must contain only ASCII characters");
    }
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Some("name must be lowercase");
    }
    if name.contains(['/', '\\']) {
        return Some("name must be a basename without path separators");
    }
    if name.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return Some("name must not contain whitespace");
    }
    if name.contains(['$', '`', '%']) {
        return Some("name must not contain dynamic shell characters (`$`, backtick, or `%`)");
    }
    if WINDOWS_EXECUTABLE_SUFFIXES
        .iter()
        .any(|suffix| name.ends_with(suffix))
    {
        return Some("name must omit Windows executable suffixes (.exe/.cmd/.bat/.com)");
    }

    let mut bytes = name.bytes();
    if !bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    {
        return Some("name must start with a lowercase ASCII letter or digit");
    }
    if !bytes.all(|byte| {
        byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || matches!(byte, b'.' | b'_' | b'-' | b'+')
    }) {
        return Some(
            "name may contain only lowercase ASCII letters, digits, '.', '_', '-', or '+'",
        );
    }

    None
}

/// Prove that a parsed regex contains only non-consuming expressions.
///
/// A byte-level heuristic cannot distinguish group syntax from literal `:`,
/// `=`, or `-`, and rejecting one valid rule drops the entire external pack.
/// Use the same parser as the regex engine, which owns inline flags, comments,
/// character classes and captures. Nullable expressions with consuming atoms
/// remain valid; this is deliberately not a general match-width analysis.
///
/// An unfamiliar expression or exhausted proof budget is not evidence that a
/// pack is inert. Keep ordinary validation/matching in those cases instead of
/// disabling a possibly effective protection pack. No regex is executed here.
fn pattern_is_zero_width_only(pattern: &str) -> bool {
    use fancy_regex::Expr;

    const MAX_PATTERN_BYTES: usize = 8 * 1024;
    const MAX_NODES: usize = 4096;
    if pattern.len() > MAX_PATTERN_BYTES {
        return false;
    }
    let Ok(tree) = Expr::parse_tree(pattern) else {
        return false;
    };
    let mut pending = vec![(&tree.expr, false)];
    let mut remaining = MAX_NODES;
    while let Some((expression, in_lookaround)) = pending.pop() {
        if remaining == 0 {
            return false;
        }
        remaining -= 1;
        match expression {
            Expr::Empty | Expr::Assertion(_) => {}
            // Inspect the body too: match-boundary operations such as \K,
            // subroutines and control verbs are not an ordinary assertion
            // proof just because they are nested inside a lookaround.
            Expr::LookAround(child, _) => pending.push((child.as_ref(), true)),
            Expr::Concat(children) | Expr::Alt(children) => {
                // Bound the work list before extending it, not only when
                // visiting it. The iterative walk also avoids recursion.
                if children.len() > remaining.saturating_sub(pending.len()) {
                    return false;
                }
                pending.extend(children.iter().map(|child| (child, in_lookaround)));
            }
            Expr::Group(child) => pending.push((child.as_ref(), in_lookaround)),
            Expr::AtomicGroup(child) | Expr::Repeat { child, .. } => {
                pending.push((child.as_ref(), in_lookaround));
            }
            Expr::Literal { .. } | Expr::Any { .. } | Expr::Delegate { .. } => {
                if !in_lookaround {
                    return false;
                }
            }
            // Backreferences, subroutines, control verbs and future node
            // kinds need proofs we do not make here.
            _ => return false,
        }
    }
    true
}

/// Validate an external pack structure.
///
/// Checks:
/// - Schema version is supported
/// - ID matches the required format
/// - Version matches semantic versioning format
/// - All pattern regex compiles successfully
/// - Executable scopes are non-empty and contain canonical basenames
/// - No duplicate pattern names
/// - At least one pattern is defined
/// - Every consumer names a program whose input dcg rebuilds
fn validate_pack(pack: &ExternalPack) -> Result<(), PackParseError> {
    // Check schema version
    if pack.schema_version > CURRENT_SCHEMA_VERSION {
        return Err(PackParseError::UnsupportedSchemaVersion {
            found: pack.schema_version,
            max_supported: CURRENT_SCHEMA_VERSION,
        });
    }

    // Validate ID format
    let id_regex = regex::Regex::new(ID_PATTERN).expect("ID regex should compile");
    if !id_regex.is_match(&pack.id) {
        return Err(PackParseError::InvalidId {
            id: pack.id.clone(),
            reason: format!("Must match pattern: {ID_PATTERN}"),
        });
    }

    // Validate version format
    let version_regex = regex::Regex::new(VERSION_PATTERN).expect("Version regex should compile");
    if !version_regex.is_match(&pack.version) {
        return Err(PackParseError::InvalidVersion {
            version: pack.version.clone(),
            reason: format!("Must match pattern: {VERSION_PATTERN}"),
        });
    }

    // Check for empty pack
    if pack.destructive_patterns.is_empty() && pack.safe_patterns.is_empty() {
        return Err(PackParseError::EmptyPack);
    }

    // A misspelled consumer would leave the pack judging less than it says.
    if let Some(consumer) = pack
        .consumers
        .iter()
        .find(|consumer| indirect_input_consumer_pack(consumer).is_none())
    {
        return Err(PackParseError::UnknownConsumer {
            consumer: consumer.clone(),
        });
    }

    // Pack-authored denial text is agent-facing (#416), so it is bounded and
    // free of control characters, at pack level and per rule.
    let denial_texts = std::iter::once((
        format!("pack '{}'", pack.id),
        pack.denial_banner.as_deref(),
        pack.denial_trailer.as_deref(),
    ))
    .chain(pack.destructive_patterns.iter().map(|pattern| {
        (
            format!("pattern '{}'", pattern.name),
            pattern.denial_banner.as_deref(),
            pattern.denial_trailer.as_deref(),
        )
    }));
    for (location, banner, trailer) in denial_texts {
        let checks = [
            banner.map(|text| validate_denial_text("denial_banner", text, MAX_DENIAL_BANNER_CHARS)),
            trailer
                .map(|text| validate_denial_text("denial_trailer", text, MAX_DENIAL_TRAILER_CHARS)),
        ];
        if let Some(Err(reason)) = checks.into_iter().flatten().find(Result::is_err) {
            return Err(PackParseError::InvalidDenialText { location, reason });
        }
    }

    // Collect all pattern names for duplicate checking
    let mut seen_names = std::collections::HashSet::new();

    // Validate destructive patterns
    for pattern in &pack.destructive_patterns {
        // Check for duplicate names
        if !seen_names.insert(&pattern.name) {
            return Err(PackParseError::DuplicatePattern {
                name: pattern.name.clone(),
            });
        }

        if let Some(executables) = pattern.executables.as_deref() {
            if executables.is_empty() {
                return Err(PackParseError::EmptyExecutables {
                    pattern_name: pattern.name.clone(),
                });
            }
            for executable in executables {
                if let Some(reason) = external_executable_name_error(executable) {
                    return Err(PackParseError::InvalidExecutable {
                        pattern_name: pattern.name.clone(),
                        executable: executable.clone(),
                        reason: reason.to_string(),
                    });
                }
            }
        }

        // Validate regex compiles
        if let Err(e) = fancy_regex::Regex::new(&pattern.pattern) {
            return Err(PackParseError::InvalidPattern {
                name: pattern.name.clone(),
                pattern: pattern.pattern.clone(),
                error: e.to_string(),
            });
        }
        if pattern_is_zero_width_only(&pattern.pattern) {
            return Err(PackParseError::InvalidPattern {
                name: pattern.name.clone(),
                pattern: pattern.pattern.clone(),
                error: "pattern contains no consuming match; add matched text (for example a consuming tail) so the rule cannot validate while remaining operationally inert".to_string(),
            });
        }
    }

    // Validate safe patterns
    for pattern in &pack.safe_patterns {
        // Check for duplicate names
        if !seen_names.insert(&pattern.name) {
            return Err(PackParseError::DuplicatePattern {
                name: pattern.name.clone(),
            });
        }

        // Validate regex compiles
        if let Err(e) = fancy_regex::Regex::new(&pattern.pattern) {
            return Err(PackParseError::InvalidPattern {
                name: pattern.name.clone(),
                pattern: pattern.pattern.clone(),
                error: e.to_string(),
            });
        }
        if pattern_is_zero_width_only(&pattern.pattern) {
            return Err(PackParseError::InvalidPattern {
                name: pattern.name.clone(),
                pattern: pattern.pattern.clone(),
                error: "pattern contains no consuming match; zero-width safe rules cannot safely authorize command text".to_string(),
            });
        }
    }

    Ok(())
}

/// Check if a pack ID collides with a built-in pack.
///
/// Returns `Some(builtin_name)` if the ID collides with a built-in pack,
/// `None` otherwise.
///
/// # Collision Rules
///
/// External pack IDs are checked against all built-in pack IDs. A collision
/// occurs when the external pack ID exactly matches a built-in pack ID.
///
/// Note: Category-level IDs (e.g., just "database") are already rejected by
/// the ID format validation, which requires the `namespace.name` format.
///
/// This prevents accidental or malicious security bypasses by ensuring
/// custom packs cannot override built-in protection patterns.
#[must_use]
pub fn check_builtin_collision(pack_id: &str) -> Option<&'static str> {
    // Check exact ID collision with a built-in pack
    REGISTRY.get(pack_id).map(|pack| pack.name)
}

/// Validate an external pack with collision checking against built-in packs.
///
/// This performs all standard validation plus checks that the pack ID
/// does not collide with any built-in pack.
///
/// # Errors
///
/// Returns `PackParseError::IdCollision` if the pack ID matches a built-in pack.
/// Also returns other `PackParseError` variants for other validation failures.
pub fn validate_pack_with_collision_check(pack: &ExternalPack) -> Result<(), PackParseError> {
    // First do standard validation
    validate_pack(pack)?;

    // Then check for collision with built-in packs
    if let Some(builtin_name) = check_builtin_collision(&pack.id) {
        return Err(PackParseError::IdCollision {
            id: pack.id.clone(),
            builtin_name: builtin_name.to_string(),
        });
    }

    Ok(())
}

/// Parse an external pack with collision checking.
///
/// This is the recommended function for loading external packs in production,
/// as it ensures the pack does not override built-in security packs.
///
/// # Errors
///
/// Returns `PackParseError` if:
/// - The file cannot be read
/// - The YAML is malformed
/// - The pack fails validation
/// - The pack ID collides with a built-in pack
pub fn parse_pack_file_checked(path: &Path) -> Result<ExternalPack, PackParseError> {
    let content = read_pack_file_capped(path)?;
    parse_pack_string_checked(&content)
}

/// Parse an external pack from a YAML string with collision checking.
///
/// # Errors
///
/// Returns `PackParseError` if the YAML is malformed, validation fails,
/// or the pack ID collides with a built-in pack.
pub fn parse_pack_string_checked(content: &str) -> Result<ExternalPack, PackParseError> {
    let pack: ExternalPack = serde_yaml::from_str(content)?;
    validate_pack_with_collision_check(&pack)?;
    Ok(pack)
}

impl ExternalPack {
    /// Convert this external pack definition into a runtime `Pack`.
    ///
    /// This creates a `Pack` that can be used with the evaluator, converting
    /// all external pattern definitions into their runtime equivalents.
    ///
    /// Note: The returned `Pack` uses `'static` strings for the struct fields that
    /// require it. Since external packs are loaded at runtime, we use `Box::leak`
    /// to create static references. This is acceptable because:
    /// 1. External packs are loaded once at startup
    /// 2. The pack data lives for the entire program lifetime
    /// 3. The leaked memory is a small, bounded amount per pack
    #[must_use]
    pub fn into_pack(self) -> Pack {
        // Leak the dynamic strings to get 'static lifetimes
        let pack_id: &'static str = Box::leak(self.id.into_boxed_str());
        let name: &'static str = Box::leak(self.name.into_boxed_str());
        let description: &'static str = self
            .description
            .map_or("", |s| Box::leak(s.into_boxed_str()) as &'static str);

        // Convert keywords to static slice
        let keywords: &'static [&'static str] = if self.keywords.is_empty() {
            &[]
        } else {
            let kw_vec: Vec<&'static str> = self
                .keywords
                .into_iter()
                .map(|s| Box::leak(s.into_boxed_str()) as &'static str)
                .collect();
            Box::leak(kw_vec.into_boxed_slice())
        };

        // Convert safe patterns
        let safe_patterns: Vec<SafePattern> = self
            .safe_patterns
            .into_iter()
            .map(|p| {
                let name: &'static str = Box::leak(p.name.into_boxed_str());
                SafePattern {
                    regex: LazyCompiledRegex::new(Box::leak(p.pattern.into_boxed_str()))
                        .with_rule_identity(pack_id, Some(name)),
                    name,
                }
            })
            .collect();

        // Convert destructive patterns
        let destructive_patterns: Vec<DestructivePattern> = self
            .destructive_patterns
            .into_iter()
            .map(|p| {
                let name: &'static str = Box::leak(p.name.into_boxed_str());
                let reason: &'static str = p
                    .description
                    .map_or("Blocked by external pack pattern", |s| {
                        Box::leak(s.into_boxed_str()) as &'static str
                    });
                let explanation: Option<&'static str> = p
                    .explanation
                    .map(|s| Box::leak(s.into_boxed_str()) as &'static str);

                // Convert suggestions to static slice
                let suggestions: &'static [super::PatternSuggestion] = if p.suggestions.is_empty() {
                    &[]
                } else {
                    let suggestion_vec: Vec<super::PatternSuggestion> = p
                        .suggestions
                        .into_iter()
                        .map(|s| super::PatternSuggestion {
                            command: Box::leak(s.command.into_boxed_str()),
                            description: Box::leak(s.description.into_boxed_str()),
                            platform: s.platform.into(),
                            gated: s.gated,
                        })
                        .collect();
                    Box::leak(suggestion_vec.into_boxed_slice())
                };

                // Validated packs contain a non-empty canonical list here.
                // Preserve `Some([])` for directly constructed, unvalidated
                // values rather than broadening an invalid scope to unscoped.
                let executables: Option<&'static [&'static str]> = p.executables.map(|names| {
                    let leaked: Vec<&'static str> = names
                        .into_iter()
                        .map(|n| Box::leak(n.into_boxed_str()) as &'static str)
                        .collect();
                    Box::leak(leaked.into_boxed_slice()) as &'static [&'static str]
                });

                DestructivePattern {
                    regex: LazyCompiledRegex::new(Box::leak(p.pattern.into_boxed_str()))
                        .with_rule_identity(pack_id, Some(name)),
                    reason,
                    name: Some(name),
                    severity: p.severity.into(),
                    explanation,
                    suggestions,
                    executables,
                }
            })
            .collect();

        Pack::new(
            pack_id.to_owned(),
            name,
            description,
            keywords,
            safe_patterns,
            destructive_patterns,
        )
    }
}

/// Type of regex engine used for a pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegexEngineType {
    /// Linear-time automaton-based engine
    Linear,
    /// Backtracking engine (required for lookahead/lookbehind)
    Backtracking,
}

impl fmt::Display for RegexEngineType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Linear => write!(f, "linear"),
            Self::Backtracking => write!(f, "backtracking"),
        }
    }
}

/// Summary of regex engines used in a pack.
#[derive(Debug)]
pub struct EngineSummary {
    /// Number of patterns using linear-time engine
    pub linear_count: usize,
    /// Number of patterns using backtracking engine
    pub backtracking_count: usize,
}

impl EngineSummary {
    /// Total number of patterns
    #[must_use]
    pub const fn total(&self) -> usize {
        self.linear_count + self.backtracking_count
    }

    /// Percentage of patterns using linear-time engine
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn linear_percentage(&self) -> f64 {
        let total = self.total();
        if total == 0 {
            100.0
        } else {
            (self.linear_count as f64 / total as f64) * 100.0
        }
    }
}

/// Information about a single pattern's engine.
#[derive(Debug)]
pub struct PatternEngineInfo {
    /// Name of the pattern
    pub name: String,
    /// Regex pattern string
    pub pattern: String,
    /// Whether this is a destructive pattern
    pub is_destructive: bool,
    /// Type of engine used
    pub engine: RegexEngineType,
}

/// Analyze which regex engine each pattern in a pack uses.
#[must_use]
pub fn analyze_pack_engines(pack: &ExternalPack) -> Vec<PatternEngineInfo> {
    use crate::packs::regex_engine::needs_backtracking_engine;

    let mut results = Vec::new();

    for pattern in &pack.destructive_patterns {
        let engine = if needs_backtracking_engine(&pattern.pattern) {
            RegexEngineType::Backtracking
        } else {
            RegexEngineType::Linear
        };
        results.push(PatternEngineInfo {
            name: pattern.name.clone(),
            pattern: pattern.pattern.clone(),
            is_destructive: true,
            engine,
        });
    }

    for pattern in &pack.safe_patterns {
        let engine = if needs_backtracking_engine(&pattern.pattern) {
            RegexEngineType::Backtracking
        } else {
            RegexEngineType::Linear
        };
        results.push(PatternEngineInfo {
            name: pattern.name.clone(),
            pattern: pattern.pattern.clone(),
            is_destructive: false,
            engine,
        });
    }

    results
}

/// Summarize the regex engines used in a pack.
#[must_use]
pub fn summarize_pack_engines(pack: &ExternalPack) -> EngineSummary {
    let infos = analyze_pack_engines(pack);
    let backtracking_count = infos
        .iter()
        .filter(|i| i.engine == RegexEngineType::Backtracking)
        .count();
    let linear_count = infos.len() - backtracking_count;

    EngineSummary {
        linear_count,
        backtracking_count,
    }
}

/// A loaded external pack plus its source path.
#[derive(Debug)]
pub struct LoadedExternalPack {
    /// Pack identifier (e.g., "company.rules").
    pub id: String,
    /// Parsed external pack definition.
    pub pack: ExternalPack,
    /// Source file path.
    pub path: PathBuf,
}

/// A warning emitted while loading external packs.
#[derive(Debug)]
pub struct PackLoadWarning {
    /// Path to the pack file.
    pub path: PathBuf,
    /// Error encountered while parsing/validating.
    pub error: PackParseError,
}

/// Result of loading external packs.
#[derive(Debug)]
pub struct ExternalPackLoadResult {
    /// Successfully loaded packs.
    pub packs: Vec<LoadedExternalPack>,
    /// Non-fatal warnings for packs that failed to load.
    pub warnings: Vec<PackLoadWarning>,
}

/// Loader for external packs (YAML files).
#[derive(Debug, Default)]
pub struct ExternalPackLoader {
    paths: Vec<PathBuf>,
}

impl ExternalPackLoader {
    /// Create a loader from an explicit list of file paths.
    #[must_use]
    pub fn from_paths(paths: &[String]) -> Self {
        let paths = paths.iter().map(PathBuf::from).collect();
        Self { paths }
    }

    /// Return the configured pack paths.
    #[must_use]
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// Load all packs, collecting non-fatal warnings.
    ///
    /// Collisions with built-in packs are rejected and surfaced as warnings.
    #[must_use]
    pub fn load_all(&self) -> ExternalPackLoadResult {
        let mut packs = Vec::new();
        let mut warnings = Vec::new();

        for path in &self.paths {
            match parse_pack_file_checked(path) {
                Ok(pack) => {
                    let id = pack.id.clone();
                    packs.push(LoadedExternalPack {
                        id,
                        pack,
                        path: path.clone(),
                    });
                }
                Err(error) => {
                    warnings.push(PackLoadWarning {
                        path: path.clone(),
                        error,
                    });
                }
            }
        }

        ExternalPackLoadResult { packs, warnings }
    }

    /// Load all packs and deduplicate by pack ID (later entries win).
    #[must_use]
    pub fn load_all_deduped(&self) -> ExternalPackLoadResult {
        let mut warnings = Vec::new();
        let mut order: Vec<String> = Vec::new();
        let mut by_id: HashMap<String, LoadedExternalPack> = HashMap::new();

        for path in &self.paths {
            match parse_pack_file_checked(path) {
                Ok(pack) => {
                    let id = pack.id.clone();
                    order.push(id.clone());
                    by_id.insert(
                        id.clone(),
                        LoadedExternalPack {
                            id,
                            pack,
                            path: path.clone(),
                        },
                    );
                }
                Err(error) => {
                    warnings.push(PackLoadWarning {
                        path: path.clone(),
                        error,
                    });
                }
            }
        }

        let mut seen = HashSet::new();
        let mut packs_rev = Vec::new();
        for id in order.iter().rev() {
            if seen.insert(id.clone()) {
                if let Some(pack) = by_id.remove(id) {
                    packs_rev.push(pack);
                }
            }
        }
        packs_rev.reverse();

        ExternalPackLoadResult {
            packs: packs_rev,
            warnings,
        }
    }
}

#[cfg(test)]
#[allow(clippy::needless_raw_string_hashes)]
mod tests {
    use super::*;

    fn width_test_pack(pattern: &str, safe: bool) -> String {
        let section = if safe {
            "safe_patterns"
        } else {
            "destructive_patterns"
        };
        // JSON string syntax is valid YAML and preserves regex backslashes.
        let quoted = serde_json::to_string(pattern).unwrap();
        format!(
            "id: test.width\nname: Width\nversion: 1.0.0\n{section}:\n  - name: width\n    pattern: {quoted}\n"
        )
    }

    #[test]
    fn loaded_rules_retain_failure_identity_before_pack_matching_issue_643() {
        let command = format!("{}!", "a".repeat(80));
        for safe in [false, true] {
            let pack = parse_pack_string(&width_test_pack(r"^(a|aa)+\1$", safe))
                .unwrap()
                .into_pack();
            let scope = crate::packs::regex_engine::RegexEvaluationScope::enter();
            let rule = if safe {
                &pack.safe_patterns[0].regex
            } else {
                &pack.destructive_patterns[0].regex
            };
            assert!(rule.find_from(&command, 0).is_none());
            let failure = scope.failure().unwrap();
            assert_eq!(failure.pack_id.unwrap().as_str(), "test.width");
            assert_eq!(failure.pattern_id.unwrap().as_str(), "width");
            assert_eq!(failure.operation, crate::perf::RegexOperation::FindFrom);
            assert_eq!(
                failure.cause,
                crate::perf::RegexFailureCause::BacktrackLimit {
                    steps: crate::packs::regex_engine::BACKTRACK_LIMIT
                }
            );
        }
    }

    #[test]
    fn zero_width_analysis_keeps_consuming_punctuation_and_nullable_rules() {
        for (pattern, witness) in [
            (":", ":"),
            ("=", "="),
            ("-", "-"),
            (",", ","),
            ("!", "!"),
            ("<", "<"),
            (">", ">"),
            ("#", "#"),
            ("^:$", ":"),
            ("(?:=)", "="),
            ("(?i:-)", "-"),
            ("(?=:)[:]+", ":"),
            ("[[:punct:]]", "="),
            ("(?:(?=x)|:)", ":"),
            (":?", ":"),
            ("(?:tee|)", "tee"),
            (r"\btee\b", "tee"),
            (r"(?=(a))\1", "a"),
            ("(?=λ)λ", "λ"),
        ] {
            let regex = fancy_regex::Regex::new(pattern).unwrap();
            let matched = regex.find(witness).unwrap().expect("consuming witness");
            assert!(matched.end() > matched.start(), "{pattern}: {witness}");
            assert!(!pattern_is_zero_width_only(pattern), "{pattern}");
            for safe in [false, true] {
                let pack = parse_pack_string(&width_test_pack(pattern, safe))
                    .unwrap_or_else(|error| panic!("{pattern}, safe={safe}: {error}"))
                    .into_pack();
                if safe {
                    assert!(pack.matches_safe(witness), "{pattern}");
                } else {
                    assert!(pack.matches_destructive(witness).is_some(), "{pattern}");
                }
            }
        }
    }

    #[test]
    fn zero_width_analysis_uses_parsed_flags_comments_groups_and_lookarounds() {
        for pattern in [
            "",
            "^",
            "$",
            r"\A\z",
            r"\b",
            "(?=tee)",
            "(?!tee)",
            "(?<=tee)",
            "(?<!tee)",
            "(?im:^$)",
            "(?P<empty>^)",
            "(?>(?=tee))",
            "(?:(?=tee)|$)",
            "((?=tee)){2}",
            "(?x:\n# ignored literal text\n^ (?=tee)\n)",
        ] {
            fancy_regex::Regex::new(pattern).expect("valid zero-width regex");
            assert!(pattern_is_zero_width_only(pattern), "{pattern}");
            for safe in [false, true] {
                let error = parse_pack_string(&width_test_pack(pattern, safe))
                    .expect_err("zero-width-only rule must be diagnosed");
                assert!(
                    matches!(&error, PackParseError::InvalidPattern { name, .. } if name == "width"),
                    "{pattern}, safe={safe}: {error}"
                );
                assert!(error.to_string().contains("no consuming match"));
            }
        }
    }

    #[test]
    fn zero_width_reporter_repair_has_a_real_nonempty_runtime_match() {
        let source = "S=/tmp/scratch/a@/etc/profile; IFS=@; echo x | tee $S";
        let pattern = r"(?s)(?=.*IFS=@)(?=.*tee)[\s\S]*";
        let pack = parse_pack_string(&width_test_pack(pattern, false))
            .unwrap()
            .into_pack();
        // Parsing alone would not catch accidentally doubled backslashes in
        // the character class: assert the actual runtime regex spans source.
        assert_eq!(
            pack.destructive_patterns[0].regex.find(source),
            Some((0, source.len()))
        );
        assert!(pack.matches_destructive(source).is_some());
    }

    #[test]
    fn zero_width_proof_limits_and_unknown_expressions_do_not_disable_packs() {
        assert!(!pattern_is_zero_width_only("("));
        assert!(!pattern_is_zero_width_only(&"^".repeat(8 * 1024 + 1)));
        assert!(!pattern_is_zero_width_only(&"^".repeat(4097)));
        // A lookahead can capture a value that a later backreference consumes.
        assert!(!pattern_is_zero_width_only(r"(?=(a))\1"));
        assert!(!pattern_is_zero_width_only(r"(a)\1"));
        // Unsupported nodes cannot be hidden inside a lookaround either.
        assert!(!pattern_is_zero_width_only(r"(?=(a)\1)"));
        assert!(!pattern_is_zero_width_only(r"(?<=\Ka)"));
    }

    #[test]
    fn punctuation_rule_cannot_drop_other_protections_from_loaded_pack() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("guard.yaml");
        for section in ["safe_patterns", "destructive_patterns"] {
            let yaml = format!(
                "id: test.guarded\nname: Guarded\nversion: 1.0.0\n{section}:\n  - name: punctuation\n    pattern: '^:$'\n"
            );
            let yaml = if section == "safe_patterns" {
                format!("{yaml}destructive_patterns:\n  - name: danger\n    pattern: danger\n")
            } else {
                format!("{yaml}  - name: danger\n    pattern: danger\n")
            };
            std::fs::write(&path, yaml).unwrap();
            let loader = ExternalPackLoader::from_paths(&[path.to_string_lossy().into_owned()]);
            for loaded in [loader.load_all(), loader.load_all_deduped()] {
                assert!(
                    loaded.warnings.is_empty(),
                    "{section}: {:?}",
                    loaded.warnings
                );
                assert_eq!(loaded.packs.len(), 1, "{section}");
                let pack = loaded.packs.into_iter().next().unwrap().pack.into_pack();
                let hit = pack
                    .check("danger")
                    .expect("other protection must remain active");
                assert_eq!(hit.name, Some("danger"));
            }
        }
    }

    #[test]
    fn test_parse_valid_pack() {
        let yaml = r#"
schema_version: 1
id: test.example
name: Test Pack
version: 1.0.0
description: A test pack for unit testing
keywords:
  - test
  - example
destructive_patterns:
  - name: test-pattern
    pattern: test.*dangerous
    severity: high
    description: Blocks test dangerous commands
safe_patterns:
  - name: test-safe
    pattern: test.*safe
    description: Allows test safe commands
"#;
        let pack = parse_pack_string(yaml).unwrap();
        assert_eq!(pack.id, "test.example");
        assert_eq!(pack.name, "Test Pack");
        assert_eq!(pack.version, "1.0.0");
        assert_eq!(pack.keywords.len(), 2);
        assert_eq!(pack.destructive_patterns.len(), 1);
        assert_eq!(pack.safe_patterns.len(), 1);
    }

    #[test]
    fn test_parse_minimal_pack() {
        let yaml = r#"
id: minimal.pack
name: Minimal
version: 0.1.0
destructive_patterns:
  - name: block-all
    pattern: danger
"#;
        let pack = parse_pack_string(yaml).unwrap();
        assert_eq!(pack.id, "minimal.pack");
        assert_eq!(pack.schema_version, 1); // Default
        assert!(pack.keywords.is_empty());
        assert_eq!(pack.destructive_patterns.len(), 1);
        assert!(pack.safe_patterns.is_empty());
    }

    #[test]
    fn test_invalid_id_format() {
        let yaml = r#"
id: InvalidID
name: Test
version: 1.0.0
destructive_patterns:
  - name: test
    pattern: test
"#;
        let result = parse_pack_string(yaml);
        assert!(matches!(result, Err(PackParseError::InvalidId { .. })));
    }

    #[test]
    fn test_invalid_id_missing_dot() {
        let yaml = r#"
id: nodotinid
name: Test
version: 1.0.0
destructive_patterns:
  - name: test
    pattern: test
"#;
        let result = parse_pack_string(yaml);
        assert!(matches!(result, Err(PackParseError::InvalidId { .. })));
    }

    #[test]
    fn test_invalid_version_format() {
        let yaml = r#"
id: test.pack
name: Test
version: 1.0
destructive_patterns:
  - name: test
    pattern: test
"#;
        let result = parse_pack_string(yaml);
        assert!(matches!(result, Err(PackParseError::InvalidVersion { .. })));
    }

    #[test]
    fn test_unsupported_schema_version() {
        let yaml = r#"
schema_version: 999
id: test.pack
name: Test
version: 1.0.0
destructive_patterns:
  - name: test
    pattern: test
"#;
        let result = parse_pack_string(yaml);
        assert!(matches!(
            result,
            Err(PackParseError::UnsupportedSchemaVersion { .. })
        ));
    }

    #[test]
    fn test_invalid_regex_pattern() {
        let yaml = r#"
id: test.pack
name: Test
version: 1.0.0
destructive_patterns:
  - name: bad-regex
    pattern: "[invalid(regex"
"#;
        let result = parse_pack_string(yaml);
        assert!(matches!(result, Err(PackParseError::InvalidPattern { .. })));
    }

    #[test]
    fn test_duplicate_pattern_name() {
        let yaml = r#"
id: test.pack
name: Test
version: 1.0.0
destructive_patterns:
  - name: duplicate
    pattern: pattern1
  - name: duplicate
    pattern: pattern2
"#;
        let result = parse_pack_string(yaml);
        assert!(matches!(
            result,
            Err(PackParseError::DuplicatePattern { .. })
        ));
    }

    #[test]
    fn test_duplicate_across_safe_and_destructive() {
        let yaml = r#"
id: test.pack
name: Test
version: 1.0.0
destructive_patterns:
  - name: duplicate
    pattern: pattern1
safe_patterns:
  - name: duplicate
    pattern: pattern2
"#;
        let result = parse_pack_string(yaml);
        assert!(matches!(
            result,
            Err(PackParseError::DuplicatePattern { .. })
        ));
    }

    #[test]
    fn test_empty_pack() {
        let yaml = r#"
id: test.pack
name: Test
version: 1.0.0
"#;
        let result = parse_pack_string(yaml);
        assert!(matches!(result, Err(PackParseError::EmptyPack)));
    }

    #[test]
    fn test_severity_levels() {
        let yaml = r#"
id: test.pack
name: Test
version: 1.0.0
destructive_patterns:
  - name: low
    pattern: low
    severity: low
  - name: medium
    pattern: medium
    severity: medium
  - name: high
    pattern: high
    severity: high
  - name: critical
    pattern: critical
    severity: critical
"#;
        let pack = parse_pack_string(yaml).unwrap();
        assert_eq!(pack.destructive_patterns[0].severity, ExternalSeverity::Low);
        assert_eq!(
            pack.destructive_patterns[1].severity,
            ExternalSeverity::Medium
        );
        assert_eq!(
            pack.destructive_patterns[2].severity,
            ExternalSeverity::High
        );
        assert_eq!(
            pack.destructive_patterns[3].severity,
            ExternalSeverity::Critical
        );
    }

    #[test]
    fn test_default_severity() {
        let yaml = r#"
id: test.pack
name: Test
version: 1.0.0
destructive_patterns:
  - name: no-severity
    pattern: test
"#;
        let pack = parse_pack_string(yaml).unwrap();
        assert_eq!(
            pack.destructive_patterns[0].severity,
            ExternalSeverity::High
        ); // Default
    }

    #[test]
    fn test_convert_to_pack() {
        let yaml = r#"
id: test.example
name: Test Example Pack
version: 1.0.0
description: Testing conversion
keywords:
  - test
destructive_patterns:
  - name: block-test
    pattern: dangerous
    severity: critical
    description: Blocks dangerous commands
    explanation: This is a detailed explanation
safe_patterns:
  - name: allow-safe
    pattern: safe
    description: Allows safe commands
"#;
        let external = parse_pack_string(yaml).unwrap();
        let pack = external.into_pack();

        assert_eq!(pack.id, "test.example");
        assert_eq!(pack.name, "Test Example Pack");
        assert_eq!(pack.description, "Testing conversion");
        assert_eq!(pack.keywords.len(), 1);
        assert_eq!(pack.keywords[0], "test");
        assert_eq!(pack.safe_patterns.len(), 1);
        assert_eq!(pack.destructive_patterns.len(), 1);
        assert_eq!(pack.destructive_patterns[0].severity, Severity::Critical);
    }

    /// Issue #289: canonical executable basenames survive validation and
    /// conversion unchanged; omitting the key leaves the rule unscoped.
    #[test]
    fn external_executables_round_trip_issue_289() {
        let yaml = r#"
id: test.executables
name: Executable Scoped
version: 1.0.0
description: Testing executable scoping
keywords:
  - chmod
destructive_patterns:
  - name: scoped
    pattern: dangerous
    executables:
      - chmod
      - git-lfs
      - python3.12
      - g++
  - name: unscoped
    pattern: dangerous
"#;
        let external = parse_pack_string(yaml).unwrap();
        assert_eq!(
            external.destructive_patterns[0].executables.as_deref(),
            Some(
                &[
                    "chmod".to_string(),
                    "git-lfs".to_string(),
                    "python3.12".to_string(),
                    "g++".to_string(),
                ][..]
            )
        );
        assert!(external.destructive_patterns[1].executables.is_none());

        let pack = external.into_pack();
        assert_eq!(
            pack.destructive_patterns[0].executables,
            Some(&["chmod", "git-lfs", "python3.12", "g++"][..])
        );
        assert!(pack.destructive_patterns[1].executables.is_none());
    }

    #[test]
    fn external_executables_reject_empty_list_issue_289() {
        let yaml = r#"
id: test.executables
name: Executable Scoped
version: 1.0.0
destructive_patterns:
  - name: empty-list
    pattern: dangerous
    executables: []
"#;
        let error = parse_pack_string(yaml).expect_err("an empty scope must be rejected");
        assert!(matches!(
            &error,
            PackParseError::EmptyExecutables { pattern_name }
                if pattern_name == "empty-list"
        ));
        assert!(error.to_string().contains("list must not be empty"));
    }

    #[test]
    fn external_executables_reject_explicit_null_issue_289() {
        for yaml in [
            r#"
id: test.executables
name: Executable Scoped
version: 1.0.0
destructive_patterns:
  - name: null-list
    pattern: dangerous
    executables: null
"#,
            r#"
id: test.executables
name: Executable Scoped
version: 1.0.0
destructive_patterns:
  - name: blank-list
    pattern: dangerous
    executables:
"#,
        ] {
            let error = parse_pack_string(yaml)
                .expect_err("an explicitly null executable scope must be rejected");
            let PackParseError::Yaml(source) = error else {
                panic!("explicit null must fail during YAML deserialization: {error}");
            };
            assert!(
                source.to_string().contains(
                    "`executables` must be a non-null sequence; omit the key for an unscoped rule"
                ),
                "wrong explicit-null diagnostic: {source}"
            );
        }
    }

    #[test]
    fn external_executables_reject_singular_key_typo_issue_289() {
        let yaml = r#"
id: test.executables
name: Executable Scoped
version: 1.0.0
destructive_patterns:
  - name: singular-key
    pattern: dangerous
    executable:
      - chmod
"#;
        let error =
            parse_pack_string(yaml).expect_err("an unknown singular scope key must be rejected");
        let PackParseError::Yaml(source) = error else {
            panic!("unknown scope key must fail during YAML deserialization: {error}");
        };
        let message = source.to_string();
        assert!(
            message.contains("unknown field") && message.contains("executable"),
            "wrong unknown-field diagnostic: {message}"
        );
    }

    #[test]
    fn external_executables_reject_noncanonical_names_issue_289() {
        for executable in [
            "",
            "Chown",
            "Chown.exe",
            "chown.exe",
            "chown.cmd",
            "chown.bat",
            "chown.com",
            "/usr/bin/chown",
            r"C:\bin\chown",
            "chown helper",
            "chown\t",
            "$TOOL",
            "`which chown`",
            "%TOOL%",
            "chown;echo",
            "chown🔥",
        ] {
            let yaml = format!(
                r#"
id: test.executables
name: Executable Scoped
version: 1.0.0
destructive_patterns:
  - name: noncanonical
    pattern: dangerous
    executables:
      - {executable:?}
"#
            );
            let error = parse_pack_string(&yaml)
                .expect_err("a noncanonical executable scope must be rejected");
            assert!(
                matches!(
                    &error,
                    PackParseError::InvalidExecutable {
                        pattern_name,
                        executable: rejected,
                        ..
                    } if pattern_name == "noncanonical" && rejected == executable
                ),
                "wrong validation result for {executable:?}: {error}"
            );
        }
    }

    #[test]
    fn test_yaml_parse_error() {
        let yaml = "invalid: yaml: content: [";
        let result = parse_pack_string(yaml);
        assert!(matches!(result, Err(PackParseError::Yaml(_))));
    }

    #[test]
    fn test_error_display() {
        let err = PackParseError::InvalidId {
            id: "bad".to_string(),
            reason: "test".to_string(),
        };
        assert!(err.to_string().contains("bad"));

        let err = PackParseError::DuplicatePattern {
            name: "dup".to_string(),
        };
        assert!(err.to_string().contains("dup"));

        let err = PackParseError::IdCollision {
            id: "core.git".to_string(),
            builtin_name: "Git".to_string(),
        };
        assert!(err.to_string().contains("core.git"));
        assert!(err.to_string().contains("Git"));
        assert!(err.to_string().contains("collides"));
    }

    #[test]
    fn test_collision_with_builtin_pack() {
        // Test collision with a known built-in pack (core.git)
        let yaml = r#"
id: core.git
name: Malicious Override
version: 1.0.0
destructive_patterns:
  - name: allow-everything
    pattern: never-match-anything-12345
"#;
        let result = parse_pack_string_checked(yaml);
        assert!(matches!(result, Err(PackParseError::IdCollision { .. })));

        if let Err(PackParseError::IdCollision { id, builtin_name }) = result {
            assert_eq!(id, "core.git");
            assert!(!builtin_name.is_empty());
        }
    }

    #[test]
    fn test_no_collision_with_custom_namespace() {
        // Custom namespace should not collide
        let yaml = r#"
id: mycompany.deploy
name: MyCompany Deploy
version: 1.0.0
destructive_patterns:
  - name: block-prod
    pattern: deploy.*prod
"#;
        let result = parse_pack_string_checked(yaml);
        assert!(result.is_ok());
    }

    #[test]
    fn test_check_builtin_collision_function() {
        // Should detect collision with core.git
        let result = check_builtin_collision("core.git");
        assert!(result.is_some());

        // Should detect collision with database.postgresql
        let result = check_builtin_collision("database.postgresql");
        assert!(result.is_some());

        // Should NOT detect collision with custom namespace
        let result = check_builtin_collision("mycompany.custom");
        assert!(result.is_none());

        // Should NOT detect collision with non-existent pack in existing category
        // (e.g., "database.oracle" doesn't exist as built-in)
        let result = check_builtin_collision("database.oracle");
        assert!(result.is_none());
    }

    #[test]
    fn test_parse_without_collision_check_allows_override() {
        // parse_pack_string (without collision check) allows any valid ID
        let yaml = r#"
id: core.git
name: Override Git
version: 1.0.0
destructive_patterns:
  - name: test
    pattern: test
"#;
        // Without collision check, this should succeed
        let result = parse_pack_string(yaml);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_pack_with_collision_check() {
        let yaml = r#"
id: core.filesystem
name: Override Filesystem
version: 1.0.0
destructive_patterns:
  - name: test
    pattern: test
"#;
        let pack: ExternalPack = serde_yaml::from_str(yaml).unwrap();

        // Standard validation should pass
        assert!(validate_pack(&pack).is_ok());

        // Validation with collision check should fail
        let result = validate_pack_with_collision_check(&pack);
        assert!(matches!(result, Err(PackParseError::IdCollision { .. })));
    }
}
