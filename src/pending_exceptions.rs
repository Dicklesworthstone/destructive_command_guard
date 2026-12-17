//! Pending exception store for allow-once short-code flow.
//!
//! This module provides a small JSONL-backed record store that is:
//! - Append-friendly for concurrent hooks
//! - Deterministic in serialization
//! - Fail-closed for invalid grants (corrupt or out-of-policy lines are skipped)

use chrono::{DateTime, Duration, Utc};
#[cfg(not(target_family = "wasm"))]
use fs2::FileExt;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use std::fmt::Write as FmtWrite;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::config::resolve_config_path_value;
use crate::logging::{
    RedactionConfig, RedactionMode, redact_command, redact_metadata, redact_reason,
};

/// wasm32-wasip1 has no advisory file locks, so fs2 cannot build there. The
/// browser engine never opens this store, but the module must still compile;
/// a lock that is never granted makes any attempt degrade as it does under
/// contention, never write unlocked.
#[cfg(target_family = "wasm")]
trait FileExt {
    fn lock_exclusive(&self) -> io::Result<()>;
    fn try_lock_exclusive(&self) -> io::Result<()>;
}

#[cfg(target_family = "wasm")]
impl FileExt for File {
    fn lock_exclusive(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn try_lock_exclusive(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Environment override for pending exceptions file path.
pub const ENV_PENDING_EXCEPTIONS_PATH: &str = "DCG_PENDING_EXCEPTIONS_PATH";
/// Environment override for allow-once entries file path.
pub const ENV_ALLOW_ONCE_PATH: &str = "DCG_ALLOW_ONCE_PATH";
/// Environment override for the allow-once consumption ledger (#700).
pub const ENV_ALLOW_ONCE_CONSUMED_PATH: &str = "DCG_ALLOW_ONCE_CONSUMED_PATH";
/// Optional HMAC secret for short-code hardening.
/// When set, codes cannot be forged without knowing the secret.
pub const ENV_ALLOW_ONCE_SECRET: &str = "DCG_ALLOW_ONCE_SECRET";

const PENDING_EXCEPTIONS_FILE: &str = "pending_exceptions.jsonl";
const ALLOW_ONCE_FILE: &str = "allow_once.jsonl";
const ALLOW_ONCE_CONSUMED_FILE: &str = "allow_once_consumed.jsonl";
const SCHEMA_VERSION: u32 = 1;
const EXPIRY_HOURS: i64 = 24;

/// Scope kind for allow-once entries.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AllowOnceScopeKind {
    Cwd,
    Project,
}

/// A stored pending exception record (JSONL line).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingExceptionRecord {
    pub schema_version: u32,
    pub short_code: String,
    pub full_hash: String,
    pub created_at: String,
    pub expires_at: String,
    pub cwd: String,
    pub command_raw: String,
    pub command_redacted: String,
    pub reason: String,
    pub single_use: bool,
    pub consumed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// A stored allow-once entry (JSONL line).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllowOnceEntry {
    pub schema_version: u32,
    pub source_short_code: String,
    pub source_full_hash: String,
    pub created_at: String,
    pub expires_at: String,
    pub scope_kind: AllowOnceScopeKind,
    pub scope_path: String,
    pub command_raw: String,
    pub command_redacted: String,
    pub reason: String,
    pub single_use: bool,
    pub consumed_at: Option<String>,
    #[serde(default)]
    pub force_allow_config: bool,
}

impl AllowOnceEntry {
    #[must_use]
    pub fn from_pending(
        pending: &PendingExceptionRecord,
        now: DateTime<Utc>,
        scope_kind: AllowOnceScopeKind,
        scope_path: &str,
        single_use: bool,
        force_allow_config: bool,
        redaction: &RedactionConfig,
    ) -> Self {
        let created_at = format_timestamp(now);
        let expires_at = format_timestamp(now + Duration::hours(EXPIRY_HOURS));

        Self {
            schema_version: SCHEMA_VERSION,
            source_short_code: pending.short_code.clone(),
            source_full_hash: pending.full_hash.clone(),
            created_at,
            expires_at,
            scope_kind,
            scope_path: scope_path.to_string(),
            command_raw: pending.command_raw.clone(),
            command_redacted: redact_for_pending(&pending.command_raw, redaction),
            reason: pending.reason.clone(),
            single_use,
            consumed_at: None,
            force_allow_config,
        }
    }

    #[must_use]
    pub const fn is_consumed(&self) -> bool {
        self.consumed_at.is_some()
    }

    #[must_use]
    pub fn matches_scope(&self, cwd: &Path) -> bool {
        let (Some(scope_path), Some(cwd)) = (self.valid_scope_path(), canonical_directory(cwd))
        else {
            return false;
        };
        match self.scope_kind {
            AllowOnceScopeKind::Cwd => cwd == scope_path,
            // Comparing nearest repository roots also excludes nested repos
            // and submodules. A lexical prefix alone includes `..` and
            // symlink escapes, and accepts a forged scope of `/` (#610).
            AllowOnceScopeKind::Project => {
                cwd.starts_with(&scope_path)
                    && crate::config::find_repo_root(&cwd, crate::config::REPO_ROOT_SEARCH_MAX_HOPS)
                        .as_ref()
                        == Some(&scope_path)
            }
        }
    }

    fn valid_scope_path(&self) -> Option<PathBuf> {
        let scope = canonical_directory(Path::new(&self.scope_path))?;
        if self.scope_kind == AllowOnceScopeKind::Project
            && (scope.parent().is_none() || !is_project_root(&scope))
        {
            return None;
        }
        Some(scope)
    }
}

fn canonical_directory(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() || !path.is_dir() {
        return None;
    }
    path.canonicalize().ok()
}

fn is_project_root(path: &Path) -> bool {
    // Git worktrees and submodules use a .git file instead of a directory.
    let marker = path.join(".git");
    marker.is_dir() || marker.is_file()
}

/// Derive the scope from the blocked command's directory, never the directory
/// where an approval happens to be redeemed. Unresolvable directories cannot
/// safely authorize a command.
pub(crate) fn resolve_allow_once_scope(cwd: &Path) -> Option<(AllowOnceScopeKind, PathBuf)> {
    let cwd = canonical_directory(cwd)?;
    match crate::config::find_repo_root(&cwd, crate::config::REPO_ROOT_SEARCH_MAX_HOPS) {
        Some(root) if root.parent().is_some() && is_project_root(&root) => {
            Some((AllowOnceScopeKind::Project, root))
        }
        Some(_) => None,
        None => Some((AllowOnceScopeKind::Cwd, cwd)),
    }
}

impl PendingExceptionRecord {
    #[must_use]
    pub fn new(
        timestamp: DateTime<Utc>,
        cwd: &str,
        command_raw: &str,
        reason: &str,
        redaction: &RedactionConfig,
        single_use: bool,
        source: Option<String>,
    ) -> Self {
        let created_at = format_timestamp(timestamp);
        let expires_at = format_timestamp(timestamp + Duration::hours(EXPIRY_HOURS));
        let full_hash = compute_full_hash(&created_at, cwd, command_raw);
        let short_code = short_code_from_hash(&full_hash);
        let command_redacted = redact_for_pending(command_raw, redaction);

        Self {
            schema_version: SCHEMA_VERSION,
            short_code,
            full_hash,
            created_at,
            expires_at,
            cwd: cwd.to_string(),
            command_raw: command_raw.to_string(),
            command_redacted,
            reason: reason.to_string(),
            single_use,
            consumed_at: None,
            source,
        }
    }

    #[must_use]
    pub const fn is_consumed(&self) -> bool {
        self.consumed_at.is_some()
    }
}

/// Persistence budget for the hook deny path (issue #291).
///
/// Recording a block used to acquire the store's exclusive lock with an
/// unbounded blocking wait BEFORE the protocol denial was emitted, so a
/// contended or wedged store could delay the denial past the agent's hook
/// window (cf. #183). Callers on the deny path pass this budget instead:
/// lock acquisition is bounded by `lock_wait`, and store maintenance
/// (prune rewrites / archive rotation) is skipped when `allow_maintenance`
/// is false because the evaluation deadline is nearly exhausted.
#[derive(Debug, Clone, Copy)]
pub struct PersistBudget {
    /// Maximum time to wait for the exclusive store lock.
    pub lock_wait: std::time::Duration,
    /// Whether prune/rotate rewrites may run this invocation.
    ///
    /// This is the caller's estimate taken BEFORE the (up to `lock_wait`)
    /// lock acquisition. Supply `maintenance_recheck` so the decision is
    /// re-derived from the live deadline once the lock is actually held —
    /// otherwise a budget measured before a 150ms wait can authorize a
    /// full-store rewrite with nothing left to pay for it.
    pub allow_maintenance: bool,
    /// Re-evaluation of `allow_maintenance` against the caller's deadline,
    /// applied after the store lock is acquired.
    pub maintenance_recheck: Option<MaintenanceRecheck>,
}

/// Deadline-driven re-evaluation of [`PersistBudget::allow_maintenance`].
///
/// Maintenance is permitted only while the deadline still has at least
/// `min_budget` left at the moment the store lock is held.
#[derive(Debug, Clone, Copy)]
pub struct MaintenanceRecheck {
    /// The caller's evaluation deadline.
    pub deadline: crate::perf::Deadline,
    /// Remaining budget required for maintenance to be worth starting.
    pub min_budget: std::time::Duration,
}

impl MaintenanceRecheck {
    /// Whether maintenance still fits in the remaining budget.
    #[must_use]
    pub fn allows_maintenance(&self) -> bool {
        self.deadline
            .remaining()
            .is_some_and(|remaining| remaining > self.min_budget)
    }
}

/// Soft watermark above which store maintenance runs regardless of the
/// caller's deadline budget.
///
/// Rotation/pruning only ever runs from a `record_block*` call, and the hook
/// deny path — the only production caller — routinely arrives with too little
/// budget to authorize it (issue #291). Left alone, a store under sustained
/// deny pressure would never rotate, grow to `MAX_PENDING_BYTES`, and then
/// silently stop issuing allow-once codes forever (the hard cap refuses every
/// new entry). Above this watermark maintenance is therefore forced: paying
/// one bounded rewrite occasionally is strictly better than losing allow-once
/// issuance permanently.
pub(crate) const PENDING_MAINTENANCE_WATERMARK_BYTES: u64 = MAX_PENDING_BYTES / 2;

/// Maintenance stats produced while loading/pruning.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct PendingMaintenance {
    pub pruned_expired: usize,
    pub pruned_consumed: usize,
    /// Malformed JSON or records that violate the authorization invariants.
    pub parse_errors: usize,
    /// A read failure prevents granting from or rewriting a partial snapshot.
    pub read_errors: usize,
}

impl PendingMaintenance {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pruned_expired == 0
            && self.pruned_consumed == 0
            && self.parse_errors == 0
            && self.read_errors == 0
    }

    const fn should_rewrite(&self) -> bool {
        self.read_errors == 0 && !self.is_empty()
    }
}

/// Pending exception store wrapper.
#[derive(Debug, Clone)]
pub struct PendingExceptionStore {
    path: PathBuf,
}

impl PendingExceptionStore {
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Resolve the default path: `DCG_PENDING_EXCEPTIONS_PATH`, else dcg's
    /// state directory (`$XDG_STATE_HOME/dcg/`, `~/.local/state/dcg/`,
    /// `%LOCALAPPDATA%\dcg\`). The hook writes this file whenever it blocks a
    /// command, so it lives with `history.db` rather than in `~/.config/dcg`,
    /// which a sandbox may bind read-only (#700).
    #[must_use]
    pub fn default_path(cwd: Option<&Path>) -> PathBuf {
        if let Ok(value) = env::var(ENV_PENDING_EXCEPTIONS_PATH) {
            if let Some(path) = resolve_config_path_value(&value, cwd) {
                return path;
            }
        }
        crate::config::state_file_path(PENDING_EXCEPTIONS_FILE)
    }

    /// Record a blocked command in the pending exceptions store.
    ///
    /// Returns the created record plus maintenance stats (expired/consumed prunes).
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening, locking, or writing the store file.
    #[allow(clippy::too_many_arguments)]
    pub fn record_block(
        &self,
        command: &str,
        cwd: &str,
        reason: &str,
        redaction: &RedactionConfig,
        single_use: bool,
        source: Option<String>,
        allow_once_audit: Option<&AllowOnceAuditConfig<'_>>,
    ) -> io::Result<(PendingExceptionRecord, PendingMaintenance)> {
        let file = open_locked(&self.path)?;
        Self::record_block_locked(
            file,
            &self.path,
            command,
            cwd,
            reason,
            redaction,
            single_use,
            source,
            allow_once_audit,
            true,
        )
    }

    /// Bounded-latency variant of [`Self::record_block`] for the hook deny
    /// path (issue #291).
    ///
    /// The exclusive store lock is acquired with a bounded wait
    /// (`budget.lock_wait`) instead of blocking indefinitely, and maintenance
    /// rewrites are skipped when `budget.allow_maintenance` is false. Returns
    /// `Ok(None)` when the lock stayed contended past the bound — the caller
    /// emits its denial WITHOUT an allow-once code rather than delaying it.
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening or writing the store
    /// file (lock contention is `Ok(None)`, not an error).
    #[allow(clippy::too_many_arguments)]
    pub fn record_block_bounded(
        &self,
        command: &str,
        cwd: &str,
        reason: &str,
        redaction: &RedactionConfig,
        single_use: bool,
        source: Option<String>,
        allow_once_audit: Option<&AllowOnceAuditConfig<'_>>,
        budget: PersistBudget,
    ) -> io::Result<Option<(PendingExceptionRecord, PendingMaintenance)>> {
        let Some(file) = open_locked_bounded(&self.path, budget.lock_wait)? else {
            return Ok(None);
        };
        // Re-derive the maintenance decision now that the lock is held: the
        // caller's estimate was taken before a wait of up to `lock_wait`.
        let allow_maintenance = match budget.maintenance_recheck {
            Some(recheck) => budget.allow_maintenance && recheck.allows_maintenance(),
            None => budget.allow_maintenance,
        };
        Self::record_block_locked(
            file,
            &self.path,
            command,
            cwd,
            reason,
            redaction,
            single_use,
            source,
            allow_once_audit,
            allow_maintenance,
        )
        .map(Some)
    }

    /// Shared body of [`Self::record_block`] / [`Self::record_block_bounded`]:
    /// caller has already opened AND locked the store file.
    #[allow(clippy::too_many_arguments)]
    fn record_block_locked(
        mut file: File,
        path: &Path,
        command: &str,
        cwd: &str,
        reason: &str,
        redaction: &RedactionConfig,
        single_use: bool,
        source: Option<String>,
        allow_once_audit: Option<&AllowOnceAuditConfig<'_>>,
        allow_maintenance: bool,
    ) -> io::Result<(PendingExceptionRecord, PendingMaintenance)> {
        let now = Utc::now();
        let record =
            PendingExceptionRecord::new(now, cwd, command, reason, redaction, single_use, source);

        // Maintenance (full-store scan, prune rewrite, archive rotation) runs
        // only when the caller's deadline budget allows it. When
        // `allow_maintenance` is false (issue #291: hook deny path with the
        // budget nearly exhausted) the store is not even scanned — pruning is
        // deferred to the next uncontended invocation and the append below
        // stays O(1).
        //
        // Anti-starvation override: once the live file is past the soft
        // watermark, maintenance runs regardless of budget. Deferring forever
        // is not a valid outcome — it ends at the hard cap below, where every
        // future allow-once code issuance fails silently.
        let over_watermark = file.metadata()?.len() > PENDING_MAINTENANCE_WATERMARK_BYTES;
        if over_watermark && !allow_maintenance {
            crate::emit_stderr!(
                "[dcg] Warning: pending-exceptions store is above the {PENDING_MAINTENANCE_WATERMARK_BYTES}-byte \
                 maintenance watermark; running a prune/rotate pass despite the low deadline budget."
            );
        }
        let allow_maintenance = allow_maintenance || over_watermark;
        let maintenance = if allow_maintenance {
            let (active, maintenance) = load_active_from_file(&mut file, now, allow_once_audit);

            // Rotate before deciding how to write. If the active set is over
            // the cap, archive the oldest portion to `pending.jsonl.1` and
            // only retain the newest half in the live file. This keeps every
            // future record_block call O(MAX_PENDING_LINES / 2) instead of
            // unbounded.
            let did_prune = maintenance.should_rewrite();
            let pre_rotate_len = active.len();
            let active_after_rotate = if active.len() > MAX_PENDING_LINES {
                rotate_overflow(&active, path)?
            } else {
                active
            };
            let did_rotate = active_after_rotate.len() != pre_rotate_len;
            if did_prune || did_rotate {
                rewrite_records(&mut file, &active_after_rotate)?;
            }
            maintenance
        } else {
            PendingMaintenance::default()
        };

        // Final hard cap: if the live file is somehow still over the byte
        // cap (e.g. a single record is enormous), refuse the new entry
        // rather than let it grow without bound. Returning an error fails
        // closed at the call site, which is the safe behavior here.
        if file.metadata()?.len() > MAX_PENDING_BYTES {
            return Err(io::Error::other(format!(
                "pending-exceptions file exceeds {MAX_PENDING_BYTES}-byte cap; refusing new entry"
            )));
        }

        append_record(&mut file, &record)?;

        if let Some(audit) = allow_once_audit {
            let _ = log_code_issued(audit.log_file, &record, audit.redaction, audit.format);
        }

        Ok((record, maintenance))
    }

    /// Load active records and prune expired/consumed entries from disk.
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening, locking, or writing the store file.
    pub fn load_active(
        &self,
        now: DateTime<Utc>,
    ) -> io::Result<(Vec<PendingExceptionRecord>, PendingMaintenance)> {
        let mut file = open_locked(&self.path)?;
        let (active, maintenance) = load_active_from_file(&mut file, now, None);

        if maintenance.should_rewrite() {
            rewrite_records(&mut file, &active)?;
        }

        Ok((active, maintenance))
    }

    /// Load active records without rewriting the store file.
    ///
    /// This is useful for "preview" operations that want to display what would
    /// change before mutating on disk.
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening or locking the store file.
    pub fn preview_active(
        &self,
        now: DateTime<Utc>,
    ) -> io::Result<(Vec<PendingExceptionRecord>, PendingMaintenance)> {
        let mut file = open_locked(&self.path)?;
        let (active, maintenance) = load_active_from_file(&mut file, now, None);
        Ok((active, maintenance))
    }

    /// Remove all active records (expired/consumed are also pruned).
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening, locking, or writing the store file.
    pub fn clear_all(&self, now: DateTime<Utc>) -> io::Result<(usize, PendingMaintenance)> {
        let mut file = open_locked(&self.path)?;
        let (active, maintenance) = load_active_from_file(&mut file, now, None);
        let removed = active.len();
        rewrite_records(&mut file, &[])?;
        Ok((removed, maintenance))
    }

    /// Remove active records matching a full hash (expired/consumed are also pruned).
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening, locking, or writing the store file.
    pub fn remove_by_full_hash(
        &self,
        full_hash: &str,
        now: DateTime<Utc>,
    ) -> io::Result<(usize, PendingMaintenance)> {
        let mut file = open_locked(&self.path)?;
        let (mut active, maintenance) = load_active_from_file(&mut file, now, None);
        let before = active.len();
        active.retain(|record| record.full_hash != full_hash);
        let removed = before - active.len();

        if removed > 0 || maintenance.should_rewrite() {
            rewrite_records(&mut file, &active)?;
        }

        Ok((removed, maintenance))
    }

    /// Claim exactly the record shown for review. Revocation, expiry, or
    /// another redemption while the prompt was open invalidates that review.
    pub(crate) fn claim_reviewed(&self, reviewed: &PendingExceptionRecord) -> io::Result<()> {
        let mut file = open_locked(&self.path)?;
        let (mut active, maintenance) = load_active_from_file(&mut file, Utc::now(), None);
        if maintenance.read_errors != 0 {
            return Err(io::Error::other(
                "Could not read the pending approval store.",
            ));
        }
        if !active.contains(reviewed) {
            return Err(io::Error::other(
                "The reviewed request is no longer pending. Request a new code.",
            ));
        }
        // Repeated denials of the same command in one second share a hash
        // and are presented to the reviewer as one request.
        active.retain(|record| record.full_hash != reviewed.full_hash);
        rewrite_records(&mut file, &active)
    }

    /// Load active records matching a short code.
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening, locking, or writing the store file.
    pub fn lookup_by_code(
        &self,
        code: &str,
        now: DateTime<Utc>,
    ) -> io::Result<(Vec<PendingExceptionRecord>, PendingMaintenance)> {
        let (active, maintenance) = self.load_active(now)?;
        let matches = active
            .into_iter()
            .filter(|record| record.short_code == code)
            .collect();
        Ok((matches, maintenance))
    }
}

/// Allow-once entry store wrapper.
///
/// Only the `dcg allow-once` CLI writes grants. A hook that cannot write the
/// grants file (a sandbox that binds `~/.config/dcg` read-only, #700) still
/// redeems them: it reads the file under a shared lock and records each
/// single-use grant it redeems in a separate consumption ledger, kept in the
/// writable state directory. Every reader skips grants named in the ledger, so
/// such a process can neither create nor edit a grant.
#[derive(Debug, Clone)]
pub struct AllowOnceStore {
    path: PathBuf,
    consumed_path: PathBuf,
}

impl AllowOnceStore {
    /// A store whose consumption ledger sits next to `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        let consumed_path = sibling_consumed_ledger(&path);
        Self {
            path,
            consumed_path,
        }
    }

    /// A store with an explicit consumption ledger.
    #[must_use]
    #[allow(clippy::missing_const_for_fn)]
    pub fn with_paths(path: PathBuf, consumed_path: PathBuf) -> Self {
        Self {
            path,
            consumed_path,
        }
    }

    /// The configured grants file ([`Self::default_path`]) and consumption
    /// ledger ([`Self::default_consumed_path`]).
    #[must_use]
    pub fn with_default_paths(cwd: Option<&Path>) -> Self {
        Self {
            path: Self::default_path(cwd),
            consumed_path: Self::default_consumed_path(cwd),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where a hook that cannot write the grants file records the single-use
    /// grants it redeemed.
    #[must_use]
    pub fn consumed_path(&self) -> &Path {
        &self.consumed_path
    }

    /// Resolve the default path (env override or ~/.config/dcg/..).
    #[must_use]
    pub fn default_path(cwd: Option<&Path>) -> PathBuf {
        if let Ok(value) = env::var(ENV_ALLOW_ONCE_PATH) {
            if let Some(path) = resolve_config_path_value(&value, cwd) {
                return path;
            }
        }

        // Check XDG-style path first (~/.config/dcg/), then platform-native
        let xdg_base = crate::config::home_dir().map(|h| h.join(".config"));
        let xdg_path = xdg_base
            .as_ref()
            .map(|b| b.join("dcg").join(ALLOW_ONCE_FILE));
        if let Some(ref path) = xdg_path {
            if path.exists()
                || xdg_base
                    .as_ref()
                    .map(|b| b.join("dcg").exists())
                    .unwrap_or(false)
            {
                return path.clone();
            }
        }

        // Fall back to platform-native
        let base = crate::config::user_config_dir().unwrap_or_else(|| {
            crate::config::home_dir()
                .unwrap_or_default()
                .join(".config")
        });
        base.join("dcg").join(ALLOW_ONCE_FILE)
    }

    /// Resolve the consumption ledger: `DCG_ALLOW_ONCE_CONSUMED_PATH`, else
    /// next to an overridden `DCG_ALLOW_ONCE_PATH`, else the state directory
    /// that also holds `history.db` (`$XDG_STATE_HOME/dcg/`,
    /// `~/.local/state/dcg/`, `%LOCALAPPDATA%\dcg\`).
    #[must_use]
    pub fn default_consumed_path(cwd: Option<&Path>) -> PathBuf {
        if let Ok(value) = env::var(ENV_ALLOW_ONCE_CONSUMED_PATH)
            && let Some(path) = resolve_config_path_value(&value, cwd)
        {
            return path;
        }
        if let Ok(value) = env::var(ENV_ALLOW_ONCE_PATH)
            && let Some(path) = resolve_config_path_value(&value, cwd)
        {
            return sibling_consumed_ledger(&path);
        }
        crate::config::state_file_path(ALLOW_ONCE_CONSUMED_FILE)
    }

    /// Append a new allow-once entry and prune expired/consumed entries.
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening, locking, or writing the store file.
    pub fn add_entry(
        &self,
        entry: &AllowOnceEntry,
        now: DateTime<Utc>,
    ) -> io::Result<PendingMaintenance> {
        if entry.schema_version != SCHEMA_VERSION
            || entry.is_consumed()
            || !valid_lifetime(&entry.created_at, &entry.expires_at, now)
            || entry.valid_scope_path().is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid allow-once grant: expected an active lifetime of at most 24 hours and a valid directory scope",
            ));
        }
        let mut file = open_locked(&self.path)?;
        let (active, mut maintenance) = load_allow_once_from_file(&mut file, now, None);
        let active = self.drop_consumed(active, &mut maintenance)?;

        if maintenance.should_rewrite() {
            rewrite_allow_once_records(&mut file, &active)?;
        }

        append_allow_once_record(&mut file, entry)?;
        Ok(maintenance)
    }

    /// Load active allow-once entries and prune expired/consumed entries from disk.
    ///
    /// A grants file this process may not write is read without pruning, as
    /// [`Self::preview_active`] does (#700).
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening, locking, or writing the store file.
    pub fn load_active(
        &self,
        now: DateTime<Utc>,
    ) -> io::Result<(Vec<AllowOnceEntry>, PendingMaintenance)> {
        if !self.path.exists() {
            return Ok((Vec::new(), PendingMaintenance::default()));
        }

        let mut file = match open_locked(&self.path) {
            Ok(file) => file,
            Err(error) if is_read_only_error(&error) => return self.preview_active(now),
            Err(error) => return Err(error),
        };
        let (active, mut maintenance) = load_allow_once_from_file(&mut file, now, None);
        let active = self.drop_consumed(active, &mut maintenance)?;

        if maintenance.should_rewrite() {
            rewrite_allow_once_records(&mut file, &active)?;
        }

        Ok((active, maintenance))
    }

    /// Load active allow-once entries without writing anything.
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening or locking the store
    /// file or its consumption ledger.
    pub fn preview_active(
        &self,
        now: DateTime<Utc>,
    ) -> io::Result<(Vec<AllowOnceEntry>, PendingMaintenance)> {
        let Some(mut file) = open_shared(&self.path)? else {
            return Ok((Vec::new(), PendingMaintenance::default()));
        };
        let (active, mut maintenance) = load_allow_once_from_file(&mut file, now, None);
        let active = self.drop_consumed(active, &mut maintenance)?;
        Ok((active, maintenance))
    }

    /// Remove all active allow-once entries (expired/consumed are also pruned).
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening, locking, or writing the store file.
    pub fn clear_all(&self, now: DateTime<Utc>) -> io::Result<(usize, PendingMaintenance)> {
        if !self.path.exists() {
            return Ok((0, PendingMaintenance::default()));
        }

        let mut file = open_locked(&self.path)?;
        let (active, mut maintenance) = load_allow_once_from_file(&mut file, now, None);
        let active = self.drop_consumed(active, &mut maintenance)?;
        let removed = active.len();
        rewrite_allow_once_records(&mut file, &[])?;
        Ok((removed, maintenance))
    }

    /// Remove active allow-once entries matching a source full hash (expired/consumed are also pruned).
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening, locking, or writing the store file.
    pub fn remove_by_source_full_hash(
        &self,
        full_hash: &str,
        now: DateTime<Utc>,
    ) -> io::Result<(usize, PendingMaintenance)> {
        if !self.path.exists() {
            return Ok((0, PendingMaintenance::default()));
        }

        let mut file = open_locked(&self.path)?;
        let (active, mut maintenance) = load_allow_once_from_file(&mut file, now, None);
        let mut active = self.drop_consumed(active, &mut maintenance)?;
        let before = active.len();
        active.retain(|entry| entry.source_full_hash != full_hash);
        let removed = before - active.len();

        if removed > 0 || maintenance.should_rewrite() {
            rewrite_allow_once_records(&mut file, &active)?;
        }

        Ok((removed, maintenance))
    }

    /// Match a command against active allow-once entries.
    ///
    /// If a single-use entry matches, it is consumed immediately.
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening, locking, or writing the store file.
    pub fn match_command(
        &self,
        command: &str,
        cwd: &Path,
        now: DateTime<Utc>,
        allow_once_audit: Option<&AllowOnceAuditConfig<'_>>,
    ) -> io::Result<Option<AllowOnceEntry>> {
        self.redeem(command, cwd, now, allow_once_audit, false)
    }

    /// Match a command against the first scoped allow-once entry with `force_allow_config` set.
    ///
    /// This prevents single-use entries from being consumed when a config blocklist would still
    /// deny the command (unless explicitly forced).
    ///
    /// If a single-use entry matches and is granted, it is consumed immediately.
    ///
    /// # Errors
    ///
    /// Returns any I/O errors encountered while opening, locking, or writing the store file.
    pub fn match_command_force_config(
        &self,
        command: &str,
        cwd: &Path,
        now: DateTime<Utc>,
        allow_once_audit: Option<&AllowOnceAuditConfig<'_>>,
    ) -> io::Result<Option<AllowOnceEntry>> {
        self.redeem(command, cwd, now, allow_once_audit, true)
    }

    /// Find and redeem the first grant for `command` in `cwd`.
    ///
    /// A writable grants file is pruned and a redeemed single-use grant is
    /// removed from it, as before. A grants file this process may not write is
    /// only read (#700): see [`Self::redeem_read_only`].
    fn redeem(
        &self,
        command: &str,
        cwd: &Path,
        now: DateTime<Utc>,
        allow_once_audit: Option<&AllowOnceAuditConfig<'_>>,
        force_only: bool,
    ) -> io::Result<Option<AllowOnceEntry>> {
        if !self.path.exists() {
            return Ok(None);
        }
        let grants = |entry: &AllowOnceEntry| {
            entry.command_raw == command
                && entry.matches_scope(cwd)
                && (!force_only || entry.force_allow_config)
        };

        let selected = match open_locked(&self.path) {
            Ok(mut file) => {
                let (active, mut maintenance) =
                    load_allow_once_from_file(&mut file, now, allow_once_audit);
                let mut active = self.drop_consumed(active, &mut maintenance)?;

                if maintenance.should_rewrite() {
                    rewrite_allow_once_records(&mut file, &active)?;
                }

                let Some(idx) = active.iter().position(grants) else {
                    return Ok(None);
                };

                let mut selected = active[idx].clone();
                if active[idx].single_use {
                    selected.consumed_at = Some(format_timestamp(now));
                    active.remove(idx);
                    rewrite_allow_once_records(&mut file, &active)?;
                }
                selected
            }
            Err(error) if is_read_only_error(&error) => {
                let Some(selected) = self.redeem_read_only(&grants, now)? else {
                    return Ok(None);
                };
                selected
            }
            Err(error) => return Err(error),
        };

        if let Some(audit) = allow_once_audit {
            let cwd_str = cwd.to_string_lossy();
            let _ = log_allow_granted(
                audit.log_file,
                &selected,
                audit.redaction,
                "allow_once",
                audit.format,
                cwd_str.as_ref(),
            );
            if selected.consumed_at.is_some() {
                let _ = log_entry_consumed(
                    audit.log_file,
                    &selected,
                    audit.redaction,
                    audit.format,
                    cwd_str.as_ref(),
                );
            }
        }

        Ok(Some(selected))
    }

    /// Redeem without writing the grants file. A single-use grant is honored
    /// once its redemption is recorded in the consumption ledger, and refused
    /// when another redemption already recorded it; an error writing the
    /// ledger is returned, so the caller does not honor the grant.
    ///
    /// Expiry is not logged here: whoever prunes the grants file logs it, and
    /// a read-only reader would log the same expired grant on every request.
    fn redeem_read_only(
        &self,
        grants: &dyn Fn(&AllowOnceEntry) -> bool,
        now: DateTime<Utc>,
    ) -> io::Result<Option<AllowOnceEntry>> {
        let Some(mut file) = open_shared(&self.path)? else {
            return Ok(None);
        };
        let (active, mut maintenance) = load_allow_once_from_file(&mut file, now, None);
        let active = self.drop_consumed(active, &mut maintenance)?;
        let Some(mut selected) = active.into_iter().find(grants) else {
            return Ok(None);
        };
        if selected.single_use {
            if !self.record_consumption(&selected, now)? {
                return Ok(None);
            }
            selected.consumed_at = Some(format_timestamp(now));
        }
        Ok(Some(selected))
    }

    /// Drop grants the consumption ledger names, counting them as consumed so
    /// that a writer prunes them from the grants file.
    fn drop_consumed(
        &self,
        active: Vec<AllowOnceEntry>,
        maintenance: &mut PendingMaintenance,
    ) -> io::Result<Vec<AllowOnceEntry>> {
        let Some(mut ledger) = open_shared(&self.consumed_path)? else {
            return Ok(active);
        };
        let consumed: std::collections::HashSet<String> = read_consumption_ledger(&mut ledger)?
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        if consumed.is_empty() {
            return Ok(active);
        }
        let before = active.len();
        let kept: Vec<AllowOnceEntry> = active
            .into_iter()
            .filter(|entry| !consumed.contains(&grant_id(entry)))
            .collect();
        maintenance.pruned_consumed += before - kept.len();
        Ok(kept)
    }

    /// Record a redeemed single-use grant in the consumption ledger. Returns
    /// `false` when another redemption already recorded it. Lines for grants
    /// that have expired are dropped while the ledger is locked.
    fn record_consumption(&self, entry: &AllowOnceEntry, now: DateTime<Utc>) -> io::Result<bool> {
        let mut file = open_locked(&self.consumed_path)?;
        let lines = read_consumption_ledger(&mut file)?;
        let id = grant_id(entry);
        if lines.iter().any(|(seen, _)| *seen == id) {
            return Ok(false);
        }
        let mut text = String::new();
        for (seen, expires_at) in &lines {
            if !is_expired(expires_at, now) {
                let _ = writeln!(text, "{seen}\t{expires_at}");
            }
        }
        let _ = writeln!(text, "{id}\t{}", entry.expires_at);
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(text.as_bytes())?;
        file.sync_data()?;
        Ok(true)
    }
}

/// The identity of a grant in the consumption ledger: the SHA-256 of its
/// canonical record, so a rewrite of the grants file keeps the same identity.
fn grant_id(entry: &AllowOnceEntry) -> String {
    let canonical = serde_json::to_string(entry).unwrap_or_default();
    let mut hex = String::with_capacity(64);
    for byte in sha256_digest(&canonical) {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// `(grant id, expiry)` per line. A read failure is an error, so a caller never
/// redeems against a partial ledger.
fn read_consumption_ledger(file: &mut File) -> io::Result<Vec<(String, String)>> {
    file.seek(SeekFrom::Start(0))?;
    let mut lines = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (id, expires_at) = line.split_once('\t').unwrap_or((line, ""));
        lines.push((id.to_string(), expires_at.to_string()));
    }
    Ok(lines)
}

/// The consumption ledger kept next to a grants file at `path`.
fn sibling_consumed_ledger(path: &Path) -> PathBuf {
    let ledger = path.with_file_name(ALLOW_ONCE_CONSUMED_FILE);
    if ledger == path {
        path.with_extension("consumed")
    } else {
        ledger
    }
}

/// Whether opening a store for writing failed because this process may not
/// write it, as in a sandbox that binds `~/.config/dcg` read-only (#700).
fn is_read_only_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    )
}

/// Open an existing file for reading under a shared lock. `None` when it does
/// not exist.
fn open_shared(path: &Path) -> io::Result<Option<File>> {
    match File::open(path) {
        Ok(file) => {
            file.lock_shared()?;
            Ok(Some(file))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Write a maintenance log entry (optional).
///
/// # Errors
///
/// Returns any I/O errors encountered while opening or appending to the log file.
pub fn log_maintenance(
    log_file: &str,
    maintenance: PendingMaintenance,
    context: &str,
) -> io::Result<()> {
    if maintenance.is_empty() {
        return Ok(());
    }

    let path = expand_log_path(log_file);

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let timestamp = format_timestamp(Utc::now());
    writeln!(
        file,
        "[{timestamp}] [pending-exceptions] {context}: pruned_expired={}, pruned_consumed={}, parse_errors={}, read_errors={}",
        maintenance.pruned_expired,
        maintenance.pruned_consumed,
        maintenance.parse_errors,
        maintenance.read_errors
    )?;
    Ok(())
}

/// Log an allow-once management action (best-effort).
///
/// This uses the same log file path expansion rules as [`log_maintenance`].
/// Full redaction keeps known action labels but removes free-form details,
/// including the command-derived hashes and codes recorded by revocation.
///
/// # Errors
///
/// Returns any I/O errors encountered while opening or appending to the log file.
pub fn log_allow_once_action(
    log_file: &str,
    action: &str,
    details: &str,
    redaction: &RedactionConfig,
) -> io::Result<()> {
    let path = expand_log_path(log_file);

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let timestamp = format_timestamp(Utc::now());
    let action = if matches!(action, "clear" | "revoke") {
        action.to_string()
    } else {
        redact_metadata(action, redaction)
    };
    let details = redact_metadata(details, redaction);
    writeln!(file, "[{timestamp}] [allow-once] {action}: {details}")?;
    Ok(())
}

// ============================================================================
// Structured Allow-Once Logging
// ============================================================================

/// Runtime configuration for allow-once audit logging.
///
/// This is passed down from hook/CLI code so pending/allow-once store maintenance can emit
/// structured log events without re-parsing config.
#[derive(Debug, Clone, Copy)]
pub struct AllowOnceAuditConfig<'a> {
    pub log_file: &'a str,
    pub format: AllowOnceLogFormat,
    pub redaction: &'a RedactionConfig,
}

/// Event kind for structured allow-once logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowOnceEventKind {
    /// A short code was issued when a command was blocked.
    CodeIssued,
    /// A short code was resolved and an allow-once entry was created.
    CodeResolved,
    /// An allow-once entry granted permission to a command.
    AllowGranted,
    /// A single-use allow-once entry was consumed.
    EntryConsumed,
    /// An allow-once entry expired and was pruned.
    EntryExpired,
}

impl AllowOnceEventKind {
    /// Get a human-readable label for this event kind.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::CodeIssued => "code_issued",
            Self::CodeResolved => "code_resolved",
            Self::AllowGranted => "allow_granted",
            Self::EntryConsumed => "entry_consumed",
            Self::EntryExpired => "entry_expired",
        }
    }
}

/// A structured log entry for allow-once events.
///
/// This provides machine-readable, stable log entries for audit trails.
/// Full redaction removes free text from commands, diagnostics, and paths.
/// Command-derived hashes and short codes are also redacted: an unkeyed digest
/// can disclose low-entropy commands through candidate testing. Event names,
/// timestamps, and known source/scope labels remain useful for auditing.
#[derive(Debug, Clone, Serialize)]
pub struct AllowOnceLogEntry {
    /// ISO 8601 timestamp of the event.
    pub timestamp: String,
    /// Event kind (`code_issued`, `code_resolved`, `allow_granted`, etc.).
    pub event: String,
    /// Short code (4 hex chars) for user interaction.
    pub short_code: String,
    /// Full SHA256 hash for unique identification.
    pub full_hash: String,
    /// Working directory where the command was executed.
    pub cwd: String,
    /// Command text (redacted according to configuration).
    pub command: String,
    /// Expiry timestamp for the exception.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Reason the command was blocked (for `code_issued` events).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Allowlist layer used (for `allow_granted` events).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowlist_layer: Option<String>,
    /// Scope kind (cwd or project).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_kind: Option<String>,
    /// Whether this was a single-use exception.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub single_use: Option<bool>,
    /// Whether this overrode a config blocklist.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_allow_config: Option<bool>,
    /// Match source (pack, `config_override`, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl AllowOnceLogEntry {
    /// Create a log entry for a code issuance event (when a command is blocked).
    #[must_use]
    pub fn code_issued(record: &PendingExceptionRecord, redaction: &RedactionConfig) -> Self {
        Self {
            timestamp: format_timestamp(Utc::now()),
            event: AllowOnceEventKind::CodeIssued.label().to_string(),
            short_code: redact_metadata(&record.short_code, redaction),
            full_hash: redact_metadata(&record.full_hash, redaction),
            cwd: redact_metadata(&record.cwd, redaction),
            command: redact_for_log(&record.command_raw, redaction),
            expires_at: Some(record.expires_at.clone()),
            reason: Some(redact_reason(&record.reason, redaction)),
            allowlist_layer: None,
            scope_kind: None,
            single_use: Some(record.single_use),
            force_allow_config: None,
            source: record.source.as_deref().map(|source| {
                // Production sources are MatchSource enum labels. Records
                // loaded from disk can contain arbitrary strings instead.
                if matches!(
                    source,
                    "ConfigOverride" | "LegacyPattern" | "Pack" | "HeredocAst"
                ) {
                    source.to_string()
                } else {
                    redact_metadata(source, redaction)
                }
            }),
        }
    }

    /// Create a log entry for a code resolution event (when allow-once is granted).
    #[must_use]
    pub fn code_resolved(entry: &AllowOnceEntry, redaction: &RedactionConfig) -> Self {
        Self {
            timestamp: format_timestamp(Utc::now()),
            event: AllowOnceEventKind::CodeResolved.label().to_string(),
            short_code: redact_metadata(&entry.source_short_code, redaction),
            full_hash: redact_metadata(&entry.source_full_hash, redaction),
            cwd: redact_metadata(&entry.scope_path, redaction),
            command: redact_for_log(&entry.command_raw, redaction),
            expires_at: Some(entry.expires_at.clone()),
            reason: Some(redact_reason(&entry.reason, redaction)),
            allowlist_layer: None,
            scope_kind: Some(format!("{:?}", entry.scope_kind).to_lowercase()),
            single_use: Some(entry.single_use),
            force_allow_config: Some(entry.force_allow_config),
            source: None,
        }
    }

    /// Create a log entry for an allow grant event (when a command is allowed by allow-once).
    #[must_use]
    pub fn allow_granted(
        entry: &AllowOnceEntry,
        redaction: &RedactionConfig,
        layer: &str,
        cwd: &str,
    ) -> Self {
        Self {
            timestamp: format_timestamp(Utc::now()),
            event: AllowOnceEventKind::AllowGranted.label().to_string(),
            short_code: redact_metadata(&entry.source_short_code, redaction),
            full_hash: redact_metadata(&entry.source_full_hash, redaction),
            cwd: redact_metadata(cwd, redaction),
            command: redact_for_log(&entry.command_raw, redaction),
            expires_at: Some(entry.expires_at.clone()),
            reason: None,
            allowlist_layer: Some(if layer == "allow_once" {
                layer.to_string()
            } else {
                redact_metadata(layer, redaction)
            }),
            scope_kind: Some(format!("{:?}", entry.scope_kind).to_lowercase()),
            single_use: Some(entry.single_use),
            force_allow_config: Some(entry.force_allow_config),
            source: None,
        }
    }

    /// Create a log entry for an entry consumption event (single-use consumed).
    #[must_use]
    pub fn entry_consumed(entry: &AllowOnceEntry, redaction: &RedactionConfig, cwd: &str) -> Self {
        Self {
            timestamp: format_timestamp(Utc::now()),
            event: AllowOnceEventKind::EntryConsumed.label().to_string(),
            short_code: redact_metadata(&entry.source_short_code, redaction),
            full_hash: redact_metadata(&entry.source_full_hash, redaction),
            cwd: redact_metadata(cwd, redaction),
            command: redact_for_log(&entry.command_raw, redaction),
            expires_at: Some(entry.expires_at.clone()),
            reason: None,
            allowlist_layer: None,
            scope_kind: Some(format!("{:?}", entry.scope_kind).to_lowercase()),
            single_use: Some(true),
            force_allow_config: None,
            source: None,
        }
    }

    /// Create a log entry for an entry expiry event.
    #[must_use]
    pub fn entry_expired(
        short_code: &str,
        full_hash: &str,
        cwd: &str,
        command: &str,
        expires_at: &str,
        redaction: &RedactionConfig,
    ) -> Self {
        Self {
            timestamp: format_timestamp(Utc::now()),
            event: AllowOnceEventKind::EntryExpired.label().to_string(),
            short_code: redact_metadata(short_code, redaction),
            full_hash: redact_metadata(full_hash, redaction),
            cwd: redact_metadata(cwd, redaction),
            command: redact_for_log(command, redaction),
            expires_at: Some(expires_at.to_string()),
            reason: None,
            allowlist_layer: None,
            scope_kind: None,
            single_use: None,
            force_allow_config: None,
            source: None,
        }
    }

    /// Format as a text log line.
    #[must_use]
    pub fn format_text(&self) -> String {
        let mut parts = Vec::with_capacity(8);
        parts.push(format!("[{}]", self.timestamp));
        parts.push(format!("[allow-once:{}]", self.event));
        parts.push(format!("code={}", self.short_code));
        parts.push(format!("cwd=\"{}\"", self.cwd));
        parts.push(format!("cmd=\"{}\"", self.command));

        if let Some(ref expires) = self.expires_at {
            parts.push(format!("expires={expires}"));
        }
        if let Some(ref reason) = self.reason {
            parts.push(format!("reason=\"{reason}\""));
        }
        if let Some(ref layer) = self.allowlist_layer {
            parts.push(format!("layer={layer}"));
        }
        if let Some(single) = self.single_use {
            if single {
                parts.push("single_use=true".to_string());
            }
        }
        if let Some(force) = self.force_allow_config {
            if force {
                parts.push("force_allow=true".to_string());
            }
        }

        parts.join(" ")
    }

    /// Format as a JSON line.
    #[must_use]
    pub fn format_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Log format for allow-once structured logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AllowOnceLogFormat {
    /// Human-readable text format.
    #[default]
    Text,
    /// Machine-readable JSON format.
    Json,
}

/// Log a structured allow-once event.
///
/// This is the primary function for logging allow-once events with full
/// structured data and redaction support.
///
/// # Errors
///
/// Returns any I/O errors encountered while opening or appending to the log file.
pub fn log_allow_once_event(
    log_file: &str,
    entry: &AllowOnceLogEntry,
    format: AllowOnceLogFormat,
) -> io::Result<()> {
    let path = expand_log_path(log_file);

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;

    let line = match format {
        AllowOnceLogFormat::Text => entry.format_text(),
        AllowOnceLogFormat::Json => entry.format_json(),
    };

    writeln!(file, "{line}")?;
    Ok(())
}

/// Log a code issuance event (when a command is blocked and a short code is generated).
///
/// # Errors
///
/// Returns any I/O errors encountered while opening or appending to the log file.
pub fn log_code_issued(
    log_file: &str,
    record: &PendingExceptionRecord,
    redaction: &RedactionConfig,
    format: AllowOnceLogFormat,
) -> io::Result<()> {
    let entry = AllowOnceLogEntry::code_issued(record, redaction);
    log_allow_once_event(log_file, &entry, format)
}

/// Log a code resolution event (when an allow-once entry is created from a pending code).
///
/// # Errors
///
/// Returns any I/O errors encountered while opening or appending to the log file.
pub fn log_code_resolved(
    log_file: &str,
    allow_entry: &AllowOnceEntry,
    redaction: &RedactionConfig,
    format: AllowOnceLogFormat,
) -> io::Result<()> {
    let entry = AllowOnceLogEntry::code_resolved(allow_entry, redaction);
    log_allow_once_event(log_file, &entry, format)
}

/// Log an allow grant event (when a command is allowed by an allow-once entry).
///
/// # Errors
///
/// Returns any I/O errors encountered while opening or appending to the log file.
pub fn log_allow_granted(
    log_file: &str,
    allow_entry: &AllowOnceEntry,
    redaction: &RedactionConfig,
    layer: &str,
    format: AllowOnceLogFormat,
    cwd: &str,
) -> io::Result<()> {
    let entry = AllowOnceLogEntry::allow_granted(allow_entry, redaction, layer, cwd);
    log_allow_once_event(log_file, &entry, format)
}

/// Log an entry consumption event (when a single-use allow-once entry is consumed).
///
/// # Errors
///
/// Returns any I/O errors encountered while opening or appending to the log file.
pub fn log_entry_consumed(
    log_file: &str,
    allow_entry: &AllowOnceEntry,
    redaction: &RedactionConfig,
    format: AllowOnceLogFormat,
    cwd: &str,
) -> io::Result<()> {
    let entry = AllowOnceLogEntry::entry_consumed(allow_entry, redaction, cwd);
    log_allow_once_event(log_file, &entry, format)
}

fn expand_log_path(log_file: &str) -> PathBuf {
    // Expand a leading `~/` or `~\` using $HOME first (honored for test
    // isolation), then the platform home dir (USERPROFILE on Windows) via the
    // `dirs` crate. On native Windows `HOME` is normally unset, so without the
    // fallback a `~`-prefixed log path would collapse into a junk relative path.
    let Some(rest) = log_file
        .strip_prefix("~/")
        .or_else(|| log_file.strip_prefix("~\\"))
    else {
        return PathBuf::from(log_file);
    };
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        return PathBuf::from(home).join(rest);
    }
    if let Some(home) = crate::config::home_dir() {
        return home.join(rest);
    }
    PathBuf::from(log_file)
}

fn redact_for_log(command: &str, redaction: &RedactionConfig) -> String {
    if !redaction.enabled {
        return command.to_string();
    }
    redact_command(command, redaction)
}

fn open_locked(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        crate::config::create_private_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    file.lock_exclusive()?;
    Ok(file)
}

/// Bounded-wait variant of [`open_locked`] (issue #291): poll
/// `try_lock_exclusive` with short sleeps instead of blocking indefinitely,
/// so a contended or wedged store cannot stall the hook deny path. Returns
/// `Ok(None)` when the lock stayed contended past `max_wait`.
fn open_locked_bounded(path: &Path, max_wait: std::time::Duration) -> io::Result<Option<File>> {
    const RETRY_SLEEP: std::time::Duration = std::time::Duration::from_millis(5);

    if let Some(parent) = path.parent() {
        crate::config::create_private_dir_all(parent)?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?;

    let started = std::time::Instant::now();
    loop {
        // Treat any lock failure (WouldBlock or otherwise) as contention: the
        // caller degrades to a code-less denial rather than surfacing an
        // error, mirroring the self-heal lock idiom in cli.rs.
        if file.try_lock_exclusive().is_ok() {
            return Ok(Some(file));
        }
        let elapsed = started.elapsed();
        if elapsed >= max_wait {
            return Ok(None);
        }
        std::thread::sleep(RETRY_SLEEP.min(max_wait.saturating_sub(elapsed)));
    }
}

fn load_active_from_file(
    file: &mut File,
    now: DateTime<Utc>,
    allow_once_audit: Option<&AllowOnceAuditConfig<'_>>,
) -> (Vec<PendingExceptionRecord>, PendingMaintenance) {
    let mut maintenance = PendingMaintenance::default();
    let mut active: Vec<PendingExceptionRecord> = Vec::new();

    if file.seek(SeekFrom::Start(0)).is_err() {
        maintenance.read_errors += 1;
        return (active, maintenance);
    }
    let reader = BufReader::new(file);

    for line in reader.lines() {
        let Ok(line) = line else {
            maintenance.read_errors += 1;
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let Ok(record) = serde_json::from_str::<PendingExceptionRecord>(trimmed) else {
            maintenance.parse_errors += 1;
            continue;
        };

        if record.is_consumed() {
            maintenance.pruned_consumed += 1;
            continue;
        }

        if is_expired(&record.expires_at, now) {
            maintenance.pruned_expired += 1;
            if let Some(audit) = allow_once_audit {
                let expired = AllowOnceLogEntry::entry_expired(
                    &record.short_code,
                    &record.full_hash,
                    &record.cwd,
                    &record.command_raw,
                    &record.expires_at,
                    audit.redaction,
                );
                let _ = log_allow_once_event(audit.log_file, &expired, audit.format);
            }
            continue;
        }

        // Pending codes are also persisted input: redeeming a future-dated or
        // long-lived record must not mint a fresh grant (#610).
        if record.schema_version != SCHEMA_VERSION
            || !valid_lifetime(&record.created_at, &record.expires_at, now)
        {
            maintenance.parse_errors += 1;
            continue;
        }

        active.push(record);
    }

    if maintenance.read_errors > 0 {
        active.clear();
    }
    (active, maintenance)
}

fn load_allow_once_from_file(
    file: &mut File,
    now: DateTime<Utc>,
    allow_once_audit: Option<&AllowOnceAuditConfig<'_>>,
) -> (Vec<AllowOnceEntry>, PendingMaintenance) {
    let mut maintenance = PendingMaintenance::default();
    let mut active: Vec<AllowOnceEntry> = Vec::new();

    if file.seek(SeekFrom::Start(0)).is_err() {
        maintenance.read_errors += 1;
        return (active, maintenance);
    }
    let reader = BufReader::new(file);

    for line in reader.lines() {
        let Ok(line) = line else {
            maintenance.read_errors += 1;
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let Ok(record) = serde_json::from_str::<AllowOnceEntry>(trimmed) else {
            maintenance.parse_errors += 1;
            continue;
        };

        if record.is_consumed() {
            maintenance.pruned_consumed += 1;
            continue;
        }

        if is_expired(&record.expires_at, now) {
            maintenance.pruned_expired += 1;
            if let Some(audit) = allow_once_audit {
                let expired = AllowOnceLogEntry::entry_expired(
                    &record.source_short_code,
                    &record.source_full_hash,
                    &record.scope_path,
                    &record.command_raw,
                    &record.expires_at,
                    audit.redaction,
                );
                let _ = log_allow_once_event(audit.log_file, &expired, audit.format);
            }
            continue;
        }

        // Do not trust that entries were written by `dcg allow-once`. Apply
        // the same limits at every read, including reusable and forced grants.
        if record.schema_version != SCHEMA_VERSION
            || !valid_lifetime(&record.created_at, &record.expires_at, now)
            || record.valid_scope_path().is_none()
        {
            maintenance.parse_errors += 1;
            continue;
        }

        active.push(record);
    }

    if maintenance.read_errors > 0 {
        active.clear();
    }
    (active, maintenance)
}

/// Maximum active pending-exception records before rotation kicks in.
///
/// Bounds `record_block` to O(MAX_PENDING_LINES) on the hot path. With
/// ~500 bytes per record, 10k records ≈ 5 MiB on disk — safely under
/// `MAX_PENDING_BYTES`. Above this count, the oldest half is archived
/// to `pending.jsonl.1` and only the newest half is retained in the
/// live file, so an automation issuing many codes cannot turn the hot
/// path into a pathological case.
pub(crate) const MAX_PENDING_LINES: usize = 10_000;

/// Hard refusal threshold for the live pending-exceptions file.
///
/// After rotation a single file should never exceed this. If the live
/// file is somehow still above this cap, `record_block` refuses to add
/// a new entry rather than letting the file grow without bound.
pub(crate) const MAX_PENDING_BYTES: u64 = 10 * 1024 * 1024;

/// Archive the oldest portion of `records` to `path.with_extension("jsonl.1")`
/// when the active set exceeds `MAX_PENDING_LINES`. Returns the records that
/// should remain in the live file (newest half).
fn rotate_overflow(
    records: &[PendingExceptionRecord],
    path: &Path,
) -> io::Result<Vec<PendingExceptionRecord>> {
    if records.len() <= MAX_PENDING_LINES {
        return Ok(records.to_vec());
    }
    // Keep the newest MAX_PENDING_LINES / 2 — leaves comfortable headroom
    // before another rotation, and matches typical log-rotation hysteresis.
    let keep_from = records.len() - (MAX_PENDING_LINES / 2);
    let archive_slice = &records[..keep_from];
    let keep = records[keep_from..].to_vec();

    let archive_path = path.with_extension("jsonl.1");
    // Open in append mode so a prior rotation's archive isn't silently
    // overwritten — the operator gets a growing audit trail until they
    // manually compact it.
    let mut archive = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&archive_path)?;
    for record in archive_slice {
        let line = serde_json::to_string(record).map_err(io::Error::other)?;
        archive.write_all(line.as_bytes())?;
        archive.write_all(b"\n")?;
    }
    archive.sync_data()?;
    Ok(keep)
}

fn rewrite_records(file: &mut File, records: &[PendingExceptionRecord]) -> io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    for record in records {
        let line = serde_json::to_string(record).map_err(io::Error::other)?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
    }
    file.sync_data()?;
    Ok(())
}

fn rewrite_allow_once_records(file: &mut File, records: &[AllowOnceEntry]) -> io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    for record in records {
        let line = serde_json::to_string(record).map_err(io::Error::other)?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
    }
    file.sync_data()?;
    Ok(())
}

fn append_record(file: &mut File, record: &PendingExceptionRecord) -> io::Result<()> {
    file.seek(SeekFrom::End(0))?;
    let line = serde_json::to_string(record).map_err(io::Error::other)?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_data()?;
    Ok(())
}

fn append_allow_once_record(file: &mut File, record: &AllowOnceEntry) -> io::Result<()> {
    file.seek(SeekFrom::End(0))?;
    let line = serde_json::to_string(record).map_err(io::Error::other)?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_data()?;
    Ok(())
}

fn is_expired(expires_at: &str, now: DateTime<Utc>) -> bool {
    if let Ok(dt) = DateTime::parse_from_rfc3339(expires_at) {
        return dt.with_timezone(&Utc) <= now;
    }
    // Fail-closed: treat unparseable timestamps as expired for security.
    // This prevents entries with corrupted/invalid timestamps from persisting indefinitely.
    true
}

fn valid_lifetime(created_at: &str, expires_at: &str, now: DateTime<Utc>) -> bool {
    let (Ok(created), Ok(expires)) = (
        DateTime::parse_from_rfc3339(created_at),
        DateTime::parse_from_rfc3339(expires_at),
    ) else {
        return false;
    };
    let lifetime = expires.signed_duration_since(created);
    created <= now
        && now < expires
        && lifetime > Duration::zero()
        && lifetime <= Duration::hours(EXPIRY_HOURS)
}

fn format_timestamp(timestamp: DateTime<Utc>) -> String {
    timestamp.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Type alias for HMAC-SHA256.
type HmacSha256 = Hmac<Sha256>;

fn sha256_digest(input: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hasher.finalize().to_vec()
}

/// Compute full hash for a pending exception.
///
/// If `DCG_ALLOW_ONCE_SECRET` is set, uses HMAC-SHA256 for tamper resistance.
/// Otherwise, uses plain SHA256 (backwards compatible).
fn compute_full_hash(timestamp: &str, cwd: &str, command_raw: &str) -> String {
    let secret = env::var(ENV_ALLOW_ONCE_SECRET).ok();
    compute_full_hash_with_secret(timestamp, cwd, command_raw, secret.as_deref())
}

/// Compute full hash with an explicit secret parameter.
///
/// - If `secret` is `Some(...)`, uses HMAC-SHA256 for tamper resistance.
/// - If `secret` is `None`, uses plain SHA256 (backwards compatible).
fn compute_full_hash_with_secret(
    timestamp: &str,
    cwd: &str,
    command_raw: &str,
    secret: Option<&str>,
) -> String {
    let input = format!("{timestamp} | {cwd} | {command_raw}");

    let digest: Vec<u8> = secret.map_or_else(
        || sha256_digest(&input),
        |secret| {
            // HMAC-SHA256 with secret for tamper resistance
            HmacSha256::new_from_slice(secret.as_bytes()).map_or_else(
                |_| sha256_digest(&input),
                |mut mac| {
                    mac.update(input.as_bytes());
                    mac.finalize().into_bytes().to_vec()
                },
            )
        },
    );

    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Generate a 6-digit numeric short code from a hex hash.
///
/// Takes the last 8 hex characters (32 bits) and converts to a 6-digit
/// decimal number (000000-999999). The 6-digit codespace (1,000,000) raises
/// the birthday-paradox 50% collision threshold from ~370 active records
/// (5-digit / 100,000 codespace) to ~1,175 — well above realistic per-day
/// volume in a 24-hour TTL window. Existing 5-digit codes in already-written
/// pending.jsonl files continue to round-trip correctly because lookup is
/// string-equal: the change only affects newly issued codes.
fn short_code_from_hash(full_hash: &str) -> String {
    // Need at least 8 hex chars for a good distribution
    if full_hash.len() < 8 {
        // Fallback for edge cases: just use what we have as decimal
        let value = u32::from_str_radix(full_hash, 16).unwrap_or(0);
        return format!("{:06}", value % 1_000_000);
    }

    // Take last 8 hex characters (32 bits) and convert to decimal
    let hex_suffix = &full_hash[full_hash.len() - 8..];
    let value = u32::from_str_radix(hex_suffix, 16).unwrap_or(0);

    // Mod by 1_000_000 to get 6-digit code (000000-999999)
    format!("{:06}", value % 1_000_000)
}

fn redact_for_pending(command: &str, redaction: &RedactionConfig) -> String {
    let mut effective = redaction.clone();
    if !effective.enabled {
        effective.enabled = true;
    }
    // The pending store is persisted and later displayed by `allow-once`, so
    // recognised secret shapes are replaced regardless of the configured mode
    // (issue #386). `Full` already discards everything, so only the modes that
    // keep command text need it.
    if matches!(
        effective.mode,
        RedactionMode::None | RedactionMode::Arguments
    ) {
        let secrets_redacted = crate::redaction::redact_secrets(command);
        return redact_command(&secrets_redacted, &effective);
    }
    redact_command(command, &effective)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_store() -> (PendingExceptionStore, TempDir) {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("pending.jsonl");
        (PendingExceptionStore::new(path), dir)
    }

    #[test]
    fn expand_log_path_handles_tilde_forms() {
        // Resolve the home base the same way the helper does, so the assertion
        // holds whether $HOME is set (Unix/test) or only USERPROFILE is
        // (native Windows). `~/x` and `~\x` must both anchor under home; bare
        // paths and `~`-in-the-middle are returned unchanged.
        let home = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .or_else(crate::config::home_dir);

        if let Some(home) = home {
            assert_eq!(expand_log_path("~/logs/dcg.log"), home.join("logs/dcg.log"));
            assert_eq!(
                expand_log_path("~\\logs\\dcg.log"),
                home.join("logs\\dcg.log")
            );
        }

        // No tilde prefix => unchanged.
        assert_eq!(
            expand_log_path("/var/log/dcg.log"),
            PathBuf::from("/var/log/dcg.log")
        );
        // Tilde not at the start is not expanded.
        assert_eq!(
            expand_log_path("/data/~user/x.log"),
            PathBuf::from("/data/~user/x.log")
        );
    }

    fn redaction_config() -> RedactionConfig {
        RedactionConfig {
            enabled: true,
            mode: crate::logging::RedactionMode::Arguments,
            max_argument_len: 8,
        }
    }

    #[test]
    fn test_short_code_deterministic() {
        let timestamp = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let record = PendingExceptionRecord::new(
            timestamp,
            "/repo",
            "git reset --hard HEAD",
            "blocked",
            &redaction_config(),
            false,
            None,
        );
        // Short code should be 6 digits
        assert_eq!(record.short_code.len(), 6);
        // All characters should be numeric
        assert!(record.short_code.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(record.full_hash.len(), 64);
    }

    #[test]
    fn approval_must_claim_the_request_still_under_review() {
        let (store, dir) = make_store();
        let issue = |command| {
            store
                .record_block(
                    command,
                    dir.path().to_str().unwrap(),
                    "reason",
                    &redaction_config(),
                    false,
                    None,
                    None,
                )
                .unwrap()
                .0
        };
        let revoked = issue("first");
        let reviewed = issue("second");
        store
            .remove_by_full_hash(&revoked.full_hash, Utc::now())
            .unwrap();
        assert!(store.claim_reviewed(&revoked).is_err());
        let mut different = reviewed.clone();
        different.command_raw.push('!');
        assert!(store.claim_reviewed(&different).is_err());
        store.claim_reviewed(&reviewed).unwrap();
        assert!(store.claim_reviewed(&reviewed).is_err());
    }

    #[test]
    fn test_prunes_expired_and_consumed() {
        let (store, _dir) = make_store();
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();

        let mut active =
            PendingExceptionRecord::new(now, "/repo", "git status", "ok", &redaction, false, None);
        active.expires_at = format_timestamp(now + Duration::hours(1));

        let mut expired = PendingExceptionRecord::new(
            now - Duration::hours(30),
            "/repo",
            "git reset --hard",
            "blocked",
            &redaction,
            false,
            None,
        );
        expired.expires_at = format_timestamp(now - Duration::hours(1));

        let mut consumed = PendingExceptionRecord::new(
            now,
            "/repo",
            "rm -rf /tmp/foo",
            "blocked",
            &redaction,
            true,
            None,
        );
        consumed.consumed_at = Some(format_timestamp(now));

        let contents = format!(
            "{}\n{}\n{}\n",
            serde_json::to_string(&active).unwrap(),
            serde_json::to_string(&expired).unwrap(),
            serde_json::to_string(&consumed).unwrap()
        );
        std::fs::write(store.path(), contents).unwrap();

        let (records, maintenance) = store.load_active(now).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(maintenance.pruned_expired, 1);
        assert_eq!(maintenance.pruned_consumed, 1);

        let rewritten = std::fs::read_to_string(store.path()).unwrap();
        assert_eq!(rewritten.lines().count(), 1);
    }

    #[test]
    fn test_skips_corrupt_lines() {
        let (store, _dir) = make_store();
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let record = PendingExceptionRecord::new(
            now,
            "/repo",
            "git status",
            "ok",
            &redaction_config(),
            false,
            None,
        );

        let contents = format!("not-json\n{}\n", serde_json::to_string(&record).unwrap());
        std::fs::write(store.path(), contents).unwrap();

        let (records, maintenance) = store.load_active(now).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(maintenance.parse_errors, 1);
    }

    #[test]
    fn test_lookup_by_code_filters() {
        let (store, _dir) = make_store();
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();

        let record_a =
            PendingExceptionRecord::new(now, "/repo", "git status", "ok", &redaction, false, None);
        let record_b = PendingExceptionRecord::new(
            now,
            "/repo",
            "git reset --hard",
            "blocked",
            &redaction,
            false,
            None,
        );

        let contents = format!(
            "{}\n{}\n",
            serde_json::to_string(&record_a).unwrap(),
            serde_json::to_string(&record_b).unwrap()
        );
        std::fs::write(store.path(), contents).unwrap();

        let (matches, _maintenance) = store.lookup_by_code(&record_a.short_code, now).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].command_raw, "git status");
    }

    #[test]
    fn test_allow_once_consumes_single_use() {
        let dir = TempDir::new().expect("tempdir");
        let scope = dir.path().to_str().unwrap();
        let allow_path = dir.path().join("allow_once.jsonl");
        let store = AllowOnceStore::new(allow_path);
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();

        let pending =
            PendingExceptionRecord::new(now, "/repo", "git status", "ok", &redaction, false, None);

        let entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            scope,
            true,
            false,
            &redaction,
        );

        store.add_entry(&entry, now).unwrap();

        let cwd = dir.path();
        let first = store.match_command("git status", cwd, now, None).unwrap();
        assert!(first.is_some());

        let second = store.match_command("git status", cwd, now, None).unwrap();
        assert!(second.is_none());
    }

    #[test]
    fn test_forced_allow_once_skips_ordinary_and_mismatched_entries_issue_599() {
        let dir = TempDir::new().expect("tempdir");
        let cwd_dir = TempDir::new().expect("cwd tempdir");
        let other_dir = TempDir::new().expect("other cwd tempdir");
        let cwd = cwd_dir.path();
        let scope = cwd.to_str().unwrap();
        let store = AllowOnceStore::new(dir.path().join("allow_once.jsonl"));
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let command = "'/usr/bin/python3' -c 'print(1)'";
        let redaction = redaction_config();
        let pending =
            PendingExceptionRecord::new(now, scope, command, "blocked", &redaction, true, None);
        let ordinary = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            scope,
            true,
            false,
            &redaction,
        );
        let mut forced = ordinary.clone();
        forced.force_allow_config = true;
        let mut wrong_command = forced.clone();
        wrong_command.command_raw.push(' ');
        let mut wrong_cwd = forced.clone();
        wrong_cwd.scope_path = other_dir.path().to_str().unwrap().to_string();
        let preserved = [ordinary.clone(), wrong_command, wrong_cwd];
        for entry in &preserved {
            store.add_entry(entry, now).unwrap();
        }

        assert!(
            store
                .match_command_force_config(command, cwd, now, None)
                .unwrap()
                .is_none(),
            "ordinary, altered-command, and other-cwd entries cannot override policy"
        );
        assert_eq!(store.load_active(now).unwrap().0, preserved);

        // A later explicit forced authorization must not be hidden by the
        // retained ordinary entry for the same command and cwd.
        store.add_entry(&forced, now).unwrap();
        let selected = store
            .match_command_force_config(command, cwd, now, None)
            .unwrap()
            .expect("later matching forced entry");
        forced.consumed_at = Some(format_timestamp(now));
        assert_eq!(selected, forced);
        assert_eq!(store.load_active(now).unwrap().0, preserved);
        assert!(
            store
                .match_command_force_config(command, cwd, now, None)
                .unwrap()
                .is_none(),
            "a forced single-use entry cannot be reused"
        );
        assert_eq!(store.load_active(now).unwrap().0, preserved);

        // Removing the policy later still leaves the ordinary authorization
        // usable once; the failed policy attempts never consumed it.
        let selected = store.match_command(command, cwd, now, None).unwrap();
        let mut consumed_ordinary = ordinary;
        consumed_ordinary.consumed_at = Some(format_timestamp(now));
        assert_eq!(selected, Some(consumed_ordinary));
        assert_eq!(store.load_active(now).unwrap().0, preserved[1..]);
        assert!(
            store
                .match_command(command, cwd, now, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_allow_once_project_scope_matches_subdir() {
        let dir = TempDir::new().expect("tempdir");
        let scope = dir.path().to_str().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let subdir = dir.path().join("subdir");
        std::fs::create_dir(&subdir).unwrap();
        let allow_path = dir.path().join("allow_once.jsonl");
        let store = AllowOnceStore::new(allow_path);
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();

        let pending =
            PendingExceptionRecord::new(now, "/repo", "git status", "ok", &redaction, false, None);

        let entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Project,
            scope,
            false,
            false,
            &redaction,
        );

        store.add_entry(&entry, now).unwrap();

        let cwd = subdir.as_path();
        let matched = store.match_command("git status", cwd, now, None).unwrap();
        assert!(matched.is_some());
    }

    /// Make `path` unwritable to this process. `false` when the process may
    /// write it anyway, as root may whatever its mode.
    fn make_read_only(path: &Path) -> bool {
        let mut permissions = std::fs::metadata(path).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(path, permissions).unwrap();
        OpenOptions::new().write(true).open(path).is_err()
    }

    fn make_writable(path: &Path) {
        #[cfg(unix)]
        let permissions = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::Permissions::from_mode(0o600)
        };
        #[cfg(not(unix))]
        let permissions = {
            let mut permissions = std::fs::metadata(path).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            permissions
        };
        std::fs::set_permissions(path, permissions).unwrap();
    }

    const GRANTED_COMMAND: &str = "git reset --hard";

    /// Redeem as a hook that cannot write the grants file does: through the
    /// public entry point when the file is read-only to this process, else
    /// (as root) through the read-only branch that entry point takes.
    fn redeem_unwritable(
        store: &AllowOnceStore,
        read_only: bool,
        command: &str,
        cwd: &Path,
        now: DateTime<Utc>,
    ) -> io::Result<Option<AllowOnceEntry>> {
        if read_only {
            store.match_command(command, cwd, now, None)
        } else {
            store.redeem_read_only(
                &|entry: &AllowOnceEntry| entry.command_raw == command && entry.matches_scope(cwd),
                now,
            )
        }
    }

    /// A grants file in a config directory and a ledger in a state directory,
    /// with one grant for [`GRANTED_COMMAND`] in `work/`.
    fn store_with_grant(
        dir: &TempDir,
        single_use: bool,
        now: DateTime<Utc>,
    ) -> (AllowOnceStore, PathBuf) {
        let scope = dir.path().join("work");
        std::fs::create_dir(&scope).unwrap();
        let store = AllowOnceStore::with_paths(
            dir.path().join("config").join(ALLOW_ONCE_FILE),
            dir.path().join("state").join(ALLOW_ONCE_CONSUMED_FILE),
        );
        let redaction = redaction_config();
        let scope_str = scope.to_str().unwrap();
        let pending = PendingExceptionRecord::new(
            now,
            scope_str,
            GRANTED_COMMAND,
            "ok",
            &redaction,
            false,
            None,
        );
        let entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            scope_str,
            single_use,
            false,
            &redaction,
        );
        store.add_entry(&entry, now).unwrap();
        (store, scope)
    }

    fn fixed_now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn a_read_only_grants_file_honors_a_single_use_grant_once_issue_700() {
        let dir = TempDir::new().expect("tempdir");
        let now = fixed_now();
        let (store, cwd) = store_with_grant(&dir, true, now);
        let granted = std::fs::read(store.path()).unwrap();
        let read_only = make_read_only(store.path());

        let first = redeem_unwritable(&store, read_only, GRANTED_COMMAND, &cwd, now)
            .unwrap()
            .expect("the first run is allowed");
        assert!(first.consumed_at.is_some());
        assert_eq!(
            std::fs::read(store.path()).unwrap(),
            granted,
            "the hook never writes the grants file"
        );
        assert!(store.consumed_path().is_file());
        assert!(
            redeem_unwritable(&store, read_only, GRANTED_COMMAND, &cwd, now)
                .unwrap()
                .is_none(),
            "a single-use grant is honored once"
        );
        assert!(store.preview_active(now).unwrap().0.is_empty());
        if read_only {
            // `dcg allow-once list` loads the store; it must not fail on a
            // grants file it may not write (the issue's EROFS).
            assert!(store.load_active(now).unwrap().0.is_empty());
        }

        // The next write by the CLI prunes the consumed grant.
        make_writable(store.path());
        let (active, maintenance) = store.load_active(now).unwrap();
        assert!(active.is_empty());
        assert_eq!(maintenance.pruned_consumed, 1);
        assert!(std::fs::read(store.path()).unwrap().is_empty());
    }

    #[test]
    fn a_read_only_grants_file_keeps_a_reusable_grant_without_a_ledger_issue_700() {
        let dir = TempDir::new().expect("tempdir");
        let now = fixed_now();
        let (store, cwd) = store_with_grant(&dir, false, now);
        let granted = std::fs::read(store.path()).unwrap();
        let read_only = make_read_only(store.path());

        for _ in 0..2 {
            let entry = redeem_unwritable(&store, read_only, GRANTED_COMMAND, &cwd, now)
                .unwrap()
                .expect("a reusable grant keeps allowing");
            assert!(entry.consumed_at.is_none());
        }
        let other = format!("{GRANTED_COMMAND} --quiet");
        assert!(
            redeem_unwritable(&store, read_only, &other, &cwd, now)
                .unwrap()
                .is_none(),
            "a grant covers only its own command"
        );
        assert!(!store.consumed_path().exists());
        assert_eq!(std::fs::read(store.path()).unwrap(), granted);
        make_writable(store.path());
    }

    #[test]
    fn an_unusable_ledger_refuses_a_single_use_grant_issue_700() {
        let dir = TempDir::new().expect("tempdir");
        let now = fixed_now();
        let (store, cwd) = store_with_grant(&dir, true, now);
        // A directory where the ledger should be: it can be neither read as a
        // ledger nor written, by root either.
        std::fs::create_dir_all(store.consumed_path()).unwrap();
        let read_only = make_read_only(store.path());

        assert!(
            redeem_unwritable(&store, read_only, GRANTED_COMMAND, &cwd, now).is_err(),
            "without a ledger a single-use grant could be redeemed again, so it is not honored"
        );
        make_writable(store.path());
    }

    #[test]
    fn other_grants_ledger_lines_neither_consume_this_grant_nor_outlive_their_own_issue_700() {
        let dir = TempDir::new().expect("tempdir");
        let now = fixed_now();
        let (store, cwd) = store_with_grant(&dir, true, now);
        std::fs::create_dir_all(store.consumed_path().parent().unwrap()).unwrap();
        let live = format!("{}\t2026-01-10T07:00:00Z", "a".repeat(64));
        let expired = format!("{}\t2026-01-10T06:00:00Z", "b".repeat(64));
        std::fs::write(store.consumed_path(), format!("{live}\n{expired}\n")).unwrap();
        let read_only = make_read_only(store.path());

        assert!(
            redeem_unwritable(&store, read_only, GRANTED_COMMAND, &cwd, now)
                .unwrap()
                .is_some()
        );
        let ledger = std::fs::read_to_string(store.consumed_path()).unwrap();
        let lines: Vec<&str> = ledger.lines().collect();
        assert_eq!(lines.len(), 2, "{ledger}");
        assert_eq!(lines[0], live, "{ledger}");
        assert!(!ledger.contains(&expired), "{ledger}");
        make_writable(store.path());
    }

    #[test]
    fn the_consumption_ledger_defaults_beside_an_overridden_grants_file_issue_700() {
        assert_eq!(
            sibling_consumed_ledger(Path::new("/x/grants.jsonl")),
            Path::new("/x").join(ALLOW_ONCE_CONSUMED_FILE)
        );
        let named_like_the_ledger = Path::new("/x").join(ALLOW_ONCE_CONSUMED_FILE);
        assert_ne!(
            sibling_consumed_ledger(&named_like_the_ledger),
            named_like_the_ledger
        );
    }

    #[test]
    fn test_full_hash_derivation_is_stable_and_lowercase() {
        let hash = compute_full_hash("2099-01-01T00:00:00Z", "/repo", "git status");
        assert_eq!(
            hash,
            "17a268f67ce0aab3bc5015427e3ba8fd1d643d25f9f13dca1332c13818a5ac63"
        );
        assert_eq!(hash, hash.to_lowercase());
        // Short code is now 6-digit numeric derived from last 8 hex chars
        // 0x18a5ac63 = 413510755, 413510755 % 1_000_000 = 510755
        let short_code = short_code_from_hash(&hash);
        assert_eq!(short_code.len(), 6);
        assert!(short_code.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(short_code, "510755");
    }

    #[test]
    fn test_allow_once_reusable_until_expiry() {
        let dir = TempDir::new().expect("tempdir");
        let scope = dir.path().to_str().unwrap();
        let allow_path = dir.path().join("allow_once.jsonl");
        let store = AllowOnceStore::new(allow_path.clone());
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();

        let pending =
            PendingExceptionRecord::new(now, "/repo", "git status", "ok", &redaction, false, None);
        let entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            scope,
            false,
            false,
            &redaction,
        );
        store.add_entry(&entry, now).unwrap();

        let cwd = dir.path();
        assert!(
            store
                .match_command("git status", cwd, now, None)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .match_command("git status", cwd, now, None)
                .unwrap()
                .is_some()
        );

        let contents = std::fs::read_to_string(&allow_path).unwrap();
        assert_eq!(contents.lines().count(), 1);
        assert!(
            store
                .match_command("git status", cwd, now + Duration::hours(EXPIRY_HOURS), None)
                .unwrap()
                .is_none(),
            "a reusable grant expires at the boundary, not after it"
        );
    }

    #[test]
    fn test_allow_once_scope_mismatch_does_not_allow() {
        let dir = TempDir::new().expect("tempdir");
        let scope = dir.path().to_str().unwrap();
        let other = TempDir::new().expect("other tempdir");
        let allow_path = dir.path().join("allow_once.jsonl");
        let store = AllowOnceStore::new(allow_path);
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();

        let pending =
            PendingExceptionRecord::new(now, "/repo", "git status", "ok", &redaction, false, None);
        let entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            scope,
            false,
            false,
            &redaction,
        );
        store.add_entry(&entry, now).unwrap();

        let cwd = other.path();
        assert!(
            store
                .match_command("git status", cwd, now, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_allow_once_load_active_prunes_expired_and_consumed() {
        let dir = TempDir::new().expect("tempdir");
        let scope = dir.path().to_str().unwrap();
        let allow_path = dir.path().join("allow_once.jsonl");
        let store = AllowOnceStore::new(allow_path.clone());
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();

        let pending =
            PendingExceptionRecord::new(now, "/repo", "git status", "ok", &redaction, false, None);

        let active = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            scope,
            false,
            false,
            &redaction,
        );

        let mut expired = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            scope,
            false,
            false,
            &redaction,
        );
        expired.expires_at = format_timestamp(now - Duration::hours(1));

        let mut consumed = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            scope,
            true,
            false,
            &redaction,
        );
        consumed.consumed_at = Some(format_timestamp(now));

        let contents = format!(
            "{}\n{}\n{}\n",
            serde_json::to_string(&active).unwrap(),
            serde_json::to_string(&expired).unwrap(),
            serde_json::to_string(&consumed).unwrap()
        );
        std::fs::write(&allow_path, contents).unwrap();

        let (entries, maintenance) = store.load_active(now).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(maintenance.pruned_expired, 1);
        assert_eq!(maintenance.pruned_consumed, 1);

        let rewritten = std::fs::read_to_string(&allow_path).unwrap();
        assert_eq!(rewritten.lines().count(), 1);
    }

    #[test]
    fn stored_grants_enforce_lifetime_schema_and_scope_issue_610() {
        let dir = TempDir::new().unwrap();
        let store = AllowOnceStore::new(dir.path().join("allow_once.jsonl"));
        let now = DateTime::parse_from_rfc3339("2026-10-29T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let scope = dir.path().to_str().unwrap();
        let pending = PendingExceptionRecord::new(
            now,
            scope,
            "git reset --hard HEAD",
            "blocked",
            &redaction_config(),
            true,
            None,
        );
        let entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            scope,
            false,
            true,
            &redaction_config(),
        );
        let valid = serde_json::to_value(&entry).unwrap();
        let file_scope = dir.path().join("ordinary-file");
        std::fs::write(&file_scope, "not a directory").unwrap();
        let root = dir.path().ancestors().last().unwrap();
        let cases = [
            ("schema_version", serde_json::json!(0)),
            ("schema_version", serde_json::json!(SCHEMA_VERSION + 1)),
            ("created_at", serde_json::json!("not-a-timestamp")),
            ("created_at", serde_json::json!("2026-10-29T12:00:01Z")),
            ("created_at", serde_json::json!("2026-10-31T12:00:00Z")),
            ("expires_at", serde_json::json!("not-a-timestamp")),
            ("expires_at", serde_json::json!("2099-01-01T00:00:00Z")),
            ("expires_at", serde_json::json!("2026-10-30T12:00:00.001Z")),
            ("expires_at", serde_json::json!("2026-10-29T12:00:00Z")),
            ("expires_at", serde_json::json!("2026-10-29T11:59:59Z")),
            ("scope_path", serde_json::json!("")),
            ("scope_path", serde_json::json!(".")),
            ("scope_path", serde_json::json!(file_scope)),
            ("scope_path", serde_json::json!(dir.path().join("missing"))),
            // A project grant may not turn an arbitrary ancestor into a
            // repository-wide exception. This directory has no .git marker.
            ("scope_kind", serde_json::json!("project")),
            ("scope_kind", serde_json::json!("global")),
            ("single_use", serde_json::Value::Null),
        ];
        for (field, value) in cases {
            let mut forged = valid.clone();
            forged[field] = value;
            for forced in [false, true] {
                std::fs::write(store.path(), format!("{forged}\n")).unwrap();
                let matched = if forced {
                    store.match_command_force_config(&entry.command_raw, dir.path(), now, None)
                } else {
                    store.match_command(&entry.command_raw, dir.path(), now, None)
                };
                assert!(matched.unwrap().is_none(), "forced={forced}: {forged}");
                assert!(
                    std::fs::read_to_string(store.path()).unwrap().is_empty(),
                    "invalid records must not remain to become active later"
                );
            }
        }

        // The reported forged global, reusable grant must never be honored.
        let mut forged = valid.clone();
        forged["scope_kind"] = serde_json::json!("project");
        forged["scope_path"] = serde_json::json!(root);
        std::fs::write(store.path(), format!("{forged}\n")).unwrap();
        assert!(
            store
                .match_command(&entry.command_raw, dir.path(), now, None)
                .unwrap()
                .is_none()
        );

        // Missing single_use must not silently become a reusable exception.
        let mut incomplete = valid;
        incomplete.as_object_mut().unwrap().remove("single_use");
        std::fs::write(store.path(), format!("{incomplete}\n")).unwrap();
        assert!(
            store
                .match_command(&entry.command_raw, dir.path(), now, None)
                .unwrap()
                .is_none()
        );

        // The same paths still accept a valid, explicitly reusable forced
        // grant; validation must not disable legitimate approvals.
        store.add_entry(&entry, now).unwrap();
        for _ in 0..2 {
            assert!(
                store
                    .match_command_force_config(&entry.command_raw, dir.path(), now, None)
                    .unwrap()
                    .is_some()
            );
        }
    }

    #[test]
    fn invalid_records_do_not_discard_valid_grants_issue_610() {
        let dir = TempDir::new().unwrap();
        let store = AllowOnceStore::new(dir.path().join("allow_once.jsonl"));
        let now = Utc::now();
        let scope = dir.path().to_str().unwrap();
        let pending = PendingExceptionRecord::new(
            now,
            scope,
            "git reset --hard HEAD",
            "blocked",
            &redaction_config(),
            true,
            None,
        );
        let entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            scope,
            true,
            false,
            &redaction_config(),
        );
        let mut forged = entry.clone();
        forged.created_at = format_timestamp(now + Duration::hours(1));
        forged.expires_at = format_timestamp(now + Duration::hours(2));
        assert_eq!(
            store.add_entry(&forged, now).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        std::fs::write(
            store.path(),
            format!(
                "not-json\n{}\n{}\n",
                serde_json::to_string(&forged).unwrap(),
                serde_json::to_string(&entry).unwrap()
            ),
        )
        .unwrap();
        let (entries, maintenance) = store.preview_active(now).unwrap();
        assert_eq!(entries, vec![entry.clone()]);
        assert_eq!(maintenance.parse_errors, 2);
        assert_eq!(
            std::fs::read_to_string(store.path())
                .unwrap()
                .lines()
                .count(),
            3
        );
        assert!(
            store
                .match_command("git reset --hard  HEAD", dir.path(), now, None)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .match_command(&entry.command_raw, dir.path(), now, None)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .match_command(&entry.command_raw, dir.path(), now, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn unreadable_store_snapshot_cannot_grant_or_discard_records_issue_610() {
        let dir = TempDir::new().unwrap();
        let allow_store = AllowOnceStore::new(dir.path().join("allow_once.jsonl"));
        let pending_store = PendingExceptionStore::new(dir.path().join("pending.jsonl"));
        let now = Utc::now();
        let scope = dir.path().to_str().unwrap();
        let pending = PendingExceptionRecord::new(
            now,
            scope,
            "git reset --hard HEAD",
            "blocked",
            &redaction_config(),
            true,
            None,
        );
        let entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            scope,
            true,
            false,
            &redaction_config(),
        );
        for (path, record) in [
            (allow_store.path(), serde_json::to_vec(&entry).unwrap()),
            (pending_store.path(), serde_json::to_vec(&pending).unwrap()),
        ] {
            // BufRead::lines cannot decode the first line. Never rewrite the
            // partial snapshot and silently discard a still-valid record.
            let mut bytes = vec![0xff, b'\n'];
            bytes.extend(record);
            bytes.push(b'\n');
            std::fs::write(path, &bytes).unwrap();
            let maintenance = if path == allow_store.path() {
                let (entries, maintenance) = allow_store.load_active(now).unwrap();
                assert!(entries.is_empty());
                maintenance
            } else {
                let (records, maintenance) = pending_store.load_active(now).unwrap();
                assert!(records.is_empty());
                maintenance
            };
            assert_eq!(maintenance.read_errors, 1);
            assert!(!maintenance.should_rewrite());
            assert_eq!(std::fs::read(path).unwrap(), bytes);
        }
    }

    #[test]
    fn project_scopes_follow_repository_boundaries_issue_610() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path().join("repo");
        let child = repo.join("child");
        let sibling = dir.path().join("repo-other");
        let nested = repo.join("nested");
        for path in [
            repo.join(".git"),
            child.clone(),
            sibling.clone(),
            nested.join(".git"),
        ] {
            std::fs::create_dir_all(path).unwrap();
        }
        let now = Utc::now();
        let pending = PendingExceptionRecord::new(
            now,
            child.to_str().unwrap(),
            "git reset --hard HEAD",
            "blocked",
            &redaction_config(),
            true,
            None,
        );
        let (kind, scope) = resolve_allow_once_scope(&child).unwrap();
        assert_eq!(kind, AllowOnceScopeKind::Project);
        assert_eq!(scope, repo.canonicalize().unwrap());
        let mut entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            kind,
            scope.to_str().unwrap(),
            false,
            false,
            &redaction_config(),
        );
        for cwd in [&repo, &child, &child.join(".."), &child.join(".")] {
            assert!(
                entry.matches_scope(cwd),
                "valid project cwd: {}",
                cwd.display()
            );
        }
        for cwd in [
            &sibling,
            &nested,
            &repo.join("../repo-other"),
            &dir.path().to_path_buf(),
            &PathBuf::from("."),
        ] {
            assert!(
                !entry.matches_scope(cwd),
                "escaped project cwd: {}",
                cwd.display()
            );
        }
        entry.scope_path = child.to_str().unwrap().to_string();
        assert!(
            !entry.matches_scope(&child),
            "a project subdirectory is not a project root"
        );

        entry.scope_path = repo.to_str().unwrap().to_string();
        entry.scope_kind = AllowOnceScopeKind::Cwd;
        assert!(entry.matches_scope(&repo));
        assert!(
            !entry.matches_scope(&child),
            "cwd scope cannot cover descendants"
        );

        // .git files are used for worktrees and submodules, which must keep
        // their own scope instead of borrowing the enclosing repository.
        let worktree = repo.join("worktree");
        std::fs::create_dir(&worktree).unwrap();
        std::fs::write(worktree.join(".git"), "gitdir: ../.git/worktrees/example\n").unwrap();
        let (kind, scope) = resolve_allow_once_scope(&worktree).unwrap();
        assert_eq!(kind, AllowOnceScopeKind::Project);
        assert_eq!(scope, worktree.canonicalize().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn project_scope_canonicalizes_symlinks_before_matching_issue_610() {
        let dir = TempDir::new().unwrap();
        let repo = dir.path().join("repo");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let alias = dir.path().join("repo-alias");
        let escape = repo.join("escape");
        std::os::unix::fs::symlink(&repo, &alias).unwrap();
        std::os::unix::fs::symlink(&outside, &escape).unwrap();
        let now = Utc::now();
        let pending = PendingExceptionRecord::new(
            now,
            alias.to_str().unwrap(),
            "git reset --hard HEAD",
            "blocked",
            &redaction_config(),
            true,
            None,
        );
        let (kind, scope) = resolve_allow_once_scope(&alias).unwrap();
        assert_eq!(scope, repo.canonicalize().unwrap());
        let entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            kind,
            scope.to_str().unwrap(),
            false,
            false,
            &redaction_config(),
        );
        assert!(entry.matches_scope(&alias));
        assert!(!entry.matches_scope(&escape));
        assert!(!entry.matches_scope(&escape.join("..")));
    }

    #[test]
    fn pending_codes_also_enforce_lifetime_and_schema_issue_610() {
        let (store, dir) = make_store();
        let now = DateTime::parse_from_rfc3339("2026-10-29T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let valid = PendingExceptionRecord::new(
            now,
            dir.path().to_str().unwrap(),
            "git reset --hard HEAD",
            "blocked",
            &redaction_config(),
            true,
            None,
        );
        for (created, expires, schema) in [
            (
                "2026-10-29T12:00:00Z",
                "2099-01-01T00:00:00Z",
                SCHEMA_VERSION,
            ),
            (
                "2026-10-29T12:00:01Z",
                "2026-10-30T12:00:00Z",
                SCHEMA_VERSION,
            ),
            ("invalid", "2026-10-30T12:00:00Z", SCHEMA_VERSION),
            (
                "2026-10-29T12:00:00Z",
                "2026-10-30T12:00:00Z",
                SCHEMA_VERSION + 1,
            ),
        ] {
            let mut record = valid.clone();
            record.created_at = created.to_string();
            record.expires_at = expires.to_string();
            record.schema_version = schema;
            std::fs::write(store.path(), serde_json::to_string(&record).unwrap()).unwrap();
            let (matches, maintenance) = store.lookup_by_code(&record.short_code, now).unwrap();
            assert!(matches.is_empty(), "{record:?}");
            assert_eq!(maintenance.parse_errors, 1);
        }
        assert!(valid_lifetime(
            "2026-10-29T13:00:00+01:00",
            "2026-10-30T13:00:00+01:00",
            now
        ));
        assert!(is_expired(
            &valid.expires_at,
            now + Duration::hours(EXPIRY_HOURS)
        ));
    }

    #[test]
    fn test_pending_lookup_by_code_returns_multiple_on_collision() {
        let (store, _dir) = make_store();
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();

        let record_a =
            PendingExceptionRecord::new(now, "/repo", "git status", "ok", &redaction, false, None);
        let mut record_b = PendingExceptionRecord::new(
            now,
            "/repo",
            "git reset --hard",
            "blocked",
            &redaction,
            false,
            None,
        );

        // Force a short-code collision (real collisions are unlikely; we want deterministic coverage).
        record_b.short_code = record_a.short_code.clone();

        let contents = format!(
            "{}\n{}\n",
            serde_json::to_string(&record_a).unwrap(),
            serde_json::to_string(&record_b).unwrap()
        );
        std::fs::write(store.path(), contents).unwrap();

        let (matches, _maintenance) = store.lookup_by_code(&record_a.short_code, now).unwrap();
        assert_eq!(matches.len(), 2);
    }

    // =========================================================================
    // Structured Logging Tests
    // =========================================================================

    #[test]
    fn test_allow_once_log_entry_code_issued() {
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();
        let record = PendingExceptionRecord::new(
            now,
            "/repo",
            "git reset --hard HEAD",
            "destructive command blocked",
            &redaction,
            false,
            Some("core.git".to_string()),
        );

        let entry = AllowOnceLogEntry::code_issued(&record, &redaction);
        assert_eq!(entry.event, "code_issued");
        assert_eq!(entry.short_code, record.short_code);
        assert_eq!(entry.full_hash, record.full_hash);
        assert_eq!(entry.cwd, "/repo");
        assert!(entry.reason.is_some());
        assert_eq!(entry.source, Some("core.git".to_string()));
    }

    #[test]
    fn test_allow_once_log_entry_code_resolved() {
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();
        let pending = PendingExceptionRecord::new(
            now,
            "/repo",
            "git reset --hard",
            "blocked",
            &redaction,
            false,
            None,
        );
        let allow_entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            "/repo",
            true,
            false,
            &redaction,
        );

        let entry = AllowOnceLogEntry::code_resolved(&allow_entry, &redaction);
        assert_eq!(entry.event, "code_resolved");
        assert_eq!(entry.scope_kind, Some("cwd".to_string()));
        assert_eq!(entry.single_use, Some(true));
        assert_eq!(entry.force_allow_config, Some(false));
    }

    #[test]
    fn test_allow_once_log_entry_allow_granted() {
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();
        let pending = PendingExceptionRecord::new(
            now,
            "/repo",
            "git reset --hard",
            "blocked",
            &redaction,
            false,
            None,
        );
        let allow_entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Project,
            "/repo",
            false,
            false,
            &redaction,
        );

        let entry =
            AllowOnceLogEntry::allow_granted(&allow_entry, &redaction, "allow_once", "/repo");
        assert_eq!(entry.event, "allow_granted");
        assert_eq!(entry.allowlist_layer, Some("allow_once".to_string()));
        assert_eq!(entry.scope_kind, Some("project".to_string()));
    }

    #[test]
    fn test_allow_once_log_entry_entry_consumed() {
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();
        let pending = PendingExceptionRecord::new(
            now,
            "/repo",
            "git reset --hard",
            "blocked",
            &redaction,
            true,
            None,
        );
        let allow_entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Cwd,
            "/repo",
            true,
            false,
            &redaction,
        );

        let entry = AllowOnceLogEntry::entry_consumed(&allow_entry, &redaction, "/repo");
        assert_eq!(entry.event, "entry_consumed");
        assert_eq!(entry.single_use, Some(true));
    }

    #[test]
    fn test_allow_once_log_entry_entry_expired() {
        let redaction = redaction_config();
        let entry = AllowOnceLogEntry::entry_expired(
            "ab12",
            "abc123def456",
            "/repo",
            "git reset --hard",
            "2026-01-11T06:30:00Z",
            &redaction,
        );
        assert_eq!(entry.event, "entry_expired");
        assert_eq!(entry.short_code, "ab12");
        assert_eq!(entry.expires_at, Some("2026-01-11T06:30:00Z".to_string()));
    }

    #[test]
    fn test_allow_once_log_entry_format_text() {
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();
        let record = PendingExceptionRecord::new(
            now,
            "/repo",
            "git reset --hard",
            "blocked",
            &redaction,
            true,
            None,
        );

        let entry = AllowOnceLogEntry::code_issued(&record, &redaction);
        let text = entry.format_text();

        assert!(text.contains("[allow-once:code_issued]"));
        assert!(text.contains("code="));
        assert!(text.contains("cwd=\"/repo\""));
        assert!(text.contains("single_use=true"));
    }

    #[test]
    fn test_allow_once_log_entry_format_json() {
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();
        let record = PendingExceptionRecord::new(
            now,
            "/repo",
            "git reset --hard",
            "blocked",
            &redaction,
            false,
            None,
        );

        let entry = AllowOnceLogEntry::code_issued(&record, &redaction);
        let json = entry.format_json();

        // Verify it's valid JSON and contains expected fields
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["event"], "code_issued");
        assert!(parsed["timestamp"].is_string());
        assert!(parsed["short_code"].is_string());
        assert!(parsed["full_hash"].is_string());
    }

    #[test]
    fn test_allow_once_log_entry_redaction_enabled() {
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = RedactionConfig {
            enabled: true,
            mode: crate::logging::RedactionMode::Full,
            max_argument_len: 8,
        };
        let marker = "DCG_SYNTHETIC_PRIVATE_ARGUMENT_9b4e";
        let record = PendingExceptionRecord::new(
            now,
            marker,
            &format!("git reset --hard {marker}"),
            &format!("producer {}", marker.to_lowercase()),
            &redaction,
            false,
            None,
        );

        let entry = AllowOnceLogEntry::code_issued(&record, &redaction);
        assert_eq!(entry.command, "[REDACTED]");
        let grant = AllowOnceEntry::from_pending(
            &record,
            now,
            AllowOnceScopeKind::Cwd,
            marker,
            true,
            false,
            &redaction,
        );
        for entry in [
            entry,
            AllowOnceLogEntry::code_resolved(&grant, &redaction),
            AllowOnceLogEntry::allow_granted(&grant, &redaction, "allow_once", marker),
            AllowOnceLogEntry::entry_consumed(&grant, &redaction, marker),
            AllowOnceLogEntry::entry_expired(
                &record.short_code,
                &record.full_hash,
                marker,
                marker,
                &record.expires_at,
                &redaction,
            ),
        ] {
            for serialized in [entry.format_json(), entry.format_text()] {
                assert!(
                    !serialized.to_lowercase().contains(&marker.to_lowercase()),
                    "{serialized}"
                );
                assert!(!serialized.contains(&record.short_code));
                assert!(!serialized.contains(&record.full_hash));
            }
        }
    }

    #[test]
    fn test_allow_once_log_entry_redaction_disabled() {
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = RedactionConfig {
            enabled: false,
            mode: crate::logging::RedactionMode::Full,
            max_argument_len: 8,
        };
        let record = PendingExceptionRecord::new(
            now,
            "/repo",
            "git reset --hard HEAD",
            "blocked",
            &redaction,
            false,
            None,
        );

        let entry = AllowOnceLogEntry::code_issued(&record, &redaction);
        assert_eq!(entry.command, "git reset --hard HEAD");
    }

    #[test]
    fn test_allow_once_log_redaction_covers_entire_records_issue_585() {
        const MARKER: &str = "DCG_SYNTHETIC_PRIVATE_ARGUMENT_9b4e";
        let marker_lower = MARKER.to_ascii_lowercase();
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let dir = TempDir::new().expect("tempdir");
        let cwd = dir.path().join(MARKER).to_str().unwrap().to_string();
        std::fs::create_dir_all(Path::new(&cwd).join(".git")).unwrap();
        let command = format!("git reset --hard {MARKER}");
        let reason = format!("Command uses {marker_lower}");
        let pending = PendingExceptionRecord::new(
            now,
            &cwd,
            &command,
            &reason,
            &RedactionConfig::default(),
            true,
            Some(MARKER.to_string()),
        );
        let allow_entry = AllowOnceEntry::from_pending(
            &pending,
            now,
            AllowOnceScopeKind::Project,
            &cwd,
            true,
            false,
            &RedactionConfig::default(),
        );
        let original_pending = pending.clone();
        let original_allow_entry = allow_entry.clone();

        // A record may predate the current logging configuration. Redact its
        // raw diagnostic and metadata at the audit boundary, regardless of
        // the command_redacted stored beside it.
        for (enabled, mode, full) in [
            (true, RedactionMode::Full, true),
            (false, RedactionMode::Full, false),
            (true, RedactionMode::None, false),
            (true, RedactionMode::Arguments, false),
        ] {
            let redaction = RedactionConfig {
                enabled,
                mode,
                max_argument_len: 8,
            };
            let entries = [
                (
                    "code_issued",
                    AllowOnceLogEntry::code_issued(&pending, &redaction),
                ),
                (
                    "code_resolved",
                    AllowOnceLogEntry::code_resolved(&allow_entry, &redaction),
                ),
                (
                    "allow_granted",
                    AllowOnceLogEntry::allow_granted(&allow_entry, &redaction, MARKER, &cwd),
                ),
                (
                    "entry_consumed",
                    AllowOnceLogEntry::entry_consumed(&allow_entry, &redaction, &cwd),
                ),
                (
                    "entry_expired",
                    AllowOnceLogEntry::entry_expired(
                        &pending.short_code,
                        &pending.full_hash,
                        &cwd,
                        &command,
                        &pending.expires_at,
                        &redaction,
                    ),
                ),
            ];

            for (event, entry) in &entries {
                assert_eq!(entry.event, *event);
                assert_eq!(
                    entry.short_code,
                    if full {
                        "[REDACTED]"
                    } else {
                        &pending.short_code
                    }
                );
                assert_eq!(
                    entry.full_hash,
                    if full {
                        "[REDACTED]"
                    } else {
                        &pending.full_hash
                    }
                );
                assert_eq!(
                    entry.expires_at.as_deref(),
                    Some(pending.expires_at.as_str())
                );
                assert_eq!(entry.cwd, if full { "[REDACTED]" } else { &cwd });
                assert_eq!(entry.command, if full { "[REDACTED]" } else { &command });
                if matches!(*event, "code_issued" | "code_resolved") {
                    assert_eq!(
                        entry.reason.as_deref(),
                        Some(if full {
                            "Diagnostic details redacted."
                        } else {
                            &reason
                        })
                    );
                }
                if matches!(*event, "code_resolved" | "allow_granted" | "entry_consumed") {
                    assert_eq!(entry.scope_kind.as_deref(), Some("project"));
                    assert_eq!(entry.single_use, Some(true));
                }
                for serialized in [entry.format_json(), entry.format_text()] {
                    assert_eq!(
                        serialized.to_ascii_lowercase().contains(&marker_lower),
                        !full,
                        "whole {event} record with enabled={enabled}, mode={mode:?}: {serialized}"
                    );
                    if full {
                        assert!(
                            !serialized.contains(&pending.full_hash),
                            "command digest must not permit candidate testing: {serialized}"
                        );
                        assert!(
                            !serialized.contains(&pending.short_code),
                            "short codes also derive from the command digest: {serialized}"
                        );
                    }
                }
            }

            for format in [AllowOnceLogFormat::Json, AllowOnceLogFormat::Text] {
                let path = dir
                    .path()
                    .join(format!("{enabled}-{mode:?}-{format:?}.log"));
                for (_, entry) in &entries {
                    log_allow_once_event(path.to_str().unwrap(), entry, format).unwrap();
                }
                let contents = std::fs::read_to_string(&path).unwrap();
                assert_eq!(contents.lines().count(), entries.len());
                assert_eq!(
                    contents.to_ascii_lowercase().contains(&marker_lower),
                    !full,
                    "persisted {format:?} records with enabled={enabled}, mode={mode:?}"
                );
                if full {
                    assert!(!contents.contains(&pending.full_hash));
                    assert!(!contents.contains(&pending.short_code));
                }
            }
        }

        // Redaction of audit copies must not change authorization state.
        assert_eq!(pending, original_pending);
        assert_eq!(allow_entry, original_allow_entry);
        assert!(allow_entry.matches_scope(Path::new(&cwd)));
        assert_eq!(allow_entry.command_raw, command);
    }

    #[test]
    fn test_allow_once_log_full_redaction_preserves_known_labels_issue_585() {
        let redaction = RedactionConfig {
            enabled: true,
            mode: RedactionMode::Full,
            max_argument_len: 8,
        };
        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        for source in ["ConfigOverride", "LegacyPattern", "Pack", "HeredocAst"] {
            let pending = PendingExceptionRecord::new(
                now,
                "/repo",
                "git reset --hard",
                "blocked",
                &redaction,
                true,
                Some(source.to_string()),
            );
            let entry = AllowOnceLogEntry::code_issued(&pending, &redaction);
            assert_eq!(entry.source.as_deref(), Some(source));

            let allow_entry = AllowOnceEntry::from_pending(
                &pending,
                now,
                AllowOnceScopeKind::Cwd,
                "/repo",
                true,
                false,
                &redaction,
            );
            let granted =
                AllowOnceLogEntry::allow_granted(&allow_entry, &redaction, "allow_once", "/repo");
            assert_eq!(granted.allowlist_layer.as_deref(), Some("allow_once"));
            assert_eq!(granted.scope_kind.as_deref(), Some("cwd"));
        }
    }

    #[test]
    fn test_allow_once_management_log_redaction_issue_585() {
        const MARKER: &str = "DCG_SYNTHETIC_PRIVATE_ARGUMENT_9b4e";
        let hash = compute_full_hash_with_secret("2026-01-10T06:30:00Z", "/repo", MARKER, None);
        let code = short_code_from_hash(&hash);
        let details = format!("target={code}, full_hash={hash}, reason={MARKER}");
        let dir = TempDir::new().expect("tempdir");

        for (enabled, mode, full) in [
            (true, RedactionMode::Full, true),
            (false, RedactionMode::Full, false),
            (true, RedactionMode::None, false),
            (true, RedactionMode::Arguments, false),
        ] {
            let redaction = RedactionConfig {
                enabled,
                mode,
                max_argument_len: 8,
            };
            let path = dir
                .path()
                .join(format!("management-{enabled}-{mode:?}.log"));
            for action in ["clear", "revoke", MARKER] {
                log_allow_once_action(path.to_str().unwrap(), action, &details, &redaction)
                    .unwrap();
            }
            let contents = std::fs::read_to_string(&path).unwrap();
            assert_eq!(contents.lines().count(), 3);
            assert!(contents.contains("[allow-once] clear:"));
            assert!(contents.contains("[allow-once] revoke:"));
            assert_eq!(
                contents
                    .to_ascii_lowercase()
                    .contains(&MARKER.to_ascii_lowercase()),
                !full,
                "management log with enabled={enabled}, mode={mode:?}: {contents}"
            );
            assert_eq!(contents.contains(&hash), !full);
            assert_eq!(contents.contains(&code), !full);
            if full {
                assert!(contents.contains("[allow-once] [REDACTED]: [REDACTED]"));
                assert!(contents.lines().all(|line| line.ends_with(": [REDACTED]")));
            } else {
                assert!(contents.lines().all(|line| line.ends_with(&details)));
            }
        }
    }

    #[test]
    fn test_log_allow_once_event_writes_to_file() {
        let dir = TempDir::new().expect("tempdir");
        let log_path = dir.path().join("allow_once.log");
        let log_file = log_path.to_string_lossy().to_string();

        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();
        let record = PendingExceptionRecord::new(
            now,
            "/repo",
            "git reset --hard",
            "blocked",
            &redaction,
            false,
            None,
        );

        let entry = AllowOnceLogEntry::code_issued(&record, &redaction);
        log_allow_once_event(&log_file, &entry, AllowOnceLogFormat::Text).unwrap();

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(contents.contains("[allow-once:code_issued]"));
        assert!(contents.contains("code="));
    }

    #[test]
    fn test_log_allow_once_event_json_format() {
        let dir = TempDir::new().expect("tempdir");
        let log_path = dir.path().join("allow_once.log");
        let log_file = log_path.to_string_lossy().to_string();

        let now = DateTime::parse_from_rfc3339("2026-01-10T06:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let redaction = redaction_config();
        let record = PendingExceptionRecord::new(
            now,
            "/repo",
            "git reset --hard",
            "blocked",
            &redaction,
            false,
            None,
        );

        let entry = AllowOnceLogEntry::code_issued(&record, &redaction);
        log_allow_once_event(&log_file, &entry, AllowOnceLogFormat::Json).unwrap();

        let contents = std::fs::read_to_string(&log_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        assert_eq!(parsed["event"], "code_issued");
    }

    #[test]
    fn test_allow_once_event_kind_labels() {
        assert_eq!(AllowOnceEventKind::CodeIssued.label(), "code_issued");
        assert_eq!(AllowOnceEventKind::CodeResolved.label(), "code_resolved");
        assert_eq!(AllowOnceEventKind::AllowGranted.label(), "allow_granted");
        assert_eq!(AllowOnceEventKind::EntryConsumed.label(), "entry_consumed");
        assert_eq!(AllowOnceEventKind::EntryExpired.label(), "entry_expired");
    }

    // =========================================================================
    // HMAC Hardening Tests (oien.1.10)
    // =========================================================================
    //
    // Tests use compute_full_hash_with_secret directly to avoid env var manipulation.

    #[test]
    fn test_hmac_hash_differs_from_plain_hash() {
        // Without secret: should produce plain SHA256
        let plain_hash =
            compute_full_hash_with_secret("2099-01-01T00:00:00Z", "/repo", "git status", None);

        // With secret: should produce HMAC-SHA256 (different hash)
        let hmac_hash = compute_full_hash_with_secret(
            "2099-01-01T00:00:00Z",
            "/repo",
            "git status",
            Some("test-secret-key"),
        );

        // Hashes should be different
        assert_ne!(
            plain_hash, hmac_hash,
            "HMAC hash should differ from plain SHA256 hash"
        );

        // Both should be valid hex strings of 64 chars (256 bits)
        assert_eq!(plain_hash.len(), 64);
        assert_eq!(hmac_hash.len(), 64);
    }

    #[test]
    fn test_hmac_hash_is_deterministic() {
        let hash1 = compute_full_hash_with_secret(
            "2099-01-01T00:00:00Z",
            "/repo",
            "git status",
            Some("deterministic-secret"),
        );
        let hash2 = compute_full_hash_with_secret(
            "2099-01-01T00:00:00Z",
            "/repo",
            "git status",
            Some("deterministic-secret"),
        );

        assert_eq!(
            hash1, hash2,
            "Same inputs with same secret should produce same HMAC"
        );
    }

    #[test]
    fn test_different_secrets_produce_different_hashes() {
        let hash1 = compute_full_hash_with_secret(
            "2099-01-01T00:00:00Z",
            "/repo",
            "git status",
            Some("secret-one"),
        );
        let hash2 = compute_full_hash_with_secret(
            "2099-01-01T00:00:00Z",
            "/repo",
            "git status",
            Some("secret-two"),
        );

        assert_ne!(
            hash1, hash2,
            "Different secrets should produce different HMAC hashes"
        );
    }

    #[test]
    fn test_backwards_compatible_hash_without_secret() {
        // Ensure the expected hash from test_full_hash_derivation_is_stable_and_lowercase
        // is preserved when no secret is set (backwards compatibility)
        let hash =
            compute_full_hash_with_secret("2099-01-01T00:00:00Z", "/repo", "git status", None);

        assert_eq!(
            hash, "17a268f67ce0aab3bc5015427e3ba8fd1d643d25f9f13dca1332c13818a5ac63",
            "Hash without secret should match original implementation"
        );
    }

    // =========================================================================
    // Numeric Short Code Tests (git_safety_guard-z72c)
    // =========================================================================

    #[test]
    fn test_numeric_code_generation() {
        // Generate many codes and verify all are 6-digit numeric
        for i in 0..1000 {
            // Create unique hashes by using different inputs
            let hash = compute_full_hash(
                "2099-01-01T00:00:00Z",
                &format!("/repo/{i}"),
                &format!("command {i}"),
            );
            let code = short_code_from_hash(&hash);
            assert_eq!(
                code.len(),
                6,
                "Code '{code}' should be 6 characters, got {}",
                code.len()
            );
            assert!(
                code.chars().all(|c| c.is_ascii_digit()),
                "Code '{code}' should contain only digits"
            );
        }
    }

    #[test]
    fn test_code_uniqueness() {
        // Generate many codes and check collision rate against the new
        // 1_000_000 codespace. Birthday paradox: expected collisions for
        // 10000 samples in 1M space ~50 (vs ~500 for 100k), so we should
        // see at least 9940 unique codes.
        let mut codes = std::collections::HashSet::new();
        for i in 0..10000 {
            let hash = compute_full_hash(
                "2099-01-01T00:00:00Z",
                &format!("/repo/{i}"),
                &format!("command {i}"),
            );
            codes.insert(short_code_from_hash(&hash));
        }
        assert!(
            codes.len() > 9900,
            "Expected >9900 unique codes (1M codespace), got {}",
            codes.len()
        );
    }

    #[test]
    fn test_code_format_validation() {
        // Valid 6-digit codes
        fn is_valid_bypass_code(code: &str) -> bool {
            code.len() == 6 && code.chars().all(|c| c.is_ascii_digit())
        }

        assert!(is_valid_bypass_code("123456"));
        assert!(is_valid_bypass_code("000000"));
        assert!(is_valid_bypass_code("999999"));
        assert!(!is_valid_bypass_code("12345")); // Too short (old 5-digit)
        assert!(!is_valid_bypass_code("1234567")); // Too long
        assert!(!is_valid_bypass_code("12345a")); // Contains letter
        assert!(!is_valid_bypass_code("abcdef")); // All letters
    }

    #[test]
    fn test_short_code_edge_cases() {
        // Test with very short hashes (edge case)
        assert_eq!(short_code_from_hash("0").len(), 6);
        assert_eq!(short_code_from_hash("abc").len(), 6);
        assert_eq!(short_code_from_hash("1234567").len(), 6);

        // All should be numeric
        assert!(
            short_code_from_hash("0")
                .chars()
                .all(|c| c.is_ascii_digit())
        );
        assert!(
            short_code_from_hash("abc")
                .chars()
                .all(|c| c.is_ascii_digit())
        );
        assert!(
            short_code_from_hash("1234567")
                .chars()
                .all(|c| c.is_ascii_digit())
        );

        // Test with exactly 8 characters
        let code = short_code_from_hash("12345678");
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_short_code_leading_zeros_preserved() {
        // Create a hash that produces a small number to verify leading zeros.
        // 0x00000001 % 1_000_000 = 1, should format as "000001"
        let code = short_code_from_hash("0000000000000001");
        assert_eq!(code.len(), 6);
        assert_eq!(code, "000001");
    }

    // ========================================================================
    // Rotation tests (git_safety_guard-f81d)
    // ========================================================================

    /// Build N synthetic active records that will not expire for the test.
    fn synthetic_active_records(n: usize, base_now: DateTime<Utc>) -> Vec<PendingExceptionRecord> {
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let record = PendingExceptionRecord::new(
                base_now,
                "/repo",
                &format!("git command-{i}"),
                "blocked",
                &redaction_config(),
                false,
                None,
            );
            out.push(record);
        }
        out
    }

    #[test]
    fn test_rotation_archives_oldest_when_over_cap() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("pending.jsonl");
        // record_block reads Utc::now() directly, so seed pre-records
        // relative to wall-clock time so they aren't pruned as expired.
        let now = Utc::now();

        // Pre-populate the file with MAX_PENDING_LINES + 5 records.
        let pre_records = synthetic_active_records(MAX_PENDING_LINES + 5, now);
        {
            let mut file = std::fs::File::create(&path).unwrap();
            for record in &pre_records {
                let line = serde_json::to_string(record).unwrap();
                use std::io::Write;
                file.write_all(line.as_bytes()).unwrap();
                file.write_all(b"\n").unwrap();
            }
        }

        let store = PendingExceptionStore::new(path.clone());
        let (_record, _maintenance) = store
            .record_block(
                "git brand-new",
                "/repo",
                "blocked",
                &redaction_config(),
                false,
                None,
                None,
            )
            .expect("record_block must succeed");

        // Live file should now contain only newest half + the new record.
        let (active, _) = store.load_active(Utc::now()).unwrap();
        assert_eq!(
            active.len(),
            MAX_PENDING_LINES / 2 + 1,
            "live file should hold newest half + the just-appended record"
        );

        // Archive file should exist with the oldest portion.
        let archive = path.with_extension("jsonl.1");
        assert!(archive.exists(), "rotation must create pending.jsonl.1");
        let archived = std::fs::read_to_string(&archive).unwrap();
        let archived_lines = archived.lines().count();
        assert_eq!(
            archived_lines,
            (MAX_PENDING_LINES + 5) - (MAX_PENDING_LINES / 2),
            "archive should hold every record above the keep threshold"
        );
    }

    #[test]
    fn test_record_block_under_cap_does_not_rotate() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("pending.jsonl");

        let store = PendingExceptionStore::new(path.clone());
        for i in 0..50 {
            store
                .record_block(
                    &format!("git status-{i}"),
                    "/repo",
                    "blocked",
                    &redaction_config(),
                    false,
                    None,
                    None,
                )
                .expect("record_block");
        }

        // No archive file should be created under the cap.
        let archive = path.with_extension("jsonl.1");
        assert!(
            !archive.exists(),
            "below-cap activity must not create pending.jsonl.1"
        );
    }

    // =========================================================================
    // Issue #291: bounded persistence for the hook deny path
    // =========================================================================

    fn small_budget() -> PersistBudget {
        PersistBudget {
            lock_wait: std::time::Duration::from_millis(40),
            allow_maintenance: true,
            maintenance_recheck: None,
        }
    }

    #[test]
    fn test_291_record_block_bounded_uncontended_issues_record() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("pending.jsonl");
        let store = PendingExceptionStore::new(path.clone());

        let result = store
            .record_block_bounded(
                "git reset --hard",
                "/repo",
                "blocked",
                &redaction_config(),
                false,
                None,
                None,
                small_budget(),
            )
            .expect("record_block_bounded");

        let (record, _maintenance) = result.expect("uncontended store must issue a record");
        assert!(!record.short_code.is_empty());
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains(&record.short_code));
    }

    #[test]
    fn test_291_record_block_bounded_contended_returns_none_within_bound() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("pending.jsonl");
        let store = PendingExceptionStore::new(path.clone());

        // Hold the exclusive lock from a second handle (flock is per open
        // file description, so this contends even within one process).
        let holder = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .expect("open lock holder");
        holder.lock_exclusive().expect("hold lock");

        let started = std::time::Instant::now();
        let result = store
            .record_block_bounded(
                "git reset --hard",
                "/repo",
                "blocked",
                &redaction_config(),
                false,
                None,
                None,
                small_budget(),
            )
            .expect("contention is Ok(None), not an error");
        let elapsed = started.elapsed();

        assert!(result.is_none(), "contended store must not issue a code");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "bounded wait must give up promptly, took {elapsed:?}"
        );
        FileExt::unlock(&holder).expect("unlock");

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            content.is_empty(),
            "no record may be appended on contention"
        );
    }

    #[test]
    fn test_291_record_block_bounded_skips_maintenance_when_budget_low() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("pending.jsonl");
        let store = PendingExceptionStore::new(path.clone());

        // Seed an EXPIRED record directly so maintenance would prune it.
        let expired = PendingExceptionRecord::new(
            Utc::now() - Duration::hours(EXPIRY_HOURS * 2),
            "/repo",
            "git push --force",
            "blocked",
            &redaction_config(),
            false,
            None,
        );
        let line = serde_json::to_string(&expired).unwrap();
        std::fs::write(&path, format!("{line}\n")).unwrap();

        let no_maintenance = PersistBudget {
            lock_wait: std::time::Duration::from_millis(40),
            allow_maintenance: false,
            maintenance_recheck: None,
        };
        let (_record, maintenance) = store
            .record_block_bounded(
                "git reset --hard",
                "/repo",
                "blocked",
                &redaction_config(),
                false,
                None,
                None,
                no_maintenance,
            )
            .expect("record_block_bounded")
            .expect("uncontended store must issue a record");

        assert!(
            maintenance.is_empty(),
            "maintenance must be skipped when the budget is low"
        );
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            content.contains(&expired.short_code),
            "expired record must survive (pruning deferred), content: {content}"
        );
        assert_eq!(content.lines().count(), 2, "append still happened");
    }

    #[test]
    fn test_292_maintenance_recheck_reflects_the_post_lock_deadline() {
        // The caller's `allow_maintenance` is measured BEFORE a lock wait of
        // up to 150ms. An already-exhausted deadline at lock time must veto
        // the stale `true`.
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("pending.jsonl");
        let store = PendingExceptionStore::new(path.clone());

        let expired = PendingExceptionRecord::new(
            Utc::now() - Duration::hours(EXPIRY_HOURS * 2),
            "/repo",
            "git push --force",
            "blocked",
            &redaction_config(),
            false,
            None,
        );
        std::fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&expired).unwrap()),
        )
        .unwrap();

        let stale_budget = PersistBudget {
            lock_wait: std::time::Duration::from_millis(40),
            // Stale pre-lock estimate.
            allow_maintenance: true,
            maintenance_recheck: Some(MaintenanceRecheck {
                deadline: crate::perf::Deadline::new(std::time::Duration::ZERO),
                min_budget: std::time::Duration::from_millis(250),
            }),
        };
        let (_record, maintenance) = store
            .record_block_bounded(
                "git reset --hard",
                "/repo",
                "blocked",
                &redaction_config(),
                false,
                None,
                None,
                stale_budget,
            )
            .expect("record_block_bounded")
            .expect("uncontended store must issue a record");

        assert!(
            maintenance.is_empty(),
            "exhausted deadline at lock time must veto the stale allow_maintenance"
        );
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains(&expired.short_code),
            "pruning must have been deferred"
        );
    }

    #[test]
    fn test_292_watermark_forces_maintenance_despite_low_budget() {
        // Starvation guard: the hook deny path is the only production caller
        // and routinely has too little budget for maintenance, so without a
        // watermark override a busy store would grow to MAX_PENDING_BYTES and
        // then refuse every future allow-once code, silently and forever.
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("pending.jsonl");
        let store = PendingExceptionStore::new(path.clone());

        let expired = PendingExceptionRecord::new(
            Utc::now() - Duration::hours(EXPIRY_HOURS * 2),
            "/repo",
            "git push --force",
            "blocked",
            &redaction_config(),
            false,
            None,
        );
        let line = format!("{}\n", serde_json::to_string(&expired).unwrap());
        let copies = (PENDING_MAINTENANCE_WATERMARK_BYTES as usize / line.len()) + 16;
        std::fs::write(&path, line.repeat(copies)).unwrap();
        assert!(
            std::fs::metadata(&path).unwrap().len() > PENDING_MAINTENANCE_WATERMARK_BYTES,
            "store must start above the watermark"
        );

        let no_maintenance = PersistBudget {
            lock_wait: std::time::Duration::from_millis(200),
            allow_maintenance: false,
            maintenance_recheck: None,
        };
        let (record, maintenance) = store
            .record_block_bounded(
                "git reset --hard",
                "/repo",
                "blocked",
                &redaction_config(),
                false,
                None,
                None,
                no_maintenance,
            )
            .expect("record_block_bounded must not hit the hard cap")
            .expect("uncontended store must issue a record");

        assert!(
            maintenance.pruned_expired > 0,
            "maintenance must run above the watermark even with no budget"
        );
        let after = std::fs::metadata(&path).unwrap().len();
        assert!(
            after < PENDING_MAINTENANCE_WATERMARK_BYTES,
            "the forced pass must bring the store back under the watermark, got {after}"
        );
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            content.contains(&record.short_code),
            "the new record must still be appended"
        );
    }
}
