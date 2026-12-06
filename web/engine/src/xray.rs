//! The `xray` request: how dcg reads one command, for a page that colours it
//! character by character.
//!
//! Every view comes from a public library function that the evaluator itself
//! calls on its way to a verdict; nothing here re-derives dcg's reading. The
//! verdict is the one `test` gives. Every offset in the answer is in UTF-16
//! code units, which is how JavaScript strings index, except the verdict's
//! `matched_span`, which stays in UTF-8 bytes as `dcg test` prints it, with
//! `span16` beside it.
//!
//! The views are POSIX readings. For PowerShell and Cmd, dcg runs its own
//! dialect overlays after or instead of some of them, and those are not
//! public; each view that differs there says so in a `note`.

use destructive_command_guard::config::Config;
use destructive_command_guard::context::{
    SpanKind, classify_command, sanitize_for_pattern_matching,
};
use destructive_command_guard::heredoc::{
    ExtractedContent, ExtractionResult, HeredocType, ScriptLanguage, TriggerResult, check_triggers,
    extract_content,
};
use destructive_command_guard::normalize::{
    NormalizeTokenKind, normalize_command_in_dialect, strip_wrapper_prefixes,
    tokenize_for_normalization,
};
use serde::Serialize;

use super::{Dialect, Prepared, TestOutput, test_output};

/// UTF-8 byte offsets in one string, as UTF-16 code unit offsets.
pub(crate) struct Utf16<'a> {
    text: &'a str,
    /// The UTF-16 offset of the character each byte belongs to, and of the end.
    at: Vec<u32>,
}

impl<'a> Utf16<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        let mut at = vec![0_u32; text.len() + 1];
        let mut unit = 0_u32;
        for (byte, ch) in text.char_indices() {
            at[byte..byte + ch.len_utf8()].fill(unit);
            unit += u32::try_from(ch.len_utf16()).unwrap_or(2);
        }
        at[text.len()] = unit;
        Self { text, at }
    }

    /// A start offset: a byte inside a character counts from that character.
    fn start(&self, byte: usize) -> usize {
        self.at[byte.min(self.text.len())] as usize
    }

    /// An end offset: a byte inside a character counts to that character's end.
    fn end(&self, byte: usize) -> usize {
        let mut byte = byte.min(self.text.len());
        while !self.text.is_char_boundary(byte) {
            byte += 1;
        }
        self.at[byte] as usize
    }

    /// A byte range as a UTF-16 range. A reversed range becomes empty.
    pub(crate) fn range(&self, start: usize, end: usize) -> (usize, usize) {
        let start16 = self.start(start);
        (start16, self.end(end).max(start16))
    }

    fn span(&self, start: usize, end: usize) -> Range16 {
        let (start, end) = self.range(start, end);
        Range16 { start, end }
    }
}

#[derive(Serialize)]
pub(crate) struct XrayOutput {
    command: String,
    dialect: &'static str,
    /// The command's length in UTF-16 code units.
    length: usize,
    verdict: Verdict,
    /// Whether the keyword gate let the command through without reading it
    /// against any pack: nothing in it names a tool an enabled pack covers.
    quick_rejected: bool,
    /// `classify_command`: what the shell would execute and what is data.
    spans: Vec<Classified>,
    /// `sanitize_for_pattern_matching`: the text the regex packs are run on.
    matched: Matched,
    /// `strip_wrapper_prefixes`: the wrappers dcg looks through.
    wrappers: Wrappers,
    /// `normalize_command_in_dialect`: wrappers stripped and command words
    /// decoded and reduced to their names (`/usr/bin/git` reads as `git`).
    normalized: String,
    /// `tokenize_for_normalization`: the simple commands between separators.
    segments: Vec<Range16>,
    separators: Vec<Separator>,
    /// `check_triggers` and `extract_content`: heredocs and inline programs.
    embedded: Embedded,
}

#[derive(Serialize)]
struct Verdict {
    #[serde(flatten)]
    test: TestOutput,
    #[serde(skip_serializing_if = "Option::is_none")]
    span16: Option<(usize, usize)>,
}

#[derive(Serialize)]
struct Range16 {
    start: usize,
    end: usize,
}

#[derive(Serialize)]
struct Classified {
    start: usize,
    end: usize,
    kind: &'static str,
}

#[derive(Serialize)]
struct Matched {
    /// Same UTF-8 length as the command: each masked byte is an ASCII space,
    /// so a masked non-ASCII character becomes one space per byte. Colour by
    /// `masked`, which is in the command's own offsets.
    text: String,
    masked: Vec<Range16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'static str>,
}

#[derive(Serialize)]
struct Wrappers {
    normalized: String,
    stripped: Vec<Stripped>,
    /// The walk stopped at its bound with a wrapper still in front.
    limit_reached: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'static str>,
}

#[derive(Serialize)]
struct Stripped {
    kind: &'static str,
    text: String,
    /// Where the stripped text sits in the command, when it appears there
    /// verbatim; a wrapper the library rewrote while stripping has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    start: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end: Option<usize>,
}

#[derive(Serialize)]
struct Separator {
    start: usize,
    end: usize,
    op: String,
}

#[derive(Serialize)]
struct Embedded {
    /// The tier-1 screen: whether anything here could be a heredoc or an
    /// inline program. When it is false nothing is extracted.
    triggered: bool,
    /// "none" (not triggered), "no_content", "extracted", "partial",
    /// "skipped" or "failed".
    status: &'static str,
    items: Vec<Item>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skipped: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct Item {
    /// "heredoc", "herestring" or "inline" (`-c`/`-e` and the like).
    kind: &'static str,
    language: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    delimiter: Option<String>,
    quoted: bool,
    /// The program that receives the text, when dcg knows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    /// The whole construct in the command.
    start: usize,
    end: usize,
    /// The body's own range, when it sits in the command verbatim.
    #[serde(skip_serializing_if = "Option::is_none")]
    body_start: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_end: Option<usize>,
    body: String,
}

pub(crate) fn xray(
    config: &Config,
    command: &str,
    packs: Vec<String>,
    dialect: Dialect,
) -> XrayOutput {
    let utf16 = Utf16::new(command);
    let prepared = Prepared::new(config, packs, dialect);
    let (result, resolved_mode) = prepared.evaluate(command);
    let test = test_output(command, &result, resolved_mode, &prepared.agent_info);
    let span16 = test.matched_span.map(|(s, e)| utf16.range(s, e));

    let spans = classify_command(command)
        .spans()
        .iter()
        .map(|span| {
            let (start, end) = utf16.range(span.byte_range.start, span.byte_range.end);
            Classified {
                start,
                end,
                kind: span_kind(span.kind),
            }
        })
        .collect();

    // The tier-2 extraction the evaluator runs once tier 1 triggers, with the
    // configured limits.
    let extraction = (check_triggers(command) == TriggerResult::Triggered)
        .then(|| extract_content(command, &prepared.heredoc_settings.limits));
    // A heredoc body is read as embedded text, not as shell segments, so the
    // segment view skips from the start of each body to the end of its
    // construct (the terminator line).
    let bodies: Vec<(usize, usize)> = match &extraction {
        Some(
            ExtractionResult::Extracted(found)
            | ExtractionResult::Partial {
                extracted: found, ..
            },
        ) => found
            .iter()
            .filter(|c| c.heredoc_type.is_some_and(|t| t != HeredocType::HereString))
            .filter_map(|c| {
                c.content_range
                    .as_ref()
                    .map(|r| (r.start, c.byte_range.end))
            })
            .collect(),
        _ => Vec::new(),
    };
    let (segments, separators) = segments(command, &bodies, &utf16);
    let embedded = embedded(extraction, &utf16);

    XrayOutput {
        command: command.to_string(),
        dialect: dialect.label(),
        length: utf16.start(command.len()),
        verdict: Verdict { test, span16 },
        quick_rejected: result.quick_rejected,
        spans,
        matched: matched(command, dialect, &utf16),
        wrappers: wrappers(command, dialect, &utf16),
        normalized: normalize_command_in_dialect(command, dialect.shell()).into_owned(),
        segments,
        separators,
        embedded,
    }
}

const fn span_kind(kind: SpanKind) -> &'static str {
    match kind {
        SpanKind::Executed => "executed",
        SpanKind::Argument => "argument",
        SpanKind::InlineCode => "inline_code",
        SpanKind::Data => "data",
        SpanKind::HeredocBody => "heredoc_body",
        SpanKind::Unknown => "unknown",
        SpanKind::Comment => "comment",
    }
}

const fn language(language: ScriptLanguage) -> &'static str {
    match language {
        ScriptLanguage::Bash => "bash",
        ScriptLanguage::Go => "go",
        ScriptLanguage::Php => "php",
        ScriptLanguage::Python => "python",
        ScriptLanguage::Ruby => "ruby",
        ScriptLanguage::Perl => "perl",
        ScriptLanguage::JavaScript => "javascript",
        ScriptLanguage::TypeScript => "typescript",
        ScriptLanguage::Unknown => "unknown",
    }
}

fn matched(command: &str, dialect: Dialect, utf16: &Utf16<'_>) -> Matched {
    if dialect == Dialect::Cmd {
        return Matched {
            text: command.to_string(),
            masked: Vec::new(),
            note: Some(
                "Cmd: dcg does not run this POSIX sanitizer; its own Cmd token overlay masks data, and that overlay is not public.",
            ),
        };
    }
    let text = sanitize_for_pattern_matching(command).into_owned();
    let note = (dialect == Dialect::Ps).then_some(
        "PowerShell: dcg starts from this view unless it would hide a PowerShell statement separator, and its PowerShell overlays mask more; those steps are not public.",
    );
    let (original, sanitized) = (command.as_bytes(), text.as_bytes());
    if original.len() != sanitized.len() {
        // The sanitizer documents a same-length result; if that ever changes,
        // the ranges below would be wrong, so none are reported.
        return Matched {
            text,
            masked: Vec::new(),
            note: Some(
                "The sanitized text is not the command's length, so no masked ranges are given.",
            ),
        };
    }
    // A masked byte is a space where the command has something else. A space
    // in the command between two masked runs is blank either way, so it joins
    // them into one range.
    let mut masked = Vec::new();
    let mut run: Option<(usize, usize)> = None;
    for (i, (&o, &s)) in original.iter().zip(sanitized).enumerate() {
        if s == b' ' && o != b' ' {
            run = Some(run.map_or((i, i + 1), |(start, _)| (start, i + 1)));
        } else if o != b' '
            && let Some((start, end)) = run.take()
        {
            masked.push(utf16.span(start, end));
        }
    }
    if let Some((start, end)) = run {
        masked.push(utf16.span(start, end));
    }
    Matched { text, masked, note }
}

fn wrappers(command: &str, dialect: Dialect, utf16: &Utf16<'_>) -> Wrappers {
    if dialect != Dialect::Posix {
        return Wrappers {
            normalized: command.to_string(),
            stripped: Vec::new(),
            limit_reached: false,
            note: Some(
                "PowerShell and Cmd run sudo, env and NAME=value as ordinary words, so dcg strips no wrappers there.",
            ),
        };
    }
    let stripped = strip_wrapper_prefixes(command);
    // The library walks a trimmed copy and records each wrapper's text; find
    // each in turn in the command, left to right.
    let mut cursor = command.len() - command.trim_start().len();
    let wrappers = stripped
        .stripped_wrappers
        .iter()
        .map(|w| {
            let text = w.stripped_text.as_str();
            let at = command.get(cursor..).and_then(|rest| {
                let skipped = rest.len() - rest.trim_start().len();
                if rest[skipped..].starts_with(text) {
                    Some(cursor + skipped)
                } else {
                    rest.find(text).map(|i| cursor + i)
                }
            });
            let (start, end) = match at.filter(|_| !text.is_empty()) {
                Some(at) => {
                    cursor = at + text.len();
                    let (start, end) = utf16.range(at, at + text.len());
                    (Some(start), Some(end))
                }
                None => (None, None),
            };
            Stripped {
                kind: w.wrapper_type,
                text: text.to_string(),
                start,
                end,
            }
        })
        .collect();
    Wrappers {
        normalized: stripped.normalized.into_owned(),
        stripped: wrappers,
        limit_reached: stripped.wrapper_limit_reached,
        note: None,
    }
}

fn segments(
    command: &str,
    bodies: &[(usize, usize)],
    utf16: &Utf16<'_>,
) -> (Vec<Range16>, Vec<Separator>) {
    let mut segments = Vec::new();
    let mut separators = Vec::new();
    let mut current: Option<(usize, usize)> = None;
    for token in tokenize_for_normalization(command) {
        let range = token.byte_range.clone();
        if bodies
            .iter()
            .any(|&(start, end)| range.start >= start && range.end <= end)
        {
            continue;
        }
        match token.kind {
            NormalizeTokenKind::Word => {
                current = Some(current.map_or((range.start, range.end), |(s, _)| (s, range.end)));
            }
            NormalizeTokenKind::Separator => {
                if let Some((start, end)) = current.take() {
                    segments.push(utf16.span(start, end));
                }
                let (start, end) = utf16.range(range.start, range.end);
                separators.push(Separator {
                    start,
                    end,
                    op: command.get(range).unwrap_or_default().to_string(),
                });
            }
        }
    }
    if let Some((start, end)) = current {
        segments.push(utf16.span(start, end));
    }
    (segments, separators)
}

fn embedded(extraction: Option<ExtractionResult>, utf16: &Utf16<'_>) -> Embedded {
    let item = |c: &ExtractedContent| {
        let (start, end) = utf16.range(c.byte_range.start, c.byte_range.end);
        let body = c
            .content_range
            .as_ref()
            .map(|r| utf16.range(r.start, r.end));
        Item {
            kind: match c.heredoc_type {
                None => "inline",
                Some(HeredocType::HereString) => "herestring",
                Some(_) => "heredoc",
            },
            language: language(c.language),
            delimiter: c.delimiter.clone(),
            quoted: c.quoted,
            target: c.target_command.clone(),
            start,
            end,
            body_start: body.map(|b| b.0),
            body_end: body.map(|b| b.1),
            body: c.content.clone(),
        }
    };
    let mut out = Embedded {
        triggered: false,
        status: "none",
        items: Vec::new(),
        skipped: Vec::new(),
        error: None,
    };
    let Some(result) = extraction else {
        return out;
    };
    out.triggered = true;
    match result {
        ExtractionResult::NoContent => out.status = "no_content",
        ExtractionResult::Extracted(found) => {
            out.status = "extracted";
            out.items = found.iter().map(item).collect();
        }
        ExtractionResult::Partial { extracted, skipped } => {
            out.status = "partial";
            out.items = extracted.iter().map(item).collect();
            out.skipped = skipped.iter().map(ToString::to_string).collect();
        }
        ExtractionResult::Skipped(skipped) => {
            out.status = "skipped";
            out.skipped = skipped.iter().map(ToString::to_string).collect();
        }
        ExtractionResult::Failed(error) => {
            out.status = "failed";
            out.error = Some(error);
        }
    }
    out
}
