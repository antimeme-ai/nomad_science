//! Principled, corpus-agnostic structural `FLAG_QUOTED_EXAMPLE` tagger.
//!
//! Detects:
//! 1. Balanced inline quotes (`"..."`, `“...”`, `‘...’`, `«...»`) bounded within paragraphs
//!    and a maximum byte length so unclosed quotes never swallow a document, with guards
//!    against decades (`‘90s`), contractions (`‘tis`/`‘cause`), and inch marks (`2" wide`).
//! 2. Markdown/indented block-quoted excerpts (`> ...` excluding numeric comparisons like
//!    `> 0.05`, plus colon-introduced indented blocks).
//! 3. Explicit multi-word forensic example-table headers (`Tortured phrase`, `Original phrase`,
//!    `Sample prompt`, `Sample output`, `Illustrative example`, etc.).

use ns_core::flags::FLAG_QUOTED_EXAMPLE;
use ns_core::slab::SpanRec;

const MAX_INLINE_QUOTE_BYTES: usize = 1_024;
const MAX_BLOCK_QUOTE_BYTES: usize = 4_096;
const MAX_EXAMPLE_TABLE_BYTES: usize = 16_384;

/// Structural category of a detected quoted or illustrative example span.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QuotedKind {
    InlineQuote = 0,
    BlockQuote = 1,
    ExampleTable = 2,
}

/// Byte range `[byte_start, byte_end)` tagged as a quoted or illustrative example.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct QuotedRange {
    pub byte_start: u32,
    pub byte_end: u32,
    pub kind: QuotedKind,
}

/// Detects all balanced inline quotes, block-quoted excerpts, and example-table bodies in `text`.
#[must_use]
pub fn detect_quoted_example_ranges(text: &str) -> Vec<QuotedRange> {
    let mut ranges = Vec::new();
    detect_inline_quotes(text, &mut ranges);
    detect_block_quotes(text, &mut ranges);
    detect_example_tables(text, &mut ranges);
    normalize_ranges(ranges)
}

/// Detects quoted/example ranges in `text` and sets `FLAG_QUOTED_EXAMPLE` on `SpanRec`s
/// where quoted/example ranges cover a substantial (`>= 50%`) share of the span's
/// non-whitespace bytes (or the entire trimmed span inside a block quote / example table).
pub fn tag_quoted_spans(text: &str, spans: &mut [SpanRec]) -> Vec<QuotedRange> {
    let ranges = detect_quoted_example_ranges(text);
    if ranges.is_empty() || spans.is_empty() {
        return ranges;
    }
    let text_len = text.len();
    for span in spans {
        let s0 = (span.byte_start as usize).min(text_len);
        let s1 = (span.byte_end as usize).min(text_len);
        if s0 >= s1 || !text.is_char_boundary(s0) || !text.is_char_boundary(s1) {
            continue;
        }
        let span_non_ws = count_non_ws_bytes(&text[s0..s1]);
        if span_non_ws == 0 {
            continue;
        }

        let mut idx = ranges.partition_point(|r| r.byte_end <= span.byte_start);
        let mut covered_non_ws = 0usize;
        let mut full_structural_cover = false;

        while let Some(r) = ranges.get(idx) {
            if r.byte_start >= span.byte_end {
                break;
            }
            let o0 = s0.max(r.byte_start as usize).min(text_len);
            let o1 = s1.min(r.byte_end as usize).min(text_len);
            if o0 < o1 && text.is_char_boundary(o0) && text.is_char_boundary(o1) {
                let cov = count_non_ws_bytes(&text[o0..o1]);
                covered_non_ws += cov;
                if matches!(r.kind, QuotedKind::BlockQuote | QuotedKind::ExampleTable)
                    && cov == span_non_ws
                {
                    full_structural_cover = true;
                }
            }
            idx += 1;
        }

        if full_structural_cover || covered_non_ws.saturating_mul(2) >= span_non_ws {
            span.prov_flags |= FLAG_QUOTED_EXAMPLE;
        }
    }
    ranges
}

fn count_non_ws_bytes(s: &str) -> usize {
    s.bytes().filter(|b| !b.is_ascii_whitespace()).count()
}

fn detect_inline_quotes(text: &str, out: &mut Vec<QuotedRange>) {
    let mut para_start = 0usize;
    let bytes = text.as_bytes();
    let len = text.len();

    while para_start < len {
        let para_end = find_paragraph_end(bytes, para_start);
        scan_inline_quotes_in_paragraph(text, para_start, para_end, out);
        para_start = skip_paragraph_break(bytes, para_end);
    }
}

fn find_paragraph_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'\r' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'\n' {
                return i;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn skip_paragraph_break(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b'\r' | b'\n') {
        pos += 1;
    }
    pos
}

fn is_elided_single_quote_opener(after: &str) -> bool {
    let b = after.as_bytes();
    // Decade abbreviations like `‘90s`, `‘80s`, `‘00s` or 2-digit years `‘99`
    if b.len() >= 2
        && b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && (b.len() == 2
            || b[2] == b's'
            || b[2] == b'S'
            || !b[2].is_ascii_alphanumeric())
    {
        return true;
    }
    // Common English elided contractions: `‘tis`, `‘twas`, `‘cause`, `‘em`, `‘til`, `‘round`
    for word in ["tis", "twas", "cause", "em", "til", "round"] {
        if b.len() >= word.len()
            && b[..word.len()].eq_ignore_ascii_case(word.as_bytes())
            && b.get(word.len()).is_none_or(|c| !c.is_ascii_alphabetic())
        {
            return true;
        }
    }
    false
}

fn is_inch_or_unit_quote(text: &str, quote_pos: usize, para_end: usize) -> bool {
    let prev_is_digit = text[..quote_pos]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_ascii_digit());
    if !prev_is_digit {
        return false;
    }
    let after = &text[quote_pos + 1..para_end];
    if let Some(after_sp) = after.strip_prefix(' ') {
        return after_sp
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || matches!(c, '\u{00d7}' | 'x'));
    }
    matches!(after.chars().next(), Some('\u{00d7}' | '/'))
}

fn scan_inline_quotes_in_paragraph(
    text: &str,
    para_start: usize,
    para_end: usize,
    out: &mut Vec<QuotedRange>,
) {
    let slice = &text[para_start..para_end];
    let mut iter = slice.char_indices().peekable();

    while let Some((rel_idx, ch)) = iter.next() {
        let abs_start = para_start + rel_idx;
        let close_ch = match ch {
            '"' => {
                let prev = text[para_start..abs_start].chars().next_back();
                if prev.is_some_and(|c| c.is_alphanumeric()) {
                    continue;
                }
                '"'
            }
            '\u{201c}' => '\u{201d}',
            '\u{00ab}' => '\u{00bb}',
            '\u{2018}' => {
                let prev = text[para_start..abs_start].chars().next_back();
                if prev.is_some_and(|c| c.is_alphanumeric()) {
                    continue;
                }
                let after = &text[abs_start + ch.len_utf8()..para_end];
                if is_elided_single_quote_opener(after) {
                    continue;
                }
                '\u{2019}'
            }
            _ => continue,
        };

        let search_start = abs_start + ch.len_utf8();
        let mut matched_end: Option<usize> = None;

        for (inner_rel, inner_ch) in text[search_start..para_end].char_indices() {
            let abs_pos = search_start + inner_rel;
            if abs_pos - abs_start > MAX_INLINE_QUOTE_BYTES {
                break;
            }
            if inner_ch == close_ch {
                if close_ch == '\u{2019}' {
                    let after_pos = abs_pos + inner_ch.len_utf8();
                    let next_c = text[after_pos..para_end].chars().next();
                    if next_c.is_some_and(char::is_alphabetic) {
                        continue;
                    }
                }
                if close_ch == '"' && is_inch_or_unit_quote(text, abs_pos, para_end) {
                    continue;
                }
                matched_end = Some(abs_pos + inner_ch.len_utf8());
                break;
            }
        }

        if let Some(abs_end) = matched_end {
            let inner_text = &text[search_start..abs_end - close_ch.len_utf8()];
            if inner_text.trim().chars().count() >= 2 {
                out.push(QuotedRange {
                    byte_start: u32::try_from(abs_start).unwrap_or(u32::MAX),
                    byte_end: u32::try_from(abs_end).unwrap_or(u32::MAX),
                    kind: QuotedKind::InlineQuote,
                });
            }
            let target_rel = abs_end - para_start;
            while iter.peek().is_some_and(|&(idx, _)| idx < target_rel) {
                iter.next();
            }
        }
    }
}

#[derive(Copy, Clone, Debug)]
struct LineInfo<'a> {
    start: usize,
    end: usize,
    text: &'a str,
}

fn collect_lines(text: &str) -> Vec<LineInfo<'_>> {
    let mut lines = Vec::new();
    let mut offset = 0usize;
    for raw in text.split_inclusive('\n') {
        let end = offset + raw.len();
        lines.push(LineInfo {
            start: offset,
            end,
            text: raw.trim_end_matches(['\r', '\n']),
        });
        offset = end;
    }
    if offset < text.len() {
        lines.push(LineInfo {
            start: offset,
            end: text.len(),
            text: &text[offset..],
        });
    }
    lines
}

fn is_markdown_blockquote_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed == ">" {
        return true;
    }
    let Some(after) = trimmed.strip_prefix("> ") else {
        return false;
    };
    let rest = after.trim_start();
    if rest.is_empty() {
        return true;
    }
    // Reject numeric comparison lines such as `> 0.05`, `> .05`, `> 10`, `> -1.2`.
    let b = rest.as_bytes();
    if b[0].is_ascii_digit() {
        return false;
    }
    if b[0] == b'.' && b.get(1).is_some_and(u8::is_ascii_digit) {
        return false;
    }
    if let Some(first) = rest.chars().next()
        && matches!(first, '+' | '-' | '\u{2212}')
        && rest
            .as_bytes()
            .get(first.len_utf8())
            .is_some_and(|c| c.is_ascii_digit() || *c == b'.')
    {
        return false;
    }
    true
}

fn detect_block_quotes(text: &str, out: &mut Vec<QuotedRange>) {
    let lines = collect_lines(text);
    let mut i = 0usize;

    while i < lines.len() {
        if is_markdown_blockquote_line(lines[i].text) {
            let start = lines[i].start;
            let mut end = lines[i].end;
            i += 1;
            while i < lines.len() {
                if is_markdown_blockquote_line(lines[i].text)
                    && lines[i].end - start <= MAX_BLOCK_QUOTE_BYTES
                {
                    end = lines[i].end;
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(QuotedRange {
                byte_start: u32::try_from(start).unwrap_or(u32::MAX),
                byte_end: u32::try_from(end).unwrap_or(u32::MAX),
                kind: QuotedKind::BlockQuote,
            });
            continue;
        }

        if is_excerpt_intro_line(lines[i].text)
            && i + 1 < lines.len()
            && is_indented_excerpt_line(lines[i + 1].text)
        {
            let start = lines[i + 1].start;
            let mut end = lines[i + 1].end;
            let mut j = i + 2;
            while j < lines.len()
                && is_indented_excerpt_line(lines[j].text)
                && lines[j].end - start <= MAX_BLOCK_QUOTE_BYTES
            {
                end = lines[j].end;
                j += 1;
            }
            out.push(QuotedRange {
                byte_start: u32::try_from(start).unwrap_or(u32::MAX),
                byte_end: u32::try_from(end).unwrap_or(u32::MAX),
                kind: QuotedKind::BlockQuote,
            });
            i = j;
            continue;
        }

        i += 1;
    }
}

fn is_excerpt_intro_line(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.ends_with(':') || trimmed.len() > 140 {
        return false;
    }
    let lc = trimmed.to_ascii_lowercase();
    for kw in [
        "example:",
        "prompt:",
        "excerpt:",
        "output:",
        "sample output:",
        "verbatim:",
        "quote:",
        "quoted:",
        "case study:",
    ] {
        if lc.ends_with(kw) {
            return true;
        }
    }
    false
}

fn is_indented_excerpt_line(line: &str) -> bool {
    if line.trim().is_empty() {
        return false;
    }
    line.starts_with("    ") || line.starts_with('\t')
}

fn detect_example_tables(text: &str, out: &mut Vec<QuotedRange>) {
    let lines = collect_lines(text);
    let mut i = 0usize;

    while i < lines.len() {
        if is_example_table_header(lines[i].text) {
            let mut body_idx = i + 1;
            if body_idx < lines.len() && is_markdown_separator_row(lines[body_idx].text) {
                body_idx += 1;
            }
            if body_idx < lines.len() && !lines[body_idx].text.trim().is_empty() {
                let start = lines[body_idx].start;
                let mut end = lines[body_idx].end;
                let mut j = body_idx + 1;
                while j < lines.len()
                    && !lines[j].text.trim().is_empty()
                    && lines[j].end - start <= MAX_EXAMPLE_TABLE_BYTES
                {
                    end = lines[j].end;
                    j += 1;
                }
                out.push(QuotedRange {
                    byte_start: u32::try_from(start).unwrap_or(u32::MAX),
                    byte_end: u32::try_from(end).unwrap_or(u32::MAX),
                    kind: QuotedKind::ExampleTable,
                });
                i = j;
                continue;
            }
        }
        i += 1;
    }
}

fn is_example_table_header(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.len() > 240 {
        return false;
    }
    let lc = trimmed.to_ascii_lowercase();

    let is_delimited_row =
        trimmed.contains('|') || trimmed.contains('\t') || trimmed.contains("   ");
    let is_table_caption = lc.starts_with("table ")
        && (contains_word_bounded(&lc, "illustrative example")
            || contains_word_bounded(&lc, "illustrative examples")
            || contains_word_bounded(&lc, "table of phrases")
            || contains_word_bounded(&lc, "tortured phrase")
            || contains_word_bounded(&lc, "tortured phrases")
            || contains_word_bounded(&lc, "sample output")
            || contains_word_bounded(&lc, "fabricated text")
            || contains_word_bounded(&lc, "fabricated phrase"));

    if !is_delimited_row && !is_table_caption {
        return false;
    }

    // Strict multi-word forensic example-table cues only (NEVER bare "fabricated", "prompt",
    // "example", or "case study" which trigger on materials/engineering/clinical tables!).
    const EXAMPLE_HEADER_CUES: &[&str] = &[
        "tortured phrase",
        "tortured phrases",
        "original phrase",
        "original phrases",
        "expected phrase",
        "expected phrases",
        "standard phrase",
        "standard phrases",
        "sample prompt",
        "sample prompts",
        "system prompt",
        "user prompt",
        "llm prompt",
        "prompt template",
        "sample output",
        "model output",
        "llm output",
        "generated output",
        "fabricated text",
        "fabricated phrase",
        "fabricated quote",
        "fabricated passage",
        "illustrative example",
        "illustrative examples",
        "example phrase",
        "example phrases",
        "example quote",
        "example text",
        "example output",
        "example prompt",
        "table of phrases",
        "quoted text",
        "quoted phrase",
        "verbatim excerpt",
        "verbatim quote",
    ];

    EXAMPLE_HEADER_CUES
        .iter()
        .any(|&cue| contains_word_bounded(&lc, cue))
}

fn contains_word_bounded(haystack: &str, needle: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = haystack[from..].find(needle) {
        let start = from + rel;
        let end = start + needle.len();
        let left_ok = start == 0
            || haystack[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
        let right_ok = end == haystack.len()
            || haystack[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric());
        if left_ok && right_ok {
            return true;
        }
        from = start + needle.len().max(1);
    }
    false
}

fn is_markdown_separator_row(line: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty()
        && trimmed.contains('-')
        && trimmed
            .bytes()
            .all(|b| matches!(b, b'-' | b'|' | b':' | b' ' | b'\t' | b'='))
}

fn normalize_ranges(mut ranges: Vec<QuotedRange>) -> Vec<QuotedRange> {
    ranges.sort_by_key(|r| (r.byte_start, r.byte_end));
    let mut merged: Vec<QuotedRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if r.byte_start >= r.byte_end {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && r.byte_start <= last.byte_end
        {
            if r.byte_end > last.byte_end {
                last.byte_end = r.byte_end;
            }
            continue;
        }
        merged.push(r);
    }
    merged
}
