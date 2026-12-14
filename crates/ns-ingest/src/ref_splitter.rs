//! Closed-span `[ref_start, ref_end)` bibliography detector and `RefEntryRec` splitter.

use ns_core::flags::FLAG_IN_REFERENCES;
use ns_core::ids::{ArxivIdPacked, canonical_doi_hash, hash_author_surname};
use ns_core::slab::{RefEntryRec, SpanRec};

use crate::num_tokenizer::find_span_id;

pub const REF_FLAG_HAS_DOI: u16 = 1 << 0;
pub const REF_FLAG_HAS_ARXIV: u16 = 1 << 1;
pub const REF_FLAG_HAS_PMID: u16 = 1 << 2;
pub const REF_FLAG_NUMBERED_STYLE: u16 = 1 << 3;
pub const REF_FLAG_AUTHOR_YEAR_STYLE: u16 = 1 << 4;
pub const REF_FLAG_HAS_URL: u16 = 1 << 5;
pub const REF_FLAG_HAS_VOLUME_PAGE: u16 = 1 << 6;

const MIN_VALID_CITATIONS: usize = 3;

/// Closed byte range of a validated bibliography section, bounded strictly before
/// any trailing backmatter headings (`Appendix`, `Extended Data`, `Supplementary`, etc.).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RefSectionSpan {
    pub heading_start: u32,
    pub heading_end: u32,
    pub start_byte: u32,
    pub end_byte: u32,
}

/// Byte-slice detail ranges for a parsed reference entry (zero string primary keys).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RefEntrySpanDetail {
    pub ref_id: u32,
    pub first_author_range: Option<(u32, u32)>,
    pub title_range: Option<(u32, u32)>,
    pub has_volume_or_page: bool,
}

/// Complete output of bibliography detection and entry splitting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RefSplitResult {
    pub section: Option<RefSectionSpan>,
    pub entries: Vec<RefEntryRec>,
    pub details: Vec<RefEntrySpanDetail>,
}

/// Detects the closed-span bibliography section in `text` and splits entries into `RefEntryRec`s.
#[must_use]
pub fn split_references(text: &str) -> RefSplitResult {
    split_references_inner(text, &[])
}

/// Detects the closed-span bibliography section, splits entries, and tags matching `SpanRec`s
/// with `FLAG_IN_REFERENCES` (strictly excluding pre-reference prose and post-reference backmatter).
#[must_use]
pub fn split_references_with_spans(text: &str, spans: &mut [SpanRec]) -> RefSplitResult {
    let res = split_references_inner(text, spans);
    tag_reference_spans(res.section, spans);
    res
}

/// Marks every `SpanRec` overlapping `[section.start_byte, section.end_byte)` with `FLAG_IN_REFERENCES`.
pub fn tag_reference_spans(section: Option<RefSectionSpan>, spans: &mut [SpanRec]) {
    let Some(sec) = section else {
        return;
    };
    for span in spans {
        if span.byte_start < sec.end_byte && span.byte_end > sec.start_byte {
            span.prov_flags |= FLAG_IN_REFERENCES;
        }
    }
}

#[derive(Copy, Clone, Debug)]
struct LineSlice<'a> {
    start: usize,
    end: usize,
    text: &'a str,
}

fn collect_lines(text: &str) -> Vec<LineSlice<'_>> {
    let mut lines = Vec::new();
    let mut offset = 0usize;
    for raw in text.split_inclusive('\n') {
        let end = offset + raw.len();
        let trimmed_nl = raw.trim_end_matches(['\r', '\n']);
        lines.push(LineSlice {
            start: offset,
            end,
            text: trimmed_nl,
        });
        offset = end;
    }
    if offset < text.len() {
        lines.push(LineSlice {
            start: offset,
            end: text.len(),
            text: &text[offset..],
        });
    }
    lines
}

fn split_references_inner(text: &str, spans: &[SpanRec]) -> RefSplitResult {
    let lines = collect_lines(text);
    let mut candidates = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if is_reference_heading(line.text) {
            candidates.push(idx);
        }
    }

    // Iterate candidates in reverse, bounding each window before the next candidate heading.
    // This guarantees strict `O(N)` total work even on 1,000 repeated `"References\n"` headings,
    // and returns the last valid bibliography section immediately.
    for c_idx in (0..candidates.len()).rev() {
        let head_idx = candidates[c_idx];
        let window_limit = candidates.get(c_idx + 1).copied().unwrap_or(lines.len());
        let heading_line = lines[head_idx];
        let body_start_idx = head_idx + 1;
        if body_start_idx >= window_limit {
            continue;
        }

        let mut body_end_idx = window_limit;
        for (i, line) in lines
            .iter()
            .enumerate()
            .take(window_limit)
            .skip(body_start_idx)
        {
            if is_backmatter_heading(line.text) {
                body_end_idx = i;
                break;
            }
        }

        while body_end_idx > body_start_idx && lines[body_end_idx - 1].text.trim().is_empty() {
            body_end_idx -= 1;
        }
        if body_end_idx <= body_start_idx {
            continue;
        }

        let body_lines = &lines[body_start_idx..body_end_idx];
        let (style_flag, raw_ranges) = segment_entry_ranges(body_lines);

        let mut entries = Vec::with_capacity(raw_ranges.len());
        let mut details = Vec::with_capacity(raw_ranges.len());
        let mut valid_count = 0usize;

        for (entry_start, entry_end) in raw_ranges {
            let entry_str = text[entry_start..entry_end].trim();
            if entry_str.is_empty() {
                continue;
            }
            let trim_lead = text[entry_start..entry_end].len()
                - text[entry_start..entry_end].trim_start().len();
            let adj_start = entry_start + trim_lead;
            let adj_end = adj_start + entry_str.len();

            let (rec, detail, is_valid) = parse_ref_entry(
                text,
                adj_start,
                adj_end,
                u32::try_from(entries.len()).unwrap_or(u32::MAX),
                style_flag,
                spans,
            );
            if is_valid {
                valid_count += 1;
            }
            entries.push(rec);
            details.push(detail);
        }

        if valid_count >= MIN_VALID_CITATIONS {
            let start_byte = u32::try_from(lines[body_start_idx].start).unwrap_or(u32::MAX);
            let end_byte = u32::try_from(lines[body_end_idx - 1].end).unwrap_or(u32::MAX);
            return RefSplitResult {
                section: Some(RefSectionSpan {
                    heading_start: u32::try_from(heading_line.start).unwrap_or(u32::MAX),
                    heading_end: u32::try_from(heading_line.end).unwrap_or(u32::MAX),
                    start_byte,
                    end_byte,
                }),
                entries,
                details,
            };
        }
    }

    RefSplitResult::default()
}

fn strip_optional_section_number(s: &str) -> &str {
    let trimmed = s.trim();
    let lower = trimmed.to_ascii_lowercase();
    let after_sec = if let Some(rest) = lower.strip_prefix("section ") {
        let consumed = trimmed.len() - rest.len();
        trimmed[consumed..].trim_start()
    } else {
        trimmed
    };

    let bytes = after_sec.as_bytes();
    let mut p = 0usize;
    while p < bytes.len()
        && (bytes[p].is_ascii_digit() || matches!(bytes[p], b'I' | b'V' | b'X' | b'.' | b')'))
    {
        p += 1;
    }
    if p > 0 && p < bytes.len() && bytes[p].is_ascii_whitespace() {
        after_sec[p..].trim_start()
    } else {
        after_sec
    }
}

fn is_reference_heading(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.len() > 80 {
        return false;
    }
    let core = strip_optional_section_number(trimmed)
        .trim_end_matches([':', '.'])
        .trim()
        .to_ascii_lowercase();
    matches!(
        core.as_str(),
        "references"
            | "bibliography"
            | "works cited"
            | "literature cited"
            | "cited literature"
            | "reference list"
            | "references and notes"
    )
}

fn is_backmatter_heading(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.len() > 100 {
        return false;
    }
    // Never mistake a numbered citation (`[12] ...`), DOI/URL, or wrapped prose sentence for a heading.
    if trimmed.starts_with('[')
        || trimmed.contains("doi.org")
        || trimmed.contains("10.")
        || trimmed.ends_with(',')
        || trimmed.ends_with(';')
    {
        return false;
    }
    let core = strip_optional_section_number(trimmed)
        .trim_end_matches([':', '.'])
        .trim()
        .to_ascii_lowercase();

    // Unambiguous exact backmatter headings.
    const EXACT_HEADINGS: &[&str] = &[
        "appendix",
        "appendices",
        "extended data",
        "supplementary",
        "supplementary information",
        "supplementary material",
        "supplementary materials",
        "supplementary data",
        "supplementary tables",
        "supplementary figures",
        "supporting information",
        "supplemental",
        "supplemental information",
        "supplemental material",
        "acknowledgements",
        "acknowledgments",
        "author contributions",
        "competing interests",
        "declaration of competing interest",
        "conflict of interest",
        "conflicts of interest",
        "data availability",
        "code availability",
        "funding",
        "figures",
        "figure legends",
        "tables",
        "online methods",
    ];
    if EXACT_HEADINGS.contains(&core.as_str()) {
        // Guard against a wrapped single-word sentence line ending in period when not a heading.
        return !trimmed.ends_with('.') || trimmed.len() <= 30;
    }

    // Prefix headings that legitimately take labels like `Appendix A`, `Extended Data Table 1`,
    // `Supplementary Table S1` — never wrapped citation prose sentences ending in `.` or containing years!
    if trimmed.ends_with('.') || looks_like_author_year_start(trimmed) || extract_year(trimmed) != 0
    {
        return false;
    }

    const PREFIX_HEADINGS: &[&str] = &[
        "appendix",
        "appendices",
        "extended data",
        "supplementary information",
        "supplementary material",
        "supplementary table",
        "supplementary figure",
        "supplementary data",
        "supporting information",
        "supplemental table",
        "supplemental figure",
        "supplemental material",
    ];
    for &kw in PREFIX_HEADINGS {
        if let Some(rest) = core.strip_prefix(kw)
            && matches!(
                rest.chars().next(),
                Some(' ' | ':' | '-' | '\u{2013}' | '\u{2014}')
            )
            && trimmed.len() <= 72
        {
            return true;
        }
    }

    false
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum NumDelim {
    Bracket,
    Dot,
    Paren,
}

#[derive(Copy, Clone, Debug)]
struct NumberedPrefix {
    delim: NumDelim,
    number: u32,
    bytes: usize,
}

fn parse_numbered_prefix_typed(s: &str) -> Option<NumberedPrefix> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    if b[0] == b'[' {
        let mut p = 1usize;
        while p < b.len() && b[p].is_ascii_digit() {
            p += 1;
        }
        if p > 1 && p <= 5 && p < b.len() && b[p] == b']' {
            let number = s[1..p].parse::<u32>().ok()?;
            return Some(NumberedPrefix {
                delim: NumDelim::Bracket,
                number,
                bytes: p + 1,
            });
        }
        return None;
    }
    let mut p = 0usize;
    while p < b.len() && b[p].is_ascii_digit() {
        p += 1;
    }
    if p > 0
        && p <= 4
        && p + 1 < b.len()
        && (b[p] == b'.' || b[p] == b')')
        && b[p + 1].is_ascii_whitespace()
    {
        let number = s[..p].parse::<u32>().ok()?;
        let delim = if b[p] == b'.' {
            NumDelim::Dot
        } else {
            NumDelim::Paren
        };
        return Some(NumberedPrefix {
            delim,
            number,
            bytes: p + 1,
        });
    }
    None
}

fn is_year_like_number(n: u32) -> bool {
    (1800..=2100).contains(&n)
}

fn segment_entry_ranges(lines: &[LineSlice<'_>]) -> (u16, Vec<(usize, usize)>) {
    // Count valid non-year numbered starts per delimiter style and lock the dominant style.
    let mut counts = [0usize; 3];
    for l in lines {
        if let Some(p) = parse_numbered_prefix_typed(l.text.trim_start())
            && !is_year_like_number(p.number)
            && p.number >= 1
        {
            match p.delim {
                NumDelim::Bracket => counts[0] += 1,
                NumDelim::Dot => counts[1] += 1,
                NumDelim::Paren => counts[2] += 1,
            }
        }
    }
    let best_delim = if counts[0] >= counts[1] && counts[0] >= counts[2] && counts[0] >= 2 {
        Some(NumDelim::Bracket)
    } else if counts[1] >= counts[2] && counts[1] >= 2 {
        Some(NumDelim::Dot)
    } else if counts[2] >= 2 {
        Some(NumDelim::Paren)
    } else {
        None
    };

    if let Some(locked_delim) = best_delim {
        let mut ranges = Vec::new();
        let mut cur_start: Option<usize> = None;
        let mut cur_end: usize = 0;
        let mut last_num: Option<u32> = None;

        for line in lines {
            let trimmed = line.text.trim();
            if trimmed.is_empty() {
                if let Some(st) = cur_start.take() {
                    ranges.push((st, cur_end));
                }
                continue;
            }
            let starts_entry = parse_numbered_prefix_typed(trimmed).is_some_and(|p| {
                if p.delim != locked_delim {
                    return false;
                }
                match last_num {
                    None => !is_year_like_number(p.number) && p.number >= 1,
                    Some(prev) => {
                        let monotonic = p.number > prev && p.number <= prev.saturating_add(5);
                        if is_year_like_number(p.number) {
                            p.number == prev.saturating_add(1)
                        } else {
                            monotonic
                        }
                    }
                }
            });

            if starts_entry {
                if let Some(st) = cur_start.take() {
                    ranges.push((st, cur_end));
                }
                if let Some(p) = parse_numbered_prefix_typed(trimmed) {
                    last_num = Some(p.number);
                }
                cur_start = Some(line.start);
                cur_end = line.end;
            } else if cur_start.is_some() {
                cur_end = line.end;
            }
        }
        if let Some(st) = cur_start {
            ranges.push((st, cur_end));
        }
        return (REF_FLAG_NUMBERED_STYLE, ranges);
    }

    // Author-year segmentation
    let mut ranges = Vec::new();
    let mut cur_start: Option<usize> = None;
    let mut cur_end: usize = 0;

    for line in lines {
        let trimmed = line.text.trim();
        if trimmed.is_empty() {
            if let Some(st) = cur_start.take() {
                ranges.push((st, cur_end));
            }
            continue;
        }
        let starts_new = looks_like_author_year_start(trimmed);
        if starts_new {
            if let Some(st) = cur_start.take() {
                ranges.push((st, cur_end));
            }
            cur_start = Some(line.start);
            cur_end = line.end;
        } else if cur_start.is_some() {
            cur_end = line.end;
        } else {
            cur_start = Some(line.start);
            cur_end = line.end;
        }
    }
    if let Some(st) = cur_start {
        ranges.push((st, cur_end));
    }
    (REF_FLAG_AUTHOR_YEAR_STYLE, ranges)
}

const SURNAME_PARTICLES: &[&str] = &[
    "van der ",
    "van den ",
    "van de ",
    "de la ",
    "de los ",
    "de las ",
    "van ",
    "von ",
    "de ",
    "del ",
    "della ",
    "la ",
    "le ",
    "di ",
    "da ",
    "du ",
    "dos ",
    "das ",
    "ter ",
    "ten ",
];

fn starts_with_surname_particle(s: &str) -> bool {
    for &p in SURNAME_PARTICLES {
        if let Some(rest) = s.strip_prefix(p)
            && rest.chars().next().is_some_and(char::is_uppercase)
        {
            return true;
        }
    }
    false
}

fn looks_like_city_publisher_line(before_comma: &str, after_comma: &str) -> bool {
    // Reject `New York, NY: Publisher`, `Cambridge, MA:`, `Oxford, UK:`, `London, UK:`
    let ab = after_comma.as_bytes();
    if ab.len() >= 3
        && ab[0].is_ascii_uppercase()
        && ab[1].is_ascii_uppercase()
        && matches!(ab[2], b':' | b';' | b',' | b' ')
        && (ab[2] == b':' || after_comma.contains(':'))
    {
        return true;
    }
    let city_lc = before_comma.to_ascii_lowercase();
    if matches!(
        city_lc.as_str(),
        "new york"
            | "cambridge"
            | "oxford"
            | "london"
            | "boston"
            | "chicago"
            | "berlin"
            | "heidelberg"
            | "amsterdam"
            | "thousand oaks"
            | "mahwah"
            | "hillsdale"
            | "san francisco"
            | "washington"
            | "philadelphia"
            | "princeton"
            | "new haven"
            | "malden"
            | "hoboken"
            | "cham"
    ) && (after_comma.contains(':') || ab.len() >= 2 && ab[0].is_ascii_uppercase() && ab[1].is_ascii_uppercase())
    {
        return true;
    }
    false
}

fn looks_like_author_year_start(trimmed: &str) -> bool {
    let Some(first) = trimmed.chars().next() else {
        return false;
    };
    if !first.is_uppercase() && !starts_with_surname_particle(trimmed) {
        return false;
    }
    let head = floor_char_slice(trimmed, 64);
    if let Some(comma_idx) = head.find(',') {
        let before = head[..comma_idx].trim();
        let after = head[comma_idx + 1..].trim_start();
        if looks_like_city_publisher_line(before, after) {
            return false;
        }
        if !before.is_empty()
            && before.len() <= 35
            && before
                .chars()
                .all(|c| c.is_alphabetic() || matches!(c, ' ' | '-' | '\'' | '\u{2019}'))
            && after.chars().next().is_some_and(char::is_uppercase)
        {
            return true;
        }
    }
    false
}

fn floor_char_slice(s: &str, mut max_bytes: usize) -> &str {
    max_bytes = max_bytes.min(s.len());
    while max_bytes > 0 && !s.is_char_boundary(max_bytes) {
        max_bytes -= 1;
    }
    &s[..max_bytes]
}

fn parse_ref_entry(
    full_text: &str,
    start: usize,
    end: usize,
    ref_id: u32,
    style_flag: u16,
    spans: &[SpanRec],
) -> (RefEntryRec, RefEntrySpanDetail, bool) {
    let raw = &full_text[start..end];
    let mut ref_flags = style_flag;

    let (doi_hash_lo, doi_hash_hi) = match extract_doi_hash(raw) {
        Some(h) => {
            ref_flags |= REF_FLAG_HAS_DOI;
            (h as u64, (h >> 64) as u64)
        }
        None => (0, 0),
    };

    let arxiv_id_packed = match extract_arxiv_id(raw) {
        Some(id) => {
            ref_flags |= REF_FLAG_HAS_ARXIV;
            id.0
        }
        None => 0,
    };

    let pmid = match extract_pmid(raw) {
        Some(p) => {
            ref_flags |= REF_FLAG_HAS_PMID;
            p
        }
        None => 0,
    };

    if raw.contains("http://") || raw.contains("https://") {
        ref_flags |= REF_FLAG_HAS_URL;
    }

    let has_vol_page = has_volume_or_page_cue(raw);
    if has_vol_page {
        ref_flags |= REF_FLAG_HAS_VOLUME_PAGE;
    }

    let year = extract_year(raw);
    let et_al = u8::from(contains_et_al(raw));

    let body_offset = parse_numbered_prefix_typed(raw)
        .filter(|p| !is_year_like_number(p.number))
        .map(|p| p.bytes + (raw[p.bytes..].len() - raw[p.bytes..].trim_start().len()))
        .unwrap_or(0);
    let body = &raw[body_offset..];
    let (author_hashes, author_count, first_author_rel) = extract_authors(body);
    let first_author_range = first_author_rel.map(|(a, b)| {
        (
            u32::try_from(start + body_offset + a).unwrap_or(u32::MAX),
            u32::try_from(start + body_offset + b).unwrap_or(u32::MAX),
        )
    });
    let title_range = extract_title_range(body).map(|(a, b)| {
        (
            u32::try_from(start + body_offset + a).unwrap_or(u32::MAX),
            u32::try_from(start + body_offset + b).unwrap_or(u32::MAX),
        )
    });

    let has_id = (ref_flags & (REF_FLAG_HAS_DOI | REF_FLAG_HAS_ARXIV | REF_FLAG_HAS_PMID)) != 0;
    let is_valid = raw.len() >= 15
        && (has_id
            || year != 0
            || (author_count >= 1 && (has_vol_page || raw.contains('.'))));

    let start_u32 = u32::try_from(start).unwrap_or(u32::MAX);
    let end_u32 = u32::try_from(end).unwrap_or(u32::MAX);
    let rec = RefEntryRec {
        ref_id,
        span_id: find_span_id(spans, start_u32),
        doi_hash_lo,
        doi_hash_hi,
        arxiv_id_packed,
        author_hashes,
        pmid,
        byte_start: start_u32,
        byte_end: end_u32,
        year,
        author_count,
        et_al,
        ref_flags,
        _reserved: [0; 6],
    };
    let detail = RefEntrySpanDetail {
        ref_id,
        first_author_range,
        title_range,
        has_volume_or_page: has_vol_page,
    };
    (rec, detail, is_valid)
}

fn is_doi_stop_char(c: char) -> bool {
    c.is_whitespace() || matches!(c, ';' | '"' | '<' | '>' | '\'' | '{' | '}')
}

fn extract_doi_hash(raw: &str) -> Option<u128> {
    let mut search = 0usize;
    while let Some(rel) = raw[search..].find("10.") {
        let pos = search + rel;
        // Require non-digit left boundary so `210.1038/...` doesn't falsely match.
        let left_ok = pos == 0
            || raw[..pos]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_ascii_digit());
        if left_ok {
            let cand_end = raw[pos..]
                .find(is_doi_stop_char)
                .map_or(raw.len(), |i| pos + i);
            let mut cand = raw[pos..cand_end].to_owned();

            // Unwrap a line-broken DOI (`10.1038/\ns41586-020-2649-2` or `10.1038/s41586-\n020-2649-2`).
            if cand_end < raw.len()
                && (cand.ends_with('/') || cand.ends_with('-'))
                && (raw[cand_end..].starts_with('\n') || raw[cand_end..].starts_with("\r\n"))
            {
                let after_nl = raw[cand_end..].trim_start_matches(['\r', '\n', ' ', '\t']);
                let cont_end = after_nl.find(is_doi_stop_char).unwrap_or(after_nl.len());
                if cont_end > 0 {
                    cand.push_str(&after_nl[..cont_end]);
                }
            }

            if let Ok(h) = canonical_doi_hash(&cand) {
                return Some(h);
            }
        }
        search = pos + 3;
    }
    None
}

fn extract_arxiv_id(raw: &str) -> Option<ArxivIdPacked> {
    let lower = raw.to_ascii_lowercase();
    for marker in [
        "arxiv.org/abs/",
        "arxiv.org/pdf/",
        "arxiv:",
        "arxiv preprint ",
        "arxiv ",
    ] {
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find(marker) {
            let pos = from + rel;
            let after = pos + marker.len();
            let rest = raw[after..].trim_start();
            let tok_end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ')' | ']' | '}' | '>' | '"' | ',' | ';')
                })
                .unwrap_or(rest.len());
            let cand = rest[..tok_end].trim_end_matches(['.', '>', '"', '}', ')', ']']);
            if let Ok(parsed) = ArxivIdPacked::parse(cand) {
                return Some(parsed);
            }
            from = after;
        }
    }
    None
}

fn extract_pmid(raw: &str) -> Option<u32> {
    let lower = raw.to_ascii_lowercase();
    for marker in ["pmid:", "pmid ", "pubmed id:", "pubmed:"] {
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find(marker) {
            let pos = from + rel;
            let after_idx = pos + marker.len();
            let after = raw[after_idx..].trim_start();
            let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
            if (5..=9).contains(&digits.len())
                && let Ok(val) = digits.parse::<u32>()
            {
                return Some(val);
            }
            from = after_idx;
        }
    }
    None
}

fn extract_year(raw: &str) -> u16 {
    let b = raw.as_bytes();
    let mut i = 0usize;
    while i + 5 < b.len() {
        if b[i] == b'('
            && b[i + 1..i + 5].iter().all(u8::is_ascii_digit)
            && (b[i + 5] == b')'
                || (i + 6 < b.len() && b[i + 5].is_ascii_lowercase() && b[i + 6] == b')'))
            && let Some(y) = parse_plausible_year(&raw[i + 1..i + 5])
        {
            return y;
        }
        i += 1;
    }

    let mut pos = 0usize;
    while pos + 4 <= b.len() {
        if b[pos..pos + 4].iter().all(u8::is_ascii_digit) {
            let left_ok = pos == 0 || !b[pos - 1].is_ascii_digit();
            let right_ok = pos + 4 == b.len() || !b[pos + 4].is_ascii_digit();
            let prev_char = if pos > 0 { b[pos - 1] } else { b' ' };
            let next_char = if pos + 4 < b.len() { b[pos + 4] } else { b' ' };
            if left_ok
                && right_ok
                && !matches!(prev_char, b'/' | b'-' | b'.')
                && !matches!(next_char, b'/' | b'-')
                && let Some(y) = parse_plausible_year(&raw[pos..pos + 4])
            {
                return y;
            }
            pos += 4;
            continue;
        }
        pos += 1;
    }
    0
}

fn parse_plausible_year(s: &str) -> Option<u16> {
    let y = s.parse::<u16>().ok()?;
    if (1800..=2100).contains(&y) {
        Some(y)
    } else {
        None
    }
}

fn contains_et_al(raw: &str) -> bool {
    let lc = raw.to_ascii_lowercase();
    lc.contains("et al.")
        || lc.contains("et al,")
        || lc.contains("et al ")
        || lc.ends_with("et al")
}

fn has_volume_or_page_cue(raw: &str) -> bool {
    let b = raw.as_bytes();
    if raw.contains("pp.") || raw.contains("p. ") {
        return true;
    }
    for i in 1..b.len().saturating_sub(2) {
        if b[i] == b'(' && b[i - 1].is_ascii_digit() && b[i + 1].is_ascii_digit() {
            return true;
        }
        if (b[i] == b'-' || b[i] == b':') && b[i - 1].is_ascii_digit() && b[i + 1].is_ascii_digit()
        {
            return true;
        }
    }
    raw.contains('\u{2013}')
}

fn extract_authors(body: &str) -> ([u64; 10], u8, Option<(usize, usize)>) {
    let mut hashes = [0u64; 10];
    let mut count = 0usize;
    let mut first_range = None;

    let author_end = find_author_block_end(body);
    let author_seg = &body[..author_end];

    for chunk in split_author_chunks(author_seg) {
        let trimmed = chunk.trim().trim_start_matches(['&', ',', ';']).trim();
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("et al.")
            || trimmed.eq_ignore_ascii_case("et al")
        {
            continue;
        }
        let surname = trimmed
            .split_once(',')
            .map_or(trimmed, |(left, _)| left)
            .trim();
        if !surname.is_empty()
            && surname.chars().any(char::is_alphabetic)
            && !surname.eq_ignore_ascii_case("et al")
        {
            if first_range.is_none()
                && let Some(rel) = body[..author_end].find(surname)
            {
                first_range = Some((rel, rel + surname.len()));
            }
            if count < 10 {
                let h = hash_author_surname(surname);
                if h != 0 {
                    hashes[count] = h;
                    count += 1;
                }
            }
        }
    }

    (hashes, u8::try_from(count).unwrap_or(10), first_range)
}

fn find_author_block_end(body: &str) -> usize {
    let b = body.as_bytes();
    for i in 0..b.len().saturating_sub(5) {
        if b[i] == b'('
            && b[i + 1..i + 5].iter().all(u8::is_ascii_digit)
            && parse_plausible_year(&body[i + 1..i + 5]).is_some()
        {
            return i;
        }
    }
    for (idx, _) in body.match_indices(". ") {
        let prev = body[..idx].chars().next_back();
        let prev2 = body[..idx].chars().rev().nth(1);
        let is_initial =
            prev.is_some_and(char::is_uppercase) && prev2.is_none_or(|c| !c.is_alphabetic());
        if !is_initial && idx >= 4 {
            return idx;
        }
    }
    floor_char_slice(body, 120).len()
}

fn split_author_chunks(seg: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let bytes = seg.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b';' || bytes[i] == b'&' {
            if i > start {
                out.push(&seg[start..i]);
            }
            i += 1;
            start = i;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1] == b',' {
            out.push(&seg[start..=i]);
            i += 2;
            start = i;
            continue;
        }
        i += 1;
    }
    if start < seg.len() {
        out.push(&seg[start..]);
    }
    out
}

fn extract_title_range(body: &str) -> Option<(usize, usize)> {
    let b = body.as_bytes();
    for i in 0..b.len().saturating_sub(6) {
        if b[i] == b'('
            && b[i + 1..i + 5].iter().all(u8::is_ascii_digit)
            && b[i + 5] == b')'
        {
            let mut p = i + 6;
            while p < b.len() && matches!(b[p], b'.' | b' ' | b'\t') {
                p += 1;
            }
            if p < body.len() {
                let end = body[p..].find(". ").map_or(body.len(), |k| p + k);
                if end > p + 3 {
                    return Some((p, end));
                }
            }
        }
    }
    None
}
