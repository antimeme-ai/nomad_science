//! Deterministic structural SciSlop metrics computed solely over `DocView`:
//! - `orphan_object_ratio` (unreferenced tables & figures)
//! - `ngram_redundancy_ratio` (cross-block 8-gram duplication via `xxh3_64`)
//! - `citation_isolation_ratio` (uncited bibliography `RefEntryRec`s)
//!
//! All SciSlop findings are strictly `EpistemicClass::AdvisoryReview`.

use std::collections::{HashMap, HashSet};

use ns_core::flags::{
    BLOCK_KIND_CAPTION, BLOCK_KIND_HEADER_FOOTER, BLOCK_KIND_TITLE, FLAG_SUPERSCRIPT_ATTACHED,
};
use ns_core::ids::hash_author_surname;
use ns_core::slab::DocView;
use xxhash_rust::xxh3::xxh3_64;

use crate::text::normalize::normalize_for_matching;
use crate::text::{JoinedBlock, SafeSpan};

/// Deterministic SciSlop structural metrics for a single document.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SciSlopMetrics {
    pub total_objects: usize,
    pub orphan_objects: usize,
    pub orphan_object_ratio: Option<f64>,
    pub total_8grams: usize,
    pub duplicate_cross_block_8grams: usize,
    pub ngram_redundancy_ratio: f64,
    pub total_refs: usize,
    pub uncited_refs: usize,
    pub citation_isolation_ratio: Option<f64>,
}

pub(crate) fn compute_scislop_metrics(
    view: &DocView<'_>,
    safe_spans: &[SafeSpan<'_>],
    joined_blocks: &[JoinedBlock],
) -> SciSlopMetrics {
    let (total_objects, orphan_objects, orphan_object_ratio) =
        compute_orphan_objects(view, joined_blocks);
    let (total_8grams, duplicate_cross_block_8grams, ngram_redundancy_ratio) =
        compute_ngram_redundancy(joined_blocks);
    let (total_refs, uncited_refs, citation_isolation_ratio) =
        compute_citation_isolation(view, safe_spans, joined_blocks);

    SciSlopMetrics {
        total_objects,
        orphan_objects,
        orphan_object_ratio,
        total_8grams,
        duplicate_cross_block_8grams,
        ngram_redundancy_ratio,
        total_refs,
        uncited_refs,
        citation_isolation_ratio,
    }
}

fn compute_orphan_objects(
    view: &DocView<'_>,
    joined_blocks: &[JoinedBlock],
) -> (usize, usize, Option<f64>) {
    let base = view.base();
    let tables = base.tables();
    let figures = base.figures();
    let total_objects = tables.len() + figures.len();
    if total_objects == 0 {
        return (0, 0, None);
    }

    let mut caption_blocks: HashSet<u32> = HashSet::new();
    for t in tables {
        if t.caption_block_id != u32::MAX {
            caption_blocks.insert(t.caption_block_id);
        }
    }
    for f in figures {
        if f.caption_block_id != u32::MAX {
            caption_blocks.insert(f.caption_block_id);
        }
    }

    let mut cited_tables: HashSet<u32> = HashSet::new();
    let mut cited_figures: HashSet<u32> = HashSet::new();

    for blk in joined_blocks {
        if blk.block_kind == BLOCK_KIND_CAPTION
            || caption_blocks.contains(&blk.block_id)
            || is_caption_like_block(&blk.normalized.normalized)
        {
            continue;
        }
        extract_object_refs(&blk.normalized.normalized, &mut cited_tables, &mut cited_figures);
    }

    let text_buf = base.text_buf();
    let blocks = base.blocks();

    let mut orphan_count = 0usize;
    for (idx, t) in tables.iter().enumerate() {
        let num = caption_number(blocks, text_buf, t.caption_block_id, true)
            .unwrap_or((idx as u32) + 1);
        if !cited_tables.contains(&num) {
            orphan_count += 1;
        }
    }
    for (idx, f) in figures.iter().enumerate() {
        let num = caption_number(blocks, text_buf, f.caption_block_id, false)
            .unwrap_or((idx as u32) + 1);
        if !cited_figures.contains(&num) {
            orphan_count += 1;
        }
    }

    let ratio = orphan_count as f64 / total_objects as f64;
    (total_objects, orphan_count, Some(ratio))
}

/// Detects untagged caption paragraphs beginning with `"table N."`, `"table N:"`,
/// `"figure N."`, `"figure N:"`, `"fig. N."`, or `"fig. N:"`.
fn is_caption_like_block(norm: &str) -> bool {
    let trimmed = norm.trim_start();
    let rest = if let Some(r) = trimmed.strip_prefix("table ") {
        r
    } else if let Some(r) = trimmed.strip_prefix("figure ") {
        r
    } else if let Some(r) = trimmed.strip_prefix("fig. ") {
        r
    } else if let Some(r) = trimmed.strip_prefix("fig ") {
        r
    } else if let Some(r) = trimmed.strip_prefix("tab. ") {
        r
    } else {
        return false;
    };
    let digit_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len == 0 {
        return false;
    }
    let after = &rest[digit_len..];
    after.starts_with('.') || after.starts_with(':')
}

fn caption_number(
    blocks: &[ns_core::slab::BlockRec],
    text_buf: &[u8],
    caption_block_id: u32,
    is_table: bool,
) -> Option<u32> {
    if caption_block_id == u32::MAX {
        return None;
    }
    let blk = blocks.get(caption_block_id as usize)?;
    let s = blk.byte_start as usize;
    let e = blk.byte_end as usize;
    let raw = text_buf.get(s..e)?;
    let text = core::str::from_utf8(raw).ok()?;
    let norm = normalize_for_matching(text);
    let mut tables = HashSet::new();
    let mut figures = HashSet::new();
    extract_object_refs(&norm.normalized, &mut tables, &mut figures);
    if is_table {
        tables.into_iter().min()
    } else {
        figures.into_iter().min()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ObjTok<'a> {
    Word(&'a str),
    Punct(char),
}

fn tokenize_for_object_refs(norm: &str) -> Vec<ObjTok<'_>> {
    let mut out = Vec::new();
    let bytes = norm.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(ch) = norm.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        if ch.is_ascii_alphanumeric() {
            let start = i;
            i += ch.len_utf8();
            while i < bytes.len() {
                let Some(nc) = norm.get(i..).and_then(|s| s.chars().next()) else {
                    break;
                };
                if nc.is_ascii_alphanumeric()
                    || (nc == '-'
                        && norm
                            .get(i + 1..)
                            .and_then(|s| s.chars().next())
                            .is_some_and(|x| x.is_ascii_alphanumeric()))
                {
                    i += nc.len_utf8();
                } else {
                    break;
                }
            }
            out.push(ObjTok::Word(&norm[start..i]));
        } else if matches!(ch, '.' | ',' | ';' | ':' | '!' | '?' | '&') {
            out.push(ObjTok::Punct(ch));
            i += ch.len_utf8();
        } else {
            i += ch.len_utf8();
        }
    }
    out
}

fn extract_object_refs(
    norm: &str,
    cited_tables: &mut HashSet<u32>,
    cited_figures: &mut HashSet<u32>,
) {
    let tokens = tokenize_for_object_refs(norm);
    let mut i = 0usize;
    while i < tokens.len() {
        let ObjTok::Word(word) = tokens[i] else {
            i += 1;
            continue;
        };
        let (is_table, is_plural, is_abbrev) = match word {
            "table" => (true, false, false),
            "tables" => (true, true, false),
            "tab" => (true, false, true),
            "tabs" => (true, true, true),
            "figure" => (false, false, false),
            "figures" => (false, true, false),
            "fig" => (false, false, true),
            "figs" => (false, true, true),
            _ => {
                i += 1;
                continue;
            }
        };

        let target = if is_table {
            &mut *cited_tables
        } else {
            &mut *cited_figures
        };

        let mut j = i + 1;
        // Skip optional abbreviation period right after "fig." / "tab."
        if is_abbrev && matches!(tokens.get(j), Some(ObjTok::Punct('.'))) {
            j += 1;
        }

        let mut consumed_any = false;
        while j < tokens.len() {
            match tokens[j] {
                ObjTok::Word(w) => {
                    if consumed_any && matches!(w, "and" | "to") {
                        j += 1;
                        continue;
                    }
                    if let Some((a, b)) = parse_num_or_range(w) {
                        let lo = a.min(b);
                        let hi = a.max(b).min(lo.saturating_add(64));
                        for n in lo..=hi {
                            target.insert(n);
                        }
                        consumed_any = true;
                        j += 1;
                    } else {
                        break;
                    }
                }
                ObjTok::Punct('&') if consumed_any => {
                    j += 1;
                }
                // Comma continues a numeric list ONLY for plural keywords ("Tables 1, 2, and 3"),
                // preventing "Table 1, 2 patients withdrew" from falsely marking Table 2 as cited.
                ObjTok::Punct(',') if consumed_any && is_plural => {
                    j += 1;
                }
                // Hard stop on sentence/clause punctuation ('.', '!', '?', ';', ':') or singular comma
                ObjTok::Punct(_) => break,
            }
        }
        i = j.max(i + 1);
    }
}

/// Parses `"1"`, `"1a"`, `"1-3"`, `"2-4b"` into inclusive `(start, end)` object numbers.
fn parse_num_or_range(tok: &str) -> Option<(u32, u32)> {
    if let Some((left, right)) = tok.split_once('-') {
        let a = parse_leading_pos_u32(left)?;
        let b = parse_leading_pos_u32(right)?;
        Some((a, b))
    } else {
        let a = parse_leading_pos_u32(tok)?;
        Some((a, a))
    }
}

fn parse_leading_pos_u32(s: &str) -> Option<u32> {
    let digit_end = s.bytes().take_while(u8::is_ascii_digit).count();
    if digit_end == 0 {
        return None;
    }
    // Allow optional single panel letter suffix like "1a" or "2b", reject words like "2nd" or "100mg"
    let suffix = &s[digit_end..];
    if suffix.len() > 1 || (suffix.len() == 1 && !suffix.as_bytes()[0].is_ascii_alphabetic()) {
        return None;
    }
    let val: u32 = s[..digit_end].parse().ok()?;
    (val > 0 && val <= 10_000).then_some(val)
}

fn compute_ngram_redundancy(joined_blocks: &[JoinedBlock]) -> (usize, usize, f64) {
    let mut units: Vec<&str> = Vec::new();
    for blk in joined_blocks {
        if matches!(
            blk.block_kind,
            BLOCK_KIND_CAPTION | BLOCK_KIND_HEADER_FOOTER | BLOCK_KIND_TITLE
        ) {
            continue;
        }
        if blk.raw_text.contains("\n\n") {
            for para in blk.raw_text.split("\n\n") {
                let trimmed = para.trim();
                if !trimmed.is_empty() {
                    units.push(trimmed);
                }
            }
        } else if !blk.normalized.normalized.is_empty() {
            units.push(&blk.normalized.normalized);
        }
    }

    let mut seen_first_unit: HashMap<u64, usize> = HashMap::new();
    let mut total_8grams = 0usize;
    let mut dup_cross_block = 0usize;

    for (unit_idx, unit_text) in units.iter().enumerate() {
        // If split from raw_text (rare `\n\n` case), normalize once; otherwise already normalized.
        let owned_norm;
        let norm_str: &str = if unit_text.bytes().any(|b| b.is_ascii_uppercase() || b >= 0x80) {
            owned_norm = normalize_for_matching(unit_text);
            &owned_norm.normalized
        } else {
            unit_text
        };
        let words: Vec<&str> = norm_str
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| !w.is_empty())
            .collect();
        if words.len() < 8 {
            continue;
        }

        let mut unit_hashes: HashSet<u64> = HashSet::new();
        let mut buf = Vec::with_capacity(128);
        for window in words.windows(8) {
            buf.clear();
            for (k, w) in window.iter().enumerate() {
                if k > 0 {
                    buf.push(0x1F);
                }
                buf.extend_from_slice(w.as_bytes());
            }
            let h = xxh3_64(&buf);
            if unit_hashes.insert(h) {
                total_8grams += 1;
                match seen_first_unit.get(&h) {
                    Some(&first_idx) if first_idx != unit_idx => {
                        dup_cross_block += 1;
                    }
                    None => {
                        seen_first_unit.insert(h, unit_idx);
                    }
                    _ => {}
                }
            }
        }
    }

    let ratio = if total_8grams == 0 {
        0.0
    } else {
        dup_cross_block as f64 / total_8grams as f64
    };
    (total_8grams, dup_cross_block, ratio)
}

fn compute_citation_isolation(
    view: &DocView<'_>,
    safe_spans: &[SafeSpan<'_>],
    joined_blocks: &[JoinedBlock],
) -> (usize, usize, Option<f64>) {
    let refs = view.base().refs();
    if refs.is_empty() {
        return (0, 0, None);
    }

    let max_ref_num = refs.len() as u32;
    let mut cited_nums: HashSet<u32> = HashSet::new();
    let mut cited_author_years: HashSet<(String, u16)> = HashSet::new();

    for blk in joined_blocks {
        extract_numeric_citations(&blk.raw_text, max_ref_num, &mut cited_nums);
        extract_author_year_citations(&blk.raw_text, &mut cited_author_years);
    }

    // Also parse dedicated superscript citation spans (`script_role == 1` or `FLAG_SUPERSCRIPT_ATTACHED`).
    for sp in safe_spans {
        if sp.script_role == 1 || (sp.prov_flags & FLAG_SUPERSCRIPT_ATTACHED) != 0 {
            parse_citation_num_list(sp.text.trim(), max_ref_num, &mut cited_nums);
        }
    }

    let text_buf = view.base().text_buf();
    let mut uncited = 0usize;

    for (idx, r) in refs.iter().enumerate() {
        let default_num = (idx as u32) + 1;
        let ref_slice = text_buf
            .get(r.byte_start as usize..r.byte_end as usize)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("");

        let explicit_num = parse_leading_ref_number(ref_slice).unwrap_or(default_num);
        if cited_nums.contains(&explicit_num) || cited_nums.contains(&default_num) {
            continue;
        }

        let mut matched_ay = false;
        if r.year > 0 {
            for surname in extract_ref_surnames(ref_slice) {
                if cited_author_years.contains(&(surname, r.year)) {
                    matched_ay = true;
                    break;
                }
            }
            if !matched_ay && r.author_count > 0 {
                let cnt = usize::from(r.author_count).min(r.author_hashes.len());
                let hashes = &r.author_hashes[..cnt];
                for (surname, yr) in &cited_author_years {
                    if *yr == r.year {
                        let h = hash_author_surname(surname);
                        if h != 0 && hashes.contains(&h) {
                            matched_ay = true;
                            break;
                        }
                    }
                }
            }
        }

        if !matched_ay {
            uncited += 1;
        }
    }

    let ratio = uncited as f64 / refs.len() as f64;
    (refs.len(), uncited, Some(ratio))
}

fn extract_numeric_citations(text: &str, max_ref_num: u32, out: &mut HashSet<u32>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'['
            && let Some(rel_close) = bytes[i + 1..].iter().position(|&b| b == b']')
        {
            let inside = &text[i + 1..i + 1 + rel_close];
            parse_citation_num_list(inside, max_ref_num, out);
            i += rel_close + 2;
            continue;
        }
        i += 1;
    }

    // Inline word-attached citation lists (e.g. "studies1,2" or "previously1,2.") require a
    // non-empty alphabetic/period prefix so standalone prose ranges ("aged 18-45 years",
    // "scores 1-7") are never misread as unbracketed citations.
    for chunk in text.split_whitespace() {
        let trimmed = chunk.trim_end_matches(['.', ',', ';', ':', ')', ']']);
        let tail_start = trimmed
            .char_indices()
            .rev()
            .take_while(|&(_, c)| c.is_ascii_digit() || c == ',' || c == '-' || c == '\u{2013}')
            .last()
            .map(|(idx, _)| idx);
        if let Some(ts) = tail_start
            && ts > 0
        {
            let prefix = &trimmed[..ts];
            let tail = &trimmed[ts..];
            if (tail.contains(',') || tail.contains('-') || tail.contains('\u{2013}'))
                && !tail.starts_with([',', '-', '\u{2013}'])
                && !tail.ends_with([',', '-', '\u{2013}'])
                && prefix.ends_with(|c: char| c.is_ascii_alphabetic() || c == '.')
            {
                parse_citation_num_list(tail, max_ref_num, out);
            }
        }
    }
}

fn parse_citation_num_list(inside: &str, max_ref_num: u32, out: &mut HashSet<u32>) {
    let normalized = inside.replace(['\u{2013}', '\u{2014}', '\u{2212}'], "-");
    if !normalized
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, ',' | ';' | '-' | ' ' | '\t'))
    {
        return;
    }
    for part in normalized.split([',', ';']) {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((lhs, rhs)) = p.split_once('-') {
            if let (Ok(a), Ok(b)) = (lhs.trim().parse::<u32>(), rhs.trim().parse::<u32>())
                && a >= 1
                && b >= a
                && b <= max_ref_num
                && b - a <= 200
            {
                for n in a..=b {
                    out.insert(n);
                }
            }
        } else if let Ok(n) = p.parse::<u32>()
            && n >= 1
            && n <= max_ref_num
        {
            out.insert(n);
        }
    }
}

fn extract_author_year_citations(text: &str, out: &mut HashSet<(String, u16)>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'('
            && let Some(rel_close) = bytes[i + 1..].iter().position(|&b| b == b')')
        {
            let inside = &text[i + 1..i + 1 + rel_close];
            for clause in inside.split(';') {
                if let Some((surname, year)) = parse_author_year_clause(clause) {
                    out.insert((surname, year));
                }
            }
            if let Some(year) = parse_standalone_year(inside.trim()) {
                let before = text[..i].trim_end();
                if let Some(surname) = extract_preceding_narrative_surname(before) {
                    out.insert((surname, year));
                }
            }
            i += rel_close + 2;
            continue;
        }
        i += 1;
    }
}

fn parse_standalone_year(s: &str) -> Option<u16> {
    let digits = s.strip_suffix(|c: char| c.is_ascii_alphabetic()).unwrap_or(s);
    if digits.len() == 4 && digits.bytes().all(|b| b.is_ascii_digit()) {
        let y: u16 = digits.parse().ok()?;
        if (1800..=2100).contains(&y) {
            return Some(y);
        }
    }
    None
}

fn is_citation_cue_word(w: &str) -> bool {
    matches!(
        w,
        "see"
            | "cf"
            | "compare"
            | "e"
            | "g"
            | "eg"
            | "i"
            | "ie"
            | "for"
            | "example"
            | "also"
            | "in"
            | "reviewed"
            | "adapted"
            | "from"
            | "as"
            | "cited"
    )
}

fn parse_author_year_clause(clause: &str) -> Option<(String, u16)> {
    let words: Vec<&str> = clause
        .split(|c: char| !c.is_alphanumeric() && c != '-' && c != '\'')
        .filter(|w| !w.is_empty())
        .collect();
    if words.len() < 2 {
        return None;
    }
    let year = words.iter().rev().find_map(|w| parse_standalone_year(w))?;
    for &w in &words {
        if parse_standalone_year(w).is_some() {
            break;
        }
        let norm = normalize_for_matching(w);
        let candidate = norm.normalized;
        if is_citation_cue_word(&candidate) {
            continue;
        }
        if candidate.len() >= 2
            && candidate
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || b == b'-')
        {
            return Some((candidate, year));
        }
    }
    None
}

fn extract_preceding_narrative_surname(before: &str) -> Option<String> {
    // Preserve `&` as a distinct token so `"Smith & Jones (2020)"` resolves to `"smith"`.
    let mut words: Vec<&str> = Vec::new();
    let bytes = before.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(ch) = before.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };
        if ch == '&' {
            words.push("&");
            i += 1;
        } else if ch.is_alphanumeric() || ch == '-' || ch == '\'' {
            let start = i;
            i += ch.len_utf8();
            while i < bytes.len() {
                let Some(nc) = before.get(i..).and_then(|s| s.chars().next()) else {
                    break;
                };
                if nc.is_alphanumeric() || nc == '-' || nc == '\'' {
                    i += nc.len_utf8();
                } else {
                    break;
                }
            }
            words.push(&before[start..i]);
        } else {
            i += ch.len_utf8();
        }
    }

    if words.is_empty() {
        return None;
    }
    let mut idx = words.len() - 1;
    let step_back_two = idx >= 2
        && ((words[idx].eq_ignore_ascii_case("al") && words[idx - 1].eq_ignore_ascii_case("et"))
            || words[idx - 1].eq_ignore_ascii_case("and")
            || words[idx - 1] == "&");
    if step_back_two {
        idx -= 2;
    }
    let cand = words[idx];
    if !cand.chars().next().is_some_and(char::is_uppercase) {
        return None;
    }
    let norm = normalize_for_matching(cand);
    (norm.normalized.len() >= 2).then_some(norm.normalized)
}

fn parse_leading_ref_number(ref_text: &str) -> Option<u32> {
    let trimmed = ref_text.trim_start();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let close = rest.find(']')?;
        return rest[..close].trim().parse::<u32>().ok().filter(|&n| n > 0);
    }
    let digit_len = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digit_len > 0 && trimmed[digit_len..].starts_with(['.', ')', ' ']) {
        return trimmed[..digit_len].parse::<u32>().ok().filter(|&n| n > 0);
    }
    None
}

fn extract_ref_surnames(ref_text: &str) -> Vec<String> {
    let mut trimmed = ref_text.trim_start();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(close) = rest.find(']')
    {
        trimmed = rest[close + 1..].trim_start();
    } else {
        let dlen = trimmed.bytes().take_while(u8::is_ascii_digit).count();
        if dlen > 0 && trimmed[dlen..].starts_with(['.', ')', ' ']) {
            trimmed = trimmed[dlen + 1..].trim_start();
        }
    }

    let mut surnames = Vec::new();
    for tok in trimmed
        .split(|c: char| !c.is_alphanumeric() && c != '-')
        .filter(|w| !w.is_empty())
        .take(4)
    {
        let norm = normalize_for_matching(tok);
        if norm.normalized.len() >= 2
            && norm
                .normalized
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || b == b'-')
        {
            surnames.push(norm.normalized);
        }
    }
    surnames
}
