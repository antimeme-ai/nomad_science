//! High-precision interior-word homoglyph detector with Scientific Greek exclusion
//! and CMap-faulty page suppression.

use std::collections::BTreeSet;

use ns_core::flags::PAGE_FLAG_CMAP_ANOMALY;
use ns_core::slab::DocView;

use crate::text::normalize::{confusable_skeleton, is_combining_mark, is_invisible_format_char};
use crate::text::wordlist::WordList;
use crate::text::SafeSpan;

/// Single dictionary-verified interior-word or Latin-surrounded lookalike homoglyph hit.
#[derive(Clone, Debug, PartialEq)]
pub struct HomoglyphHit {
    pub span_id: u32,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    pub byte_start: u32,
    pub byte_end: u32,
    pub skeleton: String,
    pub mixed_script: bool,
}

/// Summary report of homoglyph scanning across all healthy safe body spans.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HomoglyphReport {
    pub hits: Vec<HomoglyphHit>,
    pub distinct_word_count: usize,
    pub skipped_cmap_pages: usize,
}

/// Scans `DocView::safe_body_spans()` for interior-word homoglyphs against `wordlist`,
/// skipping CMap-broken pages/spans and excluding scientific Greek notation.
#[must_use]
pub fn scan_homoglyphs(view: &DocView<'_>, wordlist: &WordList) -> HomoglyphReport {
    let spans = crate::text::collect_safe_body_spans(view);
    scan_homoglyphs_on_spans(view, &spans, wordlist)
}

pub(crate) fn scan_homoglyphs_on_spans(
    view: &DocView<'_>,
    spans: &[SafeSpan<'_>],
    wordlist: &WordList,
) -> HomoglyphReport {
    let pages = view.base().pages();
    let mut skipped_pages: BTreeSet<u32> = BTreeSet::new();
    let mut hits: Vec<HomoglyphHit> = Vec::new();
    let mut distinct_words: BTreeSet<String> = BTreeSet::new();

    for sp in spans {
        if sp.is_quoted_example {
            continue;
        }
        let page_cmap_broken = pages
            .get(sp.page_idx as usize)
            .is_some_and(|p| (p.page_flags & PAGE_FLAG_CMAP_ANOMALY) != 0);
        if page_cmap_broken || sp.is_cmap_broken {
            skipped_pages.insert(sp.page_idx);
            continue;
        }

        scan_span_text(sp, wordlist, &mut hits, &mut distinct_words);
    }

    HomoglyphReport {
        hits,
        distinct_word_count: distinct_words.len(),
        skipped_cmap_pages: skipped_pages.len(),
    }
}

#[derive(Copy, Clone, Debug)]
struct RawSubToken<'a> {
    text: &'a str,
    rel_start: usize,
    rel_end: usize,
    adjacent_hyphen_or_slash: bool,
    contains_digit: bool,
    is_pure_latin: bool,
}

fn scan_span_text(
    sp: &SafeSpan<'_>,
    wordlist: &WordList,
    hits: &mut Vec<HomoglyphHit>,
    distinct_words: &mut BTreeSet<String>,
) {
    let raw_tokens = extract_subtokens(sp.text);
    if raw_tokens.is_empty() {
        return;
    }

    let latin_count = raw_tokens.iter().filter(|t| t.is_pure_latin).count();
    let non_latin_only_count = raw_tokens
        .iter()
        .filter(|t| !t.is_pure_latin && !contains_latin_letter(t.text))
        .count();
    let mostly_latin_prose = latin_count >= 2 && latin_count > non_latin_only_count;

    for (idx, tok) in raw_tokens.iter().enumerate() {
        if tok.is_pure_latin {
            continue;
        }
        let prev_pure_latin = idx > 0 && raw_tokens[idx - 1].is_pure_latin;
        let next_pure_latin = idx + 1 < raw_tokens.len() && raw_tokens[idx + 1].is_pure_latin;

        if let Some((skeleton, mixed_script)) = classify_token(
            tok,
            wordlist,
            mostly_latin_prose && (prev_pure_latin || next_pure_latin),
        ) {
            let abs_start = sp
                .byte_start
                .saturating_add(u32::try_from(tok.rel_start).unwrap_or(u32::MAX));
            let abs_end = sp
                .byte_start
                .saturating_add(u32::try_from(tok.rel_end).unwrap_or(u32::MAX));
            distinct_words.insert(skeleton.clone());
            hits.push(HomoglyphHit {
                span_id: sp.span_id,
                page_idx: sp.page_idx,
                bbox: sp.bbox,
                byte_start: abs_start,
                byte_end: abs_end,
                skeleton,
                mixed_script,
            });
        }
    }
}

fn extract_subtokens(text: &str) -> Vec<RawSubToken<'_>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let len = text.len();

    while i < len {
        // Skip whitespace
        while i < len {
            let Some(ch) = text.get(i..).and_then(|s| s.chars().next()) else {
                break;
            };
            if ch.is_whitespace() {
                i += ch.len_utf8();
            } else {
                break;
            }
        }
        let chunk_start = i;
        while i < len {
            let Some(ch) = text.get(i..).and_then(|s| s.chars().next()) else {
                break;
            };
            if ch.is_whitespace() {
                break;
            }
            i += ch.len_utf8();
        }
        if chunk_start >= i {
            continue;
        }
        let chunk = &text[chunk_start..i];
        // Trim outer non-alphanumeric punctuation while keeping exact offsets
        let Some((trim_s, trim_e)) = trim_outer_punct(chunk) else {
            continue;
        };
        let core = &chunk[trim_s..trim_e];
        let core_base = chunk_start + trim_s;

        // Split on compound hyphens/slashes so "TNF-α", "α-synuclein", "Aβ1-42" expose their adjacency
        let mut part_start = 0usize;
        let mut saw_sep = false;
        let mut parts: Vec<(usize, usize, bool)> = Vec::new();
        for (rel_idx, ch) in core.char_indices() {
            if is_compound_sep(ch) {
                if rel_idx > part_start {
                    parts.push((part_start, rel_idx, true));
                }
                part_start = rel_idx + ch.len_utf8();
                saw_sep = true;
            }
        }
        if part_start < core.len() {
            parts.push((part_start, core.len(), saw_sep));
        }

        for (ps, pe, adj_sep) in parts {
            let sub = &core[ps..pe];
            let Some((ts, te)) = trim_outer_punct(sub) else {
                continue;
            };
            let clean = &sub[ts..te];
            if clean.is_empty() {
                continue;
            }
            let contains_digit = clean.chars().any(|c| c.is_numeric());
            let has_alpha = clean.chars().any(char::is_alphabetic);
            if !has_alpha {
                continue;
            }
            let is_pure_latin = !contains_digit
                && clean
                    .chars()
                    .filter(|&c| !is_invisible_format_char(c) && !is_combining_mark(c) && c != '\'')
                    .all(is_latin_letter);

            out.push(RawSubToken {
                text: clean,
                rel_start: core_base + ps + ts,
                rel_end: core_base + ps + te,
                adjacent_hyphen_or_slash: adj_sep,
                contains_digit,
                is_pure_latin,
            });
        }
    }
    out
}

fn trim_outer_punct(s: &str) -> Option<(usize, usize)> {
    let start = s
        .char_indices()
        .find(|&(_, c)| c.is_alphanumeric())
        .map(|(idx, _)| idx)?;
    let end = s
        .char_indices()
        .rev()
        .find(|&(_, c)| c.is_alphanumeric())
        .map(|(idx, c)| idx + c.len_utf8())?;
    (start < end).then_some((start, end))
}

const fn is_compound_sep(c: char) -> bool {
    matches!(c, '-' | '\u{2010}' | '\u{2011}' | '\u{2013}' | '\u{2014}' | '/' | '\\')
}

const fn is_latin_letter(c: char) -> bool {
    c.is_ascii_alphabetic() || matches!(c, '\u{00C0}'..='\u{024F}' | '\u{1E00}'..='\u{1EFF}')
}

const fn is_cyrillic_letter(c: char) -> bool {
    matches!(c, '\u{0400}'..='\u{052F}')
}

const fn is_greek_letter(c: char) -> bool {
    matches!(
        c,
        '\u{0370}'..='\u{03FF}' | '\u{1F00}'..='\u{1FFF}' | '\u{00B5}' | '\u{2126}'
    )
}

const fn is_armenian_or_cherokee(c: char) -> bool {
    matches!(
        c,
        '\u{0530}'..='\u{058F}' | '\u{13A0}'..='\u{13FF}' | '\u{AB70}'..='\u{ABBF}'
    )
}

/// Strictly the Greek characters visually identical to Latin glyphs in standard typography.
/// Excludes α, β, γ, δ, Δ, μ, µ, κ, χ, ρ, σ, λ, ω, Ω, π, θ, φ, ψ, ε, τ, η, ν so scientific
/// Greek symbols (TNF-α, IL-1β, IFN-γ, NF-κB, Aβ42, μM, ΔG, χ², ρ, Ω) produce zero FPs.
const fn is_visual_confusable_greek(c: char) -> bool {
    matches!(
        c,
        '\u{03BF}' // ο
            | '\u{039F}' // Ο
            | '\u{0391}' // Α
            | '\u{0392}' // Β
            | '\u{0395}' // Ε
            | '\u{0397}' // Η
            | '\u{0399}' // Ι
            | '\u{039A}' // Κ
            | '\u{039C}' // Μ
            | '\u{039D}' // Ν
            | '\u{03A1}' // Ρ
            | '\u{03A4}' // Τ
            | '\u{03A7}' // Χ
            | '\u{03F2}' // ϲ
            | '\u{03F9}' // Ϲ
            | '\u{03F3}' // ϳ
    )
}

fn contains_latin_letter(s: &str) -> bool {
    s.chars().any(is_latin_letter)
}

fn classify_token(
    tok: &RawSubToken<'_>,
    wordlist: &WordList,
    surrounded_by_latin_prose: bool,
) -> Option<(String, bool)> {
    let mut has_latin = false;
    let mut has_cyrillic = false;
    let mut has_greek = false;
    let mut has_other_confusable_script = false;
    let mut all_greek_visual = true;
    let mut letter_count = 0usize;
    let mut upper_after_first = false;
    let mut all_upper = true;
    let mut skeleton = String::with_capacity(tok.text.len());

    for ch in tok.text.chars() {
        if is_invisible_format_char(ch) || is_combining_mark(ch) {
            continue;
        }
        if ch == '\'' || ch == '\u{2019}' {
            // Strip possessive suffix if present at end
            continue;
        }
        if !ch.is_alphabetic() {
            // Digits or interior symbols (like Aβ42, χ²) disqualify pure-word homoglyph match
            return None;
        }

        if letter_count > 0 && ch.is_uppercase() {
            upper_after_first = true;
        }
        if !ch.is_uppercase() {
            all_upper = false;
        }
        letter_count += 1;

        if is_latin_letter(ch) {
            has_latin = true;
            if ch.is_ascii_alphabetic() {
                skeleton.push(ch.to_ascii_lowercase());
            } else if let Some(sk) = confusable_skeleton(ch) {
                skeleton.push_str(sk);
            } else {
                // Accented Latin letter -> fold ASCII base if possible
                let base_ascii: String = ch
                    .to_lowercase()
                    .filter(|c| c.is_ascii_alphabetic())
                    .collect();
                if base_ascii.is_empty() {
                    return None;
                }
                skeleton.push_str(&base_ascii);
            }
        } else if is_cyrillic_letter(ch) {
            has_cyrillic = true;
            let sk = confusable_skeleton(ch)?;
            skeleton.push_str(sk);
        } else if is_greek_letter(ch) {
            has_greek = true;
            if !is_visual_confusable_greek(ch) {
                all_greek_visual = false;
            }
            let sk = confusable_skeleton(ch)?;
            skeleton.push_str(sk);
        } else if is_armenian_or_cherokee(ch) {
            has_other_confusable_script = true;
            let sk = confusable_skeleton(ch)?;
            skeleton.push_str(sk);
        } else {
            return None;
        }
    }

    let has_non_latin = has_cyrillic || has_greek || has_other_confusable_script;
    if !has_non_latin {
        return None;
    }

    // Strict Scientific Greek Exclusion Gate:
    if has_greek
        && !has_cyrillic
        && !has_other_confusable_script
        && (!has_latin
            || !all_greek_visual
            || tok.adjacent_hyphen_or_slash
            || tok.contains_digit
            || letter_count < 4
            || upper_after_first
            || all_upper)
    {
        return None;
    }

    if skeleton.len() < 3 || !skeleton.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }

    let mixed_script = has_latin && has_non_latin;
    if !mixed_script && !surrounded_by_latin_prose {
        return None;
    }

    if wordlist.contains(&skeleton) {
        Some((skeleton, mixed_script))
    } else {
        None
    }
}
