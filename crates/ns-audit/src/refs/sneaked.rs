//! Normalized `text_buf` Myers bit-parallel `M2` sneaked-reference detector (Wave 3 — M3).
//!
//! Compares Crossref/publisher deposited references against the document's normalized `text_buf`
//! using cleanroom pure-Rust Myers (1999) `u64` bit-parallel approximate substring edit distance
//! combined with `(first_author_surname, year, first_page/volume)` anchor matching.
//!
//! Invariants:
//! - Sign-verified `M2`: counts deposited Crossref refs absent from the PDF text (extra PDF refs
//!   absent from Crossref NEVER inflate `M2`).
//! - Permutation-invariant: arbitrary reordering of `deposited_refs` yields bit-identical
//!   `m2_unmatched_deposited`, `FindingId`, and `witness_blob`.
//! - `OnlineMethodsTruncated` suppression: suppresses violations to `Undecidable(OnlineMethodsTruncated)`
//!   when `has_supplementary_files` or print-PDF online-methods truncation cues are detected.

use ns_core::ids::{AnchorKind, DocId, RunId};
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};

use crate::refs::{DETECTOR_REF_SNEAKED_M2, push_ref_finding};
use crate::text::normalize::normalize_for_matching;

/// A single Crossref / publisher deposited reference entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DepositedRef {
    pub doi: Option<String>,
    pub first_author_surname: String,
    pub year: Option<u16>,
    pub title: Option<String>,
    pub first_page: Option<String>,
    pub volume: Option<String>,
}

/// Configuration thresholds for `audit_sneaked_references`.
#[derive(Clone, Debug)]
pub struct SneakedRefConfig {
    /// Minimum unmatched deposited references required to emit a sneaked-ref finding.
    pub min_sneaked_refs: usize,
    /// Minimum Myers normalized similarity for standalone title matching (`1 - dist / len`).
    pub min_title_similarity: f64,
    /// Minimum Myers normalized similarity when co-occurring near `(author, year)` anchor.
    pub min_anchored_title_similarity: f64,
}

impl Default for SneakedRefConfig {
    fn default() -> Self {
        Self {
            min_sneaked_refs: 2,
            min_title_similarity: 0.72,
            min_anchored_title_similarity: 0.60,
        }
    }
}

/// Report returned by `audit_sneaked_references`.
#[derive(Clone, Debug)]
pub struct SneakedRefReport {
    pub doc_id: DocId,
    pub total_deposited: usize,
    /// Sign-verified `M2` count: deposited Crossref references absent from the document text.
    pub m2_unmatched_deposited: usize,
    pub online_methods_truncated: bool,
    pub unmatched_fingerprints: Vec<u64>,
    pub findings: Vec<FindingRecord>,
}

// ============================================================================
// Pure-Rust Myers (1999) Bit-Parallel Approximate Substring Edit Distance
// ============================================================================

/// Computes the exact minimum Levenshtein edit distance of `pattern` (`<= 64` bytes) as a
/// substring of `text` using Myers' (1999) semi-global bit-parallel algorithm (`O(|text|)`).
///
/// For patterns longer than 64 bytes, evaluates the first 64-byte anchor window.
#[must_use]
pub fn myers_substring_distance(pattern: &[u8], text: &[u8]) -> usize {
    if pattern.is_empty() {
        return 0;
    }
    let pat = if pattern.len() > 64 {
        &pattern[..64]
    } else {
        pattern
    };
    let m = pat.len();
    if text.is_empty() {
        return m;
    }

    let mut peq = [0u64; 256];
    for (i, &b) in pat.iter().enumerate() {
        peq[usize::from(b)] |= 1u64 << i;
    }

    let mut pv: u64 = !0u64;
    let mut mv: u64 = 0u64;
    let mut score: usize = m;
    let mut min_dist: usize = m;
    let high_bit: u64 = 1u64 << (m - 1);

    for &b in text {
        let eq = peq[usize::from(b)];
        let xv = eq | mv;
        let xh = (((eq & pv).wrapping_add(pv)) ^ pv) | eq;
        let mut ph = mv | !(xh | pv);
        let mut mh = pv & xh;

        if (ph & high_bit) != 0 {
            score += 1;
        } else if (mh & high_bit) != 0 {
            score -= 1;
        }

        // Semi-global (substring) shift: horizontal delta along row 0 is 0.
        ph <<= 1;
        mh <<= 1;
        pv = mh | !(xv | ph);
        mv = ph & xv;

        if score < min_dist {
            min_dist = score;
            if min_dist == 0 {
                return 0;
            }
        }
    }

    min_dist
}

/// Finds all ending byte positions in `text` where `pattern` (`<= 64` bytes) matches with
/// edit distance `<= max_dist`.
fn myers_match_positions(pattern: &[u8], text: &[u8], max_dist: usize) -> Vec<usize> {
    let mut hits = Vec::new();
    if pattern.is_empty() || text.is_empty() {
        return hits;
    }
    let pat = if pattern.len() > 64 {
        &pattern[..64]
    } else {
        pattern
    };
    let m = pat.len();
    let mut peq = [0u64; 256];
    for (i, &b) in pat.iter().enumerate() {
        peq[usize::from(b)] |= 1u64 << i;
    }
    let mut pv: u64 = !0u64;
    let mut mv: u64 = 0u64;
    let mut score: usize = m;
    let high_bit: u64 = 1u64 << (m - 1);

    for (idx, &b) in text.iter().enumerate() {
        let eq = peq[usize::from(b)];
        let xv = eq | mv;
        let xh = (((eq & pv).wrapping_add(pv)) ^ pv) | eq;
        let mut ph = mv | !(xh | pv);
        let mut mh = pv & xh;

        if (ph & high_bit) != 0 {
            score += 1;
        } else if (mh & high_bit) != 0 {
            score -= 1;
        }
        ph <<= 1;
        mh <<= 1;
        pv = mh | !(xv | ph);
        mv = ph & xv;

        if score <= max_dist && hits.last().is_none_or(|&prev| idx >= prev + m) {
            hits.push(idx);
        }
    }
    hits
}

// ============================================================================
// Normalization, Truncation Detection & Sneaked-Ref Matching
// ============================================================================

fn normalize_alnum_spaces(raw: &str) -> String {
    let norm = normalize_for_matching(raw).normalized;
    let mut out = String::with_capacity(norm.len());
    let mut prev_space = true;
    for ch in norm.chars() {
        if ch.is_alphanumeric() {
            out.push(ch);
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn compact_doi_for_search(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    for prefix in [
        "https://doi.org/",
        "http://doi.org/",
        "https://dx.doi.org/",
        "http://dx.doi.org/",
        "doi:",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim().to_owned();
        }
    }
    s.chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect()
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, min_bytes: usize) -> usize {
    let mut idx = min_bytes.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

/// Detects print-PDF online-methods / supplementary reference truncation cues.
#[must_use]
pub fn detect_online_methods_truncation(text_buf: &str, has_supplementary_files: bool) -> bool {
    if has_supplementary_files {
        return true;
    }
    let lc = normalize_for_matching(text_buf).normalized;
    const TRUNCATION_CUES: &[&str] = &[
        "online methods",
        "supplementary references",
        "additional references",
        "references available online",
        "extended data references",
        "methods references",
        "references are available in the online version",
    ];
    if TRUNCATION_CUES.iter().any(|&cue| lc.contains(cue)) {
        return true;
    }
    // Check `"references <digits>-"` ONLY when accompanied by an online/supplementary cue within ±80 bytes
    // so ordinary body prose (`"as shown in references 12-15"`) does NOT falsely suppress M2.
    const RANGE_WINDOW_CUES: &[&str] = &[
        "online",
        "supplementary",
        "extended data",
        "available",
        "electronic",
        "methods",
    ];
    let bytes = lc.as_bytes();
    let needle = b"references ";
    let mut pos = 0usize;
    while let Some(rel) = lc[pos..].find("references ") {
        let match_start = pos + rel;
        let after = match_start + needle.len();
        let mut j = after;
        let mut digit_count = 0usize;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            digit_count += 1;
            j += 1;
        }
        if digit_count >= 2 && j < bytes.len() && bytes[j] == b'-' {
            let win_s = floor_char_boundary(&lc, match_start.saturating_sub(80));
            let win_e = ceil_char_boundary(&lc, j.saturating_add(80));
            let window = &lc[win_s..win_e];
            if RANGE_WINDOW_CUES.iter().any(|&cue| window.contains(cue)) {
                return true;
            }
        }
        pos = after;
    }
    false
}

fn deposited_ref_fingerprint(dep: &DepositedRef) -> u64 {
    let mut hasher = blake3::Hasher::new();
    if let Some(doi) = dep.doi.as_deref() {
        hasher.update(compact_doi_for_search(doi).as_bytes());
    }
    hasher.update(b"\x00");
    hasher.update(normalize_alnum_spaces(&dep.first_author_surname).as_bytes());
    hasher.update(b"\x00");
    hasher.update(&dep.year.unwrap_or(0).to_le_bytes());
    hasher.update(b"\x00");
    if let Some(t) = dep.title.as_deref() {
        hasher.update(normalize_alnum_spaces(t).as_bytes());
    }
    hasher.update(b"\x00");
    if let Some(p) = dep.first_page.as_deref() {
        hasher.update(p.trim().as_bytes());
    }
    let digest = hasher.finalize();
    let mut lo = [0u8; 8];
    lo.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_le_bytes(lo)
}

fn contains_token_word(haystack: &str, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    haystack.split(' ').any(|w| w == token)
}

fn title_anchor_matches(norm_title: &str, haystack: &[u8], min_sim: f64) -> bool {
    if norm_title.is_empty() {
        return false;
    }
    let prefix_end = floor_char_boundary(norm_title, 64);
    if prefix_end >= 12 {
        let anchor = &norm_title.as_bytes()[..prefix_end];
        let dist = myers_substring_distance(anchor, haystack);
        let sim = 1.0 - (dist as f64 / anchor.len() as f64);
        if sim >= min_sim {
            return true;
        }
    }
    // For long titles (> 64 bytes), also probe a second anchor from the second half/suffix
    // on a valid UTF-8 boundary so OCR noise in the prefix never hides a true match.
    if norm_title.len() > 64 {
        let mid_start = ceil_char_boundary(norm_title, norm_title.len().saturating_sub(64));
        let suffix = &norm_title[mid_start..];
        let suffix_end = floor_char_boundary(suffix, 64);
        if suffix_end >= 12 {
            let anchor2 = &suffix.as_bytes()[..suffix_end];
            let dist = myers_substring_distance(anchor2, haystack);
            let sim = 1.0 - (dist as f64 / anchor2.len() as f64);
            if sim >= min_sim {
                return true;
            }
        }
    }
    false
}

fn match_deposited_ref_in_text(
    dep: &DepositedRef,
    norm_text: &str,
    compact_text: &str,
    cfg: &SneakedRefConfig,
) -> bool {
    // 1. Exact/line-wrap-tolerant DOI match
    if let Some(raw_doi) = dep.doi.as_deref() {
        let compact_doi = compact_doi_for_search(raw_doi);
        if compact_doi.len() >= 8 && compact_text.contains(&compact_doi) {
            return true;
        }
    }

    let norm_bytes = norm_text.as_bytes();
    let norm_title = dep
        .title
        .as_deref()
        .map(normalize_alnum_spaces)
        .unwrap_or_default();

    // 2. Myers bit-parallel approximate title anchor (UTF-8 safe, dual-anchor for >64B titles)
    if norm_title.len() >= 16
        && title_anchor_matches(&norm_title, norm_bytes, cfg.min_title_similarity)
    {
        return true;
    }

    // 3. Structured `(first_author_surname, year, first_page/volume/title)` local anchor search
    let norm_author = normalize_alnum_spaces(&dep.first_author_surname);
    if norm_author.len() >= 2 {
        let author_bytes = norm_author.as_bytes();
        let is_short_surname = author_bytes.len() < 4;
        let max_author_dist = if author_bytes.len() >= 5 { 1 } else { 0 };
        let hits = myers_match_positions(author_bytes, norm_bytes, max_author_dist);
        let year_str = dep.year.map(|y| y.to_string());
        let page_str = dep.first_page.as_deref().map(normalize_alnum_spaces);
        let vol_str = dep.volume.as_deref().map(normalize_alnum_spaces);

        for end_pos in hits {
            // Require strict word boundaries for short surnames (< 4 bytes, e.g., "li", "ma")
            // so substrings inside ordinary words ("catalytic", "material") never match.
            if is_short_surname {
                let Some(start_pos) = end_pos.checked_add(1).and_then(|v| v.checked_sub(author_bytes.len())) else {
                    continue;
                };
                let left_ok = start_pos == 0 || norm_bytes[start_pos - 1] == b' ';
                let right_ok = end_pos + 1 == norm_bytes.len() || norm_bytes[end_pos + 1] == b' ';
                if !(left_ok && right_ok) {
                    continue;
                }
            }

            let s = floor_char_boundary(norm_text, end_pos.saturating_sub(120));
            let e = ceil_char_boundary(norm_text, (end_pos + 320).min(norm_text.len()));
            let window = &norm_text[s..e];

            let year_ok = year_str
                .as_deref()
                .is_none_or(|y| contains_token_word(window, y));
            if !year_ok {
                continue;
            }

            let page_ok = page_str
                .as_deref()
                .is_some_and(|p| !p.is_empty() && contains_token_word(window, p));
            let vol_ok = vol_str
                .as_deref()
                .is_some_and(|v| !v.is_empty() && contains_token_word(window, v));

            if page_ok || (vol_ok && year_str.is_some()) {
                return true;
            }

            if norm_title.len() >= 12
                && title_anchor_matches(
                    &norm_title,
                    window.as_bytes(),
                    cfg.min_anchored_title_similarity,
                )
            {
                return true;
            }
        }
    }

    false
}

/// Runs the sign-verified, permutation-invariant Myers `M2` sneaked-reference audit against `text_buf`.
#[must_use]
pub fn audit_sneaked_references(
    doc_id: DocId,
    run_id: RunId,
    text_buf: &str,
    deposited_refs: &[DepositedRef],
    has_supplementary_files: bool,
    cfg: &SneakedRefConfig,
) -> SneakedRefReport {
    let norm_text = normalize_alnum_spaces(text_buf);
    let compact_text: String = normalize_for_matching(text_buf)
        .normalized
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let online_methods_truncated =
        detect_online_methods_truncation(text_buf, has_supplementary_files);

    let mut unmatched_fingerprints: Vec<u64> = Vec::new();
    for dep in deposited_refs {
        if !match_deposited_ref_in_text(dep, &norm_text, &compact_text, cfg) {
            unmatched_fingerprints.push(deposited_ref_fingerprint(dep));
        }
    }

    // Sort unmatched fingerprints for strict permutation invariance of witness bytes.
    unmatched_fingerprints.sort_unstable();
    let m2_unmatched_deposited = unmatched_fingerprints.len();
    let mut findings = Vec::new();

    if m2_unmatched_deposited > 0 && online_methods_truncated {
        let mut witness = Vec::with_capacity(8);
        witness.extend_from_slice(&(m2_unmatched_deposited as u32).to_le_bytes());
        witness.extend_from_slice(&(deposited_refs.len() as u32).to_le_bytes());
        push_ref_finding(
            &mut findings,
            doc_id,
            run_id,
            DETECTOR_REF_SNEAKED_M2,
            AnchorKind::Document,
            0,
            0,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Undecidable,
            UndecidableReason::OnlineMethodsTruncated,
            0,
            65535,
            0,
            [0.0; 4],
            0,
            0,
            witness,
        );
    } else if m2_unmatched_deposited >= cfg.min_sneaked_refs {
        let mut witness = Vec::with_capacity(8 + unmatched_fingerprints.len() * 8);
        witness.extend_from_slice(&(m2_unmatched_deposited as u32).to_le_bytes());
        witness.extend_from_slice(&(deposited_refs.len() as u32).to_le_bytes());
        for &fp in &unmatched_fingerprints {
            witness.extend_from_slice(&fp.to_le_bytes());
        }
        push_ref_finding(
            &mut findings,
            doc_id,
            run_id,
            DETECTOR_REF_SNEAKED_M2,
            AnchorKind::Document,
            0,
            0,
            EpistemicClass::VerifiedSemanticDiscrepancy,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            3,
            59000,
            0,
            [0.0; 4],
            0,
            0,
            witness,
        );
    }

    SneakedRefReport {
        doc_id,
        total_deposited: deposited_refs.len(),
        m2_unmatched_deposited,
        online_methods_truncated,
        unmatched_fingerprints,
        findings,
    }
}
