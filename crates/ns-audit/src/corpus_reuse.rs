//! Pillar 4 — Corpus-Wide Figure, Vector Plot, Raster Partial-Crop, and Numeric Table Reuse
//! Engine (`ns-audit::corpus_reuse`).
//!
//! Operates strictly on owned, numeric-keyed [`DocReuseEntry`] signatures extracted per document,
//! executing 5 LSH-accelerated cross-paper matchers in deterministic `O(N)` bounded time:
//! - Cross-paper vector curve reuse (`DETECTOR_VECTOR_CURVE_REUSE = 603`)
//! - Cross-paper vector scatter-cloud reuse (`DETECTOR_VECTOR_SCATTER_REUSE = 604`)
//! - Cross-paper raster panel / exact image duplication (`DETECTOR_RASTER_PANEL_DUPLICATION = 700`)
//! - Cross-paper raster partial-crop / keypoint reuse (`DETECTOR_RASTER_CROSS_PAPER_PARTIAL = 705`)
//! - Cross-paper numeric data-table column reuse (`DETECTOR_DATA_TABLE_REUSE = 706`)
//!
//! All cross-document findings emit strictly `ScopeKind::Collection`,
//! `EpistemicClass::AdvisoryReview`, and `VerdictKind::Inconsistent`, with compact little-endian
//! binary witnesses (zero internal JSON models, zero string primary keys).

use std::collections::{HashMap, HashSet};

use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};
use xxhash_rust::xxh3::xxh3_64;

use crate::raster::keypoints::desc_dist_sq;
use crate::raster::{
    DETECTOR_RASTER_PANEL_DUPLICATION, RansacConfig, RasterKeypointBank, RasterPanelSignature,
    match_keypoint_banks_crowd_ratio, match_panel_pair,
};
use crate::vector::reuse_and_charts::{
    VectorCurveSignature, VectorScatterSignature, match_curve_pair, match_scatter_pair,
};
use crate::vector::{DETECTOR_VECTOR_CURVE_REUSE, DETECTOR_VECTOR_SCATTER_REUSE};

/// Locked numeric `DetectorId`s for corpus-wide cross-paper reuse (705..=706).
pub const DETECTOR_RASTER_CROSS_PAPER_PARTIAL: DetectorId = DetectorId(705);
pub const DETECTOR_DATA_TABLE_REUSE: DetectorId = DetectorId(706);

const TABLE_MIN_VALUES: usize = 8;
const TABLE_MAX_VALUES: usize = 64;
const TABLE_MIN_DISTINCT: usize = 5;
const TABLE_AFFINE_MIN_PEARSON_R: f64 = 0.9999;
const TABLE_AFFINE_MAX_NORM_RESID: f64 = 1e-3;

const EXACT_XOBJ_MAX_DOCS: usize = 12;
const KEYPOINT_VISUAL_WORD_MAX_DOCS: usize = 40;
const KEYPOINT_MIN_WORD_COLLISIONS: u16 = 6;
const KEYPOINT_BG_POOL_CAP: usize = 256;
const KEYPOINT_BG_CROWD_K: usize = 16;
const KEYPOINT_PHOTO_MIN_INLIERS: usize = 8;
const KEYPOINT_PHOTO_MIN_SPREAD_PX: f32 = 32.0;
const KEYPOINT_PHOTO_RATIO: f32 = 0.78;
const KEYPOINT_PLOT_MIN_INLIERS: usize = 12;
const KEYPOINT_PLOT_RATIO: f32 = 0.80;

const TITLE_SHINGLE_MAX_WORDS: usize = 200;
const TITLE_SHINGLE_K: usize = 4;
const PREPRINT_MIN_SHINGLES: usize = 8;

/// 16 mutually orthogonal, zero-mean Walsh-Hadamard basis rows over 64-dim RootSIFT descriptors
/// probing orientation bins, horizontal/vertical spatial quadrants, and cross-terms.
const WALSH_ROWS_64: [usize; 16] = [
    1, 2, 3, 4, 8, 12, 16, 20, 24, 32, 36, 40, 48, 21, 42, 63,
];

// ============================================================================
// Public Owned Types
// ============================================================================

/// Compact corpus-exportable signature for one numeric data-table column.
#[derive(Clone, Debug, PartialEq)]
pub struct TableColumnSignature {
    pub doc_id: DocId,
    pub table_id: u32,
    pub page_idx: u32,
    pub col_idx: u16,
    /// BLAKE3 digest over quantized `1e-4` integer representations of `values`.
    pub exact_digest: [u8; 32],
    /// Positive-affine-invariant quantized 8-sample shape key packed into `u64`.
    pub shape_key: u64,
    /// Filtered finite column values (capped at 64 entries).
    pub values: Vec<f64>,
}

/// Per-document bundle of corpus-exportable figure, plot, raster, and numeric-table signatures.
#[derive(Clone, Debug, PartialEq)]
pub struct DocReuseEntry {
    pub doc_id: DocId,
    pub content_blake3: [u8; 32],
    pub title_shingles: Vec<u64>,
    pub curve_signatures: Vec<VectorCurveSignature>,
    pub scatter_signatures: Vec<VectorScatterSignature>,
    pub panel_signatures: Vec<RasterPanelSignature>,
    pub keypoint_banks: Vec<RasterKeypointBank>,
    pub table_columns: Vec<TableColumnSignature>,
}

/// Configuration and DoS bounds for [`audit_corpus_reuse`].
#[derive(Clone, Debug, PartialEq)]
pub struct CorpusReuseConfig {
    pub run_id: RunId,
    /// Drop figure/plot LSH buckets shared by more than this many distinct documents.
    pub max_bucket_docs: usize,
    /// Drop numeric table-column buckets shared by more than this many distinct documents
    /// (suppresses ubiquitous benchmark leaderboards).
    pub max_table_bucket_docs: usize,
    /// Skip cross-paper pairs whose title/abstract shingle Jaccard meets or exceeds this value.
    pub preprint_jaccard_threshold: f32,
    /// Hard candidate-pair cap per matcher to guarantee bounded linear-time execution.
    pub max_pairs_per_matcher: usize,
}

impl Default for CorpusReuseConfig {
    fn default() -> Self {
        Self {
            run_id: RunId(0),
            max_bucket_docs: 24,
            max_table_bucket_docs: 6,
            preprint_jaccard_threshold: 0.40,
            max_pairs_per_matcher: 50_000,
        }
    }
}

/// Complete deterministic cross-paper corpus reuse audit report.
#[derive(Clone, Debug, PartialEq)]
pub struct CorpusReuseReport {
    pub docs_indexed: u32,
    pub cross_curve_matches: u32,
    pub cross_scatter_matches: u32,
    pub cross_panel_matches: u32,
    pub cross_partial_matches: u32,
    pub cross_table_matches: u32,
    pub findings: Vec<FindingRecord>,
    /// Numeric `(finding_id, doc_a, doc_b)` lookup parallel to `findings` (canonical `doc_a <= doc_b`).
    pub pair_doc_ids: Vec<(FindingId, DocId, DocId)>,
}

// ============================================================================
// Table Column Signature & Title Shingle Builders
// ============================================================================

#[inline]
fn quantize_1e4(v: f64) -> i64 {
    (v * 10_000.0)
        .clamp(-9.0e18_f64, 9.0e18_f64)
        .round() as i64
}

fn compute_table_shape_key_with_offset(values: &[f64], min_v: f64, span: f64, shift: f64) -> u64 {
    let n = values.len();
    let mut key = (n.min(u16::MAX as usize) as u64) << 32;
    if n < 2 || !span.is_finite() || span <= 1e-12 {
        return key;
    }
    let last = (n - 1) as f64;
    for k in 0..8usize {
        let pos = (k as f64) * last / 7.0;
        let lo = (pos.floor() as usize).min(n - 1);
        let hi = (lo + 1).min(n - 1);
        let frac = pos - (lo as f64);
        let val = values[lo] * (1.0 - frac) + values[hi] * frac;
        let u = ((val - min_v) / span).clamp(0.0, 1.0);
        let q = (u * 15.0 + shift).round().clamp(0.0, 15.0) as u64;
        key |= (q & 0x0f) << (k * 4);
    }
    key
}

fn is_arithmetic_progression(vals: &[f64], span: f64) -> bool {
    let m = vals.len().saturating_sub(1);
    if m < 2 {
        return true;
    }
    let tol = (span * 1e-4).max(1e-6);
    let mut diffs: Vec<f64> = vals.windows(2).map(|w| w[1] - w[0]).collect();
    diffs.sort_by(f64::total_cmp);

    // Count the largest cluster of consecutive diffs within `tol` of each other.
    let mut best_cluster = 0usize;
    let mut left = 0usize;
    for right in 0..diffs.len() {
        while diffs[right] - diffs[left] > tol {
            left += 1;
        }
        let cnt = right - left + 1;
        if cnt > best_cluster {
            best_cluster = cnt;
        }
    }
    best_cluster.saturating_mul(100) >= m.saturating_mul(85)
}

fn is_year_sequence(vals: &[f64]) -> bool {
    let year_hits = vals
        .iter()
        .filter(|&&v| {
            let r = v.round();
            (v - r).abs() <= 1e-6 && (1900.0..=2035.0).contains(&r)
        })
        .count();
    year_hits.saturating_mul(100) >= vals.len().saturating_mul(70)
}

fn is_index_sequence(vals: &[f64]) -> bool {
    let n = vals.len();
    let mut zero_based = 0usize;
    let mut one_based = 0usize;
    for (i, &v) in vals.iter().enumerate() {
        if (v - (i as f64)).abs() <= 1e-6 {
            zero_based += 1;
        }
        if (v - ((i + 1) as f64)).abs() <= 1e-6 {
            one_based += 1;
        }
    }
    zero_based.saturating_mul(100) >= n.saturating_mul(85)
        || one_based.saturating_mul(100) >= n.saturating_mul(85)
}

/// Builds a [`TableColumnSignature`] from raw numeric column values and their reported decimal
/// counts, rejecting short, low-cardinality, arithmetic-progression, year, index, or trivial
/// low-precision columns.
#[must_use]
pub fn build_table_column_signature(
    doc_id: DocId,
    table_id: u32,
    page_idx: u32,
    col_idx: u16,
    raw_values: &[f64],
    raw_decimals: &[u8],
) -> Option<TableColumnSignature> {
    if raw_values.len() < TABLE_MIN_VALUES {
        return None;
    }

    let mut values = Vec::with_capacity(raw_values.len().min(TABLE_MAX_VALUES));
    let mut decimals = Vec::with_capacity(raw_values.len().min(TABLE_MAX_VALUES));
    for (i, &v) in raw_values.iter().enumerate() {
        if !v.is_finite() {
            continue;
        }
        values.push(v);
        decimals.push(raw_decimals.get(i).copied().unwrap_or(0));
        if values.len() >= TABLE_MAX_VALUES {
            break;
        }
    }
    if values.len() < TABLE_MIN_VALUES {
        return None;
    }

    let mut min_v = f64::INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    let mut max_abs = 0.0_f64;
    let mut distinct_q: HashSet<i64> = HashSet::with_capacity(values.len());
    let mut distinct_non_mult5: HashSet<i64> = HashSet::with_capacity(values.len());
    let mut all_small_ints = true;

    for &v in &values {
        min_v = min_v.min(v);
        max_v = max_v.max(v);
        max_abs = max_abs.max(v.abs());
        let q = quantize_1e4(v);
        distinct_q.insert(q);

        let r = v.round();
        let is_int = (v - r).abs() <= 1e-6;
        if !is_int || v.abs() >= 20.0 {
            all_small_ints = false;
        }
        let is_mult5 = is_int && (r as i64).rem_euclid(5) == 0;
        if !is_mult5 {
            distinct_non_mult5.insert(q);
        }
    }

    if distinct_q.len() < TABLE_MIN_DISTINCT {
        return None;
    }
    let span = max_v - min_v;
    if !span.is_finite() || span <= 1e-9 {
        return None;
    }

    if is_arithmetic_progression(&values, span)
        || is_year_sequence(&values)
        || is_index_sequence(&values)
    {
        return None;
    }

    let sum_decimals: usize = decimals.iter().map(|&d| usize::from(d)).sum();
    let dec_ge1_count = decimals.iter().filter(|&&d| d >= 1).count();
    if sum_decimals < 12 && max_abs <= 100.0 && all_small_ints {
        return None;
    }
    let has_decimal_complexity = dec_ge1_count >= 4;
    let has_wide_non_round_range = span >= 100.0 && distinct_non_mult5.len() >= 6;
    if !has_decimal_complexity && !has_wide_non_round_range {
        return None;
    }

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ns:tbl:exact:v1:");
    hasher.update(&(values.len() as u16).to_le_bytes());
    for &v in &values {
        hasher.update(&quantize_1e4(v).to_le_bytes());
    }
    let exact_digest = *hasher.finalize().as_bytes();
    let shape_key = compute_table_shape_key_with_offset(&values, min_v, span, 0.0);

    Some(TableColumnSignature {
        doc_id,
        table_id,
        page_idx,
        col_idx,
        exact_digest,
        shape_key,
        values,
    })
}

/// Extracts sorted, deduplicated 64-bit hashes of 4-word lowercase ASCII-alphanumeric shingles
/// from the first 200 word tokens of `doc_text`.
#[must_use]
pub fn extract_title_shingles(doc_text: &str) -> Vec<u64> {
    let mut words: Vec<String> = Vec::with_capacity(TITLE_SHINGLE_MAX_WORDS);
    let mut cur = String::new();

    for b in doc_text.bytes() {
        if b.is_ascii_alphanumeric() {
            cur.push(b.to_ascii_lowercase() as char);
        } else if !cur.is_empty() {
            words.push(core::mem::take(&mut cur));
            if words.len() >= TITLE_SHINGLE_MAX_WORDS {
                break;
            }
        }
    }
    if !cur.is_empty() && words.len() < TITLE_SHINGLE_MAX_WORDS {
        words.push(cur);
    }

    if words.len() < TITLE_SHINGLE_K {
        return Vec::new();
    }

    let mut shingles = Vec::with_capacity(words.len() - TITLE_SHINGLE_K + 1);
    let mut scratch = Vec::with_capacity(64);
    for w in words.windows(TITLE_SHINGLE_K) {
        scratch.clear();
        for (idx, tok) in w.iter().enumerate() {
            if idx > 0 {
                scratch.push(0u8);
            }
            scratch.extend_from_slice(tok.as_bytes());
        }
        shingles.push(xxh3_64(&scratch));
    }
    shingles.sort_unstable();
    shingles.dedup();
    shingles
}

// ============================================================================
// Cluster Identity & Preprint / Same-Paper Guard
// ============================================================================

/// Derives a canonical order-independent 128-bit cluster scope ID for a pair of documents.
#[must_use]
pub fn derive_cluster_id(doc_a: DocId, doc_b: DocId) -> u128 {
    let (lo, hi) = if doc_a.0 <= doc_b.0 {
        (doc_a.0, doc_b.0)
    } else {
        (doc_b.0, doc_a.0)
    };
    let mut h = blake3::Hasher::new();
    h.update(b"ns:cluster:v1:");
    h.update(&lo.to_le_bytes());
    h.update(&hi.to_le_bytes());
    let out = h.finalize();
    let mut lo16 = [0u8; 16];
    lo16.copy_from_slice(&out.as_bytes()[..16]);
    u128::from_le_bytes(lo16)
}

/// Computes Jaccard similarity over two sorted, deduplicated `u64` shingle slices.
fn sorted_shingle_jaccard(a: &[u64], b: &[u64]) -> f32 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let mut i = 0usize;
    let mut j = 0usize;
    let mut inter = 0usize;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            core::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
            core::cmp::Ordering::Less => i += 1,
            core::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        (inter as f32) / (union as f32)
    }
}

/// Returns `true` when two corpus entries represent the same paper, identical file bytes, or
/// near-duplicate preprints/versions whose title/abstract shingle Jaccard meets `thresh`.
#[must_use]
pub fn is_same_or_duplicate_paper(a: &DocReuseEntry, b: &DocReuseEntry, thresh: f32) -> bool {
    if a.doc_id == b.doc_id {
        return true;
    }
    if a.content_blake3 != [0u8; 32] && a.content_blake3 == b.content_blake3 {
        return true;
    }
    if a.title_shingles.len() >= PREPRINT_MIN_SHINGLES
        && b.title_shingles.len() >= PREPRINT_MIN_SHINGLES
        && sorted_shingle_jaccard(&a.title_shingles, &b.title_shingles) >= thresh
    {
        return true;
    }
    false
}

/// Counts distinct document positions (`pos`) in a sorted-by-pos posting list `(pos, item_idx)`.
fn count_distinct_docs_sorted(postings: &[(usize, usize)]) -> usize {
    let mut count = 0usize;
    let mut prev: Option<usize> = None;
    for &(pos, _) in postings {
        if prev != Some(pos) {
            count += 1;
            prev = Some(pos);
        }
    }
    count
}

#[inline]
fn hash_sub_key(bytes: &[u8]) -> u64 {
    xxh3_64(bytes)
}

#[inline]
fn derive_corpus_ransac_seed(cluster_id: u128, fig_a: u32, fig_b: u32, is_plot: bool) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(b"ns:corpus:ransac:v1:");
    h.update(&cluster_id.to_le_bytes());
    h.update(&fig_a.to_le_bytes());
    h.update(&fig_b.to_le_bytes());
    h.update(&[u8::from(is_plot)]);
    let out = h.finalize();
    let mut lo = [0u8; 8];
    lo.copy_from_slice(&out.as_bytes()[..8]);
    u64::from_le_bytes(lo)
}

// ============================================================================
// Matcher 1: Cross-Paper Vector Curve Reuse (603)
// ============================================================================

fn compute_flipped_curve_band_hashes(sig: &VectorCurveSignature) -> ([u64; 4], [u64; 4]) {
    const WINDOW_STARTS: [usize; 4] = [0, 15, 30, 48];
    let mut h_flip = [0u64; 4];
    let mut v_flip = [0u64; 4];
    let n = sig.resampled.len();

    for (b, &start) in WINDOW_STARTS.iter().enumerate() {
        let mut buf_h = [0u8; 32];
        let mut buf_v = [0u8; 32];
        for i in 0..16 {
            let pt_h = sig.resampled[n - 1 - (start + i)];
            buf_h[2 * i] = ((1.0 - pt_h[0]).clamp(0.0, 1.0) * 15.0).round() as u8;
            buf_h[2 * i + 1] = (pt_h[1].clamp(0.0, 1.0) * 15.0).round() as u8;

            let pt_v = sig.resampled[start + i];
            buf_v[2 * i] = (pt_v[0].clamp(0.0, 1.0) * 15.0).round() as u8;
            buf_v[2 * i + 1] = ((1.0 - pt_v[1]).clamp(0.0, 1.0) * 15.0).round() as u8;
        }
        h_flip[b] = xxh3_64(&buf_h);
        v_flip[b] = xxh3_64(&buf_v);
    }
    (h_flip, v_flip)
}

fn run_cross_curve_matcher(
    ordered: &[&DocReuseEntry],
    cfg: &CorpusReuseConfig,
    seen_ids: &mut HashSet<FindingId>,
    findings: &mut Vec<FindingRecord>,
    pair_doc_ids: &mut Vec<(FindingId, DocId, DocId)>,
) -> u32 {
    let mut buckets: HashMap<(u8, u64), Vec<(usize, usize)>> = HashMap::new();
    for (pos, entry) in ordered.iter().enumerate() {
        for (sig_idx, sig) in entry.curve_signatures.iter().enumerate() {
            let (h_flip, v_flip) = compute_flipped_curve_band_hashes(sig);
            for b in 0..4usize {
                for bh in [sig.band_hashes[b], h_flip[b], v_flip[b]] {
                    buckets.entry((b as u8, bh)).or_default().push((pos, sig_idx));
                }
            }
        }
    }

    let mut keys: Vec<(u8, u64)> = buckets.keys().copied().collect();
    keys.sort_unstable();

    let mut cand_seen: HashSet<(usize, usize, usize, usize)> = HashSet::new();
    let mut cands: Vec<(usize, usize, usize, usize)> = Vec::new();

    'outer: for key in keys {
        let Some(postings) = buckets.get_mut(&key) else {
            continue;
        };
        postings.sort_unstable();
        postings.dedup();
        if count_distinct_docs_sorted(postings) > cfg.max_bucket_docs {
            continue;
        }
        for i in 0..postings.len() {
            let (pa, sa) = postings[i];
            for &(pb, sb) in &postings[(i + 1)..] {
                if pa == pb {
                    continue;
                }
                if is_same_or_duplicate_paper(
                    ordered[pa],
                    ordered[pb],
                    cfg.preprint_jaccard_threshold,
                ) {
                    continue;
                }
                if cand_seen.insert((pa, sa, pb, sb)) {
                    cands.push((pa, sa, pb, sb));
                    if cands.len() >= cfg.max_pairs_per_matcher {
                        break 'outer;
                    }
                }
            }
        }
    }

    let mut matches = 0u32;
    for (pa, sa, pb, sb) in cands {
        let ea = ordered[pa];
        let eb = ordered[pb];
        let sig_a = &ea.curve_signatures[sa];
        let sig_b = &eb.curve_signatures[sb];
        let Some(m) = match_curve_pair(sig_a, sig_b) else {
            continue;
        };

        let cluster_id = derive_cluster_id(ea.doc_id, eb.doc_id);
        let doc_a_lo = ea.doc_id.0 as u64;
        let doc_b_lo = eb.doc_id.0 as u64;
        let r2_q16 = (m.r2.clamp(0.0, 1.0) * 65_535.0).round() as u16;

        // Binary witness: b"CCRV" + doc_a_lo(u64) + doc_b_lo(u64) + page_a(u32) + page_b(u32)
        //               + flip_mode(u8) + r2_q16(u16)
        let mut witness = Vec::with_capacity(31);
        witness.extend_from_slice(b"CCRV");
        witness.extend_from_slice(&doc_a_lo.to_le_bytes());
        witness.extend_from_slice(&doc_b_lo.to_le_bytes());
        witness.extend_from_slice(&sig_a.page_idx.to_le_bytes());
        witness.extend_from_slice(&sig_b.page_idx.to_le_bytes());
        witness.push(m.flip_mode);
        witness.extend_from_slice(&r2_q16.to_le_bytes());

        let mut sk_buf = [0u8; 41];
        sk_buf[0..4].copy_from_slice(&sig_a.page_idx.to_le_bytes());
        sk_buf[4..8].copy_from_slice(&sig_b.page_idx.to_le_bytes());
        sk_buf[8..24].copy_from_slice(&sig_a.shape_digest[..16]);
        sk_buf[24..40].copy_from_slice(&sig_b.shape_digest[..16]);
        sk_buf[40] = m.flip_mode;
        let sub_key = hash_sub_key(&sk_buf);

        let finding_id = FindingId::derive(
            ScopeKind::Collection,
            cluster_id,
            DETECTOR_VECTOR_CURVE_REUSE,
            AnchorKind::Figure,
            u64::from(sig_a.page_idx),
            sub_key,
        );
        if !seen_ids.insert(finding_id) {
            continue;
        }

        if let Ok(rec) = FindingRecord::new(
            finding_id,
            cfg.run_id,
            ScopeKind::Collection,
            cluster_id,
            DETECTOR_VECTOR_CURVE_REUSE,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            3,
            r2_q16,
            sig_a.page_idx,
            sig_a.curve_bbox,
            SourceChannel::RawStreamBuf,
            0,
            0,
            witness,
        ) {
            findings.push(rec);
            pair_doc_ids.push((finding_id, ea.doc_id, eb.doc_id));
            matches = matches.saturating_add(1);
        }
    }

    matches
}

// ============================================================================
// Matcher 2: Cross-Paper Vector Scatter Reuse (604)
// ============================================================================

fn quantile_sorted_f64(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let pos = p.clamp(0.0, 1.0) * ((sorted.len() - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = (lo + 1).min(sorted.len() - 1);
    let frac = pos - (lo as f64);
    sorted[lo] * (1.0 - frac) + sorted[hi] * frac
}

/// Computes 4 LSH keys for a [`VectorScatterSignature`]:
/// - 2 overlapping 4-quantile keys (`q[1],q[4],q[7],q[10]` and `q[3],q[6],q[11],q[14]`) quantized
///   for exact / affinely rescaled clouds;
/// - 2 shifted-grid IQR/median-normalized shape keys invariant under extreme outlier deletion
///   (`1..4` deleted outliers that shift min-max bounds).
fn scatter_lsh_keys(sig: &VectorScatterSignature) -> [(u8, u64); 4] {
    let q = &sig.quantile_fp;
    let k0 = (u64::from(q[1] >> 12) << 12)
        | (u64::from(q[4] >> 12) << 8)
        | (u64::from(q[7] >> 12) << 4)
        | u64::from(q[10] >> 12);
    let k1 = (u64::from(q[3] >> 12) << 12)
        | (u64::from(q[6] >> 12) << 8)
        | (u64::from(q[11] >> 12) << 4)
        | u64::from(q[14] >> 12);

    let mut xs: Vec<f64> = sig.points.iter().map(|p| f64::from(p[0])).collect();
    let mut ys: Vec<f64> = sig.points.iter().map(|p| f64::from(p[1])).collect();
    xs.sort_by(f64::total_cmp);
    ys.sort_by(f64::total_cmp);

    let med_x = quantile_sorted_f64(&xs, 0.5);
    let q25_x = quantile_sorted_f64(&xs, 0.25);
    let q75_x = quantile_sorted_f64(&xs, 0.75);
    let iqr_x = (q75_x - q25_x).max(1e-3);

    let med_y = quantile_sorted_f64(&ys, 0.5);
    let q25_y = quantile_sorted_f64(&ys, 0.25);
    let q75_y = quantile_sorted_f64(&ys, 0.75);
    let iqr_y = (q75_y - q25_y).max(1e-3);

    // Bowley skewness in [-1, 1] -> [0, 1] (invariant to affine scaling and robust to outlier drops).
    let skew_x = (((q75_x + q25_x - 2.0 * med_x) / iqr_x).clamp(-1.0, 1.0) + 1.0) * 0.5;
    let skew_y = (((q75_y + q25_y - 2.0 * med_y) / iqr_y).clamp(-1.0, 1.0) + 1.0) * 0.5;

    // Median-quadrant concordance fraction in [0, 1].
    let mut concordant = 0usize;
    for p in &sig.points {
        if (f64::from(p[0]) >= med_x) == (f64::from(p[1]) >= med_y) {
            concordant += 1;
        }
    }
    let conc = if sig.points.is_empty() {
        0.5
    } else {
        (concordant as f64) / (sig.points.len() as f64)
    };

    let b_conc0 = (conc * 4.0).floor().clamp(0.0, 4.0) as u64;
    let b_sx0 = (skew_x * 4.0).floor().clamp(0.0, 4.0) as u64;
    let b_sy0 = (skew_y * 4.0).floor().clamp(0.0, 4.0) as u64;
    let k2 = (b_conc0 << 8) | (b_sx0 << 4) | b_sy0;

    let b_conc1 = (conc * 4.0 + 0.5).floor().clamp(0.0, 4.0) as u64;
    let b_sx1 = (skew_x * 4.0 + 0.5).floor().clamp(0.0, 4.0) as u64;
    let b_sy1 = (skew_y * 4.0 + 0.5).floor().clamp(0.0, 4.0) as u64;
    let k3 = (b_conc1 << 8) | (b_sx1 << 4) | b_sy1;

    [(0, k0), (1, k1), (2, k2), (3, k3)]
}

fn run_cross_scatter_matcher(
    ordered: &[&DocReuseEntry],
    cfg: &CorpusReuseConfig,
    seen_ids: &mut HashSet<FindingId>,
    findings: &mut Vec<FindingRecord>,
    pair_doc_ids: &mut Vec<(FindingId, DocId, DocId)>,
) -> u32 {
    let mut buckets: HashMap<(u8, u64), Vec<(usize, usize)>> = HashMap::new();
    for (pos, entry) in ordered.iter().enumerate() {
        for (sig_idx, sig) in entry.scatter_signatures.iter().enumerate() {
            for key in scatter_lsh_keys(sig) {
                buckets.entry(key).or_default().push((pos, sig_idx));
            }
        }
    }

    let mut keys: Vec<(u8, u64)> = buckets.keys().copied().collect();
    keys.sort_unstable();

    let mut cand_seen: HashSet<(usize, usize, usize, usize)> = HashSet::new();
    let mut cands: Vec<(usize, usize, usize, usize)> = Vec::new();

    'outer: for key in keys {
        let Some(postings) = buckets.get_mut(&key) else {
            continue;
        };
        postings.sort_unstable();
        postings.dedup();
        if count_distinct_docs_sorted(postings) > cfg.max_bucket_docs {
            continue;
        }
        for i in 0..postings.len() {
            let (pa, sa) = postings[i];
            for &(pb, sb) in &postings[(i + 1)..] {
                if pa == pb {
                    continue;
                }
                if is_same_or_duplicate_paper(
                    ordered[pa],
                    ordered[pb],
                    cfg.preprint_jaccard_threshold,
                ) {
                    continue;
                }
                if cand_seen.insert((pa, sa, pb, sb)) {
                    cands.push((pa, sa, pb, sb));
                    if cands.len() >= cfg.max_pairs_per_matcher {
                        break 'outer;
                    }
                }
            }
        }
    }

    let mut matches = 0u32;
    for (pa, sa, pb, sb) in cands {
        let ea = ordered[pa];
        let eb = ordered[pb];
        let sig_a = &ea.scatter_signatures[sa];
        let sig_b = &eb.scatter_signatures[sb];
        let Some(m) = match_scatter_pair(sig_a, sig_b) else {
            continue;
        };

        let cluster_id = derive_cluster_id(ea.doc_id, eb.doc_id);
        let doc_a_lo = ea.doc_id.0 as u64;
        let doc_b_lo = eb.doc_id.0 as u64;
        let matched_u32 = u32::from(m.matched_pts);
        let rmse_q16 = (m.bidir_rmse.clamp(0.0, 1.0) * 65_535.0).round() as u16;
        let conf_q16 = (m.inlier_fraction.clamp(0.0, 1.0) * 65_535.0).round() as u16;

        // Binary witness: b"CSCT" + doc_a_lo(u64) + doc_b_lo(u64) + page_a(u32) + page_b(u32)
        //               + matched(u32) + rmse_q16(u16)
        let mut witness = Vec::with_capacity(34);
        witness.extend_from_slice(b"CSCT");
        witness.extend_from_slice(&doc_a_lo.to_le_bytes());
        witness.extend_from_slice(&doc_b_lo.to_le_bytes());
        witness.extend_from_slice(&sig_a.page_idx.to_le_bytes());
        witness.extend_from_slice(&sig_b.page_idx.to_le_bytes());
        witness.extend_from_slice(&matched_u32.to_le_bytes());
        witness.extend_from_slice(&rmse_q16.to_le_bytes());

        let mut sk_buf = [0u8; 40];
        sk_buf[0..4].copy_from_slice(&sig_a.page_idx.to_le_bytes());
        sk_buf[4..8].copy_from_slice(&sig_b.page_idx.to_le_bytes());
        for (i, &qv) in sig_a.quantile_fp.iter().take(8).enumerate() {
            sk_buf[8 + 2 * i..10 + 2 * i].copy_from_slice(&qv.to_le_bytes());
        }
        for (i, &qv) in sig_b.quantile_fp.iter().take(8).enumerate() {
            sk_buf[24 + 2 * i..26 + 2 * i].copy_from_slice(&qv.to_le_bytes());
        }
        let sub_key = hash_sub_key(&sk_buf);

        let finding_id = FindingId::derive(
            ScopeKind::Collection,
            cluster_id,
            DETECTOR_VECTOR_SCATTER_REUSE,
            AnchorKind::Figure,
            u64::from(sig_a.page_idx),
            sub_key,
        );
        if !seen_ids.insert(finding_id) {
            continue;
        }

        if let Ok(rec) = FindingRecord::new(
            finding_id,
            cfg.run_id,
            ScopeKind::Collection,
            cluster_id,
            DETECTOR_VECTOR_SCATTER_REUSE,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            3,
            conf_q16,
            sig_a.page_idx,
            sig_a.cloud_bbox,
            SourceChannel::RawStreamBuf,
            0,
            0,
            witness,
        ) {
            findings.push(rec);
            pair_doc_ids.push((finding_id, ea.doc_id, eb.doc_id));
            matches = matches.saturating_add(1);
        }
    }

    matches
}

// ============================================================================
// Matcher 3: Cross-Paper Raster Panel / Exact Image Duplication (700)
// ============================================================================

struct FindingSink {
    seen_ids: HashSet<FindingId>,
    findings: Vec<FindingRecord>,
    pair_doc_ids: Vec<(FindingId, DocId, DocId)>,
}

impl FindingSink {
    fn new() -> Self {
        Self {
            seen_ids: HashSet::new(),
            findings: Vec::new(),
            pair_doc_ids: Vec::new(),
        }
    }

    fn try_push(&mut self, rec: FindingRecord, doc_a: DocId, doc_b: DocId) -> bool {
        if !self.seen_ids.insert(rec.finding_id) {
            return false;
        }
        self.pair_doc_ids.push((rec.finding_id, doc_a, doc_b));
        self.findings.push(rec);
        true
    }
}

fn emit_cross_panel_finding(
    ea: &DocReuseEntry,
    eb: &DocReuseEntry,
    sig_a: &RasterPanelSignature,
    sig_b: &RasterPanelSignature,
    match_metrics: (u8, f32, f32),
    cfg: &CorpusReuseConfig,
    sink: &mut FindingSink,
) -> bool {
    let (transform_code, raw_ncc, hp_ncc) = match_metrics;
    let cluster_id = derive_cluster_id(ea.doc_id, eb.doc_id);
    let doc_a_lo = ea.doc_id.0 as u64;
    let doc_b_lo = eb.doc_id.0 as u64;
    let ncc_q16 = (raw_ncc.clamp(0.0, 1.0) * 65_535.0).round() as u16;
    let hp_ncc_q16 = (hp_ncc.clamp(0.0, 1.0) * 65_535.0).round() as u16;

    // Binary witness: b"CPAN" + doc_a_lo(u64) + doc_b_lo(u64) + page_a(u32) + page_b(u32)
    //               + transform_code(u8) + ncc_q16(u16) + hp_ncc_q16(u16)
    let mut witness = Vec::with_capacity(33);
    witness.extend_from_slice(b"CPAN");
    witness.extend_from_slice(&doc_a_lo.to_le_bytes());
    witness.extend_from_slice(&doc_b_lo.to_le_bytes());
    witness.extend_from_slice(&sig_a.page_idx.to_le_bytes());
    witness.extend_from_slice(&sig_b.page_idx.to_le_bytes());
    witness.push(transform_code);
    witness.extend_from_slice(&ncc_q16.to_le_bytes());
    witness.extend_from_slice(&hp_ncc_q16.to_le_bytes());

    let mut sk_buf = [0u8; 40];
    sk_buf[0..4].copy_from_slice(&sig_a.fig_id.to_le_bytes());
    sk_buf[4..8].copy_from_slice(&sig_b.fig_id.to_le_bytes());
    for (i, &v) in sig_a.panel_rect_px.iter().enumerate() {
        sk_buf[8 + 4 * i..12 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    for (i, &v) in sig_b.panel_rect_px.iter().enumerate() {
        sk_buf[24 + 4 * i..28 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    let sub_key = hash_sub_key(&sk_buf);

    let finding_id = FindingId::derive(
        ScopeKind::Collection,
        cluster_id,
        DETECTOR_RASTER_PANEL_DUPLICATION,
        AnchorKind::Panel,
        u64::from(sig_a.fig_id),
        sub_key,
    );

    if let Ok(rec) = FindingRecord::new(
        finding_id,
        cfg.run_id,
        ScopeKind::Collection,
        cluster_id,
        DETECTOR_RASTER_PANEL_DUPLICATION,
        EpistemicClass::AdvisoryReview,
        VerdictKind::Inconsistent,
        UndecidableReason::None,
        3,
        hp_ncc_q16,
        sig_a.page_idx,
        sig_a.bbox,
        SourceChannel::RawStreamBuf,
        0,
        0,
        witness,
    ) {
        return sink.try_push(rec, ea.doc_id, eb.doc_id);
    }
    false
}

fn run_cross_panel_matcher(
    ordered: &[&DocReuseEntry],
    cfg: &CorpusReuseConfig,
    sink: &mut FindingSink,
) -> (u32, HashSet<(usize, u32, usize, u32)>) {
    // Track exact XObject hashes first to drop ubiquitous publisher logos / CC badges (> 12 docs)
    // from BOTH exact matching AND pHash LSH.
    let mut xobj_buckets: HashMap<[u8; 32], Vec<(usize, usize)>> = HashMap::new();
    for (pos, entry) in ordered.iter().enumerate() {
        for (sig_idx, sig) in entry.panel_signatures.iter().enumerate() {
            if sig.xobj_blake3 != [0u8; 32] {
                xobj_buckets
                    .entry(sig.xobj_blake3)
                    .or_default()
                    .push((pos, sig_idx));
            }
        }
    }

    let mut xobj_keys: Vec<[u8; 32]> = xobj_buckets.keys().copied().collect();
    xobj_keys.sort_unstable();

    let mut ubiquitous_xobjs: HashSet<[u8; 32]> = HashSet::new();
    let mut matched_whole_figs: HashSet<(usize, u32, usize, u32)> = HashSet::new();
    let mut exact_seen_figs: HashSet<(usize, u32, usize, u32)> = HashSet::new();
    let mut matches = 0u32;
    let mut pairs_checked = 0usize;

    // 1. Exact `xobj_blake3` index (skip > 12 distinct docs).
    for xkey in xobj_keys {
        let Some(postings) = xobj_buckets.get_mut(&xkey) else {
            continue;
        };
        postings.sort_unstable();
        if count_distinct_docs_sorted(postings) > EXACT_XOBJ_MAX_DOCS {
            ubiquitous_xobjs.insert(xkey);
            continue;
        }
        // Keep one representative panel per (doc_pos, fig_id) for exact whole-XObject hits.
        let mut fig_reps: Vec<(usize, u32, usize)> = Vec::new();
        for &(pos, sig_idx) in postings.iter() {
            let sig = &ordered[pos].panel_signatures[sig_idx];
            if !sig.is_photo_like {
                continue;
            }
            if !fig_reps
                .iter()
                .any(|&(p, f, _)| p == pos && f == sig.fig_id)
            {
                fig_reps.push((pos, sig.fig_id, sig_idx));
            }
        }
        for i in 0..fig_reps.len() {
            let (pa, fa, sa) = fig_reps[i];
            for &(pb, fb, sb) in &fig_reps[(i + 1)..] {
                if pa == pb || pairs_checked >= cfg.max_pairs_per_matcher {
                    continue;
                }
                if is_same_or_duplicate_paper(
                    ordered[pa],
                    ordered[pb],
                    cfg.preprint_jaccard_threshold,
                ) {
                    continue;
                }
                if !exact_seen_figs.insert((pa, fa, pb, fb)) {
                    continue;
                }
                pairs_checked += 1;
                let sig_a = &ordered[pa].panel_signatures[sa];
                let sig_b = &ordered[pb].panel_signatures[sb];
                let (tcode, raw_ncc, hp_ncc) = match match_panel_pair(sig_a, sig_b) {
                    Some(m) => (m.transform_code, m.raw_ncc, m.hp_ncc),
                    None => (0u8, 1.0f32, 1.0f32),
                };
                if emit_cross_panel_finding(
                    ordered[pa],
                    ordered[pb],
                    sig_a,
                    sig_b,
                    (tcode, raw_ncc, hp_ncc),
                    cfg,
                    sink,
                ) {
                    matches = matches.saturating_add(1);
                    matched_whole_figs.insert((pa, fa, pb, fb));
                }
            }
        }
    }

    // 2. Multi-band 64-bit `phash_views` LSH: split each of the 4 views (and their contrast-
    //    inverted polarity complement `(!h) & !1u64`, since inverting luminance flips all 63 AC
    //    DCT bits) into 4×16-bit bands `(band_idx << 16) | chunk`.
    let mut phash_buckets: HashMap<u32, Vec<(usize, usize)>> = HashMap::new();
    for (pos, entry) in ordered.iter().enumerate() {
        for (sig_idx, sig) in entry.panel_signatures.iter().enumerate() {
            if !sig.is_photo_like {
                continue;
            }
            if sig.xobj_blake3 != [0u8; 32] && ubiquitous_xobjs.contains(&sig.xobj_blake3) {
                continue;
            }
            for &h in &sig.phash_views {
                let h_inv = (!h) & !1u64;
                for view_h in [h, h_inv] {
                    for band in 0u32..4u32 {
                        let chunk = ((view_h >> (band * 16)) & 0xffff) as u32;
                        let key = (band << 16) | chunk;
                        phash_buckets.entry(key).or_default().push((pos, sig_idx));
                    }
                }
            }
        }
    }

    let mut pkeys: Vec<u32> = phash_buckets.keys().copied().collect();
    pkeys.sort_unstable();

    let mut cand_seen: HashSet<(usize, usize, usize, usize)> = HashSet::new();
    let mut cands: Vec<(usize, usize, usize, usize)> = Vec::new();

    'outer: for key in pkeys {
        let Some(postings) = phash_buckets.get_mut(&key) else {
            continue;
        };
        postings.sort_unstable();
        postings.dedup();
        if count_distinct_docs_sorted(postings) > cfg.max_bucket_docs {
            continue;
        }
        for i in 0..postings.len() {
            let (pa, sa) = postings[i];
            for &(pb, sb) in &postings[(i + 1)..] {
                if pa == pb {
                    continue;
                }
                if is_same_or_duplicate_paper(
                    ordered[pa],
                    ordered[pb],
                    cfg.preprint_jaccard_threshold,
                ) {
                    continue;
                }
                let fa = ordered[pa].panel_signatures[sa].fig_id;
                let fb = ordered[pb].panel_signatures[sb].fig_id;
                if exact_seen_figs.contains(&(pa, fa, pb, fb)) {
                    continue;
                }
                if cand_seen.insert((pa, sa, pb, sb)) {
                    cands.push((pa, sa, pb, sb));
                    if cands.len() + pairs_checked >= cfg.max_pairs_per_matcher {
                        break 'outer;
                    }
                }
            }
        }
    }

    for (pa, sa, pb, sb) in cands {
        let ea = ordered[pa];
        let eb = ordered[pb];
        let sig_a = &ea.panel_signatures[sa];
        let sig_b = &eb.panel_signatures[sb];
        let Some(m) = match_panel_pair(sig_a, sig_b) else {
            continue;
        };
        if emit_cross_panel_finding(
            ea,
            eb,
            sig_a,
            sig_b,
            (m.transform_code, m.raw_ncc, m.hp_ncc),
            cfg,
            sink,
        ) {
            matches = matches.saturating_add(1);
            matched_whole_figs.insert((pa, sig_a.fig_id, pb, sig_b.fig_id));
        }
    }

    (matches, matched_whole_figs)
}

// ============================================================================
// Matcher 4: Cross-Paper Raster Partial-Crop / Keypoint Reuse (705)
// ============================================================================

/// Computes 2 coarse visual-word codes for a 64-dim RootSIFT descriptor:
/// 1. Sorted top-3 dominant bin indices packed into `u32` (namespace tag `0`);
/// 2. 16-bit zero-mean Walsh-Hadamard sign-projection hash (namespace tag `1`).
fn keypoint_visual_words(desc: &[f32; 64]) -> [u32; 2] {
    let mut top_idx = [0usize; 3];
    let mut top_val = [-1.0_f32; 3];
    for (i, &v) in desc.iter().enumerate() {
        if v > top_val[0] {
            top_val[2] = top_val[1];
            top_idx[2] = top_idx[1];
            top_val[1] = top_val[0];
            top_idx[1] = top_idx[0];
            top_val[0] = v;
            top_idx[0] = i;
        } else if v > top_val[1] {
            top_val[2] = top_val[1];
            top_idx[2] = top_idx[1];
            top_val[1] = v;
            top_idx[1] = i;
        } else if v > top_val[2] {
            top_val[2] = v;
            top_idx[2] = i;
        }
    }
    top_idx.sort_unstable();
    let w0 = ((top_idx[0] as u32 & 0x3f) << 12)
        | ((top_idx[1] as u32 & 0x3f) << 6)
        | (top_idx[2] as u32 & 0x3f);

    let mut sign_bits = 0u32;
    for (bit, &row) in WALSH_ROWS_64.iter().enumerate() {
        let mut dot = 0.0_f32;
        for (j, &v) in desc.iter().enumerate() {
            if (row & j).count_ones() & 1 == 0 {
                dot += v;
            } else {
                dot -= v;
            }
        }
        if dot >= 0.0 {
            sign_bits |= 1u32 << bit;
        }
    }
    let w1 = (1u32 << 24) | sign_bits;
    [w0, w1]
}

fn build_channel_background_pool<'a>(
    ordered: &'a [&DocReuseEntry],
    is_plot_channel: bool,
) -> Vec<(usize, &'a [f32; 64])> {
    let mut pool: Vec<(usize, &'a [f32; 64])> = Vec::new();
    let mut round = 0usize;
    while pool.len() < KEYPOINT_BG_POOL_CAP {
        let mut added_any = false;
        for (pos, entry) in ordered.iter().enumerate() {
            let mut skipped = 0usize;
            let mut added_for_entry = false;
            for bank in &entry.keypoint_banks {
                if bank.is_plot_channel != is_plot_channel {
                    continue;
                }
                for kp in &bank.keypoints {
                    if kp.view_mask != 0 {
                        continue;
                    }
                    if skipped == round {
                        pool.push((pos, &kp.desc));
                        added_any = true;
                        added_for_entry = true;
                        break;
                    }
                    skipped += 1;
                }
                if added_for_entry {
                    break;
                }
            }
            if pool.len() >= KEYPOINT_BG_POOL_CAP {
                break;
            }
        }
        if !added_any {
            break;
        }
        round += 1;
    }
    pool
}

fn compute_background_kth_nn_sq(
    bank_a: &RasterKeypointBank,
    pos_a: usize,
    pos_b: usize,
    bg_pool: &[(usize, &[f32; 64])],
) -> Option<Vec<f32>> {
    let avail = bg_pool
        .iter()
        .filter(|&&(p, _)| p != pos_a && p != pos_b)
        .count();
    if avail < KEYPOINT_BG_CROWD_K {
        return None;
    }

    let mut out = Vec::new();
    let mut dists = Vec::with_capacity(avail);
    for kp in &bank_a.keypoints {
        if kp.view_mask != 0 {
            continue;
        }
        dists.clear();
        for &(p, bg_desc) in bg_pool {
            if p == pos_a || p == pos_b {
                continue;
            }
            dists.push(desc_dist_sq(&kp.desc, bg_desc));
        }
        let kth_idx = KEYPOINT_BG_CROWD_K - 1;
        let (_, kth, _) = dists.select_nth_unstable_by(kth_idx, f32::total_cmp);
        out.push(*kth);
    }
    Some(out)
}

fn run_cross_partial_channel(
    ordered: &[&DocReuseEntry],
    is_plot_channel: bool,
    matched_whole_figs: &HashSet<(usize, u32, usize, u32)>,
    cfg: &CorpusReuseConfig,
    seen_ids: &mut HashSet<FindingId>,
    findings: &mut Vec<FindingRecord>,
    pair_doc_ids: &mut Vec<(FindingId, DocId, DocId)>,
) -> u32 {
    let mut inv_index: HashMap<u32, Vec<(usize, usize)>> = HashMap::new();
    for (pos, entry) in ordered.iter().enumerate() {
        for (bank_idx, bank) in entry.keypoint_banks.iter().enumerate() {
            if bank.is_plot_channel != is_plot_channel || bank.keypoints.is_empty() {
                continue;
            }
            let mut bank_words: HashSet<u32> = HashSet::with_capacity(bank.keypoints.len() * 2);
            for kp in &bank.keypoints {
                for w in keypoint_visual_words(&kp.desc) {
                    if bank_words.insert(w) {
                        inv_index.entry(w).or_default().push((pos, bank_idx));
                    }
                }
            }
        }
    }

    let mut words: Vec<u32> = inv_index.keys().copied().collect();
    words.sort_unstable();

    let mut pair_votes: HashMap<(usize, usize, usize, usize), u16> = HashMap::new();
    for w in words {
        let Some(postings) = inv_index.get_mut(&w) else {
            continue;
        };
        postings.sort_unstable();
        if count_distinct_docs_sorted(postings) > KEYPOINT_VISUAL_WORD_MAX_DOCS {
            continue;
        }
        for i in 0..postings.len() {
            let (pa, ba) = postings[i];
            for &(pb, bb) in &postings[(i + 1)..] {
                if pa == pb {
                    continue;
                }
                let entry = pair_votes.entry((pa, ba, pb, bb)).or_insert(0);
                *entry = entry.saturating_add(1);
            }
        }
    }

    let mut cands: Vec<(u16, usize, usize, usize, usize)> = pair_votes
        .into_iter()
        .filter_map(|((pa, ba, pb, bb), votes)| {
            if votes < KEYPOINT_MIN_WORD_COLLISIONS {
                return None;
            }
            if is_same_or_duplicate_paper(ordered[pa], ordered[pb], cfg.preprint_jaccard_threshold)
            {
                return None;
            }
            let fa = ordered[pa].keypoint_banks[ba].fig_id;
            let fb = ordered[pb].keypoint_banks[bb].fig_id;
            if matched_whole_figs.contains(&(pa, fa, pb, fb)) {
                return None;
            }
            Some((votes, pa, ba, pb, bb))
        })
        .collect();

    // Strongest visual-word overlap first, deterministic tie-break on indices.
    cands.sort_unstable_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.4.cmp(&b.4))
    });
    cands.truncate(cfg.max_pairs_per_matcher);

    let bg_pool = build_channel_background_pool(ordered, is_plot_channel);
    let mut matches = 0u32;

    for (_, pa, ba, pb, bb) in cands {
        let ea = ordered[pa];
        let eb = ordered[pb];
        let bank_a = &ea.keypoint_banks[ba];
        let bank_b = &eb.keypoint_banks[bb];
        let cluster_id = derive_cluster_id(ea.doc_id, eb.doc_id);
        let seed = derive_corpus_ransac_seed(cluster_id, bank_a.fig_id, bank_b.fig_id, is_plot_channel);
        let rcfg = if is_plot_channel {
            RansacConfig::for_plot(seed, KEYPOINT_PLOT_MIN_INLIERS)
        } else {
            RansacConfig::for_photo(seed, KEYPOINT_PHOTO_MIN_INLIERS, KEYPOINT_PHOTO_MIN_SPREAD_PX)
        };
        let ratio = if is_plot_channel {
            KEYPOINT_PLOT_RATIO
        } else {
            KEYPOINT_PHOTO_RATIO
        };

        let bg_sq = compute_background_kth_nn_sq(bank_a, pa, pb, &bg_pool);
        let rels = match_keypoint_banks_crowd_ratio(bank_a, bank_b, ratio, &rcfg, bg_sq.as_deref());
        let Some(best_rel) = rels.into_iter().max_by_key(|r| r.inliers) else {
            continue;
        };

        let doc_a_lo = ea.doc_id.0 as u64;
        let doc_b_lo = eb.doc_id.0 as u64;
        let inliers_u32 = best_rel.inliers.min(u32::MAX as usize) as u32;
        let scale_q16 = (best_rel.scale * 10_000.0).round().clamp(0.0, 65_535.0) as u16;
        let conf_q16 = (((best_rel.inliers as f32) / 32.0).clamp(0.0, 1.0) * 65_535.0).round() as u16;

        // Binary witness: b"CKPT" + doc_a_lo(u64) + doc_b_lo(u64) + page_a(u32) + page_b(u32)
        //               + is_plot(u8) + view_mode(u8) + inliers(u32) + scale_q16(u16)
        let mut witness = Vec::with_capacity(36);
        witness.extend_from_slice(b"CKPT");
        witness.extend_from_slice(&doc_a_lo.to_le_bytes());
        witness.extend_from_slice(&doc_b_lo.to_le_bytes());
        witness.extend_from_slice(&bank_a.page_idx.to_le_bytes());
        witness.extend_from_slice(&bank_b.page_idx.to_le_bytes());
        witness.push(u8::from(is_plot_channel));
        witness.push(best_rel.view_b);
        witness.extend_from_slice(&inliers_u32.to_le_bytes());
        witness.extend_from_slice(&scale_q16.to_le_bytes());

        let mut sk_buf = [0u8; 10];
        sk_buf[0..4].copy_from_slice(&bank_a.fig_id.to_le_bytes());
        sk_buf[4..8].copy_from_slice(&bank_b.fig_id.to_le_bytes());
        sk_buf[8] = u8::from(is_plot_channel);
        sk_buf[9] = best_rel.view_b;
        let sub_key = hash_sub_key(&sk_buf);

        let finding_id = FindingId::derive(
            ScopeKind::Collection,
            cluster_id,
            DETECTOR_RASTER_CROSS_PAPER_PARTIAL,
            AnchorKind::Figure,
            u64::from(bank_a.fig_id),
            sub_key,
        );
        if !seen_ids.insert(finding_id) {
            continue;
        }

        if let Ok(rec) = FindingRecord::new(
            finding_id,
            cfg.run_id,
            ScopeKind::Collection,
            cluster_id,
            DETECTOR_RASTER_CROSS_PAPER_PARTIAL,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            3,
            conf_q16,
            bank_a.page_idx,
            bank_a.bbox,
            SourceChannel::RawStreamBuf,
            0,
            0,
            witness,
        ) {
            findings.push(rec);
            pair_doc_ids.push((finding_id, ea.doc_id, eb.doc_id));
            matches = matches.saturating_add(1);
        }
    }

    matches
}

// ============================================================================
// Matcher 5: Cross-Paper Numeric Data-Table Column Reuse (706)
// ============================================================================

/// Fits OLS `ys = a * xs + b` with positive slope `a > 0`, returning `Some((r, max_norm_resid))`.
fn check_positive_affine_table_match(xs: &[f64], ys: &[f64]) -> Option<(f64, f64)> {
    let n = xs.len();
    if n != ys.len() || n < TABLE_MIN_VALUES {
        return None;
    }
    let inv_n = 1.0 / (n as f64);
    let mut mx = 0.0_f64;
    let mut my = 0.0_f64;
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for i in 0..n {
        mx += xs[i];
        my += ys[i];
        min_y = min_y.min(ys[i]);
        max_y = max_y.max(ys[i]);
    }
    mx *= inv_n;
    my *= inv_n;

    let mut sxx = 0.0_f64;
    let mut syy = 0.0_f64;
    let mut sxy = 0.0_f64;
    for i in 0..n {
        let dx = xs[i] - mx;
        let dy = ys[i] - my;
        sxx += dx * dx;
        syy += dy * dy;
        sxy += dx * dy;
    }
    let denom = (sxx * syy).sqrt();
    if !denom.is_finite() || denom <= 1e-12 || sxx <= 1e-12 {
        return None;
    }
    let r = (sxy / denom).clamp(-1.0, 1.0);
    let a = sxy / sxx;
    let b = my - a * mx;
    if !a.is_finite() || !b.is_finite() || a <= 0.0 {
        return None;
    }

    let span_y = (max_y - min_y).max(1e-12);
    let mut max_norm_resid = 0.0_f64;
    for i in 0..n {
        let resid = (ys[i] - (a * xs[i] + b)).abs() / span_y;
        if resid > max_norm_resid {
            max_norm_resid = resid;
        }
    }
    Some((r, max_norm_resid))
}

fn table_alt_shape_key(col: &TableColumnSignature) -> u64 {
    let mut min_v = f64::INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    for &v in &col.values {
        min_v = min_v.min(v);
        max_v = max_v.max(v);
    }
    compute_table_shape_key_with_offset(&col.values, min_v, max_v - min_v, 0.5)
}

fn run_cross_table_matcher(
    ordered: &[&DocReuseEntry],
    cfg: &CorpusReuseConfig,
    seen_ids: &mut HashSet<FindingId>,
    findings: &mut Vec<FindingRecord>,
    pair_doc_ids: &mut Vec<(FindingId, DocId, DocId)>,
) -> u32 {
    let mut exact_buckets: HashMap<[u8; 32], Vec<(usize, usize)>> = HashMap::new();
    let mut shape_buckets: HashMap<(u8, u64), Vec<(usize, usize)>> = HashMap::new();

    for (pos, entry) in ordered.iter().enumerate() {
        for (col_idx, col) in entry.table_columns.iter().enumerate() {
            if col.values.len() < TABLE_MIN_VALUES {
                continue;
            }
            exact_buckets
                .entry(col.exact_digest)
                .or_default()
                .push((pos, col_idx));
            shape_buckets
                .entry((0u8, col.shape_key))
                .or_default()
                .push((pos, col_idx));
            shape_buckets
                .entry((1u8, table_alt_shape_key(col)))
                .or_default()
                .push((pos, col_idx));
        }
    }

    let mut exact_keys: Vec<[u8; 32]> = exact_buckets.keys().copied().collect();
    exact_keys.sort_unstable();

    let mut ubiquitous_digests: HashSet<[u8; 32]> = HashSet::new();
    let mut cand_seen: HashSet<(usize, usize, usize, usize)> = HashSet::new();
    let mut cands: Vec<(usize, usize, usize, usize)> = Vec::new();

    'exact_loop: for ek in exact_keys {
        let Some(postings) = exact_buckets.get_mut(&ek) else {
            continue;
        };
        postings.sort_unstable();
        postings.dedup();
        if count_distinct_docs_sorted(postings) > cfg.max_table_bucket_docs {
            ubiquitous_digests.insert(ek);
            continue;
        }
        for i in 0..postings.len() {
            let (pa, ca) = postings[i];
            for &(pb, cb) in &postings[(i + 1)..] {
                if pa == pb {
                    continue;
                }
                if is_same_or_duplicate_paper(
                    ordered[pa],
                    ordered[pb],
                    cfg.preprint_jaccard_threshold,
                ) {
                    continue;
                }
                if cand_seen.insert((pa, ca, pb, cb)) {
                    cands.push((pa, ca, pb, cb));
                    if cands.len() >= cfg.max_pairs_per_matcher {
                        break 'exact_loop;
                    }
                }
            }
        }
    }

    let mut shape_keys: Vec<(u8, u64)> = shape_buckets.keys().copied().collect();
    shape_keys.sort_unstable();

    'shape_loop: for sk in shape_keys {
        if cands.len() >= cfg.max_pairs_per_matcher {
            break;
        }
        let Some(postings) = shape_buckets.get_mut(&sk) else {
            continue;
        };
        postings.sort_unstable();
        postings.dedup();
        if count_distinct_docs_sorted(postings) > cfg.max_table_bucket_docs {
            continue;
        }
        for i in 0..postings.len() {
            let (pa, ca) = postings[i];
            let dig_a = ordered[pa].table_columns[ca].exact_digest;
            if ubiquitous_digests.contains(&dig_a) {
                continue;
            }
            for &(pb, cb) in &postings[(i + 1)..] {
                if pa == pb {
                    continue;
                }
                let dig_b = ordered[pb].table_columns[cb].exact_digest;
                if ubiquitous_digests.contains(&dig_b) {
                    continue;
                }
                if is_same_or_duplicate_paper(
                    ordered[pa],
                    ordered[pb],
                    cfg.preprint_jaccard_threshold,
                ) {
                    continue;
                }
                if cand_seen.insert((pa, ca, pb, cb)) {
                    cands.push((pa, ca, pb, cb));
                    if cands.len() >= cfg.max_pairs_per_matcher {
                        break 'shape_loop;
                    }
                }
            }
        }
    }

    let mut matches = 0u32;
    for (pa, ca, pb, cb) in cands {
        let ea = ordered[pa];
        let eb = ordered[pb];
        let col_a = &ea.table_columns[ca];
        let col_b = &eb.table_columns[cb];
        if col_a.values.len() != col_b.values.len() || col_a.values.len() < TABLE_MIN_VALUES {
            continue;
        }

        let (mode, r_q16): (u8, u16) = if col_a.exact_digest == col_b.exact_digest {
            (0u8, 65_535u16)
        } else {
            let Some((r, max_norm_resid)) =
                check_positive_affine_table_match(&col_a.values, &col_b.values)
            else {
                continue;
            };
            if r < TABLE_AFFINE_MIN_PEARSON_R || max_norm_resid > TABLE_AFFINE_MAX_NORM_RESID {
                continue;
            }
            (1u8, (r.clamp(0.0, 1.0) * 65_535.0).round() as u16)
        };

        let cluster_id = derive_cluster_id(ea.doc_id, eb.doc_id);
        let doc_a_lo = ea.doc_id.0 as u64;
        let doc_b_lo = eb.doc_id.0 as u64;
        let len_u16 = col_a.values.len().min(u16::MAX as usize) as u16;

        // Binary witness: b"CTBL" + doc_a_lo(u64) + doc_b_lo(u64) + page_a(u32) + page_b(u32)
        //               + len(u16) + mode(u8) + r_q16(u16)
        let mut witness = Vec::with_capacity(33);
        witness.extend_from_slice(b"CTBL");
        witness.extend_from_slice(&doc_a_lo.to_le_bytes());
        witness.extend_from_slice(&doc_b_lo.to_le_bytes());
        witness.extend_from_slice(&col_a.page_idx.to_le_bytes());
        witness.extend_from_slice(&col_b.page_idx.to_le_bytes());
        witness.extend_from_slice(&len_u16.to_le_bytes());
        witness.push(mode);
        witness.extend_from_slice(&r_q16.to_le_bytes());

        let mut sk_buf = [0u8; 13];
        sk_buf[0..4].copy_from_slice(&col_a.table_id.to_le_bytes());
        sk_buf[4..6].copy_from_slice(&col_a.col_idx.to_le_bytes());
        sk_buf[6..10].copy_from_slice(&col_b.table_id.to_le_bytes());
        sk_buf[10..12].copy_from_slice(&col_b.col_idx.to_le_bytes());
        sk_buf[12] = mode;
        let sub_key = hash_sub_key(&sk_buf);

        let primary_anchor = (u64::from(col_a.table_id) << 16) | u64::from(col_a.col_idx);
        let finding_id = FindingId::derive(
            ScopeKind::Collection,
            cluster_id,
            DETECTOR_DATA_TABLE_REUSE,
            AnchorKind::Column,
            primary_anchor,
            sub_key,
        );
        if !seen_ids.insert(finding_id) {
            continue;
        }

        if let Ok(rec) = FindingRecord::new(
            finding_id,
            cfg.run_id,
            ScopeKind::Collection,
            cluster_id,
            DETECTOR_DATA_TABLE_REUSE,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            3,
            r_q16,
            col_a.page_idx,
            [0.0; 4],
            SourceChannel::RawStreamBuf,
            0,
            0,
            witness,
        ) {
            findings.push(rec);
            pair_doc_ids.push((finding_id, ea.doc_id, eb.doc_id));
            matches = matches.saturating_add(1);
        }
    }

    matches
}

// ============================================================================
// Top-Level Corpus-Wide Cross-Paper Reuse Entrypoint
// ============================================================================

/// Runs all 5 LSH-accelerated cross-paper reuse matchers across `entries` in deterministic order
/// independent of input/thread ordering.
#[must_use]
pub fn audit_corpus_reuse(
    entries: &[DocReuseEntry],
    cfg: &CorpusReuseConfig,
) -> CorpusReuseReport {
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by(|&a, &b| {
        entries[a]
            .doc_id
            .0
            .cmp(&entries[b].doc_id.0)
            .then_with(|| entries[a].content_blake3.cmp(&entries[b].content_blake3))
            .then_with(|| a.cmp(&b))
    });
    let ordered: Vec<&DocReuseEntry> = order.into_iter().map(|i| &entries[i]).collect();

    let mut sink = FindingSink::new();

    // 1. Cross-paper vector curve reuse (603)
    let cross_curve_matches = run_cross_curve_matcher(
        &ordered,
        cfg,
        &mut sink.seen_ids,
        &mut sink.findings,
        &mut sink.pair_doc_ids,
    );

    // 2. Cross-paper vector scatter reuse (604)
    let cross_scatter_matches = run_cross_scatter_matcher(
        &ordered,
        cfg,
        &mut sink.seen_ids,
        &mut sink.findings,
        &mut sink.pair_doc_ids,
    );

    // 3. Cross-paper raster panel / exact image duplication (700)
    let (cross_panel_matches, matched_whole_figs) =
        run_cross_panel_matcher(&ordered, cfg, &mut sink);

    // 4. Cross-paper raster partial-crop / keypoint reuse (705): photos & plots separately
    let cross_partial_photo = run_cross_partial_channel(
        &ordered,
        false,
        &matched_whole_figs,
        cfg,
        &mut sink.seen_ids,
        &mut sink.findings,
        &mut sink.pair_doc_ids,
    );
    let cross_partial_plot = run_cross_partial_channel(
        &ordered,
        true,
        &matched_whole_figs,
        cfg,
        &mut sink.seen_ids,
        &mut sink.findings,
        &mut sink.pair_doc_ids,
    );
    let cross_partial_matches = cross_partial_photo.saturating_add(cross_partial_plot);

    // 5. Cross-paper numeric data-table column reuse (706)
    let cross_table_matches = run_cross_table_matcher(
        &ordered,
        cfg,
        &mut sink.seen_ids,
        &mut sink.findings,
        &mut sink.pair_doc_ids,
    );

    let mut findings = sink.findings;
    let pair_doc_ids = sink.pair_doc_ids;

    // Enforce epistemic invariant and sort findings deterministically by (detector_id, scope_id, finding_id).
    for f in &mut findings {
        if f.epistemic_class.is_public_eligible() {
            f.epistemic_class = EpistemicClass::AdvisoryReview;
        }
    }
    findings.sort_by(|a, b| {
        a.detector_id
            .0
            .cmp(&b.detector_id.0)
            .then_with(|| a.scope_id.cmp(&b.scope_id))
            .then_with(|| a.finding_id.0.cmp(&b.finding_id.0))
    });

    // Align `pair_doc_ids` deterministically with the sorted `findings` order.
    let pair_map: HashMap<FindingId, (DocId, DocId)> = pair_doc_ids
        .into_iter()
        .map(|(fid, da, db)| (fid, (da, db)))
        .collect();
    let aligned_pairs: Vec<(FindingId, DocId, DocId)> = findings
        .iter()
        .filter_map(|f| pair_map.get(&f.finding_id).map(|&(da, db)| (f.finding_id, da, db)))
        .collect();

    CorpusReuseReport {
        docs_indexed: entries.len().min(u32::MAX as usize) as u32,
        cross_curve_matches,
        cross_scatter_matches,
        cross_panel_matches,
        cross_partial_matches,
        cross_table_matches,
        findings,
        pair_doc_ids: aligned_pairs,
    }
}
