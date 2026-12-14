//! Pillar 1 vector figure, plot, and chart forensics (`ns-audit::vector::reuse_and_charts`):
//!
//! - `DETECTOR_VECTOR_CURVE_REUSE` (603): canonicalized 64-point arc-length curve signatures
//!   with LSH band hashes, `blake3` shape digests, and normal / horizontal-mirror / vertical-flip
//!   affine least-squares matching (`match_curve_pair`).
//! - `DETECTOR_VECTOR_SCATTER_REUSE` (604): canonicalized scatter-cloud signatures with quantile
//!   fingerprints and robust median/IQR + iterative trimmed OLS affine subset matching
//!   (`match_scatter_pair`).
//! - `DETECTOR_VECTOR_ERRORBAR_ANOMALY` (605): constant-length fabricated error bars across
//!   varied groups and baseline-breaching error bars on zero-anchored non-negative axes.
//! - `DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH` (606): axis-calibrated vector bar-height vs numeric
//!   data-label mismatch (> 8% full-scale distortion) and > 103% bars on explicit 0..100% axes.
//!
//! All detectors emit strictly `EpistemicClass::AdvisoryReview` with compact little-endian
//! binary witnesses (zero JSON internal models, zero string primary keys).

use std::collections::{HashMap, HashSet};

use ns_core::ids::{AnchorKind, DocId, FindingId, RunId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::slab::{BaseSlab, VectorPrimitiveRec};
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};
use xxhash_rust::xxh3::xxh3_64;

use crate::vector::profiles::{
    PRIM_CUBIC, PRIM_LINE, PRIM_MARKER_XOBJ, PRIM_PATH, PRIM_RECT, unpack_rgba,
};
use crate::vector::{
    DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH, DETECTOR_VECTOR_CURVE_REUSE,
    DETECTOR_VECTOR_ERRORBAR_ANOMALY, DETECTOR_VECTOR_SCATTER_REUSE, SPATIAL_CELL_PT, SpatialGrid,
    bbox_contains_point, bbox_intersection_area, bbox_width_height, expand_bbox,
    has_nonempty_span_in_bbox, has_visible_nonwhite_stroke, is_opaque_white_fill, normalize_bbox,
};

/// Number of equidistant arc-length samples in every canonicalized [`VectorCurveSignature`].
pub const CURVE_RESAMPLE_POINTS: usize = 64;

/// Maximum points stored in a canonicalized [`VectorScatterSignature`].
pub const SCATTER_MAX_POINTS: usize = 256;

const CURVE_CHAIN_TOL_PT: f32 = 2.0;
const CURVE_MIN_VERTICES: usize = 10;
const CURVE_MIN_WIDTH_PT: f32 = 30.0;
const CURVE_MIN_HEIGHT_PT: f32 = 10.0;
const CURVE_MIN_TURNING_POINTS: u16 = 3;
const CURVE_MIN_LINEAR_RMSE: f64 = 0.03;
const CURVE_MIN_QUAD_RMSE: f64 = 0.015;
const CURVE_MATCH_MIN_R2: f64 = 0.999;
const CURVE_MATCH_MAX_ERR: f64 = 0.012;

const SCATTER_MIN_POINTS: usize = 12;
const SCATTER_MAX_COLLINEAR_R: f64 = 0.995;
const SCATTER_MAX_SUBSET_DELTA: usize = 4;
const SCATTER_MIN_INLIER_FRAC: f64 = 0.85;
const SCATTER_MAX_BIDIR_RMSE: f64 = 0.008;

const SAME_PAGE_MAX_IOU: f32 = 0.30;
const SAME_PAGE_MIN_CENTROID_SHIFT_PT: f32 = 12.0;

// ============================================================================
// Public Corpus-Exportable Signatures & Pairwise Matchers
// ============================================================================

/// Canonicalized 64-point arc-length signature of a complex vector plot curve, suitable for
/// both within-document and corpus-wide curve reuse detection.
#[derive(Clone, Debug, PartialEq)]
pub struct VectorCurveSignature {
    pub doc_id: DocId,
    pub page_idx: u32,
    pub panel_bbox: [f32; 4],
    pub curve_bbox: [f32; 4],
    pub vertex_count: u32,
    pub turning_points: u16,
    pub resampled: [[f32; 2]; CURVE_RESAMPLE_POINTS],
    pub band_hashes: [u64; 4],
    pub shape_digest: [u8; 32],
}

/// Verified affine alignment match between two [`VectorCurveSignature`]s.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct CurveMatchResult {
    /// `0` = normal, `1` = horizontal mirror (`1 - x`), `2` = vertical flip (`1 - y`).
    pub flip_mode: u8,
    pub r2: f64,
    pub max_pointwise_err: f64,
    pub ax: f64,
    pub bx: f64,
    pub ay: f64,
    pub by: f64,
}

/// Canonicalized min-max normalized signature of a 2D scatter cloud, suitable for both
/// within-document and corpus-wide scatter reuse / outlier-deletion detection.
#[derive(Clone, Debug, PartialEq)]
pub struct VectorScatterSignature {
    pub doc_id: DocId,
    pub page_idx: u32,
    pub panel_bbox: [f32; 4],
    pub cloud_bbox: [f32; 4],
    pub raw_point_count: u32,
    pub pearson_r: f32,
    pub points: Vec<[f32; 2]>,
    pub quantile_fp: [u16; 16],
}

/// Verified affine alignment match between two [`VectorScatterSignature`]s (including subset reuse).
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct ScatterMatchResult {
    pub matched_pts: u16,
    pub total_pts: u16,
    pub inlier_fraction: f64,
    pub bidir_rmse: f64,
    pub ax: f64,
    pub bx: f64,
    pub ay: f64,
    pub by: f64,
}

// ============================================================================
// Shared Geometry & Linear-Algebra Utilities
// ============================================================================

#[inline]
fn point_dist(a: [f32; 2], b: [f32; 2]) -> f32 {
    (a[0] - b[0]).hypot(a[1] - b[1])
}

#[inline]
fn bbox_iou(a: [f32; 4], b: [f32; 4]) -> f32 {
    let inter = bbox_intersection_area(a, b);
    if inter <= 0.0 {
        return 0.0;
    }
    let (aw, ah) = bbox_width_height(a);
    let (bw, bh) = bbox_width_height(b);
    let union = (aw * ah + bw * bh - inter).max(1e-6);
    inter / union
}

#[inline]
fn bbox_centroid_shift(a: [f32; 4], b: [f32; 4]) -> f32 {
    let cax = 0.5 * (a[0] + a[2]);
    let cay = 0.5 * (a[1] + a[3]);
    let cbx = 0.5 * (b[0] + b[2]);
    let cby = 0.5 * (b[1] + b[3]);
    (cax - cbx).hypot(cay - cby)
}

#[inline]
fn passes_same_page_separation(
    doc_a: DocId,
    page_a: u32,
    bbox_a: [f32; 4],
    doc_b: DocId,
    page_b: u32,
    bbox_b: [f32; 4],
) -> bool {
    if doc_a == doc_b && page_a == page_b {
        bbox_iou(bbox_a, bbox_b) < SAME_PAGE_MAX_IOU
            && bbox_centroid_shift(bbox_a, bbox_b) >= SAME_PAGE_MIN_CENTROID_SHIFT_PT
    } else {
        true
    }
}

/// 1D ordinary least squares `y ~ a * x + b`.
/// Returns `Some((a, b, r2, sse, sst))` when `var(x) > 1e-12` and `var(y) > 1e-12`.
fn fit_ols_1d(xs: &[f64], ys: &[f64]) -> Option<(f64, f64, f64, f64, f64)> {
    let n = xs.len().min(ys.len());
    if n < 2 {
        return None;
    }
    let inv_n = 1.0 / (n as f64);
    let mut mx = 0.0_f64;
    let mut my = 0.0_f64;
    for i in 0..n {
        mx += xs[i];
        my += ys[i];
    }
    mx *= inv_n;
    my *= inv_n;

    let mut sxx = 0.0_f64;
    let mut sxy = 0.0_f64;
    let mut syy = 0.0_f64;
    for i in 0..n {
        let dx = xs[i] - mx;
        let dy = ys[i] - my;
        sxx += dx * dx;
        sxy += dx * dy;
        syy += dy * dy;
    }
    if sxx <= 1e-12 || syy <= 1e-12 {
        return None;
    }
    let a = sxy / sxx;
    let b = my - a * mx;
    let mut sse = 0.0_f64;
    for i in 0..n {
        let err = ys[i] - (a * xs[i] + b);
        sse += err * err;
    }
    let r2 = (1.0 - sse / syy).clamp(-1.0, 1.0);
    Some((a, b, r2, sse, syy))
}

/// Solves a 3x3 linear system `M * c = rhs` with partial pivoting.
fn solve_3x3(mut m: [[f64; 3]; 3], mut rhs: [f64; 3]) -> Option<[f64; 3]> {
    for col in 0..3 {
        let mut pivot_row = col;
        let mut pivot_abs = m[col][col].abs();
        for (row, r_vals) in m.iter().enumerate().skip(col + 1) {
            let v = r_vals[col].abs();
            if v > pivot_abs {
                pivot_abs = v;
                pivot_row = row;
            }
        }
        if pivot_abs <= 1e-14 || !pivot_abs.is_finite() {
            return None;
        }
        if pivot_row != col {
            m.swap(col, pivot_row);
            rhs.swap(col, pivot_row);
        }
        let diag = m[col][col];
        let pivot_line = m[col];
        for row in (col + 1)..3 {
            let factor = m[row][col] / diag;
            m[row][col] = 0.0;
            for (dst, &src) in m[row].iter_mut().zip(pivot_line.iter()).skip(col + 1) {
                *dst -= factor * src;
            }
            rhs[row] -= factor * rhs[col];
        }
    }
    let mut sol = [0.0_f64; 3];
    for i in (0..3).rev() {
        let mut sum = rhs[i];
        for (k, &s_k) in sol.iter().enumerate().skip(i + 1) {
            sum -= m[i][k] * s_k;
        }
        let val = sum / m[i][i];
        if !val.is_finite() {
            return None;
        }
        sol[i] = val;
    }
    Some(sol)
}

/// Computes `(linear_rmse, quadratic_rmse)` of `ys` regressed against `xs`.
fn poly12_residuals(xs: &[f64], ys: &[f64]) -> (f64, f64) {
    let n = xs.len().min(ys.len());
    if n < 3 {
        return (0.0, 0.0);
    }
    let lin_rmse = match fit_ols_1d(xs, ys) {
        Some((_, _, _, sse, _)) => (sse / (n as f64)).sqrt(),
        None => 0.0,
    };

    let mut s0 = 0.0_f64;
    let mut s1 = 0.0_f64;
    let mut s2 = 0.0_f64;
    let mut s3 = 0.0_f64;
    let mut s4 = 0.0_f64;
    let mut t0 = 0.0_f64;
    let mut t1 = 0.0_f64;
    let mut t2 = 0.0_f64;
    for i in 0..n {
        let x = xs[i];
        let x2 = x * x;
        let y = ys[i];
        s0 += 1.0;
        s1 += x;
        s2 += x2;
        s3 += x2 * x;
        s4 += x2 * x2;
        t0 += y;
        t1 += x * y;
        t2 += x2 * y;
    }
    let quad_rmse = match solve_3x3([[s0, s1, s2], [s1, s2, s3], [s2, s3, s4]], [t0, t1, t2]) {
        Some([c0, c1, c2]) => {
            let mut sse = 0.0_f64;
            for i in 0..n {
                let x = xs[i];
                let pred = c0 + c1 * x + c2 * x * x;
                let err = ys[i] - pred;
                sse += err * err;
            }
            (sse / (n as f64)).sqrt()
        }
        None => lin_rmse,
    };
    (lin_rmse, quad_rmse)
}

fn quantile_sorted(sorted: &[f64], p: f64) -> f64 {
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

fn pearson_r(xs: &[f64], ys: &[f64]) -> Option<f64> {
    let n = xs.len().min(ys.len());
    if n < 3 {
        return None;
    }
    let inv_n = 1.0 / (n as f64);
    let mx = xs[..n].iter().sum::<f64>() * inv_n;
    let my = ys[..n].iter().sum::<f64>() * inv_n;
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
    if denom <= 1e-12 || !denom.is_finite() {
        return None;
    }
    Some((sxy / denom).clamp(-1.0, 1.0))
}

// ============================================================================
// A. Vector Curve Signature Extraction & Within-Document / Corpus Reuse (603)
// ============================================================================

struct ActivePolyline {
    pts: Vec<[f32; 2]>,
    /// Preserved raw coords of segment 0 until segment 1 resolves bbox-diagonal ambiguity.
    first_raw_coords: Option<[f32; 4]>,
}

/// Checks whether a segment `coords` (either directed `[x0, y0, x1, y1]` or bbox
/// `[min_x, min_y, max_x, max_y]`) has an endpoint within `tol` of `target`.
/// Returns `Some((matched_end, far_end, dist))`.
fn match_segment_endpoint(
    coords: [f32; 4],
    target: [f32; 2],
    tol: f32,
) -> Option<([f32; 2], [f32; 2], f32)> {
    let a = [coords[0], coords[1]];
    let b = [coords[2], coords[3]];
    let da = point_dist(target, a);
    let db = point_dist(target, b);
    let mut best: Option<([f32; 2], [f32; 2], f32)> = None;
    if da <= tol {
        best = Some((a, b, da));
    }
    if db <= tol && best.is_none_or(|(_, _, bd)| db < bd) {
        best = Some((b, a, db));
    }
    if best.is_some() {
        return best;
    }
    // Fallback to opposite diagonal when `coords` came from a sorted bounding box.
    let c = [coords[0], coords[3]];
    let d = [coords[2], coords[1]];
    let dc = point_dist(target, c);
    let dd = point_dist(target, d);
    if dc <= tol {
        best = Some((c, d, dc));
    }
    if dd <= tol && best.is_none_or(|(_, _, bd)| dd < bd) {
        best = Some((d, c, dd));
    }
    best
}

/// Resolves diagonal orientation when chaining segment 1 onto a 1-segment chain.
fn resolve_two_segment_join(
    c0: [f32; 4],
    c1: [f32; 4],
    tol: f32,
) -> Option<([f32; 2], [f32; 2], [f32; 2])> {
    let diag0 = [
        ([c0[0], c0[1]], [c0[2], c0[3]]),
        ([c0[2], c0[3]], [c0[0], c0[1]]),
        ([c0[0], c0[3]], [c0[2], c0[1]]),
        ([c0[2], c0[1]], [c0[0], c0[3]]),
    ];
    let mut best: Option<(f32, [[f32; 2]; 3])> = None;
    for (p0, p1) in diag0 {
        if let Some((_, p2, d)) = match_segment_endpoint(c1, p1, tol)
            && best.is_none_or(|(bd, _)| d < bd)
        {
            best = Some((d, [p0, p1, p2]));
        }
    }
    best.map(|(_, [p0, p1, p2])| (p0, p1, p2))
}

fn count_turning_points_1d(vals: &[f64], hysteresis: f64) -> u16 {
    if vals.len() < 3 {
        return 0;
    }
    let mut trend: i8 = 0; // +1 rising, -1 falling, 0 undecided
    let mut extreme = vals[0];
    let mut turns: u16 = 0;

    for &v in &vals[1..] {
        match trend {
            0 => {
                if v - extreme >= hysteresis {
                    trend = 1;
                    extreme = v;
                } else if extreme - v >= hysteresis {
                    trend = -1;
                    extreme = v;
                }
            }
            1 => {
                if v > extreme {
                    extreme = v;
                } else if extreme - v >= hysteresis {
                    turns = turns.saturating_add(1);
                    trend = -1;
                    extreme = v;
                }
            }
            _ => {
                if v < extreme {
                    extreme = v;
                } else if v - extreme >= hysteresis {
                    turns = turns.saturating_add(1);
                    trend = 1;
                    extreme = v;
                }
            }
        }
    }
    turns
}

fn resample_polyline_64(norm_pts: &[[f32; 2]]) -> Option<[[f32; 2]; CURVE_RESAMPLE_POINTS]> {
    if norm_pts.len() < 2 {
        return None;
    }
    let mut cum = Vec::with_capacity(norm_pts.len());
    cum.push(0.0_f64);
    let mut total = 0.0_f64;
    for pair in norm_pts.windows(2) {
        let dx = f64::from(pair[1][0]) - f64::from(pair[0][0]);
        let dy = f64::from(pair[1][1]) - f64::from(pair[0][1]);
        total += dx.hypot(dy);
        cum.push(total);
    }
    if total <= 1e-4 || !total.is_finite() {
        return None;
    }

    let mut out = [[0.0_f32; 2]; CURVE_RESAMPLE_POINTS];
    let mut seg = 0usize;
    let last_idx = norm_pts.len() - 1;

    for (k, slot) in out.iter_mut().enumerate() {
        let target = total * (k as f64) / ((CURVE_RESAMPLE_POINTS - 1) as f64);
        while seg + 1 < last_idx && cum[seg + 1] < target {
            seg += 1;
        }
        let s0 = cum[seg];
        let s1 = cum[seg + 1];
        let denom = (s1 - s0).max(1e-12);
        let t = ((target - s0) / denom).clamp(0.0, 1.0);
        let x = f64::from(norm_pts[seg][0]) * (1.0 - t) + f64::from(norm_pts[seg + 1][0]) * t;
        let y = f64::from(norm_pts[seg][1]) * (1.0 - t) + f64::from(norm_pts[seg + 1][1]) * t;
        *slot = [x as f32, y as f32];
    }
    Some(out)
}

fn compute_curve_hashes(resampled: &[[f32; 2]; CURVE_RESAMPLE_POINTS]) -> ([u64; 4], [u8; 32]) {
    // 4 overlapping 16-pt windows across the 64 resampled points.
    const WINDOW_STARTS: [usize; 4] = [0, 15, 30, 48];
    let mut band_hashes = [0u64; 4];
    for (b, &start) in WINDOW_STARTS.iter().enumerate() {
        let mut buf = [0u8; 32];
        for i in 0..16 {
            let pt = resampled[start + i];
            let qx = (pt[0].clamp(0.0, 1.0) * 15.0).round() as u8;
            let qy = (pt[1].clamp(0.0, 1.0) * 15.0).round() as u8;
            buf[2 * i] = qx;
            buf[2 * i + 1] = qy;
        }
        band_hashes[b] = xxh3_64(&buf);
    }

    let mut digest_buf = [0u8; CURVE_RESAMPLE_POINTS * 4];
    for (i, pt) in resampled.iter().enumerate() {
        let qx = (pt[0].clamp(0.0, 1.0) * 1000.0).round() as u16;
        let qy = (pt[1].clamp(0.0, 1.0) * 1000.0).round() as u16;
        let base = i * 4;
        digest_buf[base..base + 2].copy_from_slice(&qx.to_le_bytes());
        digest_buf[base + 2..base + 4].copy_from_slice(&qy.to_le_bytes());
    }
    let shape_digest = *blake3::hash(&digest_buf).as_bytes();
    (band_hashes, shape_digest)
}

/// Builds a canonical [`VectorCurveSignature`] from raw ordered vertices, returning `None`
/// if the curve fails geometric span, vertex count, turning-point, or non-linear/non-quadratic
/// complexity gates.
#[must_use]
pub fn build_curve_signature(
    doc_id: DocId,
    page_idx: u32,
    panel_bbox: [f32; 4],
    raw_vertices: &[[f32; 2]],
) -> Option<VectorCurveSignature> {
    if raw_vertices.len() < CURVE_MIN_VERTICES {
        return None;
    }
    let mut cleaned: Vec<[f32; 2]> = Vec::with_capacity(raw_vertices.len());
    for &pt in raw_vertices {
        if !pt[0].is_finite() || !pt[1].is_finite() {
            continue;
        }
        if cleaned
            .last()
            .is_some_and(|prev| point_dist(*prev, pt) <= 1e-4)
        {
            continue;
        }
        cleaned.push(pt);
    }
    if cleaned.len() < CURVE_MIN_VERTICES {
        return None;
    }

    // Canonical left-to-right orientation (tie-break by y).
    if let (Some(&first), Some(&last)) = (cleaned.first(), cleaned.last())
        && (first[0] > last[0] + 1e-3
            || ((first[0] - last[0]).abs() <= 1e-3 && first[1] > last[1]))
    {
        cleaned.reverse();
    }

    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for &p in &cleaned {
        min_x = min_x.min(p[0]);
        min_y = min_y.min(p[1]);
        max_x = max_x.max(p[0]);
        max_y = max_y.max(p[1]);
    }
    let cw = max_x - min_x;
    let ch = max_y - min_y;
    if cw < CURVE_MIN_WIDTH_PT || ch < CURVE_MIN_HEIGHT_PT {
        return None;
    }

    let norm_pts: Vec<[f32; 2]> = cleaned
        .iter()
        .map(|p| [(p[0] - min_x) / cw, (p[1] - min_y) / ch])
        .collect();
    let resampled = resample_polyline_64(&norm_pts)?;

    let mut xs = [0.0_f64; CURVE_RESAMPLE_POINTS];
    let mut ys = [0.0_f64; CURVE_RESAMPLE_POINTS];
    for i in 0..CURVE_RESAMPLE_POINTS {
        xs[i] = f64::from(resampled[i][0]);
        ys[i] = f64::from(resampled[i][1]);
    }

    let turns_y = count_turning_points_1d(&ys, 0.025);
    let turns_x = count_turning_points_1d(&xs, 0.025);
    let turning_points = turns_y.max(turns_x);
    if turning_points < CURVE_MIN_TURNING_POINTS {
        return None;
    }

    let (lin_rmse_xy, quad_rmse_xy) = poly12_residuals(&xs, &ys);
    let (lin_rmse_yx, quad_rmse_yx) = poly12_residuals(&ys, &xs);
    let lin_rmse = lin_rmse_xy.min(lin_rmse_yx);
    let quad_rmse = quad_rmse_xy.min(quad_rmse_yx);
    if lin_rmse <= CURVE_MIN_LINEAR_RMSE || quad_rmse <= CURVE_MIN_QUAD_RMSE {
        return None;
    }

    let (band_hashes, shape_digest) = compute_curve_hashes(&resampled);
    Some(VectorCurveSignature {
        doc_id,
        page_idx,
        panel_bbox,
        curve_bbox: [min_x, min_y, max_x, max_y],
        vertex_count: cleaned.len() as u32,
        turning_points,
        resampled,
        band_hashes,
        shape_digest,
    })
}

/// Extracts candidate data-curve [`VectorCurveSignature`]s inside one verified plot panel.
#[must_use]
pub(crate) fn extract_panel_curve_signatures(
    doc_id: DocId,
    page_idx: u32,
    panel_bbox: [f32; 4],
    page_prims: &[&VectorPrimitiveRec],
    legend_boxes: &[[f32; 4]],
) -> Vec<VectorCurveSignature> {
    let (pw, ph) = bbox_width_height(panel_bbox);
    if pw < CURVE_MIN_WIDTH_PT || ph < CURVE_MIN_HEIGHT_PT {
        return Vec::new();
    }
    let expanded_panel = expand_bbox(panel_bbox, 3.0);

    // Group candidate line/path segments by stroke RGBA and chain contiguous endpoints.
    let mut chains_by_color: Vec<(u32, Vec<ActivePolyline>)> = Vec::new();

    for &p in page_prims {
        if !matches!(p.prim_kind, PRIM_LINE | PRIM_PATH)
            || !p.coords.iter().all(|v| v.is_finite())
        {
            continue;
        }
        if !has_visible_nonwhite_stroke(p.rgba_stroke) {
            continue;
        }
        let nb = normalize_bbox(p.coords);
        let (w, h) = bbox_width_height(nb);
        // Exclude panel outer frame, full-span axis/gridlines, and border ticks.
        if (w - pw).abs() <= 4.0 && (h - ph).abs() <= 4.0 {
            continue;
        }
        if (h <= 1.0 && w >= 0.75 * pw) || (w <= 1.0 && h >= 0.75 * ph) {
            continue;
        }
        let cx = 0.5 * (nb[0] + nb[2]);
        let cy = 0.5 * (nb[1] + nb[3]);
        if !bbox_contains_point(expanded_panel, cx, cy) {
            continue;
        }
        if legend_boxes
            .iter()
            .any(|lb| bbox_contains_point(expand_bbox(*lb, 1.5), cx, cy))
        {
            continue;
        }
        // Exclude tiny axis tick marks sitting directly on the panel border.
        let near_border = (cx - panel_bbox[0]).abs() <= 4.0
            || (cx - panel_bbox[2]).abs() <= 4.0
            || (cy - panel_bbox[1]).abs() <= 4.0
            || (cy - panel_bbox[3]).abs() <= 4.0;
        if near_border && w.max(h) <= 8.0 && w.min(h) <= 0.6 {
            continue;
        }

        let group = match chains_by_color
            .iter_mut()
            .find(|(rgba, _)| *rgba == p.rgba_stroke)
        {
            Some((_, list)) => list,
            None => {
                chains_by_color.push((p.rgba_stroke, Vec::new()));
                // Safe: we just pushed an element.
                match chains_by_color.last_mut() {
                    Some((_, list)) => list,
                    None => continue,
                }
            }
        };

        let mut attached = false;
        // Check most recent open chains of the same color first (O(1) for ordered polylines).
        let search_start = group.len().saturating_sub(12);
        for chain in group[search_start..].iter_mut().rev() {
            if let Some(c0) = chain.first_raw_coords
                && chain.pts.len() == 2
                && let Some((p0, p1, p2)) = resolve_two_segment_join(c0, p.coords, CURVE_CHAIN_TOL_PT)
            {
                chain.pts.clear();
                chain.pts.push(p0);
                if point_dist(p0, p1) > 1e-4 {
                    chain.pts.push(p1);
                }
                if point_dist(p1, p2) > 1e-4 {
                    chain.pts.push(p2);
                }
                chain.first_raw_coords = None;
                attached = true;
                break;
            }
            if let Some(&tail) = chain.pts.last()
                && let Some((_, next_pt, _)) =
                    match_segment_endpoint(p.coords, tail, CURVE_CHAIN_TOL_PT)
            {
                if point_dist(tail, next_pt) > 1e-4 {
                    chain.pts.push(next_pt);
                }
                chain.first_raw_coords = None;
                attached = true;
                break;
            }
            if let Some(&head) = chain.pts.first()
                && let Some((_, next_pt, _)) =
                    match_segment_endpoint(p.coords, head, CURVE_CHAIN_TOL_PT)
            {
                if point_dist(head, next_pt) > 1e-4 {
                    chain.pts.reverse();
                    chain.pts.push(next_pt);
                }
                chain.first_raw_coords = None;
                attached = true;
                break;
            }
        }

        if !attached && group.len() < 512 {
            let p0 = [p.coords[0], p.coords[1]];
            let p1 = [p.coords[2], p.coords[3]];
            group.push(ActivePolyline {
                pts: vec![p0, p1],
                first_raw_coords: Some(p.coords),
            });
        }
    }

    let mut sigs = Vec::new();
    for (_, mut chains) in chains_by_color {
        // Merge fragmented chains of the same color whose endpoints touch within 2.0 pt.
        merge_touching_chains(&mut chains, CURVE_CHAIN_TOL_PT);
        for chain in chains {
            if let Some(sig) = build_curve_signature(doc_id, page_idx, panel_bbox, &chain.pts) {
                sigs.push(sig);
            }
        }
    }
    sigs
}

fn merge_touching_chains(chains: &mut Vec<ActivePolyline>, tol: f32) {
    let mut merged = true;
    let mut passes = 0usize;
    while merged && passes < 8 {
        merged = false;
        passes += 1;
        let mut i = 0usize;
        while i < chains.len() {
            let mut j = i + 1;
            while j < chains.len() {
                let Some(&i_first) = chains[i].pts.first() else {
                    break;
                };
                let Some(&i_last) = chains[i].pts.last() else {
                    break;
                };
                let Some(&j_first) = chains[j].pts.first() else {
                    j += 1;
                    continue;
                };
                let Some(&j_last) = chains[j].pts.last() else {
                    j += 1;
                    continue;
                };

                if point_dist(i_last, j_first) <= tol {
                    let mut tail = chains.remove(j).pts;
                    chains[i].pts.extend(tail.drain(1..));
                    chains[i].first_raw_coords = None;
                    merged = true;
                } else if point_dist(i_last, j_last) <= tol {
                    let mut tail = chains.remove(j).pts;
                    tail.reverse();
                    chains[i].pts.extend(tail.drain(1..));
                    chains[i].first_raw_coords = None;
                    merged = true;
                } else if point_dist(i_first, j_last) <= tol {
                    let mut head = chains.remove(j).pts;
                    chains[i].pts.reverse();
                    head.reverse();
                    chains[i].pts.extend(head.drain(1..));
                    chains[i].first_raw_coords = None;
                    merged = true;
                } else if point_dist(i_first, j_first) <= tol {
                    let mut head = chains.remove(j).pts;
                    chains[i].pts.reverse();
                    chains[i].pts.extend(head.drain(1..));
                    chains[i].first_raw_coords = None;
                    merged = true;
                } else {
                    j += 1;
                }
            }
            i += 1;
        }
    }
}

fn eval_curve_alignment(
    a: &[[f32; 2]; CURVE_RESAMPLE_POINTS],
    b_transformed: &[[f64; 2]; CURVE_RESAMPLE_POINTS],
    flip_mode: u8,
) -> Option<CurveMatchResult> {
    let mut ax_in = [0.0_f64; CURVE_RESAMPLE_POINTS];
    let mut ay_in = [0.0_f64; CURVE_RESAMPLE_POINTS];
    let mut bx_in = [0.0_f64; CURVE_RESAMPLE_POINTS];
    let mut by_in = [0.0_f64; CURVE_RESAMPLE_POINTS];
    for k in 0..CURVE_RESAMPLE_POINTS {
        ax_in[k] = f64::from(a[k][0]);
        ay_in[k] = f64::from(a[k][1]);
        bx_in[k] = b_transformed[k][0];
        by_in[k] = b_transformed[k][1];
    }

    let (ax, bx, r2_x, _, _) = fit_ols_1d(&bx_in, &ax_in)?;
    let (ay, by, r2_y, _, _) = fit_ols_1d(&by_in, &ay_in)?;
    if ax <= 0.0 || ay <= 0.0 {
        return None;
    }

    let r2 = r2_x.min(r2_y);
    if r2 < CURVE_MATCH_MIN_R2 {
        return None;
    }

    let mut max_err = 0.0_f64;
    for k in 0..CURVE_RESAMPLE_POINTS {
        let ex = ax_in[k] - (ax * bx_in[k] + bx);
        let ey = ay_in[k] - (ay * by_in[k] + by);
        let err = ex.hypot(ey);
        if err > max_err {
            max_err = err;
        }
    }
    if max_err > CURVE_MATCH_MAX_ERR {
        return None;
    }

    Some(CurveMatchResult {
        flip_mode,
        r2,
        max_pointwise_err: max_err,
        ax,
        bx,
        ay,
        by,
    })
}

/// Tests whether two canonicalized [`VectorCurveSignature`]s are affine-equivalent duplicates
/// under normal (`0`), horizontal-mirror (`1`), or vertical-flip (`2`) orientation.
///
/// Exposed publicly for corpus-wide cross-document curve-reuse indexing.
#[must_use]
pub fn match_curve_pair(
    a: &VectorCurveSignature,
    b: &VectorCurveSignature,
) -> Option<CurveMatchResult> {
    if !passes_same_page_separation(
        a.doc_id,
        a.page_idx,
        a.curve_bbox,
        b.doc_id,
        b.page_idx,
        b.curve_bbox,
    ) {
        return None;
    }

    let mut best: Option<CurveMatchResult> = None;

    // Mode 0: Normal
    let mut b0 = [[0.0_f64; 2]; CURVE_RESAMPLE_POINTS];
    for (dst, &src) in b0.iter_mut().zip(b.resampled.iter()) {
        *dst = [f64::from(src[0]), f64::from(src[1])];
    }
    if let Some(m) = eval_curve_alignment(&a.resampled, &b0, 0) {
        best = Some(m);
    }

    // Mode 1: Horizontal mirror (1 - x, reversed index to stay left-to-right)
    let mut b1 = [[0.0_f64; 2]; CURVE_RESAMPLE_POINTS];
    for (dst, &src) in b1.iter_mut().zip(b.resampled.iter().rev()) {
        *dst = [1.0 - f64::from(src[0]), f64::from(src[1])];
    }
    if let Some(m) = eval_curve_alignment(&a.resampled, &b1, 1)
        && best.is_none_or(|cur| m.max_pointwise_err < cur.max_pointwise_err)
    {
        best = Some(m);
    }

    // Mode 2: Vertical flip (1 - y)
    let mut b2 = [[0.0_f64; 2]; CURVE_RESAMPLE_POINTS];
    for (dst, &src) in b2.iter_mut().zip(b.resampled.iter()) {
        *dst = [f64::from(src[0]), 1.0 - f64::from(src[1])];
    }
    if let Some(m) = eval_curve_alignment(&a.resampled, &b2, 2)
        && best.is_none_or(|cur| m.max_pointwise_err < cur.max_pointwise_err)
    {
        best = Some(m);
    }

    best
}

/// Runs within-document pairwise curve-reuse detection (`DETECTOR_VECTOR_CURVE_REUSE = 603`).
#[must_use]
pub(crate) fn find_within_doc_curve_reuse(
    doc_id: DocId,
    run_id: RunId,
    curves: &[VectorCurveSignature],
) -> Vec<FindingRecord> {
    let mut findings = Vec::new();
    let cap = curves.len().min(256);

    for i in 0..cap {
        for j in (i + 1)..cap {
            let a = &curves[i];
            let b = &curves[j];
            let Some(m) = match_curve_pair(a, b) else {
                continue;
            };

            let r2_q16 = (m.r2.clamp(0.0, 1.0) * 65_535.0).round() as u16;
            let max_err_q16 = (m.max_pointwise_err.clamp(0.0, 1.0) * 65_535.0).round() as u16;
            let turning_pts = a.turning_points.min(b.turning_points);

            // Binary witness: b"VCRV" + page_a + page_b + flip_mode + r2_q16 + max_err_q16 + turning_pts
            let mut witness = Vec::with_capacity(19);
            witness.extend_from_slice(b"VCRV");
            witness.extend_from_slice(&a.page_idx.to_le_bytes());
            witness.extend_from_slice(&b.page_idx.to_le_bytes());
            witness.push(m.flip_mode);
            witness.extend_from_slice(&r2_q16.to_le_bytes());
            witness.extend_from_slice(&max_err_q16.to_le_bytes());
            witness.extend_from_slice(&turning_pts.to_le_bytes());

            let qa = ((a.curve_bbox[0].max(0.0).round() as u64) & 0x3ff) << 10
                | ((a.curve_bbox[1].max(0.0).round() as u64) & 0x3ff);
            let qb = ((b.curve_bbox[0].max(0.0).round() as u64) & 0x3ff) << 10
                | ((b.curve_bbox[1].max(0.0).round() as u64) & 0x3ff);
            let sub_key = (u64::from(b.page_idx & 0xffff) << 44)
                | (qa << 22)
                | (qb << 2)
                | u64::from(m.flip_mode & 0x3);

            let finding_id = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_VECTOR_CURVE_REUSE,
                AnchorKind::Page,
                u64::from(a.page_idx),
                sub_key,
            );

            if let Ok(rec) = FindingRecord::new(
                finding_id,
                run_id,
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_VECTOR_CURVE_REUSE,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                2,
                49_152,
                a.page_idx,
                a.curve_bbox,
                SourceChannel::RawStreamBuf,
                0,
                0,
                witness,
            ) {
                findings.push(rec);
            }
        }
    }

    findings
}

// ============================================================================
// B. Vector Scatter-Cloud Signature & Within-Document / Corpus Reuse (604)
// ============================================================================

fn is_regular_1d_grid(coords: &[f32], tol_pt: f32) -> bool {
    if coords.is_empty() {
        return true;
    }
    let mut sorted: Vec<f32> = coords.to_vec();
    sorted.sort_by(f32::total_cmp);

    let mut cluster_counts: Vec<usize> = Vec::new();
    let mut cluster_anchor = sorted[0];
    let mut count = 1usize;
    for &v in &sorted[1..] {
        if (v - cluster_anchor).abs() <= tol_pt {
            count += 1;
        } else {
            cluster_counts.push(count);
            cluster_anchor = v;
            count = 1;
        }
    }
    cluster_counts.push(count);

    cluster_counts.sort_by(|a, b| b.cmp(a));
    let top4: usize = cluster_counts.iter().take(4).sum();
    top4 * 5 >= coords.len() * 4 // >= 80% on <= 4 discrete levels
}

/// Builds a canonical [`VectorScatterSignature`] from raw 2D marker centroids, excluding
/// regular grids and near-collinear point sets (`|r| >= 0.995`).
#[must_use]
pub fn build_scatter_signature(
    doc_id: DocId,
    page_idx: u32,
    panel_bbox: [f32; 4],
    raw_points: &[[f32; 2]],
) -> Option<VectorScatterSignature> {
    if raw_points.len() < SCATTER_MIN_POINTS {
        return None;
    }
    let mut xs_raw: Vec<f32> = Vec::with_capacity(raw_points.len());
    let mut ys_raw: Vec<f32> = Vec::with_capacity(raw_points.len());
    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for &p in raw_points {
        if !p[0].is_finite() || !p[1].is_finite() {
            continue;
        }
        xs_raw.push(p[0]);
        ys_raw.push(p[1]);
        min_x = min_x.min(p[0]);
        min_y = min_y.min(p[1]);
        max_x = max_x.max(p[0]);
        max_y = max_y.max(p[1]);
    }
    if xs_raw.len() < SCATTER_MIN_POINTS {
        return None;
    }
    let span_x = max_x - min_x;
    let span_y = max_y - min_y;
    if span_x < 12.0 || span_y < 10.0 {
        return None;
    }
    if is_regular_1d_grid(&xs_raw, 0.5) || is_regular_1d_grid(&ys_raw, 0.5) {
        return None;
    }

    let xs_f64: Vec<f64> = xs_raw.iter().map(|&v| f64::from(v)).collect();
    let ys_f64: Vec<f64> = ys_raw.iter().map(|&v| f64::from(v)).collect();
    let r = pearson_r(&xs_f64, &ys_f64)?;
    if r.abs() >= SCATTER_MAX_COLLINEAR_R {
        return None;
    }

    let mut norm_pts: Vec<[f32; 2]> = xs_raw
        .iter()
        .zip(ys_raw.iter())
        .map(|(&x, &y)| [(x - min_x) / span_x, (y - min_y) / span_y])
        .collect();
    norm_pts.sort_by(|a, b| a[0].total_cmp(&b[0]).then_with(|| a[1].total_cmp(&b[1])));

    let raw_point_count = norm_pts.len() as u32;
    if norm_pts.len() > SCATTER_MAX_POINTS {
        let len = norm_pts.len();
        let mut sub = Vec::with_capacity(SCATTER_MAX_POINTS);
        for k in 0..SCATTER_MAX_POINTS {
            let idx = (k * len) / SCATTER_MAX_POINTS;
            sub.push(norm_pts[idx]);
        }
        norm_pts = sub;
    }

    let mut u_sorted: Vec<f64> = norm_pts.iter().map(|p| f64::from(p[0])).collect();
    let mut v_sorted: Vec<f64> = norm_pts.iter().map(|p| f64::from(p[1])).collect();
    u_sorted.sort_by(f64::total_cmp);
    v_sorted.sort_by(f64::total_cmp);

    let mut quantile_fp = [0u16; 16];
    for q in 0..8 {
        let prob = ((q + 1) as f64) / 9.0;
        quantile_fp[q] = (quantile_sorted(&u_sorted, prob).clamp(0.0, 1.0) * 65_535.0).round() as u16;
        quantile_fp[8 + q] =
            (quantile_sorted(&v_sorted, prob).clamp(0.0, 1.0) * 65_535.0).round() as u16;
    }

    Some(VectorScatterSignature {
        doc_id,
        page_idx,
        panel_bbox,
        cloud_bbox: [min_x, min_y, max_x, max_y],
        raw_point_count,
        pearson_r: r as f32,
        points: norm_pts,
        quantile_fp,
    })
}

/// Extracts [`VectorScatterSignature`]s from scatter markers inside one verified Cartesian panel.
#[must_use]
pub(crate) fn extract_panel_scatter_signatures(
    base: &BaseSlab,
    page_idx: u32,
    panel_bbox: [f32; 4],
    page_prims: &[&VectorPrimitiveRec],
    legend_boxes: &[[f32; 4]],
) -> Vec<VectorScatterSignature> {
    let expanded_panel = expand_bbox(panel_bbox, 2.0);

    let mut xobj_centers: Vec<[f32; 2]> = Vec::new();
    let mut xobj_grid = SpatialGrid::new(SPATIAL_CELL_PT);
    for &p in page_prims {
        if p.prim_kind == PRIM_MARKER_XOBJ && p.coords.iter().all(|v| v.is_finite()) {
            let nb = normalize_bbox(p.coords);
            let (w, h) = bbox_width_height(nb);
            if w > 14.0 || h > 14.0 {
                continue;
            }
            let cx = 0.5 * (nb[0] + nb[2]);
            let cy = 0.5 * (nb[1] + nb[3]);
            if bbox_contains_point(expanded_panel, cx, cy)
                && !legend_boxes
                    .iter()
                    .any(|lb| bbox_contains_point(expand_bbox(*lb, 1.5), cx, cy))
            {
                let idx = xobj_centers.len();
                xobj_centers.push([cx, cy]);
                xobj_grid.insert_point(cx, cy, idx);
            }
        }
    }

    let mut markers: Vec<([f32; 2], u32)> = Vec::new();
    let mut marker_grid = SpatialGrid::new(SPATIAL_CELL_PT);

    for &p in page_prims {
        if !matches!(p.prim_kind, PRIM_CUBIC | PRIM_PATH | PRIM_RECT)
            || !p.coords.iter().all(|v| v.is_finite())
        {
            continue;
        }
        let nb = normalize_bbox(p.coords);
        let (w, h) = bbox_width_height(nb);
        if !(1.5..=14.0).contains(&w) || !(1.5..=14.0).contains(&h) {
            continue;
        }
        let aspect = w / h.max(1e-6);
        if !(0.5..=2.0).contains(&aspect) {
            continue;
        }
        let fill_a = unpack_rgba(p.rgba_fill)[3];
        let stroke_a = unpack_rgba(p.rgba_stroke)[3];
        let color_key = if p.rgba_fill != 0 && fill_a >= 64 && !is_opaque_white_fill(p.rgba_fill) {
            p.rgba_fill & 0xffff_ff00
        } else if has_visible_nonwhite_stroke(p.rgba_stroke) && stroke_a >= 64 {
            p.rgba_stroke & 0xffff_ff00
        } else {
            continue;
        };

        let cx = 0.5 * (nb[0] + nb[2]);
        let cy = 0.5 * (nb[1] + nb[3]);
        if !bbox_contains_point(expanded_panel, cx, cy) {
            continue;
        }
        if legend_boxes
            .iter()
            .any(|lb| bbox_contains_point(expand_bbox(*lb, 1.5), cx, cy))
        {
            continue;
        }

        let mut matched_xobj = false;
        if !xobj_centers.is_empty() {
            let tol = (0.25 * (w + h)).max(3.5);
            xobj_grid.visit_bbox([cx - tol, cy - tol, cx + tol, cy + tol], |xidx| {
                if let Some(&mp) = xobj_centers.get(xidx)
                    && (mp[0] - cx).abs() <= tol
                    && (mp[1] - cy).abs() <= tol
                {
                    matched_xobj = true;
                    return false;
                }
                true
            });
        }
        if !matched_xobj
            && has_nonempty_span_in_bbox(base, page_idx, [cx - 20.0, cy - 5.0, cx + 20.0, cy + 5.0])
        {
            continue;
        }

        // O(1) dedup of coincident fill+stroke passes.
        let mut dup = false;
        marker_grid.visit_bbox([cx - 1.25, cy - 1.25, cx + 1.25, cy + 1.25], |midx| {
            if let Some(&(mp, _)) = markers.get(midx)
                && (mp[0] - cx).abs() <= 1.25
                && (mp[1] - cy).abs() <= 1.25
            {
                dup = true;
                return false;
            }
            true
        });
        if dup {
            continue;
        }

        let idx = markers.len();
        markers.push(([cx, cy], color_key));
        marker_grid.insert_point(cx, cy, idx);
    }

    // Add standalone `/M\d+ Do` XObject markers not covered by drawn primitives.
    for &xp in &xobj_centers {
        let mut covered = false;
        marker_grid.visit_bbox([xp[0] - 2.5, xp[1] - 2.5, xp[0] + 2.5, xp[1] + 2.5], |midx| {
            if let Some(&(mp, _)) = markers.get(midx)
                && (mp[0] - xp[0]).abs() <= 2.5
                && (mp[1] - xp[1]).abs() <= 2.5
            {
                covered = true;
                return false;
            }
            true
        });
        if !covered {
            let idx = markers.len();
            markers.push((xp, 0));
            marker_grid.insert_point(xp[0], xp[1], idx);
        }
    }

    if markers.len() < SCATTER_MIN_POINTS {
        return Vec::new();
    }

    let doc_id = base.doc_id();
    let mut by_color: Vec<(u32, Vec<[f32; 2]>)> = Vec::new();
    for &(pt, color) in &markers {
        if let Some((_, list)) = by_color.iter_mut().find(|(c, _)| *c == color) {
            list.push(pt);
        } else {
            by_color.push((color, vec![pt]));
        }
    }

    let mut sigs = Vec::new();
    for (_, pts) in &by_color {
        if let Some(sig) = build_scatter_signature(doc_id, page_idx, panel_bbox, pts) {
            sigs.push(sig);
        }
    }
    // If multiple small color series didn't qualify individually, also consider the whole panel cloud.
    if sigs.is_empty() && by_color.len() > 1 {
        let all_pts: Vec<[f32; 2]> = markers.iter().map(|&(p, _)| p).collect();
        if let Some(sig) = build_scatter_signature(doc_id, page_idx, panel_bbox, &all_pts) {
            sigs.push(sig);
        }
    }
    sigs
}

fn robust_loc_scale(pts: &[[f32; 2]]) -> (f64, f64, f64, f64) {
    let mut xs: Vec<f64> = pts.iter().map(|p| f64::from(p[0])).collect();
    let mut ys: Vec<f64> = pts.iter().map(|p| f64::from(p[1])).collect();
    xs.sort_by(f64::total_cmp);
    ys.sort_by(f64::total_cmp);

    let med_x = quantile_sorted(&xs, 0.5);
    let med_y = quantile_sorted(&ys, 0.5);
    let iqr_x = (quantile_sorted(&xs, 0.75) - quantile_sorted(&xs, 0.25)).max(1e-3);
    let iqr_y = (quantile_sorted(&ys, 0.75) - quantile_sorted(&ys, 0.25)).max(1e-3);
    (med_x, iqr_x, med_y, iqr_y)
}

fn greedy_match_1to1(
    a_pts: &[[f32; 2]],
    b_pts: &[[f32; 2]],
    ax: f64,
    bx: f64,
    ay: f64,
    by: f64,
    radius: f64,
) -> Vec<(usize, usize, f64)> {
    let r2_max = radius * radius;
    let mut edges: Vec<(f64, usize, usize)> = Vec::new();
    for (j, bp) in b_pts.iter().enumerate() {
        let tx = ax * f64::from(bp[0]) + bx;
        let ty = ay * f64::from(bp[1]) + by;
        for (i, ap) in a_pts.iter().enumerate() {
            let dx = f64::from(ap[0]) - tx;
            let dy = f64::from(ap[1]) - ty;
            let d2 = dx * dx + dy * dy;
            if d2 <= r2_max {
                edges.push((d2, i, j));
            }
        }
    }
    edges.sort_by(|u, v| u.0.total_cmp(&v.0));

    let mut used_a = vec![false; a_pts.len()];
    let mut used_b = vec![false; b_pts.len()];
    let mut matched = Vec::with_capacity(a_pts.len().min(b_pts.len()));
    for (d2, i, j) in edges {
        if !used_a[i] && !used_b[j] {
            used_a[i] = true;
            used_b[j] = true;
            matched.push((i, j, d2.sqrt()));
        }
    }
    matched
}

fn refine_scatter_seed(
    a_pts: &[[f32; 2]],
    b_pts: &[[f32; 2]],
    init: (f64, f64, f64, f64),
) -> Option<ScatterMatchResult> {
    let min_n = a_pts.len().min(b_pts.len());
    let max_n = a_pts.len().max(b_pts.len());
    let (mut ax, mut bx, mut ay, mut by) = init;

    const SCHEDULE: [f64; 5] = [0.18, 0.10, 0.05, 0.025, 0.018];
    for &radius in &SCHEDULE {
        let pairs = greedy_match_1to1(a_pts, b_pts, ax, bx, ay, by, radius);
        if pairs.len() < SCATTER_MIN_POINTS {
            return None;
        }
        let mut bx_v = Vec::with_capacity(pairs.len());
        let mut by_v = Vec::with_capacity(pairs.len());
        let mut ax_v = Vec::with_capacity(pairs.len());
        let mut ay_v = Vec::with_capacity(pairs.len());
        for &(i, j, _) in &pairs {
            ax_v.push(f64::from(a_pts[i][0]));
            ay_v.push(f64::from(a_pts[i][1]));
            bx_v.push(f64::from(b_pts[j][0]));
            by_v.push(f64::from(b_pts[j][1]));
        }
        let (nax, nbx, _, _, _) = fit_ols_1d(&bx_v, &ax_v)?;
        let (nay, nby, _, _, _) = fit_ols_1d(&by_v, &ay_v)?;
        if !(0.25..=4.0).contains(&nax) || !(0.25..=4.0).contains(&nay) {
            return None;
        }
        ax = nax;
        bx = nbx;
        ay = nay;
        by = nby;
    }

    let final_pairs = greedy_match_1to1(a_pts, b_pts, ax, bx, ay, by, 0.025);
    let matched_cnt = final_pairs.len();
    if matched_cnt < SCATTER_MIN_POINTS {
        return None;
    }
    let inlier_fraction = (matched_cnt as f64) / (min_n as f64);
    if inlier_fraction < SCATTER_MIN_INLIER_FRAC {
        return None;
    }

    let inv_ax = 1.0 / ax;
    let inv_bx = -bx * inv_ax;
    let inv_ay = 1.0 / ay;
    let inv_by = -by * inv_ay;

    let mut fwd_sse = 0.0_f64;
    let mut inv_sse = 0.0_f64;
    for &(i, j, _) in &final_pairs {
        let apx = f64::from(a_pts[i][0]);
        let apy = f64::from(a_pts[i][1]);
        let bpx = f64::from(b_pts[j][0]);
        let bpy = f64::from(b_pts[j][1]);

        let fx = apx - (ax * bpx + bx);
        let fy = apy - (ay * bpy + by);
        fwd_sse += fx * fx + fy * fy;

        let ix = bpx - (inv_ax * apx + inv_bx);
        let iy = bpy - (inv_ay * apy + inv_by);
        inv_sse += ix * ix + iy * iy;
    }

    let inv_m = 1.0 / (matched_cnt as f64);
    let rmse_fwd = (fwd_sse * inv_m).sqrt();
    let rmse_inv = (inv_sse * inv_m).sqrt();
    let bidir_rmse = rmse_fwd.max(rmse_inv);
    if bidir_rmse > SCATTER_MAX_BIDIR_RMSE {
        return None;
    }

    Some(ScatterMatchResult {
        matched_pts: matched_cnt as u16,
        total_pts: max_n as u16,
        inlier_fraction,
        bidir_rmse,
        ax,
        bx,
        ay,
        by,
    })
}

/// Tests whether two canonicalized [`VectorScatterSignature`]s are affine-equivalent scatter
/// clouds, including subset reuse (`|n_a - n_b| <= 4`, `min(n_a, n_b) >= 12`) such as when
/// 1–4 outlier points are deleted from a copied scatter plot.
///
/// Exposed publicly for corpus-wide cross-document scatter-reuse indexing.
#[must_use]
pub fn match_scatter_pair(
    a: &VectorScatterSignature,
    b: &VectorScatterSignature,
) -> Option<ScatterMatchResult> {
    if !passes_same_page_separation(
        a.doc_id,
        a.page_idx,
        a.cloud_bbox,
        b.doc_id,
        b.page_idx,
        b.cloud_bbox,
    ) {
        return None;
    }

    let n_a = a.points.len();
    let n_b = b.points.len();
    let min_n = n_a.min(n_b);
    if min_n < SCATTER_MIN_POINTS || n_a.abs_diff(n_b) > SCATTER_MAX_SUBSET_DELTA {
        return None;
    }

    let (med_xa, iqr_xa, med_ya, iqr_ya) = robust_loc_scale(&a.points);
    let (med_xb, iqr_xb, med_yb, iqr_yb) = robust_loc_scale(&b.points);

    let ax_iqr = (iqr_xa / iqr_xb).clamp(0.3, 3.3);
    let ay_iqr = (iqr_ya / iqr_yb).clamp(0.3, 3.3);
    let bx_iqr = med_xa - ax_iqr * med_xb;
    let by_iqr = med_ya - ay_iqr * med_yb;

    let seeds = [
        (1.0, 0.0, 1.0, 0.0),
        (ax_iqr, bx_iqr, ay_iqr, by_iqr),
    ];

    let mut best: Option<ScatterMatchResult> = None;
    for seed in seeds {
        if let Some(res) = refine_scatter_seed(&a.points, &b.points, seed)
            && best.is_none_or(|cur| {
                res.matched_pts > cur.matched_pts
                    || (res.matched_pts == cur.matched_pts && res.bidir_rmse < cur.bidir_rmse)
            })
        {
            best = Some(res);
        }
    }
    best
}

/// Runs within-document pairwise scatter-reuse detection (`DETECTOR_VECTOR_SCATTER_REUSE = 604`).
#[must_use]
pub(crate) fn find_within_doc_scatter_reuse(
    doc_id: DocId,
    run_id: RunId,
    scatters: &[VectorScatterSignature],
) -> Vec<FindingRecord> {
    let mut findings = Vec::new();
    let cap = scatters.len().min(256);

    for i in 0..cap {
        for j in (i + 1)..cap {
            let a = &scatters[i];
            let b = &scatters[j];
            let Some(m) = match_scatter_pair(a, b) else {
                continue;
            };

            let rmse_q16 = (m.bidir_rmse.clamp(0.0, 1.0) * 65_535.0).round() as u16;
            // Binary witness: b"VSCT" + page_a + page_b + matched_pts + total_pts + rmse_q16
            let mut witness = Vec::with_capacity(18);
            witness.extend_from_slice(b"VSCT");
            witness.extend_from_slice(&a.page_idx.to_le_bytes());
            witness.extend_from_slice(&b.page_idx.to_le_bytes());
            witness.extend_from_slice(&m.matched_pts.to_le_bytes());
            witness.extend_from_slice(&m.total_pts.to_le_bytes());
            witness.extend_from_slice(&rmse_q16.to_le_bytes());

            let qa = ((a.cloud_bbox[0].max(0.0).round() as u64) & 0x7ff) << 11
                | ((a.cloud_bbox[1].max(0.0).round() as u64) & 0x7ff);
            let qb = ((b.cloud_bbox[0].max(0.0).round() as u64) & 0x7ff) << 11
                | ((b.cloud_bbox[1].max(0.0).round() as u64) & 0x7ff);
            let sub_key =
                (u64::from(b.page_idx & 0xffff) << 44) | (qa << 22) | qb;

            let finding_id = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_VECTOR_SCATTER_REUSE,
                AnchorKind::Page,
                u64::from(a.page_idx),
                sub_key,
            );

            if let Ok(rec) = FindingRecord::new(
                finding_id,
                run_id,
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_VECTOR_SCATTER_REUSE,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                2,
                49_152,
                a.page_idx,
                a.cloud_bbox,
                SourceChannel::RawStreamBuf,
                0,
                0,
                witness,
            ) {
                findings.push(rec);
            }
        }
    }

    findings
}

// ============================================================================
// Shared Y-Axis Calibration & Vertical Bar Extraction (Detectors C & D)
// ============================================================================

#[derive(Copy, Clone, Debug)]
struct YAxisCalibration {
    /// Linear mapping `data_val = slope * y_pt + intercept`.
    /// Negative `slope` = top-down PDF coords (`y` increases downward); positive = bottom-up.
    slope: f64,
    intercept: f64,
    full_scale_range: f64,
    /// `y` coordinate of the bar baseline (`y = 0` when 0 is in range, else bottom panel edge).
    baseline_pt: f32,
    /// `true` when `min_tick_val == 0` and `y(0)` aligns within 4 pt of the bottom panel edge.
    zero_anchored_bottom: bool,
    /// `true` when axis ticks are `0..100` and `%` / percent cue is present on the y-axis.
    is_explicit_percent_0_100: bool,
}

impl YAxisCalibration {
    #[inline]
    fn is_top_down(&self) -> bool {
        self.slope < 0.0
    }

    #[inline]
    fn eval(&self, y_pt: f32) -> f64 {
        self.slope * f64::from(y_pt) + self.intercept
    }
}

/// Parses a single clean numeric token (optional leading `+`/`-`/`−`, optional trailing `%`).
/// Rejects tokens containing letters, asterisks, parentheses, comparators, or punctuation.
fn parse_clean_number_token(raw: &str) -> Option<(f64, bool)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 16 {
        return None;
    }
    let (core, has_pct) = match trimmed.strip_suffix('%') {
        Some(rest) => (rest.trim_end(), true),
        None => (trimmed, false),
    };
    if core.is_empty() {
        return None;
    }
    let (neg, unsigned) = if let Some(rest) = core.strip_prefix('\u{2212}') {
        (true, rest)
    } else if let Some(rest) = core.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = core.strip_prefix('+') {
        (false, rest)
    } else {
        (false, core)
    };
    if unsigned.is_empty() {
        return None;
    }

    let bytes = unsigned.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let mut seen_dot = false;
    let mut seen_exp = false;
    let mut prev_exp = false;
    let mut digits = 0usize;
    for &b in bytes {
        if b.is_ascii_digit() {
            digits += 1;
            prev_exp = false;
        } else if b == b'.' && !seen_dot && !seen_exp {
            seen_dot = true;
            prev_exp = false;
        } else if matches!(b, b'e' | b'E') && !seen_exp && digits > 0 {
            seen_exp = true;
            prev_exp = true;
        } else if matches!(b, b'+' | b'-') && prev_exp {
            prev_exp = false;
        } else {
            return None;
        }
    }
    if digits == 0 || prev_exp {
        return None;
    }
    let mag: f64 = unsigned.parse().ok()?;
    if !mag.is_finite() {
        return None;
    }
    let val = if neg { -mag } else { mag };
    Some((val, has_pct))
}

fn calibrate_panel_y_axis(
    base: &BaseSlab,
    safe_span_set: &HashSet<u32>,
    page_idx: u32,
    panel_bbox: [f32; 4],
) -> Option<YAxisCalibration> {
    let [x0, y0, x1, y1] = panel_bbox;
    let interior = [x0 + 4.0, y0 + 4.0, x1 - 4.0, y1 - 4.0];
    let left_strip = [x0 - 52.0, y0 - 8.0, x0 + 4.0, y1 + 8.0];
    let label_strip = [x0 - 90.0, y0 - 12.0, x0 + 4.0, y1 + 12.0];

    let spans = base.spans();
    let text_buf = base.text_buf();
    let mut raw_ticks: Vec<(f64, f64, bool)> = Vec::new(); // (y_center, val, has_pct)

    for sid in base.query_spans_in_bbox(page_idx, left_strip) {
        if !safe_span_set.contains(&sid) {
            continue;
        }
        let Some(sp) = spans.get(sid as usize) else {
            continue;
        };
        let sb = normalize_bbox(sp.bbox);
        let scx = 0.5 * (sb[0] + sb[2]);
        let scy = 0.5 * (sb[1] + sb[3]);
        if interior[0] < interior[2]
            && interior[1] < interior[3]
            && bbox_contains_point(interior, scx, scy)
        {
            continue;
        }
        let s = sp.byte_start as usize;
        let e = sp.byte_end as usize;
        let Some(bytes) = text_buf.get(s..e) else {
            continue;
        };
        let Ok(txt) = core::str::from_utf8(bytes) else {
            continue;
        };
        if let Some((val, has_pct)) = parse_clean_number_token(txt) {
            raw_ticks.push((f64::from(scy), val, has_pct));
        }
    }

    // Deduplicate ticks at nearly identical y_center (keep first).
    raw_ticks.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut ticks: Vec<(f64, f64, bool)> = Vec::new();
    for t in raw_ticks {
        if ticks.last().is_some_and(|prev| (prev.0 - t.0).abs() < 3.0) {
            continue;
        }
        ticks.push(t);
    }
    if ticks.len() < 3 {
        return None;
    }

    // Fit OLS over all ticks first; if contaminated by a stray non-tick digit, select the largest
    // collinear subset of >= 3 ticks with R^2 >= 0.999.
    let fit_subset = |sub: &[(f64, f64, bool)]| -> Option<(f64, f64, f64)> {
        if sub.len() < 3 {
            return None;
        }
        let ys: Vec<f64> = sub.iter().map(|t| t.0).collect();
        let vs: Vec<f64> = sub.iter().map(|t| t.1).collect();
        let (slope, intercept, r2, _, _) = fit_ols_1d(&ys, &vs)?;
        if r2 >= 0.999 && slope.abs() > 1e-6 {
            Some((slope, intercept, r2))
        } else {
            None
        }
    };

    let (used_ticks, slope, intercept) = if let Some((s, b, _)) = fit_subset(&ticks) {
        (ticks, s, b)
    } else if ticks.len() >= 4 && ticks.len() <= 24 {
        let mut best_sub: Vec<(f64, f64, bool)> = Vec::new();
        let mut best_fit: Option<(f64, f64, f64)> = None;
        for i in 0..ticks.len() {
            for j in (i + 1)..ticks.len() {
                let dy = ticks[j].0 - ticks[i].0;
                let dv = ticks[j].1 - ticks[i].1;
                if dy.abs() < 4.0 || dv.abs() < 1e-9 {
                    continue;
                }
                let s_cand = dv / dy;
                let b_cand = ticks[i].1 - s_cand * ticks[i].0;
                let range_est = dv.abs().max(1.0);
                let inliers: Vec<(f64, f64, bool)> = ticks
                    .iter()
                    .copied()
                    .filter(|t| (t.1 - (s_cand * t.0 + b_cand)).abs() <= 0.015 * range_est)
                    .collect();
                if inliers.len() > best_sub.len()
                    && let Some(fit) = fit_subset(&inliers)
                {
                    best_sub = inliers;
                    best_fit = Some(fit);
                }
            }
        }
        let (s, b, _) = best_fit?;
        (best_sub, s, b)
    } else {
        return None;
    };

    let mut min_val = f64::INFINITY;
    let mut max_val = f64::NEG_INFINITY;
    let mut any_pct_tick = false;
    for &(_, v, pct) in &used_ticks {
        min_val = min_val.min(v);
        max_val = max_val.max(v);
        any_pct_tick |= pct;
    }
    let full_scale_range = max_val - min_val;
    if full_scale_range <= 1e-6 || !full_scale_range.is_finite() {
        return None;
    }

    let bottom_edge_pt = if slope < 0.0 { y1 } else { y0 };
    let (baseline_pt, zero_anchored_bottom) = if min_val <= 1e-6 && max_val >= -1e-6 {
        let y_zero = (-intercept / slope) as f32;
        let is_zero_min = min_val.abs() <= 1e-6;
        let near_bottom = (y_zero - bottom_edge_pt).abs() <= 4.0;
        (y_zero, is_zero_min && near_bottom)
    } else {
        (bottom_edge_pt, false)
    };

    // Detect explicit percentage axis cues in left y-axis label strip.
    let mut has_pct_axis_cue = any_pct_tick;
    if !has_pct_axis_cue {
        for sid in base.query_spans_in_bbox(page_idx, label_strip) {
            if !safe_span_set.contains(&sid) {
                continue;
            }
            let Some(sp) = spans.get(sid as usize) else {
                continue;
            };
            let s = sp.byte_start as usize;
            let e = sp.byte_end as usize;
            if let Some(bytes) = text_buf.get(s..e)
                && let Ok(txt) = core::str::from_utf8(bytes)
            {
                let lc = txt.to_ascii_lowercase();
                if lc.contains('%') || lc.contains("percent") {
                    has_pct_axis_cue = true;
                    break;
                }
            }
        }
    }

    let is_explicit_percent_0_100 =
        min_val.abs() <= 1e-6 && (max_val - 100.0).abs() <= 1e-3 && has_pct_axis_cue;

    Some(YAxisCalibration {
        slope,
        intercept,
        full_scale_range,
        baseline_pt,
        zero_anchored_bottom,
        is_explicit_percent_0_100,
    })
}

#[derive(Copy, Clone, Debug)]
struct VerticalBar {
    bbox: [f32; 4],
    cx: f32,
    width: f32,
    height: f32,
    y_top: f32,
}

fn extract_panel_bars(
    panel_bbox: [f32; 4],
    page_prims: &[&VectorPrimitiveRec],
    legend_boxes: &[[f32; 4]],
    cal: Option<&YAxisCalibration>,
) -> Vec<VerticalBar> {
    let (pw, ph) = bbox_width_height(panel_bbox);
    let top_down = cal.is_none_or(YAxisCalibration::is_top_down);
    // Allow bars to slightly overshoot top edge (e.g. >100% bar distortion).
    let bar_region = if top_down {
        [
            panel_bbox[0] - 2.0,
            panel_bbox[1] - 32.0,
            panel_bbox[2] + 2.0,
            panel_bbox[3] + 4.0,
        ]
    } else {
        [
            panel_bbox[0] - 2.0,
            panel_bbox[1] - 4.0,
            panel_bbox[2] + 2.0,
            panel_bbox[3] + 32.0,
        ]
    };

    let mut raw_bars: Vec<VerticalBar> = Vec::new();
    for &p in page_prims {
        if p.prim_kind != PRIM_RECT || !p.coords.iter().all(|v| v.is_finite()) {
            continue;
        }
        let nb = normalize_bbox(p.coords);
        let (w, h) = bbox_width_height(nb);
        if !(4.0..=80.0).contains(&w) || h < 2.0 {
            continue;
        }
        if w >= 0.90 * pw && h >= 0.90 * ph {
            continue;
        }
        let fill_a = unpack_rgba(p.rgba_fill)[3];
        let has_fill = p.rgba_fill != 0 && fill_a >= 64 && !is_opaque_white_fill(p.rgba_fill);
        let has_white_stroked_bar =
            is_opaque_white_fill(p.rgba_fill) && has_visible_nonwhite_stroke(p.rgba_stroke);
        if !has_fill && !has_white_stroked_bar {
            continue;
        }
        let cx = 0.5 * (nb[0] + nb[2]);
        let cy = 0.5 * (nb[1] + nb[3]);
        if !bbox_contains_point(bar_region, cx, cy) {
            continue;
        }
        if legend_boxes
            .iter()
            .any(|lb| bbox_contains_point(expand_bbox(*lb, 1.5), cx, cy))
        {
            continue;
        }

        let (y_base, y_top) = if top_down {
            (nb[3], nb[1])
        } else {
            (nb[1], nb[3])
        };
        if let Some(c) = cal
            && (y_base - c.baseline_pt).abs() > 2.5
        {
            continue;
        }

        // Dedup coincident fill+stroke passes.
        if raw_bars
            .iter()
            .any(|b| (b.bbox[0] - nb[0]).abs() <= 1.5 && (b.bbox[2] - nb[2]).abs() <= 1.5 && (b.y_top - y_top).abs() <= 1.5)
        {
            continue;
        }
        raw_bars.push(VerticalBar {
            bbox: nb,
            cx,
            width: w,
            height: h,
            y_top,
        });
    }

    if raw_bars.len() < 3 {
        return raw_bars;
    }
    let mut widths: Vec<f32> = raw_bars.iter().map(|b| b.width).collect();
    widths.sort_by(f32::total_cmp);
    let med_w = widths[widths.len() / 2];
    raw_bars
        .into_iter()
        .filter(|b| b.width >= 0.5 * med_w && b.width <= 1.5 * med_w)
        .collect()
}

// ============================================================================
// C. Fabricated / Impossible Vector Error-Bar Geometry (605)
// ============================================================================

#[derive(Copy, Clone, Debug)]
struct DetectedErrorBar {
    y_lo: f32,
    y_hi: f32,
    len: f32,
    mid_y: f32,
    bar_height: Option<f32>,
    bbox: [f32; 4],
}

/// Scans one verified Cartesian panel for fabricated constant-length error bars across varied
/// groups and baseline-breaching error bars on zero-anchored non-negative axes
/// (`DETECTOR_VECTOR_ERRORBAR_ANOMALY = 605`).
#[must_use]
pub(crate) fn scan_panel_errorbar_anomalies(
    base: &BaseSlab,
    safe_span_set: &HashSet<u32>,
    run_id: RunId,
    page_idx: u32,
    panel_bbox: [f32; 4],
    page_prims: &[&VectorPrimitiveRec],
    legend_boxes: &[[f32; 4]],
) -> Vec<FindingRecord> {
    let (pw, ph) = bbox_width_height(panel_bbox);
    if pw < 30.0 || ph < 20.0 {
        return Vec::new();
    }

    let cal = calibrate_panel_y_axis(base, safe_span_set, page_idx, panel_bbox);
    let bars = extract_panel_bars(panel_bbox, page_prims, legend_boxes, cal.as_ref());

    // Expand vertically to catch baseline-breaching stems extending outside panel_bbox.
    let stem_region = [
        panel_bbox[0] + 2.5,
        panel_bbox[1] - 24.0,
        panel_bbox[2] - 2.5,
        panel_bbox[3] + 24.0,
    ];
    let cap_region = expand_bbox(panel_bbox, 28.0);

    let mut raw_stems: Vec<(f32, f32, f32)> = Vec::new(); // (x, y_lo, y_hi)
    let mut h_caps: Vec<(f32, f32, f32)> = Vec::new(); // (cx, y, width)

    for &p in page_prims {
        if p.prim_kind != PRIM_LINE || !p.coords.iter().all(|v| v.is_finite()) {
            continue;
        }
        if !has_visible_nonwhite_stroke(p.rgba_stroke) {
            continue;
        }
        let nb = normalize_bbox(p.coords);
        let (w, h) = bbox_width_height(nb);
        let cx = 0.5 * (nb[0] + nb[2]);
        let cy = 0.5 * (nb[1] + nb[3]);
        if legend_boxes
            .iter()
            .any(|lb| bbox_contains_point(expand_bbox(*lb, 1.5), cx, cy))
        {
            continue;
        }

        if w <= 1.5 && h >= 1.5 && h < 0.85 * ph && bbox_contains_point(stem_region, cx, cy) {
            raw_stems.push((cx, nb[1], nb[3]));
        } else if h <= 1.5
            && (2.0..=30.0).contains(&w)
            && bbox_contains_point(cap_region, cx, cy)
        {
            h_caps.push((cx, cy, w));
        }
    }

    // Merge collinear contiguous vertical stem segments at the same x (within 1.0 pt)
    // so two-piece upper+lower error stems form a single full error bar.
    raw_stems.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
    let mut merged_stems: Vec<(f32, f32, f32)> = Vec::new();
    for (x, y0, y1) in raw_stems {
        if let Some(prev) = merged_stems.last_mut()
            && (prev.0 - x).abs() <= 1.0
            && y0 <= prev.2 + 1.5
        {
            prev.1 = prev.1.min(y0);
            prev.2 = prev.2.max(y1);
        } else {
            merged_stems.push((x, y0, y1));
        }
    }

    let mut error_bars: Vec<DetectedErrorBar> = Vec::new();
    for (x, y_lo, y_hi) in merged_stems {
        let len = y_hi - y_lo;
        if len < 2.0 {
            continue;
        }
        let has_cap = h_caps.iter().any(|&(cap_cx, cap_y, _)| {
            (cap_cx - x).abs() <= 3.0
                && ((cap_y - y_lo).abs() <= 3.0 || (cap_y - y_hi).abs() <= 3.0)
        });
        let matched_bar = bars.iter().find(|b| {
            (b.cx - x).abs() <= 3.0 && b.y_top >= y_lo - 3.0 && b.y_top <= y_hi + 3.0
        });

        if !has_cap && matched_bar.is_none() {
            continue;
        }
        error_bars.push(DetectedErrorBar {
            y_lo,
            y_hi,
            len,
            mid_y: 0.5 * (y_lo + y_hi),
            bar_height: matched_bar.map(|b| b.height),
            bbox: [x - 2.0, y_lo, x + 2.0, y_hi],
        });
    }

    let doc_id = base.doc_id();
    let mut findings = Vec::new();

    // --- Anomaly 1: >= 6 identical-length error bars across varied groups ---
    if error_bars.len() >= 6 {
        let mut min_len = f64::INFINITY;
        let mut max_len = f64::NEG_INFINITY;
        let mut sum_len = 0.0_f64;
        let mut min_mid = f32::INFINITY;
        let mut max_mid = f32::NEG_INFINITY;
        for eb in &error_bars {
            let l = f64::from(eb.len);
            min_len = min_len.min(l);
            max_len = max_len.max(l);
            sum_len += l;
            min_mid = min_mid.min(eb.mid_y);
            max_mid = max_mid.max(eb.mid_y);
        }
        let n_f = error_bars.len() as f64;
        let mean_len = sum_len / n_f;
        let var_len = error_bars
            .iter()
            .map(|eb| {
                let d = f64::from(eb.len) - mean_len;
                d * d
            })
            .sum::<f64>()
            / n_f;
        let std_len = var_len.sqrt();
        let cv_len = if mean_len > 1e-6 {
            std_len / mean_len
        } else {
            1.0
        };

        let mid_span = max_mid - min_mid;
        // Also exclude fixed-percentage error bars where `err_len / bar_height` is constant.
        let ratios: Vec<f64> = error_bars
            .iter()
            .filter_map(|eb| {
                eb.bar_height
                    .filter(|&bh| bh >= 2.0)
                    .map(|bh| f64::from(eb.len) / f64::from(bh))
            })
            .collect();
        let is_fixed_percentage = if ratios.len() >= 6 {
            let rm = ratios.iter().sum::<f64>() / (ratios.len() as f64);
            let rs = (ratios
                .iter()
                .map(|&r| (r - rm) * (r - rm))
                .sum::<f64>()
                / (ratios.len() as f64))
                .sqrt();
            rm > 1e-6 && (rs / rm) < 0.02
        } else {
            false
        };

        if (max_len - min_len) <= 0.15
            && cv_len < 0.005
            && mid_span >= 0.25 * ph
            && !is_fixed_percentage
        {
            let mut union = [f32::INFINITY, f32::INFINITY, f32::NEG_INFINITY, f32::NEG_INFINITY];
            for eb in &error_bars {
                union[0] = union[0].min(eb.bbox[0]);
                union[1] = union[1].min(eb.bbox[1]);
                union[2] = union[2].max(eb.bbox[2]);
                union[3] = union[3].max(eb.bbox[3]);
            }

            let mut witness = Vec::with_capacity(16);
            witness.extend_from_slice(b"VERR");
            witness.push(1u8); // mode 1: constant-length error bars
            witness.extend_from_slice(&page_idx.to_le_bytes());
            witness.extend_from_slice(&(error_bars.len() as u16).to_le_bytes());
            witness.extend_from_slice(&((mean_len * 256.0).clamp(0.0, 65_535.0).round() as u16).to_le_bytes());
            witness.extend_from_slice(
                &(((mid_span / ph).clamp(0.0, 1.0) * 65_535.0).round() as u16).to_le_bytes(),
            );

            let ptag = ((panel_bbox[0].max(0.0).round() as u64) & 0xffff) << 16
                | ((panel_bbox[1].max(0.0).round() as u64) & 0xffff);
            let sub_key = (1u64 << 48) | ptag;
            let finding_id = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_VECTOR_ERRORBAR_ANOMALY,
                AnchorKind::Page,
                u64::from(page_idx),
                sub_key,
            );

            if let Ok(rec) = FindingRecord::new(
                finding_id,
                run_id,
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_VECTOR_ERRORBAR_ANOMALY,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                2,
                45_875,
                page_idx,
                union,
                SourceChannel::RawStreamBuf,
                0,
                0,
                witness,
            ) {
                findings.push(rec);
            }
        }
    }

    // --- Anomaly 2: Baseline-breaching error bars on zero-anchored non-negative axes ---
    if let Some(c) = cal
        && c.zero_anchored_bottom
        && bars.len() >= 3
    {
        let all_bars_above_zero = bars.iter().all(|b| {
            if c.is_top_down() {
                b.y_top < c.baseline_pt - 0.5
            } else {
                b.y_top > c.baseline_pt + 0.5
            }
        });
        if all_bars_above_zero {
            let mut breaching: Vec<(DetectedErrorBar, f32)> = Vec::new();
            for &eb in &error_bars {
                let breach_pt = if c.is_top_down() {
                    eb.y_hi - c.baseline_pt
                } else {
                    c.baseline_pt - eb.y_lo
                };
                if breach_pt > 4.0 {
                    breaching.push((eb, breach_pt));
                }
            }
            if !breaching.is_empty() {
                let mut union =
                    [f32::INFINITY, f32::INFINITY, f32::NEG_INFINITY, f32::NEG_INFINITY];
                let mut max_breach = 0.0_f32;
                for &(eb, bpt) in &breaching {
                    union[0] = union[0].min(eb.bbox[0]);
                    union[1] = union[1].min(eb.bbox[1]);
                    union[2] = union[2].max(eb.bbox[2]);
                    union[3] = union[3].max(eb.bbox[3]);
                    max_breach = max_breach.max(bpt);
                }

                let mut witness = Vec::with_capacity(14);
                witness.extend_from_slice(b"VERR");
                witness.push(2u8); // mode 2: baseline-breaching error bar
                witness.extend_from_slice(&page_idx.to_le_bytes());
                witness.extend_from_slice(&(breaching.len() as u16).to_le_bytes());
                witness.extend_from_slice(
                    &((max_breach * 256.0).clamp(0.0, 65_535.0).round() as u16).to_le_bytes(),
                );

                let ptag = ((panel_bbox[0].max(0.0).round() as u64) & 0xffff) << 16
                    | ((panel_bbox[1].max(0.0).round() as u64) & 0xffff);
                let sub_key = (2u64 << 48) | ptag;
                let finding_id = FindingId::derive(
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_VECTOR_ERRORBAR_ANOMALY,
                    AnchorKind::Page,
                    u64::from(page_idx),
                    sub_key,
                );

                if let Ok(rec) = FindingRecord::new(
                    finding_id,
                    run_id,
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_VECTOR_ERRORBAR_ANOMALY,
                    EpistemicClass::AdvisoryReview,
                    VerdictKind::Inconsistent,
                    UndecidableReason::None,
                    2,
                    45_875,
                    page_idx,
                    union,
                    SourceChannel::RawStreamBuf,
                    0,
                    0,
                    witness,
                ) {
                    findings.push(rec);
                }
            }
        }
    }

    findings
}

// ============================================================================
// D. Vector Bar-Chart Height vs Axis Calibration & Data-Label Mismatch (606)
// ============================================================================

/// Scans one verified Cartesian panel for bar heights that disagree with numeric data labels
/// sitting immediately above the bar (> 8% full-scale distortion) or bars extending > 103% on
/// an explicit 0..100% y-axis (`DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH = 606`).
#[must_use]
pub(crate) fn scan_panel_bar_height_mismatches(
    base: &BaseSlab,
    safe_span_set: &HashSet<u32>,
    run_id: RunId,
    page_idx: u32,
    panel_bbox: [f32; 4],
    page_prims: &[&VectorPrimitiveRec],
    legend_boxes: &[[f32; 4]],
) -> Vec<FindingRecord> {
    let Some(cal) = calibrate_panel_y_axis(base, safe_span_set, page_idx, panel_bbox) else {
        return Vec::new();
    };
    let bars = extract_panel_bars(panel_bbox, page_prims, legend_boxes, Some(&cal));
    if bars.len() < 3 {
        return Vec::new();
    }

    let spans = base.spans();
    let text_buf = base.text_buf();
    let doc_id = base.doc_id();
    let mut findings = Vec::new();
    let mut emitted_bar_keys: HashMap<u64, ()> = HashMap::new();

    for bar in &bars {
        let calibrated_val = cal.eval(bar.y_top);
        if !calibrated_val.is_finite() {
            continue;
        }

        // 1. Check numeric value label immediately above bar top (within 18 pt vertically,
        // horizontally centered over bar width).
        let x_half = (0.65 * bar.width).max(6.0);
        let probe = if cal.is_top_down() {
            [
                bar.cx - x_half,
                bar.y_top - 18.0,
                bar.cx + x_half,
                bar.y_top + 1.0,
            ]
        } else {
            [
                bar.cx - x_half,
                bar.y_top - 1.0,
                bar.cx + x_half,
                bar.y_top + 18.0,
            ]
        };

        let mut closest_label: Option<(f32, f64)> = None;
        for sid in base.query_spans_in_bbox(page_idx, probe) {
            if !safe_span_set.contains(&sid) {
                continue;
            }
            let Some(sp) = spans.get(sid as usize) else {
                continue;
            };
            let sb = normalize_bbox(sp.bbox);
            let scx = 0.5 * (sb[0] + sb[2]);
            let scy = 0.5 * (sb[1] + sb[3]);
            // Exclude left-axis tick strip.
            if scx <= panel_bbox[0] + 2.0 {
                continue;
            }
            if (scx - bar.cx).abs() > x_half {
                continue;
            }
            let vdist = if cal.is_top_down() {
                bar.y_top - scy
            } else {
                scy - bar.y_top
            };
            if !(-1.0..=18.0).contains(&vdist) {
                continue;
            }
            let s = sp.byte_start as usize;
            let e = sp.byte_end as usize;
            let Some(bytes) = text_buf.get(s..e) else {
                continue;
            };
            let Ok(txt) = core::str::from_utf8(bytes) else {
                continue;
            };
            if let Some((val, _)) = parse_clean_number_token(txt) {
                let d_abs = vdist.abs();
                if closest_label.is_none_or(|(best_d, _)| d_abs < best_d) {
                    closest_label = Some((d_abs, val));
                }
            }
        }

        let mut flagged_this_bar = false;
        if let Some((_, label_val)) = closest_label {
            let rel_err = (label_val - calibrated_val).abs() / cal.full_scale_range;
            if rel_err > 0.08 {
                let rel_err_q16 = (rel_err.clamp(0.0, 1.0) * 65_535.0).round() as u16;
                // Binary witness: b"VBAR" + page_idx + label_f32 + calibrated_f32 + rel_err_q16
                let mut witness = Vec::with_capacity(18);
                witness.extend_from_slice(b"VBAR");
                witness.extend_from_slice(&page_idx.to_le_bytes());
                witness.extend_from_slice(&(label_val as f32).to_le_bytes());
                witness.extend_from_slice(&(calibrated_val as f32).to_le_bytes());
                witness.extend_from_slice(&rel_err_q16.to_le_bytes());

                let sub_key = (1u64 << 48)
                    | (((bar.cx.max(0.0).round() as u64) & 0xffff) << 16)
                    | ((bar.y_top.max(0.0).round() as u64) & 0xffff);
                if emitted_bar_keys.insert(sub_key, ()).is_none() {
                    let finding_id = FindingId::derive(
                        ScopeKind::Document,
                        doc_id.0,
                        DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH,
                        AnchorKind::Page,
                        u64::from(page_idx),
                        sub_key,
                    );
                    if let Ok(rec) = FindingRecord::new(
                        finding_id,
                        run_id,
                        ScopeKind::Document,
                        doc_id.0,
                        DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH,
                        EpistemicClass::AdvisoryReview,
                        VerdictKind::Inconsistent,
                        UndecidableReason::None,
                        2,
                        49_152,
                        page_idx,
                        bar.bbox,
                        SourceChannel::RawStreamBuf,
                        0,
                        0,
                        witness,
                    ) {
                        findings.push(rec);
                        flagged_this_bar = true;
                    }
                }
            }
        }

        // 2. Explicit 0..100% y-axis overshoot (> 103%).
        if !flagged_this_bar && cal.is_explicit_percent_0_100 && calibrated_val > 103.0 {
            let rel_err = (calibrated_val - 100.0) / 100.0;
            let rel_err_q16 = (rel_err.clamp(0.0, 1.0) * 65_535.0).round() as u16;
            let mut witness = Vec::with_capacity(18);
            witness.extend_from_slice(b"VBAR");
            witness.extend_from_slice(&page_idx.to_le_bytes());
            witness.extend_from_slice(&100.0_f32.to_le_bytes());
            witness.extend_from_slice(&(calibrated_val as f32).to_le_bytes());
            witness.extend_from_slice(&rel_err_q16.to_le_bytes());

            let sub_key = (2u64 << 48)
                | (((bar.cx.max(0.0).round() as u64) & 0xffff) << 16)
                | ((bar.y_top.max(0.0).round() as u64) & 0xffff);
            if emitted_bar_keys.insert(sub_key, ()).is_none() {
                let finding_id = FindingId::derive(
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH,
                    AnchorKind::Page,
                    u64::from(page_idx),
                    sub_key,
                );
                if let Ok(rec) = FindingRecord::new(
                    finding_id,
                    run_id,
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH,
                    EpistemicClass::AdvisoryReview,
                    VerdictKind::Inconsistent,
                    UndecidableReason::None,
                    2,
                    49_152,
                    page_idx,
                    bar.bbox,
                    SourceChannel::RawStreamBuf,
                    0,
                    0,
                    witness,
                ) {
                    findings.push(rec);
                }
            }
        }
    }

    findings
}

// ============================================================================
// Direct-Oracle Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::error::Error;

    use ns_core::flags::BLOCK_KIND_BODY;
    use ns_core::ids::{DocId, RunId};
    use ns_core::slab::{
        BaseSlab, BaseSlabInput, BlockRec, DocView, PageRec, SpanRec, VectorPrimitiveRec,
        decode_base_slab, encode_base_slab,
    };
    use ns_core::verdict::{EpistemicClass, VerdictKind};

    use crate::vector::profiles::{PRIM_LINE, PRIM_MARKER_XOBJ, PRIM_RECT};
    use crate::vector::reuse_and_charts::{
        build_curve_signature, build_scatter_signature, match_curve_pair, match_scatter_pair,
    };
    use crate::vector::{
        DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH, DETECTOR_VECTOR_CURVE_REUSE,
        DETECTOR_VECTOR_ERRORBAR_ANOMALY, DETECTOR_VECTOR_SCATTER_REUSE, VectorAuditConfig,
        audit_vector_document,
    };

    const BLACK: u32 = 0x0000_00ff;
    const BLUE: u32 = 0x1f77_b4ff;
    const ORANGE: u32 = 0xff7f_0eff;

    struct SyntheticDocBuilder {
        text_buf: Vec<u8>,
        pages: Vec<PageRec>,
        blocks: Vec<BlockRec>,
        spans: Vec<SpanRec>,
        vector_prims: Vec<VectorPrimitiveRec>,
    }

    impl SyntheticDocBuilder {
        fn new(num_pages: u32) -> Self {
            let pages = (0..num_pages)
                .map(|page_idx| PageRec {
                    page_idx,
                    span_start: 0,
                    span_end: 0,
                    interval_start: 0,
                    interval_end: 0,
                    page_flags: 0,
                    width_pt: 612.0,
                    height_pt: 792.0,
                    rotation_deg: 0,
                    _reserved: 0,
                })
                .collect();
            let blocks = (0..num_pages)
                .map(|page_idx| BlockRec {
                    block_id: page_idx,
                    parent_block_id: u32::MAX,
                    page_idx,
                    byte_start: 0,
                    byte_end: 0,
                    bbox: [0.0, 0.0, 612.0, 792.0],
                    block_kind: BLOCK_KIND_BODY,
                    source_enum: 0,
                    _reserved: [0, 0],
                })
                .collect();
            Self {
                text_buf: Vec::new(),
                pages,
                blocks,
                spans: Vec::new(),
                vector_prims: Vec::new(),
            }
        }

        fn add_span(&mut self, page_idx: u32, bbox: [f32; 4], text: &str) {
            let start = self.text_buf.len() as u32;
            self.text_buf.extend_from_slice(text.as_bytes());
            let end = self.text_buf.len() as u32;
            self.text_buf.push(b' ');
            let sid = self.spans.len() as u32;
            self.spans.push(SpanRec {
                span_id: sid,
                block_id: page_idx,
                page_idx,
                byte_start: start,
                byte_end: end,
                raw_start: start,
                raw_end: end,
                ocr_start: 0,
                ocr_end: 0,
                font_id: 0,
                rgba: BLACK,
                prov_flags: 0,
                bbox,
                font_pt: 9.0,
                render_mode: 0,
                script_role: 0,
                _reserved: [0, 0],
            });
        }

        fn add_panel_with_y_ticks(
            &mut self,
            page_idx: u32,
            panel: [f32; 4],
            ticks: &[(f32, &str)],
        ) {
            // Outer stroked panel frame
            self.vector_prims.push(VectorPrimitiveRec {
                page_idx,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 4,
                _reserved: [0, 0],
                rgba_stroke: BLACK,
                rgba_fill: 0,
                coords: panel,
            });
            for &(y, label) in ticks {
                self.add_span(
                    page_idx,
                    [panel[0] - 28.0, y - 4.0, panel[0] - 4.0, y + 4.0],
                    label,
                );
            }
        }

        fn add_polyline(&mut self, page_idx: u32, rgba_stroke: u32, pts: &[[f32; 2]]) {
            for seg in pts.windows(2) {
                self.vector_prims.push(VectorPrimitiveRec {
                    page_idx,
                    fig_id: u32::MAX,
                    prim_kind: PRIM_LINE,
                    coord_decimals: 4,
                    _reserved: [0, 0],
                    rgba_stroke,
                    rgba_fill: 0,
                    coords: [seg[0][0], seg[0][1], seg[1][0], seg[1][1]],
                });
            }
        }

        fn add_rect(&mut self, page_idx: u32, bbox: [f32; 4], fill: u32, stroke: u32) {
            self.vector_prims.push(VectorPrimitiveRec {
                page_idx,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 4,
                _reserved: [0, 0],
                rgba_stroke: stroke,
                rgba_fill: fill,
                coords: bbox,
            });
        }

        fn add_line(&mut self, page_idx: u32, coords: [f32; 4], stroke: u32) {
            self.vector_prims.push(VectorPrimitiveRec {
                page_idx,
                fig_id: u32::MAX,
                prim_kind: PRIM_LINE,
                coord_decimals: 4,
                _reserved: [0, 0],
                rgba_stroke: stroke,
                rgba_fill: 0,
                coords,
            });
        }

        fn add_scatter_marker(&mut self, page_idx: u32, cx: f32, cy: f32, fill: u32) {
            self.vector_prims.push(VectorPrimitiveRec {
                page_idx,
                fig_id: u32::MAX,
                prim_kind: PRIM_RECT,
                coord_decimals: 4,
                _reserved: [0, 0],
                rgba_stroke: 0,
                rgba_fill: fill,
                coords: [cx - 2.0, cy - 2.0, cx + 2.0, cy + 2.0],
            });
            self.vector_prims.push(VectorPrimitiveRec {
                page_idx,
                fig_id: u32::MAX,
                prim_kind: PRIM_MARKER_XOBJ,
                coord_decimals: 4,
                _reserved: [0, 0],
                rgba_stroke: 0,
                rgba_fill: 0,
                coords: [cx - 2.0, cy - 2.0, cx + 2.0, cy + 2.0],
            });
        }

        fn build(mut self) -> Result<BaseSlab, Box<dyn Error>> {
            self.spans.sort_by_key(|s| s.page_idx);
            for (idx, sp) in self.spans.iter_mut().enumerate() {
                sp.span_id = idx as u32;
            }
            for page in &mut self.pages {
                let start = self
                    .spans
                    .partition_point(|s| s.page_idx < page.page_idx) as u32;
                let end = self
                    .spans
                    .partition_point(|s| s.page_idx <= page.page_idx) as u32;
                page.span_start = start;
                page.span_end = end;
            }
            let input = BaseSlabInput {
                doc_id: 42,
                content_blake3: [7u8; 32],
                text_buf: self.text_buf,
                pages: self.pages,
                blocks: self.blocks,
                spans: self.spans,
                vector_prims: self.vector_prims,
                ..BaseSlabInput::default()
            };
            let encoded = encode_base_slab(&input)?;
            let slab = decode_base_slab(&encoded)?;
            Ok(slab)
        }
    }

    fn complex_trace(x0: f32, y0: f32, w: f32, h: f32, phase: f32) -> Vec<[f32; 2]> {
        (0..40)
            .map(|i| {
                let t = (i as f32) / 39.0;
                let y_norm = 0.5
                    + 0.28 * (3.5 * std::f32::consts::PI * t + phase).sin()
                    + 0.18 * (7.2 * std::f32::consts::PI * t - 0.5 * phase).cos();
                [x0 + t * w, y0 + (1.0 - y_norm) * h]
            })
            .collect()
    }

    #[test]
    fn oracle_curve_reuse_tp_and_clean_controls() -> Result<(), Box<dyn Error>> {
        // TP: shifted & anisotropically rescaled copy of a complex curve in a second panel.
        let mut b = SyntheticDocBuilder::new(2);
        let panel_a = [60.0, 100.0, 260.0, 260.0];
        let panel_b = [320.0, 120.0, 560.0, 240.0];
        b.add_panel_with_y_ticks(0, panel_a, &[(100.0, "100"), (180.0, "50"), (260.0, "0")]);
        b.add_panel_with_y_ticks(1, panel_b, &[(120.0, "10"), (180.0, "5"), (240.0, "0")]);

        let curve_a = complex_trace(70.0, 115.0, 180.0, 130.0, 0.2);
        let curve_b: Vec<[f32; 2]> = curve_a
            .iter()
            .map(|p| [330.0 + (p[0] - 70.0) * 1.2, 130.0 + (p[1] - 115.0) * 0.72])
            .collect();
        b.add_polyline(0, BLUE, &curve_a);
        b.add_polyline(1, ORANGE, &curve_b);

        let slab = b.build()?;
        let view = DocView::try_new(&slab, None, None)?;
        let report = audit_vector_document(&view, &VectorAuditConfig { run_id: RunId(1), ..Default::default() });
        assert_eq!(report.curve_signatures.len(), 2);
        let reuse: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.detector_id == DETECTOR_VECTOR_CURVE_REUSE)
            .collect();
        assert_eq!(reuse.len(), 1);
        assert_eq!(reuse[0].epistemic_class, EpistemicClass::AdvisoryReview);
        assert_eq!(reuse[0].verdict, VerdictKind::Inconsistent);
        assert_eq!(&reuse[0].witness_blob[..4], b"VCRV");

        // Also test horizontal-mirror and vertical-flip direct matches via `match_curve_pair`.
        let mirrored: Vec<[f32; 2]> = curve_a
            .iter()
            .map(|p| [250.0 - (p[0] - 70.0), p[1]])
            .collect();
        let vflipped: Vec<[f32; 2]> = curve_a
            .iter()
            .map(|p| [p[0], 245.0 - (p[1] - 115.0)])
            .collect();
        let sig_a = build_curve_signature(DocId(1), 0, panel_a, &curve_a)
            .ok_or("expected valid curve A")?;
        let sig_m = build_curve_signature(DocId(2), 0, panel_a, &mirrored)
            .ok_or("expected valid mirrored curve")?;
        let sig_v = build_curve_signature(DocId(3), 0, panel_a, &vflipped)
            .ok_or("expected valid vflipped curve")?;
        let mm = match_curve_pair(&sig_a, &sig_m).ok_or("expected h-mirror match")?;
        assert_eq!(mm.flip_mode, 1);
        let mv = match_curve_pair(&sig_a, &sig_v).ok_or("expected v-flip match")?;
        assert_eq!(mv.flip_mode, 2);

        // Negative control: distinct curves + straight lines + simple parabola -> 0 FP.
        let mut clean = SyntheticDocBuilder::new(1);
        let p1 = [60.0, 100.0, 260.0, 260.0];
        let p2 = [320.0, 100.0, 520.0, 260.0];
        clean.add_panel_with_y_ticks(0, p1, &[(100.0, "10"), (180.0, "5"), (260.0, "0")]);
        clean.add_panel_with_y_ticks(0, p2, &[(100.0, "10"), (180.0, "5"), (260.0, "0")]);

        // Straight lines in both panels (must be rejected by complexity gate).
        let line1: Vec<[f32; 2]> = (0..20)
            .map(|i| [70.0 + (i as f32) * 9.0, 240.0 - (i as f32) * 6.0])
            .collect();
        let line2: Vec<[f32; 2]> = (0..20)
            .map(|i| [330.0 + (i as f32) * 9.0, 240.0 - (i as f32) * 6.0])
            .collect();
        clean.add_polyline(0, BLACK, &line1);
        clean.add_polyline(0, BLACK, &line2);

        // Two genuinely distinct complex traces.
        let c1 = complex_trace(70.0, 115.0, 180.0, 130.0, 0.0);
        let c2: Vec<[f32; 2]> = (0..40)
            .map(|i| {
                let t = (i as f32) / 39.0;
                let y_norm = 0.5
                    + 0.30 * (5.2 * std::f32::consts::PI * t + 1.1).cos()
                    + 0.15 * (11.0 * std::f32::consts::PI * t).sin();
                [330.0 + t * 180.0, 115.0 + (1.0 - y_norm) * 130.0]
            })
            .collect();
        clean.add_polyline(0, BLUE, &c1);
        clean.add_polyline(0, ORANGE, &c2);

        let clean_slab = clean.build()?;
        let clean_view = DocView::try_new(&clean_slab, None, None)?;
        let clean_rep = audit_vector_document(&clean_view, &VectorAuditConfig::default());
        assert_eq!(clean_rep.curve_signatures.len(), 2); // straight lines excluded!
        assert!(
            !clean_rep
                .findings
                .iter()
                .any(|f| f.detector_id == DETECTOR_VECTOR_CURVE_REUSE)
        );

        Ok(())
    }

    #[test]
    fn oracle_scatter_reuse_outlier_drop_and_clean_controls() -> Result<(), Box<dyn Error>> {
        // 18 non-collinear scatter points; second cloud drops 2 extreme outliers and shifts/rescales.
        let base_pts: Vec<[f32; 2]> = vec![
            [0.02, 0.04], // extreme low-left outlier (dropped in B)
            [0.12, 0.65],
            [0.18, 0.28],
            [0.23, 0.81],
            [0.29, 0.42],
            [0.34, 0.17],
            [0.41, 0.74],
            [0.46, 0.53],
            [0.51, 0.22],
            [0.57, 0.86],
            [0.62, 0.37],
            [0.68, 0.63],
            [0.73, 0.15],
            [0.78, 0.78],
            [0.83, 0.46],
            [0.88, 0.29],
            [0.91, 0.69],
            [0.99, 0.98], // extreme top-right outlier (dropped in B)
        ];

        let mut b = SyntheticDocBuilder::new(1);
        let p1 = [60.0, 100.0, 260.0, 260.0];
        let p2 = [320.0, 100.0, 520.0, 260.0];
        b.add_panel_with_y_ticks(0, p1, &[(100.0, "10"), (180.0, "5"), (260.0, "0")]);
        b.add_panel_with_y_ticks(0, p2, &[(100.0, "20"), (180.0, "10"), (260.0, "0")]);

        for &[u, v] in &base_pts {
            b.add_scatter_marker(0, 75.0 + u * 170.0, 245.0 - v * 130.0, BLUE);
        }
        // Panel B drops the 2 extreme outliers and applies an anisotropic shift+scale.
        for &[u, v] in &base_pts[1..17] {
            b.add_scatter_marker(0, 335.0 + u * 155.0, 240.0 - v * 115.0, ORANGE);
        }

        let slab = b.build()?;
        let view = DocView::try_new(&slab, None, None)?;
        let rep = audit_vector_document(&view, &VectorAuditConfig::default());
        assert_eq!(rep.scatter_signatures.len(), 2);
        let s_hits: Vec<_> = rep
            .findings
            .iter()
            .filter(|f| f.detector_id == DETECTOR_VECTOR_SCATTER_REUSE)
            .collect();
        assert_eq!(s_hits.len(), 1);
        assert_eq!(s_hits[0].epistemic_class, EpistemicClass::AdvisoryReview);
        assert_eq!(&s_hits[0].witness_blob[..4], b"VSCT");

        // Negative control 1: regular 4x4 grid must be excluded from signatures -> 0 FP.
        let mut grid_pts = Vec::new();
        for gx in 0..4 {
            for gy in 0..4 {
                grid_pts.push([80.0 + (gx as f32) * 40.0, 120.0 + (gy as f32) * 30.0]);
            }
        }
        assert!(build_scatter_signature(DocId(1), 0, p1, &grid_pts).is_none());

        // Negative control 2: two independent pseudo-random scatter clouds -> 0 FP.
        let cloud1: Vec<[f32; 2]> = base_pts
            .iter()
            .map(|&[u, v]| [75.0 + u * 170.0, 245.0 - v * 130.0])
            .collect();
        let cloud2: Vec<[f32; 2]> = vec![
            [335.0, 225.0],
            [348.0, 152.0],
            [361.0, 198.0],
            [374.0, 127.0],
            [385.0, 238.0],
            [396.0, 173.0],
            [409.0, 139.0],
            [420.0, 214.0],
            [431.0, 160.0],
            [442.0, 232.0],
            [453.0, 145.0],
            [464.0, 191.0],
            [475.0, 122.0],
            [486.0, 206.0],
            [495.0, 165.0],
            [505.0, 230.0],
            [511.0, 135.0],
            [515.0, 184.0],
        ];
        let s1 = build_scatter_signature(DocId(1), 0, p1, &cloud1)
            .ok_or("expected valid cloud 1")?;
        let s2 = build_scatter_signature(DocId(1), 0, p2, &cloud2)
            .ok_or("expected valid cloud 2")?;
        assert!(match_scatter_pair(&s1, &s2).is_none());

        Ok(())
    }

    #[test]
    fn oracle_errorbar_constant_and_baseline_breach_with_controls() -> Result<(), Box<dyn Error>> {
        let panel = [60.0, 100.0, 340.0, 300.0]; // height = 200 pt
        let ticks = [
            (100.0, "100"),
            (150.0, "75"),
            (200.0, "50"),
            (250.0, "25"),
            (300.0, "0"),
        ];
        let heights = [30.0_f32, 60.0, 90.0, 120.0, 150.0, 175.0];

        // TP 1: 6 bars with wildly varying heights (span 145/200 = 72.5% >= 25%) and
        // identical 18.0 pt error bars.
        let mut b = SyntheticDocBuilder::new(1);
        b.add_panel_with_y_ticks(0, panel, &ticks);
        for (i, &h) in heights.iter().enumerate() {
            let x = 90.0 + (i as f32) * 40.0;
            let y_top = 300.0 - h;
            b.add_rect(0, [x - 10.0, y_top, x + 10.0, 300.0], BLUE, BLACK);
            b.add_line(0, [x, y_top - 9.0, x, y_top + 9.0], BLACK);
            b.add_line(0, [x - 4.0, y_top - 9.0, x + 4.0, y_top - 9.0], BLACK);
            b.add_line(0, [x - 4.0, y_top + 9.0, x + 4.0, y_top + 9.0], BLACK);
        }
        let slab = b.build()?;
        let view = DocView::try_new(&slab, None, None)?;
        let rep = audit_vector_document(&view, &VectorAuditConfig::default());
        let eb_hits: Vec<_> = rep
            .findings
            .iter()
            .filter(|f| f.detector_id == DETECTOR_VECTOR_ERRORBAR_ANOMALY)
            .collect();
        assert_eq!(eb_hits.len(), 1);
        assert_eq!(&eb_hits[0].witness_blob[..5], b"VERR\x01");

        // TP 2: Baseline-breaching error bar on zero-anchored non-negative axis.
        let mut b2 = SyntheticDocBuilder::new(1);
        b2.add_panel_with_y_ticks(0, panel, &ticks);
        let short_heights = [12.0_f32, 80.0, 120.0, 150.0];
        let eb_halves = [22.0_f32, 10.0, 16.0, 24.0]; // first bar breaches y=300 by 10 pt!
        for (i, (&h, &eh)) in short_heights.iter().zip(eb_halves.iter()).enumerate() {
            let x = 95.0 + (i as f32) * 50.0;
            let y_top = 300.0 - h;
            b2.add_rect(0, [x - 12.0, y_top, x + 12.0, 300.0], BLUE, BLACK);
            b2.add_line(0, [x, y_top - eh, x, y_top + eh], BLACK);
            b2.add_line(0, [x - 4.0, y_top - eh, x + 4.0, y_top - eh], BLACK);
            b2.add_line(0, [x - 4.0, y_top + eh, x + 4.0, y_top + eh], BLACK);
        }
        let slab2 = b2.build()?;
        let view2 = DocView::try_new(&slab2, None, None)?;
        let rep2 = audit_vector_document(&view2, &VectorAuditConfig::default());
        let breach_hits: Vec<_> = rep2
            .findings
            .iter()
            .filter(|f| f.detector_id == DETECTOR_VECTOR_ERRORBAR_ANOMALY)
            .collect();
        assert_eq!(breach_hits.len(), 1);
        assert_eq!(&breach_hits[0].witness_blob[..5], b"VERR\x02");

        // Negative control 1: naturally varying error bars -> 0 FP.
        let mut nat = SyntheticDocBuilder::new(1);
        nat.add_panel_with_y_ticks(0, panel, &ticks);
        let nat_halves = [4.0_f32, 9.0, 7.0, 15.0, 11.0, 20.0];
        for (i, (&h, &eh)) in heights.iter().zip(nat_halves.iter()).enumerate() {
            let x = 90.0 + (i as f32) * 40.0;
            let y_top = 300.0 - h;
            nat.add_rect(0, [x - 10.0, y_top, x + 10.0, 300.0], BLUE, BLACK);
            nat.add_line(0, [x, y_top - eh, x, y_top + eh], BLACK);
            nat.add_line(0, [x - 4.0, y_top - eh, x + 4.0, y_top - eh], BLACK);
            nat.add_line(0, [x - 4.0, y_top + eh, x + 4.0, y_top + eh], BLACK);
        }
        let nat_slab = nat.build()?;
        let nat_view = DocView::try_new(&nat_slab, None, None)?;
        let nat_rep = audit_vector_document(&nat_view, &VectorAuditConfig::default());
        assert!(
            !nat_rep
                .findings
                .iter()
                .any(|f| f.detector_id == DETECTOR_VECTOR_ERRORBAR_ANOMALY)
        );

        // Negative control 2: fixed 10% proportional error bars -> 0 FP.
        let mut prop = SyntheticDocBuilder::new(1);
        prop.add_panel_with_y_ticks(0, panel, &ticks);
        for (i, &h) in heights.iter().enumerate() {
            let x = 90.0 + (i as f32) * 40.0;
            let y_top = 300.0 - h;
            let eh = 0.05 * h; // total length = 10% of bar height
            prop.add_rect(0, [x - 10.0, y_top, x + 10.0, 300.0], BLUE, BLACK);
            prop.add_line(0, [x, y_top - eh, x, y_top + eh], BLACK);
            prop.add_line(0, [x - 4.0, y_top - eh, x + 4.0, y_top - eh], BLACK);
            prop.add_line(0, [x - 4.0, y_top + eh, x + 4.0, y_top + eh], BLACK);
        }
        let prop_slab = prop.build()?;
        let prop_view = DocView::try_new(&prop_slab, None, None)?;
        let prop_rep = audit_vector_document(&prop_view, &VectorAuditConfig::default());
        assert!(
            !prop_rep
                .findings
                .iter()
                .any(|f| f.detector_id == DETECTOR_VECTOR_ERRORBAR_ANOMALY)
        );

        Ok(())
    }

    #[test]
    fn oracle_bar_height_mismatch_and_honest_control() -> Result<(), Box<dyn Error>> {
        let panel = [60.0, 100.0, 320.0, 300.0]; // y=300 -> 0, y=100 -> 100 (2 pt per unit)
        let ticks = [
            (100.0, "100%"),
            (150.0, "75%"),
            (200.0, "50%"),
            (250.0, "25%"),
            (300.0, "0%"),
        ];

        // TP 1: stretched/shrunk bar drawn at y=50 (y_top=200) but labeled "80" (30% distortion).
        let mut bad = SyntheticDocBuilder::new(1);
        bad.add_panel_with_y_ticks(0, panel, &ticks);
        let bad_bars = [
            (100.0_f32, 30.0_f32, "30"),
            (160.0_f32, 50.0_f32, "80"), // TAMPERED: drawn at 50, labeled 80!
            (220.0_f32, 70.0_f32, "70"),
            (280.0_f32, 40.0_f32, "40"),
        ];
        for &(x, drawn_val, lbl) in &bad_bars {
            let y_top = 300.0 - 2.0 * drawn_val;
            bad.add_rect(0, [x - 14.0, y_top, x + 14.0, 300.0], BLUE, BLACK);
            bad.add_span(0, [x - 8.0, y_top - 12.0, x + 8.0, y_top - 3.0], lbl);
        }
        let bad_slab = bad.build()?;
        let bad_view = DocView::try_new(&bad_slab, None, None)?;
        let bad_rep = audit_vector_document(&bad_view, &VectorAuditConfig::default());
        let bar_hits: Vec<_> = bad_rep
            .findings
            .iter()
            .filter(|f| f.detector_id == DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH)
            .collect();
        assert_eq!(bar_hits.len(), 1);
        assert_eq!(bar_hits[0].epistemic_class, EpistemicClass::AdvisoryReview);
        assert_eq!(&bar_hits[0].witness_blob[..4], b"VBAR");

        // TP 2: bar exceeding 103% on explicit 0..100% axis (drawn at 108%).
        let mut over = SyntheticDocBuilder::new(1);
        over.add_panel_with_y_ticks(0, panel, &ticks);
        for &(x, drawn_val) in &[(100.0_f32, 40.0_f32), (160.0, 108.0), (220.0, 75.0)] {
            let y_top = 300.0 - 2.0 * drawn_val;
            over.add_rect(0, [x - 14.0, y_top, x + 14.0, 300.0], BLUE, BLACK);
        }
        let over_slab = over.build()?;
        let over_view = DocView::try_new(&over_slab, None, None)?;
        let over_rep = audit_vector_document(&over_view, &VectorAuditConfig::default());
        let over_hits: Vec<_> = over_rep
            .findings
            .iter()
            .filter(|f| f.detector_id == DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH)
            .collect();
        assert_eq!(over_hits.len(), 1);

        // Negative control: honest bar chart -> 0 FP.
        let mut honest = SyntheticDocBuilder::new(1);
        honest.add_panel_with_y_ticks(0, panel, &ticks);
        for &(x, val, lbl) in &[
            (100.0_f32, 30.0_f32, "30"),
            (160.0, 50.0, "50"),
            (220.0, 70.0, "70"),
            (280.0, 95.0, "95"),
        ] {
            let y_top = 300.0 - 2.0 * val;
            honest.add_rect(0, [x - 14.0, y_top, x + 14.0, 300.0], BLUE, BLACK);
            honest.add_span(0, [x - 8.0, y_top - 12.0, x + 8.0, y_top - 3.0], lbl);
        }
        let honest_slab = honest.build()?;
        let honest_view = DocView::try_new(&honest_slab, None, None)?;
        let honest_rep = audit_vector_document(&honest_view, &VectorAuditConfig::default());
        assert!(
            !honest_rep
                .findings
                .iter()
                .any(|f| f.detector_id == DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH)
        );

        Ok(())
    }
}
