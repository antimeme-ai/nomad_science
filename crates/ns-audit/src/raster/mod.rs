//! Pure-Rust Raster Image & Plot Forensics Engine (`ns-audit::raster`, Pillar 3).
//!
//! Operates strictly on caller-provided borrowed [`RasterInput`] slices with zero external
//! image/GPU dependencies and zero internal JSON models:
//! - `DETECTOR_RASTER_PANEL_DUPLICATION` (700): recursive blank-gutter panel segmentation,
//!   multi-view 8×8 DCT pHash + 32×32 NCC across D4 symmetries and contrast inversion, with
//!   high-pass shifted-null verification.
//! - `DETECTOR_RASTER_COPY_MOVE_CLONE` (701): multi-scale oriented RootSIFT-style keypoints
//!   across 4 views (`orig`, `flipH`, `invert`, `flipH+invert`), Lowe 2-NN ratio test,
//!   deterministic 2D Affine RANSAC, periodic-lattice suppressor, and high-pass pixel NCC check.
//! - `DETECTOR_RASTER_SPLICE_SEAM` (702): interior vertical/horizontal Western-blot/gel splice
//!   seam detector and interior flat-fill whiteout/eraser patch detector.
//! - `DETECTOR_RASTER_PLOT_CURVE_REUSE` (703): curve-ink extraction (axis/gridline removal,
//!   connected-component filtering, glyph-density guard) and independent-`(x, y)` affine RANSAC
//!   plot curve reuse detection.
//! - `DETECTOR_RASTER_EDIT_ARTIFACT` (704): JPEG 8×8 block-grid phase misalignment and
//!   editor-metadata + local high-frequency noise-variance outlier detection.
//!
//! All detectors emit strictly `EpistemicClass::AdvisoryReview` with compact little-endian
//! binary witnesses.

pub mod keypoints;
pub mod plots;
pub mod seam_jpeg;

use std::collections::HashSet;

use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};

pub use keypoints::{
    AffineRansacRelation, AffineTransform2D, BankMatchResult, RansacConfig,
    match_keypoint_banks_crowd_ratio, verify_affine_ransac,
};

/// Locked numeric `DetectorId`s for `ns-audit::raster` (700..=704).
pub const DETECTOR_RASTER_PANEL_DUPLICATION: DetectorId = DetectorId(700);
pub const DETECTOR_RASTER_COPY_MOVE_CLONE: DetectorId = DetectorId(701);
pub const DETECTOR_RASTER_SPLICE_SEAM: DetectorId = DetectorId(702);
pub const DETECTOR_RASTER_PLOT_CURVE_REUSE: DetectorId = DetectorId(703);
pub const DETECTOR_RASTER_EDIT_ARTIFACT: DetectorId = DetectorId(704);

const PANEL_MIN_DIM: usize = 48;
const PANEL_MIN_STD: f32 = 10.0;
const PANEL_MAX_DEPTH: usize = 4;
const PANEL_WHITE_THRESH: u8 = 232;
const PANEL_BLACK_THRESH: u8 = 18;
const PANEL_PATCH_SIDE: usize = 32;
const PANEL_PATCH_LEN: usize = PANEL_PATCH_SIDE * PANEL_PATCH_SIDE;
const PANEL_MIN_RAW_NCC: f32 = 0.94;
const PANEL_MIN_HP_NCC: f32 = 0.55;
const PANEL_MIN_NULL_MARGIN: f32 = 0.30;

/// Borrowed grayscale raster figure input supplied by the caller (keeps `ns-audit` independent
/// of `ns-ingest`).
#[derive(Copy, Clone, Debug)]
pub struct RasterInput<'a> {
    pub fig_id: u32,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    pub orig_width: u32,
    pub orig_height: u32,
    pub width: u32,
    pub height: u32,
    pub xobj_blake3: [u8; 32],
    pub gray: &'a [u8],
    pub is_photo_like: bool,
    pub is_jpeg: bool,
    pub has_photoshop_8bim: bool,
    pub has_adobe_app14: bool,
    pub has_gimp_or_editor_comment: bool,
    pub dqt_count: u8,
    pub dqt_hash: u64,
    pub est_quality_luma: u8,
}

/// Configuration parameters for [`audit_raster_document`].
#[derive(Clone, Debug)]
pub struct RasterAuditConfig {
    pub run_id: RunId,
    pub max_keypoints_per_image: usize,
    pub min_inliers_photo: usize,
    pub min_inliers_plot: usize,
    pub min_spread_px: f32,
    pub self_gap_px: f32,
}

impl Default for RasterAuditConfig {
    fn default() -> Self {
        Self {
            run_id: RunId(0),
            max_keypoints_per_image: 512,
            min_inliers_photo: 15,
            min_inliers_plot: 18,
            min_spread_px: 40.0,
            self_gap_px: 28.0,
        }
    }
}

/// Compact corpus-exportable panel descriptor (`32×32` zero-mean unit-norm patch + high-pass
/// residual + 4-view 64-bit DCT perceptual hashes).
#[derive(Clone, Debug, PartialEq)]
pub struct RasterPanelSignature {
    pub doc_id: DocId,
    pub fig_id: u32,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    /// `[x, y, w, h]` in pixels within the raster figure.
    pub panel_rect_px: [u32; 4],
    pub xobj_blake3: [u8; 32],
    pub is_photo_like: bool,
    /// 64-bit 8×8 DCT perceptual hashes for `[orig, flipH, rot90, rot180]`.
    pub phash_views: [u64; 4],
    /// 1024-element zero-mean unit-norm `32×32` patch descriptor.
    pub patch32_norm: Vec<f32>,
    /// 1024-element zero-mean unit-norm high-pass `32×32` patch descriptor.
    pub hp_patch32_norm: Vec<f32>,
}

/// Verified multi-view panel match returned by [`match_panel_pair`].
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct PanelMatchResult {
    /// Low 3 bits: D4 symmetry (`0=orig, 1=flipH, 2=flipV, 3=rot90, 4=rot180, 5=rot270,
    /// 6=transpose, 7=antitranspose`); bit 3 (`0x08`): contrast-inverted (`-patch`).
    pub transform_code: u8,
    pub raw_ncc: f32,
    pub hp_ncc: f32,
    pub shifted_null_ncc: f32,
}

/// Oriented 64-dim RootSIFT-style keypoint (`4×4` spatial × `4` orientation bins).
#[derive(Clone, Debug, PartialEq)]
pub struct RasterKeypoint {
    pub x: f32,
    pub y: f32,
    pub scale: f32,
    /// `0=orig, 1=flipH, 2=invert, 3=flipH+invert`.
    pub view_mask: u8,
    pub desc: [f32; 64],
}

/// Compact corpus-exportable keypoint bank for one raster figure (capped at `<= 128` keypoints).
#[derive(Clone, Debug, PartialEq)]
pub struct RasterKeypointBank {
    pub doc_id: DocId,
    pub fig_id: u32,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    pub width: u32,
    pub height: u32,
    pub is_plot_channel: bool,
    pub keypoints: Vec<RasterKeypoint>,
}

/// Complete deterministic raster forensics audit report for one document.
#[derive(Clone, Debug, PartialEq)]
pub struct RasterAuditReport {
    pub doc_id: DocId,
    pub images_analyzed: u32,
    pub panels_extracted: u32,
    pub findings: Vec<FindingRecord>,
    pub panel_signatures: Vec<RasterPanelSignature>,
    pub keypoint_banks: Vec<RasterKeypointBank>,
}

// ============================================================================
// Photo-Like Classifier & Recursive Blank-Gutter Panel Segmentation
// ============================================================================

/// Returns `true` when the sub-rectangle `[x..x+w) × [y..y+h)` carries continuous photographic /
/// micrograph sensor texture rather than flat chart fills, schematics, or clean labels.
///
/// Near-black backgrounds (`< 16`) are handled separately so dark-field / fluorescence panels
/// are preserved.
#[must_use]
pub fn photo_like_subrect(
    gray: &[u8],
    stride: usize,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
) -> bool {
    if w == 0 || h == 0 || stride == 0 {
        return false;
    }
    let Some(x_end) = x.checked_add(w) else {
        return false;
    };
    let Some(y_end) = y.checked_add(h) else {
        return false;
    };
    if x_end > stride {
        return false;
    }
    let Some(req_len) = y_end.checked_mul(stride) else {
        return false;
    };
    if req_len > gray.len() {
        return false;
    }

    let mut hist = [0u32; 256];
    let mut all_sum = 0.0f64;
    let mut all_sum_sq = 0.0f64;
    let mut bright_cnt = 0u64;
    let mut bright_sum = 0.0f64;
    let mut bright_sum_sq = 0.0f64;

    for row_idx in y..y_end {
        let row = row_idx * stride;
        for col_idx in x..x_end {
            let v = gray[row + col_idx];
            hist[usize::from(v)] += 1;
            let vf = f64::from(v);
            all_sum += vf;
            all_sum_sq += vf * vf;
            if v >= 16 {
                bright_cnt += 1;
                bright_sum += vf;
                bright_sum_sq += vf * vf;
            }
        }
    }

    let total = (w as u64).saturating_mul(h as u64);
    if total == 0 {
        return false;
    }

    // Mostly dark (< 30% pixels >= 16): fluorescence / dark-field / chemiluminescence panel.
    if bright_cnt.saturating_mul(10) < total.saturating_mul(3) {
        let mean = all_sum / (total as f64);
        let var = (all_sum_sq / (total as f64) - mean * mean).max(0.0);
        return libm::sqrt(var) > 4.0;
    }

    let b_mean = bright_sum / (bright_cnt as f64);
    let b_var = (bright_sum_sq / (bright_cnt as f64) - b_mean * b_mean).max(0.0);
    let b_std = libm::sqrt(b_var);
    if b_std <= 6.0 {
        return false;
    }

    let mut max_bin = 0u32;
    for &cnt in &hist[16..256] {
        if cnt > max_bin {
            max_bin = cnt;
        }
    }
    f64::from(max_bin) < 0.20 * (bright_cnt as f64)
}

fn rect_std(gray: &[u8], stride: usize, x0: usize, y0: usize, w: usize, h: usize) -> f32 {
    let n = (w * h) as f64;
    if n <= 0.0 {
        return 0.0;
    }
    let mut sum = 0.0f64;
    let mut sum_sq = 0.0f64;
    for y in y0..(y0 + h) {
        let row = y * stride;
        for x in x0..(x0 + w) {
            let v = f64::from(gray[row + x]);
            sum += v;
            sum_sq += v * v;
        }
    }
    let mean = sum / n;
    let var = (sum_sq / n - mean * mean).max(0.0);
    libm::sqrt(var) as f32
}

fn find_non_gutter_segments(is_gutter: &[bool], min_len: usize) -> Vec<(usize, usize)> {
    let mut segs = Vec::new();
    let n = is_gutter.len();
    let mut i = 0usize;
    while i < n {
        while i < n && is_gutter[i] {
            i += 1;
        }
        let start = i;
        while i < n && !is_gutter[i] {
            i += 1;
        }
        if i - start >= min_len {
            segs.push((start, i));
        }
    }
    segs
}

fn segment_panels_rec(
    gray: &[u8],
    stride: usize,
    rect: [usize; 4],
    depth: usize,
    out: &mut Vec<[u32; 4]>,
) {
    let [x0, y0, w, h] = rect;
    if w < PANEL_MIN_DIM || h < PANEL_MIN_DIM {
        return;
    }

    if depth < PANEL_MAX_DEPTH {
        // Axis 0: horizontal gutters (rows nearly all > 232 OR nearly all < 18).
        let mut row_gutter = vec![false; h];
        for (r, slot) in row_gutter.iter_mut().enumerate() {
            let row = (y0 + r) * stride;
            let mut white = 0usize;
            let mut black = 0usize;
            for c in 0..w {
                let v = gray[row + x0 + c];
                if v > PANEL_WHITE_THRESH {
                    white += 1;
                } else if v < PANEL_BLACK_THRESH {
                    black += 1;
                }
            }
            if white * 100 >= 97 * w || black * 100 >= 97 * w {
                *slot = true;
            }
        }
        let row_segs = find_non_gutter_segments(&row_gutter, PANEL_MIN_DIM);
        if row_segs.len() > 1 {
            for (lo, hi) in row_segs {
                segment_panels_rec(gray, stride, [x0, y0 + lo, w, hi - lo], depth + 1, out);
            }
            return;
        }

        // Axis 1: vertical gutters (columns nearly all > 232 OR nearly all < 18).
        let mut col_gutter = vec![false; w];
        for (c, slot) in col_gutter.iter_mut().enumerate() {
            let gx = x0 + c;
            let mut white = 0usize;
            let mut black = 0usize;
            for r in 0..h {
                let v = gray[(y0 + r) * stride + gx];
                if v > PANEL_WHITE_THRESH {
                    white += 1;
                } else if v < PANEL_BLACK_THRESH {
                    black += 1;
                }
            }
            if white * 100 >= 97 * h || black * 100 >= 97 * h {
                *slot = true;
            }
        }
        let col_segs = find_non_gutter_segments(&col_gutter, PANEL_MIN_DIM);
        if col_segs.len() > 1 {
            for (lo, hi) in col_segs {
                segment_panels_rec(gray, stride, [x0 + lo, y0, hi - lo, h], depth + 1, out);
            }
            return;
        }
    }

    if rect_std(gray, stride, x0, y0, w, h) >= PANEL_MIN_STD {
        out.push([x0 as u32, y0 as u32, w as u32, h as u32]);
    }
}

/// Recursively segments a grayscale figure along near-white (`> 232`) or near-black (`< 18`)
/// blank gutters (`>= 97%` of a row or column) up to depth 4, retaining sub-panels with
/// `w >= 48 && h >= 48` and `std >= 10.0`.
#[must_use]
pub fn segment_panels(gray: &[u8], width: usize, height: usize) -> Vec<[u32; 4]> {
    if width < PANEL_MIN_DIM || height < PANEL_MIN_DIM || gray.len() < width.saturating_mul(height) {
        return Vec::new();
    }
    let mut out = Vec::new();
    segment_panels_rec(gray, width, [0, 0, width, height], 0, &mut out);
    out
}

// ============================================================================
// Panel Signature Construction & Multi-View High-Pass Shifted-Null Matching
// ============================================================================

/// Exact area-box downscale of `[rx..rx+rw) × [ry..ry+rh)` to a `32×32` float grid.
fn downscale_area_32x32(
    gray: &[u8],
    stride: usize,
    rx: usize,
    ry: usize,
    rw: usize,
    rh: usize,
) -> [f32; PANEL_PATCH_LEN] {
    let mut out = [0.0f32; PANEL_PATCH_LEN];
    let sx = rw as f64 / PANEL_PATCH_SIDE as f64;
    let sy = rh as f64 / PANEL_PATCH_SIDE as f64;

    for oy in 0..PANEL_PATCH_SIDE {
        let src_y0 = (oy as f64) * sy;
        let src_y1 = ((oy + 1) as f64) * sy;
        let iy0 = (libm::floor(src_y0) as usize).min(rh - 1);
        let iy1 = (libm::ceil(src_y1) as usize).min(rh);

        for ox in 0..PANEL_PATCH_SIDE {
            let src_x0 = (ox as f64) * sx;
            let src_x1 = ((ox + 1) as f64) * sx;
            let ix0 = (libm::floor(src_x0) as usize).min(rw - 1);
            let ix1 = (libm::ceil(src_x1) as usize).min(rw);

            let mut acc = 0.0f64;
            let mut w_sum = 0.0f64;
            for iy in iy0..iy1 {
                let wy = ((iy + 1) as f64).min(src_y1) - (iy as f64).max(src_y0);
                if wy <= 0.0 {
                    continue;
                }
                let row = (ry + iy) * stride + rx;
                for ix in ix0..ix1 {
                    let wx = ((ix + 1) as f64).min(src_x1) - (ix as f64).max(src_x0);
                    if wx <= 0.0 {
                        continue;
                    }
                    let w = wx * wy;
                    acc += w * f64::from(gray[row + ix]);
                    w_sum += w;
                }
            }
            out[oy * PANEL_PATCH_SIDE + ox] = if w_sum > 0.0 {
                (acc / w_sum) as f32
            } else {
                0.0
            };
        }
    }
    out
}

fn box_blur_3x3_32(src: &[f32; PANEL_PATCH_LEN]) -> [f32; PANEL_PATCH_LEN] {
    let mut dst = [0.0f32; PANEL_PATCH_LEN];
    let side = PANEL_PATCH_SIDE;
    let last = side - 1;
    for y in 0..side {
        let ym1 = y.saturating_sub(1) * side;
        let y0 = y * side;
        let yp1 = (y + 1).min(last) * side;
        for x in 0..side {
            let xm1 = x.saturating_sub(1);
            let xp1 = (x + 1).min(last);
            let sum = src[ym1 + xm1]
                + src[ym1 + x]
                + src[ym1 + xp1]
                + src[y0 + xm1]
                + src[y0 + x]
                + src[y0 + xp1]
                + src[yp1 + xm1]
                + src[yp1 + x]
                + src[yp1 + xp1];
            dst[y0 + x] = sum / 9.0;
        }
    }
    dst
}

fn zero_mean_unit_norm(src: &[f32; PANEL_PATCH_LEN]) -> Option<Vec<f32>> {
    let mean = src.iter().map(|&v| f64::from(v)).sum::<f64>() / (PANEL_PATCH_LEN as f64);
    let mut out = vec![0.0f32; PANEL_PATCH_LEN];
    let mut norm_sq = 0.0f64;
    for (i, &v) in src.iter().enumerate() {
        let d = f64::from(v) - mean;
        out[i] = d as f32;
        norm_sq += d * d;
    }
    let norm = libm::sqrt(norm_sq);
    if !norm.is_finite() || norm < 1e-4 {
        return None;
    }
    let inv = (1.0 / norm) as f32;
    for v in &mut out {
        *v *= inv;
    }
    Some(out)
}

#[inline]
fn sym_coords_32(sym: u8, x: usize, y: usize) -> (usize, usize) {
    let m = PANEL_PATCH_SIDE - 1;
    match sym & 7 {
        0 => (x, y),         // orig
        1 => (m - x, y),     // flipH
        2 => (x, m - y),     // flipV
        3 => (m - y, x),     // rot90
        4 => (m - x, m - y), // rot180
        5 => (y, m - x),     // rot270
        6 => (y, x),         // transpose
        _ => (m - y, m - x), // antitranspose
    }
}

/// Computes a 64-bit Type-II 8×8 DCT perceptual hash over a `32×32` patch viewed under symmetry `sym`.
fn compute_phash64_view(patch: &[f32; PANEL_PATCH_LEN], sym: u8) -> u64 {
    let mut cos_tbl = [[0.0f64; PANEL_PATCH_SIDE]; 8];
    let pi = core::f64::consts::PI;
    for (u, row) in cos_tbl.iter_mut().enumerate() {
        for (x, cell) in row.iter_mut().enumerate() {
            *cell = libm::cos(((2 * x + 1) as f64) * (u as f64) * pi / 64.0);
        }
    }

    let mut row_dct = [[0.0f64; 8]; PANEL_PATCH_SIDE];
    for (y, row_out) in row_dct.iter_mut().enumerate() {
        for (u, out_cell) in row_out.iter_mut().enumerate() {
            let mut sum = 0.0f64;
            for (x, &cos_ux) in cos_tbl[u].iter().enumerate() {
                let (sx, sy) = sym_coords_32(sym, x, y);
                sum += f64::from(patch[sy * PANEL_PATCH_SIDE + sx]) * cos_ux;
            }
            *out_cell = sum;
        }
    }

    let mut dct8 = [0.0f64; 64];
    for v in 0..8 {
        for u in 0..8 {
            let mut sum = 0.0f64;
            for y in 0..PANEL_PATCH_SIDE {
                sum += row_dct[y][u] * cos_tbl[v][y];
            }
            dct8[v * 8 + u] = sum;
        }
    }

    let mut ac = [0.0f64; 63];
    ac.copy_from_slice(&dct8[1..64]);
    ac.sort_by(f64::total_cmp);
    let med = ac[31];

    let mut hash = 0u64;
    for (k, &coeff) in dct8.iter().enumerate().skip(1) {
        if coeff > med {
            hash |= 1u64 << k;
        }
    }
    hash
}

/// Builds a compact [`RasterPanelSignature`] for one sub-panel rectangle `[x, y, w, h]`.
#[must_use]
pub fn build_panel_signature(
    doc_id: DocId,
    input: &RasterInput<'_>,
    panel_rect_px: [u32; 4],
) -> Option<RasterPanelSignature> {
    let stride = input.width as usize;
    let h_img = input.height as usize;
    let rx = panel_rect_px[0] as usize;
    let ry = panel_rect_px[1] as usize;
    let rw = panel_rect_px[2] as usize;
    let rh = panel_rect_px[3] as usize;
    if rw < PANEL_MIN_DIM
        || rh < PANEL_MIN_DIM
        || rx + rw > stride
        || ry + rh > h_img
        || input.gray.len() < stride.saturating_mul(h_img)
    {
        return None;
    }

    let raw = downscale_area_32x32(input.gray, stride, rx, ry, rw, rh);
    let patch32_norm = zero_mean_unit_norm(&raw)?;
    let blur = box_blur_3x3_32(&raw);
    let mut hp_raw = [0.0f32; PANEL_PATCH_LEN];
    for i in 0..PANEL_PATCH_LEN {
        hp_raw[i] = raw[i] - blur[i];
    }
    let hp_patch32_norm = zero_mean_unit_norm(&hp_raw).unwrap_or_else(|| vec![0.0f32; PANEL_PATCH_LEN]);

    // 4 canonical pHash views: [orig (0), flipH (1), rot90 (3), rot180 (4)].
    let phash_views = [
        compute_phash64_view(&raw, 0),
        compute_phash64_view(&raw, 1),
        compute_phash64_view(&raw, 3),
        compute_phash64_view(&raw, 4),
    ];

    Some(RasterPanelSignature {
        doc_id,
        fig_id: input.fig_id,
        page_idx: input.page_idx,
        bbox: input.bbox,
        panel_rect_px,
        xobj_blake3: input.xobj_blake3,
        is_photo_like: true,
        phash_views,
        patch32_norm,
        hp_patch32_norm,
    })
}

#[inline]
fn rects_overlap(a: [u32; 4], b: [u32; 4]) -> bool {
    let ax1 = a[0].saturating_add(a[2]);
    let ay1 = a[1].saturating_add(a[3]);
    let bx1 = b[0].saturating_add(b[2]);
    let by1 = b[1].saturating_add(b[3]);
    a[0] < bx1 && b[0] < ax1 && a[1] < by1 && b[1] < ay1
}

/// Verifies whether two [`RasterPanelSignature`]s match under any of the 8 D4 symmetries
/// (`orig`, `flipH`, `flipV`, `rot90`, `rot180`, `rot270`, `transpose`, `antitranspose`) ×
/// `{normal, contrast-inverted}`, guarded by high-pass residual NCC and `(±4, ±4)` shifted-null
/// margin.
///
/// Reused identically by both within-document auditing and corpus-wide cross-paper matching.
#[must_use]
pub fn match_panel_pair(
    a: &RasterPanelSignature,
    b: &RasterPanelSignature,
) -> Option<PanelMatchResult> {
    if a.patch32_norm.len() != PANEL_PATCH_LEN
        || b.patch32_norm.len() != PANEL_PATCH_LEN
        || a.hp_patch32_norm.len() != PANEL_PATCH_LEN
        || b.hp_patch32_norm.len() != PANEL_PATCH_LEN
    {
        return None;
    }
    if a.doc_id == b.doc_id
        && a.fig_id == b.fig_id
        && rects_overlap(a.panel_rect_px, b.panel_rect_px)
    {
        return None;
    }

    let side = PANEL_PATCH_SIDE;
    let shifts: [(isize, isize); 4] = [(-4, -4), (-4, 4), (4, -4), (4, 4)];
    let mut best: Option<PanelMatchResult> = None;

    for sym in 0u8..8u8 {
        let mut raw_dot = 0.0f64;
        for y in 0..side {
            let row = y * side;
            for x in 0..side {
                let (bx, by) = sym_coords_32(sym, x, y);
                raw_dot += f64::from(a.patch32_norm[row + x])
                    * f64::from(b.patch32_norm[by * side + bx]);
            }
        }
        let inverted = raw_dot < 0.0;
        let raw_ncc = raw_dot.abs() as f32;
        if raw_ncc < PANEL_MIN_RAW_NCC {
            continue;
        }

        let sign = if inverted { -1.0f64 } else { 1.0f64 };
        let mut hp_dot = 0.0f64;
        for y in 0..side {
            let row = y * side;
            for x in 0..side {
                let (bx, by) = sym_coords_32(sym, x, y);
                hp_dot += f64::from(a.hp_patch32_norm[row + x])
                    * f64::from(b.hp_patch32_norm[by * side + bx]);
            }
        }
        let hp_ncc = (sign * hp_dot) as f32;
        if hp_ncc < PANEL_MIN_HP_NCC {
            continue;
        }

        // Compute max high-pass NCC across (±4, ±4) pixel shifts of the 32×32 grid.
        let mut shifted_null_ncc = 0.0f32;
        for (dx, dy) in shifts {
            let mut dot = 0.0f64;
            let mut na2 = 0.0f64;
            let mut nb2 = 0.0f64;
            for y in 0..side {
                let yy = y as isize + dy;
                if !(0..side as isize).contains(&yy) {
                    continue;
                }
                let row_a = y * side;
                let y2 = yy as usize;
                for x in 0..side {
                    let xx = x as isize + dx;
                    if !(0..side as isize).contains(&xx) {
                        continue;
                    }
                    let (bx, by) = sym_coords_32(sym, xx as usize, y2);
                    let va = f64::from(a.hp_patch32_norm[row_a + x]);
                    let vb = f64::from(b.hp_patch32_norm[by * side + bx]);
                    dot += va * vb;
                    na2 += va * va;
                    nb2 += vb * vb;
                }
            }
            let denom = libm::sqrt(na2 * nb2);
            if denom > 1e-6 {
                let corr = ((sign * dot) / denom).abs() as f32;
                if corr > shifted_null_ncc {
                    shifted_null_ncc = corr;
                }
            }
        }

        if hp_ncc - shifted_null_ncc < PANEL_MIN_NULL_MARGIN {
            continue;
        }

        let transform_code = sym | if inverted { 0x08 } else { 0 };
        let cand = PanelMatchResult {
            transform_code,
            raw_ncc,
            hp_ncc,
            shifted_null_ncc,
        };
        let is_better = best.is_none_or(|prev| {
            cand.hp_ncc > prev.hp_ncc
                || (cand.hp_ncc == prev.hp_ncc && cand.raw_ncc > prev.raw_ncc)
        });
        if is_better {
            best = Some(cand);
        }
    }

    best
}

fn find_within_doc_panel_duplications(
    doc_id: DocId,
    run_id: RunId,
    sigs: &[RasterPanelSignature],
) -> Vec<FindingRecord> {
    let mut findings = Vec::new();
    let mut seen_ids: HashSet<FindingId> = HashSet::new();
    let mut seen_fig_pairs: HashSet<(u32, u32, [u32; 4], [u32; 4])> = HashSet::new();

    for i in 0..sigs.len() {
        for j in (i + 1)..sigs.len() {
            let a = &sigs[i];
            let b = &sigs[j];
            let Some(m) = match_panel_pair(a, b) else {
                continue;
            };

            let (first, second) = if a.fig_id <= b.fig_id { (a, b) } else { (b, a) };
            let pair_key = (
                first.fig_id,
                second.fig_id,
                first.panel_rect_px,
                second.panel_rect_px,
            );
            if !seen_fig_pairs.insert(pair_key) {
                continue;
            }

            let ncc_q16 = (m.raw_ncc.clamp(0.0, 1.0) * 65_535.0).round() as u16;
            let hp_ncc_q16 = (m.hp_ncc.clamp(0.0, 1.0) * 65_535.0).round() as u16;
            let null_ncc_q16 = (m.shifted_null_ncc.clamp(0.0, 1.0) * 65_535.0).round() as u16;

            let mut witness = Vec::with_capacity(27);
            witness.extend_from_slice(b"RPAN");
            witness.extend_from_slice(&first.fig_id.to_le_bytes());
            witness.extend_from_slice(&second.fig_id.to_le_bytes());
            witness.extend_from_slice(&first.page_idx.to_le_bytes());
            witness.extend_from_slice(&second.page_idx.to_le_bytes());
            witness.push(m.transform_code);
            witness.extend_from_slice(&ncc_q16.to_le_bytes());
            witness.extend_from_slice(&hp_ncc_q16.to_le_bytes());
            witness.extend_from_slice(&null_ncc_q16.to_le_bytes());

            let rect_tag = (u64::from(first.panel_rect_px[0] & 0xff) << 24)
                | (u64::from(first.panel_rect_px[1] & 0xff) << 16)
                | (u64::from(second.panel_rect_px[0] & 0xff) << 8)
                | u64::from(second.panel_rect_px[1] & 0xff);
            let sub_key = (u64::from(first.fig_id & 0xffff) << 48)
                | (u64::from(second.fig_id & 0xffff) << 32)
                | rect_tag;
            let finding_id = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_RASTER_PANEL_DUPLICATION,
                AnchorKind::Panel,
                u64::from(first.fig_id),
                sub_key,
            );
            if !seen_ids.insert(finding_id) {
                continue;
            }

            if let Ok(rec) = FindingRecord::new(
                finding_id,
                run_id,
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_RASTER_PANEL_DUPLICATION,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                3,
                hp_ncc_q16,
                first.page_idx,
                first.bbox,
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
// Top-Level Document Raster Forensics Entrypoint
// ============================================================================

/// Runs all 5 pure-Rust raster figure & plot forensic detectors over the caller-supplied
/// raster images of one document, returning both within-document findings and compact
/// corpus-exportable signatures (`panel_signatures` + `keypoint_banks`).
#[must_use]
pub fn audit_raster_document(
    doc_id: DocId,
    images: &[RasterInput<'_>],
    cfg: &RasterAuditConfig,
) -> RasterAuditReport {
    let mut panel_signatures: Vec<RasterPanelSignature> = Vec::new();
    let mut panels_extracted = 0u32;

    for img in images {
        let w = img.width as usize;
        let h = img.height as usize;
        if w < PANEL_MIN_DIM || h < PANEL_MIN_DIM || img.gray.len() < w.saturating_mul(h) {
            continue;
        }
        let sub_rects = segment_panels(img.gray, w, h);
        let mut candidates = sub_rects.clone();
        if sub_rects.len() > 1 && rect_std(img.gray, w, 0, 0, w, h) >= PANEL_MIN_STD {
            candidates.push([0, 0, img.width, img.height]);
        }

        for rect in candidates {
            let rx = rect[0] as usize;
            let ry = rect[1] as usize;
            let rw = rect[2] as usize;
            let rh = rect[3] as usize;
            if !photo_like_subrect(img.gray, w, rx, ry, rw, rh) {
                continue;
            }
            if let Some(sig) = build_panel_signature(doc_id, img, rect) {
                panel_signatures.push(sig);
                panels_extracted = panels_extracted.saturating_add(1);
            }
        }
    }

    let mut findings: Vec<FindingRecord> = Vec::new();
    let mut seen_ids: HashSet<FindingId> = HashSet::new();

    // 1. Panel duplication (700)
    for f in find_within_doc_panel_duplications(doc_id, cfg.run_id, &panel_signatures) {
        if seen_ids.insert(f.finding_id) {
            findings.push(f);
        }
    }

    // 2. Photo copy-move / mirror / dup (701) + photo keypoint banks
    let (photo_findings, mut keypoint_banks) =
        keypoints::run_photo_copy_move_audit(doc_id, images, cfg);
    for f in photo_findings {
        if seen_ids.insert(f.finding_id) {
            findings.push(f);
        }
    }

    // 3. Western-blot / gel splice seam & flat-fill eraser patch (702)
    for f in seam_jpeg::run_splice_seam_audit(doc_id, cfg.run_id, images) {
        if seen_ids.insert(f.finding_id) {
            findings.push(f);
        }
    }

    // 4. Rasterized plot curve-ink reuse (703) + plot keypoint banks
    let (plot_findings, plot_banks) = plots::run_plot_curve_reuse_audit(doc_id, images, cfg);
    for f in plot_findings {
        if seen_ids.insert(f.finding_id) {
            findings.push(f);
        }
    }
    keypoint_banks.extend(plot_banks);

    // 5. JPEG 8×8 grid misalignment & editor noise outlier (704)
    for f in seam_jpeg::run_jpeg_edit_artifact_audit(doc_id, cfg.run_id, images) {
        if seen_ids.insert(f.finding_id) {
            findings.push(f);
        }
    }

    // Enforce epistemic invariant: all raster forensics findings remain strictly AdvisoryReview.
    for f in &mut findings {
        if f.epistemic_class.is_public_eligible() {
            f.epistemic_class = EpistemicClass::AdvisoryReview;
        }
    }

    RasterAuditReport {
        doc_id,
        images_analyzed: images.len().min(u32::MAX as usize) as u32,
        panels_extracted,
        findings,
        panel_signatures,
        keypoint_banks,
    }
}
