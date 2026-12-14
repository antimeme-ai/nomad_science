//! Multi-scale oriented RootSIFT-style keypoint extraction, deterministic 2D Affine RANSAC,
//! periodic-lattice suppression, high-pass pixel NCC verification, and copy-move/mirror/dup
//! detection (`DETECTOR_RASTER_COPY_MOVE_CLONE = 701`).

use std::collections::{HashMap, HashSet};

use ns_core::ids::{AnchorKind, DocId, FindingId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};

use crate::raster::{
    DETECTOR_RASTER_COPY_MOVE_CLONE, RasterAuditConfig, RasterInput, RasterKeypoint,
    RasterKeypointBank, photo_like_subrect,
};

const ORIENT_BINS: usize = 36;
const LOWE_RATIO_PHOTO: f32 = 0.78;
const LOWE_RATIO_PHOTO_SQ: f32 = LOWE_RATIO_PHOTO * LOWE_RATIO_PHOTO;
const MAX_CORPUS_BANK_KEYPOINTS: usize = 128;

/// Row-major 2×3 2D affine transform mapping `(x, y)` to
/// `(m[0]*x + m[1]*y + m[2], m[3]*x + m[4]*y + m[5])`.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct AffineTransform2D {
    pub m: [f64; 6],
}

impl AffineTransform2D {
    #[inline]
    #[must_use]
    pub fn apply(&self, x: f64, y: f64) -> (f64, f64) {
        (
            self.m[0] * x + self.m[1] * y + self.m[2],
            self.m[3] * x + self.m[4] * y + self.m[5],
        )
    }

    #[inline]
    #[must_use]
    pub fn det(&self) -> f64 {
        self.m[0] * self.m[4] - self.m[1] * self.m[3]
    }

    #[inline]
    #[must_use]
    pub fn scales(&self) -> (f64, f64) {
        (
            libm::hypot(self.m[0], self.m[3]),
            libm::hypot(self.m[1], self.m[4]),
        )
    }
}

/// Configuration for deterministic 2D Affine RANSAC verification.
#[derive(Clone, Debug, PartialEq)]
pub struct RansacConfig {
    pub seed: u64,
    pub max_iters: usize,
    pub reproj_thresh_px: f32,
    pub min_inliers: usize,
    pub min_spread_x_px: f32,
    pub min_spread_y_px: f32,
    pub min_scale: f32,
    pub max_scale: f32,
    pub max_shear_ratio: Option<f32>,
    pub max_relations: usize,
}

impl RansacConfig {
    #[must_use]
    pub fn for_photo(seed: u64, min_inliers: usize, min_spread_px: f32) -> Self {
        Self {
            seed,
            max_iters: 2000,
            reproj_thresh_px: 4.0,
            min_inliers,
            min_spread_x_px: min_spread_px,
            min_spread_y_px: min_spread_px,
            min_scale: 0.25,
            max_scale: 4.0,
            max_shear_ratio: None,
            max_relations: 4,
        }
    }

    #[must_use]
    pub fn for_plot(seed: u64, min_inliers: usize) -> Self {
        Self {
            seed,
            max_iters: 2500,
            reproj_thresh_px: 3.5,
            min_inliers,
            min_spread_x_px: 64.0,
            min_spread_y_px: 0.0,
            min_scale: 0.25,
            max_scale: 4.0,
            max_shear_ratio: Some(0.15),
            max_relations: 6,
        }
    }
}

/// Verified affine geometric relation peeled by [`verify_affine_ransac`].
#[derive(Clone, Debug, PartialEq)]
pub struct AffineRansacRelation {
    pub transform: AffineTransform2D,
    pub inlier_indices: Vec<usize>,
    pub sx: f32,
    pub sy: f32,
    pub scale: f32,
    pub mean_shift_px: f32,
}

/// Verified match between two [`RasterKeypointBank`]s (shared by within-doc and corpus matchers).
#[derive(Clone, Debug, PartialEq)]
pub struct BankMatchResult {
    pub view_b: u8,
    pub inliers: usize,
    pub total_matches: usize,
    pub transform: AffineTransform2D,
    pub sx: f32,
    pub sy: f32,
    pub scale: f32,
    pub mean_shift_px: f32,
}

// ============================================================================
// Image Pyramid & Oriented RootSIFT-Style Keypoints
// ============================================================================

struct PyramidLevel {
    w: usize,
    h: usize,
    scale: f32,
    pixels: Vec<f32>,
    gx: Vec<f32>,
    gy: Vec<f32>,
}

#[derive(Copy, Clone)]
struct CandidatePoint {
    ox: f32,
    oy: f32,
    lx: f32,
    ly: f32,
    level_idx: usize,
    scale: f32,
    response: f32,
}

fn gaussian_blur_5(src: &[f32], w: usize, h: usize) -> Vec<f32> {
    if w == 0 || h == 0 || src.len() < w.saturating_mul(h) {
        return Vec::new();
    }
    let mut tmp = vec![0.0f32; w * h];
    let mut dst = vec![0.0f32; w * h];
    let wm1 = w - 1;
    let hm1 = h - 1;

    // Horizontal pass: [1, 4, 6, 4, 1] / 16
    for y in 0..h {
        let row = y * w;
        for x in 0..w {
            let xm2 = x.saturating_sub(2);
            let xm1 = x.saturating_sub(1);
            let xp1 = (x + 1).min(wm1);
            let xp2 = (x + 2).min(wm1);
            let v = src[row + xm2]
                + 4.0 * src[row + xm1]
                + 6.0 * src[row + x]
                + 4.0 * src[row + xp1]
                + src[row + xp2];
            tmp[row + x] = v * 0.0625;
        }
    }

    // Vertical pass: [1, 4, 6, 4, 1] / 16
    for y in 0..h {
        let ym2 = y.saturating_sub(2) * w;
        let ym1 = y.saturating_sub(1) * w;
        let y0 = y * w;
        let yp1 = (y + 1).min(hm1) * w;
        let yp2 = (y + 2).min(hm1) * w;
        for x in 0..w {
            let v = tmp[ym2 + x]
                + 4.0 * tmp[ym1 + x]
                + 6.0 * tmp[y0 + x]
                + 4.0 * tmp[yp1 + x]
                + tmp[yp2 + x];
            dst[y0 + x] = v * 0.0625;
        }
    }
    dst
}

fn compute_gradients(pixels: &[f32], w: usize, h: usize) -> (Vec<f32>, Vec<f32>) {
    let mut gx = vec![0.0f32; w * h];
    let mut gy = vec![0.0f32; w * h];
    if w < 3 || h < 3 {
        return (gx, gy);
    }
    for y in 0..h {
        let row = y * w;
        for x in 1..(w - 1) {
            gx[row + x] = 0.5 * (pixels[row + x + 1] - pixels[row + x - 1]);
        }
    }
    for y in 1..(h - 1) {
        let row = y * w;
        let up = (y - 1) * w;
        let dn = (y + 1) * w;
        for x in 0..w {
            gy[row + x] = 0.5 * (pixels[dn + x] - pixels[up + x]);
        }
    }
    (gx, gy)
}

fn downsample_2x(src: &[f32], w: usize, h: usize) -> (Vec<f32>, usize, usize) {
    let nw = w / 2;
    let nh = h / 2;
    let mut dst = vec![0.0f32; nw * nh];
    for y in 0..nh {
        let r0 = (2 * y) * w;
        let r1 = (2 * y + 1) * w;
        let out = y * nw;
        for x in 0..nw {
            let c0 = 2 * x;
            dst[out + x] = 0.25 * (src[r0 + c0] + src[r0 + c0 + 1] + src[r1 + c0] + src[r1 + c0 + 1]);
        }
    }
    (dst, nw, nh)
}

fn build_pyramid(gray: &[u8], w: usize, h: usize, max_levels: usize) -> Vec<PyramidLevel> {
    if w < 24 || h < 24 || gray.len() < w.saturating_mul(h) {
        return Vec::new();
    }
    let mut levels = Vec::with_capacity(max_levels);
    let base: Vec<f32> = gray[..(w * h)].iter().map(|&v| f32::from(v)).collect();
    let p0 = gaussian_blur_5(&base, w, h);
    let (gx0, gy0) = compute_gradients(&p0, w, h);
    levels.push(PyramidLevel {
        w,
        h,
        scale: 1.0,
        pixels: p0,
        gx: gx0,
        gy: gy0,
    });

    for lvl in 1..max_levels {
        let Some(prev) = levels.last() else {
            break;
        };
        if prev.w < 64 || prev.h < 64 {
            break;
        }
        let (ds, nw, nh) = downsample_2x(&prev.pixels, prev.w, prev.h);
        if nw < 24 || nh < 24 {
            break;
        }
        let sm = gaussian_blur_5(&ds, nw, nh);
        let (gx, gy) = compute_gradients(&sm, nw, nh);
        levels.push(PyramidLevel {
            w: nw,
            h: nh,
            scale: (1u32 << lvl) as f32,
            pixels: sm,
            gx,
            gy,
        });
    }
    levels
}

fn detect_candidates_on_pyramid<F>(
    levels: &[PyramidLevel],
    orig_w: usize,
    orig_h: usize,
    max_keypoints: usize,
    min_response: f32,
    nms_radius: usize,
    mut keep_fn: F,
) -> Vec<CandidatePoint>
where
    F: FnMut(usize, usize) -> bool,
{
    let mut raw: Vec<CandidatePoint> = Vec::new();
    let margin = 8usize;

    for (level_idx, lvl) in levels.iter().enumerate() {
        let w = lvl.w;
        let h = lvl.h;
        if w <= 2 * margin + 2 || h <= 2 * margin + 2 {
            continue;
        }
        let n = w * h;
        let mut ixx = vec![0.0f32; n];
        let mut iyy = vec![0.0f32; n];
        let mut ixy = vec![0.0f32; n];
        for i in 0..n {
            let gx = lvl.gx[i];
            let gy = lvl.gy[i];
            ixx[i] = gx * gx;
            iyy[i] = gy * gy;
            ixy[i] = gx * gy;
        }
        let sxx = gaussian_blur_5(&ixx, w, h);
        let syy = gaussian_blur_5(&iyy, w, h);
        let sxy = gaussian_blur_5(&ixy, w, h);

        // Shi-Tomasi minimum eigenvalue: strong on corners/blobs/curve bends, zero on flat/straight edges.
        let mut resp = vec![0.0f32; n];
        for i in 0..n {
            let a = sxx[i];
            let b = syy[i];
            let c = sxy[i];
            let diff = a - b;
            let disc = libm::sqrtf((diff * diff + 4.0 * c * c).max(0.0));
            resp[i] = 0.5 * ((a + b) - disc);
        }

        let r = nms_radius.max(1);
        let y_start = margin.max(r);
        let y_end = h.saturating_sub(margin.max(r));
        let x_start = margin.max(r);
        let x_end = w.saturating_sub(margin.max(r));

        for y in y_start..y_end {
            let row = y * w;
            for x in x_start..x_end {
                let val = resp[row + x];
                if val < min_response {
                    continue;
                }
                let mut is_max = true;
                'nms: for dy in (y - r)..=(y + r) {
                    let drow = dy * w;
                    for dx in (x - r)..=(x + r) {
                        if dy == y && dx == x {
                            continue;
                        }
                        if resp[drow + dx] >= val {
                            is_max = false;
                            break 'nms;
                        }
                    }
                }
                if !is_max {
                    continue;
                }

                // Quadratic sub-pixel peak refinement along x and y.
                let xm = resp[row + x - 1];
                let xp = resp[row + x + 1];
                let ym = resp[(y - 1) * w + x];
                let yp = resp[(y + 1) * w + x];
                let denom_x = xm - 2.0 * val + xp;
                let denom_y = ym - 2.0 * val + yp;
                let sub_x = if denom_x.abs() > 1e-6 {
                    (0.5 * (xm - xp) / denom_x).clamp(-0.5, 0.5)
                } else {
                    0.0
                };
                let sub_y = if denom_y.abs() > 1e-6 {
                    (0.5 * (ym - yp) / denom_y).clamp(-0.5, 0.5)
                } else {
                    0.0
                };

                let lx = x as f32 + sub_x;
                let ly = y as f32 + sub_y;
                // Map level coordinates back to original image pixel coordinates.
                let ox = (lx + 0.5) * lvl.scale - 0.5;
                let oy = (ly + 0.5) * lvl.scale - 0.5;
                let oxi = ox.round().clamp(0.0, (orig_w.saturating_sub(1)) as f32) as usize;
                let oyi = oy.round().clamp(0.0, (orig_h.saturating_sub(1)) as f32) as usize;
                if !keep_fn(oxi, oyi) {
                    continue;
                }

                raw.push(CandidatePoint {
                    ox,
                    oy,
                    lx,
                    ly,
                    level_idx,
                    scale: lvl.scale,
                    response: val,
                });
            }
        }
    }

    // Deterministic sort: strongest response first, tie-break by coordinates.
    raw.sort_by(|a, b| {
        b.response
            .total_cmp(&a.response)
            .then_with(|| a.oy.total_cmp(&b.oy))
            .then_with(|| a.ox.total_cmp(&b.ox))
    });

    if raw.len() <= max_keypoints {
        return raw;
    }

    // Spatial-diversity capping on a 24×24 grid so one high-contrast corner cannot starve
    // cloned patches elsewhere in the figure.
    let cell = 24usize;
    let max_per_cell = (max_keypoints / 32).clamp(6, 16);
    let mut cell_counts: HashMap<(u32, u32), usize> = HashMap::new();
    let mut selected = Vec::with_capacity(max_keypoints);
    let mut overflow = Vec::new();

    for c in raw {
        let key = ((c.ox.max(0.0) as usize / cell) as u32, (c.oy.max(0.0) as usize / cell) as u32);
        let entry = cell_counts.entry(key).or_insert(0);
        if *entry < max_per_cell {
            *entry += 1;
            selected.push(c);
            if selected.len() >= max_keypoints {
                return selected;
            }
        } else {
            overflow.push(c);
        }
    }

    for c in overflow {
        if selected.len() >= max_keypoints {
            break;
        }
        selected.push(c);
    }
    selected
}

#[inline]
fn sample_bilinear(buf: &[f32], w: usize, h: usize, x: f32, y: f32) -> f32 {
    let x = x.clamp(0.0, (w - 1) as f32);
    let y = y.clamp(0.0, (h - 1) as f32);
    let x0 = x as usize;
    let y0 = y as usize;
    let x1 = (x0 + 1).min(w - 1);
    let y1 = (y0 + 1).min(h - 1);
    let fx = x - x0 as f32;
    let fy = y - y0 as f32;
    let r0 = y0 * w;
    let r1 = y1 * w;
    let v00 = buf[r0 + x0];
    let v10 = buf[r0 + x1];
    let v01 = buf[r1 + x0];
    let v11 = buf[r1 + x1];
    let top = v00 + fx * (v10 - v00);
    let bot = v01 + fx * (v11 - v01);
    top + fy * (bot - top)
}

fn compute_dominant_orientation(level: &PyramidLevel, lx: f32, ly: f32, sign: f32) -> f32 {
    let mut hist = [0.0f32; ORIENT_BINS];
    let cx = lx.round() as isize;
    let cy = ly.round() as isize;
    let radius = 6isize;
    let inv_2sigma2 = 1.0 / (2.0 * 3.0 * 3.0);
    let two_pi = core::f32::consts::TAU;

    for dy in -radius..=radius {
        let py = cy + dy;
        if py < 1 || py >= (level.h as isize - 1) {
            continue;
        }
        for dx in -radius..=radius {
            let px = cx + dx;
            if px < 1 || px >= (level.w as isize - 1) {
                continue;
            }
            let r2 = (dx * dx + dy * dy) as f32;
            if r2 > 36.0 {
                continue;
            }
            let idx = (py as usize) * level.w + (px as usize);
            let gx = sign * level.gx[idx];
            let gy = sign * level.gy[idx];
            let mag = libm::hypotf(gx, gy);
            if mag < 1e-5 {
                continue;
            }
            let w = libm::expf(-r2 * inv_2sigma2);
            let mut ang = libm::atan2f(gy, gx);
            if ang < 0.0 {
                ang += two_pi;
            }
            let bin = ((ang / two_pi) * ORIENT_BINS as f32) as usize % ORIENT_BINS;
            hist[bin] += mag * w;
        }
    }

    // Two circular [1, 2, 1]/4 smoothing passes for orientation stability.
    for _ in 0..2 {
        let prev = hist;
        for i in 0..ORIENT_BINS {
            let l = prev[(i + ORIENT_BINS - 1) % ORIENT_BINS];
            let c = prev[i];
            let r = prev[(i + 1) % ORIENT_BINS];
            hist[i] = 0.25 * (l + 2.0 * c + r);
        }
    }

    let mut best_bin = 0usize;
    let mut best_val = -1.0f32;
    for (i, &v) in hist.iter().enumerate() {
        if v > best_val {
            best_val = v;
            best_bin = i;
        }
    }
    let l = hist[(best_bin + ORIENT_BINS - 1) % ORIENT_BINS];
    let c = hist[best_bin];
    let r = hist[(best_bin + 1) % ORIENT_BINS];
    let denom = l - 2.0 * c + r;
    let offset = if denom.abs() > 1e-6 {
        (0.5 * (l - r) / denom).clamp(-0.5, 0.5)
    } else {
        0.0
    };
    let bin_pos = (best_bin as f32 + 0.5 + offset).rem_euclid(ORIENT_BINS as f32);
    bin_pos * (two_pi / ORIENT_BINS as f32)
}

/// Extracts a 64-dim rotation-aligned RootSIFT descriptor (`4×4` spatial × `4` signed orientation
/// bins, L1-normalized -> elementwise `sqrt` -> L2-normalized).
fn extract_rootsift64(
    level: &PyramidLevel,
    lx: f32,
    ly: f32,
    negate_grad: bool,
    upright: bool,
) -> Option<[f32; 64]> {
    let sign = if negate_grad { -1.0f32 } else { 1.0f32 };
    let theta = if upright {
        0.0
    } else {
        compute_dominant_orientation(level, lx, ly, sign)
    };
    let cos_t = libm::cosf(theta);
    let sin_t = libm::sinf(theta);
    let two_pi = core::f32::consts::TAU;
    let inv_2sigma2 = 1.0 / (2.0 * 6.0 * 6.0);

    let mut desc = [0.0f32; 64];

    for iv in 0..16usize {
        let v = iv as f32 - 7.5;
        let by_f = (v + 8.0) * 0.25 - 0.5;
        let by0 = libm::floorf(by_f) as isize;
        let wy1 = by_f - by0 as f32;
        let wy0 = 1.0 - wy1;

        for iu in 0..16usize {
            let u = iu as f32 - 7.5;
            let sx = lx + u * cos_t - v * sin_t;
            let sy = ly + u * sin_t + v * cos_t;
            if sx < 1.0
                || sy < 1.0
                || sx >= (level.w as f32 - 2.0)
                || sy >= (level.h as f32 - 2.0)
            {
                continue;
            }
            let gx = sign * sample_bilinear(&level.gx, level.w, level.h, sx, sy);
            let gy = sign * sample_bilinear(&level.gy, level.w, level.h, sx, sy);
            let rgx = gx * cos_t + gy * sin_t;
            let rgy = -gx * sin_t + gy * cos_t;
            let mag = libm::hypotf(rgx, rgy);
            if mag < 1e-6 {
                continue;
            }
            let g_weight = libm::expf(-(u * u + v * v) * inv_2sigma2);
            let weight = mag * g_weight;

            let mut ang = libm::atan2f(rgy, rgx);
            if ang < 0.0 {
                ang += two_pi;
            }
            let ob_f = (ang / two_pi) * 4.0;
            let ob0 = (libm::floorf(ob_f) as usize) & 3;
            let ob1 = (ob0 + 1) & 3;
            let wo1 = ob_f - libm::floorf(ob_f);
            let wo0 = 1.0 - wo1;

            let bx_f = (u + 8.0) * 0.25 - 0.5;
            let bx0 = libm::floorf(bx_f) as isize;
            let wx1 = bx_f - bx0 as f32;
            let wx0 = 1.0 - wx1;

            for (dy, wy) in [(0isize, wy0), (1isize, wy1)] {
                let yy = by0 + dy;
                if !(0..4).contains(&yy) {
                    continue;
                }
                for (dx, wx) in [(0isize, wx0), (1isize, wx1)] {
                    let xx = bx0 + dx;
                    if !(0..4).contains(&xx) {
                        continue;
                    }
                    let base = ((yy as usize) * 4 + (xx as usize)) * 4;
                    let wxy = weight * wy * wx;
                    desc[base + ob0] += wxy * wo0;
                    desc[base + ob1] += wxy * wo1;
                }
            }
        }
    }

    // RootSIFT normalization: L1-normalize -> elementwise sqrt -> L2-normalize.
    let l1: f32 = desc.iter().map(|v| v.max(0.0)).sum();
    if !l1.is_finite() || l1 < 1e-6 {
        return None;
    }
    let inv_l1 = 1.0 / l1;
    let mut l2_sq = 0.0f32;
    for d in &mut desc {
        let r = libm::sqrtf((*d * inv_l1).max(0.0));
        *d = r;
        l2_sq += r * r;
    }
    let l2 = libm::sqrtf(l2_sq);
    if !l2.is_finite() || l2 < 1e-6 {
        return None;
    }
    let inv_l2 = 1.0 / l2;
    for d in &mut desc {
        *d *= inv_l2;
    }
    Some(desc)
}

/// Extracts multi-view oriented RootSIFT keypoints on photo-like local patches across 4 views:
/// `0 = orig`, `1 = flipH`, `2 = invert`, `3 = flipH + invert`.
/// All returned keypoint coordinates `(x, y)` are in the original unflipped image frame.
pub(crate) fn extract_photo_keypoints(
    gray: &[u8],
    w: usize,
    h: usize,
    max_per_view: usize,
) -> Vec<RasterKeypoint> {
    if w < 32 || h < 32 || gray.len() < w.saturating_mul(h) || max_per_view == 0 {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(max_per_view * 4);

    // Views 0 (orig) and 2 (contrast-inverted) share the exact same pyramid & structure tensor.
    let pyr_orig = build_pyramid(gray, w, h, 3);
    let cands_orig = detect_candidates_on_pyramid(
        &pyr_orig,
        w,
        h,
        max_per_view,
        4.0,
        2,
        |ox, oy| {
            let x0 = ox.saturating_sub(8);
            let y0 = oy.saturating_sub(8);
            let pw = 16usize.min(w.saturating_sub(x0));
            let ph = 16usize.min(h.saturating_sub(y0));
            pw >= 12 && ph >= 12 && photo_like_subrect(gray, w, x0, y0, pw, ph)
        },
    );
    for c in &cands_orig {
        if let Some(lvl) = pyr_orig.get(c.level_idx) {
            if let Some(desc) = extract_rootsift64(lvl, c.lx, c.ly, false, false) {
                out.push(RasterKeypoint {
                    x: c.ox,
                    y: c.oy,
                    scale: c.scale,
                    view_mask: 0,
                    desc,
                });
            }
            if let Some(desc_inv) = extract_rootsift64(lvl, c.lx, c.ly, true, false) {
                out.push(RasterKeypoint {
                    x: c.ox,
                    y: c.oy,
                    scale: c.scale,
                    view_mask: 2,
                    desc: desc_inv,
                });
            }
        }
    }

    // Views 1 (flipH) and 3 (flipH + invert) share the horizontally-flipped pyramid.
    let mut gray_flip = vec![0u8; w * h];
    for y in 0..h {
        let row = y * w;
        for x in 0..w {
            gray_flip[row + x] = gray[row + (w - 1 - x)];
        }
    }
    let pyr_flip = build_pyramid(&gray_flip, w, h, 3);
    let cands_flip = detect_candidates_on_pyramid(
        &pyr_flip,
        w,
        h,
        max_per_view,
        4.0,
        2,
        |fx, fy| {
            let x0 = fx.saturating_sub(8);
            let y0 = fy.saturating_sub(8);
            let pw = 16usize.min(w.saturating_sub(x0));
            let ph = 16usize.min(h.saturating_sub(y0));
            pw >= 12 && ph >= 12 && photo_like_subrect(&gray_flip, w, x0, y0, pw, ph)
        },
    );
    let wm1 = (w - 1) as f32;
    for c in &cands_flip {
        let orig_x = wm1 - c.ox;
        if let Some(lvl) = pyr_flip.get(c.level_idx) {
            if let Some(desc) = extract_rootsift64(lvl, c.lx, c.ly, false, false) {
                out.push(RasterKeypoint {
                    x: orig_x,
                    y: c.oy,
                    scale: c.scale,
                    view_mask: 1,
                    desc,
                });
            }
            if let Some(desc_inv) = extract_rootsift64(lvl, c.lx, c.ly, true, false) {
                out.push(RasterKeypoint {
                    x: orig_x,
                    y: c.oy,
                    scale: c.scale,
                    view_mask: 3,
                    desc: desc_inv,
                });
            }
        }
    }

    out
}

/// Extracts upright multi-scale RootSIFT keypoints strictly on or adjacent to curve-ink pixels
/// (`curve_gray < 210`). Upright orientation prevents 180-degree flips on thin symmetric strokes
/// while supporting independent `(x, y)` scaling.
pub(crate) fn extract_plot_keypoints(
    curve_gray: &[u8],
    w: usize,
    h: usize,
    max_keypoints: usize,
) -> Vec<RasterKeypoint> {
    if w < 32 || h < 32 || curve_gray.len() < w.saturating_mul(h) || max_keypoints == 0 {
        return Vec::new();
    }

    // Dilate ink mask by 5×5 so keypoints sit strictly on or beside plotted curves.
    let mut near_ink = vec![false; w * h];
    for y in 0..h {
        let row = y * w;
        for x in 0..w {
            if curve_gray[row + x] < 210 {
                let y0 = y.saturating_sub(2);
                let y1 = (y + 2).min(h - 1);
                let x0 = x.saturating_sub(2);
                let x1 = (x + 2).min(w - 1);
                for yy in y0..=y1 {
                    let r = yy * w;
                    for xx in x0..=x1 {
                        near_ink[r + xx] = true;
                    }
                }
            }
        }
    }

    let pyr = build_pyramid(curve_gray, w, h, 2);
    let cands = detect_candidates_on_pyramid(
        &pyr,
        w,
        h,
        max_keypoints,
        1.0,
        1,
        |ox, oy| near_ink.get(oy * w + ox).copied().unwrap_or(false),
    );

    let mut out = Vec::with_capacity(cands.len());
    for c in &cands {
        if let Some(lvl) = pyr.get(c.level_idx)
            && let Some(desc) = extract_rootsift64(lvl, c.lx, c.ly, false, true)
        {
            out.push(RasterKeypoint {
                x: c.ox,
                y: c.oy,
                scale: c.scale,
                view_mask: 0,
                desc,
            });
        }
    }
    out
}

/// Builds a compact corpus-exportable [`RasterKeypointBank`] capped at 128 keypoints so
/// corpus-wide RAM remains bounded.
pub(crate) fn build_compact_bank(
    doc_id: DocId,
    input: &RasterInput<'_>,
    is_plot_channel: bool,
    all_kps: &[RasterKeypoint],
) -> RasterKeypointBank {
    let mut compact = Vec::with_capacity(MAX_CORPUS_BANK_KEYPOINTS.min(all_kps.len()));
    if is_plot_channel {
        for kp in all_kps.iter().take(MAX_CORPUS_BANK_KEYPOINTS) {
            compact.push(kp.clone());
        }
    } else {
        // Reserve up to 64 strongest unmirrored (`view=0`) + 64 strongest mirrored (`view=1`)
        // keypoints so cross-paper matching supports both normal and horizontally mirrored reuse.
        let mut c0 = 0usize;
        let mut c1 = 0usize;
        for kp in all_kps {
            if kp.view_mask == 0 && c0 < 64 {
                compact.push(kp.clone());
                c0 += 1;
            } else if kp.view_mask == 1 && c1 < 64 {
                compact.push(kp.clone());
                c1 += 1;
            }
            if compact.len() >= MAX_CORPUS_BANK_KEYPOINTS {
                break;
            }
        }
    }
    RasterKeypointBank {
        doc_id,
        fig_id: input.fig_id,
        page_idx: input.page_idx,
        bbox: input.bbox,
        width: input.width,
        height: input.height,
        is_plot_channel,
        keypoints: compact,
    }
}

// ============================================================================
// Deterministic 2D Affine RANSAC (Public, Reused by Corpus Matcher)
// ============================================================================

#[inline]
fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[must_use]
pub(crate) fn derive_ransac_seed(doc_id: DocId, fig_a: u32, fig_b: u32, tag: u8) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(b"NS_RASTER_RANSAC_V1");
    h.update(&doc_id.0.to_le_bytes());
    h.update(&fig_a.to_le_bytes());
    h.update(&fig_b.to_le_bytes());
    h.update(&[tag]);
    let out = h.finalize();
    let mut lo = [0u8; 8];
    lo.copy_from_slice(&out.as_bytes()[..8]);
    u64::from_le_bytes(lo)
}

/// Solves a 3×3 linear system `a * x = b` via Gaussian elimination with partial pivoting.
fn solve_3x3(mut a: [[f64; 3]; 3], mut b: [f64; 3]) -> Option<[f64; 3]> {
    for col in 0..3 {
        let mut pivot = col;
        let mut best = a[col][col].abs();
        for (row, row_vals) in a.iter().enumerate().skip(col + 1) {
            let v = row_vals[col].abs();
            if v > best {
                best = v;
                pivot = row;
            }
        }
        if !best.is_finite() || best < 1e-10 {
            return None;
        }
        if pivot != col {
            a.swap(col, pivot);
            b.swap(col, pivot);
        }
        let piv = a[col][col];
        let pivot_row = a[col];
        for row in (col + 1)..3 {
            let f = a[row][col] / piv;
            for (dst, &src) in a[row].iter_mut().zip(pivot_row.iter()).skip(col) {
                *dst -= f * src;
            }
            b[row] -= f * b[col];
        }
    }
    let mut x = [0.0f64; 3];
    for row in (0..3).rev() {
        let mut s = b[row];
        for k in (row + 1)..3 {
            s -= a[row][k] * x[k];
        }
        let diag = a[row][row];
        if !diag.is_finite() || diag.abs() < 1e-10 {
            return None;
        }
        x[row] = s / diag;
    }
    if x.iter().all(|v| v.is_finite()) {
        Some(x)
    } else {
        None
    }
}

fn fit_affine_3pts(
    a0: [f32; 2],
    a1: [f32; 2],
    a2: [f32; 2],
    b0: [f32; 2],
    b1: [f32; 2],
    b2: [f32; 2],
) -> Option<AffineTransform2D> {
    let mat = [
        [f64::from(a0[0]), f64::from(a0[1]), 1.0],
        [f64::from(a1[0]), f64::from(a1[1]), 1.0],
        [f64::from(a2[0]), f64::from(a2[1]), 1.0],
    ];
    let det = mat[0][0] * (mat[1][1] - mat[2][1])
        - mat[0][1] * (mat[1][0] - mat[2][0])
        + (mat[1][0] * mat[2][1] - mat[2][0] * mat[1][1]);
    if det.abs() < 1e-3 {
        return None;
    }
    let rx = solve_3x3(mat, [f64::from(b0[0]), f64::from(b1[0]), f64::from(b2[0])])?;
    let ry = solve_3x3(mat, [f64::from(b0[1]), f64::from(b1[1]), f64::from(b2[1])])?;
    Some(AffineTransform2D {
        m: [rx[0], rx[1], rx[2], ry[0], ry[1], ry[2]],
    })
}

fn fit_affine_ols(pts_a: &[[f32; 2]], pts_b: &[[f32; 2]], indices: &[usize]) -> Option<AffineTransform2D> {
    if indices.len() < 3 {
        return None;
    }
    let mut ata = [[0.0f64; 3]; 3];
    let mut atbx = [0.0f64; 3];
    let mut atby = [0.0f64; 3];
    for &idx in indices {
        let Some(&pa) = pts_a.get(idx) else {
            continue;
        };
        let Some(&pb) = pts_b.get(idx) else {
            continue;
        };
        let v = [f64::from(pa[0]), f64::from(pa[1]), 1.0];
        let bx = f64::from(pb[0]);
        let by = f64::from(pb[1]);
        for r in 0..3 {
            atbx[r] += v[r] * bx;
            atby[r] += v[r] * by;
            for c in 0..3 {
                ata[r][c] += v[r] * v[c];
            }
        }
    }
    let rx = solve_3x3(ata, atbx)?;
    let ry = solve_3x3(ata, atby)?;
    Some(AffineTransform2D {
        m: [rx[0], rx[1], rx[2], ry[0], ry[1], ry[2]],
    })
}

fn transform_passes_constraints(t: &AffineTransform2D, cfg: &RansacConfig) -> bool {
    let det = t.det();
    if !det.is_finite() || det <= 0.0 {
        return false;
    }
    let (sx, sy) = t.scales();
    if !sx.is_finite()
        || !sy.is_finite()
        || sx < f64::from(cfg.min_scale)
        || sx > f64::from(cfg.max_scale)
        || sy < f64::from(cfg.min_scale)
        || sy > f64::from(cfg.max_scale)
    {
        return false;
    }
    if let Some(max_shear) = cfg.max_shear_ratio {
        let ms = f64::from(max_shear);
        if t.m[1].abs() > ms * sx || t.m[3].abs() > ms * sy {
            return false;
        }
    }
    true
}

/// Runs deterministic multi-relation 2D Affine RANSAC over point correspondences `(pts_a[i], pts_b[i])`,
/// peeling up to `cfg.max_relations` distinct geometric relations.
#[must_use]
pub fn verify_affine_ransac(
    pts_a: &[[f32; 2]],
    pts_b: &[[f32; 2]],
    cfg: &RansacConfig,
) -> Vec<AffineRansacRelation> {
    let n = pts_a.len().min(pts_b.len());
    if n < cfg.min_inliers.max(3) {
        return Vec::new();
    }

    let thresh_sq = f64::from(cfg.reproj_thresh_px) * f64::from(cfg.reproj_thresh_px);
    let mut remaining: Vec<usize> = (0..n).collect();
    let mut rng = cfg.seed;
    let mut results = Vec::new();

    for _ in 0..cfg.max_relations {
        let m = remaining.len();
        if m < cfg.min_inliers.max(3) {
            break;
        }

        let mut best_model: Option<AffineTransform2D> = None;
        let mut best_count = 0usize;
        let mut best_err_sum = f64::INFINITY;

        for _ in 0..cfg.max_iters {
            let i0 = (splitmix64_next(&mut rng) as usize) % m;
            let mut i1 = (splitmix64_next(&mut rng) as usize) % (m - 1);
            if i1 >= i0 {
                i1 += 1;
            }
            let mut i2 = (splitmix64_next(&mut rng) as usize) % (m - 2);
            let (lo, hi) = if i0 < i1 { (i0, i1) } else { (i1, i0) };
            if i2 >= lo {
                i2 += 1;
            }
            if i2 >= hi {
                i2 += 1;
            }
            let idx0 = remaining[i0];
            let idx1 = remaining[i1];
            let idx2 = remaining[i2];

            let Some(model) = fit_affine_3pts(
                pts_a[idx0],
                pts_a[idx1],
                pts_a[idx2],
                pts_b[idx0],
                pts_b[idx1],
                pts_b[idx2],
            ) else {
                continue;
            };
            if !transform_passes_constraints(&model, cfg) {
                continue;
            }

            let mut cnt = 0usize;
            let mut err_sum = 0.0f64;
            for &idx in &remaining {
                let (px, py) = model.apply(f64::from(pts_a[idx][0]), f64::from(pts_a[idx][1]));
                let dx = px - f64::from(pts_b[idx][0]);
                let dy = py - f64::from(pts_b[idx][1]);
                let e2 = dx * dx + dy * dy;
                if e2 <= thresh_sq {
                    cnt += 1;
                    err_sum += e2;
                }
            }

            if cnt > best_count || (cnt == best_count && err_sum < best_err_sum) {
                best_count = cnt;
                best_err_sum = err_sum;
                best_model = Some(model);
            }
        }

        let Some(initial_model) = best_model else {
            break;
        };
        if best_count < cfg.min_inliers {
            break;
        }

        // Collect inliers under initial model and refit with OLS.
        let mut inliers: Vec<usize> = remaining
            .iter()
            .copied()
            .filter(|&idx| {
                let (px, py) =
                    initial_model.apply(f64::from(pts_a[idx][0]), f64::from(pts_a[idx][1]));
                let dx = px - f64::from(pts_b[idx][0]);
                let dy = py - f64::from(pts_b[idx][1]);
                dx * dx + dy * dy <= thresh_sq
            })
            .collect();

        let final_model = if let Some(refit) = fit_affine_ols(pts_a, pts_b, &inliers)
            && transform_passes_constraints(&refit, cfg)
        {
            let refit_inliers: Vec<usize> = remaining
                .iter()
                .copied()
                .filter(|&idx| {
                    let (px, py) =
                        refit.apply(f64::from(pts_a[idx][0]), f64::from(pts_a[idx][1]));
                    let dx = px - f64::from(pts_b[idx][0]);
                    let dy = py - f64::from(pts_b[idx][1]);
                    dx * dx + dy * dy <= thresh_sq
                })
                .collect();
            if refit_inliers.len() >= inliers.len() {
                inliers = refit_inliers;
                refit
            } else {
                initial_model
            }
        } else {
            initial_model
        };

        // Peel inliers regardless of whether spread/scale gates pass, so subsequent relations can surface.
        let inlier_set: HashSet<usize> = inliers.iter().copied().collect();
        remaining.retain(|idx| !inlier_set.contains(idx));

        if inliers.len() < cfg.min_inliers || !transform_passes_constraints(&final_model, cfg) {
            continue;
        }

        let (min_ax, max_ax, min_ay, max_ay) = bbox_of_points(pts_a, &inliers);
        let (min_bx, max_bx, min_by, max_by) = bbox_of_points(pts_b, &inliers);
        let xspread = (max_ax - min_ax).min(max_bx - min_bx);
        let yspread = (max_ay - min_ay).min(max_by - min_by);
        if xspread < cfg.min_spread_x_px || yspread < cfg.min_spread_y_px {
            continue;
        }

        let (sx, sy) = final_model.scales();
        let scale = libm::sqrt(sx * sy) as f32;
        let mut sum_dx = 0.0f64;
        let mut sum_dy = 0.0f64;
        for &idx in &inliers {
            sum_dx += f64::from(pts_b[idx][0] - pts_a[idx][0]);
            sum_dy += f64::from(pts_b[idx][1] - pts_a[idx][1]);
        }
        let inv_n = 1.0 / (inliers.len() as f64);
        let mean_shift_px = libm::hypot(sum_dx * inv_n, sum_dy * inv_n) as f32;

        results.push(AffineRansacRelation {
            transform: final_model,
            inlier_indices: inliers,
            sx: sx as f32,
            sy: sy as f32,
            scale,
            mean_shift_px,
        });
    }

    results
}

#[inline]
fn bbox_of_points(pts: &[[f32; 2]], indices: &[usize]) -> (f32, f32, f32, f32) {
    let mut min_x = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for &idx in indices {
        if let Some(&p) = pts.get(idx) {
            min_x = min_x.min(p[0]);
            max_x = max_x.max(p[0]);
            min_y = min_y.min(p[1]);
            max_y = max_y.max(p[1]);
        }
    }
    (min_x, max_x, min_y, max_y)
}

#[inline]
pub(crate) fn desc_dist_sq(a: &[f32; 64], b: &[f32; 64]) -> f32 {
    let mut dot = 0.0f32;
    for i in 0..64 {
        dot += a[i] * b[i];
    }
    (2.0 - 2.0 * dot).max(0.0)
}

/// Public bank-to-bank crowd-ratio + 2D Affine RANSAC matcher (shared with corpus-wide reuse).
///
/// Queries `view_mask == 0` keypoints from `bank_a` against all keypoints in `bank_b`.
/// When `background_second_best_sq` is provided (length `>=` number of `view_mask == 0` keypoints
/// in `bank_a`), Lowe's ratio test compares `d1^2 < ratio^2 * min(d2_bank^2, bg_d2^2)`.
#[must_use]
pub fn match_keypoint_banks_crowd_ratio(
    bank_a: &RasterKeypointBank,
    bank_b: &RasterKeypointBank,
    ratio_thresh: f32,
    ransac_cfg: &RansacConfig,
    background_second_best_sq: Option<&[f32]>,
) -> Vec<BankMatchResult> {
    if bank_a.keypoints.is_empty() || bank_b.keypoints.is_empty() {
        return Vec::new();
    }
    let ratio_sq = ratio_thresh * ratio_thresh;
    let query_indices: Vec<usize> = bank_a
        .keypoints
        .iter()
        .enumerate()
        .filter_map(|(i, k)| if k.view_mask == 0 { Some(i) } else { None })
        .collect();
    if query_indices.is_empty() {
        return Vec::new();
    }

    let mut by_view: [Vec<([f32; 2], [f32; 2])>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    let bw_m1 = bank_b.width.saturating_sub(1) as f32;

    for (q_pos, &qa_idx) in query_indices.iter().enumerate() {
        let qa = &bank_a.keypoints[qa_idx];
        let mut best_d2 = f32::INFINITY;
        let mut second_d2 = f32::INFINITY;
        let mut best_tb: Option<usize> = None;

        for (tb_idx, tb) in bank_b.keypoints.iter().enumerate() {
            let d2 = desc_dist_sq(&qa.desc, &tb.desc);
            if d2 < best_d2 {
                second_d2 = best_d2;
                best_d2 = d2;
                best_tb = Some(tb_idx);
            } else if d2 < second_d2 {
                second_d2 = d2;
            }
        }

        let effective_second = match background_second_best_sq.and_then(|s| s.get(q_pos)) {
            Some(&bg) if bg.is_finite() => second_d2.min(bg),
            _ => second_d2,
        };
        if let Some(tb_idx) = best_tb
            && effective_second.is_finite()
            && best_d2 < ratio_sq * effective_second
        {
            let tb = &bank_b.keypoints[tb_idx];
            let view = usize::from(tb.view_mask.min(3));
            let bx = if (tb.view_mask & 1) != 0 {
                bw_m1 - tb.x
            } else {
                tb.x
            };
            by_view[view].push(([qa.x, qa.y], [bx, tb.y]));
        }
    }

    let mut out = Vec::new();
    for (view_u, pairs) in by_view.into_iter().enumerate() {
        if pairs.len() < ransac_cfg.min_inliers {
            continue;
        }
        let total_matches = pairs.len();
        let pts_a: Vec<[f32; 2]> = pairs.iter().map(|p| p.0).collect();
        let pts_b: Vec<[f32; 2]> = pairs.iter().map(|p| p.1).collect();
        let mut view_cfg = ransac_cfg.clone();
        view_cfg.seed = view_cfg.seed.wrapping_add(view_u as u64 * 0x517c_c1b7_2722_0a95);
        for rel in verify_affine_ransac(&pts_a, &pts_b, &view_cfg) {
            out.push(BankMatchResult {
                view_b: view_u as u8,
                inliers: rel.inlier_indices.len(),
                total_matches,
                transform: rel.transform,
                sx: rel.sx,
                sy: rel.sy,
                scale: rel.scale,
                mean_shift_px: rel.mean_shift_px,
            });
        }
    }
    out
}

// ============================================================================
// Same-Image Guards, Periodic Suppressor, & High-Pass Pixel Verification
// ============================================================================

fn bbox_iou_pts(pts_a: &[[f32; 2]], pts_b: &[[f32; 2]], indices: &[usize]) -> f32 {
    let (ax0, ax1, ay0, ay1) = bbox_of_points(pts_a, indices);
    let (bx0, bx1, by0, by1) = bbox_of_points(pts_b, indices);
    let iw = (ax1.min(bx1) - ax0.max(bx0)).max(0.0);
    let ih = (ay1.min(by1) - ay0.max(by0)).max(0.0);
    let inter = iw * ih;
    let ua = (ax1 - ax0).max(0.0) * (ay1 - ay0).max(0.0);
    let ub = (bx1 - bx0).max(0.0) * (by1 - by0).max(0.0);
    let union = ua + ub - inter;
    if union > 1e-6 { inter / union } else { 0.0 }
}

/// Suppresses periodic lattices / checkerboards / regular arrays that produce `>= 2` other
/// strong translation clusters outside the fitted translation.
fn is_periodic_lattice(pts_a: &[[f32; 2]], pts_b: &[[f32; 2]], inliers: &[usize]) -> bool {
    if inliers.is_empty() {
        return false;
    }
    let inl_set: HashSet<usize> = inliers.iter().copied().collect();
    let mut inl_dx = Vec::with_capacity(inliers.len());
    let mut inl_dy = Vec::with_capacity(inliers.len());

    let canonical_disp = |pa: [f32; 2], pb: [f32; 2]| -> (f32, f32) {
        let mut dx = pb[0] - pa[0];
        let mut dy = pb[1] - pa[1];
        if dx < 0.0 || (dx == 0.0 && dy < 0.0) {
            dx = -dx;
            dy = -dy;
        }
        (dx, dy)
    };

    for &idx in inliers {
        let (dx, dy) = canonical_disp(pts_a[idx], pts_b[idx]);
        inl_dx.push(dx);
        inl_dy.push(dy);
    }
    inl_dx.sort_by(f32::total_cmp);
    inl_dy.sort_by(f32::total_cmp);
    let t0x = inl_dx[inl_dx.len() / 2];
    let t0y = inl_dy[inl_dy.len() / 2];

    let mut buckets: HashMap<(i32, i32), usize> = HashMap::new();
    for idx in 0..pts_a.len().min(pts_b.len()) {
        if inl_set.contains(&idx) {
            continue;
        }
        let (dx, dy) = canonical_disp(pts_a[idx], pts_b[idx]);
        if libm::hypotf(dx - t0x, dy - t0y) <= 16.0 {
            continue;
        }
        let key = ((dx / 16.0).round() as i32, (dy / 16.0).round() as i32);
        *buckets.entry(key).or_insert(0) += 1;
    }

    let thresh = 5usize.max((0.3 * inliers.len() as f32) as usize);
    let strong_other_clusters = buckets.values().filter(|&&c| c >= thresh).count();
    strong_other_clusters >= 2
}

#[inline]
fn sample_gray_bilinear(gray: &[u8], w: usize, h: usize, x: f32, y: f32) -> Option<f32> {
    if !x.is_finite() || !y.is_finite() || x < 2.0 || y < 2.0 || x >= (w - 3) as f32 || y >= (h - 3) as f32 {
        return None;
    }
    let x0 = x as usize;
    let y0 = y as usize;
    let fx = x - x0 as f32;
    let fy = y - y0 as f32;
    let r0 = y0 * w;
    let r1 = (y0 + 1) * w;
    let v00 = f32::from(gray[r0 + x0]);
    let v10 = f32::from(gray[r0 + x0 + 1]);
    let v01 = f32::from(gray[r1 + x0]);
    let v11 = f32::from(gray[r1 + x0 + 1]);
    let top = v00 + fx * (v10 - v00);
    let bot = v01 + fx * (v11 - v01);
    Some(top + fy * (bot - top))
}

#[inline]
fn sample_highpass_5x5(gray: &[u8], w: usize, h: usize, x: f32, y: f32) -> Option<f32> {
    let center = sample_gray_bilinear(gray, w, h, x, y)?;
    let cx = x.round() as usize;
    let cy = y.round() as usize;
    if cx < 2 || cy < 2 || cx + 2 >= w || cy + 2 >= h {
        return None;
    }
    let mut sum = 0.0f32;
    for dy in (cy - 2)..=(cy + 2) {
        let row = dy * w;
        for dx in (cx - 2)..=(cx + 2) {
            sum += f32::from(gray[row + dx]);
        }
    }
    Some(center - sum * 0.04)
}

fn pearson_ncc(xs: &[f32], ys: &[f32]) -> f32 {
    let n = xs.len().min(ys.len());
    if n < 8 {
        return 0.0;
    }
    let inv_n = 1.0 / (n as f64);
    let mean_x = xs.iter().take(n).map(|&v| f64::from(v)).sum::<f64>() * inv_n;
    let mean_y = ys.iter().take(n).map(|&v| f64::from(v)).sum::<f64>() * inv_n;
    let mut num = 0.0f64;
    let mut dx2 = 0.0f64;
    let mut dy2 = 0.0f64;
    for i in 0..n {
        let a = f64::from(xs[i]) - mean_x;
        let b = f64::from(ys[i]) - mean_y;
        num += a * b;
        dx2 += a * a;
        dy2 += b * b;
    }
    let denom = libm::sqrt(dx2 * dy2);
    if !denom.is_finite() || denom < 1e-6 {
        0.0
    } else {
        (num / denom) as f32
    }
}

/// Samples 128 grid points inside the inlier bounding box of `A`, warps them via `T` into `B`
/// (applying flip/invert flags from `view_b`), and computes high-pass residual NCC vs a
/// `(dx=+6, dy=+6)` shifted null.
fn verify_highpass_pixel_ncc(
    img_a: &RasterInput<'_>,
    img_b: &RasterInput<'_>,
    view_b: u8,
    inlier_bbox_a: (f32, f32, f32, f32),
    t: &AffineTransform2D,
) -> Option<(f32, f32)> {
    let wa = img_a.width as usize;
    let ha = img_a.height as usize;
    let wb = img_b.width as usize;
    let hb = img_b.height as usize;
    if wa < 16 || ha < 16 || wb < 16 || hb < 16 {
        return None;
    }
    let (ax0, ax1, ay0, ay1) = inlier_bbox_a;
    let bw_m1 = (wb - 1) as f32;
    let sign_b = if (view_b & 2) != 0 { -1.0f32 } else { 1.0f32 };

    let mut va = Vec::with_capacity(128);
    let mut vb = Vec::with_capacity(128);
    let mut va_null = Vec::with_capacity(128);
    let mut vb_null = Vec::with_capacity(128);

    // Deterministic 16×8 = 128-point grid across the matched inlier bounding box.
    for iy in 0..8usize {
        let fy = (iy as f32 + 0.5) / 8.0;
        let ay = ay0 + fy * (ay1 - ay0);
        for ix in 0..16usize {
            let fx = (ix as f32 + 0.5) / 16.0;
            let ax = ax0 + fx * (ax1 - ax0);
            let Some(hp_a) = sample_highpass_5x5(img_a.gray, wa, ha, ax, ay) else {
                continue;
            };
            let (btx, bty) = t.apply(f64::from(ax), f64::from(ay));
            let bx = if (view_b & 1) != 0 {
                bw_m1 - (btx as f32)
            } else {
                btx as f32
            };
            let by = bty as f32;
            let Some(hp_b_raw) = sample_highpass_5x5(img_b.gray, wb, hb, bx, by) else {
                continue;
            };
            va.push(hp_a);
            vb.push(sign_b * hp_b_raw);

            let null_sample = sample_highpass_5x5(img_b.gray, wb, hb, bx + 6.0, by + 6.0)
                .or_else(|| sample_highpass_5x5(img_b.gray, wb, hb, bx - 6.0, by - 6.0));
            if let Some(hp_n) = null_sample {
                va_null.push(hp_a);
                vb_null.push(sign_b * hp_n);
            }
        }
    }

    if va.len() < 32 {
        return None;
    }
    let hp_ncc = pearson_ncc(&va, &vb);
    let null_ncc = if va_null.len() >= 16 {
        pearson_ncc(&va_null, &vb_null).max(0.0)
    } else {
        0.0
    };
    Some((hp_ncc, null_ncc))
}

// ============================================================================
// Within-Document Copy-Move / Mirror / Dup Engine
// ============================================================================

struct IndexedKeypoint {
    img_idx: usize,
    kp: RasterKeypoint,
}

pub(crate) fn run_photo_copy_move_audit(
    doc_id: DocId,
    images: &[RasterInput<'_>],
    cfg: &RasterAuditConfig,
) -> (Vec<FindingRecord>, Vec<RasterKeypointBank>) {
    let mut all_kps: Vec<IndexedKeypoint> = Vec::new();
    let mut banks: Vec<RasterKeypointBank> = Vec::new();

    for (img_idx, img) in images.iter().enumerate() {
        if !img.is_photo_like {
            continue;
        }
        let w = img.width as usize;
        let h = img.height as usize;
        if w < 48 || h < 48 || img.gray.len() < w.saturating_mul(h) {
            continue;
        }
        let kps = extract_photo_keypoints(img.gray, w, h, cfg.max_keypoints_per_image);
        if kps.is_empty() {
            continue;
        }
        banks.push(build_compact_bank(doc_id, img, false, &kps));
        for kp in kps {
            all_kps.push(IndexedKeypoint { img_idx, kp });
        }
    }

    if all_kps.len() < 3 {
        return (Vec::new(), banks);
    }

    let self_gap_sq = cfg.self_gap_px * cfg.self_gap_px;
    let mut groups: HashMap<(usize, usize, u8), Vec<(usize, usize)>> = HashMap::new();

    // Query all unmirrored/uninverted keypoints (`view_mask == 0`) against ALL keypoints across views.
    for (qi, q) in all_kps.iter().enumerate() {
        if q.kp.view_mask != 0 {
            continue;
        }
        let mut best_d2 = f32::INFINITY;
        let mut second_d2 = f32::INFINITY;
        let mut best_ti: Option<usize> = None;

        for (ti, t) in all_kps.iter().enumerate() {
            if q.img_idx == t.img_idx {
                let dx = q.kp.x - t.kp.x;
                let dy = q.kp.y - t.kp.y;
                if dx * dx + dy * dy < self_gap_sq {
                    continue;
                }
            }
            let d2 = desc_dist_sq(&q.kp.desc, &t.kp.desc);
            if d2 < best_d2 {
                second_d2 = best_d2;
                best_d2 = d2;
                best_ti = Some(ti);
            } else if d2 < second_d2 {
                second_d2 = d2;
            }
        }

        if let Some(ti) = best_ti
            && second_d2.is_finite()
            && best_d2 < LOWE_RATIO_PHOTO_SQ * second_d2
        {
            let mut a = qi;
            let mut b = ti;
            let mut ra = q.img_idx;
            let mut rb = all_kps[ti].img_idx;
            let view_b = all_kps[ti].kp.view_mask;
            if ra > rb {
                core::mem::swap(&mut a, &mut b);
                core::mem::swap(&mut ra, &mut rb);
            }
            groups.entry((ra, rb, view_b)).or_default().push((a, b));
        }
    }

    // Sort group keys deterministically.
    let mut group_keys: Vec<(usize, usize, u8)> = groups.keys().copied().collect();
    group_keys.sort_unstable();

    let mut findings = Vec::new();
    let mut seen_ids: HashSet<FindingId> = HashSet::new();

    for (ra, rb, view_b) in group_keys {
        let Some(raw_pairs) = groups.get(&(ra, rb, view_b)) else {
            continue;
        };
        if raw_pairs.len() < cfg.min_inliers_photo {
            continue;
        }

        // Deduplicate correspondences.
        let mut dedup: HashSet<(usize, usize)> = HashSet::with_capacity(raw_pairs.len());
        let mut pairs: Vec<(usize, usize)> = Vec::with_capacity(raw_pairs.len());
        for &(a, b) in raw_pairs {
            let key = if ra == rb && view_b == 0 {
                (a.min(b), a.max(b))
            } else {
                (a, b)
            };
            if dedup.insert(key) {
                pairs.push(key);
            }
        }
        if pairs.len() < cfg.min_inliers_photo {
            continue;
        }

        let img_a = &images[ra];
        let img_b = &images[rb];
        let bw_m1 = img_b.width.saturating_sub(1) as f32;

        let mut pts_a = Vec::with_capacity(pairs.len());
        let mut pts_b_orig = Vec::with_capacity(pairs.len());
        let mut pts_b_fit = Vec::with_capacity(pairs.len());
        for &(a, b) in &pairs {
            let ka = &all_kps[a].kp;
            let kb = &all_kps[b].kp;
            pts_a.push([ka.x, ka.y]);
            pts_b_orig.push([kb.x, kb.y]);
            let btx = if (view_b & 1) != 0 { bw_m1 - kb.x } else { kb.x };
            pts_b_fit.push([btx, kb.y]);
        }

        let seed = derive_ransac_seed(doc_id, img_a.fig_id, img_b.fig_id, view_b);
        let rcfg = RansacConfig::for_photo(seed, cfg.min_inliers_photo, cfg.min_spread_px);
        let rels = verify_affine_ransac(&pts_a, &pts_b_fit, &rcfg);

        for (rel_idx, rel) in rels.into_iter().enumerate() {
            // Same-image guards:
            if ra == rb {
                let mut sum_dx = 0.0f64;
                let mut sum_dy = 0.0f64;
                for &idx in &rel.inlier_indices {
                    sum_dx += f64::from(pts_b_orig[idx][0] - pts_a[idx][0]);
                    sum_dy += f64::from(pts_b_orig[idx][1] - pts_a[idx][1]);
                }
                let inv_n = 1.0 / (rel.inlier_indices.len() as f64);
                let orig_shift = libm::hypot(sum_dx * inv_n, sum_dy * inv_n) as f32;

                if view_b == 0 {
                    if orig_shift < cfg.self_gap_px {
                        continue;
                    }
                    if is_periodic_lattice(&pts_a, &pts_b_orig, &rel.inlier_indices) {
                        continue;
                    }
                } else if (view_b & 1) != 0 {
                    if bbox_iou_pts(&pts_a, &pts_b_orig, &rel.inlier_indices) > 0.30 {
                        continue;
                    }
                } else if orig_shift < cfg.self_gap_px {
                    continue;
                }
            }

            let bbox_a = bbox_of_points(&pts_a, &rel.inlier_indices);
            let Some((hp_ncc, null_ncc)) =
                verify_highpass_pixel_ncc(img_a, img_b, view_b, bbox_a, &rel.transform)
            else {
                continue;
            };
            if hp_ncc < 0.40 || (hp_ncc - null_ncc) < 0.25 {
                continue;
            }

            // Kind: 0=dup, 1=clone, 2=mirror, 3=invert_dup, 4=invert_mirror
            let kind: u8 = match view_b {
                0 => {
                    if ra == rb {
                        1
                    } else {
                        0
                    }
                }
                1 => 2,
                2 => 3,
                _ => 4,
            };

            let inliers_u16 = rel.inlier_indices.len().min(usize::from(u16::MAX)) as u16;
            let scale_q16 = (rel.scale * 10_000.0).round().clamp(0.0, 65_535.0) as u16;
            let hp_ncc_q16 = (hp_ncc.clamp(0.0, 1.0) * 65_535.0).round() as u16;

            let mut witness = Vec::with_capacity(19);
            witness.extend_from_slice(b"RCLN");
            witness.push(kind);
            witness.extend_from_slice(&img_a.fig_id.to_le_bytes());
            witness.extend_from_slice(&img_b.fig_id.to_le_bytes());
            witness.extend_from_slice(&inliers_u16.to_le_bytes());
            witness.extend_from_slice(&scale_q16.to_le_bytes());
            witness.extend_from_slice(&hp_ncc_q16.to_le_bytes());

            let sub_key = (u64::from(img_a.fig_id) << 32)
                | (u64::from(img_b.fig_id) << 8)
                | (u64::from(kind) << 4)
                | (rel_idx as u64 & 0x0f);
            let finding_id = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_RASTER_COPY_MOVE_CLONE,
                AnchorKind::Figure,
                u64::from(img_a.fig_id),
                sub_key,
            );
            if !seen_ids.insert(finding_id) {
                continue;
            }

            if let Ok(rec) = FindingRecord::new(
                finding_id,
                cfg.run_id,
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_RASTER_COPY_MOVE_CLONE,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                3,
                hp_ncc_q16,
                img_a.page_idx,
                img_a.bbox,
                SourceChannel::RawStreamBuf,
                0,
                0,
                witness,
            ) {
                findings.push(rec);
            }
        }
    }

    (findings, banks)
}
