//! Direct-oracle verification suite for Pillar 3 pure-Rust Raster Image & Plot Forensics
//! (`ns-audit::raster`: Detectors 700..=704).
//!
//! Every test generates deterministic procedural fixtures in-memory (zero external files,
//! zero panics/unwraps) and asserts both True-Positive detection and 0-False-Positive
//! negative controls.

use ns_audit::raster::{
    DETECTOR_RASTER_COPY_MOVE_CLONE, DETECTOR_RASTER_EDIT_ARTIFACT,
    DETECTOR_RASTER_PANEL_DUPLICATION, DETECTOR_RASTER_PLOT_CURVE_REUSE,
    DETECTOR_RASTER_SPLICE_SEAM, RansacConfig, RasterAuditConfig, RasterInput,
    audit_raster_document, match_keypoint_banks_crowd_ratio, match_panel_pair, photo_like_subrect,
};
use ns_core::ids::{DocId, RunId};
use ns_core::verdict::{EpistemicClass, VerdictKind};

#[derive(Copy, Clone)]
struct Lcg(u64);

impl Lcg {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        self.0
    }

    fn next_f32(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)
    }

    /// Approximate zero-mean unit-variance Gaussian via Irwin-Hall (sum of 12 uniforms - 6).
    fn next_gauss(&mut self) -> f32 {
        let mut s = 0.0f32;
        for _ in 0..12 {
            s += self.next_f32();
        }
        s - 6.0
    }
}

/// Procedurally synthesizes a rich micrograph-like grayscale image with Gaussian cellular blobs,
/// multi-frequency spatial structure, and realistic sensor noise.
fn synth_micrograph(w: usize, h: usize, seed: u64, noise_sigma: f32) -> Vec<u8> {
    let mut rng = Lcg::new(seed);
    let n_blobs = ((w * h) / 220).clamp(24, 320);
    let mut blobs = Vec::with_capacity(n_blobs);
    for _ in 0..n_blobs {
        let cx = rng.next_f32() * (w as f32);
        let cy = rng.next_f32() * (h as f32);
        let r = 2.0 + rng.next_f32() * 6.0;
        let amp = (rng.next_f32() * 2.0 - 1.0) * 75.0;
        blobs.push((cx, cy, r * r, amp));
    }

    let phase1 = rng.next_f32() * core::f32::consts::TAU;
    let phase2 = rng.next_f32() * core::f32::consts::TAU;
    let mut img = vec![0u8; w * h];
    for y in 0..h {
        let yf = y as f32;
        for x in 0..w {
            let xf = x as f32;
            let mut val = 128.0
                + 14.0 * libm::sinf(xf * 0.09 + phase1) * libm::cosf(yf * 0.07 + phase2)
                + 8.0 * libm::sinf((xf + yf) * 0.23 + phase1);
            for &(cx, cy, r2, amp) in &blobs {
                let dx = xf - cx;
                let dy = yf - cy;
                let d2 = dx * dx + dy * dy;
                if d2 < 9.0 * r2 {
                    val += amp * libm::expf(-d2 / (2.0 * r2));
                }
            }
            val += rng.next_gauss() * noise_sigma;
            img[y * w + x] = val.round().clamp(12.0, 244.0) as u8;
        }
    }
    img
}

fn make_input<'a>(
    fig_id: u32,
    page_idx: u32,
    w: usize,
    h: usize,
    gray: &'a [u8],
    is_photo_like: bool,
    is_jpeg: bool,
) -> RasterInput<'a> {
    let hash = *blake3::hash(gray).as_bytes();
    RasterInput {
        fig_id,
        page_idx,
        bbox: [40.0, 40.0, 40.0 + w as f32, 40.0 + h as f32],
        orig_width: w as u32,
        orig_height: h as u32,
        width: w as u32,
        height: h as u32,
        xobj_blake3: hash,
        gray,
        is_photo_like,
        is_jpeg,
        has_photoshop_8bim: false,
        has_adobe_app14: false,
        has_gimp_or_editor_comment: false,
        dqt_count: if is_jpeg { 2 } else { 0 },
        dqt_hash: if is_jpeg { 0x1234_5678 } else { 0 },
        est_quality_luma: if is_jpeg { 82 } else { 0 },
    }
}

// ============================================================================
// 1. Panel Duplication (DETECTOR_RASTER_PANEL_DUPLICATION = 700) — TP + 0-FP
// ============================================================================

#[test]
fn oracle_panel_duplication_mirror_invert_tp_and_clean_zero_fp() {
    let pw = 120usize;
    let ph = 120usize;
    let gutter = 20usize;
    let full_w = pw * 2 + gutter;
    let full_h = ph;

    let panel_a = synth_micrograph(pw, ph, 101, 7.0);
    assert!(photo_like_subrect(&panel_a, pw, 0, 0, pw, ph));

    // TP: Two-panel composite where Panel B is horizontally mirrored + contrast-inverted Panel A.
    let mut dup_img = vec![255u8; full_w * full_h];
    for y in 0..ph {
        for x in 0..pw {
            let va = panel_a[y * pw + x];
            dup_img[y * full_w + x] = va;
            dup_img[y * full_w + pw + gutter + (pw - 1 - x)] = 255u8.saturating_sub(va);
        }
    }

    let inp_tp = make_input(1, 0, full_w, full_h, &dup_img, true, false);
    let cfg = RasterAuditConfig {
        run_id: RunId(700),
        ..RasterAuditConfig::default()
    };
    let rep_tp = audit_raster_document(DocId(1001), &[inp_tp], &cfg);
    assert!(rep_tp.panels_extracted >= 2);
    let pan_hits: Vec<_> = rep_tp
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_PANEL_DUPLICATION)
        .collect();
    assert!(!pan_hits.is_empty(), "expected DETECTOR_RASTER_PANEL_DUPLICATION on mirrored+inverted panel");
    for f in &pan_hits {
        assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
        assert_eq!(f.verdict, VerdictKind::Inconsistent);
        assert!(f.witness_blob.starts_with(b"RPAN"));
        // Transform code must have flipH (1) and contrast-invert bit (0x08).
        let tcode = f.witness_blob[20];
        assert_eq!(tcode & 0x08, 0x08, "expected contrast-inverted bit in transform_code");
    }

    // Verify public match_panel_pair works identically on extracted signatures.
    let mut direct_match = false;
    for i in 0..rep_tp.panel_signatures.len() {
        for j in (i + 1)..rep_tp.panel_signatures.len() {
            if match_panel_pair(&rep_tp.panel_signatures[i], &rep_tp.panel_signatures[j]).is_some() {
                direct_match = true;
            }
        }
    }
    assert!(direct_match, "public match_panel_pair must confirm panel match");

    // 0-FP: Two independent noisy micrographs separated by the same gutter.
    let panel_b_clean = synth_micrograph(pw, ph, 202, 7.0);
    let mut clean_img = vec![255u8; full_w * full_h];
    for y in 0..ph {
        for x in 0..pw {
            clean_img[y * full_w + x] = panel_a[y * pw + x];
            clean_img[y * full_w + pw + gutter + x] = panel_b_clean[y * pw + x];
        }
    }
    let inp_clean = make_input(2, 0, full_w, full_h, &clean_img, true, false);
    let rep_clean = audit_raster_document(DocId(1002), &[inp_clean], &cfg);
    assert!(
        rep_clean.findings.is_empty(),
        "clean independent two-panel micrograph must produce 0 findings, got {}",
        rep_clean.findings.len()
    );
}

// ============================================================================
// 2. Copy-Move Clone (DETECTOR_RASTER_COPY_MOVE_CLONE = 701) — TP + 0-FP + Lattice
// ============================================================================

#[test]
fn oracle_copy_move_clone_tp_and_clean_plus_periodic_zero_fp() {
    let w = 320usize;
    let h = 240usize;
    let base = synth_micrograph(w, h, 303, 9.0);

    // TP: Clone a 72×72 rich textured patch from (24, 32) to (180, 120) (~179 px away).
    let mut cloned = base.clone();
    let patch_sz = 72usize;
    let (sx, sy) = (24usize, 32usize);
    let (dx, dy) = (180usize, 120usize);
    for py in 0..patch_sz {
        for px in 0..patch_sz {
            cloned[(dy + py) * w + (dx + px)] = base[(sy + py) * w + (sx + px)];
        }
    }

    let cfg = RasterAuditConfig {
        run_id: RunId(701),
        ..RasterAuditConfig::default()
    };
    let inp_tp = make_input(10, 0, w, h, &cloned, true, false);
    let rep_tp = audit_raster_document(DocId(2001), &[inp_tp], &cfg);
    let clone_hits: Vec<_> = rep_tp
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_COPY_MOVE_CLONE)
        .collect();
    assert!(!clone_hits.is_empty(), "expected DETECTOR_RASTER_COPY_MOVE_CLONE on 72x72 cloned patch");
    for f in &clone_hits {
        assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
        assert_eq!(f.verdict, VerdictKind::Inconsistent);
        assert!(f.witness_blob.starts_with(b"RCLN"));
        assert_eq!(f.witness_blob[4], 1, "expected kind=1 (clone)");
    }

    // Also exercise public match_keypoint_banks_crowd_ratio across two separate duplicate figures.
    let img_a = synth_micrograph(220, 180, 404, 8.0);
    let inp_a = make_input(11, 0, 220, 180, &img_a, true, false);
    let inp_b = make_input(12, 1, 220, 180, &img_a, true, false);
    let rep_a = audit_raster_document(DocId(2002), &[inp_a], &cfg);
    let rep_b = audit_raster_document(DocId(2003), &[inp_b], &cfg);
    assert!(!rep_a.keypoint_banks.is_empty() && !rep_b.keypoint_banks.is_empty());
    let bank_matches = match_keypoint_banks_crowd_ratio(
        &rep_a.keypoint_banks[0],
        &rep_b.keypoint_banks[0],
        0.78,
        &RansacConfig::for_photo(42, 15, 40.0),
        None,
    );
    assert!(!bank_matches.is_empty(), "crowd-ratio bank matcher must detect cross-doc dup");

    // 0-FP A: Clean textured micrograph with no clone.
    let inp_clean = make_input(13, 0, w, h, &base, true, false);
    let rep_clean = audit_raster_document(DocId(2004), &[inp_clean], &cfg);
    let clean_clone_hits: Vec<_> = rep_clean
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_COPY_MOVE_CLONE)
        .collect();
    assert!(
        clean_clone_hits.is_empty(),
        "clean micrograph must yield 0 copy-move findings, got {}",
        clean_clone_hits.len()
    );

    // 0-FP B: Regular periodic textured lattice (40×40 tile repeated across 320×240).
    let tile_sz = 40usize;
    let tile = synth_micrograph(tile_sz, tile_sz, 505, 8.0);
    let mut lattice = vec![0u8; w * h];
    let mut jitter_rng = Lcg::new(506);
    for y in 0..h {
        for x in 0..w {
            let base_v = f32::from(tile[(y % tile_sz) * tile_sz + (x % tile_sz)]);
            let v = (base_v + jitter_rng.next_gauss() * 1.0).round().clamp(10.0, 245.0) as u8;
            lattice[y * w + x] = v;
        }
    }
    let inp_lat = make_input(14, 0, w, h, &lattice, true, false);
    let rep_lat = audit_raster_document(DocId(2005), &[inp_lat], &cfg);
    let lat_hits: Vec<_> = rep_lat
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_COPY_MOVE_CLONE)
        .collect();
    assert!(
        lat_hits.is_empty(),
        "periodic lattice must be suppressed (0 copy-move findings), got {}",
        lat_hits.len()
    );
}

// ============================================================================
// 3. Western Blot Splice Seam & Flat-Fill Eraser (DETECTOR_RASTER_SPLICE_SEAM = 702)
// ============================================================================

#[test]
fn oracle_splice_seam_and_flat_eraser_tp_and_clean_zero_fp() {
    let w = 240usize;
    let h = 160usize;
    let cfg = RasterAuditConfig {
        run_id: RunId(702),
        ..RasterAuditConfig::default()
    };

    // Build a realistic noisy Western-blot gel background (mean ~115, Gaussian noise sigma ~7,
    // plus soft blot bands).
    let mut rng = Lcg::new(601);
    let mut gel_clean = vec![0u8; w * h];
    for y in 0..h {
        let band = if (60..85).contains(&y) {
            let dy = (y as f32 - 72.5) / 6.0;
            -30.0 * libm::expf(-0.5 * dy * dy)
        } else {
            0.0
        };
        for x in 0..w {
            let lane_mod = 6.0 * libm::sinf((x as f32) * 0.08);
            let v = 115.0 + band + lane_mod + rng.next_gauss() * 7.5;
            gel_clean[y * w + x] = v.round().clamp(16.0, 240.0) as u8;
        }
    }

    // TP A: Abrupt vertical splice discontinuity (+28 intensity step along full column x = 124).
    let mut gel_spliced = gel_clean.clone();
    let splice_x = 124usize;
    for y in 0..h {
        for x in splice_x..w {
            gel_spliced[y * w + x] = gel_spliced[y * w + x].saturating_add(28);
        }
    }
    let inp_splice = make_input(20, 0, w, h, &gel_spliced, true, false);
    let rep_splice = audit_raster_document(DocId(3001), &[inp_splice], &cfg);
    let splice_hits: Vec<_> = rep_splice
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_SPLICE_SEAM && f.witness_blob.get(4) == Some(&0))
        .collect();
    assert!(!splice_hits.is_empty(), "expected vertical splice seam (mode=0) on +28 step gel");
    for f in &splice_hits {
        assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
        assert_eq!(f.verdict, VerdictKind::Inconsistent);
        assert!(f.witness_blob.starts_with(b"RSPL"));
    }

    // TP B: Noisy micrograph with an interior 28×28 flat-fill whiteout box.
    let mut eraser_img = synth_micrograph(240, 180, 602, 18.0);
    for y in 74..102 {
        for x in 98..126 {
            eraser_img[y * 240 + x] = 254;
        }
    }
    let inp_eraser = make_input(21, 0, 240, 180, &eraser_img, true, false);
    let rep_eraser = audit_raster_document(DocId(3002), &[inp_eraser], &cfg);
    let eraser_hits: Vec<_> = rep_eraser
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_SPLICE_SEAM && f.witness_blob.get(4) == Some(&2))
        .collect();
    assert!(!eraser_hits.is_empty(), "expected flat-fill eraser patch (mode=2) on 28x28 whiteout box");

    // 0-FP A: Clean noisy Western blot.
    let inp_clean_gel = make_input(22, 0, w, h, &gel_clean, true, false);
    let rep_clean_gel = audit_raster_document(DocId(3003), &[inp_clean_gel], &cfg);
    let gel_fp: Vec<_> = rep_clean_gel
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_SPLICE_SEAM)
        .collect();
    assert!(gel_fp.is_empty(), "clean noisy blot must yield 0 splice findings, got {}", gel_fp.len());

    // 0-FP B: Smooth gradient with mild sensor noise.
    let mut grad_rng = Lcg::new(603);
    let mut smooth_grad = vec![0u8; w * h];
    for y in 0..h {
        for x in 0..w {
            let base = 40.0 + 160.0 * (x as f32 / w as f32) + 20.0 * (y as f32 / h as f32);
            smooth_grad[y * w + x] = (base + grad_rng.next_gauss() * 5.0).round().clamp(16.0, 245.0) as u8;
        }
    }
    let inp_grad = make_input(23, 0, w, h, &smooth_grad, true, false);
    let rep_grad = audit_raster_document(DocId(3004), &[inp_grad], &cfg);
    let grad_fp: Vec<_> = rep_grad
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_SPLICE_SEAM)
        .collect();
    assert!(grad_fp.is_empty(), "smooth gradient must yield 0 splice findings, got {}", grad_fp.len());
}

// ============================================================================
// 4. Rasterized Plot Curve-Ink Reuse (DETECTOR_RASTER_PLOT_CURVE_REUSE = 703)
// ============================================================================

/// Generates a rich multi-peak noisy measurement trace `y(t) in [0, 1]` for `t in [0, 1]`.
fn synth_curve_profile(n_pts: usize, seed: u64) -> Vec<f32> {
    let mut rng = Lcg::new(seed);
    let mut peaks = Vec::with_capacity(14);
    for i in 0..14 {
        let center = (i as f32 + 0.5) / 14.0 + (rng.next_f32() - 0.5) * 0.04;
        let width = 0.012 + rng.next_f32() * 0.024;
        let height = 0.25 + rng.next_f32() * 0.70;
        peaks.push((center, width, height));
    }
    let mut ys = Vec::with_capacity(n_pts);
    let mut lo = f32::INFINITY;
    let mut hi = f32::NEG_INFINITY;
    for i in 0..n_pts {
        let t = (i as f32) / ((n_pts - 1) as f32);
        let mut v = 0.0f32;
        for &(c, s, a) in &peaks {
            let d = (t - c) / s;
            v += a / (1.0 + d * d);
        }
        // Deterministic measurement wiggle/noise.
        v += 0.05 * libm::sinf(t * 97.0 + seed as f32) + 0.03 * libm::cosf(t * 163.0);
        v += (rng.next_f32() - 0.5) * 0.06;
        lo = lo.min(v);
        hi = hi.max(v);
        ys.push(v);
    }
    let span = (hi - lo).max(1e-5);
    for v in &mut ys {
        *v = (*v - lo) / span;
    }
    ys
}

fn draw_line_seg(img: &mut [u8], dims: (usize, usize), p0: (f32, f32), p1: (f32, f32), val: u8) {
    let (w, h) = dims;
    let (x0, y0) = p0;
    let (x1, y1) = p1;
    let dx = x1 - x0;
    let dy = y1 - y0;
    let steps = (dx.abs().max(dy.abs()).ceil() as usize).max(1);
    for s in 0..=steps {
        let t = (s as f32) / (steps as f32);
        let px = (x0 + t * dx).round() as isize;
        let py = (y0 + t * dy).round() as isize;
        for oy in 0..=1isize {
            for ox in 0..=1isize {
                let xx = px + ox;
                let yy = py + oy;
                if xx >= 0 && yy >= 0 && (xx as usize) < w && (yy as usize) < h {
                    let idx = (yy as usize) * w + (xx as usize);
                    img[idx] = img[idx].min(val);
                }
            }
        }
    }
}

/// Renders a 300×220 raster chart with axes, gridlines, tick marks, and a plotted curve inside
/// `[x0..x0+x_span] × [y_top..y_top+y_span]`.
fn render_raster_chart(
    dims: (usize, usize),
    profile: &[f32],
    curve_box: [f32; 4],
    axis_offset: usize,
) -> Vec<u8> {
    let (w, h) = dims;
    let [x0, x_span, y_top, y_span] = curve_box;
    let mut img = vec![255u8; w * h];

    // Draw outer plot axes (long straight horizontal/vertical runs >= 180 px).
    let ax_l = 18 + axis_offset;
    let ax_r = w - 12;
    let ax_t = 14;
    let ax_b = h - 22 + axis_offset.min(4);
    for x in ax_l..ax_r {
        img[ax_b * w + x] = 20;
        img[(ax_b - 1) * w + x] = 20;
        img[ax_t * w + x] = 160;
    }
    for y in ax_t..=ax_b {
        img[y * w + ax_l] = 20;
        img[y * w + ax_l + 1] = 20;
        img[y * w + ax_r - 1] = 160;
    }

    // Draw interior gridlines (long straight runs) & short exterior tick marks.
    for g in 1..4 {
        let gy = ax_t + (ax_b - ax_t) * g / 4;
        for x in (ax_l + 2)..(ax_r - 1) {
            img[gy * w + x] = 180;
        }
        for tx in (ax_l.saturating_sub(5))..ax_l {
            img[gy * w + tx] = 20;
        }
    }
    for g in 1..5 {
        let gx = ax_l + (ax_r - ax_l) * g / 5;
        for y in (ax_t + 1)..(ax_b - 1) {
            img[y * w + gx] = 180;
        }
        for ty in (ax_b + 1)..(ax_b + 6).min(h) {
            img[ty * w + gx] = 20;
        }
    }

    // Draw curve polyline.
    let n = profile.len();
    for i in 1..n {
        let t0 = (i - 1) as f32 / ((n - 1) as f32);
        let t1 = i as f32 / ((n - 1) as f32);
        let px0 = x0 + t0 * x_span;
        let py0 = y_top + (1.0 - profile[i - 1]) * y_span;
        let px1 = x0 + t1 * x_span;
        let py1 = y_top + (1.0 - profile[i]) * y_span;
        draw_line_seg(&mut img, (w, h), (px0, py0), (px1, py1), 10);
    }

    img
}

#[test]
fn oracle_plot_curve_reuse_anisotropic_scale_tp_and_independent_zero_fp() {
    let w = 300usize;
    let h = 220usize;
    let curve_a = synth_curve_profile(200, 701);
    let curve_b_indep = synth_curve_profile(200, 999);

    // Chart A: curve spans 192 px horizontally × 150 px vertically.
    let chart_a = render_raster_chart((w, h), &curve_a, [34.0, 192.0, 28.0, 150.0], 0);
    // Chart B (TP): exact same curve stretched 1.25× horizontally (240 px) and 0.85× vertically (127.5 px).
    let chart_b_dup =
        render_raster_chart((w, h), &curve_a, [28.0, 192.0 * 1.25, 42.0, 150.0 * 0.85], 3);
    // Chart C (0-FP): independent multi-peak curve.
    let chart_c_clean = render_raster_chart((w, h), &curve_b_indep, [28.0, 220.0, 32.0, 140.0], 2);

    let cfg = RasterAuditConfig {
        run_id: RunId(703),
        ..RasterAuditConfig::default()
    };

    // TP check: Chart A + Chart B.
    let inp_a = make_input(30, 0, w, h, &chart_a, false, false);
    let inp_b = make_input(31, 1, w, h, &chart_b_dup, false, false);
    let rep_tp = audit_raster_document(DocId(4001), &[inp_a, inp_b], &cfg);
    let plot_hits: Vec<_> = rep_tp
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_PLOT_CURVE_REUSE)
        .collect();
    assert!(
        !plot_hits.is_empty(),
        "expected DETECTOR_RASTER_PLOT_CURVE_REUSE on 1.25x/0.85x stretched reused curve"
    );
    for f in &plot_hits {
        assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
        assert_eq!(f.verdict, VerdictKind::Inconsistent);
        assert!(f.witness_blob.starts_with(b"RPLT"));
        assert_eq!(f.witness_blob[4], 0, "expected kind=0 (plot_dup)");
        let sx = f32::from(u16::from_le_bytes([f.witness_blob[15], f.witness_blob[16]])) / 10_000.0;
        let sy = f32::from(u16::from_le_bytes([f.witness_blob[17], f.witness_blob[18]])) / 10_000.0;
        assert!((sx - 1.25).abs() < 0.15, "expected sx ~ 1.25, got {sx}");
        assert!((sy - 0.85).abs() < 0.15, "expected sy ~ 0.85, got {sy}");
    }
    assert!(
        rep_tp.keypoint_banks.iter().any(|b| b.is_plot_channel),
        "plot keypoint banks must be exported with is_plot_channel=true"
    );

    // 0-FP check: Chart A + independent Chart C.
    let inp_c = make_input(32, 1, w, h, &chart_c_clean, false, false);
    let rep_clean = audit_raster_document(DocId(4002), &[inp_a, inp_c], &cfg);
    let clean_hits: Vec<_> = rep_clean
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_PLOT_CURVE_REUSE)
        .collect();
    assert!(
        clean_hits.is_empty(),
        "two independent multi-peak charts must yield 0 plot reuse findings, got {}",
        clean_hits.len()
    );
}

// ============================================================================
// 5. JPEG 8×8 Block-Grid Misalignment & Editor Artifact (DETECTOR_RASTER_EDIT_ARTIFACT = 704)
// ============================================================================

/// Simulates 8×8 block-quantized JPEG blocking aligned to grid phase `(ox, oy)` inside
/// `[rx0..rx1) × [ry0..ry1)`. Each 8×8 block is quantized to coarse step `q_step` around its
/// block mean, producing authentic 8×8 block boundary discontinuities.
fn apply_8x8_quant_blocking(
    src: &[u8],
    dst: &mut [u8],
    stride: usize,
    rect: [usize; 4],
    phase: (usize, usize),
    q_step: f32,
) {
    let [rx0, ry0, rx1, ry1] = rect;
    let (ox, oy) = phase;
    let mut by = ry0;
    while by < ry1 {
        let rem_y = (by + 8 - oy) % 8;
        let next_by = (by + (8 - rem_y)).min(ry1);
        let mut bx = rx0;
        while bx < rx1 {
            let rem_x = (bx + 8 - ox) % 8;
            let next_bx = (bx + (8 - rem_x)).min(rx1);

            let mut sum = 0.0f32;
            let mut cnt = 0usize;
            for y in by..next_by {
                for x in bx..next_bx {
                    sum += f32::from(src[y * stride + x]);
                    cnt += 1;
                }
            }
            if cnt > 0 {
                let mean = sum / (cnt as f32);
                let q_mean = (mean / q_step).round() * q_step;
                for y in by..next_by {
                    for x in bx..next_bx {
                        let residual = (f32::from(src[y * stride + x]) - mean) * 0.25;
                        let v = (q_mean + residual).round().clamp(16.0, 240.0) as u8;
                        dst[y * stride + x] = v;
                    }
                }
            }
            bx = next_bx;
        }
        by = next_by;
    }
}

#[test]
fn oracle_jpeg_grid_misalignment_tp_and_uniform_grid_zero_fp() {
    let w = 256usize;
    let h = 256usize;
    let base = synth_micrograph(w, h, 801, 14.0);
    let cfg = RasterAuditConfig {
        run_id: RunId(704),
        ..RasterAuditConfig::default()
    };

    // Clean uniform (0, 0) 8×8 quantized JPEG image.
    let mut uniform_jpeg = base.clone();
    apply_8x8_quant_blocking(&base, &mut uniform_jpeg, w, [0, 0, w, h], (0, 0), 16.0);

    // TP: Paste an interior 96×96 region quantized on shifted phase (3, 5).
    let mut spliced_jpeg = uniform_jpeg.clone();
    let donor = synth_micrograph(w, h, 802, 14.0);
    apply_8x8_quant_blocking(
        &donor,
        &mut spliced_jpeg,
        w,
        [83, 77, 83 + 96, 77 + 96],
        (3, 5),
        16.0,
    );

    let inp_tp = make_input(40, 0, w, h, &spliced_jpeg, true, true);
    let rep_tp = audit_raster_document(DocId(5001), &[inp_tp], &cfg);
    let jpg_hits: Vec<_> = rep_tp
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_EDIT_ARTIFACT && f.witness_blob.get(4) == Some(&0))
        .collect();
    assert!(
        !jpg_hits.is_empty(),
        "expected DETECTOR_RASTER_EDIT_ARTIFACT (mode=0) on (3,5)-shifted 96x96 pasted JPEG region"
    );
    for f in &jpg_hits {
        assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
        assert_eq!(f.verdict, VerdictKind::Inconsistent);
        assert!(f.witness_blob.starts_with(b"RJPG"));
        let phase_xy = f.witness_blob[9];
        assert_eq!(phase_xy, (3u8 << 4) | 5u8, "expected detected phase (ox=3, oy=5)");
    }

    // 0-FP: Clean uniform (0, 0) blocked JPEG image.
    let inp_clean = make_input(41, 0, w, h, &uniform_jpeg, true, true);
    let rep_clean = audit_raster_document(DocId(5002), &[inp_clean], &cfg);
    let clean_hits: Vec<_> = rep_clean
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_EDIT_ARTIFACT)
        .collect();
    assert!(
        clean_hits.is_empty(),
        "clean uniform (0,0) JPEG must produce 0 edit artifact findings, got {}",
        clean_hits.len()
    );

    // Bonus Mode 1 (editor tag + noise variance outlier): benign Photoshop save -> 0 FPs,
    // localized noise splice + Photoshop tag -> TP.
    let mut benign_ps = make_input(42, 0, w, h, &uniform_jpeg, true, true);
    benign_ps.has_photoshop_8bim = true;
    let rep_benign = audit_raster_document(DocId(5003), &[benign_ps], &cfg);
    let benign_mode1: Vec<_> = rep_benign
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_EDIT_ARTIFACT && f.witness_blob.get(4) == Some(&1))
        .collect();
    assert!(benign_mode1.is_empty(), "benign Photoshop-saved clean JPEG must yield 0 mode-1 findings");

    let mut noisy_splice = synth_micrograph(w, h, 803, 3.0);
    let mut noise_rng = Lcg::new(804);
    for y in 80..112 {
        for x in 80..112 {
            let v = f32::from(noisy_splice[y * w + x]) + noise_rng.next_gauss() * 24.0;
            noisy_splice[y * w + x] = v.round().clamp(16.0, 240.0) as u8;
        }
    }
    let mut ps_outlier = make_input(43, 0, w, h, &noisy_splice, true, true);
    ps_outlier.has_photoshop_8bim = true;
    let rep_outlier = audit_raster_document(DocId(5004), &[ps_outlier], &cfg);
    let outlier_hits: Vec<_> = rep_outlier
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_RASTER_EDIT_ARTIFACT && f.witness_blob.get(4) == Some(&1))
        .collect();
    assert!(!outlier_hits.is_empty(), "Photoshop-tagged local high-frequency noise outlier must fire mode=1");
}
