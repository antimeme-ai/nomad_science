//! Western-blot / gel splice seam & flat-fill eraser patch detection
//! (`DETECTOR_RASTER_SPLICE_SEAM = 702`) and JPEG 8×8 block-grid misalignment / editor
//! noise-variance outlier detection (`DETECTOR_RASTER_EDIT_ARTIFACT = 704`).

use std::collections::{HashSet, VecDeque};

use ns_core::ids::{AnchorKind, DocId, FindingId, RunId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};

use crate::raster::{
    DETECTOR_RASTER_EDIT_ARTIFACT, DETECTOR_RASTER_SPLICE_SEAM, RasterInput, photo_like_subrect,
    segment_panels,
};

fn median_f32(vals: &mut [f32]) -> f32 {
    if vals.is_empty() {
        return 0.0;
    }
    vals.sort_by(f32::total_cmp);
    let mid = vals.len() / 2;
    if vals.len() % 2 == 1 {
        vals[mid]
    } else {
        0.5 * (vals[mid - 1] + vals[mid])
    }
}

fn subrect_std(gray: &[u8], stride: usize, x0: usize, y0: usize, w: usize, h: usize) -> f32 {
    if w == 0 || h == 0 || stride == 0 {
        return 0.0;
    }
    let n = (w * h) as f64;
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

// ============================================================================
// DETECTOR_RASTER_SPLICE_SEAM (702)
// ============================================================================

struct SeamHit {
    mode: u8,
    coord: u32,
    score: f32,
}

fn scan_vertical_splice_seam(
    gray: &[u8],
    stride: usize,
    rx: usize,
    ry: usize,
    w: usize,
    h: usize,
) -> Option<SeamHit> {
    if w < 96 || h < 64 {
        return None;
    }
    let x_margin = ((0.12 * w as f32).ceil() as usize).max(6);
    if 2 * x_margin + 4 >= w {
        return None;
    }
    let y_margin = ((0.04 * h as f32).floor() as usize).min(h / 4);
    let y0 = ry + y_margin;
    let y1 = ry + h - y_margin;
    let row_cnt = y1.saturating_sub(y0);
    if row_cnt < 32 {
        return None;
    }

    let mut j_vals = vec![0.0f32; w];
    let mut same_dir_frac = vec![0.0f32; w];
    let mut sign_cons = vec![0.0f32; w];
    let mut abs_diffs = Vec::with_capacity(row_cnt);

    for x in 1..w {
        abs_diffs.clear();
        let mut pos_big = 0usize;
        let mut neg_big = 0usize;
        let mut sign_sum = 0i32;
        let gx = rx + x;
        for y in y0..y1 {
            let row = y * stride;
            let d = i32::from(gray[row + gx]) - i32::from(gray[row + gx - 1]);
            abs_diffs.push(d.unsigned_abs() as f32);
            if d >= 10 {
                pos_big += 1;
            } else if d <= -10 {
                neg_big += 1;
            }
            if d > 0 {
                sign_sum += 1;
            } else if d < 0 {
                sign_sum -= 1;
            }
        }
        j_vals[x] = median_f32(&mut abs_diffs);
        same_dir_frac[x] = (pos_big.max(neg_big) as f32) / (row_cnt as f32);
        sign_cons[x] = (sign_sum.unsigned_abs() as f32) / (row_cnt as f32);
    }

    let mut nb_buf = Vec::with_capacity(21);
    let mut dev_buf = Vec::with_capacity(21);
    let mut best: Option<SeamHit> = None;

    for x in x_margin..(w - x_margin) {
        let jx = j_vals[x];
        if jx < 12.0 || same_dir_frac[x] < 0.70 || sign_cons[x] < 0.65 {
            continue;
        }
        let nb_lo = x.saturating_sub(10).max(1);
        let nb_hi = (x + 10).min(w - 1);
        nb_buf.clear();
        for (k, &jk) in j_vals.iter().enumerate().take(nb_hi + 1).skip(nb_lo) {
            if k != x {
                nb_buf.push(jk);
            }
        }
        if nb_buf.len() < 8 {
            continue;
        }
        let med_nb = median_f32(&mut nb_buf);
        dev_buf.clear();
        for &v in &nb_buf {
            dev_buf.push((v - med_nb).abs());
        }
        let mad_nb = median_f32(&mut dev_buf);
        let scale = (1.4826 * mad_nb).max(0.5);
        let z_score = (jx - med_nb) / scale;
        if z_score < 10.0 {
            continue;
        }

        // Flanking 5-column strips must both carry genuine photo texture (rejects borders/gutters).
        let left_std = subrect_std(gray, stride, rx + x - 5, y0, 5, row_cnt);
        let right_std = subrect_std(gray, stride, rx + x, y0, 5, row_cnt);
        if left_std < 4.0 || right_std < 4.0 {
            continue;
        }

        if best.as_ref().is_none_or(|b| z_score > b.score) {
            best = Some(SeamHit {
                mode: 0,
                coord: (rx + x) as u32,
                score: z_score,
            });
        }
    }

    best
}

fn scan_horizontal_splice_seam(
    gray: &[u8],
    stride: usize,
    rx: usize,
    ry: usize,
    w: usize,
    h: usize,
) -> Option<SeamHit> {
    if w < 96 || h < 64 {
        return None;
    }
    let y_margin = ((0.12 * h as f32).ceil() as usize).max(6);
    if 2 * y_margin + 4 >= h {
        return None;
    }
    let x_margin = ((0.04 * w as f32).floor() as usize).min(w / 4);
    let x0 = rx + x_margin;
    let x1 = rx + w - x_margin;
    let col_cnt = x1.saturating_sub(x0);
    if col_cnt < 32 {
        return None;
    }

    let mut j_vals = vec![0.0f32; h];
    let mut same_dir_frac = vec![0.0f32; h];
    let mut sign_cons = vec![0.0f32; h];
    let mut abs_diffs = Vec::with_capacity(col_cnt);

    for y in 1..h {
        abs_diffs.clear();
        let mut pos_big = 0usize;
        let mut neg_big = 0usize;
        let mut sign_sum = 0i32;
        let gy = ry + y;
        let cur_row = gy * stride;
        let prev_row = (gy - 1) * stride;
        for x in x0..x1 {
            let d = i32::from(gray[cur_row + x]) - i32::from(gray[prev_row + x]);
            abs_diffs.push(d.unsigned_abs() as f32);
            if d >= 10 {
                pos_big += 1;
            } else if d <= -10 {
                neg_big += 1;
            }
            if d > 0 {
                sign_sum += 1;
            } else if d < 0 {
                sign_sum -= 1;
            }
        }
        j_vals[y] = median_f32(&mut abs_diffs);
        same_dir_frac[y] = (pos_big.max(neg_big) as f32) / (col_cnt as f32);
        sign_cons[y] = (sign_sum.unsigned_abs() as f32) / (col_cnt as f32);
    }

    let mut nb_buf = Vec::with_capacity(21);
    let mut dev_buf = Vec::with_capacity(21);
    let mut best: Option<SeamHit> = None;

    for y in y_margin..(h - y_margin) {
        let jy = j_vals[y];
        if jy < 12.0 || same_dir_frac[y] < 0.70 || sign_cons[y] < 0.65 {
            continue;
        }
        let nb_lo = y.saturating_sub(10).max(1);
        let nb_hi = (y + 10).min(h - 1);
        nb_buf.clear();
        for (k, &jk) in j_vals.iter().enumerate().take(nb_hi + 1).skip(nb_lo) {
            if k != y {
                nb_buf.push(jk);
            }
        }
        if nb_buf.len() < 8 {
            continue;
        }
        let med_nb = median_f32(&mut nb_buf);
        dev_buf.clear();
        for &v in &nb_buf {
            dev_buf.push((v - med_nb).abs());
        }
        let mad_nb = median_f32(&mut dev_buf);
        let scale = (1.4826 * mad_nb).max(0.5);
        let z_score = (jy - med_nb) / scale;
        if z_score < 10.0 {
            continue;
        }

        let top_std = subrect_std(gray, stride, x0, ry + y - 5, col_cnt, 5);
        let bot_std = subrect_std(gray, stride, x0, ry + y, col_cnt, 5);
        if top_std < 4.0 || bot_std < 4.0 {
            continue;
        }

        if best.as_ref().is_none_or(|b| z_score > b.score) {
            best = Some(SeamHit {
                mode: 1,
                coord: (ry + y) as u32,
                score: z_score,
            });
        }
    }

    best
}

fn scan_flat_eraser_patch(
    gray: &[u8],
    stride: usize,
    rx: usize,
    ry: usize,
    w: usize,
    h: usize,
) -> Option<SeamHit> {
    if w < 96 || h < 64 {
        return None;
    }
    // Exclude outer 15% border where inset scale bars and panel letters live.
    let x_lo = ((0.15 * w as f32).ceil() as usize).max(8);
    let x_hi = w.saturating_sub(x_lo);
    let y_lo = ((0.15 * h as f32).ceil() as usize).max(8);
    let y_hi = h.saturating_sub(y_lo);
    if x_hi <= x_lo + 20 || y_hi <= y_lo + 20 {
        return None;
    }

    let tw = (w.saturating_sub(8)) / 4 + 1;
    let th = (h.saturating_sub(8)) / 4 + 1;
    if tw == 0 || th == 0 {
        return None;
    }

    let mut flat = vec![false; tw * th];
    for ty in 0..th {
        let py = ty * 4;
        if py < y_lo || py + 8 > y_hi {
            continue;
        }
        for tx in 0..tw {
            let px = tx * 4;
            if px < x_lo || px + 8 > x_hi {
                continue;
            }
            let mut mn = 255u8;
            let mut mx = 0u8;
            for yy in (ry + py)..(ry + py + 8) {
                let row = yy * stride;
                for xx in (rx + px)..(rx + px + 8) {
                    let v = gray[row + xx];
                    mn = mn.min(v);
                    mx = mx.max(v);
                }
            }
            if mx - mn <= 2 {
                flat[ty * tw + tx] = true;
            }
        }
    }

    let mut visited = vec![false; tw * th];
    let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
    let mut best: Option<SeamHit> = None;

    for sy in 0..th {
        for sx in 0..tw {
            let start = sy * tw + sx;
            if !flat[start] || visited[start] {
                continue;
            }
            visited[start] = true;
            queue.clear();
            queue.push_back((sx, sy));
            let mut min_tx = sx;
            let mut max_tx = sx;
            let mut min_ty = sy;
            let mut max_ty = sy;
            let mut tile_cnt = 0usize;

            while let Some((cx, cy)) = queue.pop_front() {
                tile_cnt += 1;
                min_tx = min_tx.min(cx);
                max_tx = max_tx.max(cx);
                min_ty = min_ty.min(cy);
                max_ty = max_ty.max(cy);

                let nbrs = [
                    (cx.wrapping_sub(1), cy),
                    (cx + 1, cy),
                    (cx, cy.wrapping_sub(1)),
                    (cx, cy + 1),
                ];
                for (nx, ny) in nbrs {
                    if nx < tw && ny < th {
                        let idx = ny * tw + nx;
                        if flat[idx] && !visited[idx] {
                            visited[idx] = true;
                            queue.push_back((nx, ny));
                        }
                    }
                }
            }

            if tile_cnt < 9 {
                continue;
            }

            let mut px0 = min_tx * 4;
            let mut py0 = min_ty * 4;
            let mut px1 = (max_tx * 4 + 8).min(w);
            let mut py1 = (max_ty * 4 + 8).min(h);

            // Sample interior patch median.
            let mut patch_vals = Vec::with_capacity((px1 - px0) * (py1 - py0));
            for y in (ry + py0)..(ry + py1) {
                let row = y * stride;
                for x in (rx + px0)..(rx + px1) {
                    patch_vals.push(f32::from(gray[row + x]));
                }
            }
            let patch_med = median_f32(&mut patch_vals);

            // Snap bounding box outward by up to 3 px if unaligned to stride-4 grid so the
            // 6 px surrounding border ring lands directly on the surrounding texture.
            let mut snapped_px0 = px0;
            for _ in 0..3 {
                if snapped_px0 <= x_lo {
                    break;
                }
                let test_x = rx + snapped_px0 - 1;
                let all_flat = ((ry + py0)..(ry + py1))
                    .all(|y| (f32::from(gray[y * stride + test_x]) - patch_med).abs() <= 2.5);
                if all_flat {
                    snapped_px0 -= 1;
                } else {
                    break;
                }
            }
            let mut snapped_px1 = px1;
            for _ in 0..3 {
                if snapped_px1 >= x_hi {
                    break;
                }
                let test_x = rx + snapped_px1;
                let all_flat = ((ry + py0)..(ry + py1))
                    .all(|y| (f32::from(gray[y * stride + test_x]) - patch_med).abs() <= 2.5);
                if all_flat {
                    snapped_px1 += 1;
                } else {
                    break;
                }
            }
            let mut snapped_py0 = py0;
            for _ in 0..3 {
                if snapped_py0 <= y_lo {
                    break;
                }
                let row = (ry + snapped_py0 - 1) * stride;
                let all_flat = ((rx + snapped_px0)..(rx + snapped_px1))
                    .all(|x| (f32::from(gray[row + x]) - patch_med).abs() <= 2.5);
                if all_flat {
                    snapped_py0 -= 1;
                } else {
                    break;
                }
            }
            let mut snapped_py1 = py1;
            for _ in 0..3 {
                if snapped_py1 >= y_hi {
                    break;
                }
                let row = (ry + snapped_py1) * stride;
                let all_flat = ((rx + snapped_px0)..(rx + snapped_px1))
                    .all(|x| (f32::from(gray[row + x]) - patch_med).abs() <= 2.5);
                if all_flat {
                    snapped_py1 += 1;
                } else {
                    break;
                }
            }
            px0 = snapped_px0;
            px1 = snapped_px1;
            py0 = snapped_py0;
            py1 = snapped_py1;

            let bw = px1.saturating_sub(px0);
            let bh = py1.saturating_sub(py0);
            if bw < 20 || bh < 20 {
                continue;
            }
            if px0 < 6 || py0 < 6 || px1 + 6 > w || py1 + 6 > h {
                continue;
            }

            // Require strict rectangular flat fill inside the snapped bbox.
            let mut flat_px = 0usize;
            let total_px = bw * bh;
            for y in (ry + py0)..(ry + py1) {
                let row = y * stride;
                for x in (rx + px0)..(rx + px1) {
                    if (f32::from(gray[row + x]) - patch_med).abs() <= 2.5 {
                        flat_px += 1;
                    }
                }
            }
            let fill_ratio = (flat_px as f32) / (total_px as f32);
            let is_saturated_extreme = patch_med <= 5.0 || patch_med >= 252.0;
            let min_fill = if is_saturated_extreme { 0.92 } else { 0.85 };
            if fill_ratio < min_fill {
                continue;
            }

            // All 4 sides of the 6 px surrounding ring must carry genuine photo noise (std >= 9.0).
            let top_std = subrect_std(gray, stride, rx + px0, ry + py0 - 6, bw, 6);
            let bot_std = subrect_std(gray, stride, rx + px0, ry + py1, bw, 6);
            let left_std = subrect_std(gray, stride, rx + px0 - 6, ry + py0, 6, bh);
            let right_std = subrect_std(gray, stride, rx + px1, ry + py0, 6, bh);
            let min_ring_std = top_std.min(bot_std).min(left_std).min(right_std);
            if min_ring_std < 9.0 {
                continue;
            }

            // Ring median must differ from the flat patch value by >= 10 intensity levels.
            let mut ring_vals = Vec::with_capacity(12 * (bw + bh));
            for y in (ry + py0 - 6)..(ry + py0) {
                let row = y * stride;
                for x in (rx + px0)..(rx + px1) {
                    ring_vals.push(f32::from(gray[row + x]));
                }
            }
            for y in (ry + py1)..(ry + py1 + 6) {
                let row = y * stride;
                for x in (rx + px0)..(rx + px1) {
                    ring_vals.push(f32::from(gray[row + x]));
                }
            }
            for y in (ry + py0)..(ry + py1) {
                let row = y * stride;
                for x in (rx + px0 - 6)..(rx + px0) {
                    ring_vals.push(f32::from(gray[row + x]));
                }
                for x in (rx + px1)..(rx + px1 + 6) {
                    ring_vals.push(f32::from(gray[row + x]));
                }
            }
            let ring_med = median_f32(&mut ring_vals);
            if (ring_med - patch_med).abs() < 10.0 {
                continue;
            }

            let packed_coord = (((rx + px0) as u32) & 0xffff) | ((((ry + py0) as u32) & 0xffff) << 16);
            if best.as_ref().is_none_or(|b| min_ring_std > b.score) {
                best = Some(SeamHit {
                    mode: 2,
                    coord: packed_coord,
                    score: min_ring_std,
                });
            }
        }
    }

    best
}

pub(crate) fn run_splice_seam_audit(
    doc_id: DocId,
    run_id: RunId,
    images: &[RasterInput<'_>],
) -> Vec<FindingRecord> {
    let mut findings = Vec::new();
    let mut seen_ids: HashSet<FindingId> = HashSet::new();

    for img in images {
        if !img.is_photo_like {
            continue;
        }
        let w = img.width as usize;
        let h = img.height as usize;
        if w < 96 || h < 64 || img.gray.len() < w.saturating_mul(h) {
            continue;
        }

        let mut rects = segment_panels(img.gray, w, h);
        if rects.is_empty() {
            rects.push([0, 0, img.width, img.height]);
        }

        for (pidx, rect) in rects.into_iter().enumerate() {
            let rx = rect[0] as usize;
            let ry = rect[1] as usize;
            let rw = rect[2] as usize;
            let rh = rect[3] as usize;
            if rw < 96 || rh < 64 || !photo_like_subrect(img.gray, w, rx, ry, rw, rh) {
                continue;
            }

            let hits = [
                scan_vertical_splice_seam(img.gray, w, rx, ry, rw, rh),
                scan_horizontal_splice_seam(img.gray, w, rx, ry, rw, rh),
                scan_flat_eraser_patch(img.gray, w, rx, ry, rw, rh),
            ];

            for hit in hits.into_iter().flatten() {
                let score_q16 = (hit.score * 1000.0).round().clamp(0.0, 65_535.0) as u16;
                let mut witness = Vec::with_capacity(15);
                witness.extend_from_slice(b"RSPL");
                witness.push(hit.mode);
                witness.extend_from_slice(&img.fig_id.to_le_bytes());
                witness.extend_from_slice(&hit.coord.to_le_bytes());
                witness.extend_from_slice(&score_q16.to_le_bytes());

                let sub_key = (u64::from(img.fig_id) << 32)
                    | ((pidx as u64 & 0xff) << 24)
                    | (u64::from(hit.mode) << 16)
                    | (u64::from(hit.coord) & 0xffff);
                let finding_id = FindingId::derive(
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_RASTER_SPLICE_SEAM,
                    AnchorKind::Figure,
                    u64::from(img.fig_id),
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
                    DETECTOR_RASTER_SPLICE_SEAM,
                    EpistemicClass::AdvisoryReview,
                    VerdictKind::Inconsistent,
                    UndecidableReason::None,
                    3,
                    49_151,
                    img.page_idx,
                    img.bbox,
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
// DETECTOR_RASTER_EDIT_ARTIFACT (704)
// ============================================================================

/// Computes the 8-phase horizontal and vertical block-boundary discontinuity excess spectrum
/// over `[x0..x1) × [y0..y1)`.
///
/// For each pixel `(y, x)`:
/// `e_h(y, x) = |I(y, x) - I(y, x - 1)| - 0.5 * (|I(y, x - 1) - I(y, x - 2)| + |I(y, x + 1) - I(y, x)|)`
/// Positive peak at `ox = x % 8` indicates an 8-pixel-periodic JPEG block boundary at phase `ox`.
fn block_grid_phase_spectrum(
    gray: &[u8],
    w: usize,
    h: usize,
    x0: usize,
    y0: usize,
    x1: usize,
    y1: usize,
) -> ([f32; 8], [f32; 8]) {
    let mut h_sum = [0.0f64; 8];
    let mut h_cnt = [0u64; 8];
    let mut v_sum = [0.0f64; 8];
    let mut v_cnt = [0u64; 8];

    let xs = x0.max(2);
    let xe = x1.min(w.saturating_sub(1));
    let ys = y0.max(2);
    let ye = y1.min(h.saturating_sub(1));

    for y in ys..ye {
        let row = y * w;
        let row_m1 = (y - 1) * w;
        let row_m2 = (y - 2) * w;
        let row_p1 = (y + 1) * w;
        let oy = y & 7;

        for x in xs..xe {
            let cur = f64::from(gray[row + x]);
            let xm1 = f64::from(gray[row + x - 1]);
            let xm2 = f64::from(gray[row + x - 2]);
            let xp1 = f64::from(gray[row + x + 1]);
            let eh = (cur - xm1).abs() - 0.5 * ((xm1 - xm2).abs() + (xp1 - cur).abs());
            let ox = x & 7;
            h_sum[ox] += eh;
            h_cnt[ox] += 1;

            let ym1 = f64::from(gray[row_m1 + x]);
            let ym2 = f64::from(gray[row_m2 + x]);
            let yp1 = f64::from(gray[row_p1 + x]);
            let ev = (cur - ym1).abs() - 0.5 * ((ym1 - ym2).abs() + (yp1 - cur).abs());
            v_sum[oy] += ev;
            v_cnt[oy] += 1;
        }
    }

    let mut h_spec = [0.0f32; 8];
    let mut v_spec = [0.0f32; 8];
    for i in 0..8 {
        if h_cnt[i] > 0 {
            h_spec[i] = (h_sum[i] / (h_cnt[i] as f64)) as f32;
        }
        if v_cnt[i] > 0 {
            v_spec[i] = (v_sum[i] / (v_cnt[i] as f64)) as f32;
        }
    }
    (h_spec, v_spec)
}

fn scan_jpeg_grid_misalignment(gray: &[u8], w: usize, h: usize) -> Option<(u8, f32)> {
    if w < 128 || h < 128 {
        return None;
    }
    let (hg, vg) = block_grid_phase_spectrum(gray, w, h, 2, 2, w - 1, h - 1);
    let g00 = hg[0].max(0.0) + vg[0].max(0.0);

    // Require strong global (0, 0) JPEG 8×8 blocking grid so unblocked/clean photos never fire.
    if hg[0] < 0.35 || vg[0] < 0.35 || g00 < 0.90 {
        return None;
    }
    let mut max_global_other = 0.0f32;
    for &hx in hg.iter().skip(1) {
        for &vy in vg.iter().skip(1) {
            let s = hx.max(0.0) + vy.max(0.0);
            if s > max_global_other {
                max_global_other = s;
            }
        }
    }
    if g00 < 1.5 * max_global_other.max(0.1) {
        return None;
    }

    // Scan 64×64 sub-blocks with stride 32 px.
    let mut best_phase: Option<(u8, f32)> = None;
    let mut y = 0usize;
    while y + 64 <= h {
        let mut x = 0usize;
        while x + 64 <= w {
            let (hs, vs) = block_grid_phase_spectrum(gray, w, h, x, y, x + 64, y + 64);
            let zero_score = hs[0].max(0.0) + vs[0].max(0.0);

            for ox in 0..8usize {
                for oy in 0..8usize {
                    if ox == 0 && oy == 0 {
                        continue;
                    }
                    let (score, ratio) = if ox != 0 && oy != 0 {
                        let hx = hs[ox].max(0.0);
                        let vy = vs[oy].max(0.0);
                        if hx < 0.30 * hg[0] || vy < 0.30 * vg[0] {
                            continue;
                        }
                        let s = hx + vy;
                        let r = s / zero_score.max(0.15);
                        (s, r)
                    } else if ox != 0 {
                        let hx = hs[ox].max(0.0);
                        if hx < 0.60 * hg[0] {
                            continue;
                        }
                        let r = hx / hs[0].max(0.15);
                        (hx, r)
                    } else {
                        let vy = vs[oy].max(0.0);
                        if vy < 0.60 * vg[0] {
                            continue;
                        }
                        let r = vy / vs[0].max(0.15);
                        (vy, r)
                    };

                    if ratio >= 2.2 && score >= 0.35 * g00 && score >= 0.70 {
                        let packed = ((ox as u8) << 4) | (oy as u8);
                        if best_phase.is_none_or(|(_, br)| ratio > br) {
                            best_phase = Some((packed, ratio));
                        }
                    }
                }
            }
            x += 32;
        }
        y += 32;
    }

    best_phase
}

fn scan_editor_noise_outlier(gray: &[u8], w: usize, h: usize) -> Option<f32> {
    if w < 128 || h < 128 {
        return None;
    }
    let margin = 16usize;
    if w <= 2 * margin + 64 || h <= 2 * margin + 64 {
        return None;
    }

    // Robust high-frequency Laplacian noise variance per 32×32 interior tile via Donoho MAD^2.
    let mut tile_vars: Vec<f32> = Vec::new();
    let mut lap_vals: Vec<f32> = Vec::with_capacity(32 * 32);

    let mut ty = margin;
    while ty + 32 <= h - margin {
        let mut tx = margin;
        while tx + 32 <= w - margin {
            lap_vals.clear();
            for y in ty..(ty + 32) {
                let r = y * w;
                let ru = (y - 1) * w;
                let rd = (y + 1) * w;
                for x in tx..(tx + 32) {
                    let lap = 4.0 * f32::from(gray[r + x])
                        - f32::from(gray[ru + x])
                        - f32::from(gray[rd + x])
                        - f32::from(gray[r + x - 1])
                        - f32::from(gray[r + x + 1]);
                    lap_vals.push((lap * 0.25).abs());
                }
            }
            let mad = median_f32(&mut lap_vals);
            let sigma = 1.4826 * mad;
            tile_vars.push(sigma * sigma);
            tx += 32;
        }
        ty += 32;
    }

    if tile_vars.len() < 9 {
        return None;
    }
    let mut sorted = tile_vars.clone();
    let med_var = median_f32(&mut sorted).max(0.5);
    let max_var = tile_vars.into_iter().fold(0.0f32, f32::max);
    let ratio = max_var / med_var;
    if ratio >= 5.0 && max_var >= 4.0 {
        Some(ratio)
    } else {
        None
    }
}

pub(crate) fn run_jpeg_edit_artifact_audit(
    doc_id: DocId,
    run_id: RunId,
    images: &[RasterInput<'_>],
) -> Vec<FindingRecord> {
    let mut findings = Vec::new();
    let mut seen_ids: HashSet<FindingId> = HashSet::new();

    for img in images {
        if !img.is_jpeg || !img.is_photo_like {
            continue;
        }
        let w = img.width as usize;
        let h = img.height as usize;
        if w < 128 || h < 128 || img.gray.len() < w.saturating_mul(h) {
            continue;
        }

        // Mode 0: 8×8 JPEG block-grid phase misalignment.
        if let Some((phase_xy, ratio)) = scan_jpeg_grid_misalignment(img.gray, w, h) {
            let ratio_q16 = (ratio * 1000.0).round().clamp(0.0, 65_535.0) as u16;
            let mut witness = Vec::with_capacity(12);
            witness.extend_from_slice(b"RJPG");
            witness.push(0);
            witness.extend_from_slice(&img.fig_id.to_le_bytes());
            witness.push(phase_xy);
            witness.extend_from_slice(&ratio_q16.to_le_bytes());

            let sub_key = (u64::from(img.fig_id) << 16) | u64::from(phase_xy);
            let finding_id = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_RASTER_EDIT_ARTIFACT,
                AnchorKind::Figure,
                u64::from(img.fig_id),
                sub_key,
            );
            if seen_ids.insert(finding_id)
                && let Ok(rec) = FindingRecord::new(
                    finding_id,
                    run_id,
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_RASTER_EDIT_ARTIFACT,
                    EpistemicClass::AdvisoryReview,
                    VerdictKind::Inconsistent,
                    UndecidableReason::None,
                    3,
                    49_151,
                    img.page_idx,
                    img.bbox,
                    SourceChannel::RawStreamBuf,
                    0,
                    0,
                    witness,
                )
            {
                findings.push(rec);
            }
        }

        // Mode 1: Editor metadata tag accompanied by local high-frequency noise-variance outlier.
        if (img.has_photoshop_8bim || img.has_gimp_or_editor_comment)
            && let Some(ratio) = scan_editor_noise_outlier(img.gray, w, h)
        {
            let ratio_q16 = (ratio * 1000.0).round().clamp(0.0, 65_535.0) as u16;
            let mut witness = Vec::with_capacity(12);
            witness.extend_from_slice(b"RJPG");
            witness.push(1);
            witness.extend_from_slice(&img.fig_id.to_le_bytes());
            witness.push(0);
            witness.extend_from_slice(&ratio_q16.to_le_bytes());

            let sub_key = (u64::from(img.fig_id) << 16) | 0x0100;
            let finding_id = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_RASTER_EDIT_ARTIFACT,
                AnchorKind::Figure,
                u64::from(img.fig_id),
                sub_key,
            );
            if seen_ids.insert(finding_id)
                && let Ok(rec) = FindingRecord::new(
                    finding_id,
                    run_id,
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_RASTER_EDIT_ARTIFACT,
                    EpistemicClass::AdvisoryReview,
                    VerdictKind::Inconsistent,
                    UndecidableReason::None,
                    2,
                    45_875,
                    img.page_idx,
                    img.bbox,
                    SourceChannel::RawStreamBuf,
                    0,
                    0,
                    witness,
                )
            {
                findings.push(rec);
            }
        }
    }

    findings
}
