//! Rasterized-plot curve-ink extraction and curve-reuse forensics
//! (`DETECTOR_RASTER_PLOT_CURVE_REUSE = 703`).

use std::collections::{HashMap, HashSet, VecDeque};

use ns_core::ids::{AnchorKind, DocId, FindingId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};

use crate::raster::keypoints::{
    RansacConfig, build_compact_bank, derive_ransac_seed, desc_dist_sq, extract_plot_keypoints,
    verify_affine_ransac,
};
use crate::raster::{
    DETECTOR_RASTER_PLOT_CURVE_REUSE, RasterAuditConfig, RasterInput, RasterKeypoint,
    RasterKeypointBank, photo_like_subrect, segment_panels,
};

const INK_THRESH: u8 = 200;
const LINE_RUN_LEN: usize = 35;
const MIN_CURVE_COMP_PX: usize = 40;
const MIN_GLYPH_COMP_PX: usize = 6;
const MAX_GLYPH_DENSITY_PER_100PX2: f32 = 8.0;
const LOWE_RATIO_PLOT: f32 = 0.78;
const LOWE_RATIO_PLOT_SQ: f32 = LOWE_RATIO_PLOT * LOWE_RATIO_PLOT;

struct ExtractedPlotInk {
    curve_gray: Vec<u8>,
    glyph_centroids: Vec<(u32, u32)>,
}

/// Extracts smoothed curve-only grayscale ink (`0 = curve`, `255 = background`) and small-glyph
/// centroids from a non-photo raster plot figure.
fn extract_curve_ink(gray: &[u8], w: usize, h: usize) -> Option<ExtractedPlotInk> {
    let n = w.saturating_mul(h);
    if w < 120 || h < 120 || gray.len() < n {
        return None;
    }

    // Blank out any embedded photo-like sub-panels so photographs inside composite figures
    // never leak into the plot curve channel.
    let mut work = gray[..n].to_vec();
    for rect in segment_panels(&work, w, h) {
        let rx = rect[0] as usize;
        let ry = rect[1] as usize;
        let rw = rect[2] as usize;
        let rh = rect[3] as usize;
        if rw >= 48 && rh >= 48 && photo_like_subrect(&work, w, rx, ry, rw, rh) {
            for y in ry..(ry + rh).min(h) {
                let row = y * w;
                for x in rx..(rx + rw).min(w) {
                    work[row + x] = 255;
                }
            }
        }
    }

    // Threshold dark ink.
    let mut ink = vec![false; n];
    for i in 0..n {
        ink[i] = work[i] < INK_THRESH;
    }

    // Exact 1×LINE_RUN_LEN horizontal and LINE_RUN_LEN×1 vertical morphological opening:
    // any contiguous horizontal or vertical ink run >= 35 px is classified as axis/box/gridline.
    let mut line_mask = vec![false; n];

    // Horizontal runs.
    for y in 0..h {
        let row = y * w;
        let mut x = 0usize;
        while x < w {
            if !ink[row + x] {
                x += 1;
                continue;
            }
            let start = x;
            while x < w && ink[row + x] {
                x += 1;
            }
            if x - start >= LINE_RUN_LEN {
                for xx in start..x {
                    line_mask[row + xx] = true;
                }
            }
        }
    }

    // Vertical runs.
    for x in 0..w {
        let mut y = 0usize;
        while y < h {
            if !ink[y * w + x] {
                y += 1;
                continue;
            }
            let start = y;
            while y < h && ink[y * w + x] {
                y += 1;
            }
            if y - start >= LINE_RUN_LEN {
                for yy in start..y {
                    line_mask[yy * w + x] = true;
                }
            }
        }
    }

    // 3×3 dilation of detected straight lines, subtracted from ink.
    let mut dilated_lines = vec![false; n];
    for y in 0..h {
        let row = y * w;
        for x in 0..w {
            if line_mask[row + x] {
                let y0 = y.saturating_sub(1);
                let y1 = (y + 1).min(h - 1);
                let x0 = x.saturating_sub(1);
                let x1 = (x + 1).min(w - 1);
                for yy in y0..=y1 {
                    let r = yy * w;
                    for xx in x0..=x1 {
                        dilated_lines[r + xx] = true;
                    }
                }
            }
        }
    }
    for i in 0..n {
        if dilated_lines[i] {
            ink[i] = false;
        }
    }

    // 8-connected-component BFS labeling.
    let mut visited = vec![false; n];
    let mut kept_ink = vec![false; n];
    let mut glyph_centroids: Vec<(u32, u32)> = Vec::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut comp_pixels: Vec<usize> = Vec::new();
    let mut kept_count = 0usize;

    for start in 0..n {
        if !ink[start] || visited[start] {
            continue;
        }
        visited[start] = true;
        queue.clear();
        comp_pixels.clear();
        queue.push_back(start);

        let sx = start % w;
        let sy = start / w;
        let mut min_x = sx;
        let mut max_x = sx;
        let mut min_y = sy;
        let mut max_y = sy;

        while let Some(cur) = queue.pop_front() {
            comp_pixels.push(cur);
            let cx = cur % w;
            let cy = cur / w;
            min_x = min_x.min(cx);
            max_x = max_x.max(cx);
            min_y = min_y.min(cy);
            max_y = max_y.max(cy);

            let y0 = cy.saturating_sub(1);
            let y1 = (cy + 1).min(h - 1);
            let x0 = cx.saturating_sub(1);
            let x1 = (cx + 1).min(w - 1);
            for ny in y0..=y1 {
                let nr = ny * w;
                for nx in x0..=x1 {
                    let nidx = nr + nx;
                    if ink[nidx] && !visited[nidx] {
                        visited[nidx] = true;
                        queue.push_back(nidx);
                    }
                }
            }

            // Bridge curve segments across thin removed gridlines (<= 4 px of dilated_lines)
            // so a curve crossing gridlines is not fragmented below MIN_CURVE_COMP_PX.
            for (dx, dy) in [
                (-1isize, 0isize),
                (1, 0),
                (0, -1),
                (0, 1),
                (-1, -1),
                (1, -1),
                (-1, 1),
                (1, 1),
            ] {
                let bx1 = cx as isize + dx;
                let by1 = cy as isize + dy;
                if bx1 < 0 || by1 < 0 || (bx1 as usize) >= w || (by1 as usize) >= h {
                    continue;
                }
                if !dilated_lines[(by1 as usize) * w + (bx1 as usize)] {
                    continue;
                }
                for step in 2isize..=5isize {
                    let tx = cx as isize + dx * step;
                    let ty = cy as isize + dy * step;
                    if tx < 0 || ty < 0 || (tx as usize) >= w || (ty as usize) >= h {
                        break;
                    }
                    let tidx = (ty as usize) * w + (tx as usize);
                    if ink[tidx] {
                        if !visited[tidx] {
                            visited[tidx] = true;
                            queue.push_back(tidx);
                        }
                        break;
                    }
                    if !dilated_lines[tidx] {
                        break;
                    }
                }
            }
        }

        let bw = max_x - min_x + 1;
        let bh = max_y - min_y + 1;
        let max_dim = bw.max(bh);
        if max_dim >= MIN_CURVE_COMP_PX {
            for &idx in &comp_pixels {
                kept_ink[idx] = true;
            }
            kept_count += comp_pixels.len();
        } else if max_dim >= MIN_GLYPH_COMP_PX {
            let gcx = (min_x + max_x) / 2;
            let gcy = (min_y + max_y) / 2;
            glyph_centroids.push((gcx as u32, gcy as u32));
        }
    }

    if kept_count < 80 {
        return None;
    }

    // Two-pass separable 3×3 Gaussian-like blur ([1, 2, 1]/4) on inverted curve mask.
    let mut buf = vec![0.0f32; n];
    for i in 0..n {
        buf[i] = if kept_ink[i] { 0.0 } else { 255.0 };
    }
    let mut tmp = vec![0.0f32; n];
    let wm1 = w - 1;
    let hm1 = h - 1;
    for _ in 0..2 {
        for y in 0..h {
            let row = y * w;
            for x in 0..w {
                let xm1 = x.saturating_sub(1);
                let xp1 = (x + 1).min(wm1);
                tmp[row + x] = 0.25 * (buf[row + xm1] + 2.0 * buf[row + x] + buf[row + xp1]);
            }
        }
        for y in 0..h {
            let ym1 = y.saturating_sub(1) * w;
            let y0 = y * w;
            let yp1 = (y + 1).min(hm1) * w;
            for x in 0..w {
                buf[y0 + x] = 0.25 * (tmp[ym1 + x] + 2.0 * tmp[y0 + x] + tmp[yp1 + x]);
            }
        }
    }

    let curve_gray: Vec<u8> = buf
        .into_iter()
        .map(|v| v.round().clamp(0.0, 255.0) as u8)
        .collect();

    Some(ExtractedPlotInk {
        curve_gray,
        glyph_centroids,
    })
}

fn glyph_density_in_inlier_box(
    centroids: &[(u32, u32)],
    pts: &[[f32; 2]],
    inliers: &[usize],
) -> f32 {
    if inliers.is_empty() || centroids.is_empty() {
        return 0.0;
    }
    let mut min_x = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for &idx in inliers {
        if let Some(&p) = pts.get(idx) {
            min_x = min_x.min(p[0]);
            max_x = max_x.max(p[0]);
            min_y = min_y.min(p[1]);
            max_y = max_y.max(p[1]);
        }
    }
    let x0 = (min_x - 10.0).max(0.0) as u32;
    let y0 = (min_y - 10.0).max(0.0) as u32;
    let x1 = (max_x + 10.0).max(1.0) as u32;
    let y1 = (max_y + 10.0).max(1.0) as u32;
    let area = f64::from(x1.saturating_sub(x0).max(1)) * f64::from(y1.saturating_sub(y0).max(1));
    let mut count = 0usize;
    for &(gx, gy) in centroids {
        if gx >= x0 && gx <= x1 && gy >= y0 && gy <= y1 {
            count += 1;
        }
    }
    ((count as f64 / area) * 10_000.0) as f32
}

struct PlotIndexedKp {
    plot_slot: usize,
    kp: RasterKeypoint,
}

struct PlotEntry<'a> {
    input: &'a RasterInput<'a>,
    glyph_centroids: Vec<(u32, u32)>,
}

pub(crate) fn run_plot_curve_reuse_audit(
    doc_id: DocId,
    images: &[RasterInput<'_>],
    cfg: &RasterAuditConfig,
) -> (Vec<FindingRecord>, Vec<RasterKeypointBank>) {
    let mut plot_entries: Vec<PlotEntry<'_>> = Vec::new();
    let mut all_kps: Vec<PlotIndexedKp> = Vec::new();
    let mut banks: Vec<RasterKeypointBank> = Vec::new();

    for img in images {
        if img.is_photo_like {
            continue;
        }
        let w = img.width as usize;
        let h = img.height as usize;
        if w < 120 || h < 120 || img.gray.len() < w.saturating_mul(h) {
            continue;
        }
        let Some(extracted) = extract_curve_ink(img.gray, w, h) else {
            continue;
        };
        let kps = extract_plot_keypoints(&extracted.curve_gray, w, h, cfg.max_keypoints_per_image);
        if kps.is_empty() {
            continue;
        }
        let slot = plot_entries.len();
        plot_entries.push(PlotEntry {
            input: img,
            glyph_centroids: extracted.glyph_centroids,
        });
        banks.push(build_compact_bank(doc_id, img, true, &kps));
        for kp in kps {
            all_kps.push(PlotIndexedKp {
                plot_slot: slot,
                kp,
            });
        }
    }

    if all_kps.len() < 3 {
        return (Vec::new(), banks);
    }

    let self_gap_sq = cfg.self_gap_px * cfg.self_gap_px;
    let mut groups: HashMap<(usize, usize), HashSet<(usize, usize)>> = HashMap::new();

    for (qi, q) in all_kps.iter().enumerate() {
        let mut best_d2 = f32::INFINITY;
        let mut second_d2 = f32::INFINITY;
        let mut best_ti: Option<usize> = None;

        for (ti, t) in all_kps.iter().enumerate() {
            if q.plot_slot == t.plot_slot {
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
            && best_d2 < LOWE_RATIO_PLOT_SQ * second_d2
        {
            let mut a = qi;
            let mut b = ti;
            let mut ra = q.plot_slot;
            let mut rb = all_kps[ti].plot_slot;
            let swap_same = ra == rb
                && (q.kp.y > all_kps[ti].kp.y
                    || (q.kp.y == all_kps[ti].kp.y && q.kp.x > all_kps[ti].kp.x));
            if ra > rb || swap_same {
                core::mem::swap(&mut a, &mut b);
                core::mem::swap(&mut ra, &mut rb);
            }
            groups.entry((ra, rb)).or_default().insert((a, b));
        }
    }

    let mut keys: Vec<(usize, usize)> = groups.keys().copied().collect();
    keys.sort_unstable();

    let mut findings = Vec::new();
    let mut seen_ids: HashSet<FindingId> = HashSet::new();

    for (ra, rb) in keys {
        let Some(pair_set) = groups.get(&(ra, rb)) else {
            continue;
        };
        if pair_set.len() < cfg.min_inliers_plot {
            continue;
        }
        let mut pairs: Vec<(usize, usize)> = pair_set.iter().copied().collect();
        pairs.sort_unstable();

        let pts_a: Vec<[f32; 2]> = pairs.iter().map(|&(a, _)| [all_kps[a].kp.x, all_kps[a].kp.y]).collect();
        let pts_b: Vec<[f32; 2]> = pairs.iter().map(|&(_, b)| [all_kps[b].kp.x, all_kps[b].kp.y]).collect();

        let entry_a = &plot_entries[ra];
        let entry_b = &plot_entries[rb];
        let seed = derive_ransac_seed(doc_id, entry_a.input.fig_id, entry_b.input.fig_id, 0x50);
        let rcfg = RansacConfig::for_plot(seed, cfg.min_inliers_plot);
        let rels = verify_affine_ransac(&pts_a, &pts_b, &rcfg);

        for (rel_idx, rel) in rels.into_iter().enumerate() {
            if ra == rb && rel.mean_shift_px < cfg.self_gap_px {
                continue;
            }
            let gl_a = glyph_density_in_inlier_box(
                &entry_a.glyph_centroids,
                &pts_a,
                &rel.inlier_indices,
            );
            let gl_b = glyph_density_in_inlier_box(
                &entry_b.glyph_centroids,
                &pts_b,
                &rel.inlier_indices,
            );
            if gl_a.max(gl_b) > MAX_GLYPH_DENSITY_PER_100PX2 {
                continue;
            }

            let kind: u8 = if ra == rb { 1 } else { 0 };
            let inliers_u16 = rel.inlier_indices.len().min(usize::from(u16::MAX)) as u16;
            let sx_q16 = (rel.sx * 10_000.0).round().clamp(0.0, 65_535.0) as u16;
            let sy_q16 = (rel.sy * 10_000.0).round().clamp(0.0, 65_535.0) as u16;

            let mut witness = Vec::with_capacity(19);
            witness.extend_from_slice(b"RPLT");
            witness.push(kind);
            witness.extend_from_slice(&entry_a.input.fig_id.to_le_bytes());
            witness.extend_from_slice(&entry_b.input.fig_id.to_le_bytes());
            witness.extend_from_slice(&inliers_u16.to_le_bytes());
            witness.extend_from_slice(&sx_q16.to_le_bytes());
            witness.extend_from_slice(&sy_q16.to_le_bytes());

            let sub_key = (u64::from(entry_a.input.fig_id) << 32)
                | (u64::from(entry_b.input.fig_id) << 8)
                | (u64::from(kind) << 4)
                | (rel_idx as u64 & 0x0f);
            let finding_id = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_RASTER_PLOT_CURVE_REUSE,
                AnchorKind::Figure,
                u64::from(entry_a.input.fig_id),
                sub_key,
            );
            if !seen_ids.insert(finding_id) {
                continue;
            }

            let conf = ((rel.inlier_indices.len() as f32 / (cfg.min_inliers_plot as f32 * 2.0))
                .clamp(0.55, 0.99)
                * 65_535.0)
                .round() as u16;

            if let Ok(rec) = FindingRecord::new(
                finding_id,
                cfg.run_id,
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_RASTER_PLOT_CURVE_REUSE,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                3,
                conf,
                entry_a.input.page_idx,
                entry_a.input.bbox,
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
