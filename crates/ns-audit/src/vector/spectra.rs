//! Lossless 1D-spectrum sparse cubic-Bezier detector with word-bounded & unit-gated cues,
//! panel-scoped text search, 2+-segment CV/hysteresis exclusions, and fitted-overlay exclusions.
//!
//! Emits strictly `EpistemicClass::AdvisoryReview` (`DETECTOR_VECTOR_SPECTRUM_BEZIER`).

use std::collections::HashSet;

use ns_core::flags::BLOCK_KIND_CAPTION;
use ns_core::ids::{AnchorKind, FindingId, RunId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::slab::{DocView, VectorPrimitiveRec};
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};

use crate::vector::profiles::{
    PRIM_CUBIC, PRIM_LINE, PRIM_MARKER_XOBJ, PRIM_PATH, unpack_rgba,
};
use crate::vector::{
    DETECTOR_VECTOR_SPECTRUM_BEZIER, bbox_contains_point, bbox_intersects, bbox_width_height,
    expand_bbox, horiz_overlap_ratio, normalize_bbox,
};

/// Strict analytical-chemistry / 1D experimental spectroscopy modalities & units.
/// Bare `"spectrum"` / `"spectra"` are intentionally excluded to prevent FPs on
/// signal-processing or prose phrases (`"Fourier spectrum"`, `"wide spectrum"`, etc.).
const SPECTRUM_MODALITY_AND_UNIT_CUES: &[&str] = &[
    "2theta",
    "2θ",
    "cm-1",
    "cm⁻¹",
    "cm^-1",
    "wavenumber",
    "raman",
    "ftir",
    "ft-ir",
    "xrd",
    "x-ray diffraction",
    "nmr",
    "ppm",
    "binding energy",
    "xps",
    "edx",
    "eds",
    "uv-vis",
    "absorbance",
    "transmittance",
    "m/z",
    "mass spectrum",
    "diffractogram",
];

/// Non-analytical-spectroscopy phrases explicitly excluded even if other words appear nearby.
const NON_ANALYTICAL_SPECTRUM_EXCLUSIONS: &[&str] = &[
    "fourier spectrum",
    "power spectrum",
    "frequency spectrum",
    "wide spectrum",
    "broad spectrum",
    "full spectrum",
    "eigenspectrum",
    "eigenvalue spectrum",
    "singular value spectrum",
    "color spectrum",
    "autism spectrum",
    "political spectrum",
];

const CV_HYSTERESIS_EXCLUSION_CUES: &[&str] = &[
    "cyclic voltammetry",
    "voltammetry",
    "voltammogram",
    "potential (v",
    "potential / v",
    "vs ag/agcl",
    "vs. ag/agcl",
    "vs sce",
    "vs rhe",
    "vs li/li+",
    "current density",
    "mv/s",
    "mv s-1",
    "mv s⁻¹",
    "hysteresis",
    "m-h loop",
    "m–h",
    "b-h loop",
    "magnetization",
    "p/p0",
    "adsorption",
    "desorption",
    "stress-strain",
    "strain (%)",
];

/// ASCII word-boundary match so short acronyms like `"eds"` NEVER match inside `"Table TEDS"`.
#[must_use]
pub(crate) fn contains_word_bounded(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let h_bytes = haystack.as_bytes();
    let n_bytes = needle.as_bytes();
    let check_left = n_bytes.first().is_some_and(u8::is_ascii_alphanumeric);
    let check_right = n_bytes.last().is_some_and(u8::is_ascii_alphanumeric);

    let mut offset = 0usize;
    while let Some(rel) = haystack.get(offset..).and_then(|s| s.find(needle)) {
        let start = offset + rel;
        let end = start + needle.len();
        let left_ok = !check_left
            || start == 0
            || h_bytes
                .get(start - 1)
                .is_none_or(|b| !b.is_ascii_alphanumeric());
        let right_ok = !check_right
            || end == h_bytes.len()
            || h_bytes
                .get(end)
                .is_none_or(|b| !b.is_ascii_alphanumeric());
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
        while offset < h_bytes.len() && !haystack.is_char_boundary(offset) {
            offset += 1;
        }
    }
    false
}

/// Returns `true` when `lower_text` carries word-bounded analytical-spectroscopy modality/unit cues
/// and does not contain excluded non-analytical spectrum phrases (`"fourier spectrum"`, etc.).
#[must_use]
pub(crate) fn has_spectroscopy_cues(lower_text: &str) -> bool {
    if has_any_word_bounded_cue(lower_text, NON_ANALYTICAL_SPECTRUM_EXCLUSIONS) {
        return false;
    }
    has_any_word_bounded_cue(lower_text, SPECTRUM_MODALITY_AND_UNIT_CUES)
}

fn has_any_word_bounded_cue(haystack: &str, cues: &[&str]) -> bool {
    cues.iter().any(|cue| contains_word_bounded(haystack, cue))
}

/// Collects lowercased safe body text strictly from spans spatially near `panel_bbox`
/// (axis labels, panel title, and adjacent figure caption block), preventing unrelated prose
/// elsewhere on the page (e.g. `"ppm"` in a distant body paragraph) from triggering spectrum cues.
#[must_use]
pub(crate) fn collect_panel_local_safe_text_lower(
    view: &DocView<'_>,
    safe_span_set: &HashSet<u32>,
    page_idx: u32,
    panel_bbox: [f32; 4],
) -> String {
    let base = view.base();
    let text_buf = base.text_buf();
    let spans = base.spans();

    let local_query = [
        panel_bbox[0] - 80.0,
        panel_bbox[1] - 65.0,
        panel_bbox[2] + 40.0,
        panel_bbox[3] + 85.0,
    ];

    let mut seen_ids: HashSet<u32> = HashSet::new();
    let mut matched_span_ids: Vec<u32> = Vec::new();
    for sid in base.query_spans_in_bbox(page_idx, local_query) {
        if safe_span_set.contains(&sid) && seen_ids.insert(sid) {
            matched_span_ids.push(sid);
        }
    }

    let caption_region = [
        panel_bbox[0] - 40.0,
        panel_bbox[1] - 110.0,
        panel_bbox[2] + 40.0,
        panel_bbox[3] + 110.0,
    ];
    for blk in base.blocks() {
        if blk.page_idx == page_idx
            && blk.block_kind == BLOCK_KIND_CAPTION
            && blk.bbox.iter().all(|v| v.is_finite())
            && bbox_intersects(normalize_bbox(blk.bbox), caption_region)
        {
            for sid in base.query_spans_in_bbox(page_idx, normalize_bbox(blk.bbox)) {
                if safe_span_set.contains(&sid) && seen_ids.insert(sid) {
                    matched_span_ids.push(sid);
                }
            }
        }
    }

    matched_span_ids.sort_unstable();

    let mut out = String::new();
    for sid in matched_span_ids {
        let Some(span) = spans.get(sid as usize) else {
            continue;
        };
        let s = span.byte_start as usize;
        let e = span.byte_end as usize;
        if s < e
            && let Some(bytes) = text_buf.get(s..e)
            && let Ok(txt) = core::str::from_utf8(bytes)
        {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&txt.to_lowercase());
        }
    }
    out
}

/// Checks whether two curve bboxes represent opposing forward+reverse branches of a closed loop
/// (heavily overlapping in x, meeting/overlapping in y, yet distinct vertically).
fn is_opposing_loop_pair(a: [f32; 4], b: [f32; 4]) -> bool {
    let x_ov_ab = horiz_overlap_ratio(a, b);
    let x_ov_ba = horiz_overlap_ratio(b, a);
    if x_ov_ab < 0.70 || x_ov_ba < 0.70 {
        return false;
    }
    let y_meets = a[1] <= b[3] + 8.0 && b[1] <= a[3] + 8.0;
    if !y_meets {
        return false;
    }
    let union_h = (a[3].max(b[3]) - a[1].min(b[1])).max(1.0);
    let cy_a = 0.5 * (a[1] + a[3]);
    let cy_b = 0.5 * (b[1] + b[3]);
    let distinct_branches = (cy_a - cy_b).abs() >= 0.08 * union_h;
    let endpoints_align = (a[0] - b[0]).abs() <= 16.0 && (a[2] - b[2]).abs() <= 16.0;
    distinct_branches || endpoints_align
}

/// Detects both 2-segment closed hysteresis loops (forward + reverse sweep) and 3+-segment
/// retracing loops even when English CV/hysteresis text cues are absent.
fn is_retracing_closed_loop(series: &[&VectorPrimitiveRec]) -> bool {
    if series.len() < 2 {
        return false;
    }
    if series.len() == 2 {
        let a = normalize_bbox(series[0].coords);
        let b = normalize_bbox(series[1].coords);
        return is_opposing_loop_pair(a, b);
    }

    let mut centers_x: Vec<f32> = Vec::with_capacity(series.len());
    let mut min_x = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    for p in series {
        let nb = normalize_bbox(p.coords);
        centers_x.push(0.5 * (nb[0] + nb[2]));
        min_x = min_x.min(nb[0]);
        max_x = max_x.max(nb[2]);
    }
    let span_x = max_x - min_x;
    if span_x <= 1.0 {
        return false;
    }

    let mut fwd = 0.0_f32;
    let mut bwd = 0.0_f32;
    for pair in centers_x.windows(2) {
        let dx = pair[1] - pair[0];
        if dx > 0.0 {
            fwd += dx;
        } else {
            bwd += -dx;
        }
    }
    if let (Some(&first_x), Some(&last_x)) = (centers_x.first(), centers_x.last()) {
        let returns_near_start = (last_x - first_x).abs() <= 0.20 * span_x;
        let substantial_reverse =
            fwd > 0.0 && bwd > 0.0 && (bwd.min(fwd) / bwd.max(fwd)) >= 0.35;
        if returns_near_start && substantial_reverse {
            return true;
        }
    }

    for i in 0..series.len() {
        let a = normalize_bbox(series[i].coords);
        for item in &series[(i + 1)..] {
            let b = normalize_bbox(item.coords);
            if is_opposing_loop_pair(a, b) {
                return true;
            }
        }
    }
    false
}

fn has_raw_data_underlay(
    page_prims: &[&VectorPrimitiveRec],
    candidate_bbox: [f32; 4],
    panel_bbox: [f32; 4],
) -> bool {
    let mut line_data_segments = 0usize;
    let mut marker_points = 0usize;
    let (plw, plh) = bbox_width_height(panel_bbox);

    for &p in page_prims {
        if !p.coords.iter().all(|v| v.is_finite()) {
            continue;
        }
        let pb = normalize_bbox(p.coords);
        if !bbox_intersects(pb, candidate_bbox) {
            continue;
        }
        match p.prim_kind {
            PRIM_PATH => {
                let stroke_alpha = unpack_rgba(p.rgba_stroke)[3];
                let fill_alpha = unpack_rgba(p.rgba_fill)[3];
                if p.rgba_stroke != 0 && stroke_alpha >= 64 && fill_alpha < 32 {
                    let (pw, ph) = bbox_width_height(pb);
                    let is_outer_frame = (pw - plw).abs() <= 4.0 && (ph - plh).abs() <= 4.0;
                    if !is_outer_frame
                        && pw >= 30.0
                        && ph >= 4.0
                        && horiz_overlap_ratio(pb, candidate_bbox) >= 0.45
                    {
                        return true;
                    }
                }
            }
            PRIM_LINE => {
                let stroke_alpha = unpack_rgba(p.rgba_stroke)[3];
                if p.rgba_stroke != 0 && stroke_alpha >= 64 {
                    let (lw, lh) = bbox_width_height(pb);
                    let is_tiny_tick = lw.max(lh) <= 8.0 && lw.min(lh) <= 0.5;
                    let is_full_gridline =
                        (lw >= 0.90 * plw && lh <= 1.0) || (lh >= 0.90 * plh && lw <= 1.0);
                    if !is_tiny_tick && !is_full_gridline {
                        line_data_segments += 1;
                    }
                }
            }
            PRIM_MARKER_XOBJ => {
                marker_points += 1;
            }
            _ => {}
        }
    }

    line_data_segments >= 15 || marker_points >= 10
}

fn is_legend_border_match(bbox: [f32; 4], legend_boxes: &[[f32; 4]]) -> bool {
    legend_boxes.iter().any(|lb| {
        (lb[0] - bbox[0]).abs() <= 4.0
            && (lb[1] - bbox[1]).abs() <= 4.0
            && (lb[2] - bbox[2]).abs() <= 4.0
            && (lb[3] - bbox[3]).abs() <= 4.0
    })
}

/// Scans one plot panel for suspicious sparse cubic-Bezier 1D spectra, returning `AdvisoryReview` findings.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub(crate) fn scan_panel_spectrum_beziers(
    view: &DocView<'_>,
    safe_span_set: &HashSet<u32>,
    run_id: RunId,
    page_idx: u32,
    panel_bbox: [f32; 4],
    page_prims: &[&VectorPrimitiveRec],
    legend_boxes: &[[f32; 4]],
    min_width_pt: f32,
) -> Vec<FindingRecord> {
    let panel_text = collect_panel_local_safe_text_lower(view, safe_span_set, page_idx, panel_bbox);
    if !has_spectroscopy_cues(&panel_text) {
        return Vec::new();
    }
    // Critical negative-control exclusion #1: panel-local Cyclic Voltammetry / Hysteresis cues.
    if has_any_word_bounded_cue(&panel_text, CV_HYSTERESIS_EXCLUSION_CUES) {
        return Vec::new();
    }

    let expanded_panel = expand_bbox(panel_bbox, 4.0);
    let mut cubic_by_color: Vec<(u32, Vec<&VectorPrimitiveRec>)> = Vec::new();
    for &p in page_prims {
        if p.prim_kind != PRIM_CUBIC || !p.coords.iter().all(|v| v.is_finite()) {
            continue;
        }
        let stroke = unpack_rgba(p.rgba_stroke);
        let fill = unpack_rgba(p.rgba_fill);
        if p.rgba_stroke == 0 || stroke[3] < 64 || (p.rgba_fill != 0 && fill[3] >= 32) {
            continue;
        }
        let nb = normalize_bbox(p.coords);
        let cx = 0.5 * (nb[0] + nb[2]);
        let cy = 0.5 * (nb[1] + nb[3]);
        if !bbox_contains_point(expanded_panel, cx, cy) {
            continue;
        }
        if is_legend_border_match(nb, legend_boxes) {
            continue;
        }
        let (w, h) = bbox_width_height(nb);
        if w <= 20.0 && h <= 20.0 {
            continue;
        }
        if let Some((_, list)) = cubic_by_color.iter_mut().find(|(c, _)| *c == p.rgba_stroke) {
            list.push(p);
        } else {
            cubic_by_color.push((p.rgba_stroke, vec![p]));
        }
    }

    let doc_id = view.base().doc_id();
    let mut findings = Vec::new();

    for (color_rgba, series) in cubic_by_color {
        if series.is_empty() || series.len() > 16 {
            continue;
        }
        if is_retracing_closed_loop(&series) {
            continue;
        }

        let mut union = [f32::INFINITY, f32::INFINITY, f32::NEG_INFINITY, f32::NEG_INFINITY];
        for p in &series {
            let nb = normalize_bbox(p.coords);
            union[0] = union[0].min(nb[0]);
            union[1] = union[1].min(nb[1]);
            union[2] = union[2].max(nb[2]);
            union[3] = union[3].max(nb[3]);
        }
        let (uw, uh) = bbox_width_height(union);
        let avg_seg_w = uw / (series.len() as f32);
        if uw < min_width_pt || uh < 8.0 || avg_seg_w < 20.0 {
            continue;
        }

        if has_raw_data_underlay(page_prims, union, panel_bbox) {
            continue;
        }

        let mut witness = Vec::with_capacity(20);
        witness.extend_from_slice(b"VSPB");
        witness.extend_from_slice(&page_idx.to_le_bytes());
        witness.extend_from_slice(&(series.len() as u32).to_le_bytes());
        witness.extend_from_slice(&color_rgba.to_le_bytes());
        witness.extend_from_slice(&((uw * 16.0).round() as u32).to_le_bytes());

        let sub_key = (u64::from(color_rgba) << 32)
            | (u64::from((union[0].max(0.0).round() as u32) & 0xffff) << 16)
            | u64::from((union[2].max(0.0).round() as u32) & 0xffff);
        let finding_id = FindingId::derive(
            ScopeKind::Document,
            doc_id.0,
            DETECTOR_VECTOR_SPECTRUM_BEZIER,
            AnchorKind::Page,
            u64::from(page_idx),
            sub_key,
        );

        if let Ok(rec) = FindingRecord::new(
            finding_id,
            run_id,
            ScopeKind::Document,
            doc_id.0,
            DETECTOR_VECTOR_SPECTRUM_BEZIER,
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

    findings
}
