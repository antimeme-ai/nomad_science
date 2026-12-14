//! Vector plot renderer provenance, post-CTM `B_extract`, conservative tamper heuristics,
//! and 1D-spectrum Bezier checks (`ns-audit::vector`, Wave 4 / M2b).
//!
//! All vector tamper and spectrum heuristics emit strictly `EpistemicClass::AdvisoryReview`
//! (zero uncalibrated auto-public accusations), and Adobe Illustrator / InDesign copy-editing
//! traces (`%AI9_Data` or Illustrator/InDesign producer) explicitly cap all vector findings
//! at `AdvisoryReview`.

pub mod profiles;
pub mod reuse_and_charts;
pub mod spectra;

use std::collections::{HashMap, HashSet};

use ns_core::ids::{
    AnchorKind, DetectorId, DocId, FindingId, PaletteId, RunId, ScopeKind, ToolProfileId,
};
use ns_core::number::SourceChannel;
use ns_core::slab::{BaseSlab, DocView, VectorPrimitiveRec};
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};

use crate::vector::profiles::{
    PRIM_CUBIC, PRIM_LINE, PRIM_MARKER_XOBJ, PRIM_PATH, PRIM_RECT, ProfileVerificationStatus,
    analyze_provenance_with_buckets, bucket_prims_by_page, is_chromatic_rgb, unpack_rgba,
};
use crate::vector::reuse_and_charts::{
    VectorCurveSignature, VectorScatterSignature, extract_panel_curve_signatures,
    extract_panel_scatter_signatures, find_within_doc_curve_reuse, find_within_doc_scatter_reuse,
    scan_panel_bar_height_mismatches, scan_panel_errorbar_anomalies,
};
use crate::vector::spectra::{
    collect_panel_local_safe_text_lower, has_spectroscopy_cues, scan_panel_spectrum_beziers,
};

/// Locked numeric `DetectorId`s for `ns-audit::vector` (600..=606).
pub const DETECTOR_VECTOR_BIMODAL_MARKER: DetectorId = DetectorId(600);
pub const DETECTOR_VECTOR_INTERIOR_OCCLUSION: DetectorId = DetectorId(601);
pub const DETECTOR_VECTOR_SPECTRUM_BEZIER: DetectorId = DetectorId(602);
pub const DETECTOR_VECTOR_CURVE_REUSE: DetectorId = DetectorId(603);
pub const DETECTOR_VECTOR_SCATTER_REUSE: DetectorId = DetectorId(604);
pub const DETECTOR_VECTOR_ERRORBAR_ANOMALY: DetectorId = DetectorId(605);
pub const DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH: DetectorId = DetectorId(606);

pub(crate) const SPATIAL_CELL_PT: f32 = 16.0;
const MAX_GRID_CELLS_PER_ITEM: usize = 256;

/// Configuration parameters for `audit_vector_document`.
#[derive(Clone, Debug)]
pub struct VectorAuditConfig {
    pub run_id: RunId,
    pub palette_rgb_tolerance: u8,
    pub min_series_markers_for_bimodal: usize,
    pub max_injected_markers_for_bimodal: usize,
    pub min_occlusion_rect_pt: f32,
    pub min_spectrum_bezier_width_pt: f32,
}

impl Default for VectorAuditConfig {
    fn default() -> Self {
        Self {
            run_id: RunId(0),
            palette_rgb_tolerance: 5,
            min_series_markers_for_bimodal: 7,
            max_injected_markers_for_bimodal: 5,
            min_occlusion_rect_pt: 10.0,
            min_spectrum_bezier_width_pt: 80.0,
        }
    }
}

/// Complete deterministic vector-provenance and forensic audit report for one document.
#[derive(Clone, Debug, PartialEq)]
pub struct VectorAuditReport {
    pub doc_id: DocId,
    pub inferred_tool: ToolProfileId,
    pub verification_status: ProfileVerificationStatus,
    pub inferred_palette: PaletteId,
    pub palette_match_hits: u32,
    pub b_extract_bits: f32,
    pub coord_decimals_mode: u8,
    pub coord_decimals_max: u8,
    pub coord_decimals_histogram: [u32; 16],
    pub marker_xobj_count: u32,
    pub is_illustrator_resaved: bool,
    pub is_redistilled_or_rasterized: bool,
    pub metadata_stripped: bool,
    pub curve_signatures: Vec<VectorCurveSignature>,
    pub scatter_signatures: Vec<VectorScatterSignature>,
    pub findings: Vec<FindingRecord>,
}

/// Uniform spatial hash grid (`16 pt` cells) guaranteeing linear-time neighborhood queries
/// on dense scatter plots and heatmaps.
pub(crate) struct SpatialGrid {
    cell_size: f32,
    cells: HashMap<(i32, i32), Vec<usize>>,
    large_items: Vec<usize>,
}

impl SpatialGrid {
    fn new(cell_size: f32) -> Self {
        Self {
            cell_size,
            cells: HashMap::new(),
            large_items: Vec::new(),
        }
    }

    #[inline]
    fn cell_coord(&self, v: f32) -> i32 {
        (v / self.cell_size).floor().clamp(-1_000_000.0, 1_000_000.0) as i32
    }

    fn insert_point(&mut self, x: f32, y: f32, idx: usize) {
        if !x.is_finite() || !y.is_finite() {
            return;
        }
        let key = (self.cell_coord(x), self.cell_coord(y));
        self.cells.entry(key).or_default().push(idx);
    }

    fn insert_bbox(&mut self, b: [f32; 4], idx: usize) {
        if !b.iter().all(|v| v.is_finite()) {
            return;
        }
        let x0 = self.cell_coord(b[0]);
        let y0 = self.cell_coord(b[1]);
        let x1 = self.cell_coord(b[2]);
        let y1 = self.cell_coord(b[3]);
        let nx = (x1 - x0 + 1).max(0) as usize;
        let ny = (y1 - y0 + 1).max(0) as usize;
        if nx.saturating_mul(ny) > MAX_GRID_CELLS_PER_ITEM {
            self.large_items.push(idx);
            return;
        }
        for cx in x0..=x1 {
            for cy in y0..=y1 {
                self.cells.entry((cx, cy)).or_default().push(idx);
            }
        }
    }

    fn visit_bbox<F: FnMut(usize) -> bool>(&self, b: [f32; 4], mut f: F) {
        if !b.iter().all(|v| v.is_finite()) {
            return;
        }
        for &idx in &self.large_items {
            if !f(idx) {
                return;
            }
        }
        let x0 = self.cell_coord(b[0]);
        let y0 = self.cell_coord(b[1]);
        let x1 = self.cell_coord(b[2]);
        let y1 = self.cell_coord(b[3]);
        let nx = (x1 - x0 + 1).max(0) as usize;
        let ny = (y1 - y0 + 1).max(0) as usize;
        if nx.saturating_mul(ny) > 4096 {
            for bucket in self.cells.values() {
                for &idx in bucket {
                    if !f(idx) {
                        return;
                    }
                }
            }
            return;
        }
        for cx in x0..=x1 {
            for cy in y0..=y1 {
                if let Some(bucket) = self.cells.get(&(cx, cy)) {
                    for &idx in bucket {
                        if !f(idx) {
                            return;
                        }
                    }
                }
            }
        }
    }
}

#[inline]
pub(crate) fn normalize_bbox(c: [f32; 4]) -> [f32; 4] {
    [
        c[0].min(c[2]),
        c[1].min(c[3]),
        c[0].max(c[2]),
        c[1].max(c[3]),
    ]
}

#[inline]
pub(crate) fn bbox_width_height(b: [f32; 4]) -> (f32, f32) {
    ((b[2] - b[0]).max(0.0), (b[3] - b[1]).max(0.0))
}

#[inline]
pub(crate) fn bbox_intersects(a: [f32; 4], b: [f32; 4]) -> bool {
    a[0] <= b[2] && a[2] >= b[0] && a[1] <= b[3] && a[3] >= b[1]
}

#[inline]
pub(crate) fn horiz_overlap_ratio(a: [f32; 4], b: [f32; 4]) -> f32 {
    let overlap = (a[2].min(b[2]) - a[0].max(b[0])).max(0.0);
    let denom = (b[2] - b[0]).max(1e-6);
    overlap / denom
}

#[inline]
pub(crate) fn bbox_contains_point(b: [f32; 4], x: f32, y: f32) -> bool {
    x >= b[0] && x <= b[2] && y >= b[1] && y <= b[3]
}

#[inline]
pub(crate) fn expand_bbox(b: [f32; 4], pad: f32) -> [f32; 4] {
    [b[0] - pad, b[1] - pad, b[2] + pad, b[3] + pad]
}

#[inline]
pub(crate) fn bbox_intersection_area(a: [f32; 4], b: [f32; 4]) -> f32 {
    let ix = (a[2].min(b[2]) - a[0].max(b[0])).max(0.0);
    let iy = (a[3].min(b[3]) - a[1].max(b[1])).max(0.0);
    ix * iy
}

#[inline]
fn bboxes_nearly_equal(a: [f32; 4], b: [f32; 4], tol: f32) -> bool {
    (a[0] - b[0]).abs() <= tol
        && (a[1] - b[1]).abs() <= tol
        && (a[2] - b[2]).abs() <= tol
        && (a[3] - b[3]).abs() <= tol
}

#[inline]
fn is_unstroked_or_white_stroked(rgba_stroke: u32) -> bool {
    if rgba_stroke == 0 {
        return true;
    }
    let [r, g, b, a] = unpack_rgba(rgba_stroke);
    a < 32 || (r >= 240 && g >= 240 && b >= 240)
}

#[inline]
pub(crate) fn has_visible_nonwhite_stroke(rgba_stroke: u32) -> bool {
    !is_unstroked_or_white_stroked(rgba_stroke)
}

#[inline]
pub(crate) fn is_opaque_white_fill(rgba_fill: u32) -> bool {
    if rgba_fill == 0 {
        return false;
    }
    let [r, g, b, a] = unpack_rgba(rgba_fill);
    a >= 200 && r >= 240 && g >= 240 && b >= 240
}

fn dominant_chromatic_rgb(p: &VectorPrimitiveRec) -> Option<[u8; 3]> {
    for packed in [p.rgba_fill, p.rgba_stroke] {
        if packed == 0 {
            continue;
        }
        let [r, g, b, a] = unpack_rgba(packed);
        if a >= 64 && is_chromatic_rgb([r, g, b]) {
            return Some([r, g, b]);
        }
    }
    None
}

#[inline]
fn rgb_close(a: [u8; 3], b: [u8; 3], tol: u8) -> bool {
    a[0].abs_diff(b[0]) <= tol && a[1].abs_diff(b[1]) <= tol && a[2].abs_diff(b[2]) <= tol
}

pub(crate) fn has_nonempty_span_in_bbox(base: &BaseSlab, page_idx: u32, query: [f32; 4]) -> bool {
    let spans = base.spans();
    let text_buf = base.text_buf();
    for sid in base.query_spans_in_bbox(page_idx, query) {
        let Some(sp) = spans.get(sid as usize) else {
            continue;
        };
        let s = sp.byte_start as usize;
        let e = sp.byte_end as usize;
        if s < e
            && let Some(bytes) = text_buf.get(s..e)
            && bytes.iter().any(|b| !b.is_ascii_whitespace())
        {
            return true;
        }
    }
    false
}

/// Verified plot panel on a page.
#[derive(Copy, Clone, Debug)]
struct PlotPanel {
    bbox: [f32; 4],
    /// Confirmed Cartesian plot via exterior numeric tick labels or `/M\d+ Do` Matplotlib markers.
    has_cartesian_ticks_or_xobj: bool,
    /// Framed plot box with strict word-bounded analytical-spectroscopy axis labels (spectrum check only).
    has_spectroscopy_frame: bool,
}

fn is_numeric_tick_token(raw: &str) -> bool {
    let trimmed = raw
        .trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']'))
        .trim_end_matches(['%', '°']);
    let s = trimmed
        .strip_prefix(['-', '+', '−'])
        .unwrap_or(trimmed);
    if s.is_empty() || s.len() > 12 {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_digit) {
        return false;
    }
    let mut seen_dot = false;
    let mut seen_exp = false;
    let mut prev_exp = false;
    let mut digit_count = 0usize;
    for &b in bytes {
        if b.is_ascii_digit() {
            digit_count += 1;
            prev_exp = false;
        } else if b == b'.' && !seen_dot && !seen_exp {
            seen_dot = true;
            prev_exp = false;
        } else if matches!(b, b'e' | b'E') && !seen_exp && digit_count > 0 {
            seen_exp = true;
            prev_exp = true;
        } else if matches!(b, b'+' | b'-') && prev_exp {
            prev_exp = false;
        } else {
            return false;
        }
    }
    digit_count > 0 && !prev_exp
}

/// Counts numeric axis tick tokens strictly along the 4 exterior border strips of `panel_bbox`.
/// Rejects spans whose center lies inside the plot interior so boxed tables never masquerade as axes.
fn max_edge_numeric_tick_count(
    base: &BaseSlab,
    safe_span_set: &HashSet<u32>,
    page_idx: u32,
    panel_bbox: [f32; 4],
) -> usize {
    let [x0, y0, x1, y1] = panel_bbox;
    let interior = [x0 + 4.0, y0 + 4.0, x1 - 4.0, y1 - 4.0];
    let edges = [
        [x0 - 48.0, y0 - 6.0, x0 + 4.0, y1 + 6.0],   // left y-axis ticks
        [x0 - 6.0, y1 - 4.0, x1 + 6.0, y1 + 32.0],   // bottom x-axis ticks
        [x0 - 6.0, y0 - 32.0, x1 + 6.0, y0 + 4.0],   // top x-axis ticks
        [x1 - 4.0, y0 - 6.0, x1 + 48.0, y1 + 6.0],   // right y-axis ticks
    ];
    let spans = base.spans();
    let text_buf = base.text_buf();
    let mut best_edge_count = 0usize;

    for strip in edges {
        let mut count = 0usize;
        for sid in base.query_spans_in_bbox(page_idx, strip) {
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
            if s < e
                && let Some(bytes) = text_buf.get(s..e)
                && let Ok(txt) = core::str::from_utf8(bytes)
            {
                for tok in txt.split_whitespace() {
                    if is_numeric_tick_token(tok) {
                        count += 1;
                    }
                }
            }
        }
        if count > best_edge_count {
            best_edge_count = count;
        }
    }
    best_edge_count
}

fn count_panel_xobj_markers(page_prims: &[&VectorPrimitiveRec], panel_bbox: [f32; 4]) -> usize {
    let expanded = expand_bbox(panel_bbox, 2.0);
    let mut cnt = 0usize;
    for &p in page_prims {
        if p.prim_kind == PRIM_MARKER_XOBJ && p.coords.iter().all(|v| v.is_finite()) {
            let cx = 0.5 * (p.coords[0] + p.coords[2]);
            let cy = 0.5 * (p.coords[1] + p.coords[3]);
            if bbox_contains_point(expanded, cx, cy) {
                cnt += 1;
                if cnt >= 2 {
                    return cnt;
                }
            }
        }
    }
    cnt
}

/// Extracts genuine Cartesian plot panels on a page (`plt.subplots(2, 2)`, framed plots,
/// or orthogonal L-axis spine plots) verified by exterior numeric tick labels or `/M\d+ Do`
/// markers. Never falls back to a frameless whole-page union (eliminating cover pages,
/// title pages, and ML architecture flowchart FPs).
fn extract_plot_panels(
    view: &DocView<'_>,
    safe_span_set: &HashSet<u32>,
    page_idx: u32,
    page_prims: &[&VectorPrimitiveRec],
    page_w: f32,
    page_h: f32,
) -> Vec<PlotPanel> {
    let base = view.base();
    // (bbox, area, has_explicit_frame_stroke)
    let mut candidates: Vec<([f32; 4], f32, bool)> = Vec::new();
    let mut h_spines: Vec<[f32; 4]> = Vec::new();
    let mut v_spines: Vec<[f32; 4]> = Vec::new();

    for &p in page_prims {
        if !p.coords.iter().all(|v| v.is_finite()) {
            continue;
        }
        let nb = normalize_bbox(p.coords);
        let (w, h) = bbox_width_height(nb);
        match p.prim_kind {
            PRIM_RECT => {
                if w < 60.0 || h < 45.0 {
                    continue;
                }
                let is_full_page =
                    page_w > 1.0 && page_h > 1.0 && w >= 0.96 * page_w && h >= 0.96 * page_h;
                if is_full_page {
                    continue;
                }
                let has_stroke = has_visible_nonwhite_stroke(p.rgba_stroke);
                if has_stroke || is_opaque_white_fill(p.rgba_fill) {
                    candidates.push((nb, w * h, has_stroke));
                }
            }
            PRIM_LINE if has_visible_nonwhite_stroke(p.rgba_stroke) => {
                if w >= 60.0 && h <= 1.5 && h_spines.len() < 128 {
                    h_spines.push(nb);
                } else if h >= 45.0 && w <= 1.5 && v_spines.len() < 128 {
                    v_spines.push(nb);
                }
            }
            _ => {}
        }
    }

    // Orthogonal L-axis spines (e.g. Seaborn despine / Prism left+bottom axes).
    for &hl in &h_spines {
        let hy = 0.5 * (hl[1] + hl[3]);
        for &vl in &v_spines {
            let vx = 0.5 * (vl[0] + vl[2]);
            let left_corner = (hl[0] - vx).abs() <= 4.0
                && ((hy - vl[1]).abs() <= 4.0 || (hy - vl[3]).abs() <= 4.0);
            let right_corner = (hl[2] - vx).abs() <= 4.0
                && ((hy - vl[1]).abs() <= 4.0 || (hy - vl[3]).abs() <= 4.0);
            if left_corner || right_corner {
                let b = [
                    hl[0].min(vx),
                    vl[1].min(hy),
                    hl[2].max(vx),
                    vl[3].max(hy),
                ];
                let (bw, bh) = bbox_width_height(b);
                if bw >= 60.0 && bh >= 45.0 {
                    candidates.push((b, bw * bh, true));
                }
            }
        }
    }

    // Largest rects first; prefer stroked frames on ties.
    candidates.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| b.2.cmp(&a.2)));

    let mut panels: Vec<PlotPanel> = Vec::new();
    for (nb, area, has_frame_stroke) in candidates {
        let overlaps_existing = panels.iter().any(|p| {
            bboxes_nearly_equal(nb, p.bbox, 4.0) || bbox_intersection_area(nb, p.bbox) >= 0.30 * area
        });
        if overlaps_existing {
            continue;
        }

        let tick_count = max_edge_numeric_tick_count(base, safe_span_set, page_idx, nb);
        let xobj_count = count_panel_xobj_markers(page_prims, nb);
        let has_cartesian_ticks_or_xobj = tick_count >= 2 || xobj_count >= 2;

        let has_spectroscopy_frame = if !has_cartesian_ticks_or_xobj && has_frame_stroke {
            let local_text =
                collect_panel_local_safe_text_lower(view, safe_span_set, page_idx, nb);
            has_spectroscopy_cues(&local_text)
        } else {
            false
        };

        if has_cartesian_ticks_or_xobj || has_spectroscopy_frame {
            panels.push(PlotPanel {
                bbox: nb,
                has_cartesian_ticks_or_xobj,
                has_spectroscopy_frame,
            });
        }
    }

    panels
}

fn detect_panel_legend_boxes(
    base: &BaseSlab,
    page_idx: u32,
    page_prims: &[&VectorPrimitiveRec],
    panel_bbox: [f32; 4],
) -> Vec<[f32; 4]> {
    let (pw, ph) = bbox_width_height(panel_bbox);
    let panel_area = pw * ph;
    let expanded_panel = expand_bbox(panel_bbox, 4.0);

    let mut boxes = Vec::new();
    for &p in page_prims {
        if !matches!(p.prim_kind, PRIM_RECT | PRIM_CUBIC | PRIM_PATH)
            || !p.coords.iter().all(|v| v.is_finite())
        {
            continue;
        }
        let nb = normalize_bbox(p.coords);
        let cx = 0.5 * (nb[0] + nb[2]);
        let cy = 0.5 * (nb[1] + nb[3]);
        if !bbox_contains_point(expanded_panel, cx, cy) {
            continue;
        }
        let (w, h) = bbox_width_height(nb);
        if w < 20.0 || h < 10.0 {
            continue;
        }
        let area = w * h;
        if area >= 0.55 * panel_area {
            continue;
        }
        if has_nonempty_span_in_bbox(base, page_idx, expand_bbox(nb, 2.0)) {
            boxes.push(nb);
        }
    }
    boxes
}

#[derive(Copy, Clone, Debug)]
struct LogicalMarker {
    cx: f32,
    cy: f32,
    radius: f32,
    aspect: f32,
    rgb: [u8; 3],
    prim_kind: u8,
    matched_xobj: bool,
    bbox: [f32; 4],
}

fn is_adjacent_to_interior_text(base: &BaseSlab, page_idx: u32, cx: f32, cy: f32) -> bool {
    let probe = [cx - 24.0, cy - 6.0, cx + 24.0, cy + 6.0];
    has_nonempty_span_in_bbox(base, page_idx, probe)
}

fn scan_panel_bimodal_markers(
    base: &BaseSlab,
    cfg: &VectorAuditConfig,
    page_idx: u32,
    panel_bbox: [f32; 4],
    page_prims: &[&VectorPrimitiveRec],
    legend_boxes: &[[f32; 4]],
) -> Vec<FindingRecord> {
    let expanded_panel = expand_bbox(panel_bbox, 2.0);

    // Build O(1) spatial hash grid for `/M\d+ Do` marker XObjects inside this panel.
    let mut xobj_centers: Vec<(f32, f32)> = Vec::new();
    let mut xobj_grid = SpatialGrid::new(SPATIAL_CELL_PT);
    for &p in page_prims {
        if p.prim_kind == PRIM_MARKER_XOBJ && p.coords.iter().all(|v| v.is_finite()) {
            let cx = 0.5 * (p.coords[0] + p.coords[2]);
            let cy = 0.5 * (p.coords[1] + p.coords[3]);
            if bbox_contains_point(expanded_panel, cx, cy) {
                let idx = xobj_centers.len();
                xobj_centers.push((cx, cy));
                xobj_grid.insert_point(cx, cy, idx);
            }
        }
    }

    // Build logical markers with O(1) spatial-grid dedup for fill+stroke pairs.
    let mut logical_markers: Vec<LogicalMarker> = Vec::new();
    let mut marker_grid = SpatialGrid::new(SPATIAL_CELL_PT);

    for &p in page_prims {
        if !matches!(p.prim_kind, PRIM_CUBIC | PRIM_PATH | PRIM_RECT)
            || !p.coords.iter().all(|v| v.is_finite())
        {
            continue;
        }
        let nb = normalize_bbox(p.coords);
        let (w, h) = bbox_width_height(nb);
        if !(1.5..=20.0).contains(&w) || !(1.5..=20.0).contains(&h) {
            continue;
        }
        let aspect = w / h.max(1e-6);
        if !(0.5..=2.0).contains(&aspect) {
            continue;
        }
        let Some(rgb) = dominant_chromatic_rgb(p) else {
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

        let radius = 0.25 * (w + h);
        let match_tol = radius.max(3.5);
        let mut matched_xobj = false;
        if !xobj_centers.is_empty() {
            let q = [cx - match_tol, cy - match_tol, cx + match_tol, cy + match_tol];
            xobj_grid.visit_bbox(q, |xidx| {
                if let Some(&(mx, my)) = xobj_centers.get(xidx)
                    && (mx - cx).abs() <= match_tol
                    && (my - cy).abs() <= match_tol
                {
                    matched_xobj = true;
                    return false;
                }
                true
            });
        }

        if !matched_xobj && is_adjacent_to_interior_text(base, page_idx, cx, cy) {
            continue;
        }

        // Spatial-grid O(1) dedup of coincident fill + stroke passes.
        let mut existing_idx: Option<usize> = None;
        let dedup_q = [cx - 1.25, cy - 1.25, cx + 1.25, cy + 1.25];
        marker_grid.visit_bbox(dedup_q, |midx| {
            if let Some(m) = logical_markers.get(midx)
                && (m.cx - cx).abs() <= 1.25
                && (m.cy - cy).abs() <= 1.25
                && rgb_close(m.rgb, rgb, 3)
            {
                existing_idx = Some(midx);
                return false;
            }
            true
        });

        if let Some(idx) = existing_idx {
            if let Some(existing) = logical_markers.get_mut(idx) {
                existing.matched_xobj |= matched_xobj;
            }
            continue;
        }

        let new_idx = logical_markers.len();
        logical_markers.push(LogicalMarker {
            cx,
            cy,
            radius,
            aspect,
            rgb,
            prim_kind: p.prim_kind,
            matched_xobj,
            bbox: nb,
        });
        marker_grid.insert_point(cx, cy, new_idx);
    }

    // Group logical markers by series RGB color (tolerance <= 3 per channel).
    let mut series_groups: Vec<([u8; 3], Vec<LogicalMarker>)> = Vec::new();
    for m in logical_markers {
        if let Some((_, list)) = series_groups
            .iter_mut()
            .find(|(c, _)| rgb_close(*c, m.rgb, 3))
        {
            list.push(m);
        } else {
            series_groups.push((m.rgb, vec![m]));
        }
    }

    let doc_id = base.doc_id();
    let mut findings = Vec::new();

    for (series_rgb, markers) in series_groups {
        if markers.len() < cfg.min_series_markers_for_bimodal {
            continue;
        }

        let xobj_count = markers.iter().filter(|m| m.matched_xobj).count();
        let inline_markers: Vec<&LogicalMarker> =
            markers.iter().filter(|m| !m.matched_xobj).collect();

        let (anomaly_mode, anomalous_list): (u8, Vec<&LogicalMarker>) = if xobj_count >= 6
            && (1..=cfg.max_injected_markers_for_bimodal).contains(&inline_markers.len())
        {
            // Case A: Majority uses /M\d+ Do XObjects; 1..=5 inline hand-drawn markers in interior.
            (1, inline_markers)
        } else if xobj_count == 0 {
            // Case B (no XObjects): require strict same-series scatter homogeneity —
            // >= 10 identical-shape/identical-radius compact scatter symbols plus 1..=3
            // anomalous outlier markers of the same color (never histograms, radar charts,
            // heterogeneous icons, or raw `%g` trailing-zero-stripped `coord_decimals`).
            let compact: Vec<&LogicalMarker> = markers
                .iter()
                .filter(|m| {
                    let (mw, mh) = bbox_width_height(m.bbox);
                    (2.0..=14.0).contains(&mw) && (2.0..=14.0).contains(&mh)
                })
                .collect();
            if compact.len() < 11 {
                continue;
            }

            let mut kind_counts = [0usize; 5];
            let mut radii: Vec<f32> = Vec::with_capacity(compact.len());
            let mut aspects: Vec<f32> = Vec::with_capacity(compact.len());
            for m in &compact {
                if let Some(slot) = kind_counts.get_mut(usize::from(m.prim_kind)) {
                    *slot += 1;
                }
                radii.push(m.radius);
                aspects.push(m.aspect);
            }
            radii.sort_by(f32::total_cmp);
            aspects.sort_by(f32::total_cmp);
            let med_r = radii.get(radii.len() / 2).copied().unwrap_or(3.0);
            let med_aspect = aspects.get(aspects.len() / 2).copied().unwrap_or(1.0);

            let mut mode_kind = 0u8;
            let mut mode_cnt = 0usize;
            for (k, &cnt) in kind_counts.iter().enumerate() {
                if cnt > mode_cnt {
                    mode_cnt = cnt;
                    mode_kind = k as u8;
                }
            }
            if mode_cnt < 10 {
                continue;
            }

            let homogeneous_core = compact
                .iter()
                .filter(|m| {
                    m.prim_kind == mode_kind
                        && (m.radius - med_r).abs() <= 0.5
                        && (m.aspect - med_aspect).abs() <= 0.15
                })
                .count();
            if homogeneous_core < 10 {
                continue;
            }

            let outliers: Vec<&LogicalMarker> = compact
                .iter()
                .copied()
                .filter(|m| {
                    let kind_diff = m.prim_kind != mode_kind;
                    let r_diff = (m.radius - med_r).abs();
                    let radius_diff = r_diff >= 1.5 && (r_diff / med_r.max(1.0)) >= 0.25;
                    let aspect_diff = (m.aspect - med_aspect).abs() >= 0.25;
                    kind_diff || radius_diff || aspect_diff
                })
                .collect();
            if (1..=3).contains(&outliers.len())
                && homogeneous_core + outliers.len() == compact.len()
            {
                (2, outliers)
            } else {
                (0, Vec::new())
            }
        } else {
            (0, Vec::new())
        };

        if anomaly_mode == 0 || anomalous_list.is_empty() {
            continue;
        }

        let mut union = [f32::INFINITY, f32::INFINITY, f32::NEG_INFINITY, f32::NEG_INFINITY];
        for m in &anomalous_list {
            union[0] = union[0].min(m.bbox[0]);
            union[1] = union[1].min(m.bbox[1]);
            union[2] = union[2].max(m.bbox[2]);
            union[3] = union[3].max(m.bbox[3]);
        }

        let rgb_packed = (u32::from(series_rgb[0]) << 16)
            | (u32::from(series_rgb[1]) << 8)
            | u32::from(series_rgb[2]);
        let mut witness = Vec::with_capacity(20);
        witness.extend_from_slice(b"VBIM");
        witness.extend_from_slice(&page_idx.to_le_bytes());
        witness.extend_from_slice(&rgb_packed.to_le_bytes());
        witness.extend_from_slice(&(markers.len() as u16).to_le_bytes());
        witness.extend_from_slice(&(anomalous_list.len() as u16).to_le_bytes());
        witness.push(anomaly_mode);

        let panel_tag = ((panel_bbox[0].max(0.0).round() as u64) & 0xff) << 8
            | ((panel_bbox[1].max(0.0).round() as u64) & 0xff);
        let sub_key = (u64::from(rgb_packed) << 24) | (panel_tag << 8) | u64::from(anomaly_mode);
        let finding_id = FindingId::derive(
            ScopeKind::Document,
            doc_id.0,
            DETECTOR_VECTOR_BIMODAL_MARKER,
            AnchorKind::Page,
            u64::from(page_idx),
            sub_key,
        );

        if let Ok(rec) = FindingRecord::new(
            finding_id,
            cfg.run_id,
            ScopeKind::Document,
            doc_id.0,
            DETECTOR_VECTOR_BIMODAL_MARKER,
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

fn is_data_primitive(p: &VectorPrimitiveRec, panel_bbox: [f32; 4]) -> bool {
    if !p.coords.iter().all(|v| v.is_finite()) {
        return false;
    }
    let nb = normalize_bbox(p.coords);
    let (w, h) = bbox_width_height(nb);
    let (pw, ph) = bbox_width_height(panel_bbox);
    let is_outer_frame = (w - pw).abs() <= 4.0 && (h - ph).abs() <= 4.0;
    if is_outer_frame {
        return false;
    }
    if p.prim_kind == PRIM_MARKER_XOBJ {
        let cx = 0.5 * (nb[0] + nb[2]);
        let cy = 0.5 * (nb[1] + nb[3]);
        return bbox_contains_point(expand_bbox(panel_bbox, 2.0), cx, cy);
    }
    if !bbox_intersects(nb, panel_bbox) {
        return false;
    }
    let chromatic = dominant_chromatic_rgb(p).is_some();
    match p.prim_kind {
        PRIM_PATH | PRIM_CUBIC => {
            chromatic || (p.rgba_stroke != 0 && p.rgba_fill == 0 && w >= 12.0 && h >= 4.0)
        }
        PRIM_LINE => chromatic && w.max(h) >= 4.0,
        PRIM_RECT => chromatic && (w * h) < 0.50 * (pw * ph),
        _ => false,
    }
}

fn scan_panel_interior_occlusion(
    base: &BaseSlab,
    cfg: &VectorAuditConfig,
    page_idx: u32,
    panel_bbox: [f32; 4],
    page_prims: &[&VectorPrimitiveRec],
    legend_boxes: &[[f32; 4]],
) -> Vec<FindingRecord> {
    let (pw, ph) = bbox_width_height(panel_bbox);
    let panel_area = pw * ph;
    if panel_area < 100.0 {
        return Vec::new();
    }
    let inset_panel = [
        panel_bbox[0] + 2.0,
        panel_bbox[1] + 2.0,
        panel_bbox[2] - 2.0,
        panel_bbox[3] - 2.0,
    ];
    if inset_panel[0] >= inset_panel[2] || inset_panel[1] >= inset_panel[3] {
        return Vec::new();
    }

    // Index data primitives AND non-white stroked boxes in O(1) spatial hash grids.
    let mut data_prims: Vec<(usize, [f32; 4])> = Vec::new();
    let mut data_grid = SpatialGrid::new(SPATIAL_CELL_PT);
    let mut stroked_boxes: Vec<[f32; 4]> = Vec::new();
    let mut stroked_box_grid = SpatialGrid::new(SPATIAL_CELL_PT);

    for (z_idx, &p) in page_prims.iter().enumerate() {
        if !p.coords.iter().all(|v| v.is_finite()) {
            continue;
        }
        let nb = normalize_bbox(p.coords);
        if is_data_primitive(p, panel_bbox) {
            let idx = data_prims.len();
            data_prims.push((z_idx, nb));
            data_grid.insert_bbox(nb, idx);
        }
        if matches!(p.prim_kind, PRIM_RECT | PRIM_CUBIC | PRIM_PATH)
            && has_visible_nonwhite_stroke(p.rgba_stroke)
            && bbox_intersects(nb, panel_bbox)
        {
            let idx = stroked_boxes.len();
            stroked_boxes.push(nb);
            stroked_box_grid.insert_bbox(nb, idx);
        }
    }
    if data_prims.is_empty() {
        return Vec::new();
    }

    let doc_id = base.doc_id();
    let mut findings = Vec::new();
    let min_dim = cfg.min_occlusion_rect_pt.max(10.0);

    for (z_idx, &p) in page_prims.iter().enumerate() {
        if !matches!(p.prim_kind, PRIM_RECT | PRIM_CUBIC | PRIM_PATH)
            || !p.coords.iter().all(|v| v.is_finite())
        {
            continue;
        }
        if !is_opaque_white_fill(p.rgba_fill) {
            continue;
        }
        // Genuine occlusion patches are unstroked (or pure-white-stroked) fill patches.
        // Hollow scatter markers, white boxplots, white bars, and framed boxes carry a non-white stroke.
        if !is_unstroked_or_white_stroked(p.rgba_stroke) {
            continue;
        }

        let nb = normalize_bbox(p.coords);
        let (w, h) = bbox_width_height(nb);
        if w < min_dim || h < min_dim {
            continue;
        }
        let area = w * h;
        if area >= 0.50 * panel_area {
            continue;
        }
        let cx = 0.5 * (nb[0] + nb[2]);
        let cy = 0.5 * (nb[1] + nb[3]);
        if !bbox_contains_point(inset_panel, cx, cy) {
            continue;
        }

        // Exclude two-pass Matplotlib/Seaborn stroked symbols/boxplots/bars/inset frames
        // (where a separate non-white stroked primitive shares the exact same bbox).
        let mut has_coincident_stroke = false;
        stroked_box_grid.visit_bbox(expand_bbox(nb, 2.5), |sidx| {
            if let Some(&sb) = stroked_boxes.get(sidx)
                && bboxes_nearly_equal(nb, sb, 2.5)
            {
                has_coincident_stroke = true;
                return false;
            }
            true
        });
        if has_coincident_stroke {
            continue;
        }

        // Strict Legend Box Guard: ANY box containing or intersecting text spans is exempt (0 FPs).
        if has_nonempty_span_in_bbox(base, page_idx, expand_bbox(nb, 2.0)) {
            continue;
        }
        if legend_boxes
            .iter()
            .any(|lb| bboxes_nearly_equal(nb, *lb, 4.0))
        {
            continue;
        }

        // Spatial-grid O(1) check for occluded earlier data AND subsequent inset-axes data.
        let mut occluded_ids: HashSet<usize> = HashSet::new();
        let mut has_subsequent_interior_data = false;
        data_grid.visit_bbox(nb, |didx| {
            if let Some(&(data_z, data_b)) = data_prims.get(didx)
                && bbox_intersects(data_b, nb)
            {
                if data_z < z_idx {
                    occluded_ids.insert(didx);
                } else if data_z > z_idx {
                    let dcx = 0.5 * (data_b[0] + data_b[2]);
                    let dcy = 0.5 * (data_b[1] + data_b[3]);
                    if bbox_contains_point(nb, dcx, dcy) {
                        has_subsequent_interior_data = true;
                        return false;
                    }
                }
            }
            true
        });

        // Inset axes background patch: has subsequent data plotted inside it -> 0 FPs!
        if has_subsequent_interior_data || occluded_ids.is_empty() {
            continue;
        }

        let occluded_count = occluded_ids.len();
        let mut witness = Vec::with_capacity(20);
        witness.extend_from_slice(b"VOCC");
        witness.extend_from_slice(&page_idx.to_le_bytes());
        witness.extend_from_slice(&(occluded_count as u32).to_le_bytes());
        witness.extend_from_slice(&p.rgba_fill.to_le_bytes());
        witness.extend_from_slice(&((area.min(1e6)).round() as u32).to_le_bytes());

        let qx = (nb[0].max(0.0).round() as u64) & 0xffff;
        let qy = (nb[1].max(0.0).round() as u64) & 0xffff;
        let qw = (w.max(0.0).round() as u64) & 0xffff;
        let qh = (h.max(0.0).round() as u64) & 0xffff;
        let sub_key = (qx << 48) | (qy << 32) | (qw << 16) | qh;

        let finding_id = FindingId::derive(
            ScopeKind::Document,
            doc_id.0,
            DETECTOR_VECTOR_INTERIOR_OCCLUSION,
            AnchorKind::Page,
            u64::from(page_idx),
            sub_key,
        );

        if let Ok(rec) = FindingRecord::new(
            finding_id,
            cfg.run_id,
            ScopeKind::Document,
            doc_id.0,
            DETECTOR_VECTOR_INTERIOR_OCCLUSION,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            2,
            45_875,
            page_idx,
            nb,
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

/// Runs full Tier-0 vector provenance, post-CTM `B_extract`, conservative tamper heuristics,
/// and 1D-spectrum Bezier auditing over a document `DocView`.
#[must_use]
pub fn audit_vector_document(view: &DocView<'_>, cfg: &VectorAuditConfig) -> VectorAuditReport {
    let base = view.base();
    let prims = base.vector_prims();
    let pages = base.pages();

    // Bucket vector primitives by `page_idx` strictly ONCE per document (O(N)).
    let prims_by_page = bucket_prims_by_page(prims, pages.len());
    let prov = analyze_provenance_with_buckets(base, &prims_by_page, cfg.palette_rgb_tolerance);

    let mut findings = Vec::new();
    let mut seen_finding_ids: HashSet<FindingId> = HashSet::new();
    let mut curve_signatures: Vec<VectorCurveSignature> = Vec::new();
    let mut scatter_signatures: Vec<VectorScatterSignature> = Vec::new();
    let doc_id = base.doc_id();

    if !prims.is_empty() {
        let safe_span_set: HashSet<u32> = view.safe_body_spans().into_iter().collect();

        for (page_idx_usize, page_prims) in prims_by_page.iter().enumerate() {
            if page_prims.is_empty() {
                continue;
            }
            let page_idx = page_idx_usize as u32;
            let (page_w, page_h) = pages
                .get(page_idx_usize)
                .map(|p| (p.width_pt, p.height_pt))
                .unwrap_or((0.0, 0.0));

            let panels = extract_plot_panels(
                view,
                &safe_span_set,
                page_idx,
                page_prims,
                page_w,
                page_h,
            );
            for panel in panels {
                let panel_bbox = panel.bbox;
                let legend_boxes =
                    detect_panel_legend_boxes(base, page_idx, page_prims, panel_bbox);

                if panel.has_cartesian_ticks_or_xobj {
                    for f in scan_panel_bimodal_markers(
                        base,
                        cfg,
                        page_idx,
                        panel_bbox,
                        page_prims,
                        &legend_boxes,
                    ) {
                        if seen_finding_ids.insert(f.finding_id) {
                            findings.push(f);
                        }
                    }
                    for f in scan_panel_interior_occlusion(
                        base,
                        cfg,
                        page_idx,
                        panel_bbox,
                        page_prims,
                        &legend_boxes,
                    ) {
                        if seen_finding_ids.insert(f.finding_id) {
                            findings.push(f);
                        }
                    }
                    scatter_signatures.extend(extract_panel_scatter_signatures(
                        base,
                        page_idx,
                        panel_bbox,
                        page_prims,
                        &legend_boxes,
                    ));
                    for f in scan_panel_errorbar_anomalies(
                        base,
                        &safe_span_set,
                        cfg.run_id,
                        page_idx,
                        panel_bbox,
                        page_prims,
                        &legend_boxes,
                    ) {
                        if seen_finding_ids.insert(f.finding_id) {
                            findings.push(f);
                        }
                    }
                    for f in scan_panel_bar_height_mismatches(
                        base,
                        &safe_span_set,
                        cfg.run_id,
                        page_idx,
                        panel_bbox,
                        page_prims,
                        &legend_boxes,
                    ) {
                        if seen_finding_ids.insert(f.finding_id) {
                            findings.push(f);
                        }
                    }
                }
                if panel.has_cartesian_ticks_or_xobj || panel.has_spectroscopy_frame {
                    curve_signatures.extend(extract_panel_curve_signatures(
                        doc_id,
                        page_idx,
                        panel_bbox,
                        page_prims,
                        &legend_boxes,
                    ));
                    for f in scan_panel_spectrum_beziers(
                        view,
                        &safe_span_set,
                        cfg.run_id,
                        page_idx,
                        panel_bbox,
                        page_prims,
                        &legend_boxes,
                        cfg.min_spectrum_bezier_width_pt,
                    ) {
                        if seen_finding_ids.insert(f.finding_id) {
                            findings.push(f);
                        }
                    }
                }
            }
        }

        for f in find_within_doc_curve_reuse(doc_id, cfg.run_id, &curve_signatures) {
            if seen_finding_ids.insert(f.finding_id) {
                findings.push(f);
            }
        }
        for f in find_within_doc_scatter_reuse(doc_id, cfg.run_id, &scatter_signatures) {
            if seen_finding_ids.insert(f.finding_id) {
                findings.push(f);
            }
        }
    }

    // Adobe Illustrator copy-editing gate & M2b epistemic invariant:
    // strictly cap ALL vector findings at AdvisoryReview (0 public-eligible flags).
    if prov.is_illustrator_resaved {
        for f in &mut findings {
            f.epistemic_class = EpistemicClass::AdvisoryReview;
        }
    } else {
        for f in &mut findings {
            if f.epistemic_class.is_public_eligible() {
                f.epistemic_class = EpistemicClass::AdvisoryReview;
            }
        }
    }

    VectorAuditReport {
        doc_id: base.doc_id(),
        inferred_tool: prov.inferred_tool,
        verification_status: prov.verification_status,
        inferred_palette: prov.inferred_palette,
        palette_match_hits: prov.palette_match_hits,
        b_extract_bits: prov.b_extract_bits,
        coord_decimals_mode: prov.coord_decimals_mode,
        coord_decimals_max: prov.coord_decimals_max,
        coord_decimals_histogram: prov.coord_decimals_histogram,
        marker_xobj_count: prov.marker_xobj_count,
        is_illustrator_resaved: prov.is_illustrator_resaved,
        is_redistilled_or_rasterized: prov.is_redistilled_or_rasterized,
        metadata_stripped: prov.metadata_stripped,
        curve_signatures,
        scatter_signatures,
        findings,
    }
}
