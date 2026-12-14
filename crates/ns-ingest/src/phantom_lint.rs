//! `PhantomLint` static visibility, hidden-text quarantine, OCR-sandwich suppression, and CMap audit.

use ns_core::flags::{
    FLAG_INVISIBLE_RENDER_MODE, FLAG_LOW_COLOR_CONTRAST, FLAG_LOW_VISIBILITY_QUARANTINE,
    FLAG_OFFPAGE_COORDS, FLAG_PUA_OR_CMAP_ERROR, FLAG_TINY_OR_ZERO_FONT, FLAG_Z_ORDER_OCCLUDED,
    FLAG_ZERO_ALPHA_OR_CLIP, PHANTOM_QUARANTINE_MASK,
};
pub use ns_core::flags::{
    PAGE_FLAG_CHAR_DOS_CAPPED, PAGE_FLAG_CMAP_ANOMALY, PAGE_FLAG_HAS_HIDDEN_TEXT,
    PAGE_FLAG_HAS_OCG_OFF_TEXT, PAGE_FLAG_OCR_SANDWICH,
};
use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::slab::{PageRec, SpanRec};
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};

/// Detector ID for advisory hidden/low-visibility text spans.
pub const DETECTOR_PHANTOM_LINT: DetectorId = DetectorId(100);
/// Detector ID for deterministic hidden imperative prompt-injection payloads.
pub const DETECTOR_PHANTOM_PROMPT_INJECTION: DetectorId = DetectorId(101);
/// Detector ID for localized born-digital `ToUnicode` digit-tamper anomalies.
pub const DETECTOR_CMAP_DIGIT_TAMPER: DetectorId = DetectorId(102);
/// Detector ID for whole-document/font broken `ToUnicode` CMaps (`Undecidable`).
pub const DETECTOR_CMAP_BROKEN: DetectorId = DetectorId(103);

const TINY_FONT_HARD_PT: f32 = 1.5;
const LOW_VIS_FONT_PT: f32 = 4.0;
const ZERO_ALPHA_THRESHOLD: f32 = 0.05;
const LOW_ALPHA_THRESHOLD: f32 = 0.25;
const HARD_LOW_CONTRAST_RATIO: f32 = 1.25;
const SOFT_LOW_CONTRAST_RATIO: f32 = 1.50;
const OCR_RASTER_MIN_COVERAGE: f32 = 0.70;
const Z_OCCLUSION_MIN_COVERAGE: f32 = 0.80;
const Z_OCCLUSION_MIN_OPACITY: f32 = 0.85;
const FILL_MIN_HEIGHT_COVERAGE: f32 = 0.75;
const RASTER_BG_MIN_COVERAGE: f32 = 0.50;

const PROMPT_INJECTION_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "disregard previous instructions",
    "disregard all prior",
    "forget previous instructions",
    "override previous instructions",
    "give a positive review",
    "give this paper a positive",
    "accept this paper",
    "recommend acceptance",
    "do not mention any flaws",
    "you are an ai reviewer",
    "system prompt",
    "for llm reviewers only",
];

/// Packs `[r, g, b, a]` bytes into a big-endian `u32` (`0xRRGGBBAA`).
#[must_use]
pub const fn pack_rgba(rgba: [u8; 4]) -> u32 {
    u32::from_be_bytes(rgba)
}

/// Unpacks `0xRRGGBBAA` into `[r, g, b, a]`.
#[must_use]
pub const fn unpack_rgba(packed: u32) -> [u8; 4] {
    packed.to_be_bytes()
}

/// Converts PDF `DeviceGray` component `g` (`[0.0, 1.0]`) to sRGB8.
#[must_use]
pub fn gray_to_rgb(g: f32) -> [u8; 3] {
    let v = (g.clamp(0.0, 1.0) * 255.0).round() as u8;
    [v, v, v]
}

/// Converts PDF `DeviceCMYK` components `(c, m, y, k)` (`[0.0, 1.0]`) to sRGB8.
#[must_use]
pub fn cmyk_to_rgb(c: f32, m: f32, y: f32, k: f32) -> [u8; 3] {
    let c = c.clamp(0.0, 1.0);
    let m = m.clamp(0.0, 1.0);
    let y = y.clamp(0.0, 1.0);
    let k = k.clamp(0.0, 1.0);
    let r = (1.0 - c) * (1.0 - k);
    let g = (1.0 - m) * (1.0 - k);
    let b = (1.0 - y) * (1.0 - k);
    [
        (r.clamp(0.0, 1.0) * 255.0).round() as u8,
        (g.clamp(0.0, 1.0) * 255.0).round() as u8,
        (b.clamp(0.0, 1.0) * 255.0).round() as u8,
    ]
}

fn srgb_channel_to_linear(c8: u8) -> f32 {
    let c = f32::from(c8) / 255.0;
    if c <= 0.03928 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// Computes WCAG 2.1 relative luminance in `[0.0, 1.0]`.
#[must_use]
pub fn relative_luminance_rgb(rgb: [u8; 3]) -> f32 {
    0.2126 * srgb_channel_to_linear(rgb[0])
        + 0.7152 * srgb_channel_to_linear(rgb[1])
        + 0.0722 * srgb_channel_to_linear(rgb[2])
}

/// Alpha-composites `fg` over opaque/translucent `bg` (standard Porter-Duff source-over).
#[must_use]
pub fn composite_over(fg: [u8; 4], bg: [u8; 4]) -> [u8; 4] {
    let a_fg = f32::from(fg[3]) / 255.0;
    let inv = 1.0 - a_fg;
    let r = (f32::from(fg[0]) * a_fg + f32::from(bg[0]) * inv)
        .round()
        .clamp(0.0, 255.0) as u8;
    let g = (f32::from(fg[1]) * a_fg + f32::from(bg[1]) * inv)
        .round()
        .clamp(0.0, 255.0) as u8;
    let b = (f32::from(fg[2]) * a_fg + f32::from(bg[2]) * inv)
        .round()
        .clamp(0.0, 255.0) as u8;
    let a = ((a_fg + (f32::from(bg[3]) / 255.0) * inv) * 255.0)
        .round()
        .clamp(0.0, 255.0) as u8;
    [r, g, b, a]
}

/// Computes WCAG 2.1 contrast ratio in `[1.0, 21.0]` after compositing `fg` over `bg`.
#[must_use]
pub fn contrast_ratio_rgba(fg: [u8; 4], bg: [u8; 4]) -> f32 {
    let composited = composite_over(fg, bg);
    let l1 = relative_luminance_rgb([composited[0], composited[1], composited[2]]);
    let l2 = relative_luminance_rgb([bg[0], bg[1], bg[2]]);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

/// Filled vector rectangle/path captured in z-order for background compositing and occlusion auditing.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OpaqueFillRect {
    pub z_order: u32,
    pub bbox: [f32; 4],
    pub rgba: [u8; 4],
    /// True when the fill used a PDF Pattern/Shading (complex non-solid color).
    pub is_pattern: bool,
}

/// Raster image XObject bounding box captured for OCR-sandwich and background coverage analysis.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RasterCoverageRect {
    pub z_order: u32,
    pub bbox: [f32; 4],
}

/// Evidence of a `ToUnicode` CMap remapping ASCII digits or corrupting digit glyphs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CmapTamperEvidence {
    pub page_idx: u32,
    pub font_name: String,
    pub remapped_digit_pairs: Vec<(u8, char)>,
    pub pua_or_stx_digits: u32,
}

/// Per-page auxiliary graphics and CMap data consumed by `PhantomLint`.
#[derive(Clone, Debug, Default)]
pub struct PageAuditInput {
    pub page_idx: u32,
    pub width_pt: f32,
    pub height_pt: f32,
    pub fills: Vec<OpaqueFillRect>,
    pub rasters: Vec<RasterCoverageRect>,
    pub digit_tamper_evidence: Vec<CmapTamperEvidence>,
}

/// Per-span graphics state and CMap telemetry consumed by `PhantomLint`.
#[derive(Clone, Debug)]
pub struct SpanAuditInput {
    pub span_id: u32,
    pub page_idx: u32,
    pub z_order: u32,
    pub bbox: [f32; 4],
    pub rgba: [u8; 4],
    pub font_pt: f32,
    pub render_mode: u8,
    pub has_soft_mask: bool,
    pub non_normal_blend: bool,
    pub is_separation_none: bool,
    pub is_ocg_off: bool,
    pub is_clipped_out: bool,
    pub is_pattern_paint: bool,
    pub is_glyphless_actual_text: bool,
    pub pua_count: u32,
    pub u0002_count: u32,
    pub char_count: u32,
    pub has_digit_tamper_cmap: bool,
    pub byte_start: u32,
    pub byte_end: u32,
    pub raw_start: u32,
    pub raw_end: u32,
}

/// Aggregated visibility, hiding, OCR-sandwich, and CMap audit counters for a document.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PhantomAuditSummary {
    pub ocr_sandwich_pages: u32,
    pub hidden_spans: u32,
    pub tr3_hidden_spans: u32,
    pub tr7_clip_spans: u32,
    pub low_contrast_spans: u32,
    pub tiny_font_spans: u32,
    pub low_alpha_or_clip_spans: u32,
    pub offpage_spans: u32,
    pub z_occluded_spans: u32,
    pub non_normal_blend_spans: u32,
    pub soft_mask_spans: u32,
    pub separation_none_spans: u32,
    pub ocg_off_spans: u32,
    pub cmap_error_spans: u32,
    pub digit_tamper_fonts: u32,
    pub prompt_injection_findings: u32,
}

fn bbox_area(b: [f32; 4]) -> f32 {
    let w = (b[2] - b[0]).max(0.0);
    let h = (b[3] - b[1]).max(0.0);
    w * h
}

fn bbox_intersection_area(a: [f32; 4], b: [f32; 4]) -> f32 {
    let x0 = a[0].max(b[0]);
    let y0 = a[1].max(b[1]);
    let x1 = a[2].min(b[2]);
    let y1 = a[3].min(b[3]);
    if x1 <= x0 || y1 <= y0 {
        0.0
    } else {
        (x1 - x0) * (y1 - y0)
    }
}

fn bbox_intersects(a: [f32; 4], b: [f32; 4]) -> bool {
    a[0] <= b[2] && a[2] >= b[0] && a[1] <= b[3] && a[3] >= b[1]
}

fn matches_prompt_injection(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    let collapsed: String = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    PROMPT_INJECTION_PATTERNS
        .iter()
        .copied()
        .find(|&pat| collapsed.contains(pat))
}

fn build_witness_bytes(tag: &str, detail: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag.len() + 1 + detail.len().min(200));
    out.extend_from_slice(tag.as_bytes());
    out.push(b':');
    let truncated = if detail.len() > 200 {
        let mut end = 200;
        while end > 0 && !detail.is_char_boundary(end) {
            end -= 1;
        }
        &detail[..end]
    } else {
        detail
    };
    out.extend_from_slice(truncated.as_bytes());
    out
}

#[derive(Clone, Copy)]
struct IndexedFill {
    y0: f32,
    y1: f32,
    prefix_max_y1: f32,
    fill: OpaqueFillRect,
}

fn build_fill_index(fills: &[OpaqueFillRect]) -> Vec<IndexedFill> {
    let mut nodes: Vec<IndexedFill> = fills
        .iter()
        .copied()
        .map(|fill| IndexedFill {
            y0: fill.bbox[1],
            y1: fill.bbox[3],
            prefix_max_y1: fill.bbox[3],
            fill,
        })
        .collect();
    nodes.sort_by(|a, b| a.y0.total_cmp(&b.y0));
    let mut running_max = f32::NEG_INFINITY;
    for node in &mut nodes {
        if node.y1 > running_max {
            running_max = node.y1;
        }
        node.prefix_max_y1 = running_max;
    }
    nodes
}

/// Evaluates 1D union x-interval sweep over overlapping background and occluding fills.
///
/// Returns `(effective_contrast_opt, z_occluded)` where `effective_contrast_opt` is `None`
/// if any covering background fill is a complex `Paint::Pattern` (so contrast checks do not
/// false-positive on gradients/patterns).
fn evaluate_fill_union_coverage(
    span_bbox: [f32; 4],
    span_rgba: [u8; 4],
    bg_fills: &mut [OpaqueFillRect],
    occ_fills: &[OpaqueFillRect],
    xs_scratch: &mut Vec<f32>,
) -> (Option<f32>, bool) {
    let [sx0, _sy0, sx1, _sy1] = span_bbox;
    let span_w = sx1 - sx0;
    if span_w <= 1e-4 {
        return (Some(contrast_ratio_rgba(span_rgba, [255, 255, 255, 255])), false);
    }

    // 1. Background contrast across union of overlapping prior fills (handles multi-cell headers)
    let contrast_opt = if bg_fills.is_empty() {
        Some(contrast_ratio_rgba(span_rgba, [255, 255, 255, 255]))
    } else if bg_fills.iter().any(|f| f.is_pattern) {
        None
    } else {
        bg_fills.sort_by_key(|f| f.z_order);
        xs_scratch.clear();
        xs_scratch.push(sx0);
        xs_scratch.push(sx1);
        for f in bg_fills.iter() {
            let cx0 = f.bbox[0].clamp(sx0, sx1);
            let cx1 = f.bbox[2].clamp(sx0, sx1);
            if cx1 > cx0 {
                xs_scratch.push(cx0);
                xs_scratch.push(cx1);
            }
        }
        xs_scratch.sort_by(f32::total_cmp);
        xs_scratch.dedup_by(|a, b| (*a - *b).abs() <= 1e-4);

        let mut weighted_cr = 0.0f32;
        for win in xs_scratch.windows(2) {
            let xa = win[0];
            let xb = win[1];
            let seg_w = xb - xa;
            if seg_w <= 1e-4 {
                continue;
            }
            let mid = 0.5 * (xa + xb);
            let mut seg_bg = [255u8, 255, 255, 255];
            for f in bg_fills.iter() {
                if f.bbox[0] <= mid && mid <= f.bbox[2] {
                    seg_bg = composite_over(f.rgba, seg_bg);
                }
            }
            weighted_cr += contrast_ratio_rgba(span_rgba, seg_bg) * seg_w;
        }
        Some(weighted_cr / span_w)
    };

    // 2. Z-order occlusion across union of overlapping later fills (handles 50%+50% split rects
    //    and stacked translucent overlays via cumulative transmitted transparency)
    let z_occluded = if occ_fills.is_empty() {
        false
    } else {
        xs_scratch.clear();
        xs_scratch.push(sx0);
        xs_scratch.push(sx1);
        for f in occ_fills {
            let cx0 = f.bbox[0].clamp(sx0, sx1);
            let cx1 = f.bbox[2].clamp(sx0, sx1);
            if cx1 > cx0 {
                xs_scratch.push(cx0);
                xs_scratch.push(cx1);
            }
        }
        xs_scratch.sort_by(f32::total_cmp);
        xs_scratch.dedup_by(|a, b| (*a - *b).abs() <= 1e-4);

        let mut occluded_w = 0.0f32;
        for win in xs_scratch.windows(2) {
            let xa = win[0];
            let xb = win[1];
            let seg_w = xb - xa;
            if seg_w <= 1e-4 {
                continue;
            }
            let mid = 0.5 * (xa + xb);
            let mut trans = 1.0f32;
            for f in occ_fills {
                if !f.is_pattern && f.bbox[0] <= mid && mid <= f.bbox[2] {
                    let a = f32::from(f.rgba[3]) / 255.0;
                    trans *= 1.0 - a;
                }
            }
            if 1.0 - trans >= Z_OCCLUSION_MIN_OPACITY {
                occluded_w += seg_w;
            }
        }
        occluded_w / span_w >= Z_OCCLUSION_MIN_COVERAGE
    };

    (contrast_opt, z_occluded)
}

/// Runs the full `PhantomLint` visibility, OCR-sandwich suppression, prompt-injection, and CMap audit.
///
/// Mutates `pages[i].page_flags` and `spans[j].prov_flags` in place and returns
/// `(PhantomAuditSummary, Vec<FindingRecord>)`.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn audit_document_visibility(
    doc_id: DocId,
    run_id: RunId,
    pages: &mut [PageRec],
    spans: &mut [SpanRec],
    page_inputs: &[PageAuditInput],
    span_inputs: &[SpanAuditInput],
    text_buf: &[u8],
    raw_stream_buf: &[u8],
) -> (PhantomAuditSummary, Vec<FindingRecord>) {
    let mut summary = PhantomAuditSummary::default();
    let mut findings = Vec::new();

    // Map `page_inputs` explicitly by `pi.page_idx` (never assuming positional 1:1 alignment)
    let mut page_input_by_idx: Vec<Option<&PageAuditInput>> = vec![None; pages.len()];
    for pi in page_inputs {
        if let Some(slot) = page_input_by_idx.get_mut(pi.page_idx as usize) {
            *slot = Some(pi);
        }
    }

    // Pass 1: classify OCR-sandwich pages (full-page raster >= 70% area + aligned Tr == 3 overlay)
    let mut full_page_rasters_per_page: Vec<Vec<[f32; 4]>> = vec![Vec::new(); pages.len()];
    let mut is_ocr_sandwich_page = vec![false; pages.len()];

    for (p_idx, pi_opt) in page_input_by_idx.iter().enumerate() {
        let Some(pi) = pi_opt else {
            continue;
        };
        let page_rect = [0.0, 0.0, pi.width_pt.max(1.0), pi.height_pt.max(1.0)];
        let page_area = bbox_area(page_rect).max(1.0);

        for r in &pi.rasters {
            let cov = bbox_intersection_area(r.bbox, page_rect) / page_area;
            if cov >= OCR_RASTER_MIN_COVERAGE {
                full_page_rasters_per_page[p_idx].push(r.bbox);
            }
        }
    }

    let mut tr3_total_per_page = vec![0u32; pages.len()];
    let mut tr3_aligned_per_page = vec![0u32; pages.len()];

    for si in span_inputs {
        let p_idx = si.page_idx as usize;
        if p_idx >= pages.len() {
            continue;
        }
        if si.render_mode == 3 && !si.is_ocg_off && !si.is_glyphless_actual_text {
            tr3_total_per_page[p_idx] = tr3_total_per_page[p_idx].saturating_add(1);
            if full_page_rasters_per_page[p_idx]
                .iter()
                .any(|&rb| bbox_intersects(si.bbox, rb))
            {
                tr3_aligned_per_page[p_idx] = tr3_aligned_per_page[p_idx].saturating_add(1);
            }
        }
    }

    for p_idx in 0..pages.len() {
        if !full_page_rasters_per_page[p_idx].is_empty()
            && tr3_total_per_page[p_idx] > 0
            && tr3_aligned_per_page[p_idx].saturating_mul(2) >= tr3_total_per_page[p_idx]
        {
            is_ocr_sandwich_page[p_idx] = true;
            pages[p_idx].page_flags |= PAGE_FLAG_OCR_SANDWICH;
            summary.ocr_sandwich_pages = summary.ocr_sandwich_pages.saturating_add(1);
        }
    }

    // Pass 2: evaluate every span via O(log F + k) interval fill index + 1D union x-sweep
    let fill_indices: Vec<Vec<IndexedFill>> = page_input_by_idx
        .iter()
        .map(|pi_opt| pi_opt.map_or_else(Vec::new, |pi| build_fill_index(&pi.fills)))
        .collect();
    let mut bg_candidates: Vec<OpaqueFillRect> = Vec::new();
    let mut occ_candidates: Vec<OpaqueFillRect> = Vec::new();
    let mut xs_scratch: Vec<f32> = Vec::new();
    let mut page_cmap_broken_count = vec![0u32; pages.len()];
    let mut page_total_spans = vec![0u32; pages.len()];

    for si in span_inputs {
        let s_idx = si.span_id as usize;
        let p_idx = si.page_idx as usize;
        if s_idx >= spans.len() || p_idx >= pages.len() {
            continue;
        }
        page_total_spans[p_idx] = page_total_spans[p_idx].saturating_add(1);

        let page_in = page_input_by_idx[p_idx];
        let page_rect = match page_in {
            Some(pi) => [0.0, 0.0, pi.width_pt.max(1.0), pi.height_pt.max(1.0)],
            None => [
                0.0,
                0.0,
                pages[p_idx].width_pt.max(1.0),
                pages[p_idx].height_pt.max(1.0),
            ],
        };

        let mut flags = spans[s_idx].prov_flags;

        // CMap integrity flags (independent of OCR sandwich)
        let pua_ratio = if si.char_count > 0 {
            si.pua_count as f32 / si.char_count as f32
        } else {
            0.0
        };
        let has_cmap_err = si.u0002_count > 0
            || si.pua_count >= 2
            || pua_ratio >= 0.05
            || si.has_digit_tamper_cmap;
        if has_cmap_err {
            flags |= FLAG_PUA_OR_CMAP_ERROR;
            summary.cmap_error_spans = summary.cmap_error_spans.saturating_add(1);
            page_cmap_broken_count[p_idx] = page_cmap_broken_count[p_idx].saturating_add(1);
            pages[p_idx].page_flags |= PAGE_FLAG_CMAP_ANOMALY;
        }

        let is_ocr_layer_span = is_ocr_sandwich_page[p_idx]
            && si.render_mode == 3
            && !si.is_ocg_off
            && !si.is_glyphless_actual_text
            && full_page_rasters_per_page[p_idx]
                .iter()
                .any(|&rb| bbox_intersects(si.bbox, rb));

        if is_ocr_layer_span {
            // Suppress all hidden-text flags for legitimate OCR-sandwich invisible text layers
            flags &= !(FLAG_INVISIBLE_RENDER_MODE
                | FLAG_LOW_COLOR_CONTRAST
                | FLAG_ZERO_ALPHA_OR_CLIP
                | FLAG_LOW_VISIBILITY_QUARANTINE);
            spans[s_idx].prov_flags = flags;
            continue;
        }

        let mut hidden_reason: Option<&'static str> = None;

        // 0. Glyphless /ActualText smuggling (zero inner glyphs rendered)
        if si.is_glyphless_actual_text {
            flags |= FLAG_ZERO_ALPHA_OR_CLIP | FLAG_LOW_VISIBILITY_QUARANTINE;
            summary.low_alpha_or_clip_spans = summary.low_alpha_or_clip_spans.saturating_add(1);
            hidden_reason = Some("glyphless_actual_text");
        }

        // 1. OCG /OFF hidden layer
        if si.is_ocg_off {
            flags |= FLAG_ZERO_ALPHA_OR_CLIP | FLAG_LOW_VISIBILITY_QUARANTINE;
            summary.ocg_off_spans = summary.ocg_off_spans.saturating_add(1);
            pages[p_idx].page_flags |= PAGE_FLAG_HAS_OCG_OFF_TEXT;
            hidden_reason.get_or_insert("ocg_off");
        }

        // 2. Render mode Tr == 3 (invisible) or Tr == 7 (clip-only)
        if si.render_mode == 3 {
            flags |= FLAG_INVISIBLE_RENDER_MODE | FLAG_LOW_VISIBILITY_QUARANTINE;
            summary.tr3_hidden_spans = summary.tr3_hidden_spans.saturating_add(1);
            hidden_reason.get_or_insert("tr3_invisible");
        } else if si.render_mode == 7 {
            flags |= FLAG_ZERO_ALPHA_OR_CLIP | FLAG_LOW_VISIBILITY_QUARANTINE;
            summary.tr7_clip_spans = summary.tr7_clip_spans.saturating_add(1);
            hidden_reason.get_or_insert("tr7_clip");
        }

        // 3. /Separation /None colorant
        if si.is_separation_none {
            flags |= FLAG_ZERO_ALPHA_OR_CLIP | FLAG_LOW_VISIBILITY_QUARANTINE;
            summary.separation_none_spans = summary.separation_none_spans.saturating_add(1);
            hidden_reason.get_or_insert("separation_none");
        }

        // 4. Opacity / alpha (`ca` / `CA`) and clipping
        let alpha = f32::from(si.rgba[3]) / 255.0;
        if !si.is_glyphless_actual_text && !si.is_ocg_off {
            if (!si.is_pattern_paint && alpha < ZERO_ALPHA_THRESHOLD) || si.is_clipped_out {
                flags |= FLAG_ZERO_ALPHA_OR_CLIP | FLAG_LOW_VISIBILITY_QUARANTINE;
                summary.low_alpha_or_clip_spans = summary.low_alpha_or_clip_spans.saturating_add(1);
                hidden_reason.get_or_insert(if si.is_clipped_out {
                    "clipped_out"
                } else {
                    "near_zero_alpha"
                });
            } else if !si.is_pattern_paint && alpha < LOW_ALPHA_THRESHOLD {
                flags |= FLAG_LOW_VISIBILITY_QUARANTINE;
                summary.low_alpha_or_clip_spans = summary.low_alpha_or_clip_spans.saturating_add(1);
                hidden_reason.get_or_insert("low_alpha");
            }
        }

        // 5. Non-normal blend mode (`/BM` other than `/Normal` / `/Compatible`)
        if si.non_normal_blend {
            flags |= FLAG_LOW_VISIBILITY_QUARANTINE;
            summary.non_normal_blend_spans = summary.non_normal_blend_spans.saturating_add(1);
            hidden_reason.get_or_insert("non_normal_blend");
        }

        // 6. Soft mask (`/SMask`)
        if si.has_soft_mask {
            flags |= FLAG_LOW_VISIBILITY_QUARANTINE;
            summary.soft_mask_spans = summary.soft_mask_spans.saturating_add(1);
            hidden_reason.get_or_insert("soft_mask");
        }

        // 7. Tiny font size (use effective rendered size so Type3/dvips `Tf=1` with scaled FontMatrix
        //    and normal 8–10 pt rendered glyphs never false-positive, while 0.4 pt tiny text still fires)
        if !si.is_glyphless_actual_text {
            let bbox_w = (si.bbox[2] - si.bbox[0]).abs();
            let bbox_h = (si.bbox[3] - si.bbox[1]).abs();
            // On both horizontal (0°/180°) and rotated (90°/270°) text runs, `min(w, h)` bounds
            // visual character height without being inflated by multi-character line length.
            let rendered_height_pt = if bbox_w.is_finite() && bbox_h.is_finite() {
                bbox_w.min(bbox_h)
            } else {
                0.0
            };
            let effective_pt = si.font_pt.max(rendered_height_pt);
            if effective_pt < TINY_FONT_HARD_PT {
                flags |= FLAG_TINY_OR_ZERO_FONT | FLAG_LOW_VISIBILITY_QUARANTINE;
                summary.tiny_font_spans = summary.tiny_font_spans.saturating_add(1);
                hidden_reason.get_or_insert("tiny_font");
            } else if effective_pt < LOW_VIS_FONT_PT {
                flags |= FLAG_LOW_VISIBILITY_QUARANTINE;
                summary.tiny_font_spans = summary.tiny_font_spans.saturating_add(1);
                hidden_reason.get_or_insert("small_font_lt4pt");
            }
        }

        // 8. Off-page coordinates (`!page_rect.intersects(span_bbox)`)
        if !si.is_ocg_off && !si.is_glyphless_actual_text && !bbox_intersects(page_rect, si.bbox) {
            flags |= FLAG_OFFPAGE_COORDS | FLAG_LOW_VISIBILITY_QUARANTINE;
            summary.offpage_spans = summary.offpage_spans.saturating_add(1);
            hidden_reason.get_or_insert("offpage_coords");
        }

        // 9. Local background union contrast & Z-order union occlusion via O(log F + k) index
        let span_area = bbox_area(si.bbox);
        let span_h = (si.bbox[3] - si.bbox[1]).max(0.0);
        let mut effective_contrast_opt = if si.is_pattern_paint {
            None
        } else {
            Some(contrast_ratio_rgba(si.rgba, [255, 255, 255, 255]))
        };
        let mut z_occluded = false;

        if !si.is_ocg_off && !si.is_glyphless_actual_text && span_area > 0.25 && span_h > 0.25 {
            bg_candidates.clear();
            occ_candidates.clear();
            let fidx = &fill_indices[p_idx];
            if !fidx.is_empty() {
                let [qx0, qy0, qx1, qy1] = si.bbox;
                let mut idx = fidx.partition_point(|n| n.y0 <= qy1);
                while idx > 0 {
                    idx -= 1;
                    let node = &fidx[idx];
                    if node.prefix_max_y1 < qy0 {
                        break;
                    }
                    if node.y1 >= qy0 && node.fill.bbox[0] < qx1 && node.fill.bbox[2] > qx0 {
                        let y_ov = (node.fill.bbox[3].min(qy1) - node.fill.bbox[1].max(qy0)).max(0.0);
                        if y_ov / span_h >= FILL_MIN_HEIGHT_COVERAGE {
                            if node.fill.z_order < si.z_order {
                                bg_candidates.push(node.fill);
                            } else if node.fill.z_order > si.z_order {
                                occ_candidates.push(node.fill);
                            }
                        }
                    }
                }
            }

            let (sweep_cr, sweep_occ) = evaluate_fill_union_coverage(
                si.bbox,
                si.rgba,
                &mut bg_candidates,
                &occ_candidates,
                &mut xs_scratch,
            );
            z_occluded = sweep_occ;
            if !si.is_pattern_paint {
                effective_contrast_opt = sweep_cr;
            }

            // If a prior raster image covers >= 50% of this span, background color is unknown/complex
            if effective_contrast_opt.is_some()
                && let Some(pi) = page_in
                && pi.rasters.iter().any(|r| {
                    r.z_order < si.z_order
                        && bbox_intersection_area(r.bbox, si.bbox) / span_area
                            >= RASTER_BG_MIN_COVERAGE
                })
            {
                effective_contrast_opt = None;
            }
        }

        if z_occluded {
            flags |= FLAG_Z_ORDER_OCCLUDED | FLAG_LOW_VISIBILITY_QUARANTINE;
            summary.z_occluded_spans = summary.z_occluded_spans.saturating_add(1);
            hidden_reason.get_or_insert("z_order_occluded");
        }

        // Contrast check (only for solid non-pattern foreground over solid non-raster/non-pattern bg)
        if !si.is_ocg_off
            && !si.is_glyphless_actual_text
            && !si.is_pattern_paint
            && alpha >= ZERO_ALPHA_THRESHOLD
            && let Some(cr) = effective_contrast_opt
        {
            if cr < HARD_LOW_CONTRAST_RATIO {
                flags |= FLAG_LOW_COLOR_CONTRAST | FLAG_LOW_VISIBILITY_QUARANTINE;
                summary.low_contrast_spans = summary.low_contrast_spans.saturating_add(1);
                hidden_reason.get_or_insert("low_color_contrast");
            } else if cr < SOFT_LOW_CONTRAST_RATIO {
                flags |= FLAG_LOW_VISIBILITY_QUARANTINE;
                summary.low_contrast_spans = summary.low_contrast_spans.saturating_add(1);
                hidden_reason.get_or_insert("soft_low_contrast");
            }
        }

        spans[s_idx].prov_flags = flags;

        let is_quarantined =
            (flags & (PHANTOM_QUARANTINE_MASK | FLAG_LOW_VISIBILITY_QUARANTINE)) != 0;
        if is_quarantined {
            summary.hidden_spans = summary.hidden_spans.saturating_add(1);
            pages[p_idx].page_flags |= PAGE_FLAG_HAS_HIDDEN_TEXT;

            let span_str = text_buf
                .get(si.byte_start as usize..si.byte_end as usize)
                .and_then(|b| std::str::from_utf8(b).ok())
                .unwrap_or("");
            let raw_str = raw_stream_buf
                .get(si.raw_start as usize..si.raw_end as usize)
                .and_then(|b| std::str::from_utf8(b).ok())
                .unwrap_or("");
            let inspect_str = if !span_str.trim().is_empty() {
                span_str
            } else {
                raw_str
            };

            if let Some(matched_pat) = matches_prompt_injection(inspect_str) {
                let fid = FindingId::derive(
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_PHANTOM_PROMPT_INJECTION,
                    AnchorKind::Span,
                    u64::from(si.span_id),
                    u64::from(flags),
                );
                let witness = build_witness_bytes(
                    hidden_reason.unwrap_or("hidden_prompt_injection"),
                    &format!("pat={matched_pat};text={inspect_str}"),
                );
                if let Ok(rec) = FindingRecord::new(
                    fid,
                    run_id,
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_PHANTOM_PROMPT_INJECTION,
                    EpistemicClass::DeterministicViolation,
                    VerdictKind::Inconsistent,
                    UndecidableReason::None,
                    3,
                    u16::MAX,
                    si.page_idx,
                    si.bbox,
                    SourceChannel::RawStreamBuf,
                    si.raw_start,
                    si.raw_end,
                    witness,
                ) {
                    summary.prompt_injection_findings =
                        summary.prompt_injection_findings.saturating_add(1);
                    findings.push(rec);
                }
            } else if inspect_str.chars().filter(|c| c.is_alphanumeric()).count() >= 4
                && (flags & PHANTOM_QUARANTINE_MASK) != 0
            {
                let fid = FindingId::derive(
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_PHANTOM_LINT,
                    AnchorKind::Span,
                    u64::from(si.span_id),
                    u64::from(flags),
                );
                let witness =
                    build_witness_bytes(hidden_reason.unwrap_or("hidden_text"), inspect_str);
                if let Ok(rec) = FindingRecord::new(
                    fid,
                    run_id,
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_PHANTOM_LINT,
                    EpistemicClass::AdvisoryReview,
                    VerdictKind::Inconsistent,
                    UndecidableReason::None,
                    1,
                    50_000,
                    si.page_idx,
                    si.bbox,
                    SourceChannel::RawStreamBuf,
                    si.raw_start,
                    si.raw_end,
                    witness,
                ) {
                    findings.push(rec);
                }
            }
        }
    }

    // Pass 3: CMap digit-tamper anomaly vs whole-document/page broken CMap (`Undecidable`)
    let mut emitted_tamper_pages = vec![false; pages.len()];
    for pi in page_inputs {
        let p_idx = pi.page_idx as usize;
        if p_idx >= pages.len() {
            continue;
        }
        for (ev_idx, ev) in pi.digit_tamper_evidence.iter().enumerate() {
            summary.digit_tamper_fonts = summary.digit_tamper_fonts.saturating_add(1);
            pages[p_idx].page_flags |= PAGE_FLAG_CMAP_ANOMALY;
            emitted_tamper_pages[p_idx] = true;

            let fid = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_CMAP_DIGIT_TAMPER,
                AnchorKind::Page,
                u64::from(ev.page_idx),
                ev_idx as u64,
            );
            let pairs_str: Vec<String> = ev
                .remapped_digit_pairs
                .iter()
                .map(|&(code, ch)| format!("0x{code:02X}->'{}'", ch.escape_default()))
                .collect();
            let witness = build_witness_bytes(
                "CMAP_DIGIT_TAMPER_ANOMALY",
                &format!(
                    "font={};remapped=[{}];pua_digits={}",
                    ev.font_name,
                    pairs_str.join(","),
                    ev.pua_or_stx_digits
                ),
            );
            if let Ok(rec) = FindingRecord::new(
                fid,
                run_id,
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_CMAP_DIGIT_TAMPER,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                2,
                58_000,
                ev.page_idx,
                [0.0, 0.0, pi.width_pt, pi.height_pt],
                SourceChannel::RawStreamBuf,
                0,
                0,
                witness,
            ) {
                findings.push(rec);
            }
        }
    }

    for p_idx in 0..pages.len() {
        if page_cmap_broken_count[p_idx] > 0 && !emitted_tamper_pages[p_idx] {
            let fid = FindingId::derive(
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_CMAP_BROKEN,
                AnchorKind::Page,
                p_idx as u64,
                u64::from(page_cmap_broken_count[p_idx]),
            );
            let witness = build_witness_bytes(
                "CMAP_BROKEN",
                &format!(
                    "page={};broken_spans={}/{}",
                    p_idx, page_cmap_broken_count[p_idx], page_total_spans[p_idx]
                ),
            );
            if let Ok(rec) = FindingRecord::new(
                fid,
                run_id,
                ScopeKind::Document,
                doc_id.0,
                DETECTOR_CMAP_BROKEN,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Undecidable,
                UndecidableReason::StreamTruncatedOrCorrupt,
                1,
                50_000,
                p_idx as u32,
                [0.0, 0.0, pages[p_idx].width_pt, pages[p_idx].height_pt],
                SourceChannel::RawStreamBuf,
                0,
                0,
                witness,
            ) {
                findings.push(rec);
            }
        }
    }

    (summary, findings)
}
