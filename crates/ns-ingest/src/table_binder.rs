//! Deterministic PDF table geometry reconstructor and shared JATS/PDF semantic `TableBindingRec` binder.
//!
//! Enforces empirical PMC table-binding invariants (Handmer `ScienceAudit`):
//! 1. Dense 2D `colspan`/`rowspan` expansion before header/sample-size resolution.
//! 2. Most-specific (bottom-most) header row `N` binding; never leaks a multi-arm parent
//!    super-header total `N` into an individual arm.
//! 3. Strict slot exclusion: `SD`, `SE`, `z-score`, `t`, `F`, regression coefficients (`β`/`OR`/`HR`/`RR`),
//!    change/difference scores (`Δ`), and `p`-values NEVER bind into a `Mean` slot.
//! 4. Superscript footnote markers (`12.34^1`, elevated/smaller PDF spans) are stripped cleanly
//!    with `FLAG_SUPERSCRIPT_ATTACHED` / `NUM_FLAG_HAS_SUPERSCRIPT` so `12.34^1` is never `12.341`.

use std::collections::{HashMap, HashSet};

use ns_core::flags::{
    BLOCK_KIND_CAPTION, BLOCK_KIND_FOOTNOTE, BLOCK_KIND_REFERENCES, BLOCK_KIND_RESPONSE,
    BLOCK_KIND_SUB_ARTICLE, FLAG_IN_REFERENCES, FLAG_LOW_SLOT_CONFIDENCE,
    FLAG_LOW_VISIBILITY_QUARANTINE, FLAG_SUPERSCRIPT_ATTACHED, PHANTOM_QUARANTINE_MASK,
};
use ns_core::number::{
    Comparator, NUM_FLAG_HAS_SUPERSCRIPT, NUM_FLAG_IS_PERCENT, PROSE_CELL_ID, ReportedNumber,
    SourceChannel,
};
use ns_core::slab::{
    BaseSlab, BaseSlabInput, BlockRec, SlabError, SpanRec, TableBindingRec, TableCellRec, TableRec,
    VectorPrimitiveRec, decode_base_slab, encode_base_slab,
};

use crate::methods_meta::extract_methods_meta;
use crate::nhst_ast::parse_nhst_claims_into;
use crate::num_tokenizer::{
    ABSENT_SPAN_ID, find_span_id, parse_reported_number, tokenize_numbers_in_spans,
};
use crate::pdf_stream::{PRIM_LINE, PRIM_RECT};
use crate::quoted_spans::tag_quoted_spans;
use crate::ref_splitter::split_references_with_spans;

// ============================================================================
// Canonical Constants Re-Exported from `ns-core::flags`
// ============================================================================

pub use ns_core::flags::{
    ABSENT_BLOCK_ID, ABSENT_NUM_ID, ABSENT_SCALE_BOUND, CELL_ROLE_COL_HEADER, CELL_ROLE_DATA,
    CELL_ROLE_ROW_STUB, CELL_ROLE_SEM_AVE, CELL_ROLE_SEM_CR, CELL_ROLE_SEM_LOADING,
    CELL_ROLE_SUPER_HEADER, CELL_ROLE_TOTAL_ROW, CONF_Q16_AMBIGUOUS, CONF_Q16_HIGH,
    CONF_Q16_LOW_THRESHOLD, CONF_Q16_MAX, CONF_Q16_MEDIUM, DISP_KIND_CI, DISP_KIND_IQR,
    DISP_KIND_RANGE, DISP_KIND_SD, DISP_KIND_SE, DISP_KIND_UNKNOWN, DISP_KIND_VARIANCE,
    EST_FLAG_ADJUSTED_LSMEAN, EST_FLAG_CRONBACH_MENTIONED, EST_FLAG_IMPUTED, EST_FLAG_IRT_FACTOR,
    EST_FLAG_LOW_SLOT_CONFIDENCE, EST_FLAG_NON_LATTICE_ANY, EST_FLAG_PROPORTION_N_PCT,
    EST_FLAG_PRORATED, EST_FLAG_SEM_MEASUREMENT, EST_FLAG_SUPERSCRIPT_ATTACHED, EST_FLAG_WEIGHTED,
    GRANULARITY_BINARY, GRANULARITY_CONTINUOUS, GRANULARITY_INTEGER, GRANULARITY_LIKERT_MEAN,
    GRANULARITY_UNKNOWN,
};

const MAX_GRID_ROWS: usize = 20_000;
const MAX_GRID_COLS: usize = 256;

/// Semantic classification of a table column derived from its header stack.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ColumnSemantic {
    Unknown,
    RowStub,
    SampleSizeN,
    Mean,
    MeanDispersion(u8),
    Median,
    MedianIqr,
    DispersionOnly(u8),
    CountPercent,
    PValue,
    MinVal,
    MaxVal,
    Q1,
    Q3,
    SemFactorLoading,
    SemCr,
    SemAve,
    /// Strictly excluded from Mean binding: z/t/F/chi2, regression β/OR/HR/RR, change Δ, effect size.
    ExcludedStat,
}

/// Pure reconstruction delta emitted by [`reconstruct_pdf_tables`] over an immutable `BaseSlab`.
#[derive(Clone, Debug, Default)]
pub struct PdfTableReconstruction {
    pub tables: Vec<TableRec>,
    pub cells: Vec<TableCellRec>,
    /// Extra UTF-8 text appended after `slab.text_buf()` for multi-span reconstructed cell text.
    pub appended_text: Vec<u8>,
    /// `(block_id, new_block_kind)` updates to apply to existing `BlockRec`s.
    pub block_kind_updates: Vec<(u32, u8)>,
    /// Dedicated caption/footnote `BlockRec`s appended if no exact single-purpose block existed.
    pub new_blocks: Vec<BlockRec>,
    /// `(span_id, prov_flags_or, script_role)` updates (e.g., `FLAG_SUPERSCRIPT_ATTACHED`).
    pub span_updates: Vec<(u32, u32, u8)>,
}

// ============================================================================
// Part 1: Deterministic PDF Table Geometry Reconstructor
// ============================================================================

#[derive(Copy, Clone, Debug)]
struct HorizontalRule {
    y: f32,
    x0: f32,
    x1: f32,
}

#[derive(Copy, Clone, Debug)]
struct VerticalRule {
    x: f32,
    y0: f32,
    y1: f32,
}

#[derive(Clone, Debug)]
struct TableRegion {
    bbox: [f32; 4],
    header_split_y: Option<f32>,
    v_rules: Vec<f32>,
    from_rules: bool,
}

#[derive(Clone, Debug)]
struct CellFrag {
    x0: f32,
    x1: f32,
    y0: f32,
    y1: f32,
    span_ids: Vec<u32>,
    text: String,
    had_superscript: bool,
    single_span_range: Option<(u32, u32)>,
}

#[derive(Clone, Debug)]
struct VisualRow {
    y0: f32,
    y1: f32,
    y_center: f32,
    frags: Vec<CellFrag>,
}

fn span_text_slice<'a>(text_buf: &'a [u8], span: &SpanRec) -> &'a str {
    let s0 = span.byte_start as usize;
    let s1 = span.byte_end as usize;
    if s0 >= s1 || s1 > text_buf.len() {
        return "";
    }
    std::str::from_utf8(&text_buf[s0..s1]).unwrap_or("")
}

fn is_visible_span(span: &SpanRec, text_buf: &[u8]) -> bool {
    let reject = PHANTOM_QUARANTINE_MASK | FLAG_LOW_VISIBILITY_QUARANTINE;
    if (span.prov_flags & reject) != 0 {
        return false;
    }
    !span_text_slice(text_buf, span).trim().is_empty()
}

fn is_short_footnote_marker_text(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > 3 {
        return false;
    }
    if t.bytes().all(|b| b.is_ascii_digit()) && t.len() <= 2 {
        return true;
    }
    if t.chars()
        .all(|c| matches!(c, '*' | '\u{2020}' | '\u{2021}' | '\u{00a7}' | '\u{00b6}' | '#' | ','))
        && t.chars().any(|c| c != ',')
    {
        return true;
    }
    if t.len() == 1 && t.as_bytes()[0].is_ascii_lowercase() {
        return true;
    }
    if t.chars().all(|c| {
        matches!(
            c,
            '\u{00b9}'
                | '\u{00b2}'
                | '\u{00b3}'
                | '\u{2070}'
                | '\u{2074}'..='\u{2079}'
                | '\u{1d43}'..='\u{1d5b}'
        )
    }) {
        return true;
    }
    false
}

fn ends_with_scientific_base_ten(base_text: &str) -> bool {
    let t = base_text.trim_end();
    if let Some(before_10) = t.strip_suffix("10") {
        let prev = before_10.trim_end().chars().next_back();
        return matches!(prev, None | Some('\u{00d7}' | 'x' | 'X' | '*' | '\u{00b7}' | '(' | '=' | '<' | '>'));
    }
    false
}

/// Detects geometric superscript footnote spans on `page_idx` (e.g., smaller/elevated `1` or `*`
/// immediately right of a numeric base span like `12.34`).
/// Returns `(sup_span_ids_to_strip, base_span_ids_with_sup)`.
fn detect_pdf_superscript_spans(
    spans: &[SpanRec],
    text_buf: &[u8],
    visible_ids: &[u32],
) -> (HashSet<u32>, HashSet<u32>) {
    let mut strip_ids = HashSet::new();
    let mut base_ids = HashSet::new();

    for &b_id in visible_ids {
        let Some(sup) = spans.get(b_id as usize) else {
            continue;
        };
        let sup_txt = span_text_slice(text_buf, sup).trim();
        if !is_short_footnote_marker_text(sup_txt) {
            continue;
        }
        let sup_cy = 0.5 * (sup.bbox[1] + sup.bbox[3]);
        let mut best_base: Option<(u32, f32)> = None;

        for &a_id in visible_ids {
            if a_id == b_id {
                continue;
            }
            let Some(base) = spans.get(a_id as usize) else {
                continue;
            };
            let base_txt = span_text_slice(text_buf, base).trim_end();
            if base_txt.is_empty() {
                continue;
            }
            let last_ch = base_txt.chars().next_back();
            let numeric_base = last_ch.is_some_and(|c| c.is_ascii_digit() || c == ')' || c == '%');
            if !numeric_base {
                continue;
            }
            if ends_with_scientific_base_ten(base_txt)
                && sup_txt
                    .chars()
                    .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '\u{2212}'))
            {
                continue;
            }

            let base_h = (base.bbox[3] - base.bbox[1]).max(base.font_pt).max(6.0);
            let base_cy = 0.5 * (base.bbox[1] + base.bbox[3]);
            let dx = sup.bbox[0] - base.bbox[2];
            if dx < -2.5 || dx > base.font_pt.max(8.0) * 1.25 {
                continue;
            }

            // In top-down page coordinates (y increases downward), a superscript has a SMALLER y.
            let elevated = sup_cy < base_cy - 0.12 * base_h
                || sup.bbox[3] < base.bbox[3] - 0.14 * base_h;
            let same_line_band =
                sup.bbox[3] >= base.bbox[1] - 0.45 * base_h && sup.bbox[1] <= base.bbox[3];
            let smaller_or_higher_top =
                sup.font_pt <= base.font_pt * 0.88 || sup.bbox[1] < base.bbox[1] - 0.10 * base_h;

            if elevated && same_line_band && smaller_or_higher_top {
                let dist = dx.abs();
                if best_base.is_none_or(|(_, best_d)| dist < best_d) {
                    best_base = Some((a_id, dist));
                }
            }
        }

        if let Some((a_id, _)) = best_base {
            strip_ids.insert(b_id);
            base_ids.insert(a_id);
        }
    }

    (strip_ids, base_ids)
}

fn extract_page_rules(
    vector_prims: &[VectorPrimitiveRec],
    page_idx: u32,
) -> (Vec<HorizontalRule>, Vec<VerticalRule>) {
    let mut h_rules: Vec<HorizontalRule> = Vec::new();
    let mut v_rules: Vec<VerticalRule> = Vec::new();

    for vp in vector_prims {
        if vp.page_idx != page_idx {
            continue;
        }
        if vp.prim_kind != PRIM_LINE && vp.prim_kind != PRIM_RECT {
            continue;
        }
        let [x0, y0, x1, y1] = vp.coords;
        if !vp.coords.iter().all(|v| v.is_finite()) {
            continue;
        }
        let w = (x1 - x0).abs();
        let h = (y1 - y0).abs();
        if w >= 40.0 && h <= 4.0 {
            h_rules.push(HorizontalRule {
                y: 0.5 * (y0 + y1),
                x0: x0.min(x1),
                x1: x0.max(x1),
            });
        } else if h >= 20.0 && w <= 4.0 {
            v_rules.push(VerticalRule {
                x: 0.5 * (x0 + x1),
                y0: y0.min(y1),
                y1: y0.max(y1),
            });
        }
    }

    // Sort and merge collinear horizontal rules at near-identical y.
    h_rules.sort_by(|a, b| a.y.total_cmp(&b.y).then_with(|| a.x0.total_cmp(&b.x0)));
    let mut merged_h: Vec<HorizontalRule> = Vec::with_capacity(h_rules.len());
    for r in h_rules {
        if let Some(last) = merged_h.last_mut()
            && (r.y - last.y).abs() <= 2.5
            && r.x0 <= last.x1 + 12.0
            && r.x1 >= last.x0 - 12.0
        {
            last.x0 = last.x0.min(r.x0);
            last.x1 = last.x1.max(r.x1);
            last.y = 0.5 * (last.y + r.y);
            continue;
        }
        merged_h.push(r);
    }

    v_rules.sort_by(|a, b| a.x.total_cmp(&b.x));
    (merged_h, v_rules)
}

fn detect_ruled_table_regions(
    h_rules: &[HorizontalRule],
    v_rules: &[VerticalRule],
) -> Vec<TableRegion> {
    if h_rules.len() < 2 {
        return Vec::new();
    }
    let mut groups: Vec<Vec<HorizontalRule>> = Vec::new();
    for &r in h_rules {
        let mut placed = false;
        for g in &mut groups {
            if let Some(last) = g.last() {
                let overlap = r.x1.min(last.x1) - r.x0.max(last.x0);
                let max_w = (r.x1 - r.x0).max(last.x1 - last.x0).max(1.0);
                let dy = r.y - last.y;
                if overlap / max_w >= 0.5 && (4.0..=360.0).contains(&dy) {
                    g.push(r);
                    placed = true;
                    break;
                }
            }
        }
        if !placed {
            groups.push(vec![r]);
        }
    }

    let mut regions = Vec::new();
    for g in groups {
        if g.len() < 2 {
            continue;
        }
        let x0 = g.iter().map(|r| r.x0).fold(f32::INFINITY, f32::min);
        let x1 = g.iter().map(|r| r.x1).fold(f32::NEG_INFINITY, f32::max);
        let top_y = g[0].y;
        let bot_y = g[g.len() - 1].y;
        if bot_y - top_y < 18.0 {
            continue;
        }
        // In booktabs tables (3+ rules), the second rule is the header-body mid-rule.
        let header_split_y = if g.len() >= 3 { Some(g[1].y) } else { None };
        let mut region_v: Vec<f32> = v_rules
            .iter()
            .filter(|v| {
                v.x >= x0 - 4.0 && v.x <= x1 + 4.0 && v.y1 >= top_y - 4.0 && v.y0 <= bot_y + 4.0
            })
            .map(|v| v.x)
            .collect();
        region_v.dedup_by(|a, b| (*a - *b).abs() <= 3.0);

        regions.push(TableRegion {
            bbox: [x0 - 8.0, top_y - 2.0, x1 + 8.0, bot_y + 2.0],
            header_split_y,
            v_rules: region_v,
            from_rules: true,
        });
    }
    regions
}

fn build_visual_rows(
    spans: &[SpanRec],
    text_buf: &[u8],
    span_ids: &[u32],
    strip_sup_ids: &HashSet<u32>,
    base_sup_ids: &HashSet<u32>,
    v_rules: &[f32],
) -> Vec<VisualRow> {
    let mut items: Vec<(u32, f32, f32, f32, f32, f32)> = Vec::new();
    for &sid in span_ids {
        if strip_sup_ids.contains(&sid) {
            continue;
        }
        let Some(sp) = spans.get(sid as usize) else {
            continue;
        };
        let cy = 0.5 * (sp.bbox[1] + sp.bbox[3]);
        items.push((sid, sp.bbox[0], sp.bbox[1], sp.bbox[2], sp.bbox[3], cy));
    }
    if items.is_empty() {
        return Vec::new();
    }
    items.sort_by(|a, b| a.5.total_cmp(&b.5).then_with(|| a.1.total_cmp(&b.1)));

    let mut raw_rows: Vec<(f32, f32, Vec<u32>)> = Vec::new();
    for (sid, _, y0, _, y1, cy) in items {
        let mut merged = false;
        if let Some(last) = raw_rows.last_mut() {
            let row_h = (last.1 - last.0).max(8.0);
            let row_cy = 0.5 * (last.0 + last.1);
            let overlap = y1.min(last.1) - y0.max(last.0);
            if overlap > 0.25 * row_h.min((y1 - y0).max(4.0)) || (cy - row_cy).abs() <= 0.45 * row_h
            {
                last.0 = last.0.min(y0);
                last.1 = last.1.max(y1);
                last.2.push(sid);
                merged = true;
            }
        }
        if !merged {
            raw_rows.push((y0, y1, vec![sid]));
        }
    }

    let mut rows = Vec::with_capacity(raw_rows.len());
    for (ry0, ry1, mut row_sids) in raw_rows {
        row_sids.sort_by(|&a, &b| {
            let xa = spans.get(a as usize).map_or(0.0, |s| s.bbox[0]);
            let xb = spans.get(b as usize).map_or(0.0, |s| s.bbox[0]);
            xa.total_cmp(&xb)
        });

        let mut frags: Vec<CellFrag> = Vec::new();
        for sid in row_sids {
            let Some(sp) = spans.get(sid as usize) else {
                continue;
            };
            let txt = span_text_slice(text_buf, sp).trim();
            if txt.is_empty() {
                continue;
            }
            let had_sup =
                base_sup_ids.contains(&sid) || (sp.prov_flags & FLAG_SUPERSCRIPT_ATTACHED) != 0;

            let can_merge = if let Some(prev) = frags.last() {
                let crosses_v_rule = v_rules
                    .iter()
                    .any(|&vx| vx > prev.x1 - 1.5 && vx < sp.bbox[0] + 1.5);
                if crosses_v_rule {
                    false
                } else {
                    let gap = sp.bbox[0] - prev.x1;
                    let fs = sp.font_pt.max(8.0);
                    // Merge horizontally adjacent spans belonging to one cell (e.g., `12.34` + `+/- 2.15`
                    // after a stripped superscript, or intra-cell font switches), never across wide gutters.
                    let is_disp_cont = txt.starts_with("+/-")
                        || txt.starts_with('\u{00b1}')
                        || txt.starts_with('(')
                        || txt.starts_with('[');
                    let max_gap = if prev.had_superscript && is_disp_cont {
                        fs * 1.8
                    } else {
                        fs * 1.05
                    };
                    gap <= max_gap
                }
            } else {
                false
            };

            if can_merge && let Some(prev) = frags.last_mut() {
                if !prev.text.ends_with(' ') && !txt.starts_with(' ') {
                    prev.text.push(' ');
                }
                prev.text.push_str(txt);
                prev.x1 = prev.x1.max(sp.bbox[2]);
                prev.y0 = prev.y0.min(sp.bbox[1]);
                prev.y1 = prev.y1.max(sp.bbox[3]);
                prev.span_ids.push(sid);
                prev.had_superscript |= had_sup;
                prev.single_span_range = None;
            } else {
                frags.push(CellFrag {
                    x0: sp.bbox[0],
                    x1: sp.bbox[2],
                    y0: sp.bbox[1],
                    y1: sp.bbox[3],
                    span_ids: vec![sid],
                    text: txt.to_owned(),
                    had_superscript: had_sup,
                    single_span_range: Some((sp.byte_start, sp.byte_end)),
                });
            }
        }

        if !frags.is_empty() {
            rows.push(VisualRow {
                y0: ry0,
                y1: ry1,
                y_center: 0.5 * (ry0 + ry1),
                frags,
            });
        }
    }

    rows
}

fn project_x_columns(rows: &[VisualRow], v_rules: &[f32]) -> Vec<(f32, f32)> {
    // Use vertical ruling lines when at least 3 vertical dividers define >= 2 explicit columns.
    if v_rules.len() >= 3 {
        let mut cols = Vec::with_capacity(v_rules.len() - 1);
        for pair in v_rules.windows(2) {
            if pair[1] - pair[0] >= 8.0 {
                cols.push((pair[0], pair[1]));
            }
        }
        if cols.len() >= 2 {
            return cols;
        }
    }

    // Collect x-intervals across rows; skip super-header fragments that clearly span >= 2 fragments below.
    let mut intervals: Vec<(f32, f32)> = Vec::new();
    let max_frags = rows.iter().map(|r| r.frags.len()).max().unwrap_or(0);
    for r in rows {
        if r.frags.len() < 2 && max_frags >= 2 {
            continue;
        }
        for f in &r.frags {
            intervals.push((f.x0, f.x1));
        }
    }
    if intervals.is_empty() {
        return Vec::new();
    }
    intervals.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));

    let mut cols: Vec<(f32, f32)> = Vec::new();
    for (x0, x1) in intervals {
        if let Some(last) = cols.last_mut()
            && x0 <= last.1 + 4.0
        {
            last.1 = last.1.max(x1);
            continue;
        }
        cols.push((x0, x1));
    }
    cols
}

fn detect_unruled_table_regions(
    rows: &[VisualRow],
    covered_regions: &[TableRegion],
) -> Vec<TableRegion> {
    let uncovered: Vec<&VisualRow> = rows
        .iter()
        .filter(|r| {
            !covered_regions.iter().any(|reg| {
                r.y_center >= reg.bbox[1] - 4.0 && r.y_center <= reg.bbox[3] + 4.0
            })
        })
        .collect();

    let mut regions = Vec::new();
    let mut i = 0usize;
    while i < uncovered.len() {
        if uncovered[i].frags.len() < 2 {
            i += 1;
            continue;
        }
        let start = i;
        let mut end = i + 1;
        while end < uncovered.len() {
            let prev = uncovered[end - 1];
            let cur = uncovered[end];
            let dy = cur.y_center - prev.y_center;
            let ref_h = (prev.y1 - prev.y0).max(10.0);
            if cur.frags.len() >= 2 && dy <= ref_h * 3.5 {
                end += 1;
            } else {
                break;
            }
        }
        // Require >= 3 aligned multi-column rows for unruled whitespace table detection.
        if end - start >= 3 {
            let slice: Vec<VisualRow> = uncovered[start..end].iter().copied().cloned().collect();
            let cols = project_x_columns(&slice, &[]);
            if cols.len() >= 2 {
                let x0 = cols[0].0;
                let x1 = cols[cols.len() - 1].1;
                let y0 = slice[0].y0;
                let y1 = slice[slice.len() - 1].y1;
                regions.push(TableRegion {
                    bbox: [x0 - 4.0, y0 - 2.0, x1 + 4.0, y1 + 2.0],
                    header_split_y: None,
                    v_rules: Vec::new(),
                    from_rules: false,
                });
            }
        }
        i = end;
    }
    regions
}

fn looks_like_table_caption(text: &str) -> bool {
    let lc = text.trim_start().to_ascii_lowercase();
    for prefix in ["table ", "table\u{00a0}", "tab. ", "extended data table ", "supplementary table "] {
        if let Some(rest) = lc.strip_prefix(prefix) {
            let first = rest.trim_start().chars().next();
            if first.is_some_and(|c| c.is_ascii_digit() || matches!(c, 's' | 'i' | 'v' | 'x')) {
                return true;
            }
        }
    }
    false
}

fn looks_like_table_footnote(text: &str) -> bool {
    let t = text.trim();
    if t.is_empty() {
        return false;
    }
    let lc = t.to_ascii_lowercase();
    if t.starts_with(['*', '\u{2020}', '\u{2021}', '\u{00a7}', '#']) {
        return true;
    }
    // Single leading footnote index digit/letter followed by space (`1 Values are...`, `a Mean (SE)...`)
    let bytes = t.as_bytes();
    if bytes.len() >= 3
        && (bytes[0].is_ascii_digit() || bytes[0].is_ascii_lowercase())
        && (bytes[1] == b' ' || bytes[1] == b'.' || bytes[1] == b')')
    {
        return true;
    }
    for cue in [
        "note:",
        "notes:",
        "values are",
        "data are",
        "results are",
        "abbreviations:",
        "mean (",
        "mean \u{00b1}",
        "mean +/-",
        "sd,",
        "se,",
        "sem,",
        "standard error",
        "standard deviation",
        "p <",
        "p-value",
    ] {
        if lc.starts_with(cue) || lc.contains(cue) {
            return true;
        }
    }
    false
}

fn attach_caption_and_footnote(
    page_idx: u32,
    table_bbox: [f32; 4],
    blocks: &[BlockRec],
    text_buf: &[u8],
    out: &mut PdfTableReconstruction,
    rows_on_page: &[VisualRow],
) -> (u32, u32) {
    let base_text_len = text_buf.len();
    let base_block_len = blocks.len();

    let mut caption_id = ABSENT_BLOCK_ID;
    let mut footnote_id = ABSENT_BLOCK_ID;

    // 1. Try matching existing BlockRecs on the same page.
    let mut best_cap: Option<(u32, f32)> = None;
    let mut best_foot: Option<(u32, f32)> = None;

    for blk in blocks {
        if blk.page_idx != page_idx {
            continue;
        }
        let s0 = blk.byte_start as usize;
        let s1 = blk.byte_end as usize;
        let Some(txt) = text_buf.get(s0..s1).and_then(|b| std::str::from_utf8(b).ok()) else {
            continue;
        };
        let trimmed = txt.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Caption immediately above table (or fallback right below).
        let dist_above = table_bbox[1] - blk.bbox[3];
        if (-4.0..=85.0).contains(&dist_above) && looks_like_table_caption(trimmed) {
            let d = dist_above.abs();
            if best_cap.is_none_or(|(_, bd)| d < bd) {
                best_cap = Some((blk.block_id, d));
            }
        }

        // Footnote immediately below bottom rule.
        let dist_below = blk.bbox[1] - table_bbox[3];
        if (-4.0..=75.0).contains(&dist_below) && looks_like_table_footnote(trimmed) {
            let d = dist_below.abs();
            if best_foot.is_none_or(|(_, bd)| d < bd) {
                best_foot = Some((blk.block_id, d));
            }
        }
    }

    if let Some((bid, _)) = best_cap {
        caption_id = bid;
        out.block_kind_updates.push((bid, BLOCK_KIND_CAPTION));
    } else {
        // Fallback: synthesize a caption block from nearest matching VisualRow above table.
        let mut best_row: Option<(&VisualRow, f32)> = None;
        for row in rows_on_page {
            let d = table_bbox[1] - row.y1;
            if (-2.0..=85.0).contains(&d) {
                let joined = join_row_text(row);
                if looks_like_table_caption(&joined) && best_row.is_none_or(|(_, bd)| d < bd) {
                    best_row = Some((row, d));
                }
            }
        }
        if let Some((row, _)) = best_row {
            let joined = join_row_text(row);
            let b_start = (base_text_len + out.appended_text.len()) as u32;
            out.appended_text.extend_from_slice(joined.as_bytes());
            let b_end = (base_text_len + out.appended_text.len()) as u32;
            out.appended_text.push(b'\n');
            let bid = (base_block_len + out.new_blocks.len()) as u32;
            out.new_blocks.push(BlockRec {
                block_id: bid,
                parent_block_id: ABSENT_BLOCK_ID,
                page_idx,
                byte_start: b_start,
                byte_end: b_end,
                bbox: row_bbox(row),
                block_kind: BLOCK_KIND_CAPTION,
                source_enum: 0,
                _reserved: [0, 0],
            });
            caption_id = bid;
        }
    }

    if let Some((bid, _)) = best_foot {
        footnote_id = bid;
        out.block_kind_updates.push((bid, BLOCK_KIND_FOOTNOTE));
    } else {
        let mut best_row: Option<(&VisualRow, f32)> = None;
        for row in rows_on_page {
            let d = row.y0 - table_bbox[3];
            if (-2.0..=75.0).contains(&d) {
                let joined = join_row_text(row);
                if looks_like_table_footnote(&joined) && best_row.is_none_or(|(_, bd)| d < bd) {
                    best_row = Some((row, d));
                }
            }
        }
        if let Some((row, _)) = best_row {
            let joined = join_row_text(row);
            let b_start = (base_text_len + out.appended_text.len()) as u32;
            out.appended_text.extend_from_slice(joined.as_bytes());
            let b_end = (base_text_len + out.appended_text.len()) as u32;
            out.appended_text.push(b'\n');
            let bid = (base_block_len + out.new_blocks.len()) as u32;
            out.new_blocks.push(BlockRec {
                block_id: bid,
                parent_block_id: ABSENT_BLOCK_ID,
                page_idx,
                byte_start: b_start,
                byte_end: b_end,
                bbox: row_bbox(row),
                block_kind: BLOCK_KIND_FOOTNOTE,
                source_enum: 0,
                _reserved: [0, 0],
            });
            footnote_id = bid;
        }
    }

    (caption_id, footnote_id)
}

fn join_row_text(row: &VisualRow) -> String {
    let mut s = String::new();
    for (i, f) in row.frags.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(f.text.trim());
    }
    s
}

fn row_bbox(row: &VisualRow) -> [f32; 4] {
    let x0 = row.frags.iter().map(|f| f.x0).fold(f32::INFINITY, f32::min);
    let x1 = row
        .frags
        .iter()
        .map(|f| f.x1)
        .fold(f32::NEG_INFINITY, f32::max);
    [x0.min(x1), row.y0, x0.max(x1), row.y1]
}

fn assign_frag_to_cols(frag: &CellFrag, cols: &[(f32, f32)]) -> (usize, usize) {
    let mut first_overlap: Option<usize> = None;
    let mut last_overlap: Option<usize> = None;
    for (idx, &(cx0, cx1)) in cols.iter().enumerate() {
        let ov = frag.x1.min(cx1) - frag.x0.max(cx0);
        if ov > 0.0 {
            if first_overlap.is_none() {
                first_overlap = Some(idx);
            }
            last_overlap = Some(idx);
        }
    }
    if let (Some(f), Some(l)) = (first_overlap, last_overlap) {
        return (f, l);
    }
    // Nearest column center fallback.
    let f_mid = 0.5 * (frag.x0 + frag.x1);
    let mut best_idx = 0usize;
    let mut best_d = f32::INFINITY;
    for (idx, &(cx0, cx1)) in cols.iter().enumerate() {
        let d = (f_mid - 0.5 * (cx0 + cx1)).abs();
        if d < best_d {
            best_d = d;
            best_idx = idx;
        }
    }
    (best_idx, best_idx)
}

/// Deterministically reconstructs structured `TableRec` and `TableCellRec` grids from an M1a
/// `BaseSlab` using ruling-line geometry (`VectorPrimitiveRec`) and multi-column whitespace
/// x-projection clustering, stripping superscript footnote markers cleanly.
#[must_use]
pub fn reconstruct_pdf_tables(slab: &BaseSlab) -> PdfTableReconstruction {
    reconstruct_pdf_tables_from_parts(
        slab.pages(),
        slab.blocks(),
        slab.spans(),
        slab.vector_prims(),
        slab.text_buf(),
    )
}

fn reconstruct_pdf_tables_from_parts(
    pages: &[ns_core::slab::PageRec],
    blocks: &[BlockRec],
    spans: &[SpanRec],
    vector_prims: &[VectorPrimitiveRec],
    text_buf: &[u8],
) -> PdfTableReconstruction {
    let mut out = PdfTableReconstruction::default();
    let base_text_len = text_buf.len();

    for page in pages {
        let p_start = page.span_start as usize;
        let p_end = (page.span_end as usize).min(spans.len());
        if p_start >= p_end {
            continue;
        }

        let visible_ids: Vec<u32> = (p_start..p_end)
            .filter_map(|idx| {
                let sp = &spans[idx];
                is_visible_span(sp, text_buf).then_some(sp.span_id)
            })
            .collect();
        if visible_ids.is_empty() {
            continue;
        }

        // 1. Detect geometric superscript footnote spans page-wide before row/cell assembly.
        let (strip_sup_ids, base_sup_ids) =
            detect_pdf_superscript_spans(spans, text_buf, &visible_ids);
        for &sid in &strip_sup_ids {
            out.span_updates.push((sid, FLAG_SUPERSCRIPT_ATTACHED, 1));
        }
        for &sid in &base_sup_ids {
            out.span_updates.push((sid, FLAG_SUPERSCRIPT_ATTACHED, 0));
        }

        let all_page_rows =
            build_visual_rows(spans, text_buf, &visible_ids, &strip_sup_ids, &base_sup_ids, &[]);

        // 2. Detect ruled table regions (booktabs / grids) and unruled multi-column regions.
        let (h_rules, v_rules) = extract_page_rules(vector_prims, page.page_idx);
        let mut regions = detect_ruled_table_regions(&h_rules, &v_rules);
        let unruled = detect_unruled_table_regions(&all_page_rows, &regions);
        regions.extend(unruled);
        regions.sort_by(|a, b| a.bbox[1].total_cmp(&b.bbox[1]));

        for region in regions {
            let region_span_ids: Vec<u32> = visible_ids
                .iter()
                .copied()
                .filter(|&sid| {
                    if strip_sup_ids.contains(&sid) {
                        return false;
                    }
                    let sp = &spans[sid as usize];
                    let cx = 0.5 * (sp.bbox[0] + sp.bbox[2]);
                    let cy = 0.5 * (sp.bbox[1] + sp.bbox[3]);
                    cx >= region.bbox[0]
                        && cx <= region.bbox[2]
                        && cy >= region.bbox[1]
                        && cy <= region.bbox[3]
                })
                .collect();

            let rows = build_visual_rows(
                spans,
                text_buf,
                &region_span_ids,
                &strip_sup_ids,
                &base_sup_ids,
                &region.v_rules,
            );
            if rows.len() < 2 {
                continue;
            }

            // Use body rows (below header_split_y if available) for cleanest x-projection columns.
            let body_for_proj: Vec<VisualRow> = if let Some(split_y) = region.header_split_y {
                let below: Vec<VisualRow> = rows
                    .iter()
                    .filter(|r| r.y_center > split_y)
                    .cloned()
                    .collect();
                if below.is_empty() { rows.clone() } else { below }
            } else {
                rows.clone()
            };

            let cols = project_x_columns(&body_for_proj, &region.v_rules);
            if cols.len() < 2 || cols.len() > MAX_GRID_COLS {
                continue;
            }

            // Determine header row count from mid-rule or header heuristic.
            let explicit_header_rows = if let Some(split_y) = region.header_split_y {
                rows.iter().take_while(|r| r.y_center < split_y).count()
            } else {
                0
            };

            let table_id = out.tables.len() as u32;
            let cell_start = out.cells.len() as u32;

            for (r_idx, row) in rows.iter().enumerate() {
                if r_idx >= MAX_GRID_ROWS {
                    break;
                }
                let is_header = if explicit_header_rows > 0 {
                    r_idx < explicit_header_rows
                } else {
                    r_idx == 0
                };

                // Group fragments falling into identical `(first_col, last_col)` ranges.
                let mut col_buckets: Vec<(usize, usize, Vec<&CellFrag>)> = Vec::new();
                for frag in &row.frags {
                    let (c0, c1) = assign_frag_to_cols(frag, &cols);
                    let span_c1 = if is_header { c1 } else { c0 };
                    if let Some(existing) = col_buckets
                        .iter_mut()
                        .find(|(ec0, ec1, _)| *ec0 == c0 && *ec1 == span_c1)
                    {
                        existing.2.push(frag);
                    } else {
                        col_buckets.push((c0, span_c1, vec![frag]));
                    }
                }
                col_buckets.sort_by_key(|(c0, _, _)| *c0);

                for (c0, c1, frags_in_cell) in col_buckets {
                    let col_span = (c1 - c0 + 1).max(1) as u16;
                    let had_sup = frags_in_cell.iter().any(|f| f.had_superscript);
                    let prov_flags = if had_sup {
                        FLAG_SUPERSCRIPT_ATTACHED
                    } else {
                        0
                    };

                    let (byte_start, byte_end) = if frags_in_cell.len() == 1
                        && let Some((s0, s1)) = frags_in_cell[0].single_span_range
                    {
                        (s0, s1)
                    } else {
                        let mut joined = String::new();
                        for (fi, f) in frags_in_cell.iter().enumerate() {
                            if fi > 0 {
                                joined.push(' ');
                            }
                            joined.push_str(f.text.trim());
                        }
                        let start = (base_text_len + out.appended_text.len()) as u32;
                        out.appended_text.extend_from_slice(joined.as_bytes());
                        let end = (base_text_len + out.appended_text.len()) as u32;
                        out.appended_text.push(b'\n');
                        (start, end)
                    };

                    let role_enum = if is_header {
                        if col_span > 1 {
                            CELL_ROLE_SUPER_HEADER
                        } else {
                            CELL_ROLE_COL_HEADER
                        }
                    } else if c0 == 0 {
                        CELL_ROLE_ROW_STUB
                    } else {
                        CELL_ROLE_DATA
                    };

                    let cell_id = out.cells.len() as u32;
                    out.cells.push(TableCellRec {
                        cell_id,
                        table_id,
                        row: r_idx as u32,
                        byte_start,
                        byte_end,
                        prov_flags,
                        col: c0 as u16,
                        row_span: 1,
                        col_span,
                        role_enum,
                        _reserved: 0,
                    });
                }
            }

            let cell_end = out.cells.len() as u32;
            if cell_end == cell_start {
                continue;
            }

            let (caption_block_id, footnote_block_id) = attach_caption_and_footnote(
                page.page_idx,
                region.bbox,
                blocks,
                text_buf,
                &mut out,
                &all_page_rows,
            );

            let init_conf = if region.from_rules {
                CONF_Q16_HIGH
            } else {
                CONF_Q16_MEDIUM
            };
            out.tables.push(TableRec {
                table_id,
                page_idx: page.page_idx,
                cell_start,
                cell_end,
                caption_block_id,
                footnote_block_id,
                bbox: region.bbox,
                row_count: rows.len() as u32,
                col_count: cols.len() as u16,
                slot_conf_q16: init_conf,
            });
        }
    }

    out
}

// ============================================================================
// Part 2: Shared Semantic Table Binder (JATS & PDF Identical Path)
// ============================================================================

#[derive(Copy, Clone, Debug)]
struct CaptionFootMeta {
    footnote_disp_kind: u8,
    footnote_explicit_se_convention: bool,
    caption_disp_kind: u8,
    estimator_flags: u16,
    scale_lo: i32,
    scale_hi: i32,
    granularity: u8,
    items_averaged: u16,
    caption_n_offset_and_str: Option<(u32, u32)>,
}

impl Default for CaptionFootMeta {
    fn default() -> Self {
        Self {
            footnote_disp_kind: DISP_KIND_UNKNOWN,
            footnote_explicit_se_convention: false,
            caption_disp_kind: DISP_KIND_UNKNOWN,
            estimator_flags: 0,
            scale_lo: ABSENT_SCALE_BOUND,
            scale_hi: ABSENT_SCALE_BOUND,
            granularity: GRANULARITY_UNKNOWN,
            items_averaged: 0,
            caption_n_offset_and_str: None,
        }
    }
}

fn contains_ci(haystack_lc: &str, needle: &str) -> bool {
    haystack_lc.contains(needle)
}

fn contains_word_ci(haystack_lc: &str, word: &str) -> bool {
    let hb = haystack_lc.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || hb.len() < wb.len() {
        return false;
    }
    let mut pos = 0usize;
    while pos + wb.len() <= hb.len() {
        if let Some(found) = haystack_lc[pos..].find(word) {
            let idx = pos + found;
            let left_ok = idx == 0 || !hb[idx - 1].is_ascii_alphanumeric();
            let right_idx = idx + wb.len();
            let right_ok = right_idx >= hb.len() || !hb[right_idx].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
            pos = idx + 1;
        } else {
            break;
        }
    }
    false
}

/// Strips `"abbreviations:"` / `"abbreviations "` legend clauses and glossary definitions
/// (`"SD, standard deviation"`, `"SE, standard error"`) so symbol definitions never masquerade
/// as table dispersion reporting conventions.
fn strip_abbreviations_clause(lc: &str) -> String {
    let mut out = String::with_capacity(lc.len());
    for line in lc.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Drop everything from an explicit `abbreviations:` / `abbreviation:` / `abbreviations ` legend onward
        // within the same line/sentence unless followed by a fresh reporting sentence.
        let mut cursor = trimmed;
        while !cursor.is_empty() {
            let abbr_pos = cursor
                .find("abbreviations:")
                .or_else(|| cursor.find("abbreviation:"))
                .or_else(|| cursor.find("abbreviations "));
            let Some(pos) = abbr_pos else {
                out.push_str(cursor);
                out.push(' ');
                break;
            };
            out.push_str(&cursor[..pos]);
            out.push(' ');
            // Skip past the abbreviations legend up to the next sentence-ending period (or end of line).
            let after = &cursor[pos..];
            if let Some(dot) = after.find(". ") {
                cursor = &after[dot + 2..];
            } else {
                break;
            }
        }
    }
    out
}

/// Returns `true` when `cleaned_lc` (with abbreviations stripped) contains an explicit
/// reporting-convention phrasing declaring that values are reported with SE/SEM.
fn has_explicit_se_reporting_convention(cleaned_lc: &str) -> bool {
    for cue in [
        "mean (se)",
        "mean (sem)",
        "mean (s.e.)",
        "mean (s.e.m.)",
        "mean \u{00b1} se",
        "mean \u{00b1} sem",
        "mean +/- se",
        "mean +/- sem",
        "mean +- se",
        "mean +- sem",
        "m (se)",
        "m (sem)",
        "m \u{00b1} se",
        "m \u{00b1} sem",
        "\u{00b1} sem",
        "\u{00b1} se",
        "+/- sem",
        "+/- se",
    ] {
        if contains_ci(cleaned_lc, cue) {
            return true;
        }
    }
    // Check explicit reporting verbs paired with `se`/`sem`/`standard error` in the same clause.
    for clause in cleaned_lc.split(['.', ';', '\n']) {
        let has_verb = contains_ci(clause, "values are")
            || contains_ci(clause, "data are")
            || contains_ci(clause, "results are")
            || contains_ci(clause, "presented as")
            || contains_ci(clause, "expressed as")
            || contains_ci(clause, "reported as")
            || contains_ci(clause, "shown as")
            || contains_ci(clause, "given as");
        if has_verb
            && (contains_word_ci(clause, "se")
                || contains_word_ci(clause, "sem")
                || contains_ci(clause, "standard error")
                || contains_ci(clause, "std. error")
                || contains_ci(clause, "std error"))
        {
            return true;
        }
    }
    false
}

fn detect_dispersion_in_text(lc: &str) -> u8 {
    let cleaned = strip_abbreviations_clause(lc);
    if has_explicit_se_reporting_convention(&cleaned) {
        return DISP_KIND_SE;
    }
    // In headers (no abbreviations legend), also recognize explicit SE/SD labels.
    for cue in ["standard error", "std. error", "std error"] {
        if contains_ci(&cleaned, cue) {
            return DISP_KIND_SE;
        }
    }
    for cue in [
        "mean (sd)",
        "mean (s.d.)",
        "mean \u{00b1} sd",
        "mean +/- sd",
        "mean +- sd",
        "m (sd)",
        "m \u{00b1} sd",
        "m +/- sd",
        "standard deviation",
        "std. dev",
        "std dev",
        "\u{00b1} sd",
        "+/- sd",
    ] {
        if contains_ci(&cleaned, cue) {
            return DISP_KIND_SD;
        }
    }
    for cue in [
        "median (iqr)",
        "median [iqr]",
        "interquartile range",
        "iqr",
    ] {
        if contains_ci(&cleaned, cue) {
            return DISP_KIND_IQR;
        }
    }
    if contains_ci(&cleaned, "95% ci") || contains_ci(&cleaned, "confidence interval") {
        return DISP_KIND_CI;
    }
    DISP_KIND_UNKNOWN
}

fn extract_estimator_flags(lc: &str) -> u16 {
    let mut flags = 0u16;
    for cue in ["weighted", "survey weight", "ipw", "inverse probability"] {
        if contains_ci(lc, cue) {
            flags |= EST_FLAG_WEIGHTED;
            break;
        }
    }
    for cue in ["prorated", "pro-rated"] {
        if contains_ci(lc, cue) {
            flags |= EST_FLAG_PRORATED;
            break;
        }
    }
    for cue in [
        "adjusted",
        "least-squares",
        "least squares",
        "ls-mean",
        "ls mean",
        "lsmean",
        "marginal mean",
        "ancova",
    ] {
        if contains_ci(lc, cue) {
            flags |= EST_FLAG_ADJUSTED_LSMEAN;
            break;
        }
    }
    for cue in ["irt", "factor score", "latent score"] {
        if contains_word_ci(lc, cue) || contains_ci(lc, cue) {
            if cue == "irt" && !contains_word_ci(lc, "irt") {
                continue;
            }
            flags |= EST_FLAG_IRT_FACTOR;
            break;
        }
    }
    for cue in ["imputed", "multiple imputation", "mice"] {
        if cue == "mice" {
            if contains_word_ci(lc, "mice") && contains_ci(lc, "imput") {
                flags |= EST_FLAG_IMPUTED;
                break;
            }
        } else if contains_ci(lc, cue) {
            flags |= EST_FLAG_IMPUTED;
            break;
        }
    }
    if contains_ci(lc, "cronbach") {
        flags |= EST_FLAG_CRONBACH_MENTIONED;
    }
    flags
}

/// Recognizes continuous clinical/physical demographic row stubs and measurement units so they
/// are marked `GRANULARITY_CONTINUOUS` and never inherit caption integer scale bounds (e.g., MMSE).
fn is_continuous_clinical_or_unit(lc: &str) -> bool {
    const EXACT_WORDS: &[&str] = &[
        "age",
        "bmi",
        "weight",
        "height",
        "years",
        "months",
        "days",
        "hours",
        "minutes",
        "seconds",
        "kg",
        "cm",
        "mmhg",
        "mmol",
        "ml",
        "bp",
        "sbp",
        "dbp",
        "glucose",
        "hba1c",
        "cholesterol",
        "ldl",
        "hdl",
        "triglycerides",
        "creatinine",
        "egfr",
        "albumin",
        "hemoglobin",
        "duration",
        "temperature",
        "concentration",
        "income",
        "time",
        "latency",
        "dosage",
        "dose",
    ];
    for &w in EXACT_WORDS {
        if contains_word_ci(lc, w) {
            return true;
        }
    }
    for phrase in [
        "body mass index",
        "blood pressure",
        "heart rate",
        "mg/dl",
        "mmol/l",
        "kg/m2",
        "kg/m\u{00b2}",
        "reaction time",
    ] {
        if contains_ci(lc, phrase) {
            return true;
        }
    }
    false
}

/// Detects `"N-point"` or `"N point"` scale specifications (e.g., `"7-point Likert scale"`)
/// for `N in 2..=11`, returning `(1, N)`.
fn find_n_point_likert_hi(lc: &str) -> Option<i32> {
    for pat in ["-point", " point"] {
        let mut search = 0usize;
        while let Some(rel) = lc[search..].find(pat) {
            let idx = search + rel;
            let before = lc[..idx].trim_end();
            let digits: String = before
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if let Ok(n) = digits.parse::<i32>()
                && (2..=11).contains(&n)
            {
                return Some(n);
            }
            search = idx + pat.len();
        }
    }
    None
}

fn has_item_averaged_context(lc: &str) -> bool {
    contains_ci(lc, "likert")
        || contains_ci(lc, "mean item")
        || contains_ci(lc, "item mean")
        || contains_ci(lc, "item-averaged")
        || contains_ci(lc, "per-item")
        || contains_ci(lc, "averaged across")
        || contains_ci(lc, "average of")
}

fn extract_k_item_count(lc: &str) -> u16 {
    for pat in ["-item", " item"] {
        if let Some(idx) = lc.find(pat) {
            let before = lc[..idx].trim_end();
            let digits: String = before
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            if let Ok(k) = digits.parse::<u16>()
                && (2..=500).contains(&k)
            {
                return k;
            }
        }
    }
    0
}

fn has_scale_cue_near(lc: &str, start: usize, end: usize) -> bool {
    let win_start = lc.floor_char_boundary(start.saturating_sub(40));
    let win_end = lc.ceil_char_boundary((end + 40).min(lc.len()));
    let win = &lc[win_start..win_end];
    contains_ci(win, "likert")
        || contains_word_ci(win, "mmse")
        || contains_word_ci(win, "moca")
        || contains_ci(win, "phq-9")
        || contains_word_ci(win, "phq9")
        || contains_ci(win, "gad-7")
        || contains_word_ci(win, "gad7")
        || contains_word_ci(win, "apgar")
        || contains_ci(win, "scale")
        || contains_ci(win, "score")
        || contains_ci(win, "range")
        || contains_ci(win, "points")
        || contains_ci(win, "point")
        || contains_ci(win, "rating")
}

fn parse_scale_bounds_from_text(lc: &str, detect_continuous: bool) -> (i32, i32, u8, u16) {
    let k_item = extract_k_item_count(lc);
    let item_avg_ctx = has_item_averaged_context(lc);
    let has_likert = contains_ci(lc, "likert");

    // 1. Known whole-number sum instruments (MMSE, MoCA, PHQ-9, GAD-7, APGAR):
    //    Emit `items_averaged = 1` unless explicit item-averaged phrasing is present!
    let known_int_bounds = if contains_word_ci(lc, "mmse") || contains_word_ci(lc, "moca") {
        Some((0, 30))
    } else if contains_ci(lc, "phq-9") || contains_word_ci(lc, "phq9") {
        Some((0, 27))
    } else if contains_ci(lc, "gad-7") || contains_word_ci(lc, "gad7") {
        Some((0, 21))
    } else if contains_word_ci(lc, "apgar") {
        Some((0, 10))
    } else {
        None
    };

    // 2. Explicit `lo-hi` / `lo–hi` / `lo to hi` numeric range near a scale/score cue
    //    (rejecting calendar-year ranges 1900..=2100).
    let near_range = find_explicit_int_ranges(lc)
        .into_iter()
        .find(|&(lo, hi, s, e)| {
            let _ = (lo, hi);
            has_scale_cue_near(lc, s, e)
        });

    if let Some((lo, hi, _, _)) = near_range {
        if has_likert {
            return (lo, hi, GRANULARITY_LIKERT_MEAN, k_item);
        }
        let items = if item_avg_ctx && k_item > 1 { k_item } else { 1 };
        return (lo, hi, GRANULARITY_INTEGER, items);
    }

    // 3. Known clinical sum instruments without an explicit parenthesized range.
    if let Some((lo, hi)) = known_int_bounds {
        let items = if item_avg_ctx && k_item > 1 { k_item } else { 1 };
        return (lo, hi, GRANULARITY_INTEGER, items);
    }

    // 4. Likert scale: detect `"N-point Likert"` -> `(1, N)`; NEVER hardcode `(1, 5)` for bare `"likert"`.
    if has_likert {
        if let Some(hi) = find_n_point_likert_hi(lc) {
            return (1, hi, GRANULARITY_LIKERT_MEAN, k_item);
        }
        return (
            ABSENT_SCALE_BOUND,
            ABSENT_SCALE_BOUND,
            GRANULARITY_LIKERT_MEAN,
            k_item,
        );
    }

    // 5. Continuous clinical/physical row stubs & units (only on row stubs / headers, never whole-table captions).
    if detect_continuous && is_continuous_clinical_or_unit(lc) {
        return (
            ABSENT_SCALE_BOUND,
            ABSENT_SCALE_BOUND,
            GRANULARITY_CONTINUOUS,
            0,
        );
    }

    (
        ABSENT_SCALE_BOUND,
        ABSENT_SCALE_BOUND,
        GRANULARITY_UNKNOWN,
        0,
    )
}

/// Finds all explicit integer ranges (`lo-hi`, `lo–hi`, `lo to hi`) in `lc`, rejecting
/// calendar-year ranges (`lo >= 1900 && hi <= 2100`).
fn find_explicit_int_ranges(lc: &str) -> Vec<(i32, i32, usize, usize)> {
    let mut out = Vec::new();
    let chars: Vec<(usize, char)> = lc.char_indices().collect();

    for (idx, &(_, ch)) in chars.iter().enumerate() {
        let sep_len_chars = if matches!(ch, '-' | '\u{2013}' | '\u{2014}' | '\u{2212}') {
            1
        } else if ch == 't'
            && idx > 0
            && chars[idx - 1].1 == ' '
            && idx + 2 < chars.len()
            && chars[idx + 1].1 == 'o'
            && chars[idx + 2].1 == ' '
        {
            2
        } else {
            continue;
        };

        // Scan left integer digits
        let mut l_end = idx;
        while l_end > 0 && chars[l_end - 1].1 == ' ' {
            l_end -= 1;
        }
        let mut l_start = l_end;
        while l_start > 0 && chars[l_start - 1].1.is_ascii_digit() {
            l_start -= 1;
        }
        if l_start == l_end {
            continue;
        }
        if l_start > 0
            && (chars[l_start - 1].1.is_ascii_alphabetic() || chars[l_start - 1].1 == '.')
        {
            continue;
        }

        // Scan right integer digits
        let mut r_start = idx + sep_len_chars;
        while r_start < chars.len() && chars[r_start].1 == ' ' {
            r_start += 1;
        }
        let mut r_end = r_start;
        while r_end < chars.len() && chars[r_end].1.is_ascii_digit() {
            r_end += 1;
        }
        if r_start == r_end {
            continue;
        }
        if r_end < chars.len() && (chars[r_end].1 == '.' || chars[r_end].1.is_ascii_alphabetic()) {
            continue;
        }

        let start_b = chars[l_start].0;
        let end_b = chars[r_end - 1].0 + chars[r_end - 1].1.len_utf8();
        let lo_str = &lc[start_b..chars[l_end - 1].0 + 1];
        let hi_str = &lc[chars[r_start].0..end_b];
        if let (Ok(lo), Ok(hi)) = (lo_str.parse::<i32>(), hi_str.parse::<i32>())
            && lo >= 0
            && hi > lo
            && hi <= 10_000
            && !(lo >= 1900 && hi <= 2100)
        {
            out.push((lo, hi, start_b, end_b));
        }
    }
    out
}

fn parse_caption_footnote_meta(caption: &str, footnote: &str) -> CaptionFootMeta {
    let cap_lc = caption.to_ascii_lowercase();
    let foot_lc = footnote.to_ascii_lowercase();
    let combined = format!("{cap_lc} {foot_lc}");

    let foot_cleaned = strip_abbreviations_clause(&foot_lc);
    let footnote_explicit_se_convention = has_explicit_se_reporting_convention(&foot_cleaned);
    let footnote_disp_kind = detect_dispersion_in_text(&foot_lc);
    let caption_disp_kind = detect_dispersion_in_text(&cap_lc);
    let estimator_flags = extract_estimator_flags(&combined);
    let (scale_lo, scale_hi, granularity, items_averaged) =
        parse_scale_bounds_from_text(&combined, false);

    let caption_n_offset_and_str = find_sample_n_subslice(caption).map(|(s, e)| (s as u32, e as u32));

    CaptionFootMeta {
        footnote_disp_kind,
        footnote_explicit_se_convention,
        caption_disp_kind,
        estimator_flags,
        scale_lo,
        scale_hi,
        granularity,
        items_averaged,
        caption_n_offset_and_str,
    }
}

/// Finds an inline `N = 30` / `n=42` / `(n = 18)` integer sample-size token inside `text`,
/// returning the byte `(start, end)` of the integer digits inside `text`.
fn find_sample_n_subslice(text: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        if (b == b'n' || b == b'N')
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && i + 1 < len
        {
            let mut j = i + 1;
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < len && bytes[j] == b'=' {
                j += 1;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                let d_start = j;
                while j < len && (bytes[j].is_ascii_digit() || bytes[j] == b',') {
                    j += 1;
                }
                // Trim trailing comma if any
                while j > d_start && bytes[j - 1] == b',' {
                    j -= 1;
                }
                if j > d_start && (j >= len || bytes[j] != b'.') {
                    let slice = &text[d_start..j];
                    let cleaned: String = slice.chars().filter(|c| c.is_ascii_digit()).collect();
                    if let Ok(v) = cleaned.parse::<u64>()
                        && (1..=10_000_000).contains(&v)
                    {
                        return Some((d_start, j));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// Classifies a single header text string into its semantic column role under strict Handmer rules.
#[must_use]
pub fn classify_column_header(raw_header: &str) -> ColumnSemantic {
    let trimmed = raw_header.trim();
    if trimmed.is_empty() {
        return ColumnSemantic::Unknown;
    }
    let lc = trimmed.to_ascii_lowercase();

    // 1. SEM measurement model columns (checked early for M4b)
    if contains_ci(&lc, "factor loading")
        || contains_ci(&lc, "std. loading")
        || contains_ci(&lc, "standardized loading")
        || contains_word_ci(&lc, "loading")
        || contains_word_ci(&lc, "loadings")
        || trimmed == "\u{03bb}"
        || contains_word_ci(&lc, "lambda")
    {
        return ColumnSemantic::SemFactorLoading;
    }
    if contains_ci(&lc, "composite reliability") || trimmed == "CR" || lc == "cr" {
        return ColumnSemantic::SemCr;
    }
    if contains_ci(&lc, "average variance extracted") || trimmed == "AVE" || lc == "ave" {
        return ColumnSemantic::SemAve;
    }

    // 2. P-value columns
    if matches!(
        lc.as_str(),
        "p" | "p-value" | "p value" | "p-val" | "pval" | "p*" | "sig" | "sig." | "p (2-tailed)"
    ) || contains_ci(&lc, "p-value")
        || contains_ci(&lc, "p value")
    {
        return ColumnSemantic::PValue;
    }

    // 3. STRICT HANDMER EXCLUSION: z-score, t-value, F-value, chi2, regression coef, change score!
    // Checked BEFORE "mean" so "Mean change" / "Mean difference" / "Δ Change" NEVER bind as Mean!
    let is_excluded_stat = contains_ci(&lc, "z-score")
        || contains_ci(&lc, "z score")
        || contains_ci(&lc, "z-value")
        || contains_ci(&lc, "z value")
        || contains_ci(&lc, "t-value")
        || contains_ci(&lc, "t value")
        || contains_ci(&lc, "t-stat")
        || contains_ci(&lc, "f-value")
        || contains_ci(&lc, "f value")
        || contains_ci(&lc, "f-stat")
        || contains_ci(&lc, "chi-square")
        || contains_ci(&lc, "chi2")
        || contains_ci(&lc, "\u{03c7}")
        || contains_ci(&lc, "regression")
        || contains_ci(&lc, "coefficient")
        || contains_word_ci(&lc, "coef")
        || contains_ci(&lc, "odds ratio")
        || contains_ci(&lc, "hazard ratio")
        || contains_ci(&lc, "risk ratio")
        || contains_ci(&lc, "relative risk")
        || contains_ci(&lc, "change")
        || contains_ci(&lc, "difference")
        || contains_word_ci(&lc, "diff")
        || contains_ci(&lc, "effect size")
        || contains_ci(&lc, "cohen")
        || contains_ci(&lc, "hedges")
        || contains_ci(&lc, "slope")
        || trimmed.contains('\u{03b2}') // β
        || trimmed.contains('\u{0394}') // Δ
        || trimmed.contains('\u{2206}') // ∆
        || matches!(
            lc.as_str(),
            "z" | "t" | "f" | "b" | "beta" | "or" | "aor" | "hr" | "ahr" | "rr" | "irr" | "md"
                | "smd" | "r" | "r2" | "r^2" | "r\u{00b2}" | "delta" | "estimate"
        )
        || lc.starts_with("beta ")
        || lc.starts_with("beta(")
        || lc.starts_with("b (se")
        || lc.starts_with("or (")
        || lc.starts_with("hr (")
        || lc.starts_with("rr (");
    if is_excluded_stat {
        return ColumnSemantic::ExcludedStat;
    }

    // 4. Compound Mean + Dispersion columns
    let has_mean_word = contains_word_ci(&lc, "mean")
        || contains_word_ci(&lc, "average")
        || contains_word_ci(&lc, "avg")
        || lc == "m"
        || lc.starts_with("m ")
        || lc.starts_with("m(")
        || lc.starts_with("m\u{00b1}")
        || lc.starts_with("m+/-");

    let disp_in_hdr = detect_dispersion_in_text(&lc);
    if has_mean_word && disp_in_hdr != DISP_KIND_UNKNOWN {
        return ColumnSemantic::MeanDispersion(disp_in_hdr);
    }

    // 5. Median / Median (IQR)
    if contains_word_ci(&lc, "median") || contains_word_ci(&lc, "mdn") {
        if contains_ci(&lc, "iqr") || contains_ci(&lc, "[") || contains_ci(&lc, "(") {
            return ColumnSemantic::MedianIqr;
        }
        return ColumnSemantic::Median;
    }

    // 6. Pure Dispersion-only columns (STRICT HANDMER EXCLUSION from Mean!)
    if matches!(
        lc.as_str(),
        "sd" | "s.d." | "std" | "std." | "std dev" | "std. dev." | "standard deviation"
    ) || contains_ci(&lc, "standard deviation")
        || contains_ci(&lc, "std. dev")
    {
        return ColumnSemantic::DispersionOnly(DISP_KIND_SD);
    }
    if matches!(
        lc.as_str(),
        "se" | "sem" | "s.e." | "s.e.m." | "std error" | "std. error" | "standard error"
    ) || contains_ci(&lc, "standard error")
        || contains_ci(&lc, "std. error")
    {
        return ColumnSemantic::DispersionOnly(DISP_KIND_SE);
    }
    if matches!(lc.as_str(), "iqr" | "interquartile range") {
        return ColumnSemantic::DispersionOnly(DISP_KIND_IQR);
    }
    if lc == "ci" || contains_ci(&lc, "95% ci") || contains_ci(&lc, "confidence interval") {
        return ColumnSemantic::DispersionOnly(DISP_KIND_CI);
    }
    if lc == "range" {
        return ColumnSemantic::DispersionOnly(DISP_KIND_RANGE);
    }

    // 7. Count (%) / Proportion columns
    if contains_ci(&lc, "n (%)")
        || contains_ci(&lc, "n(%)")
        || contains_ci(&lc, "n/n")
        || contains_ci(&lc, "no. (%)")
        || contains_ci(&lc, "count (%)")
        || contains_ci(&lc, "(%)")
        || lc == "%"
        || contains_word_ci(&lc, "percent")
        || contains_word_ci(&lc, "percentage")
    {
        return ColumnSemantic::CountPercent;
    }

    // 8. Pure Sample Size N columns (NOT arm headers like "Subgroup A (n = 30)")
    if matches!(
        lc.as_str(),
        "n" | "no." | "no" | "count" | "sample size" | "samples" | "subjects" | "patients"
            | "participants" | "total n" | "n (total)"
    ) || (lc.ends_with(" (n)") && find_sample_n_subslice(trimmed).is_none())
    {
        return ColumnSemantic::SampleSizeN;
    }

    // 9. Min / Max / Q1 / Q3
    if matches!(lc.as_str(), "min" | "min." | "minimum") {
        return ColumnSemantic::MinVal;
    }
    if matches!(lc.as_str(), "max" | "max." | "maximum") {
        return ColumnSemantic::MaxVal;
    }
    if matches!(lc.as_str(), "q1" | "25th" | "25th percentile") {
        return ColumnSemantic::Q1;
    }
    if matches!(lc.as_str(), "q3" | "75th" | "75th percentile") {
        return ColumnSemantic::Q3;
    }

    // 10. Explicit Mean column (including recognized scale names like "Mean (MMSE 0-30)")
    if has_mean_word || contains_word_ci(&lc, "mmse") || contains_word_ci(&lc, "moca") {
        return ColumnSemantic::Mean;
    }

    // 11. Row stub labels
    if matches!(
        lc.as_str(),
        "variable"
            | "variables"
            | "characteristic"
            | "characteristics"
            | "outcome"
            | "outcomes"
            | "group"
            | "groups"
            | "arm"
            | "arms"
            | "cohort"
            | "item"
            | "items"
            | "domain"
            | "parameter"
            | "measure"
            | "endpoint"
    ) {
        return ColumnSemantic::RowStub;
    }

    ColumnSemantic::Unknown
}

/// Strips trailing footnote superscript markers (`12.34^1`, Unicode `¹²³`, `*`, `†`, `‡`) from a
/// numeric token string while preserving scientific notation (`10^-5`).
/// Returns `(cleaned_prefix_slice, stripped_superscript)`.
fn strip_trailing_footnote_superscript(s: &str) -> (&str, bool) {
    let t = s.trim();
    if t.is_empty() {
        return (t, false);
    }

    // 1. Trailing Unicode superscript chars or footnote symbols (`*`, `†`, `‡`, `§`, `¶`)
    let mut end = t.len();
    let mut stripped = false;
    while end > 0 {
        let Some(ch) = t[..end].chars().next_back() else {
            break;
        };
        let is_sup_char = matches!(
            ch,
            '*' | '\u{2020}'
                | '\u{2021}'
                | '\u{00a7}'
                | '\u{00b6}'
                | '\u{00b9}'
                | '\u{00b2}'
                | '\u{00b3}'
                | '\u{2070}'
                | '\u{2074}'..='\u{2079}'
                | '\u{1d43}'..='\u{1d5b}'
        );
        if is_sup_char {
            let prefix = &t[..end - ch.len_utf8()];
            // Preserve scientific `10⁻⁵` or `×10⁵`
            if ends_with_scientific_base_ten(prefix) {
                break;
            }
            end -= ch.len_utf8();
            stripped = true;
        } else {
            break;
        }
    }

    // 2. Caret footnote notation `12.34^1` or `12.34^a` when NOT `10^...`
    let cur = t[..end].trim_end();
    if let Some(caret_pos) = cur.rfind('^') {
        let before = &cur[..caret_pos];
        let after = &cur[caret_pos + 1..];
        if !before.is_empty()
            && !ends_with_scientific_base_ten(before)
            && before.chars().next_back().is_some_and(|c| c.is_ascii_digit())
            && is_short_footnote_marker_text(after)
        {
            return (before.trim_end(), true);
        }
    }

    (cur, stripped)
}

#[derive(Copy, Clone, Debug)]
enum ParsedCellValue {
    /// `M ± D`, `M (D)`, `M [D]`
    MeanDisp {
        mean: ReportedNumber,
        disp: ReportedNumber,
        inferred_disp_kind: u8,
        had_sup: bool,
    },
    /// `n (%)` or `n/N (%)`
    CountPercent {
        count: ReportedNumber,
        denom: Option<ReportedNumber>,
        pct: ReportedNumber,
        had_sup: bool,
    },
    /// Single scalar number (mean, SD, N, p-value, loading, etc.)
    Scalar {
        num: ReportedNumber,
        had_sup: bool,
    },
    /// Non-significant marker (`NS` / `n.s.`)
    NonSignificant,
    None,
}

fn parse_cell_number_token(
    raw: &str,
    abs_byte_start: u32,
    cell_id: u32,
    span_id: u32,
    cell_had_sup: bool,
) -> Option<(ReportedNumber, bool)> {
    let lead_ws = raw.len() - raw.trim_start().len();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (cleaned, tok_sup) = strip_trailing_footnote_superscript(trimmed);
    let mut num = parse_reported_number(
        cleaned,
        abs_byte_start.saturating_add(lead_ws as u32),
        SourceChannel::TextBuf as u8,
    )?;
    num.cell_id = cell_id;
    num.span_id = span_id;
    let had_sup = cell_had_sup || tok_sup;
    if had_sup {
        num.num_flags |= NUM_FLAG_HAS_SUPERSCRIPT;
    }
    Some((num, had_sup))
}

fn parse_cell_value(
    cell_text: &str,
    cell_byte_start: u32,
    cell_id: u32,
    span_id: u32,
    cell_had_sup: bool,
) -> ParsedCellValue {
    let trimmed = cell_text.trim();
    if trimmed.is_empty() {
        return ParsedCellValue::None;
    }
    let lead = cell_text.len() - cell_text.trim_start().len();
    let base_off = cell_byte_start.saturating_add(lead as u32);
    let lc = trimmed.to_ascii_lowercase();
    if matches!(lc.as_str(), "ns" | "n.s." | "n.s") {
        return ParsedCellValue::NonSignificant;
    }

    // Strip optional leading `p = ` or `p=` for p-value cells.
    if let Some(rest) = trimmed
        .strip_prefix("p =")
        .or_else(|| trimmed.strip_prefix("P ="))
        .or_else(|| trimmed.strip_prefix("p="))
        .or_else(|| trimmed.strip_prefix("P="))
    {
        let off = base_off.saturating_add((trimmed.len() - rest.len()) as u32);
        if let Some((num, had_sup)) =
            parse_cell_number_token(rest, off, cell_id, span_id, cell_had_sup)
        {
            return ParsedCellValue::Scalar { num, had_sup };
        }
    }

    // 1. Compound `M ± D` / `M +/- D` / `M +- D`
    for sep in ["\u{00b1}", "+/-", "+-"] {
        if let Some(idx) = trimmed.find(sep) {
            let lhs = &trimmed[..idx];
            let rhs = &trimmed[idx + sep.len()..];
            let rhs_off = base_off.saturating_add((idx + sep.len()) as u32);
            if let (Some((mean, s1)), Some((disp, s2))) = (
                parse_cell_number_token(lhs, base_off, cell_id, span_id, cell_had_sup),
                parse_cell_number_token(rhs, rhs_off, cell_id, span_id, false),
            ) {
                return ParsedCellValue::MeanDisp {
                    mean,
                    disp,
                    inferred_disp_kind: DISP_KIND_UNKNOWN,
                    had_sup: s1 || s2,
                };
            }
        }
    }

    // 2. Parenthesized / bracketed compound: `n (%)`, `n/N (%)`, `M (SD)`, `M [IQR]`
    let bracket_pair = if let Some(o) = trimmed.find('(')
        && let Some(c) = trimmed[o + 1..].find(')')
    {
        Some((o, o + 1 + c, false))
    } else if let Some(o) = trimmed.find('[')
        && let Some(c) = trimmed[o + 1..].find(']')
    {
        Some((o, o + 1 + c, true))
    } else {
        None
    };

    if let Some((open_idx, close_idx, is_square)) = bracket_pair {
        let lhs = trimmed[..open_idx].trim();
        let inner = trimmed[open_idx + 1..close_idx].trim();
        let inner_off = base_off.saturating_add((open_idx + 1) as u32);

        if !lhs.is_empty() && !inner.is_empty() {
            // Check `n/N (%)` or `n (%)`
            if inner.ends_with('%') {
                if let Some(slash) = lhs.find('/') {
                    let n_str = &lhs[..slash];
                    let d_str = &lhs[slash + 1..];
                    let d_off = base_off.saturating_add((slash + 1) as u32);
                    if let (Some((cnt, s1)), Some((den, s2)), Some((mut pct, s3))) = (
                        parse_cell_number_token(n_str, base_off, cell_id, span_id, cell_had_sup),
                        parse_cell_number_token(d_str, d_off, cell_id, span_id, false),
                        parse_cell_number_token(inner, inner_off, cell_id, span_id, false),
                    ) {
                        pct.num_flags |= NUM_FLAG_IS_PERCENT;
                        return ParsedCellValue::CountPercent {
                            count: cnt,
                            denom: Some(den),
                            pct,
                            had_sup: s1 || s2 || s3,
                        };
                    }
                } else if let (Some((cnt, s1)), Some((mut pct, s2))) = (
                    parse_cell_number_token(lhs, base_off, cell_id, span_id, cell_had_sup),
                    parse_cell_number_token(inner, inner_off, cell_id, span_id, false),
                ) {
                    pct.num_flags |= NUM_FLAG_IS_PERCENT;
                    return ParsedCellValue::CountPercent {
                        count: cnt,
                        denom: None,
                        pct,
                        had_sup: s1 || s2,
                    };
                }
            }

            // Check `M (D)` or `M [IQR]` (single dispersion scalar inside brackets)
            if let (Some((mean, s1)), Some((disp, s2))) = (
                parse_cell_number_token(lhs, base_off, cell_id, span_id, cell_had_sup),
                parse_cell_number_token(inner, inner_off, cell_id, span_id, false),
            ) {
                return ParsedCellValue::MeanDisp {
                    mean,
                    disp,
                    inferred_disp_kind: if is_square {
                        DISP_KIND_IQR
                    } else {
                        DISP_KIND_UNKNOWN
                    },
                    had_sup: s1 || s2,
                };
            }
        }
    }

    // 3. Plain scalar number
    if let Some((num, had_sup)) =
        parse_cell_number_token(trimmed, base_off, cell_id, span_id, cell_had_sup)
    {
        return ParsedCellValue::Scalar { num, had_sup };
    }

    ParsedCellValue::None
}

fn push_number(numbers: &mut Vec<ReportedNumber>, mut num: ReportedNumber) -> u32 {
    let id = numbers.len() as u32;
    num.num_id = id;
    numbers.push(num);
    id
}

fn cell_text_from_str<'a>(text: &'a str, cell: &TableCellRec) -> &'a str {
    let s0 = cell.byte_start as usize;
    let s1 = cell.byte_end as usize;
    text.get(s0..s1).unwrap_or("").trim()
}

/// Expands `cells` (with `row_span`/`col_span`) into a dense 2D occupancy matrix `[row][col]`.
fn expand_dense_grid(
    row_count: usize,
    col_count: usize,
    cells: &[TableCellRec],
) -> Vec<Vec<Option<usize>>> {
    let rows = row_count.min(MAX_GRID_ROWS);
    let cols = col_count.min(MAX_GRID_COLS);
    let mut grid = vec![vec![None; cols]; rows];

    for (idx, cell) in cells.iter().enumerate() {
        let r0 = cell.row as usize;
        let c0 = cell.col as usize;
        let r_span = usize::from(cell.row_span.max(1));
        let c_span = usize::from(cell.col_span.max(1));
        let r_end = r0.saturating_add(r_span).min(rows);
        let c_end = c0.saturating_add(c_span).min(cols);
        for row_vec in grid.iter_mut().take(r_end).skip(r0) {
            for slot in row_vec.iter_mut().take(c_end).skip(c0) {
                if slot.is_none() {
                    *slot = Some(idx);
                }
            }
        }
    }
    grid
}

fn detect_header_row_count(
    grid: &[Vec<Option<usize>>],
    cells: &[TableCellRec],
    text: &str,
) -> usize {
    // 1. Honor explicit header markings from JATS `<thead>` or PDF mid-rule.
    let mut explicit = 0usize;
    for row in grid {
        let has_header = row.iter().flatten().any(|&idx| {
            matches!(
                cells[idx].role_enum,
                CELL_ROLE_COL_HEADER | CELL_ROLE_SUPER_HEADER
            )
        });
        if has_header {
            explicit += 1;
        } else {
            break;
        }
    }
    if explicit > 0 {
        return explicit.min(grid.len().saturating_sub(1).max(1));
    }

    // 2. Fallback heuristic: top contiguous rows without predominantly numeric data cells.
    let mut hdr = 0usize;
    for row in grid.iter().take(3) {
        let mut non_empty = 0usize;
        let mut numeric = 0usize;
        let mut seen = HashSet::new();
        for &idx in row.iter().flatten() {
            if !seen.insert(idx) {
                continue;
            }
            let t = cell_text_from_str(text, &cells[idx]);
            if t.is_empty() {
                continue;
            }
            non_empty += 1;
            if matches!(
                parse_cell_value(t, 0, 0, ABSENT_SPAN_ID, false),
                ParsedCellValue::MeanDisp { .. }
                    | ParsedCellValue::CountPercent { .. }
                    | ParsedCellValue::Scalar { .. }
            ) {
                numeric += 1;
            }
        }
        if non_empty > 0 && numeric * 2 < non_empty {
            hdr += 1;
        } else {
            break;
        }
    }
    hdr.max(1).min(grid.len())
}

#[derive(Copy, Clone, Debug)]
struct ColProfile {
    semantic: ColumnSemantic,
    header_n_cell_idx: Option<usize>,
    header_scale: (i32, i32, u8, u16),
    header_est_flags: u16,
    header_has_arm_label: bool,
}

/// Shared semantic table binder operating identically on BOTH JATS and PDF-reconstructed tables.
///
/// Expands merged `colspan`/`rowspan` cells into a dense 2D matrix, resolves most-specific header
/// `N` (never leaking a multi-arm super-header total `N` into a single arm), enforces Handmer's
/// strict slot exclusions (`SD`/`SE`/`z`/`t`/`F`/`β`/`Δ`/`p`), tags SEM columns, and emits typed
/// `TableBindingRec`s and cell-scoped `ReportedNumber`s into `numbers`.
#[allow(clippy::too_many_arguments)]
pub fn bind_table_grid(
    table: &mut TableRec,
    table_cells: &mut [TableCellRec],
    text: &str,
    caption_text: &str,
    footnote_text: &str,
    spans: &[SpanRec],
    numbers: &mut Vec<ReportedNumber>,
    binding_id_start: u32,
) -> Vec<TableBindingRec> {
    if table_cells.is_empty() {
        return Vec::new();
    }

    let max_r = table_cells
        .iter()
        .map(|c| c.row as usize + usize::from(c.row_span.max(1)))
        .max()
        .unwrap_or(0)
        .max(table.row_count as usize)
        .min(MAX_GRID_ROWS);
    let max_c = table_cells
        .iter()
        .map(|c| c.col as usize + usize::from(c.col_span.max(1)))
        .max()
        .unwrap_or(0)
        .max(table.col_count as usize)
        .min(MAX_GRID_COLS);
    if max_r == 0 || max_c == 0 {
        return Vec::new();
    }
    table.row_count = max_r as u32;
    table.col_count = max_c.min(usize::from(u16::MAX)) as u16;

    let grid = expand_dense_grid(max_r, max_c, table_cells);
    let header_rows = detect_header_row_count(&grid, table_cells, text);
    if header_rows >= grid.len() {
        return Vec::new();
    }

    let meta = parse_caption_footnote_meta(caption_text, footnote_text);

    // Classify leaf header semantics for each column (bottom-most non-empty header cell first).
    let mut leaf_semantics: Vec<ColumnSemantic> = vec![ColumnSemantic::Unknown; max_c];
    for c in 0..max_c {
        let mut chosen = ColumnSemantic::Unknown;
        for r in (0..header_rows).rev() {
            if let Some(cell_idx) = grid[r][c] {
                let h_txt = cell_text_from_str(text, &table_cells[cell_idx]);
                let sem = classify_column_header(h_txt);
                if sem != ColumnSemantic::Unknown {
                    chosen = sem;
                    break;
                }
            }
        }
        if c == 0 && chosen == ColumnSemantic::Unknown {
            chosen = ColumnSemantic::RowStub;
        }
        leaf_semantics[c] = chosen;
    }

    // Build per-column profiles with strict Handmer Most-Specific Header N resolution.
    let mut col_profiles: Vec<ColProfile> = Vec::with_capacity(max_c);
    for c in 0..max_c {
        let mut header_n_cell_idx: Option<usize> = None;
        let mut header_scale = (
            ABSENT_SCALE_BOUND,
            ABSENT_SCALE_BOUND,
            GRANULARITY_UNKNOWN,
            0u16,
        );
        let mut header_est_flags = 0u16;
        let mut header_has_arm_label = false;

        // Scan header rows BOTTOM-UP (most specific first!).
        for r in (0..header_rows).rev() {
            let Some(cell_idx) = grid[r][c] else {
                continue;
            };
            let cell = &table_cells[cell_idx];
            let h_txt = cell_text_from_str(text, cell);
            let h_lc = h_txt.to_ascii_lowercase();
            header_est_flags |= extract_estimator_flags(&h_lc);

            if header_scale.2 == GRANULARITY_UNKNOWN {
                let sc = parse_scale_bounds_from_text(&h_lc, true);
                if sc.2 != GRANULARITY_UNKNOWN {
                    header_scale = sc;
                }
            }

            if header_n_cell_idx.is_none() && find_sample_n_subslice(h_txt).is_some() {
                let is_multi_col_super = cell.col_span > 1;
                if !is_multi_col_super {
                    // Leaf / single-column arm header -> bind immediately!
                    header_n_cell_idx = Some(cell_idx);
                    header_has_arm_label = true;
                } else {
                    // Parent super-header spanning multiple columns:
                    // ONLY inherit its N if its spanned children are metric sub-columns of a SINGLE
                    // arm (e.g., `Control (n=40)` spanning `Mean` and `SD`), NEVER if it spans
                    // multiple distinct arms/subgroups (Handmer empirical rule!).
                    let span_c0 = cell.col as usize;
                    let span_c1 = (span_c0 + usize::from(cell.col_span)).min(max_c);
                    let mut arm_like_children = 0usize;
                    let mut distinct_child_n = false;
                    for cc in span_c0..span_c1 {
                        if let Some(child_idx) = grid[header_rows - 1][cc]
                            && child_idx != cell_idx
                            && find_sample_n_subslice(cell_text_from_str(
                                text,
                                &table_cells[child_idx],
                            ))
                            .is_some()
                        {
                            distinct_child_n = true;
                        }
                        if matches!(
                            leaf_semantics[cc],
                            ColumnSemantic::Mean
                                | ColumnSemantic::MeanDispersion(_)
                                | ColumnSemantic::Median
                                | ColumnSemantic::MedianIqr
                                | ColumnSemantic::Unknown
                        ) {
                            arm_like_children += 1;
                        }
                    }
                    if !distinct_child_n && arm_like_children <= 1 {
                        header_n_cell_idx = Some(cell_idx);
                        header_has_arm_label = true;
                    }
                }
            }
        }

        col_profiles.push(ColProfile {
            semantic: leaf_semantics[c],
            header_n_cell_idx,
            header_scale,
            header_est_flags,
            header_has_arm_label,
        });
    }

    // Cache header-N ReportedNumber IDs by header cell index so we don't duplicate them across rows.
    let mut header_n_num_cache: HashMap<usize, u32> = HashMap::new();
    for prof in &col_profiles {
        if let Some(h_idx) = prof.header_n_cell_idx
            && !header_n_num_cache.contains_key(&h_idx)
        {
            let h_cell = &table_cells[h_idx];
            let h_txt = cell_text_from_str(text, h_cell);
            if let Some((rel_s, rel_e)) = find_sample_n_subslice(h_txt) {
                let raw_cell = text
                    .get(h_cell.byte_start as usize..h_cell.byte_end as usize)
                    .unwrap_or("");
                let lead = raw_cell.len() - raw_cell.trim_start().len();
                let abs_s = h_cell
                    .byte_start
                    .saturating_add(lead as u32)
                    .saturating_add(rel_s as u32);
                let sp_id = find_span_id(spans, abs_s);
                if let Some(mut num) =
                    parse_reported_number(&h_txt[rel_s..rel_e], abs_s, SourceChannel::TextBuf as u8)
                {
                    num.cell_id = h_cell.cell_id;
                    num.span_id = sp_id;
                    let nid = push_number(numbers, num);
                    header_n_num_cache.insert(h_idx, nid);
                }
            }
        }
    }

    // Locate table-level special columns: row SampleSizeN, PValue, and paired DispersionOnly.
    let row_n_col = col_profiles
        .iter()
        .position(|p| p.semantic == ColumnSemantic::SampleSizeN);
    let p_col = col_profiles
        .iter()
        .position(|p| p.semantic == ColumnSemantic::PValue);
    let mean_col_count = col_profiles
        .iter()
        .filter(|p| {
            matches!(
                p.semantic,
                ColumnSemantic::Mean | ColumnSemantic::MeanDispersion(_)
            ) || p.header_has_arm_label
        })
        .count();
    let disp_only_cols: Vec<(usize, u8)> = col_profiles
        .iter()
        .enumerate()
        .filter_map(|(i, p)| match p.semantic {
            ColumnSemantic::DispersionOnly(dk) => Some((i, dk)),
            _ => None,
        })
        .collect();

    // Mark SEM cell roles across the table for M4b.
    let mut has_sem_cols = false;
    for (c, prof) in col_profiles.iter().enumerate() {
        let sem_role = match prof.semantic {
            ColumnSemantic::SemFactorLoading => Some(CELL_ROLE_SEM_LOADING),
            ColumnSemantic::SemCr => Some(CELL_ROLE_SEM_CR),
            ColumnSemantic::SemAve => Some(CELL_ROLE_SEM_AVE),
            _ => None,
        };
        if let Some(role) = sem_role {
            has_sem_cols = true;
            for row in grid.iter().skip(header_rows) {
                if let Some(idx) = row[c] {
                    table_cells[idx].role_enum = role;
                }
            }
        }
    }

    let mut bindings = Vec::new();
    let mut saw_low_conf_slot = false;

    // Process each data row.
    for (r_idx, row_cells) in grid.iter().enumerate().skip(header_rows) {
        let row_stub_text = row_cells[0]
            .map(|idx| cell_text_from_str(text, &table_cells[idx]))
            .unwrap_or("");
        let row_stub_lc = row_stub_text.to_ascii_lowercase();
        let row_stub_scale = parse_scale_bounds_from_text(&row_stub_lc, true);
        let row_stub_est = extract_estimator_flags(&row_stub_lc);

        // Parse every distinct cell in this row once so numbers have exact cell_ids.
        let mut parsed_by_col: Vec<Option<(usize, ParsedCellValue)>> = vec![None; max_c];
        for c in 0..max_c {
            let Some(cell_idx) = row_cells[c] else {
                continue;
            };
            // Avoid double-parsing a horizontal colspan cell inside the same row.
            if c > 0 && row_cells[c - 1] == Some(cell_idx) {
                continue;
            }
            let cell = &table_cells[cell_idx];
            let raw = text
                .get(cell.byte_start as usize..cell.byte_end as usize)
                .unwrap_or("");
            let sp_id = find_span_id(spans, cell.byte_start);
            let cell_had_sup = (cell.prov_flags & FLAG_SUPERSCRIPT_ATTACHED) != 0;
            let parsed = parse_cell_value(raw, cell.byte_start, cell.cell_id, sp_id, cell_had_sup);
            if matches!(
                parsed,
                ParsedCellValue::MeanDisp { had_sup: true, .. }
                    | ParsedCellValue::CountPercent { had_sup: true, .. }
                    | ParsedCellValue::Scalar { had_sup: true, .. }
            ) {
                table_cells[cell_idx].prov_flags |= FLAG_SUPERSCRIPT_ATTACHED;
            }
            parsed_by_col[c] = Some((cell_idx, parsed));
        }

        // Extract row-level N (from SampleSizeN column) and p-value (from PValue column).
        let row_n_num_id = row_n_col
            .and_then(|c| parsed_by_col[c])
            .and_then(|(_, pv)| match pv {
                ParsedCellValue::Scalar { num, .. } => Some(push_number(numbers, num)),
                _ => None,
            })
            .unwrap_or(ABSENT_NUM_ID);

        let row_p_num_id = p_col
            .and_then(|c| parsed_by_col[c])
            .and_then(|(_, pv)| match pv {
                ParsedCellValue::Scalar { num, .. } => Some(push_number(numbers, num)),
                ParsedCellValue::NonSignificant => {
                    let cell_idx = row_cells[p_col.unwrap_or(0)].unwrap_or(0);
                    let cell = &table_cells[cell_idx];
                    let sp_id = find_span_id(spans, cell.byte_start);
                    let ns_num = ReportedNumber::new(
                        0,
                        sp_id,
                        cell.cell_id,
                        cell.byte_start,
                        cell.byte_end,
                        0,
                        0,
                        ns_core::number::UNKNOWN_PRECISION_EXP,
                        0,
                        Comparator::Ns,
                        SourceChannel::TextBuf,
                        0,
                    );
                    Some(push_number(numbers, ns_num))
                }
                _ => None,
            })
            .unwrap_or(ABSENT_NUM_ID);

        // Pre-store DispersionOnly column numbers for pairing with separate Mean columns.
        let mut row_disp_nums: HashMap<usize, (u32, u8)> = HashMap::new();
        for &(dc, dk) in &disp_only_cols {
            if let Some((_, ParsedCellValue::Scalar { num, .. })) = parsed_by_col[dc] {
                let nid = push_number(numbers, num);
                row_disp_nums.insert(dc, (nid, dk));
            }
        }

        // Handle SEM measurement model rows cleanly (for M4b).
        if has_sem_cols {
            let mut loading_id = ABSENT_NUM_ID;
            let mut cr_id = ABSENT_NUM_ID;
            let mut ave_id = ABSENT_NUM_ID;
            for (c, prof) in col_profiles.iter().enumerate() {
                if let Some((_, ParsedCellValue::Scalar { num, .. })) = parsed_by_col[c] {
                    match prof.semantic {
                        ColumnSemantic::SemFactorLoading => {
                            loading_id = push_number(numbers, num);
                        }
                        ColumnSemantic::SemCr => {
                            cr_id = push_number(numbers, num);
                        }
                        ColumnSemantic::SemAve => {
                            ave_id = push_number(numbers, num);
                        }
                        _ => {}
                    }
                }
            }
            if loading_id != ABSENT_NUM_ID || cr_id != ABSENT_NUM_ID || ave_id != ABSENT_NUM_ID {
                let bid = binding_id_start + bindings.len() as u32;
                bindings.push(TableBindingRec {
                    binding_id: bid,
                    table_id: table.table_id,
                    row: r_idx as u32,
                    mean_num_id: loading_id,
                    disp_num_id: cr_id,
                    n_num_id: ave_id,
                    p_num_id: row_p_num_id,
                    caption_block_id: table.caption_block_id,
                    footnote_block_id: table.footnote_block_id,
                    scale_lo: 0,
                    scale_hi: 1,
                    items_averaged: 0,
                    estimator_flags: meta.estimator_flags | EST_FLAG_SEM_MEASUREMENT,
                    binding_conf_q16: CONF_Q16_HIGH,
                    disp_kind: DISP_KIND_UNKNOWN,
                    granularity: GRANULARITY_CONTINUOUS,
                });
            }
            continue;
        }

        // Emit typed bindings for each non-excluded statistical column in this row.
        for (c, prof) in col_profiles.iter().enumerate() {
            // STRICT HANDMER EXCLUSION: never bind excluded stats, pure dispersion, N, p, stub, min/max/Q!
            if matches!(
                prof.semantic,
                ColumnSemantic::ExcludedStat
                    | ColumnSemantic::DispersionOnly(_)
                    | ColumnSemantic::SampleSizeN
                    | ColumnSemantic::PValue
                    | ColumnSemantic::RowStub
                    | ColumnSemantic::MinVal
                    | ColumnSemantic::MaxVal
                    | ColumnSemantic::Q1
                    | ColumnSemantic::Q3
                    | ColumnSemantic::SemFactorLoading
                    | ColumnSemantic::SemCr
                    | ColumnSemantic::SemAve
            ) {
                // Still record excluded column numbers in `slab.numbers` with exact `cell_id` (no binding!).
                if matches!(
                    prof.semantic,
                    ColumnSemantic::ExcludedStat
                        | ColumnSemantic::MinVal
                        | ColumnSemantic::MaxVal
                        | ColumnSemantic::Q1
                        | ColumnSemantic::Q3
                ) && let Some((_, ParsedCellValue::Scalar { num, .. })) = parsed_by_col[c]
                {
                    let _ = push_number(numbers, num);
                }
                continue;
            }

            let Some((cell_idx, parsed)) = parsed_by_col[c] else {
                continue;
            };

            // Determine N for this column: most-specific header N -> row N column -> absent.
            let col_n_id = prof
                .header_n_cell_idx
                .and_then(|h_idx| header_n_num_cache.get(&h_idx).copied())
                .unwrap_or(row_n_num_id);

            // Resolve scale & granularity priority: column header > row stub > caption/footnote.
            let (scale_lo, scale_hi, granularity, items_averaged) =
                if prof.header_scale.2 != GRANULARITY_UNKNOWN {
                    prof.header_scale
                } else if row_stub_scale.2 != GRANULARITY_UNKNOWN {
                    row_stub_scale
                } else {
                    (
                        meta.scale_lo,
                        meta.scale_hi,
                        meta.granularity,
                        meta.items_averaged,
                    )
                };

            let mut est_flags = meta.estimator_flags | prof.header_est_flags | row_stub_est;
            if (table_cells[cell_idx].prov_flags & FLAG_SUPERSCRIPT_ATTACHED) != 0 {
                est_flags |= EST_FLAG_SUPERSCRIPT_ATTACHED;
            }

            match parsed {
                ParsedCellValue::MeanDisp {
                    mean,
                    disp,
                    inferred_disp_kind,
                    had_sup,
                } => {
                    if had_sup {
                        est_flags |= EST_FLAG_SUPERSCRIPT_ATTACHED;
                    }
                    let mean_id = push_number(numbers, mean);
                    let disp_id = push_number(numbers, disp);

                    let hdr_disp = match prof.semantic {
                        ColumnSemantic::MeanDispersion(dk) => dk,
                        ColumnSemantic::MedianIqr => DISP_KIND_IQR,
                        _ => DISP_KIND_UNKNOWN,
                    };
                    // Footnote SE clarification (`"Data are mean (SE)"` / `"Values are presented as mean (SE)."`)
                    // takes precedence over generic SD/unknown headers, whereas bare glossary entries
                    // (`"Abbreviations: SD, standard deviation; SE, standard error"`) never override `"Mean ± SD"`.
                    let disp_kind = if hdr_disp == DISP_KIND_SE
                        || meta.footnote_explicit_se_convention
                    {
                        DISP_KIND_SE
                    } else if hdr_disp != DISP_KIND_UNKNOWN {
                        hdr_disp
                    } else if meta.footnote_disp_kind != DISP_KIND_UNKNOWN {
                        meta.footnote_disp_kind
                    } else if meta.caption_disp_kind != DISP_KIND_UNKNOWN {
                        meta.caption_disp_kind
                    } else {
                        inferred_disp_kind
                    };

                    let mut conf = if matches!(
                        prof.semantic,
                        ColumnSemantic::MeanDispersion(_)
                            | ColumnSemantic::Mean
                            | ColumnSemantic::MedianIqr
                    ) || prof.header_has_arm_label
                        || disp_kind != DISP_KIND_UNKNOWN
                    {
                        CONF_Q16_HIGH
                    } else {
                        saw_low_conf_slot = true;
                        table_cells[cell_idx].prov_flags |= FLAG_LOW_SLOT_CONFIDENCE;
                        est_flags |= EST_FLAG_LOW_SLOT_CONFIDENCE;
                        CONF_Q16_AMBIGUOUS
                    };
                    if disp_kind == DISP_KIND_UNKNOWN && conf > CONF_Q16_MEDIUM {
                        conf = CONF_Q16_MEDIUM;
                    }

                    let bid = binding_id_start + bindings.len() as u32;
                    bindings.push(TableBindingRec {
                        binding_id: bid,
                        table_id: table.table_id,
                        row: r_idx as u32,
                        mean_num_id: mean_id,
                        disp_num_id: disp_id,
                        n_num_id: col_n_id,
                        p_num_id: row_p_num_id,
                        caption_block_id: table.caption_block_id,
                        footnote_block_id: table.footnote_block_id,
                        scale_lo,
                        scale_hi,
                        items_averaged,
                        estimator_flags: est_flags,
                        binding_conf_q16: conf,
                        disp_kind,
                        granularity,
                    });
                }
                ParsedCellValue::CountPercent {
                    count,
                    denom,
                    pct,
                    had_sup,
                } => {
                    if had_sup {
                        est_flags |= EST_FLAG_SUPERSCRIPT_ATTACHED;
                    }
                    let cnt_id = push_number(numbers, count);
                    let den_id = denom.map(|d| push_number(numbers, d));
                    let pct_id = push_number(numbers, pct);

                    // If this row already has a Mean/MeanDispersion column, we still stored all
                    // count/percent ReportedNumbers with exact cell_ids; only emit a proportion
                    // TableBindingRec when the table/row has no primary Mean columns or when this
                    // is an explicit arm column carrying n (%).
                    if mean_col_count == 0 {
                        let bid = binding_id_start + bindings.len() as u32;
                        bindings.push(TableBindingRec {
                            binding_id: bid,
                            table_id: table.table_id,
                            row: r_idx as u32,
                            mean_num_id: pct_id,
                            disp_num_id: cnt_id,
                            n_num_id: den_id.unwrap_or(col_n_id),
                            p_num_id: row_p_num_id,
                            caption_block_id: table.caption_block_id,
                            footnote_block_id: table.footnote_block_id,
                            scale_lo: 0,
                            scale_hi: 100,
                            items_averaged: 1,
                            estimator_flags: est_flags | EST_FLAG_PROPORTION_N_PCT,
                            binding_conf_q16: CONF_Q16_HIGH,
                            disp_kind: DISP_KIND_UNKNOWN,
                            granularity: GRANULARITY_BINARY,
                        });
                    }
                }
                ParsedCellValue::Scalar { num, had_sup } => {
                    if had_sup {
                        est_flags |= EST_FLAG_SUPERSCRIPT_ATTACHED;
                    }
                    if prof.semantic == ColumnSemantic::CountPercent {
                        let _ = push_number(numbers, num);
                        continue;
                    }
                    let mean_id = push_number(numbers, num);

                    // Pair with adjacent DispersionOnly column (c + 1), or unique table SD/SE col
                    // when there is only one Mean column in the table.
                    let paired_disp = if let Some(&(d_id, dk)) = row_disp_nums.get(&(c + 1)) {
                        Some((d_id, dk))
                    } else if mean_col_count == 1 && disp_only_cols.len() == 1 {
                        row_disp_nums.get(&disp_only_cols[0].0).copied()
                    } else {
                        None
                    };
                    let (disp_num_id, mut disp_kind) =
                        paired_disp.unwrap_or((ABSENT_NUM_ID, DISP_KIND_UNKNOWN));
                    if disp_num_id != ABSENT_NUM_ID && meta.footnote_explicit_se_convention {
                        disp_kind = DISP_KIND_SE;
                    }

                    let is_explicit_mean = matches!(
                        prof.semantic,
                        ColumnSemantic::Mean | ColumnSemantic::MeanDispersion(_)
                    );
                    let conf = if is_explicit_mean {
                        CONF_Q16_HIGH
                    } else if prof.header_has_arm_label && meta.caption_disp_kind != DISP_KIND_UNKNOWN
                    {
                        CONF_Q16_MEDIUM
                    } else {
                        // Ambiguous column header (e.g., "Metric", "Value", "Score") with scalar value!
                        saw_low_conf_slot = true;
                        table_cells[cell_idx].prov_flags |= FLAG_LOW_SLOT_CONFIDENCE;
                        est_flags |= EST_FLAG_LOW_SLOT_CONFIDENCE;
                        CONF_Q16_AMBIGUOUS
                    };

                    let bid = binding_id_start + bindings.len() as u32;
                    bindings.push(TableBindingRec {
                        binding_id: bid,
                        table_id: table.table_id,
                        row: r_idx as u32,
                        mean_num_id: mean_id,
                        disp_num_id,
                        n_num_id: col_n_id,
                        p_num_id: row_p_num_id,
                        caption_block_id: table.caption_block_id,
                        footnote_block_id: table.footnote_block_id,
                        scale_lo,
                        scale_hi,
                        items_averaged,
                        estimator_flags: est_flags,
                        binding_conf_q16: conf,
                        disp_kind,
                        granularity,
                    });
                }
                ParsedCellValue::NonSignificant | ParsedCellValue::None => {}
            }
        }
    }

    if saw_low_conf_slot && table.slot_conf_q16 >= CONF_Q16_LOW_THRESHOLD {
        table.slot_conf_q16 = CONF_Q16_AMBIGUOUS;
    }

    // Caption-level N fallback ONLY when there is a single arm in the table and a binding has absent N.
    if mean_col_count <= 1
        && let Some((cap_s, cap_e)) = meta.caption_n_offset_and_str
        && let Some(cap_slice) = caption_text.get(cap_s as usize..cap_e as usize)
        && bindings.iter().any(|b| b.n_num_id == ABSENT_NUM_ID)
        && let Some(cap_num) = parse_reported_number(cap_slice, 0, SourceChannel::TextBuf as u8)
    {
        let nid = push_number(numbers, cap_num);
        for b in &mut bindings {
            if b.n_num_id == ABSENT_NUM_ID {
                b.n_num_id = nid;
            }
        }
    }

    bindings
}

/// Binds all tables currently present in `input.tables` / `input.cells` into `input.bindings`
/// and `input.numbers` (shared by both JATS ingestion and PDF table reconstruction).
pub fn bind_tables_into_input(input: &mut BaseSlabInput) {
    let text = String::from_utf8_lossy(&input.text_buf).into_owned();
    let mut new_bindings = Vec::new();

    for t_idx in 0..input.tables.len() {
        let mut table = input.tables[t_idx];
        let c_start = table.cell_start as usize;
        let c_end = (table.cell_end as usize).min(input.cells.len());
        if c_start >= c_end {
            continue;
        }
        let cap_text = input
            .blocks
            .get(table.caption_block_id as usize)
            .and_then(|b| text.get(b.byte_start as usize..b.byte_end as usize))
            .unwrap_or("");
        let foot_text = input
            .blocks
            .get(table.footnote_block_id as usize)
            .and_then(|b| text.get(b.byte_start as usize..b.byte_end as usize))
            .unwrap_or("");

        let b_start = new_bindings.len() as u32;
        let bound = bind_table_grid(
            &mut table,
            &mut input.cells[c_start..c_end],
            &text,
            cap_text,
            foot_text,
            &input.spans,
            &mut input.numbers,
            b_start,
        );
        input.tables[t_idx] = table;
        new_bindings.extend(bound);
    }

    input.bindings = new_bindings;
}

/// Applies a [`PdfTableReconstruction`] onto an immutable `BaseSlab`, binds all reconstructed
/// tables via [`bind_table_grid`], and returns a newly encoded, validated `BaseSlab`.
pub fn bind_tables_into_slab(
    slab: &BaseSlab,
    recon: &PdfTableReconstruction,
) -> Result<BaseSlab, SlabError> {
    let mut input = base_slab_to_input(slab);
    apply_pdf_reconstruction(&mut input, recon);
    bind_tables_into_input(&mut input);
    let encoded = encode_base_slab(&input)?;
    decode_base_slab(&encoded)
}

fn apply_pdf_reconstruction(input: &mut BaseSlabInput, recon: &PdfTableReconstruction) {
    input.text_buf.extend_from_slice(&recon.appended_text);
    for &(bid, kind) in &recon.block_kind_updates {
        if let Some(blk) = input.blocks.get_mut(bid as usize) {
            blk.block_kind = kind;
        }
    }
    input.blocks.extend_from_slice(&recon.new_blocks);
    for &(sid, flag_or, script_role) in &recon.span_updates {
        if let Some(sp) = input.spans.get_mut(sid as usize) {
            sp.prov_flags |= flag_or;
            if script_role != 0 {
                sp.script_role = script_role;
            }
        }
    }
    input.tables = recon.tables.clone();
    input.cells = recon.cells.clone();
}

/// Converts a decoded `BaseSlab` into a mutable owned `BaseSlabInput`.
#[must_use]
pub fn base_slab_to_input(slab: &BaseSlab) -> BaseSlabInput {
    BaseSlabInput {
        doc_id: slab.doc_id().0,
        content_blake3: slab.content_blake3(),
        text_buf: slab.text_buf().to_vec(),
        raw_stream_buf: slab.raw_stream_buf().to_vec(),
        pages: slab.pages().to_vec(),
        blocks: slab.blocks().to_vec(),
        spans: slab.spans().to_vec(),
        tables: slab.tables().to_vec(),
        cells: slab.cells().to_vec(),
        bindings: slab.bindings().to_vec(),
        numbers: slab.numbers().to_vec(),
        nhst_claims: slab.nhst_claims().to_vec(),
        refs: slab.refs().to_vec(),
        figures: slab.figures().to_vec(),
        pdf_meta: slab.pdf_meta().copied().unwrap_or_default(),
        vector_prims: slab.vector_prims().to_vec(),
        methods_meta: slab.methods_meta().copied().unwrap_or_default(),
    }
}

/// Produces a byte-offset-preserving UTF-8 copy of `text_buf` where all reference, sub-article,
/// response, and quarantined spans are overwritten with ASCII spaces (`0x20`).
pub(crate) fn build_body_only_masked_text(
    text_buf: &[u8],
    blocks: &[BlockRec],
    spans: &[SpanRec],
) -> String {
    let mut masked = text_buf.to_vec();
    let reject_flags = PHANTOM_QUARANTINE_MASK | FLAG_LOW_VISIBILITY_QUARANTINE | FLAG_IN_REFERENCES;

    for sp in spans {
        let blk_excluded = blocks.get(sp.block_id as usize).is_some_and(|b| {
            matches!(
                b.block_kind,
                BLOCK_KIND_REFERENCES | BLOCK_KIND_SUB_ARTICLE | BLOCK_KIND_RESPONSE
            )
        });
        if (sp.prov_flags & reject_flags) != 0 || blk_excluded {
            let s0 = (sp.byte_start as usize).min(masked.len());
            let s1 = (sp.byte_end as usize).min(masked.len());
            for b in &mut masked[s0..s1] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
        }
    }

    String::from_utf8(masked).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Masks table cell byte ranges out of `body_text` with ASCII spaces (preserving exact byte offsets)
/// so prose `tokenize_numbers_in_spans` does not double-tokenize numbers owned by `TableCellRec`s.
pub(crate) fn mask_table_cells_for_prose(body_text: &str, cells: &[TableCellRec]) -> String {
    if cells.is_empty() {
        return body_text.to_owned();
    }
    let mut masked = body_text.as_bytes().to_vec();
    for cell in cells {
        let s0 = (cell.byte_start as usize).min(masked.len());
        let s1 = (cell.byte_end as usize).min(masked.len());
        for b in &mut masked[s0..s1] {
            if *b != b'\n' {
                *b = b' ';
            }
        }
    }
    String::from_utf8(masked).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Convenience in-place enrichment pipeline running M1b (`reconstruct_pdf_tables` + `bind_table_grid`)
/// and M1c (`ref_splitter`, `quoted_spans`, `methods_meta`, `num_tokenizer`, `nhst_ast`) on a
/// `BaseSlabInput` so it is 100% ready for `ns-audit`.
pub fn enrich_slab_input_with_ast_and_tables(input: &mut BaseSlabInput) {
    // 1. Closed-span bibliography splitting BEFORE PDF table reconstruction so appended merged
    //    table cell text is never swept into a trailing `References` section (P2-4).
    if input.refs.is_empty() {
        let pre_text = String::from_utf8_lossy(&input.text_buf).into_owned();
        let ref_res = split_references_with_spans(&pre_text, &mut input.spans);
        input.refs = ref_res.entries;
    }

    // 2. Reconstruct PDF tables if none were already extracted (e.g. raw M1a PDF slab).
    if input.tables.is_empty() && !input.spans.is_empty() {
        let recon = reconstruct_pdf_tables_from_parts(
            &input.pages,
            &input.blocks,
            &input.spans,
            &input.vector_prims,
            &input.text_buf,
        );
        apply_pdf_reconstruction(input, &recon);
    }

    let full_text = String::from_utf8_lossy(&input.text_buf).into_owned();

    // 3. Structural quoted-example tagging (`FLAG_QUOTED_EXAMPLE`).
    let _ = tag_quoted_spans(&full_text, &mut input.spans);

    // 4. Build offset-preserving body-only text excluding references, sub-articles, responses, and quarantine.
    let body_text = build_body_only_masked_text(&input.text_buf, &input.blocks, &input.spans);

    // 5. Methods software & non-lattice estimator extraction.
    input.methods_meta = extract_methods_meta(&body_text);

    // 6. Prose `ReportedNumber` tokenization (masking table cells to avoid duplicate cell numbers).
    let prose_text = mask_table_cells_for_prose(&body_text, &input.cells);
    input.numbers =
        tokenize_numbers_in_spans(&prose_text, &input.spans, SourceChannel::TextBuf as u8);
    for num in &mut input.numbers {
        num.cell_id = PROSE_CELL_ID;
    }

    // 7. Semantic table binding (appends cell-scoped ReportedNumbers & emits TableBindingRecs).
    bind_tables_into_input(input);

    // 8. 21-idiom inline NHST AST extraction over body-only text (appends NHST numbers).
    input.nhst_claims = parse_nhst_claims_into(
        &body_text,
        &input.spans,
        SourceChannel::TextBuf as u8,
        &mut input.numbers,
    );

    // 9. Enforce dense `num_id == index` invariant across all numbers.
    for (idx, num) in input.numbers.iter_mut().enumerate() {
        num.num_id = idx as u32;
    }
}

/// Convenience pipeline taking a raw M1a `BaseSlab`, running M1b (`reconstruct_pdf_tables` +
/// `bind_table_grid`) and M1c (`num_tokenizer`, `nhst_ast`, `ref_splitter`, `methods_meta`,
/// `quoted_spans`), and returning a fully populated, validated `BaseSlab` ready for `ns-audit`.
pub fn enrich_slab_with_ast_and_tables(slab: &BaseSlab) -> Result<BaseSlab, SlabError> {
    let mut input = base_slab_to_input(slab);
    enrich_slab_input_with_ast_and_tables(&mut input);
    let encoded = encode_base_slab(&input)?;
    decode_base_slab(&encoded)
}
