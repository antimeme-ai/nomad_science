//! Lexical forensics (`ns-audit::text`, Wave 2 Milestone M2a).
//!
//! Operates strictly over `DocView::safe_body_spans()`, combining NFKD + UTS #39 skeleton
//! normalization, interior-word homoglyph auditing (excluding scientific Greek and CMap-broken
//! pages), unified `daachorse` PPS/LLM/ICLAC scanning over block-joined paragraphs, and
//! deterministic `AdvisoryReview` SciSlop structural metrics.

pub mod homoglyph;
pub mod lexicon;
pub mod normalize;
pub mod scislop;
pub mod wordlist;

pub use ns_core::flags::{
    BLOCK_KIND_ABSTRACT, BLOCK_KIND_BODY, BLOCK_KIND_CAPTION, BLOCK_KIND_FOOTNOTE,
    BLOCK_KIND_HEADER_FOOTER, BLOCK_KIND_HEADING, BLOCK_KIND_REFERENCES, BLOCK_KIND_RESPONSE,
    BLOCK_KIND_SUB_ARTICLE, BLOCK_KIND_TITLE,
};
use ns_core::flags::{FLAG_PUA_OR_CMAP_ERROR, FLAG_QUOTED_EXAMPLE};
use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::slab::{BlockRec, DocView};
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};

use crate::text::homoglyph::{HomoglyphReport, scan_homoglyphs_on_spans};
use crate::text::lexicon::{
    IclacReport, LexiconBundle, LlmLeakReport, PpsReport, count_words_in_normalized,
    detect_nlp_methodology_paper, scan_llm_leaks,
};
use crate::text::normalize::{NormalizedText, normalize_for_matching};
use crate::text::scislop::{SciSlopMetrics, compute_scislop_metrics};
use crate::text::wordlist::default_english_wordlist;

/// Locked numeric `DetectorId`s for `ns-audit::text` (200..=208).
pub const DETECTOR_TEXT_EMPTY: DetectorId = DetectorId(200);
pub const DETECTOR_TEXT_HOMOGLYPH: DetectorId = DetectorId(201);
pub const DETECTOR_TEXT_TORTURED_PHRASE: DetectorId = DetectorId(202);
pub const DETECTOR_TEXT_LLM_LEAK: DetectorId = DetectorId(203);
pub const DETECTOR_TEXT_ICLAC_CELL_LINE: DetectorId = DetectorId(204);
pub const DETECTOR_TEXT_SCISLOP_ORPHAN: DetectorId = DetectorId(205);
pub const DETECTOR_TEXT_SCISLOP_REDUNDANCY: DetectorId = DetectorId(206);
pub const DETECTOR_TEXT_SCISLOP_CITATION_ISOLATION: DetectorId = DetectorId(207);
pub const DETECTOR_TEXT_BIDI_OBFUSCATION: DetectorId = DetectorId(208);

/// Configuration parameters for `audit_text_document`.
#[derive(Clone, Debug)]
pub struct TextAuditConfig {
    pub run_id: RunId,
    pub min_homoglyph_distinct_words: usize,
    pub min_pps_unique_phrases: usize,
    pub min_pps_density_per_1k: f64,
    pub iclac_context_window_tokens: usize,
    pub orphan_ratio_threshold: f64,
    pub ngram_redundancy_threshold: f64,
    pub min_8grams_for_redundancy: usize,
    pub citation_isolation_threshold: f64,
}

impl Default for TextAuditConfig {
    fn default() -> Self {
        Self {
            run_id: RunId(0),
            min_homoglyph_distinct_words: 3,
            min_pps_unique_phrases: 3,
            min_pps_density_per_1k: 0.6,
            iclac_context_window_tokens: 12,
            orphan_ratio_threshold: 0.50,
            ngram_redundancy_threshold: 0.15,
            min_8grams_for_redundancy: 8,
            citation_isolation_threshold: 0.30,
        }
    }
}

/// Complete deterministic lexical audit report for one document.
#[derive(Clone, Debug)]
pub struct TextAuditReport {
    pub doc_id: DocId,
    pub word_count: usize,
    pub is_nlp_methodology_paper: bool,
    pub bidi_override_count: u32,
    pub homoglyph: HomoglyphReport,
    pub pps: Option<PpsReport>,
    pub llm_leaks: LlmLeakReport,
    pub iclac: Option<IclacReport>,
    pub scislop: SciSlopMetrics,
    pub findings: Vec<FindingRecord>,
}

/// Internal projection of a non-quarantined, non-reference, non-`<sub-article>`/`<response>` span.
#[derive(Copy, Clone, Debug)]
pub(crate) struct SafeSpan<'a> {
    pub span_id: u32,
    pub block_id: u32,
    pub page_idx: u32,
    pub block_kind: u8,
    pub byte_start: u32,
    pub bbox: [f32; 4],
    pub prov_flags: u32,
    pub script_role: u8,
    pub is_quoted_example: bool,
    pub is_cmap_broken: bool,
    pub text: &'a str,
}

#[derive(Clone, Debug)]
pub(crate) struct SpanSegment {
    pub joined_start: usize,
    pub joined_end: usize,
    pub span_id: u32,
    pub page_idx: u32,
    pub bbox: [f32; 4],
    pub orig_byte_start: u32,
}

/// Contiguous same-block, same-quotedness spans joined into a single paragraph buffer with
/// precomputed `NormalizedText` (single-pass normalization) and exact span back-mapping.
#[derive(Clone, Debug)]
pub(crate) struct JoinedBlock {
    pub block_id: u32,
    pub block_kind: u8,
    pub is_quoted_example: bool,
    pub raw_text: String,
    pub normalized: NormalizedText,
    pub segments: Vec<SpanSegment>,
}

impl JoinedBlock {
    /// Maps a byte range `[joined_start, joined_end)` inside `self.raw_text` back to the
    /// originating `(span_id, page_idx, bbox, byte_start, byte_end)` in `text_buf`.
    #[must_use]
    pub fn map_joined_range_to_span(
        &self,
        joined_start: usize,
        joined_end: usize,
    ) -> (u32, u32, [f32; 4], u32, u32) {
        let Some(first_seg) = self.find_segment(joined_start) else {
            return (0, 0, [0.0; 4], 0, 0);
        };
        let end_probe = joined_end.saturating_sub(1).max(joined_start);
        let last_seg = self.find_segment(end_probe).unwrap_or(first_seg);

        let start_delta = joined_start.saturating_sub(first_seg.joined_start);
        let orig_start = first_seg
            .orig_byte_start
            .saturating_add(u32::try_from(start_delta).unwrap_or(u32::MAX));

        let clamped_end = joined_end.min(last_seg.joined_end);
        let end_delta = clamped_end.saturating_sub(last_seg.joined_start);
        let candidate_end = last_seg
            .orig_byte_start
            .saturating_add(u32::try_from(end_delta).unwrap_or(u32::MAX));

        let orig_end = if candidate_end >= orig_start {
            candidate_end
        } else {
            // Fallback if underlying spans were non-monotonic in text_buf: clamp to first segment end.
            let seg0_len = first_seg.joined_end.saturating_sub(first_seg.joined_start);
            first_seg
                .orig_byte_start
                .saturating_add(u32::try_from(seg0_len).unwrap_or(u32::MAX))
        };

        (
            first_seg.span_id,
            first_seg.page_idx,
            first_seg.bbox,
            orig_start,
            orig_end,
        )
    }

    fn find_segment(&self, joined_pos: usize) -> Option<&SpanSegment> {
        if self.segments.is_empty() {
            return None;
        }
        let idx = self
            .segments
            .partition_point(|seg| seg.joined_start <= joined_pos)
            .saturating_sub(1);
        self.segments.get(idx)
    }
}

pub(crate) fn collect_safe_body_spans<'a>(view: &'a DocView<'a>) -> Vec<SafeSpan<'a>> {
    let base = view.base();
    let spans = base.spans();
    let blocks = base.blocks();
    let text_buf = base.text_buf();
    let safe_ids = view.safe_body_spans();

    let mut out = Vec::with_capacity(safe_ids.len());
    for span_id in safe_ids {
        let Some(sp) = spans.get(span_id as usize) else {
            continue;
        };
        if is_excluded_block_hierarchy(blocks, sp.block_id) {
            continue;
        }
        let s = sp.byte_start as usize;
        let e = sp.byte_end as usize;
        let Some(raw_bytes) = text_buf.get(s..e) else {
            continue;
        };
        let Ok(text) = core::str::from_utf8(raw_bytes) else {
            continue;
        };
        let block_kind = blocks
            .get(sp.block_id as usize)
            .map_or(BLOCK_KIND_BODY, |b| b.block_kind);

        out.push(SafeSpan {
            span_id: sp.span_id,
            block_id: sp.block_id,
            page_idx: sp.page_idx,
            block_kind,
            byte_start: sp.byte_start,
            bbox: sp.bbox,
            prov_flags: sp.prov_flags,
            script_role: sp.script_role,
            is_quoted_example: (sp.prov_flags & FLAG_QUOTED_EXAMPLE) != 0,
            is_cmap_broken: (sp.prov_flags & FLAG_PUA_OR_CMAP_ERROR) != 0,
            text,
        });
    }
    out
}

fn build_joined_blocks(safe_spans: &[SafeSpan<'_>]) -> Vec<JoinedBlock> {
    let mut blocks: Vec<JoinedBlock> = Vec::new();
    let mut i = 0usize;

    while i < safe_spans.len() {
        let first = safe_spans[i];
        let mut raw_text = String::with_capacity(first.text.len());
        let mut segments = Vec::new();

        let mut prev_span_id = first.span_id;
        let mut j = i;
        while j < safe_spans.len() {
            let cur = safe_spans[j];
            if j > i
                && (cur.block_id != first.block_id
                    || cur.is_quoted_example != first.is_quoted_example
                    || cur.span_id != prev_span_id.saturating_add(1))
            {
                break;
            }
            if j > i && !raw_text.is_empty() && !cur.text.is_empty() {
                let prev_last = raw_text.chars().next_back();
                let next_first = cur.text.chars().next();
                if prev_last.is_some_and(|c| matches!(c, '-' | '\u{2010}' | '\u{2011}' | '\u{00AD}'))
                    && next_first.is_some_and(char::is_alphabetic)
                {
                    // Preserve hyphenated line-wrap so normalize_for_matching de-hyphenates seamlessly.
                    raw_text.push('\n');
                } else if !prev_last.is_some_and(char::is_whitespace)
                    && !next_first.is_some_and(char::is_whitespace)
                {
                    raw_text.push(' ');
                }
            }

            let joined_start = raw_text.len();
            raw_text.push_str(cur.text);
            let joined_end = raw_text.len();
            segments.push(SpanSegment {
                joined_start,
                joined_end,
                span_id: cur.span_id,
                page_idx: cur.page_idx,
                bbox: cur.bbox,
                orig_byte_start: cur.byte_start,
            });
            prev_span_id = cur.span_id;
            j += 1;
        }

        let normalized = normalize_for_matching(&raw_text);
        blocks.push(JoinedBlock {
            block_id: first.block_id,
            block_kind: first.block_kind,
            is_quoted_example: first.is_quoted_example,
            raw_text,
            normalized,
            segments,
        });
        i = j;
    }

    blocks
}

fn is_excluded_block_hierarchy(blocks: &[BlockRec], mut block_id: u32) -> bool {
    for _ in 0..16 {
        if block_id == u32::MAX {
            return false;
        }
        let Some(blk) = blocks.get(block_id as usize) else {
            return false;
        };
        if matches!(
            blk.block_kind,
            BLOCK_KIND_REFERENCES | BLOCK_KIND_SUB_ARTICLE | BLOCK_KIND_RESPONSE
        ) {
            return true;
        }
        if blk.parent_block_id == block_id {
            return false;
        }
        block_id = blk.parent_block_id;
    }
    false
}

/// Runs the complete Wave 2 M2a lexical forensics suite over `DocView::safe_body_spans()`.
#[must_use]
pub fn audit_text_document(
    view: &DocView<'_>,
    lexicon: Option<&LexiconBundle>,
    cfg: &TextAuditConfig,
) -> TextAuditReport {
    let doc_id = view.base().doc_id();
    let safe_spans = collect_safe_body_spans(view);
    let joined_blocks = build_joined_blocks(&safe_spans);

    let mut word_count = 0usize;
    let mut bidi_override_count = 0u32;
    let mut first_bidi: Option<(u32, u32, [f32; 4], u32)> = None;

    for blk in &joined_blocks {
        word_count = word_count.saturating_add(count_words_in_normalized(&blk.normalized.normalized));
        if !blk.is_quoted_example && blk.normalized.bidi_override_count > 0 {
            bidi_override_count =
                bidi_override_count.saturating_add(blk.normalized.bidi_override_count);
            if first_bidi.is_none()
                && let Some(&joined_off) = blk.normalized.bidi_offsets.first()
            {
                let (span_id, page_idx, bbox, byte_start, _) =
                    blk.map_joined_range_to_span(joined_off as usize, (joined_off as usize) + 1);
                first_bidi = Some((span_id, page_idx, bbox, byte_start));
            }
        }
    }

    let mut findings: Vec<FindingRecord> = Vec::new();

    // Empty text MUST emit explicit Undecidable(EmptyText) — never silently 0 findings.
    if word_count == 0 {
        let mut witness = Vec::with_capacity(8);
        witness.extend_from_slice(&0u64.to_le_bytes());
        push_finding(
            &mut findings,
            doc_id,
            cfg.run_id,
            DETECTOR_TEXT_EMPTY,
            AnchorKind::Document,
            0,
            0,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Undecidable,
            UndecidableReason::EmptyText,
            0,
            65535,
            0,
            [0.0; 4],
            0,
            0,
            witness,
        );

        let scislop = compute_scislop_metrics(view, &safe_spans, &joined_blocks);
        return TextAuditReport {
            doc_id,
            word_count: 0,
            is_nlp_methodology_paper: false,
            bidi_override_count,
            homoglyph: HomoglyphReport::default(),
            pps: None,
            llm_leaks: LlmLeakReport::default(),
            iclac: None,
            scislop,
            findings,
        };
    }

    // 1. Bidi override obfuscation signal
    if let Some((span_id, page_idx, bbox, byte_off)) = first_bidi {
        let mut witness = Vec::with_capacity(8);
        witness.extend_from_slice(&bidi_override_count.to_le_bytes());
        witness.extend_from_slice(&byte_off.to_le_bytes());
        push_finding(
            &mut findings,
            doc_id,
            cfg.run_id,
            DETECTOR_TEXT_BIDI_OBFUSCATION,
            AnchorKind::Span,
            u64::from(span_id),
            u64::from(byte_off),
            EpistemicClass::DeterministicViolation,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            2,
            62000,
            page_idx,
            bbox,
            byte_off,
            byte_off.saturating_add(3),
            witness,
        );
    }

    // 2. PPS Tortured Phrases (requires lexicon.pps, else explicit Undecidable(MissingRegistry))
    let pps_opt = lexicon.and_then(|b| b.pps.as_ref());
    let pps_report = if let Some(pps_ac) = pps_opt {
        let rep = pps_ac.scan_blocks(&joined_blocks, word_count);
        if rep.unique_phrase_count >= cfg.min_pps_unique_phrases
            && rep.density_per_1k >= cfg.min_pps_density_per_1k
            && let Some(first) = rep.matches.first()
        {
            let mut witness = Vec::with_capacity(24);
            witness.extend_from_slice(&(rep.unique_phrase_count as u32).to_le_bytes());
            witness.extend_from_slice(&(rep.matches.len() as u32).to_le_bytes());
            witness.extend_from_slice(&rep.density_per_1k.to_le_bytes());
            witness.extend_from_slice(&first.phrase_id.to_le_bytes());
            // Document-level stable FindingId (AnchorKind::Document, 0, 0) invariant under overlay quarantine
            push_finding(
                &mut findings,
                doc_id,
                cfg.run_id,
                DETECTOR_TEXT_TORTURED_PHRASE,
                AnchorKind::Document,
                0,
                0,
                EpistemicClass::VerifiedSemanticDiscrepancy,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                3,
                58000,
                first.page_idx,
                first.bbox,
                first.byte_start,
                first.byte_end,
                witness,
            );
        }
        Some(rep)
    } else {
        push_finding(
            &mut findings,
            doc_id,
            cfg.run_id,
            DETECTOR_TEXT_TORTURED_PHRASE,
            AnchorKind::Document,
            0,
            0,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Undecidable,
            UndecidableReason::MissingRegistry,
            0,
            65535,
            0,
            [0.0; 4],
            0,
            0,
            Vec::new(),
        );
        None
    };

    let has_pps_evidence = pps_report.as_ref().is_some_and(|r| {
        r.unique_phrase_count >= cfg.min_pps_unique_phrases
            && r.density_per_1k >= cfg.min_pps_density_per_1k
    });

    // 3. Interior-word homoglyph audit (uses registry wordlist if present, merged with built-in)
    let merged_wl;
    let active_wl = match pps_opt.and_then(|p| p.wordlist()) {
        Some(extra) => {
            merged_wl = default_english_wordlist()
                .with_extra(extra.as_slice().iter().map(String::as_str));
            &merged_wl
        }
        None => default_english_wordlist(),
    };
    let homoglyph = scan_homoglyphs_on_spans(view, &safe_spans, active_wl);
    if (homoglyph.distinct_word_count >= cfg.min_homoglyph_distinct_words
        || (homoglyph.distinct_word_count >= 1 && has_pps_evidence))
        && let Some(first) = homoglyph.hits.first()
    {
        let mut witness = Vec::with_capacity(16);
        witness.extend_from_slice(&(homoglyph.distinct_word_count as u32).to_le_bytes());
        witness.extend_from_slice(&(homoglyph.hits.len() as u32).to_le_bytes());
        witness.push(u8::from(has_pps_evidence));
        push_finding(
            &mut findings,
            doc_id,
            cfg.run_id,
            DETECTOR_TEXT_HOMOGLYPH,
            AnchorKind::Span,
            u64::from(first.span_id),
            u64::from(first.byte_start),
            EpistemicClass::DeterministicViolation,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            3,
            63000,
            first.page_idx,
            first.bbox,
            first.byte_start,
            first.byte_end,
            witness,
        );
    }

    // 4. Multi-token high-specificity LLM leaks
    let is_nlp_methodology_paper = detect_nlp_methodology_paper(&joined_blocks);
    let llm_leaks = scan_llm_leaks(&joined_blocks, is_nlp_methodology_paper);
    for hit in &llm_leaks.hits {
        let epistemic = if is_nlp_methodology_paper {
            EpistemicClass::AdvisoryReview
        } else {
            EpistemicClass::VerifiedSemanticDiscrepancy
        };
        let mut witness = Vec::with_capacity(8);
        witness.extend_from_slice(&hit.template_id.to_le_bytes());
        witness.push(u8::from(is_nlp_methodology_paper));
        push_finding(
            &mut findings,
            doc_id,
            cfg.run_id,
            DETECTOR_TEXT_LLM_LEAK,
            AnchorKind::Span,
            u64::from(hit.span_id),
            u64::from(hit.template_id),
            epistemic,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            if is_nlp_methodology_paper { 1 } else { 3 },
            if is_nlp_methodology_paper { 32000 } else { 60000 },
            hit.page_idx,
            hit.bbox,
            hit.byte_start,
            hit.byte_end,
            witness,
        );
    }

    // 5. Context-gated ICLAC / Cellosaurus misidentified cell lines
    let iclac_opt = lexicon.and_then(|b| b.iclac.as_ref());
    let iclac_report = if let Some(iclac_reg) = iclac_opt {
        let rep = iclac_reg.scan_blocks(&joined_blocks, cfg.iclac_context_window_tokens);
        for hit in &rep.hits {
            let mut witness = Vec::with_capacity(8);
            witness.extend_from_slice(&hit.cvcl_id.to_le_bytes());
            witness.push(u8::from(hit.is_hela_contaminated));
            push_finding(
                &mut findings,
                doc_id,
                cfg.run_id,
                DETECTOR_TEXT_ICLAC_CELL_LINE,
                AnchorKind::Span,
                u64::from(hit.span_id),
                u64::from(hit.cvcl_id),
                EpistemicClass::DeterministicViolation,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                3,
                64000,
                hit.page_idx,
                hit.bbox,
                hit.byte_start,
                hit.byte_end,
                witness,
            );
        }
        Some(rep)
    } else {
        push_finding(
            &mut findings,
            doc_id,
            cfg.run_id,
            DETECTOR_TEXT_ICLAC_CELL_LINE,
            AnchorKind::Document,
            0,
            0,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Undecidable,
            UndecidableReason::MissingRegistry,
            0,
            65535,
            0,
            [0.0; 4],
            0,
            0,
            Vec::new(),
        );
        None
    };

    // 6. Deterministic SciSlop structural metrics (strictly AdvisoryReview)
    let scislop = compute_scislop_metrics(view, &safe_spans, &joined_blocks);
    if let Some(ratio) = scislop.orphan_object_ratio
        && scislop.orphan_objects >= 1
        && ratio >= cfg.orphan_ratio_threshold
    {
        let mut witness = Vec::with_capacity(16);
        witness.extend_from_slice(&(scislop.orphan_objects as u32).to_le_bytes());
        witness.extend_from_slice(&(scislop.total_objects as u32).to_le_bytes());
        witness.extend_from_slice(&ratio.to_le_bytes());
        push_finding(
            &mut findings,
            doc_id,
            cfg.run_id,
            DETECTOR_TEXT_SCISLOP_ORPHAN,
            AnchorKind::Document,
            0,
            0,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            1,
            40000,
            0,
            [0.0; 4],
            0,
            0,
            witness,
        );
    }

    if scislop.total_8grams >= cfg.min_8grams_for_redundancy
        && scislop.ngram_redundancy_ratio >= cfg.ngram_redundancy_threshold
    {
        let mut witness = Vec::with_capacity(16);
        witness.extend_from_slice(&(scislop.duplicate_cross_block_8grams as u32).to_le_bytes());
        witness.extend_from_slice(&(scislop.total_8grams as u32).to_le_bytes());
        witness.extend_from_slice(&scislop.ngram_redundancy_ratio.to_le_bytes());
        push_finding(
            &mut findings,
            doc_id,
            cfg.run_id,
            DETECTOR_TEXT_SCISLOP_REDUNDANCY,
            AnchorKind::Document,
            0,
            0,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
            1,
            40000,
            0,
            [0.0; 4],
            0,
            0,
            witness,
        );
    }

    match scislop.citation_isolation_ratio {
        None => {
            push_finding(
                &mut findings,
                doc_id,
                cfg.run_id,
                DETECTOR_TEXT_SCISLOP_CITATION_ISOLATION,
                AnchorKind::Document,
                0,
                0,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Undecidable,
                UndecidableReason::EmptyText,
                0,
                65535,
                0,
                [0.0; 4],
                0,
                0,
                Vec::new(),
            );
        }
        Some(ratio)
            if scislop.uncited_refs >= 1 && ratio >= cfg.citation_isolation_threshold =>
        {
            let mut witness = Vec::with_capacity(16);
            witness.extend_from_slice(&(scislop.uncited_refs as u32).to_le_bytes());
            witness.extend_from_slice(&(scislop.total_refs as u32).to_le_bytes());
            witness.extend_from_slice(&ratio.to_le_bytes());
            push_finding(
                &mut findings,
                doc_id,
                cfg.run_id,
                DETECTOR_TEXT_SCISLOP_CITATION_ISOLATION,
                AnchorKind::Document,
                0,
                0,
                EpistemicClass::AdvisoryReview,
                VerdictKind::Inconsistent,
                UndecidableReason::None,
                1,
                40000,
                0,
                [0.0; 4],
                0,
                0,
                witness,
            );
        }
        Some(_) => {}
    }

    TextAuditReport {
        doc_id,
        word_count,
        is_nlp_methodology_paper,
        bidi_override_count,
        homoglyph,
        pps: pps_report,
        llm_leaks,
        iclac: iclac_report,
        scislop,
        findings,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    out: &mut Vec<FindingRecord>,
    doc_id: DocId,
    run_id: RunId,
    detector_id: DetectorId,
    anchor_kind: AnchorKind,
    primary_anchor_id: u64,
    sub_key: u64,
    epistemic_class: EpistemicClass,
    verdict: VerdictKind,
    undecidable_reason: UndecidableReason,
    severity: u8,
    confidence_q16: u16,
    page_idx: u32,
    bbox: [f32; 4],
    byte_start: u32,
    byte_end: u32,
    witness_blob: Vec<u8>,
) {
    let finding_id = FindingId::derive(
        ScopeKind::Document,
        doc_id.0,
        detector_id,
        anchor_kind,
        primary_anchor_id,
        sub_key,
    );
    if let Ok(rec) = FindingRecord::new(
        finding_id,
        run_id,
        ScopeKind::Document,
        doc_id.0,
        detector_id,
        epistemic_class,
        verdict,
        undecidable_reason,
        severity,
        confidence_q16,
        page_idx,
        bbox,
        SourceChannel::TextBuf,
        byte_start,
        byte_end,
        witness_blob,
    ) {
        out.push(rec);
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use ns_core::flags::BLOCK_KIND_BODY;
    use ns_core::slab::{
        BaseSlabInput, BlockRec, DocView, PageRec, SpanRec, decode_base_slab, encode_base_slab,
    };

    use crate::text::lexicon::{IclacEntryInput, IclacRegistry, LexiconBundle};
    use crate::text::{
        DETECTOR_TEXT_ICLAC_CELL_LINE, TextAuditConfig, audit_text_document,
    };

    fn run_iclac_on_text(body: &str) -> Result<usize, Box<dyn Error>> {
        let iclac = IclacRegistry::from_entries(&[IclacEntryInput {
            cvcl_id: 214,
            name: "CO".to_owned(),
            is_hela_contaminated: false,
        }])?;
        let bundle = LexiconBundle {
            pps: None,
            iclac: Some(iclac),
        };
        let text_buf = body.as_bytes().to_vec();
        let input = BaseSlabInput {
            doc_id: 901,
            content_blake3: [3u8; 32],
            text_buf,
            pages: vec![PageRec {
                page_idx: 0,
                span_start: 0,
                span_end: 1,
                interval_start: 0,
                interval_end: 0,
                page_flags: 0,
                width_pt: 612.0,
                height_pt: 792.0,
                rotation_deg: 0,
                _reserved: 0,
            }],
            blocks: vec![BlockRec {
                block_id: 0,
                parent_block_id: u32::MAX,
                page_idx: 0,
                byte_start: 0,
                byte_end: body.len() as u32,
                bbox: [50.0, 50.0, 550.0, 120.0],
                block_kind: BLOCK_KIND_BODY,
                source_enum: 0,
                _reserved: [0, 0],
            }],
            spans: vec![SpanRec {
                span_id: 0,
                block_id: 0,
                page_idx: 0,
                byte_start: 0,
                byte_end: body.len() as u32,
                raw_start: 0,
                raw_end: body.len() as u32,
                ocr_start: 0,
                ocr_end: 0,
                font_id: 0,
                rgba: 0x0000_00ff,
                prov_flags: 0,
                bbox: [50.0, 50.0, 550.0, 70.0],
                font_pt: 10.0,
                render_mode: 0,
                script_role: 0,
                _reserved: [0, 0],
            }],
            ..BaseSlabInput::default()
        };
        let slab = decode_base_slab(&encode_base_slab(&input)?)?;
        let view = DocView::try_new(&slab, None, None)?;
        let report = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());
        Ok(report
            .findings
            .iter()
            .filter(|f| f.detector_id == DETECTOR_TEXT_ICLAC_CELL_LINE)
            .count())
    }

    #[test]
    fn iclac_short_symbol_skips_gas_concentrations() -> Result<(), Box<dyn Error>> {
        // Gas concentrations inside cell-culture incubator prose must never FP as cell line "CO".
        assert_eq!(
            run_iclac_on_text("Cells were cultured in DMEM with 10% FBS in a 5% CO2 incubator.")?,
            0
        );
        assert_eq!(
            run_iclac_on_text("Cells were cultured in DMEM with 10% FBS in a 5% CO 2 incubator.")?,
            0
        );
        assert_eq!(
            run_iclac_on_text("Cells were cultured in DMEM with 10% FBS in a 5% CO\u{2082} incubator.")?,
            0
        );
        assert_eq!(
            run_iclac_on_text("Cells were cultured in DMEM with CO 2 at 37 C in an incubator.")?,
            0
        );
        // Positive control: genuine "CO" cell line mention in cell-culture context still fires.
        assert_eq!(
            run_iclac_on_text("The CO cell line was cultured in DMEM supplemented with 10% FBS.")?,
            1
        );
        Ok(())
    }
}
