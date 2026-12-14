//! Direct Tier 4–7 adversarial oracles for Wave 2 Milestone M2a (`ns-audit::text`).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use daachorse::{DoubleArrayAhoCorasickBuilder, MatchKind};
use ns_audit::text::homoglyph::scan_homoglyphs;
use ns_audit::text::lexicon::{
    IclacEntryInput, IclacRegistry, LexiconAutomaton, LexiconBundle,
};
use ns_audit::text::normalize::{normalize_for_matching, normalize_preserving_scripts};
use ns_audit::text::wordlist::default_english_wordlist;
use ns_audit::text::{
    BLOCK_KIND_ABSTRACT, BLOCK_KIND_BODY, BLOCK_KIND_CAPTION, BLOCK_KIND_HEADER_FOOTER,
    BLOCK_KIND_HEADING, BLOCK_KIND_REFERENCES, BLOCK_KIND_RESPONSE, BLOCK_KIND_SUB_ARTICLE,
    BLOCK_KIND_TITLE, DETECTOR_TEXT_BIDI_OBFUSCATION, DETECTOR_TEXT_EMPTY,
    DETECTOR_TEXT_HOMOGLYPH, DETECTOR_TEXT_ICLAC_CELL_LINE, DETECTOR_TEXT_LLM_LEAK,
    DETECTOR_TEXT_SCISLOP_CITATION_ISOLATION, DETECTOR_TEXT_SCISLOP_ORPHAN,
    DETECTOR_TEXT_SCISLOP_REDUNDANCY, DETECTOR_TEXT_TORTURED_PHRASE, TextAuditConfig,
    audit_text_document,
};
use ns_core::flags::{
    FLAG_IN_REFERENCES, FLAG_INVISIBLE_RENDER_MODE, FLAG_LOW_COLOR_CONTRAST,
    FLAG_LOW_VISIBILITY_QUARANTINE, FLAG_PUA_OR_CMAP_ERROR, FLAG_QUOTED_EXAMPLE,
    FLAG_STREAM_OCR_HIDDEN_TEXT, FLAG_TINY_OR_ZERO_FONT, FLAG_Z_ORDER_OCCLUDED,
    PAGE_FLAG_CMAP_ANOMALY,
};
use ns_core::ids::{DetectorId, DocId, RunId, hash_author_surname};
use ns_core::slab::{
    BaseSlab, BaseSlabInput, BlockRec, DocView, FigureRec, OverlaySlab, OverlaySlabInput,
    OverlaySpanDelta, PageRec, RefEntryRec, SpanRec, TableRec, decode_base_slab,
    decode_overlay_slab, encode_base_slab, encode_overlay_slab,
};
use ns_core::verdict::{EpistemicClass, UndecidableReason, VerdictKind};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_tmp_path(name: &str) -> PathBuf {
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "ns_m2a_oracle_{}_{}_{}",
        std::process::id(),
        seq,
        name
    ))
}

struct SpanSpec<'a> {
    text: &'a str,
    page_idx: u32,
    block_id: Option<u32>,
    block_kind: u8,
    prov_flags: u32,
    script_role: u8,
}

impl<'a> SpanSpec<'a> {
    fn body(text: &'a str) -> Self {
        Self {
            text,
            page_idx: 0,
            block_id: None,
            block_kind: BLOCK_KIND_BODY,
            prov_flags: 0,
            script_role: 0,
        }
    }

    fn with_page(mut self, page_idx: u32) -> Self {
        self.page_idx = page_idx;
        self
    }

    fn with_block_id(mut self, block_id: u32) -> Self {
        self.block_id = Some(block_id);
        self
    }

    fn with_block_kind(mut self, block_kind: u8) -> Self {
        self.block_kind = block_kind;
        self
    }

    fn with_flags(mut self, prov_flags: u32) -> Self {
        self.prov_flags = prov_flags;
        self
    }

    fn with_script_role(mut self, script_role: u8) -> Self {
        self.script_role = script_role;
        self
    }
}

struct RefSpec<'a> {
    year: u16,
    text: &'a str,
    author_hashes: [u64; 10],
    author_count: u8,
}

struct SlabBuilder<'a> {
    spans: Vec<SpanSpec<'a>>,
    page_flags: Vec<u32>,
    tables: Vec<(u32, u32)>,
    figures: Vec<(u32, u32)>,
    refs: Vec<RefSpec<'a>>,
}

impl<'a> SlabBuilder<'a> {
    fn new() -> Self {
        Self {
            spans: Vec::new(),
            page_flags: vec![0],
            tables: Vec::new(),
            figures: Vec::new(),
            refs: Vec::new(),
        }
    }

    fn add_span(mut self, spec: SpanSpec<'a>) -> Self {
        let p = spec.page_idx as usize;
        if self.page_flags.len() <= p {
            self.page_flags.resize(p + 1, 0);
        }
        self.spans.push(spec);
        self
    }

    fn set_page_flags(mut self, page_idx: u32, flags: u32) -> Self {
        let p = page_idx as usize;
        if self.page_flags.len() <= p {
            self.page_flags.resize(p + 1, 0);
        }
        self.page_flags[p] = flags;
        self
    }

    fn add_table(mut self, page_idx: u32, caption_block_id: u32) -> Self {
        self.tables.push((page_idx, caption_block_id));
        self
    }

    fn add_figure(mut self, page_idx: u32, caption_block_id: u32) -> Self {
        self.figures.push((page_idx, caption_block_id));
        self
    }

    fn add_ref(mut self, year: u16, text: &'a str) -> Self {
        self.refs.push(RefSpec {
            year,
            text,
            author_hashes: [0; 10],
            author_count: 1,
        });
        self
    }

    fn add_ref_with_hash(mut self, year: u16, text: &'a str, surname_hash: u64) -> Self {
        let mut hashes = [0u64; 10];
        hashes[0] = surname_hash;
        self.refs.push(RefSpec {
            year,
            text,
            author_hashes: hashes,
            author_count: 1,
        });
        self
    }

    fn build(self) -> BaseSlab {
        let mut text_buf = Vec::new();
        let mut blocks: Vec<BlockRec> = Vec::new();
        let mut spans: Vec<SpanRec> = Vec::new();

        for (idx, sp) in self.spans.iter().enumerate() {
            let start = text_buf.len() as u32;
            text_buf.extend_from_slice(sp.text.as_bytes());
            let end = text_buf.len() as u32;
            text_buf.push(b'\n');

            let block_id = match sp.block_id {
                Some(explicit) => {
                    while blocks.len() <= explicit as usize {
                        let bid = blocks.len() as u32;
                        blocks.push(BlockRec {
                            block_id: bid,
                            parent_block_id: u32::MAX,
                            page_idx: sp.page_idx,
                            byte_start: start,
                            byte_end: end,
                            bbox: [10.0, (idx as f32) * 20.0, 500.0, (idx as f32) * 20.0 + 15.0],
                            block_kind: sp.block_kind,
                            source_enum: 0,
                            _reserved: [0; 2],
                        });
                    }
                    blocks[explicit as usize].byte_end = end;
                    explicit
                }
                None => {
                    let bid = blocks.len() as u32;
                    blocks.push(BlockRec {
                        block_id: bid,
                        parent_block_id: u32::MAX,
                        page_idx: sp.page_idx,
                        byte_start: start,
                        byte_end: end,
                        bbox: [10.0, (idx as f32) * 20.0, 500.0, (idx as f32) * 20.0 + 15.0],
                        block_kind: sp.block_kind,
                        source_enum: 0,
                        _reserved: [0; 2],
                    });
                    bid
                }
            };

            spans.push(SpanRec {
                span_id: idx as u32,
                block_id,
                page_idx: sp.page_idx,
                byte_start: start,
                byte_end: end,
                raw_start: start,
                raw_end: end,
                ocr_start: 0,
                ocr_end: 0,
                font_id: 0,
                rgba: 0x0000_00FF,
                prov_flags: sp.prov_flags,
                bbox: [10.0, (idx as f32) * 20.0, 500.0, (idx as f32) * 20.0 + 15.0],
                font_pt: 11.0,
                render_mode: 0,
                script_role: sp.script_role,
                _reserved: [0; 2],
            });
        }

        let mut ref_recs = Vec::new();
        for (r_idx, r) in self.refs.iter().enumerate() {
            let start = text_buf.len() as u32;
            text_buf.extend_from_slice(r.text.as_bytes());
            let end = text_buf.len() as u32;
            text_buf.push(b'\n');

            let block_id = blocks.len() as u32;
            let span_id = spans.len() as u32;
            let page_idx = (self.page_flags.len().saturating_sub(1)) as u32;
            blocks.push(BlockRec {
                block_id,
                parent_block_id: u32::MAX,
                page_idx,
                byte_start: start,
                byte_end: end,
                bbox: [
                    10.0,
                    700.0 + (r_idx as f32) * 12.0,
                    500.0,
                    710.0 + (r_idx as f32) * 12.0,
                ],
                block_kind: BLOCK_KIND_REFERENCES,
                source_enum: 0,
                _reserved: [0; 2],
            });
            spans.push(SpanRec {
                span_id,
                block_id,
                page_idx,
                byte_start: start,
                byte_end: end,
                raw_start: start,
                raw_end: end,
                ocr_start: 0,
                ocr_end: 0,
                font_id: 0,
                rgba: 0x0000_00FF,
                prov_flags: FLAG_IN_REFERENCES,
                bbox: [
                    10.0,
                    700.0 + (r_idx as f32) * 12.0,
                    500.0,
                    710.0 + (r_idx as f32) * 12.0,
                ],
                font_pt: 9.0,
                render_mode: 0,
                script_role: 0,
                _reserved: [0; 2],
            });
            ref_recs.push(RefEntryRec {
                ref_id: r_idx as u32,
                span_id,
                doi_hash_lo: 0,
                doi_hash_hi: 0,
                arxiv_id_packed: 0,
                author_hashes: r.author_hashes,
                pmid: 0,
                byte_start: start,
                byte_end: end,
                year: r.year,
                author_count: r.author_count,
                et_al: 0,
                ref_flags: 0,
                _reserved: [0; 6],
            });
        }

        let mut pages = Vec::new();
        for (p_idx, &p_flags) in self.page_flags.iter().enumerate() {
            let p_u32 = p_idx as u32;
            let first = spans.iter().position(|s| s.page_idx == p_u32);
            let last = spans.iter().rposition(|s| s.page_idx == p_u32);
            let (span_start, span_end) = match (first, last) {
                (Some(a), Some(b)) => (a as u32, (b + 1) as u32),
                _ => (0, 0),
            };
            pages.push(PageRec {
                page_idx: p_u32,
                span_start,
                span_end,
                interval_start: 0,
                interval_end: 0,
                page_flags: p_flags,
                width_pt: 612.0,
                height_pt: 792.0,
                rotation_deg: 0,
                _reserved: 0,
            });
        }

        let tables: Vec<TableRec> = self
            .tables
            .iter()
            .enumerate()
            .map(|(i, &(page_idx, caption_block_id))| TableRec {
                table_id: i as u32,
                page_idx,
                cell_start: 0,
                cell_end: 0,
                caption_block_id,
                footnote_block_id: u32::MAX,
                bbox: [10.0, 100.0, 500.0, 200.0],
                row_count: 2,
                col_count: 2,
                slot_conf_q16: 65535,
            })
            .collect();

        let figures: Vec<FigureRec> = self
            .figures
            .iter()
            .enumerate()
            .map(|(i, &(page_idx, caption_block_id))| FigureRec {
                fig_id: i as u32,
                page_idx,
                caption_block_id,
                xobj_width: 400,
                xobj_height: 300,
                xobj_blake3: [i as u8; 32],
                bbox: [10.0, 250.0, 500.0, 450.0],
                tool_profile_id: 0,
                modality: 0,
                _reserved: 0,
                b_extract_bits: 12.0,
            })
            .collect();

        let (doc_id, content_blake3) = DocId::from_raw_bytes(&text_buf);
        let input = BaseSlabInput {
            doc_id: doc_id.0,
            content_blake3,
            text_buf: text_buf.clone(),
            raw_stream_buf: text_buf,
            pages,
            blocks,
            spans,
            tables,
            cells: Vec::new(),
            bindings: Vec::new(),
            numbers: Vec::new(),
            nhst_claims: Vec::new(),
            refs: ref_recs,
            figures,
            ..BaseSlabInput::default()
        };
        let encoded = encode_base_slab(&input).expect("encode base slab");
        decode_base_slab(&encoded).expect("decode base slab")
    }
}

fn sample_lexicon_bundle() -> LexiconBundle {
    let pps = LexiconAutomaton::from_entries(
        &[
            "counterfeit consciousness",
            "profound learning",
            "irregular timberland",
            "bosom malignancy",
            "flag to clamor proportion",
            "regulated learning",
            "profound", // single-word trap: MUST be ignored!
            // Default technical collocations + operator-supplied whitelist terms injected to verify suppression:
            "machine learning",
            "deep learning",
            "neural network",
            "clinical trial",
            "polymerase chain reaction",
            "mass spectrometry",
            "standard deviation",
            "confidence interval",
        ],
        &["standard deviation", "confidence interval"],
        &[],
    )
    .expect("build pps automaton");

    let iclac = IclacRegistry::from_entries(&[
        IclacEntryInput {
            cvcl_id: 30,
            name: "HeLa".to_owned(),
            is_hela_contaminated: true,
        },
        IclacEntryInput {
            cvcl_id: 1906,
            name: "HEp-2".to_owned(),
            is_hela_contaminated: true,
        },
        IclacEntryInput {
            cvcl_id: 372,
            name: "KB".to_owned(),
            is_hela_contaminated: true,
        },
        IclacEntryInput {
            cvcl_id: 1909,
            name: "WISH".to_owned(),
            is_hela_contaminated: true,
        },
        IclacEntryInput {
            cvcl_id: 238,
            name: "Chang liver".to_owned(),
            is_hela_contaminated: true,
        },
        IclacEntryInput {
            cvcl_id: 2029,
            name: "EVC304".to_owned(),
            is_hela_contaminated: false,
        },
        IclacEntryInput {
            cvcl_id: 9991,
            name: "OF".to_owned(),
            is_hela_contaminated: false,
        },
        IclacEntryInput {
            cvcl_id: 9992,
            name: "INT".to_owned(),
            is_hela_contaminated: true,
        },
    ])
    .expect("build iclac registry");

    LexiconBundle {
        pps: Some(pps),
        iclac: Some(iclac),
    }
}

fn filler_prose(words: usize) -> String {
    const VOCAB: &[&str] = &[
        "the", "experimental", "protocol", "measured", "baseline", "physiological", "parameters",
        "across", "multiple", "independent", "cohorts", "during", "controlled", "laboratory",
        "sessions", "using", "calibrated", "optical", "instruments", "under", "ambient",
        "conditions", "without", "external", "interference", "prior", "to", "statistical",
        "evaluation", "of", "observed", "outcomes",
    ];
    let mut out = String::with_capacity(words * 10);
    for i in 0..words {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(VOCAB[i % VOCAB.len()]);
    }
    out
}

// ============================================================================
// 1. NORMALIZATION & OFFSET-MAP ROUND-TRIP ORACLES
// ============================================================================

#[test]
fn normalize_ligatures_invisibles_bidi_dehyphenation_and_offset_roundtrip() {
    let cases = [
        ("ﬁnding ﬂow efﬁcient oﬀset baﬄed", "finding flow efficient offset baffled"),
        ("pro\u{00AD}found learn\u{00AD}ing", "profound learning"),
        ("counter\u{200B}feit\u{200C} con\u{200D}scious\u{FEFF}ness", "counterfeit consciousness"),
        ("algo-\nrithm and com-\r\n  putation", "algorithm and computation"),
        ("  multiple   spaces\t\nand\nlines  ", "multiple spaces and lines"),
        ("Student\u{00B4}s \u{201C}t-test\u{201D}", "student's \"t-test\""),
        ("caf\u{00E9} and cafe\u{0301}", "cafe and cafe"),
        // Mathematical Alphanumeric bold "algorithm"
        ("\u{1D41A}\u{1D425}\u{1D420}\u{1D428}\u{1D42B}\u{1D422}\u{1D42D}\u{1D421}\u{1D426}", "algorithm"),
        // Cyrillic confusables skeleton -> ASCII
        ("\u{0441}ount\u{0435}rfeit \u{0430}nalysis", "counterfeit analysis"),
    ];

    for (raw, expected_norm) in cases {
        let norm = normalize_for_matching(raw);
        assert_eq!(norm.normalized, expected_norm, "raw={raw:?}");
        assert_eq!(norm.orig_offset_map.len(), norm.normalized.len() + 1);
        assert_eq!(*norm.orig_offset_map.last().unwrap() as usize, raw.len());
        for w in norm.orig_offset_map.windows(2) {
            assert!(w[0] <= w[1], "offset map must be monotonic for {raw:?}");
        }
        for &off in &norm.orig_offset_map {
            assert!(
                raw.is_char_boundary(off as usize),
                "offset {off} not UTF-8 char boundary in {raw:?}"
            );
        }
    }

    let tricky = "Start \u{FB01}rst pro\u{00AD}found\u{200B} algo-\nrithm cafe\u{0301} end.";
    let norm = normalize_for_matching(tricky);
    let check_sub = |needle: &str, expected_raw: &str| {
        let start = norm.normalized.find(needle).expect("needle found");
        let (os, oe) = norm.map_norm_range_to_orig(tricky, start, start + needle.len());
        assert_eq!(&tricky[os..oe], expected_raw);
    };
    check_sub("first", "\u{FB01}rst");
    check_sub("profound", "pro\u{00AD}found");
    check_sub("algorithm", "algo-\nrithm");
    check_sub("cafe", "cafe\u{0301}");

    let bidi_raw = "normal \u{202E}txet\u{202C} and \u{2066}iso\u{2069} end";
    let bidi_norm = normalize_for_matching(bidi_raw);
    assert_eq!(bidi_norm.normalized, "normal txet and iso end");
    assert_eq!(bidi_norm.bidi_override_count, 4);
    assert_eq!(bidi_norm.bidi_offsets.len(), 4);
    for &off in &bidi_norm.bidi_offsets {
        assert!(bidi_raw.is_char_boundary(off as usize));
    }

    let cyr = "m\u{0435}thod";
    let preserved = normalize_preserving_scripts(cyr);
    assert!(preserved.normalized.contains('\u{0435}'));

    let meta_raw = "  \u{FB01}rst\u{00AD}ly,   \u{0430}lgo-\nrithm\u{200B}  cafe\u{0301}  \u{201C}pro\u{00AD}found\u{201D}  ";
    let meta_norm = normalize_for_matching(meta_raw);
    for word in ["firstly", "algorithm", "cafe", "profound"] {
        let pos = meta_norm.normalized.find(word).expect("word in normalized");
        let (os, oe) = meta_norm.map_norm_range_to_orig(meta_raw, pos, pos + word.len());
        let renorm = normalize_for_matching(&meta_raw[os..oe]);
        assert_eq!(renorm.normalized, word, "metamorphic re-normalization mismatch");
    }
}

#[test]
fn wordlist_is_sorted_unique_and_covers_core_vocabulary() {
    let wl = default_english_wordlist();
    assert!(wl.len() >= 500, "built-in wordlist should have substantial core coverage");
    assert!(wl.is_sorted_and_unique());
    for w in ["analysis", "method", "model", "paper", "control", "result", "network", "process"] {
        assert!(wl.contains(w), "missing core word {w}");
    }
    assert!(wl.contains("methods"));
    assert!(wl.contains("results"));
    assert!(wl.contains("analyzed") || wl.contains("models"));
}

// ============================================================================
// 2. HOMOGLYPH & SCIENTIFIC GREEK NEGATIVE CONTROL ORACLES
// ============================================================================

#[test]
fn homoglyph_three_distinct_cyrillic_words_fires_deterministic_violation() {
    let text = "This p\u{0430}per describes a m\u{0435}thod for \u{0441}ontrol gr\u{043E}up \u{0430}nalysis with e\u{0445}perimental r\u{0435}sults.";
    let slab = SlabBuilder::new().add_span(SpanSpec::body(text)).build();
    let view = DocView::try_new(&slab, None, None).unwrap();
    let report = audit_text_document(&view, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());

    assert!(report.homoglyph.distinct_word_count >= 3);
    let h_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_TEXT_HOMOGLYPH)
        .collect();
    assert_eq!(h_findings.len(), 1);
    assert_eq!(h_findings[0].epistemic_class, EpistemicClass::DeterministicViolation);
    assert_eq!(h_findings[0].verdict, VerdictKind::Inconsistent);
    assert_eq!(h_findings[0].undecidable_reason, UndecidableReason::None);
    assert!(h_findings[0].is_public_eligible());
}

#[test]
fn homoglyph_isolated_one_or_two_words_below_threshold_does_not_fire_standalone() {
    let one = "This m\u{0435}thod evaluates clinical outcomes across cohorts.";
    let slab1 = SlabBuilder::new().add_span(SpanSpec::body(one)).build();
    let view1 = DocView::try_new(&slab1, None, None).unwrap();
    let rep1 = audit_text_document(&view1, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
    assert_eq!(rep1.homoglyph.distinct_word_count, 1);
    assert!(rep1.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_HOMOGLYPH));

    let repeated = "The m\u{0435}thod and m\u{0435}thod and m\u{0435}thod and m\u{0435}thod and m\u{0435}thod worked.";
    let slab_rep = SlabBuilder::new().add_span(SpanSpec::body(repeated)).build();
    let view_rep = DocView::try_new(&slab_rep, None, None).unwrap();
    let rep_rep = audit_text_document(&view_rep, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
    assert_eq!(rep_rep.homoglyph.distinct_word_count, 1);
    assert!(rep_rep.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_HOMOGLYPH));

    let two = "This m\u{0435}thod evaluates the p\u{0430}per outcomes across cohorts.";
    let slab2 = SlabBuilder::new().add_span(SpanSpec::body(two)).build();
    let view2 = DocView::try_new(&slab2, None, None).unwrap();
    let rep2 = audit_text_document(&view2, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
    assert_eq!(rep2.homoglyph.distinct_word_count, 2);
    assert!(rep2.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_HOMOGLYPH));
}

#[test]
fn homoglyph_one_word_cooccurring_with_pps_tortured_phrases_fires() {
    let text = "This m\u{0435}thod uses counterfeit consciousness, profound learning, and irregular timberland to model signal outcomes.";
    let slab = SlabBuilder::new().add_span(SpanSpec::body(text)).build();
    let view = DocView::try_new(&slab, None, None).unwrap();
    let report = audit_text_document(&view, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());

    assert_eq!(report.homoglyph.distinct_word_count, 1);
    assert!(report.findings.iter().any(|f| f.detector_id == DETECTOR_TEXT_TORTURED_PHRASE));
    let h_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_TEXT_HOMOGLYPH)
        .collect();
    assert_eq!(h_findings.len(), 1);
    assert_eq!(h_findings[0].epistemic_class, EpistemicClass::DeterministicViolation);
}

#[test]
fn homoglyph_cmap_faulty_page_and_span_suppressed_zero_fp() {
    let hostile = "This p\u{0430}per describes a m\u{0435}thod for \u{0441}ontrol gr\u{043E}up \u{0430}nalysis.";

    // Page-level canonical PAGE_FLAG_CMAP_ANOMALY (P0-5 regression!)
    let slab_page = SlabBuilder::new()
        .add_span(SpanSpec::body(hostile))
        .set_page_flags(0, PAGE_FLAG_CMAP_ANOMALY)
        .build();
    let view_page = DocView::try_new(&slab_page, None, None).unwrap();
    let rep_page = audit_text_document(&view_page, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
    assert_eq!(rep_page.homoglyph.distinct_word_count, 0);
    assert_eq!(rep_page.homoglyph.skipped_cmap_pages, 1);
    assert!(rep_page.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_HOMOGLYPH));

    // Span-level FLAG_PUA_OR_CMAP_ERROR
    let slab_span = SlabBuilder::new()
        .add_span(SpanSpec::body(hostile).with_flags(FLAG_PUA_OR_CMAP_ERROR))
        .build();
    let view_span = DocView::try_new(&slab_span, None, None).unwrap();
    let rep_span = audit_text_document(&view_span, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
    assert_eq!(rep_span.homoglyph.distinct_word_count, 0);
    assert!(rep_span.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_HOMOGLYPH));

    // Multi-page isolation: page 0 PAGE_FLAG_CMAP_ANOMALY (skipped), page 1 healthy (fires!)
    let slab_multi = SlabBuilder::new()
        .add_span(SpanSpec::body(hostile).with_page(0))
        .add_span(SpanSpec::body(hostile).with_page(1))
        .set_page_flags(0, PAGE_FLAG_CMAP_ANOMALY)
        .build();
    let view_multi = DocView::try_new(&slab_multi, None, None).unwrap();
    let rep_multi = audit_text_document(&view_multi, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
    assert_eq!(rep_multi.homoglyph.skipped_cmap_pages, 1);
    assert!(rep_multi.homoglyph.hits.iter().all(|h| h.page_idx == 1));
    assert!(rep_multi.findings.iter().any(|f| f.detector_id == DETECTOR_TEXT_HOMOGLYPH && f.page_idx == 1));
}

#[test]
fn homoglyph_visual_greek_omicron_in_lowercase_prose_fires_while_acronyms_stay_zero_fp() {
    let attack = "The m\u{03BF}del and pr\u{03BF}cess were evaluated in the c\u{03BF}ntrol cohort.";
    let slab_atk = SlabBuilder::new().add_span(SpanSpec::body(attack)).build();
    let view_atk = DocView::try_new(&slab_atk, None, None).unwrap();
    let rep_atk = audit_text_document(&view_atk, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
    assert_eq!(rep_atk.homoglyph.distinct_word_count, 3);
    assert!(rep_atk.findings.iter().any(|f| f.detector_id == DETECTOR_TEXT_HOMOGLYPH));

    let acronyms = "Assays measured NF-\u{039A}B, TNF-\u{0391}, I\u{039A}B\u{03B1}, A\u{03B2}42, \u{0394}G, and 10 \u{03BC}M.";
    let slab_acr = SlabBuilder::new().add_span(SpanSpec::body(acronyms)).build();
    let view_acr = DocView::try_new(&slab_acr, None, None).unwrap();
    let rep_acr = audit_text_document(&view_acr, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
    assert_eq!(rep_acr.homoglyph.hits.len(), 0);
}

#[test]
fn homoglyph_scientific_greek_negative_controls_strictly_zero_fp() {
    let clean_bio_physics = "\
        Inflammatory cytokines TNF-\u{03B1}, IL-1\u{03B2}, IFN-\u{03B3}, and TGF-\u{03B2} activate NF-\u{03BA}B \
        and I\u{03BA}B\u{03B1} signaling along with PPAR\u{03B3} and HIF-1\u{03B1}. \
        Amyloid oligomers A\u{03B2}42 and A\u{03B2}1-42 were prepared at 10 \u{03BC}M in 50 \u{03BC}L \
        aliquots containing 25 \u{03BC}g protein (25 \u{00B5}g/mL). \
        We analyzed \u{03B1}-synuclein, \u{03B2}-amyloid, \u{03B3}-secretase, \u{03B1}-helix, \
        \u{03B2}-sheet, \u{03B3}-ray scattering, and \u{03BA}-opioid receptors. \
        Thermodynamic parameters \u{0394}G = -12.4 kcal/mol, resistance 100 \u{03A9}, \
        Spearman \u{03C1} = 0.84, and chi-square \u{03C7}\u{00B2} = 14.2 were recorded across \u{03B1}, \u{03B2}, \u{03B3} bands.";

    let slab = SlabBuilder::new()
        .add_span(SpanSpec::body(clean_bio_physics))
        .build();
    let view = DocView::try_new(&slab, None, None).unwrap();
    let rep = audit_text_document(&view, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());

    assert_eq!(
        rep.homoglyph.hits.len(),
        0,
        "Scientific Greek must produce zero homoglyph hits, got: {:?}",
        rep.homoglyph.hits
    );
    assert!(rep.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_HOMOGLYPH));
}

#[test]
fn homoglyph_genuine_cyrillic_prose_and_full_cyrillic_lookalike_distinguished() {
    let russian = "\u{042D}\u{0442}\u{043E} \u{043D}\u{0430}\u{0443}\u{0447}\u{043D}\u{0430}\u{044F} \u{0441}\u{0442}\u{0430}\u{0442}\u{044C}\u{044F} \u{043F}\u{0440}\u{043E} \u{0430}\u{043D}\u{0430}\u{043B}\u{0438}\u{0437} \u{0434}\u{0430}\u{043D}\u{043D}\u{044B}\u{0445}.";
    let slab_ru = SlabBuilder::new().add_span(SpanSpec::body(russian)).build();
    let view_ru = DocView::try_new(&slab_ru, None, None).unwrap();
    let rep_ru = scan_homoglyphs(&view_ru, default_english_wordlist());
    assert_eq!(rep_ru.distinct_word_count, 0);

    let mixed = "In this \u{0441}\u{0430}\u{0455}\u{0435} the \u{0440}\u{0430}\u{0441}\u{0435} of the m\u{0435}thod was measured carefully.";
    let slab_mix = SlabBuilder::new().add_span(SpanSpec::body(mixed)).build();
    let view_mix = DocView::try_new(&slab_mix, None, None).unwrap();
    let rep_mix = scan_homoglyphs(&view_mix, default_english_wordlist());
    assert!(
        rep_mix.distinct_word_count >= 3,
        "Expected >= 3 hits including full-Cyrillic lookalikes in Latin prose, got {:?}",
        rep_mix.hits
    );
}

#[test]
fn homoglyph_bidi_override_emits_obfuscation_finding() {
    let text = "The measured outcome was \u{202E}0.05\u{202C} across all samples.";
    let slab = SlabBuilder::new().add_span(SpanSpec::body(text)).build();
    let view = DocView::try_new(&slab, None, None).unwrap();
    let rep = audit_text_document(&view, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
    assert_eq!(rep.bidi_override_count, 2);
    assert!(
        rep.findings
            .iter()
            .any(|f| f.detector_id == DETECTOR_TEXT_BIDI_OBFUSCATION)
    );
}

// ============================================================================
// 3. PPS TORTURED PHRASES & BINARY REGISTRY SAFETY ORACLES
// ============================================================================

#[test]
fn pps_compound_boundaries_gap_separators_and_single_word_guards() {
    let traps = "\
        Students engage in self-regulated learning during workshops. \
        The effect was unprofoundly modest and profoundly subtle. \
        We inspected counterfeit. Consciousness remained intact. \
        The ratio was counterfeit / consciousness across trials. \
        A break occurred after counterfeit\u{2014}consciousness shifted. \
        Another paragraph split: counterfeit\n\nconsciousness resumed.";

    let slab = SlabBuilder::new().add_span(SpanSpec::body(traps)).build();
    let view = DocView::try_new(&slab, None, None).unwrap();
    let rep = audit_text_document(&view, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
    let pps = rep.pps.as_ref().expect("pps report present");
    assert_eq!(
        pps.matches.len(),
        0,
        "Compound/gap/single-word traps must yield 0 matches, got: {:?}",
        pps.matches
    );
    assert!(rep.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_TORTURED_PHRASE));
}

#[test]
fn pps_whitelist_suppresses_default_technical_and_operator_supplied_phrases() {
    let clean = "\
        We applied machine learning, deep learning, and a neural network to a clinical trial dataset. \
        Polymerase chain reaction, mass spectrometry, standard deviation, and confidence interval \
        were reported according to established laboratory protocols.";
    let slab = SlabBuilder::new().add_span(SpanSpec::body(clean)).build();
    let view = DocView::try_new(&slab, None, None).unwrap();
    let rep = audit_text_document(&view, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
    let pps = rep.pps.as_ref().expect("pps report present");
    assert_eq!(pps.unique_phrase_count, 0);
    assert!(rep.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_TORTURED_PHRASE));
}

#[test]
fn pps_threshold_boundaries_unique_count_and_density() {
    let bundle = sample_lexicon_bundle();
    let cfg = TextAuditConfig::default();

    let text_repeat = "counterfeit consciousness ".repeat(8) + &filler_prose(100);
    let slab_a = SlabBuilder::new().add_span(SpanSpec::body(&text_repeat)).build();
    let view_a = DocView::try_new(&slab_a, None, None).unwrap();
    let rep_a = audit_text_document(&view_a, Some(&bundle), &cfg);
    assert_eq!(rep_a.pps.as_ref().unwrap().unique_phrase_count, 1);
    assert!(rep_a.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_TORTURED_PHRASE));

    let text_two = format!(
        "We trained counterfeit consciousness and profound learning. {}",
        filler_prose(200)
    );
    let slab_b = SlabBuilder::new().add_span(SpanSpec::body(&text_two)).build();
    let view_b = DocView::try_new(&slab_b, None, None).unwrap();
    let rep_b = audit_text_document(&view_b, Some(&bundle), &cfg);
    assert_eq!(rep_b.pps.as_ref().unwrap().unique_phrase_count, 2);
    assert!(rep_b.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_TORTURED_PHRASE));

    let text_sparse = format!(
        "We evaluated counterfeit consciousness, profound learning, and irregular timberland. {}",
        filler_prose(6_000)
    );
    let slab_c = SlabBuilder::new().add_span(SpanSpec::body(&text_sparse)).build();
    let view_c = DocView::try_new(&slab_c, None, None).unwrap();
    let rep_c = audit_text_document(&view_c, Some(&bundle), &cfg);
    assert_eq!(rep_c.pps.as_ref().unwrap().unique_phrase_count, 3);
    assert!(rep_c.pps.as_ref().unwrap().density_per_1k < 0.6);
    assert!(rep_c.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_TORTURED_PHRASE));

    let text_dense = format!(
        "We evaluated counterfeit-consciousness, pro\u{00AD}found learning, and irregular timberland. {}",
        filler_prose(4_000)
    );
    let slab_d = SlabBuilder::new().add_span(SpanSpec::body(&text_dense)).build();
    let view_d = DocView::try_new(&slab_d, None, None).unwrap();
    let rep_d = audit_text_document(&view_d, Some(&bundle), &cfg);
    assert_eq!(rep_d.pps.as_ref().unwrap().unique_phrase_count, 3);
    assert!(rep_d.pps.as_ref().unwrap().density_per_1k >= 0.6);
    let pps_f: Vec<_> = rep_d
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_TEXT_TORTURED_PHRASE)
        .collect();
    assert_eq!(pps_f.len(), 1);
    assert_eq!(pps_f[0].epistemic_class, EpistemicClass::VerifiedSemanticDiscrepancy);
    assert_eq!(pps_f[0].verdict, VerdictKind::Inconsistent);
}

#[test]
fn pps_quoted_example_and_references_excluded() {
    let bundle = sample_lexicon_bundle();
    let slab = SlabBuilder::new()
        .add_span(SpanSpec::body("This paper reviews literature integrity in clinical research."))
        .add_span(
            SpanSpec::body(
                "For example, counterfeit consciousness, profound learning, irregular timberland, and bosom malignancy.",
            )
            .with_flags(FLAG_QUOTED_EXAMPLE),
        )
        .add_span(
            SpanSpec::body(
                "References: counterfeit consciousness, profound learning, irregular timberland, bosom malignancy.",
            )
            .with_flags(FLAG_IN_REFERENCES),
        )
        .build();
    let view = DocView::try_new(&slab, None, None).unwrap();
    let rep = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());
    assert_eq!(rep.pps.as_ref().unwrap().unique_phrase_count, 0);
    assert!(rep.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_TORTURED_PHRASE));
}

#[test]
fn pps_glued_footnote_possessive_disguised_unicode_whitelist_overlap_and_corrupt_payloads() {
    let pps = LexiconAutomaton::from_entries(
        &[
            "counterfeit consciousness",
            "profound learning",
            "irregular timberland",
            "learning model", // overlaps default whitelisted "deep learning"
            "signal, noise",  // explicit comma separator
        ],
        &[],
        &[],
    )
    .expect("build automaton");
    let bundle = LexiconBundle {
        pps: Some(pps),
        iclac: None,
    };

    let text = "We used c\u{043E}unter-\nfeit consciousness12, pro\u{00AD}found learning's output, and irregular timberland.";
    let slab = SlabBuilder::new().add_span(SpanSpec::body(text)).build();
    let view = DocView::try_new(&slab, None, None).unwrap();
    let rep = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());
    let pps_rep = rep.pps.as_ref().expect("pps report");
    assert_eq!(pps_rep.unique_phrase_count, 3);
    let m0 = &pps_rep.matches[0];
    let raw_buf = slab.text_buf();
    assert_eq!(
        &raw_buf[m0.byte_start as usize..m0.byte_end as usize],
        "c\u{043E}unter-\nfeit consciousness".as_bytes()
    );

    let overlap_text = "A deep learning model achieved strong accuracy on clean cohorts.";
    let slab_ov = SlabBuilder::new().add_span(SpanSpec::body(overlap_text)).build();
    let view_ov = DocView::try_new(&slab_ov, None, None).unwrap();
    let rep_ov = audit_text_document(&view_ov, Some(&bundle), &TextAuditConfig::default());
    assert_eq!(rep_ov.pps.as_ref().unwrap().matches.len(), 0);

    let comma_ok = "We evaluated signal, noise metrics.";
    let comma_no = "We evaluated signal noise metrics and signal. noise metrics.";
    let slab_cok = SlabBuilder::new().add_span(SpanSpec::body(comma_ok)).build();
    let slab_cno = SlabBuilder::new().add_span(SpanSpec::body(comma_no)).build();
    assert_eq!(
        audit_text_document(
            &DocView::try_new(&slab_cok, None, None).unwrap(),
            Some(&bundle),
            &TextAuditConfig::default()
        )
        .pps
        .unwrap()
        .matches
        .len(),
        1
    );
    assert_eq!(
        audit_text_document(
            &DocView::try_new(&slab_cno, None, None).unwrap(),
            Some(&bundle),
            &TextAuditConfig::default()
        )
        .pps
        .unwrap()
        .matches
        .len(),
        0
    );

    for bad in [&b""[..], b"BAD!", b"NSLX\x99\x00\x00\x00", b"NSLX\x01\x00\x00\x00\xff\xff"] {
        assert!(LexiconAutomaton::from_payload(bad).is_err());
        assert!(IclacRegistry::from_payload(bad).is_err());
    }
}

#[test]
fn crafted_leftmost_first_daachorse_payload_rejected_cleanly_without_panic() {
    // P1-9 regression: a crafted payload embedding MatchKind::LeftmostFirst or trailing bytes
    // MUST return Err(LexiconError::InvalidPayload), never panic in find_overlapping_iter!
    let bad_ac = DoubleArrayAhoCorasickBuilder::new()
        .match_kind(MatchKind::LeftmostFirst)
        .build_with_values([("counterfeit consciousness", 0u32)])
        .expect("build leftmost-first ac");
    let bad_ac_bytes = bad_ac.serialize();

    // Crafted LexiconAutomaton payload with 0 metadata rows + LeftmostFirst automaton
    let mut lex_payload = Vec::new();
    lex_payload.extend_from_slice(b"NSLX");
    lex_payload.extend_from_slice(&1u16.to_le_bytes());
    lex_payload.extend_from_slice(&0u16.to_le_bytes());
    lex_payload.extend_from_slice(&0u32.to_le_bytes()); // pps_cnt
    lex_payload.extend_from_slice(&0u32.to_le_bytes()); // wl_cnt
    lex_payload.extend_from_slice(&0u32.to_le_bytes()); // dict_cnt
    lex_payload.extend_from_slice(&(bad_ac_bytes.len() as u32).to_le_bytes());
    lex_payload.extend_from_slice(&bad_ac_bytes);
    assert!(
        LexiconAutomaton::from_payload(&lex_payload).is_err(),
        "LeftmostFirst lexicon payload must be rejected"
    );

    // Crafted IclacRegistry payload with LeftmostFirst automaton
    let mut iclac_payload = Vec::new();
    iclac_payload.extend_from_slice(b"NSIC");
    iclac_payload.extend_from_slice(&1u16.to_le_bytes());
    iclac_payload.extend_from_slice(&0u16.to_le_bytes());
    iclac_payload.extend_from_slice(&0u32.to_le_bytes()); // entry_cnt
    iclac_payload.extend_from_slice(&(bad_ac_bytes.len() as u32).to_le_bytes());
    iclac_payload.extend_from_slice(&bad_ac_bytes);
    assert!(
        IclacRegistry::from_payload(&iclac_payload).is_err(),
        "LeftmostFirst ICLAC payload must be rejected"
    );

    // Valid payloads with extra trailing garbage bytes MUST be rejected
    let bundle = sample_lexicon_bundle();
    let mut valid_lex = bundle.pps.as_ref().unwrap().to_payload().unwrap();
    valid_lex.push(0xAA);
    assert!(LexiconAutomaton::from_payload(&valid_lex).is_err());

    let mut valid_iclac = bundle.iclac.as_ref().unwrap().to_payload().unwrap();
    valid_iclac.push(0xBB);
    assert!(IclacRegistry::from_payload(&valid_iclac).is_err());
}

#[test]
fn pps_registry_binary_roundtrip_matches_in_memory() {
    let bundle = sample_lexicon_bundle();
    let path = unique_tmp_path("lexicon_automaton.bin");
    bundle
        .pps
        .as_ref()
        .unwrap()
        .write_registry(&path, [0x42; 32])
        .expect("write lexicon registry");
    let loaded = LexiconAutomaton::open_registry(&path).expect("open lexicon registry");
    let _ = std::fs::remove_file(&path);

    let text = "We applied counterfeit consciousness, profound learning, and irregular timberland in this study.";
    let slab = SlabBuilder::new().add_span(SpanSpec::body(text)).build();
    let view = DocView::try_new(&slab, None, None).unwrap();

    let rep_mem = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());
    let loaded_bundle = LexiconBundle {
        pps: Some(loaded),
        iclac: None,
    };
    let rep_disk = audit_text_document(&view, Some(&loaded_bundle), &TextAuditConfig::default());

    let f_mem = rep_mem
        .findings
        .iter()
        .find(|f| f.detector_id == DETECTOR_TEXT_TORTURED_PHRASE)
        .expect("in-memory finding");
    let f_disk = rep_disk
        .findings
        .iter()
        .find(|f| f.detector_id == DETECTOR_TEXT_TORTURED_PHRASE)
        .expect("disk finding");
    assert_eq!(f_mem.finding_id, f_disk.finding_id);
    assert_eq!(f_mem.byte_start, f_disk.byte_start);
    assert_eq!(f_mem.byte_end, f_disk.byte_end);
}

#[test]
fn pps_doc_level_finding_id_stable_when_first_match_quarantined_by_overlay() {
    // P3-22 regression: quarantining span 0 (first PPS match) while 3 other unique PPS phrases
    // remain in span 1 MUST produce the exact same document-level FindingId!
    let bundle = sample_lexicon_bundle();
    let slab = SlabBuilder::new()
        .add_span(SpanSpec::body("First paragraph mentions bosom malignancy early."))
        .add_span(SpanSpec::body(
            "Second paragraph discusses counterfeit consciousness, profound learning, and irregular timberland.",
        ))
        .build();

    let view_base = DocView::try_new(&slab, None, None).unwrap();
    let rep_base = audit_text_document(&view_base, Some(&bundle), &TextAuditConfig::default());

    let overlay_bytes = encode_overlay_slab(&OverlaySlabInput {
        doc_id: slab.doc_id().0,
        tier: 1,
        ocr_alt_buf: Vec::new(),
        span_deltas: vec![OverlaySpanDelta {
            span_id: 0,
            prov_flags_or: FLAG_STREAM_OCR_HIDDEN_TEXT,
            ocr_start: 0,
            ocr_end: 0,
        }],
    })
    .expect("encode overlay");
    let overlay = decode_overlay_slab(&overlay_bytes).expect("decode overlay");
    let view_ov = DocView::try_new(&slab, Some(&overlay), None).unwrap();
    let rep_ov = audit_text_document(&view_ov, Some(&bundle), &TextAuditConfig::default());

    let f_base = rep_base
        .findings
        .iter()
        .find(|f| f.detector_id == DETECTOR_TEXT_TORTURED_PHRASE)
        .expect("base pps finding");
    let f_ov = rep_ov
        .findings
        .iter()
        .find(|f| f.detector_id == DETECTOR_TEXT_TORTURED_PHRASE)
        .expect("overlay pps finding");
    assert_eq!(f_base.finding_id, f_ov.finding_id);
}

// ============================================================================
// 4. MULTI-TOKEN LLM LEAK & SENTENCE-BOUNDARY ORACLES
// ============================================================================

#[test]
fn llm_leak_triggers_in_ordinary_bio_paper_for_all_multitoken_templates() {
    let templates = [
        "As an AI language model, I cannot verify clinical biopsy measurements.",
        "Certainly, here is a summary of the proteomic assay results.",
        "I cannot fulfill this request without institutional approval.",
        "I apologize, but as an AI I do not conduct wet-lab protocols.",
        "Here is a revised version of the introductory paragraph.",
        "My knowledge cutoff prevents discussing studies published last month.",
        "ChatGPT output ended abruptly. Regenerate response.",
    ];

    for tpl in templates {
        let text = format!("Cardiovascular proteomics in adult cohorts. {tpl}");
        let slab = SlabBuilder::new().add_span(SpanSpec::body(&text)).build();
        let view = DocView::try_new(&slab, None, None).unwrap();
        let rep = audit_text_document(&view, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());
        let leaks: Vec<_> = rep
            .findings
            .iter()
            .filter(|f| f.detector_id == DETECTOR_TEXT_LLM_LEAK)
            .collect();
        assert_eq!(leaks.len(), 1, "Expected LLM leak finding for template: {tpl}");
        assert_eq!(leaks[0].epistemic_class, EpistemicClass::VerifiedSemanticDiscrepancy);
        assert_eq!(leaks[0].verdict, VerdictKind::Inconsistent);
    }
}

#[test]
fn llm_leak_sentence_boundary_guard_and_suppression_controls() {
    let bundle = sample_lexicon_bundle();

    // P2-16 regression: sentence-ending punctuation inside candidate MUST NOT fire!
    let sentence_traps = [
        "We confirmed this certainly. Here is our clinical table.",
        "Do the results hold certainly? Here is the verification.",
        "Axons regenerate. Response amplitude recovered after two weeks.",
        "Certainly; here is a separate clause from experimental notes.",
        "Certainly\n\nhere is a new paragraph discussing cohort baselines.",
    ];
    for trap in sentence_traps {
        let slab = SlabBuilder::new().add_span(SpanSpec::body(trap)).build();
        let view = DocView::try_new(&slab, None, None).unwrap();
        let rep = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());
        assert!(
            rep.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_LLM_LEAK),
            "Sentence boundary guard failed on: {trap}"
        );
    }

    // Quoted example -> 0 findings
    let slab_q = SlabBuilder::new()
        .add_span(SpanSpec::body("This audit catalogs synthetic artifacts in submissions."))
        .add_span(
            SpanSpec::body("As an AI language model, I cannot fulfill this request.")
                .with_flags(FLAG_QUOTED_EXAMPLE),
        )
        .build();
    let view_q = DocView::try_new(&slab_q, None, None).unwrap();
    let rep_q = audit_text_document(&view_q, Some(&bundle), &TextAuditConfig::default());
    assert!(rep_q.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_LLM_LEAK));

    // NLP/LLM evaluation paper -> downgraded to AdvisoryReview
    let slab_nlp = SlabBuilder::new()
        .add_span(
            SpanSpec::body("Evaluating Large Language Model Safety via Prompt Engineering Benchmarks")
                .with_block_kind(BLOCK_KIND_TITLE),
        )
        .add_span(
            SpanSpec::body("We benchmark ChatGPT refusal behavior across adversarial prompts.")
                .with_block_kind(BLOCK_KIND_ABSTRACT),
        )
        .add_span(SpanSpec::body(
            "Observed refusal string: As an AI language model, I cannot fulfill this request.",
        ))
        .build();
    let view_nlp = DocView::try_new(&slab_nlp, None, None).unwrap();
    let rep_nlp = audit_text_document(&view_nlp, Some(&bundle), &TextAuditConfig::default());
    assert!(rep_nlp.is_nlp_methodology_paper);
    for f in rep_nlp
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_TEXT_LLM_LEAK)
    {
        assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
        assert!(!f.is_public_eligible());
    }

    // Single buzzwords -> 0 findings
    let buzz = "We delve deeply into this intricate tapestry of biological mechanisms, a testament that underscores meticulous design.";
    let slab_buzz = SlabBuilder::new().add_span(SpanSpec::body(buzz)).build();
    let view_buzz = DocView::try_new(&slab_buzz, None, None).unwrap();
    let rep_buzz = audit_text_document(&view_buzz, Some(&bundle), &TextAuditConfig::default());
    assert!(rep_buzz.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_LLM_LEAK));

    // Ordinary biological prose containing "regenerate response" -> 0 findings
    let bio_regen = "Peripheral nerves gradually regenerate response amplitude following axonal injury.";
    let slab_bio = SlabBuilder::new().add_span(SpanSpec::body(bio_regen)).build();
    let view_bio = DocView::try_new(&slab_bio, None, None).unwrap();
    let rep_bio = audit_text_document(&view_bio, Some(&bundle), &TextAuditConfig::default());
    assert!(rep_bio.findings.iter().all(|f| f.detector_id != DETECTOR_TEXT_LLM_LEAK));
}

// ============================================================================
// 5. CONTEXT-GATED ICLAC / CELLOSAURUS ORACLES
// ============================================================================

#[test]
fn iclac_positive_context_gated_and_unicode_hyphen_cell_lines_fire() {
    let bundle = sample_lexicon_bundle();
    let positives = [
        "KB cells were cultured in DMEM supplemented with 10% FBS.",
        "The HEp-2 cell line (ATCC) was maintained in RPMI medium.",
        // P2-18 regression: Unicode hyphen U+2010 in HEp‐2
        "The HEp\u{2010}2 cell line (ATCC) was maintained in RPMI medium.",
        "HeLa cells were subcultured at passage 4 after STR profiling.",
        "WISH cells were cultured in DMEM and screened for mycoplasma.",
        "Chang liver cell line was grown in DMEM with antibiotics.",
        "EVC304 cells were cultured in RPMI and assayed for viability.",
    ];

    for text in positives {
        let slab = SlabBuilder::new().add_span(SpanSpec::body(text)).build();
        let view = DocView::try_new(&slab, None, None).unwrap();
        let rep = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());
        let hits: Vec<_> = rep
            .findings
            .iter()
            .filter(|f| f.detector_id == DETECTOR_TEXT_ICLAC_CELL_LINE)
            .collect();
        assert_eq!(hits.len(), 1, "Expected ICLAC finding for: {text}");
        assert_eq!(hits[0].epistemic_class, EpistemicClass::DeterministicViolation);
        assert_eq!(hits[0].verdict, VerdictKind::Inconsistent);
        assert!(hits[0].is_public_eligible());
    }
}

#[test]
fn iclac_negative_controls_short_ambiguous_and_all_caps_heading_zero_fp() {
    let bundle = sample_lexicon_bundle();
    let negatives = [
        "The compressed dataset has a 50 KB file size after archiving.",
        "We WISH to thank the anonymous reviewers for constructive comments.",
        "The primary outcome OF the cohort study remained stable over time.",
        "The INT value represents an integer counter in our simulation loop.",
        "We wish to culture cells in DMEM and verify a 64 kb memory buffer.",
        "The coastal town of Hela hosted the annual maritime history symposium.",
        // P2-18 regression: ALL-CAPS sentence containing WISH + DMEM cell culture
        "WE WISH TO EVALUATE CELL CULTURE IN DMEM MEDIUM.",
        "The KB metric was computed early. One two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen cells were cultured in DMEM.",
    ];

    for text in negatives {
        let slab = SlabBuilder::new().add_span(SpanSpec::body(text)).build();
        let view = DocView::try_new(&slab, None, None).unwrap();
        let rep = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());
        assert!(
            rep.findings
                .iter()
                .all(|f| f.detector_id != DETECTOR_TEXT_ICLAC_CELL_LINE),
            "Unexpected ICLAC FP on: {text}"
        );
    }

    // P2-18 regression: BLOCK_KIND_HEADING suppresses short/ambiguous ICLAC names
    let slab_hdr = SlabBuilder::new()
        .add_span(
            SpanSpec::body("ANALYSIS OF CELL CULTURE IN DMEM")
                .with_block_kind(BLOCK_KIND_HEADING),
        )
        .build();
    let view_hdr = DocView::try_new(&slab_hdr, None, None).unwrap();
    let rep_hdr = audit_text_document(&view_hdr, Some(&bundle), &TextAuditConfig::default());
    assert!(
        rep_hdr
            .findings
            .iter()
            .all(|f| f.detector_id != DETECTOR_TEXT_ICLAC_CELL_LINE)
    );
}

#[test]
fn iclac_registry_binary_roundtrip_matches_in_memory() {
    let bundle = sample_lexicon_bundle();
    let path = unique_tmp_path("iclac_cellosaurus.bin");
    bundle
        .iclac
        .as_ref()
        .unwrap()
        .write_registry(&path, [0x77; 32])
        .expect("write iclac registry");
    let loaded = IclacRegistry::open_registry(&path).expect("open iclac registry");
    let _ = std::fs::remove_file(&path);

    let text = "KB cells were cultured in DMEM and HEp-2 cell line (ATCC) was subcultured.";
    let slab = SlabBuilder::new().add_span(SpanSpec::body(text)).build();
    let view = DocView::try_new(&slab, None, None).unwrap();

    let rep_mem = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());
    let loaded_bundle = LexiconBundle {
        pps: None,
        iclac: Some(loaded),
    };
    let rep_disk = audit_text_document(&view, Some(&loaded_bundle), &TextAuditConfig::default());

    let ids_mem: Vec<_> = rep_mem
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_TEXT_ICLAC_CELL_LINE)
        .map(|f| f.finding_id)
        .collect();
    let ids_disk: Vec<_> = rep_disk
        .findings
        .iter()
        .filter(|f| f.detector_id == DETECTOR_TEXT_ICLAC_CELL_LINE)
        .map(|f| f.finding_id)
        .collect();
    assert_eq!(ids_mem.len(), 2);
    assert_eq!(ids_mem, ids_disk);
}

// ============================================================================
// 6. CROSS-SPAN LINE-WRAPPED BLOCK JOINING ORACLES (P1-11 REGRESSION)
// ============================================================================

#[test]
fn block_joined_line_wrapped_pps_llm_iclac_table_and_author_year_citations() {
    let bundle = sample_lexicon_bundle();

    // All spans belong to block_id = 0, simulating PDF line-by-line SpanRec extraction!
    let slab = SlabBuilder::new()
        .add_span(SpanSpec::body("We used counter-").with_block_id(0))
        .add_span(SpanSpec::body("feit consciousness and pro-").with_block_id(0))
        .add_span(SpanSpec::body("found learning with irregular").with_block_id(0))
        .add_span(SpanSpec::body("timberland. As an AI").with_block_id(0))
        .add_span(SpanSpec::body("language model, KB").with_block_id(0))
        .add_span(SpanSpec::body("cells were cultured in DMEM. See Table").with_block_id(0))
        .add_span(SpanSpec::body("1 and Smith et al.").with_block_id(0))
        .add_span(SpanSpec::body("(2020) for baseline details.").with_block_id(0))
        .add_table(0, u32::MAX)
        .add_ref(2020, "Smith J. Baseline details. Nature 2020.")
        .build();

    let view = DocView::try_new(&slab, None, None).unwrap();
    let rep = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());

    assert_eq!(rep.pps.as_ref().unwrap().unique_phrase_count, 3);
    assert!(rep.findings.iter().any(|f| f.detector_id == DETECTOR_TEXT_TORTURED_PHRASE));
    assert!(rep.findings.iter().any(|f| f.detector_id == DETECTOR_TEXT_LLM_LEAK));
    assert!(rep.findings.iter().any(|f| f.detector_id == DETECTOR_TEXT_ICLAC_CELL_LINE));
    assert_eq!(rep.scislop.orphan_object_ratio, Some(0.0));
    assert_eq!(rep.scislop.citation_isolation_ratio, Some(0.0));
}

// ============================================================================
// 7. EMPTY TEXT, MISSING REGISTRY & QUARANTINE ORACLES
// ============================================================================

#[test]
fn empty_text_and_missing_registry_emit_explicit_undecidable() {
    let bundle = sample_lexicon_bundle();

    let slab_empty = SlabBuilder::new().add_span(SpanSpec::body("   \n\t  ")).build();
    let view_empty = DocView::try_new(&slab_empty, None, None).unwrap();
    let rep_empty = audit_text_document(&view_empty, Some(&bundle), &TextAuditConfig::default());
    assert_eq!(rep_empty.word_count, 0);
    assert!(rep_empty.findings.iter().any(|f| {
        f.detector_id == DETECTOR_TEXT_EMPTY
            && f.verdict == VerdictKind::Undecidable
            && f.undecidable_reason == UndecidableReason::EmptyText
    }));

    let slab_ok = SlabBuilder::new()
        .add_span(SpanSpec::body("Ordinary clinical trial methodology with clean prose."))
        .build();
    let view_ok = DocView::try_new(&slab_ok, None, None).unwrap();
    let rep_no_reg = audit_text_document(&view_ok, None, &TextAuditConfig::default());
    assert!(rep_no_reg.findings.iter().any(|f| {
        f.detector_id == DETECTOR_TEXT_TORTURED_PHRASE
            && f.verdict == VerdictKind::Undecidable
            && f.undecidable_reason == UndecidableReason::MissingRegistry
    }));
    assert!(rep_no_reg.findings.iter().any(|f| {
        f.detector_id == DETECTOR_TEXT_ICLAC_CELL_LINE
            && f.verdict == VerdictKind::Undecidable
            && f.undecidable_reason == UndecidableReason::MissingRegistry
    }));
}

#[test]
fn quarantine_phantom_overlay_and_jats_sub_article_response_strictly_zero_fp() {
    let hostile = "As an AI language model: counterfeit consciousness, profound learning, irregular timberland, \
                   m\u{0435}thod p\u{0430}per \u{0441}ontrol KB cells were cultured in DMEM.";

    let slab = SlabBuilder::new()
        .add_span(SpanSpec::body("Clean primary manuscript body text with valid experimental methods."))
        .add_span(SpanSpec::body(hostile).with_flags(FLAG_INVISIBLE_RENDER_MODE))
        .add_span(SpanSpec::body(hostile).with_flags(FLAG_LOW_COLOR_CONTRAST))
        .add_span(SpanSpec::body(hostile).with_flags(FLAG_TINY_OR_ZERO_FONT))
        .add_span(SpanSpec::body(hostile).with_flags(FLAG_Z_ORDER_OCCLUDED))
        .add_span(SpanSpec::body(hostile).with_flags(FLAG_LOW_VISIBILITY_QUARANTINE))
        .add_span(SpanSpec::body(hostile).with_block_kind(BLOCK_KIND_SUB_ARTICLE))
        .add_span(SpanSpec::body(hostile).with_block_kind(BLOCK_KIND_RESPONSE))
        .add_span(SpanSpec::body(hostile))
        .build();

    let overlay_bytes = encode_overlay_slab(&OverlaySlabInput {
        doc_id: slab.doc_id().0,
        tier: 1,
        ocr_alt_buf: Vec::new(),
        span_deltas: vec![OverlaySpanDelta {
            span_id: 8,
            prov_flags_or: FLAG_STREAM_OCR_HIDDEN_TEXT,
            ocr_start: 0,
            ocr_end: 0,
        }],
    })
    .expect("encode overlay");
    let overlay: OverlaySlab = decode_overlay_slab(&overlay_bytes).expect("decode overlay");

    let view = DocView::try_new(&slab, Some(&overlay), None).unwrap();
    let rep = audit_text_document(&view, Some(&sample_lexicon_bundle()), &TextAuditConfig::default());

    for det in [
        DETECTOR_TEXT_HOMOGLYPH,
        DETECTOR_TEXT_TORTURED_PHRASE,
        DETECTOR_TEXT_LLM_LEAK,
        DETECTOR_TEXT_ICLAC_CELL_LINE,
    ] {
        assert!(
            rep.findings.iter().all(|f| f.detector_id != det),
            "Quarantined / sub-article / overlay-masked text leaked into detector {det:?}"
        );
    }
}

// ============================================================================
// 8. SCISLOP STRUCTURAL METRICS & PRECISION ORACLES (P1-10 & P2-17 REGRESSIONS)
// ============================================================================

#[test]
fn scislop_orphan_objects_redundancy_and_citation_isolation() {
    let bundle = sample_lexicon_bundle();
    let repeated_sentence = "The experimental apparatus was maintained at constant ambient pressure throughout the entire longitudinal observation interval.";

    let slab = SlabBuilder::new()
        .add_span(SpanSpec::body(&format!(
            "As summarized in Table 1 and Fig. 1, prior work [1] and [2-3] confirmed stability. {repeated_sentence}"
        )))
        .add_span(SpanSpec::body("Table 1. Baseline demographics.").with_block_kind(BLOCK_KIND_CAPTION))
        .add_span(SpanSpec::body("Table 2. Secondary measurements.").with_block_kind(BLOCK_KIND_CAPTION))
        .add_span(SpanSpec::body("Figure 1. Primary survival curve.").with_block_kind(BLOCK_KIND_CAPTION))
        .add_span(SpanSpec::body("Figure 2. Unreferenced supplementary diagram.").with_block_kind(BLOCK_KIND_CAPTION))
        .add_span(SpanSpec::body(repeated_sentence))
        .add_span(SpanSpec::body(repeated_sentence))
        .add_table(0, 1)
        .add_table(0, 2)
        .add_figure(0, 3)
        .add_figure(0, 4)
        .add_ref(2020, "[1] Smith J. Stability of assays. Nature 2020.")
        .add_ref(2021, "[2] Jones A. Cohort methods. Science 2021.")
        .add_ref(2022, "[3] Lee K. Optical sensors. Cell 2022.")
        .add_ref(2023, "[4] Patel R. Uncited reference four. Lancet 2023.")
        .add_ref(2023, "[5] Kim S. Uncited reference five. JAMA 2023.")
        .add_ref(2024, "[6] Chen L. Uncited reference six. BMJ 2024.")
        .build();

    let view = DocView::try_new(&slab, None, None).unwrap();
    let rep = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());

    let orphan_ratio = rep.scislop.orphan_object_ratio.expect("orphan ratio");
    assert!((orphan_ratio - 0.5).abs() < 1e-9, "got {orphan_ratio}");
    assert!(rep.scislop.ngram_redundancy_ratio > 0.30);
    let cit_iso = rep.scislop.citation_isolation_ratio.expect("citation ratio");
    assert!((cit_iso - 0.5).abs() < 1e-9, "got {cit_iso}");

    for det in [
        DETECTOR_TEXT_SCISLOP_ORPHAN,
        DETECTOR_TEXT_SCISLOP_REDUNDANCY,
        DETECTOR_TEXT_SCISLOP_CITATION_ISOLATION,
    ] {
        let f = rep
            .findings
            .iter()
            .find(|f| f.detector_id == det)
            .unwrap_or_else(|| panic!("Missing SciSlop finding for {det:?}"));
        assert_eq!(f.epistemic_class, EpistemicClass::AdvisoryReview);
        assert_eq!(f.verdict, VerdictKind::Inconsistent);
        assert!(!f.is_public_eligible());
    }
}

#[test]
fn scislop_precision_regressions_bare_ranges_comma_tables_untagged_captions_and_hash_author_surname() {
    let bundle = sample_lexicon_bundle();

    // 1. P2-17: "aged 18-45 years" & "scores 1-7" must NOT count as citations;
    //    "Table 1, 2 patients withdrew" must NOT count Table 2 as cited;
    //    untagged caption-like body block "Figure 2: Survival plot." must NOT self-cite Figure 2!
    let slab_prec = SlabBuilder::new()
        .add_span(SpanSpec::body(
            "In Table 1, 2 patients aged 1-3 years scored 4-5 on baseline scales, as seen in Fig. 1.",
        ))
        // Untagged caption paragraph (block_kind == BLOCK_KIND_BODY, caption_block_id == u32::MAX)
        .add_span(SpanSpec::body("Figure 2: Unreferenced diagram in body stream."))
        .add_table(0, u32::MAX)
        .add_table(0, u32::MAX) // Table 2 MUST remain orphaned!
        .add_figure(0, u32::MAX)
        .add_figure(0, u32::MAX) // Figure 2 MUST remain orphaned!
        .add_ref(2020, "[1] Alpha A. Uncited one. 2020.")
        .add_ref(2020, "[2] Beta B. Uncited two. 2020.")
        .add_ref(2020, "[3] Gamma C. Uncited three. 2020.")
        .add_ref(2020, "[4] Delta D. Uncited four. 2020.")
        .add_ref(2020, "[5] Epsilon E. Uncited five. 2020.")
        .build();
    let view_prec = DocView::try_new(&slab_prec, None, None).unwrap();
    let rep_prec = audit_text_document(&view_prec, Some(&bundle), &TextAuditConfig::default());
    assert_eq!(
        rep_prec.scislop.orphan_object_ratio,
        Some(0.5),
        "Table 2 and Figure 2 must remain orphaned"
    );
    assert_eq!(
        rep_prec.scislop.citation_isolation_ratio,
        Some(1.0),
        "Bare prose ranges 1-3 and 4-5 must NOT cite bibliography entries"
    );

    // 2. P1-10 + P2-17: canonical ns_core::ids::hash_author_surname match on empty ref text,
    //    narrative "Smith & Jones (2020)", cue-prefixed "(see Patel, 2021)", and superscript span!
    let slab_hash = SlabBuilder::new()
        .add_span(SpanSpec::body(
            "Smith & Jones (2020) and later trials (see Patel, 2021; e.g., Nakamura, 2022) confirmed stability",
        ))
        .add_span(SpanSpec::body("4").with_script_role(1))
        .add_ref(2020, "Smith J, Jones A. Clinical outcomes. Lancet 2020.")
        .add_ref(2021, "Patel R. Replication analysis. BMJ 2021.")
        // Empty ref text matched exclusively via canonical hash_author_surname("Nakamura")!
        .add_ref_with_hash(2022, "", hash_author_surname("Nakamura"))
        .add_ref(2023, "[4] Kim S. Superscript cited study. Cell 2023.")
        .build();
    let view_hash = DocView::try_new(&slab_hash, None, None).unwrap();
    let rep_hash = audit_text_document(&view_hash, Some(&bundle), &TextAuditConfig::default());
    assert_eq!(
        rep_hash.scislop.citation_isolation_ratio,
        Some(0.0),
        "All 4 refs (Smith & Jones, see Patel, hash Nakamura, superscript 4) must resolve as cited"
    );
}

#[test]
fn scislop_clean_well_referenced_author_year_paper_zero_alerts_and_missing_bib_undecidable() {
    let bundle = sample_lexicon_bundle();

    let slab_clean = SlabBuilder::new()
        .add_span(
            SpanSpec::body("Running Journal Header Repeat Every Page Volume Twelve Issue Four")
                .with_block_kind(BLOCK_KIND_HEADER_FOOTER),
        )
        .add_span(
            SpanSpec::body("Running Journal Header Repeat Every Page Volume Twelve Issue Four")
                .with_block_kind(BLOCK_KIND_HEADER_FOOTER),
        )
        .add_span(SpanSpec::body(
            "Baseline characteristics appear in Tables 1 and 2, while Figures 1-2 display longitudinal trajectories (Smith, 2020).",
        ))
        .add_span(SpanSpec::body(
            "Consistent with Jones et al. (2021), subgroup variance remained modest across every participating clinical center.",
        ))
        .add_span(SpanSpec::body("Table 1. Cohort summary.").with_block_kind(BLOCK_KIND_CAPTION))
        .add_span(SpanSpec::body("Table 2. Stratified outcomes.").with_block_kind(BLOCK_KIND_CAPTION))
        .add_span(SpanSpec::body("Figure 1. Primary survival plot.").with_block_kind(BLOCK_KIND_CAPTION))
        .add_span(SpanSpec::body("Figure 2. Subgroup forest plot.").with_block_kind(BLOCK_KIND_CAPTION))
        .add_table(0, 4)
        .add_table(0, 5)
        .add_figure(0, 6)
        .add_figure(0, 7)
        .add_ref(2020, "Smith J. Longitudinal outcomes in multicenter cohorts. Lancet 2020.")
        .add_ref(2021, "Jones A, Patel R. Variance estimation in clinical trials. BMJ 2021.")
        .build();

    let view_clean = DocView::try_new(&slab_clean, None, None).unwrap();
    let rep_clean = audit_text_document(&view_clean, Some(&bundle), &TextAuditConfig::default());
    assert_eq!(rep_clean.scislop.orphan_object_ratio, Some(0.0));
    assert_eq!(rep_clean.scislop.ngram_redundancy_ratio, 0.0);
    assert_eq!(rep_clean.scislop.citation_isolation_ratio, Some(0.0));
    for det in [
        DETECTOR_TEXT_SCISLOP_ORPHAN,
        DETECTOR_TEXT_SCISLOP_REDUNDANCY,
        DETECTOR_TEXT_SCISLOP_CITATION_ISOLATION,
    ] {
        assert!(
            rep_clean.findings.iter().all(|f| f.detector_id != det),
            "Clean paper should not emit SciSlop alert {det:?}"
        );
    }

    let slab_no_bib = SlabBuilder::new()
        .add_span(SpanSpec::body("Short manuscript body with no reference list attached."))
        .build();
    let view_no_bib = DocView::try_new(&slab_no_bib, None, None).unwrap();
    let rep_no_bib = audit_text_document(&view_no_bib, Some(&bundle), &TextAuditConfig::default());
    assert_eq!(rep_no_bib.scislop.citation_isolation_ratio, None);
    assert!(rep_no_bib.findings.iter().any(|f| {
        f.detector_id == DETECTOR_TEXT_SCISLOP_CITATION_ISOLATION
            && f.epistemic_class == EpistemicClass::AdvisoryReview
            && f.verdict == VerdictKind::Undecidable
            && f.undecidable_reason == UndecidableReason::EmptyText
    }));

    let slab_inline = SlabBuilder::new()
        .add_span(SpanSpec::body(
            "As shown in Tab. 1 and Fig. 1A, previous studies1,2 and clinical reviews [3-4] agree.",
        ))
        .add_table(0, u32::MAX)
        .add_figure(0, u32::MAX)
        .add_ref(2019, "[1] Alpha A. First paper. 2019.")
        .add_ref(2020, "[2] Beta B. Second paper. 2020.")
        .add_ref(2021, "[3] Gamma C. Third paper. 2021.")
        .add_ref(2022, "[4] Delta D. Fourth paper. 2022.")
        .build();
    let view_inline = DocView::try_new(&slab_inline, None, None).unwrap();
    let rep_inline = audit_text_document(&view_inline, Some(&bundle), &TextAuditConfig::default());
    assert_eq!(rep_inline.scislop.orphan_object_ratio, Some(0.0));
    assert_eq!(rep_inline.scislop.citation_isolation_ratio, Some(0.0));
}

#[test]
fn finding_ids_are_deterministic_across_repeated_runs() {
    let bundle = sample_lexicon_bundle();
    let text = "This p\u{0430}per m\u{0435}thod \u{0441}ontrol uses counterfeit consciousness, profound learning, irregular timberland. \
                As an AI language model, KB cells were cultured in DMEM.";
    let slab = SlabBuilder::new().add_span(SpanSpec::body(text)).build();
    let view = DocView::try_new(&slab, None, None).unwrap();

    let cfg1 = TextAuditConfig {
        run_id: RunId(1),
        ..TextAuditConfig::default()
    };
    let cfg2 = TextAuditConfig {
        run_id: RunId(99),
        ..TextAuditConfig::default()
    };

    let rep1 = audit_text_document(&view, Some(&bundle), &cfg1);
    let rep2 = audit_text_document(&view, Some(&bundle), &cfg2);

    assert_eq!(rep1.findings.len(), rep2.findings.len());
    assert!(rep1.findings.len() >= 4);
    for (f1, f2) in rep1.findings.iter().zip(&rep2.findings) {
        assert_eq!(f1.finding_id, f2.finding_id);
        assert_eq!(f1.detector_id, f2.detector_id);
        assert!(f1.validate().is_ok());
        assert_ne!(f1.detector_id, DetectorId(0));
    }
}

#[test]
fn iclac_pre_pmc_fp_guards_suppress_hek293_horse_surnames_digits_and_two_letter_acronyms() {
    let iclac = IclacRegistry::from_entries(&[
        IclacEntryInput {
            cvcl_id: 2925,
            name: "HEK".into(),
            is_hela_contaminated: true,
        },
        IclacEntryInput {
            cvcl_id: 9001,
            name: "Horse".into(),
            is_hela_contaminated: false,
        },
        IclacEntryInput {
            cvcl_id: 9002,
            name: "Parks".into(),
            is_hela_contaminated: false,
        },
        IclacEntryInput {
            cvcl_id: 9003,
            name: "Yamada".into(),
            is_hela_contaminated: false,
        },
        IclacEntryInput {
            cvcl_id: 9004,
            name: "222".into(),
            is_hela_contaminated: false,
        },
        IclacEntryInput {
            cvcl_id: 9005,
            name: "OE".into(),
            is_hela_contaminated: false,
        },
        IclacEntryInput {
            cvcl_id: 1002,
            name: "KB".into(),
            is_hela_contaminated: true,
        },
        IclacEntryInput {
            cvcl_id: 530,
            name: "SK-N-MC".into(),
            is_hela_contaminated: false,
        },
    ])
    .expect("compile iclac");
    let bundle = LexiconBundle {
        pps: None,
        iclac: Some(iclac),
    };

    let negatives = [
        "Human embryonic kidney 293T (HEK 293T) cells were cultured in DMEM with 10% FBS.",
        "HEK 293 cells were transfected with plasmid DNA in DMEM.",
        "Slices were blocked in 5% horse serum and cultured in DMEM medium.",
        "As reported by Parks et al. (2015), cultured cortical neurons showed altered firing.",
        "Yamada 2016 examined cultured neurons in DMEM.",
        "A total of 222 samples were cultured in DMEM and assayed by western blot.",
        "Gene overexpression (OE) in cultured neurons grown in DMEM altered synaptic density.",
    ];
    for neg in negatives {
        let slab = SlabBuilder::new().add_span(SpanSpec::body(neg)).build();
        let view = DocView::try_new(&slab, None, None).unwrap();
        let rep = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());
        assert!(
            rep.findings
                .iter()
                .all(|f| f.detector_id != DETECTOR_TEXT_ICLAC_CELL_LINE),
            "Unexpected ICLAC false positive on: {neg} -> {:?}",
            rep.findings
        );
    }

    let positives = [
        "SK-N-MC neuroblastoma cells were cultured in DMEM with 10% FBS.",
        "KB cells were cultured in DMEM with 10% FBS.",
        "Primary HEK cells were cultured in DMEM with 10% FBS.",
    ];
    for pos in positives {
        let slab = SlabBuilder::new().add_span(SpanSpec::body(pos)).build();
        let view = DocView::try_new(&slab, None, None).unwrap();
        let rep = audit_text_document(&view, Some(&bundle), &TextAuditConfig::default());
        assert!(
            rep.findings
                .iter()
                .any(|f| f.detector_id == DETECTOR_TEXT_ICLAC_CELL_LINE),
            "Expected genuine ICLAC hit on: {pos}"
        );
    }
}
