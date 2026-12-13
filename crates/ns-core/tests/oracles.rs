//! M0 Direct Oracles (Blackbird Tiers 4–7) for `ns-core`, including all adversarial review regressions.

use std::sync::Arc;
use std::thread;

use ns_core::catalog::{
    CatalogError, CatalogHandle, DetectorRunRecord, DocumentUpsert, FindingFilter, PageErrorRecord,
    RegistryVersionRecord,
};
use ns_core::flags::{
    FLAG_IN_REFERENCES, FLAG_INVISIBLE_RENDER_MODE, FLAG_LOW_VISIBILITY_QUARANTINE,
    FLAG_STREAM_OCR_HIDDEN_TEXT, FLAG_Z_ORDER_OCCLUDED, PHANTOM_QUARANTINE_MASK,
};
use ns_core::ids::{
    AnchorKind, ArxivIdPacked, DetectorId, DocId, FindingId, IssnU32, OrcidU64, PrngEngineId,
    RunId, ScopeKind, ToolProfileId, canonical_doi_hash,
};
use ns_core::number::{Comparator, NUM_FLAG_SCI_NOTATION, ReportedNumber, SourceChannel};
use ns_core::registry::{
    MappedRegistry, PackedDate, RegistryError, RegistryKind, RetractionEntry, write_registry_file,
};
use ns_core::slab::{
    BaseSlabInput, DocView, OverlaySlabInput, OverlaySpanDelta, PageRec, SlabError, SpanRec,
    decode_base_slab, decode_overlay_slab, encode_base_slab, encode_overlay_slab,
};
use ns_core::verdict::{
    CohortSlice, EpistemicClass, FindingRecord, UndecidableReason, VerdictError, VerdictKind,
};

#[test]
fn oracle_reported_number_layout_and_zero_padding() {
    assert_eq!(core::mem::size_of::<ReportedNumber>(), 48);
    assert_eq!(core::mem::align_of::<ReportedNumber>(), 8);

    let a = ReportedNumber::new(
        1,
        2,
        3,
        10,
        15,
        -123_456_789_012_345_678_901_234_567_890_i128,
        2,
        2,
        30,
        Comparator::Exact,
        SourceChannel::RawStreamBuf,
        NUM_FLAG_SCI_NOTATION,
    );
    let b = a;
    assert_eq!(
        a.mantissa_i128(),
        -123_456_789_012_345_678_901_234_567_890_i128
    );
    assert_eq!(bytemuck::bytes_of(&a), bytemuck::bytes_of(&b));
}

#[test]
fn oracle_canonical_secondary_identifiers_and_review_regressions() {
    // Mixed-case prefixes, chained prefixes, balanced SICI parens vs unmatched trailing ')'
    let h1 = canonical_doi_hash("HTTPS://DOI.ORG/10.1038/s41586-024-07000-X.").unwrap();
    let h2 = canonical_doi_hash("Doi: https://dx.doi.org/10.1038/S41586-024-07000-x").unwrap();
    let h3 = canonical_doi_hash("http://dx.doi.org/10.1038%2Fs41586-024-07000-x, ").unwrap();
    assert_eq!(h1, h2);
    assert_eq!(h2, h3);

    // Balanced parentheses in SICI DOI must be preserved, unmatched trailing ')' trimmed
    let sici_a = canonical_doi_hash("10.1007/BF01234567(1)").unwrap();
    let sici_b = canonical_doi_hash("10.1007/BF01234567(1))").unwrap();
    let sici_c = canonical_doi_hash("10.1007/BF01234567(1").unwrap();
    assert_eq!(sici_a, sici_b);
    assert_ne!(sici_a, sici_c);

    // Malformed registrants & whitespace rejected
    assert!(canonical_doi_hash("not-a-doi").is_err());
    assert!(canonical_doi_hash("10...../x").is_err());
    assert!(canonical_doi_hash("10.1000/has space").is_err());

    // ISSN strict hyphen positioning & 'X' check digit
    let issn_x = IssnU32::parse("2434-561X").unwrap();
    let issn_x_lower = IssnU32::parse("2434561x").unwrap();
    assert_eq!(issn_x, issn_x_lower);
    assert!(IssnU32::parse("0378-5955").is_ok());
    assert!(IssnU32::parse("2434-5619").is_err());
    assert!(IssnU32::parse("--24-34-56-1X--").is_err());

    // ORCID strict hyphen positioning, case-insensitive URL, trailing '/'
    let orcid = OrcidU64::parse("HTTPS://ORCID.ORG/0000-0002-1694-233X/").unwrap();
    let orcid2 = OrcidU64::parse("0000-0002-1694-233x").unwrap();
    assert_eq!(orcid, orcid2);
    assert!(OrcidU64::parse("0000-0002-1694-2330").is_err());
    assert!(OrcidU64::parse("00-0000-021694-233X").is_err());

    // arXiv modern + legacy WITH subject class + reject '+', 'v0'
    let modern = ArxivIdPacked::parse("ARXIV:2611.17052V2").unwrap();
    let modern_url = ArxivIdPacked::parse("HTTPS://ARXIV.ORG/PDF/2611.17052v2.PDF").unwrap();
    assert_eq!(modern, modern_url);
    assert_eq!(modern.0 >> 63, 0);

    let legacy_plain = ArxivIdPacked::parse("hep-th/9901001v2").unwrap();
    let legacy_sub = ArxivIdPacked::parse("math.GT/0309136v1").unwrap();
    let legacy_solv = ArxivIdPacked::parse("solv-int/9901001").unwrap();
    assert_eq!(legacy_plain.0 >> 63, 1);
    assert_eq!(legacy_sub.0 >> 63, 1);
    assert_eq!(legacy_solv.0 >> 63, 1);
    assert!(ArxivIdPacked::parse("26+1.+1234").is_err());
    assert!(ArxivIdPacked::parse("2611.17052v0").is_err());
    assert!(ArxivIdPacked::parse("invalid/arxiv").is_err());
}

#[test]
fn oracle_verdict_finding_id_and_distinct_cohort_invariants() {
    let doc_id = DocId::from_raw_bytes(b"synthetic-doc-bytes").0;
    let f1 = FindingId::derive(
        ScopeKind::Document,
        doc_id.0,
        DetectorId(7),
        AnchorKind::TableBinding,
        42,
        1,
    );

    assert_eq!(
        FindingRecord::new(
            f1,
            RunId(1),
            ScopeKind::Document,
            doc_id.0,
            DetectorId(7),
            EpistemicClass::ExactMathImpossibility,
            VerdictKind::Undecidable,
            UndecidableReason::None,
            2,
            65535,
            0,
            [0.0; 4],
            SourceChannel::TextBuf,
            0,
            4,
            vec![],
        ),
        Err(VerdictError::MissingUndecidableReason)
    );

    let consistent_rec = FindingRecord::new(
        f1,
        RunId(1),
        ScopeKind::Document,
        doc_id.0,
        DetectorId(7),
        EpistemicClass::ExactMathImpossibility,
        VerdictKind::Consistent,
        UndecidableReason::None,
        0,
        65535,
        0,
        [0.0; 4],
        SourceChannel::TextBuf,
        0,
        4,
        vec![],
    )
    .unwrap();
    // Consistent verdicts must NEVER be public-eligible accusation dossiers!
    assert!(!consistent_rec.is_public_eligible());

    let inconsistent_rec = FindingRecord::new(
        f1,
        RunId(1),
        ScopeKind::Document,
        doc_id.0,
        DetectorId(7),
        EpistemicClass::ExactMathImpossibility,
        VerdictKind::Inconsistent,
        UndecidableReason::None,
        3,
        65535,
        0,
        [10.0, 20.0, 30.0, 40.0],
        SourceChannel::TextBuf,
        0,
        4,
        vec![1, 2, 3],
    )
    .unwrap();
    assert!(inconsistent_rec.is_public_eligible());

    // CohortSlice MUST reject 200 duplicates of 1 DocId (distinct count == 1)!
    let dup_200 = vec![doc_id; 200];
    assert_eq!(
        CohortSlice::try_new(&dup_200).unwrap_err(),
        VerdictError::TooFewDocs(1)
    );
    let distinct_199: Vec<DocId> = (0..199u128).map(DocId).collect();
    assert_eq!(
        CohortSlice::try_new(&distinct_199).unwrap_err(),
        VerdictError::TooFewDocs(199)
    );
    let distinct_200: Vec<DocId> = (0..200u128).map(DocId).collect();
    assert_eq!(CohortSlice::try_new(&distinct_200).unwrap().as_slice().len(), 200);

    assert!(ToolProfileId::MatplotlibV2_3.stat_defaults().is_verified_open);
    assert!(!ToolProfileId::GraphPadPrism.stat_defaults().is_verified_open);
    assert!(PrngEngineId::NumpyPcg64Ziggurat.is_verified_open());
    assert!(!PrngEngineId::MatlabMt19937ZigguratNormal.is_verified_open());
}

#[test]
fn oracle_slab_roundtrip_overlay_guards_and_zstd_bomb_protection() {
    let (doc_id, content_blake3) = DocId::from_raw_bytes(b"slab-test-doc");
    let make_span = |id: u32, prov_flags: u32, bbox: [f32; 4]| SpanRec {
        span_id: id,
        block_id: 0,
        page_idx: 0,
        byte_start: 0,
        byte_end: 5,
        raw_start: 0,
        raw_end: 5,
        ocr_start: 0,
        ocr_end: 0,
        font_id: 0,
        rgba: 0x0000_00FF,
        prov_flags,
        bbox,
        font_pt: 10.0,
        render_mode: 0,
        script_role: 0,
        _reserved: [0; 2],
    };

    let spans = vec![
        make_span(0, 0, [10.0, 10.0, 100.0, 20.0]),
        make_span(1, FLAG_INVISIBLE_RENDER_MODE, [10.0, 25.0, 100.0, 35.0]),
        make_span(2, FLAG_Z_ORDER_OCCLUDED, [10.0, 40.0, 100.0, 50.0]),
        make_span(3, 0, [10.0, 55.0, 100.0, 65.0]),
        make_span(4, FLAG_IN_REFERENCES, [10.0, 70.0, 100.0, 80.0]),
        make_span(5, FLAG_LOW_VISIBILITY_QUARANTINE, [10.0, 85.0, 100.0, 95.0]),
        make_span(6, 0, [5.0, 5.0, 15.0, 750.0]),
    ];

    let input = BaseSlabInput {
        doc_id: doc_id.0,
        content_blake3,
        text_buf: b"hello world".to_vec(),
        raw_stream_buf: b"hello world".to_vec(),
        pages: vec![PageRec {
            page_idx: 0,
            span_start: 0,
            span_end: spans.len() as u32,
            interval_start: 0,
            interval_end: 0,
            page_flags: 0,
            width_pt: 612.0,
            height_pt: 792.0,
            rotation_deg: 0,
            _reserved: 0,
        }],
        spans,
        numbers: vec![ReportedNumber::new(
            0,
            0,
            u32::MAX,
            0,
            5,
            140,
            -2,
            -2,
            3,
            Comparator::Exact,
            SourceChannel::TextBuf,
            0,
        )],
        ..Default::default()
    };

    let encoded = encode_base_slab(&input).unwrap();
    let decoded = decode_base_slab(&encoded).unwrap();
    assert_eq!(decoded.doc_id(), doc_id);
    assert_eq!(decoded.numbers()[0].mantissa_i128(), 140);

    // Non-dense span_id must be rejected at encode time
    let mut bad_dense = input.clone();
    bad_dense.spans[0].span_id = 99;
    assert!(matches!(
        encode_base_slab(&bad_dense),
        Err(SlabError::CorruptLayout(_))
    ));

    // NaN bbox must be rejected at encode time
    let mut bad_nan = input.clone();
    bad_nan.spans[0].bbox[1] = f32::NAN;
    assert!(matches!(
        encode_base_slab(&bad_nan),
        Err(SlabError::CorruptLayout(_))
    ));

    // Single-bit flip fails CRC32C or zstd
    let mut corrupted = encoded.clone();
    let mid = corrupted.len() / 2;
    corrupted[mid] ^= 0x01;
    assert!(decode_base_slab(&corrupted).is_err());

    // Mismatched overlay doc_id must be rejected by DocView::try_new
    let wrong_overlay = decode_overlay_slab(
        &encode_overlay_slab(&OverlaySlabInput {
            doc_id: doc_id.0.wrapping_add(1),
            tier: 1,
            ocr_alt_buf: Vec::new(),
            span_deltas: Vec::new(),
        })
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        DocView::try_new(&decoded, Some(&wrong_overlay), None),
        Err(SlabError::OverlayDocIdMismatch { .. })
    ));

    // Valid T1 overlay flags span 3 with bit 9
    let overlay = decode_overlay_slab(
        &encode_overlay_slab(&OverlaySlabInput {
            doc_id: doc_id.0,
            tier: 1,
            ocr_alt_buf: b"ocr".to_vec(),
            span_deltas: vec![OverlaySpanDelta {
                span_id: 3,
                prov_flags_or: FLAG_STREAM_OCR_HIDDEN_TEXT,
                ocr_start: 0,
                ocr_end: 3,
            }],
        })
        .unwrap(),
    )
    .unwrap();
    let view = DocView::try_new(&decoded, Some(&overlay), None).unwrap();
    assert_eq!(PHANTOM_QUARANTINE_MASK, 0b0000_0010_0011_1111);
    assert_eq!(view.safe_body_spans(), vec![0, 6]);

    // Inverted and NaN queries return empty cleanly
    assert!(decoded.query_spans_in_bbox(0, [100.0, 10.0, 50.0, 20.0]).is_empty());
    assert!(decoded.query_spans_in_bbox(0, [0.0, f32::NAN, 100.0, 100.0]).is_empty());
    assert_eq!(decoded.query_spans_in_bbox(0, [0.0, 500.0, 20.0, 520.0]), vec![6]);

    // Bounded zstd decompression bomb test (>256 MiB zeros compresses to ~10 KB!)
    let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
    let chunk = vec![0u8; 1024 * 1024];
    for _ in 0..258 {
        std::io::Write::write_all(&mut encoder, &chunk).unwrap();
    }
    let bomb = encoder.finish().unwrap();
    assert!(matches!(
        decode_base_slab(&bomb),
        Err(SlabError::DecompressedCapExceeded)
    ));
}

#[test]
fn oracle_augmented_interval_query_matches_bruteforce_1000_rects() {
    let (doc_id, content_blake3) = DocId::from_raw_bytes(b"interval-1000-rects");
    let mut spans = Vec::with_capacity(1000);
    let mut state: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
    let mut next_f = || -> f32 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        ((state >> 33) as f32) / ((1u64 << 31) as f32)
    };
    for i in 0..1000u32 {
        let x0 = next_f() * 550.0;
        let x1 = x0 + 5.0 + next_f() * 80.0;
        let y0 = next_f() * 750.0;
        let h = if i % 50 == 0 { 400.0 } else { 12.0 + next_f() * 40.0 };
        let y1 = (y0 + h).min(792.0);
        spans.push(SpanRec {
            span_id: i,
            block_id: 0,
            page_idx: 0,
            byte_start: 0,
            byte_end: 1,
            raw_start: 0,
            raw_end: 1,
            ocr_start: 0,
            ocr_end: 0,
            font_id: 0,
            rgba: 0,
            prov_flags: 0,
            bbox: [x0, y0, x1, y1],
            font_pt: 10.0,
            render_mode: 0,
            script_role: 0,
            _reserved: [0; 2],
        });
    }
    let input = BaseSlabInput {
        doc_id: doc_id.0,
        content_blake3,
        text_buf: b"x".to_vec(),
        raw_stream_buf: b"x".to_vec(),
        pages: vec![PageRec {
            page_idx: 0,
            span_start: 0,
            span_end: 1000,
            interval_start: 0,
            interval_end: 0,
            page_flags: 0,
            width_pt: 612.0,
            height_pt: 792.0,
            rotation_deg: 0,
            _reserved: 0,
        }],
        spans: spans.clone(),
        ..Default::default()
    };
    let slab = decode_base_slab(&encode_base_slab(&input).unwrap()).unwrap();

    for _ in 0..100 {
        let qx0 = next_f() * 500.0;
        let qy0 = next_f() * 700.0;
        let q = [qx0, qy0, qx0 + 90.0, qy0 + 90.0];
        let mut expected: Vec<u32> = spans
            .iter()
            .filter(|s| {
                s.bbox[0] <= q[2] && s.bbox[2] >= q[0] && s.bbox[1] <= q[3] && s.bbox[3] >= q[1]
            })
            .map(|s| s.span_id)
            .collect();
        expected.sort_unstable();
        let mut actual = slab.query_spans_in_bbox(0, q);
        actual.sort_unstable();
        assert_eq!(actual, expected);
    }
}

#[test]
fn oracle_catalog_concurrency_apis_lock_and_sticky_collision_error() {
    let dir = std::env::temp_dir().join(format!(
        "ns_core_oracle_{}_{}",
        std::process::id(),
        blake3::hash(b"catalog_oracle_v2").to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("slabs/.tmp")).unwrap();
    let orphan = dir.join("slabs/.tmp/orphan_dead_worker.nsdoc");
    std::fs::write(&orphan, b"partial-junk").unwrap();

    let catalog = Arc::new(CatalogHandle::open(&dir).unwrap());
    assert!(!orphan.exists(), "startup GC must sweep orphaned .tmp files");
    // Second opener must fail cleanly with LockedByAnotherProcess
    assert!(matches!(
        CatalogHandle::open(&dir),
        Err(CatalogError::LockedByAnotherProcess)
    ));

    let run_id = catalog.begin_run(1, 1, [0xAA; 32]).unwrap();
    let (doc_id, blake) = DocId::from_raw_bytes(b"duplicate-pdf-bytes");

    let mut handles = Vec::new();
    for _ in 0..4 {
        let cat = Arc::clone(&catalog);
        handles.push(thread::spawn(move || {
            cat.upsert_document(DocumentUpsert {
                doc_id,
                content_blake3: blake,
                mime_kind: 1,
                ingest_state: 1,
                ir_schema_ver: 1,
                ingest_engine_ver: 1,
                has_supp_files: false,
            })
            .unwrap();
            cat.write_slab_atomic(run_id, doc_id, 0, b"fake-compressed-slab")
                .unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    assert!(catalog.is_ingested(doc_id, 1, 1).unwrap());
    assert!(!catalog.is_ingested(doc_id, 2, 1).unwrap());
    assert_eq!(
        catalog.read_slab_bytes(doc_id, 0).unwrap(),
        b"fake-compressed-slab"
    );

    catalog
        .record_detector_run(DetectorRunRecord {
            doc_id,
            detector_id: DetectorId(1),
            detector_ver: 2,
            config_blake3: [0x55; 32],
            run_id,
        })
        .unwrap();
    assert!(
        catalog
            .is_detector_current(doc_id, DetectorId(1), 2, [0x55; 32])
            .unwrap()
    );
    assert!(
        !catalog
            .is_detector_current(doc_id, DetectorId(1), 3, [0x55; 32])
            .unwrap()
    );

    catalog
        .record_registry_version(RegistryVersionRecord {
            kind: RegistryKind::RetractionIndex,
            source_blake3: [0x77; 32],
            row_count: 75_991,
            reject_count: 3,
            built_unix_ns: 123_456,
        })
        .unwrap();
    assert_eq!(
        catalog
            .get_registry_version(RegistryKind::RetractionIndex)
            .unwrap()
            .unwrap()
            .row_count,
        75_991
    );

    let fid = FindingId::derive(
        ScopeKind::Document,
        doc_id.0,
        DetectorId(1),
        AnchorKind::Span,
        0,
        0,
    );
    let rec_pub = FindingRecord::new(
        fid,
        run_id,
        ScopeKind::Document,
        doc_id.0,
        DetectorId(1),
        EpistemicClass::DeterministicViolation,
        VerdictKind::Inconsistent,
        UndecidableReason::None,
        3,
        65535,
        0,
        [0.0; 4],
        SourceChannel::TextBuf,
        0,
        4,
        vec![9, 9],
    )
    .unwrap();
    let fid_adv = FindingId::derive(
        ScopeKind::Document,
        doc_id.0,
        DetectorId(2),
        AnchorKind::Span,
        0,
        0,
    );
    let rec_adv = FindingRecord::new(
        fid_adv,
        run_id,
        ScopeKind::Document,
        doc_id.0,
        DetectorId(2),
        EpistemicClass::AdvisoryReview,
        VerdictKind::Inconsistent,
        UndecidableReason::None,
        1,
        32000,
        0,
        [0.0; 4],
        SourceChannel::TextBuf,
        0,
        4,
        vec![],
    )
    .unwrap();
    catalog.record_finding(rec_pub).unwrap();
    catalog.record_finding(rec_adv).unwrap();
    catalog
        .record_page_error(PageErrorRecord {
            doc_id,
            page_idx: 2,
            stage: 0,
            failure_code: 42,
            detail: b"truncated stream".to_vec(),
        })
        .unwrap();
    catalog.flush().unwrap();

    assert_eq!(catalog.document_count().unwrap(), 1);
    assert_eq!(catalog.finding_count().unwrap(), 2);
    let pub_only = catalog
        .query_findings(FindingFilter {
            doc_id: Some(doc_id),
            public_only: true,
            latest_per_finding_id: true,
        })
        .unwrap();
    assert_eq!(pub_only.len(), 1);
    assert_eq!(pub_only[0].finding_id, fid);
    assert_eq!(catalog.query_page_errors(doc_id).unwrap().len(), 1);

    // Colliding full BLAKE3 for same DocId MUST surface on flush() (never silently swallowed!)
    let mut bad_blake = blake;
    bad_blake[31] ^= 0xFF;
    catalog
        .upsert_document(DocumentUpsert {
            doc_id,
            content_blake3: bad_blake,
            mime_kind: 1,
            ingest_state: 1,
            ir_schema_ver: 1,
            ingest_engine_ver: 1,
            has_supp_files: false,
        })
        .unwrap();
    assert!(catalog.flush().is_err());

    drop(catalog);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oracle_mmap_registry_header_and_typed_payload_integrity() {
    let dir = std::env::temp_dir().join(format!("ns_core_reg_v2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("retraction_index.bin");

    let entries = vec![
        RetractionEntry {
            doi_hash_lo: 1,
            doi_hash_hi: 2,
            reason_bitmask: 0x05,
            pmid: 12345,
            retraction_date: PackedDate {
                year: 2025,
                month: 8,
                day: 12,
            },
            pub_date: PackedDate {
                year: 2023,
                month: 1,
                day: 0,
            },
            nature: 1,
            source_mask: 1,
            _reserved: [0; 2],
        },
        RetractionEntry {
            doi_hash_lo: 3,
            doi_hash_hi: 4,
            reason_bitmask: 0x09,
            pmid: 67890,
            retraction_date: PackedDate {
                year: 2026,
                month: 1,
                day: 5,
            },
            pub_date: PackedDate {
                year: 2024,
                month: 6,
                day: 1,
            },
            nature: 1,
            source_mask: 1,
            _reserved: [0; 2],
        },
    ];
    write_registry_file(
        &path,
        RegistryKind::RetractionIndex,
        1,
        entries.len() as u64,
        [0x11; 32],
        bytemuck::cast_slice(&entries),
    )
    .unwrap();

    let mapped = MappedRegistry::open(&path, RegistryKind::RetractionIndex).unwrap();
    let typed = mapped.payload_as::<RetractionEntry>().unwrap();
    assert_eq!(typed, entries.as_slice());

    // Tampering with header row_count (bytes 16..24) MUST be caught by combined header+payload BLAKE3!
    let mut raw = std::fs::read(&path).unwrap();
    raw[16] ^= 0x01;
    std::fs::write(&path, &raw).unwrap();
    assert!(matches!(
        MappedRegistry::open(&path, RegistryKind::RetractionIndex),
        Err(RegistryError::ChecksumMismatch)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}
