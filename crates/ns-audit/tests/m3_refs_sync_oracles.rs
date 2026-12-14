//! Wave 3 Milestone M3 Direct Oracles: `ns-audit::sync` & `ns-audit::refs`.
//!
//! Covers:
//! 1. Retraction Watch CSV compiler (quotes, escaped `""`, CRLF, partial dates, O(log N) mmap lookup)
//! 2. `> 0.5%` malformed-row abort oracle (`SyncError::ExcessiveParseRejects`)
//! 3. Hijacked Journal, PPS (CSV/TSV/JSON), ICLAC compilers + offline `sync_registries` + missing registry zero silent skip
//! 4. 4-state temporal retraction sweep (`[T-30d, T+120d, T+800d]`, `submission_date` vs `pub_date`-only, partial dates, `±3`-sentence critique suppression)
//! 5. Local `TcpListener` mock HTTP waterfall (`allow_network=false` 0 sockets, 100 DataCite DOIs 0% FP, `et al.` 3-of-12, consortium, book chapter, East Asian name swaps, HTTP 500/429 -> Undecidable, planted phantom/hijack/compound)
//! 6. Normalized `text_buf` Myers `M2` sneaked-reference detector (sign-verified, permutation-invariant, OCR-tolerant, `OnlineMethodsTruncated` suppression)

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use ns_audit::refs::online::{
    OnlineConfig, OnlineRefOutcome, OnlineRefQuery, authors_match, verify_references_online,
};
use ns_audit::refs::sneaked::{
    DepositedRef, SneakedRefConfig, audit_sneaked_references, detect_online_methods_truncation,
    myers_substring_distance,
};
use ns_audit::refs::{
    DETECTOR_REF_HIJACKED_VENUE, DETECTOR_REF_IDENTIFIER_HIJACK, DETECTOR_REF_PAPER_PHANTOM_HIGH,
    DETECTOR_REF_PHANTOM_SINGLE, DETECTOR_REF_RETRACTION, DETECTOR_REF_SNEAKED_M2, DocDateMetadata,
    RefAuditConfig, RefAuditError, RefContextInput, RefRegistryBundle, RetractionIndex,
    RetractionLookupState, RetractionTemporalStatus, VenueIntegrityIndex, audit_refs_document,
    audit_refs_offline, evaluate_retraction_temporal, extract_host,
};
use ns_audit::sync::{
    FeedSource, SyncConfig, SyncError, compile_hijacked_journals_csv, compile_iclac_table,
    compile_pps_lexicon, compile_retraction_watch_csv, pick_earlier_date, sha256_hex,
    sync_registries,
};
use ns_audit::text::lexicon::{IclacRegistry, LexiconAutomaton};
use ns_core::flags::{BLOCK_KIND_BODY, BLOCK_KIND_REFERENCES, FLAG_IN_REFERENCES};
use ns_core::ids::{DocId, IssnU32, RunId, canonical_doi_hash, hash_author_surname};
use ns_core::registry::{MappedRegistry, PackedDate, RegistryKind, RetractionEntry};
use ns_core::slab::{
    BaseSlabInput, BlockRec, DocView, PageRec, RefEntryRec, SpanRec, decode_base_slab,
    encode_base_slab,
};
use ns_core::verdict::{EpistemicClass, UndecidableReason, VerdictKind};

static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

fn fresh_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ns_m3_oracle_{tag}_{}_{nanos}_{seq}",
        std::process::id()
    ));
    let res = std::fs::create_dir_all(&dir);
    assert!(res.is_ok(), "failed to create temp dir: {res:?}");
    dir
}

// ============================================================================
// Oracle 1: Retraction Watch CSV Compiler + Binary Search Round-Trip
// ============================================================================

#[test]
fn oracle_retraction_watch_csv_compiler_and_binary_search() {
    let dir = fresh_temp_dir("rw_csv");
    let out_bin = dir.join("retraction_index.bin");

    // Mix of CRLF and LF, quoted commas, escaped "", missing DOIs, partial dates, timestamps, EOC.
    let csv = concat!(
        "\u{FEFF}Record ID,Title,Subject,Institution,Journal,Publisher,Country,Author,URLS,ArticleType,RetractionDate,RetractionDOI,RetractionPubMedID,OriginalPaperDate,OriginalPaperDOI,OriginalPaperPubMedID,RetractionNature,Reason,Paywalled,Notes\r\n",
        "1,\"Study on \"\"Cell\"\" Growth, Part 1\",Bio,Inst A,J Bio,Pub A,US,\"Smith, J; Doe, A\",,Research Article,1/15/2021 0:00,10.1000/ret.1,0,2019-06-10,https://doi.org/10.1038/s41586-019-0001-1,31234567,Retraction,\"+Fabrication/Falsification;+Image Manipulation\",No,\r\n",
        "2,\"Partial Year Entry\",Chem,Inst B,J Chem,Pub B,UK,\"Lee, K\",,Research Article,2020,10.1000/ret.2,0,2018-03,10.1016/j.cell.2018.01.002,32345678,Expression of Concern,\"+Concerns/Issues About Data\",No,\n",
        "3,\"Partial Month Entry\",Phys,Inst C,J Phys,Pub C,DE,\"Chen, W\",,Research Article,2022-07,10.1000/ret.3,0,2020,10.1126/science.abc1234,,Retraction,\"+Plagiarism of Article;+Paper Mill\",No,\r\n",
        "4,\"Missing DOI With PMID\",Med,Inst D,J Med,Pub D,US,\"Patel, R\",,Research Article,2021-08-20,10.1000/ret.4,0,2019-01-05,,33456789,Retraction,\"+Fake Peer Review\",No,\n",
        "5,\"Missing Both IDs Gracefully Skipped\",Med,Inst E,J Med,Pub E,US,\"Kim, S\",,Research Article,2021-09-01,,0,2019-01-05,,,Retraction,\"+Error in Data\",No,\n"
    );

    let stats = compile_retraction_watch_csv(csv.as_bytes(), &out_bin);
    assert!(stats.is_ok(), "compile_retraction_watch_csv failed: {stats:?}");
    let Ok(stats) = stats else { return };
    assert_eq!(stats.rows_written, 4);
    assert_eq!(stats.rows_malformed, 0);
    assert_eq!(stats.rows_skipped_no_id, 1);

    // Verify raw MappedRegistry Pod cast + sort invariant
    let mapped = MappedRegistry::open(&out_bin, RegistryKind::RetractionIndex);
    assert!(mapped.is_ok(), "MappedRegistry::open failed: {mapped:?}");
    let Ok(mapped) = mapped else { return };
    let records = mapped.payload_as::<RetractionEntry>();
    assert!(records.is_ok(), "payload_as failed: {records:?}");
    let Ok(records) = records else { return };
    assert_eq!(records.len(), 4);

    // Verify O(log N) binary search via RetractionIndex
    let idx = RetractionIndex::open(&out_bin);
    assert!(idx.is_ok(), "RetractionIndex::open failed: {idx:?}");
    let Ok(idx) = idx else { return };

    let e1 = idx.lookup_doi("10.1038/S41586-019-0001-1.");
    assert!(e1.is_some(), "canonicalized DOI lookup must match");
    let Some(e1) = e1 else { return };
    assert_eq!(e1.retraction_date, PackedDate { year: 2021, month: 1, day: 15 });
    assert_eq!(e1.pub_date, PackedDate { year: 2019, month: 6, day: 10 });
    assert_eq!(e1.pmid, 31234567);
    assert_ne!(e1.reason_bitmask, 0);

    let e2 = idx.lookup_doi("10.1016/j.cell.2018.01.002");
    assert!(e2.is_some());
    let Some(e2) = e2 else { return };
    assert_eq!(e2.retraction_date, PackedDate { year: 2020, month: 0, day: 0 });
    assert_eq!(e2.pub_date, PackedDate { year: 2018, month: 3, day: 0 });

    let e3 = idx.lookup_doi("10.1126/science.abc1234");
    assert!(e3.is_some());
    let Some(e3) = e3 else { return };
    assert_eq!(e3.retraction_date, PackedDate { year: 2022, month: 7, day: 0 });

    let e4 = idx.lookup_pmid(33456789);
    assert!(e4.is_some(), "PMID-only retraction entry must be findable");

    assert!(idx.lookup_doi("10.1038/not-retracted-clean-0000").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 2: > 0.5% Malformed-Row Abort Oracle
// ============================================================================

#[test]
fn oracle_retraction_watch_excessive_parse_rejects_aborts() {
    let dir = fresh_temp_dir("rw_rejects");
    let fail_bin = dir.join("should_not_exist.bin");
    let ok_bin = dir.join("boundary_ok.bin");

    let mut bad_csv = String::from("OriginalPaperDOI,RetractionDate,OriginalPaperDate,RetractionNature,Reason,OriginalPaperPubMedID\n");
    for i in 0..198u32 {
        bad_csv.push_str(&format!(
            "10.1234/valid.{i},2021-01-15,2020-01-01,Retraction,Fabrication,{}\n",
            10000 + i
        ));
    }
    // 2 malformed rows out of 200 = 1.0% > 0.5% -> MUST abort!
    bad_csv.push_str("not-a-valid-doi,2021-01-15,2020-01-01,Retraction,Fabrication,99991\n");
    bad_csv.push_str("also-broken-doi,not-a-date,2020-01-01,Retraction,Fabrication,99992\n");

    let res = compile_retraction_watch_csv(bad_csv.as_bytes(), &fail_bin);
    assert!(
        matches!(res, Err(SyncError::ExcessiveParseRejects { rejected: 2, total: 200, .. })),
        "expected ExcessiveParseRejects for 2/200 (1.0%), got: {res:?}"
    );
    assert!(
        !fail_bin.exists(),
        "aborted compile must NEVER write output binary registry"
    );

    // Boundary: 1 malformed row out of 201 = 0.4975% <= 0.5% -> MUST succeed!
    let mut boundary_csv = String::from("OriginalPaperDOI,RetractionDate,OriginalPaperDate,RetractionNature,Reason,OriginalPaperPubMedID\n");
    for i in 0..200u32 {
        boundary_csv.push_str(&format!(
            "10.1234/ok.{i},2021-01-15,2020-01-01,Retraction,Fabrication,{}\n",
            20000 + i
        ));
    }
    boundary_csv.push_str("bad-doi-single,2021-01-15,2020-01-01,Retraction,Fabrication,99993\n");

    let ok_res = compile_retraction_watch_csv(boundary_csv.as_bytes(), &ok_bin);
    assert!(ok_res.is_ok(), "0.4975% reject rate should succeed: {ok_res:?}");
    let Ok(ok_stats) = ok_res else { return };
    assert_eq!(ok_stats.rows_written, 200);
    assert_eq!(ok_stats.rows_malformed, 1);

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 3: Hijacked Journal + PPS + ICLAC Compilers, Offline Sync, Missing Registry
// ============================================================================

#[test]
fn oracle_all_four_registries_and_missing_registry_zero_silent_skip() {
    // Verify FIPS 180-4 SHA-256 vector for sync manifest integrity
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let dir = fresh_temp_dir("all_four");
    let src_dir = dir.join("sources");
    let reg_dir = dir.join("registries");
    assert!(std::fs::create_dir_all(&src_dir).is_ok());

    // 1. Retraction Watch CSV
    let rw_path = src_dir.join("rw.csv");
    let rw_csv = "OriginalPaperDOI,RetractionDate,OriginalPaperDate,RetractionNature,Reason,OriginalPaperPubMedID\n\
10.1000/ret.alpha,2021-01-15,2019-05-01,Retraction,Image Manipulation,555001\n";
    assert!(std::fs::write(&rw_path, rw_csv).is_ok());

    // 2. Hijacked Journal Checker CSV (valid check-digit ISSNs: 0378-5955, 2049-3630)
    let hj_path = src_dir.join("hijacked.csv");
    let hj_csv = "Journal Name,ISSN,Authentic URL,Hijacked URL,Status\n\
Hearing Research Cloned,0378-5955,https://www.sciencedirect.com/journal/hearing-research,https://hearingresearch-clone.example.org/submit,Hijacked\n\
Archives Des Sciences Fake,2049-3630,https://legit-archives.example.edu,https://fake-archives.example.net,Cloned Domain\n";
    assert!(std::fs::write(&hj_path, hj_csv).is_ok());

    // 3. PPS Tortured Phrases (test JSON, CSV, and TSV variants)
    let pps_json_path = src_dir.join("pps.json");
    let pps_json = r#"[
        {"tortured": "counterfeit consciousness", "original": "artificial intelligence"},
        {"tortured": "bosom malignancy", "original": "breast cancer"},
        {"tortured": "colossal information", "original": "big data"}
    ]"#;
    assert!(std::fs::write(&pps_json_path, pps_json).is_ok());

    let pps_csv_out = reg_dir.join("pps_from_csv.bin");
    let pps_csv = "tortured_phrase,expected_phrase\ncounterfeit consciousness,artificial intelligence\nbosom malignancy,breast cancer\n";
    assert!(compile_pps_lexicon(pps_csv.as_bytes(), &pps_csv_out).is_ok());
    let pps_csv_loaded = LexiconAutomaton::open_registry(&pps_csv_out);
    assert!(pps_csv_loaded.is_ok());
    if let Ok(lex) = pps_csv_loaded {
        assert_eq!(lex.pps_entry_count(), 2);
    }

    // 4. ICLAC / Cellosaurus Misidentified Cell Lines TSV
    let iclac_path = src_dir.join("iclac.tsv");
    let iclac_tsv = "Misidentified Cell Line\tCellosaurus Accession\tContaminating Cell Line\n\
HEp-2\tCVCL_1906\tHeLa\n\
KB\tCVCL_0372\tHeLa\n\
Int-407\tCVCL_1907\tHeLa\n";
    assert!(std::fs::write(&iclac_path, iclac_tsv).is_ok());

    // Also test standalone compilers directly
    let standalone_hj = dir.join("standalone_venue.bin");
    let hj_stats = compile_hijacked_journals_csv(hj_csv.as_bytes(), &standalone_hj);
    assert!(hj_stats.is_ok(), "hijacked compiler failed: {hj_stats:?}");
    let standalone_iclac = dir.join("standalone_iclac.bin");
    assert!(compile_iclac_table(iclac_tsv.as_bytes(), &standalone_iclac).is_ok());
    assert!(IclacRegistry::open_registry(&standalone_iclac).is_ok());

    // Run full offline sync_registries across all 4 feeds
    let sync_cfg = SyncConfig {
        registry_dir: reg_dir.clone(),
        allow_network: false,
        retraction_watch: Some(FeedSource::LocalFile(rw_path)),
        hijacked_journals: Some(FeedSource::LocalFile(hj_path)),
        pps_lexicon: Some(FeedSource::LocalFile(pps_json_path)),
        iclac_table: Some(FeedSource::LocalFile(iclac_path)),
        ..SyncConfig::default()
    };

    let summary = sync_registries(&sync_cfg);
    assert!(summary.is_ok(), "sync_registries offline failed: {summary:?}");
    let Ok(summary) = summary else { return };
    assert!(summary.retraction_index.is_some());
    assert!(summary.venue_integrity.is_some());
    assert!(summary.lexicon_automaton.is_some());
    assert!(summary.iclac_cellosaurus.is_some());
    assert!(summary.manifest_path.exists(), "SHA-256 manifest must be written");

    // Verify all 4 binary registries open cleanly and match exact lookups
    let venue_idx = VenueIntegrityIndex::open(&reg_dir.join("venue_integrity.bin"));
    assert!(venue_idx.is_ok());
    let Ok(venue_idx) = venue_idx else { return };
    let issn = IssnU32::parse("0378-5955");
    assert!(issn.is_ok());
    let Ok(issn) = issn else { return };
    assert!(venue_idx.lookup_issn(issn).is_some());
    assert!(venue_idx.lookup_journal_title("Hearing Research Cloned").is_some());
    assert!(venue_idx.lookup_hijacker_host("https://hearingresearch-clone.example.org/paper/42").is_some());
    assert!(venue_idx.lookup_hijacker_host("https://www.sciencedirect.com/journal/hearing-research").is_none());

    let pps_loaded = LexiconAutomaton::open_registry(&reg_dir.join("lexicon_automaton.bin"));
    assert!(pps_loaded.is_ok());
    if let Ok(lex) = pps_loaded {
        assert_eq!(lex.pps_entry_count(), 3);
    }
    assert!(IclacRegistry::open_registry(&reg_dir.join("iclac_cellosaurus.bin")).is_ok());

    // Verify hijacked-venue finding emission via RefRegistryBundle
    let bundle = RefRegistryBundle::open_dir(&reg_dir, true);
    assert!(bundle.is_ok());
    let Ok(bundle) = bundle else { return };
    let doc_id = DocId(42);
    let ref_item = RefContextInput {
        ref_id: 0,
        doi_hash: 0,
        pmid: 0,
        arxiv_id_packed: 0,
        year: 2023,
        issn: Some(issn),
        venue_title: Some("Hearing Research Cloned".to_owned()),
        url_host: Some("hearingresearch-clone.example.org".to_owned()),
        raw_text: "Doe J. 2023. Hearing Research Cloned.".to_owned(),
        citing_context: String::new(),
        page_idx: 0,
        bbox: [0.0; 4],
        byte_start: 0,
        byte_end: 36,
    };
    let report = audit_refs_offline(
        doc_id,
        &[ref_item],
        &DocDateMetadata::default(),
        &bundle,
        &RefAuditConfig::default(),
    );
    assert!(
        report.findings.iter().any(|f| {
            f.detector_id == DETECTOR_REF_HIJACKED_VENUE
                && f.epistemic_class == EpistemicClass::DeterministicViolation
                && f.verdict == VerdictKind::Inconsistent
        }),
        "exact hijacker-host + ISSN match must emit DeterministicViolation"
    );

    // Authentic host sharing the hijacked journal's ISSN MUST NOT be flagged (0 FP!)
    let legit_ref = RefContextInput {
        ref_id: 1,
        doi_hash: 0,
        pmid: 0,
        arxiv_id_packed: 0,
        year: 2023,
        issn: Some(issn),
        venue_title: Some("Hearing Research".to_owned()),
        url_host: Some("https://www.sciencedirect.com/journal/hearing-research".to_owned()),
        raw_text: "Legit J. 2023. Hearing Research.".to_owned(),
        citing_context: String::new(),
        page_idx: 0,
        bbox: [0.0; 4],
        byte_start: 0,
        byte_end: 32,
    };
    let legit_report = audit_refs_offline(
        doc_id,
        &[legit_ref],
        &DocDateMetadata::default(),
        &bundle,
        &RefAuditConfig::default(),
    );
    assert!(
        legit_report.findings.is_empty(),
        "authentic host for hijacked ISSN must produce 0 findings, got {:?}",
        legit_report.findings
    );

    // Zero Silent Skip: missing registries MUST fail in strict mode AND emit Undecidable(MissingRegistry) in non-strict mode!
    let empty_dir = fresh_temp_dir("empty_regs");
    let strict_err = RefRegistryBundle::open_dir(&empty_dir, true);
    assert!(
        matches!(strict_err, Err(RefAuditError::MissingRegistry(_))),
        "strict mode must return Err(MissingRegistry), got {strict_err:?}"
    );
    let non_strict = RefRegistryBundle::open_dir(&empty_dir, false);
    assert!(non_strict.is_ok());
    let Ok(empty_bundle) = non_strict else { return };
    let missing_report = audit_refs_offline(
        doc_id,
        &[],
        &DocDateMetadata::default(),
        &empty_bundle,
        &RefAuditConfig::default(),
    );
    let missing_reg_findings: Vec<_> = missing_report
        .findings
        .iter()
        .filter(|f| {
            f.verdict == VerdictKind::Undecidable
                && f.undecidable_reason == UndecidableReason::MissingRegistry
        })
        .collect();
    assert!(
        missing_reg_findings.len() >= 2,
        "missing retraction + venue registries must emit explicit Undecidable(MissingRegistry), got {missing_reg_findings:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&empty_dir);
}

// ============================================================================
// Oracle 4: 4-State Temporal Retraction Sweep + Partial Dates + Critique Suppression
// ============================================================================

#[test]
fn oracle_four_state_temporal_retraction_sweep_and_critique_suppression() {
    let dir = fresh_temp_dir("temporal_ret");
    let rw_bin = dir.join("retraction_index.bin");
    let venue_bin = dir.join("venue_integrity.bin");

    let rw_csv = "OriginalPaperDOI,RetractionDate,OriginalPaperDate,RetractionNature,Reason,OriginalPaperPubMedID\n\
10.1000/ret.exact,2021-01-15,2019-06-01,Retraction,Fabrication/Falsification,111001\n\
10.1000/ret.yearonly,2021,2019-06-01,Retraction,Data Manipulation,111002\n";
    assert!(compile_retraction_watch_csv(rw_csv.as_bytes(), &rw_bin).is_ok());
    let hj_csv = "Journal Name,ISSN,Authentic URL,Hijacked URL,Status\n";
    assert!(compile_hijacked_journals_csv(hj_csv.as_bytes(), &venue_bin).is_ok());

    let bundle = RefRegistryBundle::open_dir(&dir, true);
    assert!(bundle.is_ok());
    let Ok(bundle) = bundle else { return };

    let doi_exact = canonical_doi_hash("10.1000/ret.exact");
    let doi_yearonly = canonical_doi_hash("10.1000/ret.yearonly");
    let doi_clean = canonical_doi_hash("10.1000/clean.paper");
    assert!(doi_exact.is_ok() && doi_yearonly.is_ok() && doi_clean.is_ok());
    let (Ok(doi_exact), Ok(doi_yearonly), Ok(doi_clean)) = (doi_exact, doi_yearonly, doi_clean) else {
        return;
    };

    let base_ref = |doi_hash: u128, ctx: &str| RefContextInput {
        ref_id: 1,
        doi_hash,
        pmid: 0,
        arxiv_id_packed: 0,
        year: 2019,
        issn: None,
        venue_title: None,
        url_host: None,
        raw_text: "Smith J. 2019. Example study. 10.1000/ret.exact".to_owned(),
        citing_context: ctx.to_owned(),
        page_idx: 0,
        bbox: [0.0; 4],
        byte_start: 0,
        byte_end: 45,
    };

    let doc_id = DocId(777);
    let cfg = RefAuditConfig::default();

    // Case A: T - 30d (2020-12-16) with submission_date -> PreRetraction, 0 findings!
    let r_pre = audit_refs_offline(
        doc_id,
        &[base_ref(doi_exact, "We follow the protocol of Smith (2019).")],
        &DocDateMetadata {
            submission_date: Some(PackedDate { year: 2020, month: 12, day: 16 }),
            pub_date: Some(PackedDate { year: 2021, month: 6, day: 1 }),
            has_supplementary_files: false,
        },
        &bundle,
        &cfg,
    );
    assert!(r_pre.findings.is_empty(), "T - 30d must emit 0 findings, got {:?}", r_pre.findings);
    assert_eq!(r_pre.ref_results[0].temporal_status, Some(RetractionTemporalStatus::PreRetraction));

    // Case B: T + 120d (2021-05-15) WITH submission_date -> DeterministicViolation!
    let r_confirmed = audit_refs_offline(
        doc_id,
        &[base_ref(doi_exact, "Our model directly relies on the values of Smith (2019).")],
        &DocDateMetadata {
            submission_date: Some(PackedDate { year: 2021, month: 5, day: 15 }),
            pub_date: Some(PackedDate { year: 2021, month: 11, day: 1 }),
            has_supplementary_files: false,
        },
        &bundle,
        &cfg,
    );
    assert_eq!(r_confirmed.findings.len(), 1);
    assert_eq!(r_confirmed.findings[0].detector_id, DETECTOR_REF_RETRACTION);
    assert_eq!(r_confirmed.findings[0].epistemic_class, EpistemicClass::DeterministicViolation);
    assert_eq!(r_confirmed.findings[0].verdict, VerdictKind::Inconsistent);
    assert_eq!(
        r_confirmed.ref_results[0].temporal_status,
        Some(RetractionTemporalStatus::PostRetractionConfirmed)
    );

    // Case C: T + 120d (2021-05-15) WITH pub_date ONLY (no submission_date) -> NEVER fires 90d hard violation!
    let r_pub_120 = audit_refs_offline(
        doc_id,
        &[base_ref(doi_exact, "Our model directly relies on the values of Smith (2019).")],
        &DocDateMetadata {
            submission_date: None,
            pub_date: Some(PackedDate { year: 2021, month: 5, day: 15 }),
            has_supplementary_files: false,
        },
        &bundle,
        &cfg,
    );
    assert!(
        !r_pub_120.findings.iter().any(|f| f.epistemic_class == EpistemicClass::DeterministicViolation),
        "pub_date-only T+120d MUST NEVER fire DeterministicViolation"
    );
    assert!(
        r_pub_120.findings.iter().any(|f| {
            f.verdict == VerdictKind::Undecidable
                && f.undecidable_reason == UndecidableReason::MissingSubmissionDate
                && f.epistemic_class == EpistemicClass::AdvisoryReview
        }),
        "pub_date-only T+120d must downgrade to Undecidable(MissingSubmissionDate)"
    );

    // Case D: T + 800d (2023-03-26) WITH pub_date ONLY -> AdvisoryReview, NEVER DeterministicViolation!
    let r_pub_800 = audit_refs_offline(
        doc_id,
        &[base_ref(doi_exact, "Our model directly relies on the values of Smith (2019).")],
        &DocDateMetadata {
            submission_date: None,
            pub_date: Some(PackedDate { year: 2023, month: 3, day: 26 }),
            has_supplementary_files: false,
        },
        &bundle,
        &cfg,
    );
    assert_eq!(r_pub_800.findings.len(), 1);
    assert_eq!(r_pub_800.findings[0].epistemic_class, EpistemicClass::AdvisoryReview);
    assert_eq!(r_pub_800.findings[0].verdict, VerdictKind::Inconsistent);
    assert!(!r_pub_800.findings[0].is_public_eligible());

    // Case E: ±3-sentence critique context -> suppressed (0 violations!) even at T + 120d with submission_date!
    let r_critique = audit_refs_offline(
        doc_id,
        &[base_ref(
            doi_exact,
            "Prior work by Smith (2019) claimed a 50% gain. However, that study was later retracted for image manipulation. Therefore we exclude its estimates.",
        )],
        &DocDateMetadata {
            submission_date: Some(PackedDate { year: 2021, month: 5, day: 15 }),
            pub_date: Some(PackedDate { year: 2021, month: 11, day: 1 }),
            has_supplementary_files: false,
        },
        &bundle,
        &cfg,
    );
    assert!(
        r_critique.findings.is_empty(),
        "critique citation must be suppressed with 0 violations, got {:?}",
        r_critique.findings
    );
    assert_eq!(
        r_critique.ref_results[0].temporal_status,
        Some(RetractionTemporalStatus::CritiqueCitation)
    );

    // Case F: Partial date granularity (year-only retraction = 2021) + submission 2021-06-01
    // Conservative interval [2021-01-01, 2021-12-31] -> NEVER falsely claims >= 90 days!
    let partial_status = evaluate_retraction_temporal(
        PackedDate { year: 2021, month: 0, day: 0 },
        Some(PackedDate { year: 2021, month: 6, day: 1 }),
        None,
        "We follow Smith (2019).",
    );
    assert_ne!(
        partial_status,
        RetractionTemporalStatus::PostRetractionConfirmed,
        "year-only retraction date must not falsely confirm >=90d in mid-2021"
    );
    // And via audit_refs_offline on `doi_yearonly`: 2021-06-01 -> 0 hard violations; 2022-04-15 -> confirmed!
    let r_yo_mid = audit_refs_offline(
        doc_id,
        &[base_ref(doi_yearonly, "We rely on Smith.")],
        &DocDateMetadata {
            submission_date: Some(PackedDate { year: 2021, month: 6, day: 1 }),
            pub_date: None,
            has_supplementary_files: false,
        },
        &bundle,
        &cfg,
    );
    assert!(r_yo_mid.findings.is_empty());
    let r_yo_late = audit_refs_offline(
        doc_id,
        &[base_ref(doi_yearonly, "We rely on Smith.")],
        &DocDateMetadata {
            submission_date: Some(PackedDate { year: 2022, month: 4, day: 15 }),
            pub_date: None,
            has_supplementary_files: false,
        },
        &bundle,
        &cfg,
    );
    assert_eq!(r_yo_late.findings.len(), 1);
    assert_eq!(r_yo_late.findings[0].epistemic_class, EpistemicClass::DeterministicViolation);

    // Case G: 4-state lookup coverage ({Retracted, CleanIndexed, NoIdentifier})
    let multi = audit_refs_offline(
        doc_id,
        &[
            base_ref(doi_exact, "Relies on Smith."),
            base_ref(doi_clean, "Relies on Clean."),
            base_ref(0, "No identifier ref."),
        ],
        &DocDateMetadata {
            submission_date: Some(PackedDate { year: 2021, month: 5, day: 15 }),
            pub_date: None,
            has_supplementary_files: false,
        },
        &bundle,
        &cfg,
    );
    assert!(matches!(multi.ref_results[0].lookup_state, RetractionLookupState::Retracted(_)));
    assert_eq!(multi.ref_results[1].lookup_state, RetractionLookupState::CleanIndexed);
    assert_eq!(multi.ref_results[2].lookup_state, RetractionLookupState::NoIdentifier);

    // Case H: DocView end-to-end auto-extraction of ±3-sentence critique context from safe_body_spans
    let body_text = "Introduction. Earlier work by Smith (2019) reported unusual results. That paper was later retracted for data fabrication. We do not use it.\nReferences\n1. Smith J (2019). Study. doi:10.1000/ret.exact";
    let ref_off = body_text.find("1. Smith").unwrap_or(0) as u32;
    let body_end = body_text.find("\nReferences").unwrap_or(0) as u32;
    let mut author_hashes = [0u64; 10];
    author_hashes[0] = hash_author_surname("Smith");
    let slab_bytes = encode_base_slab(&BaseSlabInput {
        doc_id: 9001,
        content_blake3: [7u8; 32],
        text_buf: body_text.as_bytes().to_vec(),
        pages: vec![PageRec {
            page_idx: 0,
            span_start: 0,
            span_end: 2,
            interval_start: 0,
            interval_end: 0,
            page_flags: 0,
            width_pt: 612.0,
            height_pt: 792.0,
            rotation_deg: 0,
            _reserved: 0,
        }],
        blocks: vec![
            BlockRec {
                block_id: 0,
                parent_block_id: u32::MAX,
                page_idx: 0,
                byte_start: 0,
                byte_end: body_end,
                bbox: [0.0, 0.0, 600.0, 400.0],
                block_kind: BLOCK_KIND_BODY,
                source_enum: 0,
                _reserved: [0; 2],
            },
            BlockRec {
                block_id: 1,
                parent_block_id: u32::MAX,
                page_idx: 0,
                byte_start: ref_off,
                byte_end: body_text.len() as u32,
                bbox: [0.0, 410.0, 600.0, 700.0],
                block_kind: BLOCK_KIND_REFERENCES,
                source_enum: 0,
                _reserved: [0; 2],
            },
        ],
        spans: vec![
            SpanRec {
                span_id: 0,
                block_id: 0,
                page_idx: 0,
                byte_start: 0,
                byte_end: body_end,
                raw_start: 0,
                raw_end: 0,
                ocr_start: 0,
                ocr_end: 0,
                font_id: 0,
                rgba: 0x000000FF,
                prov_flags: 0,
                bbox: [0.0, 0.0, 600.0, 400.0],
                font_pt: 11.0,
                render_mode: 0,
                script_role: 0,
                _reserved: [0; 2],
            },
            SpanRec {
                span_id: 1,
                block_id: 1,
                page_idx: 0,
                byte_start: ref_off,
                byte_end: body_text.len() as u32,
                raw_start: 0,
                raw_end: 0,
                ocr_start: 0,
                ocr_end: 0,
                font_id: 0,
                rgba: 0x000000FF,
                prov_flags: FLAG_IN_REFERENCES,
                bbox: [0.0, 410.0, 600.0, 700.0],
                font_pt: 10.0,
                render_mode: 0,
                script_role: 0,
                _reserved: [0; 2],
            },
        ],
        refs: vec![RefEntryRec {
            ref_id: 0,
            span_id: 1,
            doi_hash_lo: doi_exact as u64,
            doi_hash_hi: (doi_exact >> 64) as u64,
            arxiv_id_packed: 0,
            author_hashes,
            pmid: 0,
            byte_start: ref_off,
            byte_end: body_text.len() as u32,
            year: 2019,
            author_count: 1,
            et_al: 0,
            ref_flags: 1,
            _reserved: [0; 6],
        }],
        ..BaseSlabInput::default()
    });
    assert!(slab_bytes.is_ok());
    let Ok(slab_bytes) = slab_bytes else { return };
    let base = decode_base_slab(&slab_bytes);
    assert!(base.is_ok());
    let Ok(base) = base else { return };
    let view = DocView::try_new(&base, None, None);
    assert!(view.is_ok());
    let Ok(view) = view else { return };
    let doc_report = audit_refs_document(
        &view,
        &DocDateMetadata {
            submission_date: Some(PackedDate { year: 2021, month: 5, day: 15 }),
            pub_date: None,
            has_supplementary_files: false,
        },
        &bundle,
        &cfg,
    );
    assert!(
        doc_report.findings.is_empty(),
        "DocView auto-extracted ±3-sentence critique must suppress retraction violation, got {:?}",
        doc_report.findings
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 5: Local TcpListener Mock HTTP Waterfall (online.rs)
// ============================================================================

struct MockHttpServer {
    base_url: String,
    request_count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockHttpServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0");
        assert!(listener.is_ok(), "failed to bind ephemeral TcpListener: {listener:?}");
        let Ok(listener) = listener else {
            unreachable!()
        };
        let _ = listener.set_nonblocking(true);
        let addr = listener.local_addr();
        assert!(addr.is_ok());
        let Ok(addr) = addr else {
            unreachable!()
        };
        let base_url = format!("http://{addr}");
        let request_count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let rc_clone = Arc::clone(&request_count);
        let stop_clone = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        rc_clone.fetch_add(1, Ordering::Relaxed);
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req_str.lines().next().unwrap_or("");
                        let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                        let (status, content_type, body) = route_mock_http(path);
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url,
            request_count,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn route_mock_http(path: &str) -> (&'static str, &'static str, String) {
    // 100 valid DataCite DOIs: Crossref returns 404, DataCite returns 200!
    if path.starts_with("/works/10.5281%2Fzenodo.") || path.starts_with("/works/10.5281/zenodo.") {
        return ("404 Not Found", "application/json", r#"{"status":"not-found"}"#.to_owned());
    }
    if let Some(suffix) = path
        .strip_prefix("/dois/10.5281%2Fzenodo.")
        .or_else(|| path.strip_prefix("/dois/10.5281/zenodo."))
    {
        let body = format!(
            r#"{{"data":{{"id":"10.5281/zenodo.{suffix}","attributes":{{"titles":[{{"title":"Open Research Dataset {suffix}"}}],"creators":[{{"name":"Doe, Jane"}}],"publicationYear":2023,"publisher":"Zenodo"}}}}}}"#
        );
        return ("200 OK", "application/json", body);
    }

    // 12-author paper for et al. 3-of-12 asymmetric containment
    if path.contains("10.1038%2Fetal12") || path.contains("10.1038/etal12") {
        let body = r#"{"message":{"title":["Large Scale Genomic Atlas of Signaling"],"author":[{"given":"Alice","family":"Smith"},{"given":"Bob","family":"Jones"},{"given":"Carol","family":"Brown"},{"given":"Dave","family":"Davis"},{"given":"Eve","family":"Miller"},{"given":"Frank","family":"Wilson"},{"given":"Grace","family":"Moore"},{"given":"Henry","family":"Taylor"},{"given":"Iris","family":"Anderson"},{"given":"Jack","family":"Thomas"},{"given":"Kate","family":"Jackson"},{"given":"Leo","family":"White"}],"issued":{"date-parts":[[2022,4,10]]},"container-title":["Nature Genetics"]}}"#;
        return ("200 OK", "application/json", body.to_owned());
    }

    // Consortium author paper (ATLAS Collaboration)
    if path.contains("10.1016%2Fatlas") || path.contains("10.1016/atlas") {
        let body = r#"{"message":{"title":["Observation of a new boson at 125 GeV"],"author":[{"name":"ATLAS Collaboration"}],"issued":{"date-parts":[[2012,9,17]]},"container-title":["Physics Letters B"]}}"#;
        return ("200 OK", "application/json", body.to_owned());
    }

    // East Asian name order swap (Zhang Wei <-> Wei Zhang, Kim Min-ji <-> Min-ji Kim)
    if path.contains("10.1000%2Feastasia") || path.contains("10.1000/eastasia") {
        let body = r#"{"message":{"title":["Catalytic Carbon Reduction Under Ambient Pressure"],"author":[{"given":"Wei","family":"Zhang"},{"given":"Min-ji","family":"Kim"}],"issued":{"date-parts":[[2023,5,1]]},"container-title":["Journal of Catalysis"]}}"#;
        return ("200 OK", "application/json", body.to_owned());
    }

    // Upstream HTTP 500 error -> MUST emit Undecidable, NEVER phantom!
    if path.contains("10.1000%2Ferr500") || path.contains("10.1000/err500") {
        return ("500 Internal Server Error", "text/plain", "upstream failure".to_owned());
    }

    // Upstream HTTP 429 / 503 -> MUST emit Undecidable with identical FindingId!
    if path.contains("10.1000%2Ferr429") || path.contains("10.1000/err429") {
        return ("429 Too Many Requests", "text/plain", "rate limited".to_owned());
    }
    if path.contains("10.1000%2Ferr503") || path.contains("10.1000/err503") {
        return ("503 Service Unavailable", "text/plain", "service unavailable".to_owned());
    }

    // Planted nonexistent phantom DOI -> 404 on BOTH Crossref and DataCite
    if path.contains("10.9999%2Fphantom") || path.contains("10.9999/phantom") {
        return ("404 Not Found", "application/json", r#"{"status":"not-found"}"#.to_owned());
    }

    // Planted DOI Hijack -> DOI resolves to totally unrelated paper!
    if path.contains("10.1000%2Fhijack") || path.contains("10.1000/hijack") {
        let body = r#"{"message":{"title":["Taxonomic Revision of Antarctic Moss Species"],"author":[{"given":"Nils","family":"Lindqvist"},{"given":"Astrid","family":"Bergstrom"}],"issued":{"date-parts":[[2011,2,1]]},"container-title":["Polar Botany"]}}"#;
        return ("200 OK", "application/json", body.to_owned());
    }

    // arXiv Atom XML positive lookup
    if path.starts_with("/api/query?id_list=2301.00001") {
        let body = r#"<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Exact Interval Bounds for Statistical Auditing</title><published>2023-01-05T00:00:00Z</published><author><name>Ada Lovelace</name></author></entry></feed>"#;
        return ("200 OK", "application/atom+xml", body.to_owned());
    }
    // arXiv Atom XML with &amp; entity and multiline whitespace + full-width date digits
    if path.starts_with("/api/query?id_list=2301.00002") {
        let body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><feed xmlns=\"http://www.w3.org/2005/Atom\"><entry><title>Design &amp; Analysis\n  of Models</title><published>\u{FF12}\u{FF10}\u{FF12}\u{FF13}-01-05T00:00:00Z</published><author><name>Grace Hopper</name></author></entry></feed>";
        return ("200 OK", "application/atom+xml", body.to_owned());
    }
    // arXiv Atom XML Error response (<title>Error</title> with no authors)
    if path.starts_with("/api/query?id_list=9999.99999") {
        let body = r#"<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><title>Error</title><summary>incorrect id format</summary></entry></feed>"#;
        return ("200 OK", "application/atom+xml", body.to_owned());
    }

    // HTML 200 OK captive portal (breaks JSON parsing across OpenAlex/S2/Crossref)
    if path.contains("CaptivePortalTrigger") {
        return ("200 OK", "text/html", "<html><body>Captive Portal Login</body></html>".to_owned());
    }

    // OpenAlex positive search match
    if path.contains("Quantum%20Error%20Mitigation") {
        let body = r#"{"results":[{"title":"Quantum Error Mitigation in Near-Term Devices","publication_year":2023,"authorships":[{"author":{"display_name":"Elena Rostova"}}],"primary_location":{"source":{"display_name":"Physical Review X"}}}]}"#;
        return ("200 OK", "application/json", body.to_owned());
    }

    // Mock remote Retraction Watch CSV endpoint for sync_registries HTTP test
    if path == "/feeds/retraction_watch.csv" {
        let body = "OriginalPaperDOI,RetractionDate,OriginalPaperDate,RetractionNature,Reason,OriginalPaperPubMedID\n10.1000/http.ret,2022-05-01,2020-01-01,Retraction,Fabrication,777001\n";
        return ("200 OK", "text/csv", body.to_owned());
    }

    // Planted compound hallucinated title search -> empty results across OpenAlex / S2 / Crossref
    if path.starts_with("/works?search=") {
        return ("200 OK", "application/json", r#"{"results":[]}"#.to_owned());
    }
    if path.starts_with("/graph/v1/paper/search") {
        return ("200 OK", "application/json", r#"{"total":0,"data":[]}"#.to_owned());
    }
    if path.starts_with("/works?query.bibliographic=") {
        return ("200 OK", "application/json", r#"{"message":{"items":[]}}"#.to_owned());
    }

    ("404 Not Found", "application/json", r#"{"error":"unknown route"}"#.to_owned())
}

#[test]
fn oracle_online_waterfall_airgap_datacite_guards_and_planted_phantoms() {
    let server = MockHttpServer::start();
    let doc_id = DocId(12345);

    // 1. Air-gapped default (allow_network = false) MUST make ZERO TCP connections!
    let mut cfg_offline = OnlineConfig::with_base_url(&server.base_url);
    cfg_offline.allow_network = false;
    let offline_query = OnlineRefQuery {
        ref_id: 0,
        raw_citation: "Doe J (2023). Open Research Dataset 1. 10.5281/zenodo.1".to_owned(),
        doi: Some("10.5281/zenodo.1".to_owned()),
        arxiv_id: None,
        title: Some("Open Research Dataset 1".to_owned()),
        authors: vec!["Jane Doe".to_owned()],
        et_al: false,
        year: Some(2023),
        venue: Some("Zenodo".to_owned()),
        isbn: None,
        page_idx: 0,
        bbox: [0.0; 4],
        byte_start: 0,
        byte_end: 50,
    };
    let offline_rep = verify_references_online(doc_id, RunId(1), &[offline_query], &cfg_offline);
    assert_eq!(
        server.request_count.load(Ordering::Relaxed),
        0,
        "allow_network = false MUST NOT open a single TCP connection"
    );
    assert_eq!(offline_rep.outcomes[0], OnlineRefOutcome::NetworkDisabled);
    assert!(offline_rep.findings.iter().any(|f| {
        f.verdict == VerdictKind::Undecidable
            && f.undecidable_reason == UndecidableReason::NetworkLookupFailed
    }));

    // Enable network against local mock TcpListener
    let mut cfg_online = OnlineConfig::with_base_url(&server.base_url);
    cfg_online.allow_network = true;

    // 2. 100 valid DataCite DOIs (Crossref 404 -> DataCite 200) -> 0% FP!
    let datacite_queries: Vec<OnlineRefQuery> = (1..=100u32)
        .map(|i| OnlineRefQuery {
            ref_id: i,
            raw_citation: format!("Doe J (2023). Open Research Dataset {i}. 10.5281/zenodo.{i}"),
            doi: Some(format!("10.5281/zenodo.{i}")),
            arxiv_id: None,
            title: Some(format!("Open Research Dataset {i}")),
            authors: vec!["Doe, Jane".to_owned()],
            et_al: false,
            year: Some(2023),
            venue: Some("Zenodo".to_owned()),
            isbn: None,
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 0,
            byte_end: 40,
        })
        .collect();
    let dc_rep = verify_references_online(doc_id, RunId(2), &datacite_queries, &cfg_online);
    assert!(
        dc_rep.findings.is_empty(),
        "100 valid DataCite DOIs must produce 0% FP, got {} findings",
        dc_rep.findings.len()
    );
    assert!(dc_rep.outcomes.iter().all(|o| matches!(o, OnlineRefOutcome::Verified { .. })));

    // 3. Zero-FP Guards: et al. 3-of-12, ATLAS Collaboration, Book Chapter, East Asian Swap, HTTP 500/429
    let guard_queries = vec![
        // 3a. et al. 3-of-12 asymmetric containment
        OnlineRefQuery {
            ref_id: 201,
            raw_citation: "Smith A, Jones B, Brown C et al. (2022). Large Scale Genomic Atlas of Signaling. 10.1038/etal12".to_owned(),
            doi: Some("10.1038/etal12".to_owned()),
            arxiv_id: None,
            title: Some("Large Scale Genomic Atlas of Signaling".to_owned()),
            authors: vec!["Smith A".to_owned(), "Jones B".to_owned(), "Brown C".to_owned()],
            et_al: true,
            year: Some(2022),
            venue: Some("Nature Genetics".to_owned()),
            isbn: None,
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 0,
            byte_end: 80,
        },
        // 3b. Consortium author
        OnlineRefQuery {
            ref_id: 202,
            raw_citation: "ATLAS Collaboration (2012). Observation of a new boson at 125 GeV. 10.1016/atlas".to_owned(),
            doi: Some("10.1016/atlas".to_owned()),
            arxiv_id: None,
            title: Some("Observation of a new boson at 125 GeV".to_owned()),
            authors: vec!["ATLAS Collaboration".to_owned()],
            et_al: false,
            year: Some(2012),
            venue: Some("Physics Letters B".to_owned()),
            isbn: None,
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 0,
            byte_end: 80,
        },
        // 3c. Book chapter / edited volume (no DOI, not in OpenAlex -> must NOT flag phantom!)
        OnlineRefQuery {
            ref_id: 203,
            raw_citation: "Miller R (2020). Statistical Mechanics of Networks. In: Handbook of Applied Graphs, Eds. J. Clark, pp. 45-82, Springer, ISBN 978-3-030-12345-6.".to_owned(),
            doi: None,
            arxiv_id: None,
            title: Some("Statistical Mechanics of Networks".to_owned()),
            authors: vec!["Miller R".to_owned()],
            et_al: false,
            year: Some(2020),
            venue: Some("Handbook of Applied Graphs".to_owned()),
            isbn: Some("978-3-030-12345-6".to_owned()),
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 0,
            byte_end: 120,
        },
        // 3d. East Asian name order swaps (Zhang Wei <-> Wei Zhang, Kim Min-ji <-> Min-ji Kim)
        OnlineRefQuery {
            ref_id: 204,
            raw_citation: "Zhang Wei, Kim Min-ji (2023). Catalytic Carbon Reduction Under Ambient Pressure. 10.1000/eastasia".to_owned(),
            doi: Some("10.1000/eastasia".to_owned()),
            arxiv_id: None,
            title: Some("Catalytic Carbon Reduction Under Ambient Pressure".to_owned()),
            authors: vec!["Zhang Wei".to_owned(), "Kim Min-ji".to_owned()],
            et_al: false,
            year: Some(2023),
            venue: Some("Journal of Catalysis".to_owned()),
            isbn: None,
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 0,
            byte_end: 90,
        },
        // 3e. Upstream HTTP 500 -> Undecidable (0 hallucination FPs)
        OnlineRefQuery {
            ref_id: 205,
            raw_citation: "Error 500 Ref 10.1000/err500".to_owned(),
            doi: Some("10.1000/err500".to_owned()),
            arxiv_id: None,
            title: Some("Transient Server Failure Paper".to_owned()),
            authors: vec!["Taylor M".to_owned()],
            et_al: false,
            year: Some(2023),
            venue: None,
            isbn: None,
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 0,
            byte_end: 30,
        },
        // 3f. Upstream HTTP 429 -> Undecidable (0 hallucination FPs)
        OnlineRefQuery {
            ref_id: 206,
            raw_citation: "Error 429 Ref 10.1000/err429".to_owned(),
            doi: Some("10.1000/err429".to_owned()),
            arxiv_id: None,
            title: Some("Rate Limited Paper".to_owned()),
            authors: vec!["Wilson K".to_owned()],
            et_al: false,
            year: Some(2023),
            venue: None,
            isbn: None,
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 0,
            byte_end: 30,
        },
        // 3g. arXiv Atom XML verified lookup
        OnlineRefQuery {
            ref_id: 207,
            raw_citation: "Lovelace A (2023). Exact Interval Bounds for Statistical Auditing. arXiv:2301.00001".to_owned(),
            doi: None,
            arxiv_id: Some("2301.00001".to_owned()),
            title: Some("Exact Interval Bounds for Statistical Auditing".to_owned()),
            authors: vec!["Lovelace A".to_owned()],
            et_al: false,
            year: Some(2023),
            venue: Some("arXiv".to_owned()),
            isbn: None,
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 0,
            byte_end: 80,
        },
        // 3h. OpenAlex title search positive match (no DOI/arXiv)
        OnlineRefQuery {
            ref_id: 208,
            raw_citation: "Rostova E (2023). Quantum Error Mitigation in Near-Term Devices. Phys Rev X.".to_owned(),
            doi: None,
            arxiv_id: None,
            title: Some("Quantum Error Mitigation in Near-Term Devices".to_owned()),
            authors: vec!["Rostova E".to_owned()],
            et_al: false,
            year: Some(2023),
            venue: Some("Physical Review X".to_owned()),
            isbn: None,
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 0,
            byte_end: 80,
        },
    ];

    let guard_rep = verify_references_online(doc_id, RunId(3), &guard_queries, &cfg_online);
    assert!(
        !guard_rep.findings.iter().any(|f| f.verdict == VerdictKind::Inconsistent),
        "zero-FP guards + HTTP 500/429 must emit ZERO Inconsistent violations, got {:?}",
        guard_rep.findings
    );
    assert!(matches!(guard_rep.outcomes[0], OnlineRefOutcome::Verified { .. }));
    assert!(matches!(guard_rep.outcomes[1], OnlineRefOutcome::Verified { .. }));
    assert_eq!(guard_rep.outcomes[2], OnlineRefOutcome::ExemptBookChapter);
    assert!(matches!(guard_rep.outcomes[3], OnlineRefOutcome::Verified { .. }));
    assert!(matches!(guard_rep.outcomes[4], OnlineRefOutcome::UpstreamApiError { status: Some(500), .. }));
    assert!(matches!(guard_rep.outcomes[5], OnlineRefOutcome::UpstreamApiError { status: Some(429), .. }));
    assert!(matches!(guard_rep.outcomes[6], OnlineRefOutcome::Verified { .. }));
    assert!(matches!(guard_rep.outcomes[7], OnlineRefOutcome::Verified { .. }));
    assert_eq!(
        guard_rep
            .findings
            .iter()
            .filter(|f| f.verdict == VerdictKind::Undecidable && f.undecidable_reason == UndecidableReason::NetworkLookupFailed)
            .count(),
        2
    );

    // 3i. Verify sync_registries remote HTTP fetch via ureq + airgap rejection
    let http_sync_dir = fresh_temp_dir("http_sync");
    let url_feed = FeedSource::Url(format!("{}/feeds/retraction_watch.csv", server.base_url));
    let denied_sync = sync_registries(&SyncConfig {
        registry_dir: http_sync_dir.clone(),
        allow_network: false,
        retraction_watch: Some(url_feed.clone()),
        hijacked_journals: None,
        pps_lexicon: None,
        iclac_table: None,
        ..SyncConfig::default()
    });
    assert!(matches!(denied_sync, Err(SyncError::NetworkDisabled(_))));

    let ok_sync = sync_registries(&SyncConfig {
        registry_dir: http_sync_dir.clone(),
        allow_network: true,
        retraction_watch: Some(url_feed),
        hijacked_journals: None,
        pps_lexicon: None,
        iclac_table: None,
        ..SyncConfig::default()
    });
    assert!(ok_sync.is_ok(), "HTTP sync_registries failed: {ok_sync:?}");
    let http_idx = RetractionIndex::open(&http_sync_dir.join("retraction_index.bin"));
    assert!(http_idx.is_ok());
    if let Ok(idx) = http_idx {
        assert!(idx.lookup_doi("10.1000/http.ret").is_some());
    }
    let _ = std::fs::remove_dir_all(&http_sync_dir);

    // 4. Planted Faults: nonexistent DOI + DOI hijack + fabricated compound ref -> ALL detected + paper-level DeterministicViolation!
    let fault_queries = vec![
        OnlineRefQuery {
            ref_id: 301,
            raw_citation: "Fabricated A (2024). Imaginary Quantum Cure. 10.9999/phantom.404".to_owned(),
            doi: Some("10.9999/phantom.404".to_owned()),
            arxiv_id: None,
            title: Some("Imaginary Quantum Cure".to_owned()),
            authors: vec!["Fabricated A".to_owned()],
            et_al: false,
            year: Some(2024),
            venue: Some("Fake Med".to_owned()),
            isbn: None,
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 0,
            byte_end: 60,
        },
        OnlineRefQuery {
            ref_id: 302,
            raw_citation: "Vance P, Mercer Q (2024). Deep Neural Oncology Transformers for Clinical Triage. 10.1000/hijack.001".to_owned(),
            doi: Some("10.1000/hijack.001".to_owned()),
            arxiv_id: None,
            title: Some("Deep Neural Oncology Transformers for Clinical Triage".to_owned()),
            authors: vec!["Vance P".to_owned(), "Mercer Q".to_owned()],
            et_al: false,
            year: Some(2024),
            venue: Some("Clinical AI Review".to_owned()),
            isbn: None,
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 60,
            byte_end: 150,
        },
        OnlineRefQuery {
            ref_id: 303,
            raw_citation: "Holloway Z, Vance T (2023). Synthetic Nonexistent Compound Citation Study. J Nowhere 12:1-9.".to_owned(),
            doi: None,
            arxiv_id: None,
            title: Some("Synthetic Nonexistent Compound Citation Study".to_owned()),
            authors: vec!["Holloway Z".to_owned(), "Vance T".to_owned()],
            et_al: false,
            year: Some(2023),
            venue: Some("J Nowhere".to_owned()),
            isbn: None,
            page_idx: 0,
            bbox: [0.0; 4],
            byte_start: 150,
            byte_end: 240,
        },
    ];

    let fault_rep = verify_references_online(doc_id, RunId(4), &fault_queries, &cfg_online);
    assert!(matches!(fault_rep.outcomes[0], OnlineRefOutcome::PhantomNonexistentDoi));
    assert!(matches!(fault_rep.outcomes[1], OnlineRefOutcome::IdentifierHijack { .. }));
    assert!(matches!(fault_rep.outcomes[2], OnlineRefOutcome::PhantomUnverifiedReference));

    assert!(fault_rep.findings.iter().any(|f| f.detector_id == DETECTOR_REF_PHANTOM_SINGLE));
    assert!(fault_rep.findings.iter().any(|f| f.detector_id == DETECTOR_REF_IDENTIFIER_HIJACK));
    assert!(
        fault_rep.findings.iter().any(|f| {
            f.detector_id == DETECTOR_REF_PAPER_PHANTOM_HIGH
                && f.epistemic_class == EpistemicClass::DeterministicViolation
                && f.verdict == VerdictKind::Inconsistent
        }),
        "3 verified-failed academic refs must trigger paper-level DeterministicViolation"
    );
}

// ============================================================================
// Oracle 6: Normalized text_buf Myers M2 Sneaked-Reference Detector
// ============================================================================

#[test]
fn oracle_sneaked_references_myers_m2_sign_permutation_ocr_and_truncation() {
    // 1. Pure Myers bit-parallel substring edit-distance exactness
    assert_eq!(myers_substring_distance(b"catalyst", b"novel catalyst synthesis"), 0);
    assert_eq!(myers_substring_distance(b"catalyst", b"novel catolyst synthesis"), 1);
    assert_eq!(myers_substring_distance(b"catalyst", b"novel catolst synthesis"), 2);
    assert_eq!(myers_substring_distance(b"abcdef", b"zzabxdefzz"), 1);
    assert_eq!(myers_substring_distance(b"abcdef", b"zzabdefzz"), 1);

    let pdf_text = concat!(
        "Introduction\nWe investigate catalytic performance.\n",
        "References\n",
        "1. Nakamura T (2021). Efficient catalytic carbon fixation under mild conditions. J Chem 44: 112-120. doi:10.1000/legit.1\n",
        // OCR-noisy title (2 char errors: "Electrocatalyt1c" and "reduetion")
        "2. Alvarez M (2022). Electrocatalyt1c nitrogen reduetion using copper clusters. Nat Energy 7: 305-314.\n",
        // Extra PDF references NOT deposited in Crossref (must NEVER inflate M2!)
        "3. ExtraPdfAuthorA (2020). Additional discussion paper alpha. J Extra 10: 1-8.\n",
        "4. ExtraPdfAuthorB (2019). Additional discussion paper beta. J Extra 9: 50-60.\n",
        "5. ExtraPdfAuthorC (2018). Additional discussion paper gamma. J Extra 8: 70-80.\n",
    );

    let doc_id = DocId(8888);
    let cfg = SneakedRefConfig::default();

    // 2. Sign verification + OCR-tolerant match:
    // Both deposited refs exist in PDF (one with 2 OCR errors), PDF has 3 extra refs not in Crossref -> M2 MUST be 0!
    let clean_deposited = vec![
        DepositedRef {
            doi: Some("10.1000/legit.1".to_owned()),
            first_author_surname: "Nakamura".to_owned(),
            year: Some(2021),
            title: Some("Efficient catalytic carbon fixation under mild conditions".to_owned()),
            first_page: Some("112".to_owned()),
            volume: Some("44".to_owned()),
        },
        DepositedRef {
            doi: None,
            first_author_surname: "Alvarez".to_owned(),
            year: Some(2022),
            title: Some("Electrocatalytic nitrogen reduction using copper clusters".to_owned()),
            first_page: Some("305".to_owned()),
            volume: Some("7".to_owned()),
        },
    ];
    let clean_rep = audit_sneaked_references(doc_id, RunId(10), pdf_text, &clean_deposited, false, &cfg);
    assert_eq!(
        clean_rep.m2_unmatched_deposited, 0,
        "extra PDF refs must NEVER inflate M2 and <=2 OCR edits must match"
    );
    assert!(clean_rep.findings.is_empty());

    // 3. Planted sneaked Crossref refs absent from PDF -> exact M2 = 3 + permutation invariance!
    let mut planted_deposited = clean_deposited.clone();
    planted_deposited.push(DepositedRef {
        doi: Some("10.1000/sneaked.1".to_owned()),
        first_author_surname: "SneakAuthorOne".to_owned(),
        year: Some(2023),
        title: Some("Completely unrelated citation cartel target paper one".to_owned()),
        first_page: Some("901".to_owned()),
        volume: Some("99".to_owned()),
    });
    planted_deposited.push(DepositedRef {
        doi: Some("10.1000/sneaked.2".to_owned()),
        first_author_surname: "SneakAuthorTwo".to_owned(),
        year: Some(2023),
        title: Some("Completely unrelated citation cartel target paper two".to_owned()),
        first_page: Some("902".to_owned()),
        volume: Some("99".to_owned()),
    });
    planted_deposited.push(DepositedRef {
        doi: None,
        first_author_surname: "SneakAuthorThree".to_owned(),
        year: Some(2024),
        title: Some("Completely unrelated citation cartel target paper three".to_owned()),
        first_page: Some("903".to_owned()),
        volume: Some("100".to_owned()),
    });

    let rep_a = audit_sneaked_references(doc_id, RunId(11), pdf_text, &planted_deposited, false, &cfg);
    assert_eq!(rep_a.m2_unmatched_deposited, 3);
    assert_eq!(rep_a.findings.len(), 1);
    assert_eq!(rep_a.findings[0].detector_id, DETECTOR_REF_SNEAKED_M2);
    assert_eq!(rep_a.findings[0].epistemic_class, EpistemicClass::VerifiedSemanticDiscrepancy);
    assert_eq!(rep_a.findings[0].verdict, VerdictKind::Inconsistent);

    // Metamorphic permutation invariance: reorder Crossref refs arbitrarily -> bit-identical M2, FindingId, witness_blob!
    let permuted = vec![
        planted_deposited[3].clone(),
        planted_deposited[0].clone(),
        planted_deposited[4].clone(),
        planted_deposited[1].clone(),
        planted_deposited[2].clone(),
    ];
    let rep_b = audit_sneaked_references(doc_id, RunId(11), pdf_text, &permuted, false, &cfg);
    assert_eq!(rep_a.m2_unmatched_deposited, rep_b.m2_unmatched_deposited);
    assert_eq!(rep_a.findings.len(), rep_b.findings.len());
    assert_eq!(rep_a.findings[0].finding_id, rep_b.findings[0].finding_id);
    assert_eq!(rep_a.findings[0].witness_blob, rep_b.findings[0].witness_blob);

    // 4. OnlineMethodsTruncated negative control -> suppressed (0 violations!)
    let truncated_pdf = format!(
        "{pdf_text}\nNote: Additional references in Online Methods (References 51–80 available online).\n"
    );
    let rep_trunc = audit_sneaked_references(
        doc_id,
        RunId(12),
        &truncated_pdf,
        &planted_deposited,
        false,
        &cfg,
    );
    assert!(rep_trunc.online_methods_truncated);
    assert!(
        !rep_trunc.findings.iter().any(|f| f.verdict == VerdictKind::Inconsistent),
        "OnlineMethodsTruncated must emit 0 violations, got {:?}",
        rep_trunc.findings
    );
    assert!(rep_trunc.findings.iter().any(|f| {
        f.verdict == VerdictKind::Undecidable
            && f.undecidable_reason == UndecidableReason::OnlineMethodsTruncated
    }));
}

// ============================================================================
// Oracle 7: Adversarial Review Regression Suite (P0-2 through P3-4)
// ============================================================================

#[test]
fn oracle_adversarial_regressions_utf8_reinstatement_sentences_portal_and_myers() {
    // [P0-2] Multi-byte UTF-8 strings MUST NEVER panic on prefix/byte slicing
    assert!(extract_host("张伟").is_none());
    assert!(extract_host("Zürich–2021").is_none());
    assert!(extract_host("中国科学院").is_none());
    assert!(authors_match("张伟", "张伟"));
    assert!(authors_match("中国科学院", "中国科学院"));
    assert!(authors_match("Zürich–2021", "Zurich 2021"));

    // [P2-10] pick_earlier_date prefers exact YYYY-MM-DD over partial YYYY-00-00 of same year
    let partial = PackedDate { year: 2021, month: 0, day: 0 };
    let exact = PackedDate { year: 2021, month: 3, day: 15 };
    assert_eq!(pick_earlier_date(partial, exact), exact);
    assert_eq!(pick_earlier_date(exact, partial), exact);
    assert_eq!(
        pick_earlier_date(PackedDate { year: 2020, month: 0, day: 0 }, exact),
        PackedDate { year: 2020, month: 0, day: 0 }
    );

    // [P1-6] Reinstatement newer than Retraction WINS (0 violations!) & Correction never fires DeterministicViolation
    let dir = fresh_temp_dir("adv_reg");
    let rw_bin = dir.join("retraction_index.bin");
    let venue_bin = dir.join("venue_integrity.bin");
    let rw_csv = concat!(
        "OriginalPaperDOI,RetractionDate,OriginalPaperDate,RetractionNature,Reason,OriginalPaperPubMedID\n",
        "10.1000/reinstated.1,2021-01-15,2019-01-01,Retraction,Error,10101\n",
        "10.1000/reinstated.1,2021-06-01,2019-01-01,Reinstatement,Cleared,10101\n",
        "10.1000/reinstated.2,2021-06-01,2019-01-01,Reinstatement,Cleared,10102\n",
        "10.1000/reinstated.2,2021-01-15,2019-01-01,Retraction,Error,10102\n",
        "10.1000/correction.1,2021-01-15,2019-01-01,Correction,Typo,10103\n",
        "10.1000/ret.etal,2021-01-15,2019-01-01,Retraction,Fabrication,10104\n",
    );
    assert!(compile_retraction_watch_csv(rw_csv.as_bytes(), &rw_bin).is_ok());

    // [P2-8] Multi-row same-ISSN venue table (two hijackers + authentic host on second row)
    let hj_csv = concat!(
        "Journal Name,ISSN,Authentic URL,Hijacked URL,Status\n",
        "Hearing Research Cloned,0378-5955,,https://clone-a.example.org,Hijacked\n",
        "Hearing Research Cloned,0378-5955,https://www.sciencedirect.com/journal/hearing-research,https://clone-b.example.org,Hijacked\n",
    );
    assert!(compile_hijacked_journals_csv(hj_csv.as_bytes(), &venue_bin).is_ok());

    let bundle = RefRegistryBundle::open_dir(&dir, true);
    assert!(bundle.is_ok());
    let Ok(bundle) = bundle else { return };

    let h_rein1 = canonical_doi_hash("10.1000/reinstated.1").unwrap_or(0);
    let h_rein2 = canonical_doi_hash("10.1000/reinstated.2").unwrap_or(0);
    let h_corr = canonical_doi_hash("10.1000/correction.1").unwrap_or(0);
    let h_etal = canonical_doi_hash("10.1000/ret.etal").unwrap_or(0);

    let sub_late = DocDateMetadata {
        submission_date: Some(PackedDate { year: 2022, month: 1, day: 1 }),
        pub_date: None,
        has_supplementary_files: false,
    };
    let make_ref = |id: u32, doi_hash: u128| RefContextInput {
        ref_id: id,
        doi_hash,
        raw_text: "Author A (2019). Study title. 张伟 Zürich–2021 中国科学院.".to_owned(),
        citing_context: "We directly use the results of Author A (2019).".to_owned(),
        ..RefContextInput::default()
    };

    let rep_rein = audit_refs_offline(
        DocId(501),
        &[make_ref(0, h_rein1), make_ref(1, h_rein2)],
        &sub_late,
        &bundle,
        &RefAuditConfig::default(),
    );
    assert!(
        rep_rein.findings.is_empty(),
        "reinstated papers must emit 0 violations, got {:?}",
        rep_rein.findings
    );

    let rep_corr = audit_refs_offline(
        DocId(502),
        &[make_ref(0, h_corr)],
        &sub_late,
        &bundle,
        &RefAuditConfig::default(),
    );
    assert!(
        !rep_corr
            .findings
            .iter()
            .any(|f| f.epistemic_class == EpistemicClass::DeterministicViolation),
        "Correction must NEVER emit DeterministicViolation, got {:?}",
        rep_corr.findings
    );

    // [P2-8] Full equal-ISSN scan suppresses authentic host even when authentic URL is on 2nd row
    let issn = IssnU32::parse("0378-5955");
    assert!(issn.is_ok());
    let Ok(issn) = issn else { return };
    let rep_legit_multi = audit_refs_offline(
        DocId(503),
        &[RefContextInput {
            ref_id: 0,
            issn: Some(issn),
            venue_title: Some("Hearing Research Cloned".to_owned()),
            url_host: Some("https://www.sciencedirect.com/journal/hearing-research".to_owned()),
            raw_text: "Legit study in Hearing Research.".to_owned(),
            ..RefContextInput::default()
        }],
        &DocDateMetadata::default(),
        &bundle,
        &RefAuditConfig::default(),
    );
    assert!(
        rep_legit_multi.findings.is_empty(),
        "authentic host on 2nd ISSN row must suppress venue flag, got {:?}",
        rep_legit_multi.findings
    );

    // [P1-7] DocView: "Smith et al. (2019) was later retracted" + grouped "[1-3]" critique suppression
    let body_text = concat!(
        "Background. Earlier work by Smith et al. (2019) was later retracted for misconduct. ",
        "Similarly, prior reports [1-3] were withdrawn due to fabrication. ",
        "We note multi-byte authors 张伟 and 中国科学院 from Zürich–2021.\n",
        "References\n",
        "1. Smith J et al. (2019). Study A. doi:10.1000/ret.etal\n",
        "2. Jones K (2019). Study B. doi:10.1000/ret.etal\n",
    );
    let ref1_off = body_text.find("1. Smith").unwrap_or(0) as u32;
    let ref2_off = body_text.find("2. Jones").unwrap_or(0) as u32;
    let body_end = body_text.find("\nReferences").unwrap_or(0) as u32;
    let mut ah1 = [0u64; 10];
    ah1[0] = hash_author_surname("Smith");
    let mut ah2 = [0u64; 10];
    ah2[0] = hash_author_surname("Jones");
    let slab_res = encode_base_slab(&BaseSlabInput {
        doc_id: 9002,
        content_blake3: [8u8; 32],
        text_buf: body_text.as_bytes().to_vec(),
        pages: vec![PageRec {
            page_idx: 0,
            span_start: 0,
            span_end: 2,
            interval_start: 0,
            interval_end: 0,
            page_flags: 0,
            width_pt: 612.0,
            height_pt: 792.0,
            rotation_deg: 0,
            _reserved: 0,
        }],
        blocks: vec![
            BlockRec {
                block_id: 0,
                parent_block_id: u32::MAX,
                page_idx: 0,
                byte_start: 0,
                byte_end: body_end,
                bbox: [0.0, 0.0, 600.0, 400.0],
                block_kind: BLOCK_KIND_BODY,
                source_enum: 0,
                _reserved: [0; 2],
            },
            BlockRec {
                block_id: 1,
                parent_block_id: u32::MAX,
                page_idx: 0,
                byte_start: ref1_off,
                byte_end: body_text.len() as u32,
                bbox: [0.0, 410.0, 600.0, 700.0],
                block_kind: BLOCK_KIND_REFERENCES,
                source_enum: 0,
                _reserved: [0; 2],
            },
        ],
        spans: vec![
            SpanRec {
                span_id: 0,
                block_id: 0,
                page_idx: 0,
                byte_start: 0,
                byte_end: body_end,
                raw_start: 0,
                raw_end: 0,
                ocr_start: 0,
                ocr_end: 0,
                font_id: 0,
                rgba: 0x000000FF,
                prov_flags: 0,
                bbox: [0.0, 0.0, 600.0, 400.0],
                font_pt: 11.0,
                render_mode: 0,
                script_role: 0,
                _reserved: [0; 2],
            },
            SpanRec {
                span_id: 1,
                block_id: 1,
                page_idx: 0,
                byte_start: ref1_off,
                byte_end: body_text.len() as u32,
                raw_start: 0,
                raw_end: 0,
                ocr_start: 0,
                ocr_end: 0,
                font_id: 0,
                rgba: 0x000000FF,
                prov_flags: FLAG_IN_REFERENCES,
                bbox: [0.0, 410.0, 600.0, 700.0],
                font_pt: 10.0,
                render_mode: 0,
                script_role: 0,
                _reserved: [0; 2],
            },
        ],
        refs: vec![
            RefEntryRec {
                ref_id: 0,
                span_id: 1,
                doi_hash_lo: h_etal as u64,
                doi_hash_hi: (h_etal >> 64) as u64,
                arxiv_id_packed: 0,
                author_hashes: ah1,
                pmid: 0,
                byte_start: ref1_off,
                byte_end: ref2_off,
                year: 2019,
                author_count: 1,
                et_al: 1,
                ref_flags: 1,
                _reserved: [0; 6],
            },
            RefEntryRec {
                ref_id: 1,
                span_id: 1,
                doi_hash_lo: h_etal as u64,
                doi_hash_hi: (h_etal >> 64) as u64,
                arxiv_id_packed: 0,
                author_hashes: ah2,
                pmid: 0,
                byte_start: ref2_off,
                byte_end: body_text.len() as u32,
                year: 2019,
                author_count: 1,
                et_al: 0,
                ref_flags: 1,
                _reserved: [0; 6],
            },
        ],
        ..BaseSlabInput::default()
    });
    assert!(slab_res.is_ok());
    let Ok(slab_bytes) = slab_res else { return };
    let Ok(base) = decode_base_slab(&slab_bytes) else { return };
    let Ok(view) = DocView::try_new(&base, None, None) else { return };
    let doc_rep = audit_refs_document(&view, &sub_late, &bundle, &RefAuditConfig::default());
    assert!(
        doc_rep.findings.is_empty(),
        "Smith et al. (2019) and grouped [1-3] critique citations must both be suppressed, got {:?}",
        doc_rep.findings
    );

    // [P1-8, P2-7, P3-4, P0-2] Online regressions against local TcpListener
    let server = MockHttpServer::start();
    let mut cfg_online = OnlineConfig::with_base_url(&server.base_url);
    cfg_online.allow_network = true;

    let online_reg_queries = vec![
        // [P1-8] HTML 200 OK captive portal -> Undecidable (NEVER PhantomUnverifiedReference!)
        OnlineRefQuery {
            ref_id: 401,
            raw_citation: "CaptivePortalTrigger study by Smith (2023).".to_owned(),
            title: Some("CaptivePortalTrigger study".to_owned()),
            authors: vec!["Smith A".to_owned()],
            ..OnlineRefQuery::default()
        },
        // [P1-8] q.title == None -> containment against raw_citation matches OpenAlex cleanly!
        OnlineRefQuery {
            ref_id: 402,
            raw_citation: "Rostova E (2023). Quantum Error Mitigation in Near-Term Devices. Phys Rev X.".to_owned(),
            title: None,
            authors: vec!["Rostova E".to_owned()],
            year: Some(2023),
            ..OnlineRefQuery::default()
        },
        // [P2-7 & P0-2] arXiv &amp; entity + full-width date digits (no panic, exact entity decode)
        OnlineRefQuery {
            ref_id: 403,
            raw_citation: "Hopper G (2023). Design & Analysis of Models. arXiv:2301.00002".to_owned(),
            arxiv_id: Some("2301.00002".to_owned()),
            title: Some("Design & Analysis of Models".to_owned()),
            authors: vec!["Hopper G".to_owned()],
            ..OnlineRefQuery::default()
        },
        // [P2-7] arXiv <title>Error</title> with no authors -> NOT verified!
        OnlineRefQuery {
            ref_id: 404,
            raw_citation: "Bad arXiv 9999.99999".to_owned(),
            arxiv_id: Some("9999.99999".to_owned()),
            title: Some("Error".to_owned()),
            authors: vec!["Ghost A".to_owned()],
            ..OnlineRefQuery::default()
        },
        // [P0-2] Multi-byte UTF-8 DOI & authors -> zero panic
        OnlineRefQuery {
            ref_id: 405,
            raw_citation: "张伟 (2021). Zürich–2021 study by 中国科学院.".to_owned(),
            doi: Some("张伟".to_owned()),
            title: Some("Zürich–2021".to_owned()),
            authors: vec!["张伟".to_owned(), "中国科学院".to_owned()],
            ..OnlineRefQuery::default()
        },
    ];
    let reg_rep = verify_references_online(DocId(600), RunId(20), &online_reg_queries, &cfg_online);
    assert!(matches!(reg_rep.outcomes[0], OnlineRefOutcome::UpstreamApiError { status: Some(200), .. }));
    assert!(matches!(reg_rep.outcomes[1], OnlineRefOutcome::Verified { .. }));
    assert!(matches!(reg_rep.outcomes[2], OnlineRefOutcome::Verified { .. }));
    assert_eq!(reg_rep.outcomes[3], OnlineRefOutcome::PhantomUnverifiedReference);

    // [P3-4] FindingId stability across 429 vs 503 transient errors for the same ref_id
    let q429 = OnlineRefQuery {
        ref_id: 700,
        doi: Some("10.1000/err429".to_owned()),
        raw_citation: "Transient ref 10.1000/err429".to_owned(),
        ..OnlineRefQuery::default()
    };
    let q503 = OnlineRefQuery {
        ref_id: 700,
        doi: Some("10.1000/err503".to_owned()),
        raw_citation: "Transient ref 10.1000/err503".to_owned(),
        ..OnlineRefQuery::default()
    };
    let r429 = verify_references_online(DocId(601), RunId(21), &[q429], &cfg_online);
    let r503 = verify_references_online(DocId(601), RunId(22), &[q503], &cfg_online);
    assert_eq!(r429.findings.len(), 1);
    assert_eq!(r503.findings.len(), 1);
    assert_eq!(
        r429.findings[0].finding_id, r503.findings[0].finding_id,
        "transient HTTP 429 vs 503 must produce identical FindingId"
    );

    // [P2-9] SSRF metadata/private IP guard blocks 169.254.169.254
    let ssrf_res = sync_registries(&SyncConfig {
        registry_dir: dir.join("ssrf_out"),
        allow_network: true,
        retraction_watch: Some(FeedSource::Url(
            "http://169.254.169.254/latest/meta-data/".to_owned(),
        )),
        hijacked_journals: None,
        pps_lexicon: None,
        iclac_table: None,
        ..SyncConfig::default()
    });
    assert!(
        matches!(ssrf_res, Err(SyncError::HttpFailed { status: None, .. })),
        "private/metadata URL must be blocked, got {ssrf_res:?}"
    );

    // [P2-5] Ordinary body prose "references 12-15" MUST NOT trigger OnlineMethodsTruncated!
    let prose_with_range = concat!(
        "As shown in references 12-15, our catalyst works well.\n",
        "References\n",
        "1. Nakamura T (2021). Catalytic carbon fixation in water. J Chem 44: 112-120.\n",
    );
    assert!(!detect_online_methods_truncation(prose_with_range, false));
    let sneaked_pair = vec![
        DepositedRef {
            doi: None,
            first_author_surname: "Li".to_owned(),
            year: Some(2021),
            title: Some("Unrelated sneaked paper alpha".to_owned()),
            first_page: Some("112".to_owned()),
            volume: Some("44".to_owned()),
        },
        DepositedRef {
            doi: None,
            first_author_surname: "GhostAuthor".to_owned(),
            year: Some(2023),
            title: Some("Unrelated sneaked paper beta".to_owned()),
            first_page: Some("999".to_owned()),
            volume: Some("88".to_owned()),
        },
    ];
    let rep_prose = audit_sneaked_references(
        DocId(701),
        RunId(30),
        prose_with_range,
        &sneaked_pair,
        false,
        &SneakedRefConfig::default(),
    );
    assert!(!rep_prose.online_methods_truncated);
    assert_eq!(
        rep_prose.m2_unmatched_deposited, 2,
        "short surname 'Li' must not match substring inside 'catalytic' and prose 'references 12-15' must not suppress M2"
    );
    assert_eq!(rep_prose.findings.len(), 1);
    assert_eq!(rep_prose.findings[0].verdict, VerdictKind::Inconsistent);

    // [P2-6] Long (>64B) title with corrupted prefix still matches via second suffix anchor + multi-byte UTF-8 safe
    let long_pdf = "References\n1. Müller H (2023). XXXXX YYYYY ZZZZZ corrupted prefix before comprehensive quantitative proteomics of mitochondrial signaling in Zürich–2021. Nat Methods 20: 10-20.\n";
    let long_dep = vec![DepositedRef {
        doi: None,
        first_author_surname: "Müller".to_owned(),
        year: Some(2023),
        title: Some(
            "Clean original opening words before comprehensive quantitative proteomics of mitochondrial signaling in Zürich–2021"
                .to_owned(),
        ),
        first_page: Some("10".to_owned()),
        volume: Some("20".to_owned()),
    }];
    let rep_long = audit_sneaked_references(
        DocId(702),
        RunId(31),
        long_pdf,
        &long_dep,
        false,
        &SneakedRefConfig::default(),
    );
    assert_eq!(rep_long.m2_unmatched_deposited, 0, "long title suffix anchor must match cleanly");

    let _ = std::fs::remove_dir_all(&dir);
}
