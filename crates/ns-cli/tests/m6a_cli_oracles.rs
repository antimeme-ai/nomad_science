//! Wave 3B — Milestone M6a Direct Oracles for `crates/ns-cli` (`nomad` Thin Spine & Output Escaping).
//!
//! 1. **Hostile Output Escaping Oracle**: XSS `<script>`, triple backticks `` ``` ``, Markdown table/link
//!    injection `| [x](javascript:alert(1)) |`, OSC-8 terminal hyperlinks, ANSI CSI colors, and Unicode
//!    bidi overrides `\u{202E}` neutralized in BOTH `render_markdown` and `render_json`.
//! 2. **`--public-only` Epistemic Filter Oracle**: keeps ONLY `EpistemicClass 0–1` `Inconsistent`
//!    findings and strips all local filesystem paths (replacing with `DocId` hex).
//! 3. **Zero-Network Airgap Trap Oracle**: binds ephemeral `127.0.0.1:0` `TcpListener`, invokes the
//!    compiled `nomad` binary with `NOMAD_API_BASE_URL` WITHOUT `--allow-network` (asserting **0**
//!    TCP connections!), then WITH `--allow-network` (asserting connection IS made and handled cleanly).
//! 4. **Warm Replay Idempotency Oracle**: runs `nomad scan` twice against the same `--out-dir`,
//!    asserting bit-identical `FindingId`s and `.t0.nsdoc` warm-cache reuse.

#[path = "../src/format.rs"]
mod format;

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use format::{
    DetectorTelemetry, FindingDisplay, ScanReport, detector_name, escape_markdown_code_fence,
    escape_markdown_inline, filter_findings, render_json, render_markdown, sanitize_untrusted_text,
};
use ns_audit::prng::engines::{StreamDist, generate_stream};
use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, PrngEngineId, RunId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};

fn unique_temp_dir(tag: &str) -> Result<PathBuf, std::io::Error> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!(
        "ns_cli_m6a_{tag}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn make_finding(
    doc_id: DocId,
    detector_id: u16,
    anchor_id: u64,
    epistemic_class: EpistemicClass,
    verdict: VerdictKind,
    undecidable_reason: UndecidableReason,
) -> Result<FindingRecord, ns_core::verdict::VerdictError> {
    let fid = FindingId::derive(
        ScopeKind::Document,
        doc_id.0,
        DetectorId(detector_id),
        AnchorKind::Span,
        anchor_id,
        0,
    );
    FindingRecord::new(
        fid,
        RunId(1),
        ScopeKind::Document,
        doc_id.0,
        DetectorId(detector_id),
        epistemic_class,
        verdict,
        undecidable_reason,
        if verdict == VerdictKind::Inconsistent {
            3
        } else {
            0
        },
        60_000,
        0,
        [10.0, 20.0, 100.0, 40.0],
        SourceChannel::TextBuf,
        0,
        24,
        vec![1, 2, 3, 4],
    )
}

// ============================================================================
// Oracle 1: Hostile Output Escaping (Markdown + JSON)
// ============================================================================

#[test]
fn oracle_hostile_output_escaping_markdown_and_json() {
    let hostile_payload = concat!(
        "<script>alert(1)</script> ",
        "```rust\nfn evil() {}\n``` ",
        "| [x](javascript:alert(1)) | ",
        "\x1b]8;;https://evil.test\x1b\\click\x1b]8;;\x1b\\ ",
        "\x1b[31mRED\x1b[0m ",
        "\u{202E}reversed\u{202C}\x00\x07"
    );

    // Direct sanitizer & escapers check
    let clean = sanitize_untrusted_text(hostile_payload, true);
    assert!(!clean.contains('\x1b'), "ESC/ANSI/OSC-8 leaked: {clean:?}");
    assert!(!clean.contains("https://evil.test"), "OSC-8 URI leaked: {clean:?}");
    assert!(!clean.contains("[31m"), "ANSI CSI params leaked: {clean:?}");
    assert!(!clean.contains('\u{202E}'), "bidi RLO leaked: {clean:?}");
    assert!(!clean.contains('\u{202C}'), "bidi PDF leaked: {clean:?}");
    assert!(!clean.contains('\x00'), "NUL C0 char leaked: {clean:?}");
    assert!(!clean.contains('\x07'), "BEL C0 char leaked: {clean:?}");
    assert!(!clean.contains('\n'), "newline leaked into single-line cell: {clean:?}");

    let md_inline = escape_markdown_inline(hostile_payload);
    assert!(!md_inline.contains("<script>"), "raw <script> leaked: {md_inline:?}");
    assert!(!md_inline.contains("```"), "raw triple backticks leaked: {md_inline:?}");
    assert!(!md_inline.contains('\x1b'), "raw ESC leaked: {md_inline:?}");
    assert!(!md_inline.contains('\u{202E}'), "raw bidi leaked: {md_inline:?}");
    assert!(!md_inline.contains("[x]("), "raw markdown link leaked: {md_inline:?}");

    let md_fence = escape_markdown_code_fence(hostile_payload);
    assert!(!md_fence.contains("```"), "fence breakout triple backticks leaked: {md_fence:?}");
    assert!(!md_fence.contains("<script>"), "raw <script> leaked in fence: {md_fence:?}");
    assert!(!md_fence.contains('\x1b'), "raw ESC leaked in fence: {md_fence:?}");
    assert!(!md_fence.contains('\u{202E}'), "raw bidi leaked in fence: {md_fence:?}");

    // Full report rendering (BOTH render_markdown and render_json)
    let doc_id = DocId(0xdead_beef_cafe_babe_0123_4567_89ab_cdef);
    let rec = make_finding(
        doc_id,
        400,
        1,
        EpistemicClass::ExactMathImpossibility,
        VerdictKind::Inconsistent,
        UndecidableReason::None,
    )
    .expect("valid finding");
    let report = ScanReport {
        run_id: 7,
        telemetry: DetectorTelemetry {
            docs_scanned: 1,
            docs_warm_replayed: 0,
            pages_scanned: 1,
            tables_bound: 1,
            nhst_checked: 1,
            refs_checked: 0,
            vector_checked: 0,
            rasters_analyzed: 0,
            corpus_reuse_findings: 0,
            prng_columns_checked: 0,
            xlsx_sheets_checked: 0,
            elapsed_ms: 42,
            undecidable_counts: BTreeMap::new(),
            findings_by_class: BTreeMap::from([(1u8, 1u64)]),
        },
        findings: vec![FindingDisplay {
            finding: rec,
            doc_label: hostile_payload.to_owned(),
            detector_name: "stat_nhst".to_owned(),
            summary: hostile_payload.to_owned(),
        }],
    };

    let md = render_markdown(&report, false);
    assert!(!md.contains("<script>"), "XSS leaked in Markdown report:\n{md}");
    assert!(!md.contains("</script>"), "XSS end tag leaked in Markdown report:\n{md}");
    assert!(!md.contains("```rust"), "code fence breakout in Markdown report:\n{md}");
    assert!(!md.contains("https://evil.test"), "OSC-8 URL leaked in Markdown report:\n{md}");
    assert!(!md.contains('\x1b'), "ANSI ESC leaked in Markdown report");
    assert!(!md.contains('\u{202E}'), "bidi RLO leaked in Markdown report");
    assert!(!md.contains("[x](javascript:"), "Markdown link injection leaked:\n{md}");

    let json_str = render_json(&report, false).expect("render_json must succeed");
    assert!(!json_str.contains("<script>"), "raw <script> leaked in JSON:\n{json_str}");
    assert!(!json_str.contains('\x1b'), "raw ESC leaked in JSON:\n{json_str}");
    assert!(!json_str.contains("https://evil.test"), "OSC-8 URL leaked in JSON:\n{json_str}");
    assert!(!json_str.contains("[31m"), "ANSI CSI leaked in JSON:\n{json_str}");
    assert!(!json_str.contains('\u{202E}'), "bidi RLO leaked in JSON:\n{json_str}");

    // Must remain strictly valid RFC-8259 JSON
    let parsed: serde_json::Value =
        serde_json::from_str(&json_str).expect("render_json output must be valid JSON");
    assert_eq!(parsed["telemetry"]["docs_scanned"], 1);
    assert_eq!(parsed["findings"].as_array().map(Vec::len), Some(1));
    let summary_val = parsed["findings"][0]["summary"].as_str().unwrap_or("");
    assert!(!summary_val.contains('\x1b'));
    assert!(!summary_val.contains('\u{202E}'));
    assert!(!summary_val.contains("https://evil.test"));
}

// ============================================================================
// Oracle 2: `--public-only` Epistemic Filter & Local-Path Stripping
// ============================================================================

#[test]
fn oracle_public_only_epistemic_filter_and_path_stripping() {
    let doc_id = DocId(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);
    let secret_path = "/srv/private_storage/secret_folder/manuscript_42.pdf";

    let f_class0 = FindingDisplay {
        finding: make_finding(
            doc_id,
            101,
            1,
            EpistemicClass::DeterministicViolation,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
        )
        .expect("valid"),
        doc_label: secret_path.to_owned(),
        detector_name: "phantom_prompt_injection".to_owned(),
        summary: "Hidden prompt injection detected".to_owned(),
    };
    let f_class1 = FindingDisplay {
        finding: make_finding(
            doc_id,
            400,
            2,
            EpistemicClass::ExactMathImpossibility,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
        )
        .expect("valid"),
        doc_label: secret_path.to_owned(),
        detector_name: "stat_nhst".to_owned(),
        summary: "NHST decision error t(28)=1.45, p=.012".to_owned(),
    };
    let f_class1_consistent = FindingDisplay {
        finding: make_finding(
            doc_id,
            400,
            3,
            EpistemicClass::ExactMathImpossibility,
            VerdictKind::Consistent,
            UndecidableReason::None,
        )
        .expect("valid"),
        doc_label: secret_path.to_owned(),
        detector_name: "stat_nhst".to_owned(),
        summary: "Consistent NHST".to_owned(),
    };
    let f_class4 = FindingDisplay {
        finding: make_finding(
            doc_id,
            202,
            4,
            EpistemicClass::NetworkOrCollectionSignal,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
        )
        .expect("valid"),
        doc_label: secret_path.to_owned(),
        detector_name: "text_tortured_phrase".to_owned(),
        summary: "Collection signal".to_owned(),
    };
    let f_class6 = FindingDisplay {
        finding: make_finding(
            doc_id,
            205,
            5,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Inconsistent,
            UndecidableReason::None,
        )
        .expect("valid"),
        doc_label: secret_path.to_owned(),
        detector_name: "text_scislop_orphan".to_owned(),
        summary: "Advisory review item".to_owned(),
    };
    let f_undecidable = FindingDisplay {
        finding: make_finding(
            doc_id,
            300,
            6,
            EpistemicClass::AdvisoryReview,
            VerdictKind::Undecidable,
            UndecidableReason::MissingRegistry,
        )
        .expect("valid"),
        doc_label: secret_path.to_owned(),
        detector_name: "ref_retraction".to_owned(),
        summary: "Missing registry".to_owned(),
    };

    let all = vec![
        f_class0,
        f_class1,
        f_class1_consistent,
        f_class4,
        f_class6,
        f_undecidable,
    ];

    let filtered = filter_findings(&all, true);
    assert_eq!(
        filtered.len(),
        2,
        "public_only must keep ONLY class 0 & 1 Inconsistent findings: {filtered:?}"
    );
    for item in &filtered {
        assert!(item.finding.epistemic_class.is_public_eligible());
        assert_eq!(item.finding.verdict, VerdictKind::Inconsistent);
        assert!(
            !item.doc_label.contains("/srv/"),
            "local filesystem path leaked in public_only: {}",
            item.doc_label
        );
        assert_eq!(item.doc_label, doc_id.to_hex());
    }

    let report = ScanReport {
        run_id: 1,
        telemetry: DetectorTelemetry::default(),
        findings: all,
    };
    let md_pub = render_markdown(&report, true);
    assert!(!md_pub.contains("private_storage"));
    assert!(!md_pub.contains("Advisory review item"));
    assert!(!md_pub.contains("Collection signal"));
    assert!(md_pub.contains(&doc_id.to_hex()));

    let json_pub = render_json(&report, true).expect("render_json public_only");
    assert!(!json_pub.contains("private_storage"));
    let parsed: serde_json::Value = serde_json::from_str(&json_pub).expect("valid JSON");
    assert_eq!(parsed["findings"].as_array().map(Vec::len), Some(2));
}

// ============================================================================
// Oracle 3: Zero-Network Airgap Trap (`nomad scan` WITHOUT vs WITH `--allow-network`)
// ============================================================================

#[test]
fn oracle_zero_network_airgap_trap_cli_binary() {
    let dir = unique_temp_dir("airgap").expect("temp dir");
    let jats_path = dir.join("paper_with_ref.xml");
    let jats = r#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <p>Previous work confirmed this finding [1]. Our test gave t(28) = 1.45, p = .012.</p>
  </body>
  <back>
    <ref-list>
      <ref id="r1">
        <element-citation>
          <person-group><name><surname>Smith</surname></name></person-group>
          <year>2021</year>
          <article-title>Synthetic Reference Title</article-title>
          <pub-id pub-id-type="doi">10.1234/phantom.nonexistent.9999</pub-id>
        </element-citation>
      </ref>
    </ref-list>
  </back>
</article>"#;
    fs::write(&jats_path, jats).expect("write test JATS");

    // Spin up ephemeral 127.0.0.1:0 TCP trap listener counting every incoming socket connection
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral trap port");
    let addr = listener.local_addr().expect("trap local_addr");
    listener
        .set_nonblocking(true)
        .expect("set_nonblocking on trap listener");

    let hit_count = Arc::new(AtomicUsize::new(0));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let hits_bg = Arc::clone(&hit_count);
    let stop_bg = Arc::clone(&stop_flag);

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 1024];
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let base_url = format!("http://{addr}");
    let nomad_bin = env!("CARGO_BIN_EXE_nomad");

    // 3A. Run `nomad scan` WITHOUT `--allow-network`: MUST make ZERO TCP connections!
    let out_offline = dir.join("store_offline");
    let offline_output = Command::new(nomad_bin)
        .env("NOMAD_API_BASE_URL", &base_url)
        .args([
            "scan",
            "--out-dir",
            out_offline.to_str().expect("utf8 path"),
            "--format",
            "json",
            jats_path.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("execute nomad scan offline");
    assert!(
        offline_output.status.success(),
        "offline nomad scan failed: stderr={}",
        String::from_utf8_lossy(&offline_output.stderr)
    );
    assert_eq!(
        hit_count.load(Ordering::SeqCst),
        0,
        "AIRGAP VIOLATION: nomad scan without --allow-network opened a TCP socket!"
    );

    // 3B. Run `nomad scan` WITH `--allow-network`: MUST contact our local trap and exit cleanly!
    let out_online = dir.join("store_online");
    let online_output = Command::new(nomad_bin)
        .env("NOMAD_API_BASE_URL", &base_url)
        .args([
            "scan",
            "--out-dir",
            out_online.to_str().expect("utf8 path"),
            "--format",
            "json",
            "--allow-network",
            jats_path.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("execute nomad scan with --allow-network");
    stop_flag.store(true, Ordering::Relaxed);
    let _ = handle.join();

    assert!(
        online_output.status.success(),
        "online nomad scan failed: stderr={}",
        String::from_utf8_lossy(&online_output.stderr)
    );
    assert!(
        hit_count.load(Ordering::SeqCst) >= 1,
        "nomad scan WITH --allow-network must hit NOMAD_API_BASE_URL!"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 4: Warm Replay Idempotency & `.t0.nsdoc` Cache Reuse
// ============================================================================

#[test]
fn oracle_warm_replay_idempotency_bit_identical_finding_ids() {
    let dir = unique_temp_dir("warm_replay").expect("temp dir");
    let jats_path = dir.join("sample_article.xml");
    let store_dir = dir.join("store");

    let jats = r#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <p>Primary comparison reported t(28) = 1.45, p = .012.</p>
    <table-wrap id="t1">
      <caption><title>Table 1. 2-item Likert scale (1-7) scores.</title></caption>
      <table>
        <thead>
          <tr><th>Group</th><th>n</th><th>Mean</th><th>SD</th></tr>
        </thead>
        <tbody>
          <tr><td>A</td><td>7</td><td>1.11</td><td>0.85</td></tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#;
    fs::write(&jats_path, jats).expect("write JATS fixture");

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");

    // Cold run
    let run1 = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8 path"),
            "--format",
            "json",
            jats_path.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("cold nomad scan");
    assert!(
        run1.status.success(),
        "cold scan failed: stderr={}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let json1: serde_json::Value =
        serde_json::from_slice(&run1.stdout).expect("parse cold JSON output");
    assert_eq!(json1["telemetry"]["docs_scanned"], 1);
    assert_eq!(json1["telemetry"]["docs_warm_replayed"], 0);

    // Warm replay on the same --out-dir
    let run2 = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8 path"),
            "--format",
            "json",
            jats_path.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("warm nomad scan");
    assert!(
        run2.status.success(),
        "warm scan failed: stderr={}",
        String::from_utf8_lossy(&run2.stderr)
    );
    let json2: serde_json::Value =
        serde_json::from_slice(&run2.stdout).expect("parse warm JSON output");
    assert_eq!(json2["telemetry"]["docs_scanned"], 1);
    assert_eq!(
        json2["telemetry"]["docs_warm_replayed"], 1,
        "warm replay must reuse cached .t0.nsdoc slab!"
    );

    let mut ids1: Vec<String> = json1["findings"]
        .as_array()
        .expect("findings array 1")
        .iter()
        .map(|f| f["finding_id"].as_str().unwrap_or("").to_owned())
        .collect();
    let mut ids2: Vec<String> = json2["findings"]
        .as_array()
        .expect("findings array 2")
        .iter()
        .map(|f| f["finding_id"].as_str().unwrap_or("").to_owned())
        .collect();
    ids1.sort();
    ids2.sort();
    assert!(!ids1.is_empty(), "expected findings from planted NHST + GRIM fraud");
    assert_eq!(
        ids1, ids2,
        "warm replay must produce bit-identical FindingIds"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 5: End-to-End `nomad sync` (Offline Local Feeds) + `nomad ingest`
//           (JATS + Tabular `.csv` Supplement) + `nomad scan --public-only`
// ============================================================================

#[test]
fn oracle_cli_sync_ingest_supplement_and_public_only_scan() {
    let dir = unique_temp_dir("sync_ingest_scan").expect("temp dir");
    let reg_dir = dir.join("registries");
    let store_dir = dir.join("store");

    // 1. Offline `nomad sync` using local synthetic Retraction Watch + ICLAC feeds
    let rw_csv = dir.join("rw.csv");
    fs::write(
        &rw_csv,
        "OriginalPaperDOI,RetractionDate,OriginalPaperDate,RetractionNature,Reason,OriginalPaperPubMedID\n\
         10.1234/retracted.demo,2020-01-15,2018-06-01,Retraction,+Fabrication,12345678\n",
    )
    .expect("write rw.csv");

    let iclac_tsv = dir.join("iclac.tsv");
    fs::write(
        &iclac_tsv,
        "Misidentified Cell Line\tCellosaurus Accession\tContaminating Cell Line\n\
         HEp-2\tCVCL_1906\tHeLa\n",
    )
    .expect("write iclac.tsv");

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");

    let sync_out = Command::new(nomad_bin)
        .args([
            "sync",
            "--registry-dir",
            reg_dir.to_str().expect("utf8"),
            "--retraction-watch",
            rw_csv.to_str().expect("utf8"),
            "--iclac",
            iclac_tsv.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad sync");
    assert!(
        sync_out.status.success(),
        "offline nomad sync failed: stderr={}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    assert!(reg_dir.join("retraction_index.bin").exists());
    assert!(reg_dir.join("iclac_cellosaurus.bin").exists());
    assert!(reg_dir.join("sync_manifest.sha256").exists());

    // 2. `nomad ingest` on JATS + CSV tabular supplement with `--supplement-of`
    let jats_path = dir.join("study.xml");
    fs::write(
        &jats_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <p>Cells from the HEp-2 cell line were cultured. Primary test gave t(28) = 1.45, p = .012.</p>
  </body>
</article>"#,
    )
    .expect("write study.xml");

    let csv_path = dir.join("supp_data.csv");
    fs::write(&csv_path, "group,value\nA,1.234\nB,2.345\n").expect("write supp_data.csv");

    let (parent_id, _) = DocId::from_raw_bytes(&fs::read(&jats_path).expect("read study.xml"));
    let ingest_out = Command::new(nomad_bin)
        .args([
            "ingest",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--supplement-of",
            &parent_id.to_hex(),
            jats_path.to_str().expect("utf8"),
            csv_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad ingest");
    assert!(
        ingest_out.status.success(),
        "nomad ingest failed: stderr={}",
        String::from_utf8_lossy(&ingest_out.stderr)
    );
    assert!(store_dir.join("catalog.sqlite").exists());

    // 3. `nomad scan --public-only --registry-dir ...` must emit ONLY class 0-1 Inconsistent findings
    //    (both the ICLAC HEp-2 DeterministicViolation AND the NHST ExactMathImpossibility) and strip paths!
    let report_path = dir.join("public_report.md");
    let scan_out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--registry-dir",
            reg_dir.to_str().expect("utf8"),
            "--format",
            "md",
            "--public-only",
            "--report",
            report_path.to_str().expect("utf8"),
            jats_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad scan --public-only");
    assert!(
        scan_out.status.success(),
        "nomad scan --public-only failed: stderr={}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    let md = fs::read_to_string(&report_path).expect("read markdown report");
    assert!(md.contains("DeterministicViolation"), "expected ICLAC HEp-2 hit:\n{md}");
    assert!(md.contains("ExactMathImpossibility"), "expected NHST decision error:\n{md}");
    assert!(!md.contains("study.xml"), "public-only report must strip filenames/paths:\n{md}");
    assert!(!md.contains("Undecidable"), "public-only must exclude Undecidable findings:\n{md}");
    assert!(md.contains(&parent_id.to_hex()), "public-only must reference DocId hex:\n{md}");

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Pure-Rust Minimal STORE-Mode `.xlsx` ZIP & Vector PDF Fixture Builders
// ============================================================================

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn build_store_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let crc = crc32_ieee(data);
        let size = data.len() as u32;
        let offset = out.len() as u32;

        // Local file header
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // STORE compression
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        // Central directory entry
        central.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&0u16.to_le_bytes()); // STORE
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }

    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    let count = entries.len() as u16;
    out.extend_from_slice(&central);

    // End of central directory record
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_advisory_xlsx_bytes() -> Vec<u8> {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
  <Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;

    let root_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;

    let workbook = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Measurements" sheetId="1" r:id="rId1"/>
    <sheet name="SecretScratch" sheetId="2" state="veryHidden" r:id="rId2"/>
  </sheets>
</workbook>"#;

    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
</Relationships>"#;

    let sheet1 = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>Value</t></is></c></row>
    <row r="2"><c r="A2"><f>RAND()</f><v>0.418273</v></c></row>
    <row r="3"><c r="A3"><v>1.25</v></c></row>
  </sheetData>
</worksheet>"#;

    let sheet2 = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1"><v>42.0</v></c></row>
  </sheetData>
</worksheet>"#;

    build_store_zip(&[
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", root_rels),
        ("xl/workbook.xml", workbook),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/worksheets/sheet1.xml", sheet1),
        ("xl/worksheets/sheet2.xml", sheet2),
    ])
}

fn build_synthetic_vector_pdf_bytes() -> Vec<u8> {
    // Minimal PDF 1.7 with matplotlib tab10 blue data curve + white interior occlusion rectangle.
    let stream = concat!(
        "q\n",
        // Outer plot frame rectangle (50, 100) to (450, 400)
        "0 0 0 RG 1 w 50 100 400 300 re S\n",
        // Chromatic matplotlib tab10 blue data line inside plot frame
        "0.1216 0.4667 0.7059 RG 2 w 80 160 m 220 260 l 380 210 l S\n",
        // Opaque white interior patch drawn AFTER the data curve, occluding it (no text inside)
        "1 1 1 rg 200 220 45 35 re f\n",
        "Q\n",
        // Exterior numeric x-axis ticks below the plot frame (y = 85 < 100) so Cartesian axis gate recognizes a real plot
        "BT /F1 9 Tf 60 85 Td (0) Tj ET\n",
        "BT /F1 9 Tf 245 85 Td (5) Tj ET\n",
        "BT /F1 9 Tf 430 85 Td (10) Tj ET\n",
        // Visible body text outside the plot so text_empty does not fire
        "BT /F1 12 Tf 50 520 Td (Figure 1. Experimental scatter and regression curve.) Tj ET\n",
    );

    let objects: Vec<(u32, Vec<u8>)> = vec![
        (1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()),
        (2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()),
        (
            3,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>"
                .to_vec(),
        ),
        (
            4,
            format!(
                "<< /Length {} >>\nstream\n{}\nendstream",
                stream.len(),
                stream
            )
            .into_bytes(),
        ),
        (
            5,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        ),
    ];

    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");
    let max_id = objects.iter().map(|(id, _)| *id).max().unwrap_or(0);
    let mut offsets = vec![0usize; (max_id + 1) as usize];
    for (id, body) in &objects {
        offsets[*id as usize] = out.len();
        out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", max_id + 1).as_bytes());
    for off in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{}\n%%EOF\n",
            max_id + 1,
            xref_pos
        )
        .as_bytes(),
    );
    out
}

// ============================================================================
// Oracle 6: Planted NumPy PCG64 Seed-42 `.csv` Detection via `nomad scan`
// ============================================================================

#[test]
fn oracle_csv_planted_numpy_pcg64_seed42_fires_prng_seed_match() {
    let dir = unique_temp_dir("csv_prng").expect("temp dir");
    let csv_path = dir.join("trial_measurements.csv");
    let store_dir = dir.join("store");

    let stream = generate_stream(PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal, 42, 24)
        .expect("generate NumPy PCG64 seed-42 normal stream");
    let mut csv = String::from("subject_id,biomarker_level\n");
    for (i, &z) in stream.iter().enumerate() {
        let val = 50.0 + 10.0 * z;
        csv.push_str(&format!("{},{val:.4}\n", i + 1));
    }
    fs::write(&csv_path, &csv).expect("write planted CSV");

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");
    let out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--format",
            "json",
            "--public-only",
            csv_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad scan on planted CSV");
    assert!(
        out.status.success(),
        "nomad scan failed on CSV: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse CSV JSON report");
    assert!(
        parsed["telemetry"]["prng_columns_checked"].as_u64().unwrap_or(0) >= 1,
        "expected prng_columns_checked >= 1: {parsed}"
    );
    let findings = parsed["findings"].as_array().expect("findings array");
    let has_prng_hit = findings.iter().any(|f| {
        f["detector_id"].as_u64() == Some(500)
            && f["detector_name"].as_str() == Some("prng_seed_match")
            && f["epistemic_class"].as_u64() == Some(0)
            && f["verdict_name"].as_str() == Some("Inconsistent")
    });
    assert!(
        has_prng_hit,
        "expected DETECTOR_PRNG_SEED_MATCH (500) DeterministicViolation in --public-only CSV scan: {findings:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 7: Synthetic `.xlsx` with `veryHidden` Sheet + `RAND()` (Advisory Only)
// ============================================================================

#[test]
fn oracle_xlsx_very_hidden_and_rand_advisory_only_zero_public_hits() {
    let dir = unique_temp_dir("xlsx_advisory").expect("temp dir");
    let xlsx_path = dir.join("supplement_workbook.xlsx");
    let store_dir = dir.join("store");
    fs::write(&xlsx_path, build_advisory_xlsx_bytes()).expect("write synthetic xlsx");

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");

    // Full mode: must detect BOTH veryHidden sheet (505) and RAND() formula (506) as AdvisoryReview
    let full_out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--format",
            "json",
            xlsx_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad scan full on xlsx");
    assert!(
        full_out.status.success(),
        "xlsx full scan failed: stderr={}",
        String::from_utf8_lossy(&full_out.stderr)
    );
    let full_json: serde_json::Value =
        serde_json::from_slice(&full_out.stdout).expect("parse xlsx full JSON");
    assert!(
        full_json["telemetry"]["xlsx_sheets_checked"].as_u64().unwrap_or(0) >= 1,
        "expected xlsx_sheets_checked >= 1: {full_json}"
    );
    let findings = full_json["findings"].as_array().expect("findings array");
    assert!(
        findings.iter().any(|f| f["detector_id"].as_u64() == Some(505)),
        "expected DETECTOR_XLSX_HIDDEN_SHEET (505): {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f["detector_id"].as_u64() == Some(506)),
        "expected DETECTOR_XLSX_VOLATILE_RAND (506): {findings:?}"
    );
    for f in findings {
        assert_eq!(
            f["epistemic_class"].as_u64(),
            Some(6),
            "all xlsx metadata findings must be strictly AdvisoryReview (6): {f}"
        );
    }

    // `--public-only`: MUST emit ZERO findings!
    let pub_out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--format",
            "json",
            "--public-only",
            xlsx_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad scan --public-only on xlsx");
    assert!(
        pub_out.status.success(),
        "xlsx public-only scan failed: stderr={}",
        String::from_utf8_lossy(&pub_out.stderr)
    );
    let pub_json: serde_json::Value =
        serde_json::from_slice(&pub_out.stdout).expect("parse xlsx public-only JSON");
    assert_eq!(
        pub_json["findings"].as_array().map(Vec::len),
        Some(0),
        "xlsx metadata advisory signals must yield 0 --public-only hits: {pub_json}"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 8: Live JATS SEM CR/AVE + PORT Correlation Matrix + Vector PDF (`M2b`/`M4b`/`M4c`)
// ============================================================================

#[test]
fn oracle_jats_sem_port_and_pdf_vector_live_through_nomad_scan() {
    let dir = unique_temp_dir("sem_port_vec").expect("temp dir");
    let jats_path = dir.join("sem_and_corr.xml");
    let pdf_path = dir.join("vector_figure.pdf");
    let store_dir = dir.join("store");

    let jats = r#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <p>Table 1 summarizes construct reliability and Table 2 presents the Pearson correlation matrix.</p>
    <table-wrap id="t_sem">
      <caption><title>Table 1. Measurement model reliability (SEM).</title></caption>
      <table>
        <thead>
          <tr><th>Construct</th><th>Item</th><th>Factor Loading</th><th>CR</th><th>AVE</th></tr>
        </thead>
        <tbody>
          <tr><td rowspan="3">Trust</td><td>T1</td><td>0.60</td><td rowspan="3">0.95</td><td rowspan="3">0.85</td></tr>
          <tr><td>T2</td><td>0.62</td></tr>
          <tr><td>T3</td><td>0.61</td></tr>
        </tbody>
      </table>
    </table-wrap>
    <table-wrap id="t_corr">
      <caption><title>Table 2. Pearson correlation matrix across four study variables.</title></caption>
      <table>
        <thead>
          <tr><th>Variable</th><th>1</th><th>2</th><th>3</th><th>4</th></tr>
        </thead>
        <tbody>
          <tr><td>1. Alpha</td><td>1.00</td><td>0.90</td><td>0.90</td><td>0.90</td></tr>
          <tr><td>2. Beta</td><td>0.90</td><td>1.00</td><td>-0.90</td><td>0.00</td></tr>
          <tr><td>3. Gamma</td><td>0.90</td><td>-0.90</td><td>1.00</td><td>0.00</td></tr>
          <tr><td>4. Delta</td><td>0.90</td><td>0.00</td><td>0.00</td><td>1.00</td></tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#;
    fs::write(&jats_path, jats).expect("write SEM+PORT JATS");
    fs::write(&pdf_path, build_synthetic_vector_pdf_bytes()).expect("write vector PDF");

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");
    let out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--format",
            "json",
            jats_path.to_str().expect("utf8"),
            pdf_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad scan on SEM+PORT JATS and vector PDF");
    assert!(
        out.status.success(),
        "nomad scan failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse combined JSON report");
    assert_eq!(parsed["telemetry"]["docs_scanned"], 2);
    assert_eq!(parsed["telemetry"]["vector_checked"], 1);

    let findings = parsed["findings"].as_array().expect("findings array");
    assert!(
        findings.iter().any(|f| {
            f["detector_id"].as_u64() == Some(402)
                && f["detector_name"].as_str() == Some("stat_sem_cr_ave")
                && f["epistemic_class"].as_u64() == Some(1)
                && f["verdict_name"].as_str() == Some("Inconsistent")
        }),
        "expected DETECTOR_STAT_SEM_CR_AVE (402) ExactMathImpossibility: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| {
            f["detector_id"].as_u64() == Some(410)
                && f["detector_name"].as_str() == Some("stat_port_corr_matrix")
                && f["epistemic_class"].as_u64() == Some(1)
                && f["verdict_name"].as_str() == Some("Inconsistent")
        }),
        "expected DETECTOR_STAT_PORT_CORR_MATRIX (410) ExactMathImpossibility: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| {
            f["detector_id"].as_u64() == Some(601)
                && f["detector_name"].as_str() == Some("vector_interior_occlusion")
                && f["epistemic_class"].as_u64() == Some(6)
                && f["verdict_name"].as_str() == Some("Inconsistent")
        }),
        "expected DETECTOR_VECTOR_INTERIOR_OCCLUSION (601) AdvisoryReview on PDF: {findings:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 9: Parallel Multi-File Determinism (8 Heterogeneous Files Scanned Twice)
// ============================================================================

#[test]
fn oracle_parallel_multifile_determinism_eight_files_bit_identical_order() {
    let dir = unique_temp_dir("parallel_det8").expect("temp dir");
    let inputs_dir = dir.join("inputs");
    let store_dir = dir.join("store");
    fs::create_dir_all(&inputs_dir).expect("create inputs dir");

    // 1-4. Four distinct JATS XML documents (clean + NHST + GRIM + SEM)
    fs::write(
        inputs_dir.join("01_clean.xml"),
        r#"<?xml version="1.0" encoding="UTF-8"?><article><body><p>Consistent test t(30) = 2.04, p = .050.</p></body></article>"#,
    )
    .expect("write 01");
    fs::write(
        inputs_dir.join("02_nhst_bad.xml"),
        r#"<?xml version="1.0" encoding="UTF-8"?><article><body><p>Primary comparison showed t(28) = 1.45, p = .012.</p></body></article>"#,
    )
    .expect("write 02");
    fs::write(
        inputs_dir.join("03_grim_bad.xml"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<article><body>
  <table-wrap id="t1">
    <caption><title>Table 1. 2-item Likert scale (1-7) scores.</title></caption>
    <table><thead><tr><th>Group</th><th>n</th><th>Mean</th><th>SD</th></tr></thead>
    <tbody><tr><td>A</td><td>7</td><td>1.11</td><td>0.85</td></tr></tbody></table>
  </table-wrap>
</body></article>"#,
    )
    .expect("write 03");
    fs::write(
        inputs_dir.join("04_sem_bad.xml"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<article><body>
  <table-wrap id="t2">
    <caption><title>Table 2. SEM reliability.</title></caption>
    <table><thead><tr><th>Construct</th><th>Item</th><th>Factor Loading</th><th>CR</th><th>AVE</th></tr></thead>
    <tbody>
      <tr><td rowspan="3">Loyalty</td><td>L1</td><td>0.58</td><td rowspan="3">0.94</td><td rowspan="3">0.82</td></tr>
      <tr><td>L2</td><td>0.60</td></tr>
      <tr><td>L3</td><td>0.59</td></tr>
    </tbody></table>
  </table-wrap>
</body></article>"#,
    )
    .expect("write 04");

    // 5-6. Clean CSV + Planted NumPy PCG64 seed-42 CSV
    fs::write(
        inputs_dir.join("05_clean.csv"),
        "id,score\n1,10.2\n2,11.8\n3,9.7\n4,12.1\n",
    )
    .expect("write 05");
    let stream = generate_stream(PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal, 42, 20)
        .expect("stream");
    let mut planted_csv = String::from("row,metric\n");
    for (i, &z) in stream.iter().enumerate() {
        planted_csv.push_str(&format!("{},{:.4}\n", i + 1, 20.0 + 4.0 * z));
    }
    fs::write(inputs_dir.join("06_planted_prng.csv"), &planted_csv).expect("write 06");

    // 7. Advisory XLSX
    fs::write(inputs_dir.join("07_supp.xlsx"), build_advisory_xlsx_bytes()).expect("write 07");

    // 8. Synthetic vector PDF
    fs::write(
        inputs_dir.join("08_vector.pdf"),
        build_synthetic_vector_pdf_bytes(),
    )
    .expect("write 08");

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");

    let run1 = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--format",
            "json",
            inputs_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("cold parallel scan");
    assert!(
        run1.status.success(),
        "cold parallel scan failed: stderr={}",
        String::from_utf8_lossy(&run1.stderr)
    );

    let run2 = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--format",
            "json",
            inputs_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("warm parallel scan");
    assert!(
        run2.status.success(),
        "warm parallel scan failed: stderr={}",
        String::from_utf8_lossy(&run2.stderr)
    );

    let j1: serde_json::Value = serde_json::from_slice(&run1.stdout).expect("parse j1");
    let j2: serde_json::Value = serde_json::from_slice(&run2.stdout).expect("parse j2");

    assert_eq!(j1["telemetry"]["docs_scanned"], 8);
    assert_eq!(j1["telemetry"]["docs_warm_replayed"], 0);
    assert_eq!(j2["telemetry"]["docs_scanned"], 8);
    assert_eq!(j2["telemetry"]["docs_warm_replayed"], 8);

    // Exact ordered sequence of FindingIds & locations (NO sorting!) must be bit-identical!
    let extract_seq = |j: &serde_json::Value| -> Vec<(String, u64, String, u64, u64, u64)> {
        j["findings"]
            .as_array()
            .expect("findings array")
            .iter()
            .map(|f| {
                (
                    f["finding_id"].as_str().unwrap_or("").to_owned(),
                    f["detector_id"].as_u64().unwrap_or(0),
                    f["doc_id"].as_str().unwrap_or("").to_owned(),
                    f["page_idx"].as_u64().unwrap_or(0),
                    f["byte_start"].as_u64().unwrap_or(0),
                    f["byte_end"].as_u64().unwrap_or(0),
                )
            })
            .collect()
    };

    let seq1 = extract_seq(&j1);
    let seq2 = extract_seq(&j2);
    assert!(seq1.len() >= 5, "expected >= 5 findings across 8 files: {seq1:?}");
    assert_eq!(
        seq1, seq2,
        "parallel cold vs warm replay must produce bit-identical FindingId sequence and ordering!"
    );

    // Verify NHST findings never report bogus byte_start == 0 && byte_end == 0
    for f in j1["findings"].as_array().expect("findings") {
        if f["detector_id"].as_u64() == Some(400) {
            let bs = f["byte_start"].as_u64().unwrap_or(0);
            let be = f["byte_end"].as_u64().unwrap_or(0);
            assert!(
                be > bs,
                "NHST finding must have non-empty byte span (not 0..0): {f}"
            );
        }
    }

    // Verify all locked DetectorIds have explicit human-readable names in format::detector_name
    for id in [
        100, 101, 102, 103, 200, 201, 202, 203, 204, 205, 206, 207, 208, 300, 301, 302, 303, 304,
        305, 400, 401, 402, 410, 411, 412, 413, 500, 501, 502, 503, 504, 505, 506, 507, 508, 600,
        601, 602, 603, 604, 605, 606, 700, 701, 702, 703, 704, 705, 706,
    ] {
        assert_ne!(
            detector_name(DetectorId(id)),
            "unknown_detector",
            "missing detector_name mapping for DetectorId({id})"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 10 (Dentist Dissent #1): Symlink DAG & Directory Escape Rejected
// ============================================================================

#[cfg(unix)]
#[test]
fn oracle_symlink_dag_and_directory_escape_skipped() {
    use std::os::unix::fs::symlink;

    let dir = unique_temp_dir("symlink_dag").expect("temp dir");
    let scan_dir = dir.join("scan_root");
    let outside_dir = dir.join("outside_secret");
    let store_dir = dir.join("store");
    fs::create_dir_all(&scan_dir).expect("create scan_root");
    fs::create_dir_all(&outside_dir).expect("create outside_secret");

    fs::write(
        scan_dir.join("legit.xml"),
        r#"<?xml version="1.0" encoding="UTF-8"?><article><body><p>Consistent t(30) = 2.04, p = .050.</p></body></article>"#,
    )
    .expect("write legit.xml");
    fs::write(
        outside_dir.join("escaped_fraud.xml"),
        r#"<?xml version="1.0" encoding="UTF-8"?><article><body><p>Escaped t(28) = 1.45, p = .012.</p></body></article>"#,
    )
    .expect("write escaped_fraud.xml");

    // Cyclic directory symlink (DAG loop) + symlink escaping scan_root
    symlink(&scan_dir, scan_dir.join("loop_back")).expect("create cyclic dir symlink");
    symlink(&outside_dir, scan_dir.join("escape_dir")).expect("create escape dir symlink");
    symlink(
        outside_dir.join("escaped_fraud.xml"),
        scan_dir.join("escape_file.xml"),
    )
    .expect("create escape file symlink");

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");
    let out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--format",
            "json",
            scan_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad scan on symlink DAG dir");
    assert!(
        out.status.success(),
        "scan with skipped symlinks must succeed cleanly: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse JSON");
    assert_eq!(
        parsed["telemetry"]["docs_scanned"], 1,
        "must scan ONLY legit.xml and skip all symlinks/loops: {parsed}"
    );
    let findings = parsed["findings"].as_array().expect("findings array");
    assert!(
        !findings
            .iter()
            .any(|f| f["doc_label"].as_str() == Some("escape_file.xml")
                || f["doc_label"].as_str() == Some("escaped_fraud.xml")),
        "symlink escape must never be scanned: {findings:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 11 (Dentist Dissent #2): Explicit Nonexistent or Corrupt --registry-dir Fails Fast
// ============================================================================

#[test]
fn oracle_nonexistent_and_corrupt_registry_dir_fail_fast() {
    let dir = unique_temp_dir("bad_registry_dir").expect("temp dir");
    let xml_path = dir.join("doc.xml");
    fs::write(
        &xml_path,
        r#"<?xml version="1.0" encoding="UTF-8"?><article><body><p>Hello world.</p></body></article>"#,
    )
    .expect("write doc.xml");

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");

    // 11A. Nonexistent --registry-dir MUST return non-zero exit code with stderr message
    let missing_reg = dir.join("does_not_exist");
    let out_missing = Command::new(nomad_bin)
        .args([
            "scan",
            "--registry-dir",
            missing_reg.to_str().expect("utf8"),
            "--format",
            "json",
            xml_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad scan with nonexistent registry-dir");
    assert!(
        !out_missing.status.success(),
        "nonexistent --registry-dir must fail with non-zero exit code!"
    );
    let stderr_missing = String::from_utf8_lossy(&out_missing.stderr);
    assert!(
        stderr_missing.contains("--registry-dir"),
        "expected explicit error on stderr, got: {stderr_missing:?}"
    );

    // 11B. Corrupt .bin file inside --registry-dir MUST also fail-fast with non-zero exit code
    let corrupt_reg = dir.join("corrupt_reg");
    fs::create_dir_all(&corrupt_reg).expect("create corrupt_reg");
    fs::write(corrupt_reg.join("retraction_index.bin"), b"CORRUPT_GARBAGE_BYTES")
        .expect("write corrupt retraction_index.bin");
    let out_corrupt = Command::new(nomad_bin)
        .args([
            "scan",
            "--registry-dir",
            corrupt_reg.to_str().expect("utf8"),
            "--format",
            "json",
            xml_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad scan with corrupt registry-dir");
    assert!(
        !out_corrupt.status.success(),
        "corrupt .bin in --registry-dir must fail with non-zero exit code!"
    );
    assert!(
        !out_corrupt.stderr.is_empty(),
        "expected explicit error message on stderr for corrupt registry"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 12 (Dentist Dissent #4): simulation_benchmark.xlsx -> 0 --public-only Hits
// ============================================================================

#[allow(clippy::expect_used)]
fn build_planted_prng_xlsx_bytes() -> Vec<u8> {
    let stream = generate_stream(PrngEngineId::NumpyPcg64Ziggurat, StreamDist::Normal, 42, 20)
        .expect("generate NumPy PCG64 seed-42 normal stream");

    let content_types = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;

    let root_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;

    let workbook = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
    <sheet name="Data" sheetId="1" r:id="rId1"/>
  </sheets>
</workbook>"#;

    let wb_rels = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;

    let mut rows = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Value</t></is></c></row>"#,
    );
    for (i, &z) in stream.iter().enumerate() {
        let r = i + 2;
        rows.push_str(&format!(
            r#"<row r="{r}"><c r="A{r}"><v>{:.5}</v></c></row>"#,
            50.0 + 10.0 * z
        ));
    }
    rows.push_str("</sheetData></worksheet>");

    build_store_zip(&[
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", root_rels),
        ("xl/workbook.xml", workbook),
        ("xl/_rels/workbook.xml.rels", wb_rels),
        ("xl/worksheets/sheet1.xml", rows.as_bytes()),
    ])
}

#[test]
fn oracle_xlsx_simulation_benchmark_filename_zero_public_only_hits() {
    let dir = unique_temp_dir("sim_xlsx").expect("temp dir");
    let xlsx_path = dir.join("simulation_benchmark.xlsx");
    let store_dir = dir.join("store");
    fs::write(&xlsx_path, build_planted_prng_xlsx_bytes()).expect("write simulation_benchmark.xlsx");

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");
    let out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--format",
            "json",
            "--public-only",
            xlsx_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad scan --public-only on simulation_benchmark.xlsx");
    assert!(
        out.status.success(),
        "simulation_benchmark.xlsx scan failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse JSON");
    assert_eq!(
        parsed["findings"].as_array().map(Vec::len),
        Some(0),
        "simulation_benchmark.xlsx must emit 0 --public-only hits: {parsed}"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 13 (Dentist Dissent #3): PORT Methods-Level Spearman / Pairwise Suppression (>32 KiB UTF-8)
// ============================================================================

#[test]
fn oracle_port_methods_spearman_pairwise_suppression_zero_public_hits() {
    let dir = unique_temp_dir("port_methods_suppress").expect("temp dir");
    let xml_path = dir.join("methods_spearman_corr.xml");
    let store_dir = dir.join("store");

    // Pad with >32 KiB of multi-byte UTF-8 text (including `±` and `μ`) BEFORE the Methods statement
    // so both Methods-level PORT suppression AND full UTF-8 scanning past 32 KiB are exercised!
    let padding = "Background laboratory parameter μ = 12.4 ± 1.2 mg/L across sites. ".repeat(600);
    let jats = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <p>{padding}</p>
    <p>Statistical Methods: We computed Spearman rank correlation with pairwise deletion for all scales shown in Table 2.</p>
    <table-wrap id="t2">
      <caption><title>Table 2. Correlation matrix across four study variables.</title></caption>
      <table>
        <thead>
          <tr><th>Variable</th><th>1</th><th>2</th><th>3</th><th>4</th></tr>
        </thead>
        <tbody>
          <tr><td>1. Alpha</td><td>1.00</td><td>0.90</td><td>0.90</td><td>0.90</td></tr>
          <tr><td>2. Beta</td><td>0.90</td><td>1.00</td><td>-0.90</td><td>0.00</td></tr>
          <tr><td>3. Gamma</td><td>0.90</td><td>-0.90</td><td>1.00</td><td>0.00</td></tr>
          <tr><td>4. Delta</td><td>0.90</td><td>0.00</td><td>0.00</td><td>1.00</td></tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#
    );
    fs::write(&xml_path, &jats).expect("write methods_spearman_corr.xml");

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");
    let out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--format",
            "json",
            "--public-only",
            xml_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad scan --public-only on Methods Spearman/pairwise corr");
    assert!(
        out.status.success(),
        "scan failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse JSON");
    let findings = parsed["findings"].as_array().expect("findings array");
    assert!(
        !findings.iter().any(|f| f["detector_id"].as_u64() == Some(410)),
        "Methods-declared Spearman + pairwise deletion must yield 0 PORT --public-only hits: {findings:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Oracle 14 (Dentist Dissent #5): Observational Table 1 & RCT Outcome Table 2 -> 0 Carlisle Findings
// ============================================================================

#[test]
fn oracle_carlisle_observational_and_rct_outcome_table2_zero_findings() {
    let dir = unique_temp_dir("carlisle_gates").expect("temp dir");
    let obs_path = dir.join("observational_table1.xml");
    let rct_out_path = dir.join("rct_outcome_table2.xml");
    let store_dir = dir.join("store");

    // 14A. Observational cohort study (also padded >32 KiB with multi-byte UTF-8 before observational cue)
    let pad = "Clinical measurement summary μ = 4.5 ± 0.8 units across cohort clinics. ".repeat(550);
    let obs_jats = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <p>{pad}</p>
    <p>Methods: This prospective observational cohort study compared exposed and unexposed patients (Table 1).</p>
    <table-wrap id="t1">
      <caption><title>Table 1. Baseline demographic characteristics of study groups.</title></caption>
      <table>
        <thead>
          <tr><th>Variable</th><th>Control (n = 50)</th><th>Exposed (n = 50)</th></tr>
        </thead>
        <tbody>
          <tr><td>Age, years</td><td>52.00 ± 10.00</td><td>52.00 ± 10.00</td></tr>
          <tr><td>BMI, kg/m2</td><td>26.00 ± 4.00</td><td>26.00 ± 4.00</td></tr>
          <tr><td>Systolic BP, mmHg</td><td>128.00 ± 14.00</td><td>128.00 ± 14.00</td></tr>
          <tr><td>Heart rate, bpm</td><td>72.00 ± 9.00</td><td>72.00 ± 9.00</td></tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#
    );
    fs::write(&obs_path, &obs_jats).expect("write observational_table1.xml");

    // 14B. True RCT, but Table 2 is post-intervention primary outcome results (large expected treatment effect!)
    let rct_outcome_jats = r#"<?xml version="1.0" encoding="UTF-8"?>
<article>
  <body>
    <p>Methods: In this double-blind randomized controlled trial, participants were randomly assigned
    to active drug or placebo. Primary efficacy outcomes at 12-week follow-up are shown in Table 2.</p>
    <table-wrap id="t2">
      <caption><title>Table 2. Primary outcome efficacy results at 12-week follow-up.</title></caption>
      <table>
        <thead>
          <tr><th>Endpoint</th><th>Placebo (n = 50)</th><th>Treatment (n = 50)</th></tr>
        </thead>
        <tbody>
          <tr><td>Symptom score</td><td>25.40 ± 4.10</td><td>11.20 ± 3.80</td></tr>
          <tr><td>Pain index</td><td>6.80 ± 1.20</td><td>2.40 ± 1.10</td></tr>
          <tr><td>Biomarker A</td><td>140.00 ± 18.00</td><td>82.00 ± 15.00</td></tr>
          <tr><td>Biomarker B</td><td>48.50 ± 7.20</td><td>21.30 ± 6.40</td></tr>
        </tbody>
      </table>
    </table-wrap>
  </body>
</article>"#;
    fs::write(&rct_out_path, rct_outcome_jats).expect("write rct_outcome_table2.xml");

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");
    let out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_dir.to_str().expect("utf8"),
            "--format",
            "json",
            obs_path.to_str().expect("utf8"),
            rct_out_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run nomad scan on observational Table 1 and RCT Outcome Table 2");
    assert!(
        out.status.success(),
        "scan failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse JSON");
    let findings = parsed["findings"].as_array().expect("findings array");
    let carlisle_hits: Vec<&serde_json::Value> = findings
        .iter()
        .filter(|f| f["detector_id"].as_u64() == Some(412))
        .collect();
    assert!(
        carlisle_hits.is_empty(),
        "observational Table 1 and RCT Outcome Table 2 must produce 0 Carlisle findings: {carlisle_hits:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Pure-Rust RFC-1950 Zlib STORE Encoder & Synthetic Raster PDF Builder
// ============================================================================

fn zlib_store_compress(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    // Standard zlib header: CM=8 (DEFLATE), CINFO=7 (32K window), FCHECK satisfies % 31 == 0.
    out.push(0x78);
    out.push(0x01);

    let mut pos = 0usize;
    while pos < raw.len() {
        let chunk_len = (raw.len() - pos).min(65_535);
        let is_final = pos + chunk_len >= raw.len();
        out.push(u8::from(is_final)); // BFINAL | BTYPE=00 (stored)
        let len_u16 = chunk_len as u16;
        out.extend_from_slice(&len_u16.to_le_bytes());
        out.extend_from_slice(&(!len_u16).to_le_bytes());
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
    }

    // Adler-32 trailer (big-endian)
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in raw {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    let adler = (s2 << 16) | s1;
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn generate_noisy_micrograph_64x64_rgb() -> Vec<u8> {
    let mut rgb = Vec::with_capacity(64 * 64 * 3);
    let mut rng: u32 = 0x9E37_79B9;
    for y in 0..64u32 {
        for x in 0..64u32 {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let n1 = (rng >> 24) as i32;
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let n2 = (rng >> 24) as i32;
            // Rich multi-frequency texture + diagonal gradient so photo_like and high-pass NCC are strong.
            let struct_val = (((x * 3 + y * 2) as i32) + ((x ^ y) as i32 * 2)) % 180;
            let r = ((struct_val + n1) / 2).clamp(24, 236) as u8;
            let g = ((struct_val + n2) / 2).clamp(24, 236) as u8;
            let b = ((struct_val + ((n1 + n2) / 2)) / 2).clamp(24, 236) as u8;
            rgb.extend_from_slice(&[r, g, b]);
        }
    }
    rgb
}

fn mirror_rgb_horizontal(rgb: &[u8], w: usize, h: usize) -> Vec<u8> {
    let mut out = vec![0u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let src = (y * w + (w - 1 - x)) * 3;
            let dst = (y * w + x) * 3;
            out[dst..dst + 3].copy_from_slice(&rgb[src..src + 3]);
        }
    }
    out
}

fn build_raster_pdf_with_rgb64(title_line: &str, rgb64: &[u8]) -> Vec<u8> {
    let flate_stream = zlib_store_compress(rgb64);
    let content = format!(
        "BT /F1 12 Tf 50 700 Td ({title_line}) Tj ET\n\
         q 200 0 0 200 72 400 cm /Im1 Do Q\n"
    );

    let mut objects: Vec<(u32, Vec<u8>)> = Vec::new();
    objects.push((1, b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()));
    objects.push((2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec()));
    objects.push((
        3,
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
          /Resources << /Font << /F1 5 0 R >> /XObject << /Im1 4 0 R >> >> /Contents 6 0 R >>"
            .to_vec(),
    ));

    let mut o4 = format!(
        "<< /Type /XObject /Subtype /Image /Width 64 /Height 64 \
         /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {} >>\nstream\n",
        flate_stream.len()
    )
    .into_bytes();
    o4.extend_from_slice(&flate_stream);
    o4.extend_from_slice(b"\nendstream");
    objects.push((4, o4));

    objects.push((
        5,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ));

    let mut o6 = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
    o6.extend_from_slice(content.as_bytes());
    o6.extend_from_slice(b"\nendstream");
    objects.push((6, o6));

    let mut out = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let max_id = objects.iter().map(|(id, _)| *id).max().unwrap_or(0);
    let mut offsets = vec![0usize; (max_id + 1) as usize];
    for (id, body) in &objects {
        offsets[*id as usize] = out.len();
        out.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", max_id + 1).as_bytes());
    for off in offsets.iter().skip(1) {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            max_id + 1
        )
        .as_bytes(),
    );
    out
}

// ============================================================================
// Oracle 15: End-to-End Cross-Paper Mirrored Raster Panel Duplication (700) + Warm Replay
// ============================================================================

#[test]
fn oracle_cross_paper_mirrored_raster_panel_duplication_and_warm_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_temp_dir("grand_mal_raster_reuse")?;
    let inputs_dir = dir.join("papers");
    let store_dir = dir.join("store");
    fs::create_dir_all(&inputs_dir)?;

    let img_a = generate_noisy_micrograph_64x64_rgb();
    let img_b = mirror_rgb_horizontal(&img_a, 64, 64);

    let pdf_a = build_raster_pdf_with_rgb64(
        "Marine Diatom Frustule Microstructure and Silicate Deposition Across Pelagic Zones",
        &img_a,
    );
    let pdf_b = build_raster_pdf_with_rgb64(
        "Ceramic Matrix Composite Fracture Toughness Under High Temperature Thermal Cycling",
        &img_b,
    );
    fs::write(inputs_dir.join("paper_a.pdf"), &pdf_a)?;
    fs::write(inputs_dir.join("paper_b.pdf"), &pdf_b)?;

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");
    let store_str = store_dir.to_str().ok_or("non-utf8 store path")?;
    let inputs_str = inputs_dir.to_str().ok_or("non-utf8 inputs path")?;

    // 1. Cold scan (JSON)
    let cold_out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_str,
            "--format",
            "json",
            inputs_str,
        ])
        .output()?;
    assert!(
        cold_out.status.success(),
        "cold raster scan failed: stderr={}",
        String::from_utf8_lossy(&cold_out.stderr)
    );

    let cold_json: serde_json::Value = serde_json::from_slice(&cold_out.stdout)?;
    assert_eq!(cold_json["telemetry"]["docs_scanned"], 2);
    assert!(
        cold_json["telemetry"]["rasters_analyzed"]
            .as_u64()
            .unwrap_or(0)
            >= 2,
        "expected rasters_analyzed >= 2: {cold_json}"
    );
    assert!(
        cold_json["telemetry"]["corpus_reuse_findings"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "expected corpus_reuse_findings >= 1: {cold_json}"
    );

    let cold_findings = cold_json["findings"]
        .as_array()
        .ok_or("findings must be array")?;
    let panel_hit = cold_findings.iter().find(|f| {
        f["detector_id"].as_u64() == Some(700)
            && f["detector_name"].as_str() == Some("raster_panel_duplication")
            && f["scope_kind"].as_str() == Some("Collection")
            && f["epistemic_class"].as_u64() == Some(6)
            && f["verdict_name"].as_str() == Some("Inconsistent")
    });
    assert!(
        panel_hit.is_some(),
        "expected cross-paper DETECTOR_RASTER_PANEL_DUPLICATION (700) with ScopeKind::Collection: {cold_findings:?}"
    );
    if let Some(hit) = panel_hit {
        let lbl = hit["doc_label"].as_str().unwrap_or("");
        assert!(
            lbl.contains("<->") && lbl.contains("paper_a.pdf") && lbl.contains("paper_b.pdf"),
            "expected pair doc_label containing both filenames: {lbl:?}"
        );
        let summary = hit["summary"].as_str().unwrap_or("");
        assert!(
            summary.contains("flipH"),
            "expected horizontally mirrored transform in summary: {summary:?}"
        );
    }

    // 2. Warm replay against the same --out-dir must produce bit-identical raster & corpus findings
    let warm_out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_str,
            "--format",
            "json",
            inputs_str,
        ])
        .output()?;
    assert!(
        warm_out.status.success(),
        "warm raster scan failed: stderr={}",
        String::from_utf8_lossy(&warm_out.stderr)
    );
    let warm_json: serde_json::Value = serde_json::from_slice(&warm_out.stdout)?;
    assert_eq!(warm_json["telemetry"]["docs_warm_replayed"], 2);
    assert_eq!(
        warm_json["telemetry"]["rasters_analyzed"],
        cold_json["telemetry"]["rasters_analyzed"]
    );
    assert_eq!(
        warm_json["telemetry"]["corpus_reuse_findings"],
        cold_json["telemetry"]["corpus_reuse_findings"]
    );

    let cold_ids: Vec<&str> = cold_findings
        .iter()
        .filter_map(|f| f["finding_id"].as_str())
        .collect();
    let warm_ids: Vec<&str> = warm_json["findings"]
        .as_array()
        .ok_or("warm findings array")?
        .iter()
        .filter_map(|f| f["finding_id"].as_str())
        .collect();
    assert_eq!(
        cold_ids, warm_ids,
        "warm PDF replay must emit bit-identical FindingIds including raster & corpus reuse"
    );

    // 3. Markdown rendering of ScopeKind::Collection findings + new telemetry rows
    let md_out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_str,
            "--format",
            "md",
            inputs_str,
        ])
        .output()?;
    assert!(md_out.status.success());
    let md_text = String::from_utf8_lossy(&md_out.stdout);
    assert!(md_text.contains("`rasters_analyzed`"));
    assert!(md_text.contains("`corpus_reuse_findings`"));
    assert!(md_text.contains("`raster_panel_duplication`"));
    assert!(md_text.contains("paper_a.pdf") && md_text.contains("paper_b.pdf"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

// ============================================================================
// Oracle 16: `--no-raster` Skips Raster Decoding & Image Forensics Cleanly
// ============================================================================

#[test]
fn oracle_no_raster_flag_skips_raster_decoding_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_temp_dir("grand_mal_no_raster")?;
    let inputs_dir = dir.join("papers");
    let store_dir = dir.join("store");
    fs::create_dir_all(&inputs_dir)?;

    let img_a = generate_noisy_micrograph_64x64_rgb();
    let img_b = mirror_rgb_horizontal(&img_a, 64, 64);

    fs::write(
        inputs_dir.join("paper_a.pdf"),
        build_raster_pdf_with_rgb64(
            "Marine Diatom Frustule Microstructure and Silicate Deposition Across Pelagic Zones",
            &img_a,
        ),
    )?;
    fs::write(
        inputs_dir.join("paper_b.pdf"),
        build_raster_pdf_with_rgb64(
            "Ceramic Matrix Composite Fracture Toughness Under High Temperature Thermal Cycling",
            &img_b,
        ),
    )?;

    let nomad_bin = env!("CARGO_BIN_EXE_nomad");
    let store_str = store_dir.to_str().ok_or("non-utf8 store path")?;
    let inputs_str = inputs_dir.to_str().ok_or("non-utf8 inputs path")?;

    let out = Command::new(nomad_bin)
        .args([
            "scan",
            "--out-dir",
            store_str,
            "--format",
            "json",
            "--no-raster",
            inputs_str,
        ])
        .output()?;
    assert!(
        out.status.success(),
        "--no-raster scan failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["telemetry"]["docs_scanned"], 2);
    assert_eq!(
        parsed["telemetry"]["rasters_analyzed"], 0,
        "--no-raster must skip all raster decoding: {parsed}"
    );
    let findings = parsed["findings"]
        .as_array()
        .ok_or("findings must be array")?;
    assert!(
        !findings
            .iter()
            .any(|f| f["detector_id"].as_u64().is_some_and(|id| (700..=705).contains(&id))),
        "--no-raster must emit 0 raster findings (700..=705): {findings:?}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
