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
    DetectorTelemetry, FindingDisplay, ScanReport, escape_markdown_code_fence,
    escape_markdown_inline, filter_findings, render_json, render_markdown, sanitize_untrusted_text,
};
use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind};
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
