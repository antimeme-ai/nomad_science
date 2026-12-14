//! `nomad` — Thin CLI Spine for `nomad_science` (Wave 3B — Milestone M6a).
//!
//! Subcommands:
//! - `nomad sync`: compiles offline binary registries (`retraction_index.bin`,
//!   `venue_integrity.bin`, `lexicon_automaton.bin`, `iclac_cellosaurus.bin`) and SHA-256 manifest.
//! - `nomad ingest <PATHS>...`: parses PDFs, JATS/TEI XML, and tabular supplements into
//!   atomic zstd `.t0.nsdoc` slabs + `catalog.sqlite` with warm-cache skipping.
//! - `nomad scan <PATHS>...`: runs the complete offline forensic pipeline (`PhantomLint`, `text`,
//!   `refs`, opt-in `--allow-network` online ref check, `stat::nhst`, `stat::expander`), persists
//!   findings idempotently into `catalog.sqlite`, and renders strictly escaped MD/JSON reports.

mod format;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use ns_audit::refs::online::{OnlineConfig, OnlineRefQuery, verify_references_online};
use ns_audit::refs::{
    DETECTOR_REF_HIJACKED_VENUE, DETECTOR_REF_IDENTIFIER_HIJACK, DETECTOR_REF_PAPER_PHANTOM_HIGH,
    DETECTOR_REF_PHANTOM_SINGLE, DETECTOR_REF_RETRACTION, DETECTOR_REF_SNEAKED_M2,
    DocDateMetadata, RefAuditConfig, RefRegistryBundle, audit_refs_document,
};
use ns_audit::stat::expander::{SoftwareAwareToleranceExpander, TableExpanderConfig};
use ns_audit::stat::nhst::{NhstConfig, NhstOutcome, evaluate_nhst_claim_rec};
use ns_audit::sync::{
    FeedSource, ICLAC_CELLOSAURUS_FILENAME, LEXICON_AUTOMATON_FILENAME, SyncConfig, SyncError,
    sync_registries,
};
use ns_audit::text::lexicon::{IclacRegistry, LexiconAutomaton, LexiconBundle};
use ns_audit::text::{
    DETECTOR_TEXT_BIDI_OBFUSCATION, DETECTOR_TEXT_EMPTY, DETECTOR_TEXT_HOMOGLYPH,
    DETECTOR_TEXT_ICLAC_CELL_LINE, DETECTOR_TEXT_LLM_LEAK, DETECTOR_TEXT_SCISLOP_CITATION_ISOLATION,
    DETECTOR_TEXT_SCISLOP_ORPHAN, DETECTOR_TEXT_SCISLOP_REDUNDANCY, DETECTOR_TEXT_TORTURED_PHRASE,
    TextAuditConfig, audit_text_document,
};
use ns_core::catalog::{
    CatalogError, CatalogHandle, DocumentUpsert, FindingFilter, PageErrorRecord,
};
use ns_core::flags::FLAG_PUA_OR_CMAP_ERROR;
use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind};
use ns_core::number::SourceChannel;
use ns_core::slab::{
    BaseSlab, BaseSlabInput, DocView, IR_SCHEMA_VERSION, MethodsMetaRec, PageRec, PdfMetaRec,
    SlabError, decode_base_slab, encode_base_slab,
};
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};
use ns_ingest::jats::{JatsIngestConfig, ingest_jats_bytes};
use ns_ingest::pdf_stream::{PAGE_ERR_STAGE_INGEST, PdfIngestConfig, ingest_pdf_bytes};
use ns_ingest::phantom_lint::{
    DETECTOR_CMAP_BROKEN, DETECTOR_CMAP_DIGIT_TAMPER, DETECTOR_PHANTOM_LINT,
    DETECTOR_PHANTOM_PROMPT_INJECTION,
};
use ns_ingest::table_binder::enrich_slab_input_with_ast_and_tables;
use thiserror::Error;

use crate::format::{
    DetectorTelemetry, FindingDisplay, ScanReport, render_json, render_markdown,
    undecidable_reason_name,
};

const TOOL_SEMVER: u32 = 0x0000_0100; // 0.1.0
const INGEST_ENGINE_VERSION: u32 = 1;

const MIME_PDF: u8 = 1;
const MIME_JATS_XML: u8 = 2;
const MIME_TABULAR_SUPP: u8 = 3;

const INGEST_STATE_OK: u8 = 1;
const INGEST_STATE_PARTIAL: u8 = 2;
const INGEST_STATE_FAILED_CORRUPT: u8 = 3;

const PAGE_ERR_DOC_FAILED: u16 = 1999;

const DETECTOR_STAT_NHST: DetectorId = DetectorId(400);
const DETECTOR_STAT_TABLE_EXPANDER: DetectorId = DetectorId(401);

#[derive(Debug, Error)]
enum CliError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("catalog error: {0}")]
    Catalog(#[from] CatalogError),
    #[error("slab codec error: {0}")]
    Slab(#[from] SlabError),
    #[error("registry sync error: {0}")]
    Sync(#[from] SyncError),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid argument: {0}")]
    InvalidArg(String),
}

#[derive(Debug, Parser)]
#[command(
    name = "nomad",
    version,
    about = "Deterministic scientific forensics engine (air-gapped by default)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Compile offline binary registries and SHA-256 manifest.
    Sync(SyncArgs),
    /// Ingest PDFs, JATS/TEI XML, or tabular supplements into `.t0.nsdoc` slabs + `catalog.sqlite`.
    Ingest(IngestArgs),
    /// Run deterministic forensic auditing pipeline and emit escaped Markdown or JSON report.
    Scan(ScanArgs),
}

#[derive(Debug, Args)]
struct SyncArgs {
    /// Target directory for compiled `.bin` registries and `sync_manifest.sha256`.
    #[arg(long, default_value = "./registries")]
    registry_dir: PathBuf,
    /// Local file path or URL for Crossref Retraction Watch CSV.
    #[arg(long)]
    retraction_watch: Option<String>,
    /// Local file path or URL for Hijacked Journal Checker CSV.
    #[arg(long)]
    hijacked: Option<String>,
    /// Local file path or URL for PPS tortured-phrases lexicon (CSV/TSV/JSON).
    #[arg(long)]
    pps: Option<String>,
    /// Local file path or URL for ICLAC/Cellosaurus misidentified cell lines (TSV/CSV).
    #[arg(long)]
    iclac: Option<String>,
    /// Explicitly allow outbound HTTPS downloads for remote feed URLs.
    #[arg(long, default_value_t = false)]
    allow_network: bool,
}

#[derive(Debug, Args)]
struct IngestArgs {
    /// Output store directory for `slabs/` and `catalog.sqlite`.
    #[arg(long, default_value = "./nomad_out")]
    out_dir: PathBuf,
    /// Optional parent document `DocId` (32-char hex) when ingesting tabular supplements.
    #[arg(long)]
    supplement_of: Option<String>,
    /// One or more input files or directories to ingest.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Md,
    Json,
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Working store directory for `.t0.nsdoc` slabs and `catalog.sqlite` (temp dir if omitted).
    #[arg(long)]
    out_dir: Option<PathBuf>,
    /// Directory containing compiled offline `.bin` registries from `nomad sync`.
    #[arg(long)]
    registry_dir: Option<PathBuf>,
    /// Output report format (`md` or `json`).
    #[arg(long, value_enum, default_value_t = OutputFormat::Md)]
    format: OutputFormat,
    /// Optional output file path for the rendered report (defaults to stdout).
    #[arg(long)]
    report: Option<PathBuf>,
    /// Emit ONLY public-eligible (`EpistemicClass 0-2` & `Inconsistent`) findings and strip local paths.
    #[arg(long, default_value_t = false)]
    public_only: bool,
    /// Explicitly opt into outbound online reference verification (strictly disabled by default).
    #[arg(long, default_value_t = false)]
    allow_network: bool,
    /// Optional parent document `DocId` (32-char hex) for tabular supplements.
    #[arg(long)]
    supplement_of: Option<String>,
    /// One or more input files or directories to scan.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum InputKind {
    Pdf,
    JatsXml,
    TabularSupp,
    Unsupported,
}

struct TempDirGuard {
    path: Option<PathBuf>,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_dir_all(p);
        }
    }
}

struct IngestedDoc {
    doc_id: DocId,
    slab: BaseSlab,
    warm_replayed: bool,
    ingest_findings: Vec<FindingRecord>,
}

fn parse_feed_source(raw: &str) -> FeedSource {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        FeedSource::Url(trimmed.to_owned())
    } else {
        FeedSource::LocalFile(PathBuf::from(trimmed))
    }
}

fn parse_doc_id_hex(raw: &str) -> Result<DocId, CliError> {
    let trimmed = raw.trim();
    let hex = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let val = u128::from_str_radix(hex, 16)
        .map_err(|_| CliError::InvalidArg(format!("invalid DocId hex: '{raw}'")))?;
    Ok(DocId(val))
}

fn classify_input(path: &Path, bytes: &[u8]) -> InputKind {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("pdf") => return InputKind::Pdf,
        Some("xml" | "nxml" | "jats" | "tei") => return InputKind::JatsXml,
        Some("csv" | "tsv" | "xlsx") => return InputKind::TabularSupp,
        _ => {}
    }

    // Magic-byte fallback
    if bytes.starts_with(b"%PDF-") {
        return InputKind::Pdf;
    }
    let trimmed = bytes
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace() || *b == 0xEF || *b == 0xBB || *b == 0xBF)
        .take(16)
        .collect::<Vec<u8>>();
    if trimmed.starts_with(b"<?xml")
        || trimmed.starts_with(b"<article")
        || trimmed.starts_with(b"<TEI")
        || trimmed.starts_with(b"<tei")
    {
        return InputKind::JatsXml;
    }

    InputKind::Unsupported
}

fn is_supported_extension(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("pdf" | "xml" | "nxml" | "jats" | "tei" | "csv" | "tsv" | "xlsx")
    )
}

fn collect_input_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, CliError> {
    let mut files = Vec::new();
    for p in paths {
        if !p.exists() {
            return Err(CliError::InvalidArg(format!(
                "input path does not exist: {}",
                p.display()
            )));
        }
        if p.is_file() {
            files.push(p.clone());
        } else if p.is_dir() {
            collect_dir_recursive(p, &mut files)?;
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn collect_dir_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), CliError> {
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        entries.push(entry.path());
    }
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_dir_recursive(&path, out)?;
        } else if path.is_file() && is_supported_extension(&path) {
            out.push(path);
        }
    }
    Ok(())
}

fn doc_display_label(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .map_or_else(|| path.display().to_string(), str::to_owned)
}

fn detector_display_name(id: DetectorId) -> &'static str {
    match id {
        DETECTOR_PHANTOM_LINT => "phantom_lint",
        DETECTOR_PHANTOM_PROMPT_INJECTION => "phantom_prompt_injection",
        DETECTOR_CMAP_DIGIT_TAMPER => "cmap_digit_tamper",
        DETECTOR_CMAP_BROKEN => "cmap_broken",
        DETECTOR_TEXT_EMPTY => "text_empty",
        DETECTOR_TEXT_HOMOGLYPH => "text_homoglyph",
        DETECTOR_TEXT_TORTURED_PHRASE => "text_tortured_phrase",
        DETECTOR_TEXT_LLM_LEAK => "text_llm_leak",
        DETECTOR_TEXT_ICLAC_CELL_LINE => "text_iclac_cell_line",
        DETECTOR_TEXT_SCISLOP_ORPHAN => "text_scislop_orphan",
        DETECTOR_TEXT_SCISLOP_REDUNDANCY => "text_scislop_redundancy",
        DETECTOR_TEXT_SCISLOP_CITATION_ISOLATION => "text_scislop_citation_isolation",
        DETECTOR_TEXT_BIDI_OBFUSCATION => "text_bidi_obfuscation",
        DETECTOR_REF_RETRACTION => "ref_retraction",
        DETECTOR_REF_HIJACKED_VENUE => "ref_hijacked_venue",
        DETECTOR_REF_PHANTOM_SINGLE => "ref_phantom_single",
        DETECTOR_REF_IDENTIFIER_HIJACK => "ref_identifier_hijack",
        DETECTOR_REF_PAPER_PHANTOM_HIGH => "ref_paper_phantom_high",
        DETECTOR_REF_SNEAKED_M2 => "ref_sneaked_m2",
        DETECTOR_STAT_NHST => "stat_nhst",
        DETECTOR_STAT_TABLE_EXPANDER => "stat_table_expander",
        _ => "unknown_detector",
    }
}

fn is_ingest_detector(id: DetectorId) -> bool {
    matches!(
        id,
        DETECTOR_PHANTOM_LINT
            | DETECTOR_PHANTOM_PROMPT_INJECTION
            | DETECTOR_CMAP_DIGIT_TAMPER
            | DETECTOR_CMAP_BROKEN
    )
}

fn describe_finding(f: &FindingRecord, slab: &BaseSlab) -> String {
    if f.verdict == VerdictKind::Undecidable {
        return format!(
            "Undecidable ({}) from {}",
            undecidable_reason_name(f.undecidable_reason),
            detector_display_name(f.detector_id)
        );
    }
    if is_ingest_detector(f.detector_id)
        && let Ok(txt) = std::str::from_utf8(&f.witness_blob)
        && !txt.trim().is_empty()
    {
        return txt.to_owned();
    }
    if f.detector_id == DETECTOR_STAT_NHST && f.witness_blob.len() >= 36 {
        let outcome = u16::from_le_bytes([f.witness_blob[0], f.witness_blob[1]]);
        let dec_err = f.witness_blob[2] != 0;
        let p_min = f64::from_le_bytes([
            f.witness_blob[4],
            f.witness_blob[5],
            f.witness_blob[6],
            f.witness_blob[7],
            f.witness_blob[8],
            f.witness_blob[9],
            f.witness_blob[10],
            f.witness_blob[11],
        ]);
        let p_max = f64::from_le_bytes([
            f.witness_blob[12],
            f.witness_blob[13],
            f.witness_blob[14],
            f.witness_blob[15],
            f.witness_blob[16],
            f.witness_blob[17],
            f.witness_blob[18],
            f.witness_blob[19],
        ]);
        return format!(
            "NHST outcome={outcome} decision_error={dec_err} recomputed_p=[{p_min:.4e}, {p_max:.4e}]"
        );
    }
    if f.detector_id == DETECTOR_STAT_TABLE_EXPANDER && f.witness_blob.len() >= 15 {
        let tag = f.witness_blob[1];
        let table_id = u32::from_le_bytes([
            f.witness_blob[2],
            f.witness_blob[3],
            f.witness_blob[4],
            f.witness_blob[5],
        ]);
        let imp_cnt = u32::from_le_bytes([
            f.witness_blob[10],
            f.witness_blob[11],
            f.witness_blob[12],
            f.witness_blob[13],
        ]);
        let kind = match tag {
            1 => "SilentDefaultBug",
            2 => "CrossRowSoftwareInconsistency",
            3 => "UniversalRowImpossibility",
            _ => "TableCheck",
        };
        return format!("Table {table_id}: {kind} (impossible_rows={imp_cnt})");
    }
    let s = f.byte_start as usize;
    let e = (f.byte_end as usize).min(slab.text_buf().len());
    if s < e
        && let Ok(snippet) = std::str::from_utf8(&slab.text_buf()[s..e])
    {
        let trimmed = snippet.trim();
        if !trimmed.is_empty() {
            let capped: String = trimmed.chars().take(120).collect();
            return format!("{}: {capped}", detector_display_name(f.detector_id));
        }
    }
    format!(
        "{} (witness={}B)",
        detector_display_name(f.detector_id),
        f.witness_blob.len()
    )
}

fn ingest_or_load_document(
    path: &Path,
    catalog: &CatalogHandle,
    run_id: RunId,
    supplement_of: Option<DocId>,
) -> Result<Option<IngestedDoc>, CliError> {
    let bytes = fs::read(path)?;
    let (doc_id, content_blake3) = DocId::from_raw_bytes(&bytes);
    let kind = classify_input(path, &bytes);
    if kind == InputKind::Unsupported {
        return Ok(None);
    }

    // Warm-cache check: reuse existing verified `.t0.nsdoc` slab without re-parsing!
    if catalog.is_ingested(doc_id, IR_SCHEMA_VERSION, INGEST_ENGINE_VERSION)?
        && let Ok(slab_bytes) = catalog.read_slab_bytes(doc_id, 0)
        && let Ok(slab) = decode_base_slab(&slab_bytes)
    {
        let existing = catalog.query_findings(FindingFilter {
            doc_id: Some(doc_id),
            public_only: false,
            latest_per_finding_id: true,
        })?;
        let ingest_findings: Vec<FindingRecord> = existing
            .into_iter()
            .filter(|f| is_ingest_detector(f.detector_id))
            .map(|mut f| {
                f.run_id = run_id;
                f
            })
            .collect();
        return Ok(Some(IngestedDoc {
            doc_id,
            slab,
            warm_replayed: true,
            ingest_findings,
        }));
    }

    match kind {
        InputKind::Pdf => {
            let pdf_cfg = PdfIngestConfig {
                run_id,
                ..PdfIngestConfig::default()
            };
            match ingest_pdf_bytes(&bytes, &pdf_cfg) {
                Ok(mut pdf_out) => {
                    enrich_slab_input_with_ast_and_tables(&mut pdf_out.slab_input);
                    let enriched_bytes = encode_base_slab(&pdf_out.slab_input)?;
                    let slab = decode_base_slab(&enriched_bytes)?;
                    let state = if pdf_out.page_errors.is_empty() {
                        INGEST_STATE_OK
                    } else {
                        INGEST_STATE_PARTIAL
                    };
                    catalog.upsert_document(DocumentUpsert {
                        doc_id,
                        content_blake3,
                        mime_kind: MIME_PDF,
                        ingest_state: state,
                        ir_schema_ver: IR_SCHEMA_VERSION,
                        ingest_engine_ver: INGEST_ENGINE_VERSION,
                        has_supp_files: pdf_out.slab_input.methods_meta.has_supp_files != 0,
                    })?;
                    catalog.write_slab_atomic(run_id, doc_id, 0, &enriched_bytes)?;
                    for perr in pdf_out.page_errors {
                        catalog.record_page_error(perr)?;
                    }
                    Ok(Some(IngestedDoc {
                        doc_id,
                        slab,
                        warm_replayed: false,
                        ingest_findings: pdf_out.findings,
                    }))
                }
                Err(err) => {
                    catalog.upsert_document(DocumentUpsert {
                        doc_id,
                        content_blake3,
                        mime_kind: MIME_PDF,
                        ingest_state: INGEST_STATE_FAILED_CORRUPT,
                        ir_schema_ver: IR_SCHEMA_VERSION,
                        ingest_engine_ver: INGEST_ENGINE_VERSION,
                        has_supp_files: false,
                    })?;
                    catalog.record_page_error(PageErrorRecord {
                        doc_id,
                        page_idx: 0,
                        stage: PAGE_ERR_STAGE_INGEST,
                        failure_code: PAGE_ERR_DOC_FAILED,
                        detail: err.to_string().into_bytes(),
                    })?;
                    Ok(None)
                }
            }
        }
        InputKind::JatsXml => match ingest_jats_bytes(&bytes, &JatsIngestConfig::default()) {
            Ok(jats_out) => {
                catalog.upsert_document(DocumentUpsert {
                    doc_id,
                    content_blake3,
                    mime_kind: MIME_JATS_XML,
                    ingest_state: INGEST_STATE_OK,
                    ir_schema_ver: IR_SCHEMA_VERSION,
                    ingest_engine_ver: INGEST_ENGINE_VERSION,
                    has_supp_files: jats_out.slab_input.methods_meta.has_supp_files != 0,
                })?;
                catalog.write_slab_atomic(run_id, doc_id, 0, &jats_out.slab_bytes)?;
                Ok(Some(IngestedDoc {
                    doc_id,
                    slab: jats_out.slab,
                    warm_replayed: false,
                    ingest_findings: Vec::new(),
                }))
            }
            Err(err) => {
                catalog.upsert_document(DocumentUpsert {
                    doc_id,
                    content_blake3,
                    mime_kind: MIME_JATS_XML,
                    ingest_state: INGEST_STATE_FAILED_CORRUPT,
                    ir_schema_ver: IR_SCHEMA_VERSION,
                    ingest_engine_ver: INGEST_ENGINE_VERSION,
                    has_supp_files: false,
                })?;
                catalog.record_page_error(PageErrorRecord {
                    doc_id,
                    page_idx: 0,
                    stage: PAGE_ERR_STAGE_INGEST,
                    failure_code: PAGE_ERR_DOC_FAILED,
                    detail: err.to_string().into_bytes(),
                })?;
                Ok(None)
            }
        },
        InputKind::TabularSupp => {
            // Stage tabular supplements cleanly into `.t0.nsdoc` + catalog for Wave 4 M5 PRNG/XLSX scanners.
            let is_xlsx = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("xlsx"));
            let text_buf = if is_xlsx {
                Vec::new()
            } else {
                bytes.clone()
            };
            let raw_stream_buf = if let Some(parent_id) = supplement_of {
                format!("supplement_of={}", parent_id.to_hex()).into_bytes()
            } else {
                Vec::new()
            };
            let slab_input = BaseSlabInput {
                doc_id: doc_id.0,
                content_blake3,
                text_buf,
                raw_stream_buf,
                pages: vec![PageRec {
                    page_idx: 0,
                    span_start: 0,
                    span_end: 0,
                    interval_start: 0,
                    interval_end: 0,
                    page_flags: 0,
                    width_pt: 0.0,
                    height_pt: 0.0,
                    rotation_deg: 0,
                    _reserved: 0,
                }],
                blocks: Vec::new(),
                spans: Vec::new(),
                tables: Vec::new(),
                cells: Vec::new(),
                bindings: Vec::new(),
                numbers: Vec::new(),
                nhst_claims: Vec::new(),
                refs: Vec::new(),
                figures: Vec::new(),
                pdf_meta: PdfMetaRec::default(),
                vector_prims: Vec::new(),
                methods_meta: MethodsMetaRec {
                    has_supp_files: 1,
                    ..MethodsMetaRec::default()
                },
            };
            let slab_bytes = encode_base_slab(&slab_input)?;
            let slab = decode_base_slab(&slab_bytes)?;
            catalog.upsert_document(DocumentUpsert {
                doc_id,
                content_blake3,
                mime_kind: MIME_TABULAR_SUPP,
                ingest_state: INGEST_STATE_OK,
                ir_schema_ver: IR_SCHEMA_VERSION,
                ingest_engine_ver: INGEST_ENGINE_VERSION,
                has_supp_files: true,
            })?;
            catalog.write_slab_atomic(run_id, doc_id, 0, &slab_bytes)?;
            Ok(Some(IngestedDoc {
                doc_id,
                slab,
                warm_replayed: false,
                ingest_findings: Vec::new(),
            }))
        }
        InputKind::Unsupported => Ok(None),
    }
}

fn load_lexicon_bundle(registry_dir: Option<&Path>) -> Option<LexiconBundle> {
    let dir = registry_dir?;
    let pps_path = dir.join(LEXICON_AUTOMATON_FILENAME);
    let iclac_path = dir.join(ICLAC_CELLOSAURUS_FILENAME);

    let pps = if pps_path.exists() {
        LexiconAutomaton::open_registry(&pps_path).ok()
    } else {
        None
    };
    let iclac = if iclac_path.exists() {
        IclacRegistry::open_registry(&iclac_path).ok()
    } else {
        None
    };
    if pps.is_none() && iclac.is_none() {
        None
    } else {
        Some(LexiconBundle { pps, iclac })
    }
}

fn load_ref_registries(registry_dir: Option<&Path>) -> RefRegistryBundle {
    match registry_dir {
        Some(dir) => RefRegistryBundle::open_dir(dir, false).unwrap_or_default(),
        None => RefRegistryBundle::default(),
    }
}

fn extract_inline_doi_opt(raw: &str) -> Option<String> {
    let idx = raw.find("10.")?;
    let rest = &raw[idx..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | ')' | ']'))
        .unwrap_or(rest.len());
    let cand = rest[..end].trim_end_matches(['.', ',', ';']);
    if cand.contains('/') {
        Some(cand.to_owned())
    } else {
        None
    }
}

fn build_online_ref_queries(slab: &BaseSlab) -> Vec<OnlineRefQuery> {
    let text_buf = slab.text_buf();
    let spans = slab.spans();
    let mut out = Vec::with_capacity(slab.refs().len());
    for r in slab.refs() {
        let raw_citation = text_buf
            .get(r.byte_start as usize..r.byte_end as usize)
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("")
            .to_owned();
        let (page_idx, bbox) = spans
            .get(r.span_id as usize)
            .map_or((0, [0.0; 4]), |s| (s.page_idx, s.bbox));
        let doi = extract_inline_doi_opt(&raw_citation);
        out.push(OnlineRefQuery {
            ref_id: r.ref_id,
            raw_citation,
            doi,
            arxiv_id: None,
            title: None,
            authors: Vec::new(),
            et_al: r.et_al != 0,
            year: (r.year != 0).then_some(r.year),
            venue: None,
            isbn: None,
            page_idx,
            bbox,
            byte_start: r.byte_start,
            byte_end: r.byte_end,
        });
    }
    out
}

fn run_sync(args: SyncArgs) -> Result<(), CliError> {
    let any_explicit = args.retraction_watch.is_some()
        || args.hijacked.is_some()
        || args.pps.is_some()
        || args.iclac.is_some();

    let cfg = if any_explicit {
        SyncConfig {
            registry_dir: args.registry_dir,
            allow_network: args.allow_network,
            retraction_watch: args.retraction_watch.as_deref().map(parse_feed_source),
            hijacked_journals: args.hijacked.as_deref().map(parse_feed_source),
            pps_lexicon: args.pps.as_deref().map(parse_feed_source),
            iclac_table: args.iclac.as_deref().map(parse_feed_source),
            ..SyncConfig::default()
        }
    } else {
        SyncConfig {
            registry_dir: args.registry_dir,
            allow_network: args.allow_network,
            ..SyncConfig::default()
        }
    };

    let summary = sync_registries(&cfg)?;
    println!("nomad sync complete:");
    if let Some(s) = &summary.retraction_index {
        println!(
            "  retraction_index: written={} total={} malformed={}",
            s.rows_written, s.rows_total, s.rows_malformed
        );
    }
    if let Some(s) = &summary.venue_integrity {
        println!(
            "  venue_integrity:  written={} total={} malformed={}",
            s.rows_written, s.rows_total, s.rows_malformed
        );
    }
    if let Some(s) = &summary.lexicon_automaton {
        println!(
            "  lexicon_automaton: written={} total={} malformed={}",
            s.rows_written, s.rows_total, s.rows_malformed
        );
    }
    if let Some(s) = &summary.iclac_cellosaurus {
        println!(
            "  iclac_cellosaurus: written={} total={} malformed={}",
            s.rows_written, s.rows_total, s.rows_malformed
        );
    }
    println!("  manifest: {}", summary.manifest_path.display());
    Ok(())
}

fn run_ingest(args: IngestArgs) -> Result<(), CliError> {
    let supplement_of = match args.supplement_of.as_deref() {
        Some(hex) => Some(parse_doc_id_hex(hex)?),
        None => None,
    };
    let files = collect_input_files(&args.paths)?;
    let catalog = CatalogHandle::open(&args.out_dir)?;
    let (_, config_blake3) = DocId::from_raw_bytes(b"nomad-ingest-v1");
    let run_id = catalog.begin_run(TOOL_SEMVER, IR_SCHEMA_VERSION, config_blake3)?;

    let mut ingested = 0u64;
    let mut skipped_warm = 0u64;
    let mut failed_or_unsupported = 0u64;

    for path in &files {
        match ingest_or_load_document(path, &catalog, run_id, supplement_of)? {
            Some(doc) => {
                if doc.warm_replayed {
                    skipped_warm += 1;
                } else {
                    ingested += 1;
                    for f in doc.ingest_findings {
                        catalog.record_finding(f)?;
                    }
                }
            }
            None => {
                failed_or_unsupported += 1;
            }
        }
    }

    catalog.flush()?;
    println!(
        "nomad ingest complete (run_id={}): ingested={} warm_cached={} failed_or_skipped={} out_dir={}",
        run_id.0,
        ingested,
        skipped_warm,
        failed_or_unsupported,
        args.out_dir.display()
    );
    Ok(())
}

fn run_scan(args: ScanArgs) -> Result<(), CliError> {
    let t_start = Instant::now();
    let supplement_of = match args.supplement_of.as_deref() {
        Some(hex) => Some(parse_doc_id_hex(hex)?),
        None => None,
    };
    let files = collect_input_files(&args.paths)?;

    let (store_dir, _temp_guard) = match args.out_dir {
        Some(dir) => (dir, TempDirGuard { path: None }),
        None => {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let tmp = std::env::temp_dir()
                .join(format!("nomad_scan_{}_{nanos}", std::process::id()));
            fs::create_dir_all(&tmp)?;
            (tmp.clone(), TempDirGuard { path: Some(tmp) })
        }
    };

    let catalog = CatalogHandle::open(&store_dir)?;
    let cfg_bytes = [
        b'n',
        b'o',
        b'm',
        b'a',
        b'd',
        b'-',
        b's',
        b'c',
        b'a',
        b'n',
        b'-',
        b'v',
        b'1',
        u8::from(args.allow_network),
        u8::from(args.public_only),
    ];
    let (_, config_blake3) = DocId::from_raw_bytes(&cfg_bytes);
    let run_id = catalog.begin_run(TOOL_SEMVER, IR_SCHEMA_VERSION, config_blake3)?;

    let lexicon_bundle = load_lexicon_bundle(args.registry_dir.as_deref());
    let ref_registries = load_ref_registries(args.registry_dir.as_deref());
    let text_cfg = TextAuditConfig {
        run_id,
        ..TextAuditConfig::default()
    };
    let ref_cfg = RefAuditConfig { run_id };
    let nhst_cfg = NhstConfig::default();
    let expander = SoftwareAwareToleranceExpander::new(TableExpanderConfig::default());

    let mut telemetry = DetectorTelemetry::default();
    let mut display_findings: Vec<FindingDisplay> = Vec::new();

    for path in &files {
        let Some(doc) = ingest_or_load_document(path, &catalog, run_id, supplement_of)? else {
            continue;
        };
        let label = doc_display_label(path);
        let doc_id = doc.doc_id;
        let slab = &doc.slab;

        telemetry.docs_scanned = telemetry.docs_scanned.saturating_add(1);
        if doc.warm_replayed {
            telemetry.docs_warm_replayed = telemetry.docs_warm_replayed.saturating_add(1);
        }
        telemetry.pages_scanned = telemetry
            .pages_scanned
            .saturating_add(slab.pages().len() as u64);
        telemetry.tables_bound = telemetry
            .tables_bound
            .saturating_add(slab.tables().len() as u64);
        telemetry.nhst_checked = telemetry
            .nhst_checked
            .saturating_add(slab.nhst_claims().len() as u64);
        telemetry.refs_checked = telemetry
            .refs_checked
            .saturating_add(slab.refs().len() as u64);

        let view = DocView::try_new(slab, None, None)?;
        let mut doc_findings: Vec<FindingRecord> = doc.ingest_findings;

        // 1. M2a lexical forensics (`text`)
        let text_report = audit_text_document(&view, lexicon_bundle.as_ref(), &text_cfg);
        doc_findings.extend(text_report.findings);

        // 2. M3 offline reference & hijacked-venue forensics (`refs`)
        let doc_dates = DocDateMetadata {
            submission_date: None,
            pub_date: None,
            has_supplementary_files: slab
                .methods_meta()
                .is_some_and(|m| m.has_supp_files != 0),
        };
        let ref_report = audit_refs_document(&view, &doc_dates, &ref_registries, &ref_cfg);
        doc_findings.extend(ref_report.findings);

        // 3. Opt-in online reference verification — STRICTLY ONLY when `--allow-network` is true!
        if args.allow_network {
            let queries = build_online_ref_queries(slab);
            if !queries.is_empty() {
                let online_cfg = OnlineConfig::from_env(true);
                let online_report = verify_references_online(doc_id, run_id, &queries, &online_cfg);
                doc_findings.extend(online_report.findings);
            }
        }

        // 4. M4a exact interval NHST recalculator (`stat::nhst`)
        let spans = slab.spans();
        let numbers = slab.numbers();
        for rec in slab.nhst_claims() {
            let (page_idx, bbox, byte_start, byte_end, cmap_corrupt) = spans
                .get(rec.span_id as usize)
                .map_or((0, [0.0; 4], 0, 0, false), |s| {
                    (
                        s.page_idx,
                        s.bbox,
                        s.byte_start,
                        s.byte_end,
                        (s.prov_flags & FLAG_PUA_OR_CMAP_ERROR) != 0,
                    )
                });
            if cmap_corrupt {
                let fid = FindingId::derive(
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_STAT_NHST,
                    AnchorKind::NhstClaim,
                    u64::from(rec.claim_id),
                    0,
                );
                if let Ok(fr) = FindingRecord::new(
                    fid,
                    run_id,
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_STAT_NHST,
                    EpistemicClass::AdvisoryReview,
                    VerdictKind::Undecidable,
                    UndecidableReason::StreamTruncatedOrCorrupt,
                    0,
                    0,
                    page_idx,
                    bbox,
                    SourceChannel::TextBuf,
                    byte_start,
                    byte_end,
                    Vec::new(),
                ) {
                    doc_findings.push(fr);
                }
                continue;
            }
            let eval = evaluate_nhst_claim_rec(rec, numbers, &nhst_cfg);
            let emit_nhst = eval.verdict != VerdictKind::Consistent
                || eval.outcome == NhstOutcome::SpssZeroPAdvisory;
            if emit_nhst
                && let Ok(fr) = eval.to_finding_record(
                    doc_id,
                    run_id,
                    DETECTOR_STAT_NHST,
                    rec.claim_id,
                    page_idx,
                    bbox,
                    SourceChannel::TextBuf,
                    byte_start,
                    byte_end,
                )
            {
                doc_findings.push(fr);
            }
        }

        // 5. M4b table-global `SoftwareAwareToleranceExpander` (`stat::expander`)
        let methods_meta = slab.methods_meta().copied().unwrap_or_default();
        let cells = slab.cells();
        for table in slab.tables() {
            let c0 = table.cell_start as usize;
            let c1 = (table.cell_end as usize).min(cells.len());
            let table_cmap_corrupt = c0 < c1
                && cells[c0..c1]
                    .iter()
                    .any(|c| (c.prov_flags & FLAG_PUA_OR_CMAP_ERROR) != 0);
            if table_cmap_corrupt {
                let fid = FindingId::derive(
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_STAT_TABLE_EXPANDER,
                    AnchorKind::Table,
                    u64::from(table.table_id),
                    0,
                );
                if let Ok(fr) = FindingRecord::new(
                    fid,
                    run_id,
                    ScopeKind::Document,
                    doc_id.0,
                    DETECTOR_STAT_TABLE_EXPANDER,
                    EpistemicClass::AdvisoryReview,
                    VerdictKind::Undecidable,
                    UndecidableReason::StreamTruncatedOrCorrupt,
                    0,
                    0,
                    table.page_idx,
                    table.bbox,
                    SourceChannel::TextBuf,
                    0,
                    0,
                    Vec::new(),
                ) {
                    doc_findings.push(fr);
                }
                continue;
            }
            let eval = expander.evaluate_table_rec(
                table,
                slab.bindings(),
                numbers,
                &methods_meta,
                None,
            );
            if eval.verdict != VerdictKind::Consistent
                && let Ok(fr) = eval.to_finding_record(
                    doc_id,
                    run_id,
                    DETECTOR_STAT_TABLE_EXPANDER,
                    table,
                )
            {
                doc_findings.push(fr);
            }
        }

        // Persist all findings idempotently into catalog.sqlite and record telemetry
        for finding in doc_findings {
            catalog.record_finding(finding.clone())?;
            *telemetry
                .findings_by_class
                .entry(finding.epistemic_class as u8)
                .or_insert(0) += 1;
            if finding.verdict == VerdictKind::Undecidable {
                *telemetry
                    .undecidable_counts
                    .entry(undecidable_reason_name(finding.undecidable_reason).to_owned())
                    .or_insert(0) += 1;
            }
            let summary = describe_finding(&finding, slab);
            display_findings.push(FindingDisplay {
                detector_name: detector_display_name(finding.detector_id).to_owned(),
                doc_label: label.clone(),
                summary,
                finding,
            });
        }
    }

    catalog.flush()?;
    telemetry.elapsed_ms = t_start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;

    let report = ScanReport {
        run_id: run_id.0,
        telemetry,
        findings: display_findings,
    };

    let rendered = match args.format {
        OutputFormat::Md => render_markdown(&report, args.public_only),
        OutputFormat::Json => render_json(&report, args.public_only)?,
    };

    if let Some(report_path) = args.report {
        if let Some(parent) = report_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(&report_path, rendered.as_bytes())?;
    } else {
        print!("{rendered}");
    }

    Ok(())
}

fn run() -> Result<(), CliError> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Sync(args) => run_sync(args),
        Commands::Ingest(args) => run_ingest(args),
        Commands::Scan(args) => run_scan(args),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
