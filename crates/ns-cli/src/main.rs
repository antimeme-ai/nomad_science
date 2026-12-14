//! `nomad` — Parallel Forensic CLI Spine for `nomad_science` (Wave 5A — Slice A + B Full Wiring).
//!
//! Subcommands:
//! - `nomad sync`: compiles offline binary registries (`retraction_index.bin`,
//!   `venue_integrity.bin`, `lexicon_automaton.bin`, `iclac_cellosaurus.bin`) and SHA-256 manifest.
//! - `nomad ingest <PATHS>...`: parses PDFs, JATS/TEI XML, and tabular supplements in parallel
//!   via `rayon` into atomic zstd `.t0.nsdoc` slabs + single-writer WAL `catalog.sqlite`.
//! - `nomad scan <PATHS>...`: runs the complete offline forensic pipeline in parallel across
//!   documents (`PhantomLint`, `text`, `vector`, `refs`, opt-in `--allow-network` online ref
//!   check, `stat::nhst`, `stat::expander` with cross-detector vector tool profile, `stat::sem`,
//!   `stat::carlisle`, `stat::terminal_digits`, `stat::port`, and `prng`/`.csv`/`.tsv`/`.xlsx`),
//!   persists findings idempotently via the single-writer SQLite WAL actor, and renders strictly
//!   escaped Markdown or JSON reports with deterministic ordering.

mod format;
mod stream;
mod tar_bundle;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use ns_audit::corpus_reuse::{
    CorpusReuseConfig, DETECTOR_DATA_TABLE_REUSE, DETECTOR_RASTER_CROSS_PAPER_PARTIAL,
    DocReuseEntry, TableColumnSignature, audit_corpus_reuse, build_table_column_signature,
    extract_title_shingles,
};
use ns_audit::prng::matcher::{MIN_COLUMN_LEN, NumericColumn, SeedBankIndex};
use ns_audit::prng::{
    DETECTOR_PRNG_CHAINED_OFFSET, DETECTOR_PRNG_LATTICE_MSVCRT15, DETECTOR_PRNG_LATTICE_VBA24,
    DETECTOR_PRNG_SEED_MATCH, DETECTOR_XLSX_ARCHIVE_ERROR, DETECTOR_XLSX_CALC_CHAIN,
    DETECTOR_XLSX_HIDDEN_SHEET, DETECTOR_XLSX_PRECISION_MASK, DETECTOR_XLSX_VOLATILE_RAND,
    audit_csv_bytes, audit_prng_table_columns, audit_xlsx_bytes_with_simulation_label,
};
use ns_audit::raster::{
    DETECTOR_RASTER_COPY_MOVE_CLONE, DETECTOR_RASTER_EDIT_ARTIFACT,
    DETECTOR_RASTER_PANEL_DUPLICATION, DETECTOR_RASTER_PLOT_CURVE_REUSE,
    DETECTOR_RASTER_SPLICE_SEAM, RasterAuditConfig, RasterInput, audit_raster_document,
};
use ns_audit::refs::online::{OnlineConfig, OnlineRefQuery, verify_references_online};
use ns_audit::refs::{
    DETECTOR_REF_HIJACKED_VENUE, DETECTOR_REF_IDENTIFIER_HIJACK, DETECTOR_REF_PAPER_PHANTOM_HIGH,
    DETECTOR_REF_PHANTOM_SINGLE, DETECTOR_REF_RETRACTION, DETECTOR_REF_SNEAKED_M2,
    DocDateMetadata, RefAuditConfig, RefRegistryBundle, audit_refs_document,
};
use ns_audit::stat::carlisle::{
    CarlisleArmSummary, CarlisleBaselineVar, CarlisleConfig, CarlisleInput,
    DESIGN_FLAG_NON_RANDOMIZED, DETECTOR_STAT_CARLISLE_STOUFFER,
    DETECTOR_STAT_TERMINAL_DIGIT_CHI2, TerminalDigitConfig, TerminalDigitInput,
    check_terminal_digits, evaluate_carlisle_baseline,
};
use ns_audit::stat::exact_int::{ExactDecimalInterval, ExactRoundingMode, JitterPolicy};
use ns_audit::stat::expander::{SoftwareAwareToleranceExpander, TableExpanderConfig};
use ns_audit::stat::granularity::{GranularityKind, check_sem_cr_ave};
use ns_audit::stat::matrix_anova::{
    CORR_FLAG_DIAGONAL_RELIABILITY, CORR_FLAG_DISATTENUATED, CORR_FLAG_META_ANALYTIC,
    CORR_FLAG_NON_SYMMETRIC, CORR_FLAG_NONE, CORR_FLAG_PAIRWISE_MISSING,
    CORR_FLAG_PARTIAL_OR_SEMIPARTIAL, CORR_FLAG_POLYCHORIC_OR_TETRACHORIC,
    CORR_FLAG_SPLIT_TRIANGLE, CorrMatrixInput, DETECTOR_STAT_PORT_CORR_MATRIX,
    DETECTOR_STAT_SUMMARY_ANOVA, PortConfig, check_correlation_matrix_port,
};
use ns_audit::stat::nhst::{NhstConfig, NhstOutcome, evaluate_nhst_claim_rec};
use ns_audit::sync::{
    FeedSource, ICLAC_CELLOSAURUS_FILENAME, LEXICON_AUTOMATON_FILENAME, SyncConfig, SyncError,
    sync_registries,
};
use ns_audit::text::lexicon::{IclacRegistry, LexiconAutomaton, LexiconBundle};
use ns_audit::text::{
    DETECTOR_TEXT_BIDI_OBFUSCATION, DETECTOR_TEXT_EMPTY, DETECTOR_TEXT_HOMOGLYPH,
    DETECTOR_TEXT_ICLAC_CELL_LINE, DETECTOR_TEXT_LLM_LEAK,
    DETECTOR_TEXT_SCISLOP_CITATION_ISOLATION, DETECTOR_TEXT_SCISLOP_ORPHAN,
    DETECTOR_TEXT_SCISLOP_REDUNDANCY, DETECTOR_TEXT_TORTURED_PHRASE, TextAuditConfig,
    audit_text_document,
};
use ns_audit::vector::{
    DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH, DETECTOR_VECTOR_BIMODAL_MARKER,
    DETECTOR_VECTOR_CURVE_REUSE, DETECTOR_VECTOR_ERRORBAR_ANOMALY,
    DETECTOR_VECTOR_INTERIOR_OCCLUSION, DETECTOR_VECTOR_SCATTER_REUSE,
    DETECTOR_VECTOR_SPECTRUM_BEZIER, VectorAuditConfig, audit_vector_document,
};
use ns_core::catalog::{
    CatalogError, CatalogHandle, DocumentUpsert, FindingFilter, PageErrorRecord,
};
use ns_core::flags::{
    ABSENT_BLOCK_ID, ABSENT_NUM_ID, ABSENT_SCALE_BOUND, BLOCK_KIND_HEADING, CELL_ROLE_COL_HEADER,
    CELL_ROLE_DATA, CELL_ROLE_ROW_STUB, CELL_ROLE_SEM_AVE, CELL_ROLE_SEM_CR,
    CELL_ROLE_SEM_LOADING, CELL_ROLE_SUPER_HEADER, CELL_ROLE_TOTAL_ROW, CONF_Q16_HIGH,
    CONF_Q16_LOW_THRESHOLD, DISP_KIND_SD, EST_FLAG_LOW_SLOT_CONFIDENCE, EST_FLAG_PROPORTION_N_PCT,
    EST_FLAG_SEM_MEASUREMENT, FLAG_PUA_OR_CMAP_ERROR, GRANULARITY_BINARY, GRANULARITY_CONTINUOUS,
    GRANULARITY_INTEGER, GRANULARITY_LIKERT_MEAN,
};
use ns_core::ids::{AnchorKind, DetectorId, DocId, FindingId, RunId, ScopeKind, ToolProfileId};
use ns_core::number::{
    Comparator, PROSE_CELL_ID, ReportedNumber, SourceChannel, UNKNOWN_PRECISION_EXP,
};
use ns_core::slab::{
    BaseSlab, BaseSlabInput, DocView, IR_SCHEMA_VERSION, MethodsMetaRec, NhstClaimRec, PageRec,
    PdfMetaRec, SlabError, SpanRec, TableCellRec, TableRec, decode_base_slab, encode_base_slab,
};
use ns_core::verdict::{EpistemicClass, FindingRecord, UndecidableReason, VerdictKind};
use ns_ingest::jats::{JatsIngestConfig, ingest_jats_bytes};
use ns_ingest::methods_meta::DESIGN_FLAG_SIMULATION_OR_SYNTHETIC;
use ns_ingest::num_tokenizer::{ABSENT_SPAN_ID, parse_reported_number};
use ns_ingest::pdf_stream::{PAGE_ERR_STAGE_INGEST, PdfIngestConfig, ingest_pdf_bytes};
use ns_ingest::phantom_lint::{
    DETECTOR_CMAP_BROKEN, DETECTOR_CMAP_DIGIT_TAMPER, DETECTOR_PHANTOM_LINT,
    DETECTOR_PHANTOM_PROMPT_INJECTION,
};
use ns_ingest::raster_extract::ExtractedRaster;
use ns_ingest::table_binder::enrich_slab_input_with_ast_and_tables;
use rayon::prelude::*;
use thiserror::Error;

use crate::format::{
    DetectorTelemetry, FindingDisplay, ScanReport, detector_name, render_json, render_markdown,
    undecidable_reason_name,
};
use crate::stream::{ReduceArgs, StreamArgs, run_reduce, run_stream};

const TOOL_SEMVER: u32 = 0x0000_0100; // 0.1.0
const INGEST_ENGINE_VERSION: u32 = 1;

const MIME_PDF: u8 = 1;
const MIME_JATS_XML: u8 = 2;
const MIME_TABULAR_SUPP: u8 = 3;

const INGEST_STATE_OK: u8 = 1;
const INGEST_STATE_PARTIAL: u8 = 2;
const INGEST_STATE_FAILED_CORRUPT: u8 = 3;

const PAGE_ERR_DOC_FAILED: u16 = 1999;
const MAX_INPUT_FILE_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB hard cap per input file

pub(crate) const DETECTOR_STAT_NHST: DetectorId = DetectorId(400);
pub(crate) const DETECTOR_STAT_TABLE_EXPANDER: DetectorId = DetectorId(401);
const DETECTOR_STAT_SEM_CR_AVE: DetectorId = DetectorId(402);

// Compile-time invariants keeping `format::detector_name` locked 1-to-1 with crate constants.
const _: () = {
    assert!(DETECTOR_PHANTOM_LINT.0 == 100);
    assert!(DETECTOR_PHANTOM_PROMPT_INJECTION.0 == 101);
    assert!(DETECTOR_CMAP_DIGIT_TAMPER.0 == 102);
    assert!(DETECTOR_CMAP_BROKEN.0 == 103);
    assert!(DETECTOR_TEXT_EMPTY.0 == 200);
    assert!(DETECTOR_TEXT_HOMOGLYPH.0 == 201);
    assert!(DETECTOR_TEXT_TORTURED_PHRASE.0 == 202);
    assert!(DETECTOR_TEXT_LLM_LEAK.0 == 203);
    assert!(DETECTOR_TEXT_ICLAC_CELL_LINE.0 == 204);
    assert!(DETECTOR_TEXT_SCISLOP_ORPHAN.0 == 205);
    assert!(DETECTOR_TEXT_SCISLOP_REDUNDANCY.0 == 206);
    assert!(DETECTOR_TEXT_SCISLOP_CITATION_ISOLATION.0 == 207);
    assert!(DETECTOR_TEXT_BIDI_OBFUSCATION.0 == 208);
    assert!(DETECTOR_REF_RETRACTION.0 == 300);
    assert!(DETECTOR_REF_HIJACKED_VENUE.0 == 301);
    assert!(DETECTOR_REF_PHANTOM_SINGLE.0 == 302);
    assert!(DETECTOR_REF_IDENTIFIER_HIJACK.0 == 303);
    assert!(DETECTOR_REF_PAPER_PHANTOM_HIGH.0 == 304);
    assert!(DETECTOR_REF_SNEAKED_M2.0 == 305);
    assert!(DETECTOR_STAT_NHST.0 == 400);
    assert!(DETECTOR_STAT_TABLE_EXPANDER.0 == 401);
    assert!(DETECTOR_STAT_SEM_CR_AVE.0 == 402);
    assert!(DETECTOR_STAT_PORT_CORR_MATRIX.0 == 410);
    assert!(DETECTOR_STAT_SUMMARY_ANOVA.0 == 411);
    assert!(DETECTOR_STAT_CARLISLE_STOUFFER.0 == 412);
    assert!(DETECTOR_STAT_TERMINAL_DIGIT_CHI2.0 == 413);
    assert!(DETECTOR_PRNG_SEED_MATCH.0 == 500);
    assert!(DETECTOR_PRNG_CHAINED_OFFSET.0 == 501);
    assert!(DETECTOR_PRNG_LATTICE_MSVCRT15.0 == 502);
    assert!(DETECTOR_PRNG_LATTICE_VBA24.0 == 503);
    assert!(DETECTOR_XLSX_CALC_CHAIN.0 == 504);
    assert!(DETECTOR_XLSX_HIDDEN_SHEET.0 == 505);
    assert!(DETECTOR_XLSX_VOLATILE_RAND.0 == 506);
    assert!(DETECTOR_XLSX_PRECISION_MASK.0 == 507);
    assert!(DETECTOR_XLSX_ARCHIVE_ERROR.0 == 508);
    assert!(DETECTOR_VECTOR_BIMODAL_MARKER.0 == 600);
    assert!(DETECTOR_VECTOR_INTERIOR_OCCLUSION.0 == 601);
    assert!(DETECTOR_VECTOR_SPECTRUM_BEZIER.0 == 602);
    assert!(DETECTOR_VECTOR_CURVE_REUSE.0 == 603);
    assert!(DETECTOR_VECTOR_SCATTER_REUSE.0 == 604);
    assert!(DETECTOR_VECTOR_ERRORBAR_ANOMALY.0 == 605);
    assert!(DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH.0 == 606);
    assert!(DETECTOR_RASTER_PANEL_DUPLICATION.0 == 700);
    assert!(DETECTOR_RASTER_COPY_MOVE_CLONE.0 == 701);
    assert!(DETECTOR_RASTER_SPLICE_SEAM.0 == 702);
    assert!(DETECTOR_RASTER_PLOT_CURVE_REUSE.0 == 703);
    assert!(DETECTOR_RASTER_EDIT_ARTIFACT.0 == 704);
    assert!(DETECTOR_RASTER_CROSS_PAPER_PARTIAL.0 == 705);
    assert!(DETECTOR_DATA_TABLE_REUSE.0 == 706);
};

#[derive(Debug, Error)]
pub(crate) enum CliError {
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
    #[error("registry error: {0}")]
    Registry(String),
    #[error("input file {} exceeds hard size limit of {limit} bytes", path.display())]
    InputTooLarge { path: PathBuf, limit: u64 },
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
    /// Stream `.tar.gz`/directory article bundles in constant-memory micro-batches to NDJSON + `.nssig` shards.
    Stream(StreamArgs),
    /// Reduce `.nssig` / `.nssig.zst` signature shards across a corpus to emit cross-paper reuse NDJSON.
    Reduce(ReduceArgs),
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
    /// Disable raster decoding and image forensics (700..=705) for fast text-only scans.
    #[arg(long, default_value_t = false)]
    no_raster: bool,
    /// Disable post-scan cross-document corpus reuse analysis across multiple documents.
    #[arg(long, default_value_t = false)]
    no_corpus_reuse: bool,
    /// Optional parent document `DocId` (32-char hex) for tabular supplements.
    #[arg(long)]
    supplement_of: Option<String>,
    /// One or more input files or directories to scan.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum InputKind {
    Pdf,
    JatsXml,
    Csv,
    Tsv,
    Xlsx,
    Unsupported,
}

impl InputKind {
    const fn is_tabular(self) -> bool {
        matches!(self, Self::Csv | Self::Tsv | Self::Xlsx)
    }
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

struct LoadedInput {
    label: String,
    bytes: Vec<u8>,
    doc_id: DocId,
    content_blake3: [u8; 32],
    kind: InputKind,
}

struct PreparedDoc {
    input: LoadedInput,
    warm_slab_bytes: Option<Vec<u8>>,
    warm_ingest_findings: Vec<FindingRecord>,
}

struct ColdPersistPayload {
    upsert: DocumentUpsert,
    slab_bytes: Option<Vec<u8>>,
    page_errors: Vec<PageErrorRecord>,
}

struct ColdParseOutput {
    parsed: Option<(BaseSlab, Vec<FindingRecord>)>,
    persist: ColdPersistPayload,
    extracted_rasters: Vec<ExtractedRaster>,
}

struct IngestWorkerResult {
    doc_id: DocId,
    warm_replayed: bool,
    supported: bool,
    succeeded: bool,
    cold_persist: Option<ColdPersistPayload>,
    ingest_findings: Vec<FindingRecord>,
}

struct DocScanOutcome {
    doc_id: DocId,
    doc_label: String,
    warm_replayed: bool,
    skipped: bool,
    cold_persist: Option<ColdPersistPayload>,
    findings: Vec<FindingRecord>,
    display_findings: Vec<FindingDisplay>,
    pages_scanned: u64,
    tables_bound: u64,
    nhst_checked: u64,
    refs_checked: u64,
    vector_checked: u64,
    rasters_analyzed: u64,
    prng_columns_checked: u64,
    xlsx_sheets_checked: u64,
    reuse_entry: Option<DocReuseEntry>,
}

pub(crate) struct SharedScanContext<'a> {
    pub(crate) run_id: RunId,
    pub(crate) supplement_of: Option<DocId>,
    pub(crate) allow_network: bool,
    pub(crate) no_raster: bool,
    pub(crate) no_corpus_reuse: bool,
    pub(crate) lexicon_bundle: Option<&'a LexiconBundle>,
    pub(crate) ref_registries: &'a RefRegistryBundle,
    pub(crate) seed_bank: &'a SeedBankIndex,
    pub(crate) text_cfg: &'a TextAuditConfig,
    pub(crate) ref_cfg: &'a RefAuditConfig,
    pub(crate) nhst_cfg: &'a NhstConfig,
    pub(crate) expander: &'a SoftwareAwareToleranceExpander,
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

pub(crate) fn classify_input(path: &Path, bytes: &[u8]) -> InputKind {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("pdf") => return InputKind::Pdf,
        Some("xml" | "nxml" | "jats" | "tei") => return InputKind::JatsXml,
        Some("csv") => return InputKind::Csv,
        Some("tsv") => return InputKind::Tsv,
        Some("xlsx") => return InputKind::Xlsx,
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

pub(crate) fn is_supported_extension(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("pdf" | "xml" | "nxml" | "jats" | "tei" | "csv" | "tsv" | "xlsx")
    )
}

#[cfg(unix)]
pub(crate) fn file_identity_key(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn collect_input_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, CliError> {
    let mut files = Vec::new();
    #[cfg(unix)]
    let mut seen_dirs: HashSet<(u64, u64)> = HashSet::new();
    #[cfg(unix)]
    let mut seen_files: HashSet<(u64, u64)> = HashSet::new();

    for p in paths {
        let meta = fs::symlink_metadata(p).map_err(|_| {
            CliError::InvalidArg(format!("input path does not exist: {}", p.display()))
        })?;
        // Never follow symlinks (prevents symlink DAG DoS and directory escape).
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            #[cfg(unix)]
            if !seen_files.insert(file_identity_key(&meta)) {
                continue;
            }
            files.push(p.clone());
        } else if meta.is_dir() {
            #[cfg(unix)]
            if !seen_dirs.insert(file_identity_key(&meta)) {
                continue;
            }
            collect_dir_recursive(
                p,
                &mut files,
                #[cfg(unix)]
                &mut seen_dirs,
                #[cfg(unix)]
                &mut seen_files,
            )?;
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn collect_dir_recursive(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    #[cfg(unix)] seen_dirs: &mut HashSet<(u64, u64)>,
    #[cfg(unix)] seen_files: &mut HashSet<(u64, u64)>,
) -> Result<(), CliError> {
    let mut entries: Vec<(PathBuf, fs::FileType)> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        entries.push((entry.path(), ft));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (path, ft) in entries {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if ft.is_dir() && meta.is_dir() {
            #[cfg(unix)]
            if !seen_dirs.insert(file_identity_key(&meta)) {
                continue;
            }
            collect_dir_recursive(
                &path,
                out,
                #[cfg(unix)]
                seen_dirs,
                #[cfg(unix)]
                seen_files,
            )?;
        } else if ft.is_file() && meta.is_file() && is_supported_extension(&path) {
            #[cfg(unix)]
            if !seen_files.insert(file_identity_key(&meta)) {
                continue;
            }
            out.push(path);
        }
    }
    Ok(())
}

fn read_bounded_file(path: &Path) -> Result<Option<Vec<u8>>, CliError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(None);
    }
    if meta.len() > MAX_INPUT_FILE_BYTES {
        return Err(CliError::InputTooLarge {
            path: path.to_path_buf(),
            limit: MAX_INPUT_FILE_BYTES,
        });
    }
    let file = File::open(path)?;
    let cap = usize::try_from(meta.len().min(MAX_INPUT_FILE_BYTES)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(MAX_INPUT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_INPUT_FILE_BYTES {
        return Err(CliError::InputTooLarge {
            path: path.to_path_buf(),
            limit: MAX_INPUT_FILE_BYTES,
        });
    }
    Ok(Some(buf))
}

pub(crate) fn doc_display_label(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .map_or_else(|| path.display().to_string(), str::to_owned)
}

fn load_inputs_parallel(files: &[PathBuf]) -> Result<Vec<LoadedInput>, CliError> {
    let loaded: Result<Vec<Option<LoadedInput>>, CliError> = files
        .par_iter()
        .map(|path| {
            let Some(bytes) = read_bounded_file(path)? else {
                return Ok(None);
            };
            let (doc_id, content_blake3) = DocId::from_raw_bytes(&bytes);
            let kind = classify_input(path, &bytes);
            let label = doc_display_label(path);
            Ok(Some(LoadedInput {
                label,
                bytes,
                doc_id,
                content_blake3,
                kind,
            }))
        })
        .collect();
    Ok(loaded?.into_iter().flatten().collect())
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

fn read_le_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_le_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_le_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_le_f32(b: &[u8], off: usize) -> Option<f32> {
    let s = b.get(off..off + 4)?;
    Some(f32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_le_f64(b: &[u8], off: usize) -> Option<f64> {
    let s = b.get(off..off + 8)?;
    Some(f64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

const fn curve_flip_mode_name(mode: u8) -> &'static str {
    match mode {
        0 => "normal",
        1 => "h_mirror",
        2 => "v_flip",
        _ => "unknown",
    }
}

const fn panel_transform_name(code: u8) -> &'static str {
    match code & 0x0f {
        0 => "orig",
        1 => "flipH",
        2 => "flipV",
        3 => "rot90",
        4 => "rot180",
        5 => "rot270",
        6 => "transpose",
        7 => "antitranspose",
        8 => "orig+invert",
        9 => "flipH+invert",
        10 => "flipV+invert",
        11 => "rot90+invert",
        12 => "rot180+invert",
        13 => "rot270+invert",
        14 => "transpose+invert",
        _ => "antitranspose+invert",
    }
}

const fn copy_move_kind_name(kind: u8) -> &'static str {
    match kind {
        0 => "dup",
        1 => "clone",
        2 => "mirror",
        3 => "invert_dup",
        4 => "invert_mirror",
        _ => "unknown",
    }
}

const fn keypoint_view_name(view: u8) -> &'static str {
    match view {
        0 => "orig",
        1 => "flipH",
        2 => "invert",
        3 => "flipH+invert",
        _ => "unknown",
    }
}

pub(crate) fn describe_corpus_finding(f: &FindingRecord, label_a: &str, label_b: &str) -> String {
    let wb = &f.witness_blob;
    if f.detector_id == DETECTOR_VECTOR_CURVE_REUSE
        && wb.starts_with(b"CCRV")
        && let (Some(pa), Some(pb), Some(&flip), Some(r2_q16)) = (
            read_le_u32(wb, 20),
            read_le_u32(wb, 24),
            wb.get(28),
            read_le_u16(wb, 29),
        )
    {
        let r2 = f64::from(r2_q16) / 65_535.0;
        return format!(
            "Cross-paper vector curve reuse ({label_a} p.{pa} <-> {label_b} p.{pb}, mode={}, R2={r2:.4})",
            curve_flip_mode_name(flip)
        );
    }
    if f.detector_id == DETECTOR_VECTOR_SCATTER_REUSE
        && wb.starts_with(b"CSCT")
        && let (Some(pa), Some(pb), Some(matched), Some(rmse_q16)) = (
            read_le_u32(wb, 20),
            read_le_u32(wb, 24),
            read_le_u32(wb, 28),
            read_le_u16(wb, 32),
        )
    {
        let rmse = f64::from(rmse_q16) / 65_535.0;
        return format!(
            "Cross-paper vector scatter reuse ({label_a} p.{pa} <-> {label_b} p.{pb}, matched={matched}, bidir_rmse={rmse:.4})"
        );
    }
    if f.detector_id == DETECTOR_RASTER_PANEL_DUPLICATION
        && wb.starts_with(b"CPAN")
        && let (Some(pa), Some(pb), Some(&tcode), Some(ncc_q16), Some(hp_q16)) = (
            read_le_u32(wb, 20),
            read_le_u32(wb, 24),
            wb.get(28),
            read_le_u16(wb, 29),
            read_le_u16(wb, 31),
        )
    {
        let ncc = f64::from(ncc_q16) / 65_535.0;
        let hp = f64::from(hp_q16) / 65_535.0;
        return format!(
            "Cross-paper raster panel duplication ({label_a} p.{pa} <-> {label_b} p.{pb}, transform={}, ncc={ncc:.4}, hp_ncc={hp:.4})",
            panel_transform_name(tcode)
        );
    }
    if f.detector_id == DETECTOR_RASTER_CROSS_PAPER_PARTIAL
        && wb.starts_with(b"CKPT")
        && let (Some(pa), Some(pb), Some(&is_plot), Some(&view), Some(inliers), Some(scale_q16)) = (
            read_le_u32(wb, 20),
            read_le_u32(wb, 24),
            wb.get(28),
            wb.get(29),
            read_le_u32(wb, 30),
            read_le_u16(wb, 34),
        )
    {
        let chan = if is_plot != 0 { "plot" } else { "photo" };
        let scale = f64::from(scale_q16) / 10_000.0;
        return format!(
            "Cross-paper raster {chan} partial-crop reuse ({label_a} p.{pa} <-> {label_b} p.{pb}, view={}, inliers={inliers}, scale={scale:.3})",
            keypoint_view_name(view)
        );
    }
    if f.detector_id == DETECTOR_DATA_TABLE_REUSE
        && wb.starts_with(b"CTBL")
        && let (Some(pa), Some(pb), Some(len), Some(&mode), Some(r_q16)) = (
            read_le_u32(wb, 20),
            read_le_u32(wb, 24),
            read_le_u16(wb, 28),
            wb.get(30),
            read_le_u16(wb, 31),
        )
    {
        let mode_str = if mode == 0 { "exact" } else { "affine" };
        let r = f64::from(r_q16) / 65_535.0;
        return format!(
            "Cross-paper data-table column reuse ({label_a} p.{pa} <-> {label_b} p.{pb}, mode={mode_str}, len={len}, r={r:.4})"
        );
    }
    format!(
        "Cross-paper {} ({label_a} <-> {label_b}, witness={}B)",
        detector_name(f.detector_id),
        wb.len()
    )
}

fn describe_finding(f: &FindingRecord, slab: &BaseSlab) -> String {
    describe_finding_with_text(f, slab.text_buf())
}

pub(crate) fn describe_finding_with_text(f: &FindingRecord, text_buf: &[u8]) -> String {
    if f.verdict == VerdictKind::Undecidable {
        if f.detector_id == DETECTOR_XLSX_ARCHIVE_ERROR
            && let Ok(txt) = std::str::from_utf8(&f.witness_blob)
            && !txt.trim().is_empty()
        {
            return format!("XLSX archive error: {}", txt.trim());
        }
        return format!(
            "Undecidable ({}) from {}",
            undecidable_reason_name(f.undecidable_reason),
            detector_name(f.detector_id)
        );
    }
    if is_ingest_detector(f.detector_id)
        && let Ok(txt) = std::str::from_utf8(&f.witness_blob)
        && !txt.trim().is_empty()
    {
        return txt.to_owned();
    }
    if f.detector_id == DETECTOR_STAT_NHST
        && let (Some(outcome), Some(&dec_b), Some(p_min), Some(p_max)) = (
            read_le_u16(&f.witness_blob, 0),
            f.witness_blob.get(2),
            read_le_f64(&f.witness_blob, 4),
            read_le_f64(&f.witness_blob, 12),
        )
    {
        let dec_err = dec_b != 0;
        return format!(
            "NHST outcome={outcome} decision_error={dec_err} recomputed_p=[{p_min:.4e}, {p_max:.4e}]"
        );
    }
    if f.detector_id == DETECTOR_STAT_TABLE_EXPANDER
        && let (Some(&tag), Some(table_id), Some(imp_cnt)) = (
            f.witness_blob.get(1),
            read_le_u32(&f.witness_blob, 2),
            read_le_u32(&f.witness_blob, 10),
        )
    {
        let kind = match tag {
            1 => "SilentDefaultBug",
            2 => "CrossRowSoftwareInconsistency",
            3 => "UniversalRowImpossibility",
            _ => "TableCheck",
        };
        return format!("Table {table_id}: {kind} (impossible_rows={imp_cnt})");
    }
    if f.detector_id == DETECTOR_STAT_SEM_CR_AVE
        && let (Some(table_id), Some(cidx), Some(cr_lo), Some(cr_hi), Some(ave_lo), Some(ave_hi)) = (
            read_le_u32(&f.witness_blob, 0),
            read_le_u16(&f.witness_blob, 4),
            read_le_f64(&f.witness_blob, 8),
            read_le_f64(&f.witness_blob, 16),
            read_le_f64(&f.witness_blob, 24),
            read_le_f64(&f.witness_blob, 32),
        )
    {
        return format!(
            "Table {table_id} construct {cidx}: SEM CR/AVE impossibility (CR=[{cr_lo:.3}, {cr_hi:.3}], AVE=[{ave_lo:.3}, {ave_hi:.3}])"
        );
    }
    if f.detector_id == DETECTOR_STAT_PORT_CORR_MATRIX
        && let (Some(dim), Some(raw_lmin), Some(dual_obj)) = (
            read_le_u16(&f.witness_blob, 2),
            read_le_f64(&f.witness_blob, 4),
            read_le_f64(&f.witness_blob, 20),
        )
    {
        return format!(
            "PORT correlation matrix (dim={dim}): SDP infeasible (raw_lambda_min={raw_lmin:.4}, dual_obj={dual_obj:.4e})"
        );
    }
    if f.detector_id == DETECTOR_STAT_CARLISLE_STOUFFER
        && let (Some(outcome), Some(vars), Some(z), Some(p_two)) = (
            read_le_u16(&f.witness_blob, 0),
            read_le_u16(&f.witness_blob, 2),
            read_le_f64(&f.witness_blob, 4),
            read_le_f64(&f.witness_blob, 12),
        )
    {
        let label = match outcome {
            1 => "SuspiciouslySimilar",
            2 => "SuspiciouslyDissimilar",
            _ => "CarlisleBaseline",
        };
        return format!("Carlisle-Stouffer {label} (vars={vars}, Z={z:.2}, p={p_two:.3e})");
    }
    if f.detector_id == DETECTOR_STAT_TERMINAL_DIGIT_CHI2
        && let (Some(cnt), Some(chi2), Some(p_val)) = (
            read_le_u32(&f.witness_blob, 2),
            read_le_f64(&f.witness_blob, 6),
            read_le_f64(&f.witness_blob, 14),
        )
    {
        return format!("Terminal-digit chi2 non-uniform (n={cnt}, chi2={chi2:.2}, p={p_val:.3e})");
    }
    if matches!(
        f.detector_id,
        DETECTOR_PRNG_SEED_MATCH | DETECTOR_PRNG_CHAINED_OFFSET
    ) && let (Some(engine), Some(&dist), Some(seed), Some(offset), Some(len)) = (
        read_le_u16(&f.witness_blob, 0),
        f.witness_blob.get(2),
        read_le_u64(&f.witness_blob, 4),
        read_le_u32(&f.witness_blob, 12),
        read_le_u32(&f.witness_blob, 16),
    ) {
        let dist_str = if dist == 1 { "Normal" } else { "Uniform" };
        let kind = if f.detector_id == DETECTOR_PRNG_CHAINED_OFFSET {
            "PRNG chained offset match"
        } else {
            "PRNG seed match"
        };
        return format!(
            "{kind} (engine_id={engine}, dist={dist_str}, seed={seed}, offset={offset}, len={len})"
        );
    }
    if matches!(
        f.detector_id,
        DETECTOR_PRNG_LATTICE_MSVCRT15 | DETECTOR_PRNG_LATTICE_VBA24
    ) && let (Some(modulus), Some(len), Some(p_val)) = (
        read_le_u32(&f.witness_blob, 4),
        read_le_u32(&f.witness_blob, 8),
        read_le_f64(&f.witness_blob, 20),
    ) {
        return format!(
            "{} (modulus={modulus}, len={len}, p={p_val:.3e})",
            detector_name(f.detector_id)
        );
    }
    if f.detector_id == DETECTOR_XLSX_CALC_CHAIN
        && let (Some(entries), Some(jumps)) = (
            read_le_u32(&f.witness_blob, 0),
            read_le_u32(&f.witness_blob, 4),
        )
    {
        return format!("XLSX calcChain present (entries={entries}, out_of_order_jumps={jumps})");
    }
    if f.detector_id == DETECTOR_XLSX_HIDDEN_SHEET
        && let Some(&vis) = f.witness_blob.first()
    {
        let vis_str = match vis {
            2 => "veryHidden",
            1 => "hidden",
            _ => "visible",
        };
        return format!("XLSX {vis_str} worksheet (sheet_idx={})", f.page_idx);
    }
    if f.detector_id == DETECTOR_XLSX_VOLATILE_RAND
        && let (Some(&kind), Some(row), Some(col)) = (
            f.witness_blob.first(),
            read_le_u32(&f.witness_blob, 1),
            read_le_u16(&f.witness_blob, 5),
        )
    {
        let fn_name = match kind {
            1 => "RAND()",
            2 => "RANDBETWEEN()",
            3 => "RANDARRAY()",
            _ => "VOLATILE_RNG()",
        };
        return format!(
            "XLSX live volatile {fn_name} formula (sheet={}, r={row}, c={col})",
            f.page_idx
        );
    }
    if f.detector_id == DETECTOR_XLSX_PRECISION_MASK
        && let (Some(row), Some(col), Some(&disp_dp), Some(&stored_dp)) = (
            read_le_u32(&f.witness_blob, 0),
            read_le_u16(&f.witness_blob, 4),
            f.witness_blob.get(6),
            f.witness_blob.get(7),
        )
    {
        return format!(
            "XLSX precision mask (sheet={}, r={row}, c={col}, display={disp_dp}dp, stored={stored_dp}dp)",
            f.page_idx
        );
    }
    if f.detector_id == DETECTOR_VECTOR_BIMODAL_MARKER
        && let (Some(total), Some(anom)) = (
            read_le_u16(&f.witness_blob, 12),
            read_le_u16(&f.witness_blob, 14),
        )
    {
        return format!(
            "Vector bimodal marker anomaly (page={}, series_markers={total}, anomalous={anom})",
            f.page_idx
        );
    }
    if f.detector_id == DETECTOR_VECTOR_INTERIOR_OCCLUSION
        && let (Some(occ), Some(area)) = (
            read_le_u32(&f.witness_blob, 8),
            read_le_u32(&f.witness_blob, 16),
        )
    {
        return format!(
            "Vector interior white-box occlusion (page={}, occluded_prims={occ}, area={area}pt^2)",
            f.page_idx
        );
    }
    if f.detector_id == DETECTOR_VECTOR_SPECTRUM_BEZIER {
        return format!("Vector 1D-spectrum Bezier anomaly (page={})", f.page_idx);
    }
    if f.detector_id == DETECTOR_VECTOR_CURVE_REUSE
        && f.witness_blob.starts_with(b"VCRV")
        && let (Some(pa), Some(pb), Some(&flip), Some(r2_q16), Some(err_q16), Some(turns)) = (
            read_le_u32(&f.witness_blob, 4),
            read_le_u32(&f.witness_blob, 8),
            f.witness_blob.get(12),
            read_le_u16(&f.witness_blob, 13),
            read_le_u16(&f.witness_blob, 15),
            read_le_u16(&f.witness_blob, 17),
        )
    {
        let r2 = f64::from(r2_q16) / 65_535.0;
        let max_err = f64::from(err_q16) / 65_535.0;
        return format!(
            "Vector curve reuse (pages {pa} <-> {pb}, mode={}, R2={r2:.4}, max_err={max_err:.4}, turns={turns})",
            curve_flip_mode_name(flip)
        );
    }
    if f.detector_id == DETECTOR_VECTOR_SCATTER_REUSE
        && f.witness_blob.starts_with(b"VSCT")
        && let (Some(pa), Some(pb), Some(matched), Some(total), Some(rmse_q16)) = (
            read_le_u32(&f.witness_blob, 4),
            read_le_u32(&f.witness_blob, 8),
            read_le_u16(&f.witness_blob, 12),
            read_le_u16(&f.witness_blob, 14),
            read_le_u16(&f.witness_blob, 16),
        )
    {
        let rmse = f64::from(rmse_q16) / 65_535.0;
        return format!(
            "Vector scatter-cloud reuse (pages {pa} <-> {pb}, matched={matched}/{total}, bidir_rmse={rmse:.4})"
        );
    }
    if f.detector_id == DETECTOR_VECTOR_ERRORBAR_ANOMALY
        && f.witness_blob.starts_with(b"VERR")
        && let (Some(&mode), Some(pg), Some(cnt), Some(val_q8)) = (
            f.witness_blob.get(4),
            read_le_u32(&f.witness_blob, 5),
            read_le_u16(&f.witness_blob, 9),
            read_le_u16(&f.witness_blob, 11),
        )
    {
        let pt_val = f64::from(val_q8) / 256.0;
        if mode == 1 {
            let span_pct = read_le_u16(&f.witness_blob, 13)
                .map_or(0.0, |q| (f64::from(q) / 65_535.0) * 100.0);
            return format!(
                "Vector constant-length error bars (page={pg}, count={cnt}, mean_len={pt_val:.2}pt, mid_span={span_pct:.1}%)"
            );
        }
        return format!(
            "Vector baseline-breaching error bars (page={pg}, count={cnt}, max_breach={pt_val:.2}pt)"
        );
    }
    if f.detector_id == DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH
        && f.witness_blob.starts_with(b"VBAR")
        && let (Some(pg), Some(lbl), Some(cal), Some(err_q16)) = (
            read_le_u32(&f.witness_blob, 4),
            read_le_f32(&f.witness_blob, 8),
            read_le_f32(&f.witness_blob, 12),
            read_le_u16(&f.witness_blob, 16),
        )
    {
        let err_pct = (f64::from(err_q16) / 65_535.0) * 100.0;
        return format!(
            "Vector bar-height mismatch (page={pg}, label={lbl:.2}, calibrated={cal:.2}, rel_err={err_pct:.1}%)"
        );
    }
    if f.detector_id == DETECTOR_RASTER_PANEL_DUPLICATION
        && f.witness_blob.starts_with(b"RPAN")
        && let (
            Some(fa),
            Some(fb),
            Some(pa),
            Some(pb),
            Some(&tcode),
            Some(ncc_q16),
            Some(hp_q16),
            Some(null_q16),
        ) = (
            read_le_u32(&f.witness_blob, 4),
            read_le_u32(&f.witness_blob, 8),
            read_le_u32(&f.witness_blob, 12),
            read_le_u32(&f.witness_blob, 16),
            f.witness_blob.get(20),
            read_le_u16(&f.witness_blob, 21),
            read_le_u16(&f.witness_blob, 23),
            read_le_u16(&f.witness_blob, 25),
        )
    {
        let ncc = f64::from(ncc_q16) / 65_535.0;
        let hp = f64::from(hp_q16) / 65_535.0;
        let null = f64::from(null_q16) / 65_535.0;
        return format!(
            "Raster panel duplication (pages {pa} <-> {pb}, figs {fa} <-> {fb}, transform={}, ncc={ncc:.4}, hp_ncc={hp:.4}, null_ncc={null:.4})",
            panel_transform_name(tcode)
        );
    }
    if f.detector_id == DETECTOR_RASTER_COPY_MOVE_CLONE
        && f.witness_blob.starts_with(b"RCLN")
        && let (Some(&kind), Some(fa), Some(fb), Some(inliers), Some(scale_q16), Some(hp_q16)) = (
            f.witness_blob.get(4),
            read_le_u32(&f.witness_blob, 5),
            read_le_u32(&f.witness_blob, 9),
            read_le_u16(&f.witness_blob, 13),
            read_le_u16(&f.witness_blob, 15),
            read_le_u16(&f.witness_blob, 17),
        )
    {
        let scale = f64::from(scale_q16) / 10_000.0;
        let hp = f64::from(hp_q16) / 65_535.0;
        return format!(
            "Raster copy-move/{} (page={}, figs {fa} <-> {fb}, inliers={inliers}, scale={scale:.3}, hp_ncc={hp:.4})",
            copy_move_kind_name(kind),
            f.page_idx
        );
    }
    if f.detector_id == DETECTOR_RASTER_SPLICE_SEAM
        && f.witness_blob.starts_with(b"RSPL")
        && let (Some(&mode), Some(fig), Some(coord), Some(score_q16)) = (
            f.witness_blob.get(4),
            read_le_u32(&f.witness_blob, 5),
            read_le_u32(&f.witness_blob, 9),
            read_le_u16(&f.witness_blob, 13),
        )
    {
        let score = f64::from(score_q16) / 1000.0;
        return match mode {
            0 => format!(
                "Raster vertical splice seam (page={}, fig={fig}, x={coord}px, z={score:.2})",
                f.page_idx
            ),
            1 => format!(
                "Raster horizontal splice seam (page={}, fig={fig}, y={coord}px, z={score:.2})",
                f.page_idx
            ),
            _ => format!(
                "Raster flat-fill eraser patch (page={}, fig={fig}, xy=({},{}), ring_std={score:.2})",
                f.page_idx,
                coord & 0xffff,
                coord >> 16
            ),
        };
    }
    if f.detector_id == DETECTOR_RASTER_PLOT_CURVE_REUSE
        && f.witness_blob.starts_with(b"RPLT")
        && let (Some(&kind), Some(fa), Some(fb), Some(inliers), Some(sx_q16), Some(sy_q16)) = (
            f.witness_blob.get(4),
            read_le_u32(&f.witness_blob, 5),
            read_le_u32(&f.witness_blob, 9),
            read_le_u16(&f.witness_blob, 13),
            read_le_u16(&f.witness_blob, 15),
            read_le_u16(&f.witness_blob, 17),
        )
    {
        let scope = if kind == 1 { "same_fig" } else { "cross_fig" };
        let sx = f64::from(sx_q16) / 10_000.0;
        let sy = f64::from(sy_q16) / 10_000.0;
        return format!(
            "Raster plot curve reuse ({scope}, page={}, figs {fa} <-> {fb}, inliers={inliers}, scale=({sx:.3},{sy:.3}))",
            f.page_idx
        );
    }
    if f.detector_id == DETECTOR_RASTER_EDIT_ARTIFACT
        && f.witness_blob.starts_with(b"RJPG")
        && let (Some(&mode), Some(fig), Some(&phase), Some(ratio_q16)) = (
            f.witness_blob.get(4),
            read_le_u32(&f.witness_blob, 5),
            f.witness_blob.get(9),
            read_le_u16(&f.witness_blob, 10),
        )
    {
        let ratio = f64::from(ratio_q16) / 1000.0;
        if mode == 0 {
            return format!(
                "Raster JPEG 8x8 grid misalignment (page={}, fig={fig}, phase=({},{}), ratio={ratio:.2})",
                f.page_idx,
                phase >> 4,
                phase & 0x0f
            );
        }
        return format!(
            "Raster editor metadata + noise outlier (page={}, fig={fig}, var_ratio={ratio:.2})",
            f.page_idx
        );
    }
    if matches!(
        f.detector_id,
        DETECTOR_RASTER_CROSS_PAPER_PARTIAL | DETECTOR_DATA_TABLE_REUSE
    ) {
        return describe_corpus_finding(f, "docA", "docB");
    }

    let s = f.byte_start as usize;
    let e = (f.byte_end as usize).min(text_buf.len());
    if s < e
        && let Ok(snippet) = std::str::from_utf8(&text_buf[s..e])
    {
        let trimmed = snippet.trim();
        if !trimmed.is_empty() {
            let capped: String = trimmed.chars().take(120).collect();
            return format!("{}: {capped}", detector_name(f.detector_id));
        }
    }
    format!(
        "{} (witness={}B)",
        detector_name(f.detector_id),
        f.witness_blob.len()
    )
}

fn parse_cold_document(
    input: &LoadedInput,
    run_id: RunId,
    supplement_of: Option<DocId>,
    extract_rasters: bool,
) -> Result<ColdParseOutput, CliError> {
    let doc_id = input.doc_id;
    let content_blake3 = input.content_blake3;

    match input.kind {
        InputKind::Pdf => {
            let pdf_cfg = PdfIngestConfig {
                run_id,
                extract_rasters,
                ..PdfIngestConfig::default()
            };
            match ingest_pdf_bytes(&input.bytes, &pdf_cfg) {
                Ok(mut pdf_out) => {
                    enrich_slab_input_with_ast_and_tables(&mut pdf_out.slab_input);
                    let enriched_bytes = encode_base_slab(&pdf_out.slab_input)?;
                    let slab = decode_base_slab(&enriched_bytes)?;
                    let state = if pdf_out.page_errors.is_empty() {
                        INGEST_STATE_OK
                    } else {
                        INGEST_STATE_PARTIAL
                    };
                    let persist = ColdPersistPayload {
                        upsert: DocumentUpsert {
                            doc_id,
                            content_blake3,
                            mime_kind: MIME_PDF,
                            ingest_state: state,
                            ir_schema_ver: IR_SCHEMA_VERSION,
                            ingest_engine_ver: INGEST_ENGINE_VERSION,
                            has_supp_files: pdf_out.slab_input.methods_meta.has_supp_files != 0,
                        },
                        slab_bytes: Some(enriched_bytes),
                        page_errors: pdf_out.page_errors,
                    };
                    Ok(ColdParseOutput {
                        parsed: Some((slab, pdf_out.findings)),
                        persist,
                        extracted_rasters: pdf_out.extracted_rasters,
                    })
                }
                Err(err) => {
                    let persist = ColdPersistPayload {
                        upsert: DocumentUpsert {
                            doc_id,
                            content_blake3,
                            mime_kind: MIME_PDF,
                            ingest_state: INGEST_STATE_FAILED_CORRUPT,
                            ir_schema_ver: IR_SCHEMA_VERSION,
                            ingest_engine_ver: INGEST_ENGINE_VERSION,
                            has_supp_files: false,
                        },
                        slab_bytes: None,
                        page_errors: vec![PageErrorRecord {
                            doc_id,
                            page_idx: 0,
                            stage: PAGE_ERR_STAGE_INGEST,
                            failure_code: PAGE_ERR_DOC_FAILED,
                            detail: err.to_string().into_bytes(),
                        }],
                    };
                    Ok(ColdParseOutput {
                        parsed: None,
                        persist,
                        extracted_rasters: Vec::new(),
                    })
                }
            }
        }
        InputKind::JatsXml => match ingest_jats_bytes(&input.bytes, &JatsIngestConfig::default()) {
            Ok(jats_out) => {
                let persist = ColdPersistPayload {
                    upsert: DocumentUpsert {
                        doc_id,
                        content_blake3,
                        mime_kind: MIME_JATS_XML,
                        ingest_state: INGEST_STATE_OK,
                        ir_schema_ver: IR_SCHEMA_VERSION,
                        ingest_engine_ver: INGEST_ENGINE_VERSION,
                        has_supp_files: jats_out.slab_input.methods_meta.has_supp_files != 0,
                    },
                    slab_bytes: Some(jats_out.slab_bytes),
                    page_errors: Vec::new(),
                };
                Ok(ColdParseOutput {
                    parsed: Some((jats_out.slab, Vec::new())),
                    persist,
                    extracted_rasters: Vec::new(),
                })
            }
            Err(err) => {
                let persist = ColdPersistPayload {
                    upsert: DocumentUpsert {
                        doc_id,
                        content_blake3,
                        mime_kind: MIME_JATS_XML,
                        ingest_state: INGEST_STATE_FAILED_CORRUPT,
                        ir_schema_ver: IR_SCHEMA_VERSION,
                        ingest_engine_ver: INGEST_ENGINE_VERSION,
                        has_supp_files: false,
                    },
                    slab_bytes: None,
                    page_errors: vec![PageErrorRecord {
                        doc_id,
                        page_idx: 0,
                        stage: PAGE_ERR_STAGE_INGEST,
                        failure_code: PAGE_ERR_DOC_FAILED,
                        detail: err.to_string().into_bytes(),
                    }],
                };
                Ok(ColdParseOutput {
                    parsed: None,
                    persist,
                    extracted_rasters: Vec::new(),
                })
            }
        },
        InputKind::Csv | InputKind::Tsv | InputKind::Xlsx => {
            let text_buf = if input.kind == InputKind::Xlsx {
                Vec::new()
            } else {
                input.bytes.clone()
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
            let persist = ColdPersistPayload {
                upsert: DocumentUpsert {
                    doc_id,
                    content_blake3,
                    mime_kind: MIME_TABULAR_SUPP,
                    ingest_state: INGEST_STATE_OK,
                    ir_schema_ver: IR_SCHEMA_VERSION,
                    ingest_engine_ver: INGEST_ENGINE_VERSION,
                    has_supp_files: true,
                },
                slab_bytes: Some(slab_bytes),
                page_errors: Vec::new(),
            };
            Ok(ColdParseOutput {
                parsed: Some((slab, Vec::new())),
                persist,
                extracted_rasters: Vec::new(),
            })
        }
        InputKind::Unsupported => Err(CliError::InvalidArg("unsupported input kind".to_owned())),
    }
}

pub(crate) fn validate_explicit_registry_dir(registry_dir: Option<&Path>) -> Result<(), CliError> {
    if let Some(dir) = registry_dir {
        let meta = fs::metadata(dir).map_err(|_| {
            CliError::InvalidArg(format!(
                "--registry-dir does not exist: {}",
                dir.display()
            ))
        })?;
        if !meta.is_dir() {
            return Err(CliError::InvalidArg(format!(
                "--registry-dir is not a directory: {}",
                dir.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn load_lexicon_bundle(registry_dir: Option<&Path>) -> Result<Option<LexiconBundle>, CliError> {
    let Some(dir) = registry_dir else {
        return Ok(None);
    };
    let pps_path = dir.join(LEXICON_AUTOMATON_FILENAME);
    let iclac_path = dir.join(ICLAC_CELLOSAURUS_FILENAME);

    let pps = if pps_path.exists() {
        Some(LexiconAutomaton::open_registry(&pps_path).map_err(|e| {
            CliError::Registry(format!(
                "corrupt or unreadable lexicon registry {}: {e}",
                pps_path.display()
            ))
        })?)
    } else {
        None
    };
    let iclac = if iclac_path.exists() {
        Some(IclacRegistry::open_registry(&iclac_path).map_err(|e| {
            CliError::Registry(format!(
                "corrupt or unreadable ICLAC registry {}: {e}",
                iclac_path.display()
            ))
        })?)
    } else {
        None
    };
    if pps.is_none() && iclac.is_none() {
        Ok(None)
    } else {
        Ok(Some(LexiconBundle { pps, iclac }))
    }
}

pub(crate) fn load_ref_registries(registry_dir: Option<&Path>) -> Result<RefRegistryBundle, CliError> {
    match registry_dir {
        Some(dir) => RefRegistryBundle::open_dir(dir, false).map_err(|e| {
            CliError::Registry(format!(
                "corrupt or unreadable reference registry in {}: {e}",
                dir.display()
            ))
        }),
        None => Ok(RefRegistryBundle::default()),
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

pub(crate) fn build_online_ref_queries(slab: &BaseSlab) -> Vec<OnlineRefQuery> {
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

/// Resolves `(page_idx, bbox, byte_start, byte_end, cmap_corrupt)` for an `NhstClaimRec`.
///
/// When `rec.span_id == ABSENT_SPAN_ID` (or out of bounds), derives `byte_start..byte_end`
/// from `stat_num_id`/`df1_num_id`/`df2_num_id`/`p_num_id` `ReportedNumber` byte offsets
/// and locates the enclosing `SpanRec` so findings never emit bogus `page=0, bytes=0..0`.
pub(crate) fn resolve_nhst_claim_location(
    rec: &NhstClaimRec,
    spans: &[SpanRec],
    numbers: &[ReportedNumber],
) -> (u32, [f32; 4], u32, u32, bool) {
    let num_ids = [
        rec.stat_num_id,
        rec.df1_num_id,
        rec.df2_num_id,
        rec.p_num_id,
    ];
    let mut num_start = u32::MAX;
    let mut num_end = 0u32;
    let mut num_span_fallback: Option<&SpanRec> = None;

    for id in num_ids {
        if id == ABSENT_NUM_ID {
            continue;
        }
        if let Some(n) = numbers.get(id as usize) {
            if n.raw_byte_start < n.raw_byte_end {
                num_start = num_start.min(n.raw_byte_start);
                num_end = num_end.max(n.raw_byte_end);
            }
            if num_span_fallback.is_none()
                && n.span_id != ABSENT_SPAN_ID
                && let Some(sp) = spans.get(n.span_id as usize)
            {
                num_span_fallback = Some(sp);
            }
        }
    }
    let has_num_bytes = num_start < num_end;

    // 1. Direct span lookup when claim.span_id is valid
    if rec.span_id != ABSENT_SPAN_ID
        && let Some(s) = spans.get(rec.span_id as usize)
    {
        let (bs, be) = if s.byte_start < s.byte_end {
            (s.byte_start, s.byte_end)
        } else if has_num_bytes {
            (num_start, num_end)
        } else {
            (0, 0)
        };
        let cmap_corrupt = (s.prov_flags & FLAG_PUA_OR_CMAP_ERROR) != 0;
        return (s.page_idx, s.bbox, bs, be, cmap_corrupt);
    }

    // 2. Enclosing span lookup via ReportedNumber.span_id or byte range containment
    let enclosing_span: Option<&SpanRec> = num_span_fallback.or_else(|| {
        if !has_num_bytes {
            return None;
        }
        spans
            .iter()
            .find(|s| s.byte_start <= num_start && num_start < s.byte_end)
            .or_else(|| {
                spans
                    .iter()
                    .find(|s| s.byte_start < num_end && s.byte_end > num_start)
            })
            .or_else(|| spans.iter().rfind(|s| s.byte_start <= num_start))
            .or_else(|| spans.iter().find(|s| s.byte_start >= num_start))
    });

    if let Some(s) = enclosing_span {
        let (bs, be) = if has_num_bytes {
            (num_start, num_end)
        } else {
            (s.byte_start, s.byte_end)
        };
        let cmap_corrupt = (s.prov_flags & FLAG_PUA_OR_CMAP_ERROR) != 0
            || (has_num_bytes
                && spans.iter().any(|sp| {
                    sp.byte_start < num_end
                        && sp.byte_end > num_start
                        && (sp.prov_flags & FLAG_PUA_OR_CMAP_ERROR) != 0
                }));
        (s.page_idx, s.bbox, bs, be, cmap_corrupt)
    } else if has_num_bytes {
        (0, [0.0; 4], num_start, num_end, false)
    } else {
        (0, [0.0; 4], 0, 0, false)
    }
}

fn block_text_str(slab: &BaseSlab, block_id: u32) -> &str {
    if block_id == ABSENT_BLOCK_ID {
        return "";
    }
    let Some(blk) = slab.blocks().get(block_id as usize) else {
        return "";
    };
    let s = blk.byte_start as usize;
    let e = (blk.byte_end as usize).min(slab.text_buf().len());
    if s >= e {
        return "";
    }
    std::str::from_utf8(&slab.text_buf()[s..e]).unwrap_or("")
}

fn cell_text_str<'a>(slab: &'a BaseSlab, cell: &TableCellRec) -> &'a str {
    let s = cell.byte_start as usize;
    let e = (cell.byte_end as usize).min(slab.text_buf().len());
    if s >= e {
        return "";
    }
    std::str::from_utf8(&slab.text_buf()[s..e]).unwrap_or("")
}

pub(crate) fn has_simulation_keywords(text: &str) -> bool {
    let lc = text.to_ascii_lowercase();
    lc.contains("simulation")
        || lc.contains("simulated")
        || lc.contains("synthetic")
        || lc.contains("benchmark")
        || lc.contains("monte carlo")
        || lc.contains("toy_data")
        || lc.contains("toy data")
        || lc.contains("mock_data")
        || lc.contains("mock data")
}

pub(crate) fn table_has_simulation_context(
    slab: &BaseSlab,
    table: &TableRec,
    methods_meta: &MethodsMetaRec,
) -> bool {
    if (methods_meta.design_flags & DESIGN_FLAG_SIMULATION_OR_SYNTHETIC) != 0 {
        return true;
    }
    if has_simulation_keywords(block_text_str(slab, table.caption_block_id))
        || has_simulation_keywords(block_text_str(slab, table.footnote_block_id))
    {
        return true;
    }
    // Check nearest preceding heading block on the same or earlier page.
    for blk in slab.blocks().iter().rev() {
        if blk.block_kind == BLOCK_KIND_HEADING && blk.page_idx <= table.page_idx {
            let h = block_text_str(slab, blk.block_id);
            if has_simulation_keywords(h) {
                return true;
            }
            break;
        }
    }
    false
}

fn parse_positive_u64(num: &ReportedNumber) -> Option<u64> {
    if num.scale < 0 {
        return None;
    }
    let m = num.mantissa_i128();
    if m <= 0 {
        return None;
    }
    let scale_u = u32::try_from(num.scale).ok()?;
    let mult = 10_i128.checked_pow(scale_u)?;
    let val = m.checked_mul(mult)?;
    u64::try_from(val).ok()
}

fn reported_number_to_f64(num: &ReportedNumber) -> Option<f64> {
    let v = ExactDecimalInterval::exact_value(num).ok()?.to_f64();
    v.is_finite().then_some(v)
}

fn strip_trailing_stat_markers(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        let trimmed = s.trim_end_matches(|c: char| {
            matches!(
                c,
                '*' | '\u{2020}' | '\u{2021}' | '\u{00a7}' | '\u{00b6}' | '#' | '\u{00b9}'
                    | '\u{00b2}' | '\u{00b3}'
            ) || c.is_ascii_whitespace()
        });
        if trimmed.len() == s.len() {
            break;
        }
        s = trimmed;
    }
    s
}

fn parse_cell_primary_number(
    slab: &BaseSlab,
    cell: &TableCellRec,
    cell_numbers: &HashMap<u32, Vec<ReportedNumber>>,
) -> Option<ReportedNumber> {
    if let Some(nums) = cell_numbers.get(&cell.cell_id)
        && let Some(&first) = nums.first()
    {
        return Some(first);
    }
    let raw = strip_trailing_stat_markers(cell_text_str(slab, cell));
    if raw.is_empty() {
        return None;
    }
    parse_reported_number(raw, cell.byte_start, SourceChannel::TextBuf as u8)
}

// ============================================================================
// Wave 4 M4b: SEM Measurement-Model CR / AVE Verification
// ============================================================================

#[derive(Default)]
struct SemRowValues {
    loading: Option<ReportedNumber>,
    cr: Option<(u32, ReportedNumber)>,
    ave: Option<(u32, ReportedNumber)>,
}

#[derive(Default)]
struct SemConstructAccum {
    loadings: Vec<ReportedNumber>,
    cr: Option<(u32, ReportedNumber)>,
    ave: Option<(u32, ReportedNumber)>,
    had_loading_before_summary: bool,
}

impl SemConstructAccum {
    const fn has_summary(&self) -> bool {
        self.cr.is_some() || self.ave.is_some()
    }
}

pub(crate) fn table_has_sem_roles(table_cells: &[TableCellRec]) -> bool {
    let has_loading = table_cells
        .iter()
        .any(|c| c.role_enum == CELL_ROLE_SEM_LOADING);
    let has_cr_or_ave = table_cells
        .iter()
        .any(|c| matches!(c.role_enum, CELL_ROLE_SEM_CR | CELL_ROLE_SEM_AVE));
    has_loading && has_cr_or_ave
}

pub(crate) fn audit_sem_table(
    doc_id: DocId,
    run_id: RunId,
    table: &TableRec,
    slab: &BaseSlab,
    cell_numbers: &HashMap<u32, Vec<ReportedNumber>>,
) -> Vec<FindingRecord> {
    let numbers = slab.numbers();
    let cells = slab.cells();
    let c0 = table.cell_start as usize;
    let c1 = (table.cell_end as usize).min(cells.len());
    if c0 >= c1 {
        return Vec::new();
    }
    let table_cells = &cells[c0..c1];
    if !table_has_sem_roles(table_cells) {
        return Vec::new();
    }

    // Collect per-row (loading, cr, ave) ordered by row index.
    // Prefer TableBindingRec entries emitted with EST_FLAG_SEM_MEASUREMENT (which already
    // resolve rowspans via table_binder's expanded grid), falling back to raw TableCellRec roles.
    let mut rows_map: BTreeMap<u32, SemRowValues> = BTreeMap::new();

    for b in slab.bindings() {
        if b.table_id != table.table_id || (b.estimator_flags & EST_FLAG_SEM_MEASUREMENT) == 0 {
            continue;
        }
        let loading = (b.mean_num_id != ABSENT_NUM_ID)
            .then(|| numbers.get(b.mean_num_id as usize).copied())
            .flatten();
        let cr = (b.disp_num_id != ABSENT_NUM_ID)
            .then(|| numbers.get(b.disp_num_id as usize).copied())
            .flatten()
            .map(|n| (n.cell_id, n));
        let ave = (b.n_num_id != ABSENT_NUM_ID)
            .then(|| numbers.get(b.n_num_id as usize).copied())
            .flatten()
            .map(|n| (n.cell_id, n));
        rows_map.insert(b.row, SemRowValues { loading, cr, ave });
    }

    if rows_map.is_empty() {
        for cell in table_cells {
            if !matches!(
                cell.role_enum,
                CELL_ROLE_SEM_LOADING | CELL_ROLE_SEM_CR | CELL_ROLE_SEM_AVE
            ) {
                continue;
            }
            let Some(num) = parse_cell_primary_number(slab, cell, cell_numbers) else {
                continue;
            };
            let span_rows = u32::from(cell.row_span.max(1));
            for dr in 0..span_rows {
                let entry = rows_map.entry(cell.row.saturating_add(dr)).or_default();
                match cell.role_enum {
                    CELL_ROLE_SEM_LOADING => entry.loading = Some(num),
                    CELL_ROLE_SEM_CR => entry.cr = Some((cell.cell_id, num)),
                    CELL_ROLE_SEM_AVE => entry.ave = Some((cell.cell_id, num)),
                    _ => {}
                }
            }
        }
    }

    // Segment rows into individual latent constructs (handling rowspan, top-row, and bottom-row CR/AVE).
    let mut constructs: Vec<SemConstructAccum> = Vec::new();
    let mut cur = SemConstructAccum::default();

    for (_row, SemRowValues { loading, cr, ave }) in rows_map {
        let new_cr = matches!((cur.cr, cr), (Some((prev_cid, _)), Some((cid, _))) if cid != prev_cid);
        let new_ave =
            matches!((cur.ave, ave), (Some((prev_cid, _)), Some((cid, _))) if cid != prev_cid);
        let row_has_summary = cr.is_some() || ave.is_some();

        if new_cr
            || new_ave
            || (cur.has_summary() && cur.had_loading_before_summary && !row_has_summary)
        {
            constructs.push(std::mem::take(&mut cur));
        }

        if !cur.has_summary() && !row_has_summary && loading.is_some() {
            cur.had_loading_before_summary = true;
        }
        if let Some(l) = loading {
            cur.loadings.push(l);
        }
        if let Some(c) = cr {
            cur.cr = Some(c);
        }
        if let Some(a) = ave {
            cur.ave = Some(a);
        }
    }
    if !cur.loadings.is_empty() || cur.has_summary() {
        constructs.push(cur);
    }

    let mut findings = Vec::new();
    for (cidx, construct) in constructs.iter().enumerate() {
        if construct.loadings.len() < 2 || !construct.has_summary() {
            continue;
        }
        let rep_cr = construct.cr.map(|(_, n)| n);
        let rep_ave = construct.ave.map(|(_, n)| n);
        let res = check_sem_cr_ave(
            &construct.loadings,
            rep_cr.as_ref(),
            rep_ave.as_ref(),
            ExactRoundingMode::UpOrDown,
            JitterPolicy::Binary64Ulps(1),
        );
        if res.verdict == VerdictKind::Consistent {
            continue;
        }

        let mut witness = Vec::with_capacity(40);
        witness.extend_from_slice(&table.table_id.to_le_bytes());
        let cidx_u16 = u16::try_from(cidx).unwrap_or(u16::MAX);
        witness.extend_from_slice(&cidx_u16.to_le_bytes());
        let cr_flag = match res.cr_consistent {
            Some(true) => 1u8,
            Some(false) => 2u8,
            None => 0u8,
        };
        let ave_flag = match res.ave_consistent {
            Some(true) => 1u8,
            Some(false) => 2u8,
            None => 0u8,
        };
        witness.push(cr_flag);
        witness.push(ave_flag);
        witness.extend_from_slice(&res.cr_bounds.0.to_le_bytes());
        witness.extend_from_slice(&res.cr_bounds.1.to_le_bytes());
        witness.extend_from_slice(&res.ave_bounds.0.to_le_bytes());
        witness.extend_from_slice(&res.ave_bounds.1.to_le_bytes());

        let fid = FindingId::derive(
            ScopeKind::Document,
            doc_id.0,
            DETECTOR_STAT_SEM_CR_AVE,
            AnchorKind::Table,
            u64::from(table.table_id),
            cidx as u64,
        );
        let is_inc = res.verdict == VerdictKind::Inconsistent;
        if let Ok(fr) = FindingRecord::new(
            fid,
            run_id,
            ScopeKind::Document,
            doc_id.0,
            DETECTOR_STAT_SEM_CR_AVE,
            res.epistemic_class,
            res.verdict,
            res.undecidable_reason,
            if is_inc { 85 } else { 0 },
            if is_inc {
                table.slot_conf_q16.max(CONF_Q16_HIGH)
            } else {
                0
            },
            table.page_idx,
            table.bbox,
            SourceChannel::TextBuf,
            0,
            0,
            witness,
        ) {
            findings.push(fr);
        }
    }

    findings
}

// ============================================================================
// Wave 4 M4c: Carlisle-Stouffer, Terminal-Digit Chi-Square, and PORT SDP
// ============================================================================

fn contains_table_number(text_lc: &str, num: &str) -> bool {
    let needle = format!("table {num}");
    let bytes = text_lc.as_bytes();
    let nlen = needle.len();
    let mut start = 0usize;
    while let Some(rel) = text_lc[start..].find(&needle) {
        let pos = start + rel;
        let after = pos + nlen;
        let next_is_digit = bytes.get(after).is_some_and(u8::is_ascii_digit);
        if !next_is_digit {
            return true;
        }
        start = after;
    }
    false
}

fn is_carlisle_baseline_table(slab: &BaseSlab, table: &TableRec) -> bool {
    let cap = block_text_str(slab, table.caption_block_id);
    let cells = slab.cells();
    let c0 = table.cell_start as usize;
    let c1 = (table.cell_end as usize).min(cells.len());
    let mut hdr_buf = String::from(cap);
    if c0 < c1 {
        for cell in &cells[c0..c1] {
            if matches!(
                cell.role_enum,
                CELL_ROLE_COL_HEADER | CELL_ROLE_SUPER_HEADER
            ) {
                hdr_buf.push(' ');
                hdr_buf.push_str(cell_text_str(slab, cell));
            }
        }
    }
    let lc = hdr_buf.to_ascii_lowercase();

    // Reject post-intervention / outcome / non-Table-1 tables unconditionally.
    let is_outcome_or_later = lc.contains("outcome")
        || lc.contains("follow-up")
        || lc.contains("follow up")
        || lc.contains("post-intervention")
        || lc.contains("post intervention")
        || lc.contains("endpoint")
        || lc.contains("efficacy")
        || lc.contains("adverse")
        || lc.contains("results")
        || contains_table_number(&lc, "2")
        || contains_table_number(&lc, "3")
        || contains_table_number(&lc, "4");
    if is_outcome_or_later {
        return false;
    }

    // Require positive baseline / Table 1 demographic evidence.
    contains_table_number(&lc, "1")
        || lc.contains("baseline")
        || lc.contains("demographic")
        || lc.contains("characteristics")
}

fn detect_carlisle_non_randomized_flag(
    doc_text_lc: &str,
    slab: &BaseSlab,
    table: &TableRec,
) -> u32 {
    let cap_lc = block_text_str(slab, table.caption_block_id).to_ascii_lowercase();
    let foot_lc = block_text_str(slab, table.footnote_block_id).to_ascii_lowercase();

    let has_observational_negation = |s: &str| {
        s.contains("not randomized")
            || s.contains("not randomised")
            || s.contains("non-randomized")
            || s.contains("non-randomised")
            || s.contains("nonrandomized")
            || s.contains("nonrandomised")
            || s.contains("observational")
            || s.contains("retrospective")
            || s.contains("cohort study")
            || s.contains("cross-sectional")
            || s.contains("case-control")
            || s.contains("case control")
            || s.contains("quasi-experimental")
    };

    if has_observational_negation(doc_text_lc)
        || has_observational_negation(&cap_lc)
        || has_observational_negation(&foot_lc)
    {
        return DESIGN_FLAG_NON_RANDOMIZED;
    }

    let has_positive_rct = |s: &str| {
        s.contains("randomized controlled trial")
            || s.contains("randomised controlled trial")
            || s.contains("randomly assigned")
            || s.contains("randomly allocated")
            || s.contains("randomised")
            || s.contains("double-blind randomized")
            || s.contains("double-blind, randomized")
            || s.contains("randomized clinical trial")
            || s.contains("randomized trial")
            || s.contains("randomized to ")
    };

    if has_positive_rct(doc_text_lc)
        || has_positive_rct(&cap_lc)
        || has_positive_rct(&foot_lc)
    {
        0
    } else {
        // Default to non-randomized unless positive RCT randomization evidence is present.
        DESIGN_FLAG_NON_RANDOMIZED
    }
}

pub(crate) fn audit_carlisle_table(
    doc_id: DocId,
    run_id: RunId,
    table: &TableRec,
    slab: &BaseSlab,
    methods_meta: &MethodsMetaRec,
    doc_text_lc: &str,
) -> Option<FindingRecord> {
    if !is_carlisle_baseline_table(slab, table) {
        return None;
    }

    let numbers = slab.numbers();
    let mut rows: BTreeMap<u32, (Vec<CarlisleArmSummary>, bool, bool)> = BTreeMap::new();

    for b in slab.bindings() {
        if b.table_id != table.table_id {
            continue;
        }
        if (b.estimator_flags
            & (EST_FLAG_SEM_MEASUREMENT | EST_FLAG_LOW_SLOT_CONFIDENCE | EST_FLAG_PROPORTION_N_PCT))
            != 0
        {
            continue;
        }
        if b.binding_conf_q16 > 0 && b.binding_conf_q16 < CONF_Q16_LOW_THRESHOLD {
            continue;
        }
        if b.disp_kind != DISP_KIND_SD {
            continue;
        }
        if b.mean_num_id == ABSENT_NUM_ID
            || b.disp_num_id == ABSENT_NUM_ID
            || b.n_num_id == ABSENT_NUM_ID
        {
            continue;
        }
        let (Some(&mean), Some(&sd), Some(n_num)) = (
            numbers.get(b.mean_num_id as usize),
            numbers.get(b.disp_num_id as usize),
            numbers.get(b.n_num_id as usize),
        ) else {
            continue;
        };
        let Some(n) = parse_positive_u64(n_num).filter(|&v| v >= 2) else {
            continue;
        };

        let is_cat = b.granularity == GRANULARITY_BINARY;
        let is_bounded = b.scale_lo != ABSENT_SCALE_BOUND
            && b.scale_hi != ABSENT_SCALE_BOUND
            && b.scale_hi >= b.scale_lo
            && (b.scale_hi - b.scale_lo) <= 10
            && (b.scale_lo != 0 || b.scale_hi != 0);

        let entry = rows.entry(b.row).or_insert_with(|| (Vec::new(), false, false));
        entry.0.push(CarlisleArmSummary { n, mean, sd });
        entry.1 |= is_cat;
        entry.2 |= is_bounded;
    }

    let variables: Vec<CarlisleBaselineVar> = rows
        .into_iter()
        .filter(|(_, (arms, _, _))| arms.len() >= 2)
        .map(|(row_idx, (arms, is_cat, is_bounded))| CarlisleBaselineVar {
            var_idx: row_idx,
            arms,
            is_categorical: is_cat,
            is_bounded_discrete: is_bounded,
            is_stratified_covariate: false,
            panel_group: None,
        })
        .collect();

    if variables.len() < 3 {
        return None;
    }

    let design_flags =
        methods_meta.design_flags | detect_carlisle_non_randomized_flag(doc_text_lc, slab, table);
    let input = CarlisleInput {
        doc_id,
        table_id: table.table_id,
        design_flags,
        variables,
    };
    let verdict = evaluate_carlisle_baseline(&input, &CarlisleConfig::default());
    if verdict.verdict != VerdictKind::Inconsistent {
        return None;
    }
    verdict
        .to_finding_record(
            run_id,
            DETECTOR_STAT_CARLISLE_STOUFFER,
            table.page_idx,
            table.bbox,
        )
        .ok()
}

pub(crate) fn audit_terminal_digits_table(
    doc_id: DocId,
    run_id: RunId,
    table: &TableRec,
    slab: &BaseSlab,
    cell_numbers: &HashMap<u32, Vec<ReportedNumber>>,
) -> Vec<FindingRecord> {
    let cells = slab.cells();
    let c0 = table.cell_start as usize;
    let c1 = (table.cell_end as usize).min(cells.len());
    if c0 >= c1 {
        return Vec::new();
    }

    // Group qualifying decimal ReportedNumbers by column index.
    let mut cols: BTreeMap<u16, Vec<ReportedNumber>> = BTreeMap::new();
    for cell in &cells[c0..c1] {
        if cell.role_enum != CELL_ROLE_DATA {
            continue;
        }
        let Some(num) = parse_cell_primary_number(slab, cell, cell_numbers) else {
            continue;
        };
        if num.precision_exp != UNKNOWN_PRECISION_EXP
            && num.precision_exp < 0
            && num.comparator == Comparator::Exact as u8
        {
            cols.entry(cell.col).or_default().push(num);
        }
    }

    if cols.values().all(|v| v.len() < 30) {
        return Vec::new();
    }

    // Derive conservative table-level granularity & minimum sample size from bindings.
    let numbers = slab.numbers();
    let mut saw_binary = false;
    let mut saw_integer = false;
    let mut saw_continuous = false;
    let mut min_n: Option<u64> = None;
    let mut max_items: u16 = 1;

    for b in slab.bindings() {
        if b.table_id != table.table_id {
            continue;
        }
        match b.granularity {
            GRANULARITY_BINARY => saw_binary = true,
            GRANULARITY_INTEGER | GRANULARITY_LIKERT_MEAN => saw_integer = true,
            GRANULARITY_CONTINUOUS => saw_continuous = true,
            _ => {}
        }
        if b.items_averaged > 0 {
            max_items = max_items.max(b.items_averaged);
        }
        if b.n_num_id != ABSENT_NUM_ID
            && let Some(n_num) = numbers.get(b.n_num_id as usize)
            && let Some(n_val) = parse_positive_u64(n_num)
        {
            min_n = Some(min_n.map_or(n_val, |prev| prev.min(n_val)));
        }
    }

    let granularity = if saw_binary {
        GranularityKind::Binary
    } else if saw_integer {
        GranularityKind::Integer
    } else if saw_continuous {
        GranularityKind::Continuous
    } else {
        GranularityKind::Unknown
    };

    let cfg = TerminalDigitConfig::default();
    let mut findings = Vec::new();
    for (col_idx, values) in cols {
        if values.len() < cfg.min_entries {
            continue;
        }
        let input = TerminalDigitInput {
            doc_id,
            table_id: table.table_id,
            col_idx,
            values,
            granularity,
            sample_n: min_n,
            items_averaged: max_items,
            reported_sd: None,
        };
        let verdict = check_terminal_digits(&input, &cfg);
        if verdict.verdict != VerdictKind::Consistent
            && let Ok(fr) = verdict.to_finding_record(
                doc_id,
                run_id,
                DETECTOR_STAT_TERMINAL_DIGIT_CHI2,
                table.table_id,
                col_idx,
                table.page_idx,
                table.bbox,
            )
        {
            findings.push(fr);
        }
    }
    findings
}

fn is_non_corr_summary_header(hdr_lc: &str) -> bool {
    let t = hdr_lc.trim();
    matches!(
        t,
        "m" | "mean"
            | "sd"
            | "se"
            | "n"
            | "alpha"
            | "\u{03b1}"
            | "cronbach"
            | "cr"
            | "ave"
            | "min"
            | "max"
            | "median"
            | "iqr"
            | "variable"
            | "variables"
            | "measure"
            | "construct"
    ) || t.starts_with("mean ")
        || t.starts_with("sd ")
        || t.starts_with("cronbach")
}

fn is_corr_diag_token(raw: &str) -> bool {
    let t = strip_trailing_stat_markers(raw);
    if t.is_empty()
        || matches!(
            t,
            "-" | "--" | "\u{2013}" | "\u{2014}" | "\u{2212}" | "1" | "1.0" | "1.00" | "1.000"
        )
    {
        return true;
    }
    // Diagonal Cronbach's alpha in parentheses e.g. `(.85)` or `(0.85)`
    if t.starts_with('(') && t.ends_with(')') {
        return true;
    }
    if let Some(num) = parse_reported_number(t, 0, SourceChannel::TextBuf as u8)
        && let Some(v) = reported_number_to_f64(&num)
    {
        return (v - 1.0).abs() <= 1e-6;
    }
    false
}

fn extract_corr_suppression_flags(text_lc: &str) -> u32 {
    let mut flags = CORR_FLAG_NONE;
    if text_lc.contains("polychoric")
        || text_lc.contains("tetrachoric")
        || text_lc.contains("spearman")
        || text_lc.contains("kendall")
        || text_lc.contains("rank correlation")
    {
        flags |= CORR_FLAG_POLYCHORIC_OR_TETRACHORIC;
    }
    if text_lc.contains("pairwise deletion")
        || text_lc.contains("pairwise complete")
        || text_lc.contains("pairwise")
        || text_lc.contains("available-case")
        || text_lc.contains("available case")
    {
        flags |= CORR_FLAG_PAIRWISE_MISSING;
    }
    if text_lc.contains("split triangle")
        || text_lc.contains("split-triangle")
        || text_lc.contains("above the diagonal")
        || text_lc.contains("below the diagonal")
        || text_lc.contains("above diagonal")
        || text_lc.contains("below diagonal")
        || text_lc.contains("upper triangle")
        || text_lc.contains("lower triangle")
    {
        flags |= CORR_FLAG_SPLIT_TRIANGLE;
    }
    if text_lc.contains("disattenuated") || text_lc.contains("attenuation") {
        flags |= CORR_FLAG_DISATTENUATED;
    }
    if text_lc.contains("meta-analytic")
        || text_lc.contains("meta-analysis")
        || text_lc.contains("pooled correlation")
    {
        flags |= CORR_FLAG_META_ANALYTIC;
    }
    if text_lc.contains("partial correlation")
        || text_lc.contains("semi-partial")
        || text_lc.contains("semipartial")
    {
        flags |= CORR_FLAG_PARTIAL_OR_SEMIPARTIAL;
    }
    flags
}

fn parse_corr_diag_reliability_val(raw: &str) -> Option<f64> {
    let t = strip_trailing_stat_markers(raw);
    let inner = t
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| t.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        .unwrap_or(t)
        .trim();
    if inner.is_empty() {
        return None;
    }
    let num = parse_reported_number(inner, 0, SourceChannel::TextBuf as u8)?;
    let v = reported_number_to_f64(&num)?;
    (v > 0.30 && v < 0.99).then_some(v)
}

fn has_diagonal_reliability_cue(ctx_lc: &str) -> bool {
    ctx_lc.contains("diagonally")
        || (ctx_lc.contains("diagonal")
            && (ctx_lc.contains("reliability")
                || ctx_lc.contains("cronbach")
                || ctx_lc.contains("alpha")
                || ctx_lc.contains('\u{03b1}')))
}

pub(crate) fn audit_port_corr_table(
    doc_id: DocId,
    run_id: RunId,
    table: &TableRec,
    slab: &BaseSlab,
    cell_numbers: &HashMap<u32, Vec<ReportedNumber>>,
    doc_text_lc: &str,
) -> Option<FindingRecord> {
    let cells = slab.cells();
    let c0 = table.cell_start as usize;
    let c1 = (table.cell_end as usize).min(cells.len());
    if c0 >= c1 {
        return None;
    }
    let table_cells = &cells[c0..c1];

    let cap = block_text_str(slab, table.caption_block_id);
    let foot = block_text_str(slab, table.footnote_block_id);
    let mut header_by_col: BTreeMap<u16, String> = BTreeMap::new();
    for cell in table_cells {
        if matches!(
            cell.role_enum,
            CELL_ROLE_COL_HEADER | CELL_ROLE_SUPER_HEADER
        ) {
            let txt = cell_text_str(slab, cell).trim();
            if !txt.is_empty() {
                header_by_col
                    .entry(cell.col)
                    .and_modify(|s| {
                        s.push(' ');
                        s.push_str(txt);
                    })
                    .or_insert_with(|| txt.to_owned());
            }
        }
    }

    let mut ctx_lc = format!("{cap}\n{foot}").to_ascii_lowercase();
    for h in header_by_col.values() {
        ctx_lc.push(' ');
        ctx_lc.push_str(&h.to_ascii_lowercase());
    }
    if !ctx_lc.contains("correlation")
        && !ctx_lc.contains("intercorrelation")
        && !ctx_lc.contains("pearson")
    {
        return None;
    }

    // Identify data rows and candidate correlation columns.
    let mut data_rows: Vec<u32> = table_cells
        .iter()
        .filter(|c| {
            !matches!(
                c.role_enum,
                CELL_ROLE_COL_HEADER | CELL_ROLE_SUPER_HEADER | CELL_ROLE_TOTAL_ROW
            )
        })
        .map(|c| c.row)
        .collect();
    data_rows.sort_unstable();
    data_rows.dedup();
    let m = data_rows.len();
    if !(3..=256).contains(&m) {
        return None;
    }

    let mut all_data_cols: Vec<u16> = table_cells
        .iter()
        .filter(|c| c.role_enum == CELL_ROLE_DATA)
        .map(|c| c.col)
        .collect();
    all_data_cols.sort_unstable();
    all_data_cols.dedup();

    let corr_cols: Vec<u16> = all_data_cols
        .into_iter()
        .filter(|col| {
            let is_stub = table_cells
                .iter()
                .any(|c| c.col == *col && c.role_enum == CELL_ROLE_ROW_STUB);
            if is_stub {
                return false;
            }
            let hdr_lc = header_by_col
                .get(col)
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            !is_non_corr_summary_header(&hdr_lc)
        })
        .collect();

    // Accept m x m square matrices OR m x (m-1) lower-triangular matrices (final column omitted).
    if corr_cols.len() != m && corr_cols.len() + 1 != m {
        return None;
    }

    let row_pos: HashMap<u32, usize> = data_rows
        .iter()
        .enumerate()
        .map(|(i, &r)| (r, i))
        .collect();
    let col_pos: HashMap<u16, usize> = corr_cols
        .iter()
        .enumerate()
        .map(|(j, &c)| (c, j))
        .collect();

    let mut raw_grid: Vec<Option<&TableCellRec>> = vec![None; m * m];
    for cell in table_cells {
        if let (Some(&ri), Some(&cj)) = (row_pos.get(&cell.row), col_pos.get(&cell.col)) {
            raw_grid[ri * m + cj] = Some(cell);
        }
    }

    // Validate diagonal cells (`1`, `1.00`, `—`, empty, `(.85)`, or explicit reliability values in (0.30, 0.99)).
    let mut diag_rel_count = 0usize;
    let mut unparen_diag_rel_count = 0usize;
    for i in 0..m {
        if let Some(cell) = raw_grid[i * m + i] {
            let raw = cell_text_str(slab, cell);
            if parse_corr_diag_reliability_val(raw).is_some() {
                diag_rel_count += 1;
                if !is_corr_diag_token(raw) {
                    unparen_diag_rel_count += 1;
                }
                continue;
            }
            if !is_corr_diag_token(raw) {
                return None;
            }
        }
    }
    if unparen_diag_rel_count > 0 && diag_rel_count < 2 {
        return None;
    }

    let mut entries = vec![0.0_f64; m * m];
    let mut half_widths = vec![0.0_f64; m * m];
    for i in 0..m {
        entries[i * m + i] = 1.0;
        half_widths[i * m + i] = 0.0;
    }

    let mut flags =
        extract_corr_suppression_flags(&ctx_lc) | extract_corr_suppression_flags(doc_text_lc);
    if has_diagonal_reliability_cue(&ctx_lc) || diag_rel_count >= 2 {
        flags |= CORR_FLAG_DIAGONAL_RELIABILITY;
    }
    let parse_offdiag = |cell: &TableCellRec| -> Option<(f64, f64)> {
        let num = parse_cell_primary_number(slab, cell, cell_numbers)?;
        if num.comparator != Comparator::Exact as u8 || num.precision_exp == UNKNOWN_PRECISION_EXP {
            return None;
        }
        let iv = ExactDecimalInterval::from_reported(
            &num,
            ExactRoundingMode::UpOrDown,
            JitterPolicy::Binary64Ulps(1),
        )
        .ok()?;
        let (lo, hi) = iv.to_f64_bounds();
        let center = 0.5 * (lo + hi);
        let hw = (0.5 * (hi - lo)).max(0.0);
        if !center.is_finite() || center.abs() > 1.0 + 1e-9 {
            return None;
        }
        Some((center.clamp(-1.0, 1.0), hw))
    };

    for i in 0..m {
        for j in (i + 1)..m {
            let upper = raw_grid[i * m + j].and_then(parse_offdiag);
            let lower = raw_grid[j * m + i].and_then(parse_offdiag);
            let (val, hw) = match (upper, lower) {
                (Some((u, hu)), Some((l, hl))) => {
                    if (u - l).abs() > 1e-6 {
                        flags |= CORR_FLAG_NON_SYMMETRIC;
                    }
                    (0.5 * (u + l), hu.max(hl))
                }
                (Some(u), None) => u,
                (None, Some(l)) => l,
                (None, None) => return None,
            };
            entries[i * m + j] = val;
            entries[j * m + i] = val;
            half_widths[i * m + j] = hw;
            half_widths[j * m + i] = hw;
        }
    }

    let input = CorrMatrixInput {
        dim: m,
        entries,
        half_widths,
        flags,
    };
    let verdict = check_correlation_matrix_port(&input, &PortConfig::default());
    if verdict.verdict == VerdictKind::Consistent {
        return None;
    }
    verdict
        .to_finding_record(
            doc_id,
            run_id,
            DETECTOR_STAT_PORT_CORR_MATRIX,
            table.table_id,
            table.page_idx,
            table.bbox,
        )
        .ok()
}

// ============================================================================
// Wave 4 M5: PRNG Column Extraction on PDF / JATS Tables & CSV/TSV/XLSX
// ============================================================================

pub(crate) fn extract_table_prng_columns(
    table: &TableRec,
    slab: &BaseSlab,
    cell_numbers: &HashMap<u32, Vec<ReportedNumber>>,
    is_simulation_labeled: bool,
) -> Vec<NumericColumn> {
    let cells = slab.cells();
    let c0 = table.cell_start as usize;
    let c1 = (table.cell_end as usize).min(cells.len());
    if c0 >= c1 {
        return Vec::new();
    }

    let mut per_col: BTreeMap<u16, Vec<(u32, f64, i16)>> = BTreeMap::new();
    for cell in &cells[c0..c1] {
        if cell.role_enum != CELL_ROLE_DATA {
            continue;
        }
        let Some(num) = parse_cell_primary_number(slab, cell, cell_numbers) else {
            continue;
        };
        if num.precision_exp == UNKNOWN_PRECISION_EXP || num.comparator != Comparator::Exact as u8 {
            continue;
        }
        let Some(val) = reported_number_to_f64(&num) else {
            continue;
        };
        per_col
            .entry(cell.col)
            .or_default()
            .push((cell.row, val, num.precision_exp));
    }

    let mut out = Vec::new();
    for (col_idx, mut rows) in per_col {
        if rows.len() < MIN_COLUMN_LEN {
            continue;
        }
        rows.sort_by_key(|&(r, _, _)| r);
        let values: Vec<f64> = rows.iter().map(|&(_, v, _)| v).collect();
        let precision_exps: Vec<i16> = rows.iter().map(|&(_, _, p)| p).collect();
        out.push(NumericColumn {
            col_idx: u32::from(col_idx),
            sheet_idx: table.table_id,
            values,
            precision_exps,
            is_simulation_labeled,
        });
    }
    out
}

fn count_csv_qualifying_columns(bytes: &[u8], delim: u8) -> u64 {
    let text = String::from_utf8_lossy(bytes);
    let mut counts: Vec<usize> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        for (idx, field) in trimmed.split(delim as char).enumerate() {
            if idx >= counts.len() {
                counts.resize(idx + 1, 0);
            }
            let f = field.trim().trim_matches('"');
            if f.parse::<f64>().is_ok_and(f64::is_finite) {
                counts[idx] += 1;
            }
        }
    }
    counts.into_iter().filter(|&c| c >= MIN_COLUMN_LEN).count() as u64
}

pub(crate) fn extract_table_reuse_columns(
    doc_id: DocId,
    table: &TableRec,
    slab: &BaseSlab,
    cell_numbers: &HashMap<u32, Vec<ReportedNumber>>,
) -> Vec<TableColumnSignature> {
    let cells = slab.cells();
    let c0 = table.cell_start as usize;
    let c1 = (table.cell_end as usize).min(cells.len());
    if c0 >= c1 {
        return Vec::new();
    }

    let mut per_col: BTreeMap<u16, Vec<(u32, f64, u8)>> = BTreeMap::new();
    for cell in &cells[c0..c1] {
        if cell.role_enum != CELL_ROLE_DATA {
            continue;
        }
        let Some(num) = parse_cell_primary_number(slab, cell, cell_numbers) else {
            continue;
        };
        if num.comparator != Comparator::Exact as u8 {
            continue;
        }
        let Some(val) = reported_number_to_f64(&num) else {
            continue;
        };
        let dec = if num.precision_exp != UNKNOWN_PRECISION_EXP && num.precision_exp < 0 {
            u8::try_from(num.precision_exp.unsigned_abs()).unwrap_or(u8::MAX)
        } else {
            0
        };
        per_col
            .entry(cell.col)
            .or_default()
            .push((cell.row, val, dec));
    }

    let mut out = Vec::new();
    for (col_idx, mut rows) in per_col {
        rows.sort_by_key(|&(r, _, _)| r);
        let vals: Vec<f64> = rows.iter().map(|&(_, v, _)| v).collect();
        let decs: Vec<u8> = rows.iter().map(|&(_, _, d)| d).collect();
        if let Some(sig) = build_table_column_signature(
            doc_id,
            table.table_id,
            table.page_idx,
            col_idx,
            &vals,
            &decs,
        ) {
            out.push(sig);
        }
    }
    out
}

fn scan_prepared_document(
    prep: PreparedDoc,
    ctx: &SharedScanContext<'_>,
) -> Result<DocScanOutcome, CliError> {
    let doc_id = prep.input.doc_id;
    let content_blake3 = prep.input.content_blake3;
    let label = prep.input.label.clone();
    let kind = prep.input.kind;

    if kind == InputKind::Unsupported {
        return Ok(DocScanOutcome {
            doc_id,
            doc_label: label,
            warm_replayed: false,
            skipped: true,
            cold_persist: None,
            findings: Vec::new(),
            display_findings: Vec::new(),
            pages_scanned: 0,
            tables_bound: 0,
            nhst_checked: 0,
            refs_checked: 0,
            vector_checked: 0,
            rasters_analyzed: 0,
            prng_columns_checked: 0,
            xlsx_sheets_checked: 0,
            reuse_entry: None,
        });
    }

    // 1. Load warm slab OR parse cold
    let (slab, warm_replayed, cold_persist, mut doc_findings, extracted_rasters) =
        if let Some(cached_bytes) = prep.warm_slab_bytes
            && let Ok(decoded) = decode_base_slab(&cached_bytes)
        {
            let warm_rasters = if !ctx.no_raster
                && kind == InputKind::Pdf
                && !decoded.figures().is_empty()
            {
                let pdf_cfg = PdfIngestConfig {
                    run_id: ctx.run_id,
                    extract_rasters: true,
                    ..PdfIngestConfig::default()
                };
                ingest_pdf_bytes(&prep.input.bytes, &pdf_cfg)
                    .map_or_else(|_| Vec::new(), |out| out.extracted_rasters)
            } else {
                Vec::new()
            };
            (decoded, true, None, prep.warm_ingest_findings, warm_rasters)
        } else {
            let ColdParseOutput {
                parsed,
                persist,
                extracted_rasters,
            } = parse_cold_document(&prep.input, ctx.run_id, ctx.supplement_of, !ctx.no_raster)?;
            match parsed {
                Some((slab, ingest_findings)) => {
                    (slab, false, Some(persist), ingest_findings, extracted_rasters)
                }
                None => {
                    return Ok(DocScanOutcome {
                        doc_id,
                        doc_label: label,
                        warm_replayed: false,
                        skipped: true,
                        cold_persist: Some(persist),
                        findings: Vec::new(),
                        display_findings: Vec::new(),
                        pages_scanned: 0,
                        tables_bound: 0,
                        nhst_checked: 0,
                        refs_checked: 0,
                        vector_checked: 0,
                        rasters_analyzed: 0,
                        prng_columns_checked: 0,
                        xlsx_sheets_checked: 0,
                        reuse_entry: None,
                    });
                }
            }
        };

    let mut pages_scanned = slab.pages().len() as u64;
    let mut tables_bound = slab.tables().len() as u64;
    let mut nhst_checked = slab.nhst_claims().len() as u64;
    let mut refs_checked = slab.refs().len() as u64;
    let mut vector_checked = 0u64;
    let mut rasters_analyzed = 0u64;
    let mut prng_columns_checked = 0u64;
    let mut xlsx_sheets_checked = 0u64;
    let mut reuse_entry: Option<DocReuseEntry> = None;

    if kind.is_tabular() {
        pages_scanned = 0;
        tables_bound = 0;
        nhst_checked = 0;
        refs_checked = 0;

        match kind {
            InputKind::Csv | InputKind::Tsv => {
                let delim = if kind == InputKind::Tsv { b'\t' } else { b',' };
                let header_preview_len = prep.input.bytes.len().min(512);
                let header_preview =
                    String::from_utf8_lossy(&prep.input.bytes[..header_preview_len]);
                let is_sim = has_simulation_keywords(&label)
                    || has_simulation_keywords(&header_preview);
                prng_columns_checked = count_csv_qualifying_columns(&prep.input.bytes, delim);
                let csv_findings = audit_csv_bytes(
                    doc_id,
                    ctx.run_id,
                    &prep.input.bytes,
                    delim,
                    is_sim,
                    ctx.seed_bank,
                );
                doc_findings.extend(csv_findings);
            }
            InputKind::Xlsx => {
                let is_sim = has_simulation_keywords(&label);
                match audit_xlsx_bytes_with_simulation_label(
                    doc_id,
                    ctx.run_id,
                    &prep.input.bytes,
                    is_sim,
                    ctx.seed_bank,
                ) {
                    Ok(xlsx_findings) => {
                        let max_sheet = xlsx_findings
                            .iter()
                            .filter(|f| {
                                matches!(
                                    f.detector_id,
                                    DETECTOR_XLSX_HIDDEN_SHEET
                                        | DETECTOR_XLSX_VOLATILE_RAND
                                        | DETECTOR_XLSX_PRECISION_MASK
                                        | DETECTOR_PRNG_SEED_MATCH
                                        | DETECTOR_PRNG_CHAINED_OFFSET
                                        | DETECTOR_PRNG_LATTICE_MSVCRT15
                                        | DETECTOR_PRNG_LATTICE_VBA24
                                )
                            })
                            .map(|f| u64::from(f.page_idx) + 1)
                            .max()
                            .unwrap_or(1);
                        xlsx_sheets_checked = max_sheet;
                        doc_findings.extend(xlsx_findings);
                    }
                    Err(err) => {
                        let fid = FindingId::derive(
                            ScopeKind::Document,
                            doc_id.0,
                            DETECTOR_XLSX_ARCHIVE_ERROR,
                            AnchorKind::Document,
                            0,
                            0,
                        );
                        if let Ok(fr) = FindingRecord::new(
                            fid,
                            ctx.run_id,
                            ScopeKind::Document,
                            doc_id.0,
                            DETECTOR_XLSX_ARCHIVE_ERROR,
                            EpistemicClass::AdvisoryReview,
                            VerdictKind::Undecidable,
                            UndecidableReason::StreamTruncatedOrCorrupt,
                            0,
                            0,
                            0,
                            [0.0; 4],
                            SourceChannel::RawStreamBuf,
                            0,
                            0,
                            err.to_string().into_bytes(),
                        ) {
                            doc_findings.push(fr);
                        }
                    }
                }
            }
            _ => {}
        }
    } else {
        let view = DocView::try_new(&slab, None, None)?;

        // 1. M2a lexical forensics (`text`)
        let text_report = audit_text_document(&view, ctx.lexicon_bundle, ctx.text_cfg);
        doc_findings.extend(text_report.findings);

        // 2. M2b vector provenance, spectra, & Pillar 1 curve/scatter/chart forensics (`vector`)
        let mut vec_curve_sigs = Vec::new();
        let mut vec_scatter_sigs = Vec::new();
        let vector_tool = if kind == InputKind::Pdf || !slab.vector_prims().is_empty() {
            let vec_cfg = VectorAuditConfig {
                run_id: ctx.run_id,
                ..VectorAuditConfig::default()
            };
            let vec_report = audit_vector_document(&view, &vec_cfg);
            vector_checked = 1;
            doc_findings.extend(vec_report.findings);
            if !ctx.no_corpus_reuse {
                vec_curve_sigs = vec_report.curve_signatures;
                vec_scatter_sigs = vec_report.scatter_signatures;
            }
            (vec_report.inferred_tool != ToolProfileId::Unknown).then_some(vec_report.inferred_tool)
        } else {
            None
        };

        // 2b. Pillar 3 pure-Rust raster figure & plot forensics (`raster`: 700..=704)
        let (raster_panel_sigs, raster_keypoint_banks) =
            if !ctx.no_raster && !extracted_rasters.is_empty() {
                let raster_inputs: Vec<RasterInput<'_>> = extracted_rasters
                    .iter()
                    .map(|r| RasterInput {
                        fig_id: r.fig_id,
                        page_idx: r.page_idx,
                        bbox: r.bbox,
                        orig_width: r.orig_width,
                        orig_height: r.orig_height,
                        width: r.width,
                        height: r.height,
                        xobj_blake3: r.xobj_blake3,
                        gray: &r.gray,
                        is_photo_like: r.is_photo_like,
                        is_jpeg: r.jpeg_meta.is_jpeg,
                        has_photoshop_8bim: r.jpeg_meta.has_photoshop_8bim,
                        has_adobe_app14: r.jpeg_meta.has_adobe_app14,
                        has_gimp_or_editor_comment: r.jpeg_meta.has_gimp_or_editor_comment,
                        dqt_count: r.jpeg_meta.dqt_count,
                        dqt_hash: r.jpeg_meta.dqt_hash,
                        est_quality_luma: r.jpeg_meta.est_quality_luma,
                    })
                    .collect();
                let raster_cfg = RasterAuditConfig {
                    run_id: ctx.run_id,
                    ..RasterAuditConfig::default()
                };
                let raster_report = audit_raster_document(doc_id, &raster_inputs, &raster_cfg);
                rasters_analyzed = u64::from(raster_report.images_analyzed);
                doc_findings.extend(raster_report.findings);
                if !ctx.no_corpus_reuse {
                    (raster_report.panel_signatures, raster_report.keypoint_banks)
                } else {
                    (Vec::new(), Vec::new())
                }
            } else {
                (Vec::new(), Vec::new())
            };

        // 3. M3 offline reference & hijacked-venue forensics (`refs`)
        let doc_dates = DocDateMetadata {
            submission_date: None,
            pub_date: None,
            has_supplementary_files: slab
                .methods_meta()
                .is_some_and(|m| m.has_supp_files != 0),
        };
        let ref_report = audit_refs_document(&view, &doc_dates, ctx.ref_registries, ctx.ref_cfg);
        doc_findings.extend(ref_report.findings);

        // 4. Opt-in online reference verification — STRICTLY ONLY when `--allow-network` is true!
        if ctx.allow_network {
            let queries = build_online_ref_queries(&slab);
            if !queries.is_empty() {
                let online_cfg = OnlineConfig::from_env(true);
                let online_report =
                    verify_references_online(doc_id, ctx.run_id, &queries, &online_cfg);
                doc_findings.extend(online_report.findings);
            }
        }

        // 5. M4a exact interval NHST recalculator (`stat::nhst`) with ABSENT_SPAN_ID byte/page fix
        let spans = slab.spans();
        let numbers = slab.numbers();
        for rec in slab.nhst_claims() {
            let (page_idx, bbox, byte_start, byte_end, cmap_corrupt) =
                resolve_nhst_claim_location(rec, spans, numbers);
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
                    ctx.run_id,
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
            let eval = evaluate_nhst_claim_rec(rec, numbers, ctx.nhst_cfg);
            let emit_nhst = eval.verdict != VerdictKind::Consistent
                || eval.outcome == NhstOutcome::SpssZeroPAdvisory;
            if emit_nhst
                && let Ok(fr) = eval.to_finding_record(
                    doc_id,
                    ctx.run_id,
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

        // Pre-index cell_id -> Vec<ReportedNumber> once per document for O(1) table lookups.
        let mut cell_numbers: HashMap<u32, Vec<ReportedNumber>> = HashMap::new();
        for &num in numbers {
            if num.cell_id != PROSE_CELL_ID {
                cell_numbers.entry(num.cell_id).or_default().push(num);
            }
        }

        // Full UTF-8 lowercase document text for Methods-level suppression checks (no 32 KiB truncation).
        let doc_text_lc = String::from_utf8_lossy(slab.text_buf()).to_ascii_lowercase();

        // 6. M4b (`expander` + SEM `CR`/`AVE`), M4c (`Carlisle`, `TerminalDigit`, `PORT`), M5 (`PRNG`)
        let methods_meta = slab.methods_meta().copied().unwrap_or_default();
        let cells = slab.cells();
        let mut table_reuse_cols: Vec<TableColumnSignature> = Vec::new();
        for table in slab.tables() {
            let c0 = table.cell_start as usize;
            let c1 = (table.cell_end as usize).min(cells.len());
            let table_cells = if c0 < c1 { &cells[c0..c1] } else { &[] };
            let table_cmap_corrupt = table_cells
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
                    ctx.run_id,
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

            if table_has_sem_roles(table_cells) {
                // M4b SEM measurement-model CR / AVE internal consistency
                doc_findings.extend(audit_sem_table(
                    doc_id,
                    ctx.run_id,
                    table,
                    &slab,
                    &cell_numbers,
                ));
            } else {
                // M4b table-global SoftwareAwareToleranceExpander with plot-inferred vector_tool
                let eval = ctx.expander.evaluate_table_rec(
                    table,
                    slab.bindings(),
                    numbers,
                    &methods_meta,
                    vector_tool,
                );
                if eval.verdict != VerdictKind::Consistent
                    && let Ok(fr) = eval.to_finding_record(
                        doc_id,
                        ctx.run_id,
                        DETECTOR_STAT_TABLE_EXPANDER,
                        table,
                    )
                {
                    doc_findings.push(fr);
                }

                // M4c Carlisle-Stouffer baseline randomization test
                if let Some(fr) = audit_carlisle_table(
                    doc_id,
                    ctx.run_id,
                    table,
                    &slab,
                    &methods_meta,
                    &doc_text_lc,
                ) {
                    doc_findings.push(fr);
                }

                // M4c PORT correlation-matrix SDP dual certificate
                if let Some(fr) = audit_port_corr_table(
                    doc_id,
                    ctx.run_id,
                    table,
                    &slab,
                    &cell_numbers,
                    &doc_text_lc,
                ) {
                    doc_findings.push(fr);
                }
            }

            // M4c Lattice-gated terminal-digit uniformity chi-square
            doc_findings.extend(audit_terminal_digits_table(
                doc_id,
                ctx.run_id,
                table,
                &slab,
                &cell_numbers,
            ));

            // M5 PRNG seed bank & rational lattices on numeric table columns >= 12
            let is_sim = table_has_simulation_context(&slab, table, &methods_meta);
            let prng_cols = extract_table_prng_columns(table, &slab, &cell_numbers, is_sim);
            if !prng_cols.is_empty() {
                prng_columns_checked = prng_columns_checked.saturating_add(prng_cols.len() as u64);
                doc_findings.extend(audit_prng_table_columns(
                    doc_id,
                    ctx.run_id,
                    &prng_cols,
                    ctx.seed_bank,
                ));
            }

            // Pillar 4 corpus-exportable numeric table column signatures
            if !ctx.no_corpus_reuse {
                table_reuse_cols.extend(extract_table_reuse_columns(
                    doc_id,
                    table,
                    &slab,
                    &cell_numbers,
                ));
            }
        }

        if !ctx.no_corpus_reuse {
            let title_prefix_len = slab.text_buf().len().min(4096);
            let title_prefix = String::from_utf8_lossy(&slab.text_buf()[..title_prefix_len]);
            let title_shingles = extract_title_shingles(&title_prefix);
            reuse_entry = Some(DocReuseEntry {
                doc_id,
                content_blake3,
                title_shingles,
                curve_signatures: vec_curve_sigs,
                scatter_signatures: vec_scatter_sigs,
                panel_signatures: raster_panel_sigs,
                keypoint_banks: raster_keypoint_banks,
                table_columns: table_reuse_cols,
            });
        }
    }

    // Deterministic per-document finding ordering (guarantees cold/warm & parallel bit-identity).
    doc_findings.sort_by_key(|f| {
        (
            f.detector_id.0,
            f.page_idx,
            f.byte_start,
            f.byte_end,
            f.finding_id.0,
        )
    });
    doc_findings.dedup_by_key(|f| f.finding_id.0);

    let display_findings: Vec<FindingDisplay> = doc_findings
        .iter()
        .map(|finding| FindingDisplay {
            detector_name: detector_name(finding.detector_id).to_owned(),
            doc_label: label.clone(),
            summary: describe_finding(finding, &slab),
            finding: finding.clone(),
        })
        .collect();

    Ok(DocScanOutcome {
        doc_id,
        doc_label: label,
        warm_replayed,
        skipped: false,
        cold_persist,
        findings: doc_findings,
        display_findings,
        pages_scanned,
        tables_bound,
        nhst_checked,
        refs_checked,
        vector_checked,
        rasters_analyzed,
        prng_columns_checked,
        xlsx_sheets_checked,
        reuse_entry,
    })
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

    // Phase 1: Parallel file read + BLAKE3 DocId derivation (deterministic input order)
    let loaded = load_inputs_parallel(&files)?;

    // Phase 2: Sequential warm-cache check against single-writer catalog
    let mut prepared: Vec<(LoadedInput, bool)> = Vec::with_capacity(loaded.len());
    for input in loaded {
        let is_warm = input.kind != InputKind::Unsupported
            && catalog.is_ingested(input.doc_id, IR_SCHEMA_VERSION, INGEST_ENGINE_VERSION)?;
        prepared.push((input, is_warm));
    }

    // Phase 3: Parallel cold parsing + slab encoding across all documents via rayon
    let results: Result<Vec<IngestWorkerResult>, CliError> = prepared
        .into_par_iter()
        .map(|(input, is_warm)| {
            let doc_id = input.doc_id;
            if input.kind == InputKind::Unsupported {
                return Ok(IngestWorkerResult {
                    doc_id,
                    warm_replayed: false,
                    supported: false,
                    succeeded: false,
                    cold_persist: None,
                    ingest_findings: Vec::new(),
                });
            }
            if is_warm {
                return Ok(IngestWorkerResult {
                    doc_id,
                    warm_replayed: true,
                    supported: true,
                    succeeded: true,
                    cold_persist: None,
                    ingest_findings: Vec::new(),
                });
            }
            let ColdParseOutput {
                parsed, persist, ..
            } = parse_cold_document(&input, run_id, supplement_of, false)?;
            match parsed {
                Some((_slab, ingest_findings)) => Ok(IngestWorkerResult {
                    doc_id,
                    warm_replayed: false,
                    supported: true,
                    succeeded: true,
                    cold_persist: Some(persist),
                    ingest_findings,
                }),
                None => Ok(IngestWorkerResult {
                    doc_id,
                    warm_replayed: false,
                    supported: true,
                    succeeded: false,
                    cold_persist: Some(persist),
                    ingest_findings: Vec::new(),
                }),
            }
        })
        .collect();
    let results = results?;

    // Phase 4: Sequential single-writer SQLite WAL persistence (zero SQLITE_BUSY)
    let mut ingested = 0u64;
    let mut skipped_warm = 0u64;
    let mut failed_or_unsupported = 0u64;
    let mut written_docs: HashSet<DocId> = HashSet::new();

    for res in results {
        if !res.supported {
            failed_or_unsupported += 1;
            continue;
        }
        if res.warm_replayed {
            skipped_warm += 1;
            continue;
        }
        if let Some(persist) = res.cold_persist
            && written_docs.insert(res.doc_id)
        {
            catalog.upsert_document(persist.upsert)?;
            if let Some(slab_bytes) = persist.slab_bytes {
                catalog.write_slab_atomic(run_id, res.doc_id, 0, &slab_bytes)?;
            }
            for perr in persist.page_errors {
                catalog.record_page_error(perr)?;
            }
        }
        if res.succeeded {
            ingested += 1;
            for f in res.ingest_findings {
                catalog.record_finding(f)?;
            }
        } else {
            failed_or_unsupported += 1;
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
    validate_explicit_registry_dir(args.registry_dir.as_deref())?;
    let lexicon_bundle = load_lexicon_bundle(args.registry_dir.as_deref())?;
    let ref_registries = load_ref_registries(args.registry_dir.as_deref())?;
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
        b'3',
        u8::from(args.allow_network),
        u8::from(args.public_only),
        u8::from(args.no_raster),
        u8::from(args.no_corpus_reuse),
    ];
    let (_, config_blake3) = DocId::from_raw_bytes(&cfg_bytes);
    let run_id = catalog.begin_run(TOOL_SEMVER, IR_SCHEMA_VERSION, config_blake3)?;

    // Shared immutable indexes already validated & loaded ONCE above.
    let seed_bank = SeedBankIndex::default_bank();
    let text_cfg = TextAuditConfig {
        run_id,
        ..TextAuditConfig::default()
    };
    let ref_cfg = RefAuditConfig { run_id };
    let nhst_cfg = NhstConfig::default();
    let expander = SoftwareAwareToleranceExpander::new(TableExpanderConfig::default());

    let ctx = SharedScanContext {
        run_id,
        supplement_of,
        allow_network: args.allow_network,
        no_raster: args.no_raster,
        no_corpus_reuse: args.no_corpus_reuse,
        lexicon_bundle: lexicon_bundle.as_ref(),
        ref_registries: &ref_registries,
        seed_bank,
        text_cfg: &text_cfg,
        ref_cfg: &ref_cfg,
        nhst_cfg: &nhst_cfg,
        expander: &expander,
    };

    // Phase 1: Parallel file read + BLAKE3 DocId derivation
    let loaded = load_inputs_parallel(&files)?;

    // Phase 2: Sequential warm-cache lookup & doc-scoped ingest-findings queries
    let mut is_warm_flags: Vec<bool> = Vec::with_capacity(loaded.len());
    for input in &loaded {
        let warm = input.kind != InputKind::Unsupported
            && catalog.is_ingested(input.doc_id, IR_SCHEMA_VERSION, INGEST_ENGINE_VERSION)?;
        is_warm_flags.push(warm);
    }

    let mut warm_ingest_by_doc: HashMap<DocId, Vec<FindingRecord>> = HashMap::new();
    for (input, &is_warm) in loaded.iter().zip(&is_warm_flags) {
        if is_warm && !warm_ingest_by_doc.contains_key(&input.doc_id) {
            let existing = catalog.query_findings(FindingFilter {
                doc_id: Some(input.doc_id),
                public_only: false,
                latest_per_finding_id: true,
            })?;
            let ingest_only: Vec<FindingRecord> = existing
                .into_iter()
                .filter(|f| is_ingest_detector(f.detector_id))
                .map(|mut f| {
                    f.run_id = run_id;
                    f
                })
                .collect();
            warm_ingest_by_doc.insert(input.doc_id, ingest_only);
        }
    }

    let mut prepared: Vec<PreparedDoc> = Vec::with_capacity(loaded.len());
    for (input, is_warm) in loaded.into_iter().zip(is_warm_flags) {
        let warm_slab_bytes = if is_warm {
            catalog.read_slab_bytes(input.doc_id, 0).ok()
        } else {
            None
        };
        let warm_ingest_findings = if warm_slab_bytes.is_some() {
            warm_ingest_by_doc
                .get(&input.doc_id)
                .cloned()
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        prepared.push(PreparedDoc {
            input,
            warm_slab_bytes,
            warm_ingest_findings,
        });
    }

    // Phase 3: Parallel slab decode / cold parse + full Slice A+B detectors via rayon
    // (`into_par_iter().map(...).collect()` preserves exact deterministic input order!)
    let outcomes: Result<Vec<DocScanOutcome>, CliError> = prepared
        .into_par_iter()
        .map(|prep| scan_prepared_document(prep, &ctx))
        .collect();
    let outcomes = outcomes?;

    // Phase 4: Sequential single-writer SQLite WAL persistence & deterministic report assembly
    let mut telemetry = DetectorTelemetry::default();
    let mut display_findings: Vec<FindingDisplay> = Vec::new();
    let mut written_docs: HashSet<DocId> = HashSet::new();
    let mut doc_labels: HashMap<DocId, String> = HashMap::new();
    let mut reuse_entries: Vec<DocReuseEntry> = Vec::new();

    for out in outcomes {
        doc_labels.entry(out.doc_id).or_insert(out.doc_label);

        if let Some(persist) = out.cold_persist
            && written_docs.insert(out.doc_id)
        {
            catalog.upsert_document(persist.upsert)?;
            if let Some(slab_bytes) = persist.slab_bytes {
                catalog.write_slab_atomic(run_id, out.doc_id, 0, &slab_bytes)?;
            }
            for perr in persist.page_errors {
                catalog.record_page_error(perr)?;
            }
        }
        if out.skipped {
            continue;
        }

        telemetry.docs_scanned = telemetry.docs_scanned.saturating_add(1);
        if out.warm_replayed {
            telemetry.docs_warm_replayed = telemetry.docs_warm_replayed.saturating_add(1);
        }
        telemetry.pages_scanned = telemetry.pages_scanned.saturating_add(out.pages_scanned);
        telemetry.tables_bound = telemetry.tables_bound.saturating_add(out.tables_bound);
        telemetry.nhst_checked = telemetry.nhst_checked.saturating_add(out.nhst_checked);
        telemetry.refs_checked = telemetry.refs_checked.saturating_add(out.refs_checked);
        telemetry.vector_checked = telemetry.vector_checked.saturating_add(out.vector_checked);
        telemetry.rasters_analyzed = telemetry
            .rasters_analyzed
            .saturating_add(out.rasters_analyzed);
        telemetry.prng_columns_checked = telemetry
            .prng_columns_checked
            .saturating_add(out.prng_columns_checked);
        telemetry.xlsx_sheets_checked = telemetry
            .xlsx_sheets_checked
            .saturating_add(out.xlsx_sheets_checked);

        if let Some(entry) = out.reuse_entry {
            reuse_entries.push(entry);
        }

        for finding in out.findings {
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
            catalog.record_finding(finding)?;
        }
        display_findings.extend(out.display_findings);
    }

    // Phase 4b: Pillar 4 corpus-wide cross-paper reuse pass (603, 604, 700, 705, 706)
    if !args.no_corpus_reuse && reuse_entries.len() >= 2 {
        let reuse_cfg = CorpusReuseConfig {
            run_id,
            ..CorpusReuseConfig::default()
        };
        let reuse_report = audit_corpus_reuse(&reuse_entries, &reuse_cfg);
        let pair_map: HashMap<FindingId, (DocId, DocId)> = reuse_report
            .pair_doc_ids
            .into_iter()
            .map(|(fid, doc_a, doc_b)| (fid, (doc_a, doc_b)))
            .collect();

        for finding in reuse_report.findings {
            let (doc_label, label_a, label_b) = match pair_map.get(&finding.finding_id) {
                Some(&(doc_a, doc_b)) => {
                    let la = doc_labels
                        .get(&doc_a)
                        .cloned()
                        .unwrap_or_else(|| doc_a.to_hex());
                    let lb = doc_labels
                        .get(&doc_b)
                        .cloned()
                        .unwrap_or_else(|| doc_b.to_hex());
                    let combined = format!("{la} <-> {lb}");
                    (combined, la, lb)
                }
                None => {
                    let fallback = format!("{:032x}", finding.scope_id);
                    (fallback.clone(), fallback.clone(), fallback)
                }
            };
            let summary = describe_corpus_finding(&finding, &label_a, &label_b);
            telemetry.corpus_reuse_findings = telemetry.corpus_reuse_findings.saturating_add(1);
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
            catalog.record_finding(finding.clone())?;
            display_findings.push(FindingDisplay {
                detector_name: detector_name(finding.detector_id).to_owned(),
                doc_label,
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
        Commands::Stream(args) => run_stream(args),
        Commands::Reduce(args) => run_reduce(args),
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
