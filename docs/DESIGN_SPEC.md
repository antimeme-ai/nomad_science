# `nomad_science` — Hardened Design Specification (`v1.0` — Slices A & B)

- **Date:** `2026-12-13`
- **Status:** Phase 3 Hardened (all 61 Adversarial Tribunal findings integrated; see [`docs/TRIBUNAL_REVIEW.md`](TRIBUNAL_REVIEW.md))
- **Doctrine:** [`BLACKBIRD.md`](../BLACKBIRD.md), [`AGENTS.md`](../AGENTS.md)
- **Grounded In:** [`papers/00_frumentarii_synthesis.md`](../papers/00_frumentarii_synthesis.md) and Lane Reports [`01_`](../papers/frumentarii/01_statistical_forensics.md)–[`06_`](../papers/frumentarii/06_viz_prng_and_software_defaults_catalog.md)
- **Public Showcase Target:** [bonfireofthevanities.org](https://bonfireofthevanities.org)

---

## 1. Scope, Threat Model & Hard Invariants

`v1.0` specifies **Slice A (Ingestion, Deterministic Text/Vector/Reference Sieve)** and **Slice B (Exact Statistical, PRNG & Spreadsheet Forensics)** at full implementation depth. Heavyweight GPU/ML visual, VLM OCR, collection-graph, and Tier-3 neuro-symbolic stages (Slices C & D) are explicitly decoupled behind the §6 **Extension Interface Contract** and will be specified only after Slices A & B pass Gate 0 and Gate 1 on real scholarly PDFs.

### 1.1 Concrete Capabilities Delivered in `v1.0`

1. **Lossless JATS/TEI XML & Pure-Rust PDF Ingestion (`ns-ingest`):** XXE-proof JATS/TEI XML parsing; lock-free pure-Rust PDF object + content-stream + graphics-state extraction (with an OS-sandboxed Apache-2.0 PDFium subprocess pool strictly for malformed-stream glyph fallback and crop rendering); deterministic PDF table reconstruction + `TableBinding` header/cell pairing; `ReportedNumber` tokenization; 21-idiom inline NHST AST parsing; bibliography `RefEntry` splitting; and Methods software-claim extraction.
2. **Tier-0 Deterministic Forensics (`ns-audit`: `text`, `vector`, `refs`):**
   - `PhantomLint` static visibility & hidden-text audit (covering `Tr == 3` with OCR-sandwich suppression, low contrast, tiny fonts, zero-alpha/clip, off-CropBox, z-order occlusion, `/BM` non-Normal blend modes, `/SMask`, `/Separation /None`, `/OC /OFF`, and `ToUnicode` CMap integrity).
   - `ns-vector` open-renderer provenance fingerprinting (`matplotlib`, `seaborn`, `R pdf()`, `cairo_pdf()`, `pgfplots` — locally verifiable golden fixtures only; proprietary profiles deferred until operator golden specimens exist), post-CTM `B_extract` precision measurement, lossless vector plot/1D-spectrum geometry extraction, and conservative `AdvisoryReview` tamper signals.
   - `ns-text` NFKD + UTS #39 confusable normalizer (with interior-word dictionary homoglyph checks excluding scientific Greek), unified `daachorse` Aho-Corasick sweep (PPS 7,942 tortured phrases + 98-term whitelist requiring `unique_phrase_count >= 3`, high-specificity verbatim LLM leaks, context-gated ICLAC/Cellosaurus cell-line trie), closed-span `[ref_start, ref_end)` bibliography masking, and deterministic SciSlop structural metrics.
   - `ns-ref` compact offline (<100 MB) Retraction Watch + Hijacked Journal indexes (`nomad sync`), 4-state temporal Feet-of-Clay retraction checking (never using `pub_date + 90d`), deterministic ref pre-filtering, and opt-in `--allow-network` Crossref/OpenAlex/DataCite phantom-reference & `M2` sneaked-reference verification.
3. **Exact Symbolic Statistics, PRNG & Spreadsheet Forensics (`ns-audit`: `stat`, `prng`):**
   - Exact rational interval arithmetic (`ExactInt { I128 | Big }`) over `ReportedNumber` (`precision_exp: i16`), per-family exact NHST interval bounds (`Z`, `t`/`r`, `chi2`/`Q`, non-monotone `F(d1, d2)` 2D search, direct upper-tail / log-survival special functions down to `p = 1e-300`), `GRIM`/`GRIMMER`/`DEBIT`/`BRIM`/`BRIMMER`/`BRIMMEST` exact analytic demotion decomposition, `PORT` SDP dual-certificate checker (`faer`), exact interval equal-variance & Welch summary-ANOVA/$t$-test, table-global `SoftwareAwareToleranceExpander`, pre-gated Studentized weighted-$F$ Carlisle-Stouffer (`AdvisoryReview` on single trials), and budgeted `CLOSURE` / `SPRITE`.
   - SNR-adaptive, look-elsewhere-calibrated `PrngSeedMatcher` (`n >= 12`, `>= 60` info bits, `a > 0`, `p_per_col < 10^-15`, chained multi-column offsets), precision-gated `1/32767` & `1/2^24` lattice checks, and streaming sparse `.xlsx` (`calcChain.xml`, `styles.xml`, hidden sheets, live `RAND()` — all `AdvisoryReview`).

### 1.2 Hard Engineering & Epistemic Invariants

| # | Invariant | Concrete Enforcement |
| ---: | :--- | :--- |
| **I1** | **Public Tools-Only Boundary** | Strictly user-supplied paths and public/synthetic fixtures. Zero private corpus paths, inventories, or bulk document data anywhere in code, tests, docs, or exported reports. |
| **I2** | **Permissive Cleanroom License Hygiene** | Zero code copied from `quarantine/`. All `v1.0` dependencies strictly MIT / Apache-2.0 / BSD / ISC / Zlib (explicitly zero `MuPDF` AGPL, zero `DocLayout-YOLO` AGPL, zero `TruFor` non-commercial, zero bundled `PLATON`). |
| **I3** | **No String Primary Keys** | All internal entities use fixed-width integer PKs (`DocId(u128)`, `FindingId(u128)`, `RunId(u64)`, `WorkId(u64)`, `VenueId(u32)`, `ToolProfileId(u16)`, etc.). DOIs, PMIDs, arXiv IDs, ISSNs, ORCIDs, filenames, and URLs live strictly in secondary indexes. |
| **I4** | **No JSON Internal Data Model** | All internal storage and IPC use owned Rust structs, versioned little-endian `NSDC\x00\x01` `.nsdoc`/`.nsoverlay` binary slabs, mmap'd binary registries, and integer-keyed SQLite WAL. JSON exists strictly at external HTTP API adapters and CLI `--format json` export. |
| **I5** | **No Single-Paper Stylistic AI Verdicts** | Single-document stylistic AI-text classification is forbidden (`Park et al. 2026`). Future cohort-level LLM drift requires a validated `CohortSlice` (`len >= 200`, runtime constructor returns `Err(TooFewDocsError)`). |
| **I6** | **No Silent Numeric Coercion or Overwrite** | `raw_stream_buf` and `ocr_alt_buf` remain immutable side-by-side. Unknown precision/granularity, CMap corruption, or dual-channel numeric disagreement emits `VerdictKind::Undecidable` with explicit `undecidable_reason: u16` (plus `CMAP_DIGIT_TAMPER_ANOMALY` advisory cue on localized born-digital table CMap divergence). |
| **I7** | **Air-Gapped by Default** | `nomad scan` performs zero outbound network requests unless `--allow-network` is explicitly passed. |
| **I8** | **Explicit Public-Eligibility Gate** | Public accusation export (`--public-only` for `bonfireofthevanities.org`) is restricted by explicit runtime filter to `EpistemicClass` `0..=2` (and `3` only with human review). `AdvisoryReview` (`6`), `CorpusDriftOnly` (`5`), and `NetworkOrCollectionSignal` (`4`) are never exported as solo-paper accusations. |

---

## 2. Lean Workspace Architecture (4 Crates, 1 Storage Plane)

```mermaid
flowchart LR
    CLI["ns-cli (`nomad`)<br/>sync | ingest | scan"]
    ING["ns-ingest<br/>JATS/TEI (quick-xml)<br/>Pure-Rust hayro PDF Stream/Table/Ref/Stat AST<br/>+ Optional FallbackRenderer Trait"]
    CORE[("ns-core<br/>IDs | Pod ReportedNumber | NSDC 16B-Aligned .nsdoc/.nsoverlay<br/>SQLite WAL Single-Writer Actor (synchronous=FULL)")]
    AUD["ns-audit<br/>text | vector | refs | stat | prng"]
    REG[("Offline Binary Registries (mmap)<br/>retraction_index.bin | venue_integrity.bin<br/>lexicon_automaton.bin | iclac.bin | FingerprintCatalog")]
    OUT["Escaped External Output<br/>Markdown / JSON / Optional Page Crops"]

    CLI --> ING
    ING --> CORE
    CORE --> AUD
    REG --> AUD
    AUD --> CORE
    CORE --> OUT
```

| Crate | Owned Modules & Concrete Dependencies (100% Permissive) |
| :--- | :--- |
| `crates/ns-core` | Canonical IDs (`DocId(u128)`, `FindingId(u128)`, etc.), `bytemuck::Pod` `ReportedNumber`, `VerdictKind` + `UndecidableReason`, `EpistemicClass`, pure-Rust 16-byte-aligned `NSDC\x00\x01` `.nsdoc`/`.nsoverlay` binary slab codec + zstd pooled-arena decompression, SQLite WAL catalog (`rusqlite` bundled, single writer actor with explicit `Flush`), `memmap2` registry loader, canonical identifier encoders (`doi_hash`, `issn_u32`, `orcid_u64`, `arxiv_id_packed`). Deps: `blake3`, `bytemuck`, `zstd`, `rusqlite`, `memmap2`, `crossbeam-channel`, `crc32fast`. |
| `crates/ns-ingest` | Format sniffer, XXE-proof JATS/TEI parser (`quick-xml`), pure-Rust lock-free PDF object/stream/CMap/graphics-state interpreter (`hayro-syntax` + `hayro-interpret` + `hayro-cmap` + `hayro-font`, MIT/Apache-2.0, `#![forbid(unsafe_code)]`), `PhantomLint` static visibility & OCR-sandwich classifier, `FallbackRenderer` trait (returning `FallbackUnavailable` cleanly; optional isolated `ns-pdf-sandbox` PDFium worker deferred until `libpdfium.so` is installed), deterministic PDF table geometry reconstructor + `TableBinding` binder, `ReportedNumber` tokenizer, 21-idiom NHST AST parser, `RefEntry` splitter, `FLAG_QUOTED_EXAMPLE` structural syntax tagger, Methods software-claim extractor, `HasSupplementaryFiles` detector. |
| `crates/ns-audit` | Five cohesive forensic modules: `text` (`daachorse`, `unicode-normalization`, `xxhash-rust`), `vector` (`FingerprintCatalog` open-renderer profiles, post-CTM `B_extract`, lossless vector chart/spectrum extractor), `refs` (offline Retraction Watch + Hijacked Journals + opt-in `reqwest`/`serde_json` Crossref/OpenAlex/DataCite waterfall + cleanroom SIMD Myers `M2`), `stat` (`ExactInt` via `num-bigint`, direct upper-tail/log-survival special functions, 2D/non-monotone NHST, `GRIM`/`GRIMMER`/`DEBIT`/`BRIMMEST`, `PORT` via `faer`, interval equal/Welch summary-ANOVA, table-global `SoftwareAwareToleranceExpander`, Studentized weighted-$F$ Carlisle-Stouffer, budgeted `CLOSURE`/`SPRITE`), `prng` (SNR-adaptive SIMD common-seed matcher, precision-gated lattices, streaming sparse `.xlsx` via `zip` + `quick-xml`). |
| `crates/ns-cli` | Thin CLI (`clap`): `nomad sync`, `nomad ingest <paths>`, `nomad scan <paths> [--format md|json] [--public-only] [--allow-network]`. Escapes all untrusted text against XSS/Markdown/ANSI injection at the export boundary. |

*Note:* Multi-doc `.nspack` bundling, LMDB, distributed lease servers, and Parquet columnar shards are deliberately excluded from `v1.0`; Parquet export can be added cleanly as a thin projection over `ns-core` once batch volumes exceed 100k documents.

---

## 3. Canonical Binary Data Model & Atomic Storage Plane

### 3.1 Fixed-Width Primary Keys & Canonical Secondary Encodings

| Entity | Primary Key | Allocation & Invariants |
| :--- | :--- | :--- |
| `Document` | `DocId(u128)` | First 128 bits of `BLAKE3(raw_file_bytes)` (stored in SQLite as `(doc_hi INTEGER, doc_lo INTEGER)` `PRIMARY KEY`; collision-checked against full 32-byte `content_blake3`). 100% deterministic across nodes and rebuilds. |
| `Run` | `RunId(u64)` | Monotonic `INTEGER PRIMARY KEY` per `nomad` execution (`tool_semver: u32`, `ir_schema_ver: u16`, `config_blake3: [u8; 32]`, `started_unix_ns: i64`). |
| `Page` | `(DocId, page_idx: u32)` | Dense `0..page_count-1` (`MAX_PAGES_PER_DOC = 16_384`). |
| `Block` / `Span` | `(DocId, block_id: u32)` / `span_id: u32` | Dense topological reading order (`BlockRec[block_id]`) and `(page_idx, stream_seq)` order (`SpanRec[span_id]`). Separate per-page augmented interval / packed STR-tree array `(y0, y1, prefix_max_y1, span_id)` provides genuine $O(\log S + k)$ 2D bbox queries. |
| `Table` / `TableCell` | `(DocId, table_id: u32)` / `cell_id: u32` | Dense per doc; cells carry `(row: u32, col: u16, row_span: u16, col_span: u16, role_enum: u8, slot_conf_q16: u16)`. |
| `TableBinding` | `(DocId, binding_id: u32)` | Typed statistical row binding: `table_id: u32`, `row: u32`, `mean_num_id: u32`, `disp_num_id: u32`, `disp_kind: u8` (`Unknown|SD|SE|IQR|CI|Range`), `n_num_id: u32`, `p_num_id: u32`, `caption_block_id: u32`, `footnote_block_id: u32`, `granularity: u8`, `items_averaged: u16`, `scale_lo/hi: i32`, `estimator_flags: u16` (`Weighted|Prorated|AdjustedLsMean|IrtFactor`), `binding_conf_q16: u16`. (`u32::MAX` = absent.) |
| `ReportedNumber` | `(DocId, num_id: u32)` | Exact 48-byte zero-padding `bytemuck::Pod` struct (see §3.2). |
| `Figure` / `Panel` | `(DocId, fig_id: u32)` / `(DocId, panel_seq: u32)` | Composite key; `parent_inset_panel_seq: u32` (`u32::MAX` = root, zero sentinel collision). |
| `RefEntry` | `(DocId, ref_id: u32)` | Dense bibliography entry extracted from `[ref_start, ref_end)` with parsed `doi_hash`, `pmid`, `arxiv_id_packed`, `year: u16`, `author_hashes: [u64; 10]`, `et_al: bool`, `ref_flags: u16`. |
| `ExternalWork` / `Venue` / `Author` / `Org` | `WorkId(u64)`, `VenueId(u32)`, `AuthorId(u64)`, `OrgId(u32)` | Dense numeric IDs in offline binary indexes; `ToolProfileId(u16)`, `PaletteId(u16)`, `PrngEngineId(u16)`, `DetectorId(u16)`. |
| `Finding` | `FindingId(u128)` | `BLAKE3-128(scope_kind: u8, scope_id: u128, detector_id: u16, anchor_kind: u8, primary_anchor_id: u64, sub_key: u64)`. **Excludes `epistemic_class`** so tier upgrades/adjudications supersede the same `FindingId` by `(FindingId, max(run_id))`. Carries `epistemic_class: u8`, `verdict: VerdictKind(u8)`, `undecidable_reason: u16` (`0` iff `verdict != Undecidable`), `severity: u8`, `confidence_q16: u16`, `page_idx: u32`, `bbox: [f32; 4]`, `source_channel: u8`, `byte_start/end: u32`, `witness_blob: Vec<u8>`. |

**Canonical Secondary Identifier Encodings (Never PKs):**
- `doi_hash: u128` = `BLAKE3-128(canonical_doi)` after stripping `https?://(dx\.)?doi\.org/` or `doi:`, ASCII-lowercasing, valid `%XX` decoding, and trimming trailing punctuation.
- `issn_u32: u32` = `base_7_digits * 11 + check` (`'X' => 10`), validating mod-11 check digit on parse.
- `orcid_u64: u64` = `base_15_digits * 11 + check` (`'X' => 10`), validating ISO 7064 MOD 11-2 on parse.
- `arxiv_id_packed: u64`: bit 63 = `0` modern `[year:7 | month:4 | num:20 | ver:10]`, bit 63 = `1` legacy `[archive_enum:8 | yymm:14 | num:12 | ver:10]`.

### 3.2 Zero-Padding `ReportedNumber` & Three-Valued Verdict

```rust
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, bytemuck::Pod, bytemuck::Zeroable)]
pub struct ReportedNumber {
    pub mantissa_lo: u64,     // 0..8   little-endian low 64 bits of signed i128
    pub mantissa_hi: i64,     // 8..16  high 64 bits of signed i128
    pub num_id: u32,          // 16..20 dense within document
    pub span_id: u32,         // 20..24 owning SpanRec
    pub cell_id: u32,         // 24..28 owning TableCell (u32::MAX if prose)
    pub raw_byte_start: u32,  // 28..32 exact sub-span byte offset in source_channel
    pub raw_byte_end: u32,    // 32..36
    pub num_flags: u32,       // 36..40 disjoint from prov_flags (see bit table below)
    pub scale: i16,           // 40..42 base-10 exponent: "-1.40" -> (-140, -2), "1.2e3" -> (12, +2)
    pub precision_exp: i16,   // 42..44 half-width = 0.5 * 10^precision_exp (i16::MIN = unknown)
    pub sig_figs: u8,         // 44..45 (0 = unknown)
    pub comparator: u8,       // 45..46 0:Exact 1:Lt 2:Le 3:Gt 4:Ge 5:Approx 6:Ns
    pub source_channel: u8,   // 46..47 0:text_buf 1:raw_stream_buf 2:ocr_alt_buf
    pub _reserved: u8,        // 47..48 always 0
}
// Static assert: size_of::<ReportedNumber>() == 48 && align_of::<ReportedNumber>() == 8.
```

- `num_flags: u32` bits: `bit 0 = IS_PERCENT`, `bit 1 = HAS_LEADING_ZERO`, `bit 2 = SCI_NOTATION`, `bit 3 = UNRELIABLE_OCR`, `bit 4 = DUAL_CHANNEL_CONFLICT`, `bit 5 = HAS_SUPERSCRIPT`, `bit 6 = PRECISION_OVERFLOW` (set when a literal exceeds `i128` / `i16`, emitting `Undecidable(NumericOverflow)` rather than saturating).
- `VerdictKind(u8)`: `0 = Consistent`, `1 = Inconsistent`, `2 = Undecidable`. Every `Undecidable` finding MUST carry a non-zero `undecidable_reason: u16`; every `Consistent`/`Inconsistent` finding MUST carry `undecidable_reason == 0`.

### 3.3 Storage Layout, Immutable Overlays & Atomic Commit Protocol

1. **Per-Document Slabs (`slabs/<hex0..2>/<doc_id_hex>.t0.nsdoc` + optional `.t1.nsoverlay`, `.t2.nsoverlay`):**
   - Each slab is a zstd-compressed pure-Rust versioned little-endian binary (`NSDC\x00\x01`, fixed 64-byte header + 16-byte-aligned section directory + `bytemuck::Pod` dense struct arrays + UTF-8 byte arenas + CRC32C footer), decompressed into a pooled 16-byte-aligned scratch buffer with explicit bounds validation before every `bytemuck::try_cast_slice`. Base `.t0.nsdoc` is **write-once**; later tiers write separate `.t1`/`.t2` delta overlay files (`prov_flags` bit-OR deltas + `ocr_alt_buf` spans). Readers compose a read-only `DocView { base, t1_opt, t2_opt }`.
   - Three immutable arenas: `text_buf` (canonical reading-order UTF-8), `raw_stream_buf` (exact unmodified bytes), and `ocr_alt_buf` (overlay OCR transcriptions).
   - **Mandatory `PhantomLint` Read-Time Quarantine:** Named constant `PHANTOM_QUARANTINE_MASK: u32 = 0b0000_0010_0011_1111` (`bits 0..=5 | bit 9`, covering `Tr==3`, low contrast, tiny font, zero-alpha/clip, off-CropBox, z-order occlusion, and Tier-1 stream-vs-OCR hidden text) plus `bit 17 = FLAG_LOW_VISIBILITY_QUARANTINE` (`< 4pt`, `ca < 0.25`, contrast `< 1.5:1`, `/BM` non-Normal, `/SMask`, `/Separation /None`, `/OC /OFF`). Any downstream consumer (especially future Tier-3 LLMs) MUST iterate through `DocView::safe_body_spans()`, which merges `(base.prov_flags | t1_overlay.prov_flags)` at read time and excludes quarantined and `FLAG_IN_REFERENCES` spans.
2. **Single-Writer SQLite WAL Catalog (`catalog.sqlite`, `PRAGMA foreign_keys = ON`, `PRAGMA synchronous = FULL`):**
   - All writes funnel through one dedicated Rust writer actor over a bounded `crossbeam_channel` committing batches of 500–2,000 docs per transaction (zero `SQLITE_BUSY`, periodic `wal_checkpoint(TRUNCATE)`).
   - Tables:
     - `documents(doc_hi INT, doc_lo INT, content_blake3 BLOB UNIQUE, mime_kind INT, ingest_state INT, ir_schema_ver INT, ingest_engine_ver INT, has_supp_files INT, PRIMARY KEY(doc_hi, doc_lo))`
     - `doc_slabs(doc_hi INT, doc_lo INT, tier INT, rel_path_id INT, byte_len INT, crc32c INT, PRIMARY KEY(doc_hi, doc_lo, tier))`
     - `detector_runs(doc_hi INT, doc_lo INT, detector_id INT, detector_ver INT, config_blake3 BLOB, run_id INT, PRIMARY KEY(doc_hi, doc_lo, detector_id))` — enables true zero-reparse incremental detector replay when upgrading one detector without changing `ir_schema_ver`.
     - `page_errors(doc_hi INT, doc_lo INT, page_idx INT, stage INT, failure_code INT, detail BLOB, PRIMARY KEY(doc_hi, doc_lo, page_idx, stage))` — concrete bounded diagnostic bytes (`<= 256 B`), never an opaque hash.
     - `findings(finding_hi INT, finding_lo INT, run_id INT, scope_kind INT, scope_hi INT, scope_lo INT, detector_id INT, epistemic_class INT, verdict INT, undecidable_reason INT, severity INT, confidence_q16 INT, page_idx INT, x0 REAL, y0 REAL, x1 REAL, y1 REAL, source_channel INT, byte_start INT, byte_end INT, witness_blob BLOB, PRIMARY KEY(finding_hi, finding_lo, run_id))`
     - `registry_versions(registry_id INT PRIMARY KEY, source_blake3 BLOB, row_count INT, reject_count INT, built_unix_ns INT)`
   - **Atomic Commit Protocol:** Workers write slabs to `slabs/.tmp/<run_id>_<wid>_<doc_hex>.nsdoc`, `fsync` file + dir, atomically `rename()` into `slabs/`, and only then enqueue the commit batch to the SQLite writer actor. Startup GC sweeps unreferenced `.tmp` files.
3. **Uncompressed `mmap` Offline Registries (`registries/*.bin` built by `nomad sync`):** `retraction_index.bin`, `venue_integrity.bin`, `lexicon_automaton.bin`, `iclac_cellosaurus.bin`.

### 3.4 Unified 7-Level `EpistemicClass` & Public-Eligibility Gate

| Code | Name | Target Clean-Paper FPR (Gate 1, `N >= 1,000`) | Public `--public-only` Eligible? |
| ---: | :--- | :--- | :--- |
| `0` | `DeterministicViolation` | `<= 0.1%` | **YES** (verbatim/binary witness verified) |
| `1` | `ExactMathImpossibility` | `<= 0.1%` | **YES** (table-global profile exhaustion + no `DualChannelConflict`) |
| `2` | `HighPrecisionVisualMatch` | `<= 0.5%` | **YES** (Slice C: intra-paper or relabeled inter-paper post-attribution gate) |
| `3` | `VerifiedSemanticDiscrepancy` | `<= 2.0%` | **HUMAN REVIEW REQUIRED** (flagged `review_required=true`) |
| `4` | `NetworkOrCollectionSignal` | `FDR q < 0.05` | **COLLECTION-LEVEL ONLY** |
| `5` | `CorpusDriftOnly` | `CohortSlice (N >= 200)` | **AGGREGATE ONLY** |
| `6` | `AdvisoryReview` | Open-set / heuristic | **NEVER PUBLIC ACCUSATION** (filtered out by `--public-only`) |

---

## 4. Concrete Component Contracts (Slices A & B)

### 4.1 Slice A — Ingestion & Deterministic Tier-0 Sieve

#### A1. `ns-ingest::FormatRouter`, Pure-Rust PDF Engine & `ns-pdf-sandbox`
- **Reads:** User-supplied PDF, JATS/TEI XML, or supplementary `.csv`/`.tsv`/`.xlsx` bytes (`MAX_INPUT_FILE_BYTES = 512 MiB`). *(LaTeX ingestion is excluded from `v1.0`.)*
- **Computes:**
  1. `content_blake3 = BLAKE3(bytes)` → `DocId(u128)`. Skips ingest if already committed at current `(ir_schema_ver, ingest_engine_ver)`.
  2. **Lossless JATS/TEI XML (`quick-xml`, DTD/entity expansion disabled):** Extracts `<table-wrap>` (exact cells, row/col spans, captions, footnotes), `<sub>`/`<sup>`, `<inline-formula>`, `<ref-list>` (`FLAG_IN_REFERENCES`), and isolates `<sub-article>`/`<response>` nodes.
  3. **Pure-Rust Lock-Free PDF Interpreter (`lopdf` + custom cooperative graphics-state walker):**
     - Enforces hard caps: `MAX_PAGES_PER_DOC = 16_384`, `MAX_DECOMPRESSED_PDF_BYTES = 512 MiB` (cumulative across all `/FlateDecode` streams; aborts with `STREAM_BOMB`), `MAX_STREAM_BYTES_PER_PAGE = 32 MiB`, `MAX_CHARS_PER_PAGE = 65_535`, `MAX_TOTAL_TEXT_BYTES = 256 MiB`, `MAX_IMAGE_DIM = 16_384 px`, `MAX_IMAGE_PIXELS = 64_000_000`, `MAX_DECODED_IMAGE_BYTES = 256 MiB`.
     - Walks every page's content stream maintaining full CTM stack, font table (deduplicated to `font_id: u32`), `ToUnicode` CMap integrity (`FLAG_PUA_OR_CMAP_ERROR` if PUA count ≥ 2, ratio ≥ 0.05, or `U+0002` STX), geometric sub/superscript roles, and raw image XObject metadata (recording XObject `BLAKE3` + pixel dimensions ONLY — no pixel decoding or PDQ/pHash in Slice A).
     - **OCR-Sandwich & `PhantomLint` Visibility Audit:** First classifies whether a page is an OCR sandwich (`Tr == 3` spans cover `>= 50%` of page text OR align over a full-page raster XObject); suppresses `Tr == 3` hiding flags on OCR sandwich pages. Flags `PHANTOM_QUARANTINE_MASK` (`bits 0..=5`) + `FLAG_LOW_VISIBILITY_QUARANTINE` (`font < 4pt`, `ca < 0.25`, contrast `< 1.5:1`, `/BM` non-Normal, `/SMask`, `/Separation /None`, `/OC /OFF`). Emits `DeterministicViolation(HIDDEN_PROMPT_INJECTION)` ONLY on non-OCR-sandwich `Tr == 3` / `0.1pt` / white-on-white / off-CropBox spans containing explicit imperative prompt-injection templates.
  4. **Sandboxed PDFium Subprocess Pool (`ns-pdf-sandbox`, Apache-2.0):** Fixed pool of isolated worker processes (`CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWPID`, empty `tmpfs` root, `PR_SET_NO_NEW_PRIVS`, `seccomp-bpf` allowlist, `RLIMIT_AS = 1 GiB`, `RLIMIT_CPU = 5s`, `RLIMIT_FSIZE = 0`, `RLIMIT_NPROC = 0`, `env_clear()`, input PDF via read-only `memfd`/pipe FD, parent watchdog `SIGKILL` at `5_000 ms`). Invoked ONLY when a page fails pure-Rust CMap/stream parsing or when rendering optional PNG crops.
  5. **Deterministic Structure, Table, Number, NHST & Reference Extractors (Solving Slice B Starvation):**
     - *PDF Table Reconstructor & `TableBinding` Binder:* Detects ruling-line grids and aligned whitespace columns per page, links nearest `Table N` caption and footnote spans, classifies column headers (`N`, `Mean`, `SD`, `SE`, `Median`, `IQR`, `95% CI`, `p`), splits compound cells (`12.34 ± 2.10`, `12.34 (2.10)`, `45 (32.1%)`), and emits typed `TableBinding` rows with `binding_conf_q16` (setting `FLAG_LOW_SLOT_CONFIDENCE` on ambiguous layouts).
     - *`ReportedNumber` Tokenizer:* Tokenizes all prose and table numbers into exact 48-byte `ReportedNumber` structs preserving trailing zeros and signed `precision_exp: i16` (`"-1.40"` → `-2`, `"1.2e3"` → `+2`), recording exact `raw_byte_start..end`.
     - *21-Idiom Inline NHST AST Parser:* Deterministic recursive-descent parser (no fragile `statcheck` regexes) extracting `(stat_kind, stat_num, df1_num, df2_num, p_num, local_one_tailed, local_multiplicity_adj, spearman_or_kendall)` across APA and all 21 Böschen (2024) non-APA idioms.
     - *Closed-Span Bibliography & `RefEntry` Splitter:* Detects `[ref_start, ref_end)` bounded at post-bibliography section headers (`Appendix`, `Extended Data`, `Supplementary`, `Supporting Information`, `Acknowledgements`, `Tables`, `Figures`) and validated to contain `>= 3` citation-formatted entries before setting `FLAG_IN_REFERENCES`; parses each entry into `RefEntry` (`doi_hash`, `pmid`, `arxiv_id_packed`, `year`, first 10 authors, `et_al`).
     - *Methods Metadata Extractor:* Scans Methods/captions for claimed software (`R`, `Python/NumPy/SciPy`, `SPSS`, `SAS`, `Stata`, `GraphPad Prism`, `MATLAB`, `Excel`), `HasSupplementaryFiles` cues, `ClusterRCT`/stratification/minimization cues, and `NonLatticeEstimator` cues (survey weights, IPW, proration, LS-means, IRT/factor scores).
- **Emits / Writes:** `.t0.nsdoc` slab via atomic staging + SQLite catalog batch commit.
- **On Failure:** Corrupt/encrypted/oversized/bomb PDFs write `ingest_state = FAILED_CORRUPT` + typed `failure_code` + bounded `detail` bytes in `page_errors`; single-page faults mark `PARTIAL_SUCCESS` and continue batch.

#### A2. `ns-audit::vector` (`FingerprintCatalog` & `VectorProvenanceAuditor`)
- **Reads:** Raw PDF vector drawing operators, post-CTM coordinates, font descriptors, RGB stroke/fill triples, `/Producer`/`/Creator`/`/ModDate`/XMP/`%%EOF`/`%AI9_Data` from `ns-ingest` + compiled static `FingerprintCatalog`.
- **Computes:**
  1. **Locally Verified Open-Renderer Golden Profiles Only (`v1.0`):** `matplotlib`, `seaborn` (incl. `saturation=0.75`), and `pycairo` (generated reproducibly via `uv run --with matplotlib,seaborn,pycairo`); `R pdf()`, `pgfplots/TikZ`, and proprietary tools (Prism/Origin/SPSS/Stata/MATLAB/Excel/BioRender) remain `UnverifiedPendingFixture` until authentic golden specimens exist.
  2. **Post-CTM `B_extract` & Provenance Telemetry:** Computes coordinate-precision ceiling `B_extract` in **post-CTM page-point coordinates** (eliminating the `cm` matrix `|v| < 10` bypass) and detects `/M\d+ Do` Matplotlib XObjects. Records `RE_DISTILLED_OR_RASTERIZED` metadata rather than `Clean` when streams are re-distilled or rasterized.
  3. **Conservative Tamper & Provenance Heuristics (ALL `EpistemicClass::AdvisoryReview` by Default):**
     - `ILLUSTRATOR_EDITED`, `MIXED_FONT_EMBEDDING`, `TOOL_CLAIM_MISMATCH`, `CHRONO_ANACHRONISM` (gated against newest `/ModDate` + 2-year buffer), `BIMODAL_COORD_PRECISION` (restricted strictly to same-series interior data markers matching shape/color/clip-path), `OCCLUDED_MARKERS` (strictly interior to plot axes AND containing zero text/legend/panel-label/broken-axis glyphs), `EXCEL_FIXED_SE_BARS`, `EXCEL_5PCT_BARS` (suppressed if instrument-uncertainty/tolerance keywords appear). None of these auto-export to `--public-only` dossiers.
  4. **Lossless Vector 1D-Spectrum & Chart Extraction:** Flags sparse cubic-Bezier `c` operators in raw experimental 1D spectra **only** after excluding cyclic/hysteresis curves (`CV`, `potential`, `hysteresis`, `P/P0`, `strain`) and fitted/deconvolved overlays (`AdvisoryReview` / `VerifiedSemanticDiscrepancy`); extracts vector bar/error-bar series into `.t0.nsdoc` *(automated bar-height vs `ns-stat` table cross-checking is deferred to Slice C)*.
- **Emits / Writes:** `FigureProvenanceRecord` into `.t0.nsdoc` + `AdvisoryReview` findings into `findings`.
- **On Failure:** Stream cap exceeded or unparseable vector ops write `AuditEvent::VectorParseIncomplete` and fall back to metadata-only record.

#### A3. `ns-audit::text` (`LexicalScanner`)
- **Reads:** `DocView` (`text_buf`, `raw_stream_buf`, `FLAG_IN_REFERENCES`) + mmap'd `lexicon_automaton.bin` and `iclac_cellosaurus.bin`.
- **Computes:**
  1. **Normalization + Interior-Word Homoglyph Audit:** NFKD + combining-mark stripping + `\u00AD\p{Cf}` invisible stripping + UTS #39 confusable skeleton mapping with `orig_offset_map: Vec<u32>`. Excludes scientific Greek+Latin idioms (`μM`, `TNF-α`, `NF-κB`, `IL-1β`, `Aβ42`, hyphenated/digit-adjacent symbols) and pages with `FLAG_PUA_OR_CMAP_ERROR`; emits `DeterministicViolation(MIXED_SCRIPT_HOMOGLYPH)` ONLY on `>= 3` distinct interior-word English dictionary confusable substitutions (or co-occurrence with a PPS tortured phrase).
  2. **Unified `daachorse` Aho-Corasick Sweep (excluding `FLAG_IN_REFERENCES` and `<sub-article>`/`<response>`):**
     - *PPS Tortured Phrases* (7,942 CC-BY-4.0 pairs + 98+ precision whitelist with `coveredRanges`, compound-word and gap-separator guards): emits `NetworkOrCollectionSignal` / `VerifiedSemanticDiscrepancy` ONLY when `unique_phrase_count >= 3 && density >= 0.6/1k` (never on one repeated term).
     - *Verbatim LLM Prompt Leaks:* Multi-token high-specificity leak templates only (drops ambiguous 2-word `"regenerate response"` unless paired with UI/chatbot markers); suppressed inside `FLAG_QUOTED_EXAMPLE` spans and NLP/LLM-evaluation/meta-science papers (`AdvisoryReview`); single unquoted hit caps at `VerifiedSemanticDiscrepancy` (`3`).
     - *ICLAC/Cellosaurus Misidentified Cell Lines* (`CVCL` integer IDs): context-gated (`"cell line"`, `"cells"`, `"cultured"`, `"ATCC"`) on ambiguous short tokens (`KB`, `OF`, `WISH`); emits `DeterministicViolation` on unambiguous HeLa-contaminated / misidentified lines.
  3. **Deterministic SciSlop Structural Metrics:** `orphan_object_ratio`, rolling `xxHash` 8-gram cross-section redundancy, `citation_isolation_ratio` (stored as doc metrics / `AdvisoryReview`).
- **Emits / Writes:** `FindingRecord`s into `findings`.
- **On Failure:** `word_count == 0` emits `VerdictKind::Undecidable(EmptyText)` — **never `Consistent`**.

#### A4. `ns-audit::refs` (`RefAuditor` & `nomad sync`)
- **Reads:** `RefEntry` list, normalized `text_buf`, `HasSupplementaryFiles`, compact offline mmap indexes built by `nomad sync` (`retraction_index.bin` ~15 MB from Crossref Retraction Watch CSV; `venue_integrity.bin` <1 MB from Hijacked Journal Checker), and opt-in online APIs (`--allow-network`). *(250M-work local OpenAlex mirror deferred past `v1.0`.)*
- **Computes:**
  1. **Deterministic Pre-Filter:** Tags non-paper hosts (`github.com`, `huggingface.co`, `zenodo.org`, `osf.io`, `figshare.com`, `dryad`) as `RefStatus::NonPaper` and parser artifacts (`title == venue`, ISBN-as-title, OCR splits) as `RefStatus::ParserUncertain`.
  2. **Four-State Temporal Retraction Check (`retraction_index.bin`):** Preserves `{Retracted, CleanIndexed, UnknownNotIndexed, NoIdentifier}`. **Never** uses `pub_date + 90d` as a submission proxy: requires verified `submitted_date > retraction_notice_date + 90d` (or if absent, `pub_date > retraction_notice_date + 730d` strictly downgraded to `AdvisoryReview` / `Undecidable(MissingSubmissionDate)`). Scans `±3` sentences + enclosing section heading + title/abstract for critique/meta-science cues. Single uncritical post-retraction hit emits `AdvisoryReview` (escalating to `VerifiedSemanticDiscrepancy` only with verified post-retraction submission + reliance).
  3. **Hijacked Journal Check:** Checks `issn_u32` + URL host hash against `venue_integrity.bin` (`DeterministicViolation` on exact hijacker-host match).
  4. **Opt-In Online Phantom-Ref & `M2` Sneaked-Ref Verification (`--allow-network`):**
     - Waterfall: Crossref → OpenAlex → DBLP/ACL/arXiv → **mandatory DataCite API fallback** for any unresolved `10.xxxx/` DOI.
     - Author comparison uses **asymmetric containment** `|cited ∩ reg| / |cited|` when `et al.` is present, NFKD diacritic + compound-particle folding (`de/van/von/la/al`) + Jaro-Winkler `>= 0.88`, team-prefix stripping, consortium/book-chapter exemptions, and **never** flags unresolved fuzzy `TitleSimHash` hits. `IDENTIFIER_HIJACK` requires title `< 0.50` AND author `< 0.40` AND year mismatch `> 2` AND venue mismatch AND non-book-chapter (`VerifiedSemanticDiscrepancy`). Paper-level `PAPER_PHANTOM_REFS_HIGH` fires at `>= 2` verified-failed academic references (`DeterministicViolation`).
     - **`M2` Sneaked-Reference Check (Sign-Corrected):** Matches Crossref deposit references against **normalized `text_buf`** using both cleanroom SIMD Myers normalized **similarity** (`similarity < 0.60` = unmatched) AND structured anchor tuples `(first_author_surname, year, vol_or_page_or_doi)`. Suppresses when `HasSupplementaryFiles` or Online Methods/Extended Data truncation is detected (`Undecidable(OnlineMethodsTruncated)`). Requires `>= 2` unmatched third-party references (`VerifiedSemanticDiscrepancy`).
- **Emits / Writes:** `FindingRecord`s into `findings`.
- **On Failure:** `nomad sync` rejects atomic swap if CSV parse reject ratio `> 0.5%`. Any HTTP 429/5xx/timeout writes `ExternalLookupFailed` and emits `VerdictKind::Undecidable(NetworkLookupFailed)` — never a phantom-ref flag.

---

### 4.2 Slice B — Exact Statistical, PRNG & Spreadsheet Forensics

#### B1. `ns-audit::stat` (`StatKernel`, `SoftwareAwareToleranceExpander` & `CLOSURE`)
- **Reads:** `ReportedNumber`, `TableBinding`, inline NHST AST tuples, Methods software claims, and `VectorProvenanceAuditor` `ToolProfileId`.
- **Computes:**
  1. **Exact Arithmetic Foundation (`ExactInt`):** All exact integer/rational operations use `enum ExactInt { I128(i128), Big(BigInt) }` with checked arithmetic auto-promoting on overflow (eliminating `i128` overflow in SE-mode GRIMMER and `d >= 19` denominators). Rounding half-width is uniformly $\frac{1}{2}\cdot 10^{\text{precision\_exp}}$.
  2. **Tier-0 Microsecond Range, Popoviciu & Half-ULP Guards:**
     - Flags `p < 0`, `p > 1`, `|r| > 1`, `R² ∉ [0, 1]`, negative SD/SE/$N$, pairwise interval quantile inversions (`min_lo > Q1_hi || ...`), exact rounding-inclusive Popoviciu SD ceiling `sd_lo > ((b_hi - a_lo)/2) * f(N)` (exact even/odd $f(N)$ for `ddof=1` and `(b_hi - a_lo)/2` for `ddof=0`), 11 `Skepthical` half-ULP arithmetic predicates (`sum_eq_total`, `percent_to_100`, `table_row/col_total`, etc.), and `SE_SD_ConfusionCandidate` (Wan/Luo IQR/range + `SD/|mean|`).
     - **SPSS `p = 0.000` Rule:** NEVER flagged as `ExactMathImpossibility`; parsed as rounding interval `[0, 0.5 * 10^precision_exp]` and optionally tagged `AdvisoryReview(ZeroPrintedPValue)`.
  3. **Exact Per-Family NHST Verifier (Direct Upper-Tail / Log-Survival):**
     - Special functions NEVER compute `1.0 - cdf(x)`: uses direct `erfc(|Z|/√2)`, log-space Lentz continued-fraction regularized incomplete beta $I_{d_2/(d_2+d_1 F)}(d_2/2, d_1/2)$, and upper incomplete gamma $Q(\nu/2, x/2)$, validated to relative error `< 1e-12` down to `p = 1e-300`.
     - Exact per-family monotonicity over `[stat_lo, stat_hi]` (clamping `|stat|_lo = 0` on zero-crossing) × `[df_lo, df_hi]`:
       - `Z`: 1D monotone in `|Z|`.
       - `t`, `r`: `p_min = p(|T|_hi, df_hi)`, `p_max = p(|T|_lo, df_lo)`. For `r(k)`, if `df = k` fails while `df = k - 2` ($k \ge 4$) passes, downgrade to `AdvisoryReview(RNVsDfAmbiguity)`; skip Pearson transform if Spearman/Kendall context detected.
       - `chi2`, `Q`: `p_min = p(T_hi, df_lo)`, `p_max = p(max(0, T_lo), df_hi)`.
       - `F(d1, d2)`: fix $F_{\text{hi}}$ for $p_{\min}$ and $F_{\text{lo}}$ for $p_{\max}$, then solve $\min/\max$ over $[d_{1,\text{lo}}, d_{1,\text{hi}}] \times [d_{2,\text{lo}}, d_{2,\text{hi}}]$ via 4 corners + 4 1D-Brent edges + bounded 2D interior search (capturing strict interior extrema in both `d1` and `d2`).
     - Local (sentence/footnote) one-tailed and multiple-testing adjustment gates (`Undecidable(AdjustedPValueDetected)`). `DecisionError` fires ONLY when the entire `[p_min, p_max]` interval lies strictly across `α` from the reported `p` interval.
  4. **Table-Global `SoftwareAwareToleranceExpander`:**
     - Evaluates candidate software profiles $h = (\text{ddof}, \text{rounding}, \text{ttest\_var}, \text{quantile\_hf\_type}) \in \mathcal{H}$ **jointly across all bound checks in the same table/analysis block** (never independent per-cell union).
     - Ranks profiles consistent with Methods text + `VectorProvenanceAuditor`. Emits `ExactMathImpossibility` iff a check fails $\forall h \in \mathcal{H}$; emits `AdvisoryReview(CrossRowSoftwareInconsistency)` if $\bigcap_{i=1}^m \mathcal{H}_{\text{pass}}(i) = \emptyset$ while individual rows pass conflicting profiles; emits `AdvisoryReview(SilentDefaultBug)` when a single alternate profile (e.g., NumPy `ddof=0`) explains the entire table cleanly. *(Type I/II/III ANOVA SS expansion applies ONLY to raw IPD or full $r \times c$ cell designs.)*
  5. **Exact Granularity, Bounded-Scale, Matrix & Summary-ANOVA Suite:**
     - `GRIM` (short-circuits vacuous $N_{\text{eff}} \ge 10^{-\text{precision\_exp}}$), `GRIMMER` (shifted `r = S mod N`, exact $N < 5$ Loeschian/Legendre 3-square theorems), `DEBIT` ($O(1)$ quadratic), `BRIM`/`BRIMMER`/`BRIMMEST` (exact Structure-S, pin floors, Cronbach-$\alpha$ Gini SD floor, and **exact analytic demotion decomposition**). Mandatory `NonLatticeEstimator` gate (`Undecidable` if survey-weighted, IPW, prorated, adjusted/LS-mean, or IRT/factor score) and `MissingGranularity` gate (never default unknown granularity to integer).
     - `PORT` (`faer`): 3-stage solver — Cholesky pass → Weyl fast reject ($\lambda_{\min} < -(p-1)\delta$) → Dykstra alternating projections between $\mathbb{S}_+^p$ and $\mathcal{B}$. Emits `ExactMathImpossibility` ONLY with an independently verified **SDP dual infeasibility certificate** $Y \succeq 0$ ($\sum Y_{ii} + \sum_{i\neq j}(Y_{ij} R_{ij} + \delta_{ij}|Y_{ij}|) < 0$). Suppressed on pairwise-deletion, polychoric, tetrachoric, disattenuated, meta-analytic, partial, or split-triangle matrices.
     - **Exact Interval Summary-ANOVA & Welch $t$-Test:** Equal-variance ANOVA uses exact $O(k \log k)$ 1D convex projection for $\text{SSB}_{\min}$ and exact branch-and-bound over $|\text{mid}_i - \mu| \le n_i \delta_i / N$ for $\text{SSB}_{\max}$; Welch $t$-test ($k = 2$) uses 2D bounded optimization + corners over $[c_1, d_1] \times [c_2, d_2]$; Welch ANOVA ($k \ge 3$) uses interval branch-and-bound emitting `Undecidable` when bounds straddle reported `p`.
     - **Pre-Gated Studentized Weighted-$F$ Carlisle-Stouffer (`AdvisoryReview` on Single Trials):** Mandatory pre-gates: (a) suppress on `ClusterRCT`; (b) separate continuous vs categorical; (c) route SE/SD swaps to `SE_SD_ReportingError`; (d) suppress `p >= 0.95` on stratified/minimized covariates; (e) gate out bounded-discrete/low-range variables (APGAR, parity, 0-dp scales); (f) deduplicate correlated clinical panels (lipids, glucose/HbA1c, renal, anthropometrics, BP; Brown/Kost ONLY when raw IPD or $\Sigma$ exists). Uses $O(k)$ Studentized weighted-$F$ MC (`s_p²`, $\bar{X}_i \sim \mathcal{N}$, $S_i^2 \sim \chi^2_{n_i-1}$) seeded deterministically via `BLAKE3(content_blake3 || detector_id)`. Terminal-digit $\chi^2$ gated on `SD >= 5 * 10^-d` (continuous) or $N \cdot k \ge 10^{d+1}$ (lattice).
     - **Budgeted Rust `CLOSURE` + `SPRITE`:** Selective bounded-budget polarization (`horns` index $h$) / unimodality witness search (`AdvisoryReview`).
- **Emits / Writes:** `FindingRecord`s with binary rational/SDP-dual witness payloads into `findings`.
- **On Failure:** Any `FLAG_PUA_OR_CMAP_ERROR`, `FLAG_LOW_SLOT_CONFIDENCE`, `FLAG_STREAM_OCR_NUM_CONFLICT`, or `precision_exp == i16::MIN` returns `VerdictKind::Undecidable(Reason)`. On born-digital PDFs with localized numeric-only CMap errors inside a results table, emits `AdvisoryReview(CMAP_DIGIT_TAMPER_ANOMALY)` so cloaked tables are never silently dropped.

#### B2. `ns-audit::prng` (`PrngSeedMatcher` & `SpreadsheetForensicsScanner`)
- **Reads:** Supplementary `.csv`/`.tsv`/`.xlsx` columns (`f64[]`, `precision_exp: i16[]`) and raw `.xlsx` ZIP bytes.
- **Computes:**
  1. **SNR-Adaptive, Look-Elsewhere-Calibrated Common-Seed Bank Matcher:**
     - Requires `n >= 12`, non-monotone column (rejects sorted columns from order-preserved matching), and minimum effective information bits `(n - 2) * log2(2 * ρ) >= 60` where `ρ = s_y / 10^precision_exp`.
     - Runs SIMD Pearson `r` (strictly `a > 0`, matching `r > r_min(ρ) = 1 - 1.5 / (2 * ρ²)`) against precomputed uniform & normal streams across **open-source bit-exact verifiable `PrngEngineId` engines only** (Python MT19937, NumPy legacy+PCG64, R MT19937+AS241, Julia Xoshiro256++, PyTorch MT19937/Philox, glibc, msvcrt, Java, Excel VBA, MATLAB uniform `rand()`; proprietary Ziggurat streams `MATLAB randn`, `Stata mt64 rnormal`, and `SPSS RV.NORMAL` remain `UnverifiedProprietary` until operator golden seed dumps exist) × common seeds (`0..1000`, `1234`, `12345`, `123456`, `123456789`, `2000000`, `2010..2026`).
     - Any pre-filter hit undergoes exact affine rounding-box verification (`max_abs_err <= 0.5 * 10^precision_exp`) and explicit multiple-testing collision bound (`p_per_col < 10^-15` across all `engines × seeds × dists × offsets`, ensuring corpus-wide $E[\text{FP}] < 10^{-9}$ at $10^6$ columns). Multi-column offset matching runs **chained** (`k = n_1`, `n_1 + n_2`, ...) only after column 1 matches at `k = 0`.
     - Emits `DeterministicViolation` ONLY when `p_per_col < 10^-15` AND sheet/caption is not labeled as a simulation/synthetic benchmark.
  2. **Precision-Gated Lattice Checks:** `msvcrt` `1/32767` requires `precision_exp <= -6`; Excel VBA `1/2^24` requires `precision_exp <= -9`; both require exact binomial collision $p = (M \cdot 10^{\text{precision\_exp}})^n < 10^{-9}$ (`AdvisoryReview` / `DeterministicViolation` if exact).
  3. **Hardened Streaming Sparse `.xlsx` Scanner:** Uses DTD-rejecting `quick-xml` over sparse `BTreeMap<(u32, u16), Cell>` with caps (`MAX_ZIP_ENTRIES = 4_096`, `MAX_DECOMPRESSED_ZIP_BYTES = 512 MiB`, `MAX_ZIP_RATIO = 100`, `MAX_XML_DEPTH = 64`, `MAX_XLSX_CELLS = 2_000_000`, `MAX_SHARED_STRINGS = 1_000_000`). Inspects `xl/calcChain.xml`, `xl/styles.xml`, hidden/veryHidden sheets, and live `RAND()`/`RANDBETWEEN()` — emitting strictly `EpistemicClass::AdvisoryReview` (`6`).
- **Emits / Writes:** `FindingRecord`s into `findings`.
- **On Failure:** Short/low-info/low-precision columns emit `Undecidable(InsufficientLengthOrPrecision)`; malformed/bomb archives emit `AuditEvent::MalformedOrOversizedArchive`.

---

## 5. Self-Audit Dogfood Gate, Stratified Negative Controls & Direct Oracles

### 5.1 Two-Stage Calibration Gates (No Bogus FPR Claims)
- **Gate 0 — Smoke & Meta-Audit Dogfood (`scripts/dogfood_pdfs.sh <pdf_dir> <out_dir>` + `scripts/dogfood_tabular_jats.sh`):** Corpus-agnostic scripts calling `nomad scan` across our acquired methodology PDFs (`papers/pdfs/`, 107 files / 102 unique `DocId`s) plus a clean non-metascience CC-BY smoke pack (10–20 PDFs) and JATS/`.csv`/`.xlsx` fixtures before advancing to Slice C/D. **Pass criterion:** `ToolBugFP == 0` under 3-bucket adjudication in `papers/SELF_AUDIT.md` (`GenuineDefect` / `PedagogicalQuotedExample` / `ToolBugFP`), cold 107-file sweep `< 120s` and `< 2 GiB` RSS, warm replay `< 2s` with identical `FindingId`s. *(Note: `0/102` is a dogfood/smoke gate — its 95% upper CI is `~2.9%`, not `0.1%`.)*
- **Gate 1 — Stratified Public Negative-Control Calibration (`N >= 1,000` Open-Access CC-BY Papers):** Before enabling `--public-only` publishing on `bonfireofthevanities.org`, run over a stratified public CC-BY corpus spanning PMC clinical RCTs (SPSS `p = 0.000`), Nature/PLOS/eLife Illustrator-edited vector figures, chemistry CV/XRD/FTIR spectra, long-lag math/econ journals, and OCR-sandwich PDFs. **Pass criterion:** Empirical FPR `<= 0.1%` (`<= 1/1,000`) on `EpistemicClass 0–1` and `0.0%` auto-public flags on Illustrator-copyedited clean figures.

### 5.2 Self-Contained Offline Direct-Oracle Suite (`cargo test` — Blackbird Tiers 4–7)

| Module | Tier-7 Specification / Injected-Fault Oracles | Tier-4/5 Metamorphic & Property Oracles | Negative Controls |
| :--- | :--- | :--- | :--- |
| `ns-core` | Round-trip `.t0.nsdoc` + `.t1.nsoverlay` FlatBuffers + CRC32C corruption rejection; `bytemuck::Pod` zero-padding static assert; `'X'` check-digit ISSN/ORCID & legacy/modern arXiv bit-packing; atomic `.tmp` crash recovery | `DocView::safe_body_spans()` excludes both Tier-0 `bits 0..=5` and Tier-1 `bit 9`; `FindingId(u128)` invariant under `epistemic_class` mutation | Zero duplicate `FindingId` across incremental reruns |
| `ns-ingest` | Synthetic PDFs with all `PhantomLint` hiding vectors (`/BM /Screen`, `/SMask`, `Tr==3`, white-on-white, tiny font, z-occlusion, Cyrillic homoglyphs), broken `ToUnicode` (`U+0002`/PUA), superscript-glued means, `/FlateDecode` bomb, 70k-char page DoS, truncated XRef; synthetic JATS `<table-wrap>` + multi-column PDF tables with `M ± SD` / `M (SD)` | Paired open PMC JATS-vs-PDF Numeric Exact-Match (NEM); 90°/180°/270° rotation invariance; closed-span `[ref_start, ref_end)` preserves trailing `Appendix` | OCR-sandwich `Tr == 3` PDFs (`0` false hidden-text flags); clean arXiv/PMC PDFs |
| `ns-audit::vector` | Locally generated golden PDFs (`matplotlib`, `seaborn`, `R pdf()`, `cairo_pdf()`, `pgfplots`); injected `cm`-scaled coordinates, bimodal same-series markers, non-text interior occlusion, sparse Bezier curves | Metadata-stripped golden PDFs preserve `ToolProfileId` & post-CTM `B_extract` within `±1.0` bit | Pristine open-renderer plots + Illustrator-re-saved multi-panel plots & CV hysteresis loops (`0` public-eligible flags) |
| `ns-audit::text` | Targeted adversarial fixtures (~100 cases): compound boundaries, `ﬁ` ligatures, `\u00AD` soft hyphens, interior Cyrillic homoglyphs, 98-term whitelist, multi-token LLM leaks, HeLa cell lines | Injecting ligatures/soft hyphens/homoglyphs preserves 100% tortured-phrase hits; `word_count == 0` emits `Undecidable(EmptyText)` | Scientific Greek (`TNF-α`, `μM`, `NF-κB`), quoted NLP prompts, single repeated PPS term, short tokens (`KB`, `OF`, `WISH`) (`0` public FPs) |
| `ns-audit::refs` | Synthetic Retraction Watch CSV + Hijacked ISSN matches; `et al.` asymmetric containment; consortium & book-chapter cases; synthetic `M2` sneaked refs (sign-verified) | Reordered Crossref refs yield identical `M2` counts; `pub_date`-only citations never fire `90d` rule; HTTP 500 emits `Undecidable` | 100 valid DataCite DOIs, East Asian name swaps, `±3`-sentence critique citations, Online Methods truncation (`0` hallucination FPs) |
| `ns-audit::stat` | Brute-force forward-rounding model oracles (15 modes); small-`(n, W)` multiset enumeration vs `BRIMMEST`; `t=0.0` & non-monotone `F(d1,d2)` interior-extrema traps; Welch 10,000× counterexample; `p = 1e-300` vs `mpmath`; valid 20×20 2-dp matrix vs `PORT` SDP dual certificate; E2E `ns-ingest` → `ns-audit::stat` planted PDF/JATS fraud; synthetic SE/SD & ClusterRCT tables | `±0.49 * 10^precision_exp` perturbation NEVER fails; beyond rounding box MUST fail; table-global profile intersection catches cross-row inconsistent fraud; `N=2` `{0,1}` rounded `0.71` passes Popoviciu | SPSS `p = 0.000`, `r(N)` vs `r(N-2)`, weighted/prorated/LS-mean tables, polychoric matrices, `N=5`/`N=20` terminal digits (`0` `ExactMathImpossibility` FPs) |
| `ns-audit::prng` | Synthetic CSVs from MATLAB `0`, R `42`, NumPy `123`, Stata `123456789`, SPSS `2000000` with affine rescaling + 1–3 dp rounding (verifying SNR-adaptive recall >99%) + chained 2-col offset; `1/32767` at `d=6`; sparse `XFD1048576` & zip-bomb `.xlsx` | Affine `a*x + b` (`a > 0`) preserves exact seed recovery; `d <= 4` skips `1/32767` lattice cleanly | `10^4` random Gaussian/empirical columns at `n=12` (`0` collisions at `p_per_col < 10^-15`); routine `calcChain.xml` & `RAND()` sheets (`0` `DeterministicViolation`s) |

---

## 6. Extension Interface Contract (Deferred Slices C & D)

Slices C (Visual/Panel/Plot/Spectra/Molecular) and D (Tier-2 VLM OCR, Collection Graphs, Tier-3 Neuro-Symbolic Audit, and `bonfireofthevanities.org` Static Dossier Publisher) are **not** frozen in `v1.0`. When initiated after Slices A & B clear Gates 0 and 1, they integrate strictly through these locked boundaries:

1. **Out-of-Process ML Worker Wire Contract:** Rust spawns `ns-ml-worker` over an unnamed `socketpair(AF_UNIX, SOCK_STREAM)` (zero filesystem socket exposure) using framed binary RPC `[magic: u32, op_code: u16, flags: u16, req_id: u64, payload_len: u32, arrow_ipc_bytes]` with POSIX `memfd` shared-memory descriptors for >1 MiB rasters, credit-based backpressure, 2-strike poison-pill quarantine, and **Rust-exclusive writes** to `.nsoverlay` and `catalog.sqlite`.
2. **ML Supply-Chain & Sandbox Guardrails:** All model weights must be SHA-256-pinned `safetensors` (no `torch.load` pickle) under permissive licenses (`RT-DETR`, `DINOv2` `PQ64x8` + NVMe `fp16` re-rank, open Apache-2.0/MIT VLMs; zero `DocLayout-YOLO` AGPL, zero `TruFor` weights). Any future Tier-3 `SymPy`/`pint` verifier must parse via a non-`eval` AST grammar inside a zero-host-visibility `pivot_root`/`tmpfs` + `env_clear()` + `RLIMIT_NPROC=1` + `seccomp-bpf` sandbox; any future external CLI (`blastn`, optional operator `PLATON`) must execute via `execve` (`shell=False`) with sanitized numeric FASTA/temp filenames.
3. **Visual & Semantic FP Guardrails:** Inter-paper visual matching adopts an author-centric search unit (including middle-author co-authorships, preferring original open figure files over downsampled PDF renders and reporting figure-coverage denominators), 4-copy oriented RootSIFT indexing (`original`, `mirror`, `contrast-inverted 255-grey`, `mirror+inverted`) separated from a curve-ink plot channel (with morphological axis removal & glyph-density rejection of chemical schemes), a **16th-nearest-neighbor crowd ratio (`d < 0.7 * d_16`)** (solving 3+-paper multi-reuse failure of Lowe's 2-NN while rejecting publisher logos/CC badges), RANSAC affine + ECC + high-pass NCC ($\sigma = 2, 4\text{ px}$) against a spatially shifted null control, AND an Attribution & Benchmark Gate (`>= 3` unrelated author groups → `SharedPublicAssetOrBoilerplate`; caption/citation reuse suppression); synthetic bioimage scores remain permanently `AdvisoryReview`; Tier-2 VLM runs strictly anchor-free (blinded to retraction marks/filenames/author identity) with post-OCR prompt-injection quarantine and dual-channel numeric arbitration (`FLAG_STREAM_OCR_NUM_CONFLICT` blocks auto-accusations).
4. **Public Publishing Boundary (`bonfireofthevanities.org`):** When static dossier generation is added, all untrusted text is context-escaped (HTML entities, fenced Markdown, CSP `script-src 'none'`, control/bidi byte stripping), local paths are stripped, every dossier carries `DossierStatus` (`Active | Amended | Retracted`), and `nomad scan` findings remain directly reproducible from source bytes + pinned registry SHA-256 hashes without tautological receipt-of-receipt subcommands.
