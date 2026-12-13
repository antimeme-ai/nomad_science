# Journal 0005 — Pre-M0 `hayro` PDF Spike & Wave 1 (`M0`: `ns-core`) Complete

- **Date:** 2026-12-13
- **Actor:** Coordinator (Neon) + Pre-M0 Spike Subagent + M0 Adversarial Code Reviewer
- **Trigger:** Operator go-ahead (`"send it"`) entering Phase 5 (JSMNTL) execution of `docs/IMPLEMENTATION_PLAN.md`.

## Concrete Actions

1. **Pre-M0 Pure-Rust PDF Spike (`hayro-interpret 0.10` + `hayro-syntax 0.10` vs `/usr/bin/pdftotext`):**
   - Audited all 58 transitive crates via `cargo metadata`: **100% permissive** (`MIT`, `Apache-2.0`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0`; zero GPL/LGPL/AGPL/MPL).
   - Benchmarked across 10 stratified PDFs from `papers/pdfs/` (192 pages spanning pikepdf/arXiv, pdfTeX, InDesign/iText, Nature, Skia/Google Docs, xdvipdfmx 61pp, Arbortext/Distiller 9, XPP, Word 365, macOS Quartz): **`520.4 ms` total (`2.71 ms/page`) vs `2,021.6 ms` for `pdftotext` — 3.88× faster**, with **99.982%** glyph Unicode mapping (`527,758 / 527,853`) and **higher true numeric accuracy than `pdftotext` on 6 of 10 PDFs** (clean rotated axis labels, un-fused footnote superscripts, preserved hyphenated number ranges).
   - Identified exact 3 `hayro-interpret 0.10` gaps and verified clean companion `hayro-syntax` workarounds for `M1a`: Type1 font `/BaseFont` names via `/Font` dicts, `/OFF` OCG hidden layers when `has_optional_content_groups()` is true, and `FillStroke` double-emission dedup + exact `Tr` tracking.
2. **Wave 1 (`M0`: Workspace Scaffold & `crates/ns-core` — Full JSMNTL Cycle):**
   - Created 4-crate Rust 2024 workspace (`ns-core`, `ns-ingest`, `ns-audit`, `ns-cli`), root `clippy.toml` (`allow-unwrap-in-tests = true`), `#![forbid(unsafe_code)]` workspace default (`deny` on `ns-core` solely for the single audited `memmap2` call), and pre-scaffolded `crates/ns-audit` module stubs so Wave 2–4 parallel lanes never collide on `Cargo.toml` or `lib.rs`.
   - Wrote red-first Tier 4–7 direct oracles (`crates/ns-core/tests/oracles.rs`), observed 6/7 behavioral oracles fail red on stubs, implemented all 7 modules (`ids`, `number`, `flags`, `verdict`, `slab`, `catalog`, `registry`), and turned all tests green.
   - Dispatched independent M0 Adversarial Code Reviewer, which surfaced **21 concrete findings** (2 Critical, 10 High, 7 Medium, 2 Low). Fixed all 21 findings immediately:
     - Enforced hard `256 MiB` bounded zstd decompression (`Read::take`), Castagnoli `crc32c`, `Align16` + compile-time little-endian guard, dense `span_id`/`page_idx` & finite/sorted interval validation, `DocView::try_new` cross-doc/tier check, and duplicate-section rejection.
     - Latched sticky background SQLite batch errors (preventing silent drop on `flush()`), moved slab rename into the single writer actor, added exclusive `catalog.lock` before `.tmp` sweep, declared `FOREIGN KEY` constraints, triggered periodic WAL checkpoints on batch flushes, replaced `.ok()` with `.optional()?`, and added full read/write catalog APIs (`is_ingested`, `read_slab_bytes`, `record_detector_run`, `is_detector_current`, `query_findings`, `query_page_errors`, `record_registry_version`, `get_registry_version`).
     - Hardened `canonical_doi_hash` (case-insensitive chained prefixes, balanced SICI parens, strict registrant validation), `ArxivIdPacked::parse` (legacy `math.GT/0309136` checked before `.`, reject `+` and `v0`), strict `IssnU32`/`OrcidU64` hyphen positions, distinct-`DocId` enforcement in `CohortSlice::try_new`, `FindingRecord::validate()` + `is_public_eligible()`, and combined header+payload BLAKE3 + `payload_as<T>()` in `MappedRegistry`.
   - Verified `cargo test -p ns-core` (7/7 expanded oracles including 258 MiB zstd bomb, `0.48s`) and `cargo clippy -p ns-core --all-targets -- -D warnings` (0 warnings).

## Next

Commit and push M0, then dispatch **Wave 2 (4-way parallel JSMNTL lanes)**:
- **`M1a` (`crates/ns-ingest` PDF Core & `PhantomLint`):** `hayro-interpret` + `hayro-syntax` two-layer extractor, OCR-sandwich `Tr == 3` suppression, `PdfMetaRec`, `VectorPrimitiveRec`, Tier-6 `pdftotext` model oracle.
- **`M1c` (`crates/ns-ingest` Pure Text ASTs):** `num_tokenizer`, 21-idiom `nhst_ast`, closed-span `ref_splitter`, `methods_meta`, structural `FLAG_QUOTED_EXAMPLE` tagger.
- **`M2a` (`crates/ns-audit::text`):** NFKD + UTS #39 interior-word homoglyph audit, bundled permissive wordlist, `daachorse` PPS/LLM/ICLAC, deterministic SciSlop.
- **`M4a` (`crates/ns-audit::stat` Core):** `ExactInt`, guards (Popoviciu/Skepthical/SPSS `0.000`), `uv`-`mpmath`-benchmarked direct upper-tail special functions (`1e-300`), exact per-family non-monotone `F(d1, d2)` NHST.
