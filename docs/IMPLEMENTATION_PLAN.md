# `nomad_science` — Hardened Implementation Plan (`v1.0` — Slices A & B)

- **Date:** `2026-12-13`
- **Status:** Phase 4 Hardened (all 26 Adversarial Plan Review findings resolved; see [`docs/PLAN_REVIEW.md`](PLAN_REVIEW.md))
- **Governing Spec:** [`docs/DESIGN_SPEC.md`](DESIGN_SPEC.md) (`v1.0`, synced with host toolchain reality)
- **Doctrine:** [`BLACKBIRD.md`](../BLACKBIRD.md) (JSMNTL: Sub-plan → Red Direct Oracle → Literature/Refimpl-Grounded Code → Green Oracle → Adversarial Code Review → Fix All Findings)

---

## 0. Empirically Verified Host Environment & Toolchain Decisions

Probed directly on `2026-12-13`:
- **Installed:** `rustc 1.99.1`, `cargo 1.99.1`, `clang`, `gcc`, `cmake`, `ninja`, `lld`, `pkg-config`, `libzstd`, `libsqlite3`, `python3 3.14.7`, `uv 0.13.4`, `/usr/bin/pdftotext`, `/usr/bin/pdfimages`, `487 GiB` free disk.
- **Absent locally:** `flatc`, `libpdfium.so`, `Rscript`, `pdflatex`/`lualatex`, MATLAB, Stata, SPSS, Julia, and base-Python `numpy`/`scipy`/`mpmath`/`matplotlib`/`seaborn`/`openpyxl` (accessible reproducibly via `uv run --with ...`).

**Concrete Architectural Choices Locked From Host Reality (Synced into `docs/DESIGN_SPEC.md`):**
1. **Pure-Rust Versioned Binary Slab (`ns-core::slab`):** Replaces `flatc` codegen with an explicit little-endian 16-byte-aligned binary format (`NSDC\x00\x01`, fixed header + aligned section directory + `bytemuck::Pod` dense arrays + UTF-8 arenas + CRC32C footer, zstd-compressed on disk).
2. **Pure-Rust PDF Interpretation via `hayro` (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`):** Uses `hayro-syntax` + `hayro-interpret` + `hayro-cmap` + `hayro-font` (verified via Pre-M0 1-day spike against `/usr/bin/pdftotext` on 10 stratified PDFs from `papers/pdfs/`) rather than hand-rolling ISO 32000-2 CMap/CID/font decoding on bare `lopdf`.
3. **Optional Dynamic PDFium Fallback (`FallbackRenderer` trait):** M1a defines the `FallbackRenderer` trait returning `FallbackUnavailable` cleanly while `libpdfium.so` is absent; the isolated Linux namespace/`seccomp-bpf` worker (`crates/ns-pdf-sandbox`, **M1d**) is deferred until Apache-2.0 `libpdfium.so` is installed on the host.
4. **Zero Unverified Proprietary Guessing (Tenet #2):**
   - `ns-audit::vector` ships golden profiles strictly for locally generated open renderers (`matplotlib`, `seaborn`, `pycairo` via `uv`); `R pdf()`, `pgfplots/TikZ`, and proprietary tools remain `UnverifiedPendingFixture` until authentic golden PDFs exist.
   - `ns-audit::prng` ships bit-exact verifiable open-source engines ONLY (Python MT19937, NumPy legacy+PCG64, R MT19937+AS241, Julia Xoshiro256++, PyTorch MT19937/Philox, glibc, msvcrt, Java, Excel VBA, MATLAB uniform `rand()`); `MATLAB randn`, `Stata mt64 rnormal`, and `SPSS RV.NORMAL` remain `UnverifiedProprietary` pending operator golden seed dumps (`SHOPPING_LIST.md` §5).

---

## 1. Signal-First Wave DAG (Live `Gate 0-Alpha` in Wave 3)

Every milestone is a single conceptual unit with disjoint file ownership (M0 pre-scaffolds `crates/ns-audit/{Cargo.toml,src/lib.rs}` and locks all shared enums/registry headers so parallel lanes never collide):

```mermaid
flowchart TB
    PRE["Pre-M0 Spike (1 day)<br/>hayro vs pdftotext on 10 stratified PDFs<br/>(verify numeric recall, ObjStm, TJ, Identity-H)"]
    M0["Wave 1 — M0: ns-core + Workspace Scaffold<br/>IDs | Pod ReportedNumber | NSDC 16B-Aligned Slab<br/>SQLite WAL Actor (+Flush) | Locked ToolProfileId & Registry Schemas<br/>clippy.toml | Pre-scaffolded ns-audit stubs"]

    subgraph W2["Wave 2 (4-Way Parallel — All Depend ONLY on M0)"]
        M1a["M1a: ns-ingest PDF Core<br/>hayro Stream/CMap/VectorOps<br/>OCR-Sandwich + PhantomLint"]
        M1c["M1c: ns-ingest Text ASTs<br/>num_tokenizer | 21-Idiom NHST<br/>ref_splitter | methods_meta | QUOTED_EXAMPLE"]
        M2a["M2a: ns-audit::text<br/>NFKD/Homoglyph + Perm Dict<br/>daachorse PPS/Leak/ICLAC + SciSlop"]
        M4a["M4a: ns-audit::stat Core<br/>ExactInt | Guards | Benchmarked Special<br/>Per-Family Non-Monotone F NHST"]
    end

    subgraph W3["Wave 3 (4-Way Parallel → First Live Forensic Signal)"]
        M1b["M1b: ns-ingest Tables & JATS<br/>XXE-Safe JATS/TEI + PDF Table Reconstructor<br/>Shared TableBinding Binder"]
        M3["M3: ns-audit::refs + nomad sync<br/>Pinned Open Feed Compilers | Temporal Retractions<br/>Opt-in DataCite Waterfall | Myers M2"]
        M4b["M4b: ns-audit::stat Granularity<br/>GRIM/GRIMMER/DEBIT/BRIMMEST + Gini<br/>Table-Global Expander | CLOSURE/SPRITE"]
        M6a["M6a: ns-cli Thin Spine + E2E Oracle<br/>sync/ingest/scan | Escaped MD/JSON<br/>--public-only | e2e_ingest_stat | dogfood_pdfs.sh"]
    end

    G0A{{"GATE 0-ALPHA<br/>Live nomad sync + scan across all 107 PDFs (102 DocIds)<br/>Fix real-world PDF/table/NHST/ref/quote bugs BEFORE Wave 4"}}

    subgraph W4["Wave 4 (3-Way Parallel — Informed by Gate 0-Alpha)"]
        M4c["M4c: ns-audit::stat Extended<br/>PORT SDP Dual (faer) | Equal/Welch ANOVA<br/>Studentized Carlisle | Terminal-Digit χ²"]
        M2b["M2b: ns-audit::vector<br/>uv matplotlib/seaborn/cairo Goldens<br/>Post-CTM B_extract | Spectra | Advisory Tamper"]
        M5["M5: ns-audit::prng<br/>Open-Verifiable Seed Bank | SNR Matcher<br/>Lattices | Streaming Sparse .xlsx"]
    end

    G0F["Wave 5 — M6b: GATE 0-FULL<br/>107-PDF Re-Scan (<120s, <2GiB RSS, <2s warm replay)<br/>3-Bucket SELF_AUDIT.md (0 ToolBugFP) + Clean CC-BY Smoke Pack<br/>+ scripts/dogfood_tabular_jats.sh (JATS + CSV/XLSX)"]

    PRE --> M0
    M0 --> M1a & M1c & M2a & M4a
    M1a --> M1b
    M1c --> M1b & M3
    M4a --> M4b
    M1b & M2a & M3 & M4b --> M6a
    M6a --> G0A
    G0A --> M4c & M2b & M5
    M4c & M2b & M5 --> G0F
```

*(Deferred until `libpdfium.so` is installed on host: **M1d** — `crates/ns-pdf-sandbox` isolated Linux namespace/`seccomp-bpf`/`libloading` fallback worker.)*

---

## 2. Concrete Milestone Execution Specs (JSMNTL)

### Pre-M0 — 1-Day `hayro` Pure-Rust PDF Extraction Spike
- **Purpose:** Empirically verify pure-Rust `hayro-syntax`/`hayro-interpret`/`hayro-cmap`/`hayro-font` extraction quality on real scholarly PDFs before locking M1a's interpreter design.
- **Oracle:** Run a minimal spike binary against 10 stratified PDFs from `papers/pdfs/` (`pdflatex`, `XeTeX`/`LuaTeX`, Word, PLOS, Nature/InDesign, BMC, IEEE, ACL) and compare extracted word + numeric-token recall against `/usr/bin/pdftotext`. Document exact findings and edge cases in `journal/0005_pre_m0_pdf_spike.md`; abort or supplement with `lopdf` if any generator shows `< 98%` numeric-token recall.

### Wave 1 — M0: Workspace Skeleton & `crates/ns-core`
- **Purpose:** Establish every shared binary layout, numeric PK, locked enum, registry schema, atomic catalog writer, and test-friendly clippy baseline so Wave 2 can fan out 4-way with zero merge conflicts.
- **Files & Ownership:**
  - Root `Cargo.toml` (4 crates: `ns-core`, `ns-ingest`, `ns-audit`, `ns-cli`, edition `2024`, MSRV `1.99`) + `clippy.toml` (`allow-unwrap-in-tests = true`, `allow-expect-in-tests = true`) + `#![forbid(unsafe_code)]` on library crates (except vetted `memmap2` wrapper in `ns-core::registry`).
  - Pre-scaffolded `crates/ns-audit/{Cargo.toml,src/lib.rs}` declaring `pub mod text; pub mod vector; pub mod refs; pub mod stat; pub mod prng; pub mod sync;` with empty stubs and full permissive dependency manifest.
  - `crates/ns-core/src/ids.rs`: `DocId(u128)`, `FindingId(u128)` (excluding `epistemic_class`), `RunId(u64)`, `WorkId(u64)`, `VenueId(u32)`, `AuthorId(u64)`, `OrgId(u32)`, `DetectorId(u16)`, locked `#[repr(u16)] enum ToolProfileId` + `stat_defaults()`, `PaletteId(u16)`, `PrngEngineId(u16)` (with `is_verified_open()`), canonical encoders (`canonical_doi_hash`, `IssnU32::parse` `'X' => 10`, `OrcidU64::parse` `'X' => 10`, `ArxivIdPacked::parse` legacy/modern).
  - `crates/ns-core/src/number.rs`: Exact 48-byte `bytemuck::Pod` `ReportedNumber` (`mantissa_lo`, `mantissa_hi`, `precision_exp: i16`, `raw_byte_start/end`, `source_channel`, disjoint `num_flags`).
  - `crates/ns-core/src/verdict.rs`: `EpistemicClass(u8)`, `VerdictKind(u8)`, `UndecidableReason(u16)` (constructor invariant: `Undecidable` ↔ non-zero reason), `FindingRecord`, `CohortSlice<'a>` (`len >= 200`).
  - `crates/ns-core/src/flags.rs`: `prov_flags: u32`, `PHANTOM_QUARANTINE_MASK = 0b0000_0010_0011_1111`, `FLAG_IN_REFERENCES`, `FLAG_QUOTED_EXAMPLE`, `FLAG_VERIFIED_DUAL_CHANNEL`, `FLAG_LOW_VISIBILITY_QUARANTINE`.
  - `crates/ns-core/src/slab.rs`: Exact `NSDC\x00\x01` 16-byte-aligned binary slab & `.nsoverlay` codec (zstd-compressed on disk, pooled 16B-aligned scratch decompression, CRC32C footer, explicit bounds checks before every `bytemuck::try_cast_slice`), storing `PageRec`, `BlockRec`, `SpanRec`, `TableRec`, `TableCellRec`, `TableBindingRec`, `ReportedNumber`, `NhstClaimRec`, `RefEntryRec`, `FigureRec`, `PdfMetaRec`, `VectorPrimitiveRec`, `MethodsMetaRec`, per-page augmented interval 2D bbox index `(y0, y1, prefix_max_y1, span_id)`, and `DocView::safe_body_spans()`.
  - `crates/ns-core/src/catalog.rs`: Single-writer SQLite WAL actor (`PRAGMA foreign_keys = ON`, `PRAGMA synchronous = FULL`, flush on `batch >= 500` OR `250 ms` idle OR `WriteMsg::Flush`, atomic `.tmp` → `fsync` → `rename`, startup `.tmp` GC, `detector_runs` ledger, concrete bounded `page_errors`, idempotent duplicate-`DocId` upserts).
  - `crates/ns-core/src/registry.rs`: Locked binary headers/record layouts + `memmap2` verifier for `retraction_index.bin`, `venue_integrity.bin`, `lexicon_automaton.bin`, `iclac_cellosaurus.bin`.
- **Red-First Oracles (`crates/ns-core/tests/oracles.rs`):** `ReportedNumber` 48B/align-8 static assert + zero-padding check; `'X'` ISSN/ORCID & legacy/modern arXiv round-trips; slab round-trip + CRC32C bit-flip rejection + `.t0`+`.t1` `safe_body_spans()` excluding `bits 0..=5`, `bit 9`, and `FLAG_IN_REFERENCES`; augmented interval 2D query vs brute-force on 1,000 multi-column + tall-label rectangles; `FindingId` invariance across `epistemic_class` mutation; concurrent duplicate-`DocId` ingest idempotency + `.tmp` GC; `CohortSlice` 199/200 boundary; `FindingRecord` verdict/reason invariant.

### Wave 2 (4-Way Parallel After M0)

#### M1a — `crates/ns-ingest` PDF Core & `PhantomLint`
- **Purpose:** Lock-free pure-Rust PDF stream/CMap/vector-op interpreter + OCR-sandwich & `PhantomLint` visibility auditor.
- **Files:** `crates/ns-ingest/src/{pdf_stream.rs,phantom_lint.rs,fallback.rs}` (`FallbackRenderer` trait returning `FallbackUnavailable`).
- **Scope:** Full CTM stack, `hayro`-backed Type0/CID/`Identity-H`/Encoding/Form-XObject/`TJ`-kerning decoding, `ToUnicode` PUA/`U+0002` audit, `PdfMetaRec` (`/Producer`, `/Creator`, `/ModDate`, XMP, `%%EOF`, `%AI9_Data`, font embedding types), `VectorPrimitiveRec` (post-CTM paths, RGB triples, `/M\d+ Do`, decimal precision samples), raw XObject BLAKE3 + pre-decode dim/pixel caps, cumulative `/FlateDecode` `512 MiB` bomb cap & `65,535` char/page cap, OCR-sandwich `Tr == 3` suppression, `/BM`/`/SMask`/`/Separation /None`/`/OC /OFF` & `FLAG_LOW_VISIBILITY_QUARANTINE`, localized born-digital `CMAP_DIGIT_TAMPER_ANOMALY`.
- **Red-First Oracles:** Synthetic PDFs exercising `/ObjStm`+`/XRef`, `TJ` intra-number kerning splits, `Identity-H` `beginbfrange`, nested `Form XObject` (`Do`), all `PhantomLint` hiding vectors, OCR-sandwich `Tr == 3` (`0` hidden-text FPs), broken `ToUnicode` (`U+0002`/PUA), `/FlateDecode` bomb & 70k-char DoS, 90°/180°/270° rotation invariance, PLUS **Tier-6 Model Oracle against `/usr/bin/pdftotext`** on 10 stratified PDFs from `papers/pdfs/` asserting `>= 98%` numeric-token recall.

#### M1c — `crates/ns-ingest` Pure Text & Span AST Extractors
- **Purpose:** Deterministic `ReportedNumber` tokenization, 21-idiom NHST AST, closed-span bibliography `RefEntry` splitting, Methods metadata, and principled `FLAG_QUOTED_EXAMPLE` tagging (zero PDF coupling!).
- **Files:** `crates/ns-ingest/src/{num_tokenizer.rs,nhst_ast.rs,ref_splitter.rs,methods_meta.rs,quoted_spans.rs}`.
- **Scope:** Exact `ReportedNumber` tokenizer (`precision_exp: i16`, signs/dashes, trailing zeros, scientific notation, overflow flag); recursive-descent 21-idiom Böschen (2024) NHST parser (incl. multi-line wrapped spans + local one-tail/multiplicity/Spearman flags); closed-span `[ref_start, ref_end)` terminating at `Appendix`/`Extended Data`/`Supplementary` (`>= 3` citation entries); `RefEntry` parser; Methods software/`ClusterRCT`/`HasSupplementaryFiles`/`NonLatticeEstimator` extractor; structural `FLAG_QUOTED_EXAMPLE` tagger (balanced quotes, block quotes, example-table headers).
- **Red-First Oracles:** Tokenizer edge cases (`-1.40`, `1.2e3`, `0.000`, `1e50000`); all 21 Böschen idioms + multi-line wrap + non-NHST negative controls (`x(2) = 5`); trailing-Appendix closed-span test; Methods cues; balanced-quote & example-table `FLAG_QUOTED_EXAMPLE` tests.

#### M2a — `crates/ns-audit::text`
- **Purpose:** High-precision lexical forensics (`daachorse` PPS/LLM/ICLAC, interior-word homoglyphs, SciSlop) consuming `DocView` only.
- **Files:** `crates/ns-audit/src/text/{mod.rs,normalize.rs,homoglyph.rs,lexicon.rs,scislop.rs}` + bundled permissive ~40k English wordlist (compiled into `lexicon_automaton.bin`, tiny embedded test dict).
- **Refimpl Study:** `quarantine/torturedcheck/src/torturedPhrasesDetection.ts` (study only — AGPL!).
- **Red-First Oracles:** ~100 adversarial fixtures (compound boundaries, `ﬁ` ligatures, `\u00AD`, bidi, interior Cyrillic homoglyphs ×3, 98-term whitelist, `unique_phrase_count >= 3`, multi-token LLM leaks vs `FLAG_QUOTED_EXAMPLE` & NLP papers, HeLa cell lines vs `KB`/`OF`/`WISH`, `word_count == 0` → `Undecidable(EmptyText)`, scientific Greek `TNF-α`/`μM`/`NF-κB`/`Aβ42` → `0` FPs, `DocView::safe_body_spans()` quarantining hidden prompts and JATS `<sub-article>`/`<response>`).

#### M4a — `crates/ns-audit::stat` Core (`ExactInt`, Guards, Special Functions & NHST)
- **Purpose:** Mathematically bulletproof exact integer arithmetic, Tier-0/Skepthical/Popoviciu guards, `p = 1e-300` special functions, and exact per-family NHST (including non-monotone `F(d1, d2)`).
- **Files:** `crates/ns-audit/src/stat/{exact_int.rs,guards.rs,special.rs,nhst.rs}` + `scripts/gen_stat_goldens.py` (`uv run --with mpmath`, emitting checked-in `crates/ns-audit/tests/fixtures/special_mpmath.tsv`).
- **Scope:** Auto-promoting `ExactInt { I128 | Big }`; Tier-0 range, pairwise interval quantiles, exact even/odd Popoviciu SD ceiling, 11 `Skepthical` half-ULP predicates, SE/SD pre-screen, SPSS `p = 0.000` interval `[0, 0.5*10^prec]`; benchmark permissive crates (`spec_math`/`statrs`/`puruspe`/`libm`) against 500-point `mpmath` 100-digit table and wrap narrow log-space tail continuations only where needed; exact per-family NHST (`Z`, `t`/`r` with `RNVsDfAmbiguity` & Spearman gate, `chi2`/`Q`, non-monotone `F(d1, d2)` 4 corners + 4 1D-Brent edges + bounded 2D search) + local multiplicity/one-tail gates.
- **Red-First Oracles:** 500-point `mpmath` table (`< 1e-12` rel-err down to `1e-300`); Judge 2 traps (`t(5)=2.57` Welch, `F(1.3, 9.95)=1.995` interior `d1` max, `F(10, d2)=0.70` interior `d2` min, `N=2` `{0,1}` `SD=0.71`, SPSS `p=0.000`, `r(20)=0.44, p=.052` → `RNVsDfAmbiguity`, multi-line NHST, local Bonferroni/Holm/FDR suppression).

### Wave 3 (4-Way Parallel → First Live Forensic Signal!)

#### M1b — `crates/ns-ingest` JATS/TEI & Deterministic PDF Table Binder
- **Purpose:** Supply real structured `TableBinding` rows from both JATS XML and PDFs into `ns-audit::stat`.
- **Files:** `crates/ns-ingest/src/{jats.rs,table_binder.rs}`.
- **Scope:** XXE-proof streaming `quick-xml` JATS/TEI (`<table-wrap>`, `<sub>`/`<sup>`, `<ref-list>`, `<sub-article>` isolation, dense 2D `colspan`/`rowspan` grid expansion); deterministic PDF ruling-line + aligned whitespace column table reconstructor; shared header/cell binder (`M ± SD`, `M (SD)`, `n (%)`, `p = ...`, binding $N$ from the most specific header row, excluding SD/$z$-score/regression-$\beta$/change-$\Delta$ columns from bounded-integer mean slots, caption/footnote attachment, `binding_conf_q16`, `FLAG_LOW_SLOT_CONFIDENCE`).
- **Red-First Oracles:** XXE entity-bomb rejection + lossless JATS `<table-wrap>` preservation (including merged `colspan`/`rowspan` expansion & most-specific header $N$); synthetic multi-column PDF tables with `Mean ± SD`, `Mean (SD)`, `n (%)`, superscript-glued means (`12.34^1`), SD/$z$/$\beta$/$\Delta$ negative controls, and `"Data are mean (SE)"` footnotes asserting exact `TableBinding` rows.

#### M3 — `crates/ns-audit::refs` & `nomad sync`
- **Purpose:** Pinned open-license registry compilers + sound offline temporal retractions/hijacked venues + opt-in DataCite phantom-ref & Myers `M2` sneaked-ref verifier.
- **Files:** `crates/ns-audit/src/{sync.rs,refs/{mod.rs,online.rs,sneaked.rs}}`.
- **Pinned Open Feeds (`sync.rs`):** Crossref Retraction Watch GitLab CSV (`gitlab.com/crossref/retraction-watch-data`), Abalkina/RW Hijacked Journal Checker CSV, PPS CC-BY-4.0 tortured-phrases dataset (`7,942+` pairs), ICLAC/Cellosaurus TSV; `--registry-dir` flag; fail-fast or explicit `Undecidable(MissingRegistry)` on missing binaries (zero silent skip!).
- **Red-First Oracles:** Real-world Retraction Watch CSV quirks (quoted commas, CRLF, missing DOIs, partial dates, `> 0.5%` reject abort); temporal sweep `[T-30d, T+120d, T+800d]` proving `pub_date`-only never fires at 90d; local `TcpListener` mock HTTP waterfall verifying 100 valid DataCite DOIs (`0%` FP), `et al.` 3-of-12 containment, `ATLAS Collaboration`, book chapters, East Asian swaps, HTTP 500 → `Undecidable`, and planted compound/hijack refs; sign-verified normalized `text_buf` Myers `M2` with `(author, year, page)` anchors and `OnlineMethodsTruncated` suppression.

#### M4b — `crates/ns-audit::stat` Granularity, Table-Global Expander & `CLOSURE`/`SPRITE`
- **Purpose:** Exact `GRIM`/`GRIMMER`/`DEBIT`/`BRIM`/`BRIMMER`/`BRIMMEST` + Gini $\alpha$-floor + table-global `SoftwareAwareToleranceExpander` + budgeted `CLOSURE`/`SPRITE`.
- **Files:** `crates/ns-audit/src/stat/{granularity.rs,expander.rs}`.
- **Refimpl Study:** `quarantine/scrutiny`, `quarantine/strait` (`certify-analytic.R`, `sd_bounds.R`), `quarantine/unsum`, `quarantine/rsprite2`, `quarantine/figure-screen` (`sem_check.py`, `METHODS.md` §8 empirical GRIM/NHST traps).
- **Red-First Oracles:** 15-mode forward-rounding model oracles; exhaustive small-`(n, W)` multiset oracle vs `BRIMMEST` (incl. `1–7, N=25, M=4.00, SD=2.94` phantom); SE-mode `i128` overflow auto-promotion to `BigInt`; `n < 5`, `NonLatticeEstimator`, Prism variance-$F$/pathway-$z$/post-hoc NHST context guards, & `MissingGranularity` abstention; exact monotone SEM `CR`/`AVE` interval check; table-global expander catching mixed Row-1-NumPy / Row-2-SPSS as `CrossRowSoftwareInconsistency` vs uniform `ddof=0` as `SilentDefaultBug`.

#### M6a — `crates/ns-cli` Thin Spine & E2E Ingest-to-Stat Oracle
- **Purpose:** Wire `nomad sync`, `nomad ingest`, `nomad scan` (PDF + JATS + `.csv`/`.tsv`/`.xlsx` + `--supplement-of`, `--registry-dir`, `--format md|json`, `--public-only`, `--allow-network`), strict output escaping, per-detector telemetry matrix, and mandatory E2E integration oracle.
- **Files:** `crates/ns-cli/src/{main.rs,format.rs}`, `crates/ns-audit/tests/e2e_ingest_stat.rs`, `scripts/dogfood_pdfs.sh`.
- **Red-First Oracles:** Hostile XSS/Markdown/triple-backtick/OSC-8 ANSI/bidi-override escaping; `--public-only` epistemic filter; local `TcpListener` + `NOMAD_API_BASE_URL` trap proving `0` connections without `--allow-network`; full `e2e_ingest_stat.rs` (PDF + JATS → `.t0.nsdoc` → `ns-audit::stat` across planted NHST/GRIM/GRIMMER/Popoviciu/cross-row-ddof fraud and weighted/SPSS-`0.000`/CMap-corrupt controls).

### >>> `GATE 0-ALPHA` — First Real Forensic Signal on All 107 PDFs (102 Unique DocIds) <<<
Run `nomad sync` + `bash scripts/dogfood_pdfs.sh papers/pdfs context/dogfood_alpha` immediately after Wave 3. Inspect per-detector telemetry (`docs_scanned`, `tables_bound`, `nhst_checked`, `undecidable_counts`, `findings_by_class`) and fix every real-world PDF CMap, table-binding, NHST, reference-splitting, and `FLAG_QUOTED_EXAMPLE` bug BEFORE Wave 4 begins.

### Wave 4 (3-Way Parallel — Informed by `Gate 0-Alpha`)

#### M4c — `crates/ns-audit::stat` Extended (`PORT`, Interval ANOVA/Welch, Studentized Carlisle)
- **Files:** `crates/ns-audit/src/stat/{matrix_anova.rs,carlisle.rs}`.
- **Red-First Oracles:** Valid 20×20 rank-2 2-dp matrix (`λ_min = -0.020174`) passes `PORT` while tampered 3×3 block emits independently verified `faer` SDP dual certificate $Y \succeq 0$; polychoric/split-triangle suppression; Welch `s2: 0.50 -> 10.50` 10,000× counterexample; equal-variance overlap-band `SSB_max`; ClusterRCT suppression & deterministic BLAKE3-seeded Studentized weighted-$F$ Carlisle; `N=5`/`N=20` terminal-digit gating.

#### M2b — `crates/ns-audit::vector`
- **Files:** `crates/ns-audit/src/vector/` + `scripts/gen_vector_goldens.py` (`uv run --with matplotlib,seaborn,pycairo`).
- **Scope:** Verified open-renderer golden profiles (`matplotlib`, `seaborn` + `saturation=0.75`, `pycairo`; `R pdf()` & `pgfplots` marked `UnverifiedPendingFixture` until real golden fixtures exist), post-CTM `B_extract` & `/M\d+ Do`, conservative `AdvisoryReview` tamper heuristics, lossless 1D-spectrum Bezier check (CV/hysteresis & fitted-overlay exclusions).
- **Red-First Oracles:** Authentic `uv`-generated golden plots (with metadata-stripped & `cm`-scaled metamorphic tests), same-series bimodal marker injection, non-text interior occlusion vs white legend box (`0` FP on legend), CV hysteresis loop (`0` FP), Illustrator-re-saved negative control (`0` public-eligible flags).

#### M5 — `crates/ns-audit::prng`
- **Files:** `crates/ns-audit/src/prng/{engines.rs,matcher.rs,xlsx.rs}` + `scripts/gen_prng_goldens.py` (`uv run --with numpy,openpyxl`).
- **Scope:** Bit-exact open-source verifiable engines only (`UnverifiedProprietary` markers for MATLAB `randn` / Stata `rnormal` / SPSS `RV.NORMAL`), Lehmer-code (`K = 7`, tie-swap enumerated) ordinal-pattern bucket index accelerating our SNR-adaptive `r_min(ρ) = 1 - 1.5/(2ρ²)` SIMD matcher (`a > 0`, `n >= 12`, `>= 60` info bits, non-monotone filter, `p_per_col < 10^-15`, chained multi-column offsets), precision-gated `1/32767` (`d >= 6`) & `1/2^24` (`d >= 9`) lattices, hardened streaming sparse `.xlsx` scanner (`BTreeMap`, DTD-rejected `quick-xml`, strict ZIP/XML caps, all `AdvisoryReview`).
- **Red-First Oracles:** Bit-exact golden stream checks (`uv` Python/NumPy + open R/Julia/glibc/msvcrt/Java/MATLAB-uniform vectors); rounded `d=1, σ=1.0` & `d=2, σ=0.1` affine + chained 2-col recovery (`> 99%` recall); `10^4` random Gaussian columns at `n=12` (`0` collisions); sorted-column rejection; `d=4` `1/32767` skip; authentic `openpyxl` sparse `XFD1048576`, zip-bomb, `calcChain.xml`, and `RAND()` `.xlsx` fixtures (`0` `DeterministicViolation`s).

### Wave 5 — M6b: `GATE 0-FULL` Meta-Audit, Tabular/JATS Dogfood & Readiness
1. Execute full `scripts/dogfood_pdfs.sh papers/pdfs context/dogfood_full` across all **107 PDF files (102 unique DocIds)**:
   - **Operational SLOs:** cold sweep `< 120s` wall-clock, `< 2 GiB` peak RSS, `0` panics / `SQLITE_BUSY`, warm replay `< 2s` with bit-identical `FindingId`s.
   - **3-Bucket Adjudication (`papers/SELF_AUDIT.md`):** classify 100% of `EpistemicClass 0–3` findings into `GenuineDefect`, `PedagogicalQuotedExample`, or `ToolBugFP`; fix every `ToolBugFP` with a permanent regression test until **`ToolBugFP == 0`**.
2. Run a clean **non-metascience CC-BY PDF smoke pack** (10–20 ordinary PMC/arXiv papers) to confirm `0` FPs outside fraud-quoting literature.
3. Run **`scripts/dogfood_tabular_jats.sh`** over open-license PMC JATS XML articles + messy real/synthetic `.csv`/`.xlsx` spreadsheets so `ns-ingest::jats` and `ns-audit::prng` are live-verified alongside PDFs.

---

## 3. JSMNTL Hygiene Gate (Enforced on Every Milestone)

1. Red-first direct Tier 4–7 oracles observed failing before implementation and green after (`BLACKBIRD.md` Achtung #5).
2. `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` exit `0`.
3. Independent adversarial code-review subagent inspects every milestone diff for string PKs, JSON internals, panics on untrusted input, unchecked integer overflow, license purity, and FP regressions; all valid findings fixed and logged in `journal/NNNN_<slug>.md`.
4. `git status` verified clean (zero PDFs, zero `quarantine/`, zero `context/`, zero private-corpus references).
