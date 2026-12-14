# Journal 0006 — Wave 2 Complete, Adversarial Hardening & Handmer ScienceAudit Integration

- **Date:** `2026-12-13`
- **Phase:** Phase 5 (JSMNTL Implementation — Wave 2 Complete)
- **Milestones Completed:** `M1a` (`ns-ingest` PDF Core & `PhantomLint`), `M1c` (`ns-ingest` Pure Text & Span AST Extractors), `M2a` (`ns-audit::text`), `M4a` (`ns-audit::stat` Core)

---

## 1. Wave 2 Execution & Verification

All four disjoint Wave 2 lanes executed under strict red-first JSMNTL discipline and passed full workspace verification:

- **Total passing tests:** **82 / 82** (`7` `ns-core` + `12` `M1a` + `17` `M1c` + `30` `M2a` + `16` `M4a`).
- **Clippy gate:** `cargo clippy --workspace --all-targets -- -D warnings` exited `0` with zero warnings across all 4 crates (`unsafe_code = "forbid"` outside the single audited `memmap2` wrapper in `ns-core::registry`, zero `.unwrap()`/`.expect()`/`panic!()` in non-test library code).
- **M1a (`crates/ns-ingest/src/{pdf_stream.rs,phantom_lint.rs,fallback.rs}`):**
  - Pure-Rust `hayro-syntax 0.10` + `hayro-interpret 0.10` two-layer extractor emitting aligned `NSDC\x00\x01` `BaseSlab`s with dual raw/normalized text streams, post-CTM `VectorPrimitiveRec`s, `PdfMetaRec`, OCR-sandwich `Tr == 3` suppression (`0` FPs), `PhantomLint` visibility quarantine, localized `CMAP_DIGIT_TAMPER_ANOMALY`, and `FallbackRenderer` returning `FallbackUnavailable`.
  - Tier-6 model oracle against `/usr/bin/pdftotext` on 10 stratified real methodology PDFs (192 pages, 12,260 reference tokens): **99.18%** aggregate numeric-token recall (`12,160 / 12,260`) and **100.00%** digit recall across all 10 PDFs.
  - Caught and fixed a real-world `/CIDSystemInfo << ... >>` `ToUnicode` CMap infinite-loop bug on first run against real PDFs.
- **M1c (`crates/ns-ingest/src/{num_tokenizer.rs,nhst_ast.rs,ref_splitter.rs,methods_meta.rs,quoted_spans.rs}`):**
  - Exact `ReportedNumber` tokenizer (`precision_exp: i16`, signs/dashes, scientific notation, `NUM_FLAG_PRECISION_OVERFLOW`), 21-idiom Böschen (2024) recursive-descent NHST parser with local context modifiers, closed-span `[ref_start, ref_end)` bibliography splitter excluding post-reference `Appendix`/`Extended Data`/`Supplementary`, Methods metadata extractor, and structural `FLAG_QUOTED_EXAMPLE` tagger.
- **M2a (`crates/ns-audit/src/text/{mod.rs,normalize.rs,homoglyph.rs,lexicon.rs,scislop.rs,wordlist.rs}`):**
  - NFKD + UTS #39 skeleton normalizer with exact `orig_offset_map`, interior-word homoglyph auditor (strict scientific Greek `TNF-α`/`μM`/`NF-κB`/`Aβ42` `0`-FP exclusion & CMap-faulty page suppression), unified `daachorse` PPS/LLM-leak/context-gated-ICLAC scanner over block-joined paragraphs with single-pass normalization, and deterministic `AdvisoryReview` SciSlop metrics.
- **M4a (`crates/ns-audit/src/stat/{mod.rs,exact_int.rs,guards.rs,special.rs,nhst.rs}` + `scripts/gen_stat_goldens.py`):**
  - Checked-in 500-point 100-digit `mpmath` golden table (`crates/ns-audit/tests/fixtures/special_mpmath.tsv`) down to `p = 1e-300`.
  - Benchmarked `spec_math`/`statrs`/`libm` vs `mpmath`: `statrs` `1 - cdf` failed 282/500, `statrs::sf` failed 143/500, `spec_math` failed 18/500. Implemented log-space DiDonato-Morris contracted beta CF + Stirling/Legendre gamma CF + Hill (1970) & Temme (1979) huge-`df` asymptotics achieving **`< 2.36e-13` max relative error** across all 500 points (`< 7.5e-15` max `log_p` error).
  - Auto-promoting `ExactInt { I128 | Big }` with 8 rounding modes (`Floor`/`Ceiling` + 6 symmetric/truncation modes) & binary64 jitter; Tier-0 range, pairwise quantile, even/odd Popoviciu + Bhatia-Davis, all 11 `Skepthical` half-ULP predicates, SE/SD pre-screen, SPSS `p = 0.000` interval; exact per-family NHST including non-monotone `F(d1, d2)` 4-corner + 4-edge Brent + 2D search.

---

## 2. Independent Adversarial Code Review & Remediation

Two independent hostile review subagents audited all Wave 2 crates (`ns-ingest` and `ns-audit`), surfacing critical cross-lane, security, mathematical, and license-hygiene defects — **all fixed with permanent regression oracles before commit**:

1. **Cross-Crate Schema Alignment (`ns-core/src/{flags.rs,ids.rs}`):** Promoted canonical `NhstStatKind`, `ABSENT_NUM_ID`, `NHST_CTX_*` (eliminating bit-4 collision between `N_INSTEAD_OF_DF` and `ALPHA_01`), `PAGE_FLAG_*` (fixing dead `PAGE_FLAG_CMAP_ANOMALY` suppression in `homoglyph.rs`), `BLOCK_KIND_*`, and `hash_author_surname` (`blake3` low-64 LE, fixing `xxh3` vs `blake3` mismatch between `ref_splitter` and `scislop`) into `ns-core`. Added live end-to-end cross-crate `ns_ingest::nhst_ast -> evaluate_nhst_claim_rec` oracle covering all test families.
2. **AGPLv3 Cleanroom Scrub (`crates/ns-audit/src/text/lexicon.rs`):** Reviewer B caught a 98/98 whitelist copy from AGPLv3 `quarantine/torturedcheck`. Deleted it completely and replaced it with a 20-term independently authored technical baseline plus operator/registry-supplied `extra_whitelist` storage; scrubbed all ported comments and test fixtures.
3. **PDF Bomb & Visibility Hardening (`crates/ns-ingest/src/{pdf_stream.rs,phantom_lint.rs}`):** Added ordered multi-filter chain rejection (`[/FlateDecode /FlateDecode]`, `[/ASCII85Decode /FlateDecode]`, `/LZWDecode`, `/RunLengthDecode`), hardened 16 KiB backward pre-scan, checked all stream categories (`/Metadata`, Form XObjects, `/SMask`, `/FontFile*`, `/Pattern`, `/CharProcs`, `/Annots`), capped Form XObject DAG invocations (`4,096/page`), ops (`500,000/page`), CMap entries (`65,536`), and `q`-stack depth (`256`). Quarantined glyphless `/ActualText` smuggling, added 1D x-interval union coverage for multi-cell dark table headers (`0` FP) & split-rect Z-occlusion, and removed `Paint::Pattern` black hardcoding.
4. **Statistical & Lexical Soundness Fixes:** Fixed positive-exponent `ExactDecimalInterval::from_reported` (`1.2e3` -> `[1150, 1250]`), `special.rs` huge-`df`/`inf`/`NaN` asymptotics + `nhst.rs` finiteness guards, `stat.comparator` inequality handling, `Comparator::Ns` `DecisionError` classification, stable `NhstClaim` & doc-level PPS `FindingId`s, `daachorse` `MatchKind::Standard` validation on untrusted payloads, block-level paragraph joining + single-pass normalization, LLM sentence-boundary guard, ICLAC Unicode hyphens & ALL-CAPS suppression, lab-`"mice"` & `"in RNA-seq"` negative controls, quote-leakage guards (`‘90s`, `2"`, `> 0.05`), and linear `ref_splitter` / `10<sup>` scans.

---

## 3. Casey Handmer ScienceAudit & `figure-screen` Ingestion

Ingested `CHandmer/figure-screen` (`53147c665afa`, MIT) into `quarantine/figure-screen` (entry #40 in `QUARANTINE.md` and `scripts/restore_quarantine.sh`; all 40 trees verified bit-exact), documented key techniques in [`papers/frumentarii/07_handmer_scienceaudit.md`](../papers/frumentarii/07_handmer_scienceaudit.md), implemented the empirical Prism variance-$F$ / IPA pathway-$z$ / post-hoc pairwise NHST context guards directly in Wave 2 (`M1c`/`M4a`), and synced merged-cell GRIM, exact monotone SEM `CR`/`AVE`, Lehmer-code `K=7` PRNG indexing, and Slice C 4-copy contrast-inverted RootSIFT + 16-NN crowd ratio into `docs/DESIGN_SPEC.md` and `docs/IMPLEMENTATION_PLAN.md`.

---

## Next Action

Commit & push Wave 2, then pre-scaffold and dispatch **Wave 3** (`M1b` JATS & Table Binder, `M3` Refs & `nomad sync`, `M4b` Granularity/Expander/CLOSURE/SPRITE, `M6a` CLI Spine & E2E Oracle) leading directly into **`GATE 0-ALPHA`** across all 107 methodology PDFs.
