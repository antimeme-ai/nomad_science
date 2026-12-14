# Journal 0007 — Wave 3 Complete, Adversarial Hardening & Live `Gate 0-Alpha`

- **Date:** `2026-12-13`
- **Phase:** Phase 5 (JSMNTL Implementation — Wave 3 + `Gate 0-Alpha` Complete)
- **Milestones Completed:** `M1b` (`ns-ingest` JATS/TEI & Deterministic PDF Table Binder), `M3` (`ns-audit::refs` & `nomad sync`), `M4b` (`ns-audit::stat` Granularity/Expander/CLOSURE/SPRITE/SEM), `M6a` (`ns-cli` Thin Spine, E2E Oracle & `scripts/dogfood_pdfs.sh`)

---

## 1. Wave 3 Delivery & Cross-Crate Hardening

- **Workspace Verification:** **129 / 129** tests green (`7` `ns-core`, `12` `M1a`, `16` `M1b`, `17` `M1c`, `30` `M2a`, `7` `M3`, `16` `M4a`, `15` `M4b`, `4` `e2e_ingest_stat`, `5` `m6a_cli_oracles`) with **0** warnings under `cargo clippy --workspace --all-targets -- -D warnings`.
- **Canonical Table Schema Alignment (`ns-core::flags`):** Promoted `CELL_ROLE_*`, `DISP_KIND_*`, `GRANULARITY_*`, `EST_FLAG_*`, `CONF_Q16_*`, `ABSENT_BLOCK_ID`, and `ABSENT_SCALE_BOUND` into `ns-core::flags` to prevent cross-crate drift between `M1b` (`table_binder.rs`) and `M4b` (`granularity.rs`/`expander.rs`).
- **Independent Wave 3A Adversarial Review:** Audited `M1b`, `M3`, and `M4b`, surfacing 4 P0s (`>256`-column table OOB panic, multi-byte UTF-8 slicing panics in `refs`, `check_brim` missing interior Structure-S knots, and continuous clinical demographic/calendar-year/Likert caption bleed), 10 P1s (JATS `rowspan`/`colspan` occupancy DoS, unbudgeted `BRIMMEST` recursion, `items_averaged == 0` abstention, `EST_FLAG_* -> ESTIMATOR_*` bit translation, clean Python `pandas`/`SciPy` `ddof=1` support, Retraction Watch `Reinstatement` deduplication precedence, `"Smith et al."` sentence splitting + `[1-3]` critique suppression, captive-portal JSON parse & `title == None` handling, `"Abbreviations: ... SE"` header override, `NUM_FLAG_IS_PERCENT` dispersion scaling), and 15 P2/P3 items — **all fixed with permanent regression oracles**.

---

## 2. Live `nomad sync` & `Gate 0-Alpha` Findings (107 Methodology PDFs / 2,285 Pages)

### Live 4-Feed Open Registry Sync (`nomad sync --allow-network`)
All 4 pinned public open-license feeds downloaded and compiled live into checksummed zero-copy `NSRG\x00\x01` binaries in `~3.4s`:
- `retraction_index.bin`: **66,282** records (`74,601` rows, `1` malformed = `0.0013%`)
- `venue_integrity.bin`: **1,573** entries (`486` hijacked journals, `0` malformed)
- `lexicon_automaton.bin`: **7,931** PPS CC-BY-4.0 patterns (`7,942` source rows, `0` malformed)
- `iclac_cellosaurus.bin`: **862** Cellosaurus CC-BY-4.0 misidentified cell lines (`0` malformed)

### Live `Gate 0-Alpha` Dogfood Run (`scripts/dogfood_pdfs.sh`)
- **Scale & Speed:** `106` scanned PDFs (`102` unique `DocId`s), **2,285 pages**, **2,609 bound tables**, **792 NHST checks**, **3,806 references** in **34.2s cold** (`14.9 ms/page`, `3.5×` faster than `120s` SLO), **0 crashes**, and **5,587 bit-identical `FindingId`s** on warm replay.
- **Zero False Positives** across homoglyphs, PPS tortured phrases, hidden prompt injections, retractions, hijacked venues, and GRIM/GRIMMER/BRIMMEST across all 106 scanned PDFs.
- **Real Dogfood Catch:** Identified **7 genuine undisclosed one-tailed Welch `t`-tests** in `04_skarlinski2024_paperqa2_contracrow.pdf` (every reported $p$-value equals half of two-tailed, with zero mentions of `one-tailed`, `one-sided`, or `t-test` anywhere in the paper).
- **Real-World `ToolBugFP`s & Limits Caught & Fixed Immediately Before Wave 4:**
  1. **UTF-8 `U+2009` thin-space panic** in `refs/mod.rs::is_non_terminating_period` (`p + 1` -> `p + c.len_utf8()`).
  2. **Image XObject Flate pixel inflation** tripped the 512 MiB non-image decompression bomb budget on one figure-heavy PDF (`536,870,949 > 536,870,912` B) even though image pixels are never inflated; skipped `/Subtype /Image` streams from non-image decompression budget while retaining `MAX_IMAGE_DIM`/`MAX_IMAGE_PIXELS` caps.
  3. **Dense vector scatter plots** tripped `MAX_FORM_INVOCATIONS_PER_PAGE = 4_096` / `MAX_SYNTAX_OPS_PER_PAGE = 500_000` on 2 pages; separated `MAX_FORM_INVOCATIONS_PER_PAGE = 32_768` & `MAX_SYNTAX_OPS_PER_PAGE = 2_000_000` from `MAX_NESTED_FORM_INVOCATIONS_PER_PAGE = 4_096` (keeping DAG bomb protection airtight).
  4. **Short inline quotes on long PDF lines** (`“OF”`, `‘OF’`, `“As an AI language model…”`) slipped under the coarse `>= 50%` span coverage threshold; added exact match-level `is_match_inside_inline_quotes` suppression in `crates/ns-audit/src/text/lexicon.rs` plus LLM-audit cues in `detect_nlp_methodology_paper`.

---

## Next Action

Pre-scaffolded Wave 4 (`M4c` `matrix_anova`/`carlisle`, `M2b` `vector`, `M5` `prng` + `rayon` for parallel `ns-cli`). Dispatch all 3 Wave 4 parallel JSMNTL lanes, run Wave 4 adversarial review, wire all Wave 4 detectors + `rayon` parallelism into `ns-cli`, and execute **`GATE 0-FULL`** (`M6b`).
