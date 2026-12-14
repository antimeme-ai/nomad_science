# `nomad_science` — 10th-Dentist Adversarial Challenger Dissent (`v0.1.0`, Slices A & B)

- **Role:** Independent 10th-Dentist Adversarial Challenger (`dentist`) under `BLACKBIRD.md` doctrine
- **Audited Commit / Tree:** `d74d53c63396cba21c70ca73b93251026a9653e6` + working-tree Slices A & B completion changes (`./target/release/nomad` compiled binary, `crates/{ns-core,ns-ingest,ns-audit,ns-cli}`, `docs/DESIGN_SPEC.md`, `papers/SELF_AUDIT.md`)
- **Audit Method:** Every claim was treated as **guilty until proven innocent** and attacked via live execution against `./target/release/nomad`, independent numerical Student-$t$ verification in Python, direct inspection of all `5,633` findings in the 107-PDF `Gate 0-Full` run (`context/dogfood_full/dogfood_cold_report.json`), transitive `cargo metadata` license inspection (`301` crates), and full git-tree hygiene/OPSEC scanning.

---

## 1. Executive Verdict Summary

| Target | Claim Attacked | Verdict | Headline Counterexample / Empirical Evidence |
| :--- | :--- | :---: | :--- |
| **Target 1** | End-to-end CLI security, airgap, output escaping & warm replay (`ns-cli` + `./target/release/nomad`) | **`QUALIFY`** | Escaping, `--public-only` class/path gate, airgap, and warm-replay `FindingId`/registry-freshness **stand**; **broken** by symlink DAG amplification (`1` CSV -> `4,096` scans in 12-level symlink tree) + directory escape, unbounded `fs::read` before `512 MiB` cap, silent `rc=0` fallback on nonexistent/corrupt `--registry-dir`, and whole-catalog warm-finding scan. |
| **Target 2** | Statistical forensics soundness, CLI wiring & `SELF_AUDIT.md` `0` `ToolBugFP` posture (`ns-audit::stat` + `ns-cli`) | **`REVERSE`** | All 7 Skarlinski (2024) findings independently confirmed as undisclosed one-tailed Welch $t$-tests, **but** exported as `--public-only` `Class 1 ExactMathImpossibility`! **Live CLI counterexamples broke:** `PORT` emitted a `Class 1` (`--public-only`!) FP on a Methods-declared Spearman/pairwise matrix; `Carlisle` failed 5 ways (incl. observational studies, RCT outcome tables, and a **1-byte 32 KiB UTF-8 slice bypass**); `Summary-ANOVA` (`411`), `CLOSURE`, `SPRITE` are 100% unwired; single-item Likert GRIM missed (`99.66%` of 2,624 tables got `MissingGranularity`); and `Class 6` `cmap_digit_tamper` (`21/21` = 100% FP), `terminal_digit_chi2` (`4/4` = 100% FP), and `phantom_lint` (`1,546` body-text hits on Marsaglia & Tsang 2000) are severely noisy. |
| **Target 3A** | PRNG seed bank & hardened sparse `.xlsx` (`M5` + `ns-cli`) | **`QUALIFY`** | Clean realistic `.xlsx` (rounded, sci-notation, dates, %, `float32` `[0.5,1]`, `k/31`, Excel IEEE-754 `0.1*i+0.2` sums) emitted **`0` findings**; planted Python/NumPy/R seed-42 (Uniform+Normal, 1–2 dp, affine) hit **100% recall** across CSV & XLSX. **Live blocking bug:** `simulation_benchmark.xlsx` (simulation label in filename, tab `"Sheet1"`) leaked a **`Class 0 DeterministicViolation`** into `--public-only` (`ns-cli/src/main.rs:2110`). |
| **Target 3B** | Vector provenance & tamper heuristics (`M2b` + `ns-cli`) | **`REVERSE`** | **`30 / 30` (`100%`)** of real `M2b` vector findings on the 107 methodology PDFs are **pure False Positives** on cover pages, ML architecture flowcharts, radar charts, and clean histograms (`vector_spectrum_bezier` matched substring `"eds"` inside `"Table TEDS"`; `extract_plot_panels` treats cover-page rectangles as plot axes). |
| **Target 4** | Cleanroom licenses, binary slab integrity, code hygiene & spec parity (`AGENTS.md` + `BLACKBIRD.md`) | **`QUALIFY`** | **100% permissive licenses** (`301/301` crates), **0** panics/unwraps/expects in prod `src/`, **1** isolated `unsafe` (`Mmap::map`), **0** internal JSON, **0** string PKs, **100% clean OPSEC** (`0` paths/PDFs/private leaks). **Qualified by spec-to-CLI drift:** `Summary-ANOVA`, `M2` sneaked refs, `CLOSURE`/`SPRITE`, `detector_runs`, `registry_versions`, `DocDateMetadata`, `OnlineRefQuery` fields, and 6 vector detectors from `docs/DESIGN_SPEC.md` are unwired or absent in `ns-cli`. |

---

## 2. Target 1 — End-to-End CLI Security, Airgap, Output Escaping & Warm Replay

### 2.1 What Held Up Under Live Attack
1. **Output Escaping (`crates/ns-cli/src/format.rs:115-279, 572-647`):**
   - Tested crafted WinAnsi PDF + JATS XML files with hostile filenames (`evil_<script>alert(1)<_script>_```_|_b\u202eid_\x1b]8;;https:evil\x07x.pdf`) and hidden `Tr == 3` prompt-injection payloads embedding `<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`, literal ```` ``` ```` / ```` ```` ```` / `~~~`, Markdown links `[x](javascript:alert(1))`, `U+202E` bidi overrides, and OSC-8 ANSI escape sequences.
   - Across both `--format md` and `--format json` (full and `--public-only`), measured: `raw_<script>=False`, `raw_<img=False`, `raw_ESC=False`, `raw_U202E=False`, `bad_fences=False`. Code-fence witness blocks escaped ` ``` ` -> `\`\`\` ` and `~~~` -> `\~\~\~`, and JSON escaped `<`, `>`, `&` as `\u003c`, `\u003e`, `\u0026`.
2. **`--public-only` Epistemic & Path-Stripping Gate (`crates/ns-cli/src/format.rs:288-305`, `crates/ns-core/src/verdict.rs:204-207`):**
   - Against mixed findings spanning Classes `0, 1, 3, 6` and verdicts `Inconsistent` + `Undecidable`, `--public-only` emitted strictly Classes `[0, 1]` and verdict `['Inconsistent']`, replacing all `doc_label` filenames with 32-char `DocId` hex (`raw_evil_name=False`, `raw_tmp_path=False`).
3. **Airgap Default (`crates/ns-cli/src/main.rs:2199, 2432, 2442`, `crates/ns-audit/src/sync.rs:1437`, `crates/ns-audit/src/refs/online.rs:1238`):**
   - `nomad sync --registry-dir /tmp/nomad_dentist_t1b/sync_out` (without `--allow-network`) exited `rc=1` with `network access disabled while attempting to fetch remote URL: ...`.
   - `nomad scan` without `--allow-network` skips `verify_references_online` entirely; `ureq` is exclusively referenced inside `online.rs` and `sync.rs`, both guarded by `!cfg.allow_network`.
4. **Warm Replay `FindingId` Parity & Registry/File Freshness (`crates/ns-cli/src/main.rs:2665-2713`):**
   - Cold scan (no registry) -> Warm scan (`+context/registries`, `docs_warm_replayed=1`): picked up newly available `iclac_cellosaurus.bin` and emitted `text_iclac_cell_line: Inconsistent` immediately (audit detectors re-run on warm `.t0.nsdoc` slabs, so updated registries are NOT served stale).
   - Second warm scan (`docs_warm_replayed=1`): `100%` identical `FindingId`s.
   - In-place file modification (`p = 0.059` -> `p = 0.99`): derived new `DocId`, triggered cold parse (`docs_warm_replayed=0`), and emitted the new `stat_nhst` finding.

### 2.2 Live Counterexamples That Broke Target 1

1. **Symlink DAG Exponential Amplification DoS & Directory Escape (`crates/ns-cli/src/main.rs:445-460`)**
   - `collect_dir_recursive` checks `path.is_dir()` and `path.is_file()`, which follow symlinks with zero canonicalization, inode dedup, or root-containment checks.
   - **Reproducer:** Create a 12-level directory chain `L0..L12` with `L12/x.csv` (`7` bytes) and two symlinks `a -> L{i+1}`, `b -> L{i+1}` at each level, then run `./target/release/nomad scan --format json /tmp/nomad_dentist_t1c/dag/L0`.
   - **Measured Output:** `rc=0`, `elapsed=0.36s`, **`docs_scanned=4096`** from **1 single file** (`2^12` blowup; a 30-level DAG stays under Linux `ELOOP=40` and expands to `2^30 > 10^9` scans). A separate symlink `escaped.csv -> ../outside_secret.csv` exited `rc=0` with `docs_scanned=1`, silently escaping the scanned directory.

2. **Silent `rc=0` Failure on Nonexistent or Corrupt `--registry-dir` (`crates/ns-cli/src/main.rs:927-954`)**
   - `load_lexicon_bundle` swallows open/magic/CRC errors with `.ok()`, and `load_ref_registries` swallows errors with `.unwrap_or_default()`.
   - **Reproducer:**
     - `./target/release/nomad scan --registry-dir /tmp/nomad_dentist_t1b/nonexistent_reg --format json paper.xml`
     - `./target/release/nomad scan --registry-dir /tmp/nomad_dentist_t1b/corrupt_reg --format json paper.xml` (where all 4 `.bin` files contain garbage bytes)
   - **Measured Output:** Both exited **`rc=0`** with **`stderr=''`**, silently dropping all retraction, hijacked-venue, PPS, and ICLAC detections! When combined with `--public-only`, the fallback `Undecidable(MissingRegistry)` rows are also filtered out, leaving the operator with a completely silent false-clean scan.

3. **Unbounded `fs::read(path)` Bypasses `MAX_INPUT_FILE_BYTES = 512 MiB` (`crates/ns-cli/src/main.rs:472`)**
   - `load_inputs_parallel` reads every input file completely into RAM via `fs::read(path)?` before checking `metadata.len() > 512 MiB` (and non-PDF formats have no file-size cap at all). A single multi-GiB file or FIFO symlink will OOM or hang `nomad scan`.

4. **Warm-Cache Catalog Amplification & Unwired `detector_runs` (`crates/ns-cli/src/main.rs:2676-2691, 2771`)**
   - Whenever `any_warm == true`, `run_scan` queries `catalog.query_findings(FindingFilter { doc_id: None, ... })` — loading **all findings from every historical document in `catalog.sqlite`** into RAM even if scanning 1 file.
   - `detector_runs` (`crates/ns-core/src/catalog.rs:202`) is never written or queried; every warm replay re-runs all audit detectors and inserts a fresh duplicate copy of every finding into `findings` under the new `run_id`, growing `catalog.sqlite` linearly with every scan.

### 2.3 Concrete Minimum Fixes (Target 1 -> `STANDS`)
- In `collect_dir_recursive` (`crates/ns-cli/src/main.rs:445-460`): use `entry.file_type()?` (`!ft.is_symlink()` by default, or canonicalize + track visited `(dev, ino)` pairs and reject symlinks escaping the input root).
- In `load_inputs_parallel` (`crates/ns-cli/src/main.rs:468-485`): check `fs::symlink_metadata` (`is_file()` + `len <= 512 MiB`) and read with `File::take(MAX_INPUT_FILE_BYTES as u64 + 1)` before allocating.
- In `load_lexicon_bundle` / `load_ref_registries` (`crates/ns-cli/src/main.rs:927-954`): when `--registry-dir` is explicitly supplied by the user, return `Err(CliError::InvalidArg(...))` if the directory does not exist or any `.bin` registry fails header/CRC validation.
- Scope the warm ingest-finding lookup (`crates/ns-cli/src/main.rs:2677`) strictly to the current batch's `DocId`s (and filter `detector_id IN (100,101,102,103)` in SQL).

---

## 3. Target 2 — Statistical Forensics Soundness, CLI Wiring & `SELF_AUDIT.md`

### 3.1 Independent Verification of the 7 Skarlinski (2024) `GenuineDefect` Findings
Independently extracted raw text from `papers/pdfs/04_skarlinski2024_paperqa2_contracrow.pdf` (`pdftotext`) and recomputed all 7 Student-$t$ intervals via 20,000-step Simpson quadrature in pure Python:

| # | Reported Tuple (Pages 3 & 5) | Independent Two-Tailed Interval | Independent One-Tailed Upper $P(T \ge t)$ | `nomad` Emitted Class / Outcome |
| -: | :--- | :--- | :--- | :--- |
| 1 | `t(8.6) = 3.49, p = 0.0036` | `[0.00720, 0.00745]` (`pt=0.00733`) | `[0.00360, 0.00372]` (`pt=0.00366`) **MATCH** | `Class 1` (`outcome=2`, `decision_error=false`) |
| 2 | `t(8.5) = -0.42, p = 0.66` | `[0.68133, 0.68848]` (`pt=0.68490`) | `[0.65576, 0.65933]` (`pt=0.65755`) **MATCH** | `Class 1` (`outcome=2`, `decision_error=false`) |
| 3 | `t(3.7) = 3.41, p = 0.015` | `[0.02976, 0.03131]` (`pt=0.03052`) | `[0.01488, 0.01565]` (`pt=0.01526`) **MATCH** | `Class 1` (`outcome=2`, `decision_error=false`) |
| 4 | `t(2.55) = 2.14, p = 0.069` | `[0.13685, 0.13843]` (`pt=0.13764`) | `[0.06843, 0.06921]` (`pt=0.06882`) **MATCH** | `Class 1` (`outcome=2`, `decision_error=false`) |
| 5 | `t(3) = 3.4, p = 0.022` | `[0.03219, 0.05752]` (`pt=0.04246`) | `[0.01609, 0.02876]` (`pt=0.02123`) **MATCH** | `Class 1` (`outcome=2`, `decision_error=false`) |
| 6 | `t(3.47) = 6.14, p = 0.003` | `[0.00557, 0.00565]` (`pt=0.00561`) | `[0.00279, 0.00283]` (`pt=0.00281`) **MATCH** | `Class 1` (`outcome=2`, `decision_error=false`) |
| 7 | `t(2.15) = 5.44, p = 0.014` | `[0.02720, 0.02759]` (`pt=0.02739`) | `[0.01360, 0.01379]` (`pt=0.01370`) **MATCH** | `Class 1` (`outcome=2`, `decision_error=false`) |

- **Parser Verification (`STANDS`):** Zero parser bugs; all 7 numbers match the PDF text verbatim, and full-text regex search confirmed zero occurrences of `"one-tailed"`, `"one-sided"`, `"two-tailed"`, `"two-sided"`, `"Welch"`, or `"t-test"` anywhere in the manuscript.
- **Epistemic Calibration Dissent (`REVERSE` for `--public-only`):** Every single one of those 7 tests is **mathematically exact under a one-tailed Welch $t$-test** (proven conclusively by #2: `t = -0.42`, `p = 1 - cdf(-0.42) = 0.658 ≈ 0.66`). Even `papers/SELF_AUDIT.md:54` admits *"not misconduct, exact documented reporting omission"*. Yet `nomad scan --public-only` exports all 7 as **`EpistemicClass 1 (ExactMathImpossibility)`** — the same auto-publishable tier reserved for impossible math on `bonfireofthevanities.org`! A non-decision `NHST` discrepancy that matches an exact one-tailed $p$-value (especially across an entire paper!) is an *undisclosed one-tailed convention* (`Class 3 VerifiedSemanticDiscrepancy` or `Class 6 AdvisoryReview`), **not** an `ExactMathImpossibility`.

### 3.2 Live Counterexamples Breaking `ns-cli` Statistical Wiring

1. **`PORT` Emits a `--public-only` `Class 1 ExactMathImpossibility` FP on Methods-Declared Spearman / Pairwise-Deletion Matrices (`crates/ns-cli/src/main.rs:1783-1793, 1877`)**
   - `audit_port_corr_table` only scans `{caption}\n{footnote}\n{headers}` for suppression cues (`spearman`, `kendall`, `polychoric`, `pairwise`, `partial`), ignoring the manuscript's Methods text where statistical estimators are routinely specified.
   - **Reproducer:** JATS XML whose `<p>Methods: All correlations reported in this manuscript were computed using Spearman rank correlation with pairwise deletion for missing values.</p>` precedes `Table 1. Correlation matrix of clinical variables` (`3x3`, `r12=0.90, r13=0.90, r23=-0.90`, which is non-PSD — a routine outcome under pairwise deletion).
   - **Measured Output (`./target/release/nomad scan --format json`):** Emitted **`stat_port_corr_matrix`, `epistemic_class=1` (`ExactMathImpossibility`), `verdict=Inconsistent`** (`raw_lambda_min=-0.8000, dual_obj=-7.9000e-1`) — **leaking straight into `--public-only`!**

2. **`Carlisle-Stouffer` CLI Wiring Fails Five Independent Ways (`crates/ns-cli/src/main.rs:1425-1546`)**
   - **Failure 2A (Non-randomized study without magic keyword):** JATS survey comparing urban vs. rural participants (`"We surveyed 100 urban residents and 100 rural residents..."`, never using the word `"observational"`): `detect_non_randomized_flag` returned `0` (defaulting to RCT!) -> fired **`Carlisle-Stouffer SuspiciouslyDissimilar (vars=4, Z=6.96, p=3.360e-12)`**.
   - **Failure 2B (Explicitly observational study mentioning `"randomized"` once):** JATS paper stating `"Unlike randomized controlled trials, this observational cohort study..."`: `mentions_observational && !mentions_randomized` (`main.rs:1447`) evaluated to `false` -> fired **`Carlisle-Stouffer SuspiciouslyDissimilar (vars=4, Z=6.96, p=3.360e-12)`**.
   - **Failure 2C (Legitimate RCT post-intervention outcome table):** JATS RCT with `Table 2. Primary and secondary efficacy outcomes at 12-week follow-up` where Drug X beat placebo on 4 outcomes: `audit_carlisle_table` has **zero baseline/Table-1 gate** -> fired **`Carlisle-Stouffer SuspiciouslyDissimilar (vars=4, Z=6.96, p=3.360e-12)`**.
   - **Failure 2D (32 KiB UTF-8 char-boundary truncation bug at `crates/ns-cli/src/main.rs:1428-1429`):**
     ```rust
     let body_prefix_len = slab.text_buf().len().min(32_768);
     let body_sample = std::str::from_utf8(&slab.text_buf()[..body_prefix_len]).unwrap_or("");
     ```
     **Reproducer:** Explicitly observational cohort JATS paper padded with `±` (2-byte UTF-8) across byte 32,768:
     - `pad_parity=0` (byte 32,768 on char boundary): `Undecidable (NonLatticeEstimator)` (correctly suppressed).
     - `pad_parity=1` (adding **1 ASCII `'a'`** so byte 32,768 splits `±`): `from_utf8` returns `Err`, `body_sample` silently becomes `""`, `DESIGN_FLAG_NON_RANDOMIZED` disappears, and `nomad scan` fires **`Inconsistent: Carlisle-Stouffer SuspiciouslyDissimilar (vars=4, Z=6.96, p=3.360e-12)`**!
   - **Failure 2E (Hardcoded disabled pre-gates):** `main.rs:1518-1519` hardcodes `is_stratified_covariate: false` and `panel_group: None`, completely disabling `DESIGN_SPEC.md §4.2 B1.5` pre-gates (d) stratified covariates and (f) correlated clinical panels (lipids, BP, anthropometrics, glucose/HbA1c, renal).

3. **`stat_table_expander` Starvation & Single-Item Likert GRIM Miss (`crates/ns-ingest/src/table_binder.rs:1510-1512`)**
   - In the 107-PDF `Gate 0-Full` run (`2,624` bound tables), `stat_table_expander` returned `Undecidable(MissingGranularity)` on **`2,615` (`99.66%`)** and `NonLatticeEstimator` on **`4`**, evaluating only **`5 / 2,624` (`0.19%`)** tables!
   - **Live Reproducer:** JATS paper stating `"Participants rated satisfaction on a 1 to 5 integer Likert scale (single item)"` with `Table 1. Integer Likert scores (1-5 scale, N = 10 per group)` and planted GRIM impossibilities (`Control: N=10, Mean=3.15`; `Treatment: N=10, Mean=4.23`).
   - **Measured Output:** **`Undecidable(MissingGranularity)` — missed both GRIM impossibilities!** Cause: `table_binder.rs:1510-1512` forces `GRANULARITY_LIKERT_MEAN` with `k_item = 0` whenever `"likert"` appears without `"N-item"`, even when `"single item"` or `"integer"` is stated. (By contrast, a synthetic PDF table with `"MMSE (0-30 scale)"` and `N=10, Mean=22.15` **was** caught end-to-end as `Table 0: UniversalRowImpossibility`, `Class 1`.)

4. **Dead / Unwired Statistical & Reference Detectors in `ns-cli`**
   - `DETECTOR_STAT_SUMMARY_ANOVA` (`411`, `check_summary_anova` equal-variance + Welch): imported and `const assert!`ed in `crates/ns-cli/src/main.rs:50, 149`, **never called anywhere in `ns-cli`**.
   - `closure_reconstruct` and `sprite_find_witness` (`crates/ns-audit/src/stat/granularity.rs:2781, 2946`): **never called anywhere in `ns-cli`**.
   - `DETECTOR_REF_SNEAKED_M2` (`305`, `audit_sneaked_references`): imported and `const assert!`ed in `crates/ns-cli/src/main.rs:34, 144`, **never called anywhere in `ns-cli`**.
   - `DocDateMetadata { submission_date: None, pub_date: None, ... }` (`crates/ns-cli/src/main.rs:2188-2194`): hardcoded `None` -> the 4-state temporal retraction gate can **never** receive document dates (verified on `02_glynn2024_academ_ai.pdf p.14`: `Undecidable(MissingSubmissionDate)`).
   - `build_online_ref_queries` (`crates/ns-cli/src/main.rs:970-1002`): hardcodes `arxiv_id: None, title: None, authors: Vec::new(), venue: None, isbn: None`, crippling `--allow-network` title/author/venue/arXiv/ISBN verification and `IDENTIFIER_HIJACK`.

5. **Severe `Class 6` (`AdvisoryReview`) Noise Masked by `SELF_AUDIT.md`'s `Class 0–3` Only Adjudication**
   - **`cmap_digit_tamper` (`21 / 21` = 100% ToolBugFP):** `crates/ns-ingest/src/pdf_stream.rs:1627-1628` sets `check_ascii_digits = is_simple_font || (...)`, skipping the ASCII-letter identity check for ALL simple fonts. Standard subsetted TrueType/Type1 fonts emitted by Chrome/Skia/LibreOffice/Word/Quartz (`AAAAAN+TimesNewRomanPS-BoldItalicMT`, `DOWLLS+Calibri`, `AKRAYY+ArialMT`) assign glyph codes sequentially (`0x35 -> '1'`, `0x36 -> '2'`, ...), triggering `21` false `CMAP_DIGIT_TAMPER_ANOMALY` alerts across clean papers (including O'Neill 2014 PCG, MinerU 2.5, PP-StructureV3, BioFors) **and** poisoning downstream `stat_nhst`/`stat_table_expander` into `Undecidable(StreamTruncatedOrCorrupt)` (`4` NHST claims aborted!).
   - **`stat_terminal_digit_chi2` (`4 / 4` `Inconsistent` = 100% ToolBugFP):** All 4 hits (`02_liang2024_llm_peer_reviews.pdf` pages 22, 30, 33, 37; `n=33, chi2=133.36, p=2.409e-24`) fired on the deterministic experimental sweep column **`Ground Truth α: 0.0%, 2.5%, 5.0%, 7.5%, ..., 25.0%`** (every value ends in `0` or `5`!). `audit_terminal_digits_table` (`crates/ns-cli/src/main.rs:1563-1638`) hardcodes `reported_sd: None` (bypassing the continuous spread gate), includes `%` design columns, and does not exclude monotone/arithmetic-progression independent-variable grids.
   - **`phantom_lint` (`2,101` hits; `1,546` = 73.6% from 1 clean paper):** On `06_marsaglia_tsang_2000_ziggurat.pdf` (classic 2000 JSS LaTeX/dvips paper), `1,546` ordinary title/body-text spans (`Ziggurat`, `George`, `Marsaglia`, ...) were flagged `tiny_font` (`< 1.5 pt`) due to font-size scaling miscomputation under `Tm`/Type3 matrices; another `264` were `z_order_occluded`, `121` `clipped_out`, and `89` `low_color_contrast` (including Springer Nature's standard `Vol.:(0123456789)` margin token).
   - **`stat_nhst` `NonLatticeEstimator` Overloading (`600 / 792` = 75.8%):** `crates/ns-audit/src/stat/nhst.rs:716-721, 1201-1206` maps *all* unsupported/p-only/non-parametric stat tuples to `UndecidableReason::NonLatticeEstimator`, polluting telemetry with a misleading reason label.

### 3.3 Concrete Minimum Fixes (Target 2 -> `STANDS`)
- **NHST one-tailed epistemic cap:** When `stat_nhst` fails two-tailed with `decision_error == false` (or even with `decision_error`) AND `p_reported` falls strictly inside the exact one-tailed $p$-value interval, emit at most `EpistemicClass::VerifiedSemanticDiscrepancy` (`3`) or `AdvisoryReview` (`6`) (`UndisclosedOneTailedCandidate`), never `Class 1` auto-public!
- **`PORT` Methods-level suppression:** Scan normalized full-document Methods/body text (not just caption/footnote) for `"spearman"`, `"kendall"`, `"polychoric"`, `"tetrachoric"`, `"pairwise deletion"`, `"available-case"`, `"partial correlation"` before emitting `Class 1` `PORT` findings.
- **`Carlisle` CLI wiring:** (a) Invert the default to **require positive RCT evidence** (`randomized`/`randomly assigned`/`randomly allocated`) AND **baseline/Table-1 caption cue** (`baseline`, `table 1`, `demographics`, `pre-intervention`, `characteristics`) while excluding outcome/follow-up captions; (b) fix the 32 KiB slice using `floor_char_boundary` (never raw `&bytes[..32_768]`); (c) wire row-stub clinical panel grouping and stratified-covariate detection.
- **`cmap_digit_tamper` (`crates/ns-ingest/src/pdf_stream.rs:1627-1628`):** Require `ascii_letters_mapped >= 4 && ascii_letters_identity * 2 >= ascii_letters_mapped` **even for `is_simple_font == true`** (subsetted simple TrueType fonts with sequential CID/GID encoding fail this check cleanly and stop producing 100% FPs).
- **`terminal_digit_chi2`:** Exclude `%` / arithmetic-progression / experimental-grid columns and compute column empirical SD when `reported_sd` is absent.
- **`table_binder` single-item Likert:** Recognize `"single item"` / `"single-item"` / `"integer"` to set `items_averaged = 1` instead of `0`.
- **Wire `DETECTOR_STAT_SUMMARY_ANOVA`** (or explicitly document deferred wiring in `DESIGN_SPEC.md` and remove dead assertions).

---

## 4. Target 3 — PRNG, Sparse `.xlsx` & Vector Forensics (`M5` + `M2b`)

### 4.1 Sub-Target 3A: PRNG & Sparse `.xlsx` (`QUALIFY`)
- **Clean Realistic `.xlsx` Negative Controls (`STANDS`):**
  - Constructed a 30-row `.xlsx` containing 6 adversarial clean columns: 2dp rounded measurements, scientific notation (`1.23e-4`), Excel date serials (`45292+`), `%`-formatted fractions, IEEE-754 `float32`-quantized probabilities in `[0.5, 1.0]`, and `k/31` fractions (`12` dp).
  - Constructed a second 20-row `.xlsx` containing routine Excel/Python IEEE-754 float sums (`repr(i * 0.1 + 0.2)`, e.g. `0.30000000000000004`) styled with `0.00`.
  - **Measured Output:** **`0` `DeterministicViolation`s and `0` `AdvisoryReview` findings** on both clean workbooks!
- **Planted PRNG Seed-42 Recall via `./target/release/nomad` (`STANDS`):**
  - Tested Python MT19937 (`random.Random(42)` Uniform & Gauss), NumPy legacy MT19937 (`RandomState(42)` Uniform & Normal), NumPy PCG64 (`default_rng(42)` Uniform & Normal), and R MT19937+AS241 (`set.seed(42)` Uniform & Normal) across both `.csv` and `.xlsx`:
    - `2dp` unscaled, `2dp` affine (`10x + 50`), and `1dp` affine: **100% recall (`32 / 32`)** across CSV and XLSX, all reporting exact `(engine_id, dist, seed=42, offset=0)`.
    - `1dp` unscaled `[0, 1]` Uniform (`n=16`, ~35.4 info bits < 60-bit SNR floor): properly abstained (`0` hits) per `DESIGN_SPEC.md §4.2 B2.1`.
- **Live Counterexample (`QUALIFY` — Blocking `--public-only` Bug):**
  - **File:** `crates/ns-cli/src/main.rs:2096-2110`. For `.csv`/`.tsv`, `ns-cli` computes `is_sim = has_simulation_keywords(&label) || has_simulation_keywords(&header_preview)` and downgrades simulation-labeled files out of `Class 0`. For `.xlsx`, `ns-cli` calls `audit_xlsx_bytes(doc_id, ctx.run_id, &prep.input.bytes, ctx.seed_bank)` **without passing filename simulation context**.
  - **Reproducer:** Identical seed-42 Uniform column (`n=20`) saved as `simulation_benchmark.csv` vs. `simulation_benchmark.xlsx` (default tab `"Sheet1"`), scanned with `./target/release/nomad scan --public-only --format json`.
  - **Measured Output:**
    - `simulation_benchmark.csv` -> **`0`** `--public-only` findings (properly downgraded).
    - `simulation_benchmark.xlsx` -> **`1` `Class 0 DeterministicViolation`** (`PRNG seed match (engine_id=1, dist=Uniform, seed=42, offset=0, len=20)`) **leaked straight into `--public-only`!**
  - **Minimum Fix:** Pass `is_simulation_filename: bool` into `audit_xlsx_bytes` (`crates/ns-audit/src/prng/mod.rs` + `xlsx.rs`) and OR it with sheet-level `is_simulation_labeled`.

### 4.2 Sub-Target 3B: `M2b` Vector Forensics (`REVERSE`)
Inspected **all `30` real `M2b` findings** (`16` `vector_bimodal_marker`, `12` `vector_interior_occlusion`, `2` `vector_spectrum_bezier`) from `context/dogfood_full/dogfood_cold_report.json` against the actual underlying PDF pages (`pdftotext`):

| Detector | Count in 107 PDFs | Verified Signal vs. FP | Concrete Real-PDF False Positives | Root Cause (`file:line`) |
| :--- | ---: | :--- | :--- | :--- |
| `vector_spectrum_bezier` | `2` | **`0` signal / `2` FP (`100%` FP)** | `05_mineru25_2025.pdf p.11` (*Figure 3: Overview of the Data Engine* ML flowchart); `03_cardenuto2024_wb_explainable_attribution.pdf p.1` (*Fig. 2: Western blot DL workflow*) | `crates/ns-audit/src/vector/spectra.rs:150-152` uses **unanchored substring `.contains()`**: `"eds"` matched inside **`"Table TEDS"`**, `"spectrum"` matched `"wide spectrum of visual layouts"` and `"Fourier spectrum"`! |
| `vector_interior_occlusion` | `12` | **`0` signal / `12` FP (`100%` FP)** | `06_oneill_2014_pcg_random.pdf p.0` (**Harvey Mudd College cover page**, zero plots!); `04_starace2025_paperbench.pdf p.1` (×7 on PaperBench architecture diagram); `05_kie_hvqa_ocr_hallucination_2025.pdf p.5` (×4 on framework pipeline diagram) | `crates/ns-audit/src/vector/mod.rs:283-357` (`extract_plot_panels`) treats *any* white-filled/stroked rectangle `>= 60×45 pt` (or frameless union of all primitives on a page!) as a "plot panel" with **zero axis/tick-label verification**. |
| `vector_bimodal_marker` | `16` | **`0` signal / `16` FP (`100%` FP)** | `05_mineru25_2025.pdf p.0` & `05_mineru25_pro_2026.pdf p.0` (**title/author page**); `05_tableformer_2022.pdf p.7` (table bbox overlay); `03_cardenuto2022_rsiil_benchmark.pdf p.8` (×6 on radar/spider charts); `02_besancon2025_sneaked_references.pdf p.7` (×4 clean histogram); `02_liang2024_llm_scientific_papers.pdf p.2` (×2 clean line plot) | Same missing plot-panel axis gate + Case B (`mod.rs:560-605`) flags any heterogeneous small vector shapes of similar RGB (e.g. radar vertices, icons, legend/annotation shapes, mixed line/marker symbols). |

- **Mitigating Factor:** All 30 findings are strictly `EpistemicClass 6 AdvisoryReview` and never enter `--public-only`.
- **Minimum Fixes (`REVERSE` -> `STANDS`):**
  1. Require genuine Cartesian axis evidence (orthogonal L-frame spines + numeric tick labels along x/y edges) in `extract_plot_panels` (`crates/ns-audit/src/vector/mod.rs:283-357`) before running bimodal-marker, interior-occlusion, or spectrum-Bezier checks; delete or strictly gate the frameless-page-union fallback.
  2. Replace unanchored substring `.contains()` in `spectra.rs:150-152` with ASCII word-boundary matching, drop bare `"spectrum"` unless paired with chemistry/spectroscopy axis units (`cm^-1`, `2theta`, `ppm`, `a.u.`, `nm`, `eV`, `m/z`, `Raman`, `FTIR`, `XRD`, `NMR`, `XPS`, `UV-Vis`), and explicitly exclude `"fourier spectrum"` / `"power spectrum"`.

---

## 5. Target 4 — Cleanroom License, Binary Format Integrity, Code Hygiene & Spec Drift

### 5.1 What Stands Cleanly
- **Transitive Licenses (`301 / 301` crates via `cargo metadata`):** `100%` permissive (`MIT`, `Apache-2.0`, `BSD-2/3-Clause`, `ISC`, `Zlib`, `Unicode-3.0`, `0BSD`, `BSL-1.0`, `CC0-1.0`, `CDLA-Permissive-2.0`, `Unlicense`). Only `r-efi` mentions LGPL as a tri-license (`MIT OR Apache-2.0 OR LGPL-2.1-or-later`). Zero AGPL, zero GPL-only, zero MPL, zero non-commercial weights or code.
- **Zero-Panic & `unsafe` Hygiene (production `crates/*/src/` before `#[cfg(test)]`):**
  - `.unwrap()`: **`0`**, `.expect()`: **`0`**, `panic!()`: **`0`**, `todo!()`: **`0`**, `unimplemented!()`: **`0`**.
  - `unsafe`: **`1`** single audited call (`crates/ns-core/src/registry.rs:162`, `Mmap::map(&file)`) inside `ns-core` (`unsafe_code = "deny"` + all panic/unwrap clippy lints denied in `crates/ns-core/Cargo.toml:18-27`); the other 3 crates inherit `[workspace.lints]` with `unsafe_code = "forbid"`.
- **Binary Data Model & JSON Boundary (`I3`, `I4`):**
  - Zero string primary keys; `NSDC\x00\x01` 16-byte-aligned slabs use `bytemuck::try_cast_slice` + `crc32c` footer + zstd streaming decode (`crates/ns-core/src/slab.rs:464-500, 607-617`).
  - `serde_json` (`9` prod hits total) exists strictly at HTTP API adapters (`online.rs`), JSON feed ingestion (`sync.rs`), and CLI `--format json` export (`format.rs`, `main.rs`).
- **OPSEC / Hard Repo Boundary (`I1`):** Across all `106` tracked + `10` untracked non-ignored files: **`0`** `/home/...` paths, **`0`** `/mnt|/media|/Volumes` paths, **`0`** tracked `.pdf`/`.sqlite`/`.db`/`.bin`/`.nsdoc` files, **`0`** files in `quarantine/`, `context/`, or `papers/pdfs/`.

### 5.2 Spec-to-Implementation Drift (`docs/DESIGN_SPEC.md` vs. `crates/`)
1. **Implemented in `ns-audit` / `ns-core` but unwired in `ns-cli`:**
   - `DETECTOR_STAT_SUMMARY_ANOVA` (`411`) — `crates/ns-audit/src/stat/matrix_anova.rs:2483`
   - `DETECTOR_REF_SNEAKED_M2` (`305`) — `crates/ns-audit/src/refs/sneaked.rs:439`
   - `closure_reconstruct` & `sprite_find_witness` — `crates/ns-audit/src/stat/granularity.rs:2781, 2946`
   - `detector_runs` & `registry_versions` SQLite tables — `crates/ns-core/src/catalog.rs:202, 251`
2. **Hardcoded stubbed inputs in `ns-cli`:**
   - `DocDateMetadata { submission_date: None, pub_date: None }` (`crates/ns-cli/src/main.rs:2188-2194`)
   - `CarlisleBaselineVar { is_stratified_covariate: false, panel_group: None }` (`crates/ns-cli/src/main.rs:1518-1519`)
   - `OnlineRefQuery { arxiv_id: None, title: None, authors: Vec::new(), venue: None, isbn: None }` (`crates/ns-cli/src/main.rs:984-999`)
3. **Absent from code despite being listed in `docs/DESIGN_SPEC.md`:**
   - 6 vector provenance detectors from `§4.1 A2`: `ILLUSTRATOR_EDITED` (metadata bool only, never a finding), `MIXED_FONT_EMBEDDING`, `TOOL_CLAIM_MISMATCH`, `CHRONO_ANACHRONISM`, `EXCEL_FIXED_SE_BARS`, `EXCEL_5PCT_BARS`.
   - `ns-pdf-sandbox` PDFium subprocess pool (`§4.1 A1.4`) — only `NullFallbackRenderer` stub exists (explicitly noted as deferred in `§2`, contradicted by `§4.1 A1.4`).
   - Minor stale text in `docs/DESIGN_SPEC.md`: `§4.1 A1` line 164 still says `lopdf` (actually `hayro-*`), and `§5.2` line 270 still says `FlatBuffers` (actually `NSDC\x00\x01`).

---

## 6. Go / No-Go For Operator Candidate Population Sweep

### 6.1 Exploratory Internal Operator Sweep: **CONDITIONAL GO (With Guardrails)**
Safe to run **internally by an operator** over user-supplied trusted directories **right now**, provided the operator applies these strict operational guardrails:
- **Trustworthy high-signal detectors today:**
  - `stat_nhst` (verify whether any `outcome=2` hit matches a one-tailed $p$-value before escalating!)
  - `stat_table_expander` (high precision when granularity binds, though currently low recall at `0.19%` of PDF tables)
  - `stat_sem_cr_ave` (verified clean on top/bottom-row multi-construct tables)
  - `prng_seed_match` / `prng_chained_offset` on `.csv`/`.tsv`/`.xlsx` (manually filter out simulation/benchmark `.xlsx` filenames until fixed!)
  - `phantom_prompt_injection`, `text_iclac_cell_line`, `text_tortured_phrase`, `text_llm_leak`, `text_homoglyph`, `text_bidi_obfuscation`, `ref_hijacked_venue`
- **Treat as NOISY / DO NOT TRUST as standalone cues until fixed:**
  - `stat_carlisle_stouffer` (fires on observational studies, RCT outcome tables, and 32 KiB UTF-8 boundaries)
  - `stat_port_corr_matrix` (verify Methods text does not specify Spearman/Kendall/polychoric/pairwise deletion!)
  - `stat_terminal_digit_chi2` (fires on experimental sweep grids like `0.0%, 2.5%, 5.0%, ...`)
  - `vector_bimodal_marker`, `vector_interior_occlusion`, `vector_spectrum_bezier` (`30/30` = 100% FP on the 107-PDF dogfood pack)
  - `cmap_digit_tamper` (`21/21` = 100% FP on subsetted simple fonts) and `phantom_lint` `tiny_font` (`1,546` hits on clean dvips/LaTeX body text)
- **Operational CLI precautions:** Always pass `--out-dir` on a trusted symlink-free directory, verify `--registry-dir` exists and matches `sync_manifest.sha256` before invoking `nomad scan`, and keep `--allow-network` off unless auditing DOIs only.

### 6.2 Public Release / Autonomous `--public-only` Publishing (`bonfireofthevanities.org`): **HARD NO-GO**
The following **7 blocking defects** MUST be resolved and regression-tested before any public release or `--public-only` publication:
1. **`PORT` Methods-level suppression gap** (`Class 1` `--public-only` FP on Methods-declared Spearman/pairwise matrices).
2. **Undisclosed one-tailed NHST exported as `Class 1 ExactMathImpossibility`** (Skarlinski 2024 counterexample — must downgrade exact one-tailed matches out of `Class 1` auto-public).
3. **`.xlsx` filename simulation-context bypass** (`simulation_benchmark.xlsx` leaks `Class 0` into `--public-only`).
4. **Symlink DAG amplification DoS / directory escape & unbounded `fs::read`** (`crates/ns-cli/src/main.rs:445-485`).
5. **Silent `rc=0` fallback on nonexistent or corrupt `--registry-dir`** (`crates/ns-cli/src/main.rs:927-954`).
6. **`Carlisle-Stouffer` 5-way CLI wiring failure** (observational default, `"randomized"` negation trap, outcome-table firing, 32 KiB UTF-8 slicing bug, hardcoded disabled clinical panel/stratification gates).
7. **100%-FP `Class 6` detectors (`cmap_digit_tamper` poisoning downstream `stat_*`, `M2b` vector detectors `30/30` FP, `terminal_digit_chi2` `4/4` FP) + `Gate 1` stratified `N >= 1,000` CC-BY calibration sweep** (still unexecuted; `0/10` smoke pack has ~26% 95% upper CI).
