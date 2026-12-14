# `nomad_science` — Gate 0-Full Self-Audit & Meta-Audit Report

- **Date:** `2026-12-13`
- **Engine:** `nomad_science` `v0.1.0` (`--release`, Slices A & B complete: `M0`, `M1a`, `M1b`, `M1c`, `M2a`, `M2b`, `M3`, `M4a`, `M4b`, `M4c`, `M5`, `M6a/M6b`)
- **Pinned Offline Registries (`nomad sync`):**
  - `retraction_index.bin`: `66,282` records (Crossref Retraction Watch CSV; `1/74,601` malformed = `0.0013%`)
  - `venue_integrity.bin`: `1,573` entries (Retraction Watch / Abalkina Hijacked Journal Checker; `0/486` malformed)
  - `lexicon_automaton.bin`: `7,931` patterns (Problematic Paper Screener CC-BY-4.0; `0/7,942` malformed)
  - `iclac_cellosaurus.bin`: `862` misidentified cell lines (Cellosaurus CC-BY-4.0; `0/862` malformed)

---

## 1. Operational SLO Verification (`Gate 0-Full`)

Executed via `bash scripts/dogfood_pdfs.sh papers/pdfs context/dogfood_full context/registries` over all **107 methodology PDFs** (`102` unique `DocId`s, `5` cross-lane content-identical copies) spanning `2,356` pages:

| Metric | Measured (`Gate 0-Full`) | Target SLO | Status |
| :--- | ---: | ---: | :---: |
| Documents scanned | `107 / 107` (`102` unique `DocId`s) | `100%` | **PASS** |
| Pages scanned | `2,356` | — | **PASS** |
| Tables bound | `2,624` | — | **PASS** |
| NHST claims checked | `792` | — | **PASS** |
| References checked | `3,883` | — | **PASS** |
| Vector documents audited | `107` | — | **PASS** |
| PRNG table columns audited | `377` | — | **PASS** |
| Cold wall-clock sweep | **`2.447 s`** (`2,325 ms` internal, `~960 pages/s`) | `< 120 s` | **PASS (`49×` margin)** |
| Warm replay wall-clock | **`1.179 s`** (`1,107 ms` internal) | `< 2.0 s` | **PASS** |
| Warm replay `FindingId` parity | **`5,633 / 5,633` bit-identical** | `100%` | **PASS** |
| Peak RSS | **`554.7 MiB`** | `< 2,048 MiB` | **PASS (`3.7×` margin)** |
| Panics / `SQLITE_BUSY` / crashes | **`0`** | `0` | **PASS** |

---

## 2. Three-Bucket Adjudication of All `EpistemicClass 0–3` Findings (107 Methodology PDFs)

Every `Inconsistent` finding in `EpistemicClass 0–3` (`85` findings across `5` of `107` PDFs; **`0` findings on the remaining `102` PDFs**) was individually inspected against the underlying source PDF text and adjudicated into one of three buckets:

| Bucket | Count | Share | Breakdown |
| :--- | ---: | ---: | :--- |
| **`GenuineDefect`** | **7** | `8.2%` | `04_skarlinski2024_paperqa2_contracrow.pdf` (`7` `stat_nhst` findings) |
| **`PedagogicalQuotedExample`** | **78** | `91.8%` | `01_boschen_2024_statcheck_flawed.pdf` (`53`), `01_boschen_2021_jatsdecoder_scirep.pdf` (`17`), `03_horbach2017_ghosts_of_hela_iclac.pdf` (`5`), `02_glynn2024_academ_ai.pdf` (`3`) |
| **`ToolBugFP`** | **0** | **`0.0%`** | **Pass criterion (`ToolBugFP == 0`) satisfied** |

### 2.1 `GenuineDefect` (7 Findings — 1 Paper)
- **`04_skarlinski2024_paperqa2_contracrow.pdf` (Skarlinski et al. 2024, *PaperQA2 / ContraCrow*):**
  - Pages 3 & 5 report seven Welch $t$-tests whose reported $p$-values equal exactly half of the two-tailed $p$-value (one-tailed testing) while containing **zero** occurrences of `"one-tailed"`, `"one-sided"`, `"two-tailed"`, `"two-sided"`, `"Welch"`, or `"t-test"` anywhere in the manuscript:
    1. `t(8.6) = 3.49, p = 0.0036` (two-tailed $p \in [0.00720, 0.00745]$; one-tailed $\approx 0.00366$)
    2. `t(8.5) = -0.42, p = 0.66` (two-tailed $p \in [0.6813, 0.6885]$; one-tailed $1 - \text{cdf}(-0.42) \approx 0.658$)
    3. `t(3.7) = 3.41, p = 0.015` (two-tailed $p \in [0.02976, 0.03131]$; one-tailed $\approx 0.0152$)
    4. `t(2.55) = 2.14, p = 0.069` (two-tailed $p \in [0.13685, 0.13843]$; one-tailed $\approx 0.0688$)
    5. `t(3) = 3.4, p = 0.022` (two-tailed $p \in [0.03219, 0.05752]$; one-tailed $\approx 0.0212$)
    6. `t(3.47) = 6.14, p = 0.003` (two-tailed $p \in [0.00557, 0.00565]$; one-tailed $\approx 0.0028$)
    7. `t(2.15) = 5.44, p = 0.014` (two-tailed $p \in [0.02720, 0.02759]$; one-tailed $\approx 0.0137$)
  - *Adjudication:* Genuine undisclosed one-tailed reporting discrepancy (`NHST outcome=2`, non-decision computation discrepancy; not misconduct, exact documented reporting omission).

### 2.2 `PedagogicalQuotedExample` (78 Findings — 4 Papers)
- **`01_boschen_2024_statcheck_flawed.pdf` (`53` `stat_nhst`)** & **`01_boschen_2021_jatsdecoder_scirep.pdf` (`17` `stat_nhst`):** Methodology papers presenting synthetic and intentionally broken statistical-reporting test tuples in prose and tables to evaluate `statcheck` / `JATSdecoder`.
- **`03_horbach2017_ghosts_of_hela_iclac.pdf` (`5` `text_iclac_cell_line`):** Landmark study *about* ICLAC misidentified cell lines explicitly naming `EJ138`, `HPB-MLT`, `ALVA-31`, `JCA-1`, and `Intestine 407` directly in unquoted prose alongside cell-culture context.
- **`02_glynn2024_academ_ai.pdf` (`3` `text_llm_leak`):** Methodology audit *of* chatbot artifacts in academic literature displaying unquoted screenshots/excerpts of `"As an AI language model"`, `"Certainly, here is"`, and `"Regenerate response"`.

### 2.3 Zero-FP Detectors Across All 107 Methodology PDFs (`2,356` Pages)
The following detectors emitted **zero** `Class 0–3` false positives across the entire 107-PDF sweep:
- `PhantomLint` prompt injection (`DETECTOR_PHANTOM_PROMPT_INJECTION`)
- Interior homoglyphs & bidi obfuscation (`DETECTOR_TEXT_HOMOGLYPH`, `DETECTOR_TEXT_BIDI_OBFUSCATION`)
- PPS tortured phrases (`DETECTOR_TEXT_TORTURED_PHRASE`)
- Offline 4-state temporal retractions & hijacked venues (`DETECTOR_REF_RETRACTION`, `DETECTOR_REF_HIJACKED_VENUE`)
- `GRIM` / `GRIMMER` / `DEBIT` / `BRIM` / `BRIMMER` / `BRIMMEST` / table-global expander (`DETECTOR_STAT_TABLE_EXPANDER`)
- `SEM CR/AVE`, `PORT` correlation-matrix SDP (`DETECTOR_STAT_SEM_CR_AVE`, `DETECTOR_STAT_PORT_CORR_MATRIX`)
- PRNG seed bank & precision-gated lattices across `377` numeric table columns (`DETECTOR_PRNG_*`)

### 2.4 `Gate 0-Alpha` Bugs Caught and Fixed Before `Gate 0-Full`
1. `U+2009` thin-space UTF-8 char-boundary panic in `refs/mod.rs::is_non_terminating_period` -> fixed via `char_indices().rev()` + `c.len_utf8()`.
2. Image XObject `/FlateDecode` pixel buffers counting toward the 512 MiB non-image decompression bomb budget (caused 1/107 figure-heavy PDF to abort at `536,870,949 > 536,870,912` B) -> excluded `/Subtype /Image` pixel buffers while preserving `MAX_IMAGE_DIM`/`MAX_IMAGE_PIXELS` caps (`107/107` now scan cleanly).
3. Dense Matplotlib scatter plots hitting `MAX_FORM_INVOCATIONS_PER_PAGE = 4_096` -> separated flat `32_768` cap from `MAX_NESTED_FORM_INVOCATIONS_PER_PAGE = 4_096` (keeping DAG bomb abort intact).
4. Short inline quotes (`“OF”`, `‘OF’`, `“As an AI language model…”`) on long PDF lines slipping below the `50%` span-level threshold -> added exact match-level `is_match_inside_inline_quotes` suppression in `crates/ns-audit/src/text/lexicon.rs`, eliminating all `3` `ToolBugFP`s (`03_labbe2019`, `03_horbach2017`, `02_gray2025`).
5. `ABSENT_SPAN_ID` NHST claims emitting `page=0, bytes=0..0` -> resolved via `ReportedNumber` raw byte offsets (`0` zero-span findings remaining).

---

## 3. Clean Non-Metascience CC-BY Smoke Pack (10 arXiv PDFs)

Scanned 10 ordinary non-metascience open-access arXiv PDFs (`2401.00001`..`2401.00200`, `151` pages, `214` bound tables, `244` references, `10` vector-audited documents) in **`712 ms`** cold:
- **`EpistemicClass 0–3` `Inconsistent` findings:** **`0 / 10` (`0.0%`)**
- *Calibration note:* `0/10` is a smoke check (`95%` upper CI `~26%`); full `Gate 1` stratified calibration (`N >= 1,000` CC-BY papers) remains required before autonomous `--public-only` publishing on `bonfireofthevanities.org`.

---

## 4. Tabular & JATS Dogfood Verification (`scripts/dogfood_tabular_jats.sh`)

Executed `bash scripts/dogfood_tabular_jats.sh context/dogfood_tabular` across synthetic clean & planted JATS XML (NHST, GRIM, SEM `CR`/`AVE`), `.csv` (clean & planted NumPy PCG64 seed 42, plus `--supplement-of`), and `.xlsx` (clean & `veryHidden` + `RAND()` + planted seed 42):
- **All checks passed:** `19` bit-identical `FindingId`s across cold (`129 ms`) & warm (`130 ms`) runs, **`0` FPs on clean fixtures**, `5` `--public-only` hits (strictly `EpistemicClass 0–2` `Inconsistent`), and `0` `.xlsx` metadata findings leaking into `--public-only`.
