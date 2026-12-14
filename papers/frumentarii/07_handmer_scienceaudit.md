# Frumentarius Addendum 07 — Casey Handmer's ScienceAudit & `figure-screen`

- **Date:** `2026-12-13`
- **Primary Sources:**
  - Case study: `https://science.caseyhandmer.com/alzheimers/` (Dec 10, 2026)
  - Image screening methodology: `https://science.caseyhandmer.com/image_reuse_howto.md`
  - General literature audit playbook: `https://science.caseyhandmer.com/playbook/` (raw: `https://science.caseyhandmer.com/audit_playbook.md`, Oct 30, 2026)
  - Reference implementation (MIT): `https://github.com/CHandmer/figure-screen` pinned at `53147c665afad023896003d5913fdffcbb65d77f` in `quarantine/figure-screen` (entry #40 in [`QUARANTINE.md`](../../QUARANTINE.md)).

---

## 1. Immediate Slice A & B Upgrades (Waves 3–4)

### 1.1 Empirical NHST False-Positive Traps (19,141 PMC Papers)
Observed across 19,141 full-text PMC XML papers (`METHODS.md` §8):
- **Pathway enrichment $z$-scores** reported near unrelated $p$-values (e.g., IPA activation $z$-score printed alongside Fisher's exact overlap $p$-value).
- **GraphPad Prism variance-equality $F$-test printed immediately adjacent to a two-sample $t$-test $p$-value** (Prism outputs `F, DFn, Dfd` for Levene/variance equality right beside the $t$-test result, causing naïve NHST parsers to pair the variance $F$ with the $t$-test $p$).
- **Post-hoc pairwise $p$-values printed immediately adjacent to an omnibus ANOVA $F$-statistic.**

**Action for `nomad_science` (`M1c`/`M4a`/`M4b`/`Gate 0-Alpha`):** Guard NHST context tagging & grading against adjacent Prism variance-equality $F$ cues (`variance`, `F test to compare variances`, `Levene`, `Brown-Forsythe`, `Bartlett`), pathway/enrichment $z$-scores (`pathway`, `IPA`, `enrichment`, `activation z`), and post-hoc pairwise cues (`post hoc`, `post-hoc`, `Tukey`, `Dunnett`, `Bonferroni`, `Sidak`, `Newman-Keuls`).

### 1.2 Empirical GRIM Table-Binding Traps (206 Testable PMC Tables)
In Handmer's 206 GRIM-testable tables, 5 of 8 initial flags were parser/binder misreads (`METHODS.md` §8):
1. **Merged cells (`colspan`/`rowspan`) MUST be expanded into an explicit dense 2D grid** before resolving column group sizes $N$.
2. **Take $N$ from the most specific header row** (nearest row above the data cell, not a parent super-header spanning multiple arms).
3. **Require $n \ge 5$** and account for missing data where sub-table sample sizes drop below the arm header $N$.
4. **Strict slot exclusion:** never bind an SD, $z$-score, regression coefficient ($\beta$), or change score ($\Delta$) into a bounded-integer scale mean slot; restrict automatic bounded-integer GRIM to explicitly recognized whole-number scales (e.g., MMSE, MoCA, Likert item counts) or verified integer-granularity tables (`MissingGranularity` abstention otherwise).

**Action for `nomad_science` (Wave 3 `M1b` `table_binder.rs` & `M4b` `granularity.rs`):** Lock merged-cell grid expansion, most-specific-header $N$ binding, $n \ge 5$ guard, and SD/$z$/$\beta$/$\Delta$ column-header exclusion into `M1b`/`M4b` red-first oracles.

### 1.3 Lehmer-Code Ordinal-Pattern PRNG Rainbow Index (`seeded_rng.py`)
`quarantine/figure-screen/seeded_rng.py` implements an exact O(1) lookup accelerator for rescaled/rounded PRNG stream recovery (`x ≈ a * g + b`):
- Index every `(generator, seed, offset)` window of length `K = 7` by the **Lehmer code** of its rank order ($7! = 5{,}040$ buckets), invariant under all positive affine maps $a > 0$ (query `-x` if testing $a < 0$).
- At query time, enumerate near-tie swaps where adjacent sorted values differ by $\le 2 \cdot \text{tol}$ (capped at $\le 4$ ties $\Rightarrow \le 16$ bucket lookups), then verify only the surviving candidates with exact affine least-squares and per-element rounding-residual bounds.
- Cuts candidate evaluations by **$\sim 5{,}000\times$** compared to brute-force scanning every seed/offset, enabling a deep multi-offset seed bank (`seeds 0..20,000`, `offsets 0..64` for common seeds) to run in microseconds per table column in pure Rust.

**Action for `nomad_science` (Wave 4 `M5` `ns-audit::prng`):** Use Lehmer-code (`K = 7`) bucket pre-indexing as the front-end candidate generator feeding our strict SNR-adaptive affine verifier (`a > 0`, `n >= 12`, `>= 60` info bits, non-monotone filter, `p_per_col < 10^-15`).

### 1.4 Exact Monotonic SEM Measurement-Model Internal Consistency (`sem_check.py`)
For Structural Equation Modeling (SEM) tables reporting standardized factor loadings $\lambda_1, \dots, \lambda_k \in [0, 1]$ alongside Composite Reliability ($\text{CR}$) and Average Variance Extracted ($\text{AVE}$):
$$\text{CR}(\boldsymbol{\lambda}) = \frac{(\sum_i \lambda_i)^2}{(\sum_i \lambda_i)^2 + \sum_i (1 - \lambda_i^2)}, \qquad \text{AVE}(\boldsymbol{\lambda}) = \frac{1}{k} \sum_i \lambda_i^2.$$
Because both $\text{CR}$ and $\text{AVE}$ are strictly monotonically increasing in every $\lambda_i \in [0, 1]$, plugging in exact half-ULP rounded intervals $[\lambda_i^{\text{lo}}, \lambda_i^{\text{hi}}]$ yields exact sound lower/upper bounds $[\text{CR}(\boldsymbol{\lambda}^{\text{lo}}), \text{CR}(\boldsymbol{\lambda}^{\text{hi}})]$ and $[\text{AVE}(\boldsymbol{\lambda}^{\text{lo}}), \text{AVE}(\boldsymbol{\lambda}^{\text{hi}})]$ with zero heuristic fuzz.

### 1.5 Cross-Paper Text Recycling Baseline
Shingle parameters validated over 19,141 PMC papers (`METHODS.md` §8):
- 8-word shingles **outside Methods**, sampled 1-in-8; drop shingles occurring in $>12$ papers; flag pairs sharing $\ge 25$ shingles (and $\ge 30\%$ overlap).
- Deduplicate preprints/published versions, translations, correction notices, and reviews citing the authors' own reviews before escalating.

---

## 2. Slice C (`ns-audit::raster` Cross-Paper Figure Screening) Architecture Upgrades

Captured from `METHODS.md` §§1–7 and `quarantine/figure-screen/{img_index.py,img_forensics.py,plot_forensics.py,ad_ev.py}`:

1. **Author-Centric Search Unit:** Index *all* papers co-authored by a researcher (including middle-author positions), preferring journal-supplied original figures (e.g., PMC open-data S3 bucket `pmc-oa-opendata`, skipping supplementary assets `ESM|supp|_S\d|mmc\d|media-\d`) over downsampled PDF renders. Always report **figure-coverage denominator** (retracted papers lose PMC bucket figures).
2. **Four-Copy Oriented RootSIFT Indexing:** For each photo-textured region (grayscale, max side 1600 px, 1,500–6,000 oriented RootSIFT keypoints, `upright=False`, filtering flat-fill chart/text areas via uninverted pixel-texture histograms), index 4 copies:
   - original (`m = 0`), horizontal mirror (`m = 1`), **contrast-inverted `255 - grey` (`m = 2`)**, and mirrored + inverted (`m = 3`).
   - Adding contrast-inverted copies alone recovered **+310 additional candidate pairs** across the 200 groups.
3. **Separated Curve-Ink Plot Channel:** Paint out PDF text, strip horizontal/vertical axes/gridlines/frames via morphological opening (`LINE = 41 px`), drop small isolated glyph/marker components (`MIN_COMP = 45 px`), blank photo-like subpanels, and reject high-glyph-density regions (chemical structures, reaction schemes, legends via small-mark density per $100 \times 100\text{ px}$). Plots match ONLY against plots (`MIN_INL = 25`, `MIN_XSPREAD = 90 px`, full independent-$x/y$ affine RANSAC).
4. **16th-Nearest-Neighbor Crowd Ratio (`d < 0.7 * d_16`) Instead of Lowe's 2-NN Ratio:**
   - Standard Lowe 2-NN ratio fails whenever an image is recycled across $\ge 3$ papers (two true near-duplicates destroy the 1st/2nd ratio).
   - Comparing top-4 cross-paper matches against the **16th nearest neighbor** (`d[:, :4] < 0.7 * d[:, 16]`) recovers multi-paper reuse while still rejecting ubiquitous boilerplate (publisher logos, CC badges, journal headers).
   - Scales cleanly beyond `6M` descriptors per channel via GPU spherical k-means IVF (`NCELL = 4096, NPROBE = 2`).
5. **High-Pass NCC Verification with Shifted Null Control:**
   - Geometric verification: RANSAC affine (`reproj <= 4 px`, $\ge 15$ photo / $\ge 25$ plot inliers, $\ge 60\text{ px}$ extent in both axes, scale $[0.2\times, 5\times]$, $\det > 0$ since mirroring is explicit).
   - Pixel verification on originals: refine alignment with ECC, compute high-pass normalized cross-correlation (original minus Gaussian blur at $\sigma = 2$ and $4\text{ px}$) over overlap, and compare against a **spatially shifted control** (true reuse $\approx 0.5\text{–}1.0$, shifted control $\approx 0.0$). Emit A | B | green-magenta overlay evidence packet.

---

## 3. Slice D Governance Alignment (`audit_playbook.md`)

Key epistemic principles reinforcing `nomad_science`'s `EpistemicClass` and due-process boundaries:
- **Flags $\ne$ Findings:** keep automated flag, verifier-confirmed, and human-adjudicated states strictly distinct.
- **Blind the Verifier:** strip retraction banners, filenames, and author identity before any LLM/VLM review pass; log whether the model recognizes the paper.
- **Bidirectional Error Symmetry:** check errors that understate results just as aggressively as errors that overstate them.
- **Neutral Document-Only Reporting:** report what published documents and pixels show; never assert intent or misconduct.

---

## 4. Ecosystem Directory Notes (`science.caseyhandmer.com/error-detection/`)

Audited Casey Handmer's 38-entry landscape directory (checked `2026-12-10`) against our existing 6-lane Frumentarii inventory. Almost all core statistical/text/image/retraction pillars (`Retraction Watch`, `Hijacked Journal Checker`, `PPS`, `scrutiny`, `statcheck`, `rSPRITE`, `ERROR`, `Black Spatula`) were already captured; notable additions worth tracking for calibration, cross-checking, and future Slice C/D integration:

- **Evidence Guide (`https://evidence.guide/`, Robyn Dawes Institute):** Open registry & API of post-publication checks (citation audits, stat recalculations, image checks, computational reruns) — valuable ground-truth & deduplication feed alongside PubPeer / Retraction Watch.
- **Scienceverse `MetaCheck` (`https://scienceverse.github.io/metacheck/`):** Open-source modular screener (statistical reporting, retracted references, code reproducibility).
- **The Metascience Observatory (`https://metascienceobservatory.org/`, Dan Elton):** Open-source toolkit (30+ statistical/data anomaly checks + `metascience-observatory-rng-detector` referenced in `figure-screen/seeded_rng.py`) and replication dataset.
- **Publicity / Listing Hook:** Once `nomad_science` + `bonfireofthevanities.org` publish verified dossiers, `science.caseyhandmer.com/error-detection/` maintains an open submission form for error-detection tools and databases.
