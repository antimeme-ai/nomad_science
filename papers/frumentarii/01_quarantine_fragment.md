# Lane 1 Quarantine Fragment (`01_`: Statistical Forensics & Numerical Integrity)

Acquisition date: `2026-12-13`  
Total quarantined repositories (Lane 1): **7**  
Nested `.git` / `.DS_Store` verification: **0 remaining** across all 7 trees.

## Tree Hash Formula

All post-strip tree SHA-256 digests below are computed deterministically with Python (`os.walk` with sorted `dirnames` and `filenames`, POSIX relative paths):

```python
import hashlib, os

def tree_sha256(root):
    h = hashlib.sha256()
    files = total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            data = os.readlink(full).encode("utf-8") if os.path.islink(full) else open(full, "rb").read()
            rel = os.path.relpath(full, root).replace(os.sep, "/").encode("utf-8")
            h.update(rel + b"\0" + hashlib.sha256(data).digest())
            files += 1
            total_bytes += len(data)
    return h.hexdigest(), files, total_bytes
```

---

## Summary Table

| Directory | Upstream Repository | Version | Pinned Commit SHA | License | Files | Bytes | Post-Strip Tree SHA-256 |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| `quarantine/scrutiny` | `lhdjung/scrutiny` | `1.0.0` | `58f69dcb414e8b3084ae79aade4a5888459317f8` | MIT | 307 | 2,746,316 | `4b0629e3767ba1c58ce9f1f5563d9b83a758b8df899ee329e56f32dfef092bed` |
| `quarantine/unsum` | `lhdjung/unsum` | `0.3.0` | `012b92faa9c576dd882a03accf3b0fb1f4eecd43` | MIT | 118 | 684,575 | `7ac3c11f58b2fc7aba7f543c569b2a1299ee55494f65e0b91ed08fa4bf99470d` |
| `quarantine/statcheck` | `MicheleNuijten/statcheck` | `1.6.1.9000` | `1088bb199331145c4eaa4cbdb14e79ba02bafa92` | GPL-3 | 91 | 1,871,197 | `3fd706551cd8e44bb7a100090bfd4383e2a804b06e4f3b95a541791db0db61e8` |
| `quarantine/JATSdecoder` | `ingmarboeschen/JATSdecoder` | `1.3.1` | `5093f85c0f562ffc62929f79479ad05b7333b16b` | GPL-3 | 105 | 1,616,886 | `16932a1fcc6f0dcbcffecc4abd8ccdbf94e737f4e7d0c750a68bea4c631ff74f` |
| `quarantine/rsprite2` | `LukasWallrich/rsprite2` | `0.2.1.9002` | `78231f75751eb5f34cd53f5d8391a4baf7b2cb3b` | MIT | 45 | 302,809 | `37711b207b619ddcf9a2af894fda61fe260b25fe18b346c9c344f522e2f6f794` |
| `quarantine/reappraised` | `cran/reappraised` | `0.2` | `9edf826240afb0dfe4619c8982cf1aee7cca6cfe` | MIT | 48 | 1,090,087 | `5ef0d78f1102f31364026421522e2b11cd42f3b6a66c4d7ab3702b25fb99e6e9` |
| `quarantine/strait` | `ianhussey/strait` | `0.5.0` | `f805fbe7b26b13cd46d6ad13fac5c2aaacd3071f` | MIT | 162 | 17,651,588 | `8ac8052dd8d8f98dd75c60fc86a2f27323d7acdcde86b08658588bcbcee2de51` |

---

## Detailed Provenance & Engineering Notes

### 1. `scrutiny`
- **Source URL:** `https://github.com/lhdjung/scrutiny.git`
- **Author / Org:** Lukas Jung (`lhdjung`), with contributors Aurélien Allard and Nicolas Roman Posner
- **Default Branch / Pinned Commit SHA:** `main` / `58f69dcb414e8b3084ae79aade4a5888459317f8` (commit date `2026-11-11 10:50:33 +0000`, version `1.0.0`)
- **Acquisition Date:** `2026-12-13`
- **License:** MIT (`MIT + file LICENSE`, `LICENSE.md`)
- **Post-Strip Integrity:** Tree SHA-256 `4b0629e3767ba1c58ce9f1f5563d9b83a758b8df899ee329e56f32dfef092bed` | 307 files | 2,746,316 bytes
- **Role in `nomad_science`:** Primary algorithmic and oracle reference for exact-arithmetic GRIM, GRIMMER, DEBIT, duplicate-value auditing, rounding-rule inversion, and three-valued (`consistent` / `inconsistent` / `undecidable`) decision semantics.
- **Key Code & Oracle Findings:**
  - `R/exact-arithmetic.R` implements Dekker (1971) two-product splitting (`2^27 + 1`) and base-`2^24` arbitrary-precision integers to avoid IEEE-754 `2^53` boundary failures without tolerance hacks.
  - `R/grim.R`, `R/grimmer.R`, `R/grimmer-sum-squares.R`, and `R/debit.R` eliminate floating-point tolerances via exact rational rounding bounds (`roundwork::sum_range()`, `roundwork::bound_numerators()`), shift candidate sums by `q = s %/% n` to bound magnitude, support `sd_sample`, `sd_pop`, `sd_sample_or_pop`, and `se`, and decide exact attainability for `n < 5` using number theory (squares for `n = 2`, Loeschian numbers `x^2 + xy + y^2` for `n = 3`, Legendre's three-square theorem for `n = 4`).
  - `R/grim.R` forces explicit `digits_x`, `items_averaged`, and `data_type` parameters (no silent defaults) and defaults to `rounding = "up_or_down"` so SPSS/Excel half-away-from-zero and R/Python half-to-even ties never trigger false positives.
  - `tests/testthat/test-grim-oracle.R`, `test-mapper-oracle.R`, and `test-grimmer.R` (63 KB) implement brute-force forward-rounding model oracles across 15 rounding conventions.
- **Restore Command:**
  ```sh
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/lhdjung/scrutiny.git quarantine/scrutiny \
    && git -C quarantine/scrutiny checkout 58f69dcb414e8b3084ae79aade4a5888459317f8 \
    && find quarantine/scrutiny \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 2. `unsum`
- **Source URL:** `https://github.com/lhdjung/unsum.git`
- **Author / Org:** Lukas Jung (`lhdjung`) and Nathanael Larigaldie
- **Default Branch / Pinned Commit SHA:** `master` / `012b92faa9c576dd882a03accf3b0fb1f4eecd43` (commit date `2026-11-27 11:02:03 +0100`, version `0.3.0`)
- **Acquisition Date:** `2026-12-13`
- **License:** MIT (`MIT + file LICENSE`, `LICENSE.md`)
- **Post-Strip Integrity:** Tree SHA-256 `7ac3c11f58b2fc7aba7f543c569b2a1299ee55494f65e0b91ed08fa4bf99470d` | 118 files | 684,575 bytes
- **Role in `nomad_science`:** Reference architecture for exhaustive raw-sample reconstruction (CLOSURE — *Complete Listing of Original Samples of Underlying Raw Evidence*), Rust-backed streaming Parquet execution, Popoviciu Horns index (`h`) polarization scoring, and modality-shape classification (`can_be_unimodal`, `can_be_multimodal`, `j_shape_low`, `j_shape_high`).
- **Key Code & Oracle Findings:**
  - `src/rust/Cargo.toml` and `src/rust/src/lib.rs` show the FFI contract to `closure-core` (`closure_count`, `closure_count_details`, `closure_parallel`, `closure_parallel_streaming`, `sprite_parallel`), representing each reconstructed sample compactly as a `k`-bin frequency count vector rather than an `N`-element vector, with streaming Parquet batch writers for large solution spaces.
  - `R/horns.R` formalizes Heathers' "horns of no confidence" via Popoviciu's (1935) maximum-variance normalization $h = 4\sum f_i(i - \bar{s})^2 / (k-1)^2$ and closed-form uniform reference $h_u = (k+1)/(3(k-1))$.
  - `R/compare-sprite-closure.R` and `tests/testthat/test-count.R`, `test-generate.R`, `test-horns.R`, `test-regressions.R` cross-check exact counts, modality shapes, and SPRITE vs CLOSURE runtime/coverage ratios.
- **Restore Command:**
  ```sh
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/lhdjung/unsum.git quarantine/unsum \
    && git -C quarantine/unsum checkout 012b92faa9c576dd882a03accf3b0fb1f4eecd43 \
    && find quarantine/unsum \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 3. `statcheck`
- **Source URL:** `https://github.com/MicheleNuijten/statcheck.git`
- **Author / Org:** Michèle B. Nuijten and Sacha Epskamp (Tilburg University / UvA), with contributors Willem Sleegers, Chris Hartgerink, Steve Haroz, et al.
- **Default Branch / Pinned Commit SHA:** `master` / `1088bb199331145c4eaa4cbdb14e79ba02bafa92` (commit date `2026-10-29 14:56:08 +0100`, version `1.6.1.9000`)
- **Acquisition Date:** `2026-12-13`
- **License:** GPL-3 (`DESCRIPTION`)
- **Post-Strip Integrity:** Tree SHA-256 `3fd706551cd8e44bb7a100090bfd4383e2a804b06e4f3b95a541791db0db61e8` | 91 files | 1,871,197 bytes
- **Role in `nomad_science`:** Baseline reference for APA NHST extraction, `p`-value recomputation, decision-error classification, and — critically — concrete fault anatomy of regex-based extractors and naive rounding intervals.
- **Key Code & Oracle Findings:**
  - `R/regex.R` exposes fragile extraction heuristics: `RGX_CHI2` matches any non-`[trFzZQWnD ]` character before `(df)` (false-mapping unrelated single-letter stats to $\chi^2$), and lines 105–119 apply brittle journal-specific PDF encoding substitutions (`b` $\to$ `<`, `N` $\to$ `>`, `p` $\to$ `=`).
  - `R/error_test.R` + `R/compute_p.R` contain a subtle zero-crossing interval bug: for `test_stat = 0.0` (`test_dec = 1`), `low_stat = -0.05` is passed to `pt(-abs(low_stat), df)`, computing $2\Phi_t(-0.05) < 1.0$ instead of $1.0$. It also omits rounding uncertainty on fractional `df` (Welch / Greenhouse-Geisser), uses R's round-to-even `round()` rather than conservative tie-inclusive bounds, and ignores multiple-testing adjustments.
  - `R/extract_1tail.R` + `R/process_stats.R` apply a document-global keyword check (`one.?sided|one.?tailed|directional`) that silently downgrades any two-tailed error in a paper mentioning "directional" anywhere in the prose if the halved `p` happens to match.
  - `tests/testthat/test-error.R`, `test-decisionerror.R`, and per-statistic extractor tests provide concrete regression fixtures for `<`, `>`, `=`, `ns`, negative stats, and `p = .000`.
- **Restore Command:**
  ```sh
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/MicheleNuijten/statcheck.git quarantine/statcheck \
    && git -C quarantine/statcheck checkout 1088bb199331145c4eaa4cbdb14e79ba02bafa92 \
    && find quarantine/statcheck \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 4. `JATSdecoder`
- **Source URL:** `https://github.com/ingmarboeschen/JATSdecoder.git`
- **Author / Org:** Ingmar Böschen (University of Hamburg)
- **Default Branch / Pinned Commit SHA:** `main` / `5093f85c0f562ffc62929f79479ad05b7333b16b` (commit date `2026-12-04 11:25:18 +0100`, version `1.3.1`)
- **Acquisition Date:** `2026-12-13`
- **License:** GPL-3 (`LICENSE`, `DESCRIPTION`)
- **Post-Strip Integrity:** Tree SHA-256 `16932a1fcc6f0dcbcffecc4abd8ccdbf94e737f4e7d0c750a68bea4c631ff74f` | 105 files | 1,616,886 bytes
- **Role in `nomad_science`:** Reference for NISO-JATS XML sectioned extraction, non-APA statistical reporting coverage ($t$, $F$, $r$, $R^2$, $\chi^2$, $Z$, $Q$, $U$, $H$, $d$, $\eta^2$, $\text{OR}$, $\text{RR}$, $\text{BF}_{10}$, $\beta/\text{SE} \to Z_{\text{est}}$), and study-level contextual metadata extraction (`alpha`, multiple-comparison corrections, test direction, sample size).
- **Key Code & Oracle Findings:**
  - `R/character_standardStats.R` (1,426 lines) handles non-APA idioms `statcheck` misses (intervening effect sizes, `<=`/`>=`, square brackets, `df=` outside parentheses, scientific notation `10^-x`, percentages, coded `p` thresholds, and optional `beta/SE` Wald $Z$ estimation), plus contextual extractors (`character_get.multi.comparison.R`, `character_get.alpha.error.R`, `character_get.test.direction.R`).
  - `R/helper_Pcheck.R` uses a flat `criticalDif = 0.02` absolute tolerance on point recalculated `p` rather than exact test-statistic rounding-interval propagation — meaning small test-statistic rounding at low precision can create false flags while tight errors below `0.02` go unflagged unless crossing `alpha`.
  - Contains **no `tests/` directory** (zero automated unit tests in repo); validation relies solely on external benchmark scripts in published papers.
- **Restore Command:**
  ```sh
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/ingmarboeschen/JATSdecoder.git quarantine/JATSdecoder \
    && git -C quarantine/JATSdecoder checkout 5093f85c0f562ffc62929f79479ad05b7333b16b \
    && find quarantine/JATSdecoder \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 5. `rsprite2`
- **Source URL:** `https://github.com/LukasWallrich/rsprite2.git`
- **Author / Org:** Lukas Wallrich (Birkbeck, University of London), with contributors Aurélien Allard and Lukas Jung
- **Default Branch / Pinned Commit SHA:** `master` / `78231f75751eb5f34cd53f5d8391a4baf7b2cb3b` (commit date `2026-09-09 23:29:59 +0100`, version `0.2.1.9002`)
- **Acquisition Date:** `2026-12-13`
- **License:** MIT (`MIT + file LICENSE`, `LICENSE.md`)
- **Post-Strip Integrity:** Tree SHA-256 `37711b207b619ddcf9a2af894fda61fe260b25fe18b346c9c344f522e2f6f794` | 45 files | 302,809 bytes
- **Role in `nomad_science`:** Reference implementation of stochastic SPRITE reconstruction with frequency restrictions (`restrictions_exact`, `restrictions_minimum = "range"`) and multi-item Likert lattice support (`n_items`), useful as a fast witness finder when $N$ or scale width exceeds CLOSURE's exhaustive budget.
- **Key Code & Oracle Findings:**
  - `R/core-functions.R` gates SPRITE behind `GRIM_test()`, `GRIMMER_test()`, and `.sd_limits()`, then initializes a random vector matching mean and applies mean-preserving delta shifts (`.shift_values()`) up to `maxLoops` iterations. Explicitly documents that stochastic search failure does **not** prove impossibility and sample frequencies are non-uniform.
  - `R/statistical-helpers.R` uses floating-point `.rounding_compatible()` with `rSprite.dust` tolerance rather than exact rational bounds, and caps candidate integer enumeration at `1e6`.
  - `tests/testthat/test-reconstruction-audit.R` and `test-statistical-regressions.R` enforce strict reconstruction invariants (`.valid_reconstruction()`, RNG state restoration, large-offset lattice precision at `1e6`, restricted multi-item shift invariants).
- **Restore Command:**
  ```sh
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/LukasWallrich/rsprite2.git quarantine/rsprite2 \
    && git -C quarantine/rsprite2 checkout 78231f75751eb5f34cd53f5d8391a4baf7b2cb3b \
    && find quarantine/rsprite2 \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 6. `reappraised`
- **Source URL:** `https://github.com/cran/reappraised.git` (CRAN mirror of Mark Bolland's package)
- **Author / Org:** Mark J. Bolland (University of Auckland), implementing methods by Bolland, Gamble, Avenell, Grey, Lumley, Cooper, and Carlisle
- **Default Branch / Pinned Commit SHA:** `main` / `9edf826240afb0dfe4619c8982cf1aee7cca6cfe` (commit date `2026-03-05 04:20:02 +0000`, version `0.2`)
- **Acquisition Date:** `2026-12-13`
- **License:** MIT (`MIT + file LICENSE`)
- **Post-Strip Integrity:** Tree SHA-256 `5ef0d78f1102f31364026421522e2b11cd42f3b6a66c4d7ab3702b25fb99e6e9` | 48 files | 1,090,087 bytes
- **Role in `nomad_science`:** Reference implementation of RCT Table-1 / multi-trial publication integrity statistics: Carlisle Monte Carlo baseline ANOVA + Stouffer studywise combination, continuous & categorical baseline `p`-value uniformity, exact corner-enumeration `p`-value bounds for equal and Welch unequal-variance ANOVA, simple & block randomization arm-size differences, cross-arm/cross-cohort identical mean/SD matching rates, and terminal-digit distributions.
- **Key Code & Oracle Findings:**
  - `R/carlisle_anova.R` + `R/helper_fns.R::anova_calc()` simulate `sims` trials by drawing `popmeans ~ N(study.mean, study.sem)` and per-arm individual observations rounded to `dec` decimal places, computing mid-`p` values, clamping `0` and `1` to `1/(2*sims)` / `1 - 1/(2*sims)` before Stouffer $Z$-combination.
  - `R/helper_fns.R::ms()` enumerates all $2^k \times 2^k = 4^k$ rounding corners of group means and SDs to bound both equal-variance $F$ and Welch unequal-variance $F$ `p`-values — exact for small $k$, but exponential in arm count $k$ and omits interior extrema when arm means overlap!
  - `R/helper_fns.R::ref_pub_data()` embeds Carlisle's 3,585-trial empirical baseline matching-rate reference table stratified by 1–5 significant digits (e.g., matching both mean and SD across 2 arms occurs in 5.1% overall, 0.2% at 3 sig figs, 0.0% at 4+ sig figs).
  - `R/simple_rand.R` computes exact binomial (simple randomization) and hypergeometric (known final block size) expected arm-size difference distributions.
  - `R/final_digit.R` extracts terminal digits with explicit `dp` trailing-zero restoration (preventing Excel/R zero-stripping bias).
  - Contains **no `tests/` directory** (zero automated unit tests); relies on bundled example datasets (`SI_pvals_cont`, `SI_cat`, `SI_cohort`).
- **Restore Command:**
  ```sh
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/cran/reappraised.git quarantine/reappraised \
    && git -C quarantine/reappraised checkout 9edf826240afb0dfe4619c8982cf1aee7cca6cfe \
    && find quarantine/reappraised \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```

### 7. `strait`
- **Source URL:** `https://github.com/ianhussey/strait.git` (evolved from TIDES)
- **Author / Org:** Ian Hussey (University of Bern), with contributors Lukas Jung and Jamie Cummins
- **Default Branch / Pinned Commit SHA:** `main` / `f805fbe7b26b13cd46d6ad13fac5c2aaacd3071f` (commit date `2026-11-23 23:52:58 +0100`, version `0.5.0`)
- **Acquisition Date:** `2026-12-13`
- **License:** MIT (`MIT + file LICENSE`, `LICENSE.md`)
- **Post-Strip Integrity:** Tree SHA-256 `8ac8052dd8d8f98dd75c60fc86a2f27323d7acdcde86b08658588bcbcee2de51` | 162 files | 17,651,588 bytes
- **Role in `nomad_science`:** Bleeding-edge (late 2026) mathematical reference for bounded/truncated-scale consistency (`BRIM`, `BRIMMER`, `BRIMMEST`), Cronbach's $\alpha$ Gini-envelope SD floors, and an exact polynomial/analytic decider (`certify_analytic`) for bounded integer sum-of-squares attainability that closes the GRIMMER blind spot without enumerating all samples.
- **Key Code & Oracle Findings:**
  - `R/sd_bounds.R` + `R/brimmer.R` compute closed-form sharp SD envelopes `[min_sd, max_sd]` under logical bounds `[l, u]`, attained observed extremes `[a, b]` (one-pin / two-pin floors), granularity (`continuous`, `integer`, `quasiinteger`), scoring (`singleitem`, `sumscored`, `meanscored`), and reported Cronbach's $\alpha$ (Gini-envelope lower bound proving SD > 0 even at integer means).
  - `R/certify-analytic.R` implements **demotion decomposition** (`hit_deficit()`): gaps in the attainable sum-of-squares spectrum $A(S; W, n) = \{\sum y_i^2 : y_i \in [0, W] \cap \mathbb{Z}, \sum y_i = S\}$ are confined to a thin self-similar zone below the Structure-S maximum $Q_{\max} = aW^2 + b^2$. Combining greedy `witness_search()` in the dense lower zone with complete demotion recursion near the ceiling yields a **total** (`TRUE`/`FALSE`, never `NA`) exact certificate catching "phantom" `(mean, SD)` tuples that pass GRIM, GRIMMER, and continuous bounds yet have zero bounded integer solutions (e.g., `l=1, u=7, n=25, mean=4.00, sd=2.94`).
  - `tests/testthat/test-certify-analytic.R` and `test-alpha-floor.R` represent Tier-6/7 Blackbird oracles: brute-force enumeration of all multisets on small `(n, W)` designs, dual-engine differential testing (`engine = "both"` cross-checking `certify_analytic` against `certify_fast` / lattice routes, which actually caught a `113/25 * 100 = 451.99999999999994` float bug!), and exact rational tie tests (`n = 33017, S = 11353`).
- **Restore Command:**
  ```sh
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/ianhussey/strait.git quarantine/strait \
    && git -C quarantine/strait checkout f805fbe7b26b13cd46d6ad13fac5c2aaacd3071f \
    && find quarantine/strait \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  ```
