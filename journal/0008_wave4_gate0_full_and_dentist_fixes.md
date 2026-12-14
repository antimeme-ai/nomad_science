# Journal 0008 — Wave 4 Complete, `Gate 0-Full`, 10th-Dentist Challenger & Blocking Fixes

- **Date:** `2026-12-13`
- **Phase:** Phase 5 Complete (`v0.1.0` — Slices A & B Complete & Hardened)
- **Milestones Completed:** `M4c` (`PORT`, Interval Equal/Welch ANOVA, Studentized Carlisle-Stouffer, Terminal-Digit $\chi^2$), `M2b` (`vector` Provenance & 1D-Spectrum Bezier), `M5` (`prng` Seed Bank, Lehmer `K=7` Matcher, Precision-Gated Lattices, Streaming Sparse `.xlsx`/`.csv`), `M6b` (`ns-cli` Full Slice A+B Wiring, `rayon` 48-Core Parallelism, `Gate 0-Full`, `SELF_AUDIT.md`, `DENTIST_DISSENT.md` & Blocking Remediation)

---

## 1. Wave 4 Implementation & Adversarial Hardening

- **`M4c` (`crates/ns-audit/src/stat/{matrix_anova.rs,carlisle.rs}`):**
  - `PORT` correlation-matrix PSD verification via Dykstra-Boyle projection + independently verified `faer` SDP dual certificates ($Y \succ 0$ with scale-aware margin, diagonal `DIAG_TOL` consistency, and `faer` GEMM cubic budget).
  - Interval equal-variance & non-monotone Welch summary-ANOVA (capturing Judge 2's `s2: 0.50 -> 10.50` 10,000× counterexample, `K = 16` exact overlap-band `SSB_max`, `K <= 64` cap, non-finite/comparator/`Ns` guards).
  - Bit-reproducible BLAKE3-XOF Studentized weighted-$F$ Carlisle-Stouffer baseline test (`ClusterRCT`/stratified/non-randomized abstention, strict `AdvisoryReview` cap) and lattice-gated terminal-digit $\chi^2$ (`N = 5`, `N = 20`, and uniform experimental sweep-grid abstention).
- **`M2b` (`crates/ns-audit/src/vector/{mod.rs,profiles.rs,spectra.rs}` + `scripts/gen_vector_goldens.py`):**
  - Empirically verified golden profiles for `matplotlib`, `seaborn` (`saturation=0.75`), and `pycairo` (`uv`-generated into temp dirs; zero `.pdf` files tracked in git), post-CTM `B_extract` (`|ΔB_extract| = 0.415 bits` under metadata strip + `cm` scaling), spatial-grid `O(N)` scaling (6,000 primitives in `< 200 ms` debug), Cartesian axis-panel gating, and word-bounded analytical-spectroscopy Bezier checks with CV hysteresis & fitted-overlay exclusions.
- **`M5` (`crates/ns-audit/src/prng/{mod.rs,engines.rs,matcher.rs,xlsx.rs}` + `scripts/gen_prng_goldens.py`):**
  - 75 bit-exact open-verifiable PRNG golden streams (`<= 2e-15` max error across Python MT19937, NumPy legacy+PCG64 Ziggurat, MATLAB uniform `seed 0 -> 5489`, R MT19937+AS241, Julia Xoshiro256++, live glibc, msvcrt, Java, Excel VBA; Tenet #2 honesty for unverified/proprietary engines).
  - Lehmer `K=7` bucket index + SNR-adaptive `r_min(ρ)` affine box solver (`0` false collisions across 10,000 random Gaussian columns at `n = 12`), primitivity- & `float32`-hardened precision-gated lattices, and hardened streaming sparse `.xlsx` (`BTreeMap`, multi-sheet duplicate target & cumulative ratio bomb caps, full `quick-xml 0.42` `GeneralRef`/`CData`/`<si/>`/row handling) + `.csv`/`.tsv` auditing.

---

## 2. `Gate 0-Full`, `SELF_AUDIT.md`, & `docs/DENTIST_DISSENT.md` Remediation

- **Live `Gate 0-Full` (107 Methodology PDFs / 2,356 Pages):** `2.45 s` cold sweep (`~960 pages/s` via `rayon`), `1.18 s` warm replay (`5,633` bit-identical `FindingId`s), `554.7 MiB` peak RSS, `0` crashes, **`0` `ToolBugFP`** in [`papers/SELF_AUDIT.md`](../papers/SELF_AUDIT.md), plus `0` `Class 0–3` flags across 10 clean non-metascience arXiv PDFs (`712 ms`) and full pass on [`scripts/dogfood_tabular_jats.sh`](../scripts/dogfood_tabular_jats.sh).
- **10th-Dentist Challenger (`docs/DENTIST_DISSENT.md`):** Independent hostile Challenger executed live counterexamples against `./target/release/nomad` and preserved un-smoothed `STANDS` / `QUALIFY` / `REVERSE` verdicts verbatim in [`docs/DENTIST_DISSENT.md`](../docs/DENTIST_DISSENT.md).
- **All 7 Blocking Dentist Defects Fixed & Regression-Tested:**
  1. `PORT` Methods-level suppression (`spearman`/`kendall`/`polychoric`/`pairwise` scanned across full document text in `ns-cli`).
  2. Undisclosed one-tailed NHST (`t`/`Z` exact one-tailed match including opposite-tail negative `t`) downgraded from `Class 1 ExactMathImpossibility` to `EpistemicClass::AdvisoryReview` (`OneTailedAmbiguity`), keeping true two-tailed+one-tailed impossibilities at `Class 1`.
  3. `.xlsx` filename simulation-label propagation (`audit_xlsx_bytes_with_simulation_label` in `ns-audit::prng` + `ns-cli`, eliminating `simulation_benchmark.xlsx` `--public-only` leak).
  4. Symlink DAG DoS / directory escape blocked (`symlink_metadata` skip + `(dev, ino)` dedup), bounded `Read::take(MAX_INPUT_FILE_BYTES + 1)`, and `doc_id`-scoped warm-replay queries in `ns-cli`.
  5. Fail-fast non-zero exit on nonexistent or corrupt explicit `--registry-dir`.
  6. `Carlisle-Stouffer` CLI gating: default `DESIGN_FLAG_NON_RANDOMIZED` unless positively confirmed RCT without observational negation, require positive Table 1/baseline cues excluding outcome tables, and fix the 32 KiB UTF-8 byte-slice truncation bug.
  7. `Class 6` 100%-FP elimination: `cmap_digit_tamper` restricted to non-subsetted standard-encoding ASCII digit remaps, dvips/Type3 `FontMatrix` & rendered visual height fix in `pdf_stream`/`phantom_lint` (`06_marsaglia_tsang_2000_ziggurat.pdf`: `1,546 -> 0` `tiny_font` FPs), Cartesian axis-panel gate + word-bounded analytical-spectroscopy cues in `vector/{mod.rs,spectra.rs}`, and arithmetic sweep-grid gate in `carlisle.rs::check_terminal_digits`.

---

## 3. Final Verification

- **Workspace Tests:** **188 / 188 passed** (`0` failed) across all 4 crates (`ns-core`, `ns-ingest`, `ns-audit`, `ns-cli`).
- **Clippy:** `cargo clippy --workspace --all-targets -- -D warnings` — **0 warnings, 0 errors**.
- **Release Binary:** `./target/release/nomad` built cleanly and verified.
- **OPSEC & Licenses:** `301/301` permissive crates, `0` `/home/...` paths, `0` tracked PDFs/databases/quarantine/context artifacts.
