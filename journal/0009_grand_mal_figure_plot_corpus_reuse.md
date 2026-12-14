# Journal 0009 — Slice C: Grand Mal Figure, Plot, Raster & Corpus-Wide Reuse Superset

- **Date:** `2026-12-13`
- **Scope:** Implemented the full pure-Rust figure/plot/raster/corpus-wide reuse forensics superset (`DetectorId 603..=606` and `700..=706`), embedded PDF raster extraction via `hayro-interpret`, precision guards from real-world corpus testing, and full `nomad` CLI integration.

---

## 1. Pillar 1 — Vector Plot Reuse & Chart Geometry Forensics (`ns-audit::vector::reuse_and_charts`)

Added four locked numeric `DetectorId`s strictly under `EpistemicClass::AdvisoryReview` plus corpus-exportable signatures (`VectorCurveSignature`, `VectorScatterSignature`):

- **`DETECTOR_VECTOR_CURVE_REUSE (603)` (`b"VCRV"`):** Chains same-stroke `PRIM_LINE`/`PRIM_PATH` segments inside verified plot panels, filters trivial straight lines and simple quadratics (`>= 10` vertices, `>= 3` turning points, linear/quadratic residual gates), resamples by arc-length to 64 points in `[0, 1]^2`, computes 4 overlapping quantized LSH band hashes, and verifies normal / horizontal-mirror / vertical-flip matches under exact independent-`(x, y)` OLS affine alignment (`R^2 >= 0.999`, `max_err <= 0.012`).
- **`DETECTOR_VECTOR_SCATTER_REUSE (604)` (`b"VSCT"`):** Extracts non-grid, non-collinear scatter clouds (`>= 12` markers), canonicalizes to sorted normalized coordinates + 16-quantile fingerprint, and verifies exact and outlier-dropped subset reuse (`|n_a - n_b| <= 4`, `>= 85%` inliers, bidirectional RMSE `<= 0.008`).
- **`DETECTOR_VECTOR_ERRORBAR_ANOMALY (605)` (`b"VERR"`):** Detects (1) `>= 6` identical-length error bars (`<= 0.15 pt`, `cv < 0.005`) spanning varied bar heights (excluding fixed-percentage bars) and (2) error bars breaching `> 4 pt` below a verified zero-anchored non-negative y-axis baseline.
- **`DETECTOR_VECTOR_BAR_HEIGHT_MISMATCH (606)` (`b"VBAR"`):** Calibrates left-edge numeric y-axis ticks (`>= 3` ticks, `R^2 >= 0.999`), checks bar-top numeric labels against axis-calibrated bar heights (`> 8%` full-scale disagreement), and flags `> 103%` overflow on explicit `0..100%` axes.

## 2. Pillar 2 — Pure-Rust Embedded PDF Raster Extractor (`ns-ingest::raster_extract`)

- Decodes embedded `/XObject /Image` rasters inside `hayro-interpret`'s `Device::draw_image` via `RasterImage::with_rgba` with zero new external crates (`extract_rasters: true`, `max_raster_side: 768`, `max_rasters_per_doc: 128`, `max_raster_bytes_per_doc: 32 MiB`).
- Converts RGB/Luma (compositing alpha over white) with anti-aliased box-area downscaling, runs Handmer's `photo_like` texture classifier, filters tiny icons and recurring page-header/banner logos (`>= 3` identical page boxes), and parses raw `/DCTDecode` JPEG markers (`DQT` table hash + estimated IJG luma quality, `APP13` Photoshop/8BIM, `APP14` Adobe, `APP1`/`COM` editor tags) with strict bounds checks.

## 3. Pillar 3 — Pure-Rust Raster Image & Plot Forensics (`ns-audit::raster`)

Added five locked numeric `DetectorId`s (`700..=704`) with zero `unsafe`, zero panics, and zero external CV dependencies:

- **`DETECTOR_RASTER_PANEL_DUPLICATION (700)` (`b"RPAN"`):** Recursive depth-4 white/black blank-gutter panel segmentation + aspect-free `32×32` normalized patch & 4-view 64-bit DCT pHash matching across all 8 D4 symmetries × normal/contrast-inverted polarity, gated by high-pass NCC (`>= 0.55`) and `(±4, ±4)` shifted-null margin (`>= 0.30`).
- **`DETECTOR_RASTER_COPY_MOVE_CLONE (701)` (`b"RCLN"`):** Multi-scale Gaussian pyramid + Shi-Tomasi NMS keypoints gated strictly to `photo_like` neighborhoods, 36-bin dominant orientation + 64-dim RootSIFT-style descriptors across 4 views (`orig`, `flipH`, `invert`, `flipH+invert`), Lowe 2-NN matching, deterministic BLAKE3-seeded 2D Affine RANSAC (up to 4 peeled relations), periodic-lattice suppression, and 128-point high-pass pixel NCC shifted-null verification (`hp_ncc >= 0.40`, margin `>= 0.25`).
- **`DETECTOR_RASTER_SPLICE_SEAM (702)` (`b"RSPL"`):** Interior vertical/horizontal Western-blot/gel median-jump splice seam detector (`z >= 10.0`, `J >= 12.0`, same-sign row agreement `>= 0.70`, textured flanking strips) + interior flat-fill whiteout/eraser patch detector (`>= 20×20 px` surrounded on all 4 sides by noisy photo texture).
- **`DETECTOR_RASTER_PLOT_CURVE_REUSE (703)` (`b"RPLT"`):** Non-photo rasterized-plot curve-ink extractor (morphological H/V axis/gridline removal, 8-CC curve filtering with grid-crossing bridge, glyph-density guard against chemical structures/legends, upright RootSIFT on curve ink, independent-`(x, y)` scale/shift RANSAC).
- **`DETECTOR_RASTER_EDIT_ARTIFACT (704)` (`b"RJPG"`):** JPEG `8×8` block-grid phase misalignment detector (`64×64` sub-blocks vs global `(0, 0)` grid) + editor-tag (`Photoshop/8BIM/GIMP`) combined with Donoho-MAD `32×32` local noise-variance outlier (`>= 5.0×`).

## 4. Pillar 4 — Corpus-Wide Figure, Plot & Numeric Table Reuse (`ns-audit::corpus_reuse`)

Added two locked numeric `DetectorId`s (`705..=706`) and wired all 5 cross-document LSH matchers under `ScopeKind::Collection`:

- **Preprint/Version Deduplication Guard:** 4-word `xxh3_64` title/abstract shingle Jaccard filter (`>= 0.40`) skips same-paper preprint/published pairs.
- **Cross-Paper Matchers:** LSH-bucketed vector curve (`603`, `b"CCRV"`), vector scatter (`604`, `b"CSCT"`), exact/pHash/4-view raster panel (`700`, `b"CPAN"`, dropping ubiquitous `> 12`-doc logos), partial-crop keypoint reuse (`DETECTOR_RASTER_CROSS_PAPER_PARTIAL = 705`, `b"CKPT"`, separate photo/plot channels with 16th-NN crowd ratio + 2D Affine RANSAC), and exact + positive-affine numeric table-column reuse (`DETECTOR_DATA_TABLE_REUSE = 706`, `b"CTBL"`, dropping `> 6`-doc ubiquitous benchmark leaderboard columns).

## 5. Precision Polish & CLI Wiring

- **ICLAC 2-Letter Chemical Guard (`ns-audit::text::lexicon`):** Skips `<= 2`-letter cell-line symbols preceded by `%` or followed by digits/subscripts (`5% CO2`, `CO 2`, `CO₂`).
- **One-Sided $\chi^2(df=1)$ Guard (`ns-audit::stat::nhst`):** Accepts `p_two_sided / 2` for explicitly declared one-sided `Chi2(df=1)` proportion tests.
- **NHST Range Expression Guard (`ns-ingest::nhst_ast`):** Rejects hyphen/dash ranges (`r = 0.52–0.88`) from parsing as out-of-domain single correlations.
- **CLI Integration (`ns-cli`):** Added `--no-raster` and `--no-corpus-reuse` opt-out flags (both enabled by default), parallel per-doc raster & reuse signature extraction, warm-replay parity, post-scan corpus reuse pass, witness decoders for all 11 new detectors (`603..=606`, `700..=706`), and end-to-end CLI direct-oracle tests.

## 6. Verification

- `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings**.
- `cargo test --workspace`: **215 passed, 0 failed** (`ns-core`: 7, `ns-ingest`: 52, `ns-audit`: 140, `ns-cli`: 16).
- `cargo build --release --bin nomad`: clean release build verified.
