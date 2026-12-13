# Frumentarius Lane 3 — Quarantine Manifest Fragment

**Lane:** `03_` (Visual, Image, Plot, Spectra & Domain-Specific Artifact Forensics)
**Acquisition Date:** `2026-12-13`
**Policy Reminder:** All directories below reside under gitignored `quarantine/` with `.git` and `.DS_Store` stripped (verified `0` nested `.git` entries remaining). Reference code is strictly for study, algorithm inspection, and oracle cross-checking — never shipped in `nomad_science`.

Tree hashes are computed deterministically post-strip via sorted `os.walk` feeding `relpath_posix_utf8 + b"\0" + sha256(file_bytes).digest()` into a single `SHA-256` digest.

---

## Summary Table

| Directory | Upstream Repo | Pinned Commit SHA | License | Files | Bytes | Post-Strip Tree SHA-256 |
| :--- | :--- | :--- | :--- | ---: | ---: | :--- |
| `quarantine/rsiil` | `phillipecardenuto/rsiil` | `e918fc72e19efac55d911dfb61e3beba3bdc55e8` | MIT (code) / CC-BY-4.0 (dataset) | 696 | 51,200,048 | `86a720f4d36a1ef0ff8557897967dcae4ec3f9900b61fa5e7e3184b28d5ebd80` |
| `quarantine/sherloq` | `GuidoBartoli/sherloq` | `3fe95fcb56037e47e2eefbc2d3785804a31a74f5` | GPL-3.0 | 1,541 | 273,508,177 | `955b603428555bac7831f218197148cb1f44ed207fc607ad24986f5d5649d374` |
| `quarantine/trufor` | `grip-unina/TruFor` | `ae54475df6f41a491d7615100feb19263dec13f7` | GRIP-UNINA Non-Commercial Research | 116 | 213,944,694 | `0d7189c1e0046c9682961b1d9d9e622995dccb2cc88fc0d38a12857e255c1900` |
| `quarantine/ai-wblots-detector` | `phillipecardenuto/ai-wblots-detector` | `e9c20d209d257df6668110c40440d8b67d9a92ed` | Unspecified (Academic Research) | 31 | 2,474,200 | `67fe5edd9565a98d33c715f292bf63cd1433ee7ebd5e94569174c3c63d56a88a` |
| `quarantine/figex2` | `Huang-AI4Medicine-Lab/FigEx2` | `d95df2078060702486285af80fb30c79d2842bd8` | Unspecified (Academic Research) | 17 | 937,943 | `4663531d4695d330132496b70c86edd8d6ef24acf829c2675d3cb3f4ffaf8d43` |
| `quarantine/exsclaim` | `MaterialEyes/exsclaim` | `003400ee7486568cd229d3ff012613baa2fa6554` | GPL-3.0 | 151 | 8,211,996 | `5a4c2183b953c68e62dea80750c15b668e7b8f3aa3f698ca4f94bccb26dc0827` |
| `quarantine/vlm-ensemble-chart` | `tberkane/vlm-ensemble-chart` | `f6efaa9f2287096b968d3d082fda33a5061fe89f` | Apache-2.0 | 30 | 176,094 | `67916fcea1fd06557588f749616f573cd0cf90b6fa6b49bfc8e07c711358585c` |

---

## Detailed Provenance & Code-Level Anatomy

### 1. `quarantine/rsiil` — Recod.ai Scientific Image Integrity Library (RSIIL)
- **URL:** `https://github.com/phillipecardenuto/rsiil.git`
- **Author / Org:** João Phillipe Cardenuto & Anderson Rocha (Recod.ai Lab, UNICAMP)
- **Pinned Commit:** `e918fc72e19efac55d911dfb61e3beba3bdc55e8` (`2025-03-27`)
- **Acquisition Date:** `2026-12-13`
- **License:** MIT License (`LICENSE`); associated RSIID dataset is CC-BY-4.0.
- **Post-Strip Integrity:** `sha256=86a720f4d36a1ef0ff8557897967dcae4ec3f9900b61fa5e7e3184b28d5ebd80`, `696` files, `51,200,048` bytes, `0` `.git` dirs.
- **Role in `nomad_science`:** Reference design for synthetic scientific forgery generation (`forgery_lib`) and pair-consistent evaluation metrics (`F1_CTP`), directly informing `nomad_science`'s direct-oracle test harness (copy-move, inter/intra-panel overlap, splicing, cleaning, retouching).
- **Key Code & Algorithm Findings:**
  - `forgery_lib/figure/compound_figure.py`, `inter_panel.py`, `intra_panel.py`: Composes realistic multi-panel figures from templates (`templates_json/`) and executes object-masked duplication, overlap, splicing, brute-force background cleaning, inpainting, and contrast/brightness/blur retouching with per-object ID ground-truth masks.
  - `evaluation/metrics.py` (`F1_CTP`): Implements **Consistent True Positive F1**, verifying that *both* the source region and its paired duplicate connected component are jointly detected under consistent pairing IDs; unpaired single-side detections are zeroed out rather than given partial credit.
  - `detection_methods/FE-CMFD-HFPM/` & `detection_methods/oversegmentation/`: Modified classical copy-move pipelines emitting unique pair IDs per matched cluster for `F1_CTP` evaluation.
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/phillipecardenuto/rsiil.git quarantine/rsiil \
    && git -C quarantine/rsiil checkout e918fc72e19efac55d911dfb61e3beba3bdc55e8 \
    && find quarantine/rsiil -name ".git" -exec rm -rf {} + \
    && find quarantine/rsiil -name ".DS_Store" -delete
  ```

### 2. `quarantine/sherloq` — Sherloq Digital Image Forensics Workbench
- **URL:** `https://github.com/GuidoBartoli/sherloq.git`
- **Author / Org:** Guido Bartoli (and contributors)
- **Pinned Commit:** `3fe95fcb56037e47e2eefbc2d3785804a31a74f5` (`2026-07-16`)
- **Acquisition Date:** `2026-12-13`
- **License:** GPL-3.0 (`LICENSE`).
- **Post-Strip Integrity:** `sha256=955b603428555bac7831f218197148cb1f44ed207fc607ad24986f5d5649d374`, `1,541` files, `273,508,177` bytes, `0` `.git` dirs.
- **Role in `nomad_science`:** Reference encyclopedia of classical pixel/DCT/noise/keypoint forensic analyzers and evidence visualization modes (`ela`, `ghostmmaps`, `prnu`, `resampling`, `wavelets`, `frequency`, `pca`, `cloning`, embedded `noiseprint` and `TruFor` wrappers).
- **Key Code & Algorithm Findings:**
  - `gui/sherloq_app/tools/tampering/cloning.py`: Uses OpenCV `BRISK`, `ORB`, or `AKAZE` (binary descriptors, `NORM_HAMMING`), caps at 30,000 keypoints, runs `BFMatcher_create(cv.NORM_HAMMING, crossCheck=True).radiusMatch(desc, desc, matching)` followed by an **O(M²) nested Python loop** comparing displacement lengths `abs(d0 - d1) <= min_dist` and k-means over displacement angles. **Critical anti-pattern observed:** `crossCheck=True` breaks on 3+ repeated clones (1-to-1 mutual matching only) and equal-length clustering fails under scaling, rotation, and reflection; `nomad_science` must use G2NN + affine/similarity/reflection RANSAC + HDBSCAN instead.
  - `gui/sherloq_app/tools/tampering/splicing.py` & `gui/noiseprint/`: Estimates JPEG quality factor (`core/jpeg.py`), computes camera-model Noiseprint residual, and runs EM post-processing (`post_em.py`) for splicing heatmaps.
  - `gui/sherloq_app/tools/jpeg/ela.py`, `ghostmmaps.py`, `quality.py`: Reference implementations of Error Level Analysis, double-JPEG ghost maps, and quantization-table extraction (useful for detecting re-saved pasted panels when PDF streams preserve raw JPEG DCT coefficients).
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/GuidoBartoli/sherloq.git quarantine/sherloq \
    && git -C quarantine/sherloq checkout 3fe95fcb56037e47e2eefbc2d3785804a31a74f5 \
    && find quarantine/sherloq -name ".git" -exec rm -rf {} + \
    && find quarantine/sherloq -name ".DS_Store" -delete
  ```

### 3. `quarantine/trufor` — TruFor (Noiseprint++ + Cross-Modal Transformer Forgery Localization)
- **URL:** `https://github.com/grip-unina/TruFor.git`
- **Author / Org:** Fabrizio Guillaro, Davide Cozzolino, Avneesh Sud, Nicholas Dufour, Luisa Verdoliva (GRIP-UNINA & Google Research)
- **Pinned Commit:** `ae54475df6f41a491d7615100feb19263dec13f7` (`2025-05-29`)
- **Acquisition Date:** `2026-12-13`
- **License:** GRIP-UNINA Non-Commercial Academic License (`TruFor_train_test/LICENSE.txt` — **strictly nonprofit/informational; commercial/industrial use prohibited**).
- **Post-Strip Integrity:** `sha256=0d7189c1e0046c9682961b1d9d9e622995dccb2cc88fc0d38a12857e255c1900`, `116` files, `213,944,694` bytes (includes tracked `mit_b2.pth` 98.9 MB backbone + COCO training manifests), `0` `.git` dirs.
- **Role in `nomad_science`:** Reference architecture for dual-stream RGB + learned noise-residual (`Noiseprint++` via `DnCNN.py`) transformer fusion (`dual_segformer.py`, `builder_np_conf.py`) and **calibrated confidence/reliability maps** (`conf_head`, `det_head`) that separate pristine low-texture regions from true tampering anomalies.
- **Key Code & Algorithm Findings:**
  - `TruFor_train_test/lib/models/cmx/builder_np_conf.py`: Modular 5-block graph (`NP++`, `backbone` [SegFormer MiT-B0..B5], `loc_head`, `conf_head`, `det_head`). `NP++` extracts a camera/processing noise residual via 17-layer DnCNN trained self-supervised on pristine images only; CMX cross-modal attention fuses RGB and `NP++` streams across 4 scales.
  - `lib/core/criterion_conf.py` & `criterion_det.py`: Trains the confidence head to predict where `loc_head` produces false alarms, and feeds both `loc_head` and `conf_head` into `det_head` to emit a single calibrated integrity score.
  - **Domain limitation verified via literature:** Performs strongly on natural-image splicing and GIMP edits (`0.975` AUC on GIMP Western blots in Manjunath 2024), but collapses on AI-inpainted Western blots (`0.490` AUC on Cleanup in Manjunath 2024) and underperforms BioTamperNet on BioFors (`0.282` vs `0.526` combined EDD pixel MCC; `0.104` vs `0.378` CSTD pixel MCC).
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/grip-unina/TruFor.git quarantine/trufor \
    && git -C quarantine/trufor checkout ae54475df6f41a491d7615100feb19263dec13f7 \
    && find quarantine/trufor -name ".git" -exec rm -rf {} + \
    && find quarantine/trufor -name ".DS_Store" -delete
  ```

### 4. `quarantine/ai-wblots-detector` — Explainable Artifacts for Synthetic Western Blot Attribution
- **URL:** `https://github.com/phillipecardenuto/ai-wblots-detector.git`
- **Author / Org:** João P. Cardenuto, Sara Mandelli, Daniel Moreira, Paolo Bestagini, Edward J. Delp, Anderson Rocha (UNICAMP / PoliMi / Loyola / Purdue)
- **Pinned Commit:** `e9c20d209d257df6668110c40440d8b67d9a92ed` (`2025-01-17`)
- **Acquisition Date:** `2026-12-13`
- **License:** No explicit `LICENSE` file in repository (treat as all-rights-reserved academic reference only).
- **Post-Strip Integrity:** `sha256=67fe5edd9565a98d33c715f292bf63cd1433ee7ebd5e94569174c3c63d56a88a`, `31` files, `2,474,200` bytes, `0` `.git` dirs.
- **Role in `nomad_science`:** Reference implementation of explainable frequency-domain (`FFT-PEAKS`, `PATCH-FFT-PEAKS`) and co-occurrence (`GLCM`, `FFT-GLCM`) residual features vs frozen foundation features (`DINOv1`, `DINOv2`, `CLIP`) for synthetic Western blot detection and generator attribution (WIFS 2024).
- **Key Code & Algorithm Findings:**
  - `code/filters.py` & `exps/extract_features.py`: Implements 7 high-pass residual extractors (`gaussian`, Mandelli cross kernel `access`, Kirchner `matthias`, `mean`, Bammey `cross`, `nlmeans`, `pmap`). **Real bug observed in reference code:** in both `code/filters.py:34` and `exps/extract_features.py:67`, `mean_filter = np.ones((3,3), dtype=np.float32) / 8; mean_filter[2, 2] = 0` zeroes corner `[2, 2]` instead of the center pixel `[1, 1]` (1-indexed vs 0-indexed bug).
  - `code/artifacts.py`: Extracts 40-D GLCM descriptors (distances `[4, 8, 16, 32]`, angles `[0, π/2]`, 5 Haralick properties) and 2D FFT peak magnitudes sampled on the `H/8 × W/8` harmonic grid (full-image and non-overlapping `64×64` averaged patch spectrum).
  - `exps/openset.py`, `closed-set.py`, `attribution.py`: Compares Random Forest / XGBoost (closed-set) vs Isolation Forest / PPCA (open-set one-class trained only on pristine blots), confirming explainable `FFT-PEAKS` beats `DINOv2`/`CLIP` under open-set unseen generators on the Mandelli 2022 + SDXL suite (while Mandelli 2025 & GAN-Blot 2026 show spectral peaks remain brittle under JPEG re-compression and controllable structure-style GAN synthesis).
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/phillipecardenuto/ai-wblots-detector.git quarantine/ai-wblots-detector \
    && git -C quarantine/ai-wblots-detector checkout e9c20d209d257df6668110c40440d8b67d9a92ed \
    && find quarantine/ai-wblots-detector -name ".git" -exec rm -rf {} + \
    && find quarantine/ai-wblots-detector -name ".DS_Store" -delete
  ```

### 5. `quarantine/figex2` — FigEx2 Visual-Conditioned Compound Figure Panel Detection
- **URL:** `https://github.com/Huang-AI4Medicine-Lab/FigEx2.git`
- **Author / Org:** Jifeng Song, Arun Das, Pan Wang, Hui Ji, Kun Zhao, Yufei Huang (University of Pittsburgh / UPMC Hillman Cancer Center)
- **Pinned Commit:** `d95df2078060702486285af80fb30c79d2842bd8` (`2026-09-06`)
- **Acquisition Date:** `2026-12-13`
- **License:** No explicit `LICENSE` file in repository (academic reference only; weights hosted separately on Hugging Face `Huang-AI4Medicine-Lab/FigEx2-8B`).
- **Post-Strip Integrity:** `sha256=4663531d4695d330132496b70c86edd8d6ef24acf829c2675d3cb3f4ffaf8d43`, `17` files, `937,943` bytes, `0` `.git` dirs.
- **Role in `nomad_science`:** 2026 state-of-the-art reference for caption-free compound figure sub-panel segmentation and panel-label extraction (solving the 16.3% missing-caption rate observed across 346,567 PMC figures).
- **Key Code & Algorithm Findings:**
  - `model/FigEx2_dab_detr.py` & `model/dab_detr/modeling_dab_detr_figex2.py`: Couples `Qwen3VLForConditionalGeneration` (LoRA-adapted 8B VLM) with a modified `DabDetrForObjectDetection` (`IDEA-Research/dab-detr-resnet-50`). The VLM emits ascending `A: <caption>` lines terminated by a dedicated `[DET]` trigger token; hidden states of the generated panel descriptions condition DAB-DETR object queries to localize up to 300 labeled panels (`0.751 mAP@0.5:0.95` on BioSci-Fig-Cap).
  - **Architectural takeaway for `nomad_science`:** Full 8B VLM + DAB-DETR inference requires an L40S/A100 GPU and is overkill for routine bulk triage; `nomad_science` should deploy a fast lightweight detector (YOLO/RT-DETR panel + label + text/graph masker) as the default Stage-1 panelizer and reserve VLM-conditioned splitting (FigEx2 pattern) for ambiguous borderless or overlapping compound figures.
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/Huang-AI4Medicine-Lab/FigEx2.git quarantine/figex2 \
    && git -C quarantine/figex2 checkout d95df2078060702486285af80fb30c79d2842bd8 \
    && find quarantine/figex2 -name ".git" -exec rm -rf {} + \
    && find quarantine/figex2 -name ".DS_Store" -delete
  ```

### 6. `quarantine/exsclaim` — EXSCLAIM! Scientific Compound Figure & Scale-Bar Separator
- **URL:** `https://github.com/MaterialEyes/exsclaim.git`
- **Author / Org:** Eric Schwenker et al. (MaterialEyes / Argonne National Laboratory / Northwestern University)
- **Pinned Commit:** `003400ee7486568cd229d3ff012613baa2fa6554` (`2022-03-26`)
- **Acquisition Date:** `2026-12-13`
- **License:** GPL-3.0 (`LICENSE`).
- **Post-Strip Integrity:** `sha256=5a4c2183b953c68e62dea80750c15b668e7b8f3aa3f698ca4f94bccb26dc0827`, `151` files, `8,211,996` bytes, `0` `.git` dirs.
- **Role in `nomad_science`:** Reference design for classical modular scientific figure parsing: sub-panel separation, **microscopy scale-bar detection**, scale-label physical-unit OCR, and panel-modality classification (TEM/SEM/optical/plot/diffraction).
- **Key Code & Algorithm Findings:**
  - `exsclaim/figure.py` & `exsclaim/figures/separator/process.py`: Runs a 5-checkpoint pipeline: (1) YOLOv3 compound subfigure detector, (2) CRNN subfigure-label text recognizer, (3) CNN subfigure modality classifier, (4) Faster-RCNN scale-bar object detector (`figures/scale/scale_bar_model.py`), and (5) CRNN + CTC scale-bar label reader (`figures/scale/ctc.py`) converting pixel bar length + numeric text (`nm`, `μm`, `mm`) into physical nm/pixel resolution.
  - **Forensic value:** Extracting physical nm/pixel scale bars alongside panel crops enables **scale-bar contradiction detection** (a staple microscopy fraud vector where an identical micrograph is reused at a claimed different magnification or with a photoshopped scale bar!) and lets the keypoint matcher mask out scale bars and panel letters before copy-move matching.
  - `exsclaim/tests/`: Includes 9 unit/accuracy test modules (`test_figure.py`, `accuarcy_test.py`) — helpful reference for panel-IoU and caption-regex test structure.
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/MaterialEyes/exsclaim.git quarantine/exsclaim \
    && git -C quarantine/exsclaim checkout 003400ee7486568cd229d3ff012613baa2fa6554 \
    && find quarantine/exsclaim -name ".git" -exec rm -rf {} + \
    && find quarantine/exsclaim -name ".DS_Store" -delete
  ```

### 7. `quarantine/vlm-ensemble-chart` — Self-Ensembling VLMs for Chart Data Extraction
- **URL:** `https://github.com/tberkane/vlm-ensemble-chart.git`
- **Author / Org:** Thomas Berkane, Qianyi Wang, Maimuna S. Majumder (Boston Children's Hospital / Harvard Medical School)
- **Pinned Commit:** `f6efaa9f2287096b968d3d082fda33a5061fe89f` (`2026-05-26`)
- **Acquisition Date:** `2026-12-13`
- **License:** Apache-2.0 (`LICENSE`).
- **Post-Strip Integrity:** `sha256=67916fcea1fd06557588f749616f573cd0cf90b6fa6b49bfc8e07c711358585c`, `30` files, `176,094` bytes, `0` `.git` dirs.
- **Role in `nomad_science`:** 2026 reference for uncertainty-quantified raster chart-to-table digitization (per-cell median aggregation, fuzzy row/column label clustering, support-threshold cluster pruning, MAD convergence early-stopping) plus multi-backend synthetic chart generation (`matplotlib`, `seaborn`, `plotly`, `bokeh`) for direct-oracle plot-forensics testing.
- **Key Code & Algorithm Findings:**
  - `src/adaptive/aggregation.py` & `src/adaptive/convergence.py`: Aligns stochastic multi-pass TSV table extractions via row/column similarity clustering, prunes hallucinated rows/columns with support `< 0.2` (empirically optimal in `0.1–0.3` plateau), aggregates numeric cells by **per-cell median**, and computes per-cell **Median Absolute Deviation (MAD)** both for convergence early-stopping (`VarianceConvergence` with `patience=2`, `coverage=95%`, `tolerance=1%`) and downstream uncertainty propagation.
  - `src/chart_gen/renderers/`: Four-library synthetic renderer (`matplotlib`, `seaborn`, `plotly`, `bokeh`) — directly useful design pattern for `nomad_science`'s ground-truth plot-to-number consistency oracle.
  - **Real packaging bug observed in upstream commit `f6efaa9f`:** The final slimming commit deleted `scripts/`, leaving a broken import `from scripts.ensemble import ensemble_dataframes, tsvs_to_dfs` at `src/adaptive/aggregation.py:19`; `src/ensemble.py` retains `ensemble_structured_tsvs`.
- **Restore Command:**
  ```bash
  GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/tberkane/vlm-ensemble-chart.git quarantine/vlm-ensemble-chart \
    && git -C quarantine/vlm-ensemble-chart checkout f6efaa9f2287096b968d3d082fda33a5061fe89f \
    && find quarantine/vlm-ensemble-chart -name ".git" -exec rm -rf {} + \
    && find quarantine/vlm-ensemble-chart -name ".DS_Store" -delete
  ```
