# Frumentarius Lane 3: Visual, Image, Plot, Spectra & Domain-Specific Artifact Forensics

**Repository:** `antimeme-ai/nomad_science` (public, corpus-agnostic tooling)
**Date:** `2026-12-13`
**Scope:** Automated visual, sub-panel, copy-move/splicing, synthetic-bioimage, chart/plot, 1D-spectral, and deterministic molecular/reagent/structural scientific artifact forensics through late 2026.
**Evidence Base:** 19 verified open-access methodology PDFs (`papers/pdfs/03_*.pdf`) and 7 source-inspected reference implementations (`quarantine/{rsiil,sherloq,trufor,ai-wblots-detector,figex2,exsclaim,vlm-ensemble-chart}`).

---

## 1. Executive Synthesis: The 2024–2026 Reality Check

Automated scientific artifact forensics crossed an inflection point between 2024 and late 2026. Operational publisher telemetry now matches decade-old manual audits, classical computer vision outperformed generic deep matchers in the largest real-world retracted-paper competition, and controllable generative synthesis broke every deployed AI-image detector — including paid commercial screening platforms.

Six empirical anchor results dictate the architecture of `nomad_science`:

1. **Baseline duplication prevalence is stable (~3.8%–3.9% of biomedical manuscripts).** Elisabeth Bik et al. (*mBio* 2016) manually found inappropriate image duplication in **3.8%** of 20,621 biomedical papers. In 2025, the American Society for Microbiology (ASM; Chaturvedi et al., *mBio* 2025) deployed **ImageTwin** on 2,627 *already accepted* manuscripts and caught image duplication in **3.9%** prior to publication (revoking acceptance in **0.23%**). Pre-publication automated screening catches errors that routine peer review misses.
2. **Compound figure panel splitting is mandatory — naïve full-figure hashing misses ~90% of real scientific reuse.** Scientific figures aggregate multiple sub-panels (A/B/C/D), nested insets, scale bars, and graphs into one raster or vector composite. Across a 2026 PMC-scale crawl of **346,567 compound figures** (`03_figex2_2026_panel_detection.pdf`), **16.3% lack captions entirely**, breaking caption-dependent splitters and forcing visual-first sub-panel detection before any intra-paper or cross-paper matching runs.
3. **Domain-specific copy-move detection requires hybrid geometry + affinity architectures, not off-the-shelf natural-image models.** On **BioFors** (`03_sabir2021_biofors.pdf`, 47,805 images from 1,031 papers), generic forensic models collapse (TruFor achieves only `0.282` combined External Duplication Detection [EDD] pixel MCC and `0.104` Cut/Sharp-Transition Detection [CSTD] pixel MCC). **BioTamperNet** (ICLR 2026, `03_biotampernet2026.pdf`) raises BioFors combined EDD image MCC to **0.701**, Microscopy IDD image MCC to **0.827**, and RSIID pixel MCC to **0.965** via affinity-guided linear state-space attention. Meanwhile, in the IEEE SPS **Recod.ai/LUC Scientific Image Forgery Detection** Kaggle benchmark (concluded April 2026, >2,000 retracted papers, >1,500 teams), top solutions combined **YOLOv8 text/graph masking**, **4× upscaled low-contrast SIFT (`contrast_threshold=0.001`) + G2NN + affine/homography RANSAC + HDBSCAN**, and **frozen DINOv2/DINOv3 patch-correlation decoders**, outperforming SuperPoint/LightGlue on low-contrast gels and cell fields.
4. **AI-generated Western blot detection is NOT solved in open-set deployment.** In September 2026, **GAN-Blot** (`03_ganblot2026_wb_benchmark.pdf`) decomposed Western blots into controllable band-structure masks and membrane style references (`WesternBlot46K`). Blind molecular biology experts were fooled **81.3%** of the time (non-WB image-processing engineers: **88.2%**). Six SOTA natural-image AI detectors (`Effort`, `RINE`, `UnivFD`, `FatFormer`, `NPR`, `LNCLIP-DF`) collapsed to **0%–18.89% TPR** on manually inspected GAN-Blot samples (while `Effort` suffered **28.54%–34.44% FPR** on pristine laboratory/published blots). Even the domain-specific WIFS 2024 patch detector (`03_manjunath2024_wb_synthetic_localization.pdf`) failed to separate GAN-Blot from authentic lab blots (Fig. 8 of GAN-Blot), and **both paid commercial services ImageTwin and Proofig reported 0 AI-generated images** on submitted GAN-Blot test plates. Combined with **Stable Diffusion VAE image laundering** (`03_mandelli2024_sd_image_laundering.pdf`) and proof that deep detectors rarely rely on spectral peaks (`03_mandelli2025_beyond_spectral_peaks.pdf`), synthetic-image detectors MUST operate strictly as low-authority triage signals, never standalone misconduct verdicts.
5. **VLM chart digitization outperforms DePlot on diverse charts, but suffers silent emission-order hallucination collapse on dense plots.** On ChartX (`03_plotpick2026_chart_extraction.pdf`, Oct 2026), nine commercial VLMs scored **79.1%–96.0%** numeric F1 vs DePlot's **74.3%** (DePlot collapsed to **24.8%** on box plots). Self-ensembling with cell-level median aggregation and MAD early stopping (`03_berkane2026_self_ensembling_vlm_charts.pdf`, May 2026) adds up to **+23.1% relative RMSF1** on dense World Bank plots. However, Goel et al. (*Losing Sight of the Image in Long Chart Extraction*, Nov 2026, `03_goel2026_losing_sight_long_chart.pdf`) proved that **every tested VLM loses 5–22 percentage points of precision across emission order** on dense scatter plots and silently emits evenly-spaced hallucinated grids in empty plot regions that pass schema validation. Vector-stream extraction MUST run before raster VLM digitization, and raster digitization MUST use spatial strip/tile chunking (lifting recall from **48.0% → 66.6%**) plus automated grid-collapse detection.
6. **Deterministic domain registries deliver the highest precision-to-cost ratio in the entire forensic stack.** Checking extracted nucleotide primers/shRNAs against local `blastn-short` + RefSeq/HGNC (`03_labbe2019_seek_and_blastn.pdf`), scanning cell-line mentions against **ICLAC + Cellosaurus** (`03_horbach2017_ghosts_of_hela_iclac.pdf`: **32,755** contaminated primary articles cited by **~500,000** papers), validating `.cif`/`.fcf` files with offline **checkCIF/PLATON**, verifying **RRIDs**, and checking **MolScribe/DECIMER** molecular graphs against RDKit valence and text SMILES/formulas yield crisp, falsifiable, reproducible evidence with near-zero interpretive ambiguity when context disambiguation rules are properly engineered.

---

## 2. Pillar 1 — Sub-Figure & Compound Panel Segmentation

### 2.1 Why Naïve Full-Figure Hashing Misses ~90% of Scientific Duplications
In biomedical, materials, and chemistry papers, a single PDF image XObject or rendered figure commonly packs 4 to 24 sub-panels (`A`–`P`), multi-channel fluorescence splits, nested high-magnification insets, bar charts, and Western blot strips separated by 1–4 px borders or zero whitespace. Hashing or embedding the whole figure fails because:
- **Re-layout invariance breaks:** Reusing Panel `2C` from Paper X as Panel `4F` (rotated 90°, contrast-stretched, cropped 15%) in Paper Y alters >85% of the full-figure visual content, collapsing perceptual hashes (`pHash`/`dHash`) and global full-figure embeddings below retrieval thresholds.
- **Intra-figure copy-move masking:** Text labels (`100 μm`, `Control`, `GAPDH`, `p < 0.01`), identical axis ticks, and repetitive chart grids generate thousands of spurious exact keypoint matches that drown out a 40×40 px duplicated microscopy patch or Western blot band (explicitly documented in Recod.ai/LUC 2026 solutions and `03_sabir2021_biofors.pdf`).
- **Modality conflation:** Matching a microscopy panel against a Western blot strip or a bar chart wastes index probes and spikes false positives; modality routing (Microscopy vs Blot/Gel vs FACS vs Plot/Spectrum vs Chemical Structure vs Macroscopy) must occur at the **panel** level (`BioFors` ViT-ImageNet panel classifier achieves **99.54%** test accuracy in `03_biotampernet2026.pdf`, Table 2b).

### 2.2 Evolution of Compound Figure Splitters (Pre-2024 → 2026)

| Generation / System | Mechanism | Strengths | Failure Modes & Operational Cost |
| :--- | :--- | :--- | :--- |
| **Whitespace / Connected-Component Splitters** (legacy *FigSplit*) | Horizontal/vertical projection profiles + gap histograms | Sub-millisecond CPU execution; exact on clean white-gutter grids | Fails on touching/borderless panels, dark-background fluorescence grids, nested insets, and shared multi-panel axes. |
| **EXSCLAIM!** (`quarantine/exsclaim`, Schwenker et al.) | 5-model CNN cascade: YOLOv3 subfigure box detector + CRNN panel-letter OCR + modality CNN + **Faster-RCNN scale-bar detector** + **CRNN/CTC scale-label reader** | Explicitly extracts physical `nm/px` scale bars and panel labels; fast GPU inference | YOLOv3 backbone is dated; struggles on dense >12-panel biomedical grids and non-materials domains; requires 5 separate checkpoints. |
| **Recod.ai/LUC Panel + Text Masker** (Kaggle 2025–2026 top solutions) | Fine-tuned **YOLOv8-m** predicting `{valid_panel, text_label, chart_region}` masks prior to SIFT/DINOv2 matching | Extremely fast (<15 ms/fig on GPU); directly suppresses scale-bar/label/chart false-positive keypoints | Does not decompose figure captions or resolve ambiguous borderless multi-panel semantics without text cues. |
| **FigEx (EMNLP 2025) & FigEx2 (Jan/Sep 2026)** (`03_figex2_2026_panel_detection.pdf`, `quarantine/figex2`) | **Qwen3-VL-8B** (LoRA) emits `A: <caption>` lines + `[DET]` trigger token; hidden states condition **DAB-DETR (ResNet-50)** via Entity-Attention KL regularization + GRPO Entity-F1 RL | Operates **without input captions** (recovers the 16.3% captionless PMC figures); achieves **0.751 mAP@0.5:0.95** on BioSci-Fig-Cap and transfers zero-shot to physics/chemistry | Heavyweight (8B VLM + DETR requires L40S/A100 48–80 GB GPU; seconds per figure); unsuitable as Stage-1 bulk ingest for millions of figures. |

### 2.3 Scale-Bar & Inset Forensics (Hidden High-Signal Feature)
Studying `quarantine/exsclaim/exsclaim/figures/scale/` reveals a high-value forensic bonus: **scale-bar contradiction detection**. A classic paper-mill and microscopy manipulation tactic reuses the same SEM/TEM/fluorescence micrograph under two different claimed magnifications (e.g., relabeling a `50 μm` scale bar as `20 μm` or overlaying a new bar of different pixel length).
When the `nomad_science` Panelizer extracts every sub-panel, it should record:
- `panel_bbox_px: [u32; 4]` (tight crop inside parent figure),
- `nested_inset_of: Option<PanelId>` (explicit parent-child relationship so an inset legitimately magnifying its own parent panel is **not** flagged as an intra-figure duplication!),
- `text_exclusion_mask` (RLE-compressed binary mask covering panel letters, arrows, axis ticks, and scale-bar boxes, preventing spurious keypoint matches),
- `scale_bar: Option<ScaleBarMeasurement { length_px: f32, value: f32, unit: LengthUnit }>` so cross-panel matches automatically check whether `effective_nm_per_px` ratios contradict the geometric homography scale factor `s = sqrt(|det(H_2x2)|)`!

---

## 3. Pillar 2 — Scientific Image Duplication, Copy-Move & Splicing Forensics

### 3.1 Commercial Baselines vs Open-Source State of the Art (2026)

| Platform / System | Type | Reported Index / Throughput | Primary Capabilities | Verified Gaps & Constraints |
| :--- | :--- | :--- | :--- | :--- |
| **ImageTwin** | Commercial (TU Wien spinout) | **160M+ published figures** (PMC, OA, publishers); **5–30 s/manuscript** | Intra- & cross-paper duplication (rotations, flips, crops, brightness/contrast), blot splicing, FACS plots, claimed AI-image flags | Closed-source; **0 AI images flagged** on GAN-Blot test plates (`03_ganblot2026_wb_benchmark.pdf`); requires uploading manuscripts to vendor cloud. |
| **Proofig AI** | Commercial (*Science* journals) | **180M+ figures**; **2–10 min/manuscript** | Sub-panel duplication, cloning, splicing, microscopy/histology/blot screening, claimed AI-generation module | Closed-source; slower per-manuscript latency; **0 AI images flagged** on GAN-Blot test plates (`03_ganblot2026_wb_benchmark.pdf`). |
| **ReviewerZero AI** | Commercial (Daniel Acuna, 2024+) | Multi-check pre-publication SaaS | Image duplication/manipulation + statistical/citation integrity checks | Proprietary platform; rooted in Acuna's open 2018/2020 research (`03_acuna2020_null_model_image_reuse.pdf`). |
| **Imacheck** | Lightweight / ad-hoc tool | Intra-document only | Spot-checking single manuscripts for cloning/overlap | Lacks cross-literature index and automated batch integration. |
| **Sherloq** (`quarantine/sherloq`) | Open-source (GPL-3.0) | Interactive desktop (single image) | BRISK/ORB/AKAZE cloning, ELA, JPEG ghost/DCT, PRNU, wavelets, resampling, embedded Noiseprint & TruFor | Interactive GUI; `cloning.py` uses `crossCheck=True` + O(M²) translation-only loop (breaks on 3+ clones, scale, rotation, flip). |
| **TruFor** (`quarantine/trufor`, `03_guillaro2023_trufor.pdf`) | Open-source (**Non-commercial GRIP-UNINA license**) | ~0.2–0.5 s/image (GPU) | RGB + `Noiseprint++` CMX dual-SegFormer + **calibrated confidence/reliability map** + whole-image integrity score | **Non-commercial license blocks production shipping**; weak on biomedical copy-move (`0.282` BioFors EDD pixel MCC) and AI-inpainted blots (`0.490` AUC on Cleanup). |
| **BioTamperNet** (`03_biotampernet2026.pdf`, ICLR 2026) | Academic SOTA (USC ISI) | Linear-time SSM attention (GPU) | Unified EDD (cross-image), IDD (intra-image), and CSTD (gel/blot sharp-transition) pixel localization | Weights pending public release; trained primarily on BioFors biomedical modalities (`0.701` EDD image MCC, `0.965` RSIID pixel MCC). |
| **GraphSpecForge** (`03_graphspecforge2026_cmfd.pdf`, Apr 2026) | Training-free academic (BUET) | Heavy (SD U-Net forward pass + Laplacian eigendecomposition) | Normalized graph Laplacian Wasserstein distance on pretrained Stable Diffusion decoder attention maps | Image-level only (`0.606` AUROC on RecodAI-LUC, `0.774` on CoMoFoD, `0.121` TPR@1%FPR) — too weak & slow for primary production screening. |

### 3.2 Benchmark Landscape & Quantitative Comparison

Four major benchmarks anchor 2024–2026 scientific image forensics:

1. **BioFors** (`03_sabir2021_biofors.pdf`): **47,805** manually cropped images across **1,031** open-access papers (30,536 pristine train / 17,269 test from 335 tampered papers) spanning **Microscopy** (18,110), **Blot/Gel** (27,440), **Macroscopy** (1,194), and **FACS** (1,061). Defines three canonical tasks:
   - **EDD** (External Duplication Detection — across distinct panels/figures),
   - **IDD** (Internal Duplication Detection — copy-move within one panel),
   - **CSTD** (Cut/Sharp-Transition Detection — spliced gel/Western blot lanes).
2. **RSIID / RSIIL** (`03_cardenuto2022_rsiil_benchmark.pdf`, `quarantine/rsiil`): **39,423** synthetically doctored Simple and Compound figures (26,496 train / 12,927 test) from 2,923 CC-licensed sources + 321 PMC compound templates. Introduces **`F1_CTP`** (Consistent True Positive F1), which disqualifies single-sided detections unless both source and duplicate regions carry consistent pairing IDs.
3. **Recod.ai/LUC Scientific Image Forgery Detection** (Kaggle / IEEE SPS / ICIP SCIFOR 2026): Real-world pixel-level copy-move benchmark drawn from **>2,000 retracted papers** (>1,500 competing teams).
4. **WesternBlot46K / GAN-Blot** (`03_ganblot2026_wb_benchmark.pdf`, Sep 2026): **46K+** controllable structure-style synthetic Western blots + authentic lab-cropped, lab-full, and publication-cropped control sets.

**Verified Cross-Method Performance on BioFors & Synthetic Scientific Benchmarks** (sourced directly from `03_biotampernet2026.pdf`, Tables 1–2):

| Method | BioFors EDD Combined (Img / Pix MCC) | BioFors IDD Combined (Img / Pix MCC) | BioFors CSTD (Img / Pix MCC) | RSIID (Pix MCC) | Manjunath WB (Pix MCC) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **SIFT** (baseline) | 0.142 / 0.132 | — | — | — | — |
| **ORB** (baseline) | 0.207 / 0.252 | — | — | — | — |
| **DF-ZM** (Dense Zernike) | 0.278 / 0.324 | 0.564 / 0.353 | — | — | — |
| **ManTraNet** (CVPR 2019) | 0.351 / 0.231 | 0.335 / 0.183 | 0.253 / 0.090 | 0.462 | 0.284 |
| **TruFor** (CVPR 2023) | 0.371 / 0.282 | 0.337 / 0.201 | 0.311 / 0.104 | 0.825 | 0.553 |
| **MONet** (ICIP 2022) | 0.438 / 0.410 | — | — | — | — |
| **SparseViT** (AAAI 2025) | 0.378 / 0.288 | 0.343 / 0.211 | — | 0.842 | 0.612 |
| **BioTamperNet** (ICLR 2026) | **0.701 / 0.526** | **0.701 / 0.534** | **0.537 / 0.378** | **0.965** | **0.628** |

### 3.3 Concrete 3-Tier Architecture: Sub-Panel → Intra-Paper → Cross-Paper Billion-Patch Search

To achieve ImageTwin-class recall and latency on open infrastructure without proprietary cloud lock-in, `nomad_science` should implement a **3-tier retrieval and geometric verification cascade**:

#### Tier 1: Dihedral-Invariant Sub-Panel Retrieval Index (Cross-Paper & Intra-Paper Candidate Generation)
- **Feature Representation:** Extract **DINOv2 / DINOv3** (`ViT-B/14` or `ViT-L/14`) multi-scale patch tokens + L2-normalized **GeM-pooled** panel embeddings (768-D or 1024-D) plus a 2×2 / 3×3 overlapping sub-crop grid per panel so a **20% partial-overlap microscopy crop** still collides in vector space.
- **Rotation & Flip Invariance:** Rather than indexing 8 copies per panel (8× RAM), index **canonical orientation** (`0°`, unflipped) for corpus vectors and query all **8 dihedral transforms** ($D_4$: $0^\circ, 90^\circ, 180^\circ, 270^\circ \times \{\text{orig}, \text{hflip}\}$) at search time — or store compact 2-way (`orig`, `hflip`) + rotation-canonicalized embeddings when query QPS dominates.
- **Memory & Throughput Math (FAISS IVF-PQ / HNSW):**
  - *Single-node scale (10M panels, 1 global + 4 quadrant sub-crops = 50M vectors of 768-D):*
    - Raw `fp16`: `50M × 768 × 2 B = 76.8 GB`.
    - **`IVF65536_PQ64` (OPQ64_256 + 64-byte PQ codes + 8-byte `PanelCropId(u64)`):** `50M × (64 + 8) B = 3.6 GB RAM` (+ ~100 MB coarse centroids). Querying 8 dihedral transforms × 5 sub-crops with `nprobe=32` takes **<15 ms/panel** on a single 32-core CPU or **<1 ms/panel** on one L4/A100 GPU.
  - *Billion-patch scale (1B sub-panel patches):*
    - `IVF262144_PQ64` sharded across disk-backed `mmap` posting lists (`DiskANN` / `FAISS OnDiskInvertedLists`) requires `1B × 72 B = 72 GB` total NVMe/RAM footprint across shards, retaining >95% top-100 recall at sub-50 ms p99 latency.
  - **Key Invariant:** Never store string IDs in FAISS. Every vector maps to a packed `u64` (`(panel_id << 8) | crop_slot_u8`).

#### Tier 2: High-Sensitivity Geometric & Affinity Verification (Eliminating False Positives)
Candidate pairs from Tier 1 (plus all within-figure panel pairs and intra-panel self-matching) enter two parallel verifiers:

1. **Classical Low-Contrast Keypoint Verifier (Recod.ai/LUC 2026 recipe — beats SuperPoint/LightGlue on blots & faint microscopy):**
   - Apply `text_exclusion_mask` (masking panel letters, arrows, scale bars, chart borders).
   - Upscale low-resolution panels (`min_dim < 512`) by **2×–4× bicubic** and run **RootSIFT** with lowered contrast threshold (`contrast_threshold = 0.001`–`0.004`, `edge_threshold = 15`) + **CLAHE** intensity normalization (conferring invariance to monotonic brightness/contrast/gamma stretching and false-color channel swaps!).
   - *Why not SuperPoint/LightGlue as primary?* Both Recod.ai/LUC 2026 postmortems and BioFors ablations confirm learned natural-image keypoint detectors drop keypoints in low-contrast Western blot gradients and homogeneous brightfield cell fields; RootSIFT + dense correlation remains far more stable.
   - Match via **G2NN** (Generalized 2-Nearest Neighbor ratio test on L2-normalized RootSIFT descriptors, supporting $k \ge 2$ multiple clones — avoiding Sherloq's broken `crossCheck=True`!) using FLANN KD-Tree / SIMD brute-force.
   - Cluster spatial correspondences with **HDBSCAN** and fit **2D Similarity + Reflection** (`4 DoF`, catching exact scale/rotation/flip) and **Affine / Homography** (`6–8 DoF`, catching aspect-ratio stretch and perspective warp) via **USAC-MAGSAC**.
   - Emit exact pixel-level dense verification: warp Panel B into Panel A's frame via estimated $H$, compute **Normalized Cross-Correlation (NCC)** and **zero-mean SSIM** on the overlapping support mask after local contrast equalization, and verify the overlap is neither a blank background nor a legitimate nested inset.

2. **Learned Biomedical Affinity & Sharp-Transition Verifier (for textureless blots, small-area clones & gel splices):**
   - Run an **affinity-guided linear SSM** architecture (`BioTamperNet` design, `03_biotampernet2026.pdf`) or **frozen DINOv2 patch self-similarity correlation + lightweight conv decoder** (Recod.ai/LUC top deep baseline) to catch:
     - **IDD copy-move** on smooth/low-texture Western blot bands where even low-contrast SIFT yields `< 6` keypoints;
     - **CSTD gel/blot lane splicing** (vertical/horizontal sharp intensity/noise discontinuities across lane boundaries);
     - **FACS / flow-cytometry dot-cloud cloning** (where tiny replicated point clusters defeat natural-image splicing detectors).
   - **Licensing Guardrail:** Do NOT deploy GRIP-UNINA's `TruFor` weights in commercial or redistributable `nomad_science` builds (`TruFor_train_test/LICENSE.txt` prohibits profit-oriented/industrial use); instead adopt its **architectural pattern** (RGB + self-supervised noise residual + separate confidence/reliability head suppressing false alarms on saturated white/black backgrounds) using clean-room weights trained on permissive data.

#### Tier 3: Empirical Null Model & Statistical Rarity Scoring (`03_acuna2020_null_model_image_reuse.pdf`)
Even genuine geometric matches can occur on boilerplate icons, common molecular schematics, or standard laboratory calibration grids. Following **Acuna & Xiang (2020)**:
- Maintain a compact background empirical feature-density model (20k-centroid k-means / product-quantizer code frequency table estimated across millions of public scientific figure patches).
- For every verified matched region, compute the joint log-likelihood $\log p_{\text{null}}(\text{matched descriptors})$ under the corpus background distribution and emit an **empirical rarity score / null $p$-value**.
- Common artifacts (letters, arrows, grid intersections, generic schematic icons) have high null probability and are automatically demoted; complex stochastic biological textures (cell distributions, noisy blot backgrounds, irregular histology) yield vanishingly small null $p$-values ($p \ll 10^{-12}$), providing quantitative evidence against "accidental similarity" defenses.

### 3.4 Modality-Specific Invariance Matrix

| Modality | Common Forgery Vectors | Required Invariances | Primary Verifier |
| :--- | :--- | :--- | :--- |
| **Microscopy / Histology** | Rotated/flipped/partially overlapping fields of view; false-color channel shift; scale-bar tampering | $D_4$ dihedral + arbitrary rotation, 15%–100% overlap crop, brightness/contrast/gamma, RGB→grayscale/channel permutation | Tier 1 multi-crop DINOv2 + Tier 2 CLAHE-RootSIFT + MAGSAC + Scale-bar ratio check |
| **Western Blots / Gels** | Duplicated bands/strips (flipped/stretched), vertical/horizontal lane splicing (CSTD), background erasing ("cleaning"), AI-inpainted bands | Aspect-ratio stretch (affine), vertical/horizontal flip, strong contrast/inversion, heavy PDF JPEG recompression | Tier 2 upscaled low-contrast RootSIFT + BioTamperNet affinity/CSTD + vertical-gradient splice detector |
| **Flow Cytometry / FACS** | Reused dot-plot clouds with altered axis/quadrant labels, duplicated sub-populations | Axis/text masking, color-map invariance, exact translation/crop of point clouds | Text/axis masker + dense normalized cross-correlation + binary point-cloud ICP / keypoint matching |
| **Macroscopy (tumors, mice, plates)** | Cloned colonies/tumors, duplicated animal photos across groups | Perspective/homography, rotation, lighting/white-balance | Tier 1 DINOv2 + Tier 2 RootSIFT + affine/homography MAGSAC |

---

## 4. Pillar 3 — AI-Generated Scientific Imagery: Hard Detection Limits (2022–2026)

A disciplined reading of the 2022–2026 literature shows a stark trajectory: **closed-set detection looks solved on paper (`0.99+ AUC`), while open-set detection in the wild is systematically broken.**

### 4.1 Empirical Progression Across 6 Acquired Papers

1. **Mandelli et al. (IEEE Access 2022, `03_mandelli2022_synthetic_western_blots.pdf`):** Built 14K real + 24K synthetic Western blots (`CycleGAN`, `Pix2pix`, `StyleGAN2-ADA`, `DDPM`). ProGAN+StyleGAN2 binary CNN achieved `0.915–0.959` AUC; one-class Isolation Forest on 40-D residual **GLCM** features reached `0.885–0.998` AUC per generator without training on fakes.
2. **Manjunath, Negroni, Mandelli, Moreira, Bestagini (WIFS 2024, `03_manjunath2024_wb_synthetic_localization.pdf`):** Localized *partial* synthetic edits inside Western blots using `32×32` patch classifiers at stride `4×4` (`96.5%` BA at `32×32`, `0.984` AUC at stride 4). On realistic edits, achieved **`0.991` AUC on DALL·E 2** and **`0.973` AUC on Cleanup** (where **TruFor collapsed to `0.490` AUC**), while matching TruFor on GIMP (`0.970` vs `0.975`).
3. **Cardenuto, Mandelli, Moreira, Bestagini, Delp, Rocha (WIFS 2024, `03_cardenuto2024_wb_explainable_attribution.pdf`, `quarantine/ai-wblots-detector`):** Compared explainable artifacts (`GLCM`, `FFT-PEAKS`, `PATCH-FFT-PEAKS`, `FFT-GLCM`) against frozen `DINOv1`/`DINOv2`/`CLIP` on real + 5 generators (`CycleGAN`, `DDPM`, `StyleGAN2-ADA`, `Pix2pix`, `SDXL`).
   - *Closed-set attribution:* `PATCH-FFT-PEAKS` achieved **`0.996` Bacc / `1.000` AUC** (matching `DINOv1` `0.995`).
   - *Open-set one-class detection (unseen generators):* Explainable `FFT-PEAKS` + Gaussian residual **outperformed `DINOv2` (`0.796` Bacc) and `CLIP` (`0.780` Bacc)** — showing heavy semantic embeddings overfit known generators.
4. **Mandelli, Bestagini, Tubaro (Jul 2024, `03_mandelli2024_sd_image_laundering.pdf`):** Demonstrated **Stable Diffusion Image Laundering** — passing a *real* (e.g., stolen) image through an LDM autoencoder (`strength ≈ 0`) leaves virtually zero visual change while **erasing original sensor/compression traces and injecting synthetic VAE fingerprints**. This creates a double forensic trap: copy-move/PRNU traceability degrades while pristine/stolen images get misclassified as purely AI-generated.
5. **Mandelli et al. (Oct 2025 / IEEE ICASSP 2026, `03_mandelli2025_beyond_spectral_peaks.pdf`):** Systematically excised periodic 2D FFT spectral peaks from synthetic images (`DALL·E 3`, `Flux.1`, `Flux 1.1Pro`, `SD3.5`, `SDXL`, `Midjourney`). Proved that **most deep synthetic detectors barely drop when spectral peaks are removed** (challenging the common assumption that they rely on upsampling peaks), while **pure linear peak detectors (`Linear-8`/`Linear-16`) shatter under routine JPEG compression** — precisely the compression applied when authors export figures into PDFs!
6. **Shao et al. — GAN-Blot (Sep 2026, `03_ganblot2026_wb_benchmark.pdf`):** The decisive adversarial falsification of 2026. Using dual-path structure-mask + style-reference synthesis (`WesternBlot46K`), GAN-Blot achieved **81.3% blind expert fooling rate** (`0.9978` band-mask IoU) and shattered EVERY tested detector:
   - Six SOTA general AI detectors on manually inspected GAN-Blot (`n=360`) / random (`n=1,640`): `Effort` (`18.89%` / `18.05%` TPR, **`34.44%` FPR** on lab-cropped authentic blots), `RINE` (`11.39%` / `30.79%`), `UnivFD` (`0.83%` / `25.30%`, `28.21%` FPR on lab-full), `FatFormer` (`0%` / `0.98%`), `NPR` (`0%` / `0.06%`), `LNCLIP-DF` (`0%` / `0.30%`).
   - **Manjunath et al. (WIFS 2024)** failed to separate GAN-Blot from authentic cropped laboratory blots (Fig. 8).
   - **Paid ImageTwin and Proofig commercial services both flagged `0` AI-generated images** on submitted GAN-Blot plates.

### 4.2 Operational Doctrine for `nomad_science`
Because Western blots and microscopy are noisy physical-sensor measurements subjected to aggressive cropping, rescaling, brightness clipping, and PDF JPEG re-encoding, **no pixel-only classifier in 2026 can reliably prove an isolated published blot is AI-generated without unacceptable false-positive rates.** Therefore, `nomad_science` MUST enforce four hard rules:
1. **Never emit an automated "AI-generated fraud" verdict.** Synthetic-image detectors (`PATCH-FFT-PEAKS`, residual GLCM, patch-CNN heatmaps) emit only `Severity::AdvisoryReview` anomaly signals accompanied by the JPEG quality estimate and resolution metadata.
2. **Require JPEG-compression gating:** Suppress frequency-peak detectors whenever estimated PDF JPEG quality `< 85` or image short side `< 128 px` (where Mandelli 2025 proves spectral cues degenerate into noise).
3. **Prioritize cross-evidence triangulation:** Combine weak synthetic anomalies with *hard* forensic signals — cross-paper/intra-paper duplication, uncropped raw-blot provenance checks (Cytiva/Amersham SHA-256 hardware signatures or raw `.tif`/`.scn` membrane request triggers), biological physics inconsistencies (identical molecular-weight ladder spacing contradictions, impossible band saturation histograms), and Lane 1/2/4 statistical/text signals.
4. **Screen for VAE laundering:** If a panel matches a previously published figure geometrically at coarse DINOv2/structure level (`NCC > 0.85` at low frequency) *despite* failing high-frequency exact-pixel or keypoint verification AND carrying elevated synthetic-autoencoder residual score, emit a dedicated `PossibleLaunderedReuse` finding!

---

## 5. Pillar 4 — Plot, Chart & 1D Spectra Forensics

### 5.1 Chart-to-Table Digitization & Plot-to-Number Consistency

Published bar graphs, scatter plots, box plots, and Kaplan-Meier curves frequently contradict the paper's own text and tables (impossible bar heights vs reported means, `SD` plotted as `SEM` or vice versa off by $\sqrt{n}$, pixel-identical error bars copied across distinct treatments, or fabricated scatter clouds).

#### Step 1: Vector-First PDF Graphics Extraction (Zero-Hallucination Primary Path)
Many modern scientific PDFs embed Matplotlib, R/ggplot2, GraphPad Prism, Origin, or Illustrator figures as **vector drawing commands** (`m`, `l`, `c`, `re`, `f`, `S`) rather than flattened bitmaps.
- `nomad_science` MUST inspect the PDF page/XObject vector stream **before** rasterizing.
- Extracting exact floating-point bar rectangle heights (`re`), error-bar vertical line segments (`m`/`l`), scatter marker centroids, and axis tick positions yields **exact sub-pixel precision (`<0.1%` error) with 0% VLM hallucination** — and immediately detects pixel-identical error-bar heights (e.g., identical float heights `Δy` to `10^-4` pt across supposedly independent biological replicates) and fabricated vector copy-paste!

#### Step 2: Raster Chart Digitization & 2026 VLM Failure-Mode Hardening
When figures are embedded strictly as raster bitmaps, 2026 research dictates a precise hybrid architecture:
- **VLMs beat legacy DePlot on general scientific charts (`03_plotpick2026_chart_extraction.pdf`, Oct 2026):** Across 300 ChartX figures (6 chart types), all nine evaluated VLMs beat DePlot (282M params) at **79.1%–96.0%** numeric F1 vs **74.3%** (DePlot collapses to **24.8%** on box plots; on in-distribution PlotQA, Gemini 3 Flash `89.2%` and Claude Sonnet 4.6 `89.0%` slightly edge DePlot `87.0%`).
- **Self-ensembling + MAD uncertainty (`03_berkane2026_self_ensembling_vlm_charts.pdf`, `quarantine/vlm-ensemble-chart`, May 2026):** Single-pass VLM extraction is brittle on dense charts (`WB-ChartExtract`, 7× denser than ChartQA). Sampling $K$ stochastic passes, clustering row/column labels (pruning clusters with support `< 0.2`), taking **per-cell medians**, and stopping early via **MAD `VarianceConvergence`** (`patience=2`, `coverage=95%`, `tolerance=1%`) boosts RMSF1 by **+2.7% to +23.1% relative** AND produces a **per-cell MAD uncertainty score**. In `nomad_science`, any cell whose ensemble `MAD > tolerance` MUST be marked `Unverified` rather than triggering a false numerical contradiction!
- **Mitigating Emission-Order Hallucination Collapse (`03_goel2026_losing_sight_long_chart.pdf`, Nov 2026):** Goel, Das & Takahashi uncovered a devastating 2026 VLM failure mode: on dense scatter plots, **precision drops 5.0–22.4 percentage points from the first quarter to the last quarter of emitted coordinates** (`GPT-5.6 Luna` 61.4%→49.1%, `Qwen3.8 Flash` 50.3%→27.9%), and models abruptly collapse into writing **evenly-spaced hallucinated coordinate grids into empty plot regions** that pass JSON/CSV schema validators cleanly!
  - *Mandatory `nomad_science` mitigations derived directly from Goel 2026:*
    1. **Spatial Strip/Tile Chunking:** Never digitize dense scatter/line charts in a single >500-token VLM call; split along calibrated $x$-axis strips or 2D tiles (reducing median tokens/call from `2,271 → 517` and raising recall from **`48.0% → 66.6%`**).
    2. **Post-Extraction Geometric Collapse Detector:** Run Goel's zero-FP structural regularity check (detecting constant $\Delta x$/$\Delta y$ arithmetic lattice runs or points landing on empty background pixels after mapping extracted $(x,y)$ back through calibrated axis pixel transforms!) — verifying every extracted point actually lands on a dark/colored ink pixel in the source raster!
- **Numerical Cross-Checks Against Text/Tables:**
  - Compare vector- or uncertainty-bounded raster-extracted bar heights $(\hat{\mu}_i \pm \epsilon_i)$ and error-bar half-lengths $(\hat{e}_i \pm \delta_i)$ against means/SDs/SEMs parsed from text and tables (coordinating with Lane 1 statistical engines):
    - Flag `PlotTextMismatch` only when `|\hat{\mu}_i - \mu_{\text{text}}| > \max(3\epsilon_i, 2\text{ px in data units})`.
    - Check **SD vs SEM ratio** ($\hat{e}_i / s_{\text{text}} \approx 1/\sqrt{n}$ or $\sqrt{n}$ when text claims SD but plot draws SEM, or vice versa).
    - Check **exact error-bar cloning** (identical error-bar pixel heights across $\ge 3$ unrelated groups when reported variances differ, or strictly symmetric bars extending into impossible negative domains such as negative concentrations/survival percentages).

### 5.2 1D Spectra Cloning & Fabrication Forensics (XRD, FTIR, Raman, NMR, XPS, TGA, CV/EIS)

Paper mills in chemistry, catalysis, polymers, electrochemistry, and nanomaterials routinely fabricate or recycle **XRD**, **FTIR**, **Raman**, **NMR**, **XPS**, **TGA**, **UV-Vis**, and **cyclic voltammetry (CV) / electrochemical impedance (EIS)** plots (extensively documented on PubPeer by Smut Clyde, François-Xavier Coudert, Alexander Magazinov, and Nick Wise).

**Why standard 2D image forensics fails on 1D spectra:** Spectra are thin 1–2 px polylines on plain white backgrounds. Fraudsters copy a single spectrum, vertically scale it ($y' = \alpha y + \beta$), shift it horizontally ($x' = x + \Delta x$), change line color, splice in one synthetic peak, or hand-draw curves in CorelDRAW/Illustrator/Photoshop. Keypoint detectors (SIFT/ORB) see mostly blank white space and axis ticks, missing cloned spectra completely.

**Concrete `nomad_science` 1D Spectral Forensics Pipeline:**

1. **Vector Stream Inspector (High-Precision Fast Path):**
   - Extract all vector stroke paths (`PathId(u64)`) inside any panel classified as `Spectrum1D`.
   - **Hand-Drawn / Bezier Fabrication Detector:** Authentic spectrometer exports (XRD `.xy`/`.raw`, FTIR `.spa`/`.csv`, NMR FID-transformed arrays) are **densely, uniformly sampled piecewise-linear polylines** (`m` + thousands of `l` operators with constant $\Delta x > 0$). Flag any spectrum composed of:
     - **Cubic Bezier curves (`c`/`v`/`y` operators)** with sparse control points (classic CorelDRAW/Illustrator hand-drawn fake XRD/FTIR/NMR!);
     - **Non-monotone $x$-coordinates** ($x_{k+1} < x_k$ in a single-valued function of $2\theta$, wavenumber $\text{cm}^{-1}$, ppm, or binding energy — physically impossible in genuine 1D scans, except legitimate hysteresis loops like CV, BET adsorption-desorption isotherms, and M–H magnetic loops which MUST be excluded via panel sub-type classification!);
     - **Affine-identical vector sub-paths:** Normalize every vector polyline segment to zero-mean unit-variance $(x, y)$ and test pairwise linear correlation $r > 0.999$ across stacked curves in the same figure or across papers — catching exact copy-paste + vertical rescale + baseline offset with near-zero false positives.
2. **Raster 1D Trace Extractor (Fallback for Bitmap Spectra):**
   - Detect plot frame bounding box via Hough lines; separate multi-curve plots by HSV/Lab color clustering (or connected-component vertical slicing for stacked monochrome XRD/FTIR traces); extract 1D centerline $y_c(x)$ per trace `TraceId(u64)` after masking gridlines and peak annotation text.
3. **Stochastic Noise-Residual Fingerprinting (The "Identical Noise" Smoking Gun):**
   - Authentic instrument noise (photon counting Poisson shot noise in XRD/XPS, thermal detector noise in FTIR/Raman, FID noise in NMR) is **physically independent stochastic realization per scan**. Two independent samples can share genuine crystalline peaks (e.g., identical ZnO or TiO₂ Bragg peaks in XRD!), **so peak matching alone causes massive false positives** — the true forensic invariant is **high-frequency stochastic noise outside peaks**.
   - **Algorithm:**
     1. Detrend smooth peaks & baseline via **Asymmetric Least Squares (AsLS)** or **Savitzky-Golay** low-pass filter (adaptive window width matched to physical peak FWHM) to isolate high-frequency residual $r_i(x) = y_i(x) - \hat{y}_{i,\text{smooth}}(x)$.
     2. Mask major peak regions ($|\frac{dy}{dx}| > \tau$) so shared legitimate chemical peaks do **not** contribute to similarity.
     3. Whiten $r_i(x)$ to zero mean and unit variance in sliding windows $w \in [64, 128, 256]$ samples.
     4. Compute **FFT-accelerated normalized cross-correlation** (both forward $r_j(x+\delta)$ and reversed $r_j(-x+\delta)$ to catch horizontally flipped noise!) across all pairs of traces within a figure, within a paper, and across a corpus via **1D LSH / FAISS IVF index** over whitened noise-window embeddings.
     5. Also run **within-trace self-correlation** (autocorrelation at non-zero lag $\delta > w/2$) to catch **periodic cloned noise tiles** pasted repeatedly to fabricate a flat XRD/NMR baseline!
     6. Compute exact effective degrees of freedom (accounting for filter autocorrelation bandwidth via Bartlett's formula) to emit a calibrated $p$-value for noise collision; flag `IdenticalSpectralNoise` when $r_{\text{max}} > 0.85$ across $\ge 60$ independent noise degrees of freedom ($p < 10^{-15}$).

---

## 6. Pillar 5 — Domain-Specific Molecular, Reagent & Structural Forensics

Unlike open-set visual AI detection, domain-specific registry checks evaluate **falsifiable physical/genomic/chemical invariants** against authoritative databases. These checks form the **Tier-0 Deterministic High-Precision Layer** of `nomad_science`.

### 6.1 Nucleotide Sequence Reagent Verification (`Seek & Blastn` at Scale)
- **Empirical Evidence (`03_labbe2019_seek_and_blastn.pdf`; Park et al. *LSA* 2022):** Labbé & Byrne built *Seek & Blastn* to extract primer, siRNA, and shRNA nucleotide strings and verify author claims (targeting specific gene $G$ vs non-targeting scrambled control) via `blastn`.
  - On **Corpus P** (48 known problematic papers, 342 sequences): S&B correctly extracted 88.9% of sequences+statuses, flagged **38/48 (79.2%)** true positives with only **1/48 (2.1%)** false positive and **0%** false negatives.
  - On **Corpus U** (155 previously unseen papers, 1,522 sequences): S&B flagged **31/155 (20.0%)** true positives, **8/155 (5.2%)** false negatives, and **40/155 (25.8%)** false positives.
- **Forensic Error Anatomy from Labbé 2019 Table 3 (How `nomad_science` Eliminates the 25.8% FP Rate):**
  Inspecting the exact breakdown of those 40 false positives reveals every failure mode we must engineer out:
  1. **35.0% (14/40) — Wrong gene identifier extracted:** Regex grabbed a nearby gene symbol instead of the table row / sentence target. *Fix:* Parse structured tables (Lane 5 TableFormer/Docling alignment) binding sequence cells directly to row headers, and normalize all gene symbols/aliases against **HGNC / NCBI Gene** numeric `GeneId(u32)` tables!
  2. **27.5% (11/40) — Wrong targeting/non-targeting (T/NT) claim assignment:** Ambiguous context around "control" (housekeeping gene GAPDH/ACTB control vs non-targeting scrambled siRNA!). *Fix:* Explicitly separate **3 claim classes**: `GeneTargeting(GeneId)`, `HousekeepingControl(GeneId)`, and `NonTargetingControl`.
  3. **15.0% (6/40) — Non-human genome:** Paper studied mouse/rat/zebrafish/bacterial genes, but S&B only blasted human RefSeq. *Fix:* Extract organism context from Methods (`Mus musculus`, `Rattus norvegicus`, etc.) and blast against a **multi-species local BLAST+ DB** (`human`, `mouse`, `rat`, `refseq_rna`, `genomic`).
  4. **12.5% (5/40) — Incompatible experimental primers:** Site-directed **mutagenesis** primers (deliberate 1–3 bp mismatch), **methylation-specific PCR (MSP)** primers (bisulfite-converted C→T), ChIP/promoter genomic primers, or cloning **vector/restriction-overhang** adapters (5' `GAATTC` EcoRI tails). *Fix:* Detect flanking experimental cues (`bisulfite`, `MSP`, `mutagenesis`, `ChIP`, `promoter`, `pGL3`, `pcDNA`), automatically trim 5' restriction-site overhangs (6–12 nt) before re-blasting, and check **both** mRNA (`refseq_rna`) and genomic DNA (`human_genomic` / intron-exon junctions) using local `blastn -task blastn-short -word_size 7 -dust no`!
  5. **Reverse-complement & RNA/DNA normalization:** Always test exact strand + reverse complement + `U → T` conversion and check for **exact primer-pair amplicon validity** (forward + reverse binding opposite strands within 50–1,500 bp on the claimed transcript/genomic locus, catching paper-mill swapped primers!).

### 6.2 Misidentified & Cross-Contaminated Cell Lines (`ICLAC` + `Cellosaurus`)
- **Empirical Scale (`03_horbach2017_ghosts_of_hela_iclac.pdf`):** Horbach & Halffman identified **32,755 primary research articles** using ICLAC-registered misidentified cell lines (cited by **~500,000** downstream papers), with **57%** published after 2000 and no downward trend. Infamous HeLa-contaminated or misassigned lines (`SGC-7901`, `BGC-823`, `MGC-803`, `BEL-7402`, `SMMC-7721`, `L-02`/`HL-7702`, `HEp-2`, `KB`, `INT-407`, `Chang liver`, `Eca-109`) remain hallmarks of both legacy contamination and modern cancer paper mills.
- **Deterministic Engineering Design for `nomad_science`:**
  - Compile the offline **ICLAC Register** + **Cellosaurus** (`cellosaurus.txt`, >140,000 cell lines) into a binary memory-mapped **Aho-Corasick automaton** keyed to numeric `CellLineId(u32)` (`CVCL` integer ID) with synonym, authentic-origin, and contamination-lineage fields.
  - **False-Positive Guardrails (directly from Horbach 2017):**
    - Maintain an explicit **ambiguous short-token denylist** (`OF`, `WISH`, `KB` [kilobase], `MB` [megabase], `PC`, `OK`, `A1`, `M1`, `H4`) that ONLY fires when co-occurring within ±15 tokens of cell-culture anchor terms (`cell line`, `cells`, `ATCC`, `DMEM`, `RPMI`, `passage`, `STR`, `CVCL_`, `cultured`).
    - Distinguish **ICLAC Table 1** (*no known authentic stock exists* — e.g., `SGC-7901`, `BGC-823`, `BEL-7402`, `SMMC-7721`) from **ICLAC Table 2** (*authentic stock exists* — warn only if STR authentication / RRID is absent) and suppress alerts when the paper explicitly discusses cell-line contamination or uses HeLa intentionally!

### 6.3 Reagent & Resource Identifiers (`RRID` / `SciScore` Pattern)
- Parse all `RRID:(AB|CVCL|Addgene|IMSR|WB-STRAIN|SCR|MMRRC)_[A-Za-z0-9_-]+` tokens and antibody/reagent catalog numbers from Methods sections.
- Cross-check against offline **SciCrunch / Cellosaurus / AntibodyRegistry** integer-keyed snapshots:
  - Flag **nonexistent/hallucinated RRIDs** (common LLM/paper-mill artifact),
  - Flag **mismatched entity claims** (e.g., an `RRID:AB_*` whose registered target antigen contradicts the Western blot protein label, or an `RRID:CVCL_*` mapped to a misidentified/discontinued cell line),
  - Flag **species/tissue contradictions** (e.g., claiming human normal liver cells while citing `L-02` / `CVCL_6926`, which is HeLa cervical adenocarcinoma).

### 6.4 Crystallographic Validation (`checkCIF` / `PLATON`)
- Whenever supplementary data or inline attachments include **`.cif`** (Crystallographic Information File) or **`.fcf`** (structure factors):
  - Run offline **IUCr `PLATON` / `checkCIF`** validation and parse structured **Level A** and **Level B** alerts (e.g., `PLAT029` low data completeness, `PLAT097`/`PLAT098` impossible electron density peaks/holes, `PLAT213`/`PLAT241` Hirshfeld rigid-bond/ADP anomalies indicative of fabricated atom swaps like substituting Mn for Fe on recycled data, `PLAT410`/`PLAT420` impossible interatomic clashes, missing H-atoms).
  - Implement a native **structure-factor reflection fingerprint** (modeled on Spek's `platon -d`): hash normalized $(h, k, l, F_o^2 / \langle F_o^2 \rangle)$ tables + unit-cell Niggli-reduced cell parameters into a binary index to detect **recycled or scaled diffraction datasets** passed off as novel metal-organic frameworks (MOFs) or coordination polymers across papers!

### 6.5 Chemical Structure OCR & Consistency (`MolScribe` / `DECIMER` / `MARCUS`)
- **Empirical Baseline (`03_qian2022_molscribe.pdf`):** **MolScribe** (Swin-B encoder + autoregressive atom/bond/2D-coordinate graph decoder + symbolic chirality/R-group expansion) outperforms sequence-only SMILES decoders across synthetic and real literature benchmarks (`USPTO`, `ACS`, `Staker`, `CLEF`, `JPO`) by enforcing explicit geometric & chemical graph constraints. The 2025 **MARCUS** pipeline ensembles **DECIMER 2.1 + MolScribe + MolNexTR** for high-precision structure extraction.
- **Forensic Cross-Checks in `nomad_science`:**
  1. Run chemical structure segmentation (`DECIMER-Segmentation` / YOLO chemical-panel detector) -> **MolScribe** (+ optional DECIMER consensus) -> **RDKit** sanitization and canonical **InChIKey** (`[u8; 27]`).
  2. **Chemical Validity Checks:** Flag impossible valences (e.g., pentavalent carbon, broken aromaticity, disconnected floating bonds — hallmark of AI-generated/sloppily drawn paper-mill schemes).
  3. **Text-vs-Figure Consistency:** Compare RDKit-computed molecular formula & exact monoisotopic mass against reported **HRMS** (`calcd for C_x H_y N_z O_w [M+H]+`), **IUPAC name / SMILES** in text/SI, and **elemental analysis** (catching papers where text discusses Molecule A while Scheme 1 depicts unrelated Molecule B!).

---

## 7. Code-Level Anatomy of Quarantined Repositories

Direct source inspection of all 7 quarantined repositories (`papers/frumentarii/03_quarantine_fragment.md`) surfaced reusable design patterns **and concrete bugs/anti-patterns to avoid**:

| Repo | License | Reusable Engineering Patterns | Bugs / Anti-Patterns Caught in Source |
| :--- | :--- | :--- | :--- |
| **`rsiil`** | MIT | `F1_CTP` pair-consistent copy-move metric (`evaluation/metrics.py`); realistic compound-figure template compositor + inter/intra-panel forgery synthesizer (`forgery_lib/figure/`). | Pre-2023 detectors (`FE-CMFD-HFPM`, `oversegmentation`) rely on hand-tuned legacy descriptors; duplicated `.ipynb_checkpoints/*.py` left in tree. |
| **`sherloq`** | GPL-3.0 | Comprehensive reference catalog of 30+ classical pixel/DCT/ELA/JPEG-ghost/PRNU/resampling/wavelet analyzers + clean visual overlay UX. | `cloning.py` uses `BFMatcher(NORM_HAMMING, crossCheck=True).radiusMatch` (breaks on 3+ repeated copies!) + **O(M²) Python nested loop** checking `abs(d0 - d1) <= min_dist` (translation-only; misses scale/rotation/flip). |
| **`trufor`** | **GRIP-UNINA Non-Commercial** | Modular 5-stage graph (`NP++` DnCNN -> CMX `dual_segformer` -> `loc_head` + `conf_head` + `det_head`); **calibrated reliability map** explicitly predicting false-alarm regions. | **License prohibits commercial/industrial use.** Collapses on AI-inpainted Western blots (`0.490` AUC on Cleanup) and biomedical CSTD (`0.104` pixel MCC). |
| **`ai-wblots-detector`** | Unspecified | Clean implementation of 40-D GLCM (`[4,8,16,32]` px, `[0, π/2]`) and `H/8 × W/8` `PATCH-FFT-PEAKS` residual extractors (`code/artifacts.py`, `code/filters.py`). | **Off-by-one bug** in `code/filters.py:34` & `exps/extract_features.py:67`: `mean_filter[2, 2] = 0` zeroes the corner instead of center `[1, 1]`. Brittle under JPEG & GAN-Blot. |
| **`figex2`** | Unspecified | Caption-free visual-conditioned panel detection via `[DET]` trigger coupling VLM hidden states into `DAB-DETR` (`model/FigEx2_dab_detr.py`). | Requires 8B VLM + L40S/A100 GPU; inference-only repo (training code/data not yet released); overkill for routine clean-grid figures. |
| **`exsclaim`** | GPL-3.0 | Modular panel + **Faster-RCNN scale-bar detector** + **CRNN/CTC scale-label OCR** (`figures/scale/`) turning visual scale bars into physical `nm/px`. | Legacy YOLOv3 detector; hardcoded Google Drive checkpoint IDs; brittle regex caption parser (`captions/regex.py`). |
| **`vlm-ensemble-chart`** | Apache-2.0 | Fuzzy row/col alignment + support pruning (`0.2`) + **per-cell median** + **MAD `VarianceConvergence`** early stopping + 4-renderer synthetic chart harness (`matplotlib`/`seaborn`/`plotly`/`bokeh`). | **Broken import in upstream commit `f6efaa9f`:** `src/adaptive/aggregation.py:19` imports `from scripts.ensemble import ...` after `scripts/` was removed. |

---

## 8. Concrete Architecture & Direct-Oracle Plan for `nomad_science`

### 8.1 Native Data Model (Strict `BLACKBIRD.md` & `AGENTS.md` Compliance)
- **Zero string primary keys:** All internal entities use fixed-width integer IDs (`DocId(u64)`, `PageId(u64)`, `FigureId(u64)`, `PanelId(u64)`, `TraceId(u64)`, `ReagentClaimId(u64)`, `FindingId(u64)`, `RunId(u64)`). External identifiers (DOIs, `BLAKE3` content digests, filenames, RRIDs, HGNC symbols, `CVCL` accessions, InChIKeys) are stored as indexed property columns/lookup tables, never primary keys.
- **Zero JSON internal data model:** Pipelines pass owned native structs (Rust structs / Python `dataclass` + NumPy/Arrow typed arrays) and persist to **SQLite/DuckDB integer-keyed relational tables + Apache Arrow/Parquet columnar batches + memory-mapped binary descriptor slabs (`mmap` `fp16` / `u8` PQ codes + RLE bitmasks)**. JSON is emitted *strictly* at external CLI/HTTP export boundaries.

### 8.2 Concrete Component Pipeline & Failure Semantics

```mermaid
flowchart LR
    Ingest["PDF/SI Extractor<br/>(DocId -> Pages, Raster/Vector, Text, CIF)"] --> Panelizer["Stage 1: Panelizer<br/>(YOLO Panel+Mask+ScaleBar<br/>+ FigEx2 Fallback)"]
    Ingest --> DetReg["Tier-0 Deterministic Checks<br/>(ICLAC/Cellosaurus Trie,<br/>Local BLASTN, RRID, checkCIF)"]
    Panelizer --> ModRouter["Modality Classifier<br/>(Microscopy/Blot/FACS/Plot/Spectrum/Chem)"]
    ModRouter --> VisIdx["Tier-1/2 Visual Forensics<br/>(DINOv2 FAISS + CLAHE-RootSIFT/MAGSAC<br/>+ BioTamperNet/CSTD + Null p-value)"]
    ModRouter --> SynthTri["Advisory Synthetic Triage<br/>(JPEG-Gated Residual/Patch Anomaly)"]
    ModRouter --> PlotSpec["Plot & 1D-Spectra Forensics<br/>(Vector Stream -> Chunked Self-Ensembled VLM<br/>+ Noise-Residual Spectral Index)"]
    ModRouter --> ChemOCR["Chemical Graph Verifier<br/>(MolScribe + RDKit Valence/HRMS/SMILES)"]
    DetReg --> Store[("Binary Evidence Store<br/>(Integer-Keyed Tables +<br/>RLE Masks + Arrow/Parquet)")]
    VisIdx --> Store
    SynthTri --> Store
    PlotSpec --> Store
    ChemOCR --> Store
```

| Component | Reads | Computes | Emits / Writes | On Failure |
| :--- | :--- | :--- | :--- | :--- |
| **`Panelizer`** | `FigureId(u64)`, raw image/PDF XObject bytes, optional PDF vector clip paths | Sub-panel bounding boxes, `nested_inset_of` DAG, RLE `text_exclusion_mask`, `ScaleBarMeasurement`, modality enum `u8` | Rows in `panels` table (`PanelId(u64)` PK) + binary RLE mask blob | Writes `PanelizeFailure(FigureId, ErrorCode)` event; falls back to whole-figure single `PanelId` tagged `Unsegmented=true`. |
| **`VisualIndexEngine`** | `PanelId(u64)`, cropped RGB tensor, `text_exclusion_mask` | DINOv2 global + 2×2 sub-crop `fp16` embeddings; 8-dihedral FAISS IVF-PQ candidate retrieval | Top-K candidate edges `(PanelId, PanelId, DihedralOp, CosineDist)` into binary candidate queue | If index shard unavailable, writes `IndexUnavailable` event and continues intra-document matching cleanly. |
| **`GeometricCopyMoveVerifier`** | Candidate panel pairs & single panels (IDD) | Masked CLAHE + 2×–4× upscaled RootSIFT (`ct=0.001`) + G2NN + HDBSCAN + USAC-MAGSAC similarity/affine/reflection + warped NCC/SSIM + Acuna null $p$-value + scale-bar ratio check | `VisualMatch` binary record (`FindingId`, pair IDs, `3x3` float32 homography, RLE matched-region masks, NCC, null $\log p$, scale-contradiction flag) | Writes `VerifyTimeout`/`InsufficientKeypoints` metric; routes textureless blot/gel panels to neural affinity/CSTD localizer. |
| **`NeuralBioLocalizer`** | Blot/Gel, Microscopy, FACS panels | Affinity-guided linear SSM duplication mask + CSTD sharp-transition edge score; JPEG-gated synthetic-anomaly score (strictly `AdvisoryReview`) | Compressed `u8` probability heatmap + `u8` confidence map + `FindingId` | If GPU OOM, tiles image (`512×512`, 64 px overlap) on CPU/GPU; if still failing, writes `LocalizerSkipped` event. |
| **`ChartForensicsEngine`** | `Plot` panels + PDF vector stream + parsed text/table numbers | Vector bar/error-bar/point extraction; else strip/tile-chunked self-ensembled VLM extraction + MAD uncertainty + Goel geometric grid-collapse & ink-hit check | `ExtractedSeries` Arrow table + `PlotTextMismatch` / `ClonedErrorBars` / `ChartExtractionUncertain` findings | If collapse detected or `MAD > tol`, emits `ChartExtractionUncertain` (NEVER emits a false contradiction finding). |
| **`SpectraForensicsEngine`** | `Spectrum1D` panels + PDF vector stream | Vector Bezier/non-monotonicity check; raster polyline extraction; AsLS/SG detrended peak-masked noise residual $r(x)$; forward/reverse FFT NCC + intra-trace autocorrelation + corpus 1D noise LSH | `TraceId(u64)` binary float32 residuals + `IdenticalSpectralNoise` / `BezierHandDrawnSpectrum` / `PeriodicNoiseTile` findings | If >12 overlapping curves cannot be color-separated cleanly, emits `TraceSeparationAmbiguous` and skips noise comparison. |
| **`DeterministicDomainEngine`** | Extracted text/tables, `.cif`/`.fcf` attachments, `ChemStructure` panels | Local `blastn-short` + HGNC gene-claim audit; ICLAC/Cellosaurus Aho-Corasick trie + context gate; RRID snapshot lookup; offline `PLATON`/`checkCIF` + `.fcf` reflection hash; MolScribe + RDKit sanitization/HRMS check | High-precision `FindingId` records with exact matched registry integer IDs (`GeneId`, `CellLineId`, `RridId`, `AlertCode`) | If an offline DB snapshot is missing/stale, emits `RegistryUnavailable(RegistryKind)` and fails closed (never guesses). |

### 8.3 Direct-Oracle Verification Strategy (Tier 4–7 Oracles, Zero "No-Crash" Demos)
Every detector in Lane 3 MUST pass **four orthogonal oracle classes** before merging:

1. **Synthetic Ground-Truth Injection Oracles (Specification Oracle — Tier 7):**
   - *Visual CMFD/Splicing:* Clean-room `RSIIL`-style generator injecting exact known transformations (copy-move, inter-panel overlap, $90^\circ/180^\circ/270^\circ$ rotation, flip, $0.7\times$–$1.4\times$ scale, aspect stretch, brightness/contrast/gamma shift, JPEG Q=60..95, gel lane splice, scale-bar mismatch) evaluated strictly with **`F1_CTP`** (requiring both paired components under matching IDs!).
   - *Spectra:* Synthetic XRD/FTIR/NMR/CV generator injecting (a) vertically scaled & shifted cloned noise segments, (b) reversed noise segments, (c) periodic tiled baselines, and (d) sparse cubic Bezier fake curves — verifying exact recall of injected clones AND **0% false positives** when two distinct simulated samples share identical physical crystal peaks (e.g., identical ZnO Bragg peaks) with *independent* Poisson shot noise!
   - *Plots:* Four-backend synthetic chart harness (`matplotlib`/`seaborn`/`plotly`/`bokeh`) injecting deliberate mean mismatches, `SD↔SEM` swaps, pixel-identical error bars, and dense 300-point scatter clouds testing Goel collapse detection.
   - *Domain Registries:* Synthetic paper fixtures with injected mismatched primers (1-nt typo vs swapped gene vs non-targeting scrambled matching a real human gene vs legitimate mutagenesis/MSP/mouse/EcoRI-overhang primers), HeLa-contaminated lines (`SGC-7901`, `BGC-823`) vs ambiguous tokens (`KB` kilobase, `OF`, `WISH`), broken-valence molecules, and Level-A-alert `.cif` files.
2. **Metamorphic Invariance Oracles (Tier 4):**
   - For any matched panel pair $(A, B)$, re-running after applying any dihedral transform $g \in D_4$, monotonic contrast stretch, JPEG Q=85 re-encoding, or cropping 25% of non-overlapping border MUST preserve detection and yield a homography satisfying $H' \approx g \circ H$ within 2 px RMS.
   - For any matched 1D spectrum pair $(s_1, s_2)$, applying affine intensity transform $s_2' = 3.7 s_2 - 42.0$ and horizontal shift $\Delta x$ MUST preserve the exact normalized noise cross-correlation $r_{\max}$ within $\pm 0.02$.
3. **Real Public Ground-Truth Regression Oracles (Model/Empirical Oracle — Tier 6):**
   - Public retracted-paper test splits from **BioFors**, **Recod.ai/LUC**, **Labbé & Byrne Corpus P/U**, and **Horbach 2017** ICLAC benchmarks (never any private/local corpus).
4. **Negative-Control False-Positive Rate (FPR) Oracles (Property Oracle — Tier 5):**
   - Run all detectors over pristine clean controls (authentic raw lab Western blots from `WesternBlot46K` B-1/B-2, pristine BioFors training papers, legitimate nested insets, multi-sample XRD spectra sharing crystalline phases with independent noise, authentic mouse/mutagenesis primers, and valid `checkCIF` structures) asserting hard FPR ceilings (`< 0.5%` on deterministic domain checks and geometric CMFD; explicit `AdvisoryReview` tagging on synthetic-image scores).
