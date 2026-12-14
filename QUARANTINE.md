# Quarantine Manifest

Tracked manifest for all **40** open-source forensic reference implementations and benchmark harnesses stored in gitignored `quarantine/`.

Every entry records its upstream URL, author/organization, pinned commit SHA, acquisition date (`2026-12-13`), license, canonical post-strip tree SHA-256 digest, role in `nomad_science`, and exact restoration command. All repositories were shallow-cloned with `GIT_LFS_SKIP_SMUDGE=1`, inspected prior to stripping, cleaned of all nested `.git` directories and `.DS_Store` files (verified zero remaining), and hashed under one uniform tree-digest algorithm.

> **Hard Policy (from `BLACKBIRD.md` & `AGENTS.md`):** Never ship third-party code from `quarantine/` in `nomad_science`. Reference trees exist strictly for algorithm study, fault-mode inspection, and oracle cross-checking. Pay special attention to license guardrails below (`AGPL-3.0`, `GPL-3.0`, GRIP-UNINA Non-Commercial `trufor`, `MinerU` commercial threshold, and unlicensed academic repos).

To recreate and verify the entire `quarantine/` tree on a fresh host:

```sh
bash scripts/restore_quarantine.sh
bash scripts/restore_quarantine.sh --verify
```

## Canonical Tree-Hash Definition

Every `Post-Strip Tree SHA-256` below is computed over the post-strip directory by sorted `os.walk`, hashing each symlink as `relpath_posix_utf8 + b"\0L\0" + sha256(link_target_utf8).digest()` and each regular file as `relpath_posix_utf8 + b"\0F\0" + sha256(file_bytes).digest()`.

---

## Lane 1 — Statistical Forensics & Numerical Integrity (7 Entries)

| # | Directory | Upstream Repo | Pinned Commit SHA | License | Files (Symlinks) | Bytes | Post-Strip Tree SHA-256 |
| ---: | :--- | :--- | :--- | :--- | ---: | ---: | :--- |
| 1 | `quarantine/scrutiny` | `https://github.com/lhdjung/scrutiny.git` | `58f69dcb414e8b3084ae79aade4a5888459317f8` | MIT | 307 (0) | 2,746,316 | `f684bbf24c939dd6924491d340c1ab5884b2de349fe40e535dbe4022db31fbc5` |
| 2 | `quarantine/unsum` | `https://github.com/lhdjung/unsum.git` | `012b92faa9c576dd882a03accf3b0fb1f4eecd43` | MIT | 118 (0) | 684,575 | `0123dc1785693f85e407f9e73e422b45c64e538dfd6b296a400656a18b3dd92a` |
| 3 | `quarantine/statcheck` | `https://github.com/MicheleNuijten/statcheck.git` | `1088bb199331145c4eaa4cbdb14e79ba02bafa92` | GPL-3 | 91 (0) | 1,871,197 | `7310e56947d70b44fc51a2e99f1757990f8d4cbe0ba8f49753bf4c714c693466` |
| 4 | `quarantine/JATSdecoder` | `https://github.com/ingmarboeschen/JATSdecoder.git` | `5093f85c0f562ffc62929f79479ad05b7333b16b` | GPL-3 | 105 (0) | 1,616,886 | `7b60107e1cbece30fe33b3ee726a24227d9460e6fecc7d8a0634211b778d6fe9` |
| 5 | `quarantine/rsprite2` | `https://github.com/LukasWallrich/rsprite2.git` | `78231f75751eb5f34cd53f5d8391a4baf7b2cb3b` | MIT | 45 (0) | 302,809 | `1f106ad021c368961457852cee84961c58b14a3b8cfaf35e913f2bd42d27029c` |
| 6 | `quarantine/reappraised` | `https://github.com/cran/reappraised.git` | `9edf826240afb0dfe4619c8982cf1aee7cca6cfe` | MIT | 48 (0) | 1,090,087 | `aaa8934fe91a444dc35f443dce782095e3539824b0c9abcfeb5961aa012d5275` |
| 7 | `quarantine/strait` | `https://github.com/ianhussey/strait.git` | `f805fbe7b26b13cd46d6ad13fac5c2aaacd3071f` | MIT | 162 (0) | 17,651,588 | `cc99b333fd147d8767133987813ec97e975bc3dcd6e4f21b20d4e06882afee8e` |

- **`scrutiny` (`lhdjung`, v1.0.0, 2026-11-11):** Dekker two-product + arbitrary-precision integer GRIM/GRIMMER/DEBIT, Loeschian/Legendre small-$N$ attainability, 15-mode rounding oracle suite.
- **`unsum` (`lhdjung` & Larigaldie, v0.3.0, 2026-11-27):** Rust `closure-core` FFI for exhaustive sample reconstruction (`CLOSURE`), streaming Parquet batches, and Popoviciu Horns index ($h$).
- **`statcheck` (`MicheleNuijten`, v1.6.1.9000, 2026-10-29):** Baseline APA NHST extractor & fault anatomy (negated `RGX_CHI2`, zero-crossing `abs(low_stat)` bug, unrounded fractional `df`, global one-tail suppression).
- **`JATSdecoder` (`ingmarboeschen`, v1.3.1, 2026-12-04):** NISO-JATS XML sectioned extraction & non-APA statistical reporting coverage (`character_standardStats.R`); flat `criticalDif = 0.02` cautionary anti-pattern.
- **`rsprite2` (`LukasWallrich`, v0.2.1.9002, 2026-09-09):** Stochastic SPRITE witness finder with multi-item Likert lattices and frequency restrictions.
- **`reappraised` (`cran/reappraised`, Bolland, v0.2, 2026-03-05):** Carlisle Monte Carlo baseline ANOVA + Stouffer combination, 3,585-trial baseline matching-rate table, binomial/hypergeometric arm-size balance, terminal-digit restoration.
- **`strait` (`ianhussey`, v0.5.0, 2026-11-23):** Analytic demotion decomposition (`BRIMMEST` / `certify_analytic`) catching bounded-integer "top-zone phantoms" that pass GRIM+GRIMMER, plus Cronbach's $\alpha$ Gini-envelope SD floors.

Detailed Lane 1 notes: [`papers/frumentarii/01_quarantine_fragment.md`](papers/frumentarii/01_quarantine_fragment.md).

---

## Lane 2 — Paper Mills, Tortured Phrases, AI-Slop & Citation Graphs (7 Entries)

| # | Directory | Upstream Repo | Pinned Commit SHA | License | Files (Symlinks) | Bytes | Post-Strip Tree SHA-256 |
| ---: | :--- | :--- | :--- | :--- | ---: | ---: | :--- |
| 8 | `quarantine/torturedcheck` | `https://github.com/giladfeldman/torturedcheck.git` | `de4c8dab7b4613cc9875cd8e215d0e2d1428d556` | AGPL-3.0-only (data: CC BY 4.0) | 20 (0) | 1,074,721 | `3fce86bbb04c1e2312c0b0472a6396be1837614dc9ffc04d4e47ebc6a64e84f5` |
| 9 | `quarantine/systematic_fraud` | `https://github.com/amarallab/systematic_fraud.git` | `5a55073e44867c78abb7cb7c8a58fa6c88dead5a` | GPL-3.0 | 90 (0) | 16,471,228 | `50eda795cd7f320cdffed3b7de20947a9b112d647c83e8b638b14daa4ba0304d` |
| 10 | `quarantine/llm-excess-vocab` | `https://github.com/berenslab/llm-excess-vocab.git` | `53db991afc251782106cd817a1c3fa47a4d41781` | MIT | 61 (0) | 41,869,486 | `84710a6a9dc98b8d51e24a140445a13235cf92bb857a40803d58c58901932ec5` |
| 11 | `quarantine/refchecker` | `https://github.com/markrussinovich/refchecker.git` | `adf692d95f7c2e1e6bee132832ff7a1868227896` | MIT | 3,675 (9) | 49,967,798 | `6ff539316826a07d684e37a9a8e5077e08295c11d59bd70b19fc105ce2052d49` |
| 12 | `quarantine/journal-citation-cartels` | `https://github.com/skojaku/journal-citation-cartels.git` | `e76e4e8657e1edee721d0badb6296bca448349b3` | BSD-2-Clause | 37 (0) | 2,662,439 | `bb1530355842c0c920118dbba9f12ffd1aa1c8b902b6b7abe7f8b8222d8d9190` |
| 13 | `quarantine/retractobot` | `https://github.com/ebmdatalab/retractobot.git` | `7da1f5bd40030fdb441f328a19e8c5e937125868` | MIT | 80 (0) | 510,725 | `ad2e924d3101d14086f2082222f31eb80bfcdecefcee0f88ca0e609fa127f349` |
| 14 | `quarantine/peer-review-collusion-detection` | `https://github.com/sjecmen/peer-review-collusion-detection.git` | `7c969790d8ed66a9a5b097906597fa6bd17161d8` | None (All Rights Reserved — study only) | 17 (0) | 67,733 | `7e292e00fce07fb46098218b1407620ad79c41c024b5cf2b9891867c07f4253d` |

- **`torturedcheck` (`giladfeldman`, 2026-11-19):** Bundles PPS 7,942-pair CC BY 4.0 lexicon (`2026-03-06`), NFKD + invisible/bidi normalization with character offset map, compound/gap guards, 98-term precision whitelist, density floor, and `not_checked` sentinel.
- **`systematic_fraud` (`amarallab`, PNAS 2025, 2025-08-27):** Exact FFT Poisson-binomial + BH-FDR editor-enrichment tests, PubPeer co-comment SBM clustering with publisher/year entropy, and doubling-time models.
- **`llm-excess-vocab` (`berenslab`, SciAdv 2025 + 2026 updates, 2026-05-22):** 900 annotated excess words + 362,442 × 15 PubMed yearly matrix for corpus-level (not single-paper) LLM style drift monitoring.
- **`refchecker` (`markrussinovich`, 2026-12-12):** Multi-source citation verification waterfall (local S2 SQLite → arXiv → S2 → OpenAlex → Crossref → DBLP → ACL → **DataCite DOI fallback**), deterministic OCR/non-paper guards, and `<40%/<60%` author-overlap hallucination rules.
- **`journal-citation-cartels` (`skojaku`, 2020-07-02):** CIDRE Degree-Corrected SBM null model + BH-FDR pruning + iterative donor/recipient core peeling for directed citation-cartel detection.
- **`retractobot` (`ebmdatalab`, 2024-07-16):** Retracted-citation temporal date-granularity reconciliation (`y`/`m`/`d` across messy `MedlineDate`) + cautionary string-PK anti-pattern (`pmid::float`).
- **`peer-review-collusion-detection` (`sjecmen`, 2024-12-16):** Benchmark of Densest Subgraph, Optimal Quasi-Clique, TellTail, and FRAUDAR with C++ clique/biclique counters and synthetic planted-clique oracles.

Detailed Lane 2 notes: [`papers/frumentarii/02_quarantine_fragment.md`](papers/frumentarii/02_quarantine_fragment.md).

---

## Lane 3 — Visual, Image, Plot, Spectra & Domain-Artifact Forensics (8 Entries)

| # | Directory | Upstream Repo | Pinned Commit SHA | License | Files (Symlinks) | Bytes | Post-Strip Tree SHA-256 |
| ---: | :--- | :--- | :--- | :--- | ---: | ---: | :--- |
| 15 | `quarantine/rsiil` | `https://github.com/phillipecardenuto/rsiil.git` | `e918fc72e19efac55d911dfb61e3beba3bdc55e8` | MIT (code) / CC-BY-4.0 (data) | 696 (0) | 51,200,048 | `9b133330413a0f8b30e13f7c671e73733403cd570555fc215f399d110c62eb13` |
| 16 | `quarantine/sherloq` | `https://github.com/GuidoBartoli/sherloq.git` | `3fe95fcb56037e47e2eefbc2d3785804a31a74f5` | GPL-3.0 | 1,541 (0) | 273,508,177 | `39070a7bd93e64fcd951a08aca461db7457d4eacb3e5bb41b38c1eaaa97908d8` |
| 17 | `quarantine/trufor` | `https://github.com/grip-unina/TruFor.git` | `ae54475df6f41a491d7615100feb19263dec13f7` | GRIP-UNINA Non-Commercial Research | 116 (0) | 213,944,694 | `6cbf0ee35f8c6aef43ac1dea4216893c4cc9613f4c1701cb5b4309560d82fc65` |
| 18 | `quarantine/ai-wblots-detector` | `https://github.com/phillipecardenuto/ai-wblots-detector.git` | `e9c20d209d257df6668110c40440d8b67d9a92ed` | Unspecified (Academic — study only) | 31 (0) | 2,474,200 | `cfd0be93f6d5cbda8feb5b29514c9279a94a9d9341f352f960d2d2b32fa9f9e4` |
| 19 | `quarantine/figex2` | `https://github.com/Huang-AI4Medicine-Lab/FigEx2.git` | `d95df2078060702486285af80fb30c79d2842bd8` | Unspecified (Academic — study only) | 17 (0) | 937,943 | `0d98282d23f9d9c4aacb11b00569e0a832f99c8bc75821d076f3a3c935d67e93` |
| 20 | `quarantine/exsclaim` | `https://github.com/MaterialEyes/exsclaim.git` | `003400ee7486568cd229d3ff012613baa2fa6554` | GPL-3.0 | 151 (0) | 8,211,996 | `8f3ed8766f37931b5b30efe180cf9c1f9d286929b53603adc4504619a6652b7e` |
| 21 | `quarantine/vlm-ensemble-chart` | `https://github.com/tberkane/vlm-ensemble-chart.git` | `f6efaa9f2287096b968d3d082fda33a5061fe89f` | Apache-2.0 | 30 (0) | 176,094 | `1dbd32fb31ff32061181b57354d19374d81e9c2ccbf67d1e2bcea0f20ee03d15` |
| 40 | `quarantine/figure-screen` | `https://github.com/CHandmer/figure-screen.git` | `53147c665afad023896003d5913fdffcbb65d77f` | MIT | 19 (0) | 132,419 | `4b67dd218da20ba7886f64301e73ccafb3834caabca5906f0fab0a0c0bc8b8fd` |

- **`rsiil` (`phillipecardenuto`, 2025-03-27):** Synthetic multi-panel scientific forgery generator (`forgery_lib`) and pair-consistent `F1_CTP` evaluation oracle.
- **`sherloq` (`GuidoBartoli`, 2026-07-16):** Classical pixel/DCT/ELA/JPEG-ghost/PRNU/resampling forensic suite + cautionary `crossCheck=True` O(M²) translation-only cloning anti-pattern.
- **`trufor` (`grip-unina`, 2025-05-29):** Dual-stream RGB + `Noiseprint++` SegFormer with calibrated reliability/confidence maps (`conf_head`); **strictly non-commercial license — study only**.
- **`ai-wblots-detector` (`phillipecardenuto`, 2025-01-17):** Explainable `FFT-PEAKS`, `PATCH-FFT-PEAKS`, and GLCM features for synthetic Western blot attribution (with documented `mean_filter[2,2]=0` upstream bug).
- **`figex2` (`Huang-AI4Medicine-Lab`, 2026-09-06):** Qwen3-VL-8B + `[DET]` trigger + DAB-DETR caption-free compound-figure panel separator.
- **`exsclaim` (`MaterialEyes`, 2022-03-26):** Classical 5-stage compound figure separator including microscopy scale-bar detection + CRNN/CTC `nm/px` unit extraction.
- **`vlm-ensemble-chart` (`tberkane`, 2026-05-26):** Self-ensembling VLM chart extractor (fuzzy table clustering, per-cell median, MAD early stopping) + 4-library synthetic chart generator.
- **`figure-screen` (`CHandmer`, 2026-12-10):** MIT-licensed author-centric cross-paper figure reuse pipeline (4-copy contrast-inverted RootSIFT, 16-NN crowd ratio `d < 0.7 * d_16`, IVF spherical k-means, curve-ink plot channel, ECC + high-pass NCC shifted-control verification), plus Lehmer-code `K=7` PRNG seed matcher (`seeded_rng.py`) and exact monotone SEM `CR`/`AVE` checker (`sem_check.py`).

Detailed Lane 3 notes: [`papers/frumentarii/03_quarantine_fragment.md`](papers/frumentarii/03_quarantine_fragment.md) and [`papers/frumentarii/07_handmer_scienceaudit.md`](papers/frumentarii/07_handmer_scienceaudit.md).

---

## Lane 4 — Semantic, Logical, Non-Sequitur & AI Auditing (7 Entries)

| # | Directory | Upstream Repo | Pinned Commit SHA | License | Files (Symlinks) | Bytes | Post-Strip Tree SHA-256 |
| ---: | :--- | :--- | :--- | :--- | ---: | ---: | :--- |
| 22 | `quarantine/skepthical-benchmark` | `https://github.com/inigozubeldia/skepthical-benchmark.git` | `c82f204a4bbe580f80bb8b9f77cbb310385dbde6` | MIT (code) / CC-BY-4.0 (data) | 2,074 (0) | 26,720,448 | `65b69fd8a26bd96321a8aa897b4efe6b64600bf440ff5411f526fb995e480d28` |
| 23 | `quarantine/RegCheck` | `https://github.com/JamieCummins/RegCheck.git` | `e1c7ec28e9e3c2357a0f43f0a763e4eddea3b4c5` | AGPL-3.0 | 219 (0) | 12,370,026 | `3ab3083997dfb7cac3e8c557b55bef71468bcdaa9b24d34d997ec62191089d5c` |
| 24 | `quarantine/paper-qa` | `https://github.com/Future-House/paper-qa.git` | `c692d0dfeac4a0296599f7fe21a253a58b7ac12a` | Apache-2.0 | 183 (0) | 37,717,292 | `f7437f4e6f3613e99fac1a01d561560c4d480311f59e01105dffb78a3bc9d811` |
| 25 | `quarantine/CiteGuard` | `https://github.com/KathCYM/CiteGuard.git` | `391aee8bd3204c130c6fd0db2e515a8719db682f` | MIT (code) / CC-BY-4.0 (data) | 43 (0) | 105,999,829 | `688da4194d81f9799c37d51ee46e4e1ce3c6ade989ed764f654da47ba3f1f0ba` |
| 26 | `quarantine/multivers` | `https://github.com/dwadden/multivers.git` | `a6ce033f0e17ae38c1f102eae1ee4ca213fbbe2e` | MIT | 25 (0) | 206,900 | `67ab061c8d902d6b63da0455820722836bea9536a1a63e550da4db9ecc41a261` |
| 27 | `quarantine/black-spatula-project` | `https://github.com/The-Black-Spatula-Project/black-spatula-project.git` | `a4e4fd4ff67f0dc00bc5fdf54657680e7a548810` | MIT | 11 (0) | 288,562 | `c0826d7438575d1ec2646d8ff555165c211dec119c31002081fe613a1967ce23` |
| 28 | `quarantine/PaperCorrectnessCheck` | `https://github.com/niharshah/PaperCorrectnessCheck.git` | `e82aba24361acfe2d16f561062b07f47911bad3f` | CC0-1.0 | 12 (0) | 2,196,945 | `83b20129d79275ff05263114a1add3446fbf89c861670ac32105c2f51b34201c` |

- **`skepthical-benchmark` (`inigozubeldia`, NeurIPS 2026, 2026-11-05):** Neuro-symbolic verifier (11 half-ULP numeric predicates, CAS/Wolfram + `pint` dimensional checks, cited-PDF directional contradiction) + 357-error & clean-copy FPR benchmark.
- **`RegCheck` (`JamieCummins`, ERЯOR group, 2026-12-04):** Multi-registry historical-version comparator (`ClinicalTrials.gov`, ISRCTN, EudraCT, CTIS, ICTRP, OSF) with length-preserving quote anchoring and `in_references` bibliography masking.
- **`paper-qa` (`Future-House`, 2026-10-25):** PaperQA2 + `ContraCrow` (11-level contradiction scale, decoupled extraction vs judgment), opaque chunk keys, and Crossref Retraction Watch CSV client.
- **`CiteGuard` (`KathCYM`, ACL 2026, 2026-04-12):** Retrieval-aware citation attribution agent reading cited paper content before judging support/misattribution.
- **`multivers` (`dwadden`, 2023-08-15):** Weakly-supervised Longformer local claim-evidence NLI + sentence-rationale baseline.
- **`black-spatula-project` (`The-Black-Spatula-Project`, 2024-12-23):** Concrete first-gen anti-pattern (raw `pdftotext` → single-shot LLM with zero symbolic verification or abstention).
- **`PaperCorrectnessCheck` (`niharshah`, CMU, 2024-07-29):** Three human-engineered error-injected manuscript + supplementary code/data fixtures (`evaluation`, `optimization`, `statistical`).

Detailed Lane 4 notes: [`papers/frumentarii/04_quarantine_fragment.md`](papers/frumentarii/04_quarantine_fragment.md).

---

## Lane 5 — Bulk Document Parsing, Extraction & Triage Pipelines (7 Entries)

| # | Directory | Upstream Repo | Pinned Commit SHA | License | Files (Symlinks) | Bytes | Post-Strip Tree SHA-256 |
| ---: | :--- | :--- | :--- | :--- | ---: | ---: | :--- |
| 29 | `quarantine/olmocr` | `https://github.com/allenai/olmocr.git` | `f7cfe4c22098b154c76b6ec950d1c0a464eecf8d` | Apache-2.0 | 427 (2) | 38,389,487 | `9b444d616cbbde9722063f587ebe9b6362594d3608469cba72437517ad97322c` |
| 30 | `quarantine/docling` | `https://github.com/docling-project/docling.git` | `8020a63ab69d73335a8f2d50ff5a58f24eca3fb4` | MIT | 2,095 (8) | 219,608,037 | `dbb64a1ed8c4bd935d8b065f5f43f8af237709f07363193bcc5fffbcdc5ff3a8` |
| 31 | `quarantine/MinerU` | `https://github.com/opendatalab/MinerU.git` | `68cc59a6202a8a925654cc3e1b58207bcff71206` | MinerU Open Source (Apache-2.0 + >100M MAU / >$20M/mo threshold) | 1,521 (0) | 40,422,813 | `5f1a4426fb641d734db8b5aac097d692af6351f0ce879d52b2eefb1913bf4d02` |
| 32 | `quarantine/papermage` | `https://github.com/allenai/papermage.git` | `9cd4bb48cbedab45d0f7a455711438f1632abebe` | Apache-2.0 | 129 (0) | 56,252,036 | `002495e5cf272a654fa61a2575dea6a7d3bfebb7caadd46d316c88c290feaeb7` |
| 33 | `quarantine/marker` | `https://github.com/datalab-to/marker.git` | `6df46d7a2a352d641f0c79d648ac72582e8fbc2b` | Apache-2.0 (code) / Modified OpenRAIL-M (weights) | 281 (0) | 15,205,886 | `1e4d8e00d7e4b8e52ccec04731dc49782402b2e566d0034252231d90c1c7d410` |
| 34 | `quarantine/OmniDocBench` | `https://github.com/opendatalab/OmniDocBench.git` | `ae0617a6d15daadc7f80ccb26dfee7f25503bca3` | Apache-2.0 | 183 (0) | 12,711,980 | `7eaf03a261763da323c7ba1f85af8e03523ac0a39a1ee861ace07157e5bfa2ec` |
| 35 | `quarantine/table-transformer` | `https://github.com/microsoft/table-transformer.git` | `16d124f616109746b7785f03085100f1f6247575` | MIT | 62 (0) | 737,394 | `cc39ccb65fd1fb3c694867265461acf619d69d73f81990f64dbeebeab9f93d8b` |

- **`olmocr` (`allenai`, 2026-03-25):** Anchor-free Tier-2 VLM batch pipeline (`v0.4.0`), tail n-gram repetition-loop detector (`repeatdetect.py`), crash-recoverable queue, and binary OCR conformance tests.
- **`docling` (`docling-project`, 2026-12-12):** XXE-hardened lossless JATS 1.3 XML & LaTeX backends, bounded threaded pipeline back-pressure with per-page fault isolation, PDFium lifecycle, TableFormer, and Granite-Docling VLM pipeline.
- **`MinerU` (`opendatalab`, 2026-12-13):** Hybrid PDFium-native + lazy line-crop Unicode repair (`flash_unicode_repair.py`), PUA/`ToUnicode` CMap fault heuristics, geometric sub/superscript recovery, and 4-tier quality routing.
- **`papermage` (`allenai`, 2024-11-07):** Dual 1D span + 2D bounding-box overlay grounding architecture (and cautionary JSON/heap anti-patterns).
- **`marker` (`datalab-to`, 2026-12-08):** Hierarchical polygon block tree with per-block `text_extraction_method` and pre-edit `previous_text` provenance.
- **`OmniDocBench` (`opendatalab`, 2026-12-07):** Dec 2026 v1.6_full leaderboard, `TEDS` (`APTED`), and `CDM` visual formula equivalence evaluator.
- **`table-transformer` (`microsoft`, 2023-09-06):** DETR table post-processing with deterministic token-slotting confidence scores and 2D `GriTS` grid-table metrics.

Detailed Lane 5 notes: [`papers/frumentarii/05_quarantine_fragment.md`](papers/frumentarii/05_quarantine_fragment.md).

---

## Lane 6 — Visualization Provenance, Vector Plot Extraction & PRNG Forensics (4 Entries)

| # | Directory | Upstream Repo | Pinned Commit SHA | License | Files (Symlinks) | Bytes | Post-Strip Tree SHA-256 |
| ---: | :--- | :--- | :--- | :--- | ---: | ---: | :--- |
| 36 | `quarantine/figverify` | `https://github.com/Bowen-Sun-0728/figverify.git` | `0911ee2e777a6a67b5daa57345a510980a82dd8f` | MIT | 54 (0) | 824,826 | `a6363ef9b93286407bd9208180736a8d2b534cca81e47308146cae6a5c0c75dd` |
| 37 | `quarantine/pdf2plot` | `https://github.com/adamkucharski/pdf2plot.git` | `99a8ee1d1e24a0859fea1cd06011280734ab82cb` | MIT | 24 (0) | 180,589 | `d52bb78acad5a6b7cf2208615008e1251d1bd369d12743e934c7701b2fcc1940` |
| 38 | `quarantine/untwister` | `https://github.com/altf4/untwister.git` | `a42b8f8481b80fefc79d020bdf10fb062e76a232` | GPL-3.0 | 45 (0) | 141,635 | `efd7281ff2c57355ea101056c874172f690f34bb2172479994538e68d084b0ef` |
| 39 | `quarantine/Python-random-module-cracker` | `https://github.com/tna0y/Python-random-module-cracker.git` | `dc94a3cbe203427869d14aa88c5010706a0685ac` | MIT | 11 (0) | 23,982 | `7280c8be7339770692d55624d1248ca72b9eeb42fd856b83ccb54facdc1877cd` |

- **`figverify` (`Bowen-Sun-0728`, 2026-06-24):** Sun & Xiao (2026) PDF renderer detector (`/Producer`, `/Creator`, `/M\d+ Do` marker XObjects, `B_extract` coordinate-decimal ceiling), modality classifier, and closed-loop re-render certificates.
- **`pdf2plot` (`adamkucharski`, 2026-06-15):** Lightweight PyMuPDF/PDF.js vector path geometry extractor, Bezier sampler, and axis calibration reference.
- **`untwister` (`altf4`, 2016-01-04):** Multi-threaded C++ PRNG seed recovery engine (`glibc rand()`, `MT19937`, `java.util.Random` 48-bit LCG, PHP, Ruby).
- **`Python-random-module-cracker` (`tna0y`, 2026-05-20):** Compact MT19937 tempering-inversion (`randcrack.py`) recovering the 624-word state from raw 32-bit outputs.

Detailed Lane 6 notes: [`papers/frumentarii/06_quarantine_fragment.md`](papers/frumentarii/06_quarantine_fragment.md).
