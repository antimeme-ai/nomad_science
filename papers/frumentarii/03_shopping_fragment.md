# Frumentarius Lane 3 — Shopping List Fragment

**Lane:** `03_` (Visual, Image, Plot, Spectra & Domain-Specific Artifact Forensics)
**Date:** `2026-12-13`

Items below are paywalled, publisher-gated, account-gated, proprietary, or multi-gigabyte reference archives/databases/weights that cannot be directly mirrored or acquired without operator action, credentials, or storage allocation.

---

## 1. Paywalled / Publisher-Gated Methodology Papers

| Priority | Citation | DOI / URL | Reason Needed |
| :--- | :--- | :--- | :--- |
| **P0** | Davydiuk, N., Krieg, E., Gaitzsch, J., ..., & Besford, Q. (2025). *The rising danger of AI-generated images in nanomaterials science and what we can do about it*. **Nature Nanotechnology**, pp. 1–4. | `Nature Nanotechnology` (2025), Springer Nature paywall | Domain-specific threat analysis for synthetic TEM/SEM/AFM nanomaterials imagery and publisher counter-measures. |
| **P0** | Chaturvedi, A. P., Hibbard, A., Nelson, C., Casadevall, A., & Kullas, A. L. (2025). *ASM incorporates Imagetwin to address image duplication and preserve scientific accuracy*. **mBio**, 16(10), e01990-25. | `10.1128/mbio.01990-25` (`PMC12505991`) | Real-world publisher operational telemetry (2,627 accepted manuscripts, 3.9% pre-publication duplication rate, 0.23% acceptance revocation rate, false-positive/triage workflow). |
| **P1** | Bik, E. M., Casadevall, A., & Fang, F. C. (2016). *The Prevalence of Inappropriate Image Duplication in Biomedical Research Publications*. **mBio**, 7(3), e00809-16. | `10.1128/mBio.00809-16` (`PMC4941872`) | Canonical Category I (simple duplication), Category II (repositioning/rotation), Category III (alteration/splicing) forensic taxonomy across 20,621 screened papers. |
| **P1** | Bik, E. M., Fang, F. C., Kullas, A. L., Davis, R. J., & Casadevall, A. (2018). *Analysis and Correction of Inappropriate Image Duplication: the Molecular and Cellular Biology Experience*. **Molecular and Cellular Biology**, 38(20), e00309-18. | `10.1128/MCB.00309-18` | Quantitative editorial cost/turnaround comparison of pre-publication vs post-publication image screening. |
| **P1** | Park, Y., West, R. A., Pathmendra, P., Capes-Davis, A., Cabanac, G., & Byrne, J. A. (2022). *Identification of human gene research articles with wrongly identified nucleotide sequences*. **Life Science Alliance**, 5(4), e202101203. | `10.26508/lsa.202101203` | Large-scale `Seek & Blastn` corpus screening across *Gene* (2007–2018) and *Oncology Reports* (2014–2018) establishing false-positive filters and real-world sequence-error prevalence. |
| **P1** | Spek, A. L. (2020). *checkCIF validation ALERTS: what they mean and how to respond*. **Acta Crystallographica Section E**, 76(1), 1–11. | `10.1107/S2056989019016244` | Canonical Level A/B/C alert definitions and structure-factor fraud (`platon -d`) methodology for CIF verification. |
| **P1** | Menke, J., Roelandse, M., Ozyurt, B., Martone, M., & Bandrowski, A. (2020). *The Rigor and Transparency Index Quality Metric for Assessing Biological and Medical Science Methods*. **iScience**, 23(11), 101698. | `10.1016/j.isci.2020.101698` | SciScore NLP extraction architecture and RRID resolution benchmarks across >1.5M PMC methods sections. |
| **P2** | Bucci, E. M. (2018). *Automatic detection of image manipulations in biomedical literature*. **Cell Death & Disease**, 9, 400. | `10.1038/s41419-018-0430-3` | Early automated biomedical duplication pipeline and human-verified false-positive characterization. |
| **P2** | Song, J., et al. (2025). *FigEx: Aligned Extraction of Scientific Figures and Captions*. **EMNLP 2025** (ACL Anthology). | ACL Anthology (2025) / `github.com/Huang-AI4Medicine-Lab/FigEx` | Caption-conditioned baseline paired with `FigEx2` (`arXiv:2601.08026`) and `BioSci-Fig` dataset construction details. |
| **P2** | Rajan, K., Weißenborn, L., Lederer, M., Steinbeck, C., et al. (2025). *MARCUS: Molecular Annotation and Recognition for Curating Unravelled Structures*. **Digital Discovery** / ChemRxiv (2025). | RSC *Digital Discovery* / ChemRxiv | Ensemble OCSR workflow (`DECIMER` + `MolScribe` + `MolNexTR` + LLM text cross-checking) for chemical structure verification. |

---

## 2. Gated / Multi-GB Benchmark Datasets (For Direct-Oracle Evaluation)

| Priority | Dataset | Source / Access Gate | Size & Contents |
| :--- | :--- | :--- | :--- |
| **P0** | **Recod.ai/LUC Scientific Image Forgery Detection** | Kaggle Competition (`recodai-luc-scientific-image-forgery-detection`, requires Kaggle account + rules acceptance) | Pixel-level copy-move ground-truth masks derived from hundreds of confirmed forgeries across >2,000 retracted papers; includes SCIFOR/ICIP 2026 winning baseline evaluation split. |
| **P0** | **BioFors** (full image archive) | USC ISI (`vimal-isi-edu/BioFors` + institutional download request) | 47,805 cropped biomedical images from 1,031 open-access papers across Microscopy, Blot/Gel, FACS, and Macroscopy with EDD, IDD, and CSTD pixel masks. |
| **P0** | **RSIID** (Recod.ai Scientific Image Integrity Dataset) | Zenodo (CC-BY-4.0, multi-GB archive linked from `phillipecardenuto/rsiil`) | 39,423 synthetically tampered Simple and Compound scientific figures (26,496 train / 12,927 test) with object-ID ground-truth maps for `F1_CTP` evaluation. |
| **P1** | **WesternBlot46K** (GAN-Blot benchmark) | `github.com/YoursEver/GANBlot` (external dataset link, Sep 2026) | 46,000+ controllable structure-style synthetic Western blots + authentic lab-cropped, lab-full, and publication-cropped control splits + ImageTwin/Proofig evaluation reports. |
| **P1** | **WB-ChartExtract** | Hugging Face / `tberkane/vlm-ensemble-chart` (May 2026) | High-density World Bank charts (~7× denser than ChartQA) rendered across 4 libraries (`matplotlib`, `seaborn`, `plotly`, `bokeh`) with exact ground-truth numerical tables. |
| **P2** | **Mandelli/Manjunath Western Blot Manipulation Datasets** | `polimi-ispl/western-blot-synthetic-manipulation-localization` + Zenodo (2022/2024) | 14K real + 24K synthetic Western blots (CycleGAN, Pix2pix, StyleGAN2-ADA, DDPM) + realistic localized manipulations via DALL·E 2, Cleanup, and GIMP (6,146 test images). |

---

## 3. Authoritative Offline Domain Registries & Databases (Required for Deterministic Checks)

| Priority | Asset | Canonical Source | Operational Purpose in `nomad_science` |
| :--- | :--- | :--- | :--- |
| **P0** | **ICLAC Register of Misidentified Cell Lines** (latest release, v13/v14 `.xlsx`/`.tsv`) | `https://iclac.org/databases/cross-contaminations/` | Deterministic flagging of known misidentified/cross-contaminated cell lines (HeLa-contaminated and misassigned stocks) with zero false-positive drift. |
| **P0** | **Cellosaurus Knowledgebase** (`cellosaurus.txt` / `.obo` / `.xml`) | SIB ExPASy FTP (`ftp.expasy.org/databases/cellosaurus/`, CC-BY-4.0) | >140,000 cell lines with canonical RRIDs (`CVCL_*`), synonyms, problematic-status flags, cross-contamination lineage, and short-name collision lists. |
| **P0** | **Local NCBI BLAST+ Sequence Databases + HGNC/GENCODE Gene Map** | NCBI FTP (`refseq_rna`, `human_genomic`, `mouse_genomic`, `rat_genomic`, `nt_euk`) + `genenames.org` HGNC complete set | High-throughput local `blastn -task blastn-short` nucleotide reagent verification without hitting NCBI public web-BLAST throttling or leaking user queries. |
| **P1** | **RRID / SciCrunch Registry Snapshots** (Antibodies, Plasmids/Addgene, Software, Organisms) | SciCrunch / AntibodyRegistry bulk exports / API credentials | Offline validation of `RRID:AB_*`, `RRID:CVCL_*`, `RRID:Addgene_*`, `RRID:SCR_*` identifiers and catalog-number consistency. |
| **P1** | **IUCr `PLATON` / offline `checkCIF` Binary** | Utrecht University (`platonsoft.nl/platon/`, free for academic use) | Offline `.cif` + `.fcf` validation (Level A/B/C alerts) and structure-factor deduplication (`platon -d`) for crystallography submissions. |

---

## 4. Pretrained Model Weights & Commercial Reference Baselines

| Priority | Asset | Source / Licensing Note | Use Case |
| :--- | :--- | :--- | :--- |
| **P0** | **DINOv2 / DINOv3** (`vitb14` / `vitl14`) checkpoints | Meta AI (Apache-2.0 / DINOv3 license — verify license terms before redistribution) | Sub-panel global + dense patch embeddings for cross-paper FAISS/HNSW retrieval and copy-move correlation. |
| **P1** | **FigEx2-8B** weights (`vlm` LoRA + `dab-detr` detector) | Hugging Face `Huang-AI4Medicine-Lab/FigEx2-8B` (verify license; academic reference) | Optional VLM-conditioned fallback splitter for borderless/captionless compound figures. |
| **P1** | **BioTamperNet** weights (ICLR 2026) | USC ISI (pending public code/weight release from Nandi & Natarajan 2026) | Affinity-guided linear SSM biomedical duplication & sharp-transition (CSTD) localizer. |
| **P1** | **MolScribe** / **DECIMER 2.1** checkpoints | `thomas0809/MolScribe` (MIT) & `Kohulan/DECIMER-Image_Transformer` (MIT) | Optical Chemical Structure Recognition (OCSR) for figure-to-SMILES/formula/valence consistency checks. |
| **P2** | **TruFor** pretrained checkpoint (`trufor.pth.tar`) | GRIP-UNINA (**Non-commercial research license only — DO NOT ship or deploy in commercial workflows**) | Reference oracle only for natural/splicing localization and reliability-map calibration. |
| **P2** | **Commercial Screening Evaluation Accounts** (ImageTwin, Proofig AI, ReviewerZero AI, SciScore) | Vendor academic/pilot evaluation licenses | External black-box calibration benchmarks on synthetic + retracted public fixtures only (never submit private/confidential corpora). |
