# Shopping List

Deduplicated list of methodology papers, standards, offline registries, benchmark archives, and proprietary-software golden specimens that Frumentarii could not acquire automatically on `2026-12-13` (paywalls, Cloudflare/WAF anti-bot gates, registration walls, or multi-GB runtime feeds). No paywall or CAPTCHA circumvention was attempted.

None of these items block Phase 2 (`docs/DESIGN_SPEC.md`): **102 unique open-access methodology PDFs** (`107` files in `papers/pdfs/`, 0 corrupt) and **39 sanitized reference implementations** (`quarantine/`) are already acquired and inspected.

---

## 1. Priority 0 / 1 — Core Methodology Papers & Technical Standards

### Statistical Forensics & Trial Integrity (Lanes 1, 4, 6)
1. **Wilkinson, J., Bero, L., Heal, C., et al. (Sep 2026).** *INSPECT-SR tool for assessing trustworthiness of randomised controlled trials.* **The BMJ**, 394, e100611 (`doi:10.1136/bmj-2026-100611`; medRxiv `10.1101/2025.09.03.25334905`; manual at `https://inspect-sr.com`). — *Blocked: publisher HTTP 403.* Needed to align RCT checks with all 21 Cochrane INSPECT-SR criteria.
2. **Wilkinson, J., Heal, C., Antoniou, G. A., et al. (Aug 2025).** *Assessing the feasibility and impact of clinical trial trustworthiness checks via an application to Cochrane Reviews: Stage 2 of INSPECT-SR.* **J. Clin. Epidemiol.**, 184, 111824 (`doi:10.1016/j.jclinepi.2025.111824`). — *Blocked: Elsevier HTTP 403.*
3. **Bolland, M. J., Grey, A., Avenell, A., et al. (2024).** *Statistical techniques to assess publication integrity in groups of randomized trials: a narrative review.* **J. Clin. Epidemiol.**, 111365 (`doi:10.1016/j.jclinepi.2024.111365`). — *Blocked: Elsevier HTTP 403.*
4. **Carlisle, J. B. (2017 & 2020/2021).** *Data fabrication and other reasons for non-random sampling in 5087 RCTs* (**Anaesthesia** 72(8):944–952, `doi:10.1111/anae.13938`) and *False individual patient data and zombie RCTs* (**Anaesthesia** 76(4):472–479, `doi:10.1111/anae.15263`). — *Blocked: Wiley paywall/gating.*
5. **Brown & Heathers (2017) GRIM** (`doi:10.1177/1948550616673876` / PeerJ `2064v1`), **Anaya (2016) GRIMMER** (PeerJ `2400v1`), **Heathers et al. (2018) SPRITE** (PeerJ `26968v1`), and **Heathers & Brown (2019) DEBIT** (`osf.io/5vb3u`). — *Blocked: PeerJ HTTP 403 / SAGE paywall / OSF 404.* (Exact algorithms already audited in `quarantine/scrutiny` and `quarantine/rsprite2`.)
6. **Hyndman, R. J., & Fan, Y. (1996).** *Sample Quantiles in Statistical Packages.* **The American Statistician**, 50(4), 361–365 (`doi:10.1080/00031305.1996.10473566`). — *Blocked: paywall.* Canonical Types 1–9 quantile definitions across R, NumPy, Excel, MATLAB, SPSS, SAS, Prism.
7. **McCullough (2008)** *Microsoft Excel's 'Not The Wichmann–Hill' RNGs* (`10.1016/j.csda.2008.03.005`), **McCullough & Heiser (2008)** (`10.1016/j.csda.2008.03.004`), **Mélard (2014)** Excel 2010 accuracy (`10.1007/s00180-014-0482-5`), and **L'Ecuyer & Simard (2007) TestU01** (`10.1145/1268776.1268777`). — *Blocked: Elsevier/Springer/ACM paywalls.*

### Paper Mills, Visual Forensics & Semantic Auditing (Lanes 2, 3, 4)
8. **Richardson, R. A. K., Hong, S. S., Byrne, J. A., Stoeger, T., & Amaral, L. A. N. (Aug 2025).** *The entities enabling scientific fraud at scale are large, resilient, and growing rapidly.* **PNAS**, 122(32), e2420092122 (`PMC12358853`). — *Blocked: AWS WAF challenge on PMC; code already in `quarantine/systematic_fraud`.*
9. **Scancar, B., et al. (May 2026).** *Suspected distortion of citations in high-impact cancer journals.* **bioRxiv** (`doi:10.64898/2026.05.25.727627`). — *Blocked: Cloudflare.*
10. **Cummins, J., Clarke, B., Hussey, I., & Elson, M. (Jul 2026).** *Automating clinical trial outcome identification and misreporting detection using RegCheck.* **medRxiv** (`doi:10.64898/2026.07.30.26358885`). — *Blocked: Cloudflare; core RegCheck architecture paper `arXiv:2601.13330` and repo `quarantine/RegCheck` already acquired.*
11. **Elson, M., Hussey, I., Arslan, R. C., et al. (2024).** *A bug bounty program for science* (ERЯOR **Nature** commentary + structured CC-BY-4.0 review archive at `https://error.reviews/`). — *Blocked: paywall + interactive portal.*
12. **Boutron et al. (2010 *JAMA*, `10.1001/jama.2010.651`) & Boutron & Ravaud (2018 *PNAS*, `10.1073/pnas.1710755115`)** — canonical biomedical spin taxonomies. — *Blocked: paywall/Cloudflare.*
13. **Davydiuk et al. (2025 *Nature Nanotechnology*)** *AI-generated images in nanomaterials science* and **Chaturvedi et al. (2025 *mBio*, `10.1128/mbio.01990-25` / `PMC12505991`)** *ASM incorporates Imagetwin* (operational pre-publication duplication telemetry across 2,627 manuscripts). — *Blocked: paywall/PMC WAF.*
14. **Bik et al. (2016 *mBio*, `PMC4941872`)**, **Park et al. (2022 *Life Science Alliance*, `10.26508/lsa.202101203`)** (large-scale Seek & Blastn FP calibration), **Spek (2020 *Acta Cryst. E*, `10.1107/S2056989019016244`)** (checkCIF Level A/B/C), and **Menke et al. (2020 *iScience*, `10.1016/j.isci.2020.101698`)** (SciScore/RRID). — *Blocked: publisher gating.*
15. **Masson et al. (2023 *CHI*, `10.1145/3544548.3581113`)** *ChartDetective* (vector-chart primitive extraction & occlusion recovery). — *Blocked: ACM paywall.*

### Document Standards & Parsing Specs (Lane 5)
16. **ISO 32000-2:2020 (PDF 2.0 Specification)** (`https://pdfa.org/sponsored-standards/` — gratis via registration). Authoritative reference for `ToUnicode` CMap (§9.10.3), text rendering modes (`Tr`), clipping paths, graphics-state alpha, and OCGs.
17. **ANSI/NISO Z39.96-2021 (JATS 1.3 Tag Suite)** (`https://jats.nlm.nih.gov/archiving/1.3/` — HTML/XSD/DTD bundle).
18. **Clark & Divvala (2016 *ACM/IEEE JCDL*, `10.1145/2910896.2910904`)** *PDFFigures 2.0* and **Lopez (2009 *ECDL*, `10.1007/978-3-642-04346-8_62`)** *GROBID*. — *Blocked: ACM/Springer paywalls.*
19. **Follow-up open arXiv papers discovered inside audited code/tables (quick pull in Phase 2):** `arXiv:2607.22693` (DataCite DOI false positives in hallucinated-citation checkers), `arXiv:2612.04209` (`PaddleOCR-VL-1.8`), `arXiv:2607.11562` (`MonkeyOCRv2`), `arXiv:2507.06185` (Zhicheng Lin hidden prompts), `arXiv:2101.01224` (Abalkina hijacked journals).

---

## 2. Priority 2 — Supporting Literature, Case Archives & Closed-System Writeups

- **Simonsohn (2013 *Psych. Sci.*, `10.1177/0956797613480366`)** & **Data Colada forensic archives** (`https://datacolada.org`, posts #98, #109–#112 — raw `.xlsx` `calcChain.xml` / cloned-row positive controls).
- **Bolland et al. (2019 *JCE*, `10.1016/j.jclinepi.2019.05.006`)** (continuous vs categorical baseline `p` uniformity), **Grey et al. (2020 *Nature*, REAPPRAISED)**, **Etemady & Roettger (2025 *Glossa*)** (>85k `statcheck` linguistics audit), **INSPECT-JR Protocol (2026, Figshare `34157064`)**.
- **Greenberg (2009 *BMJ*, `10.1136/bmj.b2680`)** (citation distortion), **Kapoor & Narayanan (2023 *Patterns*, `arXiv:2207.07048`)** (8-type ML leakage taxonomy), **Goldacre et al. (2019 *Trials*, COMPare)**, **COS SCORE final OSF bundles** (`https://www.cos.io/score`), **COPE 2025 Retraction Guidelines**.
- **Cumming et al. (2007 *JCB*, `PMC2064100`)** & **Krzywinski & Altman (2013 *Nat. Methods*)** (SD/SEM/CI error-bar rules).
- **Closed-source & blog-only writeups:** `Refine.ink`, `QED Science`, Black Spatula / Nick Brown YesNoError ($YNE) FP postmortems, Lokman Meho 2026 RI² portal (`sites.aub.edu.lb/lmeho/ri2/`), ICLR 2025–2026 AI-review reports (Pangram/Intel), `Chandra OCR 2` / `LightOnOCR-3` / `Nemotron 3.5 Parse` Hugging Face model cards.

---

## 3. Authoritative Offline Registries & Live Sync Feeds (Runtime Sync Only — Never Commit)

`nomad_science` should ingest these into local gitignored binary indexes via a dedicated sync CLI:

1. **Crossref + Retraction Watch Open Database:** `https://gitlab.com/crossref/retraction-watch-data` (`retraction_watch.csv`, ~69 MB, updated daily, >75,991 records).
2. **Retraction Watch Hijacked Journal Checker:** `https://retractionwatch.com/the-retraction-watch-hijacked-journal-checker/` (>400 hijacked ISSN/domain pairs).
3. **Problematic Paper Screener (PPS) Tortured Phrases Feed:** `https://dbrech.irit.fr/pls/apex/f?p=9999:5:::NO:::` (CC BY 4.0; `2026-03-06` snapshot of 7,942 pairs already in `quarantine/torturedcheck`).
4. **OpenAlex Bulk Snapshot & Crossref Public Data File + DataCite API:** `s3://openalex` (CC0), Crossref annual data file, `https://api.datacite.org/dois/` (always cross-join Retraction Watch CSV due to 2023–2024 OpenAlex `is_retracted` bug).
5. **ICLAC Register of Misidentified Cell Lines & Cellosaurus (`>140k` cell lines):** `https://iclac.org/databases/cross-contaminations/` + `ftp.expasy.org/databases/cellosaurus/` (CC-BY-4.0).
6. **Local NCBI BLAST+ Databases + HGNC Gene Map:** `refseq_rna`, `human_genomic`, `mouse_genomic`, `rat_genomic` + `genenames.org` for high-throughput offline `blastn-short`.
7. **RRID / SciCrunch Snapshots** (AntibodyRegistry, Addgene, CVCL, SCR) & **IUCr `PLATON` / offline `checkCIF`** (`platonsoft.nl/platon/`).

---

## 4. Gated / Multi-GB Direct-Oracle Benchmark Datasets & Local Model Weights

- **Visual Forensics:** `Recod.ai/LUC Scientific Image Forgery Detection` (Kaggle), `BioFors` (47,805 cropped images, USC ISI), `RSIID` (39,423 synthetic figures, Zenodo CC-BY-4.0), `WesternBlot46K` (`YoursEver/GANBlot`), `WB-ChartExtract` (HF).
- **Document Parsing & OCR:** `OmniDocBench v1.6/v1.7` (~2–3 GB, HF), `olmOCR-Bench` (1,403 PDFs + 7,000+ binary unit tests, HF), `RealDocBench` (`arXiv:2606.07401`) & `KIE-HVQA` (NeurIPS 2025 degraded-digit hallucination benchmark).
- **Tier-1 / Tier-2 Local Weights (verify per-weight license before redistribution):** `DINOv2`/`DINOv3`, `DocLayout-YOLO`, `TableFormer`/`TATR`, `Granite Docling V2 (500M/2B)`, `PaddleOCR-VL-1.8 (0.9B)`, `MinerU2.5-Pro (1.2B)`, `LightOnOCR-3 (0.8B)`, `MolScribe`/`DECIMER 2.1`, `BioTamperNet` (pending USC ISI release). *(Never deploy `TruFor` weights commercially — GRIP-UNINA non-commercial license only.)*

---

## 5. Proprietary Software Golden-Fixture Specimens (Operator-Generated)

Generate one clean synthetic vector PDF/SVG export (known `(x, y)` series + error bars) from each proprietary tool to lock down `/Producer`, `/Creator`, `B_extract` decimal quantization, font embedding, and error-bar geometry in `FingerprintCatalog`:
- **GraphPad Prism 8/9/10** (macOS Quartz & Windows GDI/PDF)
- **OriginPro 2021–2025** (PDF/EPS/SVG)
- **IBM SPSS Statistics** (v22 legacy vs v27–29 modern `.sgt` themes)
- **Stata 17 (`s2color`) vs Stata 18/19 (`stcolor`)**
- **MATLAB R2014b–R2023a vs R2023b–R2025a (`gem`)** (`exportgraphics` & `print -dpdf`)
- **BioRender** (vector PDF export)
- **Excel 2016 (`Calibri`) vs Excel 365 (`Aptos`)** (including 5% default vs SE error bars)
- **Open-Renderer Golden Fixtures (Absent Local Runtimes):** 1 synthetic golden vector PDF each from **R `pdf()`** (`Rscript`) and **`pgfplots`/`TikZ`** (`pdflatex`) so those profiles graduate out of `UnverifiedPendingFixture`.
- **Proprietary PRNG 1,000-Draw Golden Seed Dumps (`.csv`, seeds `0, 1, 42, 123, 12345, 123456789, 2000000`):**
  - **MATLAB `randn()`** (MT19937 Ziggurat)
  - **Stata `mt64` `rnormal()`**
  - **SPSS `RV.NORMAL(0, 1)`**
- **Optional Runtime Binary (`M1d` Deferred):** Prebuilt Apache-2.0 **`libpdfium.so`** (`github.com/bblanchon/pdfium-binaries`) for activating `ns-pdf-sandbox` fallback & PNG crop rendering.

---

## 6. Optional Pass-2 Open-Source Repos (Cited Inside Acquired PDFs)

- `lhdjung/closure-core` & `ianhussey/port` (check upstream license status before cloning)
- `xasayi/FLAWS` (713 paper-error pairs), `TU2021/PaperAudit` (220 papers / 2,200+ errors), `togethercomputer/reviewing-agents`, `uiuc-kang-lab/REPRO-Bench`, `siegelz/core-bench`, `dudududuu/CausalPitfalls`, `jmeadows17/formal-science`, `darpa-scify/withdrarxiv` (14k+ withdrawn arXiv papers), `Weixin-Liang/Mapping-the-Increasing-Use-of-LLMs-in-Scientific-Papers` (552 MB, skipped from quarantine for size), `BaptScc/mills-distort-citation-metrics` (unlicensed).
