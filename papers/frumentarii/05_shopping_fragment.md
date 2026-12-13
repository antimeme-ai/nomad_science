# Shopping List Fragment — Lane 5 (`05_`)

Methodology specifications, paywalled papers, non-PDF documentation, and multi-GB evaluation datasets/model weights relevant to Lane 5 (High-Throughput Scientific Document Parsing, Structured Extraction & Cascaded Bulk-Triage Pipelines) that require operator acquisition or local caching outside the repository.

## 1. Standards & Format Specifications (Paywalled / Registration-Gated)

| Item | Identifier / Source | Reason Not Auto-Fetched | Why Needed for `nomad_science` |
| --- | --- | --- | --- |
| **ISO 32000-2:2020 (PDF 2.0 Specification)** | ISO / PDF Association (`https://pdfa.org/sponsored-standards/`) | ISO paywall (gratis download requires PDF Association registration form) | Authoritative specification for PDF content streams, `ToUnicode` CMap tables (§9.10.3), text rendering modes (`Tr 0..7`), clipping paths (`W`/`W*`), graphics state alpha (`ca`/`CA`), Optional Content Groups (OCGs), and Type 3/CIDFont encodings needed for Tier-0 deterministic stream auditing and hidden-text detection conformance tests. |
| **ANSI/NISO Z39.96-2021 (JATS 1.3 Archiving & Publishing Tag Suite)** | NISO (`https://jats.nlm.nih.gov/archiving/1.3/`) | Multi-page HTML/XSD/DTD bundle rather than single PDF | Authoritative tag-suite schema for lossless PMC/bioRxiv/medRxiv JATS XML ingestion (`<table-wrap>`, `<alternatives>`, `<tex-math>`, `<sub-article>`, `<ref-list>`, `<fn-group>`). |

## 2. Paywalled or Publisher-Gated Methodology Papers

| Item | Authors / Venue / DOI | Reason Not Auto-Fetched | Why Needed for `nomad_science` |
| --- | --- | --- | --- |
| **PDFFigures 2.0: Mining Figures from Research Papers** | Christopher Clark & Santosh Divvala, *ACM/IEEE JCDL 2016*, `doi:10.1145/2910896.2910904` | ACM Digital Library paywall | Canonical algorithm for vector-graphics clustering, whitespace carving, and caption-to-figure/table pairing on scholarly PDFs (companion Scala repo `allenai/pdffigures2` is Apache-2.0). |
| **GROBID: Combining Automatic Bibliographic Data Recognition and Term Extraction for Scholarship Publications** | Patrice Lopez, *ECDL 2009*, Springer LNCS 5714, pp. 473–474, `doi:10.1007/978-3-642-04346-8_62` | SpringerLink paywall | Foundational cascading CRF segmentation architecture for scholarly header/reference TEI XML extraction. |
| **Hidden Prompts in Manuscripts Exploit AI-Assisted Peer Review (Published Version)** | Zhicheng Lin, *Communications of the ACM* (2026); preprint `arXiv:2507.06185` | ACM DL paywalled journal version (preprint available on arXiv) | Four-tier empirical taxonomy of real-world arXiv hidden prompts and analysis of publisher AI-review policies. |
| **Malicious Font-Based Hidden Prompt Injection in Documents** | Xiong et al. (2025), cited as ref `[27]` in PhantomLint (`arXiv:2508.17884v2`) | Publisher/conference PDF not resolved to direct open arXiv mirror during pass | Technical blueprint for custom-font glyph-remapping attacks where `ToUnicode` emits hidden LLM instructions while glyph outlines draw benign text or blank space. |
| **The prevalence of statistical reporting errors in psychology (1985–2013) (`statcheck` PDF extraction validation)** | Michèle B. Nuijten, Chris H. J. Hartgerink, Marcel A. L. M. van Assen, Sacha Epskamp, Jelte M. Wicherts, *Behavior Research Methods* (2016), `doi:10.3758/s13428-015-0664-2` | Publisher version gated (check open-access PMC/OSF mirror if needed) | Documents empirical PDF-to-text extraction failure modes (minus signs, Greek letters, p-value formatting) affecting downstream statistical auditing. |

## 3. Non-PDF / Blog-Only Technical Specs & Commercial/Gated Model Cards

| Item | Organization / Location | Reason Not Auto-Fetched | Why Needed for `nomad_science` |
| --- | --- | --- | --- |
| **Chandra OCR 2 / Surya OCR 2 Architecture & `OmniParseBench` Methodology** | Datalab (`https://www.datalab.to/`, `github.com/datalab-to/chandra`, `github.com/datalab-to/surya`) | Blog posts & Hugging Face model cards without formal arXiv PDF | Architecture details and Modified OpenRAIL-M license terms for `Chandra-OCR-2` (5.3B, 1.80 p/s H100) and `Surya 2` (~650M local CPU/MPS layout + OCR). |
| **LightOnOCR-3 (`0.8B` / `4B`) & NVIDIA `Nemotron 3.5 Parse` (`0.6B`) Technical Reports** | LightOn / NVIDIA Hugging Face model cards (benchmarked in `Granite Docling V2` Table 6, `arXiv:2611.37727`) | Model cards / release blogs; weights multi-GB | `Nemotron 3.5 Parse` reaches 20.36 pages/s on 1×H100 (91.6% pooled 1−NED) and `LightOnOCR-3-0.8B` reaches 9.80 pages/s (~$95/1M pages); operator should pull technical cards + weights for local Tier-2 GPU benchmarking. |
| **PaddleOCR-VL-1.8 Technical Report (`arXiv:2612.04209`) & MonkeyOCRv2 (`arXiv:2607.11562`)** | Baidu / HUST (Dec 2026 / Jul 2026) | Deferred in favor of `PaddleOCR-VL` (`2510.14528`) + `PP-StructureV3` (`2507.05595`) to stay within Lane 5 PDF budget | `PaddleOCR-VL-1.8` (0.9B) holds #1 on OmniDocBench v1.6_full (`97.43` overall, `96.63` TEDS, `98.25` CDM) with `PP-DocLayoutV4` quadrilateral layout rectification; worth adding in Phase 2 when finalizing Tier-2 VLM selection. |

## 4. Large Evaluation Datasets & Model Weights (Local Operator Cache Only — Never Commit)

| Asset | Source | Approximate Size | Purpose |
| --- | --- | --- | --- |
| **OmniDocBench v1.6/v1.7 Dataset (1,651 annotated pages + images + GT JSON)** | `https://huggingface.co/datasets/opendatalab/OmniDocBench` | ~1.5–3 GB | End-to-end Tier 4–7 conformance regression harness (text, formula CDM, table TEDS, Hard subset). |
| **olmOCR-Bench Dataset (1,403 PDFs + 7,000+ binary unit tests)** | `https://huggingface.co/datasets/allenai/olmOCR-bench` | ~2–4 GB | Automated unit-test verification of table cell relative adjacency, KaTeX math rendering, reading order, and repetition-loop resistance. |
| **RealDocBench (`arXiv:2606.07401`) & KIE-HVQA Degraded-OCR Test Set (`arXiv:2506.20168`)** | Hugging Face / author repos | ~1–2 GB | Direct oracle benchmarks for degraded-scan numeric hallucination & refusal behavior. |
| **Tier-1 / Tier-2 Local Model Weights (`DocLayout-YOLO`, `TableFormer`, `TATR`, `Granite Docling V2 500M/2B`, `PaddleOCR-VL-1.8 0.9B`, `MinerU2.5-Pro 1.2B`)** | Hugging Face Hub | ~0.2–6 GB each | Local GPU/CPU benchmarking and Tier-1/Tier-2 inference engines (verify per-weight license before redistribution; `MinerU` commercial threshold and `Marker`/`Chandra` OpenRAIL-M terms apply). |
