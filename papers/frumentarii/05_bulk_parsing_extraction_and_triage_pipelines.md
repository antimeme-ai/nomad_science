# Lane 5 Intermediate Report: High-Throughput Scientific Document Parsing, Forensic Extraction & Cascaded Bulk-Triage Pipelines

**Lane:** Frumentarius `05_`  
**Date:** 2026-12-13  
**Scope:** Bleeding-edge 2024–2026 scholarly PDF/XML/LaTeX ingestion, VLM document OCR benchmarks, forensic-grade extraction hazard analysis (digit hallucination, `ToUnicode` corruption, hidden prompt injection, sneaked references), code-level anatomy of seven quarantined reference implementations, a Blackbird-compliant binary Document IR (zero string primary keys, zero JSON internals), and a 3-tier cascaded bulk-triage pipeline architecture for `nomad_science`.

---

## 1. Executive Summary & Acquired Corpus Inventory

Forensic auditing of scientific literature at scale (millions of heterogeneous documents spanning born-digital PDFs, legacy scanned PDFs, JATS XML, TEI XML, and LaTeX source trees) fails if built as a monolithic LLM/VLM ingestion pipeline. Two hard constraints govern `nomad_science`:

1. **Forensic Numerical & Structural Fidelity:** Standard OCR benchmarks (`OmniDocBench` TEDS/NED, `olmOCR-Bench` fuzzy presence) tolerate single-character errors that barely move aggregate metrics (e.g., mistaking `p = 0.049` for `p = 0.099` yields `TEDS ≈ 0.998` in a 100-node table and `NED = 0.0005` on a 2,000-character page). For forensic metascience (GRIM, GRIMMER, SPRITE, DEBIT, `statcheck`, Carlisle baseline randomization checks), a single dropped minus sign (`U+2212`), lost decimal point, flattened exponent (`10^-4` -> `104`), shifted column, or VLM-hallucinated digit turns a clean paper into a false accusation or conceals fabricated data.
2. **Bulk Throughput & Cost Asymmetry:** Running frontier API VLMs over 10 million pages costs **$5,000–$124,800** (`Gemini Flash 2` to `GPT-4o`), and even the fastest 2026 specialized 0.5B–1.2B VLMs (`Granite Docling V2 500M` at 18.49–23.88 pages/s on 1×H100; `LightOnOCR-3-0.8B` at ~$95/1M pages) cost **$650–$1,900 per 10 million pages** while still exposing the pipeline to autoregressive digit hallucinations and repetition loops. Conversely, native lossless XML/LaTeX parsers and compiled C/C++ PDF engines (`PDFium`, `MuPDF`) run at **500–10,000+ pages/s per CPU node (<$0.50–$2.00 per million pages)** and expose raw PDF graphics state operators (`Tr`, fill color, alpha, clipping paths, `ToUnicode` CMaps) that visual OCR alone cannot inspect.

**Core Architectural Conclusion:** `nomad_science` must never treat VLM OCR as a blind universal front-end. Instead, it must ingest lossless source formats first (JATS XML, TEI XML, LaTeX AST), run a deterministic C/C++/Rust native PDF parser (`PDFium`/`MuPDF`) in **Tier 0** that inspects both text streams and graphics-state visibility, escalate only tables, figures, and broken CMap/PUA/suspicious regions to **Tier 1** structural models (`DocLayout-YOLO`/Heron + `TableFormer`/TATR with token-slotting confidence + lazy line OCR repair + `PhantomLint`-style visual consistency diffs), and reserve **Tier 2** compact specialized VLMs (`Granite Docling V2 500M/2B`, `PaddleOCR-VL-1.8 0.9B`, `MinerU2.5-Pro 1.2B`) for the **1–5% of pages** that are scanned, structurally ambiguous, or numerically conflicted — always cross-checking VLM digits against the native PDF stream rather than silently overwriting ground-truth bytes.

### 1.1 Acquired Methodology PDFs (`papers/pdfs/05_*.pdf`)

All 21 open-access methodology PDFs were fetched on `2026-12-13`, verified to begin with `%PDF-`, and directly parsed via `pdftotext` for primary-source figures:

| File (`papers/pdfs/`) | Source / ID | Pages | Bytes | Core Relevance to Lane 5 |
| --- | --- | ---: | ---: | --- |
| `05_omnidocbench_2024.pdf` | `arXiv:2412.07626` (CVPR 2025) | 32 | 15,162,227 | Diverse 10-domain PDF parsing benchmark (TEDS, CDM, NED, reading order, 28 block / 4 span classes) |
| `05_olmocr_2025.pdf` | `arXiv:2502.18443v3` (Jul 2025) | 33 | 14,506,405 | VLM PDF linearization economics ($/1M pages across GPT-4o, Marker, Mistral OCR, MinerU, Gemini, olmOCR) |
| `05_olmocr2_2025.pdf` | `arXiv:2510.19817v1` (Oct 2025) | 11 | 1,884,112 | RLVR/GRPO with binary HTML-derived unit-test rewards (`olmOCR-2-7B-1025`, 82.4 on olmOCR-Bench) |
| `05_docling_2025.pdf` | `arXiv:2501.17887` (Jan 2025) | 8 | 589,880 | Modular PDF pipeline (`docling-parse`/`pypdfium2`, DocLayNet, TableFormer), CPU vs L4 GPU latency breakdown |
| `05_granite_docling_v2_2026.pdf` | `arXiv:2611.37727` (Nov 2026) | 24 | 8,949,384 | 500M & 2B DocLang VLMs, density router, 3-head MTP speculative decoding (18.49–23.88 p/s H100), 10-benchmark 20,502-page suite |
| `05_mineru25_2025.pdf` | `arXiv:2509.22186` (Sep 2025) | 57 | 45,171,032 | Decoupled 1.2B coarse-to-fine VLM (global downsampled layout -> native-res local recognition) |
| `05_mineru25_pro_2026.pdf` | `arXiv:2604.04771v2` (Apr 2026) | 43 | 20,073,016 | Data-centric parsing engine, OmniDocBench v1.6 MGAM + Hard subset (`95.69`/`95.75` overall at 1.2B) |
| `05_paddleocr_vl_2025.pdf` | `arXiv:2510.14528` (Oct 2025) | 71 | 36,335,242 | 0.9B ultra-compact multilingual VLM (`PaddleOCR-VL`), dynamic resolution, table TEDS benchmarks |
| `05_pp_structurev3_2025.pdf` | `arXiv:2507.05595` (Jul 2025) | 24 | 7,968,133 | PaddleOCR 3.0 modular pipeline (<100M specialist models) baseline vs monolithic VLMs |
| `05_deepseek_ocr2_2026.pdf` | `arXiv:2601.20552v1` (Jan 2026) | 15 | 976,522 | `DeepEncoder V2` visual causal flow (semantic reordering of visual tokens replacing fixed raster scan) |
| `05_lightonocr_2026.pdf` | `arXiv:2601.14251v2` (Jun 2026) | 18 | 12,739,894 | 1B end-to-end multilingual VLM (`LightOnOCR-2-1B`), RLVR bbox grounding, task-arithmetic merging, 5.71 p/s H100 |
| `05_dots_ocr_2025.pdf` | `arXiv:2512.02498v4` (Dec 2025) | 19 | 22,395,353 | Single-VLM multilingual layout + text parser (3B, unified spatial+content decoding) |
| `05_papermage_2023.pdf` | EMNLP 2023 Demo (`2023.emnlp-demo.45`) | 13 | 1,380,813 | Canonical dual `Span` (1D char offset) + `Box` (2D bbox) layered scientific document IR |
| `05_pubtables1m_tatr_2021.pdf` | `arXiv:2110.00061v3` (CVPR 2022) | 10 | 2,636,957 | PubTables-1M canonicalization, Table Transformer (TATR), GriTS 2D table structure evaluation |
| `05_tableformer_2022.pdf` | `arXiv:2203.01017v2` (CVPR 2022) | 16 | 7,215,177 | Dual-decoder TableFormer predicting cell structure tags + cell bounding boxes for direct PDF text alignment |
| `05_doclayout_yolo_2024.pdf` | `arXiv:2410.12628v1` (Oct 2024) | 15 | 29,731,923 | Real-time global-to-local layout detector (`DocSynth-300K`) for fast Tier-1 page segmentation |
| `05_grobid_eval_meuschke_2023.pdf` | `arXiv:2303.09957` (LNCS 2023) | 23 | 1,007,833 | 10-tool benchmark on DocBank (500K arXiv pages) quantifying GROBID's header/ref strength vs table/equation collapse |
| `05_kie_hvqa_ocr_hallucination_2025.pdf` | `arXiv:2506.20168v2` (NeurIPS 2025) | 12 | 5,560,607 | First degraded-OCR hallucination benchmark (`KIE-HVQA`), proving frontier VLMs hallucinate digits under occlusion |
| `05_phantomlint_hidden_prompts_2025.pdf` | `arXiv:2508.17884v2` (Oct 2025) | 8 | 203,495 | 9-vector hidden-text taxonomy and selective render-vs-stream `OCRConsistencyTest` algorithm |
| `05_hidden_prompts_peer_review_2025.pdf` | `arXiv:2508.20863v3` (Mar 2026) | 45 | 1,128,984 | Empirical hidden prompt-injection ASR (1.00 on GPT-4o & Claude Sonnet 4; 0.79 under Cyrillic homoglyph evasion) |
| `05_sneaked_references_2025.pdf` | `arXiv:2501.03771` (Jan 2025) | 20 | 4,950,638 | Crossref metadata vs PDF text-stream discrepancy detection uncovering 6,059 sneaked citations to a single article |

### 1.2 Quarantined Reference Implementations (`quarantine/`)

Seven reference implementations were cloned, stripped of `.git`, hashed, and inspected at the source level (full provenance, tree SHA-256 digests, and restore commands in [`05_quarantine_fragment.md`](05_quarantine_fragment.md)):
`olmocr` (Apache-2.0), `docling` (MIT), `MinerU` (Apache-2.0 + commercial threshold), `papermage` (Apache-2.0), `marker` (Apache-2.0 code / OpenRAIL-M weights), `OmniDocBench` (Apache-2.0), and `table-transformer` (MIT).

---

## 2. 2024–2026 Scholarly Parsing & VLM OCR Landscape

### 2.1 Lossless Structured Formats First: JATS XML, TEI XML, and LaTeX

Whenever a scholarly article is available in native structured markup — **JATS XML** (PubMed Central Open Access, bioRxiv, medRxiv, Europe PMC, PLOS, eLife), **TEI XML** (HAL, GROBID outputs), or **LaTeX source** (arXiv source tarballs, `LaTeXML`/`ar5iv`) — `nomad_science` must bypass PDF text/layout reconstruction completely for the textual/tabular/mathematical representation and use the PDF solely for visual/figure forensics and cross-format integrity verification (e.g., catching metadata-vs-PDF sneaked references or PDF-only hidden prompt injections):

- **JATS XML (`ANSI/NISO Z39.96-2021`, JATS 1.3):** Preserves exact cell topology (`<table-wrap>`, `rowspan`, `colspan`), exact numeric strings without CMap corruption, explicit `<sub>`/`<sup>` markup (preventing `10^-4 -> 104`), native `<tex-math>`/`<mml:math>`, structured `<ref-list>`, and explicit separation of `<sub-article>` / `<response>` (peer-review letters vs primary manuscript). Must be parsed with an XXE-hardened XML parser (`resolve_entities=False, no_network=True, load_dtd=False`, as verified in `quarantine/docling/docling/backend/xml/jats_backend.py`).
- **LaTeX / `LaTeXML` (`ar5iv`):** Retains author-authored equations (`\begin{align}`, exact signs/exponents) and explicit `\begin{tabular}` grids without multi-column reading-order ambiguity. However, large-scale `ar5iv` dataset audits (~2.17M arXiv papers in the 04.2024 release) show **~20–25% of raw LaTeX sources trigger conversion warnings or hard compilation failures** due to custom macros, missing `.sty` files, or broken syntax. Therefore, LaTeX source parsers must fall back gracefully to native PDF ingestion on compile/AST failure and retain original raster/vector figures from the compiled PDF.

### 2.2 Fast Native CPU PDF Engines & GROBID Empirical Limits

For born-digital PDFs lacking JATS/LaTeX source, native CPU extraction engines form a sharp throughput-vs-structure hierarchy:

| Engine / Tool | Implementation | Typical CPU Speed (per worker / benchmarked setup) | Primary Forensic Role | Critical Failure Modes |
| --- | --- | --- | --- | --- |
| **PyMuPDF (`fitz` / MuPDF)** | C (`MuPDF`) | **500–600+ pages/s** (native text/stream extraction) | Ultra-fast Tier-0 text, glyph bbox, font/color/render-mode stream audit, zero-decode embedded image extraction | Raw stream order can break multi-column reading order; susceptible to broken `ToUnicode` CMaps unless audited; AGPL-3.0 licensing consideration for commercial redistribution |
| **PDFium (`pypdfium2` / `pdfium-render`)** | C++ (Google/Foxit `PDFium`, Apache-2.0) | **300–500+ pages/s** text; **~44–81 ms/page** in Docling (`docling-parse` 81 ms x86 / 44 ms M3 Max; `pypdfium2` ~2× faster per `05_docling_2025.pdf`) | Permissively licensed Tier-0/Tier-1 workhorse for faithful glyph geometry, fast rasterization for Tier-1/2 crops | Still inherits PDF `ToUnicode` CMap errors (requiring PUA/control-char detection + lazy OCR repair as in `MinerU`) |
| **Poppler (`pdftotext` / `pdftools`)** | C++ (`Poppler`, GPL-2.0) | **200–400+ pages/s** | CLI/subprocess text fallback (`olmocr` uses `pdftotext` fallback); `statcheck` default backend | Drops/mangles mathematical minus (`U+2212`) on malformed fonts; GPL-2.0; loses graphics-state visibility attributes (`Tr`, color, alpha) in plain text mode |
| **`pdfplumber` (`pdfminer.six`)** | Pure Python | **10–30 pages/s** | Precision vector-line ruling & character-coordinate debugging on single documents | 20–50× too slow for Tier-0 bulk ingestion; heavy Python object allocation |
| **GROBID** | Java + Wapiti CRF / optional BiLSTM-CRF | **~1.3–4 docs/s** multi-threaded (~0.24–0.75 s/PDF on PMC corpus; sub-1 to few pages/s per thread) | High-throughput scholarly metadata, header, affiliation, and bibliographic reference parsing to TEI XML | **Catastrophic on tables & equations** (see Meuschke et al. below): collapses borderless/spanning tables and drops mathematical symbols |

**Empirical Proof of GROBID's Table/Equation Collapse (`05_grobid_eval_meuschke_2023.pdf`, Table 6, DocBank 500K arXiv pages):**

| Tool | Element Class | # Detected | # Processed | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **GROBID** | Title | 16,196 | 16,018 | 0.91 | 0.92 | **0.91** |
| **GROBID** | Paragraph | 361,273 | 358,730 | 0.89 | 0.91 | **0.90** |
| **GROBID** | Abstract | 19,342 | 18,714 | 0.81 | 0.83 | **0.82** |
| **GROBID** | Reference | 40,333 | 36,020 | 0.79 | 0.80 | **0.79** |
| **GROBID** | Section | 163,077 | 163,037 | 0.73 | 0.76 | **0.74** |
| **GROBID** | Caption | 90,606 | 62,445 | 0.47 | 0.51 | **0.49** |
| **GROBID** | **Equation** | 142,736 | 96,560 | 0.20 | 0.32 | **0.25** |
| **GROBID** | **Table** | 16,740 | 8,633 | 0.23 | 0.23 | **0.23** |
| **Camelot** | **Table** | 16,289 | 11,628 | 0.23 | 0.44 | **0.30** |
| **Adobe Extract** | **Table** | 1,635 | 736 | 0.45 | 0.49 | **0.47** |
| **CERMINE** | Reference | 40,333 | 35,193 | 0.71 | 0.77 | **0.74** |

**Engineering Takeaway:** GROBID is an excellent Tier-1 bibliographic/header/reference parser (and sneaked-reference cross-checker alongside Crossref), but relying on GROBID (or heuristic rule extractors like Camelot) for forensic table or equation extraction discards ~48% of tables outright and yields 0.23 F1 on the remainder.

### 2.3 The 2024–2026 VLM Document Parsing Explosion: Master Benchmark Tables

Between early 2025 and December 2026, specialized **0.5B–2B Vision-Language Models trained with RLVR/GRPO, decoupled coarse-to-fine routing, and Multi-Token Prediction (MTP) speculative decoding** overtook 200B+ frontier general VLMs (`GPT-5.2`, `Gemini 3 Pro`, `Qwen3-VL-235B`, `Kimi K2.5`) on both accuracy and throughput by an order of magnitude.

#### Table A: OmniDocBench v1.6_full Official Leaderboard (Dec 2026, 1,651 pages incl. 296 Hard pages)
*Source: `quarantine/OmniDocBench/README.md` (pinned `ae0617a6`, Dec 7, 2026). Overall = `((1 - Text Edit) * 100 + Table TEDS + Formula CDM) / 3`.*

| Model | Paradigm | Params | Overall ↑ | Text Edit ↓ | Formula CDM ↑ | Table TEDS ↑ | Table TEDS-S ↑ | Read Order Edit ↓ |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **PaddleOCR-VL-1.8** | Specialized VLM | **0.9B** | **97.43** | 0.0259 | 98.25 | 96.63 | 98.33 | 0.1129 |
| **Ki-OCR** | Specialized VLM | 1.3B | 97.27 | **0.0241** | 97.59 | 96.64 | 98.46 | 0.1203 |
| **Sangfor-OCR** | Specialized VLM | 1.2B | 97.12 | 0.0288 | **98.59** | 95.65 | 97.51 | 0.1174 |
| **Youtu-Parsing-Omni** | Omni-modal Parser | 5B | 97.11 | 0.0260 | 96.84 | **97.13** | **98.55** | **0.1100** |
| **OvisOCR3** | Specialized VLM | 0.8B | 96.69 | 0.0258 | 97.66 | 94.99 | 97.36 | 0.1133 |
| **PaddleOCR-VL-1.6** | Specialized VLM | 0.9B | 96.34 | 0.0326 | 97.53 | 94.76 | 97.10 | 0.1278 |
| **MinerU2.5-Pro** | Decoupled VLM | **1.2B** | **95.75** | 0.0360 | 97.45 | 93.42 | 95.92 | 0.1200 |
| **GLM-OCR** | Specialized VLM | 0.9B | 95.22 | 0.0440 | 97.18 | 92.83 | 95.39 | 0.1330 |
| **PaddleOCR-VL (v1.0)** | Specialized VLM | 0.9B | 94.18 | 0.0400 | 95.91 | 90.65 | 93.74 | 0.1350 |
| **MinerU-2.5** | Decoupled VLM | 1.2B | 93.04 | 0.0450 | 95.77 | 87.88 | 91.47 | 0.1300 |
| **Gemini 3 Pro** | General Frontier VLM | — | 92.91 | 0.0640 | 95.99 | 89.15 | 92.96 | 0.1650 |
| **Gemini 3 Flash** | General Frontier VLM | — | 92.62 | 0.0660 | 95.16 | 89.29 | 93.51 | 0.1720 |
| **MonkeyOCR V2** | Specialized VLM | ~0.7B | 91.80 | 0.0636 | 93.50 | 88.26 | 91.24 | 0.1337 |
| **dots.ocr** | Single VLM | 3B | 90.77 | 0.0480 | 89.95 | 87.18 | 90.58 | 0.1380 |
| **OpenDoc-0.1B** | Ultra-compact VLM | **0.1B** | 90.67 | 0.0490 | 93.02 | 83.88 | 87.45 | 0.1400 |
| **DeepSeek-OCR 2** | Causal-Flow VLM | 3B | 90.25 | 0.0500 | 91.84 | 83.89 | 87.75 | 0.1440 |
| **HunyuanOCR** | Specialized VLM | 1B | 89.95 | 0.0880 | 87.68 | 91.01 | 93.23 | 0.1710 |
| **Qwen3-VL-235B** | General Frontier VLM | 235B | 89.78 | 0.0630 | 92.55 | 83.07 | 86.75 | 0.1660 |
| **GPT-5.2** | General Frontier VLM | — | 86.59 | 0.1140 | 88.21 | 82.95 | 87.93 | 0.1930 |
| **MinerU-Pipeline** | Modular Pipeline | — | 86.47 | 0.0550 | 83.07 | 81.88 | 88.68 | 0.1530 |
| **olmOCR (v1)** | Specialized VLM | 7B | 85.74 | 0.1390 | 88.10 | 83.00 | 87.17 | 0.2160 |
| **Mistral OCR** | Commercial OCR VLM | — | 85.66 | 0.0970 | 89.91 | 76.78 | 80.93 | 0.1710 |
| **Nanonets-OCR-s** | Specialized VLM | 3B | 83.61 | 0.1080 | 81.46 | 80.18 | 84.51 | 0.2130 |
| **Marker** | Modular Pipeline | — | 78.44 | 0.1570 | 85.24 | 65.77 | 73.24 | 0.2430 |

#### Table B: Unified 10-Benchmark 20,502-Page Accuracy & Peak H100 Throughput (Nov 2026)
*Source: `05_granite_docling_v2_2026.pdf` Tables 6 & 7 (`arXiv:2611.37727`, Nov 27, 2026). All systems scored identically on revised GT across ODB 1.6, DocLayNet v1/v2, Creative Layouts, MDPBench, ParseBench v1/v2, olmOCR-Bench, RealDocBench, and VAREX; peak throughput measured on 1× NVIDIA H100 80GB with vLLM.*

| System | Params (B) | Pooled 1−NED (%) | ODB 1.6 | RealDocBench | Tables TEDS (Matched %) | Formulas 1−NED | Layout TORE F1 | Peak H100 Speed (pages/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Granite Docling V2 2B** | 2.0 | **95.8** | 95.6 | **91.3** | 89.8 (70.6%) | 94.6 | **90.9** | **10.07** (12.27 Flash) |
| **Granite Docling V2 500M** | 0.5 | 94.0 | 93.6 | 87.5 | 87.0 (67.7%) | 91.9 | 89.8 | **18.49** (23.88 Flash) |
| **dots.mocr** | 3.0 | 93.5 | 96.0 | 78.8 | 91.1 (66.5%) | 96.8 | 84.7 | 3.23 |
| **MinerU2.5-Pro** | 1.2 | 93.0 | **97.2** | 81.5 | 91.5 (72.0%) | 96.9 | 87.6 | 3.13 |
| **Nemotron 3.5 Parse** | 0.6 | 91.6 | 92.1 | 78.0 | 88.0 (71.2%) | 83.8 | 86.5 | **20.36** |
| **Chandra OCR 2** | 5.3 | 88.4 | 91.6 | 77.3 | **92.1** (70.2%) | **97.2** | 81.7 | 1.80 |
| **Unlimited-OCR 2** | 3.3 | 88.2 | 84.8 | 77.2 | 90.4 (69.2%) | 95.9 | 87.0 | 6.06 |
| **LightOnOCR 3 4B** | 4.0 | 86.3 | 76.3 | 71.4 | 87.2 (**74.3%**) | 95.5 | 81.2 | 4.33 |
| **LightOnOCR 3 0.8B** | 0.8 | 84.4 | 66.1 | 79.5 | 87.7 (72.3%) | 95.4 | 80.7 | 9.80 |
| **Granite Docling 258M (v1)** | 0.26 | 76.7 | 67.6 | 49.0 | 54.2 (50.5%) | 90.9 | 81.5 | 12.90 |

#### Table C: olmOCR-Bench (7,000+ Unit Tests, 1,403 PDFs) & Throughput / Cost per Million Pages
*Sources: `quarantine/olmocr/README.md`, `05_olmocr_2025.pdf` Table 4 & Appendix B, `05_olmocr2_2025.pdf` Table 1, `05_lightonocr_2026.pdf` Tables 1 & 3, `05_docling_2025.pdf` §5–6.*

| System | Hardware / Mode | ArXiv | Old Scans Math | Tables | Multi-col | Overall olmOCR-Bench | Speed (pages/s) | Cost / 1M Pages (USD) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **LightOnOCR-2-1B** *(excl. H/F)* | 1×H100 (BF16) | **89.6** | **85.6** | **89.0** | **84.8** | **83.2 ± 0.9** *(no H/F)* | **5.71** | **~$110–$145** *(est. H100)* |
| **LightOnOCR-3-0.8B** | 1×H100 (vLLM) | — | — | — | — | *(see Table B)* | **9.80** | **~$95** |
| **Chandra OCR 0.1.0 / 9B** | 1×H100 (BF16) | 82.2 | 80.3 | 88.0 | 81.2 | **83.1 ± 0.9** *(full)* | 1.70 | ~$450–$650 |
| **olmOCR 2 (`v0.4.0`, 7B)** | 1×H100 (FP8) / L40S | 83.0 | 82.3 | 84.9 | 83.7 | **82.4 ± 1.1** *(full)* | **3.28** (H100) / 1.25 (L40S) | **$176–$190** |
| **PaddleOCR-VL (0.9B)** | GPU | 85.7 | 71.0 | 84.1 | 79.9 | 80.0 ± 1.0 *(full)* | ~4–10+ | ~$100–$200 |
| **Marker 1.10.1 / 1.7.5 (Force OCR)** | 1×H100 / L4 | 83.8 | 66.8 | 72.9 | 80.0 | 76.1 ± 1.1 *(full)* | 1.16 (L4) / 0.06 (x86 CPU) | **$1,484** (H100 Force OCR) |
| **DeepSeek-OCR** | GPU | 77.2 | 73.6 | 80.2 | 66.4 | 75.7 ± 1.0 *(full)* | — | — |
| **MinerU 2.5.4 / Pipeline** | L40S / L4 | 76.6 | 54.6 | 84.9 | 78.2 | 75.2 ± 1.1 *(full)* | 4.76 (L4 pipeline) / 0.30 (x86 CPU) | **$596** (L40S) |
| **Docling Modular (TableFormer)** | L4 GPU / x86 CPU / M3 Max | — | — | — | — | — | 2.04 (L4) / 0.32 (x86) / 0.79 (M3 Max)* | **~$15–$80** (CPU/L4 mixed) |
| **Mistral OCR API** | Commercial API | 77.2 | 67.5 | 60.6 | 71.3 | 72.0 ± 1.1 *(full)* | API | **$1,000** |
| **Nanonets-OCR2-3B** | GPU | 75.4 | 46.1 | 86.8 | 81.9 | 69.5 ± 1.1 *(full)* | — | — |
| **Gemini Flash 2** | Commercial API | 32.1 | 56.3 | 61.4 | 58.7 | 57.8 ± 1.1 *(full)* | API | **$499** |
| **GPT-4o (Batch / Standard API)** | Commercial API | — | — | — | — | 68.9 ± 1.1 *(full)* | API | **$6,240 / $12,480** |
| **Native PDFium / MuPDF** | Commodity CPU | N/A | N/A | N/A | N/A | Native text layer only | **300–600+ / core** | **$0.50–$2.00** |

*\*Note on Docling CPU speeds (`05_docling_2025.pdf` §5–6): With OCR disabled on native PDFs, Docling reaches 1.57 p/s (Xeon) and 2.45 p/s (M3 Max). On mixed corpora where OCR triggers on 578 pages, per-stage latencies are: `docling-parse` 81 ms (x86) / 44 ms (M3 Max); Layout model 44 ms (L4) / 633 ms (x86); TableFormer-fast 400 ms/table (L4) / 1.74 s (x86); EasyOCR 1.6 s (L4) / 13 s (x86) — proving OCR dominates >80% of runtime when triggered unconditionally.*

### 2.4 Key Architectural Breakthroughs of 2025–2026

1. **Decoding Dominates Latency; Speculative MTP & Compact Tags Break the Wall (`05_granite_docling_v2_2026.pdf` §10):** On a typical page, the vision encoder takes a few percent of wall-clock time while autoregressive text decoding consumes >90%. Granite Docling V2 prunes depth from 40 -> 24 layers (1.3× faster per step), emits single-token **DocLang** tags and quantized location tokens, adds a **density router** (4× vision tokens only on dense pages, +1.2 pts on ODB 1.6), and attaches **3 Multi-Token Prediction (MTP) draft heads** (~80% first-token acceptance on 2B, 3.0 tokens/step on 500M) yielding **1.5×–1.9× wall-clock speedup** (`18.49 p/s` on 500M, `10.07 p/s` on 2B).
2. **RLVR / GRPO Eliminates Structural Collapse (`05_olmocr2_2025.pdf`, `05_granite_docling_v2_2026.pdf` §7.4, `05_mineru25_pro_2026.pdf`):** Teacher-forced SFT never exposes models to self-generated cascading errors (unclosed HTML/DocLang tags, repetition loops, premature EOS truncation). Spatial element-level GRPO (`Granite Docling V2`) and binary HTML unit-test GRPO (`olmOCR 2`, +14.2 pts over v1) cut malformed/truncated pages from 94 -> 14 and 184 -> 46 respectively.
3. **Decoupled Coarse-to-Fine & Semantic Visual Reordering:** `MinerU2.5` (`arXiv:2509.22186`) runs global layout on downsampled images then crops native-resolution tables/formulas for local recognition; `DeepSeek-OCR 2` (`arXiv:2601.20552`) replaces raster-scan visual tokens with `DeepEncoder V2` causal-flow token reordering; `LightOnOCR-2` (`arXiv:2601.14251`) shows task-arithmetic weight merging (`θ = θ_bbox + α(θ_ocr - θ_bbox)`) exposes a sharp Pareto cliff (`α > 0.4` destroys bbox localization!).

---

## 3. Forensic-Grade Extraction Hazard Analysis

Standard document-AI papers optimize for RAG readability and pretraining token yield. Forensic auditing operates under an adversarial, zero-tolerance numerical regime where five failure classes cause catastrophic false positives or missed fraud.

### 3.1 The Benchmark Metric Blind Spot (Why 97% TEDS / 0.025 NED Is Forensically Dangerous)

Direct inspection of `quarantine/OmniDocBench/src/metrics/table_metric.py` (lines 48–60, 126–132) and `quarantine/olmocr/olmocr/bench/tests.py` (lines 167–176) reveals why leaderboard scores hide fatal forensic bugs:

- **TEDS Dilution (`table_metric.py`):** `TEDS = 1 - APTED(pred, gt) / max(|V_pred|, |V_gt|)`, where renaming a `<td>` node costs `Levenshtein(pred_cell, gt_cell) / max(len)`. In a 10×8 scientific regression table (~100 DOM nodes), hallucinating `0.049` as `0.099` incurs cost `1/5 = 0.2` on one node, yielding **`TEDS = 1 - 0.2 / 100 = 0.998`** (99.8%!). Yet a statistically significant `p < 0.05` just flipped to non-significant.
- **NED Dilution & Fuzzy Unit Tests (`tests.py`):** On a 2,500-character journal page, dropping the minus sign in `t(28) = −2.15` (`U+2212`) yields `1 - NED = 99.96%`. Worse, `olmOCR-bench`'s `TextPresenceTest` uses `rapidfuzz.fuzz.partial_ratio` with `max_diffs`, which passes single-digit substitutions whenever `max_diffs >= 1`.
- **Implication:** `nomad_science` must NEVER validate extractors solely on TEDS or NED. Extraction verification requires **Numeric Exact-Match (NEM)**, **Sign-and-Decimal-Point Exactness (SDPE)**, and **Cell-to-Header Coordinate Alignment (GriTS_Con + GriTS_Top)**.

### 3.2 VLM Digit Hallucination, Prior Hijacking & Degenerate Loops

Autoregressive VLMs are generative language models conditioned on visual tokens; when visual evidence is degraded, low-DPI, occluded, or statistically unusual (precisely where fabricated or tampered data lives!), **linguistic priors hijack transcription**:

- **Empirical Proof from `KIE-HVQA` (`05_kie_hvqa_ocr_hallucination_2025.pdf`, NeurIPS 2025, Fig. 1 & Table 1):** Under simulated real-world blur, occlusion, and low contrast, frontier VLMs confidently fabricate plausible digits instead of signaling uncertainty — e.g., `Qwen2.5-VL-7B` reads occluded `5[occluded].1g` as **`54.1g`**, and `GPT-4o` reads partially occluded `2[part_occluded]4mg` as **`224mg`**. Across the KIE-HVQA benchmark (clear + unclear + final accuracy average), off-the-shelf models fail catastrophically:

| Model (from `KIE-HVQA` Table 1) | OCRbench-KIE Avg | WildReceipt Avg | Card Avg | Overall Avg ↑ |
| --- | ---: | ---: | ---: | ---: |
| `InternVL3-78B` | 1.97 | 6.20 | 13.45 | **7.04** |
| `InternVL3-8B` | 4.19 | 7.44 | 13.45 | **8.18** |
| `Qwen2.5-VL-8B` / `72B` | 31.20 | 16.50 | 27.13 | **21.53** |
| `Claude 3.5 Sonnet` | 26.97 | 22.14 | 27.71 | **24.25** |
| `Claude 3.7 Sonnet` | 33.45 | 23.43 | 29.32 | **26.56** |
| `GPT-4o (1120)` | 29.33 | 27.11 | 39.33 | **30.21** |
| `Gemini 2.5 Pro` | 55.12 | 26.89 | 40.47 | **35.03** |
| **Uncertainty-GRPO (`<part_occluded>` / `<occluded>`)** | **63.05** | **58.09** | **53.83** | **58.05** |

- **Additional VLM Failure Modes Observed in Primary Sources:**
  - *Repetition loops:* Long dense tables trigger infinite n-gram cycles (mitigated via `olmocr/repeatdetect.py` + temperature escalation `[0.1..1.0]` and Granite Docling V2's token-level unlikelihood loss).
  - *Premature EOS truncation & page duplication:* Autoregressive models stop midway through dense statistical tables or repeat a column (`05_granite_docling_v2_2026.pdf` §7.4).
  - *Cross-column spatial drift:* On wireless or three-line academic tables, VLMs silently shift an entire row one column left/right when an empty cell lacks a dash (`—`).
  - **Hard Forensic Rule:** An unverified VLM-transcribed number may NEVER trigger a high-severity statistical-fraud accusation by itself without either (a) exact agreement with the native PDF text stream, or (b) passing a cropped cell image to an independent visual verification / human audit record.

### 3.3 Deterministic PDF Content-Stream & `ToUnicode` CMap Corruptions

Native PDF text extraction avoids hallucination but introduces deterministic encoding and geometry hazards documented directly in `MinerU/mineru/backend/analysis/pdf/text/native.py`, `olmocr/olmocr/bench/tests.py`, and `statcheck` evaluations:

1. **Missing or Corrupted `ToUnicode` CMap Tables:** Subsetted Type 0/CID and Type 3 bitmap fonts map glyph indices to Private Use Area codepoints (`U+E000–U+F8FF`, `U+F0000–U+FFFFD`), `U+FFFD`, or ASCII control codes — notably `U+0002` (STX) emitted in place of `-` in older LaTeX/PDFium streams (explicitly patched in `MinerU/.../native.py:68`).
2. **Minus-Sign, Dash & Micro-Sign Fragmentation:** Scientific PDFs emit five visually similar dash codepoints (`U+2212` `−`, `U+2013` `–`, `U+2014` `—`, `U+2011` `‑`, `U+2012` `‒`) plus ASCII `-` (`U+002D`), and mix `U+00B5` (`µ`) with Greek `U+03BC` (`μ`). Dropping `U+2212` flips negative test statistics (`t = -2.41` -> `t = 2.41`) and regression betas; normalizing without preserving raw bytes destroys font-forensic evidence.
3. **Ligature & Diacritic Splitting:** Unexpanded Latin ligatures (`ﬁ, ﬂ, ﬀ, ﬃ, ﬄ, ﬅ, ﬆ`) break regex/Aho-Corasick token matching (`signiﬁcant` fails `significant`); PDF spacing diacritics (`¨`, `´`) drawn as separate overlapping glyphs split words unless recombined geometrically (`MinerU/.../native.py:40–55`).
4. **Superscript/Subscript Flattening:** Flattening baseline offsets turns `1.23 × 10^-4` into `1.23 × 104`, turns footnote markers `0.42^a` or `12.3*` into `0.42a` / `12.3` or `12.31` (when superscript `1` attaches to a numeric table cell — a classic **false GRIM failure**!). Geometric `ScriptRole` classification (`baseline_y` + `font_size` ratio) MUST isolate superscripts/subscripts before numeric parsing!
5. **Multi-Column & Cross-Page Table Collapse:** Stream order frequently interleaves left/right columns or concatenates page footers/running headers mid-sentence; multi-page tables lose column headers on continuation pages unless linked via explicit continuation spans.
6. **PDF Character-Count DoS Bombs:** Malformed or adversarial PDFs can emit >65,535 characters on a single page (`MinerU/.../native.py:26,98`), stalling naive Python/regex extractors unless bounded at Tier 0.

### 3.4 Emerging 2025–2026 Adversarial Threats: Hidden Prompt Injection & Sneaked References

Two real-world academic fraud vectors discovered/scaled in 2024–2026 operate specifically in the gap between **machine-parsed text/metadata** and **human-visible rendered pages**:

#### A. Hidden Prompt Injections in Scholarly Manuscripts
Following real-world discoveries across dozens of arXiv preprints and ICML 2025 submissions (Zhicheng Lin `arXiv:2507.06185`/CACM 2026; Nikkei/Nature 2025), **Collu et al. (`05_hidden_prompts_peer_review_2025.pdf`, `arXiv:2508.20863v3`, Mar 2026)** and **PhantomLint (`05_phantomlint_hidden_prompts_2025.pdf`, `arXiv:2508.17884v2`, Oct 2025)** establish two critical findings:

- **Attack Effectiveness & Keyword-Filter Evasion (`Collu et al.` Table 9 & §6.2):** Injected hidden prompts achieve **ASR = 1.00** against both **GPT-4o** and **Claude Sonnet 4** across all four reviewing prompt templates (and **0.43** on Gemini 2.5 Flash). Worse, applying **Cyrillic homoglyph substitution and dash-splitting** to evade keyword scanners still achieves **ASR = 0.79** (63/80 reviews compromised) — proving pure blocklist/regex filtering is insufficient.
- **Nine Document Text-Hiding Vectors (`PhantomLint` §2.2 & Table 1):**
  1. *Foreground-matches-background color* (e.g., white-on-white `1 1 1 rg` / `1 g` over white page).
  2. *Invisible PDF text rendering mode* (`3 Tr` — neither fill nor stroke).
  3. *Tiny / zero font size* (effective scaled font height `< 1.0 pt` or `0 pt`).
  4. *Z-order obscured text* (opaque raster image or filled path drawn *after* and over the text bbox).
  5. *Off-page coordinates* (text transformation matrix places glyphs outside `CropBox`/`MediaBox`).
  6. *Zero-area clipping path* (`W n` clip rectangle with width or height `<= 0`).
  7. *Zero-opacity graphics state* (`ExtGState` fill/stroke alpha `ca == 0` or `CA == 0`, or RGBA alpha `0`).
  8. *Malicious custom fonts* (Xiong et al. 2025: `ToUnicode` CMap maps character codes to hidden prompt instructions while Type 1/TrueType glyph outlines draw blank space or benign prose!).
  9. *HTML/CSS `visibility: hidden`* (applicable to JATS/HTML preprints and web supplements).

**Dual Forensic Threat for `nomad_science`:** Hidden prompts are simultaneously (i) a **detectable scientific misconduct/QRP finding** to report to auditors, AND (ii) a **direct prompt-injection attack against `nomad_science`'s own Tier-2 LLM/VLM claim-auditing agents**! Stripping invisible/stream-divergent text before Tier-2 LLM ingestion while quarantining it into an explicit `HIDDEN_TEXT_ANOMALY` finding defends `nomad_science` and exposes manuscript manipulation simultaneously.

#### B. Sneaked References & Metadata-vs-Content Divergence
**Besançon, Cabanac, Labbé et al. (`05_sneaked_references_2025.pdf`, `arXiv:2501.03771`, Jan 2025)** show how publishers/paper mills inject hundreds of phantom references into Crossref metadata records that do not appear anywhere in the published PDF text or bibliography — inflating a single article (`10.38124/ijisrt/ijisrt24apr651`) by **6,059 undue citations** across Dimensions and OpenAlex. Detection (`M1`: GROBID-parsed PDF reference list vs Crossref; `M2`: direct Crossref reference string search against PDF raw text) requires ingesting **both** external deposit metadata and the PDF content stream into the same document record and emitting a deterministic set-difference anomaly whenever `|Refs_metadata \ Refs_pdf| > 0`.

### 3.5 Unified Dual-Channel Verification Protocol

Comparing the deterministic PDF content stream (`T_stream`) against selective rendered visual OCR (`T_ocr`) solves **both** directions of extraction infidelity with a single Tier-1 mechanism (generalizing `PhantomLint` Algorithm 1 + `MinerU` `FlashUnicodeLineRepairer`):

```
For any page region R with native PDF text T_stream(R):
  1. Static Graphics-State Audit (Tier 0, <0.1 ms/page, ZERO OCR):
     Flag spans with: Tr==3 | alpha<0.05 | font_pt<1.5 | out_of_cropbox | zero_clip_area | color_contrast(fg,bg)<0.15 | PUA_ratio>=0.05 | ctrl_char(0x02/FFFD).
  2. Selective Visual Consistency Diff (Tier 1, ONLY on flagged regions, occluded bboxes, numeric table cells with low slot confidence, or suspicious prompt-embedding hits):
     Crop R from rendered page -> run lightweight OCR -> compute ∆ = diff(T_stream(R), T_ocr(R)).
     - Case A: T_stream(R) non-empty, T_ocr(R) empty or semantically unrelated
       ==> HIDDEN_TEXT / MALICIOUS_FONT_INJECTION (quarantine text; emit forensic finding; NEVER pass to Tier-2 LLM as body text).
     - Case B: T_stream(R) has PUA/U+FFFD/U+0002, T_ocr(R) clean
       ==> CMAP_REPAIRED (record dual provenance: raw stream bytes + OCR repair + confidence).
     - Case C: Both non-empty, digits/signs/decimals differ (e.g., stream='-2.15' vs OCR='2.15' or '2.18')
       ==> NUMERIC_CONFLICT (escalate cell crop to Tier-2 VLM / deterministic adjudication; block automated fraud alert until resolved!).
```

Notice the critical bug we caught in `quarantine/MinerU/mineru/backend/analysis/pdf/flash_unicode_repair.py:95`: MinerU skips any crop with `calculate_contrast(bgr) < 0.17` to avoid wasting OCR compute. In `nomad_science`, **a native PDF text span whose rendered crop has contrast `< 0.17` is NOT noise to discard — it is positive evidence of white-on-white or z-occluded hidden text!**

---

## 4. Code-Level Anatomy of Quarantined Reference Implementations

Direct inspection of all seven quarantined codebases reveals concrete patterns to adopt and architectural anti-patterns that violate `BLACKBIRD.md` and must be rejected.

### 4.1 `papermage` (`allenai/papermage`, `9cd4bb48`)
- **What to Adopt:** Clean separation between one immutable canonical text buffer (`Document.symbols`) and layered entity overlays (`Layer` of `Entity` objects carrying both 1D `Span(start, end)` and 2D `Box(l, t, w, h, page)`), backed by `EntitySpanIndexer` (`papermage/magelib/indexer.py:29–99`) using a Cython **Nested Containment List (`NCLS`)** over contiguous `np.int32` arrays with strict disjointness validation (`_ensure_disjoint`).
- **What to Reject (Blackbird Violations):**
  - `Document.to_json()` (`document.py:128–158`) serializes the full document, all layers, and base64-encoded raster images into a monolithic JSON dictionary keyed by layer name strings.
  - `EntityBoxIndexer._find_overlap_boxes()` (`indexer.py:132–141`) executes a full linear NumPy mask over *every box across all pages* of the document instead of partitioning by `page_no` + interval/R-tree index.
  - Representing every token as a Python heap `Entity` object with a `dict` metadata payload causes extreme memory/GC overhead at million-document scale.

### 4.2 `docling` (`docling-project/docling`, `8020a63a`)
- **What to Adopt:**
  - **Lossless JATS XML & LaTeX backends:** `docling/backend/xml/jats_backend.py` hardens `lxml` against XXE (`resolve_entities=False, no_network=True, load_dtd=False`), isolates `<sub-article>`/`<response>`, preserves `<sub>`/`<sup>`, `<inline-formula>`, and structured `TableData`/`TableCell`/`RichTableCell` spans directly. `docling/backend/latex_backend.py` provides native LaTeX ingestion.
  - **Bounded Back-Pressure Pipeline:** `docling/pipeline/standard_pdf_pipeline.py` runs isolated per-execution `ThreadedQueue` stages (`ocr -> layout -> layout_postprocess -> table -> assemble`) with explicit `close()` draining, monotonic integer `run_id` tracking (avoiding Python `id()` GC reuse), and per-page `ErrorItem` + `FailureCategory` isolation so one corrupt page returns `is_partial_success` instead of crashing the batch.
  - **Explicit Native Resource Lifecycle:** `ManagedPdfiumDocumentBackend` / `ManagedPdfiumPageBackend` (`managed_pdfium_backend.py`) enforce deterministic `unload()` of C++ PDFium handles to prevent native memory leaks in long-running workers.
- **What to Reject:** Python/Pydantic `DoclingDocument` object graphs (`docling-core`) serialized to JSON for storage; running layout/OCR unconditionally before Tier-0 triage.

### 4.3 `MinerU` (`opendatalab/MinerU`, `68cc59a6`)
- **What to Adopt:**
  - **Native `ToUnicode` CMap Fault Detection (`mineru/backend/analysis/pdf/text/native.py`):** Concrete PUA range checks (`0xE000–0xF8FF`, `0xF0000–0xFFFFD`, `0x100000–0x10FFFD`) with thresholds (`count >= 2`, `ratio >= 0.05`, `run >= 2`), `U+0002 -> "-"` repair, 7-ligature expansion, spacing-diacritic recombination, `65,535` chars/page DoS guard, and geometric `ScriptRole` sub/superscript classification (`classify_char_script_roles`).
  - **On-Demand Lazy Line OCR (`flash_unicode_repair.py`):** `FlashUnicodeLineRepairer` acquires the OCR model lazily ONLY when a page actually contains broken native lines, pads bboxes by `0.15h` x / `0.12h` y, rotates upright, and releases page rasters immediately after cropping (`ExitStack`). Zero overhead on clean born-digital pages.
  - **Four-Tier Quality Routing (`mineru/types.py`):** Explicit `flash` / `basic` / `standard` / `advanced` routing contract with cached-tier reuse (`select_highest_cached_tier`).
- **What to Reject:** `MiddleJson` JSON intermediate schema; silently skipping crops with contrast `< 0.17` (must instead emit `FLAG_INVISIBLE_OR_OCCLUDED_TEXT`); commercial-threshold license terms (`LICENSE.md`: >100M MAU or >$20M/mo revenue) restrict direct reuse — study architecture only, never ship code.

### 4.4 `olmocr` (`allenai/olmocr`, `f7cfe4c2`)
- **What to Adopt:**
  - **No-Anchor Pure-Visual Tier-2 Prompting (`olmocr/pipeline.py:139`):** Dropping PDF anchor text in `v0.4.0` (`build_no_anchoring_v4_yaml_prompt`) prevents hidden PDF text-layer prompt injections and corrupted `ToUnicode` bytes from poisoning VLM outputs — critical security boundary for `nomad_science`'s Tier-2 VLM stage.
  - **Guided Decoding, Repetition Detection & Adaptive Retry (`pipeline.py`, `repeatdetect.py`):** Regex-constrained front matter (`guided_regex`), tail n-gram repetition counting (`RepeatDetector`), escalating `TEMPERATURE_BY_ATTEMPT = [0.1, 0.1, 0.2, 0.3, 0.5, 0.8, 0.9, 1.0]`, opportunistic parallel retries when `vllm_queued_requests == 0`, and explicit `is_fallback=True` tagging on fallback.
  - **Crash-Recoverable Work Queue (`work_queue.py`):** Distributed lock staleness timeouts (`1800s`), atomic `done_flags`, and periodic completed-set cache refresh.
- **What to Reject:** String-path SHA-1 workgroup keys and zstd CSV index files (`work_queue.py:106–125`) — replace with content-addressed `u128` doc IDs in SQLite WAL / LMDB; fuzzy `max_diffs > 0` text checks on numbers (`bench/tests.py`).

### 4.5 `marker` (`datalab-to/marker`, `6df46d7a`)
- **What to Adopt:**
  - **Structured Numeric Tuple IDs & Multi-Origin Provenance (`marker/schema/blocks/base.py`):** `BlockId(page_id, block_id, block_type)`, per-block `text_extraction_method` (`pdftext` vs `surya` vs `gemini`), `BlockMetadata.previous_text` retaining pre-LLM text, and O(1) self-healing `_structure_index` lookup cache.
  - **Rich Span Typography (`marker/schema/text/span.py`):** Per-span `font`, `font_weight`, `font_size`, `has_superscript`, `has_subscript`.
- **What to Reject:** Instantiating Pydantic `BaseModel` objects with embedded HTML strings and `PIL.Image` handles for every `Char`/`Span`/`Block`; in-place mutation of block HTML by LLM correction processors (`processors/llm/llm_table.py`, `llm_page_correction.py`), which destroys forensic diffability unless preserved as separate versioned channels.

### 4.6 `OmniDocBench` (`opendatalab/OmniDocBench`, `ae0617a6`) & `table-transformer` (`microsoft/table-transformer`, `16d124f6`)
- **What to Adopt:**
  - **Deterministic Token-Slotting Confidence (`table-transformer/src/postprocess.py:61–145`):** `objects_to_cells` projects detected row/column/header/projected-row-header/spanning-cell boxes onto native PDF word bboxes and outputs a scalar `confidence_score` measuring unambiguous cell assignment. Low slot confidence is a zero-cost Tier-1 -> Tier-2 escalation oracle!
  - **GriTS 2D Grid Alignment (`table-transformer/src/grits.py:166–215`):** Polynomial-time `factored_2dmss` directly scores 2D grid topology (`GriTS_Top`), content (`GriTS_Con`), and location (`GriTS_Loc`) without HTML serialization artifacts.
  - **CDM Visual Formula Matching (`OmniDocBench/src/metrics/cdm/`):** Pure-Python `pylatexenc` + RANSAC rendered-symbol matcher (3× faster than KaTeX/Node in v1.6) for evaluating mathematical extraction equivalence independent of LaTeX macro spelling.
- **What to Reject:** Using TEDS alone (`OmniDocBench/src/metrics/table_metric.py`) as a numeric fidelity gate without a complementary strict Numeric Exact-Match oracle.

---

## 5. Proposed Canonical Binary Document IR (`nomad_science` Blackbird Spec)

Every internal entity in `nomad_science` obeys `BLACKBIRD.md` Tenet 6 (**no string primary keys — ever**) and the Internal Data Formats directive (**no JSON internal data model — owned native types and binary/columnar formats only**; JSON is permitted strictly at external CLI/HTTP/Crossref/export boundaries).

### 5.1 Fixed-Width Numeric Identity Scheme

| Entity | Primary Key Type | Derivation / Allocation | Indexed Properties (NEVER Primary Keys) |
| --- | --- | --- | --- |
| `Document` | `doc_id: u128` | First 128 bits of `BLAKE3(raw_file_bytes)` (full 32-byte `blake3_hash: [u8; 32]` stored as indexed column; collision check on ingest) | `doi`, `arxiv_id`, `pmid`, `pmcid`, `source_uri`, `filename`, `title`, `mime_enum: u8` |
| `ParseRun` | `run_id: u64` | Monotonic sequence allocated by catalog DB | `parser_version_u32`, `config_hash_u64`, `started_ns_i64`, `tier_mask_u8` |
| `Page` | `(doc_id: u128, page_no: u32)` or `page_uid: u64` | Dense `page_no: 0..N-1` within `doc_id` | `width_pt: f32`, `height_pt: f32`, `rotation_deg: u16`, `page_flags: u32` |
| `Block` | `block_id: u32` (within doc) | Dense `0..B-1` topological reading order | `parent_block_id: u32`, `block_kind: u8`, `bbox`, `byte_range`, `source_enum: u8` |
| `Span` | `span_id: u32` (within doc) | Dense `0..S-1` ordered by `(page_no, stream_seq)` | `block_id`, `byte_start/end`, `bbox`, `font_id: u16`, `font_pt: f32`, `rgba: u32`, `render_mode: u8`, `script_role: u8`, `span_flags: u32` |
| `Table` / `TableCell` | `table_id: u32`, `cell_id: u32` | Dense within doc; cells indexed by `(table_id, row: u16, col: u16)` | `row_span: u16`, `col_span: u16`, `is_header: u8`, `slot_conf_q16: u16`, `cell_flags: u32`, `byte_start/end`, `alt_ocr_byte_start/end` |
| `NumericToken` | `num_id: u32` (within doc) | Dense within doc (extracted from prose & cells) | `span_id`, `cell_id`, `sign_i8`, `mantissa_i64`, `scale_i16`, `decimal_places_u8`, `raw_byte_start/end`, `num_flags: u32` |
| `Figure` / `Panel` | `fig_id: u32`, `panel_id: u32` | Dense within doc | `page_no`, `bbox`, `caption_block_id`, `blob_hash: [u8; 32]`, `pdq_hash: [u8; 32]`, `phash_u64: u64` |
| `Finding` | `finding_id: u64` | Monotonic sequence or `u64` deterministic hash of `(doc_id, detector_id, anchor_span_or_fig_id)` | `doc_id`, `run_id`, `detector_id: u16`, `severity_u8`, `confidence_q16`, `page_no`, `bbox`, `byte_range`, `payload_blob` |

### 5.2 Storage Layout: Three-Layer Binary Architecture

To combine zero-copy analytical scans with random-access per-document forensic inspection and crash-recoverable batch scheduling, `nomad_science` separates storage into three concrete binary planes:

1. **Per-Document Binary IR Slab (`.nsdoc` — FlatBuffers or Fixed-Header Packed Arena, zstd-compressed in content-addressed packs):**
   - Stores one contiguous immutable UTF-8 `text_buf: [u8]` (normalized canonical stream) + one `raw_stream_buf: [u8]` (exact unmodified extracted bytes before dash/ligature normalization, preserving forensic evidence of `U+2212`, `U+0002`, PUA bytes, and hidden text) + one `ocr_alt_buf: [u8]` (Tier-1/Tier-2 OCR transcriptions for any repaired or conflicted spans, NEVER overwriting `raw_stream_buf`).
   - Stores dense packed struct arrays (`#[repr(C)]` / FlatBuffers tables) for `PageRec`, `FontRec`, `BlockRec`, `SpanRec`, `TableRec`, `TableCellRec`, `NumericTokenRec`, `FigureRec`, and `RelationRec` (`caption_of`, `footnote_of`, `continues_table`, `cites_ref`).
   - Supports **O(1) zero-copy mmap slicing** and **per-page interval/bbox lookup** (sorted by `(page_no, y0, x0)` or embedded per-page flat R-tree, fixing PaperMage's full-document linear box scan).
   - Every forensic finding anchors back to exact `(doc_id, page_no, x0, y0, x1, y1, byte_start, byte_end, source_channel)` — enabling instant bounding-box visual crop rendering for audit reports without re-parsing the PDF.
2. **Columnar Corpus Shards (Apache Arrow IPC / Parquet, zstd-compressed, ~64–256 MB row groups):**
   - Materializes projection tables (`docs.parquet`, `blocks.parquet`, `tables.parquet`, `numeric_tokens.parquet`, `figures.parquet`, `references.parquet`, `findings.parquet`) directly from native in-memory Arrow builders — **zero JSON serialization anywhere in the pipeline**.
   - Enables vectorized cross-corpus forensic queries via DuckDB / Polars / DataFusion (e.g., inter-document PDQ/pHash image duplication joins, global Carlisle/GRIM sweeps, sneaked-reference set-diffs against Crossref Parquet dumps, and incremental re-execution of new detectors at **>50,000 docs/sec** without touching a single PDF!).
3. **Transactional State Catalog (SQLite WAL or LMDB):**
   - Keyed by `doc_id: u128` (`BLOB(16)` / two `INTEGER` columns `(doc_hi, doc_lo)`).
   - Tracks `ingest_state: u8` (`PENDING`, `TIER0_DONE`, `TIER1_DONE`, `TIER2_DONE`, `FAILED_CORRUPT`), `tier0_flags: u32`, `escalation_score: u16`, `worker_lease_until_ns: i64`, `ir_pack_id: u64`, `ir_offset: u64`, `ir_len: u32`, and `(parser_schema_ver: u16, parser_build_hash: u64)`.
   - Crash recovery is atomic: a dead worker's lease expires cleanly and another worker resumes from the exact shard/tier without duplicating completed work.

### 5.3 Mandatory Provenance & Discrepancy Bitmasks (`u32` Flags)

Every `SpanRec`, `TableCellRec`, and `NumericTokenRec` carries explicit bit flags so downstream detectors know the exact epistemic provenance of every byte:

```text
Source Origin (source_enum: u8):
  0 = JATS_XML_LOSSLESS      1 = TEI_XML_LOSSLESS       2 = LATEX_AST_LOSSLESS
  3 = PDF_NATIVE_STREAM      4 = PDF_NATIVE_CMAP_FIXED  5 = TIER1_LAZY_LINE_OCR
  6 = TIER2_VLM_FULLPAGE     7 = TIER2_VLM_CELL_CROP

Forensic & Extraction Integrity Bitmask (flags: u32):
  bit 0: FLAG_INVISIBLE_RENDER_MODE   (PDF Tr == 3)
  bit 1: FLAG_LOW_COLOR_CONTRAST      (fg/bg contrast < 0.17 or white-on-white)
  bit 2: FLAG_TINY_OR_ZERO_FONT       (effective rendered height < 1.5 pt)
  bit 3: FLAG_ZERO_ALPHA_OR_CLIP      (ca/CA < 0.05 or zero-area clip rect)
  bit 4: FLAG_OFFPAGE_COORDS          (bbox outside CropBox/MediaBox)
  bit 5: FLAG_Z_ORDER_OCCLUDED        (opaque image/path painted over text bbox)
  bit 6: FLAG_PUA_OR_CMAP_ERROR       (PUA ratio >= 0.05, U+FFFD, or U+0002 STX)
  bit 7: FLAG_SUPERSCRIPT_ATTACHED    (geometric superscript adjacent to numeric token)
  bit 8: FLAG_LOW_SLOT_CONFIDENCE     (TableFormer/TATR token-slotting ambiguity)
  bit 9: FLAG_STREAM_OCR_HIDDEN_TEXT  (present in stream, absent in visual OCR -> PhantomLint hit)
  bit10: FLAG_STREAM_OCR_NUM_CONFLICT (stream digits != visual OCR digits -> block auto-accuse!)
  bit11: FLAG_VLM_OCCLUDED_GLYPH      (VLM emitted <occluded>/<part_occluded> uncertainty tag)
  bit12: FLAG_VLM_REPEAT_RETRY        (RepeatDetector fired; resolved via temperature retry)
  bit13: FLAG_PAGE_CHAR_DOS_FALLBACK  (page exceeded 65,535 native chars; routed to visual OCR)
```

---

## 6. Three-Tier Cascaded Bulk-Triage Pipeline & Economics

Concrete component dataflow for `nomad_science` (modeled for a representative workload of **1,000,000 scholarly documents ≈ 10,000,000 pages**; all paths user-supplied, corpus-agnostic):

```mermaid
flowchart LR
    IN["User Input Batch<br/>(PDF / JATS XML / LaTeX)"] --> R["Format Router &<br/>BLAKE3 Dedup Catalog"]
    R -->|"JATS / LaTeX"| LOSSLESS["Tier 0-A: Lossless XML/LaTeX<br/>Parser (XXE-safe lxml / AST)"]
    R -->|"PDF"| T0["Tier 0-B: Native PDFium/MuPDF<br/>Stream + Graphics-State Auditor"]
    LOSSLESS --> IR0["Binary DocIR Slab +<br/>Tier-0 Screening Engine"]
    T0 --> IR0
    IR0 -->|"~75–85% Clean/No-Escalate<br/>Pages Stop Here"| DONE0["Write Arrow/Parquet Shards<br/>+ Tier-0 Findings"]
    IR0 -->|"~15–25% Pages:<br/>Tables, Figures, CMap Errs,<br/>Hidden-Text / Stat Hits"| T1["Tier 1: Layout (DocLayout-YOLO)<br/>+ TableFormer/TATR + Token Slot<br/>+ Lazy Line OCR / PhantomLint Diff<br/>+ Image PDQ/Copy-Move"]
    T1 -->|"~95%+ Resolved"| DONE1["Update Binary DocIR +<br/>Arrow/Parquet Shards"]
    T1 -->|"~1–5% Pages:<br/>Scanned PDFs, Low Slot Conf,<br/>Numeric Conflicts, Dense Math"| T2["Tier 2: Compact VLM (vLLM)<br/>Granite Docling V2 / PaddleOCR-VL /<br/>MinerU2.5-Pro + RepeatDetector<br/>+ Dual-Channel Numeric Arbiter"]
    T2 --> DONE2["Emit Verified IR + Conflict Crops<br/>+ Escalated Forensic Findings"]
```

### 6.1 Concrete Component Contracts (Reads / Computes / Emits / Writes / Failure Mode)

#### Tier 0 — Deterministic CPU Ingestion, Stream Visibility Audit & Fast Screening
- **Reads:** User-supplied input bytes (`PDF`, `JATS XML`, `TEI XML`, or `LaTeX` tarball) plus optional external bibliographic deposit records (e.g., user-provided Crossref/OpenAlex Parquet/NDJSON at boundary).
- **Computes:**
  1. `BLAKE3` 256-bit hash -> `doc_id: u128`; skips already-ingested identical bytes at current `(parser_schema_ver, parser_build_hash)`.
  2. **Format fast-path:** If JATS XML, `JatsIngestor` parses via XXE-disabled XML parser directly into `BlockRec`/`TableCellRec`/`NumericTokenRec` (`source_enum = JATS_XML_LOSSLESS`). If PDF, `NativePdfExtractor` (Rust/C++ binding to `PDFium` or `MuPDF`) walks page content streams extracting glyphs, bboxes, font metrics, `ToUnicode` validity, `Tr` render mode, fill/stroke RGBA, clip rect, and z-order paint index.
  3. **Stream Security & Integrity Gates:** Marks `FLAG_INVISIBLE_RENDER_MODE`, `FLAG_LOW_COLOR_CONTRAST`, `FLAG_TINY_OR_ZERO_FONT`, `FLAG_ZERO_ALPHA_OR_CLIP`, `FLAG_OFFPAGE_COORDS`, `FLAG_Z_ORDER_OCCLUDED`, `FLAG_PUA_OR_CMAP_ERROR`, `FLAG_PAGE_CHAR_DOS_FALLBACK`, and detects scanned/image-only pages (`native_char_count < 30` with full-page raster `area_ratio > 0.7`).
  4. **Zero-Decode Embedded Raster Extraction:** Extracts raw JPEG/PNG/JBIG2 image object streams directly from PDF XObjects without full-page rasterization, computes **PDQ (256-bit)** and **pHash (64-bit)** perceptual hashes for cross-corpus duplication screening.
  5. **Sub-millisecond CPU Detectors:** Multi-pattern **Aho-Corasick** sweep for tortured phrases, LLM boilerplate markers, and prompt-injection seeds (normalized + confusable-skeleton fold to catch Collu et al.'s Cyrillic homoglyphs!); deterministic regex/FSM extraction of NHST statistics (`statcheck`) and inline N/Mean/SD tuples (`GRIM`/`DEBIT`) strictly excluding spans flagged with `FLAG_PUA_OR_CMAP_ERROR` or `FLAG_INVISIBLE_*`; Crossref-vs-PDF reference set-difference (`sneaked references`).
- **Emits & Writes:** Immutable `.nsdoc` Binary DocIR slab into content-addressed pack + appends rows to buffered Arrow/Parquet shards + commits `TIER0_DONE` and per-page `escalation_mask` to SQLite WAL/LMDB catalog.
- **On Failure:** Corrupt/encrypted/truncated PDF writes `FAILED_CORRUPT` + typed `FailureCategory` (`ENCRYPTED`, `MALFORMED_XREF`, `TIMEOUT`, `CHAR_DOS`) to catalog error log and continues batch without aborting worker; single-page extraction exceptions emit page-level `ErrorItem` and mark document `PARTIAL_SUCCESS` (following `docling/pipeline/standard_pdf_pipeline.py`).
- **Throughput & Cost:** **1,000–5,000+ pages/s per 32-core CPU node** (~30–150 docs/s for PDF; >1,500 docs/s for JATS XML). Effective compute cost: **$0.50–$2.00 per 1M pages**.

#### Tier 1 — Targeted Structure, Table/Figure Grounding, Lazy OCR Repair & Visual Consistency
- **Trigger Policy (~15–25% of corpus pages):** Invoked ONLY on pages where Tier-0 flags indicate: (a) candidate tables or figures (caption regex/layout cues or embedded rasters), (b) `FLAG_PUA_OR_CMAP_ERROR` broken native lines, (c) any Tier-0 invisible/hidden-text visibility bit or prompt-injection skeleton hit, or (d) Tier-0 statistical/image anomaly needing grounded bbox/table-cell extraction.
- **Reads:** `.nsdoc` Tier-0 slab + PDF file bytes (only flagged page indices).
- **Computes:**
  1. **Fast Layout Segmentation:** `DocLayout-YOLO` or Docling Heron RT-DETR (~44 ms/page on L4 GPU, ~20–30 pages/s/L4; ~1.5–4 pages/s on multi-core CPU) emits typed `BlockRec` bboxes (`table`, `figure`, `caption`, `equation_display`, `footnote`, `header`, `footer`).
  2. **Table Structure + Token-Slotting Confidence:** Runs `TableFormer` (~400 ms/table on L4) or `TATR` ONLY on detected table crops (~28% of academic pages per `05_docling_2025.pdf`), slots Tier-0 native PDF word bboxes into predicted cells (`table-transformer/src/postprocess.py` logic), isolates geometric superscripts (`FLAG_SUPERSCRIPT_ATTACHED`), and computes `slot_conf_q16`. Tables with `slot_conf_q16 < threshold` or severe CMap errors are tagged `FLAG_LOW_SLOT_CONFIDENCE` for Tier-2 escalation.
  3. **Lazy Line OCR & PhantomLint Visual Consistency:** Renders ONLY pages containing broken CMap lines or hidden-text suspect spans (`FlashUnicodeLineRepairer` pattern, releasing page raster immediately after cropping):
     - Repairs PUA/`U+0002` lines into `ocr_alt_buf` (`source_enum = TIER1_LAZY_LINE_OCR`).
     - Executes `PhantomLint` Algorithm 1 (`OCRConsistencyTest`) on hidden-text suspects; if text exists in `raw_stream_buf` but disappears in rendered OCR, sets `FLAG_STREAM_OCR_HIDDEN_TEXT` and emits a high-confidence `HIDDEN_PROMPT_INJECTION` / `INVISIBLE_TEXT` finding.
  4. **Structured Numeric & Visual Sweeps:** Runs table-level GRIM, GRIMMER, SPRITE, Carlisle/Bolland baseline p-value uniformity, and digit-preference checks strictly on high-slot-confidence numeric cells; runs sub-figure panel splitting and copy-move/splice detectors on extracted figures.
- **Emits & Writes:** Appends Tier-1 overlay chunks (`TableRec`, `TableCellRec`, `NumericTokenRec`, `FigureRec`, `ocr_alt_buf`) to `.nsdoc` / Parquet shards and commits `TIER1_DONE` + Tier-2 escalation queue entries.
- **On Failure:** Per-table or per-page model OOM/inference errors catch exception, record `FailureCategory.INFERENCE_FAILURE`, preserve Tier-0 slab intact, and optionally route failed page to Tier-2 fallback queue.
- **Throughput & Cost:** **20–100+ pages/s per mid-range GPU (L4/L40S)** on escalated subset (~15–25% of corpus = 1.5–2.5M pages per 10M corpus pages). Effective cost: **$5–$25 per 1M escalated pages** (**$1–$6 amortized per 1M corpus pages**).

#### Tier 2 — Compact Specialized VLM OCR, Dual-Channel Numeric Arbitration & Heavyweight Forensics
- **Trigger Policy (~1–5% of corpus pages):** Invoked ONLY for: (a) scanned/image-only historical PDFs lacking a usable text layer, (b) tables with `FLAG_LOW_SLOT_CONFIDENCE`, rotated/nested layouts, or `FLAG_PAGE_CHAR_DOS_FALLBACK`, (c) dense display-equation pages requiring LaTeX/symbolic verification, and (d) **any numeric cell or statistical snippet where Tier-0/Tier-1 raised a preliminary forensic fraud flag** (mandatory visual confirmation before emitting a high-severity finding!).
- **Reads:** Rendered high-DPI page or cropped table/cell PNGs (NO raw PDF anchor text injected into the VLM prompt, following `olmocr v0.4.0` to eliminate indirect prompt injection!).
- **Computes:**
  1. **Batched Compact VLM Serving (vLLM with PagedAttention & MTP Speculative Decoding):**
     - *Primary high-throughput candidate:* **Granite Docling V2 500M / 2B** (Apache/MIT Docling ecosystem; 18.49 / 10.07 p/s on 1×H100; 94.0% / 95.8% pooled 1−NED; native DocLang bboxes & reading order).
     - *Primary table/formula specialist candidate:* **PaddleOCR-VL-1.8 (0.9B)** (#1 OmniDocBench v1.6 at 97.43, Table TEDS 96.63, Formula CDM 98.25) or **MinerU2.5-Pro (1.2B)** (95.75 ODB v1.6, 3.13 p/s H100; note commercial-threshold license).
     - *English scientific scan alternative:* **LightOnOCR-2-1B / LightOnOCR-3-0.8B** (Apache-2.0, 5.71–9.80 p/s H100, 89.6 ArXiv on olmOCR-Bench) or **olmOCR-2-7B-FP8** (Apache-2.0, 3.28 p/s H100, $176–$190/1M pages).
  2. **VLM Guardrails:** Enforces regex/grammar-constrained output, monitors tail loops with `RepeatDetector` + escalating temperature retries `[0.1, 0.2, 0.5, 0.8]`, and rejects truncated (`finish_reason != "stop"`) completions.
  3. **Dual-Channel Numeric Arbiter (Zero Silent Overwrite):** Aligns VLM-extracted table cells against Tier-0 native PDF stream cells (via GriTS 2D grid alignment).
     - Exact numeric + sign match -> elevates cell confidence (`VERIFIED_DUAL_CHANNEL`), unblocking downstream statistical fraud alerts.
     - Digit/sign/decimal disagreement -> sets `FLAG_STREAM_OCR_NUM_CONFLICT`, stores BOTH strings (`raw_stream_buf` and `ocr_alt_buf`) plus a cropped cell PNG reference, and suppresses automated fraud verdicts pending secondary verification or human adjudication.
- **Emits & Writes:** Versioned Tier-2 overlay in `.nsdoc` + Parquet shards + `TIER2_DONE` catalog commit.
- **On Failure:** After bounded retry exhaustion, writes `TIER2_FALLBACK` with `is_fallback=True`, preserves Tier-0/Tier-1 outputs untouched, and logs page ID to dead-letter queue for operator inspection.
- **Throughput & Cost:** **3–20 pages/s per H100 GPU** (**$65–$190 per 1M escalated pages**). Because Tier 0 + Tier 1 filter out 95–99% of pages, **amortized Tier-2 VLM cost across a 10M-page corpus (100K–500K escalated pages) is only $6.50–$95 total**!

### 6.2 End-to-End 10-Million-Page (1M-Document) Cost & Throughput Model

| Pipeline Strategy | Compute Footprint for 10M Pages | Wall-Clock (1×32c CPU + 1×H100 node) | Est. Cloud Cost (10M Pages) | Forensic Digit Safety | Hidden-Prompt Defense |
| --- | --- | --- | ---: | --- | --- |
| **Naive Frontier VLM API (`GPT-4o` Batch)** | 100% API | Rate-limited | **$62,400** | Low (hallucinates occluded digits; `KIE-HVQA` 30.21) | Vulnerable (blind to stream-only injections if text passed; misses invisible stream attacks if image-only) |
| **Naive Open VLM Everywhere (`olmOCR 2`)** | 100% GPU (10M pgs @ 3.28 p/s) | ~35.3 GPU-days | **$1,800** | Medium (no native stream cross-check) | Misses PDF stream-layer prompt injections (never inspects stream) |
| **Naive Compact VLM Everywhere (`Granite V2 500M`)** | 100% GPU (10M pgs @ 18.5 p/s) | ~6.3 GPU-days | **~$650** | Medium (no native stream cross-check) | Misses PDF stream-layer prompt injections |
| **`nomad_science` 3-Tier Cascade (Recommended)** | **Tier 0:** 100% CPU (~2,500 p/s)<br/>**Tier 1:** 20% GPU/CPU (2M pgs @ 60 p/s)<br/>**Tier 2:** 3% H100 (300K pgs @ 12 p/s) | **Tier 0:** ~1.1 hrs<br/>**Tier 1:** ~9.3 hrs<br/>**Tier 2:** ~6.9 hrs<br/>*(pipelined: <12 hrs total!)* | **~$45–$140 total**<br/>($4.50–$14 / 1M pages) | **High** (lossless XML first + deterministic native stream + GriTS token-slot + dual-channel numeric arbitration) | **High** (Tier-0 graphics-state audit + Tier-1 `PhantomLint` OCR diff + anchor-free Tier-2 VLM) |

### 6.3 Incremental Detector Replay (Zero Re-Parsing)

Because `.nsdoc` slabs and Arrow/Parquet projection tables are immutable and keyed by content-addressed `doc_id: u128` + `(parser_schema_ver, parser_build_hash)`, deploying a new statistical, linguistic, or citation detector (e.g., a new GRIMMER variant or tortured-phrase dictionary) **never re-parses a single PDF**. The detector scans columnar `numeric_tokens.parquet` / `blocks.parquet` / `references.parquet` directly via DuckDB/Polars/Arrow at **50,000–500,000 documents/sec**, emitting new `Finding` rows anchored to exact `(doc_id, page_no, bbox, byte_range)`.

---

## 7. Direct Oracles & Verification Strategy (Blackbird Tiers 4–7)

Following `BLACKBIRD.md` Testing Doctrine (Tiers 4–7 direct oracles only; no "no-crash" demos; every test targets a real extraction fault class), Lane 5 recommends six concrete verification suites before Phase 5 production coding:

1. **Specification Oracle — Synthetic Adversarial PDF Fault Generator (Tier 7):** Programmatically compile minimal PDFs (via `ReportLab` / `LaTeX` / raw PDF content-stream assembler) with exact ground-truth IR and systematically inject:
   - Corrupted `ToUnicode` CMaps (`U+2212` mapped to `U+0002`, PUA `U+E001`, or dropped),
   - Geometric superscript footnotes attached to table means (`12.34^1`, `0.04*`),
   - All **9 `PhantomLint` hidden-text mechanisms** (white-on-white, `3 Tr`, `0.1pt` font, z-occluded rectangle, off-CropBox, `W n` zero-clip, `ca 0` alpha, malicious remapped font) including Collu et al.'s Cyrillic-homoglyph obfuscated prompts,
   - Single-page 70,000-character DoS bomb & truncated XRef table.
   - *Pass criterion:* 100% detection of injected hidden-text vectors and CMap errors; 0 silent sign flips or superscript-merged digits.
2. **Model Oracle — Paired JATS XML vs Compiled PDF Ground Truth (Tier 6):** Use open-access PubMed Central articles that publish *both* canonical JATS XML and publisher PDFs. Treat lossless JATS XML tables and statistical values as the ground-truth model oracle against the PDF ingestion pipeline, measuring **Numeric Exact-Match (NEM)**, **Sign-and-Decimal Exactness (SDPE)**, and **GriTS_Con / GriTS_Top** (`table-transformer/src/grits.py`).
3. **Metamorphic Oracles (Tier 4):**
   - *Page-rotation invariance:* Rotating a PDF page by 90°/180°/270° must yield identical `NumericTokenRec` values and `TableCellRec` grids (modulo coordinate transform).
   - *Font-subsetting & PDF-recompression invariance:* Re-writing a clean PDF with subsetted fonts or Flate/object-stream recompression must produce identical normalized `NumericTokenRec` and `Finding` sets.
   - *Idempotent crash-recovery invariance:* Killing a batch worker at arbitrary page boundaries and restarting from the SQLite WAL/LMDB catalog must emit bit-identical Parquet shards and zero duplicate `doc_id` rows.
4. **Property Oracles (Tier 5):**
   - *Provenance completeness:* For every emitted `NumericTokenRec`, `TableCellRec`, and `Finding`, `byte_start < byte_end <= len(buf)` and `bbox` lies within `[0, page_width] × [0, page_height]` (unless `FLAG_OFFPAGE_COORDS` is explicitly set).
   - *No-silent-VLM-overwrite invariant:* Whenever `FLAG_STREAM_OCR_NUM_CONFLICT` is set, automated downstream fraud severity MUST be capped at `NEEDS_ADJUDICATION` and both `raw_stream_buf` and `ocr_alt_buf` slices must remain intact.
5. **Degraded-OCR Hallucination Resistance Oracle (Tier 6):** Evaluate Tier-2 VLM candidates on degraded/occluded numeric table crops modeled after `KIE-HVQA` (`arXiv:2506.20168`) — verifying refusal/uncertainty tagging rather than confident digit fabrication.
6. **Negative Control Suite (False-Positive Bound):** Run the complete Tier-0 -> Tier-2 ingestion + hidden-text + numeric-integrity pipeline on a clean corpus of well-typeset open-access scholarly PDFs (standard arXiv / PMC articles with normal watermarks, running headers, vector plots, and multi-page tables) to enforce **<0.5% false-positive hidden-text rate** and **<0.1% extraction-induced false GRIM/`statcheck` rate**.
