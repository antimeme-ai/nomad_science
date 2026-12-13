# Quarantine Manifest Fragment — Lane 5 (`05_`)

Reference implementations cloned into gitignored `quarantine/` on `2026-12-13` for Lane 5 (High-Throughput Scientific Document Parsing, Structured Extraction & Cascaded Bulk-Triage Pipeline Architecture). All clones were fetched with `GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1 --single-branch`, stripped of all `.git` directories and `.DS_Store` files, and verified to contain zero nested `.git` artifacts.

## Deterministic Post-Strip Tree Hash Verification

Every `tree_sha256` digest below is computed over the post-strip directory tree via the following deterministic Python routine (sorted `os.walk`, POSIX relative paths, SHA-256 binary digest per file or symlink target):

```python
import hashlib, os, sys

dst = sys.argv[1]
h = hashlib.sha256()
for root, dirs, files in os.walk(dst):
    dirs.sort()
    files.sort()
    for d in dirs:
        dp = os.path.join(root, d)
        if os.path.islink(dp):
            rel = os.path.relpath(dp, dst).replace(os.sep, "/").encode("utf-8")
            h.update(rel + b"\0" + hashlib.sha256(b"symlink:" + os.readlink(dp).encode("utf-8")).digest())
    for f in files:
        fp = os.path.join(root, f)
        rel = os.path.relpath(fp, dst).replace(os.sep, "/").encode("utf-8")
        if os.path.islink(fp):
            h.update(rel + b"\0" + hashlib.sha256(b"symlink:" + os.readlink(fp).encode("utf-8")).digest())
        else:
            with open(fp, "rb") as fd:
                h.update(rel + b"\0" + hashlib.sha256(fd.read()).digest())
print(h.hexdigest())
```

---

## Summary Table

| Directory | Upstream Repo | Author / Org | Pinned Commit SHA | Commit Date | Acquired | License | Files (Symlinks) | Bytes | Post-Strip Tree SHA-256 |
| --- | --- | --- | --- | --- | --- | --- | ---: | ---: | --- |
| `quarantine/olmocr` | `https://github.com/allenai/olmocr` | Allen Institute for AI (Ai2) | `f7cfe4c22098b154c76b6ec950d1c0a464eecf8d` | 2026-03-25 | 2026-12-13 | Apache-2.0 | 429 (2) | 38,389,487 | `befca424e66e527300c9c3969db6fb893cf5db5f189d83124f8e3b0fa513d1ca` |
| `quarantine/docling` | `https://github.com/docling-project/docling` | IBM Research / LF AI & Data (Docling Contributors) | `8020a63ab69d73335a8f2d50ff5a58f24eca3fb4` | 2026-12-12 | 2026-12-13 | MIT | 2,103 (8) | 219,608,037 | `62b8903ff1a4bb23b616c5079d4b7a87c4b897682a34aaeb69c5cae7926e542b` |
| `quarantine/MinerU` | `https://github.com/opendatalab/MinerU` | OpenDataLab / Shanghai AI Laboratory | `68cc59a6202a8a925654cc3e1b58207bcff71206` | 2026-12-13 | 2026-12-13 | MinerU Open Source License (Apache-2.0 + commercial threshold >100M MAU or >$20M/mo revenue + online attribution) | 1,521 (0) | 40,422,813 | `61a4c0daa1a7c7ad753c0aa4adf307d616a5eb2cd0d04b9b5d409ff804ecc08a` |
| `quarantine/papermage` | `https://github.com/allenai/papermage` | Allen Institute for AI (Ai2) | `9cd4bb48cbedab45d0f7a455711438f1632abebe` | 2024-11-07 | 2026-12-13 | Apache-2.0 | 129 (0) | 56,252,036 | `6b12d0690f7db0a4374ac4bab98d7c9795f6a4817814b99f1c9943d50e9903f6` |
| `quarantine/marker` | `https://github.com/datalab-to/marker` | Vik Paruchuri / Datalab | `6df46d7a2a352d641f0c79d648ac72582e8fbc2b` | 2026-12-08 | 2026-12-13 | Apache-2.0 (code); Modified AI PUBS OpenRAIL-M (weights) | 281 (0) | 15,205,886 | `f8970f3d34b4aabb0aaaf6c8e250ef3ac1403f9e95d5cc4744a6d6ed39ba0749` |
| `quarantine/OmniDocBench` | `https://github.com/opendatalab/OmniDocBench` | OpenDataLab / Shanghai AI Laboratory | `ae0617a6d15daadc7f80ccb26dfee7f25503bca3` | 2026-12-07 | 2026-12-13 | Apache-2.0 | 183 (0) | 12,711,980 | `33dfe852951836f5ea21215eb99619577a3b9254521462228070cc07a38fefc5` |
| `quarantine/table-transformer` | `https://github.com/microsoft/table-transformer` | Microsoft Research | `16d124f616109746b7785f03085100f1f6247575` | 2023-09-06 | 2026-12-13 | MIT | 62 (0) | 737,394 | `360180a48f782d204222161682253ae1fd2111d6ca87e997526ada8822acf5b7` |

---

## Detailed Entries & Restore Commands

### 1. `olmocr` (`allenai/olmocr`)
- **Source URL:** `https://github.com/allenai/olmocr`
- **Author / Org:** Allen Institute for AI (Jake Poznanski, Luca Soldaini, Kyle Lo, et al.)
- **Pinned Commit:** `f7cfe4c22098b154c76b6ec950d1c0a464eecf8d` (`main`, 2026-03-25)
- **Acquisition Date:** `2026-12-13`
- **License:** Apache-2.0 (`LICENSE`)
- **Post-Strip Metrics:** 429 entries (2 symlinks), 38,389,487 bytes, `tree_sha256 = befca424e66e527300c9c3969db6fb893cf5db5f189d83124f8e3b0fa513d1ca`
- **Role in `nomad_science`:** Reference implementation for Tier-2 VLM batch orchestration (`pipeline.py`, `work_queue.py`), VLM repetition-loop detection (`repeatdetect.py`), regex-constrained guided decoding, adaptive retry/fallback state machines, and unit-test-based OCR conformance testing (`olmocr/bench/tests.py`, `table_parsing.py`).
- **Key Architecture & IR Findings:**
  - `olmocr/pipeline.py` dropped PDF anchor-text prompt injection in `v0.4.0` (`build_no_anchoring_v4_yaml_prompt`), insulating VLM decoding from corrupted `ToUnicode` streams and hidden text-layer prompt injections; uses `TEMPERATURE_BY_ATTEMPT = [0.1, 0.1, 0.2, 0.3, 0.5, 0.8, 0.9, 1.0]`, opportunistic parallel retries when `vllm_queued_requests == 0`, and explicit `is_fallback=True` tagging on `pdftotext` fallback.
  - `olmocr/work_queue.py` provides crash-recoverable multi-worker batching using lock files with 1,800s staleness timeouts and atomic `done_flags` (uses SHA-1 string path hashing and zstd CSV indexes, which `nomad_science` replaces with `u128` content-addressed IDs and SQLite WAL/LMDB).
  - `olmocr/repeatdetect.py` implements tail n-gram repetition counting across sizes `1..max_ngram_size` to catch degenerate VLM loops.
  - `olmocr/bench/tests.py` normalizes five Unicode dash/minus variants (`–`, `—`, `‑`, `‒`, `−`) to `-` and `U+00B5` to `U+03BC`, and runs binary unit tests (`PRESENT`, `ABSENT`, `ORDER`, `TABLE`, `MATH`, `BASELINE`) — instructive for oracle design, though `fuzz.partial_ratio` with `max_diffs > 0` is unsafe for forensic digits.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --no-checkout https://github.com/allenai/olmocr.git quarantine/olmocr \
  && git -C quarantine/olmocr fetch --depth 1 origin f7cfe4c22098b154c76b6ec950d1c0a464eecf8d \
  && git -C quarantine/olmocr checkout f7cfe4c22098b154c76b6ec950d1c0a464eecf8d \
  && find quarantine/olmocr -name ".git" -exec rm -rf {} + -o -name ".DS_Store" -delete
```

### 2. `docling` (`docling-project/docling`)
- **Source URL:** `https://github.com/docling-project/docling`
- **Author / Org:** IBM Research / LF AI & Data (Christoph Auer, Nikolaos Livathinos, Ahmed Nassar, Maksym Lysak, Michele Dolfi, Peter Staar, et al.)
- **Pinned Commit:** `8020a63ab69d73335a8f2d50ff5a58f24eca3fb4` (`main`, 2026-12-12)
- **Acquisition Date:** `2026-12-13`
- **License:** MIT (`LICENSE`)
- **Post-Strip Metrics:** 2,103 entries (8 symlinks), 219,608,037 bytes, `tree_sha256 = 62b8903ff1a4bb23b616c5079d4b7a87c4b897682a34aaeb69c5cae7926e542b`
- **Role in `nomad_science`:** Reference implementation for multi-format lossless ingestion (`xml/jats_backend.py`, `latex_backend.py`), deterministic multi-stage threaded pipeline back-pressure (`pipeline/standard_pdf_pipeline.py`), PDFium/docling-parse native lifecycle management (`managed_pdfium_backend.py`), TableFormer table structure recognition, and Granite-Docling VLM integration (`vlm_pipeline.py`).
- **Key Architecture & IR Findings:**
  - `docling/backend/xml/jats_backend.py` parses JATS 1.3 XML (PMC, bioRxiv, medRxiv) with XXE-hardened `lxml.etree.XMLParser` (`resolve_entities=False, no_network=True, dtd_validation=False, load_dtd=False`), isolating `<sub-article>`/`<response>` nodes and preserving `<sub>`/`<sup>`, `<inline-formula>`, and structured `TableData`/`TableCell` spans losslessly.
  - `docling/pipeline/standard_pdf_pipeline.py` implements per-run isolated bounded `ThreadedQueue` back-pressure across `ocr -> layout -> layout_postprocess -> table -> assemble` with monotonic `run_id` tracking and per-page `ErrorItem` / `FailureCategory` isolation so single-page faults emit `is_partial_success` rather than aborting documents.
  - Targets `DoclingDocument` IR (`docling-core`) with bounding-box provenance items (`ProvenanceItem`), though its runtime representation uses Python/Pydantic object graphs and JSON export rather than columnar binary slabs.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --no-checkout https://github.com/docling-project/docling.git quarantine/docling \
  && git -C quarantine/docling fetch --depth 1 origin 8020a63ab69d73335a8f2d50ff5a58f24eca3fb4 \
  && git -C quarantine/docling checkout 8020a63ab69d73335a8f2d50ff5a58f24eca3fb4 \
  && find quarantine/docling -name ".git" -exec rm -rf {} + -o -name ".DS_Store" -delete
```

### 3. `MinerU` (`opendatalab/MinerU`)
- **Source URL:** `https://github.com/opendatalab/MinerU`
- **Author / Org:** OpenDataLab / Shanghai AI Laboratory (Bin Wang, Conghui He, et al.)
- **Pinned Commit:** `68cc59a6202a8a925654cc3e1b58207bcff71206` (`master`, 2026-12-13)
- **Acquisition Date:** `2026-12-13`
- **License:** MinerU Open Source License — Apache-2.0 with commercial threshold (>100M MAU or >USD $20M monthly revenue requires commercial license) and online-service attribution requirement (`LICENSE.md`).
- **Post-Strip Metrics:** 1,521 entries (0 symlinks), 40,422,813 bytes, `tree_sha256 = 61a4c0daa1a7c7ad753c0aa4adf307d616a5eb2cd0d04b9b5d409ff804ecc08a`
- **Role in `nomad_science`:** Reference implementation for hybrid PDFium-native + selective lazy OCR repair (`flash_unicode_repair.py`, `text/native.py`), Private-Use-Area / `ToUnicode` CMap fault heuristics, geometric sub/superscript recovery, tiered parsing quality routing (`flash`/`basic`/`standard`/`advanced`), and decoupled coarse-to-fine VLM layout-then-content recognition (MinerU 2.5 / 2.5-Pro).
- **Key Architecture & IR Findings:**
  - `mineru/backend/analysis/pdf/text/native.py` detects broken `ToUnicode` CMaps via PUA thresholds (`count >= 2`, `ratio >= 0.05`, `run >= 2`), repairs `U+0002 -> "-"`, expands 7 Latin ligatures, enforces a `65,535` char/page DoS fallback cap, and reconstructs geometric sub/superscript roles (`classify_char_script_roles`).
  - `mineru/backend/analysis/pdf/flash_unicode_repair.py` implements `FlashUnicodeLineRepairer`: clean pages incur zero OCR/rasterization cost; broken native lines are cropped with `0.15h` x / `0.12h` y padding, rotated upright, contrast-checked (`< 0.17` skipped — note: forensic audit must *flag* low-contrast text-stream lines rather than silently skipping them!), and repaired via batch line OCR.
  - `mineru/types.py` defines four explicit execution tiers (`flash`, `basic`, `standard`, `advanced`) over `docvortex.schema` typed blocks (`MiddleJson`), directly informing `nomad_science`'s tiered cascade while avoiding JSON serialization internally.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --no-checkout https://github.com/opendatalab/MinerU.git quarantine/MinerU \
  && git -C quarantine/MinerU fetch --depth 1 origin 68cc59a6202a8a925654cc3e1b58207bcff71206 \
  && git -C quarantine/MinerU checkout 68cc59a6202a8a925654cc3e1b58207bcff71206 \
  && find quarantine/MinerU -name ".git" -exec rm -rf {} + -o -name ".DS_Store" -delete
```

### 4. `papermage` (`allenai/papermage`)
- **Source URL:** `https://github.com/allenai/papermage`
- **Author / Org:** Allen Institute for AI (Kyle Lo, Zejiang Shen, Benjamin Newman, et al.)
- **Pinned Commit:** `9cd4bb48cbedab45d0f7a455711438f1632abebe` (`main`, 2024-11-07)
- **Acquisition Date:** `2026-12-13`
- **License:** Apache-2.0 (`LICENSE`)
- **Post-Strip Metrics:** 129 entries (0 symlinks), 56,252,036 bytes, `tree_sha256 = 6b12d0690f7db0a4374ac4bab98d7c9795f6a4817814b99f1c9943d50e9903f6`
- **Role in `nomad_science`:** Canonical conceptual reference for dual 1D character-offset (`Span`) + 2D visual bounding-box (`Box`) entity grounding over a single canonical symbol stream (`Document`, `Layer`, `EntitySpanIndexer`, `EntityBoxIndexer`).
- **Key Architecture & IR Findings:**
  - `papermage/magelib/document.py` + `indexer.py` separate immutable `symbols` text from layered `Entity` overlays indexed via a Cython Nested Containment List (`NCLS` on `int32` arrays, enforcing disjointness) for 1D spans and vectorized NumPy arrays `(x1, y1, x2, y2, page)` for 2D box intersections.
  - Exposes key scalability anti-patterns to fix in `nomad_science`: `Document.to_json()` persists entire documents as nested JSON dicts with string layer keys and base64 page rasters; `EntityBoxIndexer._find_overlap_boxes` linearly scans every box across all pages without per-page spatial partitioning; Python `Entity` objects incur severe per-token heap overhead.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --no-checkout https://github.com/allenai/papermage.git quarantine/papermage \
  && git -C quarantine/papermage fetch --depth 1 origin 9cd4bb48cbedab45d0f7a455711438f1632abebe \
  && git -C quarantine/papermage checkout 9cd4bb48cbedab45d0f7a455711438f1632abebe \
  && find quarantine/papermage -name ".git" -exec rm -rf {} + -o -name ".DS_Store" -delete
```

### 5. `marker` (`datalab-to/marker`)
- **Source URL:** `https://github.com/datalab-to/marker`
- **Author / Org:** Vik Paruchuri / Datalab
- **Pinned Commit:** `6df46d7a2a352d641f0c79d648ac72582e8fbc2b` (`master`, 2026-12-08)
- **Acquisition Date:** `2026-12-13`
- **License:** Apache-2.0 (`LICENSE` for code); Modified AI PUBS OpenRAIL-M (`MODEL_LICENSE` for model weights).
- **Post-Strip Metrics:** 281 entries (0 symlinks), 15,205,886 bytes, `tree_sha256 = f8970f3d34b4aabb0aaaf6c8e250ef3ac1403f9e95d5cc4744a6d6ed39ba0749`
- **Role in `nomad_science`:** Reference implementation for hierarchical polygon block trees (`Document -> PageGroup -> Block -> Line -> Span -> Char`), extraction-origin provenance (`text_extraction_method`), LLM pre-edit audit fields (`BlockMetadata.previous_text`), and fast hybrid `pdftext` + Surya layout/table conversion.
- **Key Architecture & IR Findings:**
  - `marker/schema/blocks/base.py` introduces structured numeric-tuple `BlockId(page_id, block_id, block_type)` (though stringified to `/page/...` paths at boundaries), per-block `text_extraction_method: Literal["pdftext", "surya", "gemini"]`, `BlockMetadata.previous_text` to preserve pre-LLM text, and an O(1) self-healing `_structure_index` cache.
  - `marker/schema/text/span.py` carries font name, weight, size, `minimum_position`/`maximum_position`, and `has_superscript`/`has_subscript` flags.
  - Anti-pattern for `nomad_science`: instantiating Pydantic `BaseModel` objects per `Char`/`Span`/`Block` holding HTML strings and `PIL.Image` references creates heavy GC pressure; LLM rewrite processors (`processors/llm/llm_table.py`, `llm_page_correction.py`) mutate block HTML directly rather than emitting immutable multi-channel discrepancy records.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --no-checkout https://github.com/datalab-to/marker.git quarantine/marker \
  && git -C quarantine/marker fetch --depth 1 origin 6df46d7a2a352d641f0c79d648ac72582e8fbc2b \
  && git -C quarantine/marker checkout 6df46d7a2a352d641f0c79d648ac72582e8fbc2b \
  && find quarantine/marker -name ".git" -exec rm -rf {} + -o -name ".DS_Store" -delete
```

### 6. `OmniDocBench` (`opendatalab/OmniDocBench`)
- **Source URL:** `https://github.com/opendatalab/OmniDocBench`
- **Author / Org:** OpenDataLab / Shanghai AI Laboratory (Linke Ouyang, Bin Wang, Conghui He, et al.)
- **Pinned Commit:** `ae0617a6d15daadc7f80ccb26dfee7f25503bca3` (`main`, 2026-12-07)
- **Acquisition Date:** `2026-12-13`
- **License:** Apache-2.0 (`LICENSE`)
- **Post-Strip Metrics:** 183 entries (0 symlinks), 12,711,980 bytes, `tree_sha256 = 33dfe852951836f5ea21215eb99619577a3b9254521462228070cc07a38fefc5`
- **Role in `nomad_science`:** Reference implementation for end-to-end document parsing evaluation harnesses — Multi-Granularity Adaptive Matching (`MGAM`), Tree Edit Distance Similarity (`TEDS` via `APTED`), Character Detection Matching (`CDM` for visual LaTeX formula equivalence), and 28-block / 4-span / 14-attribute document taxonomy.
- **Key Architecture & IR Findings:**
  - `src/metrics/table_metric.py` shows exact TEDS computation (`1 - APTED / max_nodes` with per-`<td>` normalized Levenshtein cost) — proving mathematically why a single wrong p-value digit (`0.049` -> `0.099`) barely perturbs TEDS (`~0.998`), motivating `nomad_science`'s strict Numeric Exact-Match / Sign-Exponent oracle.
  - `src/metrics/cdm/` implements visual rendered-symbol matching via `pylatexenc` + RANSAC alignment (rewritten from Node.js/KaTeX to Python in v1.6 for ~3× speedup), critical for verifying whether parsed formulas match rendered glyphs independent of LaTeX macro syntax.
  - `README.md` provides the canonical Dec 2026 OmniDocBench v1.6_full leaderboard across 40+ specialized VLMs, frontier general VLMs, and modular pipelines.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --no-checkout https://github.com/opendatalab/OmniDocBench.git quarantine/OmniDocBench \
  && git -C quarantine/OmniDocBench fetch --depth 1 origin ae0617a6d15daadc7f80ccb26dfee7f25503bca3 \
  && git -C quarantine/OmniDocBench checkout ae0617a6d15daadc7f80ccb26dfee7f25503bca3 \
  && find quarantine/OmniDocBench -name ".git" -exec rm -rf {} + -o -name ".DS_Store" -delete
```

### 7. `table-transformer` (`microsoft/table-transformer`)
- **Source URL:** `https://github.com/microsoft/table-transformer`
- **Author / Org:** Microsoft Research (Brandon Smock, Rohith Pesala, Robin Abraham)
- **Pinned Commit:** `16d124f616109746b7785f03085100f1f6247575` (`main`, 2023-09-06)
- **Acquisition Date:** `2026-12-13`
- **License:** MIT (`LICENSE`)
- **Post-Strip Metrics:** 62 entries (0 symlinks), 737,394 bytes, `tree_sha256 = 360180a48f782d204222161682253ae1fd2111d6ca87e997526ada8822acf5b7`
- **Role in `nomad_science`:** Reference implementation for canonical table structure post-processing (`src/postprocess.py`: row/column/header/projected-row-header/spanning-cell alignment + deterministic token-slotting confidence) and Grid Table Similarity (`src/grits.py`: factored 2D Most-Similar Substructures oracle for topology, content, and location).
- **Key Architecture & IR Findings:**
  - `src/postprocess.py` (`objects_to_cells`, `objects_to_table_structures`) aligns detected DETR row/column boxes against native PDF word bounding boxes and emits a deterministic `confidence_score` measuring how uniquely tokens slot into cells — directly usable as a Tier-1 -> Tier-2 escalation trigger for ambiguous scientific tables.
  - `src/grits.py` (`factored_2dmss`, `align_2d_outer`, `align_1d`) evaluates table extraction directly in 2D grid coordinates (`GriTS_Top`, `GriTS_Con`, `GriTS_Loc`), avoiding HTML serialization ambiguity and penalizing column/row shifts cleanly.
- **Restore Command:**
```bash
GIT_LFS_SKIP_SMUDGE=1 git clone --no-checkout https://github.com/microsoft/table-transformer.git quarantine/table-transformer \
  && git -C quarantine/table-transformer fetch --depth 1 origin 16d124f616109746b7785f03085100f1f6247575 \
  && git -C quarantine/table-transformer checkout 16d124f616109746b7785f03085100f1f6247575 \
  && find quarantine/table-transformer -name ".git" -exec rm -rf {} + -o -name ".DS_Store" -delete
```
