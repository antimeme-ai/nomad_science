# Journal 0002 — Frumentarii Pass Complete (6 Lanes) & Master Synthesis

- **Date:** 2026-12-13
- **Actor:** Coordinator (Neon) + 6 parallel Frumentarii subagents
- **Trigger:** Operator follow-up adding visualization/plotting library defaults and PRNG/`rand()` forensics (dispatched as Lane 6) and completion of all six Phase 1 reconnaissance lanes under `BLACKBIRD.md`.

## Concrete Artifacts Emitted

1. **Methodology PDF Corpus (`papers/pdfs/`, gitignored):** Acquired and `%PDF-`-verified **107 files (102 unique papers)**, `0` corrupt or HTML-error files (`01_`: 18, `02_`: 18, `03_`: 19, `04_`: 19, `05_`: 21, `06_`: 12; 5 cross-lane overlaps on `Skepthical`, `FLAWS`, `Sneaked References`, `Phantom References`, and `PlotPick`).
2. **Quarantined Reference Implementations (`quarantine/`, gitignored):** Cloned, code-audited, stripped of all `.git` and `.DS_Store` files (`0` remaining), and bit-exact verified under one uniform canonical tree SHA-256 algorithm across **39 repositories**:
   - Lane 1 (7): `scrutiny`, `unsum`, `statcheck`, `JATSdecoder`, `rsprite2`, `reappraised`, `strait`
   - Lane 2 (7): `torturedcheck`, `systematic_fraud`, `llm-excess-vocab`, `refchecker`, `journal-citation-cartels`, `retractobot`, `peer-review-collusion-detection`
   - Lane 3 (7): `rsiil`, `sherloq`, `trufor`, `ai-wblots-detector`, `figex2`, `exsclaim`, `vlm-ensemble-chart`
   - Lane 4 (7): `skepthical-benchmark`, `RegCheck`, `paper-qa`, `CiteGuard`, `multivers`, `black-spatula-project`, `PaperCorrectnessCheck`
   - Lane 5 (7): `olmocr`, `docling`, `MinerU`, `papermage`, `marker`, `OmniDocBench`, `table-transformer`
   - Lane 6 (4): `figverify`, `pdf2plot`, `untwister`, `Python-random-module-cracker`
3. **Intermediate Lane Reports (`papers/frumentarii/`, tracked, ~372 KB total):**
   - `01_statistical_forensics.md` (55 KB)
   - `02_papermills_slop_and_citation_graphs.md` (62 KB)
   - `03_visual_image_plot_and_domain_forensics.md` (58 KB)
   - `04_semantic_nonsequitur_and_ai_auditing.md` (66 KB)
   - `05_bulk_parsing_extraction_and_triage_pipelines.md` (64 KB)
   - `06_viz_prng_and_software_defaults_catalog.md` (67 KB)
   - Plus 6 quarantine fragments (`01_`–`06_`) and 6 shopping fragments (`01_`–`06_`).
4. **Unified Tracked Manifests, Verification Script & Synthesis:**
   - `QUARANTINE.md` — all 39 repositories with pinned commits, licenses (with explicit copyleft / non-commercial / unlicensed guardrails), canonical tree SHA-256 digests, and engineering notes.
   - `scripts/restore_quarantine.sh` — automated host restoration and `--verify` checker (executed live: all 39 trees verified clean and bit-exact).
   - `SHOPPING_LIST.md` — deduplicated operator acquisition queue (removed `Nuijten 2016` and `markrussinovich/refchecker` cross-lane duplicates already acquired; consolidated `Brown & Heathers 2017`, `Carlisle 2017`, and Retraction Watch feeds).
   - `papers/00_frumentarii_synthesis.md` — master cross-lane synthesis establishing the 7-level `EpistemicClass` taxonomy, 5 empirical failure modes to avoid, zero-string-PK / zero-JSON binary `.nsdoc` Document IR, 4-tier cascaded triage economics (`~$45–$140` per 10M pages base screening), direct-oracle verification matrix, and Phase 2 design boundaries.
   - Updated `README.md` and `papers/README.md`.

## Next

Proceed to `BLACKBIRD.md` Step 2: author `docs/DESIGN_SPEC.md` grounded in `papers/00_frumentarii_synthesis.md` and operator priorities, then convene an Adversarial Tribunal (Step 3) before producing the implementation plan (Step 4) and writing code (Step 5, JSMNTL).
