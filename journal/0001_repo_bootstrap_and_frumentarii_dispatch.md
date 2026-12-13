# Journal 0001 — Repo Bootstrap & Frumentarii Dispatch

- **Date:** 2026-12-13
- **Actor:** Coordinator (Neon)
- **Trigger:** Operator request to initialize `antimeme-ai/nomad_science` as a public tools-only repository under Blackbird doctrine and dispatch Frumentarii to survey current (through late 2026) efforts targeting false papers, fabricated data, non-sequitur results, and academic slop ("humeslop").

## Concrete Actions

1. Initialized git repository in `/home/patrick/projects/nomad_science` and symlinked `BLACKBIRD.md -> ../BLACKBIRD.md`.
2. Created repository skeleton: `papers/pdfs/`, `papers/frumentarii/`, `quarantine/`, `context/`, `docs/`, `journal/`, `scripts/`.
3. Authored `.gitignore`, `LICENSE` (MIT, Antimeme AI LLC), `README.md`, `AGENTS.md`, `papers/README.md`, and placeholder `QUARANTINE.md` and `SHOPPING_LIST.md`.
4. Encoded strict public-repo boundary in `AGENTS.md` and `README.md`: forensic tools, schemas, tests, and public methodology research only; zero references to private/local target corpora.
5. Created public GitHub repository `antimeme-ai/nomad_science` and wired `origin` remote.
6. Dispatched 5 orthogonal Frumentarii lanes to gather up-to-date (2024–2026) initiatives, methodology PDFs (`papers/pdfs/`, gitignored), open-source reference implementations (`quarantine/`, `.git` stripped), per-lane quarantine/shopping fragments, and intermediate reports (`papers/frumentarii/`):
   - **Lane 1 (`01_`):** Statistical forensics & numerical integrity (GRIM, GRIMMER, SPRITE, DEBIT, statcheck, Carlisle/Bolland baseline table tests, raw-data/distribution/digit forensics, recent automated numeric auditors).
   - **Lane 2 (`02_`):** Paper mills, tortured phrases, LLM-slop ("humeslop"), sneaked references, citation cartels, hijacked journals, and metadata/retraction graph integrity (PPS, STM Integrity Hub, Clear Skies, Argos, Crossref/Retraction Watch, Kobak/Liang/Northwestern/United2Act).
   - **Lane 3 (`03_`):** Visual, image, plot, gel/blot, spectra & domain-specific reagent/sequence/cell-line/structure forensics (copy-move/splicing detectors, BioFors/RSI-FD, chart-to-data extraction, XRD/FTIR/NMR clone checks, Seek & Blastn, ICLAC, RRID/SciScore, checkCIF).
   - **Lane 4 (`04_`):** Semantic, logical & non-sequitur auditing — emerging 2024–2026 AI scientific error-hunting efforts (Black Spatula, YesNoError, ERROR, FutureHouse/PaperQA2, Refine/Qwen/Stanford agentic audit efforts), claim-evidence alignment, spin, outcome switching, ML leakage (REFORMS), and code/proof verification.
   - **Lane 5 (`05_`):** High-throughput scientific document parsing, table/equation/sub-figure extraction & cascaded bulk-triage pipeline architecture (GROBID, olmOCR, Docling, MinerU, Marker, Nougat, VLM OCR, PDFFigures2/DocLayout-YOLO, TATR/PubTables-1M, binary/columnar storage & cascade triage).

## Next

Wait for all 5 Frumentarii lanes to complete, assemble unified `QUARANTINE.md`, `scripts/restore_quarantine.sh`, `SHOPPING_LIST.md`, and `papers/00_frumentarii_synthesis.md`, audit the repo to verify zero corpus leaks or stray `.git`/PDF files, commit, and push to `origin`.
