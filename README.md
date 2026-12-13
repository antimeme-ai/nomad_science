# nomad_science

An open-source forensic toolkit for auditing scientific literature at scale.

`nomad_science` ingests user-supplied scholarly documents (PDFs, JATS/TEI XML, LaTeX, tables, figures, supplementary spreadsheets, and bibliographic metadata) and runs tiered detectors to surface fabricated or impossible data, statistical inconsistencies, manipulated images and spectra, paper-mill and LLM-slop artifacts, visualization/PRNG anomalies, non-sequitur claims, and methodological failure modes.

> **Published audits & showcase:** **[bonfireofthevanities.org](https://bonfireofthevanities.org)** *(coming soon)*  
> **Status:** Phase 4 complete — hardened [`docs/DESIGN_SPEC.md`](docs/DESIGN_SPEC.md) (`v1.0`) and [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md) (`v1.0`, signal-first DAG hitting live `Gate 0-Alpha` in Wave 3) cleared Adversarial Tribunal & Plan Review (87 total findings resolved). Ready for Phase 5 JSMNTL implementation starting with the Pre-M0 `hayro` PDF spike and `M0` (`ns-core`).

## Scope & Repository Boundary

This repository contains **tools, detectors, schemas, tests, and public methodology research only**.

- No target literature corpora, bulk document datasets, or private corpus inventories belong in this repository.
- Public demonstration fixtures and worked examples will be added explicitly once core detection stages land.

## Research Foundation (Phase 1)

Start with the cross-lane synthesis: **[`papers/00_frumentarii_synthesis.md`](papers/00_frumentarii_synthesis.md)**.

| Lane | Topic | Intermediate Report |
| :--- | :--- | :--- |
| **01** | Statistical Forensics & Numerical Integrity (`GRIM`/`GRIMMER`/`DEBIT`/`BRIMMEST`/`CLOSURE`, NHST, INSPECT-SR/Carlisle) | [`papers/frumentarii/01_statistical_forensics.md`](papers/frumentarii/01_statistical_forensics.md) |
| **02** | Paper Mills, Tortured Phrases, AI-Slop ("Humeslop"), Citation Cartels & Retraction Graphs | [`papers/frumentarii/02_papermills_slop_and_citation_graphs.md`](papers/frumentarii/02_papermills_slop_and_citation_graphs.md) |
| **03** | Visual, Image, Plot, Spectra & Domain-Artifact Forensics (blots, sub-panels, scale bars, 1D spectra, Seek & Blastn, ICLAC, RRID, checkCIF) | [`papers/frumentarii/03_visual_image_plot_and_domain_forensics.md`](papers/frumentarii/03_visual_image_plot_and_domain_forensics.md) |
| **04** | Semantic, Logical & Non-Sequitur Auditing (2024–2026 AI audit initiatives, neuro-symbolic math/citation checks, RegCheck, spin, REFORMS) | [`papers/frumentarii/04_semantic_nonsequitur_and_ai_auditing.md`](papers/frumentarii/04_semantic_nonsequitur_and_ai_auditing.md) |
| **05** | High-Throughput Document Parsing, Extraction & Cascaded Bulk-Triage Pipelines (JATS, PDFium, PhantomLint, TableFormer, compact VLMs, binary IR) | [`papers/frumentarii/05_bulk_parsing_extraction_and_triage_pipelines.md`](papers/frumentarii/05_bulk_parsing_extraction_and_triage_pipelines.md) |
| **06** | Visualization Library Defaults, PRNG/`rand()` Forensics & Statistical Software Signatures (`B_extract`, palettes, default seeds, `ddof`/rounding/quantiles) | [`papers/frumentarii/06_viz_prng_and_software_defaults_catalog.md`](papers/frumentarii/06_viz_prng_and_software_defaults_catalog.md) |

## Repository Layout

| Path | Contents |
| --- | --- |
| [`BLACKBIRD.md`](BLACKBIRD.md) | Symlink to `../BLACKBIRD.md`, the shared workspace working doctrine (outside this repo on standalone checkouts). |
| [`AGENTS.md`](AGENTS.md) | Repository-specific operating rules, boundaries, and conventions for contributors and coding agents. |
| [`papers/`](papers/) | Master synthesis ([`00_frumentarii_synthesis.md`](papers/00_frumentarii_synthesis.md)), Frumentarii lane reports (`papers/frumentarii/`), and gitignored methodology PDFs (`papers/pdfs/`). |
| [`QUARANTINE.md`](QUARANTINE.md) | Manifest of 39 open-source forensic reference implementations stored in gitignored `quarantine/` with pinned commits, licenses, canonical SHA-256 tree hashes, and restore commands. |
| [`scripts/restore_quarantine.sh`](scripts/restore_quarantine.sh) | Automated host reconstruction and `--verify` tree-hash checker for all 39 quarantined repositories. |
| [`SHOPPING_LIST.md`](SHOPPING_LIST.md) | Deduplicated paywalled papers, offline domain registries, gated benchmark datasets, and proprietary-software golden specimens for operator acquisition. |
| [`docs/`](docs/) | Hardened Design Spec ([`DESIGN_SPEC.md`](docs/DESIGN_SPEC.md)), Tribunal Review ([`TRIBUNAL_REVIEW.md`](docs/TRIBUNAL_REVIEW.md)), Implementation Plan ([`IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md)), and Plan Review ([`PLAN_REVIEW.md`](docs/PLAN_REVIEW.md)). |
| [`journal/`](journal/) | Chronological action and decision log. |

Empty ignored directories and quarantined reference repositories can be recreated on a fresh clone with:

```sh
mkdir -p papers/pdfs quarantine context
bash scripts/restore_quarantine.sh
bash scripts/restore_quarantine.sh --verify
```

## License

Released under the [MIT License](LICENSE). Copyright © 2026 Antimeme AI LLC.
