# nomad_science

An open-source forensic toolkit for auditing scientific literature at scale.

`nomad_science` ingests user-supplied scholarly documents (PDFs, JATS/TEI XML, LaTeX, tables, figures, and bibliographic metadata) and runs tiered detectors to surface fabricated or impossible data, statistical inconsistencies, manipulated images and spectra, paper-mill and LLM-slop artifacts, non-sequitur claims, and methodological failure modes.

> **Status:** Phase 1 (Research & Tool Acquisition). We are surveying active 2024–2026 forensic metascience efforts, acquiring methodology papers and open-source reference implementations, and assembling the cross-lane synthesis before writing the design specification and code.

## Scope & Repository Boundary

This repository contains **tools, detectors, schemas, tests, and public methodology research only**.

- No target literature corpora, bulk document datasets, or private corpus inventories belong in this repository.
- Public demonstration fixtures and worked examples will be added explicitly once core detection stages land.

## Planned Detection Surface

1. **Statistical & Numerical Integrity:** Automated extraction and verification of reported test statistics, sample sizes, means/SDs, binary counts, baseline randomization tables, digit/distribution anomalies, and impossible summary values (GRIM, GRIMMER, SPRITE, DEBIT, statcheck, Carlisle/Bolland baseline checks, and successors).
2. **Paper-Mill, Citation & Text-Integrity Signals:** Tortured phrases, synthetic/LLM-slop markers, sneaked/hallucinated references, retracted-citation propagation, citation cartels, and hijacked-journal/metadata anomalies.
3. **Visual, Plot & Domain-Artifact Forensics:** Intra- and inter-document image duplication/splicing (gels, blots, microscopy, flow cytometry, spectra), automated plot-to-data cross-checks, and reagent/sequence/cell-line/structure validation.
4. **Claim-Evidence & Non-Sequitur Auditing:** Checking whether conclusions follow from reported tables, effect sizes, intervals, and methods; detecting spin, abstract-body contradictions, outcome switching, ML data leakage, and citation misattribution.
5. **High-Throughput Document Triage Pipeline:** Cascaded deterministic-to-heavyweight extraction (PDF/XML/table/equation/sub-figure segmentation) engineered to filter large document collections with low false-positive rates before invoking expensive models.

## Repository Layout

| Path | Contents |
| --- | --- |
| [`BLACKBIRD.md`](BLACKBIRD.md) | Symlink to `../BLACKBIRD.md`, the shared workspace working doctrine (outside this repo on standalone checkouts). |
| [`AGENTS.md`](AGENTS.md) | Repository-specific operating rules, boundaries, and conventions for contributors and coding agents. |
| [`papers/`](papers/) | Methodology literature syntheses, Frumentarii lane reports (`papers/frumentarii/`), and gitignored reference PDFs (`papers/pdfs/`). |
| [`QUARANTINE.md`](QUARANTINE.md) | Manifest of open-source forensic reference implementations stored in gitignored `quarantine/` with pinned commits, hashes, and restore commands. |
| [`SHOPPING_LIST.md`](SHOPPING_LIST.md) | Methodology papers, specs, or resources that could not be fetched automatically. |
| [`docs/`](docs/) | Architecture specs, fault taxonomies, and design reviews (Phase 2+). |
| [`journal/`](journal/) | Chronological action and decision log. |
| [`scripts/`](scripts/) | Utility scripts, including quarantine restoration. |

Empty ignored directories can be recreated on a fresh clone with:

```sh
mkdir -p papers/pdfs quarantine context
```

## License

Released under the [MIT License](LICENSE). Copyright © 2026 Antimeme AI LLC.
