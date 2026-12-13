# Frumentarius Lane 2 — Shopping List Fragment

> **Lane:** `02_` — Paper Mills, Tortured Phrases, AI-Slop / "Humeslop", Citation Cartels & Metadata/Retraction Graphs  
> **Date:** `2026-12-13`  
> **Scope:** Methodology papers, supplementary appendices, and live external data feeds that could not be fetched automatically due to WAF/JS anti-bot gates, paywalls, or bulk-runtime scale. Never bypassed CAPTCHAs or paywalls.

---

## 1. Blocked / Paywalled Methodology Papers

1. **Richardson, R. A. K., Hong, S. S., Byrne, J. A., Stoeger, T., & Amaral, L. A. N. (Aug 2025).** *"The entities enabling scientific fraud at scale are large, resilient, and growing rapidly."* *PNAS*, 122(32), e2420092122.
   - **Identifiers:** DOI `10.1073/pnas.2420092122` · PMCID `PMC12358853` · PMID `40758886`
   - **Why blocked:** Open-access on PNAS and PMC, but EuropePMC returned HTTP `403` and `pmc.ncbi.nlm.nih.gov` served an HTML AWS WAF/JS verification challenge.
   - **Suggested target filename:** `papers/pdfs/02_richardson2025_systematic_fraud_pnas.pdf` (+ SI Appendix PDF if needed).
   - **Note:** Companion analysis codebase (`amarallab/systematic_fraud`) is already acquired in `quarantine/systematic_fraud/`.

2. **Scancar, B., et al. (May 2026).** *"Suspected distortion of citations in high-impact cancer journals."* *bioRxiv*.
   - **Identifiers:** DOI `10.64898/2026.05.25.727627` · Code: `https://github.com/BaptScc/mills-distort-citation-metrics` · Datasets: Zenodo `19450963`, `19467343`
   - **Why blocked:** `biorxiv.org` PDF endpoint is Cloudflare/browser-gated.
   - **Suggested target filename:** `papers/pdfs/02_scancar2026_mills_distort_citations.pdf`.

3. **Besançon, L., Cabanac, G., Labbé, C., & Magazinov, A. (2024).** *"Sneaked references: Fabricated reference metadata distort citation counts."* *Journal of the Association for Information Science and Technology (JASIST)* (original 2023/2024 study preceding our acquired `02_besancon2025_sneaked_references.pdf`).
   - **Identifiers:** Companion code/data archive DOI `10.5281/zenodo.8388930`
   - **Why needed:** Publisher version is paywalled on Wiley/JASIST; Zenodo archive `8388930` holds the original HTML-vs-Crossref reference-length extraction scripts for cross-checking against the 2025 follow-up.

4. **Haider, J., Söderström, K. R., Ekström, B., & Rödl, M. (2024).** *"GPT-fabricated scientific papers on Google Scholar: Key features, spread, and implications for preempting evidence manipulation."* *Harvard Kennedy School Misinformation Review*.
   - **Identifiers:** DOI `10.37016/mr-2020-156`
   - **Why listed:** Useful empirical catalog of non-indexed "evidence hacking" GPT-fabricated papers and boilerplate markers (`"As of my last knowledge update"`).

5. **Bishop, D. V. M. (2023).** *"Red flags for paper mills need to go beyond the level of individual articles: a case study of Hindawi special issues."* *PsyArXiv*.
   - **Identifiers:** DOI `10.31234/osf.io/6mbgv`
   - **Why listed:** Foundational case study of guest-editor special-issue exploitation and turnaround-time distributions in Wiley/Hindawi.

6. **Abalkina, A. (2021).** *"Detecting a network of hijacked journals by its archive."* *Scientometrics*, 126, 7123–7148 (open preprint `arXiv:2101.01224`).
   - **Identifiers:** DOI `10.1007/s11192-021-04056-0` · `arXiv:2101.01224`
   - **Why listed:** Omitted from our 18-PDF 2024–2026 budget to prioritize late-2025/2026 papers; operator may optionally pull `arXiv:2101.01224` and `arXiv:2209.04703` (*Improper legitimization of hijacked journals through citations*) if building the hijacked-journal archive-fingerprinting module.

7. **2026 RI² Edition Technical Note (Lokman I. Meho, AUB).**
   - **URL:** `https://sites.aub.edu.lb/lmeho/ri2/`
   - **Why listed:** Interactive web portal documenting the 2026 RI² expansion adding **S-Rate** (self-citation rate) and **C-Rate** (Retraction Citation Exposure Rate) on top of the June 2025 **R-Rate + D-Rate** formula already acquired in `02_meho2025_ri2_integrity_risk_index.pdf`.

8. **Detecting Hallucinated and Suspicious Citations (2026).**
   - **Identifiers:** `arXiv:2607.22693` (referenced inside `quarantine/refchecker/src/refchecker/checkers/enhanced_hybrid_checker.py` as identifying DataCite-registered DOIs as the single largest false-positive source for hallucinated-citation detectors).
   - **Why listed:** Discovered during deep code audit of `refchecker`; worth adding in a follow-up pull when designing the DataCite verification adapter.

---

## 2. Live External Integrity Feeds & Datasets (Runtime Sync Only — Never Commit)

These are dynamic bulk datasets that `nomad_science` should ingest into local gitignored binary indexes via a dedicated CLI sync command (`nomad-sync`), never commit to Git:

1. **Crossref + Retraction Watch Open Database**
   - **URL:** `https://gitlab.com/crossref/retraction-watch-data` (`retraction_watch.csv`)
   - **Scale (verified `2026-12-13`):** `68.8 MB`, updated daily (last commit `2026-12-11`), Record IDs exceeding `75,991`, 20 CSV columns (`Record ID`, `OriginalPaperDOI`, `RetractionDOI`, `RetractionDate`, `OriginalPaperDate`, `RetractionNature`, `Reason`, `Journal`, `Publisher`, `Author`, etc.).
2. **Retraction Watch Hijacked Journal Checker**
   - **URL:** `https://retractionwatch.com/the-retraction-watch-hijacked-journal-checker/` (maintained with Anna Abalkina, >400 documented hijacked ISSN/domain pairs).
   - **Acquisition:** Export CSV from the linked public Google Sheet into local `nomad_science` reference store.
3. **Problematic Paper Screener (PPS) Tortured Phrases Live Feed**
   - **URL:** `https://dbrech.irit.fr/pls/apex/f?p=9999:5:::NO:::` (CC BY 4.0)
   - **Note:** A clean `2026-03-06` snapshot (`7,942` pairs) is already bundled in `quarantine/torturedcheck/src/data/tortured-phrases.json`; operator sync can pull newer snapshots periodically.
4. **OpenAlex Works & Sources Bulk Snapshot**
   - **URL:** `s3://openalex` (CC0) and REST API `https://api.openalex.org/`
   - **Role:** Local offline DOI/title/author/venue/citation graph and `is_retracted` flag (always cross-verified with Retraction Watch CSV due to historical OpenAlex ingestion bugs documented in `02_hauschke2024_openalex_retractions.pdf`).
5. **Crossref Public Data File + DataCite API/Dump**
   - **URL:** Annual Crossref April Public Data File torrent + `https://api.datacite.org/dois/`
   - **Role:** Crossref `reference` metadata arrays for **sneaked-reference detection** (M2 comparison against PDF text) and DataCite DOI verification to suppress Zenodo/Figshare/OSF/Dryad false positives.
6. **Optional Large Reference Codebases (Skipped from `quarantine/` due to size)**
   - `Weixin-Liang/Mapping-the-Increasing-Use-of-LLMs-in-Scientific-Papers` (`552 MB`, MIT) — paper already acquired (`02_liang2024_llm_scientific_papers.pdf`).
   - `BaptScc/mills-distort-citation-metrics` (`67 MB`, no license file) — OpenAlex/PubMed citation distortion pipeline + Hugging Face `baptistescancar/molecular-oncology-bert`.
7. **Commercial / License-Gated Sources (Out of Scope for Open Automation)**
   - **PubPeer Bulk API / Comments Archive:** Requires formal data agreement with the PubPeer Foundation (`contact@pubpeer.com`).
   - **STM Integrity Hub / Clear Skies Papermill Alarm & Oversight (acquired by Elsevier Nov 2026) / Scitility Argos / scite.ai Smart Citations API:** Proprietary/member-gated services; inspect public methodology only, do not couple `nomad_science` core to paid walls.
