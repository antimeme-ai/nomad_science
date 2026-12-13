# Frumentarius Lane 2 Report: Paper Mills, Tortured Phrases, AI-Slop ("Humeslop"), Citation Cartels & Metadata/Retraction Graphs

> **Lane:** `02_` · **Reconnaissance Date:** `2026-12-13`  
> **Acquired Literature:** 18 verified open-access methodology PDFs in [`papers/pdfs/`](../pdfs/) (`02_*.pdf`; 17 published `2024–2026`, including 7 from `2026`)  
> **Audited Reference Implementations:** 7 stripped & hashed repositories in [`quarantine/`](../../quarantine/) (manifested in [`02_quarantine_fragment.md`](02_quarantine_fragment.md))  
> **Blocked/External Feeds:** Tracked in [`02_shopping_fragment.md`](02_shopping_fragment.md)

---

## Executive Synthesis

Between `2024` and late `2026`, industrial scientific fraud underwent three structural phase shifts that directly govern how `nomad_science` must be architected:

1. **Industrialization outpaces retraction by >2×:** Northwestern's Amaral Lab (`Richardson et al., PNAS Aug 2025`; audited in [`quarantine/systematic_fraud`](../../quarantine/systematic_fraud/README.md)) showed that suspected paper-mill output doubles every **1.5–1.6 years**, while formal retractions double every **3.1–4.0 years** and legitimate literature doubles every **15–22 years**. Paper mills have expanded beyond journals (Wiley/Hindawi's **11,300+** retractions and 2024 brand sunset) into **conference proceedings**: Abalkina et al. ([`02_abalkina2026_conference_papermills.pdf`](../pdfs/02_abalkina2026_conference_papermills.pdf)) matched **2,062** published papers across **366 IEEE proceedings** (up to **23.51%** of a single conference) to social-media authorship-for-sale ads, prompting IEEE to retract **~1,400+** conference papers.
2. **LLM-induced citation corruption & "scientific slop" broke elite peer review:** Four independent `2026` empirical audits converge on a sharp post-mid-2024 surge in **phantom/hallucinated references** surviving peer review:
   - **146,932** conservative hallucinated citations in `2025` alone across **111M references / 2.5M papers** on arXiv, bioRxiv, SSRN, and PMC ([`02_zhao2026_llm_hallucinations_wild.pdf`](../pdfs/02_zhao2026_llm_hallucinations_wild.pdf)).
   - **~1 in 20 (~5%)** accepted camera-ready papers at NeurIPS 2025 and USENIX Security 2025 contain **≥2** likely hallucinated academic-paper-like references ([`02_russinovich2026_phantom_references.pdf`](../pdfs/02_russinovich2026_phantom_references.pdf); 48,095 papers / 2.61M refs, audited at **~$0.04/paper**).
   - **100%** of 100 audited NeurIPS 2025 fabricated citations exhibited **compound failure modes** — mixing real authors, plausible titles, and hijacked identifiers ([`02_ansari2026_compound_deception_neurips.pdf`](../pdfs/02_ansari2026_compound_deception_neurips.pdf)).
   - **80.9%** year-over-year surge in invalid citations in `2025` across 2.2M AI/ML & security citations; **76.7%** of surveyed reviewers admit they do not thoroughly check references ([`02_xu2026_ghostcite.pdf`](../pdfs/02_xu2026_ghostcite.pdf)).
3. **Single-document neural AI text detectors are structurally broken on academic prose:** Park et al. ([`02_park2026_style_confound_non_native.pdf`](../pdfs/02_park2026_style_confound_non_native.pdf)) ran **13 AI detectors** over **135,389** pre-ChatGPT (`2018–2022`) human document pairs (non-native draft vs. native human-edited version) and measured false-positive rates spanning **0.0% to 100.0%** (`RoBERTa: 93.1%`, `RADAR: 88.3%`, `GLTR/Log-rank/Entropy: 99.8–100.0%`, `Fast-DetectGPT: 25.2% → 31.6%` *worsened* by human editing). Conversely, **deterministic identity/structural checks** (sneaked Crossref refs, verbatim LLM prompt leaks, phantom DOIs/author-overlap checks, precision-whitelisted PPS tortured phrases, SciSlop structural breakdown metrics) achieve near-zero false positives at document level, while **excess-vocabulary / MLE distributional models** work cleanly at corpus/venue level.

**Architectural Consequence for `nomad_science`:** Never ship a single-document neural "AI probability" verdict. Build Lane 2 as a **tiered, deterministic-first pipeline** backed by local binary metadata graphs indexed strictly by integer/fixed-width binary IDs, reserving statistical graph/distributional models strictly for **venue, special-issue, editor, author-ring, and corpus triage**.

---

## 1. The 2024–2026 Landscape: Initiatives, Platforms & Open Data Feeds

### 1.1 Sleuth Infrastructure & Publisher Coalitions

| Platform / Initiative | Maintainers / Governance | 2024–2026 Status & Mechanism | Openness / Relevance to `nomad_science` |
| --- | --- | --- | --- |
| **Problematic Paper Screener (PPS)** | Guillaume Cabanac, Cyril Labbé, Alexander Magazinov (IRIT / LIG) | Continuous fingerprint-query scanner over Dimensions & OpenAlex covering **7,942+ tortured phrases**, SCIgen/Mathgen/SBIR fingerprints, verbatim LLM leaks, **Feet of Clay Detector (FoCD)** (papers citing retracted literature), and **Sneaked References** ([`02_cabanac2022_problematic_paper_screener.pdf`](../pdfs/02_cabanac2022_problematic_paper_screener.pdf); [`02_besancon2025_sneaked_references.pdf`](../pdfs/02_besancon2025_sneaked_references.pdf)). | Tortured-phrase list is **CC BY 4.0** (7,942 pairs snapshotted `2026-03-06` in [`quarantine/torturedcheck`](../../quarantine/torturedcheck/src/data/tortured-phrases.json)). Core algorithmic model for local lexical scanning. |
| **STM Integrity Hub** | STM Solutions (cross-publisher consortium) | Cloud-based manuscript screening gateway pooling signals across participating publishers: **cross-publisher duplicate/simultaneous submission detector**, modular paper-mill risk plug-ins, and Image Integrity Working Group pipelines. | Proprietary/publisher-member gated. Architectural proof that duplicate-submission and multi-signal fusion are industry priorities. |
| **Clear Skies (*Papermill Alarm* & *Oversight*)** | Founded by Adam Day; **acquired by Elsevier in Nov 2026** | *Papermill Alarm* scores submissions (red/orange/green) on similarity to known paper-mill clusters and behavioral signals; *Oversight* provides journal/portfolio risk indexing; integrated into STM Hub and Elsevier's *Check Integrity* post-acquisition while continuing external service. | Proprietary ML models. Consolidation into Elsevier underscores the strategic need for an independent, open-source forensic toolkit (`nomad_science`). |
| **United2Act** | STM + COPE multi-stakeholder coalition | Governance/policy counterpart to STM Hub. Phase 2 (`2025–2026`) rolled out Working Groups on post-publication corrections, research-integrity education ("Train-the-Trainer"), and institutional accountability. | Policy/workflow standards only; no open code. |
| **Argos (Scitility)** | Scitility | Institutional research-integrity intelligence platform scoring article/author risk from retraction cascades, co-author proximity to retracted networks, and citation anomalies. | Commercial SaaS. Demonstrates value of graph-distance-to-retraction features (`nomad_science` can compute these openly over OpenAlex + Retraction Watch). |
| **Northwestern / Amaral Lab** | Reese A. K. Richardson, Spencer Hong, Jennifer Byrne, Thomas Stoeger, Luís Amaral | `PNAS Aug 2025`: Exposed global **broker networks** (e.g., ARDA — selling guaranteed Scopus/WoS slots across hijacked/compromised journals, hopping ahead of de-indexing), **compromised PLOS ONE & Hindawi editor rings**, and cross-publisher **SBM image-duplication networks**. | Full analysis code is **GPL-3.0** ([`quarantine/systematic_fraud`](../../quarantine/systematic_fraud/README.md)); paper PDF WAF-blocked on PMC (tracked in shopping list). |
| **Independent Sleuth Network** | Dorothy Bishop, Nick Wise, Smut Clyde (David Bimler), Anna Abalkina, Alex Glynn | **Bishop** exposed Hindawi special-issue guest-editor capture & rapid acceptance turnarounds (`10.31234/osf.io/6mbgv`), catalyzing Wiley's **11,300+ Hindawi retractions** and 2024 brand retirement. **Abalkina** maintains the **Retraction Watch Hijacked Journal Checker** (>400 tracked cloned journals) and led the `2026` IEEE conference paper-mill study (**2,062 papers / 366 proceedings**, [`02_abalkina2026_conference_papermills.pdf`](../pdfs/02_abalkina2026_conference_papermills.pdf)). **Glynn** built **Academ-AI** (`academ-ai.info`, [`02_glynn2024_academ_ai.pdf`](../pdfs/02_glynn2024_academ_ai.pdf)) cataloging undeclared LLM text leaks. **Smut Clyde / Nick Wise** uncovered template mills, tortured phrases, and Frontiers/Springer/MDPI collusion networks (e.g., Frontiers' 122-paper reviewer-author collusion retraction). | Public spreadsheets, PubPeer threads, and arXiv methodology papers — primary ground-truth oracles for `nomad_science`. |
| **Research Integrity Risk Index (RI²)** | Lokman I. Meho (American University of Beirut) | Institutional integrity profiler (`arXiv:2505.06448`, *Scientometrics* 2025; [`02_meho2025_ri2_integrity_risk_index.pdf`](../pdfs/02_meho2025_ri2_integrity_risk_index.pdf)). June 2025 edition combines Min-Max normalized **R-Rate** (retractions per 1,000 articles, `0.00–26.82`) and **D-Rate** (% articles in Scopus/WoS delisted journals, `0.00%–15.35%`): $\text{RI}^2 = (\tilde{R} + \tilde{D})/2$ with fixed global percentile tiers (`Red Flag ≥ 0.252` [≥95th], `High Risk 0.174–0.252`, `Watch List 0.099–0.174`, `Normal 0.049–0.099`, `Low < 0.049`). `2026` portal edition added **S-Rate** (institutional self-citation) and **C-Rate** (Retraction Citation Exposure Rate). | Fully open formula computable directly over OpenAlex + Retraction Watch + delisted-ISSN tables. |
| **Preprint Server Anti-Slop Defenses (`2025–2026`)** | arXiv, bioRxiv, SSRN, SocArXiv, EngrXiv | Faced with doubling submission volume and AI-generated survey floods, **arXiv (`2025–2026`)** restricted standalone survey/review papers, instituted **submission rate limits**, and enacted an **"Unchecked AI" enforcement policy (up to 1-year ban)** triggered by incontrovertible unedited chatbot artifacts (`"Here is a 200-word summary..."`) or fabricated citations. **SocArXiv** and **EngrXiv** drew sharp lines permitting copy-editing/translation only with human verification while banning AI-authored papers and unverified citations. | Validates `nomad_science`'s strict separation between acceptable copy-editing and hard deterministic failure modes (verbatim prompt leaks + phantom citations). |

### 1.2 Open Bibliographic & Integrity Data Feeds (Verified `2026-12-13`)

| Data Feed | Access Mechanism | Live Scale & Schema Notes | Known Data-Quality Hazards |
| --- | --- | --- | --- |
| **Crossref + Retraction Watch** | GitLab `crossref/retraction-watch-data` (`retraction_watch.csv`, CC0/open via Crossref Sep 2023 acquisition) | Verified `2026-12-13`: **68.8 MB**, last updated `2026-12-11`, Record IDs **>75,991**. Exact 20 CSV columns: `Record ID, Title, Subject, Institution, Journal, Publisher, Country, Author, URLS, ArticleType, RetractionDate, RetractionDOI, RetractionPubMedID, OriginalPaperDate, OriginalPaperDOI, OriginalPaperPubMedID, RetractionNature, Reason, Paywalled, Notes`. | Must filter non-author administrative entries (`"Retract and Replace"`, `"Error by Journal/Publisher"` — 2,238/43,482 records in Meho 2025) when computing misconduct risk scores; ~12% of RW records lack a SciVal/DOI match. |
| **OpenAlex** | `s3://openalex` CC0 snapshot + keyless REST API (`api.openalex.org/works`) | Integrates Crossref, PubMed, MAG lineage, and daily Retraction Watch feeds into `is_retracted` plus `include_pulled=true`. Batch OR-filter supports ~40–50 DOIs/request. | **Historical corruption hazard:** Hauschke & Nazarovets ([`02_hauschke2024_openalex_retractions.pdf`](../pdfs/02_hauschke2024_openalex_retractions.pdf)) proved OpenAlex misclassified retracted/non-retracted works between `2023-12-22` and `2024-03-19` by collapsing Crossref update types into a single boolean `is_retracted`. **Rule:** Never trust OpenAlex `is_retracted` alone; cross-join directly against Retraction Watch CSV and PubMed `RetractionOf`. |
| **Crossref REST & Public Data File** | REST API + annual April Public Data File torrent | Contains publisher-deposited `reference` arrays (often with `unstructured` strings and `DOI` fields): **991,206,078** reference entries in the Nov 2023 dump (`0.45%` / 4.43M duplicates; [`02_besancon2025_sneaked_references.pdf`](../pdfs/02_besancon2025_sneaked_references.pdf)). | Crossref does **not** verify deposited `reference` lists against the actual PDF — creating the exact attack surface exploited by **sneaked references**. Also inconsistently indexes DataCite DOIs. |
| **DataCite API** | Free unauthenticated REST `api.datacite.org/dois/` | Authoritative registry for Zenodo, Figshare, OSF, Dryad, and institutional repository DOIs. | **Mandatory fallback** in DOI verification: [`quarantine/refchecker`](../../quarantine/refchecker/src/refchecker/checkers/enhanced_hybrid_checker.py#L215-L224) documents DataCite-registered DOIs as the **single largest false-positive source** (`arXiv:2607.22693`) for hallucinated-citation checkers querying only Crossref/OpenAlex/S2. |
| **Retraction Watch Hijacked Journal Checker** | Public sheet curated with Anna Abalkina | **>400** documented hijacked journal entries mapping legitimate ISSN/Title to malicious clone domain(s) and hijacked URL archives. | Requires exact domain/host normalization (stripping `www.`, matching eTLD+1) against both article landing URLs and cited-reference URLs. |
| **PubPeer & scite.ai** | PubPeer web / licensed bulk API; scite.ai Smart Citations (supporting / mentioning / contrasting) | PubPeer is the primary early-warning signal months/years before retraction; scite.ai classifies citation sentiment (critical for separating *negative/critique* citations of retracted papers from uncritical Feet-of-Clay propagation). | Both bulk feeds are license/API-gated; `nomad_science` should accept optional user-supplied exports/API adapters without making them hard runtime dependencies. |

---

## 2. Signal Taxonomy: Deterministic Red Flags vs. Statistical & Corpus Signals

A core Blackbird failure mode in forensic metascience is **conflating deterministic identity failures with noisy stylometric priors**. `nomad_science` must partition Lane 2 signals into three strict epistemic tiers:

### Tier 1 — Deterministic / Near-Zero-FP Document-Level Red Flags
These signals have an explicit ground-truth falsification oracle and can be surfaced directly at the single-document level with concrete byte/character/DOI evidence:

1. **Sneaked Crossref References** ([`02_besancon2025_sneaked_references.pdf`](../pdfs/02_besancon2025_sneaked_references.pdf))
   - **Mechanism:** Publisher/intermediary injects extra references (typically appended to the Crossref XML `reference` array) that never appear in the PDF full text or HTML bibliography. Besançon et al. documented **80,205–80,909 sneaked references** across **2,782–2,787 DOIs** in *IJISRT* (`10.38124/ijisrt`), giving a single paper **6,059** phantom citations (showing as 1.7k–1.8k in Dimensions/OpenAlex).
   - **Detection Algorithm (M2 > M1 > M0):**
     - *Reject `M0` (length difference `len(R_GROBID) < 0.95 * len(R_Crossref)`):* Overestimates by ~7% and triggered **4,172,499** false/confounded hits across 47,170,721 Dimensions docs (`1,564,408` with 5–500 excess refs) due to GROBID truncation and **references placed in supplementary PDFs**.
     - *Reject `M1` as sole method (compare `Last_GROBID` vs `Last_Crossref`):* Breaks whenever reference ordering differs or GROBID appends an author biography as `Last_G`.
     - *Adopt **`M2`** (full-text fuzzy substring verification):* Extract raw PDF text $T$; for each Crossref registered reference string $s \in R_C$, compute maximum normalized Levenshtein substring similarity $\delta(s, s') \in [0, 100]$ over $T$. Flag $s$ when $\delta(s, s') < 60$ **and** confirm no supplementary-references PDF exists (plus check intra-record duplicate DOIs $R_d^+$, which co-occur with sneaked batches). In IJISRT, `M2` agreed with `M1` on **92.7%** of DOIs and differed in total volume by only **0.9%**, without relying on GROBID bibliography parsing.

2. **Verbatim LLM Prompt & UI Leakage Artifacts** ([`02_glynn2024_academ_ai.pdf`](../pdfs/02_glynn2024_academ_ai.pdf))
   - **Mechanism:** Authors paste raw chatbot responses or UI buttons directly into manuscripts/bibliographies without proofreading. Glynn (`Academ-AI`, `n = 768` verified cases across Elsevier, Springer, Wiley, IEEE, MDPI, Frontiers, OUP, CUP) found undeclared LLM leaks disproportionately in **higher-APC and higher-SJR journals**, with **<1 in 20** corrected post-publication.
   - **High-Precision Signature Set (Table 1 of Glynn 2024 + Cabanac/arXiv 2026 triggers):**
     - Conversational preambles: `certainly, here is`, `certainly, here are`, `here is a revised version`, `here is a 200-word summary`, `sure, here's` (33.6% of Academ-AI cases).
     - Knowledge-cutoff / refusal disclaimers: `as an ai language model`, `as of my last knowledge update`, `my knowledge cutoff`, `i don't have access to real-time`, `i apologize, but as an ai` (43.9% update/cutoff, 6.8% AI self-ID, 7.0% lack of access).
     - Interface residue: `regenerate response` (7.9% of cases — frequently leaking directly into bibliographies alongside hallucinated citations), `copy code` inside prose.
   - **False-Positive Guard:** Suppress matches inside explicit quoted LLM-evaluation transcripts, prompts/appendices, or NLP papers studying ChatGPT/LLMs (detected by checking whether the match sits inside an environment/section titled *Prompt*, *Appendix*, *Example Output*, or within quotation marks in an LLM-benchmark paper).

3. **Hallucinated / Phantom References & Compound-Deception Citations** ([`02_russinovich2026_phantom_references.pdf`](../pdfs/02_russinovich2026_phantom_references.pdf); [`02_ansari2026_compound_deception_neurips.pdf`](../pdfs/02_ansari2026_compound_deception_neurips.pdf); [`02_xu2026_ghostcite.pdf`](../pdfs/02_xu2026_ghostcite.pdf); [`02_zhao2026_llm_hallucinations_wild.pdf`](../pdfs/02_zhao2026_llm_hallucinations_wild.pdf))
   - **Failure-Mode Taxonomy (Ansari 2026, `n = 100` NeurIPS 2025 fabrications across 53 papers):**
     - *Total Fabrication* (**66%**), *Partial Attribute Corruption* (**27%**), *Identifier Hijacking* (**4%** primary; **29%** secondary — valid DOI/arXiv ID pointing to a completely different paper!), *Placeholder Hallucination* (**2%** — `"Firstname Lastname"`, `"URL or arXiv ID to be updated"`), *Semantic Hallucination* (**1%** primary; **63%** secondary). **100%** exhibited compound failure modes.
     - Distribution is bimodal: **92%** of contaminated papers have `1–2` phantom refs, **8%** have `4–13` phantom refs.
   - **Strict Identity-Level Criterion (Russinovich et al. 2026):** Count **only** (a) non-existent works unresolved across all registries (including DataCite, DBLP, ACL Anthology, OpenReview, arXiv, S2, OpenAlex, Crossref), (b) identifier hijacking (cited DOI/arXiv ID resolves to an unrelated title+author list), or (c) catastrophic author-list mismatch (`<40%` author overlap on verified title or `<60%` on unverified, after team-name stripping and name-order repair). Explicitly **exclude** year/venue/preprint-to-proceedings drift to eliminate bureaucratic false positives.
   - **Paper-Level Signal Concentration:** Because single-reference noise yields 0.3–0.8% reference-level flags, **≥2 independent academic-paper-like hallucinated references** in one bibliography is the high-precision threshold (firing on **~5%** of NeurIPS 2025 & USENIX Security 2025 papers; 5+ flags form a clear post-ChatGPT tail).

4. **Tortured Phrases & Template/PCFG Fingerprints** ([`02_cabanac2022_problematic_paper_screener.pdf`](../pdfs/02_cabanac2022_problematic_paper_screener.pdf); [`quarantine/torturedcheck`](../../quarantine/torturedcheck/src/torturedPhrasesDetection.ts))
   - **Mechanism:** Automated synonym spinners (e.g., Spinbot) replacing established technical collocations (`artificial intelligence` → `counterfeit consciousness`, `kidney failure` → `kidney disappointment`, `random forest` → `irregular woodland`), plus SCIgen/Mathgen PCFG strings (`"though many skeptics said it couldn't be done"`).
   - **Precision Rules Learned from Production (`torturedcheck` v0.2.0):**
     - Raw PPS dictionary (`7,942` entries) contains legitimate domain collocations (`brain organization`, `feedback processing`, `malignant growth`, `machine learning`). Without a **precision whitelist** (98+ terms), boundary/compound guards (`self-regulated learning` ≠ `regulated learning`), and a **density floor** (`≥0.6/1000 words` & `≥3` matches for `suspicious`; `≥1.2/1000 words` & `≥6` for `high`), long clean papers trigger false positives.
     - Matches are **signals for contextual inspection**, not standalone misconduct verdicts; a single match in a 10,000-word paper stays below the `0.3/1000` noise floor.

5. **Retracted Citations ("Feet of Clay" / Zombie Citations)** ([`quarantine/retractobot`](../../quarantine/retractobot/retractions/pubmed.py); [`quarantine/refchecker/backend/retraction.py`](../../quarantine/refchecker/backend/retraction.py))
   - **Temporal & Sentiment Guards Mandatory:** A citing paper only incurs a Feet-of-Clay warning if:
     1. Cited DOI/PMID matches Retraction Watch (`RetractionNature == "Retraction"`, excluding non-misconduct administrative notices if flagged separately) OR PubMed `RetractionOf` AND/OR OpenAlex `is_retracted`.
     2. Citing manuscript's **submission/received date** (falling back to publication date with explicit `y/m/d` granularity, per `retractobot/retractions/pubmed.py`) is **strictly after** the target's `RetractionDate` (e.g., `+90 days` grace window for pre-retraction citation lag).
     3. Citation context is **not** a negative/critical/meta-research audit citation (a paper studying retractions is not built on feet of clay!).

6. **Hijacked Journal & Delisted Venue Resolution** (Abalkina / Retraction Watch Hijacked Journal Checker; Meho 2025 D-Rate)
   - Match manuscript's venue ISSN + landing URL domain against the Hijacked Journal Checker table: if the ISSN belongs to a known legitimate journal **and** the hosting domain matches a known hijacked clone domain (or differs from the authoritative ISSN Portal domain), emit a deterministic `HIJACKED_VENUE_HOST` flag.

7. **Structural "Scientific Slop" Invariants** ([`02_oh2026_science_or_slop_scislopbench.pdf`](../pdfs/02_oh2026_science_or_slop_scislopbench.pdf); [`02_shaib2026_measuring_ai_slop.pdf`](../pdfs/02_shaib2026_measuring_ai_slop.pdf))
   - Oh et al. (`SciSlopBench`, `390` paired AI vs. human papers across CS, life, natural, and social sciences) showed that **6 structural/argument/artifact measures** separate AI-generated papers from matched human papers at **85.9% pairwise accuracy** (vs. **68.7%** for Binoculars) and predict ICLR accept/reject above chance across every year `2017–2025`.
   - Three of the six measures are **purely deterministic and zero-LLM**:
     1. *Cross-section reference isolation:* fraction of labeled figures/tables never referenced outside their defining section.
     2. *Macro redundancy:* fraction of sentences (≥8 tokens) where ≥50% of tokens are copied as 8-grams from an earlier section.
     3. *Citation isolation:* fraction of citations in Introduction/Related Work appearing alone in standalone single-paper summary sentences without comparative grouping.
   - Note also **humeslop / human slop**: Shaib et al. ([`02_shaib2026_measuring_ai_slop.pdf`](../pdfs/02_shaib2026_measuring_ai_slop.pdf), COLM 2026) formalize slop along *Information Utility*, *Information Quality*, and *Style Quality*, explicitly observing that human-written academic padding/paper-mill text exhibits identical structural slop ("human slop" / "humeslop") — so structural slop flags **low evidentiary coherence**, not necessarily LLM origin.

---

### Tier 2 — Probabilistic Network, Temporal & Metadata Graph Signals
These signals operate over **collections of documents** (journals, special issues, conferences, editors, author cohorts) and emit calibrated $p$/$q$-values or anomaly ranks for human triage:

1. **Handling-Editor Collusion Enrichment (`Poisson-Binomial + BH-FDR`)** ([`quarantine/systematic_fraud/notebooks/analyze_allofplos.ipynb`](../../quarantine/systematic_fraud/notebooks/analyze_allofplos.ipynb))
   - Given an editor $e$ handling manuscripts $m \in M_e$ published in years $y(m)$ with journal-year baseline hazard $p_{y(m)}$ (for retractions, PubPeer flags, or ultra-short acceptance delays), the number of flagged papers $K_e$ follows a **Poisson-Binomial distribution** $\text{PoiBin}(\{p_{y(m)}\}_{m \in M_e})$. Exact upper-tail $p$-values computed via FFT + Benjamini-Hochberg FDR ($q < 0.05$) pinpointed **22 retraction-enriched**, **33 PubPeer-enriched**, and **88 short-turnaround** editors in PLOS ONE (with 100% invariance under leave-one-editor-out background rates).
2. **Citation Cartels (`CIDRE` DCSBM Null Model + Core Peeling)** ([`quarantine/journal-citation-cartels/libs/cidre/cidre/cidre.py`](../../quarantine/journal-citation-cartels/libs/cidre/cidre/cidre.py))
   - Filters directed venue-to-venue (or author-to-author) citation edges against a Degree-Corrected Stochastic Block Model expected weight $\lambda_{ij} = \Lambda_{c_i, c_j}\theta^{\text{out}}_i\theta^{\text{in}}_j$ using Poisson survival tests with BH-FDR ($\alpha = 0.01$), then iteratively peels nodes whose donor or recipient citation fraction falls below threshold $\tau$ until fixed point.
3. **Reviewer-Author / Editor-Author Collusion Rings (`FRAUDAR` / `OQC` / `TellTail` / Bipartite Cliques)** ([`quarantine/peer-review-collusion-detection/detection_eval.py`](../../quarantine/peer-review-collusion-detection/detection_eval.py))
   - Detects dense bipartite/unipartite interaction rings using triangle-ratio / butterfly-ratio seeding, Optimal Quasi-Clique (`oqc_local_bipartite`), and log-degree-weighted `FRAUDAR` peeling (which resists camouflage edges added to high-degree legitimate targets).
4. **Authorship-for-Sale & Broker Signatures** ([`02_abalkina2026_conference_papermills.pdf`](../pdfs/02_abalkina2026_conference_papermills.pdf); [`02_meho2025_ri2_integrity_risk_index.pdf`](../pdfs/02_meho2025_ri2_integrity_risk_index.pdf); Bishop 2023)
   - **Co-author count spikes:** Predominance of fixed slot-pack counts (e.g., 6-author papers in Abalkina 2026 IEEE conference mills).
   - **Affiliation & country entropy per paper:** Unusually high institutional diversity (`4,000+ affiliations` across `56 countries` for 2,062 IEEE papers) with zero prior co-authorship history and mismatched non-institutional/disposable email domains.
   - **Institutional first/corresponding-author collapse:** Meho (2025) showed gaming universities suffer sharp drops in first/corresponding authorship share (e.g., `57% → 18%` at one extreme; median `-45%` across flagged institutions) as guest/bought middle-author slots surge.
   - **Submission-to-acceptance turnaround anomalies:** Bimodal or sub-14-day acceptance bursts clustered under specific guest editors/special issues.
   - **Citation-to-access decoupling:** Scancar et al. (`bioRxiv May 2026`) found suspected paper-mill oncology articles accumulate **50%–100% more citations** in years 1–3 despite *fewer* online reads/accesses.
5. **Institutional & Venue Integrity Profiling (`RI²` + De-indexing Survival)** ([`02_meho2025_ri2_integrity_risk_index.pdf`](../pdfs/02_meho2025_ri2_integrity_risk_index.pdf); `systematic_fraud/arda_timeline.ipynb`)
   - Combines normalized R-Rate, D-Rate (delisted journals), S-Rate (self-citation), and C-Rate (retracted-citation exposure) at venue/institution granularity to prioritize audit queues.

---

### Tier 3 — Corpus-Only Distributional LLM Shift Signals (NEVER Document-Level Verdicts)
- **Excess Vocabulary Lower Bounds** ([`02_kobak2025_llm_excess_vocab.pdf`](../pdfs/02_kobak2025_llm_excess_vocab.pdf); [`02_gray2025_llm_prevalence.pdf`](../pdfs/02_gray2025_llm_prevalence.pdf)): Tracks abrupt post-2022 surplus of LLM-favored style words (`≥13.5%` of 2024 PubMed abstracts, up to `40%` in specific subcorpora; `>10%` across full-text Dimensions in 2024).
- **Distributional Maximum Likelihood Estimation (MLE)** ([`02_liang2024_llm_peer_reviews.pdf`](../pdfs/02_liang2024_llm_peer_reviews.pdf); [`02_liang2024_llm_scientific_papers.pdf`](../pdfs/02_liang2024_llm_scientific_papers.pdf)): Estimates population-level fraction $\alpha$ of AI-modified text (`6.5%–16.9%` in ICLR/NeurIPS/CoRL/EMNLP peer reviews; up to `17.5%` in arXiv CS vs. `6.3%` in Math/Nature) **10,000,000× faster** than neural detectors without accusing any single paper.
- **Bidirectional Coevolution Tracking** ([`02_geng2025_human_llm_coevolution.pdf`](../pdfs/02_geng2025_human_llm_coevolution.pdf)): Must track **both** LLM-favored *and* LLM-disfavored high-frequency words, because single famous markers (`"delve"`) drop sharply once publicized.

---

## 3. Precision, Recall, Evasion Arms Race & Non-Native-Speaker Hazards

### 3.1 Quantified False-Positive Collapse of Single-Paper AI Detectors

Park et al. ([`02_park2026_style_confound_non_native.pdf`](../pdfs/02_park2026_style_confound_non_native.pdf), Table 3) ran **13 off-the-shelf AI detectors** on **135,389** pre-ChatGPT (`2018–2022`) strictly human-authored academic manuscripts before (`orig`, non-native English) and after (`edit`, professional human native-English editing):

| Detector Family | Detector | Pre-ChatGPT FPR (`orig` non-native) | Pre-ChatGPT FPR (`edit` native-polished) | $\Delta$FP from Human Editing | Engineering Verdict for `nomad_science` |
| --- | --- | ---: | ---: | ---: | --- |
| Token-statistics | Log-rank | **100.0%** | **100.0%** | `+0.0 pp` | **BAN.** Unusable on academic prose. |
| Token-statistics | Log-likelihood | **99.8%** | **99.9%** | `+0.0 pp` | **BAN.** |
| Token-statistics | Entropy | **99.8%** | **99.9%** | `+0.1 pp` | **BAN.** |
| Token-statistics | GLTR | **99.9%** | **99.9%** | `+0.0 pp` | **BAN.** |
| Supervised Classifier | RoBERTa | **93.1%** | **93.9%** | `+0.8 pp` | **BAN.** Confounds academic register with AI. |
| Supervised Classifier | RADAR | **88.3%** | **86.4%** | `-1.9 pp` | **BAN.** |
| Supervised Classifier | MAGE | **16.7%** | **7.6%** | `-9.1 pp` | **BAN.** Actively discriminates against unedited non-native English. |
| Zero-shot Curvature | Fast-DetectGPT | **25.2%** | **31.6%** | **`+6.4 pp`** | **BAN.** Legitimate human copy-editing *increases* false accusations. |
| Zero-shot Curvature | LastDE+ | **19.9%** | **27.3%** | **`+7.4 pp`** | **BAN.** Human editing amplifies false positives. |
| Zero-shot Likelihood Ratio | DetectLLM-LRR | `0.2%` | `0.3%` | `+0.1 pp` | Optional weak corpus prior only; never standalone verdict. |
| Zero-shot Likelihood Ratio | DiVeye | `0.4%` | `0.6%` | `+0.2 pp` | Optional weak prior only. |
| Zero-shot Likelihood Ratio | BiScope | `0.6%` | `0.3%` | `-0.4 pp` | Optional weak prior only. |
| Zero-shot Likelihood Ratio | **Binoculars** | **`0.0%`** | **`0.1%`** | `+0.0 pp` | Only acceptable zero-shot weak prior, yet achieves just **68.7%** accuracy on `SciSlopBench` (vs. **85.9%** for structural SciSlop measures). |

**Hard Policy for `nomad_science`:** Token-statistics detectors, supervised RoBERTa/RADAR/MAGE classifiers, and Fast-DetectGPT/LastDE+ are **explicitly banned** from producing document-level integrity alerts. Non-native English phrasing and legitimate human copy-editing are severe confounders; punishing authors on stylistic perplexity violates basic evidentiary standards.

### 3.2 The 2024–2026 Evasion Arms Race

1. **Human-LLM Lexical Coevolution:** Geng & Trotta ([`02_geng2025_human_llm_coevolution.pdf`](../pdfs/02_geng2025_human_llm_coevolution.pdf)) proved that within weeks of viral April 2024 coverage of `"delve"`, its frequency in arXiv abstracts plunged, while less-publicized LLM favorites (`"significant"`, `"crucial"`, `"comprehensive"`) kept climbing. Static word blacklists decay within months.
2. **Unicode Homoglyph & Invisible-Character Evasion:** *SilverSpeak* (Creo & Pudasaini, GenAIDetect 2025, cited in [`02_geng2025_human_llm_coevolution.pdf`](../pdfs/02_geng2025_human_llm_coevolution.pdf)) demonstrated trivial evasion of AI/phrase detectors via Cyrillic/Greek homoglyphs and zero-width Unicode format characters (`\p{Cf}`, `\u00AD`). `nomad_science` must run **Unicode NFKD + confusable/homoglyph skeleton normalization (UTS #39)** *before* lexical/tortured-phrase/prompt-leak scanning — AND emit a **separate high-precision `MIXED_SCRIPT_HOMOGLYPH` red flag** whenever Cyrillic/Greek lookalikes appear inside Latin English words!
3. **LLM Paraphrasing Eliminates Classic Tortured Phrases:** Paper mills have migrated from primitive thesaurus spinners (which produced `"counterfeit consciousness"`) to frontier LLMs (which generate fluent, tortured-phrase-free prose). Consequently, **tortured-phrase scanning remains high-precision on legacy and low-tier mills, but has declining recall on 2025–2026 LLM-authored mills** — making **reference verification, sneaked-reference checks, structural SciSlop invariants, and editor/author-graph collusion detection** indispensable.
4. **Journal-Hopping & Broker Resilience:** Richardson et al. ([`quarantine/systematic_fraud/notebooks/arda_timeline.ipynb`](../../quarantine/systematic_fraud/notebooks/arda_timeline.ipynb)) showed brokers maintain portfolios of dozens of journals (rising from 14 to 86 journals across 2021–2024 in ARDA crawls), dropping journals the moment Scopus/WoS de-indexes them (13/39 de-indexed) and rotating immediately into newly acquired/hijacked titles or IEEE conference series. Static journal blacklists always lag; structural anomaly monitoring on *new* venues and guest-edited special issues is required.
5. **Reference-Verifier False-Positive Traps:** Audited directly in [`quarantine/refchecker`](../../quarantine/refchecker/src/refchecker/core/hallucination_policy.py):
   - *DataCite DOIs* (Zenodo/Figshare/OSF/Dryad) missing from Crossref/S2/OpenAlex (#1 FP source!).
   - *Non-paper software/dataset citations* (`github.com`, `huggingface.co`, UCI ML repo).
   - *PDF extraction artifacts* (OCR split words like `ro bust`, missing spaces, GROBID column-shift putting ISBN in title or publisher in author).
   - *Mega-author truncation & corporate team prefixes* (`DeepSeek-AI`, `Qwen`, `Gemini Team` concatenated onto author #1).
   - *Preprint-to-conference venue/year drift* (arXiv 2024 → ICLR 2025) and *FirstName/LastName order swaps* (East Asian naming conventions).

---

## 4. Code & Data Anatomy of Quarantined Reference Implementations

All 7 repositories in [`quarantine/`](../../quarantine/) were inspected at the source level (provenance, commit SHAs, licenses, and post-strip hashes in [`02_quarantine_fragment.md`](02_quarantine_fragment.md)):

| Quarantined Repo | Core Algorithm / Asset | What `nomad_science` Should Adopt | What `nomad_science` Must Reject |
| --- | --- | --- | --- |
| [`torturedcheck`](../../quarantine/torturedcheck/src/torturedPhrasesDetection.ts) (`AGPL-3.0`; data `CC BY 4.0`) | First-word-indexed scanner over 7,942 PPS pairs (`2026-03-06`); NFKD + `\p{Cf}` strip + source-offset `map[]`; `startsInsideCompound`; `gapKey`/`gapSeparates`; 98-term `PHRASE_WHITELIST`; density-floor risk tiers (`0.3`/`0.6`/`1.2` per 1k words); `not_checked` sentinel. | Every boundary/normalization invariant, the `not_checked` vs. `clean` epistemic distinction, whitelisting + `coveredRanges` shadowing, density floor, and the CC BY 4.0 PPS phrase lexicon (re-compiled into binary Aho-Corasick automaton). | Runtime JSON parsing of dictionary; TypeScript linear-bucket probing (replace with compiled single-pass Rust Aho-Corasick + UTS #39 confusable folding). |
| [`refchecker`](../../quarantine/refchecker/src/refchecker/checkers/enhanced_hybrid_checker.py) (`MIT`) | Multi-tier reference waterfall (Local S2 SQLite → arXiv → S2 → OpenAlex → Crossref → OpenReview → DBLP → ACL → Proceedings → **DataCite**); deterministic FP guards (`hallucination_policy.py`); OpenAlex batch retraction check (`retraction.py`, 40 DOIs/req, 4 epistemic states). | Waterfall priority (local offline DB first, DataCite mandatory fallback), deterministic FP suppression (non-paper hosts, parser field-shift, OCR split-word, team-name stripping, 10-author overlap cap, `<40%`/`<60%` overlap rules), and 4-state retraction honesty (`retracted`/`clean`/`unknown`/`no_doi`). | Massive nested Python dict/JSON internal plumbing; reliance on live APIs before local binary index; optional LLM escalation in Stage 1 (keep Stage 1 100% deterministic & offline). |
| [`systematic_fraud`](../../quarantine/systematic_fraud/README.md) (`GPL-3.0`) | Exact FFT Poisson-Binomial editor enrichment with BH-FDR (`analyze_allofplos.ipynb`); reciprocal PubPeer image-sharing SBM + publisher/year entropy (`pubpeer_network.ipynb`); Jensen-Shannon retraction-notice clustering (`semantic_distance.ipynb`); log2 doubling-time regressions. | Exact Poisson-Binomial (`PoiBin`) editor/guest-editor enrichment test with BH-FDR (leave-one-editor-out invariance verified); publisher-entropy & year-entropy cluster scoring; batch retraction-notice JSD clustering. | Notebook-centric ad-hoc CSV joins with Windows paths and string DOI/editor keys; manual Gephi round-tripping. |
| [`llm-excess-vocab`](../../quarantine/llm-excess-vocab/scripts/102-preprocess-and-count-2025.py) (`MIT`) | Binary document-frequency yearly/monthly matrix (`362,442 × 15` over 15.9M PubMed abstracts), 900 annotated excess words (`results/excess_words.csv`), 280+ rare + 10 common LLM style words, linear trend extrapolation, Retraction Watch t-SNE overlay. | Corpus/venue-level excess-frequency estimator & annotated style-vs-content word separation, extended with Geng & Trotta's disfavored-word tracking for coevolution robustness. | Pickle serialization; loading dense float arrays into RAM for full corpora; any temptation to score individual papers from this lexicon. |
| [`journal-citation-cartels`](../../quarantine/journal-citation-cartels/libs/cidre/cidre/cidre.py) (`BSD-2-Clause`) | **CIDRE:** Sparse CSR directed adjacency matrix → DCSBM expected weight $\lambda_{ij}$ → Poisson survival $p$-values + BH-FDR ($\alpha=0.01$) → iterative donor/recipient core peeling → weakly connected cartel extraction. | Exact mathematical formulation of DCSBM edge pruning + iterative donor/recipient fixed-point peeling, natively expressed over integer-indexed CSR arrays (`VenueId(u32)` or `AuthorId(u64)`). | Old `networkx.from_scipy_sparse_matrix` dependency; MAG-only ingestion scripts (port directly to OpenAlex CSR snapshots). |
| [`retractobot`](../../quarantine/retractobot/retractions/models.py) (`MIT`) | PubMed XML `RetractionOf` extraction, 6-stage `PubMedPubDate` history parsing (`received`/`revised`/`accepted`...), explicit `y`/`m`/`d` date-granularity representation, `negative_citation` / `context_citation` flags. | Explicit date-granularity struct (`Year` / `YearMonth` / `ExactDay`) to compare citing-paper *submission* date against target *retraction* date without false positives; citation-intent tracking. | **String primary keys** (`pmid = CharField(primary_key=True)`, `scopus_id = CharField(primary_key=True)`) and `pmid::float` SQL hacks — textbook violation of Blackbird Tenet #6. |
| [`peer-review-collusion-detection`](../../quarantine/peer-review-collusion-detection/detection_eval.py) (Unspecified — study only) | Unipartite & bipartite collusion-ring detectors (`FRAUDAR`, `OQC`, `TellTail`, `Densest Subgraph`), C++ exact clique/biclique counters, triangle/butterfly local-search seeding, synthetic planted-clique injection harness (`k`, `gamma`). | `FRAUDAR` log-degree camouflage-resistant peeling + bipartite `OQC` + triangle/butterfly seeding for author-editor/citation rings; **planted-clique injection harness** as a direct Tier-5/Tier-7 test oracle. | Dense `float32` $N \times N$ matrices (replace with CSR sparse graphs for scholarly scale); never copy unlicensed code. |

---

## 5. Concrete Design Recommendations for `nomad_science` (Lane 2 Modules)

All internal components follow Blackbird constraints: **fixed-width numeric/binary primary keys ONLY**, **zero JSON inside internal storage/IPC** (JSON strictly at external Crossref/OpenAlex/DataCite/CLI adapters), and **explicit failure emission** (never silently conflate `not_checked` / `unknown` with `clean`).

### 5.1 Core Entity Identity & Offline Binary Metadata Store (`nomad-meta-index`)

**Primary Keys (Zero Strings):**
```rust
#[repr(transparent)] struct DocId(u64);      // Internal analyzed manuscript ID
#[repr(transparent)] struct WorkId(u64);     // External scholarly work ID (OpenAlex numeric suffix or dense assigned u64)
#[repr(transparent)] struct AuthorId(u64);   // Dense author entity ID
#[repr(transparent)] struct VenueId(u32);    // Dense journal / proceedings series ID
#[repr(transparent)] struct OrgId(u32);      // Dense institution (ROR-mapped) ID
#[repr(transparent)] struct PatternId(u32);  // Dense lexical rule / tortured phrase / leak pattern ID
#[repr(transparent)] struct DoiHash(u128);   // Blake3-128(canonical_lowercase_doi) — indexed property, NEVER a PK
#[repr(transparent)] struct Pmid(u32);       // Numeric PubMed ID — indexed property
#[repr(transparent)] struct IssnU32(u32);    // Packed 8-digit ISSN (check digit X=10) — indexed property
```

**Offline Binary Indexes Built by `nomad-sync` (mmap'd flat binary / LMDB / Arrow IPC — zero runtime JSON):**
1. **`retraction_index.bin`** — Compiled from Crossref `retraction_watch.csv` + OpenAlex `is_retracted` + PubMed `RetractionOf`:
   - Sorted `(DoiHash, RetractionRecord)` binary table (binary search / MPHF $O(1)$ lookup) + `(Pmid, RetractionRecord)` table.
   - `RetractionRecord` fixed-size struct: `{ work_id: WorkId, retraction_date: PackedDate, pub_date: PackedDate, nature: u8 (Retraction|EoC|Correction|Reinstatement), reason_bitmask: u64 (PaperMill|FakePeerReview|Plagiarism|ImageDuplication|DataFab|AdminError|...), source_mask: u8 (RW|OpenAlex|PubMed) }`.
   - `PackedDate` encodes `{ year: u16, month: u8 (0=unknown), day: u8 (0=unknown) }` (adopting `retractobot`'s granularity invariant).
   - On sync failure or corrupted CSV row: `nomad-sync` writes a structured `SyncRowReject` record to the binary diagnostics log and refuses to atomically swap the live index if reject ratio exceeds `0.5%`.
2. **`venue_integrity.bin`** — Compiled from Retraction Watch Hijacked Journal Checker + Scopus/WoS delisted-ISSN tables + Meho RI² baseline statistics:
   - Maps `IssnU32 -> VenueStatus { flags: u16 (DelistedScopus|DelistedWoS|HasKnownHijacker|PredatoryWatch), legitimate_host_hash: u64, hijacker_host_hashes: SliceRef }`.
3. **`work_registry.bin` & `citation_csr.bin`** — Compiled from OpenAlex/S2 local snapshots (for offline reference verification and graph mining):
   - Compact work index mapping `DoiHash`, `ArxivId(u64)`, and `TitleNormSimHash(u64)` → `{ work_id: WorkId, year: u16, venue_id: VenueId, author_hashes: [u64; 10] (first 10 normalized surname+initial hashes), flags: u8 }`.
   - Directed CSR citation graph (`indptr: [u64]`, `indices: [u32/u64]`, `weights: [u32]`) at both `VenueId` and `AuthorId` granularities for `CIDRE` and `FRAUDAR` execution.

### 5.2 Stage 1 — Single-Pass Compiled Lexical & Structural Scanner (`nomad-lex-scan`)

**Reads:** Normalized document text stream + section/figure/table/citation spans emitted by Lane 5 extraction.  
**Computes:**
1. **Normalization + Homoglyph Audit Pass:** Runs per-character NFKD + combining-mark removal + `\u00AD\p{Cf}` invisible-character stripping + UTS #39 confusable skeleton mapping, emitting a byte-offset `orig_offset_map: Vec<u32>`. Simultaneously emits a deterministic `MIXED_SCRIPT_HOMOGLYPH` finding if any token mixes Latin letters with Cyrillic/Greek lookalikes (catching *SilverSpeak* evasion) and an `INVISIBLE_CHAR_ANOMALY` finding if zero-width/bidi format characters exceed a threshold inside prose.
2. **Unified Aho-Corasick Automaton (`daachorse` / `aho-corasick`):** Compiles into a single binary DFA (`lexicon_automaton.bin`) three tagged pattern families:
   - `Family::TorturedPhrase` (7,942 PPS pairs, CC BY 4.0) with `startsInsideCompound`, `gapKey`/`gapSeparates`, trailing footnote/possessive tolerance, and the 98+ precision whitelist (`coveredRanges` suppression). Emits `TorturedPhraseSummary { match_count, word_count, density_per_1k, tier: NotChecked|Clean|Low|Suspicious|High }`.
   - `Family::LlmPromptLeak` (Glynn Academ-AI + arXiv 2026 verbatim triggers: `"certainly, here is"`, `"regenerate response"`, `"as an ai language model"`, `"as of my last knowledge update"`, etc.) gated by a quotation/prompt-appendix context suppressor so NLP evaluation papers do not false-positive.
   - `Family::PcfgGenerator` (SCIgen / Mathgen / SBIR exact phrase fingerprints).
3. **Deterministic SciSlop Structural Extractor:** Computes directly from the parsed document AST:
   - `orphan_object_ratio` (figures/tables never referenced outside their home section),
   - `macro_8gram_redundancy` (rolling Rabin-Karp/xxHash 8-gram hash table across earlier sections),
   - `citation_isolation_ratio` (fraction of Intro/Related-Work citations appearing in standalone single-citation sentences).

**Failure Handling:** If extracted word count is `0` (scanned image PDF with failed OCR), `nomad-lex-scan` emits `ScanStatus::NotChecked(Reason::EmptyText)` — NEVER `Clean`.

### 5.3 Stage 2 — Cascaded Reference, Retraction & Sneaked-Reference Verifier (`nomad-ref-audit`)

**Reads:** Parsed bibliography entries (`RefEntry` native structs) + raw PDF full-text buffer + optional external Crossref metadata record for the document's DOI.  
**Computes (in strict cheapest-first cascade):**
1. **Deterministic Pre-Filter:** Tags non-paper sources (`github.com`, `huggingface.co`, `zenodo.org`, software/dataset markers) and structural parser artifacts (`title == venue`, ISBN-as-title, OCR split-word tokens) so they emit `RefStatus::NonPaper` or `RefStatus::ParserUncertain` rather than false hallucination alerts.
2. **Offline Local Lookup (`work_registry.bin` + `retraction_index.bin`):**
   - Resolves exact `DoiHash`, `ArxivId`, or normalized title hash in microseconds.
   - Checks **Identifier Hijacking:** If cited DOI/arXiv ID resolves to a work whose title similarity `< 0.5` AND author overlap `< 0.4`, emits `RefFinding::IdentifierHijack` (Tier 1 deterministic red flag).
   - Checks **Author Overlap** (team-name stripped, compressed `Lastname, F.` repaired, name-order swap tolerated, capped at first 10 authors): `< 0.40` on resolved title or `< 0.60` on unresolved candidate emits `RefFinding::AuthorFabrication`.
   - Checks **Retracted Citations (Feet of Clay):** Queries `retraction_index.bin`. If `retracted` AND `doc.submitted_or_pub_date > target.retraction_date + 90d` AND citation sentence has no negation/critique cues, emits `RefFinding::PostRetractionCitation` with exact `RetractionNature` and `Reason` bitmask. Preserves 4 epistemic states (`Retracted`, `Clean`, `UnknownNotIndexed`, `NoIdentifier`).
3. **Optional Online Escalation (Only for Unresolved Academic Refs, Off by Default in Air-Gapped Mode):**
   - Queries in waterfall order: **Crossref API → OpenAlex API → DBLP/ACL/arXiv → DataCite API (mandatory for any unresolved `10.xxxx/` DOI to prevent Zenodo/OSF/Figshare FPs!)**.
   - Paper-level aggregation escalates to `PAPER_PHANTOM_REFS_HIGH` when `≥ 2` academic-paper-like references fail identity verification (matching Russinovich et al. 2026's noise-robust threshold).
4. **Sneaked-Reference Cross-Check (`M2` Algorithm):**
   - When the document's own Crossref metadata record is supplied/fetched, runs normalized Levenshtein substring matching (using Myers bit-parallel edit distance in Rust) of every Crossref `unstructured` reference string $s \in R_C$ against raw PDF full text $T$.
   - Flags `RefFinding::SneakedReference` when $\delta(s, s') < 60$, checking intra-record duplicate DOIs and marking `HasSupplementaryFiles` as a mandatory uncertainty modifier (per Besançon et al. 2025's 47M-doc lesson).

### 5.4 Stage 3 — Collection-Level Graph, Editor & Distributional Anomaly Engine (`nomad-graph-audit`)

**Reads:** Batches of ingested documents (`DocId` collections with `VenueId`, `AuthorId`, `EditorId`, `OrgId`, `SubmittedDate`, `AcceptedDate`, and CSR citation edges).  
**Computes:**
1. **Editor & Guest-Editor Enrichment (`PoiBin` + BH-FDR):** Exact FFT Poisson-Binomial tail probabilities for each handling editor across journal-year hazard rates for (a) retractions, (b) ultra-short acceptance delays (e.g., `< 14 days` or bottom 5th percentile of journal), and (c) Tier-1 findings (tortured phrases / phantom refs / sneaked refs). Emits `EditorEnrichmentFinding { editor_id, metric, observed, expected, p_val, q_val }`.
2. **Citation Cartel Peeling (`CIDRE`):** Runs DCSBM Poisson survival edge pruning ($\alpha = 0.01$ BH-FDR) + iterative donor/recipient core peeling over sparse CSR venue and author citation graphs.
3. **Collusion-Ring Detection (`FRAUDAR` + Bipartite `OQC`):** Runs butterfly-seeded bipartite quasi-clique search and camouflage-resistant log-degree `FRAUDAR` peeling over author-editor and author-special-issue bipartite graphs.
4. **Authorship-for-Sale & Institutional Anomaly Profiler:** Flags proceedings/special issues exhibiting anomalous co-author count mode spikes (e.g., 6-author spike), excess institutional-affiliation entropy per paper with zero prior co-authorship edges, institutional first/corresponding-author share drops, and **RI²** composite scores (`R-Rate`, `D-Rate`, `S-Rate`, `C-Rate`).
5. **Corpus-Only LLM Style Drift Monitor:** Computes monthly/yearly excess document frequency over Kobak's annotated style words **plus** Geng & Trotta's LLM-disfavored control words and Liang's distributional MLE $\hat{\alpha}$ at **venue/conference/special-issue granularity ONLY**. Hard-blocked by type system from accepting a single `DocId` (`fn estimate_corpus_llm_fraction(docs: &[DocId]) -> Result<CorpusEstimate, TooFewDocsError>` requiring `docs.len() >= 200`).

---

## 6. Direct-Oracle Testing Strategy (Blackbird Tiers 4–7)

Every Lane 2 detector must ship with **direct fault-targeting oracles** (never no-crash demos):

| Detector Module | Primary Fault Class | Direct Test Oracle (Tier 4–7) | Acceptance Threshold |
| --- | --- | --- | --- |
| `nomad-lex-scan` (Tortured Phrases + Homoglyphs) | Synonym-spun prose + *SilverSpeak* Cyrillic/zero-width evasion + legitimate domain collocation FPs | **Specification + Metamorphic Oracle:** (a) Every non-whitelisted entry in PPS 7,942 list embedded in synthetic sentence must match with exact caller byte offsets (`parityMatrix` style); (b) injecting `ﬁ` ligatures, soft hyphens `\u00AD`, bidi marks, and Cyrillic `а`/`е`/`о` homoglyphs must produce identical tortured-phrase hits PLUS `MIXED_SCRIPT_HOMOGLYPH`; (c) negative-control suite of pre-2015 clean biomedical/psych/CS papers containing whitelisted terms (`brain organization`, `self-regulated learning`, `malignant growth`) must trigger `0` `suspicious`/`high` alerts. | Recall `100%` on 7,936 non-whitelisted entries; FPR `≤ 0.1%` on clean pre-2015 negative controls. |
| `nomad-lex-scan` (LLM Prompt Leaks) | Unedited chatbot residue (`"Certainly, here is"`, `"Regenerate response"`) vs. legitimate NLP papers quoting prompts | **Specification + Negative-Control Oracle:** Positive corpus reconstructed from Glynn (`2024`) Table 1 patterns vs. negative corpus of arXiv `cs.CL` papers quoting ChatGPT prompts inside tables/appendices/quotes. | Precision `≥ 99%` on quoted-context negative controls. |
| `nomad-ref-audit` (Phantom Refs & DataCite FP Guard) | Total fabrication, compound deception (real authors + fake title), identifier hijacking, DataCite Zenodo/OSF DOIs, OCR split words, team-name prefixes | **Ground-Truth + Regression Oracle:** (a) Replay Ansari (`2026`) 5-category NeurIPS 2025 compound-deception archetypes + `refchecker/tests/fixtures/hallucination_regression_refs.json`; (b) inject 100 valid DataCite DOIs (Zenodo/Figshare/OSF) absent from Crossref mock + 50 East Asian swapped-name refs + 50 preprint-to-conference year/venue drifts → must yield **0** `LIKELY` hallucination flags. | `100%` detection of injected identifier hijacks & `<40%` author fabrications; `0%` FP on DataCite/name-swap/drift fixtures. |
| `nomad-ref-audit` (Sneaked References M2) | Unlisted references injected into Crossref metadata vs. legitimate SI-PDF references | **Ground-Truth + Metamorphic Oracle:** Synthetic PDF + Crossref fixtures reproducing IJISRT trailing/interleaved sneaked refs (exact count recovery via M2 Levenshtein `<60`), plus reordered bibliographies (verifying M2 succeeds where M1 fails) and SI-PDF split fixtures (verifying uncertainty modifier fires). | Exact sneaked-ref count match regardless of Crossref reference ordering; zero false escalation when SI flag is set. |
| `nomad-ref-audit` (Feet of Clay Retractions) | Post-retraction uncritical citation vs. pre-retraction citation vs. critique citation vs. unindexed DOI | **Property Oracle:** Sweep citing submission dates across `[retraction_date - 30d, retraction_date + 120d]` with `Year`/`YearMonth`/`ExactDay` granularities; verify pre-retraction citations never fire, missing DOIs emit `UnknownNotIndexed` (never `Clean`), and negation-framed critique sentences downgrade severity. | `0` pre-retraction FPs; `100%` exact 4-state epistemic fidelity. |
| `nomad-graph-audit` (`PoiBin`, `CIDRE`, `FRAUDAR`) | Compromised editor rings, journal citation cartels, bipartite collusion rings | **Planted-Clique / Synthetic Injection Oracle:** Inject known fraudulent editor (hazard $5\times$ baseline), known directed citation cartel ($k \in \{3, 5, 10\}$ journals, excess ratio $5\times$ DCSBM), and planted bipartite collusion ring ($k \in [5, 25]$, density $\gamma \in [0.6, 1.0]$ per `peer-review-collusion-detection`) into clean null graphs. Verify `PoiBin` leave-one-out invariance and recovery Jaccard vs. null-graph FDR `≤ 0.05`. | Null-graph empirical FDR `≤ 0.05`; planted-cartel Jaccard `≥ 0.90` at $\gamma \ge 0.8$. |
| `nomad-graph-audit` (Corpus LLM Drift) | Enforcing corpus-only boundary & preventing non-native speaker harm | **Type/API + Negative-Control Oracle:** (a) Calling corpus estimator with `< 200` docs returns `Err(TooFewDocsError)`; (b) running full pipeline on pre-2022 non-native + native-edited document pairs (modeled on Park et al. 2026) emits **0** document-level AI-authorship flags. | Hard `0.0%` document-level stylistic AI false positives on pre-2022 human prose. |

---

## 7. Acquired Lane 2 Literature Inventory (`papers/pdfs/02_*.pdf`)

All 18 PDFs were verified (`head -c 5 == "%PDF-"`) on `2026-12-13`:

1. [`02_abalkina2026_conference_papermills.pdf`](../pdfs/02_abalkina2026_conference_papermills.pdf) — Abalkina, Kunešová, Ozturk, Pirelli (`arXiv:2604.22458`, Apr 2026, 40 pp): *Opening Pandora's box: Paper mills in conference proceedings* (2,062 IEEE papers matched to social-media ads).
2. [`02_ansari2026_compound_deception_neurips.pdf`](../pdfs/02_ansari2026_compound_deception_neurips.pdf) — Ansari (`arXiv:2602.05930`, Feb 2026, 14 pp): *Compound Deception in Elite Peer Review: A Failure Mode Taxonomy of 100 Fabricated Citations at NeurIPS 2025*.
3. [`02_besancon2025_sneaked_references.pdf`](../pdfs/02_besancon2025_sneaked_references.pdf) — Besançon, Cabanac, Labbé, Magazinov, di Scala, Tkaczyk, Weber-Boer (`arXiv:2501.03771`, Jan 2025, 20 pp): *Detection of metadata manipulations: Finding sneaked references in the scholarly literature*.
4. [`02_cabanac2022_problematic_paper_screener.pdf`](../pdfs/02_cabanac2022_problematic_paper_screener.pdf) — Cabanac, Labbé, Magazinov (`arXiv:2210.04895`, WCRI 2022, 1 pp): *The 'Problematic Paper Screener' automatically selects suspect publications for post-publication (re)assessment*.
5. [`02_geng2025_human_llm_coevolution.pdf`](../pdfs/02_geng2025_human_llm_coevolution.pdf) — Geng & Trotta (`arXiv:2502.09606`, Feb 2025 / ACL 2025, 7 pp): *Human-LLM Coevolution: Evidence from Academic Writing*.
6. [`02_glynn2024_academ_ai.pdf`](../pdfs/02_glynn2024_academ_ai.pdf) — Glynn (`arXiv:2411.15218v2`, rev Nov 2025, 15 pp): *Academ-AI: documenting the undisclosed use of generative artificial intelligence in academic publishing*.
7. [`02_gray2025_llm_prevalence.pdf`](../pdfs/02_gray2025_llm_prevalence.pdf) — Gray (`arXiv:2512.01560`, Dec 2025, 19 pp): *Estimating the prevalence of LLM-assisted text in scholarly writing*.
8. [`02_hauschke2024_openalex_retractions.pdf`](../pdfs/02_hauschke2024_openalex_retractions.pdf) — Hauschke & Nazarovets (`arXiv:2403.13339`, Mar 2024, 7 pp): *(Non-)retracted academic papers in OpenAlex*.
9. [`02_kobak2025_llm_excess_vocab.pdf`](../pdfs/02_kobak2025_llm_excess_vocab.pdf) — Kobak, González-Márquez, Horvát, Lause (`arXiv:2406.07016v5` / *Science Advances* Jul 2025, 16 pp): *Delving into LLM-assisted writing in biomedical publications through excess vocabulary*.
10. [`02_liang2024_llm_peer_reviews.pdf`](../pdfs/02_liang2024_llm_peer_reviews.pdf) — Liang et al. (`arXiv:2403.07183v4`, ICML 2024 / rev May 2026, 46 pp): *Monitoring AI-Modified Content at Scale: A Case Study on the Impact of ChatGPT on AI Conference Peer Reviews*.
11. [`02_liang2024_llm_scientific_papers.pdf`](../pdfs/02_liang2024_llm_scientific_papers.pdf) — Liang et al. (`arXiv:2404.01268` / *Nature Human Behaviour*, 25 pp): *Mapping the Increasing Use of LLMs in Scientific Papers*.
12. [`02_meho2025_ri2_integrity_risk_index.pdf`](../pdfs/02_meho2025_ri2_integrity_risk_index.pdf) — Meho (`arXiv:2505.06448v4` / *Scientometrics* 2025, 51 pp): *Gaming the Metrics? Bibliometric Anomalies and the Integrity Crisis in Global University Rankings*.
13. [`02_oh2026_science_or_slop_scislopbench.pdf`](../pdfs/02_oh2026_science_or_slop_scislopbench.pdf) — Oh, Lee, Ahn, Kim, Kang (`arXiv:2610.00531`, Sep 2026, 28 pp): *Science or Slop?: Benchmarking and Mitigating Scientific Slop in AI-Generated Papers*.
14. [`02_park2026_style_confound_non_native.pdf`](../pdfs/02_park2026_style_confound_non_native.pdf) — Park, Jeong, Kim (`arXiv:2608.26710`, Aug 2026, 16 pp): *Style as a Confound: False Positives in AI Detection of Non-Native Academic Writing*.
15. [`02_russinovich2026_phantom_references.pdf`](../pdfs/02_russinovich2026_phantom_references.pdf) — Russinovich, Siva Kumar, Salem (`arXiv:2607.00738v2`, Jul 2026, 14 pp): *Phantom References: Hallucinated Citations That Survive Peer Review at Top-Tier Conferences*.
16. [`02_shaib2026_measuring_ai_slop.pdf`](../pdfs/02_shaib2026_measuring_ai_slop.pdf) — Shaib, Chakrabarty, Garcia-Olano, Wallace (`arXiv:2509.19163v3`, COLM Oct 2026, 39 pp): *Measuring AI "Slop" in Text*.
17. [`02_xu2026_ghostcite.pdf`](../pdfs/02_xu2026_ghostcite.pdf) — Xu, Qiu, Sun, et al. (`arXiv:2602.06718v2`, rev May 2026, 24 pp): *GhostCite: A Large-Scale Analysis of Citation Validity in the Age of Large Language Models*.
18. [`02_zhao2026_llm_hallucinations_wild.pdf`](../pdfs/02_zhao2026_llm_hallucinations_wild.pdf) — Zhao, Wang, Stuart, De Vaan, Ginsparg, Yin (`arXiv:2605.07723`, May 2026, 16 pp): *LLM hallucinations in the wild: Large-scale evidence from non-existent citations*.
