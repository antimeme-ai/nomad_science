# Shopping List Fragment — Lane 4 (`04_`): Semantic, Logical, Non-Sequitur & AI Auditing

*Recorded: 2026-12-13. Items listed below could not be acquired as standalone open-access PDFs or open-source repositories during automated reconnaissance (paywalled journals, Cloudflare/browser-gated preprint servers, closed-source commercial auditing services, or interactive web portals/spreadsheets).*

---

## 1. Paywalled / Gated Methodology Papers & Preprints

| # | Item | Authors / Year | Identifier / URL | Why Blocked / Acquisition Notes | Priority for `nomad_science` |
| --- | --- | --- | --- | --- | --- |
| 1 | *A bug bounty program for science* (ERЯOR launch & framework commentary) | Elson, M., Hussey, I., Arslan, R. C., et al. (2024) | *Nature* (paywalled) + portal `https://error.reviews/` | Journal PDF paywalled; live structured reviews, severity rubrics (`No errors` / `Minor` / `Moderate` / `Major` / `Severe`), and bounty schedules reside on interactive HTML portal `error.reviews` and OSF deposits. Operator should export the structured `error.reviews` review archive (CC-BY-4.0) for real-world error taxonomy calibration. | **High** |
| 2 | *Automating clinical trial outcome identification and misreporting detection using RegCheck* | Cummins, J., Clarke, B., Hussey, I., & Elson, M. (2026) | `medRxiv 2026.07.30.26358885`, DOI `10.64898/2026.07.30.26358885` | medRxiv enforces Cloudflare browser/anti-bot checks on automated PDF fetches (we acquired the core tool architecture paper `04_cummins2026_regcheck.pdf` via arXiv `2601.13330`, but the July 2026 clinical-trial validation preprint showing 94.8% adjudicated accuracy against COMPare manual audits requires manual browser download). | **High** |
| 3 | *Reporting and Interpretation of Randomized Controlled Trials With Statistically Nonsignificant Results for Primary Outcomes* (Canonical Biomedical Spin Taxonomy) | Boutron, I., Dutton, S., Ravaud, P., & Altman, D. G. (2010) | *JAMA*, 303(20):2058–2064; DOI `10.1001/jama.2010.651` | Paywalled behind AMA/JAMA subscription; defines the canonical classification of biomedical spin strategies (focusing on statistically significant secondary/subgroup outcomes, claiming equivalence from non-significance, "trending toward significance" framing). | **High** |
| 4 | *Misrepresentation and distortion of research in biomedical literature* | Boutron, I., & Ravaud, P. (2018) | *PNAS*, 115(11):2613–2619; DOI `10.1073/pnas.1710755115` | Publisher PDF behind PNAS/Cloudflare gating; provides the full taxonomy of spin across abstracts, results, conclusions, and press releases. | **Medium** |
| 5 | *How citation distortions create unfounded authority: analysis of a citation network* | Greenberg, S. A. (2009) | *BMJ*, 339:b2680; DOI `10.1136/bmj.b2680` | Canonical empirical demonstration of citation bias, citation amplification, citation invention, and citation diversion turning an unsupported hypothesis into apparent consensus. Fetch PDF via browser from PMC/BMJ. | **Medium** |
| 6 | *Leakage and the reproducibility crisis in machine-learning-based science* | Kapoor, S., & Narayanan, A. (2023) | *Patterns* (Cell Press), 4(9):100804; DOI `10.1016/j.patter.2023.100804` (preprint `arXiv:2207.07048`) | Publisher version behind Elsevier/Cell Press gating; defines the 8-type data-leakage taxonomy across 17 scientific fields (we acquired the companion *REFORMS* checklist `04_kapoor2023_reforms.pdf` and `04_siegel2024_core_bench.pdf`). | **Medium** |
| 7 | *COMPare: a prospective cohort study correcting and monitoring 58 misreported trials in real time* | Goldacre, B., Drysdale, H., Dale, A., et al. (2019) | *Trials*, 20:118; DOI `10.1186/s13063-019-3173-2` | BMC/Springer Open HTML/PDF often browser-challenged; foundational ground-truth benchmark dataset for clinical-trial outcome switching (58 trials across top 5 medical journals; used as oracle by RegCheck). | **Medium** |
| 8 | *Center for Open Science (COS) SCORE Final Program Meta-Analysis & Claim Verification Datasets* | Nosek, B., Errington, T., et al. (COS / DARPA SCORE, 2024–2026) | `https://www.cos.io/score` & OSF project bundles | Multi-part interactive web reports and OSF claim-level reproducibility/robustness/replicability scorecards rather than a single standalone PDF. Useful as real-world labeled calibration data for claim robustness auditing. | **Medium** |

---

## 2. Closed-Source Commercial Systems, Interactive Reports & Community Logs

| # | Asset / Platform | Organization / Lead | URL / Source | Why Unavailable & What to Capture Manually | Priority |
| --- | --- | --- | --- | --- | --- |
| 9 | **Refine.ink** technical methodology & comparative evaluation essays | Refine (Benjamin Golub, Yann Calvó López, 2025–2026) | `https://refine.ink/` | Closed-source commercial technical-diligence harness (parallel cross-examining LLM passes + atomic-concern decomposition & overlap-removed comparative judging). No public code or arXiv paper; archive public blog write-ups and sample annotated reviews for comparative design study. | **Medium** |
| 10 | **QED Science** (*QED Score* & 57,455 bioRxiv preprint census) | QED Science (Oded Rechavi et al., 2025–2026) | `https://qedscience.com/` | Closed-source validity/originality scoring engine (`AUC = 0.867` on 925 expert-labeled papers; Spearman $\rho = 0.63$ with SJR across 2,879 preprints; 75% head-to-head expert preference when disagreeing with journal rank). Archive validation whitepapers/preprints once publicly posted. | **Medium** |
| 11 | **Black Spatula Project** evaluation spreadsheets & postmortems + **Nick Brown's YesNoError ($YNE) audit** | Steve Newman (`secondthoughts.ai`), Nick Gibb, Nick Brown (Linnaeus Univ.), 2024–2026 | Community Google Sheets, Discord archives, `secondthoughts.ai`, Nick Brown blog / PubPeer threads | Non-PDF interactive spreadsheets and web essays documenting real false-positive rates (~10%+ in Black Spatula early sweeps; substantial hallucinated "missing figure/ref" and superficial writing flags in YesNoError's early arXiv sweeps). | **Medium** |
| 12 | **ICLR 2025 Official AI Feedback Experiment & Pangram Labs / Intel Labs ICLR 2025–2026 AI-Review Audit Reports** | ICLR Program Chairs, Pangram Labs, Intel Labs (2025–2026) | `https://blog.iclr.cc/`, Pangram Labs technical reports | Conference blog disclosures (26.6% human review revision rate under optional AI feedback; ~21% fully AI-generated / >50% AI-assisted peer reviews in ICLR audits; ICLR/ICML 2026 desk-rejection policies for hallucinated references). | **Low–Medium** |
| 13 | **COPE Retraction Guidelines (2025) & Crossref Retraction Watch Bulk CSV Schema** | Committee on Publication Ethics (COPE) / Crossref / Retraction Watch | `https://publicationethics.org/`, Crossref Retraction Watch dataset (`retractions.csv`) | Standard taxonomy of retraction reason codes (`Error in Data`, `Error in Analyses`, `Unreliable Results`, `Fake Peer Review`, `Paper Mill`, `Duplication`, etc.) needed to map `nomad_science` finding severities to editorial action tiers. Note: `quarantine/paper-qa/src/paperqa/clients/retractions.py` already shows the programmatic Crossref CSV ingestion URL pattern. | **High** |

---

## 3. Additional Open-Source Repositories Discovered Inside Acquired PDFs (Optional Phase-2 Inspection)

These public GitHub repositories were explicitly cited inside our acquired 2025–2026 PDFs and may be worth inspecting during Phase 2 design if deeper module cross-checks are needed:
- `https://github.com/xasayi/FLAWS` — Official code and 713 paper-error pairs for **FLAWS** (`arXiv:2511.21843v2`, Xi, Rao, Payan, & Shah, Oct 2026).
- `https://github.com/TU2021/PaperAudit` — Official code and 220-paper / 2,200+ error dataset for **PaperAudit-Bench** (`arXiv:2601.19916v2`, Tu et al., Oct 2026).
- `https://github.com/togethercomputer/reviewing-agents` — Official GPT-5 Paper Correctness Checker codebase for **Bianchi, Kwon, Izzo, Zhang, & Zou** (`arXiv:2512.05925`, Dec 2025).
- `https://github.com/markrussinovich/refchecker` — Official **RefChecker** pipeline from *Phantom References* (`arXiv:2607.00738v2`, Russinovich, Siva Kumar, & Salem, Jul 2026).
- `https://github.com/uiuc-kang-lab/REPRO-Bench` — Official 112-task social science reproducibility benchmark (`arXiv:2507.18901`, Hu et al., Jul 2025).
- `https://github.com/siegelz/core-bench` — Official **CORE-Bench** 270-task computational reproducibility benchmark (`arXiv:2409.11363`, Siegel, Kapoor, Nadgir, Stroebl, & Narayanan).
- `https://github.com/dudududuu/CausalPitfalls` — Official **CausalPitfalls** benchmark (`arXiv:2505.13770v3`, ICLR 2026).
- `https://github.com/jmeadows17/formal-science` — Official **FormalScience / FormalPhysics** Lean 4 autoformalization pipeline (`arXiv:2604.23002`, Apr 2026).
- `https://github.com/darpa-scify/withdrarxiv` — Official **WithdrarXiv** 14,000+ withdrawn arXiv paper dataset (`arXiv:2412.03775`, Rao et al., Dec 2024).
