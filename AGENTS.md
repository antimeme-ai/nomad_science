# AGENTS.md — `nomad_science`

This repository follows [`BLACKBIRD.md`](BLACKBIRD.md) (symlinked to `../BLACKBIRD.md`). Read it before planning or writing code.

## Hard Repository Boundary (Public Repo)

`antimeme-ai/nomad_science` is a **public tools-only repository**.

1. **Never commit or mention private/local literature corpora, reference archives, storage paths, mount points, corpus inventories, or bulk document downloads.** All code, docs, configs, tests, and journal entries must be corpus-agnostic and operate strictly on user-supplied paths or synthetic/public fixtures.
2. **Never commit PDFs, `quarantine/`, `context/`, databases, bulk extracted outputs, or secrets.** Verify `.gitignore` coverage and `git status` before every commit.
3. **Never ship third-party code from `quarantine/`.** Reference implementations in `quarantine/` exist solely for study, oracle cross-checking, and algorithm inspection; strip nested `.git` directories on ingestion and record provenance in [`QUARANTINE.md`](QUARANTINE.md).

## Engineering & Data Rules (from `BLACKBIRD.md`)

- **No string primary keys.** Internal entities (documents, pages, tables, figures, claims, findings, runs) use numeric/fixed-width binary IDs; DOIs, hashes, titles, filenames, and URLs are indexed properties, never primary keys.
- **No JSON internal data model.** JSON is allowed only at external CLI/HTTP/import/export boundaries; internal storage, pipelines, and IPC use owned native types and binary formats.
- **Concrete diction.** State which component reads what, computes what, emits what, where it writes, and what happens on failure.
- **Research -> Design Spec -> Adversarial Tribunal -> Brutal Plan -> JSMNTL Code.** Do not write production code until research synthesis, design specification, and adversarial review are complete.
- **Every act gets a journal entry** under `journal/NNNN_<slug>.md`.
- **Direct oracles only.** Tests must target real fault classes (synthetic injected fraud, known-retracted/publicly audited ground-truth cases, metamorphic/property invariants, negative controls on clean papers to bound false-positive rate) rather than no-crash demos.

## Directory Conventions

- `papers/frumentarii/` — Tracked intermediate research reports (prefixed `01_`..`05_`).
- `papers/pdfs/` — Gitignored methodology PDFs fetched during research (never committed).
- `papers/00_frumentarii_synthesis.md` — Master cross-lane research synthesis.
- `quarantine/` — Gitignored reference implementations (`.git` stripped).
- `QUARANTINE.md` — Tracked manifest + SHA-256 hashes + restore commands for `quarantine/`.
- `SHOPPING_LIST.md` — Paywalled, browser-gated, or missing methodology papers/assets for operator acquisition.
- `journal/` — Append-only chronological project journal.
