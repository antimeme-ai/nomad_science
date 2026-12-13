# Lane 6 Quarantine Fragment — Visualization Forensics, Vector Plot Extraction & PRNG Seed/State Recovery

All repositories below were cloned shallow (`GIT_LFS_SKIP_SMUDGE=1 git clone --depth 1`), inspected for commit SHA and license, stripped of all `.git` directories and `.DS_Store` files, and hashed deterministically over the post-strip file tree (`os.walk` sorted, updating SHA-256 with `relpath_utf8 + b"\0" + sha256(file_bytes)`). None of this code is shipped in `nomad_science`; it exists strictly for study, algorithm inspection, and oracle cross-checking.

| Directory | Upstream URL | Commit SHA | Commit Date | License | Files / Bytes | Post-Strip Tree SHA-256 | Purpose in Lane 6 |
| :--- | :--- | :--- | :--- | :--- | ---: | :--- | :--- |
| `quarantine/figverify` | `https://github.com/Bowen-Sun-0728/figverify.git` | `0911ee2e777a6a67b5daa57345a510980a82dd8f` | 2026-06-24 | MIT | 54 / 824,826 | `86c34995e7996db788f16152355be43f5365a14f3f12b54c4c2a42172346fb08` | Reference implementation for Sun & Xiao (2026, arXiv:2606.31345): PDF renderer detection (`/Producer`, `/Creator`, `/M\d+ Do` marker XObjects, coordinate-decimal precision ceiling `B_extract`), vector vs. hybrid vs. raster modality classification, and closed-loop re-rendering certificates. |
| `quarantine/pdf2plot` | `https://github.com/adamkucharski/pdf2plot.git` | `99a8ee1d1e24a0859fea1cd06011280734ab82cb` | 2026-06-15 | MIT | 24 / 180,589 | `86dc0bd9b7584aa1326120799b05888ada288348606cd458cb5707342f9043cc` | Lightweight PyMuPDF + PDF.js vector path geometry extractor (`pdf2plot_helper.py`), Bezier sampling, tick/axis calibration, and raster-vs-vector comparison scripts (`extract_data.py` using matplotlib `tab10` hex targets). |
| `quarantine/untwister` | `https://github.com/altf4/untwister.git` | `a42b8f8481b80fefc79d020bdf10fb062e76a232` | 2016-01-04 | GPL-3.0 | 45 / 141,635 | `d052a471f7a621729cd17f2b4eaff4a2c9517e51df8581daeaa614c545ed4379` | Multi-threaded C++ PRNG seed recovery engine supporting `glibc rand()` (`GlibcRand.cpp`), `MT19937` (`Mt19937.cpp`), `PHP_mt_rand`, `Ruby`, and `java.util.Random` 48-bit LCG (`Java.cpp`). Reference for seed-search and bit-level state inversion patterns. |
| `quarantine/Python-random-module-cracker` | `https://github.com/tna0y/Python-random-module-cracker.git` | `dc94a3cbe203427869d14aa88c5010706a0685ac` | 2026-05-20 | MIT | 11 / 23,982 | `407329a00feb9b8cb3a3259e650af39e6b8fef044a00ea467da26030b06032a9` | Compact Python implementation (`randcrack.py`) of MT19937 tempering inversion (`_harden_inverse`) recovering the full 624-word state from 624 32-bit outputs and predicting Python `random` `randrange`/`getrandbits` draws. |

## Restore Commands

```bash
mkdir -p quarantine && cd quarantine

# 1. figverify (MIT)
GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/Bowen-Sun-0728/figverify.git figverify
git -C figverify checkout 0911ee2e777a6a67b5daa57345a510980a82dd8f
find figverify -name ".git" -exec rm -rf {} + && find figverify -name ".DS_Store" -delete

# 2. pdf2plot (MIT)
GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/adamkucharski/pdf2plot.git pdf2plot
git -C pdf2plot checkout 99a8ee1d1e24a0859fea1cd06011280734ab82cb
find pdf2plot -name ".git" -exec rm -rf {} + && find pdf2plot -name ".DS_Store" -delete

# 3. untwister (GPL-3.0)
GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/altf4/untwister.git untwister
git -C untwister checkout a42b8f8481b80fefc79d020bdf10fb062e76a232
find untwister -name ".git" -exec rm -rf {} + && find untwister -name ".DS_Store" -delete

# 4. Python-random-module-cracker (MIT)
GIT_LFS_SKIP_SMUDGE=1 git clone https://github.com/tna0y/Python-random-module-cracker.git Python-random-module-cracker
git -C Python-random-module-cracker checkout dc94a3cbe203427869d14aa88c5010706a0685ac
find Python-random-module-cracker -name ".git" -exec rm -rf {} + && find Python-random-module-cracker -name ".DS_Store" -delete
```
