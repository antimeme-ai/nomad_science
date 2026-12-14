#!/usr/bin/env bash
set -euo pipefail

# Reconstruct or verify all 40 quarantined reference implementations recorded in QUARANTINE.md.
# Usage:
#   bash scripts/restore_quarantine.sh           # Clone missing repos at pinned SHAs and strip .git
#   bash scripts/restore_quarantine.sh --verify  # Verify post-strip canonical tree SHA-256 digests

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
QROOT="${REPO_ROOT}/quarantine"
mkdir -p "${QROOT}"

# Format: name|url|commit_sha|expected_tree_sha256
ENTRIES=(
  "scrutiny|https://github.com/lhdjung/scrutiny.git|58f69dcb414e8b3084ae79aade4a5888459317f8|f684bbf24c939dd6924491d340c1ab5884b2de349fe40e535dbe4022db31fbc5"
  "unsum|https://github.com/lhdjung/unsum.git|012b92faa9c576dd882a03accf3b0fb1f4eecd43|0123dc1785693f85e407f9e73e422b45c64e538dfd6b296a400656a18b3dd92a"
  "statcheck|https://github.com/MicheleNuijten/statcheck.git|1088bb199331145c4eaa4cbdb14e79ba02bafa92|7310e56947d70b44fc51a2e99f1757990f8d4cbe0ba8f49753bf4c714c693466"
  "JATSdecoder|https://github.com/ingmarboeschen/JATSdecoder.git|5093f85c0f562ffc62929f79479ad05b7333b16b|7b60107e1cbece30fe33b3ee726a24227d9460e6fecc7d8a0634211b778d6fe9"
  "rsprite2|https://github.com/LukasWallrich/rsprite2.git|78231f75751eb5f34cd53f5d8391a4baf7b2cb3b|1f106ad021c368961457852cee84961c58b14a3b8cfaf35e913f2bd42d27029c"
  "reappraised|https://github.com/cran/reappraised.git|9edf826240afb0dfe4619c8982cf1aee7cca6cfe|aaa8934fe91a444dc35f443dce782095e3539824b0c9abcfeb5961aa012d5275"
  "strait|https://github.com/ianhussey/strait.git|f805fbe7b26b13cd46d6ad13fac5c2aaacd3071f|cc99b333fd147d8767133987813ec97e975bc3dcd6e4f21b20d4e06882afee8e"
  "torturedcheck|https://github.com/giladfeldman/torturedcheck.git|de4c8dab7b4613cc9875cd8e215d0e2d1428d556|3fce86bbb04c1e2312c0b0472a6396be1837614dc9ffc04d4e47ebc6a64e84f5"
  "systematic_fraud|https://github.com/amarallab/systematic_fraud.git|5a55073e44867c78abb7cb7c8a58fa6c88dead5a|50eda795cd7f320cdffed3b7de20947a9b112d647c83e8b638b14daa4ba0304d"
  "llm-excess-vocab|https://github.com/berenslab/llm-excess-vocab.git|53db991afc251782106cd817a1c3fa47a4d41781|84710a6a9dc98b8d51e24a140445a13235cf92bb857a40803d58c58901932ec5"
  "refchecker|https://github.com/markrussinovich/refchecker.git|adf692d95f7c2e1e6bee132832ff7a1868227896|6ff539316826a07d684e37a9a8e5077e08295c11d59bd70b19fc105ce2052d49"
  "journal-citation-cartels|https://github.com/skojaku/journal-citation-cartels.git|e76e4e8657e1edee721d0badb6296bca448349b3|bb1530355842c0c920118dbba9f12ffd1aa1c8b902b6b7abe7f8b8222d8d9190"
  "retractobot|https://github.com/ebmdatalab/retractobot.git|7da1f5bd40030fdb441f328a19e8c5e937125868|ad2e924d3101d14086f2082222f31eb80bfcdecefcee0f88ca0e609fa127f349"
  "peer-review-collusion-detection|https://github.com/sjecmen/peer-review-collusion-detection.git|7c969790d8ed66a9a5b097906597fa6bd17161d8|7e292e00fce07fb46098218b1407620ad79c41c024b5cf2b9891867c07f4253d"
  "rsiil|https://github.com/phillipecardenuto/rsiil.git|e918fc72e19efac55d911dfb61e3beba3bdc55e8|9b133330413a0f8b30e13f7c671e73733403cd570555fc215f399d110c62eb13"
  "sherloq|https://github.com/GuidoBartoli/sherloq.git|3fe95fcb56037e47e2eefbc2d3785804a31a74f5|39070a7bd93e64fcd951a08aca461db7457d4eacb3e5bb41b38c1eaaa97908d8"
  "trufor|https://github.com/grip-unina/TruFor.git|ae54475df6f41a491d7615100feb19263dec13f7|6cbf0ee35f8c6aef43ac1dea4216893c4cc9613f4c1701cb5b4309560d82fc65"
  "ai-wblots-detector|https://github.com/phillipecardenuto/ai-wblots-detector.git|e9c20d209d257df6668110c40440d8b67d9a92ed|cfd0be93f6d5cbda8feb5b29514c9279a94a9d9341f352f960d2d2b32fa9f9e4"
  "figex2|https://github.com/Huang-AI4Medicine-Lab/FigEx2.git|d95df2078060702486285af80fb30c79d2842bd8|0d98282d23f9d9c4aacb11b00569e0a832f99c8bc75821d076f3a3c935d67e93"
  "exsclaim|https://github.com/MaterialEyes/exsclaim.git|003400ee7486568cd229d3ff012613baa2fa6554|8f3ed8766f37931b5b30efe180cf9c1f9d286929b53603adc4504619a6652b7e"
  "vlm-ensemble-chart|https://github.com/tberkane/vlm-ensemble-chart.git|f6efaa9f2287096b968d3d082fda33a5061fe89f|1dbd32fb31ff32061181b57354d19374d81e9c2ccbf67d1e2bcea0f20ee03d15"
  "skepthical-benchmark|https://github.com/inigozubeldia/skepthical-benchmark.git|c82f204a4bbe580f80bb8b9f77cbb310385dbde6|65b69fd8a26bd96321a8aa897b4efe6b64600bf440ff5411f526fb995e480d28"
  "RegCheck|https://github.com/JamieCummins/RegCheck.git|e1c7ec28e9e3c2357a0f43f0a763e4eddea3b4c5|3ab3083997dfb7cac3e8c557b55bef71468bcdaa9b24d34d997ec62191089d5c"
  "paper-qa|https://github.com/Future-House/paper-qa.git|c692d0dfeac4a0296599f7fe21a253a58b7ac12a|f7437f4e6f3613e99fac1a01d561560c4d480311f59e01105dffb78a3bc9d811"
  "CiteGuard|https://github.com/KathCYM/CiteGuard.git|391aee8bd3204c130c6fd0db2e515a8719db682f|688da4194d81f9799c37d51ee46e4e1ce3c6ade989ed764f654da47ba3f1f0ba"
  "multivers|https://github.com/dwadden/multivers.git|a6ce033f0e17ae38c1f102eae1ee4ca213fbbe2e|67ab061c8d902d6b63da0455820722836bea9536a1a63e550da4db9ecc41a261"
  "black-spatula-project|https://github.com/The-Black-Spatula-Project/black-spatula-project.git|a4e4fd4ff67f0dc00bc5fdf54657680e7a548810|c0826d7438575d1ec2646d8ff555165c211dec119c31002081fe613a1967ce23"
  "PaperCorrectnessCheck|https://github.com/niharshah/PaperCorrectnessCheck.git|e82aba24361acfe2d16f561062b07f47911bad3f|83b20129d79275ff05263114a1add3446fbf89c861670ac32105c2f51b34201c"
  "olmocr|https://github.com/allenai/olmocr.git|f7cfe4c22098b154c76b6ec950d1c0a464eecf8d|9b444d616cbbde9722063f587ebe9b6362594d3608469cba72437517ad97322c"
  "docling|https://github.com/docling-project/docling.git|8020a63ab69d73335a8f2d50ff5a58f24eca3fb4|dbb64a1ed8c4bd935d8b065f5f43f8af237709f07363193bcc5fffbcdc5ff3a8"
  "MinerU|https://github.com/opendatalab/MinerU.git|68cc59a6202a8a925654cc3e1b58207bcff71206|5f1a4426fb641d734db8b5aac097d692af6351f0ce879d52b2eefb1913bf4d02"
  "papermage|https://github.com/allenai/papermage.git|9cd4bb48cbedab45d0f7a455711438f1632abebe|002495e5cf272a654fa61a2575dea6a7d3bfebb7caadd46d316c88c290feaeb7"
  "marker|https://github.com/datalab-to/marker.git|6df46d7a2a352d641f0c79d648ac72582e8fbc2b|1e4d8e00d7e4b8e52ccec04731dc49782402b2e566d0034252231d90c1c7d410"
  "OmniDocBench|https://github.com/opendatalab/OmniDocBench.git|ae0617a6d15daadc7f80ccb26dfee7f25503bca3|7eaf03a261763da323c7ba1f85af8e03523ac0a39a1ee861ace07157e5bfa2ec"
  "table-transformer|https://github.com/microsoft/table-transformer.git|16d124f616109746b7785f03085100f1f6247575|cc39ccb65fd1fb3c694867265461acf619d69d73f81990f64dbeebeab9f93d8b"
  "figverify|https://github.com/Bowen-Sun-0728/figverify.git|0911ee2e777a6a67b5daa57345a510980a82dd8f|a6363ef9b93286407bd9208180736a8d2b534cca81e47308146cae6a5c0c75dd"
  "pdf2plot|https://github.com/adamkucharski/pdf2plot.git|99a8ee1d1e24a0859fea1cd06011280734ab82cb|d52bb78acad5a6b7cf2208615008e1251d1bd369d12743e934c7701b2fcc1940"
  "untwister|https://github.com/altf4/untwister.git|a42b8f8481b80fefc79d020bdf10fb062e76a232|efd7281ff2c57355ea101056c874172f690f34bb2172479994538e68d084b0ef"
  "Python-random-module-cracker|https://github.com/tna0y/Python-random-module-cracker.git|dc94a3cbe203427869d14aa88c5010706a0685ac|7280c8be7339770692d55624d1248ca72b9eeb42fd856b83ccb54facdc1877cd"
  "figure-screen|https://github.com/CHandmer/figure-screen.git|53147c665afad023896003d5913fdffcbb65d77f|4b67dd218da20ba7886f64301e73ccafb3834caabca5906f0fab0a0c0bc8b8fd"
)

verify_one() {
  local name="$1"
  local expected="$2"
  local dir="${QROOT}/${name}"
  if [[ ! -d "${dir}" ]]; then
    echo "MISSING  ${name}"
    return 1
  fi
  if [[ -n "$(find "${dir}" \( -name .git -o -name .DS_Store \) -print -quit)" ]]; then
    echo "DIRTY    ${name} (contains .git or .DS_Store)"
    return 1
  fi
  local actual
  actual="$(python3 - "${dir}" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
h = hashlib.sha256()
for dp, dns, fns in os.walk(root):
    dns.sort()
    fns.sort()
    for d in dns:
        p = os.path.join(dp, d)
        if os.path.islink(p):
            rel = os.path.relpath(p, root).replace(os.sep, "/").encode("utf-8")
            h.update(rel + b"\0L\0" + hashlib.sha256(os.readlink(p).encode("utf-8")).digest())
    for fn in fns:
        p = os.path.join(dp, fn)
        rel = os.path.relpath(p, root).replace(os.sep, "/").encode("utf-8")
        if os.path.islink(p):
            h.update(rel + b"\0L\0" + hashlib.sha256(os.readlink(p).encode("utf-8")).digest())
        else:
            with open(p, "rb") as f:
                h.update(rel + b"\0F\0" + hashlib.sha256(f.read()).digest())
print(h.hexdigest())
PY
)"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "MISMATCH ${name}: expected=${expected} actual=${actual}"
    return 1
  fi
  echo "OK       ${name}"
}

if [[ "${1:-}" == "--verify" ]]; then
  failures=0
  for entry in "${ENTRIES[@]}"; do
    IFS='|' read -r name _url _sha expected <<< "${entry}"
    verify_one "${name}" "${expected}" || failures=$((failures + 1))
  done
  if [[ "${failures}" -gt 0 ]]; then
    echo "Verification failed (${failures} error(s))." >&2
    exit 1
  fi
  echo "All ${#ENTRIES[@]} quarantine trees verified clean and bit-exact."
  exit 0
fi

for entry in "${ENTRIES[@]}"; do
  IFS='|' read -r name url sha expected <<< "${entry}"
  dir="${QROOT}/${name}"
  if [[ -d "${dir}" ]]; then
    echo "EXISTS   ${name} (skipping clone)"
    continue
  fi
  echo "CLONE    ${name} @ ${sha:0:12}"
  GIT_LFS_SKIP_SMUDGE=1 git clone --no-checkout --filter=blob:none "${url}" "${dir}"
  git -C "${dir}" fetch --depth 1 origin "${sha}"
  git -C "${dir}" checkout --detach "${sha}"
  find "${dir}" \( -name .git -o -name .DS_Store \) -exec rm -rf {} +
  verify_one "${name}" "${expected}"
done

echo "Done. Run 'bash scripts/restore_quarantine.sh --verify' to re-check all ${#ENTRIES[@]} trees."
