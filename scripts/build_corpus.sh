#!/usr/bin/env bash
# Build the frozen retrieval corpus that QLCoder runs read (audit §5; D-021).
#
#   scripts/build_corpus.sh [NAME]
#
# Runs upstream QLCoder's own fetchers (CodeQL docs and local qlpack queries,
# MITRE CWE catalogue, NVD records for the candidate CVEs) from a disposable
# copy of upstream/qlcoder, so the pristine tree is never written. Chroma runs
# in persistent mode under $LWT_DATA_ROOT/data/corpus/NAME/chroma; HOME points
# into the build directory, so the default embedding model is downloaded
# there too. Network: codeql.github.com, cwe.mitre.org, services.nvd.nist.gov,
# and Chroma's embedding-model download. No model calls. A manifest records
# collections, document counts and digests. Every run later gets a private
# copy of this corpus, so no state crosses between runs.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/env.sh
source "$REPO/scripts/env.sh"

NAME="${1:-corpus-$(date +%Y%m%d)}"
OUT="$LWT_DATA_ROOT/data/corpus/$NAME"
WORK="$OUT.build"
[ ! -e "$OUT" ] || { echo "corpus $OUT already exists" >&2; exit 2; }
rm -rf "$WORK" && mkdir -p "$WORK/home"
cp -r "$REPO/upstream/qlcoder" "$WORK/qlcoder"
# Upstream fetches cwec_latest, now CWE 5.0, whose XML namespace its parser
# does not know (0 entries). Pin CWE 4.18 (2025-09-09), the release current at
# the D-007 cutoff, in the disposable copy only.
CWE_RELEASE=4.18
sed -i "s#cwec_latest.xml.zip\"#cwec_v$CWE_RELEASE.xml.zip\"#" "$WORK/qlcoder/scripts/cwe_fetcher.py"
grep -q "cwec_v$CWE_RELEASE.xml.zip" "$WORK/qlcoder/scripts/cwe_fetcher.py"
# cves_fetcher.py fetches one NVD record per cves/CVE-* directory.
tail -n +2 "$REPO/reports/subject_candidates.csv" | cut -d, -f1 | while read -r cve; do
  mkdir -p "$WORK/qlcoder/cves/$cve"
done

export HOME="$WORK/home"
export CHROMA_DB_PATH="$WORK/chroma"
unset CHROMA_HOST
export SECURITY_QLPACK_PATH="$CODEQL_HOME/qlpacks/codeql/java-queries/1.6.1/Security/CWE"
export LIBRARY_QLPACK_PATH="$CODEQL_HOME/qlpacks/codeql/java-all/7.4.0/semmle/code/java"
export ANONYMIZED_TELEMETRY=False PYTHONDONTWRITEBYTECODE=1

cd "$WORK/qlcoder"
echo "[corpus] codeql docs + local queries"; python scripts/codeql_docs_fetcher.py > "$WORK/docs.log" 2>&1
echo "[corpus] cwe";                         python scripts/cwe_fetcher.py > "$WORK/cwe.log" 2>&1
echo "[corpus] nvd";                         python scripts/cves_fetcher.py > "$WORK/nvd.log" 2>&1

python - "$WORK" "$CWE_RELEASE" <<'EOF'
import datetime, hashlib, json, sys
from pathlib import Path
import chromadb
work = Path(sys.argv[1])
client = chromadb.PersistentClient(path=str(work / "chroma"))
cols = {}
for c in client.list_collections():
    col = client.get_collection(c.name)
    got = col.get(include=["documents"])
    h = hashlib.sha256()
    for i, d in sorted(zip(got["ids"], got["documents"])):
        h.update(i.encode()); h.update(b"\0"); h.update((d or "").encode()); h.update(b"\n")
    cols[c.name] = {"documents": len(got["ids"]), "content_sha256": h.hexdigest()}
models = sorted(p for p in (work / "home" / ".cache" / "chroma").rglob("*") if p.is_file())
manifest = {"collections": cols, "cwe_release": sys.argv[2], "built": datetime.date.today().isoformat(),
            "embedding_model_files": {str(p.relative_to(work / "home")): hashlib.sha256(p.read_bytes()).hexdigest() for p in models}}
(work / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True))
print(json.dumps({k: v["documents"] for k, v in cols.items()}))
empty = [k for k, v in cols.items() if not v["documents"]]
if empty:
    sys.exit(f"empty collections: {empty}")
EOF
mv "$WORK" "$OUT"
echo "corpus ready: $OUT"
