"""Pin the public NVD record of each extra target outside upstream's benchmark (D-075; review EX-002).

    python scripts/pin_extra_nvd.py CVE [CVE ...]     # writes configs/extra_targets/nvd/<CVE>.json, once per CVE

The frozen corpus holds an NVD record for each of upstream's 60 CWE-22 CVEs (D-025), which QLCoder's Phase 1 prompt
asks for first. A CVE outside upstream's benchmark has none there, so its record is pinned here the same way: the NVD
CVE API 2.0 record, fetched once with a generic client name (no API key), and the document and metadata that
upstream's own scripts/cves_fetcher.py makes of it (its functions, defined from its source; its module imports
upstream's config, which this script does not need), with the embedding of the corpus's pinned model
(corpus-20261111/home). Each run of the target adds this record to its own corpus copy
(lwt.qlcoder_adapter.add_pinned_nvd); the frozen corpus is never written.
"""

from __future__ import annotations

import ast
import json
import sys
import time
import typing
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

from lwt.config import EXTRA_DATA, REPO_ROOT, LwtPaths

FETCHER = REPO_ROOT / "upstream" / "qlcoder" / "scripts" / "cves_fetcher.py"
UPSTREAM_FUNCTIONS = ("parse_cvss_metrics", "parse_cwe_data", "parse_references", "parse_affected_software",
                      "create_cve_metadata")
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CLIENT = "lwt-research-client"            # a generic client name: no personal details in requests
CORPUS = "corpus-20261111"


def upstream_metadata():
    """Upstream's create_cve_metadata, with the parsers it calls, defined from cves_fetcher.py's source."""
    tree = ast.parse(FETCHER.read_text())
    defs = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in UPSTREAM_FUNCTIONS]
    assert sorted(d.name for d in defs) == sorted(UPSTREAM_FUNCTIONS), [d.name for d in defs]
    ns = {"json": json, "time": time, **{n: getattr(typing, n) for n in ("Dict", "List", "Optional")}}
    exec(compile(ast.Module(body=defs, type_ignores=[]), str(FETCHER), "exec"), ns)
    return ns["create_cve_metadata"]


def fetch(cve: str) -> dict:
    """The NVD record of CVE (`vulnerabilities[0].cve`), as upstream's fetch_cve_from_nvd returns it."""
    req = urllib.request.Request(f"{API}?{urllib.parse.urlencode({'cveId': cve})}", headers={"User-Agent": CLIENT})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = json.loads(r.read())
    (vuln,) = data["vulnerabilities"]
    return vuln["cve"]


def embedder(paths: LwtPaths):
    """The corpus's pinned embedding model (the default ONNX MiniLM of Chroma, from the corpus's own home)."""
    from chromadb.utils.embedding_functions.onnx_mini_lm_l6_v2 import ONNXMiniLM_L6_V2
    model = paths.data / "data" / "corpus" / CORPUS / "home" / ".cache" / "chroma" / "onnx_models"
    ONNXMiniLM_L6_V2.DOWNLOAD_PATH = model / ONNXMiniLM_L6_V2.MODEL_NAME
    if not (ONNXMiniLM_L6_V2.DOWNLOAD_PATH / ONNXMiniLM_L6_V2.EXTRACTED_FOLDER_NAME / "model.onnx").exists():
        raise SystemExit(f"the corpus's pinned model is missing under {model}")
    return ONNXMiniLM_L6_V2()


def pin(cve: str, paths: LwtPaths, create_cve_metadata, embed) -> Path:
    out = EXTRA_DATA / "nvd" / f"{cve}.json"
    if out.exists():
        raise SystemExit(f"{out} is pinned already")
    record = fetch(cve)
    metadata = create_cve_metadata(cve, record)
    document = metadata.get("description", cve)          # upstream's populate_chroma_collection
    if not document or document == f"CVE {cve} - Data not available":
        document = cve
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "id": cve, "document": document, "metadata": metadata,
        "embedding": [float(x) for x in embed([document])[0]],
        "pinned": {"at": datetime.now().astimezone().isoformat(timespec="seconds"), "source": API, "client": CLIENT,
                   "upstream_fetcher": str(FETCHER.relative_to(REPO_ROOT)), "embedding_model": f"{CORPUS}/home"},
        "nvd": record}, indent=1) + "\n")
    return out


def main(cves: list[str]) -> int:
    paths = LwtPaths.from_env()
    create_cve_metadata, embed = upstream_metadata(), embedder(paths)
    for i, cve in enumerate(cves):
        if i:
            time.sleep(7)                                   # NVD's public rate: 5 requests in 30 seconds
        print(cve, pin(cve, paths, create_cve_metadata, embed).relative_to(REPO_ROOT), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
