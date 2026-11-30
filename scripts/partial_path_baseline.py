"""The standard baseline's missing query: CodeQL's partial path traversal checks (CWE-023) on the development cases.

    python scripts/partial_path_baseline.py CVE [CVE ...]

`java/partial-path-traversal` and `java/partial-path-traversal-from-remote` (java-queries 1.6.1, pinned) run on each
case of each CVE: the reference pair, the probes and the labelled variants (lwt.refine_run.load_cases). Each verdict
uses QLCoder's rule, as for every other query (an alert in a target method; lwt.protocol_a). The first query reports
the check itself, not the write, so it complements the path queries rather than replacing them. Labels (D-064):
`label_cve` on all cases (primary) and `label_strict` (secondary), a reference version taking its unchanged rebuild's
(lwt.memory_run.case_labels); the CSV also allows D-043's agreed-label view. Writes
reports/baselines/standard_partial_path_traversal.csv (not reports/protocol_a/, whose CSVs Gate B reads as per-run
inputs) and prints the counts.
Only CodeQL runs. Development data, not accuracy claims (AGENTS.md rule 8).
"""

from __future__ import annotations

import csv
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from lwt.codeql_runner import CodeQLRunner
from lwt.config import REPO_ROOT, LwtPaths
from lwt.memory_run import case_labels
from lwt.process import cve_lock
from lwt.refine_run import case_row, load_cases

QUERIES = ("PartialPathTraversal.ql", "PartialPathTraversalFromRemote.ql")


def main(cves: list[str]) -> int:
    paths = LwtPaths.from_env()
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
    qdir = runner.codeql_home / "qlpacks/codeql/java-queries/1.6.1/Security/CWE/CWE-023"
    rows = []
    for cve in cves:
        with cve_lock(cve, paths.data):
            cases = [c for group in load_cases(paths, runner, cve) for c in group]
            jobs = [(q, c) for q in QUERIES for c in cases]
            with ThreadPoolExecutor(8) as pool:
                results = list(pool.map(lambda j: case_row(runner, qdir / j[0], j[1]), jobs))
        for (q, c), r in zip(jobs, results):
            cve_label, strict = case_labels(c, cases)
            rows.append({"cve": cve, "case_id": c.case_id, "kind": c.kind,
                         "family": (c.row or {}).get("family", ""), "base": (c.row or {}).get("base", ""),
                         "label_cve": cve_label, "label_strict": strict, "query": q,
                         "positive": r.get("positive"), "positive_with_sink": r.get("positive_with_sink"),
                         "alerts_in_target": r.get("alerts_in_target"), "alerts_elsewhere": r.get("alerts_elsewhere"),
                         "error_kind": r.get("error_kind")})
    out = REPO_ROOT / "reports" / "baselines" / "standard_partial_path_traversal.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    counts = Counter((r["cve"], r["query"], label, r[label], r["positive"]) for r in rows
                     for label in ("label_cve", "label_strict"))
    for key, n in sorted(counts.items(), key=str):
        print(*key, n, sep="\t")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
