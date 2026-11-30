"""Condition S scored like QLCoder's acceptance (method level), for every prepared subject.

    python scripts/condition_s.py > reports/condition_s.csv

The standard CWE-22 queries (TaintedPath, ZipSlip) run on both versions of each
subject. Upstream's accepted rule, applied to their combined alerts: some
alert lies in a fix method of the vulnerable version, and none does in the
fixed version. Fix methods come from upstream's data/fix_info.csv (main
sources only; a method missing from one version is skipped there), keyed like
upstream's by file, class and method name, so every overload in the class
counts. Matching is lwt.protocol_a's: an alert's location or code-flow step
inside the method.
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

from lwt.codeql_runner import CodeQLError, CodeQLRunner
from lwt.config import LwtPaths
from lwt.protocol_a import classify, fix_methods, load_db, present_methods, target_spans

S_QUERIES = ("TaintedPath.ql", "ZipSlip.ql")


def main() -> int:
    paths = LwtPaths.from_env()
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
    qdir = runner.codeql_home / "qlpacks/codeql/java-queries/1.6.1/Security/CWE/CWE-022"
    w = csv.writer(sys.stdout)
    w.writerow(["cve", "fix_methods", "vuln_alerts", "vuln_in_target", "fixed_alerts", "fixed_in_target", "accepted", "error"])
    for m in sorted((paths.data / "data/subjects/manifests").glob("*.json")):
        manifest = json.loads(m.read_text())
        cve, targets = manifest["cve"], fix_methods(manifest["cve"])
        counts, error = {}, ""
        for version in ("vulnerable", "fixed"):
            src = paths.data / "data/subjects/src" / cve / version
            spans = target_spans(src, present_methods(src, targets))
            total = hit = 0
            for q in S_QUERIES:
                try:
                    c = classify(runner.analyze(load_db(Path(manifest[f"{version}_db"])), qdir / q).sarif_path, spans)
                except CodeQLError as e:
                    error = f"{version} {q}: {e.kind.value}"
                    continue
                total += c["alerts_in_target"] + c["alerts_elsewhere"]
                hit += c["alerts_in_target"]
            counts[version] = (total, hit)
        accepted = "" if error else ("yes" if counts["vulnerable"][1] > 0 and counts["fixed"][1] == 0 else "no")
        w.writerow([cve, ";".join(targets), *counts["vulnerable"], *counts["fixed"], accepted, error])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
