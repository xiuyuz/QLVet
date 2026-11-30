"""Protocol A: run a QLCoder-accepted query, frozen, on its subject's challenges.

    python scripts/protocol_a.py RUN_ID [RUN_ID ...]

For each QLCoder run (runs/<RUN_ID>/run_summary.json) with an accepted query:
- freeze the query: copy it, the .qll libraries next to it and the qlpack into
  $LWT_DATA_ROOT/data/frozen/<RUN_ID>/ (never edited afterwards);
- run it on the subject's reference pair (a sanity check: accepted means
  positive on vulnerable, negative on fixed) and on every challenge database;
- join the predictions with the private labels and write
  reports/protocol_a/<RUN_ID>.csv plus a per-family summary on stdout.

Labels are pending the user's review, so these are development numbers, not
accuracy claims (AGENTS.md rule 8).
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

from lwt.challenges import ESCAPES, SUBJECTS
from lwt.codeql_runner import CodeQLRunner
from lwt.config import REPO_ROOT, LwtPaths
from lwt.protocol_a import load_db, predict
from lwt.qlfiles import freeze_query, frozen_query


def freeze(paths: LwtPaths, run_id: str, summary: dict) -> Path:
    out = paths.data / "data" / "frozen" / run_id
    if not out.exists():                                         # frozen once, never edited afterwards
        return freeze_query(Path(summary["final_query"]), out)   # with its pack's layout (review S2-004)
    return frozen_query(out)


def main(run_ids: list[str]) -> int:
    paths = LwtPaths.from_env()
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
    out_dir = REPO_ROOT / "reports" / "protocol_a"
    out_dir.mkdir(parents=True, exist_ok=True)
    for run_id in run_ids:
        summary = json.loads((paths.runs / run_id / "run_summary.json").read_text())
        if not summary.get("accepted"):
            print(f"{run_id}: no accepted query; skipped")
            continue
        cve, query = summary["cve"], freeze(paths, run_id, summary)
        root = paths.data / "data" / "challenges"
        challenges = {r["challenge_id"]: r for r in map(json.loads, (root / f"{cve}.public.jsonl").read_text().splitlines())}
        dbs = {r["challenge_id"]: r for r in map(json.loads, (root / f"{cve}.dbs.jsonl").read_text().splitlines())}
        with (REPO_ROOT / "private_evaluation" / f"{cve}.labels.csv").open() as f:
            labels = {r["challenge_id"]: r for r in csv.DictReader(f)}
        manifest = json.loads((paths.data / "data" / "subjects" / "manifests" / f"{cve}.json").read_text())
        rows, spec = [], SUBJECTS[cve]
        for version in ("vulnerable", "fixed"):                 # the reference pair itself, under the same two rules
            src = paths.data / "data" / "subjects" / "src" / cve / version
            ref = {"challenge_id": f"reference-{version}", "source": str(src),
                   "target_methods": [f"{spec.file}::{spec.method}"], "sink_methods": list(spec.sink_methods)}
            p = predict(runner, query, ref, load_db(Path(manifest[f"{version}_db"])))
            escapes = ESCAPES["VULN"] if version == "vulnerable" else spec.reference_escapes
            rows.append({**p, "base": version, "family": "reference", "escapes": ";".join(sorted(escapes)),
                         "label_cve": "vulnerable" if "parent" in escapes else "target_negative",
                         "label_strict": "vulnerable" if escapes else "target_negative", "label_status": "reference"})
        for cid, ch in challenges.items():
            if dbs.get(cid, {}).get("db") is None:
                rows.append({"challenge_id": cid, "error_kind": dbs.get(cid, {}).get("error_kind", "build"), "positive": None})
            else:
                rows.append(predict(runner, query, ch, load_db(Path(dbs[cid]["db"]))))
            lab = labels[cid]
            rows[-1].update({k: lab[k] for k in ("base", "family", "escapes", "label_cve", "label_strict", "label_status")})
        fields = ["challenge_id", "base", "family", "escapes", "label_cve", "label_strict", "label_status", "positive",
                  "positive_with_sink", "alerts_in_target", "alerts_at_sink", "alerts_elsewhere", "error_kind",
                  "result_key", "query"]
        with (out_dir / f"{run_id}.csv").open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            w.writerows(rows)
        print(f"== {run_id} ({cve}, {summary['model']})")
        for r in rows:
            pred = "ERROR" if r.get("positive") is None else ("flagged" if r["positive"] else "not flagged") + (
                "" if r["positive"] == r["positive_with_sink"] else " (flagged at the sink)")
            print(f"  {r.get('base', ''):10s} {r.get('family', ''):9s} cve={r.get('label_cve', ''):15s} "
                  f"strict={r.get('label_strict', ''):15s} -> {pred}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
