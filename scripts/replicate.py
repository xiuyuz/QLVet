"""Replication runs of adapted QLCoder, several at a time (reports/replication/README.md, D-040).

    python scripts/replicate.py --models claude-code:claude-sonnet-4-5-20250929,claude-code:claude-sonnet-5-5,codex:gpt-6.1-sol \
        --claude 3 --codex 3 CVE ...

One run per (model, CVE), as in calibration (`lwt.qlcoder_adapter`, condition Q) but given the CVE diff
(fix.cve.diff, D-041). A job waits until its subject's manifest exists (databases built), so it can start while
subjects are still being prepared. Each worker takes the first queued job whose databases are built and whose CVE
no other run of this script is using: runs link the shared cached databases, and upstream cleans and queries them
in place. A run also holds its CVE's lock (lwt.process.cve_lock, D-047), so other commands on the subject, such
as memory construction, wait for it and it for them.
Jobs already recorded in reports/replication/qlcoder_runs.jsonl are skipped. One row per run is appended there.
`--stage` and `--out` name another ledger stage and rows file, for runs at the replication's settings outside the
replication (D-085's fresh hosts); their defaults are the replication's own, which change nothing for it.

A second driver can run beside one that is still going: `--after MODEL,...` names the models the other driver runs,
and a CVE waits until all of them have a row for it, so the two drivers never use one CVE's databases at once (D-050).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from lwt.process import cve_lock

REPO = Path(__file__).resolve().parents[1]
DATA = Path(os.environ.get("LWT_DATA_ROOT", Path.home() / "qlvet-data"))
CORPUS = DATA / "data/corpus/corpus-20261111"
OUT = REPO / "reports/replication/qlcoder_runs.jsonl"
STAGE = "replication"    # the ledger's stage; OUT and STAGE are --out and --stage
_write = threading.Lock()
_sched = threading.Lock()
_busy: set[str] = set()
_after: list[str] = []   # models another driver runs; a CVE waits until they have all finished it


def done() -> set[tuple[str, str]]:
    if not OUT.exists():
        return set()
    return {(r["model"], r["cve"]) for r in map(json.loads, OUT.read_text().splitlines()) if r.get("cve")}


def manifest(cve: str) -> Path:
    return DATA / "data/subjects/manifests" / f"{cve}.json"


def worker(jobs: list[tuple[str, str, str]]) -> None:
    """Run jobs from the shared queue until it is empty."""
    while True:
        with _sched:
            if not jobs:
                return
            finished = done() if _after else set()
            job = next((j for j in jobs if j[2] not in _busy and manifest(j[2]).exists()
                        and all((m, j[2]) in finished for m in _after)), None)
            if job:
                jobs.remove(job)
                _busy.add(job[2])
        if job is None:
            time.sleep(30)
            continue
        try:
            run(*job, json.loads(manifest(job[2]).read_text()))
        finally:
            with _sched:
                _busy.discard(job[2])


def run(harness: str, model: str, cve: str, m: dict) -> dict:
    with cve_lock(cve, DATA) as held:
        run_id = f"q-{cve}-{model}-{datetime.datetime.now():%Y%m%d-%H%M%S}"
        start = time.time()
        with open(DATA / "runs" / f"{run_id}.log", "w") as log:
            rc = subprocess.run([sys.executable, "-m", "lwt.qlcoder_adapter", "--run-id", run_id, "--cve", cve,
                                 "--harness", harness, "--model", model, "--vuln-db", m["vulnerable_db"],
                                 "--fixed-db", m["fixed_db"],
                                 "--diff", str(DATA / "data/subjects/src" / cve / "fix.cve.diff"),
                                 "--corpus", str(CORPUS), "--condition", "Q", "--stage", STAGE],
                                env={**os.environ, **held}, stdout=log, stderr=subprocess.STDOUT).returncode
    p = DATA / "runs" / run_id / "run_summary.json"
    s = json.loads(p.read_text()) if p.exists() else {}
    row = {"run_id": run_id, "rc": rc, "wall_s": int(time.time() - start), "cve": cve, "harness": harness,
           "model": model, "diff": "fix.cve.diff", "accepted": s.get("accepted"), "accepted_iteration": s.get("accepted_iteration"),
           "iterations": len(s.get("iterations") or []), "error_kind": s.get("error_kind"),
           "upstream_error": s.get("upstream_error"),
           "invocation_errors": [i["error_kind"] for i in s.get("invocations") or [] if i.get("error_kind")]}
    with _write, OUT.open("a") as f:
        f.write(json.dumps(row) + "\n")
    print(json.dumps(row), flush=True)
    return row


def main() -> int:
    global OUT, STAGE
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", required=True, help="comma-separated HARNESS:MODEL")
    ap.add_argument("--claude", type=int, default=3)
    ap.add_argument("--codex", type=int, default=3)
    ap.add_argument("--after", default="", help="comma-separated models another running driver handles")
    ap.add_argument("--stage", default=STAGE, help="the runs' ledger stage (default: the replication's)")
    ap.add_argument("--out", type=Path, default=OUT, help="the rows file (default: the replication's)")
    ap.add_argument("cves", nargs="+")
    a = ap.parse_args()
    OUT, STAGE = a.out, a.stage
    OUT.parent.mkdir(parents=True, exist_ok=True)   # a first launch into a new folder still records its rows
    _after.extend(m for m in a.after.split(",") if m)
    seen = done()
    queues: dict[str, list[tuple[str, str, str]]] = {"claude-code": [], "codex": []}
    for spec in a.models.split(","):          # model-major: one model's sweep first, then the next
        harness, model = spec.split(":")
        queues[harness] += [(harness, model, c) for c in a.cves if (model, c) not in seen]
    threads = [threading.Thread(target=worker, args=(queues[h],)) for h, n in (("claude-code", a.claude),
                                                                               ("codex", a.codex)) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return 0


if __name__ == "__main__":
    sys.exit(main())
