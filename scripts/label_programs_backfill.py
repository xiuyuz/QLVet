"""Backfill, from evidence, the program digests of blind-check receipts written before they were recorded (S6-PL-006).

    python scripts/label_programs_backfill.py [RUN ...]        # default: every checker run on record

A run's receipt (usage.json from lwt.label_check, exit.json from scripts/label_review.sh) that records no `programs`
gets a separate, dated record beside it, programs_backfill_<YYYYMMDD>.json. The receipt is never edited and an
existing backfill record is never replaced; no model is called. Every digest is lwt.label_check.programs' (the
tree_digest of a challenge's tree, links recorded), taken from evidence only:
- "copy", for lwt.label_check's runs: recorded from the checker's copy, the workspace copies the session read
  ($LWT_DATA_ROOT/runs/<run_id>/work/challenges.public.jsonl points at them);
- "inferred", for label_review.sh's runs, which read the trees in place: inferred from the generation record, the
  challenge's current database (its row in <set>.dbs.jsonl; LWT_DB.json's source_digest, the tree digest create_db
  verified when it built the database from the generated tree, and CodeQL's creationTime). A digest is inferred only
  if that database was built before the session started (launch.json) and the tree's digest now equals
  source_digest, so the program was the same from before the check until now.
A challenge without such evidence keeps no digest, with the reason, and stays stale. scripts/label_agreement.py reads
a receipt's own digests, else its latest backfill record, and shows the basis of each.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from lwt.config import LwtPaths
from lwt.label_check import programs
from lwt.provenance import tree_digest

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO / "private_evaluation"


def _json(path: Path) -> dict | None:
    return json.loads(path.read_text()) if path.is_file() else None


def created(db: Path) -> datetime | None:
    """When CodeQL built the database DB (its codeql-database.yml's creationTime)."""
    yml = db / "codeql-database.yml"
    for line in yml.read_text().splitlines() if yml.is_file() else []:
        if line.strip().startswith("creationTime:"):
            return datetime.fromisoformat(line.split(":", 1)[1].strip())
    return None


def from_copy(run: Path, receipt: dict, paths) -> tuple[dict[str, str | None], dict[str, str], str]:
    """The digests of the workspace copies lwt.label_check's session read, and why any is missing."""
    manifest = paths.runs / receipt["run_id"] / "work" / "challenges.public.jsonl"
    if not manifest.is_file():
        return {}, {"*": f"the checker's workspace copy is gone ({manifest.parent})"}, str(manifest)
    shown = programs(manifest)
    return shown, {cid: "its copy is gone" for cid, d in shown.items() if d is None}, str(manifest)


def inferred(run: Path, launch: dict, paths) -> tuple[dict[str, str | None], dict[str, str], str]:
    """The digests label_review.sh's session was shown, inferred from each challenge's generation record."""
    name = run.parent.name                                   # the set: a CVE's challenges or its twins
    started = datetime.fromisoformat(launch["started"])
    work = Path(launch["work"]) / "challenges.public.jsonl"  # the manifest the session was given
    manifest = work if work.is_file() else paths.data / "data" / "challenges" / f"{name}.public.jsonl"
    dbs_path = paths.data / "data" / "challenges" / f"{name}.dbs.jsonl"
    dbs = {r["challenge_id"]: r for r in map(json.loads, dbs_path.read_text().splitlines() if dbs_path.is_file()
                                              else [])}
    shown, why = {}, {}
    for line in manifest.read_text().splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        cid, src = row["challenge_id"], Path(row.get("source") or "")
        db = Path(dbs[cid]["db"]) if (dbs.get(cid) or {}).get("db") else None
        meta = _json(db.parent / "LWT_DB.json") if db else None
        built = created(db) if db else None
        shown[cid] = None
        if meta is None:
            why[cid] = "no generation record (no database, or its record is gone)"
        elif built is None:
            why[cid] = "its database records no creation time"
        elif built >= started:
            why[cid] = f"its database was built after the check started ({built.isoformat(timespec='seconds')})"
        elif not src.is_dir():
            why[cid] = "its tree is gone"
        elif (digest := tree_digest(src, symlinks="record")) != meta["spec"]["source_digest"]:
            why[cid] = "its tree changed since its database was built"
        else:
            shown[cid] = digest
    return shown, why, f"{manifest}; {dbs_path}"


def backfill(run: Path, paths, today: datetime) -> dict | None:
    """RUN's backfill record, written beside its receipt, or None when its receipt records its programs, it has no
    receipt, or a record of TODAY's date exists."""
    usage, exit_, launch = (_json(run / n) for n in ("usage.json", "exit.json", "launch.json"))
    receipt = usage if usage is not None else exit_
    out = run / f"programs_backfill_{today:%Y%m%d}.json"
    if receipt is None or receipt.get("programs") is not None or out.exists():
        return None
    if usage is not None:
        shown, why, evidence = from_copy(run, usage, paths)
        basis, method = "copy", "recorded from the checker's copy: lwt.label_check.programs over its workspace copies"
    else:
        shown, why, evidence = inferred(run, launch, paths)
        basis, method = ("inferred", "inferred from the generation record: the database built from the tree before "
                                     "the check, whose source_digest the tree still has")
    record = {"written": today.isoformat(timespec="seconds"), "receipt": "usage.json" if usage else "exit.json",
              "basis": basis, "method": method, "evidence": evidence,
              "check_started": (usage or launch or {}).get("started"), "programs": shown, "stale": why}
    with out.open("x") as f:                                 # written once, beside the untouched receipt
        f.write(json.dumps(record, indent=2) + "\n")
    return record


def main(argv: list[str] | None = None, root: Path = ROOT, paths=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("runs", nargs="*", type=Path, help="checker run folders (default: every one under ROOT)")
    args = ap.parse_args(argv)
    paths = paths or LwtPaths.from_env()
    today = datetime.now().astimezone()
    for run in args.runs or sorted(p for p in root.glob("*-blind/*/*") if p.is_dir()):
        record = backfill(run, paths, today)
        if record is None:
            print(f"{run}: nothing to backfill (its receipt records its programs, it has none, or a record of today "
                  "exists)")
            continue
        counted = sorted(c for c, d in record["programs"].items() if d)
        print(f"{run}: {record['basis']}: {len(counted)} of {len(record['programs'])} programs"
              + (f"; stale: {'; '.join(f'{c}: {w}' for c, w in sorted(record['stale'].items()))}"
                 if record["stale"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
