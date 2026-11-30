"""Hand-written lifts of the construction subjects' fixes, recorded as lift runs (review S6-C13; no model call).

Each tests/contrast_lifts/<CVE>[-<control>].java follows its CVE's fix method as the fixed version has it. This script
copies it into a new run, runs/c-<NAME>-hand-<stamp>/fixture/BaseFixture.java, beside a lift_summary.json that
records the fix from public inputs only (the CVE diff and upstream's fix methods, `fix_record(public_only=True)`),
as the library's lifts do. The usual commands then expand, build and score the run:

    python scripts/contrast_hand_lifts.py [--name NAME ...]      prints each run id
    python -m lwt.contrast expand --run RUN
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from datetime import datetime
from pathlib import Path

from lwt.config import REPO_ROOT, LwtPaths
from lwt.contrast import FixtureError, fix_record, parse
from lwt.provenance import code_state, file_sha256

LIFTS = REPO_ROOT / "tests" / "contrast_lifts"


def record(path: Path, paths: LwtPaths, stamp: str) -> str:
    cve = re.match(r"CVE-\d+-\d+", path.name).group(0)
    run_id = f"c-{path.stem}-hand-{stamp}"
    run_dir = paths.runs / run_id
    (run_dir / "fixture").mkdir(parents=True)                   # a new run, never an old one
    fixture = run_dir / "fixture" / "BaseFixture.java"
    shutil.copy2(path, fixture)
    diff = paths.data / "data" / "subjects" / "src" / cve / "fix.cve.diff"
    fix = fix_record(paths, cve, public_only=True)
    try:
        parse(fixture.read_text())
        error = None
    except FixtureError as e:
        error = str(e)
    summary = {"run_id": run_id, "cve": cve, "hand_written": str(path.relative_to(REPO_ROOT)), "model": None,
               "provenance": {"code": code_state(REPO_ROOT), "diff": {"path": str(diff), "sha256": file_sha256(diff)},
                              "methods": [m["where"] for m in fix["methods"]], "public_only": True, "fix": fix},
               "fixture": str(fixture), "fixture_sha256": file_sha256(fixture), "fixture_error": error}
    (run_dir / "lift_summary.json").write_text(json.dumps(summary, indent=2))
    return run_id


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--name", action="append", help="a lift's file name without .java (default: all)")
    args = ap.parse_args(argv)
    paths = LwtPaths.from_env()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    for path in sorted(LIFTS.glob("*.java")):
        if args.name is None or path.stem in args.name:
            print(record(path, paths, stamp))
    return 0


if __name__ == "__main__":
    sys.exit(main())
