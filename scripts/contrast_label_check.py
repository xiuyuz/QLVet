"""Executable check of the contrast classes' construction labels, recorded for the validation report (rule 8).

The check itself is lwt.contrast_labels.check, whose docstring says what it runs and how it decides; this script runs
it on lift runs and writes runs/<RUN>/contrast/label_check.json, with the code it ran.

    python scripts/contrast_label_check.py --run RUN [--run RUN ...]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from lwt.config import REPO_ROOT, LwtPaths
from lwt.contrast import javac_path
from lwt.contrast_labels import check
from lwt.provenance import code_state


def check_run(run_dir: Path, javac: Path) -> dict:
    manifest = json.loads((run_dir / "contrast" / "manifest.json").read_text())
    record = {"run": run_dir.name, "code": code_state(REPO_ROOT), **check(run_dir / "contrast" / "src", manifest, javac)}
    (run_dir / "contrast" / "label_check.json").write_text(json.dumps(record, indent=2))
    return record


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run", action="append", required=True)
    args = ap.parse_args(argv)
    paths = LwtPaths.from_env()
    for run in args.run:
        record = check_run(paths.runs / run, javac_path(paths))
        print(f"## {run}\n\n| Class | Form | Applicable | Label | Operations reached on `../x` (expected) | "
              "Agrees | `../x` escapes | `../dest-evil/x` escapes |\n|---|---|---|---|---|---|---|---|")
        for r in record["classes"]:
            yes = lambda w: "yes" if r[w]["escaped"] else "no"   # noqa: E731
            print(f"| {r['case']} | {r['kind']} | {'yes' if r['applicable'] else 'no'} | {r['label']} | "
                  f"{r['parent']['events']} ({r['expected_events']}) | "
                  f"{'unevaluated' if r['agrees'] is None else 'yes' if r['agrees'] else 'NO'} | "
                  f"{yes('parent')} | {yes('sibling')} |")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
