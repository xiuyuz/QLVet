"""Calibration tables from the logs (AGENTS.md rule 9).

    python scripts/calibration_report.py

Plumbing rows of runs listed as excluded in reports/calibration/README.md
(harness defects, not model behaviour) are left out.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import defaultdict
from pathlib import Path

from lwt.config import LwtPaths

CAL = Path(__file__).resolve().parents[1] / "reports" / "calibration"


def excluded_prefixes(cal: Path = CAL) -> list[str]:
    readme = (cal / "README.md").read_text()
    section = readme.split("## Rows excluded", 1)[1] if "## Rows excluded" in readme else ""
    return re.findall(r"`(cal-[^`]+)`", section)


def excluded_runs(cal: Path = CAL) -> set[str]:
    readme = (cal / "README.md").read_text()
    section = readme.split("## QLCoder runs excluded", 1)[1] if "## QLCoder runs excluded" in readme else ""
    return set(re.findall(r"`(q-[^`]+|smoke-[^`]+)`", section))


def latest_plumbing(rows: list[dict], skip: list[str]) -> dict[tuple[str, str], dict]:
    """The last valid row per model and exercise: rows of runs whose id starts with a prefix in SKIP are left out."""
    latest: dict[tuple[str, str], dict] = {}
    for r in rows:
        if not any(r["run_id"].startswith(p) for p in skip):
            latest[(r["model"], r["exercise"])] = r
    return latest


def accepted_per_model(runs: list[dict], invalid: set[str]) -> dict[str, list[bool]]:
    """Each model's valid QLCoder runs (those not in INVALID), as their acceptance."""
    per_model = defaultdict(list)
    for r in runs:
        if r["run_id"] not in invalid:
            per_model[r["model"]].append(r["accepted"])
    return per_model


def jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def main() -> int:
    print(report(CAL, sqlite3.connect(f"file:{LwtPaths.from_env().ledger}?mode=ro", uri=True)), end="")
    return 0


def report(cal: Path, db: sqlite3.Connection) -> str:
    """The calibration tables from CAL's logs and the ledger DB (reports/calibration/summary.md)."""
    out = []
    print = out.append                                     # noqa: A001 (the lines, as main prints them)
    latest = latest_plumbing(jsonl(cal / "plumbing.jsonl"), excluded_prefixes(cal))
    print("### Plumbing pack (latest valid run per model)\n")
    print("| Model | E0 MCP round trip | E1 syntactic query | E2 taint query |")
    print("|---|---|---|---|")
    for model in sorted({m for m, _ in latest}):
        cells = []
        for ex in ("E0", "E1", "E2"):
            r = latest.get((model, ex))
            cells.append("—" if r is None else f"{'pass' if r['passed'] else 'fail'} ({r['duration_s']:.0f} s)")
        print(f"| {model} | " + " | ".join(cells) + " |")
    runs = jsonl(cal / "qlcoder_runs.jsonl")

    def usage(run_id: str) -> tuple[int, int, int]:
        """Agent invocations, tokens including cache reads, and output tokens of one run."""
        n, total, out = db.execute(
            "SELECT COUNT(*), SUM(COALESCE(input_tokens,0)+COALESCE(cache_read_tokens,0)+COALESCE(cache_write_tokens,0)"
            "+COALESCE(output_tokens,0)), SUM(COALESCE(output_tokens,0)) FROM invocations WHERE run_id=?",
            (run_id,)).fetchone()
        return n, total or 0, out or 0

    print("\n### QLCoder developmental runs\n")
    print("| Run | CVE | Model | Accepted | At iteration | Iterations used | Agent calls | Tokens (all / output) "
          "| Wall time | Notes |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    invalid = excluded_runs(cal)
    for r in runs:
        wall = f"{r['wall_s'] / 60:.0f} min" if r.get("wall_s") else "—"
        notes = r.get("note") or ("; ".join(r.get("invocation_errors") or []) or "")
        if r["run_id"] in invalid:
            notes = "**excluded** (see reports/calibration/README.md)"
        n, total, output = usage(r["run_id"])
        print(f"| {r['run_id']} | {r['cve']} | {r['model']} | {'yes' if r['accepted'] else 'no'} | "
              f"{r.get('accepted_iteration') or '—'} | {r['iterations']} | {n} | {total:,} / {output:,} | {wall} "
              f"| {notes} |")
    per_model = accepted_per_model(runs, invalid)
    print("\nAccepted / valid runs: " + ", ".join(f"{m} {sum(v)}/{len(v)}" for m, v in sorted(per_model.items())))
    return "".join(line + "\n" for line in out)


if __name__ == "__main__":
    raise SystemExit(main())
