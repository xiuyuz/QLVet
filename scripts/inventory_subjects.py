"""Inventory candidate subjects for one CWE from upstream QLCoder's data.

    python scripts/inventory_subjects.py [--cwe 22] [--out reports/subject_candidates.csv]

Reads upstream/qlcoder/data/project_info.csv and fix_info.csv, which upstream
adapted from CWE-Bench-Java. Offline and deterministic. Writes one row per
CVE with what we need for selecting and splitting subjects. Grouping by
repository is mechanical; related forks and shared vulnerability origins
still need manual review before the split is fixed (handoff §15).
"""

from __future__ import annotations

import argparse
import csv
import os
import re
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA = REPO_ROOT / "upstream" / "qlcoder" / "data"
FIELDNAMES = [
    "cve_id", "cwe", "repository", "repository_group", "cves_in_repository", "project_slug",
    "github_tag", "buggy_commit", "n_fix_commits", "fix_commits", "n_fix_methods", "n_fix_files",
    "n_methods_without_line_range", "advisory_id",
]


def normalize_cwe(raw: str) -> str:
    m = re.fullmatch(r"\s*CWE-0*(\d+)\s*", raw or "")
    return f"CWE-{m.group(1)}" if m else (raw or "").strip()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cwe", default="22", help="CWE number, e.g. 22")
    ap.add_argument("--out", default=str(REPO_ROOT / "reports" / "subject_candidates.csv"))
    args = ap.parse_args()
    target = f"CWE-{int(args.cwe)}"

    with (DATA / "project_info.csv").open(newline="") as f:
        projects = [r for r in csv.DictReader(f) if normalize_cwe(r["cwe_id"]) == target]

    methods: dict[str, list[dict]] = defaultdict(list)
    with (DATA / "fix_info.csv").open(newline="") as f:
        for r in csv.DictReader(f):
            methods[r["project_slug"]].append(r)

    repo_counts: dict[str, int] = defaultdict(int)
    for p in projects:
        repo_counts[f'{p["github_username"]}/{p["github_repository_name"]}'.lower()] += 1

    rows = []
    for p in sorted(projects, key=lambda r: (r["github_username"].lower(), r["github_repository_name"].lower(), r["cve_id"])):
        repo = f'{p["github_username"]}/{p["github_repository_name"]}'
        fix_rows = methods.get(p["project_slug"], [])
        fix_commits = [c for c in p["fix_commit_ids"].split(";") if c.strip()]
        rows.append({
            "cve_id": p["cve_id"],
            "cwe": normalize_cwe(p["cwe_id"]),
            "repository": repo,
            "repository_group": repo.lower(),
            "cves_in_repository": repo_counts[repo.lower()],
            "project_slug": p["project_slug"],
            "github_tag": p["github_tag"],
            "buggy_commit": p["buggy_commit_id"],
            "n_fix_commits": len(fix_commits),
            "fix_commits": ";".join(fix_commits),
            "n_fix_methods": len(fix_rows),
            "n_fix_files": len({r["file"] for r in fix_rows}),
            "n_methods_without_line_range": sum(1 for r in fix_rows if not (r["method_start"] and r["method_end"])),
            "advisory_id": p["advisory_id"],
        })

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    with tmp.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDNAMES)
        w.writeheader()
        w.writerows(rows)
    os.replace(tmp, out)
    print(f"{len(rows)} {target} CVEs across {len(repo_counts)} repositories -> {out}")


if __name__ == "__main__":
    main()
