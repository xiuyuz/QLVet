"""Replication results against the paper, per model and per CVE (reports/replication/README.md, D-040).

    python scripts/replication_table.py [--rows N] [--md reports/replication/results.md]

Reads reports/replication/qlcoder_runs.jsonl (the last row per model and CVE counts; `--rows N` uses only the
log's first N rows, to reproduce a snapshot: the log is append-only) and the paper's per-CVE outcomes in
upstream/qlcoder/iclr-2026-results/QLCoder.csv. The 40 CVEs are the paper's CWE-22 CVEs minus the 8 held back
(D-040). Counts are out of 40 (the pass rule; a CVE without a row counts as not accepted) and without the three
CVEs reported separately (D-053). Subjects whose databases have no resolved dependencies are marked (D-056).
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RUNS = REPO / "reports/replication/qlcoder_runs.jsonl"
PAPER = REPO / "upstream/qlcoder/iclr-2026-results/QLCoder.csv"
SUBJECTS = REPO / "reports/subjects.csv"
HELD_BACK = {"CVE-2020-35460", "CVE-2022-26049", "CVE-2025-0851",                       # course holdout
             "CVE-2018-11762", "CVE-2018-12036", "CVE-2022-25842", "CVE-2022-31195", "CVE-2022-32287"}  # paper holdout
SEPARATE = {"CVE-2021-29425", "CVE-2022-34662", "CVE-2025-53622"}                        # README, D-053
MODELS = ["claude-sonnet-4-5-20250929", "claude-sonnet-5-5", "gpt-6.1-sol", "gpt-6-luna", "claude-haiku-4-5-20251001"]
SHORT = {"claude-sonnet-4-5-20250929": "Sonnet 4.5", "claude-sonnet-5-5": "Sonnet 5.5", "gpt-6.1-sol": "gpt-6.1-sol",
         "gpt-6-luna": "gpt-6-luna", "claude-haiku-4-5-20251001": "Haiku 4.5"}


def load(rows: int | None = None, repo: Path = REPO, subjects: list[dict] | None = None
         ) -> tuple[dict[str, bool], dict[tuple[str, str], dict], set[str]]:
    """The paper's outcomes on the 40 CVEs, the runs (the last row per model and CVE) and the subjects without
    resolved dependencies, from the checkout REPO; those from SUBJECTS (subjects.csv's rows) when given, so that a
    caller regenerating reports/subjects.csv never reads it (lwt.evaluate; review S7-004)."""
    paper = {r["CVE ID"]: r["Success"] == "TRUE" for r in csv.DictReader((repo / PAPER.relative_to(REPO)).open(newline=""))
             if r["CWE ID"] == "CWE-022" and r["CVE ID"] not in HELD_BACK}
    runs = {}
    for r in map(json.loads, (repo / RUNS.relative_to(REPO)).read_text().splitlines()[:rows]):
        runs[(r["model"], r["cve"])] = r
    if subjects is None:
        subjects = list(csv.DictReader((repo / SUBJECTS.relative_to(REPO)).open(newline="")))
    no_deps = {r["cve"] for r in subjects if "failed" in (r["vulnerable_deps_status"], r["fixed_deps_status"])}
    return paper, runs, no_deps


def model_counts(paper: dict[str, bool], runs: dict[tuple[str, str], dict], m: str) -> dict | None:
    """Model M against the paper: CVEs run and accepted, the same without the three reported separately, and per CVE
    run, where both, only the paper, only M or neither succeeded. None if M has no run."""
    cves = sorted(paper)
    core = [c for c in cves if c not in SEPARATE]
    ran = [c for c in cves if (m, c) in runs]
    if not ran:
        return None
    ok = {c for c in ran if runs[(m, c)].get("accepted")}
    both = sum(c in ok and paper[c] for c in ran)
    only_p = sum(c not in ok and paper[c] for c in ran)
    only_o = sum(c in ok and not paper[c] for c in ran)
    core_ran = [c for c in ran if c in core]
    return {"runs": len(ran), "accepted": len(ok), "accepted_cves": sorted(ok), "core_accepted": len(ok & set(core)),
            "core_ran": len(core_ran), "paper_core": sum(paper[c] for c in core_ran), "both": both,
            "only_paper": only_p, "only_ours": only_o, "neither": len(ran) - both - only_p - only_o}


def tables(paper: dict[str, bool], runs: dict[tuple[str, str], dict], no_deps: set[str]) -> str:
    cves = sorted(paper)
    core = [c for c in cves if c not in SEPARATE]
    out = [f"Paper (Sonnet 4): {sum(paper[c] for c in cves)}/{len(cves)}; "
           f"{sum(paper[c] for c in core)}/{len(core)} without the three reported separately.", "",
           "| Model | Runs | Accepted (of 40) | Without the 3 reported separately | Both | Only paper | Only ours | Neither |",
           "|---|---|---|---|---|---|---|---|"]
    for m in MODELS:
        if (n := model_counts(paper, runs, m)) is None:
            continue
        out.append(f"| {SHORT[m]} | {n['runs']} | {n['accepted']} | {n['core_accepted']} of {n['core_ran']} run "
                   f"(paper {n['paper_core']}) | {n['both']} | {n['only_paper']} | {n['only_ours']} "
                   f"| {n['neither']} |")
    out += ["", "Agreement columns count only CVEs the model has run. Accepted = upstream's test with both evaluations run (D-031).",
            "", "| CVE | Paper | " + " | ".join(SHORT[m] for m in MODELS) + " | Note |",
            "|---|---|" + "---|" * len(MODELS) + "---|"]
    for c in cves:
        cells = []
        for m in MODELS:
            r = runs.get((m, c))
            cells.append("–" if r is None else ("yes" if r.get("accepted") else "no"))
        note = "; ".join(n for n, on in (("reported separately", c in SEPARATE),
                                         ("no resolved dependencies", c in no_deps)) if on)
        out.append(f"| {c} | {'yes' if paper[c] else 'no'} | " + " | ".join(cells) + f" | {note} |")
    out += ["", "– = no run recorded yet."]
    return "\n".join(out)


def main(argv: list[str]) -> int:
    rows = int(argv[argv.index("--rows") + 1]) if "--rows" in argv else None
    paper, runs, no_deps = load(rows)
    assert len(paper) == 40, len(paper)
    text = tables(paper, runs, no_deps)
    if "--md" in argv:
        Path(argv[argv.index("--md") + 1]).write_text(
            "# Replication results (generated by scripts/replication_table.py)\n\n" + text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
