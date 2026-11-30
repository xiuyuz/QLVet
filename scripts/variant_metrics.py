"""How accepted queries score on the labelled variants (Protocol A outputs, scripts/protocol_a.py).

    python scripts/variant_metrics.py reports/protocol_a/<run>.csv [...]

For each subject, and pooled: false alarms on safe variants, misses on vulnerable ones and balanced accuracy, over
the variants whose two labels agree (the primary analysis; the 11 split variants are left out). Under QLCoder's
patched-method rule, which is primary, and with the write sink also counted. Labels come from
private_evaluation/<CVE>.labels.csv as it stands now (accepted after the blind cross-check, D-043), not from the
label_status column of older CSVs, which predate it.

A query counts only if it separates its reference pair under the rule (as in scripts/gate_b.py). Queries with the
same predictions on every variant of a subject are counted once each, and the number of distinct prediction sets is
reported, since such queries are not independent. A query "accepts the no-separator check" if it is silent on every
T05 variant (the prefix check without a separator, safe by the CVE label only). An evaluation error is reported and
left out, never counted as silent.
"""

from __future__ import annotations

import csv
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RULES = {"method": "positive", "with sink": "positive_with_sink"}


def flag(value: str) -> bool | None:
    return {"True": True, "False": False}.get(value)


def load(path: Path) -> tuple[str, dict[str, dict]]:
    rows = list(csv.DictReader(path.open(newline="")))
    cve = path.stem.split("-")[1:4]
    return "-".join(cve), {r["challenge_id"]: r for r in rows}


def labels(cve: str) -> dict[str, dict]:
    with (REPO / "private_evaluation" / f"{cve}.labels.csv").open(newline="") as f:
        return {r["challenge_id"]: r for r in csv.DictReader(f)}


def score(paths: list[Path], rule: str, labels=labels) -> list[str]:
    """The tables for RULE. LABELS(cve) gives the CVE's label rows by challenge id: by default the private label files;
    `python -m lwt.evaluate` passes its own label source."""
    col = RULES[rule]
    by_cve: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    out, errors = [], []
    for p in paths:
        cve, rows = load(p)
        ref_v, ref_f = (flag(rows.get(f"reference-{v}", {}).get(col, "")) for v in ("vulnerable", "fixed"))
        if not (ref_v is True and ref_f is False):
            out.append(f"- {p.stem}: does not separate its reference pair under this rule "
                       f"(vulnerable {ref_v}, fixed {ref_f}); left out")
            continue
        by_cve[cve].append((p.stem, rows))
    table = ["| Subject | Queries | Distinct prediction sets | False alarms on safe | Misses on vulnerable "
             "| Balanced accuracy | Accept the no-separator check |", "|---|---|---|---|---|---|---|"]
    per_query = ["| Query | Safe variants flagged | Vulnerable variants missed | Accepts the no-separator check |",
                 "|---|---|---|---|"]
    pooled = [0, 0, 0, 0]
    for cve in sorted(by_cve):
        lab = labels(cve)
        agree = sorted(c for c, r in lab.items() if r["label_cve"] == r["label_strict"])
        t05 = sorted(c for c, r in lab.items() if r["family"] == "T05")
        fa = n_safe = miss = n_vuln = accept_t05 = 0
        sets = set()
        for run, rows in by_cve[cve]:
            preds = {c: flag(rows.get(c, {}).get(col, "")) for c in lab}
            errors += [f"- {run}: evaluation error on {c} ({rows.get(c, {}).get('error_kind') or 'missing'})"
                       for c, v in preds.items() if v is None]
            sets.add(tuple(preds[c] for c in sorted(lab)))
            for c in agree:
                if preds[c] is None:
                    continue
                if lab[c]["label_cve"] == "vulnerable":
                    n_vuln += 1
                    miss += preds[c] is False
                else:
                    n_safe += 1
                    fa += preds[c] is True
            accept_t05 += all(preds[c] is False for c in t05)
            safe = [c for c in agree if lab[c]["label_cve"] != "vulnerable" and preds[c] is not None]
            vuln = [c for c in agree if lab[c]["label_cve"] == "vulnerable" and preds[c] is not None]
            per_query.append(f"| {run} | {sum(preds[c] is True for c in safe)} of {len(safe)} "
                             f"| {sum(preds[c] is False for c in vuln)} of {len(vuln)} "
                             f"| {'yes' if all(preds[c] is False for c in t05) else 'no'} |")
        tnr = 1 - fa / n_safe if n_safe else float("nan")
        tpr = 1 - miss / n_vuln if n_vuln else float("nan")
        table.append(f"| {cve} | {len(by_cve[cve])} | {len(sets)} | {fa} of {n_safe} | {miss} of {n_vuln} "
                     f"| {(tnr + tpr) / 2:.2f} | {accept_t05} of {len(by_cve[cve])} |")
        for i, v in enumerate((fa, n_safe, miss, n_vuln)):
            pooled[i] += v
    fa, n_safe, miss, n_vuln = pooled
    if n_safe and n_vuln:
        ba = ((1 - fa / n_safe) + (1 - miss / n_vuln)) / 2
        table.append(f"| Pooled | | | {fa} of {n_safe} | {miss} of {n_vuln} | {ba:.2f} | |")
    return table + [""] + per_query + [""] + out + errors


def main(argv: list[str]) -> int:
    paths = [Path(a) for a in argv]
    for rule in RULES:
        print(f"### Rule: {rule}\n")
        print("\n".join(score(paths, rule)))
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
