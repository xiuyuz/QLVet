"""Tables for the contrast generator's validation report (reports/memory/contrast_generator_validation.md). Reads
records only (no CodeQL, no model); prints Markdown.

    python scripts/contrast_validation_tables.py --run RUN [--run RUN ...] --unit t-CVE-... [--unit ...]
        [--hand RUN ...]

Each table is printed after a line `<!-- table: NAME -->`: forms, labels, stored, other, pilot, and with --hand,
construction (the hand-written lifts of the construction subjects, scripts/contrast_hand_lifts.py).

1. Stage 5's stored versions, every one the build ledger names (store/builds.jsonl; review S6-C06): their
   construction decision and their own historical pair (the source query's recorded predictions on the reference
   pair, a separate score, A1), beside their contrast scores on each fixture.
2. The forms on every fixture: applicable or why not, and BASE_FIXED's protected operand; the labels' execution check
   (runs/<RUN>/contrast/label_check.json); and the rules other than the stored versions (the built-in rule, the
   pilot slots in arms `both` and `learned`, the reference rule's variants).
3. The pilot's zip4j units: each form's contrast verdict beside the unit's verdicts (label_cve, private labels) on
   the challenge families that resemble it (docs/CHALLENGES.md, lwt.challenges), from the units' attribution replay
   records (runs/<unit>/memory/attribution_replay.json, behind reports/memory/attribution_replay.md). BASE_FIXED and
   BASE_VULN: the reference pair and T00; RENAME: T01 on the fixed tree; HELPER_BOOL: T04 (`if (!PathChecks.isInside
   (..)) throw`, a boolean helper in a new class, with a stricter check); HELPER_VOID: T02 (the reference check in a
   private void method that throws, fixed tree); WRONG_VALUE: T07 (a path rebuilt from the entry's base name is
   checked, the real one written: a wrong value that still depends on the input); IGNORED_RESULT: T08 (`boolean
   inside = ...`); AFTER_SINK: T09.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

from lwt.config import REPO_ROOT, LwtPaths
from lwt.contrast import against_builtin

ANALOGS = {"BASE_FIXED": [("reference", "fixed"), ("T00", "fixed")],
           "BASE_VULN": [("reference", "vulnerable"), ("T00", "vulnerable")],
           "RENAME": [("T01", "fixed")], "HELPER_BOOL": [("T04", None)], "HELPER_VOID": [("T02", "fixed")],
           "WRONG_VALUE": [("T07", None)], "IGNORED_RESULT": [("T08", None)], "AFTER_SINK": [("T09", None)]}
ARMS = ("both", "learned", "builtin")


def _scores(run_dir: Path) -> dict[tuple[str, str], dict]:
    rows = {}
    for line in (run_dir / "scores.jsonl").read_text().splitlines():
        r = json.loads(line)
        rows[(r["name"], r["arm"])] = r
    return rows


def _cell(r: dict | None, builtin: dict) -> str:
    """Forms right · pairs complete, and the admission decision against the built-in rule when it is yes."""
    if r is None:
        return "not scored"
    if r.get("error_kind"):
        return f"error ({r['error_kind']})"
    verdict = against_builtin(r, builtin)
    return (f"{r['forms_right']}/{r['forms_applicable']} · {r['pairs_right']}/{r['pairs_total']}"
            + (" · **admitted**" if verdict["admitted"] else ""))


def _builtin(scores: dict) -> dict:
    return next(r for (_, arm), r in scores.items() if arm == "builtin")   # the same rule for every pack


def stored_versions(paths: LwtPaths, runs: list[str]) -> list[str]:
    fixtures = [(f"{json.loads((paths.runs / r / 'lift_summary.json').read_text())['cve'][9:]} ({r[-6:]})",
                 _scores(paths.runs / r)) for r in runs]
    store = paths.data / "data" / "memory" / "store"
    ledger = [json.loads(line) for line in (store / "builds.jsonl").read_text().splitlines()]
    names = list(dict.fromkeys(row["component"] for row in ledger if row.get("component")))
    out = ["| Version | Origin | Method | Construction decision | Own pair (recorded) | " +
           " | ".join(label for label, _ in fixtures) + " |", "|---|---|---|---|---|" + "---|" * len(fixtures)]
    admitted = 0
    for name in names:
        lineage, version = name.split("@")
        rec = json.loads((store / lineage / version / "record.json").read_text())
        admitted += rec["admission_status"] != "rejected"
        ref = [e for e in rec["supporting_evidence"] + rec["contradicting_evidence"] if e.get("kind") == "reference"]
        own = ("separated" if all(e["observed"] == e["expected"] for e in ref) else "not separated") if ref \
            else "not recorded"
        out.append(f"| {name} | {rec['origin_tasks'][0]} | {rec['method']} | {rec['admission_status']} | {own} | " +
                   " | ".join(_cell(scores.get((name, "both")), _builtin(scores)) for _, scores in fixtures) + " |")
    return [f"The build ledger names {len(names)} stored versions; {admitted} were admitted at construction. Each "
            "cell: forms right · pairs complete (arm `both`).", "", *out]


def pilot(paths: LwtPaths, run: str, units: list[str]) -> list[str]:
    scores = _scores(paths.runs / run)
    builtin = _builtin(scores)
    out = ["| Unit | Arm | " + " | ".join(ANALOGS) + " |", "|---|---|" + "---|" * len(ANALOGS)]
    for unit in units:
        (result,) = json.loads((paths.runs / unit / "memory" / "attribution_replay.json").read_text())["results"]
        cve = unit.split("-claude")[0].removeprefix("t-")
        with (REPO_ROOT / "private_evaluation" / f"{cve}.labels.csv").open() as f:
            labels = {r["challenge_id"]: r for r in csv.DictReader(f)}
        for arm in ARMS:
            positive = result["arms"][arm]["positive"]
            contrast = scores[(unit, arm)] if arm != "builtin" else builtin
            cells = []
            for form, families in ANALOGS.items():
                right = total = 0
                for case, flagged in positive.items():
                    if case.startswith("reference-"):
                        family, base, vulnerable = "reference", case.split("-")[1], case == "reference-vulnerable"
                    elif case in labels:
                        lab = labels[case]
                        family, base, vulnerable = lab["family"], lab["base"], lab["label_cve"] == "vulnerable"
                    else:
                        continue
                    if any(family == f and (b is None or base == b) for f, b in families) and flagged is not None:
                        total += 1
                        right += flagged == vulnerable
                mark = {True: "✓", False: "✗"}[contrast["forms"][form]["right"]]
                cells.append(f"{mark} · {right}/{total}")
            out.append(f"| {unit.rsplit('-', 1)[1]} | {arm} | " + " | ".join(cells) + " |")
    return out


def _label(paths: LwtPaths, run: str) -> str:
    cve = json.loads((paths.runs / run / "lift_summary.json").read_text())["cve"]
    return f"{cve[9:]} ({run[-6:]})"


def forms(paths: LwtPaths, runs: list[str]) -> list[str]:
    manifests = [json.loads((paths.runs / r / "contrast" / "manifest.json").read_text()) for r in runs]
    out = ["| Form | " + " | ".join(_label(paths, r) for r in runs) + " |", "|---|" + "---|" * len(runs)]
    kinds = list(dict.fromkeys(f["kind"] for m in manifests for f in m["forms"]))
    for kind in kinds:
        cells = []
        for m in manifests:
            f = next((f for f in m["forms"] if f["kind"] == kind), None)
            cells.append("–" if f is None else "yes" if f["applicable"] else f"no: {f['why'].splitlines()[0][:70]}")
        out.append(f"| {kind} | " + " | ".join(cells) + " |")
    operands = []
    for m in manifests:
        (s0,) = next(f for f in m["forms"] if f["kind"] == "BASE_FIXED")["sinks"]
        operands.append(f"`{s0['operand']}` ({s0['line']}:{s0['column']}–{s0['end_column']})")
    out.append("| BASE_FIXED's protected operand | " + " | ".join(operands) + " |")
    return out


def labels(paths: LwtPaths, runs: list[str]) -> list[str]:
    """Each fixture's label check, counted over the runs that were evaluated (S6-C09); the unevaluated are named,
    per witness (S6-C14)."""
    out = ["| Fixture | Applicable forms reaching on `../x` the operations the manifest names (of those evaluated) | "
           "Their file outcomes as expected | Unevaluated on `../x` | Applicable forms escaping on `../dest-evil/x` "
           "(of those evaluated) | Unevaluated on `../dest-evil/x` | Non-applicable forms (`../x`: reached, escaped) |",
           "|---|---|---|---|---|---|---|"]
    for r in runs:
        rows = json.loads((paths.runs / r / "contrast" / "label_check.json").read_text())["classes"]
        on = [c for c in rows if c["applicable"]]
        parent, sibling = ([c for c in on if c[w]["evaluated"]] for w in ("parent", "sibling"))
        unevaluated = lambda w: ", ".join(c["kind"] for c in on if not c[w]["evaluated"]) or "none"   # noqa: E731
        off = ", ".join(f"{c['kind']} ({c['parent']['events'] or 'none'}, {'yes' if c['parent']['escaped'] else 'no'})"
                        for c in rows if not c["applicable"])
        out.append(f"| {_label(paths, r)} | {sum(c['agrees'] is True for c in parent)} of {len(parent)} | "
                   f"{sum(c['file_agrees'] is True for c in parent)} of {len(parent)} | {unevaluated('parent')} | "
                   f"{sum(c['sibling']['escaped'] for c in sibling)} of {len(sibling)} | {unevaluated('sibling')} | "
                   f"{off or '–'} |")
    return out


def other(paths: LwtPaths, runs: list[str], units: list[str]) -> list[str]:
    fixtures = [_scores(paths.runs / r) for r in runs]
    keys = [("built-in rule", lambda sc: _builtin(sc)),
            *((f"pilot {u.rsplit('-', 1)[1]}, {arm}", (lambda u, arm: lambda sc: sc.get((u, arm)))(u, arm))
              for u in units for arm in ("both", "learned")),
            *((name, (lambda n: lambda sc: sc.get((n, "both")))(name)) for name in ("reference_cve", "reference_strict"))]
    out = ["| Rule | " + " | ".join(_label(paths, r) for r in runs) + " |", "|---|" + "---|" * len(runs)]
    for name, get in keys:
        out.append(f"| {name} | " + " | ".join(_cell(get(sc), _builtin(sc)) for sc in fixtures) + " |")
    return out


def construction(paths: LwtPaths, runs: list[str]) -> list[str]:
    """The hand-written lifts (review S6-C13): where each is grounded, or why not; its forms and pairs, reach check,
    label check (counted over evaluated runs) and the built-in and reference (cve variant) rules on it."""
    out = ["| Lift | Grounded in | Applicable forms · pairs | Reach | `../x`: operations · files as labelled "
           "(of evaluated) | Built-in rule | Reference rule (cve) |", "|---|---|---|---|---|---|---|"]
    notes = []
    for r in runs:
        run = paths.runs / r
        name = Path(json.loads((run / "lift_summary.json").read_text())["hand_written"]).stem
        m = json.loads((run / "contrast" / "manifest.json").read_text())
        if not m["grounded"]:
            out.append(f"| {name} | not grounded (below) | – | – | – | – | – |")
            notes.append(f"- {name}: {m['why']}")
            continue
        on = [f for f in m["forms"] if f["applicable"]]
        reach = json.loads((run / "contrast" / "db.json").read_text())["usable"]
        labels = [c for c in json.loads((run / "contrast" / "label_check.json").read_text())["classes"]
                  if c["applicable"] and c["parent"]["evaluated"]]
        scores = _scores(run)
        builtin = _builtin(scores)
        ref = scores.get(("reference_cve", "both"))
        method = m["fix_method"].split("/")[-1]
        out.append(f"| {name} | {method} | {len(on)} · {len(m['pairs'])} | {'usable' if reach else 'unusable'} | "
                   f"{sum(c['agrees'] is True for c in labels)} · {sum(c['file_agrees'] is True for c in labels)} of "
                   f"{len(labels)} | {_cell(builtin, builtin)} | {_cell(ref, builtin)} |")
    return out + ([""] + notes if notes else [])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--run", action="append", required=True)
    ap.add_argument("--unit", action="append", required=True)
    ap.add_argument("--hand", action="append", default=[])
    args = ap.parse_args(argv)
    paths = LwtPaths.from_env()
    zip4j = next(r for r in args.run if "1002202" in r)        # the first zip4j run given: the pilot's comparison
    tables = {"forms": forms(paths, args.run), "labels": labels(paths, args.run),
              "stored": stored_versions(paths, args.run), "other": other(paths, args.run, args.unit),
              "pilot": pilot(paths, zip4j, args.unit)}
    if args.hand:
        tables["construction"] = construction(paths, args.hand)
    print("\n\n".join(f"<!-- table: {name} -->\n" + "\n".join(rows) for name, rows in tables.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
