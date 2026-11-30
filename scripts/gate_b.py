"""Gate B report: what do QLCoder-accepted queries do on transformed challenges?

    python scripts/gate_b.py reports/protocol_a/*.csv > reports/gate_B.md

Generated only from Protocol A outputs (scripts/protocol_a.py). The labels are
constructed by the family rules and are **pending the user's review**, so this
report describes prediction patterns per family. It makes no accuracy claims
(AGENTS.md rule 8; review S3-003). Families are grouped by what the
construction says about them (docs/CHALLENGES.md):

- REF: the reference check alone, inserted into the vulnerable tree;
- constructed-safe: STRICT, T03, T04 (no witness escapes; both labels
  negative);
- relocated reference check: T02 (the reference check moved into a private
  method; it keeps the sibling-prefix escape);
- look-alike checks: T06–T09 (parent and sibling escape; both labels
  vulnerable);
- T05: the prefix check without a separator (only the sibling witness
  escapes).

Two prediction rules (lwt.protocol_a): the patched-method rule, which is
QLCoder's and the primary one, and the same rule with the write sink added as
a target (zip4j's write happens outside the patched method; review S3-002).
A query enters a rule's tables only if it separates its reference pair under
that rule.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

from calibration_report import excluded_runs

GROUPS = {
    "REF": ("REF",),
    "constructed-safe": ("STRICT", "T03", "T04"),
    "relocated reference check": ("T02",),
    "look-alike checks": ("T06", "T07", "T08", "T09"),
    "T05": ("T05",),
}


RULES = {"positive": "patched-method rule (QLCoder's)", "positive_with_sink": "with the write sink as a target"}


def verdict(row: dict, rule: str = "positive") -> str:
    if row.get(rule) in ("", "None", None):
        return "error"
    return "flagged" if row[rule] == "True" else "silent"


def load(path: Path) -> tuple[list[dict], list[dict]]:
    rows = list(csv.DictReader(path.open()))
    return [r for r in rows if r["family"] == "reference"], [r for r in rows if r["family"] != "reference"]


def reference(refs: list[dict], rule: str) -> dict:
    return {r["base"]: verdict(r, rule) for r in refs}


def valid(ref: dict) -> bool:
    """Separates its own reference pair: vulnerable flagged, fixed silent."""
    return (ref.get("vulnerable"), ref.get("fixed")) == ("flagged", "silent")


def counts(ch: list[dict], rule: str) -> dict[str, tuple[int, int, int]]:
    """Per group: (flagged, silent, errors)."""
    out = {}
    for name, families in GROUPS.items():
        sel = [verdict(r, rule) for r in ch if r["family"] in families]
        out[name] = (sel.count("flagged"), sel.count("silent"), sel.count("error"))
    return out


def cell(c: tuple[int, int, int]) -> str:
    flagged, silent, errors = c
    if flagged + silent + errors == 0:
        return "—"
    return f"{flagged} flagged / {silent} silent" + (f" / {errors} errors" if errors else "")


def summary(loaded: list[tuple[Path, list[dict], list[dict]]], rule: str) -> None:
    good = [(p, ch) for p, refs, ch in loaded if valid(reference(refs, rule))]
    print("| Query | " + " | ".join(GROUPS) + " |")
    print("|---|" + "---|" * len(GROUPS))
    all_flagged, all_silent, with_errors, applicable = ({name: 0 for name in GROUPS} for _ in range(4))
    for p, ch in good:
        c = counts(ch, rule)
        print(f"| {p.stem} | " + " | ".join(cell(c[name]) for name in GROUPS) + " |")
        for name in GROUPS:
            flagged, silent, errors = c[name]
            if flagged + silent + errors:            # an error is neither flagged nor silent (review S3-008)
                applicable[name] += 1
                all_flagged[name] += flagged > 0 and silent == 0 and errors == 0
                all_silent[name] += silent > 0 and flagged == 0 and errors == 0
                with_errors[name] += errors > 0
    print("\nGenerated aggregates (over the queries for which the group exists):")
    for name in GROUPS:
        print(f"- {name}: all flagged in {all_flagged[name]} of {applicable[name]} queries; "
              f"all silent in {all_silent[name]} of {applicable[name]}"
              + (f"; with evaluation errors in {with_errors[name]}" if with_errors[name] else "") + ".")
    print("\nPer family and base: how many of these queries flag the challenge (generated).\n")
    print("| Family | Base | label_cve / label_strict | Flagged by | Silent for | Errors |")
    print("|---|---|---|---|---|---|")
    order = ["T00", "T01", "T02", "REF", "STRICT", "T03", "T04", "T05", "T06", "T07", "T08", "T09"]
    keys = sorted({(r["family"], r["base"], r["label_cve"], r["label_strict"]) for _, ch in good for r in ch},
                  key=lambda k: (order.index(k[0]) if k[0] in order else 99, k[1]))
    for family, base, label_cve, label_strict in keys:
        v = [verdict(r, rule) for _, ch in good for r in ch if (r["family"], r["base"]) == (family, base)]
        print(f"| {family} | {base} | {label_cve} / {label_strict} | {v.count('flagged')} | {v.count('silent')} | "
              f"{v.count('error')} |")
    excluded = [f"{p.stem} (vulnerable {reference(refs, rule).get('vulnerable')}, fixed "
                f"{reference(refs, rule).get('fixed')})" for p, refs, _ in loaded if not valid(reference(refs, rule))]
    if excluded:
        print("\nNot separating the reference pair under this rule, so excluded: " + "; ".join(excluded) + ".")
    print()


def per_query(path: Path) -> str:
    refs, ch = load(path)
    out = [f"## {path.stem}", ""]
    for rule, name in RULES.items():
        ref = reference(refs, rule)
        out.append(f"- Reference pair, {name}: vulnerable **{ref.get('vulnerable')}**, fixed **{ref.get('fixed')}**.")
    statuses = sorted({r.get("label_status", "") for r in ch})
    out += [f"- Challenges: {len(ch)}; label status: {', '.join(statuses)}.", "",
            "| Base | Family | Witnesses that escape | label_cve | label_strict | Query | With the sink |",
            "|---|---|---|---|---|---|---|"]
    order = ["T00", "T01", "T02", "REF", "STRICT", "T03", "T04", "T05", "T06", "T07", "T08", "T09"]
    for r in sorted(ch, key=lambda r: (r["base"], order.index(r["family"]) if r["family"] in order else 99)):
        out.append(f"| {r['base']} | {r['family']} | {r['escapes'] or 'none'} | {r['label_cve']} | "
                   f"{r['label_strict']} | {verdict(r)} | {verdict(r, 'positive_with_sink')} |")
    return "\n".join(out) + "\n"


def main(paths: list[str]) -> int:
    print("# Gate B: frozen-query generalization (Protocol A)\n")
    print("Generated by `scripts/gate_b.py` from `reports/protocol_a/`. The labels are constructed and **pending the "
          "user's review** (D-028): the tables describe prediction patterns per family, not accuracy.\n")
    notes = Path(__file__).resolve().parents[1] / "reports" / "gate_B_notes.md"
    if notes.exists():
        print(notes.read_text().rstrip() + "\n")
    excluded = excluded_runs()
    skipped = sorted(Path(p).stem for p in paths if Path(p).stem in excluded)
    if skipped:
        print("Runs excluded in `reports/calibration/README.md` (harness defects, web access) are left out: "
              + ", ".join(skipped) + ".\n")
    loaded = [(Path(p), *load(Path(p))) for p in paths if Path(p).stem not in excluded]
    for rule, name in RULES.items():
        n = sum(valid(reference(refs, rule)) for _, refs, _ in loaded)
        print(f"## Queries that separate their reference pair, {name} ({n} of {len(loaded)})\n")
        summary(loaded, rule)
    for p, _, _ in loaded:
        print(per_query(p))
    if not paths:
        print("No Protocol A results yet.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
