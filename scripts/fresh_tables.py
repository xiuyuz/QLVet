"""The fresh test's numbers for the course report's table (D-085 to D-092), from an export the scorer has scored.

The export is a folder as `scripts/fresh_host.py bundle`, `python -m lwt.stage6_target predict` and `python -m
lwt.stage6_scoring report` leave it: draws.jsonl, predictions.jsonl, predict.json, targets.json, labels_final.json and
report.md (and assembly.json). The numbers come from the scorer's own functions, as `table` in
scripts/stage6_v2_replay.py (branch s6-union-explore, cd599c0) computes the development replay's: the targets are
loaded as `report` loads them (`stage6_scoring.report_targets`, which also refuses a bundle that it cannot score again
as it was scored), and each setting is scored by `arm_scores` and `pair_outcome` in the scorer's primary view (D-087,
reading 1): the method level, the CVE label (`label_cve`), the named-edit twin rule and accepted labels.

- **Settings**: exactly D-085's eight registered ones (SETTINGS): original (QLCoder's untouched query), none (the empty
  slot), gated_builtin (the built-in rule behind the ladder), learned (Stage 6's replace method), v2 (the method),
  v2_top1 (the offered entry alone, behind the ladder), union (the unscoped union, a plain arm) and hand_written (the
  hand-written rule). A ladder setting reads the arm that its draw record selected (`stage6_scoring.with_ladders`),
  and that arm is recorded beside its numbers. Every other arm with predictions is reported apart, under "other arms",
  and never mixed into the eight.
- **Per CVE and fit** (fit k is draw k): the complete verified pairs over the verified pairs (`view_pairs`: a safe
  anchor and an unsafe twin under label_cve, with no unverified member and no jar drift), with their ids; the verified
  unsafe variants caught over the unsafe ones (the recall's counts; an error is a miss); the false alarms over the safe
  variants that ran (an error is never a quiet), as the scorer's report.md shows them; the errors; and the pairs that
  missing verdicts leave unknown. For each ladder (v2, v2_top1, gated_builtin), the arm the draw selected and why.
- **Totals per setting** over the export: each count summed over every CVE and fit where the setting ran, with the
  number of draws it ran in.
- **The check against report.md** (`check_report`): every number that both the scorer's report.md and these numbers
  hold is compared, and any mismatch stops the script before anything is written. First the targets and draws, in both
  directions (review FT-001), and that fit k holds draw k (FT-011); then each CVE's label_cve unsafe and safe counts
  and its verified pairs (anchor, twin and family, from the report's "Pairs" table); each draw's arms, its pair section
  (present exactly where an arm ran), the ladders' selections; and per arm the summary row (legacy pair test; recall,
  false alarms and complete pairs at the method level; its cases), the primary table's row (its selected arm and
  label_cve columns) and the pair table's row (each verified pair's outcome at the method level, and the count)
  (FT-002, FT-003). The report's error counts are not compared: its one Errors column is the maximum over the three
  label views, not label_cve's own. Each check compares one cell or one row of cells; their number is recorded. An
  export with a draw missing is refused (both draws of each CVE, one per fit, are exported).

    python scripts/fresh_tables.py EXPORT --registry CHECKOUT --out NEW_DIR

CHECKOUT is the checkout whose private_evaluation/ is the evaluator registry that scored EXPORT (the fresh test's is
~/repo/lwt-fresh). The scorer reads labels and blind audits there; this script writes only counts and pair
ids. It writes fresh_numbers.json and fresh_numbers.md into NEW_DIR and never over an existing file. No model is
called and CodeQL does not run.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path

from lwt import stage6_scoring as sc
from lwt.config import REPO_ROOT, LwtPaths
from lwt.fresh_criterion import FITS, QUEUE, RESERVES
from lwt.provenance import code_state, file_sha256
from lwt.stage6_records import DRAWS, LADDERS

SETTINGS = ("original", "none", "gated_builtin", "learned", "v2", "v2_top1", "union", "hand_written")   # D-085's eight
LEVEL, VIEW, RULE, STATUSES = "method", "label_cve", "named_edit", ("accepted",)    # the primary view (D-087, 1)
FIT_OF = {draw: fit for fit, draw in FITS.items()}                                   # draw k -> "fitk"
COUNTS = ("complete", "pairs", "unknown_pairs", "alerts_unsafe", "unsafe", "alerts_safe", "safe_ran", "safe", "errors")
INPUTS = ("draws.jsonl", "predictions.jsonl", "predict.json", "targets.json", "labels_final.json", "report.md",
          "assembly.json")
OUTPUTS = ("fresh_numbers.json", "fresh_numbers.md")


# -- the numbers ---------------------------------------------------------------------------------------------------

def score(name: str, recs: Mapping[str, Mapping], t: sc.Target, statuses: Mapping[str, str]) -> dict:
    """Setting or arm NAME's numbers in one draw, from its prediction records RECS: `arm_scores` at the method level
    under label_cve, the verified pairs it completes or leaves unknown (`pair_outcome`), its legacy pair test, the arm
    whose predictions it read (a ladder's selection) and that arm's status in the draw record (STATUSES)."""
    verdicts = {c: r.get(LEVEL) for c, r in recs.items()}
    s = sc.arm_scores(verdicts, t.variants, sc.pairs_from(t.checks, RULE), VIEW)
    built = {v.case_id: v.built for v in t.variants}
    outcome = {p.pair_id: sc.pair_outcome(p, verdicts, built)
               for p in sc.view_pairs(sc.pairs_from(t.checks, RULE), t.variants, VIEW)}
    arm = next(iter(recs.values()), {}).get("selected") or name
    out = {"ran": True, "arm": arm, "arm_status": statuses.get(arm), "legacy": sc._legacy(recs), "cases": len(recs),
           **{k: s[k] for k in COUNTS if k in s}, "safe_ran": s["alerts_safe"] + s["quiet_safe"],
           "complete_ids": [p for p, o in outcome.items() if o is True],
           "unknown_ids": [p for p, o in outcome.items() if o is None]}
    assert (out["complete"], out["unknown_pairs"], out["pairs"]) == (
        len(out["complete_ids"]), len(out["unknown_ids"]), len(outcome)), name
    return out


def absent(name: str, statuses: Mapping[str, str], ladders: Mapping[str, Mapping]) -> dict:
    """Why setting NAME has no predictions in a draw: its arm's status in the draw record, or its ladder's selection."""
    if name in ladders:
        sel = ladders[name].get("selected")
        return {"ran": False, "why": f"its ladder selects {sel}, which has no predictions" if sel else
                f"its ladder selects nothing ({ladders[name].get('why')})"}
    return {"ran": False, "why": statuses.get(name) or "no predictions"}


def numbers(paths: LwtPaths, export: Path) -> dict:
    """Per CVE of EXPORT, in its schedule's order: its target, its verified pairs and label_cve counts, and per fit its
    draw status, its ladders' selections and each setting's and other arm's numbers (`score`)."""
    targets = sc.report_targets(paths, [export / "draws.jsonl", export / "predictions.jsonl"], STATUSES,
                                export / "targets.json")
    out: dict[str, dict] = {}
    for t in targets:
        if t.cve in out:
            raise SystemExit(f"{t.cve} is scored as two targets ({out[t.cve]['target']}, {t.name})")
        if t.unavailable:
            out[t.cve] = {"target": t.name, "unavailable": t.unavailable, "fits": {}}
            continue
        if missing := [d for d in DRAWS if d not in t.draws]:      # review FT-001: no total over fewer draws
            raise SystemExit(f"{t.cve} has no draw {', '.join(map(str, missing))} in the records: an export holds both "
                             "draws of each CVE, one per fit")
        labels = sc.scored(t.variants, VIEW)
        cve = out[t.cve] = {
            "target": t.name, "unavailable": None,
            "verified_pairs": [{"id": p.pair_id, "family": p.family}
                               for p in sc.view_pairs(sc.pairs_from(t.checks, RULE), t.variants, VIEW)],
            "unsafe": sum(x == "unsafe" for x in labels.values()), "safe": sum(x == "safe" for x in labels.values()),
            "fits": {}}
        for d, draw in sorted(t.draws.items()):
            statuses = (draw.get("record") or {}).get("arm_status") or {}
            ladders = draw.get("ladders") or (draw.get("record") or {}).get("ladders") or {}
            arms = draw["arms"]
            cve["fits"][FIT_OF[d]] = {
                "draw": d, "status": draw["status"],
                "ladders": {n: {"selected": x.get("selected"), "why": x.get("why"), "candidates": x.get("candidates"),
                                "tests": [{"arm": y.get("arm"), "pair": y.get("pair")} for y in x.get("tests") or ()]}
                            for n, x in ladders.items()},
                "settings": {s: score(s, arms[s], t, statuses) if s in arms else absent(s, statuses, ladders)
                             for s in SETTINGS},
                "other_arms": {a: score(a, arms[a], t, statuses) for a in sc._arm_order(arms) if a not in SETTINGS}}
    return out


def totals(cves: Mapping[str, dict]) -> dict:
    """Per setting, and per other arm, each count summed over the CVEs and fits where it ran, with "draws" (how many it
    ran in) and "of" (the export's draws of available CVEs)."""
    fits = [f for c in cves.values() for f in c["fits"].values()]
    others = sc._arm_order({a for f in fits for a in f["other_arms"]})

    def pool(kind: str, name: str) -> dict:
        ran = [e for f in fits if (e := f[kind].get(name)) and e["ran"]]
        return {"draws": len(ran), "of": len(fits), **{k: sum(e[k] for e in ran) for k in COUNTS}}
    return {"settings": {s: pool("settings", s) for s in SETTINGS},
            "other_arms": {a: pool("other_arms", a) for a in others}}


# -- the check against the scorer's report.md --------------------------------------------------------------------------

def _cells(line: str) -> list[str]:
    return [c.strip() for c in re.split(r"(?<!\\)\|", line.strip()[1:-1])]      # a cell may hold an escaped \|


def parse_report(text: str) -> dict:
    """What report.md shows that the numbers also hold. "draws": the (target, draw) of each "### Draw" heading;
    "summary": (target, draw, arm) -> {"diagnostic", "selects", "legacy", "method": [recall, false alarms, complete
    pairs], "cases"}; "primary": (target, draw, arm) -> {column: cell, "selects"} of the primary (method-level) table;
    "pairs": (target, draw, arm) -> {"families", "outcomes" (method level), "count"}; "pair_sections": the (target,
    draw) with a pair section; "no_pairs": those whose section prints "No pair is scored."; "ladders": (target, draw) ->
    the line; "checks": target -> its "Pairs" table, each row's (anchor, twin, family, scored in the primary view);
    "variants": target -> (unsafe, safe) under label_cve; "unavailable": the targets reported unavailable."""
    out = {"draws": set(), "summary": {}, "primary": {}, "pairs": {}, "pair_sections": set(), "no_pairs": set(),
           "ladders": {}, "checks": {}, "variants": {}, "unavailable": set()}
    target = draw = None
    expect = kind = None        # the kind of the next table (set by the line before it); the table being read
    header: list[str] = []
    for line in text.splitlines():
        if line.startswith("## "):
            target, draw = line[3:].strip(), None
            expect = "summary" if target.startswith("Summary") else None
            continue
        if line.startswith("### "):
            draw = int(line.split()[-1]) if line.startswith("### Draw ") else None
            if draw is not None:
                out["draws"].add((target, draw))
            expect = "checks" if line.strip() == "### Pairs" else None
            continue
        if not line.startswith("|"):
            kind = None
            if line.startswith("Primary, "):
                expect = "primary"
            elif line.startswith("Pairs (`label_cve`), method level / at the operation:"):
                expect = "pairs"
                if draw is not None:
                    out["pair_sections"].add((target, draw))
            elif line.startswith(("Secondary, ", "Pairs left out", "Verdicts per case", "Where the two verdicts")):
                expect = None
            elif line == "No pair is scored." and expect == "pairs" and draw is not None:
                out["no_pairs"].add((target, draw))
                expect = None
            elif line.startswith("Ladders (D-085") and draw is not None:
                out["ladders"][(target, draw)] = line
            elif line.startswith("Scored variants: "):
                m = re.search(r"label_cve: (\d+) unsafe, (\d+) safe", line)
                out["variants"][target] = (int(m[1]), int(m[2])) if m else None
            elif line.startswith("Unavailable: "):
                out["unavailable"].add(target)
            continue
        if kind is None:                                   # a table's first line: its header
            kind, header, expect = expect or "other", _cells(line), None
            continue
        if kind == "other" or line.startswith("|---"):
            continue
        cells = _cells(line)
        if kind == "summary":
            m = re.fullmatch(r"(\w+)( \(rejected diagnostic\))?(?: \(selects (\w+)\))?", cells[2])
            out["summary"][(cells[0], int(cells[1]), m[1])] = {
                "diagnostic": bool(m[2]), "selects": m[3], "legacy": cells[3], "method": cells[4].split(" / "),
                "cases": int(cells[7].split(" of ")[1])}            # its operation verdicts withheld, of its cases
        elif kind == "primary" and draw is not None:
            m = re.fullmatch(r"(\w+)(?: \(selects (\w+)\))?", cells[0])
            out["primary"][(target, draw, m[1])] = {**dict(zip(header, cells)), "selects": m[2]}
        elif kind == "checks" and draw is None:
            out["checks"].setdefault(target, []).append(
                (cells[1], cells[2], cells[0].split("→")[-1].strip(), cells[6].startswith("yes")))
        elif kind == "pairs" and draw is not None:
            families = [h.removesuffix(" pair") for h in header[1:-2]]
            out["pairs"][(target, draw, cells[0])] = {
                "families": families, "outcomes": [c.split(" / ")[0] for c in cells[1:-2]], "count": cells[-2]}
    return out


def _frac(n: int, d: int) -> str:
    return f"{n}/{d}" if d else "–"


def _word(v: bool | None) -> str:
    return {True: "yes", False: "no", None: "undecided"}[v]


def check_report(report: Path, cves: Mapping[str, dict]) -> dict:
    """Every number that report.md and CVES both hold, compared (see the module's docstring): {"compared": how many
    checks (each a cell or a row of cells), "mismatches": each difference}."""
    rep = parse_report(report.read_text())
    bad: list[str] = []
    n = 0

    def same(what: str, mine, theirs) -> None:
        nonlocal n
        n += 1
        if mine != theirs:
            bad.append(f"{what}: these numbers {mine!r}, report.md {theirs!r}")

    names = {c["target"] for c in cves.values()}
    shown = {k[0] for k in rep["summary"]} | set(rep["variants"]) | rep["unavailable"]
    same("targets", sorted(names), sorted(shown))
    draws = {(c["target"], f["draw"]) for c in cves.values() for f in c["fits"].values()}
    same("draws (target, draw)", sorted(draws), sorted(rep["draws"]))       # review FT-001: before anything else
    bad += [f"{c['target']}: {fit} holds draw {f['draw']}, not draw {FITS.get(fit)}" for c in cves.values()
            for fit, f in c["fits"].items() if FITS.get(fit) != f["draw"]]   # review FT-011: fit k is draw k
    if bad:
        return {"compared": n, "mismatches": bad}
    for cve, c in cves.items():
        t = c["target"]
        same(f"{t} unavailable", bool(c["unavailable"]), t in rep["unavailable"])
        if c["unavailable"]:
            continue
        same(f"{t} label_cve unsafe and safe", (c["unsafe"], c["safe"]), rep["variants"].get(t))
        same(f"{t} verified pairs (anchor, twin, family)",
             [(*p["id"].split("/"), p["family"]) for p in c["verified_pairs"]],
             [(a, w, fam) for a, w, fam, scored in rep["checks"].get(t, ()) if scored])
        families = [p["family"] for p in c["verified_pairs"]]
        for fit, f in c["fits"].items():
            d = f["draw"]
            where = f"{t} draw {d}"
            arms = {**{s: e for s, e in f["settings"].items() if e["ran"]}, **f["other_arms"]}
            same(f"{where}: its arms", sorted(arms), sorted(a for (x, y, a) in rep["summary"] if (x, y) == (t, d)))
            line = rep["ladders"].get((t, d), "")
            for name, sel in f["ladders"].items():
                m = re.search(rf"(?:: |; ){name} selects (\S+) \(", line)
                same(f"{where}: {name}'s selection", sel["selected"] or "nothing", m and m[1])
            same(f"{where}: a pair section", bool(arms), (t, d) in rep["pair_sections"])    # FT-003: where arms ran
            if arms and not c["verified_pairs"]:
                same(f"{where}: no pair is scored", True, (t, d) in rep["no_pairs"])
            for a, e in arms.items():
                row, primary, pairs = (rep[k].get((t, d, a)) or {} for k in ("summary", "primary", "pairs"))
                cells = [_frac(e["alerts_unsafe"], e["unsafe"]), _frac(e["alerts_safe"], e["safe_ran"]),
                         _frac(e["complete"], e["pairs"])]
                same(f"{where} {a}: summary, method level", cells, row.get("method"))
                same(f"{where} {a}: summary, legacy pair test", _word(e["legacy"]), row.get("legacy"))
                same(f"{where} {a}: summary, selected arm", e["arm"] if e["arm"] != a else None, row.get("selects"))
                same(f"{where} {a}: summary, rejected diagnostic", e["arm_status"] == sc.DIAGNOSTIC and e["arm"] == a,
                     row.get("diagnostic"))
                same(f"{where} {a}: summary, cases", e["cases"], row.get("cases"))
                unknown = f" ({e['unknown_pairs']} unknown)" if e["unknown_pairs"] else ""
                # not its Errors column: the maximum over the three label views, not label_cve's errors (FT-002)
                same(f"{where} {a}: primary table", [e["arm"] if e["arm"] != a else None, _word(e["legacy"]),
                                                     *cells[:2], cells[2] + unknown],
                     [primary.get(k) for k in ("selects", "Legacy pair test", "label_cve: recall",
                                               "label_cve: false alarms", "label_cve: complete pairs")])
                if c["verified_pairs"]:
                    word = {p: "complete" for p in e["complete_ids"]} | {p: "unknown" for p in e["unknown_ids"]}
                    mine = {"families": families, "count": _frac(e["complete"], e["pairs"]),
                            "outcomes": [word.get(p["id"], "no") for p in c["verified_pairs"]]}
                    same(f"{where} {a}: pair table", mine, {k: pairs.get(k) for k in mine})
    return {"compared": n, "mismatches": bad}


# -- the outputs ---------------------------------------------------------------------------------------------------

def _pairs(e: Mapping | None) -> str:
    if not e or not e["ran"]:
        return "–"
    return _frac(e["complete"], e["pairs"]) + (f" (+{e['unknown_pairs']} unknown)" if e["unknown_pairs"] else "")


def _line(name: str, e: Mapping) -> str:
    unknown = f" (+{e['unknown_pairs']} unknown)" if e["unknown_pairs"] else ""
    return (f"| {name} | {e['draws']} of {e['of']} | {_frac(e['complete'], e['pairs'])}{unknown} | "
            f"{_frac(e['alerts_unsafe'], e['unsafe'])} | {_frac(e['alerts_safe'], e['safe_ran'])} | {e['errors']} |")


def render(body: Mapping) -> str:
    """fresh_numbers.md from the JSON body."""
    cves, code = body["cves"], body["code"]
    scored = [c for c, x in cves.items() if not x["unavailable"]]
    out = [f"# The fresh test's numbers: {body['export']}", "",
           f"Generated by `{body['command']}` at {body['at']} (`scripts/fresh_tables.py`, code {code.get('commit')}"
           + (", with uncommitted changes" if code.get("uncommitted") else "") + "). "
           "Computed through the scorer's own functions (`stage6_scoring.report_targets`, `arm_scores`, "
           "`pair_outcome`) in its primary view (D-087, reading 1): the method level, the CVE label (`label_cve`), the "
           "named-edit twin rule and accepted labels. Complete pairs: complete over verified pairs. Unsafe caught: "
           "alerts over verified unsafe variants (an error is a miss). False alarms: alerts over the safe variants "
           "that ran (an error is never a quiet), as in the scorer's report. Fit k is draw k. A ladder setting reads "
           "the arm its draw selected. – : the setting has no predictions in that draw.", "",
           f"Evaluator registry: `{body['registry']}`. Inputs (SHA-256): "
           + ", ".join(f"{k} {v[:16]}" for k, v in body["inputs"].items()) + ".", "",
           f"Check against the scorer's report.md: {body['report_check']['compared']} checks (each a cell or a row "
           f"of cells), {len(body['report_check']['mismatches'])} mismatches.", ""]
    if body.get("cohort"):
        k = body["cohort"]
        out += [f"Cohort (assembly.json): admitted {', '.join(k.get('admitted') or [])}; scored "
                f"{', '.join(k.get('scored') or [])}; dispositions "
                + "; ".join(f"{c} {d}" for c, d in (k.get("dispositions") or {}).items())
                + ("; the supplementary export (D-090)" if k.get("supplementary") else "") + ".", ""]
    for c in cves:
        if cves[c]["unavailable"]:
            out += [f"{c} ({cves[c]['target']}) is unavailable: {cves[c]['unavailable']}.", ""]
    out += ["## Complete verified pairs per CVE (fit 1, fit 2)", "",
            "| Setting | " + " | ".join(f"{c} ({len(cves[c]['verified_pairs'])} pairs)" for c in scored) + " |",
            "|---|" + "---|" * len(scored)]
    for kind in ("settings", "other_arms"):
        names = SETTINGS if kind == "settings" else list(body["totals"]["other_arms"])
        if kind == "other_arms" and names:
            out.append("| *other arms* |" + " |" * len(scored))
        out += [f"| {s} | " + " | ".join(", ".join(_pairs(cves[c]["fits"].get(f, {}).get(kind, {}).get(s))
                                                  for f in FITS) for c in scored) + " |" for s in names]
    out += ["", "## Totals over the export", "",
            "| Setting | Draws it ran in | Complete pairs | Unsafe caught | False alarms | Errors |",
            "|---|---|---|---|---|---|"]
    out += [_line(s, e) for s, e in body["totals"]["settings"].items()]
    out += ["", "Other arms (not among D-085's eight settings):", "",
            "| Arm | Draws it ran in | Complete pairs | Unsafe caught | False alarms | Errors |",
            "|---|---|---|---|---|---|"]
    out += [_line(a, e) for a, e in body["totals"]["other_arms"].items()] or ["| none | | | | | |"]
    out += ["", "## Ladder selections", "",
            "| CVE | Fit | Status | " + " | ".join(LADDERS) + " |", "|---|---|---|" + "---|" * len(LADDERS)]
    for c in scored:
        for f, x in cves[c]["fits"].items():
            out.append(f"| {c} | {f} | {x['status']} | " + " | ".join(
                f"{(x['ladders'].get(n) or {}).get('selected')} ({(x['ladders'].get(n) or {}).get('why')})"
                for n in LADDERS) + " |")
    out += ["", "## Per CVE and fit", ""]
    for c in scored:
        x = cves[c]
        out += [f"### {c} ({x['target']})", "",
                "Verified pairs: " + (", ".join(f"{p['id']} ({p['family']})" for p in x["verified_pairs"]) or "none")
                + f". Verified variants: {x['unsafe']} unsafe, {x['safe']} safe.", "",
                "| Fit | Setting | Arm read | Complete pairs | Completed pairs | Unsafe caught | False alarms "
                "| Errors |",
                "|---|---|---|---|---|---|---|---|"]
        for f, fit in x["fits"].items():
            for kind in ("settings", "other_arms"):
                for s, e in fit[kind].items():
                    if not e["ran"]:
                        out.append(f"| {f} | {s} | – | – ({e['why']}) | | | | |")
                        continue
                    label = s if kind == "settings" else f"{s} (other arm)"
                    out.append(f"| {f} | {label} | {e['arm']} | {_pairs(e)} | "
                               f"{', '.join(e['complete_ids']) or '–'} | {_frac(e['alerts_unsafe'], e['unsafe'])} | "
                               f"{_frac(e['alerts_safe'], e['safe_ran'])} | {e['errors']} |")
        out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("export", type=Path, help="the scored export (draws.jsonl, predictions.jsonl, report.md, ...)")
    ap.add_argument("--registry", type=Path, required=True,
                    help="the checkout whose private_evaluation/ is the evaluator registry that scored the export")
    ap.add_argument("--out", type=Path, required=True, help="a folder for fresh_numbers.json and fresh_numbers.md")
    args = ap.parse_args(argv)
    if there := [str(args.out / f) for f in OUTPUTS if (args.out / f).exists()]:
        raise SystemExit(f"{', '.join(there)} exist: the numbers are written once, never over an output")
    if not (args.registry / "private_evaluation").is_dir():
        raise SystemExit(f"{args.registry} has no private_evaluation/: it is not an evaluator registry's checkout")
    if not (args.export / "report.md").is_file():
        raise SystemExit(f"{args.export} has no report.md: the numbers are checked against the scorer's report")
    paths = LwtPaths(repo=args.registry.resolve(), data=LwtPaths.from_env().data)
    cves = numbers(paths, args.export)
    check = check_report(args.export / "report.md", cves)
    if check["mismatches"]:
        raise SystemExit(f"these numbers disagree with {args.export / 'report.md'} in {len(check['mismatches'])} of "
                         f"{check['compared']} checks; nothing was written:\n" + "\n".join(check["mismatches"]))
    assembly = args.export / "assembly.json"
    cohort = json.loads(assembly.read_text()).get("cohort") if assembly.is_file() else None
    body = {"command": "python scripts/fresh_tables.py " + " ".join(sys.argv[1:] if argv is None else argv),
            "at": datetime.now().astimezone().isoformat(timespec="seconds"), "code": code_state(REPO_ROOT),
            "export": str(args.export), "registry": str(paths.private_evaluation), "data_root": str(paths.data),
            "inputs": {f: file_sha256(args.export / f) for f in INPUTS if (args.export / f).is_file()},
            "scoring": {"level": LEVEL, "view": VIEW, "twin_rule": RULE, "statuses": list(STATUSES), "primary": True,
                        "false_alarms": "alerts on safe variants over the safe variants that ran (safe_ran)"},
            "settings": list(SETTINGS), "ladders": {n: list(c) for n, c in LADDERS.items()},
            "cohort": cohort and {**cohort, "queue": list(QUEUE), "reserves": list(RESERVES)},
            "cves": cves, "totals": totals(cves),
            "report_check": {"report": str(args.export / "report.md"), **check}}
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "fresh_numbers.json").open("x") as f:
        f.write(json.dumps(body, indent=2) + "\n")
    with (args.out / "fresh_numbers.md").open("x") as f:
        f.write(render(body))
    print(json.dumps({"cves": list(cves), "checks_against_report": check["compared"], "mismatches": 0,
                      "out": str(args.out)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
