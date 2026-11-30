#!/usr/bin/env python3
r"""Write tables/tab_extend_fresh.tex: the fresh test's results (D-085 to D-092), in the placeholder's layout.

    python3 -I tables/make_fresh_table.py [--numbers FILE] [--installed FILE] [--factoring FILE] [--out FILE]

Inputs, by default from the fresh test's folder F=$LWT_DATA_ROOT/data/fresh-v2:
- --numbers: F/fresh-tables/export/fresh_numbers.json, which scripts/fresh_tables.py (lwt, branch fresh-tables) wrote
  from the criterion's export F/export after checking it against the scorer's report.md there: per setting, CVE and
  fit, the complete verified pairs (with their ids), the verified unsafe variants caught and the ladders' selections, in
  the scorer's primary view (method level, CVE label, named-edit twin rule, accepted labels; D-087 reading 1).
- --installed and --factoring: F/criterion-installed/criterion.json and F/criterion-factoring/criterion.json,
  lwt.fresh_criterion's two runs on that export: item 3's installed-slot reading (primary, D-089) and D-087's reading 5.

Layout (the placeholder's): rows are D-085's eight settings (the method's row shaded), the method's selected candidate
per fit, items 1 and 2 (the same under both readings), item 3 under each reading and the decision under both (the
installed slot first). Columns are the queue's places as D-092 fills them (PLACES): jLEMS, Bytecode Viewer, and JMRI in
the place of QTIWorks, which has no verified pair (D-087 reading 12); then "Unsafe caught", the verified unsafe variants
a setting detects over both fits of the three. A cell reads "fit 1, fit 2": the verified pairs completed ("+k?": k more
pairs that missing verdicts leave unknown).

Checks, each of which stops the script before anything is written (review rounds 1 and 2):
- the numbers: their own check against report.md found no mismatch; the scorer's primary view; the export holds D-092's
  CVEs, and its cohort fills the places as PLACES does, under D-085's queue and reserves; fit k holds draw k; pair ids
  are unique and each printed count is the length of its list; each draw's unsafe variants are its CVE's, and each
  "Unsafe caught" cell (hits, denominator and draws covered) is the setting's total in the same file (round 2: FT-007,
  FT-011, FT-015);
- each criterion run on its own: the method level, the named-edit rule, accepted labels only, one host and the
  empty-slot reading it is given as, both as recorded and in its command; fit k is draw k; D-085's queue and reserves in
  order and D-092's places; its inputs are exactly the export's two record files, its schedule and the dispositions file
  the export's cohort names (by role and SHA-256), and nothing more;
- the numbers against each run: no CVE the numbers mark unavailable is scored (FT-014); per CVE the verified pairs
  (anchor, twin, family), and per fit the status, the ladders' selections (the method and the gated built-in rule) and,
  for QLCoder's query, the gated built-in rule, the method, the empty slot and the built-in rule alone, each verified
  pair's outcome (complete, no or unknown) and the counts printed of complete and unknown pairs (FT-007);
- the two runs against each other: everything but item 3 and the run's own record (its command, time, code): the inputs,
  options and cohort, items 1 and 2, and per CVE its pairs, host, repairs (ids, families, counts) and, per fit, its
  status, selections, completions and lost pairs, so that what the table prints once holds under both readings.

An absent input prints \pend in its cells. The header comment names each input with its SHA-256 prefix. No number is
typed by hand. Only the standard library is used. Its synthetic end-to-end test is in lwt's tests/test_fresh_tables.py.
"""

from __future__ import annotations

import os
import argparse
import hashlib
import json
import shlex
from pathlib import Path

HERE = Path(__file__).resolve().parent
FRESH = Path(os.environ.get("LWT_DATA_ROOT", Path.home() / "qlvet-data")) / "data" / "fresh-v2"
NUMBERS = FRESH / "fresh-tables" / "export" / "fresh_numbers.json"
CRITERION = {"installed": FRESH / "criterion-installed" / "criterion.json",       # item 3's primary reading (D-089)
             "factoring": FRESH / "criterion-factoring" / "criterion.json"}       # D-087's reading 5, beside it
QUEUE = ("CVE-2022-4583", "CVE-2022-21675", "CVE-2022-39367")       # D-085's queue (amendment of 24 Nov 17:20)
RESERVES = ("CVE-2025-14311", "CVE-2026-23907", "CVE-2026-79653")   # its reserves (amendment of 17:53), in order
PLACES = (("CVE-2022-4583", "CVE-2022-4583"), ("CVE-2022-21675", "CVE-2022-21675"),   # D-092: (queued CVE, the CVE
          ("CVE-2022-39367", "CVE-2025-14311"))                     # scored in its place); QTIWorks -> JMRI
SCORED = [c for _, c in PLACES]                                      # the criterion's CVEs, in the places' order
NAMES = {"CVE-2022-4583": "jLEMS", "CVE-2022-21675": "Bytecode Viewer", "CVE-2022-39367": "QTIWorks",
         "CVE-2025-14311": "JMRI", "CVE-2026-23907": "PDFBox", "CVE-2026-79653": "SW360"}
FREES = ("label failure", "no verified pair", "ineligible")   # lwt.fresh_criterion.METHOD_INDEPENDENT: frees a place
# Printed rows, in groups separated by a rule: (setting in the scorer's records, plain name); the method's row is
# shaded.
ROWS = [[("original", "QLCoder's query (untouched)"), ("none", "Empty slot"), ("gated_builtin", "Gated built-in rule"),
         ("learned", "Replace (Stage~6's method)")],
        [("v2", "The method (extend, then verify)"), ("v2_top1", "Ablation: the offered entry alone (ladder)"),
         ("union", "Ablation: the unscoped union (plain)"), ("hand_written", "Hand-written rule (control)")]]
METHOD = "v2"
CANDIDATES = {"scoped_union": "scoped slot", "scoped_union_top1": "offered entry", "builtin": "built-in rule",
              "original": "QLCoder's query"}      # the method's ladder, in order (D-085's amendment of 25 Nov 07:57)
FAMILIES = {"T07F": "check on another value", "T08F": "result ignored", "T09F": "check after the write",
            "T04B": "helper result ignored"}      # each pair's twin family (lwt.stage6_scoring.TWIN_EDITS)
DRAW = {"fit1": 1, "fit2": 2}                    # fit k is draw k (lwt.fresh_criterion.FITS)
FITS = tuple(DRAW)
CHECKED = ("original", "gated_builtin", "v2", "none", "builtin")   # the criterion's settings (lwt.fresh_criterion)
OPTIONS = {"level": "method", "twin_rule": "named_edit", "statuses": ["accepted"], "one_host": True}   # D-087's
READING_ONLY = ("empty_slot", "decision", "why", "missing", "missing_counts", "command", "at", "code")  # may differ
FIT_READING_ONLY = ("empty_slot_comparator", "lost_detections")    # between the two runs: item 3 and the run itself
PEND = r"\pend"
WORD = {True: "yes", False: "no", None: "undecided"}


def read(path: Path) -> tuple[dict | None, str]:
    """PATH's JSON and a provenance note, or (None, the note that it is absent)."""
    if not path.is_file():
        return None, f"{path} (absent: its cells print \\pend)"
    text = path.read_text()
    return json.loads(text), f"{path} (SHA-256 prefix {hashlib.sha256(text.encode()).hexdigest()[:16]})"


def places(queue, reserves, dispositions: dict) -> tuple:
    """(queued CVE, the CVE that holds its place) for each place of QUEUE (D-087, reading 12): a queued CVE keeps its
    place unless its disposition frees it (FREES); the freed places go, in order, to the RESERVES whose dispositions do
    not free them, in order; a place that no reserve fills holds None."""
    admitted = iter([r for r in reserves if r in dispositions and dispositions[r] not in FREES])
    return tuple((c, c if dispositions.get(c) not in FREES else next(admitted, None)) for c in queue)


def run_args(run: dict) -> argparse.Namespace:
    """The arguments of the `python -m lwt.fresh_criterion` command that wrote RUN (its "command"), parsed as that
    command parses them."""
    words = shlex.split(run["command"])
    if words[:3] != ["python", "-m", "lwt.fresh_criterion"]:
        raise SystemExit(f"not a criterion run's command: {run['command']}")
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("records", nargs="+")
    for option in ("--out", "--dispositions", "--queue", "--reserves", "--schedule", "--statuses", "--twin-rule",
                   "--level", "--empty-slot"):
        ap.add_argument(option)
    ap.add_argument("--two-hosts", action="store_true")
    return ap.parse_args(words[3:])


def check_numbers(n: dict) -> list[str]:
    """What is wrong with the numbers N on their own (see the docstring)."""
    bad = [f"the numbers' check against report.md found {len(n['report_check']['mismatches'])} mismatches"
           ] if n["report_check"]["mismatches"] else []
    view = {"level": n["scoring"]["level"], "view": n["scoring"]["view"], "twin_rule": n["scoring"]["twin_rule"],
            "statuses": n["scoring"]["statuses"]}
    if view != {"level": "method", "view": "label_cve", "twin_rule": "named_edit", "statuses": ["accepted"]}:
        bad.append(f"the numbers are not in the scorer's primary view: {view}")
    if list(n["cves"]) != SCORED:
        bad.append(f"the export holds {list(n['cves'])}, not D-092's {SCORED}")
    k = n.get("cohort") or {}
    if (k.get("supplementary") is not False or (k.get("queue"), k.get("reserves")) != (list(QUEUE), list(RESERVES))
            or places(QUEUE, RESERVES, k.get("dispositions") or {}) != PLACES or k.get("scored") != SCORED):
        bad.append(f"the export's cohort does not fill D-085's queue as D-092 does ({k or 'no cohort'})")
    for c, x in n["cves"].items():
        if x["unavailable"]:
            continue                                                 # its cells print \pend
        ids = [p["id"] for p in x["verified_pairs"]]
        if len(set(ids)) != len(ids):                                # review FT-007
            bad.append(f"{c}: its verified pair ids {ids} repeat one")
        if sorted(x["fits"]) != list(FITS):
            bad.append(f"{c}: fits {sorted(x['fits'])}, not {list(FITS)}")
        bad += [f"{c}: {f} holds draw {fit['draw']}, not draw {DRAW.get(f)}" for f, fit in x["fits"].items()
                if fit["draw"] != DRAW.get(f)]                       # review FT-011
        for f, fit in x["fits"].items():
            for s, e in {**fit["settings"], **fit["other_arms"]}.items():
                if not e["ran"]:
                    continue
                if (e["complete"], e["unknown_pairs"], e["pairs"]) != (
                        len(e["complete_ids"]), len(e["unknown_ids"]), len(ids)) \
                        or not set(e["complete_ids"]) | set(e["unknown_ids"]) <= set(ids) \
                        or set(e["complete_ids"]) & set(e["unknown_ids"]):
                    bad.append(f"{c} {f} {s}: its counts {e['complete']}, {e['unknown_pairs']} and {e['pairs']} are "
                               f"not its pair ids' ({e['complete_ids']}, {e['unknown_ids']}; verified {ids})")
                if any(len(set(v)) != len(v) for v in (e["complete_ids"], e["unknown_ids"])):
                    bad.append(f"{c} {f} {s}: its pair ids repeat one ({e['complete_ids']}, {e['unknown_ids']})")
                if e["unsafe"] != x["unsafe"]:                       # review FT-015: each draw's denominator
                    bad.append(f"{c} {f} {s}: {e['unsafe']} unsafe variants, not its CVE's {x['unsafe']}")
    fits = [fit for x in n["cves"].values() if not x["unavailable"] for fit in x["fits"].values()]
    for s in (s for group in ROWS for s, _ in group):                # review FT-015: the Unsafe caught column
        ran = [fit["settings"][s] for fit in fits if fit["settings"][s]["ran"]]
        got = {"draws": len(ran), "of": len(fits), "alerts_unsafe": sum(e["alerts_unsafe"] for e in ran),
               "unsafe": sum(e["unsafe"] for e in ran)}
        total = {k: n["totals"]["settings"][s][k] for k in got}
        if got != total:
            bad.append(f"{s}: Unsafe caught sums {got} over the CVEs' fits, but its total is {total}")
    return bad


def check_run(reading: str, r: dict, n: dict | None) -> list[str]:
    """What is wrong with criterion run R, given as READING, on its own and against the numbers N (see the
    docstring)."""
    a = run_args(r)
    want = {**OPTIONS, "empty_slot": reading}
    recorded = {"level": r["level"], "twin_rule": r["twin_rule"], "statuses": r["statuses"], "one_host": r["one_host"],
                "empty_slot": r["empty_slot"]["option"]}
    command = {"level": a.level or "method", "twin_rule": a.twin_rule or "named_edit",
               "statuses": (a.statuses or "accepted").split(","), "one_host": not a.two_hosts,
               "empty_slot": a.empty_slot or "factoring"}                # lwt.fresh_criterion's defaults
    bad = [f"criterion ({reading}): its {how} options {got} are not {want}"
           for how, got in (("recorded", recorded), ("command's", command)) if got != want]
    if r.get("fits") != DRAW:                                        # review FT-011: fit k is draw k
        bad.append(f"criterion ({reading}): its fits {r.get('fits')} are not {DRAW}")
    rule = r["reserve_rule"]
    if (rule["queue"], rule["reserves"]) != (list(QUEUE), list(RESERVES)):
        bad.append(f"criterion ({reading}): queue {rule['queue']} and reserves {rule['reserves']} are not D-085's")
    if places(rule["queue"], rule["reserves"], rule["dispositions"]) != PLACES or rule["scored"] != SCORED \
            or r["cves_scored"] != SCORED:
        bad.append(f"criterion ({reading}): its places {places(rule['queue'], rule['reserves'], rule['dispositions'])} "
                   f"and scored CVEs {r['cves_scored']} are not D-092's")
    roles = {"records": [str(Path(p)) for p in a.records], "schedule": a.schedule and str(Path(a.schedule)),
             "dispositions": a.dispositions and str(Path(a.dispositions))}
    if set(r["inputs"]) != {*roles["records"], roles["schedule"], roles["dispositions"]}:
        bad.append(f"criterion ({reading}): its inputs {sorted(r['inputs'])} are not exactly its records, schedule and "
                   "dispositions")
    elif n is not None:
        k = n.get("cohort") or {}
        got = {"records": sorted(r["inputs"][p] for p in roles["records"]),
               "schedule": r["inputs"][roles["schedule"]], "dispositions": r["inputs"][roles["dispositions"]]}
        export = {"records": sorted(n["inputs"][f] for f in ("draws.jsonl", "predictions.jsonl")),
                  "schedule": n["inputs"].get("targets.json"), "dispositions": (k.get("source") or {}).get("sha256")}
        bad += [f"criterion ({reading}): its {role} ({got[role]}) are not the export's ({export[role]})"
                for role in got if got[role] != export[role]]
        if rule["dispositions"] != k.get("dispositions"):
            bad.append(f"criterion ({reading}): its dispositions are not the export's cohort's")
    return bad


def check_cves(reading: str, r: dict, n: dict) -> list[str]:
    """The numbers N against criterion run R, CVE by CVE and fit by fit (see the docstring)."""
    bad = []
    for c in SCORED:
        x, y = n["cves"].get(c), r["cves"].get(c)
        if not x or not y:
            continue                                                 # both lists of CVEs are checked on their own
        if x["unavailable"]:                                         # review FT-014
            bad.append(f"{c}: criterion ({reading}) scores it, but the numbers mark it unavailable "
                       f"({x['unavailable']})")
            continue
        ids = [p["id"] for p in x["verified_pairs"]]
        mine = [(*p["id"].split("/"), p["family"]) for p in x["verified_pairs"]]
        theirs = [(p["anchor"], p["twin"], p["family"]) for p in y["pairs"].values()]
        if ids != list(y["pairs"]) or mine != theirs:
            bad.append(f"{c}: verified pairs {mine} in the numbers, {theirs} in the criterion ({reading})")
        if not y["scorable"]:
            continue                                                 # no fit evidence; the criterion says why
        for f in FITS:
            fx, fy = x["fits"].get(f), y["fits"].get(f)
            if not fx or not fy:
                bad.append(f"{c} {f}: absent from the {'numbers' if not fx else 'criterion'} ({reading})")
                continue
            if fx["status"] != fy["status"]:
                bad.append(f"{c} {f}: status {fx['status']} in the numbers, {fy['status']} in the criterion "
                           f"({reading})")
            for s in ("v2", "gated_builtin"):
                if (fx["ladders"].get(s) or {}).get("selected") != fy["arms"][s]:
                    bad.append(f"{c} {f}: {s} selects {(fx['ladders'].get(s) or {}).get('selected')} in the numbers "
                               f"and {fy['arms'][s]} in the criterion ({reading})")
            for s in CHECKED:
                e = fx["settings"].get(s) or fx["other_arms"].get(s) or {"ran": False}
                outcome = fy["completes"][s]
                if e["ran"]:
                    got = {p: "complete" if p in e["complete_ids"] else "unknown" if p in e["unknown_ids"] else "no"
                           for p in ids}
                    if got != outcome:
                        bad.append(f"{c} {f}: {s}'s pair outcomes {got} in the numbers, {outcome} in the criterion "
                                   f"({reading})")
                    counts = tuple(sum(o == word for o in outcome.values()) for word in ("complete", "unknown"))
                    if (e["complete"], e["unknown_pairs"]) != counts:        # review FT-007: the printed counts
                        bad.append(f"{c} {f}: {s} prints {e['complete']} complete and {e['unknown_pairs']} unknown "
                                   f"pairs, the criterion ({reading}) counts {counts[0]} and {counts[1]}")
                elif "complete" in outcome.values():
                    bad.append(f"{c} {f}: {s} has no predictions in the numbers but completes pairs in the criterion "
                               f"({reading})")
    return bad


def shared(r: dict) -> dict:
    """Criterion run R without what may differ between the two readings: item 3 and the run's own record."""
    out = {k: v for k, v in r.items() if k not in READING_ONLY}
    out["items"] = {k: v for k, v in r["items"].items() if k != "3"}
    out["cves"] = {c: {**x, "fits": {f: {k: v for k, v in fit.items() if k not in FIT_READING_ONLY}
                                     for f, fit in (x.get("fits") or {}).items()}} for c, x in r["cves"].items()}
    return out


def check_readings(a: dict, b: dict) -> list[str]:
    """Where the two runs A (installed) and B (factoring) differ in anything but item 3 (`shared`)."""
    sa, sb = shared(a), shared(b)
    bad = [f"the two readings differ in {k}" for k in sorted(set(sa) | set(sb))
           if k != "cves" and sa.get(k) != sb.get(k)]
    for c in sorted(set(sa["cves"]) | set(sb["cves"])):
        xa, xb = sa["cves"].get(c) or {}, sb["cves"].get(c) or {}
        bad += [f"the two readings differ on {c}'s {k}" for k in sorted(set(xa) | set(xb))
                if k != "fits" and xa.get(k) != xb.get(k)]
        for f in sorted(set(xa.get("fits") or {}) | set(xb.get("fits") or {})):
            fa, fb = (xa.get("fits") or {}).get(f) or {}, (xb.get("fits") or {}).get(f) or {}
            bad += [f"the two readings differ on {c} {f}'s {k}" for k in sorted(set(fa) | set(fb))
                    if fa.get(k) != fb.get(k)]
    return bad


def pairs_cell(x: dict | None, setting: str) -> str:
    """SETTING's complete verified pairs in fit 1 and fit 2 of a CVE's numbers X ("+k?": k more left unknown)."""
    out = []
    for fit in FITS:
        e = (((x or {}).get("fits") or {}).get(fit) or {}).get("settings", {}).get(setting) or {"ran": False}
        if not e["ran"]:
            out.append(PEND)
        else:
            out.append(f"{e['complete']}" + (f"+{e['unknown_pairs']}?" if e["unknown_pairs"] else ""))
    return ", ".join(out)


def unsafe_cell(xs: list[dict | None], setting: str) -> str:
    """The verified unsafe variants SETTING detects over both fits of the CVEs' numbers XS; \\pend if any is absent."""
    es = [((x["fits"].get(fit) or {}).get("settings") or {}).get(setting) if x else None for x in xs for fit in FITS]
    if not es or not all(e and e["ran"] for e in es):
        return PEND
    return f"{sum(e['alerts_unsafe'] for e in es)}/{sum(e['unsafe'] for e in es)}"


def tex(text: str) -> str:
    return text.replace("_", r"\_")


def selected_cell(x: dict | None, y: dict | None) -> str:
    """The arm the method's ladder selected in each fit: the numbers' X, else the criterion's Y (checked equal)."""
    out = []
    for fit in FITS:
        arm = ((((x or {}).get("fits") or {}).get(fit) or {}).get("ladders") or {}).get(METHOD, {}).get("selected")
        if arm is None:
            arm = (((y or {}).get("fits") or {}).get(fit) or {}).get("arms", {}).get(METHOD)
        out.append(CANDIDATES.get(arm, tex(arm or "")) or PEND)
    return ", ".join(out)


def fits_cell(r: dict | None, item: str) -> str:
    if r is None:
        return f"fit 1: {PEND}; fit 2: {PEND}"
    return f"fit 1: {WORD[r['items'][item]['fit1']]}; fit 2: {WORD[r['items'][item]['fit2']]}"


def item2_cell(r: dict | None) -> str:
    """Item 2's value and the pairs behind it: per CVE, the common repairs that count (and those undecided)."""
    if r is None:
        return PEND

    def named(value: bool | None) -> list[str]:
        out = []
        for c in SCORED:
            got = [x["family"] for x in r["cves"].get(c, {}).get("repairs", ()) if x["counts"] is value]
            if got:
                out.append(f"{NAMES[c]} ({', '.join(FAMILIES.get(f, tex(f)) for f in got)})")
        return out

    text, counted, undecided = WORD[r["items"]["2"]], named(True), named(None)
    if counted:      # "only" where the repairs that count are too few
        text += ": " + ("only " if r["items"]["2"] is False else "") + "; ".join(counted)
    if undecided:
        text += "; undecided: " + "; ".join(undecided)
    return text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--numbers", type=Path, default=NUMBERS, help="fresh_numbers.json of the criterion's export")
    ap.add_argument("--installed", type=Path, default=CRITERION["installed"], help="criterion.json, installed slot")
    ap.add_argument("--factoring", type=Path, default=CRITERION["factoring"], help="criterion.json, D-087 reading 5")
    ap.add_argument("--out", type=Path, default=HERE / "tab_extend_fresh.tex")
    args = ap.parse_args(argv)

    n, note = read(args.numbers)
    sources = [note if n is None else
               f"{note}; written at {n['at']} by scripts/fresh_tables.py, code {(n['code'].get('commit') or '?')[:7]}"
               f"{' with uncommitted changes' if n['code'].get('uncommitted') else ''}, from {n['export']}; checked "
               f"against its report.md in {n['report_check']['compared']} checks, no mismatch"]
    runs = {}
    for reading, path in (("installed", args.installed), ("factoring", args.factoring)):
        r, note = read(path)
        sources.append(note if r is None else f"{note}; criterion, --empty-slot {r['empty_slot']['option']} "
                       f"({r['empty_slot']['reading']}), decision {r['decision']}, at {r['at']}")
        if r is not None:
            runs[reading] = r
    bad = check_numbers(n) if n is not None else []
    for reading, r in runs.items():
        bad += check_run(reading, r, n) + (check_cves(reading, r, n) if n is not None else [])
    if len(runs) == 2:
        bad += check_readings(runs["installed"], runs["factoring"])
    if bad:
        raise SystemExit("not written; the inputs disagree:\n" + "\n".join(bad))

    installed, factoring = runs.get("installed"), runs.get("factoring")
    either = installed or factoring                  # items 1 and 2, repairs and selections: the same in both
    cves = {c: x for c, x in (n or {}).get("cves", {}).items() if not x["unavailable"]}
    dispositions = (either or {}).get("reserve_rule", {}).get("dispositions") or ((n or {}).get("cohort") or {}).get(
        "dispositions") or {}
    lines = ["% GENERATED by tables/make_fresh_table.py -- do not edit by hand (tab:extend-fresh).",
             "% The fresh test (D-085 to D-092). Rows: D-085's eight settings; a cell is \"fit 1, fit 2\", the "
             "verified pairs the setting completes",
             "% on the CVE (the scorer's primary view: method level, CVE label, named-edit twin rule, accepted labels; "
             "D-087 reading 1;",
             "% \"+k?\": k more pairs left unknown by missing verdicts); Unsafe caught: verified unsafe variants "
             "detected over both fits",
             "% of the CVEs. Then the method's selected candidate per fit and lwt.fresh_criterion's items and "
             "decision: items 1 and 2",
             "% (checked the same under both readings of the empty slot), item 3 and the decision under the "
             "installed-slot reading",
             "% (primary, D-089) and D-087's reading 5. \\pend: absent.",
             "% Columns (D-092; D-087 reading 12): " + "; ".join(
                 f"{NAMES[c]} {c}" + ("" if c == q else f" in the place of {NAMES[q]} {q} "
                                       f"({dispositions.get(q, 'D-092')})") for q, c in PLACES) + ".",
             *(f"% Input: {s}" for s in sources)]
    for c in SCORED:
        if x := cves.get(c):
            lines.append(f"% {NAMES[c]}: {len(x['verified_pairs'])} verified pairs ("
                         + ", ".join(f"{p['id']} {p['family']}" for p in x["verified_pairs"]) + f"); {x['unsafe']} "
                         f"verified unsafe and {x['safe']} safe variants per fit; fit statuses "
                         + ", ".join(f"{f} {x['fits'][f]['status']}" for f in FITS) + ".")
    if either is not None:
        counted = [f"{c} {x['pair']} ({x['family']})" for c in SCORED for x in either["cves"][c]["repairs"]
                   if x["counts"] is not False]
        lines.append(f"% Item 2's pairs that count or may count: {'; '.join(counted) or 'none'}.")
    for reading, r in runs.items():
        lines += [f"% Why ({reading}): {w}" for w in r["why"]]
    lines += [r"\begin{tabular}{l|ccc|c}", r"\toprule",
              r"\textbf{Setting} & " + " & ".join(rf"\textbf{{{NAMES[c]}}}" for c in SCORED)
              + r" & \textbf{Unsafe caught} \\"]
    for group in ROWS:
        lines.append(r"\midrule")
        for setting, name in group:
            row = [name, *(pairs_cell(cves.get(c), setting) for c in SCORED),
                   unsafe_cell([cves.get(c) for c in SCORED], setting)]
            if setting == METHOD:
                row = [r"\cellcolor{oursrow}" + x for x in row]
            lines.append(" & ".join(row) + r" \\")
    lines += [r"\midrule",
              "The method's selected candidate & " + " & ".join(
                  selected_cell(cves.get(c), ((either or {}).get("cves") or {}).get(c)) for c in SCORED) + r" & \\",
              r"Item 1: no verified pair lost & \multicolumn{4}{c}{" + fits_cell(either, "1") + r"} \\",
              r"Item 2: a common repair (its pairs) & \multicolumn{4}{c}{" + item2_cell(either) + r"} \\",
              r"Item 3, the installed-slot reading (primary) & \multicolumn{4}{c}{" + fits_cell(installed, "3")
              + r"} \\",
              r"Item 3, D-087's reading 5 & \multicolumn{4}{c}{" + fits_cell(factoring, "3") + r"} \\",
              r"Decision (installed slot; reading 5) & \multicolumn{4}{c}{"
              + f"{installed['decision'] if installed else PEND}; {factoring['decision'] if factoring else PEND}"
              + r"} \\",
              r"\bottomrule", r"\end{tabular}"]
    args.out.write_text("\n".join(lines) + "\n")
    print(f"wrote {args.out}: decision {installed['decision'] if installed else 'absent'} (installed), "
          f"{factoring['decision'] if factoring else 'absent'} (reading 5)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
