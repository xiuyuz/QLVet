"""Post-hoc replay of D-085's method as built on branch s6-v2 (D-086 and its amendments) on Stage 6's 12 first-round
draws, and of its ladders on the scale check's factored CVEs. Exploratory: the six targets are burned, and the fresh
test stays untouched. Commit 2815cbb of this script ran s6-v2 at 3d87149 (paused, superseded); this one runs the code
of D-086's amendments 2 to 4 (289c8c9, d2cb9aa, 10addc7), whose ladders select on the target side; since 10addc7
(review V2-012) a draw's swaps are exported as its `select` record validated them (`extended(record, selection)`).

Run with the s6-v2 code: its `lwt` first on PYTHONPATH, from a checkout of s6-v2 whose private_evaluation is the
registry that scored the bundle (the main study's `export`: the launch checkout's; the extension's `export-extra`:
lwt-s6-extra's). Predict and the scorer read the specs, labels and blind audits there. Selection and the scale check
read no registry: QLCoder's own pair test runs on each target's public reference pair. No model is called; CodeQL runs
through CodeQLRunner (its machine-wide slots, explicit threads and RAM). Every output goes under
$LWT_DATA_ROOT/data/stage6-v2-replay/<TAG>/ (--tag, the s6-v2 commit); nothing recorded is written.

    python scripts/stage6_v2_replay.py --tag T replay --bundle export      the scorer on the recorded bundle as it is
    python scripts/stage6_v2_replay.py --tag T build --bundle export       `python -m lwt.stage6_target extend` on each
                                                                          draw: the two swaps, compiled
    python scripts/stage6_v2_replay.py --tag T select --bundle export      `python -m lwt.stage6_target select` on each
                                                                          draw (its ladders, under the CVE's lock)
    python scripts/stage6_v2_replay.py --tag T predict --bundle export     the swaps' predictions on the recorded cohort
    python scripts/stage6_v2_replay.py --tag T check-predict --bundle export   recorded arms predicted again here
    python scripts/stage6_v2_replay.py --tag T score --bundle export       the bundle with the swaps and the selections
                                                                          (`stage6_target.extended`), the scorer's
                                                                          report on it, and numbers.json
    python scripts/stage6_v2_replay.py --tag T diffs --bundle export       each case where scoped_union differs from
                                                                          union or builtin: a repair or a loss
    python scripts/stage6_v2_replay.py --tag T --earlier E1,E2 compare --bundle export   each case where scoped_union
                                                                          or v2 changed since each E: repair or loss
    python scripts/stage6_v2_replay.py --tag T table                       per-draw and pooled tables (both bundles)
    python scripts/stage6_v2_replay.py --tag T scale-build                 the two swaps for every factored fit
    python scripts/stage6_v2_replay.py --tag T scale-select [--workers 3]  each fit's ladders as `select` makes them
    python scripts/stage6_v2_replay.py --tag T scale-table                 the ladders' pair-test passes per fit
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from lwt.config import REPO_ROOT, LwtPaths
from lwt.provenance import code_state
from stage6_union_explore import (BUNDLES, FOUR, KARAF, NAMES, THREADS, RAM_MB, _frac, _pool, bundle_dir, cohort,
                                  jsonl, now, read_json, runner_for, sections, write_json)

SETTINGS = ("--level", "method", "--twin-rule", "named_edit", "--statuses", "accepted")    # the recorded scoring's
SWAPS = ("scoped_union", "union")                       # lwt.stage6_records.EXTENSIONS
LADDER_NAMES = ("v2", "gated_builtin")                  # lwt.stage6_records.LADDERS
TABLE_ARMS = ("original", "none", "builtin", "learned", "hand_written", "union", "scoped_union", "v2", "gated_builtin")
LEVELS = ("method", "operation")
CHECKED = ("method", "method_with_sink", "operation", "operation_lines", "alerts_at_operation", "error_kind", "db_key",
           "result_key")
TAG: str | None = None                                  # the s6-v2 commit replayed (--tag)
EARLIER: tuple[str, ...] = ("3d87149",)               # the replays compared with (--earlier); 3d87149 lies in the base


def base(paths: LwtPaths) -> Path:
    return paths.data / "data" / "stage6-v2-replay"


def root(paths: LwtPaths) -> Path:
    return base(paths) / TAG if TAG else base(paths)


def earlier_root(paths: LwtPaths, tag: str | None = None) -> Path:
    """An earlier replay's outputs (TAG, by default the first of EARLIER): the paused 3d87149 replay wrote into the base
    folder, every later one into <base>/<tag>."""
    tag = tag or EARLIER[0]
    return base(paths) if tag == "3d87149" else base(paths) / tag


def draw_dir(record: dict) -> Path:
    """A recorded draw's folder, from its original query (<schedule>/<CVE>-d<k>/original/query.ql)."""
    return Path(record["arms"]["original"]).parents[1]


def swaps_dir(paths: LwtPaths, draw: Path) -> Path:
    return root(paths) / "swaps" / draw.parent.name / draw.name


def extend(draw: Path, out: Path) -> dict:
    """`python -m lwt.stage6_target extend` on the recorded draw (or scale-check fit) folder DRAW into OUT, once, logged
    beside OUT; its extensions.json's arms."""
    if not (out / "extensions.json").exists():
        out.parent.mkdir(parents=True, exist_ok=True)
        with (out.parent / f"{out.name}.log").open("a") as log:
            subprocess.run([sys.executable, "-m", "lwt.stage6_target", "extend", "--draw", str(draw), "--out", str(out)],
                           stdout=log, stderr=subprocess.STDOUT, check=True)
    return json.loads((out / "extensions.json").read_text())["arms"]


def _status(arms: dict) -> dict:
    return {a: x.get("compiles") if x.get("status") == "built" else x.get("why") for a, x in arms.items()}


# -- the main study and the extension ------------------------------------------------------------------------------------

def replay(paths: LwtPaths, bundle: str) -> dict:
    """The scorer on the recorded BUNDLE as it is (no ladders in its records: scored as before), into
    <root>/replay/<bundle>, with the recorded settings and title; its report.md must equal the recorded one but for the
    "Generated by" line, and its decisions.json byte for byte (runbook §8)."""
    src, out = bundle_dir(paths, bundle), root(paths) / "replay" / bundle
    if out.exists():
        raise SystemExit(f"{out} exists: the replay is made once")
    out.mkdir(parents=True)
    title = (src / "report.md").read_text().splitlines()[0].removeprefix("# ")
    subprocess.run([sys.executable, "-m", "lwt.stage6_scoring", "report", str(src / "draws.jsonl"),
                    str(src / "predictions.jsonl"), "--out", str(out / "report.md"), "--schedule",
                    str(src / "targets.json"), "--decisions", str(out / "decisions.json"), *SETTINGS, "--title", title],
                   check=True)

    def kept(p: Path) -> list[str]:
        return [line for line in p.read_text().splitlines() if not line.startswith("Generated by ")]
    rec = {"at": now(), "bundle": str(src), "report_same_but_generated_by": kept(src / "report.md") == kept(out / "report.md"),
           "decisions_same": (src / "decisions.json").read_bytes() == (out / "decisions.json").read_bytes(),
           "code": code_state(REPO_ROOT)}
    write_json(out / "replay.json", rec)
    return {k: rec[k] for k in ("report_same_but_generated_by", "decisions_same")}


def build(paths: LwtPaths, bundle: str, workers: int = 4) -> dict:
    """D-085's two swaps for each draw of BUNDLE, by the s6-v2 command itself, under <root>/swaps/<schedule>/<draw>."""
    rows = jsonl(bundle_dir(paths, bundle) / "draws.jsonl")

    def one(r: dict) -> tuple[str, dict]:
        d = draw_dir(r)
        return f"{r['target']} draw {r['draw']}", _status(extend(d, swaps_dir(paths, d)))
    with ThreadPoolExecutor(workers) as pool:
        return dict(pool.map(one, rows))


def select(paths: LwtPaths, bundle: str, workers: int = 3) -> dict:
    """Each draw's ladders, by the s6-v2 command itself (`python -m lwt.stage6_target select`, `select_recorded`: each
    candidate that was built and compiles on the draw's public reference pair, judged by QLCoder's own pair test with
    the draw's QLCoder run's copy of upstream), written to the draw's swaps folder as ladders.json, once, under the CVE's
    lock; draws of different CVEs in parallel."""
    from lwt.process import cve_lock
    rows = jsonl(bundle_dir(paths, bundle) / "draws.jsonl")

    def one(r: dict) -> tuple[str, dict]:
        d = draw_dir(r)
        out = swaps_dir(paths, d)
        if not (out / "ladders.json").exists():
            with cve_lock(r["cve"], paths.data) as held, (out.parent / f"{out.name}.select.log").open("a") as log:
                subprocess.run([sys.executable, "-m", "lwt.stage6_target", "select", "--draw", str(d), "--extensions",
                                str(out)], stdout=log, stderr=subprocess.STDOUT, check=True, env={**os.environ, **held})
        lad = json.loads((out / "ladders.json").read_text())["ladders"]
        return f"{r['target']} draw {r['draw']}", {n: (s["selected"], s["why"]) for n, s in lad.items()}
    by_cve: dict[str, list[dict]] = {}
    for r in rows:
        by_cve.setdefault(r["cve"], []).append(r)
    with ThreadPoolExecutor(workers) as pool:
        return {k: v for got in pool.map(lambda rs: [one(r) for r in rs], by_cve.values()) for k, v in got}


def _selection(paths: LwtPaths, record: dict) -> dict | None:
    """The draw's `select` record (ladders.json), or None before `select` ran."""
    return read_json(swaps_dir(paths, draw_dir(record)) / "ladders.json")


def _swaps(paths: LwtPaths, record: dict) -> dict:
    """The draw's swaps as its `select` record validated them (compile status after any retry; review V2-012), else
    as `extend` built them."""
    sel = _selection(paths, record) or {}
    if "extensions" in sel:
        return sel["extensions"]
    return json.loads((swaps_dir(paths, draw_dir(record)) / "extensions.json").read_text())["arms"]


def predict(paths: LwtPaths, bundle: str, workers: int) -> dict:
    """The swaps of BUNDLE's draws that compile, on the cases the recorded predictions cover, through the scorer's own
    `predict_records`, each draw's cases and databases checked against the recorded ones; none on a draw whose factoring
    was rejected (`stage6_target.extended` names none there). Made once: <root>/<bundle>/predictions.jsonl."""
    from lwt.stage6_scoring import predict_records
    out = root(paths) / bundle
    final, partial_file = out / "predictions.jsonl", out / "predictions.jsonl.partial"
    if final.exists():
        raise SystemExit(f"{final} exists: predictions are made once")
    out.mkdir(parents=True, exist_ok=True)
    recorded = jsonl(bundle_dir(paths, bundle) / "predictions.jsonl")
    runner, done = runner_for(paths), {}
    partial_file.write_text("")
    for r in jsonl(bundle_dir(paths, bundle) / "draws.jsonl"):
        label = f"{r['target']} draw {r['draw']}"
        arms = {a: Path(x["query"]) for a, x in _swaps(paths, r).items()
                if x.get("status") == "built" and x.get("compiles") is True}
        if not arms or r["status"] == "integration_failure":
            continue
        want = cohort([x for x in recorded if x["target"] == r["target"] and int(x["draw"]) == r["draw"]], label)
        start = time.time()
        rows = predict_records(runner, paths, r["cve"], arms, draw=r["draw"], target=r["target"], workers=workers)
        for a in arms:
            got = {x["case"]: x.get("db_key") for x in rows if x["arm"] == a}
            if set(got) != set(want) or any(got[c] != want[c] for c in want if want[c] and got[c]):
                raise SystemExit(f"{label}: {a} was predicted on other cases or databases than the recorded arms")
        with partial_file.open("a") as f:
            f.writelines(json.dumps(x) + "\n" for x in rows)
        done[label] = {"cases": len(want), "arms": sorted(arms), "seconds": round(time.time() - start),
                       "errors": sum(x["method"] is None for x in rows)}
        print(json.dumps({label: done[label]}), flush=True)
    partial_file.rename(final)
    write_json(out / "predict.json", {"at": now(), "draws": done, "threads": THREADS, "ram_mb": RAM_MB,
                                      "workers": workers, "code": code_state(REPO_ROOT)})
    return done


def check_predict(paths: LwtPaths, bundle: str, arms: tuple[str, ...] = ("original", "builtin", "learned"),
                  workers: int = 6) -> dict:
    """The recorded ARMS (their recorded frozen queries, mostly from CodeQL's result cache) predicted again with this
    code on every draw, compared field by field (CHECKED) with the recorded predictions."""
    from lwt.stage6_scoring import predict_records
    recorded, runner, out = jsonl(bundle_dir(paths, bundle) / "predictions.jsonl"), runner_for(paths), {}
    for r in jsonl(bundle_dir(paths, bundle) / "draws.jsonl"):
        label = f"{r['target']} draw {r['draw']}"
        mine = {(x["arm"], x["case"]): x for x in recorded
                if x["target"] == r["target"] and int(x["draw"]) == r["draw"] and x["arm"] in arms}
        queries = {a: Path(q) for a in arms if (q := next((x["query"] for (y, _), x in mine.items() if y == a), None))}
        rows = predict_records(runner, paths, r["cve"], queries, draw=r["draw"], target=r["target"], workers=workers)
        got = {(x["arm"], x["case"]): x for x in rows}
        differ = [f"{a}/{c}: {k} {mine[a, c].get(k)!r} -> {got[a, c].get(k)!r}" for (a, c) in sorted(mine)
                  if (a, c) in got for k in CHECKED if mine[a, c].get(k) != got[a, c].get(k)]
        out[label] = {"compared": len(set(mine) & set(got)), "only_recorded": len(set(mine) - set(got)),
                      "only_new": len(set(got) - set(mine)), "differ": differ}
    write_json(root(paths) / bundle / "check_predict.json", {"at": now(), "arms": list(arms), "draws": out})
    return {k: "same" if not (x["differ"] or x["only_recorded"] or x["only_new"]) else x for k, x in out.items()}


def score(paths: LwtPaths, bundle: str) -> dict:
    """BUNDLE copied into <root>/<bundle>/scored with each draw record naming the swaps and its ladders' selections as
    `stage6_target.extended` names them (the selections `select` recorded), and the swaps' predictions added; the
    scorer's report on it with the recorded settings (which applies the selections); and its numbers (`numbers`)."""
    from lwt.stage6_target import extended
    src, out = bundle_dir(paths, bundle), root(paths) / bundle / "scored"
    if out.exists():
        raise SystemExit(f"{out} exists: the bundle is scored once")
    out.mkdir(parents=True)
    rows = [extended(r, _selection(paths, r)) for r in jsonl(src / "draws.jsonl")]   # from the `select` record
    (out / "draws.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (out / "predictions.jsonl").write_text((src / "predictions.jsonl").read_text()
                                           + (root(paths) / bundle / "predictions.jsonl").read_text())
    for name in ("targets.json", "predict.json", "labels_final.json"):
        shutil.copy2(src / name, out / name)
    subprocess.run([sys.executable, "-m", "lwt.stage6_scoring", "report", str(out / "draws.jsonl"),
                    str(out / "predictions.jsonl"), "--out", str(out / "report.md"), "--schedule",
                    str(out / "targets.json"), "--decisions", str(out / "decisions.json"), *SETTINGS,
                    "--title", f"Stage 6 scores of {bundle} with D-085's swaps and ladders at {TAG} (post hoc)"],
                   check=True)
    rec = numbers(paths, out, src / "report.md", bundle)
    rec["union_vs_builtin_or_learned"] = cross_check(
        paths.data / "data" / "stage6-union-explore" / bundle / "union_predictions.jsonl", "builtin_or_learned",
        root(paths) / bundle / "predictions.jsonl", "union")
    for tag in EARLIER:
        rec[f"scoped_union_vs_{tag}"] = cross_check(earlier_root(paths, tag) / bundle / "predictions.jsonl",
                                                    "scoped_union", root(paths) / bundle / "predictions.jsonl",
                                                    "scoped_union")
    write_json(out / "numbers.json", {"at": now(), "code": code_state(REPO_ROOT), **rec})
    return {"recorded_rows_checked": rec["recorded_rows_checked"], "draws": len(rec["draws"]),
            **{k: {x: y for x, y in rec[k].items() if x != "differ"} for k in rec
               if k == "union_vs_builtin_or_learned" or k.startswith("scoped_union_vs_")}}


def numbers(paths: LwtPaths, folder: Path, recorded: Path, bundle: str) -> dict:
    """Every setting's numbers in the scored FOLDER by the scorer's own functions and settings: per target, draw and
    setting, the legacy pair test, the selected arm of a ladder setting and, at the method level and at the operation,
    `arm_scores` under the CVE label and the strict one, with the complete pairs' ids; each draw's recorded ladder
    selections; the cases where scoped_union's verdict differs from union's at either level (with builtin's); and, for
    comparison, scoped_union and union as predicted at EARLIER, scored here on the same cohort. Each recorded arm's
    score rows must be the recorded report's, in the same draw."""
    from lwt import stage6_scoring as sc
    from lwt.stage6_records import read_schedule
    records = jsonl(folder / "draws.jsonl") + jsonl(folder / "predictions.jsonl")
    predict_rec = json.loads((folder / "predict.json").read_text())
    final = folder / "labels_final.json"
    targets = sc.load_targets(paths, records, ("accepted",), read_schedule(folder / "targets.json"),
                              predict_rec.get("unavailable") or {}, sc.rejected_drops(final))
    sc.require_rescore(paths, targets, records, predict_rec, json.loads(final.read_text()))
    earlier_file = earlier_root(paths) / bundle / "predictions.jsonl"
    earlier = {}
    for r in (jsonl(earlier_file) if earlier_file.is_file() else []):
        earlier.setdefault((r["target"], int(r["draw"]), r["arm"]), {})[r["case"]] = r
    lines, checked, missing, out = sections(recorded), 0, [], {}
    for t in targets:
        pairs = sc.pairs_from(t.checks, "named_edit")
        built = {v.case_id: v.built for v in t.variants}
        by_case = {v.case_id: v for v in t.variants}
        scored_pairs = sc.view_pairs(pairs, t.variants, "label_cve")
        scored_cases = sc.scored(t.variants, "label_cve")

        def verdicts(recs: dict, lv: str) -> dict:          # the operation gated as load_targets gates it
            return {c: None if lv == "operation" and c in t.unconfirmed else r.get(lv) for c, r in recs.items()}

        def entry(recs: dict) -> dict:
            return {"legacy": sc._legacy(recs), "selected": next(iter(recs.values()), {}).get("selected"),
                    "cases": len(recs),
                    **{lv: {**{v: sc.arm_scores(verdicts(recs, lv), t.variants, pairs, v,
                                                sc._withheld(t.unconfirmed, lv)) for v in ("label_cve", "label_strict")},
                            "complete_ids": [p.pair_id for p in scored_pairs
                                             if sc.pair_outcome(p, verdicts(recs, lv), built) is True]}
                       for lv in LEVELS}}
        for d, draw in sorted(t.draws.items()):
            row = out.setdefault(f"{t.name} draw {d}", {"target": t.name, "cve": t.cve, "draw": d,
                                                        "status": draw["status"], "ladders": draw.get("ladders"),
                                                        "arms": {}, "earlier": {}})
            for arm in sc._arm_order(draw["arms"]):
                recs = draw["arms"][arm]
                row["arms"][arm] = entry(recs)
                if arm not in (*SWAPS, *LADDER_NAMES):         # a recorded arm: its rows are the recorded report's
                    for lv in LEVELS:
                        line = sc._score_table({arm: recs}, t.variants, pairs, lv, t.unconfirmed)[2]
                        checked += 1
                        if line not in lines.get((t.name, d), set()):
                            missing.append(f"{t.name} draw {d} {arm} ({lv}): {line}")
            for arm in SWAPS:                                   # EARLIER's predictions, scored on the same cohort
                if recs := earlier.get((t.name, d, arm)):
                    row["earlier"][arm] = entry(recs)
            if {"scoped_union", "union"} <= set(draw["arms"]):
                arms = {a: draw["arms"][a] for a in ("scoped_union", "union", "builtin")}
                row["scope_vs_union"] = [
                    {"case": c, "variant": f"{by_case[c].family} on {by_case[c].base}" if c in by_case else "reference",
                     "label_cve": by_case[c].label_cve if c in by_case else None,
                     "label_strict": by_case[c].label_strict if c in by_case else None,
                     "scored": c in scored_cases,
                     **{f"{a}_{lv}": verdicts(arms[a], lv).get(c) for a in arms for lv in LEVELS}}
                    for c in sorted(arms["scoped_union"])
                    if any(verdicts(arms["scoped_union"], lv).get(c) != verdicts(arms["union"], lv).get(c)
                           for lv in LEVELS)]
    if missing:
        raise SystemExit(f"{len(missing)} recorded score rows are not the recorded report's: " + "; ".join(missing[:5]))
    return {"folder": str(folder), "recorded_report": str(recorded), "recorded_rows_checked": checked, "draws": out}


def kind(label: str | None, mine: bool | None, other: bool | None) -> str:
    """What a verdict of scoped_union (MINE) that differs from a comparator's (OTHER) does on a case of LABEL ('unsafe',
    'safe' or None, `stage6_scoring.view_label` under the CVE label): a repair (it detects an unsafe case the comparator
    misses, or is quiet on a safe one the comparator alerts on), a loss (the reverse), or neither."""
    if mine is None or other is None:
        return "undecided (a verdict is missing)"
    if label is None:
        return "not scored"
    good = mine if label == "unsafe" else not mine
    return ("repair: detects it" if label == "unsafe" else "repair: quiet on it") if good else \
        ("loss: silences it" if label == "unsafe" else "loss: alerts on it")


def diffs(paths: LwtPaths, bundle: str) -> dict:
    """Each case of the scored bundle where scoped_union's verdict differs from union's or builtin's, at the method level
    or at the operation (the operation gated as the scorer gates it), with its labels and whether the difference is a
    repair or a loss for scoped_union (`kind`, CVE label); and each scored pair whose outcome differs between them.
    Read through the scorer (`load_targets`), so it needs the bundle's registry. Written to <root>/<bundle>/diffs.json."""
    from lwt import stage6_scoring as sc
    from lwt.stage6_records import read_schedule
    folder = root(paths) / bundle / "scored"
    records = jsonl(folder / "draws.jsonl") + jsonl(folder / "predictions.jsonl")
    predict_rec = json.loads((folder / "predict.json").read_text())
    targets = sc.load_targets(paths, records, ("accepted",), read_schedule(folder / "targets.json"),
                              predict_rec.get("unavailable") or {}, sc.rejected_drops(folder / "labels_final.json"))
    out = {}
    for t in targets:
        by_case, scored_cases = {v.case_id: v for v in t.variants}, sc.scored(t.variants, "label_cve")
        built = {v.case_id: v.built for v in t.variants}
        pairs = sc.view_pairs(sc.pairs_from(t.checks, "named_edit"), t.variants, "label_cve")
        for d, draw in sorted(t.draws.items()):
            arms = draw["arms"]
            if "scoped_union" not in arms:
                continue
            cases = []
            for c in sorted(arms["scoped_union"]):
                v = by_case.get(c)
                label = sc.view_label(v, "label_cve") if v and c in scored_cases else None
                for other in ("union", "builtin"):
                    for lv in LEVELS:
                        mine, theirs = arms["scoped_union"][c].get(lv), arms[other].get(c, {}).get(lv)
                        if mine != theirs:
                            cases.append({"case": c, "vs": other, "level": lv, "scoped_union": mine, other: theirs,
                                          "variant": f"{v.family} on {v.base}" if v else "reference",
                                          "label_cve": v.label_cve if v else None,
                                          "label_strict": v.label_strict if v else None,
                                          "kind": kind(label, mine, theirs)})
            pair_rows = []
            for p in pairs:
                outcome = {a: {lv: sc.pair_outcome(p, {c: r.get(lv) for c, r in arms[a].items()}, built)
                               for lv in LEVELS} for a in ("scoped_union", "union", "builtin")}
                if len({json.dumps(o) for o in outcome.values()}) > 1:
                    pair_rows.append({"pair": p.pair_id, "family": p.family, **outcome})
            out[f"{t.name} draw {d}"] = {"cve": t.cve, "draw": d, "cases": cases, "pairs": pair_rows}
    # restriction (D-086 amendment 4): a quiet scoped_union implies a quiet union, on every case, reference versions
    # included, in the raw predictions (method level, with the sink, at the operation, before the audit gate) and in
    # the scorer's gated verdicts (`cases`)
    raw = {(r["target"], int(r["draw"]), r["arm"], r["case"]): r for r in jsonl(root(paths) / bundle / "predictions.jsonl")}
    restriction = {
        "raw": [f"{k[0]} draw {k[1]} {k[3]}: {lv}" for k, r in sorted(raw.items()) if k[2] == "scoped_union"
                for lv in ("method", "method_with_sink", "operation")
                if r.get(lv) is False and (raw.get((k[0], k[1], "union", k[3])) or {}).get(lv) is True],
        "gated": [f"{label} {c['case']}: {c['level']}" for label, x in out.items() for c in x["cases"]
                  if c["vs"] == "union" and c["scoped_union"] is False and c["union"] is True],
        "compared": sum(k[2] == "scoped_union" for k in raw)}
    write_json(root(paths) / bundle / "diffs.json", {"at": now(), "draws": out, "restriction": restriction,
                                                     "code": code_state(REPO_ROOT)})
    return {"restriction": {k: v if k == "compared" else len(v) for k, v in restriction.items()},
            **{k: {"cases": len(x["cases"]), "pairs": len(x["pairs"])} for k, x in out.items()}}


def _scored_targets(paths: LwtPaths, folder: Path) -> list:
    """The scorer's targets for a scored bundle FOLDER (its ladder selections applied), as `report` loads them."""
    from lwt import stage6_scoring as sc
    from lwt.stage6_records import read_schedule
    records = jsonl(folder / "draws.jsonl") + jsonl(folder / "predictions.jsonl")
    predict_rec = json.loads((folder / "predict.json").read_text())
    return sc.load_targets(paths, records, ("accepted",), read_schedule(folder / "targets.json"),
                           predict_rec.get("unavailable") or {}, sc.rejected_drops(folder / "labels_final.json"))


def compare(paths: LwtPaths, bundle: str, arms: tuple[str, ...] = ("scoped_union", "v2")) -> dict:
    """For each earlier replay (EARLIER), each case where this tag's ARMS differ from its own on the same draw (both
    scored bundles read by the scorer, their ladder selections applied), at the method level or at the operation, with
    whether the change is a repair or a loss for this tag (`kind`, CVE label); each scored pair whose outcome changed;
    and each ladder's selection at both. Needs the bundle's registry. Written to <root>/<bundle>/compare-<earlier>.json."""
    from lwt import stage6_scoring as sc
    new = {t.name: t for t in _scored_targets(paths, root(paths) / bundle / "scored")}
    summary = {}
    for tag in EARLIER:
        old = {t.name: t for t in _scored_targets(paths, earlier_root(paths, tag) / bundle / "scored")}
        out = {}
        for name, t in new.items():
            by_case, scored_cases = {v.case_id: v for v in t.variants}, sc.scored(t.variants, "label_cve")
            built = {v.case_id: v.built for v in t.variants}
            pairs = sc.view_pairs(sc.pairs_from(t.checks, "named_edit"), t.variants, "label_cve")
            for d, draw in sorted(t.draws.items()):
                before = old[name].draws.get(d) or {}
                row = {"cve": t.cve, "draw": d, "cases": [], "pairs": [],
                       "selections": {n: {"now": (draw.get("ladders") or {}).get(n, {}).get("selected"),
                                          "before": (before.get("ladders") or {}).get(n, {}).get("selected")}
                                      for n in LADDER_NAMES}}
                for arm in arms:
                    a, b = draw["arms"].get(arm) or {}, (before.get("arms") or {}).get(arm) or {}
                    for c in sorted(set(a) | set(b)):
                        v = by_case.get(c)
                        label = sc.view_label(v, "label_cve") if v and c in scored_cases else None
                        for lv in LEVELS:
                            cur, prev = (a.get(c) or {}).get(lv), (b.get(c) or {}).get(lv)
                            if cur != prev:
                                row["cases"].append({"arm": arm, "case": c, "level": lv, "now": cur, "before": prev,
                                                     "variant": f"{v.family} on {v.base}" if v else "reference",
                                                     "label_cve": v.label_cve if v else None,
                                                     "label_strict": v.label_strict if v else None,
                                                     "kind": kind(label, cur, prev)})
                    for p in pairs:
                        o = {when: {lv: sc.pair_outcome(p, {c: r.get(lv) for c, r in x.items()}, built)
                                    for lv in LEVELS} for when, x in (("now", a), ("before", b))}
                        if o["now"] != o["before"]:
                            row["pairs"].append({"arm": arm, "pair": p.pair_id, "family": p.family, **o})
                out[f"{name} draw {d}"] = row
        write_json(root(paths) / bundle / f"compare-{tag}.json", {"at": now(), "earlier": tag, "draws": out,
                                                                  "code": code_state(REPO_ROOT)})
        summary[tag] = {k: {"cases": len(x["cases"]), "pairs": len(x["pairs"]),
                            "selections_changed": {n: s for n, s in x["selections"].items() if s["now"] != s["before"]}}
                        for k, x in out.items()}
    return summary


def cross_check(old_file: Path, old_arm: str, new_file: Path, new_arm: str) -> dict:
    """NEW_ARM's prediction records in NEW_FILE against OLD_ARM's in OLD_FILE on each draw and case, field by field
    (verdicts at the method level, with the sink and at the operation), where both exist."""
    if not old_file.is_file():
        return {"compared": 0, "differ": [], "why": f"no {old_file}"}
    old = {(r["target"], int(r["draw"]), r["case"]): r for r in jsonl(old_file) if r["arm"] == old_arm}
    new = {(r["target"], int(r["draw"]), r["case"]): r for r in jsonl(new_file) if r["arm"] == new_arm}
    keys = ("method", "method_with_sink", "operation", "operation_lines", "error_kind")
    differ = [f"{k[0]} draw {k[1]} {k[2]}: {f} {old[k].get(f)!r} -> {new[k].get(f)!r}" for k in sorted(set(old) & set(new))
              for f in keys if old[k].get(f) != new[k].get(f)]
    return {"compared": len(set(old) & set(new)), "only_old": len(set(old) - set(new)),
            "only_new": len(set(new) - set(old)), "differ": differ}


# -- the tables ----------------------------------------------------------------------------------------------------------

YES = {True: "Y", False: "N", None: "?"}


def _score(s: dict) -> str:
    unknown = f" ({s['unknown_pairs']}?)" if s["unknown_pairs"] else ""
    return (f"{_frac(s['alerts_unsafe'], s['unsafe'])} {_frac(s['alerts_safe'], s['alerts_safe'] + s['quiet_safe'])} "
            f"{_frac(s['complete'], s['pairs'])}{unknown}")


def _cell(e: dict, lv: str) -> str:
    return _score(e[lv]["label_cve"]) + (f" [{e['selected']}]" if e.get("selected") else "")


def _pooled_rows(name: str, chosen: list[dict], key: str = "arms") -> list[str]:
    out = []
    for arm in TABLE_ARMS:
        es = [d[key][arm] for d in chosen if arm in d.get(key, {})]
        if not es:
            continue
        cells = [_score(_pool(es, "label_cve", lv)) for lv in LEVELS]
        out.append(f"| {name} | {arm} | {sum(e['legacy'] is True for e in es)}/{len(es)} | " + " | ".join(cells) + " |")
    return out


HEADLINE = ("original", "gated_builtin", "v2", "scoped_union", "union", "builtin", "none")


def _table1(d: dict) -> bool:
    """Whether draw D is one of Table 1's 9 runs: goomph, pf4j, OpenRefine and Widoco (both draws), karaf draw 1."""
    return d["cve"] in FOUR or (d["cve"] == KARAF and d["draw"] == 1)


def _numbers(paths: LwtPaths, folder: Path) -> dict:
    """Both bundles' draws from the numbers.json under FOLDER (a tag's root), or {} where it has none."""
    out = {}
    for b in BUNDLES:
        out.update((read_json(folder / b / "scored" / "numbers.json") or {}).get("draws") or {})
    return out


def table(paths: LwtPaths) -> str:
    """Per-draw and pooled tables (CVE label; method level and at the operation; recorded settings) from both bundles'
    numbers.json; the headline over Table 1's 9 runs, here and at each EARLIER replay with scored bundles; v2's wins,
    ties and losses against QLCoder's query per draw; the ladder selections; where scoped_union differs from union or
    builtin, and the restriction check; and each change since each EARLIER replay."""
    draws = _numbers(paths, root(paths))
    name = lambda d: f"{NAMES.get(d['cve'], d['cve'])} {d['draw']}"   # noqa: E731
    sym = {True: "+", False: "-", None: "?"}
    out = [f"# D-085's method at {TAG} replayed on the 12 first-round Stage 6 draws (post hoc)", "",
           f"Generated by `python scripts/stage6_v2_replay.py --tag {TAG} --earlier {','.join(EARLIER)} table` at "
           f"{now()} from the scorer's numbers ({', '.join(str(root(paths) / b / 'scored' / 'numbers.json') for b in BUNDLES)}). "
           "Named-edit twin rule, accepted labels, CVE label. Each cell: recall, false alarms, complete pairs; a "
           "ladder's cell names the arm it selected. The operation's verdicts count only where both blind audits confirm "
           "the write (D-070).", ""]
    head = ["| Group | Setting | Legacy pair test | Method level: recall, false alarms, complete pairs | At the "
            "operation: recall, false alarms, complete pairs |", "|---|---|---|---|---|"]

    def headline(chosen: list[dict], label: str) -> list[str]:
        rows = []
        for arm in HEADLINE:
            es = [d["arms"][arm] for d in chosen if arm in d["arms"]]
            if es:
                rows.append(f"| {label} | {arm} | {sum(e['legacy'] is True for e in es)}/{len(es)} | "
                            + " | ".join(_score(_pool(es, "label_cve", lv)) for lv in LEVELS) + " |")
        return rows
    out += ["## Headline: Table 1's 9 runs (35 pairs, 101 unsafe, 98 safe)", "", *head,
            *headline([d for d in draws.values() if _table1(d)], TAG)]
    for tag in EARLIER:
        if before := _numbers(paths, earlier_root(paths, tag)):
            out += headline([d for d in before.values() if _table1(d)], tag)
    out += ["", "## v2 against QLCoder's query, per draw (complete pairs, CVE label)", "",
            "| Draw | Method level: v2 / original | Result | At the operation: v2 / original | Result |",
            "|---|---|---|---|---|"]
    tally = {lv: Counter() for lv in LEVELS}
    for d in draws.values():
        if "v2" not in d["arms"]:
            continue
        cells = []
        for lv in LEVELS:
            v, o = (d["arms"][a][lv]["label_cve"] for a in ("v2", "original"))
            res = "–" if not v["pairs"] else "win" if v["complete"] > o["complete"] else \
                "tie" if v["complete"] == o["complete"] else "loss"
            if _table1(d):
                tally[lv][res] += 1
            cells += [f"{v['complete']}/{v['pairs']} / {o['complete']}/{o['pairs']}", res]
        out.append(f"| {name(d)} | " + " | ".join(cells) + " |")
    out += ["", "Over Table 1's 9 runs: " + "; ".join(
        f"{'method level' if lv == 'method' else 'at the operation'} {tally[lv]['win']} wins, {tally[lv]['tie']} ties, "
        f"{tally[lv]['loss']} losses" for lv in LEVELS) + "."]
    for lv in LEVELS:
        out += ["", f"## Per draw, {'method level' if lv == 'method' else 'at the operation'}", "",
                "| Draw | " + " | ".join(TABLE_ARMS) + " |", "|---" * (len(TABLE_ARMS) + 1) + "|"]
        out += [f"| {name(d)} | " + " | ".join(_cell(e, lv) if (e := d["arms"].get(a)) else "–" for a in TABLE_ARMS)
                + " |" for d in draws.values()]
    out += ["", "## Ladder selections (target side, QLCoder's own pair test on the public reference pair)", "",
            "| Draw | Status | Ladder | Selected | Candidates tried: QLCoder's pair test |", "|---|---|---|---|---|"]
    for d in draws.values():
        for n, sel in (d.get("ladders") or {}).items():
            tried = "; ".join(f"{x['arm']} {x['pair']}" for x in sel["tests"]) or sel["why"]
            out.append(f"| {name(d)} | {d['status']} | {n} | {sel['selected']} | {tried} |")
    groups = {"Table 1's 9 runs (goomph, pf4j, OpenRefine, Widoco, karaf draw 1)": _table1,
              "goomph, pf4j, OpenRefine, Widoco (8 draws)": lambda d: d["cve"] in FOUR,
              "karaf (2 draws)": lambda d: d["cve"] == KARAF,
              "Kubernetes (2 draws; no completable pair)": lambda d: d["cve"] == "CVE-2020-8570"}
    out += ["", "## Pooled over draws (CVE label)", "", "Sums over the group's draws (a program counts once per draw); "
            "legacy pair test: draws that pass.", "", *head]
    for gname, keep in groups.items():
        out += _pooled_rows(gname, [d for d in draws.values() if keep(d)])
    out += ["", "## Pairs completed beyond the built-in rule (method level, CVE label)", "",
            "| Draw | builtin | scoped_union adds | union adds | scoped_union loses |", "|---|---|---|---|---|"]
    for d in draws.values():
        a = d["arms"]
        if "scoped_union" not in a:
            continue
        b = set(a["builtin"]["method"]["complete_ids"])
        su, un = set(a["scoped_union"]["method"]["complete_ids"]), set(a["union"]["method"]["complete_ids"])
        out.append(f"| {name(d)} | {len(b)} | {', '.join(sorted(su - b)) or '–'} | {', '.join(sorted(un - b)) or '–'} | "
                   f"{', '.join(sorted(b - su)) or '–'} |")
    found, restriction = {}, {"raw": [], "gated": [], "compared": 0}
    for b in BUNDLES:
        x = read_json(root(paths) / b / "diffs.json") or {}
        found.update(x.get("draws") or {})
        for k in restriction:
            restriction[k] += (x.get("restriction") or {}).get(k) or ([] if k != "compared" else 0)
    out += ["", "## Restriction: cases where scoped_union is quiet and union alerts", "",
            f"Checked on {restriction['compared']} scoped_union predictions (every case of every draw, reference "
            "versions included): raw verdicts at the method level, with the sink and at the operation: "
            f"{'; '.join(restriction['raw']) or 'none'}; the scorer's gated verdicts at both levels: "
            f"{'; '.join(restriction['gated']) or 'none'}."]
    out += ["", "## Where scoped_union differs from union or builtin, case by case (Y alert, N quiet)", "",
            "Kind, for scoped_union under the CVE label: a repair detects an unsafe case the comparator misses or is "
            "quiet on a safe one it alerts on; a loss is the reverse.", "",
            "| Draw | Case | Variant | label_cve | label_strict | Versus | Level | scoped_union | Comparator | Kind |",
            "|---|---|---|---|---|---|---|---|---|---|"]
    for label, x in found.items():
        d = draws[label]
        out += [f"| {name(d)} | {c['case']} | {c['variant']} | {c['label_cve'] or '–'} | {c['label_strict'] or '–'} | "
                f"{c['vs']} | {c['level']} | {YES[c['scoped_union']]} | {YES[c[c['vs']]]} | {c['kind']} |"
                for c in x["cases"]]
    out += ["", "Scored pairs (CVE label) whose outcome differs between scoped_union, union and builtin "
            "(method level / at the operation; + complete, - not, ? unknown):", "",
            "| Draw | Pair | Family | scoped_union | union | builtin |", "|---|---|---|---|---|---|"]
    for label, x in found.items():
        out += [f"| {name(draws[label])} | {p['pair']} | {p['family']} | "
                + " | ".join(f"{sym[p[a]['method']]} / {sym[p[a]['operation']]}" for a in ("scoped_union", "union", "builtin"))
                + " |" for p in x["pairs"]]
    for tag in EARLIER:
        changed = {}
        for b in BUNDLES:
            changed.update((read_json(root(paths) / b / f"compare-{tag}.json") or {}).get("draws") or {})
        if not changed:
            continue
        out += ["", f"## Changes since {tag}: scoped_union and v2, case by case (Y alert, N quiet)", "",
                f"Kind, for {TAG} against {tag} under the CVE label: a repair detects an unsafe case {tag} missed or "
                "is quiet on a safe one it alerted on; a loss is the reverse.", "",
                "| Draw | Setting | Case | Variant | label_cve | label_strict | Level | Now | Before | Kind |",
                "|---|---|---|---|---|---|---|---|---|---|"]
        for label, x in changed.items():
            out += [f"| {name(draws[label])} | {c['arm']} | {c['case']} | {c['variant']} | {c['label_cve'] or '–'} | "
                    f"{c['label_strict'] or '–'} | {c['level']} | {YES[c['now']]} | {YES[c['before']]} | {c['kind']} |"
                    for c in x["cases"]]
        out += ["", f"Scored pairs whose outcome changed since {tag} (method level / at the operation):", "",
                "| Draw | Setting | Pair | Family | Now | Before |", "|---|---|---|---|---|---|"]
        for label, x in changed.items():
            out += [f"| {name(draws[label])} | {p['arm']} | {p['pair']} | {p['family']} | "
                    f"{sym[p['now']['method']]} / {sym[p['now']['operation']]} | "
                    f"{sym[p['before']['method']]} / {sym[p['before']['operation']]} |" for p in x["pairs"]]
        out += ["", f"Ladder selections that changed since {tag}: " + ("; ".join(
            f"{name(draws[label])} {n}: {s['before']} -> {s['now']}" for label, x in changed.items()
            for n, s in x["selections"].items() if s["now"] != s["before"]) or "none") + "."]
    text = "\n".join(out) + "\n"
    (root(paths) / "v2_tables.md").write_text(text)
    return text


# -- the scale check: the ladders on its factored CVEs --------------------------------------------------------------------

def scale_src(paths: LwtPaths) -> Path:
    return paths.data / "data" / "stage6-scale"


def factored(paths: LwtPaths) -> list[str]:
    return [d.name for d in sorted(p for p in scale_src(paths).glob("CVE-*") if p.is_dir())
            if (read_json(d / "factoring.json") or {}).get("status") == "accepted"]


def scale_build(paths: LwtPaths, workers: int = 6) -> dict:
    """D-085's two swaps for each fit of every factored scale-check CVE, by the s6-v2 command itself, under
    <root>/scale/swaps/<CVE>/fit<k> (not built where no entry was offered)."""
    jobs = [(c, f"fit{k}") for c in factored(paths) for k in (1, 2)]

    def one(job: tuple[str, str]) -> tuple[str, dict]:
        c, fit = job
        return f"{c} {fit}", _status(extend(scale_src(paths) / c / fit, root(paths) / "scale" / "swaps" / c / fit))
    with ThreadPoolExecutor(workers) as pool:
        return dict(pool.map(one, jobs))


def scale_select(paths: LwtPaths, workers: int = 3) -> dict:
    """Each factored scale-check CVE's ladders on each fit, as `stage6_target.select` makes them: QLCoder's own pair test
    (`run_pair_tests`, `lwt.qlcoder_pair` in a process of its own, with the replication run's copy of upstream) on the
    public reference pair for each candidate that was built and compiles, then `selections`. The unscoped union is
    tested in the same call, for the table only (no ladder takes it). As the ladder step does since D-086 amendment 3
    (review V2-012), a candidate whose build compile failed is compiled once more before selection (`validated_arms`,
    `retry_compile`, logged in the fit's compiles.jsonl). Under the CVE's lock; CVEs in parallel. Written once per fit
    to <root>/scale/swaps/<CVE>/<fit>/ladders.json."""
    from lwt import memory
    from lwt.process import cve_lock
    from lwt.stage6_target import LADDER_ARMS, _runner, retry_compile, run_pair_tests, selections, validated_arms

    def one(cve: str) -> tuple[str, dict]:
        run_id = json.loads((scale_src(paths) / cve / "synthesis.json").read_text())["run_id"]
        got = {}
        for k in (1, 2):
            fit, out = f"fit{k}", root(paths) / "scale" / "swaps" / cve / f"fit{k}"
            if not (out / "ladders.json").exists():
                table = {**json.loads((scale_src(paths) / cve / fit / "arms.json").read_text())["arms"],
                         **json.loads((out / "extensions.json").read_text())["arms"]}
                with cve_lock(cve, paths.data):
                    log, runner = out / "compiles.jsonl", _runner(paths)
                    valid, _, problems = validated_arms(
                        {"arms": {a: x for a, x in table.items() if a in LADDER_ARMS}}, memory.jsonl(log),
                        lambda arm, x: retry_compile(log, arm, x, runner))
                    if problems:
                        raise SystemExit(f"{cve} {fit}: " + "; ".join(problems))
                    table = {a: {**x, "compiles": valid.get(a) is not None} if a in LADDER_ARMS else x
                             for a, x in table.items()}
                    queries = {a: x["query"] for a in (*LADDER_ARMS, "union") if (x := table.get(a) or {}).get("query")
                               and x.get("compiles") is True}
                    tests = run_pair_tests(paths, cve, run_id, queries, out / "pair")
                write_json(out / "ladders.json", {"at": now(), "cve": cve, "fit": fit, "run": run_id,
                                                  **{x: tests.get(x) for x in ("fix_methods", "unscorable", "tests")},
                                                  "ladders": selections(table, tests["tests"], True),
                                                  "code": code_state(REPO_ROOT)})
            lad = json.loads((out / "ladders.json").read_text())["ladders"]
            got[fit] = {n: s["selected"] for n, s in lad.items()}
        print(json.dumps({cve: got}), flush=True)
        return cve, got
    with ThreadPoolExecutor(workers) as pool:
        return dict(pool.map(one, factored(paths)))


def scale_table(paths: LwtPaths) -> str:
    """Per fit: each ladder's selections and its selected arm's verdict under QLCoder's own pair test (the scale check's
    test, which is also the selector), the swaps' own verdicts where built, and the recorded arms' on the same CVEs."""
    recs = {c: {f"fit{k}": read_json(root(paths) / "scale" / "swaps" / c / f"fit{k}" / "ladders.json")
                for k in (1, 2)} for c in factored(paths)}
    det = ("pass", "fail")
    out = ["# D-085's ladders on the scale check's factored CVEs (post hoc)", "",
           f"Generated by `python scripts/stage6_v2_replay.py --tag {TAG} scale-table` at {now()}. Each ladder is selected "
           "as `stage6_target.select` selects it: QLCoder's own pair test (`lwt.qlcoder_pair`, the replication's matcher "
           "and rule) on the public reference pair for each candidate built and compiling, the first that passes, else "
           "the original query. A ladder passes when its selected arm passes that test.", "",
           "| Fit | Setting | Pair passes / evaluated | Selections | Not tested (not built or not compiling) |",
           "|---|---|---|---|---|"]
    for fit in ("fit1", "fit2"):
        fits = {c: r[fit] for c, r in recs.items() if r.get(fit)}
        for arm in ("original", "builtin", *SWAPS):
            vs = [f["tests"][arm]["pair"] for f in fits.values() if arm in f["tests"]]
            out.append(f"| {fit} | {arm} | {sum(v == 'pass' for v in vs)} / {sum(v in det for v in vs)} | – | "
                       f"{len(fits) - len(vs)} |")
        for n in LADDER_NAMES:
            sels = [f["ladders"][n] for f in fits.values()]
            verdicts = [(f["tests"].get(f["ladders"][n]["selected"]) or {}).get("pair") for f in fits.values()]
            out.append(f"| {fit} | {n} | {sum(v == 'pass' for v in verdicts)} / {sum(v in det for v in verdicts)} | "
                       + ", ".join(f"{a} {k}" for a, k in Counter(s["selected"] for s in sels).most_common()) + " | – |")
    out += ["", "Per CVE: each ladder's selected arm and its verdict; each arm's own verdict (– not tested).", "",
            "| CVE | Fit | v2 | gated_builtin | scoped_union | union | builtin | original |",
            "|---|---|---|---|---|---|---|---|"]
    for c, r in recs.items():
        for fit, f in r.items():
            if not f:
                continue
            out.append(f"| {c} | {fit} | " + " | ".join(
                f"{f['ladders'][n]['selected']}: {(f['tests'].get(f['ladders'][n]['selected']) or {}).get('pair')}"
                for n in LADDER_NAMES) + " | " + " | ".join((f["tests"].get(a) or {}).get("pair", "–")
                                                           for a in (*SWAPS, "builtin", "original")) + " |")
    out += scale_against_recorded(paths, recs)
    text = "\n".join(out) + "\n"
    (root(paths) / "scale_v2.md").write_text(text)
    return text


def scale_against_recorded(paths: LwtPaths, recs: dict) -> list[str]:
    """The ladders' run against the earlier scale check (reports/stage6/scale_check.csv: the recorded pair test of the
    original, built-in and learned arms on the same CVEs and fits, by the same evaluator, which `lwt.qlcoder_pair` took
    over unchanged), and the union against the first exploratory union run (data/stage6-union-explore/scale:
    `builtin_or_learned`, the same rule in another text). Agreement for the arms both measured; for each ladder, its
    passes against the recorded learned (Stage 6's replace method) and original arms, CVE by CVE."""
    import csv
    det = ("pass", "fail")
    recorded = {(r["cve"], r["fit"], r["arm"]): r["pair"] for r in csv.DictReader(
        (REPO_ROOT / "reports" / "stage6" / "scale_check.csv").open()) if r["fit"]}
    union_explore = paths.data / "data" / "stage6-union-explore" / "scale"
    out = ["", "## Against the earlier scale check (reports/stage6/scale_check.csv) and the first union run", "",
           "| Fit | Arm | Same verdict as recorded / both measured | CVEs that differ |", "|---|---|---|---|"]
    for fit in ("fit1", "fit2"):
        for arm in ("original", "builtin"):
            both = {c: (r[fit]["tests"][arm]["pair"], recorded.get((c, fit, arm))) for c, r in recs.items()
                    if r.get(fit) and arm in r[fit]["tests"] and recorded.get((c, fit, arm)) in det}
            differ = sorted(c for c, (x, y) in both.items() if x != y)
            out.append(f"| {fit} | {arm} | {len(both) - len(differ)} / {len(both)} | {', '.join(differ) or '–'} |")
        both = {}
        for c, r in recs.items():
            old = (read_json(union_explore / c / "measure.json") or {}).get("fits", {}).get(fit, {}).get(
                "builtin_or_learned")
            if r.get(fit) and "union" in r[fit]["tests"] and old:
                both[c] = (r[fit]["tests"]["union"]["pair"], old["pair"])
        differ = sorted(c for c, (x, y) in both.items() if x != y)
        out.append(f"| {fit} | union (vs builtin_or_learned, first union run) | {len(both) - len(differ)} / {len(both)} "
                   f"| {', '.join(differ) or '–'} |")
    out += ["", "| Fit | Ladder | Passes / evaluated | Recorded learned: passes / evaluated | Ladder passes, learned "
            "fails | Learned passes, ladder fails | Recorded original: passes / evaluated |", "|---|---|---|---|---|---|---|"]
    for fit in ("fit1", "fit2"):
        for n in LADDER_NAMES:
            mine = {c: (r[fit]["tests"].get(r[fit]["ladders"][n]["selected"]) or {}).get("pair")
                    for c, r in recs.items() if r.get(fit)}
            learned = {c: recorded.get((c, fit, "learned")) for c in mine}
            original = {c: recorded.get((c, fit, "original")) for c in mine}
            out.append(f"| {fit} | {n} | {sum(v == 'pass' for v in mine.values())} / "
                       f"{sum(v in det for v in mine.values())} | {sum(v == 'pass' for v in learned.values())} / "
                       f"{sum(v in det for v in learned.values())} | "
                       f"{', '.join(sorted(c for c in mine if mine[c] == 'pass' and learned[c] == 'fail')) or '–'} | "
                       f"{', '.join(sorted(c for c in mine if mine[c] == 'fail' and learned[c] == 'pass')) or '–'} | "
                       f"{sum(v == 'pass' for v in original.values())} / {sum(v in det for v in original.values())} |")
    return out


def main(argv: list[str] | None = None) -> int:
    global TAG, EARLIER
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--tag", required=True, help="the s6-v2 commit replayed: outputs go to <base>/<tag>/")
    ap.add_argument("--earlier", default=",".join(EARLIER),
                    help="the earlier replays compared with, comma-separated (3d87149 lies in <base>)")
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("replay", "build", "select", "predict", "check-predict", "score", "diffs", "compare"):
        p = sub.add_parser(name)
        p.add_argument("--bundle", choices=BUNDLES, required=True)
        if name in ("predict", "check-predict"):
            p.add_argument("--workers", type=int, default=6)
    sub.add_parser("table")
    sub.add_parser("scale-build")
    sub.add_parser("scale-select").add_argument("--workers", type=int, default=3)
    sub.add_parser("scale-table")
    a, paths = ap.parse_args(argv), LwtPaths.from_env()
    TAG, EARLIER = a.tag, tuple(x for x in a.earlier.split(",") if x)
    commands = {"replay": lambda: replay(paths, a.bundle), "build": lambda: build(paths, a.bundle),
                "select": lambda: select(paths, a.bundle), "predict": lambda: predict(paths, a.bundle, a.workers),
                "check-predict": lambda: check_predict(paths, a.bundle, workers=a.workers),
                "score": lambda: score(paths, a.bundle), "diffs": lambda: diffs(paths, a.bundle),
                "compare": lambda: compare(paths, a.bundle), "table": lambda: table(paths),
                "scale-build": lambda: scale_build(paths), "scale-select": lambda: scale_select(paths, a.workers),
                "scale-table": lambda: scale_table(paths)}
    out = commands[a.command]()
    print(out if isinstance(out, str) else json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
