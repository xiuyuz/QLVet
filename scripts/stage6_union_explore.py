"""Exploratory analysis (branch s6-union-explore): a combined protection rule on Stage 6's held-out programs, exactly.

Two new arms per draw, each the draw's factored host with a union slot (CodeQL only, no model call):
- `builtin_or_learned`: a node is guarded if the built-in arm's rule or the learned arm's rule (the stored entry with
  its prerequisites) guards it;
- `builtin_or_learned_nc`: the same with the learned arm without its prerequisites (`learned_no_conditions`).

The union slot is the draw's two recorded slot libraries (arms/<arm>/ContainmentGuard.qll), each slot predicate renamed
and nothing else changed, their imports hoisted once, and `isContainmentGuarded` their disjunction (`union_slot`). It is
installed on the draw's recorded factored host (`protection.install`, as `stage6_target.arms` installs every swap),
after a check that the same install rebuilds the recorded component packs exactly, and compiled. The new arms run on the
cases the recorded predictions cover, through the scorer's own `predict_records`, and are scored by the scorer's
`report` on a copy of the bundle whose draw records name them, with the recorded settings. Nothing is written into a
recorded bundle, a schedule's folder or an evaluator registry: every output goes under
$LWT_DATA_ROOT/data/stage6-union-explore/.

Each bundle's steps run from a checkout whose private_evaluation is the registry that scored it (the main study's
`export`: the launch checkout's; the extension's `export-extra`: lwt-s6-extra's), since predict and the scorer read the
specs, labels and blind audits there. The scale check's steps read no registry.

    python scripts/stage6_union_explore.py build --bundle export       the union packs of every draw, compiled
    python scripts/stage6_union_explore.py predict --bundle export     their predictions, checked against the cohort
    python scripts/stage6_union_explore.py check-predict --bundle export   the recorded builtin and learned arms
                                                                       predicted again here, compared with the record
    python scripts/stage6_union_explore.py score --bundle export       the bundle with the union arms added, the scorer's
                                                                       report on it, and numbers.json
    python scripts/stage6_union_explore.py table                       per-draw and pooled tables (both bundles)
    python scripts/stage6_union_explore.py scale-build                 the union packs of the scale check's CVEs
    python scripts/stage6_union_explore.py scale-run [--workers 3]     their pair test, one process per CVE
    python scripts/stage6_union_explore.py scale-table                 the scale check's union rows
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from lwt.components import COMPONENT, PREDICATE
from lwt.config import REPO_ROOT, LwtPaths
from lwt.protection import _split_imports, install
from lwt.provenance import code_state, file_sha256, tree_digest
from lwt.qlfiles import pack_root

BUNDLES = ("export", "export-extra")
COMPONENTS = ("builtin", "learned", "learned_no_conditions")
UNIONS = {"builtin_or_learned": ("builtin", "learned"), "builtin_or_learned_nc": ("builtin", "learned_no_conditions")}
RENAMED = {"builtin": "builtinGuarded", "learned": "learnedGuarded", "learned_no_conditions": "learnedNoConditionsGuarded"}
TABLE_ARMS = ("original", "builtin", "learned", "learned_no_conditions", "hand_written", *UNIONS)
VIEWS = ("label_cve", "label_strict")
SETTINGS = ("--level", "method", "--twin-rule", "named_edit", "--statuses", "accepted")    # the recorded scoring's
THREADS, RAM_MB = 4, 8192              # the scorer's predict defaults, with which the recorded predictions were made
NAMES = {"CVE-2022-26049": "goomph", "CVE-2022-22932": "karaf", "CVE-2020-8570": "Kubernetes",
         "CVE-2023-40828": "pf4j", "CVE-2023-37476": "OpenRefine", "CVE-2022-4772": "Widoco"}
FOUR = ("CVE-2022-26049", "CVE-2023-40828", "CVE-2023-37476", "CVE-2022-4772")    # the targets with completable pairs
KARAF = "CVE-2022-22932"


def root(paths: LwtPaths) -> Path:
    return paths.data / "data" / "stage6-union-explore"


def bundle_dir(paths: LwtPaths, bundle: str) -> Path:
    return paths.data / "data" / "stage6" / bundle


def jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def read_json(path: Path):
    return json.loads(path.read_text()) if path.is_file() else None


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str) + "\n")


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def runner_for(paths: LwtPaths):
    from lwt.codeql_runner import CodeQLRunner
    return CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql", threads=THREADS, ram_mb=RAM_MB)


# -- the union slot and its packs ----------------------------------------------------------------------------------------

def union_slot(parts: dict[str, str]) -> str:
    """One slot library from PARTS (component arm -> its recorded slot library): each library's slot predicate renamed
    (RENAMED), nothing else changed; their imports hoisted once; the slot predicate their disjunction."""
    slot = re.compile(rf"\b{PREDICATE}\b")
    imports, bodies = [], []
    for arm, text in parts.items():
        imps, body = _split_imports(text)
        imports += [x for x in imps if x not in imports]
        if len(slot.findall(body)) != 1:
            raise ValueError(f"the {arm} slot library names {PREDICATE} {len(slot.findall(body))} times, not once")
        bodies.append(f"// The {arm} arm's slot library, its slot predicate renamed {RENAMED[arm]}.\n"
                      + slot.sub(RENAMED[arm], body))
    either = "\n  or\n".join(f"  {RENAMED[a]}(node)" for a in parts)
    return ("\n".join(imports) + "\n\n" + "\n".join(bodies) + "\n/** The protection slot: either component guards the "
            f"node. */\npredicate {PREDICATE}(DataFlow::Node node) {{\n{either}\n}}\n")


def union_packs(host: dict, arms: dict, label: str, out: Path, scratch: Path) -> dict:
    """The union packs of one draw (or fit) under OUT, from its recorded factored HOST ({query, hash, pack_digest}) and
    its recorded component ARMS (arm -> {query, hash, pack_digest, slot_sha256}). Every recorded file is checked against
    its hash, and installing each component's slot on the host must rebuild its recorded pack exactly, so a union pack
    differs from them in its slot alone. Arm -> {query, hash, pack_digest, slot_sha256, components}."""
    from lwt.stage6_target import _hash_problems
    problems = [f"host: {p}" for p in _hash_problems(host)]
    texts = {}
    for a in COMPONENTS:
        x = arms[a]
        problems += [f"{a}: {p}" for p in _hash_problems(x)]
        slot = pack_root(Path(x["query"])) / f"{COMPONENT}.qll"
        if file_sha256(slot) != x["slot_sha256"]:
            problems.append(f"{a}: {slot} is not the slot its arm table hashed")
        texts[a] = slot.read_text()
    if problems:
        raise SystemExit(f"{label}: " + "; ".join(problems))
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        for a in COMPONENTS:
            q = install(Path(host["query"]), texts[a], Path(tmp) / a)
            if (file_sha256(q), tree_digest(pack_root(q))) != (arms[a]["hash"], arms[a]["pack_digest"]):
                raise SystemExit(f"{label}: the {a} slot on the host does not rebuild the recorded {a} pack")
    out_arms = {}
    for u, parts in UNIONS.items():
        q = install(Path(host["query"]), union_slot({a: texts[a] for a in parts}), out / u)
        out_arms[u] = {"query": str(q), "hash": file_sha256(q), "pack_digest": tree_digest(pack_root(q)),
                       "slot_sha256": file_sha256(pack_root(q) / f"{COMPONENT}.qll"),
                       "components": {a: {k: arms[a][k] for k in ("query", "hash", "pack_digest", "slot_sha256")}
                                      for a in parts}}
    return out_arms


def compile_all(runner, packs: list[dict], workers: int = 6) -> None:
    """Each pack's compile status (`stage6_target.compile_status`) added to it, compiled in parallel (the runner's slots
    bound how many CodeQL jobs run)."""
    from lwt.stage6_target import compile_status
    with ThreadPoolExecutor(workers) as pool:
        for p, status in zip(packs, pool.map(lambda p: compile_status(runner, Path(p["query"])), packs)):
            p.update(status)


def build(paths: LwtPaths, bundle: str) -> dict:
    """The union packs of every draw of BUNDLE whose built-in, learned and learned-no-conditions arms were built, on
    the draw's recorded host, compiled; written once to <root>/<bundle>/arms.json."""
    out = root(paths) / bundle
    if (out / "arms.json").exists():
        raise SystemExit(f"{out / 'arms.json'} exists: the union packs are built once")
    shutil.rmtree(out / "arms", ignore_errors=True)            # an unfinished earlier build's packs
    draws = {}
    for r in jsonl(bundle_dir(paths, bundle) / "draws.jsonl"):
        label, status = f"{r['target']} draw {r['draw']}", r.get("arm_status") or {}
        base = {"target": r["target"], "cve": r["cve"], "draw": r["draw"], "arms": {}}
        if any(status.get(a) != "built" for a in COMPONENTS):
            draws[label] = {**base, "why": "not built: " + ", ".join(f"{a} {status.get(a)}" for a in COMPONENTS)}
            continue
        d = Path(r["arms"]["learned"]).parents[2]               # <schedule>/<CVE>-d<k>/arms/learned/query.ql
        rec = json.loads((d / "arms.json").read_text())
        if bad := [a for a in COMPONENTS if rec["arms"][a]["query"] != r["arms"][a]]:
            raise SystemExit(f"{label}: the draw record and {d / 'arms.json'} name other queries for {bad}")
        draws[label] = {**base, "draw_dir": str(d), "host": rec["host"],
                        "arms": union_packs(rec["host"], rec["arms"], label, out / "arms" / d.name, out / "tmp")}
    compile_all(runner_for(paths), [a for d in draws.values() for a in d["arms"].values()])
    rec = {"bundle": str(bundle_dir(paths, bundle)), "at": now(), "draws": draws, "code": code_state(REPO_ROOT)}
    write_json(out / "arms.json", rec)
    return {label: {a: x.get("compiles") for a, x in d["arms"].items()} or d.get("why") for label, d in draws.items()}


# -- predictions ---------------------------------------------------------------------------------------------------------

def cohort(rows: list[dict], label: str) -> dict[str, str | None]:
    """Case -> database key of the recorded predictions of one draw (ROWS), the same for every arm."""
    by_arm: dict[str, dict] = {}
    for r in rows:
        by_arm.setdefault(r["arm"], {})[r["case"]] = r.get("db_key")
    first = next(iter(by_arm.values()))
    if any(set(v) != set(first) for v in by_arm.values()):
        raise SystemExit(f"{label}: the recorded arms cover different cases")
    keys = {c: {v[c] for v in by_arm.values()} - {None} for c in first}
    if bad := sorted(c for c, k in keys.items() if len(k) > 1):
        raise SystemExit(f"{label}: the recorded arms used several databases for {bad}")
    return {c: next(iter(k), None) for c, k in keys.items()}


def predict(paths: LwtPaths, bundle: str, workers: int) -> dict:
    """The union arms of BUNDLE's draws (those that compile) on the cases the recorded predictions cover, through the
    scorer's own `predict_records` (method level, method with the sink, and the operation, as the recorded arms were
    predicted; under the CVE's lock), each draw's cases and databases checked against the recorded ones. Made once:
    <root>/<bundle>/union_predictions.jsonl, renamed from a partial file when every draw is done."""
    from lwt.stage6_scoring import predict_records
    out = root(paths) / bundle
    built = json.loads((out / "arms.json").read_text())["draws"]
    final, partial = out / "union_predictions.jsonl", out / "union_predictions.jsonl.partial"
    if final.exists():
        raise SystemExit(f"{final} exists: predictions are made once")
    recorded = jsonl(bundle_dir(paths, bundle) / "predictions.jsonl")
    runner, done = runner_for(paths), {}
    partial.write_text("")
    for label, d in built.items():
        arms = {a: Path(x["query"]) for a, x in d["arms"].items() if x.get("compiles") is True}
        if not arms:
            continue
        want = cohort([r for r in recorded if r["target"] == d["target"] and int(r["draw"]) == d["draw"]], label)
        start = time.time()
        rows = predict_records(runner, paths, d["cve"], arms, draw=d["draw"], target=d["target"], workers=workers)
        for a in arms:
            got = {r["case"]: r.get("db_key") for r in rows if r["arm"] == a}
            if set(got) != set(want) or any(got[c] != want[c] for c in want if want[c] and got[c]):
                raise SystemExit(f"{label}: {a} was predicted on other cases or databases than the recorded arms "
                                 f"(only recorded: {sorted(set(want) - set(got))}; only new: "
                                 f"{sorted(set(got) - set(want))})")
        with partial.open("a") as f:
            f.writelines(json.dumps(r) + "\n" for r in rows)
        done[label] = {"cases": len(want), "arms": sorted(arms), "seconds": round(time.time() - start),
                       "errors": sum(r["method"] is None for r in rows)}
        print(json.dumps({label: done[label]}), flush=True)
    partial.rename(final)
    write_json(out / "predict.json", {"at": now(), "draws": done, "threads": THREADS, "ram_mb": RAM_MB,
                                      "workers": workers, "code": code_state(REPO_ROOT)})
    return done


CHECKED = ("method", "method_with_sink", "operation", "operation_lines", "alerts_at_operation", "error_kind", "db_key",
           "result_key")


def check_predict(paths: LwtPaths, bundle: str, arms: tuple[str, ...] = ("builtin", "learned"), workers: int = 6) -> dict:
    """This harness's predictions of recorded ARMS (their recorded frozen queries, mostly from CodeQL's result cache)
    on every draw that has union packs, compared field by field (CHECKED) with the recorded predictions: a check that
    the union arms' predictions are made as the recorded ones were. Written to <root>/<bundle>/check_predict.json."""
    from lwt.stage6_scoring import predict_records
    built = json.loads((root(paths) / bundle / "arms.json").read_text())["draws"]
    recorded = jsonl(bundle_dir(paths, bundle) / "predictions.jsonl")
    runner, out = runner_for(paths), {}
    for label, d in built.items():
        if not d["arms"]:
            continue
        mine = {(r["arm"], r["case"]): r for r in recorded
                if r["target"] == d["target"] and int(r["draw"]) == d["draw"] and r["arm"] in arms}
        queries = {a: Path(next(r["query"] for (x, _), r in mine.items() if x == a)) for a in arms}
        rows = predict_records(runner, paths, d["cve"], queries, draw=d["draw"], target=d["target"], workers=workers)
        got = {(r["arm"], r["case"]): r for r in rows}
        differ = [f"{a}/{c}: {k} {mine[a, c].get(k)!r} -> {got[a, c].get(k)!r}" for (a, c) in sorted(mine)
                  if (a, c) in got for k in CHECKED if mine[a, c].get(k) != got[a, c].get(k)]
        out[label] = {"compared": len(set(mine) & set(got)), "only_recorded": len(set(mine) - set(got)),
                      "only_new": len(set(got) - set(mine)), "differ": differ}
        print(json.dumps({label: {k: v if k != "differ" else len(v) for k, v in out[label].items()}}), flush=True)
    write_json(root(paths) / bundle / "check_predict.json", {"at": now(), "arms": list(arms), "draws": out})
    return {label: "same" if not (x["differ"] or x["only_recorded"] or x["only_new"]) else x for label, x in out.items()}


# -- scoring -------------------------------------------------------------------------------------------------------------

def augmented(paths: LwtPaths, bundle: str, out: Path) -> None:
    """BUNDLE's files copied into OUT, its draw records naming the union arms that were predicted (status "built")
    and its predictions with theirs; the bundle itself is only read."""
    src = bundle_dir(paths, bundle)
    built = json.loads((root(paths) / bundle / "arms.json").read_text())["draws"]
    union = jsonl(root(paths) / bundle / "union_predictions.jsonl")
    predicted = {(r["target"], int(r["draw"]), r["arm"]) for r in union}
    rows = []
    for r in jsonl(src / "draws.jsonl"):
        r = {**r, "arms": dict(r["arms"]), "arm_status": dict(r.get("arm_status") or {})}
        for u, x in (built.get(f"{r['target']} draw {r['draw']}") or {}).get("arms", {}).items():
            if (r["target"], int(r["draw"]), u) in predicted:
                r["arms"][u], r["arm_status"][u] = x["query"], "built"
        rows.append(r)
    out.mkdir(parents=True)
    (out / "draws.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (out / "predictions.jsonl").write_text((src / "predictions.jsonl").read_text()
                                           + "".join(json.dumps(r) + "\n" for r in union))
    for name in ("targets.json", "predict.json", "labels_final.json"):
        shutil.copy2(src / name, out / name)


def sections(report: Path) -> dict[tuple[str, int], set[str]]:
    """A scorer report's lines by (target, draw) section ("## <target>", "### Draw <k>")."""
    out, target, draw = {}, None, None
    for line in report.read_text().splitlines():
        if line.startswith("## "):
            target, draw = line[3:].strip(), None
        elif line.startswith("### Draw "):
            draw = int(line.split()[-1])
        elif line.startswith("### "):
            draw = None
        elif target and draw is not None:
            out.setdefault((target, draw), set()).add(line)
    return out


def numbers(paths: LwtPaths, folder: Path, recorded: Path) -> dict:
    """Every arm's numbers in the augmented bundle FOLDER, by the scorer's own functions and settings: per target,
    draw and arm, the legacy pair test and, at the method level and at the operation, `arm_scores` under each view;
    for each union arm, the estimate the exact run replaces (an alert where both component arms alert) and the cases
    where they differ. Each recorded arm's score rows must be those of the RECORDED report, in the same draw."""
    from lwt import stage6_scoring as sc
    from lwt.stage6_records import read_schedule
    records = jsonl(folder / "draws.jsonl") + jsonl(folder / "predictions.jsonl")
    predict = json.loads((folder / "predict.json").read_text())
    final = folder / "labels_final.json"
    targets = sc.load_targets(paths, records, ("accepted",), read_schedule(folder / "targets.json"),
                              predict.get("unavailable") or {}, sc.rejected_drops(final))
    sc.require_rescore(paths, targets, records, predict, json.loads(final.read_text()))
    lines, checked, missing = sections(recorded), 0, []
    out = {}
    for t in targets:
        pairs = sc.pairs_from(t.checks, "named_edit")
        labels = sc.scored(t.variants, "label_cve")
        for d, draw in sorted(t.draws.items()):
            row = out.setdefault(f"{t.name} draw {d}", {"target": t.name, "cve": t.cve, "draw": d,
                                                        "status": draw["status"], "arms": {}})
            for arm in sc._arm_order(draw["arms"]):
                recs = draw["arms"][arm]
                entry = {"legacy": sc._legacy(recs), "cases": len(recs),
                         **{lv: {v: sc.arm_scores(sc._verdicts(recs, lv), t.variants, pairs, v,
                                                  sc._withheld(t.unconfirmed, lv)) for v in VIEWS}
                            for lv in ("method", "operation")}}
                if arm not in UNIONS:                       # the recorded rows, from the recorded report
                    for lv in ("method", "operation"):
                        line = sc._score_table({arm: recs}, t.variants, pairs, lv, t.unconfirmed)[2]
                        checked += 1
                        if line not in lines.get((t.name, d), set()):
                            missing.append(f"{t.name} draw {d} {arm} ({lv}): {line}")
                else:
                    parts = [draw["arms"].get(a, {}) for a in UNIONS[arm]]
                    est = {c: sc.and3(p.get(c, {}).get("method") for p in parts) for c in recs}
                    exact = sc._verdicts(recs, "method")
                    entry["estimate"] = {v: sc.arm_scores(est, t.variants, pairs, v) for v in VIEWS}
                    entry["differs_from_estimate"] = [
                        {"case": c, "exact": exact[c], "estimate": est[c], "label_cve": labels.get(c),
                         **{a: draw["arms"][a][c].get("method") for a in UNIONS[arm]}}
                        for c in sorted(recs) if exact[c] != est[c]]
                row["arms"][arm] = entry
    if missing:
        raise SystemExit(f"{len(missing)} recorded score rows are not the recorded report's: " + "; ".join(missing[:5]))
    return {"folder": str(folder), "recorded_report": str(recorded), "recorded_rows_checked": checked, "draws": out}


def score(paths: LwtPaths, bundle: str) -> dict:
    """The augmented bundle (`augmented`) in <root>/<bundle>/scored, the scorer's report on it with the recorded settings
    (report.md, decisions.json), and its numbers (`numbers`), the recorded arms checked against the recorded report."""
    out = root(paths) / bundle / "scored"
    if out.exists():
        raise SystemExit(f"{out} exists: the augmented bundle is scored once")
    augmented(paths, bundle, out)
    subprocess.run([sys.executable, "-m", "lwt.stage6_scoring", "report", str(out / "draws.jsonl"),
                    str(out / "predictions.jsonl"), "--out", str(out / "report.md"), "--schedule",
                    str(out / "targets.json"), "--decisions", str(out / "decisions.json"), *SETTINGS,
                    "--title", f"Stage 6 scores of {bundle} with two union arms (exploratory)"], check=True)
    rec = numbers(paths, out, bundle_dir(paths, bundle) / "report.md")
    write_json(out / "numbers.json", {"at": now(), "code": code_state(REPO_ROOT), **rec})
    return {"recorded_rows_checked": rec["recorded_rows_checked"], "draws": len(rec["draws"])}


# -- the tables ----------------------------------------------------------------------------------------------------------

def _frac(n: int, d: int) -> str:
    return f"{n}/{d}" if d else "–"


def _cells(s: dict) -> list[str]:
    unknown = f" ({s['unknown_pairs']} unknown)" if s["unknown_pairs"] else ""
    return [_frac(s["alerts_unsafe"], s["unsafe"]), _frac(s["alerts_safe"], s["alerts_safe"] + s["quiet_safe"]),
            _frac(s["complete"], s["pairs"]) + unknown]


def _pool(entries: list[dict], view: str, key: str = "method") -> dict:
    keys = ("alerts_unsafe", "unsafe", "alerts_safe", "quiet_safe", "complete", "pairs", "unknown_pairs", "errors")
    return {k: sum(e[key][view][k] for e in entries) for k in keys}


def table(paths: LwtPaths) -> str:
    """Per-draw and pooled tables (method level; recorded settings) from both bundles' numbers.json."""
    draws = {}
    for b in BUNDLES:
        draws.update(json.loads((root(paths) / b / "scored" / "numbers.json").read_text())["draws"])
    word = {True: "yes", False: "no", None: "undecided"}
    head = ("| Target | Draw | Arm | Legacy pair test | label_cve: recall | false alarms | complete pairs | "
            "label_strict: recall | false alarms | complete pairs |")
    out = ["# Union arms on the Stage 6 held-out programs (exploratory)", "",
           f"Generated by `python scripts/stage6_union_explore.py table` at {now()}, from "
           f"{', '.join(str(root(paths) / b / 'scored' / 'numbers.json') for b in BUNDLES)}. Method level, named-edit "
           "twin rule, accepted labels (the recorded scoring settings); the scorer's own functions. Every recorded "
           "arm's score rows were checked against the recorded report.md, in the same draw.", "",
           "## Per draw", "", head, "|---|---|---|---|---|---|---|---|---|---|"]
    for label, d in draws.items():
        for arm in TABLE_ARMS:
            e = d["arms"].get(arm)
            if e is None:
                continue
            out.append(f"| {NAMES.get(d['cve'], d['cve'])} | {d['draw']} | {arm} | {word[e['legacy']]} | "
                       + " | ".join(c for v in VIEWS for c in _cells(e["method"][v])) + " |")
    for view in VIEWS:
        out += ["", f"## Per draw, compact ({view}): legacy pair test (Y/N), recall, false alarms, complete pairs", "",
                "| Draw | " + " | ".join(TABLE_ARMS) + " |", "|---" * (len(TABLE_ARMS) + 1) + "|"]
        for d in draws.values():
            cells = [" ".join([{True: "Y", False: "N", None: "?"}[e["legacy"]], *_cells(e["method"][view])])
                     if (e := d["arms"].get(arm)) else "–" for arm in TABLE_ARMS]
            out.append(f"| {NAMES.get(d['cve'], d['cve'])} {d['draw']} | " + " | ".join(cells) + " |")
    groups = {"goomph, pf4j, OpenRefine, Widoco (8 draws)": lambda d: d["cve"] in FOUR,
              "karaf draw 1 (draw 2 is an integration failure: original only)": lambda d: d["cve"] == KARAF,
              "the four and karaf draw 1 (9 draws)": lambda d: d["cve"] in (*FOUR, KARAF),
              "Kubernetes (2 draws; no completable pair)": lambda d: d["cve"] == "CVE-2020-8570"}
    out += ["", "## Pooled over draws", "",
            "Sums over the draws where every arm below ran (counts, not averages; a program counts once per draw). "
            "The legacy pair test: draws that pass.", "",
            "| Group | Arm | Legacy pair test | label_cve: recall | false alarms | complete pairs | label_strict: "
            "recall | false alarms | complete pairs |", "|---|---|---|---|---|---|---|---|---|"]
    for name, keep in groups.items():
        chosen = [d for d in draws.values() if keep(d) and all(a in d["arms"] for a in TABLE_ARMS)]
        for arm in TABLE_ARMS:
            es = [d["arms"][arm] for d in chosen]
            out.append(f"| {name} | {arm} | {sum(e['legacy'] is True for e in es)}/{len(es)} | "
                       + " | ".join(c for v in VIEWS for c in _cells(_pool(es, v))) + " |")
    out += ["", "## The exact union against the estimate", "",
            "The estimate takes a union arm to alert where both its component arms alert (method level). Cases where "
            "the exact run differs, per draw:", "",
            "| Target | Draw | Arm | Complete pairs (label_cve): exact / estimate | Cases that differ |", "|---|---|---|---|---|"]
    for d in draws.values():
        for arm in UNIONS:
            e = d["arms"].get(arm)
            if e is None:
                continue
            diff = "; ".join(f"{x['case']} ({x['label_cve'] or 'not scored'}): exact {word[x['exact']]}, estimate "
                             f"{word[x['estimate']]}" for x in e["differs_from_estimate"]) or "none"
            out.append(f"| {NAMES.get(d['cve'], d['cve'])} | {d['draw']} | {arm} | "
                       f"{_frac(e['method']['label_cve']['complete'], e['method']['label_cve']['pairs'])} / "
                       f"{_frac(e['estimate']['label_cve']['complete'], e['estimate']['label_cve']['pairs'])} | {diff} |")
    text = "\n".join(out) + "\n"
    (root(paths) / "union_tables.md").write_text(text)
    return text


# -- the scale check (docs/STAGE6_SCALE_CHECK.md): the union arms' pair test on the replication CVEs ------------------------

def scale_src(paths: LwtPaths) -> Path:
    return paths.data / "data" / "stage6-scale"


def scale_build(paths: LwtPaths) -> dict:
    """The union packs of every scale-check CVE and fit whose built-in, learned and learned-no-conditions arms were
    built (an entry was offered), on the CVE's recorded host, compiled; written once to <root>/scale/arms.json."""
    out = root(paths) / "scale"
    if (out / "arms.json").exists():
        raise SystemExit(f"{out / 'arms.json'} exists: the union packs are built once")
    shutil.rmtree(out / "arms", ignore_errors=True)
    cves = {}
    for d in sorted(p for p in scale_src(paths).glob("CVE-*") if p.is_dir()):
        f = read_json(d / "factoring.json") or {}
        if f.get("status") != "accepted":
            cves[d.name] = {"why": f"factoring {f.get('status')}", "fits": {}}
            continue
        fits = {}
        for k in (1, 2):
            rec = json.loads((d / f"fit{k}" / "arms.json").read_text())
            status = {a: (rec["arms"].get(a) or {}).get("status") for a in COMPONENTS}
            if any(s != "built" for s in status.values()):
                fits[f"fit{k}"] = {"arms": {}, "why": ", ".join(f"{a} {s}" for a, s in status.items())}
                continue
            fits[f"fit{k}"] = {"host": rec["host"], "components": {a: rec["arms"][a] for a in COMPONENTS},
                               "arms": union_packs(rec["host"], rec["arms"], f"{d.name} fit{k}",
                                                   out / "arms" / d.name / f"fit{k}", out / "tmp")}
        cves[d.name] = {"fits": fits}
    compile_all(runner_for(paths), [a for c in cves.values() for f in c["fits"].values() for a in f["arms"].values()])
    write_json(out / "arms.json", {"source": str(scale_src(paths)), "at": now(), "cves": cves,
                                   "code": code_state(REPO_ROOT)})
    return {cve: {fit: {a: x.get("compiles") for a, x in f["arms"].items()} or f.get("why")
                  for fit, f in c["fits"].items()} or c.get("why") for cve, c in cves.items()}


def scale_measure(paths: LwtPaths, cve: str) -> dict:
    """CVE's union packs on its reference pair, measured as the scale check measures every arm
    (scripts/stage6_scale_check.py `measure`, with the replication's own matcher, and `pair`), under the CVE's lock, in
    this process alone (upstream's import changes the process). The recorded component packs are measured again too
    and compared with the scale check's own record (predictions.json), which checks this harness. Written once to
    <root>/scale/<CVE>/measure.json."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import stage6_scale_check as sc
    from lwt.process import CVE_LOCK_ENV, cve_lock
    from lwt.refine_run import public_reference_cases
    out = root(paths) / "scale" / cve
    if (out / "measure.json").exists():
        raise SystemExit(f"{out / 'measure.json'} exists")
    built = json.loads((root(paths) / "scale" / "arms.json").read_text())["cves"][cve]
    base = scale_src(paths) / cve
    run_id = json.loads((base / "synthesis.json").read_text())["run_id"]
    recorded = json.loads((base / "predictions.json").read_text())
    runner = runner_for(paths)
    rec: dict = {"cve": cve, "run_id": run_id, "fits": {}, "checks": {}}
    with cve_lock(cve, paths.data) as held:
        os.environ.update(held)
        try:
            cases = public_reference_cases(paths, cve)
            matcher = sc.UpstreamMatcher(paths, cve, run_id, out / "upstream")
            rec["unscorable"] = unscorable = not matcher.fixed_methods
            rec["recorded_unscorable"] = recorded.get("unscorable")

            def measured(query: str, name: str) -> dict:
                m = {v: sc.measure(runner, matcher, Path(query), c, v, name) for v, c in zip(sc.VERSIONS, cases)}
                return json.loads(json.dumps(m))
            for fit, f in built["fits"].items():
                for u, a in f["arms"].items():
                    m = measured(a["query"], f"union-{fit}-{u}")
                    rec["fits"].setdefault(fit, {})[u] = {"query": a["query"], **m, "pair": sc.pair(m, unscorable)}
                for a, x in f.get("components", {}).items():
                    m, want = measured(x["query"], f"check-{fit}-{a}"), recorded["packs"].get(x["pack_digest"])
                    rec["checks"][f"{fit}/{a}"] = {
                        "same": want is not None and all(m[v] == want[v] for v in sc.VERSIONS),
                        "pair": sc.pair(m, unscorable), "recorded_pair": (want or {}).get("pair")}
        finally:
            os.environ.pop(CVE_LOCK_ENV, None)
    write_json(out / "measure.json", {"at": now(), **rec})
    return {"cve": cve, "pairs": {fit: {u: x["pair"] for u, x in arms.items()} for fit, arms in rec["fits"].items()},
            "checks_same": all(c["same"] for c in rec["checks"].values())}


def scale_run(paths: LwtPaths, workers: int) -> dict:
    """`scale_measure` for every CVE with a union pack, each in a process of its own, at most WORKERS at a time, each
    logged to <root>/scale/<CVE>.log."""
    built = json.loads((root(paths) / "scale" / "arms.json").read_text())["cves"]
    pending = [c for c, x in built.items() if any(f["arms"] for f in x["fits"].values())
               and not (root(paths) / "scale" / c / "measure.json").exists()]
    running, codes = {}, {}
    while pending or running:
        while pending and len(running) < workers:
            cve = pending.pop(0)
            log = (root(paths) / "scale" / f"{cve}.log").open("a")
            running[cve] = (subprocess.Popen([sys.executable, __file__, "scale-measure", "--cve", cve], stdout=log,
                                             stderr=subprocess.STDOUT), log)
            print(json.dumps({"at": now(), "started": cve}), flush=True)
        for cve, (proc, log) in list(running.items()):
            if proc.poll() is not None:
                log.close()
                codes[cve] = proc.returncode
                del running[cve]
                print(json.dumps({"at": now(), "finished": cve, "code": proc.returncode}), flush=True)
        time.sleep(2)
    return codes


def scale_table(paths: LwtPaths) -> str:
    """The union arms' pair test per fit, against the scale check's recorded rows (reports/stage6/scale_check.csv) on
    the same CVEs, and with the learned arm's fallback where no entry was offered."""
    recorded = {(r["cve"], r["fit"], r["arm"]): r for r in csv.DictReader(
        (REPO_ROOT / "reports" / "stage6" / "scale_check.csv").open()) if r["fit"]}
    built = json.loads((root(paths) / "scale" / "arms.json").read_text())["cves"]
    measures = {c: read_json(root(paths) / "scale" / c / "measure.json") for c in built}
    checks = Counter(ch["same"] for m in measures.values() if m for ch in m["checks"].values())
    out = ["# The union arms' pair test on the scale check's CVEs (exploratory)", "",
           f"Generated by `python scripts/stage6_union_explore.py scale-table` at {now()}. The pair test is the scale "
           "check's (scripts/stage6_scale_check.py `pair`, the replication's own matcher). A union arm exists only "
           "where an entry was offered (the learned arm built); elsewhere the learned arm falls back to the original "
           "query. Comparisons are on the CVEs both sides evaluated (a pass or a fail). Harness check: the recorded "
           f"component packs measured again matched the scale check's record {checks[True]} times, differed "
           f"{checks[False]} times.", "",
           "| Fit | Arm | Pair passes / evaluated | Not compiling | Errors | vs original: passes (arm / original); "
           "rescues; regressions | vs builtin: passes; only arm; only builtin | vs learned: passes; only arm; only "
           "learned | With the learned arm's fallback elsewhere: passes / evaluated (learned alone) |",
           "|---|---|---|---|---|---|---|---|---|"]
    det = ("pass", "fail")

    def versus(mine: dict, other: str, fit: str) -> str:
        both = [(p, recorded[(c, fit, other)]["pair"]) for c, p in mine.items()
                if p in det and recorded[(c, fit, other)]["pair"] in det]
        return (f"{sum(a == 'pass' for a, _ in both)} / {sum(b == 'pass' for _, b in both)} (n {len(both)}); "
                f"{both.count(('pass', 'fail'))}; {both.count(('fail', 'pass'))}")
    for fit in ("fit1", "fit2"):
        for u in UNIONS:
            mine = {c: m["fits"][fit][u]["pair"] for c, m in measures.items()
                    if m and u in (m["fits"].get(fit) or {})}
            compiled = {c: built[c]["fits"][fit]["arms"][u].get("compiles") for c in mine}
            learned = {c: r["pair"] for (c, f, a), r in recorded.items() if f == fit and a == "learned"}
            merged = {c: mine.get(c, p) for c, p in learned.items()}
            out.append(f"| {fit} | {u} | {sum(p == 'pass' for p in mine.values())} / "
                       f"{sum(p in det for p in mine.values())} | {sum(v is False for v in compiled.values())} | "
                       f"{sum(p == 'error' for p in mine.values())} | {versus(mine, 'original', fit)} | "
                       f"{versus(mine, 'builtin', fit)} | {versus(mine, 'learned', fit)} | "
                       f"{sum(p == 'pass' for p in merged.values())} / {sum(p in det for p in merged.values())} "
                       f"({sum(p == 'pass' for p in learned.values())} / {sum(p in det for p in learned.values())}) |")
    out += ["", "Per CVE (pair test: union arms, then the recorded builtin, learned and original arms):", "",
            "| CVE | Fit | builtin_or_learned | builtin_or_learned_nc | builtin | learned | learned_no_conditions | "
            "original |", "|---|---|---|---|---|---|---|---|"]
    for c, m in sorted(measures.items()):
        for fit in ("fit1", "fit2"):
            if m and m["fits"].get(fit):
                out.append(f"| {c} | {fit} | " + " | ".join(m["fits"][fit][u]["pair"] for u in UNIONS) + " | "
                           + " | ".join(recorded[(c, fit, a)]["pair"]
                                        for a in ("builtin", "learned", "learned_no_conditions", "original")) + " |")
    text = "\n".join(out) + "\n"
    (root(paths) / "scale_union.md").write_text(text)
    return text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("build", "predict", "check-predict", "score"):
        p = sub.add_parser(name)
        p.add_argument("--bundle", choices=BUNDLES, required=True)
        if name in ("predict", "check-predict"):
            p.add_argument("--workers", type=int, default=6)
    sub.add_parser("table")
    sub.add_parser("scale-build")
    sub.add_parser("scale-measure").add_argument("--cve", required=True)
    sub.add_parser("scale-run").add_argument("--workers", type=int, default=3)
    sub.add_parser("scale-table")
    a, paths = ap.parse_args(argv), LwtPaths.from_env()
    if a.command == "build":
        out = build(paths, a.bundle)
    elif a.command == "predict":
        out = predict(paths, a.bundle, a.workers)
    elif a.command == "check-predict":
        out = check_predict(paths, a.bundle, workers=a.workers)
    elif a.command == "score":
        out = score(paths, a.bundle)
    elif a.command == "table":
        out = table(paths)
    elif a.command == "scale-build":
        out = scale_build(paths)
    elif a.command == "scale-measure":
        out = scale_measure(paths, a.cve)
    elif a.command == "scale-run":
        out = scale_run(paths, a.workers)
    else:
        out = scale_table(paths)
    print(out if isinstance(out, str) else json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
