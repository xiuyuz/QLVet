"""Scratch checks of the final replay (28be32d) beside the 43cc01b scripts' own: the bounds and the scale's changes.

1. First round, every case and level (method, with the sink, at the operation), raw verdicts: no swap alerts where the
   built-in rule alone is quiet (the recorded builtin arm's prediction), and neither scoped swap is quiet where the
   union alerts.
2. Scale, every fit and both reference versions, from QLCoder's pair tests' own measurements (upstream's result
   count): union <= scoped_union, scoped_union_top1 <= builtin, where both were measured.
3. Scale, each fit against BASE (2f32cc9): the rung's record (members, each entry's compile and consistency, the set's
   check, whether it exists), each candidate's pair verdict and each ladder's selection; every difference listed.

No model is called and CodeQL does not run; no label is read. Usage: python extra_checks.py TAG BASE OUT_DIR"""
import json
import os
import sys
from pathlib import Path

DATA = Path(os.environ.get("LWT_DATA_ROOT", Path.home() / "qlvet-data")) / "data"
TAG, BASE, OUT = sys.argv[1], sys.argv[2], Path(sys.argv[3])
ROOT = DATA / "stage6-v3-proto"
LEVELS = ("method", "method_with_sink", "operation")


def jsonl(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()]


bounds, compared = [], 0
for b in ("export", "export-extra"):
    rec = {(r["target"], int(r["draw"]), r["case"]): r for r in jsonl(DATA / "stage6" / b / "predictions.jsonl")
           if r["arm"] == "builtin"}
    new = {}
    for r in jsonl(ROOT / TAG / b / "predictions.jsonl"):
        new.setdefault((r["target"], int(r["draw"]), r["case"]), {})[r["arm"]] = r
    for k, arms in sorted(new.items()):
        built = rec.get(k)
        for lv in LEVELS:
            compared += 1
            for arm, r in arms.items():
                if built is not None and built.get(lv) is False and r.get(lv) is True:
                    bounds.append(f"{k} {arm} {lv}: alerts where builtin alone is quiet")
            union = (arms.get("union") or {}).get(lv)
            for arm in ("scoped_union", "scoped_union_top1"):
                if arm in arms and union is True and arms[arm].get(lv) is False:
                    bounds.append(f"{k} {arm} {lv}: quiet where the union alerts")

scale_bounds, scale_changes, fits = [], [], 0
for fit_dir in sorted(x for x in (ROOT / TAG / "scale" / "swaps").glob("CVE-*/fit*") if x.is_dir()):
    fits += 1
    label = f"{fit_dir.parent.name} {fit_dir.name}"
    lad = json.loads((fit_dir / "ladders.json").read_text())
    ext = json.loads((fit_dir / "extensions.json").read_text())
    count = {a: {v: ((t.get(v) or {}).get("upstream") or {}).get("num_results") for v in ("vulnerable", "fixed")}
             for a, t in lad["tests"].items()}
    for v in ("vulnerable", "fixed"):
        for low, high in (("union", "scoped_union"), ("union", "scoped_union_top1"), ("scoped_union", "builtin"),
                          ("scoped_union_top1", "builtin"), ("union", "builtin")):
            lo, hi = (count.get(low) or {}).get(v), (count.get(high) or {}).get(v)
            if lo is not None and hi is not None and lo > hi:
                scale_bounds.append(f"{label} {v}: {low} has {lo} results, more than {high}'s {hi}")
    base_dir = ROOT / BASE / "scale" / "swaps" / fit_dir.parent.name / fit_dir.name
    blad = json.loads((base_dir / "ladders.json").read_text())
    bext = json.loads((base_dir / "extensions.json").read_text())

    def rung(e: dict) -> dict:
        c = e.get("combined") or {}
        return {"members": [m["entry"] for m in c.get("members", [])], "set": c.get("set_consistency"),
                "exists": c.get("combined"),
                "entries": {x["entry"]: (x.get("compiles"), x.get("consistency"), x.get("out"))
                            for x in c.get("entries", [])}}
    if rung(ext) != rung(bext):
        scale_changes.append(f"{label} rung: {rung(bext)} -> {rung(ext)}")
    for a in sorted(set(lad["tests"]) | set(blad["tests"])):
        now, was = (lad["tests"].get(a) or {}).get("pair"), (blad["tests"].get(a) or {}).get("pair")
        if now != was:
            scale_changes.append(f"{label} {a} pair test: {was} -> {now}")
    for n in sorted(set(lad["ladders"]) | set(blad["ladders"])):
        now, was = (lad["ladders"].get(n) or {}).get("selected"), (blad["ladders"].get(n) or {}).get("selected")
        if now != was:
            scale_changes.append(f"{label} {n} selects: {was} -> {now}")

out = {"tag": TAG, "base": BASE, "first_round": {"case_levels": compared, "violations": bounds},
       "scale": {"fits": fits, "bound_violations": scale_bounds, "changes_vs_base": scale_changes}}
OUT.mkdir(parents=True, exist_ok=True)
(OUT / "extra_checks.json").write_text(json.dumps(out, indent=1) + "\n")
print(json.dumps({"first_round_case_levels": compared, "first_round_violations": len(bounds),
                  "scale_fits": fits, "scale_bound_violations": len(scale_bounds),
                  "scale_changes_vs_base": scale_changes}, indent=1))
