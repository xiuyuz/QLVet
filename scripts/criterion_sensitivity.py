"""Scratch (branch crit-sens-scratch): D-085's criterion under both readings of the empty slot in item 3
(`lwt.fresh_criterion --empty-slot factoring|installed`), post hoc, on the first-round replay of the method at
s6-v3-proto 2f32cc9 ($LWT_DATA_ROOT/data/stage6-v3-proto/2f32cc9/: export/ and export-extra/, as v2_tables.md shows).

    python scripts/criterion_sensitivity.py inputs [TAG]   # one bundle and one evaluator registry for both bundles
    python scripts/criterion_sensitivity.py check [TAG]    # the combined inputs load exactly as each bundle was scored
    python scripts/criterion_sensitivity.py run [TAG]      # python -m lwt.fresh_criterion on each triple, both readings
    python scripts/criterion_sensitivity.py table [TAG]    # table.md and table.json from the criterion's outputs

TAG names the replay (default 2f32cc9): its records are $LWT_DATA_ROOT/data/stage6-v3-proto/<TAG>/, the outputs go to
$LWT_DATA_ROOT/data/criterion-sensitivity/<TAG>/. The criterion's code is this checkout's whatever the tag.

The five first-round CVEs with a verified pair make 10 triples; each triple is scored as a whole queue (dispositions
"scored", no reserves), with `--two-hosts` since the replay ran a QLCoder synthesis per fit. The two replay bundles
were scored with different evaluator registries (export: lwt-s6-launch's; export-extra: lwt-s6-extra's;
run-predict-score.log), and most triples span both, so `inputs` builds one bundle folder (symlinks to the scored
record files, with the schedules, predict.json and labels_final.json merged; their keys are disjoint) and one registry
(symlinks to both registries' files; files they share must be identical). `check` loads the combined inputs as the
criterion does (`stage6_scoring.report_targets`) and requires every target to equal its load from its own bundle and
registry. `run` points this checkout's private_evaluation at the combined registry for the runs, as the replay's
scripts point theirs at a bundle's registry, and puts the checkout's own back afterwards. Run with this checkout's
`lwt` on PYTHONPATH (scripts/env.sh). No model is called, and CodeQL does not run.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from itertools import combinations
from pathlib import Path

from lwt.config import REPO_ROOT, LwtPaths

PATHS = LwtPaths.from_env()
TAG = "2f32cc9"                                                         # the replay (`use`)
REPLAY = PATHS.data / "data" / "stage6-v3-proto" / TAG
OUT = PATHS.data / "data" / "criterion-sensitivity" / TAG
INPUTS, RUNS = OUT / "inputs", OUT / "criterion"
BUNDLE, REGISTRY, DISPOSITIONS = INPUTS / "bundle", INPUTS / "registry", INPUTS / "dispositions"


def use(tag: str) -> None:
    """Point the driver at the replay TAG: its records and its own output folder."""
    global TAG, REPLAY, OUT, INPUTS, RUNS, BUNDLE, REGISTRY, DISPOSITIONS
    TAG, REPLAY, OUT = tag, PATHS.data / "data" / "stage6-v3-proto" / tag, PATHS.data / "data" / "criterion-sensitivity" / tag
    INPUTS, RUNS = OUT / "inputs", OUT / "criterion"
    BUNDLE, REGISTRY, DISPOSITIONS = INPUTS / "bundle", INPUTS / "registry", INPUTS / "dispositions"
BUNDLES = {"export": Path("~/repo/lwt-s6-launch/private_evaluation").expanduser(),         # the registry that scored
           "export-extra": Path("~/repo/lwt-s6-extra/private_evaluation").expanduser()}    # each bundle
RECORDS = ("draws.jsonl", "predictions.jsonl")
CVES = {"goomph": "CVE-2022-26049", "karaf": "CVE-2022-22932", "pf4j": "CVE-2023-40828",
        "OpenRefine": "CVE-2023-37476", "Widoco": "CVE-2022-4772"}     # first-round CVEs with a verified pair
LEFT_OUT = {"Kubernetes": "CVE-2020-8570"}                              # no verified pair
TRIPLES = list(combinations(CVES, 3))
READINGS = ("factoring", "installed")
FITS = ("fit1", "fit2")
WORKERS = 5                                                             # criterion runs at a time (CPU only)
if REPO_ROOT != Path(__file__).resolve().parents[1]:
    raise SystemExit(f"run with this checkout's lwt on PYTHONPATH, not {REPO_ROOT}'s (scripts/env.sh)")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def code() -> dict:
    """This checkout's commit, and whether src, configs, scripts or prompts had uncommitted changes."""
    from lwt.provenance import code_state
    return {k: v for k, v in code_state(REPO_ROOT).items() if k in ("commit", "uncommitted")}


def name(triple) -> str:
    return "-".join(triple)


def records() -> list[Path]:
    return [BUNDLE / f"{b}.{r}" for b in BUNDLES for r in RECORDS]


def merged(parts: list[dict]) -> dict:
    out: dict = {}
    for part in parts:
        if clash := set(out) & set(part):
            raise SystemExit(f"the bundles share keys {sorted(clash)}")
        out |= part
    return out


def inputs() -> dict:
    if INPUTS.exists():
        raise SystemExit(f"{INPUTS} exists")
    BUNDLE.mkdir(parents=True)
    scored = {b: REPLAY / b / "scored" for b in BUNDLES}
    for b in BUNDLES:
        for r in RECORDS:
            (BUNDLE / f"{b}.{r}").symlink_to(scored[b] / r)
    read = {(b, f): json.loads((scored[b] / f).read_text()) for b in BUNDLES
            for f in ("targets.json", "predict.json", "labels_final.json")}
    source = {"merged_from": {str(scored[b] / f): sha256(scored[b] / f) for b in BUNDLES
                              for f in ("targets.json", "predict.json", "labels_final.json")}}
    (BUNDLE / "targets.json").write_text(json.dumps([e for b in BUNDLES for e in read[b, "targets.json"]], indent=2))
    predict = {"evaluated": [x for b in BUNDLES for x in read[b, "predict.json"]["evaluated"]],
               "unavailable": merged([read[b, "predict.json"].get("unavailable") or {} for b in BUNDLES]), **source}
    (BUNDLE / "predict.json").write_text(json.dumps(predict, indent=2))
    final = {k: merged([read[b, "labels_final.json"].get(k) or {} for b in BUNDLES])
             for k in ("sets", "chains", "drops", "item3_undecided")}
    (BUNDLE / "labels_final.json").write_text(json.dumps({**final, **source}, indent=2))
    pe, linked, shared = REGISTRY / "private_evaluation", {}, []
    for b, registry in BUNDLES.items():
        for f in sorted(p for p in registry.rglob("*") if p.is_file()):
            rel = f.relative_to(registry)
            if (dst := pe / rel).exists() or dst.is_symlink():
                if sha256(dst) != sha256(f):
                    raise SystemExit(f"{rel} differs between the registries")
                shared.append(str(rel))
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.symlink_to(f)
            linked[b] = linked.get(b, 0) + 1
    DISPOSITIONS.mkdir()
    for t in TRIPLES:
        (DISPOSITIONS / f"{name(t)}.json").write_text(json.dumps({CVES[p]: "scored" for p in t}, indent=2) + "\n")
    out = {"bundle": {p.name: str(p.resolve()) if p.is_symlink() else sha256(p) for p in sorted(BUNDLE.iterdir())},
           "registry": {"linked": {str(BUNDLES[b]): n for b, n in linked.items()},
                        "shared_identical": len(shared)},
           "dispositions": sorted(p.name for p in DISPOSITIONS.iterdir())}
    out["code"] = code()
    (INPUTS / "inputs.json").write_text(json.dumps(out, indent=2) + "\n")
    return out


def check() -> dict:
    """Each target loaded from the combined inputs equals its load from its own bundle and registry: the Target
    (spec, variants, twin checks, draws, audit gate, undecided families), the variants' records (which the Target's
    equality leaves out, and the pairs' drift reads) and the verified pairs the criterion takes."""
    from lwt.stage6_scoring import pairs_from, report_targets, view_pairs

    def seen(t) -> tuple:
        pairs = view_pairs(pairs_from(t.checks, "named_edit"), t.variants, "label_cve") if not t.unavailable else []
        return t, [dict(v.row) for v in t.variants], sorted(p.pair_id for p in pairs)

    own = {}
    for b, registry in BUNDLES.items():
        src = REPLAY / b / "scored"
        for t in report_targets(LwtPaths(repo=registry.parent, data=PATHS.data), [src / r for r in RECORDS],
                                ["accepted"], src / "targets.json"):
            own[t.name] = seen(t)
    combined = {t.name: seen(t) for t in report_targets(LwtPaths(repo=REGISTRY, data=PATHS.data), records(),
                                                        ["accepted"], BUNDLE / "targets.json")}
    out = {"targets": list(combined), "equal": {n: combined.get(n) == t for n, t in own.items()},
           "same_targets": sorted(own) == sorted(combined),
           "verified_pairs": {n: len(x[2]) for n, x in combined.items()}}
    out["code"] = code()
    (INPUTS / "check.json").write_text(json.dumps(out, indent=2) + "\n")
    if not (out["same_targets"] and all(out["equal"].values())):
        raise SystemExit(f"the combined inputs do not load as the bundles were scored: {out}")
    return out


def run() -> list[str]:
    checked = json.loads((INPUTS / "check.json").read_text())
    if not (checked["same_targets"] and all(checked["equal"].values())):
        raise SystemExit("`check` did not pass")
    pe, aside = REPO_ROOT / "private_evaluation", REPO_ROOT / "private_evaluation.checkout"
    pe.rename(aside)
    pe.symlink_to(REGISTRY / "private_evaluation")

    def one(t, reading: str) -> str:
        cmd = [sys.executable, "-m", "lwt.fresh_criterion", *map(str, records()),
               "--schedule", str(BUNDLE / "targets.json"), "--statuses", "accepted", "--level", "method",
               "--twin-rule", "named_edit", "--dispositions", str(DISPOSITIONS / f"{name(t)}.json"),
               "--queue=" + ",".join(CVES[p] for p in t), "--reserves=", "--two-hosts",
               "--empty-slot", reading, "--out", str(RUNS / name(t) / reading)]
        res = subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True)
        if res.returncode:
            raise SystemExit(f"{name(t)} {reading}: {res.stderr[-2000:]}")
        return res.stdout.strip()

    try:                     # each run loads every target of both bundles (minutes, one CPU): a few at a time
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            return list(pool.map(lambda job: one(*job), [(t, s) for t in TRIPLES for s in READINGS]))
    finally:
        pe.unlink()
        aside.rename(pe)


# -- the table ---------------------------------------------------------------------------------------------------------

def _yn(v) -> str:
    return {True: "yes", False: "no", None: "undecided"}[v]


def _fit_row(fit: dict) -> dict:
    """One fit of one CVE under one reading, from the criterion's evidence."""
    return {"status": fit["status"], "method_arm": fit["arms"]["v2"], "gated_builtin_arm": fit["arms"]["gated_builtin"],
            "factoring": fit["factoring"], "empty_slot_comparator": fit["empty_slot_comparator"],
            "method_completes": sorted(p for p, o in fit["completes"]["v2"].items() if o == "complete"),
            "complete_pairs": {s: sum(o == "complete" for o in fit["completes"][s].values())
                               for s in ("v2", "original", "gated_builtin")},
            "item1_lost": [{"pair": x["pair"], "lost": x["lost"], "completed_by": x["completed_by"]}
                           for x in fit["lost_pairs"]],
            "item3_lost": [{"case": x["case"], "variant": x["variant"], "level": x["level"], "lost": x["lost"],
                            "caught_by": sorted(s for s, v in (x.get("detected_by") or {}).items() if v),
                            "missing_for": sorted(s for s, v in (x.get("detected_by") or {}).items() if v is None)}
                           for x in fit["lost_detections"]]}


def _cve_row(c: dict) -> dict:
    return {"pairs": len(c["pairs"]),
            "repairs_counting": [x["pair"] for x in c["repairs"] if x["counts"]],
            "repairs_undecided": [x["pair"] for x in c["repairs"] if x["counts"] is None],
            "repaired_not_counting": [x["pair"] for x in c["repairs"] if x["repaired"] and x["counts"] is False],
            "per_pair": [{k: x[k] for k in ("pair", "family", "per_fit", "repaired", "builtin_misses", "counts")}
                         for x in c["repairs"]],
            "fits": {f: _fit_row(c["fits"][f]) for f in FITS}}


def table() -> dict:
    out = {"triples": [], "cves": {}}
    for t in TRIPLES:
        row = {"triple": list(t), "cves": [CVES[p] for p in t], "readings": {}}
        for reading in READINGS:
            r = json.loads((RUNS / name(t) / reading / "criterion.json").read_text())
            if r["empty_slot"]["option"] != reading:
                raise SystemExit(f"{name(t)} {reading}: the output names {r['empty_slot']['option']}")
            row["readings"][reading] = {"decision": r["decision"], "items": r["items"], "why": r["why"],
                                        "missing": r["missing_counts"], "command": r["command"], "code": r["code"],
                                        "at": r["at"]}
            for p in t:                       # a CVE's evidence is its own: the same in every triple that holds it
                ev = _cve_row(r["cves"][CVES[p]])
                if out["cves"].setdefault(p, {}).setdefault(reading, ev) != ev:
                    raise SystemExit(f"{p}'s evidence differs between triples under {reading}")
        same = [{k: row["readings"][s]["items"][k] for k in ("scorable", "1", "2")} for s in READINGS]
        if same[0] != same[1]:
            raise SystemExit(f"{name(t)}: items 1 or 2 differ between the readings")
        out["triples"].append(row)
    for p, ev in out["cves"].items():
        if ev["factoring"]["per_pair"] != ev["installed"]["per_pair"]:
            raise SystemExit(f"{p}: item 2's evidence differs between the readings")
    rows = out["triples"]
    item2 = [x for x in rows if all(x["readings"][s]["items"]["2"] is True for s in READINGS)]
    out["counts"] = {
        "triples": len(rows),
        "item2": {s: sum(x["readings"][s]["items"]["2"] is True for x in rows) for s in READINGS},
        "item3_among_item2": {s: sum(all(x["readings"][s]["items"]["3"][f] is True for f in FITS) for x in item2)
                              for s in READINGS},
        "item1_among_item2": {s: sum(all(x["readings"][s]["items"]["1"][f] is True for f in FITS) for x in item2)
                              for s in READINGS},
        "decisions": {s: {d: sum(x["readings"][s]["decision"] == d for x in rows)
                          for d in ("pass", "fail", "inconclusive")} for s in READINGS}}
    out["which"] = {
        "item2": [x["triple"] for x in item2],
        "item3_fails_among_item2": {s: [x["triple"] for x in item2
                                        if not all(x["readings"][s]["items"]["3"][f] is True for f in FITS)]
                                    for s in READINGS},
        "pass": {s: [x["triple"] for x in rows if x["readings"][s]["decision"] == "pass"] for s in READINGS}}
    out["hand_count"] = {"item2": 7, "item3_among_item2": {"factoring": 4, "installed": 7}}
    codes = {json.dumps(x["readings"][s]["code"], sort_keys=True) for x in rows for s in READINGS}
    if len(codes) != 1:
        raise SystemExit("the runs used different code states")
    out["code"] = json.loads(codes.pop())
    out["commits"] = commits(out["code"]["commit"])
    out["table_code"] = code()
    out["inputs"] = json.loads((INPUTS / "inputs.json").read_text())
    out["check"] = json.loads((INPUTS / "check.json").read_text())
    out["driver"] = {"script": "scripts/criterion_sensitivity.py", "commands": [
        f"python scripts/criterion_sensitivity.py {c} {TAG}" for c in ("inputs", "check", "run", "table")]}
    (OUT / "table.json").write_text(json.dumps(out, indent=2) + "\n")
    (OUT / "table.md").write_text(render(out))
    return out["counts"]


def commits(head: str) -> dict:
    """The scratch head the runs used, and the two commits its merge joins: fresh-criterion's (the criterion with
    `--empty-slot`) and s6-v3-proto's (the replay's code)."""
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(REPO_ROOT), *args], capture_output=True, text=True,
                              check=True).stdout.strip()
    merge, criterion, replay = git("log", "--merges", "-1", "--format=%H %P", head).split()
    return {"scratch_head": head, "scratch_branch": git("branch", "--show-current"), "merge": merge,
            "fresh_criterion": criterion, "s6_v3_proto": replay,
            "branches_containing": {"fresh_criterion": git("branch", "--contains", criterion, "--format=%(refname:short)",
                                                           "--list", "fresh-criterion"),
                                    "s6_v3_proto": git("branch", "--contains", replay, "--format=%(refname:short)",
                                                       "--list", "s6-v3-proto")}}


def render(t: dict) -> str:
    c, code = t["counts"], t["commits"]
    out = [f"# The empty slot's two readings in item 3, on the first-round replay at {TAG} (post hoc)", "",
           "**Post hoc.** The method was designed on these targets, so they cannot test it, and each CVE here has two "
           "hosts (a QLCoder synthesis per fit, scored with `--two-hosts`) where the fresh test has one archived host "
           "per CVE. This table shows only how the choice between the two readings of the empty slot plays out on "
           "development data; it is not a result of the fresh test.", "",
           "- **`factoring`** (D-087's reading 5, the code's default): with an accepted factoring, the empty slot is "
           "an item-3 comparator even where the method's ladder fell back to QLCoder's query.",
           "- **`installed`** (the installed-slot reading): with an accepted factoring, the empty slot is an item-3 "
           "comparator only where the method's ladder selected a slot of its own (any arm but QLCoder's query, "
           "`original`).", "",
           "Records: the scorer's bundles of the replay of the method as now defined (`v2`: every eligible entry "
           f"scoped, no check reads; ladder scoped_union, scoped_union_top1, builtin, original) at {TAG}: "
           f"`{REPLAY}/export/scored/` (goomph, karaf) and `{REPLAY}/export-extra/scored/` (Kubernetes, pf4j, "
           "OpenRefine, Widoco). Verified `label_cve` pairs, as the check loads them: "
           + ", ".join(f"{p} {t['check']['verified_pairs'][c]}" for p, c in {**CVES, **LEFT_OUT}.items())
           + f". The five CVEs with a verified pair make the {len(TRIPLES)} triples; "
           + ", ".join(f"{p} ({c})" for p, c in LEFT_OUT.items())
           + " has none and is left out. Each triple is the whole queue: its three CVEs \"scored\", no reserves. Every "
           "number below is read from `python -m lwt.fresh_criterion`'s criterion.json "
           f"(`{RUNS}/<triple>/<reading>/`).", "",
           "## Per triple", "",
           "Items 1 and 2 do not depend on the reading; they are shown under each. Item 1 and item 3: fit1, fit2.", "",
           "| Triple | Item 1 | Item 2 | Item 3 (`factoring`) | Decision (`factoring`) | Item 1 | Item 2 | "
           "Item 3 (`installed`) | Decision (`installed`) |", "|---|---|---|---|---|---|---|---|---|"]
    for x in t["triples"]:
        cells = []
        for s in READINGS:
            i, r = x["readings"][s]["items"], x["readings"][s]
            cells += [f"{_yn(i['1']['fit1'])}, {_yn(i['1']['fit2'])}", _yn(i["2"]),
                      f"{_yn(i['3']['fit1'])}, {_yn(i['3']['fit2'])}", f"**{r['decision']}**"]
        out.append(f"| {', '.join(x['triple'])} | " + " | ".join(cells) + " |")
    out += ["", f"Decisions: `factoring` {_counts(c['decisions']['factoring'])}; `installed` "
            f"{_counts(c['decisions']['installed'])}. Item 2 holds on {c['item2']['factoring']} of {c['triples']} "
            f"triples; of those, item 3 holds in both fits on {c['item3_among_item2']['factoring']} under `factoring` "
            f"and on {c['item3_among_item2']['installed']} under `installed`, and item 1 on "
            f"{c['item1_among_item2']['factoring']}.", ""]
    gaps = {f"{', '.join(x['triple'])} `{s}`": x["readings"][s]["missing"] for x in t["triples"] for s in READINGS
            if any(x["readings"][s]["missing"].values())}
    out += ["Missing verdicts the criterion read: " + ("none in any run." if not gaps else "; ".join(
        f"{k}: " + ", ".join(f"{n} {r}" for r, n in v.items()) for k, v in gaps.items()) + "."), ""]
    out += ["Why each failing decision fails (the criterion's own words):", ""]
    for x in t["triples"]:
        for s in READINGS:
            if x["readings"][s]["decision"] != "pass":
                out.append(f"- {', '.join(x['triple'])}, `{s}`: " + "; ".join(x["readings"][s]["why"]) + ".")
    out += ["", "## Per CVE", "",
            "A CVE's evidence is its own, identical in every triple that holds it (the table's builder checks this). "
            "Item 2 counts a CVE when one of its verified pairs is a common repair: completed by the method in both "
            "fits, missed by QLCoder's query and the gated built-in in each, and undone without the stored entry.", "",
            "| CVE | Fit | Status | The method selected | The gated built-in selected | Complete pairs: method / "
            "QLCoder / gated built-in | Empty slot a comparator (`factoring` / `installed`) | Item 1: pairs lost | "
            "Item 3: detections lost, and the comparators that detect them (`factoring`) | Item 3: the same "
            "(`installed`) |", "|---|---|---|---|---|---|---|---|---|---|"]
    for p, cve in CVES.items():
        ev = t["cves"][p]
        for f in FITS:
            a, b = ev["factoring"]["fits"][f], ev["installed"]["fits"][f]
            n = a["complete_pairs"]
            out.append(f"| {p} {cve} | {f} | {a['status']} | {a['method_arm']} | {a['gated_builtin_arm']} | "
                       f"{n['v2']} / {n['original']} / {n['gated_builtin']} of {ev['factoring']['pairs']} | "
                       f"{_yn(a['empty_slot_comparator'])} / {_yn(b['empty_slot_comparator'])} | "
                       f"{_pairs(a['item1_lost'])} | {_losses(a['item3_lost'])} | {_losses(b['item3_lost'])} |")
    out += ["", "Item 2 per verified pair, the same under both readings (per fit: the method / QLCoder / the gated "
            "built-in / the built-in rule alone, at the method level; a pair counts when the method completes it in "
            "both fits, the two comparators miss it in each, and the built-in rule alone misses it in both):", "",
            "| CVE | Pair (family) | fit1 | fit2 | Counts |", "|---|---|---|---|---|"]
    for p, cve in CVES.items():
        for x in t["cves"][p]["factoring"]["per_pair"]:
            out.append(f"| {p} {cve} | {x['pair']} ({x['family']}) | "
                       + " | ".join(" / ".join(x["per_fit"][f].values()) for f in FITS) + f" | {_yn(x['counts'])} |")
    out += ["", "| CVE | Item 2: common repairs that count | Repaired but not counting | Undecided |",
            "|---|---|---|---|"]
    for p, cve in CVES.items():
        ev = t["cves"][p]["factoring"]
        out.append(f"| {p} {cve} | {', '.join(ev['repairs_counting']) or 'none'} | "
                   f"{', '.join(ev['repaired_not_counting']) or 'none'} | {', '.join(ev['repairs_undecided']) or 'none'} |")
    h, w = t["hand_count"], t["which"]
    agree = (c["item2"]["factoring"] == h["item2"]
             and c["item3_among_item2"] == h["item3_among_item2"])
    out += ["", "## Against the earlier hand count", "",
            f"An advisor's hand count found {h['item2']} of 10 triples clearing item 2; of those, "
            f"{h['item3_among_item2']['factoring']} clearing item 3 under reading 5 and "
            f"{h['item3_among_item2']['installed']} under the installed reading. The code finds "
            f"{c['item2']['factoring']}, {c['item3_among_item2']['factoring']} and "
            f"{c['item3_among_item2']['installed']}: " + ("the counts agree." if agree else "the counts differ."), "",
            f"- Item 2 holds on {_triples(w['item2'])}.",
            f"- Among those, item 3 fails under `factoring` on {_triples(w['item3_fails_among_item2']['factoring'])}, "
            f"and under `installed` on {_triples(w['item3_fails_among_item2']['installed'])}.",
            f"- Pass under `factoring`: {_triples(w['pass']['factoring'])}. Pass under `installed`: "
            f"{_triples(w['pass']['installed'])}.", ""]
    for s in READINGS:                    # where the lost detections are, from the per-CVE evidence
        lost = [(p, f, fit["method_arm"], sorted({c for x in fit["item3_lost"] for c in x["caught_by"]}),
                 len({x["case"] for x in fit["item3_lost"]}))
                for p in CVES for f, fit in t["cves"][p][s]["fits"].items() if fit["item3_lost"]]
        out.append(f"- Under `{s}`, item 3 loses detections " + ("nowhere." if not lost else "only in " + "; ".join(
            f"{p} {f}, where the method's ladder selected `{arm}`" + (" (QLCoder's query)" if arm == "original" else "")
            + f": {n} verified unsafe variant(s), detected by " + ", ".join(COMPARATORS.get(c, c) for c in caught)
            for p, f, arm, caught, n in lost) + "."))
    out += [""]
    out += ["## Commands and code", "",
            f"Code: the scratch worktree `{REPO_ROOT}` (branch {code['scratch_branch']}) at {code['scratch_head']}, "
            f"with uncommitted changes under src, configs, scripts or prompts: {_yn(t['code']['uncommitted'])}. Its "
            f"merge {code['merge']} joins fresh-criterion at {code['fresh_criterion']} (the criterion with "
            f"`--empty-slot`) and s6-v3-proto at {code['s6_v3_proto']} (the replay's code: `lwt.stage6_records`' "
            "ladders); the commits after the merge add only the driver, `scripts/criterion_sensitivity.py`. "
            + _steps({"inputs": t["inputs"].get("code"), "check": t["check"].get("code"),
                      "run": {k: t["code"][k] for k in ("commit", "uncommitted")}, "table": t["table_code"]}), "",
            "The driver, run from that worktree after `source scripts/env.sh`:", "", "```",
            *t["driver"]["commands"], "```", "",
            f"`inputs` builds `{BUNDLE}` (symlinks to both bundles' scored draws.jsonl and predictions.jsonl, and their "
            "targets.json, predict.json and labels_final.json merged, keys disjoint) and the evaluator registry "
            f"`{REGISTRY / 'private_evaluation'}` (symlinks to each bundle's registry: "
            + "; ".join(f"{n} file(s) of {r}" for r, n in t["inputs"]["registry"]["linked"].items())
            + f"; {t['inputs']['registry']['shared_identical']} file(s) both hold, byte for byte identical). `check` "
            "loads the combined inputs as the criterion loads records (`stage6_scoring.report_targets`) and requires "
            "each target to equal its load from its own bundle and registry: "
            + ("all equal" if all(t["check"]["equal"].values()) else "NOT all equal")
            + f" ({', '.join(t['check']['equal'])}). `run` points the worktree's private_evaluation at that registry "
            "for the runs and puts the worktree's own back afterwards. The criterion's commands, as each "
            "criterion.json records them:", ""]
    for x in t["triples"]:
        for s in READINGS:
            out += [f"- {', '.join(x['triple'])}, `{s}`:", "", f"      {x['readings'][s]['command']}", ""]
    return "\n".join(out).rstrip("\n") + "\n"


def _counts(d: dict) -> str:
    return ", ".join(f"{n} {k}" for k, n in d.items() if n) or "none"


def _pairs(xs: list) -> str:
    return ", ".join(f"{x['pair']}" + ("" if x["lost"] else " (undecided)") for x in xs) or "none"


COMPARATORS = {"original": "QLCoder's query", "gated_builtin": "the gated built-in", "none": "the empty slot"}


def _losses(xs: list) -> str:
    """Lost detections, one entry per variant with the levels where it is lost, and the comparators (by name) that
    detect it."""
    groups: dict[tuple, list[str]] = {}
    for x in xs:
        key = (x["case"], x["variant"], x["lost"], tuple(x["caught_by"]), tuple(x["missing_for"]))
        groups.setdefault(key, []).append(x["level"])
    return "; ".join(
        f"{case} ({variant}; {' and '.join(levels)}" + ("" if lost else ", undecided") + "): detected by "
        + (", ".join(COMPARATORS.get(s, s) for s in caught) or "no comparator")
        + (f", missing for {', '.join(COMPARATORS.get(s, s) for s in missing)}" if missing else "")
        for (case, variant, lost, caught, missing), levels in groups.items()) or "none"


def _steps(codes: dict) -> str:
    """Which commit each of the driver's steps ran at (`code`; the runs' from their criterion.json)."""
    if len({json.dumps(c, sort_keys=True) for c in codes.values()}) == 1 and None not in codes.values():
        c = next(iter(codes.values()))
        return f"All four steps ran at {c['commit']}, with uncommitted changes: {_yn(c['uncommitted'])}."
    return "The steps ran at: " + "; ".join(
        f"{s} {c['commit']} (uncommitted changes: {_yn(c['uncommitted'])})" if c else f"{s} unrecorded"
        for s, c in codes.items()) + "."


def _triples(ts: list) -> str:
    return "; ".join(", ".join(t) for t in ts) or "none"


def main() -> int:
    step = sys.argv[1] if len(sys.argv) in (2, 3) else ""
    if len(sys.argv) == 3:
        use(sys.argv[2])
    steps = {"inputs": inputs, "check": check, "run": run, "table": table}
    if step not in steps:
        raise SystemExit(__doc__)
    print(json.dumps(steps[step](), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
