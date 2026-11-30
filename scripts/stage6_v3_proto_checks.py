"""Scratch (branch s6-v3-proto): checks of candidate A (every eligible stored entry ORed into the slot) beside its
post-hoc replay (scripts/stage6_v3_proto_replay.py); outputs under $LWT_DATA_ROOT/data/stage6-v3-proto/. No model is
called and no label file is read; CodeQL runs through CodeQLRunner (machine-wide slots, explicit threads and RAM).

    python scripts/stage6_v3_proto_checks.py library --tag A --base B [--also C]
        each first-round draw's swaps at A against B's matching arms (the singleton against B's scoped_union) and C's
        same arms, byte for byte, and which stored entries each holds; into <A>/library.json
    python scripts/stage6_v3_proto_checks.py monotone --tag A --base B
        every raw prediction of A's swaps against B's matching arm on the same draw and case (method level, with the
        sink, at the operation): the singleton must give B's verdict, the others never alert where B is quiet (each
        quiet verdict added is listed); each ladder's selection at both; into <A>/monotone.json
    python scripts/stage6_v3_proto_checks.py scale --tag A [--before DIR]
        the public-only scale check of A's code (the harness's scale-build and scale-select): per CVE and fit, the
        all-entries rung, each ladder's selection and QLCoder's pair-test verdicts; into <A>/scale/scale_report.md
    python scripts/stage6_v3_proto_checks.py credit --out DIR
        development credit on plexus-archiver (24 variants) and zip4j (25) as D-086 amendments 3 to 5 measured it
        (data/stage6-v2/credit-dev-r4/credit_dev4.py): each frozen entry's scoped and unscoped slot, and fit2's two
        entries ORed (candidate A), at the method level and at the subject's designated write; cases from the public
        manifests only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from lwt.config import REPO_ROOT, LwtPaths
from lwt.provenance import code_state
from lwt.stage6_records import LADDERS

BUNDLES = ("export", "export-extra")
LEVELS = ("method", "method_with_sink", "operation")


def jsonl(path: Path) -> list[dict]:
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]


def write(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=1) + "\n")


def draws(paths: LwtPaths) -> list[tuple[dict, Path]]:
    """(draw record, draw folder) for every first-round draw, in bundle order."""
    return [(r, Path(r["arms"]["original"]).parents[1])
            for b in BUNDLES for r in jsonl(paths.data / "data" / "stage6" / b / "draws.jsonl")]


MATCH = {"scoped_union": "scoped_union", "scoped_union_top1": "scoped_union", "union": "union"}   # tag arm -> base's
CANDIDATES = (*dict.fromkeys(a for arms in LADDERS.values() for a in arms), "union")   # each ladder's arms, and union


def _slot(root: Path, tag: str, d: Path, arm: str) -> str | None:
    """ARM's slot library in TAG's swaps for the draw in folder D, by its query in the tag's extensions.json (two arms
    may name one pack), else by the arm's folder; None if it has none."""
    ext = root / tag / "swaps" / d.parent.name / d.name / "extensions.json"
    x = json.loads(ext.read_text())["arms"].get(arm) or {} if ext.is_file() else {}
    f = Path(x["query"]).parent / "ContainmentGuard.qll" if x.get("query") else None
    return f.read_text() if f and f.is_file() else None


def library(paths: LwtPaths, tag: str, base: str, also: list[str]) -> dict:
    """Each first-round draw's swaps at TAG: which stored entries each holds, its rung record, and whether each is
    byte for byte BASE's same arm (or, where BASE has none, its MATCH: d860365's scoped_union is the singleton) and
    each ALSO tag's same arm."""
    from lwt.protection import slot_library
    from lwt.stage6_records import EXTENSIONS
    root, out = paths.data / "data" / "stage6-v3-proto", {}
    for r, d in draws(paths):
        offer = json.loads((d / "offer.json").read_text())
        fit, bodies = Path(offer["fit"]["path"]), {}
        for x in offer["entries"]:                       # each entry's module body, as the slot keeps it
            text = slot_library((fit / x["entry"] / "entry.qll").read_text())
            bodies[x["source_cve"]] = text[text.index("module E1 {\n") + 12:text.rindex("}\n\npredicate ")]
        ext = json.loads((root / tag / "swaps" / d.parent.name / d.name / "extensions.json").read_text())
        row = {"offered": (offer.get("offered") or {}).get("source_cve"),
               "eligible": [x["source_cve"] for x in offer["entries"] if x.get("eligible") is True],
               "combined": ext.get("combined")}
        for arm in EXTENSIONS:
            text = _slot(root, tag, d, arm)
            row[arm] = {"status": (ext["arms"].get(arm) or {}).get("status"),
                        "query": (ext["arms"].get(arm) or {}).get("query"),
                        "holds": [c for c, body in bodies.items() if body in text] if text else None,
                        "sha256": hashlib.sha256(text.encode()).hexdigest() if text else None,
                        **{f"same as {t}'s {a}": text == other if text and other else None
                           for t, a in ((base, arm if _slot(root, base, d, arm) else MATCH[arm]),
                                        *((x, arm) for x in also))
                           for other in [_slot(root, t, d, a)]}}
        out[f"{r['target']} draw {r['draw']}"] = row
    write(root / tag / "library.json", {"tag": tag, "base": base, "also": also, "draws": out,
                                        "code": code_state(REPO_ROOT)})
    return {k: {"eligible": v["eligible"], "combined": (v["combined"] or {}).get("combined"),
                **{a: {x: y for x, y in v[a].items() if x not in ("query", "sha256")} for a in EXTENSIONS}}
            for k, v in out.items()}


def monotone(paths: LwtPaths, tag: str, base: str) -> dict:
    """TAG's raw predictions against BASE's same arm (or, where BASE has none, its MATCH: d860365's scoped_union is
    the singleton) on the same draw and case, at each level: the singleton (scoped_union_top1) must give BASE's verdict
    everywhere; scoped_union and union must never alert where BASE's are quiet (each added quiet verdict is listed);
    each ladder's selection at both, by name, and v2_top1 against BASE's v2 where BASE has no v2_top1 (its arms
    renamed); and the draws where the all-entries rung was skipped or failed."""
    root = paths.data / "data" / "stage6-v3-proto"
    louder, quieter, singleton, compared = [], [], [], 0
    for b in BUNDLES:
        new = {(r["target"], int(r["draw"]), r["arm"], r["case"]): r for r in jsonl(root / tag / b / "predictions.jsonl")}
        old = {(r["target"], int(r["draw"]), r["arm"], r["case"]): r for r in jsonl(root / base / b / "predictions.jsonl")}
        for k in sorted(new):
            was = old.get(k) or old.get((*k[:2], MATCH[k[2]], k[3]))
            if was is None:
                raise SystemExit(f"{b}: {base} has no {MATCH[k[2]]} prediction for {k}")
            compared += 1
            for lv in LEVELS:
                a, now = was.get(lv), new[k].get(lv)
                if k[2] == "scoped_union_top1":
                    if a != now:
                        singleton.append(f"{k[0]} draw {k[1]} {k[3]} {lv}: {a} -> {now}")
                elif a is not True and now is not False and a != now:
                    louder.append(f"{k[0]} draw {k[1]} {k[2]} {k[3]} {lv}: {a} -> {now}")
                elif a is True and now is False:
                    quieter.append(f"{k[0]} draw {k[1]} {k[2]} {k[3]} {lv}")
    selections, rung = {}, {}
    for r, d in draws(paths):
        sel = {}
        for name in (tag, base):
            lad = json.loads((root / name / "swaps" / d.parent.name / d.name / "ladders.json").read_text())
            sel[name] = {n: [s["selected"], [[x["arm"], x["pair"]] for x in s["tests"]]] for n, s in lad["ladders"].items()}
            if name == tag:
                rec, tried = lad.get("combined") or {}, dict(sel[name]["v2"][1])
                rung[f"{r['target']} draw {r['draw']}"] = {
                    "members": len(rec.get("members") or []), "combined": rec.get("combined"), "why": rec.get("why"),
                    "pair test of scoped_union": tried.get("scoped_union")}
        same = "v2_top1" if "v2_top1" in sel[base] else "v2"
        renamed = sel[tag]["v2_top1"] if same == "v2_top1" else json.loads(
            json.dumps(sel[tag]["v2_top1"]).replace("scoped_union_top1", "scoped_union"))
        selections[f"{r['target']} draw {r['draw']}"] = {**sel, "v2_top1 is base's v2": renamed == sel[base][same],
                                                         "changed": sorted(n for n in sel[tag] if n in sel[base]
                                                                           and sel[tag][n] != sel[base][n])}
    rec = {"tag": tag, "base": base, "compared": compared, "louder": louder, "quieter": quieter,
           "singleton_differs": singleton, "selections": selections, "rung": rung, "code": code_state(REPO_ROOT)}
    write(root / tag / "monotone.json", rec)
    return {"compared": compared, "louder": louder, "quieter": len(quieter), "singleton_differs": singleton,
            "v2_top1_not_base_v2": [k for k, v in selections.items() if not v["v2_top1 is base's v2"]],
            "v2_changed": {k: [v[base]["v2"][0], v[tag]["v2"][0]] for k, v in selections.items()
                           if v[tag]["v2"][0] != v[base]["v2"][0]},
            "ladders_changed": {k: v["changed"] for k, v in selections.items() if v["changed"]},
            "rung": {k: v for k, v in rung.items() if v["members"] > 1 or v["combined"]}}


def scale(paths: LwtPaths, tag: str, before: Path | None) -> str:
    """The public-only scale check of TAG's code, from the harness's scale-build and scale-select under
    <tag>/scale/swaps/<CVE>/<fit> (extensions.json with the all-entries rung, ladders.json with QLCoder's pair tests on
    the public reference pair): per CVE and fit, the recorded offer, the rung (members, those the operation filter left
    out, each entry's compile and consistency, the set's check), each ladder's selected arm and every candidate's
    verdict; the fits where the operation filter blocked every entry before; and whether v2's selected arm passes
    wherever d860365's selection passed: v2_top1, d860365's ladder selected in the same run, and BEFORE's v2 (another
    replay's scale swaps folder, read only). Writes <tag>/scale/scale_report.md and .json."""
    root = paths.data / "data" / "stage6-v3-proto" / tag / "scale"
    src, rows, worse = paths.data / "data" / "stage6-scale", [], []
    for cve_dir in sorted(x for x in (root / "swaps").glob("CVE-*") if x.is_dir()):
        for fit_dir in sorted(x for x in cve_dir.glob("fit*") if x.is_dir()):
            offer = json.loads((src / cve_dir.name / fit_dir.name / "offer.json").read_text())
            ext = json.loads((fit_dir / "extensions.json").read_text())
            lad = json.loads((fit_dir / "ladders.json").read_text())
            rung, tests = ext.get("combined") or {}, lad["tests"]
            verdict = {a: (tests.get(a) or {}).get("pair") for a in CANDIDATES}
            sel = {n: s["selected"] for n, s in lad["ladders"].items()}
            old = None
            if before and (f := before / cve_dir.name / fit_dir.name / "ladders.json").is_file():
                b = json.loads(f.read_text())
                old = {"selected": b["ladders"]["v2"]["selected"],
                       "pair": (b["tests"].get(b["ladders"]["v2"]["selected"]) or {}).get("pair")}
            candidates = [r for r in offer["entries"] if r.get("why") != "not admitted" and not r.get("shares")]
            row = {"cve": cve_dir.name, "fit": fit_dir.name, "offer": offer["status"],
                   "offered": (offer.get("offered") or {}).get("source_cve"), "offer_why": offer.get("why"),
                   "blocked_by_filter": offer["status"] != "offered" and bool(candidates)
                   and all(r.get("operation_present") is not True for r in candidates),
                   "members": [m["source_cve"] for m in rung.get("members", [])],
                   "admitted_by_dropped_filter": rung.get("admitted_by_dropped_filter"),
                   "entries": {x["source_cve"]: {k: x.get(k) for k in ("operation_present", "compiles", "consistency",
                                                                          "out")} for x in rung.get("entries", [])},
                   "set_consistency": rung.get("set_consistency"), "rung": rung.get("combined"),
                   "rung_why": rung.get("why"), "selected": sel, "pair": verdict,
                   "selected_pair": {n: verdict.get(a) for n, a in sel.items()}, "before": old}
            rows.append(row)
            for name, prior in (("v2_top1", row["selected_pair"]["v2_top1"]), ("before", (old or {}).get("pair"))):
                if prior == "pass" and row["selected_pair"]["v2"] != "pass":
                    worse.append(f"{row['cve']} {row['fit']}: v2 selects {sel['v2']} ({row['selected_pair']['v2']}) "
                                 f"where {name} passed")
    write(root / "scale_report.json", {"tag": tag, "before": str(before) if before else None, "rows": rows,
                                       "worse": worse, "code": code_state(REPO_ROOT)})
    word = {True: "yes", False: "no", None: "–"}
    ladders = [n for n in LADDERS if any(n in r["selected"] for r in rows)]
    lines = [f"# The all-entries rung on the scale check's factored CVEs ({tag}; public reference pairs only)", "",
             f"Generated by `python scripts/stage6_v3_proto_checks.py scale --tag {tag}` from the harness's scale-build "
             "and scale-select. Members: the rung's entries by source CVE (those the operation filter left out "
             "marked *); each entry: compile / its consistency check; the set's check; the rung (exists or why not); "
             "each ladder's selected arm and that arm's QLCoder pair test; every candidate's verdict ("
             + ", ".join(CANDIDATES) + "; – not tested).", "",
             "| CVE | Fit | Offer | Filter blocked every entry | Members | Entries: compile / consistency | Set | "
             "Rung | " + " | ".join(ladders) + " | Verdicts " + " / ".join(CANDIDATES) + " | d860365 v2 (before) |",
             "|---|---|---|---|---|---|---|---|" + "---|" * len(ladders) + "---|---|"]
    for r in rows:
        star = set(r["admitted_by_dropped_filter"] or [])
        members = ", ".join(f"{m}{'*' if any(m in e for e in star) else ''}" for m in r["members"]) or "–"
        entries = "; ".join(f"{c}: {word.get(x['compiles'], x['compiles'])} / {x['consistency'] or '–'}"
                            for c, x in r["entries"].items() if not (x["out"] or "").startswith(("its source",
                                                                                              "not admitted")))
        lines.append(f"| {r['cve']} | {r['fit']} | {r['offered'] or r['offer']} | {word[r['blocked_by_filter']]} | "
                     f"{members} | {entries or '–'} | {r['set_consistency'] or '–'} | "
                     f"{'yes' if r['rung'] else r['rung_why']} | "
                     + " | ".join(f"{r['selected'].get(n)} ({r['selected_pair'].get(n)})" for n in ladders)
                     + " | " + " / ".join(r["pair"][a] or "–" for a in CANDIDATES)
                     + f" | {(r['before'] or {}).get('selected')} ({(r['before'] or {}).get('pair')}) |")
    blocked = sorted({r["cve"] for r in rows if r["blocked_by_filter"]})
    both = [c for c in blocked if all(r["blocked_by_filter"] for r in rows if r["cve"] == c)]
    lines += ["", f"Fits where the operation filter blocked every admitted entry outside the target's groups: "
              f"{sum(r['blocked_by_filter'] for r in rows)}; CVEs blocked in both fits: {', '.join(both) or 'none'}.",
              "", "Where v2's selected arm fails QLCoder's pair test that d860365's selection passed (v2_top1 in this "
              "run, and the earlier replay's v2): " + ("; ".join(worse) or "nowhere") + "."]
    text = "\n".join(lines) + "\n"
    (root / "scale_report.md").write_text(text)
    return text


def _seconds(text: str) -> float | None:
    """CodeQL's "[1/1 eval 1h2m3.4s]" evaluation time in TEXT (an analysis' stderr), in seconds; None if absent."""
    import re
    m = re.search(r"\[\d+/\d+ eval ((?:\d+h)?(?:\d+m)?(?:[\d.]+(?:ms|s))?)\] Evaluation done", text)
    if not m:
        return None
    total = 0.0
    for n, unit in re.findall(r"([\d.]+)(h|ms|m|s)", m.group(1)):
        total += float(n) * {"h": 3600, "m": 60, "s": 1, "ms": 0.001}[unit]
    return total


def timing(paths: LwtPaths, tags: list[str], since: str | None = None) -> str:
    """The evaluation cost of the swaps built at each of TAGS (the first-round draws' and the scale check's fits'
    scoped_union, scoped_union_top1 and union packs), from the CodeQL result cache: each finished analysis' own
    evaluation time ("[1/1 eval T]" in its stderr) and wall time (its compile's start to its analysis' end), on which
    database (the reference version a pair test names, else the database key); each analysis still running or left
    unfinished (its temporary folder), with the time since it started; and any that hit the per-call limit; only
    results written after SINCE (an ISO time), if given. Into <first tag>/timing.json and timing.md."""
    import time
    from lwt.codeql_runner import pack_digest
    root, cache = paths.data / "data" / "stage6-v3-proto", paths.cache / "codeql-results"
    home = paths.tools / "codeql-2.22.2" / "codeql"
    packs, dbs = {}, {}                                  # pack digest -> (tag, draw, arm); db key -> its name
    for tag in tags:
        for folder in [*(root / tag / "swaps").glob("*/*"), *(root / tag / "scale" / "swaps").glob("*/fit*")]:
            if not folder.is_dir():
                continue
            label = f"{folder.parent.name}/{folder.name}"
            for arm in ("scoped_union", "scoped_union_top1", "union"):
                if (folder / arm / "query.ql").is_file():
                    packs[pack_digest(folder / arm / "query.ql", home)] = (tag, label, arm)
            lad = folder / "ladders.json"
            for x in (json.loads(lad.read_text()).get("tests") or {}).values() if lad.is_file() else ():
                for v in ("vulnerable", "fixed"):
                    if (x.get(v) or {}).get("db"):
                        dbs[x[v]["db"]] = f"{label} reference-{v}"
    rows, now = [], time.time()
    after = datetime.fromisoformat(since).timestamp() if since else 0
    for res in cache.iterdir():
        if after and res.stat().st_mtime < after:
            continue
        meta = res / "LWT_RESULT.json"
        if meta.is_file():
            m = json.loads(meta.read_text())
            if m.get("pack_digest") not in packs:
                continue
            tag, label, arm = packs[m["pack_digest"]]
            err = (res / "analyze.stderr.log").read_text() if (res / "analyze.stderr.log").is_file() else ""
            start = (res / "compile.log").stat().st_mtime if (res / "compile.log").is_file() else None
            rows.append({"tag": tag, "draw": label, "arm": arm, "db": dbs.get(m["db"], m["db"][:12]),
                         "status": "done", "eval_s": _seconds(err),
                         "wall_s": round((res / "analyze.log").stat().st_mtime - start) if start else None})
        elif res.name.startswith(".") and ".tmp-" in res.name:
            err = (res / "analyze.stderr.log").read_text() if (res / "analyze.stderr.log").is_file() else ""
            hit = [x for x in packs.values() if f"/{x[1]}/{x[2]}/query.ql" in err and f"/{x[0]}/" in err]
            if not hit:
                continue
            tag, label, arm = hit[0]
            start = (res / "compile.log").stat().st_mtime if (res / "compile.log").is_file() else res.stat().st_mtime
            rows.append({"tag": tag, "draw": label, "arm": arm, "db": "?", "status": "unfinished",
                         "eval_s": None, "wall_s": round(now - start)})
    rows.sort(key=lambda r: (r["draw"], r["db"], r["arm"], r["tag"]))
    limit = 1800
    over = [r for r in rows if (r["eval_s"] or 0) >= limit or (r["wall_s"] or 0) >= limit]
    write(root / tags[0] / "timing.json", {"tags": tags, "rows": rows, "over_limit": over,
                                            "code": code_state(REPO_ROOT)})
    fmt = lambda s: "–" if s is None else f"{s / 60:.1f} min" if s >= 60 else f"{s:.1f} s"   # noqa: E731
    def summary(name: str, rs: list[dict]) -> str:
        ev = sorted(r["eval_s"] for r in rs if r["status"] == "done" and r["eval_s"] is not None)
        wall = [r["wall_s"] for r in rs if r["status"] == "done" and r["wall_s"] is not None]
        return (f"- {name}: {len(ev)} finished analyses; CodeQL eval median {fmt(ev[len(ev) // 2])}, p95 "
                f"{fmt(ev[int(len(ev) * 0.95)])}, max {fmt(ev[-1])}; wall at most {fmt(max(wall))}; over 5 min: "
                f"{sum(1 for r in rs if (r['eval_s'] or 0) > 300 or (r['wall_s'] or 0) > 300)}") if ev else f"- {name}: none"
    first = [r for r in rows if r["draw"].startswith("stage6-")]
    lines = [f"# The swaps' evaluation cost at {', '.join(tags)}", "",
             "Uncontrolled first-analysis times: each analysis as the replay ran it, often the first on its database, "
             "so it can pay for library predicates later analyses find cached; ratios between slots come from the "
             f"controlled runs in {paths.data / 'data' / 'stage6-v3-diagnosis' / 'timing'}. CodeQL eval is CodeQL's "
             "own evaluation time; wall runs from the compile's start to the analysis' end.", "",
             summary("First-round draws", first), summary("Scale-check fits", [r for r in rows if r not in first]), "",
             "| Draw or fit | Database | Slot | Tag | Status | CodeQL eval | Wall (compile start to end) |",
             "|---|---|---|---|---|---|---|"]
    lines += [f"| {r['draw']} | {r['db']} | {r['arm']} | {r['tag']} | {r['status']} | {fmt(r['eval_s'])} | "
              f"{fmt(r['wall_s'])} |" for r in rows]
    lines += ["", f"At or over the {limit} s per-call limit: " + ("; ".join(
        f"{r['draw']} {r['db']} {r['arm']} ({r['tag']}, {r['status']})" for r in over) or "none") + "."]
    text = "\n".join(lines) + "\n"
    (root / tags[0] / "timing.md").write_text(text)
    return text


HOSTS = {"CVE-2018-1002200": "runs/l-CVE-2018-1002200-fit1-1-20261122-235654/out/factored/query.ql",
         "CVE-2018-1002202": "runs/f-CVE-2018-1002202-claude-sonnet-5-5-20261123-000827/out/factored/query.ql"}
NAMES = {"CVE-2018-1002200": "plexus-archiver", "CVE-2018-1002202": "zip4j"}
OR = "fit2/CVE-2018-1002200 OR CVE-2022-4244"


def credit(paths: LwtPaths, out: Path) -> str:
    from lwt import stage6_target as st
    from lwt.challenges import SUBJECTS, operation_lines
    from lwt.codeql_runner import CodeQLError, CodeQLRunner
    from lwt.protection import extension_library, slot_library
    from lwt.protocol_a import classify, load_db, target_spans
    from lwt.refine_run import assemble
    from lwt.stage6_scoring import at_operation
    out.mkdir(parents=True, exist_ok=True)
    runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql", threads=4, ram_mb=8192)
    builtin = st.builtin_slot("CWE-022")
    entries: dict[str, list[str]] = {}
    for fit in ("fit1", "fit2"):
        for e in st.load_fit(paths.data / "data" / "stage6" / "library" / "main" / fit):
            entries[f"{fit}/{e.source_cve}"] = [slot_library(e.code.read_text())]
    entries[OR] = entries["fit2/CVE-2018-1002200"] + entries["fit2/CVE-2022-4244"]       # candidate A on fit2
    slots = {"builtin": builtin}
    for name, learned in entries.items():
        slots[f"{name}@scoped"] = extension_library(builtin, learned)
        slots[f"{name}@union"] = extension_library(builtin, learned, scoped=False)

    def cases(cve):
        root, rows = paths.data / "data" / "challenges", []
        for suffix in ("", ".twins"):
            dbs = {r["challenge_id"]: r for r in jsonl(root / f"{cve}{suffix}.dbs.jsonl")}
            for r in jsonl(root / f"{cve}{suffix}.public.jsonl"):
                db = (dbs.get(r["challenge_id"]) or {}).get("db")
                if db and (Path(db).parent / "LWT_DB.json").is_file():
                    rows.append((r["challenge_id"], Path(r["source"]), load_db(Path(db)), r["target_methods"]))
        return rows

    jobs = []
    for cve, rel in HOSTS.items():
        for name, text in slots.items():
            lib = out / "slots" / cve / f"{name.replace('/', '-').replace('@', '_').replace(' ', '_')}.qll"
            lib.parent.mkdir(parents=True, exist_ok=True)
            lib.write_text(text)
            q = assemble(paths.data / rel, lib, lib.with_suffix(""))
            jobs += [(cve, name, cid, q, source, db, targets) for cid, source, db, targets in cases(cve)]

    def run(job):
        cve, name, cid, q, source, db, targets = job
        try:
            sarif = runner.analyze(db, q).sarif_path
        except CodeQLError as e:
            return job[:3], {"method": None, "write": None, "error": e.kind.value}
        spec = SUBJECTS[cve]
        first, last = operation_lines(source, spec.operation)
        if spec.operation_call:
            first, last = first - spec.operation_call[0], last + spec.operation_call[1]
        return job[:3], {"method": classify(sarif, target_spans(source, list(targets)))["positive"],
                         "write": at_operation(sarif, spec.operation.file, first, last)["operation"]}

    with ThreadPoolExecutor(10) as pool:
        got = dict(pool.map(run, jobs))
    write(out / "credit.json", {"code": code_state(REPO_ROOT),
                                "verdicts": {f"{c}|{s}|{i}": v for (c, s, i), v in got.items()}})
    lines = ["# Candidate A: development credit (scratch, post hoc)", "",
             f"Generated by `python scripts/stage6_v3_proto_checks.py credit --out {out}`. Each frozen entry's slot as "
             "d860365 builds it for one entry, and fit2's two entries ORed (candidate A), each scoped (the method's "
             "slot) and unscoped (the union), on the subject's archived QLCoder host. A variant is credited where the "
             "built-in rule alerts and the slot is quiet. Each cell: credited variants at the method level / at the "
             "write (the subject's designated operation). Cases from the public manifests only; no label is read.", ""]
    problems, joint = [], []
    for cve in HOSTS:
        ids = sorted({i for (c, _, i) in got if c == cve})
        base = {i: got[cve, "builtin", i] for i in ids}
        lines += [f"## {NAMES[cve]} ({cve}): {len(ids)} variants; the built-in rule alerts on "
                  f"{sum(base[i]['method'] is True for i in ids)} at the method level, "
                  f"{sum(base[i]['write'] is True for i in ids)} at the write", "",
                  "| Entry | Scoped (the method's slot) | Unscoped (the union) |", "|---|---|---|"]
        for name in entries:
            cells = []
            for arm in ("scoped", "union"):
                r = {i: got[cve, f"{name}@{arm}", i] for i in ids}
                per = [sorted(i for i in ids if base[i][lv] is True and r[i][lv] is False) for lv in ("method", "write")]
                errors = [i for i in ids if r[i].get("error")]
                gained = [i for i in ids if any(base[i][lv] is False and r[i][lv] is True for lv in ("method", "write"))]
                cells.append(f"{', '.join(per[0]) or 'none'} / {', '.join(per[1]) or 'none'}"
                             + (f" (errors {errors})" if errors else "") + (f" (alerts gained {gained})" if gained else ""))
            lines.append(f"| {name} | " + " | ".join(cells) + " |")
            for i in ids:
                for lv in ("method", "write"):
                    if got[cve, f"{name}@scoped", i][lv] is False and got[cve, f"{name}@union", i][lv] is True:
                        problems.append(f"{NAMES[cve]} {name} {i}: scoped quiet where the union alerts ({lv})")
        for arm in ("scoped", "union"):          # the OR against its two entries: never louder; where it is quieter
            for i in ids:
                for lv in ("method", "write"):
                    one = [got[cve, f"fit2/{s}@{arm}", i][lv] for s in ("CVE-2018-1002200", "CVE-2022-4244")]
                    both = got[cve, f"{OR}@{arm}", i][lv]
                    if both is not False and False in one:
                        problems.append(f"{NAMES[cve]} OR {arm} {i}: {both} where an entry alone is quiet ({lv})")
                    if both is False and one == [True, True]:
                        joint.append(f"{NAMES[cve]} OR {arm} {i} ({lv})")
        lines.append("")
    lines += ["Restriction (a scoped slot never quiet where its union alerts), and the OR never alerting where one of "
              "its entries alone is quiet: " + ("; ".join(problems) or "both hold on every variant, at both levels") + ".",
              "", "Where the OR is quiet and each of its entries alone alerts: " + ("; ".join(joint) or "nowhere") + "."]
    text = "\n".join(lines) + "\n"
    (out / "credit-table.md").write_text(text)
    return text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    for name in ("library", "monotone"):
        p = sub.add_parser(name)
        p.add_argument("--tag", required=True)
        p.add_argument("--base", required=True)
        if name == "library":
            p.add_argument("--also", action="append", default=[], help="another tag compared arm by arm")
    sub.add_parser("credit").add_argument("--out", type=Path, required=True)
    p = sub.add_parser("timing")
    p.add_argument("--tag", action="append", required=True)
    p.add_argument("--since", help="only results written after this ISO time")
    p = sub.add_parser("scale")
    p.add_argument("--tag", required=True)
    p.add_argument("--before", type=Path, help="another replay's scale swaps folder (d860365's), read only")
    a, paths = ap.parse_args(argv), LwtPaths.from_env()
    if a.command == "library":
        got = library(paths, a.tag, a.base, a.also)
    elif a.command == "monotone":
        got = monotone(paths, a.tag, a.base)
    elif a.command == "scale":
        got = scale(paths, a.tag, a.before)
    elif a.command == "timing":
        got = timing(paths, a.tag, a.since)
    else:
        got = credit(paths, a.out)
    print(got if isinstance(got, str) else json.dumps(got, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
