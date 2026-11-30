"""Stage 6's method at QLCoder's scale: the pair-test scale check (docs/STAGE6_SCALE_CHECK.md).

    python scripts/stage6_scale_check.py plan                        the CVEs, their queries and readiness (offline)
    python scripts/stage6_scale_check.py run [--cve CVE ...] [--workers 2]   each CVE's steps, at most 2 at a time
    python scripts/stage6_scale_check.py one --cve CVE               one CVE's steps (what `run` starts per CVE)
    python scripts/stage6_scale_check.py table [--out reports/stage6]    the generated tables, from the records
    python scripts/stage6_scale_check.py diffs [--sample 5]          the factoring diffs, and a random sample to read
    python scripts/stage6_scale_check.py reproduce [--cve CVE ...]   the replication matcher on the runs' own SARIFs

Per CVE, under $LWT_DATA_ROOT/data/stage6-scale/<CVE>/, each record written once (`stage6_target._step`), so a
restart resumes: `synthesis.json` (Sonnet 5.5's replication query, frozen under original/), `factoring.json` (one
window, `stage6_target.factoring`; its diff copied to factoring.diff), for each frozen fit k `fit<k>/offer.json` and
`fit<k>/arms.json` (`stage6_target.offer` and `arms`), and `predictions.json`: each distinct arm pack, keyed by its
complete pack digest (the swaps share query.ql and differ in their slot library; review S6-SC-001), and standard
CodeQL's two queries, on the reference pair, scored by the replication's own matcher (`UpstreamMatcher`) and
counted by the local one (lwt.protocol_a.classify) for method-hit parity. Only the driver is new; in its own process
it sets the factoring's ledger stage (`stage6-scale`), gives the offer each CVE's own groups (`target_subjects`) and
reads a manifest's CWE-22 as CWE-022 for the built-in arm (`builtin_slot`). Each CVE runs in a process of its own,
holding the CVE's lock (D-047); `run` keeps at most two running, so at most two model windows run at a time. Nothing
of the main study's held-out targets or the paper holdouts and nothing under private_evaluation/ is read: the pair
test needs no label.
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
import time
from collections import Counter
from pathlib import Path

import yaml

from lwt import memory, stage6_target
from lwt.config import REPO_ROOT, LwtPaths
from lwt.qlcoder_pair import TAGS, VERSIONS, UpstreamMatcher, pair   # moved there unchanged (D-086)

MODEL = "claude-sonnet-5-5"
STAGE = "stage6-scale"                              # the ledger's stage for this check's factoring windows
ARMS = ("original", "none", "builtin", "learned", "learned_no_conditions")
FIT_NAMES = ("fit1", "fit2")                        # the launch's frozen fits, draw k on fit k (§2)
STANDARD = ("TaintedPath.ql", "ZipSlip.ql")         # the standard CodeQL baseline (scripts/condition_s.py)
DETERMINATE = ("pass", "fail")
MAX_WORKERS = 2                                     # model windows at a time (the held-out runs keep their quota)
HELD_OUT = ("joniles/mpxj", "diffplug/goomph", "deepjavalibrary/djl", "apache/karaf")   # the main study's targets
STAGE6_BUILTIN = stage6_target.builtin_slot         # Stage 6's own, before `one` puts `builtin_slot` in its place


def folder(paths: LwtPaths) -> Path:
    return paths.data / "data" / "stage6-scale"


def fits(paths: LwtPaths) -> list[Path]:
    return [paths.data / "data" / "stage6" / "library" / "main" / name for name in FIT_NAMES]


def jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def read_json(path: Path):
    return json.loads(path.read_text()) if path.is_file() else None


# -- the CVEs -----------------------------------------------------------------------------------------------------------

def owner(repository: str) -> str:
    return repository.split("/")[0].lower()


def held_out_targets(split: dict) -> list[str]:
    """The main study's held-out targets (mpxj, goomph, djl, karaf: HELD_OUT's repositories) and the paper holdouts,
    from configs/split.yaml; each must be there, so the check on the cohort is never empty."""
    targets = sorted(c for c, s in split.items()
                     if s["role"] == "paper_holdout" or s["role"] == "course_holdout" and s["repository"] in HELD_OUT)
    if not set(HELD_OUT) <= {split[c]["repository"] for c in targets} or not any(
            split[c]["role"] == "paper_holdout" for c in targets):
        raise SystemExit("configs/split.yaml lacks a held-out target the scale check must leave out")
    return targets


def select(paths: LwtPaths) -> tuple[list[dict], list[dict]]:
    """(kept, dropped): the replication set (D-040: the paper's 40 CVEs outside the held-back sets) with Sonnet 5.5's
    run on each, without the library sources, any CVE that configs/split.yaml puts in a source's origin or related
    group, and any CVE whose repository has a source repository's owner; each dropped one with why. Other subjects'
    roles in the split do not select: D-075 later made four of these CVEs course holdouts of its extra study, and the
    cohort stays the one the check ran on. None of the main study's held-out targets or the paper holdouts
    (`held_out_targets`) may be in it."""
    split = yaml.safe_load((REPO_ROOT / "configs" / "split.yaml").read_text())["subjects"]
    sources = sorted(c for c, s in split.items() if s["role"] in memory.CONSTRUCTION_ROLES)
    groups = {(g, split[c][g]) for c in sources for g in memory.GROUPS}
    owners = {owner(split[c]["repository"]) for c in sources}
    repos = {r["cve"]: r["repository"] for r in csv.DictReader((REPO_ROOT / "reports" / "subjects.csv").open())}
    runs = [r for r in jsonl(REPO_ROOT / "reports" / "replication" / "qlcoder_runs.jsonl") if r["model"] == MODEL]
    kept, dropped = [], []
    for cve in sorted({r["cve"] for r in runs}):
        s, repo = split.get(cve, {}), repos.get(cve, "")
        shared = sorted(f"{g} {v}" for g, v in groups if s.get(g) == v)
        why = ("a library source" if cve in sources else
               f"in a source's group ({', '.join(shared)})" if shared else
               f"its repository's owner is a source's ({owner(repo)})" if owner(repo) in owners else None)
        if why:
            dropped.append({"cve": cve, "why": why})
            continue
        (run,) = [r for r in runs if r["cve"] == cve]
        kept.append({"cve": cve, "run_id": run["run_id"], "accepted": bool(run.get("accepted")), "repository": repo})
    if clash := sorted(set(held_out_targets(split)) & {k["cve"] for k in kept}):
        raise SystemExit(f"held-out targets in the scale check's cohort: {clash}")
    return kept, dropped


def target_subjects(kept: list[dict]) -> dict:
    """configs/split.yaml's subjects and, for each kept CVE, the groups the offer's leave-group-out check sees: its
    repository, and, by assumption, its own disclosure (the CVE); `select` checked that neither is a source's."""
    from lwt.memory_run import load_split
    return {**load_split(), **{k["cve"]: {"role": "scale_check", "origin_group": k["cve"],
                                         "related_group": k["repository"].lower(), "repository": k["repository"]}
                               for k in kept}}


def cwe_key(cwe: str) -> str:
    """A manifest's CWE as the built-in lookup keys it: CWE-22 and CWE-022 are one weakness (review S6-SC-002)."""
    m = re.fullmatch(r"CWE-0*(\d+)", cwe)
    return f"CWE-{int(m.group(1)):03d}" if m else cwe


def builtin_slot(cwe: str) -> str:
    """Stage 6's built-in slot (`stage6_target.builtin_slot`), with the CWE read as `cwe_key` reads it."""
    return STAGE6_BUILTIN(cwe if cwe in stage6_target.BUILTIN else cwe_key(cwe))


def factorable(paths: LwtPaths, cve: str) -> bool:
    """Whether Stage 6's factoring can run on CVE: its window names a fix method of the vulnerable version
    (refine_run.Target), so the vulnerable side must declare one (`public_reference_cases`; review S6-SC-003)."""
    from lwt.refine_run import public_reference_cases
    return bool(public_reference_cases(paths, cve)[0].target_methods)


def readiness(paths: LwtPaths, k: dict) -> dict:
    """What `one` will need for CVE K, checked offline: its query (`original_query`), upstream's production fix
    methods and whether the vulnerable version declares one (the factoring needs it), the built-in arm's lookup, the
    subject manifest's two databases and sources, whether the replication run's databases are the manifest's, and which
    of the run's class and method tables exist (the replication matcher's; upstream made a version's table only when a
    query had results there, and `UpstreamMatcher` has upstream make a missing one)."""
    from lwt.protocol_a import fix_methods
    run = paths.runs / k["run_id"]
    status, query, _ = original_query(json.loads((run / "run_summary.json").read_text()))
    m = read_json(paths.data / "data" / "subjects" / "manifests" / f"{k['cve']}.json") or {}
    src = paths.data / "data" / "subjects" / "src" / k["cve"]
    try:
        builtin = bool(builtin_slot(m.get("cwe", "")))
    except KeyError:
        builtin = False
    dbs = {v: m.get(f"{v}_db") for v in VERSIONS}
    return {"query": status, "query_exists": bool(query and query.is_file()), "fix_methods": len(fix_methods(k["cve"])),
            "factorable": factorable(paths, k["cve"]), "builtin": builtin,
            "databases": all(d and Path(d).is_dir() for d in dbs.values()),
            "run_databases": all(not (run / "dbs" / f"{k['cve']}-{TAGS[v]}").exists() or
                                 (run / "dbs" / f"{k['cve']}-{TAGS[v]}").resolve() == Path(d).resolve()
                                 for v, d in dbs.items() if d),
            "sources": all((src / v).is_dir() for v in VERSIONS),
            "tables": {v: (run / "dbs" / f"{v}_project_structure" / "methods.csv").is_file() for v in VERSIONS}}


# -- the replication's matcher (review S6-SC-005): UpstreamMatcher and pair, in lwt.qlcoder_pair since D-086 ---------

def reproduce_one(paths: LwtPaths, cve: str, run_id: str, out: Path) -> list[dict]:
    """`UpstreamMatcher` on each archived SARIF of CVE's replication run, against the evaluation upstream wrote beside
    it during the replication: recall, method hits and results. No model and no CodeQL: a SARIF with results whose
    version has no table is not checked rather than have upstream make the table."""
    keys = ("recall_method", "num_tp_results_method", "num_results")
    m, rows = UpstreamMatcher(paths, cve, run_id, out), []
    for sarif in sorted((paths.runs / run_id / "qlcoder" / "output").glob(f"*/results/{cve}-query-iter-*_results.sarif")):
        version = "vulnerable" if "_vulnerable" in sarif.name else "fixed" if "_fixed" in sarif.name else None
        recorded = read_json(sarif.with_name(sarif.name.replace(".sarif", "_eval.json")))
        results = sum(len(r.get("results") or []) for r in json.loads(sarif.read_text()).get("runs") or [])
        if version is None or recorded is None or (results and not (out / "dbs" / f"{version}_project_structure").is_dir()):
            rows.append({"sarif": sarif.name, "status": "not checked"})
            continue
        got = m.evaluate(sarif, version, sarif.stem)
        for f in (out / "eval").glob(f"{sarif.stem}-{version}*"):
            f.unlink()
        rows.append({"sarif": sarif.name, "status": "same" if all(got[k] == recorded.get(k) for k in keys) else
                     "different", "got": {k: got[k] for k in keys}, "recorded": {k: recorded.get(k) for k in keys}})
    return rows


def reproduce(paths: LwtPaths, cves: list[str], out: Path) -> dict:
    """`reproduce_one` for each CVE, each in a process of its own (each run's own copy of upstream), its scratch
    folder under OUT removed after."""
    rows = []
    for cve in cves:
        p = subprocess.run([sys.executable, __file__, "reproduce-one", "--cve", cve, "--out", str(out / cve)],
                           capture_output=True, text=True, env={**os.environ, "LWT_DATA_ROOT": str(paths.data)})
        shutil.rmtree(out / cve, ignore_errors=True)
        got = [line for line in p.stdout.splitlines() if line.startswith("[")]
        rows += ([{"cve": cve, **r} for r in json.loads(got[-1])] if p.returncode == 0 and got else
                 [{"cve": cve, "status": "error", "why": p.stderr[-400:]}])
    return {"checked": dict(Counter(r["status"] for r in rows)), "cves": len(cves),
            "not_same": [r for r in rows if r["status"] != "same"]}


# -- one CVE's steps ----------------------------------------------------------------------------------------------------

def original_query(summary: dict) -> tuple[str, Path | None, str | None]:
    """(status, query, why): the run's accepted query, or for a run that accepted none its last compiling query (a
    labelled rejected diagnostic, as `stage6_target.query_record` keeps one), or none."""
    if summary.get("accepted") and summary.get("final_query"):
        return "accepted", Path(summary["final_query"]), None
    compiled = [it for it in summary.get("iterations") or [] if it.get("compiled") and it.get("query_path")]
    if compiled:
        return "rejected", Path(compiled[-1]["query_path"]), "no query passed the pair test"
    return "missing", None, "the run left no compiling query"


def synthesis(paths: LwtPaths, cve: str, run_id: str, out: Path) -> dict:
    """The replication run's query, frozen under OUT/original (`qlfiles.freeze_query`), with its hashes."""
    from lwt.qlfiles import freeze_query
    from lwt.stage6_target import _hashes
    summary = json.loads((paths.runs / run_id / "run_summary.json").read_text())
    if (summary.get("cve"), summary.get("model")) != (cve, MODEL):
        raise SystemExit(f"{run_id} is not {MODEL}'s run on {cve}")
    status, query, why = original_query(summary)
    rec = {"run_id": run_id, "status": status, "accepted": bool(summary.get("accepted")), "why": why, "query": None}
    if query is not None:
        shutil.rmtree(out / "original", ignore_errors=True)        # an unfinished earlier attempt's copy
        rec.update(source_query=str(query), **_hashes(freeze_query(query, out / "original")))
    return rec


def measure(runner, matcher, query: Path, case, version: str, name: str) -> dict:
    """QUERY on VERSION's database (CASE): whether the analysis ran (else its error kind), the replication matcher's
    evaluation, and the local matcher's counts (`refine_run.case_row`: alerts touching a fix method, the sink method,
    or neither)."""
    from lwt.codeql_runner import CodeQLError
    from lwt.refine_run import case_row
    if case.case_id != f"reference-{version}":
        raise SystemExit(f"{case.case_id} is not the {version} version")
    local = case_row(runner, query, case)
    if local.get("positive") is None:
        return {"ran": False, "error_kind": local.get("error_kind"), "upstream": None, "local": None}
    try:
        sarif = runner.analyze(case.db, query).sarif_path                  # the same result, from the cache
    except CodeQLError as e:
        return {"ran": False, "error_kind": e.kind.value, "upstream": None, "local": None}
    return {"ran": True, "error_kind": None, "upstream": matcher.evaluate(sarif, version, name),
            "local": {k: local[k] for k in ("positive", "alerts_in_target", "alerts_at_sink", "alerts_elsewhere")}}


def evaluate(paths: LwtPaths, cve: str, run_id: str, tables: list[dict], out: Path) -> dict:
    """Each distinct arm pack of every fit's table, keyed by its complete pack digest, and standard CodeQL's two
    queries, on CVE's reference pair (`measure`), with each one's pair test (`pair`)."""
    from lwt.refine_run import public_reference_cases
    from lwt.stage6_target import _runner
    runner, cases = _runner(paths), public_reference_cases(paths, cve)
    matcher = UpstreamMatcher(paths, cve, run_id, out / "upstream")
    unscorable = not matcher.fixed_methods
    packs = {a["pack_digest"]: a["query"] for t in tables for name, a in t.items() if name in ARMS and a.get("query")}
    standard = runner.codeql_home / "qlpacks/codeql/java-queries/1.6.1/Security/CWE/CWE-022"
    queries = {**{d: (Path(q), d) for d, q in packs.items()},
               **{f"standard:{q}": (standard / q, q.removesuffix(".ql")) for q in STANDARD}}
    rec: dict = {"status": "done", "unscorable": unscorable, "fix_methods": matcher.fixed_methods, "packs": {}}
    for key, (query, name) in sorted(queries.items()):
        m = {v: measure(runner, matcher, query, c, v, name) for v, c in zip(VERSIONS, cases)}
        rec["packs"][key] = {"query": str(query), **m, "pair": pair(m, unscorable)}
    return rec


def one(paths: LwtPaths, cve: str) -> dict:
    """CVE's steps in order, under its lock, each record written once."""
    from lwt import memory_run, stage6_target as st
    from lwt.process import CVE_LOCK_ENV, cve_lock
    from lwt.provenance import file_sha256, tree_digest
    kept, _ = select(paths)
    (pick,) = [k for k in kept if k["cve"] == cve] or [None]
    if pick is None:
        raise SystemExit(f"{cve} is not one of this check's CVEs (`plan`)")
    subjects = target_subjects(kept)
    memory_run.load_split = lambda path=None: subjects        # the offer's leave-group-out check sees CVE's groups
    st.STAGE_FACTOR = STAGE                                     # this check's ledger stage
    st.builtin_slot = builtin_slot                              # CWE-22 read as CWE-022 (S6-SC-002)
    out = folder(paths) / cve
    base = st.Draw("scale-check", cve, 0, fits(paths)[0], "", out)
    with cve_lock(cve, paths.data) as held:
        os.environ.update(held)
        try:
            s = st._step(base, "synthesis", lambda: synthesis(paths, cve, pick["run_id"], out))
            if factorable(paths, cve):
                f = st._step(base, "factoring", lambda: st.factoring(base, s, paths))
            else:                      # no fix method in the vulnerable version for the window to name (S6-SC-003)
                f = st._step(base, "factoring", lambda: {
                    "status": "not_run", "error_kind": None, "host": None,
                    "why": ["the vulnerable version declares no fix method, which Stage 6's factoring window names"]})
            if f.get("diff") and not (out / "factoring.diff").exists():      # saved for the spot check (S6-SC-006)
                if file_sha256(Path(f["diff"]["path"])) != f["diff"]["hash"]:
                    raise SystemExit(f"{f['diff']['path']} is not the diff its factoring recorded")
                shutil.copy2(f["diff"]["path"], out / "factoring.diff")
            tables = []
            for k, fit in enumerate(fits(paths), 1):
                d = st.Draw("scale-check", cve, k, fit, tree_digest(fit), out / f"fit{k}")
                o = st._step(d, "offer", lambda: st.offer(d, f, paths))
                tables.append(st._step(d, "arms", lambda: st.arms(d, s, f, o, paths))["arms"])
            p = st._step(base, "predictions", lambda: evaluate(paths, cve, pick["run_id"], tables, out))
        finally:
            os.environ.pop(CVE_LOCK_ENV, None)
    return {"cve": cve, "synthesis": s["status"], "factoring": f["status"], "packs": len(p["packs"])}


PAUSE = "paused.json"           # in folder(): written on a rate limit, or by the operator; `run` then starts no CVE


def rate_limited(paths: LwtPaths, cve: str) -> bool:
    """Whether CVE's factoring window was stopped by a rate limit (its record is written once and kept, as Stage 6's
    is: the step is never started again)."""
    return (read_json(folder(paths) / cve / "factoring.json") or {}).get("error_kind") == "rate_limited"


def run(paths: LwtPaths, cves: list[str], workers: int) -> int:
    """Each CVE's steps in a process of its own (`one`), at most WORKERS at a time (each process runs at most one model
    window at a time), each logged to <CVE>.log; CVEs with predictions are done. The main study's quota comes first:
    once a factoring is stopped by a rate limit, or the operator writes PAUSE, no CVE is started and the running ones
    finish; `run` starts nothing while PAUSE exists (remove it to resume). One JSON line per event."""
    from lwt.process import STOP
    root = folder(paths)
    root.mkdir(parents=True, exist_ok=True)
    pause = root / PAUSE

    def event(**e) -> None:
        print(json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%S"), **e}), flush=True)

    if pause.exists():
        event(paused=json.loads(pause.read_text() or "{}"), note=f"remove {pause} to resume")
        return 3
    pending = [c for c in cves if not (root / c / "predictions.json").exists()]
    running, failed, limited = {}, [], []

    def check(cve: str) -> None:
        if cve not in limited and rate_limited(paths, cve):
            limited.append(cve)
            pause.write_text(json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%S"), "rate_limited": limited}))
            event(rate_limited=cve, note="no CVE is started until the pause is removed")

    event(start=len(pending), done_before=len(cves) - len(pending), workers=workers)
    while pending or running:
        for cve in list(running):
            check(cve)
        while pending and len(running) < workers and not STOP.is_set() and not pause.exists():
            cve = pending.pop(0)
            log = (root / f"{cve}.log").open("a")
            running[cve] = (subprocess.Popen([sys.executable, __file__, "one", "--cve", cve], stdout=log,
                                             stderr=subprocess.STDOUT,
                                             env={**os.environ, "LWT_DATA_ROOT": str(paths.data)}), log)
            event(started=cve)
        for cve, (proc, log) in list(running.items()):
            if proc.poll() is not None:
                del running[cve]
                log.close()
                if proc.returncode:
                    failed.append(cve)
                check(cve)
                event(finished=cve, code=proc.returncode,
                      factoring=(read_json(root / cve / "factoring.json") or {}).get("status"))
        if (STOP.is_set() or pause.exists()) and not running:
            break
        time.sleep(2)
    event(end=True, failed=failed, not_started=pending, paused=pause.exists(), rate_limited=limited)
    return 1 if failed else 3 if pending else 0


# -- the tables ---------------------------------------------------------------------------------------------------------

MATCHERS = {"replication": ("fixed_in_fix_upstream", "fixed_outside_upstream"),
            "local": ("fixed_in_fix_local", "fixed_outside_local")}
COUNTS = tuple(k for keys in MATCHERS.values() for k in keys)
VERDICT = {"yes": "pass", "no": "fail"}             # reports/condition_s.csv's and the replication's acceptance


def production_one(paths: LwtPaths, kept: list[dict], out: Path) -> dict[str, list[str]]:
    """Each kept CVE's production fix methods: its replication run's own annotations (qlcoder/data/fix_info.csv) read
    by upstream's own filter (`QueryEvaluator._extract_fixed_locations`: Java files outside tests, with a class and a
    method), upstream imported once, in this process, from the first run's copy as `UpstreamMatcher` imports it."""
    from lwt.qlcoder_adapter import RunContext, configure_upstream
    first = kept[0]
    (out / "qlcoder").symlink_to(paths.runs / first["run_id"] / "qlcoder")      # read only
    corpus = paths.data / "data" / "corpus" / "corpus-20261111"
    configure_upstream(RunContext(paths=paths, run_id=f"scale-{first['cve']}", cve=first["cve"], harness="", model="",
                                  condition="", stage=STAGE, run_dir=out, workspace=out / "work",
                                  corpus=corpus / "chroma", corpus_home=corpus / "home", mcp_servers={}))
    from evaluation import QueryEvaluator
    got = {}
    for k in kept:
        ev = QueryEvaluator(str(out), k["cve"], "", str(out / "fixed.json"), None)
        ev.fix_data = str(paths.runs / k["run_id"] / "qlcoder" / "data" / "fix_info.csv")
        got[k["cve"]] = sorted(ev._extract_fixed_locations()["methods"])
    return got


def production(paths: LwtPaths) -> dict[str, list[str]]:
    """`production_one` in a process of its own (upstream's import changes the process): what decides a CVE's
    scorability in the tables, independently of its predictions (review S6-SC-004)."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        p = subprocess.run([sys.executable, __file__, "fix-methods", "--out", tmp], capture_output=True, text=True,
                           env={**os.environ, "LWT_DATA_ROOT": str(paths.data)})
    if p.returncode:
        raise SystemExit(f"fix-methods failed: {p.stderr[-800:]}")
    return json.loads(p.stdout.splitlines()[-1])


def fixed_counts(m: dict | None, unscorable: bool) -> dict:
    """One measured query's alerts on the fixed version, inside and outside the fix methods: by the replication's
    matcher (results through a fix method, and the rest) where upstream evaluated it, and by the local matcher (alerts
    touching a fix method, and the rest) where the analysis ran. None where not measured, never 0, and on an
    unscorable pair, which has no fix method to be inside (review S6-SC-007)."""
    f = (m or {}).get("fixed") or {}
    out = dict.fromkeys(COUNTS)
    if unscorable:
        return out
    if (f.get("upstream") or {}).get("evaluated"):
        up = f["upstream"]
        out.update(fixed_in_fix_upstream=up["num_tp_results_method"],
                   fixed_outside_upstream=up["num_results"] - up["num_tp_results_method"])
    if f.get("ran"):
        local = f["local"]
        out.update(fixed_in_fix_local=local["alerts_in_target"],
                   fixed_outside_local=local["alerts_at_sink"] + local["alerts_elsewhere"])
    return out


def compiles(m: dict | None) -> bool | None:
    if not m:
        return None
    return "compile" not in (m["vulnerable"]["error_kind"], m["fixed"]["error_kind"])


def frozen_row(fr: dict) -> dict:
    """reports/condition_s.csv's row for a CVE (standard CodeQL, scored by the local matcher), every field as written
    (review S6-SC-009), and its fixed-side counts inside and outside the fix methods where the row has no error."""
    usable = bool(fr) and not fr.get("error") and fr.get("accepted") in VERDICT
    return {**{f"frozen_{k}": fr.get(k) for k in ("fix_methods", "accepted", "vuln_alerts", "vuln_in_target",
                                                   "fixed_alerts", "fixed_in_target", "error")},
            "frozen_fixed_in_fix_local": int(fr["fixed_in_target"]) if usable else None,
            "frozen_fixed_outside_local": int(fr["fixed_alerts"]) - int(fr["fixed_in_target"]) if usable else None}


def rows(paths: LwtPaths, fix_methods: dict[str, list[str]]) -> list[dict]:
    """One row per kept CVE, fit and arm (each fit's table names its own packs) and one for standard CodeQL, from the
    records: the pair test (`pair`, on the CVE's measurements; "unscorable", measured or not, for a CVE without one of
    FIX_METHODS, upstream's production fix methods), whether the query compiles, the fixed-side counts, the offer, the factoring, the replication run's
    acceptance, and for standard CodeQL its frozen row (reports/condition_s.csv)."""
    kept, _ = select(paths)
    frozen = {r["cve"]: r for r in csv.DictReader((REPO_ROOT / "reports" / "condition_s.csv").open())}
    out = []
    for k in kept:
        base = folder(paths) / k["cve"]
        s, f, p = (read_json(base / f"{n}.json") for n in ("synthesis", "factoring", "predictions"))
        packs, unscorable = (p or {}).get("packs", {}), not fix_methods[k["cve"]]                  # S6-SC-004
        row0 = {"cve": k["cve"], "replication_accepted": k["accepted"], "synthesis": (s or {}).get("status", "not run"),
                "factoring": (f or {}).get("status", "not run"), "unscorable": unscorable,
                "production_fix_methods": ";".join(fix_methods[k["cve"]])}
        for i, name in enumerate(FIT_NAMES, 1):
            o, a = (read_json(base / f"fit{i}" / f"{n}.json") for n in ("offer", "arms"))
            for arm in ARMS:
                entry = ((a or {}).get("arms") or {}).get(arm) or {}
                m = packs.get(entry["pack_digest"]) if entry.get("pack_digest") else None     # S6-SC-001
                out.append({**row0, "fit": name, "arm": arm, "arm_status": entry.get("status", "not run"),
                            "pack_digest": entry.get("pack_digest"), "offer": (o or {}).get("status", "not run"),
                            "offered": ((o or {}).get("offered") or {}).get("source_cve", ""),
                            "offer_why": (o or {}).get("why") or "",
                            "pair": "unscorable" if unscorable else pair(m, False) if m else
                            "not run" if p is None else "not built",
                            "compiles": compiles(m), **fixed_counts(m, unscorable)})
        std = {q: packs.get(f"standard:{q}") for q in STANDARD}
        counts = [fixed_counts(m, unscorable) for m in std.values()]
        out.append({**row0, "fit": "", "arm": "standard CodeQL", "arm_status": "", "pack_digest": "", "offer": "",
                    "offered": "", "offer_why": "",
                    "pair": "unscorable" if unscorable else standard_pair(std, False),
                    "compiles": None if None in std.values() else all(compiles(m) for m in std.values()),
                    **{key: None if any(c[key] is None for c in counts) else sum(c[key] for c in counts)
                       for key in COUNTS},
                    "local_pair": "unscorable" if unscorable else standard_local(std, False),
                    **frozen_row(frozen.get(k["cve"]) or {})})
    return out


def standard_pair(std: dict, unscorable: bool) -> str:
    """Standard CodeQL's pair test by the replication's matcher, its two queries' results combined as condition_s.py
    combines them: a hit by either query on either version."""
    if any(m is None for m in std.values()):
        return "not run"
    combined = {v: {"ran": all(m[v]["ran"] for m in std.values()),
                    "error_kind": next((m[v]["error_kind"] for m in std.values() if m[v]["error_kind"]), None),
                    "upstream": {"evaluated": all((m[v]["upstream"] or {}).get("evaluated") for m in std.values()),
                                 "num_tp_results_method": sum((m[v]["upstream"] or {}).get("num_tp_results_method") or 0
                                                              for m in std.values()),
                                 "recall_method": any((m[v]["upstream"] or {}).get("recall_method")
                                                      for m in std.values())}} for v in VERSIONS}
    return pair(combined, unscorable)


def standard_local(std: dict, unscorable: bool) -> str:
    """Standard CodeQL's pair test by the local matcher (lwt.protocol_a.classify), as condition_s.py scored it."""
    if any(m is None for m in std.values()):
        return "not run"
    if unscorable:
        return "unscorable"
    if not all(m[v]["ran"] for m in std.values() for v in VERSIONS):
        return "error"
    hits = {v: sum(m[v]["local"]["alerts_in_target"] for m in std.values()) for v in VERSIONS}
    return "pass" if hits["vulnerable"] > 0 and hits["fixed"] == 0 else "fail"


def compare(rs: list[dict], base: dict) -> dict:
    """RS against BASE's rows (CVE -> row) on the CVEs where both were evaluated (a pass or a fail): their number, each
    side's passes, and the CVEs where only RS passes (a rescue, against the original) or only BASE does (a
    regression) (review S6-SC-007)."""
    both = [(r["pair"], base[r["cve"]]["pair"]) for r in rs
            if r["pair"] in DETERMINATE and base[r["cve"]]["pair"] in DETERMINATE]
    return {"n": len(both), "passes": sum(a == "pass" for a, _ in both), "base_passes": sum(b == "pass" for _, b in both),
            "only": both.count(("pass", "fail")), "base_only": both.count(("fail", "pass"))}


def tally(rs: list[dict], original: dict | None = None, standard: dict | None = None) -> dict:
    """Pair passes over the CVEs evaluated (a pass or a fail), with the fails of a query that does not compile;
    errors, unscorable CVEs and arms not built apart (review S6-SC-004); and the comparisons (`compare`) with
    ORIGINAL's and STANDARD's rows on the CVEs both evaluated."""
    ran = [r for r in rs if r["pair"] in DETERMINATE]
    return {"passes": sum(r["pair"] == "pass" for r in ran), "evaluated": len(ran),
            "not_compiling": sum(r["compiles"] is False for r in ran),
            "errors": sum(r["pair"] == "error" for r in rs), "unscorable": sum(r["pair"] == "unscorable" for r in rs),
            "not_built": sum(r["pair"] in ("not built", "not run") for r in rs),
            "vs_original": None if original is None else compare(rs, original),
            "vs_standard": None if standard is None else compare(rs, standard)}


def fixed_side(rs: list[dict], std: dict, matcher: str) -> dict:
    """RS's fixed-side alerts inside and outside the fix methods by MATCHER, over the CVEs where they were measured
    (n); on the CVEs where standard CodeQL's were measured too, both; and for the local matcher, on the CVEs where
    reports/condition_s.csv has a usable row, the row's (review S6-SC-007)."""
    i, o = MATCHERS[matcher]
    measured = [r for r in rs if r[i] is not None]
    same = [r for r in measured if std[r["cve"]][i] is not None]
    out = {"n": len(measured), "in": sum(r[i] for r in measured), "out": sum(r[o] for r in measured),
           "same_n": len(same), "same_in": sum(r[i] for r in same), "same_out": sum(r[o] for r in same),
           "standard_in": sum(std[r["cve"]][i] for r in same), "standard_out": sum(std[r["cve"]][o] for r in same)}
    if matcher == "local":
        fz = [r for r in measured if std[r["cve"]]["frozen_fixed_in_fix_local"] is not None]
        out.update(frozen_n=len(fz), frozen_same_in=sum(r[i] for r in fz), frozen_same_out=sum(r[o] for r in fz),
                   frozen_in=sum(std[r["cve"]]["frozen_fixed_in_fix_local"] for r in fz),
                   frozen_out=sum(std[r["cve"]]["frozen_fixed_outside_local"] for r in fz))
    return out


def summary(table: list[dict]) -> dict:
    """Per fit and arm, and for standard CodeQL: the pair test's tally (`tally`), each against the original arm and
    against standard CodeQL on the CVEs both evaluated, and the fixed-side alerts (`fixed_side`); offers and fallbacks
    per fit; the original arm against the replication's acceptance; standard CodeQL by both matchers against its
    frozen row; and the archived baselines by the same rule (the replication's acceptance and condition_s.csv's), the
    check on the comparison of standard CodeQL with the original arm."""
    std = {r["cve"]: r for r in table if r["arm"] == "standard CodeQL"}
    original1 = {r["cve"]: r for r in table if r["fit"] == FIT_NAMES[0] and r["arm"] == "original"}
    out: dict = {"cves": len(std), "unscorable": sorted(c for c, r in std.items() if r["unscorable"]),
                 "factoring": dict(Counter(r["factoring"] for r in std.values())),
                 "standard": {**tally(list(std.values()), original=original1),
                              "fixed": {m: fixed_side(list(std.values()), std, m) for m in MATCHERS},
                              "local_pair": dict(Counter(r["local_pair"] for r in std.values())),
                              "frozen": dict(Counter(r["frozen_accepted"] or "none" for r in std.values()
                                                     if not r["unscorable"]))}}
    for what, got in (("replication_differs_from_frozen", "pair"), ("local_differs_from_frozen", "local_pair")):
        out["standard"][what] = sorted(c for c, r in std.items() if r[got] in DETERMINATE
                                       and r["frozen_accepted"] in VERDICT and r[got] != VERDICT[r["frozen_accepted"]])
    out["standard"]["matchers_differ"] = sorted(c for c, r in std.items() if r["pair"] in DETERMINATE
                                                and r["local_pair"] in DETERMINATE and r["pair"] != r["local_pair"])
    archived = {c: {"cve": c, "original": "unscorable" if r["unscorable"] else VERDICT[
        "yes" if r["replication_accepted"] else "no"], "pair": "unscorable" if r["unscorable"] else VERDICT.get(
        r["frozen_accepted"] or "", "error")} for c, r in std.items()}
    out["archived"] = {"scorable": sum(not r["unscorable"] for r in std.values()),
                       **compare(list(archived.values()), {c: {"pair": a["original"]} for c, a in archived.items()})}
    for name in FIT_NAMES:
        mine = [r for r in table if r["fit"] == name]
        original = {r["cve"]: r for r in mine if r["arm"] == "original"}
        learned = {r["cve"]: r for r in mine if r["arm"] == "learned"}
        fit: dict = {"offers": dict(Counter(r["offer"] for r in learned.values())),
                     "fallbacks": dict(Counter(r["offer_why"] for r in learned.values() if r["offer"] == "fallback")),
                     "offered_from": dict(Counter(r["offered"] for r in learned.values() if r["offered"]))}
        for arm in ARMS:
            rs = [r for r in mine if r["arm"] == arm]
            fit[arm] = {**tally(rs, original=None if arm == "original" else original, standard=std),
                        "fixed": {m: fixed_side(rs, std, m) for m in MATCHERS}}
        out[name] = fit
    out["original_vs_replication"] = sorted(
        r["cve"] for r in original1.values() if r["pair"] in DETERMINATE and (r["pair"] == "pass") != r["replication_accepted"])
    return out


def parity(predictions: dict[str, dict], scorable: set[str]) -> dict:
    """Method-hit parity between the replication's matcher and the local one (review S6-SC-005): for each distinct
    query and version of a SCORABLE CVE that both measured, whether each finds a result in a fix method; with every
    disagreement."""
    counts, differ = Counter(), []
    for cve, p in sorted(predictions.items()):
        if cve not in scorable:
            continue
        for key, m in sorted(p["packs"].items()):
            for v in VERSIONS:
                x = m[v]
                if not (x["ran"] and (x["upstream"] or {}).get("evaluated")):
                    continue
                up, lo = bool(x["upstream"]["recall_method"]), x["local"]["alerts_in_target"] > 0
                counts[f"{v}: " + ("both" if up and lo else "replication only" if up else "local only" if lo
                                   else "neither")] += 1
                if up != lo:
                    differ.append({"cve": cve, "query": key, "version": v,
                                   "replication": x["upstream"]["num_tp_results_method"],
                                   "local": x["local"]["alerts_in_target"]})
    return {"counts": dict(sorted(counts.items())), "differ": differ}


def table(paths: LwtPaths, out: Path, fix_methods: dict[str, list[str]] | None = None) -> None:
    fix_methods = production(paths) if fix_methods is None else fix_methods
    rows_ = rows(paths, fix_methods)
    if not rows_:
        raise SystemExit("no CVE selected")
    s = summary(rows_)
    kept, _ = select(paths)
    par = parity({k["cve"]: p for k in kept if (p := read_json(folder(paths) / k["cve"] / "predictions.json"))},
                 {c for c, m in fix_methods.items() if m})
    out.mkdir(parents=True, exist_ok=True)
    fields = list(dict.fromkeys(k for r in rows_ for k in r))
    with (out / "scale_check.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, lineterminator="\n")
        w.writeheader()
        w.writerows({k: ("" if r.get(k) is None else r.get(k)) for k in fields} for r in rows_)
    st, ar = s["standard"], s["archived"]
    lines = ", ".join
    md = ["# Stage 6 at QLCoder's scale: the pair-test scale check (generated)", "",
          "Generated by `python scripts/stage6_scale_check.py table` from $LWT_DATA_ROOT/data/stage6-scale/ "
          "(docs/STAGE6_SCALE_CHECK.md). The pair test is the replication's rule, by its own matcher (upstream's "
          "evaluation): a result through a fix method on the vulnerable version and none on the fixed one. Upstream "
          "matches a SARIF with code flows by its flow steps (a result hits a fix method when one of its steps lies in "
          "it) and a SARIF without code flows by its results' primary locations. A CVE is scorable when upstream's "
          "list annotates a production fix method for it. A query that does not compile fails; errors, unscorable "
          "CVEs and arms not built are counted apart, outside every denominator. The swaps run on automatically "
          "accepted factorings, a departure from Stage 6 (their diffs: scale_check_diffs.md).", "",
          f"CVEs: {s['cves']}; unscorable (no annotated production fix method): {lines(s['unscorable']) or 'none'}; "
          f"factoring: {s['factoring']}. The original arm differs from the replication run's acceptance on: "
          f"{lines(s['original_vs_replication']) or 'none'}.", "",
          f"Archived baselines by the same rule, on the {ar['scorable']} scorable CVEs (the replication runs' "
          f"acceptance and reports/condition_s.csv's): standard CodeQL against QLCoder's queries, {ar['n']} CVEs both "
          f"evaluated, {ar['passes']} / {ar['base_passes']} passes, {ar['only']} rescues, {ar['base_only']} "
          "regressions. The re-run's standard CodeQL row against the original arm below checks it.", "",
          "## Pair test", "",
          "Each comparison is on the CVEs both evaluated (n): the passes of the row and of the other side; against the "
          "original arm, rescues (only the row passes) and regressions (only the original does); against standard "
          "CodeQL, the CVEs only the row passes and only standard CodeQL passes.", "",
          "| Fit | Arm | Pair passes | Evaluated | Of the fails, not compiling | Errors | Unscorable | Not built or "
          "not run | Against the original: n; passes (row / original); rescues; regressions | Against standard "
          "CodeQL: n; passes (row / standard); only the row; only standard |", "|---|---|---|---|---|---|---|---|---|---|"]

    def against(c: dict | None) -> str:
        return "–" if c is None else f"{c['n']}; {c['passes']} / {c['base_passes']}; {c['only']}; {c['base_only']}"

    def tallied(fit: str, arm: str, a: dict) -> str:
        return (f"| {fit} | {arm} | {a['passes']} | {a['evaluated']} | {a['not_compiling']} | {a['errors']} | "
                f"{a['unscorable']} | {a['not_built']} | {against(a['vs_original'])} | {against(a['vs_standard'])} |")
    md += [tallied(name, arm, s[name][arm]) for name in FIT_NAMES for arm in ARMS]
    md += [tallied("–", "standard CodeQL", st), "",
           f"Standard CodeQL (TaintedPath and ZipSlip, as reports/condition_s.csv combines them) by the local matcher: "
           f"{st['local_pair']}; its frozen row: {st['frozen']} (scorable CVEs). Differing from the frozen row: the "
           f"replication's matcher on {lines(st['replication_differs_from_frozen']) or 'none'}; the local re-run on "
           f"{lines(st['local_differs_from_frozen']) or 'none'}. The two matchers differ on "
           f"{lines(st['matchers_differ']) or 'none'}.", ""]
    for name in FIT_NAMES:
        md.append(f"{name}: offers {s[name]['offers']}; offered from {s[name]['offered_from'] or 'none'}; "
                  f"fallbacks {s[name]['fallbacks'] or 'none'}.")
    md += ["", "## Alerts on the fixed versions", "",
           "Inside / outside the fix methods, summed over the CVEs where the arm's fixed version was measured (n); then "
           "on the CVEs where standard CodeQL's was measured too, the arm's and standard CodeQL's; for the local "
           "matcher, also on the CVEs where reports/condition_s.csv has a row without error, the arm's and the row's. "
           "A CVE not measured is left out, never counted as 0; an unscorable CVE has no fix method and is left out.",
           "", "| Fit | Arm | Replication matcher (n) | Same CVEs as standard CodeQL (n): arm; standard | Local "
           "matcher (n) | Same CVEs as standard CodeQL (n): arm; standard | Same CVEs as the frozen row (n): arm; "
           "frozen |", "|---|---|---|---|---|---|---|"]

    def sided(fit: str, arm: str, x: dict) -> str:
        up, lo = x["replication"], x["local"]
        return (f"| {fit} | {arm} | {up['in']} / {up['out']} ({up['n']}) | ({up['same_n']}) {up['same_in']} / "
                f"{up['same_out']}; {up['standard_in']} / {up['standard_out']} | {lo['in']} / {lo['out']} ({lo['n']}) "
                f"| ({lo['same_n']}) {lo['same_in']} / {lo['same_out']}; {lo['standard_in']} / {lo['standard_out']} | "
                f"({lo['frozen_n']}) {lo['frozen_same_in']} / {lo['frozen_same_out']}; {lo['frozen_in']} / "
                f"{lo['frozen_out']} |")
    md += [sided(name, arm, s[name][arm]["fixed"]) for name in FIT_NAMES for arm in ARMS]
    md += [sided("–", "standard CodeQL", st["fixed"]), "",
           "## Method-hit parity: the replication's matcher and the local one", "",
           "Each distinct query and version of a scorable CVE that both measured: whether each matcher finds a result "
           "in a fix method. The replication's matcher as above; the local matcher (lwt.protocol_a.classify, which "
           "reports/condition_s.csv used) counts an alert when any of its locations, primary or flow step, lies in a "
           f"fix method's lines. {par['counts'] or 'none measured'}.", ""]
    if par["differ"]:
        md += ["| CVE | Query (pack digest or standard) | Version | Replication matcher: results through a fix method "
               "| Local matcher: alerts touching a fix method |", "|---|---|---|---|---|"]
        md += [f"| {d['cve']} | {d['query'][:24]} | {d['version']} | {d['replication']} | {d['local']} |"
               for d in par["differ"]]
    (out / "scale_check.md").write_text("\n".join(md) + "\n")
    print(out / "scale_check.md")


def diffs(paths: LwtPaths, out: Path, sample: int = 0, seed: int | None = None) -> None:
    """Every saved factoring diff with its hash and its factoring's status, and with SAMPLE, that many of the accepted
    factorings' diffs drawn at random (SEED, or a fresh one, recorded) for the spot check (review S6-SC-006)."""
    import random
    from lwt.provenance import file_sha256
    kept, _ = select(paths)
    lines = ["# Stage 6 scale check: the factoring diffs (generated)", "",
             "Generated by `python scripts/stage6_scale_check.py diffs`. Each factoring's whole-pack diff, saved under "
             "$LWT_DATA_ROOT/data/stage6-scale/<CVE>/factoring.diff and accepted without a reading (a departure from "
             "Stage 6); a random sample of five is read before the table is final.", "",
             "| CVE | Factoring | Diff | SHA-256 |", "|---|---|---|---|"]
    for k in kept:
        base = folder(paths) / k["cve"]
        f, d = read_json(base / "factoring.json") or {}, base / "factoring.diff"
        h = file_sha256(d) if d.is_file() else None
        if h and h != f["diff"]["hash"]:
            raise SystemExit(f"{d} is not the diff its factoring recorded")
        lines.append(f"| {k['cve']} | {f.get('status', 'not run')} | "
                     + (f"$LWT_DATA_ROOT/data/stage6-scale/{k['cve']}/factoring.diff | {h} |" if h else "– | – |"))
    if sample:
        accepted = [k["cve"] for k in kept if (folder(paths) / k["cve"] / "factoring.diff").is_file()
                    and (read_json(folder(paths) / k["cve"] / "factoring.json") or {}).get("status") == "accepted"]
        seed = random.SystemRandom().randrange(10 ** 9) if seed is None else seed
        pick = sorted(random.Random(seed).sample(accepted, min(sample, len(accepted))))
        lines += ["", f"## Spot-check sample: {len(pick)} of the {len(accepted)} accepted factorings' diffs "
                      f"(`random.Random({seed}).sample` of the list above, in its order)", ""]
        lines += [f"- {c}: $LWT_DATA_ROOT/data/stage6-scale/{c}/factoring.diff" for c in pick]
    out.mkdir(parents=True, exist_ok=True)
    (out / "scale_check_diffs.md").write_text("\n".join(lines) + "\n")
    print(out / "scale_check_diffs.md")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("plan")
    p = sub.add_parser("run")
    p.add_argument("--cve", action="append", default=[])
    p.add_argument("--workers", type=int, default=MAX_WORKERS)
    sub.add_parser("one").add_argument("--cve", required=True)
    sub.add_parser("table").add_argument("--out", type=Path, default=REPO_ROOT / "reports" / "stage6")
    p = sub.add_parser("diffs")
    p.add_argument("--out", type=Path, default=REPO_ROOT / "reports" / "stage6")
    p.add_argument("--sample", type=int, default=0, help="also draw this many accepted factorings' diffs at random")
    p.add_argument("--seed", type=int, default=None, help="the draw's seed (default: a fresh one, recorded)")
    sub.add_parser("fix-methods").add_argument("--out", type=Path, required=True)
    p = sub.add_parser("reproduce")
    p.add_argument("--cve", action="append", default=[])
    p.add_argument("--out", type=Path, default=None, help="scratch folder (default: <data>/stage6-scale/reproduce)")
    p = sub.add_parser("reproduce-one")
    p.add_argument("--cve", required=True)
    p.add_argument("--out", type=Path, required=True)
    a, paths = ap.parse_args(argv), LwtPaths.from_env()
    if a.command == "plan":
        kept, dropped = select(paths)
        print(json.dumps({"kept": len(kept), "cves": [k | readiness(paths, k) for k in kept], "dropped": dropped},
                         indent=1))
        return 0
    if a.command == "table":
        table(paths, a.out)
        return 0
    if a.command == "diffs":
        diffs(paths, a.out, a.sample, a.seed)
        return 0
    if a.command == "fix-methods":
        print(json.dumps(production_one(paths, select(paths)[0], a.out)))
        return 0
    if a.command.startswith("reproduce"):
        runs = {k["cve"]: k["run_id"] for k in select(paths)[0]}
        if unknown := sorted(set(a.cve if isinstance(a.cve, list) else [a.cve]) - set(runs)):
            ap.error(f"not this check's CVEs: {unknown}")
        if a.command == "reproduce-one":
            print(json.dumps(reproduce_one(paths, a.cve, runs[a.cve], a.out)))
            return 0
        got = reproduce(paths, a.cve or sorted(runs), a.out or folder(paths) / "reproduce")
        print(json.dumps(got, indent=1))
        return 0 if set(got["checked"]) <= {"same", "not checked"} else 1
    from lwt.process import stop_on_signals
    stop_on_signals()                                 # SIGTERM/SIGINT: the running step stops its process groups
    if a.command == "one":
        print(json.dumps(one(paths, a.cve)))
        return 0
    if not 1 <= a.workers <= MAX_WORKERS:
        ap.error(f"--workers is at most {MAX_WORKERS} (model windows at a time)")
    kept, _ = select(paths)
    names = [k["cve"] for k in kept]
    if unknown := sorted(set(a.cve) - set(names)):
        ap.error(f"not this check's CVEs: {unknown}")
    return run(paths, a.cve or names, a.workers)


if __name__ == "__main__":
    sys.exit(main())
