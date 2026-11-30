"""QLCoder's own pair test, as the replication applied it (D-086; review V2-002), shared by Stage 6's ladder and the scale
check (scripts/stage6_scale_check.py, review S6-SC-005), which this module's code was moved from unchanged.

A query passes on a CVE's reference pair when upstream's own evaluation finds a result through a fix method in the
vulnerable version and none in the fixed version: ql_agent's `_is_iteration_successful`, with the adapter's check that
both evaluations ran (D-031). The evaluation is upstream's (query_subagents_evaluation.EvaluationCalculator, on
evaluation.QueryEvaluator), loaded from a QLCoder run's own copy of upstream as lwt.qlcoder_adapter.configure_upstream
sets upstream up (no agent runs). That changes the process's environment and import path, so `pair_tests` runs in a
process of its own:

    python -m lwt.qlcoder_pair --cve CVE --run RUN --query NAME=QUERY [...] --out DIR    DIR/pair_tests.json

Only public inputs are read: the reference pair of the subject's manifest (`refine_run.public_reference_cases`) and
upstream's fix methods; never a label or a SubjectSpec.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from collections.abc import Mapping
from pathlib import Path

from lwt.config import LwtPaths

VERSIONS = ("vulnerable", "fixed")
TAGS = {"vulnerable": "vul", "fixed": "fix"}        # upstream's database names (it reads a table's version from them)


class UpstreamMatcher:
    """QLCoder's yardstick as the replication applied it: upstream's per-database evaluation
    (query_subagents_evaluation.EvaluationCalculator, on evaluation.QueryEvaluator), imported from the replication
    run's own copy of QLCoder as lwt.qlcoder_adapter.configure_upstream sets upstream up (no agent runs), and the
    adapter's rule for an evaluation that ran (`qlcoder_adapter.evaluated`, D-031). Upstream finds a result's methods
    from its code flows in the run's class and method tables (dbs/<version>_project_structure), copied into OUT; it
    made a version's table only when a query had results there, and makes a missing one itself, on the same database,
    into OUT, through the adapter's CodeQL wrapper. Each SARIF is evaluated as a copy in OUT/eval, since upstream writes
    its evaluation beside the SARIF."""

    def __init__(self, paths: LwtPaths, cve: str, run_id: str, out: Path, stage: str = "stage6-scale"):
        # STAGE: the run context's stage; no agent runs, so nothing is charged to it
        from lwt.qlcoder_adapter import RunContext, configure_upstream
        self.cve, self.out, run = cve, out, paths.runs / run_id
        manifest = json.loads((paths.data / "data" / "subjects" / "manifests" / f"{cve}.json").read_text())
        (out / "dbs").mkdir(parents=True, exist_ok=True)
        (out / "eval").mkdir(exist_ok=True)
        if not (out / "qlcoder").exists():
            (out / "qlcoder").symlink_to(run / "qlcoder")            # read only: the replication's own upstream copy
        for v in VERSIONS:
            db, theirs = Path(manifest[f"{v}_db"]), run / "dbs" / f"{cve}-{TAGS[v]}"
            if theirs.exists() and theirs.resolve() != db.resolve():
                raise SystemExit(f"{theirs} is not {cve}'s {v} database {db}")
            table = run / "dbs" / f"{v}_project_structure"
            if table.is_dir() and not (out / "dbs" / table.name).exists():
                shutil.copytree(table, out / "dbs" / table.name)
            if not (out / "dbs" / theirs.name).exists():
                (out / "dbs" / theirs.name).symlink_to(db)
        corpus = paths.data / "data" / "corpus" / "corpus-20261111"
        configure_upstream(RunContext(paths=paths, run_id=f"scale-{cve}", cve=cve, harness="", model="", condition="",
                                      stage=stage, run_dir=out, workspace=out / "work", corpus=corpus / "chroma",
                                      corpus_home=corpus / "home", mcp_servers={}))
        from evaluation import QueryEvaluator                            # upstream's
        from query_subagents_evaluation import EvaluationCalculator
        self.calculator = EvaluationCalculator(cve)
        self.fixed_methods = sorted(QueryEvaluator(str(out / "eval"), cve, "", str(out / "eval" / "fixed.json"),
                                                   None).fixed_locations["methods"])

    def evaluate(self, sarif: Path, version: str, name: str) -> dict:
        """Upstream's evaluation of one SARIF on VERSION, as the replication recorded it: whether it ran, whether a
        result passes through a fix method, how many do, and how many results there are."""
        from lwt.qlcoder_adapter import evaluated
        copy = self.out / "eval" / f"{name}-{version}.sarif"
        shutil.copyfile(sarif, copy)
        ev = self.calculator.evaluate_sarif_result(str(copy), str(self.out / "dbs" / f"{self.cve}-{TAGS[version]}"))
        return {"evaluated": evaluated(ev), "recall_method": ev.recall_method, "num_tp_results_method": ev.num_tp_methods,
                "num_results": ev.num_results, "hit_methods": sorted(ev.hit_methods)}


def pair(m: dict, unscorable: bool) -> str:
    """QLCoder's pair test on one query's two versions M, by the replication's rule (ql_agent's
    `_is_iteration_successful` with the adapter's check that both evaluations ran, D-031): unscorable without an
    annotated production fix method; a fail when the query does not compile (upstream's first condition); an error
    unless both versions ran and upstream evaluated both; a pass when the vulnerable version has a result through a
    fix method and the fixed version has none."""
    if unscorable:
        return "unscorable"
    v, f = m["vulnerable"], m["fixed"]
    if "compile" in (v["error_kind"], f["error_kind"]):
        return "fail"
    if not (v["ran"] and f["ran"] and v["upstream"]["evaluated"] and f["upstream"]["evaluated"]):
        return "error"
    return "pass" if (v["upstream"]["num_tp_results_method"] or 0) > 0 and not f["upstream"]["recall_method"] else "fail"


def measure(runner, matcher: UpstreamMatcher, query: Path, case, version: str, name: str) -> dict:
    """QUERY on CASE, VERSION's reference database: whether the analysis ran (else its error kind), the database's and
    the result's keys, and upstream's evaluation of the SARIF (`UpstreamMatcher.evaluate`)."""
    from lwt.codeql_runner import CodeQLError
    if case.case_id != f"reference-{version}":
        raise SystemExit(f"{case.case_id} is not the {version} version")
    db = getattr(case.db, "key", None)
    try:
        res = runner.analyze(case.db, query)
    except CodeQLError as e:
        return {"ran": False, "error_kind": e.kind.value, "db": db, "result_key": None, "upstream": None}
    return {"ran": True, "error_kind": None, "db": db, "result_key": res.key,
            "upstream": matcher.evaluate(res.sarif_path, version, name)}


def pair_tests(paths: LwtPaths, cve: str, run_id: str, queries: Mapping[str, Path], out: Path, runner=None,
               matcher: UpstreamMatcher | None = None) -> dict:
    """Each of QUERIES (name -> frozen query) on CVE's public reference pair, judged by QLCoder's own pair test (`pair`)
    with RUN_ID's copy of upstream (`UpstreamMatcher`, its scratch under OUT): per query, both versions' measurements
    (`measure`) and the verdict. Also upstream's fix methods for CVE, and whether there are none (unscorable)."""
    from lwt.codeql_runner import CodeQLRunner
    from lwt.refine_run import public_reference_cases
    runner = runner or CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
    matcher = matcher or UpstreamMatcher(paths, cve, run_id, out / "upstream")
    cases, unscorable = public_reference_cases(paths, cve), not matcher.fixed_methods
    tests = {}
    for name, query in queries.items():
        m = {v: measure(runner, matcher, Path(query), c, v, name) for v, c in zip(VERSIONS, cases)}
        tests[name] = {"query": str(query), **m, "pair": pair(m, unscorable)}
    return {"cve": cve, "run": run_id, "fix_methods": list(matcher.fixed_methods), "unscorable": unscorable,
            "tests": tests}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--cve", required=True)
    ap.add_argument("--run", required=True, help="the QLCoder run whose copy of upstream judges")
    ap.add_argument("--query", action="append", default=[], metavar="NAME=QUERY")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    got = pair_tests(LwtPaths.from_env(), a.cve, a.run, dict(q.split("=", 1) for q in a.query), a.out)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "pair_tests.json").write_text(json.dumps(got, indent=2) + "\n")
    print(json.dumps({k: v["pair"] for k, v in got["tests"].items()}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
