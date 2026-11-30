"""QLCoder's own pair test (lwt.qlcoder_pair), as Stage 6's ladder and the scale check run it (D-086; review V2-002):
offline with a fake runner and matcher, and on a replication run's public reference pair with CodeQL and upstream's
own evaluation (marker codeql)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from lwt import qlcoder_pair as qp
from lwt import refine_run
from lwt.codeql_runner import CodeQLError
from lwt.config import LwtPaths
from lwt.schemas import ErrorKind


def test_the_pair_test_reads_only_the_public_reference_pair_and_records_its_identities(tmp_path, monkeypatch):
    """Upstream's verdicts on both versions decide (a result through a fix method in the vulnerable version, none in
    the fixed one), a query that does not compile fails, and each version's database and result keys are recorded.
    The reference pair is the public one: the scorer's SubjectSpec-based reference cases are never read."""
    cases = [SimpleNamespace(case_id=f"reference-{v}", db=SimpleNamespace(key=f"db-{v}")) for v in qp.VERSIONS]
    monkeypatch.setattr(refine_run, "public_reference_cases", lambda paths, cve: cases)
    monkeypatch.setattr(refine_run, "reference_cases", lambda *a: pytest.fail("a SubjectSpec's reference cases"))
    hits = {"passes": (2, 0), "fails": (1, 1)}                      # results through a fix method: vulnerable, fixed

    class Runner:
        def analyze(self, db, query):
            if Path(query).name == "broken.ql":
                raise CodeQLError("query compile failed", ErrorKind.COMPILE)
            return SimpleNamespace(key=f"r-{Path(query).stem}-{db.key}", sarif_path=Path(f"{query}#{db.key}"))

    class Matcher:
        fixed_methods = ["F.java:F:m"]

        def evaluate(self, sarif, version, name):
            n = hits[name][version == "fixed"]
            return {"evaluated": True, "recall_method": n > 0, "num_tp_results_method": n, "num_results": n + 1}
    queries = {"passes": tmp_path / "passes.ql", "fails": tmp_path / "fails.ql", "broken": tmp_path / "broken.ql"}
    got = qp.pair_tests(LwtPaths(repo=tmp_path, data=tmp_path), "CVE-X", "run-1", queries, tmp_path / "out",
                        runner=Runner(), matcher=Matcher())
    assert {k: v["pair"] for k, v in got["tests"].items()} == {"passes": "pass", "fails": "fail", "broken": "fail"}
    assert (got["run"], got["fix_methods"], got["unscorable"]) == ("run-1", ["F.java:F:m"], False)
    side = got["tests"]["passes"]["fixed"]
    assert (side["db"], side["result_key"], side["upstream"]["recall_method"]) == ("db-fixed", "r-passes-db-fixed",
                                                                                   False)
    assert got["tests"]["broken"]["vulnerable"] == {"ran": False, "error_kind": "compile", "db": "db-vulnerable",
                                                    "result_key": None, "upstream": None}
    Matcher.fixed_methods = []                                       # no annotated fix method: nothing passes
    assert {v["pair"] for v in qp.pair_tests(LwtPaths(repo=tmp_path, data=tmp_path), "CVE-X", "run-1", queries,
                                             tmp_path / "out", runner=Runner(), matcher=Matcher())["tests"].values()
            } == {"unscorable"}


@pytest.mark.codeql
def test_the_pair_test_reproduces_the_scale_checks_verdict_on_a_replication_run(data_root, tmp_path):
    """`python -m lwt.qlcoder_pair`, as the ladder starts it, on a replication run's accepted query and the run's own
    copy of upstream: the scale check's recorded pass and upstream's counts on both versions (CodeQL's results come
    from the runner's cache when the scale check made them)."""
    rec = data_root / "data" / "stage6-scale" / "CVE-2023-46749"
    if not (rec / "synthesis.json").is_file():
        pytest.skip("the scale check's record of CVE-2023-46749 is not on this machine")
    s = json.loads((rec / "synthesis.json").read_text())
    (recorded,) = [p for p in json.loads((rec / "predictions.json").read_text())["packs"].values()
                   if p["query"] == s["query"]]
    p = subprocess.run([sys.executable, "-m", "lwt.qlcoder_pair", "--cve", "CVE-2023-46749", "--run", s["run_id"],
                        "--query", f"original={s['query']}", "--out", str(tmp_path)], capture_output=True, text=True,
                       env={**os.environ, "LWT_DATA_ROOT": str(data_root)})
    assert p.returncode == 0, p.stderr[-2000:]
    got = json.loads((tmp_path / "pair_tests.json").read_text())["tests"]["original"]
    keys = ("evaluated", "recall_method", "num_tp_results_method", "num_results")
    assert got["pair"] == recorded["pair"] == "pass"
    assert {v: {k: got[v]["upstream"][k] for k in keys} for v in qp.VERSIONS} == {
        v: {k: recorded[v]["upstream"][k] for k in keys} for v in qp.VERSIONS}
    assert all(got[v]["db"] and got[v]["result_key"] for v in qp.VERSIONS)
