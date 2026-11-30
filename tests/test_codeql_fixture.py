"""Stage 0: CPU-only CodeQL toolchain on the explicit fixture FIX-PT-MIN-001.

Runs through the sandboxed runner (process-group/PID-namespace cleanup,
explicit threads/RAM). The standard query's behaviour on this fixture (one
alert on the vulnerable sink, none on the canonical-prefix fix) is pinned
only after validating the evidence: a successful SARIF invocation that
declares the expected rule, over a database that actually contains the
fixture's source (review S0-005, S0-007). This is a toolchain check, not a
claim about real-world precision.
"""

from __future__ import annotations

import shutil

import pytest

from lwt.codeql_runner import CodeQLRunner, DbSpec, db_source_files, sarif_summary
from lwt.config import LwtPaths
from lwt.provenance import tree_digest

pytestmark = pytest.mark.codeql
FIXTURE_ID = "FIX-PT-MIN-001"
RULE = "java/path-injection"


@pytest.fixture(scope="module")
def fixture_results(repo_root, data_root, codeql_home, provenance, tmp_path_factory):
    runner = CodeQLRunner(LwtPaths(repo=repo_root, data=data_root), codeql_home, threads=4, ram_mb=8192,
                          cache_root=tmp_path_factory.mktemp("fixture-cache"),
                          scratch_root=tmp_path_factory.mktemp("fixture-scratch"))
    pack = provenance["codeql"]["java_queries_pack"]
    query = codeql_home / "qlpacks" / "codeql" / "java-queries" / pack / "Security" / "CWE" / "CWE-022" / "TaintedPath.ql"
    fixture = repo_root / "fixtures" / "java" / FIXTURE_ID
    out = {}
    for version in ("vulnerable", "fixed"):
        src = tmp_path_factory.mktemp(f"src-{version}")
        shutil.copytree(fixture / version / "src", src, dirs_exist_ok=True)
        shutil.copytree(fixture / "stubs", src, dirs_exist_ok=True)
        db = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record")))
        res = runner.analyze(db, query)
        out[version] = (db, res, src)
    return out


@pytest.mark.parametrize("version", ["vulnerable", "fixed"])
def test_evidence_is_valid_before_interpreting_results(fixture_results, version):
    db, res, src = fixture_results[version]
    summary = sarif_summary(res.sarif_path)           # raises on failed/empty runs
    assert RULE in summary["rules"]
    assert "fixture/app/FileServer.java" in db_source_files(db, src)


def test_standard_query_flags_vulnerable_sink(fixture_results):
    import json
    _, res, _ = fixture_results["vulnerable"]
    results = [r for run in json.loads(res.sarif_path.read_text())["runs"] for r in run["results"]]
    assert len(results) == 1
    loc = results[0]["locations"][0]["physicalLocation"]
    assert results[0]["ruleId"] == RULE
    assert loc["artifactLocation"]["uri"] == "fixture/app/FileServer.java"
    assert loc["region"]["startLine"] == 14  # new FileInputStream(target)


def test_standard_query_accepts_canonical_prefix_fix(fixture_results):
    _, res, _ = fixture_results["fixed"]
    assert res.num_results == 0
