"""An agent's QL files reach the evaluator and the frozen query exactly (review S2-004)."""

from __future__ import annotations

import json
import shutil

import pytest

from lwt.qlfiles import freeze_query, frozen_query, mirror, pack_root


def test_mirroring_propagates_deletions(tmp_path):
    ws, out = tmp_path / "ws", tmp_path / "out"
    (ws / "lib").mkdir(parents=True)
    out.mkdir()
    for f in ("q.ql", "helper.qll", "lib/more.qll"):
        (ws / f).write_text("x")
    handed = mirror(ws, out, set())
    assert handed == {"q.ql", "helper.qll", "lib/more.qll"} and (out / "helper.qll").exists()
    (ws / "helper.qll").unlink()                       # the agent deleted a helper between windows
    handed = mirror(ws, out, handed)
    assert not (out / "helper.qll").exists() and (out / "lib" / "more.qll").exists()
    (out / "upstream.sarif").write_text("{}")          # upstream's own files are never touched
    mirror(ws, out, handed)
    assert (out / "upstream.sarif").exists()


def _layout(ws):
    """The reviewer's case: a nested query, a pack-root library importing `common`, and a clashing
    sub/common.qll. CodeQL resolves the library's `common` to the pack root's."""
    (ws / "sub").mkdir(parents=True)
    (ws / "lib").mkdir()
    (ws / "qlpack.yml").write_text("name: lwt/layout-test\nversion: 0.0.1\ndependencies:\n  codeql/java-all: \"*\"\n")
    (ws / "common.qll").write_text('string tag() { result = "PACK" }\n')
    (ws / "sub" / "common.qll").write_text('string tag() { result = "LOCAL" }\n')
    (ws / "lib" / "helper.qll").write_text("import common\nstring helperTag() { result = tag() }\n")
    query = ws / "sub" / "q.ql"
    query.write_text("/**\n * @kind problem\n * @id lwt/layout-test\n * @problem.severity warning\n */\n"
                     "import java\nimport lib.helper\nfrom Class c\nwhere c.fromSource()\nselect c, helperTag()\n")
    return query


def test_freezing_keeps_the_pack_layout_without_merging(tmp_path):   # review S2-004, round 3
    query = _layout(tmp_path / "ws")
    assert pack_root(query) == (tmp_path / "ws").resolve()
    frozen = freeze_query(query, tmp_path / "frozen")
    out = tmp_path / "frozen"
    assert frozen == out / "sub" / "query.ql" and frozen_query(out) == frozen
    assert (out / "common.qll").read_text() != (out / "sub" / "common.qll").read_text()   # both kept, apart
    assert (out / "lib" / "helper.qll").exists()


@pytest.mark.codeql
def test_a_frozen_query_reports_what_the_original_reports(tmp_path, repo_root, data_root, codeql_home):
    from lwt.codeql_runner import CodeQLRunner, DbSpec
    from lwt.config import LwtPaths
    from lwt.provenance import tree_digest
    src = tmp_path / "src"
    shutil.copytree(repo_root / "fixtures" / "java" / "FIX-PT-MIN-001" / "vulnerable" / "src", src)
    runner = CodeQLRunner(LwtPaths(repo=repo_root, data=data_root), codeql_home, threads=2, ram_mb=4096,
                          cache_root=tmp_path / "cache", scratch_root=tmp_path / "scratch")
    db = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record")))
    query = _layout(tmp_path / "ws")

    def messages(q):
        runs = json.loads(runner.analyze(db, q).sarif_path.read_text())["runs"]
        return {r["message"]["text"] for run in runs for r in run["results"]}

    assert messages(query) == {"PACK"}
    assert messages(freeze_query(query, tmp_path / "frozen")) == {"PACK"}
