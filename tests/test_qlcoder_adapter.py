"""QLCoder adapter: pure parts (no model calls, no upstream import)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from lwt.config import LwtPaths
from lwt.qlcoder_adapter import (RunContext, RunStopped, agent_files, codeql_sarif, evaluated, hand_back,
                                 keep_only_own_nvd, prepare_run, transcript_text)
from lwt.schemas import ErrorKind


def test_transcript_collects_all_assistant_text(tmp_path):
    ev = tmp_path / "events.jsonl"
    ev.write_text("\n".join(json.dumps(e) for e in [
        {"type": "system", "subtype": "init"},
        {"type": "assistant", "message": {"content": [{"type": "text", "text": "Writing the query."},
                                                     {"type": "tool_use", "name": "Write"}]}},
        {"type": "assistant", "message": {"content": [{"type": "text", "text": "QUERY_FILE_PATH: /w/q.ql"}]}},
        {"type": "result", "result": "Done."},
    ]))
    text = transcript_text(ev, "claude-code")
    assert "QUERY_FILE_PATH: /w/q.ql" in text and "Writing the query." in text and "Done." in text
    cx = tmp_path / "codex.jsonl"
    cx.write_text(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "QUERY_FILE_PATH: /w/q.ql"}}))
    assert transcript_text(cx, "codex") == "QUERY_FILE_PATH: /w/q.ql"


def test_a_replicate_never_reuses_a_run_directory(tmp_path):
    paths = LwtPaths(repo=Path(__file__).resolve().parents[1], data=tmp_path)
    (paths.runs / "r1").mkdir(parents=True)
    with pytest.raises(FileExistsError):
        prepare_run(paths, run_id="r1", cve="CVE-2018-1002200", harness="claude-code", model="m", condition="Q",
                    stage="s", corpus=tmp_path / "corpus", vuln_db=tmp_path, fixed_db=tmp_path)


def test_a_run_sees_only_its_own_nvd_record(tmp_path):
    from lwt.mcp import chroma_client
    col = chroma_client(tmp_path).create_collection("nist_cve_cache")
    col.add(ids=["CVE-1", "CVE-2", "CVE-3"], documents=["a", "b", "c"], embeddings=[[0.1, 0.2], [0.3, 0.4], [0.5, 0.6]])
    keep_only_own_nvd(tmp_path, "CVE-2")
    assert chroma_client(tmp_path).get_collection("nist_cve_cache").get()["ids"] == ["CVE-2"]


def test_a_failed_evaluation_never_counts_as_a_clean_version():
    """Upstream's placeholder after a CodeQL timeout (seen in a calibration run) has no results and no
    recall; it must not make an iteration 'accepted' (audit §10.4)."""
    from types import SimpleNamespace
    placeholder = SimpleNamespace(full_result={}, total_fixed_methods=0, num_results=0, recall_method=False)
    errored = SimpleNamespace(full_result={"error": "CodeQL query failed"}, total_fixed_methods=1)
    real = SimpleNamespace(full_result={"num_results": 0, "recall_method": False}, total_fixed_methods=1)
    assert not evaluated(None) and not evaluated(placeholder) and not evaluated(errored)
    assert evaluated(real)


def test_the_stand_in_sarif_for_a_failed_analyze_is_not_codeql_output(tmp_path):   # review S2-001
    stand_in, real = tmp_path / "a.sarif", tmp_path / "b.sarif"
    stand_in.write_text(json.dumps({"runs": [{"results": []}]}))
    real.write_text(json.dumps({"runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": []}]}))
    assert not codeql_sarif(stand_in) and not codeql_sarif(tmp_path / "missing.sarif") and codeql_sarif(real)


def test_a_failed_analyze_fails_upstreams_query_run(tmp_path):   # review S2-001, on a disposable upstream copy
    """Upstream's real QueryExecutionSubagent with our patch. Its `codeql` calls are stubbed at asyncio's
    subprocess call (analyze fails with exit 2), so no process runs: real subprocesses hung in the
    reviewers' sandboxes (S3-010), and upstream's config module (chromadb) is stubbed for the same reason."""
    import shutil
    import subprocess
    import sys
    repo = Path(__file__).resolve().parents[1]
    shutil.copytree(repo / "upstream" / "qlcoder" / "src", tmp_path / "upstream")
    script = f"""
import asyncio, sys, types
sys.path[:0] = [{str(tmp_path / "upstream")!r}, {str(repo / "src")!r}]
sys.modules["config"] = types.SimpleNamespace(CODEQL_PATH="codeql")

class Finished:
    def __init__(self, returncode):
        self.returncode = returncode
    async def communicate(self):
        return b"", b"boom" if self.returncode else b""

async def create_subprocess_exec(*cmd, **kwargs):
    return Finished(2 if cmd[1:3] == ("database", "analyze") else 0)

asyncio.create_subprocess_exec = create_subprocess_exec
from query_subagents_evaluation import QueryExecutionSubagent
from lwt.qlcoder_adapter import fail_on_stand_in_sarif
fail_on_stand_in_sarif(QueryExecutionSubagent)
r = asyncio.run(QueryExecutionSubagent().run_query_on_database("q.ql", "db", "fixed", 1, {str(tmp_path)!r}))
print(r.success, r.error)
"""
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=300, cwd=tmp_path,
                         env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "HOME": str(tmp_path)})
    assert out.stdout.startswith("False") and "no CodeQL SARIF" in out.stdout, out.stderr[-2000:]
    # Without the patch, upstream reads the same failure as a successful query run (the defect).
    unpatched = script.replace("fail_on_stand_in_sarif(QueryExecutionSubagent)", "")
    out = subprocess.run([sys.executable, "-c", unpatched], capture_output=True, text=True, timeout=300, cwd=tmp_path,
                         env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "HOME": str(tmp_path)})
    assert out.stdout.startswith("True"), out.stderr[-2000:]


def _ctx(tmp_path):
    from lwt.config import LwtPaths
    return RunContext(paths=LwtPaths(repo=tmp_path, data=tmp_path), run_id="r", cve="CVE-1", harness="codex", model="m",
                      condition="Q", stage="s", run_dir=tmp_path, workspace=tmp_path / "work", corpus=tmp_path,
                      corpus_home=tmp_path, mcp_servers={}, limits={})


def _res(kind=None, violations=(), stopped_by=None, timed_out=False):
    from types import SimpleNamespace
    return SimpleNamespace(invocation_id="i", error_kind=kind, stopped_by=stopped_by, violations=list(violations),
                           timed_out=timed_out, events_path=Path("e"), duration_s=1.0)


def test_an_isolation_violation_ends_the_run_and_its_output_is_not_used(tmp_path):   # review S2-002
    ws, out = tmp_path / "work", tmp_path / "out"
    ws.mkdir()
    out.mkdir()
    (ws / "q.ql").write_text("select 1")
    ctx = _ctx(tmp_path)
    with pytest.raises(RunStopped):
        hand_back(ctx, "phase3_iter_1", _res(ErrorKind.ISOLATION_VIOLATION, ["web search used"]), ws, out)
    assert ctx.stopped == {"error_kind": "isolation_violation", "reason": "web search used"}
    assert not (out / "q.ql").exists()
    with pytest.raises(RunStopped):
        hand_back(_ctx(tmp_path), "phase1", _res(ErrorKind.RATE_LIMITED), ws, out)


def test_the_agents_libraries_reach_the_evaluator_with_their_layout(tmp_path):   # review S2-004
    ws, out = tmp_path / "work", tmp_path / "out"
    for f in ("q.ql", "helper.qll", "lib/more.qll", ".codeql/cache.qll", "notes.txt"):
        (ws / f).parent.mkdir(parents=True, exist_ok=True)
        (ws / f).write_text("x")
    out.mkdir()
    assert [p.relative_to(ws).as_posix() for p in agent_files(ws)] == ["helper.qll", "lib/more.qll", "q.ql"]
    hand_back(_ctx(tmp_path), "phase3_iter_1", _res(), ws, out)
    assert (out / "helper.qll").exists() and (out / "lib" / "more.qll").exists() and not (out / "notes.txt").exists()


def test_the_run_ends_on_its_token_total_but_a_window_timeout_only_ends_the_window(tmp_path):   # review S2-005
    ws, out = tmp_path / "work", tmp_path / "out"
    ws.mkdir()
    out.mkdir()
    (ws / "q.ql").write_text("select 1")
    ctx = _ctx(tmp_path)
    with pytest.raises(RunStopped):
        hand_back(ctx, "phase3_iter_2", _res(ErrorKind.BUDGET, stopped_by="token budget: 120 > 100 remaining"), ws, out)
    assert ctx.stopped["error_kind"] == "budget" and not (out / "q.ql").exists()
    ctx = _ctx(tmp_path)
    hand_back(ctx, "phase3_iter_2", _res(ErrorKind.BUDGET, stopped_by="timeout after 3600 s", timed_out=True), ws, out)
    assert ctx.stopped is None and (out / "q.ql").exists()
