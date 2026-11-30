"""The CodeQL LSP MCP server cannot read another run's files (review S1-002).

The probe follows the review: point the server at another run's directory,
open a query there that imports that run's helper, and hover over the
helper's predicate. Unconfined, the hover returns the helper's
documentation; confined with Landlock, it must not.
"""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest

from lwt.config import LwtPaths
from lwt.mcp_check import _Client, codeql_lsp_server
from lwt.process import kill_group

pytestmark = pytest.mark.codeql

SENTINEL = "OTHER_RUN_ANSWER_SENTINEL"
PROBE = "import Helper\nwhere answer() select 1\n"


def _hover_into(other, command, env, cwd) -> str:
    proc = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True)
    try:
        c = _Client(proc, time.monotonic() + 120)
        c.send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "lwt-probe", "version": "0"}}})
        c.recv(1)
        c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        c.call(2, "codeql_set_workspace", {"folders": [str(other)]})
        uri = f"file://{other}/Probe.ql"
        c.call(3, "codeql_open_file", {"file_uri": uri, "content": PROBE})
        return c.call(4, "codeql_hover", {"file_uri": uri, "line": 1, "character": 8})
    finally:
        proc.stdin.close()
        kill_group(proc, 2.0)


@pytest.mark.parametrize("confined", [False, True], ids=["unconfined-control", "confined"])
def test_lsp_cannot_read_another_runs_files(tmp_path, data_root, repo_root, confined):
    paths = LwtPaths(repo=repo_root, data=data_root)
    mine, other = tmp_path / "runs" / "r1" / "work", tmp_path / "runs" / "r2" / "work"
    for d in (mine, other):
        d.mkdir(parents=True)
    (other / "qlpack.yml").write_text("name: other/answers\nversion: 0.0.1\n")
    (other / "Helper.qll").write_text(f"/** {SENTINEL} */\npredicate answer() {{ any() }}\n")
    command, env = codeql_lsp_server(paths, mine, tmp_path / "r1-mcp")
    if not confined:      # the same server without the Landlock launcher
        command = command[command.index("--") + 1:]
    text = _hover_into(other, command, env, mine)
    if confined:
        assert SENTINEL not in text
    else:
        assert SENTINEL in text, f"the probe no longer reproduces the leak: {text[:300]!r}"


def test_diagnostics_published_before_the_request_are_returned(tmp_path, data_root, repo_root):
    """D-023: an agent asks for diagnostics seconds after opening a file; the
    unpatched server had already published them and waited 90 s for more."""
    paths = LwtPaths(repo=repo_root, data=data_root)
    work = tmp_path / "work"
    work.mkdir()
    (work / "qlpack.yml").write_text("name: lwt/race\nversion: 0.0.1\n")
    command, env = codeql_lsp_server(paths, work, tmp_path / "mcp")
    proc = subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True)
    try:
        c = _Client(proc, time.monotonic() + 120)
        c.send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "lwt-race", "version": "0"}}})
        c.recv(1)
        c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        uri = f"file://{work}/q.ql"
        c.call(2, "codeql_open_file", {"file_uri": uri, "content": "select undefinedThing(42)\n"})
        time.sleep(8)                                    # the model thinks; the server publishes meanwhile
        start = time.monotonic()
        text = c.call(3, "codeql_diagnostics", {"file_uri": uri})
        assert "could not resolve predicate" in text and time.monotonic() - start < 10
    finally:
        proc.stdin.close()
        kill_group(proc, 2.0)


def test_a_repair_published_after_an_error_is_never_answered_with_the_old_error(tmp_path, data_root, repo_root):
    """Reviews S0-018/S0-020/S1-016, driven by a scripted language server so the
    publications are deterministic: an error for Probe.ql; on the helper edit an
    empty list (the repair), then a fresh warning 3 s later. The client must
    never return the old error after the repair."""
    paths = LwtPaths(repo=repo_root, data=data_root)
    work = tmp_path / "work"
    work.mkdir()
    command, env = codeql_lsp_server(paths, work, tmp_path / "mcp")
    command = command[command.index("--") + 1:]          # the client logic is under test, not confinement
    env = {**env, "CODEQL_PATH": str(Path(__file__).parent / "data" / "fake_codeql_lsp.py")}
    proc = subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True)
    try:
        c = _Client(proc, time.monotonic() + 60)
        c.send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "lwt-repair", "version": "0"}}})
        c.recv(1)
        c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        probe = f"file://{work}/Probe.ql"
        c.call(2, "codeql_open_file", {"file_uri": probe, "content": "import Helper\nwhere gate() select 1\n"})
        assert "could not resolve predicate gate" in c.call(3, "codeql_diagnostics", {"file_uri": probe})
        c.call(4, "codeql_update_file", {"file_uri": f"file://{work}/Helper.qll", "content": "predicate gate() { any() }\n"})
        time.sleep(1)                                      # the empty publication has arrived; the fresh one has not
        after = c.call(5, "codeql_diagnostics", {"file_uri": probe})
        assert "could not resolve predicate gate" not in after and "fresh after repair" in after
    finally:
        proc.stdin.close()
        kill_group(proc, 2.0)
