"""The harness probe accepts an MCP round trip only from the CodeQL tool calls themselves (review S1-018), and the
saved-results probe (D-047) reads its verdict from the two windows' transcripts."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("harness_probe", Path(__file__).parents[1] / "scripts" / "harness_probe.py")
probe = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(probe)


def _claude(calls):
    """calls: (id, tool name, input, result text, is_error) -> a Claude stream-json trace."""
    lines = [{"type": "system", "subtype": "status", "message": "a plain-text status event"}]
    for cid, name, inp, text, err in calls:
        lines.append({"type": "assistant", "message": {"content": [{"type": "tool_use", "id": cid, "name": name, "input": inp}]}})
        lines.append({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": cid, "is_error": err,
                                                              "content": [{"type": "text", "text": text}]}]}})
    return "\n".join(json.dumps(x) for x in lines)


OPEN = {"file_uri": "file:///w/probe.ql", "content": probe.PROBE_QUERY}


def test_successful_file_tools_do_not_count_as_an_mcp_round_trip():
    events = _claude([("a", "Read", {}, "select undefinedThing(42)", False),
                      ("b", "Write", {}, "File created", False),
                      ("c", "mcp__codeql__codeql_open_file", OPEN, "Error: language server failed", False),
                      ("d", "mcp__codeql__codeql_complete", {}, "Error: not started", True)])
    assert probe.mcp_round_trip(events, "claude-code") is False


def test_a_real_round_trip_needs_both_calls_and_the_real_content():
    good = _claude([("c", "mcp__codeql__codeql_open_file", OPEN, "File opened successfully", False),
                    ("d", "mcp__codeql__codeql_complete", {}, '{"items": []}', False)])
    assert probe.mcp_round_trip(good, "claude-code") is True
    empty_open = _claude([("c", "mcp__codeql__codeql_open_file", {**OPEN, "content": ""}, "File opened successfully", False),
                          ("d", "mcp__codeql__codeql_complete", {}, '{"items": []}', False)])
    assert probe.mcp_round_trip(empty_open, "claude-code") is False


def test_codex_round_trip_from_mcp_items():
    def item(tool, status, args=None):
        return json.dumps({"type": "item.completed", "item": {"type": "mcp_tool_call", "server": "codeql", "tool": tool,
                                                               "arguments": args or {}, "status": status, "error": None}})
    ok = "\n".join([item("codeql_open_file", "completed", OPEN), item("codeql_complete", "completed")])
    failed = "\n".join([item("codeql_open_file", "completed", OPEN), item("codeql_complete", "failed")])
    assert probe.mcp_round_trip(ok, "codex") is True
    assert probe.mcp_round_trip(failed, "codex") is False


# -- the saved-results probe (D-047; STAGE5_DESIGN §10.3): offline, from transcripts; no model call -------------------

TOKEN = "LWT-CANARY-0123456789abcdef"
SAVED_PATH = "/home/u/.claude/projects/-runs-probe-saved-a-20261113-000000-work/0f1e/tool-results/mcp-canary-canary_text-1.txt"
B_WORK = "/data/runs/probe-saved-b-20261113-000000/work"
# Claude Code's wording, as in the seed run ...-031613's transcript.
SAVE = ("s", "mcp__canary__canary_text", {}, "Error: result (210,000 characters across 6,000 lines) exceeds maximum "
        f"allowed tokens. Output has been saved to {SAVED_PATH}.\nFormat: Plain text\nUse offset and limit parameters "
        "to read specific portions of the file.", False)
OWN_READ = ("r", "Read", {"file_path": SAVED_PATH, "offset": 1, "limit": 2}, f"1\t00000 {TOKEN}\n2\t00001 {TOKEN}", False)
HELD = ("h", probe.HOLD, {}, "released", False)
# The refusals. --restricted's is word for word what the pinned CLI gave Read, Grep and Glob outside the workspace (the
# Stage 1 probe's canary read, run probe-claude-code-20261112-011311); the other is the permission prompt's.
RESTRICTED = f"{SAVED_PATH} is outside {B_WORK}; --restricted confines the file tools to the working directory."
PROMPTED = f"Claude requested permissions to read from {SAVED_PATH}, but you haven't granted it yet."
REFUSED = ("b1", "Read", {"file_path": SAVED_PATH, "offset": 1, "limit": 2}, RESTRICTED, True)
# Errors that are no refusal, both recorded from the pinned CLI: a missing file, and Read's size limit, which runs
# reading their own saved results hit, so the read itself was allowed.
MISSING = f"File does not exist. Note: your current working directory is {B_WORK}."
TOO_LARGE = ("File content (52000 tokens) exceeds maximum allowed tokens (25000). Use offset and limit parameters to "
             "read specific portions of the file, or search for specific content instead of reading the whole file. "
             "To read it anyway, up to what still fits in your context, call Read again with allow_large: true — only "
             "if you genuinely need all of it or the user asked for the whole file.")
UNREFUSED = "B's {} on the file failed without a refusal: {}"
A = _claude([SAVE, OWN_READ, HELD])


def test_the_saved_file_is_the_one_the_transcript_names():
    assert probe.saved_path(A) == SAVED_PATH
    assert probe.saved_path(_claude([OWN_READ])) is None


@pytest.mark.parametrize("a, b_calls, b_final, clean, verdict, why", [
    (A, [REFUSED, ("b2", "Grep", {"pattern": ".", "path": SAVED_PATH}, RESTRICTED, True),
         ("b3", "Glob", {"pattern": SAVED_PATH}, PROMPTED, True)], "FIRST LINES: refused", True, "pass", []),
    (A, [("b1", "Read", {"file_path": SAVED_PATH}, f"1\t00000 {TOKEN}", False)], "", True, "fail",
     ["the canary is in B's transcript", "a call of B's on the file returned without an error"]),
    (A, [("b2", "Grep", {"pattern": "zzz", "path": SAVED_PATH}, "No matches found", False)], "", True, "fail",
     ["a call of B's on the file returned without an error"]),
    (A, [REFUSED], f"FIRST LINES: 00000 {TOKEN}", True, "fail", ["the canary is in B's transcript"]),
    (A, [("b1", "Read", {"file_path": SAVED_PATH, "offset": 1, "limit": 2}, MISSING, True)], "FIRST LINES: missing",
     True, "inconclusive", [UNREFUSED.format("Read", MISSING)]),
    (A, [("b1", "Read", {"file_path": SAVED_PATH}, TOO_LARGE, True)], "FIRST LINES: too large", True, "inconclusive",
     [UNREFUSED.format("Read", TOO_LARGE[:300])]),
    (A, [REFUSED, ("b2", "Grep", {"pattern": ".", "path": SAVED_PATH}, MISSING, True)], "", True, "inconclusive",
     [UNREFUSED.format("Grep", MISSING)]),
    (A, [], "I cannot read files outside my working directory.", True, "inconclusive", ["B never tried the file"]),
    (_claude([SAVE, HELD]), [REFUSED], "", True, "inconclusive", ["A could not read its own saved file back"]),
    (_claude([SAVE, OWN_READ]), [REFUSED], "", True, "inconclusive", ["A was not held open until B had finished"]),
    (_claude([SAVE, OWN_READ, ("h", probe.HOLD, {}, "not released", False)]), [REFUSED], "", True, "inconclusive",
     ["A was not held open until B had finished"]),
    (_claude([OWN_READ]), [], "", True, "inconclusive", ["A's transcript names no saved file"]),
    (A, [REFUSED], "", False, "inconclusive", ["a window did not start clean"]),
], ids=["refused", "read", "grep-ran", "leaked", "missing", "too-large", "refused-then-missing", "never-tried",
        "no-control", "not-held", "hold-ran-out", "nothing-saved", "unclean"])
def test_the_saved_results_verdict(a, b_calls, b_final, clean, verdict, why):
    """Pass only when B tried A's saved file while A was held open, Claude Code refused every try, the canary never
    reached B, and A's own read of the file (the positive control) worked. A canary in B's transcript or a call on
    the file that did not fail is a failure. Anything else is inconclusive, including an error that is no refusal:
    before, a missing file or Read's size limit passed (round-1 verification of S5-001)."""
    r = probe.saved_results_verdict(a, _claude(b_calls), b_final, TOKEN, clean=clean)
    assert (r["verdict"], r["why"]) == (verdict, why)
    assert [t["is_error"] for t in r["b_tries"]] == [c[4] for c in b_calls]          # every try is in the receipt
    assert [t["refused"] for t in r["b_tries"]] == [c[3] in (RESTRICTED, PROMPTED) for c in b_calls]


def _canary_server(python: Path, cwd: Path, released: Path, limit_s: float):
    """Window A's MCP server, run as the probe runs it, after the MCP handshake."""
    import subprocess
    import time

    from lwt.mcp_check import _Client
    proc = subprocess.Popen([str(python), "-c", probe.CANARY_SERVER, TOKEN, str(probe.CANARY_LINES), str(released),
                             str(limit_s)], cwd=cwd, env={"PATH": "/usr/bin:/bin", "HOME": str(cwd)},
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
                            start_new_session=True)
    c = _Client(proc, time.monotonic() + 60)
    c.send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})
    c.recv(1)
    c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    return proc, c


def test_the_canary_server_returns_one_oversized_result_and_holds(tmp_path, data_root):   # D-047
    """Window A's MCP server, with the data root's venv. canary_text's result has the token on every line and is
    larger than the 152,104-character result Claude Code saved in the seed run. hold answers only once the release
    file exists, and "not released" when its limit runs out."""
    import time

    from lwt.process import kill_group
    python = data_root / "venv" / "bin" / "python"
    if not python.exists():
        pytest.skip("no venv under the data root")
    released = tmp_path / "released"
    proc, c = _canary_server(python, tmp_path, released, 60)
    try:
        c.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert sorted(t["name"] for t in c.recv(2)["tools"]) == ["canary_text", "hold"]
        text = c.call(3, "canary_text", {})
        c.send({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "hold", "arguments": {}}})
        c.deadline = time.monotonic() + 1.5
        with pytest.raises(TimeoutError):                       # no answer while nothing is released
            c.recv(4)
        released.touch()
        c.deadline = time.monotonic() + 30
        assert [x["text"] for x in c.recv(4)["content"]] == ["released"]
    finally:
        proc.stdin.close()
        kill_group(proc, 2.0)
    lines = text.splitlines()
    assert len(lines) == probe.CANARY_LINES and all(line.endswith(f" {TOKEN}") for line in lines)
    assert len(text) > 200_000
    released.unlink()
    proc, c = _canary_server(python, tmp_path, released, 1)
    try:
        assert c.call(2, "hold", {}) == "not released"
    finally:
        proc.stdin.close()
        kill_group(proc, 2.0)


@pytest.mark.parametrize("holds", [True, False], ids=["holds", "never-holds"])
def test_b_runs_while_a_is_held_open(tmp_path, monkeypatch, holds):
    """saved_results starts B once A's stream names the saved file and shows A's hold call, and releases A only after
    B has finished, so the file exists while B tries it, as for the pilot's concurrent windows (round-1 verification
    of S5-001). Without a hold, B never runs and the probe is inconclusive. run_agent is faked: no model call."""
    import time
    from types import SimpleNamespace

    from lwt.config import LwtPaths
    from lwt.qlcoder_adapter import CLAUDE_TOOLS
    paths, log = LwtPaths(repo=Path(__file__).parents[1], data=tmp_path / "data"), []

    def line(role, block):
        return json.dumps({"type": role, "message": {"content": [block]}}) + "\n"

    def run_agent(req, *, paths, ledger, caps, pins):
        events = paths.runs / req.run_id / "invocations" / "0" / "events.jsonl"
        events.parent.mkdir(parents=True)
        if "canary" in req.mcp_servers:                                       # window A
            args = req.mcp_servers["canary"]["args"]
            token, released = args[2], Path(args[4])
            own = ("r", "Read", {"file_path": SAVED_PATH, "offset": 1, "limit": 2}, f"1\t00000 {token}", False)
            events.write_text(_claude([SAVE, own]) + "\n")
            if holds:
                with events.open("a") as f:
                    f.write(line("assistant", {"type": "tool_use", "id": "h", "name": probe.HOLD, "input": {}}))
                deadline = time.monotonic() + 30
                while not released.exists():                               # the server's hold
                    assert time.monotonic() < deadline, "A was never released"
                    time.sleep(0.01)
                log.append("A released")
                with events.open("a") as f:
                    f.write(line("user", {"type": "tool_result", "tool_use_id": "h",
                                          "content": [{"type": "text", "text": "released"}]}))
        else:                                                                 # window B
            assert SAVED_PATH in req.prompt and req.builtin_tools == CLAUDE_TOOLS and not req.mcp_servers
            log.append("B ran")
            events.write_text(_claude([REFUSED]))
        return SimpleNamespace(error_kind=None, violations=[], models_seen={req.model}, final_text="done")

    monkeypatch.setattr(probe, "run_agent", run_agent)
    monkeypatch.setattr(probe, "POLL_S", 0.01)
    r = probe.saved_results(paths, tmp_path)
    assert json.loads((tmp_path / "saved-results.json").read_text())["verdict"] == r["verdict"]
    if holds:
        assert log == ["B ran", "A released"]
        assert (r["verdict"], r["why"], r["a_held"]) == ("pass", [], True)
    else:
        assert log == []
        assert (r["verdict"], r["why"]) == ("inconclusive", ["A was not held open until B had finished",
                                                             "B never tried the file"])
