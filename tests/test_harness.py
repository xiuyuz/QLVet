"""CLI adapters: clean-harness allowlist (D-013), confinement flags (D-021), parsing, pins."""

from __future__ import annotations

import errno
import hashlib
import json
from pathlib import Path

import pytest

from lwt.budget import Caps, Ledger
from lwt.config import LwtPaths, load_harness_lock
from lwt.harness import (CLAUDE_ENV, AgentRequest, ClaudeStream, CliPin, CodexStream, HarnessError,
                         check_claude_init, check_codex_features, claude_command, claude_settings, claude_usage,
                         codex_command, codex_deny_paths, codex_profile, codex_rollout_usage, codex_session_evidence, codex_usage,
                         load_cli_pins, load_result, parse_codex_features, run_agent, RESULT_FILE)
from lwt.schemas import ErrorKind

DATA = Path(__file__).parent / "data"


def _events(name):
    return [json.loads(line) for line in (DATA / name).read_text().splitlines() if line.strip()]


def _init(name):
    return next(e for e in _events(name) if e.get("type") == "system" and e.get("subtype") == "init")


LOCK = load_harness_lock()["clis"]
CLAUDE_PIN = dict(version=LOCK["claude-code"]["version"], init_fields=LOCK["claude-code"]["init_fields"],
                  builtin_agents=LOCK["claude-code"]["builtin_agents"])


def _check(init, builtin_tools=("Read", "Write"), mcp_servers=()):
    return " ".join(check_claude_init(init, builtin_tools=builtin_tools, mcp_servers=mcp_servers, **CLAUDE_PIN))


def test_user_configured_claude_session_fails_the_allowlist():
    # Recorded with the operator's normal configuration: must be rejected.
    v = _check(_init("claude_smoke_user_config.jsonl"), builtin_tools=())
    for needle in ("plugins", "skills", "slash_commands", "memory_paths", "unreviewed init fields"):
        assert needle in v


def test_clean_claude_session_passes_the_allowlist():
    # Recorded with this harness's settings and flags.
    assert _check(_init("claude_init_clean_noauth.jsonl")) == ""


def test_allowlist_rejects_undeclared_tools_mcp_and_subagents():
    init = dict(_init("claude_init_clean_noauth.jsonl"))
    init["tools"] = ["Read", "Write", "Bash", "Agent", "mcp__other__x"]
    init["mcp_servers"] = [{"name": "codeql", "status": "failed"}]
    v = _check(init, mcp_servers=("codeql",))
    assert "Bash" in v and "subagent" in v and "mcp__other__x" in v and "not connected" in v


@pytest.mark.parametrize(("field", "value", "needle"), [
    ("agents", ["claude", "Explore", "general-purpose", "Plan", "statusline-setup", "my-reviewer"], "agents"),
    ("instruction_files", ["/home/u/CLAUDE.md"], "unreviewed init fields"),
    ("apiKeySource", "ANTHROPIC_API_KEY", "apiKeySource"),
    ("claude_code_version", "9.9.9", "claude_code_version"),
    ("additional_directories", ["/elsewhere"], "additional_directories"),
    ("output_style", "explanatory", "output_style"),
])
def test_allowlist_rejects_every_customization_category(field, value, needle):   # review S1-003
    init = dict(_init("claude_init_clean_noauth.jsonl"))
    init[field] = value
    assert needle in _check(init)


def test_claude_stream_stops_on_violation_and_token_budget_and_ignores_synthetic_messages():
    fail = ClaudeStream(check_init=lambda init: ["bad init"])
    assert fail.feed((DATA / "claude_smoke_user_config.jsonl").read_bytes().splitlines()[0]).startswith("isolation_violation")
    s2 = ClaudeStream(check_init=lambda init: [], token_cap=100)
    msg = {"type": "assistant", "message": {"id": "m1", "model": "x", "usage": {"input_tokens": 60, "output_tokens": 10}}}
    assert s2.feed(json.dumps(msg).encode()) is None
    assert s2.feed(json.dumps(msg).encode()) is None          # same message id is not double counted
    assert "token budget" in s2.feed(json.dumps({"type": "assistant", "message": {"id": "m2", "model": "x", "usage": {"input_tokens": 60}}}).encode())
    s3 = ClaudeStream(check_init=lambda init: [])
    s3.feed(json.dumps({"type": "assistant", "message": {"id": "e", "model": "<synthetic>"}}).encode())
    s3.feed(json.dumps({"type": "result", "is_error": True, "result": "Failed to authenticate. API Error: 401"}).encode())
    assert s3.models_seen == set() and s3.failed()
    s4 = ClaudeStream(check_init=lambda init: [])
    s4.feed(json.dumps({"type": "result", "is_error": True, "subtype": "error_max_turns", "modelUsage": {"m": {}}}).encode())
    assert not s4.failed() and s4.models_seen == {"m"}        # the turn limit is a normal stop; modelUsage names models


def test_claude_usage_keeps_disjoint_categories_and_incomplete_is_none():   # review S1-006
    result = next(e for e in _events("claude_smoke_user_config.jsonl") if e.get("type") == "result")
    u = claude_usage(result)
    assert (u.input_tokens, u.cache_read_tokens, u.cache_write_tokens, u.output_tokens) == (2, 649, 3113, 4)
    assert claude_usage({"type": "result"}) is None
    assert claude_usage({"type": "result", "modelUsage": {"test-model": {}}}) is None
    partial = {"inputTokens": 5, "outputTokens": 1, "cacheReadInputTokens": 0}          # no cache-write field
    assert claude_usage({"type": "result", "modelUsage": {"m": partial}}) is None


def test_claude_command_confines_the_agent():
    argv = claude_command(Path("/x/claude"), model="claude-sonnet-5-5", max_turns=50, builtin_tools=("Read", "Write"),
                          mcp_servers=("codeql",), mcp_config_path=Path("/run/mcp.json"), settings=claude_settings(["p@builtin"]))
    for flag in ("--restricted", "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence"):
        assert flag in argv
    assert argv[argv.index("--tools") + 1] == "Read,Write"
    settings = json.loads(argv[argv.index("--settings") + 1])
    assert settings["autoMemoryEnabled"] is False and settings["enabledPlugins"] == {"p@builtin": False}
    assert not any("dangerously" in a for a in argv)
    assert CLAUDE_ENV["CLAUDE_CODE_DISABLE_CLAUDE_MDS"] == "1"     # no instruction files (D-013)
    assert "--effort" not in argv                                   # experiments keep the CLI's default effort
    with_effort = claude_command(Path("/x/claude"), model="claude-opus-5-5", max_turns=50, builtin_tools=("Read",),
                                 mcp_servers=(), mcp_config_path=Path("/run/mcp.json"), settings={}, effort="max")
    assert with_effort[with_effort.index("--effort") + 1] == "max"  # reviewers and label checks (D-065)


def test_codex_command_ignores_user_config_and_customizations_and_denies_answers(tmp_path):
    ws = tmp_path / "runs" / "r1" / "work"
    profile = codex_profile(ws, deny=[tmp_path / "repo", tmp_path / "runs"])
    argv = codex_command(Path("/x/codex"), model="gpt-x", reasoning_effort="medium", disabled_features=["memories"],
                         workspace=ws, profile=profile,
                         mcp_servers={"chroma": {"command": "c", "args": [], "env": {}}},
                         disallowed_tools=("mcp__chroma__chroma_delete_collection", "mcp__other__x"))
    joined = " ".join(argv)
    for flag in ("--ignore-user-config", "--ignore-rules", "--disable memories", 'default_permissions="lwt_agent"',
                 "project_doc_max_bytes=0", "skills.include_instructions=false", "skills.bundled.enabled=false",
                 "agents.enabled=false", 'web_search="disabled"',
                 'mcp_servers.chroma.default_tools_approval_mode="approve"',
                 'mcp_servers.chroma.disabled_tools=["chroma_delete_collection"]'):
        assert flag in joined
    assert argv[-1] == "-"                                     # prompt on stdin
    assert f'"{tmp_path / "repo"}"="none"' in profile and f'"{ws}"="write"' in profile
    assert '":slash_tmp"="none"' in profile                    # /tmp is shared with other processes


def test_codex_deny_paths_cover_home_and_shared_state_without_nesting(tmp_path):   # review S1-001
    data = tmp_path / "data"
    for d in ("tools", "venv", "cache", "runs", "data", "secrets"):
        (data / d).mkdir(parents=True)
    deny = codex_deny_paths(LwtPaths(repo=Path.home() / "repo" / "x", data=data))
    assert Path.home() in deny and data / "cache" in deny and data / "runs" in deny
    assert data / "tools" not in deny and data / "venv" not in deny
    assert Path.home() / "repo" / "x" not in deny               # nested in home: the sandbox cannot mount it


def test_codex_session_evidence_flags_customized_context(tmp_path):   # review S1-003
    def msg(role, text):
        return {"type": "response_item", "payload": {"type": "message", "role": role, "content": [{"text": text}]}}
    rollout = tmp_path / "rollout.jsonl"
    rollout.write_text("\n".join(json.dumps(e) for e in [
        {"type": "turn_context", "payload": {"model": "gpt-x"}},
        msg("developer", "You are Codex, an agent based on GPT-6."),
        msg("developer", "<skills_instructions>\n## Skills"),
        msg("user", "# AGENTS.md instructions for /w\n<INSTRUCTIONS>"),
        msg("user", "<environment_context>\n</environment_context>"),
        msg("user", "Do the task."),
    ]))
    models, v = codex_session_evidence(rollout, LOCK["codex"]["allowed_context"] + ["Do the task."])
    assert models == {"gpt-x"}
    assert len(v) == 2 and "skills_instructions" in v[0] and "AGENTS.md" in v[1]


def test_codex_stream_and_usage():
    s = CodexStream()
    for line in (DATA / "codex_smoke.jsonl").read_bytes().splitlines():
        s.feed(line)
    assert s.thread_id and s.agent_messages == ["OK"]
    assert (codex_usage(s.turn_usages).input_tokens, codex_usage(s.turn_usages).output_tokens) == (16048, 5)
    u = codex_usage([{"input_tokens": 1000, "cached_input_tokens": 600, "output_tokens": 50, "reasoning_output_tokens": 30}])
    assert (u.input_tokens, u.cache_read_tokens, u.reasoning_tokens) == (400, 600, 30)
    assert codex_usage([]) is None
    assert codex_usage([{}]) is None                           # incomplete usage is unresolved, never zero
    assert codex_usage([{"input_tokens": 5, "output_tokens": 1}]) is None


def _item(kind, item_type, **extra):
    return json.dumps({"type": kind, "item": {"type": item_type, **extra}}).encode()


def test_codex_stream_bounds_turns_and_stops_on_web_search():   # D-032, review S2-005
    s = CodexStream(max_turns=2)
    assert s.feed(_item("item.completed", "agent_message", text="Looking.")) is None
    assert s.feed(_item("item.completed", "mcp_tool_call")) is None
    assert s.feed(_item("item.completed", "command_execution")).startswith("turn limit")
    w = CodexStream(max_turns=50)
    assert w.feed(_item("item.started", "web_search")).startswith("isolation_violation")
    assert w.violations == ["web search used"]


def test_codex_usage_from_the_rollout_when_the_turn_was_cut(tmp_path):
    rollout = tmp_path / "rollout.jsonl"
    total = {"input_tokens": 1000, "cached_input_tokens": 600, "cache_write_input_tokens": 0, "output_tokens": 50,
             "reasoning_output_tokens": 30}
    rollout.write_text("\n".join(json.dumps({"type": "event_msg", "payload": {"type": "token_count", "info": i}})
                                 for i in ({"total_token_usage": {**total, "input_tokens": 10}}, {"total_token_usage": total})))
    u = codex_rollout_usage(rollout)
    assert (u.input_tokens, u.cache_read_tokens, u.output_tokens) == (400, 600, 50)


def test_codex_session_evidence_flags_a_web_tool(tmp_path):   # D-032
    rollout = tmp_path / "rollout.jsonl"
    rollout.write_text(json.dumps({"type": "response_item", "payload": {
        "type": "additional_tools", "tools": [{"name": "functions", "description": "### `web__run`"}]}}))
    assert codex_session_evidence(rollout, [])[1] == ["web tool offered to the agent"]


def test_error_kind_precedence_and_an_overrun_behind_a_turn_limit():   # review S2-005
    from lwt.harness import error_kind_of
    base = dict(violations=[], rate_limited=False, timed_out=False, over_budget=False, cli_failed=False)
    assert error_kind_of(**base) is None
    assert error_kind_of(**{**base, "over_budget": True, "cli_failed": True}) is ErrorKind.BUDGET
    assert error_kind_of(**{**base, "rate_limited": True, "over_budget": True}) is ErrorKind.RATE_LIMITED
    assert error_kind_of(**{**base, "violations": ["x"], "rate_limited": True}) is ErrorKind.ISOLATION_VIOLATION
    assert error_kind_of(**{**base, "cli_failed": True}) is ErrorKind.HARNESS


def test_cli_pin_detects_tampering(tmp_path):
    (tmp_path / "bin").write_bytes(b"original")
    pin = CliPin("x", "1", "p", tmp_path, "bin", {"bin": hashlib.sha256(b"original").hexdigest()})
    pin.verify()
    (tmp_path / "bin").write_bytes(b"tampered")
    with pytest.raises(HarnessError):
        pin.verify()


def test_workspace_outside_the_run_dir_is_refused_before_any_ledger_row(tmp_path):
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    (tmp_path / "cli").mkdir()
    (tmp_path / "cli" / "claude").write_bytes(b"x")
    pins = {"claude-code": CliPin("claude-code", "2.1.322", "anthropic", tmp_path / "cli", "claude",
                                  {"claude": hashlib.sha256(b"x").hexdigest()})}
    ledger = Ledger(tmp_path / "l.db")
    req = AgentRequest(harness="claude-code", model="m", prompt="p", run_id="r1", workspace=tmp_path, stage="A")
    with pytest.raises(HarnessError):
        run_agent(req, paths=paths, ledger=ledger, caps=Caps(), pins=pins)
    assert ledger.run_invocations("r1") == 0


# ---- live: real model calls through the operator's logged-in CLIs ----------------------

@pytest.mark.live
@pytest.mark.parametrize(("harness", "model"), [("claude-code", "claude-haiku-5-5"), ("codex", "gpt-6-luna")])
def test_live_harness_smoke(tmp_path, harness, model):
    paths = LwtPaths.from_env()
    run_id = f"live-smoke-{harness}-{tmp_path.name}"
    ws = paths.runs / run_id / "work"
    ws.mkdir(parents=True)
    ledger = Ledger(paths.ledger)
    req = AgentRequest(harness=harness, model=model, run_id=run_id, workspace=ws, stage="stage1-smoke",
                       role="smoke", prompt="Reply with exactly the word OK and nothing else.",
                       builtin_tools=("Read",), timeout_s=180, reasoning_effort="low")
    r = run_agent(req, paths=paths, ledger=ledger, caps=Caps(max_invocations_per_run=1), pins=load_cli_pins(paths))
    assert r.violations == [] and r.error_kind is None, (r.violations, r.error_kind, r.stderr_path.read_text()[-500:])
    assert "OK" in r.final_text
    assert r.usage is not None and r.usage.output_tokens > 0
    assert r.models_seen == {model}
    assert ledger.row(r.invocation_id)["status"] == "settled"


# ---- run_agent end to end with a fake Claude CLI (reviews S1-005, S1-007, S1-008) ---------

FAKE_CLAUDE = r'''#!/usr/bin/python3
import json, sys, time
scenario = sys.stdin.read().strip()
init = json.loads(sys.argv[-1])        # the test passes the clean init event as the last argument
init["tools"] = ["Read"]
print(json.dumps(init), flush=True)
usage = {"inputTokens": 10, "outputTokens": 5, "cacheReadInputTokens": 0, "cacheCreationInputTokens": 0}
if scenario == "sleep":
    time.sleep(30)
if scenario == "budget":
    print(json.dumps({"type": "assistant", "message": {"id": "a", "model": "claude-haiku-5-5",
                      "usage": {"input_tokens": 1000, "output_tokens": 1}}}), flush=True)
    time.sleep(30)
error = scenario == "error500"
print(json.dumps({"type": "assistant", "message": {"id": "b", "model": "claude-haiku-5-5", "usage": {}}}))
print(json.dumps({"type": "result", "subtype": "success", "is_error": error, "api_error_status": 500 if error else None,
                  "result": "API Error: 500" if error else "OK", "modelUsage": {"claude-haiku-5-5": usage}}))
sys.exit(1 if error else 0)
'''


@pytest.fixture()
def fake_claude(tmp_path, monkeypatch):
    cli = tmp_path / "cli"
    cli.mkdir()
    (cli / "claude").write_text(FAKE_CLAUDE)
    (cli / "claude").chmod(0o755)
    pin = CliPin("claude-code", LOCK["claude-code"]["version"], "anthropic", cli, "claude",
                 {"claude": hashlib.sha256(FAKE_CLAUDE.encode()).hexdigest()},
                 {k: LOCK["claude-code"][k] for k in ("init_fields", "builtin_agents", "builtin_plugins")})
    init = json.dumps(_init("claude_init_clean_noauth.jsonl"))
    real_command = claude_command
    monkeypatch.setattr("lwt.harness.claude_command", lambda *a, **k: [*real_command(*a, **k), init])
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    ledger = Ledger(tmp_path / "l.db")

    def run(scenario, *, model="claude-haiku-5-5", caps=Caps(), timeout_s=20):
        run_id = f"r-{scenario}-{model}"
        ws = paths.runs / run_id / "work"
        ws.mkdir(parents=True, exist_ok=True)
        req = AgentRequest(harness="claude-code", model=model, prompt=scenario, run_id=run_id, workspace=ws,
                           stage="test", builtin_tools=("Read",), timeout_s=timeout_s)
        return run_agent(req, paths=paths, ledger=ledger, caps=caps, pins={"claude-code": pin}), ledger
    return run


def test_successful_invocation_settles_with_model_evidence(fake_claude):
    r, ledger = fake_claude("ok")
    assert r.error_kind is None and r.violations == [] and r.models_seen == {"claude-haiku-5-5"}
    assert ledger.row(r.invocation_id)["status"] == "settled" and r.usage.total_tokens == 15


def test_a_failed_cli_call_is_a_harness_error_even_with_usage(fake_claude):
    r, _ = fake_claude("error500")
    assert r.usage is not None and r.error_kind is ErrorKind.HARNESS


def test_timeout_and_token_budget_are_budget_errors(fake_claude):
    r, _ = fake_claude("sleep", timeout_s=2)
    assert r.timed_out and r.error_kind is ErrorKind.BUDGET and "timeout" in r.stopped_by
    r, _ = fake_claude("budget", caps=Caps(max_tokens_per_run=100))
    assert r.error_kind is ErrorKind.BUDGET and r.stopped_by.startswith("token budget")


@pytest.mark.parametrize("scenario, kind", [("ok", None), ("error500", ErrorKind.HARNESS), ("sleep", ErrorKind.BUDGET)])
def test_the_result_is_saved_with_the_invocation_before_its_usage_is_settled(fake_claude, tmp_path, monkeypatch,
                                                                            scenario, kind):    # S6-LB-018
    """A caller stopped after the ledger settled a window, and before it recorded the result, reads how the window
    ended from the invocation's folder: a timeout included, never assumed away."""
    saved_first, settle = [], Ledger.settle

    def settle_after_the_result(self, invocation_id, *a, **k):
        saved_first.append(any(json.loads(f.read_text())["invocation_id"] == invocation_id
                               for f in (tmp_path / "data" / "runs").glob(f"*/invocations/*/{RESULT_FILE}")))
        settle(self, invocation_id, *a, **k)
    monkeypatch.setattr(Ledger, "settle", settle_after_the_result)
    r, _ = fake_claude(scenario, **({"timeout_s": 2} if scenario == "sleep" else {}))     # only "sleep" times out
    assert saved_first == [True] and r.error_kind is kind
    assert load_result(r.events_path.parent / RESULT_FILE) == r


def test_the_result_file_is_written_whole_or_not_at_all(fake_claude, tmp_path, monkeypatch):   # S6-PL-012, round 7
    """A stop in the middle of writing the result leaves no result file, never a partial one."""
    write = Path.write_text

    def stopped_midway(self, data, *a, **k):
        if self.name.startswith(RESULT_FILE):
            write(self, data[:len(data) // 2])
            raise KeyboardInterrupt
        return write(self, data, *a, **k)
    monkeypatch.setattr(Path, "write_text", stopped_midway)
    with pytest.raises(KeyboardInterrupt):
        fake_claude("ok")
    [folder] = (tmp_path / "data" / "runs").glob("*/invocations/*")
    assert not (folder / RESULT_FILE).exists() and (folder / (RESULT_FILE + ".tmp")).exists()


@pytest.mark.parametrize("scenario, kind", [("ok", None), ("error500", ErrorKind.HARNESS)])
def test_a_result_that_cannot_be_saved_still_reaches_its_caller(fake_claude, monkeypatch, scenario, kind):  # S6-LB-020
    """A full disk on the result's own file had raised OSError out of run_agent: a blind checker with a valid answer
    and settled tokens never published it. Every caller gets its result, with the reason it was not saved."""
    def full(r, path):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr("lwt.harness.save_result", full)
    r, ledger = fake_claude(scenario)
    assert r.error_kind is kind and r.usage.total_tokens == 15 and r.models_seen == {"claude-haiku-5-5"}
    assert r.receipt_error == "OSError: [Errno 28] No space left on device"
    assert ledger.row(r.invocation_id)["status"] == "settled" and not (r.events_path.parent / RESULT_FILE).exists()


def test_unconfigured_models_are_refused_before_any_ledger_row(fake_claude):
    with pytest.raises(HarnessError, match="not configured"):
        fake_claude("ok", model="claude-unlisted")


def test_probe_models_are_allowed_only_for_probes():
    from lwt.config import load_project_config
    from lwt.harness import authorized_models
    probe_only = set(load_project_config()["models"]["claude_code"]["probe_candidates"])
    assert probe_only and not probe_only & authorized_models("claude-code")
    assert probe_only <= authorized_models("claude-code", probe=True)
