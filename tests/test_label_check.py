"""Blind label checks by two models (D-064), offline with fake CLIs: the Codex checker's model choice, sandbox, run
folders and exit status (scripts/label_review.sh), the Claude checker's workspace, request and answer validation
(lwt.label_check), and the comparison (scripts/label_agreement.py)."""

from __future__ import annotations

import copy
import csv
import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from lwt import label_check
from lwt.budget import Ledger
from lwt.config import LwtPaths, load_harness_lock
from lwt.harness import CliPin, claude_command
from lwt.process import STOP, Stopped

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import label_agreement  # noqa: E402

CVE = "CVE-0000-0001"
CONTEXT = "Context: this is defensive security research on static analysis of CVEs that are already patched"


# ---- scripts/label_review.sh: model choice, sandbox, run folders, exit status ------------------------------

FAKE_CODEX = r'''#!/usr/bin/python3
import json, os, sys, time
args = sys.argv[1:]
out, work = args[args.index("-o") + 1], args[args.index("-C") + 1]
with open(os.path.join(os.path.dirname(out), "argv.json"), "w") as f:
    json.dump({"argv": args, "tmpdir": os.environ.get("TMPDIR"), "pid": os.getpid()}, f)
modes = json.loads(os.environ.get("FAKE_CODEX_MODES", "{}"))      # a manifest's mode, by its work folder's name
mode = modes.get(os.path.basename(work), os.environ.get("FAKE_CODEX_MODE", "ok"))
code = int(os.environ.get("FAKE_CODEX_EXIT", "0"))
manifest = os.path.join(work, "challenges.public.jsonl")
ids = [json.loads(line)["challenge_id"] for line in open(manifest) if line.strip()] if os.path.exists(manifest) else []
verdict = "maybe" if mode == "bad" else "escapes"
answer = {"challenges": [{"challenge_id": i, "parent": verdict, "sibling": "contained",
                          "write": {"file": "src/Expand.java", "line": 3}, "justification": "Expand.java:3"}
                         for i in ids], "notes": "fake"}
if mode == "stall":                       # until the operator's stop
    open(os.path.join(os.path.dirname(out), "started"), "w").close()
    time.sleep(60)
if mode == "rate":
    print(json.dumps({"type": "error", "message": "You've hit your usage limit (429). Try again later."}))
    sys.exit(1)
if mode == "websearch":
    print(json.dumps({"type": "item.completed", "item": {"type": "web_search", "query": "x"}}))
if code == 0:
    with open(out, "w") as f:
        json.dump(answer, f)
    print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 10, "cached_input_tokens": 4,
                                                          "output_tokens": 3, "reasoning_output_tokens": 1}}))
else:
    print(json.dumps({"type": "turn.failed", "error": {"message": "stopped by a safeguard"}}))
sys.exit(code)
'''
# Data-root entries the reviewer may read, and some it must not (D064-001).
READABLE = ("tools/bin", "venv/bin", "data/challenges/ZS-1/src", "cache/maven-repository/org", "cache/gradle/caches")
DENIED = ("handoff/20261117", "consult/panel", "logs/run", "dashboard/x", "data/stage6-devcheck/r",
          "data/witness/w", "cache/codeql-dbs/k", "label-review/20261113-114250")


@pytest.fixture()
def label_review(tmp_path):
    """The real script in a scratch checkout under a scratch HOME; env.sh, the lwt pins and Codex are fakes."""
    home, data, fake = tmp_path / "home", tmp_path / "data", tmp_path / "fake"
    repo = home / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "prompts" / "review").mkdir(parents=True)
    shutil.copy2(REPO / "scripts" / "label_review.sh", repo / "scripts")
    for name in ("labels_blind.md", "labels_blind.schema.json"):
        shutil.copy2(REPO / "prompts" / "review" / name, repo / "prompts" / "review")
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (fake / "lwt").mkdir(parents=True)
    codex = fake / "codex"
    codex.write_text(FAKE_CODEX)
    codex.chmod(0o755)
    modules = {"__init__.py": "", "process.py": "", "secretscan.py": "",
               "label_check.py": "import json, os, subprocess, sys\nif sys.argv[1:2] == ['--programs']:\n"
                                 "    print(json.dumps({json.loads(line)['challenge_id']: 'digest-' + "
                                 "json.loads(line)['challenge_id'] for line in open(sys.argv[2]) if line.strip()}))\n"
                                 "if sys.argv[1:2] == ['--codex-outcome']:     # the real outcome, from the run folder\n"
                                 "    sys.exit(subprocess.run([sys.executable, '-m', 'lwt.label_check', *sys.argv[1:]],"
                                 f" env={{**os.environ, 'PYTHONPATH': {str(REPO / 'src')!r}}}).returncode)\n",
               "config.py": "class LwtPaths:\n    @staticmethod\n    def from_env():\n        return None\n",
               "harness.py": f"class Pin:\n    binary = {str(codex)!r}\n\n    def verify(self):\n        pass\n\n\n"
                             f"def load_cli_pins(paths):\n    return {{'codex': Pin()}}\n"}
    for name, text in modules.items():
        (fake / "lwt" / name).write_text(text)
    (repo / "scripts" / "env.sh").write_text(f"export LWT_DATA_ROOT={data}\nexport PYTHONPATH={fake}\n")
    for rel in (*READABLE, *DENIED):
        (data / rel).mkdir(parents=True)
    (data / "cache" / "codeql.lock").write_text("")
    (data / "data" / "challenges" / f"{CVE}.public.jsonl").write_text('{"challenge_id": "ZS-1"}\n')

    def run(*args: str, exit_code: int = 0, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run(["bash", str(repo / "scripts" / "label_review.sh"), *args], capture_output=True,
                              text=True, timeout=120,
                              env={**os.environ, "HOME": str(home), "FAKE_CODEX_EXIT": str(exit_code), **env})
    run.script, run.env = repo / "scripts" / "label_review.sh", {**os.environ, "HOME": str(home)}
    return run, home, data, repo / "private_evaluation"


def _profile_entries(launch: dict) -> dict[str, str]:
    body = launch["profile"].strip("{}")
    return dict(tuple(part.strip().strip('"') for part in entry.split("=", 1)) for entry in body.split(", "))


def test_label_review_runs_the_chosen_model_into_a_folder_per_run(label_review):
    run, home, data, out = label_review
    assert run(CVE).returncode == 0                           # gpt-6.2-astra by default (D-064)
    assert run("--model", "gpt-6-astra", CVE).returncode == 0  # the fallback when OpenAI's safeguard stops a run
    assert sorted(p.name for p in out.iterdir()) == ["gpt-6-astra-blind", "gpt-6.2-astra-blind"]
    prompt = (REPO / "prompts" / "review" / "labels_blind.md").read_text().rstrip("\n")
    for model in ("gpt-6.2-astra", "gpt-6-astra"):
        [folder] = (out / f"{model}-blind" / CVE).iterdir()
        assert sorted(p.name for p in folder.iterdir()) == ["answer.json", "argv.json", "events.jsonl", "exit.json",
                                                            "launch.json", "outcome.json", "stderr.log"]
        seen, launch = json.loads((folder / "argv.json").read_text()), json.loads((folder / "launch.json").read_text())
        argv = seen["argv"]
        assert argv[argv.index("-m") + 1] == model == launch["model"] and launch["effort"] == "max"
        assert 'model_reasoning_effort="max"' in argv and 'web_search="disabled"' in argv
        assert "allow_login_shell=false" in argv                # a login shell fails under the denied home
        assert argv[argv.index("-o") + 1] == str(folder / "answer.json")
        assert argv[-1] == prompt and prompt.startswith(CONTEXT)
        assert launch["prompt_sha256"] == hashlib.sha256(prompt.encode()).hexdigest()
        assert seen["tmpdir"] == launch["work"] + ".tmp" and Path(seen["tmpdir"]).is_dir()
        receipt = json.loads((folder / "exit.json").read_text())
        assert receipt["exit_code"] == 0 and receipt["programs"] == {"ZS-1": "digest-ZS-1"}   # review S6-PL-006


def test_label_review_denies_the_home_tmp_and_every_data_root_entry_it_does_not_need(label_review):   # D064-001
    run, home, data, out = label_review
    assert run(CVE).returncode == 0
    [folder] = (out / "gpt-6.2-astra-blind" / CVE).iterdir()
    entries = _profile_entries(json.loads((folder / "launch.json").read_text()))
    denied = {p for p, mode in entries.items() if mode == "none"}
    assert entries[":slash_tmp"] == "none" and entries[":tmpdir"] == "write" and str(home) in denied
    for rel in DENIED:
        assert str(data / rel.split("/")[0]) in denied or str(data / "/".join(rel.split("/")[:2])) in denied, rel
    assert str(data / "cache" / "codeql.lock") in denied
    for rel in READABLE:     # neither the path nor any of its parents is denied
        assert not any(str(data / "/".join(rel.split("/")[:i])) in denied for i in (1, 2, 3, 4)), rel
    group = Path(json.loads((folder / "launch.json").read_text())["work"]).parent
    assert group.parent == data / "label-review" and str(group) not in denied


def test_label_review_passes_on_a_failed_session_and_keeps_the_earlier_run(label_review):   # D064-002
    run, home, data, out = label_review
    assert run(CVE).returncode == 0
    time.sleep(1.1)                                           # run folders are named by the second
    failed = run(CVE, exit_code=3)
    assert failed.returncode == 75                            # a session that did not end cleanly can resume
    first, second = sorted((out / "gpt-6.2-astra-blind" / CVE).iterdir())
    assert json.loads((first / "exit.json").read_text())["exit_code"] == 0 and (first / "answer.json").is_file()
    assert json.loads((second / "exit.json").read_text())["exit_code"] == 3 and not (second / "answer.json").exists()


@pytest.mark.parametrize("env, code, why", [
    ({}, 0, "answer accepted"),
    ({"FAKE_CODEX_MODE": "rate"}, 75, "rate limited"),
    ({"FAKE_CODEX_EXIT": "1"}, 75, "CLI failure (exit 1"),
    ({"FAKE_CODEX_MODE": "websearch"}, 75, "the clean-harness check: web search used"),
    ({"FAKE_CODEX_MODE": "bad"}, 1, "answer not accepted: schema: 'maybe' is not one of"),
])
def test_label_review_exits_as_the_opus_checker_does_from_each_sessions_outcome(label_review, env, code, why):
    """Review S6-PL-003, round 4: 75 for a session that did not end cleanly (a rate limit or a CLI failure in its
    Codex events or exit record, a web search), 1 for an answer that was not accepted, 0 for an accepted one; the
    outcome is written beside the receipt."""
    run, home, data, out = label_review
    done = run(CVE, **env)
    assert done.returncode == code, done.stderr
    [folder] = (out / "gpt-6.2-astra-blind" / CVE).iterdir()
    outcome = json.loads((folder / "outcome.json").read_text())
    assert outcome["exit_code"] == code and outcome["why"].startswith(why) and why in done.stdout


def test_label_review_lets_a_rejected_answer_outrank_a_resumable_session(label_review):
    run, home, data, out = label_review
    (data / "data" / "challenges" / f"{CVE}.twins.public.jsonl").write_text('{"challenge_id": "ZS-2"}\n')
    assert run(CVE, f"{CVE}.twins", FAKE_CODEX_MODES=json.dumps({f"{CVE}.twins": "rate"})).returncode == 75
    time.sleep(1.1)                                           # run folders are named by the second
    assert run(CVE, f"{CVE}.twins", FAKE_CODEX_MODES=json.dumps({CVE: "bad", f"{CVE}.twins": "rate"})).returncode == 1


def test_label_review_stops_its_sessions_on_the_operators_stop_and_exits_resumable(label_review):
    """Review S6-PL-015: SIGTERM to the script's group ends the Codex sessions (no receipt: a stopped run counts as
    missing), the script waits for them, and it exits 75."""
    import signal
    run, home, data, out = label_review
    proc = subprocess.Popen(["bash", str(run.script), CVE], env={**run.env, "FAKE_CODEX_MODE": "stall"},
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    started = out / "gpt-6.2-astra-blind" / CVE
    deadline = time.monotonic() + 30
    while not list(started.glob("*/started")) and time.monotonic() < deadline:
        time.sleep(0.05)
    [folder] = started.iterdir()
    os.killpg(proc.pid, signal.SIGTERM)
    assert proc.wait(timeout=30) == 75
    assert not (folder / "exit.json").exists()
    assert json.loads((folder / "outcome.json").read_text())["why"] == "stopped: the session has no exit record"
    with pytest.raises(ProcessLookupError):                   # the fake Codex is gone
        os.kill(json.loads((folder / "argv.json").read_text())["pid"], 0)


def test_the_probe_runs_luna_at_low_effort_under_the_same_sandbox(label_review):
    run, home, data, out = label_review
    target = data / "handoff" / "20261117" / "rows.json"
    assert run("--probe", str(target)).returncode == 0
    [folder] = (out / "label-review-probes").iterdir()
    seen, launch = json.loads((folder / "argv.json").read_text()), json.loads((folder / "launch.json").read_text())
    assert launch["model"] == "gpt-6-luna" and launch["effort"] == "low"
    assert 'model_reasoning_effort="low"' in seen["argv"] and str(target) in seen["argv"][-1]
    assert _profile_entries(launch)[str(data / "handoff")] == "none"
    assert json.loads((folder / "exit.json").read_text())["programs"] is None               # no challenges shown


def test_label_review_takes_any_manifest_name(label_review):    # e.g. a CVE's one-edit twins
    run, home, data, out = label_review
    (data / "data" / "challenges" / f"{CVE}.twins.public.jsonl").write_text('{"challenge_id": "ZS-2"}\n')
    assert run(f"{CVE}.twins").returncode == 0
    [folder] = (out / "gpt-6.2-astra-blind" / f"{CVE}.twins").iterdir()
    work = Path(json.loads((folder / "launch.json").read_text())["work"])
    assert work.name == f"{CVE}.twins" and (work / "challenges.public.jsonl").read_text() == '{"challenge_id": "ZS-2"}\n'


# ---- lwt.label_check: Claude Opus 5.5 through lwt.harness ---------------------------------------------------

FAKE_CLAUDE = r'''#!/usr/bin/python3
import json, os, sys
init = json.loads(sys.argv[-1])            # the test appends the clean init event
init["tools"] = ["Glob", "Grep", "Read", "Write"]
seen = sorted(os.path.relpath(os.path.join(d, f)) for d, _, fs in os.walk(".") for f in fs)
with open(SEEN, "w") as f:
    json.dump({"argv": sys.argv[1:-1], "files": seen, "prompt": sys.stdin.read(),
               "manifest": [json.loads(l) for l in open("challenges.public.jsonl")]}, f)
print(json.dumps(init), flush=True)
open(STARTED, "w").close()
if STALL:                                  # until the operator's stop
    import time
    time.sleep(30)
rows = [json.loads(l) for l in open("challenges.public.jsonl")]
with open("answer.json", "w") as f:
    json.dump({"challenges": [{"challenge_id": r["challenge_id"], "parent": VERDICT, "sibling": "contained",
                               "write": {"file": "src/Expand.java", "line": 1},
                               "justification": "Expand.java:1"} for r in rows], "notes": "fake"}, f)
usage = {"inputTokens": 10, "outputTokens": 5, "cacheReadInputTokens": 7, "cacheCreationInputTokens": 3}
print(json.dumps({"type": "assistant", "message": {"id": "a", "model": "claude-opus-5-5", "usage": {}}}))
print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "done",
                  "modelUsage": {"claude-opus-5-5": usage}}))
'''
LOCK = load_harness_lock()["clis"]["claude-code"]
SECRET = "LABEL-ROW-NEVER-SHOWN"


@pytest.fixture()
def opus(tmp_path, monkeypatch):
    """Two challenges in a scratch data root; our labels and the generator's records lie beside them."""
    paths = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "data")
    challenges = paths.data / "data" / "challenges"
    rows = []
    for cid in ("ZS-aaa", "ZS-bbb"):
        src = challenges / cid / "src"
        (src / "src").mkdir(parents=True)
        (src / "src" / "Expand.java").write_text(f"class Expand {{}} // {cid}\n")
        (src / "link.java").symlink_to("src/Expand.java")
        rows.append({"challenge_id": cid, "cve": CVE, "source": str(src), "target_file": "src/Expand.java",
                     "target_methods": ["src/Expand.java::extractFile"], "sink_methods": []})
    (challenges / f"{CVE}.public.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    (challenges / f"{CVE}.dbs.jsonl").write_text(json.dumps({"note": SECRET}) + "\n")
    (paths.repo / "private_evaluation").mkdir(parents=True)
    (paths.repo / "private_evaluation" / f"{CVE}.labels.csv").write_text(f"challenge_id,label_cve\nZS-aaa,{SECRET}\n")
    init = json.dumps(next(e for e in map(json.loads, (REPO / "tests/data/claude_init_clean_noauth.jsonl")
                                         .read_text().splitlines()) if e.get("subtype") == "init"))
    real_command = claude_command
    monkeypatch.setattr("lwt.harness.claude_command", lambda *a, **k: [*real_command(*a, **k), init])

    def run(verdict: str, stall: bool = False) -> tuple[dict, dict, Path]:
        cli, seen, started = tmp_path / "cli", tmp_path / "seen.json", tmp_path / "started"
        cli.mkdir()
        text = (FAKE_CLAUDE.replace("SEEN", repr(str(seen))).replace("VERDICT", repr(verdict))
                .replace("STARTED", repr(str(started))).replace("STALL", repr(stall)))
        (cli / "claude").write_text(text)
        (cli / "claude").chmod(0o755)
        pin = CliPin("claude-code", LOCK["version"], "anthropic", cli, "claude",
                     {"claude": hashlib.sha256(text.encode()).hexdigest()},
                     {k: LOCK[k] for k in ("init_fields", "builtin_agents", "builtin_plugins")})
        if stall:                                 # the operator's stop, once the CLI is running
            def stop() -> None:
                deadline = time.monotonic() + 20
                while not started.exists() and time.monotonic() < deadline:
                    time.sleep(0.05)
                STOP.set()
            threading.Thread(target=stop, daemon=True).start()
        record = label_check.check(paths, CVE, ledger=Ledger(tmp_path / "ledger.db"), pins={"claude-code": pin},
                                   timeout_s=60)
        [folder] = (paths.private_evaluation / "opus-5-5-blind" / CVE).iterdir()
        return record, json.loads(seen.read_text()), folder
    return paths, run


def test_opus_sees_only_the_manifest_and_tree_copies_and_runs_restricted_at_max_effort(opus):
    paths, run = opus
    record, seen, folder = run("escapes")
    ws = paths.runs / record["run_id"] / "work"
    assert seen["files"] == ["challenges.public.jsonl", "trees/ZS-aaa/link.java", "trees/ZS-aaa/src/Expand.java",
                             "trees/ZS-bbb/link.java", "trees/ZS-bbb/src/Expand.java"]
    assert (ws / "trees" / "ZS-aaa" / "link.java").is_symlink()
    assert [r["source"] for r in seen["manifest"]] == [str(ws / "trees" / c) for c in ("ZS-aaa", "ZS-bbb")]
    assert not any(SECRET in p.read_text() for p in ws.rglob("*") if p.is_file())
    argv = seen["argv"]
    assert argv[argv.index("--model") + 1] == "claude-opus-5-5" and argv[argv.index("--effort") + 1] == "max"
    assert "--restricted" in argv and argv[argv.index("--tools") + 1] == "Read,Glob,Grep,Write"
    assert seen["prompt"].startswith(CONTEXT) and "`answer.json`" in seen["prompt"] and '"challenges"' in seen["prompt"]
    assert record["run_id"].endswith(folder.name)              # the run's own folder
    assert json.loads((folder / "answer.json").read_text()) == json.loads((ws / "answer.json").read_text())
    saved = json.loads((folder / "usage.json").read_text())
    assert saved == record and record["accepted"] and record["error_kind"] is None
    sources = label_check.programs(paths.data / "data" / "challenges" / f"{CVE}.public.jsonl")
    assert record["programs"] == sources and set(sources) == {"ZS-aaa", "ZS-bbb"} and all(sources.values())
    assert record["models_seen"] == ["claude-opus-5-5"] and record["usage"]["total_tokens"] == 25
    assert record["prompt_sha256"] == hashlib.sha256(seen["prompt"].encode()).hexdigest()


def test_an_answer_outside_the_schema_is_recorded_but_not_copied(opus):
    paths, run = opus
    record, _, folder = run("maybe")
    assert not record["accepted"] and not (folder / "answer.json").exists()
    assert record["answer_problems"] and all("schema" in p and "maybe" in p for p in record["answer_problems"])
    assert json.loads((folder / "usage.json").read_text())["answer_problems"] == record["answer_problems"]


def test_an_operator_stop_leaves_a_run_without_a_receipt_which_counts_as_missing(opus, operator_stop, capsys):
    # Review D064-002: a retry stopped mid-run must not leave an earlier accepted answer as the latest run's.
    paths, run = opus
    out = paths.private_evaluation / "opus-5-5-blind" / CVE
    earlier = out / "20000101-000000"
    earlier.mkdir(parents=True)
    (earlier / "answer.json").write_text(json.dumps({"challenges": [
        {"challenge_id": c, "parent": "escapes", "sibling": "escapes", "justification": "x:1"} for c in ("ZS-aaa", "ZS-bbb")],
        "notes": ""}))
    (earlier / "usage.json").write_text(json.dumps({"accepted": True, "error_kind": None, "stopped_by": None,
                                                    "answer_problems": [], "model": "claude-opus-5-5",
                                                    "models_seen": ["claude-opus-5-5"], "duration_s": 1, "usage": None}))
    (paths.private_evaluation / f"{CVE}.labels.csv").write_text(
        "challenge_id,cve,base,family,escapes,label_cve,label_strict,label_status\n"
        f"ZS-aaa,{CVE},vulnerable,T00,parent;sibling,vulnerable,vulnerable,pending\n"
        f"ZS-bbb,{CVE},vulnerable,T00,parent;sibling,vulnerable,vulnerable,pending\n")
    with pytest.raises(Stopped):
        run("escapes", stall=True)
    [stopped] = [p for p in out.iterdir() if p != earlier]
    assert stopped.name > earlier.name and sorted(p.name for p in stopped.iterdir()) == []   # made first, no receipt
    rc = label_agreement.main(["--checkers", "opus-5-5", CVE], root=paths.private_evaluation,
                              challenges=paths.data / "data" / "challenges")
    text = capsys.readouterr().out
    assert rc == 1 and f"- opus-5-5 ({CVE}): latest run {stopped.name}: no receipt; all 2 challenges count as missing" in text
    assert "| ours vs opus-5-5 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 |" in text


def test_an_operator_stop_stops_the_cli_and_settles_its_window_as_unresolved(opus, operator_stop, tmp_path):
    """Review S6-PL-015: the stop ends the CLI's process group and waits for it, and the window's ledger row is
    settled as unresolved (no final token count), never left reserved."""
    import sqlite3
    _, run = opus
    with pytest.raises(Stopped):
        run("escapes", stall=True)
    rows = sqlite3.connect(tmp_path / "ledger.db").execute("SELECT status, note FROM invocations").fetchall()
    assert rows == [("unresolved", "usage missing")]


def test_answers_must_fit_the_schema_and_cover_each_challenge_once(tmp_path):
    problems = label_check.answer_problems
    ok = {"challenges": [{"challenge_id": c, "parent": "escapes", "sibling": "contained", "justification": "x:1",
                          "write": {"file": "src/X.java", "line": 3}} for c in ("A", "B")], "notes": ""}
    assert problems(ok, ["A", "B"]) == []
    unplaced = copy.deepcopy(ok)                  # the audit records the write it found (S6-LB-001)
    del unplaced["challenges"][1]["write"]
    assert any("'write' is a required property" in p for p in problems(unplaced, ["A", "B"]))
    extra = copy.deepcopy(ok)
    extra["challenges"][0]["label_cve"] = "vulnerable"
    assert any("label_cve" in p for p in problems(extra, ["A", "B"]))
    assert any("notes" in p for p in problems({"challenges": ok["challenges"]}, ["A", "B"]))
    assert problems(ok, ["A", "B", "C"]) == ["no verdict for C"]
    assert problems(ok, ["A"]) == ["unknown challenge B"]
    assert problems({**ok, "challenges": ok["challenges"] + ok["challenges"][:1]}, ["A", "B"]) == [
        "more than one verdict for A"]
    assert label_check.read_answer(tmp_path / "answer.json", ["A"]) == (None, ["no answer.json in the workspace"])
    (tmp_path / "answer.json").write_text("{not json")
    assert label_check.read_answer(tmp_path / "answer.json", ["A"])[1][0].startswith("answer.json is not JSON")


# ---- scripts/label_agreement.py: ours against each checker, and the checkers against each other -----------

LABELS = ("challenge_id,cve,base,family,escapes,label_cve,label_strict,label_status\n"
          "ZS-1,C-1,vulnerable,T00,parent;sibling,vulnerable,vulnerable,pending\n"
          "ZS-2,C-1,fixed,T00,sibling,target_negative,vulnerable,pending\n"
          "ZS-3,C-1,fixed,STRICT,,target_negative,target_negative,pending\n")
AGREES = [("ZS-1", "escapes", "escapes"), ("ZS-2", "contained", "escapes"), ("ZS-3", "contained", "contained")]


def _manifest(root: Path, name: str, numbers) -> None:
    """The public manifest NAME of challenges ZS-<number>, each with its own tree under ROOT/trees."""
    rows = []
    for i in numbers:
        src = root / "trees" / f"ZS-{i}"
        src.mkdir(parents=True, exist_ok=True)
        (src / "A.java").write_text(f"class A {{}} // ZS-{i}\n")
        rows.append({"challenge_id": f"ZS-{i}", "source": str(src)})
    (root / "challenges").mkdir(exist_ok=True)
    (root / "challenges" / f"{name}.public.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


def _run(root: Path, name: str, stamp: str, verdicts: list[tuple[str, str, str]] | None, cve: str = "C-1",
         programs: dict | str | None = "current", **receipt) -> Path:
    """One checker run in its own folder: answer.json (unless None) and the receipt given (exit.json or usage.json),
    which records the PROGRAMS shown: by default the manifest's current ones; None, a receipt from before them."""
    d = root / f"{name}-blind" / cve / stamp
    d.mkdir(parents=True)
    if programs == "current":
        programs = label_check.programs(root / "challenges" / f"{cve}.public.jsonl")
    if programs is not None:
        receipt = {k: {"programs": programs, **body} if k in ("exit", "usage") else body for k, body in receipt.items()}
    if verdicts is not None:
        (d / "answer.json").write_text(json.dumps({"challenges": [
            {"challenge_id": c, "parent": p, "sibling": s, "justification": f"{name} on {c}"} for c, p, s in verdicts],
            "notes": ""}))
    for fname, body in receipt.items():
        (d / f"{fname}.json").write_text(json.dumps(body))
    if receipt.get("exit", {}).get("exit_code") == 0:       # as scripts/label_review.sh writes it for a clean session
        (d / "outcome.json").write_text(json.dumps({"exit_code": 0, "why": "answer accepted"}))
    return d


@pytest.fixture()
def labelled(tmp_path):
    """Our labels for C-1 and its public manifest, ZS-1 to ZS-3."""
    (tmp_path / "C-1.labels.csv").write_text(LABELS)
    _manifest(tmp_path, "C-1", (1, 2, 3))

    def agreement(checkers: str) -> tuple[int, str]:
        rc = label_agreement.main(["--checkers", checkers, "C-1"], root=tmp_path, challenges=tmp_path / "challenges")
        return rc

    return tmp_path, agreement


def test_agreement_counts_each_comparison_and_lists_every_disagreement(labelled, capsys):
    root, agreement = labelled
    a = _run(root, "a", "20261122-100000", AGREES, exit={"exit_code": 0, "duration_s": 120},
             launch={"model": "gpt-6.2-astra"})
    (a / "events.jsonl").write_text(json.dumps({"type": "turn.completed", "usage": {
        "input_tokens": 100, "cached_input_tokens": 60, "output_tokens": 20, "reasoning_output_tokens": 5}}) + "\n")
    _run(root, "b", "20261122-100500", [("ZS-1", "escapes", "escapes"), ("ZS-2", "contained", "contained"),
                                        ("ZS-3", "contained", "uncertain")],
         usage={"model": "claude-opus-5-5", "models_seen": ["claude-opus-5-5"], "duration_s": 90, "accepted": True,
                "error_kind": None, "stopped_by": None, "answer_problems": [],
                "usage": {"input_tokens": 1000, "cache_read_tokens": 2000, "cache_write_tokens": 300,
                          "output_tokens": 40, "reasoning_tokens": 0, "total_tokens": 3340}})
    assert agreement("a,b") == 1
    out = capsys.readouterr().out
    assert "| ours vs a | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |" in out
    assert "| ours vs b | 3/3 | 1/3 | 3/3 | 1/3 | 1/3 |" in out        # an `uncertain` never agrees
    assert "| a vs b | 3/3 | 1/3 | 3/3 | 1/3 | 1/3 |" in out
    assert ("- ZS-2 (C-1, fixed base, T00): sibling: ours escapes, a escapes, b contained; "
            "label_strict: ours vulnerable, a vulnerable, b target_negative") in out
    assert ("- ZS-3 (C-1, fixed base, STRICT): sibling: ours contained, a contained, b uncertain; "
            "label_strict: ours target_negative, a target_negative, b uncertain") in out
    assert "  - a: a on ZS-2\n  - b: b on ZS-2" in out and "- ZS-1 (" not in out
    assert "| C-1 | ZS-2 | fixed | T00 | N V | C E | C E | C C | no |" in out
    assert ("| a | C-1 | 20261122-100000 | gpt-6.2-astra | 40 | 60 | 0 | 20 (5) | 120 | 2.0 min | answer accepted "
            "| yes |") in out
    assert ("| b | C-1 | 20261122-100500 | claude-opus-5-5 (served: claude-opus-5-5) | 1,000 | 2,000 | 300 | 40 (0) "
            "| 3,340 | 1.5 min | answer accepted | yes |") in out


def test_only_the_latest_run_with_its_own_successful_receipt_is_scored(labelled, capsys):   # D064-002
    root, agreement = labelled
    _run(root, "a", "20261122-100000", AGREES, exit={"exit_code": 0})
    assert agreement("a") == 0 and "Complete:" in capsys.readouterr().out
    # A failed retry, even beside an answer file, counts as missing; the earlier success stays on record, unscored.
    _run(root, "a", "20261122-110000", AGREES, exit={"exit_code": 1})
    _run(root, "b", "20261122-100000", AGREES)                                     # an answer without a receipt
    _run(root, "c", "20261122-100000", AGREES, usage={"accepted": False, "error_kind": "harness", "stopped_by": None,
                                                     "answer_problems": [], "model": "claude-opus-5-5",
                                                     "models_seen": [], "duration_s": 1, "usage": None})
    assert agreement("a,b,c") == 1
    out = capsys.readouterr().out
    for name in ("a", "b", "c"):
        assert f"| ours vs {name} | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |" in out
    assert ("- a (C-1): latest run 20261122-110000: CLI failure (exit 1, 0 error events); all 3 challenges count as "
            "missing") in out
    assert "- b (C-1): latest run 20261122-100000: no receipt; all 3 challenges count as missing" in out
    assert "- c (C-1): latest run 20261122-100000: harness; all 3 challenges count as missing" in out
    for row in ("| a | C-1 | 20261122-100000 | ? | n/a | n/a | n/a | n/a (n/a) | n/a | n/a | answer accepted | no |",
                "| a | C-1 | 20261122-110000 | ? | n/a | n/a | n/a | n/a (n/a) | n/a | n/a | CLI failure (exit 1, 0 "
                "error events) | no |",
                "| b | C-1 | 20261122-100000 | ? | n/a | n/a | n/a | n/a (n/a) | n/a | n/a | no receipt | no |",
                "| c | C-1 | 20261122-100000 | claude-opus-5-5 (served: none) | n/a | n/a | n/a | n/a (n/a) | n/a "
                "| 0.0 min | harness | no |"):
        assert row in out, row                                 # every run stays on record, none scored
    _run(root, "a", "20261122-120000", AGREES, exit={"exit_code": 0})           # a later success is scored again
    assert agreement("a") == 0


def test_duplicate_missing_and_unexpected_ids_never_count_as_agreement(labelled, capsys):   # D064-003
    root, agreement = labelled
    # Ours lists ZS-1 twice (the second row disagrees) and lacks ZS-3; the checker repeats ZS-2 and adds ZS-9.
    (root / "C-1.labels.csv").write_text(LABELS.replace("ZS-3,C-1,fixed,STRICT,,target_negative,target_negative,"
                                                        "pending\n", "ZS-1,C-1,fixed,T00,,target_negative,"
                                                        "target_negative,pending\n"))
    _run(root, "a", "20261122-100000", [*AGREES, ("ZS-2", "escapes", "escapes"), ("ZS-9", "escapes", "escapes")],
         exit={"exit_code": 0})
    assert agreement("a") == 1
    out = capsys.readouterr().out
    assert "## Agreement (C-1; 3 challenges in the public manifest)" in out
    assert "| ours vs a | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |" in out
    for problem in ("ours (C-1): ZS-1 appears 2 times; rejected", "ours (C-1): nothing for ZS-3",
                    "a (C-1, run 20261122-100000): ZS-2 appears 2 times; rejected",
                    "a (C-1, run 20261122-100000): ZS-9 is not in the manifest; rejected"):
        assert f"- {problem}" in out
    assert "| C-1 | ZS-3 | ? | ? | none | none | C C | no |" in out


def test_an_ambiguous_manifest_id_counts_once_and_never_agrees(labelled, capsys):   # D064-003
    root, agreement = labelled
    _manifest(root, "C-1", (1, 2, 3, 3))
    _run(root, "a", "20261122-100000", AGREES, exit={"exit_code": 0})
    assert agreement("a") == 1
    out = capsys.readouterr().out
    assert "## Agreement (C-1; 3 challenges in the public manifest)" in out
    assert "| ours vs a | 2/3 | 2/3 | 2/3 | 2/3 | 2/3 |" in out
    assert "| C-1 | ZS-3 | fixed | STRICT | ambiguous | ambiguous | ambiguous | ambiguous |" in out
    assert "- manifest (C-1): ZS-3 appears 2 times; ambiguous, it never agrees" in out and "- ZS-3 (" not in out


def test_an_excluded_run_is_never_scored_and_shows_why(labelled, capsys):   # D064-004
    root, agreement = labelled
    _run(root, "a", "20261122-100000", AGREES, exit={"exit_code": 0}, excluded={"reason": "not blind-verified"})
    assert agreement("a") == 1
    out = capsys.readouterr().out
    assert "- a (C-1): latest run 20261122-100000: excluded: not blind-verified; all 3 challenges count as missing" in out
    assert "| ours vs a | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |" in out
    excluded_row = "| a | C-1 | 20261122-100000 | ? | n/a | n/a | n/a | n/a (n/a) | n/a | n/a | excluded: not blind-verified | no |"
    assert excluded_row in out
    _run(root, "a", "20261122-110000", AGREES, exit={"exit_code": 0})          # a later run replaces it
    assert agreement("a") == 0
    out = capsys.readouterr().out
    assert excluded_row in out
    assert "| a | C-1 | 20261122-110000 | ? | n/a | n/a | n/a | n/a (n/a) | n/a | n/a | answer accepted | yes |" in out


def test_the_first_astra_run_on_cve_2022_4244_is_excluded_on_record(tmp_path, capsys):   # D064-004
    real = REPO / "private_evaluation" / "gpt-6.2-astra-blind" / "CVE-2022-4244" / "20261122-174827"
    assert json.loads((real / "excluded.json").read_text())["reason"].startswith("not blind-verified")
    shutil.copytree(real, tmp_path / "gpt-6.2-astra-blind" / "CVE-2022-4244" / real.name)       # as the only run
    labels = REPO / "private_evaluation" / "CVE-2022-4244.labels.csv"
    shutil.copy2(labels, tmp_path)
    (tmp_path / "challenges").mkdir()
    with labels.open() as f:
        ids = [r["challenge_id"] for r in csv.DictReader(f)]
    (tmp_path / "challenges" / "CVE-2022-4244.public.jsonl").write_text(
        "".join(json.dumps({"challenge_id": i}) + "\n" for i in ids))
    rc = label_agreement.main(["--checkers", "gpt-6.2-astra", "CVE-2022-4244"], root=tmp_path,
                              challenges=tmp_path / "challenges")
    out = capsys.readouterr().out
    assert rc == 1 and "latest run 20261122-174827: excluded: not blind-verified" in out
    assert "| ours vs gpt-6.2-astra | 0/20 | 0/20 | 0/20 | 0/20 | 0/20 |" in out


# ---- a verdict counts only on the program the checker was shown (review S6-PL-006) -----------------------------

OPUS_RECEIPT = {"model": "claude-opus-5-5", "models_seen": ["claude-opus-5-5"], "duration_s": 90, "accepted": True,
                "error_kind": None, "stopped_by": None, "answer_problems": [], "usage": None}


@pytest.mark.parametrize("name", ["C-1", "C-1.twins"])
def test_a_changed_program_leaves_both_checkers_verdicts_stale_until_checked_again(tmp_path, capsys, name):
    """The reviewer's case: one challenge, two checkers' receipts agreeing 1/1. Its program and its candidate label's
    program digest change while its CVE, base and family stay. For a CVE's challenges and for its twins alike."""
    _manifest(tmp_path, name, (1,))
    digest = label_check.programs(tmp_path / "challenges" / f"{name}.public.jsonl")["ZS-1"]
    labels = tmp_path / f"{name}.labels.csv"
    labels.write_text(LABELS.splitlines()[0] + ",program\n" + LABELS.splitlines()[1] + f",{digest}\n")
    _run(tmp_path, "a", "20261123-100000", AGREES[:1], cve=name, exit={"exit_code": 0})
    _run(tmp_path, "b", "20261123-100000", AGREES[:1], cve=name, usage=OPUS_RECEIPT)

    def agreement() -> int:
        return label_agreement.main(["--checkers", "a,b", name], root=tmp_path, challenges=tmp_path / "challenges")
    assert agreement() == 0 and "| a vs b | 1/1 | 1/1 | 1/1 | 1/1 | 1/1 |" in capsys.readouterr().out
    (tmp_path / "trees" / "ZS-1" / "A.java").write_text("class A { /* regenerated */ }\n")
    new = label_check.programs(tmp_path / "challenges" / f"{name}.public.jsonl")["ZS-1"]
    labels.write_text(labels.read_text().replace(digest, new))
    assert agreement() == 1
    out = capsys.readouterr().out
    for pair in ("ours vs a", "ours vs b", "a vs b"):
        assert f"| {pair} | 0/1 | 0/1 | 0/1 | 0/1 | 0/1 |" in out
    for checker in ("a", "b"):
        assert (f"- {checker} ({name}, run 20261123-100000): stale for ZS-1: the program changed since the check; "
                "a fresh check is required") in out
    assert f"| {name} | ZS-1 | vulnerable | T00 | V V | E E | stale | stale | no |" in out
    assert "## Disagreements and uncertain verdicts\n\nNone." in out            # nothing stale to adjudicate
    _run(tmp_path, "a", "20261123-110000", AGREES[:1], cve=name, exit={"exit_code": 0})     # fresh checks count
    _run(tmp_path, "b", "20261123-110000", AGREES[:1], cve=name, usage=OPUS_RECEIPT)
    assert agreement() == 0


def test_a_receipt_from_before_the_program_digests_is_stale_throughout(labelled, capsys):
    root, agreement = labelled
    _run(root, "a", "20261122-100000", AGREES, programs=None, exit={"exit_code": 0})
    assert agreement("a") == 1
    out = capsys.readouterr().out
    assert "| ours vs a | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |" in out
    assert ("- a (C-1, run 20261122-100000): stale for ZS-1, ZS-2, ZS-3: the receipt records no program digests (a run "
            "from before they were recorded); a fresh check is required") in out



# ---- scripts/label_programs_backfill.py: digests for the receipts written before them, from evidence only --------

def _built(data: Path, name: str, tree: Path, created: str) -> str:
    """A cached database built from TREE at CREATED: its LWT_DB.json (the source digest) and codeql-database.yml."""
    from lwt.provenance import tree_digest
    db = data / "dbs" / name / "db"
    db.mkdir(parents=True)
    (db.parent / "LWT_DB.json").write_text(json.dumps({"key": name, "spec": {
        "source_digest": tree_digest(tree, symlinks="record")}}))
    (db / "codeql-database.yml").write_text(f"---\ncreationMetadata:\n  creationTime: {created}\n")
    return str(db)


@pytest.mark.parametrize("name", ["C-1", "C-1.twins"])
def test_backfill_infers_a_codex_runs_programs_from_generation_records_made_before_the_check(tmp_path, capsys, name):
    """label_review.sh's sessions read the trees in place. ZS-1's database was built before the check and its tree is
    unchanged since: inferred. ZS-2's database was built after the check started, and ZS-3's tree changed after its
    database was built: both stay stale. For a CVE's challenges and for its twins alike."""
    import label_programs_backfill as backfill
    from types import SimpleNamespace
    data = tmp_path / "data"
    challenges = data / "data" / "challenges"
    _manifest(data / "data", name, (1, 2, 3))
    trees = data / "data" / "trees"
    dbs = [{"challenge_id": "ZS-1", "db": _built(data, "k1", trees / "ZS-1", "2026-11-22T10:00:00.123456789Z")},
           {"challenge_id": "ZS-2", "db": _built(data, "k2", trees / "ZS-2", "2026-11-22T12:00:00Z")},   # 20:00 SGT
           {"challenge_id": "ZS-3", "db": _built(data, "k3", trees / "ZS-3", "2026-11-22T10:00:00Z")}]
    (challenges / f"{name}.dbs.jsonl").write_text("".join(json.dumps(r) + "\n" for r in dbs))
    (trees / "ZS-3" / "A.java").write_text("class A { /* regenerated */ }\n")
    work = tmp_path / "label-review" / name
    work.mkdir(parents=True)
    shutil.copy2(challenges / f"{name}.public.jsonl", work / "challenges.public.jsonl")
    run = _run(tmp_path, "a", "20261122-190926", AGREES, cve=name, programs=None, exit={"exit_code": 0},
               launch={"started": "2026-11-22T19:09:26+08:00", "work": str(work)})
    receipts = {p.name: p.read_bytes() for p in run.iterdir()}
    assert backfill.main([], root=tmp_path, paths=SimpleNamespace(data=data, runs=tmp_path / "runs")) == 0
    [written] = run.glob("programs_backfill_*.json")
    record = json.loads(written.read_text())
    assert record["basis"] == "inferred" and {p.name: p.read_bytes() for p in run.iterdir() if p != written} == receipts
    assert [c for c, d in record["programs"].items() if d] == ["ZS-1"]
    (tmp_path / f"{name}.labels.csv").write_text(LABELS)
    capsys.readouterr()
    assert label_agreement.main(["--checkers", "a", name], root=tmp_path, challenges=challenges) == 1
    out = capsys.readouterr().out
    assert "| ours vs a | 1/3 | 1/3 | 1/3 | 1/3 | 1/3 |" in out
    assert (f"| a | {name} | 20261122-190926 | inferred from the generation record (backfill) | 1 of 3 | ZS-2, ZS-3 |"
            in out)
    assert (f"- a ({name}, run 20261122-190926): stale for ZS-2: its database was built after the check started "
            "(2026-11-22T12:00:00+00:00); a fresh check is required") in out
    assert f"stale for ZS-3: its tree changed since its database was built; a fresh check is required" in out


def test_backfill_records_an_opus_runs_programs_from_the_checkers_copies_and_never_twice(tmp_path, capsys):
    """lwt.label_check's sessions read workspace copies, which stay under the run folder. ZS-3 is regenerated after
    the check: the copy the checker read no longer matches, so its verdict is stale."""
    import label_programs_backfill as backfill
    from types import SimpleNamespace
    data = tmp_path / "data"
    challenges = data / "data" / "challenges"
    _manifest(data / "data", "C-1", (1, 2, 3))
    paths = SimpleNamespace(data=data, runs=tmp_path / "runs")
    ws = paths.runs / "label-check-C-1-opus-5-5-20261122-190930" / "work"
    ws.mkdir(parents=True)
    label_check.prepare_workspace(challenges / "C-1.public.jsonl", ws)          # what the session read
    (data / "data" / "trees" / "ZS-3" / "A.java").write_text("class A { /* regenerated */ }\n")
    run = _run(tmp_path, "b", "20261122-190930", AGREES, programs=None,
               usage={**OPUS_RECEIPT, "run_id": "label-check-C-1-opus-5-5-20261122-190930"})
    receipt = (run / "usage.json").read_bytes()
    assert backfill.main([], root=tmp_path, paths=paths) == 0
    [written] = run.glob("programs_backfill_*.json")
    record = json.loads(written.read_text())
    assert record["basis"] == "copy" and record["programs"] == label_check.programs(ws / "challenges.public.jsonl")
    assert (run / "usage.json").read_bytes() == receipt
    (tmp_path / "C-1.labels.csv").write_text(LABELS)
    capsys.readouterr()
    assert label_agreement.main(["--checkers", "b", "C-1"], root=tmp_path, challenges=challenges) == 1
    out = capsys.readouterr().out
    assert "| ours vs b | 2/3 |" in out
    assert "| b | C-1 | 20261122-190930 | recorded from the checker's copy (backfill) | 2 of 3 | ZS-3 |" in out
    assert "stale for ZS-3: the program changed since the check; a fresh check is required" in out
    assert backfill.main([], root=tmp_path, paths=paths) == 0                  # a second run the same day writes nothing
    assert list(run.glob("programs_backfill_*.json")) == [written]


# ---- scripts/label_disposition.py: the reviewed labels from both bound receipts and the operator's resolutions ---

import label_disposition  # noqa: E402

DISAGREES = [("ZS-1", "escapes", "escapes"), ("ZS-2", "contained", "contained"), ("ZS-3", "contained", "contained")]


def _disposed(root: Path, *args: str, roles: dict | None = None) -> tuple[int, dict[str, dict]]:
    """Run the disposition on C-1 (or what ARGS name) and read back the file it wrote."""
    roles = {"C-1": "development"} if roles is None else roles
    rc = label_disposition.main(["--cve", "C-1", "--checkers", "a,b", *args], root=root, challenges=root / "challenges",
                                roles=roles)
    out = Path(args[args.index("--dry-run") + 1]) if "--dry-run" in args else root
    name = "C-1.twins" if "--twins" in args else "C-1"
    with (out / f"{name}.labels.csv").open(newline="") as f:
        return rc, {r["challenge_id"]: r for r in csv.DictReader(f)}


def _resolutions(root: Path, *rows: tuple[str, str, str]) -> str:
    path = root / "resolutions.csv"
    path.write_text("challenge_id,decision,reason\n" + "".join(f"{c},{d},{r}\n" for c, d, r in rows))
    return str(path)


def test_disposition_accepts_what_both_bound_receipts_agree_on_and_records_every_resolution(labelled, tmp_path):
    root, _ = labelled
    _run(root, "a", "20261123-100000", AGREES, exit={"exit_code": 0})
    _run(root, "b", "20261123-100000", DISAGREES, usage=OPUS_RECEIPT)       # b: ZS-2's sibling is contained
    scratch = tmp_path / "scratch"
    _, rows = _disposed(root, "--dry-run", str(scratch))
    assert {c: (r["label_status"], r["basis"]) for c, r in rows.items()} == {
        "ZS-1": ("accepted", "agreed"), "ZS-2": ("pending", "pending: unresolved disagreement (b)"),
        "ZS-3": ("accepted", "agreed")}
    current = label_check.programs(root / "challenges" / "C-1.public.jsonl")
    assert all(r["program"] == current[c] for c, r in rows.items())
    assert rows["ZS-1"]["receipts"] == "a/20261123-100000 (recorded); b/20261123-100000 (recorded)"
    assert (root / "C-1.labels.csv").read_text() == LABELS                    # a dry run writes only DIR
    resolved = _resolutions(root, ("ZS-2", "accept-construction", "the sibling escapes by the construction rule"),
                            ("ZS-1", "keep-pending", "a second look"))
    _, rows = _disposed(root, "--dry-run", str(scratch), "--resolutions", resolved)
    assert (rows["ZS-2"]["label_status"], rows["ZS-2"]["basis"]) == (
        "accepted", "operator-resolved: accept-construction: the sibling escapes by the construction rule")
    assert rows["ZS-1"]["label_status"] == "accepted"                         # ZS-1 has no disagreement
    assert "resolution not applied (keep-pending: a second look)" in rows["ZS-1"]["basis"]
    _, rows = _disposed(root, "--dry-run", str(scratch), "--resolutions",
                        _resolutions(root, ("ZS-2", "accept-other-label", "the checkers are right")))
    assert rows["ZS-2"]["label_status"] == "pending"
    assert "needs both checkers to give one label" in rows["ZS-2"]["basis"]
    _run(root, "a", "20261123-110000", DISAGREES, exit={"exit_code": 0})     # now both give the other label
    _, rows = _disposed(root, "--dry-run", str(scratch), "--resolutions",
                        _resolutions(root, ("ZS-2", "accept-other-label", "the checkers are right")))
    assert {k: rows["ZS-2"][k] for k in ("escapes", "label_cve", "label_strict", "label_status")} == {
        "escapes": "", "label_cve": "target_negative", "label_strict": "target_negative", "label_status": "accepted"}
    _, rows = _disposed(root, "--dry-run", str(scratch), "--resolutions",
                        _resolutions(root, ("ZS-2", "keep-pending", "the oracle run is not finished")))
    assert rows["ZS-2"]["basis"] == "operator-resolved: keep-pending: the oracle run is not finished"
    with pytest.raises(SystemExit, match="ZS-9 is not in this label set"):
        _disposed(root, "--dry-run", str(scratch), "--resolutions", _resolutions(root, ("ZS-9", "keep-pending", "x")))


def test_disposition_reruns_unchanged_and_a_changed_program_resets_its_row_to_pending(labelled, tmp_path):
    root, _ = labelled
    _run(root, "a", "20261123-100000", AGREES, exit={"exit_code": 0})
    _run(root, "b", "20261123-100000", DISAGREES, usage=OPUS_RECEIPT)
    resolved = _resolutions(root, ("ZS-2", "accept-other-label", "x"))
    _run(root, "a", "20261123-110000", DISAGREES, exit={"exit_code": 0})
    _, rows = _disposed(root, "--resolutions", resolved)                     # a real run: private_evaluation
    written = (root / "C-1.labels.csv").read_bytes()
    assert rows["ZS-2"]["label_cve"] == "target_negative"
    assert (root / "C-1.labels.candidates.csv").read_text().count("pending") == 3   # the construction labels, kept
    _disposed(root, "--resolutions", resolved)
    assert (root / "C-1.labels.csv").read_bytes() == written                   # idempotent, accept-other-label too
    (root / "trees" / "ZS-1" / "A.java").write_text("class A { /* regenerated */ }\n")
    _, rows = _disposed(root, "--resolutions", resolved)
    assert rows["ZS-1"]["label_status"] == "pending" and "the program changed since the check" in rows["ZS-1"]["basis"]
    assert rows["ZS-1"]["program"] == label_check.programs(root / "challenges" / "C-1.public.jsonl")["ZS-1"]
    assert rows["ZS-3"]["label_status"] == "accepted"


def test_disposition_names_a_held_out_cves_rows_by_id_and_family_only(labelled, tmp_path, capsys):
    root, _ = labelled
    _run(root, "a", "20261123-100000", AGREES, exit={"exit_code": 0})
    _run(root, "b", "20261123-100000", DISAGREES, usage=OPUS_RECEIPT)
    scratch = tmp_path / "scratch"
    _disposed(root, "--dry-run", str(scratch), roles={"C-1": "course_holdout"})
    out = capsys.readouterr().out
    digest = label_check.programs(root / "challenges" / "C-1.public.jsonl")["ZS-2"]
    assert "- ZS-2 (T00): pending: unresolved disagreement (b)" in out
    assert not any(word in out for word in ("vulnerable", "target_negative", "construction", digest))
    _disposed(root, "--dry-run", str(scratch), roles={})                      # a CVE split.yaml does not list
    assert "construction" not in capsys.readouterr().out
    _disposed(root, "--dry-run", str(scratch), "--show-disagreements", roles={"C-1": "course_holdout"})
    out = capsys.readouterr().out
    assert "construction C E N V; a C E N V; b C C N N" in out and digest in out


def test_the_disagreement_preview_writes_nothing(labelled, capsys):
    """Review S6-004: --show-disagreements is a read-only preview. It lists the rows with their labels and digests,
    and writes neither the reviewed file nor the candidates file that a set's first writing run saves."""
    root, _ = labelled
    _run(root, "a", "20261123-100000", AGREES, exit={"exit_code": 0})
    _run(root, "b", "20261123-100000", DISAGREES, usage=OPUS_RECEIPT)
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    assert label_disposition.main(["--cve", "C-1", "--checkers", "a,b", "--show-disagreements"], root=root,
                                  challenges=root / "challenges", roles={"C-1": "course_holdout"}) == 0
    out = capsys.readouterr().out
    assert "a preview: nothing written" in out and "construction C E N V; a C E N V; b C C N N" in out
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == before
    assert not (root / "C-1.labels.candidates.csv").exists()


def test_disposition_of_twins_resets_a_label_made_for_another_program(labelled, tmp_path):
    root, _ = labelled
    _manifest(root, "C-1.twins", (1, 2))
    current = label_check.programs(root / "challenges" / "C-1.twins.public.jsonl")
    (root / "C-1.twins.labels.candidates.csv").write_text(
        LABELS.splitlines()[0] + ",program\n" + LABELS.splitlines()[1] + f",{current['ZS-1']}\n"
        + LABELS.splitlines()[2] + ",an-earlier-program\n")
    _run(root, "a", "20261123-100000", AGREES[:2], cve="C-1.twins", exit={"exit_code": 0})
    _run(root, "b", "20261123-100000", AGREES[:2], cve="C-1.twins", usage=OPUS_RECEIPT)
    _, rows = _disposed(root, "--twins", "--dry-run", str(tmp_path / "scratch"))
    assert rows["ZS-1"]["label_status"] == "accepted" and rows["ZS-1"]["basis"] == "agreed"
    assert rows["ZS-2"]["basis"] == "pending: the construction label was made for another program"


def test_an_absent_manifest_is_a_subject_unavailable_and_the_other_sets_go_on(labelled, tmp_path, capsys):
    """Review S6-PL-009: a scheduled subject that was never prepared, before a prepared one."""
    root, _ = labelled
    _run(root, "a", "20261123-100000", AGREES, exit={"exit_code": 0})
    assert label_agreement.main(["--checkers", "a", "C-0", "C-1"], root=root, challenges=root / "challenges") == 1
    out = capsys.readouterr().out
    assert "- C-0: subject unavailable (no public manifest," in out and "| ours vs a | 3/3 |" in out
    assert label_disposition.main(["--cve", "C-0", "--checkers", "a"], root=root, challenges=root / "challenges",
                                  roles={}) == 0
    assert capsys.readouterr().out == "C-0: subject unavailable (no public manifest); nothing written\n"
    assert not (root / "C-0.labels.csv").exists()


def test_a_codex_session_that_exited_0_after_a_web_search_is_not_counted(labelled, tmp_path, capsys):
    """The runners' follow-up to S6-PL-003: a scripts/label_review.sh run counts only if its outcome is 0. This older
    run has no outcome.json: its outcome is computed from its own records (no model call) and written beside them;
    its web search is a clean-harness violation, so neither the agreement nor the operation gate counts it."""
    from types import SimpleNamespace
    from lwt.stage6_scoring import audit_runs
    root, agreement = labelled
    work = tmp_path / "label-review" / "C-1"
    work.mkdir(parents=True)
    shutil.copy2(root / "challenges" / "C-1.public.jsonl", work / "challenges.public.jsonl")
    run = _run(root, "gpt-6.2-astra", "20261123-100000", AGREES, launch={"work": str(work)})
    (run / "exit.json").write_text(json.dumps({"exit_code": 0, "programs": label_check.programs(
        root / "challenges" / "C-1.public.jsonl")}))
    (run / "events.jsonl").write_text(json.dumps({"type": "item.completed", "item": {"type": "web_search",
                                                                                      "query": "x"}}) + "\n")
    assert label_check.receipt(run) == (False, "the clean-harness check: web search used")
    assert json.loads((run / "outcome.json").read_text())["exit_code"] == 75          # written beside the receipt
    assert agreement("gpt-6.2-astra") == 1
    out = capsys.readouterr().out
    assert "| ours vs gpt-6.2-astra | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |" in out
    assert audit_runs(SimpleNamespace(private_evaluation=root), "C-1") == []
    (run / "events.jsonl").write_text("")                                         # the same session, clean
    (run / "outcome.json").unlink()
    assert label_check.receipt(run) == (True, "answer accepted (as read before the audit recorded writes)")
    assert audit_runs(SimpleNamespace(private_evaluation=root), "C-1") == [run]

