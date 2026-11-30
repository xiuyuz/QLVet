"""The `codeql` wrapper for upstream QLCoder's own calls (review S2-003)."""

from __future__ import annotations

import fcntl
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from lwt.codeql_wrapper import with_resources

WRAPPER = Path(__file__).resolve().parents[1] / "src" / "lwt" / "codeql_wrapper.py"


def test_resource_flags_go_right_after_the_subcommand():
    assert with_resources(["query", "run", "--database", "db", "--", "q.ql"], 2, 512) == [
        "query", "run", "--threads=2", "--ram=512", "--database", "db", "--", "q.ql"]
    assert with_resources(["database", "cleanup", "--cache-cleanup=clear", "db"], 2, 512) == [
        "database", "cleanup", "--cache-cleanup=clear", "db"]


def _fake_codeql(tmp_path: Path, timeout_s: float = 60) -> Path:
    fake = tmp_path / "codeql"
    # Like the real launcher, the "JVM" is a child of the script, not exec'd.
    fake.write_text(f'#!/bin/sh\necho "$@" > {tmp_path}/args\ncase "$1" in bqrs) exit 0;; esac\n'
                    f'sleep 30 &\necho $! > {tmp_path}/child\nwait\n')
    fake.chmod(0o755)
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"codeql": str(fake), "lock": str(tmp_path / "codeql.lock"), "home": str(tmp_path),
                               "threads": 2, "ram_mb": 512, "timeout_s": timeout_s}))
    return cfg


def _alive(pid: int) -> bool:
    try:
        return Path(f"/proc/{pid}/stat").read_text().split(")")[-1].split()[0] != "Z"
    except FileNotFoundError:
        return False


def _gone(pid: int, within_s: float = 10) -> bool:
    deadline = time.time() + within_s
    while _alive(pid) and time.time() < deadline:
        time.sleep(0.1)
    return not _alive(pid)


def _wait_for(path: Path, within_s: float = 10) -> None:
    deadline = time.time() + within_s
    while not (path.exists() and path.read_text().strip()) and time.time() < deadline:
        time.sleep(0.05)


def test_a_caller_timeout_kills_the_whole_job_and_only_then_frees_the_lock(tmp_path):
    cfg = _fake_codeql(tmp_path)
    with pytest.raises(subprocess.TimeoutExpired):     # what upstream's subprocess.run(timeout=...) does
        subprocess.run([sys.executable, "-I", str(WRAPPER), str(cfg), "query", "run", "--database", "db", "--", "q.ql"],
                       timeout=3)
    _wait_for(tmp_path / "child")
    assert _gone(int((tmp_path / "child").read_text()))
    deadline = time.time() + 10
    with open(tmp_path / "codeql.lock") as f:
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                assert time.time() < deadline, "lock still held after the job was killed"
                time.sleep(0.1)
    assert (tmp_path / "args").read_text().split() == [
        "query", "run", "--threads=2", "--ram=512", "--database", "db", "--", "q.ql"]


def test_the_wrapper_enforces_its_own_timeout(tmp_path):
    cfg = _fake_codeql(tmp_path, timeout_s=1)
    r = subprocess.run([sys.executable, "-I", str(WRAPPER), str(cfg), "database", "analyze", "db", "q.ql"],
                       capture_output=True, text=True, timeout=30)
    assert r.returncode == 124 and "timed out" in r.stderr
    _wait_for(tmp_path / "child")
    assert _gone(int((tmp_path / "child").read_text()))


def test_decoding_results_skips_the_lock_and_the_flags(tmp_path):
    cfg = _fake_codeql(tmp_path)
    with open(tmp_path / "codeql.lock", "a") as held:   # another job holds the lock
        fcntl.flock(held, fcntl.LOCK_EX)
        r = subprocess.run([sys.executable, "-I", str(WRAPPER), str(cfg), "bqrs", "decode", "x.bqrs"], timeout=20)
    assert r.returncode == 0
    assert (tmp_path / "args").read_text().split() == ["bqrs", "decode", "x.bqrs"]


def test_a_second_slot_lets_a_job_run_while_another_holds_the_first(tmp_path):
    cfg = _fake_codeql(tmp_path, timeout_s=2)
    cfg.write_text(json.dumps({**json.loads(cfg.read_text()), "slots": 2}))
    with open(tmp_path / "codeql.lock", "a") as held:   # another job holds slot 0
        fcntl.flock(held, fcntl.LOCK_EX)
        r = subprocess.run([sys.executable, "-I", str(WRAPPER), str(cfg), "database", "analyze", "db", "q.ql"],
                           capture_output=True, text=True, timeout=20)
    # It ran on slot 1 (and hit its 2 s timeout) instead of waiting for slot 0.
    assert r.returncode == 124 and (tmp_path / "args").exists()


def test_each_slot_holding_call_logs_its_wait_and_run_time(tmp_path):
    cfg = _fake_codeql(tmp_path, timeout_s=2)
    subprocess.run([sys.executable, "-I", str(WRAPPER), str(cfg), "database", "analyze", "db", "q.ql"],
                   capture_output=True, timeout=20)
    subprocess.run([sys.executable, "-I", str(WRAPPER), str(cfg), "bqrs", "decode", "x.bqrs"], timeout=20)
    events = [json.loads(line) for line in (tmp_path / "codeql-calls.jsonl").read_text().splitlines()]
    assert [(e["event"], e["cmd"]) for e in events] == [("start", "database analyze"), ("end", "database analyze")]
    assert events[0]["wait_s"] < 1 and events[1]["rc"] == 124 and events[1]["run_s"] >= 2
