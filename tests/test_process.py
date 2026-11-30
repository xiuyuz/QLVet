"""Run-owned processes: timeouts, interruption, watchdog, workspace reads (handoff §17); the operator's stop
(review S5-008)."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from lwt.process import read_workspace_file, run_process

ENV = {"PATH": "/usr/bin:/bin"}


def _gone(pid: int) -> bool:
    """True once PID has exited (a zombie counts as exited). Only PIDs the test recorded are checked."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z"
    except OSError:
        return True


def _all_gone(pids: list[int], seconds: float = 10) -> bool:
    deadline = time.time() + seconds
    while not all(_gone(p) for p in pids) and time.time() < deadline:
        time.sleep(0.1)
    return all(_gone(p) for p in pids)


def _pids(tmp_path) -> list[int]:
    return [int(x) for f in sorted(tmp_path.glob("pid-*")) for x in f.read_text().split()]


def _run(tmp_path, cmd, **kw):
    return run_process(cmd, cwd=tmp_path, env=ENV, stdout_path=tmp_path / f"o-{uuid.uuid4().hex}",
                       stderr_path=tmp_path / f"e-{uuid.uuid4().hex}", **kw)


# Each background child records its PID in pid-N, so tests check only their own processes.
SLEEPER = "sleep 120 & echo $! > pid-{n}"
STUBBORN = ("python3 -c 'import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
            "open(\"pid-{n}\", \"w\").write(str(os.getpid())); time.sleep(120)' &")


@pytest.fixture()
def bystander():
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    yield proc
    proc.kill()
    proc.wait()


def test_timeout_kills_the_whole_run_and_nothing_else(tmp_path, bystander):
    res = _run(tmp_path, ["/bin/sh", "-c", f"{SLEEPER.format(n=1)}; {SLEEPER.format(n=2)}; wait"],
               timeout_s=1, grace_s=2)
    assert res.timed_out
    assert len(_pids(tmp_path)) == 2 and _all_gone(_pids(tmp_path))   # descendants included
    assert bystander.poll() is None


def test_interruption_also_tears_the_run_down(tmp_path, bystander, monkeypatch):
    real_wait = subprocess.Popen.wait

    def interrupted(self, timeout=None):
        if timeout is not None:                           # the run's polling wait; cleanup waits without a timeout
            time.sleep(0.5)
            raise KeyboardInterrupt
        return real_wait(self, timeout)

    monkeypatch.setattr(subprocess.Popen, "wait", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _run(tmp_path, ["/bin/sh", "-c", f"{SLEEPER.format(n=1)}; wait"], timeout_s=60, grace_s=2)
    monkeypatch.setattr(subprocess.Popen, "wait", real_wait)
    assert len(_pids(tmp_path)) == 1 and _all_gone(_pids(tmp_path))
    assert bystander.poll() is None


def test_descendants_are_stopped_after_the_leader_exits(tmp_path, bystander):
    res = _run(tmp_path, ["/bin/sh", "-c", f"{SLEEPER.format(n=1)}; exit 0"], timeout_s=30, grace_s=2)
    assert res.returncode == 0 and not res.timed_out
    assert len(_pids(tmp_path)) == 1 and _all_gone(_pids(tmp_path), seconds=1)
    assert bystander.poll() is None


def test_a_member_ignoring_sigterm_is_killed_after_the_grace_period(tmp_path):
    start = time.monotonic()
    res = _run(tmp_path, ["/bin/sh", "-c", f"{STUBBORN.format(n=1)} sleep 1; exit 0"], timeout_s=30, grace_s=1)
    assert res.returncode == 0
    assert len(_pids(tmp_path)) == 1 and _all_gone(_pids(tmp_path), seconds=1)
    assert time.monotonic() - start < 10


def test_watchdog_stops_the_run(tmp_path):
    res = _run(tmp_path, ["/bin/sh", "-c", "echo first; echo STOP-ME; sleep 60; echo never"], timeout_s=30,
               on_stdout_line=lambda line: "stop requested" if b"STOP-ME" in line else None)
    assert res.stopped_by == "stop requested" and not res.timed_out


def test_workspace_reads_stay_inside_the_workspace(tmp_path):
    ws = tmp_path / "work"
    ws.mkdir()
    (tmp_path / "outside.txt").write_text("secret")
    (ws / "query.ql").write_text("select 1")
    (ws / "link.ql").symlink_to(tmp_path / "outside.txt")
    assert read_workspace_file(ws, "query.ql") == b"select 1"
    assert read_workspace_file(ws, str(ws / "query.ql")) == b"select 1"   # absolute paths inside are fine
    for bad in ("link.ql", "../outside.txt", str(tmp_path / "outside.txt"), "missing.ql"):
        with pytest.raises(ValueError):
            read_workspace_file(ws, bad)


def test_strays_inside_a_workspace_are_stopped_by_group_and_others_are_not(tmp_path):
    """A command in its own session (as Codex's sandbox runs it) outlives its window unless stopped."""
    import subprocess
    from lwt.process import stop_strays
    ws, other = tmp_path / "ws", tmp_path / "other"
    (ws / "sub").mkdir(parents=True)
    other.mkdir()
    stray = subprocess.Popen(["sleep", "30"], cwd=ws / "sub", start_new_session=True)
    bystander = subprocess.Popen(["sleep", "30"], cwd=other, start_new_session=True)
    try:
        assert stop_strays(ws) == [stray.pid]
        assert stray.wait(timeout=10) is not None
        assert bystander.poll() is None
    finally:
        bystander.kill()
        bystander.wait()


def test_cve_lock_is_exclusive_and_inherited_by_subprocesses(tmp_path):   # D-047; STAGE5_DESIGN §10.2
    from lwt.process import CVE_LOCK_ENV, cve_lock
    child = ("import sys, time; from pathlib import Path; from lwt.process import cve_lock\n"
             "print('asking', flush=True)\n"
             "with cve_lock(sys.argv[1], Path(sys.argv[2])): print(time.time(), flush=True)\n")
    env = {k: v for k, v in os.environ.items() if k != CVE_LOCK_ENV}
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")

    def start(cve, inherited=None):
        return subprocess.Popen([sys.executable, "-c", child, cve, str(tmp_path)], env={**env, **(inherited or {})},
                                stdout=subprocess.PIPE, text=True)

    with cve_lock("CVE-2018-1002200", tmp_path) as held:
        waiting = start("CVE-2018-1002200")                  # any other process waits for the lock
        assert waiting.stdout.readline() == "asking\n"
        child_of_holder = start("CVE-2018-1002200", held)    # a child of the holder holds it already
        other_subject = start("CVE-2018-1002202")            # another subject's lock is free
        for proc in (child_of_holder, other_subject):
            assert len(proc.communicate(timeout=30)[0].split()) == 2
        time.sleep(0.5)
        released = time.time()
    assert float(waiting.communicate(timeout=30)[0]) >= released
    assert (tmp_path / "cache" / "locks" / "CVE-2018-1002200.lock").exists()


# -- the operator's stop (review S5-008) ------------------------------------------------------------------------------

# The reviewer's stop_group hierarchy, run by the pilot's own code. The pilot holds a CVE lock and runs a unit's steps
# (memory_run._steps) in a worker thread, as its workers do, or in its main thread, as `memory_run target` does and
# as the reviewer's probe did. Its synthesis step, the adapter, runs a window in a session of its own (run_process)
# from a worker thread, as qlcoder_adapter does through asyncio.to_thread. Both call stop_on_signals, as their command
# lines do. Each writes nothing outside ROOT.
PILOT = """
import os, subprocess, sys, threading
from pathlib import Path
from lwt import memory_run
from lwt.config import REPO_ROOT, LwtPaths
from lwt.process import cve_lock, stop_on_signals
stop_on_signals()
root, child, where = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
(root / "runs").mkdir(exist_ok=True)

def unit():
    with cve_lock("CVE-probe", root) as held:
        memory_run._steps("t-probe", {"synthesis": [sys.executable, str(root / "adapter.py"), str(root), child],
                                      "evaluate": [sys.executable, "-c", "open('evaluated', 'w')"]},
                          paths=LwtPaths(repo=REPO_ROOT, data=root), env={**os.environ, **held}, run=subprocess.run,
                          mode="w")

if where == "thread":
    worker = threading.Thread(target=unit)
    worker.start()
    worker.join()
else:
    unit()
"""
ADAPTER = """
import asyncio, os, sys
from pathlib import Path
from lwt.process import run_process, stop_on_signals
stop_on_signals()
root = Path(sys.argv[1])
asyncio.run(asyncio.to_thread(run_process, [sys.executable, str(root / "child.py"), sys.argv[2]], cwd=root,
                              env=os.environ, timeout_s=120, stdout_path=root / "out", stderr_path=root / "err",
                              grace_s=2))
"""
CHILD = """
import os, signal, sys, time
from pathlib import Path
Path("child.pid").write_text(str(os.getpid()))
term = []
if sys.argv[1] == "slow":        # goes on working for 0.5 s after SIGTERM, as a CLI shutting down may
    signal.signal(signal.SIGTERM, lambda *_: term.append(time.monotonic()))
else:                            # stubborn: ignores SIGTERM, so it is killed after the adapter's grace period
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
while not term or time.monotonic() - term[0] < 0.5:
    Path("heartbeat").write_text(str(time.monotonic()))
    time.sleep(0.02)
"""


def _lock_free(path: Path) -> bool:
    import fcntl
    with path.open("a") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False


@pytest.mark.parametrize("sig, child, where", [(signal.SIGTERM, "slow", "thread"), (signal.SIGTERM, "slow", "main"),
                                               (signal.SIGTERM, "stubborn", "thread"), (signal.SIGINT, "slow", "main"),
                                               (signal.SIGHUP, "slow", "thread")])   # a closed terminal (D-057)
def test_stopping_the_pilot_releases_a_cve_lock_only_after_the_work_under_it(tmp_path, sig, child, where):
    """Review S5-008. The operator signals the pilot's whole process group; the window, in a session of its own, gets
    nothing. The lock is never free while the window runs: the adapter stops the window's group and waits for it, the
    pilot waits for the adapter, and only then gives the lock back. No later step (evaluate) starts. On the round-2
    code the pilot died at once: the lock was free while the window went on writing its heartbeat."""
    from lwt.process import CVE_LOCK_ENV
    for name, text in (("pilot.py", PILOT), ("adapter.py", ADAPTER), ("child.py", CHILD)):
        (tmp_path / name).write_text(text)
    env = {k: v for k, v in os.environ.items() if k != CVE_LOCK_ENV}
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    lock, pid_file = tmp_path / "cache" / "locks" / "CVE-probe.lock", tmp_path / "child.pid"
    with open(tmp_path / "pilot.log", "w") as log:
        pilot = subprocess.Popen([sys.executable, str(tmp_path / "pilot.py"), str(tmp_path), child, where],
                                 cwd=tmp_path, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    window = None
    try:
        deadline = time.monotonic() + 60
        while not (pid_file.exists() and pid_file.read_text()) and time.monotonic() < deadline:
            assert pilot.poll() is None, (tmp_path / "pilot.log").read_text()
            time.sleep(0.05)
        window = int(pid_file.read_text())
        assert os.getpgid(window) != pilot.pid and not _lock_free(lock)   # its own session; the lock is held
        os.killpg(pilot.pid, sig)                                          # the pilot's group, as D-055 prescribed
        freed_while_running = []
        deadline = time.monotonic() + 30
        while pilot.poll() is None and time.monotonic() < deadline:
            if _lock_free(lock) and not _gone(window):
                freed_while_running.append(time.monotonic())
            time.sleep(0.02)
        assert pilot.poll() is not None, "the pilot did not stop"
        if _lock_free(lock) and not _gone(window):                         # and once the pilot has exited
            freed_while_running.append(time.monotonic())
        assert not freed_while_running, "the CVE lock was free while the window ran"
        assert _gone(window) and _lock_free(lock)
        beat = (tmp_path / "heartbeat").read_text()
        time.sleep(0.3)
        assert (tmp_path / "heartbeat").read_text() == beat                # the window stopped working
        assert not (tmp_path / "evaluated").exists()                       # no step after the stop
        assert "stopped before its evaluate step" in (tmp_path / "pilot.log").read_text()
    finally:                                                               # only the groups this test started
        for pgid in (window, pilot.pid):
            if pgid:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        pilot.wait()


def test_after_the_operators_stop_nothing_starts_and_a_running_group_is_stopped_first(tmp_path, operator_stop):
    """Review S5-008, in one process: STOP set from another thread (as the signal handler does) stops a running
    command's whole group, which is gone before Stopped is raised; then no command starts and no CVE lock is
    taken."""
    import threading
    from lwt.process import Stopped, cve_lock
    timer = threading.Timer(0.5, operator_stop.set)
    timer.start()
    start = time.monotonic()
    try:
        with pytest.raises(Stopped, match="its process group is gone"):
            _run(tmp_path, ["/bin/sh", "-c", f"{SLEEPER.format(n=1)}; wait"], timeout_s=60, grace_s=2)
    finally:                  # a failure before it fires must not set STOP after the fixture has cleared it
        timer.cancel()
    assert time.monotonic() - start < 10
    assert len(_pids(tmp_path)) == 1 and _all_gone(_pids(tmp_path), seconds=0)     # gone before Stopped
    with pytest.raises(Stopped, match="before sh started"):
        _run(tmp_path, ["/bin/sh", "-c", "echo > started"], timeout_s=10)
    with pytest.raises(Stopped, match="waiting for CVE-2018-1002200's lock"):
        with cve_lock("CVE-2018-1002200", tmp_path):
            pass
    assert not (tmp_path / "started").exists()


# A command waiting for a CVE lock, as `memory_run build`, `table`, `target` or `evaluate` does when another process
# (a replication run, the pilot) holds it. It calls stop_on_signals, as their command lines do.
WAITER = """
import sys
from pathlib import Path
from lwt.process import Stopped, cve_lock, stop_on_signals
stop_on_signals()
print("asking", flush=True)
try:
    with cve_lock("CVE-probe", Path(sys.argv[1])):
        print("got the lock", flush=True)
except Stopped as e:
    sys.exit(f"stopped: {e}")
"""


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGINT])
def test_the_operators_stop_ends_a_wait_for_a_cve_lock(tmp_path, sig):
    """Verification of S5-008. A waiter holds no work, so the operator's stop ends its wait at once, however long
    the holder keeps the lock (a replication run: hours). With the round-2 fix it waited until the holder let go:
    the handler raises nothing, so its blocking flock was retried (PEP 475). The handler's notice reaches stderr."""
    import fcntl
    from lwt.process import CVE_LOCK_ENV
    (tmp_path / "waiter.py").write_text(WAITER)
    env = {k: v for k, v in os.environ.items() if k != CVE_LOCK_ENV}
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    lock = tmp_path / "cache" / "locks" / "CVE-probe.lock"
    lock.parent.mkdir(parents=True)
    with lock.open("a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)                  # the holder, for the whole test
        waiter = subprocess.Popen([sys.executable, str(tmp_path / "waiter.py"), str(tmp_path)], env=env, text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            assert waiter.stdout.readline() == "asking\n"
            time.sleep(0.5)
            assert waiter.poll() is None                  # waiting for the lock
            start = time.monotonic()
            os.kill(waiter.pid, sig)
            out, err = waiter.communicate(timeout=10)
            assert time.monotonic() - start < 3, "the stop did not end the wait"
            assert waiter.returncode == 1 and out == "" and not _lock_free(lock)
            assert f"lwt: {sig.name}: stopping" in err
            assert err.rstrip().endswith("stopped: stopped while waiting for CVE-probe's lock")
        finally:                                          # only the group this test started
            if waiter.poll() is None:
                os.killpg(waiter.pid, signal.SIGKILL)
            waiter.wait()


def test_a_hangup_stays_ignored_under_nohup():   # D-057
    probe = ("import signal; signal.signal(signal.SIGHUP, signal.SIG_IGN)\n"
             "from lwt.process import stop_on_signals; stop_on_signals()\n"
             "print(signal.getsignal(signal.SIGHUP) is signal.SIG_IGN,\n"
             "      callable(signal.getsignal(signal.SIGTERM)), callable(signal.getsignal(signal.SIGINT)))")
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    out = subprocess.run([sys.executable, "-c", probe], env=env, capture_output=True, text=True, timeout=60)
    assert out.stdout.split() == ["True", "True", "True"], out.stderr
