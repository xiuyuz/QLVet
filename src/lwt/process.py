"""Run-owned subprocesses: timeouts, a line watchdog, process-group cleanup; the operator's stop; the per-CVE lock.

Every process a run starts gets its own process group, so stopping a run
(timeout, watchdog, Ctrl-C, any exception) terminates exactly that run's
processes and nothing else on the machine.

The operator's stop (review S5-008). A command line that holds a CVE lock or
runs under one (`lwt.memory_run`, `lwt.qlcoder_adapter`) calls
`stop_on_signals`. SIGTERM or SIGINT then only sets STOP. Every process of the
command's tree stops its own process groups and waits for them, and a parent
waits for its children: nothing is killed from a signal handler. So a CVE lock
is released only after the work under it has stopped. A process that is still
waiting for a lock or a CodeQL slot holds no work, so the stop ends its wait at
once (`lock_unless_stopped`, `pause`).
"""

from __future__ import annotations

import fcntl
import os
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

CVE_LOCK_ENV = "LWT_CVE_LOCK"           # names the CVE whose lock a parent process holds
STOP = threading.Event()                # the operator's stop: set by SIGTERM or SIGINT (`stop_on_signals`)
POLL_S = 0.2                            # how often a waiting run_process, or a lock waiter, looks at STOP


class Stopped(BaseException):
    """The operator stopped this process (STOP). Raised where run-owned work would start or go on, once the process
    groups it started are gone. It is no Exception, so a handler that records a failed window or step as a result
    never takes a stop for one."""


def stop_on_signals() -> None:
    """Make SIGTERM and SIGINT the operator's stop for this process (review S5-008), and SIGHUP too unless it is
    ignored (nohup): a closed terminal then stops a foreground pilot cleanly instead of killing it (D-057). The
    handler only sets STOP:
    - `run_process`, in whatever thread it waits, then stops its process group (`kill_group`) and raises Stopped;
    - no new run-owned process starts (`run_process`);
    - a wait for a lock (a CVE lock, the CodeQL runner's key locks) or for a CodeQL slot ends with Stopped
      (`lock_unless_stopped`, `pause`): the waiter holds no work, so it leaves at once;
    - a parent waiting for a child (`subprocess.run`) goes on waiting until the child has stopped its own groups and
      exited, since nothing is raised or killed here.
    Repeated signals change nothing. Only command-line entry points call it, never a library call."""
    def handler(signum: int, frame) -> None:
        if not STOP.is_set():
            STOP.set()
            try:    # os.write: a print could re-enter a sys.stderr write that the main thread is in (RuntimeError)
                os.write(2, f"lwt: {signal.Signals(signum).name}: stopping; waiting for this process's run-owned "
                            "processes\n".encode())
            except OSError:
                pass
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        if sig != signal.SIGHUP or signal.getsignal(sig) is not signal.SIG_IGN:
            signal.signal(sig, handler)


def pause(seconds: float, what: str) -> None:
    """A waiter's sleep between tries for WHAT, which the operator's stop ends (Stopped; review S5-008). time.sleep,
    not STOP.wait: the handler sets STOP in the main thread, and a STOP.wait there holds STOP's own lock for a
    moment, so a signal landing then would deadlock."""
    if STOP.is_set():
        raise Stopped(f"stopped while waiting for {what}")
    time.sleep(seconds)


def lock_unless_stopped(f, what: str) -> None:
    """An exclusive flock on the open file F, tried every POLL_S until it is free or the operator stops this process
    (Stopped). A blocking flock would not end on a stop: the handler raises nothing, so the call is retried (PEP 475)
    until the holder lets go, and a replication run holds its CVE lock for hours. A lock obtained after the stop is
    not kept: Stopped is raised, and the caller closes F, which releases it."""
    while True:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pause(POLL_S, what)
            continue
        if STOP.is_set():
            raise Stopped(f"stopped while waiting for {what}")
        return


@dataclass(frozen=True)
class ProcResult:
    returncode: int | None
    timed_out: bool
    stopped_by: str | None
    duration_s: float


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False


def kill_group(proc: subprocess.Popen, grace_s: float = 5.0) -> None:
    """Stop the run's whole process group: SIGTERM, a grace period for every member, then SIGKILL.

    The group is signalled even after its leader has exited, so descendants
    that outlive the leader are stopped too (review S0-005).
    """
    pgid = proc.pid                       # start_new_session: the leader's pid is the group id
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError:            # the group is already empty
        proc.poll()
        return
    deadline = time.monotonic() + grace_s
    while time.monotonic() < deadline:
        proc.poll()                       # reap the leader as soon as it exits
        if not _group_alive(pgid):
            return
        time.sleep(0.05)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()
    deadline = time.monotonic() + grace_s     # members other than the leader: until the kernel has reaped them
    while _group_alive(pgid) and time.monotonic() < deadline:
        time.sleep(0.05)


def run_process(cmd: Sequence[str], *, cwd: Path, env: Mapping[str, str], timeout_s: float,
                stdout_path: Path, stderr_path: Path, stdin_data: bytes | None = None,
                on_stdout_line: Callable[[bytes], str | None] | None = None,
                grace_s: float = 5.0) -> ProcResult:
    """Run CMD in its own process group, streaming stdout to a file.

    ``on_stdout_line`` may return a reason string to stop the run early, for
    example a clean-harness violation or a token cap.

    After the operator's stop (STOP) nothing starts, and a running CMD's group
    is stopped (`kill_group`) before Stopped is raised (review S5-008).
    """
    if STOP.is_set():
        raise Stopped(f"stopped before {Path(cmd[0]).name} started")
    start = time.monotonic()
    stopped: list[str] = []
    with open(stdout_path, "wb") as out, open(stderr_path, "wb") as err:
        proc = subprocess.Popen(list(cmd), cwd=cwd, env=dict(env), stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=err, start_new_session=True)

        def feed() -> None:
            try:
                if stdin_data:
                    proc.stdin.write(stdin_data)
                proc.stdin.close()
            except OSError:
                pass

        def drain() -> None:
            for line in proc.stdout:
                out.write(line)
                out.flush()
                if on_stdout_line is not None and not stopped:
                    reason = on_stdout_line(line)
                    if reason:
                        stopped.append(reason)
                        kill_group(proc, grace_s)

        feeder = threading.Thread(target=feed, daemon=True)
        reader = threading.Thread(target=drain, daemon=True)
        timed_out = operator_stop = False
        try:
            feeder.start()
            reader.start()
            deadline = start + timeout_s
            while True:                   # the wait, looking at STOP, which may be set in another thread
                try:
                    proc.wait(timeout=max(0.0, min(POLL_S, deadline - time.monotonic())))
                    break
                except subprocess.TimeoutExpired:
                    if STOP.is_set():
                        operator_stop = True
                        break
                    if time.monotonic() >= deadline:
                        timed_out = True
                        break
        finally:
            kill_group(proc, grace_s)     # also when the leader exited normally: descendants may remain
            reader.join(grace_s + 5)
    if operator_stop:
        raise Stopped(f"{Path(cmd[0]).name} stopped; its process group is gone")
    return ProcResult(proc.returncode, timed_out, stopped[0] if stopped else None,
                      round(time.monotonic() - start, 3))


def stop_strays(root: Path, grace_s: float = 5.0) -> list[int]:
    """Stop the process groups of our processes still running inside ROOT; return their ids.

    Codex runs each command in a session of its own (codex-linux-sandbox),
    outside the group kill_group stops, so a hung command can outlive its
    window or review session. Two reviewer probes did, for hours. A process is
    ours to stop if it is the operator's and its working directory is inside
    ROOT: the run's own workspace, never matched by name.
    """
    root, groups = Path(root).resolve(), set()
    for d in Path("/proc").iterdir():
        try:
            if not d.name.isdigit() or d.stat().st_uid != os.getuid():
                continue
            cwd = Path(os.readlink(d / "cwd"))
            if cwd == root or root in cwd.parents:
                groups.add(os.getpgid(int(d.name)))
        except OSError:                   # gone, or not ours to inspect
            continue
    groups.discard(os.getpgrp())          # never this process's own group
    for pgid in groups:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    deadline = time.monotonic() + grace_s
    while any(_group_alive(g) for g in groups) and time.monotonic() < deadline:
        time.sleep(0.05)
    for pgid in groups:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    return sorted(groups)


def read_workspace_file(workspace: Path, path: str, max_bytes: int = 1_000_000) -> bytes:
    """Read a file an agent produced. It must resolve inside its workspace."""
    root = Path(workspace).resolve()
    target = (root / path).resolve()   # an absolute `path` replaces `root`
    if not target.is_relative_to(root) or not target.is_file():
        raise ValueError(f"{path!r} is not a file inside the workspace {root}")
    data = target.read_bytes()
    if len(data) > max_bytes:
        raise ValueError(f"{path!r} exceeds {max_bytes} bytes")
    return data


@contextmanager
def cve_lock(cve: str, data_root: Path) -> Iterator[dict[str, str]]:
    """Hold CVE's lock, an flock on DATA_ROOT/cache/locks/<CVE>.lock, while a command uses the subject's
    databases: runs share the cached databases, and upstream cleans them in place (D-041, D-047).

    Yields the environment a subprocess needs to inherit the lock. A process whose environment already names
    CVE runs under a parent that holds it, so it does not wait for it again. The operator's stop ends a wait for
    the lock, and a lock obtained after the stop is given back at once (Stopped): no locked work starts after a
    stop (review S5-008).
    """
    if os.environ.get(CVE_LOCK_ENV) == cve:
        yield {CVE_LOCK_ENV: cve}
        return
    path = data_root / "cache" / "locks" / f"{cve}.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as f:           # closing the file releases the lock
        lock_unless_stopped(f, f"{cve}'s lock")
        yield {CVE_LOCK_ENV: cve}


if __name__ == "__main__":             # python -m lwt.process stop-strays DIR (after a review session)
    import sys
    if sys.argv[1:2] == ["stop-strays"]:
        print(f"stopped process groups: {stop_strays(Path(sys.argv[2]))}")
