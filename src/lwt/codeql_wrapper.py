"""`codeql` as upstream QLCoder's own calls see it (D-030; review S2-003).

The adapter puts a launcher for this file first on the run's PATH. Each call

- holds one of the machine-wide CodeQL slots, except for commands that
  evaluate nothing (bqrs, version, resolve), so at most
  `execution.max_codeql_concurrency` CodeQL jobs run at once (D-018, D-039);
- gets explicit ``--threads``/``--ram`` (AGENTS.md rule 2), low priority and a
  timeout;
- runs with a run-private HOME, so CodeQL's caches never reach ``~/.codeql``;
- logs each slot-holding call's wait for a slot and its run time to
  ``codeql-calls.jsonl`` beside the config. Upstream's 300 s limits count the
  wait, so a call that waited or ran long can cost QLCoder an evaluation
  (D-031, D-039). A start with no end means the caller killed the call;
- never outlives its caller. Upstream's subprocess timeouts kill only this
  wrapper, and the `codeql` launcher runs Java as a child, so CodeQL runs in
  its own process group with a guard process. The guard waits for the wrapper
  to go (its stdin closes), kills the group, and holds a copy of the slot's
  lock until then, so a slot is never free while its job still runs.

    python -I codeql_wrapper.py CONFIG.json ARGS...      (stdlib only)
"""

from __future__ import annotations

import fcntl
import json
import os
import signal
import subprocess
import sys
import time

NO_LOCK = ("bqrs", "version", "resolve")
RESOURCE_COMMANDS = (("query", "run"), ("query", "compile"), ("database", "analyze"),
                     ("database", "run-queries"), ("database", "create"))


def hold_slot(lock_path: str, slots: int = 1, pause=time.sleep):
    """Open and lock one of `slots` lock files (`lock_path`, then `lock_path.1` ...), waiting until one is free.

    The caller keeps the returned file open while its job runs. flock needs no write access, so a read-only
    view of the cache (a reviewer's sandbox) still locks. With more than one slot, PAUSE(0.5) is the wait between
    rounds of tries: lwt.codeql_runner passes one that the operator's stop ends (lwt.process.pause; review S5-008).
    """
    mode = "a" if os.access(os.path.dirname(lock_path), os.W_OK) else "r"
    names = [lock_path] + [f"{lock_path}.{i}" for i in range(1, slots)]
    while True:
        for name in names:
            f = open(name, mode)
            try:
                fcntl.flock(f, fcntl.LOCK_EX | (fcntl.LOCK_NB if slots > 1 else 0))
                return f
            except BlockingIOError:
                f.close()
        pause(0.5)


def log_call(cfg_path: str, event: dict) -> None:
    try:   # an agent's own sandboxed calls may not be able to write here
        with open(os.path.join(os.path.dirname(os.path.abspath(cfg_path)), "codeql-calls.jsonl"), "a") as f:
            f.write(json.dumps({"pid": os.getpid(), "t": round(time.time(), 1), **event}) + "\n")
    except OSError:
        pass


def with_resources(args: list[str], threads: int, ram_mb: int) -> list[str]:
    """Resource flags right after the subcommand (upstream puts `--` before the query path)."""
    if tuple(args[:2]) in RESOURCE_COMMANDS:
        return [*args[:2], f"--threads={threads}", f"--ram={ram_mb}", *args[2:]]
    return list(args)


def guard(pgid: int) -> int:
    sys.stdin.buffer.read()                      # EOF: the wrapper finished or was killed
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    return 0


def main(argv: list[str]) -> int:
    if argv[0] == "--guard":
        return guard(int(argv[1]))
    cfg = json.loads(open(argv[0]).read())
    args, env = argv[1:], {**os.environ, "HOME": cfg["home"]}
    if not args or args[0] in NO_LOCK:
        os.execve(cfg["codeql"], [cfg["codeql"], *args], env)
    t0 = time.time()
    with hold_slot(cfg["lock"], cfg.get("slots", 1)) as lock:
        waited = time.time() - t0
        log_call(argv[0], {"event": "start", "cmd": " ".join(args[:2]), "wait_s": round(waited, 1)})
        job = subprocess.Popen(["nice", "-n", "10", cfg["codeql"], *with_resources(args, cfg["threads"], cfg["ram_mb"])],
                               env=env, start_new_session=True)
        r, w = os.pipe()
        subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "--guard", str(job.pid)], stdin=r,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, pass_fds=(lock.fileno(),),
                         start_new_session=True)
        os.close(r)
        rc = 124
        try:
            rc = job.wait(timeout=cfg["timeout_s"])
        except subprocess.TimeoutExpired:
            print(f"codeql wrapper: timed out after {cfg['timeout_s']} s", file=sys.stderr)
        finally:
            os.close(w)                          # the guard now kills whatever is left of the job
            log_call(argv[0], {"event": "end", "cmd": " ".join(args[:2]), "rc": rc,
                               "run_s": round(time.time() - t0 - waited, 1)})
        return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
