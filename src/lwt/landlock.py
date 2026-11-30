"""Confine a command's filesystem access with Linux Landlock, then exec it.

    python -m lwt.landlock [--cwd DIR] [--log FILE] --ro DIR ... --rw DIR ... -- COMMAND [ARGS...]

The command and everything it starts can read only the system directories
and the ``--ro`` paths, and write only the ``--rw`` paths. Used for the MCP
servers agents talk to (review S1-002): they run on the host, outside the
CLI's own confinement, so without this an agent could ask them to read
another run's files. Network access is left alone. Requires Landlock (Linux
5.13+); fails closed if it is unavailable.
"""

from __future__ import annotations

import argparse
import ctypes
import os
import sys
from pathlib import Path

_SYS_CREATE_RULESET, _SYS_ADD_RULE, _SYS_RESTRICT_SELF = 444, 445, 446   # x86_64 and aarch64 share these
_CREATE_RULESET_VERSION = 1
_RULE_PATH_BENEATH = 1
_PR_SET_NO_NEW_PRIVS = 38

# Filesystem access rights by ABI version (linux/landlock.h).
EXECUTE, WRITE_FILE, READ_FILE, READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
_ABI1_ALL = (1 << 13) - 1                  # execute .. make_sym
_REFER, _TRUNCATE = 1 << 13, 1 << 14       # ABI 2, ABI 3
_FILE_RIGHTS = EXECUTE | WRITE_FILE | READ_FILE | _TRUNCATE
READ_ONLY = EXECUTE | READ_FILE | READ_DIR

SYSTEM_READ = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/sys")
SYSTEM_WRITE = ("/dev",)                   # /dev/null, /dev/shm, ...

_libc = ctypes.CDLL(None, use_errno=True)


class _RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class _PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def abi_version() -> int:
    v = _libc.syscall(_SYS_CREATE_RULESET, None, 0, _CREATE_RULESET_VERSION)
    return v if v > 0 else 0


def _check(ret: int, what: str) -> int:
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"landlock {what}: {os.strerror(err)}")
    return ret


def restrict(read: list[str | Path], write: list[str | Path]) -> None:
    """Restrict this process (and its future children) to the given paths."""
    abi = abi_version()
    if abi < 1:
        raise OSError("Landlock is not available on this kernel")
    handled = _ABI1_ALL | (_REFER if abi >= 2 else 0) | (_TRUNCATE if abi >= 3 else 0)
    attr = _RulesetAttr(handled)
    fd = _check(_libc.syscall(_SYS_CREATE_RULESET, ctypes.byref(attr), ctypes.sizeof(attr), 0), "create_ruleset")
    try:
        rules = [(p, READ_ONLY) for p in (*SYSTEM_READ, *read)] + [(p, handled) for p in (*SYSTEM_WRITE, *write)]
        for path, access in rules:
            if not os.path.exists(path):
                continue
            pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                allowed = access & handled & (_FILE_RIGHTS if not os.path.isdir(path) else ~0)
                rule = _PathBeneathAttr(allowed, pfd)
                _check(_libc.syscall(_SYS_ADD_RULE, fd, _RULE_PATH_BENEATH, ctypes.byref(rule), 0), f"add_rule {path}")
            finally:
                os.close(pfd)
        _check(_libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), "no_new_privs")
        _check(_libc.syscall(_SYS_RESTRICT_SELF, fd, 0), "restrict_self")
    finally:
        os.close(fd)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if "--" not in argv:
        print("usage: python -m lwt.landlock [--ro P]... [--rw P]... -- COMMAND [ARGS...]", file=sys.stderr)
        return 2
    sep = argv.index("--")
    ap = argparse.ArgumentParser()
    ap.add_argument("--ro", action="append", default=[])
    ap.add_argument("--rw", action="append", default=[])
    ap.add_argument("--cwd", help="working directory for COMMAND (the CLI may start servers elsewhere)")
    ap.add_argument("--log", help="append COMMAND's stderr to this file")
    args = ap.parse_args(argv[:sep])
    command = argv[sep + 1:]
    if args.cwd:
        os.chdir(args.cwd)
    if args.log:
        os.dup2(os.open(args.log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644), 2)
    restrict(args.ro, args.rw)
    os.execvp(command[0], command)
    return 127


if __name__ == "__main__":
    sys.exit(main())
