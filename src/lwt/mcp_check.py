"""Offline startup checks for the MCP servers agents use.

    python -m lwt.mcp_check          # exit 0 iff the CodeQL LSP MCP is ready

Starts the server (as agents' CLIs do) and requires, within a hard deadline:

1. the MCP handshake and exactly the expected tool list, and
2. a working CodeQL language server: a deliberately invalid query must come
   back with the compiler's "could not resolve" error diagnostic
   (review S0-001: listing tools alone does not prove the server works).

Reads are non-blocking and assembled into lines against one deadline, so a
server that stalls mid-line cannot hang the check (review S0-015).

Observed upstream behaviour (recorded in reports/upstream_audit.md): asking
for diagnostics of a *valid* file blocks for the server's 90 s timeout,
because no diagnostics are published for clean files.
"""

from __future__ import annotations

import json
import os
import select
import shutil
import sys
import time
import uuid
from collections.abc import Sequence
from pathlib import Path

import subprocess

from lwt.config import LwtPaths
from lwt.mcp import mcp_servers
from lwt.process import kill_group

EXPECTED_LSP_TOOLS = (
    "codeql_complete", "codeql_definition", "codeql_diagnostics", "codeql_format", "codeql_hover",
    "codeql_open_file", "codeql_references", "codeql_set_workspace", "codeql_update_file",
)
_BAD_QUERY = "select undefinedThing(42)\n"


class McpCheckError(RuntimeError):
    pass


class _Client:
    def __init__(self, proc, deadline: float) -> None:
        self.proc, self.deadline = proc, deadline
        self.fd = proc.stdout.fileno()
        os.set_blocking(self.fd, False)
        self.buf = b""

    def send(self, obj: dict) -> None:
        self.proc.stdin.write((json.dumps(obj) + "\n").encode())
        self.proc.stdin.flush()

    def recv(self, want_id: int) -> dict:
        while True:
            while b"\n" in self.buf:
                line, self.buf = self.buf.split(b"\n", 1)
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if msg.get("id") == want_id:
                    if "error" in msg:
                        raise McpCheckError(f"MCP error: {msg['error']}")
                    return msg["result"]
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"no MCP response to request {want_id} before the deadline")
            ready, _, _ = select.select([self.fd], [], [], min(0.5, remaining))
            if not ready:
                if self.proc.poll() is not None:
                    raise McpCheckError(f"MCP server exited rc={self.proc.returncode}")
                continue
            chunk = os.read(self.fd, 65536)
            if not chunk:
                raise McpCheckError("MCP server closed stdout")
            self.buf += chunk

    def call(self, req_id: int, tool: str, arguments: dict) -> str:
        self.send({"jsonrpc": "2.0", "id": req_id, "method": "tools/call",
                   "params": {"name": tool, "arguments": arguments}})
        content = self.recv(req_id).get("content") or []
        return "".join(c.get("text", "") for c in content if isinstance(c, dict))


def check_server(command: Sequence[str], *, cwd: Path, env: dict[str, str], timeout_s: float = 60,
                 readiness_file: Path | None = None) -> list[str]:
    """Handshake, list tools, and (optionally) prove language-server readiness."""
    proc = subprocess.Popen(list(command), cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True)
    try:
        c = _Client(proc, time.monotonic() + timeout_s)
        c.send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "lwt-check", "version": "0"}}})
        c.recv(1)
        c.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        c.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools = sorted(t["name"] for t in c.recv(2).get("tools", []))
        if readiness_file is not None:
            uri = f"file://{readiness_file}"
            c.call(3, "codeql_open_file", {"file_uri": uri, "content": _BAD_QUERY})
            text = c.call(4, "codeql_diagnostics", {"file_uri": uri})
            try:
                diags = json.loads(text)
            except json.JSONDecodeError as e:
                raise McpCheckError(f"language server did not return diagnostics: {text[:200]!r}") from e
            if not any(d.get("severity") == 1 and "could not resolve predicate" in d.get("message", "")
                       for d in diags if isinstance(d, dict)):
                raise McpCheckError(f"language server did not report the expected compile error: {text[:200]!r}")
        return tools
    finally:
        if proc.stdin:
            proc.stdin.close()
        kill_group(proc, 2.0)


def codeql_lsp_server(paths: LwtPaths, workspace: Path, private: Path) -> tuple[list[str], dict[str, str]]:
    """Command and environment of the CodeQL LSP MCP server exactly as agents get it (Landlock-confined)."""
    spec = mcp_servers(paths, workspace=workspace, corpus_copy=private / "corpus", corpus_home=private / "corpus-home",
                       private=private)["codeql"]
    return [spec["command"], *spec["args"]], {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", **spec["env"]}


def check_codeql_lsp_mcp(paths: LwtPaths | None = None, *, scratch_root: Path | None = None,
                         timeout_s: float = 60) -> list[str]:
    paths = paths or LwtPaths.from_env()
    root = scratch_root or Path(os.environ.get("LWT_SCRATCH_ROOT") or paths.runs / "_checks")
    scratch = root / uuid.uuid4().hex[:12]
    try:
        (scratch / "work").mkdir(parents=True)
        (scratch / "work" / "qlpack.yml").write_text("name: lwt/lsp-check\nversion: 0.0.1\n")
        cmd, env = codeql_lsp_server(paths, scratch / "work", scratch / "mcp")
        return check_server(cmd, cwd=scratch / "work", env=env, timeout_s=timeout_s,
                            readiness_file=scratch / "work" / "readiness.ql")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def main() -> int:
    try:
        tools = check_codeql_lsp_mcp()
    except (McpCheckError, TimeoutError) as e:
        print(f"FAILED: {e}")
        return 1
    ok = tuple(tools) == EXPECTED_LSP_TOOLS
    print(("OK" if ok else "MISMATCH") + f": codeql-lsp-mcp tools = {tools}; language server ready")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
