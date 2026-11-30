"""MCP servers for experiment agents: the pinned CodeQL LSP and chroma (D-021)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from lwt.config import REPO_ROOT, LwtPaths


def mcp_servers(paths: LwtPaths, *, workspace: Path, corpus_copy: Path | None, corpus_home: Path | None,
                private: Path, retrieval: bool = True) -> dict[str, Any]:
    """The MCP servers an agent gets: the pinned CodeQL LSP, and, with RETRIEVAL (every condition up to Stage 5),
    chroma over a private corpus copy. Stage 6's windows run without retrieval (review S6-L01).

    Both run on the host, outside the CLI's confinement, so each is confined
    with Landlock (review S1-002): it reads the system and the pinned tools,
    and writes only this agent's workspace (CodeQL) or corpus copy (chroma)
    plus its own private HOME and TMPDIR under PRIVATE.
    """
    python = str(paths.data / "venv" / "bin" / "python")
    servers = {}
    specs = [("codeql", [paths.tools], [workspace],
              ["/usr/bin/node", str(paths.tools / "src" / "codeql-lsp-mcp" / "dist-lwt" / "index.js")])]
    if retrieval:
        specs.append(("chroma", [paths.tools, paths.data / "venv", corpus_home], [corpus_copy],
                      [str(paths.data / "venv" / "bin" / "chroma-mcp"), "--client-type", "persistent", "--data-dir",
                       str(corpus_copy)]))
    for name, ro, rw, command in specs:
        home, tmp = private / name / "home", private / name / "tmp"
        home.mkdir(parents=True, exist_ok=True)
        tmp.mkdir(parents=True, exist_ok=True)
        confine = ([f"--cwd={rw[0]}", f"--log={private / name / 'stderr.log'}"]
                   + [f"--ro={p}" for p in ro] + [f"--rw={p}" for p in (*rw, home, tmp)])
        env = {"PYTHONPATH": str(REPO_ROOT / "src"), "HOME": str(home), "TMPDIR": str(tmp),
               "JAVA_TOOL_OPTIONS": f"-Djava.io.tmpdir={tmp}", "ANONYMIZED_TELEMETRY": "False"}
        if name == "codeql":
            env["CODEQL_PATH"] = str(paths.tools / "codeql-2.22.2" / "codeql" / "codeql")
        else:   # chroma's default embedding model lives under the frozen corpus's HOME
            env["HOME"] = str(corpus_home)
        servers[name] = {"command": python, "args": ["-m", "lwt.landlock", *confine, "--", *command], "env": env}
    return servers


def chroma_client(path: Path):
    """An in-process client for a corpus copy, with telemetry off (Chroma caches one client per path,
    so upstream's later client for the same path gets these settings too)."""
    import chromadb
    from chromadb.config import Settings
    return chromadb.PersistentClient(path=str(path), settings=Settings(anonymized_telemetry=False))
