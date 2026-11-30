"""An agent's QL files: finding them, mirroring them to an evaluator, freezing a query (review S2-004).

A query resolves imports against its own directory and against its pack root,
the nearest directory with a qlpack. Both must reach whatever evaluates it.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from lwt.config import REPO_ROOT

_PACK_FILES = ("qlpack.yml", "codeql-pack.yml")


def agent_files(root: Path) -> list[Path]:
    """Queries and QL libraries under ROOT, at any depth outside hidden directories."""
    return sorted(p for p in root.rglob("*") if p.suffix in (".ql", ".qll") and p.is_file()
                  and not any(part.startswith(".") for part in p.relative_to(root).parts))


def pack_root(query: Path) -> Path:
    """The nearest directory above QUERY with a qlpack; the query's own directory if there is none."""
    for d in query.resolve().parents:
        if any((d / f).exists() for f in _PACK_FILES):
            return d
    return query.resolve().parent


def mirror(src: Path, dst: Path, previous: set[str]) -> set[str]:
    """Copy SRC's QL files to DST with their layout, and delete from DST those of PREVIOUS that SRC no
    longer has, so the evaluator compiles exactly what the agent has. Returns the relative paths copied."""
    current = {f.relative_to(src).as_posix() for f in agent_files(src)}
    for rel in previous - current:
        (dst / rel).unlink(missing_ok=True)
    for rel in current:
        (dst / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src / rel, dst / rel)
    return current


def freeze_query(query: Path, out: Path) -> Path:
    """QUERY's pack frozen under OUT, with its layout unchanged: upstream's qlpack, every QL library at its
    place relative to the pack root, and the query, renamed query.ql, in its own directory. Nothing is
    moved or merged, so every import resolves as it did (review S2-004). Returns the frozen query."""
    root = pack_root(query)
    out.mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "upstream" / "qlcoder" / "qlpack.yml", out / "qlpack.yml")
    for lib in (f for f in agent_files(root) if f.suffix == ".qll"):
        (out / lib.relative_to(root)).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(lib, out / lib.relative_to(root))
    frozen = out / query.resolve().parent.relative_to(root) / "query.ql"
    frozen.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(query, frozen)
    return frozen


def frozen_query(out: Path) -> Path:
    """The query of a pack frozen by freeze_query."""
    (query,) = out.rglob("query.ql")
    return query


def pack_text(query: Path) -> str:
    """A frozen query with every library of its pack, for comparing candidates whole: two candidates with
    the same query but different libraries differ (review S4-010). Library paths are kept as plain
    marker lines, which comment-stripping normalization keeps."""
    root = pack_root(query)
    libs = sorted(f for f in agent_files(root) if f.suffix == ".qll")
    return query.read_text() + "".join(f"\n@@@ {f.relative_to(root).as_posix()}\n{f.read_text()}" for f in libs)
