"""Content digests used to pin vendored or generated trees."""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

# Derived files that may appear when inherited code is imported in place.
_IGNORED_DIR_NAMES = frozenset({"__pycache__"})


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root: Path, *, symlinks: str = "reject") -> str:
    """Return a SHA-256 over (relative POSIX path, content digest) pairs.

    Files are visited in sorted path order, so the digest is independent of
    filesystem enumeration order. ``__pycache__`` directories are skipped.
    Symlinks are never followed. With ``symlinks="reject"`` (pinned code
    trees) they raise; with ``symlinks="record"`` (subject source trees,
    which legitimately contain links) the link text is hashed instead.
    """
    if symlinks not in ("reject", "record"):
        raise ValueError(f"symlinks must be 'reject' or 'record', not {symlinks!r}")
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(root)
    entries: list[tuple[str, str]] = []
    for path in root.rglob("*"):
        rel_parts = path.relative_to(root).parts
        if any(part in _IGNORED_DIR_NAMES for part in rel_parts):
            continue
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            if symlinks == "reject":
                raise ValueError(f"symlink in pinned tree: {path}")
            target = path.readlink().as_posix()
            entries.append((rel, "link:" + hashlib.sha256(target.encode("utf-8")).hexdigest()))
        elif path.is_file():
            entries.append((rel, file_sha256(path)))
    h = hashlib.sha256()
    for rel, digest in sorted(entries):
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(digest.encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


def code_state(repo: Path) -> dict:
    """Our code, configuration and prompts as a run used them (reviews S2-009, S4-006): the commit, whether
    they had uncommitted changes, and content digests that hold either way."""
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True).stdout.strip()

    return {"commit": git("rev-parse", "HEAD"),
            "uncommitted": bool(git("status", "--porcelain", "--", "src", "configs", "scripts", "prompts")),
            "src_digest": tree_digest(repo / "src" / "lwt"),
            "configs_sha256": {f.name: file_sha256(f) for f in sorted((repo / "configs").glob("*")) if f.is_file()},
            "prompts_sha256": {f.relative_to(repo / "prompts").as_posix(): file_sha256(f)
                               for f in sorted((repo / "prompts").rglob("*")) if f.is_file()}}
