"""Credential-pattern scanner for files that may be committed or published.

    python -m lwt.secretscan FILE...     # exit 1 if any file matches

A limited check, not proof that no credentials exist: it covers the
credential formats this project handles (OpenAI/Anthropic keys and OAuth
tokens, GitHub tokens, JWTs such as ChatGPT auth tokens, token fields in
JSON). Files of any size are scanned in overlapping chunks.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable
from pathlib import Path

PATTERNS = [
    re.compile(rb"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}"),
    re.compile(rb"ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"),
    re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(rb"\"(?:refresh|access|id)_token\"\s*:\s*\"[^\"]{20,}"),
]
_CHUNK, _OVERLAP = 1 << 20, 4096


def file_has_secret(path: Path) -> bool:
    tail = b""
    with Path(path).open("rb") as f:
        while chunk := f.read(_CHUNK):
            window = tail + chunk
            if any(p.search(window) for p in PATTERNS):
                return True
            tail = window[-_OVERLAP:]
    return False


def scan(paths: Iterable[Path]) -> list[str]:
    return [str(p) for p in paths if Path(p).is_file() and not Path(p).is_symlink() and file_has_secret(Path(p))]


def main(argv: list[str]) -> int:
    hits = scan(Path(a) for a in argv)
    for h in hits:
        print(f"credential-shaped content: {h}", file=sys.stderr)
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
