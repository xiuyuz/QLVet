"""Target spans before and after review TP-008, on every prepared tree (no record is rewritten).

    python scripts/span_parity.py

Method spans used to count braces in raw text, so a brace in a string, a character literal or a comment could move a
method's end (review TP-008). This recomputes, with the old code (as of 48f73a9, copied below) and with
lwt.challenges.method_spans, the spans of:
- every prepared subject's reference versions: upstream's fix methods (fix_info, as condition S and the reference
  pairs use them), and for development subjects their spec's target and sink methods;
- every development variant's target and sink methods (data/challenges/<CVE>.public.jsonl);
- the oracle's probe programs.
Every difference goes to reports/span_parity.json, with the records that used the span. Only spans and the public
method names are written, never source text.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from lwt.challenges import SUBJECTS, method_spans
from lwt.config import REPO_ROOT, LwtPaths
from lwt.protocol_a import fix_methods

# -- the span code as of 48f73a9, verbatim but for its names -----------------------------------------------------------
_OLD_MODIFIERS = r"(?:(?:public|protected|private|static|final|synchronized|abstract)[ \t]+)*"


def _old_block_end(source: str, start: int) -> int:
    """Index of the brace that closes the first block opened at or after START."""
    depth = 0
    for i in range(source.index("{", start), len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    raise ValueError("unbalanced braces")


def old_method_spans(source: str, method: str, cls: str | None = None) -> list[tuple[int, int]]:
    """1-based (first, last) lines of every declaration of METHOD with its body, never a call.

    With CLS, only declarations inside class CLS count, as in QLCoder's matching by file, class and
    method name (review S2-006: zt-zip declares `process` in several classes). Overloads all count.
    """
    lo, hi = 0, len(source)
    if cls:
        c = re.search(rf"\b(?:class|interface|enum)[ \t]+{re.escape(cls)}\b", source)
        if not c:
            raise ValueError(f"declaration of class {cls} not found")
        lo, hi = c.start(), _old_block_end(source, c.end()) + 1
    decl = re.compile(rf"^[ \t]*{_OLD_MODIFIERS}(?!return\b|new\b|throw\b)[\w<>\[\],.?]+[ \t]+{re.escape(method)}[ \t]*\(",
                      re.M)
    spans = []
    for m in decl.finditer(source, lo, hi):
        first = source.count("\n", 0, source.rfind("\n", 0, m.start()) + 1) + 1
        semi, brace = source.find(";", m.end()), source.find("{", m.end())
        end = semi if 0 <= semi < brace or brace < 0 else _old_block_end(source, m.end())   # abstract: no body
        spans.append((first, source.count("\n", 0, end) + 1))
    if not spans:
        raise ValueError(f"declaration of {method} not found" + (f" in class {cls}" if cls else ""))
    return spans



# ----------------------------------------------------------------------------------------------------------------------


def spans(fn, root: Path, target: str):
    file, method = target.split("::")
    cls, _, name = method.rpartition(".")
    try:
        return [list(s) for s in fn((root / file).read_text(errors="replace"), name, cls or None)]
    except (ValueError, FileNotFoundError, IsADirectoryError) as e:
        return f"absent ({type(e).__name__})"


def compare(trees: list[tuple[str, Path, list[str]]]) -> tuple[int, list[dict]]:
    checked, differing = 0, []
    for where, root, targets in trees:
        for t in targets:
            before, after = spans(old_method_spans, root, t), spans(method_spans, root, t)
            checked += 1
            if before != after:
                differing.append({"tree": where, "target": t, "old": before, "new": after})
    return checked, differing


def main() -> int:
    paths = LwtPaths.from_env()
    subjects = paths.data / "data" / "subjects" / "src"
    references = []
    for cve_dir in sorted(p for p in subjects.iterdir() if p.is_dir()):
        cve = cve_dir.name
        targets = fix_methods(cve)
        spec = SUBJECTS.get(cve)
        if spec:
            targets += [f"{spec.file}::{spec.method}", *spec.sink_methods]
        for version in ("vulnerable", "fixed"):
            if (cve_dir / version).is_dir():
                references.append((f"{cve}/{version}", cve_dir / version, targets))
    variants = []
    for manifest in sorted((paths.data / "data" / "challenges").glob("*.public.jsonl")):
        for line in manifest.read_text().splitlines():
            r = json.loads(line)
            variants.append((f"{r['cve']}/{r['challenge_id']}", Path(r["source"]), r["target_methods"] + r["sink_methods"]))
    probes = [(f"probe/{p.parent.name}", p, ["Extractor.java::extract"])
              for p in sorted((paths.data / "data" / "probes").glob("*/src"))]
    out = {}
    for name, trees in (("references", references), ("variants", variants), ("probes", probes)):
        checked, differing = compare(trees)
        out[name] = {"trees": len(trees), "targets_checked": checked, "differing": differing}
        print(f"{name}: {len(trees)} trees, {checked} target spans, {len(differing)} differ", flush=True)
    (REPO_ROOT / "reports" / "span_parity.json").write_text(json.dumps(out, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
