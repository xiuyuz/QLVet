"""Gate B aggregates (scripts/gate_b.py): an error is neither flagged nor silent (review S3-008)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from gate_b import summary  # noqa: E402


def _rows(*verdicts):
    rows = [{"base": "vulnerable", "family": "reference", "positive": "True"},
            {"base": "fixed", "family": "reference", "positive": "False"}]
    return rows[:2], [{"family": "STRICT", "base": "fixed", "label_cve": "target_negative",
                       "label_strict": "target_negative", "positive": v} for v in verdicts]


def test_errors_never_make_a_group_all_flagged_or_all_silent(tmp_path, capsys):
    for name, verdicts in (("q1", ("True", "")), ("q2", ("False", "")), ("q3", ("", ""))):
        refs, ch = _rows(*verdicts)
        summary([(Path(name), refs, ch)], "positive")
        out = capsys.readouterr().out
        line = next(x for x in out.splitlines() if x.startswith("- constructed-safe:"))
        assert line == ("- constructed-safe: all flagged in 0 of 1 queries; all silent in 0 of 1; "
                        "with evaluation errors in 1.")
