#!/usr/bin/env python3
"""Write tables/tab_extend_replay.tex: the post-hoc replay of the revised method ("extend, then verify") on the nine
scored Stage 6 draws with pairs, pooled at the method level under the CVE label.

    python3 -I tables/make_extend_table.py --tag 28be32d

The default tag, 28be32d, is the final replay of the frozen method: s6-v2 at b55ae9b, whose src/ equals 28be32d's.

Reads the scorer's numbers, the same files the replay harness's own table reads (`table` in
scripts/stage6_v2_replay.py, s6-union-explore cd599c0, run through scripts/stage6_v3_proto_replay.py on branch
s6-v3-proto): <root>/<tag>/<bundle>/scored/numbers.json for the main study's bundle (export) and the extension's
(export-extra). In each draw, arms[<setting>]["method"]["label_cve"] is the scorer's `arm_scores` for that setting;
a ladder setting's entry holds the arm its ladder selected, as recorded.

The draws are the harness's headline group ("Table 1's 9 runs"): both draws of goomph, pf4j, OpenRefine and Widoco,
and karaf's first draw. karaf's second draw (an integration failure) and Kubernetes (no completable pair) are left
out. Per setting, the counts are summed over these draws as the harness pools them (`_pool` in
scripts/stage6_union_explore.py): unsafe programs caught (alerts_unsafe of unsafe), false alarms (alerts_safe of
alerts_safe + quiet_safe) and complete pairs (complete of pairs).

--tag picks the replay, so the frozen replay replaces the development one by its tag (and --root by its folder). The
header comment names each input with its SHA-256 prefix and the code state its numbers.json records. No number is
typed by hand. Only the standard library is used.
"""

from __future__ import annotations

import os
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("LWT_DATA_ROOT", Path.home() / "qlvet-data")) / "data" / "stage6-v3-proto"
BUNDLES = ("export", "export-extra")
LEVEL, VIEW = "method", "label_cve"
FOUR = ("CVE-2022-26049", "CVE-2023-40828", "CVE-2023-37476", "CVE-2022-4772")    # goomph, pf4j, OpenRefine, Widoco
KARAF = "CVE-2022-22932"
# Printed rows, in groups separated by a rule: (setting in the scorer's records, plain name). The method's row is shaded.
ROWS = [[("original", "QLCoder's query (untouched)"), ("gated_builtin", "Gated built-in rule")],
        [("v2", "The method (extend, then verify)"), ("v2_top1", "Ablation: the offered entry alone (ladder)")],
        [("hand_written", "Hand-written rule (control)")]]
METHOD = "v2"
# Further settings that --extra may add as a last group: the other ablation, Stage 6's method and the slot's plain
# settings.
EXTRA = {"union": "Ablation: the unscoped union (plain)", "scoped_union": "Scoped slot, plain (no ladder)",
         "learned": "Replace (Stage 6's method)", "builtin": "Built-in rule alone (ungated)", "none": "Empty slot"}
KEYS = ("alerts_unsafe", "unsafe", "alerts_safe", "quiet_safe", "complete", "pairs", "unknown_pairs")


def headline(draw: dict) -> bool:
    """Whether DRAW is in the harness's headline group: goomph, pf4j, OpenRefine and Widoco, and karaf's first draw."""
    return draw["cve"] in FOUR or (draw["cve"] == KARAF and draw["draw"] == 1)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tag", default="28be32d", help="the replay's folder under --root (the method's code tag)")
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--extra", nargs="*", default=[], choices=sorted(EXTRA), help="settings to add as a last group")
    ap.add_argument("--out", type=Path, default=HERE / "tab_extend_replay.tex")
    args = ap.parse_args(argv)

    sources, draws = [], {}
    for bundle in BUNDLES:
        path = args.root / args.tag / bundle / "scored" / "numbers.json"
        text = path.read_text()
        data = json.loads(text)
        code = data.get("code") or {}
        sources.append(f"{path} (SHA-256 prefix {hashlib.sha256(text.encode()).hexdigest()[:16]}; scored at "
                       f"{data.get('at')}, code {code.get('commit', '?')[:7]}, uncommitted {code.get('uncommitted')})")
        draws.update(data["draws"])
    chosen = {k: d for k, d in draws.items() if headline(d)}
    assert len(chosen) == 9 and all(d["status"] == "scored" for d in chosen.values()), sorted(chosen)

    groups = ROWS + ([[(arm, EXTRA[arm]) for arm in args.extra]] if args.extra else [])
    pooled = {}
    for arm, _ in (row for group in groups for row in group):
        missing = [k for k, d in chosen.items() if arm not in d["arms"]]
        assert not missing, f"{arm} has no score in {missing}"
        pooled[arm] = {k: sum(d["arms"][arm][LEVEL][VIEW][k] for d in chosen.values()) for k in KEYS}
    totals = {(p["unsafe"], p["alerts_safe"] + p["quiet_safe"], p["pairs"]) for p in pooled.values()}
    assert len(totals) == 1, f"the settings disagree on the cohort: {totals}"
    unsafe, safe, pairs = totals.pop()

    def cells(p: dict) -> list[str]:
        unknown = f" ({p['unknown_pairs']} unknown)" if p["unknown_pairs"] else ""
        return [f"{p['alerts_unsafe']}/{unsafe}", f"{p['alerts_safe']}/{safe}", f"{p['complete']}/{pairs}{unknown}"]

    lines = ["% GENERATED by tables/make_extend_table.py -- do not edit by hand (tab:extend-replay).",
             f"% Tag: {args.tag}; draws: {', '.join(sorted(chosen))} (method level, CVE label, summed over draws).",
             *(f"% Input: {s}" for s in sources),
             r"\begin{tabular}{l|ccc}",
             r"\toprule",
             r"\textbf{Setting} & \textbf{Unsafe caught} & \textbf{False alarms} & \textbf{Complete pairs} \\"]
    for group in groups:
        lines.append(r"\midrule")
        for arm, name in group:
            row = [name, *cells(pooled[arm])]
            if arm == METHOD:
                row = [r"\cellcolor{oursrow}" + c for c in row]
            lines.append(" & ".join(row) + r" \\")
    lines += [r"\bottomrule", r"\end{tabular}"]
    args.out.write_text("\n".join(lines) + "\n")
    print(f"wrote {args.out} from tag {args.tag}: {len(chosen)} draws, {unsafe} unsafe, {safe} safe, {pairs} pairs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
