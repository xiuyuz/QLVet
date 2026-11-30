"""Stage 6 draw records: one per scheduled target and draw, written by the runners, read by the scorer
(`lwt.stage6_scoring`). A runner may import this module or copy its schema.

A draw record is one JSON object, a line of a .jsonl file:

    {"target": "mpxj", "cve": "CVE-2020-35460", "draw": 1, "status": "scored",
     "offer": {"entry": "<entry id>", "source_cve": "CVE-...", "sha256": "<entry hash>"},
     "arms": {"original": "<frozen query>", "none": "<frozen query>", ..., "scratch": null},
     "note": ""}

- target: the target's name (its CVE unless a run names it otherwise); cve: its subject in `lwt.challenges.SUBJECTS`.
- draw: 1 or 2 (DRAWS). Each target has both; a scheduled draw without a record stays undecided.
- status, the draw's terminal state (STATUSES):
  - "scored": QLCoder's final query passed its pair test, the factored query reproduced its alert sites, and an entry
    was offered and installed. Every comparison counts, end to end included.
  - "rejected_synthesis": QLCoder's final query failed its own pair test. Its arms are scored and count for the
    success rule (§5: every produced query is scored); end to end, the draw is a non-win.
  - "fallback": no entry was offered (the learned arm fell back). The arms are scored for diagnosis; the draw is a
    non-win, end to end too.
  - "integration_failure": the factored query changed the original's alert sites. The arms are scored for diagnosis;
    the draw is a non-win, end to end too.
  - "no_query": QLCoder produced no query. The draw is a failure; it has no arms.
- offer: the offered entry, or null when none was offered.
- arms: arm (ARMS, and since D-085 EXTENSIONS) -> the frozen query it ran, or null when it did not run; a comparison
  with an arm that did not run stays undecided.
- note: free text.
- ladders (since D-085; absent from earlier records): setting (LADDERS) -> its selection, made on the target side from
  public inputs only (`lwt.stage6_target.ladders`, D-086): {"candidates": its arms in order, "selected": the arm
  whose predictions the setting takes (null when there is none), "tests": each candidate tried, with QLCoder's own
  pair test's verdict and its reference identities (database and result keys), "why"}. The scorer applies the
  selection as recorded (`lwt.stage6_scoring.with_ladders`).

A schedule lists the targets to decide, as a JSON list of {"target", "cve"} objects (`read_schedule`; the scorer's
`report --schedule`). Every scheduled target has draws 1 and 2, and each is decided, recorded or not.

When a draw has a record, the scorer uses only the predictions of the arms it declares as run, and of each arm only
those of its declared frozen query (`lwt.stage6_scoring.declared_arms`).

Predictions are separate records, one per target, draw, arm and case (`lwt.stage6_scoring.predict_records`):
{"target", "cve", "draw", "arm", "case", "method", "method_with_sink", "operation", ...}; a record with a "case" is a
prediction, one with a "status" a draw record.
"""

from __future__ import annotations

from collections.abc import Mapping

ARMS = ("original", "none", "builtin", "simple_memory", "learned_no_conditions", "learned", "hand_written",
        "scratch", "simple_memory_stage5", "matched_compute")      # docs/STAGE6_PROTOCOL.md §4
# D-085's swaps, built on the same factored host: CodeQL's built-in rule OR stored entries, prerequisites kept, each
# entry enabled only within its scope or everywhere. scoped_union holds the all-entries rung's members, scoped
# (candidate A; built only where the rung exists, `lwt.stage6_target.combined`); scoped_union_top1 the offered entry
# alone, scoped (d860365's slot); union the members, unscoped (the scope ablation, scoped_union's membership). With
# the offered entry the only member, scoped_union and scoped_union_top1 name the same pack.
EXTENSIONS = ("scoped_union", "scoped_union_top1", "union")
# D-085's ladders: each setting takes, per draw, the first of its candidates that passes QLCoder's own pair test on
# the target's public reference pair, judged on the target side by upstream's own evaluation (`lwt.qlcoder_pair`), and
# the last one, QLCoder's untouched query, otherwise or when the factoring was rejected (`lwt.stage6_target.ladders`).
LADDERS = {"v2": ("scoped_union", "scoped_union_top1", "builtin", "original"),     # the method: extend, then verify
           "v2_top1": ("scoped_union_top1", "builtin", "original"),                # d860365's method (an ablation)
           "gated_builtin": ("builtin", "original")}               # the built-in rule behind the same ladder
SETTINGS = (*ARMS, *EXTENSIONS, *LADDERS)                           # every setting a table may show, in this order
DRAWS = (1, 2)
STATUSES = ("scored", "rejected_synthesis", "fallback", "integration_failure", "no_query")
SUCCESS_STATUSES = ("scored", "rejected_synthesis")   # a draw whose items decide its success
END_TO_END_STATUSES = ("scored",)                       # the only draws an end-to-end win may come from


def draw_record(target: str, cve: str, draw: int, status: str, *, offer: Mapping | None = None,
                arms: Mapping[str, str | None] | None = None, note: str = "",
                ladders: Mapping[str, Mapping] | None = None) -> dict:
    """A draw record in the schema above; LADDERS (the selections) only when given (records from before D-085 have
    none)."""
    if status not in STATUSES:
        raise ValueError(f"unknown status {status!r}")
    if draw not in DRAWS:
        raise ValueError(f"draw {draw} is not one of {DRAWS}")
    if unknown := set(arms or {}) - {*ARMS, *EXTENSIONS}:
        raise ValueError(f"unknown arms {sorted(unknown)}")
    if status == "no_query" and any((arms or {}).values()):
        raise ValueError("a draw that produced no query has no arms")
    if bad := [k for k, v in (ladders or {}).items() if k not in LADDERS or tuple(v["candidates"]) != LADDERS[k]
               or v["selected"] not in (*LADDERS[k], None)]:
        raise ValueError(f"ladders {bad} are not selections of D-085's ({LADDERS})")
    return {"target": target, "cve": cve, "draw": draw, "status": status, "offer": dict(offer) if offer else None,
            "arms": dict(arms or {}), "note": note, **({"ladders": {k: dict(v) for k, v in ladders.items()}}
                                                        if ladders else {})}


def is_draw_record(record: Mapping) -> bool:
    return "status" in record and "case" not in record


def read_schedule(path) -> list[dict]:
    """The scheduled targets in the JSON file PATH: a list of {"target", "cve"} objects, each target once."""
    import json
    from pathlib import Path
    entries = json.loads(Path(path).read_text())
    if not isinstance(entries, list) or any(set(e) != {"target", "cve"} for e in entries):
        raise ValueError(f"{path}: a schedule is a list of {{\"target\", \"cve\"}} objects")
    if len({e["target"] for e in entries}) != len(entries):
        raise ValueError(f"{path}: a target is scheduled twice")
    return entries
