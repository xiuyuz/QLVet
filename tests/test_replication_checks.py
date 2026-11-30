"""scripts/replication_checks.py on Stage 5 pilot rows, which name only their unit (review S5-006; STAGE5_DESIGN §13
criterion 6), and on replication rows, which carry their run's outcome."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from lwt.refine_run import SEED_NOT_SEPARATED

_spec = importlib.util.spec_from_file_location("replication_checks",
                                               Path(__file__).parents[1] / "scripts" / "replication_checks.py")
checks = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checks)

ITERATION = {"iteration": 1, "compiled": True, "vuln_evaluated": True, "fixed_evaluated": True}


def _run(data: Path, run_id: str, summary: dict | None, *, manifest: bool = True) -> None:
    run_dir = data / "runs" / run_id
    run_dir.mkdir(parents=True)
    if summary is not None:
        (run_dir / "run_summary.json").write_text(json.dumps(summary))
    if manifest:                                        # a terminal record: the manifest and the predictions
        (run_dir / "run_manifest.json").write_text("{}")
        (run_dir / "predictions.jsonl").write_text("")


def _pilot_row(run_id: str | None, condition: str = "Q") -> dict:
    """A row of reports/memory/pilot_units.jsonl: the scheduled unit and its run id, nothing about its outcome."""
    return {"block": "sonnet55", "cve": "CVE-2018-1002200", "condition": condition, "replicate": 1,
            "library": None, "order": 3, "run_id": run_id}


def test_pilot_rows_take_their_outcome_from_the_run_summary(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(checks, "DATA", tmp_path)
    _run(tmp_path, "t-ok", {"accepted": True, "error_kind": None, "upstream_error": None, "iterations": [ITERATION]})
    _run(tmp_path, "t-setup", {"accepted": False, "error_kind": None, "upstream_error": "Setup phases failed",
                               "iterations": []})                     # no iteration, no CodeQL call, no log
    _run(tmp_path, "t-stopped", {"accepted": False, "error_kind": "rate_limited", "upstream_error": None,
                                 "iterations": []})
    _run(tmp_path, "t-no-summary", None)
    _run(tmp_path, "t-no-record", {"accepted": True, "error_kind": None, "upstream_error": None,
                                   "iterations": [ITERATION]}, manifest=False)
    _run(tmp_path, "t-failed", {"accepted": False, "error_kind": None, "upstream_error": "Max iterations (10) reached",
                                "iterations": [ITERATION]})           # upstream's ordinary failure: no error
    rows = tmp_path / "pilot_units.jsonl"
    rows.write_text("".join(json.dumps(_pilot_row(r)) + "\n" for r in (
        "t-ok", "t-setup", "t-stopped", "t-no-summary", "t-no-record", "t-failed", "t-ok")))   # t-ok resumed: once
    assert checks.main(str(rows)) == 1
    lines = {line.split(":")[0].split()[-1]: line for line in capsys.readouterr().out.splitlines() if ": " in line}
    assert lines["t-ok"].startswith("ok") and lines["t-failed"].startswith("ok")
    assert "accepted=True" in lines["t-ok"] and "accepted=False" in lines["t-failed"]
    assert lines["t-setup"].startswith("CHECK") and "error=Setup phases failed" in lines["t-setup"]
    assert lines["t-stopped"].startswith("CHECK") and "error=rate_limited" in lines["t-stopped"]
    assert lines["t-no-summary"].startswith("CHECK") and lines["t-no-summary"].endswith("no run summary")
    assert lines["t-no-record"].startswith("CHECK") and lines["t-no-record"].endswith("no terminal record")
    assert len(lines) == 6


@pytest.mark.parametrize("row, flagged", [
    ({"error_kind": None, "upstream_error": "Max iterations (10) reached", "accepted": False}, False),
    ({"error_kind": None, "upstream_error": None, "accepted": True}, False),
    ({"error_kind": "harness", "upstream_error": None, "accepted": False}, True),
])
def test_replication_rows_keep_their_own_outcome(tmp_path, monkeypatch, row, flagged):
    """A replication row's own fields decide, as before; its summary is read for the iterations, and it needs no
    terminal record (D-047 starts with Stage 5)."""
    monkeypatch.setattr(checks, "DATA", tmp_path)
    _run(tmp_path, "q-1", {"accepted": True, "error_kind": "harness", "upstream_error": "Setup phases failed",
                           "iterations": [ITERATION]}, manifest=False)
    rows = tmp_path / "qlcoder_runs.jsonl"
    rows.write_text(json.dumps({"run_id": "q-1", "cve": "CVE-2018-1002200", "model": "m", **row}) + "\n")
    assert checks.main(str(rows)) == int(flagged)


ACCEPTED = {"accepted": True, "error_kind": None, "upstream_error": None, "final_query": "final.ql",
            "iterations": [ITERATION]}
UNACCEPTED = {"accepted": False, "error_kind": None, "upstream_error": "Max iterations (1) reached",
              "max_iteration": 1, "iterations": [{**ITERATION, "success": False}], "invocations": []}


def _pilot_unit(data: Path, condition: str, summary: dict, r_step: dict | None,
                results: dict[str, dict] | None = None) -> int:
    """One pilot unit's records as its steps write them, then the checker on its row. The terminal record is the one
    evaluate writes: the manifest from memory_run.outcome and _manifest (as in the reviewer's check_final_error
    probe), and a prediction from memory_run._prediction for each of RESULTS (case id -> its evaluation's row)."""
    from dataclasses import asdict
    from lwt import memory_run
    from lwt.config import REPO_ROOT, LwtPaths
    from lwt.refine_run import Case
    library = f"sonnet55-{condition}-p1" if condition in memory_run.MEMORY_CONDITIONS else None
    unit = {**_pilot_row("t-unit", condition), "library": library, "task_order": 3, "harness": "claude-code",
            "model": "claude-sonnet-5-5", "effort": "medium"}
    final, kind = memory_run.outcome(unit, summary, r_step)
    manifest = memory_run._manifest(unit, summary, {"digest": "0" * 64} if library else {}, kind,
                                    LwtPaths(repo=REPO_ROOT, data=data), artifacts={})
    assert manifest.problems() == []
    _run(data, "t-unit", summary)
    (data / "runs" / "t-unit" / "run_manifest.json").write_text(json.dumps(asdict(manifest), default=str))
    (data / "runs" / "t-unit" / "predictions.jsonl").write_text("".join(
        json.dumps(memory_run._prediction("t-unit", Case(cid, "reference", data, None, ()), row, kind)) + "\n"
        for cid, row in (results or {}).items()))
    if r_step is not None:
        (data / "runs" / "t-unit-r").mkdir()
        (data / "runs" / "t-unit-r" / "r_summary.json").write_text(json.dumps(r_step))
    rows = data / "pilot_units.jsonl"
    rows.write_text(json.dumps({**_pilot_row("t-unit", condition), "finished": True}) + "\n")
    return checks.main(str(rows))


@pytest.mark.parametrize("condition, summary, r_step, flagged, shown", [
    ("R", ACCEPTED, None, True, "terminal=harness no R step record"),   # the reviewer's case: the R step never ended
    ("R", ACCEPTED, {"final": "final.ql", "stopped": None}, False, ""),
    ("RM", ACCEPTED, {"final": None, "stopped": "rate_limited: 429"}, True, "terminal=rate_limited"),
    ("Q", UNACCEPTED, None, False, "terminal=synthesis"),               # upstream's ordinary failure
])
def test_a_pilot_unit_whose_later_step_failed_is_flagged(tmp_path, monkeypatch, capsys, condition, summary, r_step,
                                                         flagged, shown):
    """Review S5-006: a pilot unit's terminal record says how its R step ended, not only its synthesis. An error kind
    other than synthesis flags the unit, and so does an accepted synthesis in R, RM, VS or RM_RANDOM without an
    R-step record; upstream's ordinary failure stays no error."""
    monkeypatch.setattr(checks, "DATA", tmp_path)
    assert _pilot_unit(tmp_path, condition, summary, r_step) == int(flagged)
    line = capsys.readouterr().out.splitlines()[0]
    assert line.startswith("CHECK" if flagged else "ok") and line.endswith(shown or "log_timeouts=0")


SEED, ALT = "/runs/t-unit-r/out/seed-source/query.ql", "/runs/t-unit-r/out/candidates/alt1/query.ql"
RAN = {"positive": True, "positive_with_sink": True, "error_kind": None, "result_key": "k"}


def _failed(kind: str) -> dict:
    """An evaluation's row when the query did not run on the case (lwt.refine_run.case_row, lwt.protocol_a)."""
    return {"positive": None, "positive_with_sink": None, "error_kind": kind}


def _r_step(stopped: str | None, *evaluations: tuple[str, str, str | None]) -> dict:
    """An R-step record (memory_run.r_step) whose seed is SEED, with (query, case, error kind) evaluations."""
    return {"stopped": stopped, "final": None,
            "candidates": [{"name": "seed", "valid": stopped is None, "query": SEED}],
            "evaluations": [{"query": q, "case": c, **(_failed(k) if k else RAN)} for q, c, k in evaluations]}


def _seed_lost(kind_vulnerable: str, kind_fixed: str) -> dict:
    """R's seed did not run on its reference pair: R stops as if the seed did not separate it (D-037)."""
    return _r_step(SEED_NOT_SEPARATED, (SEED, "reference-vulnerable", kind_vulnerable),
                   (SEED, "reference-fixed", kind_fixed))


@pytest.mark.parametrize("condition, r_step, results, lost", [
    # The verifier's three cases: the seed's reference evaluation lost in R's and RM's R step, and the final query's
    # evaluation lost in a Q unit. Each record has no error kind, so the terminal record alone passed them.
    ("R", _seed_lost("query_timeout", "harness"), {"reference-vulnerable": RAN},
     ["R step: seed on reference-vulnerable: query_timeout", "R step: seed on reference-fixed: harness"]),
    ("RM", _seed_lost("query_timeout", "harness"), {"reference-vulnerable": RAN},
     ["R step: seed on reference-vulnerable: query_timeout", "R step: seed on reference-fixed: harness"]),
    ("Q", None, {"reference-vulnerable": _failed("query_timeout"), "reference-fixed": _failed("harness"),
                 "probe-VULN": RAN},
     ["evaluation: reference-vulnerable: query_timeout", "evaluation: reference-fixed: harness"]),
    # The seed, the accepted query, and the final query compiled before: their compile errors are losses too.
    ("R", _seed_lost("compile", "compile"), {"reference-vulnerable": RAN},
     ["R step: seed on reference-vulnerable: compile", "R step: seed on reference-fixed: compile"]),
    ("Q", None, {"reference-vulnerable": _failed("compile")}, ["evaluation: reference-vulnerable: compile"]),
    # No loss: a compile error of a candidate the model wrote, and a case without a database (its build failed).
    ("VS", _r_step(None, (SEED, "reference-vulnerable", None), (SEED, "T01-1", "build"),
                   (ALT, "reference-vulnerable", "compile")),
     {"reference-vulnerable": RAN, "T01-1": _failed("build")}, []),
])
def test_a_pilot_unit_whose_evaluations_were_lost_is_flagged(tmp_path, monkeypatch, capsys, condition, r_step,
                                                             results, lost):
    """Verification of S5-006: the terminal record's error kind does not show an evaluation lost after the
    synthesis. R stops as if its seed did not separate the reference pair, which is no error (D-037), also when the
    seed did not run on it; and a final query that did not run on a case gives an error_or_no_artifact prediction
    under a record without error. So the checker reads the R step's evaluations and the predictions, and lists each
    loss like the iterations lost otherwise."""
    monkeypatch.setattr(checks, "DATA", tmp_path)
    assert _pilot_unit(tmp_path, condition, ACCEPTED, r_step, results) == int(bool(lost))
    first, *rest, verdict = capsys.readouterr().out.splitlines()
    assert first.startswith("CHECK" if lost else "ok") and f"lost_otherwise={len(lost)} log_timeouts=0" in first
    assert "terminal=" not in first and [line.strip() for line in rest] == lost
    assert verdict == ("1 runs; 1 need a look" if lost else "1 runs; no evaluation lost to the infrastructure")
