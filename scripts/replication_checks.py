"""Did any replication run lose an evaluation to the infrastructure? (D-031, D-039)

    python scripts/replication_checks.py [reports/replication/qlcoder_runs.jsonl]
    python scripts/replication_checks.py reports/memory/pilot_units.jsonl      # the Stage 5 pilot (§13 criterion 6)

Upstream runs the model's query with no time limit of its own; the CodeQL wrapper bounds every call at 1800 s
(`codeql_call_timeout_s`). Upstream's scoring steps (the location queries for the fixed methods and their decoding,
`evaluation.py`) each have 300 s, and a wait for a CodeQL slot counts against them. Per run:
- a run that ended with an upstream or harness error (e.g. a failed setup phase), from its row or, for a Stage 5
  pilot row (which names only its unit), from its run summary;
- a run without a run summary, and a pilot unit without its terminal record (run_manifest.json and
  predictions.jsonl, D-047);
- a pilot unit whose later steps failed (review S5-006): its terminal record's error kind is anything but
  `synthesis` (upstream's ordinary failure), or a unit of R, RM, VS or RM_RANDOM whose synthesis was accepted has no
  R-step record (runs/<id>-r/r_summary.json);
- a pilot unit's evaluations after its synthesis that did not run (review S5-006; `pilot_losses`). The error kind
  above tells how the synthesis ended and whether the R step stopped or never finished (memory_run.outcome), not
  whether each evaluation ran: R stops as if its seed did not separate the reference pair, which is no error
  (D-037), also when the seed did not run on the pair; and a final query that did not run on a case gives an
  error_or_no_artifact prediction under a record without error. So each evaluation in the R-step record is read, and
  each prediction of a unit whose record has no error;
- iterations whose query compiled but whose vulnerable or fixed evaluation did not run (D-031), with the error
  (runs from before D-031 lack these fields and are not counted);
- timeouts in the run's log (upstream's `TimeoutExpired`, the wrapper's "timed out after");
- the run's CodeQL calls from `bin/codeql-calls.jsonl` (lwt.codeql_wrapper): the longest wait for a slot, calls
  that waited more than 5 s, calls that took over 240 s (within 60 s of the scoring steps' 300 s limit; a slow query
  shows here long before the wrapper's 1800 s), and calls started but never finished (killed).
Each lost evaluation gets a cause from that iteration's part of the log: `timeout` (a scoring step's 300 s limit or the
wrapper's), `query` (CodeQL rejected the model's query, e.g. a path-problem query without `edges`; a synthesis
error that upstream feeds back like a compile error), or `other`. Only infrastructure causes flag a run: timeouts,
`other` losses, killed calls and calls near the limit. Slot waits are printed; they matter only through the limit.
In a pilot unit, every evaluation error after the synthesis is a loss but two: a case without a database (`build`,
the same for every query) and a compile error of a query the model wrote in the R step. The seed and the final
query compiled before, so their compile errors are losses too; `harness` (a failed `database analyze`) is one even
where the query may be at fault, and the line names each, to be looked up.
"Max iterations reached" is upstream's ordinary failure, not an error.
Prints one line per run and a verdict; exits 1 if any run needs a look: an error, a missing summary, terminal
record or R-step record, or an evaluation or call lost to the infrastructure.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

DATA = Path(os.environ.get("LWT_DATA_ROOT", Path.home() / "qlvet-data"))
LIMIT_S = 300
REFINED = ("R", "RM", "VS", "RM_RANDOM")   # pilot units whose accepted synthesis has an R step (STAGE5_DESIGN §7.4)


def calls(run_dir: Path) -> dict:
    path = run_dir / "bin" / "codeql-calls.jsonl"
    events = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    starts = {e["pid"]: e for e in events if e["event"] == "start"}
    ends = {e["pid"]: e for e in events if e["event"] == "end"}
    waits = [e["wait_s"] for e in starts.values()]
    total = [s["wait_s"] + ends[p]["run_s"] for p, s in starts.items() if p in ends]
    return {"calls": len(starts), "max_wait_s": max(waits, default=0),
            "waited_over_5s": sum(w > 5 for w in waits),
            "near_limit": sum(t > LIMIT_S - 60 for t in total),
            "killed": sum(p not in ends for p in starts)}


QUERY_ERRORS = ("INVALID_RESULT_PATTERNS", "Could not process query metadata")


def iteration_log(run_id: str, n: int) -> str:
    """The part of the run's log for iteration N (upstream logs "Starting iteration N/M")."""
    log = DATA / "runs" / f"{run_id}.log"
    text = log.read_text(errors="replace") if log.exists() else ""
    start = text.find(f"Starting iteration {n}/")
    end = text.find(f"Starting iteration {n + 1}/", start + 1)
    return text[start:end if end > 0 else None] if start >= 0 else ""


def cause(part: str) -> str:
    if "TimeoutExpired" in part or "timed out after" in part:
        return "timeout"
    return "query" if any(q in part for q in QUERY_ERRORS) else "other"


def lost_evaluations(summary: dict, run_id: str) -> list[tuple[str, str]]:
    """(cause, description) per iteration whose query compiled but whose vulnerable or fixed evaluation did not run."""
    return [(cause(iteration_log(run_id, int(it["iteration"]))), f"iteration {it['iteration']}: {str(it.get('error'))[:120]}")
            for it in summary.get("iterations") or []
            if it.get("compiled") and False in (it.get("vuln_evaluated"), it.get("fixed_evaluated"))]


def log_timeouts(run_id: str) -> int:
    """Timeouts in the run's log: upstream's 300 s subprocess limits and the wrapper's own limit."""
    log = DATA / "runs" / f"{run_id}.log"
    return sum(("TimeoutExpired" in line or "timed out after" in line)
               for line in log.read_text(errors="replace").splitlines()) if log.exists() else 0


NO_DATABASE, REJECTED = "build", "compile"   # no loss in a pilot unit: a case without a database; CodeQL rejecting
                                             # a query the model wrote in the R step


def pilot_losses(run_id: str, manifest: dict | None) -> list[tuple[str, str]]:
    """(step, description) per evaluation of a pilot unit after its synthesis that did not run (review S5-006): in
    its R step, and, when its terminal record MANIFEST has no error kind, in its evaluation (an error kind gives
    every prediction that kind). A case without a database, and a compile error of a query the model wrote in the
    R step, are no loss; a compile error of the seed, the accepted query, is one."""
    path = DATA / "runs" / f"{run_id}-r" / "r_summary.json"
    r = json.loads(path.read_text()) if path.exists() else {}
    seed = next((c.get("query") for c in r.get("candidates") or [] if c.get("name") == "seed"), None)
    lost = [("R step", f"{'seed' if e.get('query') == seed else Path(str(e.get('query'))).parent.name} "
                       f"on {e.get('case')}: {e['error_kind']}")
            for e in r.get("evaluations") or []
            if e.get("error_kind") not in (None, NO_DATABASE)
            and (e["error_kind"] != REJECTED or e.get("query") == seed)]
    path = DATA / "runs" / run_id / "predictions.jsonl"
    if manifest is not None and manifest.get("error_kind") is None and path.exists():
        lost += [("evaluation", f"{p['challenge_id']}: {p['error_kind']}")
                 for p in map(json.loads, path.read_text().splitlines())
                 if p["kind"] == "error_or_no_artifact" and p["error_kind"] != NO_DATABASE]
    path = DATA / "runs" / run_id / "memory_events.jsonl"    # a removal test after an offer that did not run (S5-012c)
    if path.exists():
        lost += [("removal test", f"{e['component']}: {e['detail']['removal'].get('result')}, "
                                  f"{len(e['detail']['removal'].get('not_run') or [])} cases not run")
                 for e in map(json.loads, path.read_text().splitlines())
                 if e.get("event") == "use" and (e.get("detail") or {}).get("removal", {}).get("result") == "inconclusive"]
    return lost


def main(path: str) -> int:
    # One check per run: a Stage 5 unit whose evaluation was finished on a restart has a second row.
    rows = list({r.get("run_id") or i: r for i, r in enumerate(map(json.loads, Path(path).read_text().splitlines()))}
                .values())
    bad = 0
    for r in rows:
        if not r.get("run_id"):        # a Stage 5 pilot unit that never started (reports/memory/pilot_units.jsonl)
            bad += 1
            print(f"CHECK not started: {r.get('cve')} {r.get('condition')}: {r.get('error')}")
            continue
        run_dir = DATA / "runs" / r["run_id"]
        s = json.loads((run_dir / "run_summary.json").read_text()) if (run_dir / "run_summary.json").exists() else None
        # A replication row carries its run's outcome. A Stage 5 pilot row names only its unit, so the outcome comes
        # from the run summary; a unit also needs its terminal record (D-047), whose error kind tells how its later
        # steps ended, and, after an accepted synthesis in R, RM, VS or RM_RANDOM, its R step's record; and no
        # evaluation after its synthesis may be lost (S5-006).
        pilot, manifest = "block" in r, run_dir / "run_manifest.json"
        record = json.loads(manifest.read_text()) if pilot and manifest.exists() else None
        terminal = record.get("error_kind") if record else None
        missing = [m for m, absent in (
            ("no run summary", s is None),
            ("no terminal record", pilot and not (manifest.exists() and (run_dir / "predictions.jsonl").exists())),
            ("no R step record", pilot and r.get("condition") in REFINED and bool(s) and s.get("accepted")
             and not s.get("error_kind") and not (DATA / "runs" / f"{r['run_id']}-r" / "r_summary.json").exists()))
                   if absent]
        s = s or {}
        c, lost, timeouts = calls(run_dir), lost_evaluations(s, r["run_id"]), log_timeouts(r["run_id"])
        up = (r["upstream_error"] if "upstream_error" in r else s.get("upstream_error")) or ""
        err = (r["error_kind"] if "error_kind" in r else s.get("error_kind")) or (
            None if up.startswith("Max iterations") else up or None)
        infra = [x for x in lost if x[0] != "query"] + (pilot_losses(r["run_id"], record) if pilot else [])
        flag = bool(err or missing or infra or timeouts or c["killed"] or c["near_limit"] or c["waited_over_5s"]
                    or terminal not in (None, "synthesis"))       # synthesis: upstream's ordinary failure
        bad += flag
        print(f"{'CHECK' if flag else 'ok   '} {r['run_id']}: accepted={r.get('accepted', s.get('accepted'))} "
              f"calls={c['calls']} max_wait={c['max_wait_s']}s waited>5s={c['waited_over_5s']} "
              f"near_limit={c['near_limit']} killed={c['killed']} "
              f"lost_to_query_errors={sum(x[0] == 'query' for x in lost)} "
              f"lost_otherwise={len(infra)} log_timeouts={timeouts}" + (f" error={err}" if err else "")
              + (f" terminal={terminal}" if terminal else "")
              + "".join(f" {m}" for m in missing) + "".join(f"\n      {k}: {x}" for k, x in infra))
    print(f"{len(rows)} runs; {bad} need a look" if bad else f"{len(rows)} runs; no evaluation lost to the infrastructure")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "reports/replication/qlcoder_runs.jsonl"))
