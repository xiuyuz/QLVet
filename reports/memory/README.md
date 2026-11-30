# Executable memory (Stage 5)

The records of library construction and the Stage 5 pilot
(`docs/STAGE5_DESIGN.md`; D-044 to D-048). Every file here is written by
`python -m lwt.memory_run`, or copied from the store by it, and every table is
generated from the artifacts. The pilot is development data whose subjects
share disclosure campaigns and related projects with the library origins, so
its results are descriptive: no accuracy claims.

**Status (22 Nov 2026):** the pilot is done (13 Nov 06:21–11:28, 54 units; `pilot.md`), followed by the D-063 removal re-test (`removal_retest.md`) and the attribution replay (`attribution_replay.md`). The current state, the corrections from review round 4 and the open decisions are in `reports/STATUS.md`. The construction notes below are as of 13 Nov 06:20.

**Construction (wave 1)** is done for both blocks.
- **Builds.** 40 attempts ran from 03:16 to 05:42 (D-059), and all finished
  (`builds.jsonl`, `attempts.jsonl`). 7 versions were rejected:
  - 4 had no load-bearing support case (E4): RM and VS on CVE-2023-37460 for
    sonnet55, and on CVE-2018-1002201 for sol61;
  - 1 selected a labelled-vulnerable case that its source query does not
    reach (E3): sol61's RM_RANDOM on CVE-2018-1002200;
  - 2 failed on engineering grounds: on CVE-2023-37460, removing sol61's raw
    or VS component changed no prediction (VS also failed E2 and E4).
- **Libraries** (`libraries.jsonl`), by number of entries:
  - sonnet55: M 5, RM 4, RM_RANDOM 4, VS 4;
  - sol61: M 4, RM 3, RM_RANDOM 2, VS 2.

  Freezing dropped one version, sol61's VS on CVE-2018-1002202, because its
  code names zip4j's package (D-051).
- **Applicability** (`applicability-<library>.md`). Under leave-group-out,
  only sonnet55 has supported pairs: one per library, all on CVE-2018-1002202
  with the component built from CVE-2022-4244. sol61 has none, and would have
  none under the fallback either. So the declared exclusion stays (D-060).
- **Earlier steps.** The split's groups are verified (`split_verification.md`,
  D-058), the seeds designated (`seeds.json`), and the saved-results probe
  passed (`saved-results-probe/saved-results.json`).
- **Pilot** (wave 2): starts from the `stage5` worktree beside the
  replication's last Haiku runs (D-060), after `scripts/quota_snapshot.py`
  (`quota_before_pilot.json`).

## Files

| File | Written by | Content |
|---|---|---|
| `split_verification.md` | by hand, from the records it names | Wave 0's check of `configs/split.yaml`: each subject's NVD date and references, fork status and shared code, with the commands (D-058). |
| `seeds.json` | `seeds` | Per block (`configs/project.yaml` `memory.blocks`): the designated seed on each construction subject, and a verdict for every run considered (replication, pre-protocol and calibration rows). Committed before the first build (§3.1). |
| `builds.jsonl` | `build`, copied by `freeze` | One row per finished construction attempt, failures included: its attempt id, method, seed, block, batch, the version written (`C-…@vN`) or why none was, its runs with their roles, wall time, query executions and labels, the earlier runs it built on (`earlier`) and its seed's cost row (`seed`). Library costs in `pilot.md` are computed from these rows and from `attempts.jsonl`, so failed, stopped, rejected, dropped and unfinished attempts count (review S5-005). The store's own copy is `$LWT_DATA_ROOT/data/memory/store/builds.jsonl`. |
| `attempts.jsonl` | `build`, copied by `freeze` | Each construction attempt as it goes, written before any of its windows runs and again as each of its runs starts: its id, method, seed, block, batch, the earlier runs it builds on, its seed's cost row and its runs so far. An attempt whose id has no `builds.jsonl` row never finished (stopped, interrupted or crashed); `pilot.md` counts it as unfinished, with its tokens and unresolved invocations from the ledger and its wall time unknown (review S5-005). |
| `libraries/<name>/` | `freeze` | A copy of each frozen library: `LIBRARY.json` and, per entry, `record.json` and `ContainmentGuard.qll`. Names are `<block>-<condition>-<batch>`, e.g. `sonnet55-RM-p1`. |
| `libraries.jsonl` | `freeze` | Each library's name, digest, block, condition, batch and entries. |
| `applicability-<library>.md` | `table` | Every component's recognizer verdict on every construction subject, with its retrieval score and the groups its origin shares with the target. No model calls. |
| `quota_before_pilot.json` | `scripts/quota_snapshot.py` | The subscription plans' use of their weekly windows before the pilot (§13; no credentials). |
| `pilot_schedule-<block>.json` | `pilot` | The block's seeded, interleaved order of units, written before its first unit. |
| `pilot_units.jsonl` | `pilot` | One row per worker attempt at a unit: its block, CVE, condition, replicate, order and run id, and whether its terminal record was written (`finished`), or the error that kept it from starting. A unit whose evaluation was finished on a restart has a second row. |
| `pilot.md` | `report` | Per block and condition, with the frozen schedules as denominators: units scheduled, not started, failed to start, run, with and without a terminal record; acceptance, errors, offers and fallback reasons, verdicts, use states and removal results, tokens, and the pre-run checks' overhead. Then every unit without a terminal record, listed; construction cost per library from every attempt behind it, unfinished ones included; the labelling effort, once, as a cost shared by R, RM, VS and RM_RANDOM (the label files and GPT-6-Astra's blind review in `private_evaluation/`; operator review time unknown); and the versions by method and status (reviews S5-004, S5-005, S5-009). |

`report` also writes `artifacts/memory_events.jsonl`: every run's
`memory_events.jsonl`, ordered by run id and sequence (§8.1).

## Commands, in order
```
python -m lwt.memory_run seeds                                   # then commit seeds.json
python -m lwt.memory_run build --method raw --seed-run RUN       # for every designated seed, then
python -m lwt.memory_run build --method rm --seed-run RUN        #   rm, rm_random and vs
python -m lwt.memory_run build --method rm_random --seed-run RUN
python -m lwt.memory_run build --method vs --seed-run RUN
python -m lwt.memory_run freeze --block sonnet55 --condition M   # and RM, RM_RANDOM, VS; per block
python -m lwt.memory_run table
python -m lwt.memory_run pilot --block sonnet55 --block sol61 --claude 3 --codex 3
python -m lwt.memory_run report
```
`build`, `table`, `target` and `evaluate` hold the subject's CVE lock (D-047).
Live work starts after the D-040 replication batch (design §10.4).

Before the pilot, `python scripts/harness_probe.py OUT_DIR --saved-results`
checks that a `--restricted` Claude window cannot read another session's saved
tool results (D-047, design §10.3). Window B tries the file while window A,
whose session saved it, is held open, as the pilot's windows run side by side.
Only Claude Code's refusal counts as denied: another error, such as a missing
file, makes the probe inconclusive. Its receipt is
`OUT_DIR/saved-results.json`.

**Stopping** (review S5-008). Start the pilot in a process group of its own,
e.g. `setsid python -m lwt.memory_run pilot ... > LOG 2>&1 &`, so that its
group id is its PID. To stop it, send SIGTERM to that group,
`kill -TERM -- -PGID` (Ctrl-C in its terminal does the same), and wait until
the pilot process has exited. Meanwhile every process of the pilot stops the
process groups it started (a window's CLI, a CodeQL job: SIGTERM, 5 s, then
SIGKILL, and waits until they are gone) before it exits; the pilot waits for
each unit's step to exit, starts no other step or unit, and only then gives
the unit's CVE lock back. A process still waiting for a lock (a CVE lock, a
CodeQL key lock) or for a CodeQL slot holds no work, and leaves at once. A
unit whose last step wrote its terminal record during the stop is finished,
and keeps its row in `pilot_units.jsonl`. Never use `kill -9` on the pilot or
its processes: that skips the stop, and a window could outlive its lock. A
SIGTERM to the pilot's PID alone is safe too, but the steps already running
are then not signalled and finish first. `build`, `table`, `target`, `r-step`
and `evaluate`, run by hand, stop the same way on SIGTERM or Ctrl-C, also
while they wait for a CVE lock that another process (a replication run, the
pilot) holds. A closed terminal (SIGHUP) stops a foreground pilot the same
way, unless it was started under `nohup` (D-057). An unplanned death of the
pilot (`kill -9`, the out-of-memory killer) skips all of this, and a window
can go on without its lock. Before a restart, check that no process whose
command line names one of the pilot's run folders under `$LWT_DATA_ROOT/runs`
is still running (a window's MCP servers and CodeQL jobs do), and stop those
sessions or wait for them to end.

**Restarts.** `pilot` can be run again with the same arguments. A unit whose
run has its terminal record is done. A unit that has a run but no terminal
record (its evaluation failed, or the pilot stopped during it) is finished by
evaluating it again; its synthesis is never run again. A unit that never got a
run is started (review S5-003). So a stopped unit is evaluated on what its
steps left: if its synthesis, or in R, RM, VS and RM_RANDOM its R step, had
not finished, its terminal record is a harness error (D-055).

**Checks.** `python scripts/replication_checks.py reports/memory/pilot_units.jsonl`
checks every pilot unit with a row (design §13, criterion 6). Beyond its
terminal record and R-step record, it reads each evaluation of the R step and,
when the terminal record has no error, each prediction: an evaluation that did
not run flags the unit, unless the case has no database or CodeQL rejected a
query the model wrote in the R step (review S5-006).

## Where the full records are
- Construction runs: `$LWT_DATA_ROOT/runs/{x,e,r}-<CVE>-<model>-<time>/build_summary.json`
  (provenance, invocations, candidates, selection, rounds, every evaluation
  with its result key).
- Pilot units: `$LWT_DATA_ROOT/runs/t-<CVE>-<model>-<time>/`, whose id names
  no condition (its condition is in `<id>.unit.json`, the summary, the
  manifest and the ledger): `run_summary.json`, `memory/selection.json`,
  `memory_events.jsonl`, `predictions.jsonl` and `run_manifest.json`; the R
  step in `…-r/r_summary.json`; the frozen final query in
  `$LWT_DATA_ROOT/data/frozen/<id>`. A unit left without its terminal record
  has `evaluation_failed.json`, with each attempt's step return codes, and its
  log in `runs/<id>.log`.
- The store and the frozen libraries: `$LWT_DATA_ROOT/data/memory/`.
