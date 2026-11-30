"""Stage 6's target side (docs/STAGE6_PROTOCOL.md §2 Offer and Use, §4, §5 accounting; D-064).

Per target and draw (draw k uses library fit k), every step writes its record once, under
$LWT_DATA_ROOT/data/stage6/<NAME>/<CVE>-d<k>/, and a restart resumes after the last step that has one. A step that
runs an agent records its run id before its first window and is never started again (FAIR-10, D-055): a restart
finishes it from what its run left, and a run the operator stopped is a harness error (D-057).

1. `synthesis.json`: QLCoder on the target, unchanged (lwt.qlcoder_adapter, condition Q; the sonnet55 block, Claude
   Sonnet 5.5 at Claude Code's default effort, started as Stage 5's units are). Its accepted final query; when no query
   passed the pair test, its last compiling query, kept as a labelled rejected diagnostic (an end-to-end non-win);
   when it left none, a failure that stays in the denominators (§5).
2. `factoring.json`: the query factored into the slot (lwt.stage6.factor under Target(public_only=True)): the
   accepted one, or the labelled rejected diagnostic, whose arms also count for the success rule
   (lwt.stage6_records). A window stopped by a budget or rate limit still gets its record, with its kind. A
   factoring that is not accepted is an integration failure: no swap is built, and the original query is still kept
   (§2 Use).
3. `offer.json`: every entry of fit k with its eligibility (its source outside the target's groups; the protected
   operation with its operand type at one call in the target's vulnerable database, `protection.operation_present`;
   the entry compiling in the factored query) and ranking inputs, the top-ranked eligible entry
   (`protection.select`) and the historical consistency check (`protection.consistency`). Only "kept" is offered;
   otherwise the method falls back, counted (§2 Offer). Candidate A's all-entries rung (`combined`): every admitted
   entry outside the target's groups that compiles and keeps the vulnerable alert, without the operation filter, and
   the same check on their set.
4. `arms.json`: §4's arms as frozen queries with their hashes, and D-085's swaps (`lwt.stage6_records.EXTENSIONS`:
   the built-in rule OR the all-entries rung's members, scoped where the rung exists, the offered entry alone, scoped,
   and the members unscoped; `build_extensions`). Nothing is evaluated on hidden cases here.
4b. `ladders.json`: D-085's ladders (`lwt.stage6_records.LADDERS`), selected here from public inputs only: each
   candidate arm on the target's public reference pair, judged by QLCoder's own pair test (`lwt.qlcoder_pair`, with
   the draw's QLCoder run's copy of upstream; D-086). The draw record carries the selections, the record the rung.
5. `controls/*.json`: scratch (the library stream's builder, installed on the same factored host), simple memory as
   run in Stage 5 (condition M on sonnet55-M-p1, its recognizer on the public reference pair; evaluated only after
   the freeze check), matched compute (the draw's run continued for 2 windows, lwt.qlcoder_continue).
6. `manifest.json`: the draw's record for the scorer (`lwt.stage6_records.draw_record`: one status, the offer, the
   arm -> frozen query table, a note), the hashes of every target-side artifact, its runs' tokens and every step's
   record.

The operator reads each accepted factoring's diff and records a disposition (`read-diff`); a rejected one makes the
draw an integration failure. Each target has a schedule of its own; a second draw on the backup target may be cut
(§8, `cut`). After the freeze check, `assemble` builds the experiment's export from the switch records (§3): since
D-073 (amendment 2), every target that qualifies at the cutoff. The export is one bundle folder, the runner's
draws.jsonl and targets.json beside the scorer's predictions.jsonl, decisions.json and report.md, which Stage 7 reads
(docs/STAGE6_RUNBOOK.md has the whole command sequence).

Every target-side step reads public inputs only: the reference pair comes from upstream's fix_info
(`refine_run.public_reference_cases`), never from a label builder's specification (`reference_cases`, `load_cases`;
design review S6-003, target preparation review TP-001).

    python -m lwt.stage6_target run --name NAME --target CVE [--target CVE] --fit DIR [--fit DIR] (--batch B | --development)
    python -m lwt.stage6_target lane --name NAME --target CVE          one target's draws in order (what `run` starts)
    python -m lwt.stage6_target read-diff --name NAME --target CVE --draw K --disposition accepted|rejected [--why W]
    python -m lwt.stage6_target cut --name NAME --draw 2 --why W        §8's cut of a second draw, before it finishes
    python -m lwt.stage6_target freeze-check --name NAME                every target-side artifact hashed (§6)
    python -m lwt.stage6_target assemble --schedule NAME... --switch FILE... [--backup NAME] [--cutoff-decision D]
        --out DIR
    python -m lwt.stage6_target predict --bundle DIR                    the scorer's predictions, into the bundle
    python -m lwt.stage6_target records --name NAME --out DIR           one schedule's bundle (a dry run's export)
    python -m lwt.stage6_target dev-fit --out DIR --source CVE          a one-entry fit for a development dry run
    python -m lwt.stage6_target extend --draw DIR --out DIR             D-085's swaps for a recorded draw, compiled
    python -m lwt.stage6_target select --draw DIR --extensions DIR      its ladders, selected as `ladders` selects them
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any

from lwt import memory
from lwt.components import PREDICATE
from lwt.config import REPO_ROOT, LwtPaths
from lwt.process import CVE_LOCK_ENV, STOP, Stopped, cve_lock, stop_on_signals
from lwt.protection import (NONE_SLOT, consistency, extension_library, install, learned_union, operation_present,
                            slot_library)
from lwt.provenance import code_state, file_sha256, tree_digest
from lwt.qlfiles import freeze_query, pack_root
from lwt.refine_run import Case, case_row, public_reference_cases
from lwt.schemas import ErrorKind
from lwt.stage6_records import ARMS, EXTENSIONS, LADDERS, draw_record, read_schedule

BLOCK = "sonnet55"                     # configs/project.yaml memory.blocks: claude-code, claude-sonnet-5-5 (§3)
SIMPLE_MEMORY = "sonnet55-M-p1"        # Stage 5's raw memory: §4's simple-memory arm and control
SIMPLE_MEMORY_DIR = REPO_ROOT / "reports" / "memory" / "libraries" / SIMPLE_MEMORY
MATCHED_WINDOWS = 2                    # §4: matched compute continues the draw's run for 2 windows
STAGE_TARGET, STAGE_FACTOR, STAGE_CONTROL = "stage6-target", "stage6-factor", "stage6-control"
# CodeQL's built-in protection rule for a subject's CWE (§4's built-in arm): its module and class.
BUILTIN = {"CWE-022": ("semmle.code.java.security.PathSanitizer", "PathInjectionSanitizer")}
SWAPS = ("none", "builtin", "simple_memory", "learned_no_conditions", "learned", "hand_written")
CONTROLS = ("scratch", "simple_memory_stage5", "matched_compute")
assert ARMS == ("original", *SWAPS, *CONTROLS)              # lwt.stage6_records.ARMS, in its order
ENTRY_ARMS = ("simple_memory", "learned_no_conditions", "learned")   # the swaps that need an offered entry
# The scratch control's builder, from the library stream (branch s6-library), as "module:function":
#     scratch(seed_run, factored, run_id, *, paths) -> dict
# makes a rule for SEED_RUN's target from its own public fix only (its own lift, contrasts and host, a draft from the
# FACTORED host's slot and two repair rounds; nothing stored) and writes runs/<RUN_ID>/scratch_summary.json
# ({"lift_run", "rule": {"dir": ...} or None, "stopped", "why", ...}) with the rule's entry.qll under rule.dir.
SCRATCH_BUILDER = "lwt.library:scratch"
KINDS = {e.value for e in ErrorKind}


# -- library fits (protocol §2 Entry) ----------------------------------------------------------------------------------

@dataclass(frozen=True)
class Entry:
    """One entry of a library fit: the rule's code, which defines `recognizes` and `prerequisites` only (the installer
    generates the slot predicate, `protection.slot_library`), and what its summary.json says."""
    ref: str                                    # the entry's directory, relative to the fit
    source_cve: str
    code: Path
    operation: dict                             # {"type", "member", "operand"}: eligibility
    check_calls: tuple[dict, ...]               # [{"type", "member"}]: the check's calls, ranking only
    pairs_completed: int                        # admission pairs completed over the frozen pair table: ranking
    admitted: bool
    summary: dict


def load_fit(fit: Path) -> list[Entry]:
    """A frozen library fit, in the library stream's layout (lwt.library): LIBRARY.json lists its entries, each with its
    directory (`dir`: the rule's code in entry.qll, and summary.json), `source_cve`, `operation` {type, member,
    operand}, `check_calls` [{type, member}], `pairs_completed` and `entry_sha256`, which is checked."""
    entries = []
    for e in json.loads((fit / "LIBRARY.json").read_text())["entries"]:
        code, s = fit / e["dir"] / "entry.qll", json.loads((fit / e["dir"] / "summary.json").read_text())
        if file_sha256(code) != e["entry_sha256"]:
            raise ValueError(f"{code}: not the code LIBRARY.json hashed")
        entries.append(Entry(e["dir"], e["source_cve"], code, dict(e["operation"]), tuple(e.get("check_calls") or ()),
                             int(e["pairs_completed"]), bool(s.get("admitted", True)), s))
    return entries


def calls_query(calls: Sequence[Mapping]) -> str:
    """A CodeQL query listing, in source code, the calls (or constructions, member "<init>") of each of CALLS, a
    {type, member} with simple names; each result's message names the call it found as "type.member"."""
    for c in calls:
        assert all(x.replace("_", "").isalnum() or x == "<init>" for x in (c["type"], c["member"])), c
    disjuncts = []
    for c in calls:
        if c["member"] == "<init>":
            hit = f'call.(ClassInstanceExpr).getConstructedType().getASupertype*().hasName("{c["type"]}")'
        else:
            hit = (f'call.(MethodCall).getMethod().hasName("{c["member"]}") and '
                   f'call.(MethodCall).getMethod().getDeclaringType().getASupertype*().hasName("{c["type"]}")')
        disjuncts.append(f'    {hit} and name = "{c["type"]}.{c["member"]}"')
    return ("/**\n * @name Check calls present\n * @kind problem\n * @problem.severity recommendation\n"
            " * @id lwt/stage6/check-calls\n */\n\nimport java\n\nfrom Call call, string name\nwhere\n"
            "  call.getEnclosingCallable().fromSource() and\n  (\n" + "\n    or\n".join(disjuncts) + "\n  )\n"
            "select call, name\n")


def call_overlap(runner, db, calls: Sequence[Mapping], out: Path) -> float | None:
    """The share of an entry's check calls that the target's code DB makes (ranking only, §2 Admit); None if the query
    did not run (never evidence)."""
    from lwt.codeql_runner import CodeQLError
    if not calls:
        return 0.0
    out.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "upstream" / "qlcoder" / "qlpack.yml", out / "qlpack.yml")
    (out / "query.ql").write_text(calls_query(calls))
    try:
        sarif = runner.analyze(db, out / "query.ql").sarif_path
    except CodeQLError:
        return None
    found = {r["message"]["text"] for run in json.loads(sarif.read_text())["runs"] for r in run["results"]}
    return len(found & {f"{c['type']}.{c['member']}" for c in calls}) / len(calls)


def builtin_slot(cwe: str) -> str:
    """The slot library of §4's built-in arm: CodeQL's own protection rule for CWE (`BUILTIN`). Upstream's
    project_info.csv writes some numbers without leading zeros ("CWE-22", CVE-2025-46096; D-075)."""
    module, cls = BUILTIN[f"CWE-{int(cwe.removeprefix('CWE-')):03d}"]
    return (f"import java\nimport semmle.code.java.dataflow.DataFlow\nimport {module}\n\n"
            f"predicate {PREDICATE}(DataFlow::Node node) {{ node instanceof {cls} }}\n")


def simple_memory_component(source_cve: str, library: Path = SIMPLE_MEMORY_DIR) -> dict | None:
    """Stage 5's raw-memory component built from SOURCE_CVE (§4's simple-memory arm), from the frozen library's copy
    in reports/memory: its ref, code and hash; None if the library holds none from that CVE."""
    for d in sorted(p for p in library.iterdir() if (p / "record.json").is_file()):
        rec = json.loads((d / "record.json").read_text())
        if rec["origin_tasks"] == [source_cve]:
            if file_sha256(d / "ContainmentGuard.qll") != rec["code_hash"]:
                raise ValueError(f"{d}: its component is not the code its record hashed")
            return {"component": d.name, "library": library.name, "code": (d / "ContainmentGuard.qll").read_text(),
                    "code_hash": rec["code_hash"]}
    return None


# -- draws and their records -------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Draw:
    name: str
    cve: str
    k: int
    fit: Path
    fit_digest: str                     # as scheduled: a fit that changed never makes an offer
    dir: Path
    seed: str | None = None             # development only: an existing accepted QLCoder run is the draw's synthesis
    controls: bool = True               # development only: False skips the three end-to-end controls

    @property
    def label(self) -> str:
        return f"{self.cve} draw {self.k}"


def root(paths: LwtPaths, name: str) -> Path:
    return paths.data / "data" / "stage6" / name


def schedule(paths: LwtPaths, name: str, targets: Sequence[str], fits: Sequence[Path], *, batch: str | None = None,
             development: bool = False, seeds: Mapping[str, str] | None = None, controls: bool = True) -> dict:
    """NAME's scheduled draws, written once before any of them starts (accounting starts from them, §5): each target
    gets one draw per fit, draw k on fit k, with each fit's digest. A scored schedule names the library BATCH its fits
    were frozen in, and each fit must be the library's own fit k of that batch (`fit_problems`; review S6R-007); a
    DEVELOPMENT schedule (dry runs, development fits) is marked so and not checked; only it may take SEEDS (target ->
    an existing accepted QLCoder run on it, used as each of its draws' synthesis instead of a new run, to save tokens)
    or skip the end-to-end CONTROLS. A later call (a restart) must ask for the same targets, fits, mode, batch, seeds
    and controls, so a scored restart never reuses a development schedule."""
    path = root(paths, name) / "schedule.json"
    want = {"name": name, "targets": list(targets), "fits": [str(Path(f).resolve()) for f in fits]}
    if path.exists():
        have = json.loads(path.read_text())
        if {k: have[k] for k in want} != want:
            raise SystemExit(f"{path} schedules {have['targets']} on {have['fits']}, not {want['targets']} on "
                             f"{want['fits']}")
        if not development and (seeds or not controls):
            raise SystemExit("seeds and skipped controls are for development schedules only")
        if (have.get("development"), have.get("batch"), have.get("seeds") or {}, have.get("controls", True)) != (
                development, batch, dict(seeds or {}), controls):                   # S6R-007, round 2
            raise SystemExit(f"{path} is a {'development' if have.get('development') else 'scored'} schedule "
                             f"(batch {have.get('batch')}), not the {'development' if development else 'scored'} "
                             f"one asked for (batch {batch})")
        return have
    if not development:
        if seeds or not controls:
            raise SystemExit("seeds and skipped controls are for development schedules only")
        if not batch:
            raise SystemExit("a scored schedule names the library batch its fits were frozen in (--batch)")
        if problems := [p for k, f in enumerate(want["fits"], 1) for p in fit_problems(paths, Path(f), k, batch)]:
            raise SystemExit("not the library's frozen fits: " + "; ".join(problems))
    data = {**want, "fit_digests": [tree_digest(Path(f)) for f in want["fits"]], "batch": batch,
            "development": development, "seeds": dict(seeds or {}), "controls": controls, "block": BLOCK,
            "created": _now(), "code": code_state(REPO_ROOT)}
    _write_once(path, data)
    return data


def fit_problems(paths: LwtPaths, fit: Path, k: int, batch: str) -> list[str]:
    """Why FIT is not fit K of library BATCH as the library stream froze it (review S6R-007): its LIBRARY.json must
    declare fit K, BATCH (not a development batch) and the experiment's model, and match the store's record of that
    freeze ($LWT_DATA_ROOT/data/stage6/library/BATCH/fits.jsonl: its hash and its entries' digest); each entry must
    come from an attempt of that fit and batch that finished admitted (attempts.jsonl), with its summary hashed in
    LIBRARY.json and naming the same attempt, fit and batch. Independent fits may hold identical rules."""
    info, store = _json(fit / "LIBRARY.json") or {}, paths.data / "data" / "stage6" / "library" / batch
    out = [f"{fit} declares {what} {info.get(key)!r}, not {want!r}" for what, key, want in (
        ("fit", "fit", k), ("batch", "batch", batch), ("model", "model", _block()["model"])) if info.get(key) != want]
    if batch.startswith("dev"):
        out.append(f"batch {batch} is a development batch")
    library = file_sha256(fit / "LIBRARY.json") if (fit / "LIBRARY.json").exists() else None
    frozen = [r for r in memory.jsonl(store / "fits.jsonl") if r.get("fit") == k and r.get("batch") == batch
              and library and r.get("library_sha256") == library]
    if not frozen:
        out.append(f"{fit}: no freeze of fit {k} in {store / 'fits.jsonl'} has its LIBRARY.json")
    elif info.get("entries") and frozen[-1].get("entries_digest") != tree_digest(fit / "entries"):
        out.append(f"{fit}: its entries are not the ones frozen")
    finished = {(r["attempt"], r.get("cve")) for r in memory.jsonl(store / "attempts.jsonl")
                if r.get("event") == "finished" and r.get("fit") == k and r.get("batch") == batch and r.get("admitted")}
    for e in info.get("entries") or []:
        summary = fit / e["dir"] / "summary.json"
        s = _json(summary) or {}
        if (e.get("attempt"), e["source_cve"]) not in finished or e.get("attempt") not in (info.get("attempts") or []):
            out.append(f"{e['dir']}: no admitted attempt {e.get('attempt')} of fit {k} in the library's records")
        if not summary.exists() or file_sha256(summary) != e.get("summary_sha256"):
            out.append(f"{e['dir']}: its summary is not the one LIBRARY.json hashed")
        elif (s.get("attempt"), s.get("fit"), s.get("batch"), s.get("admitted")) != (e.get("attempt"), k, batch, True):
            out.append(f"{e['dir']}: its summary names attempt {s.get('attempt')}, fit {s.get('fit')}, batch "
                       f"{s.get('batch')}, admitted {s.get('admitted')}")
    return out


def draws(paths: LwtPaths, name: str) -> list[Draw]:
    """NAME's scheduled draws, by target, then draw."""
    s = _json(root(paths, name) / "schedule.json")
    if s is None:
        raise SystemExit(f"{name} has no schedule (run `lwt.stage6_target run` first)")
    return [Draw(name, cve, k, Path(fit), digest, root(paths, name) / f"{cve}-d{k}", (s.get("seeds") or {}).get(cve),
                 s.get("controls", True))
            for cve in s["targets"] for k, (fit, digest) in enumerate(zip(s["fits"], s["fit_digests"]), 1)]


def _step(d: Draw, step: str, make: Callable[[], dict]) -> dict:
    """STEP's record in draw D: the one written before, or MAKE's, written once. A "pending" record (a prerequisite
    is missing, e.g. the scratch builder) is returned but not written, so a later run makes it. After the operator's
    stop nothing is written: the restart finishes the step from what its run left (D-057)."""
    path = d.dir / f"{step}.json"
    if path.exists():
        return _json(path)
    rec = make()
    if STOP.is_set():
        raise Stopped(f"{d.label}: stopped in its {step} step")
    rec = {"step": step, "at": _now(), **rec}
    if rec["status"] != "pending":
        _write_once(path, rec)
    return rec


def _started(d: Draw, step: str, prefix: str, paths: LwtPaths) -> tuple[str, bool]:
    """STEP's run in draw D: its id, recorded before its first window, and whether this call starts it. Run ids are
    condition-neutral, as Stage 5's (`t-<CVE>-<model>-<time>`; D-047)."""
    marker = d.dir / f"{step}.run"
    if marker.exists():
        return marker.read_text().strip(), False
    while True:
        run_id = f"{prefix}-{d.cve}-{_block()['model']}-{_stamp()}"
        if not (paths.runs / run_id).exists() and not (paths.runs / f"{run_id}.unit.json").exists():
            break
        time.sleep(1)
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(run_id + "\n")
    return run_id, True


# -- 1. synthesis ------------------------------------------------------------------------------------------------------

def synthesis(d: Draw, paths: LwtPaths) -> dict:
    """The draw's QLCoder run on its target, unchanged, and what it left (`query_record`). A development draw with a
    seed takes that existing run (`check_seed`) instead of starting one, and its record says so (`seeded_from`)."""
    marker = d.dir / "synthesis.run"
    if d.seed and not marker.exists():
        check_seed(paths, d.seed, d.cve)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(d.seed + "\n")
    run_id, new = _started(d, "synthesis", "t", paths)
    if new:
        qlcoder(paths, run_id, d.cve, condition="Q", stage=STAGE_TARGET, replicate=d.k)
    rec = {"run_id": run_id, **query_record(paths.runs / run_id / "run_summary.json", d.dir / "original")}
    return {**rec, "seeded_from": d.seed} if d.seed else rec


def check_seed(paths: LwtPaths, run_id: str, cve: str) -> None:
    """A seed must be an accepted condition-Q QLCoder run of the block's harness and model on CVE."""
    s, b = _json(paths.runs / run_id / "run_summary.json") or {}, _block()
    got = (s.get("cve"), s.get("condition"), s.get("harness"), s.get("model"), bool(s.get("accepted")))
    if got != (cve, "Q", b["harness"], b["model"], True):
        raise SystemExit(f"seed {run_id} is {got}, not an accepted condition-Q run of {b['model']} on {cve}")


def qlcoder(paths: LwtPaths, run_id: str, cve: str, *, condition: str, stage: str, replicate: int,
            library: str | None = None, public_reference: bool = False) -> int:
    """One adapted-QLCoder run on CVE, started as Stage 5's units are (lwt.memory_run.target): its unit file, then
    lwt.qlcoder_adapter in a process of its own, under the CVE lock its caller holds, logged to runs/<id>.log.
    Returns the exit code; the run's outcome is read from its summary."""
    b = _block()
    unit = {"run_id": run_id, "cve": cve, "condition": condition, "block": BLOCK, "replicate": replicate,
            "library": library, "task_order": None, "harness": b["harness"], "model": b["model"],
            # Claude Code gets no effort setting from the harness, so its units record the CLI default (S5-017c)
            "effort": b.get("effort") or ("cli-default" if b["harness"] == "claude-code" else "medium"),
            "stage": stage}
    _write(paths.runs / f"{run_id}.unit.json", unit)
    m = _json(paths.data / "data" / "subjects" / "manifests" / f"{cve}.json")
    cmd = [sys.executable, "-m", "lwt.qlcoder_adapter", "--run-id", run_id, "--cve", cve, "--harness", b["harness"],
           "--model", b["model"], "--vuln-db", m["vulnerable_db"], "--fixed-db", m["fixed_db"],
           "--diff", str(paths.data / "data" / "subjects" / "src" / cve / "fix.cve.diff"),
           "--corpus", str(paths.data / "data" / "corpus" / "corpus-20261111"), "--condition", condition,
           "--stage", stage, "--reasoning-effort", unit["effort"], "--block", BLOCK, "--replicate", str(replicate),
           *(["--library", library] if library else []), *(["--public-reference"] if public_reference else [])]
    return _run(cmd, paths=paths, log=paths.runs / f"{run_id}.log")


def _run(cmd: Sequence[str], *, paths: LwtPaths, log: Path) -> int:
    """CMD in a child process logged to LOG, waited for until it exits. It is never killed from here: the operator's
    stop reaches it too, and it stops its own process groups (D-057)."""
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("a") as f:
        return subprocess.run(list(cmd), env={**os.environ, "LWT_DATA_ROOT": str(paths.data)}, stdout=f,
                              stderr=subprocess.STDOUT).returncode


def query_record(summary_path: Path, out: Path, *, unit: Mapping | None = None) -> dict:
    """What a QLCoder run left (§5 accounting), from its summary. Its terminal outcome (`terminal`): accepted, with the
    query that passed the pair test (a run's accepted query, or the pack matched compute kept), or failed, with its
    error kind. With UNIT (Stage 5's M control) the outcome is Stage 5's own (`memory_run.outcome`; review S6R-004).
    An ordinary stop (a rate limit, a budget) after a passing query keeps that query and is recorded (`stop`); an
    isolation violation leaves nothing (D-013). A run that accepted nothing exports its last compiling query as a
    labelled rejected diagnostic (status "rejected"), with why nothing was accepted; a run without a summary did not
    finish: a harness error (D-057). Every exported query is the pack the run froze as that iteration was evaluated
    (`qlcoder_adapter.snapshot`; review S6R-001), copied under OUT with its hashes checked."""
    from lwt.memory_run import _unaccepted, outcome
    s = _json(summary_path)
    if s is None:
        return {"status": "error", "error_kind": ErrorKind.HARNESS.value, "query": None,
                "terminal": {"status": "failed", "error_kind": ErrorKind.HARNESS.value},
                "why": f"no run summary ({summary_path.parent.name}): the run did not finish"}
    kind, isolated = s.get("error_kind"), s.get("error_kind") == ErrorKind.ISOLATION_VIOLATION.value
    if unit is not None:
        final, kind5 = outcome(unit, s, None)
        accepted = final is not None
        kind = kind5 if not accepted else None
    else:
        accepted = bool(s.get("accepted")) and not isolated
    rec = {"accepted_iteration": s.get("accepted_iteration"), "iterations": len(s.get("iterations") or []),
           "query": None, "stop": (s.get("stopped") or {}).get("reason") if accepted and kind else None}
    if accepted:
        frozen = s.get("final_frozen")
        rec.update(status="accepted", error_kind=None, why=None, terminal={"status": "accepted", "error_kind": None})
        if not frozen:
            return {**rec, "status": "error", "error_kind": ErrorKind.HARNESS.value,
                    "terminal": {"status": "failed", "error_kind": ErrorKind.HARNESS.value},
                    "why": "the accepted iteration has no frozen pack (a run from before review S6R-001)"}
    else:
        kind = kind or _unaccepted(s)
        # Matched compute's base (S6R-004, round 2): a rejected continued run's last compiled snapshot comes first.
        compiled = [f for f in (s.get("base_frozen"), *(it.get("frozen") for it in s.get("iterations") or [])) if f]
        frozen = compiled[-1] if compiled and not isolated else None
        rec.update(status="rejected" if frozen else "error", error_kind=kind,
                   terminal={"status": "failed", "error_kind": kind},
                   why=(s.get("stopped") or {}).get("reason") or s.get("upstream_error") or
                   "no query passed the pair test")
    if frozen:
        rec.update(frozen=frozen, **copy_frozen(frozen, out))
    return rec


def copy_frozen(frozen: Mapping, out: Path) -> dict:
    """A frozen pack ({query, hash, pack_digest}) copied to OUT byte for byte, its hashes checked; the copy's
    {query, hash, pack_digest}."""
    src = pack_root(Path(frozen["query"]))
    if tree_digest(src) != frozen["pack_digest"] or file_sha256(Path(frozen["query"])) != frozen["hash"]:
        raise SystemExit(f"{src} is not the pack frozen as it was evaluated")
    shutil.rmtree(out, ignore_errors=True)               # an unfinished earlier attempt's copy, which no record names
    shutil.copytree(src, out)
    return _hashes(out / Path(frozen["query"]).relative_to(src))


# -- 2. factoring ------------------------------------------------------------------------------------------------------

def factoring(d: Draw, s: Mapping, paths: LwtPaths) -> dict:
    """The draw's query factored into the slot (§2 Use), and its terminal record (`factoring_record`): the accepted
    query, or the labelled rejected diagnostic (its arms count for the success rule, lwt.stage6_records)."""
    if not s.get("query"):
        return {"status": "not_run", "error_kind": None, "host": None,
                "why": [f"QLCoder left no query ({s['status']}): no host for the swaps"]}
    run_id, new = _started(d, "factoring", "f", paths)
    if new:
        factor_run(s["run_id"], run_id, Path(s["query"]))        # the frozen original arm, never the run's files
    return {"run_id": run_id, **factoring_record(paths.runs / run_id / "factor_summary.json")}


def factor_run(seed_run: str, run_id: str, query: Path) -> None:
    """lwt.stage6's factoring of SEED_RUN's QUERY (its accepted query or its last compiling one) in run RUN_ID, as the
    library factors a source's query (admission step 4): public inputs only, and the CodeQL language server only, no
    retrieval (Target(public_only=True, retrieval=False); S6-L01), each window's startup record checked
    (`library.checked_ask`) and kept in runs/<id>/factor_summary.json ("windows"), which has the shape
    `python -m lwt.stage6 factor` writes. A window that an isolation violation (a startup record offering more than
    CodeQL's server included), a rate limit or an exhausted budget stopped still writes it, with its kind (S6-011)."""
    from lwt import stage6
    from lwt.library import checked_ask
    from lwt.refine_run import Target
    t = Target(seed_run, run_id, stage=STAGE_FACTOR, condition="S6", seed_query=query, public_only=True,
               require_accepted=False, retrieval=False)
    windows: list[dict] = []
    try:
        record = stage6.factor(seed=t.seed, ws=t.ws, out=t.out, repository=t.fill["repository"], cve=t.cve,
                               reference=t.reference, ask=checked_ask(t, windows),
                               site_of=lambda q, c: stage6.alert_sites(t.runner, q, c))
    except RuntimeError as e:                      # Target.ask's stops: each message starts with its error kind
        record = {"accepted": False, "stopped": str(e), "why": [f"stopped: {e}"]}
    _write(t.run_dir / "factor_summary.json", {
        "run_id": run_id, "seed_run": seed_run, "cve": t.cve, "harness": t.harness, "model": t.model, "code": t.code,
        "reference": _reference(t.reference), "retrieval": False, "windows": windows, "invocations": t.invocations,
        **record})


def factoring_record(summary_path: Path) -> dict:
    """The factoring's terminal record: accepted (the factored host and its whole-pack diff, with their hashes; the
    operator reads the diff before any hidden scoring), rejected (an integration failure, and why), stopped (its
    error kind), or, without a summary, a harness error."""
    s = _json(summary_path)
    if s is None:
        return {"status": "error", "error_kind": ErrorKind.HARNESS.value, "host": None,
                "why": [f"no factor summary ({summary_path.parent.name}): the step did not finish"]}
    if s.get("stopped"):
        kind = s["stopped"].split(":")[0]
        return {"status": "stopped", "error_kind": kind if kind in KINDS else ErrorKind.HARNESS.value, "host": None,
                "why": s["why"]}
    rec = {"status": "accepted" if s["accepted"] else "rejected", "error_kind": None, "why": s["why"], "host": None,
           **{k: s.get(k) for k in ("libraries_changed", "changed", "verdicts_changed", "unverified")}}
    if s.get("diff"):
        rec["diff"] = {"path": s["diff"], "hash": file_sha256(Path(s["diff"]))}
    if s["accepted"]:
        rec["host"] = _hashes(Path(s["factored"]))
    return rec


# -- 3. offer ----------------------------------------------------------------------------------------------------------

def offer(d: Draw, f: Mapping, paths: LwtPaths, runner=None) -> dict:
    """§2 Offer for draw D, without the fix diff or labels (review S6R-002). Every entry of fit k outside the target's
    groups is eligible if its protected operation, with its operand type, is called in the target's vulnerable
    version (`operation_present`) and it compiles in the factored query (`CodeQLRunner.compile`); nothing is
    evaluated for eligibility. Each measurement that did not run is retried once. The eligible entries are ranked
    (`rank`; an unknown call overlap or eligibility that could still change the winner leaves the offer undecided,
    and nothing is offered); the historical consistency check then runs once, on the winner alone, and only "kept"
    is offered. Otherwise the method falls back (counted). The record also decides candidate A's all-entries rung,
    with or without an offer (`combined`: the operation filter left out)."""
    if f["status"] != "accepted":
        return {"status": "not_run", "offered": None, "why": f"no factored host ({f['status']})"}
    if tree_digest(d.fit) != d.fit_digest:
        raise SystemExit(f"{d.fit} changed since it was scheduled: no offer is made from it")
    from lwt.memory_run import load_split
    subjects, runner = load_split(), runner or _runner(paths)
    vulnerable = public_reference_cases(paths, d.cve)[0]
    host, out = Path(f["host"]["query"]), d.dir / "offer"
    shutil.rmtree(out, ignore_errors=True)                  # an unfinished earlier attempt's packs
    entries, rows = load_fit(d.fit), []
    for e in entries:
        row = {"entry": e.ref, "source_cve": e.source_cve, "code_sha256": file_sha256(e.code),
               "operation": e.operation, "check_calls": list(e.check_calls), "pairs_completed": e.pairs_completed,
               "shares": memory.shared(subjects.get(e.source_cve, {}), subjects[d.cve], memory.GROUPS)}
        if not e.admitted or row["shares"]:
            row.update(eligible=False, why="not admitted" if not e.admitted else
                       f"its source shares {row['shares']} with the target")
            rows.append(row)
            continue
        row["operation_present"] = _twice(lambda: operation_present(runner, vulnerable.db, e.operation,
                                                                    out / e.ref / "operation"))
        if row["operation_present"]:
            query = install(host, slot_library(e.code.read_text()), out / e.ref / "entry")
            row.update(_twice(lambda: compile_status(runner, query), key="compiles"))
        row["call_overlap"] = _twice(lambda: call_overlap(runner, vulnerable.db, e.check_calls, out / e.ref / "calls"))
        row["eligible"], row["why"] = _eligibility(row["operation_present"], row.get("compiles"))
        rows.append(row)
    winner, undecided = rank(rows)
    rec = {"fit": {"path": str(d.fit), "digest": d.fit_digest}, "reference": _reference([vulnerable]),
           "entries": rows, "selected": winner["entry"] if winner else None, "undecided": undecided}
    if undecided:
        rec = {**rec, "status": "undecided", "offered": None, "consistency": None,
               "why": "the ranking is undecided: " + "; ".join(undecided)}
    elif winner is None:
        rec = {**rec, "status": "fallback", "offered": None, "consistency": None, "why": "no eligible entry"}
    else:
        entry = next(e for e in entries if e.ref == winner["entry"])
        verdict = consistency(host, slot_library(entry.code.read_text()), out / "consistency", vulnerable,
                              partial(_predict, runner))
        offered = {"entry": entry.ref, "source_cve": entry.source_cve, "code": str(entry.code),
                   "code_sha256": file_sha256(entry.code)} if verdict == "kept" else None
        rec = {**rec, "status": "offered" if offered else "fallback", "offered": offered, "consistency": verdict,
               "why": None if offered else f"historical consistency check on the winner: {verdict}"}
    return {**rec, "combined": combined(d.fit, rec, host, vulnerable, runner, out / "combined")}


def _twice(measure: Callable[[], Any], key: str | None = None) -> Any:
    """MEASURE, retried once if it did not run (None; with KEY, its result's KEY is None)."""
    got = measure()
    return measure() if (got if key is None else got[key]) is None else got


def _eligibility(present: bool | None, compiled: bool | None) -> tuple[bool | None, str | None]:
    """Whether an entry outside the target's groups is eligible: True, False, or None (unknown), and why not."""
    if present is None:
        return None, "the operation's query did not run (twice)"
    if not present:
        return False, "no call of its operation with its operand type"
    if compiled is None:
        return None, "its compilation did not finish (twice)"
    return (True, None) if compiled else (False, "it does not compile in the factored query")


def rank(rows: Sequence[Mapping]) -> tuple[Mapping | None, list[str]]:
    """The top-ranked eligible entry (`protection.select`'s order: more admission pairs, then a larger call overlap,
    then the smaller source CVE id) and why that is undecided (empty if it is decided). An unknown call overlap may
    be anything from 0 to 1, and an entry of unknown eligibility may be eligible: the winner is decided only if, at
    its worst, it still beats every other entry that may be eligible at that entry's best."""
    def key(r, unknown):
        return -r["pairs_completed"], -(r["call_overlap"] if r["call_overlap"] is not None else unknown), \
            r["source_cve"]
    eligible = [r for r in rows if r["eligible"] is True]
    maybe = [r for r in rows if r["eligible"] is None]
    if not eligible:
        return None, [f"{r['entry']}: {r['why']}" for r in maybe]
    winner = min(eligible, key=lambda r: key(r, 0.0))
    rivals = [r for r in (*eligible, *maybe) if r is not winner and key(r, 1.0) < key(winner, 0.0)]
    return winner, [f"{r['entry']} could outrank {winner['entry']}: "
                    + (r["why"] if r["eligible"] is None else "a call overlap is unknown") for r in rivals]


def _predict(runner, query: Path, case: Case) -> tuple[bool | None, bool | None]:
    row = case_row(runner, query, case)
    return row["positive"], row.get("positive_with_sink")


# -- 4. arms -----------------------------------------------------------------------------------------------------------

def arms(d: Draw, s: Mapping, f: Mapping, o: Mapping, paths: LwtPaths) -> dict:
    """§4's arms for draw D as frozen queries, with their hashes and whether each compiles (`compile_status`; the
    freeze check fails on one that does not). `original` is QLCoder's query untouched (its labelled rejected
    diagnostic when the run accepted none). Each swap is the factored host with its slot replaced
    (`protection.install`), nothing else changed; without an accepted factoring none is built (an integration
    failure). Without an offer the learned arm falls back to the original query (§2 Offer, counted), and the no-
    conditions and simple-memory arms, which need the offered entry, do not run. D-085's swaps (EXTENSIONS) join the
    built-in arm's slot and the offered entry's, if any, and the all-entries rung's members, as the offer recorded
    the rung (`combined`, `build_extensions`), after §4's arms, which they leave as they were."""
    table: dict[str, dict] = {"original": _arm(s) if s.get("query") else
                              {"status": "missing", "why": f"QLCoder left no query ({s['status']})"}}
    if f["status"] != "accepted":
        table.update({a: {"status": "not_built", "why": f"no factored host: factoring {f['status']}"}
                      for a in (*SWAPS, *EXTENSIONS)})
        return {"status": "done", "arms": _compiled(table, paths)}
    host, out, cwe = Path(f["host"]["query"]), d.dir / "arms", _manifest(paths, d.cve)["cwe"]
    shutil.rmtree(out, ignore_errors=True)                  # an unfinished earlier attempt's packs
    from lwt.reference_rule import library as reference_library
    slots = {"none": NONE_SLOT, "builtin": builtin_slot(cwe), "hand_written": reference_library(strict=False)}
    rec: dict[str, Any] = {"status": "done", "host": f["host"], "offered": o.get("offered"),
                           "combined": o["combined"]}
    if o.get("offered"):
        if file_sha256(Path(o["offered"]["code"])) != o["offered"]["code_sha256"]:
            raise SystemExit(f"{o['offered']['code']} changed since it was offered")
        code = Path(o["offered"]["code"]).read_text()
        slots.update(learned=slot_library(code), learned_no_conditions=slot_library(code, conditions=False))
        component = simple_memory_component(o["offered"]["source_cve"])
        if component:
            slots["simple_memory"] = component["code"]
            rec["simple_memory"] = {k: component[k] for k in ("library", "component", "code_hash")}
        else:
            table["simple_memory"] = {"status": "missing",
                                      "why": f"{SIMPLE_MEMORY} has no component from {o['offered']['source_cve']}"}
    else:
        table["learned"] = {**_arm(s), "status": "fallback", "why": o.get("why")}
        for a in ("learned_no_conditions", "simple_memory"):
            table[a] = {"status": "not_built", "why": f"no entry was offered ({o.get('why')})"}
    codes = member_codes(d.fit, o["combined"])
    table.update(build_extensions(host, slots["builtin"], slots.get("learned"),
                                  [slot_library(c) for c in codes[1 if o.get("offered") else 0:]], o["combined"], out))
    for arm, text in slots.items():
        q = install(host, text, out / arm)
        table[arm] = {"status": "built", **_hashes(q), "slot_sha256": file_sha256(q.parent / "ContainmentGuard.qll")}
    return {**rec, "arms": _compiled({a: table[a] for a in ("original", *SWAPS, *EXTENSIONS)}, paths)}


def _arm(s: Mapping) -> dict:
    return {"status": s["status"], **{k: s[k] for k in ("query", "hash", "pack_digest", "compiles", "compile_error")
                                      if k in s}}


def combined(fit: Path, o: Mapping, host: Path, vulnerable: Case, runner, out: Path) -> dict:
    """Candidate A's all-entries rung for the offer O on the factored HOST, from public inputs only, before any arm is
    built. Its members are the entries of FIT (unchanged since the offer) that are admitted and outside the target's
    groups (the offer's leave-group-out; its operation filter is not applied here), compile in HOST (the offer's
    measurement, else one made here, retried once) and keep the target's public vulnerable alert under the offer's
    historical consistency check (`protection.consistency`; the offered entry passed it in the offer): the offered
    entry first, then by entry. With more than one member, their learned-only disjunction (prerequisites kept,
    unscoped; `protection.learned_union`) must keep the alert too. The rung exists with one member, or with more when
    that check keeps it. Scratch under OUT. {"members": [{entry, source_cve, code_sha256}], "entries": each entry's
    operation filter, compile, consistency and why it is out, "admitted_by_dropped_filter": the members the operation
    filter would have left out, "set_consistency", "combined", "why"}."""
    if tree_digest(fit) != o["fit"]["digest"]:
        raise SystemExit(f"{fit} changed since the offer")
    rows, offered = {r["entry"]: r for r in o["entries"]}, (o.get("offered") or {}).get("entry")
    predict, entries, members = partial(_predict, runner), [], []
    for e in sorted(load_fit(fit), key=lambda e: (e.ref != offered, e.ref)):
        row = rows[e.ref]
        x = {"entry": e.ref, "source_cve": e.source_cve, "code_sha256": file_sha256(e.code),
             "operation_present": row.get("operation_present")}
        if not e.admitted or row["shares"]:
            x["out"] = "not admitted" if not e.admitted else f"its source shares {row['shares']} with the target"
        else:
            if "compiles" in row:
                x["compiles"] = row["compiles"]
            else:
                q = install(host, slot_library(e.code.read_text()), out / e.ref / "entry")
                x["compiles"] = _twice(lambda: compile_status(runner, q), key="compiles")["compiles"]
            if x["compiles"] is not True:
                x["out"] = "it does not compile in the factored query" if x["compiles"] is False else \
                    "its compilation did not finish (twice)"
            else:
                x["consistency"] = o["consistency"] if e.ref == offered else consistency(
                    host, slot_library(e.code.read_text()), out / "added" / e.ref, vulnerable, predict)
                if x["consistency"] != "kept":
                    x["out"] = f"its consistency check: {x['consistency']}"
        entries.append(x)
        if "out" not in x:
            members.append((x, e.code.read_text()))
    together = consistency(host, learned_union([slot_library(code) for _, code in members]), out / "set", vulnerable,
                           predict) if len(members) > 1 else None
    ok = len(members) == 1 or together == "kept"
    return {"members": [{k: x[k] for k in ("entry", "source_cve", "code_sha256")} for x, _ in members],
            "entries": entries,
            "admitted_by_dropped_filter": [x["entry"] for x, _ in members if x["operation_present"] is not True],
            "set_consistency": together, "combined": ok,
            "why": None if ok else "no entry compiles and keeps the vulnerable alert" if not members
            else f"the set's check: {together}"}


def member_codes(fit: Path, rung: Mapping) -> list[str]:
    """The code of each member of the all-entries RUNG (`combined`), in order, read from FIT and checked against the
    hash the rung recorded."""
    codes = []
    for m in rung["members"]:
        code = fit / m["entry"] / "entry.qll"
        if file_sha256(code) != m["code_sha256"]:
            raise SystemExit(f"{code} changed since the offer")
        codes.append(code.read_text())
    return codes


def build_extensions(host: Path, builtin: str, learned: str | None, others: Sequence[str], rung: Mapping,
                     out: Path) -> dict:
    """D-085's swaps (EXTENSIONS) on the factored HOST under OUT/<arm>, the same for a draw built now (`arms`) and a
    recorded one (`extension_packs`): scoped_union_top1, the offered entry alone, scoped (BUILTIN with LEARNED, its
    slot library: d860365's slot), only with an offer; scoped_union, every member of the all-entries RUNG scoped
    (LEARNED, if offered, then OTHERS' slot libraries), only where the rung exists; union, every member unscoped (the
    scope ablation, the same membership). With the offered entry the only member the first two are one slot, built
    once under scoped_union and named by both. Arm -> {status "built", query, hash, pack_digest, slot_sha256} or
    {status "not_built", why}."""
    def built(arm: str, text: str) -> dict:
        q = install(host, text, out / arm)
        return {"status": "built", **_hashes(q), "slot_sha256": file_sha256(q.parent / "ContainmentGuard.qll")}
    every = [*([learned] if learned else []), *others]
    if learned and not others:
        top1 = built("scoped_union", extension_library(builtin, learned))
        packs = {"scoped_union": top1, "scoped_union_top1": dict(top1)}
    else:
        packs = {"scoped_union": built("scoped_union", extension_library(builtin, every)) if rung["combined"] else
                 {"status": "not_built", "why": f"the all-entries rung is skipped ({rung['why']})"},
                 "scoped_union_top1": built("scoped_union_top1", extension_library(builtin, learned)) if learned else
                 {"status": "not_built", "why": "no entry was offered"}}
    return {**packs, "union": built("union", extension_library(builtin, every, scoped=False)) if every else
            {"status": "not_built", "why": "the all-entries rung has no member"}}


# -- 4b. D-085's ladders: the method's selection, made here from public inputs only -------------------------------------

LADDER_ARMS = tuple(dict.fromkeys(a for candidates in LADDERS.values() for a in candidates))   # each arm tested once
PAIR_WORDS = {"pass": "passes QLCoder's pair test", "fail": "fails QLCoder's pair test",
              "error": "has an evaluation error", "unscorable": "is unscorable (no annotated fix method)",
              "not tested": "was not built or does not compile"}


def ladders(d: Draw, s: Mapping, f: Mapping, a: Mapping, paths: LwtPaths) -> dict:
    """D-085's ladders for draw D (LADDERS), selected on the target side from public inputs only (D-086; reviews V2-002
    to V2-004; `select`). The candidates' compile retries come first (review V2-012): a candidate whose build compile
    failed or did not finish is compiled once more, as the freeze check would (`validated_arms`, `retry_compile`), and
    the attempt is logged in the draw's compiles.jsonl, which the freeze check then reuses rather than compiling the
    pack again; the ladders select among the candidates that compile in the end, the arms the freeze exports. The draw
    record carries the selections, frozen with the arm table, and the scorer applies them as recorded."""
    runner = None

    def retry(arm: str, x: Mapping) -> dict:
        nonlocal runner
        runner = runner or _runner(paths)
        return retry_compile(d.dir / "compiles.jsonl", arm, x, runner)
    candidates = {arm: x for arm, x in a["arms"].items() if arm in LADDER_ARMS}
    valid, _, problems = validated_arms({"arms": candidates}, memory.jsonl(d.dir / "compiles.jsonl"), retry)
    if problems:
        raise SystemExit(f"{d.label}: " + "; ".join(problems))
    table = {arm: {**x, "compiles": valid.get(arm) is not None} for arm, x in a["arms"].items()}
    return {"status": "done", "combined": a.get("combined"),
            **select(paths, d.cve, s["run_id"], table, f["status"] == "accepted", d.dir / "ladders")}


def select(paths: LwtPaths, cve: str, run_id: str, table: Mapping, factored: bool, out: Path) -> dict:
    """The ladders' selections for a draw of CVE with arm TABLE: with an accepted factoring (FACTORED), each candidate
    arm that was built and compiles runs on CVE's public reference pair and is judged by QLCoder's own pair test,
    upstream's evaluation in RUN_ID's copy of upstream (`run_pair_tests`, its scratch under OUT); `selections` then
    picks per ladder. Arms that name one pack (scoped_union and scoped_union_top1 with one eligible entry) share one
    test."""
    queries = {arm: x["query"] for arm in LADDER_ARMS if (x := table.get(arm) or {}).get("query")
               and x.get("compiles") is True} if factored else {}
    first: dict[str, str] = {}                  # query -> the first arm naming it, the one tested
    for arm, q in queries.items():
        first.setdefault(q, arm)
    got = run_pair_tests(paths, cve, run_id, {arm: q for q, arm in first.items()}, out) if queries else {"tests": {}}
    tests = {arm: got["tests"][first[q]] for arm, q in queries.items() if first[q] in got["tests"]}
    return {**{k: got.get(k) for k in ("run", "fix_methods", "unscorable")}, "tests": tests,
            "ladders": selections(table, tests, factored)}


def run_pair_tests(paths: LwtPaths, cve: str, run_id: str, queries: Mapping[str, str], out: Path) -> dict:
    """`lwt.qlcoder_pair` on QUERIES (arm -> frozen query) in a process of its own, since it sets upstream up in its
    environment, logged to OUT/pair_tests.log: its record (OUT/pair_tests.json)."""
    shutil.rmtree(out, ignore_errors=True)                  # an unfinished earlier attempt's scratch
    out.mkdir(parents=True)
    cmd = [sys.executable, "-m", "lwt.qlcoder_pair", "--cve", cve, "--run", run_id, "--out", str(out),
           *(x for arm, q in queries.items() for x in ("--query", f"{arm}={q}"))]
    if _run(cmd, paths=paths, log=out / "pair_tests.log") != 0 or not (out / "pair_tests.json").is_file():
        raise SystemExit(f"{cve}: QLCoder's pair test did not finish (see {out / 'pair_tests.log'})")
    return _json(out / "pair_tests.json")


def selections(table: Mapping, tests: Mapping[str, Mapping], factored: bool) -> dict:
    """Each ladder's selection (LADDERS) for a draw's arm TABLE from its candidates' TESTS (arm -> a test of
    `qlcoder_pair.pair_tests`): the first candidate that passes QLCoder's own pair test, else the last, QLCoder's
    untouched query, whatever its own test (the floor; D-086), which a ladder also takes at once without an accepted
    factoring (not FACTORED). A candidate that failed, erred or is unscorable is passed over, and so is one without a
    test (not built, or not compiling). Ladder -> {"candidates", "selected" (None when the floor has no query either),
    "tests": [each candidate tried, its verdict, query and both versions' database and result keys and upstream's
    evaluation], "why"}."""
    out = {}
    for name, candidates in LADDERS.items():
        floor = candidates[-1]
        has_floor = bool((table.get(floor) or {}).get("query"))
        if not factored:
            out[name] = {"candidates": list(candidates), "selected": floor if has_floor else None, "tests": [],
                         "why": f"no accepted factoring: {floor}, untouched"}
            continue
        tried = []
        for arm in candidates:
            test = tests.get(arm)
            tried.append({"arm": arm, "pair": test["pair"] if test else "not tested",
                          **({k: test[k] for k in ("query", "vulnerable", "fixed")} if test else {})})
            if tried[-1]["pair"] == "pass":
                break
        selected = tried[-1]["arm"] if tried[-1]["pair"] == "pass" else floor if has_floor else None
        why = "; ".join(f"{x['arm']} {PAIR_WORDS[x['pair']]}" for x in tried)
        out[name] = {"candidates": list(candidates), "selected": selected, "tests": tried,
                     "why": why if tried[-1]["pair"] == "pass" else f"{why}: {selected or 'nothing'}, the floor"}
    return out


def compile_status(runner, query: Path) -> dict:
    """Whether frozen QUERY compiles (`CodeQLRunner.compile`): {"compiles": True}, or False with CodeQL's error, or
    None when the compilation did not finish (a timeout), which is never taken for a compiling query."""
    from lwt.codeql_runner import CodeQLError
    try:
        runner.compile(query)
    except CodeQLError as e:
        return {"compiles": False if e.kind is ErrorKind.COMPILE else None, "compile_error": str(e)}
    return {"compiles": True}


def _compiled(table: Mapping[str, dict], paths: LwtPaths) -> dict:
    """TABLE with each arm that has a query given its compile status, each distinct query compiled once."""
    queries = sorted({a["query"] for a in table.values() if a.get("query")})
    runner = _runner(paths) if queries else None
    status = {q: compile_status(runner, Path(q)) for q in queries}
    return {name: {**a, **status[a["query"]]} if a.get("query") else dict(a) for name, a in table.items()}


# -- 5. controls -------------------------------------------------------------------------------------------------------

def scratch(d: Draw, s: Mapping, f: Mapping, paths: LwtPaths) -> dict:
    """§4's scratch control: the library stream's builder (`SCRATCH_BUILDER`) makes a rule for the target from its
    own public fix in its own run, and the rule is installed on the same factored host as the swaps. Its runs (the
    rule's and its lift's) are listed, so their windows and tokens are charged. Without the builder the record is
    pending (written by a later run); a run that left no summary is a harness error and is not started again."""
    if f["status"] != "accepted":
        return {"status": "not_run", "why": f"no factored host ({f['status']})", "arm": None}
    builder = scratch_builder()
    if builder is None:
        return {"status": "pending", "why": f"no scratch builder: {SCRATCH_BUILDER} is not importable (s6-library)",
                "arm": None}
    host = Path(f["host"]["query"])
    run_id, new = _started(d, "controls/scratch", "s", paths)
    # Every run id lwt.library.scratch may use: its lift, the one re-lift of an unusable lift, and its own. Recorded
    # before any window (review S6R-008), so a run that leaves no summary is still charged for all of them; a summary's
    # `runs` (every id it used) is charged when there is one.
    planned = [f"{run_id}-lift", f"{run_id}-lift2", run_id]
    if new:
        _write(d.dir / "controls" / "scratch.runs.json", planned)
        builder(s["run_id"], host, run_id, paths=paths)
    summary = _json(paths.runs / run_id / "scratch_summary.json")
    if summary is None:                                   # its runs' tokens are still charged (the manifest's ledger)
        return {"run_id": run_id, "status": "error", "error_kind": ErrorKind.HARNESS.value, "runs": planned,
                "arm": None, "rule": None, "why": f"no scratch summary ({run_id}): the run did not finish"}
    rule = summary.get("rule")
    rec = {"run_id": run_id, "runs": list(summary.get("runs") or planned),
           "status": "stopped" if summary.get("stopped") else "built" if rule else "no_rule",
           "why": summary.get("stopped") or summary.get("why"), "rule": None, "arm": None}
    if rule:
        code = Path(rule["dir"]) / "entry.qll"
        rec["rule"] = {"path": str(code), "hash": file_sha256(code)}
        out = d.dir / "controls" / "scratch"
        shutil.rmtree(out, ignore_errors=True)           # an unfinished earlier attempt's pack
        q = install(host, slot_library(code.read_text()), out / "arm")
        rec["arm"] = {"status": "built", **_hashes(q), "slot_sha256": file_sha256(q.parent / "ContainmentGuard.qll"),
                      **compile_status(_runner(paths), q)}
    return rec


def scratch_builder() -> Callable[..., dict] | None:
    module, _, name = SCRATCH_BUILDER.partition(":")
    try:
        return getattr(importlib.import_module(module), name)
    except (ImportError, AttributeError):
        return None


def simple_memory_stage5(d: Draw, s: Mapping, paths: LwtPaths) -> dict:
    """§4's simple memory as run in Stage 5: Stage 5's memory target path (condition M on sonnet55-M-p1, with its own
    retrieval, offer and adaptation), its recognizer given the public reference pair only (S6-003). Its query is
    frozen and hashed here, and evaluated only after the freeze check (deferred). A draw whose QLCoder run left no
    query has no arms (lwt.stage6_records), so it is not run there."""
    if not s.get("query"):
        return {"status": "not_run", "query": None, "why": "the draw's QLCoder run left no query: it has no arms"}
    run_id, new = _started(d, "controls/simple_memory_stage5", "t", paths)
    if new:
        qlcoder(paths, run_id, d.cve, condition="M", stage=STAGE_CONTROL, replicate=d.k, library=SIMPLE_MEMORY,
                public_reference=True)
    rec = _with_compile(query_record(paths.runs / run_id / "run_summary.json",
                                     d.dir / "controls" / "simple_memory_stage5",
                                     unit=_json(paths.runs / f"{run_id}.unit.json")), paths)
    selection = _json(paths.runs / run_id / "memory" / "selection.json") or {}
    return {"run_id": run_id, **rec, "memory": {"library": selection.get("library"), "digest": selection.get("digest"),
                                                "offered": [x["component"] for x in selection.get("offered") or []]}}


def matched_compute(d: Draw, s: Mapping, paths: LwtPaths) -> dict:
    """§4's matched compute: the draw's QLCoder run continued for MATCHED_WINDOWS windows with pair-test feedback only
    (lwt.qlcoder_continue); the last query that passes the pair test is kept (frozen rule). Only a run that ran its
    course (accepted, or every iteration without acceptance) is continued."""
    if not (s["status"] == "accepted" or s["status"] == "rejected" and s["error_kind"] == ErrorKind.SYNTHESIS.value):
        return {"status": "not_run", "query": None,
                "why": f"the draw's run did not run its course ({s['status']}, {s.get('error_kind')})"}
    run_id, new = _started(d, "controls/matched_compute", "t", paths)
    if new:
        _run([sys.executable, "-m", "lwt.qlcoder_continue", "--run", s["run_id"], "--run-id", run_id,
              "--windows", str(MATCHED_WINDOWS), "--stage", STAGE_CONTROL], paths=paths,
             log=paths.runs / f"{run_id}.log")
    summary = _json(paths.runs / run_id / "run_summary.json") or {}
    return {"run_id": run_id, "continued_from": s["run_id"], "kept_from": summary.get("kept_from"),
            **_with_compile(query_record(paths.runs / run_id / "run_summary.json",
                                         d.dir / "controls" / "matched_compute"), paths)}


def _with_compile(rec: dict, paths: LwtPaths) -> dict:
    """A control's query record with its frozen query's compile status, if it has a query."""
    return {**rec, **compile_status(_runner(paths), Path(rec["query"]))} if rec.get("query") else rec


# -- 6. the draw, its lane, and the driver -----------------------------------------------------------------------------

def run_draw(d: Draw, paths: LwtPaths, code: Mapping | None = None) -> dict:
    """Every step of draw D in order (each record written once; see the module's docstring), then its manifest; CODE
    is the code state the caller started with (now, by default)."""
    s = _step(d, "synthesis", lambda: synthesis(d, paths))
    f = _step(d, "factoring", lambda: factoring(d, s, paths))
    o = _step(d, "offer", lambda: offer(d, f, paths))
    a = _step(d, "arms", lambda: arms(d, s, f, o, paths))
    lad = _step(d, "ladders", lambda: ladders(d, s, f, a, paths))
    skipped = {"status": "not_run", "query": None, "arm": None,
               "why": "skipped: a development schedule without the end-to-end controls"}
    c = {"scratch": _step(d, "controls/scratch", lambda: scratch(d, s, f, paths) if d.controls else skipped),
         "simple_memory_stage5": _step(d, "controls/simple_memory_stage5",
                                       lambda: simple_memory_stage5(d, s, paths) if d.controls else skipped),
         "matched_compute": _step(d, "controls/matched_compute",
                                  lambda: matched_compute(d, s, paths) if d.controls else skipped)}
    m = manifest(d, {"synthesis": s, "factoring": f, "offer": o, "arms": a, "ladders": lad, "controls": c}, paths,
                 code or code_state(REPO_ROOT))
    _write(d.dir / "manifest.json", m)
    return m


def draw_status(s: Mapping, f: Mapping, o: Mapping) -> tuple[str, str]:
    """The draw's one status for the scorer (`lwt.stage6_records.STATUSES`; §5 accounting) and why. In order: QLCoder
    left no query; the factoring was not accepted (an integration failure); no entry was offered (a fallback,
    counted); no query passed the pair test, so the factored one is a labelled rejected diagnostic (its arms count
    for the success rule; end to end a non-win); or "scored"."""
    rejected = (f"no query passed the pair test ({s.get('error_kind')}: {s.get('why')}); its last compiling query "
                "is a labelled rejected diagnostic") if s["status"] != "accepted" else ""
    if not s.get("query"):
        return "no_query", f"QLCoder left no query ({s.get('error_kind')}: {s.get('why')})"
    if f["status"] != "accepted":
        return "integration_failure", "; ".join(x for x in (f"factoring {f['status']}: "
                                                            f"{'; '.join(f.get('why') or [])}", rejected) if x)
    if not o.get("offered"):
        return "fallback", "; ".join(x for x in (str(o.get("why")), rejected) if x)
    return ("rejected_synthesis", rejected) if rejected else ("scored", "")


def manifest(d: Draw, records: Mapping[str, Any], paths: LwtPaths, code: Mapping) -> dict:
    """The draw's terminal record: its one status for the scorer and its reason (`draw_status`), the offer, the arm
    table (each arm with its query, the query's hash and its pack's digest, or why it has none), the target-side
    artifacts with their hashes, the tokens of each run it made (the ledger's settled usage; unresolved invocations
    listed, never zero) and every step's record. RUN_STATUS is "incomplete" while a control is pending. A draw whose
    arms include D-085's swaps (`arms` since D-085) also carries its ladders' selections (`ladders`) in its record."""
    s, f, o, c = records["synthesis"], records["factoring"], records["offer"], records["controls"]
    table = dict(records["arms"]["arms"])
    table["scratch"] = c["scratch"].get("arm") or {"status": c["scratch"]["status"], "why": c["scratch"].get("why")}
    for name in ("simple_memory_stage5", "matched_compute"):
        table[name] = _arm(c[name]) if c[name].get("query") else {"status": c[name]["status"],
                                                                  "why": c[name].get("why")}
    status, reason = draw_status(s, f, o)
    unrun = [f"{a}: {x['status']} ({x.get('why')})" for a, x in table.items() if not x.get("query")]
    offered = o.get("offered")
    names = settings(table)
    record = draw_record(d.cve, d.cve, d.k, status, note="; ".join(x for x in (reason, *unrun) if x),
                         offer={"entry": offered["entry"], "source_cve": offered["source_cve"],
                                "sha256": offered["code_sha256"]} if offered else None,
                         arms={a: None if status == "no_query" else table[a].get("query") for a in names},
                         ladders=(records.get("ladders") or {}).get("ladders") if names != ARMS else None)
    record["arm_status"] = {a: arm_status(table[a]) for a in names}
    record["synthesis"] = {a: v for a in SYNTHESIZED                    # arm -> "accepted" or "rejected" (the scorer's
                           if (v := synthesis_outcome(s if a == "original" else c[a]))}   # shape); none if never run
    runs = {"synthesis": s.get("run_id"), "factoring": f.get("run_id"),
            **{f"scratch:{r}": r for r in c["scratch"].get("runs") or ()},
            "simple_memory_stage5": c["simple_memory_stage5"].get("run_id"),
            "matched_compute": c["matched_compute"].get("run_id")}
    from lwt.budget import Ledger
    ledger = Ledger(paths.ledger) if paths.ledger.exists() else None
    return {"name": d.name, "target": d.cve, "cve": d.cve, "draw": d.k, "status": status, "reason": reason,
            "record": record, "offer": {k: o.get(k) for k in ("status", "offered", "selected", "consistency", "why",
                                                              "fit", "combined")},
            "arms": {a: table[a] for a in names},
            "run_status": "incomplete" if any(r["status"] == "pending" for r in c.values()) else "complete",
            "artifacts": {"factored_host": f.get("host"), "factoring_diff": f.get("diff"),
                          "offer": _file_hash(d.dir / "offer.json"), "scratch_rule": c["scratch"].get("rule"),
                          **({"ladders": _file_hash(d.dir / "ladders.json")} if records.get("ladders") else {})},
            "runs": {k: v for k, v in runs.items() if v},
            "tokens": {k: ledger.run_usage(v) for k, v in runs.items() if v} if ledger else None,
            "records": dict(records), "code": dict(code), "written": _now()}


SYNTHESIZED = ("original", "simple_memory_stage5", "matched_compute")   # the arms a QLCoder run produces


def settings(table: Mapping) -> tuple[str, ...]:
    """The arms a draw's arm TABLE (or a manifest's) exports: §4's ARMS, and D-085's swaps where it has them (every draw
    built since D-085; earlier draws keep exactly their recorded arms)."""
    return (*ARMS, *(a for a in EXTENSIONS if a in table))


def synthesis_outcome(rec: Mapping) -> str | None:
    """A QLCoder run's terminal outcome for the draw record's `synthesis` (S6-SCORE-003, writer side; the scorer reads
    arm -> "accepted" or "rejected"): "accepted" (a query passed the pair test) or "rejected" (none did: a diagnostic
    at most), kept apart from whether its exported query compiles (`arm_status` may say "unavailable"); None if the
    run never started, and the record then leaves the arm out."""
    terminal = rec.get("terminal")
    return None if terminal is None else "accepted" if terminal["status"] == "accepted" else "rejected"


def arm_status(a: Mapping) -> str:
    """An arm's terminal status for the scorer (the draw record's `arm_status`; review S6R-004): an end-to-end output
    ("accepted": a query that passed the pair test, or "built"/"fallback" for a swap), a labelled
    "rejected_diagnostic" (scored under §5, never an end-to-end output), or why there is no query."""
    return "rejected_diagnostic" if a["status"] == "rejected" else a["status"]


def lane(paths: LwtPaths, name: str, cve: str) -> list[dict]:
    """CVE's draws in order, each under the CVE's lock (D-047), which in-process steps and the processes they start
    inherit. A draw with a complete manifest is done."""
    out, code = [], code_state(REPO_ROOT)               # the code this lane runs, as it starts
    for d in (x for x in draws(paths, name) if x.cve == cve):
        if d.k in cuts(paths, name):                    # cut (§8): never started again
            continue
        m = _json(d.dir / "manifest.json")
        if m and m["run_status"] == "complete":
            out.append(m)
            continue
        if STOP.is_set():
            raise Stopped(f"{cve}'s lane stopped before {d.label}")
        with cve_lock(cve, paths.data) as held:
            os.environ.update(held)
            try:
                out.append(run_draw(d, paths, code))
            finally:
                os.environ.pop(CVE_LOCK_ENV, None)
    return out


def run(paths: LwtPaths, name: str, targets: Sequence[str], fits: Sequence[Path], *, batch: str | None = None,
        development: bool = False, seeds: Mapping[str, str] | None = None, controls: bool = True) -> dict:
    """Schedule NAME's draws (`schedule`), then run one lane per target in parallel, each a process of its own logged
    to <root>/lane-<CVE>.log, and wait for all. Start it in a process group of its own (`setsid`); the operator stops
    it with SIGTERM to that group, and a restart resumes every draw (D-057)."""
    schedule(paths, name, targets, fits, batch=batch, development=development, seeds=seeds, controls=controls)
    procs = {}
    for cve in targets:
        log = (root(paths, name) / f"lane-{cve}.log").open("a")
        procs[cve] = subprocess.Popen([sys.executable, "-m", "lwt.stage6_target", "lane", "--name", name,
                                       "--target", cve], stdout=log, stderr=subprocess.STDOUT,
                                      env={**os.environ, "LWT_DATA_ROOT": str(paths.data)})
    codes, cut_draws = {cve: p.wait() for cve, p in procs.items()}, cuts(paths, name)
    return {"lanes": codes, "draws": {d.label: "cut" if d.k in cut_draws else
                                      {k: m.get(k) for k in ("status", "reason", "run_status")}
                                      if (m := _json(d.dir / "manifest.json")) else "no manifest"
                                      for d in draws(paths, name)}}


# -- the freeze check and the scorer's inputs --------------------------------------------------------------------------

DISPOSITIONS = ("accepted", "rejected")
NOT_FACTORED = (*SWAPS, *EXTENSIONS, "scratch")     # the arms built on the factored host


def read_diff(paths: LwtPaths, name: str, cve: str, k: int, disposition: str, why: str | None = None) -> dict:
    """The operator's reading of draw K's whole-pack factoring diff (S6-008), bound to its hash, with a disposition
    (pre-launch review S6-PL-007): "accepted", or "rejected" with WHY. A rejection exports the draw as an integration
    failure: no arm built on the factored host (the swaps, scratch) is exported, and the original query and the
    controls that do not depend on it are (`freeze_check`). It may change until the schedule is frozen."""
    if disposition not in DISPOSITIONS or (disposition == "rejected" and not why):
        raise SystemExit("a disposition is accepted, or rejected with why")
    if (root(paths, name) / "freeze.json").exists():
        raise SystemExit(f"{name} is frozen: its dispositions are fixed")
    d = next(x for x in draws(paths, name) if x.cve == cve and x.k == k)
    f = _json(d.dir / "factoring.json")
    if not (f and f.get("diff")):
        raise SystemExit(f"{d.label} has no factoring diff")
    rec = {"diff": f["diff"]["path"], "hash": file_sha256(Path(f["diff"]["path"])), "at": _now(),
           "disposition": disposition, "why": why}
    if rec["hash"] != f["diff"]["hash"]:
        raise SystemExit(f"{rec['diff']} changed since the factoring recorded it")
    _write(d.dir / "factoring.read.json", rec)
    return rec


def cut(paths: LwtPaths, name: str, k: int, why: str) -> dict:
    """Cut draw K of schedule NAME (protocol §8's cut order: the second draw on the backup target), with its time, once
    (pre-launch review S6-PL-004). The lane starts it no more; the freeze and the export leave it out and name it, and
    what it ran before the cut stays, with its costs, for the audit (`draw_audit`)."""
    d = next((x for x in draws(paths, name) if x.k == k), None)
    if k != 2 or d is None:
        raise SystemExit(f"§8 cuts only a second draw, and {name} must schedule it")
    if (root(paths, name) / "freeze.json").exists() or ((_json(d.dir / "manifest.json") or {}).get("run_status")
                                                        == "complete"):
        raise SystemExit(f"{d.label} is complete or frozen: it is not cut")
    rec = {"draw": k, "why": why, "at": _now(), "started": (d.dir / "synthesis.run").exists()}
    _write_once(root(paths, name) / "cuts" / f"d{k}.json", rec)
    return rec


def cuts(paths: LwtPaths, name: str) -> dict[int, dict]:
    """Schedule NAME's cut draws, by draw number."""
    return {r["draw"]: r for r in (_json(p) for p in sorted((root(paths, name) / "cuts").glob("d*.json")))}


def validated_arms(m: Mapping, attempts: Sequence[Mapping] = (),
                   retry: Callable[[str, Mapping], dict] | None = None) -> tuple[dict, dict, list[str]]:
    """A manifest's arm table as the scorer may receive it (reviews S6R-005, S6R-006): each arm that has a query,
    with its query hash and complete pack digest still true of its files, and a successful compile, as {query, hash,
    pack_digest}; None otherwise. A compile counts by the latest recorded attempt on that pack (its query path, hash
    and pack digest, whichever arm names it; ATTEMPTS), else by the build's. A pack whose build compile failed or did
    not finish, and that has no recorded attempt yet, is tried once more with RETRY (arm, arm record) -> status, if
    given; every arm naming it, and every later check, reuses that one result (round 2). An arm whose files changed is
    a problem; one that still does not compile is unavailable, with its reason. Returns (table, unavailable,
    problems)."""
    table, unavailable, problems, attempts = {}, {}, [], list(attempts)
    for arm in settings(m["arms"]):
        a = m["arms"].get(arm) or {}
        table[arm] = None
        if not a.get("query"):
            continue
        if why := _hash_problems(a):
            problems += [f"arm {arm}: {w}" for w in why]
            continue
        key = (a["query"], a["hash"], a["pack_digest"])
        recorded = [x for x in attempts if (x["query"], x["hash"], x["pack_digest"]) == key]
        status = recorded[-1] if recorded else a
        if status.get("compiles") is not True and retry is not None and not recorded:
            status = retry(arm, a)
            attempts.append(status)
        if status.get("compiles") is True:
            table[arm] = {k: a[k] for k in ("query", "hash", "pack_digest")}
        else:
            unavailable[arm] = f"does not compile: {status.get('compile_error') or 'no compile status recorded'}"
    return table, unavailable, problems


def retry_compile(log: Path, arm: str, a: Mapping, runner) -> dict:
    """ARM's pack (A: its query, hash and pack digest) compiled once more against the same bytes, the attempt appended
    to LOG (a draw's compiles.jsonl), which `validated_arms` reads so that no later check compiles that pack again."""
    status = {"at": _now(), "arm": arm, **{k: a[k] for k in ("query", "hash", "pack_digest")},
              **compile_status(runner, Path(a["query"]))}
    memory.append_jsonl(log, status)
    return status


def freeze_check(paths: LwtPaths, name: str) -> dict:
    """Before any hidden scoring (§6): every scheduled draw has a complete manifest; every query it exports has its
    query hash, a complete pack digest and a successful compile, still true of its files (`validated_arms`); an arm
    whose compile failed or did not finish is compiled once more against the same bytes before the freeze (each
    attempt logged in the draw's compiles.jsonl), and one that still does not compile is exported as unavailable,
    with its reason, rather than holding back every draw (review S6R-006); the draw's other target-side artifacts
    (the factored host, the factoring diff, the offer, the scratch rule) still have their hashes; its draw record
    names exactly its arms' queries; and the operator has read each accepted factoring's diff and recorded its
    disposition (S6-008, S6-PL-007): a rejected one makes the draw an integration failure whose arms built on the
    factored host are not exported. A cut draw (`cut`) needs nothing and is listed apart, with what it cost. On
    success, freeze.json keeps each draw's validated arm table, its unavailable arms, its record's other fields, its
    disposition and its manifest's hash, and the cut draws, written once; a later check (which compiles nothing) must
    find the same."""
    out = root(paths, name) / "freeze.json"
    frozen, runner, cut_draws = _json(out), None, cuts(paths, name)
    problems, checked, cut_list = [], {}, []
    for d in draws(paths, name):
        if d.k in cut_draws:
            cut_list.append({"label": d.label, "target": d.cve, **cut_draws[d.k], **draw_audit(paths, d)})
            continue
        m = _json(d.dir / "manifest.json")
        if m is None:
            problems.append(f"{d.label}: no manifest (the draw never finished)")
            continue
        if m["run_status"] != "complete":
            problems.append(f"{d.label}: incomplete: " + ", ".join(a for a, x in m["arms"].items()
                                                                     if x["status"] == "pending"))

        def retry(arm: str, a: Mapping, d: Draw = d) -> dict:
            nonlocal runner
            runner = runner or _runner(paths)
            return retry_compile(d.dir / "compiles.jsonl", arm, a, runner)
        read = _json(d.dir / "factoring.read.json") if m["records"]["factoring"]["status"] == "accepted" else None
        rejected = bool(read) and read.get("disposition") == "rejected"
        arms = {**m["arms"], **({a: {"status": "not_built"} for a in NOT_FACTORED if a in m["arms"]}
                                if rejected else {})}
        table, unavailable, arm_problems = validated_arms({**m, "arms": arms}, memory.jsonl(d.dir / "compiles.jsonl"),
                                                          None if frozen else retry)
        problems += [f"{d.label}: {p}" for p in arm_problems]
        for what, art in m["artifacts"].items():
            if art:
                problems += [f"{d.label}: {what}: {p}" for p in _hash_problems(art)]
        if m["records"]["factoring"]["status"] == "accepted":
            if not read or read["hash"] != m["artifacts"]["factoring_diff"]["hash"]:
                problems.append(f"{d.label}: the operator has not read the factoring's whole-pack diff (read-diff)")
            elif read.get("disposition") not in DISPOSITIONS:
                problems.append(f"{d.label}: the operator's reading records no disposition (read-diff --disposition)")
        record, names = m["record"], settings(m["arms"])
        if {a: record["arms"].get(a) for a in names} != {a: (m["arms"].get(a) or {}).get("query") for a in names}:
            problems.append(f"{d.label}: its draw record names other queries than the checked arm table")
        fields = {k: record.get(k) for k in ("target", "cve", "draw", "status", "offer", "note", "arm_status",
                                             "synthesis", *(("ladders",) if "ladders" in record else ()))}
        fields["arm_status"] = {**fields["arm_status"], **{a: f"unavailable ({w})" for a, w in unavailable.items()}}
        if rejected:                                  # S6-PL-007: the operator rejected the factoring diff
            fields.update(status="integration_failure",
                          note="; ".join(x for x in (f"the operator rejected the factoring diff ({read['why']}): "
                                                     "no arm on the factored host is exported", fields["note"]) if x),
                          arm_status={**fields["arm_status"],
                                      **dict.fromkeys((a for a in NOT_FACTORED if a in names), "not_built")})
            if fields.get("ladders"):                 # D-085: a rejected factoring returns QLCoder's query
                fields["ladders"] = {name: {**sel, "selected": sel["candidates"][-1] if table.get(
                    sel["candidates"][-1]) else None, "tests": [], "why": "the operator rejected the factoring diff: "
                    f"{sel['candidates'][-1]}, untouched"} for name, sel in fields["ladders"].items()}
        checked[d.label] = {"manifest": file_sha256(d.dir / "manifest.json"), "arms": table,
                            "unavailable": unavailable, "record": fields, "diff_reading": read}
    if frozen and (frozen["draws"] != checked or [c["label"] for c in frozen.get("cut", [])] !=
                   [c["label"] for c in cut_list]):
        problems.append("a draw changed since freeze.json was written")
    if not problems and frozen is None:
        _write_once(out, {"name": name, "at": _now(), "draws": checked, "cut": cut_list,
                          "code": code_state(REPO_ROOT)})
    return {"ok": not problems, "problems": problems, "draws": checked, "cut": cut_list,
            "unavailable": {k: v["unavailable"] for k, v in checked.items() if v["unavailable"]}}


def frozen_records(paths: LwtPaths, name: str) -> list[dict]:
    """Schedule NAME's draw records (lwt.stage6_records), refused unless its freeze check passes; each draw's arms are
    taken from the arm table the check validated and froze (freeze.json; review S6R-005). A cut draw has none."""
    check = freeze_check(paths, name)
    if not check["ok"]:
        raise SystemExit(f"{name}: freeze check failed: " + "; ".join(check["problems"]))
    return [{**draw_record(r["target"], r["cve"], r["draw"], r["status"], offer=r["offer"], note=r["note"],
                           arms={a: x and x["query"] for a, x in v["arms"].items()}, ladders=r.get("ladders")),
             "arm_status": r["arm_status"], "synthesis": r["synthesis"]}
            for v in _json(root(paths, name) / "freeze.json")["draws"].values() for r in (v["record"],)]


def write_bundle(out: Path, rows: Sequence[Mapping], targets: Sequence[str]) -> None:
    """The bundle's runner files in folder OUT (pre-launch review S6-PL-002): draws.jsonl, one draw record per line,
    and targets.json, the scorer's schedule of targets (`read_schedule`). The scorer writes predictions.jsonl,
    decisions.json and report.md beside them, and Stage 7 reads the folder (docs/STAGE6_RUNBOOK.md)."""
    out.mkdir(parents=True, exist_ok=True)
    (out / "draws.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    _write(out / "targets.json", [{"target": cve, "cve": cve} for cve in targets])
    read_schedule(out / "targets.json")


def records(paths: LwtPaths, name: str, out: Path) -> list[dict]:
    """Schedule NAME's draw records written as a bundle (`write_bundle`) into folder OUT, refused unless its freeze
    check passes: one schedule's export (a dry run's). The experiment's final export is `assemble`'s."""
    rows = frozen_records(paths, name)
    write_bundle(out, rows, _json(root(paths, name) / "schedule.json")["targets"])
    return rows


def draw_audit(paths: LwtPaths, d: Draw) -> dict:
    """What draw D ran and cost, for the audit: its manifest's status (if it has one), and every run it started (its
    run-id markers, the scratch control's planned ids included), each with the ledger's settled usage, and their
    total (unresolved invocations listed, never counted as zero). The ledger is only read."""
    m = _json(d.dir / "manifest.json")
    runs = sorted({*(p.read_text().strip() for p in d.dir.rglob("*.run")),
                   *(_json(d.dir / "controls" / "scratch.runs.json") or [])} - {""})
    from lwt.budget import Ledger
    ledger = Ledger(paths.ledger, read_only=True) if paths.ledger.exists() else None
    usage = {r: ledger.run_usage(r) if ledger else None for r in runs}
    return {"manifest": {k: m.get(k) for k in ("status", "reason", "run_status")} if m else None, "runs": usage,
            "tokens": sum(u["tokens"]["total"] for u in usage.values()) if ledger else None,
            "unresolved": [i for u in usage.values() if u for i in u["unresolved"]]}


SWITCH_AT = "2026-11-27T12:00:00+08:00"     # §3: the switch records are decided for Fri 27 Nov 12:00 (Singapore)
CUTOFF_DECISION = "D-074"                   # the decision that moved the cutoff to when the records are made
MATCHED_COMPUTE = "retained"                # §7: matched compute is retained (pre-launch review S6-PL-004)
QUALIFIES = "qualifies"                     # a switch record's decision for a target that is scored (D-073)
FALLBACK = "fallback.json"                  # the audit-only record when no target qualifies (review S6-A2-003)


def assemble(paths: LwtPaths, *, switch: Sequence[Path], schedules: Sequence[str], backup: str | None,
             out: Path, cutoff_decision: str | None = None) -> dict:
    """The experiment's final export (pre-launch review S6-PL-004), a bundle in folder OUT (`write_bundle`), from
    SCHEDULES, one target each, and SWITCH, each target's switch record (scripts/stage6_switch.py, §3): exactly one
    record per schedule, all for one cutoff, which assembly.json records. A cutoff other than SWITCH_AT needs
    CUTOFF_DECISION, D-074, which moved it to when the records are made (amendment 4). Since D-073 (amendment 2), every
    target whose record says it qualifies (its required rows published by the cutoff) is exported, in the order of
    SCHEDULES, and no target replaces another. If none qualifies, nothing is exported or scored: OUT gets only FALLBACK,
    a dated audit-only record (the switch records' hashes and every schedule's audit), which the fallback report reads
    (review S6-A2-003). Each exported schedule must pass its freeze check. A cut draw (`cut`) may only be the second
    draw of BACKUP, karaf's schedule (§8): it has no record, so the scorer leaves it undecided, and assembly.json names
    it, with what it ran and cost before the cut. A schedule whose target does not qualify is superseded: it exports
    nothing, and assembly.json's audit keeps its draws, their target runs' settled tokens
    ("superseded_target_run_tokens") and the invocations whose usage is unresolved (never counted as zero); the label
    chains' evaluator costs are in their own receipts (S6-PL-013). assembly.json, written once before any hidden
    scoring, also records each switch record's hash and decision, each exported schedule's freeze.json hash (its draw
    records, arm tables with query and pack hashes, offers, diff dispositions and cuts), the bundle's hashes and that
    matched compute was retained."""

    def target(name: str) -> str:
        s = _json(root(paths, name) / "schedule.json")
        if not s or len(s["targets"]) != 1:
            raise SystemExit(f"{name} is not a schedule of one target")
        return s["targets"][0]
    targets = {name: target(name) for name in schedules}
    if len(set(targets.values())) != len(schedules):
        raise SystemExit(f"a schedule or its target is named twice: {list(schedules)}")
    if backup is not None and backup not in targets:
        raise SystemExit(f"the backup {backup} is not among the schedules")
    if cutoff_decision not in (None, CUTOFF_DECISION):
        raise SystemExit(f"unknown cutoff decision {cutoff_decision!r}: only {CUTOFF_DECISION} moves the cutoff")
    records = {}
    for p in switch:
        rec = json.loads(p.read_text())
        if rec["decision"] not in (QUALIFIES, "does not qualify"):
            raise SystemExit(f"{p}: unknown switch decision {rec['decision']!r}")
        if rec["cve"] in records:
            raise SystemExit(f"two switch records for {rec['cve']}")
        records[rec["cve"]] = {"path": str(p), "sha256": file_sha256(p),
                               **{k: rec.get(k) for k in ("cve", "decision", "at", "observed")}}
    if sorted(records) != sorted(targets.values()):
        raise SystemExit(f"each schedule's target needs one switch record, and each record a schedule: records for "
                         f"{sorted(records)}, schedules of {sorted(targets.values())}")
    if len(cutoffs := {datetime.fromisoformat(r["at"]) for r in records.values()}) != 1:
        raise SystemExit(f"the switch records are for different cutoffs: {sorted(r['at'] for r in records.values())}")
    if cutoffs != {datetime.fromisoformat(SWITCH_AT)} and cutoff_decision is None:
        raise SystemExit(f"the switch records' cutoff is not {SWITCH_AT}: it needs --cutoff-decision {CUTOFF_DECISION}")
    exported = [n for n in schedules if records[targets[n]]["decision"] == QUALIFIES]
    superseded = [n for n in schedules if n not in exported]
    if (out / "assembly.json").exists() or (out / FALLBACK).exists():
        raise SystemExit(f"{out} already holds an assembled export or a fallback record")
    rows, cut_list = [], []
    for name in exported:
        rows += frozen_records(paths, name)
        cut_list += [{"schedule": name, **c} for c in _json(root(paths, name) / "freeze.json")["cut"]]
    if bad := [c["label"] for c in cut_list if c["schedule"] != backup]:
        raise SystemExit(f"{bad} cut, but §8 cuts only the backup target's second draw")
    kept = [{"schedule": name, "target": targets[name], "frozen": (root(paths, name) / "freeze.json").exists(),
             "draws": [{"label": d.label, **draw_audit(paths, d)} for d in draws(paths, name)]}
            for name in superseded]
    audit = {"superseded": kept,
             "superseded_target_run_tokens": sum(d["tokens"] or 0 for s in kept for d in s["draws"]),
             "unresolved_invocations": [i for s in kept for d in s["draws"] for i in d["unresolved"]],
             "evaluator_costs": "not in this audit: each label chain's receipts (data/stage6/labels/<CVE>.json, "
                                "`receipts`)"}
    record = {"at": _now(), "rule": "every target whose switch record qualifies it is exported (D-073, amendment 2)",
              "cutoff": records[targets[schedules[0]]]["at"], "cutoff_decision": cutoff_decision,
              "switch": [records[targets[n]] for n in schedules]}
    if not exported:                  # an audit-only record; nothing is scored (review S6-A2-003)
        out.mkdir(parents=True, exist_ok=True)
        record |= {"fallback": "no target qualified at the cutoff: nothing is exported or scored, and the report "
                               "follows the protocol's fallback (§8)", "audit": audit, "code": code_state(REPO_ROOT)}
        _write_once(out / FALLBACK, record)
        return record
    write_bundle(out, rows, [targets[n] for n in exported])
    record |= {"exported": [{"schedule": n, "target": targets[n],
                             "freeze_sha256": file_sha256(root(paths, n) / "freeze.json")} for n in exported],
               "draws": len(rows), "cut": cut_list, "matched_compute": MATCHED_COMPUTE, "audit": audit,
               "bundle": {f: file_sha256(out / f) for f in ("draws.jsonl", "targets.json")},
               "code": code_state(REPO_ROOT)}
    _write_once(out / "assembly.json", record)
    return record


def predict(paths: LwtPaths, bundle: Path) -> dict:
    """The scorer's predictions for BUNDLE: `lwt.stage6_scoring predict` (which holds the target's CVE lock) on every
    draw record's arms that have a query.
    - The assembled export (BUNDLE/assembly.json) is scored only on final labels (pre-launch review S6-PL-003): every
      exported target's label chain has ended and the final label disposition followed them all
      (`lwt.stage6_labels.ready`), or nothing runs. A target whose chain ended unavailable is not predicted and is
      recorded with its chain's reason. The final label record (labels/final.json: the drop decisions and
      `item3_undecided`) is copied into the bundle as labels_final.json, hashed in predict.json, so the scorer's report
      and Stage 7 replay the same decisions from the bundle (review S6-LB-010, round 4). A dry run's bundle has no
      label chains.
    - A target without an evaluator spec, by the scorer's own rule (`stage6_scoring.load_targets`: spec_for raises
      OSError, ValueError or KeyError), is recorded with the reason, and the others go on (S6-PL-009); the scorer's
      report decides it as unavailable.
    - The predictions go to a partial file, renamed to BUNDLE/predictions.jsonl only when every draw has been predicted
      (empty when none could run), so the report cannot read an incomplete set (S6-PL-002). BUNDLE/predict.json
      records the draws evaluated and the targets left out.
    - A folder that holds the fallback record (`assemble`: no target qualified) is refused: nothing is scored.
    Made once: a run that stopped part-way starts over."""
    from lwt import stage6_scoring
    from lwt.challenges import spec_for
    out, partial = bundle / "predictions.jsonl", bundle / "predictions.jsonl.partial"
    if (bundle / FALLBACK).exists():
        raise SystemExit(f"{bundle / FALLBACK}: no target qualified at the cutoff, so nothing is scored")
    if out.exists():
        raise SystemExit(f"{out} exists: predictions are made once")
    rows = [json.loads(x) for x in (bundle / "draws.jsonl").read_text().splitlines() if x.strip()]
    cves = list(dict.fromkeys(r["cve"] for r in rows))
    unavailable, evaluated = {}, []
    labels_final = None
    if (bundle / "assembly.json").exists():
        from lwt.stage6_labels import folder, ready
        unavailable = {c: f"label chain: {why}" for c, why in ready(paths, cves).items()}
        shutil.copy2(folder(paths) / "final.json", bundle / "labels_final.json")
        labels_final = {"source": str(folder(paths) / "final.json"),
                        "sha256": file_sha256(bundle / "labels_final.json")}
    partial.unlink(missing_ok=True)
    partial.touch()
    for cve in (c for c in cves if c not in unavailable):
        try:
            spec_for(cve, paths.private_evaluation)
        except (OSError, ValueError, KeyError) as e:
            unavailable[cve] = f"no spec: {e}"
    for r in rows:
        if r["cve"] in unavailable or not any(r["arms"].values()):
            continue
        stage6_scoring.main(["predict", "--cve", r["cve"], "--draw", str(r["draw"]), "--target", r["target"],
                             *(x for a, q in r["arms"].items() if q for x in ("--arm", f"{a}={q}")),
                             "--out", str(partial)])
        evaluated.append(f"{r['target']} draw {r['draw']}")
    rec = {"at": _now(), "evaluated": evaluated, "unavailable": unavailable,
           "predictions": sum(1 for line in partial.read_text().splitlines() if line.strip()),
           "labels_final": labels_final, "code": code_state(REPO_ROOT)}
    _write(bundle / "predict.json", rec)
    partial.rename(out)
    return rec


# -- a development fit -------------------------------------------------------------------------------------------------

ENTRY_TAIL = """
/** The entry's rule: CHECK, of the checked value V, protects NODE; the check's own reads of the checked path count. */
predicate recognizes(Expr c, Expr v, DataFlow::Node node) {
  guards(c, v, node)
  or
  checkReads(c, node) and v = c
}

/** The conditions the check relies on: none. */
bindingset[c, v, node]
predicate prerequisites(Expr c, Expr v, DataFlow::Node node) { any() }
"""


def reference_entry() -> str:
    """The hand-written rule (its label_cve variant) as an entry: its file comment and slot predicate replaced by
    `recognizes` and `prerequisites`. For development dry runs only: it was never admitted on contrasts."""
    from lwt.reference_rule import library
    text = library(strict=False)
    body = text[text.index("import java"):]
    return ("// The hand-written reference rule (lwt/reference_rule.qll), packaged as an entry for a development dry "
            "run.\n" + body[:body.index("/** The protection slot. */")] + ENTRY_TAIL)


def dev_fit(out: Path, source_cve: str, operation: Mapping[str, str]) -> Path:
    """A one-entry fit for a development dry run, in the library stream's layout (`load_fit`): the hand-written rule as
    an entry (`reference_entry`), named as if built from SOURCE_CVE, with OPERATION as its protected operation. Its
    summary says it is a fake."""
    from lwt.memory_run import load_split
    d = out / "entries" / source_cve
    d.mkdir(parents=True)
    (d / "entry.qll").write_text(reference_entry())
    (d / "conditions.txt").write_text("none\n")
    (d / "slot.qll").write_text(slot_library(reference_entry()))
    groups = {g: load_split()[source_cve][g] for g in memory.GROUPS}
    calls = [{"type": "File", "member": "getCanonicalPath"}, {"type": "String", "member": "startsWith"}]
    _write(d / "summary.json", {
        "source_cve": source_cve, "admitted": True, "operation": dict(operation), "check_calls": calls,
        "pairs_completed": 0, "conditions": "none", "note": "development fake: never scored on contrasts",
        "provenance": {"kind": "development fake: the hand-written reference rule packaged as an entry",
                       "source_cve": source_cve, "groups": groups, "fit": "dev", "model": None}})
    _write(out / "LIBRARY.json", {"name": "dev-hand-written", "fit": 0, "note": "development fake", "entries": [
        {"source_cve": source_cve, "dir": f"entries/{source_cve}", "entry_sha256": file_sha256(d / "entry.qll"),
         "pairs_completed": 0, "operation": dict(operation), "check_calls": calls, "groups": groups}]})
    return out


# -- D-085's swaps for a recorded draw (the six-target replay) ---------------------------------------------------------

def extension_packs(draw: Path, out: Path, paths: LwtPaths) -> dict:
    """D-085's swaps (EXTENSIONS) for the recorded draw (or scale-check fit) in folder DRAW, built under OUT (never in
    DRAW) as `arms` builds them (`build_extensions`): from its recorded built-in slot library, its learned one where an
    entry was offered, and the all-entries rung's members, on its recorded factored host, with the rung as its offer
    record decided it or, for an offer recorded before the rung, as `offer` decides it now (`combined`, scratch under
    OUT/combined). Each recorded file is checked against its hash, and installing each recorded slot on the host must
    rebuild its recorded pack exactly, so a new pack differs from the recorded ones in its slot alone. {"arms": arm ->
    {status "built", query, hash, pack_digest, slot_sha256} or {status "not_built", why}, "combined": the rung's record,
    or None without a factored host}."""
    rec = _json(draw / "arms.json")
    host, recorded = rec.get("host"), rec["arms"]
    if not host:
        return {"arms": {a: {"status": "not_built", "why": "no factored host"} for a in EXTENSIONS}, "combined": None}
    offered = recorded["learned"]["status"] == "built"
    problems, texts = [f"host: {p}" for p in _hash_problems(host)], {}
    for a in ("builtin", "learned") if offered else ("builtin",):
        slot = pack_root(Path(recorded[a]["query"])) / "ContainmentGuard.qll"
        problems += [f"{a}: {p}" for p in _hash_problems(recorded[a])]
        if not slot.is_file() or file_sha256(slot) != recorded[a]["slot_sha256"]:
            problems.append(f"{a}: {slot} is not the slot its arm table hashed")
        else:
            texts[a] = slot.read_text()
    if problems:
        raise SystemExit(f"{draw}: " + "; ".join(problems))
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        for a in texts:
            q = install(Path(host["query"]), texts[a], Path(tmp) / a)
            if (file_sha256(q), tree_digest(pack_root(q))) != (recorded[a]["hash"], recorded[a]["pack_digest"]):
                raise SystemExit(f"{draw}: its {a} slot on its factored host does not rebuild its recorded pack")
    offer = _json(draw / "offer.json")
    fit, cve = Path(offer["fit"]["path"]), draw.name.rsplit("-d", 1)[0] if "-d" in draw.name else draw.parent.name
    rung = offer.get("combined") or combined(fit, offer, Path(host["query"]), public_reference_cases(paths, cve)[0],
                                             _runner(paths), out / "combined")
    others = [slot_library(c) for c in member_codes(fit, rung)[1 if offered else 0:]]
    return {"arms": build_extensions(Path(host["query"]), texts["builtin"], texts.get("learned"), others, rung, out),
            "combined": rung}


def select_recorded(draw: Path, extensions: Mapping[str, Mapping], paths: LwtPaths, out: Path) -> dict:
    """D-085's ladders for the recorded draw in folder DRAW (the six-target replay), selected as `ladders` selects them
    for a draw built now (`select`), judged with the draw's own QLCoder run's copy of upstream, scratch under OUT. The
    candidates are the arms its schedule's freeze validated (freeze.json: every compile retry done; review V2-012) and
    the swaps built for it (EXTENSIONS: `extension_packs` with their compile status, a swap that did not compile
    retried once, logged in OUT/compiles.jsonl). A draw the freeze exports as an integration failure (no accepted
    factoring, or a diff the operator rejected) returns QLCoder's query. DRAW is only read. The record keeps the swaps
    as validated here ("extensions", each with its compile status after any retry), which `extended` exports, so a
    swap recovered by its retry is exported with the selection that took it (V2-012, round 3)."""
    cve, k = draw.name.rsplit("-d", 1)
    frozen = (_json(draw.parent / "freeze.json") or {}).get("draws", {}).get(f"{cve} draw {k}")
    if frozen is None:
        raise SystemExit(f"{draw}: its schedule's freeze check has not validated it (freeze.json)")
    table = {arm: {"query": x["query"], "compiles": True} for arm, x in frozen["arms"].items() if x}
    runner, validated, retried = None, {}, {}
    for arm, x in extensions.items():
        if x.get("query") and x.get("compiles") is not True:
            if x["query"] not in retried:                  # arms naming one pack share its retry
                runner = runner or _runner(paths)
                retried[x["query"]] = retry_compile(out.parent / "compiles.jsonl", arm, x, runner)
            x = {**{k: v for k, v in x.items() if k != "compile_error"}, **retried[x["query"]]}
        validated[arm] = dict(x)
        table[arm] = {"query": x.get("query"), "compiles": x.get("compiles") is True}
    factored = frozen["record"]["status"] not in ("integration_failure", "no_query")
    return {"extensions": validated,
            **select(paths, cve, _json(draw / "synthesis.json")["run_id"], table, factored, out)}


def extended(record: Mapping, selection: Mapping) -> dict:
    """A recorded draw RECORD naming D-085's settings as a draw built since D-085 does, from SELECTION, the record
    `select_recorded` made for it (ladders.json): each swap as it validated it ("extensions", `extension_packs` with
    the compile status after any retry) that compiled as an arm, one that did not as unavailable, none on a rejected
    factoring (an integration failure), and its ladders' selections. The record's own arms are left as they were."""
    arms, status = dict(record["arms"]), dict(record.get("arm_status") or {})
    for a in EXTENSIONS:
        x = selection["extensions"].get(a) or {}
        if not x.get("query") or record["status"] == "integration_failure":
            arms[a], status[a] = None, "not_built"
        elif x.get("compiles") is not True:
            arms[a], status[a] = None, f"unavailable (does not compile: {x.get('compile_error')})"
        else:
            arms[a], status[a] = x["query"], "built"
    return {**record, "arms": arms, "arm_status": status,
            "ladders": {k: dict(v) for k, v in selection["ladders"].items()}}


# -- helpers -----------------------------------------------------------------------------------------------------------

def _block() -> dict:
    from lwt.memory_run import settings
    return settings()["blocks"][BLOCK]


def _runner(paths: LwtPaths):
    from lwt.codeql_runner import CodeQLRunner
    return CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")


def _manifest(paths: LwtPaths, cve: str) -> dict:
    return _json(paths.data / "data" / "subjects" / "manifests" / f"{cve}.json")


def _reference(cases: Sequence[Case]) -> dict:
    """What a target-side step took from the reference pair, for its record (S6-003, TP-001)."""
    return {c.case_id: {"source": str(c.source), "db": c.db.key if c.db else None,
                        "target_methods": list(c.target_methods), "sink_methods": list(c.sink_methods)}
            for c in cases}


def _hashes(query: Path) -> dict:
    """A frozen query's path, its SHA-256 and its pack's digest."""
    return {"query": str(query), "hash": file_sha256(query), "pack_digest": tree_digest(pack_root(query))}


def _hash_problems(art: Mapping) -> list[str]:
    """Why an artifact record ({query, hash, pack_digest} for a query, {path, hash} for a file) is incomplete or no
    longer matches its files."""
    path = Path(art.get("query") or art.get("path") or "")
    missing = [k for k in ("hash", *(("pack_digest",) if art.get("query") else ())) if not art.get(k)]
    if missing:
        return [f"{path}: no {' and no '.join(missing)} recorded"]
    if not path.is_file():
        return [f"{path} is missing"]
    out = [f"{path} changed"] if file_sha256(path) != art["hash"] else []
    if art.get("query") and tree_digest(pack_root(path)) != art["pack_digest"]:
        out.append(f"the pack of {path} changed")
    return out


def _file_hash(path: Path) -> dict | None:
    return {"path": str(path), "hash": file_sha256(path)} if path.is_file() else None


def _stamp() -> str:
    return f"{datetime.now():%Y%m%d-%H%M%S}"


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _json(path: Path) -> Any:
    return json.loads(path.read_text()) if path.exists() else None


def _write(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, default=str) + "\n")


def _write_once(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x") as f:
        f.write(json.dumps(data, indent=2, default=str) + "\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("run")
    p.add_argument("--name", required=True)
    p.add_argument("--target", action="append", required=True)
    p.add_argument("--fit", action="append", required=True, type=Path, help="fit k for draw k, in order")
    p.add_argument("--batch", help="the library batch the fits were frozen in (a scored schedule)")
    p.add_argument("--development", action="store_true", help="a dry run: development fits, not checked")
    p.add_argument("--seed", action="append", default=[], metavar="CVE=RUN",
                   help="development only: an existing accepted QLCoder run on CVE as its draws' synthesis")
    p.add_argument("--no-controls", action="store_true", help="development only: skip the end-to-end controls")
    p = sub.add_parser("lane")
    p.add_argument("--name", required=True)
    p.add_argument("--target", required=True)
    p = sub.add_parser("read-diff")
    p.add_argument("--name", required=True)
    p.add_argument("--target", required=True)
    p.add_argument("--draw", type=int, required=True)
    p.add_argument("--disposition", choices=DISPOSITIONS, required=True)
    p.add_argument("--why", help="required with --disposition rejected")
    p = sub.add_parser("cut")
    p.add_argument("--name", required=True)
    p.add_argument("--draw", type=int, required=True)
    p.add_argument("--why", required=True)
    p = sub.add_parser("assemble")
    p.add_argument("--schedule", action="append", required=True, help="a target's schedule; repeatable, in order")
    p.add_argument("--switch", type=Path, action="append", required=True,
                   help="a schedule's switch record for the cutoff (stage6_switch.py); one per schedule")
    p.add_argument("--backup", help="karaf's schedule, the only one whose second draw §8 may cut")
    p.add_argument("--cutoff-decision", help=f"the decision that moved the cutoff from {SWITCH_AT} ({CUTOFF_DECISION})")
    p.add_argument("--out", type=Path, required=True)
    sub.add_parser("predict").add_argument("--bundle", type=Path, required=True)
    sub.add_parser("freeze-check").add_argument("--name", required=True)
    p = sub.add_parser("records")
    p.add_argument("--name", required=True)
    p.add_argument("--out", type=Path, required=True, help="the bundle folder")
    p = sub.add_parser("dev-fit")
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--source", required=True)
    p.add_argument("--operation", default="FileOutputStream:<init>:File", help="type:member:operand")
    p = sub.add_parser("extend")
    p.add_argument("--draw", type=Path, required=True, help="a recorded draw's folder (<schedule>/<CVE>-d<k>)")
    p.add_argument("--out", type=Path, required=True, help="a new folder outside the schedule's")
    p = sub.add_parser("select")
    p.add_argument("--draw", type=Path, required=True, help="a recorded draw's folder (<schedule>/<CVE>-d<k>)")
    p.add_argument("--extensions", type=Path, required=True, help="the folder `extend` wrote for it")
    a, paths = ap.parse_args(argv), LwtPaths.from_env()
    if a.command == "run":
        out = run(paths, a.name, a.target, a.fit, batch=a.batch, development=a.development,
                  seeds=dict(x.split("=", 1) for x in a.seed), controls=not a.no_controls)
    elif a.command == "lane":
        out = [{k: m[k] for k in ("draw", "status", "reason", "run_status")} for m in lane(paths, a.name, a.target)]
    elif a.command == "read-diff":
        out = read_diff(paths, a.name, a.target, a.draw, a.disposition, a.why)
    elif a.command == "cut":
        out = cut(paths, a.name, a.draw, a.why)
    elif a.command == "assemble":
        out = assemble(paths, switch=a.switch, schedules=a.schedule, backup=a.backup, out=a.out,
                       cutoff_decision=a.cutoff_decision)
    elif a.command == "predict":
        out = {k: v for k, v in predict(paths, a.bundle).items() if k != "code"}
    elif a.command == "freeze-check":
        out = freeze_check(paths, a.name)
    elif a.command == "records":
        out = records(paths, a.name, a.out)
    elif a.command == "extend":
        if (a.out / "extensions.json").exists():
            raise SystemExit(f"{a.out / 'extensions.json'} exists: a draw's swaps are built once")
        packs = extension_packs(a.draw, a.out, paths)
        out = {"draw": str(a.draw.resolve()), "at": _now(), "arms": _compiled(packs["arms"], paths),
               "combined": packs["combined"], "code": code_state(REPO_ROOT)}
        _write_once(a.out / "extensions.json", out)
    elif a.command == "select":
        if (a.extensions / "ladders.json").exists():
            raise SystemExit(f"{a.extensions / 'ladders.json'} exists: a draw's ladders are selected once")
        ext = _json(a.extensions / "extensions.json")
        out = {"draw": str(a.draw.resolve()), "at": _now(), "combined": ext["combined"],
               **select_recorded(a.draw, ext["arms"], paths, a.extensions / "pair"), "code": code_state(REPO_ROOT)}
        _write_once(a.extensions / "ladders.json", out)
        out = {name: sel["selected"] for name, sel in out["ladders"].items()}
    else:
        out = str(dev_fit(a.out, a.source, dict(zip(("type", "member", "operand"), a.operation.split(":")))))
    print(json.dumps(out, indent=2, default=str))
    return 0 if not (a.command == "freeze-check" and not out["ok"]) else 1


if __name__ == "__main__":
    stop_on_signals()   # SIGTERM/SIGINT: the running step stops its process groups, then this process exits (D-057)
    try:
        sys.exit(main())
    except Stopped as e:
        sys.exit(f"stopped: {e}")
