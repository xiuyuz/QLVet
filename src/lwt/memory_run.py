"""Stage 5 wiring: seeds, construction, freezing, target units, evaluation, the pilot and its report
(docs/STAGE5_DESIGN.md §3–§9, §13; D-044 to D-048).

    python -m lwt.memory_run seeds [--block B]           reports/memory/seeds.json: a verdict for every run (§3.1)
    python -m lwt.memory_run build --method raw|rm|rm_random|vs --seed-run RUN [--batch p1]        construction (§3)
    python -m lwt.memory_run freeze --block B --condition M|RM|RM_RANDOM|VS [--batch p1]          a library (§4)
    python -m lwt.memory_run table [--batch p1]          the target x component applicability table (§13)
    python -m lwt.memory_run target --cve CVE --condition Q|R|M|RM|VS|RM_RANDOM --block B --replicate K
                                    [--library NAME] [--order N]                               one unit (§7.5)
    python -m lwt.memory_run evaluate --run ID           the unit's terminal record (§8)
    python -m lwt.memory_run pilot --block B [--block B2] [--claude 3] [--codex 3]             the pilot (§13)
    python -m lwt.memory_run report                      artifacts/memory_events.jsonl and reports/memory/pilot.md

lwt.memory decides; this module runs things. Agent windows go only through lwt.harness: refine_run.Target for
construction and the R step, lwt.qlcoder_adapter for synthesis. Every command that touches a subject's databases
holds its CVE lock, and the subprocesses it starts inherit it (D-047). Construction never loads a final family
(FAIR-03), and target units never write the store.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import shutil
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime
from functools import partial
from pathlib import Path
from typing import Any

import yaml

from lwt import memory
from lwt.budget import Ledger
from lwt.components import COMPONENT, arm_pack, extract, integration_recheck, removal, stub
from lwt.config import REPO_ROOT, LwtPaths, canonical_hash, load_project_config
from lwt.process import STOP, Stopped, cve_lock, stop_on_signals
from lwt.protocol_a import fix_methods
from lwt.provenance import code_state
from lwt.qlfiles import freeze_query, frozen_query, pack_root
from lwt.refine_run import RULES as R_RULES
from lwt.refine_run import SEED_NOT_SEPARATED, Case, Target, case_row, evaluate, reference_cases, run_r
from lwt.schemas import (ALLOWED_SUPPORT, EVIDENCE_KINDS, AdmissionState, BillingChannel, Condition, ErrorKind,
                         Prediction, PredictionKind, RunManifest, SchemaError, TerminalStatus)

REPORTS, ARTIFACTS = REPO_ROOT / "reports" / "memory", REPO_ROOT / "artifacts"
SPLIT = REPO_ROOT / "configs" / "split.yaml"
RULES = ("D-034", "D-036", "D-037", "D-044")      # the rules a construction run follows, as decision ids
STAGE_BUILD, STAGE_PILOT = "stage5-build", "stage5-pilot"
MEMORY_CONDITIONS = ("M", "RM", "VS", "RM_RANDOM")
REFINED = ("R", "RM", "VS", "RM_RANDOM")          # target units whose synthesis is followed by Stage 4's R (§7.4)
METHODS = {"raw": "raw", "rm": "RM", "rm_random": "RM_RANDOM", "vs": "VS"}     # --method -> the record's method
SEED_RUNS = {"replication": "reports/replication/qlcoder_runs.jsonl",          # every run considered as a seed
             "pre-protocol": "reports/replication/pre_protocol_runs.jsonl",
             "calibration": "reports/calibration/qlcoder_runs.jsonl"}
SEED_RULE = ("A block's designated seed on a construction subject is its first D-040 replication run there "
             "(fix.cve.diff). It seeds only if it is a condition-Q run, accepted, with both evaluations run on its "
             "accepted iteration (D-031) and no isolation violation (D-032). Nothing is substituted (FAIR-10).")
TOKENS = ("input", "cache_read", "cache_write", "output", "reasoning", "total")
POLL_S = 30                                       # a pilot worker's wait when every queued unit's CVE is busy


def settings() -> dict:
    """configs/project.yaml's memory block."""
    return load_project_config()["memory"]


def store(paths: LwtPaths) -> Path:
    """lwt.memory's root: the store and the frozen libraries, outside every agent's reach (§2.1)."""
    return paths.data / "data" / "memory"


# -- the split (§3.1, §5) --------------------------------------------------------------------------------------------

def load_split(path: Path | None = None) -> dict[str, dict]:
    """configs/split.yaml's subjects, refused if a group spans the construction and holdout partitions."""
    subjects = yaml.safe_load((path or SPLIT).read_text())["subjects"]
    if problems := group_problems(subjects):
        raise SchemaError("configs/split.yaml: " + "; ".join(problems))
    return subjects


def group_problems(subjects: Mapping[str, Mapping]) -> list[str]:
    """Each origin or related group shared by a construction and a holdout subject: related forks and
    vulnerability origins stay in one partition (handoff §15)."""
    out = []
    for group in memory.GROUPS:
        sides: dict[str, dict[bool, list[str]]] = {}
        for cve, m in sorted(subjects.items()):
            sides.setdefault(m[group], {}).setdefault(m["role"] in memory.CONSTRUCTION_ROLES, []).append(cve)
        out += [f"{group} {g} spans construction {s[True]} and holdout {s[False]}" for g, s in sides.items()
                if len(s) == 2]
    return out


def construction(subjects: Mapping[str, Mapping]) -> list[str]:
    return sorted(c for c, m in subjects.items() if m["role"] in memory.CONSTRUCTION_ROLES)


def require_library(condition: str, library: str | None) -> None:
    """Memory conditions run on a frozen library; Q and R never do (FRZ-04)."""
    if (condition in MEMORY_CONDITIONS) != bool(library):
        raise SystemExit(f"condition {condition} {'requires' if condition in MEMORY_CONDITIONS else 'refuses'} "
                         "a library (--library)")


def unit_library(paths: LwtPaths, condition: str, block: str | None, library: str | None) -> memory.Library | None:
    """The frozen library a unit runs on (FRZ-04, §4): a memory condition's own, frozen for its block and condition
    in the configured batch; Q and R refuse one. A missing, changed or foreign library never starts a unit."""
    require_library(condition, library)
    if not library:
        return None
    lib = memory.load_library(store(paths), library)
    unit = {"block": block, "condition": condition, "batch": settings()["batch"]}
    if foreign := {k: lib.info[k] for k, v in unit.items() if lib.info[k] != v}:
        raise SystemExit(f"library {library} was frozen for {foreign}, not for this unit's {unit}")
    return lib


# -- seeds (§3.1) ----------------------------------------------------------------------------------------------------

def seeds(rows: Sequence[Mapping], summary: Callable[[str], Mapping | None], subjects: Mapping[str, Mapping],
          blocks: Mapping[str, Mapping]) -> dict:
    """Per block: its designated seeds (CVE -> run id) and a verdict for every run on a construction subject
    (SEED_RULE). ROWS are run records in file order, each with its "source"; SUMMARY(run id) is the run's
    run_summary.json, or None."""
    targets, out = set(construction(subjects)), {}
    for name, block in blocks.items():
        designated: dict[str, str | None] = {}
        runs = []
        for row in rows:
            if row.get("cve") in targets:
                runs.append({**{k: row.get(k) for k in ("run_id", "cve", "model", "source", "wall_s", "iterations")},
                             "verdict": _verdict(row, block, designated, summary)})
        out[name] = {**block, "seeds": {c: r for c, r in sorted(designated.items()) if r}, "runs": runs}
    return out


def _verdict(row: Mapping, block: Mapping, designated: dict, summary: Callable[[str], Mapping | None]) -> str:
    if (row.get("harness"), row.get("model")) != (block["harness"], block["model"]):
        return "not the block's model"
    if row.get("diff") != "fix.cve.diff":
        return "whole diff (before D-041)"
    if row["cve"] in designated:
        return "a later replicate: never substituted (FAIR-10)"
    problem = _seed_problem(summary(row["run_id"]), block)
    designated[row["cve"]] = None if problem else row["run_id"]
    return problem or "seed"


def _seed_problem(s: Mapping | None, block: Mapping) -> str | None:
    if s is None:
        return "no run summary"
    if s.get("condition") != "Q":
        return f"a condition-{s.get('condition')} run"
    if not s.get("accepted"):
        return "not accepted"
    accepted = next(i for i in s["iterations"] if i["iteration"] == s["accepted_iteration"])
    if not (accepted.get("vuln_evaluated") and accepted.get("fixed_evaluated")):
        return "excluded under D-031: an evaluation did not run on its accepted iteration"
    if bad := [i["phase"] for i in s.get("invocations") or []
               if i.get("error_kind") == ErrorKind.ISOLATION_VIOLATION.value or i.get("violations")]:
        return f"excluded under D-032: isolation violation in {bad}"
    effort = (s.get("provenance") or {}).get("reasoning_effort")
    if block.get("effort") and effort != block["effort"]:
        return f"built with effort {effort}, not the block's"
    return None


def write_seeds(paths: LwtPaths, blocks: Sequence[str] = ()) -> dict:
    """reports/memory/seeds.json with the verdicts of BLOCKS (every configured block if none is named); the other
    blocks already in the file are kept."""
    rows = [{**row, "source": source} for source, rel in SEED_RUNS.items() for row in memory.jsonl(REPO_ROOT / rel)]
    chosen = {b: v for b, v in settings()["blocks"].items() if not blocks or b in blocks}
    found = seeds(rows, lambda run: _json(paths.runs / run / "run_summary.json"), load_split(), chosen)
    out = {"rule": SEED_RULE, "sources": list(SEED_RUNS.values()),
           "blocks": {**(_json(REPORTS / "seeds.json") or {"blocks": {}})["blocks"], **found}}
    _write(REPORTS / "seeds.json", out)
    return out


def designated(seed_run: str) -> tuple[str, dict]:
    """SEED_RUN's block and record, if reports/memory/seeds.json designates it (§3.1); any other run is refused."""
    for name, block in (_json(REPORTS / "seeds.json") or {"blocks": {}})["blocks"].items():
        if seed_run in block["seeds"].values():
            return name, next(r for r in block["runs"] if r["run_id"] == seed_run)
    raise SystemExit(f"{seed_run} is not a designated seed in reports/memory/seeds.json (§3.1)")


# -- construction (§3) -----------------------------------------------------------------------------------------------

@dataclass
class Attempt:
    """One construction attempt: the runs it made, as (target, role, record), and the version it decided, if any.
    `build` makes it, and the method's step (STEPS) fills it in."""
    runs: list[tuple[Any, str, dict]] = field(default_factory=list)
    query: Path | None = None              # the version's integrated query, whose frozen pack is stored
    decision: dict | None = None
    parent: str | None = None
    earlier: list[dict] = field(default_factory=list)   # cost rows of earlier attempts' runs it builds on (§9)
    notes: dict = field(default_factory=dict)           # no_window, random_seed, candidates_from, extraction
    why: list[str] = field(default_factory=list)        # why no version was written


ROLES = {"x": "extraction", "e": "evidence", "r": "refinement"}     # a construction run's id prefix: its role


def build(method: str, seed_run: str, *, paths: LwtPaths, batch: str | None = None,
          make_target: Callable[..., Any] = Target) -> dict:
    """One construction attempt of METHOD (raw, rm, rm_random, vs) on a designated seed (§3), under its subject's
    CVE lock. Writes each run's build_summary.json, the version unless nothing was built (§3.2, §3.6), and a
    builds.jsonl row, which it returns. A method builds one version per seed and batch: an attempt is repeated
    only after one that wrote no version (a stop), never to resample a decided one (FAIR-10, §3.6). MAKE_TARGET
    makes a refine_run.Target; the tests pass a fake one.

    The attempt is recorded in store/attempts.jsonl before any of its windows runs, and again as each of its runs
    starts (`save`): its id, method, block, batch and seed, the earlier runs it builds on, and its own runs. Its
    builds.jsonl row carries the same id and finishes it. An attempt that never gets that row (the operator stopped
    it, it was interrupted, it crashed) still counts in its library's cost, its unresolved usage included
    (`construction_attempts`; review S5-005)."""
    block, seed = designated(seed_run)
    batch, root, started, made = batch or settings()["batch"], store(paths), {}, []
    attempt, journal = Attempt(), root / "store" / "attempts.jsonl"

    def seed_row() -> dict | None:                         # the seed, a replication run: standalone cost only (§9)
        return {"run": seed_run, "role": "seed", "wall_s": seed.get("wall_s"), "labels": 0,
                "query_executions": 2 * sum(1 for it in made[0][0].seed_summary["iterations"] if it.get("compiled"))
                } if made else None

    def save() -> None:
        memory.append_jsonl(journal, {"at": f"{datetime.now():%Y-%m-%dT%H:%M:%S}", **ident, "earlier": attempt.earlier,
                                      "seed": seed_row(), "runs": [{"run": t.run_id, "role": role, "summary": str(
                                          t.run_dir / "build_summary.json")} for t, role in made]})

    def target(prefix: str, condition: str, seed_query: Path | None = None):
        run_id = f"{prefix}-{seed['cve']}-{seed['model']}-{_stamp()}"
        started[run_id] = time.monotonic()
        t = make_target(seed_run, run_id, stage=STAGE_BUILD, condition=condition, seed_query=seed_query, final=False)
        if t.final or {c.kind for c in (*t.reference, *t.probes, *t.dev)} - set(EVIDENCE_KINDS):
            raise SchemaError(f"{run_id}: construction loaded a final family (FAIR-03)")
        made.append((t, ROLES[prefix]))
        save()                                             # before the run's first window
        return t

    with cve_lock(seed["cve"], paths.data):
        if done := _build_row(root, method=METHODS[method], seed_run=seed_run, batch=batch, decided=True):
            raise SystemExit(f"{seed_run} already has its {METHODS[method]} version for batch {batch}: "
                             f"{done['component']} (one per seed and batch; FAIR-10)")
        lineage = memory.component_id(seed_run, METHODS[method])
        version = len(memory.versions(root, lineage)) + 1
        key = (METHODS[method], seed_run, batch)
        n = len({a["attempt"] for a in memory.jsonl(journal) if (a["method"], a["seed_run"], a["batch"]) == key})
        ident = {"attempt": f"{METHODS[method]}-{seed_run}-{batch}-{n + 1}", "method": METHODS[method],
                 "seed_run": seed_run, "block": block, "batch": batch, "cve": seed["cve"]}
        save()                                             # before any window
        STEPS[method](target, attempt, save=save, root=root, lineage=lineage, version=version, batch=batch,
                      seed_run=seed_run)
        times = [*(started[t.run_id] for t, _, _ in attempt.runs[1:]), time.monotonic()]
        provenance = {t.run_id: t.provenance(list(RULES)) for t, _, _ in attempt.runs}
        own = [{"run": t.run_id, "role": role, "wall_s": round(end - started[t.run_id], 3),
                "query_executions": len(t.evaluations), "labels": len(record.get("selected") or []),
                "summary": str(t.run_dir / "build_summary.json")} for (t, role, record), end in zip(attempt.runs, times)]
        rec, seed_cost = None, seed_row()
        if attempt.query:
            t = attempt.runs[-1][0]                         # the run that evaluated the evidence
            rec = memory.record(
                component_id=lineage, version=version, method=METHODS[method], parent=attempt.parent,
                code=(pack_root(attempt.query) / f"{COMPONENT}.qll").read_bytes().decode(), origin=seed["cve"],
                builder_model=t.model, patched={*(m for c in t.reference for m in c.target_methods), *fix_methods(t.cve)},
                decision=attempt.decision,
                construction_cost=construction_cost(Ledger(paths.ledger), [seed_cost, *attempt.earlier, *own]),
                provenance={**provenance[t.run_id], "block": block, "batch": batch, "harness": t.harness,
                            "reasoning_effort": t.reasoning_effort, "runs": [r["run"] for r in own], **attempt.notes})
            memory.write_version(root, rec, attempt.query)
        # The row keeps every attempt's cost inputs, whatever it decided, for library costs (`library_cost`, S5-005):
        # its own runs, the earlier runs it built on, and its seed. Its attempt id finishes the attempt's record.
        row = {**ident, "component": memory.ref(rec) if rec else None,
               "status": rec.admission_status.value if rec else None,
               "why": list(rec.why) if rec else attempt.why, "runs": own, "earlier": attempt.earlier,
               "seed": seed_cost, **attempt.notes}
        for t, role, record in attempt.runs:                # Stage 4's shape (LOG-07), with the decision
            _write(t.run_dir / "build_summary.json", {
                "run_id": t.run_id, "method": METHODS[method], "role": role, "seed_run": seed_run, "block": block,
                "batch": batch, "cve": t.cve, "harness": t.harness, "model": t.model, "provenance": provenance[t.run_id],
                "invocations": t.invocations, **record, "evaluations": t.evaluations,
                "decision": {k: row[k] for k in ("component", "status", "why")}})
        memory.append_build(root, row)
    return row


def _raw(target, attempt: Attempt, *, version: int, **_) -> None:
    """Extraction and raw admission (§3.2): admitted exactly when the extraction is accepted on the origin reference
    pair (★ raw_cases), whose entries are its evidence. If no component was written, no version is."""
    t = target("x", "M")
    cases = t.reference if settings()["raw_cases"] == "reference" else [*t.reference, *t.probes]
    rec = extract(seed=t.seed, ws=t.ws, out=t.out, repository=t.fill["repository"], cve=t.cve, cases=cases,
                  ask=t.ask, predict=t.predict, prompt=memory.PROMPTS / "extract.md")
    attempt.runs.append((t, "extraction", rec))
    if "component" not in rec:
        attempt.why = rec.get("why") or ["no component written"]
        return
    attempt.query = t.out / "integrated" / "query.ql"
    attempt.decision = memory.decide_raw(rec["accepted"], rec["why"], _evidence(t, attempt.query, cases, version))


def _rm(target, attempt: Attempt, *, root: Path, lineage: str, version: int, batch: str,
        random_seed: int | None = None, candidates: Mapping[str, Path] | None = None, **_) -> None:
    """Joint component and scope testing (§3.3): Stage 4's loop from the batch's raw version, with the component as
    the unit and every revision rechecked in its origin query; then the evidence rule on the final code (§3.4).
    The result is always a new version whose parent is the raw one, and its history holds the counterexamples the
    loop found on the raw version (§2.2, §11.4)."""
    raw = _raw_version(root, lineage, batch)
    if raw is None:
        attempt.why = ["no raw_admitted version of this lineage in the batch"]
        return
    # What it builds on, known (and recorded with its run) before any window: the raw extraction, then, for
    # RM_RANDOM, RM's alternatives window.
    attempt.parent = memory.ref(raw)
    attempt.earlier = [*_build_row(root, component=memory.ref(raw))["runs"], *attempt.earlier]
    t = target("e", "RM" if candidates is None else "RM_RANDOM",
               root / "store" / lineage / f"v{raw.version}" / "query.ql")
    rec = run_r(seed=t.seed, ws=t.ws, out=t.out, **t.fill, reference=t.reference, probes=t.probes, dev=t.dev,
                ask=t.ask, predict=t.predict, limits=t.limits, random_seed=random_seed, unit="component",
                candidates_from=candidates, admit_extra=integration_recheck(t.reference, t.predict))
    attempt.runs.append((t, "evidence", rec))
    attempt.notes["no_window"] = rec["no_window"]
    if not rec["final"]:
        attempt.why = [f"stopped: {rec['stopped']}"]
        return
    attempt.query = Path(rec["final"])
    labelled = [*t.probes, *_selected(t, rec)]
    evidence = _evidence(t, attempt.query, [*t.reference, *labelled], version)
    found = memory.counterexamples(_evidence(t, t.seed, labelled, raw.version))   # the raw version on its own L
    inherited = memory.inherit(raw, {e["case"]: e["observed"] for e in evidence}, found)
    attempt.decision = memory.decide(evidence, inherited=inherited, min_support=int(settings()["min_support"]))


def _rm_random(target, attempt: Attempt, *, root: Path, batch: str, seed_run: str, **kw) -> None:
    """RM_RANDOM (§3.3): the candidates of the RM attempt that wrote this batch's RM version, selected at random with
    the declared seed, so only the selection differs. It is charged RM's alternatives window, the only part of RM's
    run it reuses (§9). Where RM ran no window no selection can run, nothing is built, and the library takes RM's
    version (§4)."""
    rm = _build_row(root, method="RM", seed_run=seed_run, batch=batch, decided=True)
    if rm is None:
        attempt.why = ["no RM version in this batch to take the candidates from"]
        return
    if rm.get("no_window"):
        attempt.why = ["no selection could run (no labelled developmental case): the library takes RM's version"]
        return
    (run,) = rm["runs"]
    summary = _json(Path(run["summary"]))
    pool = {c["name"]: Path(c["query"]) for c in summary["candidates"][1:] if c.get("query")}
    window = [i for i in summary["invocations"] if i["phase"] == "r_alternatives"]
    # RM_RANDOM's own run re-runs the candidates (cached or not) and acquires its own labels, so only the window's
    # tokens and wall time are RM's.
    attempt.earlier = [{"run": run["run"], "role": "candidates", "window": "r_alternatives", "labels": 0,
                        "query_executions": 0, "wall_s": round(sum(i["wall_s"] for i in window), 3),
                        "summary": run["summary"]}]
    attempt.notes.update(random_seed=int(settings()["random_seed"]), candidates_from=run["run"])
    _rm(target, attempt, root=root, batch=batch, random_seed=attempt.notes["random_seed"], candidates=pool, **kw)


def _vs(target, attempt: Attempt, *, root: Path, version: int, batch: str, seed_run: str,
        save: Callable[[], None], **_) -> None:
    """VS (§3.5): Stage 4's R on the whole seed query, then one extraction from its final query (or, if R kept the
    seed, the raw extraction when that was admitted: the same input, no second sample), then the evidence rule on
    the VS integrated query with the probes and R's selected examples. Its own lineage has no parent and inherits
    nothing, so RM's labels and counterexamples never reach it."""
    r = target("r", "VS")
    rec = run_r(seed=r.seed, ws=r.ws, out=r.out, **r.fill, reference=r.reference, probes=r.probes, dev=r.dev,
                ask=r.ask, predict=r.predict, limits=r.limits)
    attempt.runs.append((r, "refinement", rec))
    attempt.notes["no_window"] = rec["no_window"]
    if not rec["final"]:
        attempt.why = [f"stopped: {rec['stopped']}"]
        return
    raw = _raw_version(root, memory.component_id(seed_run, "raw"), batch)
    if rec["final"] == str(r.seed) and raw:
        t, extraction = r, {"accepted": True, "why": []}
        attempt.query = root / "store" / raw.component_id / f"v{raw.version}" / "query.ql"
        attempt.earlier = _build_row(root, component=memory.ref(raw))["runs"]
        attempt.notes["extraction"] = memory.ref(raw)
        save()                                      # what it now builds on, recorded before its evidence runs
    else:
        t = target("x", "VS", Path(rec["final"]))
        extraction = extract(seed=t.seed, ws=t.ws, out=t.out, repository=t.fill["repository"], cve=t.cve,
                             cases=[*t.reference, *t.probes, *_selected(t, rec)], ask=t.ask, predict=t.predict,
                             prompt=memory.PROMPTS / "extract.md")
        attempt.runs.append((t, "extraction", extraction))
        if "component" not in extraction:
            attempt.why = [f"extraction: {w}" for w in extraction.get("why") or ["no component written"]]
            return
        attempt.query = t.out / "integrated" / "query.ql"
    evidence = _evidence(t, attempt.query, [*t.reference, *t.probes, *_selected(t, rec)], version)
    attempt.decision = memory.decide(evidence, min_support=int(settings()["min_support"]))
    if not extraction["accepted"]:                  # a failed extraction is an engineering failure (§11.2)
        attempt.decision.update(admission_status=AdmissionState.REJECTED, why=(
            *(f"engineering: extraction: {w}" for w in extraction["why"]), *attempt.decision["why"]))


STEPS = {"raw": _raw, "rm": _rm, "rm_random": _rm_random, "vs": _vs}


def _evidence(t, query: Path, cases: Sequence[Case], version: int) -> list[dict]:
    """A version's evidence (§2.4, §3.4): every case evaluated with its integrated QUERY and with that query's none()
    stub. Only acquired labels count, so CASES are the reference pair, the probes and the selected examples."""
    without = stub(query, t.out / f"v{version}-without")
    return memory.entries(cases, {c.case_id: t.predict_row(query, c) for c in cases},
                          {c.case_id: t.predict_row(without, c) for c in cases} if without else {},
                          version=version, run=t.run_id)


def _selected(t, record: Mapping) -> list[Case]:
    return [c for c in t.dev if c.case_id in record["selected"]]


def _raw_version(root: Path, lineage: str, batch: str) -> memory.ComponentRecord | None:
    """The lineage's latest raw_admitted version built in BATCH: where RM starts, and what VS may reuse."""
    raw = [v for v in memory.versions(root, lineage) if v.method == "raw" and v.provenance.get("batch") == batch
           and v.admission_status is AdmissionState.RAW_ADMITTED]
    return raw[-1] if raw else None


def _build_row(root: Path, *, decided: bool = False, **match) -> dict | None:
    """The latest builds.jsonl row with MATCH's values; with DECIDED, the latest that wrote a version."""
    rows = [r for r in memory.jsonl(root / "store" / "builds.jsonl")
            if all(r.get(k) == v for k, v in match.items()) and (r["component"] or not decided)]
    return rows[-1] if rows else None


def construction_cost(ledger: Ledger, runs: Sequence[Mapping]) -> dict:
    """A version's construction cost (§9): each run it consumed (its role, query executions, labels and wall time)
    with its ledger usage, that of one WINDOW only where the row names one: tokens from settled invocations only,
    and the invocations whose usage is unknown listed, never counted as zero. Then the incremental (every run but
    the seed) and standalone totals. CLI costs are estimates, not bills, and the rate is unknown (D-012, D-016)."""
    rows = [{**r, **ledger.run_usage(r["run"], role=r.get("window"))} for r in runs]

    def total(rs: list[dict]) -> dict:
        def known(k: str):
            return round(sum(r[k] for r in rs), 3) if all(r.get(k) is not None for r in rs) else None
        return {"tokens": {k: sum(r["tokens"][k] for r in rs) for k in TOKENS},
                "invocations": sum(r["invocations"] for r in rs), "unresolved": [u for r in rs for u in r["unresolved"]],
                **{k: known(k) for k in ("query_executions", "labels", "wall_s")}}
    return {"runs": rows, "incremental": total([r for r in rows if r["role"] != "seed"]), "standalone": total(rows),
            "rate": "unknown"}


def construction_attempts(root: Path) -> list[dict]:
    """Every construction attempt (§9; review S5-005): each finished one's builds.jsonl row, then each one that never
    finished (the operator stopped it, it was interrupted, it crashed), from its last record in attempts.jsonl. An
    unfinished attempt wrote no version, and its runs' wall time, query executions and labels are unknown; their
    ledger rows give its tokens and its unresolved invocations (`construction_cost`)."""
    rows = memory.jsonl(root / "store" / "builds.jsonl")
    finished = {r.get("attempt") for r in rows}
    last = {a["attempt"]: a for a in memory.jsonl(root / "store" / "attempts.jsonl")}
    return [*rows, *({**a, "component": None, "status": None, "why": ["unfinished"], "unfinished": True,
                      "runs": [{**r, "wall_s": None, "query_executions": None, "labels": None} for r in a["runs"]]}
                     for i, a in last.items() if i not in finished)]


def library_cost(ledger: Ledger, rows: Sequence[Mapping], *, block: str, condition: str, batch: str) -> dict:
    """What BLOCK's CONDITION library of BATCH cost to construct (§9; review S5-005), from every attempt of the method
    it takes in that block and batch (ROWS: `construction_attempts`): failed, stopped, rejected, duplicate, dropped
    and unfinished ones as well as the versions it holds. RM_RANDOM also takes RM's attempts where no selection
    could run (§4, `_takes`). Each attempt brings its own runs, the earlier runs it built on (an extraction, RM's
    alternatives window), which other libraries count too and are also given apart as `shared`, and its seed
    (standalone only); each run is counted once, joined to the ledger by `construction_cost`, so unresolved
    invocations are listed, never zero."""
    attempts = [r for r in rows if r["block"] == block and r["batch"] == batch and (
        r["method"] == {"M": "raw"}.get(condition, condition)
        or (condition == "RM_RANDOM" and r["method"] == "RM" and r.get("no_window")))]
    own, shared, seeds = {}, {}, {}
    for a in attempts:
        for r in a["runs"]:
            own.setdefault((r["run"], r.get("window")), r)
        for r in a.get("earlier") or ():
            shared.setdefault((r["run"], r.get("window")), r)
        if a.get("seed"):
            seeds.setdefault(a["seed"]["run"], a["seed"])
    shared = [r for k, r in shared.items() if k not in own]
    return {**construction_cost(ledger, [*seeds.values(), *shared, *own.values()]),
            "shared": construction_cost(ledger, shared)["incremental"], "attempts": len(attempts),
            "unfinished": sum(bool(a.get("unfinished")) for a in attempts),
            "versions": sum(bool(a["component"]) for a in attempts)}


# -- freezing and the applicability table (§4, §6, §13) -------------------------------------------------------------

def freeze(block: str, condition: str, *, paths: LwtPaths, batch: str | None = None) -> memory.Library:
    """BLOCK's library for CONDITION, frozen once from BATCH's admitted versions (§4), its digest recorded, and a
    copy in reports/memory with the builds so far (ENBL-05)."""
    batch = batch or settings()["batch"]
    lib = memory.freeze_library(store(paths), name=f"{block}-{condition}-{batch}",
                                block={"name": block, **settings()["blocks"][block]}, condition=condition, batch=batch,
                                subjects=load_split(), rules=RULES, code_state=code_state(REPO_ROOT))
    shutil.copytree(lib.path, REPORTS / "libraries" / lib.path.name)
    memory.append_jsonl(REPORTS / "libraries.jsonl", {"name": lib.path.name, "digest": lib.digest, "block": block,
                                                      "condition": condition, "batch": batch,
                                                      "entries": [e["ref"] for e in lib.info["entries"]],
                                                      "dropped": lib.info["dropped"]})
    for journal in ("builds.jsonl", "attempts.jsonl"):   # unfinished attempts too (S5-005); empty if none (S5-010)
        kept = store(paths) / "store" / journal
        (REPORTS / journal).write_bytes(kept.read_bytes() if kept.exists() else b"")
    return lib


def recognizer(paths: LwtPaths, cve: str, out: Path, runner=None, *, public_only: bool = False) -> memory.Check:
    """§6's check on CVE's pair (`recognizer_on`): the target methods of each version are the SubjectSpec's, else
    upstream's fix_info methods present in that version. PUBLIC_ONLY (Stage 6's control, design review S6-003): the
    fix_info methods only, never a SubjectSpec (`refine_run.public_reference_cases`)."""
    if runner is None:
        from lwt.codeql_runner import CodeQLRunner
        runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
    from lwt.refine_run import public_reference_cases
    pair = (public_reference_cases if public_only else reference_cases)(paths, cve)
    return recognizer_on({c.case_id.removeprefix("reference-"): c for c in pair}, out, runner)


def recognizer_on(pair: Mapping[str, Case], out: Path, runner) -> memory.Check:
    """memory.RECOGNIZE, from a pack under OUT outside every workspace, on PAIR's "fixed" and "vulnerable" cases. It
    holds where a result lies in a target method of that version; None where it did not run or the version has no
    target method, which is then never analyzed."""
    def check(rec: memory.ComponentRecord) -> dict:
        query = memory.check_pack(rec, out / memory.pack_folder(memory.ref(rec)))
        return {v: case_row(runner, query, c) if c.target_methods else {"positive": None, "error_kind": None,
                                                                        "result_key": None}
                for v, c in pair.items()}
    return check


def table(*, paths: LwtPaths, batch: str | None = None, recognize: Callable = recognizer) -> list[Path]:
    """For each library frozen in BATCH, every component's applicability on every construction subject (§13 wave 1;
    no model calls): its retrieval score, the groups its origin shares with the target, and the recognizer's
    verdict, whether or not retrieval would exclude the pair."""
    batch, subjects, written = batch or settings()["batch"], load_split(), []
    for name in [r["name"] for r in memory.jsonl(store(paths) / "libraries" / "index.jsonl") if r["batch"] == batch]:
        lib = memory.load_library(store(paths), name)
        lines = [f"# Applicability: {name}", "", "Generated by `python -m lwt.memory_run table` (STAGE5_DESIGN §6, §13). "
                 "Fixed and vulnerable: whether the recognizer holds in a target method of that version.", "",
                 "| Target | Component | Origin | Score | Matched | Shares | Fixed | Vulnerable | Verdict |",
                 "|---|---|---|---|---|---|---|---|---|"]
        for cve in construction(subjects):
            ranking = {x["component"]: x for x in memory.retrieve(lib.records, _diff(paths, cve), cve, subjects,
                                                                    groups=())["ranking"]}
            with cve_lock(cve, paths.data):
                check = recognize(paths, cve, paths.runs / "_table" / f"{name}-{cve}-{_stamp()}")
                for r in lib.records:
                    rows, origin = check(r), r.origin_tasks[0]
                    fixed, vulnerable = rows["fixed"].get("positive"), rows["vulnerable"].get("positive")
                    shares = memory.shared(subjects[origin], subjects[cve], memory.GROUPS)
                    rank = ranking.get(memory.ref(r), {"score": "-", "matched": []})
                    lines.append(f"| {cve} | {memory.ref(r)} | {origin} | {rank['score']} | {', '.join(rank['matched'])} "
                                 f"| {', '.join(shares) or '-'} | {fixed} | {vulnerable} "
                                 f"| {memory.verdict(fixed, vulnerable)[0].value} |")
        written.append(_write_text(REPORTS / f"applicability-{name}.md", "\n".join(lines) + "\n"))
    return written


def _diff(paths: LwtPaths, cve: str) -> str:
    return (paths.data / "data" / "subjects" / "src" / cve / "fix.cve.diff").read_text(errors="replace")


# -- target units (§7.4, §7.5, §8) -----------------------------------------------------------------------------------

def target(cve: str, condition: str, block: str, replicate: int, *, paths: LwtPaths, library: str | None = None,
           order: int | None = None, run: Callable = subprocess.run) -> str:
    """One target unit (§7.5), under the CVE's lock: the adapter, then for R, RM, VS and RM_RANDOM the R step, then
    evaluate, which writes the terminal record (§8.3). Its run id names no condition. Returns it.

    The unit file, runs/<id>.unit.json, is written before any step, so a restart knows that the unit has its run.
    Every step runs whatever the one before returned, since evaluate records a failed synthesis or R step as the
    unit's error, and their return codes are checked (`_steps`): a unit left without its terminal record gets an
    evaluation failure record, and a restart finishes its evaluation (`finish`; review S5-003)."""
    unit_library(paths, condition, block, library)
    b = settings()["blocks"][block]
    python = [sys.executable, "-m"]
    with cve_lock(cve, paths.data) as held:
        run_id = f"t-{cve}-{b['model']}-{_stamp()}"
        unit = {"run_id": run_id, "cve": cve, "condition": condition, "block": block, "replicate": replicate,
                "library": library, "task_order": order, "harness": b["harness"], "model": b["model"],
                # Claude Code gets no effort setting from the harness, so its units record the CLI default (S5-017c)
                "effort": b.get("effort") or ("cli-default" if b["harness"] == "claude-code" else "medium"),
                "stage": STAGE_PILOT}
        _write(paths.runs / f"{run_id}.unit.json", unit)
        m = _json(paths.data / "data" / "subjects" / "manifests" / f"{cve}.json")
        steps = {"synthesis": [*python, "lwt.qlcoder_adapter", "--run-id", run_id, "--cve", cve, "--harness",
                               b["harness"], "--model", b["model"], "--vuln-db", m["vulnerable_db"],
                               "--fixed-db", m["fixed_db"],
                               "--diff", str(paths.data / "data" / "subjects" / "src" / cve / "fix.cve.diff"),
                               "--corpus", str(paths.data / "data" / "corpus" / "corpus-20261111"),
                               "--condition", condition, "--stage", STAGE_PILOT, "--reasoning-effort", unit["effort"],
                               "--block", block, "--replicate", str(replicate),
                               *(["--library", library] if library else [])],
                 **({"r-step": [*python, "lwt.memory_run", "r-step", "--run", run_id]} if condition in REFINED else {}),
                 "evaluate": [*python, "lwt.memory_run", "evaluate", "--run", run_id]}
        _steps(run_id, steps, paths=paths, env={**os.environ, "LWT_DATA_ROOT": str(paths.data), **held}, run=run,
               mode="w")
    return run_id


def finish(run_id: str, *, paths: LwtPaths, run: Callable = subprocess.run) -> bool:
    """A started unit without its terminal record, on a restart (review S5-003): its evaluation again, under the
    CVE's lock, on whatever its synthesis and R step left, so neither is sampled again (a step that never finished
    is the unit's harness error, `outcome`). Whether the unit now has its terminal record."""
    unit = _unit(paths, run_id)
    with cve_lock(unit["cve"], paths.data) as held:
        return _steps(run_id, {"evaluate": [sys.executable, "-m", "lwt.memory_run", "evaluate", "--run", run_id]},
                      paths=paths, env={**os.environ, "LWT_DATA_ROOT": str(paths.data), **held}, run=run, mode="a")


def _steps(run_id: str, steps: Mapping[str, list[str]], *, paths: LwtPaths, env: Mapping[str, str], run: Callable,
           mode: str) -> bool:
    """A unit's STEPS in order, logged to runs/<id>.log; then whether its terminal record exists. If it does not,
    runs/<id>/evaluation_failed.json records the attempt with each step's return code: the unit is not finished,
    and the pilot report lists it (review S5-003).

    A step is waited for until it has exited, never killed from here. The operator's stop (SIGTERM to the pilot's
    process group; review S5-008) reaches the running step itself, which stops its own process groups and exits.
    After a stop no other step starts (Stopped): the unit is left without a terminal record, and a restart
    finishes it (`finish`). A unit whose last step wrote its terminal record during the stop is finished, and is
    returned as such, so the pilot gives it its row in pilot_units.jsonl, which scripts/replication_checks.py reads."""
    codes = {}
    with (paths.runs / f"{run_id}.log").open(mode) as log:
        for name, cmd in steps.items():
            if STOP.is_set():
                raise Stopped(f"{run_id}: stopped before its {name} step")
            codes[name] = run(cmd, env=env, stdout=log, stderr=subprocess.STDOUT).returncode
    if (paths.runs / run_id / "run_manifest.json").exists():
        return True
    if STOP.is_set():
        raise Stopped(f"{run_id}: stopped before its terminal record was written")
    failed = paths.runs / run_id / "evaluation_failed.json"
    _write(failed, {"run_id": run_id, "log": str(paths.runs / f"{run_id}.log"), "attempts": [
        *(_json(failed) or {}).get("attempts", []), {"at": f"{datetime.now():%Y-%m-%dT%H:%M:%S}", "returncodes": codes}]})
    return False


def r_step(run_id: str, *, paths: LwtPaths, make_target: Callable[..., Any] = Target) -> dict | None:
    """Stage 4's R on a target unit's accepted query (§7.4): R's prompts and budgets, only this target's labelled
    developmental cases (no window without them), RM_RANDOM's declared seed. The component, if any, travels with
    the query. Writes runs/<id>-r/r_summary.json, which `outcome` reads; nothing when the synthesis has no accepted
    query. MAKE_TARGET makes a refine_run.Target; the tests pass a fake one."""
    unit, summary = _unit(paths, run_id), _json(paths.runs / run_id / "run_summary.json")
    if not (summary and summary.get("accepted")) or summary.get("error_kind"):
        return None
    seed = int(settings()["random_seed"]) if unit["condition"] == "RM_RANDOM" else None
    with cve_lock(unit["cve"], paths.data):
        t = make_target(run_id, f"{run_id}-r", stage=STAGE_PILOT, condition=unit["condition"], final=False)
        rec = run_r(seed=t.seed, ws=t.ws, out=t.out, **t.fill, reference=t.reference, probes=t.probes, dev=t.dev,
                    ask=t.ask, predict=t.predict, limits=t.limits, random_seed=seed)
        out = {"run_id": t.run_id, "unit": run_id, "cve": t.cve, "harness": t.harness, "model": t.model,
               "condition": unit["condition"], "selection": "random" if seed is not None else "disagreement",
               "random_seed": seed, "provenance": t.provenance(R_RULES), "invocations": t.invocations, **rec,
               "evaluations": t.evaluations}
        _write(t.run_dir / "r_summary.json", out)
    return out


def outcome(unit: Mapping, summary: Mapping | None, r: Mapping | None) -> tuple[str | None, str | None]:
    """The unit's final query (R's when the R step refined it, else the synthesis query) and its error kind. A run
    that stopped (an isolation violation, the library changed mid-run included; a rate limit; an exhausted budget)
    leaves no artifact (D-033), and neither does an R step that stopped or never finished: its stop's kind, or
    harness. The one stop that is no error is R's seed failing to separate the reference pair (D-037): R cannot
    run, and the synthesis query stands. A seed that did not run on the pair is a harness error (D-057)."""
    if summary is None:
        return None, ErrorKind.HARNESS.value
    if summary.get("error_kind"):
        return None, summary["error_kind"]
    if not summary.get("accepted"):
        return None, _unaccepted(summary)
    if unit["condition"] not in REFINED:
        return summary["final_query"], None
    if r is None:
        return None, ErrorKind.HARNESS.value
    if r.get("stopped") and r["stopped"] != SEED_NOT_SEPARATED:
        kind = r["stopped"].split(":")[0]
        return None, kind if kind in {e.value for e in ErrorKind} else ErrorKind.HARNESS.value
    return r.get("final") or summary["final_query"], None


def _unaccepted(summary: Mapping) -> str:
    """Why a synthesis run that was not stopped accepted no query (D-014): synthesis if upstream's Phase 3 ran all
    its iterations and some window ran without an invocation error; otherwise the failing step's kind: the last
    window's when every Phase 3 window had an invocation error, else harness (the setup phases failed, Phase 2's
    AST extraction included, or upstream raised)."""
    windows = [i["error_kind"] for i in summary["invocations"] if i["phase"].startswith("phase3")]
    if windows and all(windows):
        return windows[-1]
    if len(summary["iterations"]) < summary["max_iteration"]:
        return ErrorKind.HARNESS.value
    return ErrorKind.SYNTHESIS.value


def evaluate_unit(run_id: str, *, paths: LwtPaths, cases: Sequence[Case],
                  predict_row: Callable[[Path, Case], dict]) -> RunManifest:
    """The unit's terminal record, on the evaluator side (§8.2, §8.3): the final query frozen write-once to
    data/frozen/<id>, one prediction per case (an error or no artifact is error_or_no_artifact, never a negative;
    handoff §14, D-014), a `use` event with the removal test for every offered component, and the run manifest,
    written last and once. An evaluation that did not finish has no manifest: what it left is removed and the
    evaluation runs again, on the same synthesis (review S5-003). Nothing here reaches an agent."""
    unit, run_dir = _unit(paths, run_id), paths.runs / run_id
    if (run_dir / "run_manifest.json").exists():
        raise FileExistsError(f"{run_id} already has its terminal record")
    _clear_unfinished(run_dir, paths.data / "data" / "frozen" / run_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    summary = _json(run_dir / "run_summary.json")
    final, kind = outcome(unit, summary, _json(paths.runs / f"{run_id}-r" / "r_summary.json"))
    frozen = freeze_query(Path(final), paths.data / "data" / "frozen" / run_id) if final else None
    rows: dict[tuple[str, str], dict] = {}

    def predict(query: Path, case: Case) -> tuple[bool | None, bool | None]:
        row = rows[str(query), case.case_id] = predict_row(query, case)
        return row["positive"], row.get("positive_with_sink")

    after = evaluate(predict, frozen, cases)[0] if frozen else {}
    with (run_dir / "predictions.jsonl").open("x") as f:
        for c in cases:
            f.write(json.dumps(_prediction(run_id, c, rows.get((str(frozen), c.case_id), {}), kind)) + "\n")
    # What memory offered: the run summary's, or, for a run that died after planning, its selection (§8.1).
    mem = (summary or {}).get("memory") or _json(run_dir / "memory" / "selection.json") or {}
    events = memory.Events(run_dir / "memory_events.jsonl", {
        "run_id": run_id, "unit": run_id, "task_id": unit["cve"], "condition": unit["condition"],
        "block": unit["block"], "replicate": unit["replicate"], "library": mem.get("digest")})
    for offer in mem.get("offered") or []:
        state = memory.use_state(frozen, offer["code_hash"])
        detail = {"state": state, "final_query": str(frozen) if frozen else None, "with": after,
                  "result_keys": {c.case_id: rows.get((str(frozen), c.case_id), {}).get("result_key") for c in cases}}
        if state in ("imported", "adapted", "inlined"):
            test = removal(frozen, run_dir / "memory" / "without" / memory.pack_folder(offer["component"]), cases,
                           predict, after)
            stubbed = str(frozen_query(Path(test["pack"])))
            detail |= {"removal": test, "result_keys_without": {
                c.case_id: rows.get((stubbed, c.case_id), {}).get("result_key") for c in cases}}
        events.log("use", detail, component=offer["component"], code_hash=offer["code_hash"])
    manifest = _manifest(unit, summary, mem, kind, paths, artifacts={
        "run_summary": run_dir / "run_summary.json", "r_summary": paths.runs / f"{run_id}-r" / "r_summary.json",
        "predictions": run_dir / "predictions.jsonl", "memory_events": run_dir / "memory_events.jsonl",
        "selection": run_dir / "memory" / "selection.json", "frozen_query": frozen})
    if problems := manifest.problems():
        raise SchemaError(f"{run_id}: {problems}")
    _write(run_dir / "run_manifest.json", asdict(manifest))
    return manifest


def retest_removal(run_id: str, *, paths: LwtPaths, cases: Sequence[Case],
                   predict_row: Callable[[Path, Case], dict]) -> dict:
    """D-063's labelled re-test. The pilot's removal test after an offer ran under a pack folder named with '@',
    which CodeQL refuses, so it evaluated nothing. Here each offered component's removal test runs again under
    the fixed folder rule (`memory.pack_folder`), on the unit's frozen final query, the cases its `use` event
    lists, and the predictions that event recorded ("with"). The unit's own records are untouched: the result goes
    to memory/removal_retest.json, written once, with this code's state. Only CodeQL runs; no model is called."""
    run_dir = paths.runs / run_id
    out = run_dir / "memory" / "removal_retest.json"
    if out.exists():
        raise FileExistsError(f"{run_id} already has its removal re-test")
    uses = [e for e in memory.jsonl(run_dir / "memory_events.jsonl") if e["event"] == "use" and "removal" in e["detail"]]
    by_id, rows, results = {c.case_id: c for c in cases}, {}, []

    def predict(query: Path, case: Case) -> tuple[bool | None, bool | None]:
        row = rows[str(query), case.case_id] = predict_row(query, case)
        return row["positive"], row.get("positive_with_sink")

    for e in uses:
        detail, after = e["detail"], e["detail"]["with"]
        own = [by_id[k] for k in after]                      # the cases the unit was evaluated on, in its order
        folder = run_dir / "memory" / "retest" / memory.pack_folder(e["component"])
        shutil.rmtree(folder, ignore_errors=True)
        test = removal(Path(detail["final_query"]), folder, own, predict, after)
        stubbed = str(frozen_query(Path(test["pack"])))
        results.append({"component": e["component"], "code_hash": e["code_hash"], "state": detail["state"],
                        "original": detail["removal"]["result"], "retest": test,
                        "result_keys_without": {c.case_id: rows.get((stubbed, c.case_id), {}).get("result_key")
                                                for c in own}})
    record = {"run_id": run_id, "decision": "D-063", "at": datetime.now().astimezone().isoformat(timespec="seconds"),
              "code": code_state(REPO_ROOT), "results": results}
    with out.open("x") as f:
        f.write(json.dumps(record, indent=2, default=str) + "\n")
    return record


def retest_report(paths: LwtPaths, units: Sequence[str]) -> Path:
    """reports/memory/removal_retest.md from the units' removal_retest.json records (D-063)."""
    lines = ["# Removal re-test of the pilot's offered components (D-063)", "",
             "Generated by `python -m lwt.memory_run retest-removal`. The pilot's removal test after an offer ran under "
             "a pack folder named with '@', which CodeQL refuses, so it evaluated nothing and every result was "
             "inconclusive. Here it runs again, under the fixed folder rule, on each unit's frozen final query, its "
             "cases and its recorded predictions. The units' own records are unchanged. \"used\": a prediction moved "
             "without the component; \"inert\": none did.", "",
             "| Unit | Condition | Component | Use | Pilot's result | Re-test | Cases that change without it | Not run |",
             "|---|---|---|---|---|---|---|---|"]
    for run_id in units:
        record, unit = _json(paths.runs / run_id / "memory" / "removal_retest.json"), _unit(paths, run_id)
        for r in (record or {}).get("results", []):
            test = r["retest"]
            lines.append(f"| {run_id} | {unit['condition']} | {r['component']} | {r['state']} | {r['original']} | "
                         f"{test['result']} | {', '.join(test.get('changes') or []) or '-'} | "
                         f"{len(test.get('not_run') or [])} |")
    return _write_text(REPORTS / "removal_retest.md", "\n".join(lines) + "\n")


def _retest_command(run_ids: Sequence[str], paths: LwtPaths) -> list[dict]:
    from lwt.codeql_runner import CodeQLRunner
    from lwt.refine_run import load_cases
    out = []
    for run_id in run_ids:
        unit = _unit(paths, run_id)
        with cve_lock(unit["cve"], paths.data):
            runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
            reference, probes, dev, finals = load_cases(paths, runner, unit["cve"])
            record = retest_removal(run_id, paths=paths, cases=[*reference, *probes, *dev, *finals],
                                    predict_row=partial(case_row, runner))
        out.append({"run_id": run_id, "results": [(r["component"], r["retest"]["result"]) for r in record["results"]]})
    retest_report(paths, run_ids)
    return out


REPLAY_ARMS = ("none", "builtin", "learned", "both", "offered")   # lwt.components.ARMS, and the component as stored
REPLAY_RECORD = "attribution_replay-r2.json"    # r1 (7b01fc9) had no "offered" arm; it stays as written


def replay_attribution(run_id: str, *, paths: LwtPaths, cases: Sequence[Case],
                       predict_row: Callable[[Path, Case], dict], workers: int = 8) -> dict:
    """The attribution replay (merged plan, 22 Nov 2026). D-063's removal re-test switched off CodeQL's built-in path
    sanitizer and the component's own clauses together. Here each offered component's predicate, in the unit's
    frozen final query, runs five ways on the cases its `use` event lists: none(), the built-in
    `PathInjectionSanitizer` only, the component's own clauses only as the unit used them, unchanged, and the
    component as stored in the library ("offered": what transferred before any edit on the target;
    `components.arm_pack`, `refine_run.assemble`). The rest of the query is untouched. Written once to
    memory/<REPLAY_RECORD> with this code's state; the unit's own records are unchanged. Only CodeQL runs (the
    runner's slots and database locks bound the WORKERS)."""
    from concurrent.futures import ThreadPoolExecutor
    from lwt.refine_run import assemble
    run_dir = paths.runs / run_id
    out = run_dir / "memory" / REPLAY_RECORD
    if out.exists():
        raise FileExistsError(f"{run_id} already has its attribution replay")
    unit = _unit(paths, run_id)
    uses = [e for e in memory.jsonl(run_dir / "memory_events.jsonl") if e["event"] == "use" and "removal" in e["detail"]]
    by_id, results = {c.case_id: c for c in cases}, []
    for e in uses:
        own, packs = [by_id[k] for k in e["detail"]["with"]], {}
        final = Path(e["detail"]["final_query"])
        for arm in REPLAY_ARMS:
            folder = run_dir / "memory" / "replay-r2" / f"{memory.pack_folder(e['component'])}-{arm}"
            shutil.rmtree(folder, ignore_errors=True)
            if arm == "offered":
                stored = REPORTS / "libraries" / unit["library"] / e["component"] / f"{COMPONENT}.qll"
                packs[arm] = (folder, assemble(final, stored, folder) if stored.exists() else None)
            else:
                packs[arm] = (folder, arm_pack(final, folder, arm))
        jobs = [(arm, c) for arm, (_, q) in packs.items() if q is not None for c in own]
        with ThreadPoolExecutor(workers) as pool:
            rows = dict(zip([(arm, c.case_id) for arm, c in jobs],
                            pool.map(lambda j: predict_row(packs[j[0]][1], j[1]), jobs)))
        arms = {}
        for arm, (folder, q) in packs.items():
            mine = {c.case_id: rows[arm, c.case_id] for c in own if (arm, c.case_id) in rows}
            arms[arm] = {"pack": str(folder), "defined": q is not None,
                         "positive": {k: r.get("positive") for k, r in mine.items()},
                         "positive_with_sink": {k: r.get("positive_with_sink") for k, r in mine.items()},
                         "error_kind": {k: r["error_kind"] for k, r in mine.items() if r.get("error_kind")},
                         "result_key": {k: r.get("result_key") for k, r in mine.items()}}
        results.append({"component": e["component"], "code_hash": e["code_hash"], "state": e["detail"]["state"],
                        "recorded": e["detail"]["with"], "arms": arms})
    record = {"run_id": run_id, "decision": "attribution replay (merged plan, 2026-11-22), r2",
              "at": datetime.now().astimezone().isoformat(timespec="seconds"), "code": code_state(REPO_ROOT),
              "results": results}
    with out.open("x") as f:
        f.write(json.dumps(record, indent=2, default=str) + "\n")
    return record


def case_labels(case: Case, cases: Sequence[Case]) -> tuple[str, str]:
    """(label_cve, label_strict) of CASE. A reference version takes the labels of its unchanged rebuild (family T00
    on the same base); a probe takes its family's label, on which both labels agree."""
    if case.row:
        return case.row["label_cve"], case.row["label_strict"]
    if case.kind == "reference":
        base = case.case_id.removeprefix("reference-")
        for c in cases:
            if c.row and c.row.get("family") == "T00" and c.row.get("base") == base:
                return c.row["label_cve"], c.row["label_strict"]
    label = {True: "vulnerable", False: "target_negative"}.get(case.expected, "unknown")
    return label, label


def attribution(none, builtin, learned, both) -> str | None:
    """Which part of a component reproduces a change between NONE and BOTH (verdicts; None = did not run). None if
    the endpoints do not both have verdicts or agree (no measured change); "incomplete" if a single-part verdict is
    missing, since errors are never evidence."""
    if none is None or both is None or none == both:
        return None
    if builtin is None or learned is None:
        return "incomplete"
    return ("either alone" if builtin == learned == both else "built-in alone" if builtin == both
            else "own clauses alone" if learned == both else "only both together")


def replay_report(paths: LwtPaths, units: Sequence[str], labels: Mapping[str, Mapping[str, tuple[str, str]]],
                  kinds: Mapping[str, Mapping[str, str]]) -> Path:
    """reports/memory/attribution_replay.md from the units' REPLAY_RECORD records (`replay_text`)."""
    return _write_text(REPORTS / "attribution_replay.md", replay_text(paths, units, labels, kinds))


def replay_text(paths: LwtPaths, units: Sequence[str], labels: Mapping[str, Mapping[str, tuple[str, str]]],
                kinds: Mapping[str, Mapping[str, str]]) -> str:
    """attribution_replay.md's text from the units' REPLAY_RECORD records (LABELS: run id -> case id ->
    (label_cve, label_strict); KINDS: run id -> case id -> a short description)."""
    def verdict(v):
        return {True: "alert", False: "quiet", None: "error"}[v]

    names = {"none": "none", "builtin": "built-in only", "learned": "own clauses as used", "both": "as used",
             "offered": "as stored"}
    lines = ["# Attribution replay of the pilot's offered components", "",
             "Generated by `python -m lwt.memory_run replay-attribution`. D-063's removal re-test switched off CodeQL's "
             "built-in path sanitizer (`PathInjectionSanitizer`) and the component's own clauses together. Here each "
             "unit's frozen final query runs with the component's predicate five ways: none; built-in only; the "
             "component's own clauses only, as the unit used them; the component as the unit used it (unchanged); and "
             "the component as stored in the library before any edit on the target. Use is `imported` (unchanged) or "
             "`adapted` (edited by the agent on the target). The rest of each query is unchanged. Verdicts use "
             "QLCoder's rule (an alert in a target method).", "",
             "Views (D-064): `label_cve` on all cases is primary; `label_strict` on all cases is secondary; the cases "
             "whose two labels agree (D-043's earlier primary cohort) are a sensitivity view. A reference version takes "
             "the labels of its unchanged rebuild (T00). Development data, not accuracy claims.", "",
             "## Alerts by arm", "",
             "| Unit | Condition | Component | Use | Arm | label_cve: unsafe alerted | label_cve: safe alerted | "
             "label_strict: unsafe alerted | label_strict: safe alerted | agreed: unsafe alerted | agreed: safe alerted "
             "| Errors |",
             "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    changed, incomplete = [], []
    for run_id in units:
        record, unit = _json(paths.runs / run_id / "memory" / REPLAY_RECORD), _unit(paths, run_id)
        for r in (record or {}).get("results", []):
            for arm in REPLAY_ARMS:
                if not r["arms"][arm]["defined"]:
                    lines.append(f"| {run_id[-6:]} | {unit['condition']} | {r['component']} | {r['state']} | "
                                 f"{names[arm]} | not available | | | | | | |")
                    continue
                pos = r["arms"][arm]["positive"]
                views = [lambda k, i=i: labels[run_id][k][i] for i in (0, 1)]
                views.append(lambda k: labels[run_id][k][0] if labels[run_id][k][0] == labels[run_id][k][1] else None)
                cells = []
                for view in views:
                    unsafe = [k for k in pos if view(k) == "vulnerable"]
                    safe = [k for k in pos if view(k) == "target_negative"]
                    cells += [f"{sum(pos[k] is True for k in unsafe)}/{len(unsafe)}",
                              f"{sum(pos[k] is True for k in safe)}/{len(safe)}"]
                lines.append(f"| {run_id[-6:]} | {unit['condition']} | {r['component']} | {r['state']} | {names[arm]} "
                             f"| {' | '.join(cells)} | {sum(v is None for v in pos.values())} |")
            arms = {a: r["arms"][a]["positive"] for a in REPLAY_ARMS}
            for k in arms["both"]:
                vs = [arms[a].get(k) for a in REPLAY_ARMS]
                # the unchanged arm must reproduce the unit's recorded prediction before anything is attributed (S5-016)
                why = attribution(*vs[:4]) if vs[3] == r["recorded"].get(k) else (
                    "incomplete" if vs[0] is not None and vs[3] is not None and vs[0] != vs[3] else None)
                if why == "incomplete":
                    incomplete.append((run_id, k, r["state"], vs))
                elif why:
                    changed.append((run_id, k, r["state"], vs, why))
    lines += ["", "## Cases whose verdict differs between `none` and `as used`", "",
              "| Unit | Use | Case | Kind | label_cve | label_strict | none | built-in only | own clauses as used | "
              "as used | as stored | Reproduced by |", "|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for run_id, k, state, vs, why in changed:
        lines.append(f"| {run_id[-6:]} | {state} | {k} | {kinds[run_id].get(k, '')} | {labels[run_id][k][0]} | "
                     f"{labels[run_id][k][1]} | {' | '.join(verdict(v) for v in vs)} | {why} |")
    by = Counter(why for *_, why in changed)
    stored_moves = sum(vs[4] is not None and vs[4] != vs[0] for _, _, _, vs, _ in changed)
    lines += ["", f"Changed verdicts: {len(changed)}. Reproduced by: "
              + (", ".join(f"{n} {why}" for why, n in sorted(by.items())) or "none")
              + f". The component as stored changes {stored_moves} of them."]
    if incomplete:
        lines += ["", f"Not attributed (a single-part evaluation did not run): "
                      + ", ".join(f"{run_id[-6:]} {k}" for run_id, k, _, _ in incomplete) + "."]
    return "\n".join(lines) + "\n"


def _replay_command(run_ids: Sequence[str], paths: LwtPaths) -> list[dict]:
    from lwt.codeql_runner import CodeQLRunner
    from lwt.refine_run import load_cases
    out, labels, kinds = [], {}, {}
    for run_id in run_ids:
        unit = _unit(paths, run_id)
        with cve_lock(unit["cve"], paths.data):
            runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
            cases = [c for group in load_cases(paths, runner, unit["cve"]) for c in group]
            record = replay_attribution(run_id, paths=paths, cases=cases, predict_row=partial(case_row, runner))
        labels[run_id] = {c.case_id: case_labels(c, cases) for c in cases}
        kinds[run_id] = {c.case_id: f"{c.row['family']} on {c.row['base']}" if c.row else c.kind for c in cases}
        out.append({"run_id": run_id, "components": [r["component"] for r in record["results"]]})
    replay_report(paths, run_ids, labels, kinds)
    return out


def _clear_unfinished(run_dir: Path, frozen: Path) -> None:
    """What an evaluation that did not finish left (S5-003): its frozen query, its predictions, its removal packs
    and its `use` events. Only evaluate writes them, and it writes the manifest last."""
    shutil.rmtree(frozen, ignore_errors=True)
    shutil.rmtree(run_dir / "memory" / "without", ignore_errors=True)
    (run_dir / "predictions.jsonl").unlink(missing_ok=True)
    events = memory.jsonl(run_dir / "memory_events.jsonl")
    if any(e["event"] == "use" for e in events):
        _write_text(run_dir / "memory_events.jsonl",
                    "".join(json.dumps(e, default=str) + "\n" for e in events if e["event"] != "use"))


def _prediction(run_id: str, case: Case, row: Mapping, kind: str | None) -> dict:
    flagged = row.get("positive")
    if flagged is None:
        p = Prediction(run_id, case.case_id, PredictionKind.ERROR_OR_NO_ARTIFACT,
                       ErrorKind(kind or row.get("error_kind") or ErrorKind.BUILD.value))
    else:
        p = Prediction(run_id, case.case_id, PredictionKind.POSITIVE if flagged else PredictionKind.NEGATIVE)
    return {**asdict(p), "case_kind": case.kind, "positive_with_sink": row.get("positive_with_sink"),
            "result_key": row.get("result_key")}


def _manifest(unit: Mapping, summary: Mapping | None, mem: Mapping, kind: str | None, paths: LwtPaths,
              artifacts: Mapping[str, Path | None]) -> RunManifest:
    """The unit's RunManifest (§8.3): the code, configuration and prompts its run started with, its condition's
    allowed support, the library snapshot (as the run loaded it, MEM, or as frozen when the run never started) and
    the retrieval snapshot, the task order from the schedule, and the terminal status."""
    from lwt.harness import load_cli_pins
    summary = summary or {}
    pin, provenance = load_cli_pins(paths)[unit["harness"]], summary.get("provenance") or {}
    code, now = provenance.get("code") or code_state(REPO_ROOT), code_state(REPO_ROOT)
    frozen = {r["name"]: r["digest"] for r in memory.jsonl(store(paths) / "libraries" / "index.jsonl")}
    condition = Condition(unit["condition"])
    return RunManifest(
        run_id=unit["run_id"], task_id=unit["cve"], condition=condition, replicate_id=int(unit["replicate"]),
        task_order=int(unit.get("task_order") or 0), harness=unit["harness"], harness_version=pin.version,
        harness_sha256=canonical_hash(dict(pin.files)), requested_model=unit["model"],
        billing_channel=BillingChannel.SUBSCRIPTION, source_hash=code["src_digest"],
        config_hash=canonical_hash(code["configs_sha256"]), prompt_hashes=code["prompts_sha256"],
        allowed_support=ALLOWED_SUPPORT[condition], budgets=provenance.get("limits") or load_project_config()["limits"],
        inference_settings={"model": unit["model"], "reasoning_effort": unit["effort"]},
        frozen_library_snapshot=(mem.get("digest") or frozen[unit["library"]]) if unit.get("library") else None,
        retrieval_snapshot=mem.get("retrieval_snapshot"), evaluator_version=f"{now['commit']} (src {now['src_digest'][:16]})",
        artifact_refs={k: str(v) for k, v in artifacts.items() if v is not None and Path(v).exists()},
        terminal_status=TerminalStatus.ERROR if kind else TerminalStatus.COMPLETED,
        error_kind=ErrorKind(kind) if kind else None)


# -- the pilot and its report (§13) ----------------------------------------------------------------------------------

def pilot_units(block: str, subjects: Mapping[str, Mapping], *, batch: str, replicate: int = 1) -> list[dict]:
    """Q, M, RM, VS and RM_RANDOM on every construction subject, and R on the development subjects (on the others,
    R is Q): 27 units per block."""
    return [{"block": block, "cve": cve, "condition": c, "replicate": replicate,
             "library": f"{block}-{c}-{batch}" if c in MEMORY_CONDITIONS else None}
            for cve in construction(subjects) for c in ("Q", "R", *MEMORY_CONDITIONS)
            if c != "R" or subjects[cve]["role"] == "development"]


def schedule(units: Sequence[Mapping], seed: Any) -> list[dict]:
    """A seeded, interleaved order (FAIR-09, FAIR-10) in which each condition's units, in a seeded order, are spread
    over the whole schedule: the i-th of a condition's n units goes to a seeded point of the i-th n-th of it. So no
    condition runs systematically earlier, whatever its number of units (R has fewer)."""
    rng, queues = random.Random(seed), {}
    for u in units:
        queues.setdefault(u["condition"], []).append(dict(u))
    keyed = []
    for q in queues.values():
        rng.shuffle(q)
        keyed += [((i + rng.random()) / len(q), u) for i, u in enumerate(q)]
    order = [u for _, u in sorted(keyed, key=lambda x: x[0])]
    return [{**u, "order": i} for i, u in enumerate(order, 1)]


def next_unit(queue: Sequence[dict], busy: set[str]) -> dict | None:
    """The first scheduled unit whose CVE no other worker is using, as scripts/replicate.py takes its jobs."""
    return next((u for u in queue if u["cve"] not in busy), None)


def unit_key(u: Mapping) -> tuple:
    """A pilot unit's identity: (block, CVE, condition, replicate)."""
    return u["block"], u["cve"], u["condition"], u["replicate"]


def unit_files(paths: LwtPaths, skip: frozenset[str] = frozenset()) -> list[Path]:
    """The unit files `started` reads, in run order (run ids end with their time): every run's but a CVE's in SKIP."""
    return [f for f in sorted(paths.runs.glob("t-*.unit.json")) if not any(f.name.startswith(f"t-{cve}-") for cve in skip)]


def started(paths: LwtPaths, skip: frozenset[str] = frozenset()) -> dict[tuple, str]:
    """Each pilot unit that was given a run, by `unit_key`: its run id, from the unit files target() writes before
    any step. A unit keeps its first run; nothing is substituted (FAIR-10). Unit files of a CVE in SKIP are not read
    (lwt.evaluate's --skip)."""
    runs: dict[tuple, str] = {}
    for f in unit_files(paths, skip):                            # the first run comes first
        u = _json(f)
        if u.get("stage") == STAGE_PILOT:
            runs.setdefault(unit_key(u), u["run_id"])
    return runs


def pilot(blocks: Sequence[str], *, paths: LwtPaths, workers: Mapping[str, int], replicate: int = 1) -> None:
    """§13 wave 2: each block's schedule, written to reports/memory/pilot_schedule-<block>.json before its first unit
    (and reused when the pilot restarts), run by workers of the block's own CLI. Each unit appends a row to
    reports/memory/pilot_units.jsonl. On a restart (review S5-003) a unit whose run has its terminal record is done;
    one that has a run but no terminal record (its evaluation failed, or the pilot stopped mid-unit) is finished
    by `finish`, never by a new synthesis; and one that never got a run is started, its earlier rows kept.

    The operator stops it with SIGTERM to its process group (review S5-008; `lwt.process.stop_on_signals`): no
    step or unit starts after that, each CVE lock is given back once its unit's processes have exited, and then
    the pilot raises Stopped. A worker still waiting for a CVE lock leaves at once, and a unit that finished during
    the stop keeps its row."""
    s, busy, lock, threads, runs = settings(), set(), threading.Lock(), [], started(paths)
    for block in blocks:
        path = REPORTS / f"pilot_schedule-{block}{'' if replicate == 1 else f'-r{replicate}'}.json"
        if not path.exists():
            seed = f"{s['schedule_seed']}/{block}/{replicate}"
            _write(path, {"block": block, "seed": seed, "units": schedule(
                pilot_units(block, load_split(), batch=s["batch"], replicate=replicate), seed)})
        queue = []
        for u in _json(path)["units"]:
            run_id = runs.get(unit_key(u))
            if run_id is None:
                queue.append(u)
            elif not (paths.runs / run_id / "run_manifest.json").exists():
                queue.append({**u, "run_id": run_id})                      # to finish
        threads += [threading.Thread(target=_worker, args=(queue, busy, lock, paths))
                    for _ in range(workers[s["blocks"][block]["harness"]])]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if STOP.is_set():
        raise Stopped("pilot stopped: every unit's processes have exited; a restart finishes the units it left")


def _worker(queue: list[dict], busy: set[str], lock: threading.Lock, paths: LwtPaths) -> None:
    """Take the first queued unit whose CVE is free, until the queue is empty or the operator stops the pilot
    (review S5-008): then no unit starts, and the one in progress returns once its processes have exited."""
    while not STOP.is_set():
        with lock:
            if not queue:
                return
            unit = next_unit(queue, busy)
            if unit:
                queue.remove(unit)
                busy.add(unit["cve"])
        if unit is None:
            STOP.wait(POLL_S)
            continue
        try:
            if unit.get("run_id"):                      # started earlier: finish its evaluation (S5-003)
                row = {**unit, "finished": finish(unit["run_id"], paths=paths)}
            else:
                run_id = target(unit["cve"], unit["condition"], unit["block"], unit["replicate"], paths=paths,
                                library=unit["library"], order=unit["order"])
                row = {**unit, "run_id": run_id, "finished": (paths.runs / run_id / "run_manifest.json").exists()}
        except Stopped:                                 # its unit file tells a restart what to do
            return
        except (Exception, SystemExit) as e:            # recorded, never dropped; a unit file tells if it started
            row = {**unit, "run_id": unit.get("run_id"), "error": repr(e)}
        with lock:
            busy.discard(unit["cve"])
            memory.append_jsonl(REPORTS / "pilot_units.jsonl", row)


def report(*, paths: LwtPaths) -> Path:
    """artifacts/memory_events.jsonl, every run's memory events ordered by (run_id, seq) (§8.1), and
    reports/memory/pilot.md, generated from the artifacts alone: descriptive development data (§13).

    Its units are the frozen schedules' (review S5-004), each joined to its run (`started`), its terminal record
    and its latest row in pilot_units.jsonl. A unit that never started, failed to start, or has no terminal record
    is counted in its own column and listed, never dropped. A library's cost covers every construction attempt
    behind it, unfinished ones included (`library_cost`, `construction_attempts`; review S5-005). The labelling
    effort is reported once, as a cost shared by the conditions that use developmental labels (`labelling`; review
    S5-009)."""
    events = sorted((e for f in sorted(paths.runs.glob("*/memory_events.jsonl")) for e in memory.jsonl(f)),
                    key=lambda e: (e["run_id"], e["seq"]))
    _write_text(ARTIFACTS / "memory_events.jsonl", "".join(json.dumps(e) + "\n" for e in events))
    return _write_text(REPORTS / "pilot.md", pilot_report(paths, events, Ledger(paths.ledger), started(paths)))


def pilot_report(paths: LwtPaths, events: Sequence[Mapping], ledger: Ledger, runs: Mapping[tuple, str], *,
                 reports: Path | None = None, labels: bool = True) -> str:
    """pilot.md's text (`report`), from the memory EVENTS, the LEDGER and the units' RUNS (`started`), with the
    schedules and pilot_units.jsonl in REPORTS (default: reports/memory). LABELS False leaves out the labelling effort,
    the one section that reads private_evaluation/ (`labelling`; lwt.evaluate run without label access)."""
    reports = reports or REPORTS
    rows, groups = {}, {}
    for r in memory.jsonl(reports / "pilot_units.jsonl"):
        rows[unit_key(r)] = r
    for f in sorted(reports.glob("pilot_schedule-*.json")):
        for u in _json(f)["units"]:
            row = rows.get(unit_key(u))
            groups.setdefault((u["block"], u["condition"]), []).append(
                {**u, "run_id": runs.get(unit_key(u)) or (row or {}).get("run_id"), "row": row})
    lines = ["# Stage 5 pilot (generated)", "",
             "Generated by `python -m lwt.memory_run report` from the frozen schedules "
             "(`reports/memory/pilot_schedule-*.json`), `reports/memory/pilot_units.jsonl`, the runs' unit files, "
             "summaries, manifests and memory events, and the ledger. Development data whose subjects share origins: "
             "descriptive only, no accuracy claims (STAGE5_DESIGN §13). Every scheduled unit is counted: Scheduled = "
             "Not started + Startup failures + Run, and Run = Terminal records + No terminal record. Tokens are from "
             "settled invocations; unresolved invocations are counted apart, never as zero.", "",
             "| Block | Condition | Scheduled | Not started | Startup failures | Run | Terminal records "
             "| No terminal record | Synthesis accepted | Errors | Offered | Fallback | Verdicts | Use | Removal | Tokens "
             "| Unresolved | Checks (analyses, s) |", "|" + "---|" * 18]
    lines += [_pilot_row(block, condition, units, events, paths, ledger)
              for (block, condition), units in sorted(groups.items())]
    unfinished = sorted((u for units in groups.values() for u in units if _status(paths, u) != "terminal record"),
                        key=lambda u: (u["block"], u["replicate"], u["order"]))
    lines += ["", "## Units without a terminal record", ""]
    lines += [f"- {u['block']}, order {u['order']}: {u['cve']} {u['condition']} (replicate {u['replicate']}): "
              f"{_status(paths, u)}" + (f", run {u['run_id']}" if u["run_id"] else "")
              + (f": {u['row']['error']}" if not u["run_id"] and (u["row"] or {}).get("error") else "")
              for u in unfinished] or ["none"]
    attempts = construction_attempts(store(paths))
    lines += ["", "## Libraries", "",
              "Construction cost of every attempt behind a library, in its block and batch: versions admitted, "
              "rejected, dropped at freezing or never written, and attempts that never finished (stopped or "
              "interrupted; their wall time and query executions are unknown). Shared: the runs those attempts "
              "built on, which other libraries also count. Standalone adds the seed runs, which are replication "
              "runs.", "",
              "| Library | Entries | Attempts | Unfinished | Versions written | Construction tokens, incremental "
              "| Of which shared | Standalone | Unresolved |", "|" + "---|" * 9]
    for row in memory.jsonl(store(paths) / "libraries" / "index.jsonl"):
        lib = memory.load_library(store(paths), row["name"])
        cost = library_cost(ledger, attempts, block=row["block"], condition=row["condition"], batch=row["batch"])
        lines.append(f"| {row['name']} | {len(lib.records)} | {cost['attempts']} | {cost['unfinished']} "
                     f"| {cost['versions']} | {cost['incremental']['tokens']['total']} "
                     f"| {cost['shared']['tokens']['total']} | {cost['standalone']['tokens']['total']} "
                     f"| {len(cost['standalone']['unresolved'])} |")
    lines += labelling(paths) if labels else []
    versions = [v for d in sorted((store(paths) / "store").glob("C-*")) for v in memory.versions(store(paths), d.name)]
    lines += ["", "## Versions by method and status", "",
              _counts(f"{v.method} {v.admission_status.value}" for v in versions) or "none", ""]
    return "\n".join(lines)


def labelling(paths: LwtPaths) -> list[str]:
    """pilot.md's labelling effort, one cost shared by the conditions that may use developmental labels (§9; review
    S5-009), generated from the records in private_evaluation/: each labelled subject's label file (how many labels,
    by status) and GPT-6-Astra's blind cross-check of it (D-043, scripts/label_review.sh): its model and effort from
    astra-blind/<CVE>.launch.json, its tokens from astra-blind/<CVE>.events.jsonl, the CLI's own turn counts
    normalized as for any Codex window. Usage a record does not give is unknown, never zero. The operator's review
    time was not recorded."""
    from lwt.harness import codex_usage
    pool, review, rows = paths.private_evaluation, paths.private_evaluation / "astra-blind", []
    labelled, totals, unknown = 0, [0] * 5, []
    users = [c.value for c, support in ALLOWED_SUPPORT.items() if "developmental_labels" in support]
    development = {c for c, s in load_split().items() if s.get("role") == "development"}
    for f in sorted(pool.glob("*.labels.csv")):     # the pool the pilot's units could use (review S5-016c)
        cve = f.name.removesuffix(".labels.csv")
        if cve not in development:
            continue
        labels, launch = list(csv.DictReader(f.read_text().splitlines())), _json(review / f"{cve}.launch.json")
        events = review / f"{cve}.events.jsonl"
        usage = codex_usage([e["usage"] for e in memory.jsonl(events) if e.get("type") == "turn.completed"])
        if usage:
            tokens = [usage.input_tokens, usage.cache_read_tokens, usage.cache_write_tokens, usage.output_tokens,
                      usage.total_tokens]
            totals = [a + b for a, b in zip(totals, tokens)]
        else:                                       # no blind review, or one whose usage is not known
            tokens = ["unknown" if events.exists() else "-"] * 5
            unknown += [cve] if events.exists() else []
        labelled += len(labels)
        reviewer = f"{launch['model']}, {launch['effort']}" if launch else "none"
        rows.append(f"| {cve} | {len(labels)} | {_counts(r['label_status'] for r in labels)} | {reviewer} | "
                    + " | ".join(map(str, tokens)) + " |")
    return ["", "## Labelling effort (shared)", "",
            "One pool of developmental challenge labels, checked blind by GPT-6-Astra (D-028, D-043). Its cost is "
            f"shared by every condition that may use developmental labels: {', '.join(users)} (their allowed "
            "support). It is reported once, here, and is in no library's or unit's tokens. Tokens are the CLI's own "
            "counts, estimates and not bills. Generated from private_evaluation/*.labels.csv and the blind review's "
            "records in private_evaluation/astra-blind/; only the development subjects of configs/split.yaml, whose "
            "developmental cases the pilot's units could use.", "",
            "| Subject | Labels | Label status | Blind review | Input | Cache read | Cache write | Output | Total |",
            "|" + "---|" * 9, *rows, f"| All | {labelled} | | | " + " | ".join(map(str, totals)) + " |", "",
            f"Blind reviews whose usage is unknown, not in the totals: {', '.join(unknown) or 'none'}.",
            "Operator review time: unknown (not recorded)."]


def _status(paths: LwtPaths, u: Mapping) -> str:
    """A scheduled unit's state: "terminal record", or why it has none: its evaluation failed, it stopped before
    one was written ("incomplete"), it failed to start, or it never started (review S5-004)."""
    if u["run_id"]:
        run_dir = paths.runs / u["run_id"]
        if (run_dir / "run_manifest.json").exists():
            return "terminal record"
        return "evaluation failed" if (run_dir / "evaluation_failed.json").exists() else "incomplete"
    return "startup failure" if (u["row"] or {}).get("error") else "not started"


def _pilot_row(block: str, condition: str, units: list[dict], events: list[dict], paths: LwtPaths,
               ledger: Ledger) -> str:
    """One block and condition of the pilot: its scheduled units by state (`_status`), acceptance and errors, what
    memory offered or why it fell back, the verdicts, use states and removal results, tokens (synthesis and R step),
    and the pre-run checks' overhead."""
    state = Counter(_status(paths, u) for u in units)
    runs = [u["run_id"] for u in units if u["run_id"]]
    ev = [e for e in events if e["run_id"] in runs]
    summaries = [_json(paths.runs / r / "run_summary.json") or {} for r in runs]
    manifests = [m for m in (_json(paths.runs / r / "run_manifest.json") for r in runs) if m]
    usage = [ledger.run_usage(r) for r in (*runs, *(f"{r}-r" for r in runs))]
    checks = [(s.get("memory") or {}).get("overhead") or {} for s in summaries]

    def counts(event: str, key: str) -> str:
        return _counts(e["detail"][key] for e in ev if e["event"] == event)

    cells = [block, condition, len(units), state["not started"], state["startup failure"], len(runs),
             len(manifests), state["evaluation failed"] + state["incomplete"],
             sum(bool(s.get("accepted")) for s in summaries),
             _counts(m["error_kind"] for m in manifests if m["error_kind"]), sum(e["event"] == "offered" for e in ev),
             counts("fallback", "reason"), counts("applicability", "verdict"), counts("use", "state"),
             _counts(e["detail"]["removal"]["result"] for e in ev if e["event"] == "use" and "removal" in e["detail"]),
             sum(x["tokens"]["total"] for x in usage), sum(len(x["unresolved"]) for x in usage),
             f"{sum(c.get('analyses', 0) for c in checks)}, {round(sum(c.get('wall_s', 0) for c in checks))}"]
    return "| " + " | ".join(map(str, cells)) + " |"


def _counts(items) -> str:
    return ", ".join(f"{k}: {n}" for k, n in sorted(Counter(items).items()))


# -- files and the command line ----------------------------------------------------------------------------------------

def _stamp() -> str:
    return f"{datetime.now():%Y%m%d-%H%M%S}"


def _json(path: Path) -> Any:
    return json.loads(path.read_text()) if path.exists() else None


def _write(path: Path, data: Any) -> None:
    _write_text(path, json.dumps(data, indent=2, default=str) + "\n")


def _write_text(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def _unit(paths: LwtPaths, run_id: str) -> dict:
    return _json(paths.runs / f"{run_id}.unit.json")


def _evaluate_command(run_id: str, paths: LwtPaths) -> RunManifest:
    from lwt.codeql_runner import CodeQLRunner
    from lwt.refine_run import load_cases
    unit = _unit(paths, run_id)
    with cve_lock(unit["cve"], paths.data):
        runner = CodeQLRunner(paths, paths.tools / "codeql-2.22.2" / "codeql")
        reference, probes, dev, finals = load_cases(paths, runner, unit["cve"])
        return evaluate_unit(run_id, paths=paths, cases=[*reference, *probes, *dev, *finals],
                             predict_row=partial(case_row, runner))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("seeds").add_argument("--block", action="append", default=[])
    p = sub.add_parser("build")
    p.add_argument("--method", choices=list(METHODS), required=True)
    p.add_argument("--seed-run", required=True)
    p.add_argument("--batch")
    p = sub.add_parser("freeze")
    p.add_argument("--block", required=True)
    p.add_argument("--condition", choices=MEMORY_CONDITIONS, required=True)
    p.add_argument("--batch")
    sub.add_parser("table").add_argument("--batch")
    p = sub.add_parser("target")
    p.add_argument("--cve", required=True)
    p.add_argument("--condition", choices=[c.value for c in Condition if c is not Condition.S], required=True)
    p.add_argument("--block", required=True)
    p.add_argument("--replicate", type=int, required=True)
    p.add_argument("--library")
    p.add_argument("--order", type=int)
    for name in ("r-step", "evaluate"):
        sub.add_parser(name).add_argument("--run", required=True)
    p = sub.add_parser("pilot")
    p.add_argument("--block", action="append", required=True)
    p.add_argument("--claude", type=int, default=3)
    p.add_argument("--codex", type=int, default=3)
    p.add_argument("--replicate", type=int, default=1)
    sub.add_parser("report")
    sub.add_parser("retest-removal").add_argument("--run", action="append", required=True)   # D-063
    sub.add_parser("replay-attribution").add_argument("--run", action="append", required=True)
    a, paths = ap.parse_args(argv), LwtPaths.from_env()
    if a.command == "seeds":
        out = {b: v["seeds"] for b, v in write_seeds(paths, a.block)["blocks"].items()}
    elif a.command == "build":
        out = build(a.method, a.seed_run, paths=paths, batch=a.batch)
    elif a.command == "freeze":
        lib = freeze(a.block, a.condition, paths=paths, batch=a.batch)
        out = {"library": lib.path.name, "digest": lib.digest, "entries": len(lib.records)}
    elif a.command == "table":
        out = [str(p) for p in table(paths=paths, batch=a.batch)]
    elif a.command == "target":
        out = target(a.cve, a.condition, a.block, a.replicate, paths=paths, library=a.library, order=a.order)
    elif a.command == "r-step":
        out = {k: v for k, v in (r_step(a.run, paths=paths) or {}).items()
               if k in ("run_id", "selected", "stopped", "final")}
    elif a.command == "evaluate":
        manifest = _evaluate_command(a.run, paths)
        out = {"run_id": a.run, "terminal_status": manifest.terminal_status, "error_kind": manifest.error_kind}
    elif a.command == "pilot":
        out = pilot(a.block, paths=paths, workers={"claude-code": a.claude, "codex": a.codex}, replicate=a.replicate)
    elif a.command == "retest-removal":
        out = _retest_command(a.run, paths)
    elif a.command == "replay-attribution":
        out = _replay_command(a.run, paths)
    else:
        out = str(report(paths=paths))
    print(json.dumps(out, default=str))
    return 0


if __name__ == "__main__":
    stop_on_signals()   # SIGTERM/SIGINT: stop the work under the CVE locks, then release them (review S5-008)
    try:
        sys.exit(main())
    except Stopped as e:
        sys.exit(f"stopped: {e}")
