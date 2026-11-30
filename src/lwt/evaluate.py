"""The evaluator: the tables of handoff §19, regenerated offline from recorded artifacts (STAGE_PLAN Stage 7).

    python -m lwt.evaluate [--out reports/] [--labels DIR] [--stage6 DIR ...] [--skip CVE ...] [--until TIME]
                           [--parity FILE]

Writes OUT/subjects.csv, runs.csv, predictions.csv, usage.csv, summary.json, cases.md, protocol_a_label_views.md and
stage6_selection.json.
No model is called and no CodeQL runs; nothing that a run, an evaluation or the ledger recorded is written or
rewritten (the ledger is opened read-only). Where a published table has a generator, that generator makes its numbers
here too (scripts/prepare_subject.py, usage_table.py, replication_table.py, calibration_report.py; lwt.memory_run's
reports); lwt.evaluate_parity (--parity) regenerates the published reports with them and compares every number. The
outputs are deterministic: rows are sorted, and the only times written are the ones the records hold.

Tables (one row per ...):
- subjects.csv: prepared subject, from its manifest (prepare_subject's columns; the manifest is read, not refreshed);
- runs.csv: scheduled run or unit, with its terminal status: the calibration runs (plumbing exercises and QLCoder
  runs), the replication's runs, condition S per subject, the standard partial-path queries per CVE, Stage 4's
  refinement and extraction runs, Stage 5's construction attempts and pilot units, the removal re-tests and
  attribution replays of the pilot's offers, and, with --stage6, Stage 6's scheduled draws;
- predictions.csv: run, evaluated query ("evaluation") and case: the prediction at QLCoder's method level
  (`verdict_level`; an error or a missing artifact is error_or_no_artifact, never a negative), the secondary levels
  where recorded (`with_sink`: the write method counted too; `at_operation`: Stage 6), the frozen query, and the case's
  labels with their status and source; for a Stage 6 row, `scorer_views`: the views in which the scorer counts the case
  (`stage6_scoring.scored`: an accepted label made for this program, a compile verdict other than unverified, one
  case per program; "none" if no view), which every accuracy over Stage 6 rows applies (review S7-018);
- usage.csv: stage, CLI, model and channel, from the ledger (scripts/usage_table.py), as of --until if given;
- summary.json: each stage's headline counts, with denominators; correctness counts only over labels whose status is
  scored ("accepted", as the Stage 6 scorer scores by default);
- cases.md: per labelled case, the verdicts of the evaluated queries; the attribution replay's changed cases; Stage 6's
  decisions;
- protocol_a_label_views.md: Protocol A's frozen queries under the label views of D-064 (label_cve primary;
  label_strict and the agreed subset as sensitivity views), with the pending labels reported apart;
- stage6_selection.json: the Stage 6 scorer's selection with what its decisions read (each target's variants with
  their records, the twin checks, the selected records), from which `stage6_replay` alone rebuilds the decisions, the
  prediction count and the label views' pair counts (review S7-014; the parity report checks it).
summary.json's `provenance` gives the command, every input file's SHA-256, the source trees' digests and the ledger's
state; for Stage 6 that includes what the scorer's selection read (the challenge and twin manifests, each variant's
database record, the pair members' source trees and, where their records lack the classpath, extractor logs, the jar
index). The parity report checks that it lists exactly the files the tables open (`opened_by`).

Release accuracy counts only the cohorts the release reports: Protocol A's selected queries (`protocol_a_cohorts`),
and for Stage 6 held-out draws that may count (summary.json's stage6_accuracy; "unavailable" until there are some); a
development subject's Stage 6 targets are development replays, reported apart under that name (review S7-015).

Labels (AGENTS.md rule 8; handoff §10), first source that has the case:
1. a reference version: by construction (scripts/protocol_a.py's rule): the CVE's vulnerable version is vulnerable;
   its fixed one target_negative under label_cve, and under label_strict as the subject's spec says (unknown without
   one); status "reference";
2. a probe: its oracle program's label (lwt.oracle), status "oracle";
3. with --labels DIR: the private label files `<CVE>.labels.csv` and `<CVE>.twins.labels.csv` (evaluator-side);
4. a one-edit twin (`<CVE>.twins.public.jsonl`): its families' construction rule (T07F, T08F, T09F and T04B each
   break the fix, so both witnesses escape: vulnerable under both labels), status "pending" until the two-model blind
   check (D-064), and "accepted" for a label set a decision accepted after it (`ACCEPTED_BY_DECISION`: D-071, the
   development twins of CVE-2018-1002200 and CVE-2018-1002202; DECISIONS.md is public, the label files are not read);
5. a variant: the label rows recorded in reports/protocol_a/ and reports/r/, which scripts/protocol_a.py and
   lwt.refine_run copied from the label files (the accepted row where one is accepted);
6. otherwise "unknown", status "not_loaded".
A row's `recorded_label_status` is the status its own record carried. Pending, unknown and unloaded labels are never
scored: summary.json and the label views count them apart.

--skip CVE: that subject's rows are left out of every table, and no file named for it is read: its manifest, run
folders and unit files, challenge records, Protocol A and refinement outputs, Stage 6 record files (review S7-012).
Files that mix subjects are read whole and its rows dropped: the committed tables under reports/ (condition_s.csv,
the run logs, the pilot's schedules), the memory store's journals, the ledger, decisions.json and mixed Stage 6
record files; summary.json lists the skipped subjects and, for Stage 6, the rows read and the rows included.

Stage 6 hook (--stage6 DIR, repeatable). DIR is a Stage 6 bundle (review S6-PL-002; docs/STAGE6_RUNBOOK.md), the
folder `lwt.stage6_target assemble --out DIR` (or, for a dry run on one schedule, `records --out DIR`) and the scorer
fill:
- `draws.jsonl`: the draw records (`lwt.stage6_records.draw_record`: target, cve, draw, status, offer, arms), and
  `targets.json`: the scheduled targets (`stage6_records.read_schedule`), from the runner;
- `assembly.json` (an assembled export; not a dry run's): the switch records and their hashes (one per scheduled
  target, D-073), the exported schedules' freeze.json hashes, the cut draws, matched compute, the audit of superseded
  work and the hashes of draws.jsonl and targets.json, which must match the files;
- `predictions.jsonl`: the prediction records (`stage6_scoring.predict_records`: target, cve, draw, arm, case, query,
  method, method_with_sink, operation, error_kind, ...), from `lwt.stage6_target predict --bundle DIR`, which writes
  it whole (a predictions.jsonl.partial left behind means predict did not finish: the bundle is refused); absent when
  no arm was evaluated; and `predict.json`, predict's record: the CVEs it left out (a label chain that ended
  unavailable, or no specification), each of which decisions.json must decide as unavailable, and its prediction
  count, which must be predictions.jsonl's; its mapping of the CVEs left out goes to the scorer's load_targets here
  as the scorer's report gives it (review S6-PL-009);
- `labels_final.json`: predict's copy of the label disposition's final record (lwt.stage6_labels), hashed in
  predict.json, which must match; without a copy, $LWT_DATA_ROOT/data/stage6/labels/final.json, as the scorer's
  report reads them. The drops the operator rejected leave item 3 undecided for those families
  (`stage6_scoring.rejected_drops`, given to load_targets as the report gives it, and kept in stage6_selection.json;
  review S6-LB-010);
- `decisions.json`: the scorer's decisions on accepted labels, one per scheduled target (`lwt.stage6_scoring report
  DIR/draws.jsonl DIR/predictions.jsonl --schedule DIR/targets.json --decisions DIR/decisions.json`: target, cve,
  level, pairs, draws with status, items, success, repairs, silenced, ...); the scorer's report.md is not read;
with the evaluator registry (label files and specs/) passed as --labels. A bundle without draws.jsonl, targets.json
or decisions.json, or whose assembly.json does not hash its files, is refused, and its scheduled statuses and
accepted-label decisions must replay: each target decided again here (below) must equal its decision in
decisions.json, its draw statuses included (an unavailable target's reason compared by its kind, as its message names
the scorer's own paths), or the evaluator stops and names the differences. A folder without targets.json is a development check's (data/stage6-devcheck/: its decisions were made
on other label statuses, kept beside the accepted-only ones): its *.jsonl files are read as records; one whose
decisions name a draw record it does not hold (a split layout) is refused.
The scorer's own code does the rest; nothing of its selection or rule is written again here:
- `stage6_scoring.load_targets` selects the predictions (the arm and query a draw record declares, the case's current
  database, one row per target, CVE, draw, arm and case; review S7-010); each selected prediction becomes a
  predictions.csv row (run_id stage6/<target>/draw-<n>, evaluation the arm);
- `stage6_scoring.decisions` decides each target again on accepted labels only, the decision the release's correctness
  claims use (review S7-002); the scorer's own decision is kept beside it, as it made it;
- each scheduled draw (each decided or recorded target, draws 1 and 2) becomes a runs.csv row (stage "stage6 (<DIR>)"):
  its draw record's status, or "no record" when some arm was evaluated and "not run" when nothing was, and its outcome;
- summary.json["stage6"] holds both decisions per target, its role in configs/split.yaml, and why it is provisional
  (a development subject; the scorer's decision differs from the accepted-only one; it names labels not accepted).
The scorer reads labels from --labels, or from a folder written from this evaluator's own label source; it never reads
private_evaluation/ unless --labels names it. A file whose name names a skipped subject is not read; any other file is
read whole and its rows of skipped subjects dropped; summary.json counts the rows read and the rows included.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import os
import re
import shlex
import sys
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from lwt.config import REPO_ROOT, LwtPaths
from lwt.provenance import file_sha256

BUNDLE = ("draws.jsonl", "targets.json", "decisions.json")     # a Stage 6 bundle's required files (S6-PL-002)
OUTPUTS = ("subjects.csv", "runs.csv", "predictions.csv", "usage.csv", "summary.json", "cases.md",
           "protocol_a_label_views.md", "stage6_selection.json")
RUN_COLUMNS = ["run_id", "stage", "kind", "condition", "cve", "harness", "model", "block", "replicate", "task_order",
               "terminal_status", "error_kind", "accepted", "outcome", "excluded", "source"]
PREDICTION_COLUMNS = ["run_id", "evaluation", "cve", "case_id", "case_kind", "family", "base", "prediction",
                      "error_kind", "verdict_level", "with_sink", "at_operation", "label_cve", "label_strict",
                      "label_status", "recorded_label_status", "label_source", "query", "source", "excluded",
                      "scorer_views"]
USAGE_COLUMNS = ["stage", "cli", "model", "channel", "calls", "settled", "unresolved", "reserved", "input_tokens",
                 "cache_read_tokens", "cache_write_tokens", "output_tokens", "reasoning_tokens", "tokens"]
SCORED_STATUSES = ("accepted",)            # label statuses that support correctness counts (rule 8)
VIEWS = ("label_cve", "label_strict", "agreed")
DEVELOPMENTAL = ("T00", "T01", "T03")      # lwt.refine_run.DEVELOPMENTAL (D-034)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")


# -- the generators, reused ------------------------------------------------------------------------------------------

_SCRIPTS: dict[str, Any] = {}


def script(name: str):
    """scripts/NAME.py as a module: the generator of a published table, reused rather than copied. The scripts folder
    goes on sys.path, as their own `python scripts/...` runs have it (gate_b imports calibration_report)."""
    if name not in _SCRIPTS:
        folder = str(REPO_ROOT / "scripts")
        if folder not in sys.path:
            sys.path.insert(0, folder)
        spec = importlib.util.spec_from_file_location(f"lwt_scripts_{name}", REPO_ROOT / "scripts" / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _SCRIPTS[name] = module
    return _SCRIPTS[name]


# -- inputs ----------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Inputs:
    paths: LwtPaths                        # the data root: manifests, runs, challenge records, the store, the ledger
    repo: Path = REPO_ROOT                 # the checkout whose reports/ and configs/ are read
    labels: Path | None = None             # the private label files (evaluator-side), or None
    stage6: tuple[Path, ...] = ()          # the Stage 6 scorer's output folders
    skip: frozenset[str] = frozenset()     # subjects left out
    until: str | None = None               # the ledger as of this UTC time (usage.csv)

    @property
    def reports(self) -> Path:
        return self.repo / "reports"

    def skipped(self, cve: str | None) -> bool:
        return bool(cve) and cve in self.skip

    def rel(self, path: str | Path | None) -> str:
        """PATH relative to the data root when it lies there, so tables do not depend on the machine."""
        if not path:
            return ""
        p = Path(path)
        return str(p.relative_to(self.paths.data)) if p.is_relative_to(self.paths.data) else str(p)


def jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()] if path.exists() else []


def read_json(path: Path) -> Any:
    return json.loads(path.read_text()) if path.exists() else None


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def flag(value: Any) -> bool | None:
    """A recorded verdict: True/False, or None (not evaluated). CSV cells hold "True", "False" or ""."""
    if isinstance(value, bool) or value is None:
        return value
    return {"True": True, "False": False, "true": True, "false": False}.get(str(value))


def kind_of(value: bool | None) -> str:
    return {True: "positive", False: "negative", None: "error_or_no_artifact"}[value]


def short(value: bool | None) -> str:
    return {True: "positive", False: "negative", None: ""}[value]


def yes(value: bool | None) -> str:
    return {True: "yes", False: "no", None: ""}[value]


def three(value: bool | None) -> str:
    return {True: "yes", False: "no", None: "undecided"}[value]


def cve_of(name: str) -> str:
    m = CVE_RE.search(name)
    return m.group(0) if m else ""


def frozen_run(query: str) -> str:
    """The run whose query was frozen at QUERY (data/frozen/<run>/...), else ""."""
    parts = Path(query).parts
    return parts[parts.index("frozen") + 1] if "frozen" in parts[:-1] else ""


# -- labels ----------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Label:
    label_cve: str
    label_strict: str
    status: str
    source: str
    family: str = ""
    base: str = ""


def side(label_cve: str, label_strict: str, view: str) -> str | None:
    """'unsafe', 'safe' or None (not in VIEW), whatever the status."""
    if view == "agreed" and label_cve != label_strict:
        return None
    return {"vulnerable": "unsafe", "target_negative": "safe"}.get(label_strict if view == "label_strict" else label_cve)


def scored(row: Mapping, view: str) -> str | None:
    """A prediction row's side in VIEW if its label is scored (rule 8) and, for a Stage 6 row, the scorer counts its
    case in VIEW (`scorer_views`; review S7-018), else None."""
    if row["label_status"] not in SCORED_STATUSES or (row.get("scorer_views") and view not in row["scorer_views"].split()):
        return None
    return side(row["label_cve"], row["label_strict"], view)


UNKNOWN = Label("unknown", "unknown", "not_loaded", "")
TWIN = Label("vulnerable", "vulnerable", "pending", "construction rule of the one-edit twins (blind check pending)",
             "one-edit twin", "fixed")
# Label sets a decision accepted after the two-model blind check (D-064), each by its set's name (<CVE> or
# <CVE>.twins): DECISIONS.md D-071 (both checkers agree on all 28; scripts/label_disposition.py wrote the same status
# into the evaluator-side label files, which are not read here). A twin of an accepted set is accepted; a variant's
# values still come from its recorded rows, as before.
ACCEPTED_BY_DECISION = {"CVE-2018-1002200.twins": "D-071", "CVE-2018-1002202.twins": "D-071", "CVE-2022-4244": "D-071"}


def twin_label(cve: str) -> Label:
    """A one-edit twin's label (source 4): its construction rule, accepted where a decision accepted its set."""
    if decision := ACCEPTED_BY_DECISION.get(f"{cve}.twins"):
        return Label("vulnerable", "vulnerable", "accepted", f"construction rule of the one-edit twins (accepted by "
                     f"{decision}: both blind checkers agree)", "one-edit twin", "fixed")
    return TWIN


class Labels:
    """Every case's labels, from the sources the module docstring lists, in that order."""

    def __init__(self, inputs: Inputs):
        self.inputs, self.dir = inputs, inputs.labels
        self.files: dict[str, dict[str, dict]] = {}
        self.twins: dict[str, set[str]] = {}
        self.recorded: dict[str, dict[str, Label]] = defaultdict(dict)
        self.conflicts: list[str] = []
        for path, cve in report_csvs(inputs, "protocol_a") + report_csvs(inputs, "r"):
            for row in read_csv(path):
                if row.get("family") == "reference" or not row.get("label_cve"):
                    continue
                label = Label(row["label_cve"], row["label_strict"], row["label_status"],
                              f"recorded in {path.relative_to(inputs.repo)}", row["family"], row["base"])
                had = self.recorded[cve].get(row["challenge_id"])
                if had and (had.label_cve, had.label_strict, had.family, had.base) != (
                        label.label_cve, label.label_strict, label.family, label.base):
                    self.conflicts.append(f"{cve} {row['challenge_id']}: {had.source} and {label.source} disagree")
                if had is None or (label.status in SCORED_STATUSES and had.status not in SCORED_STATUSES):
                    self.recorded[cve][row["challenge_id"]] = label

    def file_rows(self, cve: str) -> dict[str, dict]:
        """The CVE's private label rows, challenges and twins (the files the Stage 6 scorer reads)."""
        if cve not in self.files:
            rows = {}
            for suffix in ("", ".twins"):
                path = self.dir / f"{cve}{suffix}.labels.csv"
                if path.exists():
                    rows |= {r["challenge_id"]: r for r in read_csv(path)}
            self.files[cve] = rows
        return self.files[cve]

    def twin_ids(self, cve: str) -> set[str]:
        """The CVE's one-edit twins, from their public manifest (no label in it)."""
        if cve not in self.twins:
            path = self.inputs.paths.data / "data" / "challenges" / f"{cve}.twins.public.jsonl"
            self.twins[cve] = set() if self.inputs.skipped(cve) else {r["challenge_id"] for r in jsonl(path)}
        return self.twins[cve]

    def get(self, cve: str, case_id: str) -> Label:
        if case_id.startswith("reference-"):
            return reference_label(cve, case_id.removeprefix("reference-"))
        if case_id.startswith("probe-"):
            return probe_label(case_id.removeprefix("probe-"))
        if self.dir is not None and (row := self.file_rows(cve).get(case_id)):
            return Label(row["label_cve"], row["label_strict"], row.get("label_status", ""),
                         f"label files ({self.dir.name}/)", row.get("family", ""), row.get("base", ""))
        if case_id in self.twin_ids(cve):
            return twin_label(cve)
        return self.recorded.get(cve, {}).get(case_id, UNKNOWN)


def reference_label(cve: str, version: str) -> Label:
    """The reference pair's labels by construction (scripts/protocol_a.py's rule): the CVE's vulnerable version is
    vulnerable (both witnesses escape); its fixed one is target_negative under label_cve, and under label_strict
    vulnerable when the subject's spec says the reference fix still lets a witness through (unknown without a spec)."""
    from lwt.challenges import SUBJECTS
    spec = SUBJECTS.get(cve)
    if version == "vulnerable":
        return Label("vulnerable", "vulnerable", "reference", "construction", "reference", version)
    strict = ("vulnerable" if spec.reference_escapes else "target_negative") if spec else "unknown"
    return Label("target_negative", strict, "reference", "construction", "reference", version)


def probe_label(family: str) -> Label:
    """A probe's label is its oracle program's (lwt.oracle.FAMILIES; D-034, D-036)."""
    from lwt.oracle import FAMILIES
    label = FAMILIES[family][0] if family in FAMILIES else "unknown"
    return Label(label, label, "oracle", "lwt.oracle", family, "probe")


def calibration_cve(inputs: Inputs, run_id: str) -> str:
    return next((r["cve"] for r in jsonl(inputs.reports / "calibration" / "qlcoder_runs.jsonl")
                 if r["run_id"] == run_id), "")


def report_csvs(inputs: Inputs, folder: str) -> list[tuple[Path, str]]:
    """reports/FOLDER/*.csv with the subject each is of (the CVE its name gives, else its calibration run's), without
    a skipped subject's, which is not read: the one list that ingestion reads and the manifest hashes (review S7-012)."""
    named = [(path, cve_of(path.stem) or calibration_cve(inputs, path.stem))
             for path in sorted((inputs.reports / folder).glob("*.csv"))]
    return [(path, cve) for path, cve in named if not inputs.skipped(cve)]


def case_kind(case_id: str, label: Label, recorded: str = "") -> str:
    if recorded:
        return recorded
    if case_id.startswith("reference-"):
        return "reference"
    if case_id.startswith("probe-"):
        return "probe"
    if label.family in ("one-edit twin", "T07F", "T08F", "T09F", "T04B"):
        return "twin"
    if label.family:
        return "developmental" if label.family in DEVELOPMENTAL else "final"
    return "case"


def prediction_row(inputs: Inputs, labels: Labels, *, run_id: str, evaluation: str, cve: str, case_id: str,
                   positive: Any, error_kind: str | None = None, with_sink: Any = None, at_operation: Any = None,
                   recorded_kind: str = "", recorded_label_status: str = "", query: str | Path | None = None,
                   source: str) -> dict:
    """One predictions.csv row. A missing verdict is error_or_no_artifact with its error kind (never a negative)."""
    lab = labels.get(cve, case_id)
    verdict = flag(positive)
    return {"run_id": run_id, "evaluation": evaluation, "cve": cve, "case_id": case_id,
            "case_kind": case_kind(case_id, lab, recorded_kind), "family": lab.family, "base": lab.base,
            "prediction": kind_of(verdict), "error_kind": (error_kind or "unknown") if verdict is None else "",
            "verdict_level": "method", "with_sink": short(flag(with_sink)), "at_operation": short(flag(at_operation)),
            "label_cve": lab.label_cve, "label_strict": lab.label_strict, "label_status": lab.status,
            "recorded_label_status": recorded_label_status, "label_source": lab.source, "query": inputs.rel(query),
            "source": source, "excluded": "", "scorer_views": ""}


def run_row(**fields) -> dict:
    row = dict.fromkeys(RUN_COLUMNS, "")
    row.update({k: ("" if v is None else v) for k, v in fields.items()})
    return row


# -- subjects (scripts/prepare_subject.py) ---------------------------------------------------------------------------

def study_subjects(inputs: Inputs) -> frozenset[str] | None:
    """The study's own subjects, as the checkout declares them (configs/cohort.yaml; None without that file)."""
    path = inputs.repo / "configs" / "cohort.yaml"
    return frozenset(yaml.safe_load(path.read_text())["subjects"]) if path.is_file() else None


def subjects(inputs: Inputs) -> list[dict]:
    """prepare_subject's rows, from the manifests as recorded (never refreshed or rewritten here), of the study's own
    subjects: a manifest another checkout prepared under the shared data root, for a CVE outside the declared cohort
    (`study_subjects`), is not read (amendment 5; review EX-006)."""
    prep, cohort = script("prepare_subject"), study_subjects(inputs)
    others = frozenset(p.stem for p in (inputs.paths.data / "data/subjects/manifests").glob("*.json")) - cohort \
        if cohort is not None else frozenset()
    return [{c: r.get(c, "") for c in prep.SUBJECT_COLUMNS}
            for r in prep.subject_rows(inputs.paths, refresh=False, skip=inputs.skip | others)]


# -- runs and predictions, per source --------------------------------------------------------------------------------

def condition_s(inputs: Inputs, labels: Labels) -> tuple[list[dict], list[dict]]:
    """Condition S per subject (reports/condition_s.csv: scripts/condition_s.py's record of the standard CWE-22
    queries, scored with QLCoder's method-level rule; CodeQL is not run again)."""
    runs, preds, src = [], [], "reports/condition_s.csv"
    for r in read_csv(inputs.reports / "condition_s.csv"):
        if inputs.skipped(r["cve"]):
            continue
        failed = r["error"].split(" ")[0] if r["error"] else ""
        kind = r["error"].rsplit(": ", 1)[-1] if r["error"] else None
        runs.append(run_row(run_id=f"S/{r['cve']}", stage="condition-s", kind="standard_queries", condition="S",
                            cve=r["cve"], terminal_status="error" if r["error"] else "completed", error_kind=kind,
                            accepted=r["accepted"], outcome=f"alerts in a fix method / all: vulnerable "
                            f"{r['vuln_in_target']}/{r['vuln_alerts']}, fixed {r['fixed_in_target']}/{r['fixed_alerts']}",
                            source=src))
        for version, hits in (("vulnerable", r["vuln_in_target"]), ("fixed", r["fixed_in_target"])):
            preds.append(prediction_row(inputs, labels, run_id=f"S/{r['cve']}", evaluation="standard queries",
                                        cve=r["cve"], case_id=f"reference-{version}",
                                        positive=None if failed == version else int(hits) > 0, error_kind=kind,
                                        query="TaintedPath.ql + ZipSlip.ql", source=src))
    return runs, preds


def calibration(inputs: Inputs) -> list[dict]:
    """Stage 2's plumbing pack (a row per run and exercise) and QLCoder developmental runs, with the exclusions of
    reports/calibration/README.md (scripts/calibration_report.py)."""
    cal, rep = inputs.reports / "calibration", script("calibration_report")
    skip, invalid = rep.excluded_prefixes(cal), rep.excluded_runs(cal)
    out = []
    for r in jsonl(cal / "plumbing.jsonl"):
        bad = next((p for p in skip if r["run_id"].startswith(p)), None)
        out.append(run_row(run_id=f"{r['run_id']}/{r['exercise']}", stage="stage2-calibration", kind="plumbing",
                           harness=r["harness"], model=r["model"],
                           terminal_status="error" if r.get("error_kind") else "completed",
                           error_kind=r.get("error_kind"), outcome="pass" if r["passed"] else "fail",
                           excluded=f"harness defect ({bad}*: reports/calibration/README.md)" if bad else "",
                           source="reports/calibration/plumbing.jsonl"))
    for r in jsonl(cal / "qlcoder_runs.jsonl"):
        if not inputs.skipped(r["cve"]):
            out.append(qlcoder_run(r, "stage2-calibration", "reports/calibration/qlcoder_runs.jsonl",
                                   "reports/calibration/README.md" if r["run_id"] in invalid else ""))
    return out


def qlcoder_run(r: Mapping, stage: str, source: str, excluded: str = "") -> dict:
    """A QLCoder run from its run record: completed unless it stopped with an error. Running out of iterations is
    upstream's ordinary failure, not an error; any other upstream error (a failed setup phase) is the harness's (D-051)."""
    upstream = r.get("upstream_error") or ""
    error = r.get("error_kind") or ("harness" if upstream and not upstream.startswith("Max iterations") else None)
    return run_row(run_id=r["run_id"], stage=stage, kind="qlcoder", condition="Q", cve=r["cve"], harness=r["harness"],
                   model=r["model"], terminal_status="error" if error else "completed", error_kind=error,
                   accepted=yes(bool(r.get("accepted"))),
                   outcome=(f"accepted at iteration {r['accepted_iteration']}" if r.get("accepted")
                            else upstream or "not accepted"),
                   excluded="; ".join(x for x in (excluded, r.get("invalid", "")) if x), source=source)


def replication(inputs: Inputs) -> list[dict]:
    """The replication's runs (D-040, D-050) and the runs set apart before its protocol (D-041)."""
    rep = inputs.reports / "replication"
    out = [qlcoder_run(r, "replication", "reports/replication/qlcoder_runs.jsonl")
           for r in jsonl(rep / "qlcoder_runs.jsonl")]
    out += [qlcoder_run(r, "replication-pre-protocol", "reports/replication/pre_protocol_runs.jsonl",
                        "before the protocol (D-041): " + r.get("diff", ""))
            for r in jsonl(rep / "pre_protocol_runs.jsonl")]
    return [r for r in out if not inputs.skipped(r["cve"])]


def protocol_a(inputs: Inputs, labels: Labels) -> list[dict]:
    """Protocol A: each frozen QLCoder query on its subject's reference pair and variants (reports/protocol_a/*.csv,
    written by scripts/protocol_a.py). The rows belong to the QLCoder run whose query was frozen."""
    preds = []
    for path, cve in report_csvs(inputs, "protocol_a"):
        for r in read_csv(path):
            preds.append(prediction_row(
                inputs, labels, run_id=path.stem, evaluation="protocol A", cve=cve, case_id=r["challenge_id"],
                positive=r["positive"], error_kind=r.get("error_kind"), with_sink=r.get("positive_with_sink"),
                recorded_label_status=r.get("label_status", ""), query=r.get("query"),
                source=f"reports/protocol_a/{path.name}"))
    return preds


def protocol_a_cohorts(inputs: Inputs, runs: Iterable[str]) -> tuple[dict[str, list[str]], dict[str, str]]:
    """The Protocol A queries the release counts, by group, and the others with the reason they are left out (review
    S7-001): the replication's runs; the calibration's runs, less those reports/calibration/README.md excludes (web
    access, an acceptance on a failed evaluation) and the adapter smoke run, whose predictions equal Haiku 5.5's
    calibration query on plexus-archiver (the two count once, as reports/collaborator_update_2026-11-12.md counts them).
    Left-out runs keep their rows in predictions.csv, marked in its `excluded` column."""
    present = set(runs)
    cal = inputs.reports / "calibration"
    readme = (cal / "README.md").read_text() if (cal / "README.md").exists() else ""
    why = dict(re.findall(r"^\| `((?:q|smoke)-[^`]+)` \| (.+?\.)\s", readme.split("## QLCoder runs excluded", 1)[-1],
                          re.M)) if "## QLCoder runs excluded" in readme else {}
    groups = {"replication": [r["run_id"] for r in jsonl(inputs.reports / "replication" / "qlcoder_runs.jsonl")
                              if r["run_id"] in present], "calibration": []}
    excluded = {}
    for r in jsonl(cal / "qlcoder_runs.jsonl"):
        if r["run_id"] not in present:
            continue
        if r["run_id"] in why:
            excluded[r["run_id"]] = f"excluded in reports/calibration/README.md: {why[r['run_id']]}"
        elif r.get("max_iteration"):
            twin = next((x["run_id"] for x in jsonl(cal / "qlcoder_runs.jsonl") if x["run_id"] != r["run_id"]
                         and x["cve"] == r["cve"] and x["model"] == r["model"] and not x.get("max_iteration")), "")
            excluded[r["run_id"]] = (f"the adapter smoke run (a {r['max_iteration']}-iteration budget); its predictions "
                                     f"equal {twin}'s, so the two count once")
        else:
            groups["calibration"].append(r["run_id"])
    for run in sorted(present - {r for g in groups.values() for r in g} - set(excluded)):
        excluded[run] = "neither a calibration nor a replication run"
    return groups, excluded


def stage4(inputs: Inputs, labels: Labels) -> tuple[list[dict], list[dict]]:
    """Stage 4's refinement pilots (reports/r/*.csv, runs/<id>/r_summary.json) and extraction
    (runs/<id>/extract_summary.json, the runs reports/components/README.md lists)."""
    runs, preds = [], []
    for path, cve in report_csvs(inputs, "r"):
        s = read_json(inputs.paths.runs / path.stem / "r_summary.json") or {}
        final = str(s.get("final") or "")
        runs.append(run_row(run_id=path.stem, stage="stage4-r", kind="refinement", condition="R", cve=cve,
                            harness=s.get("harness"), model=s.get("model"),
                            terminal_status="error" if s.get("error_kind") else "completed", error_kind=s.get("error_kind"),
                            outcome=(f"stopped: {s['stopped']}" if s.get("stopped") else
                                     "seed kept" if not final or final.endswith("candidates/seed") else
                                     f"revised ({Path(final).name if Path(final).name != 'query.ql' else Path(final).parent.name})"),
                            source=f"reports/r/{path.name}"))
        for r in read_csv(path):
            for col in ("seed", "final"):
                preds.append(prediction_row(inputs, labels, run_id=path.stem, evaluation=col, cve=cve,
                                            case_id=r["challenge_id"], positive=r[col],
                                            with_sink=r.get(f"{col}_with_sink"),
                                            recorded_label_status=r.get("label_status", ""),
                                            source=f"reports/r/{path.name}"))
    readme = inputs.reports / "components" / "README.md"
    for run_id in sorted(set(re.findall(r"`(x-CVE-[^`]+)`", readme.read_text()))) if readme.exists() else []:
        if inputs.skipped(cve_of(run_id)):
            continue
        s = read_json(inputs.paths.runs / run_id / "extract_summary.json") or {}
        runs.append(run_row(run_id=run_id, stage="stage4-extract", kind="extraction", cve=cve_of(run_id),
                            harness=s.get("harness"), model=s.get("model"),
                            terminal_status="error" if s.get("error_kind") else "completed",
                            error_kind=s.get("error_kind"), accepted=yes(s.get("accepted")),
                            outcome=Path(s["component"]).name if s.get("component") else "; ".join(s.get("why") or []),
                            source="reports/components/README.md"))
        for evaluation in ("original", "integrated"):      # the seed query and the query using the component (S7-009)
            for case, positive in (s.get(evaluation) or {}).items():
                preds.append(prediction_row(inputs, labels, run_id=run_id, evaluation=evaluation, cve=cve_of(run_id),
                                            case_id=case, positive=positive,
                                            source=f"runs/{run_id}/extract_summary.json"))
    return runs, preds


def construction(inputs: Inputs) -> list[dict]:
    """Stage 5's construction attempts, unfinished ones included (lwt.memory_run.construction_attempts)."""
    from lwt.memory_run import construction_attempts, store
    out = []
    for a in construction_attempts(store(inputs.paths)):
        if inputs.skipped(a.get("cve")):
            continue
        status = a.get("status") or ("unfinished" if a.get("unfinished") else "no_version")
        out.append(run_row(run_id=a["attempt"], stage="stage5-build", kind="construction",
                           condition={"raw": "M"}.get(a["method"], a["method"]), cve=a["cve"], block=a["block"],
                           terminal_status="incomplete" if a.get("unfinished") else "completed",
                           accepted=yes(status in ("raw_admitted", "evidence_admitted")),
                           outcome=status + (f" {a['component']}" if a.get("component") else "")
                           + (f" ({'; '.join(map(str, a['why']))})" if a.get("why") else ""),
                           source="data/memory/store/" + ("attempts.jsonl" if a.get("unfinished") else "builds.jsonl")))
    return out


def pilot_units(inputs: Inputs) -> list[dict]:
    """The Stage 5 pilot's scheduled units, each with the run the committed reports/memory/pilot_units.jsonl records
    for it (the row the unit appended). The shared run folder is not searched: other work leaves unit files there too,
    such as D-075's extra targets on an existing subject (amendment 5; review S6-A5-001)."""
    from lwt.memory_run import unit_key
    rows = {unit_key(r): r for r in jsonl(inputs.reports / "memory" / "pilot_units.jsonl")}
    units = []
    for f in sorted((inputs.reports / "memory").glob("pilot_schedule-*.json")):
        for u in read_json(f)["units"]:
            if inputs.skipped(u["cve"]):
                continue
            row = rows.get(unit_key(u))
            units.append({**u, "run_id": (row or {}).get("run_id"), "row": row})
    return units


def pilot(inputs: Inputs, labels: Labels) -> tuple[list[dict], list[dict]]:
    """Each scheduled pilot unit's row (lwt.memory_run's states) and its terminal record's predictions."""
    from lwt.memory_run import _status
    runs, preds = [], []
    for u in pilot_units(inputs):
        run_dir = inputs.paths.runs / u["run_id"] if u["run_id"] else None
        manifest = read_json(run_dir / "run_manifest.json") if run_dir else None
        summary = read_json(run_dir / "run_summary.json") if run_dir else None
        unit = read_json(inputs.paths.runs / f"{u['run_id']}.unit.json") if run_dir else None
        events = jsonl(run_dir / "memory_events.jsonl") if run_dir else []
        offered = ", ".join(e["component"] for e in events if e["event"] == "offered")
        fallback = ", ".join(e["detail"]["reason"] for e in events if e["event"] == "fallback")
        runs.append(run_row(run_id=u["run_id"] or f"not started: {u['block']} {u['cve']} {u['condition']}",
                            stage="stage5-pilot", kind="pilot_unit", condition=u["condition"], cve=u["cve"],
                            harness=(unit or {}).get("harness"), model=(unit or {}).get("model"), block=u["block"],
                            replicate=u["replicate"], task_order=u["order"],
                            terminal_status=(manifest or {}).get("terminal_status")
                            or _status(inputs.paths, u).replace(" ", "_"),
                            error_kind=(manifest or {}).get("error_kind"),
                            accepted=yes(bool(summary.get("accepted"))) if summary else "",
                            outcome=f"offered {offered}" if offered else f"fallback: {fallback}" if fallback else "",
                            source=f"reports/memory/pilot_schedule-{u['block']}.json"))
        if not manifest:
            continue
        query = (manifest.get("artifact_refs") or {}).get("frozen_query")
        for p in jsonl(run_dir / "predictions.jsonl"):
            positive = {"positive": True, "negative": False}.get(p["kind"])
            preds.append(prediction_row(inputs, labels, run_id=u["run_id"], evaluation="final", cve=u["cve"],
                                        case_id=p["challenge_id"], positive=positive, error_kind=p.get("error_kind"),
                                        with_sink=p.get("positive_with_sink") if positive is not None else None,
                                        recorded_kind=p.get("case_kind", ""), query=query,
                                        source=f"runs/{u['run_id']}/predictions.jsonl"))
    return runs, preds


def offered_units(inputs: Inputs) -> list[dict]:
    """The pilot units whose terminal record has a `use` event, in condition order (as the replay report lists them)."""
    units = [u for u in pilot_units(inputs) if u["run_id"]
             and any(e.get("event") == "use" for e in jsonl(inputs.paths.runs / u["run_id"] / "memory_events.jsonl"))]
    return sorted(units, key=lambda u: (u["condition"], u["run_id"]))


def retests_and_replays(inputs: Inputs, labels: Labels) -> tuple[list[dict], list[dict]]:
    """D-063's removal re-test (memory/removal_retest.json) and the attribution replay (memory/<REPLAY_RECORD>) of each
    offered component: a row each, and the predictions of the stubbed query and of each arm."""
    from lwt.memory_run import REPLAY_RECORD
    runs, preds = [], []
    for u in offered_units(inputs):
        run_id, mem = u["run_id"], inputs.paths.runs / u["run_id"] / "memory"
        for r in (read_json(mem / "removal_retest.json") or {}).get("results", []):
            test, rid = r["retest"], f"{run_id}/removal-retest/{r['component']}"
            runs.append(run_row(run_id=rid, stage="stage5-retest", kind="removal_retest", condition=u["condition"],
                                cve=u["cve"], block=u["block"], terminal_status="completed",
                                outcome=f"{test['result']} (pilot's test: {r['original']}); cases that change: "
                                        f"{', '.join(test.get('changes') or []) or 'none'}",
                                source=f"runs/{run_id}/memory/removal_retest.json"))
            for case, positive in test.get("without", {}).items():
                preds.append(prediction_row(inputs, labels, run_id=rid, evaluation=f"without {r['component']}",
                                            cve=u["cve"], case_id=case, positive=positive, query=test.get("pack"),
                                            source=f"runs/{run_id}/memory/removal_retest.json"))
        for r in (read_json(mem / REPLAY_RECORD) or {}).get("results", []):
            rid, arms = f"{run_id}/attribution-replay/{r['component']}", r["arms"]
            changed = sum(arms["none"]["positive"].get(k) != v for k, v in arms["both"]["positive"].items())
            runs.append(run_row(run_id=rid, stage="stage5-replay", kind="attribution_replay", condition=u["condition"],
                                cve=u["cve"], block=u["block"], terminal_status="completed",
                                outcome=f"use {r['state']}; verdicts that differ between none and as used: {changed}",
                                source=f"runs/{run_id}/memory/{REPLAY_RECORD}"))
            for arm, a in arms.items():
                for case, positive in a["positive"].items():
                    preds.append(prediction_row(inputs, labels, run_id=rid, evaluation=f"arm {arm}", cve=u["cve"],
                                                case_id=case, positive=positive,
                                                error_kind=(a.get("error_kind") or {}).get(case),
                                                with_sink=(a.get("positive_with_sink") or {}).get(case),
                                                query=a.get("pack"), source=f"runs/{run_id}/memory/{REPLAY_RECORD}"))
    return runs, preds


def baselines(inputs: Inputs, labels: Labels) -> tuple[list[dict], list[dict]]:
    """The standard partial-path traversal queries on the development cases
    (reports/baselines/standard_partial_path_traversal.csv, scripts/partial_path_baseline.py)."""
    path = inputs.reports / "baselines" / "standard_partial_path_traversal.csv"
    runs, preds = {}, []
    for r in read_csv(path) if path.exists() else []:
        if inputs.skipped(r["cve"]):
            continue
        rid = f"baseline/{r['query'].removesuffix('.ql')}/{r['cve']}"
        runs.setdefault(rid, run_row(run_id=rid, stage="baseline", kind="standard_query", condition="S", cve=r["cve"],
                                     terminal_status="completed", outcome=r["query"],
                                     source="reports/baselines/standard_partial_path_traversal.csv"))
        preds.append(prediction_row(inputs, labels, run_id=rid, evaluation=r["query"], cve=r["cve"],
                                    case_id=r["case_id"], positive=r["positive"], error_kind=r.get("error_kind"),
                                    with_sink=r.get("positive_with_sink"), recorded_kind=r.get("kind", ""),
                                    query=r["query"], source="reports/baselines/standard_partial_path_traversal.csv"))
    return list(runs.values()), preds


# -- Stage 6 (the hook) ----------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ScorerPaths:
    """What lwt.stage6_scoring reads as its `paths`: the data root, and as private_evaluation/ a label folder."""
    data: Path
    private_evaluation: Path

    @property
    def cache(self) -> Path:
        return self.data / "cache"

    @property
    def tools(self) -> Path:
        return self.data / "tools"


def scorer_label_folder(inputs: Inputs, labels: Labels, cves: Iterable[str], decisions: Sequence[Mapping],
                        folder: Path) -> Path:
    """The label folder the scorer reads (its `private_evaluation`): --labels when given (the private files, read on the
    evaluator's side), else FOLDER, written here from this evaluator's own label source (`Labels`) for each CVE's public
    cases: `<CVE>.labels.csv` for its variants, `<CVE>.twins.labels.csv` for its one-edit twins, whose family comes from
    the decisions' pair_families. The scorer's selection does not depend on label values, only on the cases; its
    accepted-only decisions use the labels as this evaluator reports them."""
    if inputs.labels is not None:
        return inputs.labels
    families = {pid.split("/")[1]: f.get("family", "") for d in decisions for pid, f in (d.get("pair_families") or {}).items()}
    root = inputs.paths.data / "data" / "challenges"
    columns = ["challenge_id", "base", "family", "label_cve", "label_strict", "label_status"]
    for cve in sorted(set(cves)):
        for suffix in ("", ".twins"):
            ids = [r["challenge_id"] for r in jsonl(root / f"{cve}{suffix}.public.jsonl")]
            if not ids:
                continue
            rows = []
            for cid in ids:
                lab = labels.get(cve, cid)
                rows.append({"challenge_id": cid, "base": lab.base, "family": families.get(cid, lab.family) if suffix
                             else lab.family, "label_cve": lab.label_cve, "label_strict": lab.label_strict,
                             "label_status": lab.status})
            write_csv(folder / f"{cve}{suffix}.labels.csv", rows, columns)
    return folder


def stage6(inputs: Inputs, labels: Labels) -> tuple[list[dict], list[dict], dict]:
    """The Stage 6 scorer's outputs in each --stage6 folder (the module docstring has the interface). Its records are
    selected by the scorer itself (`lwt.stage6_scoring.load_targets`: the arm and query the draw record declares, the
    case's current database, one row per target, CVE, draw, arm and case; review S7-010), and its decisions are kept
    as it made them and computed again by its own `decisions` with accepted labels only, which the release's
    correctness claims use (review S7-002). A file whose name names a skipped subject is not read; any other file is
    read whole and its rows of skipped subjects dropped (review S7-012).

    The selection is exported with what the scorer's decisions read (each target's variants with their records, the
    twin checks, the selected records; out["export"], written as stage6_selection.json), so that `stage6_replay`
    rebuilds the decisions and counts from it alone; the files the selection itself read are listed for the release
    manifest (out["inputs"]; review S7-014). Predictions of a development subject's target are development replays,
    and those of a draw that may not count (its record's status not in the scorer's SUCCESS_STATUSES) do not count
    either: their rows are marked excluded with the reason, and no release accuracy counts them (review S7-015)."""
    import tempfile

    from lwt import stage6_scoring as scoring
    from lwt.stage6_records import DRAWS, SUCCESS_STATUSES, is_draw_record, read_schedule
    runs, preds = [], []
    out: dict[str, Any] = {"ingested": bool(inputs.stage6), "folders": [], "targets": [], "export": [],
                           "inputs": {"files": [], "trees": [], "generated": []}}
    split_file = inputs.repo / "configs" / "split.yaml"
    split = yaml.safe_load(split_file.read_text())["subjects"] if inputs.stage6 and split_file.exists() else {}
    for folder in inputs.stage6:
        bundle = (folder / "targets.json").exists()
        if bundle and (missing := [n for n in BUNDLE if not (folder / n).is_file()]):
            raise SystemExit(f"{folder}: a Stage 6 bundle holds {', '.join(BUNDLE)}; missing: {', '.join(missing)}")
        if bundle and (folder / "predictions.jsonl.partial").exists():
            raise SystemExit(f"{folder}: predictions.jsonl.partial: lwt.stage6_target predict did not finish")
        files = [f for f in (folder / "draws.jsonl", folder / "predictions.jsonl") if f.is_file()] if bundle \
            else sorted(folder.glob("*.jsonl"))
        assembly = read_json(folder / "assembly.json") if bundle else None
        if assembly and (wrong := [n for n, h in (assembly.get("bundle") or {}).items()
                                   if not (folder / n).is_file() or file_sha256(folder / n) != h]):
            raise SystemExit(f"{folder}: assembly.json's hashes are not those of {', '.join(wrong)} (review S6-PL-002)")
        read = [p for p in files if not any(cve in p.name for cve in inputs.skip)]
        rows = [{**r, "_source": p.name} for p in read for r in jsonl(p)]
        records = [r for r in rows if not inputs.skipped(r.get("cve"))]
        imported = [d for d in read_json(folder / "decisions.json") or [] if not inputs.skipped(d.get("cve"))]
        decided = {d["target"]: d for d in imported}
        if bundle and (contradicted := predict_problems(folder, imported, sum(r["_source"] == "predictions.jsonl"
                                                                                for r in rows), inputs.skipped)):
            raise SystemExit(f"{folder}: predict.json and the bundle disagree (review S6-PL-009): "
                             + "; ".join(contradicted))
        if bundle:
            named = [(e["target"], e["cve"]) for e in read_schedule(folder / "targets.json")
                     if not inputs.skipped(e["cve"])]
        else:
            named = list(dict.fromkeys([*((d["target"], d["cve"]) for d in imported),
                                        *((r.get("target") or r["cve"], r["cve"]) for r in records)]))
            held = {(r.get("target") or r["cve"], r["draw"]) for r in records if is_draw_record(r)}
            if split_layout := sorted(f"{d['target']} draw {n}" for d in imported for n, dd in (d.get("draws") or {}).items()
                                      if dd.get("status") and (d["target"], int(n)) not in held):
                raise SystemExit(f"{folder}: its decisions name draw records it does not hold ({'; '.join(split_layout)}): "
                                 f"pass the bundle ({', '.join(BUNDLE)}) as one folder (review S6-PL-002)")
        with tempfile.TemporaryDirectory() as tmp:
            label_folder = scorer_label_folder(inputs, labels, [c for _, c in named], imported, Path(tmp))
            if inputs.labels is None:
                out["inputs"]["generated"].append(Path(tmp))   # written here, not an input (review S7-020)
            spaths = ScorerPaths(inputs.paths.data, label_folder)
            left_out = (read_json(folder / "predict.json") or {}).get("unavailable") or {}   # as the scorer's report
            final = final_labels(inputs, folder)                                                # reads them (S6-PL-009,
            drops = {c: why for c, why in scoring.rejected_drops(final).items() if not inputs.skipped(c)}   # S6-LB-010)
            targets = scoring.load_targets(spaths, records, statuses=SCORED_STATUSES,
                                           schedule=[{"target": t, "cve": c} for t, c in named], unavailable=left_out,
                                           rejected_drops=drops)
            accepted = {t.name: scoring.decisions(t, scoring.pairs_from(t.checks),
                                                  level=(decided.get(t.name) or {}).get("level", "method"))
                        for t in targets}
            index = scoring.jar_index(spaths)
            counted = {t.name: {view: set(scoring.scored(t.variants, view)) for view in VIEWS} for t in targets}
        accepted = json.loads(json.dumps(accepted, default=scoring._json_default))     # pairs as their ids
        out["inputs"]["files"] += [*read, *(folder / n for n in ("decisions.json", "targets.json", "assembly.json",
                                                                 "predict.json")
                                            if bundle or n in ("decisions.json", "predict.json") if (folder / n).exists()),
                                   *([final] if final.is_file() else [])]
        selection_inputs(inputs, targets, records, index, out["inputs"])
        out["folders"].append({"folder": inputs.rel(folder), "files": len(files), "files_read": len(read),
                               "records_read": len(rows), "records_included": len(records),
                               "draw_records": sum(is_draw_record(r) for r in records),
                               "prediction_records": sum("case" in r for r in records),
                               "predictions_selected": sum(len(c) for t in targets for d in t.draws.values()
                                                           for c in d["arms"].values()),
                               "stale_dropped": sum(t.stale for t in targets), "decisions": len(imported),
                               "layout": "bundle" if bundle else "development check",
                               "assembly": assembly and {"switch": [{k: s.get(k) for k in ("cve", "decision")}
                                                                    for s in assembly.get("switch") or []],
                                                         "exported": [e.get("target") for e in assembly.get("exported", [])],
                                                         "cut": assembly.get("cut"),
                                                         "matched_compute": assembly.get("matched_compute"),
                                                         "hashes": "match"},
                               "label_folder": "--labels" if inputs.labels else "written from this evaluator's labels"})
        for t in targets:
            role = (split.get(t.cve) or {}).get("role", "not in configs/split.yaml")
            mine = decided.get(t.name)
            level = (mine or {}).get("level", "method")
            entry = {"target": t.name, "cve": t.cve, "role": role, "folder": inputs.rel(folder),
                     "development": role in ("development", "library_source"),
                     "pairs_checked": [p.pair_id for p in scoring.pairs_from(t.checks)],
                     "scorer": mine, "accepted_only": accepted[t.name]}
            entry["provisional"] = provisional(entry, labels)
            if bundle:                                  # the recorded decision must replay (review S6-PL-002)
                entry["replayed"] = replayed(mine, accepted[t.name])
            out["targets"].append(entry)
            out["export"].append({"folder": inputs.rel(folder), "target": t.name, "cve": t.cve, "level": level,
                                  "unavailable": t.unavailable, "stale": t.stale,
                                  "item3_undecided": t.item3_undecided,
                                  "variants": [asdict(v) for v in t.variants], "checks": t.checks,
                                  "twins": sorted(labels.twin_ids(t.cve)),
                                  "draws": {str(n): {"status": d["status"], "record": d["record"], "arms": d["arms"]}
                                            for n, d in sorted(t.draws.items())}})
            cohort = (f"development replay ({inputs.rel(folder)}): {t.name} is a development subject's target, its "
                      "arms stand-ins, not a held-out draw" if entry["development"] else "")
            for n in DRAWS:
                draw = t.draws.get(n) or {}
                run_id = f"stage6/{t.name}/draw-{n}"
                selected = [r for arm in draw.get("arms", {}).values() for r in arm.values()]
                state = draw_state(draw.get("record"), len(selected))
                excluded = cohort or ("" if state in SUCCESS_STATUSES else      # the scorer's draws that may count
                                      f"the draw may not count ({state}; lwt.stage6_records.SUCCESS_STATUSES)")
                for r in selected:
                    row = prediction_row(inputs, labels, run_id=run_id, evaluation=r["arm"], cve=r["cve"],
                                         case_id=r["case"], positive=r.get("method"), error_kind=r.get("error_kind"),
                                         with_sink=r.get("method_with_sink"), at_operation=r.get("operation"),
                                         query=r.get("query"), source=f"{inputs.rel(folder)}/{r['_source']}")
                    views = " ".join(v for v in VIEWS if r["case"] in counted[t.name][v]) or "none"
                    preds.append(row | {"excluded": excluded, "scorer_views": views})
                outcome = draw_outcome(accepted[t.name]["draws"][str(n)])
                if mine and draw_outcome((mine.get("draws") or {}).get(str(n)) or {}) != outcome:
                    outcome += (" | the recorded decision, which does not replay: " if bundle else
                                " | the scorer's decision (other label statuses): ") + draw_outcome(mine["draws"][str(n)])
                runs.append(run_row(run_id=run_id, stage=f"stage6 ({inputs.rel(folder)})", kind="draw", cve=t.cve,
                                    replicate=n, terminal_status=state,
                                    outcome=f"{len(selected)} predictions; accepted labels: {outcome}",
                                    excluded=excluded, source=f"{inputs.rel(folder)}/decisions.json"))
        if bundle and (failed := [f"{e['target']}: {e['replayed']}" for e in out["targets"]
                                   if e["folder"] == inputs.rel(folder) and e["replayed"] != "replayed"]
                       + [f"{name}: decided in decisions.json but not scheduled" for name in decided
                          if name not in {t for t, _ in named}]):
            unspecified = [e["target"] for e in out["targets"] if e["folder"] == inputs.rel(folder)
                           and str(e["accepted_only"].get("unavailable") or "").startswith("no spec")]
            raise SystemExit(f"{folder}: the bundle does not replay (review S6-PL-002): " + "; ".join(failed) + (
                f". The specification of {', '.join(unspecified)} is not in the default registry (no --labels: this "
                "evaluator's own label folder holds no specs); pass the evaluator registry with --labels "
                "(docs/STAGE6_RUNBOOK.md §8: --labels private_evaluation)" if unspecified and inputs.labels is None
                else ""))
    return runs, preds, out


def final_labels(inputs: Inputs, folder: Path) -> Path:
    """The label disposition's final record (lwt.stage6_labels) whose rejected drops the scorer's report applies (its
    "drops", bound to the installed spec's digest, and "item3_undecided"): the bundle's copy, FOLDER/labels_final.json
    (lwt.stage6_target predict), when it holds one, else the label chain's own,
    $LWT_DATA_ROOT/data/stage6/labels/final.json, as the report reads them (review S6-LB-010)."""
    copy = folder / "labels_final.json"
    return copy if copy.is_file() else inputs.paths.data / "data" / "stage6" / "labels" / "final.json"


def predict_problems(folder: Path, decisions: Sequence[Mapping], predictions: int | None,
                     skipped: Callable[[str], bool] = lambda cve: False) -> list[str]:
    """Where FOLDER's predict.json (`lwt.stage6_target predict --bundle`), if any, and the bundle disagree: a CVE it left
    out for want of a specification (not SKIPPED) that DECISIONS do not decide as unavailable, a prediction count
    other than PREDICTIONS (predictions.jsonl's rows; None: not checked), or a labels_final.json that is not the copy
    it hashed (review S6-LB-010)."""
    record = read_json(folder / "predict.json")
    if record is None:
        return []
    out = [f"{cve} was left out ({why}), but decisions.json "
           + (f"decides {', '.join(d['target'] for d in decided)} as available" if decided else "does not decide it")
           for cve, why in (record.get("unavailable") or {}).items() if not skipped(cve)
           for decided in [[d for d in decisions if d.get("cve") == cve]]
           if not decided or any(not d.get("unavailable") for d in decided)]
    if predictions is not None and record.get("predictions") != predictions:
        out.append(f"predict.json counts {record.get('predictions')} predictions, predictions.jsonl holds {predictions}")
    copy, hashed = folder / "labels_final.json", (record.get("labels_final") or {}).get("sha256")
    if hashed and (not copy.is_file() or file_sha256(copy) != hashed):
        out.append("labels_final.json is not the copy of the final label record that predict.json hashed")
    elif copy.is_file() and not hashed:
        out.append("labels_final.json is in the bundle, but predict.json records no copy")
    return out


def replayed(recorded: Mapping | None, again: Mapping) -> str:
    """"replayed" if the decision a bundle records (decisions.json) is the one made again here, draw statuses
    included; else what differs."""
    if recorded is None:
        return "no recorded decision"

    def comparable(decision: Mapping) -> dict:
        d = json.loads(json.dumps(decision, default=str))
        if d.get("unavailable"):                   # its kind: the message names the scorer's own paths
            d["unavailable"] = d["unavailable"].split(":", 1)[0]
        return d
    recorded, again = comparable(recorded), comparable(again)
    statuses = [f"draw {n} recorded {(recorded.get('draws') or {}).get(n, {}).get('status')}, replayed {d.get('status')}"
                for n, d in sorted(again["draws"].items())
                if (recorded.get("draws") or {}).get(n, {}).get("status") != d.get("status")]
    keys = sorted(k for k in set(recorded) | set(again) if json.dumps(recorded.get(k), sort_keys=True)
                  != json.dumps(again.get(k), sort_keys=True))
    return "replayed" if not keys else "; ".join(statuses or [f"the decision differs in {', '.join(keys)}"])


def selection_inputs(inputs: Inputs, targets: Sequence, records: Sequence[Mapping], index: Path | None,
                     into: dict) -> None:
    """What the scorer's selection and its loading of the targets read beyond the records (review S7-014), added to
    INTO["files"] and INTO["trees"]: a held-out target's specification in the evaluator's registry
    (`lwt.challenges.spec_for`: <--labels>/specs/<CVE>.py; a development subject's is built in), each CVE's challenge
    and twin manifests (public and databases), each variant's
    database record (LWT_DB.json, which gives its database key and program), the source tree of each pair member (the
    twin checks and the jar inventory read them) and of each variant without a database (its program is the tree's
    digest), the extractor logs of a pair member whose records do not give its classpath (`with_inventory` reads it
    there), the jar index, the result record of each RECORDS prediction of a known case that names no database
    (`stage6_scoring.prediction_db`), and with --labels the files of the blind audits whose recorded writes decide
    which operation verdicts count, as the scorer's audit loader reads them (`stage6_scoring.audit_inputs`: each
    auditor's latest receipt or exclusion, a failed one's included, and an accepted run's answer and program-digest
    backfill; label builder reviews S6-LB-001, S6-LB-016)."""
    from lwt.challenges import SUBJECTS
    from lwt.stage6_scoring import audit_inputs
    root = inputs.paths.data / "data" / "challenges"
    for t in targets:
        if t.cve not in SUBJECTS and inputs.labels is not None:          # review S7-014
            into["files"].append(inputs.labels / "specs" / f"{t.cve}.py")
        if inputs.labels is not None:
            into["files"] += audit_inputs(ScorerPaths(inputs.paths.data, inputs.labels), t.cve)
        manifests = [root / f"{t.cve}{s}.{kind}.jsonl" for s in ("", ".twins") for kind in ("public", "dbs")]
        into["files"] += manifests
        with_jars = {r["challenge_id"] for m in manifests for r in jsonl(m) if "jars" in r}
        members = {c[k] for c in t.checks for k in ("anchor", "twin") if c.get(k)}
        for v in t.variants:
            record = Path(v.row["db"]).parent if v.row.get("db") else None
            if record:
                into["files"].append(record / "LWT_DB.json")
            if v.case_id in members and v.case_id not in with_jars and record:
                into["files"] += sorted((record / "db" / "log").glob("javac-extractor-*.log"))
            if v.source:          # every variant's tree: the scorer groups identical programs as javac reads them
                into["trees"].append(v.source)                # (lwt.challenges.program_digest; review S6-LB-002)
    known = {(t.cve, v.case_id) for t in targets for v in t.variants}
    into["files"] += [inputs.paths.cache / "codeql-results" / r["result_key"] / "LWT_RESULT.json" for r in records
                      if (r.get("cve"), r.get("case")) in known and not r.get("db_key") and r.get("result_key")]
    if index:
        into["files"].append(index)


class ExportedLabels:
    """The labels the exported variants carry (stage6_selection.json), as `Labels.get` gives them (review S7-019)."""

    def __init__(self, export: Sequence[Mapping]):
        self.by = {(e["cve"], v["case_id"]): Label(v["label_cve"], v["label_strict"], v["status"],
                                                   "stage6_selection.json", v["family"], v["base"])
                   for e in export for v in e["variants"]}

    def get(self, cve: str, case_id: str) -> Label:
        return self.by.get((cve, case_id), UNKNOWN)


def stage6_replay(export: Sequence[Mapping], anchors: Sequence[Mapping], queries: Sequence[str]) -> dict:
    """From the exported selection alone (stage6_selection.json; review S7-014): each target rebuilt and decided by
    stage6_scoring.decisions, the number of selected predictions, and, for the label views' Protocol A cohort QUERIES,
    the provisional twin agreement and one-edit pair completion, with the pairs' labels as the export carries them
    (review S7-019). ANCHORS: the cohort's Protocol A predictions, which give the anchors' verdicts; the twins' come
    from the export's selected records of the same frozen queries."""
    from lwt import stage6_scoring as scoring
    labels = ExportedLabels(export)
    decisions, selected, twins_seen = {}, 0, defaultdict(dict)
    for e in export:
        variants = [scoring.Variant(**{**v, "source": Path(v["source"]) if v.get("source") else None})
                    for v in e["variants"]]
        draws = {int(n): {**d, "stale": 0} for n, d in e["draws"].items()}
        target = scoring.Target(e["target"], e["cve"], None, variants, e["checks"], draws, e["stale"], e["unavailable"],
                                item3_undecided=e.get("item3_undecided") or {})
        decisions[f"{e['folder']}/{e['target']}"] = json.loads(json.dumps(
            scoring.decisions(target, scoring.pairs_from(target.checks), level=e["level"]), default=scoring._json_default))
        twin_ids = set(e["twins"])                     # the twins' public manifest, as the label views read it
        for d in draws.values():
            for arm in d["arms"].values():
                selected += len(arm)
                for case, r in arm.items():
                    if case in twin_ids and (run := frozen_run(r.get("query") or "")):
                        twins_seen[run][case] = {"prediction": kind_of(flag(r.get("method")))}
        for run in queries:
            twins_seen.setdefault(run, {})
    pairs: dict[str, set[str]] = defaultdict(set)
    for e in export:
        pairs[e["cve"]] |= {p.pair_id for p in scoring.pairs_from(e["checks"])}
    by_run: dict[str, dict[str, Mapping]] = defaultdict(dict)
    for p in anchors:
        by_run[p["run_id"]][p["case_id"]] = p
    totals = {v: {"pairs": 0, "complete": 0, "unknown": 0} for v in VIEWS}
    twins = {"evaluated": 0, "alerted": 0}
    for run in queries:
        rows = by_run[run]
        cve = next(iter(rows.values()))["cve"]
        seen = twins_seen.get(run, {})
        twins["evaluated"] += sum(r["prediction"] != "error_or_no_artifact" for r in seen.values())
        twins["alerted"] += sum(r["prediction"] == "positive" for r in seen.values())
        for view, c in pair_completion(rows, seen, sorted(pairs.get(cve, ())), labels, cve).items():
            for k in totals[view]:
                totals[view][k] += c[k]
    return {"decisions": decisions, "predictions": selected, "pairs": totals, "twins": twins}


def provisional(entry: Mapping, labels: Labels) -> list[str]:
    """Why a Stage 6 decision is provisional, if it is (review S7-002): its target is a development subject; the
    scorer's decision differs from the accepted-only one (it scored labels of another status); or it names cases whose
    labels are not accepted."""
    why = []
    if entry["development"]:
        why.append(f"development data ({entry['role']}), not a held-out target")
    mine, accepted = entry["scorer"], entry["accepted_only"]
    if mine is not None:
        def outcome(d: Mapping) -> list:
            return [d.get("success"), d.get("end_to_end"), *(
                (x.get("items"), x.get("success"), x.get("repairs"), x.get("silenced"))
                for _, x in sorted((d.get("draws") or {}).items(), key=lambda kv: str(kv[0])))]
        if outcome(mine) != outcome(json.loads(json.dumps(accepted))):
            why.append("the scorer's decision differs from the one on accepted labels only")
        named = {c for p in mine.get("pairs") or [] for c in str(p).split("/")}
        named |= {c for x in (mine.get("draws") or {}).values() for lv in ("silenced", "unsure_silenced")
                  for cs in (x.get(lv) or {}).values() for c in cs}
        pending = sorted(c for c in named if labels.get(entry["cve"], c).status not in SCORED_STATUSES)
        if pending:
            why.append(f"it uses labels that are not accepted: {', '.join(pending)}")
    return why


def draw_state(record: Mapping | None, predictions: int) -> str:
    """A scheduled draw's terminal state: its draw record's status; without one, "no record" if some arm was evaluated
    (predictions but no terminal record) and "not run" if nothing was (review S7-003)."""
    if record:
        return record["status"]
    return "no record" if predictions else "not run"


def draw_outcome(dd: Mapping) -> str:
    """A Stage 6 draw's decision in words: success and items (three-valued), repairs confirmed and possible, and unsafe
    variants silenced and unevaluated at each level. An unknown is never shown as none (review S7-003)."""
    def listed(sure: Sequence | None, maybe: Sequence | None, word: str) -> str:
        if sure is None:                  # the comparison was not made (e.g. a draw that never ran; review S7-003)
            return "not evaluated"
        if not sure and not maybe:
            return "none"
        return (", ".join(map(str, sure)) if sure else "none confirmed") + (
            f"; {word}: {', '.join(map(str, maybe))}" if maybe else "")
    parts = [f"success {three(dd.get('success'))}",
             ", ".join(f"item {k} {three(v)}" for k, v in sorted((dd.get("items") or {}).items())),
             "repairs: " + listed(dd.get("repairs"), dd.get("possible_repairs"), "possible")]
    for lv in ("method", "operation"):
        silenced, unsure = dd.get("silenced"), dd.get("unsure_silenced")
        parts.append(f"silenced at the {'method level' if lv == 'method' else 'operation'}: " + listed(
            None if silenced is None else silenced.get(lv), None if unsure is None else unsure.get(lv), "unevaluated"))
    return "; ".join(p for p in parts if p)


# -- usage (scripts/usage_table.py) ----------------------------------------------------------------------------------

def usage(inputs: Inputs) -> list[dict]:
    table = script("usage_table")
    return table.rows(table.connect(inputs.paths.ledger), inputs.until)


# -- correctness counts over predictions.csv -------------------------------------------------------------------------

CONFUSION = ("tp", "fn", "fp", "tn", "errors_unsafe", "errors_safe", "not_scored")


def confusion(rows: Iterable[Mapping], view: str) -> dict[str, int]:
    """Confusion counts in VIEW over scored labels: an error is counted apart (never a negative); unscored labels
    (pending, unknown, not loaded) are counted as not_scored."""
    c = Counter()
    for r in rows:
        s = scored(r, view)
        if s is None:
            c["not_scored"] += 1
        elif r["prediction"] == "error_or_no_artifact":
            c[f"errors_{s}"] += 1
        else:
            c[{("unsafe", "positive"): "tp", ("unsafe", "negative"): "fn", ("safe", "positive"): "fp",
               ("safe", "negative"): "tn"}[(s, r["prediction"])]] += 1
    return {k: c[k] for k in CONFUSION}


def add(counts: Iterable[Mapping[str, int]]) -> dict[str, int]:
    total = Counter()
    for c in counts:
        total.update(c)
    return {k: total[k] for k in CONFUSION}


def balanced_accuracy(c: Mapping[str, int], end_to_end: bool = False) -> float | None:
    """(TPR + TNR) / 2 over the evaluated cases (scripts/variant_metrics.py), or END_TO_END with every error a
    failure (handoff §14); None without both classes."""
    pos = c["tp"] + c["fn"] + (c["errors_unsafe"] if end_to_end else 0)
    neg = c["tn"] + c["fp"] + (c["errors_safe"] if end_to_end else 0)
    return round((c["tp"] / pos + c["tn"] / neg) / 2, 4) if pos and neg else None


def view_counts(rows: Iterable[Mapping]) -> dict:
    rows = list(rows)
    return {view: (c := confusion(rows, view)) | {"balanced_accuracy": balanced_accuracy(c)} for view in VIEWS} | {
        "label_statuses": dict(sorted(Counter(r["label_status"] for r in rows).items()))}


# -- Protocol A under the label views (D-064) ------------------------------------------------------------------------

def label_views(inputs: Inputs, t: Mapping[str, Any]) -> dict:
    """Protocol A's frozen queries on their subjects' variants under the label views of D-064: label_cve on all
    accepted labels (primary), label_strict on all accepted labels and the agreed-label subset (sensitivity views).
    Per query, per subject (summed over its queries) and pooled: confusion counts and balanced accuracy at QLCoder's
    method level. A query enters only if it separates its reference pair (scripts/variant_metrics.py). Pending labels
    are reported apart, as agreement with provisional labels: the one-edit twins, from the predictions of the same
    frozen queries in an ingested Stage 6 record (the scorer's development check), and the one-edit pairs from its
    decisions; any other subject with variants but no prediction is listed."""
    labels: Labels = t["labels"]
    preds = t["predictions"]
    pa: dict[str, dict[str, dict]] = defaultdict(dict)
    for p in preds:
        if p["evaluation"] == "protocol A":
            pa[p["run_id"]][p["case_id"]] = p
    same: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))   # the same query elsewhere
    for p in preds:
        if p["run_id"].startswith("stage6/") and (run := frozen_run(p["query"])) in pa:
            same[run][p["case_id"]].append(p)
    groups, excluded = protocol_a_cohorts(inputs, pa)
    pairs: dict[str, set[str]] = defaultdict(set)
    for d in t["stage6"]["targets"]:
        pairs[d["cve"]] |= set(d.get("pairs_checked") or [])
    out: dict[str, Any] = {"views": list(VIEWS), "scored_statuses": list(SCORED_STATUSES), "groups": {},
                           "excluded_queries": excluded}
    for group, run_ids in groups.items():
        queries, left_out, by_cve = {}, [], defaultdict(list)
        for run in sorted(run_ids, key=lambda r: (next(iter(pa[r].values()))["cve"], r)):
            rows = pa[run]
            ref = (rows.get("reference-vulnerable", {}).get("prediction"), rows.get("reference-fixed", {}).get("prediction"))
            if ref != ("positive", "negative"):
                left_out.append(f"{run}: does not separate its reference pair (vulnerable {ref[0]}, fixed {ref[1]})")
                continue
            cve = next(iter(rows.values()))["cve"]
            variants = [p for c, p in sorted(rows.items()) if p["case_kind"] in ("developmental", "final")]
            q = {"cve": cve, "variants": len(variants), **{v: confusion(variants, v) for v in VIEWS}}
            twins = sorted(c for c in labels.twin_ids(cve))
            tw = {c: next((p for p in same[run].get(c, [])), None) for c in twins}
            q["twins"] = {"twins": len(twins), "evaluated": sum(p is not None and p["prediction"] != "error_or_no_artifact"
                                                                for p in tw.values()),
                          "alerted": sum(p is not None and p["prediction"] == "positive" for p in tw.values()),
                          "label_statuses": dict(sorted(Counter(labels.get(cve, c).status for c in twins).items()))}
            q["pairs"] = pair_completion(rows, tw, sorted(pairs.get(cve, ())), labels, cve)
            q["agreement_elsewhere"] = agreement(rows, same[run])
            queries[run] = q
            by_cve[cve].append(q)
        subjects = {cve: summed(qs) for cve, qs in sorted(by_cve.items())}
        out["groups"][group] = {"queries": queries, "left_out": left_out, "subjects": subjects,
                                "pooled": summed([q for qs in by_cve.values() for q in qs])}
    out["pending_without_predictions"] = pending_without_predictions(inputs, t)
    return out


def pair_completion(rows: Mapping[str, dict], twins: Mapping[str, dict | None], pair_ids: Sequence[str],
                    labels: Labels, cve: str) -> dict:
    """Per view, the one-edit pairs (anchor/twin, as the scorer counted them) that contrast a safe anchor (accepted
    label) with an unsafe twin (its construction label, accepted or pending), and how many the query completes: anchor
    quiet and twin alerting (stage6_scoring.complete); unknown when a verdict is missing."""
    out = {}
    for view in VIEWS:
        n = done = unknown = 0
        for pid in pair_ids:
            anchor, twin = pid.split("/")
            a, w = rows.get(anchor), twins.get(twin)
            la, lw = labels.get(cve, anchor), labels.get(cve, twin)
            if not (la.status in SCORED_STATUSES and side(la.label_cve, la.label_strict, view) == "safe"
                    and side(lw.label_cve, lw.label_strict, view) == "unsafe"):
                continue
            n += 1
            av = (a or {}).get("prediction")
            wv = (w or {}).get("prediction")
            if av == "positive" or wv == "negative":
                continue
            if av == "negative" and wv == "positive":
                done += 1
            else:
                unknown += 1
        out[view] = {"pairs": n, "complete": done, "unknown": unknown}
    return out


def agreement(rows: Mapping[str, dict], elsewhere: Mapping[str, list[dict]]) -> dict:
    """Whether the same frozen query's predictions recorded elsewhere (a Stage 6 record) agree with Protocol A's."""
    pairs = [(rows[c]["prediction"], p["prediction"]) for c, ps in elsewhere.items() if c in rows for p in ps]
    return {"compared": len(pairs), "differ": sum(a != b for a, b in pairs)}


def summed(qs: Sequence[Mapping]) -> dict:
    out: dict[str, Any] = {"queries": len(qs), "variants": sum(q["variants"] for q in qs)}
    for view in VIEWS:
        c = add(q[view] for q in qs)
        out[view] = c | {"balanced_accuracy": balanced_accuracy(c),
                         "balanced_accuracy_end_to_end": balanced_accuracy(c, end_to_end=True)}
    out["twins"] = {k: sum(q["twins"][k] for q in qs) for k in ("twins", "evaluated", "alerted")}
    out["pairs"] = {v: {k: sum(q["pairs"][v][k] for q in qs) for k in ("pairs", "complete", "unknown")} for v in VIEWS}
    out["agreement_elsewhere"] = {k: sum(q["agreement_elsewhere"][k] for q in qs) for k in ("compared", "differ")}
    return out


def pending_without_predictions(inputs: Inputs, t: Mapping[str, Any]) -> list[dict]:
    """Subjects of configs/split.yaml with public variant records but no recorded prediction on any of them."""
    split = yaml.safe_load((inputs.repo / "configs" / "split.yaml").read_text())["subjects"]
    predicted = {(p["cve"], p["case_id"]) for p in t["predictions"]}
    out = []
    for cve in sorted(split):
        if inputs.skipped(cve):
            continue
        ids = [r["challenge_id"] for r in jsonl(inputs.paths.data / "data" / "challenges" / f"{cve}.public.jsonl")]
        if ids and not any((cve, c) in predicted for c in ids):
            out.append({"cve": cve, "variants": len(ids), "label_status": t["labels"].get(cve, ids[0]).status,
                        "accepted_by": ACCEPTED_BY_DECISION.get(cve), "predictions": 0})
    return out


def label_views_md(views: Mapping[str, Any], inputs: Inputs, prov: Mapping[str, Any] | None = None) -> str:
    def ba(x):
        return "–" if x is None else f"{x:.2f}"

    def cells(c):
        return (f"{c['tp']} | {c['fn']} | {c['fp']} | {c['tn']} | {c['errors_unsafe'] + c['errors_safe']} | "
                f"{ba(balanced_accuracy(c))}")

    names = {"replication": "The replication's accepted queries (one per model and subject; the published variant "
                            "test, reports/protocol_a/replication_queries.md)",
             "calibration": "The calibration's validly accepted queries (Gate B's set without the adapter smoke run, "
                            "whose predictions equal Haiku 5.5's calibration query on plexus-archiver: the Haiku pair "
                            "counted once, as reports/collaborator_update_2026-11-12.md counts it)"}
    prov = prov or {}
    out = ["# Protocol A under the label views (generated)", "",
           f"Generated by `{prov.get('command') or 'python -m lwt.evaluate'}` from {prov.get('inputs', {}).get('files', '')} "
           f"input files (aggregate SHA-256 {prov.get('inputs', {}).get('sha256', '–')}; each file's digest is in "
           "summary.json, `provenance`).", "",
           "From the Protocol A predictions (`reports/protocol_a/*.csv`); no "
           "model call and no CodeQL run. Each frozen QLCoder query on its subject's variants, at QLCoder's method "
           "level; a query enters only if it separates its reference pair. Views (D-064): `label_cve` on all accepted "
           "labels is primary; `label_strict` on all accepted labels and the agreed-label subset (D-043's earlier "
           "cohort) are sensitivity views. TP: unsafe variant alerted; FN: unsafe quiet; FP: safe alerted; TN: safe "
           "quiet; errors are never quiet. Balanced accuracy is (TP/(TP+FN) + TN/(TN+FP))/2 over the evaluated cases, "
           "as scripts/variant_metrics.py computes it. Only accepted labels enter these figures (AGENTS.md rule 8); "
           "the one-edit twins are reported apart below, by their labels' status. Two development subjects "
           "of one origin group: descriptive development figures, not held-out accuracy.", ""]
    for group, g in views["groups"].items():
        out += [f"## {names.get(group, group)}", "",
                "| View | Subject | Queries | Variants scored | TP | FN | FP | TN | Errors | Balanced accuracy |",
                "|---|---|---|---|---|---|---|---|---|---|"]
        for view in VIEWS:
            for cve, s in [*g["subjects"].items(), ("Pooled", g["pooled"])]:
                c = s[view]
                out.append(f"| {view} | {cve} | {s['queries']} | {c['tp'] + c['fn'] + c['fp'] + c['tn'] + c['errors_unsafe'] + c['errors_safe']} "
                           f"| {cells(c)} |")
        out += ["", "| Query | label_cve: TP / FN / FP / TN | BA | label_strict: TP / FN / FP / TN | BA | agreed: "
                "TP / FN / FP / TN | BA |", "|---|---|---|---|---|---|---|"]
        for run, q in g["queries"].items():
            out.append(f"| {run} | " + " | ".join(
                f"{q[v]['tp']} / {q[v]['fn']} / {q[v]['fp']} / {q[v]['tn']} | {ba(balanced_accuracy(q[v]))}"
                for v in VIEWS) + " |")
        out += [f"- {x}" for x in g["left_out"]]
        twins = [(run, q) for run, q in g["queries"].items() if q["twins"]["twins"]]
        statuses = {s for _, q in twins for s in q["twins"]["label_statuses"]}
        decided = sorted({ACCEPTED_BY_DECISION.get(f"{q['cve']}.twins") for _, q in twins} - {None})
        out += ["", ("**The one-edit twins** (T07F, T08F, T09F, T04B on the fixed base; labels by their construction "
                     f"rule, vulnerable under both labels, accepted by {', '.join(decided)} after the two-model blind "
                     "check). Agreement with these labels, and one-edit pair completion (anchor quiet, twin "
                     "alerting).") if statuses == {"accepted"} else (
                    "**Pending labels: the one-edit twins** (T07F, T08F, T09F, T04B on the fixed base; labels by their "
                    "construction rule, vulnerable under both labels, pending the two-model blind check). Agreement "
                    "with these provisional labels, and one-edit pair completion (anchor quiet, twin alerting), which "
                    "is provisional too because every pair has a pending twin."), ""]
        if any(q["twins"]["evaluated"] for _, q in twins):
            out += ["| Query | Twins alerted / evaluated | Pairs complete (label_cve) | Pairs complete (label_strict) "
                    "| Pairs complete (agreed) |", "|---|---|---|---|---|"]
            for run, q in twins:
                out.append(f"| {run} | {q['twins']['alerted']} / {q['twins']['evaluated']} | " + " | ".join(
                    f"{q['pairs'][v]['complete']} / {q['pairs'][v]['pairs']}"
                    + (f" ({q['pairs'][v]['unknown']} unknown)" if q['pairs'][v]['unknown'] else "") for v in VIEWS)
                    + " |")
            p = g["pooled"]
            out.append(f"| Pooled | {p['twins']['alerted']} / {p['twins']['evaluated']} | " + " | ".join(
                f"{p['pairs'][v]['complete']} / {p['pairs'][v]['pairs']}" for v in VIEWS) + " |")
            a = p["agreement_elsewhere"]
            out += ["", f"The twins' predictions come from the same frozen queries in the Stage 6 records ingested "
                        f"with --stage6 ({', '.join(f['folder'] for f in views.get('stage6_folders', []))}); on the "
                        f"{a['compared']} reference and variant cases both records have, they differ on {a['differ']}."]
        elif views.get("stage6_folders"):
            out.append("The Stage 6 records given (" + ", ".join(f["folder"] for f in views["stage6_folders"])
                       + ") hold no prediction of these queries on the twins.")
        else:
            out.append("No prediction of these queries on the twins is recorded (they are in the Stage 6 scorer's "
                       "records; pass --stage6).")
        out.append("")
    out += ["## Labels without any recorded prediction", ""]
    out += [f"- {p['cve']}: {p['variants']} variants (public records); their labels in this run: {p['label_status']} "
            "(the private label files are read only with --labels)"
            + (f", accepted by {p['accepted_by']}" if p.get("accepted_by") else "")
            + "; no Protocol A or other prediction is recorded on them (running the queries needs CodeQL), so no "
              "agreement can be computed offline."
            for p in views["pending_without_predictions"]] or ["none"]
    return "\n".join(out) + "\n"


# -- the tables ------------------------------------------------------------------------------------------------------

def tables(inputs: Inputs, command: str | None = None) -> dict[str, Any]:
    """Every output, in memory. COMMAND, the command line that asked for them, is recorded with the inputs' digests."""
    labels = Labels(inputs)
    s_runs, s_preds = condition_s(inputs, labels)
    r4_runs, r4_preds = stage4(inputs, labels)
    p_runs, p_preds = pilot(inputs, labels)
    x_runs, x_preds = retests_and_replays(inputs, labels)
    b_runs, b_preds = baselines(inputs, labels)
    s6_runs, s6_preds, s6 = stage6(inputs, labels)
    runs = [*calibration(inputs), *replication(inputs), *s_runs, *b_runs, *r4_runs, *construction(inputs), *p_runs,
            *x_runs, *s6_runs]
    preds = [*s_preds, *protocol_a(inputs, labels), *b_preds, *r4_preds, *p_preds, *x_preds, *s6_preds]
    t: dict[str, Any] = {"subjects": subjects(inputs), "runs": sorted(runs, key=lambda r: (r["stage"], r["run_id"])),
                         "predictions": sorted(preds, key=lambda p: (p["run_id"], p["evaluation"], p["case_id"])),
                         "usage": usage(inputs), "labels": labels, "stage6": s6}
    t["label_views"] = label_views(inputs, t) | {"stage6_folders": s6["folders"]}
    views = t["label_views"]
    selected = {run for g in views["groups"].values() for run in g["queries"]}
    left_out = {line.split(": ", 1)[0]: line.split(": ", 1)[1] for g in views["groups"].values() for line in g["left_out"]}
    for p in t["predictions"]:             # rows of a Protocol A query the release does not count stay, marked (S7-001)
        if p["evaluation"] == "protocol A" and p["run_id"] not in selected:
            p["excluded"] = views["excluded_queries"].get(p["run_id"]) or left_out.get(p["run_id"], "not counted")
    t["provenance"] = provenance(inputs, t, command)
    t["summary"] = summary(inputs, t)
    t["cases"] = cases_md(inputs, t)
    t["label_views_md"] = label_views_md(t["label_views"], inputs, t["provenance"])
    t["selection_json"] = selection_json(inputs, t)
    return t


def selection_json(inputs: Inputs, t: Mapping[str, Any]) -> str:
    """stage6_selection.json: the Stage 6 selection as exported (`stage6`), the data root written $LWT_DATA_ROOT as in
    the manifest."""
    text = json.dumps(t["stage6"]["export"], indent=1, sort_keys=True, default=str) + "\n"
    return text.replace(f"{inputs.paths.data}/", "$LWT_DATA_ROOT/")


_RECORDING: list[set[str] | None] = []     # opened_by's recordings; None pauses the innermost (provenance's hashing)


def _record_open(event: str, args: tuple) -> None:
    if event == "open" and _RECORDING and _RECORDING[-1] is not None and isinstance(args[0], (str, bytes, os.PathLike)):
        _RECORDING[-1].add(os.path.realpath(os.fsdecode(args[0])))


def opened_by(fn: Callable, *args: Any) -> tuple[Any, set[Path]]:
    """FN(*ARGS) and the files it opened (Python's "open" audit event) but those `provenance` hashes: the parity
    report's check that the manifest lists what the tables are made from (reviews S7-012, S7-014)."""
    if not getattr(opened_by, "hooked", False):
        sys.addaudithook(_record_open)       # a hook stays for the process; it records only inside opened_by
        opened_by.hooked = True              # type: ignore[attr-defined]
    _RECORDING.append(set())
    try:
        result = fn(*args)
        return result, {Path(p) for p in _RECORDING[-1] or ()}
    finally:
        _RECORDING.pop()


def input_files(inputs: Inputs, t: Mapping[str, Any]) -> list[Path]:
    """Every file the tables were made from: the records under reports/ and configs/, upstream's published results, and
    under the data root the subject manifests, the run, store and challenge records and the Stage 6 folders (nothing of
    a skipped subject), the label files with --labels. The ledger is a database; `provenance` gives its state."""
    repo, data, rep = inputs.repo, inputs.paths.data, inputs.reports
    files = {rep / "condition_s.csv", rep / "baselines" / "standard_partial_path_traversal.csv",
             rep / "components" / "README.md", rep / "memory" / "pilot_units.jsonl", repo / "configs" / "split.yaml",
             repo / "configs" / "cohort.yaml",
             repo / "upstream" / "qlcoder" / "iclr-2026-results" / "QLCoder.csv",
             data / "data" / "memory" / "store" / "builds.jsonl", data / "data" / "memory" / "store" / "attempts.jsonl",
             *(rep / "calibration" / n for n in ("plumbing.jsonl", "qlcoder_runs.jsonl", "README.md")),
             *(rep / "replication" / n for n in ("qlcoder_runs.jsonl", "pre_protocol_runs.jsonl")),
             *(p for p, _ in report_csvs(inputs, "protocol_a") + report_csvs(inputs, "r")),
             *(rep / "memory").glob("pilot_schedule-*.json")}
    files |= {data / "data" / "subjects" / "manifests" / f"{r['cve']}.json" for r in t["subjects"]}
    for r in t["runs"]:
        run = r["run_id"].split("/")[0]
        if r["kind"] == "pilot_unit" and not run.startswith("not started"):
            files |= {inputs.paths.runs / f"{run}.unit.json", *(inputs.paths.runs / run / n for n in (
                "run_manifest.json", "run_summary.json", "predictions.jsonl", "memory_events.jsonl"))}
        elif r["kind"] in ("refinement", "extraction"):
            files.add(inputs.paths.runs / run / ("r_summary.json" if r["kind"] == "refinement" else "extract_summary.json"))
    files |= {(repo if p["source"].startswith("reports/") else data) / p["source"] for p in t["predictions"]}
    split = [c for c in yaml.safe_load((repo / "configs" / "split.yaml").read_text())["subjects"] if not inputs.skipped(c)]
    cves = {p["cve"] for p in t["predictions"]} | set(split)
    # the challenge manifests the tables read: the split's (pending_without_predictions) and the twins the labels looked
    # up, never one that merely exists, which another checkout may have written for its own targets (amendment 5)
    files |= {data / "data" / "challenges" / f"{c}.public.jsonl" for c in split}
    files |= {data / "data" / "challenges" / f"{c}.twins.public.jsonl" for c in t["labels"].twins}
    files |= set(t["stage6"]["inputs"]["files"])      # the record files ingestion read and the selection's inputs
    if inputs.labels:
        files |= {inputs.labels / f"{c}{s}.labels.csv" for c in cves for s in ("", ".twins")}
    return sorted(f for f in files if f.is_file())


def provenance(inputs: Inputs, t: Mapping[str, Any], command: str | None) -> dict:
    """The command, every input file's SHA-256 and their aggregate, and the ledger's state as read."""
    repo, data = inputs.repo, inputs.paths.data

    def shown(f: Path) -> str:
        return str(f.relative_to(repo)) if f.is_relative_to(repo) else (
            "$LWT_DATA_ROOT/" + str(f.relative_to(data)) if f.is_relative_to(data) else str(f))
    from lwt.provenance import tree_digest
    _RECORDING.append(None)                # hashing the manifest is not reading an input (opened_by)
    try:
        digests = {shown(f): hashlib.sha256(f.read_bytes()).hexdigest() for f in input_files(inputs, t)}
        trees = {shown(d): tree_digest(d, symlinks="record") for d in sorted(set(t["stage6"]["inputs"]["trees"]))
                 if d.is_dir()}
    finally:
        _RECORDING.pop()
    db = script("usage_table").connect(inputs.paths.ledger)
    n, last = db.execute("SELECT COUNT(*), MAX(started_at) FROM invocations WHERE started_at <= ?",
                         (inputs.until or "9999",)).fetchone()
    return {"command": command,
            "inputs": {"files": len(digests), "trees": len(trees), "sha256": hashlib.sha256("".join(
                f"{k} {v}\n" for k, v in sorted({**digests, **trees}.items())).encode()).hexdigest(),
                "digests": digests, "tree_digests": trees},
            "ledger": {"path": "$LWT_DATA_ROOT/ledger/usage.sqlite3", "until": inputs.until, "invocations": n,
                       "last_started_at": last, "usage_rows_sha256": hashlib.sha256(
                           json.dumps(t["usage"], sort_keys=True).encode()).hexdigest()}}


def summary(inputs: Inputs, t: Mapping[str, Any]) -> dict:
    """summary.json: each stage's headline counts from the tables and the generators, with denominators."""
    runs, preds, labels = t["runs"], t["predictions"], t["labels"]
    by = defaultdict(list)
    for r in runs:
        by[(r["stage"], r["kind"])].append(r)
    rt, rep = script("replication_table"), script("calibration_report")
    paper, rep_runs, _ = rt.load(repo=inputs.repo, subjects=t["subjects"])
    benchmark = sorted(paper)              # the 40 CVEs; a skipped subject leaves the included cohort (review S7-016)
    paper = {c: v for c, v in paper.items() if not inputs.skipped(c)}
    rep_runs = {k: v for k, v in rep_runs.items() if not inputs.skipped(k[1])}
    cal = inputs.reports / "calibration"
    latest = rep.latest_plumbing(jsonl(cal / "plumbing.jsonl"), rep.excluded_prefixes(cal))
    split = {c: s for c, s in yaml.safe_load((inputs.repo / "configs" / "split.yaml").read_text())["subjects"].items()
             if not inputs.skipped(c)}
    s_accepted = sorted(r["cve"] for r in by[("condition-s", "standard_queries")] if r["accepted"] == "yes")
    s_cves = {r["cve"] for r in by[("condition-s", "standard_queries")]}
    groups = defaultdict(list)
    kinds = {r["run_id"]: r["stage"] for r in runs}
    for p in preds:
        if p["excluded"]:
            continue
        stage = (p["run_id"].split("/")[0] if p["run_id"].startswith(("S/", "baseline/", "stage6/"))
                 else kinds.get(p["run_id"]) or kinds.get(p["run_id"].split("/")[0], ""))
        groups[f"{stage} | {p['evaluation'] if not p['evaluation'].startswith(('without ',)) else 'without component'}"
               ].append(p)
    pilot_rows = by[("stage5-pilot", "pilot_unit")]
    return {
        "evaluator": "lwt.evaluate",
        "provenance": t["provenance"],
        "labels": {"source": f"label files in {inputs.labels}" if inputs.labels else
                   "construction (references, probes, one-edit twins) and the label rows recorded in "
                   "reports/protocol_a/ and reports/r/; no private label file read",
                   "scored_statuses": list(SCORED_STATUSES), "conflicts": labels.conflicts,
                   "statuses": dict(sorted(Counter(p["label_status"] for p in preds).items()))},
        "skipped_subjects": sorted(inputs.skip), "ledger_until": inputs.until,
        "rows": {"subjects": len(t["subjects"]), "runs": len(runs), "predictions": len(preds), "usage": len(t["usage"])},
        "runs_by_stage": {f"{s} {k}": dict(sorted(Counter(r["terminal_status"] for r in rs).items()))
                          for (s, k), rs in sorted(by.items())},
        "subjects": {"prepared": len(t["subjects"]),
                     "no_resolved_dependencies": sorted(r["cve"] for r in t["subjects"] if "failed" in (
                         r["vulnerable_deps_status"], r["fixed_deps_status"])),
                     "split_roles": {role: sorted(c for c, s in split.items() if s["role"] == role)
                                     for role in sorted({s["role"] for s in split.values()})},
                     "split_prepared": sorted(c for c in split if c in {r["cve"] for r in t["subjects"]})},
        "condition_s": {"subjects": len(s_cves), "accepted": s_accepted,
                        "replication_40": {"of": len(paper), "accepted": sorted(c for c in s_accepted if c in paper)},
                        "split_subjects": {"of": len([c for c in split if c in s_cves]),
                                           "accepted": sorted(c for c in s_accepted if c in split)}},
        "calibration": {"plumbing_latest_valid": {f"{m} {e}": r["passed"] for (m, e), r in sorted(latest.items())},
                        "qlcoder_accepted_of_valid": {m: [sum(v), len(v)] for m, v in sorted(rep.accepted_per_model(
                            jsonl(cal / "qlcoder_runs.jsonl"), rep.excluded_runs(cal)).items())},
                        "excluded_qlcoder_runs": sorted(rep.excluded_runs(cal))},
        "replication": {"paper": {"accepted": sum(paper.values()), "of": len(paper)},
                        "benchmark_cves": len(benchmark), "skipped_cves": sorted(c for c in inputs.skip if c in benchmark),
                        "models": {m: rt.model_counts(paper, rep_runs, m) for m in rt.MODELS},
                        "errors": dict(Counter(r["error_kind"] for r in by[("replication", "qlcoder")] if r["error_kind"]))},
        "predictions_by_group": {g: view_counts(ps) for g, ps in sorted(groups.items())},
        "predictions_excluded": {run: {"reason": why, "rows": n} for (run, why), n in sorted(Counter(
            (p["run_id"], p["excluded"]) for p in preds if p["excluded"]).items())},
        "stage6_accuracy": stage6_accuracy(t),
        "protocol_a_label_views": t["label_views"],
        "stage5": {"pilot_units": dict(sorted(Counter(r["terminal_status"] for r in pilot_rows).items())),
                   "pilot_errors": dict(sorted(Counter(r["error_kind"] for r in pilot_rows if r["error_kind"]).items())),
                   "pilot_accepted": sum(r["accepted"] == "yes" for r in pilot_rows),
                   "offered_units": sorted(r["run_id"] for r in pilot_rows if r["outcome"].startswith("offered")),
                   "construction": dict(sorted(Counter(r["outcome"].split(" ")[0]
                                                       for r in by[("stage5-build", "construction")]).items())),
                   "removal_retest": {r["run_id"]: r["outcome"] for r in by[("stage5-retest", "removal_retest")]},
                   "attribution_replay": {r["run_id"]: r["outcome"] for r in by[("stage5-replay", "attribution_replay")]}},
        "stage6": {k: v for k, v in t["stage6"].items() if k not in ("export", "inputs")},
        "usage": {"calls": sum(u["calls"] for u in t["usage"]), "tokens": sum(u["tokens"] for u in t["usage"]),
                  "unresolved": sum(u["unresolved"] for u in t["usage"]),
                  "reserved": sum(u["reserved"] for u in t["usage"])},
    }


def stage6_draws(t: Mapping[str, Any]) -> dict[str, dict]:
    """Each Stage 6 draw's run row by run id, with its target's cohort ("development" for a development subject's
    target, else "held-out"; review S7-015)."""
    development = {(f"stage6 ({e['folder']})", e["target"]) for e in t["stage6"]["targets"] if e["development"]}
    return {r["run_id"]: r | {"cohort": "development" if (r["stage"], r["run_id"].removeprefix("stage6/").rsplit(
        "/draw-", 1)[0]) in development else "held-out"} for r in t["runs"] if r["kind"] == "draw"}


def stage6_accuracy(t: Mapping[str, Any]) -> dict:
    """Stage 6's arm accuracy by cohort on accepted labels and the scorer's case eligibility (reviews S7-015, S7-018):
    the held-out draws that may count (rows not excluded: `stage6` marks the rest), or "unavailable (no eligible draws
    yet)"; development replays (a development subject's stand-in targets) apart and labelled as such, never in a
    release figure."""
    draws = stage6_draws(t)
    held, replays = defaultdict(list), defaultdict(list)
    for p in t["predictions"]:
        if p["run_id"] not in draws:
            continue
        if draws[p["run_id"]]["cohort"] == "development":
            folder = draws[p["run_id"]]["stage"].removeprefix("stage6 (").removesuffix(")")
            replays[f"development replay ({folder}) | {p['evaluation']}"].append(p)
        elif not p["excluded"]:
            held[p["evaluation"]].append(p)
    return {"held_out": {arm: view_counts(ps) for arm, ps in sorted(held.items())} or
            "unavailable (no eligible draws yet)",
            "development_replays": {k: view_counts(ps) for k, ps in sorted(replays.items())}}


def cases_md(inputs: Inputs, t: Mapping[str, Any]) -> str:
    """Per labelled case: how the evaluated queries of each group decided it, with its labels and their status; then
    the attribution replay's changed cases and Stage 6's decisions."""
    preds, runs, draws = t["predictions"], {r["run_id"]: r for r in t["runs"]}, stage6_draws(t)
    cohort = {run: group for group, ids in t["label_views"]["groups"].items() for run in ids["queries"]}
    out = ["# Cases (generated)", "",
           "Generated by `python -m lwt.evaluate` from predictions.csv. For each case of the subjects with evaluated "
           "queries: how many queries of each group alert (a), stay quiet (q) or did not evaluate it (e), at QLCoder's "
           "method level, with the case's labels and their status. Only `accepted` labels are scored anywhere "
           "(AGENTS.md rule 8). Groups: Protocol A, the frozen accepted queries of the calibration and of the "
           "replication as the label views count them (excluded runs are only in predictions.csv, marked); the Stage 5 "
           "pilot's final queries, by condition; with --stage6, Stage 6's arms. Development data, not accuracy "
           "claims.", ""]

    def group(p: Mapping) -> str | None:
        if p["evaluation"] == "protocol A":                 # the release cohorts only (review S7-001)
            return f"Protocol A, {cohort[p['run_id']]}" if p["run_id"] in cohort else None
        if p["evaluation"] == "final" and runs.get(p["run_id"], {}).get("kind") == "pilot_unit":
            return f"pilot {runs[p['run_id']]['condition']}"
        if p["run_id"] in draws:                            # by the target's cohort (review S7-015)
            draw = draws[p["run_id"]]
            return f"Stage 6 {p['evaluation']}" + (
                " (development replay)" if draw["cohort"] == "development" else
                f" (draw {draw['terminal_status']}: not counted)" if p["excluded"] else "")
        return None

    cells: dict[str, dict[str, dict[str, Counter]]] = defaultdict(lambda: defaultdict(lambda: defaultdict(Counter)))
    info: dict[tuple[str, str], Mapping] = {}
    for p in preds:
        if (g := group(p)) is not None:
            cells[p["cve"]][p["case_id"]][g][{"positive": "a", "negative": "q"}.get(p["prediction"], "e")] += 1
            info[(p["cve"], p["case_id"])] = p
    order = ["reference", "probe", "developmental", "final", "twin", "case"]
    for cve in sorted(cells):
        names = sorted({g for c in cells[cve].values() for g in c})
        out += [f"## {cve}", "", "| Case | Kind | Family on base | label_cve | label_strict | Label status | "
                + " | ".join(names) + " |", "|" + "---|" * (6 + len(names))]
        for case in sorted(cells[cve], key=lambda c: (order.index(info[(cve, c)]["case_kind"]),
                                                      info[(cve, c)]["family"], info[(cve, c)]["base"], c)):
            p = info[(cve, case)]
            row = [case, p["case_kind"], f"{p['family']} on {p['base']}" if p["family"] else "", p["label_cve"],
                   p["label_strict"], p["label_status"]]
            row += [" ".join(f"{n}{k}" for k, n in sorted(cells[cve][case][g].items())) for g in names]
            out.append("| " + " | ".join(row) + " |")
        out.append("")
    changed = []
    for r in t["runs"]:
        if r["kind"] != "attribution_replay":
            continue
        arms: dict[str, dict[str, Mapping]] = defaultdict(dict)
        for p in preds:
            if p["run_id"] == r["run_id"]:
                arms[p["evaluation"].removeprefix("arm ")][p["case_id"]] = p
        for case, both in sorted(arms["both"].items()):
            if (none := arms["none"].get(case)) and none["prediction"] != both["prediction"]:
                changed.append(f"| {r['run_id'].split('/')[0][-6:]} | {r['condition']} | {case} | {both['label_cve']} | "
                               f"{both['label_strict']} | " + " | ".join(
                                   arms[a].get(case, {}).get("prediction", "") for a in
                                   ("none", "builtin", "learned", "both", "offered")) + " |")
    if changed:
        out += ["## Attribution replay: verdicts that differ between `none` and the component as used", "",
                "| Unit | Condition | Case | label_cve | label_strict | none | built-in only | own clauses as used | "
                "as used | as stored |", "|---|---|---|---|---|---|---|---|---|---|", *changed, ""]
    if t["stage6"].get("ingested"):
        out += ["## Stage 6 decisions", "",
                "Each target's decision on accepted labels only, the release's (computed by the scorer's own "
                "`decisions` on its own selection of the predictions), and the scorer's decision as it made it, when "
                "it differs; a decision is provisional when its target is a development subject or it rests on labels "
                "that are not accepted.", ""]
        draws = {r["run_id"]: r["terminal_status"] for r in t["runs"] if r["kind"] == "draw"}
        for e in t["stage6"]["targets"]:
            a, mine = e["accepted_only"], e["scorer"]
            out.append(f"- **{e['target']}** ({e['cve']}, {e['role']}; {a['level']} level): on accepted labels, "
                       f"success {three(a['success'])}, end to end {three(a['end_to_end'])}; pairs scored: "
                       f"{', '.join(a['pairs']) or 'none'}" + (f"; provisional: {'; '.join(e['provisional'])}"
                                                               if e["provisional"] else "") + ".")
            for n, dd in sorted(a["draws"].items()):
                state = draws.get(f"stage6/{e['target']}/draw-{n}", "not scheduled")
                out.append(f"  - draw {n} ({state}): {draw_outcome(dd)}.")
                if mine and draw_outcome((mine.get("draws") or {}).get(n) or {}) != draw_outcome(dd):
                    out.append(f"    - the scorer's decision: {draw_outcome(mine['draws'][n])}.")
        out.append("")
    else:
        out += ["Stage 6: not ingested (no --stage6 folder).", ""]
    return "\n".join(out)


# -- writing ---------------------------------------------------------------------------------------------------------

def write_csv(path: Path, rows: Sequence[Mapping], columns: Sequence[str]) -> None:
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(columns), extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def write(t: Mapping[str, Any], out: Path) -> list[Path]:
    """Every output into OUT, whatever OUT holds: subjects.csv is the inventory summary.json describes (review S7-004),
    in prepare_subject's own format; a run that skips subjects leaves them out of it too."""
    out.mkdir(parents=True, exist_ok=True)
    script("prepare_subject").write_subjects_csv(t["subjects"], out / "subjects.csv")
    write_csv(out / "runs.csv", t["runs"], RUN_COLUMNS)
    write_csv(out / "predictions.csv", t["predictions"], PREDICTION_COLUMNS)
    write_csv(out / "usage.csv", t["usage"], USAGE_COLUMNS)
    (out / "summary.json").write_text(json.dumps(t["summary"], indent=2, sort_keys=True, default=str) + "\n")
    (out / "cases.md").write_text(t["cases"] + "\n")
    (out / "protocol_a_label_views.md").write_text(t["label_views_md"])
    (out / "stage6_selection.json").write_text(t["selection_json"])
    return [out / name for name in OUTPUTS]


def parse_args(argv: Sequence[str] | None) -> tuple[argparse.Namespace, Inputs]:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "reports", help="where the outputs go (default: reports/)")
    ap.add_argument("--labels", type=Path, help="the private label files, e.g. private_evaluation (evaluator-side)")
    ap.add_argument("--stage6", type=Path, action="append", default=[],
                    help="a Stage 6 bundle folder (draws.jsonl, targets.json, predictions.jsonl, decisions.json)")
    ap.add_argument("--skip", action="append", default=[], help="a subject left out (nothing of it is read)")
    ap.add_argument("--until", type=ledger_time,
                    help="the ledger as of this time, e.g. 2026-11-22T10:31:00 (UTC without an offset; usage.csv)")
    ap.add_argument("--parity", type=Path, help="also write the parity report (lwt.evaluate_parity) to this file")
    args = ap.parse_args(argv)
    return args, Inputs(LwtPaths.from_env(), labels=args.labels, stage6=tuple(args.stage6),
                        skip=frozenset(args.skip), until=args.until)


def command_line(argv: Sequence[str], inputs: Inputs) -> str:
    """The command as run, with the data root and the checkout shown as $LWT_DATA_ROOT and ."""
    shown = [a.replace(str(inputs.paths.data), "$LWT_DATA_ROOT").replace(str(inputs.repo), ".") for a in argv]
    return " ".join(["python -m lwt.evaluate",
                     *(a if re.fullmatch(r"[\w$./:=+-]+", a) else shlex.quote(a) for a in shown)])


def ledger_time(text: str) -> str:
    """TEXT, an ISO time (UTC without an offset), as the ledger writes its times: UTC to the millisecond, with
    "+00:00" (lwt.budget), so that comparing the two as text compares instants, whatever offset TEXT names, and a
    recorded start given back is included (amendment 5; review S6-A5-002)."""
    at = datetime.fromisoformat(text)
    at = at if at.tzinfo else at.replace(tzinfo=timezone.utc)
    return at.astimezone(timezone.utc).isoformat(timespec="milliseconds")


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    args, inputs = parse_args(argv)
    t = tables(inputs, command_line(argv, inputs))
    if args.parity:                        # before anything is written: the published files are compared as published
        from lwt.evaluate_parity import parity
        text = parity(inputs, t)
    for path in write(t, args.out):
        print(f"{path}  {hashlib.sha256(path.read_bytes()).hexdigest()[:16]}")
    if args.parity:
        args.parity.write_text(text)
        print(args.parity)
    return 0


if __name__ == "__main__":
    sys.exit(main())
