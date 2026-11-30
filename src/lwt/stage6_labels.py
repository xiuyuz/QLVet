"""Stage 6's label chain, one per subject, and the guard behind which the operator's label commands and the scoring run
(docs/STAGE6_RUNBOOK.md §1, §7 and §8; pre-launch review S6-PL-003, S6-PL-009, S6-PL-012).

    python -m lwt.stage6_labels run --cve CVE [--from STEP [--exception DECISION] | --rerun-builder DECISION]
    python -m lwt.stage6_labels status (--cve CVE [--cve CVE ...] | --bundle DIR)
    python -m lwt.stage6_labels agreement (--cve CVE [--cve CVE ...] | --bundle DIR)
    python -m lwt.stage6_labels drops (--cve CVE [--cve CVE ...] | --bundle DIR)
    python -m lwt.stage6_labels disposition (--cve CVE [--cve CVE ...] | --bundle DIR) (--show-disagreements | --final)

`run` runs one subject's chain (STEPS), each step only if the one before it succeeded:
1. the isolated label builder;
2. the variants, then the one-edit twins;
3. the two blind checkers, each on the ordinary and then the twin manifest (one command per manifest);
4. the disposition of each label set.

Its marker, $LWT_DATA_ROOT/data/stage6/labels/<CVE>.json, says "running" from the start, with the chain's process id
and its current step. At the end it says one of three things, with the step where the chain stopped, its exit code
and why (`stop`):
- "complete";
- "unavailable", which is terminal;
- "stopped", which is resumable.

The marker also names the receipts that hold the chain's evaluator costs.

**The builder.** Its run fixes its window allowance when it starts (scripts/stage6_label_builder.py).
- Exit 1: the allowance was used without a spec, or a new run was refused. This is terminal: the subject's spec is
  unavailable, with the reason from the builder's outcome file (S6-PL-012).
- Exit 75: a window did not end cleanly (rate limit, budget, isolation, CLI failure), or the process stopped. The
  chain is "stopped", and `--from builder` resumes it with the remaining windows only. The builder's own refusal of a
  fresh run guarantees that no new allowance is granted.
- Amendment 3 (D-073): only the operator's recorded decision reruns a chain that is "unavailable" at the builder
  step. `--rerun-builder DECISION` keeps the old marker in the new one's history, records the decision with the
  failed run it follows and that run's archived outcome (`rerun_builder`), runs the builder with
  `--new-run-after-failed DECISION` (one fresh run with the normal allowance, after a failed run only), and goes on
  with the chain as usual. A stop resumes with `--from builder`, as any other: the decision goes with it while the
  failed run is still the builder's latest journal (the fresh run had not started), and the fresh run resumes
  without it once its journal exists (review S6-A3-002).

**The preparation steps** (scripts/prepare_challenges.py, scripts/prepare_twins.py) exit 75 when the machine's storage
fails or a download fails (a compile dependency, or a subject's Maven wrapper distribution from the mirror: the
network or the server, e.g. Maven Central's HTTP 429 of D-075). The chain is then "stopped", and `--from challenges`
or `--from twins` resumes it. Any other failure of theirs makes it "unavailable" (review S6-007).

**The blind checkers** (scripts/label_review.sh for gpt-6.2-astra, lwt.label_check for Claude Opus 5.5) exit 75 when
a session did not end cleanly (a rate limit, the budget, a CLI failure, the clean-harness check) or the operator
stopped it, and 1 when an answer was not accepted. After 75 the chain is "stopped", and `--from astra` or `--from opus`
reruns only the manifest whose check did not finish (review S6-PL-003, round 4). After 1 it is "unavailable": a
rejected answer is terminal (review S6-007).

**The operator's stop.** SIGTERM or SIGINT to the chain's process group (`lwt.process.stop_on_signals`): no new step
starts, the running step's workers stop their own process groups and exit (lwt.label_check settles its window's usage
as unresolved), and the marker then says "stopped" at that step (review S6-PL-015).

**Resuming.** `--from STEP` resumes a chain exactly where it stopped: the step it stopped at, or the step that was
running when its process went away. That step reruns only its commands that did not finish; every step after it runs
again in full, because a preparation rerun rewrites the reviewed labels and changes the programs that the checkers'
receipts are bound to. A complete chain is not run again, and neither is an unavailable one, whatever its step,
except by the operator's recorded decision (review S6-007): `--rerun-builder DECISION` at the builder step
(amendment 3, below), or `--from STEP --exception DECISION` at a later step STEP, where it ended. The exception
resumes the chain as `--from` does, and the new marker records it (`exception`: the decision, the step, and why the
chain was unavailable). The marker keeps the earlier attempts.

`status` is the guard. It prints each subject's chain and its prepared label sets, and exits 1 unless every chain is
terminal ("complete" or "unavailable"). `--bundle DIR` names the subjects of an assembled export: the targets in its
targets.json, every target that qualified (D-073, amendment 2). The operator's commands run behind the same guard, on
the prepared label sets only: a set whose public manifest is published, with no preparation in progress
(lwt.challenges.require_published). A subject without one is skipped, with its chain's reason. All of them come after
the pre-scoring record.
- `agreement` is the checkers' agreement report.
- `drops` lists the builder's standing family drops of each prepared subject, for review before scoring, and which
  of them still lack the operator's decision.
- `disposition --show-disagreements` is the operator's view of the disagreements. It is read-only: it writes no
  reviewed label file, so running it after the final run changes nothing (review S6-004).
- `disposition --final` is each set's last run. It refuses until every standing drop of each prepared subject's
  installed spec (stage6_label_builder.py --drops --json) has the operator's decision in
  private_evaluation/<CVE>.drops.csv (family, decision: accept-drop or reject-drop, reason, and the spec_sha256 it was
  made for; review S6-LB-010). It passes private_evaluation/<set>.resolutions.csv when that file exists, and writes
  $LWT_DATA_ROOT/data/stage6/labels/final.json: the chains it followed, each set's run with the digest of the reviewed
  label file it wrote (`sets`: `labels_sha256`, None for no file), the drop decisions, and `item3_undecided` (CVE ->
  the families whose drop was rejected, for which the scorer leaves §5 item 3 undecided). The scoring of the
  assembled export requires that file, and each reviewed label file as it bound it (`ready`, lwt.stage6_target
  predict; the scorer checks them against the bundle's copy when it scores the bundle again, review S6-005).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from lwt.challenges import require_published
from lwt.config import REPO_ROOT, LwtPaths, maven_central
from lwt.process import STOP, stop_on_signals
from lwt.provenance import code_state, file_sha256

PY = sys.executable
STEPS = {                                         # step -> its commands for CVE, run in order from the repository
    "builder": lambda c: [[PY, "scripts/stage6_label_builder.py", "--cve", c]],
    "challenges": lambda c: [[PY, "scripts/prepare_challenges.py", c]],
    "twins": lambda c: [[PY, "scripts/prepare_twins.py", c]],
    "astra": lambda c: [["scripts/label_review.sh", s] for s in (c, f"{c}.twins")],     # gpt-6.2-astra
    "opus": lambda c: [[PY, "-m", "lwt.label_check", s] for s in (c, f"{c}.twins")],    # Claude Opus 5.5
    "disposition": lambda c: [[PY, "scripts/label_disposition.py", "--cve", c],
                              [PY, "scripts/label_disposition.py", "--cve", c, "--twins"]],
}
WHY = {
    "builder": "spec unavailable: the label builder ended without installing a spec",
    "challenges": "the variants were not prepared",
    "twins": "the one-edit twins were not prepared",
    "astra": "the gpt-6.2-astra blind check did not finish",
    "opus": "the Claude Opus 5.5 blind check did not finish",
    "disposition": "the label disposition did not finish",
}
RESUMABLE = 75            # a step's exit code for a stop that can resume (EX_TEMPFAIL): the builder, lwt.label_check
TERMINAL = ("complete", "unavailable")


def receipts(cve: str) -> dict[str, list[str]]:
    """Where the chain's evaluator costs are recorded: the builder's run records and each checker's runs, under the
    evaluator registry (their windows' ledger invocations and usage)."""
    return {"builder": [f"private_evaluation/label-builder/{cve}/"],
            "astra": [f"private_evaluation/gpt-6.2-astra-blind/{s}/" for s in (cve, f"{cve}.twins")],
            "opus": [f"private_evaluation/opus-5-5-blind/{s}/" for s in (cve, f"{cve}.twins")]}


def folder(paths: LwtPaths) -> Path:
    return paths.data / "data" / "stage6" / "labels"


def _json(path: Path) -> dict | None:
    return json.loads(path.read_text()) if path.exists() else None


def _sha256(path: Path) -> str | None:
    """PATH's digest, or None when there is no such file."""
    return file_sha256(path) if path.is_file() else None


def _publish(path: Path, data: dict) -> None:
    """Write PATH whole (a reader never sees half of it)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    tmp.replace(path)


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _call(cmd: list[str]) -> int:
    return subprocess.run(cmd, cwd=REPO_ROOT).returncode


def _name(cmd: list[str]) -> str:
    """A command's script or module."""
    return cmd[2] if cmd[0] == PY and cmd[1] == "-m" else Path(cmd[1] if cmd[0] == PY else cmd[0]).name


def _stop(paths: LwtPaths, cve: str, step: str, cmd: list[str], code: int | None) -> tuple[str, dict]:
    """The chain's state when STEP's command CMD stopped it, with exit code CODE (None: it did not start), and where
    and why it stopped. The operator's stop, exit 75 and a process killed by a signal are resumable; any other
    failure is terminal."""
    what = f"{_name(cmd)}{f' {cmd[-1]}' if step in ('astra', 'opus') else ''}"
    if STOP.is_set():
        return "stopped", {"step": step, "exit": code, "why": f"stopped, resumable: the operator stopped the chain at "
                                                              f"{what} (resume with --from {step})"}
    if code == RESUMABLE or code < 0:             # 75, or the step's process was killed by a signal (e.g. OOM)
        why = (f"{what} was killed by signal {-code}" if code < 0 else
               "a builder window did not end cleanly or its process stopped" if step == "builder" else
               f"{what} could not finish (the machine's storage, or a failed download)"
               if step in ("challenges", "twins") else
               f"{what} did not end cleanly (a rate limit, the budget, a CLI failure)")
        return "stopped", {"step": step, "exit": code, "why": f"stopped, resumable: {why} (resume with --from {step})"}
    why = f"{WHY[step]} ({what} exit {code})"
    outcome = _json(paths.private_evaluation / "label-builder" / cve / "outcome.json") if step == "builder" else None
    if outcome and outcome.get("outcome") == "unavailable":
        why = f"spec unavailable: {outcome['why']} (private_evaluation/label-builder/{cve}/outcome.json)"
    return "unavailable", {"step": step, "exit": code, "why": why}


def resume_step(marker: dict) -> str | None:
    """The step a chain that ran before resumes from: where it stopped, or the step that was running when its process
    went away. None for a complete chain, and for an unavailable one at any step (S6-PL-012, review S6-007): only the
    operator's recorded decision reruns that (`run`)."""
    if marker["status"] == "running":
        return marker.get("current")
    return marker["stop"]["step"] if marker["status"] == "stopped" else None


def _builder_runs(paths: LwtPaths, cve: str) -> list[str]:
    """The run ids of CVE's label-builder journals, oldest first (stage6_label_builder.run_records' order)."""
    runs = paths.private_evaluation / "label-builder" / cve
    return [json.loads(p.read_text())["run_id"] for p in sorted(runs.glob("*.json"))
            if p.name not in ("outcome.json", "applicability.json")]


def run(paths: LwtPaths, cve: str, start: str | None = None, rerun_builder: str | None = None,
        exception: str | None = None) -> dict:
    """CVE's label chain from its first step, or, for a chain that ran before, resumed from START, which must be the
    step where it stopped (`resume_step`); with its marker. Only the operator's recorded decision reruns an unavailable
    chain (review S6-007): RERUN_BUILDER reruns one unavailable at the builder step from that step, with one fresh
    builder run (amendment 3, D-073); EXCEPTION resumes one unavailable at a later step from START, that step, as a
    stopped chain resumes, and the new marker records it."""
    path, old = folder(paths) / f"{cve}.json", _json(folder(paths) / f"{cve}.json")
    if old and old["status"] == "running" and _alive(old["pid"]):
        raise SystemExit(f"{cve}'s label chain is running (process {old['pid']})")
    pending = (old or {}).get("rerun_builder")      # a decision whose fresh run may not have started (S6-A3-002)
    ended = old["stop"]["step"] if old and old["status"] == "unavailable" else None     # where it ended unavailable
    if rerun_builder is not None:
        if start is not None or exception is not None or ended != "builder":
            raise SystemExit(f"{cve}: --rerun-builder reruns only a chain that is unavailable at the builder step, "
                             f"and alone (its chain is {old['status'] if old else 'not run'})")
        failed = _json(paths.private_evaluation / "label-builder" / cve / "outcome.json") or {}
        if failed.get("outcome") != "unavailable":
            raise SystemExit(f"{cve}: --rerun-builder follows a failed builder run, and its outcome file names none")
        start, pending = "builder", {"decision": rerun_builder, "failed_run": failed["run_id"],    # S6-A3-004
                                     "outcome": f"label-builder/{cve}/history/outcome.{failed['run_id']}.json"}
    elif exception is not None:
        if ended in (None, "builder") or start != ended:
            raise SystemExit(f"{cve}: --exception resumes only a chain that is unavailable after the builder step, with "
                             f"--from the step where it ended (its chain is {old['status'] if old else 'not run'}"
                             + (f" at {old['stop']['step']})" if (old or {}).get("stop") else ")"))
    elif old and ((resume := resume_step(old)) is None or start != resume):
        decision = "--rerun-builder DECISION" if ended == "builder" else f"--from {ended} --exception DECISION"
        raise SystemExit(f"{cve}'s label chain ended {old['status']}: " + (
            f"it resumes only from the step where it stopped, with --from {resume}" if resume else
            "it is not run again" if ended is None else
            f"it is not run again, except by the operator's recorded decision ({decision})"))
    if not old and start is not None:
        raise SystemExit(f"{cve}'s label chain has not run: it starts from its first step, without --from")
    names = list(STEPS)
    # A resumed step reruns only its commands that did not finish: e.g. the twin manifest's blind check, when the
    # ordinary manifest's finished before a rate limit (review S6-PL-003, round 4). Those that finished are in this
    # attempt's marker from its first write, so a restart of this resume keeps them too (rounds 5 and 6).
    finished = [s["command"] for s in (old or {}).get("steps", []) if s["step"] == start and s["exit"] == 0]
    carried = [{"step": start, "command": cmd, "exit": 0, "skipped": "finished before the resume"}
               for cmd in (STEPS[start](cve) if start else []) if cmd in finished]
    rec = {"cve": cve, "status": "running", "pid": os.getpid(), "started": _now(), "from": start, "current": None,
           "steps": carried, "stop": None, "ended": None, "receipts": receipts(cve), "code": code_state(REPO_ROOT),
           "maven_central": maven_central(),           # where its steps fetch compile-only jars (D-075)
           **({"rerun_builder": pending} if pending else {}),
           **({"exception": {"decision": exception, "step": start, "unavailable": old["stop"]["why"]}}
              if exception else {}),                   # the operator's recorded decision (review S6-007)
           "earlier": [*(old or {}).get("earlier", []), *([{k: v for k, v in old.items() if k != "earlier"}]
                                                           if old else [])]}
    for name in names[names.index(start):] if start else names:
        rec["current"] = name
        _publish(path, rec)
        for cmd in STEPS[name](cve):
            if name == start and cmd in finished:
                continue
            if name == "builder" and pending and (_builder_runs(paths, cve) or [None])[-1] == pending["failed_run"]:
                cmd = [*cmd, "--new-run-after-failed", pending["decision"]]     # its fresh run has not started
            code = None
            if not STOP.is_set():
                began = _now()
                code = _call(cmd)
                rec["steps"].append({"step": name, "command": cmd, "started": began, "ended": _now(), "exit": code})
                _publish(path, rec)
            if code != 0:
                status, stop = _stop(paths, cve, name, cmd, code)
                rec |= {"status": status, "stop": stop, "current": None, "ended": _now()}
                _publish(path, rec)
                return rec
    rec |= {"status": "complete", "current": None, "ended": _now()}
    _publish(path, rec)
    return rec


def chains(paths: LwtPaths, cves: Sequence[str]) -> dict[str, dict]:
    """Each CVE's chain: its status, why (unless complete), the end of its last run and its prepared label sets."""
    out = {}
    for cve in cves:
        m = _json(folder(paths) / f"{cve}.json")
        if m is None:
            state, why = "missing", "its label chain has not run"
        elif m["status"] == "running":
            state = "running"
            why = (f"running (process {m['pid']}, step {m.get('current')})" if _alive(m["pid"]) else
                   f"stopped without finishing (process {m['pid']} is gone): resume it with --from {m.get('current')}")
        else:
            state, why = m["status"], (m["stop"] or {}).get("why")
        out[cve] = {"status": state, "why": why, "ended": (m or {}).get("ended"), "sets": prepared(paths, cve)}
    return out


def prepared(paths: LwtPaths, cve: str) -> list[str]:
    """CVE's label sets whose public manifests are published, with no preparation in progress."""
    root = paths.data / "data" / "challenges"
    try:
        require_published(root, cve)
    except RuntimeError:
        return []
    return [s for s in (cve, f"{cve}.twins") if (root / f"{s}.public.jsonl").exists()]


def guard(paths: LwtPaths, cves: Sequence[str]) -> dict[str, dict]:
    """The chains of CVES, refused unless every one is terminal: no label chain is running, stopped or unfinished, so
    no background writer can change a label after this (S6-PL-003)."""
    out = chains(paths, cves)
    if waiting := [f"{c}: {v['why']}" for c, v in out.items() if v["status"] not in TERMINAL]:
        raise SystemExit("a label chain has not finished: " + "; ".join(waiting))
    return out


def _sets(paths: LwtPaths, cves: Sequence[str]) -> list[str]:
    out = []
    for cve, v in guard(paths, cves).items():
        if not v["sets"]:
            print(f"{cve}: no prepared label set ({v['why'] or 'nothing published'}); skipped")
        out += v["sets"]
    return out


def agreement(paths: LwtPaths, cves: Sequence[str]) -> int:
    """scripts/label_agreement.py on the prepared label sets of CVES, behind the guard."""
    sets = _sets(paths, cves)
    return _call([PY, "scripts/label_agreement.py", *sets]) if sets else 0


DROP_DECISIONS = ("accept-drop", "reject-drop")


def _capture(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True)


def standing_drops(cve: str) -> tuple[dict | None, str]:
    """The label builder's standing drops of CVE's installed spec, as `stage6_label_builder.py --drops --json` gives
    them: {"run_id", "spec_sha256", "drops": family -> {"bases", "reason", "verified"}}; None, with why, when no spec
    is installed (its exit 1)."""
    r = _capture([PY, "scripts/stage6_label_builder.py", "--cve", cve, "--drops", "--json"])
    if r.returncode:
        return None, (r.stderr.strip() or f"stage6_label_builder.py --drops exit {r.returncode}")
    found = json.loads(r.stdout)
    return {"run_id": found["run_id"], "spec_sha256": found["spec_sha256"],
            "drops": {d["family"]: {k: d[k] for k in ("bases", "reason", "verified")} for d in found["drops"]}}, ""


def drop_decisions(paths: LwtPaths, cve: str) -> tuple[dict, list[str]]:
    """The operator's decision on each standing drop of CVE's installed spec (review S6-LB-010), and what is missing
    or wrong. The decisions are private_evaluation/<CVE>.drops.csv: family, decision (accept-drop or reject-drop),
    reason and spec_sha256, the digest of the installed spec the decision was made for, so that a decision made for
    another spec (a changed digest) must be reviewed again. Returns {"spec_sha256", "run_id", "families": family ->
    {"decision", "reason", "builder"}} and the problems."""
    found, why = standing_drops(cve)
    path = paths.private_evaluation / f"{cve}.drops.csv"
    if found is None:
        return {}, [f"{cve}: the label builder's drops cannot be read ({why})"]
    drops, spec = found["drops"], found["spec_sha256"]
    rows = []
    if path.exists():
        with path.open(newline="") as f:
            rows = list(csv.DictReader(f))
    problems = [f"{cve}: {path.name}: {r.get('family')}: " + (
                    "not a standing drop" if r.get("family") not in drops else
                    "needs a decision (accept-drop or reject-drop) and a reason")
                for r in rows if r.get("family") not in drops or r.get("decision") not in DROP_DECISIONS
                or not (r.get("reason") or "").strip()]
    if repeated := sorted({r["family"] for r in rows if [x["family"] for x in rows].count(r["family"]) > 1}):
        problems.append(f"{cve}: {path.name}: more than one decision for {repeated}")
    if stale := sorted(r["family"] for r in rows if r.get("family") in drops and r.get("spec_sha256") != spec):
        problems.append(f"{cve}: {path.name}: the decisions on {stale} were made for another spec than the installed "
                        f"one ({spec}): review them again")
    decided = {r["family"]: {"decision": r["decision"], "reason": r["reason"].strip(), "builder": drops[r["family"]]}
               for r in rows if r.get("family") in drops}
    if missing := sorted(set(drops) - set(decided)):
        problems.append(f"{cve}: no decision on the standing drop of {missing} ({path.name})")
    return {"spec_sha256": spec, "run_id": found["run_id"], "families": decided}, problems


def drops(paths: LwtPaths, cves: Sequence[str]) -> int:
    """The label builder's standing drops (scripts/stage6_label_builder.py --drops) of each subject of CVES with a
    prepared label set, behind the guard, for the operator's review before scoring: the installed spec's digest,
    which each decision records, and which drops still lack a decision."""
    code = 0
    for cve in dict.fromkeys(s.removesuffix(".twins") for s in _sets(paths, cves)):
        code = max(code, _call([PY, "scripts/stage6_label_builder.py", "--cve", cve, "--drops"]))
        decided, problems = drop_decisions(paths, cve)
        print(f"{cve}: installed spec {decided.get('spec_sha256')}; {len(decided.get('families', {}))} drop "
              "decision(s) recorded" + "".join(f"; {p}" for p in problems))
    return code


def disposition(paths: LwtPaths, cves: Sequence[str], *, show: bool = False, final: bool = False) -> int:
    """scripts/label_disposition.py on each prepared label set of CVES, behind the guard: the operator's view of the
    disagreements (SHOW), a read-only preview that writes nothing (review S6-004), or each set's last run (FINAL), with
    its resolutions file when there is one.

    The final run refuses, before it writes anything, unless every standing drop of each prepared subject's installed
    spec has the operator's decision, made for that spec's digest (`drop_decisions`; review S6-LB-010). It records in
    final.json the chains it followed, each set's run with the digest of the reviewed label file it wrote ("sets":
    set -> {"exit", "resolutions", "resolutions_sha256", "labels_sha256"}, which `ready` checks; review S6-004), each
    subject's drop decisions ("drops": CVE -> {"spec_sha256", "run_id", "families": family -> {"decision", "reason",
    "builder"}, the decisions file and its hash}: an accepted drop leaves its family out, with its reason), and
    "item3_undecided": CVE -> the families whose drop the operator rejected, for which the scorer leaves §5 item 3
    undecided."""
    sets = _sets(paths, cves)
    decisions = {}
    if final:
        problems = []
        for cve in dict.fromkeys(s.removesuffix(".twins") for s in sets):
            decisions[cve], wrong = drop_decisions(paths, cve)
            problems += wrong
        if problems:
            raise SystemExit("the labels are not finalized: " + "; ".join(problems))
    done = {}
    for s in sets:
        cve, twins = s.removesuffix(".twins"), s.endswith(".twins")
        resolutions = paths.private_evaluation / f"{s}.resolutions.csv"
        given = final and resolutions.exists()
        cmd = [PY, "scripts/label_disposition.py", "--cve", cve, *(["--twins"] if twins else []),
               *(["--show-disagreements"] if show else []), *(["--resolutions", str(resolutions)] if given else [])]
        done[s] = {"exit": _call(cmd), "resolutions": str(resolutions) if given else None,
                   "resolutions_sha256": file_sha256(resolutions) if given else None,
                   "labels_sha256": _sha256(paths.private_evaluation / f"{s}.labels.csv")}    # what it wrote
    failed = [s for s, v in done.items() if v["exit"]]
    if final and not failed:
        _publish(folder(paths) / "final.json", {
            "at": _now(), "sets": done, "code": code_state(REPO_ROOT),
            "chains": {c: {"status": v["status"], "ended": v["ended"], "sha256": file_sha256(folder(paths) /
                                                                                             f"{c}.json")}
                       for c, v in chains(paths, cves).items()},
            "drops": {c: {**d, "decisions": str(paths.private_evaluation / f"{c}.drops.csv"),
                          "sha256": file_sha256(paths.private_evaluation / f"{c}.drops.csv") if d["families"] else
                          None} for c, d in decisions.items()},
            "item3_undecided": {c: sorted(f for f, x in d["families"].items() if x["decision"] == "reject-drop")
                                for c, d in decisions.items() if any(x["decision"] == "reject-drop"
                                                                     for x in d["families"].values())}})
    return 1 if failed else 0


def ready(paths: LwtPaths, cves: Sequence[str]) -> dict[str, str]:
    """For the scoring of the assembled export (S6-PL-003): refused unless every CVE's chain is terminal, the final
    disposition ran after all of them and covered them, and each reviewed label file of theirs is still the one it
    wrote (review S6-004; a record from before it bound them has no digests to check). Returns each CVE whose chain is
    not complete, with why; it is not scored."""
    state = guard(paths, cves)
    final = _json(folder(paths) / "final.json")
    if final is None:
        raise SystemExit("the labels are not final: the final disposition has not run "
                         "(python -m lwt.stage6_labels disposition --final)")
    if stale := [c for c in state if (final["chains"].get(c) or {}).get("sha256") != file_sha256(folder(paths) /
                                                                                         f"{c}.json")]:
        raise SystemExit(f"the labels are not final: the final disposition did not follow the label chains of {stale} "
                         "(run disposition --final again)")
    if changed := [s for s, v in (final.get("sets") or {}).items() if s.removesuffix(".twins") in state
                   and "labels_sha256" in v and v["labels_sha256"] != _sha256(paths.private_evaluation /
                                                                              f"{s}.labels.csv")]:
        raise SystemExit(f"the labels are not final: the reviewed label files of {changed} changed after the final "
                         "disposition wrote them (run disposition --final again)")
    return {c: v["why"] for c, v in state.items() if v["status"] != "complete"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("run")
    p.add_argument("--cve", required=True)
    p.add_argument("--from", dest="start", choices=list(STEPS), help="resume from the step where the chain stopped")
    decision = p.add_mutually_exclusive_group()
    decision.add_argument("--rerun-builder", metavar="DECISION", help="the operator's decision (e.g. D-073) that "
                                                                      "reruns a chain unavailable at the builder step "
                                                                      "(amendment 3)")
    decision.add_argument("--exception", metavar="DECISION", help="the operator's recorded decision (D-NNN) that "
                                                                  "resumes a chain unavailable at a later step, with "
                                                                  "--from that step; written into its marker (review "
                                                                  "S6-007)")
    for name in ("status", "agreement", "drops", "disposition"):
        p = sub.add_parser(name)
        which = p.add_mutually_exclusive_group(required=True)
        which.add_argument("--cve", action="append")
        which.add_argument("--bundle", type=Path, help="an assembled export: the CVEs of its targets.json")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--show-disagreements", action="store_true", help="the operator's view, after the pre-scoring "
                                                                         "record")
    mode.add_argument("--final", action="store_true", help="each set's last run, with its resolutions file")
    a, paths = ap.parse_args(argv), LwtPaths.from_env()
    if getattr(a, "bundle", None):
        from lwt.stage6_records import read_schedule
        a.cve = list(dict.fromkeys(e["cve"] for e in read_schedule(a.bundle / "targets.json")))
    if a.command == "run":
        rec = run(paths, a.cve, a.start, a.rerun_builder, a.exception)
        print(json.dumps({k: rec[k] for k in ("cve", "status", "stop")}))
        return {"complete": 0, "stopped": RESUMABLE}.get(rec["status"], 1)
    if a.command == "status":
        state = chains(paths, a.cve)
        print(json.dumps(state, indent=2))
        return 0 if all(v["status"] in TERMINAL for v in state.values()) else 1
    if a.command == "agreement":
        return agreement(paths, a.cve)
    if a.command == "drops":
        return drops(paths, a.cve)
    return disposition(paths, a.cve, show=a.show_disagreements, final=a.final)


if __name__ == "__main__":
    stop_on_signals()   # SIGTERM/SIGINT: the running step's workers stop and exit, then the marker says "stopped"
    sys.exit(main())
