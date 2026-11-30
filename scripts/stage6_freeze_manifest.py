"""The Stage 6 freeze manifest (protocol §7) and the record pinned before hidden scoring.

    python scripts/stage6_freeze_manifest.py --approved-at TIME [--approved-by NAME] [--batch main]
        [--table-generator REV[:PATH]] [--commands docs/STAGE6_RUNBOOK.md] [--skip CVE ...] [--out reports/stage6]
    python scripts/stage6_freeze_manifest.py --pre-scoring [--bundle $LWT_DATA_ROOT/data/stage6/export]
        [--schedule NAME ...] [--at TIME] [--skip CVE ...] [--out reports/stage6]
    either with --dry-run: no approval is needed, and the record is written as *.dryrun.json and .md, never over a
    real one

The freeze manifest (OUT/freeze_manifest.json, with a Markdown summary beside it) takes §7's list in order: for each
thing the protocol freezes, the SHA-256 of its files and the digest of its trees (lwt.provenance.tree_digest), the
values that state it (the commit and Git tree, the arms and controls, the draw-to-fit mapping, the ledger totals, ...),
and what §7 names that cannot be found or is not in order ("missing"); the exact commands are those of
docs/STAGE6_RUNBOOK.md, the frozen command sequence (its indented command lines). The record before hidden scoring
(OUT/pre_scoring_record.json) pins the assembled export (docs/STAGE6_RUNBOOK.md §5): its assembly.json, the core of the
record (the switch records and their hashes, one per scheduled target since D-073's amendment 2, the exported schedules'
freeze.json hashes, the cut draws, matched compute, the audit of superseded work, the bundle's hashes), checked against
the files it hashes, and the bundle's draw records and schedule; then, for each schedule it exports or supersedes (and
each --schedule NAME, $LWT_DATA_ROOT/data/stage6/NAME), the schedule, its freeze, cut records, terminal draw records,
factoring-diff dispositions, offers and every exported query pack; the switch records; the label chains' markers
($LWT_DATA_ROOT/data/stage6/labels/<CVE>.json, one expected per exported target) and labels/final.json once made; and
the amendments after the freeze (configs/stage6_amendments.yaml): the decision's text, each amendment's reviewed commit
and its review rounds' records.

Files are hashed by path, in chunks (lwt.provenance.file_sha256); nothing of their content is printed or kept. Nothing
is opened under the evaluator registry (private_evaluation/), the subjects' sources and repositories, the variants'
trees or the CodeQL databases: Python's audit hook refuses such an open before it happens, so a bug stops the script
instead of reading them. --skip leaves out every file whose path names a skipped subject, listed as skipped. The
collection runs under lwt.evaluate.opened_by, and the record's audit lists any file it opened under the data root or
the repository that it does not pin (lwt.evaluate_parity.manifest_gaps); an empty audit means it pins what it read.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import yaml

from lwt.config import REPO_ROOT, LwtPaths
from lwt.provenance import code_state, file_sha256, tree_digest

SGT = ZoneInfo("Asia/Singapore")
# The report's table generator as D-069 pins it (per-fit break-even with per-target eligibility, S6-PL-008), and its
# invocation (--bundle).
TABLE_GENERATOR = "a30f14e:report/tables/make_tables.py"
TABLE_COMMAND = 'python3 report/tables/make_tables.py --bundle "$OUT"'
COMPONENTS = {                                               # §7's code components, by the files that make them
    "fixture host": ["src/lwt/library.py", "src/lwt/contrast.py"],
    "hand-written rule": ["src/lwt/reference_rule.py", "src/lwt/reference_rule.qll"],
    "runner": ["src/lwt/stage6_target.py", "src/lwt/stage6.py", "src/lwt/protection.py", "src/lwt/qlfiles.py",
               "scripts/stage6_switch.py", "src/lwt/stage6_labels.py"],     # the last: the label chains and §7's guard
    "scorer": ["src/lwt/stage6_scoring.py", "src/lwt/stage6_records.py", "src/lwt/challenges.py"],
    "evaluator": ["src/lwt/evaluate.py", "src/lwt/evaluate_parity.py"],
}


def protect(paths: LwtPaths) -> None:
    """From here on, opening a file under the evaluator registry, a subject's source or repository, a variant's tree
    (data/challenges/<id>/) or a CodeQL database raises PermissionError before it happens (Python's audit hook)."""
    data = paths.data.resolve()
    roots = [str(data / "data" / "subjects" / "src"), str(data / "data" / "subjects" / "repos"),
             str(paths.cache.resolve() / "codeql-dbs")]
    challenges = str(data / "data" / "challenges") + os.sep

    def hook(event: str, args: tuple) -> None:
        if event == "open" and args and isinstance(args[0], (str, bytes, os.PathLike)):
            p = os.path.realpath(os.fsdecode(args[0]))
            if ("private_evaluation" in Path(p).parts or any(p == r or p.startswith(r + os.sep) for r in roots)
                    or (p.startswith(challenges) and os.sep in p[len(challenges):])):
                raise PermissionError(f"not opened (protected; {Path(__file__).name}): {p}")
    sys.addaudithook(hook)


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True).stdout.strip()


def sections(text: str) -> dict[str, str]:
    """A Markdown document's sections (## headings) and the SHA-256 of each one's text."""
    parts = re.split(r"(?m)^(?=## )", text)
    return {p.splitlines()[0].removeprefix("## ").strip(): hashlib.sha256(p.encode()).hexdigest()
            for p in parts if p.startswith("## ")}


class Pins:
    """What one record pins, item by item: each item's files and trees with their digests, its values, what is missing
    and what was skipped."""

    def __init__(self, paths: LwtPaths, repo: Path, skip: frozenset[str]):
        self.paths, self.repo, self.skip, self.items = paths, repo, skip, []

    def shown(self, p: Path) -> str:
        p = Path(p)
        if p.is_relative_to(self.repo):
            return p.relative_to(self.repo).as_posix()
        if p.is_relative_to(self.paths.data):
            return "$LWT_DATA_ROOT/" + p.relative_to(self.paths.data).as_posix()
        return str(p)

    def item(self, name: str, what: str) -> dict:
        self.items.append({"item": name, "what": what, "files": {}, "trees": {}, "values": {}, "missing": [],
                           "skipped": []})
        return self.items[-1]

    def skipped(self, p: Path) -> list[str]:
        return sorted(c for c in self.skip if c in str(p))

    def _skipped(self, it: dict, p: Path) -> bool:
        if hit := self.skipped(p):
            it["skipped"].append(f"{self.shown(p)} (names {', '.join(hit)}: not opened)")
        return bool(hit)

    def file(self, it: dict, p: Path) -> None:
        if not self._skipped(it, p):
            if p.is_file():
                it["files"][self.shown(p)] = file_sha256(p)
            else:
                it["missing"].append(f"{self.shown(p)}: not found")

    def tree(self, it: dict, p: Path) -> None:
        if not self._skipped(it, p):
            if p.is_dir():
                it["trees"][self.shown(p)] = tree_digest(p, symlinks="record")
            else:
                it["missing"].append(f"{self.shown(p)}/: not found")

    def pinned(self) -> tuple[set[Path], list[Path]]:
        """The files and trees pinned, as paths."""
        def path(shown: str) -> Path:
            return (self.paths.data / shown.removeprefix("$LWT_DATA_ROOT/")) if shown.startswith("$LWT_DATA_ROOT/") \
                else self.repo / shown
        return ({path(f).resolve() for it in self.items for f in it["files"]},
                [path(d).resolve() for it in self.items for d in it["trees"]])


# -- the freeze manifest (§7) -------------------------------------------------------------------------------------------

def freeze(pins: Pins, args: argparse.Namespace) -> None:
    from lwt import stage6_records, stage6_target
    from lwt.budget import Ledger
    from lwt.evaluate import jsonl, script
    paths, repo, data = pins.paths, pins.repo, pins.paths.data

    it = pins.item("approval", "the approval and its time")
    it["values"] = {"approved_at": args.approved_at, "approved_by": args.approved_by}
    if not args.approved_at:
        it["missing"].append("no approval time (a dry run)")

    it = pins.item("launch commit", "the launch commit and Git tree")
    state = code_state(repo)
    records = re.compile(r"(^|/)(freeze_manifest|pre_scoring_record)(\.dryrun)?\.(json|md)$")   # this script's own
    changed = [line[3:] for line in git(repo, "status", "--porcelain").splitlines() if not records.search(line[3:])]
    it["values"] = {"commit": state["commit"], "tree": git(repo, "rev-parse", "HEAD^{tree}"),
                    "branch": git(repo, "rev-parse", "--abbrev-ref", "HEAD"), "src_digest": state["src_digest"],
                    "uncommitted": changed}
    pins.tree(it, repo / "src" / "lwt")
    if changed:
        it["missing"].append(f"the checkout has {len(changed)} uncommitted or untracked paths: the commit is not the code")

    protocol = sections((repo / "docs/STAGE6_PROTOCOL.md").read_text())
    it = pins.item("protocol and decisions", "the protocol and decision hashes")
    for f in ("docs/STAGE6_PROTOCOL.md", "DECISIONS.md"):
        pins.file(it, repo / f)
    if (repo / "configs/stage6_amendments.yaml").exists():      # the amendments after the freeze (D-073)
        pins.file(it, repo / "configs/stage6_amendments.yaml")
    it["values"] = {"protocol_sections": protocol}

    split = yaml.safe_load((repo / "configs/split.yaml").read_text())["subjects"]
    it = pins.item("split and groups", "the split and groups")
    pins.file(it, repo / "configs/split.yaml")
    if (repo / "configs/cohort.yaml").exists():                 # the study's declared subjects (amendment 5)
        pins.file(it, repo / "configs/cohort.yaml")
    it["values"] = {"roles": dict(sorted(Counter(s["role"] for s in split.values()).items())),
                    "origin_groups": len({s.get("origin_group") for s in split.values()}),
                    "related_groups": len({s.get("related_group") for s in split.values()})}

    it = pins.item("toolchain and corpus pins", "toolchain and corpus pins")
    for f in ("upstream/PROVENANCE.json", "configs/harness.lock.json", "pyproject.toml", "uv.lock",
              "scripts/bootstrap.sh", "scripts/env.sh", "reports/subjects.csv"):
        pins.file(it, repo / f)
    for manifest in sorted((data / "data" / "corpus").glob("*/MANIFEST.json")):
        pins.file(it, manifest)
    deferred = []
    for cve, subject in sorted(split.items()):
        manifest = data / "data" / "subjects" / "manifests" / f"{cve}.json"
        if subject["role"] == "paper_holdout" and not manifest.exists():
            deferred.append(cve)                     # deferred with the paper holdout (D-058): not prepared
        else:
            pins.file(it, manifest)
    it["values"] = {"paper_holdout_deferred_without_manifest": deferred}

    project = yaml.safe_load((repo / "configs/project.yaml").read_text())
    it = pins.item("model settings and limits", "model settings and limits")
    pins.file(it, repo / "configs/project.yaml")
    it["values"] = {k: project.get(k) for k in ("models", "limits", "execution")} | {
        "stage6_block": stage6_target._block()}

    it = pins.item("prompts", "every prompt, including the label builder's and the blind checkers'")
    prompts = sorted(p for p in (repo / "prompts").rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    for p in prompts:
        pins.file(it, p)
    names = [p.relative_to(repo / "prompts").as_posix() for p in prompts]
    blind = [n for n in names if "labels_blind" in n]
    builder = [n for n in names if re.search(r"label.?builder|label_spec|specification", n)]
    it["values"] = {"blind_checkers": blind, "label_builder": builder}
    if not builder:
        it["missing"].append("the label builder's prompt: no such prompt under prompts/ (review S6-PL-003)")
    if not blind:
        it["missing"].append("the blind checkers' prompts: none under prompts/")

    library(pins, args.batch, stage6_target, Ledger, jsonl)

    it = pins.item("components", "the fixture host, the hand-written rule, the Stage 5 library, the runner, the scorer, "
                                 "the evaluator and the table generator")
    for files in COMPONENTS.values():
        for f in files:
            pins.file(it, repo / f)
    pins.tree(it, stage6_target.SIMPLE_MEMORY_DIR)
    rev, _, path = args.table_generator.partition(":")
    commit = git(repo, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}")
    blob = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{commit}:{path}"], capture_output=True)
    it["values"] = {"components": COMPONENTS, "stage5_library": pins.shown(stage6_target.SIMPLE_MEMORY_DIR),
                    "table_generator": {"rev": rev, "commit": commit or None, "path": path, "command": TABLE_COMMAND,
                                        "sha256": hashlib.sha256(blob.stdout).hexdigest() if commit and
                                        blob.returncode == 0 else None}}
    if not commit or blob.returncode:
        it["missing"].append(f"the table generator: {args.table_generator} not found in this repository")
    elif b'"--bundle"' not in blob.stdout or b'"--since"' in blob.stdout:
        it["missing"].append(f"the table generator at {rev} is not invoked as D-069 says (--bundle, no --since)")

    fits = [r for r in jsonl(data / "data" / "stage6" / "library" / args.batch / "fits.jsonl")]
    it = pins.item("draw-to-fit mapping", "the draw-to-fit mapping")
    it["values"] = {"rule": "lwt.stage6_target.draws: draw k is run with the k-th --fit of the schedule",
                    "draws": [{"draw": k, "fit": pins.shown(data / "data" / "stage6" / "library" / args.batch / f"fit{k}"),
                               "library_sha256": next((r["library_sha256"] for r in fits if r.get("fit") == k), None)}
                              for k in stage6_records.DRAWS]}
    if any(d["library_sha256"] is None for d in it["values"]["draws"]):
        it["missing"].append(f"a draw without a frozen fit of batch {args.batch}")

    it = pins.item("offers", "the offer ranking and fallback")
    pins.file(it, repo / "src/lwt/stage6_target.py")
    it["values"] = {"code": "lwt.stage6_target.offer (eligibility and fallback) and rank (the ranking)",
                    "entry_arms": list(stage6_target.ENTRY_ARMS)}

    it = pins.item("arms and controls", "the arms and controls (matched compute retained)")
    it["values"] = {"arms": list(stage6_records.ARMS), "swaps": list(stage6_target.SWAPS),
                    "controls": list(stage6_target.CONTROLS), "draws": list(stage6_records.DRAWS),
                    "matched_compute_retained": "matched_compute" in stage6_target.CONTROLS}
    if "matched_compute" not in stage6_target.CONTROLS:
        it["missing"].append("matched compute is not among the controls")

    it = pins.item("switch and cut rules", "the dated switch and cut rules and how the switch record assembles the "
                                           "final per-target schedules")
    pins.file(it, repo / "scripts/stage6_switch.py")
    it["values"] = {"required_rows": [list(r) for r in script("stage6_switch").REQUIRED],
                    "protocol_sections": {k: v for k, v in protocol.items() if k.startswith(("3.", "8."))}}
    if not any(re.search(r"def (assemble|final_schedule|effective_schedule)", (repo / f).read_text())
               for f in ("scripts/stage6_switch.py", "src/lwt/stage6_target.py")):
        it["missing"].append("how the switch record assembles the final per-target schedules: no code does it "
                             "(review S6-PL-004)")

    it = pins.item("commands", "the exact run, export and evaluation commands")
    if args.commands.is_file():
        pins.file(it, args.commands)
        it["values"] = {"commands": [line.strip() for line in args.commands.read_text().splitlines()
                                     if line.startswith("    ") and line.strip()],     # the indented command lines
                        "table_generator": f"{TABLE_COMMAND} (D-069), from the report checkout at "
                                           f"{args.table_generator.partition(':')[0]}"}
    else:
        it["missing"].append(f"{pins.shown(args.commands)}: not found (the frozen command sequence)")

    it = pins.item("rules", "the accepted-label cohort, the primary and secondary verdicts, duplicate and drift "
                            "handling, the per-draw success and end-to-end rules and the per-fit break-even")
    pins.file(it, repo / "src/lwt/stage6_scoring.py")
    it["values"] = {"protocol_sections": {k: v for k, v in protocol.items() if k.startswith(("4.", "5."))},
                    "scored_statuses": ["accepted"], "break_even": "the table generator (components)"}


def library(pins: Pins, batch: str, stage6_target, Ledger, jsonl) -> None:
    """Both fits of library BATCH: their manifests and entry trees, the attempt records (with their A1-A4 evidence,
    applicability and pair tables), each attempt's seed query (checked against the digest it recorded), the lift and
    attempt runs (fixtures, contrast tables, operation evidence; a listed run with no folder and no invocation never
    started), the operation decisions, and the ledger totals of each fit's runs beside its LIBRARY.json's."""
    paths, repo, data = pins.paths, pins.repo, pins.paths.data
    store = data / "data" / "stage6" / "library" / batch
    it = pins.item("library fits", f"both library fits of batch {batch}: manifests, entry trees, the attempt records, "
                                   "seed packs, fixtures, applicability and pair tables, A1-A4 evidence, operation "
                                   "decisions, ledger totals")
    for f in (store / "fits.jsonl", store / "attempts.jsonl", repo / "configs/stage6_operation_decisions.yaml",
              repo / "reports/stage6/operation_candidates.md", repo / "reports/stage6/operation_replay.md",
              repo / "reports/stage6/library.md"):
        pins.file(it, f)
    pins.tree(it, repo / "reports/stage6/library" / batch)
    pins.file(it, repo / "reports/memory/seeds.json")        # each source's designated seed run
    attempts = [r for r in jsonl(store / "attempts.jsonl") if r.get("event") == "finished"]
    ledger, seeds, never = Ledger(paths.ledger, read_only=True), {}, []
    for r in attempts:
        pins.tree(it, store / "entries" / r["attempt"])
        summary = json.loads((store / "entries" / r["attempt"] / "summary.json").read_text())
        seed = summary.get("seed_query") or (summary.get("provenance") or {}).get("seed_query")
        recorded = summary.get("seed_sha256") or (summary.get("provenance") or {}).get("seed_sha256")
        seeds[r["attempt"]] = pins.shown(Path(seed)) if seed else "none (the attempt stopped before its seed query)"
        if seed:
            pins.file(it, Path(seed))
            if Path(seed).is_file() and file_sha256(Path(seed)) != recorded:
                it["missing"].append(f"{r['attempt']}: its seed query is not the one it recorded")
        for run in r["runs"]:
            if (paths.runs / run).is_dir():
                pins.tree(it, paths.runs / run)
            elif ledger.run_usage(run)["invocations"] == 0:
                never.append(run)                    # listed, never started: no folder and no invocation
            else:
                it["missing"].append(f"{run}: the ledger has its invocations but its folder is gone")
    fits = {}
    for fit in sorted(d for d in store.glob("fit[0-9]*") if d.is_dir()):
        pins.file(it, fit / "LIBRARY.json")
        pins.tree(it, fit / "entries")
        info = json.loads((fit / "LIBRARY.json").read_text())
        usage = [ledger.run_usage(run) for run in (info.get("cost") or {}).get("runs", {})]
        fits[fit.name] = {"problems": stage6_target.fit_problems(paths, fit, info.get("fit"), batch),
                          "entries": [e["source_cve"] for e in info.get("entries") or []],
                          "recorded_tokens": (info.get("cost") or {}).get("total", {}).get("total"),
                          "ledger_tokens": sum(u["tokens"]["total"] for u in usage),
                          "ledger_unresolved": sum(len(u.get("unresolved") or []) for u in usage)}
        if fits[fit.name]["problems"]:
            it["missing"].append(f"{fit.name}: " + "; ".join(fits[fit.name]["problems"]))
        if fits[fit.name]["recorded_tokens"] != fits[fit.name]["ledger_tokens"]:
            it["missing"].append(f"{fit.name}: its recorded tokens are not the ledger's")
    it["values"] = {"fits": fits, "attempts_finished": len(attempts),
                    "attempts_admitted": sum(bool(r.get("admitted")) for r in attempts), "seed_queries": seeds,
                    "runs_never_started": never}
    if len(fits) != 2:
        it["missing"].append(f"{len(fits)} fits in batch {batch}, not 2")


# -- the record before hidden scoring ------------------------------------------------------------------------------------

def pre_scoring(pins: Pins, args: argparse.Namespace) -> None:
    """The record before hidden scoring: the assembled export, then each schedule it exports or supersedes (and each
    --schedule). An exported or named schedule must hold its freeze.json; a superseded one holds what it produced
    before it stopped, with the audit assembly.json keeps of it, and a freeze.json only if the audit records it frozen
    (review S6-PL-010). A draw's records and query packs are pinned as they exist; the freeze file, which assembly.json
    hashes, holds each draw's validated arm table, record, diff disposition and cuts."""
    data = pins.paths.data / "data" / "stage6"
    schedules, exported, superseded = list(args.schedule), [], {}
    it = pins.item("assembled export", "the assembled export: assembly.json (the switch records and their hashes, the "
                                       "exported schedules' freeze.json hashes, the cut draws, matched compute, the "
                                       "audit of superseded work, the bundle's hashes) and the bundle's draw records "
                                       "and schedule")
    for f in ("draws.jsonl", "targets.json"):
        pins.file(it, args.bundle / f)
    if (args.bundle / "labels_final.json").exists():        # predict's copy of the labels' final record
        pins.file(it, args.bundle / "labels_final.json")
    assembly = None
    if (args.bundle / "assembly.json").is_file():
        pins.file(it, args.bundle / "assembly.json")
        if pins.shown(args.bundle / "assembly.json") in it["files"]:
            assembly = json.loads((args.bundle / "assembly.json").read_text())
    if assembly:
        exported = [e["schedule"] for e in assembly.get("exported", [])]
        superseded = {s["schedule"]: s for s in (assembly.get("audit") or {}).get("superseded", [])}
        schedules += [*exported, *superseded]
        switches = assembly.get("switch") or []                # one record per scheduled target (D-073)
        for s in switches:
            pins.file(it, Path(s["path"]))
        checks = [(args.bundle / f, h, f"assembly.json's hash of {f}") for f, h in (assembly.get("bundle") or {}).items()]
        checks += [(data / e["schedule"] / "freeze.json", e.get("freeze_sha256"), f"{e['schedule']}'s freeze.json")
                   for e in assembly.get("exported", [])]
        checks += [(Path(s["path"]), s.get("sha256"), f"{s.get('cve')}'s switch record") for s in switches]
        it["missing"] += [f"{what}: not the file assembly.json hashed" for f, h, what in checks
                          if not pins.skipped(f) and (not f.is_file() or file_sha256(f) != h)]
        it["values"] = {"switch": [{k: s.get(k) for k in ("cve", "decision", "at")} for s in switches],
                        "exported": exported, "superseded": list(superseded), "cut": assembly.get("cut"),
                        "matched_compute": assembly.get("matched_compute"), "at": assembly.get("at"),
                        "cutoff": assembly.get("cutoff"), "cutoff_decision": assembly.get("cutoff_decision")}
    elif not (args.bundle / "assembly.json").is_file():
        it["missing"].append(f"{pins.shown(args.bundle / 'assembly.json')}: not found, no assembled export (a dry "
                             "run's bundle has none)")
    if (args.bundle / "predict.json").exists():              # predict's record: the CVEs it left out, its count
        from lwt.evaluate import jsonl, predict_problems
        pins.file(it, args.bundle / "predict.json")
        if (args.bundle / "decisions.json").exists():
            decisions = json.loads((args.bundle / "decisions.json").read_text())
            rows = len(jsonl(args.bundle / "predictions.jsonl")) if (args.bundle / "predictions.jsonl").exists() else None
            it["missing"] += [f"predict.json: {p}" for p in predict_problems(args.bundle, decisions, rows, pins.skipped)]
    if started := [f for f in ("predict.json", "predictions.jsonl", "decisions.json") if (args.bundle / f).exists()]:
        it["values"]["scoring_started"] = started            # this record belongs before any hidden scoring
        it["missing"].append(f"the bundle already holds {', '.join(started)}: this record should precede scoring")
    for name in dict.fromkeys(schedules):
        role = "exported" if name in exported else "superseded" if name in superseded else "named"
        root, audit = data / name, superseded.get(name) if role == "superseded" else None
        it = pins.item(f"schedule {name}", "the effective schedule, the terminal draw records, the factoring-diff "
                                           "dispositions, the offers and every exported query pack (the draws' "
                                           "records, run ids and query packs: original, arms, controls, offer checks)"
                       if audit is None else "a superseded schedule: what it produced before it stopped, and its audit")
        pins.file(it, root / "schedule.json")
        if audit is None or audit.get("frozen"):              # exported or named, or recorded frozen when superseded
            pins.file(it, root / "freeze.json")
        elif (root / "freeze.json").exists():
            pins.file(it, root / "freeze.json")
            it["missing"].append("freeze.json exists, but assembly.json recorded the schedule unfrozen")
        for f in [*(root / f for f in ("targets.json", "draws.jsonl") if (root / f).exists()),
                  *sorted((root / "cuts").glob("d*.json"))]:
            pins.file(it, f)
        packs = []
        for draw in sorted(d for d in root.glob("*-d[0-9]*") if d.is_dir()):
            for f in [*(draw / f for f in ("offer.json", "factoring.json", "factoring.read.json", "synthesis.json",
                                           "arms.json", "manifest.json") if (draw / f).exists()),
                      *sorted(draw.glob("*.run")), *sorted((draw / "controls").glob("*.json")),
                      *sorted((draw / "controls").glob("*.run"))]:
                pins.file(it, f)
            for pack in sorted(q.parent for q in draw.rglob("qlpack.yml") if q.resolve().is_relative_to(draw.resolve())):
                pins.tree(it, pack)
                packs.append(pins.shown(pack))
        it["values"] = {"role": role, "query_packs": len(packs), "draws": sorted(d.name for d in root.glob("*-d[0-9]*") if d.is_dir()),
                        "cut": sorted(p.stem for p in (root / "cuts").glob("d*.json"))} | (
                           {"audit": audit} if audit is not None else {})
    it = pins.item("switch records", "any switch (the cuts are each schedule's cuts/ records)")
    for f in sorted((data / "switch").glob("*.json")):
        pins.file(it, f)
    it = pins.item("label chains", "each subject's label-chain marker (labels/<CVE>.json, lwt.stage6_labels) and, once "
                                   "the final disposition is made, labels/final.json")
    for f in sorted((data / "labels").glob("*.json")):
        pins.file(it, f)
    exported_targets = [e.get("target") for e in (assembly or {}).get("exported", [])]
    it["missing"] += [f"{pins.shown(data / 'labels' / f'{cve}.json')}: no label-chain marker for an exported target"
                      for cve in exported_targets if not (data / "labels" / f"{cve}.json").exists()
                      and not pins.skipped(data / "labels" / f"{cve}.json")]
    it["values"] = {"markers": sorted(f.stem for f in (data / "labels").glob("CVE-*.json")),
                    "final": (data / "labels" / "final.json").exists()}
    amendments(pins, args)


def amendments(pins: Pins, args: argparse.Namespace) -> None:
    """The amendments after the freeze (review S6-A2-004): the sections of the decision log that decided them (the
    list's `decisions`: D-073, and D-074 for amendment 4), and for each amendment in the committed list
    (configs/stage6_amendments.yaml) its reviewed commit, resolved in this checkout, and each review round's prompt,
    launch record and review ($LWT_DATA_ROOT/reviews/<folder>/). An amendment is missing until its last round passed
    and this checkout holds its commit."""
    it = pins.item("amendments", "the amendments after the freeze: the decisions' text, each amendment's reviewed "
                                 "commit, and each review round's prompt, launch record and review")
    pins.file(it, args.amendments)
    pins.file(it, args.decision_log)
    listed = yaml.safe_load(args.amendments.read_text()) if args.amendments.is_file() else {}
    text = sections(args.decision_log.read_text()) if args.decision_log.is_file() else {}
    decided = {}
    for decision in listed.get("decisions") or []:
        heading = next((h for h in text if h.startswith(f"{decision}:")), None)
        decided[decision] = heading and {"heading": heading, "sha256": text[heading]}
        if heading is None:
            it["missing"].append(f"{pins.shown(args.decision_log)}: no {decision} section")
    rows = []
    for a in listed.get("amendments") or []:
        n, commit = a["amendment"], git(pins.repo, "rev-parse", "--verify", "--quiet", f"{a['commit']}^{{commit}}")
        held = bool(commit) and subprocess.run(["git", "-C", str(pins.repo), "merge-base", "--is-ancestor", commit,
                                                "HEAD"], capture_output=True).returncode == 0
        if not commit:
            it["missing"].append(f"amendment {n}: commit {a['commit']} is not in this repository")
        elif not held:
            it["missing"].append(f"amendment {n}: this checkout does not hold its reviewed commit {commit[:12]}")
        rounds = {}
        for folder in a.get("reviews") or []:
            root = pins.paths.data / "reviews" / folder
            for f in (root / "prompt.md", *sorted(root.glob("launch-*.json"))):
                pins.file(it, f)
            reviews = sorted(root.glob("review-*.json"))
            for f in reviews:
                pins.file(it, f)
            rounds[folder] = {f.name: json.loads(f.read_text()).get("verdict") for f in reviews}
            if not reviews:
                it["missing"].append(f"amendment {n}: {pins.shown(root)} holds no review")
        last = rounds.get((a.get("reviews") or [None])[-1]) or {}
        if not last or set(last.values()) != {"pass"}:
            it["missing"].append(f"amendment {n}: its last review round has not passed ({last or 'none'})")
        rows.append({"amendment": n, "what": a.get("what"), "commit": commit or a["commit"], "in_checkout": held,
                     "reviews": rounds})
    it["values"] = {"decisions": decided, "amendments": rows}


# -- the record ----------------------------------------------------------------------------------------------------------

def record(pins: Pins, args: argparse.Namespace, kind: str, argv: list[str]) -> dict:
    from lwt.evaluate import opened_by
    from lwt.evaluate_parity import manifest_gaps
    _, opened = opened_by(freeze if kind == "freeze manifest" else pre_scoring, pins, args)
    files, trees = pins.pinned()
    unpinned, _ = manifest_gaps(opened, files, trees, [pins.paths.data.resolve(), pins.repo.resolve()],
                                [Path(p).resolve() for p in (sys.prefix, sys.base_prefix)])
    body = {"kind": f"Stage 6 {kind}", "protocol": "docs/STAGE6_PROTOCOL.md §7", "dry_run": args.dry_run,
            "at": args.at or datetime.now(SGT).isoformat(timespec="seconds"), "command": command_line(argv),
            "skipped_subjects": sorted(pins.skip), "items": pins.items,
            "audit": {"opened_not_pinned": [pins.shown(p) for p in unpinned]}}
    body["sha256"] = hashlib.sha256(json.dumps(body["items"], sort_keys=True).encode()).hexdigest()
    return body


def markdown(body: dict) -> str:
    out = [f"# {body['kind']}{' (dry run)' if body['dry_run'] else ''}", "",
           f"Generated by `{body['command']}` at {body['at']} ({body['protocol']}). SHA-256 of the items: "
           f"`{body['sha256']}`. Files are hashed by path; nothing under the evaluator registry, the subjects' "
           "sources and repositories, the variants' trees or the CodeQL databases is opened.", "",
           "| Item | What §7 names | Files | Trees | Missing |", "|---|---|---|---|---|"]
    for it in body["items"]:
        out.append(f"| {it['item']} | {it['what']} | {len(it['files'])} | {len(it['trees'])} | "
                   f"{len(it['missing'])} |")
    missing = [(it["item"], m) for it in body["items"] for m in it["missing"]]
    out += ["", "## Missing or not in order", ""] + ([f"- {i}: {m}" for i, m in missing] or ["None."])
    skipped = [(it["item"], s) for it in body["items"] for s in it["skipped"]]
    if skipped:
        out += ["", f"## Skipped ({', '.join(body['skipped_subjects'])})", "",
                *(f"- {i}: {s}" for i, s in skipped)]
    out += ["", "## Audit", "", "Files opened under the data root or the repository that the record does not pin: "
            + (", ".join(body["audit"]["opened_not_pinned"]) or "none") + ".", ""]
    return "\n".join(out)


def command_line(argv: list[str]) -> str:
    return " ".join(["python scripts/stage6_freeze_manifest.py", *argv]).replace(
        str(LwtPaths.from_env().data), "$LWT_DATA_ROOT")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--pre-scoring", action="store_true", help="the record before hidden scoring, not the freeze")
    ap.add_argument("--dry-run", action="store_true", help="no approval needed; written as *.dryrun.*")
    ap.add_argument("--approved-at", help="the approval's time (ISO 8601)")
    ap.add_argument("--approved-by", help="who approved")
    ap.add_argument("--at", help="the record's time (default: now)")
    ap.add_argument("--batch", default="main", help="the library batch whose fits are frozen")
    ap.add_argument("--table-generator", default=TABLE_GENERATOR, help="REV:PATH of the table generator")
    ap.add_argument("--commands", type=Path, default=REPO_ROOT / "docs" / "STAGE6_RUNBOOK.md",
                    help="the frozen command sequence (its indented lines are the commands)")
    ap.add_argument("--bundle", type=Path, help="the assembled export (--pre-scoring; default: "
                                                "$LWT_DATA_ROOT/data/stage6/export)")
    ap.add_argument("--schedule", action="append", default=[], help="a Stage 6 schedule's name (--pre-scoring)")
    ap.add_argument("--skip", action="append", default=[], help="a subject whose files are not opened")
    ap.add_argument("--amendments", type=Path, default=REPO_ROOT / "configs" / "stage6_amendments.yaml",
                    help="the amendments after the freeze: reviewed commits and review folders (--pre-scoring)")
    ap.add_argument("--decision-log", type=Path, default=REPO_ROOT / "DECISIONS.md",
                    help="the decision log that holds the amendments' decision (--pre-scoring)")
    ap.add_argument("--out", type=Path, default=REPO_ROOT / "reports" / "stage6")
    argv = sys.argv[1:] if argv is None else argv
    args = ap.parse_args(argv)
    if not args.dry_run and not args.pre_scoring and not args.approved_at:
        ap.error("the freeze needs --approved-at (or --dry-run)")
    paths = LwtPaths.from_env()
    args.bundle = args.bundle or paths.data / "data" / "stage6" / "export"
    protect(paths)
    kind = "pre-scoring record" if args.pre_scoring else "freeze manifest"
    body = record(Pins(paths, REPO_ROOT, frozenset(args.skip)), args, kind, argv)
    name = ("pre_scoring_record" if args.pre_scoring else "freeze_manifest") + (".dryrun" if args.dry_run else "")
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / f"{name}.json").write_text(json.dumps(body, indent=1, sort_keys=True) + "\n")
    (args.out / f"{name}.md").write_text(markdown(body))
    missing = sum(len(it["missing"]) for it in body["items"])
    print(f"{args.out / name}.json: {len(body['items'])} items, {sum(len(it['files']) for it in body['items'])} files, "
          f"{sum(len(it['trees']) for it in body['items'])} trees, {missing} missing, sha256 {body['sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
