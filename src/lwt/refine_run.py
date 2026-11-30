"""Condition R for one target: alternatives, disputed challenges, refinement, freeze (handoff §11.3–11.4).

The rules are lwt.refine's; the provisional choices (families, labels, probes) are D-034's.

    python -m lwt.refine_run --seed-run RUN_ID --run-id ID [--random-seed N]

1. The seed is a QLCoder run's accepted query. The same harness and model
   write up to two alternatives (prompts/r/alternatives.md).
2. Every candidate runs on the reference pair, the probes and the
   developmental challenges. A candidate counts only if it separates the
   reference pair (QLCoder's rule); duplicates are dropped.
3. The most disputed labelled developmental challenges, or a seeded random
   choice, become examples: expected against the seed's prediction.
4. While the current query misses an example, the agent revises it
   (prompts/r/refine.md), at most max_refinement_rounds times. A revision
   replaces it only if lwt.refine.admit allows it.
5. The final query is frozen and run with the seed on the final families.

Without a labelled developmental challenge no window runs, since alternatives
exist only to find disputed challenges (D-034 rule 4): the seed, evaluated on
the reference pair and the probes, stays the final query.

The agent sees the seed, the CVE diff QLCoder gets (fix.cve.diff, as fix.diff;
D-041, D-047) and the selected examples' files, never a final family.
Everything is recorded in runs/<ID>/r_summary.json, and the final families'
predictions in reports/r/<ID>.csv.

Stage 5 builds memory with the same loop (docs/STAGE5_DESIGN.md §3.3):
- unit "component": the windows rewrite only the seed's component library
  (prompts/memory/), and every candidate or revision is the current frozen
  pack with only that library replaced (`assemble`);
- candidates_from: another run's frozen candidates replace the alternatives
  window, so that RM_RANDOM differs from RM only in its selection;
- admit_extra: a further admission check (the component's integration recheck).
"""

from __future__ import annotations

import argparse
import csv
import json
import shutil
import sys
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from lwt.config import REPO_ROOT, LwtPaths, load_project_config
from lwt.provenance import file_sha256, tree_digest
from lwt.qlfiles import agent_files, freeze_query, pack_root, pack_text
from lwt.refine import Candidate, Example, History, admit, dedup, disagreement, select

DEVELOPMENTAL = ("T00", "T01", "T03")                      # D-034
RULES = "D-034 families and labels; D-036 probes (no regression on any probe); D-037 QLCoder's rule decides"
PROBES = ("VULN", "FIX", "T03")                            # D-034: oracle programs, labels shown by execution
UNITS = {"query": ("r", ".ql"), "component": ("memory", ".qll")}   # what a window rewrites: prompts/<dir>, file suffix
SEED_NOT_SEPARATED = "the seed does not separate the reference pair"   # the one stop that is no error: R cannot run
SEED_NOT_RUN = "harness: the seed did not run on the reference pair"   # its evaluation was lost: a harness error


@dataclass(frozen=True)
class Case:
    case_id: str
    kind: str                       # "reference" | "probe" | "developmental" | "final"
    source: Path
    db: Any                         # lwt.codeql_runner.DbRecord
    target_methods: tuple[str, ...]
    sink_methods: tuple[str, ...] = ()
    expected: bool | None = None    # should the query flag it? None: no usable label (D-034)
    row: dict | None = None         # the private label row, for reports


Ask = Callable[[str, str], None]                            # (phase, prompt): one agent window in the workspace
# (frozen query, case) -> flagged under QLCoder's patched-method rule, and with the write method also counted.
# The first decides everything in R; the second is recorded beside it (D-037).
Predict = Callable[[Path, Case], "tuple[bool | None, bool | None]"]
# (frozen revision, its predictions) -> further reasons why it may not replace the current query.
AdmitExtra = Callable[[Path, Mapping[str, "bool | None"]], "list[str]"]


def seed_workspace(seed: Path, ws: Path, name: str) -> None:
    """Copy a frozen query's pack into the agent's workspace: its libraries with their layout, and the
    query as NAME. Queries in a subdirectory of their pack are not supported (none of QLCoder's are)."""
    root = pack_root(seed)
    if seed.parent != root:
        raise ValueError(f"{seed} is not at its pack root")
    shutil.copytree(root, ws, dirs_exist_ok=True, ignore=shutil.ignore_patterns("qlpack.yml", "query.ql"))
    shutil.copy2(seed, ws / name)


def reset_workspace(ws: Path, query: Path, name: str) -> None:
    """The workspace's QL files become exactly QUERY's frozen pack, with QUERY as NAME, so nothing an
    earlier window wrote (a rejected revision's library, say) reaches the next one (review S4-004)."""
    for f in agent_files(ws):
        f.unlink()
    seed_workspace(query, ws, name)


def assemble(query: Path, library: Path, out: Path) -> Path:
    """QUERY's pack frozen under OUT with only its component replaced by LIBRARY: a candidate or revision of the
    component unit, which takes nothing else from the workspace. The component sits at the pack root."""
    from lwt.components import COMPONENT
    frozen = freeze_query(query, out)
    shutil.copy2(library, out / f"{COMPONENT}.qll")
    return frozen


def _freeze(unit: str, current: Path, written: Path, out: Path) -> Path:
    """A file a window wrote, frozen under OUT: a whole query with its workspace's libraries, or (unit
    "component") CURRENT's pack with only its component replaced."""
    return assemble(current, written, out) if unit == "component" else freeze_query(written, out)


def separated(preds: dict, reference: Sequence[Case]) -> bool:
    return all(preds.get(c.case_id) is c.expected for c in reference)


def evaluate(predict: Predict, query: Path, cases: Sequence[Case]) -> tuple[dict, dict]:
    """QUERY's predictions on CASES under QLCoder's rule (they decide), and with the sink (recorded)."""
    both = {c.case_id: predict(query, c) for c in cases}
    return {k: v[0] for k, v in both.items()}, {k: v[1] for k, v in both.items()}


def _outcome(flagged: bool | None) -> str:
    return {True: "an alert", False: "no alert", None: "an error (the query did not run)"}[flagged]


def run_r(*, seed: Path, ws: Path, out: Path, repository: str, cve: str, target: str,
          reference: Sequence[Case], probes: Sequence[Case], dev: Sequence[Case],
          ask: Ask, predict: Predict, limits: dict, random_seed: int | None = None, unit: str = "query",
          candidates_from: Mapping[str, Path] | None = None, admit_extra: AdmitExtra | None = None) -> dict:
    """The R loop for one target. Returns its record; "final" is the final frozen query.

    UNIT is what the windows rewrite: the whole query, or only its component. CANDIDATES_FROM (name -> frozen
    query) replaces the alternatives window. ADMIT_EXTRA may reject a revision that lwt.refine.admit allows.
    A RuntimeError from a window (an isolation violation, a rate limit, an exhausted budget) stops the run
    with everything recorded so far and no final query (review S4-007).
    """
    record: dict[str, Any] = {"candidates": [], "selected": [], "examples": [], "rounds": [], "no_window": None,
                              "stopped": None, "final": None}
    try:
        _loop(record, seed=seed, ws=ws, out=out, fill={"repository": repository, "cve": cve, "target": target},
              reference=reference, probes=probes, dev=dev, ask=ask, predict=predict, limits=limits,
              random_seed=random_seed, unit=unit, candidates_from=candidates_from, admit_extra=admit_extra)
    except RuntimeError as e:
        record["stopped"], record["final"] = str(e), None
    return record


def _loop(record: dict, *, seed: Path, ws: Path, out: Path, fill: dict, reference: Sequence[Case],
          probes: Sequence[Case], dev: Sequence[Case], ask: Ask, predict: Predict, limits: dict,
          random_seed: int | None, unit: str, candidates_from: Mapping[str, Path] | None,
          admit_extra: AdmitExtra | None) -> None:
    prompt_dir, suffix = UNITS[unit]
    prompts = REPO_ROOT / "prompts" / prompt_dir
    cases = [*reference, *probes, *dev]
    # The seed is the frozen input, evaluated before any window: nothing the agent does to seed.ql or to the
    # libraries in its workspace changes it (review S4-004).
    preds, sink = evaluate(predict, seed, cases)
    record["candidates"].append({"name": "seed", "valid": separated(preds, reference), "query": str(seed),
                                 "predictions": preds, "with_sink": sink})
    if any(preds.get(c.case_id) is None for c in reference):   # an evaluation lost, not a result (D-057)
        raise RuntimeError(SEED_NOT_RUN)
    if not record["candidates"][0]["valid"]:
        record["stopped"] = SEED_NOT_SEPARATED
        return
    valid = [Candidate("seed", pack_text(seed), preds)]
    record["final"] = str(seed)
    labelled = [c for c in dev if c.expected is not None]
    if not labelled:            # alternatives exist only to find disputed challenges (D-034 rule 4)
        record["no_window"] = "no_developmental_cases"
        return

    if candidates_from is None:
        seed_workspace(seed, ws, "seed.ql")
        ask("r_alternatives", (prompts / "alternatives.md").read_text().format(**fill))
        produced = {f"alt{i}": ws / f"alt{i}{suffix}" for i in range(1, int(limits["max_candidates"]) + 1)}
    else:                       # another run's frozen candidates: RM_RANDOM reuses RM's (handoff §12)
        produced = dict(candidates_from)
    for name, written in produced.items():
        if not written.exists():
            record["candidates"].append({"name": name, "valid": False, "why": "not written"})
            continue
        frozen = written if candidates_from is not None else _freeze(unit, seed, written, out / "candidates" / name)
        preds, sink = evaluate(predict, frozen, cases)
        ok = separated(preds, reference)
        record["candidates"].append({"name": name, "valid": ok, "query": str(frozen), "predictions": preds,
                                     "with_sink": sink, "why": None if ok else "does not separate the reference pair"})
        if ok:
            valid.append(Candidate(name, pack_text(frozen), preds))

    kept = dedup(valid, [c.case_id for c in (*probes, *dev)])
    record["deduplicated"] = [c.name for c in kept]
    scores = disagreement(kept, [c.case_id for c in labelled])
    record["disagreement"] = scores
    record["selected"] = select(scores, int(limits["additional_label_budget"]), seed=random_seed)
    by_id = {c.case_id: c for c in labelled}
    history = History()
    for cid in record["selected"]:
        history.add(Example(cid, expected=bool(by_id[cid].expected), observed=valid[0].predictions[cid]))
    record["examples"] = [vars(e) | {"counterexample": e.counterexample} for e in history.examples]

    expected_probes = {c.case_id: bool(c.expected) for c in probes}   # no regression on any probe (D-036)
    current, current_preds = seed, dict(valid[0].predictions)
    for rnd in range(1, int(limits["max_refinement_rounds"]) + 1):
        if not history.failures(current_preds):
            break
        reset_workspace(ws, current, "current.ql")
        lines = []
        for i, e in enumerate(history.examples, 1):
            case = by_id[e.case]
            file, method = case.target_methods[0].split("::")
            dst = ws / "examples" / str(i) / Path(file).name
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(case.source / file, dst)
            lines.append(f"- `{dst.relative_to(ws)}`, method `{method}`: expected {_outcome(e.expected)}; "
                         f"the query gives {_outcome(current_preds.get(e.case))}.")
        ask(f"r_refine_{rnd}", (prompts / "refine.md").read_text().format(**fill, examples="\n".join(lines)))
        written = ws / f"revised{suffix}"
        if not written.exists():
            record["rounds"].append({"round": rnd, "admitted": False, "why": [f"no {written.name} written"]})
            continue
        revised = _freeze(unit, current, written, out / f"revision-{rnd}")
        preds, sink = evaluate(predict, revised, [*reference, *probes, *(by_id[e.case] for e in history.examples)])
        ok, why = admit(preds, reference_separated=separated(preds, reference), history=history,
                        probes=expected_probes, current=current_preds)
        if ok and admit_extra is not None:          # a revision that admit refused needs no further analyses
            why = admit_extra(revised, preds)
            ok = not why
        record["rounds"].append({"round": rnd, "admitted": ok, "why": why, "query": str(revised),
                                 "predictions": preds, "with_sink": sink})
        if ok:
            current, current_preds = revised, preds
            record["final"] = str(current)


# -- wiring: cases from the repository's artifacts, agents through lwt.harness --------------------------------

def reference_cases(paths: LwtPaths, cve: str) -> list[Case]:
    """CVE's reference pair, vulnerable then fixed. Its target methods are its SubjectSpec's, or else upstream's
    fix methods (fix_info) declared in that version, matched as condition S matches them."""
    from lwt.challenges import SUBJECTS
    from lwt.protocol_a import fix_methods, load_db, present_methods

    spec = SUBJECTS.get(cve)
    fixes = () if spec else fix_methods(cve)
    manifest = json.loads((paths.data / "data" / "subjects" / "manifests" / f"{cve}.json").read_text())
    cases = []
    for v in ("vulnerable", "fixed"):
        src = paths.data / "data" / "subjects" / "src" / cve / v
        targets = (f"{spec.file}::{spec.method}",) if spec else tuple(present_methods(src, fixes))
        cases.append(Case(f"reference-{v}", "reference", src, load_db(Path(manifest[f"{v}_db"])), targets,
                          tuple(spec.sink_methods) if spec else (), v == "vulnerable"))
    return cases


def public_target_methods(paths: LwtPaths, cve: str) -> dict[str, tuple[str, ...]]:
    """CVE's target methods in each reference version from public inputs only: upstream's fix methods (fix_info) declared
    in that version, never a SubjectSpec's. What QLCoder's own pair test uses (`public_reference_cases`)."""
    from lwt.protocol_a import fix_methods, present_methods

    fixes = fix_methods(cve)
    return {v: tuple(present_methods(paths.data / "data" / "subjects" / "src" / cve / v, fixes))
            for v in ("vulnerable", "fixed")}


def public_reference_cases(paths: LwtPaths, cve: str) -> list[Case]:
    """CVE's reference pair from public inputs only: upstream's fix methods (fix_info) declared in each version, never a
    SubjectSpec, so a label builder's specification cannot reach a target-side step (Stage 6, design review S6-003)."""
    from lwt.protocol_a import load_db

    methods = public_target_methods(paths, cve)
    manifest = json.loads((paths.data / "data" / "subjects" / "manifests" / f"{cve}.json").read_text())
    cases = []
    for v in ("vulnerable", "fixed"):
        src = paths.data / "data" / "subjects" / "src" / cve / v
        cases.append(Case(f"reference-{v}", "reference", src, load_db(Path(manifest[f"{v}_db"])), methods[v], (),
                          v == "vulnerable"))
    return cases


def probe_cases(paths: LwtPaths, runner) -> list[Case]:
    """The oracle's probe programs (D-034, D-036) and their databases, which every target shares. A probe's source
    tree is written aside and published whole by one rename, so a concurrent caller never sees it half written,
    and the runner builds each database once (review S5-002)."""
    from lwt.codeql_runner import DbSpec
    from lwt.oracle import FAMILIES, java_source

    probes = []
    for family in PROBES:
        src = paths.data / "data" / "probes" / family / "src"
        if not src.exists():
            tmp = src.with_name(f".src-{uuid.uuid4().hex[:8]}")
            tmp.mkdir(parents=True)
            (tmp / "Extractor.java").write_text(java_source(family))
            try:
                tmp.rename(src)
            except OSError:                 # another caller published it first
                shutil.rmtree(tmp)
        db = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record"),
                                          build_recipe={"dependency_network": "none", "runner": "host"}))
        probes.append(Case(f"probe-{family}", "probe", src, db, ("Extractor.java::extract",), (),
                           FAMILIES[family][0] == "vulnerable"))
    return probes


def load_cases(paths: LwtPaths, runner, cve: str, *,
               final: bool = True) -> tuple[list[Case], list[Case], list[Case], list[Case]]:
    """Reference pair, probes, developmental and final challenges of CVE (D-034). A subject without challenge
    files has neither kind of challenge. With FINAL false no final challenge is loaded (construction)."""
    from lwt.protocol_a import load_db

    reference = reference_cases(paths, cve)
    probes = probe_cases(paths, runner)
    root = paths.data / "data" / "challenges"
    if not (root / f"{cve}.public.jsonl").exists():
        return reference, probes, [], []
    public = {r["challenge_id"]: r for r in map(json.loads, (root / f"{cve}.public.jsonl").read_text().splitlines())}
    dbs = {r["challenge_id"]: r for r in map(json.loads, (root / f"{cve}.dbs.jsonl").read_text().splitlines())}
    with (paths.private_evaluation / f"{cve}.labels.csv").open() as f:
        labels = {r["challenge_id"]: r for r in csv.DictReader(f)}
    dev, finals = [], []
    for cid, ch in public.items():
        lab = labels[cid]
        developmental = lab["family"] in DEVELOPMENTAL
        if not (developmental or final):
            continue
        agreed = lab["label_cve"] == lab["label_strict"]
        case = Case(cid, "developmental" if developmental else "final", Path(ch["source"]),
                    load_db(Path(dbs[cid]["db"])) if dbs.get(cid, {}).get("db") else None,
                    tuple(ch["target_methods"]), tuple(ch.get("sink_methods") or ()),
                    (lab["label_cve"] == "vulnerable") if agreed and developmental else None, lab)
        (dev if developmental else finals).append(case)
    return reference, probes, dev, finals


class Target:
    """One target's setup for an agent-driven step (R, component extraction, Stage 5 construction): a fresh run
    directory and workspace with the CVE diff, the seed run's harness and model with QLCoder's tools, and the
    cases. The seed is the seed run's accepted query, or SEED_QUERY (a stored component version's pack);
    with FINAL false no final challenge is loaded. Without REQUIRE_ACCEPTED a run that accepted no query may seed
    a step on SEED_QUERY (Stage 6 factors a rejected run's last compiling query, a labelled diagnostic). Without
    RETRIEVAL the windows get the CodeQL language server only, and no corpus copy (Stage 6; review S6-L01); every
    earlier condition keeps retrieval, so Stage 5's simple-memory control runs as it ran."""

    diff: dict | None = None            # the CVE diff the workspace gets: its path and SHA-256
    seed_query: str | None = None       # what the seed was frozen from

    def __init__(self, seed_run: str, run_id: str, *, stage: str, condition: str, corpus: Path | None = None,
                 seed_query: Path | None = None, final: bool = True, public_only: bool = False,
                 require_accepted: bool = True, retrieval: bool = True):
        from lwt.budget import Caps, Ledger
        from lwt.codeql_runner import CodeQLRunner
        from lwt.harness import load_cli_pins
        from lwt.mcp import mcp_servers
        from lwt.qlcoder_adapter import keep_only_own_nvd

        from lwt.provenance import code_state
        self.code = code_state(REPO_ROOT)                    # as the run starts, not after it (review S4-006)
        self.paths, self.limits = LwtPaths.from_env(), dict(load_project_config()["limits"])
        self.seed_summary = json.loads((self.paths.runs / seed_run / "run_summary.json").read_text())
        if require_accepted and not self.seed_summary.get("accepted"):
            raise SystemExit(f"{seed_run} has no accepted query")
        self.seed_run, self.run_id, self.stage, self.condition = seed_run, run_id, stage, condition
        self.cve, self.harness, self.model = (self.seed_summary[k] for k in ("cve", "harness", "model"))
        self.run_dir = self.paths.runs / run_id
        if self.run_dir.exists():
            raise SystemExit(f"run {run_id} already exists")
        self.ws, self.out = self.run_dir / "work", self.run_dir / "out"
        self.ws.mkdir(parents=True)
        corpus = corpus or self.paths.data / "data" / "corpus" / "corpus-20261111"
        self.corpus = None
        if retrieval:
            self.corpus = {"path": str(corpus), "manifest_sha256": file_sha256(corpus / "MANIFEST.json")}
            shutil.copytree(corpus / "chroma", self.run_dir / "corpus")
            keep_only_own_nvd(self.run_dir / "corpus", self.cve)
        shutil.copy2(REPO_ROOT / "upstream" / "qlcoder" / "qlpack.yml", self.ws / "qlpack.yml")
        self.manifest = json.loads((self.paths.data / "data" / "subjects" / "manifests" / f"{self.cve}.json").read_text())
        diff = self.paths.data / "data" / "subjects" / "src" / self.cve / "fix.cve.diff"   # Q's diff (D-041, D-047)
        shutil.copy2(diff, self.ws / "fix.diff")
        self.diff = {"path": str(diff), "sha256": file_sha256(diff)}
        self.servers = mcp_servers(self.paths, workspace=self.ws, corpus_copy=self.run_dir / "corpus",
                                   corpus_home=corpus / "home", private=self.run_dir / "mcp", retrieval=retrieval)
        self.runner = CodeQLRunner(self.paths, self.paths.tools / "codeql-2.22.2" / "codeql")
        self.seed_query = str(seed_query or self.seed_summary["final_query"])
        self.seed = freeze_query(Path(self.seed_query), self.out / "seed-source")   # with its libraries
        if public_only:     # Stage 6 target-side steps: the public reference pair and nothing else (S6-003)
            self.reference, self.probes, self.dev, self.final = public_reference_cases(self.paths, self.cve), [], [], []
        else:
            self.reference, self.probes, self.dev, self.final = load_cases(self.paths, self.runner, self.cve,
                                                                           final=final)
        self.ledger, self.pins = Ledger(self.paths.ledger), load_cli_pins(self.paths)
        self.caps = Caps(max_tokens_per_run=self.limits.get("run_total_tokens"))
        wall = self.limits.get("run_wall_clock_s")
        self.deadline = time.monotonic() + float(wall) if wall else None     # the run's wall clock (S4-003)
        self.invocations: list[dict] = []
        self.evaluations: list[dict] = []                    # every query run on a case, with its result key
        file, method = self.reference[0].target_methods[0].split("::")
        self.fill = {"repository": self.manifest["repository"], "cve": self.cve, "target": f"{method} in {Path(file).name}"}

    def ask(self, phase: str, prompt: str) -> None:
        """One agent window in the workspace (the harness keeps the prompt with the invocation).

        Raises RuntimeError, which ends the run, on an isolation violation, a rate limit, or an exhausted
        run budget: the token total (also checked by the ledger before the window) or the wall clock,
        which also cuts the window's timeout (review S4-003). A window's own timeout or turn limit only
        ends the window. Every stop's message starts with its error kind, as the adapter's do: a window
        the ledger refuses is "budget", one the harness refuses (a changed CLI pin, say) has its kind.
        """
        from lwt.budget import BudgetError
        from lwt.harness import AgentRequest, HarnessError, run_agent
        from lwt.qlcoder_adapter import CLAUDE_DISALLOWED, CLAUDE_TOOLS
        from lwt.schemas import ErrorKind
        timeout_s = float(self.limits["context_window_timeout_s"])
        if self.deadline is not None:
            if self.deadline - time.monotonic() <= 0:
                raise RuntimeError("budget: run wall clock exhausted")
            timeout_s = min(timeout_s, self.deadline - time.monotonic())
        req = AgentRequest(harness=self.harness, model=self.model, prompt=prompt, run_id=self.run_id, workspace=self.ws,
                           stage=self.stage, role=phase, task_id=self.cve, condition=self.condition,
                           mcp_servers=self.servers, builtin_tools=CLAUDE_TOOLS if self.harness == "claude-code" else (),
                           disallowed_tools=CLAUDE_DISALLOWED,
                           max_turns=int(self.limits["max_turns_per_context_window"]), timeout_s=timeout_s,
                           reasoning_effort=self.reasoning_effort)
        start = time.monotonic()
        try:
            res = run_agent(req, paths=self.paths, ledger=self.ledger, caps=self.caps, pins=self.pins)
        except BudgetError as e:                    # e.g. a window whose usage is unknown leaves the cap unchecked
            raise RuntimeError(f"{ErrorKind.BUDGET.value}: {e}") from e
        except HarnessError as e:
            raise RuntimeError(f"{e.kind.value}: {e}") from e
        events = getattr(res, "events_path", None)            # the window's startup record and events (S6-L01)
        self.invocations.append({"phase": phase, "invocation_id": res.invocation_id,
                                 "events": str(events) if events else None,
                                 "stopped_by": res.stopped_by,
                                 "error_kind": res.error_kind.value if res.error_kind else None,
                                 "violations": res.violations, "timeout_s": round(timeout_s),
                                 "wall_s": round(time.monotonic() - start, 3)})
        if res.error_kind in (ErrorKind.ISOLATION_VIOLATION, ErrorKind.RATE_LIMITED):
            raise RuntimeError(f"{res.error_kind.value}: {res.violations or res.stopped_by}")
        if res.error_kind is ErrorKind.BUDGET and (res.stopped_by or "").startswith("token budget"):
            raise RuntimeError(f"budget: run token total: {res.stopped_by}")
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise RuntimeError("budget: run wall clock exhausted")

    @property
    def reasoning_effort(self) -> str:
        return (self.seed_summary.get("provenance") or {}).get("reasoning_effort", "medium")

    def provenance(self, rules: str) -> dict:
        """What produced the run (review S4-006): our code, configuration and prompts as the run started, the
        corpus, the CVE diff, the CLI and model, the limits and rules, the seed with its query and pack digests,
        and every case's database: request key, source digest and content digest (two builds of one request
        can differ). The evaluations log has each result key."""
        cases = [*self.reference, *self.probes, *self.dev, *self.final]
        return {"code": self.code, "corpus": self.corpus, "diff": self.diff,
                "cli": {"harness": self.harness, "version": self.pins[self.harness].version},
                "model": self.model, "reasoning_effort": self.reasoning_effort, "limits": self.limits, "rules": rules,
                "seed_run": self.seed_run, "seed_query": self.seed_query, "seed_sha256": file_sha256(self.seed),
                "seed_pack_digest": tree_digest(pack_root(self.seed)),
                "cases": {c.case_id: {"kind": c.kind, "db": c.db.key if c.db else None,
                                      "source_digest": c.db.spec.source_digest if c.db else None,
                                      "content_sha256": self.runner.content_digest(c.db) if c.db else None}
                          for c in cases}}

    def predict_row(self, query: Path, case: Case) -> dict:
        row = case_row(self.runner, query, case)
        self.evaluations.append({"query": str(query), "query_sha256": file_sha256(query), "case": case.case_id,
                                 **{k: row.get(k) for k in ("result_key", "positive", "positive_with_sink",
                                                             "error_kind")}})
        return row

    def predict(self, query: Path, case: Case) -> tuple[bool | None, bool | None]:
        row = self.predict_row(query, case)
        return row["positive"], row.get("positive_with_sink")

    def final_rows(self, queries: dict[str, Path]) -> list[dict]:
        """Protocol A on the final families for each named frozen query."""
        rows = []
        for case in self.final:
            row = {k: case.row[k] for k in ("challenge_id", "base", "family", "escapes", "label_cve", "label_strict",
                                             "label_status")}
            for name, query in queries.items():
                r = self.predict_row(query, case)
                row[name], row[f"{name}_with_sink"] = r["positive"], r.get("positive_with_sink")
            rows.append(row)
        return rows


def case_row(runner, query: Path, case: Case) -> dict:
    """Frozen QUERY on CASE (lwt.protocol_a.predict). A case without a database is an error, never a negative."""
    from lwt.protocol_a import predict
    if case.db is None:
        return {"positive": None, "positive_with_sink": None, "error_kind": "build"}
    return predict(runner, query, {"challenge_id": case.case_id, "source": str(case.source),
                                   "target_methods": list(case.target_methods),
                                   "sink_methods": list(case.sink_methods)}, case.db)


def write_csv(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--seed-run", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--random-seed", type=int, default=None, help="random selection (the control) instead of disagreement")
    ap.add_argument("--corpus", type=Path, default=None)
    args = ap.parse_args(argv)
    t = Target(args.seed_run, args.run_id, stage="stage4-r", condition="R", corpus=args.corpus)
    record = run_r(seed=t.seed, ws=t.ws, out=t.out, **t.fill, reference=t.reference, probes=t.probes,
                   dev=t.dev, ask=t.ask, predict=t.predict, limits=t.limits, random_seed=args.random_seed)
    if record.get("final") and t.final:
        write_csv(REPO_ROOT / "reports" / "r" / f"{args.run_id}.csv",
                  t.final_rows({"seed": t.seed, "final": Path(record["final"])}))
    summary = {"run_id": args.run_id, "seed_run": args.seed_run, "cve": t.cve, "harness": t.harness, "model": t.model,
               "selection": "random" if args.random_seed is not None else "disagreement",
               "random_seed": args.random_seed, "developmental_families": DEVELOPMENTAL, "probes": PROBES,
               "provenance": t.provenance(RULES), "invocations": t.invocations, **record,
               "evaluations": t.evaluations}
    (t.run_dir / "r_summary.json").write_text(json.dumps(summary, indent=2, default=str))
    print(json.dumps({k: summary.get(k) for k in ("run_id", "selected", "stopped", "final")}, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
