"""Stage 5 wiring with fake agents and fake evaluations: no model, no CodeQL (lwt.memory_run, and the adapter's
memory seams; docs/STAGE5_DESIGN.md §12)."""

from __future__ import annotations

import asyncio
import fcntl
import itertools
import json
import logging
import re
import shutil
import sys
import time
import types
from collections import Counter
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest

import lwt.qlcoder_adapter as adapter
from lwt import memory, memory_run
from lwt.budget import Caps, Ledger, Usage
from lwt.config import REPO_ROOT, LwtPaths
from lwt.harness import AgentRequest
from lwt.process import CVE_LOCK_ENV
from lwt.provenance import file_sha256, tree_digest
from lwt.qlfiles import freeze_query, frozen_query, mirror, pack_root
from lwt.refine_run import SEED_NOT_RUN, SEED_NOT_SEPARATED, Case
from lwt.schemas import AdmissionState, Applicability, BillingChannel, SchemaError
from test_extra_targets import main_study

CVE, MODEL = "CVE-2018-1002200", "claude-sonnet-5-5"            # a development subject in configs/split.yaml
SEED = f"q-{CVE}-{MODEL}-20261112-190000"
# The memory block the tests run under, pinned so that a ★ decision on one setting (configs/project.yaml) cannot
# break the tests of something else; min_support's semantics are test_memory.py's test_evidence_rule.
SETTINGS = {"blocks": {"sonnet55": {"harness": "claude-code", "model": MODEL},
                       "sol61": {"harness": "codex", "model": "gpt-6.1-sol", "effort": "medium"}},
            "batch": "p1", "raw_cases": "reference", "min_support": 1, "random_seed": 1, "schedule_seed": 1,
            "groups": ["origin_group", "related_group"]}
CASE_IDS = ("reference-vulnerable", "reference-fixed", "probe-VULN", "probe-FIX", "probe-T03", "ZS-a", "ZS-b", "ZS-f")
# What a query flags on each case (QLCoder's rule), by the tag its pack carries. Without its component (STUB) the
# query flags everything; the seed's guard also flags the T03 forms (a probe and ZS-a, safe by construction).
TABLE = {tag: dict(zip(CASE_IDS, flags)) for tag, flags in {
    "SEED": (True, False, True, False, True, True, True, True),
    "WIDE": (True, False, True, False, False, False, True, True),
    "NARROW": (True, False, True, True, True, True, True, True),
    "BETTER": (True, False, True, False, False, False, True, False),
    "STUB": (True, True, True, True, True, True, True, True)}.items()}
INTEGRATED = "import java\nimport ContainmentGuard\nfrom DataFlow::Node n where isContainmentGuarded(n) select n\n"


def _guard(tag: str) -> str:
    return ("import java\nimport semmle.code.java.dataflow.DataFlow\n\npredicate isContainmentGuarded(DataFlow::Node node) "
            f'{{\n  node.asExpr().(MethodCall).getMethod().hasName(["getCanonicalPath", "startsWith", "{tag}"])\n}}\n')


def _query(tag: str) -> str:
    return f"// TAG {tag}\nimport java\nselect 1\n"


def _tag(query: Path) -> str:
    """The behaviour a frozen query's pack carries: its component's when it imports one (STUB once stubbed to
    none()), else the query's own."""
    guard, text = pack_root(query) / "ContainmentGuard.qll", query.read_text()
    if guard.exists() and memory.imports(text):
        code = guard.read_text()
        return "STUB" if "{ none() }" in code else re.search(r'"(SEED|WIDE|NARROW|BETTER)"', code).group(1)
    return re.search(r"// TAG (\w+)", text).group(1)


def _row(query: Path, case: Case) -> dict:
    tag = _tag(query)
    flagged = TABLE[tag][case.case_id]
    return {"positive": flagged, "positive_with_sink": flagged, "error_kind": None, "result_key": f"{tag}/{case.case_id}"}


class World:
    """A data root, a designated seed, the cases of a development subject, and a scripted agent. REVISION is what
    the agent's refinement writes, per condition."""

    def __init__(self, tmp: Path):
        self.paths = LwtPaths(repo=REPO_ROOT, data=tmp / "data")
        pack = tmp / "seed-pack"
        pack.mkdir()
        (pack / "qlpack.yml").write_text("name: work\n")
        self.seed_query = pack / "query.ql"
        self.seed_query.write_text(_query("SEED"))
        (tmp / "A.java").write_text("class A { void m() {} }\n")      # every case's source

        def case(cid, kind, expected, family=None, base=None):
            row = {"family": family, "base": base, "label_status": "accepted"} if family else None
            return Case(cid, kind, tmp, None, ("A.java::m",), (), expected, row)

        self.cases = {"reference": [case("reference-vulnerable", "reference", True),
                                    case("reference-fixed", "reference", False)],
                      "probe": [case("probe-VULN", "probe", True), case("probe-FIX", "probe", False),
                                case("probe-T03", "probe", False)],
                      "developmental": [case("ZS-a", "developmental", False, "T03", "fixed"),
                                        case("ZS-b", "developmental", True, "T00", "vulnerable")],
                      "final": [case("ZS-f", "final", True, "T05", "fixed")]}
        self.revision = {"RM": "BETTER", "RM_RANDOM": "BETTER", "VS": "BETTER"}
        self.made, self.evaluated = [], []
        memory_run._write(memory_run.REPORTS / "seeds.json", {"blocks": {"sonnet55": {
            "harness": "claude-code", "model": MODEL, "seeds": {CVE: SEED},
            "runs": [{"run_id": SEED, "cve": CVE, "model": MODEL, "source": "replication", "wall_s": 120,
                      "iterations": 1, "verdict": "seed"}]}}})

    def target(self, seed_run, run_id, **kw):
        return FakeTarget(self, seed_run, run_id, **kw)

    def build(self, method: str, **kw) -> dict:
        return memory_run.build(method, SEED, paths=self.paths, make_target=self.target, **kw)

    def agent(self, t: FakeTarget, phase: str, prompt: str) -> None:
        ws = t.ws
        if phase == "extract_component":                  # the component keeps the original's behaviour
            (ws / "ContainmentGuard.qll").write_text(_guard(_tag(ws / "original.ql")))
            (ws / "integrated.ql").write_text(INTEGRATED)
        elif phase == "r_alternatives":
            for name, tag in (("alt1", "WIDE"), ("alt2", "NARROW")):
                if "alt1.qll" in prompt:                    # the component unit (prompts/memory/)
                    (ws / f"{name}.qll").write_text(_guard(tag))
                else:
                    (ws / f"{name}.ql").write_text(_query(tag))
        elif "revised.qll" in prompt:
            (ws / "revised.qll").write_text(_guard(self.revision[t.condition]))
        else:
            (ws / "revised.ql").write_text(_query(self.revision[t.condition]))


class FakeTarget:
    """refine_run.Target's interface around World's agent and the TABLE's evaluations."""

    def __init__(self, world: World, seed_run, run_id, *, stage, condition, seed_query=None, final=True):
        world.made.append({"run_id": run_id, "stage": stage, "condition": condition, "final": final})
        self.world, self.seed_run, self.run_id, self.condition = world, seed_run, run_id, condition
        self.run_dir = world.paths.runs / run_id
        self.ws, self.out = self.run_dir / "work", self.run_dir / "out"
        self.ws.mkdir(parents=True)
        (self.ws / "qlpack.yml").write_text("name: work\n")
        self.seed = freeze_query(Path(seed_query or world.seed_query), self.out / "seed-source")
        self.cve, self.harness, self.model, self.reasoning_effort = CVE, "claude-code", MODEL, "medium"
        self.fill = {"repository": "o/r", "cve": CVE, "target": "m in A.java"}
        self.reference, self.probes = world.cases["reference"], world.cases["probe"]
        self.dev, self.final = world.cases["developmental"], world.cases["final"] if final else []
        self.limits = {"max_candidates": 2, "additional_label_budget": 2, "max_refinement_rounds": 2}
        self.seed_summary = {"iterations": [{"iteration": 1, "compiled": True}]}
        self.invocations, self.evaluations = [], []

    def ask(self, phase, prompt):
        self.invocations.append({"phase": phase, "wall_s": 1.5})
        self.world.agent(self, phase, prompt)

    def predict_row(self, query, case):
        self.world.evaluated.append(case.kind)
        self.evaluations.append({"query": str(query), "case": case.case_id})
        return _row(query, case)

    def predict(self, query, case):
        row = self.predict_row(query, case)
        return row["positive"], row["positive_with_sink"]

    def provenance(self, rules):
        return {"rules": list(rules), "seed_query": str(self.seed)}

    def final_rows(self, queries):
        raise AssertionError("construction never evaluates a final family (FAIR-03)")


@pytest.fixture
def world(tmp_path, monkeypatch):
    stamps = itertools.count(1)
    monkeypatch.setattr(memory_run, "_stamp", lambda: f"20261113-{next(stamps):06d}")
    monkeypatch.setattr(memory_run, "REPORTS", tmp_path / "reports")
    monkeypatch.setattr(memory_run, "ARTIFACTS", tmp_path / "artifacts")
    monkeypatch.setattr(memory_run, "settings", lambda: SETTINGS)
    split = memory_run.load_split
    monkeypatch.setattr(memory_run, "load_split", lambda path=None: main_study(split(path)))      # D-075
    return World(tmp_path)


# -- seeds and construction (§3) ---------------------------------------------------------------------------------------

def test_seed_eligibility_and_designated_runs_only(world):   # A1, A7, A8; §3.1
    def summary(**changes):
        return {"condition": "Q", "accepted": True, "accepted_iteration": 1,
                "iterations": [{"iteration": 1, "vuln_evaluated": True, "fixed_evaluated": True}],
                "invocations": [{"phase": "phase1", "error_kind": None, "violations": []}],
                "provenance": {"reasoning_effort": "medium"}, **changes}

    def row(run_id, cve, model=MODEL, diff="fix.cve.diff", source="replication"):
        return {"run_id": run_id, "cve": cve, "model": model, "harness": "codex" if "sol" in model else "claude-code",
                "diff": diff, "source": source, "wall_s": 60, "iterations": 1}

    rows = [row("cal", CVE, diff=None, source="calibration"),
            row("pre", "CVE-2022-4244", diff="full buggy-to-fix diff (before D-041)", source="pre-protocol"),
            row("q-200", CVE), row("q-200-again", CVE),
            row("q-202", "CVE-2018-1002202"), row("q-202-again", "CVE-2018-1002202"),
            row("q-201", "CVE-2018-1002201"), row("q-4244", "CVE-2022-4244"), row("t-37460", "CVE-2023-37460"),
            row("q-sol", CVE, "gpt-6.1-sol"), row("q-sol-202", "CVE-2018-1002202", "gpt-6.1-sol"),
            row("q-sol-37460", "CVE-2023-37460", "gpt-6.1-sol"),
            row("q-holdout", "CVE-2022-26049"), row("q-holdout-sol", "CVE-2022-26049", "gpt-6.1-sol")]
    summaries = {"q-200": summary(), "q-200-again": summary(), "q-202-again": summary(),
                 "q-202": summary(iterations=[{"iteration": 1, "vuln_evaluated": True, "fixed_evaluated": False}]),
                 "q-201": summary(invocations=[{"phase": "phase3_iter_1", "error_kind": "isolation_violation",
                                                "violations": ["web search used"]}]),
                 "q-4244": summary(accepted=False), "t-37460": summary(condition="RM"), "q-sol": summary(),
                 "q-sol-37460": summary(provenance={"reasoning_effort": "high"}),
                 "q-holdout": summary(), "q-holdout-sol": summary()}
    out = memory_run.seeds(rows, summaries.get, memory_run.load_split(), memory_run.settings()["blocks"])
    assert out["sonnet55"]["seeds"] == {CVE: "q-200"} and out["sol61"]["seeds"] == {CVE: "q-sol"}
    later = "a later replicate: never substituted (FAIR-10)"
    assert {r["run_id"]: r["verdict"] for r in out["sonnet55"]["runs"]} == {
        "cal": "whole diff (before D-041)", "pre": "whole diff (before D-041)", "q-200": "seed", "q-200-again": later,
        "q-202": "excluded under D-031: an evaluation did not run on its accepted iteration", "q-202-again": later,
        "q-201": "excluded under D-032: isolation violation in ['phase3_iter_1']", "q-4244": "not accepted",
        "t-37460": "a condition-RM run", "q-sol": "not the block's model", "q-sol-202": "not the block's model",
        "q-sol-37460": "not the block's model"}               # held-out subjects are never considered
    sol = {r["run_id"]: r["verdict"] for r in out["sol61"]["runs"]}
    assert sol["q-sol-202"] == "no run summary" and sol["q-sol-37460"] == "built with effort high, not the block's"
    memory_run._write(memory_run.REPORTS / "seeds.json", {"blocks": out})
    assert memory_run.designated("q-200")[0] == "sonnet55"
    for run in ("q-200-again", "q-202", "t-37460", "q-holdout", SEED):     # only designated seeds build
        with pytest.raises(SystemExit, match="not a designated seed"):
            memory_run.build("raw", run, paths=world.paths, make_target=world.target)
    assert world.made == []


def test_seeds_are_written_per_block_without_dropping_the_others(world):   # §3.1: `seeds --block B`, once per block
    memory_run.write_seeds(world.paths, ["sonnet55"])
    memory_run.write_seeds(world.paths, ["sol61"])
    blocks = json.loads((memory_run.REPORTS / "seeds.json").read_text())["blocks"]
    assert list(blocks) == ["sonnet55", "sol61"] and blocks["sol61"]["model"] == "gpt-6.1-sol"


def test_construction_never_loads_final_cases(world):   # FAIR-03; §3.2–§3.6
    world.revision["VS"] = "NARROW"                    # R keeps the seed, so VS reuses the raw extraction
    raw, rm, rm_random, vs = (world.build(m) for m in ("raw", "rm", "rm_random", "vs"))
    cid = memory.component_id(SEED, "raw")
    assert [(r["method"], r["component"], r["status"]) for r in (raw, rm, rm_random, vs)] == [
        ("raw", f"{cid}@v1", "raw_admitted"), ("RM", f"{cid}@v2", "evidence_admitted"),
        ("RM_RANDOM", f"{cid}@v3", "evidence_admitted"),
        ("VS", f"{memory.component_id(SEED, 'VS')}@v1", "evidence_admitted")]
    assert world.made and all(t["final"] is False and t["stage"] == "stage5-build" for t in world.made)
    assert set(world.evaluated) == {"reference", "probe", "developmental"}     # never a final family
    assert [t["condition"] for t in world.made] == ["M", "RM", "RM_RANDOM", "VS"]   # VS made no extraction run
    assert vs["extraction"] == raw["component"] and rm_random["candidates_from"] == rm["runs"][0]["run"]
    root = memory_run.store(world.paths)
    v2, v3 = memory.load(root, rm["component"]), memory.load(root, rm_random["component"])
    assert v2.parent == v3.parent == raw["component"] and v2.provenance["no_window"] is None
    assert (v2.scope, v2.exclusions) == ((memory.FORMS["probe", "FIX", None], memory.FORMS["probe", "T03", None],
                                          memory.FORMS["developmental", "T03", "fixed"]), ())
    # v1 flagged the safe example and the T03 probe; the loop's revision fixed both, and v2 keeps that history.
    for v in (v2, v3):
        assert {(e["case"], e["version"], e["now"]) for e in v.contradicting_evidence} == {
            ("ZS-a", 1, False), ("probe-T03", 1, False)}
    assert (f"earlier counterexamples it now gets right: {memory.FORMS['probe', 'T03', None]}; "
            f"{memory.FORMS['developmental', 'T03', 'fixed']}") in memory.render([v2])
    assert [r["role"] for r in v2.construction_cost["runs"]] == ["seed", "extraction", "evidence"]
    assert [r["role"] for r in v3.construction_cost["runs"]] == ["seed", "extraction", "candidates", "evidence"]
    candidates = v3.construction_cost["runs"][2]               # RM_RANDOM reuses RM's alternatives window only
    assert (candidates["run"], candidates["window"], candidates["labels"], candidates["query_executions"],
            candidates["wall_s"]) == (rm["runs"][0]["run"], "r_alternatives", 0, 0, 1.5)
    assert v3.construction_cost["incremental"]["labels"] == v2.construction_cost["incremental"]["labels"] == 2
    summary = json.loads(Path(rm["runs"][0]["summary"]).read_text())
    assert summary["selected"] == ["ZS-a", "ZS-b"] and "ZS-f" not in json.dumps(summary)
    assert summary["rounds"][0]["admitted"] and v2.code == _guard("BETTER")
    assert summary["decision"] == {"component": rm["component"], "status": "evidence_admitted", "why": []}
    builds = [json.loads(line) for line in (root / "store" / "builds.jsonl").read_text().splitlines()]
    assert [b["method"] for b in builds] == ["raw", "RM", "RM_RANDOM", "VS"]


def test_a_construction_run_that_loads_final_cases_is_refused(world):   # FAIR-03
    def loads_finals(seed_run, run_id, **kw):
        return world.target(seed_run, run_id, **{**kw, "final": True})
    with pytest.raises(SchemaError, match="FAIR-03"):
        memory_run.build("raw", SEED, paths=world.paths, make_target=loads_finals)
    assert world.evaluated == [] and not (memory_run.store(world.paths) / "store" / "builds.jsonl").exists()


def test_a_method_builds_one_version_per_seed_and_batch(world):   # FAIR-10, A7; §3.3, §3.6
    """A stop writes no version and may be repeated; a decided version is never resampled, and RM_RANDOM takes its
    candidates only from the RM attempt that wrote this batch's RM version."""
    world.build("raw")
    agent = world.agent

    def rate_limited(t, phase, prompt):
        if phase == "r_refine_1":
            raise RuntimeError("rate_limited: 429")
        agent(t, phase, prompt)

    world.agent = rate_limited
    stopped = world.build("rm")
    assert stopped["component"] is None and stopped["why"] == ["stopped: rate_limited: 429"] and stopped["runs"]
    assert world.build("rm_random")["why"] == ["no RM version in this batch to take the candidates from"]
    world.agent = agent
    rm = world.build("rm")                                  # repeated after a stop
    assert rm["component"] == f"{memory.component_id(SEED, 'raw')}@v2"
    for method in ("raw", "rm"):
        with pytest.raises(SystemExit, match="already has its"):
            world.build(method)
    assert world.build("rm_random")["candidates_from"] == rm["runs"][0]["run"] != stopped["runs"][0]["run"]
    root = memory_run.store(world.paths)
    assert [v.version for v in memory.versions(root, memory.component_id(SEED, "raw"))] == [1, 2, 3]


def test_no_window_or_no_component_builds_no_selection_or_no_version(world):   # §3.2, §3.3, §3.6
    agent = world.agent
    world.agent = lambda t, phase, prompt: None        # an extraction window that writes nothing: no version
    assert [(b["component"], b["why"]) for b in (world.build("raw"), world.build("rm"))] == [
        (None, ["no component written"]), (None, ["no raw_admitted version of this lineage in the batch"])]
    world.agent = agent
    world.cases["developmental"] = []                  # a library-source subject: probes only, no window
    raw, rm, rm_random = (world.build(m) for m in ("raw", "rm", "rm_random"))
    assert raw["status"] == "raw_admitted"
    assert rm["no_window"] == "no_developmental_cases" and rm["status"] == "evidence_admitted"
    assert rm_random["component"] is None and rm_random["runs"] == [] and "takes RM's version" in rm_random["why"][0]


def test_vs_record_never_carries_rm_evidence(world):   # A10; §3.5
    world.revision["RM"] = "NARROW"                    # RM's revisions are rejected: its version keeps counterexamples
    raw, rm, vs = (world.build(m) for m in ("raw", "rm", "vs"))
    root = memory_run.store(world.paths)
    rm_rec, vs_rec = memory.load(root, rm["component"]), memory.load(root, vs["component"])
    assert rm_rec.parent == raw["component"] and rm_rec.admission_status is AdmissionState.EVIDENCE_ADMITTED
    assert {e["case"] for e in rm_rec.contradicting_evidence} == {"probe-T03", "ZS-a"} and rm_rec.exclusions
    assert vs_rec.component_id == memory.component_id(SEED, "VS") != rm_rec.component_id
    assert vs_rec.parent is None and vs_rec.contradicting_evidence == () and vs_rec.exclusions == ()
    assert [r["role"] for r in vs["runs"]] == ["refinement", "extraction"]
    entries = (*vs_rec.supporting_evidence, *vs_rec.contradicting_evidence)
    assert {e["run"] for e in entries} == {vs["runs"][1]["run"]}             # its own extraction's evaluations
    assert not {r["run"] for r in rm["runs"]} & {e["run"] for e in entries}
    assert [r["run"] for r in vs_rec.construction_cost["runs"]] == [SEED, *(r["run"] for r in vs["runs"])]
    rm_card, vs_card = memory.render([rm_rec]), memory.render([vs_rec])
    assert "not recognized" in rm_card and "not recognized" not in vs_card and "earlier counterexamples" not in vs_card


def test_construction_cost_from_the_ledger_never_counts_unresolved_as_zero(world):   # COST-05; §9
    ledger = Ledger(world.paths.ledger)

    def invocation(run, usage, role="w"):
        inv = ledger.begin(run_id=run, stage="stage5-build", provider="anthropic", harness="claude-code",
                           harness_version="2.1.322", channel=BillingChannel.SUBSCRIPTION, role=role,
                           requested_model=MODEL, caps=Caps())
        ledger.settle(inv, usage, returned_model=MODEL if usage else None)
        return inv

    invocation(SEED, Usage(1_000, 0, 0, 100))
    invocation("x-1", Usage(10, 200, 0, 20, reasoning_tokens=5))
    missing = invocation("e-1", None)                   # its usage is unknown
    invocation("e-1", Usage(1, 2, 3, 4))
    invocation("e-rm", Usage(7, 0, 0, 3), role="r_alternatives")
    invocation("e-rm", Usage(500, 0, 0, 500), role="r_refine_1")
    cost = memory_run.construction_cost(ledger, [
        {"run": SEED, "role": "seed", "wall_s": None, "query_executions": 4, "labels": 0},
        {"run": "x-1", "role": "extraction", "wall_s": 30.0, "query_executions": 6, "labels": 0},
        {"run": "e-1", "role": "evidence", "wall_s": 60.5, "query_executions": 20, "labels": 2}])
    incremental, standalone = cost["incremental"], cost["standalone"]
    assert incremental["tokens"] == {"input": 11, "cache_read": 202, "cache_write": 3, "output": 24, "reasoning": 5,
                                     "total": 240}
    assert standalone["tokens"]["total"] == 1_340 and cost["rate"] == "unknown"
    assert incremental["unresolved"] == standalone["unresolved"] == [missing]       # listed, never zero
    assert (incremental["invocations"], standalone["invocations"]) == (3, 4)
    assert (incremental["wall_s"], standalone["wall_s"]) == (90.5, None)               # an unknown time is no zero
    assert (incremental["query_executions"], standalone["labels"]) == (26, 2)
    window = memory_run.construction_cost(ledger, [         # one window of another run (RM_RANDOM's candidates)
        {"run": "e-rm", "role": "candidates", "window": "r_alternatives", "wall_s": 9.0, "query_executions": 0,
         "labels": 0}])["incremental"]
    assert (window["tokens"]["total"], window["invocations"], window["labels"]) == (10, 1, 0)
    raw = world.build("raw")                            # a version's cost lists its seed and its own run
    cost = memory.load(memory_run.store(world.paths), raw["component"]).construction_cost
    assert [(r["run"], r["role"]) for r in cost["runs"]] == [(SEED, "seed"), (raw["runs"][0]["run"], "extraction")]
    assert cost["standalone"]["tokens"]["total"] == 1_100 and cost["incremental"]["tokens"]["total"] == 0


def test_library_cost_counts_every_construction_attempt(world):   # review S5-005; §9
    """A library's cost covers every attempt of its method in its block and batch: one that wrote no version, one
    that stopped, and one whose version freezing dropped, besides the version it holds. The runs they built on are
    also given apart (shared), the seeds count in the standalone figure only, and unresolved usage stays listed, so
    an empty library still shows what it cost."""
    agent = world.agent

    def leaky(t, phase, prompt):                       # the admitted raw version names a subject's repository
        agent(t, phase, prompt)
        if phase == "extract_component":
            guard = t.ws / "ContainmentGuard.qll"
            guard.write_text(guard.read_text() + "// as in plexus-archiver\n")

    def rate_limited(t, phase, prompt):
        if phase == "r_refine_1":
            raise RuntimeError("rate_limited: 429")
        agent(t, phase, prompt)

    def no_vs_extraction(t, phase, prompt):
        if not (t.condition == "VS" and phase == "extract_component"):
            agent(t, phase, prompt)

    for method, behaviour in (("raw", lambda t, phase, prompt: None), ("raw", leaky), ("rm", rate_limited),
                              ("rm", agent), ("vs", no_vs_extraction)):
        world.agent = behaviour                        # no component; admitted; stopped; admitted; no component
        world.build(method)
    builds = memory.jsonl(memory_run.store(world.paths) / "store" / "builds.jsonl")
    ledger = Ledger(world.paths.ledger)

    def invocation(run, usage):
        inv = ledger.begin(run_id=run, stage="stage5-build", provider="anthropic", harness="claude-code",
                           harness_version="2.1.322", channel=BillingChannel.SUBSCRIPTION, role="w",
                           requested_model=MODEL, caps=Caps())
        ledger.settle(inv, usage, returned_model=MODEL if usage else None)
        return inv

    invocation(SEED, Usage(1_000, 0, 0, 0))
    for run in (r["run"] for b in builds for r in b["runs"]):
        invocation(run, Usage(100, 0, 0, 0))
    missing = invocation(builds[0]["runs"][0]["run"], None)           # the failed extraction's usage is unknown
    libraries = {c: memory_run.freeze("sonnet55", c, paths=world.paths) for c in ("M", "RM", "VS")}
    assert [len(lib.records) for lib in libraries.values()] == [0, 1, 0]    # M's only version dropped: a leak
    assert "repository name" in str(libraries["M"].info["dropped"])
    m, rm, vs = (memory_run.library_cost(ledger, builds, block="sonnet55", condition=c, batch="p1")
                 for c in ("M", "RM", "VS"))
    assert [(c["attempts"], c["versions"]) for c in (m, rm, vs)] == [(2, 1), (2, 1), (1, 0)]
    assert (m["incremental"]["tokens"]["total"], m["standalone"]["tokens"]["total"]) == (200, 1_200)
    assert m["incremental"]["unresolved"] == m["standalone"]["unresolved"] == [missing]   # listed, never zero
    assert (rm["incremental"]["tokens"]["total"], rm["shared"]["tokens"]["total"]) == (300, 100)   # its raw extraction
    assert (rm["standalone"]["tokens"]["total"], vs["incremental"]["tokens"]["total"]) == (1_300, 200)
    pilot = memory_run.report(paths=world.paths).read_text()
    assert "| sonnet55-M-p1 | 0 | 2 | 0 | 1 | 200 | 0 | 1200 | 1 |" in pilot
    assert "| sonnet55-RM-p1 | 1 | 2 | 0 | 1 | 300 | 100 | 1300 | 0 |" in pilot
    assert "| sonnet55-VS-p1 | 0 | 1 | 0 | 0 | 200 | 0 | 1200 | 0 |" in pilot


def test_an_interrupted_construction_attempt_still_counts(world):   # review S5-005; §9
    """The reviewer's case: the operator interrupts an RM attempt during its refinement, after one settled window
    (100 tokens) and with another invocation begun. The attempt was recorded before its first window and as its run
    started, so the (empty) RM library's cost counts it: one unfinished attempt, its 100 tokens, its unresolved
    invocation listed, and unknown wall time. It wrote no version, so it may be repeated, and both attempts count."""
    world.build("raw")
    ledger, agent, pending = Ledger(world.paths.ledger), world.agent, []

    def interrupted(t, phase, prompt):
        inv = ledger.begin(run_id=t.run_id, stage="stage5-build", provider="anthropic", harness="claude-code",
                           harness_version="2.1.322", channel=BillingChannel.SUBSCRIPTION, role=phase,
                           requested_model=MODEL, caps=Caps())
        if phase == "r_alternatives":
            ledger.settle(inv, Usage(90, 0, 0, 10), returned_model=MODEL)
            return agent(t, phase, prompt)
        pending.append(inv)                             # begun, never settled
        raise KeyboardInterrupt("the operator stopped construction during refinement")

    world.agent = interrupted
    with pytest.raises(KeyboardInterrupt):
        world.build("rm")
    root = memory_run.store(world.paths)
    assert [b["method"] for b in memory.jsonl(root / "store" / "builds.jsonl")] == ["raw"]     # no finished RM row
    memory_run.freeze("sonnet55", "RM", paths=world.paths)
    report = memory_run.report(paths=world.paths).read_text()
    assert "| sonnet55-RM-p1 | 0 | 1 | 1 | 0 | 100 | 0 | 100 | 1 |" in report
    attempts = memory_run.construction_attempts(root)
    cost = memory_run.library_cost(ledger, attempts, block="sonnet55", condition="RM", batch="p1")
    assert (cost["attempts"], cost["unfinished"], cost["versions"]) == (1, 1, 0)
    assert cost["incremental"]["unresolved"] == pending and cost["incremental"]["wall_s"] is None
    (rm,) = [a for a in attempts if a["method"] == "RM"]
    assert rm["unfinished"] and [r["role"] for r in rm["runs"]] == ["evidence"] and rm["seed"]["run"] == SEED
    assert [r["role"] for r in rm["earlier"]] == ["extraction"]          # the raw extraction it builds on
    world.agent = agent                                                  # a stop writes no version: it may repeat
    again = world.build("rm")
    assert again["component"] and again["attempt"] != rm["attempt"]
    cost = memory_run.library_cost(ledger, memory_run.construction_attempts(root), block="sonnet55",
                                   condition="RM", batch="p1")
    assert (cost["attempts"], cost["unfinished"], cost["versions"]) == (2, 1, 1)
    assert cost["incremental"]["tokens"]["total"] == 100 and cost["incremental"]["unresolved"] == pending


def test_freezing_after_an_interrupted_first_attempt_exports_both_journals(world):   # review S5-010
    """The reviewer's case: the very first construction attempt is interrupted, so the store has an attempts journal
    and no finished build yet. Freezing publishes the library once, with an empty completed-build journal and the
    attempts journal beside it, instead of failing after the library was indexed."""
    def interrupted(t, phase, prompt):
        raise KeyboardInterrupt("the operator stopped the first construction attempt")

    world.agent = interrupted
    with pytest.raises(KeyboardInterrupt):
        world.build("raw")
    root = memory_run.store(world.paths)
    assert not (root / "store" / "builds.jsonl").exists() and (root / "store" / "attempts.jsonl").exists()
    lib = memory_run.freeze("sonnet55", "M", paths=world.paths)
    assert lib.info["entries"] == [] and (memory_run.REPORTS / "builds.jsonl").read_text() == ""
    assert (memory_run.REPORTS / "attempts.jsonl").read_bytes() == (root / "store" / "attempts.jsonl").read_bytes()


def test_the_pilot_report_gives_the_shared_labelling_effort(world, tmp_path):   # review S5-009; §9
    """The labelling effort is reported once, as a cost shared by the conditions that may use developmental labels,
    and generated from the records: each subject's label file, and GPT-6-Astra's blind review of it (its launch
    record, and its event stream's token counts normalized as for a Codex window). A review whose usage is not known
    is listed, never counted as zero; the operator's review time is unknown."""
    repo = tmp_path / "repo"
    review = repo / "private_evaluation" / "astra-blind"
    review.mkdir(parents=True)
    header = "challenge_id,cve,base,family,escapes,label_cve,label_strict,label_status\n"
    for cve, n in ((CVE, 3), ("CVE-2018-1002202", 2)):
        (repo / "private_evaluation" / f"{cve}.labels.csv").write_text(
            header + "".join(f"ZS-{i},{cve},fixed,T03,,safe,safe,accepted\n" for i in range(n)))
        (review / f"{cve}.launch.json").write_text(json.dumps({"model": "gpt-6-astra", "effort": "max"}))
    turn = {"input_tokens": 1_000, "cached_input_tokens": 600, "cache_write_input_tokens": 0, "output_tokens": 50,
            "reasoning_output_tokens": 20}
    (review / f"{CVE}.events.jsonl").write_text("".join(json.dumps(e) + "\n" for e in (
        {"type": "thread.started"}, {"type": "turn.completed", "usage": turn}, {"type": "turn.completed", "usage": turn})))
    (review / "CVE-2018-1002202.events.jsonl").write_text(json.dumps({"type": "thread.started"}) + "\n")  # no usage
    text = memory_run.report(paths=LwtPaths(repo=repo, data=world.paths.data)).read_text()
    section = text.split("## Labelling effort (shared)\n")[1].split("\n## ")[0]
    assert "every condition that may use developmental labels: R, RM, VS, RM_RANDOM" in section
    assert f"| {CVE} | 3 | accepted: 3 | gpt-6-astra, max | 800 | 1200 | 0 | 100 | 2100 |" in section
    assert ("| CVE-2018-1002202 | 2 | accepted: 2 | gpt-6-astra, max | unknown | unknown | unknown | unknown "
            "| unknown |") in section
    assert "| All | 5 | | | 800 | 1200 | 0 | 100 | 2100 |" in section
    assert "Blind reviews whose usage is unknown, not in the totals: CVE-2018-1002202." in section
    assert section.rstrip().endswith("Operator review time: unknown (not recorded).")


# -- the adapter: memory runs get only their declared input (§7) -----------------------------------------------------

@pytest.fixture
def upstream(monkeypatch, tmp_path, upstream_prompts):
    """build_agent's upstream imports, faked around upstream's own prompt builders (its pure prompt modules, from
    the pinned tree, with nothing written to it). The orchestrator runs Phase 1, the AST extraction (no agent) and
    two Phase 3 windows, initial and refinement, as upstream's does; run_agent records each request with the
    workspace's files at that moment, and EDITS[phase] lets the agent change them."""
    claude_prompts, codex_prompts = upstream_prompts["claude"], upstream_prompts["codex"]
    fake = SimpleNamespace(requests=[], phase2=[], edits={})

    def backend(prompts):
        class Backend:                                   # upstream's prompt dispatch, ablation mode "full"
            def __init__(self, model, logger, ablation_mode="full"):
                self.model, self.logger, self.ablation_mode = model, logger, ablation_mode

            def create_phase1_prompt(self, task):
                return prompts.phase1_full(task)

            def create_phase3_initial_prompt(self, task, use_cache, collection_name, phase1_output=""):
                return prompts.phase3_full(task, use_cache, collection_name)

            def create_refinement_prompt(self, task, previous_feedback, iteration, collection_name):
                return prompts.refinement_full(task, previous_feedback, iteration, collection_name)
        return Backend

    class QLAgentIterative:
        def __init__(self, working_dir, agent_type, model):
            self.working_dir, self.logger, self.iteration_results = working_dir, logging.getLogger("upstream"), []

        async def run_iterative_analysis(self, task, use_cache=True):
            out = task.working_dir
            await self.backend.execute_prompt(self.backend.create_phase1_prompt(task), {}, out, "phase1")
            fake.phase2.append(sorted(p.name for p in task.workspace.iterdir()))       # the AST extraction
            return await self._run_iterative_phase3(task, None, out, use_cache, "cve_analysis_t1", phase1_output="")

        async def _run_iterative_phase3(self, task, config_path, output_dir, use_cache, collection_name,
                                        phase1_output=""):
            prompt = self.backend.create_phase3_initial_prompt(task, use_cache=use_cache,
                                                               collection_name=collection_name, phase1_output="")
            await self.backend.execute_prompt(prompt, {}, output_dir, "phase3_iter_1")
            prompt = self.backend.create_refinement_prompt(task, "## Feedback\nno alert", 2, collection_name)
            await self.backend.execute_prompt(prompt, {}, output_dir, "phase3_iter_2")
            return {"success": False}

    def module(name, **attrs):
        m = types.ModuleType(name)
        m.__dict__.update(attrs)
        return m

    for name, attrs in (("agent_backends.claude_backend", {"ClaudeBackend": backend(claude_prompts)}),
                        ("agent_backends.codex_backend", {"CodexBackend": backend(codex_prompts)}),
                        ("ql_agent", {"QLAgentIterative": QLAgentIterative}),
                        ("query_subagents_evaluation", {"QueryExecutionSubagent": type("Q", (), {"_generate_sarif": None})})):
        monkeypatch.setitem(sys.modules, name, module(name, **attrs))

    def run_agent(req, **_):
        fake.requests.append((req, sorted(p.name for p in req.workspace.iterdir())))
        if req.role in fake.edits:
            fake.edits[req.role](req.workspace)
        stderr = tmp_path / f"stderr-{len(fake.requests)}"
        stderr.write_text("")
        return SimpleNamespace(invocation_id=f"inv-{len(fake.requests)}", error_kind=None, stopped_by=None,
                               violations=[], timed_out=False, events_path=tmp_path / "none.jsonl", stderr_path=stderr,
                               duration_s=0.1, usage=None)

    monkeypatch.setattr(adapter, "run_agent", run_agent)
    return fake


def _component() -> memory.ComponentRecord:
    return memory.record(component_id="C-0000000a", version=1, method="raw", parent=None, code=_guard("BETTER"),
                         origin="CVE-2018-1002201", builder_model=MODEL, patched=(),
                         decision=memory.decide_raw(True, [], []))


def _synthesize(fake, root: Path, condition: str, harness: str, rec=None, *, offered=True) -> adapter.RunContext:
    """One fake synthesis run (run id t-1 under ROOT): the adapter's real backend and orchestrator overrides."""
    paths = LwtPaths(repo=REPO_ROOT, data=root / "data")
    run_dir = paths.runs / "t-1"
    ws, out = run_dir / "work", run_dir / "qlcoder" / "output" / "results"
    ws.mkdir(parents=True)
    out.mkdir(parents=True)
    (ws / "qlpack.yml").write_text("name: work\n")
    ctx = adapter.RunContext(paths=paths, run_id="t-1", cve=CVE, harness=harness,
                             model=MODEL if harness == "claude-code" else "gpt-6.1-sol", condition=condition,
                             stage="stage5-pilot", run_dir=run_dir, workspace=ws, corpus=root, corpus_home=root,
                             mcp_servers={"codeql": {"command": "x"}})
    if rec is not None:
        lib = root / "library"
        lib.mkdir(exist_ok=True)
        (lib / "LIBRARY.json").write_text("{}")
        selection = (memory.Selection(files={"ContainmentGuard.qll": rec.code}, section=memory.render([rec]),
                                      offers=((memory.ref(rec), "ContainmentGuard.qll", rec.code_hash),))
                     if offered else memory.Selection())
        events = memory.Events(run_dir / "memory_events.jsonl", {"run_id": "t-1", "unit": "t-1", "task_id": CVE,
                                                                  "condition": condition, "library": "D"})
        ctx.memory = adapter.MemoryInput(memory.Library(lib, tree_digest(lib), {}, (rec,)), selection, events)
    task = SimpleNamespace(cve_id=CVE, working_dir=str(out), ast_cache="ast_cache", nvd_cache="nvd_cache",
                           fix_commit_diff="diff --git a/A.java b/A.java\n", cve_description="", workspace=ws)
    asyncio.run(adapter.build_agent(ctx, ledger=None, caps=None, max_iteration=2).run_iterative_analysis(task))
    return ctx


def _requests(fake) -> list[AgentRequest]:
    requests = [r for r, _ in fake.requests]
    fake.requests.clear()
    return requests


@pytest.mark.parametrize("harness", ["claude-code", "codex"])
def test_memory_requests_equal_q_requests(upstream, tmp_path, harness):   # A3; §7.1
    rec = _component()
    _synthesize(upstream, tmp_path, "Q", harness)
    q = _requests(upstream)
    shutil.rmtree(tmp_path / "data")                    # the same run id and paths, now as a memory run
    _synthesize(upstream, tmp_path, "M", harness, rec)
    m, section = _requests(upstream), memory.render([rec])
    assert [r.role for r in m] == ["phase1", "phase3_iter_1", "phase3_iter_2"]
    for q_req, m_req in zip(q, m, strict=True):        # only the prompt's section and the label differ
        assert replace(m_req, prompt=memory.without_section(m_req.prompt, section), condition="Q") == q_req
    assert m[0].prompt == q[0].prompt and "ContainmentGuard" not in m[0].prompt          # Phase 1 is Q's
    assert all(section in r.prompt and r.prompt != q_r.prompt for r, q_r in zip(m[1:], q[1:]))


def test_component_is_seeded_after_phase_2_and_fallback_prompts_are_q_prompts(upstream, tmp_path):   # §7.1, §8.1
    rec = _component()
    upstream.edits["phase3_iter_1"] = lambda ws: (ws / "ContainmentGuard.qll").write_text(rec.code + "// adapted\n")
    ctx = _synthesize(upstream, tmp_path / "m", "M", "claude-code", rec)
    (_, phase1), (_, phase3), _ = upstream.requests
    assert "ContainmentGuard.qll" not in phase1 and upstream.phase2 == [["qlpack.yml"]]   # Phases 1 and 2 without it
    assert "ContainmentGuard.qll" in phase3                                              # ... seeded as Phase 3 starts
    events = [json.loads(line) for line in ctx.memory.events.path.read_text().splitlines()]
    seeded, adapted = events
    assert (seeded["event"], seeded["detail"]["after_phase"], seeded["detail"]["after_invocation"]) == (
        "seeded", "phase1", "inv-1")
    assert seeded["detail"]["sha256"] == rec.code_hash == seeded["code_hash"]          # byte-identical to the frozen code
    assert (adapted["event"], adapted["phase"], adapted["invocation_id"]) == ("adapted", "phase3_iter_1", "inv-2")
    out = ctx.run_dir / "qlcoder" / "output" / "results"
    assert (out / "ContainmentGuard.qll").read_text() == rec.code + "// adapted\n"     # what upstream evaluates
    query = out / "q.ql"
    query.write_text(INTEGRATED)
    summary = adapter.end_memory(ctx, [{"iteration": 1, "query_path": str(query), "success": True}],
                                 {"iteration": 1, "query_path": str(query)})
    imported, final = (json.loads(line) for line in ctx.memory.events.path.read_text().splitlines()[2:])
    assert imported["detail"] == {"iteration": 1, "accepted": True, "query_sha256": file_sha256(query), "imports": True}
    assert final["detail"]["file_sha256"] == file_sha256(ctx.workspace / "ContainmentGuard.qll") != rec.code_hash
    assert summary["end_check"] is None and ctx.stopped is None
    assert summary["offered"] == [{"component": "C-0000000a@v1", "file": "ContainmentGuard.qll",
                                   "code_hash": rec.code_hash}]
    (ctx.memory.library.path / "LIBRARY.json").write_text('{"changed": true}')          # the library changed mid-run
    assert adapter.end_memory(ctx, [], None)["end_check"]["error_kind"] == "isolation_violation"
    assert ctx.stopped["error_kind"] == "isolation_violation"

    upstream.requests.clear()
    upstream.edits.clear()
    _synthesize(upstream, tmp_path / "q", "Q", "claude-code")
    q = _requests(upstream)
    shutil.rmtree(tmp_path / "q" / "data")              # the same run id and paths: nothing offered
    ctx = _synthesize(upstream, tmp_path / "q", "M", "claude-code", rec, offered=False)
    fallback = upstream.requests
    assert [r.prompt for r, _ in fallback] == [r.prompt for r in q]          # byte for byte Q's prompts
    assert all("ContainmentGuard.qll" not in files for _, files in fallback)
    assert not ctx.memory.events.path.exists() and not (ctx.workspace / "ContainmentGuard.qll").exists()


def test_memory_conditions_require_a_library_and_q_and_r_refuse_one(world, monkeypatch):   # FRZ-04
    monkeypatch.setenv("LWT_DATA_ROOT", str(world.paths.data))
    args = ["--run-id", "t-1", "--cve", CVE, "--harness", "codex", "--model", "gpt-6.1-sol", "--vuln-db", "v",
            "--fixed-db", "f", "--diff", "d", "--corpus", "c"]
    for condition in memory_run.MEMORY_CONDITIONS:
        with pytest.raises(SystemExit, match=f"condition {condition} requires a library"):
            adapter.main([*args, "--condition", condition])
    for condition in ("Q", "R"):
        with pytest.raises(SystemExit, match=f"condition {condition} refuses a library"):
            adapter.main([*args, "--condition", condition, "--library", "sonnet55-M-p1"])

    def run(cmd, **_):
        raise AssertionError("no unit may start")
    with pytest.raises(SystemExit, match="requires a library"):
        memory_run.target(CVE, "RM", "sonnet55", 1, paths=world.paths, run=run)
    with pytest.raises(SystemExit, match="refuses a library"):
        memory_run.target(CVE, "R", "sonnet55", 1, paths=world.paths, library="sonnet55-RM-p1", run=run)
    with pytest.raises(SchemaError, match="never frozen"):          # nor on a library that was never frozen
        memory_run.target(CVE, "RM", "sonnet55", 1, paths=world.paths, library="sonnet55-RM-p1", run=run)
    assert not world.paths.runs.exists()


def test_a_unit_runs_only_on_a_library_frozen_for_its_block_and_condition(world, monkeypatch):   # FRZ-04; §4
    world.build("raw")
    memory_run.freeze("sonnet55", "M", paths=world.paths)

    def run(cmd, **_):
        raise AssertionError("no unit may start")
    for condition, block in (("RM", "sonnet55"), ("M", "sol61")):       # another condition's, another block's
        with pytest.raises(SystemExit, match="was frozen for"):
            memory_run.target(CVE, condition, block, 1, paths=world.paths, library="sonnet55-M-p1", run=run)
    monkeypatch.setenv("LWT_DATA_ROOT", str(world.paths.data))
    with pytest.raises(SystemExit, match=r"was frozen for \{'block': 'sonnet55'\}"):
        adapter.main(["--run-id", "t-1", "--cve", CVE, "--harness", "codex", "--model", "gpt-6.1-sol", "--vuln-db", "v",
                      "--fixed-db", "f", "--diff", "d", "--corpus", "c", "--condition", "M", "--block", "sol61",
                      "--library", "sonnet55-M-p1"])
    assert memory_run.unit_library(world.paths, "M", "sonnet55", "sonnet55-M-p1").info["name"] == "sonnet55-M-p1"
    assert not list(world.paths.runs.glob("t-*"))


def test_cve_lock_is_exclusive_and_inherited_by_subprocesses(world):   # D-047; §7.5, §10.2
    paths = world.paths
    memory_run._write(paths.data / "data" / "subjects" / "manifests" / f"{CVE}.json",
                      {"vulnerable_db": "/dbs/v", "fixed_db": "/dbs/f"})
    lock, steps = paths.data / "cache" / "locks" / f"{CVE}.lock", []

    def run(cmd, *, env, **_):
        with lock.open("a") as f, pytest.raises(BlockingIOError):   # the unit holds its CVE's lock throughout ...
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        steps.append((cmd[2], cmd[3], env[CVE_LOCK_ENV], env["LWT_DATA_ROOT"]))   # ... and every step inherits it
        if cmd[2] == "lwt.qlcoder_adapter":
            steps.append(("condition", cmd[cmd.index("--condition") + 1], cmd[cmd.index("--run-id") + 1], None))
        return SimpleNamespace(returncode=0)

    q, r = (memory_run.target(CVE, c, "sonnet55", 1, paths=paths, run=run) for c in ("Q", "R"))
    assert (q, r) == (f"t-{CVE}-{MODEL}-20261113-000001", f"t-{CVE}-{MODEL}-20261113-000002")   # no condition in ids
    assert [s[:2] for s in steps] == [("lwt.qlcoder_adapter", "--run-id"), ("condition", "Q"),
                                      ("lwt.memory_run", "evaluate"),
                                      ("lwt.qlcoder_adapter", "--run-id"), ("condition", "R"),
                                      ("lwt.memory_run", "r-step"), ("lwt.memory_run", "evaluate")]
    assert all(s[2:] == (CVE, str(paths.data)) for s in steps if s[0] != "condition")
    assert json.loads((paths.runs / f"{r}.unit.json").read_text())["condition"] == "R"   # the condition lives here
    with lock.open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)                                   # released afterwards


# -- evaluation and the terminal record (§8) ---------------------------------------------------------------------------

def test_every_unit_ends_with_a_terminal_record(world, tmp_path):   # ENBL-03, FAIR-08, TEST-10; §8
    paths, cases = world.paths, [c for kind in ("reference", "probe", "developmental", "final")
                                 for c in world.cases[kind]]
    code = _guard("BETTER")
    offered = {"digest": "D", "retrieval_snapshot": "S",
               "offered": [{"component": "C-0000000a@v2", "file": "ContainmentGuard.qll",
                            "code_hash": memory.record(component_id="C-0000000a", version=2, method="RM", parent=None,
                                                       code=code, origin=CVE, builder_model=MODEL, patched=(),
                                                       decision=memory.decide_raw(True, [], [])).code_hash}]}

    def pack(name, query, guard=None):
        d = tmp_path / "packs" / name
        d.mkdir(parents=True)
        (d / "qlpack.yml").write_text("name: work\n")
        (d / "query.ql").write_text(query)
        if guard:
            (d / "ContainmentGuard.qll").write_text(guard)
        return str(d / "query.ql")

    synthesis, refined = pack("synthesis", INTEGRATED, _guard("SEED")), pack("refined", INTEGRATED, code)
    accepted = {"accepted": True, "final_query": synthesis, "error_kind": None}

    def unaccepted(iterations, *window_errors, upstream_error="Max iterations (2) reached"):
        """A synthesis run that was not stopped and accepted nothing: its Phase 3 windows' invocation errors."""
        windows = [{"phase": f"phase3_iter_{i}", "error_kind": e} for i, e in enumerate(window_errors, 1)]
        return {"accepted": False, "error_kind": None, "max_iteration": 2, "iterations": [{}] * iterations,
                "invocations": [{"phase": "phase1", "error_kind": None}, *windows], "upstream_error": upstream_error}

    units = {   # run id: condition, its summary, its R step's summary; the expected error kind
        "t-ok": ("RM", {**accepted, "memory": offered}, {"final": refined, "stopped": None}, None),
        "t-stopped": ("M", {"accepted": False, "error_kind": "rate_limited", "memory": offered}, None, "rate_limited"),
        "t-failed": ("Q", unaccepted(2, None, "harness"), None, "synthesis"),          # its windows ran: synthesis
        "t-setup-failed": ("Q", unaccepted(0, upstream_error="Setup phases failed"), None, "harness"),   # Phase 2
        "t-cli-failed": ("R", unaccepted(2, "harness", "harness"), None, "harness"),   # no window ever ran
        "t-crashed": ("RM_RANDOM", None, None, "harness"),                             # died after planning
        "t-r-stopped": ("R", accepted, {"final": None, "stopped": "isolation_violation: web search used"},
                        "isolation_violation"),
        "t-r-refused": ("R", accepted, {"final": None, "stopped": "run t-r-refused-r has unresolved usage"}, "harness"),
        "t-r-unseparated": ("R", accepted, {"final": None, "stopped": SEED_NOT_SEPARATED}, None),   # R cannot run
        "t-r-seed-lost": ("R", accepted, {"final": None, "stopped": SEED_NOT_RUN}, "harness"),     # D-057
        "t-changed": ("VS", {**accepted, "error_kind": "isolation_violation", "memory": offered}, None,
                      "isolation_violation"),
        "t-q": ("Q", accepted, None, None)}
    memory.append_jsonl(memory_run.store(paths) / "libraries" / "index.jsonl", {"name": "sonnet55-RM_RANDOM-p1",
                                                                                 "digest": "D", "batch": "p1"})
    memory_run._write(paths.runs / "t-crashed" / "memory" / "selection.json", {
        "library": "sonnet55-RM_RANDOM-p1", "digest": "D", "offered": offered["offered"], "retrieval_snapshot": "S"})
    for order, (run_id, (condition, summary, r, _)) in enumerate(units.items(), 1):
        library = f"sonnet55-{condition}-p1" if condition in memory_run.MEMORY_CONDITIONS else None
        memory_run._write(paths.runs / f"{run_id}.unit.json", {
            "run_id": run_id, "cve": CVE, "condition": condition, "block": "sonnet55", "replicate": 1,
            "library": library, "task_order": order, "harness": "claude-code", "model": MODEL, "effort": "medium"})
        if summary:
            memory_run._write(paths.runs / run_id / "run_summary.json", summary)
        if r:
            memory_run._write(paths.runs / f"{run_id}-r" / "r_summary.json", r)

    for run_id, (condition, _, _, kind) in units.items():
        manifest = memory_run.evaluate_unit(run_id, paths=paths, cases=cases, predict_row=_row)
        assert manifest.problems() == [] and (manifest.error_kind.value if manifest.error_kind else None) == kind
        assert manifest.terminal_status.value == ("error" if kind else "completed")
        assert bool(manifest.frozen_library_snapshot) == (condition in memory_run.MEMORY_CONDITIONS)
        stored = json.loads((paths.runs / run_id / "run_manifest.json").read_text())
        assert stored["run_id"] == run_id and stored["allowed_support"] == list(manifest.allowed_support)
        predictions = [json.loads(line) for line in (paths.runs / run_id / "predictions.jsonl").read_text().splitlines()]
        assert [p["challenge_id"] for p in predictions] == list(CASE_IDS)             # one per case, probes marked
        assert [p["case_kind"] for p in predictions][2:5] == ["probe"] * 3
        if kind:                                                                       # no artifact: never a negative
            assert {(p["kind"], p["error_kind"]) for p in predictions} == {("error_or_no_artifact", kind)}
            assert not (paths.data / "data" / "frozen" / run_id).exists()
        else:
            tag = "BETTER" if run_id == "t-ok" else "SEED"                             # R's final query, if refined
            assert [p["kind"] for p in predictions] == ["positive" if TABLE[tag][c] else "negative" for c in CASE_IDS]
    use = {e["run_id"]: e for f in sorted(paths.runs.glob("*/memory_events.jsonl"))
           for e in map(json.loads, f.read_text().splitlines())}
    assert set(use) == {"t-ok", "t-stopped", "t-changed", "t-crashed"}                 # one per offered component
    assert {use[r]["detail"]["state"] for r in ("t-stopped", "t-changed", "t-crashed")} == {"no_artifact"}
    assert use["t-crashed"]["library"] == "D"
    ok = use["t-ok"]["detail"]
    assert (ok["state"], ok["removal"]["result"]) == ("imported", "used")
    assert "@" not in ok["removal"]["pack"]          # D-063: CodeQL never runs a query under a folder with '@'
    assert ok["removal"]["changes"] == ["ZS-a", "ZS-f", "probe-FIX", "probe-T03", "reference-fixed"]
    assert ok["result_keys"]["ZS-a"] == "BETTER/ZS-a" and ok["result_keys_without"]["ZS-a"] == "STUB/ZS-a"
    assert (paths.data / "data" / "frozen" / "t-ok" / "ContainmentGuard.qll").read_text() == code
    with pytest.raises(FileExistsError):                  # written once
        memory_run.evaluate_unit("t-q", paths=paths, cases=cases, predict_row=_row)


def test_an_evaluation_that_did_not_finish_is_recorded_and_finished_on_a_restart(world, tmp_path, monkeypatch):
    """Review S5-003. The evaluate step fails after writing part of the record, before its manifest: the unit keeps
    a failure record with each step's return code and is not finished. On a restart, `finish` evaluates it again
    on the same synthesis, which is not run again, replacing what the failed attempt left."""
    paths, cases = world.paths, [c for kind in ("reference", "probe", "developmental", "final")
                                 for c in world.cases[kind]]
    world.build("raw")
    lib = memory_run.freeze("sonnet55", "M", paths=paths)
    (rec,) = lib.records
    memory_run._write(paths.data / "data" / "subjects" / "manifests" / f"{CVE}.json",
                      {"vulnerable_db": "/dbs/v", "fixed_db": "/dbs/f"})
    accepted = tmp_path / "accepted"                    # the synthesis's query, which imports the offered component
    accepted.mkdir()
    (accepted / "qlpack.yml").write_text("name: work\n")
    (accepted / "query.ql").write_text(INTEGRATED)
    (accepted / "ContainmentGuard.qll").write_text(rec.code)
    offered = {"digest": lib.digest, "retrieval_snapshot": "S",
               "offered": [{"component": memory.ref(rec), "file": "ContainmentGuard.qll", "code_hash": rec.code_hash}]}
    real_manifest, manifests, steps = memory_run._manifest, [], []

    def manifest(*args, **kw):                          # the first evaluation fails as it builds its manifest
        manifests.append(1)
        if len(manifests) == 1:
            raise RuntimeError("the evaluator's setup failed")
        return real_manifest(*args, **kw)

    def run(cmd, *, env, **_):                          # the unit's subprocesses, in process
        assert env[CVE_LOCK_ENV] == CVE
        steps.append(cmd[3] if cmd[2] == "lwt.memory_run" else "synthesis")
        if cmd[2] == "lwt.qlcoder_adapter":
            memory_run._write(paths.runs / cmd[cmd.index("--run-id") + 1] / "run_summary.json", {
                "accepted": True, "error_kind": None, "final_query": str(accepted / "query.ql"), "memory": offered})
            return SimpleNamespace(returncode=0)
        try:
            memory_run.evaluate_unit(cmd[cmd.index("--run") + 1], paths=paths, cases=cases, predict_row=_row)
        except Exception:                               # noqa: BLE001 - the subprocess's exit status
            return SimpleNamespace(returncode=1)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(memory_run, "_manifest", manifest)
    run_id = memory_run.target(CVE, "M", "sonnet55", 1, paths=paths, library=lib.info["name"], order=4, run=run)
    run_dir = paths.runs / run_id
    assert steps == ["synthesis", "evaluate"] and not (run_dir / "run_manifest.json").exists()
    failed = json.loads((run_dir / "evaluation_failed.json").read_text())
    assert [a["returncodes"] for a in failed["attempts"]] == [{"synthesis": 0, "evaluate": 1}]
    assert (run_dir / "predictions.jsonl").exists() and (paths.data / "data" / "frozen" / run_id).exists()   # left
    assert memory_run.started(paths) == {("sonnet55", CVE, "M", 1): run_id}

    assert memory_run.finish(run_id, paths=paths, run=run) is True                   # a restart: evaluation only
    assert steps == ["synthesis", "evaluate", "evaluate"] and (run_dir / "run_manifest.json").exists()
    events = [json.loads(line) for line in (run_dir / "memory_events.jsonl").read_text().splitlines()]
    assert [(e["event"], e["detail"]["state"], e["detail"]["removal"]["result"]) for e in events] == [
        ("use", "imported", "used")]                                                  # once, not once per attempt
    assert len((run_dir / "predictions.jsonl").read_text().splitlines()) == len(cases)
    assert json.loads((run_dir / "run_manifest.json").read_text())["terminal_status"] == "completed"
    with pytest.raises(FileExistsError, match="already has its terminal record"):    # a finished unit stays as is
        memory_run.evaluate_unit(run_id, paths=paths, cases=cases, predict_row=_row)


@pytest.mark.parametrize("condition, dev", [("RM_RANDOM", True), ("R", False)])
def test_r_step_refines_the_accepted_query_and_outcome_reads_its_record(world, condition, dev):   # §7.4, §8.3
    """The R step writes the record that `outcome` reads: Stage 4's R on the synthesis run's accepted query, never
    a final family, RM_RANDOM's declared seed; no window where the target has no labelled developmental case."""
    if not dev:
        world.cases["developmental"] = []
    world.revision[condition] = "BETTER"
    run_id = f"t-{CVE}-{MODEL}-1"
    unit = {"run_id": run_id, "cve": CVE, "condition": condition}
    summary = {"accepted": True, "error_kind": None, "final_query": str(world.seed_query)}
    memory_run._write(world.paths.runs / f"{run_id}.unit.json", unit)
    memory_run._write(world.paths.runs / run_id / "run_summary.json", summary)
    out = memory_run.r_step(run_id, paths=world.paths, make_target=world.target)
    assert world.made == [{"run_id": f"{run_id}-r", "stage": "stage5-pilot", "condition": condition, "final": False}]
    assert (out["selection"], out["random_seed"]) == (("random", 1) if condition == "RM_RANDOM" else ("disagreement",
                                                                                                        None))
    assert out["no_window"] == (None if dev else "no_developmental_cases") and "ZS-f" not in json.dumps(out)
    written = json.loads((world.paths.runs / f"{run_id}-r" / "r_summary.json").read_text())
    final, kind = memory_run.outcome(unit, summary, written)
    assert kind is None and final == written["final"] and _tag(Path(final)) == ("BETTER" if dev else "SEED")


def test_recognizer_checks_each_versions_target_methods(world, tmp_path):   # §6; offline, a fake runner
    """The recognizer's rows are keyed "fixed" and "vulnerable" from the reference pair, it holds where a result
    lies in a target method, and a version without a target method (no SubjectSpec, and none of upstream's fix
    methods present) is never analyzed: its row is unknown."""
    cve, file = "CVE-2018-1002201", "src/main/java/org/zeroturnaround/zip/ZipUtil.java"
    subjects, manifest = world.paths.data / "data" / "subjects", {}
    sources = {"vulnerable": "class Other {}\n",
               "fixed": "class Unpacker {\n  void process(InputStream in, ZipEntry e) {\n    check(e);\n  }\n}\n"}
    for version, text in sources.items():
        src = subjects / "src" / cve / version
        memory_run._write_text(src / file, text)
        memory_run._write(world.paths.data / "dbs" / version / "LWT_DB.json",
                          {"key": f"db-{version}", "spec": {"source_digest": tree_digest(src, symlinks="record")}})
        manifest[f"{version}_db"] = str(world.paths.data / "dbs" / version / "db")
    memory_run._write(subjects / "manifests" / f"{cve}.json", manifest)
    analyzed = []

    def analyze(db, query):
        analyzed.append((db.key, query.name))
        sarif = tmp_path / f"{db.key}.sarif"
        sarif.write_text(json.dumps({"runs": [{"results": [{"locations": [{"physicalLocation": {
            "artifactLocation": {"uri": file}, "region": {"startLine": 3}}}]}]}]}))
        return SimpleNamespace(key=f"rk-{db.key}", sarif_path=sarif)

    check = memory_run.recognizer(world.paths, cve, tmp_path / "check", runner=SimpleNamespace(analyze=analyze))
    rows = check(_component())
    assert (rows["fixed"]["positive"], rows["fixed"]["result_key"]) == (True, "rk-db-fixed")
    assert rows["vulnerable"] == {"positive": None, "error_kind": None, "result_key": None}
    assert analyzed == [("db-fixed", "recognize.ql")]
    assert memory.verdict(rows["fixed"]["positive"], rows["vulnerable"]["positive"])[0] is Applicability.UNKNOWN


# -- the split, freezing, the table, the pilot and its report (§4, §13) ---------------------------------------------------

def test_split_keeps_every_group_in_one_partition():   # handoff §15; STAGE5_DESIGN §11
    subjects = main_study(memory_run.load_split())          # D-075's extra targets: tests/test_extra_targets.py
    roles = Counter(m["role"] for m in subjects.values())
    assert roles == {"development": 2, "library_source": 3, "course_holdout": 5, "paper_holdout": 3}   # D-058
    assert memory_run.construction(subjects) == ["CVE-2018-1002200", "CVE-2018-1002201", "CVE-2018-1002202",
                                                 "CVE-2022-4244", "CVE-2023-37460"]
    assert all(m["evidence"][g].startswith("Verified ") for m in subjects.values()
               for g in ("origin_group", "related_group"))                               # wave 0 (criterion 2)
    # CVE-2018-12036 and CVE-2018-11762 belong to the 2018 Zip Slip disclosure, so they left the paper holdout
    # (D-058): kept, either would span the partitions.
    spanning = {**subjects, "CVE-2018-12036": {**subjects["CVE-2022-25842"], "origin_group": "zip-slip-2018"}}
    assert memory_run.group_problems(spanning) == [
        "origin_group zip-slip-2018 spans construction ['CVE-2018-1002200', 'CVE-2018-1002201', 'CVE-2018-1002202'] "
        "and holdout ['CVE-2018-12036']"]


def test_freeze_table_and_report_from_the_artifacts(world, monkeypatch):   # §4, §13
    for method in ("raw", "rm", "rm_random", "vs"):
        world.build(method)
    libraries = {c: memory_run.freeze("sonnet55", c, paths=world.paths) for c in memory_run.MEMORY_CONDITIONS}
    assert {c: [memory.ref(r) for r in lib.records] for c, lib in libraries.items()} == {
        "M": [f"{memory.component_id(SEED, 'raw')}@v1"], "RM": [f"{memory.component_id(SEED, 'raw')}@v2"],
        "VS": [f"{memory.component_id(SEED, 'VS')}@v1"], "RM_RANDOM": [f"{memory.component_id(SEED, 'raw')}@v3"]}
    copied = memory_run.REPORTS / "libraries" / "sonnet55-RM-p1"
    assert tree_digest(copied) == libraries["RM"].digest and (memory_run.REPORTS / "builds.jsonl").exists()
    assert [r["name"] for r in memory.jsonl(memory_run.REPORTS / "libraries.jsonl")][:1] == ["sonnet55-M-p1"]

    def recognize(paths, cve, out):                     # supported only where the change adds a protection
        def check(rec):
            memory.check_pack(rec, out / memory.ref(rec))
            return {"fixed": {"positive": cve != "CVE-2023-37460"}, "vulnerable": {"positive": False}}
        return check

    for cve in memory_run.construction(memory_run.load_split()):
        memory_run._write_text(world.paths.data / "data" / "subjects" / "src" / cve / "fix.cve.diff",
                               "diff --git a/A.java b/A.java\n+ if (!f.getCanonicalPath().startsWith(d)) throw x;\n")
    (table,) = [p for p in memory_run.table(paths=world.paths, recognize=recognize) if p.name.endswith("RM-p1.md")]
    rows = [line for line in table.read_text().splitlines() if line.startswith("| CVE-")]
    assert len(rows) == 5 and rows[0].endswith("| origin_group, related_group | True | False | supported |")
    assert "| CVE-2023-37460 |" in rows[-1] and rows[-1].endswith("| False | False | unsupported |")
    unit = {"block": "sonnet55", "condition": "Q", "cve": CVE, "replicate": 1}
    memory_run._write(memory_run.REPORTS / "pilot_schedule-sonnet55.json",
                      {"block": "sonnet55", "seed": "1/sonnet55/1", "units": [{**unit, "library": None, "order": 1}]})
    memory.append_jsonl(memory_run.REPORTS / "pilot_units.jsonl", {**unit, "run_id": None, "error": "x"})
    pilot = memory_run.report(paths=world.paths).read_text()
    assert "| sonnet55 | Q | 1 | 0 | 1 | 0 | 0 | 0 | 0 |" in pilot and "| sonnet55-RM-p1 | 1 |" in pilot   # failed to start
    assert "raw raw_admitted: 1" in pilot and (memory_run.ARTIFACTS / "memory_events.jsonl").exists()
    memory.append_jsonl(memory_run.REPORTS / "pilot_units.jsonl", {**unit, "run_id": "t-1"})   # run on a restart
    assert "| sonnet55 | Q | 1 | 0 | 0 | 1 | 0 | 1 | 0 |" in memory_run.report(paths=world.paths).read_text()   # once


def test_the_pilot_report_counts_every_scheduled_unit(world):   # review S5-004; §13
    """The report's denominators are the frozen schedule's. A unit that never started, failed to start, or has no
    terminal record (its evaluation failed, or the pilot stopped mid-unit and wrote no row) is counted in its own
    column and listed; a unit that failed to start and then ran counts once, as run."""
    paths = world.paths
    units = [{"block": "sonnet55", "cve": cve, "condition": c, "replicate": 1, "library": None}
             for c in ("Q", "M") for cve in memory_run.construction(memory_run.load_split())[:3]]
    units = [{**u, "order": i} for i, u in enumerate(units, 1)]
    memory_run._write(memory_run.REPORTS / "pilot_schedule-sonnet55.json",
                      {"block": "sonnet55", "seed": "1/sonnet55/1", "units": units})

    def ran(order: int, record: str | None = None) -> str:     # what target() leaves: a unit file, then the records
        u, run_id = units[order - 1], f"t-{units[order - 1]['cve']}-{MODEL}-{order}"
        memory_run._write(paths.runs / f"{run_id}.unit.json", {**u, "run_id": run_id, "stage": memory_run.STAGE_PILOT})
        memory_run._write(paths.runs / run_id / "run_summary.json", {"accepted": True})
        if record:
            memory_run._write(paths.runs / run_id / record, {"error_kind": None, "attempts": []})
        return run_id

    def row(order: int, **values) -> None:
        memory.append_jsonl(memory_run.REPORTS / "pilot_units.jsonl", {**units[order - 1], **values})

    row(1, run_id=ran(1, "run_manifest.json"))                       # Q: finished
    failed = ran(2, "evaluation_failed.json")                        # Q: its evaluation failed
    row(2, run_id=failed)
    stopped = ran(3)                                                  # Q: the pilot stopped during it: no row
    row(4, run_id=None, error="SystemExit('library sonnet55-M-p1 was never frozen')")   # M: failed to start
    row(6, run_id=None, error="SystemExit('x')")                     # M: failed to start, then ran   (5: never)
    row(6, run_id=ran(6, "run_manifest.json"))
    text = memory_run.report(paths=paths).read_text()
    # Scheduled, not started, startup failures, run, terminal records, no terminal record, accepted
    assert "| sonnet55 | Q | 3 | 0 | 0 | 3 | 1 | 2 | 3 |" in text
    assert "| sonnet55 | M | 3 | 1 | 1 | 1 | 1 | 0 | 1 |" in text
    listed = text.split("## Units without a terminal record")[1].split("##")[0].strip().splitlines()
    assert [line.split(":")[0] for line in listed] == [f"- sonnet55, order {n}" for n in (2, 3, 4, 5)]
    assert listed[0].endswith(f"evaluation failed, run {failed}")
    assert listed[1].endswith(f"incomplete, run {stopped}")
    assert listed[2].endswith("startup failure: SystemExit('library sonnet55-M-p1 was never frozen')")
    assert listed[3].endswith("M (replicate 1): not started")


def test_schedule_is_seeded_and_interleaved(world, monkeypatch):   # FAIR-09, FAIR-10; §13
    units = memory_run.pilot_units("sonnet55", memory_run.load_split(), batch="p1")
    assert Counter(u["condition"] for u in units) == {"Q": 5, "M": 5, "RM": 5, "VS": 5, "RM_RANDOM": 5, "R": 2}
    assert {u["cve"] for u in units if u["condition"] == "R"} == {"CVE-2018-1002200", "CVE-2018-1002202"}
    assert all(u["library"] == (f"sonnet55-{u['condition']}-p1" if u["condition"] in memory_run.MEMORY_CONDITIONS
                                else None) for u in units)
    order = memory_run.schedule(units, "1/sonnet55")
    assert order == memory_run.schedule(units, "1/sonnet55") != memory_run.schedule(units, "2/sonnet55")
    assert [u["order"] for u in order] == list(range(1, 28))
    assert sorted((u["cve"], u["condition"]) for u in order) == sorted((u["cve"], u["condition"]) for u in units)
    positions: dict[str, list[int]] = {}
    for seed in range(100):                     # no condition runs systematically earlier, R's two units included
        for u in memory_run.schedule(units, f"{seed}/sonnet55"):
            positions.setdefault(u["condition"], []).append(u["order"])
    assert all(13 <= sum(p) / len(p) <= 15 for p in positions.values()), positions
    assert memory_run.next_unit(order, {order[0]["cve"]})["cve"] != order[0]["cve"]

    calls, finished, active, refused, unfinished = [], [], set(), {1}, {5}

    def target(cve, condition, block, replicate, *, paths, library, order):
        assert (memory_run.REPORTS / "pilot_schedule-sonnet55.json").exists()   # written before the first unit
        assert cve not in active                                               # one unit per CVE at a time
        if order in refused:                                                   # e.g. its library was not frozen
            refused.discard(order)
            raise SystemExit("library sonnet55-Q-p1 was never frozen")
        active.add(cve)
        time.sleep(0.005)
        active.discard(cve)
        calls.append(order)
        run_id = f"t-{order}"                                                  # as target() does, before any step
        memory_run._write(paths.runs / f"{run_id}.unit.json", {"run_id": run_id, "block": block, "cve": cve,
                                                               "condition": condition, "replicate": replicate,
                                                               "stage": memory_run.STAGE_PILOT})
        if order not in unfinished:                                            # its evaluation finished
            memory_run._write(paths.runs / run_id / "run_manifest.json", {})
        return run_id

    def finish(run_id, *, paths):                                              # evaluation only (review S5-003)
        finished.append(run_id)
        memory_run._write(paths.runs / run_id / "run_manifest.json", {})
        return True

    monkeypatch.setattr(memory_run, "target", target)
    monkeypatch.setattr(memory_run, "finish", finish)
    monkeypatch.setattr(memory_run, "POLL_S", 0.001)
    memory_run.pilot(["sonnet55"], paths=world.paths, workers={"claude-code": 3, "codex": 3})
    assert sorted(calls) == list(range(2, 28)) and finished == []
    rows = memory.jsonl(memory_run.REPORTS / "pilot_units.jsonl")
    assert [r["error"] for r in rows if not r["run_id"]] == ["SystemExit('library sonnet55-Q-p1 was never frozen')"]
    written = json.loads((memory_run.REPORTS / "pilot_schedule-sonnet55.json").read_text())
    assert written["units"] == memory_run.schedule(units, written["seed"])
    memory_run.pilot(["sonnet55"], paths=world.paths, workers={"claude-code": 3, "codex": 3})   # a restart runs the
    assert sorted(calls) == list(range(1, 28))                     # unit that never started, only it, and finishes
    assert finished == ["t-5"]                                     # the one without a terminal record, no new run
    assert len(memory.jsonl(memory_run.REPORTS / "pilot_units.jsonl")) == 29                    # its error row kept
    memory_run.pilot(["sonnet55"], paths=world.paths, workers={"claude-code": 3, "codex": 3})
    assert len(calls) == 27 and finished == ["t-5"]


def test_a_stopped_pilot_starts_no_other_step_or_unit(world, monkeypatch, operator_stop):   # review S5-008
    """The operator's stop reaches the first unit's synthesis step, which returns once its processes have exited.
    The pilot then starts neither that unit's later steps nor another unit, gives the CVE lock back, and raises
    Stopped. The unit is left without a terminal record or failure record, and a restart finishes it by evaluation
    alone (no second synthesis) and runs the others."""
    from lwt.process import Stopped
    paths, steps = world.paths, []
    for cve in memory_run.construction(memory_run.load_split()):
        memory_run._write(paths.data / "data" / "subjects" / "manifests" / f"{cve}.json",
                          {"vulnerable_db": "v", "fixed_db": "f"})

    def run(cmd, *, env, **_):                          # a unit's step subprocess
        name = cmd[3] if cmd[2] == "lwt.memory_run" else "synthesis"
        run_id = cmd[cmd.index("--run" if name != "synthesis" else "--run-id") + 1]
        steps.append((run_id, name))
        if len(steps) == 1:                             # the operator's signal reached it; it stopped and exited
            operator_stop.set()
            return SimpleNamespace(returncode=1)
        if name == "evaluate":
            memory_run._write(paths.runs / run_id / "run_manifest.json", {})
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(memory_run, "target", partial(memory_run.target, run=run))
    monkeypatch.setattr(memory_run, "finish", partial(memory_run.finish, run=run))
    monkeypatch.setattr(memory_run, "unit_library", lambda *a: None)          # libraries are not the point here
    with pytest.raises(Stopped, match="pilot stopped"):
        memory_run.pilot(["sonnet55"], paths=paths, workers={"claude-code": 1, "codex": 0})
    ((stopped, _),) = steps
    unit = json.loads((paths.runs / f"{stopped}.unit.json").read_text())
    assert list(paths.runs.glob("*.unit.json")) == [paths.runs / f"{stopped}.unit.json"]     # no other unit started
    assert not (paths.runs / stopped).exists() and not (memory_run.REPORTS / "pilot_units.jsonl").exists()
    with (paths.data / "cache" / "locks" / f"{unit['cve']}.lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)                                       # given back
    operator_stop.clear()                                                                     # a restart
    memory_run.pilot(["sonnet55"], paths=paths, workers={"claude-code": 1, "codex": 0})
    assert [s for s in steps if s[0] == stopped] == [(stopped, "synthesis"), (stopped, "evaluate")]
    assert sum(name == "synthesis" for _, name in steps) == 27
    assert memory_run.started(paths)[memory_run.unit_key(unit)] == stopped


def test_a_unit_finished_while_the_pilot_stops_keeps_its_row(world, monkeypatch, operator_stop):   # S5-008, S5-006
    """The operator's stop lands while the first unit's evaluate step runs, and that step still writes the terminal
    record and exits (its evaluations were done, or cached). The unit is finished, so the pilot gives it its row in
    pilot_units.jsonl, which scripts/replication_checks.py reads; then it starts no other unit and raises Stopped.
    With the round-2 fix, _steps raised Stopped after that last step: the finished unit got no row, and a restart,
    which skips finished units, never wrote one, so the checker never saw the unit."""
    from lwt.process import Stopped
    paths, steps = world.paths, []
    for cve in memory_run.construction(memory_run.load_split()):
        memory_run._write(paths.data / "data" / "subjects" / "manifests" / f"{cve}.json",
                          {"vulnerable_db": "v", "fixed_db": "f"})

    def run(cmd, *, env, **_):                          # a unit's step subprocess
        name = cmd[3] if cmd[2] == "lwt.memory_run" else "synthesis"
        run_id = cmd[cmd.index("--run" if name != "synthesis" else "--run-id") + 1]
        steps.append((run_id, name))
        if name == "evaluate":                          # the signal came as it finished: its record is written
            memory_run._write(paths.runs / run_id / "run_manifest.json", {})
            operator_stop.set()
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(memory_run, "target", partial(memory_run.target, run=run))
    monkeypatch.setattr(memory_run, "unit_library", lambda *a: None)          # libraries are not the point here
    with pytest.raises(Stopped, match="pilot stopped"):
        memory_run.pilot(["sonnet55"], paths=paths, workers={"claude-code": 1, "codex": 0})
    (finished,) = {run_id for run_id, _ in steps}
    assert steps[-1] == (finished, "evaluate")
    assert list(paths.runs.glob("*.unit.json")) == [paths.runs / f"{finished}.unit.json"]    # no other unit started
    assert [(r["run_id"], r["finished"]) for r in memory.jsonl(memory_run.REPORTS / "pilot_units.jsonl")] == [
        (finished, True)]
    assert not (paths.runs / finished / "evaluation_failed.json").exists()


# -- the one CodeQL test (§12; -m codeql, run only when CodeQL slots are free; no model call) --------------------------

# A host query that uses the barrier: an archive entry's name reaching a file write. The File(parent, child) step is
# declared here, since CodeQL's default models leave it to PathSanitizer.
HOST = """/**
 * @kind problem
 * @id lwt/host
 */
import java
import semmle.code.java.dataflow.TaintTracking
import ContainmentGuard

module EntryToWrite implements DataFlow::ConfigSig {
  predicate isSource(DataFlow::Node n) {
    n.asExpr().(MethodCall).getMethod().hasQualifiedName("java.util.zip", "ZipEntry", "getName")
  }

  predicate isSink(DataFlow::Node n) {
    exists(ClassInstanceExpr c |
      c.getConstructedType().hasQualifiedName("java.io", "FileOutputStream") and n.asExpr() = c.getArgument(0)
    )
  }

  predicate isAdditionalFlowStep(DataFlow::Node a, DataFlow::Node b) {
    exists(ClassInstanceExpr c |
      c.getConstructedType().hasQualifiedName("java.io", "File") and a.asExpr() = c.getArgument(1) and b.asExpr() = c
    )
  }

  predicate isBarrier(DataFlow::Node n) { isContainmentGuarded(n) }
}

module Flow = TaintTracking::Global<EntryToWrite>;

from DataFlow::Node source, DataFlow::Node sink
where Flow::flow(source, sink)
select source, "an archive entry's name reaches a file write"
"""


@pytest.mark.codeql
def test_the_recognizer_and_the_removal_test_run_under_codeql(tmp_path, repo_root, data_root, codeql_home):   # §12
    """Stage 4's component on the oracle's probes: the recognizer compiles from its pack, and is supported for the
    pair VULN→FIX and unsupported for VULN→T03; a host query that uses the barrier, in a workspace pack mirrored
    and frozen as a run's is, flags VULN but not FIX, and its none() stub flags FIX: used, under a new result key."""
    from lwt.codeql_runner import CodeQLRunner, DbSpec
    from lwt.components import removal
    from lwt.oracle import FAMILIES, java_source
    from lwt.refine_run import case_row, evaluate
    runner = CodeQLRunner(LwtPaths(repo=repo_root, data=data_root), codeql_home, threads=2, ram_mb=4096,
                          cache_root=tmp_path / "cache", scratch_root=tmp_path / "scratch")
    probes = {}
    for family in ("VULN", "FIX", "T03"):
        src = tmp_path / "probes" / family
        src.mkdir(parents=True)
        (src / "Extractor.java").write_text(java_source(family))
        db = runner.create_db(src, DbSpec(source_digest=tree_digest(src, symlinks="record"),
                                          build_recipe={"dependency_network": "none", "runner": "host"}))
        probes[family] = Case(f"probe-{family}", "probe", src, db, ("Extractor.java::extract",), (),
                              FAMILIES[family][0] == "vulnerable")
    (component,) = (repo_root / "reports" / "components").glob("x-*-062957.ContainmentGuard.qll")
    code = component.read_text()
    rec = memory.record(component_id="C-0062957a", version=1, method="raw", parent=None, code=code, origin=CVE,
                        builder_model=MODEL, patched=(), decision=memory.decide_raw(True, [], []))
    for fixed, expected in (("FIX", Applicability.SUPPORTED), ("T03", Applicability.UNSUPPORTED)):
        rows = memory_run.recognizer_on({"vulnerable": probes["VULN"], "fixed": probes[fixed]},
                                        tmp_path / f"check-{fixed}", runner)(rec)
        assert rows["fixed"]["error_kind"] is None and rows["vulnerable"]["error_kind"] is None, rows   # it compiled
        assert memory.verdict(rows["fixed"]["positive"], rows["vulnerable"]["positive"])[0] is expected, rows

    ws, evaluator = tmp_path / "work", tmp_path / "evaluator"           # the agent's workspace, upstream's directory
    for d in (ws, evaluator):
        d.mkdir()
        shutil.copy2(repo_root / "upstream" / "qlcoder" / "qlpack.yml", d / "qlpack.yml")
    (ws / "ContainmentGuard.qll").write_text(code)
    (ws / "host.ql").write_text(HOST)
    mirror(ws, evaluator, set())
    host, keys = freeze_query(evaluator / "host.ql", tmp_path / "frozen"), {}

    def predict(query: Path, case: Case):
        row = case_row(runner, query, case)
        keys[str(query), case.case_id] = row["result_key"]
        return row["positive"], row["positive_with_sink"]

    cases = [probes["VULN"], probes["FIX"]]
    after, _ = evaluate(predict, host, cases)
    assert after == {"probe-VULN": True, "probe-FIX": False}
    test = removal(host, tmp_path / "without", cases, predict, after)
    assert (test["result"], test["changes"], test["without"]) == (
        "used", ["probe-FIX"], {"probe-VULN": True, "probe-FIX": True})
    assert keys[str(frozen_query(Path(test["pack"]))), "probe-FIX"] != keys[str(host), "probe-FIX"]


def test_the_removal_retest_recovers_a_removal_test_lost_to_the_folder_name(world, tmp_path, monkeypatch):   # D-063
    """The pilot's removal test ran under a pack folder named C-...@vN, which CodeQL refuses: every case came out
    not run and the test inconclusive. The re-test runs it again on the unit's frozen query, cases and recorded
    predictions under the fixed folder rule, writes its own record once, and leaves the unit's records as they are."""
    paths, cases = world.paths, [c for kind in ("reference", "probe", "developmental", "final")
                                 for c in world.cases[kind]]
    code = _guard("BETTER")
    offered = {"digest": "D", "retrieval_snapshot": "S",
               "offered": [{"component": "C-0000000a@v2", "file": "ContainmentGuard.qll",
                            "code_hash": memory.record(component_id="C-0000000a", version=2, method="RM", parent=None,
                                                       code=code, origin=CVE, builder_model=MODEL, patched=(),
                                                       decision=memory.decide_raw(True, [], [])).code_hash}]}
    pack = tmp_path / "packs" / "refined"
    pack.mkdir(parents=True)
    (pack / "qlpack.yml").write_text("name: work\n")
    (pack / "query.ql").write_text(INTEGRATED)
    (pack / "ContainmentGuard.qll").write_text(code)
    seed = tmp_path / "packs" / "synthesis"
    seed.mkdir(parents=True)
    (seed / "qlpack.yml").write_text("name: work\n")
    (seed / "query.ql").write_text(INTEGRATED)
    (seed / "ContainmentGuard.qll").write_text(_guard("SEED"))
    memory_run._write(paths.runs / "t-ok.unit.json", {
        "run_id": "t-ok", "cve": CVE, "condition": "RM", "block": "sonnet55", "replicate": 1,
        "library": "sonnet55-RM-p1", "task_order": 1, "harness": "claude-code", "model": MODEL, "effort": "medium"})
    memory_run._write(paths.runs / "t-ok" / "run_summary.json",
                      {"accepted": True, "final_query": str(seed / "query.ql"), "error_kind": None, "memory": offered})
    memory_run._write(paths.runs / "t-ok-r" / "r_summary.json", {"final": str(pack / "query.ql"), "stopped": None})

    def refused(query, case):                    # CodeQL reads '@' in a query path as a pack version
        return {"positive": None, "error_kind": "harness"} if "@" in str(query) else _row(query, case)
    with monkeypatch.context() as m:             # the pilot's code: the folder took the component's ref as it is
        m.setattr(memory, "pack_folder", lambda ref: ref)
        memory_run.evaluate_unit("t-ok", paths=paths, cases=cases, predict_row=refused)
    events = paths.runs / "t-ok" / "memory_events.jsonl"
    before = events.read_text()
    lost = [json.loads(line) for line in before.splitlines() if json.loads(line)["event"] == "use"][0]["detail"]
    assert lost["removal"]["result"] == "inconclusive" and len(lost["removal"]["not_run"]) == len(CASE_IDS)

    record = memory_run.retest_removal("t-ok", paths=paths, cases=cases, predict_row=refused)
    (result,) = record["results"]
    assert (result["component"], result["original"], result["retest"]["result"]) == ("C-0000000a@v2", "inconclusive", "used")
    assert result["retest"]["changes"] == ["ZS-a", "ZS-f", "probe-FIX", "probe-T03", "reference-fixed"]
    assert "@" not in result["retest"]["pack"] and result["result_keys_without"]["ZS-a"] == "STUB/ZS-a"
    assert record["decision"] == "D-063" and "commit" in record["code"]       # empty outside a git checkout
    assert events.read_text() == before                                   # the unit's own records are untouched
    with pytest.raises(FileExistsError):                                   # written once
        memory_run.retest_removal("t-ok", paths=paths, cases=cases, predict_row=_row)
    table = memory_run.retest_report(paths, ["t-ok"]).read_text()
    assert "| t-ok | RM | C-0000000a@v2 | imported | inconclusive | used | ZS-a, ZS-f, probe-FIX, probe-T03, reference-fixed | 0 |" in table


def test_the_attribution_replay_splits_the_builtin_sanitizer_from_the_components_clauses(world, tmp_path):
    """D-063's re-test switched off CodeQL's built-in sanitizer and the component's own clauses together. The replay
    runs the unit's frozen final query five ways (with the component as stored in the library) on the cases its use
    event lists, writes its own record once, and reports which part reproduces each changed verdict, in three views."""
    paths = world.paths

    def case(cid, kind, expected, family=None, base=None, cve_label=None, strict=None):
        row = {"family": family, "base": base, "label_cve": cve_label, "label_strict": strict} if family else None
        return Case(cid, kind, tmp_path, None, ("A.java::m",), (), expected, row)
    cases = [case("reference-vulnerable", "reference", True), case("reference-fixed", "reference", False),
             case("probe-FIX", "probe", False),
             case("ZS-v", "final", None, "T00", "vulnerable", "vulnerable", "vulnerable"),
             case("ZS-x", "final", None, "T00", "fixed", "target_negative", "vulnerable"),
             case("ZS-w", "final", None, "T07", "fixed", "vulnerable", "vulnerable")]
    pack = tmp_path / "packs" / "final"
    pack.mkdir(parents=True)
    (pack / "qlpack.yml").write_text("name: work\n")
    (pack / "query.ql").write_text(INTEGRATED)
    (pack / "ContainmentGuard.qll").write_text(
        "import java\nimport semmle.code.java.security.PathSanitizer\n\npredicate isContainmentGuarded("
        "DataFlow::Node node) {\n  node instanceof PathInjectionSanitizer\n  or\n  node.asExpr() instanceof Learned\n}\n")
    stored = memory_run.REPORTS / "libraries" / "sonnet55-M-p1" / "C-0000000a@v1"
    stored.mkdir(parents=True)
    (stored / "ContainmentGuard.qll").write_text("// STORED\npredicate isContainmentGuarded(DataFlow::Node node) { none() }\n")
    quiet = {"none": set(), "builtin": {"reference-fixed", "probe-FIX"},          # what each arm silences
             "learned": {"reference-fixed", "ZS-x", "ZS-w"}, "both": {"reference-fixed", "probe-FIX", "ZS-x", "ZS-w"},
             "offered": {"probe-FIX"}}

    def row(query, c):
        code = (pack_root(query) / "ContainmentGuard.qll").read_text()
        arm = ("offered" if "// STORED" in code else "none" if "{ none() }" in code
               else "builtin" if "{ node instanceof PathInjectionSanitizer }" in code
               else "learned" if "  none()\n  or" in code else "both")
        flagged = c.case_id not in quiet[arm]
        return {"positive": flagged, "positive_with_sink": flagged, "error_kind": None, "result_key": f"{arm}/{c.case_id}"}
    memory_run._write(paths.runs / "t-ok.unit.json",
                      {"run_id": "t-ok", "cve": CVE, "condition": "M", "library": "sonnet55-M-p1"})
    use = {"event": "use", "component": "C-0000000a@v1", "code_hash": "H",
           "detail": {"final_query": str(pack / "query.ql"), "state": "adapted", "removal": {"result": "used"},
                      "with": {c.case_id: c.case_id not in quiet["both"] for c in cases}}}
    (paths.runs / "t-ok").mkdir(parents=True)
    (paths.runs / "t-ok" / "memory_events.jsonl").write_text(json.dumps(use) + "\n")

    record = memory_run.replay_attribution("t-ok", paths=paths, cases=cases, predict_row=row, workers=2)
    (result,) = record["results"]
    assert {a: {k for k, v in result["arms"][a]["positive"].items() if not v} for a in memory_run.REPLAY_ARMS} == quiet
    assert result["arms"]["both"]["positive"] == result["recorded"] and "commit" in record["code"]
    assert "@" not in "".join(result["arms"][a]["pack"] for a in memory_run.REPLAY_ARMS)
    assert (paths.runs / "t-ok" / "memory" / memory_run.REPLAY_RECORD).exists()
    with pytest.raises(FileExistsError):                                   # written once
        memory_run.replay_attribution("t-ok", paths=paths, cases=cases, predict_row=row)
    labels = {"t-ok": {c.case_id: memory_run.case_labels(c, cases) for c in cases}}
    assert labels["t-ok"]["reference-fixed"] == ("target_negative", "vulnerable")   # its unchanged rebuild's labels
    text = memory_run.replay_report(paths, ["t-ok"], labels, {"t-ok": {c.case_id: c.kind for c in cases}}).read_text()
    # agreed labels: reference-vulnerable, ZS-v, ZS-w unsafe; probe-FIX safe
    assert "| t-ok | M | C-0000000a@v1 | adapted | none | 3/3 | 3/3 | 5/5 | 1/1 | 3/3 | 1/1 | 0 |" in text
    assert "| t-ok | M | C-0000000a@v1 | adapted | as used | 2/3 | 0/3 | 2/5 | 0/1 | 2/3 | 0/1 | 0 |" in text
    assert ("| t-ok | adapted | probe-FIX | probe | target_negative | target_negative | alert | quiet | alert | quiet | "
            "quiet | built-in alone |") in text
    assert ("Changed verdicts: 4. Reproduced by: 1 built-in alone, 1 either alone, 2 own clauses alone. "
            "The component as stored changes 1 of them.") in text


def test_attribution_never_counts_an_evaluation_error_as_a_change_or_as_sole_credit():   # code review S5-AR-003
    assert memory_run.attribution(None, False, False, False) is None          # no measured change
    assert memory_run.attribution(True, None, False, False) == "incomplete"   # the built-in's part is unknown
    assert memory_run.attribution(True, True, False, False) == "own clauses alone"
    assert memory_run.attribution(True, False, True, False) == "built-in alone"
    assert memory_run.attribution(True, True, True, False) == "only both together"
    assert memory_run.attribution(True, False, False, False) == "either alone"
    assert memory_run.attribution(True, True, True, True) is None
