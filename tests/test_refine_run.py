"""The R loop with a fake agent and fake evaluations (lwt.refine_run)."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest

from lwt.refine_run import SEED_NOT_RUN, Case, run_r

# What each query text predicts on each case (True: flagged), under QLCoder's rule.
TABLE = {
    "SEED": {"ref-v": True, "ref-f": False, "probe-VULN": True, "probe-FIX": False, "d1": True, "d2": True, "d3": True},
    "ALT1": {"ref-v": True, "ref-f": False, "probe-VULN": True, "probe-FIX": False, "d1": False, "d2": True, "d3": False},
    "BAD": {"ref-v": True, "ref-f": True, "probe-VULN": True, "probe-FIX": False, "d1": False},
    "GOOD": {"ref-v": True, "ref-f": False, "probe-VULN": True, "probe-FIX": False, "d1": False},
    "FLIPPED": {"ref-v": True, "ref-f": False, "probe-VULN": False, "probe-FIX": True, "d1": False},
    "PROBES-ERR": {"ref-v": True, "ref-f": False, "probe-VULN": None, "probe-FIX": None, "d1": False},
}
LIMITS = {"max_candidates": 2, "additional_label_budget": 1, "max_refinement_rounds": 2}


def _predict(query: Path, c: Case):
    text = query.read_text().split("//")[0].strip()
    flagged = TABLE[text].get(c.case_id)
    return flagged, True if flagged is not None else None          # with the sink, everything is flagged


def _setup(tmp_path):
    seed = tmp_path / "seed" / "query.ql"
    seed.parent.mkdir()
    seed.write_text("SEED")
    (seed.parent / "helper.qll").write_text("module H {}")
    src = tmp_path / "challenge"
    src.mkdir()
    (src / "A.java").write_text("class A { void m() {} }")

    def case(cid, kind, expected):
        return Case(cid, kind, src, None, ("A.java::m",), (), expected)

    reference = [case("ref-v", "reference", True), case("ref-f", "reference", False)]
    probes = [case("probe-VULN", "probe", True), case("probe-FIX", "probe", False)]
    dev = [case("d1", "developmental", False), case("d2", "developmental", True), case("d3", "developmental", None)]
    ws = tmp_path / "work"
    ws.mkdir()
    return seed, ws, reference, probes, dev


def _run(tmp_path, revisions, *, on_alternatives=None, ask_error=None):
    seed, ws, reference, probes, dev = _setup(tmp_path)
    prompts, seen = {}, {}

    def ask(phase, prompt):
        prompts[phase] = prompt
        seen[phase] = sorted(p.name for p in ws.glob("*.ql*"))
        if ask_error and phase == ask_error:
            raise RuntimeError("rate_limited: usage limit")
        if phase == "r_alternatives":
            (ws / "alt1.ql").write_text("ALT1")
            (ws / "alt2.ql").write_text("SEED  // the same query, reformatted")
            if on_alternatives:
                on_alternatives(ws)
        else:
            (ws / "revised.ql").write_text(revisions[phase])
            (ws / f"left-by-{phase}.qll").write_text("module X {}")

    rec = run_r(seed=seed, ws=ws, out=tmp_path / "out", repository="o/r", cve="CVE-1", target="m in A.java",
                reference=reference, probes=probes, dev=dev, ask=ask, predict=_predict, limits=LIMITS)
    return rec, prompts, seen


def test_the_seed_is_refined_on_a_disputed_example_and_only_a_passing_revision_is_admitted(tmp_path):
    rec, prompts, _ = _run(tmp_path, {"r_refine_1": "BAD", "r_refine_2": "GOOD"})
    assert [c["name"] for c in rec["candidates"]] == ["seed", "alt1", "alt2"]
    assert rec["deduplicated"] == ["seed", "alt1"]                  # alt2 is the seed reformatted
    assert rec["selected"] == ["d1"]                                # the only disputed labelled case; d3 has no label
    assert rec["examples"] == [{"case": "d1", "expected": False, "observed": True, "counterexample": True}]
    assert [(r["round"], r["admitted"]) for r in rec["rounds"]] == [(1, False), (2, True)]
    assert rec["rounds"][0]["why"] == ["reference pair not separated"]
    assert Path(rec["final"]).parent.name == "revision-2" and Path(rec["final"]).read_text() == "GOOD"
    assert rec["candidates"][0]["with_sink"]["ref-f"] is True       # the sink rule is recorded beside (D-037)
    assert "`examples/1/A.java`, method `m`: expected no alert; the query gives an alert." in prompts["r_refine_1"]
    assert "d2" not in prompts["r_refine_1"] and "label" not in prompts["r_refine_1"].lower()


def test_the_seed_is_the_frozen_input_whatever_the_agent_does_to_its_copy(tmp_path):   # review S4-004
    def tamper(ws):
        (ws / "seed.ql").write_text("ALT1")
        (ws / "helper.qll").write_text("module Tampered {}")
    rec, _, _ = _run(tmp_path, {"r_refine_1": "GOOD"}, on_alternatives=tamper)
    seed = rec["candidates"][0]
    assert Path(seed["query"]).read_text() == "SEED" and seed["predictions"]["d1"] is True
    assert (Path(seed["query"]).parent / "helper.qll").read_text() == "module H {}"


def test_each_round_starts_from_the_current_querys_pack_only(tmp_path):   # review S4-004
    _, _, seen = _run(tmp_path, {"r_refine_1": "BAD", "r_refine_2": "GOOD"})
    assert "left-by-r_refine_1.qll" not in seen["r_refine_2"]       # the rejected revision's library is gone
    assert seen["r_refine_2"] == ["current.ql", "helper.qll"]


@pytest.mark.parametrize("revision", ["FLIPPED", "PROBES-ERR"])
def test_a_revision_that_loses_a_probe_the_current_query_passes_is_rejected(tmp_path, revision):   # review S4-002
    rec, _, _ = _run(tmp_path, {"r_refine_1": revision, "r_refine_2": revision})
    assert not rec["rounds"][0]["admitted"]
    assert set(rec["rounds"][0]["why"]) == {"probe probe-VULN regresses", "probe probe-FIX regresses"}
    assert Path(rec["final"]).read_text() == "SEED"


def test_a_stopped_run_keeps_its_record(tmp_path):   # review S4-007
    rec, _, _ = _run(tmp_path, {}, ask_error="r_refine_1")
    assert rec["stopped"] == "rate_limited: usage limit" and rec["final"] is None
    assert rec["selected"] == ["d1"] and len(rec["candidates"]) == 3 and rec["examples"]


def test_nothing_is_refined_when_the_seed_already_matches_every_example(tmp_path):
    seed = tmp_path / "seed" / "query.ql"
    seed.parent.mkdir()
    seed.write_text("ALT1")
    reference = [Case("ref-v", "reference", tmp_path, None, ("A.java::m",), (), True),
                 Case("ref-f", "reference", tmp_path, None, ("A.java::m",), (), False)]
    dev = [Case("d1", "developmental", tmp_path, None, ("A.java::m",), (), False)]
    asked = []
    rec = run_r(seed=seed, ws=tmp_path / "work", out=tmp_path / "out", repository="o/r", cve="CVE-1", target="m",
                reference=reference, probes=[], dev=dev, ask=lambda phase, prompt: asked.append(phase),
                predict=lambda query, c: (TABLE["ALT1"].get(c.case_id), None), limits=LIMITS)
    assert asked == ["r_alternatives"] and rec["rounds"] == [] and rec["final"] == str(seed)


def test_a_window_past_the_run_budget_ends_the_run(monkeypatch, tmp_path):   # review S4-003
    from types import SimpleNamespace

    import lwt.harness
    from lwt.refine_run import Target
    from lwt.schemas import ErrorKind
    t = object.__new__(Target)
    t.limits = {"context_window_timeout_s": 3600, "max_turns_per_context_window": 50}
    t.harness, t.model, t.run_id, t.ws, t.stage, t.cve, t.condition = "claude-code", "m", "r", tmp_path, "s", "C", "R"
    t.servers, t.seed_summary, t.paths, t.ledger, t.caps, t.pins, t.invocations = {}, {}, None, None, None, {}, []
    t.deadline, seen = time.monotonic() + 100, {}

    def fake_run_agent(req, **kwargs):
        seen["timeout"] = req.timeout_s
        return SimpleNamespace(invocation_id="i", stopped_by="token budget: 12 > 10 remaining",
                               error_kind=ErrorKind.BUDGET, violations=[])

    monkeypatch.setattr(lwt.harness, "run_agent", fake_run_agent)
    with pytest.raises(RuntimeError, match="run token total"):
        t.ask("phase", "prompt")
    assert seen["timeout"] <= 100                                   # cut to the run's remaining wall clock
    t.deadline = time.monotonic() - 1
    with pytest.raises(RuntimeError, match="wall clock"):
        t.ask("phase", "prompt")


def test_a_window_the_ledger_or_the_harness_refuses_stops_the_run_with_its_kind(monkeypatch, tmp_path):   # D-014
    """A refused window raises before it runs. Its stop names its kind, as the adapter's stops do, so a unit whose
    R step stops this way ends as that error, never as a completed unit (memory_run.outcome)."""
    import lwt.harness
    from lwt.budget import BudgetError
    from lwt.harness import HarnessError
    from lwt.refine_run import Target
    from lwt.schemas import ErrorKind
    t = object.__new__(Target)
    t.limits = {"context_window_timeout_s": 3600, "max_turns_per_context_window": 50}
    t.harness, t.model, t.run_id, t.ws, t.stage, t.cve, t.condition = "codex", "m", "r", tmp_path, "s", "C", "RM"
    t.servers, t.seed_summary, t.paths, t.ledger, t.caps, t.pins, t.invocations = {}, {}, None, None, None, {}, []
    t.deadline = None
    for error, stop in ((BudgetError("run r has unresolved usage; token cap cannot be checked"), "budget: run r has"),
                        (HarnessError("codex: pinned file missing"), "harness: codex: pinned file missing"),
                        (HarnessError("workspace outside", ErrorKind.ISOLATION_VIOLATION),
                         "isolation_violation: workspace outside")):
        def refused(req, *, error=error, **kwargs):
            raise error
        monkeypatch.setattr(lwt.harness, "run_agent", refused)
        with pytest.raises(RuntimeError, match=f"^{re.escape(stop)}"):
            t.ask("r_refine_1", "prompt")
    assert t.invocations == []


def test_candidates_that_differ_only_in_a_library_are_both_kept(tmp_path):   # review S4-010
    seed, ws, reference, probes, dev = _setup(tmp_path)

    def ask(phase, prompt):
        if phase == "r_alternatives":
            (ws / "alt1.ql").write_text("SEED")                       # the same query text ...
            (ws / "helper.qll").write_text("module Guard {}")        # ... with a different library

    def predict(query: Path, c: Case):
        guard = "Guard" in (query.parent / "helper.qll").read_text()
        flagged = TABLE["ALT1" if guard else "SEED"].get(c.case_id)
        return flagged, flagged

    rec = run_r(seed=seed, ws=ws, out=tmp_path / "out", repository="o/r", cve="CVE-1", target="m",
                reference=reference, probes=probes, dev=dev, ask=ask, predict=predict, limits=LIMITS)
    assert rec["deduplicated"] == ["seed", "alt1"] and rec["selected"] == ["d1"]
    assert rec["disagreement"]["d1"] == 0.25


def test_provenance_and_evaluations_record_every_identity(tmp_path):   # review S4-006
    from types import SimpleNamespace
    from lwt.refine_run import Target
    t = object.__new__(Target)
    db = SimpleNamespace(key="K", spec=SimpleNamespace(source_digest="S"), meta={})
    case = Case("c1", "probe", tmp_path, db, ("A.java::m",), (), True)
    t.reference, t.probes, t.dev, t.final = [], [case], [], []
    t.code, t.corpus = {"commit": "abc", "uncommitted": False}, {"path": "/corpus", "manifest_sha256": "M"}
    t.harness, t.model, t.seed_run, t.limits, t.seed_summary = "codex", "m", "q-1", {}, {}
    t.pins = {"codex": SimpleNamespace(version="0.167.0")}
    t.seed = tmp_path / "query.ql"
    t.seed.write_text("select 1")
    t.runner = SimpleNamespace(content_digest=lambda d: "CONTENT")
    prov = t.provenance("rules")
    assert prov["code"]["commit"] == "abc" and prov["corpus"]["manifest_sha256"] == "M"
    assert prov["cases"]["c1"] == {"kind": "probe", "db": "K", "source_digest": "S", "content_sha256": "CONTENT"}
    t.evaluations = []
    t.predict_row(t.seed, Case("c2", "final", tmp_path, None, ("A.java::m",)))
    assert t.evaluations[0]["case"] == "c2" and t.evaluations[0]["error_kind"] == "build"
    assert len(t.evaluations[0]["query_sha256"]) == 64


# -- Stage 5: the component unit, random selection over given candidates, the CVE diff, construction cases ---

def _guard(tag: str) -> str:
    """A component library; the fake evaluation reads its behaviour from TAG."""
    return f'predicate isContainmentGuarded(DataFlow::Node node) {{ node.toString() = "{tag}" }}\n'


# What the origin query predicts with each component, by tag.
GUARDS = {
    "V1": {"ref-v": True, "ref-f": False, "probe-VULN": True, "probe-FIX": False, "d1": True, "d2": True},
    "WIDE": {"ref-v": True, "ref-f": False, "probe-VULN": True, "probe-FIX": False, "d1": False, "d2": False},
    "NARROW": {"ref-v": True, "ref-f": False, "probe-VULN": True, "probe-FIX": True, "d1": True, "d2": True},
    "FIXED": {"ref-v": True, "ref-f": False, "probe-VULN": True, "probe-FIX": False, "d1": False, "d2": True},
}


def _guarded(stub: dict | None = None):
    """A fake evaluation of the component at the query's pack root; STUB: what its none() stub predicts."""
    def predict(query: Path, c: Case):
        library = (query.parent / "ContainmentGuard.qll").read_text()
        if "{ none() }" in library:
            flagged = (stub or {}).get(c.case_id)
        else:
            flagged = GUARDS[re.search(r'"(\w+)"', library).group(1)].get(c.case_id)
        return flagged, flagged
    return predict


def _component_setup(tmp_path):
    seed, ws, reference, probes, dev = _setup(tmp_path)
    (seed.parent / "ContainmentGuard.qll").write_text(_guard("V1"))      # the stored version's pack: v1
    return dict(seed=seed, repository="o/r", cve="CVE-1", target="m in A.java", reference=reference, probes=probes,
                dev=dev, limits=LIMITS, unit="component"), ws


def test_component_candidates_differ_only_in_the_library(tmp_path):   # STAGE5_DESIGN §3.3
    common, ws = _component_setup(tmp_path)
    prompts = {}

    def ask(phase, prompt):
        prompts[phase] = prompt
        if phase == "r_alternatives":
            (ws / "alt1.qll").write_text(_guard("WIDE"))
            (ws / "alt2.qll").write_text(_guard("NARROW"))
            (ws / "seed.ql").write_text("TAMPERED")                      # nothing else comes from the workspace
            (ws / "helper.qll").write_text("module Tampered {}")
            (ws / "extra.qll").write_text("module Extra {}")

    rec = run_r(ws=ws, out=tmp_path / "out", ask=ask, predict=_guarded(), **common)
    assert "`alt1.qll` and `alt2.qll`" in prompts["r_alternatives"] and "`revised.qll`" in prompts["r_refine_1"]
    for candidate, tag in zip(rec["candidates"][1:], ("WIDE", "NARROW")):
        pack = Path(candidate["query"]).parent
        assert sorted(p.name for p in pack.iterdir()) == ["ContainmentGuard.qll", "helper.qll", "qlpack.yml",
                                                          "query.ql"]
        assert (pack / "query.ql").read_text() == "SEED" and (pack / "helper.qll").read_text() == "module H {}"
        assert (pack / "ContainmentGuard.qll").read_text() == _guard(tag)
    assert rec["deduplicated"] == ["seed", "alt1", "alt2"] and rec["selected"] == ["d1"]
    assert rec["rounds"][0]["why"] == ["no revised.qll written"]


@pytest.mark.parametrize("unit", ["query", "component"])
def test_no_window_without_labelled_developmental_cases(tmp_path, unit):   # D-034 rule 4; STAGE5_DESIGN §3.3, §7.4
    seed, ws, reference, probes, dev = _setup(tmp_path)
    asked = []
    rec = run_r(seed=seed, ws=ws, out=tmp_path / "out", repository="o/r", cve="CVE-1", target="m",
                reference=reference, probes=probes, dev=[c for c in dev if c.expected is None],
                ask=lambda phase, prompt: asked.append(phase), predict=_predict, limits=LIMITS, unit=unit)
    assert asked == [] and rec["no_window"] == "no_developmental_cases" and rec["final"] == str(seed)
    assert rec["candidates"][0]["predictions"] == {"ref-v": True, "ref-f": False, "probe-VULN": True,
                                                    "probe-FIX": False, "d3": True}   # the frozen input still ran


@pytest.mark.parametrize("stub, admitted", [
    ({"ref-v": True, "ref-f": True}, True),        # without the component the fixed version is flagged: load-bearing
    ({"ref-v": True, "ref-f": False}, False),      # nothing moves: the revised component is inert in its query
])
def test_an_inert_revision_fails_the_integration_recheck(tmp_path, stub, admitted):   # STAGE5_DESIGN §3.3, §11.4
    from lwt.components import integration_recheck
    common, ws = _component_setup(tmp_path)

    def ask(phase, prompt):
        name, tag = ("alt1.qll", "WIDE") if phase == "r_alternatives" else ("revised.qll", "FIXED")
        (ws / name).write_text(_guard(tag))

    predict = _guarded(stub)
    rec = run_r(ws=ws, out=tmp_path / "out", ask=ask, predict=predict,
                admit_extra=integration_recheck(common["reference"], predict), **common)
    first = rec["rounds"][0]
    assert first["admitted"] is admitted and first["why"] == ([] if admitted else ["integration: removal check inert"])
    assert (Path(rec["final"]).parent / "ContainmentGuard.qll").read_text() == _guard("FIXED" if admitted else "V1")


def test_a_revision_admit_refuses_is_never_rechecked(tmp_path):   # no further CodeQL analyses for it
    common, ws = _component_setup(tmp_path)
    rechecked = []

    def ask(phase, prompt):
        name, tag = ("alt1.qll", "WIDE") if phase == "r_alternatives" else ("revised.qll", "NARROW")
        (ws / name).write_text(_guard(tag))

    def recheck(revised, preds):
        rechecked.append(revised)
        return ["integration: never reached"]

    rec = run_r(ws=ws, out=tmp_path / "out", ask=ask, predict=_guarded(), admit_extra=recheck, **common)
    assert [r["admitted"] for r in rec["rounds"]] == [False, False] and rechecked == []
    assert "probe probe-FIX regresses" in rec["rounds"][0]["why"] and "never reached" not in json.dumps(rec)


def test_random_selection_reuses_the_given_candidates(tmp_path):   # RM_RANDOM: RM's pool, its own selection
    from lwt.refine import select
    common, ws = _component_setup(tmp_path)

    def ask(phase, prompt):
        if phase == "r_alternatives":
            (ws / "alt1.qll").write_text(_guard("WIDE"))
            (ws / "alt2.qll").write_text(_guard("NARROW"))

    rm = run_r(ws=ws, out=tmp_path / "rm", ask=ask, predict=_guarded(), **common)
    pool = {c["name"]: Path(c["query"]) for c in rm["candidates"][1:]}
    asked = []
    (tmp_path / "work-random").mkdir()
    rnd = run_r(ws=tmp_path / "work-random", out=tmp_path / "random", ask=lambda phase, prompt: asked.append(phase),
                predict=_guarded(), random_seed=1, candidates_from=pool, **common)
    assert "r_alternatives" not in asked
    assert [c["query"] for c in rnd["candidates"]] == [c["query"] for c in rm["candidates"]]
    assert rnd["deduplicated"] == rm["deduplicated"] and rnd["disagreement"] == rm["disagreement"]
    assert rnd["selected"] == select(rm["disagreement"], LIMITS["additional_label_budget"], seed=1)


def test_target_copies_the_cve_diff(monkeypatch, tmp_path):   # D-041, D-047; STAGE5_DESIGN §10.1
    """The workspace gets the CVE diff Q gets, never the manifest's whole diff, and provenance records its digest
    and the seed pack's. A construction Target seeds from a stored version's pack and loads no final family."""
    import hashlib
    from types import SimpleNamespace

    import lwt.codeql_runner
    import lwt.harness
    import lwt.mcp
    import lwt.qlcoder_adapter
    import lwt.refine_run
    from lwt.provenance import tree_digest

    cve, data = "CVE-2018-1002200", tmp_path / "data-root"
    subjects = data / "data" / "subjects"
    (subjects / "src" / cve).mkdir(parents=True)
    (subjects / "src" / cve / "fix.cve.diff").write_text("the CVE's own change\n")
    (subjects / "whole.diff").write_text("a release-to-release diff\n")
    (subjects / "manifests").mkdir()
    (subjects / "manifests" / f"{cve}.json").write_text(json.dumps({"diff": str(subjects / "whole.diff"),
                                                                    "repository": "o/r"}))
    seed_run = data / "runs" / "q-1"
    seed_run.mkdir(parents=True)
    (seed_run / "final.ql").write_text("select 1\n")
    (seed_run / "run_summary.json").write_text(json.dumps({"accepted": True, "cve": cve, "harness": "codex",
                                                           "model": "m", "final_query": str(seed_run / "final.ql")}))
    corpus = tmp_path / "corpus"
    (corpus / "chroma").mkdir(parents=True)
    (corpus / "MANIFEST.json").write_text("{}")
    version = tmp_path / "store" / "v1"                                    # a stored version's pack
    version.mkdir(parents=True)
    (version / "query.ql").write_text("import ContainmentGuard\nselect 2\n")
    (version / "ContainmentGuard.qll").write_text(_guard("V1"))
    loaded = {}

    def load_cases(paths, runner, cve, *, final=True):
        loaded["final"] = final
        return [Case("reference-vulnerable", "reference", tmp_path, None, ("A.java::m",), (), True)], [], [], []

    monkeypatch.setenv("LWT_DATA_ROOT", str(data))
    monkeypatch.setattr(lwt.refine_run, "load_cases", load_cases)
    monkeypatch.setattr(lwt.codeql_runner, "CodeQLRunner", lambda *a, **kw: None)     # never runs codeql
    monkeypatch.setattr(lwt.qlcoder_adapter, "keep_only_own_nvd", lambda *a: None)
    monkeypatch.setattr(lwt.mcp, "mcp_servers", lambda *a, **kw: {})
    monkeypatch.setattr(lwt.harness, "load_cli_pins", lambda paths: {"codex": SimpleNamespace(version="0.167.0")})
    t = lwt.refine_run.Target("q-1", "e-1", stage="stage5-build", condition="RM", corpus=corpus,
                              seed_query=version / "query.ql", final=False)
    assert (t.ws / "fix.diff").read_text() == "the CVE's own change\n"
    prov = t.provenance("rules")
    assert prov["diff"] == {"path": str(subjects / "src" / cve / "fix.cve.diff"),
                            "sha256": hashlib.sha256(b"the CVE's own change\n").hexdigest()}
    assert t.seed.read_text() == "import ContainmentGuard\nselect 2\n"
    assert (t.seed.parent / "ContainmentGuard.qll").read_text() == _guard("V1")
    assert prov["seed_query"] == str(version / "query.ql") and prov["seed_pack_digest"] == tree_digest(t.seed.parent)
    assert loaded["final"] is False


def test_construction_cases_without_challenge_files_or_final_families(tmp_path):   # STAGE5_DESIGN §3.6, §6
    """A library-source subject without a SubjectSpec or challenges: its target methods are upstream's fix
    methods declared in each version. With final=False, no final challenge becomes a case."""
    from types import SimpleNamespace

    from lwt.config import LwtPaths
    from lwt.refine_run import load_cases
    paths = LwtPaths(repo=tmp_path, data=tmp_path)
    runner = SimpleNamespace(create_db=lambda src, spec: SimpleNamespace(key=src.parent.name, spec=spec))

    def subject(cve, file, source):
        manifest = {}
        for v in ("vulnerable", "fixed"):
            db = tmp_path / "dbs" / cve / v
            db.mkdir(parents=True)
            (db / "LWT_DB.json").write_text(json.dumps({"key": f"{v}-db", "spec": {"source_digest": "S"}}))
            manifest[f"{v}_db"] = str(db / "db")
            src = tmp_path / "data" / "subjects" / "src" / cve / v / file
            src.parent.mkdir(parents=True)
            src.write_text(source)
        (tmp_path / "data" / "subjects" / "manifests").mkdir(parents=True, exist_ok=True)
        (tmp_path / "data" / "subjects" / "manifests" / f"{cve}.json").write_text(json.dumps(manifest))

    unarchiver = "src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java"   # fix_info: one method
    subject("CVE-2023-37460", unarchiver, "class AbstractUnArchiver {\n  void extractFile() {\n  }\n}\n")
    reference, probes, dev, final = load_cases(paths, runner, "CVE-2023-37460")
    assert [c.target_methods for c in reference] == [(f"{unarchiver}::AbstractUnArchiver.extractFile",)] * 2
    assert [(c.db.key, c.expected) for c in reference] == [("vulnerable-db", True), ("fixed-db", False)]
    assert [c.case_id for c in probes] == ["probe-VULN", "probe-FIX", "probe-T03"] and dev == final == []

    expand = "src/main/java/org/codehaus/plexus/util/Expand.java"          # D-061: a SubjectSpec, no challenges yet
    subject("CVE-2022-4244", expand, "class Expand {\n  void extractFile() {\n  }\n}\n")
    reference, _, dev, final = load_cases(paths, runner, "CVE-2022-4244")
    assert [c.target_methods for c in reference] == [(f"{expand}::extractFile",)] * 2 and dev == final == []

    subject("CVE-2018-1002200", "A.java", "class A {}\n")                  # a SubjectSpec, and challenges
    rows = [("ZS-dev", "T03", "target_negative"), ("ZS-final", "T05", "vulnerable")]
    challenges = tmp_path / "data" / "challenges"
    challenges.mkdir()
    (challenges / "CVE-2018-1002200.public.jsonl").write_text("".join(
        json.dumps({"challenge_id": c, "source": str(tmp_path), "target_methods": ["A.java::m"]}) + "\n"
        for c, _, _ in rows))
    (challenges / "CVE-2018-1002200.dbs.jsonl").write_text("".join(
        json.dumps({"challenge_id": c, "db": None}) + "\n" for c, _, _ in rows))
    (tmp_path / "private_evaluation").mkdir()
    (tmp_path / "private_evaluation" / "CVE-2018-1002200.labels.csv").write_text(
        "challenge_id,family,label_cve,label_strict\n" + "".join(f"{c},{f},{lab},{lab}\n" for c, f, lab in rows))
    reference, _, dev, final = load_cases(paths, runner, "CVE-2018-1002200")
    plexus = "src/main/java/org/codehaus/plexus/archiver/AbstractUnArchiver.java"     # its SubjectSpec's target
    assert reference[0].target_methods == (f"{plexus}::extractFile",)
    assert [(c.case_id, c.expected) for c in dev] == [("ZS-dev", False)] and [c.case_id for c in final] == ["ZS-final"]
    _, _, dev, final = load_cases(paths, runner, "CVE-2018-1002200", final=False)
    assert [c.case_id for c in dev] == ["ZS-dev"] and final == []


def test_concurrent_targets_see_each_probe_source_whole(tmp_path, monkeypatch):   # review S5-002
    """Every target loads the same probe sources. Cold callers at once each get the whole tree, as the database
    request names it (the runner refuses a tree whose digest differs), never a half-written or missing one."""
    import threading
    from types import SimpleNamespace

    import lwt.oracle
    from lwt.config import LwtPaths
    from lwt.provenance import tree_digest
    from lwt.refine_run import PROBES, probe_cases

    real = lwt.oracle.java_source

    def slow(family):                       # a writer still writing while the next caller looks
        time.sleep(0.2)
        return real(family)
    monkeypatch.setattr(lwt.oracle, "java_source", slow)
    paths, built, errors = LwtPaths(repo=tmp_path, data=tmp_path / "data"), [], []

    class Runner:                           # CodeQLRunner.create_db's check: the tree has the requested digest
        def create_db(self, src, spec):
            if tree_digest(src, symlinks="record") != spec.source_digest:
                raise RuntimeError(f"{src} changed under its request")
            built.append((src.parent.name, spec.source_digest))
            return SimpleNamespace(key=spec.source_digest)

    barrier = threading.Barrier(4)

    def target():
        barrier.wait()
        try:
            probe_cases(paths, Runner())
        except Exception as e:              # noqa: BLE001 - reported by the test
            errors.append(e)
    threads = [threading.Thread(target=target) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    probes = paths.data / "data" / "probes"
    for family in PROBES:
        src = probes / family / "src"
        assert [p.name for p in src.iterdir()] == ["Extractor.java"] and (src / "Extractor.java").read_text() == real(family)
        assert [d for f, d in built if f == family] == [tree_digest(src, symlinks="record")] * 4
    assert not list(probes.glob("*/.src-*"))       # no writer's aside copy is left


def test_a_seed_that_did_not_run_on_the_reference_pair_is_a_harness_error(tmp_path, monkeypatch):   # D-057, S5-006
    monkeypatch.setitem(TABLE, "SEED-LOST", {"ref-v": None, "ref-f": False,          # ref-v's evaluation was lost
                                             "probe-VULN": True, "probe-FIX": False, "d1": True})
    seed, ws, reference, probes, dev = _setup(tmp_path)
    seed.write_text("SEED-LOST")
    asked = []
    rec = run_r(seed=seed, ws=ws, out=tmp_path / "out", repository="o/r", cve="CVE-1", target="m in A.java",
                reference=reference, probes=probes, dev=dev, ask=lambda *a: asked.append(a), predict=_predict,
                limits=LIMITS)
    assert rec["stopped"] == SEED_NOT_RUN and rec["final"] is None and not asked
    assert rec["candidates"][0]["predictions"]["ref-v"] is None          # the record shows the lost evaluation
