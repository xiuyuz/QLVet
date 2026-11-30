"""Component extraction with a fake agent and fake evaluations (lwt.components)."""

from __future__ import annotations

from pathlib import Path

import pytest

from lwt.components import arm_pack, builtin_only, extract, learned_only, without_component
from lwt.refine_run import Case

LIB = ("import java\nimport semmle.code.java.dataflow.DataFlow\n\n"
       "predicate isContainmentGuarded(DataFlow::Node node) {\n  node.asExpr() instanceof Guarded\n}\n")
USES = "import java\nimport ContainmentGuard\nfrom DataFlow::Node n where not isContainmentGuarded(n) select n\n"


def test_removal_stubs_the_predicate_and_keeps_its_body_under_another_name():
    out = without_component(LIB)
    assert "predicate isContainmentGuarded(DataFlow::Node node) { none() }" in out
    assert "predicate isContainmentGuardedRemoved(DataFlow::Node node) {\n  node.asExpr() instanceof Guarded" in out
    assert without_component("predicate other() { any() }") is None


PILOT = ("import java\nimport semmle.code.java.security.PathSanitizer\n\n"
         "predicate isContainmentGuarded(DataFlow::Node node) {\n  node instanceof PathInjectionSanitizer\n  or\n"
         "  exists(Guard g | g.controls(node.asExpr().getBasicBlock(), true))\n}\n")


def test_the_replay_arms_split_the_builtin_sanitizer_from_the_components_own_clauses():
    builtin = builtin_only(PILOT)
    assert "predicate isContainmentGuarded(DataFlow::Node node) { node instanceof PathInjectionSanitizer }" in builtin
    assert "predicate isContainmentGuardedRemoved(" in builtin and builtin.count("import semmle") == 1
    learned = learned_only(PILOT)
    assert "PathInjectionSanitizer\n" not in learned and "  none()\n  or\n  exists(Guard g" in learned
    assert "import semmle.code.java.security.PathSanitizer" in builtin_only(LIB)      # added where missing
    assert builtin_only("predicate other() { any() }") is None and learned_only("predicate other() { any() }") is None


def test_arm_packs_rewrite_only_the_defining_file(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "qlpack.yml").write_text("name: t/q\nversion: 0.0.1\n")
    (src / "ContainmentGuard.qll").write_text(PILOT)
    (src / "query.ql").write_text(USES)
    for arm, text in (("none", "{ none() }"), ("builtin", "{ node instanceof PathInjectionSanitizer }"),
                      ("learned", "  none()\n  or"), ("both", "  node instanceof PathInjectionSanitizer\n  or")):
        q = arm_pack(src / "query.ql", tmp_path / arm, arm)
        assert q is not None and q.read_text() == USES
        assert text in (tmp_path / arm / "ContainmentGuard.qll").read_text()


def _run(tmp_path, integrated_text, *, inert=False, drift=False, errors=()):
    """ERRORS names the evaluations that fail: "original", "integrated", "removed", or "removed-one"."""
    seed = tmp_path / "seed" / "query.ql"
    seed.parent.mkdir(parents=True)
    seed.write_text("ORIGINAL")
    cases = [Case(c, "reference", tmp_path, None, ("A.java::m",), (), e) for c, e in (("ref-v", True), ("ref-f", False))]

    def ask(phase, prompt):
        assert phase == "extract_component" and "isContainmentGuarded" in prompt
        (tmp_path / "work" / "ContainmentGuard.qll").write_text(LIB)
        (tmp_path / "work" / "integrated.ql").write_text(integrated_text)

    def predict(query: Path, case: Case):
        lib = query.parent / "ContainmentGuard.qll"
        which = ("removed" if lib.exists() and "{ none() }" in lib.read_text() else
                 "integrated" if lib.exists() else "original")
        if which in errors or (which == "removed" and "removed-one" in errors and case.case_id == "ref-v") \
                or (which == "integrated" and "integrated-one" in errors and case.case_id == "ref-v"):
            return None, None
        if which == "removed" and not inert:
            return True, True                              # without the guard, the fixed version is flagged too
        if drift and which == "integrated":
            return (not case.expected), True
        return case.expected, True

    (tmp_path / "work").mkdir(parents=True)
    return extract(seed=seed, ws=tmp_path / "work", out=tmp_path / "out", repository="o/r", cve="CVE-1", cases=cases,
                   ask=ask, predict=predict)


def test_an_extraction_that_is_used_preserving_and_not_inert_is_accepted(tmp_path):
    rec = _run(tmp_path, USES)
    assert rec["accepted"] and rec["why"] == [] and rec["removal"] == {"result": "used", "changes": ["ref-f"]}


def test_a_private_import_of_the_component_is_use(tmp_path):   # one import rule for extraction and use (§8.2)
    rec = _run(tmp_path, USES.replace("import ContainmentGuard", "private import ContainmentGuard"))
    assert rec["accepted"] and rec["uses"]


def test_an_inert_or_unused_or_drifting_extraction_is_rejected(tmp_path):
    assert _run(tmp_path / "a", USES, inert=True)["why"] == ["removal check inert"]
    assert "does not use the component" in _run(tmp_path / "b", "select 1")["why"][0]
    assert _run(tmp_path / "c", USES, drift=True)["why"][0].startswith("predictions changed")


@pytest.mark.parametrize("errors, reason", [
    (("removed",), "removal check inconclusive"),             # no removal ran: not evidence of use
    (("removed-one",), "removal check inconclusive"),         # one did not run: no change is counted from it
    (("original", "integrated", "removed"), "behaviour unverified"),   # equal errors are not equal behaviour
])
def test_errors_never_support_an_extraction(tmp_path, errors, reason):   # review S4-001
    rec = _run(tmp_path, USES, errors=errors)
    assert not rec["accepted"] and any(w.startswith(reason) for w in rec["why"])


def test_a_stopped_extraction_keeps_its_record(tmp_path):   # review S4-007
    seed = tmp_path / "seed" / "query.ql"
    seed.parent.mkdir(parents=True)
    seed.write_text("ORIGINAL")
    (tmp_path / "work").mkdir()
    cases = [Case("ref-v", "reference", tmp_path, None, ("A.java::m",), (), True)]

    def ask(phase, prompt):
        raise RuntimeError("budget: run wall clock exhausted")

    rec = extract(seed=seed, ws=tmp_path / "work", out=tmp_path / "out", repository="o/r", cve="CVE-1", cases=cases,
                  ask=ask, predict=lambda q, c: (True, True))
    assert not rec["accepted"] and rec["why"] == ["stopped: budget: run wall clock exhausted"]
    assert rec["original"] == {"ref-v": True}


def test_no_removal_change_is_counted_where_the_integrated_query_did_not_run(tmp_path):   # reviews S4-001, S5-007
    rec = _run(tmp_path, USES, errors=("integrated-one",))
    assert not rec["accepted"] and rec["unverified"] == ["ref-v"]
    assert rec["removal"] == {"result": "inconclusive", "not_run": ["ref-v"], "changes": ["ref-f"],   # ref-v is not
                              "why": "a query did not run on every case, with or without the component"}   # counted


def test_removal_is_inconclusive_when_either_side_did_not_run(tmp_path):   # review S5-007; STAGE5_DESIGN §8.2
    """A case that did not run with the component (the original) or without it (the stub) makes the removal test
    inconclusive, never used or inert; the changes seen where both ran are kept as partial evidence."""
    from lwt.components import removal
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "qlpack.yml").write_text("name: work\n")
    (pack / "ContainmentGuard.qll").write_text(LIB)
    (pack / "query.ql").write_text(USES)
    cases = [Case(c, "reference", tmp_path, None, ("A.java::m",), (), e) for c, e in (("ref-v", True), ("ref-f", False))]
    stubbed = {"ref-v": True, "ref-f": True}           # without the guard, the fixed version is flagged too

    def test(name: str, after: dict) -> tuple:
        r = removal(pack / "query.ql", tmp_path / name, cases, lambda q, c: (stubbed[c.case_id], None), after)
        return r["result"], r["changes"], r["not_run"]

    assert test("original-error", {"ref-v": None, "ref-f": False}) == ("inconclusive", ["ref-f"], ["ref-v"])
    assert test("original-missing", {"ref-f": False}) == ("inconclusive", ["ref-f"], ["ref-v"])
    stubbed["ref-v"] = None
    assert test("stub-error", {"ref-v": True, "ref-f": False}) == ("inconclusive", ["ref-f"], ["ref-v"])
    stubbed["ref-v"] = True
    assert test("complete", {"ref-v": True, "ref-f": False}) == ("used", ["ref-f"], [])
    assert test("complete-inert", {"ref-v": True, "ref-f": True}) == ("inert", [], [])


def test_the_extraction_prompt_is_a_parameter(tmp_path):   # STAGE5_DESIGN §3.2: prompts/memory/extract.md
    from lwt.config import REPO_ROOT
    seed = tmp_path / "seed" / "query.ql"
    seed.parent.mkdir()
    seed.write_text("ORIGINAL")
    (tmp_path / "work").mkdir()
    prompts = []
    rec = extract(seed=seed, ws=tmp_path / "work", out=tmp_path / "out", repository="o/r", cve="CVE-1", cases=[],
                  ask=lambda phase, prompt: prompts.append(prompt), predict=lambda q, c: (True, True),
                  prompt=REPO_ROOT / "prompts" / "memory" / "extract.md")
    text = " ".join(prompts[0].split())
    assert "o/r (CVE-1)" in text and "Name nothing after the project, in names or comments." in text
    assert rec["why"] == ["no component written"]
