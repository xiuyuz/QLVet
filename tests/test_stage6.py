"""Stage 6's factoring check (lwt.stage6) with a fake agent and fake alert sites (design review S6-008)."""

from __future__ import annotations

import json

from lwt.refine_run import Case
from lwt.stage6 import factor, pack_diff, sites

USES = "import java\nimport ContainmentGuard\nfrom DataFlow::Node n where not isContainmentGuarded(n) select n\n"
SLOT = "predicate isContainmentGuarded(DataFlow::Node node) { none() }\n"


def _world(root):
    seed = root / "seed"
    seed.mkdir(parents=True)
    (seed / "qlpack.yml").write_text("name: t/q\nversion: 0.0.1\n")
    (seed / "query.ql").write_text("ORIGINAL")
    (seed / "Helper.qll").write_text("predicate h() { any() }\n")
    ws = root / "work"
    ws.mkdir(parents=True)
    (ws / "qlpack.yml").write_text("name: t/q\nversion: 0.0.1\n")
    ref = [Case(f"reference-{v}", "reference", root, None, ("A.java::m",), (), v == "vulnerable")
           for v in ("vulnerable", "fixed")]
    return seed / "query.ql", ws, ref


def _ask(ws, integrated=USES, helper=None):
    def ask(phase, prompt):
        assert phase == "factor_protection" and "CWE" not in prompt and "o/r" in prompt
        (ws / "ContainmentGuard.qll").write_text(SLOT)
        (ws / "integrated.ql").write_text(integrated)
        if helper is not None:                 # the agent also edits a library outside the slot
            (ws / "Helper.qll").write_text(helper)
    return ask


def _same(q, c):
    return {"sites": [("A.java", 10, "m")] if c.case_id == "reference-vulnerable" else [],
            "positive": c.case_id == "reference-vulnerable"}


def _factor(root, site_of, **ask_kw):
    seed, ws, ref = _world(root)
    return factor(seed=seed, ws=ws, out=root / "out", repository="o/r", cve="CVE-1", reference=ref,
                  ask=_ask(ws, **ask_kw), site_of=site_of)


def test_a_factoring_that_keeps_every_site_and_verdict_is_accepted_with_its_diff_saved(tmp_path):
    r = _factor(tmp_path, _same)
    assert r["accepted"] and r["why"] == [] and r["factored"].endswith("factored/query.ql")
    assert r["libraries_changed"] == [] and r["operator_checked"] is False
    assert "ContainmentGuard.qll" in (tmp_path / "out" / "factoring.diff").read_text()


def test_an_edit_to_a_library_outside_the_slot_is_rejected(tmp_path):
    r = _factor(tmp_path, _same, helper="predicate h() { none() }\n")
    assert not r["accepted"] and r["libraries_changed"] == ["Helper.qll"]


def test_moving_an_alert_or_changing_the_verdict_rejects_the_factoring(tmp_path):
    def moved(q, c):       # the factored query alerts on the vulnerable version at another line
        s = _same(q, c)
        return {**s, "sites": [("A.java", 12, "m")]} if "factored" in str(q) and s["sites"] else s

    def verdict(q, c):     # same sites, but the alert's path no longer passes a target method
        s = _same(q, c)
        return {**s, "positive": False} if "factored" in str(q) else s
    r = _factor(tmp_path / "a", moved)
    assert not r["accepted"] and r["changed"] == ["reference-vulnerable"]
    r = _factor(tmp_path / "b", verdict)
    assert not r["accepted"] and r["verdicts_changed"] == ["reference-vulnerable"] and r["changed"] == []


def test_an_unrun_evaluation_or_an_unused_slot_is_never_acceptance(tmp_path):
    r = _factor(tmp_path / "a", lambda q, c: None if "factored" in str(q) else _same(q, c))
    assert not r["accepted"] and r["unverified"] == ["reference-fixed", "reference-vulnerable"]
    r = _factor(tmp_path / "b", _same, integrated="select 1\n")
    assert not r["accepted"] and "the integrated query does not use the slot" in r["why"]


def test_pack_diff_lists_changed_added_and_removed_ql_files(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    for d in (a, b):
        d.mkdir()
    (a / "query.ql").write_text("x\n")
    (b / "query.ql").write_text("y\n")
    (a / "Old.qll").write_text("o\n")
    (b / "ContainmentGuard.qll").write_text("g\n")
    d = pack_diff(a, b)
    assert (d["changed"], d["added"], d["removed"]) == (["query.ql"], ["ContainmentGuard.qll"], ["Old.qll"])
    assert "-x" in d["diff"] and "+y" in d["diff"] and "+g" in d["diff"]


def test_sites_read_location_line_and_message(tmp_path):
    sarif = tmp_path / "r.sarif"
    sarif.write_text(json.dumps({"runs": [{"results": [
        {"locations": [{"physicalLocation": {"artifactLocation": {"uri": "B.java"}, "region": {"startLine": 3}}}],
         "message": {"text": "x"}},
        {"locations": [{"physicalLocation": {"artifactLocation": {"uri": "A.java"}, "region": {"startLine": 9}}}],
         "message": {"text": "y"}}]}]}))
    assert sites(sarif) == [("A.java", 9, "y"), ("B.java", 3, "x")]
