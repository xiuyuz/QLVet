"""D-085's success criterion on the fresh test (`lwt.fresh_criterion`), on synthetic scored results shaped as the
Stage 6 scorer loads them (`Target.draws`): no label file, data root or CodeQL."""

from __future__ import annotations

import json
import random
from dataclasses import replace
from itertools import product

import pytest

from lwt import fresh_criterion as fc
from lwt.fresh_criterion import Ref, decide, render, scored_cves
from lwt.stage6_scoring import Target, Variant

OP = ["A.java", "extract", "new FileOutputStream("]
CASES = ("anchor", "t7", "t8", "t9", "v5", "s1")


def _v(cid: str, family: str, label: str, base: str = "fixed", built: bool = True) -> Variant:
    lab = {"unsafe": "vulnerable", "safe": "target_negative"}[label]
    return Variant(cid, base, family, lab, lab, "accepted", None, cid, built)


VARIANTS = [_v("anchor", "T00", "safe"), _v("t7", "T07F", "unsafe"), _v("t8", "T08F", "unsafe"),
            _v("t9", "T09F", "unsafe"), _v("v5", "T05", "unsafe", base="vulnerable"), _v("s1", "T01", "safe")]
CHECKS = [{"anchor_family": "T00", "family": f, "edit": f[:3], "anchor": "anchor", "twin": t, "location": [],
           "named_edit": [], "checked": True} for f, t in (("T07F", "t7"), ("T08F", "t8"), ("T09F", "t9"))]
PAIRS = ["anchor/t7", "anchor/t8", "anchor/t9"]
ALL = dict.fromkeys(CASES, True)                  # an alert on every case

# One fit's verdicts per arm (the method level; the same at the operation unless a test says otherwise).
REPAIRING = {   # the method completes every pair; QLCoder alerts on the anchor and the built-in rule misses T08F
    "original": ALL, "none": ALL,
    "builtin": {**ALL, "anchor": False, "t8": False, "s1": False},
    "scoped_union": {**ALL, "anchor": False, "s1": False},
}
PLAIN = {       # with the gated built-in on QLCoder's query (gated="original"): no repair, nothing lost
    **REPAIRING, "scoped_union": ALL,
}
OPEN = {        # only the method may alert on t7 and t8: what it completes there is a repair, and nothing is lost
    "original": {**ALL, "t7": False, "t8": False}, "none": {**ALL, "t7": False, "t8": False},
    "builtin": {**ALL, "anchor": False, "t7": False, "t8": False, "s1": False},
    "scoped_union": {**ALL, "anchor": False, "s1": False},
}


def _draw(arms: dict, *, v2: str = "scoped_union", gated: str = "builtin", status: str = "scored",
          operation: dict | None = None) -> dict:
    """One fit's draw as the scorer loads it: each arm's prediction records (ARMS: arm -> case -> verdict at the method
    level; at the operation the same unless OPERATION, arm -> case -> verdict, says otherwise), each ladder setting with
    its selected arm's records, marked "selected", and a draw record that declares the arms."""
    preds = {arm: {c: {"method": m, "operation": (operation or {}).get(arm, {}).get(c, m), "operation_anchor": OP,
                       "operation_lines": [14, 14]} for c, m in cases.items()} for arm, cases in arms.items()}
    ladders = {"v2": {"selected": v2}, "gated_builtin": {"selected": gated}}
    for name, sel in ladders.items():
        if sel["selected"] in preds:
            arm = sel["selected"]
            preds[name] = {c: {**r, "arm": name, "selected": arm} for c, r in preds[arm].items()}
    record = {"status": status, "arms": {a: f"/q/{a}.ql" for a in arms}, "ladders": ladders}
    return {"status": status, "record": record, "arms": preds, "ladders": ladders, "stale": 0}


def _target(cve: str, d1: dict | None = None, d2: dict | None = None, *, unconfirmed=(), drops=None) -> Target:
    return Target(cve, cve, None, list(VARIANTS), CHECKS, {1: d1 or _draw(REPAIRING), 2: d2 or _draw(REPAIRING)},
                  unconfirmed={c: "the audits do not confirm its write" for c in unconfirmed},
                  item3_undecided=dict(drops or {}))


def _plain(cve: str) -> Target:
    return _target(cve, _draw(PLAIN, gated="original"), _draw(PLAIN, gated="original"))


def _decide(a: Target | None = None, b: Target | None = None, c: Target | None = None, **kw) -> dict:
    """The criterion on three CVEs: by default A and B each with a common repair, C with none, nothing lost."""
    targets = [a or _target("CVE-A"), b or _target("CVE-B"), c or _plain("CVE-C")]
    return decide(targets, [t.cve for t in targets], **kw)


def _with(arms: dict, arm: str, **verdicts) -> dict:
    return {**arms, arm: {**arms[arm], **verdicts}}


# -- a pass, and a failure of each item ------------------------------------------------------------------------------

def test_three_scorable_cves_with_two_common_repairs_and_nothing_lost_pass():
    r = _decide()
    assert r["decision"] == "pass" and r["why"] == [] and r["missing"] == []
    assert r["items"] == {"scorable": True, "1": {"fit1": True, "fit2": True}, "2": True,
                          "3": {"fit1": True, "fit2": True}}
    fit = r["cves"]["CVE-A"]["fits"]["fit1"]
    assert fit["arms"] == {"original": "original", "gated_builtin": "builtin", "v2": "scoped_union",
                           "builtin": "builtin", "none": "none"} and fit["factoring"] is True
    assert fit["completes"] == {"original": dict.fromkeys(PAIRS, "no"), "none": dict.fromkeys(PAIRS, "no"),
                                "v2": dict.fromkeys(PAIRS, "complete"),
                                **dict.fromkeys(("gated_builtin", "builtin"), {"anchor/t7": "complete",
                                                                               "anchor/t8": "no",
                                                                               "anchor/t9": "complete"})}
    assert fit["lost_pairs"] == fit["lost_detections"] == []
    assert [(x["pair"], x["repaired"], x["builtin_misses"], x.get("undone_by_builtin"), x["counts"])
            for x in r["cves"]["CVE-A"]["repairs"]] == [("anchor/t7", False, False, None, False),
                                                        ("anchor/t8", True, True, True, True),
                                                        ("anchor/t9", False, False, None, False)]
    assert not any(x["counts"] for x in r["cves"]["CVE-C"]["repairs"])
    assert r["cves"]["CVE-A"]["host"] == {"queries": {"fit1": "/q/original.ql", "fit2": "/q/original.ql"},
                                          "same": True, "how": "one query path in both fits"}
    assert r["cves"]["CVE-A"]["outside_item_3"] == {"no_database": [], "write_not_confirmed": []}
    assert "Decision: **pass**." in render(r)


def test_the_built_in_rule_alone_undoes_only_an_actual_repair():
    """Review FC-004: C's anchor/t8 is missed by the method and by the built-in rule alone in both fits. That is no
    repair, so nothing is undone: the report states only that the built-in rule misses it."""
    r = _decide()
    plain = next(x for x in r["cves"]["CVE-C"]["repairs"] if x["pair"] == "anchor/t8")
    assert (plain["repaired"], plain["builtin_misses"], plain["counts"]) == (False, True, False)
    assert "undone_by_builtin" not in plain
    repaired = next(x for x in r["cves"]["CVE-A"]["repairs"] if x["pair"] == "anchor/t8")
    assert (repaired["repaired"], repaired["undone_by_builtin"]) == (True, True)
    text = render(r)
    c = text[text.index("## CVE-C"):text.index("## Missing verdicts")]
    assert "| anchor/t8 | no / no / no / no | no / no / no / no | no | misses it in both fits | no |" in c
    assert "undoes" not in c.split("so that removing the stored entry undoes it:")[1]
    a = text[text.index("## CVE-A"):text.index("## CVE-B")]
    assert ("| anchor/t8 | complete / no / no / no | complete / no / no / no | yes | misses it in both fits "
            "(undoes the repair) | yes |") in a


def test_item_1_fails_where_the_method_loses_a_pair_the_gated_built_in_completes():
    alarm = _with(REPAIRING, "scoped_union", anchor=True)            # in fit1 the method alerts on the safe anchor
    r = _decide(a=_target("CVE-A", _draw(alarm)), c=_target("CVE-C"))
    assert r["decision"] == "fail"
    assert r["items"] == {"scorable": True, "1": {"fit1": False, "fit2": True}, "2": True,
                          "3": {"fit1": True, "fit2": True}}
    assert r["cves"]["CVE-A"]["fits"]["fit1"]["lost_pairs"] == [
        {"pair": p, "lost": True, "completed_by": {"original": "no", "gated_builtin": "complete"}, "method": "no"}
        for p in ("anchor/t7", "anchor/t9")]
    assert r["why"] == ["item 1 fails in fit1: a verified pair that QLCoder or the gated built-in completes is lost: "
                        "CVE-A anchor/t7; CVE-A anchor/t9"]


def test_item_1_counts_a_pair_qlcoder_completes():
    right = _with(REPAIRING, "original", anchor=False)                # QLCoder completes every pair
    worse = _with(right, "scoped_union", anchor=True)
    r = _decide(a=_target("CVE-A", _draw(worse)), c=_target("CVE-C"))
    assert r["items"]["1"] == {"fit1": False, "fit2": True}
    assert [x["pair"] for x in r["cves"]["CVE-A"]["fits"]["fit1"]["lost_pairs"]] == PAIRS


def test_item_2_fails_with_a_common_repair_on_only_one_cve():
    r = _decide(b=_plain("CVE-B"))
    assert r["decision"] == "fail" and r["items"]["2"] is False
    assert r["items"]["1"] == r["items"]["3"] == {"fit1": True, "fit2": True}
    assert r["why"] == ["item 2 fails: a common repair that counts on 1 CVE(s) (CVE-A), at least 2 needed"]


def test_item_3_fails_where_the_method_loses_a_detection_at_the_patched_method():
    quiet = _with(REPAIRING, "scoped_union", v5=False)               # in fit2 the method is quiet on v5 at both levels
    r = _decide(b=_target("CVE-B", None, _draw(quiet)))
    assert r["decision"] == "fail" and r["items"]["3"] == {"fit1": True, "fit2": False}
    assert r["cves"]["CVE-B"]["fits"]["fit2"]["lost_detections"] == [
        {"case": "v5", "lost": True, "variant": "T05 on vulnerable", "level": level, "where": where,
         "detected_by": {"original": True, "gated_builtin": True, "none": True}, "method": False}
        for level, where in (("method", "at the patched method (A.java::extract)"),
                             ("operation", "at the audit-confirmed write (A.java, lines 14-14)"))]
    assert "Detection of v5 (T05 on vulnerable) at the audit-confirmed write (A.java, lines 14-14) lost" in render(r)


def test_item_3_holds_at_each_audit_confirmed_write_and_skips_an_unconfirmed_one():
    at_write = _draw(REPAIRING, operation={"scoped_union": {"v5": False}})   # alerts in the method, quiet at the write
    r = _decide(a=_target("CVE-A", at_write))
    assert r["decision"] == "fail" and r["items"]["3"]["fit1"] is False
    assert [(x["case"], x["level"]) for x in r["cves"]["CVE-A"]["fits"]["fit1"]["lost_detections"]] == [
        ("v5", "operation")]
    # the audits do not confirm v5's write, so the scorer set its operation verdicts aside: nothing to check there
    withheld = _draw(REPAIRING, operation={arm: {"v5": None} for arm in REPAIRING})
    r = _decide(a=_target("CVE-A", withheld, withheld, unconfirmed=["v5"]))
    assert r["decision"] == "pass" and r["missing"] == []
    assert r["cves"]["CVE-A"]["outside_item_3"] == {"no_database": [], "write_not_confirmed": [
        {"case": "v5", "variant": "T05 on vulnerable", "why": "the audits do not confirm its write"}]}
    assert ("- Outside item 3 at the operation only (still checked at the patched method): v5 (T05 on vulnerable): "
            "the audits do not confirm its write.") in render(r)


# -- scorable CVEs ----------------------------------------------------------------------------------------------------

def test_fewer_than_three_scorable_cves_fail_whatever_the_items():
    r = decide([_target("CVE-A"), _target("CVE-B")], ["CVE-A", "CVE-B"])
    assert r["decision"] == "fail" and r["items"]["scorable"] is False
    assert r["items"]["2"] is True and r["items"]["1"] == r["items"]["3"] == {"fit1": True, "fit2": True}
    no_host = {"status": "no_query", "record": {"status": "no_query", "arms": {}}, "arms": {}}
    r = _decide(c=_target("CVE-C", None, no_host))                   # QLCoder produced no query in fit2
    assert r["decision"] == "fail" and r["items"]["scorable"] is False
    assert r["cves"]["CVE-C"]["scorable"] is False
    assert r["why"] == ["only 2 of the scored CVEs are scorable (at least 3 needed); CVE-C: no archived host: "
                        "QLCoder's query did not run in fit2"]


def test_results_that_contradict_a_scored_disposition_are_refused():
    unpaired = Target("CVE-C", "CVE-C", None, [v if v.family != "T00" else _v("anchor", "T00", "unsafe")
                                               for v in VARIANTS], CHECKS, {1: _draw(REPAIRING), 2: _draw(REPAIRING)})
    with pytest.raises(ValueError, match="no verified label_cve pair: its disposition is 'no verified pair'"):
        _decide(c=unpaired)
    with pytest.raises(ValueError, match="no scored results for CVE-D"):
        decide([_target("CVE-A")], ["CVE-A", "CVE-D"])
    gone = _target("CVE-C")
    gone.unavailable = "label chain: 3 rows pending"
    with pytest.raises(ValueError, match="unavailable"):
        _decide(c=gone)
    half = Target("CVE-C", "CVE-C", None, list(VARIANTS), CHECKS, {1: _draw(REPAIRING)})
    with pytest.raises(ValueError, match="fit2 .draw 2. has no draw record"):
        _decide(c=half)
    bare = _draw(REPAIRING)
    bare["record"] = None                                     # predictions without the draw's disposition
    with pytest.raises(ValueError, match="fit1 .draw 1. has no draw record, whose disposition says whether QLCoder's "
                                         "query ran and whether the factoring was accepted"):
        _decide(c=_target("CVE-C", bare))


# -- item 2's repairs -------------------------------------------------------------------------------------------------

def test_a_repair_completed_by_only_one_fit_does_not_count():
    r = _decide(a=_target("CVE-A", _draw(REPAIRING), _draw(PLAIN, gated="original")))
    t8 = next(x for x in r["cves"]["CVE-A"]["repairs"] if x["pair"] == "anchor/t8")
    assert (t8["repaired"], t8["counts"]) == (False, False)
    assert t8["per_fit"] == {"fit1": {"v2": "complete", "original": "no", "gated_builtin": "no", "builtin": "no"},
                             "fit2": {"v2": "no", "original": "no", "gated_builtin": "no", "builtin": "no"}}
    assert r["decision"] == "fail" and r["items"]["2"] is False


def test_a_repair_the_built_in_rule_alone_also_completes_does_not_count():
    caught = _with(REPAIRING, "builtin", t8=True)          # the built-in rule completes T08F too, but failed QLCoder's
    d = _draw(caught, gated="original")                    # pair test, so the gated built-in is QLCoder's query
    r = _decide(a=_target("CVE-A", d, d))
    t8 = next(x for x in r["cves"]["CVE-A"]["repairs"] if x["pair"] == "anchor/t8")
    assert (t8["repaired"], t8["undone_by_builtin"], t8["counts"]) == (True, False, False)
    assert r["decision"] == "fail" and r["items"] == {"scorable": True, "1": {"fit1": True, "fit2": True}, "2": False,
                                                      "3": {"fit1": True, "fit2": True}}


def test_where_the_method_takes_a_comparators_query_it_repairs_nothing():
    """The extension failed QLCoder's pair test in fit2, so the method took the built-in rule's predictions there: in
    fit2 it completes what the gated built-in completes and nothing more, and removing the stored entry changes
    nothing."""
    r = _decide(a=_target("CVE-A", None, _draw(REPAIRING, v2="builtin")), c=_target("CVE-C"))
    assert r["cves"]["CVE-A"]["fits"]["fit2"]["arms"]["v2"] == "builtin"
    assert not any(x["repaired"] for x in r["cves"]["CVE-A"]["repairs"])
    assert r["decision"] == "fail" and r["items"]["3"]["fit2"] is False      # QLCoder detects t8; the built-in rule not
    assert r["items"]["2"] is True                                            # B and C


# -- item 3's comparators ---------------------------------------------------------------------------------------------

BLIND = {**REPAIRING, "original": {**ALL, "v5": False}, "builtin": {**REPAIRING["builtin"], "v5": False},
         "scoped_union": {**REPAIRING["scoped_union"], "v5": False}}         # only the empty slot alerts on v5


def test_a_detection_only_the_empty_slot_has_is_lost_where_a_factoring_exists():
    r = _decide(a=_target("CVE-A", _draw(BLIND), _draw(BLIND)))
    assert r["decision"] == "fail" and r["items"]["3"] == {"fit1": False, "fit2": False}
    assert {(x["case"], x["level"], tuple(x["detected_by"].items()), x["method"])
            for x in r["cves"]["CVE-A"]["fits"]["fit1"]["lost_detections"]} == {
        ("v5", level, (("original", False), ("gated_builtin", False), ("none", True)), False)
        for level in ("method", "operation")}


def test_after_a_rejected_factoring_the_empty_slot_is_no_comparator():
    rejected = _draw(BLIND, v2="original", gated="original", status="integration_failure")   # the ladders' floor
    r = _decide(a=_target("CVE-A", rejected, rejected), c=_target("CVE-C"))
    assert r["decision"] == "pass" and r["cves"]["CVE-A"]["fits"]["fit1"]["factoring"] is False
    only = _draw({"original": BLIND["original"]}, v2="original", gated="original", status="integration_failure")
    r = _decide(a=_target("CVE-A", only, only), c=_target("CVE-C"))          # the swaps were never built
    assert r["decision"] == "pass" and r["cves"]["CVE-A"]["fits"]["fit2"]["arms"] == {
        "original": "original", "gated_builtin": "original", "v2": "original", "builtin": "builtin", "none": "none"}
    assert r["missing"] == []                         # the arms that did not run are read by nothing


def test_an_accepted_factoring_whose_empty_slot_is_unavailable_keeps_it_a_comparator():
    """Review FC-001: the exporter's accepted `fallback` (no entry offered), whose empty slot did not compile, so its
    record names no `none` query. Both ladders took QLCoder's query, which is quiet on v5. The factoring was accepted
    (the disposition says so), so the empty slot is a comparator and its unknown verdict on v5 decides the result."""
    from lwt.stage6_records import draw_record
    from lwt.stage6_scoring import group_records
    from lwt.stage6_target import draw_status, selections

    def fallback(k: int, empty) -> dict:
        orig = "/q/original.ql"
        status, _ = draw_status({"status": "accepted", "query": orig}, {"status": "accepted"}, {})
        ladders = selections({"original": {"query": orig}}, {"original": {"pair": "pass", "query": orig,
                                                                           "vulnerable": {}, "fixed": {}}}, True)
        queries = {"original": orig, "none": None if empty == "unavailable" else "/q/none.ql"}
        record = draw_record("CVE-C", "CVE-C", k, status, ladders=ladders, arms=queries)
        record["arm_status"] = {"original": "accepted",
                                "none": "built" if queries["none"] else "unavailable (does not compile)"}
        verdicts = {"original": {**ALL, "v5": False}, **({"none": {**ALL, "v5": empty}} if queries["none"] else {})}
        rows = [{"cve": "CVE-C", "target": "CVE-C", "draw": k, "arm": a, "case": c, "query": queries[a], "method": v,
                 "operation": v, "operation_anchor": OP, "operation_lines": [14, 14]}
                for a, vs in verdicts.items() for c, v in vs.items()]
        return group_records([record, *rows])["CVE-C", "CVE-C"][k]

    for empty, decision in (("unavailable", "inconclusive"), (None, "inconclusive"), (True, "fail"), (False, "pass")):
        r = _decide(c=_target("CVE-C", fallback(1, empty), fallback(2, False)))
        fit = r["cves"]["CVE-C"]["fits"]["fit1"]
        assert (fit["status"], fit["factoring"], fit["arms"]["v2"], r["decision"]) == (
            "fallback", True, "original", decision)
    r = _decide(c=_target("CVE-C", fallback(1, "unavailable"), fallback(2, False)))
    assert {(m["arm"], m["case"], m["level"]) for m in r["missing"] if m["relevance"] == "could change"} == {
        ("none", "v5", "method"), ("none", "v5", "operation")}


def test_after_a_fallback_to_qlcoders_query_the_empty_slot_still_counts_where_the_factoring_was_accepted():
    fell_back = _draw(BLIND, v2="original", gated="original")      # both rungs failed QLCoder's pair test
    r = _decide(a=_target("CVE-A", fell_back, fell_back), c=_target("CVE-C"))
    assert r["decision"] == "fail" and r["items"]["3"] == {"fit1": False, "fit2": False}
    assert r["empty_slot"]["option"] == "factoring"                  # D-087's reading 5 is the default


def test_under_the_installed_slot_reading_a_fallback_to_qlcoders_query_keeps_no_empty_slot_comparator():
    """`--empty-slot installed`: the empty slot is a comparator only where the method's ladder selected a slot of its
    own. In A both ladders fell back to QLCoder's query on an accepted factoring, and only the empty slot detects v5.
    Under D-087's reading 5 that detection is lost, so item 3 fails; under the installed-slot reading the method is
    QLCoder's query there and has no comparator left to lose anything to, so the criterion passes (B and C repair)."""
    fell_back = _draw(BLIND, v2="original", gated="original")
    made = {s: _decide(a=_target("CVE-A", fell_back, fell_back), c=_target("CVE-C"), empty_slot=s)
            for s in fc.EMPTY_SLOT}
    assert {s: (r["decision"], r["items"]["3"]) for s, r in made.items()} == {
        "factoring": ("fail", {"fit1": False, "fit2": False}), "installed": ("pass", {"fit1": True, "fit2": True})}
    fit = {s: r["cves"]["CVE-A"]["fits"]["fit1"] for s, r in made.items()}
    assert {s: (f["arms"]["v2"], f["factoring"], f["empty_slot_comparator"]) for s, f in fit.items()} == {
        "factoring": ("original", True, True), "installed": ("original", True, False)}
    assert [(x["case"], x["level"], x["detected_by"], x["method"]) for x in fit["factoring"]["lost_detections"]] == [
        ("v5", level, {"original": False, "gated_builtin": False, "none": True}, False)
        for level in ("method", "operation")]
    assert fit["installed"]["lost_detections"] == [] and made["installed"]["why"] == []
    assert ("factoring accepted, and the method reads QLCoder's query (the empty slot is no comparator under the "
            "installed-slot reading).") in render(made["installed"])
    # without an accepted factoring the empty slot is no comparator under either reading
    rejected = _draw(BLIND, v2="original", gated="original", status="integration_failure")
    assert {s: _decide(a=_target("CVE-A", rejected, rejected), c=_target("CVE-C"), empty_slot=s)["decision"]
            for s in fc.EMPTY_SLOT} == {"factoring": "pass", "installed": "pass"}
    with pytest.raises(ValueError, match="the empty slot's reading is one of factoring, installed, not 'slot'"):
        _decide(empty_slot="slot")


def test_where_the_method_installs_a_slot_of_its_own_both_readings_agree():
    """The method's ladder selected the extension, or the built-in rule alone, which is a slot of the method's own:
    under both readings the empty slot is a comparator, and its detection of v5, which the method misses, is lost."""
    for v2 in ("scoped_union", "builtin"):
        d = _draw(BLIND, v2=v2)
        made = {s: _decide(a=_target("CVE-A", d, d), c=_target("CVE-C"), empty_slot=s) for s in fc.EMPTY_SLOT}
        assert {s: (r["decision"], r["items"]["3"]) for s, r in made.items()} == dict.fromkeys(
            fc.EMPTY_SLOT, ("fail", {"fit1": False, "fit2": False}))
        assert {s: r["cves"]["CVE-A"]["fits"]["fit2"]["empty_slot_comparator"] for s, r in made.items()} == {
            "factoring": True, "installed": True}
        same = [{k: v for k, v in r.items() if k != "empty_slot"} for r in made.values()]
        assert same[0] == same[1]                                       # the reading changes nothing else here


# -- missing verdicts -------------------------------------------------------------------------------------------------

def test_a_missing_verdict_that_could_change_the_decision_makes_it_inconclusive():
    gap = _with(REPAIRING, "scoped_union", t7=None)       # the gated built-in completes T07F and QLCoder detects t7
    r = _decide(a=_target("CVE-A", _draw(gap)), c=_target("CVE-C"))
    assert r["decision"] == "inconclusive"
    assert r["items"] == {"scorable": True, "1": {"fit1": None, "fit2": True}, "2": True,
                          "3": {"fit1": None, "fit2": True}}
    assert [(m["fit"], m["arm"], m["settings"], m["case"], m["level"], m["relevance"]) for m in r["missing"]] == [
        ("fit1", "scoped_union", ["v2"], "t7", "method", "could change"),
        ("fit1", "scoped_union", ["v2"], "t7", "operation", "could change")]
    assert r["cves"]["CVE-A"]["fits"]["fit1"]["lost_pairs"] == [
        {"pair": "anchor/t7", "lost": None, "completed_by": {"original": "no", "gated_builtin": "complete"},
         "method": "unknown"}]


def test_a_missing_verdict_that_cannot_change_the_decision_leaves_it_decided():
    gap = _with(REPAIRING, "original", t7=None)       # QLCoder completes nothing (it alerts on the anchor) and the
    r = _decide(a=_target("CVE-A", _draw(gap)))       # method detects t7 whatever QLCoder does
    assert r["decision"] == "pass"
    assert [(m["arm"], m["case"], m["level"], m["relevance"]) for m in r["missing"]] == [
        ("original", "t7", "method", "cannot change"), ("original", "t7", "operation", "cannot change")]
    # beside a decided failure, a missing verdict that would otherwise leave the decision open changes nothing
    alarm, gap = _with(REPAIRING, "scoped_union", anchor=True), _with(REPAIRING, "scoped_union", t7=None)
    r = _decide(a=_target("CVE-A", _draw(alarm)), b=_target("CVE-B", _draw(gap)), c=_target("CVE-C"))
    assert r["decision"] == "fail" and r["missing"] and {m["relevance"] for m in r["missing"]} == {"cannot change"}


def test_settings_that_select_one_arm_share_its_verdicts():
    """The method and the gated built-in both take the built-in rule's predictions in fit1, whose anchor verdict is
    missing. As one verdict, the method keeps whatever the gated built-in completes and repairs nothing there, so the
    decision is decided; taken as two verdicts, items 1 and 2 would be open."""
    shared = {**REPAIRING, "builtin": {**ALL, "anchor": None, "s1": False}}
    r = _decide(c=_target("CVE-C", _draw(shared, v2="builtin")))
    assert r["decision"] == "pass" and r["items"]["1"]["fit1"] is True
    assert [(m["arm"], m["settings"], m["case"], m["relevance"]) for m in r["missing"]] == [
        ("builtin", ["gated_builtin", "v2", "builtin"], "anchor", "cannot change")]


def test_a_missing_verdict_can_matter_through_the_other_cves():
    """A has two possible repairs, on T07F and T08F, each open through one missing verdict of the method (X, Y); B one,
    on T07F (Z). The criterion passes exactly when (X or Y) and Z: each could change it, though fixing X alone leaves
    the decision open either way. The same verdicts at the operation are missing too but change nothing."""
    a, b = _with(OPEN, "scoped_union", t7=None, t8=None), _with(OPEN, "scoped_union", t7=None, t8=False)
    r = _decide(a=_target("CVE-A", _draw(a), _draw(OPEN)), b=_target("CVE-B", _draw(b), _draw(OPEN)))
    assert r["decision"] == "inconclusive" and r["items"]["2"] is None
    assert r["items"]["1"] == r["items"]["3"] == {"fit1": True, "fit2": True}
    could, cannot = "could change", "cannot change"
    assert {(m["cve"], m["case"], m["level"]): m["relevance"] for m in r["missing"]} == {
        ("CVE-A", "t7", "method"): could, ("CVE-A", "t8", "method"): could, ("CVE-B", "t7", "method"): could,
        ("CVE-A", "t7", "operation"): cannot, ("CVE-A", "t8", "operation"): cannot,
        ("CVE-B", "t7", "operation"): cannot}
    assert r["missing_counts"] == {"could change": 3, "cannot change": 3, "unresolved": 0}


def test_with_every_block_over_the_cap_the_report_claims_only_what_it_settled(monkeypatch):
    """The previous test's case with no block enumerated: X, Y and Z are unresolved, never claimed; the verdicts at the
    operation, which only decided terms read, cannot change the decision."""
    monkeypatch.setattr(fc, "CAP", 0)
    a, b = _with(OPEN, "scoped_union", t7=None, t8=None), _with(OPEN, "scoped_union", t7=None, t8=False)
    r = _decide(a=_target("CVE-A", _draw(a), _draw(OPEN)), b=_target("CVE-B", _draw(b), _draw(OPEN)))
    assert r["decision"] == "inconclusive"                            # the decision does not depend on the check
    assert {(m["cve"], m["case"], m["level"]): m["relevance"] for m in r["missing"]} == {
        **{k: "unresolved" for k in (("CVE-A", "t7", "method"), ("CVE-A", "t8", "method"), ("CVE-B", "t7", "method"))},
        **{k: "cannot change" for k in (("CVE-A", "t7", "operation"), ("CVE-A", "t8", "operation"),
                                         ("CVE-B", "t7", "operation"))}}
    assert "6 missing verdict(s) the criterion reads: 0 could change the decision, 3 cannot, and 3 unresolved" in \
        render(r)


def test_at_the_cap_a_larger_block_is_unresolved_and_a_neighbouring_block_stays_exact():
    """Review FC-003, at the production cap. C's QLCoder and built-in verdicts on the four pair cases are missing in
    both fits, and in fit1 the method's on t7: one block of 17, more than CAP, which is not enumerated. Only the
    method's verdict decides (an alert passes; quiet loses the empty slot's detection of t7), so none of the 17 is
    claimed: all are unresolved. Then a block of 18 in C beside B's one missing verdict, which could only add B's
    repair to item 2; A's repair and C's (which C's block makes whatever its values) already give item 2 its two, so
    B's verdict cannot change the decision, and C's block, though not enumerated, does not make it unresolved."""
    def large(k: int, gap) -> dict:
        arms = {a: dict(v) for a, v in REPAIRING.items()}
        for a in ("builtin", "original"):
            arms[a].update(dict.fromkeys(("anchor", "t7", "t8", "t9")))
        if k == 1:
            arms["scoped_union"]["t7"] = gap
        return _draw(arms, gated="original", operation=REPAIRING)

    made = {gap: _decide(c=_target("CVE-C", large(1, gap), large(2, True))) for gap in (None, True, False)}
    assert {gap: r["decision"] for gap, r in made.items()} == {None: "inconclusive", True: "pass", False: "fail"}
    assert len(made[None]["missing"]) == 17 > fc.CAP
    assert made[None]["missing_counts"] == {"could change": 0, "cannot change": 0, "unresolved": 17}

    arms = {a: dict(v) for a, v in REPAIRING.items()}
    for a in ("builtin", "original"):
        arms[a].update(anchor=None, t7=False, t8=None, t9=None)
    arms["scoped_union"].update(t8=None, t9=None)
    arms["none"].update(t8=None)
    c = _target("CVE-C", *(_draw(arms, gated="original", operation=REPAIRING) for _ in fc.FITS))
    b = _target("CVE-B", _draw(_with(OPEN, "scoped_union", t7=None, t8=False), operation=OPEN), _draw(OPEN))
    r = _decide(b=b, c=c)
    assert r["decision"] == "inconclusive" and r["items"]["2"] is True
    relevance = {(m["cve"], m["fit"], m["arm"], m["case"]): m["relevance"] for m in r["missing"]}
    assert relevance.pop(("CVE-B", "fit1", "scoped_union", "t7")) == "cannot change"
    assert len(relevance) == 18 and set(relevance.values()) == {"unresolved"}


def test_a_family_the_operator_kept_but_nobody_scored_leaves_item_3_undecided():
    r = _decide(a=_target("CVE-A", drops={"T06": "the operator rejected the drop"}))
    assert r["decision"] == "inconclusive" and r["items"]["3"] == {"fit1": None, "fit2": None}
    assert [(m["cve"], m["family"], m["relevance"]) for m in r["missing"]] == [("CVE-A", "T06", "could change")]
    (x,) = r["cves"]["CVE-A"]["fits"]["fit1"]["lost_detections"]
    assert (x["variant"], x["where"], x["lost"]) == ("family T06", "never scored (the operator rejected the drop)",
                                                     None)
    assert "- The family T06 was never scored (the operator rejected the drop): a detection could be lost" in render(r)


def test_an_unsafe_variant_without_a_database_is_outside_item_3_and_listed():
    """D-087, reading 10: no setting can alert on a variant without a database, as no setting completes a pair with
    such a member (§5), so it has no detection to lose."""
    variants = [v if v.case_id != "v5" else _v("v5", "T05", "unsafe", base="vulnerable", built=False)
                for v in VARIANTS]
    gone = _draw({arm: {**cases, "v5": None} for arm, cases in REPAIRING.items()})   # the scorer: never a negative
    r = _decide(a=Target("CVE-A", "CVE-A", None, variants, CHECKS, {1: gone, 2: gone}))
    assert r["decision"] == "pass" and r["missing"] == []
    assert r["cves"]["CVE-A"]["outside_item_3"] == {"no_database": [{"case": "v5", "variant": "T05 on vulnerable"}],
                                                    "write_not_confirmed": []}
    assert "- Outside item 3 (no database, so no setting can alert on it): v5 (T05 on vulnerable)." in render(r)


def test_a_verdict_missing_for_some_settings_on_a_variant_with_a_database_stays_missing():
    gap = {**REPAIRING, "original": {**ALL, "v5": None}, "scoped_union": {**REPAIRING["scoped_union"], "v5": None}}
    r = _decide(a=_target("CVE-A", _draw(gap)))
    assert r["decision"] == "inconclusive" and r["items"]["3"] == {"fit1": None, "fit2": True}
    assert r["cves"]["CVE-A"]["outside_item_3"]["no_database"] == []
    assert {(m["arm"], m["level"]): m["relevance"] for m in r["missing"]} == {   # the gated built-in and the
        ("original", "method"): "cannot change", ("original", "operation"): "cannot change",   # empty slot detect
        ("scoped_union", "method"): "could change", ("scoped_union", "operation"): "could change"}   # v5 anyway


def test_a_missing_verdict_on_a_twin_takes_its_direction_from_the_twin_when_an_earlier_case_stands_for_it():
    """Review FC-002: a_copy, an earlier case of t8's program, stands for it in `scored`, so item 3 counts that
    program once, as a_copy; the pair still names t8, an unsafe twin. The method's verdicts on both are missing in
    fit1 at the method level: an alert on t8 passes (A's T08F repair is the second one item 2 needs) and quiet fails.
    So the result is inconclusive, t8's verdict could change it, and a_copy's (which no setting needs) cannot."""
    def draw(t8) -> dict:
        arms = {a: dict(v) for a, v in OPEN.items()}
        arms["scoped_union"].update(t7=False, t8=t8)
        for verdicts in arms.values():
            verdicts["a_copy"] = verdicts["t8"]
        return _draw(arms, operation={a: {"t8": False, "a_copy": False} for a in arms})

    made = {}
    for t8 in (None, True, False):
        a = _target("CVE-A", draw(t8), draw(True))
        a.variants.append(replace(next(v for v in a.variants if v.case_id == "t8"), case_id="a_copy", family="T08"))
        made[t8] = _decide(a=a)
    assert fc._cve(a, "named_edit").labels.get("t8") is None and "anchor/t8" in fc._cve(a, "named_edit").pairs
    assert {t8: r["decision"] for t8, r in made.items()} == {None: "inconclusive", True: "pass", False: "fail"}
    assert {(m["case"], m["level"]): m["relevance"] for m in made[None]["missing"]} == {
        ("a_copy", "method"): "cannot change", ("t8", "method"): "could change"}


# -- one archived host ------------------------------------------------------------------------------------------------

def _pack(root, text: str = "select 1") -> str:
    """A frozen QLCoder pack in folder ROOT; its query's path."""
    root.mkdir(parents=True)
    (root / "qlpack.yml").write_text("name: host\nversion: 0.0.1\n")
    (root / "query.ql").write_text(text)
    return str(root / "query.ql")


def _hosted(query: str) -> dict:
    """A REPAIRING draw whose record names QUERY as QLCoder's."""
    d = _draw(REPAIRING)
    d["record"]["arms"]["original"] = query
    return d


def test_both_fits_must_score_one_qlcoder_query_where_the_records_name_it(tmp_path):
    first, copy, other = _pack(tmp_path / "fit1"), _pack(tmp_path / "fit2"), _pack(tmp_path / "other", "select 2")
    r = _decide(a=_target("CVE-A", _hosted(first), _hosted(copy)))           # one pack frozen twice
    assert r["decision"] == "pass" and r["cves"]["CVE-A"]["host"] == {
        "queries": {"fit1": first, "fit2": copy}, "same": True,
        "how": "copies of one pack (one query hash and pack digest)"}
    with pytest.raises(ValueError, match="CVE-A: the fits score different QLCoder queries"):
        _decide(a=_target("CVE-A", _hosted(first), _hosted(other)))
    with pytest.raises(ValueError, match="CVE-A: the fits name different QLCoder queries .* cannot be compared"):
        _decide(a=_target("CVE-A", _hosted(first), _hosted(str(tmp_path / "gone" / "query.ql"))))
    targets = [_target("CVE-A", _hosted(first), _hosted(other)), _target("CVE-B"), _plain("CVE-C")]
    r = decide(targets, ["CVE-A", "CVE-B", "CVE-C"], one_host=False)        # the six-target replay: two syntheses
    assert r["decision"] == "pass" and r["one_host"] is False
    assert r["cves"]["CVE-A"]["host"]["how"] == "not checked: two hosts allowed (--two-hosts)"
    assert "D-087's one-host check (reading 9) is off" in render(r)


def _random_targets(rng: random.Random) -> list[Target]:
    """Three CVEs whose fits each start from a template, then a few verdicts flipped, now and then a fit's ladders
    and status changed (consistent or not), up to four holes (a verdict missing at both levels), and now and then a
    twin with an earlier case of its own program (which `scored` keeps instead), a variant without a database, a write
    the audits do not confirm, or a family nobody scored."""
    copies = {cve: rng.choice(("t7", "t8", "t9")) if rng.random() < 0.3 else None
              for cve in ("CVE-A", "CVE-B", "CVE-C")}
    fits = {}
    for cve in ("CVE-A", "CVE-B", "CVE-C"):
        for d in (1, 2):
            arms, v2, gated = rng.choice([(REPAIRING, "scoped_union", "builtin"), (OPEN, "scoped_union", "builtin"),
                                          (PLAIN, "scoped_union", "original")])
            fits[cve, d] = [{a: {**v, **({"a_copy": v[copies[cve]]} if copies[cve] else {})} for a, v in arms.items()},
                            v2, gated, "scored"]
    keys = sorted(fits)
    for _ in range(rng.randint(0, 2)):
        arms = fits[rng.choice(keys)][0]
        a, c = rng.choice(sorted(arms)), rng.choice(sorted(next(iter(arms.values()))))
        arms[a][c] = not arms[a][c]
    if rng.random() < 0.3:
        fits[rng.choice(keys)][1:] = [rng.choice(["scoped_union", "builtin", "original"]),
                                      rng.choice(["builtin", "original"]),
                                      rng.choice(["scored", "integration_failure"])]
    for key in rng.sample(keys, rng.randint(0, 4)):
        arms = fits[key][0]
        arms[rng.choice(sorted(arms))][rng.choice(sorted(next(iter(arms.values()))))] = None
    targets = []
    for cve in ("CVE-A", "CVE-B", "CVE-C"):
        unbuilt = rng.choice(CASES) if rng.random() < 0.2 else None
        variants = [_v(v.case_id, v.family, "unsafe" if v.label_cve == "vulnerable" else "safe", v.base,
                       built=v.case_id != unbuilt) for v in VARIANTS]
        if copies[cve]:                       # a_copy sorts first, so `scored` keeps it for the twin's program
            variants.append(replace(next(v for v in variants if v.case_id == copies[cve]), case_id="a_copy",
                                    family="T08"))
        draws = {d: _draw(fits[cve, d][0], v2=fits[cve, d][1], gated=fits[cve, d][2], status=fits[cve, d][3])
                 for d in (1, 2)}
        targets.append(Target(cve, cve, None, variants, CHECKS, draws,
                              unconfirmed={c: "unconfirmed" for c in CASES if rng.random() < 0.05},
                              item3_undecided={"T06": "kept, unscored"} if rng.random() < 0.05 else {}))
    return targets


def _brute(cs: dict, terms: list) -> tuple[str, dict]:
    """The decision and each missing verdict's relevance by enumerating every value of every missing verdict."""
    refs = sorted({r for x in terms for r in fc._reads(cs, x) if fc._known(cs, r) is None})
    passes = {}
    for bits in product((False, True), repeat=len(refs)):
        given = dict(zip(refs, bits))

        def look(r, given=given):
            return given[r] if r in given else fc._known(cs, r)

        passes[bits] = all(fc._items(cs, {x: fc._value(cs, x, look) for x in terms}).values())
    seen = set(passes.values())
    decision = "pass" if seen == {True} else "fail" if seen == {False} else "inconclusive"
    return decision, {r: any(passes[b] != passes[(*b[:i], True, *b[i + 1:])] for b in passes if not b[i])
                      for i, r in enumerate(refs)}


@pytest.mark.parametrize("empty_slot", list(fc.EMPTY_SLOT))
def test_the_decision_and_each_missing_verdicts_relevance_equal_an_enumeration_of_every_value(empty_slot):
    """Under either reading of the empty slot: the random fits include ladders that fell back to QLCoder's query on an
    accepted factoring, where the two readings differ."""
    rng = random.Random(20261124)
    seen, fell_back = [], 0
    for _ in range(400):
        targets = _random_targets(rng)
        r = decide(targets, [t.cve for t in targets], empty_slot=empty_slot)
        cs = {t.cve: fc._cve(t, "named_edit", empty_slot=empty_slot) for t in targets}
        decision, relevant = _brute(cs, [x for c in cs.values() if c.scorable for x in fc._terms(c, "method")])
        assert r["decision"] == decision
        assert {Ref(m["cve"], "", fc.UNSCORED, m["family"], fc.UNSCORED) if "family" in m else
                Ref(m["cve"], m["fit"], m["arm"], m["case"], m["level"]): m["relevance"] == "could change"
                for m in r["missing"]} == relevant
        assert all(m["relevance"] != "unresolved" for m in r["missing"])     # every block here is enumerated
        seen.append((decision, sum(relevant.values())))
        fell_back += any(f.factoring and f.arms["v2"] == "original" for c in cs.values() for f in c.fits.values())
    assert {d for d, _ in seen} == {"pass", "fail", "inconclusive"}
    assert sum(d == "inconclusive" for d, _ in seen) >= 10 and any(n > 1 for _, n in seen)
    assert fell_back >= 10


# -- the reserve rule -----------------------------------------------------------------------------------------------

Q, R = ["q1", "q2", "q3"], ["r1", "r2", "r3"]


def test_the_queue_alone_is_scored_when_every_queued_cve_is_scorable():
    assert scored_cves(Q, R, dict.fromkeys(Q, "scored")) == Q          # the reserves need no disposition
    assert fc.QUEUE == ("CVE-2022-4583", "CVE-2022-21675", "CVE-2022-39367")
    assert fc.RESERVES == ("CVE-2025-14311", "CVE-2026-23907", "CVE-2026-79653")


def test_each_method_independent_end_admits_the_next_reserve_in_order():
    d = {"q1": "scored", "q2": "label failure", "q3": "scored", "r1": "ineligible", "r2": "scored"}
    assert scored_cves(Q, R, d) == ["q1", "q3", "r2"]                  # r1 passes its place on to r2
    d = {"q1": "no verified pair", "q2": "ineligible", "q3": "scored", "r1": "scored", "r2": "label failure",
         "r3": "scored"}
    assert scored_cves(Q, R, d) == ["q3", "r1", "r3"]
    d = {**dict.fromkeys(Q, "label failure"), **dict.fromkeys(R, "ineligible")}
    assert scored_cves(Q, R, d) == []                                  # the reserves ran out


def test_a_method_dependent_end_admits_no_reserve():
    d = {"q1": "scored", "q2": "no archived host: QLCoder produced no query", "q3": "scored"}
    assert scored_cves(Q, R, d) == ["q1", "q3"]                        # it holds its place: two CVEs, a failure
    d = {"q1": "scored", "q2": "no archived host", "q3": "label failure", "r1": "scored", "r2": "scored"}
    assert scored_cves(Q, R, d) == ["q1", "r1"]                        # one reserve, for q3 alone
    d = {"q1": "label failure", "q2": "scored", "q3": "scored", "r1": "no archived host", "r2": "scored"}
    assert scored_cves(Q, R, d) == ["q2", "q3"]                        # a reserve's own such end holds its place too


def test_the_rule_needs_the_disposition_of_each_cve_it_reaches():
    with pytest.raises(ValueError, match="r1 has no disposition"):
        scored_cves(Q, R, {"q1": "scored", "q2": "label failure", "q3": "scored"})
    with pytest.raises(ValueError, match="q3 has no disposition"):
        scored_cves(Q, R, {"q1": "scored", "q2": "scored"})


# -- the command ----------------------------------------------------------------------------------------------------

def test_the_command_writes_both_files_to_a_new_folder_and_never_over_an_output(tmp_path, monkeypatch):
    targets = [_target("CVE-A"), _target("CVE-R1"), _plain("CVE-C")]
    monkeypatch.setattr(fc, "load_scored", lambda paths, records, schedule, statuses: targets)
    records = tmp_path / "bundle" / "predictions.jsonl"
    records.parent.mkdir()
    records.write_text("")
    dispositions = tmp_path / "dispositions.json"
    dispositions.write_text(json.dumps({"CVE-A": "scored", "CVE-B": "label failure", "CVE-C": "scored",
                                        "CVE-R1": "scored"}))
    out = tmp_path / "criterion"
    args = [str(records), "--dispositions", str(dispositions), "--out", str(out), "--queue", "CVE-A,CVE-B,CVE-C",
            "--reserves", "CVE-R1,CVE-R2"]
    assert fc.main(args) == 0
    body = json.loads((out / "criterion.json").read_text())
    assert body["decision"] == "pass" and body["reserve_rule"]["scored"] == ["CVE-A", "CVE-C", "CVE-R1"]
    assert set(body["inputs"]) == {str(records), str(dispositions)} and body["readings"]
    text = (out / "criterion.md").read_text()
    assert "Decision: **pass**." in text and "Scored under the reserve rule: CVE-A, CVE-C, CVE-R1." in text
    before = {p.name: p.read_text() for p in out.iterdir()}
    with pytest.raises(SystemExit, match="exists"):
        fc.main(args)
    assert {p.name: p.read_text() for p in out.iterdir()} == before
    (tmp_path / "empty").mkdir()
    with pytest.raises(SystemExit, match="exists"):
        fc.main([*args[:-5], str(tmp_path / "empty"), *args[-4:]])
    # a disposition other than D-085's four: CVE-B keeps its place, is not scored, admits no reserve, and is listed
    dispositions.write_text(json.dumps({"CVE-A": "scored", "CVE-B": "no archived host", "CVE-C": "scored"}))
    out = tmp_path / "criterion-2"
    assert fc.main([*args[:-5], str(out), *args[-4:]]) == 0
    body = json.loads((out / "criterion.json").read_text())
    assert body["decision"] == "fail" and body["reserve_rule"]["scored"] == ["CVE-A", "CVE-C"]
    assert body["reserve_rule"]["method_dependent"] == {"CVE-B": "no archived host"} and body["one_host"] is True
    assert ("Dependent on the method (not one of D-085's four; they keep their place, are not scored and admit no "
            "reserve): CVE-B (no archived host).") in (out / "criterion.md").read_text()


def test_the_output_names_the_empty_slots_reading(tmp_path, monkeypatch):
    """criterion.json and criterion.md state the reading of the empty slot the run used: D-087's reading 5 by default,
    the installed-slot reading under `--empty-slot installed`, where the report marks reading 5 as not used."""
    fell_back = _draw(BLIND, v2="original", gated="original")
    targets = [_target("CVE-A", fell_back, fell_back), _target("CVE-B"), _target("CVE-C")]
    monkeypatch.setattr(fc, "load_scored", lambda paths, records, schedule, statuses: targets)
    records = tmp_path / "predictions.jsonl"
    records.write_text("")
    dispositions = tmp_path / "dispositions.json"
    dispositions.write_text(json.dumps(dict.fromkeys(("CVE-A", "CVE-B", "CVE-C"), "scored")))
    args = [str(records), "--dispositions", str(dispositions), "--queue", "CVE-A,CVE-B,CVE-C", "--reserves", ""]
    for flag, option, decision in (([], "factoring", "fail"), (["--empty-slot", "installed"], "installed", "pass")):
        out = tmp_path / option
        assert fc.main([*args, "--out", str(out), *flag]) == 0
        body, text = json.loads((out / "criterion.json").read_text()), (out / "criterion.md").read_text()
        name, rule = fc.EMPTY_SLOT[option]
        assert body["decision"] == decision and body["empty_slot"] == {"option": option, "reading": name, "rule": rule}
        assert f"The empty slot's reading (`--empty-slot {option}`): {name}. {rule}" in text
        assert body["readings"]["readings"][4] == fc.READINGS[4]                # D-087's own words, kept as written
    assert name == "the installed-slot reading" and fc.EMPTY_SLOT["factoring"][0] == "D-087's reading 5"
    assert ("Where D-085's text admits two readings, D-087's, except reading 5, which this run replaces with the "
            "installed-slot reading (`--empty-slot installed`, under Items):") in text
    assert f"5. (Not used here.) {fc.READINGS[4]}" in text
    default = (tmp_path / "factoring" / "criterion.md").read_text()
    assert "Where D-085's text admits two readings, D-087's:" in default and f"5. {fc.READINGS[4]}" in default
    with pytest.raises(SystemExit):
        fc.main([*args, "--out", str(tmp_path / "other"), "--empty-slot", "slot"])


def test_the_records_are_loaded_as_the_scorers_report_loads_them(tmp_path, monkeypatch):
    import lwt.stage6_scoring as scoring
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "draws.jsonl").write_text(json.dumps({"target": "x", "cve": "CVE-X", "draw": 1, "status": "scored"})
                                        + "\n")
    (bundle / "predict.json").write_text(json.dumps({"evaluated": [], "unavailable": {"CVE-Y": "label failure"}}))
    (bundle / "labels_final.json").write_text(json.dumps({"item3_undecided": {"CVE-X": ["T06"]}}))
    (bundle / "targets.json").write_text(json.dumps([{"target": "x", "cve": "CVE-X"}]))
    calls = {}
    monkeypatch.setattr(scoring, "load_targets", lambda *a: calls.setdefault("load", a) and ["loaded"])
    monkeypatch.setattr(scoring, "require_rescore", lambda *a: calls.setdefault("rescore", a))
    paths = type("Paths", (), {"data": tmp_path / "data"})()
    assert fc.load_scored(paths, [bundle / "draws.jsonl"], bundle / "targets.json", ["accepted"]) == ["loaded"]
    _, rows, statuses, schedule, left_out, drops = calls["load"]
    assert rows == [{"target": "x", "cve": "CVE-X", "draw": 1, "status": "scored"}] and statuses == ("accepted",)
    assert schedule == [{"target": "x", "cve": "CVE-X"}] and left_out == {"CVE-Y": "label failure"}
    assert drops == {"CVE-X": {"T06": "the operator rejected the label builder's drop"}}
    assert calls["rescore"][3] == {"evaluated": [], "unavailable": {"CVE-Y": "label failure"}}
