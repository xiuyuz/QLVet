"""Stage 6 scorer (docs/STAGE6_PROTOCOL.md §5): verdicts at the operation, one-edit twins, scores and the success rule.
Offline: fake SARIF, a fake runner, tiny Java trees."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from lwt.challenges import Operation, SubjectSpec
from lwt.stage6_records import DRAWS, LADDERS, draw_record
from lwt.stage6_scoring import (GENERATOR_TWINS, Pair, Target, Variant, and3, arm_scores, at_operation, beats,
                                complete, decide_draw, decisions, draw_items, endpoints, group_records,
                                identical_programs, not3, one_edit, operation_lines, or3, pairs_from, predict_row,
                                render, scored, target_verdict, tokens, twin_checks, view_pairs)

# -- a tiny subject: a check, then a write, in extract() ----------------------------------------------------

JAVA = """\
class A {
  void other() {
    x();
  }

  void extract(File dir, String name) throws IOException {
    File f = new File(dir, name);
    String d = dir.getCanonicalPath();
    String p = f.getCanonicalPath();
    if (!p.startsWith(d)) {
      throw new IOException("outside: " + name);
    }
    try {
      OutputStream out = new FileOutputStream(f);
      out.close();
    } finally {
      done();
    }
  }
}
"""
REF = """\
    String d = dir.getCanonicalPath();
    String p = f.getCanonicalPath();
    if (!p.startsWith(d)) {
      throw new IOException("outside: " + name);
    }
"""
LATE = "    } finally {\n      done();\n    }\n"
FAITHFUL = {   # each twin is the anchor with exactly its named edit
    "T07": "    File c = new File(dir, new File(name).getName());\n"
           + REF.replace("f.getCanonicalPath", "c.getCanonicalPath"),
    "T08": "    String d = dir.getCanonicalPath();\n    String p = f.getCanonicalPath();\n"
           "    boolean inside = p.startsWith(d);\n",
    "T09": REF,
}
SEPARATOR = {  # as the challenge generator writes them: the check also gains a separator
    "T07": "    File c = new File(dir, new File(name).getName());\n"
           "    if (!c.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) {\n"
           "      throw new IOException(\"outside: \" + name);\n    }\n",
    "T08": "    String d = dir.getCanonicalPath();\n    String p = f.getCanonicalPath();\n"
           "    boolean inside = p.startsWith(d + File.separator);\n",
    "T09": "    if (!f.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) {\n"
           "      throw new IOException(\"outside: \" + name);\n    }\n",
}
OP = Operation("A.java", "extract", "new FileOutputStream(")
HELPER_CHECK = "    if (!Paths.isInside(dir, f)) {\n      throw new IOException(\"outside: \" + name);\n    }\n"
HELPER = ("Paths.java", "class Paths {\n  static boolean isInside(File d, File f) {\n    return true;\n  }\n}\n")


def _spec(checks: dict[str, str]) -> SubjectSpec:
    return SubjectSpec(cve="CVE-X", file="A.java", method="extract", vuln_anchor="", ref_check=REF, late_anchor=LATE,
                       checks={**checks, "T04": HELPER_CHECK}, reference_escapes=frozenset({"sibling"}), renames={},
                       operation=OP, helper_class=HELPER,
                       other_value=("f.getCanonicalPath()", "c.getCanonicalPath()",
                                    "File c = new File(dir, new File(name).getName());"))


def _rewrite(family: str, check: str, text: str = JAVA) -> str:
    """The generator's fixed-base rewrite: T09 moves the check after the late anchor, others replace it."""
    if family == "T09":
        return text.replace(REF, "").replace(LATE, LATE + check)
    return text.replace(REF, check)


def _tree(root, text: str, other: str = "class B {}\n"):
    root.mkdir(parents=True)
    (root / "A.java").write_text(text)
    (root / "B.java").write_text(other)
    return root


# -- verdict at the operation (S6-002) ------------------------------------------------------------------------

def _loc(uri, line):
    return {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}


def _flow(*steps):
    return {"codeFlows": [{"threadFlows": [{"locations": [{"location": _loc(u, n)} for u, n in steps]}]}]}


def _sarif(tmp_path, results, name="r.sarif"):
    p = tmp_path / name
    p.write_text(json.dumps({"runs": [{"results": results}]}))
    return p


def test_the_anchor_resolves_to_its_line_in_each_variant(tmp_path):
    _tree(tmp_path / "v", JAVA)
    assert operation_lines(tmp_path / "v", OP) == (14, 14)
    _tree(tmp_path / "w", JAVA.replace("    try {\n", "    log();\n    log();\n    try {\n"))   # lines shift
    assert operation_lines(tmp_path / "w", OP) == (16, 16)
    multi = Operation("A.java", "extract", "throw new IOException(\"outside: \" + name);\n    }")
    assert operation_lines(tmp_path / "v", multi) == (11, 12)
    assert operation_lines(tmp_path / "v", Operation("A.java", "A.extract", OP.anchor)) == (14, 14)


def test_an_anchor_that_is_absent_ambiguous_or_outside_the_method_is_an_error(tmp_path):
    _tree(tmp_path / "v", JAVA.replace("    x();\n", "    new FileOutputStream(g);\n"))
    assert operation_lines(tmp_path / "v", OP) == (14, 14)           # the other method's occurrence does not count
    with pytest.raises(ValueError, match="0 times"):
        operation_lines(tmp_path / "v", Operation("A.java", "extract", "new RandomAccessFile("))
    with pytest.raises(ValueError, match="2 times"):
        operation_lines(tmp_path / "v", Operation("A.java", "extract", "getCanonicalPath()"))
    with pytest.raises(ValueError):
        operation_lines(tmp_path / "v", Operation("A.java", "missing", OP.anchor))


def test_only_an_endpoint_on_the_operations_line_counts(tmp_path):
    """Review S6-002: an alert that moves from the unchecked write to another line of the same method changes the
    verdict at the operation, though the method-level verdict stays the same."""
    assert endpoints({"locations": [_loc("A.java", 7)], **_flow(("A.java", 7), ("A.java", 14))}) == [
        ("A.java", 7), ("A.java", 14)]
    on_write = _sarif(tmp_path, [{"locations": [_loc("A.java", 14)]}], "a.sarif")
    elsewhere = _sarif(tmp_path, [{"locations": [_loc("A.java", 9)]}], "b.sarif")
    assert at_operation(on_write, "A.java", 14, 14) == {"operation": True, "alerts_at_operation": 1}
    assert at_operation(elsewhere, "A.java", 14, 14)["operation"] is False
    from lwt.protocol_a import classify
    spans = {"A.java": [(6, 19)]}
    assert classify(on_write, spans)["positive"] is classify(elsewhere, spans)["positive"] is True


def test_the_last_code_flow_step_counts_and_a_step_passing_through_does_not(tmp_path):
    sarif = _sarif(tmp_path, [
        {"locations": [_loc("A.java", 7)], **_flow(("A.java", 7), ("A.java", 14))},   # source-located, ends there
        {"locations": [_loc("A.java", 9)], **_flow(("A.java", 14), ("A.java", 9))},   # passes through only
        {"locations": [_loc("B.java", 14)]},                                           # another file, same line
    ])
    assert at_operation(sarif, "A.java", 14, 14) == {"operation": True, "alerts_at_operation": 1}
    assert at_operation(sarif, "A.java", 13, 15)["alerts_at_operation"] == 1
    assert at_operation(_sarif(tmp_path, [], "e.sarif"), "A.java", 14, 14)["operation"] is False


class _Runner:
    def __init__(self, root, results=None, error=None):
        self.result_root, self.results, self.error = root, results or [], error

    def analyze(self, db, query):
        if self.error:
            raise self.error
        out = self.result_root / "k1"
        out.mkdir(parents=True, exist_ok=True)
        (out / "results.sarif").write_text(json.dumps({"runs": [{"results": self.results}]}))
        return SimpleNamespace(key="k1", sarif_path=out / "results.sarif")


def _case(src):
    from lwt.provenance import tree_digest
    from lwt.refine_run import Case
    db = SimpleNamespace(spec=SimpleNamespace(source_digest=tree_digest(src, symlinks="record")))
    return Case("ZS-x", "variant", src, db, ("A.java::extract",))


def test_predict_row_keeps_both_verdicts_and_errors_are_never_negatives(tmp_path):
    from lwt.codeql_runner import CodeQLError
    from lwt.schemas import ErrorKind
    case = _case(_tree(tmp_path / "v", JAVA))
    row = predict_row(_Runner(tmp_path / "res", [{"locations": [_loc("A.java", 9)]}]), tmp_path / "q.ql", case, OP)
    assert (row["method"], row["operation"], row["operation_lines"]) == (True, False, [14, 14])
    row = predict_row(_Runner(tmp_path / "res", [{"locations": [_loc("A.java", 14)]}]), tmp_path / "q.ql", case, OP)
    assert (row["method"], row["operation"], row["alerts_at_operation"]) == (True, True, 1)
    failed = predict_row(_Runner(tmp_path / "res", error=CodeQLError("x", ErrorKind.QUERY_TIMEOUT)),
                         tmp_path / "q.ql", case, OP)
    assert failed["method"] is None and failed["operation"] is None and failed["error_kind"] == "query_timeout"
    lost = predict_row(_Runner(tmp_path / "res", []), tmp_path / "q.ql", case, Operation("A.java", "extract", "nope"))
    assert lost["method"] is False and lost["operation"] is None and "0 times" in lost["operation_error"]
    from lwt.refine_run import Case
    unbuilt = predict_row(_Runner(tmp_path / "res"), tmp_path / "q.ql", Case("ZS-y", "variant", case.source, None,
                                                                              ("A.java::extract",)), OP)
    assert unbuilt["method"] is None and unbuilt["operation"] is None and unbuilt["error_kind"] == "build"


# -- one-edit twins (S6-004) ----------------------------------------------------------------------------------

def test_tokens_drop_comments_and_whitespace_and_keep_strings_whole():
    assert tokens('a  =b; // c\n/* d */ s = "x // y";') == ["a", "=", "b", ";", "s", "=", '"x // y"', ";"]


@pytest.mark.parametrize("family", ["T07", "T08", "T09"])
def test_a_faithful_twin_is_exactly_its_named_edit(tmp_path, family):
    spec = _spec(FAITHFUL)
    anchor = _tree(tmp_path / "anchor", JAVA)
    twin = _tree(tmp_path / "twin", _rewrite(family, FAITHFUL[family]).replace("done();", "done();   // note"))
    assert one_edit(spec, anchor, twin, "T00", family, family) == {"location": [], "named_edit": []}


@pytest.mark.parametrize("family", ["T07", "T08", "T09"])
def test_a_twin_whose_check_also_gains_a_separator_is_not_its_named_edit(tmp_path, family):
    spec = _spec(SEPARATOR)
    anchor = _tree(tmp_path / "anchor", JAVA)
    twin = _tree(tmp_path / "twin", _rewrite(family, SEPARATOR[family]))
    result = one_edit(spec, anchor, twin, "T00", family, family)
    assert result["location"] == [] and len(result["named_edit"]) == 1 and result["named_edit"][0].startswith(family)


def test_a_change_outside_the_check_or_in_another_file_fails_the_location_check(tmp_path):
    spec = _spec(FAITHFUL)
    anchor = _tree(tmp_path / "anchor", JAVA)
    outside = _tree(tmp_path / "t1", _rewrite("T08", FAITHFUL["T08"]).replace("out.close();", "out.flush();"))
    assert one_edit(spec, anchor, outside, "T00", "T08", "T08") == {
        "location": ["the twin's check (line 8) is not in the anchor's check's place, or the code around it differs"],
        "named_edit": None}
    other = _tree(tmp_path / "t2", _rewrite("T08", FAITHFUL["T08"]), other="class B { int x; }\n")
    assert one_edit(spec, anchor, other, "T00", "T08", "T08")["location"] == ["files other than A.java differ: B.java"]
    extra = _tree(tmp_path / "t3", _rewrite("T08", FAITHFUL["T08"]))
    (extra / "C.java").write_text("class C {}\n")
    assert one_edit(spec, anchor, extra, "T00", "T08", "T08")["location"] == ["files only in the twin: C.java"]


def test_a_check_outside_the_target_method_or_not_found_fails_the_location_check(tmp_path):
    anchor = _tree(tmp_path / "anchor", JAVA)
    moved_out = JAVA.replace(REF, "").replace("    x();\n", "    x();\n" + FAITHFUL["T09"])
    result = one_edit(_spec(FAITHFUL), anchor, _tree(tmp_path / "t1", moved_out), "T00", "T09", "T09")
    assert result["location"] == ["the twin's T09 check (lines 4-8) lies outside extract",
                                  "the twin's check (line 4) does not follow the spec's late anchor"]
    missing = one_edit(_spec(FAITHFUL), anchor, _tree(tmp_path / "t2", JAVA.replace(REF, "")), "T00", "T08", "T08")
    assert missing["location"] == ["the twin's T08 check occurs 0 times in A.java"]
    renamed = _tree(tmp_path / "t3", _rewrite("T08", FAITHFUL["T08"]).replace("void extract(", "void unpack("))
    assert one_edit(_spec(FAITHFUL), anchor, renamed, "T00", "T08", "T08")["location"] == [
        "the twin's T08 check: declaration of extract not found"]


def test_t09_must_follow_the_operation_and_t07_must_change_the_value(tmp_path):
    anchor = _tree(tmp_path / "anchor", JAVA)
    early = one_edit(_spec(FAITHFUL), anchor, _tree(tmp_path / "t1", JAVA), "T00", "T09F", "T09")   # still before
    assert early == {"location": ["the twin's check (line 8) does not follow the spec's late anchor"],
                     "named_edit": None}
    same_value = {"T07": "    File c = new File(dir, new File(name).getName());\n" + REF}
    twin = _tree(tmp_path / "t2", _rewrite("T07", same_value["T07"]))
    result = one_edit(_spec(same_value), anchor, twin, "T00", "T07", "T07")
    assert result["location"] == [] and "not one value replaced by another" in result["named_edit"][0]


def _v(cid, base, family, cve_label, strict_label, status="accepted", program=None, built=True, source=None):
    return Variant(cid, base, family, cve_label, strict_label, status, source, program or cid, built)


def test_twin_checks_count_identical_programs_once_and_report_missing_variants(tmp_path):
    spec = _spec(FAITHFUL)
    variants = [_v("a", "fixed", "T00", "target_negative", "vulnerable", source=_tree(tmp_path / "a", JAVA)),
                _v("t7", "fixed", "T07", "vulnerable", "vulnerable", program="a",         # same program as the anchor
                   source=_tree(tmp_path / "t7", JAVA)),
                _v("t8", "fixed", "T08", "vulnerable", "vulnerable",
                   source=_tree(tmp_path / "t8", _rewrite("T08", FAITHFUL["T08"])))]
    checks = twin_checks(spec, variants, GENERATOR_TWINS)
    assert [(c["family"], c["twin"], c["location"], c["named_edit"]) for c in checks] == [
        ("T07", "t7", ["not a twin: same program as its anchor (a)"], None), ("T08", "t8", [], []),
        ("T09", None, ["no T09 variant on the fixed base"], None)]
    assert pairs_from(checks) == [Pair("a", "t8", "T08")]
    loose = [dict(c, named_edit=["T08: ..."]) if c["family"] == "T08" else c for c in checks]
    assert pairs_from(loose) == [] and pairs_from(loose, "location") == [Pair("a", "t8", "T08")]


# -- scores (S6-011) ------------------------------------------------------------------------------------------

VARIANTS = [
    _v("anchor", "fixed", "T00", "target_negative", "vulnerable"),
    _v("t7", "fixed", "T07", "vulnerable", "vulnerable"),
    _v("t8", "fixed", "T08", "vulnerable", "vulnerable"),
    _v("t9", "fixed", "T09", "vulnerable", "vulnerable"),
    _v("strict", "fixed", "STRICT", "target_negative", "target_negative"),
    _v("t5", "fixed", "T05", "target_negative", "vulnerable"),
    _v("pending", "fixed", "T03", "target_negative", "target_negative", status="pending"),
]
CASE_PAIRS = [Pair("anchor", "t7", "T07"), Pair("anchor", "t8", "T08"), Pair("anchor", "t9", "T09")]


def test_views_score_reviewed_labels_and_identical_programs_once():
    assert scored(VARIANTS, "label_cve") == {"anchor": "safe", "t7": "unsafe", "t8": "unsafe", "t9": "unsafe",
                                             "strict": "safe", "t5": "safe"}
    assert scored(VARIANTS, "agreed") == {"t7": "unsafe", "t8": "unsafe", "t9": "unsafe", "strict": "safe"}
    assert sorted(scored(VARIANTS, "label_strict").values()).count("unsafe") == 5
    twins = [*VARIANTS, _v("same", "vulnerable", "T07", "vulnerable", "vulnerable", program="t7")]
    kept = scored(twins, "label_cve")
    assert len(kept) == 6 and ("same" in kept) != ("t7" in kept) and identical_programs(twins) == [["same", "t7"]]
    pending_twin = [*VARIANTS, _v("a-pending", "vulnerable", "T07", "vulnerable", "vulnerable", status="pending",
                                  program="t7")]
    assert "t7" in scored(pending_twin, "label_cve")             # an unreviewed duplicate never stands for it
    with pytest.raises(ValueError, match="different labels"):
        scored([*VARIANTS, _v("z", "vulnerable", "T00", "target_negative", "vulnerable", program="t7")], "label_cve")


def test_arm_scores_count_errors_as_misses_never_as_quiet():
    verdicts = {"anchor": False, "t7": True, "t8": None, "t9": False, "strict": True, "t5": None}
    s = arm_scores(verdicts, VARIANTS, CASE_PAIRS)
    assert (s["alerts_unsafe"], s["unsafe"], s["recall"]) == (1, 3, 1 / 3)
    assert (s["alerts_safe"], s["quiet_safe"], s["false_alarm_rate"]) == (1, 1, 0.5)
    assert (s["errors"], s["pairs"], s["complete"], s["unknown_pairs"]) == (2, 3, 1, 1)
    assert arm_scores(verdicts, VARIANTS, CASE_PAIRS, "label_strict")["pairs"] == 0      # the anchor is unsafe there
    assert view_pairs(CASE_PAIRS, VARIANTS, "agreed") == []


def test_a_pair_with_an_unbuilt_member_is_complete_for_no_arm():
    variants = [v if v.case_id != "t8" else _v("t8", "fixed", "T08", "vulnerable", "vulnerable", built=False)
                for v in VARIANTS]
    s = arm_scores({"anchor": False, "t7": True, "t8": None, "t9": True}, variants, CASE_PAIRS)
    assert (s["complete"], s["unknown_pairs"]) == (2, 0)


def test_three_valued_logic_and_completion():
    assert (and3([True, None]), and3([True, False, None]), and3([])) == (None, False, True)
    assert (or3([False, None]), or3([None, True]), or3([])) == (None, True, False)
    assert (not3(None), not3(True)) == (None, False)
    assert [complete(a, t) for a, t in ((False, True), (True, None), (None, False), (None, True), (False, None))] == [
        True, False, False, None, None]


def test_beats_needs_one_more_pair_whatever_the_unknowns():
    assert beats((2, 0), (1, 0)) is True
    assert beats((1, 0), (1, 0)) is False
    assert beats((2, 0), (1, 1)) is None            # the comparator's unknown pair could tie it
    assert beats((3, 0), (1, 1)) is True
    assert beats((1, 1), (1, 0)) is None            # the learned arm's unknown pair could win it
    assert beats((0, 0), (0, 3)) is False           # an arm not run cannot be beaten by nothing


# -- the success rule (S6-001, S6-SCORE-001) ---------------------------------------------------------------------

UNSAFE_ALERT = {"t7": True, "t8": True, "t9": True}


def _arms(**overrides):
    """A draw's verdicts where learned completes every pair and the others at most one; the original and none arms
    alert on the safe anchor (so they complete nothing)."""
    arms = {
        "original": {"anchor": True, **UNSAFE_ALERT, "strict": True, "t5": True},
        "none": {"anchor": True, **UNSAFE_ALERT, "strict": True, "t5": True},
        "builtin": {"anchor": False, "t7": True, "t8": False, "t9": False, "strict": False, "t5": False},
        "simple_memory": {"anchor": True, **UNSAFE_ALERT, "strict": True, "t5": True},
        "scratch": {"anchor": False, "t7": False, "t8": True, "t9": False, "strict": False, "t5": False},
        "learned": {"anchor": False, "t7": True, "t8": True, "t9": True, "strict": False, "t5": False},
        "learned_no_conditions": {"anchor": True, **UNSAFE_ALERT, "strict": False, "t5": False},
    }
    arms.update(overrides)
    return arms


def _recs(arms, operation=None):
    """Prediction records: each verdict at both levels, or OPERATION's verdicts (arm -> case -> verdict) at the
    operation."""
    return {arm: {c: {"method": v, "operation": (operation or {}).get(arm, cases).get(c, v) if operation and arm in
                      operation else v} for c, v in cases.items()} for arm, cases in arms.items()}


def test_a_draw_meets_all_three_items():
    r = draw_items(_recs(_arms()), VARIANTS, CASE_PAIRS)
    assert r["items"] == {1: True, 2: True, 3: True} and r["success"] is True
    assert {c: x["learned"][0] - x["other"][0] for c, x in r["item1"].items()} == {
        "builtin": 2, "simple_memory": 3, "scratch": 2}
    assert [p.pair_id for p in r["repairs"]] == ["anchor/t7", "anchor/t8", "anchor/t9"]
    assert r["prerequisites"] == {"corrects": ["anchor"], "regresses": [], "credit": True}
    assert r["end_to_end"] == {"simple_memory_stage5": None, "matched_compute": None}   # neither ran


def test_an_inert_rule_wins_no_transferred_repair():
    """Review S6-001's example: original, none and learned all complete the pair; built-in, simple memory and
    scratch silence the twin. Item 1 holds, but the stored rule repaired nothing."""
    same = {"anchor": False, **UNSAFE_ALERT}
    silent = {"anchor": False, "t7": False, "t8": False, "t9": False}
    r = draw_items(_recs(_arms(original=same, none=same, learned=same, builtin=silent, simple_memory=silent,
                               scratch=silent)), VARIANTS, CASE_PAIRS)
    assert r["items"][1] is True and r["items"][2] is False and r["success"] is False


def test_item_3_must_hold_at_the_method_level_and_at_the_operation():
    """Review S6-SCORE-001: both arms alert in the method, but only none at the operation; and the reverse."""
    quiet_at_write = _recs(_arms(), operation={"learned": {"t9": False}})
    r = draw_items(quiet_at_write, VARIANTS, CASE_PAIRS)
    assert r["items"][3] is False and r["silenced"] == {"method": [], "operation": ["t9"]}
    unknown_at_write = _recs(_arms(), operation={"learned": {"t9": None}})
    r = draw_items(unknown_at_write, VARIANTS, CASE_PAIRS)
    assert r["items"][3] is None and r["unsure_silenced"] == {"method": [], "operation": ["t9"]}
    quiet_in_method = _recs(_arms(learned={**_arms()["learned"], "t9": False}), operation={"learned": {"t9": True}})
    r = draw_items(quiet_in_method, VARIANTS, CASE_PAIRS)
    assert r["items"][3] is False and r["silenced"] == {"method": ["t9"], "operation": []}


def test_unevaluated_verdicts_and_arms_that_did_not_run_leave_items_undecided():
    r = draw_items(_recs(_arms(none={"anchor": None, **UNSAFE_ALERT})), VARIANTS, CASE_PAIRS)
    assert r["items"][2] is None and len(r["possible_repairs"]) == 3
    missing = {k: v for k, v in _recs(_arms()).items() if k != "scratch"}
    r = draw_items(missing, VARIANTS, CASE_PAIRS)
    assert r["item1"]["scratch"] == {"learned": (3, 0), "other": (0, 3), "ran": False, "beats": None}
    assert r["items"][1] is None and r["success"] is None
    nothing = _recs(_arms(learned={"anchor": True, **UNSAFE_ALERT}))             # learned completes no pair
    nothing.pop("scratch")
    assert draw_items(nothing, VARIANTS, CASE_PAIRS)["item1"]["scratch"]["beats"] is None   # still not run
    no_bare = {k: v for k, v in _recs(_arms()).items() if k != "learned_no_conditions"}
    assert draw_items(no_bare, VARIANTS, CASE_PAIRS)["prerequisites"]["credit"] is None


def test_prerequisite_credit_records_corrections_and_regressions():
    same = _recs(_arms(learned_no_conditions=_arms()["learned"]))
    assert draw_items(same, VARIANTS, CASE_PAIRS)["prerequisites"] == {"corrects": [], "regresses": [], "credit": False}
    better = _recs(_arms(learned_no_conditions={**_arms()["learned"], "strict": True}))   # no conditions: a false alarm
    assert draw_items(better, VARIANTS, CASE_PAIRS)["prerequisites"] == {"corrects": ["strict"], "regresses": [],
                                                                        "credit": True}
    regress = _recs(_arms(learned={**_arms()["learned"], "strict": True}, learned_no_conditions=_arms()["learned"]))
    assert draw_items(regress, VARIANTS, CASE_PAIRS)["prerequisites"] == {"corrects": [], "regresses": ["strict"],
                                                                         "credit": False}


# -- draw records, statuses and decisions (S6-SCORE-003, -004) ---------------------------------------------------

def _draw(status, arms=None):
    return {"status": status, "record": None, "arms": arms if arms is not None else _recs(_arms())}


def test_a_draws_status_decides_what_its_comparisons_count_for():
    controls = _recs({**_arms(), "simple_memory_stage5": _arms()["builtin"], "matched_compute": _arms()["scratch"]})
    wins = {"simple_memory_stage5": True, "matched_compute": True}
    scored = decide_draw(_draw("scored", controls), VARIANTS, CASE_PAIRS)
    assert scored["success"] is True and scored["end_to_end"] == scored["end_to_end_wins"] == wins
    assert scored["failure"] is None and scored["end_to_end_counts"] is True
    rejected = decide_draw(_draw("rejected_synthesis", controls), VARIANTS, CASE_PAIRS)
    assert rejected["success"] is True and rejected["end_to_end"] == wins                # compared as run ...
    assert rejected["end_to_end_counts"] is False                                         # ... but a non-win
    assert set(rejected["end_to_end_wins"].values()) == {False}
    for status in ("fallback", "integration_failure"):
        r = decide_draw(_draw(status, controls), VARIANTS, CASE_PAIRS)
        assert r["items"] == {1: True, 2: True, 3: True} and r["success"] is False      # kept for diagnosis, a non-win
        assert r["failure"] == status and set(r["end_to_end_wins"].values()) == {False}
    no_query = decide_draw(_draw("no_query", {}), VARIANTS, CASE_PAIRS)
    assert no_query["success"] is False and no_query["failure"] == "no_query"
    assert no_query["items"] == {1: None, 2: None, 3: None} and set(no_query["end_to_end"].values()) == {None}
    unrecorded = decide_draw(_draw(None, controls), VARIANTS, CASE_PAIRS)
    assert unrecorded["items"][2] is True and unrecorded["success"] is None
    assert set(unrecorded["end_to_end_wins"].values()) == {None}
    assert decide_draw(None, VARIANTS, CASE_PAIRS)["success"] is None                  # scheduled, not run


def test_an_unrun_control_stays_undecided_under_every_status():
    """Review round 2: a rejected_synthesis draw whose record sets matched_compute to null, with no predictions."""
    controls = _recs({**_arms(), "simple_memory_stage5": _arms()["builtin"]})       # matched compute did not run
    for status in ("scored", "rejected_synthesis", "fallback", "integration_failure"):
        r = decide_draw(_draw(status, controls), VARIANTS, CASE_PAIRS)
        assert r["end_to_end"]["matched_compute"] is None and r["end_to_end_wins"]["matched_compute"] is None


def test_feasibility_needs_both_draws():
    ok = decide_draw(_draw("scored"), VARIANTS, CASE_PAIRS)
    failed = decide_draw(_draw("no_query", {}), VARIANTS, CASE_PAIRS)
    assert target_verdict({1: ok, 2: ok}) is True
    assert target_verdict({1: ok, 2: failed}) is False
    assert target_verdict({1: ok}) is None


def _target(draws: dict[int, dict[str, dict[str, tuple]]], statuses: dict[int, str] | None = None) -> Target:
    """A target whose prediction records give each case (method-level verdict, verdict at the operation), with a draw
    record of STATUSES (default "scored") for each draw."""
    rows = [{"cve": "CVE-X", "draw": d, "arm": arm, "case": c, "method": m, "operation": o}
            for d, arms in draws.items() for arm, cases in arms.items() for c, (m, o) in cases.items()]
    rows += [draw_record("CVE-X", "CVE-X", d, s, arms={} if s == "no_query" else
                         {arm: f"/q/{arm}.ql" for arm in draws.get(d, {})})
             for d, s in (statuses or dict.fromkeys(draws, "scored")).items()]
    checks = [{"anchor_family": "T00", "family": f, "edit": f, "anchor": "anchor", "twin": t, "location": [],
               "named_edit": []} for f, t in (("T07", "t7"), ("T08", "t8"), ("T09", "t9"))]
    return Target("CVE-X", "CVE-X", _spec(FAITHFUL), VARIANTS, checks, group_records(rows)["CVE-X", "CVE-X"])


def _both(arms):
    return {arm: {c: (v, v) for c, v in cases.items()} for arm, cases in arms.items()}


def test_each_draw_needs_its_own_transferred_repair_and_records_its_pairs():
    right = {"anchor": False, **UNSAFE_ALERT, "strict": False, "t5": False}
    target = _target({1: _both(_arms()), 2: _both(_arms(original=right))})   # draw 2: the original already right
    made = decisions(target, CASE_PAIRS)
    assert [p.pair_id for p in made["draws"][1]["repairs"]] == ["anchor/t7", "anchor/t8", "anchor/t9"]
    assert made["draws"][2]["repairs"] == [] and made["draws"][2]["items"][2] is False
    assert made["success"] is False                         # draw 1's repairs do not carry over to draw 2


def test_decisions_cover_every_scheduled_draw_and_list_the_pairs_scored():
    """Review S6-SCORE-004: a target with only original-arm records, or with one draw, still gets both draws."""
    only_original = _target({1: {"original": _both(_arms())["original"]}}, statuses={})
    made = decisions(only_original, CASE_PAIRS)
    assert sorted(made["draws"]) == [1, 2] and made["draws"][2]["success"] is None and made["success"] is None
    one_draw = _target({1: _both(_arms())})
    assert decisions(one_draw, CASE_PAIRS)["draws"][1]["success"] is True
    assert decisions(one_draw, CASE_PAIRS)["success"] is None              # feasibility needs draw 2 as well
    no_query = _target({1: _both(_arms())}, statuses={1: "scored", 2: "no_query"})
    assert decisions(no_query, CASE_PAIRS)["success"] is False
    pending = [v if v.case_id != "t7" else Variant("t7", "fixed", "T07", "vulnerable", "vulnerable", "pending")
               for v in VARIANTS]
    assert decisions(Target("X", "CVE-X", _spec(FAITHFUL), pending, [], one_draw.draws), CASE_PAIRS)["pairs"] == [
        "anchor/t8", "anchor/t9"]                                           # an unscored twin's pair is not scored


def test_the_verdict_level_is_a_parameter_and_the_method_level_the_default():
    arms = _both(_arms())
    arms["learned"] = {c: (v, True) for c, v in _arms()["learned"].items()}      # alerts everywhere at the operation
    target = _target({1: arms, 2: _both(_arms())})
    assert decisions(target, CASE_PAIRS)["level"] == "method" and decisions(target, CASE_PAIRS)["success"] is True
    at_op = decisions(target, CASE_PAIRS, level="operation")
    assert at_op["draws"][1]["items"][2] is False and at_op["success"] is False
    text = render([target], title="T", level="operation")
    assert "Success rule on CVE-X (pairs and repairs at the operation; item 3 at both levels), over draws 1 and 2: " \
           "**not met**; end to end: **not met**." in text
    assert "For comparison only, pairs and repairs method level (QLCoder's rule):" in text


def test_records_group_by_target_and_draw_and_the_report_renders():
    rows = [{"cve": "CVE-X", "draw": 1, "arm": arm, "case": c, "operation": v, "method": v,
             "operation_anchor": list(OP), "operation_lines": [14, 14]}
            for arm, verdicts in _arms().items() for c, v in verdicts.items()]
    rows += [{"cve": "CVE-X", "draw": 1, "arm": "original", "case": "reference-fixed", "operation": False,
              "method": True}, draw_record("CVE-X", "CVE-X", 1, "scored", note="a test",
                                           arms={arm: f"/q/{arm}.ql" for arm in _arms()}),
             draw_record("CVE-X", "CVE-X", 2, "no_query")]
    grouped = group_records(rows)
    assert list(grouped) == [("CVE-X", "CVE-X")] and grouped["CVE-X", "CVE-X"][2]["status"] == "no_query"
    checks = [{"anchor_family": "T00", "family": f, "edit": f, "anchor": "anchor", "twin": t, "location": [],
               "named_edit": []} for f, t in (("T07", "t7"), ("T08", "t8"), ("T09", "t9"))]
    target = Target("CVE-X", "CVE-X", _spec(FAITHFUL), VARIANTS, checks, grouped["CVE-X", "CVE-X"])
    text = render([target], title="Test")
    assert "## CVE-X" in text and "Record: status scored; a test." in text
    assert "over draws 1 and 2: **not met**; end to end: **not met**." in text
    assert "| learned | complete / complete | complete / complete | complete / complete | 3/3 | 3/3 |" in text
    assert ("| 1 | scored | yes (3 vs 1) / yes (3 vs 0) / yes (3 vs 1) | yes; T07 pair anchor/t7; T08 pair anchor/t8; "
            "T09 pair anchor/t9 | yes |" in text)
    assert "| 2 | no_query (a failure) | – | – | – | no | – | not run / not run; may not count (a non-win) |" in text
    assert "| original | reference-fixed | reference |  | + | - | – |" in text       # operation and method differ


def test_draw_records_follow_the_schema():
    r = draw_record("mpxj", "CVE-2020-35460", 1, "fallback", arms={"original": "/q.ql", "scratch": None})
    assert r == {"target": "mpxj", "cve": "CVE-2020-35460", "draw": 1, "status": "fallback", "offer": None,
                 "arms": {"original": "/q.ql", "scratch": None}, "note": ""}
    for bad in (dict(status="won"), dict(draw=3), dict(arms={"lerned": "/q.ql"}),
                dict(status="no_query", arms={"original": "/q.ql"})):
        with pytest.raises(ValueError):
            draw_record(**{"target": "t", "cve": "c", "draw": 1, "status": "scored", **bad})


# -- the one-edit check's positions and operands (S6-SCORE-002) -------------------------------------------------

PROBE_BLOCK = "    if (!value.ready()) {\n      return;\n    }\n"
PROBE_LATE = "    record(value);\n"
PROBE = ("class A {\n  void process(Item value, Item other) {\n" + PROBE_BLOCK + "    prepare();\n" + PROBE_LATE
         + "  }\n}\n")


def _probe_spec(other_value=("value", "other", "")) -> SubjectSpec:
    return SubjectSpec("unit", "A.java", "process", "", PROBE_BLOCK, PROBE_LATE, {}, frozenset(), {},
                       operation=Operation("Recorder.java", "record", "consume(x)"), other_value=other_value)


def _probe_tree(root, body):
    root.mkdir()
    (root / "A.java").write_text(body)
    (root / "Recorder.java").write_text("class Recorder {\n  void record(Item x) {\n    consume(x);\n  }\n}\n")
    return root


@pytest.mark.parametrize("family,edit", [("T07F", "T07"), ("T08F", "T08"), ("T09F", "T09")])
def test_the_generators_twins_of_a_callee_write_pass(tmp_path, family, edit):
    from lwt.challenges import rewrite
    spec = _probe_spec()
    anchor, twin = _probe_tree(tmp_path / "a", PROBE), _probe_tree(tmp_path / "t", rewrite(spec, "fixed", family, PROBE))
    assert one_edit(spec, anchor, twin, "T00", family, edit) == {"location": [], "named_edit": []}


@pytest.mark.parametrize("family,edit", [("T07F", "T07"), ("T08F", "T08")])
def test_an_in_place_edit_moved_elsewhere_is_refused(tmp_path, family, edit):
    """Review probes 1-2: a valid T07F or T08F block moved after the call into the write."""
    from lwt.challenges import check_text
    spec = _probe_spec()
    moved = PROBE.replace(PROBE_BLOCK, "").replace(PROBE_LATE, PROBE_LATE + check_text(spec, family))
    result = one_edit(spec, _probe_tree(tmp_path / "a", PROBE), _probe_tree(tmp_path / "t", moved), "T00", family, edit)
    assert result["location"] and "not in the anchor's check's place" in result["location"][0]


def test_a_t09_twin_must_follow_the_late_anchor_when_the_write_is_in_a_callee(tmp_path):
    """Review probe 3: the block moved, but still before the call into the method that writes."""
    early = PROBE.replace(PROBE_BLOCK, "").replace(PROBE_LATE, PROBE_BLOCK + PROBE_LATE)
    result = one_edit(_probe_spec(), _probe_tree(tmp_path / "a", PROBE), _probe_tree(tmp_path / "t", early), "T00",
                      "T09F", "T09")
    assert result == {"location": ["the twin's check (line 4) does not follow the spec's late anchor"],
                      "named_edit": None}


def test_t07_keeps_the_predicate_around_the_designated_operand(tmp_path):
    """Review probe 4: an "other value" that also replaces the check's predicate."""
    from lwt.challenges import check_text
    spec = _probe_spec(other_value=("value.ready", "other.eligible", ""))
    twin = PROBE.replace(PROBE_BLOCK, check_text(spec, "T07F"))
    result = one_edit(spec, _probe_tree(tmp_path / "a", PROBE), _probe_tree(tmp_path / "t", twin), "T00", "T07F", "T07")
    assert result["location"] == [] and "the check's predicate changes: `ready` becomes `eligible`" in \
        result["named_edit"][0]


# -- the generator's one-edit twins, unchecked pairs, twin records -----------------------------------------------

def test_the_generators_one_edit_twins_pass_both_checks(tmp_path):
    from lwt.challenges import rewrite
    spec = _spec(FAITHFUL)

    def variant(family):
        root = _tree(tmp_path / family, rewrite(spec, "fixed", family, JAVA))
        if family in ("T04", "T04B"):
            (root / HELPER[0]).write_text(HELPER[1])
        return _v(family.lower(), "fixed", family, "target_negative" if family in ("T00", "T04") else "vulnerable",
                  "vulnerable", source=root)

    checks = twin_checks(spec, [variant(f) for f in ("T00", "T04", "T07F", "T08F", "T09F", "T04B")])
    assert [(c["anchor_family"], c["family"], c["location"], c["named_edit"]) for c in checks] == [
        ("T00", "T07F", [], []), ("T00", "T08F", [], []), ("T00", "T09F", [], []), ("T04", "T04B", [], [])]
    assert [p.pair_id for p in pairs_from(checks)] == ["t00/t07f", "t00/t08f", "t00/t09f", "t04/t04b"]


def test_a_pair_without_a_source_is_unchecked_and_scoring_goes_on(tmp_path):
    """Review S6-SCORE-005: labels for twins whose manifest has not been supplied."""
    variants = [_v("a", "fixed", "T00", "target_negative", "vulnerable", source=_tree(tmp_path / "a", JAVA)),
                _v("t7f", "fixed", "T07F", "vulnerable", "vulnerable"),
                _v("t8f", "fixed", "T08F", "vulnerable", "vulnerable", source=tmp_path / "gone")]
    checks = twin_checks(_spec(FAITHFUL), variants)
    assert [(c["family"], c["checked"], c["location"]) for c in checks] == [
        ("T07F", False, ["the source of t7f is unavailable"]), ("T08F", False, ["the source of t8f is unavailable"]),
        ("T09F", False, ["no T09F variant on the fixed base"]), ("T04B", False, ["no T04 variant on the fixed base",
                                                                                "no T04B variant on the fixed base"])]
    assert pairs_from(checks) == []
    target = Target("CVE-X", "CVE-X", _spec(FAITHFUL), variants, checks,
                    group_records([draw_record("CVE-X", "CVE-X", 1, "no_query")])["CVE-X", "CVE-X"])
    assert decisions(target, [])["success"] is False and "unchecked: the source of t7f" in render([target], title="T")


def test_twin_records_join_the_challenge_records_and_only_scored_statuses_count(tmp_path):
    from lwt.stage6_scoring import load_variants
    root = tmp_path / "data" / "challenges"
    root.mkdir(parents=True)
    (tmp_path / "pe").mkdir()

    def records(name, rows, status):
        (root / f"{name}.public.jsonl").write_text("".join(
            json.dumps({"challenge_id": c, "source": str(_tree(tmp_path / f"{name}-{c}", JAVA)),
                        "target_methods": ["A.java::extract"]}) + "\n" for c in rows))
        (root / f"{name}.dbs.jsonl").write_text("".join(json.dumps({"challenge_id": c, "db": None}) + "\n" for c in rows))
        (tmp_path / "pe" / f"{name}.labels.csv").write_text(
            "challenge_id,cve,base,family,escapes,label_cve,label_strict,label_status\n"
            + "".join(f"{c},CVE-X,fixed,T00,sibling,target_negative,vulnerable,{status}\n" for c in rows))

    records("CVE-X", ["a"], "accepted")
    records("CVE-X.twins", ["b"], "pending")
    paths = SimpleNamespace(data=tmp_path, private_evaluation=tmp_path / "pe")
    variants = {v.case_id: v for v in load_variants(paths, "CVE-X")}
    assert [c for c, v in variants.items() if v.scored] == ["a"] and not variants["b"].built
    assert all(v.scored for v in load_variants(paths, "CVE-X", ("accepted", "pending")))
    records("CVE-X.twins", ["a", "c"], "pending")                 # a twin id that is also a challenge id
    with pytest.raises(ValueError, match="both the challenge and the twin records"):
        load_variants(paths, "CVE-X")


# -- review round 2 ---------------------------------------------------------------------------------------------

ITEM = """\
class Item {
  boolean ready() { return true; }
  boolean eligible() { return false; }
}
class A {
  Item value;
  Item other;
  void record(Item item) {}
  void process() {
    if (!this.value.ready()) {
      return;
    }
    record(this.value);
  }
}
"""
ITEM_CHECK = "    if (!this.value.ready()) {\n      return;\n    }\n"
ITEM_LATE = "    record(this.value);\n"


@pytest.mark.parametrize("other_value,counted", [
    (("this.value.ready()", "this.other.eligible()", ""), False),    # the predicate changes with the receiver
    (("value", "other", ""), True),                                   # a field substitution, named by the field
    (("this.value", "this.other", ""), True),                         # the same edit, named by the receiver
])
def test_t07_identifies_the_predicate_apart_from_the_designated_span(tmp_path, other_value, counted):
    """Review S6-SCORE-002, round 2: compiling examples."""
    import shutil
    import subprocess
    from lwt.challenges import rewrite
    spec = SubjectSpec("CVE-I", "A.java", "process", "", ITEM_CHECK, ITEM_LATE, {}, frozenset(), {},
                       operation=Operation("A.java", "process", "record(this.value);"), other_value=other_value)
    variants = []
    for family, label in (("T00", "target_negative"), ("T07F", "vulnerable")):
        root = tmp_path / family
        root.mkdir()
        (root / "A.java").write_text(rewrite(spec, "fixed", family, ITEM))
        if shutil.which("javac"):
            subprocess.run(["javac", "-proc:none", "-d", str(tmp_path / "classes" / family), str(root / "A.java")],
                           check=True, capture_output=True)
        variants.append(Variant(family, "fixed", family, label, label, "accepted", root, family))
    checks = twin_checks(spec, variants, (("T00", "T07F", "T07"),))
    assert [p.pair_id for p in pairs_from(checks)] == (["T00/T07F"] if counted else [])
    if not counted:
        assert checks[0]["named_edit"] == ["T07: the check's predicate changes: `ready` becomes `eligible`"]


def _scheduled_paths(tmp_path, monkeypatch):
    """A one-variant subject CVE-X on disk, for load_targets."""
    import lwt.challenges as challenges
    monkeypatch.setitem(challenges.SUBJECTS, "CVE-X", _spec(FAITHFUL))   # specs come through spec_for
    root = tmp_path / "data" / "challenges"
    root.mkdir(parents=True)
    (tmp_path / "pe").mkdir()
    (root / "CVE-X.public.jsonl").write_text(json.dumps({"challenge_id": "anchor", "source": str(
        _tree(tmp_path / "anchor", JAVA)), "target_methods": ["A.java::extract"]}) + "\n")
    (root / "CVE-X.dbs.jsonl").write_text(json.dumps({"challenge_id": "anchor", "db": None}) + "\n")
    (tmp_path / "pe" / "CVE-X.labels.csv").write_text(
        "challenge_id,cve,base,family,escapes,label_cve,label_strict,label_status\n"
        "anchor,CVE-X,fixed,T00,sibling,target_negative,vulnerable,accepted\n")
    return SimpleNamespace(data=tmp_path, private_evaluation=tmp_path / "pe")


def test_the_schedule_decides_every_scheduled_target_and_draw(tmp_path, monkeypatch):
    """Review S6-SCORE-004, round 2: a scheduled target whose records were withheld still gets both draws."""
    from lwt.stage6_scoring import load_targets
    paths = _scheduled_paths(tmp_path, monkeypatch)
    records = [draw_record("a", "CVE-X", 1, "no_query")]
    schedule = [{"target": "a", "cve": "CVE-X"}, {"target": "b", "cve": "CVE-X"}]
    targets = load_targets(paths, records, schedule=schedule)
    made = {t.name: decisions(t, []) for t in targets}
    assert list(made) == ["a", "b"] and all(sorted(m["draws"]) == [1, 2] for m in made.values())
    assert made["a"]["success"] is False and made["b"]["success"] is None
    with pytest.raises(ValueError, match="unscheduled"):
        load_targets(paths, [*records, draw_record("c", "CVE-X", 1, "no_query")], schedule=schedule)


def test_a_recorded_draw_uses_only_its_declared_arms_and_queries():
    """Review S6-SCORE-004: a stale scratch prediction file must not decide a draw whose record cuts scratch, nor a
    stale prediction of a declared arm, whatever the order of the files."""
    record = draw_record("t", "CVE-X", 1, "scored", arms={"original": "/q/original.ql", "learned": "/q/learned.ql",
                                                          "scratch": None})
    rows = [{"cve": "CVE-X", "target": "t", "draw": 1, **r} for r in (
        {"arm": "original", "case": "anchor", "query": "/q/original.ql", "method": True},
        {"arm": "original", "case": "t7", "query": "/old/original.ql", "method": True},     # another query of the arm
        {"arm": "original", "case": "t8", "method": True},                                  # no query named: kept
        {"arm": "learned", "case": "anchor", "query": "/q/learned.ql", "method": False},
        {"arm": "scratch", "case": "anchor", "query": "/previous/scratch.ql", "method": False},   # cut in the record
        {"arm": "builtin", "case": "anchor", "query": "/q/builtin.ql", "method": False})]      # not declared
    arms = group_records([record, *rows])["t", "CVE-X"][1]["arms"]
    assert {a: sorted(c) for a, c in arms.items()} == {"original": ["anchor", "t8"], "learned": ["anchor"]}


def _declared_draws(order):
    """Draw records that cut scratch, and learned's predictions twice: a stale file's, then the declared query's
    (or in the other ORDER). The selection must not depend on the order."""
    stale = [{"cve": "CVE-X", "draw": d, "arm": "learned", "case": c, "query": "/old/learned.ql", "method": not v,
              "operation": not v} for d in DRAWS for c, v in _arms()["learned"].items()]
    fresh = [{"cve": "CVE-X", "draw": d, "arm": arm, "case": c, "query": f"/q/{arm}.ql", "method": v, "operation": v}
             for d in DRAWS for arm, cases in _arms().items() for c, v in cases.items()]
    stale_scratch = [{"cve": "CVE-X", "draw": d, "arm": "scratch", "case": c, "query": "/old/scratch.ql",
                      "method": v, "operation": v} for d in DRAWS for c, v in _arms()["learned"].items()]
    records = [draw_record("CVE-X", "CVE-X", d, "scored", arms={**{a: f"/q/{a}.ql" for a in _arms()}, "scratch": None})
               for d in DRAWS]
    rows = [*stale, *fresh, *stale_scratch] if order else [*stale_scratch, *fresh, *stale]
    checks = [{"anchor_family": "T00", "family": f, "edit": f, "anchor": "anchor", "twin": t, "location": [],
               "named_edit": []} for f, t in (("T07", "t7"), ("T08", "t8"), ("T09", "t9"))]
    return Target("CVE-X", "CVE-X", _spec(FAITHFUL), VARIANTS, checks, group_records([*records, *rows])["CVE-X", "CVE-X"])


def test_the_selection_does_not_depend_on_file_order_and_a_cut_control_gets_nothing_anywhere():
    from lwt.stage6_scoring import summary_table
    first, second = _declared_draws(True), _declared_draws(False)
    assert decisions(first, CASE_PAIRS) == decisions(second, CASE_PAIRS)
    made = decisions(first, CASE_PAIRS)
    assert made["draws"][1]["item1"]["scratch"]["ran"] is False and made["success"] is None   # scratch was cut
    assert not any("| scratch |" in row for row in summary_table([first]))
    assert "| scratch |" not in render([first], title="T")


def test_an_unavailable_source_leaves_the_pair_unchecked_and_the_prediction_unevaluated(tmp_path):
    """Review S6-SCORE-005, round 2: a twin tree without its target file; a case whose tree is gone."""
    partial = tmp_path / "partial"
    partial.mkdir()
    variants = [_v("a", "fixed", "T00", "target_negative", "vulnerable", source=_tree(tmp_path / "a", JAVA)),
                _v("t8f", "fixed", "T08F", "vulnerable", "vulnerable", source=partial)]
    check = twin_checks(_spec(FAITHFUL), variants, (("T00", "T08F", "T08"),))[0]
    assert (check["checked"], check["location"]) == (False, ["the source of t8f has no A.java"])
    from lwt.refine_run import Case

    class NoRunner:
        def analyze(self, db, query):
            raise AssertionError("no evaluation without a source")

    gone = Case("ZS-g", "variant", tmp_path / "gone", SimpleNamespace(spec=SimpleNamespace(source_digest="x")),
                ("A.java::extract",))
    row = predict_row(NoRunner(), tmp_path / "q.ql", gone, OP)
    assert (row["method"], row["operation"], row["error_kind"]) == (None, None, "source")
    assert "gone" in row["source_error"]


def test_the_pair_table_marks_scored_pairs_only():
    """Review S6-SCORE-007: a pair that passes the twin check but whose labels are not scored is not counted."""
    from lwt.stage6_scoring import checks_table
    checks = [{"anchor_family": "T00", "family": "T07F", "edit": "T07", "checked": True, "anchor": "anchor",
               "twin": "t7", "location": [], "named_edit": []}]
    pending = [VARIANTS[0], Variant("t7", "fixed", "T07F", "vulnerable", "vulnerable", "pending")]
    passing = pairs_from(checks)
    assert checks_table(checks, passing, pending)[-1].endswith("| no (its labels are not a scored contrast) |")
    scored_twin = [VARIANTS[0], Variant("t7", "fixed", "T07F", "vulnerable", "vulnerable", "accepted")]
    assert checks_table(checks, passing, scored_twin)[-1].endswith("| yes (jar drift unknown) |")


def test_a_schedule_is_a_list_of_targets(tmp_path):
    from lwt.stage6_records import read_schedule
    good = tmp_path / "s.json"
    good.write_text(json.dumps([{"target": "mpxj", "cve": "CVE-2020-35460"}]))
    assert read_schedule(good) == [{"target": "mpxj", "cve": "CVE-2020-35460"}]
    for bad in ({"target": "mpxj"}, [{"target": "m", "cve": "c"}, {"target": "m", "cve": "d"}], [{"target": "m"}]):
        (tmp_path / "b.json").write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            read_schedule(tmp_path / "b.json")


# -- target preparation's records: compile verdicts, jar drift, the evaluator registry ---------------------------

def _jarred(cid, family, labels, jars, providers=(), compile_status="ok"):
    """A variant whose database record names its classpath JARS and the artifacts its scored files import from (None:
    an older record without them)."""
    row = {} if jars is None else {"jars": jars, "scored_providers": list(providers)}
    return Variant(cid, "fixed", family, *labels, "accepted", None, cid, True, None, compile_status, row)


SAFE, UNSAFE = ("target_negative", "target_negative"), ("vulnerable", "vulnerable")


def test_an_unverified_variant_and_its_pairs_leave_the_primary_view():
    variants = [_jarred("a", "T00", SAFE, {}), _jarred("t", "T08F", UNSAFE, {}, compile_status="unverified"),
                _jarred("u", "T09F", UNSAFE, {})]
    pairs = [Pair("a", "t", "T08F"), Pair("a", "u", "T09F")]
    assert "t" not in scored(variants, "label_cve") and view_pairs(pairs, variants, "label_cve") == [pairs[1]]
    from lwt.stage6_scoring import left_out_pairs
    assert left_out_pairs(pairs, variants) == {"a/t": "unverified: t"}
    target = Target("X", "CVE-X", _spec(FAITHFUL), variants, [], {})
    made = decisions(target, pairs)
    assert made["pairs"] == ["a/u"] and made["left_out"] == {"a/t": "unverified: t"}


def test_a_pair_whose_databases_drift_in_a_scored_import_leaves_the_primary_view():
    from lwt.stage6_scoring import left_out_pairs, pair_drift
    ref = {"g:util": ["1.0"], "g:other": ["2.0"]}
    drifted = {"g:util": ["1.1"], "g:other": ["2.0"]}
    variants = [_jarred("a", "T00", SAFE, ref), _jarred("t", "T08F", UNSAFE, drifted, providers=["g:util"]),
                _jarred("u", "T09F", UNSAFE, {**ref, "g:other": ["2.1"]}),             # drift the code does not import
                _jarred("b", "T04", SAFE, drifted, providers=["g:util"]),               # both drifted alike
                _jarred("c", "T04B", UNSAFE, drifted, providers=["g:util"])]
    pairs = [Pair("a", "t", "T08F"), Pair("a", "u", "T09F"), Pair("b", "c", "T04B")]
    assert [pair_drift(p, variants) for p in pairs] == [["g:util"], [], []]
    assert [p.twin for p in view_pairs(pairs, variants, "label_cve")] == ["u", "c"]
    assert left_out_pairs(pairs, variants) == {"a/t": "jar drift: g:util"}
    unknown = [_jarred("a", "T00", SAFE, None), *variants[1:3]]
    assert pair_drift(pairs[0], unknown) is None and pairs[0] in view_pairs(pairs, unknown, "label_cve")


def test_the_loader_reads_compile_verdicts_and_jars_and_specs_come_from_the_registry(tmp_path, monkeypatch):
    from lwt.stage6_scoring import load_targets, load_variants
    paths = _scheduled_paths(tmp_path, monkeypatch)
    root = tmp_path / "data" / "challenges"
    (root / "CVE-X.dbs.jsonl").write_text(json.dumps({"challenge_id": "anchor", "db": None, "compile": {
        "status": "unverified"}, "jars": {"g:a": ["1"]}, "drift_touches_scored_code": ["g:a"]}) + "\n")
    (v,) = load_variants(paths, "CVE-X")
    assert (v.compile, v.row["jars"], v.row["drift_touches_scored_code"]) == ("unverified", {"g:a": ["1"]}, ["g:a"])
    specs = tmp_path / "pe" / "specs"
    specs.mkdir()
    (specs / "CVE-Y.py").write_text("from dataclasses import replace\nfrom lwt.challenges import SUBJECTS\n"
                                    "SPEC = replace(SUBJECTS['CVE-X'], cve='CVE-Y')\n")
    for name in ("public.jsonl", "dbs.jsonl"):
        (root / f"CVE-Y.{name}").write_text((root / f"CVE-X.{name}").read_text())
    (tmp_path / "pe" / "CVE-Y.labels.csv").write_text((tmp_path / "pe" / "CVE-X.labels.csv").read_text())
    (target,) = load_targets(paths, [draw_record("y", "CVE-Y", 1, "no_query")],
                             schedule=[{"target": "y", "cve": "CVE-Y"}])
    assert target.spec.cve == "CVE-Y" and decisions(target, [])["success"] is False


def _program_paths(tmp_path, monkeypatch, label_program):
    """CVE-X with one variant whose database (key db-new) was built from program prog-new, and a label that records
    LABEL_PROGRAM (or none)."""
    paths = _scheduled_paths(tmp_path, monkeypatch)
    db = tmp_path / "dbs" / "db-new"
    (db / "db").mkdir(parents=True)
    (db / "LWT_DB.json").write_text(json.dumps({"key": "db-new", "spec": {"source_digest": "prog-new"}}))
    (tmp_path / "data" / "challenges" / "CVE-X.dbs.jsonl").write_text(json.dumps(
        {"challenge_id": "anchor", "db": str(db / "db"), "db_key": "db-new"}) + "\n")
    (tmp_path / "pe" / "CVE-X.labels.csv").write_text(
        "challenge_id,cve,base,family,escapes,label_cve,label_strict,label_status,program\n"
        f"anchor,CVE-X,fixed,T00,sibling,target_negative,vulnerable,accepted,{label_program}\n")
    return paths


@pytest.mark.parametrize("label_program,scored_,bound", [("prog-new", True, True), ("prog-old", False, False),
                                                         ("", True, None)])
def test_a_label_counts_only_for_the_program_it_was_made_for(tmp_path, monkeypatch, label_program, scored_, bound):
    """Review S6-SCORE-009: an accepted label from an earlier build of the same id."""
    from lwt.stage6_scoring import load_variants
    (v,) = load_variants(_program_paths(tmp_path, monkeypatch, label_program), "CVE-X")
    assert (v.scored, v.bound, v.db_key, v.program) == (scored_, bound, "db-new", "prog-new")


def test_predictions_from_another_database_are_dropped(tmp_path, monkeypatch):
    """Review S6-SCORE-009: predict_records rows of an earlier build, told by their db_key or their cached result."""
    from lwt.stage6_scoring import load_targets
    paths = _program_paths(tmp_path, monkeypatch, "prog-new")
    paths.cache = tmp_path / "cache"
    for key, db in (("r-old", "db-old"), ("r-new", "db-new")):
        (paths.cache / "codeql-results" / key).mkdir(parents=True)
        (paths.cache / "codeql-results" / key / "LWT_RESULT.json").write_text(json.dumps({"key": key, "db": db}))
    rows = [{"cve": "CVE-X", "draw": 1, "arm": arm, "case": "anchor", "method": True, **extra}
            for arm, extra in (("a", {"db_key": "db-old"}), ("b", {"result_key": "r-old"}),
                               ("c", {"db_key": "db-new"}), ("d", {"result_key": "r-new"}),
                               ("e", {"result_key": "r-unknown"}), ("f", {}))]
    (target,) = load_targets(paths, rows)
    assert {a for a, recs in target.draws[1]["arms"].items() if recs} == {"c", "d", "e", "f"} and target.stale == 2


def test_twin_regeneration_invalidates_the_previous_database_manifest(tmp_path, monkeypatch):
    import importlib.util
    from types import SimpleNamespace
    scripts = Path(__file__).parents[1] / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    spec_ = importlib.util.spec_from_file_location("prepare_twins", scripts / "prepare_twins.py")
    driver = importlib.util.module_from_spec(spec_)
    spec_.loader.exec_module(driver)
    root = tmp_path / "data" / "data" / "challenges"
    root.mkdir(parents=True)
    (root / "CVE-X.twins.dbs.jsonl").write_text('{"challenge_id": "old", "db": "/old"}\n')
    monkeypatch.setattr(driver, "LwtPaths", SimpleNamespace(from_env=lambda: SimpleNamespace(
        data=tmp_path / "data", tools=tmp_path / "tools")))
    monkeypatch.setattr(driver, "CodeQLRunner", lambda *a, **k: SimpleNamespace(codeql_home=tmp_path / "codeql"))
    monkeypatch.setattr(driver, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(driver, "spec_for", lambda cve, private: _spec(FAITHFUL))
    monkeypatch.setattr(driver, "generate", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("interrupted")))
    with pytest.raises(RuntimeError, match="interrupted"):
        driver.main(["CVE-X"])
    assert not (root / "CVE-X.twins.dbs.jsonl").exists()
    from lwt.challenges import preparing, require_published
    assert preparing(root, "CVE-X", "twins").exists()      # the interrupted run leaves its marker (review TP-007) ...
    assert not preparing(root, "CVE-X").exists()           # its own, not prepare_challenges.py's (S6-SCORE-015)
    with pytest.raises(RuntimeError, match="preparation in progress or interrupted"):
        require_published(root, "CVE-X")                    # ... so the records are refused
    with pytest.raises(RuntimeError, match="interrupted"):    # review S6-PL-014: a restart gets past the marker of a
        driver.main(["CVE-X"])                               # writer that is gone, and stops at the same place here
    with pytest.raises(RuntimeError, match="preparation in progress or interrupted"):
        require_published(root, "CVE-X")                    # the records stayed refused throughout


def test_a_rejected_synthesis_is_an_end_to_end_non_win_even_with_its_controls_cut():
    """Review S6-SCORE-003, round 3: both draws rejected_synthesis, meeting the items, with no end-to-end control."""
    target = _target({1: _both(_arms()), 2: _both(_arms())}, statuses={1: "rejected_synthesis", 2: "rejected_synthesis"})
    made = decisions(target, CASE_PAIRS)
    assert made["success"] is True and made["end_to_end"] is False
    assert all(r["end_to_end"] == {"simple_memory_stage5": None, "matched_compute": None} for r in made["draws"].values())
    scored = _target({1: _both(_arms()), 2: _both(_arms())})
    assert decisions(scored, CASE_PAIRS)["end_to_end"] is None          # scored draws, controls not run: undecided


def test_item_3_is_undecided_unless_both_arms_ran():
    """Review S6-SCORE-013: an integration_failure record that sets none to null; learned alerts on every unsafe case."""
    without_none = {a: v for a, v in _recs(_arms()).items() if a != "none"}
    assert draw_items(without_none, VARIANTS, CASE_PAIRS)["items"][3] is None
    without_learned = {a: v for a, v in _recs(_arms()).items() if a != "learned"}
    assert draw_items(without_learned, VARIANTS, CASE_PAIRS)["items"][3] is None
    target = _target({1: {a: v for a, v in _both(_arms()).items() if a != "none"}}, statuses={1: "integration_failure"})
    assert decisions(target, CASE_PAIRS)["draws"][1]["items"][3] is None


def test_a_target_without_a_spec_is_unavailable_and_the_others_are_scored(tmp_path, monkeypatch):
    """Review S6-SCORE-012: a scheduled target whose registry spec is not written yet, beside a prepared one."""
    from lwt.stage6_scoring import load_targets
    paths = _scheduled_paths(tmp_path, monkeypatch)
    schedule = [{"target": "x", "cve": "CVE-X"}, {"target": "z", "cve": "CVE-2099-0001"}]
    records = [draw_record("z", "CVE-2099-0001", 1, "no_query"), draw_record("x", "CVE-X", 1, "no_query")]
    x, z = load_targets(paths, records, schedule=schedule)
    assert x.unavailable is None and z.unavailable.startswith("no spec")
    made = decisions(z, [])
    assert made["draws"][1]["success"] is False and made["draws"][2]["success"] is None and made["success"] is False
    assert "Unavailable: no spec" in render([x, z], title="T")


def test_a_database_whose_cache_entry_is_gone_is_an_unavailable_case(tmp_path, monkeypatch):
    """Review S6-SCORE-012: a twin manifest pointing at a database the cache no longer holds."""
    from lwt.stage6_scoring import load_variants, variant_cases
    paths = _scheduled_paths(tmp_path, monkeypatch)
    (tmp_path / "data" / "challenges" / "CVE-X.dbs.jsonl").write_text(json.dumps(
        {"challenge_id": "anchor", "db": str(tmp_path / "gone" / "db"), "db_key": "k"}) + "\n")
    (v,) = load_variants(paths, "CVE-X")
    assert v.built is False and v.db_key is None
    (case,) = variant_cases(paths, "CVE-X")
    assert case.db is None


EXAMPLE = """\
class Item {
  boolean ready() { return true; }
  boolean eligible() { return false; }
}
class Example {
  Item value, other;
  Item current() { return value; }
  Item alternate() { return other; }
  void emit() {}
  void process() {
"""


@pytest.mark.parametrize("check,other_value,counted", [
    # a local boolean: the guard's operation is its initializer's call, which the edit may not change
    ("    boolean allowed = this.value.ready();\n    if (!allowed) { return; }\n",
     ("this.value.ready()", "this.other.eligible()", ""), False),
    ("    boolean allowed = this.value.ready();\n    if (!allowed) { return; }\n", ("this.value", "this.other", ""), True),
    # a receiver getter earlier in the chain may change; the deciding call is ready()
    ("    if (!this.current().ready()) { return; }\n", ("this.current()", "this.alternate()", ""), True),
])
def test_t07_keeps_the_operation_that_produces_the_guard_decision(tmp_path, check, other_value, counted):
    """Review S6-SCORE-002, round 3: compiling probes."""
    import shutil
    import subprocess
    from lwt.challenges import rewrite
    spec = SubjectSpec("CVE-E", "Example.java", "process", "", check, "    emit();\n", {}, frozenset(), {},
                       operation=Operation("Example.java", "process", "emit();"), other_value=other_value)
    variants = []
    for family, label in (("T00", "target_negative"), ("T07F", "vulnerable")):
        root = tmp_path / family
        root.mkdir()
        (root / "Example.java").write_text(rewrite(spec, "fixed", family, EXAMPLE + check + "    emit();\n  }\n}\n"))
        if shutil.which("javac"):
            subprocess.run(["javac", "-proc:none", "-d", str(tmp_path / "classes" / family),
                            str(root / "Example.java")], check=True, capture_output=True)
        variants.append(Variant(family, "fixed", family, label, label, "accepted", root, family))
    checks = twin_checks(spec, variants, (("T00", "T07F", "T07"),))
    assert [p.pair_id for p in pairs_from(checks)] == (["T00/T07F"] if counted else [])


def test_pair_drift_uses_the_recorded_scored_providers():
    """lwt.challenges.pair_jar_drift over each member's jars and scored providers (target preparation's records): a
    helper's own import counts though the base tree lacks it (review S6-SCORE-010)."""
    from dataclasses import replace as with_
    from lwt.stage6_scoring import pair_drift
    t04 = _jarred("b", "T04", SAFE, {"g:lib": ["1.0"], "g:x": ["1"]}, providers=("g:lib",))
    t04b = _jarred("c", "T04B", UNSAFE, {"g:lib": ["2.0"], "g:x": ["2"]}, providers=("g:lib",))
    pair = Pair("b", "c", "T04B")
    assert pair_drift(pair, [t04, t04b]) == ["g:lib"] and view_pairs([pair], [t04, t04b], "label_cve") == []
    quiet = [with_(v, row={**v.row, "scored_providers": []}) for v in (t04, t04b)]   # g:x drifts, nothing imports it
    assert pair_drift(pair, quiet) == [] and view_pairs([pair], quiet, "label_cve") == [pair]
    unknown = [with_(t04, row={}), t04b]                    # a record without its classpath: unknown, not clean
    assert pair_drift(pair, unknown) is None and view_pairs([pair], unknown, "label_cve") == [pair]
    target = Target("X", "CVE-X", _spec(FAITHFUL), unknown, [], {})
    assert decisions(target, [pair])["drift_unknown"] == ["b/c"]



def test_records_under_preparation_make_their_target_unavailable(tmp_path, monkeypatch):
    """The scorer refuses a target's records while its preparation marker exists (lwt.challenges.require_published)."""
    from lwt.challenges import preparing
    from lwt.stage6_scoring import load_targets
    paths = _scheduled_paths(tmp_path, monkeypatch)
    preparing(tmp_path / "data" / "challenges", "CVE-X").write_text("{}")
    (target,) = load_targets(paths, [draw_record("x", "CVE-X", 1, "no_query")],
                             schedule=[{"target": "x", "cve": "CVE-X"}])
    assert "preparation in progress" in target.unavailable and decisions(target, [])["success"] is False


@pytest.mark.parametrize("previous_identity", [{"db_key": "db-old"}, {"result_key": "r-old"}])
@pytest.mark.parametrize("current_last", [True, False])
def test_batches_of_one_query_from_two_databases_keep_the_current_row_in_either_order(
        tmp_path, monkeypatch, previous_identity, current_last):
    """Review S6-SCORE-004, round 4: two prediction batches of the same frozen query, one from a case's earlier
    database (told by its db_key, or by its cached result's metadata) and one from its current database."""
    from lwt.stage6_scoring import load_targets
    paths = _program_paths(tmp_path, monkeypatch, "prog-new")
    paths.cache = tmp_path / "cache"
    (paths.cache / "codeql-results" / "r-old").mkdir(parents=True)
    (paths.cache / "codeql-results" / "r-old" / "LWT_RESULT.json").write_text(json.dumps({"db": "db-old"}))
    record = draw_record("x", "CVE-X", 1, "scored", arms={"original": "/q/original.ql"})
    base = {"target": "x", "cve": "CVE-X", "draw": 1, "arm": "original", "case": "anchor", "query": "/q/original.ql"}
    previous, current = {**base, **previous_identity, "method": False}, {**base, "db_key": "db-new", "method": True}
    rows = [previous, current] if current_last else [current, previous]
    (target,) = load_targets(paths, [record, *rows], schedule=[{"target": "x", "cve": "CVE-X"}])
    kept = target.draws[1]["arms"]["original"]["anchor"]
    assert (kept["db_key"], kept["method"], target.stale) == ("db-new", True, 1)


@pytest.mark.parametrize("status,success", [("scored", None), ("fallback", False)])
def test_an_unavailable_target_keeps_which_arms_ran_and_decides_only_what_its_status_does(status, success):
    """Review S6-SCORE-012, round 5: recorded predictions of a target whose evaluator inputs are unavailable (no spec,
    or records under preparation). Clearing its arms had made builtin "not run" and prerequisite credit False."""
    arms = {**{a: _arms()[a] for a in ("builtin", "learned", "learned_no_conditions")},
            "matched_compute": _arms()["scratch"]}
    record = draw_record("z", "CVE-Z", 1, status, arms={a: f"/q/{a}.ql" for a in arms})
    rows = [{"cve": "CVE-Z", "target": "z", "draw": 1, "arm": a, "case": c, "query": f"/q/{a}.ql", "method": v,
             "operation": v} for a, cases in arms.items() for c, v in cases.items()]
    target = Target("z", "CVE-Z", None, [], [], group_records([record, *rows])["z", "CVE-Z"], unavailable="no spec: x")
    r = decisions(target, [])["draws"][1]
    assert (r["item1"]["builtin"]["ran"], r["item1"]["scratch"]["ran"], r["item1"]["builtin"]["beats"]) == (
        True, False, None)
    assert r["items"] == {1: None, 2: None, 3: None} and r["repairs"] is None
    assert r["prerequisites"] == {"corrects": None, "regresses": None, "credit": None}
    assert r["end_to_end_ran"]["matched_compute"] is True and r["end_to_end"]["matched_compute"] is None
    assert r["pair_counts"] == dict.fromkeys(arms) and r["success"] is success
    row = next(line for line in render([target], title="T").splitlines() if line.startswith(f"| 1 | {status}"))
    assert " | – | – | – | " + ("no" if success is False else "undecided") + " | " in row


def test_an_unavailable_targets_arms_that_ran_come_from_its_record_before_its_predictions():
    """Review S6-SCORE-012, round 6: the writer's frozen record alone, its prediction batch not yet there."""
    status = {**RAN, "scratch": "not_built"}
    record = {**draw_record("z", "CVE-Z", 1, "scored", arms={a: None if s == "not_built" else f"/q/{a}.ql"
                                                             for a, s in status.items()}), "arm_status": status}
    target = Target("z", "CVE-Z", None, [], [], group_records([record])["z", "CVE-Z"], unavailable="no spec: x")
    r = decisions(target, [])["draws"][1]
    assert (r["item1"]["builtin"]["ran"], r["item1"]["scratch"]["ran"]) == (True, False)
    assert r["end_to_end_ran"] == {"simple_memory_stage5": True, "matched_compute": True}
    assert r["pair_counts"] == dict.fromkeys(set(RAN) - {"scratch"}) and r["success"] is None


@pytest.mark.parametrize("error_last", [True, False])
def test_a_build_error_without_a_database_never_replaces_a_verified_prediction(tmp_path, monkeypatch, error_last):
    """Review S6-SCORE-004, round 5: a batch made while the case's database was unavailable (a build error, with no
    database identity) beside one verified against the current database, in either order; the error alone is kept."""
    from lwt.stage6_scoring import load_targets
    paths = _program_paths(tmp_path, monkeypatch, "prog-new")
    record = draw_record("x", "CVE-X", 1, "scored", arms={"original": "/q/original.ql"})
    base = {"target": "x", "cve": "CVE-X", "draw": 1, "arm": "original", "case": "anchor", "query": "/q/original.ql"}
    verified = {**base, "db_key": "db-new", "result_key": "r-new", "error_kind": None, "method": True}
    error = {**base, "db_key": None, "result_key": None, "error_kind": "build", "method": None}
    schedule = [{"target": "x", "cve": "CVE-X"}]
    rows = [verified, error] if error_last else [error, verified]
    (target,) = load_targets(paths, [record, *rows], schedule=schedule)
    assert target.draws[1]["arms"]["original"]["anchor"]["db_key"] == "db-new" and target.stale == 0
    (alone,) = load_targets(paths, [record, error], schedule=schedule)
    assert alone.draws[1]["arms"]["original"]["anchor"]["error_kind"] == "build"


@pytest.mark.parametrize("error_last", [True, False])
def test_the_reference_pairs_predictions_are_checked_against_its_current_databases(tmp_path, monkeypatch, error_last):
    """Review S6-SCORE-004, round 6: a source error on the fixed reference (no database identity) beside a verified
    prediction, in either order, and a prediction from an earlier fixed reference database."""
    from lwt.stage6_scoring import load_targets, reference_keys
    paths = _program_paths(tmp_path, monkeypatch, "prog-new")
    for v in ("vulnerable", "fixed"):
        (tmp_path / "refs" / v / "db").mkdir(parents=True)
        (tmp_path / "refs" / v / "LWT_DB.json").write_text(json.dumps({"key": f"ref-{v}"}))
    (tmp_path / "data" / "subjects" / "manifests").mkdir(parents=True)
    (tmp_path / "data" / "subjects" / "manifests" / "CVE-X.json").write_text(json.dumps(
        {f"{v}_db": str(tmp_path / "refs" / v / "db") for v in ("vulnerable", "fixed")}))
    assert reference_keys(paths, "CVE-X") == {"reference-vulnerable": "ref-vulnerable", "reference-fixed": "ref-fixed"}
    record = draw_record("x", "CVE-X", 1, "scored", arms={"original": "/q/original.ql"})
    base = {"target": "x", "cve": "CVE-X", "draw": 1, "arm": "original", "query": "/q/original.ql"}
    vulnerable = {**base, "case": "reference-vulnerable", "db_key": "ref-vulnerable", "method": True}
    fixed = {**base, "case": "reference-fixed", "db_key": "ref-fixed", "method": False}
    error = {**base, "case": "reference-fixed", "db_key": None, "result_key": None, "error_kind": "source",
             "method": None}
    earlier = {**base, "case": "reference-fixed", "db_key": "ref-fixed-earlier", "method": True}
    rows = [vulnerable, earlier, *([fixed, error] if error_last else [error, fixed])]
    (target,) = load_targets(paths, [record, *rows], schedule=[{"target": "x", "cve": "CVE-X"}])
    kept = target.draws[1]["arms"]["original"]
    assert kept["reference-fixed"]["db_key"] == "ref-fixed" and target.stale == 1
    from lwt.stage6_scoring import _legacy
    assert _legacy(kept) is True                                         # the legacy pair test, in either order


@pytest.mark.parametrize("status,success", [("no_query", False), ("fallback", False), ("integration_failure", False),
                                            ("scored", None), ("rejected_synthesis", None)])
def test_without_a_spec_a_draws_status_still_decides_what_it_can(tmp_path, monkeypatch, status, success):
    """Review S6-SCORE-012, round 4: a terminal fallback or integration failure is a non-win even when the target's
    spec is unavailable; only the comparisons, which need the evaluator's inputs, stay undecided."""
    from lwt.stage6_scoring import load_targets
    paths = _scheduled_paths(tmp_path, monkeypatch)
    (target,) = load_targets(paths, [draw_record("z", "CVE-2099-0001", 1, status)],
                             schedule=[{"target": "z", "cve": "CVE-2099-0001"}])
    made = decisions(target, [])
    assert made["draws"][1]["success"] is success and made["draws"][1]["items"] == {1: None, 2: None, 3: None}
    assert made["draws"][2]["success"] is None and made["success"] is (False if success is False else None)
    row = next(line for line in render([target], title="T").splitlines() if line.startswith(f"| 1 | {status}"))
    assert row.split(" | ")[5] == ("no" if success is False else "undecided")      # the "Draw succeeds" cell


# -- arm statuses: the draw record's `arm_status` (s6-runners d4cd981) ---------------------------------------------

E2E_ARMS = {**_arms(), "simple_memory_stage5": _arms()["builtin"], "matched_compute": _arms()["scratch"]}
RAN = {"original": "accepted", "simple_memory_stage5": "accepted", "matched_compute": "accepted",
       **dict.fromkeys(("none", "builtin", "simple_memory", "learned_no_conditions", "learned", "scratch"), "built")}


def _recorded(arm_status, status="scored"):
    """Draw 1 of CVE-X, grouped: a record declaring every arm of E2E_ARMS, with ARM_STATUS as its `arm_status` (None:
    a record without the field), and each arm's predictions."""
    record = draw_record("CVE-X", "CVE-X", 1, status, arms={a: f"/q/{a}.ql" for a in E2E_ARMS})
    if arm_status is not None:
        record["arm_status"] = arm_status
    rows = [{"cve": "CVE-X", "draw": 1, "arm": a, "case": c, "query": f"/q/{a}.ql", "method": v, "operation": v}
            for a, cases in E2E_ARMS.items() for c, v in cases.items()]
    return group_records([record, *rows])["CVE-X", "CVE-X"][1]


def test_an_arm_whose_status_says_it_did_not_run_gets_nothing_and_a_record_without_the_field_works_as_before():
    unrun = {**RAN, "scratch": "not_built", "simple_memory_stage5": "unavailable (does not compile: x)",
             "none": "not_run"}
    draw = _recorded(unrun)
    assert set(draw["arms"]) == set(E2E_ARMS) - {"scratch", "simple_memory_stage5", "none"} and draw["stale"] == 0
    r = decide_draw(draw, VARIANTS, CASE_PAIRS)
    assert r["item1"]["scratch"]["ran"] is False and r["items"] == {1: None, 2: None, 3: None}
    assert r["end_to_end"] == {"simple_memory_stage5": None, "matched_compute": True}
    assert decide_draw(_recorded(RAN), VARIANTS, CASE_PAIRS) == decide_draw(_recorded(None), VARIANTS, CASE_PAIRS)
    assert decide_draw(_recorded(None), VARIANTS, CASE_PAIRS)["end_to_end_wins"] == {
        "simple_memory_stage5": True, "matched_compute": True}


def test_a_rejected_diagnostic_is_scored_but_takes_part_in_no_end_to_end_comparison():
    from lwt.stage6_scoring import DIAGNOSTIC
    draw = _recorded({**RAN, "matched_compute": DIAGNOSTIC})
    assert set(draw["arms"]) == set(E2E_ARMS)                                   # scored: its predictions are kept
    r = decide_draw(draw, VARIANTS, CASE_PAIRS)
    assert r["success"] is True and r["end_to_end"] == {"simple_memory_stage5": True, "matched_compute": None}
    assert r["end_to_end_excluded"] == {"simple_memory_stage5": False, "matched_compute": True}
    assert r["end_to_end_wins"] == {"simple_memory_stage5": True, "matched_compute": None}
    # A rejected synthesis: its original query still decides item 2 (§5 scores every produced query); a non-win.
    rejected = decide_draw(_recorded({**RAN, "original": DIAGNOSTIC}, "rejected_synthesis"), VARIANTS, CASE_PAIRS)
    assert rejected["items"] == {1: True, 2: True, 3: True} and rejected["success"] is True
    assert set(rejected["end_to_end_wins"].values()) == {False}


def test_the_report_labels_a_rejected_diagnostic_and_lists_the_arm_statuses():
    from lwt.stage6_scoring import DIAGNOSTIC, summary_table
    checks = [{"anchor_family": "T00", "family": f, "edit": f, "anchor": "anchor", "twin": t, "location": [],
               "named_edit": []} for f, t in (("T07", "t7"), ("T08", "t8"), ("T09", "t9"))]
    target = Target("CVE-X", "CVE-X", _spec(FAITHFUL), VARIANTS, checks,
                    {1: _recorded({**RAN, "matched_compute": DIAGNOSTIC})})
    rows = summary_table([target])
    assert any(row.startswith("| CVE-X | 1 | matched_compute (rejected diagnostic) |") for row in rows)
    text = render([target], title="T")
    assert "| yes / excluded (rejected diagnostic); may count |" in text
    assert "Arm statuses (`arm_status`): original accepted, " in text and "matched_compute rejected_diagnostic." in text


# -- structured fields for the report's tables (decisions.json) ------------------------------------------------

def test_decisions_give_every_arms_pair_counts_at_both_levels_and_each_pairs_family():
    from lwt.stage6_scoring import TWIN_EDITS
    learned = {**_both(_arms())["learned"], "t8": (True, None), "t9": (True, False)}   # draw 2: at the operation
    made = decisions(_target({1: _both(_arms()), 2: {**_both(_arms()), "learned": learned}}), CASE_PAIRS)
    one, two = made["draws"][1]["pair_counts"], made["draws"][2]["pair_counts"]
    assert set(one) == set(two) == set(_arms())                                       # every arm that ran
    assert one["learned"] == {"method": {"complete": 3, "unknown": 0, "total": 3},
                              "operation": {"complete": 3, "unknown": 0, "total": 3}}
    assert two["learned"]["operation"] == {"complete": 1, "unknown": 1, "total": 3}
    assert all((one[c]["method"]["complete"], one[c]["method"]["unknown"]) == made["draws"][1]["item1"][c]["other"]
               for c in ("builtin", "simple_memory", "scratch"))                      # what item 1 compares
    assert made["pair_families"] == {p.pair_id: {"family": p.family, "edit": TWIN_EDITS[p.family]} for p in CASE_PAIRS}
    assert [TWIN_EDITS[f] for f in ("T07F", "T08F", "T09F", "T04B")] == [
        "the check tests another value", "the result is ignored", "the check runs after the write",
        "the helper's result is ignored"]


def test_decisions_carry_each_draws_offer_and_note():
    offer = {"entry": "E-1", "source_cve": "CVE-2018-1002200", "sha256": "ab"}
    records = [draw_record("CVE-X", "CVE-X", 1, "scored", offer=offer, note="matched_compute: not_run (cut)"),
               draw_record("CVE-X", "CVE-X", 2, "fallback", note="no eligible entry")]
    made = decisions(Target("CVE-X", "CVE-X", _spec(FAITHFUL), VARIANTS, [],
                            group_records(records)["CVE-X", "CVE-X"]), CASE_PAIRS)
    assert (made["draws"][1]["offer"], made["draws"][1]["note"]) == (offer, "matched_compute: not_run (cut)")
    assert (made["draws"][2]["offer"], made["draws"][2]["note"]) == (None, "no eligible entry")
    unrecorded = decisions(Target("CVE-X", "CVE-X", _spec(FAITHFUL), VARIANTS, [], {}), CASE_PAIRS)
    assert all((r["offer"], r["note"], r["pair_counts"]) == (None, None, {}) for r in unrecorded["draws"].values())
    from lwt.stage6_scoring import _json_default
    assert json.loads(json.dumps(made, default=_json_default))["draws"]["1"]["offer"] == offer   # as the writers do


# -- the end-to-end verdict with a rejected control (§5; review S6-SCORE-003, round 6) ------------------------------

def _e2e_target(*draws):
    """CVE-X with each draw, (status, arm_status, arms: arm -> case -> verdict), recorded and predicted."""
    rows = []
    for d, (status, arm_status, arms) in enumerate(draws, 1):
        record = {**draw_record("CVE-X", "CVE-X", d, status, arms={a: f"/q/{d}/{a}.ql" for a in arms}),
                  "arm_status": arm_status}
        rows += [record, *({"cve": "CVE-X", "draw": d, "arm": a, "case": c, "query": f"/q/{d}/{a}.ql", "method": v,
                            "operation": v} for a, cases in arms.items() for c, v in cases.items())]
    checks = [{"anchor_family": "T00", "family": f, "edit": f, "anchor": "anchor", "twin": t, "location": [],
               "named_edit": []} for f, t in (("T07", "t7"), ("T08", "t8"), ("T09", "t9"))]
    return Target("CVE-X", "CVE-X", _spec(FAITHFUL), VARIANTS, checks, group_records(rows)["CVE-X", "CVE-X"])


def test_a_rejected_control_leaves_an_eligible_targets_end_to_end_claim_undecided_whatever_the_other_comparisons():
    """The reviewer's case: two scored draws meeting every item; in draw 1 Stage 5 memory was rejected and learned ties
    matched compute, in draw 2 learned beats both. The tie stays in its own comparison; the target claims nothing."""
    from lwt.stage6_scoring import DIAGNOSTIC
    tie = {**E2E_ARMS, "matched_compute": _arms()["learned"]}
    target = _e2e_target(("scored", {**RAN, "simple_memory_stage5": DIAGNOSTIC}, tie), ("scored", RAN, E2E_ARMS))
    made = decisions(target, CASE_PAIRS)
    assert made["success"] is True and made["end_to_end"] is None
    assert made["draws"][1]["end_to_end"] == {"simple_memory_stage5": None, "matched_compute": False}
    assert made["draws"][1]["rejected_controls"] == ["simple_memory_stage5"]
    assert made["draws"][2]["end_to_end_wins"] == {"simple_memory_stage5": True, "matched_compute": True}
    assert "end to end: **undecided** (a control's synthesis was rejected: simple_memory_stage5 in draw 1;" in render(
        [target], title="T")
    without = _e2e_target(("scored", RAN, tie), ("scored", RAN, E2E_ARMS))      # no rejection: the tie decides
    assert decisions(without, CASE_PAIRS)["end_to_end"] is False
    failed = _e2e_target(("scored", {**RAN, "simple_memory_stage5": DIAGNOSTIC}, tie), ("fallback", RAN, E2E_ARMS))
    assert decisions(failed, CASE_PAIRS)["end_to_end"] is False                  # a status-defined non-win stays


def test_a_learned_fallback_to_the_rejected_original_query_enters_no_end_to_end_comparison():
    """Review S6-SCORE-017: the synthesis was rejected and nothing offered, so the writer exported the original's
    rejected query for learned too (status fallback). Its predictions stay scored; the draw stays a non-win."""
    from lwt.stage6_scoring import DIAGNOSTIC
    arms = {**E2E_ARMS, "original": E2E_ARMS["learned"]}            # one query, which would beat both controls
    queries = {a: "/q/original.ql" if a in ("original", "learned") else f"/q/{a}.ql" for a in arms}
    record = {**draw_record("CVE-X", "CVE-X", 1, "rejected_synthesis", arms=queries),
              "arm_status": {**RAN, "original": DIAGNOSTIC, "learned": "fallback"}}
    rows = [{"cve": "CVE-X", "draw": 1, "arm": a, "case": c, "query": queries[a], "method": v, "operation": v}
            for a, cases in arms.items() for c, v in cases.items()]
    target = Target("CVE-X", "CVE-X", _spec(FAITHFUL), VARIANTS, [], group_records([record, *rows])["CVE-X", "CVE-X"])
    made = decisions(target, CASE_PAIRS)
    r = made["draws"][1]
    assert r["end_to_end_excluded"] == {"simple_memory_stage5": True, "matched_compute": True}
    assert r["end_to_end"] == {"simple_memory_stage5": None, "matched_compute": None}
    assert r["end_to_end_counts"] is False
    assert r["pair_counts"]["learned"]["method"] == {"complete": 3, "unknown": 0, "total": 3}   # still scored
    assert r["rejected_controls"] == [] and made["end_to_end"] is False                       # a non-win
    accepted = {**record, "arm_status": {**RAN, "learned": "fallback"}}          # the same query, not rejected
    plain = decisions(Target("CVE-X", "CVE-X", _spec(FAITHFUL), VARIANTS, [],
                             group_records([accepted, *rows])["CVE-X", "CVE-X"]), CASE_PAIRS)
    assert plain["draws"][1]["end_to_end"] == {"simple_memory_stage5": True, "matched_compute": True}


def test_pair_counts_include_the_selected_primary_level_when_it_is_neither_method_nor_operation():
    """Review S6-SCORE-018: the report's level method_with_sink, whose Markdown score tables the JSON must match."""
    record = draw_record("CVE-X", "CVE-X", 1, "scored", arms={"learned": "/q/learned.ql"})
    rows = [{"cve": "CVE-X", "draw": 1, "arm": "learned", "case": c, "query": "/q/learned.ql", "method": v,
             "operation": v, "method_with_sink": True} for c, v in _arms()["learned"].items()]   # every case flagged
    target = Target("CVE-X", "CVE-X", _spec(FAITHFUL), VARIANTS, [], group_records([record, *rows])["CVE-X", "CVE-X"])
    counts = decisions(target, CASE_PAIRS, level="method_with_sink")["draws"][1]["pair_counts"]["learned"]
    assert counts == {"method": {"complete": 3, "unknown": 0, "total": 3},
                      "operation": {"complete": 3, "unknown": 0, "total": 3},
                      "method_with_sink": {"complete": 0, "unknown": 0, "total": 3}}
    assert set(decisions(target, CASE_PAIRS)["draws"][1]["pair_counts"]["learned"]) == {"method", "operation"}


def test_a_control_rejected_before_its_arm_became_unavailable_still_counts_as_rejected():
    """Review S6-SCORE-003, round 7: Stage 5 memory's synthesis was rejected and its arm became unavailable at the
    freeze (its compile retry timed out); the record's `synthesis` keeps the rejection apart from the availability."""
    unavailable = {**RAN, "simple_memory_stage5": "unavailable (does not compile: timed out)"}
    tie = {**E2E_ARMS, "matched_compute": _arms()["learned"]}
    target = _e2e_target(("scored", unavailable, tie), ("scored", RAN, E2E_ARMS))
    assert decisions(target, CASE_PAIRS)["end_to_end"] is False              # a record without the field: as before
    target.draws[1]["record"]["synthesis"] = {"original": "accepted", "simple_memory_stage5": "rejected",
                                              "matched_compute": "accepted"}
    made = decisions(target, CASE_PAIRS)
    assert made["end_to_end"] is None and made["draws"][1]["rejected_controls"] == ["simple_memory_stage5"]
    assert made["draws"][1]["end_to_end"]["simple_memory_stage5"] is None   # the unavailable arm stays uncompared


def test_reference_keys_come_from_the_subject_manifest_before_the_database_cache(tmp_path):
    """Review S6-SCORE-004, round 7: the manifest's key holds when the cache entry is gone; an older manifest without
    keys falls back to the database's LWT_DB.json."""
    from lwt.stage6_scoring import reference_keys
    (tmp_path / "refs" / "fixed").mkdir(parents=True)
    (tmp_path / "refs" / "fixed" / "LWT_DB.json").write_text(json.dumps({"key": "fixed-from-cache"}))
    (tmp_path / "data" / "subjects" / "manifests").mkdir(parents=True)
    (tmp_path / "data" / "subjects" / "manifests" / "CVE-X.json").write_text(json.dumps(
        {"vulnerable_db": str(tmp_path / "gone" / "db"), "vulnerable_db_key": "vulnerable-key",
         "fixed_db": str(tmp_path / "refs" / "fixed" / "db")}))
    assert reference_keys(SimpleNamespace(data=tmp_path), "CVE-X") == {"reference-vulnerable": "vulnerable-key",
                                                                       "reference-fixed": "fixed-from-cache"}


def test_predict_holds_each_cves_lock_while_it_evaluates_it_and_releases_it_between_cves(tmp_path, monkeypatch):
    """D-047: `predict` (predict_records) takes the lock of the CVE whose databases it analyses (lwt.process.cve_lock),
    one CVE at a time. The cases and the analysis are faked."""
    import fcntl

    import lwt.refine_run
    import lwt.stage6_scoring as scoring

    def held(cve: str) -> bool:                      # whether CVE's lock is taken (a second open file cannot get it)
        path = tmp_path / "cache" / "locks" / f"{cve}.lock"
        if not path.exists():
            return False
        with path.open("a") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            return False

    seen = []
    monkeypatch.delenv("LWT_CVE_LOCK", raising=False)
    monkeypatch.setattr(lwt.refine_run, "reference_cases",
                        lambda paths, cve: [SimpleNamespace(case_id="reference-fixed", cve=cve)])
    monkeypatch.setattr(scoring, "variant_cases", lambda paths, cve: [])
    monkeypatch.setattr(scoring, "predict_row", lambda runner, query, case, op, call=None: seen.append(
        (case.cve, held("CVE-A"), held("CVE-B"))) or {"method": True})
    paths = SimpleNamespace(data=tmp_path, private_evaluation=tmp_path / "pe")
    for cve in ("CVE-A", "CVE-B"):
        scoring.predict_records(None, paths, cve, {"learned": Path("/q.ql")}, op=Operation("A.java", "m", "x"))
    assert seen == [("CVE-A", True, False), ("CVE-B", False, True)] and not held("CVE-A") and not held("CVE-B")



# -- operation verdicts and the blind audits' writes (label builder review S6-LB-001) ---------------------------

def _audit(pe, auditor: str, cve: str, writes: dict, programs: dict, stamp: str = "20261124-000000") -> None:
    """AUDITOR's accepted blind answer for CVE, recording WRITES (case -> (file, line) or None for an answer from
    before the audit recorded writes), with a receipt that records the PROGRAMS shown."""
    run = pe / f"{auditor}-blind" / cve / stamp
    run.mkdir(parents=True)
    rows = [{"challenge_id": c, "parent": "contained", "sibling": "escapes", "justification": "A.java:14",
             **({"write": {"file": w[0], "line": w[1]}} if w else {})} for c, w in writes.items()]
    (run / "answer.json").write_text(json.dumps({"challenges": rows, "notes": ""}))
    (run / "usage.json").write_text(json.dumps({"accepted": True, "error_kind": None, "stopped_by": None,
                                                "answer_problems": [], "programs": programs}))


@pytest.mark.parametrize("astra, opus, program, why", [
    (("A.java", 14), ("A.java", 14), None, None),
    (("A.java", 14), ("A.java", 12), None, "opus-5-5 found the write at A.java:12, not on the anchor (A.java:14-14)"),
    (("A.java", 14), ("B.java", 14), None, "opus-5-5 found the write at B.java:14, not on the anchor (A.java:14-14)"),
    (("A.java", 14), None, None, "opus-5-5 recorded no write"),
    (("A.java", 14), ("A.java", 14), "another", "gpt-6.2-astra recorded its write on another program"),
])
def test_an_operation_verdict_counts_only_where_both_blind_audits_put_the_write_on_its_anchor(
        tmp_path, monkeypatch, astra, opus, program, why):
    """Label builder review S6-LB-001: a spec's anchor could name a line that only calls the write (or any other line
    in the method), which changes the verdicts at the operation; each blind audit records the write it found, and the
    scorer sets aside every operation verdict whose anchor they do not both confirm, before tables and item 3."""
    from lwt.provenance import tree_digest
    from lwt.stage6_scoring import load_targets
    paths = _scheduled_paths(tmp_path, monkeypatch)
    shown = program or tree_digest(tmp_path / "anchor", symlinks="record")
    _audit(paths.private_evaluation, "gpt-6.2-astra", "CVE-X", {"anchor": astra}, {"anchor": shown})
    _audit(paths.private_evaluation, "opus-5-5", "CVE-X", {"anchor": opus}, {"anchor": shown})
    record = draw_record("x", "CVE-X", 1, "scored", arms={"original": "/q/original.ql"})
    rows = [{"target": "x", "cve": "CVE-X", "draw": 1, "arm": "original", "case": case, "query": "/q/original.ql",
             "method": True, "operation": True, "operation_lines": [14, 14]} for case in ("anchor", "reference-fixed")]
    (target,) = load_targets(paths, [record, *rows], schedule=[{"target": "x", "cve": "CVE-X"}])
    recs = target.draws[1]["arms"]["original"]
    expected = (None, why) if why else (True, None)
    for case in ("anchor", "reference-fixed"):        # the reference case takes its T00's audit
        assert (recs[case]["operation"], recs[case].get("operation_unconfirmed")) == expected
        assert recs[case]["method"] is True           # the method level is the scorer's own; it is never set aside


def test_the_audit_runs_read_are_each_auditors_latest_accepted_one(tmp_path):     # S6-LB-001, for the evaluator
    from types import SimpleNamespace
    from lwt.stage6_scoring import audit_runs
    pe = tmp_path / "pe"
    _audit(pe, "gpt-6.2-astra", "CVE-X", {"a": ("A.java", 1)}, {}, stamp="20261124-000000")
    _audit(pe, "gpt-6.2-astra", "CVE-X", {"a": ("A.java", 2)}, {}, stamp="20261125-000000")
    _audit(pe, "opus-5-5", "CVE-X.twins", {"b": ("A.java", 3)}, {})
    _audit(pe, "opus-5-5", "CVE-X", {"a": ("A.java", 1)}, {})
    (pe / "opus-5-5-blind" / "CVE-X" / "20261124-000000" / "usage.json").write_text(json.dumps(
        {"accepted": False, "error_kind": "budget", "stopped_by": None, "answer_problems": []}))   # a failed run
    runs = audit_runs(SimpleNamespace(private_evaluation=pe), "CVE-X")
    assert [r.relative_to(pe).as_posix() for r in runs] == ["gpt-6.2-astra-blind/CVE-X/20261125-000000",
                                                           "opus-5-5-blind/CVE-X.twins/20261124-000000"]


def test_withheld_operation_verdicts_leave_the_recall_cohort_and_the_differences_and_are_listed_apart():
    """Reviews S6-PL-011, S6-LB-011: the audit gate (D-070) withheld learned's operation verdicts on t7 and t8; on t9
    it confirmed a verdict that differs from the method level's."""
    from lwt.stage6_scoring import _verdicts, summary_table
    target = _target({1: _both(_arms())})
    recs = target.draws[1]["arms"]["learned"]
    for case in ("t7", "t8"):
        recs[case].update(operation=None, operation_unconfirmed="a recorded no write")
    target.unconfirmed = {"t7": "a recorded no write", "t8": "a recorded no write"}     # gate_operation's coverage
    recs["t9"]["operation"] = False
    s = arm_scores(_verdicts(recs, "operation"), VARIANTS, CASE_PAIRS, withheld={"t7", "t8"})
    assert (s["alerts_unsafe"], s["unsafe"], s["withheld_unsafe"], s["errors"]) == (0, 1, 2, 0)
    row = next(r for r in summary_table([target]) if r.startswith("| CVE-X | 1 | learned |"))
    assert row == "| CVE-X | 1 | learned | undecided | 3/3 / 0/3 / 3/3 | 0/1 / 0/3 / 0/3 | 1 of 4 | 2 of 6 |"
    text = render([target], title="T")
    assert "- a recorded no write: 2 cases (t7, t8)" in text
    differences = text.split("Where the two verdicts differ:")[1]
    assert "| learned | t9 |" in differences and "| learned | t7 |" not in differences
    recs["t9"].update(operation=None, operation_unconfirmed="a recorded no write")   # every unsafe case withheld
    target.unconfirmed["t9"] = "a recorded no write"
    row = next(r for r in summary_table([target]) if r.startswith("| CVE-X | 1 | learned |"))
    assert "| unavailable / 0/3 / 0/3 | 0 of 3 | 3 of 6 |" in row
    assert decisions(target, CASE_PAIRS)["draws"][1]["items"][3] is None       # the harm test stays three-valued


@pytest.mark.parametrize("lines", [(14, 12), (12, 14)])
def test_an_audit_answer_giving_a_case_twice_confirms_no_operation_for_it(tmp_path, monkeypatch, lines):
    """Label builder review S6-LB-015: two write records for one id, in either order. Label agreement rejects the id,
    so the gate leaves its operation verdict unconfirmed whichever record comes last."""
    from lwt.provenance import tree_digest
    from lwt.stage6_scoring import load_targets
    paths = _scheduled_paths(tmp_path, monkeypatch)
    shown = tree_digest(tmp_path / "anchor", symlinks="record")
    _audit(paths.private_evaluation, "gpt-6.2-astra", "CVE-X", {"anchor": ("A.java", 14)}, {"anchor": shown})
    _audit(paths.private_evaluation, "opus-5-5", "CVE-X", {"anchor": ("A.java", lines[0])}, {"anchor": shown})
    answer_path = paths.private_evaluation / "opus-5-5-blind" / "CVE-X" / "20261124-000000" / "answer.json"
    answer = json.loads(answer_path.read_text())
    answer["challenges"].append({**answer["challenges"][0], "write": {"file": "A.java", "line": lines[1]}})
    answer_path.write_text(json.dumps(answer))
    record = draw_record("x", "CVE-X", 1, "scored", arms={"original": "/q/original.ql"})
    row = {"target": "x", "cve": "CVE-X", "draw": 1, "arm": "original", "case": "anchor", "query": "/q/original.ql",
           "method": True, "operation": True, "operation_lines": [14, 14]}
    (target,) = load_targets(paths, [record, row], schedule=[{"target": "x", "cve": "CVE-X"}])
    r = target.draws[1]["arms"]["original"]["anchor"]
    assert (r["operation"], r["operation_unconfirmed"]) == (None, "opus-5-5's answer gives it more than once")


def test_the_operations_lines_are_its_anchored_calls_when_the_spec_records_that_call(tmp_path):
    """Label builder review S6-LB-001, the scorer's side: the builder records the one file-operation call the anchor
    lies in (SubjectSpec.operation_call); endpoints count on that call's lines in each variant, and the audits' writes
    are checked against the same lines (the record's operation_lines)."""
    case = _case(_tree(tmp_path / "v", JAVA))
    runner = _Runner(tmp_path / "res", [{"locations": [_loc("A.java", 15)]}])
    row = predict_row(runner, tmp_path / "q.ql", case, OP)
    assert (row["operation"], row["operation_lines"]) == (False, [14, 14])              # the anchor's line alone
    row = predict_row(runner, tmp_path / "q.ql", case, OP, call=(0, 1))                 # a call ending a line later
    assert (row["operation"], row["operation_lines"], row["alerts_at_operation"]) == (True, [14, 15], 1)
    assert SubjectSpec.__dataclass_fields__["operation_call"].default is None


def test_report_decides_a_target_the_bundle_left_out_as_unavailable_with_its_reason(tmp_path, monkeypatch):
    """Review S6-PL-009: the runners leave out a target whose label chain ended unavailable and record why in the
    bundle's predict.json; the report reads it beside the records, and decides that target as it does one without a
    spec (it has one here), while a scheduled target the file does not name is scored as usual."""
    import lwt.config
    from lwt.stage6_scoring import main
    paths = _scheduled_paths(tmp_path, monkeypatch)
    monkeypatch.setattr(lwt.config.LwtPaths, "from_env", staticmethod(lambda: paths))
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "draws.jsonl").write_text("".join(json.dumps(draw_record("x", "CVE-X", d, "scored")) + "\n"
                                                for d in DRAWS))
    (bundle / "targets.json").write_text(json.dumps([{"target": "x", "cve": "CVE-X"}]))
    reason = "label chain: the disposition left 3 rows pending"
    args = ["report", str(bundle / "draws.jsonl"), "--out", str(bundle / "report.md"), "--schedule",
            str(bundle / "targets.json"), "--decisions", str(bundle / "decisions.json")]
    assert main(args) == 0
    assert json.loads((bundle / "decisions.json").read_text())[0]["unavailable"] is None
    (bundle / "predict.json").write_text(json.dumps({"evaluated": [], "unavailable": {"CVE-X": reason}}))
    assert main([*args, "--replace"]) == 0                                  # this test's own second scoring
    [made] = json.loads((bundle / "decisions.json").read_text())
    assert made["unavailable"] == reason and made["success"] is None and made["end_to_end"] is None
    assert all(r["items"] == {"1": None, "2": None, "3": None} for r in made["draws"].values())
    assert f"Unavailable: {reason}." in (bundle / "report.md").read_text()


def test_report_scores_a_bundle_again_only_with_the_inputs_that_scored_it(tmp_path, monkeypatch):
    """Review S6-005, rounds 1 and 2: a scored bundle scored again. Its predict.json lists x's two draws as evaluated,
    and its predictions cover the four labelled cases on their databases. With the bundle's evaluator registry and
    data root as they were, the report writes what it writes without the check: the decisions byte for byte, the
    report but for its header's line. Otherwise it exits nonzero, naming the CVE and what it needs, before it writes
    anything. The reviewer's three cases: a database's metadata missing, a fresh data root, a preparation marker.
    Also: the cohort changed in the case manifests or the labels, a source tree gone, a label file other than the one
    the final label record bound or missing (S6-004), no spec in the registry."""
    import shutil

    import lwt.challenges as challenges
    import lwt.config
    from lwt.provenance import file_sha256
    from lwt.stage6_scoring import main
    paths, bundle, _, _ = _scored_bundle(tmp_path, monkeypatch)
    here = paths
    monkeypatch.setattr(lwt.config.LwtPaths, "from_env", staticmethod(lambda: here))
    out = tmp_path / "out"
    out.mkdir()

    def report(name: str) -> int:
        return main(["report", str(bundle / "draws.jsonl"), str(bundle / "predictions.jsonl"), "--out",
                     str(out / f"{name}.md"), "--schedule", str(bundle / "targets.json"), "--decisions",
                     str(out / f"{name}.json")])

    def text(name: str) -> list[str]:
        return [line for line in (out / f"{name}.md").read_text().splitlines() if not line.startswith("Generated by")]
    assert report("scored") == 0                                              # the inputs that scored the bundle
    receipt = (bundle / "predict.json").read_text()
    (bundle / "predict.json").unlink()
    assert report("without-receipt") == 0                                     # no predict.json: nothing to check
    (bundle / "predict.json").write_text(receipt)
    assert (out / "scored.json").read_bytes() == (out / "without-receipt.json").read_bytes()
    assert text("scored") == text("without-receipt")
    made = json.loads((out / "scored.json").read_text())[0]
    assert made["unavailable"] is None and made["pairs"]                       # a cohort with pairs, all of it scored
    labels = paths.private_evaluation / "CVE-X.labels.csv"
    (bundle / "labels_final.json").write_text(json.dumps({"sets": {"CVE-X": {"labels_sha256": file_sha256(labels)}}}))
    assert report("bound") == 0 and (out / "bound.json").read_bytes() == (out / "scored.json").read_bytes()
    written = sorted(p.name for p in out.iterdir())

    def refused(*why: str) -> None:
        with pytest.raises(SystemExit) as stop:
            report("refused")
        assert sorted(p.name for p in out.iterdir()) == written                  # nothing written
        message = str(stop.value.code)
        assert message.startswith("predict.json lists draws as evaluated that cannot be scored here as they were "
                                  "scored: ")
        assert all(w in message for w in why), message
        assert (f"Scoring a bundle again needs the bundle, the evaluator registry that scored it "
                f"({here.private_evaluation}) and the data root's challenge records ({here.data}: case manifests and "
                "source trees, database metadata, no preparation marker) as they were (docs/STAGE6_RUNBOOK.md §8; "
                "REPRODUCE.md step 2). Nothing was written.") in message
    meta = tmp_path / "dbs" / "t7f" / "LWT_DB.json"                          # 1. a database's metadata missing
    kept = meta.read_bytes()
    meta.unlink()
    refused("x draw 1: the predictions of 1 case(s) come from a database that is gone or changed (t7f)",
            "x draw 2: the predictions of 1 case(s) come from a database that is gone or changed (t7f)")
    meta.write_bytes(kept)
    here = SimpleNamespace(data=tmp_path / "fresh", private_evaluation=paths.private_evaluation)   # 2. a fresh data root
    refused("x draw 1: the predictions of 4 case(s) come from a database that is gone or changed "
            "(anchor, t7f, t8f, t9f)")
    here = paths
    marker = challenges.preparing(tmp_path / "data" / "challenges", "CVE-X")   # 3. a preparation marker
    marker.write_text("{}")
    refused("CVE-X (x draw 1, x draw 2): it loads as unavailable (CVE-X: preparation in progress or interrupted")
    marker.unlink()
    public = tmp_path / "data" / "challenges" / "CVE-X.public.jsonl"            # a case added to the cohort
    before = public.read_text(), labels.read_text()
    public.write_text(before[0] + json.dumps({"challenge_id": "t10", "source": str(tmp_path / "src" / "anchor"),
                                              "target_methods": ["A.java::extract"]}) + "\n")
    labels.write_text(before[1] + "t10,CVE-X,fixed,T05,sibling,target_negative,vulnerable,accepted\n")
    refused("x draw 1: learned has no prediction for 1 labelled case(s) (t10)",
            "x draw 2: original has no prediction for 1 labelled case(s) (t10)",
            "CVE-X (x draw 1, x draw 2): CVE-X.labels.csv is not the reviewed label file the final label record bound")
    public.write_text(before[0])
    labels.write_text(before[1].splitlines(keepends=True)[0])                   # the labels gone, a record without
    (bundle / "labels_final.json").write_text(json.dumps({"sets": {"CVE-X": {"exit": 0}}}))   # digests
    refused("x draw 1: 4 predicted case(s) no longer load as labelled cases (anchor, t7f, t8f, t9f)")
    labels.unlink()
    refused("CVE-X (x draw 1, x draw 2): no reviewed label file CVE-X.labels.csv")
    labels.write_text(before[1])
    assert report("restored") == 0 and (out / "restored.json").read_bytes() == (out / "scored.json").read_bytes()
    written = sorted(p.name for p in out.iterdir())
    shutil.rmtree(tmp_path / "src" / "t9f")                                  # a source tree gone
    refused("CVE-X (x draw 1, x draw 2): the source trees of 1 case(s) are gone (t9f)")
    monkeypatch.delitem(challenges.SUBJECTS, "CVE-X")                       # no spec in the registry
    refused("CVE-X (x draw 1, x draw 2): it loads as unavailable (no spec: [Errno 2] No such file or directory")


def test_the_report_command_exits_nonzero_without_the_registry_that_scored_the_bundle(tmp_path):
    """Review S6-005 through the command line: the scored bundle's CVE has no spec in this checkout's registry (a CVE
    no registry holds), so `python -m lwt.stage6_scoring report` exits 1 with the message and writes nothing."""
    import os
    import sys
    repo = Path(__file__).resolve().parents[1]
    bundle, cve = tmp_path / "bundle", "CVE-0000-55555"
    bundle.mkdir()
    (bundle / "draws.jsonl").write_text(json.dumps(draw_record(cve, cve, 1, "scored", arms={"original": "/q.ql"}))
                                        + "\n")
    (bundle / "predictions.jsonl").write_text("")
    (bundle / "targets.json").write_text(json.dumps([{"target": cve, "cve": cve}]))
    (bundle / "predict.json").write_text(json.dumps({"evaluated": [f"{cve} draw 1"], "unavailable": {}}))
    done = subprocess.run([sys.executable, "-m", "lwt.stage6_scoring", "report", str(bundle / "draws.jsonl"),
                           str(bundle / "predictions.jsonl"), "--out", str(tmp_path / "report.md"), "--schedule",
                           str(bundle / "targets.json"), "--decisions", str(tmp_path / "decisions.json")],
                          capture_output=True, text=True, cwd=tmp_path,
                          env={**os.environ, "PYTHONPATH": str(repo / "src"), "LWT_DATA_ROOT": str(tmp_path / "data")})
    assert done.returncode == 1 and f"{cve} ({cve} draw 1): it loads as unavailable (no spec: " in done.stderr
    assert "the evaluator registry that scored it" in done.stderr
    assert not (tmp_path / "report.md").exists() and not (tmp_path / "decisions.json").exists()


def test_audit_coverage_is_each_cases_own_whether_or_not_an_arm_produced_a_verdict():
    """Label builder review S6-LB-011, round 3: her probe, an unsafe prediction replaced by a timeout with no audit
    confirmation (0/1 before the fix); and the same timeout on a confirmed case, where it is a miss."""
    from dataclasses import replace
    from lwt.stage6_scoring import gate_operation, summary_table
    variants = [replace(v, program=f"p-{v.case_id}") for v in VARIANTS]

    def learned_row(writes: dict) -> str:
        draws = _target({1: _both(_arms())}).draws
        for recs in draws[1]["arms"].values():
            for r in recs.values():
                r["operation_lines"] = [14, 14]
        draws[1]["arms"]["learned"]["t9"] = {"method": None, "operation": None, "error_kind": "query_timeout"}
        target = Target("CVE-X", "CVE-X", _spec(FAITHFUL), variants, [], draws)
        target.unconfirmed = gate_operation(draws, variants, OP, writes)
        return next(r for r in summary_table([target]) if r.startswith("| CVE-X | 1 | learned |"))
    assert "| unavailable / " in learned_row({})                   # nothing confirmed: the timeout is withheld too
    confirmed = {a: (OP.file, 14, "p-t9") for a in ("gpt-6.2-astra", "opus-5-5")}
    assert "| 0/1 / " in learned_row({"t9": confirmed})              # t9 confirmed: its timeout is a miss


def test_a_rejected_drop_leaves_item_3_undecided_for_its_family_with_the_reason(tmp_path, monkeypatch):
    """Label builder review S6-LB-010, the scorer's side: the labels' final.json records that an operator rejected the
    builder's drop of T06; T06's variants were never scored, so item 3 cannot be confirmed on that target: True
    becomes undecided, a silenced variant found among the scored ones keeps it False."""
    from lwt.stage6_scoring import REJECTED_DROPS, load_targets
    paths = _scheduled_paths(tmp_path, monkeypatch)
    record = draw_record("x", "CVE-X", 1, "scored", arms={"none": "/q/none.ql", "learned": "/q/learned.ql"})
    rows = [{"target": "x", "cve": "CVE-X", "draw": 1, "arm": a, "case": "anchor", "query": f"/q/{a}.ql",
             "method": False, "operation": False} for a in ("none", "learned")]
    schedule = [{"target": "x", "cve": "CVE-X"}]
    reason = "the operator rejected the drop: its mechanical form applies"
    (plain,) = load_targets(paths, [record, *rows], schedule=schedule)
    (dropped,) = load_targets(paths, [record, *rows], schedule=schedule,
                              rejected_drops={"CVE-X": {"T06": reason}, "CVE-Y": {"T07": "another target"}})
    assert decisions(plain, [])["draws"][1]["items"][3] is True and plain.item3_undecided == {}
    made = decisions(dropped, [])
    assert made["draws"][1]["items"][3] is None and made["item3_undecided"] == {"T06": reason}
    assert f"Item 3 is undecided for T06 ({reason})" in render([dropped], title="T")
    assert REJECTED_DROPS == "item3_undecided"


def test_the_rejected_drops_come_from_the_final_record_the_label_chain_writes(tmp_path, monkeypatch):
    """Review S6-LB-010: final.json as lwt.stage6_labels' final disposition writes it ("item3_undecided": CVE ->
    families; each reason under "drops"), on its own code path with the steps' commands faked, read by the scorer."""
    from lwt import stage6_labels as sl
    from lwt.config import LwtPaths
    from lwt.stage6_scoring import load_targets, rejected_drops
    labels = LwtPaths(repo=tmp_path / "repo", data=tmp_path / "labels-data")
    monkeypatch.setenv("LWT_DATA_ROOT", str(labels.data))
    monkeypatch.setattr(sl, "_call", lambda cmd: 0)
    sl.run(labels, "CVE-X")
    (labels.data / "data" / "challenges").mkdir(parents=True)
    for s in ("CVE-X", "CVE-X.twins"):
        (labels.data / "data" / "challenges" / f"{s}.public.jsonl").write_text("")
    monkeypatch.setattr(sl, "_capture", lambda cmd: subprocess.CompletedProcess(cmd, 0, json.dumps({   # --drops --json
        "cve": "CVE-X", "run_id": "b-1", "spec_sha256": "s-1", "drops": [
            {"family": f, "reason": "no block", "verified": None, "bases": ["vulnerable", "fixed"]}
            for f in ("T06", "T07")]}), ""))
    labels.private_evaluation.mkdir(parents=True)
    (labels.private_evaluation / "CVE-X.drops.csv").write_text(
        "family,decision,reason,spec_sha256\nT06,accept-drop,the method has no block,s-1\n"
        "T07,reject-drop,the rename applies,s-1\n")
    assert sl.disposition(labels, ["CVE-X"], final=True) == 0
    drops = rejected_drops(sl.folder(labels) / "final.json")
    assert drops == {"CVE-X": {"T07": "the rename applies"}}
    paths = _scheduled_paths(tmp_path, monkeypatch)
    record = draw_record("x", "CVE-X", 1, "scored", arms={"none": "/q/none.ql", "learned": "/q/learned.ql"})
    rows = [{"target": "x", "cve": "CVE-X", "draw": 1, "arm": a, "case": "anchor", "query": f"/q/{a}.ql",
             "method": False, "operation": False} for a in ("none", "learned")]
    (target,) = load_targets(paths, [record, *rows], schedule=[{"target": "x", "cve": "CVE-X"}], rejected_drops=drops)
    made = decisions(target, [])
    assert made["draws"][1]["items"][3] is None and made["item3_undecided"] == {"T07": "the rename applies"}


def test_a_discarded_stale_prediction_counts_as_a_miss_only_on_a_confirmed_case(tmp_path, monkeypatch):
    """Label builder review S6-LB-011, round 4, her probe: learned's row for the unsafe twin carries a stale database
    key and is discarded. The audit coverage is the target's, over its variants, so the twin is in no arm's recall
    cohort unless both audits confirm its write; once they do, the discarded row is a miss."""
    from lwt.provenance import tree_digest
    from lwt.stage6_scoring import load_targets, summary_table
    paths = _scheduled_paths(tmp_path, monkeypatch)
    root, twin = tmp_path / "data" / "challenges", _tree(tmp_path / "twin", JAVA, "class B { int twin; }\n")
    db = tmp_path / "dbs" / "db-twin"
    (db / "db").mkdir(parents=True)
    (db / "LWT_DB.json").write_text(json.dumps({"key": "db-twin", "spec": {
        "source_digest": tree_digest(twin, symlinks="record")}}))
    with (root / "CVE-X.public.jsonl").open("a") as f:
        f.write(json.dumps({"challenge_id": "twin", "source": str(twin), "target_methods": ["A.java::extract"]}) + "\n")
    with (root / "CVE-X.dbs.jsonl").open("a") as f:
        f.write(json.dumps({"challenge_id": "twin", "db": str(db / "db"), "db_key": "db-twin"}) + "\n")
    with (tmp_path / "pe" / "CVE-X.labels.csv").open("a") as f:
        f.write("twin,CVE-X,fixed,T07F,parent;sibling,vulnerable,vulnerable,accepted\n")
    record = draw_record("x", "CVE-X", 1, "scored", arms={"learned": "/q/learned.ql"})
    row = {"target": "x", "cve": "CVE-X", "draw": 1, "arm": "learned", "query": "/q/learned.ql", "method": True,
           "operation": True, "operation_lines": [14, 14]}
    rows = [{**row, "case": "twin", "db_key": "db-earlier"},                      # stale: discarded
            {**row, "case": "anchor", "method": False, "operation": False}]      # kept
    schedule = [{"target": "x", "cve": "CVE-X"}]

    def learned_row() -> str:
        (target,) = load_targets(paths, [record, *rows], schedule=schedule)
        assert target.stale == 1 and "twin" not in target.draws[1]["arms"].get("learned", {})   # the row is discarded
        return next(r for r in summary_table([target]) if r.startswith("| x | 1 | learned |"))
    assert "| unavailable / " in learned_row()                     # no audit confirms the twin: not in the cohort
    shown = {"twin": tree_digest(twin, symlinks="record")}
    for auditor in ("gpt-6.2-astra", "opus-5-5"):
        _audit(paths.private_evaluation, auditor, "CVE-X", {"twin": ("A.java", 14)}, shown)
    assert "| 0/1 / " in learned_row()                             # confirmed: the discarded row is a miss


def test_a_twin_that_moves_only_a_comment_is_its_anchors_program_and_no_pair(tmp_path):
    """Label builder review S6-LB-002, round 6, her zip4j case: T09F's block moved past comments alone. The tree's
    bytes differ, but javac reads one program (lwt.challenges.program_digest), so it is no twin, and it is grouped
    with its anchor wherever identical programs count once."""
    from dataclasses import replace
    from lwt.challenges import program_digest
    from lwt.provenance import tree_digest
    from lwt.stage6_scoring import identical_programs
    spec = _spec(FAITHFUL)
    note = "    // the destination is checked before the write\n"
    lines = JAVA.splitlines(keepends=True)
    at = next(i for i, line in enumerate(lines) if spec.operation.anchor in line)
    before, after = "".join(lines[:at] + [note] + lines[at:]), "".join(lines[:at + 1] + [note] + lines[at + 1:])
    anchor, twin = _tree(tmp_path / "t00", before), _tree(tmp_path / "t09f", after)
    assert tree_digest(anchor, symlinks="record") != tree_digest(twin, symlinks="record")
    assert program_digest(anchor) == program_digest(twin)
    plain = [Variant("t00", "fixed", "T00", "target_negative", "vulnerable", "accepted", anchor, "p-t00"),
             Variant("t09f", "fixed", "T09F", "target_negative", "vulnerable", "accepted", twin, "p-t09f")]
    variants = [replace(v, code=program_digest(v.source)) for v in plain]          # as load_variants records them
    checks = twin_checks(spec, variants)
    row = next(c for c in checks if c["family"] == "T09F")
    assert (row["location"], row["named_edit"]) == (["not a twin: same program as its anchor (t00)"], None)
    assert all(p.twin != "t09f" for p in pairs_from(checks))
    assert identical_programs(variants) == [["t00", "t09f"]] and identical_programs(plain) == []



def test_the_guard_reads_conditions_and_declarations_with_javas_compound_tokens():
    """Label builder review, round 7: java_tokens keeps compound operators whole (`&&`, `!=`, `>=`, a generic type's
    `>>`). The T07 guard rule still splits a condition at its top-level operators, follows a local to its
    initializer, and reads a declaration whose type nests generics; a shift is no comparison."""
    from lwt.challenges import java_tokens
    from lwt.stage6_scoring import _declaration, _decision, _guard

    def toks(text: str) -> list[str]:
        return [t for t, _ in java_tokens(text)]
    declaration = toks("Map<String, List<String>> checked = index.get(name);")
    assert ">>" in declaration and _declaration(declaration) == ("checked", declaration.index("="))
    check = toks("boolean inside = f.getCanonicalPath().startsWith(d) && name != null;\n"
                 "if (!inside || name.length() >= 255) {\n    throw new IOException(\"out\");\n}\n")
    assert _guard(check) == (("||", ">="), ((1, (("&&", "!="), ((0, "startsWith"), (0, None), (0, None)))),
                                            (0, "length"), (0, None)))
    assert _decision(toks("bits >> 2 > limit"), {}) == ((">",), ((0, None), (0, None)))


def test_incomplete_trees_are_grouped_by_their_databases_identity_not_their_contents(tmp_path, monkeypatch):
    """Review S6-SCORE-005, her case: two built zip4j variants whose source folders are empty on a replay copy. Their
    token digests would be the empty tree's, one program with two labels; their databases' recorded programs differ,
    and those identify them. A tree that matches its recorded program is grouped by its token digest."""
    from lwt.challenges import program_digest
    from lwt.provenance import tree_digest
    from lwt.stage6_scoring import identical_programs, load_variants
    paths = _scheduled_paths(tmp_path, monkeypatch)
    root = tmp_path / "data" / "challenges"
    public, dbs = [], []
    for cid, recorded in (("a", "p-a"), ("b", "p-b")):
        (tmp_path / "empty" / cid).mkdir(parents=True)                       # an incomplete copy of each tree
        db = tmp_path / "dbs" / cid
        (db / "db").mkdir(parents=True)
        (db / "LWT_DB.json").write_text(json.dumps({"key": f"k-{cid}", "spec": {"source_digest": recorded}}))
        public.append({"challenge_id": cid, "source": str(tmp_path / "empty" / cid), "target_methods": []})
        dbs.append({"challenge_id": cid, "db": str(db / "db"), "db_key": f"k-{cid}"})
    (root / "CVE-X.public.jsonl").write_text("".join(json.dumps(r) + "\n" for r in public))
    (root / "CVE-X.dbs.jsonl").write_text("".join(json.dumps(r) + "\n" for r in dbs))
    (tmp_path / "pe" / "CVE-X.labels.csv").write_text(
        "challenge_id,cve,base,family,escapes,label_cve,label_strict,label_status\n"
        "a,CVE-X,fixed,T00,sibling,target_negative,vulnerable,accepted\n"
        "b,CVE-X,fixed,T07F,parent;sibling,vulnerable,vulnerable,accepted\n")
    variants = load_variants(paths, "CVE-X")
    assert [(v.code, v.program) for v in variants] == [(None, "p-a"), (None, "p-b")]
    assert identical_programs(variants) == [] and scored(variants, "label_cve") == {"a": "safe", "b": "unsafe"}
    tree = _tree(tmp_path / "full", JAVA)                                     # a complete tree, as recorded
    (tmp_path / "dbs" / "a" / "LWT_DB.json").write_text(json.dumps({"key": "k-a", "spec": {
        "source_digest": tree_digest(tree, symlinks="record")}}))
    public[0]["source"] = str(tree)
    (root / "CVE-X.public.jsonl").write_text("".join(json.dumps(r) + "\n" for r in public))
    assert load_variants(paths, "CVE-X")[0].code == program_digest(tree)


def test_built_cases_recording_one_program_share_a_verified_trees_token_digest(tmp_path, monkeypatch):
    """Review S6-SCORE-005, round 9, her case: two built cases record the same source digest, but only one copy of the
    tree is complete. The incomplete one takes the verified copy's token digest, so the program counts once; with no
    verified copy, both are grouped by the recorded digest."""
    from lwt.challenges import program_digest
    from lwt.provenance import tree_digest
    from lwt.stage6_scoring import identical_programs, load_variants
    paths = _scheduled_paths(tmp_path, monkeypatch)
    root, tree = tmp_path / "data" / "challenges", _tree(tmp_path / "full", JAVA)
    (tmp_path / "empty").mkdir()
    recorded = tree_digest(tree, symlinks="record")
    dbs = []
    for cid in ("a", "b"):
        db = tmp_path / "dbs" / cid
        (db / "db").mkdir(parents=True)
        (db / "LWT_DB.json").write_text(json.dumps({"key": f"k-{cid}", "spec": {"source_digest": recorded}}))
        dbs.append({"challenge_id": cid, "db": str(db / "db"), "db_key": f"k-{cid}"})
    (root / "CVE-X.dbs.jsonl").write_text("".join(json.dumps(r) + "\n" for r in dbs))
    (tmp_path / "pe" / "CVE-X.labels.csv").write_text(
        "challenge_id,cve,base,family,escapes,label_cve,label_strict,label_status\n"
        "a,CVE-X,fixed,T00,sibling,target_negative,vulnerable,accepted\n"
        "b,CVE-X,fixed,T05,sibling,target_negative,vulnerable,accepted\n")

    def load(source_a: Path, source_b: Path) -> list:
        (root / "CVE-X.public.jsonl").write_text("".join(json.dumps({
            "challenge_id": c, "source": str(src), "target_methods": []}) + "\n" for c, src in (("a", source_a),
                                                                                                 ("b", source_b))))
        return load_variants(paths, "CVE-X")
    variants = load(tree, tmp_path / "empty")                       # one complete copy, one incomplete
    assert [v.code for v in variants] == [program_digest(tree)] * 2
    assert identical_programs(variants) == [["a", "b"]] and list(scored(variants, "label_cve")) == ["a"]
    variants = load(tmp_path / "empty", tmp_path / "empty")         # no verified copy: the recorded digest
    assert [v.code for v in variants] == [None, None] and identical_programs(variants) == [["a", "b"]]



# -- standard CodeQL's CWE-22 queries on the scored cases (D-075's extension) ------------------------------------

def test_the_standard_queries_combine_as_condition_s_and_an_error_is_never_a_verdict():
    from lwt.stage6_scoring import combine_standard
    quiet = {"method": False, "method_with_sink": False, "operation": False, "error_kind": None, "db_key": "k",
             "operation_lines": [14, 14]}
    alert = {**quiet, "method": True, "operation": True}
    either = combine_standard({"TaintedPath.ql": quiet, "ZipSlip.ql": alert})       # an alert from either query
    assert (either["method"], either["operation"], either["error_kind"], either["db_key"]) == (True, True, None, "k")
    assert combine_standard({"TaintedPath.ql": quiet, "ZipSlip.ql": quiet})["method"] is False
    failed = combine_standard({"TaintedPath.ql": alert, "ZipSlip.ql": {**quiet, "method": None,
                                                                         "error_kind": "query_timeout"}})
    assert (failed["method"], failed["operation"], failed["errors"]) == (None, None, {"ZipSlip.ql": "query_timeout"})
    lost = combine_standard({"TaintedPath.ql": quiet, "ZipSlip.ql": {**alert, "operation": None,
                                                                       "operation_error": "anchor not found"}})
    assert (lost["method"], lost["operation"], lost["operation_error"]) == (True, None, "anchor not found")


def _standard_world(tmp_path, monkeypatch):
    """CVE-X on disk: the anchor T00 and its twins T07F, T08F and T09F, each built (database key k-<case>) and
    accepted, with no reference pair; a bundle whose predict scored them, T08F on an earlier database, and a case
    that is gone; a fake runner whose home ships the two queries; and each query's verdicts, by case."""
    import lwt.challenges as challenges
    import lwt.refine_run as refine_run
    from lwt import stage6_scoring
    from lwt.provenance import tree_digest
    from lwt.stage6_scoring import STANDARD_PACK
    monkeypatch.setitem(challenges.SUBJECTS, "CVE-X", _spec(FAITHFUL))
    monkeypatch.setattr(refine_run, "reference_cases", lambda paths, cve: [])
    root, pe = tmp_path / "data" / "challenges", tmp_path / "pe"
    root.mkdir(parents=True)
    pe.mkdir()
    cases = {"anchor": ("T00", JAVA, "target_negative"),
             **{f"t{n}f": (f"T0{n}F", _rewrite(f"T0{n}", FAITHFUL[f"T0{n}"]), "vulnerable") for n in (7, 8, 9)}}
    labels = ["challenge_id,cve,base,family,escapes,label_cve,label_strict,label_status"]
    with (root / "CVE-X.public.jsonl").open("w") as public, (root / "CVE-X.dbs.jsonl").open("w") as dbs:
        for cid, (family, text, label) in cases.items():
            src, db = _tree(tmp_path / "src" / cid, text), tmp_path / "dbs" / cid
            (db / "db").mkdir(parents=True)
            (db / "LWT_DB.json").write_text(json.dumps({"key": f"k-{cid}", "spec": {
                "source_digest": tree_digest(src, symlinks="record")}}))
            public.write(json.dumps({"challenge_id": cid, "source": str(src), "target_methods": ["A.java::extract"]})
                         + "\n")
            dbs.write(json.dumps({"challenge_id": cid, "db": str(db / "db"), "db_key": f"k-{cid}",
                                  "compile": {"status": "ok"}}) + "\n")
            labels.append(f"{cid},CVE-X,fixed,{family},parent;sibling,{label},vulnerable,accepted")
    (pe / "CVE-X.labels.csv").write_text("\n".join(labels) + "\n")
    bundle = tmp_path / "export"
    bundle.mkdir()
    (bundle / "targets.json").write_text(json.dumps([{"target": "x", "cve": "CVE-X"}]))
    keys = {"anchor": "k-anchor", "t7f": "k-t7f", "t8f": "k-t8f-earlier", "t9f": "k-t9f", "gone": "k-gone"}
    (bundle / "predictions.jsonl").write_text("".join(
        json.dumps({"target": "x", "cve": "CVE-X", "draw": d, "arm": a, "case": c, "db_key": k, "method": True})
        + "\n" for d in (1, 2) for a in ("original", "learned") for c, k in keys.items()))
    home = tmp_path / "codeql"
    (home / STANDARD_PACK).mkdir(parents=True)
    for q in ("TaintedPath.ql", "ZipSlip.ql"):
        (home / STANDARD_PACK / q).write_text(f"// {q}\n")
    runner = SimpleNamespace(codeql_home=home, ident=SimpleNamespace(version="2.22.2", sha="s"))
    verdicts = {("TaintedPath.ql", "anchor"): (False, False), ("ZipSlip.ql", "anchor"): (False, False),
                ("TaintedPath.ql", "t7f"): (True, True), ("ZipSlip.ql", "t7f"): (False, False),
                ("TaintedPath.ql", "t8f"): (False, False), ("ZipSlip.ql", "t8f"): (True, True),   # `_scored_bundle`'s
                ("TaintedPath.ql", "t9f"): (True, True), ("ZipSlip.ql", "t9f"): "query_timeout"}
    seen = []

    def predict_row(runner, query, case, op, call=None):
        seen.append((query.name, case.case_id, case.db.key))
        v = verdicts[query.name, case.case_id]
        if isinstance(v, str):
            return {"method": None, "method_with_sink": None, "operation": None, "error_kind": v,
                    "result_key": None, "db_key": case.db.key}
        return {"method": v[0], "method_with_sink": v[0], "operation": v[1], "error_kind": None, "result_key": "r",
                "db_key": case.db.key, "operation_lines": [14, 14]}
    monkeypatch.setattr(stage6_scoring, "predict_row", predict_row)
    return SimpleNamespace(data=tmp_path, private_evaluation=pe), bundle, runner, seen


def test_the_standard_queries_run_on_the_cases_predict_scored_and_are_scored_like_an_arm(tmp_path, monkeypatch):
    """D-075's extension: TaintedPath and ZipSlip, combined as condition S combines them, on exactly the case databases
    predict scored. T08F's database changed since and the case "gone" is no longer one: both are errors, never
    evaluated elsewhere; an error is never a verdict. Scored like an arm: the method level and the operation, every
    view, the same pairs, the audit gate (no audits here, so every operation verdict is withheld). Nothing is written
    into the bundle."""
    from lwt.provenance import file_sha256
    from lwt.stage6_scoring import STANDARD_PACK, standard
    paths, bundle, runner, seen = _standard_world(tmp_path, monkeypatch)
    before = {p.name: file_sha256(p) for p in bundle.iterdir()}
    body, text = standard(paths, bundle, tmp_path / "export-standard", runner)
    assert sorted(seen) == sorted((q, c, f"k-{c}") for c in ("anchor", "t7f", "t9f")
                                  for q in ("TaintedPath.ql", "ZipSlip.ql"))
    (x,) = body["targets"]
    assert {c: r["method"] for c, r in x["cases"].items()} == {"anchor": False, "t7f": True, "t8f": None,
                                                                 "t9f": None, "gone": None}
    assert x["errors"] == {"t8f": "its database changed since predict", "t9f": "query_timeout",
                           "gone": "no longer a case"}
    method, operation = x["scores"]["method"], x["scores"]["operation"]
    assert [method["label_cve"][k] for k in ("unsafe", "alerts_unsafe", "safe", "alerts_safe", "errors", "pairs",
                                             "complete", "unknown_pairs")] == [3, 1, 1, 0, 2, 2, 1, 1]
    assert x["pairs"]["label_cve"] == ["anchor/t7f", "anchor/t9f"] and x["pairs"]["agreed"] == []   # as for the arms
    assert (operation["label_cve"]["unsafe"], operation["label_cve"]["withheld_unsafe"]) == (0, 3)
    assert x["cases"]["t7f"]["operation"] is None and x["legacy_pair_test"] is None     # no reference pair here
    assert "| x | method level (QLCoder's rule) | undecided | 1/3 / 0/1 / 1/2 (1 unknown) | 1/4 / – / – | " \
           "1/3 / – / – | 2 | – |" in text
    assert "| x | at the operation | – | unavailable / – / 0/2 (2 unknown) | unavailable / – / – | " \
           "unavailable / – / – | 0 | 5 |" in text
    assert body["inputs"] == {n: file_sha256(bundle / n) for n in ("targets.json", "predictions.jsonl")}
    assert body["queries"]["ZipSlip.ql"]["sha256"] == file_sha256(runner.codeql_home / STANDARD_PACK / "ZipSlip.ql")
    assert {p.name: file_sha256(p) for p in bundle.iterdir()} == before                 # the bundle is untouched
    with pytest.raises(SystemExit, match="lies in the bundle"):
        standard(paths, bundle, bundle / "standard", runner)


def test_the_standard_command_takes_any_bundle_and_writes_its_record_once(tmp_path, monkeypatch):
    """A second bundle (the extra targets get their own): a target predict left out is unavailable with its reason,
    and one predict scored no case of is unavailable too. The command writes standard.json and standard.md beside
    the bundle, once."""
    from lwt import stage6_scoring
    from lwt.config import LwtPaths
    paths, bundle, runner, _ = _standard_world(tmp_path, monkeypatch)
    (bundle / "targets.json").write_text(json.dumps([{"target": t, "cve": c} for t, c in (
        ("x", "CVE-X"), ("y", "CVE-Y"), ("z", "CVE-X"))]))
    (bundle / "predict.json").write_text(json.dumps({"unavailable": {"CVE-Y": "label chain: spec unavailable"}}))
    monkeypatch.setattr(LwtPaths, "from_env", classmethod(lambda cls: SimpleNamespace(
        data=paths.data, private_evaluation=paths.private_evaluation, tools=tmp_path / "tools")))
    monkeypatch.setattr("lwt.codeql_runner.CodeQLRunner", lambda *a, **k: runner)
    out = tmp_path / "export-standard"
    argv = ["standard", "--bundle", str(bundle), "--out", str(out)]
    assert stage6_scoring.main(argv) == 0
    body = json.loads((out / "standard.json").read_text())
    assert [(r["target"], r["unavailable"]) for r in body["targets"]] == [
        ("x", None), ("y", "label chain: spec unavailable"), ("z", "predict scored no case of it")]
    assert "| y | – | unavailable: label chain: spec unavailable ||||||" in (out / "standard.md").read_text()
    with pytest.raises(SystemExit, match="scoring never overwrites a recorded output"):
        stage6_scoring.main(argv)


def test_the_standard_queries_load_the_scored_cohort_once(tmp_path, monkeypatch):
    """Review S6-017: one `standard` run on a scored bundle loads its target's cohort (variants, twin checks, the
    audits' writes) once, for its preflight and its scoring both."""
    from collections import Counter

    from lwt import stage6_scoring
    paths, bundle, runner, _ = _scored_bundle(tmp_path, monkeypatch)
    calls: Counter = Counter()
    for name in ("load_variants", "twin_checks", "audit_writes"):
        def counted(*args, _real=getattr(stage6_scoring, name), _name=name, **kwargs):
            calls[_name] += 1
            return _real(*args, **kwargs)
        monkeypatch.setattr(stage6_scoring, name, counted)
    body, _ = stage6_scoring.standard(paths, bundle, tmp_path / "standard", runner)
    assert [(r["target"], r["unavailable"]) for r in body["targets"]] == [("x", None)]
    assert calls == {"load_variants": 1, "twin_checks": 1, "audit_writes": 1}


def test_report_and_standard_never_overwrite_an_output_unless_told_to(tmp_path, monkeypatch):
    """Review S6-005, round 3: a replay never replaces a recorded score. `report` refuses, before it computes
    anything, when its --out or --decisions exists, and `standard` when its standard.json or standard.md does; the
    message says to write to a new path and compare with the recorded files. --replace rewrites deliberately."""
    import lwt.config
    from lwt import stage6_scoring
    paths, bundle, runner, seen = _scored_bundle(tmp_path, monkeypatch)
    here = SimpleNamespace(data=paths.data, private_evaluation=paths.private_evaluation, tools=tmp_path / "tools")
    monkeypatch.setattr(lwt.config.LwtPaths, "from_env", classmethod(lambda cls: here))
    monkeypatch.setattr("lwt.codeql_runner.CodeQLRunner", lambda *a, **k: runner)
    md, decided = bundle / "report.md", bundle / "decisions.json"
    report = ["report", str(bundle / "draws.jsonl"), str(bundle / "predictions.jsonl"), "--out", str(md),
              "--schedule", str(bundle / "targets.json"), "--decisions", str(decided)]
    standard = ["standard", "--bundle", str(bundle), "--out", str(tmp_path / "standard")]
    assert stage6_scoring.main(report) == 0 and stage6_scoring.main(standard) == 0
    recorded = {p: p.read_bytes() for p in (md, decided, tmp_path / "standard" / "standard.json",
                                            tmp_path / "standard" / "standard.md")}
    monkeypatch.setattr(lwt.config.LwtPaths, "from_env", classmethod(lambda cls: pytest.fail("computed")))
    why = ("already exist: scoring never overwrites a recorded output. Write to a new path and compare it with the "
           "recorded files (REPRODUCE.md step 2's diff), or pass --replace for a deliberate "
           "rewrite.")
    with pytest.raises(SystemExit, match=re.escape(f"{md}, {decided} {why}")):      # before anything is computed
        stage6_scoring.main(report)
    md.unlink()
    with pytest.raises(SystemExit, match="^" + re.escape(f"{decided} already exists: ")):        # either output
        stage6_scoring.main(report)
    (tmp_path / "standard" / "standard.json").unlink()
    with pytest.raises(SystemExit, match="^" + re.escape(f"{tmp_path / 'standard' / 'standard.md'} already exists: ")):
        stage6_scoring.main(standard)
    assert {p: p.read_bytes() for p in recorded if p.exists()} == {
        p: b for p, b in recorded.items() if p not in (md, tmp_path / "standard" / "standard.json")}   # untouched
    monkeypatch.setattr(lwt.config.LwtPaths, "from_env", classmethod(lambda cls: here))
    assert stage6_scoring.main([*report, "--replace"]) == 0 and stage6_scoring.main([*standard, "--replace"]) == 0
    assert decided.read_bytes() == recorded[decided] and md.is_file()             # rewritten, the same decisions
    assert (tmp_path / "standard" / "standard.json").is_file()


def _scored_bundle(tmp_path, monkeypatch):
    """`_standard_world`'s CVE-X as a scored bundle: draw records that declare the original and learned arms, the
    predictions predict made of every labelled case on its current database in both draws (the learned arm alerts on
    the three unsafe twins only, the original on every case), and a prediction receipt that lists both draws as
    evaluated."""
    paths, bundle, runner, seen = _standard_world(tmp_path, monkeypatch)
    arms = {"original": "/q/original.ql", "learned": "/q/learned.ql"}
    (bundle / "draws.jsonl").write_text("".join(json.dumps(draw_record("x", "CVE-X", d, "scored", arms=arms)) + "\n"
                                                for d in DRAWS))
    (bundle / "predictions.jsonl").write_text("".join(
        json.dumps({"target": "x", "cve": "CVE-X", "draw": d, "arm": a, "case": c, "query": q, "db_key": f"k-{c}",
                    "method": a == "original" or c != "anchor"}) + "\n"
        for d in DRAWS for a, q in arms.items() for c in ("anchor", "t7f", "t8f", "t9f")))
    (bundle / "predict.json").write_text(json.dumps({"evaluated": ["x draw 1", "x draw 2"], "unavailable": {}}))
    return paths, bundle, runner, seen


def test_the_standard_queries_run_on_a_scored_bundle_only_as_it_was_scored(tmp_path, monkeypatch):
    """Review S6-005 for `standard`, rounds 1 and 2: the bundle's predict.json lists x's draws as evaluated. With the
    bundle's evaluator registry and data root as they were, the record is the one made without the receipt; with a
    database's metadata missing, a fresh data root, a preparation marker or no spec, the command exits nonzero,
    naming the CVE, before any query runs or anything is written."""
    import lwt.challenges as challenges
    from lwt import stage6_scoring
    from lwt.config import LwtPaths
    paths, bundle, runner, seen = _scored_bundle(tmp_path, monkeypatch)
    here = SimpleNamespace(data=paths.data, private_evaluation=paths.private_evaluation, tools=tmp_path / "tools")
    monkeypatch.setattr(LwtPaths, "from_env", classmethod(lambda cls: here))
    monkeypatch.setattr("lwt.codeql_runner.CodeQLRunner", lambda *a, **k: runner)
    body, text = stage6_scoring.standard(here, bundle, tmp_path / "scored", runner)
    assert [(r["target"], r["unavailable"]) for r in body["targets"]] == [("x", None)] and seen
    receipt = (bundle / "predict.json").read_text()
    (bundle / "predict.json").unlink()
    plain = stage6_scoring.standard(here, bundle, tmp_path / "plain", runner)
    (bundle / "predict.json").write_text(receipt)
    assert ({k: v for k, v in body.items() if k not in ("at", "inputs")} ==
            {k: v for k, v in plain[0].items() if k not in ("at", "inputs")})
    assert [x for x in text.splitlines() if not x.startswith("Generated by")] == [
        x for x in plain[1].splitlines() if not x.startswith("Generated by")]
    out = tmp_path / "export-standard"

    def refused(why: str) -> None:
        seen.clear()
        with pytest.raises(SystemExit, match=why):
            stage6_scoring.main(["standard", "--bundle", str(bundle), "--out", str(out)])
        assert seen == [] and not out.exists()
    meta = tmp_path / "dbs" / "t8f" / "LWT_DB.json"
    kept = meta.read_bytes()
    meta.unlink()
    refused(r"x draw 1: the predictions of 1 case\(s\) come from a database that is gone or changed \(t8f\)")
    meta.write_bytes(kept)
    here.data = tmp_path / "fresh"
    refused(r"x draw 2: the predictions of 4 case\(s\) come from a database that is gone or changed")
    here.data = paths.data
    marker = challenges.preparing(tmp_path / "data" / "challenges", "CVE-X", "twins")
    marker.write_text("{}")
    refused(r"CVE-X \(x draw 1, x draw 2\): it loads as unavailable \(CVE-X: preparation in progress")
    marker.unlink()
    monkeypatch.delitem(challenges.SUBJECTS, "CVE-X")
    refused(r"CVE-X \(x draw 1, x draw 2\): it loads as unavailable \(no spec: .*evaluator registry that scored it")


# -- D-085's ladders: selected on the target side, applied as recorded --------------------------------------------------

def _selection(selected, why="recorded", ladder="v2") -> dict:
    """One ladder's selection as `stage6_target.selections` records it (its tests elided)."""
    return {"candidates": list(LADDERS[ladder]), "selected": selected, "tests": [], "why": why}


def _ladders(v2="builtin", gated="builtin", v2_top1="builtin") -> dict:
    return {"v2": _selection(v2), "v2_top1": _selection(v2_top1, ladder="v2_top1"),
            "gated_builtin": _selection(gated, ladder="gated_builtin")}


def test_a_recorded_selection_is_applied_as_recorded_and_never_recomputed():
    """The ladder settings take their selected arms' rows, marked; the reference rows (whatever they say: here the
    selected arm fails the legacy test) play no part, nor does a selection's arm without rows. The method (v2) and
    d860365's ladder (v2_top1) each take their own selection."""
    from lwt.stage6_scoring import _legacy
    arms = ("scoped_union", "scoped_union_top1", "builtin", "original")
    record = draw_record("t", "CVE-X", 1, "scored", arms={a: f"/q/{a}.ql" for a in arms},
                         ladders=_ladders(v2="scoped_union", gated="original", v2_top1="scoped_union_top1"))
    rows = [{"target": "t", "cve": "CVE-X", "draw": 1, "arm": a, "case": c, "query": f"/q/{a}.ql", "method": m}
            for a in ("scoped_union", "scoped_union_top1", "original")
            for c, m in (("reference-vulnerable", True), ("reference-fixed", True), ("anchor", a != "scoped_union"))]
    d = group_records([record, *rows])["t", "CVE-X"][1]
    assert _legacy(d["arms"]["scoped_union"]) is False                     # the scorer's legacy test would refuse it
    assert {k: x["selected"] for k, x in d["ladders"].items()} == {"v2": "scoped_union", "gated_builtin": "original",
                                                                    "v2_top1": "scoped_union_top1"}
    assert d["arms"]["v2"] == {c: {**r, "arm": "v2", "selected": "scoped_union"}
                               for c, r in d["arms"]["scoped_union"].items()}
    assert d["arms"]["v2_top1"] == {c: {**r, "arm": "v2_top1", "selected": "scoped_union_top1"}
                                    for c, r in d["arms"]["scoped_union_top1"].items()}
    assert d["arms"]["v2"]["anchor"]["method"] is False and d["arms"]["v2_top1"]["anchor"]["method"] is True
    assert d["arms"]["gated_builtin"]["anchor"]["method"] is True and "builtin" not in d["arms"]
    nothing = draw_record("t", "CVE-X", 1, "scored", arms={"builtin": "/q/builtin.ql"},
                          ladders=_ladders(v2="builtin", gated="builtin"))
    d = group_records([nothing])["t", "CVE-X"][1]                            # its selected arm has no rows
    assert d["ladders"]["v2"]["selected"] == "builtin" and "v2" not in d["arms"]
    plain = group_records([draw_record("t", "CVE-X", 1, "scored", arms={"builtin": "/q/builtin.ql"})])["t", "CVE-X"][1]
    assert "ladders" not in plain and plain["arms"] == {}


def test_registry_availability_and_variant_rows_cannot_change_a_selection(tmp_path, monkeypatch):
    """Reviews V2-003, V2-004: the same draw record and reference rows give the same selection whether the target's
    evaluator spec is there or not, and with a variant row added or removed."""
    import lwt.challenges as challenges
    from lwt.stage6_scoring import load_targets
    paths = _scheduled_paths(tmp_path, monkeypatch)
    record = draw_record("t", "CVE-X", 1, "scored", arms={a: f"/q/{a}.ql" for a in ("scoped_union", "builtin",
                                                                                    "original")},
                         ladders=_ladders(v2="scoped_union"))
    refs = [{"target": "t", "cve": "CVE-X", "draw": 1, "arm": a, "case": f"reference-{v}", "query": f"/q/{a}.ql",
             "method": v == "vulnerable"} for a in ("scoped_union", "builtin", "original") for v in ("vulnerable", "fixed")]
    variant = {"target": "t", "cve": "CVE-X", "draw": 1, "arm": "scoped_union", "case": "anchor",
               "query": "/q/scoped_union.ql", "method": False}
    schedule = [{"target": "t", "cve": "CVE-X"}]

    def selected(records) -> tuple:
        (target,) = load_targets(paths, records, schedule=schedule)
        d = target.draws[1]
        return d["ladders"], {name: sorted(d["arms"].get(name, {})) for name in ("v2", "gated_builtin")}
    available = selected([record, *refs, variant])
    assert available[0]["v2"]["selected"] == "scoped_union" and "reference-fixed" in available[1]["v2"]
    assert selected([record, *refs]) == (available[0], {k: [c for c in v if c != "anchor"]
                                                        for k, v in available[1].items()})   # a variant row removed
    monkeypatch.delitem(challenges.SUBJECTS, "CVE-X")                       # the evaluator's spec is gone
    (target,) = load_targets(paths, [record, *refs, variant], schedule=schedule)
    assert target.unavailable and target.draws[1]["ladders"] == available[0]
    assert sorted(target.draws[1]["arms"]["v2"]) == available[1]["v2"]


def test_ladders_are_recorded_and_leave_every_other_arms_numbers_as_they_were():
    """D-085's settings beside §4's arms: each ladder's selection in decisions.json and the report, its numbers its
    selected arm's, and every other arm's decision, counts and summary row as without them."""
    from lwt.stage6_scoring import summary_table
    checks = [{"anchor_family": "T00", "family": f, "edit": f, "anchor": "anchor", "twin": t, "location": [],
               "named_edit": []} for f, t in (("T07", "t7"), ("T08", "t8"), ("T09", "t9"))]
    why = "scoped_union fails QLCoder's pair test; builtin passes QLCoder's pair test"

    def target(arms: dict, ladders) -> Target:
        rows = [{"target": "t", "cve": "CVE-X", "draw": 1, "arm": a, "case": c, "method": v, "operation": v}
                for a, vs in arms.items() for c, v in vs.items()]
        record = draw_record("t", "CVE-X", 1, "scored", arms={a: f"/q/{a}.ql" for a in arms}, ladders=ladders)
        return Target("t", "CVE-X", _spec(FAITHFUL), VARIANTS, checks, group_records([record, *rows])["t", "CVE-X"])
    plain = target(_arms(), None)
    extended = target({**_arms(), "scoped_union": _arms()["learned"], "union": _arms()["learned"]},
                      {"v2": _selection("builtin", why), "v2_top1": _selection("builtin", why, "v2_top1"),
                       "gated_builtin": _selection("builtin", "builtin passes QLCoder's pair test", "gated_builtin")})
    before, after = decisions(plain, CASE_PAIRS)["draws"][1], decisions(extended, CASE_PAIRS)["draws"][1]
    assert {k: v for k, v in after.items() if k not in ("pair_counts", "ladders")} == {
        k: v for k, v in before.items() if k != "pair_counts"}                          # items, success, end to end
    assert {a: after["pair_counts"][a] for a in before["pair_counts"]} == before["pair_counts"]
    assert list(after["pair_counts"]) == [*before["pair_counts"], "scoped_union", "union", "v2", "v2_top1",
                                          "gated_builtin"]
    assert {k: x["selected"] for k, x in after["ladders"].items()} == {"v2": "builtin", "v2_top1": "builtin",
                                                                       "gated_builtin": "builtin"}
    assert after["pair_counts"]["v2"] == after["pair_counts"]["builtin"] != after["pair_counts"]["scoped_union"]
    assert set(summary_table([plain])) < set(summary_table([extended]))                # every row as it was, and more
    text = render([extended], title="T")
    assert (f"Ladders (D-085, selected on the target side by QLCoder's own pair test): v2 selects builtin ({why}); "
            f"v2_top1 selects builtin ({why}); gated_builtin selects builtin (builtin passes QLCoder's pair test).") in text
    assert "| v2 (selects builtin) |" in text and "| gated_builtin (selects builtin) |" in text
    assert "Ladders" not in render([plain], title="T")
